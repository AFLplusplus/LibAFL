//! Lock-free shared-memory receiver with cached cursor state, zero-syscall EOP reuse
//! for refcounted channels, and adaptive blocking wait.

use alloc::vec::Vec;
use core::{cell::Cell, mem::size_of, ptr, slice, sync::atomic::Ordering};
#[cfg(feature = "std")]
use core::{num::NonZeroU64, time::Duration};

use libafl_core::{ClientId, Error, format};
#[cfg(feature = "alloc")]
use serde::de::DeserializeOwned;
#[cfg(feature = "std")]
use shmem_providers::ShMemDescription;
use shmem_providers::{ShMem, ShMemId, ShMemProvider};

#[cfg(feature = "std")]
use crate::anchor::{AnchorDescription, LlmpAnchorMap, OpenedAnchor};
#[cfg(feature = "std")]
use crate::msg_offset_from_env;
use crate::{
    AtomicMsgId, Backoff, ExpectedPage, Flags, LLMP_PAGE_HEADER_LEN, LLMP_TAG_END_OF_PAGE,
    LLMP_TAG_EXITING, LLMP_TAG_UNSET, LlmpDescription, LlmpMsg, LlmpPage, LlmpPageLink,
    LlmpSharedMap, MessageId, Tag, llmp_msg_buf_mut_ptr, llmp_page_messages_mut_ptr,
};

/// Maximum number of previously-left refcounted pages cached by a receiver for zero-syscall EOP
/// rollovers. Sized to 4 so 2-, 3-, and 4-page sender rings (e.g. bursty brokers and concurrent
/// cross-core streams) hit 100% in-cache without `shmat`/`shmdt` + PTE fault thrashing.
const MAX_RECEIVER_CACHED_MAPS: usize = 4;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum ReceiverJoin {
    /// Register a new receiver on the page (increments `receivers_joined_count`).
    Fresh,
    /// Inherit a join slot previously handed off via `to_env` or `describe`.
    Inherit,
}

enum FastRecv {
    Msg(*mut LlmpMsg, Tag, usize),
    Empty,
    Slow,
}

#[cfg(feature = "std")]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum SkipAccounting {
    /// Initial anchor attach: evictions before attaching are not counted as skipped.
    Discard,
    /// Restoring a saved page cursor: count pages skipped while jumping forward.
    Record,
}

/// Per-channel receiver bookkeeping: either hand-over-hand refcounted or anchored.
#[derive(Debug)]
pub(crate) enum ReceiverMode<SHM> {
    Refcounted {
        /// Cleared when handing off the join slot via `to_env` or [`LlmpReceiver::describe`].
        leave_on_drop: Cell<bool>,
        /// Bounded ring cache of mapped pages for zero-syscall rollovers when a sender recycles
        /// pages under `PruneWhenDrained`. Never used for `UnlinkAfter` so OS sole-mapping checks
        /// remain exact. Heap-backed `Vec` also keeps `LlmpReceiver` compact when no rollovers occur.
        cached_maps: Vec<LlmpSharedMap<SHM>>,
    },
    #[cfg(feature = "std")]
    Anchored {
        anchor: LlmpAnchorMap<SHM>,
        skipped_pages: u64,
    },
}

impl<SHM> ReceiverMode<SHM> {
    #[inline]
    pub(crate) fn refcounted_joined() -> Self {
        Self::Refcounted {
            leave_on_drop: Cell::new(true),
            cached_maps: Vec::new(),
        }
    }

    #[inline]
    pub(crate) fn refcounted_unjoined() -> Self {
        Self::Refcounted {
            leave_on_drop: Cell::new(false),
            cached_maps: Vec::new(),
        }
    }

    #[inline]
    pub(crate) fn leave_on_drop(&self) -> bool {
        match self {
            Self::Refcounted { leave_on_drop, .. } => leave_on_drop.get(),
            #[cfg(feature = "std")]
            Self::Anchored { .. } => false,
        }
    }

    #[inline]
    pub(crate) fn set_leave_on_drop(&self, leave: bool) {
        match self {
            Self::Refcounted { leave_on_drop, .. } => leave_on_drop.set(leave),
            #[cfg(feature = "std")]
            Self::Anchored { .. } => {}
        }
    }
}

/// Receiving end on a unidirectional shared-memory channel.
#[derive(Debug)]
pub struct LlmpReceiver<SHM, SP> {
    /// Cached pointer to the next unread message on the current page (pointer-bump cursor).
    pub(crate) next_msg_ptr: *mut LlmpMsg,
    /// Cached exclusive end pointer of the current page mapping (`page + map_size`).
    pub(crate) page_end_ptr: *const u8,
    /// Cached pointer to `current_recv_shmem.page.current_msg_id` (co-located with cursor fields).
    pub(crate) current_msg_id_ptr: *const AtomicMsgId,
    /// Cached ID of `last_msg_recvd` (0 before first message on page) to avoid pointer deref on poll.
    pub(crate) last_msg_id: MessageId,
    /// Caches the highest message ID observed on the current page.
    pub(crate) highest_msg_id: MessageId,
    /// Pointer to the last message received on the current page.
    pub(crate) last_msg_recvd: *const LlmpMsg,
    /// Client Id of this receiver.
    pub(crate) id: ClientId,
    /// Current page; after EOP this is replaced with the next page.
    pub(crate) current_recv_shmem: LlmpSharedMap<SHM>,
    /// The shmem provider.
    pub(crate) shmem_provider: SP,
    /// Refcounted join slot (with optional EOP map cache) or permanent `UnlinkAfter` anchor state.
    pub(crate) mode: ReceiverMode<SHM>,
    /// Type-erased `SP::release_shmem` hook so [`Drop`] needs no trait bounds on `LlmpReceiver`.
    release_fn: fn(&mut SP, &mut SHM),
}

impl<SHM, SP> Drop for LlmpReceiver<SHM, SP> {
    fn drop(&mut self) {
        if self.mode.leave_on_drop() {
            unsafe {
                LlmpPage::receiver_left(self.current_recv_shmem.page);
            }
        }
        (self.release_fn)(&mut self.shmem_provider, &mut self.current_recv_shmem.shmem);
        match &mut self.mode {
            ReceiverMode::Refcounted { cached_maps, .. } => {
                for mut cached in cached_maps.drain(..) {
                    (self.release_fn)(&mut self.shmem_provider, &mut cached.shmem);
                }
            }
            #[cfg(feature = "std")]
            ReceiverMode::Anchored { anchor, .. } => {
                (self.release_fn)(&mut self.shmem_provider, &mut anchor.shmem);
            }
        }
    }
}

impl<SHM, SP> LlmpReceiver<SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    #[inline]
    fn set_active_page(&mut self, page: *mut LlmpPage, map_size: usize) {
        self.next_msg_ptr = unsafe { llmp_page_messages_mut_ptr(page) };
        self.page_end_ptr = unsafe { page.byte_add(map_size).cast::<u8>().cast_const() };
        self.current_msg_id_ptr = unsafe { ptr::addr_of!((*page).current_msg_id) };
        self.last_msg_recvd = ptr::null();
        self.last_msg_id = MessageId(0);
        self.highest_msg_id = MessageId(0);
    }

    pub(crate) fn from_parts(
        id: ClientId,
        shmem_provider: SP,
        current_recv_shmem: LlmpSharedMap<SHM>,
        mode: ReceiverMode<SHM>,
    ) -> Self {
        let page = current_recv_shmem.page;
        let next_msg_ptr = unsafe { llmp_page_messages_mut_ptr(page) };
        let page_end_ptr = unsafe {
            page.byte_add(current_recv_shmem.map_size)
                .cast::<u8>()
                .cast_const()
        };
        let current_msg_id_ptr = unsafe { ptr::addr_of!((*page).current_msg_id) };
        Self {
            next_msg_ptr,
            page_end_ptr,
            current_msg_id_ptr,
            last_msg_id: MessageId(0),
            highest_msg_id: MessageId(0),
            last_msg_recvd: ptr::null(),
            id,
            current_recv_shmem,
            shmem_provider,
            mode,
            release_fn: SP::release_shmem,
        }
    }

    fn apply_saved_offset(&mut self, offset: u64) -> Result<(), Error> {
        let msg = self
            .current_recv_shmem
            .msg_from_offset(offset)?
            .cast_const();
        let page_off = LLMP_PAGE_HEADER_LEN + (offset as usize);
        let (msg_id, padded) = unsafe { ((*msg).message_id, (*msg).buf_len_padded) };
        let next_off = usize::try_from(padded)
            .ok()
            .and_then(|p| page_off.checked_add(size_of::<LlmpMsg>())?.checked_add(p))
            .filter(|&end| {
                end <= self.current_recv_shmem.map_size && end.is_multiple_of(align_of::<LlmpMsg>())
            })
            .ok_or_else(|| {
                Error::illegal_state("Saved LLMP receiver message has out-of-bounds buf_len_padded")
            })?;
        self.last_msg_recvd = msg;
        self.last_msg_id = msg_id;
        self.next_msg_ptr = unsafe {
            self.current_recv_shmem
                .page
                .byte_add(next_off)
                .cast::<LlmpMsg>()
        };
        Ok(())
    }

    #[cfg(feature = "std")]
    fn from_anchor(
        mut shmem_provider: SP,
        mut anchor: LlmpAnchorMap<SHM>,
        target: LlmpPageLink,
        last_msg_recvd_offset: Option<u64>,
        skip_accounting: SkipAccounting,
    ) -> Result<Self, Error> {
        let attached = attach_anchored_page(&mut shmem_provider, &anchor, target)
            .inspect_err(|_| shmem_provider.release_shmem(&mut anchor.shmem))?;
        let skipped_pages = match skip_accounting {
            SkipAccounting::Discard => 0,
            SkipAccounting::Record => attached.skipped,
        };
        let mut rx = Self::from_parts(
            ClientId(0),
            shmem_provider,
            attached.map,
            ReceiverMode::Anchored {
                anchor,
                skipped_pages,
            },
        );
        if attached.page_seq == target.page_seq
            && let Some(offset) = last_msg_recvd_offset
        {
            rx.apply_saved_offset(offset)?;
        }
        Ok(rx)
    }

    /// Reattach to a vacant `recv_shmem` stored in env by a previous receiver.
    #[cfg(feature = "std")]
    pub fn on_existing_from_env(shmem_provider: SP, env_name: &str) -> Result<Self, Error> {
        let description = LlmpDescription {
            anchor: AnchorDescription::from_env(env_name)?,
            shmem: ShMemDescription::from_env(env_name)?,
            last_message_offset: msg_offset_from_env(env_name)?,
        };
        Self::on_existing_from_description(shmem_provider, &description)
    }

    /// Create a Receiver reattaching to an existing sender map (or `UnlinkAfter` anchor page).
    pub fn on_existing_shmem(
        shmem_provider: SP,
        current_sender_shmem: SHM,
        last_msg_recvd_offset: Option<u64>,
    ) -> Result<Self, Error> {
        Self::on_existing_shmem_inner(
            shmem_provider,
            current_sender_shmem,
            last_msg_recvd_offset,
            ReceiverJoin::Fresh,
        )
    }

    pub(crate) fn on_existing_shmem_inner(
        mut shmem_provider: SP,
        current_sender_shmem: SHM,
        last_msg_recvd_offset: Option<u64>,
        join: ReceiverJoin,
    ) -> Result<Self, Error> {
        #[cfg(feature = "std")]
        let current_sender_shmem = match LlmpAnchorMap::try_open(current_sender_shmem) {
            Ok(OpenedAnchor::Anchor(mut anchor)) => {
                if last_msg_recvd_offset.is_some() {
                    shmem_provider.release_shmem(&mut anchor.shmem);
                    return Err(Error::illegal_argument(
                        "Cannot resume at a message offset directly on an LLMP anchor page",
                    ));
                }
                let initial = anchor.oldest_live();
                return Self::from_anchor(
                    shmem_provider,
                    anchor,
                    initial,
                    None,
                    SkipAccounting::Discard,
                );
            }
            Ok(OpenedAnchor::NotAnchor(shm)) => shm,
            Err(rejected) => return Err(rejected.release_into(&mut shmem_provider)),
        };

        let current_recv_shmem =
            LlmpSharedMap::try_existing_matching(current_sender_shmem, ExpectedPage::Unanchored)
                .map_err(|rejected| rejected.release_into(&mut shmem_provider))?;
        let mut rx = Self::from_parts(
            ClientId(0),
            shmem_provider,
            current_recv_shmem,
            ReceiverMode::refcounted_unjoined(),
        );
        if let Some(offset) = last_msg_recvd_offset {
            rx.apply_saved_offset(offset)?;
        }
        unsafe {
            match join {
                ReceiverJoin::Fresh => LlmpPage::receiver_joined(rx.current_recv_shmem.page_mut()),
                ReceiverJoin::Inherit => {
                    LlmpPage::receiver_join_if_unjoined(rx.current_recv_shmem.page_mut());
                }
            }
        }
        rx.mode.set_leave_on_drop(true);
        Ok(rx)
    }

    #[cfg(feature = "std")]
    fn on_existing_anchored(
        mut shmem_provider: SP,
        anchor_shmem: SHM,
        expected_channel_id: NonZeroU64,
        target: LlmpPageLink,
        last_msg_recvd_offset: Option<u64>,
    ) -> Result<Self, Error> {
        let mut anchor = match LlmpAnchorMap::try_open(anchor_shmem) {
            Ok(OpenedAnchor::Anchor(anchor)) => anchor,
            Ok(OpenedAnchor::NotAnchor(mut shm)) => {
                shmem_provider.release_shmem(&mut shm);
                return Err(Error::illegal_state(
                    "Expected LLMP anchor page when restoring anchored receiver",
                ));
            }
            Err(rejected) => return Err(rejected.release_into(&mut shmem_provider)),
        };
        if anchor.channel_id() != expected_channel_id {
            let actual = anchor.channel_id();
            shmem_provider.release_shmem(&mut anchor.shmem);
            return Err(Error::illegal_state(format!(
                "LLMP anchor channel_id mismatch (expected {expected_channel_id:#x}, got {actual:#x})"
            )));
        }
        Self::from_anchor(
            shmem_provider,
            anchor,
            target,
            last_msg_recvd_offset,
            SkipAccounting::Record,
        )
    }

    /// Ultra-fast inline check for whether at least one unread message is pending.
    #[inline]
    #[must_use]
    pub fn has_pending_msg(&self) -> bool {
        if self.highest_msg_id > self.last_msg_id {
            return true;
        }
        let cur = unsafe { (*self.current_msg_id_ptr).load(Ordering::Relaxed) };
        cur > self.last_msg_id.0
    }

    #[cold]
    #[inline(never)]
    unsafe fn transition_eop(
        &mut self,
        page: *const LlmpPage,
        pageinfo: &LlmpPageLink,
    ) -> Result<(), Error> {
        let (next_recv_shmem, keep_old_in_cache) = match &mut self.mode {
            #[cfg(feature = "std")]
            ReceiverMode::Anchored {
                anchor,
                skipped_pages,
            } => {
                let cur_seq = unsafe { (*page).page_seq.load_relaxed() };
                if pageinfo.page_seq <= cur_seq {
                    return Err(Error::illegal_state(format!(
                        "Non-monotonic EOP page_seq ({} <= {cur_seq}) in anchored LLMP map",
                        pageinfo.page_seq
                    )));
                }
                let attached = attach_anchored_page(&mut self.shmem_provider, anchor, *pageinfo)?;
                *skipped_pages = skipped_pages.saturating_add(attached.skipped);
                (attached.map, false)
            }
            ReceiverMode::Refcounted {
                leave_on_drop,
                cached_maps,
            } => {
                let next_id = ShMemId::from_array(&pageinfo.map.shm_str);
                if next_id == self.current_recv_shmem.id {
                    return Err(Error::illegal_state(
                        "Illegal self-referencing EOP message in LLMP map",
                    ));
                }

                // Zero-syscall fast path: reuse already-mapped recycled page if ID and size match.
                let mut next = if let Some(pos) = cached_maps
                    .iter()
                    .position(|m| m.id == next_id && m.map_size == pageinfo.map.map_size)
                {
                    let cached = cached_maps.swap_remove(pos);
                    if LlmpSharedMap::<SHM>::validate_page_header(
                        cached.page,
                        cached.map_size,
                        ExpectedPage::Unanchored,
                    )
                    .is_ok()
                    {
                        cached
                    } else {
                        let mut stale = cached;
                        self.shmem_provider.release_shmem(&mut stale.shmem);
                        let next_shm = self
                            .shmem_provider
                            .shmem_from_id_and_size(next_id, pageinfo.map.map_size)?;
                        LlmpSharedMap::try_existing_matching(next_shm, ExpectedPage::Unanchored)
                            .map_err(|rejected| rejected.release_into(&mut self.shmem_provider))?
                    }
                } else {
                    let next_shm = self
                        .shmem_provider
                        .shmem_from_id_and_size(next_id, pageinfo.map.map_size)?;
                    LlmpSharedMap::try_existing_matching(next_shm, ExpectedPage::Unanchored)
                        .map_err(|rejected| rejected.release_into(&mut self.shmem_provider))?
                };

                // Hand-over-hand refcount: join the next page before leaving the old page.
                unsafe {
                    LlmpPage::receiver_joined(next.page_mut());
                    if leave_on_drop.replace(true) {
                        LlmpPage::receiver_left(page);
                    }
                }
                (next, true)
            }
        };

        self.set_active_page(next_recv_shmem.page, next_recv_shmem.map_size);

        let mut old = core::mem::replace(&mut self.current_recv_shmem, next_recv_shmem);
        if keep_old_in_cache
            && old.map_size <= crate::LLMP_CFG_INITIAL_MAP_SIZE
            && let ReceiverMode::Refcounted { cached_maps, .. } = &mut self.mode
        {
            if cached_maps.len() >= MAX_RECEIVER_CACHED_MAPS {
                let mut evicted = cached_maps.remove(0);
                self.shmem_provider.release_shmem(&mut evicted.shmem);
            }
            cached_maps.push(old);
        } else {
            self.shmem_provider.release_shmem(&mut old.shmem);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    unsafe fn handle_special_tag(
        &mut self,
        page: *const LlmpPage,
        msg: *mut LlmpMsg,
        tag: Tag,
        checked_len: usize,
    ) -> Result<(), Error> {
        match tag {
            LLMP_TAG_UNSET => {
                panic!("BUG: Read unallocated msg (tag was {LLMP_TAG_UNSET:?})")
            }
            LLMP_TAG_EXITING => {
                if checked_len != 0 {
                    return Err(Error::illegal_state(format!(
                        "Non-empty LLMP_TAG_EXITING message (len {checked_len})"
                    )));
                }
                Err(Error::shutting_down())
            }
            LLMP_TAG_END_OF_PAGE => {
                #[cfg(feature = "llmp_debug")]
                log::debug!("Received end of page, allocating next");
                if checked_len < size_of::<LlmpPageLink>() {
                    return Err(Error::illegal_state(format!(
                        "Illegal message length for EOP (got {checked_len}, expected at least {})",
                        size_of::<LlmpPageLink>()
                    )));
                }

                let pageinfo_cpy = unsafe {
                    llmp_msg_buf_mut_ptr(msg)
                        .cast::<LlmpPageLink>()
                        .read_unaligned()
                };

                unsafe { self.transition_eop(page, &pageinfo_cpy)? };

                #[cfg(feature = "llmp_debug")]
                log::info!(
                    "LLMP_DEBUG: Got a new recv map {} with len {:?}",
                    self.current_recv_shmem.id,
                    self.current_recv_shmem.map_size
                );
                Ok(())
            }
            _ => unreachable!(),
        }
    }

    #[inline]
    unsafe fn try_recv_fast(&mut self) -> FastRecv {
        unsafe {
            let last_id = self.last_msg_id;
            if self.highest_msg_id <= last_id {
                let cur = MessageId((*self.current_msg_id_ptr).load(Ordering::Acquire));
                if cur <= last_id {
                    return FastRecv::Empty;
                }
                self.highest_msg_id = cur;
            }

            let msg = self.next_msg_ptr;
            let rem = (self.page_end_ptr as usize) - (msg as usize);
            if rem >= size_of::<LlmpMsg>() {
                let buf_len = (*msg).buf_len;
                let buf_len_padded = (*msg).buf_len_padded;
                let max_buf_len = (rem - size_of::<LlmpMsg>()) as u64;
                let tag = (*msg).tag;
                let padded_usize = buf_len_padded as usize;
                if buf_len <= buf_len_padded
                    && buf_len_padded <= max_buf_len
                    && !tag.is_receiver_control()
                    && (padded_usize & (align_of::<LlmpMsg>() - 1)) == 0
                {
                    let msg_id = (*msg).message_id;
                    #[cfg(feature = "llmp_debug")]
                    log::debug!(
                        "[{} - {:p}] Received message with ID {}...",
                        self.id.0,
                        ptr::from_ref(self),
                        msg_id.0
                    );
                    self.last_msg_recvd = msg;
                    self.last_msg_id = msg_id;
                    self.next_msg_ptr = msg.byte_add(size_of::<LlmpMsg>() + padded_usize);
                    return FastRecv::Msg(msg, tag, buf_len as usize);
                }
            }
            FastRecv::Slow
        }
    }

    #[cold]
    #[inline(never)]
    unsafe fn recv_checked_slow(&mut self) -> Result<Option<(*mut LlmpMsg, Tag, usize)>, Error> {
        unsafe {
            loop {
                let msg = self.next_msg_ptr;
                let rem = (self.page_end_ptr as usize) - (msg as usize);
                if rem < size_of::<LlmpMsg>() {
                    return Err(Error::illegal_state(
                        "Unexpected message offset out of sharedmap bounds",
                    ));
                }

                let buf_len = (*msg).buf_len;
                let buf_len_padded = (*msg).buf_len_padded;
                let max_buf_len = (rem - size_of::<LlmpMsg>()) as u64;
                if buf_len > buf_len_padded || buf_len_padded > max_buf_len {
                    return Err(Error::illegal_state(
                        "Unexpected message in map (out of map bounds) - buggy client or tampered shared map detected!",
                    ));
                }
                let checked_len = buf_len as usize;
                let padded_usize = buf_len_padded as usize;

                let tag = (*msg).tag;
                if tag.is_receiver_control() {
                    let page = self.current_recv_shmem.page;
                    self.handle_special_tag(page.cast_const(), msg, tag, checked_len)?;
                } else if (padded_usize & (align_of::<LlmpMsg>() - 1)) != 0 {
                    return Err(Error::illegal_state(
                        "Misaligned buf_len_padded in LLMP message",
                    ));
                }

                match self.try_recv_fast() {
                    FastRecv::Msg(m, t, l) => return Ok(Some((m, t, l))),
                    FastRecv::Empty => return Ok(None),
                    FastRecv::Slow => {}
                }
            }
        }
    }

    /// Read next message with its single-fetched [`Tag`] and validated length.
    #[inline]
    pub(crate) unsafe fn recv_checked(
        &mut self,
    ) -> Result<Option<(*mut LlmpMsg, Tag, usize)>, Error> {
        unsafe {
            match self.try_recv_fast() {
                FastRecv::Msg(msg, tag, len) => Ok(Some((msg, tag, len))),
                FastRecv::Empty => Ok(None),
                FastRecv::Slow => self.recv_checked_slow(),
            }
        }
    }

    #[inline]
    unsafe fn decode_msg<'a>(
        msg: *mut LlmpMsg,
        tag: Tag,
        checked_len: usize,
    ) -> (ClientId, Tag, Flags, &'a [u8]) {
        unsafe {
            let sender = (*msg).sender;
            let flags = (*msg).flags;
            let buf = slice::from_raw_parts(llmp_msg_buf_mut_ptr(msg), checked_len);
            (sender, tag, flags, buf)
        }
    }

    /// Read next message pointer.
    #[inline]
    pub(crate) unsafe fn recv(&mut self) -> Result<Option<*mut LlmpMsg>, Error> {
        unsafe { Ok(self.recv_checked()?.map(|(msg, _, _)| msg)) }
    }

    unsafe fn recv_blocking_checked(&mut self) -> Result<(*mut LlmpMsg, Tag, usize), Error> {
        let mut backoff = Backoff::new();
        loop {
            if self.highest_msg_id <= self.last_msg_id {
                let last_id = self.last_msg_id.0;
                let cur_ptr = self.current_msg_id_ptr;
                while unsafe { (*cur_ptr).load(Ordering::Relaxed) } <= last_id {
                    backoff.snooze();
                }
            }
            if let Some(res) = unsafe { self.recv_checked()? } {
                return Ok(res);
            }
        }
    }

    #[cfg(feature = "std")]
    unsafe fn recv_timeout_checked(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<(*mut LlmpMsg, Tag, usize)>, Error> {
        let deadline = std::time::Instant::now() + timeout;
        let mut backoff = Backoff::new();
        loop {
            if self.highest_msg_id <= self.last_msg_id {
                let last_id = self.last_msg_id.0;
                let cur_ptr = self.current_msg_id_ptr;
                while unsafe { (*cur_ptr).load(Ordering::Relaxed) } <= last_id {
                    let now = std::time::Instant::now();
                    if now >= deadline {
                        return Ok(None);
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    backoff.snooze_with_sleep(remaining.min(Duration::from_micros(250)));
                }
            }
            if let Some(res) = unsafe { self.recv_checked()? } {
                return Ok(Some(res));
            }
            if std::time::Instant::now() >= deadline {
                return Ok(None);
            }
        }
    }

    /// Blocks/waits until the next message gets posted to the page, then returns that message.
    ///
    /// # Safety
    /// Returns a raw pointer into the receive mapping.
    pub unsafe fn recv_blocking(&mut self) -> Result<*mut LlmpMsg, Error> {
        unsafe { Ok(self.recv_blocking_checked()?.0) }
    }

    /// Returns the next `(sender, tag, buf)` zero-copy slice if available, else `None`.
    #[expect(clippy::type_complexity)]
    #[inline]
    pub fn recv_buf(&mut self) -> Result<Option<(ClientId, Tag, &[u8])>, Error> {
        Ok(self
            .recv_buf_with_flags()?
            .map(|(sender, tag, _flags, buf)| (sender, tag, buf)))
    }

    /// Receive the buffer zero-copy, including LLMP message flags.
    #[expect(clippy::type_complexity)]
    #[inline]
    pub fn recv_buf_with_flags(&mut self) -> Result<Option<(ClientId, Tag, Flags, &[u8])>, Error> {
        unsafe {
            Ok(self
                .recv_checked()?
                .map(|(msg, tag, len)| Self::decode_msg(msg, tag, len)))
        }
    }

    /// Receive the buffer zero-copy, waiting until a message is available.
    #[inline]
    pub fn recv_buf_blocking_with_flags(&mut self) -> Result<(ClientId, Tag, Flags, &[u8]), Error> {
        unsafe {
            let (msg, tag, len) = self.recv_blocking_checked()?;
            Ok(Self::decode_msg(msg, tag, len))
        }
    }

    /// Returns the next `(sender, tag, buf)` zero-copy slice, waiting until available.
    #[inline]
    pub fn recv_buf_blocking(&mut self) -> Result<(ClientId, Tag, &[u8]), Error> {
        let (sender, tag, _flags, buf) = self.recv_buf_blocking_with_flags()?;
        Ok((sender, tag, buf))
    }

    /// Wait up to `timeout` for the next message, returning `Ok(None)` if the timeout expires.
    #[cfg(feature = "std")]
    #[expect(clippy::type_complexity)]
    #[inline]
    pub fn recv_buf_timeout(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<(ClientId, Tag, &[u8])>, Error> {
        Ok(self
            .recv_buf_with_flags_timeout(timeout)?
            .map(|(s, t, _f, b)| (s, t, b)))
    }

    /// Wait up to `timeout` for the next message with flags, returning `Ok(None)` on timeout.
    #[cfg(feature = "std")]
    #[expect(clippy::type_complexity)]
    #[inline]
    pub fn recv_buf_with_flags_timeout(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<(ClientId, Tag, Flags, &[u8])>, Error> {
        unsafe {
            Ok(self
                .recv_timeout_checked(timeout)?
                .map(|(msg, tag, len)| Self::decode_msg(msg, tag, len)))
        }
    }

    /// Receive and deserialize a `postcard`-encoded message directly from shared memory (zero-copy).
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn recv_deserialized<T: DeserializeOwned>(
        &mut self,
    ) -> Result<Option<(ClientId, Tag, Flags, T)>, Error> {
        match self.recv_buf_with_flags()? {
            Some((sender, tag, flags, buf)) => {
                let value = postcard::from_bytes(buf)?;
                Ok(Some((sender, tag, flags, value)))
            }
            None => Ok(None),
        }
    }

    /// Block until a message arrives and deserialize it directly from shared memory.
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn recv_deserialized_blocking<T: DeserializeOwned>(
        &mut self,
    ) -> Result<(ClientId, Tag, Flags, T), Error> {
        let (sender, tag, flags, buf) = self.recv_buf_blocking_with_flags()?;
        let value = postcard::from_bytes(buf)?;
        Ok((sender, tag, flags, value))
    }

    /// Create this receiver on an existing map from the given description acquired with `self.describe`.
    pub fn on_existing_from_description(
        mut shmem_provider: SP,
        description: &LlmpDescription,
    ) -> Result<Self, Error> {
        #[cfg(feature = "std")]
        if let Some(anchor_desc) = description.anchor {
            let anchor_shmem = shmem_provider.shmem_from_description(anchor_desc.shmem)?;
            return Self::on_existing_anchored(
                shmem_provider,
                anchor_shmem,
                anchor_desc.channel_id,
                LlmpPageLink::from_description(anchor_desc.page_seq, description.shmem),
                description.last_message_offset,
            );
        }
        let existing = shmem_provider.shmem_from_description(description.shmem)?;
        Self::on_existing_shmem_inner(
            shmem_provider,
            existing,
            description.last_message_offset,
            ReceiverJoin::Inherit,
        )
    }
}

impl<SHM, SP> LlmpReceiver<SHM, SP> {
    /// Total number of evicted broadcast pages skipped by this receiver across EOP
    /// transitions or when restoring from a description/env whose saved page was evicted.
    #[cfg(feature = "std")]
    #[must_use]
    #[inline]
    pub const fn skipped_pages(&self) -> u64 {
        match &self.mode {
            ReceiverMode::Refcounted { .. } => 0,
            ReceiverMode::Anchored { skipped_pages, .. } => *skipped_pages,
        }
    }
}

impl<SHM, SP> LlmpReceiver<SHM, SP>
where
    SHM: ShMem,
{
    #[cfg(feature = "std")]
    fn anchor_description(&self) -> Option<AnchorDescription> {
        let ReceiverMode::Anchored { anchor, .. } = &self.mode else {
            return None;
        };
        Some(AnchorDescription {
            shmem: anchor.description(),
            channel_id: anchor.channel_id(),
            page_seq: unsafe { (*self.current_recv_shmem.page()).page_seq.load_relaxed() },
        })
    }

    /// Store the info for this receiver to env so a new client can reattach via [`Self::on_existing_from_env`].
    ///
    /// # Safety
    /// Alters the env. Should only be called from a single thread.
    #[cfg(feature = "std")]
    pub unsafe fn to_env(&self, env_name: &str) -> Result<(), Error> {
        let current_out_shmem = &self.current_recv_shmem;
        unsafe {
            current_out_shmem.write_to_env(env_name);
            current_out_shmem.msg_to_env(self.last_msg_recvd, env_name)?;
            match self.anchor_description() {
                Some(desc) => desc.write_to_env(env_name),
                None => AnchorDescription::remove_from_env(env_name),
            }
        }
        self.mode.set_leave_on_drop(false);
        Ok(())
    }

    /// Describe this receiver in a way that it can be restored later with [`Self::on_existing_from_description`].
    pub fn describe(&self) -> Result<LlmpDescription, Error> {
        let map = &self.current_recv_shmem;
        let last_message_offset = if self.last_msg_recvd.is_null() {
            None
        } else {
            Some(unsafe { map.msg_to_offset(self.last_msg_recvd) }?)
        };
        #[cfg(feature = "std")]
        let anchor = self.anchor_description();
        self.mode.set_leave_on_drop(false);
        Ok(LlmpDescription {
            shmem: map.description(),
            last_message_offset,
            #[cfg(feature = "std")]
            anchor,
        })
    }
}

#[cfg(feature = "std")]
struct AttachedPage<SHM> {
    map: LlmpSharedMap<SHM>,
    page_seq: u64,
    skipped: u64,
}

#[cfg(feature = "std")]
#[cold]
#[inline(never)]
fn attach_anchored_page<SHM, SP>(
    shmem_provider: &mut SP,
    anchor: &LlmpAnchorMap<SHM>,
    initial_target: LlmpPageLink,
) -> Result<AttachedPage<SHM>, Error>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    let channel_id = anchor.channel_id();
    let start_seq = initial_target.page_seq;
    let oldest = anchor.oldest_live();
    let mut target = if oldest.page_seq > initial_target.page_seq {
        oldest
    } else {
        initial_target
    };
    loop {
        let expected = ExpectedPage::Anchored {
            channel_id,
            page_seq: target.page_seq,
        };
        let open_err = match shmem_provider.shmem_from_description(target.to_description()) {
            Ok(shm) => match LlmpSharedMap::try_existing_matching(shm, expected) {
                Ok(map) => {
                    return Ok(AttachedPage {
                        map,
                        page_seq: target.page_seq,
                        skipped: target.page_seq.saturating_sub(start_seq),
                    });
                }
                Err(rejected) => rejected.release_into(shmem_provider),
            },
            Err(err) => err,
        };

        let oldest = anchor.oldest_live();
        if oldest.page_seq > target.page_seq {
            target = oldest;
            continue;
        }
        return Err(open_err);
    }
}
