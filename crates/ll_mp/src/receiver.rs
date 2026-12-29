//! Lock-free shared-memory receiver with cached cursor state, bounded zero-syscall EOP reuse
//! for recyclable refcounted channels, and adaptive blocking wait.

use alloc::vec::Vec;
#[cfg(feature = "std")]
use core::num::NonZeroU64;
use core::{
    mem::{self, size_of},
    ptr, slice,
    sync::atomic::{Ordering, fence},
};

use libafl_core::{ClientId, Error, format};
#[cfg(feature = "std")]
use shmem_providers::ShMemDescription;
use shmem_providers::{ShMem, ShMemId, ShMemProvider};

#[cfg(feature = "std")]
use crate::anchor::{AnchorDescription, LlmpAnchorMap, OpenedAnchor};
#[cfg(feature = "std")]
use crate::msg_offset_from_env;
use crate::{
    AtomicMsgId, Backoff, ExpectedPage, Flags, LLMP_TAG_END_OF_PAGE, LLMP_TAG_EXITING,
    LLMP_TAG_UNSET, LlmpDescription, LlmpMsg, LlmpPage, LlmpPageLink, LlmpSharedMap,
    MAX_CACHED_PAGE_BYTES, MAX_CACHED_PAGES, MessageId, PAGE_DEINITIALIZED_MAGIC, PageReuse, Tag,
    llmp_msg_buf_mut_ptr, llmp_page_messages_mut_ptr,
};

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum ReceiverJoin {
    /// Register a new receiver on the page (increments `receivers_joined_count`).
    Fresh,
    /// Inherit a join slot previously handed off via `to_env` or `describe`.
    Inherit,
}

enum SlowRecv {
    HeaderOutOfBounds,
    PayloadOutOfBounds,
    Misaligned,
    Control {
        msg: *mut LlmpMsg,
        tag: Tag,
        checked_len: usize,
    },
}

enum FastRecv {
    Msg(*mut LlmpMsg, Tag, usize),
    Empty,
    Slow(SlowRecv),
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
        leave_on_drop: bool,
        /// Bounded FIFO cache of mapped pages for zero-syscall rollovers when a sender recycles
        /// pages under `PruneWhenDrained`. Skipped on non-recyclable (`KeepForever`) pages and
        /// never used for `UnlinkAfter` so OS sole-mapping checks remain exact.
        cached_maps: Vec<LlmpSharedMap<SHM>>,
    },
    #[cfg(feature = "std")]
    Anchored {
        anchor: LlmpAnchorMap<SHM>,
        skipped_pages: u64,
        /// Set when handed off on the current page so double handoff is rejected consistently.
        handed_off: bool,
    },
}

impl<SHM> ReceiverMode<SHM> {
    #[inline]
    pub(crate) fn refcounted_joined() -> Self {
        Self::Refcounted {
            leave_on_drop: true,
            cached_maps: Vec::new(),
        }
    }

    #[inline]
    fn refcounted_unjoined() -> Self {
        Self::Refcounted {
            leave_on_drop: false,
            cached_maps: Vec::new(),
        }
    }

    #[inline]
    pub(crate) fn leave_on_drop(&self) -> bool {
        match self {
            Self::Refcounted { leave_on_drop, .. } => *leave_on_drop,
            #[cfg(feature = "std")]
            Self::Anchored { .. } => false,
        }
    }

    #[inline]
    pub(crate) fn is_handed_off(&self) -> bool {
        match self {
            Self::Refcounted { leave_on_drop, .. } => !*leave_on_drop,
            #[cfg(feature = "std")]
            Self::Anchored { handed_off, .. } => *handed_off,
        }
    }

    #[inline]
    pub(crate) fn set_handed_off(&mut self, handed_off: bool) {
        match self {
            Self::Refcounted { leave_on_drop, .. } => *leave_on_drop = !handed_off,
            #[cfg(feature = "std")]
            Self::Anchored {
                handed_off: flag, ..
            } => *flag = handed_off,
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
    shmem_provider: SP,
    /// Refcounted join slot (with optional EOP map cache) or permanent `UnlinkAfter` anchor state.
    pub(crate) mode: ReceiverMode<SHM>,
    /// Type-erased `SP::release_shmem` hook so [`Drop`] needs no trait bounds on `LlmpReceiver`.
    release_fn: fn(&mut SP, &mut SHM),
}

impl<SHM, SP> Drop for LlmpReceiver<SHM, SP> {
    fn drop(&mut self) {
        if self.mode.leave_on_drop() {
            // # Safety
            // `self.current_recv_shmem` owns a valid non-null `page` mapping until `release_fn`
            // runs below, and `leave_on_drop` is true only while this receiver still owns an
            // un-transferred join slot on `page`.
            unsafe {
                LlmpPage::receiver_left(self.current_recv_shmem.page);
            }
        }
        // `LlmpReceiver` never owns/unlinks segment names; releasing always cleans up only this
        // receiver's local mapping/client handle (and respects `ServedShMemProvider::on_restart`).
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

impl<SHM, SP> LlmpReceiver<SHM, SP> {
    /// Borrow the underlying shared-memory provider.
    #[must_use]
    #[inline]
    pub const fn shmem_provider(&self) -> &SP {
        &self.shmem_provider
    }

    /// Return the current broadcast page ID and the ID of the last consumed message.
    #[must_use]
    #[inline]
    pub const fn recv_cursor(&self) -> (ShMemId, MessageId) {
        (self.current_recv_shmem.id, self.last_msg_id)
    }

    /// Total number of evicted broadcast pages skipped by this receiver across EOP
    /// transitions or when restoring from a description/env whose saved page was evicted.
    ///
    /// Pages already evicted before a fresh [`Self::on_existing_shmem`] attach are not counted.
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
        let page_off = msg.addr() - self.current_recv_shmem.page.addr();
        // # Safety
        // `current_msg_id_ptr` points to the live page's atomic publish cursor, and `msg` was
        // validated to be aligned and in-bounds for `LlmpMsg`. Load `current_msg_id` with `Acquire`
        // before inspecting `msg`'s header fields so we synchronize with the sender's `Release`.
        let (cur, msg_id, padded) = unsafe {
            let cur = (*self.current_msg_id_ptr).load(Ordering::Acquire);
            (cur, (*msg).message_id, (*msg).buf_len_padded)
        };
        if msg_id.0 > cur {
            return Err(Error::illegal_state(format!(
                "Saved LLMP receiver message_id ({}) exceeds published current_msg_id ({cur})",
                msg_id.0
            )));
        }
        let next_off = usize::try_from(padded)
            .ok()
            .and_then(|p| page_off.checked_add(size_of::<LlmpMsg>())?.checked_add(p))
            .filter(|&end| {
                end <= self.current_recv_shmem.map_size && end.is_multiple_of(align_of::<LlmpMsg>())
            })
            .ok_or_else(|| {
                Error::illegal_state(
                    "Saved LLMP receiver message has out-of-bounds or misaligned buf_len_padded",
                )
            })?;
        self.last_msg_recvd = msg;
        self.last_msg_id = msg_id;
        self.highest_msg_id = MessageId(cur);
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
        // Construct `Self` before validating the offset so `Drop` releases both `map` and `anchor`.
        let mut rx = Self::from_parts(
            ClientId(0),
            shmem_provider,
            attached.map,
            ReceiverMode::Anchored {
                anchor,
                skipped_pages,
                handed_off: false,
            },
        );
        // Only apply the saved message offset when reattaching to the exact saved page.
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
        // Parse and validate all env metadata before opening any shmem handle so malformed env
        // vars cannot leak mappings on connection-scoped providers (e.g. bare `ServedShMem`).
        let description = LlmpDescription {
            anchor: AnchorDescription::from_env(env_name)?,
            shmem: ShMemDescription::from_env(env_name)?,
            last_message_offset: msg_offset_from_env(env_name)?,
        };
        Self::on_existing_from_description(shmem_provider, &description)
    }

    /// Create a Receiver, reattaching to an existing sender map.
    /// It is essential that the sender (or someone else) keeps a pointer to the `sender_shmem`,
    /// else reattach will get a new, empty page from the OS, or fail.
    ///
    /// For non-anchored pages, registers a fresh receiver join slot (to inherit a slot handed off
    /// by `to_env` or [`Self::describe`], use `on_existing_from_env` or
    /// [`Self::on_existing_from_description`] instead). For `PageRetention::UnlinkAfter` anchor
    /// pages, attaches to the anchor's oldest live data page without modifying receiver counts;
    /// `last_msg_recvd_offset` must be `None`, and `current_sender_shmem` is released via
    /// [`ShMemProvider::release_shmem`] if attaching fails (pass the same provider instance that
    /// opened `current_sender_shmem` when using a bare connection-scoped provider such as
    /// `ServedShMemProvider`).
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
        // Leave unjoined until offset validation succeeds so `Drop` releases without calling `receiver_left`.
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
        rx.mode.set_handed_off(false);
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

    #[cold]
    #[inline(never)]
    unsafe fn transition_eop(
        &mut self,
        page: *const LlmpPage,
        pageinfo: &LlmpPageLink,
    ) -> Result<(), Error> {
        // # Safety
        // `page` is owned by `self.current_recv_shmem` and `page_seq` is atomic.
        let cur_seq = unsafe { (*page).page_seq.load_relaxed() };
        if pageinfo.page_seq <= cur_seq {
            return Err(Error::illegal_state(format!(
                "Non-monotonic EOP page_seq ({} <= {cur_seq}) in LLMP map",
                pageinfo.page_seq
            )));
        }
        let (next_recv_shmem, old_reuse) = match &mut self.mode {
            #[cfg(feature = "std")]
            ReceiverMode::Anchored {
                anchor,
                skipped_pages,
                handed_off,
            } => {
                let attached = attach_anchored_page(&mut self.shmem_provider, anchor, *pageinfo)?;
                *skipped_pages = skipped_pages.saturating_add(attached.skipped);
                *handed_off = false;
                (attached.map, PageReuse::OneShot)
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

                // Zero-syscall fast path: reuse already-mapped recycled page if ID, size, header,
                // and `page_seq` all match (preserving FIFO order via `remove`). Match by ID alone
                // so a stale same-ID/different-size mapping is released and dropped before reopen.
                let cached_hit = cached_maps
                    .iter()
                    .position(|m| m.id == next_id)
                    .and_then(|pos| {
                        let mut cached = cached_maps.remove(pos);
                        // # Safety
                        // `cached` owns a live, aligned `LlmpPage` mapping of `cached.map_size`
                        // bytes; `validate_page_header` verifies `magic` (`Acquire`), `channel_id`,
                        // and `page_seq` before reading `size_total`.
                        let is_hit = cached.map_size == pageinfo.map.map_size
                            && unsafe {
                                LlmpSharedMap::<SHM>::validate_page_header(
                                    cached.page,
                                    cached.map_size,
                                    ExpectedPage::UnanchoredSeq(pageinfo.page_seq),
                                )
                                .is_ok()
                            };
                        if is_hit {
                            Some(cached)
                        } else {
                            self.shmem_provider.release_shmem(&mut cached.shmem);
                            drop(cached);
                            None
                        }
                    });
                let mut next = if let Some(cached) = cached_hit {
                    cached
                } else {
                    let next_shm = self
                        .shmem_provider
                        .shmem_from_id_and_size(next_id, pageinfo.map.map_size)?;
                    LlmpSharedMap::try_existing_matching(
                        next_shm,
                        ExpectedPage::UnanchoredSeq(pageinfo.page_seq),
                    )
                    .map_err(|rejected| rejected.release_into(&mut self.shmem_provider))?
                };

                // Read `recyclable` before `receiver_left(page)` because the sender may recycle
                // and reinitialize `page` immediately after our leave count is published.
                let old_reuse = PageReuse::from_u8(unsafe { (*page).recyclable });

                // Hand-over-hand refcount: join the next page before leaving the old page.
                unsafe {
                    LlmpPage::receiver_joined(next.page_mut());
                    if mem::replace(leave_on_drop, true) {
                        LlmpPage::receiver_left(page);
                    }
                }
                (next, old_reuse)
            }
        };

        self.set_active_page(next_recv_shmem.page, next_recv_shmem.map_size);

        let old = mem::replace(&mut self.current_recv_shmem, next_recv_shmem);
        self.cache_or_release_old_page(old, old_reuse);
        Ok(())
    }

    fn cache_or_release_old_page(&mut self, mut old: LlmpSharedMap<SHM>, old_reuse: PageReuse) {
        match &mut self.mode {
            ReceiverMode::Refcounted { cached_maps, .. } => {
                // Evict only permanently released pages (`PAGE_DEINITIALIZED_MAGIC`). Pages parked
                // in the sender's reuse cache carry `PAGE_PARKED_MAGIC` and stay mapped, including
                // across one-off oversized `OneShot` rollovers.
                let mut i = 0;
                while i < cached_maps.len() {
                    // # Safety
                    // Each cached entry owns a live `LlmpPage` mapping and `magic` is atomic.
                    let deinit = unsafe {
                        (*cached_maps[i].page).magic.load_relaxed() == PAGE_DEINITIALIZED_MAGIC
                    };
                    if deinit {
                        let mut evicted = cached_maps.remove(i);
                        self.shmem_provider.release_shmem(&mut evicted.shmem);
                    } else {
                        i += 1;
                    }
                }

                // # Safety
                // `old` still owns its live `LlmpPage` mapping and `magic` is atomic.
                let can_cache = old_reuse == PageReuse::Recyclable
                    && old.map_size <= MAX_CACHED_PAGE_BYTES
                    && unsafe { (*old.page).magic.load_relaxed() != PAGE_DEINITIALIZED_MAGIC };
                if can_cache {
                    let mut cached_bytes: usize = cached_maps.iter().map(|m| m.map_size).sum();
                    while cached_maps.len() >= MAX_CACHED_PAGES
                        || cached_bytes.saturating_add(old.map_size) > MAX_CACHED_PAGE_BYTES
                    {
                        let mut evicted = cached_maps.remove(0);
                        cached_bytes -= evicted.map_size;
                        self.shmem_provider.release_shmem(&mut evicted.shmem);
                    }
                    cached_maps.push(old);
                } else {
                    self.shmem_provider.release_shmem(&mut old.shmem);
                }
            }
            #[cfg(feature = "std")]
            ReceiverMode::Anchored { .. } => {
                self.shmem_provider.release_shmem(&mut old.shmem);
            }
        }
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
                let cur = MessageId((*self.current_msg_id_ptr).load(Ordering::Relaxed));
                if cur <= last_id {
                    return FastRecv::Empty;
                }
                fence(Ordering::Acquire);
                self.highest_msg_id = cur;
            }

            let msg = self.next_msg_ptr;
            let rem = self.page_end_ptr.addr() - msg.addr();
            if rem < size_of::<LlmpMsg>() {
                return FastRecv::Slow(SlowRecv::HeaderOutOfBounds);
            }
            // Fetch `buf_len_padded` with its own (volatile, so never load-pair-merged) load: it
            // feeds the next message address, and keeping it a standalone load lets CPUs with
            // load-value prediction (e.g. Apple M-series) break the pointer-chasing dependency
            // between consecutive headers while streaming (~2x cross-core throughput for
            // constant-size messages). It remains a single fetch from shared memory.
            let buf_len_padded = ptr::read_volatile(&raw const (*msg).buf_len_padded);
            let buf_len = (*msg).buf_len;
            let max_buf_len = (rem - size_of::<LlmpMsg>()) as u64;
            if buf_len > buf_len_padded || buf_len_padded > max_buf_len {
                return FastRecv::Slow(SlowRecv::PayloadOutOfBounds);
            }
            let checked_len = buf_len as usize;
            let padded_usize = buf_len_padded as usize;
            let tag = (*msg).tag;
            if tag.is_receiver_control() {
                return FastRecv::Slow(SlowRecv::Control {
                    msg,
                    tag,
                    checked_len,
                });
            }
            if (padded_usize & (align_of::<LlmpMsg>() - 1)) != 0 {
                return FastRecv::Slow(SlowRecv::Misaligned);
            }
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
            FastRecv::Msg(msg, tag, checked_len)
        }
    }

    #[cold]
    #[inline(never)]
    unsafe fn recv_checked_slow(
        &mut self,
        mut slow: SlowRecv,
    ) -> Result<Option<(*mut LlmpMsg, Tag, usize)>, Error> {
        unsafe {
            loop {
                match slow {
                    SlowRecv::HeaderOutOfBounds => {
                        return Err(Error::illegal_state(
                            "Unexpected message offset out of sharedmap bounds",
                        ));
                    }
                    SlowRecv::PayloadOutOfBounds => {
                        return Err(Error::illegal_state(
                            "Unexpected message in map (out of map bounds) - buggy client or tampered shared map detected!",
                        ));
                    }
                    SlowRecv::Misaligned => {
                        return Err(Error::illegal_state(
                            "Misaligned buf_len_padded in LLMP message",
                        ));
                    }
                    SlowRecv::Control {
                        msg,
                        tag,
                        checked_len,
                    } => {
                        let page = self.current_recv_shmem.page;
                        self.handle_special_tag(page.cast_const(), msg, tag, checked_len)?;
                    }
                }

                match self.try_recv_fast() {
                    FastRecv::Msg(m, t, l) => return Ok(Some((m, t, l))),
                    FastRecv::Empty => return Ok(None),
                    FastRecv::Slow(next) => slow = next,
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
                FastRecv::Slow(slow) => self.recv_checked_slow(slow),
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

    #[inline]
    unsafe fn recv_blocking_checked(&mut self) -> Result<(*mut LlmpMsg, Tag, usize), Error> {
        if let Some(res) = unsafe { self.recv_checked()? } {
            return Ok(res);
        }
        unsafe { self.recv_blocking_slow() }
    }

    #[inline(never)]
    unsafe fn recv_blocking_slow(&mut self) -> Result<(*mut LlmpMsg, Tag, usize), Error> {
        let mut backoff = Backoff::new();
        loop {
            if self.highest_msg_id <= self.last_msg_id {
                let last_id = self.last_msg_id.0;
                let cur_ptr = self.current_msg_id_ptr;
                let cur = loop {
                    let cur = unsafe { (*cur_ptr).load(Ordering::Relaxed) };
                    if cur > last_id {
                        break cur;
                    }
                    backoff.snooze();
                };
                fence(Ordering::Acquire);
                self.highest_msg_id = MessageId(cur);
            }
            if let Some(res) = unsafe { self.recv_checked()? } {
                return Ok(res);
            }
            // Crossed an EOP onto an empty new page; spin briefly before yielding while the sender
            // publishes the first message on it.
            backoff = Backoff::new();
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
            // # Safety
            // `current_recv_shmem` is a live initialized `LlmpPage` with immutable `page_seq`.
            page_seq: unsafe { (*self.current_recv_shmem.page()).page_seq.load_relaxed() },
        })
    }

    /// Verify that this receiver has not already been handed off on the current page.
    pub(crate) fn ensure_can_handoff(&self) -> Result<(), Error> {
        if self.mode.is_handed_off() {
            return Err(Error::illegal_state(
                "LlmpReceiver has already been handed off on the current page",
            ));
        }
        Ok(())
    }

    /// Store the info for this receiver to env so a new client can reattach via [`Self::on_existing_from_env`].
    ///
    /// Transfers this receiver's join slot on the current page to the future reattaching receiver,
    /// so this receiver will not decrement the current page's receiver count on drop or EOP.
    /// Returns [`Error::IllegalState`] if this receiver has already been handed off on the current
    /// page.
    ///
    /// # Safety
    /// Alters the env. Should only be called from a single thread.
    #[cfg(feature = "std")]
    pub unsafe fn to_env(&mut self, env_name: &str) -> Result<(), Error> {
        self.ensure_can_handoff()?;
        let current_out_shmem = &self.current_recv_shmem;
        unsafe {
            current_out_shmem.write_to_env(env_name);
            current_out_shmem.msg_to_env(self.last_msg_recvd, env_name)?;
            match self.anchor_description() {
                Some(desc) => desc.write_to_env(env_name),
                None => AnchorDescription::remove_from_env(env_name),
            }
        }
        self.mode.set_handed_off(true);
        Ok(())
    }

    /// Snapshot this [`LlmpReceiver`]'s descriptor without transferring its page join slot.
    ///
    /// Unlike [`Self::describe`], this keeps `leave_on_drop` enabled so a live receiver continues
    /// to release its join slot on EOP transitions and clean drops.
    pub fn snapshot_description(&self) -> Result<LlmpDescription, Error> {
        let map = &self.current_recv_shmem;
        let last_message_offset = if self.last_msg_recvd.is_null() {
            None
        } else {
            Some(unsafe { map.msg_to_offset(self.last_msg_recvd) }?)
        };
        #[cfg(feature = "std")]
        let anchor = self.anchor_description();
        Ok(LlmpDescription {
            shmem: map.description(),
            last_message_offset,
            #[cfg(feature = "std")]
            anchor,
        })
    }

    /// Describe this receiver in a way that it can be restored later with [`Self::on_existing_from_description`].
    ///
    /// Transfers this receiver's join slot on the current page to the future restored receiver,
    /// so this receiver will not decrement the current page's receiver count on drop or EOP.
    /// Returns [`Error::IllegalState`] if this receiver has already been handed off on the current
    /// page. Use [`Self::snapshot_description`] to inspect without transferring ownership.
    pub fn describe(&mut self) -> Result<LlmpDescription, Error> {
        self.ensure_can_handoff()?;
        let desc = self.snapshot_description()?;
        self.mode.set_handed_off(true);
        Ok(desc)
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
    // Fast-forward past already-evicted pages before issuing an OS attach or shmem-server RPC.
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

        // The sender publishes the new `oldest_live` before unlinking/dropping any evicted page.
        // If `target` failed due to eviction (or OS ID reuse after eviction), `oldest_live` must
        // already be strictly ahead; otherwise return the real error immediately without spinning.
        // Each retry strictly increases `target.page_seq`, so the loop cannot cycle.
        let oldest = anchor.oldest_live();
        if oldest.page_seq > target.page_seq {
            target = oldest;
            continue;
        }
        return Err(open_err);
    }
}
