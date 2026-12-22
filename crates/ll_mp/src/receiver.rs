//! Receiving end of a unidirectional LLMP shared-memory channel.

use core::{
    cell::Cell,
    hint,
    mem::size_of,
    ptr, slice,
    sync::atomic::{Ordering, fence},
};
#[cfg(feature = "std")]
use core::{num::NonZeroU64, time::Duration};

use libafl_core::{ClientId, Error, format};
#[cfg(feature = "std")]
use no_std_time::current_time;
#[cfg(feature = "std")]
use shmem_providers::ShMemDescription;
use shmem_providers::{ShMem, ShMemId, ShMemProvider};

use crate::{
    ExpectedPage, Flags, LLMP_TAG_END_OF_PAGE, LLMP_TAG_EXITING, LLMP_TAG_UNSET, LlmpDescription,
    LlmpMsg, LlmpPage, LlmpPageLink, LlmpSharedMap, MessageId, Tag, llmp_msg_buf_mut_ptr,
    llmp_next_msg_ptr_checked, llmp_page_messages_mut_ptr,
};
#[cfg(feature = "std")]
use crate::{
    anchor::{AnchorDescription, LlmpAnchorMap, OpenedAnchor},
    msg_offset_from_env,
};

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum ReceiverJoin {
    /// Register a new receiver on the page (increments `receivers_joined_count`).
    Fresh,
    /// Inherit a join slot previously handed off via `to_env` or `describe`.
    Inherit,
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
        #[cfg(not(feature = "std"))]
        _phantom: core::marker::PhantomData<SHM>,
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
            #[cfg(not(feature = "std"))]
            _phantom: core::marker::PhantomData,
        }
    }

    #[inline]
    fn refcounted_unjoined() -> Self {
        Self::Refcounted {
            leave_on_drop: Cell::new(false),
            #[cfg(not(feature = "std"))]
            _phantom: core::marker::PhantomData,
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

/// Receiving end on a (unidirectional) sharedmap channel
#[derive(Debug)]
pub struct LlmpReceiver<SHM, SP> {
    /// Client Id of this receiver
    pub(crate) id: ClientId,
    /// Pointer to the last message received
    pub(crate) last_msg_recvd: *const LlmpMsg,
    /// Time we received the last message from this receiver
    #[cfg(feature = "std")]
    pub(crate) last_msg_time: Duration,
    /// The shmem provider
    shmem_provider: SP,
    /// current page. After EOP, this gets replaced with the new one
    pub(crate) current_recv_shmem: LlmpSharedMap<SHM>,
    /// Caches the highest msg id we've seen so far
    highest_msg_id: MessageId,
    /// Refcounted join slot or permanent `PageRetention::UnlinkAfter` anchor state.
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
        #[cfg(feature = "std")]
        if let ReceiverMode::Anchored { anchor, .. } = &mut self.mode {
            (self.release_fn)(&mut self.shmem_provider, &mut anchor.shmem);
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
    pub fn recv_cursor(&self) -> (ShMemId, MessageId)
    where
        SHM: ShMem,
    {
        let last_msg_id = if self.last_msg_recvd.is_null() {
            MessageId(0)
        } else {
            // SAFETY: `self.last_msg_recvd` is either null or points to a validated `LlmpMsg`
            // inside `self.current_recv_shmem` (same invariant as `recv_checked`).
            unsafe { (*self.last_msg_recvd).message_id }
        };
        (self.current_recv_shmem.shmem.id(), last_msg_id)
    }
}

impl<SHM, SP> LlmpReceiver<SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    pub(crate) fn from_parts(
        id: ClientId,
        shmem_provider: SP,
        current_recv_shmem: LlmpSharedMap<SHM>,
        mode: ReceiverMode<SHM>,
    ) -> Self {
        Self {
            id,
            current_recv_shmem,
            last_msg_recvd: ptr::null(),
            shmem_provider,
            highest_msg_id: MessageId(0),
            mode,
            release_fn: SP::release_shmem,
            // We don't know the last received time, just assume the current time.
            #[cfg(feature = "std")]
            last_msg_time: current_time(),
        }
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
            },
        );
        // Only apply the saved message offset when reattaching to the exact saved page.
        if attached.page_seq == target.page_seq
            && let Some(offset) = last_msg_recvd_offset
        {
            rx.last_msg_recvd = rx.current_recv_shmem.msg_from_offset(offset)?.cast_const();
        }
        Ok(rx)
    }

    /// Reattach to a vacant `recv_shmem`, to with a previous sender stored the information in an env before.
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
    /// It is essential, that the sender (or someone else) keeps a pointer to the `sender_shmem`
    /// else reattach will get a new, empty page, from the OS, or fail.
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
            rx.last_msg_recvd = rx.current_recv_shmem.msg_from_offset(offset)?.cast_const();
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

    #[cold]
    #[inline(never)]
    unsafe fn transition_eop(
        &mut self,
        page: *const LlmpPage,
        pageinfo: &LlmpPageLink,
    ) -> Result<(), Error> {
        let next_recv_shmem = match &mut self.mode {
            #[cfg(feature = "std")]
            ReceiverMode::Anchored {
                anchor,
                skipped_pages,
            } => {
                // # Safety
                // `page` is `self.current_recv_shmem`'s live, initialized header.
                let cur_seq = unsafe { (*page).page_seq.load_relaxed() };
                if pageinfo.page_seq <= cur_seq {
                    return Err(Error::illegal_state(format!(
                        "Non-monotonic EOP page_seq ({} <= {cur_seq}) in anchored LLMP map",
                        pageinfo.page_seq
                    )));
                }
                let attached = attach_anchored_page(&mut self.shmem_provider, anchor, *pageinfo)?;
                *skipped_pages = skipped_pages.saturating_add(attached.skipped);
                attached.map
            }
            ReceiverMode::Refcounted { leave_on_drop, .. } => {
                let next_id = ShMemId::from_array(&pageinfo.map.shm_str);
                if next_id == self.current_recv_shmem.id {
                    return Err(Error::illegal_state(
                        "Illegal self-referencing EOP message in LLMP map",
                    ));
                }
                let next_shm = self
                    .shmem_provider
                    .shmem_from_id_and_size(next_id, pageinfo.map.map_size)?;
                let mut next =
                    LlmpSharedMap::try_existing_matching(next_shm, ExpectedPage::Unanchored)
                        .map_err(|rejected| rejected.release_into(&mut self.shmem_provider))?;
                // Join the next page before leaving the old page (hand-over-hand refcount).
                // # Safety
                // Both `next` and `page` are valid initialized `LlmpPage` mappings.
                unsafe {
                    LlmpPage::receiver_joined(next.page_mut());
                    if leave_on_drop.replace(true) {
                        LlmpPage::receiver_left(page);
                    }
                }
                next
            }
        };
        self.last_msg_recvd = ptr::null();
        self.highest_msg_id = MessageId(0);
        let mut old = core::mem::replace(&mut self.current_recv_shmem, next_recv_shmem);
        self.shmem_provider.release_shmem(&mut old.shmem);
        Ok(())
    }

    // Never inline, to not get some strange effects
    /// Read next message with its single-fetched [`Tag`] and validated length (without updating `last_msg_time`).
    #[inline(never)]
    pub(crate) unsafe fn recv_checked(
        &mut self,
    ) -> Result<Option<(*mut LlmpMsg, Tag, usize)>, Error> {
        unsafe {
            loop {
                let page = self.current_recv_shmem.page_mut();
                let last_msg = self.last_msg_recvd;
                let last_id = if last_msg.is_null() {
                    MessageId(0)
                } else {
                    (*last_msg).message_id
                };

                if self.highest_msg_id <= last_id {
                    let cur = MessageId((*page).current_msg_id.load(Ordering::Relaxed));
                    if cur <= last_id {
                        return Ok(None);
                    }
                    fence(Ordering::Acquire);
                    self.highest_msg_id = cur;
                }

                let msg = if last_msg.is_null() {
                    llmp_page_messages_mut_ptr(page)
                } else {
                    // We don't know how big the msg wants to be, assert at least the header has space.
                    llmp_next_msg_ptr_checked(
                        &mut self.current_recv_shmem,
                        last_msg,
                        size_of::<LlmpMsg>(),
                    )?
                };

                let Some(checked_len) = LlmpMsg::checked_buf_len(msg, &self.current_recv_shmem)
                else {
                    return Err(Error::illegal_state(
                        "Unexpected message in map (out of map bounds) - buggy client or tampered shared map detected!",
                    ));
                };

                log::debug!(
                    "[{} - {:#x}] Received message with ID {}...",
                    self.id.0,
                    ptr::from_ref::<Self>(self) as u64,
                    (*msg).message_id.0
                );

                // Handle special, LLMP internal, messages using single-fetched `checked_len`.
                let tag = (*msg).tag;
                match tag {
                    LLMP_TAG_UNSET => {
                        panic!("BUG: Read unallocated msg (tag was {LLMP_TAG_UNSET:?})")
                    }
                    LLMP_TAG_EXITING => {
                        // The other side is done.
                        if checked_len != 0 {
                            return Err(Error::illegal_state(format!(
                                "Non-empty LLMP_TAG_EXITING message (len {checked_len})"
                            )));
                        }
                        return Err(Error::shutting_down());
                    }
                    LLMP_TAG_END_OF_PAGE => {
                        log::debug!("Received end of page, allocating next");
                        if checked_len < size_of::<LlmpPageLink>() {
                            return Err(Error::illegal_state(format!(
                                "Illegal message length for EOP (got {checked_len}, expected at least {})",
                                size_of::<LlmpPageLink>()
                            )));
                        }

                        let pageinfo_cpy = llmp_msg_buf_mut_ptr(msg)
                            .cast::<LlmpPageLink>()
                            .read_unaligned();

                        self.transition_eop(page.cast_const(), &pageinfo_cpy)?;

                        #[cfg(feature = "llmp_debug")]
                        log::info!(
                            "LLMP_DEBUG: Got a new recv map {} with len {:?}",
                            self.current_recv_shmem.id,
                            self.current_recv_shmem.map_size
                        );
                    }
                    _ => {
                        self.last_msg_recvd = msg;
                        return Ok(Some((msg, tag, checked_len)));
                    }
                }
            }
        }
    }

    /// Read next message.
    /// Returns a pointer to the [`LlmpMsg`], `None` of no message exists, or an [`Error`].
    ///
    /// Will *not* update `self.last_msg_time`.
    #[inline]
    pub(crate) unsafe fn recv(&mut self) -> Result<Option<*mut LlmpMsg>, Error> {
        unsafe { Ok(self.recv_checked()?.map(|(msg, _, _)| msg)) }
    }

    unsafe fn recv_blocking_checked(&mut self) -> Result<(*mut LlmpMsg, Tag, usize), Error> {
        loop {
            if let Some(res) = unsafe { self.recv_checked()? } {
                return Ok(res);
            }
            hint::spin_loop();
        }
    }

    /// Blocks/spins until the next message gets posted to the page,
    /// then returns that message.
    /// # Safety
    /// Returns a raw ptr, on the recv map. Should be safe in general
    pub unsafe fn recv_blocking(&mut self) -> Result<*mut LlmpMsg, Error> {
        unsafe { Ok(self.recv_blocking_checked()?.0) }
    }

    /// Returns the next message, tag, buf, if available, else None
    #[expect(clippy::type_complexity)]
    #[inline]
    pub fn recv_buf(&mut self) -> Result<Option<(ClientId, Tag, &[u8])>, Error> {
        if let Some((sender, tag, _flags, buf)) = self.recv_buf_with_flags()? {
            Ok(Some((sender, tag, buf)))
        } else {
            Ok(None)
        }
    }

    /// Receive the buffer, also reading the LLMP internal message flags
    #[expect(clippy::type_complexity)]
    #[inline]
    pub fn recv_buf_with_flags(&mut self) -> Result<Option<(ClientId, Tag, Flags, &[u8])>, Error> {
        // # Safety
        // No user-provided potentially unsafe parameters.
        unsafe {
            match self.recv_checked()? {
                Some((msg, tag, checked_len)) => {
                    let sender = (*msg).sender;
                    let flags = (*msg).flags;
                    let buf = slice::from_raw_parts(llmp_msg_buf_mut_ptr(msg), checked_len);
                    Ok(Some((sender, tag, flags, buf)))
                }
                None => Ok(None),
            }
        }
    }

    /// Receive the buffer, also reading the LLMP internal message flags
    #[inline]
    pub fn recv_buf_blocking_with_flags(&mut self) -> Result<(ClientId, Tag, Flags, &[u8]), Error> {
        // # Safety
        // No user-provided potentially unsafe parameters.
        unsafe {
            let (msg, tag, checked_len) = self.recv_blocking_checked()?;
            let sender = (*msg).sender;
            let flags = (*msg).flags;
            let buf = slice::from_raw_parts(llmp_msg_buf_mut_ptr(msg), checked_len);
            Ok((sender, tag, flags, buf))
        }
    }

    /// Returns the next sender, tag, buf, looping until it becomes available
    #[inline]
    pub fn recv_buf_blocking(&mut self) -> Result<(ClientId, Tag, &[u8]), Error> {
        let (sender, tag, _flags, buf) = self.recv_buf_blocking_with_flags()?;
        Ok((sender, tag, buf))
    }

    /// Create this client on an existing map from the given description. acquired with `self.describe`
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

/// Receiving end of an llmp channel
impl<SHM, SP> LlmpReceiver<SHM, SP> {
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

/// Receiving end of an llmp channel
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

    /// Store the info to this receiver to env.
    /// A new client can reattach to it using [`LlmpReceiver::on_existing_from_env()`].
    ///
    /// Transfers this receiver's join slot on the current page to the future reattaching receiver,
    /// so this receiver will not decrement the current page's receiver count on drop or EOP.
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

    /// Describe this client in a way, that it can be restored later with [`Self::on_existing_from_description`].
    ///
    /// Transfers this receiver's join slot on the current page to the future restored receiver,
    /// so this receiver will not decrement the current page's receiver count on drop or EOP.
    pub fn describe(&self) -> Result<LlmpDescription, Error> {
        let desc = self.snapshot_description()?;
        self.mode.set_leave_on_drop(false);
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
