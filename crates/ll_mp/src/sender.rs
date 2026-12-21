//! Lock-free shared-memory sender with safe zero-copy reservations, direct serialization,
//! and batched atomic publication.

use alloc::{vec, vec::Vec};
use core::{
    cell::Cell,
    cmp::max,
    fmt::Debug,
    mem::size_of,
    ops::{Deref, DerefMut},
    ptr, slice,
    sync::atomic::Ordering,
};
#[cfg(feature = "std")]
use core::{num::NonZeroU64, time::Duration};
#[cfg(all(debug_assertions, feature = "llmp_debug", feature = "std"))]
use std::backtrace::Backtrace;
#[cfg(feature = "std")]
use std::env;

use libafl_core::{ClientId, Error, format};
#[cfg(feature = "alloc")]
use serde::Serialize;
use shmem_providers::{ShMem, ShMemDescription, ShMemProvider};

#[cfg(feature = "std")]
use crate::anchor::{
    LlmpAnchorMap, OpenedAnchor, PruneTiming, UnlinkSenderState, generate_channel_id,
};
use crate::{
    Backoff, BrokerId, EOP_MSG_SIZE, ExpectedPage, FIRST_PAGE_SEQ, Flags, LLMP_CFG_ALIGNNMENT,
    LLMP_CFG_INITIAL_MAP_SIZE, LLMP_CFG_MAX_PENDING_UNREAD_PAGES, LLMP_FLAG_INITIALIZED,
    LLMP_MAX_ALLOC_BUF_LEN, LLMP_PAGE_HEADER_LEN, LLMP_SLOW_RECEIVER_PANIC, LLMP_TAG_END_OF_PAGE,
    LLMP_TAG_EXITING, LlmpDescription, LlmpMsg, LlmpPage, LlmpPageLink, LlmpSharedMap, MessageId,
    MsgIdInt, PAGE_DEINITIALIZED_MAGIC, PAGE_INITIALIZED_MAGIC, PageInitMode, PageRetention, Tag,
    llmp_msg_buf_mut_ptr, llmp_next_msg_ptr_checked, llmp_pad_len, llmp_page_init,
    llmp_page_messages_mut_ptr, next_shmem_size,
};
#[cfg(feature = "std")]
use crate::{NULL_ENV_STR, msg_offset_from_env};

/// Policy controlling how [`LlmpSender`] handles a slow or stalled receiver when
/// `max_pending_unread_pages` is exceeded under [`PageRetention::PruneWhenDrained`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum SlowReceiverPolicy {
    /// Send a diagnostic panic tag (if space permits) and panic (legacy default).
    Panic,
    /// Return an [`Error::IllegalState`] without panicking so the caller can back off or recover.
    ReturnError,
    /// Spin/yield waiting up to `Duration` for the receiver to catch up before returning an error.
    #[cfg(feature = "std")]
    Wait(Duration),
}

/// Runtime configuration for [`LlmpSender`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SenderConfig {
    /// Initial shared-memory page size in bytes.
    pub initial_map_size: usize,
    /// Sealed-page retention policy.
    pub retention: PageRetention,
    /// Maximum unread pages allowed before triggering [`Self::slow_receiver_policy`].
    pub max_pending_unread_pages: usize,
    /// Action taken when a receiver falls behind by `max_pending_unread_pages`.
    pub slow_receiver_policy: SlowReceiverPolicy,
}

impl Default for SenderConfig {
    fn default() -> Self {
        Self {
            initial_map_size: LLMP_CFG_INITIAL_MAP_SIZE,
            retention: PageRetention::PruneWhenDrained,
            max_pending_unread_pages: LLMP_CFG_MAX_PENDING_UNREAD_PAGES,
            slow_receiver_policy: SlowReceiverPolicy::Panic,
        }
    }
}

impl From<PageRetention> for SenderConfig {
    #[inline]
    fn from(retention: PageRetention) -> Self {
        Self::new(retention)
    }
}

impl SenderConfig {
    /// Create a default configuration with the given [`PageRetention`].
    #[must_use]
    pub const fn new(retention: PageRetention) -> Self {
        Self {
            initial_map_size: LLMP_CFG_INITIAL_MAP_SIZE,
            retention,
            max_pending_unread_pages: LLMP_CFG_MAX_PENDING_UNREAD_PAGES,
            slow_receiver_policy: SlowReceiverPolicy::Panic,
        }
    }

    /// Set the initial shared-memory page size (rounded up to a valid power of two if needed).
    #[must_use]
    pub const fn with_initial_map_size(mut self, initial_map_size: usize) -> Self {
        self.initial_map_size = initial_map_size;
        self
    }

    /// Set the maximum pending unread pages before invoking the slow-receiver policy.
    #[must_use]
    pub const fn with_max_pending_unread_pages(mut self, max_pages: usize) -> Self {
        self.max_pending_unread_pages = max_pages;
        self
    }

    /// Set the [`SlowReceiverPolicy`] applied when a receiver cannot keep up.
    #[must_use]
    pub const fn with_slow_receiver_policy(mut self, policy: SlowReceiverPolicy) -> Self {
        self.slow_receiver_policy = policy;
        self
    }
}

/// Per-policy runtime state owned by [`LlmpSender`].
#[derive(Debug)]
pub(crate) enum RetentionState<SHM> {
    KeepForever,
    /// Pages that all receivers have left, kept for reuse when still large enough so the OS does
    /// not have to zero and tear down pages on every rollover.
    PruneWhenDrained {
        unused_shmem_cache: Vec<LlmpSharedMap<SHM>>,
    },
    #[cfg(feature = "std")]
    UnlinkAfter(UnlinkSenderState<SHM>),
}

#[cold]
#[inline(never)]
fn err_reserved_tag(tag: Tag) -> Error {
    Error::unknown(format!("Reserved tag supplied to send ({tag:?})"))
}

#[cold]
#[inline(never)]
fn err_msg_too_large(buf_len: usize) -> Error {
    Error::illegal_argument(format!(
        "Requested LLMP message size {buf_len} exceeds maximum {LLMP_MAX_ALLOC_BUF_LEN}"
    ))
}

#[cold]
#[inline(never)]
fn err_commit_len_exceeds(actual_len: usize, capacity: usize) -> Error {
    Error::illegal_argument(format!(
        "SendGrant commit_len ({actual_len}) exceeds reserved capacity ({capacity})"
    ))
}

#[cold]
#[inline(never)]
fn err_spare_written_exceeds(written: usize, max_payload: usize) -> Error {
    Error::illegal_argument(format!(
        "try_send_in_spare closure returned written={written} > capacity={max_payload}"
    ))
}

#[cfg(feature = "alloc")]
#[cold]
#[inline(never)]
fn err_postcard(err: postcard::Error) -> Error {
    Error::from(err)
}

/// Controls whether a committed message is release-published immediately or deferred
/// until the enclosing batch or page rollover flushes.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum PublishMode {
    Immediate,
    Deferred,
}

/// Validate that a caller-supplied tag does not collide with reserved LLMP internal tags.
#[inline]
fn validate_user_tag(tag: Tag) -> Result<(), Error> {
    if tag.is_reserved_for_user() {
        return Err(err_reserved_tag(tag));
    }
    Ok(())
}

/// Zero-allocation byte-counting flavor for `postcard` serialization when a message
/// exceeds the remaining space on the current page and needs an EOP rollover.
#[cfg(feature = "alloc")]
struct SizeCounter(usize);

#[cfg(feature = "alloc")]
impl postcard::ser_flavors::Flavor for SizeCounter {
    type Output = usize;

    #[inline]
    fn try_push(&mut self, _data: u8) -> postcard::Result<()> {
        self.0 = self
            .0
            .checked_add(1)
            .ok_or(postcard::Error::SerializeBufferFull)?;
        Ok(())
    }

    #[inline]
    fn try_extend(&mut self, data: &[u8]) -> postcard::Result<()> {
        self.0 = self
            .0
            .checked_add(data.len())
            .ok_or(postcard::Error::SerializeBufferFull)?;
        Ok(())
    }

    #[inline]
    fn finalize(self) -> postcard::Result<Self::Output> {
        Ok(self.0)
    }
}

/// Sending end on a unidirectional shared-memory channel.
#[derive(Debug)]
pub struct LlmpSender<SHM, SP> {
    /// Cached write cursor pointing to the next message slot on the active page.
    pub(crate) next_msg_ptr: *mut LlmpMsg,
    /// Cached exclusive end of usable payload space (`active_page + map_size - EOP_MSG_SIZE`).
    pub(crate) page_usable_end: *const u8,
    /// Cached pointer to the active page (`out_shmems.last().unwrap().page`) for zero-indirection publish.
    pub(crate) active_page: *mut LlmpPage,
    /// Sender-local mirror of the active page's `current_msg_id` (avoids loading shared header on hot path).
    pub(crate) current_msg_id: MsgIdInt,
    /// Sender-local mirror of the active page's `max_alloc_size`.
    pub(crate) max_alloc_size: usize,
    /// Pointer to the last message sent on the active page (null if none yet on this page).
    pub(crate) last_msg_sent: *const LlmpMsg,
    /// ID of this sender.
    pub(crate) id: ClientId,
    /// True if there are committed messages whose `current_msg_id` has not yet been release-published.
    pub(crate) has_unflushed_batch: bool,
    /// Active page (last element) plus any retained sealed pages.
    pub(crate) out_shmems: Vec<LlmpSharedMap<SHM>>,
    /// Policy and associated state controlling how sealed pages are retained, recycled, or unlinked.
    pub(crate) retention: RetentionState<SHM>,
    /// Sequence number assigned to the next allocated data page.
    pub(crate) next_page_seq: u64,
    /// Configured initial map size for new pages.
    pub(crate) initial_map_size: usize,
    /// Configured max pending unread pages for [`PageRetention::PruneWhenDrained`].
    pub(crate) max_pending_unread_pages: usize,
    /// Action taken when `max_pending_unread_pages` is exceeded.
    pub(crate) slow_receiver_policy: SlowReceiverPolicy,
    /// Set when the current active page was exported via `to_env` or [`Self::describe`] for restart.
    pub(crate) handed_off: Cell<bool>,
    /// Type-erased `SP::release_shmem` hook so [`Drop`] needs no trait bounds on `LlmpSender`.
    pub(crate) release_fn: fn(&mut SP, &mut SHM),
    /// The sharedmem provider used to allocate new pages on rollover.
    pub(crate) shmem_provider: SP,
}

impl<SHM, SP> Drop for LlmpSender<SHM, SP> {
    fn drop(&mut self) {
        // Flush any pending batched messages before releasing/dropping.
        if self.has_unflushed_batch && !self.out_shmems.is_empty() {
            unsafe {
                (*self.active_page)
                    .current_msg_id
                    .store(self.current_msg_id, Ordering::Release);
            }
            self.has_unflushed_batch = false;
        }
        // Release active/sealed data pages before retention metadata so an anchor outlives them.
        if !self.handed_off.get() {
            for mut map in self.out_shmems.drain(..) {
                (self.release_fn)(&mut self.shmem_provider, &mut map.shmem);
            }
        }
        match &mut self.retention {
            RetentionState::KeepForever => {}
            RetentionState::PruneWhenDrained { unused_shmem_cache } => {
                for mut map in unused_shmem_cache.drain(..) {
                    (self.release_fn)(&mut self.shmem_provider, &mut map.shmem);
                }
            }
            #[cfg(feature = "std")]
            RetentionState::UnlinkAfter(state) => {
                debug_assert!(!self.handed_off.get());
                for mut cached in state.reusable_pages.drain(..) {
                    (self.release_fn)(&mut self.shmem_provider, &mut cached.shmem);
                }
                (self.release_fn)(&mut self.shmem_provider, &mut state.anchor.shmem);
            }
        }
    }
}

/// Safe RAII reservation for writing a message payload directly into shared memory (zero-copy).
///
/// Write directly into the dereferenced `&mut [u8]` slice and call [`Self::commit`],
/// [`Self::commit_with_flags`], or [`Self::commit_len`] to publish the message.
/// Dropping (or forgetting) a `SendGrant` without committing leaves the sender unchanged.
pub struct SendGrant<'a, SHM: ShMem, SP: ShMemProvider<ShMem = SHM>> {
    sender: &'a mut LlmpSender<SHM, SP>,
    msg: *mut LlmpMsg,
    capacity: usize,
    buf_len_padded: usize,
    alloc_padded: usize,
    publish: PublishMode,
}

impl<SHM: ShMem, SP: ShMemProvider<ShMem = SHM>> Debug for SendGrant<'_, SHM, SP> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SendGrant")
            .field("capacity", &self.capacity)
            .finish_non_exhaustive()
    }
}

impl<SHM: ShMem, SP: ShMemProvider<ShMem = SHM>> Deref for SendGrant<'_, SHM, SP> {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        // # Safety
        // `self.msg` is an exclusively owned uncommitted slot with `self.capacity` payload bytes.
        unsafe { slice::from_raw_parts(llmp_msg_buf_mut_ptr(self.msg), self.capacity) }
    }
}

impl<SHM: ShMem, SP: ShMemProvider<ShMem = SHM>> DerefMut for SendGrant<'_, SHM, SP> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        // # Safety
        // `self.msg` is an exclusively owned uncommitted slot with `self.capacity` payload bytes.
        unsafe { slice::from_raw_parts_mut(llmp_msg_buf_mut_ptr(self.msg), self.capacity) }
    }
}

impl<SHM: ShMem, SP: ShMemProvider<ShMem = SHM>> SendGrant<'_, SHM, SP> {
    /// Returns the reserved writable payload slice.
    #[inline]
    #[must_use]
    pub fn payload_mut(&mut self) -> &mut [u8] {
        self
    }

    /// Returns the reserved capacity in bytes.
    #[inline]
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Commit the full reserved slice with `tag` and default flags.
    #[inline]
    pub fn commit(self, tag: Tag) -> Result<(), Error> {
        let len = self.capacity;
        self.commit_len(len, tag, LLMP_FLAG_INITIALIZED)
    }

    /// Commit the full reserved slice with `tag` and explicit `flags`.
    #[inline]
    pub fn commit_with_flags(self, tag: Tag, flags: Flags) -> Result<(), Error> {
        let len = self.capacity;
        self.commit_len(len, tag, flags)
    }

    /// Shrink the reservation to `actual_len` bytes (must be `<= capacity`) and publish it.
    #[inline]
    pub fn commit_len(self, actual_len: usize, tag: Tag, flags: Flags) -> Result<(), Error> {
        validate_user_tag(tag)?;
        if actual_len > self.capacity {
            return Err(err_commit_len_exceeds(actual_len, self.capacity));
        }
        unsafe {
            self.commit_unchecked(actual_len, tag, flags);
        }
        Ok(())
    }

    /// Publish without checking `tag` or `actual_len` (used internally for trusted control frames).
    ///
    /// # Safety
    /// `actual_len` must be `<= self.capacity` and the first `actual_len` bytes of the reserved
    /// payload must be initialized.
    #[inline]
    pub(crate) unsafe fn commit_unchecked(self, actual_len: usize, tag: Tag, flags: Flags) {
        let (buf_len_padded, alloc_padded) = if actual_len == self.capacity {
            (self.buf_len_padded, self.alloc_padded)
        } else {
            let padded = llmp_pad_len(self.msg as usize, actual_len);
            debug_assert!(padded <= self.buf_len_padded);
            (padded, size_of::<LlmpMsg>() + padded)
        };
        let sender_id = self.sender.id;
        unsafe {
            self.sender.commit_slot(
                self.msg,
                sender_id,
                BrokerId::LOCAL,
                tag,
                flags,
                actual_len,
                buf_len_padded,
                alloc_padded,
                self.publish,
            );
        }
    }

    /// Explicitly cancel this reservation without publishing.
    #[inline]
    pub fn cancel(self) {}
}

/// Batched publisher that writes multiple messages into shared memory and publishes them
/// with a single `Ordering::Release` store on [`Self::flush`] or [`Drop`].
///
/// Page rollovers automatically flush the current page before publishing the EOP link.
pub struct SendBatch<'a, SHM: ShMem, SP: ShMemProvider<ShMem = SHM>> {
    sender: &'a mut LlmpSender<SHM, SP>,
}

impl<SHM: ShMem, SP: ShMemProvider<ShMem = SHM>> Debug for SendBatch<'_, SHM, SP> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SendBatch")
            .field("sender_id", &self.sender.id)
            .field("pending", &self.sender.has_unflushed_batch)
            .finish()
    }
}

impl<SHM: ShMem, SP: ShMemProvider<ShMem = SHM>> Drop for SendBatch<'_, SHM, SP> {
    #[inline]
    fn drop(&mut self) {
        self.sender.flush();
    }
}

impl<SHM: ShMem, SP: ShMemProvider<ShMem = SHM>> SendBatch<'_, SHM, SP> {
    /// Enqueue a buffer in this batch without issuing an immediate atomic release store.
    #[inline]
    pub fn send_buf(&mut self, tag: Tag, buf: &[u8]) -> Result<(), Error> {
        self.send_buf_with_flags(tag, LLMP_FLAG_INITIALIZED, buf)
    }

    /// Enqueue a buffer with explicit flags in this batch.
    #[inline]
    pub fn send_buf_with_flags(&mut self, tag: Tag, flags: Flags, buf: &[u8]) -> Result<(), Error> {
        self.sender
            .send_buf_inner(tag, flags, buf, PublishMode::Deferred)
    }

    /// Reserve a zero-copy [`SendGrant`] whose commit joins this batch.
    #[inline]
    pub fn reserve(&mut self, len: usize) -> Result<SendGrant<'_, SHM, SP>, Error> {
        self.sender.reserve_inner(len, PublishMode::Deferred)
    }

    /// Serialize `value` zero-copy directly into shared memory and enqueue it in this batch.
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn send_serialized<T: Serialize>(&mut self, tag: Tag, value: &T) -> Result<usize, Error> {
        self.sender
            .send_serialized_inner(tag, LLMP_FLAG_INITIALIZED, value, PublishMode::Deferred)
    }

    /// Publish all batched messages so far with a single `Ordering::Release` store.
    #[inline]
    pub fn flush(&mut self) {
        self.sender.flush();
    }
}

impl<SHM, SP> LlmpSender<SHM, SP> {
    /// Compute the exclusive end of usable payload space, rounded down to `LLMP_CFG_ALIGNNMENT`
    /// so custom unaligned `map_size` values still guarantee aligned message slots.
    #[inline]
    fn compute_usable_end(page: *mut LlmpPage, map_size: usize) -> *const u8 {
        let usable_off = (map_size - EOP_MSG_SIZE) & !(LLMP_CFG_ALIGNNMENT - 1);
        unsafe { page.byte_add(usable_off).cast::<u8>().cast_const() }
    }

    #[inline]
    fn set_active_page(&mut self, page: *mut LlmpPage, map_size: usize, size_used: usize) {
        self.active_page = page;
        self.next_msg_ptr = unsafe { llmp_page_messages_mut_ptr(page).byte_add(size_used) };
        self.page_usable_end = Self::compute_usable_end(page, map_size);
    }

    #[inline]
    fn try_fit_alloc(&self, next_ptr: *mut LlmpMsg, len: usize) -> Option<(usize, usize)> {
        let avail = (self.page_usable_end as usize).saturating_sub(next_ptr as usize);
        if LLMP_CFG_ALIGNNMENT <= align_of::<LlmpMsg>() {
            if len > avail.saturating_sub(size_of::<LlmpMsg>()) {
                return None;
            }
            let buf_len_padded = llmp_pad_len(next_ptr as usize, len);
            Some((buf_len_padded, size_of::<LlmpMsg>() + buf_len_padded))
        } else {
            if len > avail {
                return None;
            }
            let buf_len_padded = llmp_pad_len(next_ptr as usize, len);
            let alloc_padded = size_of::<LlmpMsg>() + buf_len_padded;
            (alloc_padded <= avail).then_some((buf_len_padded, alloc_padded))
        }
    }

    #[inline]
    unsafe fn finish_publish(&mut self, mid: MsgIdInt, publish: PublishMode) {
        self.current_msg_id = mid;
        match publish {
            PublishMode::Deferred => {
                self.has_unflushed_batch = true;
            }
            PublishMode::Immediate => {
                unsafe {
                    (*self.active_page)
                        .current_msg_id
                        .store(mid, Ordering::Release);
                }
                self.has_unflushed_batch = false;
            }
        }
    }

    #[inline]
    #[expect(clippy::too_many_arguments)]
    unsafe fn commit_slot(
        &mut self,
        msg: *mut LlmpMsg,
        sender: ClientId,
        broker: BrokerId,
        tag: Tag,
        flags: Flags,
        buf_len: usize,
        buf_len_padded: usize,
        alloc_padded: usize,
        publish: PublishMode,
    ) {
        let mid = self.current_msg_id + 1;
        unsafe {
            (*msg).tag = tag;
            (*msg).sender = sender;
            (*msg).broker = broker;
            (*msg).flags = flags;
            (*msg).message_id = MessageId(mid);
            (*msg).buf_len = buf_len as u64;
            (*msg).buf_len_padded = buf_len_padded as u64;
            self.next_msg_ptr = msg.byte_add(alloc_padded);
            self.max_alloc_size = max(self.max_alloc_size, alloc_padded);
            self.last_msg_sent = msg;
            // Persist cursor header fields before the Release publish so crash/OOM recovery via
            // `on_existing_shmem` never restarts from a stale `size_used` offset.
            let page = self.active_page;
            (*page).size_used = self.size_used_bytes();
            (*page).max_alloc_size = self.max_alloc_size;
            self.finish_publish(mid, publish);
        }
    }

    #[inline]
    pub(crate) fn size_used_bytes(&self) -> usize {
        (self.next_msg_ptr as usize)
            .wrapping_sub(self.active_page as usize)
            .wrapping_sub(LLMP_PAGE_HEADER_LEN)
    }

    /// Persist sender-local `size_used` and `max_alloc_size` into the active page header.
    #[inline]
    pub(crate) fn sync_page_header(&self) {
        if !self.out_shmems.is_empty() {
            unsafe {
                let page = self.active_page;
                (*page).size_used = self.size_used_bytes();
                (*page).max_alloc_size = self.max_alloc_size;
            }
        }
    }

    #[cfg(all(test, feature = "std"))]
    pub(crate) fn sync_active_page_for_test(&mut self, size_used: usize) {
        let (page, map_size) = {
            let map = self.out_shmems.last().unwrap();
            (map.page, map.map_size)
        };
        self.active_page = page;
        self.next_msg_ptr =
            unsafe { llmp_page_messages_mut_ptr(page) }.wrapping_byte_add(size_used);
        self.page_usable_end = Self::compute_usable_end(page, map_size);
    }
}

impl<SHM, SP> LlmpSender<SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    fn from_parts(
        id: ClientId,
        shmem_provider: SP,
        first_map: LlmpSharedMap<SHM>,
        retention: RetentionState<SHM>,
        next_page_seq: u64,
        config: &SenderConfig,
    ) -> Self {
        let active_page = first_map.page;
        let map_size = first_map.map_size;
        let (size_used, current_msg_id, max_alloc_size) = unsafe {
            (
                (*active_page).size_used,
                (*active_page).current_msg_id.load(Ordering::Relaxed),
                (*active_page).max_alloc_size,
            )
        };
        let next_msg_ptr = unsafe { llmp_page_messages_mut_ptr(active_page).byte_add(size_used) };
        let page_usable_end = Self::compute_usable_end(active_page, map_size);
        Self {
            next_msg_ptr,
            page_usable_end,
            active_page,
            current_msg_id,
            max_alloc_size,
            last_msg_sent: ptr::null(),
            id,
            has_unflushed_batch: false,
            out_shmems: vec![first_map],
            retention,
            next_page_seq,
            initial_map_size: config.initial_map_size,
            max_pending_unread_pages: config.max_pending_unread_pages,
            slow_receiver_policy: config.slow_receiver_policy,
            handed_off: Cell::new(false),
            release_fn: SP::release_shmem,
            shmem_provider,
        }
    }

    /// Create a new [`LlmpSender`] using a given [`ShMemProvider`], `id`, and [`PageRetention`].
    pub fn new(shmem_provider: SP, id: ClientId, retention: PageRetention) -> Result<Self, Error> {
        Self::with_config(shmem_provider, id, SenderConfig::new(retention))
    }

    /// Create a new [`LlmpSender`] with explicit runtime [`SenderConfig`].
    pub fn with_config(
        mut shmem_provider: SP,
        id: ClientId,
        config: SenderConfig,
    ) -> Result<Self, Error> {
        enum RetentionPlan {
            KeepForever,
            PruneWhenDrained,
            #[cfg(feature = "std")]
            UnlinkAfter {
                policy: crate::UnlinkPolicy,
                channel_id: NonZeroU64,
            },
        }

        const MIN_PAGE_SIZE: usize =
            (LLMP_PAGE_HEADER_LEN + EOP_MSG_SIZE + LLMP_CFG_ALIGNNMENT).next_power_of_two();
        if config.initial_map_size < MIN_PAGE_SIZE {
            return Err(Error::illegal_argument(format!(
                "initial_map_size ({}) must be at least {MIN_PAGE_SIZE}",
                config.initial_map_size
            )));
        }
        let mut config = config;
        config.initial_map_size = config
            .initial_map_size
            .checked_next_power_of_two()
            .ok_or_else(|| Error::illegal_argument("initial_map_size overflowed usize"))?;

        #[cfg(feature = "llmp_debug")]
        log::info!(
            "PID: {:#?} Initializing LlmpSender {:#?} (map_size={})",
            std::process::id(),
            id,
            config.initial_map_size
        );
        let plan = match config.retention {
            PageRetention::KeepForever => RetentionPlan::KeepForever,
            PageRetention::PruneWhenDrained => RetentionPlan::PruneWhenDrained,
            #[cfg(feature = "std")]
            PageRetention::UnlinkAfter(policy) => {
                policy.validate()?;
                RetentionPlan::UnlinkAfter {
                    policy,
                    channel_id: generate_channel_id(),
                }
            }
        };
        let channel_id = match &plan {
            #[cfg(feature = "std")]
            RetentionPlan::UnlinkAfter { channel_id, .. } => Some(*channel_id),
            RetentionPlan::KeepForever | RetentionPlan::PruneWhenDrained => None,
        };
        let first_map = LlmpSharedMap::new_with_identity(
            id,
            channel_id,
            FIRST_PAGE_SEQ,
            shmem_provider.new_shmem(config.initial_map_size)?,
        );
        let (first_map, retention) = match plan {
            RetentionPlan::KeepForever => (first_map, RetentionState::KeepForever),
            RetentionPlan::PruneWhenDrained => (
                first_map,
                RetentionState::PruneWhenDrained {
                    unused_shmem_cache: Vec::new(),
                },
            ),
            #[cfg(feature = "std")]
            RetentionPlan::UnlinkAfter { policy, channel_id } => {
                let mut first_map = first_map;
                let initial_link =
                    LlmpPageLink::from_description(FIRST_PAGE_SEQ, first_map.description());
                let state = UnlinkSenderState::new(
                    &mut shmem_provider,
                    policy,
                    config.initial_map_size,
                    channel_id,
                    initial_link,
                )
                .inspect_err(|_| shmem_provider.release_shmem(&mut first_map.shmem))?;
                (first_map, RetentionState::UnlinkAfter(state))
            }
        };

        Ok(Self::from_parts(
            id,
            shmem_provider,
            first_map,
            retention,
            FIRST_PAGE_SEQ + 1,
            &config,
        ))
    }

    #[cfg(feature = "std")]
    fn from_broker_handshake<S: std::io::Read + std::io::Write>(
        shmem_provider: SP,
        mut handshake: crate::transport::BrokerHandshake<S>,
    ) -> Result<Self, Error> {
        let mut sender = Self::new(shmem_provider, ClientId(0), PageRetention::PruneWhenDrained)?;
        crate::transport::register_sender_over_stream(&mut handshake.stream, &mut sender)?;
        Ok(sender)
    }

    /// Connect to a broker on `port` and register a sender-only channel without mapping or
    /// joining the broker's broadcast page.
    #[cfg(feature = "std")]
    pub fn create_attach_to_tcp(shmem_provider: SP, port: u16) -> Result<Self, Error> {
        Self::from_broker_handshake(shmem_provider, crate::transport::tcp_connect_broker(port)?)
    }

    /// Connect to a broker over a Unix domain socket and register a sender-only channel.
    #[cfg(all(unix, feature = "std"))]
    pub fn create_attach_to_uds<P: AsRef<std::path::Path>>(
        shmem_provider: SP,
        path: P,
    ) -> Result<Self, Error> {
        Self::from_broker_handshake(
            shmem_provider,
            crate::transport::uds_connect_broker(path.as_ref())?,
        )
    }

    /// Reattach to a vacant `out_shmem` stored in env by a previous sender.
    #[cfg(feature = "std")]
    pub fn on_existing_from_env(mut shmem_provider: SP, env_name: &str) -> Result<Self, Error> {
        let msg_sent_offset = msg_offset_from_env(env_name)?;
        let client_id = Self::client_id_from_env(env_name)?;
        let existing = shmem_provider.existing_from_env(env_name)?;
        let mut ret = Self::on_existing_shmem(shmem_provider, existing, msg_sent_offset)?;
        if let Some(client_id) = client_id {
            ret.id = client_id;
        }
        #[cfg(feature = "llmp_debug")]
        log::info!(
            "PID: {:#?} Initializing LlmpSender from on_existing_from_env {:#?}",
            std::process::id(),
            ret.id
        );
        Ok(ret)
    }

    /// Reattach to a vacant `out_shmem`.
    /// It is essential that the receiver (or someone else) keeps a reference to this map;
    /// otherwise reattach may fail or return a fresh zeroed page.
    pub fn on_existing_shmem(
        mut shmem_provider: SP,
        current_out_shmem: SHM,
        last_msg_sent_offset: Option<u64>,
    ) -> Result<Self, Error> {
        #[cfg(feature = "std")]
        let current_out_shmem = match LlmpAnchorMap::try_open(current_out_shmem) {
            Ok(OpenedAnchor::Anchor(mut anchor)) => {
                shmem_provider.release_shmem(&mut anchor.shmem);
                return Err(Error::illegal_argument(
                    "Cannot attach LlmpSender to an LLMP anchor page",
                ));
            }
            Ok(OpenedAnchor::NotAnchor(shm)) => shm,
            Err(rejected) => return Err(rejected.release_into(&mut shmem_provider)),
        };
        let out_shmem =
            LlmpSharedMap::try_existing_matching(current_out_shmem, ExpectedPage::Unanchored)
                .map_err(|rejected| rejected.release_into(&mut shmem_provider))?;
        let expected_size_total = out_shmem.map_size - LLMP_PAGE_HEADER_LEN;
        let (size_used, client_id, page_seq) = unsafe {
            let page = out_shmem.page();
            (
                (*page).size_used,
                (*page).sender_id,
                (*page).page_seq.load_relaxed(),
            )
        };
        let next_page_seq = page_seq
            .checked_add(1)
            .ok_or_else(|| Error::illegal_state("LLMP sender page_seq overflow"))?;
        if size_used > expected_size_total || !size_used.is_multiple_of(align_of::<LlmpMsg>()) {
            let mut out_shmem = out_shmem;
            shmem_provider.release_shmem(&mut out_shmem.shmem);
            return Err(Error::illegal_state(format!(
                "Corrupted LLMP sender page size_used ({size_used} / {expected_size_total})"
            )));
        }
        let config = SenderConfig::new(PageRetention::PruneWhenDrained)
            .with_initial_map_size(out_shmem.map_size);
        let mut sender = Self::from_parts(
            client_id,
            shmem_provider,
            out_shmem,
            RetentionState::PruneWhenDrained {
                unused_shmem_cache: Vec::new(),
            },
            next_page_seq,
            &config,
        );
        if let Some(offset) = last_msg_sent_offset {
            sender.last_msg_sent = sender.out_shmems[0].msg_from_offset(offset)?;
        }

        #[cfg(feature = "llmp_debug")]
        log::info!(
            "PID: {:#?} Initializing LlmpSender from on_existing_shmem {:#?}",
            std::process::id(),
            client_id
        );
        Ok(sender)
    }

    /// Publish any deferred batched messages with a single `Ordering::Release` store.
    #[inline]
    pub fn flush(&mut self) {
        if self.has_unflushed_batch {
            unsafe {
                let page = self.active_page;
                (*page).size_used = self.size_used_bytes();
                (*page).max_alloc_size = self.max_alloc_size;
                (*page)
                    .current_msg_id
                    .store(self.current_msg_id, Ordering::Release);
            }
            self.has_unflushed_batch = false;
        }
    }

    /// Begin a batched send session whose messages share a single `Ordering::Release` publish.
    #[inline]
    pub fn batch(&mut self) -> SendBatch<'_, SHM, SP> {
        SendBatch { sender: self }
    }

    /// Reserve a zero-copy writable slice of `len` bytes directly in shared memory.
    #[inline]
    pub fn reserve(&mut self, len: usize) -> Result<SendGrant<'_, SHM, SP>, Error> {
        self.reserve_inner(len, PublishMode::Immediate)
    }

    #[inline]
    fn reserve_inner(
        &mut self,
        len: usize,
        publish: PublishMode,
    ) -> Result<SendGrant<'_, SHM, SP>, Error> {
        let msg = self.next_msg_ptr;
        if let Some((buf_len_padded, alloc_padded)) = self.try_fit_alloc(msg, len) {
            return Ok(SendGrant {
                sender: self,
                msg,
                capacity: len,
                buf_len_padded,
                alloc_padded,
                publish,
            });
        }

        self.reserve_eop_cold(len, publish)
    }

    #[cold]
    #[inline(never)]
    fn reserve_eop_cold(
        &mut self,
        len: usize,
        publish: PublishMode,
    ) -> Result<SendGrant<'_, SHM, SP>, Error> {
        if len > LLMP_MAX_ALLOC_BUF_LEN {
            return Err(err_msg_too_large(len));
        }
        let pending_alloc = size_of::<LlmpMsg>() + len + LLMP_CFG_ALIGNNMENT;
        unsafe {
            self.handle_out_eop(pending_alloc)?;
        }
        self.reserve_inner(len, publish)
    }

    /// Write a `repr(C)` control struct directly into shared memory using `write_unaligned`
    /// after zero-initializing the slot so recycled pages never retain uninitialized padding.
    #[cfg(feature = "std")]
    pub(crate) fn send_control_struct<T>(&mut self, tag: Tag, val: T) -> Result<(), Error> {
        let mut grant = self.reserve_inner(size_of::<T>(), PublishMode::Immediate)?;
        unsafe {
            let dst = grant.as_mut_ptr();
            ptr::write_bytes(dst, 0, size_of::<T>());
            dst.cast::<T>().write_unaligned(val);
            grant.commit_unchecked(size_of::<T>(), tag, LLMP_FLAG_INITIALIZED);
        }
        Ok(())
    }

    /// Write a message zero-copy directly into shared memory via closure `f`, which populates
    /// up to `max_len` bytes and returns the exact number of bytes written.
    #[inline]
    pub fn send_with<F>(
        &mut self,
        tag: Tag,
        flags: Flags,
        max_len: usize,
        f: F,
    ) -> Result<usize, Error>
    where
        F: FnOnce(&mut [u8]) -> Result<usize, Error>,
    {
        let mut grant = self.reserve(max_len)?;
        let written = f(grant.payload_mut())?;
        grant.commit_len(written, tag, flags)?;
        Ok(written)
    }

    /// Try to write directly into whatever contiguous spare capacity remains on the current page
    /// (zero-copy, without needing to know `max_len` up front).
    ///
    /// The closure `f` receives the contiguous spare payload buffer and returns:
    /// - `Ok(Some((written_len, final_flags)))` to commit immediately in place, or
    /// - `Ok(None)` if the spare capacity was insufficient (in which case caller handles rollover).
    #[inline]
    pub fn try_send_in_spare<F>(&mut self, tag: Tag, f: F) -> Result<Option<usize>, Error>
    where
        F: FnOnce(&mut [u8]) -> Result<Option<(usize, Flags)>, Error>,
    {
        self.try_send_in_spare_inner(tag, f, PublishMode::Immediate)
    }

    #[inline]
    fn spare_capacity(&self, msg_ptr: *mut LlmpMsg) -> (usize, usize) {
        let avail = (self.page_usable_end as usize).saturating_sub(msg_ptr as usize);
        let max_payload = if LLMP_CFG_ALIGNNMENT <= align_of::<LlmpMsg>() {
            avail.saturating_sub(size_of::<LlmpMsg>())
        } else {
            avail.saturating_sub(size_of::<LlmpMsg>() + LLMP_CFG_ALIGNNMENT - 1)
        };
        (avail, max_payload)
    }

    #[inline]
    fn try_send_in_spare_inner<F>(
        &mut self,
        tag: Tag,
        f: F,
        publish: PublishMode,
    ) -> Result<Option<usize>, Error>
    where
        F: FnOnce(&mut [u8]) -> Result<Option<(usize, Flags)>, Error>,
    {
        validate_user_tag(tag)?;
        let msg_ptr = self.next_msg_ptr;
        let (avail, max_payload) = self.spare_capacity(msg_ptr);
        if max_payload == 0 {
            return Ok(None);
        }

        let spare =
            unsafe { slice::from_raw_parts_mut(llmp_msg_buf_mut_ptr(msg_ptr), max_payload) };
        let Some((written, flags)) = f(spare)? else {
            return Ok(None);
        };
        if written > max_payload {
            return Err(err_spare_written_exceeds(written, max_payload));
        }

        let buf_len_padded = llmp_pad_len(msg_ptr as usize, written);
        let alloc_padded = size_of::<LlmpMsg>() + buf_len_padded;
        debug_assert!(alloc_padded <= avail);
        let sender_id = self.id;
        unsafe {
            self.commit_slot(
                msg_ptr,
                sender_id,
                BrokerId::LOCAL,
                tag,
                flags,
                written,
                buf_len_padded,
                alloc_padded,
                publish,
            );
        }
        Ok(Some(written))
    }

    /// Serialize `value` using `postcard` **directly into shared memory** with zero heap
    /// allocations and zero intermediate copies.
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn send_serialized<T: Serialize>(&mut self, tag: Tag, value: &T) -> Result<usize, Error> {
        self.send_serialized_with_flags(tag, LLMP_FLAG_INITIALIZED, value)
    }

    /// Serialize `value` with explicit `flags` directly into shared memory (zero-copy).
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn send_serialized_with_flags<T: Serialize>(
        &mut self,
        tag: Tag,
        flags: Flags,
        value: &T,
    ) -> Result<usize, Error> {
        self.send_serialized_inner(tag, flags, value, PublishMode::Immediate)
    }

    #[cfg(feature = "alloc")]
    #[inline]
    fn send_serialized_inner<T: Serialize>(
        &mut self,
        tag: Tag,
        flags: Flags,
        value: &T,
        publish: PublishMode,
    ) -> Result<usize, Error> {
        validate_user_tag(tag)?;
        let msg_ptr = self.next_msg_ptr;
        let (avail, max_payload) = self.spare_capacity(msg_ptr);
        if max_payload != 0 {
            let spare =
                unsafe { slice::from_raw_parts_mut(llmp_msg_buf_mut_ptr(msg_ptr), max_payload) };
            match postcard::to_slice(value, spare) {
                Ok(slice) => {
                    let written = slice.len();
                    let buf_len_padded = llmp_pad_len(msg_ptr as usize, written);
                    let alloc_padded = size_of::<LlmpMsg>() + buf_len_padded;
                    debug_assert!(alloc_padded <= avail);
                    let sender_id = self.id;
                    unsafe {
                        self.commit_slot(
                            msg_ptr,
                            sender_id,
                            BrokerId::LOCAL,
                            tag,
                            flags,
                            written,
                            buf_len_padded,
                            alloc_padded,
                            publish,
                        );
                    }
                    return Ok(written);
                }
                Err(postcard::Error::SerializeBufferFull) => {}
                Err(err) => return Err(err_postcard(err)),
            }
        }

        // Cold path: compute exact serialized size with zero heap allocations, roll over, and serialize directly.
        self.send_serialized_cold(tag, flags, value, publish)
    }

    #[cfg(feature = "alloc")]
    #[cold]
    #[inline(never)]
    fn send_serialized_cold<T: Serialize>(
        &mut self,
        tag: Tag,
        flags: Flags,
        value: &T,
        publish: PublishMode,
    ) -> Result<usize, Error> {
        let exact_len = postcard::serialize_with_flavor(value, SizeCounter(0))?;
        let mut grant = self.reserve_inner(exact_len, publish)?;
        let written = postcard::to_slice(value, &mut grant)?.len();
        grant.commit_len(written, tag, flags)?;
        Ok(written)
    }

    /// Prune old pages that all receivers have left under [`PageRetention::PruneWhenDrained`].
    pub(crate) unsafe fn prune_old_pages(&mut self) -> Result<(), Error> {
        unsafe {
            let count_prunable = |old_pages: &[LlmpSharedMap<SHM>]| -> usize {
                let mut unmap_until_excl = 0;
                for map in old_pages {
                    let page = map.page();
                    let left = (*page).receivers_left_count.load(Ordering::Acquire);
                    if left == 0 {
                        break;
                    }
                    let joined = (*page).receivers_joined_count.load(Ordering::Acquire);
                    debug_assert!(
                        left <= joined,
                        "LLMP page has more leaves ({left}) than joins ({joined})"
                    );
                    if joined != left {
                        break;
                    }
                    unmap_until_excl += 1;
                }
                unmap_until_excl
            };

            let old_pages = self.out_shmems.split_last().unwrap().1;
            #[cfg(feature = "std")]
            let mut unmap_until_excl = count_prunable(old_pages);
            #[cfg(not(feature = "std"))]
            let unmap_until_excl = count_prunable(old_pages);

            if unmap_until_excl == 0
                && old_pages
                    .iter()
                    .filter(|map| (*map.page()).receivers_joined_count.load(Ordering::Acquire) == 0)
                    .count()
                    >= self.max_pending_unread_pages
            {
                match self.slow_receiver_policy {
                    #[cfg(feature = "std")]
                    SlowReceiverPolicy::Wait(timeout) => {
                        let deadline = std::time::Instant::now() + timeout;
                        let mut backoff = Backoff::new();
                        loop {
                            unmap_until_excl =
                                count_prunable(self.out_shmems.split_last().unwrap().1);
                            if unmap_until_excl > 0 {
                                break;
                            }
                            if std::time::Instant::now() >= deadline {
                                return Err(Error::illegal_state(
                                    "LLMP receiver did not drain pending pages before timeout",
                                ));
                            }
                            backoff.snooze();
                        }
                    }
                    SlowReceiverPolicy::ReturnError => {
                        return Err(Error::illegal_state(
                            "LLMP receiver could not process sent pages in time (max_pending_unread_pages exceeded)",
                        ));
                    }
                    SlowReceiverPolicy::Panic => {
                        let msg = self.next_msg_ptr;
                        if let Some((buf_len_padded, alloc_padded)) = self.try_fit_alloc(msg, 0) {
                            let sender_id = self.id;
                            self.commit_slot(
                                msg,
                                sender_id,
                                BrokerId::LOCAL,
                                LLMP_SLOW_RECEIVER_PANIC,
                                LLMP_FLAG_INITIALIZED,
                                0,
                                buf_len_padded,
                                alloc_padded,
                                PublishMode::Immediate,
                            );
                        }
                        panic!(
                            "The receiver/broker could not process our sent llmp messages in time. Either we're sending too many messages too fast, the broker got stuck, or it crashed. Giving up."
                        );
                    }
                }
            }

            let RetentionState::PruneWhenDrained { unused_shmem_cache } = &mut self.retention
            else {
                return Ok(());
            };
            unused_shmem_cache.reserve(unmap_until_excl);
            for mut map in self.out_shmems.drain(..unmap_until_excl) {
                let page = map.page_mut();
                assert!(
                    (*page).magic.load_acquire() == PAGE_INITIALIZED_MAGIC,
                    "LLMP: Tried to free uninitialized shared map at addr {:#}!",
                    page as usize
                );
                (*page).magic.store_clear_release(PAGE_DEINITIALIZED_MAGIC);

                #[cfg(feature = "llmp_debug")]
                log::debug!("Moving unused map to cache: {map:?} {:x?}", map.page());
                unused_shmem_cache.push(map);
            }
            Ok(())
        }
    }

    /// Unlink and drop sealed pages eligible for eviction under [`PageRetention::UnlinkAfter`].
    #[cfg(feature = "std")]
    #[inline]
    pub fn prune_expired_pages(&mut self) -> usize {
        let RetentionState::UnlinkAfter(state) = &mut self.retention else {
            return 0;
        };
        if self.out_shmems.len().saturating_sub(1) <= state.policy.min_retained_pages {
            return 0;
        }
        state.prune_expired(
            &mut self.shmem_provider,
            &mut self.out_shmems,
            None,
            PruneTiming::Current,
        )
    }

    /// Grab an unused `LlmpSharedMap` from `unused_shmem_cache` or allocate a new map.
    pub(crate) unsafe fn new_or_unused_shmem(
        &mut self,
        sender_id: ClientId,
        page_seq: u64,
        next_min_shmem_size: usize,
    ) -> Result<LlmpSharedMap<SHM>, Error> {
        unsafe {
            if let RetentionState::PruneWhenDrained { unused_shmem_cache } = &mut self.retention {
                // Prefer the most recently retired (LIFO / cache-warmest) page that all receivers have left.
                while let Some(pos) = unused_shmem_cache.iter().rposition(|cached_shmem| {
                    let page = cached_shmem.page();
                    let left = (*page).receivers_left_count.load(Ordering::Acquire);
                    let joined = (*page).receivers_joined_count.load(Ordering::Acquire);
                    debug_assert!(joined >= left);
                    left != 0 && joined == left
                }) {
                    let mut cached_shmem = unused_shmem_cache.swap_remove(pos);
                    if cached_shmem.map_size < next_min_shmem_size {
                        #[cfg(feature = "llmp_debug")]
                        log::info!("Dropping too small shmem {cached_shmem:?}");
                        self.shmem_provider.release_shmem(&mut cached_shmem.shmem);
                        continue;
                    }
                    #[cfg(feature = "llmp_debug")]
                    log::info!("Returning cached shmem {cached_shmem:?}");
                    cached_shmem.page = llmp_page_init(
                        &mut cached_shmem.shmem,
                        sender_id,
                        None,
                        page_seq,
                        PageInitMode::Fresh,
                    );
                    return Ok(cached_shmem);
                }
            }

            Ok(LlmpSharedMap::new_with_identity(
                sender_id,
                None,
                page_seq,
                self.shmem_provider.new_shmem(next_min_shmem_size)?,
            ))
        }
    }

    /// Roll over to a new shared-memory page and link it via an EOP message on the old page.
    #[cold]
    #[inline(never)]
    pub(crate) unsafe fn handle_out_eop(&mut self, pending_alloc: usize) -> Result<(), Error> {
        unsafe {
            // Ensure any batched writes on the old page are synced and published before EOP.
            self.sync_page_header();

            #[cfg(all(feature = "llmp_debug", feature = "std"))]
            {
                #[cfg(debug_assertions)]
                let bt = Backtrace::capture();
                #[cfg(not(debug_assertions))]
                let bt = "<n/a (release)>";
                let shm = self.out_shmems.last().unwrap();
                log::info!(
                    "LLMP_DEBUG: End of page reached for map {} with len {}, sending EOP, bt: {:?}",
                    shm.id,
                    shm.map_size,
                    bt
                );
            }

            let new_page_seq = self.next_page_seq;
            let after_page_seq = new_page_seq
                .checked_add(1)
                .ok_or_else(|| Error::illegal_state("LLMP sender exhausted u64 page_seq"))?;

            let old_map = self.out_shmems.last().unwrap().page();
            let old_max_alloc = self.max_alloc_size;
            let old_sender_id = (*old_map).sender_id;
            let initial_map_size = self.initial_map_size;

            #[cfg(feature = "std")]
            let mut sealed_at_now = None;
            let mut new_map_shmem = match &mut self.retention {
                #[cfg(feature = "std")]
                RetentionState::UnlinkAfter(state) => {
                    let now = std::time::Instant::now();
                    sealed_at_now = Some(now);
                    let evicted = state.prune_expired(
                        &mut self.shmem_provider,
                        &mut self.out_shmems,
                        Some(now),
                        PruneTiming::BeforeSeal,
                    );
                    if evicted > 0 {
                        log::debug!("LLMP unlinked {evicted} expired page(s) before EOP");
                    }
                    let next_min_shmem_size = next_shmem_size(pending_alloc, initial_map_size);
                    #[cfg(feature = "llmp_debug")]
                    log::info!("Next min ShMem Size {next_min_shmem_size}");
                    state.take_or_alloc(
                        &mut self.shmem_provider,
                        old_sender_id,
                        new_page_seq,
                        next_min_shmem_size,
                    )?
                }
                RetentionState::PruneWhenDrained { .. } => {
                    #[cfg(feature = "llmp_debug")]
                    log::debug!("LLMP DEBUG: pruning old pages");
                    self.prune_old_pages()?;
                    // Size from pending_alloc (floored at initial_map_size) so a single oversized
                    // message does not permanently latch huge page sizes.
                    let next_min_shmem_size = next_shmem_size(pending_alloc, initial_map_size);
                    #[cfg(feature = "llmp_debug")]
                    log::info!("Next min ShMem Size {next_min_shmem_size}");
                    self.new_or_unused_shmem(old_sender_id, new_page_seq, next_min_shmem_size)?
                }
                RetentionState::KeepForever => {
                    let next_min_shmem_size =
                        next_shmem_size(max(old_max_alloc, pending_alloc), initial_map_size);
                    #[cfg(feature = "llmp_debug")]
                    log::info!("Next min ShMem Size {next_min_shmem_size}");
                    let mut map =
                        self.new_or_unused_shmem(old_sender_id, new_page_seq, next_min_shmem_size)?;
                    (*map.page_mut()).max_alloc_size = old_max_alloc;
                    map
                }
            };
            #[cfg(feature = "llmp_debug")]
            {
                let new_map = new_map_shmem.page_mut();
                log::info!("got new map at: {new_map:?}, max alloc: {old_max_alloc:?}");
            }

            let out = self
                .alloc_eop()
                .inspect_err(|_| self.shmem_provider.release_shmem(&mut new_map_shmem.shmem))?;

            let eop_dst = llmp_msg_buf_mut_ptr(out);
            ptr::write_bytes(eop_dst, 0, size_of::<LlmpPageLink>());
            eop_dst
                .cast::<LlmpPageLink>()
                .write_unaligned(LlmpPageLink::from_description(
                    new_page_seq,
                    new_map_shmem.description(),
                ));

            // Always publish EOP immediately with Release so receivers advance.
            let mid = self.current_msg_id + 1;
            (*out).sender = self.id;
            (*out).message_id = MessageId(mid);
            self.last_msg_sent = out;
            self.finish_publish(mid, PublishMode::Immediate);
            self.sync_page_header();

            let new_active_page = new_map_shmem.page;
            let new_map_size = new_map_shmem.map_size;
            self.out_shmems.push(new_map_shmem);
            self.set_active_page(new_active_page, new_map_size, 0);
            self.next_page_seq = after_page_seq;
            self.last_msg_sent = ptr::null();
            self.current_msg_id = 0;
            self.max_alloc_size = if matches!(self.retention, RetentionState::KeepForever) {
                old_max_alloc
            } else {
                0
            };
            self.has_unflushed_batch = false;
            self.handed_off.set(false);

            #[cfg(feature = "std")]
            if let (RetentionState::UnlinkAfter(state), Some(now)) =
                (&mut self.retention, sealed_at_now)
            {
                state.sealed_at.push(now);
                let evicted = state.prune_expired(
                    &mut self.shmem_provider,
                    &mut self.out_shmems,
                    Some(now),
                    PruneTiming::Current,
                );
                if evicted > 0 {
                    log::debug!("LLMP unlinked {evicted} expired page(s) after EOP");
                }
            }

            Ok(())
        }
    }

    /// Allocates a message of the given size, tags it, and sends it off.
    #[inline]
    pub fn send_buf(&mut self, tag: Tag, buf: &[u8]) -> Result<(), Error> {
        self.send_buf_inner(tag, LLMP_FLAG_INITIALIZED, buf, PublishMode::Immediate)
    }

    /// Send a `buf` with the given `flags`.
    #[inline]
    pub fn send_buf_with_flags(&mut self, tag: Tag, flags: Flags, buf: &[u8]) -> Result<(), Error> {
        self.send_buf_inner(tag, flags, buf, PublishMode::Immediate)
    }

    #[inline]
    pub(crate) fn send_buf_inner(
        &mut self,
        tag: Tag,
        flags: Flags,
        buf: &[u8],
        publish: PublishMode,
    ) -> Result<(), Error> {
        validate_user_tag(tag)?;
        self.write_msg_fast(self.id, BrokerId::LOCAL, tag, flags, buf, publish)
    }

    /// Forward an already-validated message preserving original sender and broker IDs.
    /// Used by the broker's batched forwarding fast path.
    #[inline]
    pub(crate) fn forward_buf_inner(
        &mut self,
        sender: ClientId,
        broker: BrokerId,
        tag: Tag,
        flags: Flags,
        payload: &[u8],
        publish: PublishMode,
    ) -> Result<(), Error> {
        self.write_msg_fast(sender, broker, tag, flags, payload, publish)
    }

    /// Single-pass zero-overhead message write + publish (or deferred batch commit).
    /// Uses direct pointer-bump allocation (`next_msg_ptr`..`page_usable_end`) with zero Vec
    /// indirection and outlines max-size / EOP rollover checks to `write_msg_eop_cold`.
    #[inline]
    fn write_msg_fast(
        &mut self,
        sender: ClientId,
        broker: BrokerId,
        tag: Tag,
        flags: Flags,
        payload: &[u8],
        publish: PublishMode,
    ) -> Result<(), Error> {
        let buf_len = payload.len();
        let msg = self.next_msg_ptr;
        if let Some((buf_len_padded, alloc_padded)) = self.try_fit_alloc(msg, buf_len) {
            unsafe {
                if buf_len != 0 {
                    payload
                        .as_ptr()
                        .copy_to_nonoverlapping(llmp_msg_buf_mut_ptr(msg), buf_len);
                }
                self.commit_slot(
                    msg,
                    sender,
                    broker,
                    tag,
                    flags,
                    buf_len,
                    buf_len_padded,
                    alloc_padded,
                    publish,
                );
            }
            #[cfg(feature = "llmp_debug")]
            log::debug!(
                "[{} - {:p}] Send message with id {}",
                self.id.0,
                ptr::from_ref(self),
                self.current_msg_id
            );
            return Ok(());
        }

        self.write_msg_eop_cold(sender, broker, tag, flags, payload, publish)
    }

    #[cold]
    #[inline(never)]
    fn write_msg_eop_cold(
        &mut self,
        sender: ClientId,
        broker: BrokerId,
        tag: Tag,
        flags: Flags,
        payload: &[u8],
        publish: PublishMode,
    ) -> Result<(), Error> {
        let buf_len = payload.len();
        if buf_len > LLMP_MAX_ALLOC_BUF_LEN {
            return Err(err_msg_too_large(buf_len));
        }
        let pending_alloc = size_of::<LlmpMsg>() + buf_len + LLMP_CFG_ALIGNNMENT;
        unsafe {
            self.handle_out_eop(pending_alloc)?;
        }
        self.write_msg_fast(sender, broker, tag, flags, payload, publish)
    }

    /// Create this sender on an existing map from the given description acquired with [`Self::describe`].
    pub fn on_existing_from_description(
        mut shmem_provider: SP,
        description: &LlmpDescription,
    ) -> Result<Self, Error> {
        let existing = shmem_provider.shmem_from_description(description.shmem)?;
        Self::on_existing_shmem(shmem_provider, existing, description.last_message_offset)
    }

    /// Send information that this client is exiting.
    /// We are no longer allowed to send anything afterwards.
    pub fn send_exiting(&mut self) -> Result<(), Error> {
        self.flush();
        self.handed_off.set(false);
        self.send_buf(LLMP_TAG_EXITING, &[])
    }
}

impl<SHM, SP> LlmpSender<SHM, SP>
where
    SHM: ShMem,
{
    /// ID of this sender.
    #[inline]
    #[must_use]
    pub fn id(&self) -> ClientId {
        self.id
    }

    /// Set the ID of this sender.
    #[inline]
    pub fn set_id(&mut self, id: ClientId) {
        self.id = id;
    }

    /// Description of the entry-point shared map that new receivers should attach to.
    #[must_use]
    pub fn initial_shmem_description(&self) -> ShMemDescription {
        #[cfg(feature = "std")]
        if let RetentionState::UnlinkAfter(state) = &self.retention {
            return state.anchor.description();
        }
        self.out_shmems.first().unwrap().description()
    }

    /// Completely reset the current sender map.
    ///
    /// # Panics
    /// Panics if called on a `PageRetention::UnlinkAfter` sender.
    ///
    /// # Safety
    /// Only safe if all connected LLMP parties restart from offset 0.
    pub unsafe fn reset(&mut self) {
        #[cfg(feature = "std")]
        assert!(
            !matches!(self.retention, RetentionState::UnlinkAfter(_)),
            "LlmpSender::reset is not supported for PageRetention::UnlinkAfter"
        );
        unsafe {
            let current_out_shmem = self.out_shmems.last_mut().unwrap();
            let page_seq = (*current_out_shmem.page()).page_seq.load_relaxed();
            current_out_shmem.page = llmp_page_init(
                &mut current_out_shmem.shmem,
                self.id,
                None,
                page_seq,
                PageInitMode::Reinit,
            );
            let (page, map_size) = (current_out_shmem.page, current_out_shmem.map_size);
            self.set_active_page(page, map_size, 0);
            self.last_msg_sent = ptr::null();
            self.current_msg_id = 0;
            self.max_alloc_size = 0;
            self.has_unflushed_batch = false;
            self.handed_off.set(false);
        }
    }

    #[cfg(feature = "std")]
    #[inline]
    fn client_id_from_env(env_name: &str) -> Result<Option<ClientId>, Error> {
        let client_id_str = env::var(format!("{env_name}_CLIENT_ID"))?;
        Ok(if client_id_str == NULL_ENV_STR {
            None
        } else {
            Some(ClientId(client_id_str.parse()?))
        })
    }

    #[cfg(feature = "std")]
    fn client_id_to_env(env_name: &str, id: ClientId) {
        unsafe { env::set_var(format!("{env_name}_CLIENT_ID"), format!("{}", id.0)) };
    }

    /// Store the info for this sender to env so a new client can reattach via [`Self::on_existing_from_env`].
    ///
    /// # Safety
    /// Writes to env variables and may only be done single-threaded.
    #[cfg(feature = "std")]
    pub unsafe fn to_env(&self, env_name: &str) -> Result<(), Error> {
        if matches!(self.retention, RetentionState::UnlinkAfter(_)) {
            return Err(Error::illegal_state(
                "Cannot export an UnlinkAfter LlmpSender to env for restart",
            ));
        }
        if self.has_unflushed_batch {
            return Err(Error::illegal_state("Call flush() before to_env()"));
        }
        unsafe {
            self.sync_page_header();
            let current_out_shmem = self.out_shmems.last().unwrap();
            current_out_shmem.write_to_env(env_name);
            Self::client_id_to_env(env_name, self.id);
            current_out_shmem.msg_to_env(self.last_msg_sent, env_name)?;
        }
        self.handed_off.set(true);
        Ok(())
    }

    /// Waits for this sender's current page to be safe to unmap.
    pub fn await_safe_to_unmap_blocking(&self) {
        #[cfg(feature = "std")]
        let mut ctr = 0_u16;
        let mut backoff = Backoff::new();
        loop {
            if self.safe_to_unmap() {
                return;
            }
            backoff.snooze();
            #[cfg(feature = "std")]
            {
                ctr = ctr.wrapping_add(1);
                if ctr == 0 {
                    log::info!("Awaiting safe_to_unmap_blocking");
                }
            }
        }
    }

    /// Returns whether this sender's current page is safe to unmap.
    #[inline]
    pub fn safe_to_unmap(&self) -> bool {
        #[cfg(feature = "std")]
        if matches!(self.retention, RetentionState::UnlinkAfter(_)) {
            return true;
        }
        let current_out_shmem = self.out_shmems.last().unwrap();
        unsafe {
            (*current_out_shmem.page())
                .receivers_joined_count
                .load(Ordering::Acquire)
                >= 1
        }
    }

    /// For debug purposes: mark safe to unmap even though it might not have been read yet.
    ///
    /// # Safety
    /// The page may be unmapped before any receiver reads it.
    pub unsafe fn mark_safe_to_unmap(&mut self) {
        unsafe {
            let page = self.out_shmems.last_mut().unwrap().page_mut();
            LlmpPage::receiver_joined(page);
            LlmpPage::receiver_left(page);
        }
    }

    /// Internal: special allocation function for `EOP` messages only.
    pub(crate) unsafe fn alloc_eop(&mut self) -> Result<*mut LlmpMsg, Error> {
        unsafe {
            let size_used = self.size_used_bytes();
            let map = self.out_shmems.last_mut().unwrap();
            let size_total = map.map_size - LLMP_PAGE_HEADER_LEN;
            let page = map.page_mut();
            let last_msg = self.last_msg_sent;
            assert!(
                size_used.is_multiple_of(align_of::<LlmpMsg>())
                    && size_used.saturating_add(EOP_MSG_SIZE) <= size_total,
                "PROGRAM ABORT : BUG: EOP does not fit or size_used misaligned! page {page:?}, size_used {size_used}, size_total {size_total}"
            );

            let ret: *mut LlmpMsg = if last_msg.is_null() {
                llmp_page_messages_mut_ptr(page).byte_add(size_used)
            } else {
                llmp_next_msg_ptr_checked(map, last_msg, EOP_MSG_SIZE)?
            };

            let eop_len = size_of::<LlmpPageLink>() as u64;
            (*ret).buf_len = eop_len;
            (*ret).buf_len_padded = eop_len;
            let next_id = MessageId(self.current_msg_id + 1);
            (*ret).broker = BrokerId::LOCAL;
            (*ret).flags = LLMP_FLAG_INITIALIZED;
            (*ret).message_id = next_id;
            (*ret).tag = LLMP_TAG_END_OF_PAGE;
            self.next_msg_ptr = llmp_page_messages_mut_ptr(page).byte_add(size_used + EOP_MSG_SIZE);
            Ok(ret)
        }
    }

    /// Describe this [`LlmpSender`] in a way that it can be restored later.
    pub fn describe(&self) -> Result<LlmpDescription, Error> {
        #[cfg(feature = "std")]
        if matches!(self.retention, RetentionState::UnlinkAfter(_)) {
            return Err(Error::illegal_state(
                "Cannot describe an UnlinkAfter LlmpSender for restart",
            ));
        }
        if self.has_unflushed_batch {
            return Err(Error::illegal_state("Call flush() before describe()"));
        }
        // Sync sender-local cursor fields into page header for `on_existing_shmem`.
        self.sync_page_header();
        let map = self.out_shmems.last().unwrap();
        let last_message_offset = if self.last_msg_sent.is_null() {
            None
        } else {
            Some(unsafe { map.msg_to_offset(self.last_msg_sent) }?)
        };
        self.handed_off.set(true);
        Ok(LlmpDescription {
            shmem: map.description(),
            last_message_offset,
            #[cfg(feature = "std")]
            anchor: None,
        })
    }
}
