//! Lock-free shared-memory sender with safe zero-copy reservations and direct serialization.

use alloc::{vec, vec::Vec};
#[cfg(feature = "std")]
use core::num::NonZeroU64;
use core::{
    cmp::{Reverse, max},
    fmt::Debug,
    mem::size_of,
    num::NonZeroUsize,
    ops::{Deref, DerefMut},
    ptr, slice,
    sync::atomic::Ordering,
};
#[cfg(all(debug_assertions, feature = "llmp_debug", feature = "std"))]
use std::backtrace::Backtrace;
#[cfg(feature = "std")]
use std::env;

use libafl_core::{ClientId, Error, format};
#[cfg(feature = "alloc")]
use serde::Serialize;
use shmem_providers::{ShMem, ShMemDescription, ShMemId, ShMemProvider};

use crate::{
    Backoff, BrokerId, EOP_MSG_SIZE, ExpectedPage, FIRST_PAGE_SEQ, Flags, LLMP_CFG_ALIGNNMENT,
    LLMP_CFG_INITIAL_MAP_SIZE, LLMP_CFG_MAX_PENDING_UNREAD_PAGES, LLMP_FLAG_INITIALIZED,
    LLMP_MAX_ALLOC_BUF_LEN, LLMP_PAGE_HEADER_LEN, LLMP_SLOW_RECEIVER_PANIC, LLMP_TAG_END_OF_PAGE,
    LLMP_TAG_EXITING, LlmpDescription, LlmpMsg, LlmpPage, LlmpPageLink, LlmpSharedMap,
    MAX_CACHED_PAGES, MAX_MAP_SIZE, MIN_PAGE_SIZE, MessageId, MsgIdInt, PAGE_DEINITIALIZED_MAGIC,
    PAGE_INITIALIZED_MAGIC, PAGE_PARKED_MAGIC, PageInitMode, PageRetention, PageReuse, Tag,
    is_recyclable_page_size, llmp_msg_buf_mut_ptr, llmp_pad_len, llmp_page_init,
    llmp_page_messages_mut_ptr, next_shmem_size, reuse_pool_budget,
};
#[cfg(feature = "std")]
use crate::{
    NULL_ENV_STR, UnlinkPolicy,
    anchor::{LlmpAnchorMap, OpenedAnchor, PruneTiming, UnlinkSenderState, generate_channel_id},
    msg_offset_from_env,
    transport::{register_sender_over_tcp, tcp_connect_broker},
};

/// Per-policy runtime state owned by [`LlmpSender`].
#[derive(Debug)]
pub(crate) enum RetentionState<SHM> {
    KeepForever,
    /// Bounded cache of drained pages (standard-size, plus oversized pages within the byte
    /// budget) kept for reuse so the OS does not have to zero and tear down pages on every
    /// rollover.
    PruneWhenDrained {
        unused_shmem_cache: Vec<LlmpSharedMap<SHM>>,
    },
    #[cfg(feature = "std")]
    UnlinkAfter(UnlinkSenderState<SHM>),
}

/// Validated cursor snapshot copied once from a page header (or zeroed for a fresh page).
#[derive(Debug, Copy, Clone)]
struct PageCursor {
    size_used: usize,
    current_msg_id: MsgIdInt,
    max_alloc_size: usize,
}

/// Where the previous sender of a page stopped.
struct PageEnd {
    cursor: PageCursor,
    next_page_seq: u64,
    /// The page that messages continue on, if this one is full.
    next_page: Option<LlmpPageLink>,
}

/// Finds the end of the published messages.
///
/// This walks the messages because the sender may have been killed after it stored `size_used`, but
/// before it published the message.
///
/// # Safety
/// `map` has to contain a valid page that no sender writes to.
unsafe fn read_page_end<SHM: ShMem>(map: &mut LlmpSharedMap<SHM>) -> Result<PageEnd, Error> {
    let size_total = map.map_size - LLMP_PAGE_HEADER_LEN;
    // # Safety
    // The offset of each message is checked before it is read.
    unsafe {
        let page = map.page_mut();
        let current_msg_id = (*page).current_msg_id.load(Ordering::Acquire);
        let size_used = (*page).size_used;
        let next_page_seq = (*page)
            .page_seq
            .load_relaxed()
            .checked_add(1)
            .ok_or_else(|| Error::illegal_state("LLMP sender page_seq overflow"))?;
        let corrupted = || {
            Error::illegal_state(format!(
                "Corrupted LLMP sender page ({size_used} / {size_total} bytes, {current_msg_id} messages)"
            ))
        };
        if size_used > size_total {
            return Err(corrupted());
        }

        let mut offset = 0_usize;
        let mut next_page = None;
        for id in 1..=current_msg_id {
            let payload = offset + size_of::<LlmpMsg>();
            if payload > size_used {
                return Err(corrupted());
            }
            let msg = llmp_page_messages_mut_ptr(page).byte_add(offset);
            let end = usize::try_from((*msg).buf_len_padded)
                .ok()
                .and_then(|len| payload.checked_add(len))
                .filter(|end| *end <= size_used && end.is_multiple_of(align_of::<LlmpMsg>()));
            let (Some(end), true) = (end, (*msg).message_id == MessageId(id)) else {
                return Err(corrupted());
            };
            if (*msg).tag == LLMP_TAG_END_OF_PAGE {
                if end - payload != size_of::<LlmpPageLink>() || id != current_msg_id {
                    return Err(corrupted());
                }
                next_page = Some(
                    llmp_msg_buf_mut_ptr(msg)
                        .cast::<LlmpPageLink>()
                        .read_unaligned(),
                );
            }
            offset = end;
        }
        Ok(PageEnd {
            cursor: PageCursor {
                size_used: offset,
                current_msg_id,
                max_alloc_size: (*page).max_alloc_size,
            },
            next_page_seq,
            next_page,
        })
    }
}

#[cold]
#[inline(never)]
fn err_reserved_tag(tag: Tag) -> Error {
    Error::illegal_argument(format!("Reserved tag supplied to send ({tag:?})"))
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
fn err_alloc_after_eop(buf_len: usize) -> Error {
    Error::illegal_state(format!(
        "Error allocating {buf_len} bytes on a freshly rolled-over LLMP page"
    ))
}

#[cfg(feature = "alloc")]
#[cold]
#[inline(never)]
fn err_postcard(err: postcard::Error) -> Error {
    Error::from(err)
}

/// Controls whether a committed message is release-published immediately or deferred
/// until [`LlmpSender::flush`], [`Drop`], or page rollover.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum PublishMode {
    Immediate,
    /// Defer publishing until [`LlmpSender::flush`], [`Drop`], or page rollover.
    Deferred,
}

/// Validate that a caller-supplied tag does not collide with reserved LLMP internal tags.
#[inline]
fn validate_user_tag(tag: Tag) -> Result<(), Error> {
    if tag.is_reserved_internal() {
        return Err(err_reserved_tag(tag));
    }
    Ok(())
}

/// Sending end on a unidirectional shared-memory channel.
#[derive(Debug)]
pub struct LlmpSender<SHM, SP> {
    /// Cached write cursor pointing to the next message slot on the active page.
    pub(crate) next_msg_ptr: *mut LlmpMsg,
    /// Cached exclusive end of usable payload space, aligned down to `LLMP_CFG_ALIGNNMENT`.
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
    /// True if there are committed messages whose `current_msg_id` (and `size_used`/`max_alloc_size`)
    /// have not yet been release-published.
    pub(crate) has_unflushed_batch: bool,
    /// Active page (last element) plus any retained sealed pages.
    pub(crate) out_shmems: Vec<LlmpSharedMap<SHM>>,
    /// Policy and associated state controlling how sealed pages are retained, recycled, or unlinked.
    pub(crate) retention: RetentionState<SHM>,
    /// Sequence number assigned to the next allocated data page.
    pub(crate) next_page_seq: u64,
    /// Standard power-of-two map size for new pages; only pages of this exact size are recycled.
    pub(crate) initial_map_size: usize,
    /// Set when the current active page was exported via `to_env` or [`Self::describe`] for restart.
    pub(crate) handed_off: bool,
    /// Type-erased `SP::release_shmem` hook so [`Drop`] needs no trait bounds on `LlmpSender`.
    pub(crate) release_fn: fn(&mut SP, &mut SHM),
    /// Type-erased `SHM::release_ownership` hook so [`Drop`] can disown handed-off mappings.
    pub(crate) release_ownership_fn: fn(&mut SHM),
    /// The sharedmem provider used to allocate new pages on rollover.
    pub(crate) shmem_provider: SP,
}

impl<SHM, SP> Drop for LlmpSender<SHM, SP> {
    fn drop(&mut self) {
        // Persist cursor fields and publish any pending deferred messages before releasing/dropping.
        self.flush();
        // Release active/sealed data pages before retention metadata so an anchor outlives them.
        let released = self.released_out_shmem_count();
        for mut map in self.out_shmems.drain(..released) {
            (self.release_fn)(&mut self.shmem_provider, &mut map.shmem);
        }
        for map in &mut self.out_shmems {
            (self.release_ownership_fn)(&mut map.shmem);
        }
        match &mut self.retention {
            RetentionState::KeepForever => {}
            RetentionState::PruneWhenDrained { unused_shmem_cache } => {
                for mut map in unused_shmem_cache.drain(..) {
                    // # Safety
                    // Each parked entry owns a live, drained `LlmpPage` mapping until `release_fn`
                    // runs below, and `magic` is atomic. Mark it permanently deinitialized so a
                    // receiver still holding the mapping (e.g. across a sender restart) evicts it
                    // on its next EOP.
                    unsafe {
                        (*map.page)
                            .magic
                            .store_clear_release(PAGE_DEINITIALIZED_MAGIC);
                    }
                    (self.release_fn)(&mut self.shmem_provider, &mut map.shmem);
                }
            }
            #[cfg(feature = "std")]
            RetentionState::UnlinkAfter(state) => {
                debug_assert!(!self.handed_off);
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
/// Dereferences to the reserved `[u8]` payload (guard semantics, like [`Vec`] or a
/// `MutexGuard`): write into it directly, optionally [`truncate`](Self::truncate) it to the bytes
/// actually produced, and publish it with [`commit`](Self::commit) or
/// [`commit_with_flags`](Self::commit_with_flags). The slice is initialized but **not** zeroed: it
/// may contain stale bytes from recycled pages or previously discarded reservations, so overwrite
/// every byte you intend to commit.
///
/// Dropping (or forgetting) a `SendGrant` without committing discards the reservation without
/// advancing the message cursor; note, however, that [`LlmpSender::reserve`] may already have
/// rolled over to a new page (and flushed the previous page) to acquire the slot.
#[must_use = "a SendGrant is discarded unless committed"]
pub struct SendGrant<'a, SHM, SP> {
    sender: &'a mut LlmpSender<SHM, SP>,
    msg: *mut LlmpMsg,
    len: usize,
}

impl<SHM, SP> Debug for SendGrant<'_, SHM, SP> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SendGrant")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl<SHM, SP> Deref for SendGrant<'_, SHM, SP> {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        // # Safety
        // `self.msg` is an exclusively owned uncommitted slot with at least `self.len` initialized
        // (possibly stale) payload bytes.
        unsafe { slice::from_raw_parts(llmp_msg_buf_mut_ptr(self.msg), self.len) }
    }
}

impl<SHM, SP> DerefMut for SendGrant<'_, SHM, SP> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        // # Safety
        // `self.msg` is an exclusively owned uncommitted slot with at least `self.len` initialized
        // (possibly stale) payload bytes.
        unsafe { slice::from_raw_parts_mut(llmp_msg_buf_mut_ptr(self.msg), self.len) }
    }
}

impl<SHM, SP> SendGrant<'_, SHM, SP> {
    /// Shorten the reserved payload to its first `len` bytes, like [`Vec::truncate`].
    ///
    /// Has no effect if `len` is greater than or equal to the current length.
    #[inline]
    pub fn truncate(&mut self, len: usize) {
        self.len = self.len.min(len);
    }

    /// Publish the reserved payload with `tag` and default flags.
    ///
    /// # Errors
    /// Returns [`Error::IllegalArgument`] (discarding the reservation) if `tag` is a reserved
    /// LLMP-internal tag.
    #[inline]
    pub fn commit(self, tag: Tag) -> Result<(), Error> {
        self.commit_with_flags(tag, LLMP_FLAG_INITIALIZED)
    }

    /// Publish the reserved payload with `tag` and explicit `flags`.
    ///
    /// # Errors
    /// Returns [`Error::IllegalArgument`] (discarding the reservation) if `tag` is a reserved
    /// LLMP-internal tag.
    #[inline]
    pub fn commit_with_flags(self, tag: Tag, flags: Flags) -> Result<(), Error> {
        validate_user_tag(tag)?;
        self.commit_unchecked(tag, flags);
        Ok(())
    }

    /// Publish without validating `tag` (used internally for control frames and pre-validated
    /// tags).
    #[inline]
    pub(crate) fn commit_unchecked(self, tag: Tag, flags: Flags) {
        let len = self.len;
        let buf_len_padded = llmp_pad_len(self.msg.addr(), len);
        let alloc_padded = size_of::<LlmpMsg>() + buf_len_padded;
        debug_assert!(
            alloc_padded
                <= self
                    .sender
                    .page_usable_end
                    .addr()
                    .saturating_sub(self.msg.addr())
        );
        let sender_id = self.sender.id;
        // # Safety
        // `self.msg` is the sender's next exclusively owned slot, `len` never exceeds the
        // reserved (and fitting) capacity, and all payload bytes are initialized.
        unsafe {
            self.sender.commit_slot(
                self.msg,
                sender_id,
                BrokerId::LOCAL,
                tag,
                flags,
                len,
                buf_len_padded,
                alloc_padded,
                PublishMode::Immediate,
            );
        }
    }
}

impl<SHM, SP> LlmpSender<SHM, SP> {
    /// Compute the exclusive end of usable payload space, rounded down to `LLMP_CFG_ALIGNNMENT`
    /// so custom unaligned `map_size` values still guarantee aligned message slots.
    #[inline]
    fn compute_usable_end(page: *mut LlmpPage, map_size: usize) -> *const u8 {
        debug_assert!(
            (LLMP_PAGE_HEADER_LEN + EOP_MSG_SIZE..=isize::MAX as usize).contains(&map_size)
        );
        let usable_off = map_size.saturating_sub(EOP_MSG_SIZE) & !(LLMP_CFG_ALIGNNMENT - 1);
        // # Safety
        // `page` points to a valid `LlmpSharedMap` mapping of `map_size <= isize::MAX` bytes, and
        // `usable_off <= map_size`.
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
        if len > LLMP_MAX_ALLOC_BUF_LEN {
            return None;
        }
        let avail = self.page_usable_end.addr().saturating_sub(next_ptr.addr());
        let max_len = avail.checked_sub(size_of::<LlmpMsg>())?;
        if len > max_len {
            return None;
        }
        let buf_len_padded = llmp_pad_len(next_ptr.addr(), len);
        let alloc_padded = size_of::<LlmpMsg>() + buf_len_padded;
        if LLMP_CFG_ALIGNNMENT <= align_of::<LlmpMsg>() {
            debug_assert!(alloc_padded <= avail);
            Some((buf_len_padded, alloc_padded))
        } else {
            (alloc_padded <= avail).then_some((buf_len_padded, alloc_padded))
        }
    }

    #[inline]
    fn page_reuse_for(&self, map_size: usize) -> PageReuse {
        if matches!(self.retention, RetentionState::PruneWhenDrained { .. })
            && is_recyclable_page_size(map_size, self.initial_map_size)
        {
            PageReuse::Recyclable
        } else {
            PageReuse::OneShot
        }
    }

    /// Persist `size_used` and `max_alloc_size` strictly before the `Release` store of
    /// `current_msg_id` so deferred commits never touch cache line 1 and mid-batch crashes cannot
    /// advance `size_used` ahead of `current_msg_id`.
    ///
    /// # Safety
    /// `self.active_page` must point to the live active page owned by this sole-writer sender.
    #[inline]
    unsafe fn publish_cursor(&mut self, mid: MsgIdInt) {
        unsafe {
            let page = self.active_page;
            (*page).size_used = self.size_used_bytes();
            (*page).max_alloc_size = self.max_alloc_size;
            (*page).current_msg_id.store(mid, Ordering::Release);
        }
        self.has_unflushed_batch = false;
    }

    /// Number of leading `out_shmems` entries this sender should release or unlink on teardown.
    #[inline]
    fn released_out_shmem_count(&self) -> usize {
        match (self.handed_off, &self.retention) {
            (false, _) => self.out_shmems.len(),
            // The next process only takes over the active page.
            (true, RetentionState::PruneWhenDrained { .. }) => {
                self.out_shmems.len().saturating_sub(1)
            }
            (true, _) => 0,
        }
    }

    /// Persist `size_used`/`max_alloc_size` and publish any deferred batched messages with a
    /// single `Ordering::Release` store.
    #[inline]
    pub(crate) fn flush(&mut self) {
        if self.has_unflushed_batch && !self.out_shmems.is_empty() {
            // # Safety
            // `self.active_page` points to the live active page owned by this sole-writer sender.
            unsafe {
                self.publish_cursor(self.current_msg_id);
            }
        }
    }

    #[inline]
    unsafe fn finish_publish(&mut self, mid: MsgIdInt, publish: PublishMode) {
        self.current_msg_id = mid;
        match publish {
            PublishMode::Deferred => {
                self.has_unflushed_batch = true;
            }
            PublishMode::Immediate => unsafe {
                self.publish_cursor(mid);
            },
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
            self.finish_publish(mid, publish);
        }
    }

    #[inline]
    #[expect(clippy::too_many_arguments)]
    unsafe fn write_msg_into_slot(
        &mut self,
        msg: *mut LlmpMsg,
        sender: ClientId,
        broker: BrokerId,
        tag: Tag,
        flags: Flags,
        payload: &[u8],
        buf_len_padded: usize,
        alloc_padded: usize,
        publish: PublishMode,
    ) {
        let buf_len = payload.len();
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
    }

    #[inline]
    pub(crate) fn size_used_bytes(&self) -> usize {
        self.next_msg_ptr
            .addr()
            .wrapping_sub(self.active_page.addr())
            .wrapping_sub(LLMP_PAGE_HEADER_LEN)
    }

    #[cfg(all(test, unix, feature = "std", not(target_os = "haiku")))]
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
        out_shmems: Vec<LlmpSharedMap<SHM>>,
        retention: RetentionState<SHM>,
        next_page_seq: u64,
        initial_map_size: usize,
        cursor: PageCursor,
    ) -> Self {
        let active_map = out_shmems
            .last()
            .expect("LlmpSender::from_parts requires at least one page");
        let active_page = active_map.page;
        let map_size = active_map.map_size;
        // # Safety
        // `cursor.size_used` has already been validated (single-fetched) to be
        // `<= map_size - LLMP_PAGE_HEADER_LEN` and aligned to `align_of::<LlmpMsg>()`.
        let next_msg_ptr =
            unsafe { llmp_page_messages_mut_ptr(active_page).byte_add(cursor.size_used) };
        let page_usable_end = Self::compute_usable_end(active_page, map_size);
        Self {
            next_msg_ptr,
            page_usable_end,
            active_page,
            current_msg_id: cursor.current_msg_id,
            max_alloc_size: cursor.max_alloc_size,
            last_msg_sent: ptr::null(),
            id,
            has_unflushed_batch: false,
            out_shmems,
            retention,
            next_page_seq,
            initial_map_size,
            handed_off: false,
            release_fn: SP::release_shmem,
            release_ownership_fn: SHM::release_ownership,
            shmem_provider,
        }
    }

    /// Create a new [`LlmpSender`] using a given [`ShMemProvider`], `id`, and [`PageRetention`].
    pub fn new(shmem_provider: SP, id: ClientId, retention: PageRetention) -> Result<Self, Error> {
        Self::with_initial_map_size(shmem_provider, id, retention, LLMP_CFG_INITIAL_MAP_SIZE)
    }

    /// Create a new [`LlmpSender`] with an explicit initial page size (rounded up to a power of
    /// two within `MAX_MAP_SIZE`).
    pub(crate) fn with_initial_map_size(
        mut shmem_provider: SP,
        id: ClientId,
        retention: PageRetention,
        initial_map_size: usize,
    ) -> Result<Self, Error> {
        enum RetentionPlan {
            KeepForever,
            PruneWhenDrained,
            #[cfg(feature = "std")]
            UnlinkAfter {
                policy: UnlinkPolicy,
                channel_id: NonZeroU64,
            },
        }

        if initial_map_size < MIN_PAGE_SIZE {
            return Err(Error::illegal_argument(format!(
                "initial_map_size ({initial_map_size}) must be at least {MIN_PAGE_SIZE}"
            )));
        }
        let initial_map_size_nz = initial_map_size
            .checked_next_power_of_two()
            .filter(|&size| size <= MAX_MAP_SIZE)
            .and_then(NonZeroUsize::new)
            .ok_or_else(|| {
                Error::illegal_argument(format!(
                    "initial_map_size ({initial_map_size}) exceeds maximum {MAX_MAP_SIZE}"
                ))
            })?;
        let initial_map_size = initial_map_size_nz.get();

        #[cfg(feature = "llmp_debug")]
        log::info!(
            "PID: {:#?} Initializing LlmpSender {:#?} (map_size={initial_map_size})",
            std::process::id(),
            id,
        );
        let plan = match retention {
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
        let raw_first = shmem_provider.new_shmem(initial_map_size)?;
        let reuse = if matches!(plan, RetentionPlan::PruneWhenDrained)
            && is_recyclable_page_size(raw_first.map_size(), initial_map_size)
        {
            PageReuse::Recyclable
        } else {
            PageReuse::OneShot
        };
        let first_map =
            LlmpSharedMap::new_with_identity(id, channel_id, FIRST_PAGE_SEQ, reuse, raw_first);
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
                    initial_map_size_nz,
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
            vec![first_map],
            retention,
            FIRST_PAGE_SEQ + 1,
            initial_map_size,
            PageCursor {
                size_used: 0,
                current_msg_id: 0,
                max_alloc_size: 0,
            },
        ))
    }

    /// Connect to a broker on `port` and register a sender-only channel without mapping or
    /// joining the broker's broadcast page.
    #[cfg(feature = "std")]
    pub fn create_attach_to_tcp(shmem_provider: SP, port: u16) -> Result<Self, Error> {
        let mut handshake = tcp_connect_broker(port)?;
        let mut sender = Self::new(shmem_provider, ClientId(0), PageRetention::PruneWhenDrained)?;
        register_sender_over_tcp(&mut handshake.stream, &mut sender)?;
        Ok(sender)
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
    ///
    /// If the sender moved on to other pages after the map was described, for example in an OOM
    /// recovery checkpoint, this continues on the last page.
    pub fn on_existing_shmem(
        mut shmem_provider: SP,
        current_out_shmem: SHM,
        mut last_msg_sent_offset: Option<u64>,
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
        let mut out_shmem =
            LlmpSharedMap::try_existing_matching(current_out_shmem, ExpectedPage::Unanchored)
                .map_err(|rejected| rejected.release_into(&mut shmem_provider))?;
        let initial_map_size = out_shmem
            .map_size
            .clamp(MIN_PAGE_SIZE, LLMP_CFG_INITIAL_MAP_SIZE)
            .next_power_of_two();
        let mut out_shmems: Vec<LlmpSharedMap<SHM>> = Vec::new();
        let end = loop {
            // # Safety
            // `out_shmem` passed `try_existing_matching`, and its previous sender is gone.
            let end = match unsafe { read_page_end(&mut out_shmem) } {
                Ok(end) => end,
                Err(err) => {
                    shmem_provider.release_shmem(&mut out_shmem.shmem);
                    for mut old in out_shmems {
                        shmem_provider.release_shmem(&mut old.shmem);
                    }
                    return Err(err);
                }
            };
            let Some(link) = end.next_page else {
                break end;
            };
            let next = shmem_provider
                .shmem_from_id_and_size(ShMemId::from_array(&link.map.shm_str), link.map.map_size)
                .and_then(|shmem| {
                    let expected = ExpectedPage::UnanchoredSeq(end.next_page_seq);
                    LlmpSharedMap::try_existing_matching(shmem, expected)
                        .map_err(|rejected| rejected.release_into(&mut shmem_provider))
                });
            // Nobody else removes a page of a dead sender. Take ownership of every traversed
            // intermediate page; release it immediately only once all receivers have left, and
            // retain unjoined or still-active pages ahead of the tail page for later cleanup.
            out_shmem.shmem.take_ownership();
            // Load `left` before `joined` (both Acquire) to avoid ABA, matching `prune_old_pages`.
            // # Safety
            // `out_shmem` passed `try_existing_matching` and remains mapped.
            let (left, joined) = unsafe {
                let page = out_shmem.page();
                let left = (*page).receivers_left_count.load(Ordering::Acquire);
                let joined = (*page).receivers_joined_count.load(Ordering::Acquire);
                (left, joined)
            };
            debug_assert!(
                left <= joined,
                "LLMP page has more leaves ({left}) than joins ({joined})"
            );
            if left != 0 && joined == left {
                // # Safety
                // All receivers have left this sealed page and `magic` is atomic; mark it
                // deinitialized so a receiver caching the mapping evicts it on its next EOP.
                unsafe {
                    (*out_shmem.page())
                        .magic
                        .store_clear_release(PAGE_DEINITIALIZED_MAGIC);
                }
                shmem_provider.release_shmem(&mut out_shmem.shmem);
            } else {
                out_shmems.push(out_shmem);
            }
            match next {
                Ok(next_map) => out_shmem = next_map,
                Err(err) => {
                    for mut old in out_shmems {
                        shmem_provider.release_shmem(&mut old.shmem);
                    }
                    return Err(err);
                }
            }
            last_msg_sent_offset = None;
        };
        out_shmem.shmem.take_ownership();
        let client_id = unsafe { (*out_shmem.page()).sender_id };
        out_shmems.push(out_shmem);
        let mut sender = Self::from_parts(
            client_id,
            shmem_provider,
            out_shmems,
            RetentionState::PruneWhenDrained {
                unused_shmem_cache: Vec::new(),
            },
            end.next_page_seq,
            initial_map_size,
            end.cursor,
        );
        if let Some(offset) = last_msg_sent_offset {
            sender.last_msg_sent = sender
                .out_shmems
                .last_mut()
                .unwrap()
                .msg_from_offset(offset)?;
        }

        #[cfg(feature = "llmp_debug")]
        log::info!(
            "PID: {:#?} Initializing LlmpSender from on_existing_shmem {:#?}",
            std::process::id(),
            client_id
        );
        Ok(sender)
    }

    /// Reserve a zero-copy writable slice of `len` bytes directly in shared memory.
    ///
    /// If the current page cannot fit `len` bytes, this rolls over to a new page before returning
    /// the [`SendGrant`]. The returned slice is not zeroed and may contain stale bytes from
    /// recycled pages or discarded reservations.
    #[inline]
    pub fn reserve(&mut self, len: usize) -> Result<SendGrant<'_, SHM, SP>, Error> {
        let msg = self.next_msg_ptr;
        if self.try_fit_alloc(msg, len).is_some() {
            return Ok(SendGrant {
                sender: self,
                msg,
                len,
            });
        }

        let (msg, _, _) = self.alloc_after_eop(len)?;
        Ok(SendGrant {
            sender: self,
            msg,
            len,
        })
    }

    #[cold]
    #[inline(never)]
    fn alloc_after_eop(&mut self, len: usize) -> Result<(*mut LlmpMsg, usize, usize), Error> {
        if len > LLMP_MAX_ALLOC_BUF_LEN {
            return Err(err_msg_too_large(len));
        }
        let pending_alloc = size_of::<LlmpMsg>() + len + LLMP_CFG_ALIGNNMENT;
        unsafe {
            self.handle_out_eop(pending_alloc)?;
        }
        let msg = self.next_msg_ptr;
        let Some((buf_len_padded, alloc_padded)) = self.try_fit_alloc(msg, len) else {
            return Err(err_alloc_after_eop(len));
        };
        Ok((msg, buf_len_padded, alloc_padded))
    }

    /// Write a `#[repr(C)]` control struct directly into shared memory using `write_unaligned`.
    ///
    /// # Safety
    /// `T` must be `#[repr(C)]` (or `#[repr(transparent)]`) with **no** padding or uninitialized
    /// bytes, because `write_unaligned` writes all `size_of::<T>()` bytes and recycled pages are
    /// later exposed as `&[u8]` / `&mut [u8]` slices. `tag` must be a valid internal control tag.
    #[cfg(feature = "std")]
    pub(crate) unsafe fn send_control_struct<T: Copy>(
        &mut self,
        tag: Tag,
        val: T,
    ) -> Result<(), Error> {
        let mut grant = self.reserve(size_of::<T>())?;
        // # Safety
        // `grant` holds `size_of::<T>()` exclusively owned bytes, and caller guarantees `T` has
        // no padding or uninitialized bytes.
        unsafe {
            grant.as_mut_ptr().cast::<T>().write_unaligned(val);
        }
        grant.commit_unchecked(tag, LLMP_FLAG_INITIALIZED);
        Ok(())
    }

    /// Try to reserve all contiguous spare payload capacity remaining on the active page without
    /// rolling over (zero-copy, without needing to know the message length up front).
    ///
    /// Returns `None` when not even a 0-byte message header (plus the reserved trailing EOP slot)
    /// fits on the active page. Otherwise returns `Some(grant)` sized to the exact remaining
    /// payload capacity (which may be `0` when only an empty message fits); the message cursor
    /// does not advance until [`SendGrant::commit`] or [`SendGrant::commit_with_flags`] succeeds.
    ///
    /// As with [`Self::reserve`], the returned slice is initialized but not zeroed and may contain
    /// stale bytes from recycled pages or discarded reservations.
    #[must_use]
    #[inline]
    pub fn try_reserve_spare(&mut self) -> Option<SendGrant<'_, SHM, SP>> {
        let msg = self.next_msg_ptr;
        let len = self.spare_capacity(msg)?;
        Some(SendGrant {
            sender: self,
            msg,
            len,
        })
    }

    #[inline]
    fn spare_capacity(&self, msg_ptr: *mut LlmpMsg) -> Option<usize> {
        // When `LLMP_CFG_ALIGNNMENT > align_of::<LlmpMsg>()` (e.g. `i686`), `llmp_pad_len` rounds
        // `msg_addr + size_of::<LlmpMsg>() + len` up to `LLMP_CFG_ALIGNNMENT`, which fits within
        // `page_usable_end` iff it fits within `page_usable_end` aligned down to that boundary.
        let end = if LLMP_CFG_ALIGNNMENT <= align_of::<LlmpMsg>() {
            self.page_usable_end.addr()
        } else {
            self.page_usable_end.addr() & !(LLMP_CFG_ALIGNNMENT - 1)
        };
        let avail = end.saturating_sub(msg_ptr.addr());
        let raw_max = avail.checked_sub(size_of::<LlmpMsg>())?;
        Some(raw_max.min(LLMP_MAX_ALLOC_BUF_LEN))
    }

    /// Serialize `value` using `postcard` directly into shared memory with zero heap allocations
    /// and zero intermediate copies, returning the encoded payload length in bytes.
    ///
    /// When the encoded payload does not fit in the active page's remaining spare capacity,
    /// `T::serialize` may be called up to three times (a partial write into the remaining space, a
    /// size measurement, and the write after rolling over to the new page), so `T::serialize` must
    /// be deterministic.
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn send_serialized<T: Serialize + ?Sized>(
        &mut self,
        tag: Tag,
        value: &T,
    ) -> Result<usize, Error> {
        self.send_serialized_with_flags(tag, LLMP_FLAG_INITIALIZED, value)
    }

    /// Serialize `value` with explicit `flags` directly into shared memory using `postcard`,
    /// returning the encoded payload length in bytes.
    ///
    /// When the encoded payload does not fit in the active page's remaining spare capacity,
    /// `T::serialize` may be called up to three times (a partial write into the remaining space, a
    /// size measurement, and the write after rolling over to the new page), so `T::serialize` must
    /// be deterministic.
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn send_serialized_with_flags<T: Serialize + ?Sized>(
        &mut self,
        tag: Tag,
        flags: Flags,
        value: &T,
    ) -> Result<usize, Error> {
        validate_user_tag(tag)?;
        if let Some(mut grant) = self.try_reserve_spare() {
            // Use `postcard::to_slice` directly on the hot path so LLVM can lower byte-sequence
            // serialization (such as `Vec<u8>`) into bulk copies instead of per-byte branches.
            match postcard::to_slice(value, &mut grant) {
                Ok(written) => {
                    let len = written.len();
                    grant.truncate(len);
                    // `tag` was validated above.
                    grant.commit_unchecked(tag, flags);
                    return Ok(len);
                }
                // Postcard reports a full buffer inside `Serializer::collect_str` as
                // `CollectStrError`. The cold path measures the size and returns genuine errors.
                Err(postcard::Error::SerializeBufferFull | postcard::Error::CollectStrError) => {
                    drop(grant);
                }
                Err(err) => return Err(err_postcard(err)),
            }
        }

        self.send_serialized_cold(tag, flags, value)
    }

    #[cfg(feature = "alloc")]
    #[cold]
    #[inline(never)]
    fn send_serialized_cold<T: Serialize + ?Sized>(
        &mut self,
        tag: Tag,
        flags: Flags,
        value: &T,
    ) -> Result<usize, Error> {
        let exact_len =
            postcard::serialize_with_flavor(value, postcard::ser_flavors::Size::default())
                .map_err(err_postcard)?;
        let mut grant = self.reserve(exact_len)?;
        let written = postcard::to_slice(value, &mut grant)
            .map_err(err_postcard)?
            .len();
        grant.truncate(written);
        // `tag` was validated by `send_serialized_with_flags`.
        grant.commit_unchecked(tag, flags);
        Ok(written)
    }

    /// Returns `true` if a payload of `len` bytes fits in the active page without an EOP rollover.
    #[cfg(feature = "std")]
    #[inline]
    pub(crate) fn can_fit_without_eop(&self, len: usize) -> bool {
        self.try_fit_alloc(self.next_msg_ptr, len).is_some()
    }

    /// Returns `true` if fewer than `max_unjoined` sealed pages in `out_shmems` (excluding the
    /// active page) have not been joined by any receiver yet.
    #[cfg(feature = "std")]
    #[inline]
    pub(crate) fn has_rollover_headroom(&self, max_unjoined: usize) -> bool {
        let Some((_, old_pages)) = self.out_shmems.split_last() else {
            return true;
        };
        // # Safety
        // `out_shmems` holds live, initialized `LlmpPage` mappings owned by `self`.
        unsafe {
            old_pages
                .iter()
                .filter(|map| (*map.page()).receivers_joined_count.load(Ordering::Acquire) == 0)
                .count()
                < max_unjoined
        }
    }

    /// Prune old pages that all receivers have left under [`PageRetention::PruneWhenDrained`].
    pub(crate) unsafe fn prune_old_pages(&mut self) {
        unsafe {
            // Exclude the current page; load `left` before `joined` (both Acquire) to avoid ABA.
            let old_pages = self.out_shmems.split_last().unwrap().1;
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

            if unmap_until_excl == 0
                && old_pages
                    .iter()
                    .filter(|map| (*map.page()).receivers_joined_count.load(Ordering::Acquire) == 0)
                    .count()
                    >= LLMP_CFG_MAX_PENDING_UNREAD_PAGES
            {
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

            let RetentionState::PruneWhenDrained { unused_shmem_cache } = &mut self.retention
            else {
                return;
            };
            let initial_map_size = self.initial_map_size;
            debug_assert!(initial_map_size >= MIN_PAGE_SIZE);
            let budget = reuse_pool_budget(initial_map_size);
            for mut map in self.out_shmems.drain(..unmap_until_excl) {
                let page = map.page_mut();
                assert!(
                    (*page).magic.load_acquire() == PAGE_INITIALIZED_MAGIC,
                    "LLMP: Tried to free uninitialized shared map at addr {:#}!",
                    page.addr()
                );

                if is_recyclable_page_size(map.map_size, initial_map_size) {
                    // Evict the oldest parked pages (FIFO) until this one fits the pool bounds.
                    let mut cached_bytes: usize =
                        unused_shmem_cache.iter().map(|m| m.map_size).sum();
                    while !unused_shmem_cache.is_empty()
                        && (unused_shmem_cache.len() >= MAX_CACHED_PAGES
                            || cached_bytes.saturating_add(map.map_size) > budget)
                    {
                        let mut evicted = unused_shmem_cache.remove(0);
                        cached_bytes -= evicted.map_size;
                        (*evicted.page)
                            .magic
                            .store_clear_release(PAGE_DEINITIALIZED_MAGIC);
                        self.shmem_provider.release_shmem(&mut evicted.shmem);
                    }
                    (*page).magic.store_clear_release(PAGE_PARKED_MAGIC);
                    #[cfg(feature = "llmp_debug")]
                    log::debug!("Moving unused map to cache: {map:?} {:x?}", map.page());
                    unused_shmem_cache.push(map);
                } else {
                    (*page).magic.store_clear_release(PAGE_DEINITIALIZED_MAGIC);
                    #[cfg(feature = "llmp_debug")]
                    log::debug!("Releasing drained map: {map:?} (size={})", map.map_size);
                    self.shmem_provider.release_shmem(&mut map.shmem);
                }
            }
        }
    }

    /// Unlink and drop sealed pages eligible for eviction under [`PageRetention::UnlinkAfter`].
    ///
    /// Returns the number of evicted pages. Inline fast path avoids an out-of-line call in
    /// `broker_once` for non-unlinking policies or when no sealed page can be evicted.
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
            let initial_map_size = self.initial_map_size;
            if let RetentionState::PruneWhenDrained { unused_shmem_cache } = &mut self.retention
                // Best fit: the smallest drained page that fits, preferring the most recently
                // retired (cache-warmest) one among equal sizes, so standard-size traffic does not
                // consume oversized pages that a following large message could reuse.
                && let Some((pos, _)) = unused_shmem_cache
                    .iter()
                    .enumerate()
                    .filter(|(_, cached_shmem)| {
                        if cached_shmem.map_size < next_min_shmem_size {
                            return false;
                        }
                        let page = cached_shmem.page();
                        let left = (*page).receivers_left_count.load(Ordering::Acquire);
                        let joined = (*page).receivers_joined_count.load(Ordering::Acquire);
                        debug_assert!(joined >= left);
                        left != 0 && joined == left
                    })
                    .min_by_key(|(pos, cached_shmem)| (cached_shmem.map_size, Reverse(*pos)))
            {
                let mut cached_shmem = unused_shmem_cache.remove(pos);
                let reuse = if is_recyclable_page_size(cached_shmem.map_size, initial_map_size) {
                    PageReuse::Recyclable
                } else {
                    PageReuse::OneShot
                };
                #[cfg(feature = "llmp_debug")]
                log::info!("Returning cached shmem {cached_shmem:?}");
                cached_shmem.page = llmp_page_init(
                    &mut cached_shmem.shmem,
                    sender_id,
                    None,
                    page_seq,
                    reuse,
                    PageInitMode::Fresh,
                );
                return Ok(cached_shmem);
            }

            let raw = self.shmem_provider.new_shmem(next_min_shmem_size)?;
            let reuse = self.page_reuse_for(raw.map_size());
            Ok(LlmpSharedMap::new_with_identity(
                sender_id, None, page_seq, reuse, raw,
            ))
        }
    }

    /// Roll over to a new shared-memory page and link it via an EOP message on the old page.
    #[cold]
    #[inline(never)]
    pub(crate) unsafe fn handle_out_eop(&mut self, pending_alloc: usize) -> Result<(), Error> {
        unsafe {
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
            let new_map_shmem = match &mut self.retention {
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
                    self.prune_old_pages();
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
                let new_map = new_map_shmem.page();
                log::info!("got new map at: {new_map:?}, max alloc: {old_max_alloc:?}");
            }

            let out = self.alloc_eop();
            // `LlmpPageLink` has explicit zero padding and a compile-time `size_of` assertion,
            // so `write_unaligned` introduces no uninitialized bytes on recycled pages.
            llmp_msg_buf_mut_ptr(out)
                .cast::<LlmpPageLink>()
                .write_unaligned(LlmpPageLink::from_description(
                    new_page_seq,
                    new_map_shmem.description(),
                ));

            // Publish EOP (along with any prior deferred messages on the old page) immediately;
            // `finish_publish` persists `size_used` and `max_alloc_size` before the `Release` store.
            let mid = self.current_msg_id + 1;
            (*out).sender = self.id;
            self.finish_publish(mid, PublishMode::Immediate);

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
            self.handed_off = false;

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

    /// Forward a message preserving original sender and broker IDs, rejecting reserved framing tags.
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
        validate_user_tag(tag)?;
        self.write_msg_fast(sender, broker, tag, flags, payload, publish)
    }

    /// Single-pass message write + publish (or deferred batch commit) using pointer-bump
    /// allocation (`next_msg_ptr`..`page_usable_end`), outlining EOP rollover to
    /// `write_msg_eop_cold`.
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
        let msg = self.next_msg_ptr;
        if let Some((buf_len_padded, alloc_padded)) = self.try_fit_alloc(msg, payload.len()) {
            unsafe {
                self.write_msg_into_slot(
                    msg,
                    sender,
                    broker,
                    tag,
                    flags,
                    payload,
                    buf_len_padded,
                    alloc_padded,
                    publish,
                );
            }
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
        let (msg, buf_len_padded, alloc_padded) = self.alloc_after_eop(payload.len())?;
        unsafe {
            self.write_msg_into_slot(
                msg,
                sender,
                broker,
                tag,
                flags,
                payload,
                buf_len_padded,
                alloc_padded,
                publish,
            );
        }
        Ok(())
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
        self.handed_off = false;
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

    /// Borrow the underlying shared-memory provider.
    #[must_use]
    #[inline]
    pub const fn shmem_provider(&self) -> &SP {
        &self.shmem_provider
    }

    /// Set the ID of this sender.
    #[inline]
    pub fn set_id(&mut self, id: ClientId) {
        self.id = id;
    }

    /// Whether [`Self::describe`] or [`Self::to_env`] handed the active page to the next process.
    #[must_use]
    #[inline]
    pub fn is_handed_off(&self) -> bool {
        self.handed_off
    }

    /// Removes all pages from the OS, except pages kept for a handoff, while keeping them mapped.
    ///
    /// Mirrors [`Drop`] for handed-off senders: under [`PageRetention::PruneWhenDrained`] the
    /// active page is preserved, and under [`PageRetention::KeepForever`] all pages are preserved.
    /// Use this after [`Self::await_safe_to_unmap_blocking`], when the process will exit without
    /// dropping the sender. Do not send any more messages afterwards.
    pub fn unlink_out_maps(&mut self) {
        self.flush();
        let count = self.released_out_shmem_count();
        for map in &mut self.out_shmems[..count] {
            map.shmem.unlink_backing();
        }
        match &mut self.retention {
            RetentionState::KeepForever => {}
            RetentionState::PruneWhenDrained { unused_shmem_cache } => {
                for map in unused_shmem_cache {
                    // # Safety
                    // The page is mapped, and `magic` is atomic. This tells receivers to unmap it.
                    unsafe {
                        (*map.page)
                            .magic
                            .store_clear_release(PAGE_DEINITIALIZED_MAGIC);
                    }
                    map.shmem.unlink_backing();
                }
            }
            #[cfg(feature = "std")]
            RetentionState::UnlinkAfter(state) => {
                debug_assert!(!self.handed_off);
                if !self.handed_off {
                    for cached in &mut state.reusable_pages {
                        cached.shmem.unlink_backing();
                    }
                    state.anchor.shmem.unlink_backing();
                }
            }
        }
    }

    /// Description of the entry-point shared map that new receivers should attach to.
    ///
    /// Returns the permanent anchor page when using `PageRetention::UnlinkAfter`,
    /// and the oldest currently retained data page otherwise.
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
    /// # Errors
    /// Returns [`Error::IllegalState`] if called on a [`PageRetention::UnlinkAfter`] sender.
    ///
    /// # Safety
    /// Only safe if all connected LLMP parties restart from offset 0.
    pub unsafe fn reset(&mut self) -> Result<(), Error> {
        #[cfg(feature = "std")]
        if matches!(self.retention, RetentionState::UnlinkAfter(_)) {
            return Err(Error::illegal_state(
                "LlmpSender::reset is not supported for PageRetention::UnlinkAfter",
            ));
        }
        let map_size = self.out_shmems.last().unwrap().map_size;
        let reuse = self.page_reuse_for(map_size);
        unsafe {
            let current_out_shmem = self.out_shmems.last_mut().unwrap();
            let page_seq = (*current_out_shmem.page()).page_seq.load_relaxed();
            current_out_shmem.page = llmp_page_init(
                &mut current_out_shmem.shmem,
                self.id,
                None,
                page_seq,
                reuse,
                PageInitMode::Reinit,
            );
            let page = current_out_shmem.page;
            self.set_active_page(page, map_size, 0);
            self.last_msg_sent = ptr::null();
            self.current_msg_id = 0;
            self.max_alloc_size = 0;
            self.has_unflushed_batch = false;
            self.handed_off = false;
        }
        Ok(())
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

    /// # Safety
    /// Alters the process environment; call only while no other thread reads or writes it.
    #[cfg(feature = "std")]
    unsafe fn client_id_to_env(env_name: &str, id: ClientId) {
        unsafe { env::set_var(format!("{env_name}_CLIENT_ID"), format!("{}", id.0)) };
    }

    /// Verify that this sender's active page can be handed off for restart.
    pub(crate) fn ensure_can_handoff(&self) -> Result<(), Error> {
        #[cfg(feature = "std")]
        if matches!(self.retention, RetentionState::UnlinkAfter(_)) {
            return Err(Error::illegal_state(
                "Cannot hand off an UnlinkAfter LlmpSender for restart",
            ));
        }
        if self.has_unflushed_batch {
            return Err(Error::illegal_state(
                "Cannot hand off an LlmpSender with an unflushed batch",
            ));
        }
        if self.handed_off {
            return Err(Error::illegal_state(
                "LlmpSender has already been handed off for restart",
            ));
        }
        Ok(())
    }

    /// Store the info for this sender to env so a new client can reattach via [`Self::on_existing_from_env`].
    ///
    /// Marks this sender as handed off just like [`Self::describe`], returning
    /// [`Error::IllegalState`] if it has already been handed off, has an unflushed batch, or uses
    /// [`PageRetention::UnlinkAfter`].
    ///
    /// # Safety
    /// Writes to env variables and may only be done single-threaded.
    #[cfg(feature = "std")]
    pub unsafe fn to_env(&mut self, env_name: &str) -> Result<(), Error> {
        self.ensure_can_handoff()?;
        unsafe {
            let current_out_shmem = self.out_shmems.last().unwrap();
            current_out_shmem.write_to_env(env_name);
            Self::client_id_to_env(env_name, self.id);
            current_out_shmem.msg_to_env(self.last_msg_sent, env_name)?;
        }
        self.handed_off = true;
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
    ///
    /// Always returns `true` under `PageRetention::UnlinkAfter`, because anchored receivers do
    /// not increment `receivers_joined_count` and rely on OS mapping reference counts instead.
    #[must_use]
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
    pub(crate) unsafe fn alloc_eop(&mut self) -> *mut LlmpMsg {
        unsafe {
            let size_used = self.size_used_bytes();
            let map = self.out_shmems.last_mut().unwrap();
            let size_total = map.map_size - LLMP_PAGE_HEADER_LEN;
            let page = map.page_mut();
            assert!(
                size_used.is_multiple_of(align_of::<LlmpMsg>())
                    && size_used.saturating_add(EOP_MSG_SIZE) <= size_total,
                "PROGRAM ABORT : BUG: EOP does not fit or size_used misaligned! page {page:?}, size_used {size_used}, size_total {size_total}"
            );

            // Always place EOP at `self.next_msg_ptr` (derived from `size_used`) rather than
            // stepping past `last_msg_sent`, so restoring from a stale `snapshot_description`
            // never overwrites messages committed after the snapshot was taken.
            let ret = self.next_msg_ptr;
            debug_assert_eq!(ret, llmp_page_messages_mut_ptr(page).byte_add(size_used));

            let eop_len = size_of::<LlmpPageLink>() as u64;
            (*ret).buf_len = eop_len;
            (*ret).buf_len_padded = eop_len;
            (*ret).broker = BrokerId::LOCAL;
            (*ret).flags = LLMP_FLAG_INITIALIZED;
            (*ret).message_id = MessageId(self.current_msg_id + 1);
            (*ret).tag = LLMP_TAG_END_OF_PAGE;
            self.next_msg_ptr = llmp_page_messages_mut_ptr(page).byte_add(size_used + EOP_MSG_SIZE);
            ret
        }
    }

    /// Snapshot this [`LlmpSender`]'s descriptor without transferring ownership.
    ///
    /// Unlike [`Self::describe`], this leaves the live sender responsible for releasing its shared
    /// memory on normal [`Drop`], making it suitable for periodic OOM-recovery checkpoints.
    pub fn snapshot_description(&self) -> Result<LlmpDescription, Error> {
        #[cfg(feature = "std")]
        if matches!(self.retention, RetentionState::UnlinkAfter(_)) {
            return Err(Error::illegal_state(
                "Cannot describe an UnlinkAfter LlmpSender for restart",
            ));
        }
        if self.has_unflushed_batch {
            return Err(Error::illegal_state(
                "Cannot describe an LlmpSender with an unflushed batch",
            ));
        }
        let map = self.out_shmems.last().unwrap();
        let last_message_offset = if self.last_msg_sent.is_null() {
            None
        } else {
            Some(unsafe { map.msg_to_offset(self.last_msg_sent) }?)
        };
        Ok(LlmpDescription {
            shmem: map.description(),
            last_message_offset,
            #[cfg(feature = "std")]
            anchor: None,
        })
    }

    /// Describe this [`LlmpSender`] in a way that it can be restored later, using [`Self::on_existing_from_description`].
    ///
    /// Marks this sender as handed off so dropping it or calling [`Self::unlink_out_maps`]
    /// transfers ownership of the active page (and all historical pages under
    /// [`PageRetention::KeepForever`]) to the restored sender instead of releasing it. Returns
    /// [`Error::IllegalState`] if this sender has already been handed off, has an unflushed batch,
    /// or uses [`PageRetention::UnlinkAfter`]. Use [`Self::snapshot_description`] to inspect the
    /// descriptor without transferring ownership.
    pub fn describe(&mut self) -> Result<LlmpDescription, Error> {
        self.ensure_can_handoff()?;
        let desc = self.snapshot_description()?;
        self.handed_off = true;
        Ok(desc)
    }
}
