//! Low-level shared-memory page, message header, and atomic primitives for LLMP.

#[cfg(any(not(target_pointer_width = "64"), not(target_has_atomic = "64")))]
use core::sync::atomic::AtomicU32;
#[cfg(any(target_pointer_width = "64", target_has_atomic = "64"))]
use core::sync::atomic::AtomicU64;
#[cfg(not(target_has_atomic = "64"))]
use core::sync::atomic::fence;
use core::{
    cmp::max,
    fmt::Debug,
    mem::{align_of, offset_of, size_of},
    num::NonZeroU64,
    ptr, slice,
    sync::atomic::{AtomicU16, Ordering},
};
#[cfg(feature = "std")]
use std::env;

use crossbeam_utils::CachePadded;
use libafl_core::{ClientId, Error, format};
use shmem_providers::{SHMEM_ALIGN, ShMem, ShMemDescription, ShMemId, ShMemProvider};

#[cfg(feature = "std")]
use crate::NULL_ENV_STR;
use crate::{
    BrokerId, Flags, LLMP_CFG_ALIGNNMENT, LLMP_CFG_INITIAL_MAP_SIZE, LLMP_TAG_UNSET, MessageId, Tag,
};

/// Floor for [`CACHE_LINE_SIZE`] and message slot alignment (ensuring [`LlmpPage`]'s immutable
/// header fits in line 0 even on architectures where [`CachePadded`] uses 32-byte alignment).
pub(crate) const MIN_CACHE_LINE_SIZE: usize = 64;

/// Cache-line padding unit used to isolate immutable, writer-hot, and receiver-hot
/// fields inside [`LlmpPage`] without raising `align_of::<LlmpPage>()` above [`SHMEM_ALIGN`].
///
/// Derived from [`crossbeam_utils::CachePadded`] with a [`MIN_CACHE_LINE_SIZE`] floor so
/// architecture-specific cache-line sizes (256 B on `s390x`, 128 B on `x86_64`/`aarch64`/
/// `powerpc64`, 64 B elsewhere) stay externally maintained.
pub(crate) const CACHE_LINE_SIZE: usize = {
    let padded = align_of::<CachePadded<()>>();
    if padded > MIN_CACHE_LINE_SIZE {
        padded
    } else {
        MIN_CACHE_LINE_SIZE
    }
};

/// Magic indicating that a page was initialized correctly.
///
/// Bumped from legacy `0x1A1A_1A1A_1A1A_1AF1` when [`LlmpPage`] moved to the 3-cache-line
/// layout; both 32-bit halves are non-zero and distinct from the legacy
/// magic, [`PAGE_PARKED_MAGIC`], [`PAGE_DEINITIALIZED_MAGIC`], and `PAGE_ANCHOR_MAGIC`.
pub(crate) const PAGE_INITIALIZED_MAGIC: u64 = 0x2B2B_1A1A_1A1A_1AF2;

/// Magic indicating that a drained `PruneWhenDrained` page is parked in its sender's reuse cache.
///
/// Distinct from [`PAGE_DEINITIALIZED_MAGIC`] so a refcounted receiver keeps the mapping cached
/// across EOP transitions until the sender either reinitializes or permanently releases it.
pub(crate) const PAGE_PARKED_MAGIC: u64 = 0xCACE_D001_AF1C_ACE1;

/// Magic indicating that a page was permanently deinitialized (or evicted under `UnlinkAfter`).
pub(crate) const PAGE_DEINITIALIZED_MAGIC: u64 = 0xDEAD_C0FE_AF1B_EEF1;

/// Maximum number of pages retained in a sender reuse pool or a receiver's zero-syscall EOP
/// mapping cache.
pub(crate) const MAX_CACHED_PAGES: usize = 4;

/// Byte budget for retained pages in a sender reuse pool or a receiver's EOP mapping cache.
///
/// Prevents excessive RAM, virtual address space, and fd retention when `llmp_small_maps` is
/// disabled (256 MiB default pages).
pub(crate) const MAX_CACHED_PAGE_BYTES: usize = 16 * 1024 * 1024;

/// First monotonic data-page sequence number assigned by [`crate::LlmpSender::new`].
pub(crate) const FIRST_PAGE_SEQ: u64 = 1;

/// Size of an end-of-page message including header, payload, and alignment.
pub(crate) const EOP_MSG_SIZE: usize = llmp_align(size_of::<LlmpMsg>() + size_of::<LlmpPageLink>());

/// Header length of an [`LlmpPage`] in a shared map (until messages start).
pub(crate) const LLMP_PAGE_HEADER_LEN: usize = size_of::<LlmpPage>();

/// Minimum power-of-two standard map size, guaranteeing room for the page header, at least one
/// aligned message header, and the trailing EOP message.
pub(crate) const MIN_PAGE_SIZE: usize =
    (LLMP_PAGE_HEADER_LEN + EOP_MSG_SIZE + size_of::<LlmpMsg>() + LLMP_CFG_ALIGNNMENT)
        .next_power_of_two();

/// Largest power-of-two shared-memory map size that stays within `isize::MAX` for `byte_add`.
pub(crate) const MAX_MAP_SIZE: usize = 1usize << (usize::BITS - 2);

/// Max payload length guaranteeing `next_shmem_size` stays within [`MAX_MAP_SIZE`] (and `isize::MAX`).
pub(crate) const LLMP_MAX_ALLOC_BUF_LEN: usize =
    MAX_MAP_SIZE - LLMP_PAGE_HEADER_LEN - EOP_MSG_SIZE - size_of::<LlmpMsg>() - LLMP_CFG_ALIGNNMENT;

#[cfg(target_pointer_width = "64")]
pub(crate) type MsgIdInt = u64;
#[cfg(not(target_pointer_width = "64"))]
pub(crate) type MsgIdInt = u32;

#[cfg(target_pointer_width = "64")]
pub(crate) type AtomicMsgId = AtomicU64;
#[cfg(not(target_pointer_width = "64"))]
pub(crate) type AtomicMsgId = AtomicU32;

const _: () = assert!(
    LLMP_CFG_ALIGNNMENT.is_power_of_two() && LLMP_CFG_ALIGNNMENT >= align_of::<LlmpMsg>(),
    "LLMP_CFG_ALIGNNMENT must be a power of two and at least align_of::<LlmpMsg>() so padded message slots remain aligned"
);
const _: () = assert!(MAX_MAP_SIZE <= isize::MAX as usize);
const _: () = assert!(
    LLMP_CFG_INITIAL_MAP_SIZE.is_power_of_two()
        && MIN_PAGE_SIZE <= LLMP_CFG_INITIAL_MAP_SIZE
        && LLMP_CFG_INITIAL_MAP_SIZE <= MAX_MAP_SIZE
);

/// Compute how many standard-size pages of `initial_map_size` bytes a sender reuse pool may
/// retain (at least 1 slot even when a single page exceeds [`MAX_CACHED_PAGE_BYTES`], capped at
/// [`MAX_CACHED_PAGES`]).
#[cfg(feature = "std")]
#[inline]
#[must_use]
pub(crate) fn max_reusable_pages(initial_map_size: core::num::NonZeroUsize) -> usize {
    (MAX_CACHED_PAGE_BYTES / initial_map_size).clamp(1, MAX_CACHED_PAGES)
}

/// Whether a drained `PruneWhenDrained` page of `map_size` bytes may be parked for reuse: always
/// for standard-size pages, and for oversized pages (allocated for large messages) that fit the
/// [`MAX_CACHED_PAGE_BYTES`] budget, so streams of large messages recycle their mappings instead
/// of allocating, faulting in, and tearing down a fresh shared map on every rollover. Pages
/// smaller than the standard size can never satisfy a rollover and are always released.
#[inline]
#[must_use]
pub(crate) const fn is_recyclable_page_size(map_size: usize, initial_map_size: usize) -> bool {
    map_size == initial_map_size
        || (map_size > initial_map_size && map_size <= MAX_CACHED_PAGE_BYTES)
}

/// Byte budget of a sender reuse pool (at least one standard-size page).
#[inline]
#[must_use]
pub(crate) const fn reuse_pool_budget(initial_map_size: usize) -> usize {
    if initial_map_size > MAX_CACHED_PAGE_BYTES {
        initial_map_size
    } else {
        MAX_CACHED_PAGE_BYTES
    }
}

#[cfg(any(not(target_has_atomic = "64"), feature = "std"))]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) struct U64Halves {
    pub(crate) lo: u32,
    pub(crate) hi: u32,
}

#[cfg(any(not(target_has_atomic = "64"), feature = "std"))]
#[inline]
pub(crate) const fn split_u64(val: u64) -> U64Halves {
    let b = val.to_le_bytes();
    U64Halves {
        lo: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        hi: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
    }
}

#[cfg(not(target_has_atomic = "64"))]
#[inline]
pub(crate) const fn join_u64(halves: U64Halves) -> u64 {
    let lo = halves.lo.to_le_bytes();
    let hi = halves.hi.to_le_bytes();
    u64::from_le_bytes([lo[0], lo[1], lo[2], lo[3], hi[0], hi[1], hi[2], hi[3]])
}

/// A 64-bit atomic word in shared memory.
///
/// Uses a single `AtomicU64` when the target provides 64-bit atomics, and falls back to
/// two little-endian `AtomicU32` halves (load/store only, no CAS required) on targets
/// without 64-bit atomics such as 32-bit ARM Cortex-M.
#[derive(Debug)]
#[repr(C)]
pub struct AtomicPageU64 {
    #[cfg(target_has_atomic = "64")]
    inner: AtomicU64,
    #[cfg(not(target_has_atomic = "64"))]
    lo: AtomicU32,
    #[cfg(not(target_has_atomic = "64"))]
    hi: AtomicU32,
}

impl AtomicPageU64 {
    /// Load with `Acquire` ordering (loading the high half first on 32-bit-only targets to
    /// pair with release stores that write the high half last).
    #[inline]
    #[must_use]
    pub fn load_acquire(&self) -> u64 {
        #[cfg(target_has_atomic = "64")]
        {
            self.inner.load(Ordering::Acquire)
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            let hi = self.hi.load(Ordering::Acquire);
            let lo = self.lo.load(Ordering::Acquire);
            join_u64(U64Halves { lo, hi })
        }
    }

    /// Load with `Relaxed` ordering.
    #[inline]
    #[must_use]
    pub fn load_relaxed(&self) -> u64 {
        #[cfg(target_has_atomic = "64")]
        {
            self.inner.load(Ordering::Relaxed)
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            let lo = self.lo.load(Ordering::Relaxed);
            let hi = self.hi.load(Ordering::Relaxed);
            join_u64(U64Halves { lo, hi })
        }
    }

    /// Store with `Relaxed` ordering.
    #[inline]
    pub(crate) fn store_relaxed(&self, val: u64) {
        #[cfg(target_has_atomic = "64")]
        {
            self.inner.store(val, Ordering::Relaxed);
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            let halves = split_u64(val);
            self.lo.store(halves.lo, Ordering::Relaxed);
            self.hi.store(halves.hi, Ordering::Relaxed);
        }
    }

    /// Publish `val` with `Release` ordering (storing the high half last on 32-bit-only targets).
    #[inline]
    pub(crate) fn store_release(&self, val: u64) {
        #[cfg(target_has_atomic = "64")]
        {
            self.inner.store(val, Ordering::Release);
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            let halves = split_u64(val);
            self.lo.store(halves.lo, Ordering::Relaxed);
            self.hi.store(halves.hi, Ordering::Release);
        }
    }

    /// Overwrite `val` when invalidating a published word (storing the high half first on
    /// 32-bit-only targets so concurrent [`Self::load_acquire`] callers observe invalidation
    /// immediately).
    #[inline]
    pub(crate) fn store_clear_release(&self, val: u64) {
        #[cfg(target_has_atomic = "64")]
        {
            self.inner.store(val, Ordering::Release);
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            let halves = split_u64(val);
            self.hi.store(halves.hi, Ordering::Release);
            self.lo.store(halves.lo, Ordering::Release);
        }
    }
}

/// Message sent over the shared-memory "wire".
#[derive(Debug, Copy, Clone)]
#[repr(C)]
pub struct LlmpMsg {
    /// A tag
    pub tag: Tag, // u32
    /// Sender of this message
    pub sender: ClientId, // u32
    /// ID of another Broker, for b2b messages
    pub broker: BrokerId, // u32
    /// Flags, e.g. indicating compression or B2B origin
    pub flags: Flags, // u32
    /// The message ID, unique per page
    pub message_id: MessageId, // u64 on 64-bit, else u32
    /// Buffer length as specified by the user
    pub buf_len: u64,
    /// Actual buffer length after padding so the next message stays aligned
    pub buf_len_padded: u64,
    /// The actual payload buffer (trailing flex array)
    pub buf: [u8; 0],
}

impl LlmpMsg {
    /// Gets the buffer from a raw pointer to a message as a slice, with the correct length.
    ///
    /// # Safety
    /// `this` and its `buf_len` payload bytes must be valid, initialized, and not concurrently mutated.
    #[inline]
    #[must_use]
    pub unsafe fn as_slice_raw<'a>(this: *const Self) -> &'a [u8] {
        unsafe {
            let ptr = this.cast::<u8>().add(size_of::<Self>());
            let len =
                usize::try_from((*this).buf_len).expect("LlmpMsg::buf_len exceeds usize::MAX");
            slice::from_raw_parts(ptr, len)
        }
    }

    /// Gets the buffer from a raw pointer to a message as a mutable slice, with the correct length.
    ///
    /// # Safety
    /// `this` and its `buf_len` payload bytes must be valid, initialized, and exclusively accessed.
    #[inline]
    #[must_use]
    pub unsafe fn as_slice_mut_raw<'a>(this: *mut Self) -> &'a mut [u8] {
        unsafe {
            let ptr = this.cast::<u8>().add(size_of::<Self>());
            let len =
                usize::try_from((*this).buf_len).expect("LlmpMsg::buf_len exceeds usize::MAX");
            slice::from_raw_parts_mut(ptr, len)
        }
    }

    #[inline]
    pub(crate) fn checked_buf_len<SHM: ShMem>(
        this: *const Self,
        map: &LlmpSharedMap<SHM>,
    ) -> Option<usize> {
        let offset = checked_msg_page_offset(map, this)?;
        let max_buf_len = (map.map_size - offset - size_of::<Self>()) as u64;
        let (buf_len, buf_len_padded) = unsafe { ((*this).buf_len, (*this).buf_len_padded) };
        (buf_len <= buf_len_padded && buf_len_padded <= max_buf_len).then_some(buf_len as usize)
    }

    /// Gets the buffer from this message as slice, with the correct length.
    ///
    /// # Safety
    /// The message payload must be initialized and not concurrently mutated during `'a`.
    #[inline]
    pub unsafe fn try_as_slice<'a, SHM: ShMem>(
        &self,
        map: &'a LlmpSharedMap<SHM>,
    ) -> Result<&'a [u8], Error> {
        if let Some(len) = Self::checked_buf_len(ptr::from_ref(self), map) {
            let page_ptr = unsafe { map.page().cast::<u8>() };
            let buf_addr = ptr::from_ref(self).addr() + size_of::<Self>();
            Ok(unsafe { slice::from_raw_parts(page_ptr.with_addr(buf_addr), len) })
        } else {
            Err(Error::illegal_state(
                "Current message not in page. The sharedmap get tampered with or we have a BUG.",
            ))
        }
    }

    /// Gets the buffer from this message as mutable slice, with the correct length.
    ///
    /// # Safety
    /// The message payload must be initialized and exclusively accessed during `'a`.
    #[inline]
    pub unsafe fn try_as_slice_mut<'a, SHM: ShMem>(
        &mut self,
        map: &'a mut LlmpSharedMap<SHM>,
    ) -> Result<&'a mut [u8], Error> {
        if let Some(len) = Self::checked_buf_len(ptr::from_ref(self), map) {
            let page_ptr = unsafe { map.page_mut().cast::<u8>() };
            let buf_addr = ptr::from_ref(self).addr() + size_of::<Self>();
            Ok(unsafe { slice::from_raw_parts_mut(page_ptr.with_addr(buf_addr), len) })
        } else {
            Err(Error::illegal_state(
                "Current message not in page. The sharedmap get tampered with or we have a BUG.",
            ))
        }
    }

    /// Returns `true`, if the pointer is, indeed, in the page of this shared map.
    #[inline]
    pub fn in_shmem<SHM: ShMem>(&self, map: &LlmpSharedMap<SHM>) -> bool {
        Self::checked_buf_len(ptr::from_ref(self), map).is_some()
    }
}

const IMMUTABLE_LINE_USED: usize =
    size_of::<AtomicPageU64>() * 3 + size_of::<usize>() + size_of::<ClientId>() + size_of::<u8>();
const WRITER_LINE_USED: usize = size_of::<AtomicMsgId>() + size_of::<usize>() * 2;
const RECEIVER_LINE_USED: usize = size_of::<AtomicU16>() * 2;

/// Contents of the shared memory page header, used by LLMP internally.
///
/// Fields are laid out across three distinct cache lines using explicit padding
/// (256 bytes per line on `s390x`, 128 bytes on `x86_64`/`aarch64`/`powerpc64`, 64 bytes
/// elsewhere) while preserving `align_of::<LlmpPage>() <= SHMEM_ALIGN`:
/// 1. **Line 0 (immutable after init):** `magic`, `channel_id`, `page_seq`, `size_total`,
///    `sender_id`, and an internal recyclability flag.
/// 2. **Line 1 (writer-hot publish cursor):** `current_msg_id`, plus `size_used` and
///    `max_alloc_size` (persisted immediately before each `Release` store of `current_msg_id`).
/// 3. **Line 2 (receiver refcounts):** `receivers_joined_count`, `receivers_left_count`.
///
/// On page-aligned OS mappings, this prevents writer updates to `current_msg_id` from
/// false-sharing with immutable metadata or receiver join/leave atomics.
#[repr(C)]
pub struct LlmpPage {
    // --- Cache line 0: immutable after `magic` release-store ---
    /// Checked to verify initialization (published last with `Release`).
    pub magic: AtomicPageU64,
    /// Unique non-zero channel identifier for `PageRetention::UnlinkAfter` ABA checks (`0` otherwise).
    pub channel_id: AtomicPageU64,
    /// Monotonic page sequence number within the channel for ABA checks and skip accounting.
    pub page_seq: AtomicPageU64,
    /// How much space is available on this page in bytes (excluding header).
    pub size_total: usize,
    /// The id of the sender.
    pub sender_id: ClientId,
    /// Non-zero when the owning sender may recycle this page under `PageRetention::PruneWhenDrained`
    /// (stored as `u8` so a tampered mapping cannot produce an invalid `bool`).
    pub(crate) recyclable: u8,
    _pad_immutable: [u8; CACHE_LINE_SIZE - IMMUTABLE_LINE_USED],

    // --- Cache line 1: writer-hot publish cursor ---
    /// The current committed message ID; readers poll this to detect new messages.
    pub current_msg_id: AtomicMsgId,
    /// Published bytes used on this page, persisted immediately before each `Release` store of
    /// `current_msg_id` (so uncommitted deferred batches remain invisible to crash recovery).
    pub size_used: usize,
    /// Maximum aligned allocation size among published messages, persisted immediately before each
    /// `Release` store of `current_msg_id`.
    pub max_alloc_size: usize,
    _pad_writer: [u8; CACHE_LINE_SIZE - WRITER_LINE_USED],

    // --- Cache line 2: receiver join/leave refcounts ---
    /// Incremented by each receiver when it attaches to this page.
    pub receivers_joined_count: AtomicU16,
    /// Incremented by each receiver when it detaches/leaves this page.
    pub receivers_left_count: AtomicU16,
    _pad_receivers: [u8; CACHE_LINE_SIZE - RECEIVER_LINE_USED],

    /// Start of the message stream (cache-line aligned on page-aligned mappings).
    pub messages: [LlmpMsg; 0],
}

impl Debug for LlmpPage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LlmpPage")
            .field("magic", &self.magic)
            .field("channel_id", &self.channel_id)
            .field("page_seq", &self.page_seq)
            .field("size_total", &self.size_total)
            .field("sender_id", &self.sender_id)
            .field("recyclable", &self.recyclable)
            .field("current_msg_id", &self.current_msg_id)
            .field("size_used", &self.size_used)
            .field("max_alloc_size", &self.max_alloc_size)
            .field("receivers_joined_count", &self.receivers_joined_count)
            .field("receivers_left_count", &self.receivers_left_count)
            .finish_non_exhaustive()
    }
}

const _: () = assert!(align_of::<LlmpPage>() <= SHMEM_ALIGN);
const _: () = assert!(offset_of!(LlmpPage, magic) == 0);
const _: () = assert!(offset_of!(LlmpPage, current_msg_id) == CACHE_LINE_SIZE);
const _: () = assert!(offset_of!(LlmpPage, receivers_joined_count) == CACHE_LINE_SIZE * 2);
const _: () = assert!(size_of::<LlmpPage>() == CACHE_LINE_SIZE * 3);

impl LlmpPage {
    #[inline]
    pub(crate) unsafe fn receiver_joined(this: *const Self) {
        let count = unsafe { &(*this).receivers_joined_count };
        #[cfg(target_has_atomic = "16")]
        count.fetch_add(1, Ordering::AcqRel);
        #[cfg(not(target_has_atomic = "16"))]
        count.store(
            count.load(Ordering::Acquire).wrapping_add(1),
            Ordering::Release,
        );
    }

    #[inline]
    pub(crate) unsafe fn receiver_join_if_unjoined(this: *const Self) {
        let count = unsafe { &(*this).receivers_joined_count };
        #[cfg(target_has_atomic = "16")]
        {
            count.fetch_max(1, Ordering::AcqRel);
        }
        #[cfg(not(target_has_atomic = "16"))]
        if count.load(Ordering::Acquire) == 0 {
            count.store(1, Ordering::Release);
        }
    }

    #[inline]
    pub(crate) unsafe fn receiver_left(this: *const Self) {
        let count = unsafe { &(*this).receivers_left_count };
        #[cfg(target_has_atomic = "16")]
        count.fetch_add(1, Ordering::AcqRel);
        #[cfg(not(target_has_atomic = "16"))]
        count.store(
            count.load(Ordering::Acquire).wrapping_add(1),
            Ordering::Release,
        );
    }
}

const MAP_INFO_PAD: usize =
    (align_of::<usize>() - (ShMemId::LEN % align_of::<usize>())) % align_of::<usize>();

/// Message payload describing a shared map (used for new-client notices and inside [`LlmpPageLink`]).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(C)]
pub(crate) struct LlmpPayloadSharedMapInfo {
    /// The map size
    pub map_size: usize,
    /// The id of this map, as a NUL-terminated C string
    pub shm_str: [u8; ShMemId::LEN],
    /// Explicit zero padding so `write_unaligned` never writes uninit bytes.
    _pad: [u8; MAP_INFO_PAD],
}

const _: () = assert!(
    size_of::<LlmpPayloadSharedMapInfo>() == size_of::<usize>() + ShMemId::LEN + MAP_INFO_PAD
);

impl LlmpPayloadSharedMapInfo {
    #[inline]
    #[must_use]
    pub(crate) const fn new(map_size: usize, shm_str: [u8; ShMemId::LEN]) -> Self {
        Self {
            map_size,
            shm_str,
            _pad: [0; MAP_INFO_PAD],
        }
    }

    #[inline]
    #[must_use]
    pub(crate) const fn from_description(desc: ShMemDescription) -> Self {
        Self::new(desc.size, *desc.id.as_array())
    }
}

/// Sequenced link to a data page (used for EOP messages and anchor slots).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(C)]
pub(crate) struct LlmpPageLink {
    /// Monotonic sequence number of this page within its channel.
    pub page_seq: u64,
    /// Target shared-memory descriptor.
    pub map: LlmpPayloadSharedMapInfo,
}

const _: () =
    assert!(size_of::<LlmpPageLink>() == size_of::<u64>() + size_of::<LlmpPayloadSharedMapInfo>());

impl LlmpPageLink {
    #[inline]
    #[must_use]
    pub(crate) const fn from_description(page_seq: u64, desc: ShMemDescription) -> Self {
        Self {
            page_seq,
            map: LlmpPayloadSharedMapInfo::from_description(desc),
        }
    }

    #[cfg(feature = "std")]
    #[inline]
    #[must_use]
    pub(crate) fn to_description(self) -> ShMemDescription {
        ShMemDescription {
            id: ShMemId::from_array(&self.map.shm_str),
            size: self.map.map_size,
        }
    }
}

/// Expected page identity checked by [`LlmpSharedMap::try_existing_matching`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum ExpectedPage {
    /// Standard non-anchored page (`channel_id == 0`) with any `page_seq`.
    Unanchored,
    /// Standard non-anchored page (`channel_id == 0`) with a specific `page_seq`.
    UnanchoredSeq(u64),
    /// Specific page belonging to a [`crate::PageRetention::UnlinkAfter`] channel.
    #[cfg(feature = "std")]
    Anchored {
        channel_id: NonZeroU64,
        page_seq: u64,
    },
}

/// A rejected [`ShMem`] returned alongside the error so callers can release it cleanly.
pub(crate) struct RejectedShMem<SHM> {
    pub(crate) shmem: SHM,
    pub(crate) err: Error,
}

impl<SHM> RejectedShMem<SHM> {
    #[inline]
    pub(crate) fn release_into<SP: ShMemProvider<ShMem = SHM>>(mut self, sp: &mut SP) -> Error {
        sp.release_shmem(&mut self.shmem);
        self.err
    }
}

/// Whether [`llmp_page_init`] requires an uninitialized/deinitialized page or permits resetting
/// an already-initialized page in place.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum PageInitMode {
    Fresh,
    Reinit,
}

/// Whether a page may be recycled by a [`crate::PageRetention::PruneWhenDrained`] sender and
/// therefore kept in a refcounted [`crate::LlmpReceiver`]'s EOP mapping cache.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum PageReuse {
    /// Never recycled (`KeepForever`, `UnlinkAfter`, or non-standard/oversized pages).
    OneShot,
    /// Standard-size `PruneWhenDrained` page eligible for recycling and receiver EOP caching.
    Recyclable,
}

impl PageReuse {
    #[inline]
    pub(crate) const fn as_u8(self) -> u8 {
        match self {
            Self::OneShot => 0,
            Self::Recyclable => 1,
        }
    }

    #[inline]
    pub(crate) const fn from_u8(raw: u8) -> Self {
        if raw != 0 {
            Self::Recyclable
        } else {
            Self::OneShot
        }
    }
}

/// Get sharedmem from a page, verifying size bounds and [`LlmpPage`] alignment
/// without forming a `&[u8]` or `&mut [u8]` slice over the mapping.
#[inline]
pub(crate) unsafe fn shmem2page_mut<SHM: ShMem>(afl_shmem: &mut SHM) -> *mut LlmpPage {
    let map_size = afl_shmem.map_size();
    assert!(
        (LLMP_PAGE_HEADER_LEN + EOP_MSG_SIZE..=isize::MAX as usize).contains(&map_size),
        "Invalid LLMP ShMem size ({map_size})"
    );
    afl_shmem
        .as_mut_ptr_of::<LlmpPage>()
        .expect("Invalid LLMP ShMem alignment")
}

#[inline]
pub(crate) const unsafe fn llmp_page_messages_mut_ptr(page: *mut LlmpPage) -> *mut LlmpMsg {
    unsafe { page.byte_add(LLMP_PAGE_HEADER_LEN).cast::<LlmpMsg>() }
}

#[inline]
pub(crate) const unsafe fn llmp_msg_buf_mut_ptr(msg: *mut LlmpMsg) -> *mut u8 {
    unsafe { msg.cast::<u8>().add(size_of::<LlmpMsg>()) }
}

#[inline]
fn checked_msg_page_offset<SHM: ShMem>(
    map: &LlmpSharedMap<SHM>,
    msg: *const LlmpMsg,
) -> Option<usize> {
    let offset = msg.addr().checked_sub(unsafe { map.page() }.addr())?;
    (msg.is_aligned()
        && offset >= LLMP_PAGE_HEADER_LEN
        && offset.checked_add(size_of::<LlmpMsg>())? <= map.map_size)
        .then_some(offset)
}

#[inline]
pub(crate) const fn llmp_pad_len(msg_addr: usize, buf_len: usize) -> usize {
    const MASK: usize = LLMP_CFG_ALIGNNMENT - 1;
    if LLMP_CFG_ALIGNNMENT <= align_of::<LlmpMsg>() {
        let _ = msg_addr;
        (buf_len + MASK) & !MASK
    } else {
        let rem = ((msg_addr & MASK) + (size_of::<LlmpMsg>() & MASK) + (buf_len & MASK)) & MASK;
        buf_len + ((LLMP_CFG_ALIGNNMENT - rem) & MASK)
    }
}

/// Align `to_align` up to `LLMP_CFG_ALIGNNMENT` bytes.
#[inline]
const fn llmp_align(to_align: usize) -> usize {
    let mask = LLMP_CFG_ALIGNNMENT - 1;
    (to_align + mask) & !mask
}

/// Compute the next shared-memory size large enough for 2 messages of `max_alloc` bytes (or 1
/// message when doubling would exceed [`MAX_MAP_SIZE`]) plus EOP and page header, floored at
/// `initial_map_size`.
#[inline]
pub(crate) fn next_shmem_size(max_alloc: usize, initial_map_size: usize) -> usize {
    let overhead = EOP_MSG_SIZE + LLMP_PAGE_HEADER_LEN;
    let double_needed = max_alloc.saturating_mul(2).saturating_add(overhead);
    let min_needed = if double_needed <= MAX_MAP_SIZE {
        double_needed
    } else {
        max_alloc.saturating_add(overhead)
    };
    max(min_needed, initial_map_size)
        .checked_next_power_of_two()
        .filter(|&size| size <= MAX_MAP_SIZE)
        .expect("next_shmem_size exceeded MAX_MAP_SIZE")
}

/// Reads the stored message offset for the given `env_name` (by appending `_OFFSET`).
/// If the content of the env is `_NULL`, returns [`Option::None`].
#[cfg(feature = "std")]
#[inline]
pub(crate) fn msg_offset_from_env(env_name: &str) -> Result<Option<u64>, Error> {
    let msg_offset_str = env::var(format!("{env_name}_OFFSET"))?;
    Ok(if msg_offset_str == NULL_ENV_STR {
        None
    } else {
        Some(msg_offset_str.parse()?)
    })
}

/// Initialize a new [`LlmpPage`].
///
/// # Safety
/// Will write to the raw SHM page header; safe for valid, exclusively owned [`ShMem`] regions.
pub(crate) unsafe fn llmp_page_init<SHM: ShMem>(
    shmem: &mut SHM,
    sender_id: ClientId,
    channel_id: Option<NonZeroU64>,
    page_seq: u64,
    reuse: PageReuse,
    mode: PageInitMode,
) -> *mut LlmpPage {
    unsafe {
        #[cfg(feature = "llmp_debug")]
        log::trace!("llmp_page_init: shmem {shmem:?}");
        let map_size = shmem.map_size();
        let page = shmem2page_mut(shmem);
        if mode == PageInitMode::Fresh {
            assert!(
                (*page).magic.load_acquire() != PAGE_INITIALIZED_MAGIC,
                "Tried to initialize page {page:?} twice (for shmem {shmem:?})"
            );
        }

        // On targets without 64-bit atomics, order any prior `PAGE_PARKED_MAGIC` or
        // `PAGE_DEINITIALIZED_MAGIC` store before overwriting `channel_id`/`page_seq`, pairing
        // with `validate_page_header`'s `Acquire` fence.
        #[cfg(not(target_has_atomic = "64"))]
        fence(Ordering::Release);
        (*page)
            .channel_id
            .store_relaxed(channel_id.map_or(0, NonZeroU64::get));
        (*page).page_seq.store_relaxed(page_seq);
        (*page).sender_id = sender_id;
        (*page).recyclable = reuse.as_u8();
        (*page).current_msg_id.store(0, Ordering::Relaxed);
        (*page).max_alloc_size = 0;
        (*page).size_total = map_size - LLMP_PAGE_HEADER_LEN;
        (*page).size_used = 0;
        let first_msg = llmp_page_messages_mut_ptr(page);
        (*first_msg).message_id = MessageId(0);
        (*first_msg).tag = LLMP_TAG_UNSET;
        (*page).receivers_left_count.store(0, Ordering::Relaxed);
        (*page).receivers_joined_count.store(0, Ordering::Relaxed);
        // Publish `magic` last with `Release` so readers probing a freshly allocated or
        // reused segment with `load_acquire` observe all header fields initialized.
        (*page).magic.store_release(PAGE_INITIALIZED_MAGIC);
        page
    }
}

/// A thin wrapper around a [`ShMem`] implementation containing an initialized [`LlmpPage`].
pub struct LlmpSharedMap<SHM> {
    /// Shmem containing the actual page
    pub(crate) shmem: SHM,
    pub(crate) id: ShMemId,
    pub(crate) page: *mut LlmpPage,
    pub(crate) map_size: usize,
}

impl<SHM> Debug for LlmpSharedMap<SHM> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LlmpSharedMap")
            .field("id", &self.id)
            .field("page", &self.page)
            .field("map_size", &self.map_size)
            .finish_non_exhaustive()
    }
}

// # Safety
// `self.page` aliases the address-stable mapping owned by `self.shmem`, and raw accesses remain `unsafe`.
unsafe impl<SHM: Send> Send for LlmpSharedMap<SHM> {}
unsafe impl<SHM: Sync> Sync for LlmpSharedMap<SHM> {}

impl<SHM> LlmpSharedMap<SHM>
where
    SHM: ShMem,
{
    /// Creates a new page, initializing the passed shared mem struct.
    pub fn new(sender: ClientId, new_shmem: SHM) -> Self {
        Self::new_with_identity(sender, None, 0, PageReuse::OneShot, new_shmem)
    }

    pub(crate) fn new_with_identity(
        sender: ClientId,
        channel_id: Option<NonZeroU64>,
        page_seq: u64,
        reuse: PageReuse,
        mut new_shmem: SHM,
    ) -> Self {
        let id = new_shmem.id();
        let map_size = new_shmem.map_size();
        #[cfg(feature = "llmp_debug")]
        log::info!("LLMP_DEBUG: Initializing map on {id} with size {map_size}");

        let page = unsafe {
            llmp_page_init(
                &mut new_shmem,
                sender,
                channel_id,
                page_seq,
                reuse,
                PageInitMode::Fresh,
            )
        };
        Self {
            shmem: new_shmem,
            id,
            page,
            map_size,
        }
    }

    #[inline]
    #[must_use]
    pub(crate) fn channel_id(&self) -> Option<NonZeroU64> {
        // # Safety
        // `self.page` is a valid initialized `LlmpPage` and `channel_id` is atomic.
        NonZeroU64::new(unsafe { (*self.page()).channel_id.load_relaxed() })
    }

    /// Maps and wraps an existing initialized page.
    pub fn existing(mut existing_shmem: SHM) -> Self {
        let id = existing_shmem.id();
        let map_size = existing_shmem.map_size();
        #[cfg(feature = "llmp_debug")]
        log::info!("LLMP_DEBUG: Using existing map {id} with size {map_size}");

        let page = unsafe { shmem2page_mut(&mut existing_shmem) };
        let ret = Self {
            shmem: existing_shmem,
            id,
            page,
            map_size,
        };
        unsafe {
            let page = ret.page();
            assert!(
                (*page).magic.load_acquire() == PAGE_INITIALIZED_MAGIC,
                "Map was not priviously initialized at {ret:?}"
            );
            let max_size_total = map_size - LLMP_PAGE_HEADER_LEN;
            let size_total = (*page).size_total;
            assert!(
                size_total <= max_size_total,
                "Corrupted LLMP page size_total at {ret:?} (size_total={size_total}, max={max_size_total})"
            );
        }
        ret
    }

    /// Non-panicking attach that verifies `magic`, expected identity, and `size_total` without
    /// forming a slice over `existing_shmem` or mutating the page.
    pub(crate) fn try_existing_matching(
        mut existing_shmem: SHM,
        expected: ExpectedPage,
    ) -> Result<Self, RejectedShMem<SHM>> {
        let map_size = existing_shmem.map_size();
        if !(LLMP_PAGE_HEADER_LEN + EOP_MSG_SIZE..=isize::MAX as usize).contains(&map_size) {
            return Err(RejectedShMem {
                shmem: existing_shmem,
                err: Error::illegal_state(format!("Invalid LLMP ShMem size ({map_size})")),
            });
        }
        let Some(page) = existing_shmem.as_mut_ptr_of::<LlmpPage>() else {
            return Err(RejectedShMem {
                shmem: existing_shmem,
                err: Error::illegal_state("Invalid LLMP ShMem alignment"),
            });
        };
        // # Safety
        // `page` was just checked to be non-null, aligned for `LlmpPage`, and backed by
        // `map_size >= LLMP_PAGE_HEADER_LEN + EOP_MSG_SIZE` bytes of `existing_shmem`.
        if let Err(err) = unsafe { Self::validate_page_header(page, map_size, expected) } {
            return Err(RejectedShMem {
                shmem: existing_shmem,
                err,
            });
        }
        let id = existing_shmem.id();
        Ok(Self {
            shmem: existing_shmem,
            id,
            page,
            map_size,
        })
    }

    /// Validate a mapped page's header (`magic`, identity, `size_total`) without mutating it.
    ///
    /// # Safety
    /// `page` must be non-null, properly aligned for [`LlmpPage`], and point to a live,
    /// initialized shared-memory mapping of at least `map_size >= LLMP_PAGE_HEADER_LEN` bytes.
    pub(crate) unsafe fn validate_page_header(
        page: *const LlmpPage,
        map_size: usize,
        expected: ExpectedPage,
    ) -> Result<(), Error> {
        // # Safety
        // Caller guarantees `page` is aligned and in-bounds for `LlmpPage`. `magic`, `channel_id`,
        // and `page_seq` are all atomic, so probing a concurrently initialized or reused segment
        // is race-free. Non-atomic `size_total` is read only after `magic` (`Acquire`) and
        // expected identity match.
        unsafe {
            let magic = (*page).magic.load_acquire();
            let actual_channel = NonZeroU64::new((*page).channel_id.load_relaxed());
            if matches!(
                expected,
                ExpectedPage::Unanchored | ExpectedPage::UnanchoredSeq(_)
            ) && actual_channel.is_some()
            {
                return Err(Error::illegal_argument(
                    "Cannot attach directly to an UnlinkAfter data page; attach via its anchor page",
                ));
            }
            if magic != PAGE_INITIALIZED_MAGIC {
                return Err(Error::illegal_state(format!(
                    "LLMP page magic mismatch (got {magic:#x}, expected {PAGE_INITIALIZED_MAGIC:#x})"
                )));
            }
            let actual_seq = if matches!(expected, ExpectedPage::Unanchored) {
                None
            } else {
                Some((*page).page_seq.load_relaxed())
            };
            #[cfg(not(target_has_atomic = "64"))]
            {
                // Pairs with `fence(Release)` in `llmp_page_init`: any subsequent invalidation
                // clears `magic` before re-initializing `channel_id`/`page_seq`.
                fence(Ordering::Acquire);
                if (*page).magic.load_relaxed() != PAGE_INITIALIZED_MAGIC {
                    return Err(Error::illegal_state("LLMP page magic changed during probe"));
                }
            }
            match expected {
                ExpectedPage::Unanchored => {}
                ExpectedPage::UnanchoredSeq(page_seq) => {
                    if actual_seq != Some(page_seq) {
                        return Err(Error::illegal_state(format!(
                            "LLMP page sequence mismatch (expected seq {page_seq}, got {actual_seq:?})"
                        )));
                    }
                }
                #[cfg(feature = "std")]
                ExpectedPage::Anchored {
                    channel_id,
                    page_seq,
                } => {
                    if actual_channel != Some(channel_id) || actual_seq != Some(page_seq) {
                        return Err(Error::illegal_state(format!(
                            "LLMP page identity mismatch (expected channel {channel_id:#x} seq {page_seq}, got channel {actual_channel:?} seq {actual_seq:?})"
                        )));
                    }
                }
            }
            let max_size_total = map_size - LLMP_PAGE_HEADER_LEN;
            let size_total = (*page).size_total;
            if size_total > max_size_total {
                return Err(Error::illegal_state(format!(
                    "Corrupted LLMP page size_total ({size_total} > {max_size_total})"
                )));
            }
        }
        Ok(())
    }

    // Use cached `id` and `map_size` so we never recompute `id()` or invoke a third-party
    // `ShMem`'s default dereferencing `map_size()` over a live shared page.
    #[inline]
    #[must_use]
    pub(crate) const fn description(&self) -> ShMemDescription {
        ShMemDescription {
            size: self.map_size,
            id: self.id,
        }
    }

    #[cfg(feature = "std")]
    pub(crate) unsafe fn write_to_env(&self, env_name: &str) {
        unsafe { self.description().write_to_env(env_name) };
    }

    /// Registers a receiver join slot on the containing page.
    /// The sender may prune and reuse the page once all joined receivers have left.
    #[inline]
    pub fn mark_safe_to_unmap(&mut self) {
        unsafe {
            LlmpPage::receiver_joined(self.page_mut());
        }
    }

    /// Get the unsafe ptr to this page, situated on the shared map.
    ///
    /// # Safety
    /// The unsafe page pointer is obviously unsafe.
    #[inline]
    pub unsafe fn page_mut(&mut self) -> *mut LlmpPage {
        self.page
    }

    /// Get the unsafe ptr to this page, situated on the shared map.
    ///
    /// # Safety
    /// The unsafe page pointer is obviously unsafe.
    #[inline]
    pub unsafe fn page(&self) -> *const LlmpPage {
        self.page.cast_const()
    }

    /// Gets the offset of a message on this page.
    /// Will return [`Error::illegal_argument`] if `msg` is not on page.
    ///
    /// # Safety
    /// `msg` must point to a valid message or be safely checkable against page bounds.
    pub unsafe fn msg_to_offset(&self, msg: *const LlmpMsg) -> Result<u64, Error> {
        if let Some(page_offset) = checked_msg_page_offset(self, msg) {
            Ok((page_offset - LLMP_PAGE_HEADER_LEN) as u64)
        } else {
            let page = unsafe { self.page() };
            Err(Error::illegal_argument(format!(
                "Message ({msg:p}) not in page ({page:p})"
            )))
        }
    }

    /// Retrieve the stored msg from `env_name` + `_OFFSET`.
    #[cfg(feature = "std")]
    pub fn msg_from_env(&mut self, map_env_name: &str) -> Result<*mut LlmpMsg, Error> {
        match msg_offset_from_env(map_env_name)? {
            Some(offset) => self.msg_from_offset(offset),
            None => Ok(ptr::null_mut()),
        }
    }

    /// Store this msg offset to `env_name` + `_OFFSET` env variable.
    ///
    /// # Safety
    /// Alters the process environment; call only while no other thread reads or writes it.
    #[cfg(feature = "std")]
    pub unsafe fn msg_to_env(&self, msg: *const LlmpMsg, map_env_name: &str) -> Result<(), Error> {
        if msg.is_null() {
            unsafe { env::set_var(format!("{map_env_name}_OFFSET"), NULL_ENV_STR) };
        } else {
            unsafe {
                env::set_var(
                    format!("{map_env_name}_OFFSET"),
                    format!("{}", self.msg_to_offset(msg)?),
                );
            };
        }
        Ok(())
    }

    /// Gets this message from this page, at the indicated offset.
    /// Will return [`Error::illegal_argument`] if the offset is out of bounds or unaligned.
    pub fn msg_from_offset(&mut self, offset: u64) -> Result<*mut LlmpMsg, Error> {
        let page = unsafe { self.page_mut() };
        let page_size = self.map_size.saturating_sub(size_of::<LlmpPage>());
        let Some(offset) = usize::try_from(offset).ok().filter(|offset| {
            offset.is_multiple_of(align_of::<LlmpMsg>())
                && offset
                    .checked_add(size_of::<LlmpMsg>())
                    .is_some_and(|end| end <= page_size)
        }) else {
            return Err(Error::illegal_argument(format!(
                "Msg offset out of bounds or unaligned (size: {page_size}, requested offset: {offset})"
            )));
        };
        unsafe { Ok(llmp_page_messages_mut_ptr(page).byte_add(offset)) }
    }
}
