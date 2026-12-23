//! Shared-memory page layout, message framing, alignment helpers, and [`LlmpSharedMap`].

#[cfg(any(not(target_pointer_width = "64"), not(target_has_atomic = "64")))]
use core::sync::atomic::AtomicU32;
#[cfg(any(target_pointer_width = "64", target_has_atomic = "64"))]
use core::sync::atomic::AtomicU64;
#[cfg(not(target_has_atomic = "64"))]
use core::sync::atomic::fence;
use core::{
    cmp::max,
    fmt::Debug,
    mem::size_of,
    num::NonZeroU64,
    ptr, slice,
    sync::atomic::{AtomicU16, Ordering},
};
#[cfg(feature = "std")]
use std::env;

use libafl_core::{ClientId, Error, format};
use shmem_providers::{SHMEM_ALIGN, ShMem, ShMemDescription, ShMemId, ShMemProvider};

#[cfg(feature = "std")]
use crate::NULL_ENV_STR;
use crate::{
    BrokerId, Flags, LLMP_CFG_ALIGNNMENT, LLMP_CFG_INITIAL_MAP_SIZE, LLMP_TAG_UNSET, MessageId, Tag,
};

/// Magic indicating that a got initialized correctly
pub(crate) const PAGE_INITIALIZED_MAGIC: u64 = 0x1A1A1A1A1A1A1AF1;

/// Magic indicating that a got deinitialized correctly, after use
pub(crate) const PAGE_DEINITIALIZED_MAGIC: u64 = 0xDEADC0FEAF1BEEF1;

/// First monotonic data-page sequence number assigned by [`crate::LlmpSender::new`].
pub(crate) const FIRST_PAGE_SEQ: u64 = 1;

/// Size of a new page message, header, payload, and alignment
pub(crate) const EOP_MSG_SIZE: usize = llmp_align(size_of::<LlmpMsg>() + size_of::<LlmpPageLink>());
/// The header length of a llmp page in a shared map (until messages start)
pub(crate) const LLMP_PAGE_HEADER_LEN: usize = size_of::<LlmpPage>();

const _: () = assert!(
    LLMP_CFG_ALIGNNMENT.is_power_of_two() && LLMP_CFG_ALIGNNMENT >= align_of::<LlmpMsg>(),
    "LLMP_CFG_ALIGNNMENT must be a power of two and at least align_of::<LlmpMsg>() so padded message slots remain aligned"
);

/// Max payload length guaranteeing `next_shmem_size` never overflows `usize`.
pub(crate) const LLMP_MAX_ALLOC_BUF_LEN: usize = (1usize << (usize::BITS - 2))
    - LLMP_PAGE_HEADER_LEN
    - EOP_MSG_SIZE
    - size_of::<LlmpMsg>()
    - LLMP_CFG_ALIGNNMENT;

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

/// Message sent over the "wire"
#[derive(Debug, Copy, Clone)]
#[repr(C)]
pub struct LlmpMsg {
    /// A tag
    pub tag: Tag, //u32
    /// Sender of this message
    pub sender: ClientId, //u32
    /// ID of another Broker, for b2b messages
    pub broker: BrokerId, //u32
    /// flags, currently only used for indicating compression
    pub flags: Flags, //u32
    /// The message ID, unique per page
    pub message_id: MessageId, //u64 on 64 bit, else u32
    /// Buffer length as specified by the user
    pub buf_len: u64,
    /// (Actual) buffer length after padding
    // Padding makes sure the next msg is aligned.
    pub buf_len_padded: u64,
    /// The actual payload buf
    // We try to keep the start of buf 64-bit aligned!
    pub buf: [u8; 0],
}

/// The message we receive
impl LlmpMsg {
    /// Gets the buffer from a raw pointer to a message as a slice, with the correct length.
    ///
    /// # Safety
    /// `this` and its `buf_len` payload bytes must be valid, initialized, and not concurrently mutated.
    #[must_use]
    pub unsafe fn as_slice_raw<'a>(this: *const Self) -> &'a [u8] {
        unsafe {
            let ptr = (this as *const u8).add(size_of::<Self>());
            let len =
                usize::try_from((*this).buf_len).expect("LlmpMsg::buf_len exceeds usize::MAX");
            slice::from_raw_parts(ptr, len)
        }
    }

    /// Gets the buffer from a raw pointer to a message as a mutable slice, with the correct length.
    ///
    /// # Safety
    /// `this` and its `buf_len` payload bytes must be valid, initialized, and exclusively accessed.
    #[must_use]
    pub unsafe fn as_slice_mut_raw<'a>(this: *mut Self) -> &'a mut [u8] {
        unsafe {
            let ptr = (this as *mut u8).add(size_of::<Self>());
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
        let max_buf_len = (map.map_size - offset - size_of::<LlmpMsg>()) as u64;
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
            let buf_addr = (ptr::from_ref(self) as usize) + size_of::<Self>();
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
            let buf_addr = (ptr::from_ref(self) as usize) + size_of::<Self>();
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

/// Contents of the share mem pages, used by llmp internally
#[derive(Debug)]
#[repr(C)]
pub struct LlmpPage {
    /// to check if this page got initialized properly (published last with `Release`)
    pub magic: AtomicPageU64,
    /// Unique non-zero channel identifier for `PageRetention::UnlinkAfter` ABA checks (`0` otherwise)
    pub channel_id: AtomicPageU64,
    /// Monotonic page sequence number within the channel for ABA checks and skip accounting
    pub page_seq: AtomicPageU64,
    /// The id of the sender
    pub sender_id: ClientId,
    /// Set to != 1 by the receiver, once it got mapped.
    /// It's not safe for the sender to unmap this page before
    /// (The os may have tidied up the memory when the receiver starts to map)
    pub receivers_joined_count: AtomicU16,
    /// Set to != 1 by the receiver, once it left again after joining.
    /// It's not safe for the sender to re-map this page before this is equal to `receivers_joined_count`
    pub receivers_left_count: AtomicU16,
    #[cfg(target_pointer_width = "64")]
    /// The current message ID
    /// It also servers to know whether the next message can be read or not.
    pub current_msg_id: AtomicU64,
    #[cfg(not(target_pointer_width = "64"))]
    /// The current message ID
    pub current_msg_id: AtomicU32,
    /// How much space is available on this page in bytes
    pub size_total: usize,
    /// How much space is used on this page in bytes
    pub size_used: usize,
    /// The maximum amount of bytes that ever got allocated on this page in one go.
    /// An inidactor of what to use as size for future pages
    pub max_alloc_size: usize,
    /// Pointer to the messages, from here on.
    pub messages: [LlmpMsg; 0],
}

const _: () = assert!(align_of::<LlmpPage>() <= SHMEM_ALIGN);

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

/// Message payload describing a shared map (used for new-client notices and inside [`LlmpPageLink`]).
/// This is an internal message!
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(C)]
pub(crate) struct LlmpPayloadSharedMapInfo {
    /// The map size
    pub map_size: usize,
    /// The id of this map, as a NUL-terminated C string
    pub shm_str: [u8; ShMemId::LEN],
}

impl LlmpPayloadSharedMapInfo {
    #[inline]
    #[must_use]
    pub(crate) const fn from_description(desc: ShMemDescription) -> Self {
        Self {
            map_size: desc.size,
            shm_str: *desc.id.as_array(),
        }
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
    /// Standard non-anchored page (`channel_id == 0`).
    Unanchored,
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

/// Get sharedmem from a page, verifying minimum size and [`LlmpPage`] alignment
/// without forming a `&[u8]` or `&mut [u8]` slice over the mapping.
#[inline]
pub(crate) unsafe fn shmem2page_mut<SHM: ShMem>(afl_shmem: &mut SHM) -> *mut LlmpPage {
    let map_size = afl_shmem.map_size();
    assert!(
        map_size >= LLMP_PAGE_HEADER_LEN + EOP_MSG_SIZE,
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
    unsafe { (msg as *mut u8).add(size_of::<LlmpMsg>()) }
}

#[inline]
pub(crate) fn checked_msg_page_offset<SHM: ShMem>(
    map: &LlmpSharedMap<SHM>,
    msg: *const LlmpMsg,
) -> Option<usize> {
    let offset = (msg as usize).checked_sub(unsafe { map.page() } as usize)?;
    (msg.is_aligned()
        && offset >= LLMP_PAGE_HEADER_LEN
        && offset.checked_add(size_of::<LlmpMsg>())? <= map.map_size)
        .then_some(offset)
}

#[inline]
pub(crate) fn llmp_msg_in_map<SHM: ShMem>(map: &LlmpSharedMap<SHM>, msg: *const LlmpMsg) -> bool {
    checked_msg_page_offset(map, msg).is_some()
}

#[inline]
pub(crate) const fn llmp_pad_len(msg_addr: usize, buf_len: usize) -> usize {
    const MASK: usize = LLMP_CFG_ALIGNNMENT - 1;
    let rem = ((msg_addr & MASK) + (size_of::<LlmpMsg>() & MASK) + (buf_len & MASK)) & MASK;
    buf_len + ((LLMP_CFG_ALIGNNMENT - rem) & MASK)
}

/// Align the page to `LLMP_CFG_ALIGNNMENT=64` bytes
#[inline]
const fn llmp_align(to_align: usize) -> usize {
    // check if we need to align first
    if LLMP_CFG_ALIGNNMENT == 0 {
        return to_align;
    }
    // Then do the alignment
    let modulo = to_align % LLMP_CFG_ALIGNNMENT;
    if modulo == 0 {
        to_align
    } else {
        to_align + LLMP_CFG_ALIGNNMENT - modulo
    }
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

/// In case we don't have enough space, make sure the next page will be large
/// enough. For now, we want to have at least enough space to store 2 of the
/// largest messages we encountered (plus message one `new_page` message).
#[inline]
pub(crate) fn next_shmem_size(max_alloc: usize) -> usize {
    let min_needed = max_alloc
        .saturating_mul(2)
        .saturating_add(EOP_MSG_SIZE)
        .saturating_add(LLMP_PAGE_HEADER_LEN);
    max(min_needed, LLMP_CFG_INITIAL_MAP_SIZE - 1)
        .checked_next_power_of_two()
        .expect("next_shmem_size overflowed usize")
}

/// Whether [`llmp_page_init`] requires an uninitialized/deinitialized page or permits resetting
/// an already-initialized page in place.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum PageInitMode {
    Fresh,
    Reinit,
}

/// Initialize a new `llmp_page`. The size should be relative to
/// `llmp_page->messages`
///
/// # Safety
/// Will write to the raw SHM page header, should be safe for correct [`ShMem`] implementations
pub(crate) unsafe fn llmp_page_init<SHM: ShMem>(
    shmem: &mut SHM,
    sender_id: ClientId,
    channel_id: Option<NonZeroU64>,
    page_seq: u64,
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

        // On targets without 64-bit atomics, order any prior `PAGE_DEINITIALIZED_MAGIC` store
        // before overwriting `channel_id`/`page_seq`, pairing with `try_existing_matching`'s
        // `Acquire` fence.
        #[cfg(not(target_has_atomic = "64"))]
        fence(Ordering::Release);
        (*page)
            .channel_id
            .store_relaxed(channel_id.map_or(0, NonZeroU64::get));
        (*page).page_seq.store_relaxed(page_seq);
        (*page).sender_id = sender_id;
        (*page).current_msg_id.store(0, Ordering::Relaxed);
        (*page).max_alloc_size = 0;
        // Don't forget to subtract our own header size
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

/// Get the next pointer and make sure it's in the current page, and has enough space.
///
/// # Safety
/// Will dereference `last_msg`
#[inline]
pub(crate) unsafe fn llmp_next_msg_ptr_checked<SHM: ShMem>(
    map: &mut LlmpSharedMap<SHM>,
    last_msg: *const LlmpMsg,
    alloc_size: usize,
) -> Result<*mut LlmpMsg, Error> {
    let Some(last_off) = checked_msg_page_offset(map, last_msg) else {
        return Err(Error::illegal_state(
            "last_msg is misaligned or outside sharedmap bounds",
        ));
    };
    unsafe {
        let padded = (*last_msg).buf_len_padded;
        let next_off = usize::try_from(padded)
            .ok()
            .and_then(|p| last_off.checked_add(size_of::<LlmpMsg>())?.checked_add(p));
        let page = map.page_mut();
        if let Some(off) = next_off
            && off
                .checked_add(alloc_size)
                .is_some_and(|end| end <= map.map_size)
        {
            let next_ptr = page.byte_add(off).cast::<LlmpMsg>();
            if next_ptr.is_aligned() {
                return Ok(next_ptr);
            }
        }
        Err(Error::illegal_state(format!(
            "Inconsistent data on sharedmap, or Bug (next_off was {next_off:?}, page was {page:p})"
        )))
    }
}

/// A page wrapper
pub struct LlmpSharedMap<SHM> {
    /// Shmem containg the actual (unsafe) page,
    /// shared between one `LlmpSender` and one `LlmpReceiver`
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

// SAFETY: `self.page` aliases the address-stable mapping owned by `self.shmem`, and raw accesses remain `unsafe`.
unsafe impl<SHM: Send> Send for LlmpSharedMap<SHM> {}
unsafe impl<SHM: Sync> Sync for LlmpSharedMap<SHM> {}

// TODO: May be obsolete
/// The page struct, placed on a shared mem instance.
/// A thin wrapper around a [`ShMem`] implementation, with `llmp`-specific functionality
impl<SHM> LlmpSharedMap<SHM>
where
    SHM: ShMem,
{
    /// Creates a new page, initializing the passed shared mem struct
    pub fn new(sender: ClientId, new_shmem: SHM) -> Self {
        Self::new_with_identity(sender, None, 0, new_shmem)
    }

    pub(crate) fn new_with_identity(
        sender: ClientId,
        channel_id: Option<NonZeroU64>,
        page_seq: u64,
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

    /// Maps and wraps an existing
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
        if map_size < LLMP_PAGE_HEADER_LEN + EOP_MSG_SIZE {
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
        // `page` is aligned and in-bounds for `LlmpPage`. `magic`, `channel_id`, and `page_seq`
        // are all atomic, so probing a concurrently initialized or reused segment is race-free.
        // Non-atomic `size_total` is read only after `magic` (`Acquire`) and identity match our
        // expected live page (which cannot be reclaimed while we hold `existing_shmem` attached).
        let validate = || -> Result<(), Error> {
            unsafe {
                let magic = (*page).magic.load_acquire();
                let actual_channel = NonZeroU64::new((*page).channel_id.load_relaxed());
                if matches!(expected, ExpectedPage::Unanchored) && actual_channel.is_some() {
                    return Err(Error::illegal_argument(
                        "Cannot attach directly to an UnlinkAfter data page; attach via its anchor page",
                    ));
                }
                if magic != PAGE_INITIALIZED_MAGIC {
                    return Err(Error::illegal_state(format!(
                        "LLMP page magic mismatch (got {magic:#x}, expected {PAGE_INITIALIZED_MAGIC:#x})"
                    )));
                }
                #[cfg(feature = "std")]
                let actual_seq = match expected {
                    ExpectedPage::Unanchored => None,
                    ExpectedPage::Anchored { .. } => Some((*page).page_seq.load_relaxed()),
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
                #[cfg(feature = "std")]
                if let ExpectedPage::Anchored {
                    channel_id,
                    page_seq,
                } = expected
                    && (actual_channel != Some(channel_id) || actual_seq != Some(page_seq))
                {
                    return Err(Error::illegal_state(format!(
                        "LLMP page identity mismatch (expected channel {channel_id:#x} seq {page_seq}, got channel {actual_channel:?} seq {actual_seq:?})"
                    )));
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
        };
        if let Err(err) = validate() {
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
        // # Safety
        // Caller guarantees single-threaded environment access.
        unsafe { self.description().write_to_env(env_name) };
    }

    /// Registers a receiver join slot on the containing page.
    /// The sender may prune and reuse the page once all joined receivers have left.
    #[inline]
    pub fn mark_safe_to_unmap(&mut self) {
        // # Safety
        // No user-provided potentially unsafe parameters.
        unsafe {
            LlmpPage::receiver_joined(self.page_mut());
        }
    }

    /// Get the unsafe ptr to this page, situated on the shared map
    /// # Safety
    /// The unsafe page pointer is obviously unsafe.
    #[inline]
    pub unsafe fn page_mut(&mut self) -> *mut LlmpPage {
        self.page
    }

    /// Get the unsafe ptr to this page, situated on the shared map
    /// # Safety
    /// The unsafe page pointer is obviously unsafe.
    #[inline]
    pub unsafe fn page(&self) -> *const LlmpPage {
        self.page.cast_const()
    }

    /// Gets the offset of a message on this here page.
    /// Will return [`crate::Error::illegal_argument`] error if msg is not on page.
    ///
    /// # Safety
    /// This dereferences msg, make sure to pass a proper pointer to it.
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
    /// It will restore the stored offset by `env_name` and return the message.
    #[cfg(feature = "std")]
    pub fn msg_from_env(&mut self, map_env_name: &str) -> Result<*mut LlmpMsg, Error> {
        match msg_offset_from_env(map_env_name)? {
            Some(offset) => self.msg_from_offset(offset),
            None => Ok(ptr::null_mut()),
        }
    }

    /// Store this msg offset to `env_name` + `_OFFSET` env variable.
    /// It can be restored using [`LlmpSharedMap::msg_from_env()`] with the same `env_name` later.
    ///
    /// # Safety
    /// This function will dereference the msg ptr, make sure it's valid.
    #[cfg(feature = "std")]
    pub unsafe fn msg_to_env(&self, msg: *const LlmpMsg, map_env_name: &str) -> Result<(), Error> {
        if msg.is_null() {
            // TODO: Audit that the environment access only happens in single-threaded code.
            unsafe { env::set_var(format!("{map_env_name}_OFFSET"), NULL_ENV_STR) };
        } else {
            // TODO: Audit that the environment access only happens in single-threaded code.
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
    /// Will return [`crate::Error::illegal_argument`] error if the offset is out of bounds or unaligned.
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
