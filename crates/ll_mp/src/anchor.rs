//! Permanent anchor page and retention policy for opt-in 1-to-many LLMP page unlinking.
//!
//! When an [`crate::LlmpSender`] uses [`crate::PageRetention::UnlinkAfter`], it allocates a
//! single permanent [`LlmpAnchorPage`] (`P0`, sized to `size_of::<LlmpAnchorPage>()` so the OS
//! backs it with one page regardless of host page size) and hands `P0`'s [`ShMemDescription`] to
//! new receivers instead of the first data page. Data pages remain immutable once sealed (their
//! end-of-page links still point to `P_{k+1}`), so the per-message send/receive hot path is
//! untouched.
//!
//! Before unlinking and dropping one or more expired sealed pages, the single writer publishes
//! the new oldest live data page into `P0` using a double-buffered atomic-word seqlock:
//! - Writer: `fence(Release)` (ordering the previous `active_seq` store before overwriting the
//!   inactive slot), `Relaxed` atomic stores into the inactive slot, then
//!   `active_seq.store(s + 1, Release)`.
//! - Reader: `s1 = active_seq.load(Acquire)`, `Relaxed` atomic loads from `slots[slot_index(s1)]`,
//!   `fence(Acquire)`, `s2 = active_seq.load(Relaxed)`; accept iff `s1 == s2`.
//!
//! If the writer crashes mid-update, `active_seq` still selects the untouched active slot, so
//! readers never deadlock or spin on an odd sequence number. Because every slot field is atomic,
//! concurrent reads and writes on a discarded sample are free of data races. No CAS/RMW
//! instructions are used, and 64-bit atomics are used only when `target_has_atomic = "64"`
//! (falling back to 32-bit atomics otherwise).

use alloc::vec::Vec;
#[cfg(target_has_atomic = "64")]
use core::sync::atomic::AtomicU64;
use core::{
    fmt::Debug,
    hash::{BuildHasher, Hash},
    hint,
    mem::{offset_of, size_of},
    num::{NonZeroU64, NonZeroUsize},
    sync::atomic::{AtomicU32, AtomicUsize, Ordering, fence},
    time::Duration,
};
use std::{collections::hash_map::RandomState, env, time::Instant};

use libafl_core::{ClientId, Error, format};
use serde::{Deserialize, Serialize};
use shmem_providers::{SHMEM_ALIGN, ShMem, ShMemDescription, ShMemId, ShMemProvider};

use crate::{
    AtomicPageU64, LlmpPage, LlmpPageLink, LlmpPayloadSharedMapInfo, LlmpSharedMap,
    PAGE_DEINITIALIZED_MAGIC, PAGE_INITIALIZED_MAGIC, PAGE_PARKED_MAGIC, PageInitMode, PageReuse,
    RejectedShMem, llmp_page_init, max_reusable_pages, split_u64,
};

/// Requested byte size of the permanent 1-to-many broadcast anchor mapping.
///
/// Derived directly from [`LlmpAnchorPage`] so no OS page size is assumed; OS-backed providers
/// round up to a single host page (e.g. 4 KiB, 16 KiB, or 64 KiB).
pub(crate) const LLMP_ANCHOR_MAP_SIZE: usize = size_of::<LlmpAnchorPage>();

/// Magic identifying an initialized [`LlmpAnchorPage`].
/// Both 32-bit halves are non-zero and distinct from [`PAGE_INITIALIZED_MAGIC`],
/// [`PAGE_PARKED_MAGIC`], and [`PAGE_DEINITIALIZED_MAGIC`].
pub(crate) const PAGE_ANCHOR_MAGIC: u64 = 0xA4C0_0001_AF1A_4C01;

/// Environment variable suffixes storing anchored-receiver restoration metadata.
pub(crate) const ENV_ANCHOR_SUFFIX: &str = "_ANCHOR";
pub(crate) const ENV_CHANNEL_ID_SUFFIX: &str = "_CHANNEL_ID";
pub(crate) const ENV_PAGE_SEQ_SUFFIX: &str = "_PAGE_SEQ";

/// Number of `u32` words needed to store a [`ShMemId`]'s backing array.
const SHM_ID_WORDS: usize = ShMemId::LEN / size_of::<u32>();

/// Number of double-buffered slots in [`LlmpAnchorPage`].
const ANCHOR_SLOT_COUNT: usize = 2;

#[cfg(target_has_atomic = "64")]
type SeqWord = u64;
#[cfg(target_has_atomic = "64")]
type AtomicSeqWord = AtomicU64;
#[cfg(not(target_has_atomic = "64"))]
type SeqWord = u32;
#[cfg(not(target_has_atomic = "64"))]
type AtomicSeqWord = AtomicU32;

#[inline]
const fn slot_index(seq: SeqWord) -> usize {
    (seq % (ANCHOR_SLOT_COUNT as SeqWord)) as usize
}

const _: () = assert!(ShMemId::LEN.is_multiple_of(size_of::<u32>()));
const _: () = assert!(align_of::<LlmpAnchorPage>() <= SHMEM_ALIGN);
const _: () = assert!(offset_of!(LlmpAnchorPage, magic) == 0);
const _: () = assert!(offset_of!(LlmpPage, magic) == 0);
const _: () = {
    let init = split_u64(PAGE_INITIALIZED_MAGIC);
    let legacy_init = split_u64(0x1A1A_1A1A_1A1A_1AF1);
    let parked = split_u64(PAGE_PARKED_MAGIC);
    let deinit = split_u64(PAGE_DEINITIALIZED_MAGIC);
    let anchor = split_u64(PAGE_ANCHOR_MAGIC);
    let halves = [
        init.lo,
        init.hi,
        legacy_init.lo,
        legacy_init.hi,
        parked.lo,
        parked.hi,
        deinit.lo,
        deinit.hi,
        anchor.lo,
        anchor.hi,
    ];
    let mut i = 0;
    while i < halves.len() {
        assert!(halves[i] != 0);
        let mut j = i + 1;
        while j < halves.len() {
            assert!(halves[i] != halves[j]);
            j += 1;
        }
        i += 1;
    }
};

/// Policy controlling when sealed 1-to-many broadcast pages are unlinked and dropped.
///
/// The active (currently written) page is never unlinked; `min_retained_pages` and
/// `max_retained_pages` count **sealed** (already rolled-over) pages only.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlinkPolicy {
    /// Minimum monotonic age since a page was sealed (via EOP) before TTL eviction.
    pub ttl: Duration,
    /// Minimum number of sealed pages to retain regardless of `ttl`.
    ///
    /// During rollover, when `max_retained_pages` triggers pre-allocation eviction, the active
    /// page about to be sealed counts toward this floor (so if allocating the replacement page
    /// fails, `min_retained_pages - 1` sealed pages may remain until a later rollover succeeds).
    pub min_retained_pages: usize,
    /// Optional hard cap on the number of retained sealed pages (evicts oldest even before `ttl`).
    /// Must be `>= min_retained_pages` when `Some`.
    pub max_retained_pages: Option<usize>,
}

impl UnlinkPolicy {
    /// Create a policy that unlinks sealed pages once they are at least `ttl` old.
    #[must_use]
    pub const fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            min_retained_pages: 0,
            max_retained_pages: None,
        }
    }

    /// Retain at least `min_retained_pages` sealed pages in addition to the active page.
    #[must_use]
    pub const fn with_min_retained_pages(mut self, min_retained_pages: usize) -> Self {
        self.min_retained_pages = min_retained_pages;
        self
    }

    /// Cap the number of retained sealed pages (in addition to the active page).
    ///
    /// Note that `Some(0)` evicts each page immediately on rollover while active readers are
    /// usually still attached, preventing sole-owner page reuse; `Some(1)` or higher lets
    /// caught-up readers advance first so evicted pages can be recycled in place.
    #[must_use]
    pub const fn with_max_retained_pages(mut self, max_retained_pages: Option<usize>) -> Self {
        self.max_retained_pages = max_retained_pages;
        self
    }

    /// Validate that `max_retained_pages` (when set) is not smaller than `min_retained_pages`.
    pub fn validate(&self) -> Result<(), Error> {
        if let Some(max_pages) = self.max_retained_pages
            && max_pages < self.min_retained_pages
        {
            return Err(Error::illegal_argument(format!(
                "UnlinkPolicy max_retained_pages ({max_pages}) is smaller than min_retained_pages ({})",
                self.min_retained_pages
            )));
        }
        Ok(())
    }
}

/// Metadata stored inside [`crate::LlmpDescription`] to restore an anchored receiver.
#[derive(Debug, Copy, Clone, Serialize, Deserialize)]
pub(crate) struct AnchorDescription {
    pub(crate) shmem: ShMemDescription,
    pub(crate) channel_id: NonZeroU64,
    pub(crate) page_seq: u64,
}

struct AnchorEnvKeys {
    anchor: alloc::string::String,
    channel_id: alloc::string::String,
    page_seq: alloc::string::String,
}

impl AnchorEnvKeys {
    fn new(env_name: &str) -> Self {
        Self {
            anchor: format!("{env_name}{ENV_ANCHOR_SUFFIX}"),
            channel_id: format!("{env_name}{ENV_CHANNEL_ID_SUFFIX}"),
            page_seq: format!("{env_name}{ENV_PAGE_SEQ_SUFFIX}"),
        }
    }
}

impl AnchorDescription {
    /// Parse anchored-receiver metadata under `env_name`, returning `Ok(None)` if no anchor
    /// variable is present.
    pub(crate) fn from_env(env_name: &str) -> Result<Option<Self>, Error> {
        let keys = AnchorEnvKeys::new(env_name);
        if env::var_os(&keys.anchor).is_none() {
            return Ok(None);
        }
        let shmem = ShMemDescription::from_env(&keys.anchor)?;
        let channel_id = env::var(keys.channel_id)?.parse()?;
        let page_seq = env::var(keys.page_seq)?.parse()?;
        Ok(Some(Self {
            shmem,
            channel_id,
            page_seq,
        }))
    }

    /// Write anchored-receiver metadata under `env_name`.
    ///
    /// # Safety
    /// Alters the process environment; call only while no other thread reads or writes it.
    pub(crate) unsafe fn write_to_env(&self, env_name: &str) {
        let keys = AnchorEnvKeys::new(env_name);
        // # Safety
        // Caller guarantees single-threaded environment access.
        unsafe {
            self.shmem.write_to_env(&keys.anchor);
            env::set_var(keys.channel_id, format!("{}", self.channel_id));
            env::set_var(keys.page_seq, format!("{}", self.page_seq));
        }
    }

    /// Clear any anchored-receiver metadata stored under `env_name`.
    ///
    /// # Safety
    /// Alters the process environment; call only while no other thread reads or writes it.
    pub(crate) unsafe fn remove_from_env(env_name: &str) {
        let keys = AnchorEnvKeys::new(env_name);
        // # Safety
        // Caller guarantees single-threaded environment access.
        unsafe {
            ShMemDescription::remove_from_env(&keys.anchor);
            env::remove_var(keys.channel_id);
            env::remove_var(keys.page_seq);
        }
    }
}

#[derive(Debug)]
#[repr(C)]
struct AtomicPageLink {
    page_seq: AtomicPageU64,
    map_size: AtomicUsize,
    shm_str: [AtomicU32; SHM_ID_WORDS],
}

impl AtomicPageLink {
    #[inline]
    fn store_relaxed(&self, link: LlmpPageLink) {
        self.page_seq.store_relaxed(link.page_seq);
        self.map_size.store(link.map.map_size, Ordering::Relaxed);
        let (chunks, rest) = link.map.shm_str.as_chunks::<{ size_of::<u32>() }>();
        debug_assert_eq!(rest, [0_u8; 0]);
        for (word, bytes) in self.shm_str.iter().zip(chunks) {
            word.store(u32::from_le_bytes(*bytes), Ordering::Relaxed);
        }
    }

    #[inline]
    fn load_relaxed(&self) -> LlmpPageLink {
        let page_seq = self.page_seq.load_relaxed();
        let map_size = self.map_size.load(Ordering::Relaxed);
        let mut shm_str = [0_u8; ShMemId::LEN];
        let (chunks, rest) = shm_str.as_chunks_mut::<{ size_of::<u32>() }>();
        debug_assert_eq!(rest, [0_u8; 0]);
        for (word, bytes) in self.shm_str.iter().zip(chunks) {
            *bytes = word.load(Ordering::Relaxed).to_le_bytes();
        }
        LlmpPageLink {
            page_seq,
            map: LlmpPayloadSharedMapInfo::new(map_size, shm_str),
        }
    }
}

/// Shared-memory header of the permanent anchor page.
#[derive(Debug)]
#[repr(C)]
pub(crate) struct LlmpAnchorPage {
    /// Kept at offset 0 with the same type as [`LlmpPage::magic`].
    pub(crate) magic: AtomicPageU64,
    /// Unique non-zero channel identifier, immutable once `magic` is published.
    channel_id: u64,
    /// Monotonic publication counter; `slot_index(active_seq)` selects the published slot.
    active_seq: AtomicSeqWord,
    /// Double-buffered slots storing the oldest live data page.
    slots: [AtomicPageLink; ANCHOR_SLOT_COUNT],
}

/// Wrapper owning a mapped [`LlmpAnchorPage`].
pub(crate) struct LlmpAnchorMap<SHM> {
    pub(crate) shmem: SHM,
    id: ShMemId,
    map_size: usize,
    page: *mut LlmpAnchorPage,
    channel_id: NonZeroU64,
}

impl<SHM> Debug for LlmpAnchorMap<SHM> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LlmpAnchorMap")
            .field("id", &self.id)
            .field("page", &self.page)
            .field("channel_id", &self.channel_id)
            .finish_non_exhaustive()
    }
}

// # Safety
// `self.page` points into the address-stable mapping owned by `self.shmem`, and all
// concurrent accesses go through atomic fields and fences.
unsafe impl<SHM: Send> Send for LlmpAnchorMap<SHM> {}
unsafe impl<SHM: Sync> Sync for LlmpAnchorMap<SHM> {}

/// Outcome of probing an incoming [`ShMem`] to see whether it is an anchor page.
pub(crate) enum OpenedAnchor<SHM> {
    Anchor(LlmpAnchorMap<SHM>),
    NotAnchor(SHM),
}

fn anchor_page_ptr<SHM: ShMem>(shmem: &mut SHM) -> Result<*mut LlmpAnchorPage, Error> {
    shmem.as_mut_ptr_of::<LlmpAnchorPage>().ok_or_else(|| {
        Error::illegal_state(format!(
            "LLMP anchor ShMem is too small ({}) or misaligned",
            shmem.map_size()
        ))
    })
}

impl<SHM: ShMem> LlmpAnchorMap<SHM> {
    fn from_parts(shmem: SHM, page: *mut LlmpAnchorPage, channel_id: NonZeroU64) -> Self {
        let id = shmem.id();
        let map_size = shmem.map_size();
        Self {
            shmem,
            id,
            map_size,
            page,
            channel_id,
        }
    }

    /// Initialize a freshly allocated shared-memory region as an [`LlmpAnchorPage`].
    pub(crate) fn new(
        mut shmem: SHM,
        channel_id: NonZeroU64,
        initial: LlmpPageLink,
    ) -> Result<Self, RejectedShMem<SHM>> {
        let page = match anchor_page_ptr(&mut shmem) {
            Ok(page) => page,
            Err(err) => return Err(RejectedShMem { shmem, err }),
        };
        // # Safety
        // `page` is aligned and valid for `LlmpAnchorPage`, and `shmem` is freshly
        // allocated and exclusively owned here; `magic` is published last with `Release`.
        unsafe {
            (*page).channel_id = channel_id.get();
            for slot in &(*page).slots {
                slot.store_relaxed(initial);
            }
            (*page).active_seq.store(0, Ordering::Relaxed);
            (*page).magic.store_release(PAGE_ANCHOR_MAGIC);
        }
        Ok(Self::from_parts(shmem, page, channel_id))
    }

    /// Inspect `shmem`'s offset-0 magic word without forming a slice over the mapping.
    /// Returns [`OpenedAnchor::Anchor`] if it is a valid anchor page, or
    /// [`OpenedAnchor::NotAnchor`] otherwise.
    pub(crate) fn try_open(mut shmem: SHM) -> Result<OpenedAnchor<SHM>, RejectedShMem<SHM>> {
        let Some(magic_ptr) = shmem.as_mut_ptr_of::<AtomicPageU64>() else {
            let err = Error::illegal_state(format!(
                "LLMP ShMem is too small ({}) or misaligned for magic header",
                shmem.map_size()
            ));
            return Err(RejectedShMem { shmem, err });
        };
        // # Safety
        // Both `LlmpPage` and `LlmpAnchorPage` place `AtomicPageU64` at offset 0.
        if unsafe { (*magic_ptr).load_acquire() } != PAGE_ANCHOR_MAGIC {
            return Ok(OpenedAnchor::NotAnchor(shmem));
        }
        let page = match anchor_page_ptr(&mut shmem) {
            Ok(page) => page,
            Err(err) => return Err(RejectedShMem { shmem, err }),
        };
        // # Safety
        // Reading `PAGE_ANCHOR_MAGIC` with `Acquire` synchronizes-with the `Release` store
        // at the end of `LlmpAnchorMap::new`, after which `channel_id` is immutable.
        let Some(channel_id) = NonZeroU64::new(unsafe { (*page).channel_id }) else {
            return Err(RejectedShMem {
                shmem,
                err: Error::illegal_state("LLMP anchor page has zero channel_id"),
            });
        };
        Ok(OpenedAnchor::Anchor(Self::from_parts(
            shmem, page, channel_id,
        )))
    }

    #[inline]
    #[must_use]
    pub(crate) const fn channel_id(&self) -> NonZeroU64 {
        self.channel_id
    }

    #[inline]
    #[must_use]
    pub(crate) const fn description(&self) -> ShMemDescription {
        // Return cached metadata so we never recompute `id()` or invoke a third-party `ShMem`'s
        // default dereferencing `map_size()` on a live anchor.
        ShMemDescription {
            id: self.id,
            size: self.map_size,
        }
    }

    /// Publish a new oldest live data page.
    ///
    /// # Safety
    /// Only a single writer (the owning [`crate::LlmpSender`]) may call `publish` on a given
    /// underlying anchor mapping.
    pub(crate) unsafe fn publish(&mut self, link: LlmpPageLink) {
        // # Safety
        // `self.page` is valid for the lifetime of `self`, and the caller is the sole writer.
        // The `Release` fence orders the prior `active_seq.store(cur, Release)` before the
        // `Relaxed` stores overwriting the inactive slot, synchronizing with the reader's
        // `Acquire` fence if a reader observes any newly written word.
        unsafe {
            let page = self.page;
            let cur = (*page).active_seq.load(Ordering::Relaxed);
            let next = cur.wrapping_add(1);
            fence(Ordering::Release);
            (*page).slots[slot_index(next)].store_relaxed(link);
            (*page).active_seq.store(next, Ordering::Release);
        }
    }

    /// Read a consistent (tear-free) snapshot of the oldest live data page.
    #[must_use]
    pub(crate) fn oldest_live(&self) -> LlmpPageLink {
        loop {
            // # Safety
            // `self.page` is valid and initialized; all accessed fields are atomic.
            unsafe {
                let page = self.page.cast_const();
                let s1 = (*page).active_seq.load(Ordering::Acquire);
                let link = (*page).slots[slot_index(s1)].load_relaxed();
                fence(Ordering::Acquire);
                let s2 = (*page).active_seq.load(Ordering::Relaxed);
                if s1 == s2 {
                    return link;
                }
            }
            hint::spin_loop();
        }
    }
}

/// Whether eviction counts only already-sealed pages or also includes the active page about to be
/// sealed during EOP rollover so a cap-evicted sole-owner page can be reclaimed immediately.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum PruneTiming {
    Current,
    BeforeSeal,
}

impl PruneTiming {
    #[inline]
    const fn pending_seal(self) -> usize {
        match self {
            Self::Current => 0,
            Self::BeforeSeal => 1,
        }
    }
}

/// Sender-side state for [`crate::PageRetention::UnlinkAfter`].
#[derive(Debug)]
pub(crate) struct UnlinkSenderState<SHM> {
    pub(crate) anchor: LlmpAnchorMap<SHM>,
    pub(crate) policy: UnlinkPolicy,
    /// Configured standard page size eligible for zero-syscall reuse.
    pub(crate) initial_map_size: NonZeroUsize,
    /// Monotonic seal timestamp for each sealed page in `out_shmems[..out_shmems.len() - 1]`.
    pub(crate) sealed_at: Vec<Instant>,
    /// Bounded pool of pre-faulted standard-size pages reclaimed after eviction when the OS
    /// confirms zero external mappings (`ShMem::is_sole_mapping`).
    pub(crate) reusable_pages: Vec<LlmpSharedMap<SHM>>,
}

impl<SHM: ShMem> UnlinkSenderState<SHM> {
    pub(crate) fn new<SP: ShMemProvider<ShMem = SHM>>(
        shmem_provider: &mut SP,
        policy: UnlinkPolicy,
        initial_map_size: NonZeroUsize,
        channel_id: NonZeroU64,
        initial_link: LlmpPageLink,
    ) -> Result<Self, Error> {
        let anchor_shmem = shmem_provider.new_shmem(LLMP_ANCHOR_MAP_SIZE)?;
        let anchor = LlmpAnchorMap::new(anchor_shmem, channel_id, initial_link)
            .map_err(|rejected| rejected.release_into(shmem_provider))?;
        Ok(Self {
            anchor,
            policy,
            initial_map_size,
            sealed_at: Vec::new(),
            reusable_pages: Vec::new(),
        })
    }

    #[inline]
    fn max_reusable_pages(&self) -> usize {
        let by_bytes = max_reusable_pages(self.initial_map_size);
        match self.policy.max_retained_pages {
            Some(cap) => by_bytes.min(cap),
            None => by_bytes,
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn prune_expired<SP: ShMemProvider<ShMem = SHM>>(
        &mut self,
        shmem_provider: &mut SP,
        out_shmems: &mut Vec<LlmpSharedMap<SHM>>,
        now_hint: Option<Instant>,
        timing: PruneTiming,
    ) -> usize {
        let sealed_count = out_shmems.len().saturating_sub(1);
        debug_assert_eq!(self.sealed_at.len(), sealed_count);
        let min_keep = self.policy.min_retained_pages;
        let effective_sealed = sealed_count.saturating_add(timing.pending_seal());
        let mut evict_count = match self.policy.max_retained_pages {
            Some(max_keep) => {
                debug_assert!(max_keep >= min_keep);
                effective_sealed.saturating_sub(max_keep).min(sealed_count)
            }
            None => 0,
        };
        let ttl_max_evictable = sealed_count.saturating_sub(min_keep);
        if evict_count < ttl_max_evictable {
            let now = now_hint.unwrap_or_else(Instant::now);
            let ttl = self.policy.ttl;
            while evict_count < ttl_max_evictable
                && now.saturating_duration_since(self.sealed_at[evict_count]) >= ttl
            {
                evict_count += 1;
            }
        }
        if evict_count == 0 {
            return 0;
        }

        // Publish the new oldest live page before clearing, reclaiming, or unlinking evicted pages.
        let new_oldest = &out_shmems[evict_count];
        // # Safety
        // `new_oldest` is owned by this sender and its `page_seq` is immutable after init.
        let new_oldest_seq = unsafe { (*new_oldest.page()).page_seq.load_relaxed() };
        let link = LlmpPageLink::from_description(new_oldest_seq, new_oldest.description());
        // # Safety
        // The owning sender is the sole writer for `self.anchor`.
        unsafe { self.anchor.publish(link) };

        let max_reusable = self.max_reusable_pages();
        self.sealed_at.drain(..evict_count);
        for mut evicted in out_shmems.drain(..evict_count) {
            // Clear `magic` before querying `is_sole_mapping` or releasing so late readers observe
            // `PAGE_DEINITIALIZED_MAGIC` (or a higher `page_seq`) and skip via the anchor.
            // # Safety
            // `evicted` is a valid initialized `LlmpPage` and `magic` is atomic.
            unsafe {
                (*evicted.page_mut())
                    .magic
                    .store_clear_release(PAGE_DEINITIALIZED_MAGIC);
            }
            if self.reusable_pages.len() < max_reusable
                && evicted.map_size == self.initial_map_size.get()
                && evicted.shmem.is_sole_mapping()
            {
                self.reusable_pages.push(evicted);
                continue;
            }
            shmem_provider.release_shmem(&mut evicted.shmem);
        }
        evict_count
    }

    pub(crate) fn take_or_alloc<SP: ShMemProvider<ShMem = SHM>>(
        &mut self,
        shmem_provider: &mut SP,
        sender_id: ClientId,
        page_seq: u64,
        next_min_shmem_size: usize,
    ) -> Result<LlmpSharedMap<SHM>, Error> {
        let channel_id = Some(self.anchor.channel_id());
        if next_min_shmem_size == self.initial_map_size.get()
            && let Some(mut cached) = self.reusable_pages.pop()
        {
            debug_assert_eq!(cached.map_size, self.initial_map_size.get());
            // # Safety
            // `cached` had `magic` cleared before `is_sole_mapping()` confirmed zero external
            // attachments (synchronizing with prior detaches and totally ordered with concurrent
            // attaches). Any later probe reads only atomic header words and rejects `DEINIT` or
            // the newer `page_seq`.
            cached.page = unsafe {
                llmp_page_init(
                    &mut cached.shmem,
                    sender_id,
                    channel_id,
                    page_seq,
                    PageReuse::OneShot,
                    PageInitMode::Fresh,
                )
            };
            return Ok(cached);
        }
        Ok(LlmpSharedMap::new_with_identity(
            sender_id,
            channel_id,
            page_seq,
            PageReuse::OneShot,
            shmem_provider.new_shmem(next_min_shmem_size)?,
        ))
    }
}

static NEXT_CHANNEL_NONCE: AtomicU32 = AtomicU32::new(1);

#[derive(Hash)]
struct ChannelSeed {
    pid: u32,
    nonce: u32,
    now: Instant,
    attempt: u32,
}

/// Generate a unique 64-bit channel ID with both 32-bit halves non-zero so neither half can
/// match the `0` channel ID of non-anchored pages (even on targets without 64-bit atomics).
///
/// Mixes `Instant::now()` alongside `pid`, an atomic nonce, and `RandomState` because `std`'s
/// `RandomState` uses a per-thread counter inherited across `fork()`, so sequentially forked
/// children that reuse a PID still diverge.
pub(crate) fn generate_channel_id() -> NonZeroU64 {
    let pid = std::process::id();
    let nonce = NEXT_CHANNEL_NONCE.fetch_add(1, Ordering::Relaxed);
    let mut attempt: u32 = 0;
    loop {
        let candidate = RandomState::new().hash_one(ChannelSeed {
            pid,
            nonce,
            now: Instant::now(),
            attempt,
        });
        let halves = split_u64(candidate);
        if halves.lo != 0
            && halves.hi != 0
            && let Some(id) = NonZeroU64::new(candidate)
        {
            return id;
        }
        attempt = attempt.wrapping_add(1);
    }
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;
    use core::{
        cell::UnsafeCell,
        ops::{Deref, DerefMut},
        sync::atomic::{AtomicBool, Ordering},
    };
    use std::thread;

    use serde::Serialize;
    use shmem_providers::{SHMEM_ALIGN, ShMem, ShMemDescription, ShMemId};

    use super::{
        AnchorDescription, LLMP_ANCHOR_MAP_SIZE, LlmpAnchorMap, LlmpPageLink,
        LlmpPayloadSharedMapInfo, OpenedAnchor, UnlinkPolicy, generate_channel_id, split_u64,
    };

    const ANCHOR_U64_WORDS: usize = LLMP_ANCHOR_MAP_SIZE.div_ceil(size_of::<u64>());

    #[derive(Debug)]
    #[repr(C, align(8))]
    struct AnchorBuf(UnsafeCell<[u64; ANCHOR_U64_WORDS]>);

    const _: () = assert!(align_of::<AnchorBuf>() == SHMEM_ALIGN);

    // # Safety
    // Tests only access the buffer through `LlmpAnchorMap`'s atomic protocol.
    unsafe impl Send for AnchorBuf {}
    unsafe impl Sync for AnchorBuf {}

    /// In-process shared-memory buffer backed by `Arc<AnchorBuf>` so Miri can
    /// verify concurrent `LlmpAnchorMap` access without forming aliasing `&[u8]` slices.
    #[derive(Debug, Clone)]
    struct SharedBufShMem {
        buf: Arc<AnchorBuf>,
    }

    impl Deref for SharedBufShMem {
        type Target = [u8];

        fn deref(&self) -> &[u8] {
            panic!("LlmpAnchorMap must not call Deref::deref");
        }
    }

    impl DerefMut for SharedBufShMem {
        fn deref_mut(&mut self) -> &mut [u8] {
            panic!("LlmpAnchorMap must not call DerefMut::deref_mut");
        }
    }

    // # Safety
    // `AnchorBuf` is aligned to `SHMEM_ALIGN` (including on `i686` where `align_of::<u64>() == 4`)
    // and `map_size`/`as_raw_mut_ptr` never deref.
    unsafe impl ShMem for SharedBufShMem {
        fn id(&self) -> ShMemId {
            ShMemId::from_string("anchor")
        }

        fn map_size(&self) -> usize {
            LLMP_ANCHOR_MAP_SIZE
        }

        fn as_raw_ptr(&self) -> *const u8 {
            self.buf.0.get().cast_const().cast()
        }

        fn as_raw_mut_ptr(&mut self) -> *mut u8 {
            self.buf.0.get().cast()
        }
    }

    fn make_link(step: u64) -> LlmpPageLink {
        // Vary both 32-bit halves of `page_seq` (and `map_size` on 64-bit) so any torn word is caught.
        let page_seq = step | (step << 32);
        let mut shm_str = [0_u8; ShMemId::LEN];
        let label = alloc::format!("p{page_seq:016x}");
        shm_str[..label.len()].copy_from_slice(label.as_bytes());
        let map_size =
            (step.wrapping_mul(0x0001_0000_0000_0001) as usize).wrapping_add(LLMP_ANCHOR_MAP_SIZE);
        LlmpPageLink {
            page_seq,
            map: LlmpPayloadSharedMapInfo::new(map_size, shm_str),
        }
    }

    #[test]
    fn anchor_layout_and_policy_validation() {
        #[derive(Serialize)]
        struct RawAnchorDesc {
            shmem: ShMemDescription,
            channel_id: u64,
            page_seq: u64,
        }

        let ok = UnlinkPolicy::new(core::time::Duration::from_secs(1))
            .with_min_retained_pages(2)
            .with_max_retained_pages(Some(2));
        assert!(ok.validate().is_ok());
        assert!(ok.with_max_retained_pages(Some(1)).validate().is_err());

        let c1 = generate_channel_id();
        let c2 = generate_channel_id();
        let halves = split_u64(c1.get());
        assert!(halves.lo != 0 && halves.hi != 0);
        assert_ne!(c1, c2);

        // `NonZeroU64` rejects zero channel IDs during deserialization.
        let raw = postcard::to_allocvec(&RawAnchorDesc {
            shmem: ShMemDescription::from_string_and_size("a", LLMP_ANCHOR_MAP_SIZE),
            channel_id: 0,
            page_seq: 1,
        })
        .unwrap();
        assert!(postcard::from_bytes::<AnchorDescription>(&raw).is_err());
    }

    #[test]
    fn anchor_concurrent_publish_is_tear_free_and_monotonic() {
        #[cfg(miri)]
        const UPDATES: u64 = 64;
        #[cfg(not(miri))]
        const UPDATES: u64 = 20_000;
        const READERS: usize = 3;

        let shared = SharedBufShMem {
            buf: Arc::new(AnchorBuf(UnsafeCell::new([0_u64; ANCHOR_U64_WORDS]))),
        };
        let channel_id = generate_channel_id();
        let mut writer = match LlmpAnchorMap::new(shared.clone(), channel_id, make_link(1)) {
            Ok(map) => map,
            Err(rej) => panic!("failed to init anchor: {}", rej.err),
        };
        let done = Arc::new(AtomicBool::new(false));

        thread::scope(|scope| {
            for _ in 0..READERS {
                let reader_shm = shared.clone();
                let done = Arc::clone(&done);
                scope.spawn(move || {
                    let reader = match LlmpAnchorMap::try_open(reader_shm) {
                        Ok(OpenedAnchor::Anchor(map)) => map,
                        Ok(OpenedAnchor::NotAnchor(_)) => panic!("expected anchor page"),
                        Err(rej) => panic!("failed to open anchor: {}", rej.err),
                    };
                    assert_eq!(reader.channel_id(), channel_id);
                    let mut prev_seq = 1_u64;
                    loop {
                        let link = reader.oldest_live();
                        let step = link.page_seq & u64::from(u32::MAX);
                        assert_eq!(link, make_link(step), "torn LlmpPageLink read");
                        assert!(
                            link.page_seq >= prev_seq,
                            "non-monotonic page_seq: {} < {prev_seq}",
                            link.page_seq
                        );
                        prev_seq = link.page_seq;
                        if done.load(Ordering::Acquire) {
                            break;
                        }
                    }
                    assert_eq!(reader.oldest_live(), make_link(UPDATES));
                });
            }

            for seq in 2..=UPDATES {
                // # Safety
                // This thread is the sole writer for `writer`.
                unsafe { writer.publish(make_link(seq)) };
            }
            done.store(true, Ordering::Release);
        });
    }

    #[test]
    fn anchor_rejects_partial_update_crash_without_spinning() {
        let shared = SharedBufShMem {
            buf: Arc::new(AnchorBuf(UnsafeCell::new([0_u64; ANCHOR_U64_WORDS]))),
        };
        let channel_id = generate_channel_id();
        let initial = make_link(7);
        let writer = match LlmpAnchorMap::new(shared.clone(), channel_id, initial) {
            Ok(map) => map,
            Err(rej) => panic!("failed to init anchor: {}", rej.err),
        };
        // Simulate a writer killed halfway through overwriting the inactive slot (slot 1).
        // # Safety
        // Single-threaded test mutating the inactive slot while `active_seq == 0`.
        unsafe {
            (*writer.page).slots[1].page_seq.store_relaxed(0xDEAD_BEEF);
        }
        let reader = match LlmpAnchorMap::try_open(shared) {
            Ok(OpenedAnchor::Anchor(map)) => map,
            Ok(OpenedAnchor::NotAnchor(_)) => panic!("expected anchor page"),
            Err(rej) => panic!("failed to open anchor: {}", rej.err),
        };
        assert_eq!(reader.oldest_live(), initial);
    }
}
