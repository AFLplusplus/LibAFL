//! Tests for `PageRetention::UnlinkAfter`, `LlmpAnchorPage`, and ABA-safe page attachment.

use alloc::{boxed::Box, format, sync::Arc, vec, vec::Vec};
use core::{
    num::NonZeroU64,
    ops::{Deref, DerefMut},
    sync::atomic::Ordering,
    time::Duration,
};
use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard, PoisonError},
    thread,
};

use libafl_core::{ClientId, Error};
use serial_test::serial;
use shmem_providers::{
    NopShMemProvider, SHMEM_ALIGN, ShMem, ShMemDescription, ShMemId, ShMemProvider,
    StdShMemProvider,
};
use tuple_list::tuple_list;

#[cfg(feature = "llmp_small_maps")]
use crate::LLMP_CFG_INITIAL_MAP_SIZE;
use crate::{
    EOP_MSG_SIZE, ExpectedPage, LLMP_PAGE_HEADER_LEN, LlmpBroker, LlmpClient, LlmpPage,
    LlmpPageLink, LlmpReceiver, LlmpSender, LlmpSharedMap, PAGE_DEINITIALIZED_MAGIC,
    PAGE_INITIALIZED_MAGIC, PageRetention, PageReuse, ReceiverMode, RetentionState, Tag,
    UnlinkPolicy,
    anchor::{
        AnchorDescription, ENV_ANCHOR_SUFFIX, ENV_CHANNEL_ID_SUFFIX, ENV_PAGE_SEQ_SUFFIX,
        LLMP_ANCHOR_MAP_SIZE, LlmpAnchorMap, OpenedAnchor,
    },
};

const LONG_TTL: Duration = Duration::from_mins(1);

#[derive(Debug, Copy, Clone)]
#[repr(C, align(8))]
struct AlignedWord(u64);

const _: () = assert!(align_of::<AlignedWord>() == SHMEM_ALIGN);

#[derive(Debug)]
struct MemBuf {
    ptr: *mut u8,
    _words: Vec<AlignedWord>,
    size: usize,
}

// # Safety
// Access in tests goes exclusively through `ll_mp`'s atomic/raw-pointer shared-memory protocol.
unsafe impl Send for MemBuf {}
unsafe impl Sync for MemBuf {}

fn lock_state(state: &Mutex<InMemState>) -> MutexGuard<'_, InMemState> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug)]
pub(crate) struct InMemShMem {
    id: ShMemId,
    buf: Option<Arc<MemBuf>>,
    state: Option<Arc<Mutex<InMemState>>>,
    size: usize,
    is_owner: bool,
}

impl Drop for InMemShMem {
    fn drop(&mut self) {
        let Some(buf) = self.buf.take() else {
            return;
        };
        if let Some(state) = &self.state {
            // Serialize detach with `is_sole_mapping` and `shmem_from_id_and_size`, matching the
            // `ShMem::is_sole_mapping` synchronization contract (and Linux SysV's `shm_perm.lock`).
            let _guard = lock_state(state);
            drop(buf);
        }
    }
}

impl Deref for InMemShMem {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        panic!("ll_mp UnlinkAfter path must not call ShMem::deref");
    }
}

impl DerefMut for InMemShMem {
    fn deref_mut(&mut self) -> &mut [u8] {
        panic!("ll_mp UnlinkAfter path must not call ShMem::deref_mut");
    }
}

// # Safety
// `Vec<AlignedWord>` is aligned to `SHMEM_ALIGN` (including on `i686` where `align_of::<u64>() == 4`)
// and `id`/`map_size`/`as_raw_ptr`/`as_raw_mut_ptr` never deref.
unsafe impl ShMem for InMemShMem {
    fn id(&self) -> ShMemId {
        self.id
    }

    fn map_size(&self) -> usize {
        self.size
    }

    fn as_raw_ptr(&self) -> *const u8 {
        self.buf.as_ref().unwrap().ptr.cast_const()
    }

    fn as_raw_mut_ptr(&mut self) -> *mut u8 {
        self.buf.as_ref().unwrap().ptr
    }

    fn is_sole_mapping(&self) -> bool {
        let Some(state) = &self.state else {
            return false;
        };
        let _guard = lock_state(state);
        self.is_owner
            && self
                .buf
                .as_ref()
                .is_some_and(|buf| Arc::strong_count(buf) == 2)
    }
}

/// One-shot fault injector fired when `shmem_from_id_and_size` opens `target_id`, simulating a
/// concurrent eviction + ID reuse + anchor publication after `attach_anchored_page`'s pre-open
/// `oldest_live()` read.
#[derive(Debug)]
struct PendingAba {
    target_id: ShMemId,
    replacement: Arc<MemBuf>,
    anchor: LlmpAnchorMap<InMemShMem>,
    next_link: LlmpPageLink,
}

#[derive(Debug, Default)]
struct InMemState {
    next_id: u64,
    opens: usize,
    maps: HashMap<ShMemId, Arc<MemBuf>>,
    on_open: Option<PendingAba>,
}

/// In-process `ShMemProvider` that panics on `Deref`/`DerefMut`, supports explicit unlink on
/// owner `release_shmem`, and injects deterministic ABA races (works under Miri).
#[derive(Debug, Clone, Default)]
pub(crate) struct InMemShMemProvider {
    state: Arc<Mutex<InMemState>>,
    allow_sole_reclaim: bool,
}

impl InMemShMemProvider {
    pub(crate) fn with_sole_reclaim() -> Self {
        Self {
            state: Arc::new(Mutex::new(InMemState::default())),
            allow_sole_reclaim: true,
        }
    }

    fn alloc_buf(size: usize) -> Arc<MemBuf> {
        let word_count = size.div_ceil(size_of::<AlignedWord>());
        // # Safety
        // `AlignedWord` is `#[repr(C, align(8))]` wrapping a single `u64`, so all-zero bytes are
        // a valid initialized value; `new_zeroed_slice` avoids eager fills under Miri/large maps.
        let mut words =
            unsafe { Box::<[AlignedWord]>::new_zeroed_slice(word_count).assume_init() }.into_vec();
        let ptr = words.as_mut_ptr().cast::<u8>();
        Arc::new(MemBuf {
            ptr,
            _words: words,
            size,
        })
    }

    fn new_unregistered_page(
        sender: ClientId,
        channel_id: NonZeroU64,
        page_seq: u64,
        size: usize,
    ) -> Arc<MemBuf> {
        let buf = Self::alloc_buf(size);
        let shm = InMemShMem {
            id: ShMemId::from_string("aba"),
            buf: Some(Arc::clone(&buf)),
            state: None,
            size,
            is_owner: false,
        };
        let _initialized = LlmpSharedMap::new_with_identity(
            sender,
            Some(channel_id),
            page_seq,
            PageReuse::OneShot,
            shm,
        );
        buf
    }

    fn arm_aba(
        &mut self,
        anchor_desc: ShMemDescription,
        target_id: ShMemId,
        replacement: Arc<MemBuf>,
        next_link: LlmpPageLink,
    ) {
        let anchor_shm = self.shmem_from_description(anchor_desc).unwrap();
        let anchor = match LlmpAnchorMap::try_open(anchor_shm) {
            Ok(OpenedAnchor::Anchor(map)) => map,
            Ok(OpenedAnchor::NotAnchor(_)) => panic!("expected anchor page"),
            Err(rej) => panic!("failed to open anchor: {}", rej.err),
        };
        lock_state(&self.state).on_open = Some(PendingAba {
            target_id,
            replacement,
            anchor,
            next_link,
        });
    }

    fn remove_id(&self, id: ShMemId) {
        lock_state(&self.state).maps.remove(&id);
    }

    pub(crate) fn opens(&self) -> usize {
        lock_state(&self.state).opens
    }

    #[cfg(all(unix, not(target_os = "haiku")))]
    pub(crate) fn map_count(&self) -> usize {
        lock_state(&self.state).maps.len()
    }

    /// Replace `id`'s backing buffer with a freshly allocated unanchored page for ABA/cache tests.
    #[cfg(all(unix, not(target_os = "haiku")))]
    pub(crate) fn replace_with_unanchored_page(
        &self,
        id: ShMemId,
        sender: ClientId,
        page_seq: u64,
        size: usize,
    ) -> InMemShMem {
        let buf = Self::alloc_buf(size);
        let init_shm = InMemShMem {
            id,
            buf: Some(Arc::clone(&buf)),
            state: None,
            size,
            is_owner: false,
        };
        let _initialized = LlmpSharedMap::new_with_identity(
            sender,
            None,
            page_seq,
            PageReuse::Recyclable,
            init_shm,
        );
        lock_state(&self.state).maps.insert(id, Arc::clone(&buf));
        InMemShMem {
            id,
            buf: Some(buf),
            state: Some(Arc::clone(&self.state)),
            size,
            is_owner: false,
        }
    }
}

impl ShMemProvider for InMemShMemProvider {
    type ShMem = InMemShMem;

    fn new() -> Result<Self, Error> {
        Ok(Self::default())
    }

    fn new_shmem(&mut self, map_size: usize) -> Result<Self::ShMem, Error> {
        let buf = Self::alloc_buf(map_size);
        let mut st = lock_state(&self.state);
        st.next_id += 1;
        let id = ShMemId::from_string(&format!("m{}", st.next_id));
        st.maps.insert(id, Arc::clone(&buf));
        Ok(InMemShMem {
            id,
            buf: Some(buf),
            state: self.allow_sole_reclaim.then(|| Arc::clone(&self.state)),
            size: map_size,
            is_owner: true,
        })
    }

    fn shmem_from_id_and_size(&mut self, id: ShMemId, size: usize) -> Result<Self::ShMem, Error> {
        let mut fired_aba = None;
        let result = {
            let mut st = lock_state(&self.state);
            st.opens += 1;
            if st.on_open.as_ref().is_some_and(|p| p.target_id == id) {
                let mut aba = st.on_open.take().unwrap();
                st.maps.insert(id, Arc::clone(&aba.replacement));
                // # Safety
                // Single-threaded test simulating sender anchor publication before ID reuse.
                unsafe { aba.anchor.publish(aba.next_link) };
                fired_aba = Some(aba);
            }
            let buf = st
                .maps
                .get(&id)
                .ok_or_else(|| Error::illegal_state(format!("missing in-mem shmem {id}")))?;
            if buf.size < size {
                Err(Error::illegal_argument("requested size exceeds in-mem map"))
            } else {
                Ok(InMemShMem {
                    id,
                    buf: Some(Arc::clone(buf)),
                    state: self.allow_sole_reclaim.then(|| Arc::clone(&self.state)),
                    size,
                    is_owner: false,
                })
            }
        };
        // Drop any armed anchor handle after releasing `self.state`.
        drop(fired_aba);
        result
    }

    fn release_shmem(&mut self, shmem: &mut Self::ShMem) {
        if !shmem.is_owner {
            return;
        }
        shmem.is_owner = false;
        let Some(buf) = shmem.buf.as_ref() else {
            return;
        };
        let mut st = lock_state(&self.state);
        if st
            .maps
            .get(&shmem.id)
            .is_some_and(|cur| Arc::ptr_eq(cur, buf))
        {
            st.maps.remove(&shmem.id);
        }
    }
}

fn cap_retention(max_retained: usize) -> PageRetention {
    PageRetention::UnlinkAfter(
        UnlinkPolicy::new(LONG_TTL).with_max_retained_pages(Some(max_retained)),
    )
}

fn unlink_sender<SP: ShMemProvider>(sp: SP, max_retained: usize) -> LlmpSender<SP::ShMem, SP> {
    LlmpSender::new(sp, ClientId(0), cap_retention(max_retained)).unwrap()
}

fn unlink_broker<SP: ShMemProvider>(sp: SP, max_retained: usize) -> LlmpBroker<(), SP::ShMem, SP> {
    LlmpBroker::with_page_retention(sp, tuple_list!(), cap_retention(max_retained)).unwrap()
}

fn attach_desc<SP: ShMemProvider>(
    sp: &mut SP,
    desc: ShMemDescription,
) -> LlmpReceiver<SP::ShMem, SP> {
    let shm = sp.shmem_from_description(desc).unwrap();
    LlmpReceiver::on_existing_shmem(sp.clone(), shm, None).unwrap()
}

fn roll_page<SP: ShMemProvider>(sender: &mut LlmpSender<SP::ShMem, SP>) {
    // # Safety
    // Tests only call `roll_page` when no unsent message is pending on `sender`.
    unsafe { sender.handle_out_eop(0).unwrap() };
}

fn sender_channel_id<SHM: ShMem, SP>(sender: &LlmpSender<SHM, SP>) -> NonZeroU64 {
    let RetentionState::UnlinkAfter(state) = &sender.retention else {
        panic!("expected UnlinkAfter retention");
    };
    state.anchor.channel_id()
}

fn flip_channel_id(id: NonZeroU64) -> NonZeroU64 {
    // Flipping bit 0 preserves non-zero because both 32-bit halves are non-zero (or XOR 2 if 1).
    NonZeroU64::new(id.get() ^ 1).unwrap_or_else(|| NonZeroU64::new(id.get() ^ 2).unwrap())
}

fn distinct_ids(ids: &[ShMemId]) -> Vec<ShMemId> {
    let mut unique = ids.to_vec();
    unique.sort_by_key(|id| *id.as_array());
    unique.dedup();
    unique
}

fn assert_join_counts_untouched(page: *const LlmpPage) {
    // # Safety
    // Caller passes a live initialized `LlmpPage` pointer.
    unsafe {
        assert_eq!((*page).receivers_joined_count.load(Ordering::Acquire), 0);
        assert_eq!((*page).receivers_left_count.load(Ordering::Acquire), 0);
    }
}

pub(crate) fn is_reexec_child(child_env: &str, test_path: &str) -> bool {
    if std::env::var_os(child_env).is_some() {
        return true;
    }
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .env(child_env, "1")
        .args(["--exact", test_path])
        .status()
        .unwrap();
    assert!(status.success());
    false
}

#[cfg(target_os = "linux")]
struct KillOnDrop(Option<nix::libc::pid_t>);

#[cfg(target_os = "linux")]
impl KillOnDrop {
    fn reap(pid: nix::libc::pid_t) -> Option<nix::libc::c_int> {
        let mut status: nix::libc::c_int = 0;
        // # Safety
        // `pid` is a child forked by this test and `status` is valid writable storage.
        unsafe {
            (nix::libc::kill(pid, nix::libc::SIGKILL) == 0
                && nix::libc::waitpid(pid, &raw mut status, 0) == pid)
                .then_some(status)
        }
    }

    fn kill_and_wait(mut self) -> nix::libc::c_int {
        Self::reap(self.0.take().unwrap()).expect("kill/waitpid failed")
    }
}

#[cfg(target_os = "linux")]
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Some(pid) = self.0.take()
            && Self::reap(pid).is_none()
        {
            log::warn!("failed to reap child {pid} during cleanup");
        }
    }
}

#[cfg(target_os = "linux")]
fn sysv_nattch(shmid: i32) -> Option<i128> {
    let mut ds = core::mem::MaybeUninit::<nix::libc::shmid_ds>::zeroed();
    // # Safety
    // `ds` is valid writable storage for `shmid_ds`, initialized iff `shmctl` returns 0.
    unsafe {
        (nix::libc::shmctl(shmid, nix::libc::IPC_STAT, ds.as_mut_ptr()) == 0)
            .then(|| i128::from(ds.assume_init_ref().shm_nattch))
    }
}

#[test]
fn unlink_policy_invalid_rejected() {
    let sp = NopShMemProvider::new().unwrap();
    let bad = UnlinkPolicy::new(Duration::from_secs(1))
        .with_min_retained_pages(3)
        .with_max_retained_pages(Some(2));
    assert!(LlmpSender::new(sp, ClientId(0), PageRetention::UnlinkAfter(bad)).is_err());
    assert!(
        LlmpBroker::with_page_retention(sp, tuple_list!(), PageRetention::UnlinkAfter(bad))
            .is_err()
    );
}

#[test]
fn try_existing_matching_rejects_aba_without_mutating() {
    const SIZE: usize = LLMP_PAGE_HEADER_LEN + EOP_MSG_SIZE + 256;
    const CHAN: NonZeroU64 = NonZeroU64::new(0x1122_3344_5566_7788).unwrap();
    let expected = |channel_id, page_seq| ExpectedPage::Anchored {
        channel_id,
        page_seq,
    };
    let mut sp = NopShMemProvider::new().unwrap();

    // Too small and uninitialized (must stay untouched).
    assert!(
        LlmpSharedMap::try_existing_matching(sp.new_shmem(16).unwrap(), expected(CHAN, 1)).is_err()
    );
    let Err(rej) =
        LlmpSharedMap::try_existing_matching(sp.new_shmem(SIZE).unwrap(), expected(CHAN, 1))
    else {
        panic!("expected uninitialized page to be rejected");
    };
    assert!(rej.shmem.iter().all(|&b| b == 0));

    // Wrong channel, wrong seq, exact match without join-count bump, corrupt size_total, DEINIT.
    let map = LlmpSharedMap::new_with_identity(
        ClientId(0),
        Some(CHAN),
        5,
        PageReuse::OneShot,
        sp.new_shmem(SIZE).unwrap(),
    );
    let Err(rej) =
        LlmpSharedMap::try_existing_matching(map.shmem, expected(flip_channel_id(CHAN), 5))
    else {
        panic!("expected wrong channel_id to be rejected");
    };
    let Err(rej) = LlmpSharedMap::try_existing_matching(rej.shmem, expected(CHAN, 6)) else {
        panic!("expected wrong page_seq to be rejected");
    };
    let mut matched = match LlmpSharedMap::try_existing_matching(rej.shmem, expected(CHAN, 5)) {
        Ok(m) => m,
        Err(r) => panic!("expected exact match: {}", r.err),
    };
    // # Safety
    // `matched` is exclusively owned in this test.
    unsafe {
        let page = matched.page_mut();
        assert_join_counts_untouched(page.cast_const());
        (*page).size_total = SIZE - LLMP_PAGE_HEADER_LEN + 1;
    }
    let Err(mut rej) = LlmpSharedMap::try_existing_matching(matched.shmem, expected(CHAN, 5))
    else {
        panic!("expected corrupted size_total to be rejected");
    };
    // # Safety
    // `rej.shmem` is exclusively owned in this test.
    unsafe {
        let page = rej.shmem.as_mut_ptr_of::<LlmpPage>().unwrap();
        (*page).size_total = SIZE - LLMP_PAGE_HEADER_LEN;
        (*page).magic.store_clear_release(PAGE_DEINITIALIZED_MAGIC);
    }
    assert!(LlmpSharedMap::try_existing_matching(rej.shmem, expected(CHAN, 5)).is_err());
}

#[test]
fn unlink_after_aba_id_reuse_and_no_deref_and_real_error() {
    let mut sp = InMemShMemProvider::default();
    let mut sender = unlink_sender(sp.clone(), 1);
    let anchor_desc = sender.initial_shmem_description();
    let chan = sender_channel_id(&sender);
    assert_eq!(anchor_desc.size, LLMP_ANCHOR_MAP_SIZE);
    assert!(sender.safe_to_unmap());
    assert!(sender.describe().is_err());
    // # Safety
    // Returns `Err` on `UnlinkAfter` before touching the page.
    assert!(unsafe { sender.reset() }.is_err());

    // Reject offset-on-anchor, direct data-page attach, and sender-on-anchor.
    let bad_anchor = sp.shmem_from_description(anchor_desc).unwrap();
    assert!(LlmpReceiver::on_existing_shmem(sp.clone(), bad_anchor, Some(0)).is_err());
    let p1_desc = sender.out_shmems[0].shmem.description();
    assert!(
        LlmpReceiver::on_existing_shmem(
            sp.clone(),
            sp.shmem_from_description(p1_desc).unwrap(),
            None
        )
        .is_err()
    );
    assert!(
        LlmpSender::on_existing_shmem(
            sp.clone(),
            sp.shmem_from_description(p1_desc).unwrap(),
            None
        )
        .is_err()
    );
    assert!(
        LlmpSender::on_existing_shmem(
            sp.clone(),
            sp.shmem_from_description(anchor_desc).unwrap(),
            None
        )
        .is_err()
    );

    let mut rx = attach_desc(&mut sp, anchor_desc);
    sender.send_buf(Tag(0x10), b"one").unwrap();

    // Case 1: concurrent foreign-channel ABA after the pre-open `oldest_live()` read (must open
    // reused P2, reject/release via `try_existing_matching`, re-read anchor -> P3, opens == 2).
    roll_page(&mut sender);
    let p2_id = sender.out_shmems.last().unwrap().id;
    let p2_size = sender.out_shmems.last().unwrap().map_size;
    sender.send_buf(Tag(0x20), b"two").unwrap();
    roll_page(&mut sender);
    sender.send_buf(Tag(0x30), b"three").unwrap();
    let p3_link =
        LlmpPageLink::from_description(3, sender.out_shmems.last().unwrap().description());
    let foreign =
        InMemShMemProvider::new_unregistered_page(ClientId(9), flip_channel_id(chan), 2, p2_size);
    sp.arm_aba(anchor_desc, p2_id, foreign, p3_link);
    assert_eq!(rx.recv_buf().unwrap().unwrap().2, b"one");
    let opens_before = sp.opens();
    assert_eq!(rx.recv_buf().unwrap().unwrap().2, b"three");
    assert_eq!(sp.opens() - opens_before, 2);
    assert_eq!(rx.skipped_pages(), 1);

    // Case 2: concurrent same-channel wrong-`page_seq` ABA (also must hit retry path, opens == 2).
    roll_page(&mut sender);
    let p4_id = sender.out_shmems.last().unwrap().id;
    let p4_size = sender.out_shmems.last().unwrap().map_size;
    roll_page(&mut sender);
    sender.send_buf(Tag(0x50), b"five").unwrap();
    let p5_link =
        LlmpPageLink::from_description(5, sender.out_shmems.last().unwrap().description());
    let stale_seq = InMemShMemProvider::new_unregistered_page(ClientId(0), chan, 99, p4_size);
    sp.arm_aba(anchor_desc, p4_id, stale_seq, p5_link);
    let opens_before = sp.opens();
    assert_eq!(rx.recv_buf().unwrap().unwrap().2, b"five");
    assert_eq!(sp.opens() - opens_before, 2);
    assert_eq!(rx.skipped_pages(), 2);

    // Case 3: pre-open fast-forward skips evicted P6 straight to P7 without opening P6 (opens == 1).
    roll_page(&mut sender); // P6
    roll_page(&mut sender); // P7
    sender.send_buf(Tag(0x70), b"seven").unwrap();
    roll_page(&mut sender); // P8 (evicts P6; anchor now points at P7)
    let opens_before = sp.opens();
    assert_eq!(rx.recv_buf().unwrap().unwrap().2, b"seven");
    assert_eq!(sp.opens() - opens_before, 1);
    assert_eq!(rx.skipped_pages(), 3);

    // Case 4: real error when P8 vanishes without `oldest_live()` advancing past P7.
    sp.remove_id(sender.out_shmems.last().unwrap().id);
    assert!(rx.recv_buf().is_err());
}

fn run_paused_reader_skip_scenario<SP: ShMemProvider>(mut sp: SP) {
    let mut broker = unlink_broker(sp.clone(), 0);
    let anchor_desc = broker.inner().initial_shmem_description();
    assert_eq!(anchor_desc.size, LLMP_ANCHOR_MAP_SIZE);

    let mut paused = attach_desc(&mut sp, anchor_desc);
    // # Safety
    // `paused.current_recv_shmem` is an initialized `LlmpPage`.
    assert_join_counts_untouched(unsafe { paused.current_recv_shmem.page() });

    broker.inner_mut().send_buf(Tag(0x101), b"p1-a").unwrap();
    broker.inner_mut().send_buf(Tag(0x102), b"p1-b").unwrap();

    // Roll P1 -> P2 -> P3 -> P4, evicting P1..=P3 while `paused` stays on P1.
    for (tag, payload) in [
        (Tag(0x201), b"p2".as_slice()),
        (Tag(0x301), b"p3".as_slice()),
    ] {
        roll_page(&mut broker.inner_mut().llmp_out);
        broker.inner_mut().send_buf(tag, payload).unwrap();
    }
    roll_page(&mut broker.inner_mut().llmp_out);
    assert_eq!(broker.inner().llmp_out.out_shmems.len(), 1);
    assert!(matches!(
        broker.inner().llmp_out.retention,
        RetentionState::UnlinkAfter(_)
    ));

    broker.inner_mut().send_buf(Tag(0x401), b"p4-live").unwrap();
    broker.inner_mut().llmp_out.send_exiting().unwrap();

    assert_eq!(paused.recv_buf().unwrap().unwrap().2, b"p1-a");
    assert_eq!(paused.recv_buf().unwrap().unwrap().2, b"p1-b");
    assert_eq!(paused.recv_buf().unwrap().unwrap().2, b"p4-live");
    assert_eq!(paused.skipped_pages(), 2);
    assert!(matches!(paused.recv_buf(), Err(Error::ShuttingDown)));

    drop(paused);
    // # Safety
    // `out_shmems[0]` is the live P4 page owned by `broker`.
    assert_join_counts_untouched(unsafe { broker.inner().llmp_out.out_shmems[0].page() });
}

#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn unlink_after_paused_reader_skips_evicted_std() {
    run_paused_reader_skip_scenario(StdShMemProvider::new().unwrap());
}

#[cfg(target_os = "linux")]
#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn unlink_after_paused_reader_skips_evicted_served_memfd() {
    use shmem_providers::{
        RcShMemProvider, ServedShMemProvider, unix_shmem::memfd::MemfdShMemProvider,
    };
    run_paused_reader_skip_scenario(
        RcShMemProvider::<ServedShMemProvider<MemfdShMemProvider>>::new().unwrap(),
    );
}

#[cfg(all(unix, not(any(target_os = "android", target_os = "haiku"))))]
#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn unlink_after_mmap_filename_provider_unlinks_evicted() {
    use shmem_providers::MmapShMemProvider;

    let mut sp = MmapShMemProvider::with_filename_as_id();
    let mut sender = unlink_sender(sp.clone(), 0);
    let p1_desc = sender.out_shmems[0].shmem.description();
    let anchor_desc = sender.initial_shmem_description();
    let mut rx = attach_desc(&mut sp, anchor_desc);

    sender.send_buf(Tag(1), b"first").unwrap();
    roll_page(&mut sender);
    assert!(sp.shmem_from_description(p1_desc).is_err());
    sender.send_buf(Tag(2), b"second").unwrap();
    assert_eq!(rx.recv_buf().unwrap().unwrap().2, b"first");
    assert_eq!(rx.recv_buf().unwrap().unwrap().2, b"second");
    assert_eq!(rx.skipped_pages(), 0);

    let p2_desc = sender.out_shmems[0].shmem.description();
    drop(rx);
    drop(sender);
    assert!(sp.shmem_from_description(p2_desc).is_err());
    assert!(sp.shmem_from_description(anchor_desc).is_err());
}

#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn unlink_after_ttl_min_max_and_idle_broker_once() {
    let sp = StdShMemProvider::new().unwrap();

    // Phase 1: `max_retained_pages` cap with a long TTL.
    let cap_policy = UnlinkPolicy::new(LONG_TTL)
        .with_min_retained_pages(1)
        .with_max_retained_pages(Some(3));
    let mut cap_broker = LlmpBroker::with_page_retention(
        sp.clone(),
        tuple_list!(),
        PageRetention::UnlinkAfter(cap_policy),
    )
    .unwrap();
    for _ in 0..4 {
        roll_page(&mut cap_broker.inner_mut().llmp_out);
    }
    assert_eq!(cap_broker.inner().llmp_out.out_shmems.len(), 4);
    assert!(!cap_broker.broker_once().unwrap());
    assert_eq!(cap_broker.inner().llmp_out.out_shmems.len(), 4);
    drop(cap_broker);

    // Phase 2: TTL eviction on the very first idle `broker_once` after expiry.
    let ttl_policy = UnlinkPolicy::new(Duration::from_millis(40))
        .with_min_retained_pages(1)
        .with_max_retained_pages(Some(3));
    let mut broker =
        LlmpBroker::with_page_retention(sp, tuple_list!(), PageRetention::UnlinkAfter(ttl_policy))
            .unwrap();
    for _ in 0..4 {
        roll_page(&mut broker.inner_mut().llmp_out);
    }
    assert!(!broker.broker_once().unwrap());
    thread::sleep(Duration::from_millis(90));
    assert!(!broker.broker_once().unwrap());
    assert_eq!(broker.inner().llmp_out.out_shmems.len(), 2);
}

#[cfg(feature = "llmp_small_maps")]
#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn unlink_after_does_not_latch_max_alloc_size() {
    let mut sender = unlink_sender(StdShMemProvider::new().unwrap(), 0);
    assert_eq!(sender.out_shmems[0].map_size, LLMP_CFG_INITIAL_MAP_SIZE);

    let huge = vec![0xAB_u8; LLMP_CFG_INITIAL_MAP_SIZE + LLMP_PAGE_HEADER_LEN];
    sender.send_buf(Tag(1), &huge).unwrap();
    let grown_size = sender.out_shmems[0].map_size;
    assert!(grown_size > LLMP_CFG_INITIAL_MAP_SIZE);

    let chunk = vec![0xCD_u8; 256 * 1024];
    while sender.out_shmems[0].map_size == grown_size {
        let id_before = sender.out_shmems[0].id;
        sender.send_buf(Tag(2), &chunk).unwrap();
        if sender.out_shmems[0].id != id_before {
            break;
        }
    }
    assert_eq!(sender.out_shmems[0].map_size, LLMP_CFG_INITIAL_MAP_SIZE);
}

#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn unlink_after_late_joining_tcp_client() {
    let sp = StdShMemProvider::new().unwrap();
    let mut broker = unlink_broker(sp.clone(), 0);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let _handle = broker
        .inner_mut()
        .launch_listener(crate::Listener::Tcp(listener))
        .unwrap();

    // Evict P1 and P2 after the listener captured `BrokerConnectHello` (the anchor).
    broker.inner_mut().send_buf(Tag(1), b"old-1").unwrap();
    roll_page(&mut broker.inner_mut().llmp_out);
    broker.inner_mut().send_buf(Tag(2), b"old-2").unwrap();
    roll_page(&mut broker.inner_mut().llmp_out);
    broker.inner_mut().send_buf(Tag(3), b"fresh-3").unwrap();

    let mut client = LlmpClient::create_attach_to_tcp(sp, port).unwrap();
    assert_eq!(client.skipped_pages(), 0);
    assert_eq!(client.recv_buf().unwrap().unwrap().2, b"fresh-3");
}

#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn unlink_after_restart_from_description_and_broker_drop() {
    let mut sp = StdShMemProvider::new().unwrap();
    let mut sender = unlink_sender(sp.clone(), 0);
    let mut rx = attach_desc(&mut sp, sender.initial_shmem_description());

    // Resume on the same still-live page at exact saved offset.
    sender.send_buf(Tag(1), b"m1").unwrap();
    assert_eq!(rx.recv_buf().unwrap().unwrap().2, b"m1");
    let desc_live = rx.describe().unwrap();
    drop(rx);
    sender.send_buf(Tag(2), b"m2").unwrap();
    let mut rx = LlmpReceiver::on_existing_from_description(sp.clone(), &desc_live).unwrap();
    assert_eq!(rx.skipped_pages(), 0);
    assert_eq!(rx.recv_buf().unwrap().unwrap().2, b"m2");

    // Tampered channel_id and non-anchor shmem must fail loudly.
    let mut bad_chan = desc_live;
    let anchor = bad_chan.anchor.as_mut().unwrap();
    anchor.channel_id = flip_channel_id(anchor.channel_id);
    assert!(LlmpReceiver::on_existing_from_description(sp.clone(), &bad_chan).is_err());
    let mut bad_anchor = desc_live;
    bad_anchor.anchor.as_mut().unwrap().shmem = desc_live.shmem;
    assert!(LlmpReceiver::on_existing_from_description(sp.clone(), &bad_anchor).is_err());

    // Evict P1 and P2, then restore onto P3.
    let desc_evicted = rx.describe().unwrap();
    drop(rx);
    roll_page(&mut sender);
    roll_page(&mut sender);
    sender.send_buf(Tag(3), b"m3").unwrap();
    let mut rx = LlmpReceiver::on_existing_from_description(sp, &desc_evicted).unwrap();
    assert_eq!(rx.skipped_pages(), 2);
    assert_eq!(rx.recv_buf().unwrap().unwrap().2, b"m3");

    // Broker rolls to P4 and exits before `rx` transitions: must return Err immediately.
    roll_page(&mut sender);
    drop(sender);
    assert!(rx.recv_buf().is_err());
}

#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn unlink_after_restart_from_env_subprocess() {
    const PREFIX: &str = "LLMP_UNLINK_RX_TEST";
    if !is_reexec_child(
        "LLMP_UNLINK_ENV_TEST_CHILD",
        "unlink_tests::unlink_after_restart_from_env_subprocess",
    ) {
        return;
    }

    let mut sp = StdShMemProvider::new().unwrap();
    let mut sender = unlink_sender(sp.clone(), 0);
    // # Safety
    // Dedicated single-threaded child process.
    assert!(unsafe { sender.to_env(PREFIX) }.is_err());

    let mut rx = attach_desc(&mut sp, sender.initial_shmem_description());
    sender.send_buf(Tag(1), b"a").unwrap();
    assert_eq!(rx.recv_buf().unwrap().unwrap().2, b"a");
    // # Safety
    // Dedicated single-threaded child process.
    unsafe { rx.to_env(PREFIX).unwrap() };
    drop(rx);

    roll_page(&mut sender);
    sender.send_buf(Tag(2), b"b").unwrap();

    let mut restored = LlmpReceiver::on_existing_from_env(sp.clone(), PREFIX).unwrap();
    assert_eq!(restored.skipped_pages(), 1);
    assert_eq!(restored.recv_buf().unwrap().unwrap().2, b"b");

    // Exporting a non-anchored receiver under the same prefix must clear stale anchor vars.
    let plain_sender =
        LlmpSender::new(sp.clone(), ClientId(0), PageRetention::KeepForever).unwrap();
    let mut plain_rx = attach_desc(&mut sp, plain_sender.initial_shmem_description());
    // # Safety
    // Dedicated single-threaded child process.
    unsafe { plain_rx.to_env(PREFIX).unwrap() };
    assert!(std::env::var_os(format!("{PREFIX}{ENV_ANCHOR_SUFFIX}")).is_none());
    assert!(AnchorDescription::from_env(PREFIX).unwrap().is_none());
    let plain_restored = LlmpReceiver::on_existing_from_env(sp, PREFIX).unwrap();
    assert!(matches!(
        plain_restored.mode,
        ReceiverMode::Refcounted { .. }
    ));
}

#[cfg(target_os = "linux")]
#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn unlink_after_fork_sigkill_reclaims_sysv_page() {
    use nix::libc;
    use shmem_providers::UnixShMemProvider;

    let mut sp = UnixShMemProvider::new().unwrap();
    let mut sender = unlink_sender(sp.clone(), 0);
    let p1_shmid: i32 = sender.out_shmems[0].id.into();
    let anchor_desc = sender.initial_shmem_description();
    sender.send_buf(Tag(1), b"before-kill").unwrap();

    // Fork a reader process that inherits P1 and sleeps until SIGKILLed.
    // # Safety
    // Child calls only async-signal-safe `pause()` and `_exit()`.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        // # Safety
        // Async-signal-safe wait until parent delivers `SIGKILL`.
        unsafe {
            libc::pause();
            libc::_exit(0);
        }
    }
    let child = KillOnDrop(Some(pid));

    // Parent evicts P1 while the child still holds it attached.
    roll_page(&mut sender);
    assert_eq!(sysv_nattch(p1_shmid), Some(1));

    let mut paused = attach_desc(&mut sp, anchor_desc);
    sender.send_buf(Tag(2), b"p2").unwrap();
    roll_page(&mut sender);
    sender.send_buf(Tag(3), b"p3").unwrap();

    // SIGKILL the stalled child: kernel must immediately reclaim P1.
    assert!(libc::WIFSIGNALED(child.kill_and_wait()));
    assert_eq!(sysv_nattch(p1_shmid), None);

    assert_eq!(paused.recv_buf().unwrap().unwrap().2, b"p2");
    assert_eq!(paused.recv_buf().unwrap().unwrap().2, b"p3");
    assert_eq!(paused.skipped_pages(), 0);
}

#[test]
fn unlink_after_concurrent_reclaim_and_probe_race() {
    let mut sp = InMemShMemProvider::with_sole_reclaim();
    let mut sender =
        LlmpSender::with_initial_map_size(sp.clone(), ClientId(0), cap_retention(1), 4096).unwrap();
    let anchor_desc = sender.initial_shmem_description();
    let mut rx = attach_desc(&mut sp, anchor_desc);
    sender.send_buf(Tag(1), b"init").unwrap();
    assert_eq!(rx.recv_buf().unwrap().unwrap().2, b"init");
    let stale_desc = rx.describe().unwrap();
    drop(rx);

    let sp_bg = sp.clone();
    let reader = thread::spawn(move || {
        for _ in 0..16 {
            let mut restored =
                LlmpReceiver::on_existing_from_description(sp_bg.clone(), &stale_desc).unwrap();
            if let Some((_, _, payload)) = restored.recv_buf().unwrap() {
                assert!(payload.len() <= 4);
            }
            thread::yield_now();
        }
    });

    let mut seen_ids = vec![sender.out_shmems[0].id];
    for step in 0..24_u8 {
        roll_page(&mut sender);
        seen_ids.push(sender.out_shmems.last().unwrap().id);
        sender.send_buf(Tag(2), &[step]).unwrap();
        thread::yield_now();
    }
    reader.join().unwrap();
    // Perform one deterministic rollover after the reader has joined so adversarial scheduling
    // during the concurrent loop cannot prevent observing a sole-mapping reclamation.
    roll_page(&mut sender);
    seen_ids.push(sender.out_shmems.last().unwrap().id);

    let unique = distinct_ids(&seen_ids);
    assert!(
        unique.len() < seen_ids.len(),
        "expected reclaimed ShMemIds across {seen_ids:?}"
    );

    let active_desc = sender.out_shmems.last().unwrap().shmem.description();
    drop(sender);
    assert!(sp.shmem_from_description(active_desc).is_err());
    assert!(sp.shmem_from_description(anchor_desc).is_err());
}

#[cfg(target_os = "linux")]
#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn unlink_after_bare_served_and_tcp_broker_drop_leak_free() {
    use shmem_providers::{ServedShMemProvider, unix_shmem::memfd::MemfdShMemProvider};

    let mut sp = ServedShMemProvider::<MemfdShMemProvider>::new().unwrap();
    let probe_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe_listener.local_addr().unwrap().port();
    drop(probe_listener);

    let mut broker = LlmpBroker::with_page_retention_attach_to_tcp(
        sp.clone(),
        tuple_list!(),
        port,
        cap_retention(1),
    )
    .unwrap();
    let anchor_desc = broker.inner().initial_shmem_description();
    let mut client = LlmpClient::create_attach_to_tcp(sp.clone(), port).unwrap();
    while !broker.broker_once().unwrap() {
        thread::yield_now();
    }
    let client_out_desc = client.sender().out_shmems[0].shmem.description();
    broker.inner_mut().send_buf(Tag(7), b"hello").unwrap();
    assert_eq!(client.recv_buf().unwrap().unwrap().2, b"hello");
    let active_bcast_desc = broker.inner().llmp_out.out_shmems[0].shmem.description();

    // `describe()` followed by `send_exiting()` must release all bare `ServedShMem` registrations,
    // and a silent TCP peer must not hang `LlmpBrokerInner::drop`.
    let checkpoint = client.describe().unwrap();
    assert_eq!(checkpoint.sender.shmem.id, client_out_desc.id);
    assert_eq!(checkpoint.sender.shmem.size, client_out_desc.size);
    client.sender_mut().send_exiting().unwrap();
    let silent_peer = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let drop_start = std::time::Instant::now();

    drop(client);
    drop(broker);
    drop(silent_peer);
    assert!(
        drop_start.elapsed() < Duration::from_secs(3),
        "broker drop hung on silent TCP peer"
    );
    assert!(sp.shmem_from_description(client_out_desc).is_err());
    assert!(sp.shmem_from_description(active_bcast_desc).is_err());
    assert!(sp.shmem_from_description(anchor_desc).is_err());
    drop(std::net::TcpListener::bind(("127.0.0.1", port)).unwrap());
}

#[cfg(target_os = "linux")]
#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn unlink_after_sysv_reclaims_sole_owner_page_and_rejects_stale_aba() {
    use shmem_providers::UnixShMemProvider;

    let mut sp = UnixShMemProvider::new().unwrap();
    let mut sender = unlink_sender(sp.clone(), 1);
    let chan = sender_channel_id(&sender);
    let mut fast_rx = attach_desc(&mut sp, sender.initial_shmem_description());

    sender.send_buf(Tag(1), &[0]).unwrap();
    assert_eq!(fast_rx.recv_buf().unwrap().unwrap().2, &[0]);
    let stale_p1_desc = fast_rx.describe().unwrap();

    let mut allocated_ids = vec![sender.out_shmems[0].id];
    for i in 1..=8_u8 {
        roll_page(&mut sender);
        allocated_ids.push(sender.out_shmems.last().unwrap().id);
        sender.send_buf(Tag(1), &[i]).unwrap();
        assert_eq!(fast_rx.recv_buf().unwrap().unwrap().2, &[i]);
    }
    assert_eq!(fast_rx.skipped_pages(), 0);

    // With `max_retained_pages = 1` + 1 active page and pre-EOP cap eviction, at most 2 distinct
    // SysV IDs are needed across 9 pages once `fast_rx` keeps up.
    let unique = distinct_ids(&allocated_ids);
    assert!(
        unique.len() <= 2,
        "expected <= 2 distinct SysV segments across 9 pages, got {}: {allocated_ids:?}",
        unique.len()
    );

    // Directly probing the reused SysV shmid with stale `page_seq = 1` must reject it.
    let reused_shm = sp.shmem_from_description(stale_p1_desc.shmem).unwrap();
    let Err(rejected) = LlmpSharedMap::try_existing_matching(
        reused_shm,
        ExpectedPage::Anchored {
            channel_id: chan,
            page_seq: 1,
        },
    ) else {
        panic!("expected reused SysV segment to reject stale page_seq 1");
    };
    let _err = rejected.release_into(&mut sp);

    // Restoring `stale_p1_desc` fast-forwards cleanly via `anchor.oldest_live()`.
    let late_restored =
        LlmpReceiver::on_existing_from_description(sp.clone(), &stale_p1_desc).unwrap();
    assert!(late_restored.skipped_pages() >= 7);

    drop(fast_rx);
    drop(late_restored);
    drop(sender);
    for id in unique {
        assert!(sp.shmem_from_id_and_size(id, LLMP_PAGE_HEADER_LEN).is_err());
    }
}

#[test]
fn on_existing_shmem_rejects_invalid_maps_and_releases() {
    const MAP_SIZE: usize = LLMP_PAGE_HEADER_LEN + EOP_MSG_SIZE + 64;
    const TRUNC_SIZE: usize = size_of::<u64>() * 4;
    const LOW_WORD_MASK: u64 = u32::MAX as u64;
    const TORN_MAGIC: u64 =
        (PAGE_INITIALIZED_MAGIC & LOW_WORD_MASK) | (PAGE_DEINITIALIZED_MAGIC & !LOW_WORD_MASK);
    const CHAN: u64 = 0x0102_0304_0506_0708;

    let mut sp = InMemShMemProvider::default();
    for as_sender in [false, true] {
        let trunc = sp.new_shmem(TRUNC_SIZE).unwrap();
        let zeroed = sp.new_shmem(MAP_SIZE).unwrap();
        let mut torn = sp.new_shmem(MAP_SIZE).unwrap();
        // # Safety
        // `torn` is freshly allocated and exclusively owned in this test.
        unsafe {
            let page = torn.as_mut_ptr_of::<LlmpPage>().unwrap();
            (*page).channel_id.store_relaxed(CHAN);
            (*page).magic.store_release(TORN_MAGIC);
        }
        for bad in [trunc, zeroed, torn] {
            let id = bad.id();
            let res = if as_sender {
                LlmpSender::on_existing_shmem(sp.clone(), bad, None).map(drop)
            } else {
                LlmpReceiver::on_existing_shmem(sp.clone(), bad, None).map(drop)
            };
            assert!(res.is_err());
            assert!(
                !lock_state(&sp.state).maps.contains_key(&id),
                "rejected map {id} was not released"
            );
        }
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn on_existing_from_env_validates_offset_before_opening() {
    const PREFIX: &str = "LLMP_BAD_OFFSET_NO_OPEN_TEST";
    if !is_reexec_child(
        "LLMP_BAD_OFFSET_NO_OPEN_CHILD",
        "unlink_tests::on_existing_from_env_validates_offset_before_opening",
    ) {
        return;
    }

    let sp = InMemShMemProvider::default();
    let desc = ShMemDescription::from_string_and_size("m1", LLMP_PAGE_HEADER_LEN);
    // # Safety
    // Dedicated single-threaded child process.
    unsafe {
        desc.write_to_env(PREFIX);
        std::env::set_var(format!("{PREFIX}_OFFSET"), "not-a-number");
        AnchorDescription::remove_from_env(PREFIX);
    }
    assert!(LlmpReceiver::on_existing_from_env(sp.clone(), PREFIX).is_err());
    assert_eq!(sp.opens(), 0);

    // Zero channel ID in anchor env metadata must also fail before opening any shmem.
    // # Safety
    // Dedicated single-threaded child process.
    unsafe {
        std::env::set_var(format!("{PREFIX}_OFFSET"), "0");
        desc.write_to_env(&format!("{PREFIX}{ENV_ANCHOR_SUFFIX}"));
        std::env::set_var(format!("{PREFIX}{ENV_CHANNEL_ID_SUFFIX}"), "0");
        std::env::set_var(format!("{PREFIX}{ENV_PAGE_SEQ_SUFFIX}"), "1");
    }
    assert!(LlmpReceiver::on_existing_from_env(sp.clone(), PREFIX).is_err());
    assert_eq!(sp.opens(), 0);
}

#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn broker_drop_interrupts_slowloris_and_b2b() {
    use core::sync::atomic::AtomicBool;
    use std::{
        io::Write,
        net::{TcpListener, TcpStream},
        time::Instant,
    };

    let sp = StdShMemProvider::new().unwrap();
    let mut broker_a = unlink_broker(sp.clone(), 1);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let jh = broker_a
        .inner_mut()
        .launch_listener(crate::Listener::Tcp(listener))
        .unwrap();

    // Connect a B2B peer without sending `LLMP_TAG_EXITING` before dropping.
    let mut broker_b = unlink_broker(sp, 1);
    broker_b
        .inner_mut()
        .connect_b2b(("127.0.0.1", port))
        .unwrap();
    let tracker_a = Arc::clone(&broker_a.inner().listener_tracker);
    let tracker_b = Arc::clone(&broker_b.inner().listener_tracker);

    // Connect a slowloris peer that trickles 1 byte every 100 ms after a 100-byte header.
    let stop = Arc::new(AtomicBool::new(false));
    let stop_peer = Arc::clone(&stop);
    let mut slow = TcpStream::connect(("127.0.0.1", port)).unwrap();
    slow.write_all(&100_u32.to_be_bytes()).unwrap();
    let peer = thread::spawn(move || {
        while !stop_peer.load(Ordering::Acquire) {
            if slow.write_all(&[0]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
    });
    thread::sleep(Duration::from_millis(50));

    let t0 = Instant::now();
    drop(broker_a);
    drop(broker_b);
    let elapsed = t0.elapsed();
    stop.store(true, Ordering::Release);
    peer.join().unwrap();

    assert!(
        elapsed < Duration::from_secs(1),
        "drop stalled: {elapsed:?}"
    );
    assert_eq!(tracker_a.lock_state().active, 0);
    assert_eq!(tracker_b.lock_state().active, 0);
    jh.join().unwrap();
    drop(TcpListener::bind(("127.0.0.1", port)).unwrap());
}
