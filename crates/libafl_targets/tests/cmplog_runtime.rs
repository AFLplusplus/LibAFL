#![cfg(all(unix, feature = "std", feature = "cmplog"))]

use core::{mem::size_of, ptr};
use std::sync::{Mutex, MutexGuard, PoisonError};

use libafl::observers::{CmpMap, CmpObserver, CmpValues};
use libafl_core::ToSlice;
#[cfg(feature = "cmplog_extended_instrumentation")]
use libafl_targets::cmps::{
    __libafl_targets_cmplog_instructions_extended, __libafl_targets_cmplog_routines_extended_len,
    CMPLOG_MAP_EXTENDED, CMPLOG_MAP_RTN_EXTENDED_H,
};
use libafl_targets::{
    CMPLOG_MAP_W, CmpLogObserver,
    cmps::{
        __libafl_targets_cmplog_instructions, __libafl_targets_cmplog_routines,
        __libafl_targets_cmplog_routines_len, CMPLOG_ENABLED, CMPLOG_MAP_PTR,
    },
};

unsafe extern "C" {
    fn __cmplog_rtn_hook_n(ptr1: *const u8, ptr2: *const u8, len: u64);
    fn __cmplog_rtn_hook_str(ptr1: *const u8, ptr2: *mut u8);
    fn __cmplog_rtn_gcc_stdstring_cstring(stdstring: *const u8, cstring: *const u8);
    fn __cmplog_rtn_llvm_stdstring_stdstring(stdstring1: *const u8, stdstring2: *const u8);
    #[cfg(all(
        feature = "cmplog_extended_instrumentation",
        target_pointer_width = "64"
    ))]
    fn __cmplog_ins_hook16_extended(arg1: u128, arg2: u128, attr: u8);
}

static CMPLOG_TEST_LOCK: Mutex<()> = Mutex::new(());

struct CmpLogGuard<'a> {
    _lock: MutexGuard<'a, ()>,
}

impl CmpLogGuard<'_> {
    fn enter() -> Self {
        let lock = CMPLOG_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        unsafe {
            (*CMPLOG_MAP_PTR).reset().unwrap();
            #[cfg(feature = "cmplog_extended_instrumentation")]
            (*ptr::addr_of_mut!(CMPLOG_MAP_EXTENDED)).reset().unwrap();
            CMPLOG_ENABLED = 1;
        }
        Self { _lock: lock }
    }
}

impl Drop for CmpLogGuard<'_> {
    fn drop(&mut self) {
        unsafe { CMPLOG_ENABLED = 0 };
    }
}

struct GuardedPages {
    base: *mut u8,
    page_size: usize,
}

impl GuardedPages {
    fn new() -> Self {
        unsafe {
            let ps = usize::try_from(libc::sysconf(libc::_SC_PAGE_SIZE)).unwrap();
            let base = libc::mmap(
                ptr::null_mut(),
                ps * 2,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(base, libc::MAP_FAILED);
            assert_eq!(libc::mprotect(base.add(ps), ps, libc::PROT_NONE), 0);
            Self {
                base: base.cast::<u8>(),
                page_size: ps,
            }
        }
    }

    fn tail_ptr(&self, bytes: &[u8]) -> *const u8 {
        unsafe {
            let dst = self.base.add(self.page_size - bytes.len());
            ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
            dst
        }
    }

    fn unmapped_ptr(&self) -> *const u8 {
        unsafe { self.base.add(self.page_size) }
    }
}

impl Drop for GuardedPages {
    fn drop(&mut self) {
        let rc = unsafe { libc::munmap(self.base.cast::<libc::c_void>(), self.page_size * 2) };
        assert_eq!(rc, 0);
    }
}

fn map_has_pair(p0: &[u8], p1: &[u8]) -> bool {
    let map = unsafe { &*CMPLOG_MAP_PTR };
    (0..map.len()).any(|i| {
        map.executions_for(i) > 0
            && matches!(
                map.values_of(i, 0),
                Some(CmpValues::Bytes((ref v0, ref v1)))
                    if v0.to_slice() == p0 && v1.to_slice() == p1
            )
    })
}

#[test]
#[cfg_attr(miri, ignore)]
fn guard_page_probe_preserves_errno_and_handles_zero_size() {
    let _guard = CmpLogGuard::enter();
    let pages = GuardedPages::new();
    let near_end = pages.tail_ptr(b"HELLO");
    let other = b"WORLD_PADDING_123456789012345678";

    unsafe {
        __libafl_targets_cmplog_instructions(7, 0, 1, 2);
        assert_eq!(ptr::read(ptr::addr_of!(CMPLOG_ENABLED)), 1);
        __libafl_targets_cmplog_instructions(CMPLOG_MAP_W + 5, 4, 1, 2);
        assert_eq!(ptr::read(ptr::addr_of!(CMPLOG_ENABLED)), 1);
        __libafl_targets_cmplog_routines_len(7, b"abc".as_ptr(), b"def".as_ptr(), 0);
        assert_eq!(ptr::read(ptr::addr_of!(CMPLOG_ENABLED)), 1);
        // Non-power-of-two size (3 bytes) rounds to 4 bytes so values_of never panics.
        __libafl_targets_cmplog_instructions(8, 3, 0x0011_2233, 0x0044_5566);
        assert_eq!(
            (*CMPLOG_MAP_PTR).values_of(8, 0),
            Some(CmpValues::U32((0x0011_2233, 0x0044_5566, false)))
        );

        #[cfg(target_os = "linux")]
        {
            *libc::__errno_location() = libc::ENOENT;
        }
        __libafl_targets_cmplog_routines(11, near_end, other.as_ptr());
        __libafl_targets_cmplog_routines(12, pages.unmapped_ptr(), other.as_ptr());
        __libafl_targets_cmplog_routines(13, ptr::null(), other.as_ptr());
        // Self-compare (`ptr1 == ptr2`) exits early without logging or faulting.
        __libafl_targets_cmplog_routines_len(14, other.as_ptr(), other.as_ptr(), 16);
        __libafl_targets_cmplog_routines(15, pages.unmapped_ptr(), pages.unmapped_ptr());
        #[cfg(target_os = "linux")]
        assert_eq!(*libc::__errno_location(), libc::ENOENT);

        let map = &*CMPLOG_MAP_PTR;
        assert_eq!(map.executions_for(11), 1);
        assert_eq!(map.executions_for(12), 0);
        assert_eq!(map.executions_for(13), 0);
        assert_eq!(map.executions_for(14), 0);
        assert_eq!(map.executions_for(15), 0);
        let Some(CmpValues::Bytes((v0, v1))) = map.values_of(11, 0) else {
            panic!("expected Bytes entry at slot 11");
        };
        assert_eq!(v0.to_slice(), b"HELLO");
        assert_eq!(v1.to_slice(), b"WORLD");

        let mut dynamic_size = Box::new(16_usize);
        let size_ptr: *mut usize = &raw mut *dynamic_size;
        let obs =
            CmpLogObserver::with_map_ptr_and_size("cmplog_sized", CMPLOG_MAP_PTR, true, size_ptr);
        assert_eq!(obs.usable_count(), 16);
        ptr::write(size_ptr, 64);
        assert_eq!(obs.usable_count(), 64);
        ptr::write(size_ptr, CMPLOG_MAP_W + 10);
        assert_eq!(obs.usable_count(), CMPLOG_MAP_W);
        drop(obs);
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn unequal_strings_hook_n_and_drain() {
    let _guard = CmpLogGuard::enter();
    let pages = GuardedPages::new();
    let mut secret = *b"SECRETKEY\0";

    unsafe {
        // Non-extended strcmp("A", "SECRETKEY") must keep the full longer operand.
        __cmplog_rtn_hook_str(c"A".as_ptr().cast::<u8>(), secret.as_mut_ptr());
        assert!(map_has_pair(b"A\0", b"SECRETKEY\0"));

        (*CMPLOG_MAP_PTR).reset().unwrap();
        let a = pages.tail_ptr(b"ABCDE");
        __cmplog_rtn_hook_n(a, b"VWXYZ_SHOULD_NOT_BE_READ_1234567".as_ptr(), 5);
        assert!(map_has_pair(b"ABCDE", b"VWXYZ"));

        // Write 512 KiB to verify non-blocking EAGAIN drain without stalling.
        let (s1, s2) = ([b'A'; 32], [b'B'; 32]);
        for _ in 0..8192 {
            __libafl_targets_cmplog_routines_len(20, s1.as_ptr(), s2.as_ptr(), 32);
        }
        assert_eq!((*CMPLOG_MAP_PTR).executions_for(20), 8192);
    }
}

#[cfg(target_endian = "little")]
#[test]
#[cfg_attr(miri, ignore)]
fn stdstring_hooks_handle_libcxx_and_libstdcxx() {
    const W: usize = size_of::<usize>();
    let _guard = CmpLogGuard::enter();

    let mut sso = [0_u8; 3 * W];
    sso[0] = 5_u8 << 1;
    sso[1..6].copy_from_slice(b"alpha");

    let heap = b"long_libcxx_val\0";
    let mut long_str = [0_u8; 3 * W];
    long_str[0] = 1_u8;
    long_str[2 * W..3 * W].copy_from_slice(&(heap.as_ptr() as usize).to_ne_bytes());

    // Heap-backed short libstdc++ string (len < 16 after reserve/erase): must follow `_M_p`.
    let gcc_heap = b"heap_short\0";
    let mut gcc_str = [0_u8; 4 * W];
    gcc_str[..W].copy_from_slice(&(gcc_heap.as_ptr() as usize).to_ne_bytes());
    gcc_str[W..2 * W].copy_from_slice(&10_usize.to_ne_bytes());
    gcc_str[2 * W..2 * W + 6].copy_from_slice(b"STALE\0");

    unsafe {
        __cmplog_rtn_llvm_stdstring_stdstring(sso.as_ptr(), long_str.as_ptr());
        assert!(map_has_pair(b"alpha\0", b"long_libcxx_val\0"));

        (*CMPLOG_MAP_PTR).reset().unwrap();
        __cmplog_rtn_gcc_stdstring_cstring(gcc_str.as_ptr(), c"target_key".as_ptr().cast::<u8>());
        assert!(map_has_pair(b"heap_short\0", b"target_key\0"));
    }
}

#[cfg(feature = "cmplog_extended_instrumentation")]
#[test]
#[cfg_attr(miri, ignore)]
fn extended_map_high_index_and_32_slot_ring_wrap() {
    let _guard = CmpLogGuard::enter();
    let last = CMPLOG_MAP_W - 1;

    unsafe {
        __libafl_targets_cmplog_routines_extended_len(
            last,
            b"LAST_KEY_0".as_ptr(),
            b"LAST_KEY_1".as_ptr(),
            10,
        );
        let ext = &*ptr::addr_of!(CMPLOG_MAP_EXTENDED);
        assert_eq!(ext.executions_for(last), 1);
        let Some(CmpValues::Bytes((v0, v1))) = ext.values_of(last, 0) else {
            panic!("expected extended Bytes entry at CMPLOG_MAP_W - 1");
        };
        assert_eq!(v0.to_slice(), b"LAST_KEY_0");
        assert_eq!(v1.to_slice(), b"LAST_KEY_1");

        for i in 0..CMPLOG_MAP_RTN_EXTENDED_H {
            let (a, b) = (format!("SLOT_{i:02}_A"), format!("SLOT_{i:02}_B"));
            __libafl_targets_cmplog_routines_extended_len(4, a.as_ptr(), b.as_ptr(), a.len());
        }
        let ext = &*ptr::addr_of!(CMPLOG_MAP_EXTENDED);
        assert_eq!(ext.usable_executions_for(4), CMPLOG_MAP_RTN_EXTENDED_H);
        let Some(CmpValues::Bytes((v0, _))) = ext.values_of(4, CMPLOG_MAP_RTN_EXTENDED_H - 1)
        else {
            panic!("expected last extended routine slot");
        };
        assert_eq!(
            v0.to_slice(),
            format!("SLOT_{:02}_A", CMPLOG_MAP_RTN_EXTENDED_H - 1).as_bytes()
        );

        // 6-bit hit counter wraps within [32, 63] and keeps rotating past 64 hits.
        for i in 0_u64..80 {
            __libafl_targets_cmplog_instructions_extended(3, 8, i, i + 1000);
        }
        let ext = &*ptr::addr_of!(CMPLOG_MAP_EXTENDED);
        assert!((32..=63).contains(&ext.executions_for(3)));
        let vals: Vec<u64> = (0..ext.usable_executions_for(3))
            .filter_map(|j| match ext.values_of(3, j) {
                Some(CmpValues::U64((a, _, _))) => Some(a),
                _ => None,
            })
            .collect();
        assert!(vals.contains(&78) && vals.contains(&79));

        #[cfg(target_pointer_width = "64")]
        {
            (*ptr::addr_of_mut!(CMPLOG_MAP_EXTENDED)).reset().unwrap();
            CMPLOG_ENABLED = 1;
            let a128: u128 = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210;
            let b128: u128 = 0x1111_2222_3333_4444_5555_6666_7777_8888;
            __cmplog_ins_hook16_extended(a128, b128, 1);
            CMPLOG_ENABLED = 0;
            let ext = &*ptr::addr_of!(CMPLOG_MAP_EXTENDED);
            let found_u128 = (0..ext.len()).any(|i| {
                ext.usable_executions_for(i) > 0
                    && ext.values_of(i, 0) == Some(CmpValues::U128((a128, b128, false)))
            });
            assert!(found_u128, "expected 128-bit extended comparison");
        }
    }
}

#[cfg(feature = "forkserver")]
#[test]
fn forkserver_repoints_and_enables_only_the_extended_map() {
    use libafl::executors::forkserver::SHM_CMPLOG_ENV_VAR;
    use libafl_bolts::shmem::{ShMem, ShMemProvider, StdShMemProvider};
    use libafl_targets::{
        cmps::{AflppCmpLogMap, CmpLogMap},
        map_cmplog_shared_memory,
    };

    let _guard = CmpLogGuard::enter();
    let is_extended = cfg!(feature = "cmplog_extended_instrumentation");
    let map_size = if is_extended {
        size_of::<AflppCmpLogMap>()
    } else {
        size_of::<CmpLogMap>()
    };
    let mut provider = StdShMemProvider::new().unwrap();
    let shmem = provider.new_shmem(map_size).unwrap();
    unsafe {
        shmem.write_to_env(SHM_CMPLOG_ENV_VAR).unwrap();
        CMPLOG_ENABLED = 0;
        let plain_map = CMPLOG_MAP_PTR;
        map_cmplog_shared_memory(&mut provider).unwrap();
        let (mapped, enabled) = (CMPLOG_MAP_PTR, CMPLOG_ENABLED);
        CMPLOG_MAP_PTR = plain_map;
        assert_eq!(
            (mapped == plain_map, enabled == 1),
            (is_extended, is_extended)
        );
        #[cfg(feature = "cmplog_extended_instrumentation")]
        {
            use libafl_targets::cmps::EXTENDED_CMPLOG_MAP_PTR;

            let mapped = EXTENDED_CMPLOG_MAP_PTR;
            let own_map = ptr::addr_of_mut!(CMPLOG_MAP_EXTENDED);
            EXTENDED_CMPLOG_MAP_PTR = own_map;
            assert_ne!(mapped, own_map);
        }
    }
}
