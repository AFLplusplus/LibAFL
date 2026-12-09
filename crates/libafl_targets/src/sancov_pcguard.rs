//! [`LLVM` `PcGuard`](https://clang.llvm.org/docs/SanitizerCoverage.html#tracing-pcs-with-guards) runtime for `LibAFL`.

#[rustversion::nightly]
#[cfg(any(feature = "sancov_ngram4", feature = "sancov_ngram8"))]
use core::simd::num::SimdUint;
#[cfg(any(
    feature = "sancov_pcguard_dump_cov",
    all(feature = "coverage", feature = "pointer_maps")
))]
use core::sync::atomic::AtomicPtr;
use core::{
    cell::UnsafeCell,
    slice,
    sync::atomic::{AtomicBool, Ordering},
};

#[cfg(any(
    feature = "sancov_ngram4",
    feature = "sancov_ctx",
    feature = "sancov_ngram8"
))]
#[rustversion::nightly]
use libafl::executors::hooks::ExecutorHook;

#[cfg(feature = "coverage")]
use crate::EDGES_MAP_ALLOCATED_SIZE;
#[cfg(any(
    feature = "sancov_ngram4",
    feature = "sancov_ngram8",
    feature = "sancov_ctx"
))]
#[allow(unused_imports)] // only used in an unused function
use crate::EDGES_MAP_DEFAULT_SIZE;
#[cfg(all(
    feature = "coverage",
    any(
        doc,
        feature = "pointer_maps",
        feature = "sancov_pcguard_edges",
        feature = "sancov_pcguard_hitcounts"
    )
))]
use crate::coverage::EDGES_MAP;
#[cfg(all(feature = "coverage", feature = "pointer_maps"))]
use crate::coverage::EDGES_MAP_PTR;
#[cfg(feature = "coverage")]
use crate::coverage::MAX_EDGES_FOUND;

#[cfg(all(feature = "sancov_pcguard_edges", feature = "sancov_pcguard_hitcounts"))]
#[cfg(not(any(doc, feature = "clippy", test)))]
compile_error!(
    "the libafl_targets `sancov_pcguard_edges` and `sancov_pcguard_hitcounts` features are mutually exclusive."
);

#[cfg(any(feature = "sancov_ngram4", feature = "sancov_ngram8"))]
#[allow(unused_imports)] // only used in an unused function
use core::ops::ShlAssign;

#[cfg(feature = "sancov_ngram4")]
#[rustversion::nightly]
type Ngram4 = core::simd::u32x4;

#[cfg(feature = "sancov_ngram8")]
#[rustversion::nightly]
type Ngram8 = core::simd::u32x8;

/// The array holding the previous locs. This is required for NGRAM-4 instrumentation
#[cfg(feature = "sancov_ngram4")]
#[rustversion::nightly]
pub static mut PREV_ARRAY_4: Ngram4 = Ngram4::from_array([0, 0, 0, 0]);

/// The array holding the previous locs. This is required for NGRAM-4 instrumentation
#[cfg(feature = "sancov_ngram8")]
#[rustversion::nightly]
pub static mut PREV_ARRAY_8: Ngram8 = Ngram8::from_array([0, 0, 0, 0, 0, 0, 0, 0]);

/// We shift each of the values in ngram4 everytime we see new edges
#[cfg(feature = "sancov_ngram4")]
#[rustversion::nightly]
pub static SHR_4: Ngram4 = Ngram4::from_array([1, 1, 1, 1]);

/// We shift each of the values in ngram8 everytime we see new edges
#[cfg(feature = "sancov_ngram8")]
#[rustversion::nightly]
pub static SHR_8: Ngram8 = Ngram8::from_array([1, 1, 1, 1, 1, 1, 1, 1]);

struct PcTables {
    locked: AtomicBool,
    tables: UnsafeCell<Vec<&'static [PcTableEntry]>>,
}

// # Safety
// Access to `tables` is serialized by `locked` using Acquire/Release ordering.
unsafe impl Sync for PcTables {}

struct PcTablesUnlockGuard<'a>(&'a AtomicBool);

impl Drop for PcTablesUnlockGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl PcTables {
    const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
            tables: UnsafeCell::new(Vec::new()),
        }
    }

    fn with_lock<R>(&self, f: impl FnOnce(&mut Vec<&'static [PcTableEntry]>) -> R) -> R {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let _guard = PcTablesUnlockGuard(&self.locked);
        // # Safety
        // Exclusive access to `self.tables` is guaranteed while the `self.locked` spinlock is held.
        f(unsafe { &mut *self.tables.get() })
    }
}

static PC_TABLES: PcTables = PcTables::new();

/// Type for the PC guard hook
///
/// # Safety
/// The hook must adhere to the C ABI and only dereference the passed guard pointer when valid.
pub type PcGuardHook = unsafe extern "C" fn(*mut u32);

/// Type for the target PC guard hook (with PC)
#[cfg(feature = "sancov_pcguard_dump_cov")]
pub type TargetPcGuardHook = unsafe extern "C" fn(*mut u32, usize);

/// Function ptr that does nothing.
///
/// # Safety
/// This no-op hook ignores `_guard` and `_pc` and is safe to call with any arguments.
#[cfg(feature = "sancov_pcguard_dump_cov")]
pub(crate) unsafe extern "C" fn nop_target_pc_guard(_guard: *mut u32, _pc: usize) {}

/// The global hook for `__libafl_targets_trace_pc_guard`
#[cfg(feature = "sancov_pcguard_dump_cov")]
pub(crate) static LIBAFL_TARGETS_TRACE_PC_GUARD_HOOK: AtomicPtr<()> =
    AtomicPtr::new(nop_target_pc_guard as *mut ());

/// Replace the global hook invoked by `__libafl_targets_trace_pc_guard`.
#[cfg(feature = "sancov_pcguard_dump_cov")]
pub fn set_target_pc_guard_hook(hook: TargetPcGuardHook) {
    LIBAFL_TARGETS_TRACE_PC_GUARD_HOOK.store(hook as *mut (), Ordering::Release);
}

use alloc::vec::Vec;
#[cfg(any(
    feature = "sancov_ngram4",
    feature = "sancov_ngram8",
    feature = "sancov_ctx"
))]
#[rustversion::nightly]
use core::marker::PhantomData;

/// The hook to initialize ngram everytime we run the harness
#[cfg(any(feature = "sancov_ngram4", feature = "sancov_ngram8"))]
#[rustversion::nightly]
#[derive(Debug, Copy, Clone)]
pub struct NgramHook<I, S> {
    phantom: PhantomData<(I, S)>,
}

/// The hook to initialize ctx everytime we run the harness
#[cfg(feature = "sancov_ctx")]
#[rustversion::nightly]
#[derive(Debug, Copy, Clone)]
pub struct CtxHook<I, S> {
    phantom: PhantomData<(I, S)>,
}

#[cfg(feature = "sancov_ctx")]
#[rustversion::nightly]
impl<I, S> CtxHook<I, S> {
    /// The constructor for this struct
    #[must_use]
    pub fn new() -> Self {
        Self {
            phantom: PhantomData,
        }
    }
}

#[cfg(feature = "sancov_ctx")]
#[rustversion::nightly]
impl<I, S> Default for CtxHook<I, S> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(feature = "sancov_ngram4", feature = "sancov_ngram8"))]
#[rustversion::nightly]
impl<I, S> ExecutorHook<I, S> for NgramHook<I, S> {
    fn init(&mut self, _state: &mut S) {}
    fn pre_exec(&mut self, _state: &mut S, _input: &I) {
        // # Safety
        // `PREV_ARRAY_4` is a `'static` `u32x4` (16-byte aligned) cleared via atomic stores.
        #[cfg(feature = "sancov_ngram4")]
        unsafe {
            #[cfg(target_has_atomic = "64")]
            {
                let ptr = (&raw mut PREV_ARRAY_4).cast::<u64>();
                for i in 0..2 {
                    core::sync::atomic::AtomicU64::from_ptr(ptr.add(i)).store(0, Ordering::Relaxed);
                }
            }
            #[cfg(not(target_has_atomic = "64"))]
            {
                let ptr = (&raw mut PREV_ARRAY_4).cast::<u32>();
                for i in 0..4 {
                    core::sync::atomic::AtomicU32::from_ptr(ptr.add(i)).store(0, Ordering::Relaxed);
                }
            }
        }

        // # Safety
        // `PREV_ARRAY_8` is a `'static` `u32x8` (32-byte aligned) cleared via atomic stores.
        #[cfg(feature = "sancov_ngram8")]
        unsafe {
            #[cfg(target_has_atomic = "64")]
            {
                let ptr = (&raw mut PREV_ARRAY_8).cast::<u64>();
                for i in 0..4 {
                    core::sync::atomic::AtomicU64::from_ptr(ptr.add(i)).store(0, Ordering::Relaxed);
                }
            }
            #[cfg(not(target_has_atomic = "64"))]
            {
                let ptr = (&raw mut PREV_ARRAY_8).cast::<u32>();
                for i in 0..8 {
                    core::sync::atomic::AtomicU32::from_ptr(ptr.add(i)).store(0, Ordering::Relaxed);
                }
            }
        }
    }
    fn post_exec(&mut self, _state: &mut S, _input: &I) {}
}

#[cfg(any(feature = "sancov_ngram4", feature = "sancov_ngram8"))]
#[rustversion::nightly]
impl<I, S> NgramHook<I, S> {
    /// The constructor for this struct
    #[must_use]
    pub fn new() -> Self {
        Self {
            phantom: PhantomData,
        }
    }
}

#[cfg(any(feature = "sancov_ngram4", feature = "sancov_ngram8"))]
#[rustversion::nightly]
impl<I, S> Default for NgramHook<I, S> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "sancov_ctx")]
#[rustversion::nightly]
impl<I, S> ExecutorHook<I, S> for CtxHook<I, S> {
    fn init(&mut self, _state: &mut S) {}
    fn pre_exec(&mut self, _state: &mut S, _input: &I) {
        // # Safety
        // `__afl_prev_ctx` is a `'static`, naturally aligned `u32` global cleared via an atomic
        // store.
        unsafe {
            core::sync::atomic::AtomicU32::from_ptr(&raw mut __afl_prev_ctx)
                .store(0, Ordering::Relaxed);
        }
    }
    fn post_exec(&mut self, _state: &mut S, _input: &I) {}
}

/// # Safety
/// Accesses the `'static` `PREV_ARRAY_4` / `PREV_ARRAY_8` globals; safe to call from coverage
/// hooks because all lanes are loaded and stored via atomics.
#[rustversion::nightly]
#[expect(unused)]
#[inline]
#[cfg(any(feature = "sancov_ngram4", feature = "sancov_ngram8"))]
unsafe fn update_ngram(pos: usize) -> usize {
    let mut reduced = pos;
    // # Safety
    // `PREV_ARRAY_4` is a `'static` 16-byte-aligned `u32x4` accessed exclusively via atomic loads
    // and stores (`[AtomicU64; 2]` on 64-bit-atomic targets, `[AtomicU32; 4]` otherwise).
    #[cfg(feature = "sancov_ngram4")]
    unsafe {
        #[cfg(target_has_atomic = "64")]
        {
            let ptr = (&raw mut PREV_ARRAY_4).cast::<u64>();
            let words = [
                core::sync::atomic::AtomicU64::from_ptr(ptr).load(Ordering::Relaxed),
                core::sync::atomic::AtomicU64::from_ptr(ptr.add(1)).load(Ordering::Relaxed),
            ];
            let mut prev_array_4 =
                Ngram4::from_array(core::mem::transmute::<[u64; 2], [u32; 4]>(words))
                    .rotate_elements_right::<1>();
            prev_array_4.shl_assign(SHR_4);
            prev_array_4.as_mut_array()[0] = pos as u32;
            let out: [u64; 2] = core::mem::transmute(*prev_array_4.as_array());
            core::sync::atomic::AtomicU64::from_ptr(ptr).store(out[0], Ordering::Relaxed);
            core::sync::atomic::AtomicU64::from_ptr(ptr.add(1)).store(out[1], Ordering::Relaxed);
            reduced = prev_array_4.reduce_xor() as usize;
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            let ptr = (&raw mut PREV_ARRAY_4).cast::<u32>();
            let mut lanes = [0u32; 4];
            for (i, lane) in lanes.iter_mut().enumerate() {
                *lane = core::sync::atomic::AtomicU32::from_ptr(ptr.add(i)).load(Ordering::Relaxed);
            }
            let mut prev_array_4 = Ngram4::from_array(lanes).rotate_elements_right::<1>();
            prev_array_4.shl_assign(SHR_4);
            prev_array_4.as_mut_array()[0] = pos as u32;
            for (i, &lane) in prev_array_4.as_array().iter().enumerate() {
                core::sync::atomic::AtomicU32::from_ptr(ptr.add(i)).store(lane, Ordering::Relaxed);
            }
            reduced = prev_array_4.reduce_xor() as usize;
        }
    }
    // # Safety
    // `PREV_ARRAY_8` is a `'static` 32-byte-aligned `u32x8` accessed exclusively via atomic loads
    // and stores (`[AtomicU64; 4]` on 64-bit-atomic targets, `[AtomicU32; 8]` otherwise).
    #[cfg(feature = "sancov_ngram8")]
    unsafe {
        #[cfg(target_has_atomic = "64")]
        {
            let ptr = (&raw mut PREV_ARRAY_8).cast::<u64>();
            let words = [
                core::sync::atomic::AtomicU64::from_ptr(ptr).load(Ordering::Relaxed),
                core::sync::atomic::AtomicU64::from_ptr(ptr.add(1)).load(Ordering::Relaxed),
                core::sync::atomic::AtomicU64::from_ptr(ptr.add(2)).load(Ordering::Relaxed),
                core::sync::atomic::AtomicU64::from_ptr(ptr.add(3)).load(Ordering::Relaxed),
            ];
            let mut prev_array_8 =
                Ngram8::from_array(core::mem::transmute::<[u64; 4], [u32; 8]>(words))
                    .rotate_elements_right::<1>();
            prev_array_8.shl_assign(SHR_8);
            prev_array_8.as_mut_array()[0] = pos as u32;
            let out: [u64; 4] = core::mem::transmute(*prev_array_8.as_array());
            core::sync::atomic::AtomicU64::from_ptr(ptr).store(out[0], Ordering::Relaxed);
            core::sync::atomic::AtomicU64::from_ptr(ptr.add(1)).store(out[1], Ordering::Relaxed);
            core::sync::atomic::AtomicU64::from_ptr(ptr.add(2)).store(out[2], Ordering::Relaxed);
            core::sync::atomic::AtomicU64::from_ptr(ptr.add(3)).store(out[3], Ordering::Relaxed);
            reduced = prev_array_8.reduce_xor() as usize;
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            let ptr = (&raw mut PREV_ARRAY_8).cast::<u32>();
            let mut lanes = [0u32; 8];
            for (i, lane) in lanes.iter_mut().enumerate() {
                *lane = core::sync::atomic::AtomicU32::from_ptr(ptr.add(i)).load(Ordering::Relaxed);
            }
            let mut prev_array_8 = Ngram8::from_array(lanes).rotate_elements_right::<1>();
            prev_array_8.shl_assign(SHR_8);
            prev_array_8.as_mut_array()[0] = pos as u32;
            for (i, &lane) in prev_array_8.as_array().iter().enumerate() {
                core::sync::atomic::AtomicU32::from_ptr(ptr.add(i)).store(lane, Ordering::Relaxed);
            }
            reduced = prev_array_8.reduce_xor() as usize;
        }
    }
    reduced %= EDGES_MAP_DEFAULT_SIZE;
    reduced
}

/// # Safety
/// Identity fallback on non-nightly compilers; performs no unsafe memory accesses.
#[rustversion::not(nightly)]
#[cfg(any(feature = "sancov_ngram4", feature = "sancov_ngram8"))]
unsafe fn update_ngram(pos: usize) -> usize {
    pos
}

// # Safety
// `__afl_prev_ctx` is defined in `libafl_targets`'s C coverage runtime (`coverage.c`) as a
// `uint32_t`.
#[cfg(feature = "coverage")]
unsafe extern "C" {
    /// The ctx variable
    pub static mut __afl_prev_ctx: u32;
}

#[allow(clippy::inline_always)]
#[inline(always)]
#[allow(unused_assignments)]
pub(crate) unsafe fn sanitizer_cov_pcguard_impl(guard: *mut u32) {
    unsafe {
        #[allow(unused_variables, unused_mut)] // cfg dependent
        let mut pos = *guard as usize;

        #[cfg(any(feature = "sancov_ngram4", feature = "sancov_ngram8"))]
        {
            pos = update_ngram(pos);
            // println!("Writing to {} {}", pos, EDGES_MAP_DEFAULT_SIZE);
        }

        #[cfg(feature = "sancov_ctx")]
        {
            pos ^= core::sync::atomic::AtomicU32::from_ptr(&raw mut __afl_prev_ctx)
                .load(Ordering::Relaxed) as usize;
            pos %= EDGES_MAP_DEFAULT_SIZE;
        }

        #[cfg(all(feature = "coverage", feature = "pointer_maps"))]
        #[cfg(any(feature = "sancov_pcguard_hitcounts", feature = "sancov_pcguard_edges"))]
        {
            let map_ptr = AtomicPtr::from_ptr(&raw mut EDGES_MAP_PTR).load(Ordering::Relaxed);
            #[cfg(feature = "sancov_pcguard_edges")]
            {
                map_ptr.add(pos).write(1);
            }
            #[cfg(feature = "sancov_pcguard_hitcounts")]
            {
                let addr = map_ptr.add(pos);
                let val = addr.read().wrapping_add(1);
                addr.write(val);
            }
        }
        #[cfg(all(feature = "coverage", not(feature = "pointer_maps")))]
        #[cfg(any(feature = "sancov_pcguard_hitcounts", feature = "sancov_pcguard_edges"))]
        {
            #[cfg(feature = "sancov_pcguard_edges")]
            {
                let p = (core::ptr::addr_of_mut!(EDGES_MAP) as *mut u8).add(pos);
                *p = 1;
            }
            #[cfg(feature = "sancov_pcguard_hitcounts")]
            {
                let p = (core::ptr::addr_of_mut!(EDGES_MAP) as *mut u8).add(pos);
                let val = (*p).wrapping_add(1);
                *p = val;
            }
        }
    }
}

/// Callback for sancov `pc_guard` - usually called by `llvm` on each block or edge.
///
/// # Safety
/// Dereferences `guard`, reads the position from there, then dereferences the [`EDGES_MAP`] at that position.
/// Should usually not be called directly.
#[unsafe(no_mangle)]
#[allow(unused_assignments)] // cfg dependent
#[cfg(not(feature = "sancov_pcguard_dump_cov"))]
pub unsafe extern "C" fn __sanitizer_cov_trace_pc_guard(guard: *mut u32) {
    unsafe {
        sanitizer_cov_pcguard_impl(guard);
    }
}

/// The C shim for `__sanitizer_cov_trace_pc_guard`
///
/// # Safety
/// Dereferences `guard`, reads the position from there, then dereferences the [`EDGES_MAP`] at that position.
/// Should usually not be called directly.
#[cfg(feature = "sancov_pcguard_dump_cov")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __libafl_targets_trace_pc_guard(guard: *mut u32, pc: usize) {
    unsafe {
        sanitizer_cov_pcguard_impl(guard);
        let hook_ptr = LIBAFL_TARGETS_TRACE_PC_GUARD_HOOK.load(Ordering::Acquire);
        let hook: TargetPcGuardHook = core::mem::transmute(hook_ptr);
        (hook)(guard, pc);
    }
}

/// Initialize the sancov `pc_guard` - usually called by `llvm`.
///
/// # Safety
/// Dereferences the edges map at `start` and writes to it.
/// Should usually not be called directly, but is called by `llvm`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __sanitizer_cov_trace_pc_guard_init(
    #[allow(unused_variables)] // only used with the `coverage` feature
    start: *mut u32,
    #[allow(unused_variables)] // only used with the `coverage` feature
    stop: *mut u32,
) {
    // # Safety
    // `EDGES_MAP_PTR` is a `'static`, naturally aligned pointer global atomically initialized to
    // `&raw mut EDGES_MAP` if still null.
    #[cfg(all(feature = "coverage", feature = "pointer_maps"))]
    unsafe {
        let edges_ptr_atomic = AtomicPtr::from_ptr(&raw mut EDGES_MAP_PTR);
        if let Err(existing) = edges_ptr_atomic.compare_exchange(
            core::ptr::null_mut(),
            (&raw mut EDGES_MAP).cast::<u8>(),
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            debug_assert!(!existing.is_null());
        }
    }

    #[cfg(feature = "coverage")]
    {
        if start.is_null() || stop.is_null() || start >= stop {
            return;
        }
        assert!(
            start.is_aligned() && stop.is_aligned(),
            "Unaligned PC guard range: {start:p}..{stop:p}"
        );
        // # Safety
        // `start` was verified non-null, `u32`-aligned, and `< stop`, and the caller guarantees
        // `[start, stop)` is a readable and writable `u32` guard array.
        if unsafe { *start != 0 } {
            return;
        }
        // # Safety
        // `start < stop` are non-null `u32`-aligned pointers within the same SanitizerCoverage
        // guard section allocation provided by the compiler runtime.
        let count = unsafe { stop.offset_from_unsigned(start) };
        // # Safety
        // `MAX_EDGES_FOUND` is a `'static`, naturally aligned `usize` global updated atomically.
        let max_edges_atomic =
            unsafe { core::sync::atomic::AtomicUsize::from_ptr(&raw mut MAX_EDGES_FOUND) };
        let base = max_edges_atomic.fetch_add(count, Ordering::Relaxed);
        #[cfg(not(feature = "pointer_maps"))]
        {
            let edges_map_len = EDGES_MAP_ALLOCATED_SIZE;
            assert!(
                base.saturating_add(count) <= edges_map_len,
                "The number of edges reported by SanitizerCoverage exceed the size of the edges map ({edges_map_len}). Use the LIBAFL_EDGES_MAP_DEFAULT_SIZE env to increase it at compile time."
            );
        }
        for i in 0..count {
            #[cfg(feature = "pointer_maps")]
            let guard_id = (base.wrapping_add(i) % EDGES_MAP_ALLOCATED_SIZE) as u32;
            #[cfg(not(feature = "pointer_maps"))]
            let guard_id = (base + i) as u32;
            // # Safety
            // `i < count` where `count == stop - start`, so `start.add(i)` is an aligned, writable
            // `u32` slot within `[start, stop)`.
            unsafe {
                *start.add(i) = guard_id;
            }
        }
    }
}

/// # Safety
/// When `pcs_beg` and `pcs_end` are non-null and distinct, `[pcs_beg, pcs_end)` must be a
/// `'static`, `usize`-aligned, even-length read-only array of `(pc, flags)` pairs from one
/// allocation.
#[unsafe(no_mangle)]
unsafe extern "C" fn __sanitizer_cov_pcs_init(pcs_beg: *const usize, pcs_end: *const usize) {
    if pcs_beg.is_null() || pcs_end.is_null() || core::ptr::eq(pcs_beg, pcs_end) {
        return;
    }
    assert!(
        pcs_beg.is_aligned() && pcs_end.is_aligned() && pcs_beg < pcs_end,
        "Invalid PC Table bounds - start: {pcs_beg:x?} end: {pcs_end:x?}"
    );
    // # Safety
    // `pcs_beg < pcs_end` are non-null and `usize`-aligned within the same `'static` PC table
    // section; `PcTableEntry` is `#[repr(C, packed)]` of two `usize` fields (alignment 1, size `2 *
    // size_of::<usize>()`), and `len` is asserted even so `len / 2` entries span `[pcs_beg,
    // pcs_end)`.
    unsafe {
        let len = pcs_end.offset_from_unsigned(pcs_beg);
        assert_eq!(
            len % 2,
            0,
            "PC Table size is not even - start: {pcs_beg:x?} end: {pcs_end:x?}"
        );

        let table = slice::from_raw_parts(pcs_beg.cast::<PcTableEntry>(), len / 2);
        PC_TABLES.with_lock(|pc_tables| pc_tables.push(table));
    }
}

/// An entry to the `sanitizer_cov` `pc_table`
#[repr(C, packed)]
#[derive(Debug, PartialEq, Eq)]
pub struct PcTableEntry {
    addr: usize,
    flags: usize,
}

impl PcTableEntry {
    /// Returns whether the PC corresponds to a function entry point.
    #[must_use]
    pub fn is_function_entry(&self) -> bool {
        self.flags == 0x1
    }

    /// Returns the address associated with this PC.
    #[must_use]
    pub fn addr(&self) -> usize {
        self.addr
    }
}

/// Returns an iterator over the PC tables. If no tables were registered, this will be empty.
pub fn sanitizer_cov_pc_table<'a>() -> impl Iterator<Item = &'a [PcTableEntry]> {
    let snapshot: Vec<&'a [PcTableEntry]> = PC_TABLES.with_lock(|pc_tables| pc_tables.clone());
    snapshot.into_iter()
}

#[cfg(test)]
mod tests {
    use super::{__sanitizer_cov_pcs_init, sanitizer_cov_pc_table};

    #[test]
    fn test_pcs_init_entry_count_and_empty_bounds() {
        static SAMPLE_PCS: [usize; 4] = [0x1000, 1, 0x1008, 0];

        // # Safety
        // Null and empty `[ptr, ptr)` bounds return immediately, and `[SAMPLE_PCS.as_ptr(), end)`
        // spans a `'static`, `usize`-aligned 4-word array representing two `PcTableEntry` records.
        unsafe {
            // Empty / null bounds must be a safe no-op.
            __sanitizer_cov_pcs_init(core::ptr::null(), core::ptr::null());
            __sanitizer_cov_pcs_init(SAMPLE_PCS.as_ptr(), SAMPLE_PCS.as_ptr());

            let end = SAMPLE_PCS.as_ptr().add(SAMPLE_PCS.len());
            __sanitizer_cov_pcs_init(SAMPLE_PCS.as_ptr(), end);
        }

        let found = sanitizer_cov_pc_table()
            .find(|tbl| !tbl.is_empty() && tbl[0].addr() == 0x1000)
            .expect("registered PC table must be present");
        // 4 usize words == 2 PcTableEntry items (not 4!).
        assert_eq!(found.len(), 2);
        assert!(found[0].is_function_entry());
        assert_eq!(found[1].addr(), 0x1008);
        assert!(!found[1].is_function_entry());
    }
}
