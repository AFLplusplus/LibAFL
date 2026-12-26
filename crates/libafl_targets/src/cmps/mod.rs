/// cmp related observers
pub mod observers;
pub use observers::*;

/// cmp related stages
pub mod stages;
use alloc::{alloc::alloc_zeroed, boxed::Box};
use core::{
    alloc::Layout,
    fmt::{self, Debug, Formatter},
    mem::{align_of, size_of, zeroed},
    ops::Range,
    ptr, slice,
};

use libafl::observers::{
    CmpMap, CmpValues, CmpValuesMetadata, CmplogBytes, cmp::AflppCmpLogHeader,
};
use libafl_bolts::{Error, HasLen, ownedref::OwnedRefMut};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use shmem_providers::ShMem;
pub use stages::*;

use crate::{CMPLOG_MAP_H, CMPLOG_MAP_W};

// CONSTANTS

/// The `CmpLog` map size
pub const CMPLOG_MAP_SIZE: usize = CMPLOG_MAP_W * CMPLOG_MAP_H;

/// The size of a logged routine argument in bytes
pub const CMPLOG_RTN_LEN: usize = CmplogBytes::MAX_LEN;

/// The hight of a cmplog routine map
pub const CMPLOG_MAP_RTN_H: usize =
    (CMPLOG_MAP_H * size_of::<CmpLogInstruction>()) / size_of::<CmpLogRoutine>();

/// The height of extended rountine map
pub const CMPLOG_MAP_RTN_EXTENDED_H: usize =
    CMPLOG_MAP_H * size_of::<AflppCmpLogOperands>() / size_of::<AflppCmpLogFnOperands>();

/// `CmpLog` instruction kind
pub const CMPLOG_KIND_INS: u8 = 0;
/// `CmpLog` routine kind
pub const CMPLOG_KIND_RTN: u8 = 1;

// EXTERNS, GLOBALS

#[cfg(feature = "cmplog")]
// void __libafl_targets_cmplog_instructions(uintptr_t k, uint8_t size, uint64_t arg1, uint64_t arg2)
unsafe extern "C" {
    /// Logs an instruction for feedback during fuzzing
    pub fn __libafl_targets_cmplog_instructions(k: usize, size: u8, arg1: u64, arg2: u64);

    /// Logs an AFL++ style instruction for feedback during fuzzing
    pub fn __libafl_targets_cmplog_instructions_extended(k: usize, size: u8, arg1: u64, arg2: u64);

    /// Logs a routine for feedback during fuzzing
    pub fn __libafl_targets_cmplog_routines(k: usize, ptr1: *const u8, ptr2: *const u8);

    /// Cmplog routines but with len specified.
    pub fn __libafl_targets_cmplog_routines_len(
        k: usize,
        ptr1: *const u8,
        ptr2: *const u8,
        len: usize,
    );

    /// Cmplog routines for NUL-terminated strings bounded by `len`, probing readability first.
    #[cfg(feature = "sancov_cmplog")]
    pub(crate) fn __libafl_targets_cmplog_routines_strn(
        k: usize,
        ptr1: *const u8,
        ptr2: *const u8,
        len: usize,
    );

    /// Pointer to the `CmpLog` map
    pub static mut libafl_cmplog_map_ptr: *mut CmpLogMap;
}

#[cfg(feature = "cmplog_extended_instrumentation")]
unsafe extern "C" {
    /// Logs an AFL++ style routine for feedback during fuzzing
    pub fn __libafl_targets_cmplog_routines_extended(k: usize, ptr1: *const u8, ptr2: *const u8);
    /// Extended cmplog routines but with len specified.
    pub fn __libafl_targets_cmplog_routines_extended_len(
        k: usize,
        ptr1: *const u8,
        ptr2: *const u8,
        len: usize,
    );
    /// Pointer to the extended `CmpLog` map
    pub static mut libafl_cmplog_map_extended_ptr: *mut CmpLogMap;
}

#[cfg(feature = "cmplog_extended_instrumentation")]
pub use libafl_cmplog_map_extended_ptr as EXTENDED_CMPLOG_MAP_PTR;
#[cfg(feature = "cmplog")]
pub use libafl_cmplog_map_ptr as CMPLOG_MAP_PTR;

/// Value indicating if cmplog is enabled.
#[unsafe(no_mangle)]
#[allow(non_upper_case_globals)] // expect breaks here for some reason
pub static mut libafl_cmplog_enabled: u8 = 0;

pub use libafl_cmplog_enabled as CMPLOG_ENABLED;

// HEADERS

/// The header for `CmpLog` hits.
#[repr(C)]
#[derive(Default, Debug, Copy, Clone)]
pub struct CmpLogHeader {
    hits: u16,
    shape: u8,
    kind: u8,
}

// VALS

/// The AFL++ `cmp_operands` struct
///
/// Comparison operands, represented as either two (left and right of comparison) u64 values or
/// two (left and right of comparison) u128 values, split into two u64 values. If the left and
/// right values are smaller than u64, they can be sign or zero extended to 64 bits, as the actual
/// comparison size is determined by the `hits` field of the associated `AflppCmpLogHeader`.
#[derive(Default, Debug, Copy, Clone)]
#[repr(C, packed)]
pub struct AflppCmpLogOperands {
    v0: u64,
    v0_128: u64,
    v0_256_0: u64,
    v0_256_1: u64,
    v1: u64,
    v1_128: u64,
    v1_256_0: u64,
    v1_256_1: u64,
    unused: [u8; 8],
}

impl AflppCmpLogOperands {
    #[must_use]
    /// Create new `AflppCmpLogOperands`
    pub fn new(v0: u64, v1: u64) -> Self {
        Self {
            v0,
            v0_128: 0,
            v0_256_0: 0,
            v0_256_1: 0,
            v1,
            v1_128: 0,
            v1_256_0: 0,
            v1_256_1: 0,
            unused: [0; 8],
        }
    }

    #[must_use]
    /// Create new `AflppCmpLogOperands` with 128-bit comparison values
    pub fn new_128bit(v0: u128, v1: u128) -> Self {
        let v0_128 = (v0 >> 64) as u64;
        let v0 = v0 as u64;
        let v1_128 = (v1 >> 64) as u64;
        let v1 = v1 as u64;

        Self {
            v0,
            v0_128,
            v0_256_0: 0,
            v0_256_1: 0,
            v1,
            v1_128,
            v1_256_0: 0,
            v1_256_1: 0,
            unused: [0; 8],
        }
    }

    #[must_use]
    /// 64bit first cmp operand
    pub fn v0(&self) -> u64 {
        self.v0
    }

    #[must_use]
    /// 64bit second cmp operand
    pub fn v1(&self) -> u64 {
        self.v1
    }

    #[must_use]
    /// 128bit first cmp operand
    pub fn v0_128(&self) -> u64 {
        self.v0_128
    }

    #[must_use]
    /// 128bit second cmp operand (high 64 bits)
    pub fn v1_128(&self) -> u64 {
        self.v1_128
    }

    #[inline]
    #[must_use]
    /// Full 128-bit first cmp operand (`v0` low, `v0_128` high).
    pub fn v0_u128(&self) -> u128 {
        u128::from(self.v0) | (u128::from(self.v0_128) << 64)
    }

    #[inline]
    #[must_use]
    /// Full 128-bit second cmp operand (`v1` low, `v1_128` high).
    pub fn v1_u128(&self) -> u128 {
        u128::from(self.v1) | (u128::from(self.v1_128) << 64)
    }

    /// Set the v0 (left) side of the comparison
    pub fn set_v0(&mut self, v0: u64) {
        self.v0 = v0;
        self.v0_128 = 0;
    }

    /// Set the v1 (right) side of the comparison
    pub fn set_v1(&mut self, v1: u64) {
        self.v1 = v1;
        self.v1_128 = 0;
    }

    /// Set the v0 (left) side of the comparison from a 128-bit comparison value
    pub fn set_v0_128(&mut self, v0: u128) {
        self.v0_128 = (v0 >> 64) as u64;
        self.v0 = v0 as u64;
    }

    /// Set the v1 (right) side of the comparison from a 128-bit comparison value
    pub fn set_v1_128(&mut self, v1: u128) {
        self.v1_128 = (v1 >> 64) as u64;
        self.v1 = v1 as u64;
    }
}

/// The AFL++ `cmpfn_operands` struct
#[derive(Default, Debug, Copy, Clone)]
#[repr(C, packed)]
/// Comparison function operands, like for strcmp/memcmp, represented as two byte arrays.
pub struct AflppCmpLogFnOperands {
    v0: [u8; CMPLOG_RTN_LEN],
    v1: [u8; CMPLOG_RTN_LEN],
    v0_len: u8,
    v1_len: u8,
    unused: [u8; 6],
}

impl AflppCmpLogFnOperands {
    #[must_use]
    /// Create a new AFL++ function operands comparison values from two byte slices
    pub fn new(v0: &[u8], v1: &[u8]) -> Self {
        let v0_len = v0.len().min(CMPLOG_RTN_LEN) as u8;
        let v0_truncated = &v0[..v0_len as usize];
        let v1_len = v1.len().min(CMPLOG_RTN_LEN) as u8;
        let v1_truncated = &v1[..v1_len as usize];

        let mut v0_arr = [0; CMPLOG_RTN_LEN];
        let mut v1_arr = [0; CMPLOG_RTN_LEN];

        v0_arr[..v0_len as usize].copy_from_slice(v0_truncated);
        v1_arr[..v1_len as usize].copy_from_slice(v1_truncated);

        Self {
            v0: v0_arr,
            v0_len,
            v1: v1_arr,
            v1_len,
            unused: [0; 6],
        }
    }

    #[must_use]
    /// first rtn operand
    pub fn v0(&self) -> &[u8; CMPLOG_RTN_LEN] {
        &self.v0
    }

    #[must_use]
    /// second rtn operand
    pub fn v0_len(&self) -> u8 {
        self.v0_len
    }

    #[must_use]
    /// first rtn operand len
    pub fn v1(&self) -> &[u8; CMPLOG_RTN_LEN] {
        &self.v1
    }

    #[must_use]
    /// second rtn operand len
    pub fn v1_len(&self) -> u8 {
        self.v1_len
    }

    /// Set the v0 (left) side of the comparison
    pub fn set_v0(&mut self, v0: &[u8]) {
        self.v0_len = v0.len().min(CMPLOG_RTN_LEN) as u8;
        self.v0[..self.v0_len as usize].copy_from_slice(&v0[..self.v0_len as usize]);
    }

    /// Set the v1 (right) side of the comparison
    pub fn set_v1(&mut self, v1: &[u8]) {
        self.v1_len = v1.len().min(CMPLOG_RTN_LEN) as u8;
        self.v1[..self.v1_len as usize].copy_from_slice(&v1[..self.v1_len as usize]);
    }

    /// Return borrowed `(v0, v1)` slices, stripping the high string-flag bit (`0x80`) and clamping
    /// each length to [`CMPLOG_RTN_LEN`].
    #[inline]
    #[must_use]
    pub(crate) fn decode_slices(&self) -> (&[u8], &[u8]) {
        let v0_len = usize::from((self.v0_len & 0x7f).min(CMPLOG_RTN_LEN as u8));
        let v1_len = usize::from((self.v1_len & 0x7f).min(CMPLOG_RTN_LEN as u8));
        (&self.v0[..v0_len], &self.v1[..v1_len])
    }

    /// Decode both routine operands into [`CmpValues::Bytes`], stripping the high string-flag bit
    /// (`0x80`) and clamping each length to [`CMPLOG_RTN_LEN`].
    #[inline]
    #[must_use]
    pub(crate) fn decode(&self) -> CmpValues {
        let (v0, v1) = self.decode_slices();
        CmpValues::Bytes((CmplogBytes::from_slice(v0), CmplogBytes::from_slice(v1)))
    }
}

/// The operands logged during `CmpLog`.
#[repr(C)]
#[derive(Default, Debug, Copy, Clone)]
pub struct CmpLogInstruction(u64, u64, u8);

/// The routine arguments logged during `CmpLog`.
#[repr(C)]
#[derive(Default, Debug, Copy, Clone)]
pub struct CmpLogRoutine {
    v0: [u8; CMPLOG_RTN_LEN],
    v1: [u8; CMPLOG_RTN_LEN],
    v0_len: u8,
    v1_len: u8,
}

const _: () = {
    assert!(size_of::<CmpLogRoutine>() == 2 * CMPLOG_RTN_LEN + 2);
};

impl CmpLogRoutine {
    #[inline]
    #[must_use]
    fn decode_slices(&self) -> (&[u8], &[u8]) {
        let v0_len = usize::from(self.v0_len.min(CMPLOG_RTN_LEN as u8));
        let v1_len = usize::from(self.v1_len.min(CMPLOG_RTN_LEN as u8));
        (&self.v0[..v0_len], &self.v1[..v1_len])
    }
}

/// Union of cmplog operands and routines
#[repr(C)]
#[derive(Copy, Clone)]
pub union CmpLogVals {
    operands: [[CmpLogInstruction; CMPLOG_MAP_H]; CMPLOG_MAP_W],
    routines: [[CmpLogRoutine; CMPLOG_MAP_RTN_H]; CMPLOG_MAP_W],
}

impl Debug for CmpLogVals {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CmpLogVals").finish_non_exhaustive()
    }
}

#[derive(Copy, Clone)]
#[repr(C, packed)]
/// Comparison values
pub union AflppCmpLogVals {
    operands: [[AflppCmpLogOperands; CMPLOG_MAP_H]; CMPLOG_MAP_W],
    fn_operands: [[AflppCmpLogFnOperands; CMPLOG_MAP_RTN_EXTENDED_H]; CMPLOG_MAP_W],
}

impl Debug for AflppCmpLogVals {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("AflppCmpLogVals").finish_non_exhaustive()
    }
}

impl AflppCmpLogVals {
    #[must_use]
    /// Handle comparison values as comparison operands
    pub fn operands(&self) -> &[[AflppCmpLogOperands; CMPLOG_MAP_H]; CMPLOG_MAP_W] {
        unsafe { &self.operands }
    }

    #[must_use]
    /// Mutably reference comparison values as comparison operands
    pub fn operands_mut(&mut self) -> &mut [[AflppCmpLogOperands; CMPLOG_MAP_H]; CMPLOG_MAP_W] {
        unsafe { &mut self.operands }
    }

    #[must_use]
    /// Handle comparison values as comparison function operands
    pub fn fn_operands(
        &self,
    ) -> &[[AflppCmpLogFnOperands; CMPLOG_MAP_RTN_EXTENDED_H]; CMPLOG_MAP_W] {
        unsafe { &self.fn_operands }
    }

    #[must_use]
    /// Mutably reference comparison values as comparison function operands
    pub fn fn_operands_mut(
        &mut self,
    ) -> &mut [[AflppCmpLogFnOperands; CMPLOG_MAP_RTN_EXTENDED_H]; CMPLOG_MAP_W] {
        unsafe { &mut self.fn_operands }
    }
}

// MAPS

/// A struct containing the `CmpLog` metadata for a `LibAFL` run.
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct CmpLogMap {
    headers: [CmpLogHeader; CMPLOG_MAP_W],
    vals: CmpLogVals,
}

impl CmpLogMap {
    /// Decodes a logged routine (kept out of line so `values_of` stays small and inlinable).
    #[inline(never)]
    fn routine_values_of(&self, idx: usize, execution: usize) -> CmpValues {
        // SAFETY: `idx`'s header kind is `CMPLOG_KIND_RTN`, so the row holds routine operands
        // (any bit pattern is a valid `CmpLogRoutine`).
        let rtn = unsafe { &self.vals.routines[idx][execution] };
        let (v0, v1) = rtn.decode_slices();
        CmpValues::Bytes((CmplogBytes::from_slice(v0), CmplogBytes::from_slice(v1)))
    }
}

pub(crate) trait LoopWord: Copy + Eq {
    fn masked(self, mask: Self) -> Self;
    fn step_inc(self, mask: Self) -> Self;
    fn step_dec(self, mask: Self) -> Self;
}

impl LoopWord for u64 {
    #[inline]
    fn masked(self, mask: Self) -> Self {
        self & mask
    }

    #[inline]
    fn step_inc(self, mask: Self) -> Self {
        self.wrapping_add(1) & mask
    }

    #[inline]
    fn step_dec(self, mask: Self) -> Self {
        self.wrapping_sub(1) & mask
    }
}

impl LoopWord for u128 {
    #[inline]
    fn masked(self, mask: Self) -> Self {
        self & mask
    }

    #[inline]
    fn step_inc(self, mask: Self) -> Self {
        self.wrapping_add(1) & mask
    }

    #[inline]
    fn step_dec(self, mask: Self) -> Self {
        self.wrapping_sub(1) & mask
    }
}

#[inline]
pub(crate) fn is_loop_counter<T, W: LoopWord>(
    ops: &[T],
    mask: W,
    mut pair: impl FnMut(&T) -> (W, W),
) -> bool {
    if ops.len() <= 4 {
        return false;
    }
    let threshold = ops.len() - 2;
    let (mut inc_v0, mut inc_v1, mut dec_v0, mut dec_v1) = (0usize, 0usize, 0usize, 0usize);
    let (first0, first1) = pair(&ops[0]);
    let mut last = (first0.masked(mask), first1.masked(mask));
    let rest = &ops[1..];
    for (idx, o) in rest.iter().enumerate() {
        let (v0, v1) = pair(o);
        let cur = (v0.masked(mask), v1.masked(mask));
        inc_v0 += usize::from(last.0.step_inc(mask) == cur.0);
        inc_v1 += usize::from(last.1.step_inc(mask) == cur.1);
        dec_v0 += usize::from(last.0.step_dec(mask) == cur.0);
        dec_v1 += usize::from(last.1.step_dec(mask) == cur.1);
        last = cur;
        let rem = rest.len() - 1 - idx;
        if inc_v0.max(inc_v1).max(dec_v0).max(dec_v1) + rem < threshold {
            return false;
        }
    }
    inc_v0 >= threshold || inc_v1 >= threshold || dec_v0 >= threshold || dec_v1 >= threshold
}

#[inline]
pub(crate) fn u128_shape_mask(shape: u8) -> u128 {
    let bits = (usize::from(shape) + 1) * 8;
    if bits >= 128 {
        u128::MAX
    } else {
        (1u128 << bits) - 1
    }
}

impl Default for CmpLogMap {
    fn default() -> Self {
        unsafe { zeroed() }
    }
}

#[inline]
fn cmplog_header_is_usable(h: CmpLogHeader) -> bool {
    let cap = if h.kind == CMPLOG_KIND_INS {
        CMPLOG_MAP_H
    } else {
        CMPLOG_MAP_RTN_H
    };
    h.hits != 0 && cap > 0
}

#[inline]
fn aflpp_header_is_usable(h: AflppCmpLogHeader) -> bool {
    let cap = if h.type_().value() == CMPLOG_KIND_INS {
        CMPLOG_MAP_H
    } else {
        CMPLOG_MAP_RTN_EXTENDED_H
    };
    h.hits().value() != 0 && cap > 0
}

#[cold]
#[inline(never)]
fn find_usable_header<H: Copy>(headers: &[H], is_usable: fn(H) -> bool) -> Option<usize> {
    headers.iter().position(|&h| is_usable(h))
}

/// Scans `rest` in fixed-size chunks, skipping all-zero chunks in bulk and falling back to a cold
/// linear scan only when a chunk has any non-zero bit.
///
/// # Safety
/// Every element of `rest` must be initialized and `H` must contain no uninitialized padding bytes
/// (so reading `rest` as `u64` words is sound whenever `size_of::<H>()` divides `size_of::<u64>()`).
unsafe fn scan_nonzero_headers<H: Copy>(rest: &[H], is_usable: fn(H) -> bool) -> Option<usize> {
    const WORDS_PER_CHUNK: usize = 8;
    let headers_per_chunk = WORDS_PER_CHUNK * (size_of::<u64>() / size_of::<H>());
    const {
        assert!(size_of::<H>() > 0);
        assert!(size_of::<u64>().is_multiple_of(size_of::<H>()));
        assert!(align_of::<u64>() >= align_of::<H>());
    };
    let (prefix, words, _suffix) = unsafe { rest.align_to::<u64>() };
    if let Some(off) = prefix.iter().position(|&h| is_usable(h)) {
        return Some(off);
    }
    let mut pos = prefix.len();
    let (chunks, _rem_words) = words.as_chunks::<WORDS_PER_CHUNK>();
    for chunk in chunks {
        if chunk.iter().fold(0u64, |acc, &w| acc | w) != 0
            && let Some(off) = find_usable_header(&rest[pos..pos + headers_per_chunk], is_usable)
        {
            return Some(pos + off);
        }
        pos += headers_per_chunk;
    }
    if pos < rest.len() {
        find_usable_header(&rest[pos..], is_usable).map(|off| pos + off)
    } else {
        None
    }
}

fn scan_cmplog_headers(rest: &[CmpLogHeader]) -> Option<usize> {
    const {
        // Exhaustively construct and destructure `CmpLogHeader` with exact integer field types so
        // adding, removing, or retyping a field forces revisiting this zero-padding proof.
        let CmpLogHeader { hits, shape, kind } = CmpLogHeader {
            hits: 0u16,
            shape: 0u8,
            kind: 0u8,
        };
        assert!(
            size_of::<CmpLogHeader>()
                == size_of_val(&hits) + size_of_val(&shape) + size_of_val(&kind)
        );
    };
    // # Safety
    // The `const` block above proves `CmpLogHeader` has no padding bytes and all fields are
    // initialized primitive integers.
    unsafe { scan_nonzero_headers(rest, cmplog_header_is_usable) }
}

fn scan_aflpp_headers(rest: &[AflppCmpLogHeader]) -> Option<usize> {
    const {
        assert!(size_of::<AflppCmpLogHeader>() == size_of::<u16>());
    };
    // # Safety
    // `AflppCmpLogHeader` is a transparent `u16` bitfield wrapper with no padding bytes.
    unsafe { scan_nonzero_headers(rest, aflpp_header_is_usable) }
}

impl CmpMap for CmpLogMap {
    #[inline]
    fn len(&self) -> usize {
        CMPLOG_MAP_W
    }

    #[inline]
    fn executions_for(&self, idx: usize) -> usize {
        self.headers[idx].hits as usize
    }

    #[inline]
    fn usable_executions_for(&self, idx: usize) -> usize {
        let cap = if self.headers[idx].kind == CMPLOG_KIND_INS {
            CMPLOG_MAP_H
        } else {
            CMPLOG_MAP_RTN_H
        };
        self.executions_for(idx).min(cap)
    }

    #[inline]
    fn next_usable_idx(&self, range: Range<usize>) -> Option<usize> {
        if range.is_empty() {
            return None;
        }
        let start = range.start;
        let headers = &self.headers[range];
        if cmplog_header_is_usable(headers[0]) {
            return Some(start);
        }
        scan_cmplog_headers(&headers[1..]).map(|off| start + 1 + off)
    }

    // Hot per-value decode in callers that iterate via `CmpMap::values_of` directly.
    #[expect(clippy::inline_always)]
    #[inline(always)]
    fn values_of(&self, idx: usize, execution: usize) -> Option<CmpValues> {
        if self.headers[idx].kind == CMPLOG_KIND_INS {
            let shape = self.headers[idx].shape;
            unsafe {
                match shape {
                    0 => Some(CmpValues::U8((
                        self.vals.operands[idx][execution].0 as u8,
                        self.vals.operands[idx][execution].1 as u8,
                        self.vals.operands[idx][execution].2 == 1,
                    ))),
                    1 => Some(CmpValues::U16((
                        self.vals.operands[idx][execution].0 as u16,
                        self.vals.operands[idx][execution].1 as u16,
                        self.vals.operands[idx][execution].2 == 1,
                    ))),
                    2..=3 => Some(CmpValues::U32((
                        self.vals.operands[idx][execution].0 as u32,
                        self.vals.operands[idx][execution].1 as u32,
                        self.vals.operands[idx][execution].2 == 1,
                    ))),
                    4..=7 => Some(CmpValues::U64((
                        self.vals.operands[idx][execution].0,
                        self.vals.operands[idx][execution].1,
                        self.vals.operands[idx][execution].2 == 1,
                    ))),
                    // Wider comparison shapes (e.g. 128/256/512-bit) are ignored.
                    _ => None,
                }
            }
        } else {
            Some(self.routine_values_of(idx, execution))
        }
    }

    fn extract_row(&self, idx: usize, execs: usize, meta: &mut CmpValuesMetadata) {
        let header = self.headers[idx];
        if header.kind == CMPLOG_KIND_INS {
            let execs = execs.min(CMPLOG_MAP_H);
            let ops = unsafe { &self.vals.operands[idx][..execs] };
            let mask = match header.shape {
                0 => u64::from(u8::MAX),
                1 => u64::from(u16::MAX),
                2..=3 => u64::from(u32::MAX),
                4..=7 => u64::MAX,
                _ => return,
            };
            if is_loop_counter(ops, mask, |o| (o.0, o.1)) {
                return;
            }
            match header.shape {
                0 => {
                    meta.reserve_u8(execs);
                    for o in ops {
                        meta.push_u8(o.0 as u8, o.1 as u8, o.2 == 1);
                    }
                }
                1 => {
                    meta.reserve_u16(execs);
                    for o in ops {
                        meta.push_u16(o.0 as u16, o.1 as u16, o.2 == 1);
                    }
                }
                2..=3 => {
                    meta.reserve_u32(execs);
                    for o in ops {
                        meta.push_u32(o.0 as u32, o.1 as u32, o.2 == 1);
                    }
                }
                _ => {
                    meta.reserve_u64(execs);
                    for o in ops {
                        meta.push_u64(o.0, o.1, o.2 == 1);
                    }
                }
            }
        } else {
            let execs = execs.min(CMPLOG_MAP_RTN_H);
            let rtns = unsafe { &self.vals.routines[idx][..execs] };
            let total_bytes: usize = rtns
                .iter()
                .map(|r| {
                    let (v0, v1) = r.decode_slices();
                    v0.len() + v1.len()
                })
                .sum();
            meta.reserve_bytes(execs, total_bytes);
            for r in rtns {
                let (v0, v1) = r.decode_slices();
                meta.push_bytes(v0, v1);
            }
        }
    }

    fn reset(&mut self) -> Result<(), Error> {
        // For performance, we reset just the headers
        self.headers.fill(CmpLogHeader {
            hits: 0,
            shape: 0,
            kind: 0,
        });

        Ok(())
    }
}

/// The global `CmpLog` map for the current `LibAFL` run.
#[unsafe(no_mangle)]
#[allow(non_upper_case_globals)] // expect breaks here for some reason
pub static mut libafl_cmplog_map: CmpLogMap = unsafe { zeroed() };

/// The globale `CmpLog` map, aflpp style
#[unsafe(no_mangle)]
#[cfg(feature = "cmplog_extended_instrumentation")]
pub static mut libafl_cmplog_map_extended: AflppCmpLogMap = unsafe { zeroed() };

pub use libafl_cmplog_map as CMPLOG_MAP;
#[cfg(feature = "cmplog_extended_instrumentation")]
pub use libafl_cmplog_map_extended as CMPLOG_MAP_EXTENDED;

#[derive(Debug, Clone)]
#[repr(C)]
/// Comparison map compatible with AFL++ cmplog instrumentation
pub struct AflppCmpLogMap {
    headers: [AflppCmpLogHeader; CMPLOG_MAP_W],
    vals: AflppCmpLogVals,
}

impl HasLen for AflppCmpLogMap {
    fn len(&self) -> usize {
        CMPLOG_MAP_W
    }
}

impl AflppCmpLogMap {
    /// Decodes a logged routine (kept out of line so `values_of` stays small and inlinable).
    #[inline(never)]
    fn routine_values_of(&self, idx: usize, execution: usize) -> CmpValues {
        // SAFETY: `idx`'s header type is routine, so the row holds routine operands (any bit
        // pattern is valid for these integer fields).
        unsafe { self.vals.fn_operands[idx][execution].decode() }
    }

    /// Returns a new [`OwnedRefMut`] to an [`AflppCmpLogMap`], pointing to the given [`ShMem`].
    ///
    /// # Panics
    /// Panics if the given shared mem is too small or unaligned for [`AflppCmpLogMap`].
    ///
    /// # Safety
    /// The shared memory needs to start with a valid [`AflppCmpLogMap`] object.
    /// Any use of this [`OwnedRefMut`] will dereference a pointer to the given shared memory accordingly
    pub unsafe fn from_shmem<SHM: ShMem>(shmem: &mut SHM) -> OwnedRefMut<'_, Self> {
        let ptr = shmem
            .as_mut_ptr_of::<Self>()
            .expect("Shared memory is too small or unaligned for AflppCmpLogMap");
        unsafe { OwnedRefMut::from_mut_ptr(ptr) }
    }

    #[must_use]
    /// Instantiate a new boxed zeroed `AflppCmpLogMap`. This should be used to create a new
    /// map, because it is so large it cannot be allocated on the stack with default
    /// runtime configuration.
    pub fn boxed() -> Box<Self> {
        let layout = Layout::new::<AflppCmpLogMap>();
        unsafe {
            let raw = alloc_zeroed(layout);
            if raw.is_null() {
                alloc::alloc::handle_alloc_error(layout);
            }
            #[expect(clippy::cast_ptr_alignment)]
            Box::from_raw(raw.cast::<AflppCmpLogMap>())
        }
    }

    #[must_use = "the map headers slice should not be ignored"]
    /// Handle the headers for the map
    pub fn headers(&self) -> &[AflppCmpLogHeader] {
        &self.headers
    }

    /// Mutably reference the headers for the map
    pub fn headers_mut(&mut self) -> &mut [AflppCmpLogHeader] {
        &mut self.headers
    }

    #[must_use]
    /// Handle the values for the map
    pub fn values(&self) -> &AflppCmpLogVals {
        &self.vals
    }

    #[must_use]
    /// Mutably reference the headers for the map
    pub fn values_mut(&mut self) -> &mut AflppCmpLogVals {
        &mut self.vals
    }
}

impl Serialize for AflppCmpLogMap {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let slice =
            unsafe { slice::from_raw_parts(ptr::from_ref(self) as *const u8, size_of::<Self>()) };
        serializer.serialize_bytes(slice)
    }
}

impl<'de> Deserialize<'de> for AflppCmpLogMap {
    /// Deserializes an [`AflppCmpLogMap`] by value.
    ///
    /// With default map dimensions this type is too large for typical stacks; prefer
    /// [`Self::deserialize_in_place`] into [`Self::boxed`] to avoid overflowing the stack.
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mut boxed = Self::boxed();
        Self::deserialize_in_place(deserializer, &mut boxed)?;
        Ok(*boxed)
    }

    fn deserialize_in_place<D>(deserializer: D, place: &mut Self) -> Result<(), D::Error>
    where
        D: Deserializer<'de>,
    {
        struct InPlaceVisitor<'a>(&'a mut AflppCmpLogMap);

        impl<'de> serde::de::Visitor<'de> for InPlaceVisitor<'_> {
            type Value = ();

            fn expecting(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
                write!(
                    formatter,
                    "a byte array of length {}",
                    size_of::<AflppCmpLogMap>()
                )
            }

            fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if v.len() != size_of::<AflppCmpLogMap>() {
                    return Err(E::invalid_length(v.len(), &self));
                }
                // SAFETY: `v` has exact length `size_of::<AflppCmpLogMap>()` and does not overlap `self.0`.
                unsafe {
                    ptr::copy_nonoverlapping(
                        v.as_ptr(),
                        ptr::from_mut(self.0).cast::<u8>(),
                        size_of::<AflppCmpLogMap>(),
                    );
                }
                Ok(())
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let dst = ptr::from_mut(self.0).cast::<u8>();
                for idx in 0..size_of::<AflppCmpLogMap>() {
                    let byte: u8 = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(idx, &self))?;
                    unsafe {
                        dst.add(idx).write(byte);
                    }
                }
                if seq.next_element::<u8>()?.is_some() {
                    return Err(serde::de::Error::invalid_length(
                        size_of::<AflppCmpLogMap>() + 1,
                        &self,
                    ));
                }
                Ok(())
            }
        }

        deserializer.deserialize_bytes(InPlaceVisitor(place))
    }
}

impl CmpMap for AflppCmpLogMap {
    #[inline]
    fn len(&self) -> usize {
        CMPLOG_MAP_W
    }

    #[inline]
    fn executions_for(&self, idx: usize) -> usize {
        self.headers[idx].hits().value() as usize
    }

    #[inline]
    fn usable_executions_for(&self, idx: usize) -> usize {
        let cap = if self.headers[idx].type_().value() == CMPLOG_KIND_INS {
            CMPLOG_MAP_H
        } else {
            CMPLOG_MAP_RTN_EXTENDED_H
        };
        self.executions_for(idx).min(cap)
    }

    #[inline]
    fn next_usable_idx(&self, range: Range<usize>) -> Option<usize> {
        if range.is_empty() {
            return None;
        }
        let start = range.start;
        let headers = &self.headers[range];
        if aflpp_header_is_usable(headers[0]) {
            return Some(start);
        }
        scan_aflpp_headers(&headers[1..]).map(|off| start + 1 + off)
    }

    // Hot per-value decode in callers that iterate via `CmpMap::values_of` directly.
    #[expect(clippy::inline_always)]
    #[inline(always)]
    fn values_of(&self, idx: usize, execution: usize) -> Option<CmpValues> {
        let header = self.headers[idx];
        if header.type_().value() == CMPLOG_KIND_INS {
            let shape = self.headers[idx].shape().value();
            unsafe {
                match shape {
                    0 => Some(CmpValues::U8((
                        self.vals.operands[idx][execution].v0 as u8,
                        self.vals.operands[idx][execution].v1 as u8,
                        false,
                    ))),
                    1 => Some(CmpValues::U16((
                        self.vals.operands[idx][execution].v0 as u16,
                        self.vals.operands[idx][execution].v1 as u16,
                        false,
                    ))),
                    2..=3 => Some(CmpValues::U32((
                        self.vals.operands[idx][execution].v0 as u32,
                        self.vals.operands[idx][execution].v1 as u32,
                        false,
                    ))),
                    4..=7 => Some(CmpValues::U64((
                        self.vals.operands[idx][execution].v0,
                        self.vals.operands[idx][execution].v1,
                        false,
                    ))),
                    8..=15 => {
                        let op = &self.vals.operands[idx][execution];
                        let mask = u128_shape_mask(shape);
                        Some(CmpValues::U128((
                            op.v0_u128() & mask,
                            op.v1_u128() & mask,
                            false,
                        )))
                    }
                    // 256-bit and 512-bit comparisons are not emitted by current instrumentation.
                    16..=63 => None,
                    _ => panic!("Invalid CmpLog shape {shape}"),
                }
            }
        } else {
            Some(self.routine_values_of(idx, execution))
        }
    }

    fn extract_row(&self, idx: usize, execs: usize, meta: &mut CmpValuesMetadata) {
        let header = self.headers[idx];
        if header.type_().value() == CMPLOG_KIND_INS {
            let execs = execs.min(CMPLOG_MAP_H);
            let ops = &self.values().operands()[idx][..execs];
            let shape = header.shape().value();
            match shape {
                0 => {
                    if is_loop_counter(ops, u64::from(u8::MAX), |o| (o.v0(), o.v1())) {
                        return;
                    }
                    meta.reserve_u8(execs);
                    for o in ops {
                        meta.push_u8(o.v0() as u8, o.v1() as u8, false);
                    }
                }
                1 => {
                    if is_loop_counter(ops, u64::from(u16::MAX), |o| (o.v0(), o.v1())) {
                        return;
                    }
                    meta.reserve_u16(execs);
                    for o in ops {
                        meta.push_u16(o.v0() as u16, o.v1() as u16, false);
                    }
                }
                2..=3 => {
                    if is_loop_counter(ops, u64::from(u32::MAX), |o| (o.v0(), o.v1())) {
                        return;
                    }
                    meta.reserve_u32(execs);
                    for o in ops {
                        meta.push_u32(o.v0() as u32, o.v1() as u32, false);
                    }
                }
                4..=7 => {
                    if is_loop_counter(ops, u64::MAX, |o| (o.v0(), o.v1())) {
                        return;
                    }
                    meta.reserve_u64(execs);
                    for o in ops {
                        meta.push_u64(o.v0(), o.v1(), false);
                    }
                }
                8..=15 => {
                    let mask = u128_shape_mask(shape);
                    if is_loop_counter(ops, mask, |o| (o.v0_u128(), o.v1_u128())) {
                        return;
                    }
                    meta.reserve_u128(execs);
                    for o in ops {
                        meta.push_u128(o.v0_u128() & mask, o.v1_u128() & mask, false);
                    }
                }
                _ => {}
            }
        } else {
            let execs = execs.min(CMPLOG_MAP_RTN_EXTENDED_H);
            let rtns = &self.values().fn_operands()[idx][..execs];
            let total_bytes: usize = rtns
                .iter()
                .map(|r| {
                    let (v0, v1) = r.decode_slices();
                    v0.len() + v1.len()
                })
                .sum();
            meta.reserve_bytes(execs, total_bytes);
            for r in rtns {
                let (v0, v1) = r.decode_slices();
                meta.push_bytes(v0, v1);
            }
        }
    }

    fn reset(&mut self) -> Result<(), Error> {
        // For performance, we reset just the headers
        self.headers.fill(AflppCmpLogHeader::new_with_raw_value(0));

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use alloc::{boxed::Box, string::ToString, vec, vec::Vec};
    use core::{ops::Range, panic::RefUnwindSafe};

    use libafl::observers::{CmpMap, cmp::AflppCmpLogHeader};
    use serde::Deserialize;

    use super::{
        AflppCmpLogMap, AflppCmpLogOperands, CMPLOG_KIND_INS, CMPLOG_KIND_RTN, CMPLOG_MAP_H,
        CMPLOG_MAP_RTN_H, CMPLOG_MAP_W, CmpLogHeader, CmpLogMap, ptr, scan_aflpp_headers,
        scan_cmplog_headers, size_of, slice,
    };

    fn boxed_cmplog_map() -> Box<CmpLogMap> {
        // # Safety
        // `CmpLogMap` consists solely of `#[repr(C)]` integer fields and unions thereof, so the
        // all-zero bit pattern is valid.
        unsafe { Box::<CmpLogMap>::new_zeroed().assume_init() }
    }

    fn collect_usable<M: CmpMap>(map: &M, range: Range<usize>) -> Vec<usize> {
        let mut out = Vec::new();
        let mut idx = range.start;
        while let Some(i) = map.next_usable_idx(idx..range.end) {
            out.push(i);
            idx = i + 1;
        }
        out
    }

    fn check_next_usable_idx<M, S, Z>(map: &mut M, set_hit: S, set_zero_hit_meta: Z)
    where
        M: CmpMap + RefUnwindSafe,
        S: Fn(&mut M, usize),
        Z: Fn(&mut M, usize),
    {
        let len = map.len();
        assert_eq!(len, CMPLOG_MAP_W);
        assert_eq!(map.next_usable_idx(0..0), None);
        assert_eq!(map.next_usable_idx(0..len), None);
        assert_eq!(map.next_usable_idx(5..5), None);
        #[expect(clippy::reversed_empty_ranges)]
        let reversed = 10..5;
        assert_eq!(map.next_usable_idx(reversed), None);
        assert_eq!(map.next_usable_idx(len..len), None);
        assert_eq!(map.next_usable_idx(len + 5..len + 5), None);
        assert_eq!(map.next_usable_idx(len + 10..len + 5), None);

        #[cfg(feature = "std")]
        {
            // Out-of-bounds `range.end` must panic even when index 0 is usable.
            if len > 0 {
                set_hit(map, 0);
            }
            let map_ref: &M = map;
            assert!(std::panic::catch_unwind(|| map_ref.next_usable_idx(0..len + 1)).is_err());
            map.reset().unwrap();
        }

        if CMPLOG_MAP_H == 0 || len < 40 {
            return;
        }

        // Chunk and alignment boundaries (tested from both even and odd `start`).
        for &pos in &[0, 1, 2, 15, 16, 17, 18, 31, 32, 33, len - 1] {
            set_hit(map, pos);
            assert_eq!(map.next_usable_idx(0..len), Some(pos), "pos={pos}");
            assert_eq!(map.next_usable_idx(0..pos), None, "pos={pos}");
            assert_eq!(map.next_usable_idx(pos..pos + 1), Some(pos), "pos={pos}");
            if pos >= 1 {
                assert_eq!(map.next_usable_idx(1..len), Some(pos), "pos={pos}");
            }
            if pos + 1 < len {
                assert_eq!(map.next_usable_idx(pos + 1..len), None, "pos={pos}");
            }
            map.reset().unwrap();
        }

        // Remainder tail (non-multiple-of-16 limit).
        set_hit(map, 22);
        set_hit(map, 23);
        assert_eq!(map.next_usable_idx(0..22), None);
        assert_eq!(map.next_usable_idx(0..23), Some(22));
        assert_eq!(map.next_usable_idx(23..23), None);
        assert_eq!(map.next_usable_idx(23..24), Some(23));
        assert_eq!(map.next_usable_idx(1..23), Some(22));
        map.reset().unwrap();

        // Consecutive hits across chunk boundary.
        for pos in 14..=18 {
            set_hit(map, pos);
        }
        assert_eq!(collect_usable(map, 0..len), vec![14, 15, 16, 17, 18]);
        assert_eq!(collect_usable(map, 15..18), vec![15, 16, 17]);
        map.reset().unwrap();

        // `hits == 0` with non-zero metadata fields must be skipped.
        for &pos in &[0, 1, 5, 15, 16, 17, 22, len - 1] {
            set_zero_hit_meta(map, pos);
        }
        assert_eq!(map.next_usable_idx(0..len), None);
        assert_eq!(map.next_usable_idx(1..len), None);
        assert_eq!(map.next_usable_idx(0..23), None);

        // Real hits inside the same chunk as and after zero-hit metadata are still found.
        set_hit(map, 10);
        set_hit(map, 35);
        assert_eq!(collect_usable(map, 0..len), vec![10, 35]);
        map.reset().unwrap();
        assert_eq!(map.next_usable_idx(0..len), None);
    }

    #[test]
    fn test_scan_headers_small_and_unaligned() {
        #[repr(C, align(8))]
        struct Aligned([CmpLogHeader; 40]);
        #[repr(C, align(8))]
        struct Misaligned(u16, [CmpLogHeader; 20]);

        if CMPLOG_MAP_H == 0 {
            return;
        }
        let mut buf = Aligned([CmpLogHeader::default(); 40]);
        buf.0[0] = CmpLogHeader {
            hits: 0,
            shape: 3,
            kind: CMPLOG_KIND_RTN,
        };
        buf.0[1] = CmpLogHeader {
            hits: 0,
            shape: 7,
            kind: CMPLOG_KIND_INS,
        };
        buf.0[17] = CmpLogHeader {
            hits: 2,
            shape: 1,
            kind: CMPLOG_KIND_INS,
        };
        assert_eq!(scan_cmplog_headers(&buf.0[..]), Some(17));
        assert_eq!(scan_cmplog_headers(&buf.0[1..]), Some(16));
        assert_eq!(scan_cmplog_headers(&buf.0[18..]), None);

        // 2-byte-aligned (not 4-byte-aligned) slice exercises the all-prefix `align_to` path.
        let mut mis = Misaligned(0, [CmpLogHeader::default(); 20]);
        assert_eq!(mis.0, 0);
        assert_eq!(mis.1.as_ptr().addr() % 4, 2);
        mis.1[18] = CmpLogHeader {
            hits: 1,
            shape: 0,
            kind: CMPLOG_KIND_INS,
        };
        assert_eq!(scan_cmplog_headers(&mis.1[..]), Some(18));

        let mut aflpp = [AflppCmpLogHeader::new_with_raw_value(0); 40];
        aflpp[3] = AflppCmpLogHeader::new_with_raw_value(0xFFC0);
        aflpp[19] = AflppCmpLogHeader::new_with_raw_value(1);
        assert_eq!(scan_aflpp_headers(&aflpp[..]), Some(19));
        assert_eq!(scan_aflpp_headers(&aflpp[20..]), None);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_cmplog_map_next_usable_idx() {
        let mut map = boxed_cmplog_map();
        check_next_usable_idx(
            &mut *map,
            |m, i| {
                m.headers[i] = CmpLogHeader {
                    hits: 1,
                    shape: 3,
                    kind: CMPLOG_KIND_INS,
                };
            },
            |m, i| {
                m.headers[i] = CmpLogHeader {
                    hits: 0,
                    shape: 7,
                    kind: CMPLOG_KIND_RTN,
                };
            },
        );
        // Routine hits are only usable when `CMPLOG_MAP_RTN_H > 0`
        // (i.e. `CMPLOG_MAP_H * size_of::<CmpLogInstruction>() >= size_of::<CmpLogRoutine>()`).
        if CMPLOG_MAP_W > 5 {
            map.headers[5] = CmpLogHeader {
                hits: 1,
                shape: 3,
                kind: CMPLOG_KIND_RTN,
            };
            let expected = (CMPLOG_MAP_RTN_H != 0).then_some(5);
            assert_eq!(map.next_usable_idx(0..CMPLOG_MAP_W), expected);
            assert_eq!(map.next_usable_idx(5..CMPLOG_MAP_W), expected);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_aflpp_cmplog_map_next_usable_idx() {
        let mut map = AflppCmpLogMap::boxed();
        check_next_usable_idx(
            &mut *map,
            |m, i| {
                m.headers[i] = AflppCmpLogHeader::new_with_raw_value(1 | (3 << 6));
            },
            |m, i| {
                // hits (bits 0..=5) = 0; shape = 31, type_ = 1, attribute = 15.
                m.headers[i] = AflppCmpLogHeader::new_with_raw_value(0xFFC0);
            },
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_aflpp_cmplog_map_boxed_and_deserialize_bounds() {
        let mut boxed = AflppCmpLogMap::boxed();
        boxed.values_mut().operands_mut()[0][0] = AflppCmpLogOperands::new(0x1122, 0x3344);
        assert_eq!(boxed.values().operands()[0][0].v0(), 0x1122);
        assert_eq!(boxed.values().operands()[0][0].v1(), 0x3344);

        let short_deser =
            serde::de::value::BytesDeserializer::<serde::de::value::Error>::new(&[0u8; 16]);
        let err = AflppCmpLogMap::deserialize_in_place(short_deser, &mut *boxed).unwrap_err();
        assert!(err.to_string().contains("invalid length 16"));

        let mut words = vec![0u64; size_of::<AflppCmpLogMap>().div_ceil(8) + 1];
        let unaligned = unsafe {
            slice::from_raw_parts_mut(
                words.as_mut_ptr().cast::<u8>().add(1),
                size_of::<AflppCmpLogMap>(),
            )
        };
        unsafe {
            ptr::copy_nonoverlapping(
                ptr::from_ref(&*boxed).cast::<u8>(),
                unaligned.as_mut_ptr(),
                size_of::<AflppCmpLogMap>(),
            );
        }
        boxed.values_mut().operands_mut()[0][0] = AflppCmpLogOperands::new(0, 0);
        let deser = serde::de::value::BytesDeserializer::<serde::de::value::Error>::new(unaligned);
        AflppCmpLogMap::deserialize_in_place(deser, &mut *boxed).unwrap();
        assert_eq!(boxed.values().operands()[0][0].v0(), 0x1122);
        assert_eq!(boxed.values().operands()[0][0].v1(), 0x3344);
    }

    #[test]
    fn test_cmplog_routine_decode_clamps_len_and_u128_mask() {
        use super::{CMPLOG_RTN_LEN, CmpLogRoutine, u128_shape_mask};

        let rtn = CmpLogRoutine {
            v0: [b'A'; CMPLOG_RTN_LEN],
            v1: [b'B'; CMPLOG_RTN_LEN],
            v0_len: 200,
            v1_len: 100,
        };
        let (v0, v1) = rtn.decode_slices();
        assert_eq!(v0.len(), CMPLOG_RTN_LEN);
        assert_eq!(v1.len(), CMPLOG_RTN_LEN);
        assert_eq!(v0, &[b'A'; CMPLOG_RTN_LEN]);
        assert_eq!(v1, &[b'B'; CMPLOG_RTN_LEN]);

        // `u128_shape_mask` must not overflow on `u8::MAX`.
        assert_eq!(u128_shape_mask(0), 0xff);
        assert_eq!(u128_shape_mask(8), (1u128 << 72) - 1);
        assert_eq!(u128_shape_mask(15), u128::MAX);
        assert_eq!(u128_shape_mask(u8::MAX), u128::MAX);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_extract_row_parity_with_values_of_and_wraparound() {
        use libafl::observers::{CmpValuesMetadata, cmp::CmpValues};

        use super::{
            AflppCmpLogFnOperands, CMPLOG_MAP_RTN_EXTENDED_H, CMPLOG_RTN_LEN, CmpLogInstruction,
            CmpLogRoutine,
        };

        /// Wrapper that disables `extract_row` override so `CmpValuesMetadata::add_from` runs the
        /// default `values_of`-based loop filter for direct parity checking.
        #[derive(Debug)]
        struct DefaultExtract<'a, M>(&'a M);

        impl<M: CmpMap> CmpMap for DefaultExtract<'_, M> {
            fn len(&self) -> usize {
                self.0.len()
            }
            fn executions_for(&self, idx: usize) -> usize {
                self.0.executions_for(idx)
            }
            fn usable_executions_for(&self, idx: usize) -> usize {
                self.0.usable_executions_for(idx)
            }
            fn values_of(&self, idx: usize, execution: usize) -> Option<CmpValues> {
                self.0.values_of(idx, execution)
            }
            fn reset(&mut self) -> Result<(), libafl_bolts::Error> {
                Ok(())
            }
        }

        if CMPLOG_MAP_W < 10 || CMPLOG_MAP_H < 6 {
            return;
        }

        // 1. CmpLogMap parity (u8/u16/u32/u64, u64::MAX <-> 0 wraparound loop, routines, clamp).
        let mut map = boxed_cmplog_map();
        // Row 0: u64 ascending wraparound loop (`u64::MAX - 1, u64::MAX, 0, 1, 2, 3`) -> filtered.
        map.headers[0] = CmpLogHeader {
            hits: 6,
            shape: 7,
            kind: CMPLOG_KIND_INS,
        };
        for (j, v) in [u64::MAX - 1, u64::MAX, 0, 1, 2, 3].into_iter().enumerate() {
            unsafe {
                map.vals.operands[0][j] = CmpLogInstruction(v, 42, 0);
            }
        }
        // Row 1: u8 descending wraparound loop (`1, 0, 255, 254, 253, 252`) -> filtered.
        map.headers[1] = CmpLogHeader {
            hits: 6,
            shape: 0,
            kind: CMPLOG_KIND_INS,
        };
        for (j, v) in [1u64, 0, 255, 254, 253, 252].into_iter().enumerate() {
            unsafe {
                map.vals.operands[1][j] = CmpLogInstruction(7, v | 0xaa00, 1);
            }
        }
        // Row 2: non-loop u32 row -> kept.
        map.headers[2] = CmpLogHeader {
            hits: 6,
            shape: 3,
            kind: CMPLOG_KIND_INS,
        };
        for (j, v) in [10u64, 99, 3, 77, 1, 50].into_iter().enumerate() {
            unsafe {
                map.vals.operands[2][j] = CmpLogInstruction(v, v ^ 0xff, (j % 2) as u8);
            }
        }
        // Row 3: routine row with oversized `v0_len` -> clamped to `CMPLOG_RTN_LEN` and kept.
        if CMPLOG_MAP_RTN_H > 0 {
            map.headers[3] = CmpLogHeader {
                hits: 2,
                shape: 4,
                kind: CMPLOG_KIND_RTN,
            };
            unsafe {
                map.vals.routines[3][0] = CmpLogRoutine {
                    v0: [b'x'; CMPLOG_RTN_LEN],
                    v1: [b'y'; CMPLOG_RTN_LEN],
                    v0_len: 5,
                    v1_len: 250,
                };
                if CMPLOG_MAP_RTN_H > 1 {
                    map.vals.routines[3][1] = CmpLogRoutine {
                        v0: [b'p'; CMPLOG_RTN_LEN],
                        v1: [b'q'; CMPLOG_RTN_LEN],
                        v0_len: 3,
                        v1_len: 4,
                    };
                }
            }
        }

        let mut fast = CmpValuesMetadata::new();
        fast.add_from(10, &*map);
        let mut reference = CmpValuesMetadata::new();
        reference.add_from(10, &DefaultExtract(&*map));
        assert_eq!(
            fast.iter().collect::<Vec<_>>(),
            reference.iter().collect::<Vec<_>>()
        );
        assert!(fast.len() >= 6);

        // Oversized `execs` passed directly to `extract_row` must clamp without panicking.
        let mut clamped = CmpValuesMetadata::new();
        map.extract_row(2, CMPLOG_MAP_H + 100, &mut clamped);
        assert_eq!(clamped.len(), CMPLOG_MAP_H);
        clamped.clear();
        map.extract_row(3, CMPLOG_MAP_RTN_H + 100, &mut clamped);
        assert_eq!(clamped.len(), CMPLOG_MAP_RTN_H);

        // 2. AflppCmpLogMap parity (u64::MAX <-> 0 wraparound, u128 wraparound, routines, clamp).
        let mut amap = AflppCmpLogMap::boxed();
        let hdr = |hits: u16, shape: u16, rtn: bool| {
            AflppCmpLogHeader::new_with_raw_value(hits | (shape << 6) | (u16::from(rtn) << 11))
        };
        // Row 0: u64 wraparound loop -> filtered.
        amap.headers_mut()[0] = hdr(6, 7, false);
        for (j, v) in [u64::MAX - 1, u64::MAX, 0, 1, 2, 3].into_iter().enumerate() {
            amap.values_mut().operands_mut()[0][j] = AflppCmpLogOperands::new(v, 99);
        }
        // Row 1: u128 wraparound loop -> filtered.
        amap.headers_mut()[1] = hdr(6, 15, false);
        for (j, v) in [u128::MAX - 1, u128::MAX, 0, 1, 2, 3]
            .into_iter()
            .enumerate()
        {
            let mut op = AflppCmpLogOperands::new(0, 0);
            op.set_v0_128(v);
            op.set_v1_128(12345);
            amap.values_mut().operands_mut()[1][j] = op;
        }
        // Row 2: non-loop u128 -> kept.
        amap.headers_mut()[2] = hdr(2, 15, false);
        for (j, (a, b)) in [(10u128, 20u128), (30, 40)].into_iter().enumerate() {
            let mut op = AflppCmpLogOperands::new(0, 0);
            op.set_v0_128(a);
            op.set_v1_128(b);
            amap.values_mut().operands_mut()[2][j] = op;
        }
        // Row 3: routine row -> kept.
        if CMPLOG_MAP_RTN_EXTENDED_H > 0 {
            amap.headers_mut()[3] = hdr(1, 4, true);
            amap.values_mut().fn_operands_mut()[3][0] =
                AflppCmpLogFnOperands::new(b"GET ", b"POST");
        }

        let mut afast = CmpValuesMetadata::new();
        afast.add_from(10, &*amap);
        let mut aref = CmpValuesMetadata::new();
        aref.add_from(10, &DefaultExtract(&*amap));
        assert_eq!(
            afast.iter().collect::<Vec<_>>(),
            aref.iter().collect::<Vec<_>>()
        );
        assert_eq!(afast.len(), 2 + usize::from(CMPLOG_MAP_RTN_EXTENDED_H > 0));

        // Oversized `execs` passed directly to `AflppCmpLogMap::extract_row` must clamp safely.
        let mut aclamped = CmpValuesMetadata::new();
        amap.extract_row(2, CMPLOG_MAP_H + 50, &mut aclamped);
        assert_eq!(aclamped.len(), CMPLOG_MAP_H);
        aclamped.clear();
        amap.extract_row(3, CMPLOG_MAP_RTN_EXTENDED_H + 50, &mut aclamped);
        assert_eq!(aclamped.len(), CMPLOG_MAP_RTN_EXTENDED_H);
    }
}
