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
    CmpMap, CmpValues, CmpValuesMetadata, CmplogBytes,
    cmp::{AflppCmpLogHeader, is_loop_counter},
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
    pub static mut libafl_cmplog_map_extended_ptr: *mut AflppCmpLogMap;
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

const _: () = assert!(size_of::<CmpLogRoutine>() == 2 * CMPLOG_RTN_LEN + 2);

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
        let (v0, v1) = unsafe { self.vals.routines[idx][execution].decode_slices() };
        CmpValues::Bytes((CmplogBytes::from_slice(v0), CmplogBytes::from_slice(v1)))
    }
}

#[inline]
fn decode_u64_cmp(shape: u8, v0: u64, v1: u64, is_const: bool) -> Option<CmpValues> {
    match shape {
        0 => Some(CmpValues::U8((v0 as u8, v1 as u8, is_const))),
        1 => Some(CmpValues::U16((v0 as u16, v1 as u16, is_const))),
        2..=3 => Some(CmpValues::U32((v0 as u32, v1 as u32, is_const))),
        4..=7 => Some(CmpValues::U64((v0, v1, is_const))),
        _ => None,
    }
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

/// Dispatches `$shape` to `$emit!($arg, $ops_fn, cast, mask)` using native `u64` operands for
/// `<= 64`-bit shapes and `u128` only for `65..=128`-bit shapes.
macro_rules! dispatch_int_shape {
    (
        $shape:expr,
        $emit:ident,
        $op64:expr,
        $op128:expr,
        $u8:tt,
        $u16:tt,
        $u32:tt,
        $u64:tt,
        $u128:tt
    ) => {
        match $shape {
            0 => $emit!($u8, $op64, |v: u64| v as u8, u64::from(u8::MAX)),
            1 => $emit!($u16, $op64, |v: u64| v as u16, u64::from(u16::MAX)),
            2..=3 => $emit!($u32, $op64, |v: u64| v as u32, u64::from(u32::MAX)),
            4..=7 => $emit!($u64, $op64, |v: u64| v, u64::MAX),
            shape @ 8..=15 => $emit!(
                $u128,
                $op128,
                |v: u128| v,
                $crate::cmps::u128_shape_mask(shape)
            ),
            _ => {}
        }
    };
}
pub(crate) use dispatch_int_shape;

/// Appends a row of integer comparisons to `meta`, unless it is a loop counter.
fn push_int_row<T>(
    ops: &[T],
    shape: u8,
    op64: impl Fn(&T) -> [u64; 2],
    op128: impl Fn(&T) -> [u128; 2],
    v0_is_const: impl Fn(&T) -> bool,
    meta: &mut CmpValuesMetadata,
) {
    macro_rules! emit {
        ($push:ident, $ops_fn:expr, $cast:expr, $mask:expr) => {{
            let (ops_fn, cast, mask) = ($ops_fn, $cast, $mask);
            if !is_loop_counter(ops.iter().map(&ops_fn), mask) {
                for op in ops {
                    let [v0, v1] = ops_fn(op).map(|v| cast(v & mask));
                    meta.$push(v0, v1, v0_is_const(op));
                }
            }
        }};
    }
    dispatch_int_shape!(
        shape, emit, &op64, &op128, push_u8, push_u16, push_u32, push_u64, push_u128
    );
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

#[inline]
fn next_usable_in<H: Copy>(
    headers: &[H],
    range: Range<usize>,
    is_usable: fn(H) -> bool,
    scan: fn(&[H]) -> Option<usize>,
) -> Option<usize> {
    if range.is_empty() {
        return None;
    }
    let start = range.start;
    let slice = &headers[range];
    if is_usable(slice[0]) {
        Some(start)
    } else {
        scan(&slice[1..]).map(|off| start + 1 + off)
    }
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
        next_usable_in(
            &self.headers,
            range,
            cmplog_header_is_usable,
            scan_cmplog_headers,
        )
    }

    #[inline]
    fn values_of(&self, idx: usize, execution: usize) -> Option<CmpValues> {
        if self.headers[idx].kind == CMPLOG_KIND_INS {
            let CmpLogInstruction(v0, v1, is_const) = unsafe { self.vals.operands[idx][execution] };
            decode_u64_cmp(self.headers[idx].shape, v0, v1, is_const == 1)
        } else {
            Some(self.routine_values_of(idx, execution))
        }
    }

    fn extract_row(&self, idx: usize, execs: usize, meta: &mut CmpValuesMetadata) {
        let header = self.headers[idx];
        if header.kind == CMPLOG_KIND_INS {
            if header.shape < 8 {
                let ops = unsafe { &self.vals.operands[idx][..execs.min(CMPLOG_MAP_H)] };
                push_int_row(
                    ops,
                    header.shape,
                    |o| [o.0, o.1],
                    |o| [o.0.into(), o.1.into()],
                    |o| o.2 == 1,
                    meta,
                );
            }
        } else {
            let rtns = unsafe { &self.vals.routines[idx][..execs.min(CMPLOG_MAP_RTN_H)] };
            rtns.iter()
                .map(CmpLogRoutine::decode_slices)
                .for_each(|(v0, v1)| meta.push_bytes(v0, v1));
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
        next_usable_in(
            &self.headers,
            range,
            aflpp_header_is_usable,
            scan_aflpp_headers,
        )
    }

    #[inline]
    fn values_of(&self, idx: usize, execution: usize) -> Option<CmpValues> {
        let header = self.headers[idx];
        if header.type_().value() == CMPLOG_KIND_INS {
            let shape = header.shape().value();
            match shape {
                0..=7 => {
                    let op = unsafe { self.vals.operands[idx][execution] };
                    decode_u64_cmp(shape, op.v0, op.v1, false)
                }
                8..=15 => {
                    let op = unsafe { self.vals.operands[idx][execution] };
                    let mask = u128_shape_mask(shape);
                    Some(CmpValues::U128((
                        op.v0_u128() & mask,
                        op.v1_u128() & mask,
                        false,
                    )))
                }
                16..=63 => None,
                _ => panic!("Invalid CmpLog shape {shape}"),
            }
        } else {
            Some(self.routine_values_of(idx, execution))
        }
    }

    fn extract_row(&self, idx: usize, execs: usize, meta: &mut CmpValuesMetadata) {
        let header = self.headers[idx];
        if header.type_().value() == CMPLOG_KIND_INS {
            push_int_row(
                &self.values().operands()[idx][..execs.min(CMPLOG_MAP_H)],
                header.shape().value(),
                |op| [op.v0(), op.v1()],
                |op| [op.v0_u128(), op.v1_u128()],
                |_| false,
                meta,
            );
        } else {
            let rtns = &self.values().fn_operands()[idx][..execs.min(CMPLOG_MAP_RTN_EXTENDED_H)];
            rtns.iter()
                .map(AflppCmpLogFnOperands::decode_slices)
                .for_each(|(v0, v1)| meta.push_bytes(v0, v1));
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
        CMPLOG_MAP_RTN_H, CMPLOG_MAP_W, CmpLogHeader, CmpLogMap, ptr, scan_cmplog_headers, size_of,
        slice,
    };

    const fn hdr(hits: u16, shape: u8, kind: u8) -> CmpLogHeader {
        CmpLogHeader { hits, shape, kind }
    }

    fn collect_usable<M: CmpMap>(map: &M, range: Range<usize>) -> Vec<usize> {
        let (mut out, mut idx) = (Vec::new(), range.start);
        while let Some(i) = map.next_usable_idx(idx..range.end) {
            out.push(i);
            idx = i + 1;
        }
        out
    }

    fn check_next_usable_idx<M: CmpMap + RefUnwindSafe>(
        map: &mut M,
        set_hit: fn(&mut M, usize),
        set_zero: fn(&mut M, usize),
    ) {
        let len = map.len();
        assert_eq!(len, CMPLOG_MAP_W);
        #[expect(clippy::reversed_empty_ranges)]
        let empty = [0..0, 0..len, 10..5, len..len, len + 10..len + 5];
        for r in empty {
            assert_eq!(map.next_usable_idx(r), None);
        }
        #[cfg(feature = "std")]
        if len > 0 {
            set_hit(map, 0);
            let r: &M = map;
            assert!(std::panic::catch_unwind(|| r.next_usable_idx(0..len + 1)).is_err());
            map.reset().unwrap();
        }
        if CMPLOG_MAP_H == 0 || len < 40 {
            return;
        }

        for pos in [0, 1, 15, 16, 17, len - 1] {
            set_hit(map, pos);
            assert_eq!(map.next_usable_idx(0..len), Some(pos));
            assert_eq!(map.next_usable_idx(0..pos), None);
            assert_eq!(map.next_usable_idx(pos..pos + 1), Some(pos));
            if pos >= 1 {
                assert_eq!(map.next_usable_idx(1..len), Some(pos));
            }
            if pos + 1 < len {
                assert_eq!(map.next_usable_idx(pos + 1..len), None);
            }
            map.reset().unwrap();
        }

        for pos in [14, 15, 16, 17, 18, 22, 23] {
            set_hit(map, pos);
        }
        assert_eq!(collect_usable(map, 15..23), [15, 16, 17, 18, 22]);
        assert_eq!(map.next_usable_idx(19..22), None);
        assert_eq!(map.next_usable_idx(23..24), Some(23));
        map.reset().unwrap();

        for pos in [0, 1, 15, 16, 22, len - 1] {
            set_zero(map, pos);
        }
        assert_eq!(map.next_usable_idx(0..len), None);
        set_hit(map, 10);
        set_hit(map, 35);
        assert_eq!(collect_usable(map, 0..len), [10, 35]);
        map.reset().unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_cmplog_maps_next_usable_idx() {
        #[repr(C, align(8))]
        struct Misaligned(u16, [CmpLogHeader; 20]);

        let mut cmplog: Box<CmpLogMap> = unsafe { Box::new_zeroed().assume_init() };
        check_next_usable_idx(
            &mut *cmplog,
            |m, i| m.headers[i] = hdr(1, 3, CMPLOG_KIND_INS),
            |m, i| m.headers[i] = hdr(0, 7, CMPLOG_KIND_RTN),
        );
        if CMPLOG_MAP_W > 5 {
            cmplog.headers[5] = hdr(1, 3, CMPLOG_KIND_RTN);
            let exp = (CMPLOG_MAP_RTN_H != 0).then_some(5);
            assert_eq!(cmplog.next_usable_idx(0..CMPLOG_MAP_W), exp);
            assert_eq!(cmplog.next_usable_idx(5..CMPLOG_MAP_W), exp);
        }
        if CMPLOG_MAP_H > 0 {
            let mut mis = Misaligned(0, [CmpLogHeader::default(); 20]);
            assert_eq!((mis.0, mis.1.as_ptr().addr() % 4), (0, 2));
            mis.1[18] = hdr(1, 0, CMPLOG_KIND_INS);
            assert_eq!(scan_cmplog_headers(&mis.1[..]), Some(18));
        }

        let mut aflpp = AflppCmpLogMap::boxed();
        check_next_usable_idx(
            &mut *aflpp,
            |m, i| m.headers[i] = AflppCmpLogHeader::new_with_raw_value(1 | (3 << 6)),
            |m, i| m.headers[i] = AflppCmpLogHeader::new_with_raw_value(0xFFC0),
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_aflpp_cmplog_map_boxed_and_deserialize_bounds() {
        type BytesDe<'a> = serde::de::value::BytesDeserializer<'a, serde::de::value::Error>;

        let mut boxed = AflppCmpLogMap::boxed();
        boxed.values_mut().operands_mut()[0][0] = AflppCmpLogOperands::new(0x1122, 0x3344);
        let op = &boxed.values().operands()[0][0];
        assert_eq!((op.v0(), op.v1()), (0x1122, 0x3344));

        let err = AflppCmpLogMap::deserialize_in_place(BytesDe::new(&[0u8; 16]), &mut *boxed);
        assert!(err.unwrap_err().to_string().contains("invalid length 16"));

        let sz = size_of::<AflppCmpLogMap>();
        let mut words = vec![0u64; sz.div_ceil(8) + 1];
        let unaligned =
            unsafe { slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>().add(1), sz) };
        unsafe {
            ptr::copy_nonoverlapping(ptr::from_ref(&*boxed).cast(), unaligned.as_mut_ptr(), sz);
        }
        boxed.values_mut().operands_mut()[0][0] = AflppCmpLogOperands::new(0, 0);
        AflppCmpLogMap::deserialize_in_place(BytesDe::new(unaligned), &mut *boxed).unwrap();
        let op = &boxed.values().operands()[0][0];
        assert_eq!((op.v0(), op.v1()), (0x1122, 0x3344));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_cmplog_extract_row_parity_and_wraparound() {
        use libafl::observers::{CmpValuesMetadata, cmp::CmpValuesRef};

        use super::{CMPLOG_RTN_LEN, CmpLogInstruction, CmpLogRoutine};

        if CMPLOG_MAP_W < 10 || CMPLOG_MAP_H < 6 {
            return;
        }
        let mut map: Box<CmpLogMap> = unsafe { Box::new_zeroed().assume_init() };
        for (i, sh) in [(0, 7), (1, 0), (2, 3)] {
            map.headers[i] = hdr(6, sh, CMPLOG_KIND_INS);
        }
        let vals = [10u64, 99, 3, 77, 1, 50];
        for j in 0..6 {
            let v = vals[j];
            unsafe {
                map.vals.operands[0][j] =
                    CmpLogInstruction([u64::MAX - 1, u64::MAX, 0, 1, 2, 3][j], 42, 0);
                map.vals.operands[1][j] =
                    CmpLogInstruction(7, [1u64, 0, 255, 254, 253, 252][j] | 0xaa00, 1);
                map.vals.operands[2][j] = CmpLogInstruction(v, v ^ 0xff, (j % 2) as u8);
            }
        }
        if CMPLOG_MAP_RTN_H > 0 {
            map.headers[3] = hdr(2, 4, CMPLOG_KIND_RTN);
            unsafe {
                map.vals.routines[3][0] = CmpLogRoutine {
                    v0: [b'x'; CMPLOG_RTN_LEN],
                    v1: [b'y'; CMPLOG_RTN_LEN],
                    v0_len: 5,
                    v1_len: 250,
                };
            }
        }
        let mut fast = CmpValuesMetadata::new();
        fast.add_from(10, &*map);
        let mut exp: Vec<_> = vals
            .into_iter()
            .enumerate()
            .map(|(j, v)| CmpValuesRef::U32((v as u32, (v ^ 0xff) as u32, j % 2 == 1)))
            .collect();
        if CMPLOG_MAP_RTN_H > 0 {
            exp.push(CmpValuesRef::Bytes((&[b'x'; 5], &[b'y'; CMPLOG_RTN_LEN])));
            if CMPLOG_MAP_RTN_H > 1 {
                exp.push(CmpValuesRef::Bytes((b"", b"")));
            }
        }
        assert_eq!(fast.iter().collect::<Vec<_>>(), exp);
        for (slot, cap) in [(2, CMPLOG_MAP_H), (3, CMPLOG_MAP_RTN_H)] {
            fast.clear();
            map.extract_row(slot, cap + 100, &mut fast);
            assert_eq!(fast.len(), cap);
        }
    }
}
