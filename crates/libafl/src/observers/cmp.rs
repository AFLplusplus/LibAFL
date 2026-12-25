//! The `CmpObserver` provides access to the logged values of CMP instructions
use alloc::{borrow::Cow, vec::Vec};
use core::{
    fmt::{self, Debug, Display, Formatter},
    ops::Range,
};

use arbitrary_int::{u1, u4, u5, u6};
use bitbybit::bitfield;
use hashbrown::HashMap;
use libafl_bolts::{HasLen, Named, ToSlice, ownedref::OwnedRefMut};
use serde::{Deserialize, Serialize};

use crate::{Error, HasMetadata, executors::ExitKind, observers::Observer};

/// A bytes string for cmplog with up to [`Self::MAX_LEN`] elements.
// Invariant: `len as usize <= Self::MAX_LEN` and all trailing bytes in `buf[len as usize..]` are zero.
#[derive(Debug, Copy, Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(try_from = "RawCmplogBytes")]
pub struct CmplogBytes {
    buf: [u8; Self::MAX_LEN],
    len: u8,
}

#[derive(Deserialize)]
#[serde(rename = "CmplogBytes")]
struct RawCmplogBytes {
    buf: [u8; CmplogBytes::MAX_LEN],
    len: u8,
}

struct InvalidCmplogBytesLen(u8);

impl Display for InvalidCmplogBytesLen {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CmplogBytes len too big: {}, max: {}",
            self.0,
            CmplogBytes::MAX_LEN
        )
    }
}

impl TryFrom<RawCmplogBytes> for CmplogBytes {
    type Error = InvalidCmplogBytesLen;

    fn try_from(raw: RawCmplogBytes) -> Result<Self, Self::Error> {
        if usize::from(raw.len) > Self::MAX_LEN {
            return Err(InvalidCmplogBytesLen(raw.len));
        }
        Ok(Self::from_buf_and_len(raw.buf, raw.len))
    }
}

impl CmplogBytes {
    /// Maximum number of bytes stored in a [`CmplogBytes`].
    pub const MAX_LEN: usize = 32;

    /// Creates a new [`CmplogBytes`] object from the provided `buf` and `len`, zeroing any
    /// trailing bytes in `buf[len..]`.
    ///
    /// # Panics
    ///
    /// Panics if `usize::from(len) > Self::MAX_LEN`.
    #[inline]
    #[must_use]
    pub fn from_buf_and_len(mut buf: [u8; Self::MAX_LEN], len: u8) -> Self {
        assert!(
            usize::from(len) <= Self::MAX_LEN,
            "Len too big: {len}, max: {}",
            Self::MAX_LEN
        );
        buf[len as usize..].fill(0);
        CmplogBytes { buf, len }
    }

    /// Creates a new [`CmplogBytes`] object by copying `slice` into a zero-padded buffer.
    ///
    /// # Panics
    ///
    /// Panics if `slice.len() > Self::MAX_LEN`.
    #[inline]
    #[must_use]
    pub fn from_slice(slice: &[u8]) -> Self {
        assert!(
            slice.len() <= Self::MAX_LEN,
            "Len too big: {}, max: {}",
            slice.len(),
            Self::MAX_LEN
        );
        let mut buf = [0u8; Self::MAX_LEN];
        buf[..slice.len()].copy_from_slice(slice);
        CmplogBytes {
            buf,
            len: slice.len() as u8,
        }
    }
}

impl<'a> ToSlice<'a> for CmplogBytes {
    type Entry = u8;

    type SliceRef = &'a [u8];

    #[inline]
    fn to_slice(&'a self) -> Self::SliceRef {
        &self.buf[..self.len as usize]
    }
}

impl HasLen for CmplogBytes {
    fn len(&self) -> usize {
        self.len as usize
    }
}

/// Compare values collected during a run
#[derive(Eq, PartialEq, Debug, Serialize, Deserialize, Clone)]
pub enum CmpValues {
    /// (side 1 of comparison, side 2 of comparison, side 1 value is const)
    U8((u8, u8, bool)),
    /// (side 1 of comparison, side 2 of comparison, side 1 value is const)
    U16((u16, u16, bool)),
    /// (side 1 of comparison, side 2 of comparison, side 1 value is const)
    U32((u32, u32, bool)),
    /// (side 1 of comparison, side 2 of comparison, side 1 value is const)
    U64((u64, u64, bool)),
    /// Two byte strings
    Bytes((CmplogBytes, CmplogBytes)),
    /// (side 1 of comparison, side 2 of comparison, side 1 value is const)
    U128((u128, u128, bool)),
}

/// Numeric comparison operands widened to `u128` alongside their original-width bitmask
/// (for width-accurate wraparound arithmetic such as loop-counter detection).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct MaskedCmpValues {
    /// First comparison operand widened to `u128`.
    pub v0: u128,
    /// Second comparison operand widened to `u128`.
    pub v1: u128,
    /// Bitmask of the operand width (`u8::MAX`, `u16::MAX`, `u32::MAX`, `u64::MAX`, or `u128::MAX`).
    pub mask: u128,
}

impl CmpValues {
    /// Returns if the values are numericals
    #[must_use]
    pub fn is_numeric(&self) -> bool {
        matches!(
            self,
            CmpValues::U8(_)
                | CmpValues::U16(_)
                | CmpValues::U32(_)
                | CmpValues::U64(_)
                | CmpValues::U128(_)
        )
    }

    /// Converts the value to a u64 tuple (returns `None` for `U128` and `Bytes`).
    #[must_use]
    pub fn to_u64_tuple(&self) -> Option<(u64, u64, bool)> {
        match self {
            CmpValues::U8(t) => Some((u64::from(t.0), u64::from(t.1), t.2)),
            CmpValues::U16(t) => Some((u64::from(t.0), u64::from(t.1), t.2)),
            CmpValues::U32(t) => Some((u64::from(t.0), u64::from(t.1), t.2)),
            CmpValues::U64(t) => Some(*t),
            CmpValues::U128(_) | CmpValues::Bytes(_) => None,
        }
    }

    /// Converts any numeric value (`U8`..=`U128`) to a `u128` tuple.
    #[must_use]
    pub fn to_u128_tuple(&self) -> Option<(u128, u128, bool)> {
        match self {
            CmpValues::U8(t) => Some((u128::from(t.0), u128::from(t.1), t.2)),
            CmpValues::U16(t) => Some((u128::from(t.0), u128::from(t.1), t.2)),
            CmpValues::U32(t) => Some((u128::from(t.0), u128::from(t.1), t.2)),
            CmpValues::U64(t) => Some((u128::from(t.0), u128::from(t.1), t.2)),
            CmpValues::U128(t) => Some(*t),
            CmpValues::Bytes(_) => None,
        }
    }

    /// Converts any numeric value (`U8`..=`U128`) to [`MaskedCmpValues`] so wraparound
    /// loop-counter checks wrap at the operand's bit width.
    #[inline]
    #[must_use]
    pub fn to_u128_with_mask(&self) -> Option<MaskedCmpValues> {
        match *self {
            CmpValues::U8((a, b, _)) => Some(MaskedCmpValues {
                v0: u128::from(a),
                v1: u128::from(b),
                mask: u128::from(u8::MAX),
            }),
            CmpValues::U16((a, b, _)) => Some(MaskedCmpValues {
                v0: u128::from(a),
                v1: u128::from(b),
                mask: u128::from(u16::MAX),
            }),
            CmpValues::U32((a, b, _)) => Some(MaskedCmpValues {
                v0: u128::from(a),
                v1: u128::from(b),
                mask: u128::from(u32::MAX),
            }),
            CmpValues::U64((a, b, _)) => Some(MaskedCmpValues {
                v0: u128::from(a),
                v1: u128::from(b),
                mask: u128::from(u64::MAX),
            }),
            CmpValues::U128((a, b, _)) => Some(MaskedCmpValues {
                v0: a,
                v1: b,
                mask: u128::MAX,
            }),
            CmpValues::Bytes(_) => None,
        }
    }
}

/// Borrowed view of a comparison stored in [`CmpValuesMetadata`] or [`AflppCmpValuesMetadata`].
#[derive(Eq, PartialEq, Debug, Copy, Clone)]
pub enum CmpValuesRef<'a> {
    /// (side 1 of comparison, side 2 of comparison, side 1 value is const)
    U8((u8, u8, bool)),
    /// (side 1 of comparison, side 2 of comparison, side 1 value is const)
    U16((u16, u16, bool)),
    /// (side 1 of comparison, side 2 of comparison, side 1 value is const)
    U32((u32, u32, bool)),
    /// (side 1 of comparison, side 2 of comparison, side 1 value is const)
    U64((u64, u64, bool)),
    /// (side 1 of comparison, side 2 of comparison, side 1 value is const)
    U128((u128, u128, bool)),
    /// Two borrowed byte slices of arbitrary length
    Bytes((&'a [u8], &'a [u8])),
}

impl CmpValuesRef<'_> {
    /// Returns whether the values are numeric.
    #[must_use]
    #[inline]
    pub fn is_numeric(&self) -> bool {
        !matches!(self, CmpValuesRef::Bytes(_))
    }

    /// Converts `U8`..=`U64` to a `u64` tuple.
    #[must_use]
    #[inline]
    pub fn to_u64_tuple(&self) -> Option<(u64, u64, bool)> {
        match *self {
            CmpValuesRef::U8(t) => Some((u64::from(t.0), u64::from(t.1), t.2)),
            CmpValuesRef::U16(t) => Some((u64::from(t.0), u64::from(t.1), t.2)),
            CmpValuesRef::U32(t) => Some((u64::from(t.0), u64::from(t.1), t.2)),
            CmpValuesRef::U64(t) => Some(t),
            CmpValuesRef::U128(_) | CmpValuesRef::Bytes(_) => None,
        }
    }

    /// Converts `U8`..=`U128` to a `u128` tuple.
    #[must_use]
    #[inline]
    pub fn to_u128_tuple(&self) -> Option<(u128, u128, bool)> {
        match *self {
            CmpValuesRef::U8(t) => Some((u128::from(t.0), u128::from(t.1), t.2)),
            CmpValuesRef::U16(t) => Some((u128::from(t.0), u128::from(t.1), t.2)),
            CmpValuesRef::U32(t) => Some((u128::from(t.0), u128::from(t.1), t.2)),
            CmpValuesRef::U64(t) => Some((u128::from(t.0), u128::from(t.1), t.2)),
            CmpValuesRef::U128(t) => Some(t),
            CmpValuesRef::Bytes(_) => None,
        }
    }
}

/// Compact metadata holding comparison operands logged during an execution.
///
/// Operands are stored in typed vectors plus a packed byte arena instead of a single padded
/// `Vec<CmpValues>`, eliminating large per-entry enum padding on integer comparisons and supporting
/// arbitrary-length byte slices (up to `u16::MAX` bytes per operand).
#[derive(Debug, Default, Serialize, Deserialize)]
#[cfg_attr(
    any(not(feature = "serdeany_autoreg"), miri),
    expect(clippy::unsafe_derive_deserialize)
)] // for SerdeAny
pub struct CmpValuesMetadata {
    #[serde(skip)]
    u8s: Vec<(u8, u8, bool)>,
    #[serde(skip)]
    u16s: Vec<(u16, u16, bool)>,
    #[serde(skip)]
    u32s: Vec<(u32, u32, bool)>,
    #[serde(skip)]
    u64s: Vec<(u64, u64, bool)>,
    #[serde(skip)]
    u128s: Vec<(u128, u128, bool)>,
    #[serde(skip)]
    bytes_arena: Vec<u8>,
    #[serde(skip)]
    bytes_pairs: Vec<(u32, u16, u16)>,
}

libafl_bolts::impl_serdeany!(CmpValuesMetadata);

impl CmpValuesMetadata {
    /// Creates a new [`struct@CmpValuesMetadata`]
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears all stored comparisons while retaining allocated capacities.
    pub fn clear(&mut self) {
        self.u8s.clear();
        self.u16s.clear();
        self.u32s.clear();
        self.u64s.clear();
        self.u128s.clear();
        self.bytes_arena.clear();
        self.bytes_pairs.clear();
    }

    /// Total number of logged comparisons across all types.
    #[must_use]
    #[inline]
    pub fn len(&self) -> usize {
        self.u8s.len()
            + self.u16s.len()
            + self.u32s.len()
            + self.u64s.len()
            + self.u128s.len()
            + self.bytes_pairs.len()
    }

    /// Returns `true` if no comparisons are stored.
    #[must_use]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the comparison at `idx` in `O(1)` time.
    #[must_use]
    #[inline]
    pub fn get(&self, mut idx: usize) -> Option<CmpValuesRef<'_>> {
        if idx < self.u8s.len() {
            return Some(CmpValuesRef::U8(self.u8s[idx]));
        }
        idx -= self.u8s.len();
        if idx < self.u16s.len() {
            return Some(CmpValuesRef::U16(self.u16s[idx]));
        }
        idx -= self.u16s.len();
        if idx < self.u32s.len() {
            return Some(CmpValuesRef::U32(self.u32s[idx]));
        }
        idx -= self.u32s.len();
        if idx < self.u64s.len() {
            return Some(CmpValuesRef::U64(self.u64s[idx]));
        }
        idx -= self.u64s.len();
        if idx < self.u128s.len() {
            return Some(CmpValuesRef::U128(self.u128s[idx]));
        }
        idx -= self.u128s.len();
        let &(off, l0, l1) = self.bytes_pairs.get(idx)?;
        let start = off as usize;
        let mid = start + usize::from(l0);
        let end = mid + usize::from(l1);
        Some(CmpValuesRef::Bytes((
            &self.bytes_arena[start..mid],
            &self.bytes_arena[mid..end],
        )))
    }

    /// Iterates over all stored comparisons.
    #[must_use]
    pub fn iter(&self) -> CmpValuesIter<'_> {
        CmpValuesIter {
            meta: self,
            idx: 0,
            len: self.len(),
        }
    }

    /// Pushes a [`CmpValues`] entry into the corresponding typed bucket.
    #[inline]
    #[expect(clippy::needless_pass_by_value)]
    pub fn push(&mut self, val: CmpValues) {
        match val {
            CmpValues::U8(v) => self.u8s.push(v),
            CmpValues::U16(v) => self.u16s.push(v),
            CmpValues::U32(v) => self.u32s.push(v),
            CmpValues::U64(v) => self.u64s.push(v),
            CmpValues::U128(v) => self.u128s.push(v),
            CmpValues::Bytes((v0, v1)) => self.push_bytes(v0.to_slice(), v1.to_slice()),
        }
    }

    /// Pushes an 8-bit comparison.
    #[inline]
    pub fn push_u8(&mut self, v0: u8, v1: u8, v0_is_const: bool) {
        self.u8s.push((v0, v1, v0_is_const));
    }

    /// Pushes a 16-bit comparison.
    #[inline]
    pub fn push_u16(&mut self, v0: u16, v1: u16, v0_is_const: bool) {
        self.u16s.push((v0, v1, v0_is_const));
    }

    /// Pushes a 32-bit comparison.
    #[inline]
    pub fn push_u32(&mut self, v0: u32, v1: u32, v0_is_const: bool) {
        self.u32s.push((v0, v1, v0_is_const));
    }

    /// Pushes a 64-bit comparison.
    #[inline]
    pub fn push_u64(&mut self, v0: u64, v1: u64, v0_is_const: bool) {
        self.u64s.push((v0, v1, v0_is_const));
    }

    /// Pushes a 128-bit comparison.
    #[inline]
    pub fn push_u128(&mut self, v0: u128, v1: u128, v0_is_const: bool) {
        self.u128s.push((v0, v1, v0_is_const));
    }

    /// Pushes a byte-slice comparison into the packed byte arena (clamping operands longer than
    /// `u16::MAX` and silently dropping if the arena reaches `u32::MAX` bytes).
    #[inline]
    pub fn push_bytes(&mut self, v0: &[u8], v1: &[u8]) {
        let l0 = v0.len().min(usize::from(u16::MAX));
        let l1 = v1.len().min(usize::from(u16::MAX));
        let Ok(off) = u32::try_from(self.bytes_arena.len()) else {
            return;
        };
        if self
            .bytes_arena
            .len()
            .checked_add(l0 + l1)
            .is_none_or(|end| u32::try_from(end).is_err())
        {
            return;
        }
        self.bytes_arena.extend_from_slice(&v0[..l0]);
        self.bytes_arena.extend_from_slice(&v1[..l1]);
        self.bytes_pairs.push((off, l0 as u16, l1 as u16));
    }

    /// Reserves capacity for `additional` `u8` entries.
    #[inline]
    pub fn reserve_u8(&mut self, additional: usize) {
        self.u8s.reserve(additional);
    }

    /// Reserves capacity for `additional` `u16` entries.
    #[inline]
    pub fn reserve_u16(&mut self, additional: usize) {
        self.u16s.reserve(additional);
    }

    /// Reserves capacity for `additional` `u32` entries.
    #[inline]
    pub fn reserve_u32(&mut self, additional: usize) {
        self.u32s.reserve(additional);
    }

    /// Reserves capacity for `additional` `u64` entries.
    #[inline]
    pub fn reserve_u64(&mut self, additional: usize) {
        self.u64s.reserve(additional);
    }

    /// Reserves capacity for `additional` `u128` entries.
    #[inline]
    pub fn reserve_u128(&mut self, additional: usize) {
        self.u128s.reserve(additional);
    }

    /// Reserves capacity for `additional_pairs` byte pairs and `additional_bytes` arena bytes.
    #[inline]
    pub fn reserve_bytes(&mut self, additional_pairs: usize, additional_bytes: usize) {
        self.bytes_pairs.reserve(additional_pairs);
        self.bytes_arena.reserve(additional_bytes);
    }

    /// Add comparisons to a metadata from a `CmpObserver`.
    pub fn add_from<CM>(&mut self, usable_count: usize, cmp_map: &CM)
    where
        CM: CmpMap,
    {
        self.clear();
        let count = usable_count;
        let mut idx = 0;
        while let Some(i) = cmp_map.next_usable_idx(idx..count) {
            idx = i + 1;
            let execs = cmp_map.usable_executions_for(i);
            if execs == 0 {
                continue;
            }
            cmp_map.extract_row(i, execs, self);
        }
    }

    /// Default loop-filtered row extraction using [`CmpMap::values_of`].
    #[inline(never)]
    fn add_from_with_loop_filter<CM>(&mut self, cmp_map: &CM, idx: usize, execs: usize)
    where
        CM: CmpMap + ?Sized,
    {
        // We check for execs-2 because the logged execs may wrap and have something like
        // 8 9 10 3 4 5 6 7.
        let threshold = execs - 2;

        // First detect loops without storing anything, bailing out as soon as reaching `threshold`
        // becomes impossible (at `j == 1` for routine rows, or `j == 2` for non-loop numeric rows).
        // For routine rows (where `j == 0` and `j == 1` are non-numeric), reuse the two already-
        // decoded values so routine entries are never decoded twice.
        let mut increasing_v0 = 0usize;
        let mut increasing_v1 = 0usize;
        let mut decreasing_v0 = 0usize;
        let mut decreasing_v1 = 0usize;
        let mut last: Option<MaskedCmpValues> = None;
        let mut saved0: Option<CmpValues> = None;

        for j in 0..execs {
            let val = cmp_map.values_of(idx, j);
            let cur = val.as_ref().and_then(CmpValues::to_u128_with_mask);
            if let (Some(l), Some(v)) = (last, cur) {
                let mask = l.mask & v.mask;
                increasing_v0 += usize::from((l.v0.wrapping_add(1) & mask) == v.v0);
                increasing_v1 += usize::from((l.v1.wrapping_add(1) & mask) == v.v1);
                decreasing_v0 += usize::from((l.v0.wrapping_sub(1) & mask) == v.v0);
                decreasing_v1 += usize::from((l.v1.wrapping_sub(1) & mask) == v.v1);
            } else if cur.is_none() && last.is_none() && j <= 1 {
                if j == 0 {
                    saved0 = val;
                    continue;
                }
                // `j == 1` and neither of the first two slots was numeric: at most `execs - 3`
                // adjacent numeric pairs remain, so `threshold = execs - 2` is unreachable.
                if let Some(v0) = saved0 {
                    self.push(v0);
                }
                if let Some(v1) = val {
                    self.push(v1);
                }
                for k in 2..execs {
                    if let Some(v) = cmp_map.values_of(idx, k) {
                        self.push(v);
                    }
                }
                return;
            }
            if val.is_some() {
                last = cur;
            }
            let rem = execs - 1 - j;
            let best = increasing_v0
                .max(increasing_v1)
                .max(decreasing_v0)
                .max(decreasing_v1);
            if best + rem < threshold {
                break;
            }
        }
        if increasing_v0 >= threshold
            || increasing_v1 >= threshold
            || decreasing_v0 >= threshold
            || decreasing_v1 >= threshold
        {
            return;
        }
        for j in 0..execs {
            if let Some(val) = cmp_map.values_of(idx, j) {
                self.push(val);
            }
        }
    }
}

/// Iterator over [`CmpValuesRef`] items in a [`CmpValuesMetadata`].
#[derive(Debug, Clone)]
pub struct CmpValuesIter<'a> {
    meta: &'a CmpValuesMetadata,
    idx: usize,
    len: usize,
}

impl<'a> Iterator for CmpValuesIter<'a> {
    type Item = CmpValuesRef<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.idx >= self.len {
            return None;
        }
        let item = self.meta.get(self.idx);
        self.idx += 1;
        item
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let rem = self.len.saturating_sub(self.idx);
        (rem, Some(rem))
    }
}

impl ExactSizeIterator for CmpValuesIter<'_> {}

impl<'a> IntoIterator for &'a CmpValuesMetadata {
    type Item = CmpValuesRef<'a>;
    type IntoIter = CmpValuesIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// A [`CmpMap`] traces comparisons during the current execution
pub trait CmpMap: Debug {
    /// Get the number of cmps
    fn len(&self) -> usize;

    /// Get if it is empty
    #[must_use]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Get the number of executions for a cmp
    fn executions_for(&self, idx: usize) -> usize;

    /// Get the number of logged executions for a cmp
    fn usable_executions_for(&self, idx: usize) -> usize;

    /// Find the next index in `range` with at least one usable logged execution.
    ///
    /// Returns `None` if `range` is empty (`range.start >= range.end`) or if no index in `range`
    /// has a usable execution.
    ///
    /// # Panics
    ///
    /// Panics if `!range.is_empty()` and `range.end > self.len()`.
    #[inline]
    fn next_usable_idx(&self, range: Range<usize>) -> Option<usize> {
        if range.is_empty() {
            return None;
        }
        assert!(range.end <= self.len());
        let mut range = range;
        range.find(|&i| self.usable_executions_for(i) > 0)
    }

    /// Get the logged values for a cmp
    fn values_of(&self, idx: usize, execution: usize) -> Option<CmpValues>;

    /// Extracts up to `execs` usable logged comparisons at `idx` (applying loop-counter filtering
    /// when `execs > 4`) directly into `meta`.
    ///
    /// Callers should pass `execs <= self.usable_executions_for(idx)` (implementations must also
    /// clamp `execs` against their backing row capacity rather than indexing out of bounds).
    /// Concrete maps may override this to avoid intermediate [`CmpValues`] construction.
    fn extract_row(&self, idx: usize, execs: usize, meta: &mut CmpValuesMetadata) {
        if execs <= 4 {
            for j in 0..execs {
                if let Some(val) = self.values_of(idx, j) {
                    meta.push(val);
                }
            }
        } else {
            meta.add_from_with_loop_filter(self, idx, execs);
        }
    }

    /// Reset the state
    fn reset(&mut self) -> Result<(), Error>;
}

/// A [`CmpObserver`] observes the traced comparisons during the current execution using a [`CmpMap`]
pub trait CmpObserver {
    /// The underlying map
    type Map;
    /// Get the number of usable cmps (all by default)
    fn usable_count(&self) -> usize;

    /// Get the `CmpMap`
    fn cmp_map(&self) -> &Self::Map;

    /// Get the mut `CmpMap`
    fn cmp_map_mut(&mut self) -> &mut Self::Map;
}

/// A standard [`CmpObserver`] observer
#[derive(Serialize, Deserialize, Debug)]
#[serde(bound = "CM: serde::de::DeserializeOwned + Serialize")]
pub struct StdCmpObserver<'a, CM> {
    cmp_map: OwnedRefMut<'a, CM>,
    size: Option<OwnedRefMut<'a, usize>>,
    name: Cow<'static, str>,
    add_meta: bool,
}

impl<CM> CmpObserver for StdCmpObserver<'_, CM>
where
    CM: HasLen,
{
    type Map = CM;

    /// Get the number of usable cmps (all by default)
    fn usable_count(&self) -> usize {
        match &self.size {
            None => self.cmp_map.as_ref().len(),
            Some(o) => *o.as_ref(),
        }
    }

    fn cmp_map(&self) -> &Self::Map {
        self.cmp_map.as_ref()
    }

    fn cmp_map_mut(&mut self) -> &mut Self::Map {
        self.cmp_map.as_mut()
    }
}

impl<CM, I, S> Observer<I, S> for StdCmpObserver<'_, CM>
where
    CM: Serialize + CmpMap + HasLen,
    S: HasMetadata,
{
    fn pre_exec(&mut self, _state: &mut S, _input: &I) -> Result<(), Error> {
        self.cmp_map.as_mut().reset()?;
        Ok(())
    }

    fn post_exec(&mut self, state: &mut S, _input: &I, _exit_kind: &ExitKind) -> Result<(), Error> {
        if self.add_meta {
            let meta = state.metadata_or_insert_with(CmpValuesMetadata::new);

            meta.add_from(self.usable_count(), self.cmp_map());
        }
        Ok(())
    }
}

impl<CM> Named for StdCmpObserver<'_, CM> {
    fn name(&self) -> &Cow<'static, str> {
        &self.name
    }
}

impl<'a, CM> StdCmpObserver<'a, CM>
where
    CM: CmpMap,
{
    /// Creates a new [`StdCmpObserver`] with the given name and map.
    #[must_use]
    pub fn new(name: &'static str, map: OwnedRefMut<'a, CM>, add_meta: bool) -> Self {
        Self {
            name: Cow::from(name),
            size: None,
            cmp_map: map,
            add_meta,
        }
    }

    /// Creates a new [`StdCmpObserver`] with the given name, map and reference to variable size.
    #[must_use]
    pub fn with_size(
        name: &'static str,
        cmp_map: OwnedRefMut<'a, CM>,
        add_meta: bool,
        size: OwnedRefMut<'a, usize>,
    ) -> Self {
        Self {
            name: Cow::from(name),
            size: Some(size),
            cmp_map,
            add_meta,
        }
    }
}

/* From AFL++ cmplog.h

#define CMP_MAP_W 65536
#define CMP_MAP_H 32
#define CMP_MAP_RTN_H (CMP_MAP_H / 4)

struct cmp_header {

  unsigned hits : 24;
  unsigned id : 24;
  unsigned shape : 5;
  unsigned type : 2;
  unsigned attribute : 4;
  unsigned overflow : 1;
  unsigned reserved : 4;

} __attribute__((packed));

struct cmp_operands {

  u64 v0;
  u64 v1;
  u64 v0_128;
  u64 v1_128;

} __attribute__((packed));

struct cmpfn_operands {

  u8 v0[31];
  u8 v0_len;
  u8 v1[31];
  u8 v1_len;

} __attribute__((packed));

typedef struct cmp_operands cmp_map_list[CMP_MAP_H];

struct cmp_map {

  struct cmp_header   headers[CMP_MAP_W];
  struct cmp_operands log[CMP_MAP_W][CMP_MAP_H];

};
*/

/// Borrowed view of a homogeneous row of routine byte-pair comparisons stored in an
/// [`AflppCmpValuesMetadata`] byte arena.
#[derive(Debug, Copy, Clone)]
pub struct CmpBytesRow<'a> {
    arena: &'a [u8],
    pairs: &'a [(u32, u16, u16)],
}

impl<'a> CmpBytesRow<'a> {
    /// Number of logged byte-pair executions in this row.
    #[must_use]
    #[inline]
    pub fn len(&self) -> usize {
        self.pairs.len()
    }

    /// Returns `true` if this row has no entries.
    #[must_use]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }

    /// Returns the `(v0, v1)` byte slices at execution `idx`.
    #[must_use]
    #[inline]
    pub fn get(&self, idx: usize) -> Option<(&'a [u8], &'a [u8])> {
        let &(off, l0, l1) = self.pairs.get(idx)?;
        let start = off as usize;
        let mid = start + usize::from(l0);
        let end = mid + usize::from(l1);
        Some((&self.arena[start..mid], &self.arena[mid..end]))
    }

    /// Iterates over all `(v0, v1)` byte-slice pairs in this row.
    #[inline]
    #[must_use = "iterators are lazy"]
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (&'a [u8], &'a [u8])> + 'a {
        let arena = self.arena;
        self.pairs.iter().map(move |&(off, l0, l1)| {
            let start = off as usize;
            let mid = start + usize::from(l0);
            let end = mid + usize::from(l1);
            (&arena[start..mid], &arena[mid..end])
        })
    }
}

impl PartialEq for CmpBytesRow<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().zip(other.iter()).all(|(a, b)| a == b)
    }
}

impl Eq for CmpBytesRow<'_> {}

/// Typed borrowed view of a comparison row in [`AflppCmpValuesMetadata`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum CmpRowRef<'a> {
    /// Logged 8-bit operand pairs.
    U8(&'a [(u8, u8)]),
    /// Logged 16-bit operand pairs.
    U16(&'a [(u16, u16)]),
    /// Logged 32-bit operand pairs.
    U32(&'a [(u32, u32)]),
    /// Logged 64-bit operand pairs.
    U64(&'a [(u64, u64)]),
    /// Logged 128-bit operand pairs.
    U128(&'a [(u128, u128)]),
    /// Logged byte-slice routine operand pairs.
    Bytes(CmpBytesRow<'a>),
}

impl<'a> CmpRowRef<'a> {
    /// Number of logged executions in this row.
    #[must_use]
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            CmpRowRef::U8(s) => s.len(),
            CmpRowRef::U16(s) => s.len(),
            CmpRowRef::U32(s) => s.len(),
            CmpRowRef::U64(s) => s.len(),
            CmpRowRef::U128(s) => s.len(),
            CmpRowRef::Bytes(b) => b.len(),
        }
    }

    /// Returns `true` if this row is empty.
    #[must_use]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns entry `idx` as a [`CmpValuesRef`].
    #[must_use]
    #[inline]
    pub fn get(&self, idx: usize) -> Option<CmpValuesRef<'a>> {
        match *self {
            CmpRowRef::U8(s) => s.get(idx).map(|&(a, b)| CmpValuesRef::U8((a, b, false))),
            CmpRowRef::U16(s) => s.get(idx).map(|&(a, b)| CmpValuesRef::U16((a, b, false))),
            CmpRowRef::U32(s) => s.get(idx).map(|&(a, b)| CmpValuesRef::U32((a, b, false))),
            CmpRowRef::U64(s) => s.get(idx).map(|&(a, b)| CmpValuesRef::U64((a, b, false))),
            CmpRowRef::U128(s) => s.get(idx).map(|&(a, b)| CmpValuesRef::U128((a, b, false))),
            CmpRowRef::Bytes(b) => b.get(idx).map(CmpValuesRef::Bytes),
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum CmpRowKind {
    U8,
    U16,
    U32,
    U64,
    U128,
    Bytes,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct CmpRowSpan {
    kind: CmpRowKind,
    start: u32,
    len: u32,
}

#[derive(Debug, Default)]
struct AflppCmpLogArena {
    u8s: Vec<(u8, u8)>,
    u16s: Vec<(u16, u16)>,
    u32s: Vec<(u32, u32)>,
    u64s: Vec<(u64, u64)>,
    u128s: Vec<(u128, u128)>,
    bytes_arena: Vec<u8>,
    bytes_pairs: Vec<(u32, u16, u16)>,
}

impl AflppCmpLogArena {
    fn clear(&mut self) {
        self.u8s.clear();
        self.u16s.clear();
        self.u32s.clear();
        self.u64s.clear();
        self.u128s.clear();
        self.bytes_arena.clear();
        self.bytes_pairs.clear();
    }

    #[inline]
    fn get_span(&self, span: CmpRowSpan) -> CmpRowRef<'_> {
        let s = span.start as usize;
        let e = s + span.len as usize;
        match span.kind {
            CmpRowKind::U8 => CmpRowRef::U8(&self.u8s[s..e]),
            CmpRowKind::U16 => CmpRowRef::U16(&self.u16s[s..e]),
            CmpRowKind::U32 => CmpRowRef::U32(&self.u32s[s..e]),
            CmpRowKind::U64 => CmpRowRef::U64(&self.u64s[s..e]),
            CmpRowKind::U128 => CmpRowRef::U128(&self.u128s[s..e]),
            CmpRowKind::Bytes => CmpRowRef::Bytes(CmpBytesRow {
                arena: &self.bytes_arena,
                pairs: &self.bytes_pairs[s..e],
            }),
        }
    }

    #[inline]
    fn push_typed_row<T>(
        vec: &mut Vec<T>,
        kind: CmpRowKind,
        iter: impl ExactSizeIterator<Item = T>,
    ) -> Option<CmpRowSpan> {
        let start_usize = vec.len();
        let start = u32::try_from(start_usize).ok()?;
        vec.extend(iter);
        let actual_len = vec.len() - start_usize;
        if actual_len == 0 {
            return None;
        }
        let Ok(len_u32) = u32::try_from(actual_len) else {
            vec.truncate(start_usize);
            return None;
        };
        if start.checked_add(len_u32).is_none() {
            vec.truncate(start_usize);
            return None;
        }
        Some(CmpRowSpan {
            kind,
            start,
            len: len_u32,
        })
    }

    #[inline]
    fn push_u8_row(&mut self, iter: impl ExactSizeIterator<Item = (u8, u8)>) -> Option<CmpRowSpan> {
        Self::push_typed_row(&mut self.u8s, CmpRowKind::U8, iter)
    }

    #[inline]
    fn push_u16_row(
        &mut self,
        iter: impl ExactSizeIterator<Item = (u16, u16)>,
    ) -> Option<CmpRowSpan> {
        Self::push_typed_row(&mut self.u16s, CmpRowKind::U16, iter)
    }

    #[inline]
    fn push_u32_row(
        &mut self,
        iter: impl ExactSizeIterator<Item = (u32, u32)>,
    ) -> Option<CmpRowSpan> {
        Self::push_typed_row(&mut self.u32s, CmpRowKind::U32, iter)
    }

    #[inline]
    fn push_u64_row(
        &mut self,
        iter: impl ExactSizeIterator<Item = (u64, u64)>,
    ) -> Option<CmpRowSpan> {
        Self::push_typed_row(&mut self.u64s, CmpRowKind::U64, iter)
    }

    #[inline]
    fn push_u128_row(
        &mut self,
        iter: impl ExactSizeIterator<Item = (u128, u128)>,
    ) -> Option<CmpRowSpan> {
        Self::push_typed_row(&mut self.u128s, CmpRowKind::U128, iter)
    }

    #[inline]
    fn push_bytes_row<'a>(
        &mut self,
        iter: impl ExactSizeIterator<Item = (&'a [u8], &'a [u8])>,
    ) -> Option<CmpRowSpan> {
        let start = u32::try_from(self.bytes_pairs.len()).ok()?;
        self.bytes_pairs.reserve(iter.len());
        let mut pushed = 0u32;
        for (v0, v1) in iter {
            if pushed == u32::MAX
                || start.checked_add(pushed + 1).is_none()
                || u32::try_from(self.bytes_pairs.len()).is_err()
            {
                break;
            }
            let l0 = v0.len().min(usize::from(u16::MAX));
            let l1 = v1.len().min(usize::from(u16::MAX));
            let Ok(off) = u32::try_from(self.bytes_arena.len()) else {
                break;
            };
            if self
                .bytes_arena
                .len()
                .checked_add(l0 + l1)
                .is_none_or(|end| u32::try_from(end).is_err())
            {
                break;
            }
            self.bytes_arena.extend_from_slice(&v0[..l0]);
            self.bytes_arena.extend_from_slice(&v1[..l1]);
            self.bytes_pairs.push((off, l0 as u16, l1 as u16));
            pushed += 1;
        }
        if pushed == 0 {
            return None;
        }
        Some(CmpRowSpan {
            kind: CmpRowKind::Bytes,
            start,
            len: pushed,
        })
    }

    fn push_values_row(&mut self, values: &[CmpValues]) -> Option<CmpRowSpan> {
        let first = values.first()?;
        match first {
            CmpValues::U8(_) => self.push_u8_row(values.iter().map(|v| match *v {
                CmpValues::U8((a, b, _)) => (a, b),
                _ => panic!(
                    "AflppCmpValuesMetadata rows must contain homogeneous CmpValues variants"
                ),
            })),
            CmpValues::U16(_) => self.push_u16_row(values.iter().map(|v| match *v {
                CmpValues::U16((a, b, _)) => (a, b),
                _ => panic!(
                    "AflppCmpValuesMetadata rows must contain homogeneous CmpValues variants"
                ),
            })),
            CmpValues::U32(_) => self.push_u32_row(values.iter().map(|v| match *v {
                CmpValues::U32((a, b, _)) => (a, b),
                _ => panic!(
                    "AflppCmpValuesMetadata rows must contain homogeneous CmpValues variants"
                ),
            })),
            CmpValues::U64(_) => self.push_u64_row(values.iter().map(|v| match *v {
                CmpValues::U64((a, b, _)) => (a, b),
                _ => panic!(
                    "AflppCmpValuesMetadata rows must contain homogeneous CmpValues variants"
                ),
            })),
            CmpValues::U128(_) => self.push_u128_row(values.iter().map(|v| match *v {
                CmpValues::U128((a, b, _)) => (a, b),
                _ => panic!(
                    "AflppCmpValuesMetadata rows must contain homogeneous CmpValues variants"
                ),
            })),
            CmpValues::Bytes(_) => self.push_bytes_row(values.iter().map(|v| match v {
                CmpValues::Bytes((a, b)) => (a.to_slice(), b.to_slice()),
                _ => panic!(
                    "AflppCmpValuesMetadata rows must contain homogeneous CmpValues variants"
                ),
            })),
        }
    }
}

/// Compact flat-arena state metadata holding comparison logs for AFL++ `RedQueen`.
///
/// Stores rows in contiguous typed buffers plus a packed byte arena so repeated tracing runs
/// reuse allocated capacity with zero per-row heap allocations.
#[derive(Debug, Default, Serialize, Deserialize)]
#[cfg_attr(
    any(not(feature = "serdeany_autoreg"), miri),
    expect(clippy::unsafe_derive_deserialize)
)] // for SerdeAny
pub struct AflppCmpValuesMetadata {
    /// Logged `(map_idx, header)` entries from the un-mutated input run.
    #[serde(skip)]
    headers: Vec<(usize, AflppCmpLogHeader)>,
    #[serde(skip)]
    orig_spans: Vec<CmpRowSpan>,
    /// Maps `map_idx -> slot` into `headers` and `orig_spans`, keeping them 1:1 on duplicate keys.
    #[serde(skip)]
    orig_index: HashMap<usize, usize>,
    #[serde(skip)]
    orig: AflppCmpLogArena,
    #[serde(skip)]
    new_rows: HashMap<usize, CmpRowSpan>,
    #[serde(skip)]
    new: AflppCmpLogArena,
}

libafl_bolts::impl_serdeany!(AflppCmpValuesMetadata);

impl AflppCmpValuesMetadata {
    /// Constructor for `AflppCmpValuesMetadata`
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears original-run headers and rows while retaining heap capacity.
    pub fn clear_orig(&mut self) {
        self.headers.clear();
        self.orig_spans.clear();
        self.orig_index.clear();
        self.orig.clear();
    }

    /// Clears mutated-run rows while retaining heap capacity.
    pub fn clear_new(&mut self) {
        self.new_rows.clear();
        self.new.clear();
    }

    /// Getter for `headers`
    #[must_use = "this only borrows the headers"]
    pub fn headers(&self) -> &[(usize, AflppCmpLogHeader)] {
        &self.headers
    }

    /// Number of comparison rows stored for the original run.
    #[must_use]
    #[inline]
    pub fn orig_len(&self) -> usize {
        self.headers.len()
    }

    /// Number of comparison rows stored for the mutated run.
    #[must_use]
    #[inline]
    pub fn new_len(&self) -> usize {
        self.new_rows.len()
    }

    /// Returns the typed comparison row for `idx` from the un-mutated run.
    #[must_use]
    #[inline]
    pub fn orig_row(&self, idx: usize) -> Option<CmpRowRef<'_>> {
        let &slot = self.orig_index.get(&idx)?;
        Some(self.orig.get_span(self.orig_spans[slot]))
    }

    /// Returns the typed comparison row for `idx` from the mutated run.
    #[must_use]
    #[inline]
    pub fn new_row(&self, idx: usize) -> Option<CmpRowRef<'_>> {
        let &span = self.new_rows.get(&idx)?;
        Some(self.new.get_span(span))
    }

    /// Iterates over every logged comparison site present in both the original and mutated runs,
    /// avoiding a hash lookup on the original store via parallel `orig_spans`.
    pub fn iter_paired_rows(
        &self,
    ) -> impl Iterator<Item = (usize, AflppCmpLogHeader, CmpRowRef<'_>, CmpRowRef<'_>)> + '_ {
        self.headers.iter().zip(&self.orig_spans).filter_map(
            move |(&(w_idx, header), &orig_span)| {
                let &new_span = self.new_rows.get(&w_idx)?;
                let orig_row = self.orig.get_span(orig_span);
                let new_row = self.new.get_span(new_span);
                Some((w_idx, header, orig_row, new_row))
            },
        )
    }

    #[inline]
    fn record_orig_header(&mut self, idx: usize, header: AflppCmpLogHeader, span: CmpRowSpan) {
        if let Some(&slot) = self.orig_index.get(&idx) {
            self.headers[slot] = (idx, header);
            self.orig_spans[slot] = span;
        } else {
            let slot = self.headers.len();
            self.headers.push((idx, header));
            self.orig_spans.push(span);
            self.orig_index.insert(idx, slot);
        }
    }

    /// Inserts a homogeneous row of 8-bit comparisons for the original run.
    #[inline]
    pub fn push_orig_u8(
        &mut self,
        idx: usize,
        header: AflppCmpLogHeader,
        iter: impl ExactSizeIterator<Item = (u8, u8)>,
    ) {
        if let Some(span) = self.orig.push_u8_row(iter) {
            self.record_orig_header(idx, header, span);
        }
    }

    /// Inserts a homogeneous row of 16-bit comparisons for the original run.
    #[inline]
    pub fn push_orig_u16(
        &mut self,
        idx: usize,
        header: AflppCmpLogHeader,
        iter: impl ExactSizeIterator<Item = (u16, u16)>,
    ) {
        if let Some(span) = self.orig.push_u16_row(iter) {
            self.record_orig_header(idx, header, span);
        }
    }

    /// Inserts a homogeneous row of 32-bit comparisons for the original run.
    #[inline]
    pub fn push_orig_u32(
        &mut self,
        idx: usize,
        header: AflppCmpLogHeader,
        iter: impl ExactSizeIterator<Item = (u32, u32)>,
    ) {
        if let Some(span) = self.orig.push_u32_row(iter) {
            self.record_orig_header(idx, header, span);
        }
    }

    /// Inserts a homogeneous row of 64-bit comparisons for the original run.
    #[inline]
    pub fn push_orig_u64(
        &mut self,
        idx: usize,
        header: AflppCmpLogHeader,
        iter: impl ExactSizeIterator<Item = (u64, u64)>,
    ) {
        if let Some(span) = self.orig.push_u64_row(iter) {
            self.record_orig_header(idx, header, span);
        }
    }

    /// Inserts a homogeneous row of 128-bit comparisons for the original run.
    #[inline]
    pub fn push_orig_u128(
        &mut self,
        idx: usize,
        header: AflppCmpLogHeader,
        iter: impl ExactSizeIterator<Item = (u128, u128)>,
    ) {
        if let Some(span) = self.orig.push_u128_row(iter) {
            self.record_orig_header(idx, header, span);
        }
    }

    /// Inserts a row of byte-slice comparisons for the original run.
    #[inline]
    pub fn push_orig_bytes<'a>(
        &mut self,
        idx: usize,
        header: AflppCmpLogHeader,
        iter: impl ExactSizeIterator<Item = (&'a [u8], &'a [u8])>,
    ) {
        if let Some(span) = self.orig.push_bytes_row(iter) {
            self.record_orig_header(idx, header, span);
        }
    }

    /// Inserts a homogeneous row of 8-bit comparisons for the mutated run.
    #[inline]
    pub fn push_new_u8(&mut self, idx: usize, iter: impl ExactSizeIterator<Item = (u8, u8)>) {
        if let Some(span) = self.new.push_u8_row(iter) {
            self.new_rows.insert(idx, span);
        }
    }

    /// Inserts a homogeneous row of 16-bit comparisons for the mutated run.
    #[inline]
    pub fn push_new_u16(&mut self, idx: usize, iter: impl ExactSizeIterator<Item = (u16, u16)>) {
        if let Some(span) = self.new.push_u16_row(iter) {
            self.new_rows.insert(idx, span);
        }
    }

    /// Inserts a homogeneous row of 32-bit comparisons for the mutated run.
    #[inline]
    pub fn push_new_u32(&mut self, idx: usize, iter: impl ExactSizeIterator<Item = (u32, u32)>) {
        if let Some(span) = self.new.push_u32_row(iter) {
            self.new_rows.insert(idx, span);
        }
    }

    /// Inserts a homogeneous row of 64-bit comparisons for the mutated run.
    #[inline]
    pub fn push_new_u64(&mut self, idx: usize, iter: impl ExactSizeIterator<Item = (u64, u64)>) {
        if let Some(span) = self.new.push_u64_row(iter) {
            self.new_rows.insert(idx, span);
        }
    }

    /// Inserts a homogeneous row of 128-bit comparisons for the mutated run.
    #[inline]
    pub fn push_new_u128(&mut self, idx: usize, iter: impl ExactSizeIterator<Item = (u128, u128)>) {
        if let Some(span) = self.new.push_u128_row(iter) {
            self.new_rows.insert(idx, span);
        }
    }

    /// Inserts a row of byte-slice comparisons for the mutated run.
    #[inline]
    pub fn push_new_bytes<'a>(
        &mut self,
        idx: usize,
        iter: impl ExactSizeIterator<Item = (&'a [u8], &'a [u8])>,
    ) {
        if let Some(span) = self.new.push_bytes_row(iter) {
            self.new_rows.insert(idx, span);
        }
    }

    /// Convenience helper to insert a homogeneous slice of [`CmpValues`] for the original run.
    ///
    /// # Panics
    /// Panics if `values` mixes different [`CmpValues`] variants.
    pub fn insert_orig_values(
        &mut self,
        idx: usize,
        header: AflppCmpLogHeader,
        values: &[CmpValues],
    ) {
        if let Some(span) = self.orig.push_values_row(values) {
            self.record_orig_header(idx, header, span);
        }
    }

    /// Convenience helper to insert a homogeneous slice of [`CmpValues`] for the mutated run.
    ///
    /// # Panics
    /// Panics if `values` mixes different [`CmpValues`] variants.
    pub fn insert_new_values(&mut self, idx: usize, values: &[CmpValues]) {
        if let Some(span) = self.new.push_values_row(values) {
            self.new_rows.insert(idx, span);
        }
    }
}

/// Comparison header, used to describe a set of comparison values efficiently.
///
/// # Bitfields
///
/// - hits:      The number of hits of a particular comparison
/// - id:        Unused by ``LibAFL``, a unique ID for a particular comparison
/// - shape:     Whether a comparison is u8/u8, u16/u16, etc.
/// - type_:     Whether the comparison value represents an instruction (like a `cmp`) or function
///              call arguments
/// - attribute: OR-ed bitflags describing whether the comparison is <, >, =, <=, >=, or transform
/// - overflow:  Whether the comparison overflows
/// - reserved:  Reserved for future use
#[must_use]
#[bitfield(u16)]
#[derive(Debug)]
pub struct AflppCmpLogHeader {
    /// The number of hits of a particular comparison
    ///
    /// 6 bits up to 63 entries, we have `CMP_MAP_H = 32` (so using half of it)
    #[bits(0..=5, r)]
    hits: u6,
    /// Whether a comparison is u8/u8, u16/u16, etc.
    ///
    /// 31 + 1 bytes max
    #[bits(6..=10, r)]
    shape: u5,
    /// Whether the comparison value represents an instruction (like a `cmp`) or function call
    /// arguments
    ///
    /// 2: cmp, rtn
    #[bit(11, r)]
    type_: u1,
    /// OR-ed bitflags describing whether the comparison is <, >, =, <=, >=, or transform
    ///
    /// 16 types for arithmetic comparison types
    #[bits(12..=15, r)]
    attribute: u4,
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX_LEN: usize = CmplogBytes::MAX_LEN;
    const MAX_LEN_U8: u8 = MAX_LEN as u8;

    #[test]
    fn cmplog_bytes_eq_ignores_trailing_bytes() {
        let mut buf_a = [0xAA; MAX_LEN];
        buf_a[..4].copy_from_slice(b"test");
        let mut buf_b = [0x55; MAX_LEN];
        buf_b[..4].copy_from_slice(b"test");
        let a = CmplogBytes::from_buf_and_len(buf_a, 4);
        let b = CmplogBytes::from_buf_and_len(buf_b, 4);
        assert_eq!(a, b);
        assert_eq!(a.to_slice(), b"test");
        assert!(a.buf[4..].iter().all(|&byte| byte == 0));
        assert!(b.buf[4..].iter().all(|&byte| byte == 0));

        // Same zero-padded bytes with a different length must remain unequal.
        let mut buf_c = [0u8; MAX_LEN];
        buf_c[..4].copy_from_slice(b"test");
        let c = CmplogBytes::from_buf_and_len(buf_c, 5);
        assert_ne!(a, c);

        let empty = CmplogBytes::from_buf_and_len([0xFF; MAX_LEN], 0);
        assert_eq!(empty.to_slice(), b"");
        assert_eq!(empty.buf, [0u8; MAX_LEN]);

        let full = CmplogBytes::from_buf_and_len([0x42; MAX_LEN], MAX_LEN_U8);
        assert_eq!(full.to_slice(), &[0x42; MAX_LEN]);
    }

    #[test]
    fn test_cmplog_bytes_deserialize_validates_and_zeroes_tail() {
        #[derive(Serialize)]
        struct Wire {
            buf: [u8; MAX_LEN],
            len: u8,
        }

        let mut dirty = [0xAA; MAX_LEN];
        dirty[..4].copy_from_slice(b"test");
        let expected = CmplogBytes::from_buf_and_len(dirty, 4);

        // Wire format matches `{ buf: [u8; MAX_LEN], len: u8 }` for both postcard and JSON.
        let clean_wire = Wire {
            buf: expected.buf,
            len: 4,
        };
        let encoded_pc = postcard::to_allocvec(&expected).unwrap();
        assert_eq!(encoded_pc.len(), MAX_LEN + 1);
        assert_eq!(encoded_pc, postcard::to_allocvec(&clean_wire).unwrap());
        assert_eq!(
            serde_json::to_string(&expected).unwrap(),
            serde_json::to_string(&clean_wire).unwrap()
        );

        // Trailing bytes are zeroed on deserialize.
        let dirty_wire = Wire { buf: dirty, len: 4 };
        let dirty_pc = postcard::to_allocvec(&dirty_wire).unwrap();
        let dec_pc: CmplogBytes = postcard::from_bytes(&dirty_pc).unwrap();
        assert_eq!(dec_pc, expected);
        assert!(dec_pc.buf[4..].iter().all(|&byte| byte == 0));

        let dirty_json = serde_json::to_string(&dirty_wire).unwrap();
        let dec_json: CmplogBytes = serde_json::from_str(&dirty_json).unwrap();
        assert_eq!(dec_json, expected);
        assert!(dec_json.buf[4..].iter().all(|&byte| byte == 0));

        // Boundary lengths 0 and MAX_LEN are accepted.
        for len in [0u8, MAX_LEN_U8] {
            let wire = Wire {
                buf: [0x7E; MAX_LEN],
                len,
            };
            let pc = postcard::to_allocvec(&wire).unwrap();
            let from_pc: CmplogBytes = postcard::from_bytes(&pc).unwrap();
            assert_eq!(from_pc, CmplogBytes::from_buf_and_len([0x7E; MAX_LEN], len));
            let json = serde_json::to_string(&wire).unwrap();
            let from_json: CmplogBytes = serde_json::from_str(&json).unwrap();
            assert_eq!(from_json, from_pc);
        }

        // Lengths above MAX_LEN are rejected with a deserialization error.
        for len in [MAX_LEN_U8 + 1, u8::MAX] {
            let wire = Wire {
                buf: [0x11; MAX_LEN],
                len,
            };
            let pc = postcard::to_allocvec(&wire).unwrap();
            assert!(postcard::from_bytes::<CmplogBytes>(&pc).is_err());
            let json = serde_json::to_string(&wire).unwrap();
            assert!(serde_json::from_str::<CmplogBytes>(&json).is_err());
        }
    }

    #[test]
    #[should_panic(expected = "Len too big")]
    fn test_cmplog_bytes_rejects_oversized_len() {
        let _ = CmplogBytes::from_buf_and_len([1u8; MAX_LEN], 200);
    }

    #[test]
    fn test_cmplog_bytes_from_slice_and_loop_filter_single_decode_on_routines() {
        use alloc::{vec, vec::Vec};
        use core::cell::Cell;

        use super::{CmpMap, CmpValues, CmpValuesMetadata};
        use crate::Error;

        #[derive(Debug)]
        struct CountingMap {
            rows: Vec<Vec<Option<CmpValues>>>,
            calls: Cell<usize>,
        }

        impl CmpMap for CountingMap {
            fn len(&self) -> usize {
                self.rows.len()
            }
            fn executions_for(&self, idx: usize) -> usize {
                self.rows[idx].len()
            }
            fn usable_executions_for(&self, idx: usize) -> usize {
                self.rows[idx].len()
            }
            fn values_of(&self, idx: usize, execution: usize) -> Option<CmpValues> {
                self.calls.set(self.calls.get() + 1);
                self.rows[idx][execution].clone()
            }
            fn reset(&mut self) -> Result<(), Error> {
                Ok(())
            }
        }

        for slice in [
            b"".as_slice(),
            b"a",
            b"test",
            b"0123456789abcdef",
            &[0x55; MAX_LEN],
        ] {
            let b = CmplogBytes::from_slice(slice);
            assert_eq!(b.to_slice(), slice);
            assert!(b.buf[slice.len()..].iter().all(|&byte| byte == 0));
        }

        // Row 0: 12 routine entries -> must decode each entry exactly once (12 calls, not 24).
        let rtn_row: Vec<Option<CmpValues>> = (0..12u8)
            .map(|i| {
                Some(CmpValues::Bytes((
                    CmplogBytes::from_slice(&[b'a' + i, b'b']),
                    CmplogBytes::from_slice(&[b'x' + i, b'y']),
                )))
            })
            .collect();
        let map = CountingMap {
            rows: vec![rtn_row.clone()],
            calls: Cell::new(0),
        };
        let mut meta = CmpValuesMetadata::new();
        meta.add_from(1, &map);
        assert_eq!(meta.len(), 12);
        assert_eq!(map.calls.get(), 12);

        // Mixed rows: verify early-bailout matches naive full-pass reference across loop counters,
        // wrapped loops, non-loops, and single-gap numeric rows.
        let rows = vec![
            // Wrapped increasing loop (execs = 8): 8, 9, 10, 3, 4, 5, 6, 7 -> filtered out.
            [8u64, 9, 10, 3, 4, 5, 6, 7]
                .into_iter()
                .map(|v| Some(CmpValues::U64((v, 100, false))))
                .collect(),
            // Non-loop numeric row (execs = 12): bails at j = 2 (3 probe calls + 12 push = 15).
            [10u64, 99, 42, 7, 1, 2, 3, 4, 5, 6, 8, 9]
                .into_iter()
                .map(|v| Some(CmpValues::U64((v, 100, false))))
                .collect(),
            // 1 leading None followed by 6 consecutive ints -> 5 transitions < 7 - 2? Wait:
            // execs = 7, threshold = 5; 6 ints produce 5 adjacent transitions -> filtered out.
            vec![
                None,
                Some(CmpValues::U32((1, 0, false))),
                Some(CmpValues::U32((2, 0, false))),
                Some(CmpValues::U32((3, 0, false))),
                Some(CmpValues::U32((4, 0, false))),
                Some(CmpValues::U32((5, 0, false))),
                Some(CmpValues::U32((6, 0, false))),
            ],
            // 1 interior None between consecutive ints (execs = 6, threshold = 4):
            // numeric values 1, 2, 3, 4, 5 have 4 adjacent transitions -> filtered out.
            vec![
                Some(CmpValues::U32((1, 0, false))),
                Some(CmpValues::U32((2, 0, false))),
                None,
                Some(CmpValues::U32((3, 0, false))),
                Some(CmpValues::U32((4, 0, false))),
                Some(CmpValues::U32((5, 0, false))),
            ],
            // 1 interior Some(Bytes) between consecutive ints (execs = 6, threshold = 4):
            // `last` must NOT be preserved across `Some(Bytes)`, leaving only 3 transitions -> kept.
            vec![
                Some(CmpValues::U32((1, 0, false))),
                Some(CmpValues::U32((2, 0, false))),
                Some(CmpValues::Bytes((
                    CmplogBytes::from_slice(b"ab"),
                    CmplogBytes::from_slice(b"cd"),
                ))),
                Some(CmpValues::U32((3, 0, false))),
                Some(CmpValues::U32((4, 0, false))),
                Some(CmpValues::U32((5, 0, false))),
            ],
            // Numeric slot 0 followed by two `Some(Bytes)` slots (execs = 5): must not trigger the
            // `j <= 1` fast path at `j == 2` or drop/duplicate early entries.
            vec![
                Some(CmpValues::U32((1, 0, false))),
                Some(CmpValues::Bytes((
                    CmplogBytes::from_slice(b"ef"),
                    CmplogBytes::from_slice(b"gh"),
                ))),
                Some(CmpValues::Bytes((
                    CmplogBytes::from_slice(b"ij"),
                    CmplogBytes::from_slice(b"kl"),
                ))),
                Some(CmpValues::U32((2, 0, false))),
                Some(CmpValues::U32((3, 0, false))),
            ],
        ];
        let map = CountingMap {
            rows: rows.clone(),
            calls: Cell::new(0),
        };
        meta.add_from(rows.len(), &map);
        // Row 1 (12 items), row 4 (6 items), and row 5 (5 items) should survive loop filtering.
        assert_eq!(meta.len(), 12 + 6 + 5);
        assert_eq!(meta.u32s.len(), 5 + 3);
        assert_eq!(meta.u64s.len(), 12);
        assert_eq!(meta.bytes_pairs.len(), 1 + 2);
        assert!(
            meta.iter()
                .any(|v| v == CmpValuesRef::Bytes((b"ef", b"gh")))
        );
        assert!(
            meta.iter()
                .any(|v| v == CmpValuesRef::Bytes((b"ij", b"kl")))
        );

        // Width-masked wraparound loop counters across u8, u16, u32, u64, and u128 must all be
        // filtered out (both ascending and descending wrap across MAX <-> 0).
        let wrap_rows = vec![
            [254u8, 255, 0, 1, 2, 3]
                .into_iter()
                .map(|v| Some(CmpValues::U8((v, 7, false))))
                .collect(),
            [1u16, 0, u16::MAX, u16::MAX - 1, u16::MAX - 2, u16::MAX - 3]
                .into_iter()
                .map(|v| Some(CmpValues::U16((9, v, false))))
                .collect(),
            [u32::MAX - 1, u32::MAX, 0, 1, 2, 3]
                .into_iter()
                .map(|v| Some(CmpValues::U32((v, 11, false))))
                .collect(),
            [u64::MAX - 1, u64::MAX, 0, 1, 2, 3]
                .into_iter()
                .map(|v| Some(CmpValues::U64((v, 13, false))))
                .collect(),
            [
                1u128,
                0,
                u128::MAX,
                u128::MAX - 1,
                u128::MAX - 2,
                u128::MAX - 3,
            ]
            .into_iter()
            .map(|v| Some(CmpValues::U128((15, v, false))))
            .collect(),
        ];
        let wrap_map = CountingMap {
            rows: wrap_rows,
            calls: Cell::new(0),
        };
        meta.add_from(wrap_map.len(), &wrap_map);
        assert!(meta.is_empty());
    }

    #[test]
    fn test_cmp_values_metadata_compact_buckets_and_long_bytes() {
        let mut meta = CmpValuesMetadata::new();
        meta.push_u8(1, 2, true);
        meta.push_u16(3, 4, false);
        meta.push_u32(5, 6, true);
        meta.push_u64(7, 8, false);
        meta.push_u128(9, 10, true);
        let long_a = [b'A'; 64];
        let long_b = [b'B'; 48];
        meta.push_bytes(&long_a, &long_b);

        assert_eq!(meta.len(), 6);
        assert_eq!(meta.get(0), Some(CmpValuesRef::U8((1, 2, true))));
        assert_eq!(meta.get(1), Some(CmpValuesRef::U16((3, 4, false))));
        assert_eq!(meta.get(2), Some(CmpValuesRef::U32((5, 6, true))));
        assert_eq!(meta.get(3), Some(CmpValuesRef::U64((7, 8, false))));
        assert_eq!(meta.get(4), Some(CmpValuesRef::U128((9, 10, true))));
        assert_eq!(
            meta.get(5),
            Some(CmpValuesRef::Bytes((&long_a[..], &long_b[..])))
        );
        assert_eq!(meta.get(6), None);
        assert_eq!(meta.iter().len(), 6);
        assert_eq!(meta.iter().count(), 6);

        meta.clear();
        assert!(meta.is_empty());
        assert_eq!(meta.get(0), None);
    }

    #[test]
    fn test_cmp_values_serde_discriminants_preserved() {
        let cases = [
            (0u8, CmpValues::U8((1, 2, false))),
            (1u8, CmpValues::U16((3, 4, false))),
            (2u8, CmpValues::U32((5, 6, false))),
            (3u8, CmpValues::U64((7, 8, false))),
            (
                4u8,
                CmpValues::Bytes((CmplogBytes::from_slice(b"a"), CmplogBytes::from_slice(b"b"))),
            ),
            (5u8, CmpValues::U128((9, 10, true))),
        ];
        for (expected_disc, val) in cases {
            let encoded = postcard::to_allocvec(&val).unwrap();
            assert_eq!(encoded[0], expected_disc);
            let decoded: CmpValues = postcard::from_bytes(&encoded).unwrap();
            assert_eq!(decoded, val);
        }
    }

    #[test]
    fn test_aflpp_cmp_values_metadata_dup_keys_clear_paired_and_lying_iter() {
        struct LyingIter<I> {
            inner: I,
            claimed_len: usize,
        }

        impl<I: Iterator> Iterator for LyingIter<I> {
            type Item = I::Item;
            fn next(&mut self) -> Option<Self::Item> {
                self.inner.next()
            }
            fn size_hint(&self) -> (usize, Option<usize>) {
                (self.claimed_len, Some(self.claimed_len))
            }
        }

        impl<I: Iterator> ExactSizeIterator for LyingIter<I> {
            fn len(&self) -> usize {
                self.claimed_len
            }
        }

        let hdr =
            |hits: u16, shape: u16| AflppCmpLogHeader::new_with_raw_value(hits | (shape << 6));
        let mut meta = AflppCmpValuesMetadata::new();

        // Duplicate `idx` updates header & span in place without desyncing `headers` vs `orig_len`.
        meta.push_orig_u32(7, hdr(1, 3), [(1u32, 2u32)].into_iter());
        meta.push_orig_u32(9, hdr(1, 3), [(10u32, 20u32)].into_iter());
        meta.push_orig_u64(7, hdr(2, 7), [(100u64, 200u64), (300, 400)].into_iter());
        assert_eq!(meta.orig_len(), 2);
        assert_eq!(meta.headers().len(), 2);
        assert_eq!(meta.headers()[0].0, 7);
        assert_eq!(meta.headers()[0].1.raw_value(), hdr(2, 7).raw_value());
        assert_eq!(meta.headers()[1].0, 9);
        assert_eq!(meta.headers()[1].1.raw_value(), hdr(1, 3).raw_value());
        assert_eq!(
            meta.orig_row(7),
            Some(CmpRowRef::U64(&[(100, 200), (300, 400)]))
        );

        // `iter_paired_rows` yields only keys present in both `orig` and `new`, using the updated row.
        meta.push_new_u64(7, [(500u64, 600u64)].into_iter());
        meta.push_new_u32(99, [(1u32, 2u32)].into_iter());
        assert_eq!(meta.new_len(), 2);
        let paired: Vec<_> = meta.iter_paired_rows().collect();
        assert_eq!(paired.len(), 1);
        assert_eq!(paired[0].0, 7);
        assert_eq!(paired[0].1.raw_value(), hdr(2, 7).raw_value());
        assert_eq!(paired[0].2, CmpRowRef::U64(&[(100, 200), (300, 400)]));
        assert_eq!(paired[0].3, CmpRowRef::U64(&[(500, 600)]));

        // `clear_new` keeps `orig`; `clear_orig` keeps `new`.
        meta.clear_new();
        assert_eq!(meta.new_len(), 0);
        assert_eq!(meta.orig_len(), 2);
        assert!(meta.iter_paired_rows().next().is_none());

        meta.push_new_u32(9, [(11u32, 22u32)].into_iter());
        meta.clear_orig();
        assert_eq!(meta.orig_len(), 0);
        assert_eq!(meta.headers().len(), 0);
        assert!(meta.orig_row(7).is_none());
        assert_eq!(meta.new_row(9), Some(CmpRowRef::U32(&[(11, 22)])));

        // Lying `ExactSizeIterator` (over-reporting, under-reporting, reporting 0, and empty).
        meta.push_orig_u32(
            1,
            hdr(2, 3),
            LyingIter {
                inner: [(1u32, 2u32), (3, 4)].into_iter(),
                claimed_len: 10,
            },
        );
        assert_eq!(meta.orig_row(1), Some(CmpRowRef::U32(&[(1, 2), (3, 4)])));

        meta.push_orig_u32(
            2,
            hdr(3, 3),
            LyingIter {
                inner: [(5u32, 6u32), (7, 8), (9, 10)].into_iter(),
                claimed_len: 1,
            },
        );
        assert_eq!(
            meta.orig_row(2),
            Some(CmpRowRef::U32(&[(5, 6), (7, 8), (9, 10)]))
        );

        meta.push_orig_u32(
            3,
            hdr(1, 3),
            LyingIter {
                inner: [(11u32, 12u32)].into_iter(),
                claimed_len: 0,
            },
        );
        assert_eq!(meta.orig_row(3), Some(CmpRowRef::U32(&[(11, 12)])));

        meta.push_orig_u32(
            4,
            hdr(1, 3),
            LyingIter {
                inner: core::iter::empty::<(u32, u32)>(),
                claimed_len: 5,
            },
        );
        assert!(meta.orig_row(4).is_none());

        meta.push_orig_bytes(
            5,
            hdr(1, 4),
            LyingIter {
                inner: [(b"hello".as_slice(), b"world".as_slice())].into_iter(),
                claimed_len: 0,
            },
        );
        assert_eq!(
            meta.orig_row(5).and_then(|r| r.get(0)),
            Some(CmpValuesRef::Bytes((b"hello", b"world")))
        );
        assert_eq!(meta.orig_len(), meta.headers().len());
    }
}
