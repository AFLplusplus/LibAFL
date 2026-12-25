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
        let mk = |v0, v1, mask| Some(MaskedCmpValues { v0, v1, mask });
        match *self {
            CmpValues::U8((a, b, _)) => mk(u128::from(a), u128::from(b), u128::from(u8::MAX)),
            CmpValues::U16((a, b, _)) => mk(u128::from(a), u128::from(b), u128::from(u16::MAX)),
            CmpValues::U32((a, b, _)) => mk(u128::from(a), u128::from(b), u128::from(u32::MAX)),
            CmpValues::U64((a, b, _)) => mk(u128::from(a), u128::from(b), u128::from(u64::MAX)),
            CmpValues::U128((a, b, _)) => mk(a, b, u128::MAX),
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

/// Packed byte-pair arena shared by [`CmpValuesMetadata`] and [`AflppCmpValuesMetadata`].
#[derive(Debug, Default)]
struct BytesArena {
    data: Vec<u8>,
    pairs: Vec<(u32, u16, u16)>,
}

impl BytesArena {
    #[inline]
    fn clear(&mut self) {
        self.data.clear();
        self.pairs.clear();
    }

    #[inline]
    fn len(&self) -> usize {
        self.pairs.len()
    }

    #[inline]
    fn reserve(&mut self, additional_pairs: usize, additional_bytes: usize) {
        self.pairs.reserve(additional_pairs);
        self.data.reserve(additional_bytes);
    }

    /// Appends `(v0, v1)` (clamping each slice to `u16::MAX`), returning `false` if the arena
    /// would exceed `u32::MAX` bytes.
    #[inline]
    fn push(&mut self, v0: &[u8], v1: &[u8]) -> bool {
        let l0 = v0.len().min(usize::from(u16::MAX));
        let l1 = v1.len().min(usize::from(u16::MAX));
        let Ok(off) = u32::try_from(self.data.len()) else {
            return false;
        };
        if self
            .data
            .len()
            .checked_add(l0 + l1)
            .is_none_or(|end| u32::try_from(end).is_err())
        {
            return false;
        }
        self.data.extend_from_slice(&v0[..l0]);
        self.data.extend_from_slice(&v1[..l1]);
        self.pairs.push((off, l0 as u16, l1 as u16));
        true
    }

    #[inline]
    fn get(&self, idx: usize) -> Option<(&[u8], &[u8])> {
        let &(off, l0, l1) = self.pairs.get(idx)?;
        let start = off as usize;
        let mid = start + usize::from(l0);
        Some((
            &self.data[start..mid],
            &self.data[mid..mid + usize::from(l1)],
        ))
    }

    #[inline]
    fn row(&self, start: usize, end: usize) -> CmpBytesRow<'_> {
        CmpBytesRow {
            arena: &self.data,
            pairs: &self.pairs[start..end],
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
    bytes: BytesArena,
}

libafl_bolts::impl_serdeany!(CmpValuesMetadata);

macro_rules! impl_cmp_bucket_methods {
    ($(($push:ident, $reserve:ident, $field:ident, $ty:ty, $bits:literal)),+ $(,)?) => {
        $(
            #[doc = concat!("Pushes a ", $bits, "-bit comparison.")]
            #[inline]
            pub fn $push(&mut self, v0: $ty, v1: $ty, v0_is_const: bool) {
                self.$field.push((v0, v1, v0_is_const));
            }

            #[doc = concat!("Reserves capacity for `additional` `", stringify!($ty), "` entries.")]
            #[inline]
            pub fn $reserve(&mut self, additional: usize) {
                self.$field.reserve(additional);
            }
        )+
    };
}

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
        self.bytes.clear();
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
            + self.bytes.len()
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
        self.bytes.get(idx).map(CmpValuesRef::Bytes)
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

    impl_cmp_bucket_methods!(
        (push_u8, reserve_u8, u8s, u8, "8"),
        (push_u16, reserve_u16, u16s, u16, "16"),
        (push_u32, reserve_u32, u32s, u32, "32"),
        (push_u64, reserve_u64, u64s, u64, "64"),
        (push_u128, reserve_u128, u128s, u128, "128"),
    );

    /// Pushes a byte-slice comparison into the packed byte arena (clamping operands longer than
    /// `u16::MAX` and silently dropping if the arena reaches `u32::MAX` bytes).
    #[inline]
    pub fn push_bytes(&mut self, v0: &[u8], v1: &[u8]) {
        self.bytes.push(v0, v1);
    }

    /// Reserves capacity for `additional_pairs` byte pairs and `additional_bytes` arena bytes.
    #[inline]
    pub fn reserve_bytes(&mut self, additional_pairs: usize, additional_bytes: usize) {
        self.bytes.reserve(additional_pairs, additional_bytes);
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
    bytes: BytesArena,
}

impl AflppCmpLogArena {
    fn clear(&mut self) {
        self.u8s.clear();
        self.u16s.clear();
        self.u32s.clear();
        self.u64s.clear();
        self.u128s.clear();
        self.bytes.clear();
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
            CmpRowKind::Bytes => CmpRowRef::Bytes(self.bytes.row(s, e)),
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
    fn push_bytes_row<'a>(
        &mut self,
        iter: impl ExactSizeIterator<Item = (&'a [u8], &'a [u8])>,
    ) -> Option<CmpRowSpan> {
        let start = u32::try_from(self.bytes.len()).ok()?;
        self.bytes.pairs.reserve(iter.len());
        let mut pushed = 0u32;
        for (v0, v1) in iter {
            if pushed == u32::MAX
                || start.checked_add(pushed + 1).is_none()
                || u32::try_from(self.bytes.len()).is_err()
                || !self.bytes.push(v0, v1)
            {
                break;
            }
            pushed += 1;
        }
        (pushed > 0).then_some(CmpRowSpan {
            kind: CmpRowKind::Bytes,
            start,
            len: pushed,
        })
    }

    fn push_values_row(&mut self, values: &[CmpValues]) -> Option<CmpRowSpan> {
        const HETEROGENEOUS: &str =
            "AflppCmpValuesMetadata rows must contain homogeneous CmpValues variants";
        macro_rules! push_int {
            ($vec:expr, $kind:ident, $var:ident) => {
                Self::push_typed_row(
                    $vec,
                    CmpRowKind::$kind,
                    values.iter().map(|v| match *v {
                        CmpValues::$var((a, b, _)) => (a, b),
                        _ => panic!("{HETEROGENEOUS}"),
                    }),
                )
            };
        }
        match values.first()? {
            CmpValues::U8(_) => push_int!(&mut self.u8s, U8, U8),
            CmpValues::U16(_) => push_int!(&mut self.u16s, U16, U16),
            CmpValues::U32(_) => push_int!(&mut self.u32s, U32, U32),
            CmpValues::U64(_) => push_int!(&mut self.u64s, U64, U64),
            CmpValues::U128(_) => push_int!(&mut self.u128s, U128, U128),
            CmpValues::Bytes(_) => self.push_bytes_row(values.iter().map(|v| match v {
                CmpValues::Bytes((a, b)) => (a.to_slice(), b.to_slice()),
                _ => panic!("{HETEROGENEOUS}"),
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

macro_rules! impl_aflpp_push_int {
    ($(($orig_fn:ident, $new_fn:ident, $field:ident, $kind:ident, $ty:ty, $bits:literal)),+ $(,)?) => {
        $(
            #[doc = concat!("Inserts a homogeneous row of ", $bits, "-bit comparisons for the original run.")]
            #[inline]
            pub fn $orig_fn(
                &mut self,
                idx: usize,
                header: AflppCmpLogHeader,
                iter: impl ExactSizeIterator<Item = ($ty, $ty)>,
            ) {
                if let Some(span) =
                    AflppCmpLogArena::push_typed_row(&mut self.orig.$field, CmpRowKind::$kind, iter)
                {
                    self.record_orig_header(idx, header, span);
                }
            }

            #[doc = concat!("Inserts a homogeneous row of ", $bits, "-bit comparisons for the mutated run.")]
            #[inline]
            pub fn $new_fn(&mut self, idx: usize, iter: impl ExactSizeIterator<Item = ($ty, $ty)>) {
                if let Some(span) =
                    AflppCmpLogArena::push_typed_row(&mut self.new.$field, CmpRowKind::$kind, iter)
                {
                    self.new_rows.insert(idx, span);
                }
            }
        )+
    };
}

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

    impl_aflpp_push_int!(
        (push_orig_u8, push_new_u8, u8s, U8, u8, "8"),
        (push_orig_u16, push_new_u16, u16s, U16, u16, "16"),
        (push_orig_u32, push_new_u32, u32s, U32, u32, "32"),
        (push_orig_u64, push_new_u64, u64s, U64, u64, "64"),
        (push_orig_u128, push_new_u128, u128s, U128, u128, "128"),
    );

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
    fn test_cmplog_bytes_eq_serde_and_bounds() {
        #[cfg(not(feature = "std"))]
        extern crate std;

        #[derive(Serialize)]
        struct Wire {
            buf: [u8; MAX_LEN],
            len: u8,
        }

        let mk = |fill: u8, len: u8| {
            let mut buf = [fill; MAX_LEN];
            buf[..4].copy_from_slice(b"test");
            (buf, CmplogBytes::from_buf_and_len(buf, len))
        };
        let (dirty, a) = mk(0xAA, 4);
        let (_, b) = mk(0x55, 4);
        assert_eq!(a, b);
        assert_eq!(a.to_slice(), b"test");
        assert!(a.buf[4..].iter().all(|&byte| byte == 0));
        assert!(b.buf[4..].iter().all(|&byte| byte == 0));
        // Same zero-padded bytes with a different length must remain unequal.
        assert_ne!(a, mk(0, 5).1);

        let empty = CmplogBytes::from_buf_and_len([0xFF; MAX_LEN], 0);
        assert_eq!(
            (empty.to_slice(), empty.buf),
            (b"".as_slice(), [0; MAX_LEN])
        );
        assert_eq!(
            CmplogBytes::from_buf_and_len([0x42; MAX_LEN], MAX_LEN_U8).to_slice(),
            &[0x42; MAX_LEN]
        );

        // Wire format matches `{ buf: [u8; MAX_LEN], len: u8 }` and zeroes trailing bytes.
        let clean_wire = Wire { buf: a.buf, len: 4 };
        let encoded_pc = postcard::to_allocvec(&a).unwrap();
        assert_eq!(encoded_pc.len(), MAX_LEN + 1);
        assert_eq!(encoded_pc, postcard::to_allocvec(&clean_wire).unwrap());
        assert_eq!(
            serde_json::to_string(&a).unwrap(),
            serde_json::to_string(&clean_wire).unwrap()
        );

        let dirty_wire = Wire { buf: dirty, len: 4 };
        let dec_pc: CmplogBytes =
            postcard::from_bytes(&postcard::to_allocvec(&dirty_wire).unwrap()).unwrap();
        let dec_json: CmplogBytes =
            serde_json::from_str(&serde_json::to_string(&dirty_wire).unwrap()).unwrap();
        assert_eq!((dec_pc, dec_json), (a, a));
        assert!(dec_pc.buf[4..].iter().all(|&byte| byte == 0));
        assert!(dec_json.buf[4..].iter().all(|&byte| byte == 0));

        for len in [0u8, MAX_LEN_U8] {
            let wire = Wire {
                buf: [0x7E; MAX_LEN],
                len,
            };
            let from_pc: CmplogBytes =
                postcard::from_bytes(&postcard::to_allocvec(&wire).unwrap()).unwrap();
            let from_json: CmplogBytes =
                serde_json::from_str(&serde_json::to_string(&wire).unwrap()).unwrap();
            assert_eq!(from_pc, CmplogBytes::from_buf_and_len([0x7E; MAX_LEN], len));
            assert_eq!(from_json, from_pc);
        }

        for len in [MAX_LEN_U8 + 1, u8::MAX] {
            let wire = Wire {
                buf: [0x11; MAX_LEN],
                len,
            };
            assert!(
                postcard::from_bytes::<CmplogBytes>(&postcard::to_allocvec(&wire).unwrap())
                    .is_err()
            );
            assert!(
                serde_json::from_str::<CmplogBytes>(&serde_json::to_string(&wire).unwrap())
                    .is_err()
            );
        }
        assert!(
            std::panic::catch_unwind(|| CmplogBytes::from_buf_and_len([1u8; MAX_LEN], 200))
                .is_err()
        );

        for slice in [b"".as_slice(), b"a", b"test", &[0x55; MAX_LEN]] {
            let b = CmplogBytes::from_slice(slice);
            assert_eq!(b.to_slice(), slice);
            assert!(b.buf[slice.len()..].iter().all(|&byte| byte == 0));
        }
    }

    #[test]
    fn test_cmp_values_metadata_loop_filter_and_single_decode() {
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

        let u32_v = |v: u32| Some(CmpValues::U32((v, 0, false)));
        let bytes_v = |a: &[u8], b: &[u8]| {
            Some(CmpValues::Bytes((
                CmplogBytes::from_slice(a),
                CmplogBytes::from_slice(b),
            )))
        };

        // 12 routine entries must decode each entry exactly once (12 calls, not 24).
        let rtn_row: Vec<_> = (0..12u8)
            .map(|i| bytes_v(&[b'a' + i, b'b'], &[b'x' + i, b'y']))
            .collect();
        let map = CountingMap {
            rows: vec![rtn_row],
            calls: Cell::new(0),
        };
        let mut meta = CmpValuesMetadata::new();
        meta.add_from(1, &map);
        assert_eq!((meta.len(), map.calls.get()), (12, 12));

        // Mixed rows: wrapped loop (dropped), non-loop (kept), leading/interior None with
        // consecutive ints (dropped), interior Bytes breaks `last` continuity (kept), and
        // numeric slot 0 followed by two Bytes (kept without hitting the `j <= 1` fast path).
        let rows = vec![
            [8u64, 9, 10, 3, 4, 5, 6, 7]
                .into_iter()
                .map(|v| Some(CmpValues::U64((v, 100, false))))
                .collect(),
            [10u64, 99, 42, 7, 1, 2, 3, 4, 5, 6, 8, 9]
                .into_iter()
                .map(|v| Some(CmpValues::U64((v, 100, false))))
                .collect(),
            vec![
                None,
                u32_v(1),
                u32_v(2),
                u32_v(3),
                u32_v(4),
                u32_v(5),
                u32_v(6),
            ],
            vec![u32_v(1), u32_v(2), None, u32_v(3), u32_v(4), u32_v(5)],
            vec![
                u32_v(1),
                u32_v(2),
                bytes_v(b"ab", b"cd"),
                u32_v(3),
                u32_v(4),
                u32_v(5),
            ],
            vec![
                u32_v(1),
                bytes_v(b"ef", b"gh"),
                bytes_v(b"ij", b"kl"),
                u32_v(2),
                u32_v(3),
            ],
        ];
        let map = CountingMap {
            rows: rows.clone(),
            calls: Cell::new(0),
        };
        meta.add_from(rows.len(), &map);
        assert_eq!(
            (
                meta.len(),
                meta.u32s.len(),
                meta.u64s.len(),
                meta.bytes.len()
            ),
            (23, 8, 12, 3)
        );
        assert!(
            meta.iter()
                .any(|v| v == CmpValuesRef::Bytes((b"ef", b"gh")))
        );
        assert!(
            meta.iter()
                .any(|v| v == CmpValuesRef::Bytes((b"ij", b"kl")))
        );

        // Width-masked wraparound loop counters across u8..=u128 must all be filtered out.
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
        meta.add_from(
            wrap_rows.len(),
            &CountingMap {
                rows: wrap_rows,
                calls: Cell::new(0),
            },
        );
        assert!(meta.is_empty());
    }

    #[test]
    fn test_cmp_values_metadata_buckets_and_serde() {
        let mut meta = CmpValuesMetadata::new();
        meta.push_u8(1, 2, true);
        meta.push_u16(3, 4, false);
        meta.push_u32(5, 6, true);
        meta.push_u64(7, 8, false);
        meta.push_u128(9, 10, true);
        let (long_a, long_b) = ([b'A'; 64], [b'B'; 48]);
        meta.push_bytes(&long_a, &long_b);

        let expected = [
            CmpValuesRef::U8((1, 2, true)),
            CmpValuesRef::U16((3, 4, false)),
            CmpValuesRef::U32((5, 6, true)),
            CmpValuesRef::U64((7, 8, false)),
            CmpValuesRef::U128((9, 10, true)),
            CmpValuesRef::Bytes((&long_a[..], &long_b[..])),
        ];
        assert_eq!((meta.len(), meta.iter().len()), (6, 6));
        assert_eq!(meta.iter().collect::<Vec<_>>(), expected);
        assert_eq!(meta.get(6), None);
        meta.clear();
        assert!(meta.is_empty() && meta.get(0).is_none());

        // Binary serde discriminants 0..=4 preserved and U128 appended at 5.
        for (disc, val) in [
            (0u8, CmpValues::U8((1, 2, false))),
            (1, CmpValues::U16((3, 4, false))),
            (2, CmpValues::U32((5, 6, false))),
            (3, CmpValues::U64((7, 8, false))),
            (
                4,
                CmpValues::Bytes((CmplogBytes::from_slice(b"a"), CmplogBytes::from_slice(b"b"))),
            ),
            (5, CmpValues::U128((9, 10, true))),
        ] {
            let enc = postcard::to_allocvec(&val).unwrap();
            assert_eq!(enc[0], disc);
            assert_eq!(postcard::from_bytes::<CmpValues>(&enc).unwrap(), val);
        }
    }

    #[test]
    fn test_aflpp_cmp_values_metadata_dup_keys_clear_paired_and_lying_iter() {
        struct LyingIter<I>(I, usize);
        impl<I: Iterator> Iterator for LyingIter<I> {
            type Item = I::Item;
            fn next(&mut self) -> Option<Self::Item> {
                self.0.next()
            }
            fn size_hint(&self) -> (usize, Option<usize>) {
                (self.1, Some(self.1))
            }
        }
        impl<I: Iterator> ExactSizeIterator for LyingIter<I> {
            fn len(&self) -> usize {
                self.1
            }
        }

        let hdr =
            |hits: u16, shape: u16| AflppCmpLogHeader::new_with_raw_value(hits | (shape << 6));
        let mut meta = AflppCmpValuesMetadata::new();

        // Duplicate `idx` updates header & span in place without desyncing `headers` vs `orig_len`.
        meta.push_orig_u32(7, hdr(1, 3), [(1, 2)].into_iter());
        meta.push_orig_u32(9, hdr(1, 3), [(10, 20)].into_iter());
        meta.push_orig_u64(7, hdr(2, 7), [(100, 200), (300, 400)].into_iter());
        assert_eq!((meta.orig_len(), meta.headers().len()), (2, 2));
        assert_eq!(
            meta.headers()
                .iter()
                .map(|&(i, h)| (i, h.raw_value()))
                .collect::<Vec<_>>(),
            vec![(7, hdr(2, 7).raw_value()), (9, hdr(1, 3).raw_value())]
        );
        assert_eq!(
            meta.orig_row(7),
            Some(CmpRowRef::U64(&[(100, 200), (300, 400)]))
        );

        // `iter_paired_rows` yields only keys present in both `orig` and `new`, using updated row.
        meta.push_new_u64(7, [(500, 600)].into_iter());
        meta.push_new_u32(99, [(1, 2)].into_iter());
        assert_eq!(meta.new_len(), 2);
        let paired: Vec<_> = meta.iter_paired_rows().collect();
        assert_eq!(paired.len(), 1);
        assert_eq!(
            (
                paired[0].0,
                paired[0].1.raw_value(),
                paired[0].2,
                paired[0].3
            ),
            (
                7,
                hdr(2, 7).raw_value(),
                CmpRowRef::U64(&[(100, 200), (300, 400)]),
                CmpRowRef::U64(&[(500, 600)])
            )
        );

        // `clear_new` keeps `orig`; `clear_orig` keeps `new`.
        meta.clear_new();
        assert_eq!((meta.new_len(), meta.orig_len()), (0, 2));
        assert!(meta.iter_paired_rows().next().is_none());

        meta.push_new_u32(9, [(11, 22)].into_iter());
        meta.clear_orig();
        assert_eq!((meta.orig_len(), meta.headers().len()), (0, 0));
        assert!(meta.orig_row(7).is_none());
        assert_eq!(meta.new_row(9), Some(CmpRowRef::U32(&[(11, 22)])));

        // Lying `ExactSizeIterator`: over-reporting, under-reporting, 0, empty, and bytes.
        meta.push_orig_u32(1, hdr(2, 3), LyingIter([(1, 2), (3, 4)].into_iter(), 10));
        meta.push_orig_u32(
            2,
            hdr(3, 3),
            LyingIter([(5, 6), (7, 8), (9, 10)].into_iter(), 1),
        );
        meta.push_orig_u32(3, hdr(1, 3), LyingIter([(11, 12)].into_iter(), 0));
        meta.push_orig_u32(4, hdr(1, 3), LyingIter(core::iter::empty(), 5));
        meta.push_orig_bytes(
            5,
            hdr(1, 4),
            LyingIter([(b"hello".as_slice(), b"world".as_slice())].into_iter(), 0),
        );
        assert_eq!(meta.orig_row(1), Some(CmpRowRef::U32(&[(1, 2), (3, 4)])));
        assert_eq!(
            meta.orig_row(2),
            Some(CmpRowRef::U32(&[(5, 6), (7, 8), (9, 10)]))
        );
        assert_eq!(meta.orig_row(3), Some(CmpRowRef::U32(&[(11, 12)])));
        assert!(meta.orig_row(4).is_none());
        assert_eq!(
            meta.orig_row(5).and_then(|r| r.get(0)),
            Some(CmpValuesRef::Bytes((b"hello", b"world")))
        );
        assert_eq!(meta.orig_len(), meta.headers().len());
    }
}
