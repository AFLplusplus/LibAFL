//! The `CmpObserver` provides access to the logged values of CMP instructions
use alloc::{borrow::Cow, vec::Vec};
use core::{fmt::Debug, ops::Range};

use arbitrary_int::{u1, u4, u5, u6};
use bitbybit::bitfield;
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

impl TryFrom<RawCmplogBytes> for CmplogBytes {
    type Error = &'static str;

    fn try_from(raw: RawCmplogBytes) -> Result<Self, Self::Error> {
        if usize::from(raw.len) > Self::MAX_LEN {
            return Err("CmplogBytes len exceeds MAX_LEN (32)");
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

impl CmpValues {
    /// Returns if the values are numericals
    #[must_use]
    pub fn is_numeric(&self) -> bool {
        !matches!(self, CmpValues::Bytes(_))
    }

    /// Converts `U8`..=`U64` to a `u64` tuple (returns `None` for `U128` and `Bytes`).
    #[must_use]
    pub fn to_u64_tuple(&self) -> Option<(u64, u64, bool)> {
        match *self {
            CmpValues::U8(t) => Some((u64::from(t.0), u64::from(t.1), t.2)),
            CmpValues::U16(t) => Some((u64::from(t.0), u64::from(t.1), t.2)),
            CmpValues::U32(t) => Some((u64::from(t.0), u64::from(t.1), t.2)),
            CmpValues::U64(t) => Some(t),
            CmpValues::U128(_) | CmpValues::Bytes(_) => None,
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

/// Converts a borrowed [`CmpValuesRef`] into an owned [`CmpValues`], clamping bytes to
/// [`CmplogBytes::MAX_LEN`].
impl From<CmpValuesRef<'_>> for CmpValues {
    #[inline]
    fn from(val: CmpValuesRef<'_>) -> Self {
        match val {
            CmpValuesRef::U8(v) => Self::U8(v),
            CmpValuesRef::U16(v) => Self::U16(v),
            CmpValuesRef::U32(v) => Self::U32(v),
            CmpValuesRef::U64(v) => Self::U64(v),
            CmpValuesRef::U128(v) => Self::U128(v),
            CmpValuesRef::Bytes((v0, v1)) => Self::Bytes((
                CmplogBytes::from_slice(&v0[..v0.len().min(CmplogBytes::MAX_LEN)]),
                CmplogBytes::from_slice(&v1[..v1.len().min(CmplogBytes::MAX_LEN)]),
            )),
        }
    }
}

#[derive(Debug, Copy, Clone)]
struct BytesPair {
    start: usize,
    v0_len: usize,
    v1_len: usize,
}

impl BytesPair {
    #[inline]
    fn slices(self, arena: &[u8]) -> (&[u8], &[u8]) {
        arena[self.start..][..self.v0_len + self.v1_len].split_at(self.v0_len)
    }
}

#[derive(Debug, Default)]
struct BytesArena {
    data: Vec<u8>,
    pairs: Vec<BytesPair>,
}

impl BytesArena {
    fn clear(&mut self) {
        self.data.clear();
        self.pairs.clear();
    }
    fn push(&mut self, v0: &[u8], v1: &[u8]) {
        self.pairs.push(BytesPair {
            start: self.data.len(),
            v0_len: v0.len(),
            v1_len: v1.len(),
        });
        self.data.extend_from_slice(v0);
        self.data.extend_from_slice(v1);
    }
    fn push_row<'a>(&mut self, row: impl Iterator<Item = (&'a [u8], &'a [u8])>) -> Range<usize> {
        let start = self.pairs.len();
        row.for_each(|(v0, v1)| self.push(v0, v1));
        start..self.pairs.len()
    }
}

#[derive(Debug, Default)]
struct TypedCmpArena<U16, U32, U64, U128> {
    u16s: Vec<U16>,
    u32s: Vec<U32>,
    u64s: Vec<U64>,
    u128s: Vec<U128>,
    bytes: BytesArena,
}

impl<U16, U32, U64, U128> TypedCmpArena<U16, U32, U64, U128> {
    fn clear(&mut self) {
        self.u16s.clear();
        self.u32s.clear();
        self.u64s.clear();
        self.u128s.clear();
        self.bytes.clear();
    }
    fn len(&self) -> usize {
        self.u16s.len()
            + self.u32s.len()
            + self.u64s.len()
            + self.u128s.len()
            + self.bytes.pairs.len()
    }
}

type ConstPair<T> = (T, T, bool);
type CmpValuesArena =
    TypedCmpArena<ConstPair<u16>, ConstPair<u32>, ConstPair<u64>, ConstPair<u128>>;

/// Compact metadata holding comparison operands logged during an execution.
///
/// Operands are stored in typed vectors plus a packed byte arena instead of a padded
/// `Vec<CmpValues>`, supporting arbitrary-length byte slices.
/// Iteration order is grouped by operand type (`U8`, `U16`, `U32`, `U64`, `U128`, `Bytes`).
#[derive(Debug, Default, Serialize, Deserialize)]
#[cfg_attr(
    any(not(feature = "serdeany_autoreg"), miri),
    expect(clippy::unsafe_derive_deserialize)
)] // for SerdeAny
pub struct CmpValuesMetadata {
    #[serde(skip)]
    u8s: Vec<ConstPair<u8>>,
    #[serde(skip)]
    arena: CmpValuesArena,
}

libafl_bolts::impl_serdeany!(CmpValuesMetadata);

macro_rules! impl_cmp_push {
    ($(($push:ident, $ty:ty, $bits:literal, $($field:ident).+)),+ $(,)?) => {
        $(
            #[doc = concat!("Pushes a ", $bits, "-bit comparison.")]
            #[inline]
            pub fn $push(&mut self, v0: $ty, v1: $ty, v0_is_const: bool) {
                self.$($field).+.push((v0, v1, v0_is_const));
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
        self.arena.clear();
    }

    /// Total number of logged comparisons across all types.
    #[must_use]
    #[inline]
    pub fn len(&self) -> usize {
        self.u8s.len() + self.arena.len()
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
        macro_rules! check {
            ($v:expr, $var:ident) => {
                if let Some(&val) = $v.get(idx) {
                    return Some(CmpValuesRef::$var(val));
                }
                idx -= $v.len();
            };
        }
        check!(self.u8s, U8);
        check!(self.arena.u16s, U16);
        check!(self.arena.u32s, U32);
        check!(self.arena.u64s, U64);
        check!(self.arena.u128s, U128);
        let p = self.arena.bytes.pairs.get(idx)?;
        Some(CmpValuesRef::Bytes(p.slices(&self.arena.bytes.data)))
    }

    /// Iterates over all stored comparisons grouped by operand type.
    #[must_use]
    pub fn iter(&self) -> CmpValuesIter<'_> {
        CmpValuesIter {
            meta: self,
            range: 0..self.len(),
        }
    }
    /// Pushes a [`CmpValues`] entry into the corresponding typed bucket.
    #[inline]
    #[expect(clippy::needless_pass_by_value)]
    pub fn push(&mut self, val: CmpValues) {
        match val {
            CmpValues::U8(v) => self.u8s.push(v),
            CmpValues::U16(v) => self.arena.u16s.push(v),
            CmpValues::U32(v) => self.arena.u32s.push(v),
            CmpValues::U64(v) => self.arena.u64s.push(v),
            CmpValues::U128(v) => self.arena.u128s.push(v),
            CmpValues::Bytes((v0, v1)) => self.push_bytes(v0.to_slice(), v1.to_slice()),
        }
    }
    impl_cmp_push!(
        (push_u8, u8, "8", u8s),
        (push_u16, u16, "16", arena.u16s),
        (push_u32, u32, "32", arena.u32s),
        (push_u64, u64, "64", arena.u64s),
        (push_u128, u128, "128", arena.u128s),
    );
    /// Pushes a byte-slice comparison into the packed byte arena.
    #[inline]
    pub fn push_bytes(&mut self, v0: &[u8], v1: &[u8]) {
        self.arena.bytes.push(v0, v1);
    }
    /// Add comparisons to a metadata from a `CmpObserver`.
    pub fn add_from<CM: CmpMap>(&mut self, usable_count: usize, cmp_map: &CM) {
        self.clear();
        let mut idx = 0;
        while let Some(i) = cmp_map.next_usable_idx(idx..usable_count) {
            idx = i + 1;
            let execs = cmp_map.usable_executions_for(i);
            if execs > 0 {
                cmp_map.extract_row(i, execs, self);
            }
        }
    }
}

/// Unsigned integer width supported by [`is_loop_counter`].
pub trait LoopCounterInt: Copy + Eq + private::Sealed {
    /// Additive step of one.
    const ONE: Self;
    /// Wrapping difference `(self - rhs) & mask`.
    #[must_use]
    fn masked_sub(self, rhs: Self, mask: Self) -> Self;
}
mod private {
    pub trait Sealed {}
    impl Sealed for u64 {}
    impl Sealed for u128 {}
}
impl LoopCounterInt for u64 {
    const ONE: Self = 1;
    #[inline]
    fn masked_sub(self, rhs: Self, mask: Self) -> Self {
        self.wrapping_sub(rhs) & mask
    }
}
impl LoopCounterInt for u128 {
    const ONE: Self = 1;
    #[inline]
    fn masked_sub(self, rhs: Self, mask: Self) -> Self {
        self.wrapping_sub(rhs) & mask
    }
}

/// Shortest logged row that is checked for being a loop counter.
const MIN_LOOP_ROW: usize = 5;

/// Whether a row of logged operand pairs looks like a loop counter: one side steps by one, in
/// one direction, in all but one of the steps (one wrap mismatch allowed, wrapping at `mask`).
#[inline]
pub fn is_loop_counter<T: LoopCounterInt>(
    mut row: impl ExactSizeIterator<Item = [T; 2]>,
    mask: T,
) -> bool {
    if row.len() < MIN_LOOP_ROW {
        return false;
    }
    let Some(mut last) = row.next() else {
        return false;
    };
    let threshold = row.len() - 1;
    let (mut up, mut down) = ([0usize; 2], [0usize; 2]);
    while let Some(cur) = row.next() {
        for side in 0..2 {
            let step = cur[side].masked_sub(last[side], mask);
            up[side] += usize::from(step == T::ONE);
            down[side] += usize::from(step == mask);
        }
        last = cur;
        if up[0].max(up[1]).max(down[0]).max(down[1]) + row.len() < threshold {
            return false;
        }
    }
    true
}

fn is_loop_row(row: &[CmpValues]) -> bool {
    if row.len() < MIN_LOOP_ROW || row.iter().any(|v| !v.is_numeric()) {
        return false;
    }
    let u64_pair = |v: &CmpValues| {
        let (a, b, _) = v.to_u64_tuple().expect("checked <=64-bit numeric");
        [a, b]
    };
    let mask64 = match row[0] {
        CmpValues::U8(_) => Some(u64::from(u8::MAX)),
        CmpValues::U16(_) => Some(u64::from(u16::MAX)),
        CmpValues::U32(_) => Some(u64::from(u32::MAX)),
        CmpValues::U64(_) => Some(u64::MAX),
        CmpValues::U128(_) | CmpValues::Bytes(_) => None,
    };
    if let Some(mask) = mask64
        && !row.iter().any(|v| matches!(v, CmpValues::U128(_)))
    {
        return is_loop_counter(row.iter().map(u64_pair), mask);
    }
    let u128_pair = |v: &CmpValues| match *v {
        CmpValues::U128((a, b, _)) => [a, b],
        ref o => u64_pair(o).map(u128::from),
    };
    is_loop_counter(
        row.iter().map(u128_pair),
        mask64.map_or(u128::MAX, u128::from),
    )
}

/// Iterator over [`CmpValuesRef`] items in a [`CmpValuesMetadata`].
#[derive(Debug, Clone)]
pub struct CmpValuesIter<'a> {
    meta: &'a CmpValuesMetadata,
    range: Range<usize>,
}

impl<'a> Iterator for CmpValuesIter<'a> {
    type Item = CmpValuesRef<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.meta.get(self.range.next()?)
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.range.size_hint()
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

    /// Appends up to `execs` logged comparisons at `idx` to `meta`, unless they are a loop counter.
    ///
    /// Callers should pass `execs <= self.usable_executions_for(idx)`. Maps may override this to
    /// avoid intermediate [`CmpValues`]; overrides must clamp `execs` to their row capacity.
    fn extract_row(&self, idx: usize, execs: usize, meta: &mut CmpValuesMetadata) {
        let row: Vec<_> = (0..execs).filter_map(|j| self.values_of(idx, j)).collect();
        if !is_loop_row(&row) {
            for val in row {
                meta.push(val);
            }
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
        let len = self.cmp_map.as_ref().len();
        match &self.size {
            None => len,
            Some(o) => (*o.as_ref()).min(len),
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

/// Borrowed view of a homogeneous row of routine byte-pair comparisons stored in an
/// [`AflppCmpValuesMetadata`] byte arena.
#[derive(Debug, Copy, Clone)]
pub struct CmpBytesRow<'a> {
    arena: &'a [u8],
    pairs: &'a [BytesPair],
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
        Some(self.pairs.get(idx)?.slices(self.arena))
    }
    /// Iterates over all `(v0, v1)` byte-slice pairs in this row.
    #[inline]
    #[must_use = "iterators are lazy"]
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (&'a [u8], &'a [u8])> + 'a {
        let arena = self.arena;
        self.pairs.iter().map(move |p| p.slices(arena))
    }
}

impl PartialEq for CmpBytesRow<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}
impl Eq for CmpBytesRow<'_> {}

/// Typed borrowed view of a comparison row in [`AflppCmpValuesMetadata`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum CmpRowRef<'a> {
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

/// Location of a comparison row in an [`AflppCmpLogArena`].
#[derive(Debug, Clone)]
enum CmpRowSpan {
    U16(Range<usize>),
    U32(Range<usize>),
    U64(Range<usize>),
    U128(Range<usize>),
    Bytes(Range<usize>),
}

type AflppCmpLogArena = TypedCmpArena<(u16, u16), (u32, u32), (u64, u64), (u128, u128)>;

impl AflppCmpLogArena {
    #[inline]
    fn get_span(&self, span: &CmpRowSpan) -> CmpRowRef<'_> {
        match span {
            CmpRowSpan::U16(r) => CmpRowRef::U16(&self.u16s[r.clone()]),
            CmpRowSpan::U32(r) => CmpRowRef::U32(&self.u32s[r.clone()]),
            CmpRowSpan::U64(r) => CmpRowRef::U64(&self.u64s[r.clone()]),
            CmpRowSpan::U128(r) => CmpRowRef::U128(&self.u128s[r.clone()]),
            CmpRowSpan::Bytes(r) => CmpRowRef::Bytes(CmpBytesRow {
                arena: &self.bytes.data,
                pairs: &self.bytes.pairs[r.clone()],
            }),
        }
    }
}

fn push_span<T>(v: &mut Vec<T>, row: impl Iterator<Item = T>) -> Range<usize> {
    let start = v.len();
    v.extend(row);
    start..v.len()
}

/// Compact flat-arena state metadata holding comparison logs for AFL++ `RedQueen`.
///
/// Rows must be pushed in strictly ascending `idx` order after each `clear_*`. 8-bit comparisons
/// are not stored, as `RedQueen` leaves those to havoc.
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
    #[serde(skip)]
    orig: AflppCmpLogArena,
    #[serde(skip)]
    new_rows: Vec<(usize, CmpRowSpan)>,
    #[serde(skip)]
    new: AflppCmpLogArena,
}

libafl_bolts::impl_serdeany!(AflppCmpValuesMetadata);

macro_rules! impl_aflpp_push_int {
    ($(($orig_fn:ident, $new_fn:ident, $field:ident, $kind:ident, $ty:ty, $bits:literal)),+ $(,)?) => {
        $(
            #[doc = concat!("Inserts a row of ", $bits, "-bit comparisons for the original run.")]
            #[inline]
            pub fn $orig_fn(&mut self, idx: usize, header: AflppCmpLogHeader, row: impl Iterator<Item = ($ty, $ty)>) {
                let span = CmpRowSpan::$kind(push_span(&mut self.orig.$field, row));
                self.record_orig(idx, header, span);
            }
            #[doc = concat!("Inserts a row of ", $bits, "-bit comparisons for the mutated run.")]
            #[inline]
            pub fn $new_fn(&mut self, idx: usize, row: impl Iterator<Item = ($ty, $ty)>) {
                let span = CmpRowSpan::$kind(push_span(&mut self.new.$field, row));
                self.record_new(idx, span);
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
    /// Returns the typed comparison row for `idx` from the un-mutated run.
    #[must_use]
    #[inline]
    pub fn orig_row(&self, idx: usize) -> Option<CmpRowRef<'_>> {
        let slot = self.headers.binary_search_by_key(&idx, |row| row.0).ok()?;
        Some(self.orig.get_span(&self.orig_spans[slot]))
    }
    /// Returns the typed comparison row for `idx` from the mutated run.
    #[must_use]
    #[inline]
    pub fn new_row(&self, idx: usize) -> Option<CmpRowRef<'_>> {
        let slot = self.new_rows.binary_search_by_key(&idx, |row| row.0).ok()?;
        Some(self.new.get_span(&self.new_rows[slot].1))
    }
    /// Iterates over every logged comparison site present in both the original and mutated runs.
    pub fn iter_paired_rows(
        &self,
    ) -> impl Iterator<Item = (usize, AflppCmpLogHeader, CmpRowRef<'_>, CmpRowRef<'_>)> + '_ {
        self.headers
            .iter()
            .zip(&self.orig_spans)
            .filter_map(|(&(idx, header), span)| {
                Some((idx, header, self.orig.get_span(span), self.new_row(idx)?))
            })
    }
    #[inline]
    fn record_orig(&mut self, idx: usize, header: AflppCmpLogHeader, span: CmpRowSpan) {
        assert!(self.headers.last().is_none_or(|row| row.0 < idx));
        self.headers.push((idx, header));
        self.orig_spans.push(span);
    }
    #[inline]
    fn record_new(&mut self, idx: usize, span: CmpRowSpan) {
        assert!(self.new_rows.last().is_none_or(|row| row.0 < idx));
        self.new_rows.push((idx, span));
    }
    impl_aflpp_push_int!(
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
        row: impl Iterator<Item = (&'a [u8], &'a [u8])>,
    ) {
        let span = CmpRowSpan::Bytes(self.orig.bytes.push_row(row));
        self.record_orig(idx, header, span);
    }
    /// Inserts a row of byte-slice comparisons for the mutated run.
    #[inline]
    pub fn push_new_bytes<'a>(
        &mut self,
        idx: usize,
        row: impl Iterator<Item = (&'a [u8], &'a [u8])>,
    ) {
        let span = CmpRowSpan::Bytes(self.new.bytes.push_row(row));
        self.record_new(idx, span);
    }
}

/// Packed 16-bit comparison header describing a row of AFL++ `CmpLog` values.
#[must_use]
#[bitfield(u16)]
#[derive(Debug)]
pub struct AflppCmpLogHeader {
    /// Number of hits (6 bits, up to 63).
    #[bits(0..=5, r)]
    hits: u6,
    /// Operand width minus one (`0..=31`, representing 1..=32 bytes).
    #[bits(6..=10, r)]
    shape: u5,
    /// Comparison kind: instruction (`0`) or routine (`1`).
    #[bit(11, r)]
    type_: u1,
    /// Bitflags describing the comparison predicate (`<`, `>`, `=`, transform, etc.).
    #[bits(12..=15, r)]
    attribute: u4,
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX_LEN: usize = CmplogBytes::MAX_LEN;
    const MAX_LEN_U8: u8 = MAX_LEN as u8;

    impl AflppCmpValuesMetadata {
        pub(crate) fn push_pair(
            &mut self,
            idx: usize,
            hdr: AflppCmpLogHeader,
            orig: &CmpValues,
            new: &CmpValues,
        ) {
            macro_rules! p {
                ($po:ident, $pn:ident, $o:expr, $n:expr) => {{
                    self.$po(idx, hdr, core::iter::once($o));
                    self.$pn(idx, core::iter::once($n));
                }};
            }
            match (orig, new) {
                (CmpValues::U8(_), CmpValues::U8(_)) => {}
                (&CmpValues::U16((a, b, _)), &CmpValues::U16((c, d, _))) => {
                    p!(push_orig_u16, push_new_u16, (a, b), (c, d));
                }
                (&CmpValues::U32((a, b, _)), &CmpValues::U32((c, d, _))) => {
                    p!(push_orig_u32, push_new_u32, (a, b), (c, d));
                }
                (&CmpValues::U64((a, b, _)), &CmpValues::U64((c, d, _))) => {
                    p!(push_orig_u64, push_new_u64, (a, b), (c, d));
                }
                (&CmpValues::U128((a, b, _)), &CmpValues::U128((c, d, _))) => {
                    p!(push_orig_u128, push_new_u128, (a, b), (c, d));
                }
                (CmpValues::Bytes((a, b)), CmpValues::Bytes((c, d))) => {
                    p!(
                        push_orig_bytes,
                        push_new_bytes,
                        (a.to_slice(), b.to_slice()),
                        (c.to_slice(), d.to_slice())
                    );
                }
                _ => panic!("mismatched variants: {orig:?} and {new:?}"),
            }
        }
    }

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
        assert_eq!((a, a.to_slice()), (mk(0x55, 4).1, b"test".as_slice()));
        assert!(a.buf[4..].iter().all(|&x| x == 0));
        assert_ne!(a, mk(0, 5).1);

        for s in [&b""[..], b"test", &[0x55; MAX_LEN]] {
            let v = CmplogBytes::from_slice(s);
            assert_eq!(v.to_slice(), s);
            assert!(v.buf[s.len()..].iter().all(|&x| x == 0));
        }
        assert!(
            std::panic::catch_unwind(|| CmplogBytes::from_buf_and_len([1; MAX_LEN], 200)).is_err()
        );

        let clean = Wire { buf: a.buf, len: 4 };
        let pc = postcard::to_allocvec(&a).unwrap();
        assert_eq!(pc.len(), MAX_LEN + 1);
        assert_eq!(pc, postcard::to_allocvec(&clean).unwrap());
        assert_eq!(
            serde_json::to_string(&a).unwrap(),
            serde_json::to_string(&clean).unwrap()
        );

        let de_pc =
            |w: &Wire| postcard::from_bytes::<CmplogBytes>(&postcard::to_allocvec(w).unwrap());
        let de_js =
            |w: &Wire| serde_json::from_str::<CmplogBytes>(&serde_json::to_string(w).unwrap());
        for (buf, len) in [
            (dirty, 4),
            ([0x7E; MAX_LEN], 0),
            ([0x7E; MAX_LEN], MAX_LEN_U8),
        ] {
            let w = Wire { buf, len };
            let exp = CmplogBytes::from_buf_and_len(buf, len);
            let (p, j) = (de_pc(&w).unwrap(), de_js(&w).unwrap());
            assert_eq!((p, j), (exp, exp));
            assert!(p.buf[len as usize..].iter().all(|&x| x == 0));
        }
        for len in [MAX_LEN_U8 + 1, u8::MAX] {
            let w = Wire {
                buf: [0x11; MAX_LEN],
                len,
            };
            assert!(de_pc(&w).is_err() && de_js(&w).is_err());
        }
    }

    #[test]
    fn test_cmp_values_metadata_loop_filter_and_single_decode() {
        use alloc::{vec, vec::Vec};
        use core::cell::Cell;

        #[derive(Debug)]
        struct Map(Vec<Vec<Option<CmpValues>>>, Cell<usize>);
        impl CmpMap for Map {
            fn len(&self) -> usize {
                self.0.len()
            }
            fn executions_for(&self, i: usize) -> usize {
                self.0[i].len()
            }
            fn usable_executions_for(&self, i: usize) -> usize {
                self.0[i].len()
            }
            fn values_of(&self, i: usize, e: usize) -> Option<CmpValues> {
                self.1.set(self.1.get() + 1);
                self.0[i][e].clone()
            }
            fn reset(&mut self) -> Result<(), Error> {
                Ok(())
            }
        }

        let u32v = |v| Some(CmpValues::U32((v, 0, false)));
        let u64s = |xs: &[u64]| {
            xs.iter()
                .map(|&v| Some(CmpValues::U64((v, 100, false))))
                .collect()
        };
        let bv = |a: &[u8], b: &[u8]| {
            Some(CmpValues::Bytes((
                CmplogBytes::from_slice(a),
                CmplogBytes::from_slice(b),
            )))
        };

        let rtn = (0..12u8)
            .map(|i| bv(&[b'a' + i, b'b'], &[b'x' + i, b'y']))
            .collect();
        let map = Map(vec![rtn], Cell::new(0));
        let mut meta = CmpValuesMetadata::new();
        meta.add_from(1, &map);
        assert_eq!((meta.len(), map.1.get()), (12, 12));

        // Wrapped/None-padded loops (dropped), non-loop (12), interior Bytes (6), num+2 Bytes (5).
        let (b1, b2, b3) = (bv(b"ab", b"cd"), bv(b"ef", b"gh"), bv(b"ij", b"kl"));
        let rows = vec![
            u64s(&[8, 9, 10, 3, 4, 5, 6, 7]),
            u64s(&[10, 99, 42, 7, 1, 2, 3, 4, 5, 6, 8, 9]),
            vec![None, u32v(1), u32v(2), u32v(3), u32v(4), u32v(5), u32v(6)],
            vec![u32v(1), u32v(2), None, u32v(3), u32v(4), u32v(5)],
            vec![u32v(1), u32v(2), b1, u32v(3), u32v(4), u32v(5)],
            vec![u32v(1), b2, b3, u32v(2), u32v(3)],
        ];
        meta.add_from(rows.len(), &Map(rows, Cell::new(0)));
        assert_eq!(
            (
                meta.len(),
                meta.arena.u32s.len(),
                meta.arena.u64s.len(),
                meta.arena.bytes.pairs.len()
            ),
            (23, 8, 12, 3)
        );
        for p in [(b"ef", b"gh"), (b"ij", b"kl")] {
            assert!(meta.iter().any(|v| v == CmpValuesRef::Bytes((p.0, p.1))));
        }

        // Width-masked wraparound loop counters across u8..=u128 must all be filtered out.
        assert!(is_loop_row(
            &[254, 255, 0, 1, 2, 3].map(|v| CmpValues::U8((v, 7, false)))
        ));
        let w16 = [1, 0, u16::MAX, u16::MAX - 1, u16::MAX - 2, u16::MAX - 3];
        assert!(is_loop_row(&w16.map(|v| CmpValues::U16((9, v, false)))));
        let w32 = [u32::MAX - 1, u32::MAX, 0, 1, 2, 3];
        assert!(is_loop_row(&w32.map(|v| CmpValues::U32((v, 11, false)))));
        let w64 = [u64::MAX - 1, u64::MAX, 0, 1, 2, 3];
        assert!(is_loop_row(&w64.map(|v| CmpValues::U64((v, 13, false)))));
        let w128 = [1, 0, u128::MAX, u128::MAX - 1, u128::MAX - 2, u128::MAX - 3];
        assert!(is_loop_row(&w128.map(|v| CmpValues::U128((15, v, false)))));
    }

    #[test]
    fn test_cmp_values_and_aflpp_arenas() {
        let (mut m, la, lb) = (CmpValuesMetadata::new(), [b'A'; 64], [b'B'; 48]);
        let (bk, bi) = (
            CmplogBytes::from_slice(b"keep"),
            CmplogBytes::from_slice(b"it"),
        );
        // Binary serde discriminants 0..=4 stay stable; U128 appends at 5.
        for (disc, val) in [
            CmpValues::U8((1, 2, true)),
            CmpValues::U16((3, 4, false)),
            CmpValues::U32((5, 6, true)),
            CmpValues::U64((7, 8, false)),
            CmpValues::Bytes((bk, bi)),
            CmpValues::U128((9, 10, true)),
        ]
        .into_iter()
        .enumerate()
        {
            let enc = postcard::to_allocvec(&val).unwrap();
            assert_eq!(usize::from(enc[0]), disc);
            assert_eq!(postcard::from_bytes::<CmpValues>(&enc).unwrap(), val);
            m.push(val);
        }
        m.push_bytes(&la, &lb);
        let cl = CmpValues::Bytes((
            CmplogBytes::from_slice(&la[..MAX_LEN]),
            CmplogBytes::from_slice(&lb[..MAX_LEN]),
        ));
        assert_eq!((m.len(), m.iter().len(), m.get(7)), (7, 7, None));
        assert_eq!(
            CmpValues::from(m.get(4).unwrap()),
            CmpValues::U128((9, 10, true))
        );
        assert_eq!(CmpValues::from(m.get(6).unwrap()), cl);
        assert!(m.iter().eq([
            CmpValuesRef::U8((1, 2, true)),
            CmpValuesRef::U16((3, 4, false)),
            CmpValuesRef::U32((5, 6, true)),
            CmpValuesRef::U64((7, 8, false)),
            CmpValuesRef::U128((9, 10, true)),
            CmpValuesRef::Bytes((b"keep", b"it")),
            CmpValuesRef::Bytes((&la[..], &lb[..])),
        ]));
        m.clear();
        assert!(m.is_empty() && m.get(0).is_none());

        let hdr = |h: u16, s: u16| AflppCmpLogHeader::new_with_raw_value(h | (s << 6));
        let mut am = AflppCmpValuesMetadata::new();
        am.push_orig_u64(7, hdr(2, 7), [(100, 200), (300, 400)].into_iter());
        am.push_orig_u32(9, hdr(1, 3), [(10, 20)].into_iter());
        am.push_new_u64(7, [(500, 600)].into_iter());
        am.push_new_u32(99, [(1, 2)].into_iter());
        let (o, n) = (
            CmpRowRef::U64(&[(100, 200), (300, 400)]),
            CmpRowRef::U64(&[(500, 600)]),
        );
        assert!(
            am.iter_paired_rows()
                .map(|(i, h, o, n)| (i, h.raw_value(), o, n))
                .eq([(7, hdr(2, 7).raw_value(), o, n)])
        );
        assert_eq!((am.orig_row(7), am.orig_row(8)), (Some(o), None));
        am.clear_new();
        assert_eq!((am.new_row(7), am.orig_row(7)), (None, Some(o)));
        am.push_new_u64(7, [(500, 600)].into_iter());
        am.clear_orig();
        assert!(am.headers().is_empty() && am.new_row(7) == Some(n) && am.orig_row(7).is_none());
    }

    #[test]
    fn test_std_cmp_observer_usable_count_clamps() {
        #[derive(Debug)]
        struct DummyMap(usize);

        impl HasLen for DummyMap {
            fn len(&self) -> usize {
                self.0
            }
        }

        impl CmpMap for DummyMap {
            fn len(&self) -> usize {
                self.0
            }
            fn executions_for(&self, _idx: usize) -> usize {
                0
            }
            fn usable_executions_for(&self, _idx: usize) -> usize {
                0
            }
            fn values_of(&self, _idx: usize, _execution: usize) -> Option<CmpValues> {
                None
            }
            fn reset(&mut self) -> Result<(), Error> {
                Ok(())
            }
        }

        let mut map = DummyMap(4);
        assert_eq!(
            StdCmpObserver::new("cmp", OwnedRefMut::Ref(&mut map), false).usable_count(),
            4
        );
        for (mut size, expected) in [(0, 0), (2, 2), (4, 4), (10, 4)] {
            let obs = StdCmpObserver::with_size(
                "cmp",
                OwnedRefMut::Ref(&mut map),
                false,
                OwnedRefMut::Ref(&mut size),
            );
            assert_eq!(obs.usable_count(), expected);
        }
    }
}
