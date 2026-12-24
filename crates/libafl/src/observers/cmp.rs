//! The `CmpObserver` provides access to the logged values of CMP instructions
use alloc::{borrow::Cow, vec::Vec};
use core::{
    fmt::Debug,
    ops::{Deref, DerefMut, Range},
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
    /// Two vecs of u8 values/byte
    Bytes((CmplogBytes, CmplogBytes)),
}

impl CmpValues {
    /// Returns if the values are numericals
    #[must_use]
    pub fn is_numeric(&self) -> bool {
        matches!(
            self,
            CmpValues::U8(_) | CmpValues::U16(_) | CmpValues::U32(_) | CmpValues::U64(_)
        )
    }

    /// Converts the value to a u64 tuple
    #[must_use]
    pub fn to_u64_tuple(&self) -> Option<(u64, u64, bool)> {
        match self {
            CmpValues::U8(t) => Some((u64::from(t.0), u64::from(t.1), t.2)),
            CmpValues::U16(t) => Some((u64::from(t.0), u64::from(t.1), t.2)),
            CmpValues::U32(t) => Some((u64::from(t.0), u64::from(t.1), t.2)),
            CmpValues::U64(t) => Some(*t),
            CmpValues::Bytes(_) => None,
        }
    }
}

/// A state metadata holding a list of values logged from comparisons
#[derive(Debug, Default, Serialize, Deserialize)]
#[cfg_attr(
    any(not(feature = "serdeany_autoreg"), miri),
    expect(clippy::unsafe_derive_deserialize)
)] // for SerdeAny
pub struct CmpValuesMetadata {
    /// A `list` of values.
    #[serde(skip)]
    pub list: Vec<CmpValues>,
}

libafl_bolts::impl_serdeany!(CmpValuesMetadata);

impl Deref for CmpValuesMetadata {
    type Target = [CmpValues];
    fn deref(&self) -> &[CmpValues] {
        &self.list
    }
}

impl DerefMut for CmpValuesMetadata {
    fn deref_mut(&mut self) -> &mut [CmpValues] {
        &mut self.list
    }
}

impl CmpValuesMetadata {
    /// Creates a new [`struct@CmpValuesMetadata`]
    #[must_use]
    pub fn new() -> Self {
        Self { list: vec![] }
    }

    /// Add comparisons to a metadata from a `CmpObserver`.
    pub fn add_from<CM>(&mut self, usable_count: usize, cmp_map: &CM)
    where
        CM: CmpMap,
    {
        self.list.clear();
        let count = usable_count;
        let mut idx = 0;
        while let Some(i) = cmp_map.next_usable_idx(idx..count) {
            idx = i + 1;
            let execs = cmp_map.usable_executions_for(i);
            if execs == 0 {
                continue;
            }
            if execs <= 4 {
                for j in 0..execs {
                    if let Some(val) = cmp_map.values_of(i, j) {
                        self.list.push(val);
                    }
                }
            } else {
                self.add_from_with_loop_filter(cmp_map, i, execs);
            }
        }
    }

    /// Push `execs` (> 4) logged values for `idx` unless they look like a monotonic loop counter.
    #[inline(never)]
    fn add_from_with_loop_filter<CM>(&mut self, cmp_map: &CM, idx: usize, execs: usize)
    where
        CM: CmpMap,
    {
        // We check for execs-2 because the logged execs may wrap and have something like
        // 8 9 10 3 4 5 6 7.
        let threshold = execs - 2;

        // First detect loops without storing anything, bailing out as soon as reaching `threshold`
        // becomes impossible (at `j == 1` for routine rows, or `j == 2` for non-loop numeric rows).
        // For routine rows (where `j == 0` and `j == 1` are non-numeric), reuse the two already-
        // decoded values so routine entries are never decoded twice.
        let mut counts = [0usize; 4]; // [inc_v0, inc_v1, dec_v0, dec_v1]
        let mut last: Option<(u64, u64, bool)> = None;
        let mut saved0: Option<CmpValues> = None;

        for j in 0..execs {
            let val = cmp_map.values_of(idx, j);
            let cur = val.as_ref().and_then(CmpValues::to_u64_tuple);
            if let (Some(l), Some(v)) = (last, cur) {
                counts[0] += usize::from(l.0.wrapping_add(1) == v.0);
                counts[1] += usize::from(l.1.wrapping_add(1) == v.1);
                counts[2] += usize::from(l.0.wrapping_sub(1) == v.0);
                counts[3] += usize::from(l.1.wrapping_sub(1) == v.1);
            } else if cur.is_none() && last.is_none() && j <= 1 {
                if j == 0 {
                    saved0 = val;
                    continue;
                }
                // `j == 1` and neither of the first two slots was numeric: at most `execs - 3`
                // adjacent numeric pairs remain, so `threshold = execs - 2` is unreachable.
                self.list.reserve(execs);
                self.list.extend(saved0);
                self.list.extend(val);
                self.list
                    .extend((2..execs).filter_map(|k| cmp_map.values_of(idx, k)));
                return;
            }
            if val.is_some() {
                last = cur;
            }
            let best = counts[0].max(counts[1]).max(counts[2]).max(counts[3]);
            if best + (execs - 1 - j) < threshold {
                break;
            }
        }
        if counts.iter().any(|&c| c >= threshold) {
            return;
        }
        self.list.reserve(execs);
        self.list
            .extend((0..execs).filter_map(|j| cmp_map.values_of(idx, j)));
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

/// A state metadata holding a list of values logged from comparisons. AFL++ RQ version.
#[derive(Debug, Default, Serialize, Deserialize)]
#[cfg_attr(
    any(not(feature = "serdeany_autoreg"), miri),
    expect(clippy::unsafe_derive_deserialize)
)] // for SerdeAny
pub struct AflppCmpValuesMetadata {
    /// The first map of `AflppCmpLogVals` retrieved by running the un-mutated input
    #[serde(skip)]
    pub orig_cmpvals: HashMap<usize, Vec<CmpValues>>,
    /// The second map of `AflppCmpLogVals` retrieved by runnning the mutated input
    #[serde(skip)]
    pub new_cmpvals: HashMap<usize, Vec<CmpValues>>,
    /// The list of logged idx and headers retrieved by runnning the mutated input
    #[serde(skip)]
    pub headers: Vec<(usize, AflppCmpLogHeader)>,
}

libafl_bolts::impl_serdeany!(AflppCmpValuesMetadata);

impl AflppCmpValuesMetadata {
    /// Constructor for `AflppCmpValuesMetadata`
    #[must_use]
    pub fn new() -> Self {
        Self {
            orig_cmpvals: HashMap::new(),
            new_cmpvals: HashMap::new(),
            headers: Vec::new(),
        }
    }

    /// Getter for `orig_cmpvals`
    #[must_use]
    pub fn orig_cmpvals(&self) -> &HashMap<usize, Vec<CmpValues>> {
        &self.orig_cmpvals
    }

    /// Getter for `new_cmpvals`
    #[must_use]
    pub fn new_cmpvals(&self) -> &HashMap<usize, Vec<CmpValues>> {
        &self.new_cmpvals
    }

    /// Getter for `headers`
    #[must_use]
    pub fn headers(&self) -> &Vec<(usize, AflppCmpLogHeader)> {
        &self.headers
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
        assert_eq!((meta.list.len(), map.1.get()), (12, 12));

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
        meta.add_from(rows.len(), &Map(rows.clone(), Cell::new(0)));
        let tail: Vec<_> = rows[5].iter().filter_map(Clone::clone).collect();
        assert_eq!((meta.list.len(), &meta.list[18..]), (23, tail.as_slice()));
    }
}
