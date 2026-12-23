//! The `CmpObserver` provides access to the logged values of CMP instructions
use alloc::{borrow::Cow, vec::Vec};
use core::{
    fmt::{self, Debug, Display, Formatter},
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
        // First detect loops without storing anything, so the counters stay in registers.
        let mut increasing_v0 = 0;
        let mut increasing_v1 = 0;
        let mut decreasing_v0 = 0;
        let mut decreasing_v1 = 0;
        let mut last: Option<(u64, u64, bool)> = None;
        for j in 0..execs {
            let cur = cmp_map.values_of(idx, j).and_then(|val| val.to_u64_tuple());
            if let (Some(l), Some(v)) = (last, cur) {
                increasing_v0 += usize::from(l.0.wrapping_add(1) == v.0);
                increasing_v1 += usize::from(l.1.wrapping_add(1) == v.1);
                decreasing_v0 += usize::from(l.0.wrapping_sub(1) == v.0);
                decreasing_v1 += usize::from(l.1.wrapping_sub(1) == v.1);
            }
            if cur.is_some() {
                last = cur;
            }
        }
        // We check for execs-2 because the logged execs may wrap and have something like
        // 8 9 10 3 4 5 6 7
        if increasing_v0 >= execs - 2
            || increasing_v1 >= execs - 2
            || decreasing_v0 >= execs - 2
            || decreasing_v1 >= execs - 2
        {
            return;
        }
        self.list.reserve(execs);
        for j in 0..execs {
            if let Some(val) = cmp_map.values_of(idx, j) {
                self.list.push(val);
            }
        }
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
}
