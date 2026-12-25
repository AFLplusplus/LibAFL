use alloc::borrow::Cow;
use core::fmt::Debug;

use libafl::{
    Error, HasMetadata,
    executors::ExitKind,
    observers::{
        Observer,
        cmp::{AflppCmpValuesMetadata, CmpMap, CmpObserver},
    },
};
use libafl_bolts::{Named, ownedref::OwnedRefMut};
use serde::{Deserialize, Serialize};

#[cfg(feature = "cmplog_extended_instrumentation")]
use crate::cmps::CMPLOG_ENABLED;
use crate::cmps::{
    AflppCmpLogFnOperands, AflppCmpLogMap, CMPLOG_KIND_INS, is_loop_counter, u128_shape_mask,
};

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

fn deserialize_owned_aflpp_cmp_map<'de, D>(
    de: D,
) -> Result<OwnedRefMut<'static, AflppCmpLogMap>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let mut boxed = AflppCmpLogMap::boxed();
    AflppCmpLogMap::deserialize_in_place(de, &mut boxed)?;
    Ok(OwnedRefMut::Owned(boxed))
}

/// A [`CmpObserver`] observer for AFL++ redqueen
#[derive(Serialize, Deserialize, Debug)]
pub struct AflppCmpLogObserver<'a> {
    #[serde(deserialize_with = "deserialize_owned_aflpp_cmp_map")]
    cmp_map: OwnedRefMut<'a, AflppCmpLogMap>,
    size: Option<OwnedRefMut<'a, usize>>,
    name: Cow<'static, str>,
    add_meta: bool,
    original: bool,
}

impl CmpObserver for AflppCmpLogObserver<'_> {
    type Map = AflppCmpLogMap;

    /// Get the number of usable cmps (all by default)
    fn usable_count(&self) -> usize {
        match &self.size {
            None => self.cmp_map.as_ref().len(),
            Some(o) => *o.as_ref(),
        }
    }

    fn cmp_map(&self) -> &AflppCmpLogMap {
        self.cmp_map.as_ref()
    }

    fn cmp_map_mut(&mut self) -> &mut AflppCmpLogMap {
        self.cmp_map.as_mut()
    }
}

impl<I, S> Observer<I, S> for AflppCmpLogObserver<'_>
where
    S: HasMetadata,
{
    fn pre_exec(&mut self, _state: &mut S, _input: &I) -> Result<(), Error> {
        self.cmp_map.as_mut().reset()?;
        #[cfg(feature = "cmplog_extended_instrumentation")]
        unsafe {
            // if the target is compiled with aflpp and you are running forkserver then this is not needed
            // because with forkserver, you have two executors (processes), one is dedicated for edge-cov
            // the other dedicated for cmplog.
            // however if it is in-process, then cmplog instrumentation is in the same binary as the edge-cov binary
            // (so we only have one executable)
            // therefore we need to turn this thing on and off to change this according to what executors we are using
            CMPLOG_ENABLED = 1;
        }
        Ok(())
    }

    fn post_exec(&mut self, state: &mut S, _input: &I, _exit_kind: &ExitKind) -> Result<(), Error> {
        #[cfg(feature = "cmplog_extended_instrumentation")]
        unsafe {
            CMPLOG_ENABLED = 0;
        }
        if self.add_meta {
            self.add_cmpvalues_meta(state);
        }
        Ok(())
    }
}

impl Named for AflppCmpLogObserver<'_> {
    fn name(&self) -> &Cow<'static, str> {
        &self.name
    }
}

impl<'a> AflppCmpLogObserver<'a> {
    /// Creates a new [`AflppCmpLogObserver`] with the given name and map.
    #[must_use]
    pub fn new(
        name: &'static str,
        cmp_map: OwnedRefMut<'a, AflppCmpLogMap>,
        add_meta: bool,
    ) -> Self {
        Self {
            name: Cow::from(name),
            size: None,
            cmp_map,
            add_meta,
            original: false,
        }
    }
    /// Setter for the flag if the executed input is a mutated one or the original one
    pub fn set_original(&mut self, v: bool) {
        self.original = v;
    }

    /// Creates a new [`AflppCmpLogObserver`] with the given name, map and reference to variable size.
    #[must_use]
    pub fn with_size(
        name: &'static str,
        cmp_map: OwnedRefMut<'a, AflppCmpLogMap>,
        add_meta: bool,
        original: bool,
        size: OwnedRefMut<'a, usize>,
    ) -> Self {
        Self {
            name: Cow::from(name),
            size: Some(size),
            cmp_map,
            add_meta,
            original,
        }
    }

    /// Add `AflppCmpValuesMetadata` to the State including the logged values.
    /// This routine does a basic loop filtering because loop index cmps are not interesting.
    fn add_cmpvalues_meta<S>(&mut self, state: &mut S)
    where
        S: HasMetadata,
    {
        #[expect(clippy::option_if_let_else)] // we can't mutate state in a closure
        let meta = if let Some(meta) = state.metadata_map_mut().get_mut::<AflppCmpValuesMetadata>()
        {
            meta
        } else {
            state.add_metadata(AflppCmpValuesMetadata::new());
            state
                .metadata_map_mut()
                .get_mut::<AflppCmpValuesMetadata>()
                .unwrap()
        };

        if self.original {
            // If this observer is for original input, then we have run the un-mutated input
            meta.clear_orig();
        } else {
            // If this observer is for the mutated input
            meta.clear_new();
        }

        let usable_count = self.usable_count();
        let original = self.original;
        add_to_aflpp_cmp_metadata(meta, usable_count, self.cmp_map(), original);
    }
}

/// Add the metadata
pub fn add_to_aflpp_cmp_metadata(
    meta: &mut AflppCmpValuesMetadata,
    usable_count: usize,
    cmp_map: &AflppCmpLogMap,
    original: bool,
) {
    let mut idx = 0;
    while let Some(i) = cmp_map.next_usable_idx(idx..usable_count) {
        idx = i + 1;
        let header = cmp_map.headers[i];
        let execs = cmp_map.usable_executions_for(i);
        if header.type_().value() == CMPLOG_KIND_INS {
            // Decode the shape once per comparison instead of once per logged execution.
            let ops = &cmp_map.values().operands()[i][..execs];
            let shape = header.shape().value();
            match shape {
                0 => {
                    if is_loop_counter(ops, u64::from(u8::MAX), |o| (o.v0(), o.v1())) {
                        continue;
                    }
                    let it = ops.iter().map(|o| (o.v0() as u8, o.v1() as u8));
                    if original {
                        meta.push_orig_u8(i, header, it);
                    } else {
                        meta.push_new_u8(i, it);
                    }
                }
                1 => {
                    if is_loop_counter(ops, u64::from(u16::MAX), |o| (o.v0(), o.v1())) {
                        continue;
                    }
                    let it = ops.iter().map(|o| (o.v0() as u16, o.v1() as u16));
                    if original {
                        meta.push_orig_u16(i, header, it);
                    } else {
                        meta.push_new_u16(i, it);
                    }
                }
                2..=3 => {
                    if is_loop_counter(ops, u64::from(u32::MAX), |o| (o.v0(), o.v1())) {
                        continue;
                    }
                    let it = ops.iter().map(|o| (o.v0() as u32, o.v1() as u32));
                    if original {
                        meta.push_orig_u32(i, header, it);
                    } else {
                        meta.push_new_u32(i, it);
                    }
                }
                4..=7 => {
                    if is_loop_counter(ops, u64::MAX, |o| (o.v0(), o.v1())) {
                        continue;
                    }
                    let it = ops.iter().map(|o| (o.v0(), o.v1()));
                    if original {
                        meta.push_orig_u64(i, header, it);
                    } else {
                        meta.push_new_u64(i, it);
                    }
                }
                8..=15 => {
                    let mask = u128_shape_mask(shape);
                    if is_loop_counter(ops, mask, |o| (o.v0_u128(), o.v1_u128())) {
                        continue;
                    }
                    let it = ops
                        .iter()
                        .map(move |o| (o.v0_u128() & mask, o.v1_u128() & mask));
                    if original {
                        meta.push_orig_u128(i, header, it);
                    } else {
                        meta.push_new_u128(i, it);
                    }
                }
                // Wider comparisons (256-bit+) are not supported (see `AflppCmpLogMap::values_of`).
                _ => {}
            }
        } else {
            let it = cmp_map.values().fn_operands()[i][..execs]
                .iter()
                .map(AflppCmpLogFnOperands::decode_slices);
            if original {
                meta.push_orig_bytes(i, header, it);
            } else {
                meta.push_new_bytes(i, it);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use fast_rands::{Rand, StdRand};
    use libafl::observers::cmp::{
        AflppCmpLogHeader, AflppCmpValuesMetadata, CmpMap, CmpRowRef, CmpValues, MaskedCmpValues,
    };

    use super::add_to_aflpp_cmp_metadata;
    use crate::{
        CMPLOG_MAP_H, CMPLOG_MAP_W,
        cmps::{AflppCmpLogFnOperands, AflppCmpLogMap, AflppCmpLogOperands, CMPLOG_KIND_INS},
    };

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_add_to_aflpp_cmp_metadata_filters() {
        if CMPLOG_MAP_W < 5 || CMPLOG_MAP_H < 8 {
            return;
        }
        let mut map = AflppCmpLogMap::boxed();
        let hdr =
            |hits: u16, shape: u16| AflppCmpLogHeader::new_with_raw_value(hits | (shape << 6));

        // 0: unsupported shape (shape >= 16) -> omitted.
        map.headers_mut()[0] = hdr(4, 16);
        // 1: loop-counter comparison -> omitted.
        let loop_execs = CMPLOG_MAP_H.min(32);
        map.headers_mut()[1] = hdr(loop_execs as u16, 3);
        for j in 0..loop_execs {
            map.values_mut().operands_mut()[1][j] = AflppCmpLogOperands::new(j as u64, 100);
        }
        // 2: 1-entry 32-bit comparison after discarded loop -> kept.
        map.headers_mut()[2] = hdr(1, 3);
        map.values_mut().operands_mut()[2][0] = AflppCmpLogOperands::new(0x1234, 0x5678);
        // 3: 1-entry 128-bit comparison (shape = 15) -> kept.
        map.headers_mut()[3] = hdr(1, 15);
        map.values_mut().operands_mut()[3][0].set_v0_128(0x0123_4567_89ab_cdef_fedc_ba98_7654_3210);
        map.values_mut().operands_mut()[3][0].set_v1_128(0x1111_2222_3333_4444_5555_6666_7777_8888);

        let mut meta = AflppCmpValuesMetadata::new();
        add_to_aflpp_cmp_metadata(&mut meta, 5, &map, true);

        assert_eq!(meta.headers().len(), 2);
        assert_eq!(meta.headers()[0].0, 2);
        assert_eq!(meta.headers()[1].0, 3);
        assert!(meta.orig_row(0).is_none());
        assert!(meta.orig_row(1).is_none());
        assert_eq!(meta.orig_row(2), Some(CmpRowRef::U32(&[(0x1234, 0x5678)])));
        assert_eq!(
            meta.orig_row(3),
            Some(CmpRowRef::U128(&[(
                0x0123_4567_89ab_cdef_fedc_ba98_7654_3210,
                0x1111_2222_3333_4444_5555_6666_7777_8888,
            )]))
        );
    }

    /// The shape-specialized extraction must match a plain per-execution `values_of` reference
    /// (with the width-masked `to_u128_with_mask` loop filter) for every shape (including 128-bit),
    /// routines, and wrapping loop counters.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_add_to_aflpp_cmp_metadata_matches_values_of() {
        let n = CMPLOG_MAP_W.min(1024);
        let mut map = AflppCmpLogMap::boxed();
        let mut rng = StdRand::with_seed(0x9e37_79b9_7f4a_7c15);
        for i in 0..n {
            let hits = (rng.next() % 70) as u16 & 0x3f;
            let shape = (rng.next() % 18) as u16;
            let rtn = i % 7 == 3;
            let raw = hits | (shape << 6) | (u16::from(rtn) << 11);
            map.headers_mut()[i] = AflppCmpLogHeader::new_with_raw_value(raw);
            let start = if i % 16 == 0 {
                u64::MAX - 2
            } else if i % 16 == 1 {
                2
            } else {
                rng.next()
            };
            for j in 0..CMPLOG_MAP_H {
                if rtn {
                    let b = rng.next().to_ne_bytes();
                    map.values_mut().fn_operands_mut()[i][j] =
                        AflppCmpLogFnOperands::new(&b[..=(j % 8)], &b);
                } else {
                    // Every 4th comparison is an (unmasked, wrapping) loop counter.
                    let (v0, v1) = match i % 4 {
                        0 => (start.wrapping_add(j as u64), rng.next()),
                        1 => (rng.next(), start.wrapping_sub(j as u64)),
                        _ => (rng.next(), rng.next()),
                    };
                    let mut op = AflppCmpLogOperands::new(v0, v1);
                    if shape >= 8 {
                        let hi0 = if i % 4 == 0 { 0 } else { rng.next() };
                        let hi1 = if i % 4 == 1 { 0 } else { rng.next() };
                        op.set_v0_128(u128::from(v0) | (u128::from(hi0) << 64));
                        op.set_v1_128(u128::from(v1) | (u128::from(hi1) << 64));
                    }
                    map.values_mut().operands_mut()[i][j] = op;
                }
            }
        }

        let mut expected = AflppCmpValuesMetadata::new();
        for i in 0..n {
            let execs = map.usable_executions_for(i);
            let vals: Vec<CmpValues> = (0..execs).filter_map(|j| map.values_of(i, j)).collect();
            if vals.is_empty() {
                continue;
            }
            if map.headers()[i].type_().value() == CMPLOG_KIND_INS && execs > 4 {
                let t: Vec<_> = vals
                    .iter()
                    .map(|v| v.to_u128_with_mask().unwrap())
                    .collect();
                let count = |f: &dyn Fn(MaskedCmpValues, MaskedCmpValues) -> bool| {
                    t.windows(2).filter(|w| f(w[0], w[1])).count()
                };
                if count(&|l, v| (l.v0.wrapping_add(1) & v.mask) == v.v0) >= execs - 2
                    || count(&|l, v| (l.v1.wrapping_add(1) & v.mask) == v.v1) >= execs - 2
                    || count(&|l, v| (l.v0.wrapping_sub(1) & v.mask) == v.v0) >= execs - 2
                    || count(&|l, v| (l.v1.wrapping_sub(1) & v.mask) == v.v1) >= execs - 2
                {
                    continue;
                }
            }
            expected.insert_orig_values(i, map.headers()[i], &vals);
        }
        assert!(expected.headers().len() > n / 4);

        let mut meta = AflppCmpValuesMetadata::new();
        add_to_aflpp_cmp_metadata(&mut meta, n, &map, true);
        add_to_aflpp_cmp_metadata(&mut meta, n, &map, false);
        assert_eq!(
            meta.headers().iter().map(|h| h.0).collect::<Vec<_>>(),
            expected.headers().iter().map(|h| h.0).collect::<Vec<_>>()
        );
        for &(i, _) in expected.headers() {
            assert_eq!(meta.orig_row(i), expected.orig_row(i));
            assert_eq!(meta.new_row(i), expected.orig_row(i));
        }
    }
}
