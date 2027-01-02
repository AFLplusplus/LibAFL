use alloc::borrow::Cow;
use core::fmt::Debug;

use libafl::{
    Error, HasMetadata,
    executors::ExitKind,
    observers::{
        Observer,
        cmp::{AflppCmpValuesMetadata, CmpMap, CmpObserver, is_loop_counter},
    },
};
use libafl_bolts::{Named, ownedref::OwnedRefMut};
use serde::{Deserialize, Serialize};

#[cfg(feature = "cmplog_extended_instrumentation")]
use crate::cmps::CMPLOG_ENABLED;
use crate::cmps::{
    AflppCmpLogFnOperands, AflppCmpLogMap, AflppCmpLogOperands, CMPLOG_KIND_INS, dispatch_int_shape,
};

/* From AFL++ 5.x include/cmplog.h (backwards-compatible with 4.x headers + log prefix):

#define CMP_MAP_W 65536
#define CMP_MAP_H 32
#define CMP_MAP_RTN_H (CMP_MAP_H / 1)

struct cmp_header {
  unsigned hits : 6;
  unsigned shape : 5;
  unsigned type : 1;
  unsigned attribute : 4;
} __attribute__((packed));

struct cmp_operands {
  u64 v0;
  u64 v0_128;
  u64 v0_256_0;
  u64 v0_256_1;
  u64 v1;
  u64 v1_128;
  u64 v1_256_0;
  u64 v1_256_1;
  u32 occurrence;
  u32 unused;
} __attribute__((packed));

struct cmpfn_operands {
  u8  v0[32];
  u8  v1[32];
  u8  v0_len;
  u8  v1_len;
  u8  addr_attr;
  u32 occurrence;
  u8  unused;
} __attribute__((packed));

struct cmp_map {
  struct cmp_header   headers[CMP_MAP_W];
  struct cmp_operands log[CMP_MAP_W][CMP_MAP_H];
  u32                 site_ids[CMP_MAP_W];
  u16                 attributes[CMP_MAP_W];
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
    #[serde(skip)]
    preserve_site_ids: bool,
}

impl CmpObserver for AflppCmpLogObserver<'_> {
    type Map = AflppCmpLogMap;

    /// Get the number of usable cmps (all by default)
    fn usable_count(&self) -> usize {
        let len = self.cmp_map.as_ref().len();
        match &self.size {
            None => len,
            Some(o) => (*o.as_ref()).min(len),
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
        if !self.original && self.preserve_site_ids {
            self.cmp_map.as_mut().reset_headers();
        } else {
            self.cmp_map.as_mut().reset()?;
        }
        self.preserve_site_ids = false;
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
        self.preserve_site_ids = self.original;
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
            preserve_site_ids: false,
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
            preserve_site_ids: false,
        }
    }

    /// Add `AflppCmpValuesMetadata` to the State including the logged values.
    /// This routine does a basic loop filtering because loop index cmps are not interesting.
    fn add_cmpvalues_meta<S>(&mut self, state: &mut S)
    where
        S: HasMetadata,
    {
        let meta = state.metadata_or_insert_with(AflppCmpValuesMetadata::new);

        if self.original {
            meta.clear_orig();
        } else {
            meta.clear_new();
        }

        add_to_aflpp_cmp_metadata(meta, self.usable_count(), self.cmp_map(), self.original);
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
            let ops = &cmp_map.values().operands()[i][..execs];
            macro_rules! emit {
                ((), $ops_fn:expr, $cast:expr, $mask:expr) => {{}};
                (($push_orig:ident, $push_new:ident), $ops_fn:expr, $cast:expr, $mask:expr) => {{
                    let (ops_fn, cast, mask) = ($ops_fn, $cast, $mask);
                    if !is_loop_counter(ops.iter().map(ops_fn), mask) {
                        let row = ops.iter().map(|op| {
                            let [v0, v1] = ops_fn(op).map(|v| cast(v & mask));
                            (v0, v1)
                        });
                        if original {
                            meta.$push_orig(i, header, row);
                        } else {
                            meta.$push_new(i, row);
                        }
                    }
                }};
            }
            dispatch_int_shape!(
                header.shape().value(),
                emit,
                |op: &AflppCmpLogOperands| [op.v0(), op.v1()],
                |op: &AflppCmpLogOperands| [op.v0_u128(), op.v1_u128()],
                (),
                (push_orig_u16, push_new_u16),
                (push_orig_u32, push_new_u32),
                (push_orig_u64, push_new_u64),
                (push_orig_u128, push_new_u128)
            );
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

    use libafl::observers::cmp::{
        AflppCmpLogHeader, AflppCmpValuesMetadata, CmpObserver, CmpRowRef,
    };
    use libafl_bolts::ownedref::OwnedRefMut;

    use super::{AflppCmpLogObserver, add_to_aflpp_cmp_metadata};
    use crate::{
        CMPLOG_MAP_H, CMPLOG_MAP_W,
        cmps::{AflppCmpLogFnOperands, AflppCmpLogMap, AflppCmpLogOperands},
    };

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_add_to_aflpp_cmp_metadata_filters_rows() {
        use libafl::observers::{CmpMap, CmpValuesMetadata, cmp::CmpValuesRef};

        use crate::cmps::CMPLOG_MAP_RTN_EXTENDED_H;

        const LOOP_LEN: u16 = 6;
        const RTN: u16 = 1 << 11;
        const V0: u128 = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210;
        const V1: u128 = 0x1111_2222_3333_4444_5555_6666_7777_8888;
        // `hits | (size - 1) << 6`, covering stored, skipped U8, and skipped >128-bit widths.
        let ints = [1, 2, 4, 8, 9, 16, 17].map(|size: u16| 1 | ((size - 1) << 6));
        if CMPLOG_MAP_W < 10 || CMPLOG_MAP_H < usize::from(LOOP_LEN) {
            return;
        }

        let mut map = AflppCmpLogMap::boxed();
        for (i, raw) in ints.into_iter().enumerate() {
            map.headers_mut()[i] = AflppCmpLogHeader::new_with_raw_value(raw);
            map.values_mut().operands_mut()[i][0] = AflppCmpLogOperands::new_128bit(V0, V1);
        }
        // Slots 7 & 8: u64 and u128 wraparound loop counters (both filtered).
        map.headers_mut()[7] = AflppCmpLogHeader::new_with_raw_value(LOOP_LEN | (7 << 6));
        map.headers_mut()[8] = AflppCmpLogHeader::new_with_raw_value(LOOP_LEN | (15 << 6));
        for j in 0..usize::from(LOOP_LEN) {
            let ops = map.values_mut().operands_mut();
            ops[7][j] = AflppCmpLogOperands::new([u64::MAX - 1, u64::MAX, 0, 1, 2, 3][j], 100);
            ops[8][j] =
                AflppCmpLogOperands::new_128bit([u128::MAX - 1, u128::MAX, 0, 1, 2, 3][j], 12345);
        }
        if CMPLOG_MAP_RTN_EXTENDED_H > 0 {
            map.headers_mut()[9] = AflppCmpLogHeader::new_with_raw_value(1 | (3 << 6) | RTN);
            map.values_mut().fn_operands_mut()[9][0] = AflppCmpLogFnOperands::new(b"GET", b"POST");
        }

        let mut meta = AflppCmpValuesMetadata::new();
        add_to_aflpp_cmp_metadata(&mut meta, 10, &map, true);
        add_to_aflpp_cmp_metadata(&mut meta, 10, &map, false);
        let rows: Vec<_> = meta.iter_paired_rows().collect();
        assert!(rows.iter().all(|(_, _, orig, new)| orig == new));
        let rows: Vec<_> = rows.into_iter().map(|(idx, _, r, _)| (idx, r)).collect();
        let u72_mask = u128::MAX >> 56;
        assert_eq!(
            rows[..5],
            [
                (1, CmpRowRef::U16(&[(V0 as u16, V1 as u16)])),
                (2, CmpRowRef::U32(&[(V0 as u32, V1 as u32)])),
                (3, CmpRowRef::U64(&[(V0 as u64, V1 as u64)])),
                (4, CmpRowRef::U128(&[(V0 & u72_mask, V1 & u72_mask)])),
                (5, CmpRowRef::U128(&[(V0, V1)])),
            ]
        );
        if CMPLOG_MAP_RTN_EXTENDED_H > 0 {
            let [(9, CmpRowRef::Bytes(rtn))] = rows[5..] else {
                panic!("expected only the routine row, got {:?}", &rows[5..]);
            };
            assert!(rtn.iter().eq([(&b"GET"[..], &b"POST"[..])]));
        }

        // `AflppCmpLogMap::extract_row` keeps U8, filters wraparound loops, and clamps caps.
        let mut cm = CmpValuesMetadata::new();
        cm.add_from(10, &*map);
        let mut exp = alloc::vec![
            CmpValuesRef::U8((V0 as u8, V1 as u8, false)),
            CmpValuesRef::U16((V0 as u16, V1 as u16, false)),
            CmpValuesRef::U32((V0 as u32, V1 as u32, false)),
            CmpValuesRef::U64((V0 as u64, V1 as u64, false)),
            CmpValuesRef::U128((V0 & u72_mask, V1 & u72_mask, false)),
            CmpValuesRef::U128((V0, V1, false)),
        ];
        if CMPLOG_MAP_RTN_EXTENDED_H > 0 {
            exp.push(CmpValuesRef::Bytes((b"GET", b"POST")));
        }
        assert!(cm.iter().eq(exp));
        for (slot, cap) in [(5, CMPLOG_MAP_H), (9, CMPLOG_MAP_RTN_EXTENDED_H)] {
            cm.clear();
            map.extract_row(slot, cap + 50, &mut cm);
            assert_eq!(cm.len(), cap);
        }
        let mut over = CMPLOG_MAP_W + 17;
        let obs = AflppCmpLogObserver::with_size(
            "cmplog",
            OwnedRefMut::Ref(&mut *map),
            true,
            true,
            OwnedRefMut::Ref(&mut over),
        );
        assert_eq!(obs.usable_count(), CMPLOG_MAP_W);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_aflpp_observer_preserves_site_ids_only_for_paired_mutated_run() {
        use libafl::{
            executors::ExitKind,
            observers::{CmpMap, Observer},
            state::NopState,
        };

        if CMPLOG_MAP_W == 0 {
            return;
        }
        let mut map = AflppCmpLogMap::boxed();
        let mut obs = AflppCmpLogObserver::new("cmplog", OwnedRefMut::Ref(&mut *map), false);
        let mut state: NopState<()> = NopState::new();

        // Standalone mutated run clears headers, site_ids, and attributes.
        obs.cmp_map_mut().headers_mut()[0] = AflppCmpLogHeader::new_with_raw_value(1);
        obs.cmp_map_mut().site_ids_mut()[0] = 0xdead_beef;
        obs.cmp_map_mut().attributes_mut()[0] = 7;
        obs.pre_exec(&mut state, &()).unwrap();
        assert_eq!(obs.cmp_map().headers()[0].raw_value(), 0);
        assert_eq!(obs.cmp_map().site_ids()[0], 0);
        assert_eq!(obs.cmp_map().attributes()[0], 0);

        // Original run clears everything, populates metadata, and arms preservation for the
        // paired colorized run.
        obs.set_original(true);
        obs.pre_exec(&mut state, &()).unwrap();
        obs.cmp_map_mut().headers_mut()[0] = AflppCmpLogHeader::new_with_raw_value(2);
        obs.cmp_map_mut().site_ids_mut()[0] = 0x1234_5678;
        obs.cmp_map_mut().attributes_mut()[0] = 9;
        obs.post_exec(&mut state, &(), &ExitKind::Ok).unwrap();

        // Paired colorized run clears only headers, keeping site_ids and attributes intact.
        obs.set_original(false);
        obs.pre_exec(&mut state, &()).unwrap();
        assert_eq!(obs.cmp_map().headers()[0].raw_value(), 0);
        assert_eq!(obs.cmp_map().site_ids()[0], 0x1234_5678);
        assert_eq!(obs.cmp_map().attributes()[0], 9);
        obs.post_exec(&mut state, &(), &ExitKind::Ok).unwrap();

        // A second non-original run without an intervening original run performs a full reset.
        obs.pre_exec(&mut state, &()).unwrap();
        assert_eq!(obs.cmp_map().site_ids()[0], 0);
        assert_eq!(obs.cmp_map().attributes()[0], 0);

        // Direct `CmpMap::reset` always clears all three tables.
        obs.cmp_map_mut().site_ids_mut()[0] = 42;
        obs.cmp_map_mut().attributes_mut()[0] = 5;
        obs.cmp_map_mut().reset().unwrap();
        assert_eq!(obs.cmp_map().site_ids()[0], 0);
        assert_eq!(obs.cmp_map().attributes()[0], 0);
    }
}
