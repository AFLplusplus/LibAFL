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

fn assert_aflpp_map_5x_fields(map: &AflppCmpLogMap, last: usize) {
    assert_eq!(map.headers()[0].raw_value(), 1 | (3 << 6));
    assert_eq!(map.headers()[last].raw_value(), 2 | (1 << 11));
    assert_eq!(map.values().operands()[0][0].v0(), 0x1122_3344_5566_7788);
    assert_eq!(map.values().operands()[0][0].occurrence(), 42);
    assert_eq!(map.values().fn_operands()[last][0].addr_attr(), 0x5a);
    assert_eq!(map.values().fn_operands()[last][0].occurrence(), 99);
    assert_eq!(map.site_ids()[0], 0xdead_beef);
    assert_eq!(map.site_ids()[last], 0x1234_5678);
    assert_eq!(map.attributes()[0], 0x00ab);
    assert_eq!(map.attributes()[last], 0xcdef);
}

#[inline(never)]
fn assert_deserialize_aflpp_map_by_value(encoded: &[u8], last: usize) {
    let roundtripped: AflppCmpLogMap = postcard::from_bytes(encoded).unwrap();
    assert_aflpp_map_5x_fields(&roundtripped, last);
}

#[test]
fn test_aflpp_cmplog_map_5x_fields_and_serde_roundtrip() {
    use super::AflppCmpLogFnOperands;

    const MAX_STACK_DESERIALIZE_BYTES: usize = 65_536;

    // Default dimensions allocate ~144 MiB, which is too large to serialize under Miri;
    // Miri runs this test with small `LIBAFL_CMPLOG_MAP_W`/`LIBAFL_CMPLOG_MAP_H`.
    if cfg!(miri) && size_of::<AflppCmpLogMap>() > MAX_STACK_DESERIALIZE_BYTES {
        return;
    }

    let last = CMPLOG_MAP_W - 1;
    let mut map = AflppCmpLogMap::boxed();
    map.headers_mut()[0] = AflppCmpLogHeader::new_with_raw_value(1 | (3 << 6));
    map.headers_mut()[last] = AflppCmpLogHeader::new_with_raw_value(2 | (1 << 11));

    let mut op = AflppCmpLogOperands::new(0x1122_3344_5566_7788, 0x8877_6655_4433_2211);
    op.occurrence = 42;
    assert_eq!(op.occurrence(), 42);
    map.values_mut().operands_mut()[0][0] = op;

    let mut fn_op = AflppCmpLogFnOperands::new(b"hello", b"world");
    fn_op.addr_attr = 0x5a;
    fn_op.occurrence = 99;
    assert_eq!(fn_op.addr_attr(), 0x5a);
    assert_eq!(fn_op.occurrence(), 99);
    map.values_mut().fn_operands_mut()[last][0] = fn_op;

    map.site_ids_mut()[0] = 0xdead_beef;
    map.site_ids_mut()[last] = 0x1234_5678;
    map.attributes_mut()[0] = 0x00ab;
    map.attributes_mut()[last] = 0xcdef;

    let encoded = postcard::to_allocvec(&*map).unwrap();

    // `deserialize_in_place` works across all map dimensions without moving the map onto the stack.
    let mut in_place = AflppCmpLogMap::boxed();
    let mut de = postcard::Deserializer::from_bytes(&encoded);
    AflppCmpLogMap::deserialize_in_place(&mut de, &mut in_place).unwrap();
    assert_aflpp_map_5x_fields(&in_place, last);

    // By-value `deserialize` returns `AflppCmpLogMap` on the stack; keep it in an out-of-line
    // helper so debug builds do not reserve 144 MiB on the caller's stack frame, and call it
    // whenever the configured dimensions fit safely on a test thread stack (e.g. under Miri).
    if size_of::<AflppCmpLogMap>() <= MAX_STACK_DESERIALIZE_BYTES {
        assert_deserialize_aflpp_map_by_value(&encoded, last);
    }
}
