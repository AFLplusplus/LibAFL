//! Tests for `CmpValues::try_from(CmpValuesRef)` and `AflppCmpValuesMetadata::push_*` invariants.

use core::{cell::Cell, panic::AssertUnwindSafe};
use std::panic::catch_unwind;

use libafl::{
    Error,
    observers::cmp::{
        AflppCmpLogHeader, AflppCmpValuesMetadata, CmpRowRef, CmpValues, CmpValuesMetadata,
        CmpValuesRef, CmplogBytes,
    },
};

struct TrackedRow<'a, T> {
    item: T,
    entered: &'a Cell<bool>,
}

impl<T> IntoIterator for TrackedRow<'_, T> {
    type Item = T;
    type IntoIter = core::iter::Once<T>;

    fn into_iter(self) -> Self::IntoIter {
        self.entered.set(true);
        core::iter::once(self.item)
    }
}

fn panic_msg(payload: &(dyn core::any::Any + Send)) -> &str {
    payload
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| payload.downcast_ref::<&'static str>().copied())
        .expect("expected string panic payload")
}

#[test]
fn cmp_values_metadata_arena_and_serde_discriminants() {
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
    assert_eq!((m.len(), m.iter().len(), m.get(7)), (7, 7, None));
    assert_eq!(
        CmpValues::try_from(m.get(4).unwrap()).unwrap(),
        CmpValues::U128((9, 10, true))
    );
    assert!(matches!(
        CmpValues::try_from(m.get(6).unwrap()),
        Err(Error::IllegalArgument(..))
    ));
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
}

#[test]
fn cmp_values_try_from_ref_rejects_oversized_bytes() {
    let max = [b'A'; CmplogBytes::MAX_LEN];
    let over = [b'B'; CmplogBytes::MAX_LEN + 1];

    for (src, expected) in [
        (CmpValuesRef::U8((1, 2, true)), CmpValues::U8((1, 2, true))),
        (
            CmpValuesRef::U16((3, 4, false)),
            CmpValues::U16((3, 4, false)),
        ),
        (
            CmpValuesRef::U32((5, 6, true)),
            CmpValues::U32((5, 6, true)),
        ),
        (
            CmpValuesRef::U64((7, 8, false)),
            CmpValues::U64((7, 8, false)),
        ),
        (
            CmpValuesRef::U128((9, 10, true)),
            CmpValues::U128((9, 10, true)),
        ),
        (
            CmpValuesRef::Bytes((&max, b"")),
            CmpValues::Bytes((CmplogBytes::from_slice(&max), CmplogBytes::from_slice(b""))),
        ),
        (
            CmpValuesRef::Bytes((b"", &max)),
            CmpValues::Bytes((CmplogBytes::from_slice(b""), CmplogBytes::from_slice(&max))),
        ),
    ] {
        assert_eq!(CmpValues::try_from(src).unwrap(), expected);
    }

    for bad in [
        CmpValuesRef::Bytes((&over, &max)),
        CmpValuesRef::Bytes((&max, &over)),
        CmpValuesRef::Bytes((&over, &over)),
    ] {
        assert!(matches!(
            CmpValues::try_from(bad),
            Err(Error::IllegalArgument(..))
        ));
    }
}

#[test]
fn aflpp_push_accepts_into_iter_and_validates_idx_before_consuming_row() {
    let hdr = AflppCmpLogHeader::new_with_raw_value(1 | (3 << 6));
    let rtn_hdr = AflppCmpLogHeader::new_with_raw_value(1 | (3 << 6) | (1 << 11));
    let mut meta = AflppCmpValuesMetadata::new();

    meta.push_orig_u16(1, hdr, [(1, 2)]);
    meta.push_orig_u32(2, hdr, [(3, 4)]);
    meta.push_orig_u64(3, hdr, [(5, 6)]);
    meta.push_orig_u128(4, hdr, [(7, 8)]);
    meta.push_orig_bytes(5, rtn_hdr, [(&b"ab"[..], &b"cd"[..])]);

    meta.push_new_u16(1, [(10, 20)]);
    meta.push_new_u32(2, [(30, 40)]);
    meta.push_new_u64(3, [(50, 60)]);
    meta.push_new_u128(4, [(70, 80)]);
    meta.push_new_bytes(5, [(&b"ef"[..], &b"gh"[..])]);

    // Duplicate (5) and out-of-order (2) indices must panic before calling `into_iter()`,
    // so no orphaned entries can be written into the underlying arenas.
    let assert_rejected =
        |meta: &mut AflppCmpValuesMetadata,
         bad_idx: usize,
         f: &dyn Fn(&mut AflppCmpValuesMetadata, &Cell<bool>)| {
            let entered = Cell::new(false);
            let err = catch_unwind(AssertUnwindSafe(|| f(meta, &entered)))
                .expect_err("expected panic on non-ascending idx");
            assert!(!entered.get(), "row was consumed before idx validation");
            let msg = panic_msg(&*err);
            assert!(
                msg.contains("strictly ascending idx")
                    && msg.contains(&format!("got {bad_idx} after 5")),
                "unexpected panic message: {msg}"
            );
        };
    for bad_idx in [5, 2] {
        assert_rejected(&mut meta, bad_idx, &|m, entered| {
            m.push_orig_u32(
                bad_idx,
                hdr,
                TrackedRow {
                    item: (9, 9),
                    entered,
                },
            );
        });
        assert_rejected(&mut meta, bad_idx, &|m, entered| {
            m.push_new_u32(
                bad_idx,
                TrackedRow {
                    item: (9, 9),
                    entered,
                },
            );
        });
        assert_rejected(&mut meta, bad_idx, &|m, entered| {
            m.push_orig_bytes(
                bad_idx,
                rtn_hdr,
                TrackedRow {
                    item: (&b"xx"[..], &b"yy"[..]),
                    entered,
                },
            );
        });
        assert_rejected(&mut meta, bad_idx, &|m, entered| {
            m.push_new_bytes(
                bad_idx,
                TrackedRow {
                    item: (&b"xx"[..], &b"yy"[..]),
                    entered,
                },
            );
        });
    }

    assert_eq!(meta.headers().len(), 5);
    meta.push_orig_u32(6, hdr, [(11, 12)]);
    meta.push_new_u32(6, [(13, 14)]);
    assert_eq!(meta.orig_row(6), Some(CmpRowRef::U32(&[(11, 12)])));
    assert_eq!(meta.new_row(6), Some(CmpRowRef::U32(&[(13, 14)])));

    meta.clear_orig();
    meta.clear_new();
    meta.push_orig_u32(0, hdr, [(1, 1)]);
    meta.push_new_u32(0, [(2, 2)]);
    assert_eq!(meta.orig_row(0), Some(CmpRowRef::U32(&[(1, 1)])));
    assert_eq!(meta.new_row(0), Some(CmpRowRef::U32(&[(2, 2)])));
}
