//! Exact cross-site comparison deduplication for a single `RedQueen` pass.

use core::{
    cmp::Ordering,
    hash::{BuildHasher, Hash},
};

use hashbrown::{DefaultHashBuilder, HashMap, HashSet, HashTable};

use super::int::CmpAttr;
use crate::observers::cmp::{AflppCmpValuesMetadata, CmpBytesRow, CmpRowRef};

const MAX_RETAINED_DEDUP_ENTRIES: usize = 8 * 1024;

#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub(super) struct SeenInt<T> {
    width: u8,
    type_width: u8,
    attr: u8,
    orig: [T; 2],
    new: [T; 2],
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub(super) struct UntaintedInt<T> {
    pub(super) pat: T,
    pub(super) rep: T,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(super) enum UntaintedOutcome {
    Matched,
    Unmatched,
    UnmatchedTokenized,
}

/// Packed location of one logged routine comparison; its bytes stay in the metadata arenas.
#[derive(Debug, Copy, Clone)]
struct SeenBytes {
    hash: u64,
    map_idx: u32,
    row_idx: u32,
    hshape: u8,
}

const _: () = assert!(size_of::<SeenBytes>() <= 24);

#[inline]
fn canon_pair<'a>(orig: [&'a [u8]; 2], new: [&'a [u8]; 2]) -> ([&'a [u8]; 2], [&'a [u8]; 2]) {
    if (orig[0], new[0]) <= (orig[1], new[1]) {
        (orig, new)
    } else {
        ([orig[1], orig[0]], [new[1], new[0]])
    }
}

#[inline]
pub(super) fn insert_int<T: Ord + Copy + Eq + Hash>(
    set: &mut HashSet<SeenInt<T>>,
    width: u8,
    type_width: u8,
    attr: CmpAttr,
    orig: [T; 2],
    new: [T; 2],
) -> bool {
    let (orig, new, attr) = match (orig[0], new[0]).cmp(&(orig[1], new[1])) {
        Ordering::Less => (orig, new, attr.raw()),
        Ordering::Greater => ([orig[1], orig[0]], [new[1], new[0]], attr.swapped().raw()),
        Ordering::Equal => (orig, new, attr.raw().min(attr.swapped().raw())),
    };
    set.insert(SeenInt {
        width,
        type_width,
        attr,
        orig,
        new,
    })
}

/// Comparisons already solved in the current pass (compared by value, never hash alone).
#[derive(Debug, Default)]
pub(crate) struct SeenCmps {
    pub(super) ints64: HashSet<SeenInt<u64>>,
    pub(super) ints128: HashSet<SeenInt<u128>>,
    pub(super) untainted64: HashMap<UntaintedInt<u64>, UntaintedOutcome>,
    pub(super) untainted128: HashMap<UntaintedInt<u128>, UntaintedOutcome>,
    bytes: HashTable<SeenBytes>,
    hasher: DefaultHashBuilder,
}

impl SeenCmps {
    /// Clears all entries and caps retained capacity so one outlier testcase cannot bloat RSS.
    pub(crate) fn reset(&mut self) {
        self.ints64.clear();
        self.ints64.shrink_to(MAX_RETAINED_DEDUP_ENTRIES);
        self.ints128.clear();
        self.ints128.shrink_to(MAX_RETAINED_DEDUP_ENTRIES);
        self.untainted64.clear();
        self.untainted64.shrink_to(MAX_RETAINED_DEDUP_ENTRIES);
        self.untainted128.clear();
        self.untainted128.shrink_to(MAX_RETAINED_DEDUP_ENTRIES);
        self.bytes.clear();
        self.bytes.shrink_to(MAX_RETAINED_DEDUP_ENTRIES, |e| e.hash);
    }

    /// Returns `true` if this colorized routine comparison (up to operand swap) is new this pass.
    pub(super) fn insert_bytes(
        &mut self,
        cmp_meta: &AflppCmpValuesMetadata,
        map_idx: usize,
        row_idx: usize,
        hshape: usize,
        orig: [&[u8]; 2],
        new: [&[u8]; 2],
    ) -> bool {
        let (Ok(map_idx), Ok(row_idx)) = (u32::try_from(map_idx), u32::try_from(row_idx)) else {
            return true;
        };
        let hshape = u8::try_from(hshape).unwrap_or(u8::MAX);
        let key = canon_pair(orig, new);
        let entry = SeenBytes {
            hash: self.hasher.hash_one((hshape, key)),
            map_idx,
            row_idx,
            hshape,
        };
        self.insert_entry(entry, |seen| {
            seen.hshape == hshape
                && match (
                    cmp_meta.orig_row(seen.map_idx as usize),
                    cmp_meta.new_row(seen.map_idx as usize),
                ) {
                    (Some(CmpRowRef::Bytes(o)), Some(CmpRowRef::Bytes(n))) => o
                        .get(seen.row_idx as usize)
                        .zip(n.get(seen.row_idx as usize))
                        .is_some_and(|((o0, o1), (n0, n1))| canon_pair([o0, o1], [n0, n1]) == key),
                    _ => false,
                }
        })
    }

    /// Returns `true` if this uncolorized routine comparison (up to operand swap) is new this pass.
    pub(super) fn insert_uncolorized_bytes(
        &mut self,
        row: CmpBytesRow<'_>,
        row_idx: usize,
        pair: [&[u8]; 2],
    ) -> bool {
        let Ok(row_idx) = u32::try_from(row_idx) else {
            return true;
        };
        let pair = canon_pair(pair, pair).0;
        let entry = SeenBytes {
            hash: self.hasher.hash_one(pair),
            map_idx: 0,
            row_idx,
            hshape: 0,
        };
        self.insert_entry(entry, |seen| {
            row.get(seen.row_idx as usize)
                .is_some_and(|(a, b)| canon_pair([a, b], [a, b]).0 == pair)
        })
    }

    fn insert_entry(&mut self, entry: SeenBytes, is_same: impl Fn(&SeenBytes) -> bool) -> bool {
        if self
            .bytes
            .find(entry.hash, |s| s.hash == entry.hash && is_same(s))
            .is_some()
        {
            return false;
        }
        self.bytes.insert_unique(entry.hash, entry, |e| e.hash);
        true
    }
}
