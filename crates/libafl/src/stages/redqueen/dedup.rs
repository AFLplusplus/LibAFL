//! Exact cross-site comparison deduplication for a single `RedQueen` pass.

use core::{
    cmp::Ordering,
    hash::{BuildHasher, Hash},
};

use hashbrown::{DefaultHashBuilder, HashMap, HashSet, HashTable};

use super::int::CmpAttr;
use crate::observers::cmp::{AflppCmpValuesMetadata, CmpBytesRow, CmpRowRef};

/// Maximum entries retained in each dedup container across smaller inputs.
const MAX_RETAINED_DEDUP_ENTRIES: usize = 8 * 1024;

/// One logged 16-, 32-, or 64-bit integer comparison stored at native 64-bit width.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
struct SeenInt64 {
    width: u8,
    attr: u8,
    orig_lhs: u64,
    orig_rhs: u64,
    new_lhs: u64,
    new_rhs: u64,
}

/// One logged 128-bit integer comparison (allocated separately so smaller widths stay compact).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
struct SeenInt128 {
    width: u8,
    attr: u8,
    orig_lhs: u128,
    orig_rhs: u128,
    new_lhs: u128,
    new_rhs: u128,
}

/// One untainted 16-, 32-, or 64-bit `(pat, rep)` direction (table cleared between widths).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub(super) struct UntaintedInt64 {
    pub(super) pat: u64,
    pub(super) rep: u64,
}

/// One untainted 128-bit `(pat, rep)` direction (allocated only when 128-bit entries exist).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub(super) struct UntaintedInt128 {
    pub(super) pat: u128,
    pub(super) rep: u128,
}

/// Resolution state for one scanned untainted integer direction.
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

const _: () = assert!(size_of::<SeenBytes>() == 24);

#[inline]
fn canonical_int_sides<T: Ord + Copy>(
    orig: [T; 2],
    new: [T; 2],
    attr: CmpAttr,
) -> ([T; 2], [T; 2], u8) {
    match (orig[0], new[0]).cmp(&(orig[1], new[1])) {
        Ordering::Less => (orig, new, attr.raw()),
        Ordering::Greater => ([orig[1], orig[0]], [new[1], new[0]], attr.swapped().raw()),
        Ordering::Equal => (orig, new, attr.raw().min(attr.swapped().raw())),
    }
}

#[inline]
fn canonical_paired_bytes<'a>(
    orig: [&'a [u8]; 2],
    new: [&'a [u8]; 2],
) -> ([&'a [u8]; 2], [&'a [u8]; 2]) {
    if (orig[0], new[0]) <= (orig[1], new[1]) {
        (orig, new)
    } else {
        ([orig[1], orig[0]], [new[1], new[0]])
    }
}

/// Comparisons already solved in the current pass.
///
/// Identical or operand-swapped entries logged at different sites produce identical candidates,
/// so they only need to be evaluated once. Entries are compared by value, never by hash alone.
#[derive(Debug, Default)]
pub(crate) struct SeenCmps {
    ints64: HashSet<SeenInt64>,
    ints128: HashSet<SeenInt128>,
    pub(super) untainted64: HashMap<UntaintedInt64, UntaintedOutcome>,
    pub(super) untainted128: HashMap<UntaintedInt128, UntaintedOutcome>,
    bytes: HashTable<SeenBytes>,
    hasher: DefaultHashBuilder,
}

impl SeenCmps {
    /// Clears all entries and caps retained capacity so one outlier testcase cannot bloat RSS.
    pub(crate) fn reset(&mut self) {
        self.ints64.clear();
        self.ints64.shrink_to(MAX_RETAINED_DEDUP_ENTRIES);
        if self.ints128.capacity() > 0 {
            self.ints128.clear();
            self.ints128.shrink_to(MAX_RETAINED_DEDUP_ENTRIES);
        }
        if self.untainted64.capacity() > 0 {
            self.untainted64.clear();
            self.untainted64.shrink_to(MAX_RETAINED_DEDUP_ENTRIES);
        }
        if self.untainted128.capacity() > 0 {
            self.untainted128.clear();
            self.untainted128.shrink_to(MAX_RETAINED_DEDUP_ENTRIES);
        }
        self.bytes.clear();
        self.bytes
            .shrink_to(MAX_RETAINED_DEDUP_ENTRIES, |entry| entry.hash);
    }

    /// Clears the untainted 64-bit table between integer widths (`u16` / `u32` / `u64`).
    #[inline]
    pub(super) fn clear_untainted64(&mut self) {
        self.untainted64.clear();
    }

    /// Returns `true` if this 16-/32-/64-bit comparison (up to symmetric operand swap) was not
    /// seen yet in this pass.
    #[inline]
    pub(super) fn insert_int64(
        &mut self,
        width: u8,
        attr: CmpAttr,
        orig: [u64; 2],
        new: [u64; 2],
    ) -> bool {
        let (orig, new, attr) = canonical_int_sides(orig, new, attr);
        self.ints64.insert(SeenInt64 {
            width,
            attr,
            orig_lhs: orig[0],
            orig_rhs: orig[1],
            new_lhs: new[0],
            new_rhs: new[1],
        })
    }

    /// Returns `true` if this 128-bit comparison (up to symmetric operand swap) was not seen yet
    /// in this pass.
    #[inline]
    pub(super) fn insert_int128(
        &mut self,
        width: u8,
        attr: CmpAttr,
        orig: [u128; 2],
        new: [u128; 2],
    ) -> bool {
        let (orig, new, attr) = canonical_int_sides(orig, new, attr);
        self.ints128.insert(SeenInt128 {
            width,
            attr,
            orig_lhs: orig[0],
            orig_rhs: orig[1],
            new_lhs: new[0],
            new_rhs: new[1],
        })
    }

    /// Returns `true` if this colorized routine comparison (up to symmetric operand swap) was not
    /// seen yet in this pass.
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
        let (c_orig, c_new) = canonical_paired_bytes(orig, new);
        let entry = SeenBytes {
            hash: self.hasher.hash_one((hshape, c_orig, c_new)),
            map_idx,
            row_idx,
            hshape,
        };
        self.insert_entry(entry, |seen| {
            if seen.hshape != hshape {
                return false;
            }
            let (Some(CmpRowRef::Bytes(o)), Some(CmpRowRef::Bytes(n))) = (
                cmp_meta.orig_row(seen.map_idx as usize),
                cmp_meta.new_row(seen.map_idx as usize),
            ) else {
                return false;
            };
            let (Some((so0, so1)), Some((sn0, sn1))) =
                (o.get(seen.row_idx as usize), n.get(seen.row_idx as usize))
            else {
                return false;
            };
            canonical_paired_bytes([so0, so1], [sn0, sn1]) == (c_orig, c_new)
        })
    }

    /// Returns `true` if this uncolorized routine comparison was not seen yet in this pass.
    ///
    /// Order is canonicalized because uncolorized routine scanning treats both sides symmetrically.
    pub(super) fn insert_uncolorized_bytes(
        &mut self,
        row: CmpBytesRow<'_>,
        row_idx: usize,
        pair: [&[u8]; 2],
    ) -> bool {
        fn canonical(p: [&[u8]; 2]) -> [&[u8]; 2] {
            if p[0] <= p[1] { p } else { [p[1], p[0]] }
        }
        let Ok(row_idx) = u32::try_from(row_idx) else {
            return true;
        };
        let pair = canonical(pair);
        let entry = SeenBytes {
            hash: self.hasher.hash_one(pair),
            map_idx: 0,
            row_idx,
            hshape: 0,
        };
        self.insert_entry(entry, |seen| {
            row.get(seen.row_idx as usize)
                .map(|(a, b)| canonical([a, b]))
                == Some(pair)
        })
    }

    fn insert_entry(&mut self, entry: SeenBytes, is_same: impl Fn(&SeenBytes) -> bool) -> bool {
        if self
            .bytes
            .find(entry.hash, |seen| seen.hash == entry.hash && is_same(seen))
            .is_some()
        {
            return false;
        }
        self.bytes
            .insert_unique(entry.hash, entry, |entry| entry.hash);
        true
    }
}
