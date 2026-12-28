//! Reusable byte-position, transform-delta, and ASCII-integer indices over the active testcase.

use alloc::vec::Vec;
use core::ops::Range;

use super::{MAX_RETAINED_SCRATCH_BYTES, int::RedQueenInt};
use crate::Error;

const MAX_ASCII_INT_LEN: usize = 32;
/// Above this many ASCII integers, build a 256-bucket CSR index keyed by `orig_val as u8` so
/// `ascii2num` lookups avoid scanning every number in large text inputs.
const ASCII_INT_INDEX_THRESHOLD: usize = 32;
const BLOOM_BITS_PER_WINDOW: usize = 64;
const MIN_BLOOM_BITS: usize = 1 << 13;
const MAX_BLOOM_BITS: usize = 1 << 24;
const U16_BUCKETS: usize = 1 << 16;
/// Above this many changed 2-byte windows, the 16-bit delta space saturates a Bloom filter;
/// switch lazily to an exact 65,536-bucket offset index instead.
pub(super) const U16_DELTA_INDEX_MIN_WINDOWS: usize = 4096;

/// Shrinks a reusable `Vec` back to `max_cap` once a smaller target arrives.
#[inline]
pub(super) fn cap_retained_vec<T>(vec: &mut Vec<T>, target_len: usize, max_cap: usize) {
    if vec.capacity() > max_cap && target_len <= max_cap {
        vec.shrink_to(max_cap);
    }
}

struct DeltaList<T, const N: usize> {
    vals: [T; N],
    len: usize,
}

impl<T, const N: usize> DeltaList<T, N> {
    #[inline]
    fn as_slice(&self) -> &[T] {
        &self.vals[..self.len]
    }
}

#[inline]
fn window_deltas<T: RedQueenInt>(b: T, o: T) -> DeltaList<T, 4> {
    let xor = o ^ b;
    DeltaList {
        vals: [
            o.wrapping_sub(b),
            o.swap_bytes().wrapping_sub(b.swap_bytes()),
            xor,
            xor.clear_case_bits(),
        ],
        len: if b.all_ascii_alpha() && o.all_ascii_alpha() {
            4
        } else {
            3
        },
    }
}

#[inline]
fn query_deltas<T: RedQueenInt>(pat: T, o_pat: T, check_case: bool) -> DeltaList<T, 5> {
    let (xor, folded) = (pat ^ o_pat, (pat ^ o_pat).clear_case_bits());
    DeltaList {
        vals: [
            o_pat.wrapping_sub(pat),
            xor,
            xor.swap_bytes(),
            folded,
            folded.swap_bytes(),
        ],
        len: if check_case { 5 } else { 3 },
    }
}

struct BloomSlot {
    word: usize,
    mask: u64,
}

/// Register-blocked Bloom filter (all 3 bits in one 64-bit word) over changed window deltas.
#[derive(Debug, Default)]
pub(super) struct TransformFilter {
    pub(super) bits: Vec<u64>,
}

impl TransformFilter {
    fn reset(&mut self, windows: usize) {
        let words = windows
            .saturating_mul(BLOOM_BITS_PER_WINDOW)
            .clamp(MIN_BLOOM_BITS, MAX_BLOOM_BITS)
            .next_power_of_two()
            / 64;
        self.bits.clear();
        self.bits.resize(words, 0);
    }

    #[inline]
    fn slot(&self, x: u64) -> BloomSlot {
        let h = x.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let h = h ^ (h >> 27);
        BloomSlot {
            word: (h as usize) & (self.bits.len() - 1),
            mask: (1u64 << ((h >> 32) & 63))
                | (1u64 << ((h >> 38) & 63))
                | (1u64 << ((h >> 44) & 63)),
        }
    }

    #[inline]
    fn insert(&mut self, x: u64) {
        let s = self.slot(x);
        self.bits[s.word] |= s.mask;
    }

    #[inline]
    pub(super) fn may_match<T: RedQueenInt>(&self, pat: T, o_pat: T, check_case: bool) -> bool {
        query_deltas(pat, o_pat, check_case)
            .as_slice()
            .iter()
            .any(|&d| {
                let s = self.slot(d.filter_key());
                (self.bits[s.word] & s.mask) == s.mask
            })
    }
}

#[inline]
fn for_each_unique_u16(vals: &[u16], mut f: impl FnMut(u16)) {
    for (i, &v) in vals.iter().enumerate() {
        if !vals[..i].contains(&v) {
            f(v);
        }
    }
}

#[derive(Debug, Copy, Clone)]
struct DeltaEntry {
    off: u32,
    next: u32,
}

/// Exact lazy 65,536-bucket index mapping 16-bit transform deltas to window offsets.
#[derive(Debug, Default)]
pub(super) struct U16DeltaIndex {
    pub(super) built: bool,
    head: Vec<u32>,
    entries: Vec<DeltaEntry>,
    pub(super) hits: Vec<u32>,
}

impl U16DeltaIndex {
    fn reset(&mut self, windows: usize) {
        self.head.clear();
        self.head.resize(U16_BUCKETS, u32::MAX);
        self.entries.clear();
        self.entries.reserve(windows.saturating_mul(4));
        self.built = true;
    }

    #[inline]
    fn insert(&mut self, delta: u16, off: u32) {
        let slot = &mut self.head[usize::from(delta)];
        let idx = self.entries.len() as u32;
        self.entries.push(DeltaEntry { off, next: *slot });
        *slot = idx;
    }

    pub(super) fn collect_side(&self, pat: u16, o_pat: u16, check_case: bool, out: &mut Vec<u32>) {
        for_each_unique_u16(query_deltas(pat, o_pat, check_case).as_slice(), |d| {
            let mut cur = self.head[usize::from(d)];
            while cur != u32::MAX {
                let e = self.entries[cur as usize];
                out.push(e.off);
                cur = e.next;
            }
        });
    }
}

/// Pre-parsed tainted ASCII decimal or hexadecimal integer in the original input.
#[derive(Debug, Copy, Clone)]
pub(super) struct AsciiIntSpan {
    /// Start offset of the replaceable span (for `0x...` hex, points past `"0x"` to the digits).
    pub(super) start: u32,
    pub(super) len: u16,
    pub(super) is_hex: bool,
    pub(super) is_neg: bool,
    pub(super) upper_hex: bool,
    pub(super) orig_val: u64,
    pub(super) new_val: u64,
}

/// Populates a stable 256-bucket CSR index `(starts, order)` mapping `0..items.len()` by
/// `key(item)`. Every slot in `order[..items.len()]` is overwritten, so existing elements are
/// reused without zero-filling.
#[inline]
fn fill_u8_csr<T>(
    items: &[T],
    key: impl Fn(&T) -> u8,
    starts: &mut [u32; 257],
    order: &mut Vec<u32>,
) {
    let mut counts = [0u32; 256];
    for item in items {
        counts[usize::from(key(item))] += 1;
    }
    let mut sum = 0u32;
    for (dst, &c) in starts.iter_mut().zip(&counts) {
        *dst = sum;
        sum += c;
    }
    starts[256] = sum;
    if order.len() < items.len() {
        order.resize(items.len(), 0);
    } else {
        order.truncate(items.len());
    }
    let mut write_pos: [u32; 256] = starts[..256].try_into().unwrap();
    for (idx, item) in items.iter().enumerate() {
        let slot = &mut write_pos[usize::from(key(item))];
        order[*slot as usize] = idx as u32;
        *slot += 1;
    }
}

/// Reusable 256-bucket CSR index over `orig_bytes`, plus tainted change runs, lazy transform
/// delta filters, and ASCII integers.
#[derive(Debug)]
pub(crate) struct FirstByteIndex {
    starts: [u32; 257],
    pub(super) offsets: Vec<u32>,
    pub(super) changed_runs: Vec<Range<usize>>,
    pub(super) ascii_ints: Vec<AsciiIntSpan>,
    ascii_starts: [u32; 257],
    ascii_order: Vec<u32>,
    ascii_indexed: bool,
    /// Lazy delta Bloom filters for `width` in `{2, 4, 8, 16}` (slots `0..4`).
    xform_filters: [TransformFilter; 4],
    pub(super) u16_delta_index: U16DeltaIndex,
    pub(super) indexed_len: usize,
    pub(super) changed_u16_windows: usize,
}

impl Default for FirstByteIndex {
    fn default() -> Self {
        Self {
            starts: [0; 257],
            offsets: Vec::new(),
            changed_runs: Vec::new(),
            ascii_ints: Vec::new(),
            ascii_starts: [0; 257],
            ascii_order: Vec::new(),
            ascii_indexed: false,
            xform_filters: core::array::from_fn(|_| TransformFilter::default()),
            u16_delta_index: U16DeltaIndex::default(),
            indexed_len: 0,
            changed_u16_windows: 0,
        }
    }
}

impl FirstByteIndex {
    fn build_csr(&mut self, orig: &[u8], len: usize) {
        if self.indexed_len > MAX_RETAINED_SCRATCH_BYTES && len <= MAX_RETAINED_SCRATCH_BYTES {
            // One outlier must not pin its index, which takes many times the input size.
            *self = Self::default();
        }
        self.indexed_len = len;
        self.changed_runs.clear();
        self.changed_u16_windows = 0;
        self.ascii_ints.clear();
        self.ascii_indexed = false;
        for f in &mut self.xform_filters {
            f.bits.clear();
        }
        self.u16_delta_index.built = false;

        fill_u8_csr(&orig[..len], |&b| b, &mut self.starts, &mut self.offsets);
    }

    /// Rebuilds the index in `O(min(orig.len(), new.len()))` while reusing heap allocations.
    pub(super) fn build(&mut self, orig: &[u8], new: &[u8], build_transforms: bool) {
        let len = orig.len().min(new.len()).min(u32::MAX as usize);
        self.build_csr(orig, len);

        if build_transforms {
            let mut i = 0usize;
            while i < len {
                if orig[i] == new[i] {
                    i += 1;
                } else {
                    let start = i;
                    i += 1;
                    while i < len && orig[i] != new[i] {
                        i += 1;
                    }
                    self.changed_runs.push(start..i);
                }
            }
            self.scan_ascii_ints(&orig[..len], &new[..len], true);
        }
        self.changed_u16_windows = self.count_changed_windows(2, len);
    }

    /// Rebuilds the index over `orig` without a colorized buffer (for `CmpValuesMetadata`).
    pub(super) fn build_untainted(&mut self, orig: &[u8], scan_ascii: bool) {
        let len = orig.len().min(u32::MAX as usize);
        self.build_csr(orig, len);
        if scan_ascii {
            self.scan_ascii_ints(&orig[..len], &orig[..len], false);
        }
    }

    #[cfg(test)]
    pub(super) fn has_transform_filter<T: RedQueenInt>(&self) -> bool {
        !self.xform_filters[T::FILTER_SLOT].bits.is_empty()
    }

    #[inline]
    pub(super) fn positions(&self, byte: u8) -> &[u32] {
        let s = self.starts[usize::from(byte)] as usize;
        let e = self.starts[usize::from(byte) + 1] as usize;
        &self.offsets[s..e]
    }

    /// Picks the byte index `k` in `pat` whose bucket has the fewest positions, avoiding
    /// `O(input_len)` scans when `pat[0]` is a frequent byte such as `0x00`.
    #[inline]
    pub(super) fn rarest_byte(&self, pat: &[u8]) -> (usize, &[u32]) {
        let (mut best_k, mut best_slice) = (0usize, self.positions(pat[0]));
        for (k, &b) in pat.iter().enumerate().skip(1) {
            if best_slice.is_empty() {
                break;
            }
            let s = self.positions(b);
            if s.len() < best_slice.len() {
                (best_k, best_slice) = (k, s);
            }
        }
        (best_k, best_slice)
    }

    /// Yields disjoint ascending offset ranges of `width`-byte windows overlapping `changed_runs`.
    pub(super) fn changed_window_ranges(
        &self,
        width: usize,
        max_len: usize,
    ) -> impl Iterator<Item = Range<usize>> + '_ {
        let valid = width > 0 && max_len >= width;
        let max_start = max_len.saturating_sub(width);
        let mut cursor = 0usize;
        self.changed_runs
            .iter()
            .take_while(move |_| valid && cursor <= max_start)
            .filter_map(move |run| {
                let start = run.start.saturating_sub(width - 1).max(cursor);
                let end = run.end.min(max_start + 1);
                (start < end).then(|| {
                    cursor = end;
                    start..end
                })
            })
    }

    fn count_changed_windows(&self, width: usize, max_len: usize) -> usize {
        self.changed_window_ranges(width, max_len)
            .map(|r| r.len())
            .sum()
    }

    /// Returns the delta filter for `T`-sized windows, building it on first use per input.
    pub(super) fn transform_filter<T: RedQueenInt>(
        &mut self,
        orig: &[u8],
        new: &[u8],
    ) -> &TransformFilter {
        let slot = T::FILTER_SLOT;
        if self.xform_filters[slot].bits.is_empty() {
            let len = self.indexed_len;
            let mut filter = core::mem::take(&mut self.xform_filters[slot]);
            filter.reset(self.count_changed_windows(T::WIDTH, len));
            for range in self.changed_window_ranges(T::WIDTH, len) {
                for off in range {
                    for &d in window_deltas(T::read_be(orig, off), T::read_be(new, off)).as_slice()
                    {
                        filter.insert(d.filter_key());
                    }
                }
            }
            self.xform_filters[slot] = filter;
        }
        &self.xform_filters[slot]
    }

    /// Lazily builds the exact 16-bit delta bucket index once per large input.
    pub(super) fn ensure_u16_delta_index(&mut self, orig: &[u8], new: &[u8]) {
        if self.u16_delta_index.built {
            return;
        }
        let len = self.indexed_len;
        let mut idx = core::mem::take(&mut self.u16_delta_index);
        idx.reset(self.changed_u16_windows);
        for range in self.changed_window_ranges(2, len) {
            for off in range {
                let deltas = window_deltas(u16::read_be(orig, off), u16::read_be(new, off));
                for_each_unique_u16(deltas.as_slice(), |d| idx.insert(d, off as u32));
            }
        }
        self.u16_delta_index = idx;
    }

    /// Visits pre-scanned ASCII integers matching `low_byte` (i.e. `orig_val as u8`) in
    /// non-decreasing start-offset order, stopping early when `visit` returns `Ok(false)`.
    #[inline]
    pub(super) fn for_each_ascii_int(
        &self,
        low_byte: u8,
        mut visit: impl FnMut(AsciiIntSpan) -> Result<bool, Error>,
    ) -> Result<(), Error> {
        if self.ascii_indexed {
            let s = self.ascii_starts[usize::from(low_byte)] as usize;
            let e = self.ascii_starts[usize::from(low_byte) + 1] as usize;
            for &idx in &self.ascii_order[s..e] {
                if !visit(self.ascii_ints[idx as usize])? {
                    break;
                }
            }
        } else {
            for &span in &self.ascii_ints {
                if !visit(span)? {
                    break;
                }
            }
        }
        Ok(())
    }

    fn build_ascii_int_index(&mut self) {
        if self.ascii_ints.len() <= ASCII_INT_INDEX_THRESHOLD {
            return;
        }
        fill_u8_csr(
            &self.ascii_ints,
            |span| span.orig_val as u8,
            &mut self.ascii_starts,
            &mut self.ascii_order,
        );
        self.ascii_indexed = true;
    }

    fn push_unsigned_ascii_int(
        &mut self,
        orig: &[u8],
        new: &[u8],
        range: Range<usize>,
        radix: u32,
        require_changed: bool,
    ) {
        let os = &orig[range.clone()];
        let vals = if require_changed {
            let ns = &new[range.clone()];
            (os != ns)
                .then(|| parse_radix_u64(os, radix).zip(parse_radix_u64(ns, radix)))
                .flatten()
                .filter(|(o, n)| o != n)
        } else {
            parse_radix_u64(os, radix).map(|v| (v, v))
        };
        if let Some((orig_val, new_val)) = vals {
            self.ascii_ints.push(AsciiIntSpan {
                start: range.start as u32,
                len: (range.end - range.start) as u16,
                is_hex: radix == 16,
                is_neg: false,
                upper_hex: radix == 16 && os.iter().any(u8::is_ascii_uppercase),
                orig_val,
                new_val,
            });
        }
    }

    fn scan_ascii_ints(&mut self, orig: &[u8], new: &[u8], require_changed: bool) {
        let len = orig.len();
        let mut i = 0;
        while i < len {
            let cap = (i + MAX_ASCII_INT_LEN).min(len);
            let span_end = |s: usize, pred: fn(&u8) -> bool| {
                orig[s..cap]
                    .iter()
                    .position(|b| !pred(b))
                    .map_or(cap, |k| s + k)
            };
            if i + 2 < len
                && orig[i] == b'0'
                && orig[i + 1].eq_ignore_ascii_case(&b'x')
                && orig[i + 2].is_ascii_hexdigit()
            {
                let (ds, end) = (i + 2, span_end(i + 3, u8::is_ascii_hexdigit));
                let os = &orig[ds..end];
                let ov = parse_radix_u64(os, 16);
                let nv = if require_changed {
                    let n_ds = if new[i] == b'0' && new[i + 1].eq_ignore_ascii_case(&b'x') {
                        ds
                    } else {
                        i
                    };
                    parse_radix_u64(&new[n_ds..end], 16)
                } else {
                    ov
                };
                i = end;
                if let Some((orig_val, new_val)) =
                    ov.zip(nv).filter(|(o, n)| !require_changed || o != n)
                {
                    self.ascii_ints.push(AsciiIntSpan {
                        start: ds as u32,
                        len: (end - ds) as u16,
                        is_hex: true,
                        is_neg: false,
                        upper_hex: os.iter().any(u8::is_ascii_uppercase),
                        orig_val,
                        new_val,
                    });
                }
            } else if orig[i] == b'-' && i + 1 < len && orig[i + 1].is_ascii_digit() {
                let (start, end) = (i, span_end(i + 2, u8::is_ascii_digit));
                i = end;
                let ov = parse_radix_u64(&orig[start + 1..end], 10)
                    .filter(|&m| m <= (i64::MAX as u64) + 1)
                    .map(u64::wrapping_neg);
                let nv = if !require_changed {
                    ov
                } else if new[start] == b'-' {
                    parse_radix_u64(&new[start + 1..end], 10).map(u64::wrapping_neg)
                } else {
                    parse_radix_u64(&new[start..end], 10)
                };
                if let Some((orig_val, new_val)) =
                    ov.zip(nv).filter(|(o, n)| !require_changed || o != n)
                {
                    self.ascii_ints.push(AsciiIntSpan {
                        start: start as u32,
                        len: (end - start) as u16,
                        is_hex: false,
                        is_neg: true,
                        upper_hex: false,
                        orig_val,
                        new_val,
                    });
                }
                // Also record the unsigned digits so hyphen-delimited values (`2026-04-12`, `id-42`)
                // still match unsigned comparisons while preserving ascending `start` order.
                self.push_unsigned_ascii_int(orig, new, start + 1..end, 10, require_changed);
            } else if orig[i].is_ascii_digit() {
                let start = i;
                let dec_end = span_end(start + 1, u8::is_ascii_digit);
                self.push_unsigned_ascii_int(orig, new, start..dec_end, 10, require_changed);
                let prev_alnum = start > 0 && orig[start - 1].is_ascii_alphanumeric();
                if !prev_alnum {
                    let hex_end = span_end(dec_end, u8::is_ascii_hexdigit);
                    let next_alnum = hex_end < len && orig[hex_end].is_ascii_alphanumeric();
                    if hex_end > dec_end && !next_alnum {
                        self.push_unsigned_ascii_int(
                            orig,
                            new,
                            start..hex_end,
                            16,
                            require_changed,
                        );
                    }
                }
                // Advance only past the decimal digits so trailing decimal runs or `0x` literals
                // (e.g. `12a34`, `1e5`) remain visible; `prev_alnum` blocks duplicate hex spans.
                i = dec_end;
            } else if orig[i].is_ascii_hexdigit() {
                let start = i;
                let prev_alnum = start > 0 && orig[start - 1].is_ascii_alphanumeric();
                if !prev_alnum {
                    let hex_end = span_end(start + 1, u8::is_ascii_hexdigit);
                    let next_alnum = hex_end < len && orig[hex_end].is_ascii_alphanumeric();
                    if !next_alnum {
                        self.push_unsigned_ascii_int(
                            orig,
                            new,
                            start..hex_end,
                            16,
                            require_changed,
                        );
                    }
                }
                // Advance only past hex letters so following decimal digits or `0x` literals
                // (e.g. `id123`, `size64`, `f42px`, `size0x10`, `a0x10`) are never swallowed.
                i = span_end(start + 1, |b| matches!(b, b'a'..=b'f' | b'A'..=b'F'));
            } else {
                i += 1;
            }
        }
        self.build_ascii_int_index();
    }
}

/// Parses leading decimal or hex digits like C `strtoull` (`None` only on overflow).
#[inline]
fn parse_radix_u64(bytes: &[u8], radix: u32) -> Option<u64> {
    let mut val = 0u64;
    for &b in bytes {
        let Some(d) = char::from(b).to_digit(radix) else {
            break;
        };
        val = val
            .checked_mul(u64::from(radix))?
            .checked_add(u64::from(d))?;
    }
    Some(val)
}
