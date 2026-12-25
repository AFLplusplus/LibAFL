//! Reusable byte-position, transform-delta, and ASCII-integer indices over the active testcase.

use alloc::vec::Vec;
use core::ops::Range;

use super::int::RedQueenInt;

const MAX_ASCII_INT_LEN: usize = 32;
const BLOOM_BITS_PER_WINDOW: usize = 64;
const MIN_BLOOM_BITS: usize = 1 << 13;
const MAX_BLOOM_BITS: usize = 1 << 24;
/// Above this many changed 2-byte windows, the 65,536-value `u16` delta space saturates a Bloom
/// filter (birthday paradox); switch lazily to an exact 65,536-bucket offset index instead.
pub(super) const U16_DELTA_INDEX_MIN_WINDOWS: usize = 4096;
/// Maximum elements retained in [`FirstByteIndex::offsets`] across smaller inputs (256 KiB).
pub(super) const MAX_RETAINED_INDEX_OFFSETS: usize = 64 * 1024;
/// Maximum ranges retained in [`FirstByteIndex::changed_runs`] across smaller inputs (256 KiB).
pub(super) const MAX_RETAINED_CHANGED_RUNS: usize = 16 * 1024;
/// Maximum spans retained in [`FirstByteIndex::ascii_ints`] across smaller inputs (256 KiB).
pub(super) const MAX_RETAINED_ASCII_INTS: usize = 8 * 1024;
/// Maximum 64-bit words retained per [`TransformFilter`] across smaller inputs (128 KiB each).
pub(super) const MAX_RETAINED_BLOOM_WORDS: usize = 16 * 1024;
/// Maximum linked-list nodes retained in [`U16DeltaIndex::entries`] across smaller inputs (256 KiB).
pub(super) const MAX_RETAINED_U16_DELTA_ENTRIES: usize = 32 * 1024;
/// Maximum offset hits retained in [`U16DeltaIndex::hits`] across smaller inputs (256 KiB).
pub(super) const MAX_RETAINED_U16_DELTA_HITS: usize = 64 * 1024;

/// Shrinks a reusable `Vec` back to `max_cap` when its retained capacity exceeds `max_cap` and the
/// upcoming target length fits within `max_cap`, preventing one oversized testcase from pinning
/// tens of megabytes per core.
#[inline]
pub(super) fn cap_retained_vec<T>(vec: &mut Vec<T>, target_len: usize, max_cap: usize) {
    if vec.capacity() > max_cap && target_len <= max_cap {
        vec.shrink_to(max_cap);
    }
}

#[inline]
fn window_deltas<T: RedQueenInt>(b: T, o: T) -> ([T; 4], usize) {
    let xor = o.bitxor(b);
    let n = if b.all_ascii_alpha() && o.all_ascii_alpha() {
        4
    } else {
        3
    };
    (
        [
            o.wrapping_sub(b),
            o.swap_bytes().wrapping_sub(b.swap_bytes()),
            xor,
            xor.clear_case_bits(),
        ],
        n,
    )
}

#[inline]
fn query_deltas<T: RedQueenInt>(pat: T, o_pat: T, check_case: bool) -> ([T; 5], usize) {
    let xor = pat.bitxor(o_pat);
    let folded = xor.clear_case_bits();
    (
        [
            o_pat.wrapping_sub(pat),
            xor,
            xor.swap_bytes(),
            folded,
            folded.swap_bytes(),
        ],
        if check_case { 5 } else { 3 },
    )
}

/// Register-blocked Bloom filter over the `new - orig` / `new ^ orig` deltas of every changed
/// input window.
///
/// Add, XOR, and ASCII case transforms all preserve one of these deltas, so a comparison whose
/// own delta is absent cannot match any window. Putting all 3 hash bits inside a single 64-bit
/// word limits every insert and query to one cache-line access; false positives only cost a scan
/// and there are never false negatives.
#[derive(Debug, Default)]
pub(super) struct TransformFilter {
    /// Power-of-two number of 64-bit blocks once built, empty before that.
    pub(super) bits: Vec<u64>,
}

impl TransformFilter {
    #[inline]
    fn words_for(windows: usize) -> usize {
        windows
            .saturating_mul(BLOOM_BITS_PER_WINDOW)
            .clamp(MIN_BLOOM_BITS, MAX_BLOOM_BITS)
            .next_power_of_two()
            / 64
    }

    fn invalidate(&mut self, next_input_len: usize) {
        self.bits.clear();
        cap_retained_vec(
            &mut self.bits,
            Self::words_for(next_input_len),
            MAX_RETAINED_BLOOM_WORDS,
        );
    }

    fn reset(&mut self, windows: usize) {
        let words = Self::words_for(windows);
        self.bits.clear();
        cap_retained_vec(&mut self.bits, words, MAX_RETAINED_BLOOM_WORDS);
        self.bits.resize(words, 0);
    }

    #[inline]
    fn block_and_mask(&self, x: u64) -> (usize, u64) {
        let h = x.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let h = h ^ (h >> 27);
        let word = (h as usize) & (self.bits.len() - 1);
        let mask =
            (1u64 << ((h >> 32) & 63)) | (1u64 << ((h >> 38) & 63)) | (1u64 << ((h >> 44) & 63));
        (word, mask)
    }

    #[inline]
    fn insert(&mut self, x: u64) {
        let (word, mask) = self.block_and_mask(x);
        self.bits[word] |= mask;
    }

    #[inline]
    fn contains(&self, x: u64) -> bool {
        let (word, mask) = self.block_and_mask(x);
        (self.bits[word] & mask) == mask
    }

    /// Whether any changed window could be an add, XOR, or (if `check_case`) ASCII case transform
    /// of `pat -> o_pat`. XOR deltas are stored big-endian only and queried in both byte orders.
    #[inline]
    pub(super) fn may_match<T: RedQueenInt>(&self, pat: T, o_pat: T, check_case: bool) -> bool {
        let (deltas, n) = query_deltas(pat, o_pat, check_case);
        deltas[..n].iter().any(|&d| self.contains(d.filter_key()))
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

#[inline]
fn for_each_unique_u16<const N: usize>(vals: [u16; N], len: usize, mut f: impl FnMut(u16)) {
    for i in 0..len {
        let v = vals[i];
        if !vals[..i].contains(&v) {
            f(v);
        }
    }
}

/// Exact 65,536-bucket index mapping 16-bit transform deltas (`o - b`, `o_le - b_le`, `o ^ b`,
/// and case-folded `(o ^ b) & !0x2020`) to window offsets, built lazily on large colorized inputs.
#[derive(Debug, Default)]
pub(super) struct U16DeltaIndex {
    built: bool,
    /// 65,536 bucket heads (`u32::MAX` = empty), allocated only when needed.
    pub(super) head: Vec<u32>,
    /// Linked list nodes `(window_offset, next_node_idx)`.
    pub(super) entries: Vec<(u32, u32)>,
    /// Reused scratch for deduplicated matching offsets in ascending order.
    pub(super) hits: Vec<u32>,
}

impl U16DeltaIndex {
    fn invalidate(&mut self, next_input_len: usize) {
        self.built = false;
        self.entries.clear();
        self.hits.clear();
        cap_retained_vec(
            &mut self.entries,
            next_input_len.saturating_mul(4),
            MAX_RETAINED_U16_DELTA_ENTRIES,
        );
        cap_retained_vec(&mut self.hits, next_input_len, MAX_RETAINED_U16_DELTA_HITS);
        if next_input_len <= U16_DELTA_INDEX_MIN_WINDOWS && !self.head.is_empty() {
            self.head.clear();
            self.head.shrink_to_fit();
        }
    }

    pub(super) fn reset(&mut self, expected_windows: usize) {
        self.head.clear();
        self.head.resize(65_536, u32::MAX);
        let needed = expected_windows.saturating_mul(4);
        self.entries.clear();
        cap_retained_vec(&mut self.entries, needed, MAX_RETAINED_U16_DELTA_ENTRIES);
        self.entries.reserve(needed);
        self.built = true;
    }

    #[inline]
    fn insert(&mut self, delta: u16, off: u32) {
        let slot = &mut self.head[usize::from(delta)];
        let idx = self.entries.len() as u32;
        self.entries.push((off, *slot));
        *slot = idx;
    }

    #[inline]
    fn collect_bucket(&self, delta: u16, out: &mut Vec<u32>) {
        let mut cur = self.head[usize::from(delta)];
        while cur != u32::MAX {
            let (off, next) = self.entries[cur as usize];
            out.push(off);
            cur = next;
        }
    }

    pub(super) fn collect_side(&self, pat: u16, o_pat: u16, check_case: bool, out: &mut Vec<u32>) {
        let (deltas, n) = query_deltas(pat, o_pat, check_case);
        for_each_unique_u16(deltas, n, |d| self.collect_bucket(d, out));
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
    /// Lazy delta Bloom filters for `width` in `{2, 4, 8, 16}` (slots `0..4`).
    pub(super) xform_filters: [TransformFilter; 4],
    /// Exact lazy 16-bit delta bucket index for large inputs where the `u16` Bloom saturates.
    pub(super) u16_delta_index: U16DeltaIndex,
    pub(super) indexed_len: usize,
}

impl Default for FirstByteIndex {
    fn default() -> Self {
        Self {
            starts: [0; 257],
            offsets: Vec::new(),
            changed_runs: Vec::new(),
            ascii_ints: Vec::new(),
            xform_filters: core::array::from_fn(|_| TransformFilter::default()),
            u16_delta_index: U16DeltaIndex::default(),
            indexed_len: 0,
        }
    }
}

impl FirstByteIndex {
    /// Rebuilds the index in `O(min(orig.len(), new.len()))` while reusing all heap allocations.
    pub(super) fn build(&mut self, orig: &[u8], new: &[u8], build_transforms: bool) {
        let len = orig.len().min(new.len()).min(u32::MAX as usize);
        self.indexed_len = len;
        self.changed_runs.clear();
        self.ascii_ints.clear();
        for f in &mut self.xform_filters {
            f.invalidate(len);
        }
        self.u16_delta_index.invalidate(len);

        let mut counts = [0u32; 256];
        for &b in &orig[..len] {
            counts[usize::from(b)] += 1;
        }
        let mut sum = 0u32;
        for (i, &c) in counts.iter().enumerate() {
            self.starts[i] = sum;
            sum += c;
        }
        self.starts[256] = sum;

        self.offsets.clear();
        cap_retained_vec(&mut self.offsets, len, MAX_RETAINED_INDEX_OFFSETS);
        self.offsets.resize(len, 0);
        let mut write_pos = [0u32; 256];
        write_pos.copy_from_slice(&self.starts[..256]);
        for (idx, &b) in orig[..len].iter().enumerate() {
            let slot = &mut write_pos[usize::from(b)];
            self.offsets[*slot as usize] = idx as u32;
            *slot += 1;
        }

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
            self.scan_ascii_ints(&orig[..len], &new[..len]);
        }
        let runs_len = self.changed_runs.len();
        cap_retained_vec(&mut self.changed_runs, runs_len, MAX_RETAINED_CHANGED_RUNS);
        let ascii_len = self.ascii_ints.len();
        cap_retained_vec(&mut self.ascii_ints, ascii_len, MAX_RETAINED_ASCII_INTS);
    }

    #[inline]
    pub(super) fn positions(&self, byte: u8) -> &[u32] {
        let s = self.starts[usize::from(byte)] as usize;
        let e = self.starts[usize::from(byte) + 1] as usize;
        &self.offsets[s..e]
    }

    /// Picks the byte index `k` in `pat` whose bucket in `self` has the fewest positions,
    /// avoiding `O(input_len)` scans when `pat[0]` is a frequent byte such as `0x00`.
    #[inline]
    pub(super) fn rarest_byte(&self, pat: &[u8]) -> (usize, &[u32]) {
        let mut best_k = 0usize;
        let mut best_slice = self.positions(pat[0]);
        if best_slice.is_empty() {
            return (0, best_slice);
        }
        for (k, &b) in pat.iter().enumerate().skip(1) {
            let s = self.positions(b);
            if s.len() < best_slice.len() {
                best_k = k;
                best_slice = s;
                if best_slice.is_empty() {
                    break;
                }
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

    /// Counts how many `width`-byte windows overlap `self.changed_runs`.
    pub(super) fn count_changed_windows(&self, width: usize, max_len: usize) -> usize {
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
                    let (deltas, n) = window_deltas(T::read_be(orig, off), T::read_be(new, off));
                    for &d in &deltas[..n] {
                        filter.insert(d.filter_key());
                    }
                }
            }
            self.xform_filters[slot] = filter;
        }
        &self.xform_filters[slot]
    }

    /// Lazily builds the exact 16-bit delta bucket index once per large input.
    pub(super) fn ensure_u16_delta_index(&mut self, orig: &[u8], new: &[u8], windows: usize) {
        if self.u16_delta_index.built {
            return;
        }
        let len = self.indexed_len;
        let mut idx = core::mem::take(&mut self.u16_delta_index);
        idx.reset(windows);
        for range in self.changed_window_ranges(2, len) {
            for off in range {
                let (deltas, n) = window_deltas(u16::read_be(orig, off), u16::read_be(new, off));
                for_each_unique_u16(deltas, n, |d| idx.insert(d, off as u32));
            }
        }
        self.u16_delta_index = idx;
    }

    fn scan_ascii_ints(&mut self, orig: &[u8], new: &[u8]) {
        let len = orig.len();
        let mut i = 0usize;
        while i < len {
            let span_end = |start: usize, pred: fn(&u8) -> bool| {
                let max_end = (i + MAX_ASCII_INT_LEN).min(len);
                orig[start..max_end]
                    .iter()
                    .position(|b| !pred(b))
                    .map_or(max_end, |k| start + k)
            };
            let (start, end, is_hex, is_neg, upper_hex, ov, nv) = if i + 2 < len
                && orig[i] == b'0'
                && orig[i + 1].eq_ignore_ascii_case(&b'x')
                && orig[i + 2].is_ascii_hexdigit()
            {
                let (d_start, end) = (i + 2, span_end(i + 3, u8::is_ascii_hexdigit));
                let o_slice = &orig[d_start..end];
                let nv = if new[i] == b'0' && new[i + 1].eq_ignore_ascii_case(&b'x') {
                    parse_radix_u64(&new[d_start..end], 16)
                } else {
                    Some(0)
                };
                (
                    d_start,
                    end,
                    true,
                    false,
                    o_slice.iter().any(u8::is_ascii_uppercase),
                    parse_radix_u64(o_slice, 16),
                    nv,
                )
            } else if orig[i] == b'-' && i + 1 < len && orig[i + 1].is_ascii_digit() {
                let end = span_end(i + 2, u8::is_ascii_digit);
                let ov = parse_radix_u64(&orig[i + 1..end], 10)
                    .filter(|&m| m <= (i64::MAX as u64) + 1)
                    .map(u64::wrapping_neg);
                let nv = if new[i] == b'-' {
                    parse_radix_u64(&new[i + 1..end], 10).map(u64::wrapping_neg)
                } else {
                    parse_radix_u64(&new[i..end], 10)
                };
                (i, end, false, true, false, ov, nv)
            } else if orig[i].is_ascii_digit() {
                let end = span_end(i + 1, u8::is_ascii_digit);
                let (o_slice, n_slice) = (&orig[i..end], &new[i..end]);
                let (ov, nv) = if o_slice == n_slice {
                    (None, None)
                } else {
                    (parse_radix_u64(o_slice, 10), parse_radix_u64(n_slice, 10))
                };
                (i, end, false, false, false, ov, nv)
            } else {
                i += 1;
                continue;
            };
            if let (Some(orig_val), Some(new_val)) = (ov, nv)
                && orig_val != new_val
            {
                self.ascii_ints.push(AsciiIntSpan {
                    start: start as u32,
                    len: (end - start) as u16,
                    is_hex,
                    is_neg,
                    upper_hex,
                    orig_val,
                    new_val,
                });
            }
            i = end;
        }
    }
}

#[inline]
pub(super) fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parses leading decimal (`radix == 10`) or hex (`radix == 16`) digits like C `strtoull`
/// (returns `Some(0)` if no leading digit, `None` only on overflow).
#[inline]
fn parse_radix_u64(bytes: &[u8], radix: u64) -> Option<u64> {
    let mut val = 0u64;
    for &b in bytes {
        let d = if radix == 10 {
            b.is_ascii_digit().then(|| b - b'0')
        } else {
            hex_nibble(b)
        };
        let Some(d) = d else {
            break;
        };
        val = val.checked_mul(radix)?.checked_add(u64::from(d))?;
    }
    Some(val)
}
