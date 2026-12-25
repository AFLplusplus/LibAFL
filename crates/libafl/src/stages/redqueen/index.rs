//! Reusable byte-position, transform-delta, and ASCII-integer indices over the active testcase.

use alloc::vec::Vec;
use core::ops::Range;

use super::int::RedQueenInt;
use crate::Error;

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
    fn invalidate(&mut self, next_input_len: usize) {
        self.bits.clear();
        let est_words = next_input_len
            .saturating_mul(BLOOM_BITS_PER_WINDOW)
            .clamp(MIN_BLOOM_BITS, MAX_BLOOM_BITS)
            .next_power_of_two()
            / 64;
        cap_retained_vec(&mut self.bits, est_words, MAX_RETAINED_BLOOM_WORDS);
    }

    fn reset(&mut self, windows: usize) {
        let words = windows
            .saturating_mul(BLOOM_BITS_PER_WINDOW)
            .clamp(MIN_BLOOM_BITS, MAX_BLOOM_BITS)
            .next_power_of_two()
            / 64;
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
        let xor = pat.bitxor(o_pat);
        let folded = xor.clear_case_bits();
        self.contains(o_pat.wrapping_sub(pat).filter_key())
            || self.contains(xor.filter_key())
            || self.contains(xor.swap_bytes().filter_key())
            || (check_case
                && (self.contains(folded.filter_key())
                    || self.contains(folded.swap_bytes().filter_key())))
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
        if self.head.len() == 65_536 {
            self.head.fill(u32::MAX);
        } else {
            self.head.clear();
            self.head.resize(65_536, u32::MAX);
        }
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
        let d_add = o_pat.wrapping_sub(pat);
        let d_xor = pat ^ o_pat;
        let d_xor_sw = d_xor.swap_bytes();
        self.collect_bucket(d_add, out);
        if d_xor != d_add {
            self.collect_bucket(d_xor, out);
        }
        if d_xor_sw != d_add && d_xor_sw != d_xor {
            self.collect_bucket(d_xor_sw, out);
        }
        if check_case {
            let d_fold = d_xor & !0x2020;
            let d_fold_sw = d_fold.swap_bytes();
            if d_fold != d_add && d_fold != d_xor && d_fold != d_xor_sw {
                self.collect_bucket(d_fold, out);
            }
            if d_fold_sw != d_add
                && d_fold_sw != d_xor
                && d_fold_sw != d_xor_sw
                && d_fold_sw != d_fold
            {
                self.collect_bucket(d_fold_sw, out);
            }
        }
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

    /// Counts how many `width`-byte windows overlap `self.changed_runs`.
    pub(super) fn count_changed_windows(&self, width: usize, max_len: usize) -> usize {
        if width == 0 || max_len < width || self.changed_runs.is_empty() {
            return 0;
        }
        let max_start = max_len - width;
        let mut cursor = 0usize;
        let mut total = 0usize;
        for run in &self.changed_runs {
            let start = run.start.saturating_sub(width - 1).max(cursor);
            let end = run.end.min(max_start + 1);
            if start < end {
                total += end - start;
                cursor = end;
                if cursor > max_start {
                    break;
                }
            }
        }
        total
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
            self.for_each_changed_window(T::WIDTH, len, |off| {
                let b = T::read_be(orig, off);
                let o = T::read_be(new, off);
                let le = o.swap_bytes().wrapping_sub(b.swap_bytes());
                filter.insert(o.wrapping_sub(b).filter_key());
                filter.insert(le.filter_key());
                filter.insert(o.bitxor(b).filter_key());
                if b.all_ascii_alpha() && o.all_ascii_alpha() {
                    filter.insert(o.bitxor(b).clear_case_bits().filter_key());
                }
                Ok(true)
            })
            .expect("inserting into the filter is infallible");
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
        self.for_each_changed_window(2, len, |off| {
            let b = u16::read_be(orig, off);
            let o = u16::read_be(new, off);
            let d_be = o.wrapping_sub(b);
            let d_le = o.swap_bytes().wrapping_sub(b.swap_bytes());
            let d_xor = o ^ b;
            let off_u32 = off as u32;
            idx.insert(d_be, off_u32);
            if d_le != d_be {
                idx.insert(d_le, off_u32);
            }
            if d_xor != d_be && d_xor != d_le {
                idx.insert(d_xor, off_u32);
            }
            if b.all_ascii_alpha() && o.all_ascii_alpha() {
                let d_fold = d_xor & !0x2020;
                if d_fold != d_be && d_fold != d_le && d_fold != d_xor {
                    idx.insert(d_fold, off_u32);
                }
            }
            Ok(true)
        })
        .expect("inserting into the u16 delta index is infallible");
        self.u16_delta_index = idx;
    }

    /// Visits every offset `off` in `0..=max_len - width` whose `width`-byte window overlaps at
    /// least one changed byte between `orig` and `new`, in strictly ascending order.
    pub(super) fn for_each_changed_window(
        &self,
        width: usize,
        max_len: usize,
        mut f: impl FnMut(usize) -> Result<bool, Error>,
    ) -> Result<(), Error> {
        if width == 0 || max_len < width || self.changed_runs.is_empty() {
            return Ok(());
        }
        let max_start = max_len - width;
        let mut cursor = 0usize;
        for run in &self.changed_runs {
            let start = run.start.saturating_sub(width - 1).max(cursor);
            let end = run.end.min(max_start + 1);
            if start >= end {
                continue;
            }
            for off in start..end {
                if !f(off)? {
                    return Ok(());
                }
            }
            cursor = end;
            if cursor > max_start {
                break;
            }
        }
        Ok(())
    }

    fn scan_ascii_ints(&mut self, orig: &[u8], new: &[u8]) {
        let len = orig.len();
        let mut i = 0usize;
        while i < len {
            // Hex literal `0x...` / `0X...` (record only the digit span so `"0x"` stays intact
            // even when colorization reverted the prefix).
            if i + 2 < len
                && orig[i] == b'0'
                && (orig[i + 1] == b'x' || orig[i + 1] == b'X')
                && orig[i + 2].is_ascii_hexdigit()
            {
                let digits_start = i + 2;
                let mut end = i + 3;
                while end < len && end - i < MAX_ASCII_INT_LEN && orig[end].is_ascii_hexdigit() {
                    end += 1;
                }
                let o_slice = &orig[digits_start..end];
                let n_slice = &new[digits_start..end];
                if let Some(ov) = parse_hex_u64(o_slice) {
                    let nv = if new[i] == b'0' && (new[i + 1] == b'x' || new[i + 1] == b'X') {
                        parse_hex_prefix_u64(n_slice)
                    } else {
                        Some(0)
                    };
                    if let Some(nv) = nv
                        && ov != nv
                    {
                        self.ascii_ints.push(AsciiIntSpan {
                            start: digits_start as u32,
                            len: (end - digits_start) as u16,
                            is_hex: true,
                            is_neg: false,
                            upper_hex: o_slice.iter().any(u8::is_ascii_uppercase),
                            orig_val: ov,
                            new_val: nv,
                        });
                    }
                }
                i = end;
                continue;
            }

            // Negative signed decimal `-[0-9]+`
            if orig[i] == b'-' && i + 1 < len && orig[i + 1].is_ascii_digit() {
                let start = i;
                let mut end = i + 2;
                while end < len && end - start < MAX_ASCII_INT_LEN && orig[end].is_ascii_digit() {
                    end += 1;
                }
                if let Some(ov_mag) = parse_dec_u64(&orig[start + 1..end])
                    && ov_mag <= (i64::MAX as u64) + 1
                {
                    let ov = ov_mag.wrapping_neg();
                    let nv = if new[start] == b'-' {
                        parse_dec_prefix_u64(&new[start + 1..end]).map(u64::wrapping_neg)
                    } else {
                        parse_dec_prefix_u64(&new[start..end])
                    };
                    if let Some(nv) = nv
                        && ov != nv
                    {
                        self.ascii_ints.push(AsciiIntSpan {
                            start: start as u32,
                            len: (end - start) as u16,
                            is_hex: false,
                            is_neg: true,
                            upper_hex: false,
                            orig_val: ov,
                            new_val: nv,
                        });
                    }
                }
                i = end;
                continue;
            }

            // Unsigned decimal run `[0-9]+`
            if orig[i].is_ascii_digit() {
                let start = i;
                let mut end = i + 1;
                while end < len && end - start < MAX_ASCII_INT_LEN && orig[end].is_ascii_digit() {
                    end += 1;
                }
                let o_slice = &orig[start..end];
                let n_slice = &new[start..end];
                if o_slice != n_slice
                    && let (Some(ov), Some(nv)) =
                        (parse_dec_u64(o_slice), parse_dec_prefix_u64(n_slice))
                    && ov != nv
                {
                    self.ascii_ints.push(AsciiIntSpan {
                        start: start as u32,
                        len: (end - start) as u16,
                        is_hex: false,
                        is_neg: false,
                        upper_hex: false,
                        orig_val: ov,
                        new_val: nv,
                    });
                }
                i = end;
                continue;
            }
            i += 1;
        }
    }
}

#[inline]
fn parse_dec_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(val)
}

/// Parses leading ASCII decimal digits like C `atoi`/`strtoull` (returns `Some(0)` if the first
/// byte is non-digit, `None` only on overflow).
#[inline]
fn parse_dec_prefix_u64(bytes: &[u8]) -> Option<u64> {
    let mut val = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            break;
        }
        val = val.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(val)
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

#[inline]
fn parse_hex_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for &b in bytes {
        let d = hex_nibble(b)?;
        val = val.checked_mul(16)?.checked_add(u64::from(d))?;
    }
    Some(val)
}

#[inline]
fn parse_hex_prefix_u64(bytes: &[u8]) -> Option<u64> {
    let mut val = 0u64;
    for &b in bytes {
        let Some(d) = hex_nibble(b) else {
            break;
        };
        val = val.checked_mul(16)?.checked_add(u64::from(d))?;
    }
    Some(val)
}
