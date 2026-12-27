//! Reusable byte-position, transform-delta, and ASCII-integer indices over the active testcase.

use alloc::vec::Vec;
use core::ops::Range;

use super::{MAX_RETAINED_SCRATCH_BYTES, int::RedQueenInt};

const MAX_ASCII_INT_LEN: usize = 32;
const BLOOM_BITS_PER_WINDOW: usize = 64;
const MIN_BLOOM_BITS: usize = 1 << 13;
const MAX_BLOOM_BITS: usize = 1 << 24;
/// Above this many changed 2-byte windows, the 65,536-value `u16` delta space saturates a Bloom
/// filter (birthday paradox); switch lazily to an exact 65,536-bucket offset index instead.
pub(super) const U16_DELTA_INDEX_MIN_WINDOWS: usize = 4096;

/// Shrinks a reusable `Vec` back to `max_cap` when its retained capacity exceeds `max_cap` and the
/// upcoming target length fits within `max_cap`.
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
    let len = if b.all_ascii_alpha() && o.all_ascii_alpha() {
        4
    } else {
        3
    };
    DeltaList {
        vals: [
            o.wrapping_sub(b),
            o.swap_bytes().wrapping_sub(b.swap_bytes()),
            xor,
            xor.clear_case_bits(),
        ],
        len,
    }
}

#[inline]
fn query_deltas<T: RedQueenInt>(pat: T, o_pat: T, check_case: bool) -> DeltaList<T, 5> {
    let xor = pat ^ o_pat;
    let folded = xor.clear_case_bits();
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

/// Register-blocked Bloom filter over the `new - orig` / `new ^ orig` deltas of every changed
/// input window. All 3 hash bits live in a single 64-bit word (1 cache line per op), with zero
/// false negatives.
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

    fn reset(&mut self, windows: usize) {
        self.bits.clear();
        self.bits.resize(Self::words_for(windows), 0);
    }

    #[inline]
    fn block_and_mask(&self, x: u64) -> BloomSlot {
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
        let slot = self.block_and_mask(x);
        self.bits[slot.word] |= slot.mask;
    }

    #[inline]
    fn contains(&self, x: u64) -> bool {
        let slot = self.block_and_mask(x);
        (self.bits[slot.word] & slot.mask) == slot.mask
    }

    /// Whether any changed window could be an add, XOR, or (if `check_case`) ASCII case transform
    /// of `pat -> o_pat`. XOR deltas are stored big-endian only and queried in both byte orders.
    #[inline]
    pub(super) fn may_match<T: RedQueenInt>(&self, pat: T, o_pat: T, check_case: bool) -> bool {
        query_deltas(pat, o_pat, check_case)
            .as_slice()
            .iter()
            .any(|&d| self.contains(d.filter_key()))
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

/// Exact 65,536-bucket index mapping 16-bit transform deltas (`o - b`, `o_le - b_le`, `o ^ b`,
/// and case-folded `(o ^ b) & !0x2020`) to window offsets, built lazily on large colorized inputs.
#[derive(Debug, Default)]
pub(super) struct U16DeltaIndex {
    built: bool,
    /// 65,536 bucket heads (`u32::MAX` = empty), allocated only when needed.
    head: Vec<u32>,
    entries: Vec<DeltaEntry>,
    /// Reused scratch for deduplicated matching offsets in ascending order.
    pub(super) hits: Vec<u32>,
}

impl U16DeltaIndex {
    fn reset(&mut self, windows: usize) {
        self.head.clear();
        self.head.resize(65_536, u32::MAX);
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
        let deltas = query_deltas(pat, o_pat, check_case);
        for_each_unique_u16(deltas.as_slice(), |d| {
            let mut cur = self.head[usize::from(d)];
            while cur != u32::MAX {
                let entry = self.entries[cur as usize];
                out.push(entry.off);
                cur = entry.next;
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

/// Reusable 256-bucket CSR index over `orig_bytes`, plus tainted change runs, lazy transform
/// delta filters, and ASCII integers.
#[derive(Debug)]
pub(crate) struct FirstByteIndex {
    starts: [u32; 257],
    pub(super) offsets: Vec<u32>,
    pub(super) changed_runs: Vec<Range<usize>>,
    pub(super) ascii_ints: Vec<AsciiIntSpan>,
    /// Lazy delta Bloom filters for `width` in `{2, 4, 8, 16}` (slots `0..4`).
    xform_filters: [TransformFilter; 4],
    /// Exact lazy 16-bit delta bucket index for large inputs where the `u16` Bloom saturates.
    pub(super) u16_delta_index: U16DeltaIndex,
    pub(super) indexed_len: usize,
    /// Number of 2-byte windows overlapping `changed_runs`.
    pub(super) changed_u16_windows: usize,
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
        for f in &mut self.xform_filters {
            f.bits.clear();
        }
        self.u16_delta_index.built = false;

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
        self.offsets.resize(len, 0);
        let mut write_pos: [u32; 256] = self.starts[..256].try_into().unwrap();
        for (idx, &b) in orig[..len].iter().enumerate() {
            let slot = &mut write_pos[usize::from(b)];
            self.offsets[*slot as usize] = idx as u32;
            *slot += 1;
        }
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

    /// Rebuilds the index over `orig` without a separate colorized buffer (for `CmpValuesMetadata`).
    pub(super) fn build_untainted(&mut self, orig: &[u8], scan_ascii: bool) {
        let len = orig.len().min(u32::MAX as usize);
        self.build_csr(orig, len);
        if scan_ascii {
            self.scan_ascii_ints(&orig[..len], &orig[..len], false);
        }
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

    /// Counts how many `width`-byte windows overlap `self.changed_runs`.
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

    fn scan_ascii_ints(&mut self, orig: &[u8], new: &[u8], require_changed: bool) {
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
                let ov = parse_radix_u64(o_slice, 16);
                let nv = if !require_changed {
                    ov
                } else if new[i] == b'0' && new[i + 1].eq_ignore_ascii_case(&b'x') {
                    parse_radix_u64(&new[d_start..end], 16)
                } else {
                    // Colorization changed the prefix, so the target parsed another number.
                    parse_radix_u64(&new[i..end], 16)
                };
                (
                    d_start,
                    end,
                    true,
                    false,
                    o_slice.iter().any(u8::is_ascii_uppercase),
                    ov,
                    nv,
                )
            } else if orig[i] == b'-' && i + 1 < len && orig[i + 1].is_ascii_digit() {
                let end = span_end(i + 2, u8::is_ascii_digit);
                let ov = parse_radix_u64(&orig[i + 1..end], 10)
                    .filter(|&m| m <= (i64::MAX as u64) + 1)
                    .map(u64::wrapping_neg);
                let nv = if !require_changed {
                    ov
                } else if new[i] == b'-' {
                    parse_radix_u64(&new[i + 1..end], 10).map(u64::wrapping_neg)
                } else {
                    parse_radix_u64(&new[i..end], 10)
                };
                (i, end, false, true, false, ov, nv)
            } else if orig[i].is_ascii_digit() {
                let end = span_end(i + 1, u8::is_ascii_digit);
                let (o_slice, n_slice) = (&orig[i..end], &new[i..end]);
                let (ov, nv) = if !require_changed {
                    let v = parse_radix_u64(o_slice, 10);
                    (v, v)
                } else if o_slice == n_slice {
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
                && (!require_changed || orig_val != new_val)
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
        let Some(d) = hex_nibble(b).filter(|&d| u64::from(d) < radix) else {
            break;
        };
        val = val.checked_mul(radix)?.checked_add(u64::from(d))?;
    }
    Some(val)
}
