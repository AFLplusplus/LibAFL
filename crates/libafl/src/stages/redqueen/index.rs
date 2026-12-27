//! Reusable byte-position, tainted-change, and ASCII-integer indices over the active testcase.

use alloc::vec::Vec;
use core::ops::Range;

const MAX_ASCII_INT_LEN: usize = 32;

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

/// Reusable 256-bucket CSR index over `orig_bytes`, plus tainted change runs and ASCII integers.
#[derive(Debug)]
pub(crate) struct FirstByteIndex {
    starts: [u32; 257],
    pub(super) offsets: Vec<u32>,
    pub(super) changed_runs: Vec<Range<usize>>,
    pub(super) ascii_ints: Vec<AsciiIntSpan>,
    pub(super) indexed_len: usize,
}

impl Default for FirstByteIndex {
    fn default() -> Self {
        Self {
            starts: [0; 257],
            offsets: Vec::new(),
            changed_runs: Vec::new(),
            ascii_ints: Vec::new(),
            indexed_len: 0,
        }
    }
}

impl FirstByteIndex {
    /// Rebuilds the index in `O(min(orig.len(), new.len()))` while reusing heap allocations.
    pub(super) fn build(&mut self, orig: &[u8], new: &[u8], build_transforms: bool) {
        let len = orig.len().min(new.len()).min(u32::MAX as usize);
        self.indexed_len = len;
        self.changed_runs.clear();
        self.ascii_ints.clear();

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
                    // Colorization changed the prefix, so the target parsed another number.
                    parse_radix_u64(&new[i..end], 16)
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
        let Some(d) = hex_nibble(b).filter(|&d| u64::from(d) < radix) else {
            break;
        };
        val = val.checked_mul(radix)?.checked_add(u64::from(d))?;
    }
    Some(val)
}
