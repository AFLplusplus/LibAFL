//! Reusable byte-position index and tainted-change runs over the active testcase.

use alloc::vec::Vec;
use core::ops::Range;

/// Reusable 256-bucket CSR index over `orig_bytes`, plus tainted change runs.
#[derive(Debug)]
pub(crate) struct FirstByteIndex {
    starts: [u32; 257],
    pub(super) offsets: Vec<u32>,
    pub(super) changed_runs: Vec<Range<usize>>,
    pub(super) indexed_len: usize,
}

impl Default for FirstByteIndex {
    fn default() -> Self {
        Self {
            starts: [0; 257],
            offsets: Vec::new(),
            changed_runs: Vec::new(),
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
}
