//! Routine (`Bytes`) comparison scanning and autotoken extraction.

use super::{
    OffsetOutcome, PassContext, RedQueenSink, ScanState, scan_anchored_positions, taint_len_at,
};
use crate::{
    Error,
    mutators::token_mutations::{check_if_text, cstr_prefix_len, strip_unmatched_cstr_nul},
    observers::cmp::{CmpBytesRow, CmplogBytes},
};

/// One direction of a routine comparison: find `pat` (colorized into `o_pat`) and replace with `repl`.
#[derive(Copy, Clone)]
struct RtnSide<'a> {
    pat: &'a [u8],
    repl: &'a [u8],
    o_pat: &'a [u8],
}

impl<'a> RtnSide<'a> {
    #[inline]
    fn pair(orig: [&'a [u8]; 2], new: [&'a [u8]; 2]) -> [Self; 2] {
        [
            Self {
                pat: orig[0],
                repl: orig[1],
                o_pat: new[0],
            },
            Self {
                pat: orig[1],
                repl: orig[0],
                o_pat: new[1],
            },
        ]
    }

    /// Once all of `pat` matched, returns `(removed_len, replacement)` if `repl` has a different
    /// length after stripping unmatched trailing C-string NULs.
    #[inline]
    fn resize(&self, matched_len: usize) -> Option<(usize, &'a [u8])> {
        let matched = matched_len.min(self.pat.len());
        let (pat, repl) = strip_unmatched_cstr_nul(self.pat, self.repl, matched);
        (!pat.is_empty() && !repl.is_empty() && matched == pat.len() && repl.len() != pat.len())
            .then_some((matched, repl))
    }

    /// Shortest `matched_len` that can emit a changing overwrite or resize from `pat` -> `repl`.
    #[inline]
    fn min_emitting_len(&self) -> usize {
        let common = self
            .pat
            .iter()
            .zip(self.repl)
            .take_while(|(a, b)| a == b)
            .count();
        let min_full = if self.pat.ends_with(b"\0") {
            self.pat.len() - 1
        } else {
            self.pat.len()
        };
        (common + 1).min(min_full).max(1)
    }
}

/// Matches `side` at `off` and emits the full replacement first (including any unequal-length
/// resize), followed by progressively shorter changing prefixes so `early_exit_on_find` never
/// stops on a 1-byte prefix before trying the full keyword.
fn emit_rtn_at<S: RedQueenSink>(
    ctx: &PassContext<'_>,
    side: RtnSide<'_>,
    max_len: usize,
    off: usize,
    state: &mut ScanState,
    sink: &mut S,
) -> Result<(), Error> {
    let RtnSide { pat, repl, o_pat } = side;
    let max_len = max_len.min(pat.len().max(o_pat.len()));
    let matched_len = (0..max_len)
        .take_while(|&i| {
            pat.get(i).is_none_or(|&b| b == ctx.orig[off + i])
                && o_pat.get(i).is_none_or(|&b| b == ctx.new[off + i])
        })
        .count();
    if matched_len == 0 {
        return Ok(());
    }

    let mut outcome = OffsetOutcome::default();
    if let Some((removed, resize_repl)) = side.resize(matched_len) {
        outcome.emit_splice_if_fits(ctx, sink, off..off + removed, resize_repl, state)?;
    }
    for len in (1..=matched_len.min(repl.len())).rev() {
        if outcome.should_stop(ctx.cfg, *state) {
            break;
        }
        outcome.emit_overwrite_if_changed(ctx, sink, off, &repl[..len], state)?;
    }
    // A single byte is too weak a match to suppress autotokens.
    outcome.finish(2, ctx.cfg, state);
    Ok(())
}

/// Direct forward routine matches (including unequal-length splices and C-string NUL strip).
/// Anchors on `rarest_byte` over the mandatory shared prefix whenever `min_emitting_len >= 2`.
fn scan_rtn_forward<S: RedQueenSink>(
    ctx: &PassContext<'_>,
    sides: [RtnSide<'_>; 2],
    hshape: usize,
    state: &mut ScanState,
    sink: &mut S,
) -> Result<(), Error> {
    for side in sides {
        if ctx.cfg.should_stop(sink, state.solved) || side.repl.is_empty() {
            continue;
        }
        if !side.pat.is_empty() {
            let min_len = side.min_emitting_len();
            if hshape < min_len {
                continue;
            }
            let (anchor_k, positions) = if min_len >= 2 {
                ctx.index.rarest_byte(&side.pat[..min_len])
            } else {
                (0, ctx.index.positions(side.pat[0]))
            };
            scan_anchored_positions(
                ctx,
                positions,
                anchor_k,
                min_len,
                state,
                sink,
                |off, taint_len, state, sink| {
                    emit_rtn_at(ctx, side, taint_len.min(hshape), off, state, sink)?;
                    Ok(true)
                },
            )?;
        } else if !side.o_pat.is_empty() {
            let mut taint_idx = 0usize;
            for off in 0..ctx.input_len {
                if ctx.cfg.should_stop(sink, state.solved) {
                    break;
                }
                let max_len =
                    taint_len_at(ctx.taint, &mut taint_idx, off, ctx.input_len).min(hshape);
                emit_rtn_at(ctx, side, max_len, off, state, sink)?;
            }
        }
    }
    Ok(())
}

/// Scans routine (`Bytes`) comparison `orig` vs `new` using [`FirstByteIndex`](super::FirstByteIndex).
fn scan_rtn_cmp_indexed<S: RedQueenSink>(
    ctx: &PassContext<'_>,
    orig: [&[u8]; 2],
    new: [&[u8]; 2],
    hshape: usize,
    sink: &mut S,
) -> Result<bool, Error> {
    if orig[0] == orig[1] || ctx.input_len == 0 {
        return Ok(false);
    }
    let sides = RtnSide::pair(orig, new);
    let mut state = ScanState::default();
    scan_rtn_forward(ctx, sides, hshape, &mut state, sink)?;
    Ok(state.found)
}

pub(super) fn try_add_autotokens(add: &mut impl FnMut(&[u8]), b: &[u8], shape: usize) {
    let len = shape.min(b.len());
    if len == 0 {
        return;
    }
    let tok = &b[..len];
    if tok.windows(2).any(|w| w == [0, 0] || w == [0xff, 0xff]) {
        return;
    }
    add(tok);
    if tok.len() <= CmplogBytes::MAX_LEN {
        let mut rev = [0u8; CmplogBytes::MAX_LEN];
        let rev = &mut rev[..tok.len()];
        rev.copy_from_slice(tok);
        rev.reverse();
        add(rev);
    } else {
        let mut rev = tok.to_vec();
        rev.reverse();
        add(&rev);
    }
}

pub(super) fn process_rtn_row<S: RedQueenSink>(
    ctx: &PassContext<'_>,
    orig_b: CmpBytesRow<'_>,
    new_b: CmpBytesRow<'_>,
    hshape: usize,
    is_ascii_or_utf8: bool,
    sink: &mut S,
) -> Result<(), Error> {
    let logged = orig_b.len().min(new_b.len());
    for i in 0..logged {
        if sink.is_stopped() {
            break;
        }
        let (n0, n1) = new_b.get(i).unwrap();
        if (0..i).any(|prev| new_b.get(prev) == Some((n0, n1))) {
            continue;
        }
        let (o0, o1) = orig_b.get(i).unwrap();
        let rtn_found = scan_rtn_cmp_indexed(ctx, [o0, o1], [n0, n1], hshape, sink)?;

        for (o, n) in [(o0, n0), (o1, n1)] {
            if o.is_empty() || o != n {
                continue;
            }
            let mut v_len = o.len();
            if is_ascii_or_utf8 || check_if_text(o, v_len).size() == v_len {
                let v = cstr_prefix_len(o);
                if v > 0 {
                    v_len = v;
                }
            }
            if !rtn_found || check_if_text(o, v_len).size() == v_len {
                try_add_autotokens(&mut |t| sink.add_autotoken(t), o, v_len);
            }
        }
    }
    Ok(())
}
