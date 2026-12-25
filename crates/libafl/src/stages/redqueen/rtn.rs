//! Routine (`Bytes`) comparison scanning and autotoken extraction.

use super::{OffsetOutcome, PassContext, RedQueenSink, ScanState, index::hex_nibble, taint_len_at};
use crate::{
    Error,
    mutators::token_mutations::{check_if_text, cstr_prefix_len, strip_unmatched_cstr_nul},
    observers::cmp::{CmpBytesRow, CmplogBytes},
};

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

#[derive(Copy, Clone)]
struct RtnCmp<'a> {
    o0: &'a [u8],
    o1: &'a [u8],
    n0: &'a [u8],
    n1: &'a [u8],
    hshape: usize,
}

/// One direction of a routine comparison: find `pat` (which colorization turned into `o_pat`) in
/// the input and replace it with `repl`.
#[derive(Copy, Clone)]
struct RtnSide<'a> {
    pat: &'a [u8],
    repl: &'a [u8],
    o_pat: &'a [u8],
}

impl<'a> RtnCmp<'a> {
    #[inline]
    fn sides(self) -> [RtnSide<'a>; 2] {
        [
            RtnSide {
                pat: self.o0,
                repl: self.o1,
                o_pat: self.n0,
            },
            RtnSide {
                pat: self.o1,
                repl: self.o0,
                o_pat: self.n1,
            },
        ]
    }
}

impl RtnSide<'_> {
    /// Once all of `pat` matched, returns the bytes to remove and to insert if `repl` has a
    /// different length and the result still fits.
    #[inline]
    fn resize(&self, ctx: &PassContext<'_>, matched_len: usize) -> Option<(usize, &[u8])> {
        // `matched_len` exceeds `pat` when colorization overwrote the delimiter behind it.
        let matched = matched_len.min(self.pat.len());
        let (pat, repl) = strip_unmatched_cstr_nul(self.pat, self.repl, matched);
        (!pat.is_empty()
            && !repl.is_empty()
            && matched == pat.len()
            && repl.len() != pat.len()
            && (ctx.orig.len() - matched).saturating_add(repl.len()) <= ctx.max_size)
            .then_some((matched, repl))
    }
}

/// Matches `side` at `off` and emits every changing prefix of the replacement, plus a resized
/// candidate for unequal lengths.
fn emit_rtn_at<S: RedQueenSink>(
    ctx: &PassContext<'_>,
    side: RtnSide<'_>,
    max_len: usize,
    off: usize,
    state: &mut ScanState,
    sink: &mut S,
) -> Result<(), Error> {
    let RtnSide { pat, repl, o_pat } = side;
    let matches_at = |i: usize| {
        pat.get(i).is_none_or(|b| *b == ctx.orig[off + i])
            && o_pat.get(i).is_none_or(|b| *b == ctx.new[off + i])
    };
    let max_len = max_len.min(pat.len().max(o_pat.len()));
    let matched_len = (0..max_len).take_while(|&i| matches_at(i)).count();
    if matched_len == 0 {
        return Ok(());
    }

    let mut outcome = OffsetOutcome::default();
    for len in 1..=matched_len.min(repl.len()) {
        if ctx.orig[off..off + len] == repl[..len] {
            continue;
        }
        outcome.emit_overwrite(sink, off, &repl[..len], state)?;
        if outcome.should_stop(ctx.cfg, *state) {
            break;
        }
    }
    if !outcome.should_stop(ctx.cfg, *state)
        && let Some((removed, resize_repl)) = side.resize(ctx, matched_len)
    {
        outcome.emit_splice(sink, off..off + removed, resize_repl, state)?;
    }
    // A single byte is too weak a match to suppress autotokens.
    if outcome.completed(2) {
        state.found = true;
    }
    Ok(())
}

/// Pass 1: direct forward routine matches (including unequal-length splices and C-string NUL strip).
fn scan_rtn_forward<S: RedQueenSink>(
    ctx: &PassContext<'_>,
    cmp: RtnCmp<'_>,
    state: &mut ScanState,
    sink: &mut S,
) -> Result<(), Error> {
    for side in cmp.sides() {
        let mut taint_idx = 0usize;
        let mut visit = |off: usize, sink: &mut S| -> Result<bool, Error> {
            if ctx.cfg.should_stop(sink, state.solved) {
                return Ok(false);
            }
            let max_len = taint_len_at(ctx.taint, &mut taint_idx, off, ctx.input_len)
                .min(ctx.input_len - off)
                .min(cmp.hshape);
            emit_rtn_at(ctx, side, max_len, off, state, sink)?;
            Ok(true)
        };
        if let Some(&first) = side.pat.first() {
            for &off in ctx.index.positions(first) {
                if !visit(off as usize, sink)? {
                    break;
                }
            }
        } else if !side.o_pat.is_empty() {
            for off in 0..ctx.input_len {
                if !visit(off, sink)? {
                    break;
                }
            }
        }
    }
    Ok(())
}

/// Pass 2: match-before (when byte 0 differed/missed, match `pat[1..]` and patch `start = off - 1`).
fn scan_rtn_match_before<S: RedQueenSink>(
    ctx: &PassContext<'_>,
    cmp: RtnCmp<'_>,
    state: &mut ScanState,
    sink: &mut S,
) -> Result<(), Error> {
    for RtnSide { pat, repl, o_pat } in cmp.sides() {
        if ctx.cfg.should_stop(sink, state.solved) {
            break;
        }
        if pat.len() < 3 || repl.len() < 2 || o_pat.len() < 3 {
            continue;
        }
        let (rel_k, positions) = ctx.index.rarest_byte(&pat[1..3]);
        let pat_k = 1 + rel_k;
        let mut taint_idx = 0usize;
        for &pos_u32 in positions {
            if ctx.cfg.should_stop(sink, state.solved) {
                break;
            }
            let pos = pos_u32 as usize;
            if pos < pat_k {
                continue;
            }
            let start = pos - pat_k;
            if start + 3 > ctx.input_len {
                break;
            }
            if ctx.orig[start] == pat[0] && ctx.new[start] == o_pat[0] {
                continue;
            }
            let max_copy = (ctx.input_len - start)
                .min(pat.len())
                .min(o_pat.len())
                .min(cmp.hshape);
            if max_copy < 3 {
                continue;
            }
            let max_copy = max_copy.min(taint_len_at(
                ctx.taint,
                &mut taint_idx,
                start,
                ctx.input_len,
            ));
            if max_copy < 3 {
                continue;
            }
            let mut suffix_len = 0usize;
            for i in 1..max_copy {
                if ctx.orig[start + i] != pat[i] || ctx.new[start + i] != o_pat[i] {
                    break;
                }
                suffix_len += 1;
            }
            if suffix_len < 2 {
                continue;
            }
            let emit_len = (1 + suffix_len).min(repl.len());
            if ctx.orig[start..start + emit_len] == repl[..emit_len] {
                continue;
            }
            let mut outcome = OffsetOutcome::default();
            outcome.emit_overwrite(sink, start, &repl[..emit_len], state)?;
            if outcome.completed(2) {
                state.found = true;
            }
            if outcome.should_stop(ctx.cfg, *state) {
                break;
            }
        }
    }
    Ok(())
}

/// Pass 3a: ASCII case-insensitive routine match (scans `pat[0]` and opposite-case `pat[0] ^ 0x20`,
/// emitting only when at least one matched byte differed in case so Pass 1 isn't duplicated).
fn scan_rtn_case_insensitive<S: RedQueenSink>(
    ctx: &PassContext<'_>,
    side: RtnSide<'_>,
    hshape: usize,
    state: &mut ScanState,
    sink: &mut S,
) -> Result<(), Error> {
    let RtnSide { pat, repl, o_pat } = side;
    if !pat.iter().any(u8::is_ascii_alphabetic) {
        return Ok(());
    }
    let first_candidates: &[u8] = if pat[0].is_ascii_alphabetic() {
        &[pat[0] ^ 0x20, pat[0]]
    } else {
        &[pat[0]]
    };

    for &fc in first_candidates {
        if ctx.cfg.should_stop(sink, state.solved) {
            break;
        }
        let mut taint_idx = 0usize;
        for &pos_u32 in ctx.index.positions(fc) {
            if ctx.cfg.should_stop(sink, state.solved) {
                break;
            }
            let off = pos_u32 as usize;
            if off >= ctx.input_len {
                break;
            }
            let tlen = taint_len_at(ctx.taint, &mut taint_idx, off, ctx.input_len);
            let limit = (ctx.input_len - off)
                .min(tlen)
                .min(pat.len().max(o_pat.len()))
                .min(hshape);
            if limit < 2 || (!o_pat.is_empty() && !o_pat[0].eq_ignore_ascii_case(&ctx.new[off])) {
                continue;
            }
            let mut had_case_diff =
                ctx.orig[off] != pat[0] || (!o_pat.is_empty() && ctx.new[off] != o_pat[0]);
            let mut mlen = 1usize;
            for i in 1..limit {
                let b1 = i < pat.len() && !pat[i].eq_ignore_ascii_case(&ctx.orig[off + i]);
                let b2 = i < o_pat.len() && !o_pat[i].eq_ignore_ascii_case(&ctx.new[off + i]);
                if b1 || b2 {
                    break;
                }
                if (i < pat.len() && ctx.orig[off + i] != pat[i])
                    || (i < o_pat.len() && ctx.new[off + i] != o_pat[i])
                {
                    had_case_diff = true;
                }
                mlen += 1;
            }
            if mlen < 2 || !had_case_diff {
                continue;
            }

            let emit_len = mlen.min(repl.len());
            let mut outcome = OffsetOutcome::default();
            if ctx.orig[off..off + emit_len] != repl[..emit_len] {
                outcome.emit_overwrite(sink, off, &repl[..emit_len], state)?;
            }
            if !outcome.should_stop(ctx.cfg, *state) && emit_len <= CmplogBytes::MAX_LEN {
                let want_upper = ctx.orig[off..off + emit_len]
                    .iter()
                    .find(|b| b.is_ascii_alphabetic())
                    .is_some_and(u8::is_ascii_uppercase);
                let mut cased = [0u8; CmplogBytes::MAX_LEN];
                for (dst, &b) in cased[..emit_len].iter_mut().zip(&repl[..emit_len]) {
                    *dst = if want_upper {
                        b.to_ascii_uppercase()
                    } else {
                        b.to_ascii_lowercase()
                    };
                }
                if cased[..emit_len] != repl[..emit_len]
                    && cased[..emit_len] != ctx.orig[off..off + emit_len]
                {
                    outcome.emit_overwrite(sink, off, &cased[..emit_len], state)?;
                }
            }
            if !outcome.should_stop(ctx.cfg, *state)
                && let Some((removed, resize_repl)) = side.resize(ctx, mlen)
            {
                outcome.emit_splice(sink, off..off + removed, resize_repl, state)?;
            }
            if outcome.completed(2) {
                state.found = true;
            }
            if outcome.should_stop(ctx.cfg, *state) {
                break;
            }
        }
    }
    Ok(())
}

/// Pass 3b: hex-encoded routine match (`orig[off..]` holds 2 ASCII hex chars per byte of `pat`).
fn scan_rtn_hex<S: RedQueenSink>(
    ctx: &PassContext<'_>,
    side: RtnSide<'_>,
    hshape: usize,
    state: &mut ScanState,
    sink: &mut S,
) -> Result<(), Error> {
    let RtnSide { pat, repl, o_pat } = side;
    if pat.len() > CmplogBytes::MAX_LEN || repl.len() > CmplogBytes::MAX_LEN || o_pat.len() < 2 {
        return Ok(());
    }

    let nibs = [
        (pat[0] >> 4) as usize,
        (pat[0] & 0xf) as usize,
        (pat[1] >> 4) as usize,
        (pat[1] & 0xf) as usize,
    ];
    let mut best_nib_pos = 0usize;
    let mut best_count = usize::MAX;
    for (pos_k, &nib) in nibs.iter().enumerate() {
        let c = ctx.index.positions(HEX_LOWER[nib]).len()
            + if nib >= 10 {
                ctx.index.positions(HEX_UPPER[nib]).len()
            } else {
                0
            };
        if c < best_count {
            best_count = c;
            best_nib_pos = pos_k;
            if c == 0 {
                return Ok(());
            }
        }
    }
    let best_nib = nibs[best_nib_pos];
    let anchor_chars: &[u8] = if best_nib >= 10 {
        &[HEX_LOWER[best_nib], HEX_UPPER[best_nib]]
    } else {
        &[HEX_LOWER[best_nib]]
    };

    for &fc in anchor_chars {
        if ctx.cfg.should_stop(sink, state.solved) {
            break;
        }
        let mut taint_idx = 0usize;
        for &pos_u32 in ctx.index.positions(fc) {
            if ctx.cfg.should_stop(sink, state.solved) {
                break;
            }
            let pos = pos_u32 as usize;
            if pos < best_nib_pos {
                continue;
            }
            let off = pos - best_nib_pos;
            if off + 4 > ctx.input_len {
                break;
            }
            let tlen = taint_len_at(ctx.taint, &mut taint_idx, off, ctx.input_len);
            let max_pairs = ((ctx.input_len - off).min(tlen) / 2)
                .min(pat.len())
                .min(o_pat.len())
                .min(hshape);
            if max_pairs < 2 {
                continue;
            }
            let mut matched_pairs = 0usize;
            let mut upper = false;
            for k in 0..max_pairs {
                let p = off + 2 * k;
                let (Some(oh), Some(ol)) = (hex_nibble(ctx.orig[p]), hex_nibble(ctx.orig[p + 1]))
                else {
                    break;
                };
                let (Some(nh), Some(nl)) = (hex_nibble(ctx.new[p]), hex_nibble(ctx.new[p + 1]))
                else {
                    break;
                };
                if ((oh << 4) | ol) != pat[k] || ((nh << 4) | nl) != o_pat[k] {
                    break;
                }
                upper |= ctx.orig[p].is_ascii_uppercase() || ctx.orig[p + 1].is_ascii_uppercase();
                matched_pairs += 1;
            }
            if matched_pairs < 2 {
                continue;
            }

            let table = if upper { HEX_UPPER } else { HEX_LOWER };
            let emit_pairs = matched_pairs.min(repl.len());
            let mut hex_buf = [0u8; CmplogBytes::MAX_LEN * 2];
            for (k, &b) in repl[..emit_pairs].iter().enumerate() {
                hex_buf[2 * k] = table[usize::from(b >> 4)];
                hex_buf[2 * k + 1] = table[usize::from(b & 0xf)];
            }
            let patch = &hex_buf[..emit_pairs * 2];
            let mut outcome = OffsetOutcome::default();
            if ctx.orig[off..off + patch.len()] != *patch {
                outcome.emit_overwrite(sink, off, patch, state)?;
            }
            if !outcome.should_stop(ctx.cfg, *state)
                && matched_pairs == pat.len()
                && repl.len() != pat.len()
            {
                let new_len = (ctx.orig.len() - matched_pairs * 2).saturating_add(repl.len() * 2);
                if new_len <= ctx.max_size {
                    for (k, &b) in repl.iter().enumerate() {
                        hex_buf[2 * k] = table[usize::from(b >> 4)];
                        hex_buf[2 * k + 1] = table[usize::from(b & 0xf)];
                    }
                    outcome.emit_splice(
                        sink,
                        off..off + matched_pairs * 2,
                        &hex_buf[..repl.len() * 2],
                        state,
                    )?;
                }
            }
            if outcome.completed(2) {
                state.found = true;
            }
            if outcome.should_stop(ctx.cfg, *state) {
                break;
            }
        }
    }
    Ok(())
}

/// Scans routine (`Bytes`) comparison `(o0, o1)` vs `(n0, n1)` using
/// [`FirstByteIndex`](super::FirstByteIndex):
/// 1. Direct forward matches (including unequal-length splices and C-string NUL stripping).
/// 2. Match-before (offset `pos - 1` when `o0[1..]` matches `orig[pos..]` with unmatched `o0[0]`).
/// 3. Routine transforms when `cfg.enable_transform` (ASCII case-insensitive + hex-encoded).
fn scan_rtn_cmp_indexed<S: RedQueenSink>(
    ctx: &PassContext<'_>,
    cmp: RtnCmp<'_>,
    sink: &mut S,
) -> Result<bool, Error> {
    if cmp.o0 == cmp.o1 || ctx.input_len == 0 {
        return Ok(false);
    }

    let mut state = ScanState::default();
    scan_rtn_forward(ctx, cmp, &mut state, sink)?;

    if !ctx.cfg.should_stop(sink, state.solved) {
        scan_rtn_match_before(ctx, cmp, &mut state, sink)?;
    }

    if ctx.cfg.enable_transform && !ctx.cfg.should_stop(sink, state.solved) {
        for side in cmp.sides() {
            if ctx.cfg.should_stop(sink, state.solved) {
                break;
            }
            if side.pat.len() < 2 || side.repl.is_empty() {
                continue;
            }
            scan_rtn_case_insensitive(ctx, side, cmp.hshape, &mut state, sink)?;
            if !ctx.cfg.should_stop(sink, state.solved) {
                scan_rtn_hex(ctx, side, cmp.hshape, &mut state, sink)?;
            }
        }
    }

    Ok(state.found)
}

pub(super) fn try_add_autotokens(add: &mut impl FnMut(&[u8]), b: &[u8], shape: usize) {
    let len = shape.min(b.len());
    if len == 0 {
        return;
    }
    let tok = &b[..len];
    let mut cons_ff = 0usize;
    let mut cons_0 = 0usize;

    for &byte in tok {
        if byte == 0 {
            cons_0 += 1;
        } else if byte == 0xff {
            cons_ff += 1;
        } else {
            cons_0 = 0;
            cons_ff = 0;
        }
        if cons_0 > 1 || cons_ff > 1 {
            return;
        }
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
        let rtn_found = scan_rtn_cmp_indexed(
            ctx,
            RtnCmp {
                o0,
                o1,
                n0,
                n1,
                hshape,
            },
            sink,
        )?;

        for (o, n) in [(o0, n0), (o1, n1)] {
            let mut v_len = o.len();
            if v_len > 0 && (is_ascii_or_utf8 || check_if_text(o, v_len).size() == v_len) {
                let v = cstr_prefix_len(o);
                if v > 0 {
                    v_len = v;
                }
            }
            if v_len > 0 && o == n && (!rtn_found || check_if_text(o, v_len).size() == v_len) {
                try_add_autotokens(&mut |t| sink.add_autotoken(t), o, v_len);
            }
        }
    }
    Ok(())
}
