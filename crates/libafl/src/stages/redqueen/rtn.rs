//! Routine (`Bytes`) comparison scanning and autotoken extraction.

use super::{
    OffsetOutcome, PassContext, RedQueenSink, ScanState, dedup::SeenCmps, index::hex_nibble,
    scan_anchored_positions, taint_len_at,
};
use crate::{
    Error,
    mutators::token_mutations::{check_if_text, cstr_prefix_len, strip_unmatched_cstr_nul},
    observers::cmp::{AflppCmpValuesMetadata, CmpBytesRow, CmplogBytes},
};

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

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
    min_match_len: usize,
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
    if matched_len < min_match_len {
        return Ok(());
    }

    let mut outcome = OffsetOutcome::default();
    if let Some((removed, resize_repl)) = side.resize(matched_len) {
        outcome.emit_splice_if_fits(ctx, sink, off..off + removed, resize_repl, state)?;
        // For fixed-width NUL-padded C-string fields, also emit an in-place overwrite when the
        // replacement grows strictly into trailing `\0` padding so downstream fields stay aligned.
        if resize_repl.len() > removed
            && let Some(end) = off.checked_add(resize_repl.len())
            && end <= ctx.orig.len()
            && ctx.orig[off + removed..end].iter().all(|&b| b == 0)
        {
            outcome.emit_overwrite_if_changed(ctx, sink, off, resize_repl, state)?;
        }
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
    min_match_len: usize,
    state: &mut ScanState,
    sink: &mut S,
) -> Result<(), Error> {
    for side in sides {
        if ctx.cfg.should_stop(sink, state.solved) || side.repl.is_empty() {
            continue;
        }
        let eff_pat_len = if side.pat.ends_with(b"\0") && side.pat.len() > 1 {
            side.pat.len() - 1
        } else {
            side.pat.len()
        };
        let min_req = min_match_len.min(eff_pat_len.max(1));
        if !side.pat.is_empty() {
            let min_len = side.min_emitting_len().max(min_req);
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
                    emit_rtn_at(ctx, side, taint_len.min(hshape), min_req, off, state, sink)?;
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
                emit_rtn_at(ctx, side, max_len, min_req, off, state, sink)?;
            }
        }
    }
    Ok(())
}

/// Pass 2: match-before (when byte 0 differed/missed, match `pat[1..]` and patch `start = off - 1`).
fn scan_rtn_match_before<S: RedQueenSink>(
    ctx: &PassContext<'_>,
    sides: [RtnSide<'_>; 2],
    hshape: usize,
    state: &mut ScanState,
    sink: &mut S,
) -> Result<(), Error> {
    for RtnSide { pat, repl, o_pat } in sides {
        if ctx.cfg.should_stop(sink, state.solved) {
            break;
        }
        if pat.len() < 3 || repl.len() < 2 || o_pat.len() < 3 || hshape < 3 {
            continue;
        }
        let (rel_k, positions) = ctx.index.rarest_byte(&pat[1..3]);
        scan_anchored_positions(
            ctx,
            positions,
            1 + rel_k,
            3,
            state,
            sink,
            |start, taint_len, state, sink| {
                if ctx.orig[start] == pat[0] && ctx.new[start] == o_pat[0] {
                    return Ok(true);
                }
                let max_copy = taint_len.min(pat.len()).min(o_pat.len()).min(hshape);
                let suffix_len = (1..max_copy)
                    .take_while(|&i| {
                        ctx.orig[start + i] == pat[i] && ctx.new[start + i] == o_pat[i]
                    })
                    .count();
                if suffix_len < 2 {
                    return Ok(true);
                }
                let emit_len = (1 + suffix_len).min(repl.len());
                let mut outcome = OffsetOutcome::default();
                outcome.emit_overwrite_if_changed(ctx, sink, start, &repl[..emit_len], state)?;
                Ok(!outcome.finish(2, ctx.cfg, state))
            },
        )?;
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
    if hshape < 2 || !pat.iter().any(u8::is_ascii_alphabetic) {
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
        scan_anchored_positions(
            ctx,
            ctx.index.positions(fc),
            0,
            2,
            state,
            sink,
            |off, taint_len, state, sink| {
                let limit = taint_len.min(pat.len().max(o_pat.len())).min(hshape);
                let (mut had_case_diff, mut mlen) = (false, 0usize);
                for i in 0..limit {
                    let (p, op) = (pat.get(i).copied(), o_pat.get(i).copied());
                    let (o_b, n_b) = (ctx.orig[off + i], ctx.new[off + i]);
                    if p.is_some_and(|b| !b.eq_ignore_ascii_case(&o_b))
                        || op.is_some_and(|b| !b.eq_ignore_ascii_case(&n_b))
                    {
                        break;
                    }
                    had_case_diff |= p.is_some_and(|b| b != o_b) || op.is_some_and(|b| b != n_b);
                    mlen += 1;
                }
                if mlen < 2 || !had_case_diff {
                    return Ok(true);
                }

                let emit_len = mlen.min(repl.len());
                let mut outcome = OffsetOutcome::default();
                if let Some((removed, resize_repl)) = side.resize(mlen) {
                    outcome.emit_splice_if_fits(
                        ctx,
                        sink,
                        off..off + removed,
                        resize_repl,
                        state,
                    )?;
                }
                outcome.emit_overwrite_if_changed(ctx, sink, off, &repl[..emit_len], state)?;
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
                    if cased[..emit_len] != repl[..emit_len] {
                        outcome.emit_overwrite_if_changed(
                            ctx,
                            sink,
                            off,
                            &cased[..emit_len],
                            state,
                        )?;
                    }
                }
                Ok(!outcome.finish(2, ctx.cfg, state))
            },
        )?;
    }
    Ok(())
}

struct HexAnchor {
    nib_pos: usize,
    chars: [u8; 2],
    len: usize,
    count: usize,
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
    if hshape < 2
        || pat.len() > CmplogBytes::MAX_LEN
        || repl.len() > CmplogBytes::MAX_LEN
        || o_pat.len() < 2
    {
        return Ok(());
    }

    let nibs = [pat[0] >> 4, pat[0] & 0xf, pat[1] >> 4, pat[1] & 0xf];
    let anchor = nibs
        .into_iter()
        .enumerate()
        .map(|(nib_pos, nib)| {
            let n = usize::from(nib);
            let (chars, len) = if n >= 10 {
                ([HEX_LOWER[n], HEX_UPPER[n]], 2)
            } else {
                ([HEX_LOWER[n], 0], 1)
            };
            let count = chars[..len]
                .iter()
                .map(|&c| ctx.index.positions(c).len())
                .sum();
            HexAnchor {
                nib_pos,
                chars,
                len,
                count,
            }
        })
        .min_by_key(|a| a.count)
        .unwrap();
    if anchor.count == 0 {
        return Ok(());
    }

    for &fc in &anchor.chars[..anchor.len] {
        if ctx.cfg.should_stop(sink, state.solved) {
            break;
        }
        scan_anchored_positions(
            ctx,
            ctx.index.positions(fc),
            anchor.nib_pos,
            4,
            state,
            sink,
            |off, taint_len, state, sink| {
                let max_pairs = (taint_len / 2).min(pat.len()).min(o_pat.len()).min(hshape);
                let (mut matched_pairs, mut upper) = (0usize, false);
                for k in 0..max_pairs {
                    let p = off + 2 * k;
                    let (Some(oh), Some(ol), Some(nh), Some(nl)) = (
                        hex_nibble(ctx.orig[p]),
                        hex_nibble(ctx.orig[p + 1]),
                        hex_nibble(ctx.new[p]),
                        hex_nibble(ctx.new[p + 1]),
                    ) else {
                        break;
                    };
                    if ((oh << 4) | ol) != pat[k] || ((nh << 4) | nl) != o_pat[k] {
                        break;
                    }
                    upper |=
                        ctx.orig[p].is_ascii_uppercase() || ctx.orig[p + 1].is_ascii_uppercase();
                    matched_pairs += 1;
                }
                if matched_pairs < 2 {
                    return Ok(true);
                }

                let table = if upper { HEX_UPPER } else { HEX_LOWER };
                let mut hex_buf = [0u8; CmplogBytes::MAX_LEN * 2];
                for (k, &b) in repl.iter().enumerate() {
                    hex_buf[2 * k] = table[usize::from(b >> 4)];
                    hex_buf[2 * k + 1] = table[usize::from(b & 0xf)];
                }
                let mut outcome = OffsetOutcome::default();
                if matched_pairs == pat.len() && repl.len() != pat.len() {
                    outcome.emit_splice_if_fits(
                        ctx,
                        sink,
                        off..off + matched_pairs * 2,
                        &hex_buf[..repl.len() * 2],
                        state,
                    )?;
                }
                let patch = &hex_buf[..matched_pairs.min(repl.len()) * 2];
                outcome.emit_overwrite_if_changed(ctx, sink, off, patch, state)?;
                Ok(!outcome.finish(2, ctx.cfg, state))
            },
        )?;
    }
    Ok(())
}

/// Scans routine (`Bytes`) comparison `orig` vs `new` using
/// [`FirstByteIndex`](super::FirstByteIndex): forward, match-before, and case/hex transforms.
pub(super) fn scan_rtn_cmp_indexed<S: RedQueenSink>(
    ctx: &PassContext<'_>,
    orig: [&[u8]; 2],
    new: [&[u8]; 2],
    hshape: usize,
    min_match_len: usize,
    sink: &mut S,
) -> Result<bool, Error> {
    if orig[0] == orig[1] || ctx.input_len == 0 {
        return Ok(false);
    }
    let sides = RtnSide::pair(orig, new);
    let mut state = ScanState::default();
    scan_rtn_forward(ctx, sides, hshape, min_match_len, &mut state, sink)?;

    if !ctx.cfg.should_stop(sink, state.solved) {
        scan_rtn_match_before(ctx, sides, hshape, &mut state, sink)?;
    }

    if ctx.cfg.enable_transform && !ctx.cfg.should_stop(sink, state.solved) {
        for side in sides {
            if ctx.cfg.should_stop(sink, state.solved) {
                break;
            }
            if side.pat.len() < 2 || side.repl.is_empty() {
                continue;
            }
            scan_rtn_case_insensitive(ctx, side, hshape, &mut state, sink)?;
            if !ctx.cfg.should_stop(sink, state.solved) {
                scan_rtn_hex(ctx, side, hshape, &mut state, sink)?;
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

/// Extracts autotokens from a routine operand, trimming at the first NUL for text inputs.
///
/// When `require_text` is `true`, non-printable tokens are dropped; uncolorized `CmpValues::Bytes`
/// passes set `require_text = true` because without taint we cannot distinguish constant keywords
/// from arbitrary binary input slices.
pub(super) fn try_add_rtn_autotoken(
    sink: &mut impl RedQueenSink,
    tok: &[u8],
    is_ascii_or_utf8: bool,
    require_text: bool,
) {
    if tok.is_empty() {
        return;
    }
    let mut v_len = tok.len();
    if is_ascii_or_utf8 || check_if_text(tok, v_len).size() == v_len {
        let v = cstr_prefix_len(tok);
        if v > 0 {
            v_len = v;
        }
    }
    if !require_text || check_if_text(tok, v_len).size() == v_len {
        try_add_autotokens(&mut |t| sink.add_autotoken(t), tok, v_len);
    }
}

/// One paired routine comparison row for [`process_rtn_row`].
#[derive(Copy, Clone)]
pub(super) struct RtnRow<'a> {
    pub(super) cmp_meta: &'a AflppCmpValuesMetadata,
    pub(super) map_idx: usize,
    pub(super) orig: CmpBytesRow<'a>,
    pub(super) new: CmpBytesRow<'a>,
    pub(super) hshape: usize,
    pub(super) is_ascii_or_utf8: bool,
}

pub(super) fn process_rtn_row<S: RedQueenSink>(
    ctx: &PassContext<'_>,
    row: RtnRow<'_>,
    dedup: &mut SeenCmps,
    sink: &mut S,
) -> Result<(), Error> {
    let RtnRow {
        cmp_meta,
        map_idx,
        orig: orig_b,
        new: new_b,
        hshape,
        is_ascii_or_utf8,
    } = row;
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
        if !dedup.insert_bytes(cmp_meta, map_idx, i, hshape, [o0, o1], [n0, n1]) {
            continue;
        }
        let rtn_found = scan_rtn_cmp_indexed(ctx, [o0, o1], [n0, n1], hshape, 1, sink)?;

        for (o, n) in [(o0, n0), (o1, n1)] {
            if o == n {
                try_add_rtn_autotoken(sink, o, is_ascii_or_utf8, rtn_found);
            }
        }
    }
    Ok(())
}
