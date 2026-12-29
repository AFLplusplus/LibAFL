//! Routine (`Bytes`) comparison scanning and autotoken extraction.

use super::{
    AnchorScan, OffsetOutcome, PassContext, RedQueenSink, ScanMode, ScanState, dedup::SeenCmps,
    is_printable_text, scan_anchored_positions, taint_len_at,
};
use crate::{
    Error,
    mutators::token_mutations::{cstr_prefix_len, strip_unmatched_cstr_nul},
    observers::cmp::{AflppCmpValuesMetadata, CmpBytesRow, CmplogBytes},
};

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

struct HexAnchor {
    nib_pos: usize,
    chars: [u8; 2],
    len: usize,
    count: usize,
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Also overwrites into trailing NUL padding for fixed-width C-string fields.
#[inline]
fn emit_resize_with_nul_pad<S: RedQueenSink>(
    ctx: &PassContext<'_>,
    outcome: &mut OffsetOutcome,
    sink: &mut S,
    off: usize,
    removed: usize,
    resize_repl: &[u8],
    state: &mut ScanState,
) -> Result<(), Error> {
    outcome.emit_splice_if_fits(ctx, sink, off..off + removed, resize_repl, state)?;
    if resize_repl.len() > removed
        && let Some(end) = off.checked_add(resize_repl.len())
        && end <= ctx.orig.len()
        && ctx.orig[off + removed..end].iter().all(|&b| b == 0)
    {
        outcome.emit_overwrite_if_changed(ctx, sink, off, resize_repl, state)?;
    }
    Ok(())
}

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
        let min_full = self.pat.len() - usize::from(self.pat.ends_with(b"\0"));
        (common + 1).min(min_full).max(1)
    }
}

/// Matches `side` at `off` and emits the full replacement first (including any unequal-length
/// resize), followed by progressively shorter changing prefixes so `early_exit_on_find` tries
/// the full keyword before shorter prefixes.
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
    let limit = max_len.min(pat.len().max(o_pat.len()));
    let matched_len = (0..limit)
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
        emit_resize_with_nul_pad(ctx, &mut outcome, sink, off, removed, resize_repl, state)?;
    }
    let full_len = matched_len.min(repl.len());
    for len in (1..=full_len).rev() {
        let stop = if len < full_len {
            outcome.should_stop(ctx.cfg, *state)
        } else {
            outcome.truncated
        };
        if stop {
            break;
        }
        outcome.emit_overwrite_if_changed(ctx, sink, off, &repl[..len], state)?;
    }
    outcome.finish(2, ctx.cfg, state);
    Ok(())
}

/// Direct forward routine matches anchored on the rarest byte of the mandatory prefix.
fn scan_rtn_forward<S: RedQueenSink>(
    ctx: &PassContext<'_>,
    sides: [RtnSide<'_>; 2],
    hshape: usize,
    min_match_len: usize,
    state: &mut ScanState,
    sink: &mut S,
) -> Result<(), Error> {
    for side in sides {
        if sink.is_stopped() || side.repl.is_empty() {
            continue;
        }
        if !side.pat.is_empty() {
            if side.pat.len() < min_match_len {
                continue;
            }
            let min_len = side.min_emitting_len().max(min_match_len);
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
                AnchorScan {
                    positions,
                    anchor_k,
                    min_width: min_len,
                    mode: ScanMode::Primary,
                },
                state,
                sink,
                |off, taint_len, state, sink| {
                    emit_rtn_at(
                        ctx,
                        side,
                        taint_len.min(hshape),
                        min_match_len,
                        off,
                        state,
                        sink,
                    )?;
                    Ok(true)
                },
            )?;
        } else if side.o_pat.len() >= min_match_len.max(1) && hshape >= min_match_len {
            let mut ti = 0;
            for off in 0..ctx.input_len {
                if sink.is_stopped() {
                    break;
                }
                let max_len = taint_len_at(ctx.taint, &mut ti, off, ctx.input_len).min(hshape);
                emit_rtn_at(ctx, side, max_len, min_match_len, off, state, sink)?;
            }
        }
    }
    Ok(())
}

/// Pass 2: match-before (byte 0 differed, match `pat[1..]` and patch starting at `off - 1`).
fn scan_rtn_match_before<S: RedQueenSink>(
    ctx: &PassContext<'_>,
    sides: [RtnSide<'_>; 2],
    hshape: usize,
    state: &mut ScanState,
    sink: &mut S,
) -> Result<(), Error> {
    for side in sides {
        if ctx.cfg.should_stop(sink, state.solved) {
            break;
        }
        let RtnSide { pat, repl, o_pat } = side;
        if pat.len() < 3 || repl.len() < 2 || o_pat.len() < 3 || hshape < 3 {
            continue;
        }
        let (rel_k, positions) = ctx.index.rarest_byte(&pat[1..3]);
        scan_anchored_positions(
            ctx,
            AnchorScan {
                positions,
                anchor_k: 1 + rel_k,
                min_width: 3,
                mode: ScanMode::Fallback,
            },
            state,
            sink,
            |start, taint_len, state, sink| {
                if ctx.orig[start] == pat[0] && ctx.new[start] == o_pat[0] {
                    return Ok(true);
                }
                let max_copy = taint_len.min(pat.len()).min(o_pat.len()).min(hshape);
                let suffix = (1..max_copy)
                    .take_while(|&i| {
                        ctx.orig[start + i] == pat[i] && ctx.new[start + i] == o_pat[i]
                    })
                    .count();
                if suffix < 2 {
                    return Ok(true);
                }
                let mut outcome = OffsetOutcome::default();
                if let Some((rem, rrepl)) = side.resize(1 + suffix) {
                    emit_resize_with_nul_pad(ctx, &mut outcome, sink, start, rem, rrepl, state)?;
                }
                let patch = &repl[..(1 + suffix).min(repl.len())];
                outcome.emit_overwrite_if_changed(ctx, sink, start, patch, state)?;
                Ok(!outcome.finish(2, ctx.cfg, state))
            },
        )?;
    }
    Ok(())
}

#[inline]
fn fold_case_into<'a>(
    src: &[u8],
    upper: bool,
    buf: &'a mut [u8; CmplogBytes::MAX_LEN],
) -> &'a [u8] {
    let dst = &mut buf[..src.len()];
    dst.copy_from_slice(src);
    if upper {
        dst.make_ascii_uppercase();
    } else {
        dst.make_ascii_lowercase();
    }
    dst
}

/// Pass 3: ASCII case-insensitive routine match (only emits when at least one byte differed in case).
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
    let ci_count = |b: u8| {
        ctx.index.positions(b).len()
            + if b.is_ascii_alphabetic() {
                ctx.index.positions(b ^ 0x20).len()
            } else {
                0
            }
    };
    let (anchor_k, anchor_b) = if ci_count(pat[1]) < ci_count(pat[0]) {
        (1, pat[1])
    } else {
        (0, pat[0])
    };
    let firsts: &[u8] = if anchor_b.is_ascii_alphabetic() {
        &[anchor_b ^ 0x20, anchor_b]
    } else {
        &[anchor_b]
    };

    for &fc in firsts {
        if ctx.cfg.should_stop(sink, state.solved) {
            break;
        }
        scan_anchored_positions(
            ctx,
            AnchorScan {
                positions: ctx.index.positions(fc),
                anchor_k,
                min_width: 2,
                mode: ScanMode::Fallback,
            },
            state,
            sink,
            |off, taint_len, state, sink| {
                let limit = taint_len.min(pat.len().max(o_pat.len())).min(hshape);
                let (mut case_diff, mut mlen) = (false, 0);
                for i in 0..limit {
                    let (o_b, n_b) = (ctx.orig[off + i], ctx.new[off + i]);
                    let (p, op) = (pat.get(i), o_pat.get(i));
                    if p.is_some_and(|b| !b.eq_ignore_ascii_case(&o_b))
                        || op.is_some_and(|b| !b.eq_ignore_ascii_case(&n_b))
                    {
                        break;
                    }
                    case_diff |= p.is_some_and(|&b| b != o_b) || op.is_some_and(|&b| b != n_b);
                    mlen += 1;
                }
                if mlen < 2 || !case_diff {
                    return Ok(true);
                }

                let emit_len = mlen.min(repl.len());
                let upper = ctx.orig[off..off + emit_len]
                    .iter()
                    .find(|b| b.is_ascii_alphabetic())
                    .is_some_and(u8::is_ascii_uppercase);
                let mut outcome = OffsetOutcome::default();
                let mut cased = [0u8; CmplogBytes::MAX_LEN];
                if let Some((rem, rrepl)) = side.resize(mlen) {
                    emit_resize_with_nul_pad(ctx, &mut outcome, sink, off, rem, rrepl, state)?;
                    if !outcome.truncated && rrepl.len() <= CmplogBytes::MAX_LEN {
                        let dst = fold_case_into(rrepl, upper, &mut cased);
                        if dst != rrepl {
                            emit_resize_with_nul_pad(
                                ctx,
                                &mut outcome,
                                sink,
                                off,
                                rem,
                                dst,
                                state,
                            )?;
                        }
                    }
                }
                outcome.emit_overwrite_if_changed(ctx, sink, off, &repl[..emit_len], state)?;
                if !outcome.truncated && emit_len <= CmplogBytes::MAX_LEN {
                    let dst = fold_case_into(&repl[..emit_len], upper, &mut cased);
                    if dst != &repl[..emit_len] {
                        outcome.emit_overwrite_if_changed(ctx, sink, off, dst, state)?;
                    }
                }
                Ok(!outcome.finish(2, ctx.cfg, state))
            },
        )?;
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
            AnchorScan {
                positions: ctx.index.positions(fc),
                anchor_k: anchor.nib_pos,
                min_width: 4,
                mode: ScanMode::Fallback,
            },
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
                if let Some((rem, rrepl)) = side.resize(matched_pairs) {
                    outcome.emit_splice_if_fits(
                        ctx,
                        sink,
                        off..off + rem * 2,
                        &hex_buf[..rrepl.len() * 2],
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

/// Scans routine (`Bytes`) comparison `orig` vs `new`: forward, match-before, case, and hex.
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
    if ctx.cfg.enable_transform {
        for side in sides {
            if ctx.cfg.should_stop(sink, state.solved) {
                break;
            }
            if side.pat.len() >= 2 && !side.repl.is_empty() {
                scan_rtn_case_insensitive(ctx, side, hshape, &mut state, sink)?;
                if !ctx.cfg.should_stop(sink, state.solved) {
                    scan_rtn_hex(ctx, side, hshape, &mut state, sink)?;
                }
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

pub(super) fn try_add_rtn_autotoken(
    sink: &mut impl RedQueenSink,
    tok: &[u8],
    is_ascii_or_utf8: bool,
    require_text: bool,
) {
    if tok.is_empty() {
        return;
    }
    let v = cstr_prefix_len(tok);
    let v_len = if v > 0
        && is_printable_text(&tok[..v], true)
        && (is_ascii_or_utf8 || tok[v..].iter().all(|&b| b == 0))
    {
        v
    } else {
        tok.len()
    };
    if !require_text || is_printable_text(&tok[..v_len], true) {
        try_add_autotokens(&mut |t| sink.add_autotoken(t), tok, v_len);
    }
}

#[derive(Copy, Clone)]
pub(super) struct RtnRow<'a> {
    pub(super) cmp_meta: &'a AflppCmpValuesMetadata,
    pub(super) map_idx: usize,
    pub(super) orig: CmpBytesRow<'a>,
    pub(super) new: CmpBytesRow<'a>,
    pub(super) hshape: usize,
    pub(super) is_text: bool,
}
pub(super) fn process_rtn_row<S: RedQueenSink>(
    ctx: &PassContext<'_>,
    row: RtnRow<'_>,
    dedup: &mut SeenCmps,
    sink: &mut S,
) -> Result<(), Error> {
    for i in 0..row.orig.len().min(row.new.len()) {
        if sink.is_stopped() {
            break;
        }
        let (n0, n1) = row.new.get(i).unwrap();
        if (0..i).any(|prev| row.new.get(prev) == Some((n0, n1))) {
            continue;
        }
        let (o0, o1) = row.orig.get(i).unwrap();
        if !dedup.insert_bytes(row.cmp_meta, row.map_idx, i, row.hshape, [o0, o1], [n0, n1]) {
            continue;
        }
        let found = scan_rtn_cmp_indexed(ctx, [o0, o1], [n0, n1], row.hshape, 1, sink)?;
        for (o, n) in [(o0, n0), (o1, n1)] {
            if o == n {
                try_add_rtn_autotoken(sink, o, row.is_text, found);
            }
        }
    }
    Ok(())
}
