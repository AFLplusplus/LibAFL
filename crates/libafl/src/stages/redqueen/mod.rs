//! Shared indexed `RedQueen` comparison-solving engine.

mod index;
mod int;
mod rtn;
#[cfg(test)]
mod tests;

use core::ops::Range;

pub(crate) use index::FirstByteIndex;
use int::{CmpAttr, process_int_row};
use rtn::process_rtn_row;

use crate::{
    Error,
    mutators::token_mutations::check_if_text,
    observers::cmp::{AflppCmpValuesMetadata, CmpRowRef},
    stages::TaintMetadata,
};

/// Number of candidates a sink may still emit (`None` for unlimited).
#[derive(Debug, Copy, Clone)]
pub(crate) struct Budget(pub(crate) Option<usize>);

impl Budget {
    #[inline]
    pub(crate) fn take(&mut self) -> bool {
        match &mut self.0 {
            Some(0) => false,
            Some(left) => {
                *left -= 1;
                true
            }
            None => true,
        }
    }

    #[inline]
    pub(crate) fn is_exhausted(self) -> bool {
        self.0 == Some(0)
    }
}

/// Action returned by a [`RedQueenSink`] after handling a candidate mutation.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum CandidateAction {
    Continue,
    Stop,
}

/// Sink receiving `RedQueen` candidates without forcing up-front `Vec<Vec<u8>>` allocation.
pub(crate) trait RedQueenSink {
    fn emit_overwrite(&mut self, offset: usize, patch: &[u8]) -> Result<CandidateAction, Error>;
    fn emit_splice(
        &mut self,
        range: Range<usize>,
        replacement: &[u8],
    ) -> Result<CandidateAction, Error>;
    fn is_stopped(&self) -> bool;
    fn add_autotoken(&mut self, token: &[u8]);
}

/// Configuration flags for a `RedQueen` pass.
#[derive(Debug, Copy, Clone, Default)]
pub(crate) struct RedQueenConfig {
    pub(crate) enable_transform: bool,
    pub(crate) enable_arith: bool,
}

/// Shared inputs for a `RedQueen` pass across all comparison sites of one testcase.
struct PassContext<'a> {
    cfg: RedQueenConfig,
    orig: &'a [u8],
    new: &'a [u8],
    taint: &'a [Range<usize>],
    input_len: usize,
    max_size: usize,
    index: &'a mut FirstByteIndex,
}

/// Outcome of scanning one logged comparison.
#[derive(Copy, Clone, Debug, Default)]
struct ScanState {
    found: bool,
}

/// Tracks candidate emission and `max_count` truncation within a single input offset.
#[derive(Copy, Clone, Debug, Default)]
struct OffsetOutcome {
    emitted_len: usize,
    truncated: bool,
}

impl OffsetOutcome {
    #[inline]
    fn record_action(&mut self, act: CandidateAction, len: usize) {
        if act == CandidateAction::Stop {
            self.truncated = true;
        } else {
            self.emitted_len = self.emitted_len.max(len);
        }
    }

    #[inline]
    fn emit_overwrite<S: RedQueenSink>(
        &mut self,
        sink: &mut S,
        offset: usize,
        patch: &[u8],
    ) -> Result<(), Error> {
        let act = sink.emit_overwrite(offset, patch)?;
        self.record_action(act, patch.len());
        Ok(())
    }

    /// Emits an in-place overwrite unless stopped or `patch` is already identical to `ctx.orig`.
    #[inline]
    fn emit_overwrite_if_changed<S: RedQueenSink>(
        &mut self,
        ctx: &PassContext<'_>,
        sink: &mut S,
        offset: usize,
        patch: &[u8],
    ) -> Result<(), Error> {
        if !self.truncated && ctx.orig[offset..offset + patch.len()] != *patch {
            self.emit_overwrite(sink, offset, patch)?;
        }
        Ok(())
    }

    /// Emits a splice unless stopped or the resized input would exceed `ctx.max_size`.
    #[inline]
    fn emit_splice_if_fits<S: RedQueenSink>(
        &mut self,
        ctx: &PassContext<'_>,
        sink: &mut S,
        range: Range<usize>,
        replacement: &[u8],
    ) -> Result<(), Error> {
        let removed = range.end - range.start;
        if !self.truncated
            && (ctx.orig.len() - removed).saturating_add(replacement.len()) <= ctx.max_size
        {
            let act = sink.emit_splice(range, replacement)?;
            self.record_action(act, replacement.len());
        }
        Ok(())
    }

    #[inline]
    fn completed(self, min_len: usize) -> bool {
        !self.truncated && self.emitted_len >= min_len
    }

    /// Commits completion to `state.found` and reports whether scanning should stop.
    #[inline]
    fn finish(self, min_len: usize, state: &mut ScanState) -> bool {
        if self.completed(min_len) {
            state.found = true;
        }
        self.truncated
    }
}

#[inline]
fn taint_len_at(
    taint: &[Range<usize>],
    taint_idx: &mut usize,
    cmp_buf_idx: usize,
    input_len: usize,
) -> usize {
    while *taint_idx < taint.len() && cmp_buf_idx >= taint[*taint_idx].end {
        *taint_idx += 1;
    }
    match taint.get(*taint_idx) {
        Some(t) if cmp_buf_idx >= t.start => t.end.min(input_len).saturating_sub(cmp_buf_idx),
        _ => input_len.saturating_sub(cmp_buf_idx),
    }
}

/// Scans indexed byte positions anchored at `anchor_k`, enforcing bounds, `min_width` taint
/// coverage, and stop conditions before calling `visit(off, taint_len, state, sink)`.
fn scan_anchored_positions<S: RedQueenSink>(
    ctx: &PassContext<'_>,
    positions: &[u32],
    anchor_k: usize,
    min_width: usize,
    state: &mut ScanState,
    sink: &mut S,
    mut visit: impl FnMut(usize, usize, &mut ScanState, &mut S) -> Result<bool, Error>,
) -> Result<(), Error> {
    let mut taint_idx = 0usize;
    for &pos_u32 in positions {
        if sink.is_stopped() {
            break;
        }
        let pos = pos_u32 as usize;
        if pos < anchor_k {
            continue;
        }
        let off = pos - anchor_k;
        if off + min_width > ctx.input_len {
            break;
        }
        let taint_len = taint_len_at(ctx.taint, &mut taint_idx, off, ctx.input_len);
        if taint_len < min_width {
            continue;
        }
        if !visit(off, taint_len, state, sink)? {
            break;
        }
    }
    Ok(())
}

/// Parameters for executing a full `RedQueen` pass over a testcase.
pub(crate) struct RedQueenPass<'a> {
    pub(crate) cfg: RedQueenConfig,
    pub(crate) cmp_meta: &'a AflppCmpValuesMetadata,
    pub(crate) taint_meta: &'a TaintMetadata,
    pub(crate) orig_bytes: &'a [u8],
    pub(crate) max_size: usize,
}

/// Executes a full `RedQueen` pass over `pass.cmp_meta` + `pass.taint_meta`, pushing candidates
/// into `sink` along with autotokens.
pub(crate) fn run_redqueen_pass<S: RedQueenSink>(
    pass: &RedQueenPass<'_>,
    index: &mut FirstByteIndex,
    sink: &mut S,
) -> Result<(), Error> {
    let new_bytes = pass.taint_meta.input_vec();
    if pass.orig_bytes.is_empty()
        || new_bytes.is_empty()
        || pass.cmp_meta.headers().is_empty()
        || sink.is_stopped()
    {
        return Ok(());
    }
    index.build(pass.orig_bytes, new_bytes, pass.cfg.enable_transform);
    let is_text = check_if_text(pass.orig_bytes, pass.orig_bytes.len()).is_ascii_or_utf8();
    let mut ctx = PassContext {
        cfg: pass.cfg,
        orig: pass.orig_bytes,
        new: new_bytes,
        taint: pass.taint_meta.ranges(),
        input_len: index.indexed_len,
        max_size: pass.max_size,
        index,
    };

    for (_w_idx, header, orig_row, new_row) in pass.cmp_meta.iter_paired_rows() {
        if sink.is_stopped() {
            break;
        }
        let hshape = (header.shape().value() + 1) as usize;
        let attr = CmpAttr::from_raw(header.attribute().value());
        match (orig_row, new_row) {
            (CmpRowRef::U16(o), CmpRowRef::U16(n)) => {
                process_int_row(&mut ctx, o, n, hshape, attr, sink)?;
            }
            (CmpRowRef::U32(o), CmpRowRef::U32(n)) => {
                process_int_row(&mut ctx, o, n, hshape, attr, sink)?;
            }
            (CmpRowRef::U64(o), CmpRowRef::U64(n)) => {
                process_int_row(&mut ctx, o, n, hshape, attr, sink)?;
            }
            (CmpRowRef::U128(o), CmpRowRef::U128(n)) => {
                process_int_row(&mut ctx, o, n, hshape, attr, sink)?;
            }
            (CmpRowRef::Bytes(o), CmpRowRef::Bytes(n)) => {
                process_rtn_row(&ctx, o, n, hshape, is_text, sink)?;
            }
            (o, n) => log::debug!("Skipping mismatched CmpRowRef variants: {o:?} vs {n:?}"),
        }
    }
    Ok(())
}
