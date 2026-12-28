//! Streaming AFL++ `RedQueen` stage and shared comparison-solving engine.
//!
//! [`AflppRedQueenStage`] clones the active testcase once per pass, evaluates overwrite candidates
//! in place with restoration (and exact-size clones for splices) via
//! [`Evaluator::evaluate_filtered`] instead of materializing a `Vec<I>` up front, and uses
//! feedback from each evaluation to short-circuit redundant fallback passes.

mod dedup;
mod index;
mod int;
mod rtn;
mod std_cmp;
#[cfg(test)]
mod tests;

use alloc::{borrow::Cow, format, vec::Vec};
#[cfg(feature = "std")]
use core::time::Duration;
use core::{
    fmt::{self, Debug},
    marker::PhantomData,
    ops::Range,
};
#[cfg(feature = "std")]
use std::time::Instant;

pub(crate) use dedup::SeenCmps;
pub(crate) use index::FirstByteIndex;
use index::cap_retained_vec;
use int::{CmpAttr, process_int_row};
use libafl_bolts::Named;
use rtn::{RtnRow, process_rtn_row};
pub use std_cmp::{CMP_VALUES_REDQUEEN_STAGE_NAME, CmpValuesRedQueenMode, CmpValuesRedQueenStage};

use crate::{
    Error, HasMetadata, HasNamedMetadata,
    corpus::HasCurrentCorpusId,
    fuzzer::{Evaluator, ExecuteInputResult},
    inputs::{HasMutatorBytes, ResizableMutator},
    mutators::token_mutations::{Tokens, is_mostly_text},
    observers::cmp::{AflppCmpValuesMetadata, CmpRowRef},
    stages::{Restartable, RetryCountRestartHelper, Stage, StageIdCounter, TaintMetadata},
    state::{HasCorpus, HasCurrentTestcase, HasMaxSize},
};

/// Default stage name prefix for [`AflppRedQueenStage`].
pub const REDQUEEN_STAGE_NAME: &str = "redqueen";
/// Retained scratch above this size is shrunk once a smaller testcase arrives so a single large
/// input does not pin megabytes of idle buffers.
const MAX_RETAINED_SCRATCH_BYTES: usize = 256 * 1024;
static REDQUEEN_STAGE_ID: StageIdCounter = StageIdCounter::new();

/// Poll the monotonic clock at most once per 64 inner-loop checks (and immediately on poll 0 and
/// every candidate evaluation) to avoid `clock_gettime` storms while scanning non-matching rows.
#[cfg(feature = "std")]
const BUDGET_TIME_CHECK_MASK: u32 = 0x3f;

/// Candidate count and optional wall-clock deadline for a `RedQueen` pass.
#[derive(Debug, Copy, Clone)]
pub(crate) struct Budget {
    remaining: Option<usize>,
    #[cfg(feature = "std")]
    deadline: Option<Instant>,
    #[cfg(feature = "std")]
    timed_out: bool,
    #[cfg(feature = "std")]
    polls: u32,
}

impl Budget {
    #[inline]
    pub(crate) const fn new(remaining: Option<usize>) -> Self {
        Self {
            remaining,
            #[cfg(feature = "std")]
            deadline: None,
            #[cfg(feature = "std")]
            timed_out: false,
            #[cfg(feature = "std")]
            polls: 0,
        }
    }

    #[cfg(feature = "std")]
    #[inline]
    pub(crate) fn with_max_duration(mut self, max_duration: Option<Duration>) -> Self {
        self.deadline = max_duration.and_then(|d| Instant::now().checked_add(d));
        self
    }

    #[cfg(feature = "std")]
    #[inline]
    fn deadline_expired(&mut self) -> bool {
        if !self.timed_out && self.deadline.is_some_and(|d| Instant::now() >= d) {
            self.timed_out = true;
        }
        self.timed_out
    }

    #[inline]
    pub(crate) fn take(&mut self) -> bool {
        #[cfg(feature = "std")]
        {
            if self.deadline_expired() {
                return false;
            }
            // Re-poll immediately on the next `is_exhausted()` after a target execution.
            self.polls = 0;
        }
        match &mut self.remaining {
            Some(0) => false,
            Some(left) => {
                *left -= 1;
                true
            }
            None => true,
        }
    }

    #[inline]
    pub(crate) fn is_exhausted(&mut self) -> bool {
        #[cfg(feature = "std")]
        if self.deadline.is_some() {
            if self.timed_out {
                return true;
            }
            let p = self.polls;
            self.polls = p.wrapping_add(1);
            if (p & BUDGET_TIME_CHECK_MASK) == 0 && self.deadline_expired() {
                return true;
            }
        }
        self.remaining == Some(0)
    }
}

/// Action returned by a [`RedQueenSink`] after handling a candidate mutation.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum CandidateAction {
    Continue,
    FoundInteresting,
    Stop,
}

impl From<ExecuteInputResult> for CandidateAction {
    #[inline]
    fn from(res: ExecuteInputResult) -> Self {
        if res == ExecuteInputResult::None {
            Self::Continue
        } else {
            Self::FoundInteresting
        }
    }
}

/// Sink receiving `RedQueen` candidates without forcing up-front `Vec<Vec<u8>>` allocation.
pub(crate) trait RedQueenSink {
    fn emit_overwrite(&mut self, offset: usize, patch: &[u8]) -> Result<CandidateAction, Error>;
    fn emit_splice(
        &mut self,
        range: Range<usize>,
        replacement: &[u8],
    ) -> Result<CandidateAction, Error>;
    fn is_stopped(&mut self) -> bool;
    fn add_autotoken(&mut self, token: &[u8]);
}

/// Configuration flags for a `RedQueen` pass.
#[derive(Debug, Copy, Clone, Default)]
pub(crate) struct RedQueenConfig {
    pub(crate) enable_transform: bool,
    pub(crate) enable_arith: bool,
    pub(crate) early_exit_on_find: bool,
}

impl RedQueenConfig {
    #[inline]
    fn site_done(self, site_solved: bool) -> bool {
        self.early_exit_on_find && site_solved
    }

    #[inline]
    fn should_stop(self, sink: &mut impl RedQueenSink, site_solved: bool) -> bool {
        self.site_done(site_solved) || sink.is_stopped()
    }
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
    solved: bool,
}

/// Tracks candidate emission and `max_count` truncation within a single input offset.
#[derive(Copy, Clone, Debug, Default)]
struct OffsetOutcome {
    emitted_len: usize,
    truncated: bool,
}

impl OffsetOutcome {
    #[inline]
    fn record_action(&mut self, act: CandidateAction, len: usize, state: &mut ScanState) {
        if act == CandidateAction::Stop {
            self.truncated = true;
        } else {
            self.emitted_len = self.emitted_len.max(len);
            state.solved |= act == CandidateAction::FoundInteresting;
        }
    }

    #[inline]
    fn emit_overwrite<S: RedQueenSink>(
        &mut self,
        sink: &mut S,
        offset: usize,
        patch: &[u8],
        state: &mut ScanState,
    ) -> Result<(), Error> {
        let act = sink.emit_overwrite(offset, patch)?;
        self.record_action(act, patch.len(), state);
        Ok(())
    }

    /// Emits an in-place overwrite unless the sink stopped or `patch` matches `ctx.orig`.
    #[inline]
    fn emit_overwrite_if_changed<S: RedQueenSink>(
        &mut self,
        ctx: &PassContext<'_>,
        sink: &mut S,
        offset: usize,
        patch: &[u8],
        state: &mut ScanState,
    ) -> Result<(), Error> {
        if !self.truncated && ctx.orig[offset..offset + patch.len()] != *patch {
            self.emit_overwrite(sink, offset, patch, state)?;
        }
        Ok(())
    }

    /// Emits a splice unless the sink stopped or the resized input would exceed `ctx.max_size`.
    #[inline]
    fn emit_splice_if_fits<S: RedQueenSink>(
        &mut self,
        ctx: &PassContext<'_>,
        sink: &mut S,
        range: Range<usize>,
        replacement: &[u8],
        state: &mut ScanState,
    ) -> Result<(), Error> {
        let removed = range.end - range.start;
        if !self.truncated
            && (ctx.orig.len() - removed).saturating_add(replacement.len()) <= ctx.max_size
        {
            let act = sink.emit_splice(range, replacement)?;
            self.record_action(act, replacement.len(), state);
        }
        Ok(())
    }

    #[inline]
    fn completed(self, min_len: usize) -> bool {
        !self.truncated && self.emitted_len >= min_len
    }

    #[inline]
    fn should_stop(self, cfg: RedQueenConfig, state: ScanState) -> bool {
        self.truncated || cfg.site_done(state.solved)
    }

    /// Commits completion to `state.found` and reports whether scanning should stop.
    #[inline]
    fn finish(self, min_len: usize, cfg: RedQueenConfig, state: &mut ScanState) -> bool {
        if self.completed(min_len) {
            state.found = true;
        }
        self.should_stop(cfg, *state)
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

/// Whether an anchored scan is a primary pass (stops only on sink budget exhaustion) or a
/// fallback pass (also stops early once `early_exit_on_find` records a find).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum ScanMode {
    Primary,
    Fallback,
}

/// Returns `true` when `bytes` consists solely of printable ASCII plus `\t`, `\n`, `\r`, or (when
/// `allow_utf8` is set) valid UTF-8 without control characters other than those whitespace bytes.
#[inline]
fn is_printable_text(bytes: &[u8], allow_utf8: bool) -> bool {
    if bytes
        .iter()
        .all(|&b| matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7e))
    {
        return true;
    }
    allow_utf8
        && core::str::from_utf8(bytes).is_ok_and(|s| {
            s.chars()
                .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
        })
}

/// Parameters describing an anchored scan over a bucket of indexed byte positions.
#[derive(Copy, Clone, Debug)]
struct AnchorScan<'a> {
    positions: &'a [u32],
    anchor_k: usize,
    min_width: usize,
    mode: ScanMode,
}

/// Scans indexed byte positions anchored at `scan.anchor_k`, enforcing bounds, `min_width` taint
/// coverage, and stop conditions before calling `visit(off, taint_len, state, sink)`.
#[inline]
fn scan_anchored_positions<S: RedQueenSink>(
    ctx: &PassContext<'_>,
    scan: AnchorScan<'_>,
    state: &mut ScanState,
    sink: &mut S,
    mut visit: impl FnMut(usize, usize, &mut ScanState, &mut S) -> Result<bool, Error>,
) -> Result<(), Error> {
    let mut ti = 0;
    for &pos_u32 in scan.positions {
        let stop = match scan.mode {
            ScanMode::Primary => sink.is_stopped(),
            ScanMode::Fallback => ctx.cfg.should_stop(sink, state.solved),
        };
        if stop {
            break;
        }
        let Some(off) = (pos_u32 as usize).checked_sub(scan.anchor_k) else {
            continue;
        };
        if off + scan.min_width > ctx.input_len {
            break;
        }
        let taint_len = taint_len_at(ctx.taint, &mut ti, off, ctx.input_len);
        if taint_len >= scan.min_width && !visit(off, taint_len, state, sink)? {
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
    dedup: &mut SeenCmps,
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
    dedup.reset();
    index.build(pass.orig_bytes, new_bytes, pass.cfg.enable_transform);
    let is_text = is_mostly_text(pass.orig_bytes);
    let mut ctx = PassContext {
        cfg: pass.cfg,
        orig: pass.orig_bytes,
        new: new_bytes,
        taint: pass.taint_meta.ranges(),
        input_len: index.indexed_len,
        max_size: pass.max_size,
        index,
    };

    for (w_idx, header, orig_row, new_row) in pass.cmp_meta.iter_paired_rows() {
        if sink.is_stopped() {
            break;
        }
        let hshape = (header.shape().value() + 1) as usize;
        let attr = CmpAttr::from_raw(header.attribute().value());
        match (orig_row, new_row) {
            (CmpRowRef::U16(o), CmpRowRef::U16(n)) => {
                process_int_row(&mut ctx, o, n, hshape, attr, dedup, sink)?;
            }
            (CmpRowRef::U32(o), CmpRowRef::U32(n)) => {
                process_int_row(&mut ctx, o, n, hshape, attr, dedup, sink)?;
            }
            (CmpRowRef::U64(o), CmpRowRef::U64(n)) => {
                process_int_row(&mut ctx, o, n, hshape, attr, dedup, sink)?;
            }
            (CmpRowRef::U128(o), CmpRowRef::U128(n)) => {
                process_int_row(&mut ctx, o, n, hshape, attr, dedup, sink)?;
            }
            (CmpRowRef::Bytes(o), CmpRowRef::Bytes(n)) => {
                let row = RtnRow {
                    cmp_meta: pass.cmp_meta,
                    map_idx: w_idx,
                    orig: o,
                    new: n,
                    hshape,
                    is_text,
                };
                process_rtn_row(&ctx, row, dedup, sink)?;
            }
            (o, n) => log::debug!("Skipping mismatched CmpRowRef variants: {o:?} vs {n:?}"),
        }
    }
    Ok(())
}

/// Marker type selecting colorized [`AflppCmpValuesMetadata`] solving in [`RedQueenStage`].
#[derive(Debug, Default, Copy, Clone)]
pub struct AflppRedQueenMode;

/// Streaming `RedQueen` [`Stage`] parameterized by comparison source mode `M`.
///
/// Evaluates overwrite candidates in place on an exact-size testcase clone (and exact-size clones
/// for splices) via [`Evaluator::evaluate_filtered`] instead of materializing a `Vec<I>` up front.
pub struct RedQueenStage<M, E, EM, I, S, Z> {
    debug_label: &'static str,
    name: Cow<'static, str>,
    pub(super) config: RedQueenConfig,
    max_count: Option<usize>,
    #[cfg(feature = "std")]
    max_duration: Option<Duration>,
    pub(super) dedup: SeenCmps,
    pub(super) orig_buf: Vec<u8>,
    pub(super) index: FirstByteIndex,
    phantom: PhantomData<(M, E, EM, I, S, Z)>,
}

/// Streaming AFL++ `RedQueen` [`Stage`] backed by [`AflppCmpValuesMetadata`] and [`TaintMetadata`].
pub type AflppRedQueenStage<E, EM, I, S, Z> = RedQueenStage<AflppRedQueenMode, E, EM, I, S, Z>;

impl<M, E, EM, I, S, Z> Debug for RedQueenStage<M, E, EM, I, S, Z> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct(self.debug_label);
        s.field("name", &self.name)
            .field("config", &self.config)
            .field("max_count", &self.max_count);
        #[cfg(feature = "std")]
        s.field("max_duration", &self.max_duration);
        s.finish_non_exhaustive()
    }
}

impl<E, EM, I, S, Z> Default for AflppRedQueenStage<E, EM, I, S, Z> {
    fn default() -> Self {
        Self::new()
    }
}

impl<M, E, EM, I, S, Z> Named for RedQueenStage<M, E, EM, I, S, Z> {
    fn name(&self) -> &Cow<'static, str> {
        &self.name
    }
}

impl<M, E, EM, I, S, Z> RedQueenStage<M, E, EM, I, S, Z> {
    pub(super) fn init(
        debug_label: &'static str,
        prefix: &'static str,
        counter: &StageIdCounter,
        transform: bool,
        arith: bool,
    ) -> Self {
        Self {
            debug_label,
            name: Cow::Owned(format!("{prefix}:{}", counter.next())),
            config: RedQueenConfig {
                enable_transform: transform,
                enable_arith: arith,
                early_exit_on_find: true,
            },
            max_count: None,
            #[cfg(feature = "std")]
            max_duration: None,
            dedup: SeenCmps::default(),
            orig_buf: Vec::new(),
            index: FirstByteIndex::default(),
            phantom: PhantomData,
        }
    }

    /// Sets an optional maximum number of candidate evaluations per testcase.
    #[must_use]
    pub fn with_max_count(mut self, max_count: Option<usize>) -> Self {
        self.max_count = max_count;
        self
    }

    /// Sets an optional wall-clock time budget per testcase (default: `None`).
    #[cfg(feature = "std")]
    #[must_use]
    pub fn with_max_duration(mut self, max_duration: Option<Duration>) -> Self {
        self.max_duration = max_duration;
        self
    }

    /// Controls whether finding new coverage/solutions short-circuits fallback passes on the same
    /// comparison entry (enabled by default).
    #[must_use]
    pub fn with_early_exit_on_find(mut self, enabled: bool) -> Self {
        self.config.early_exit_on_find = enabled;
        self
    }

    /// Sets a custom stage name.
    #[must_use]
    pub fn with_name(mut self, name: Cow<'static, str>) -> Self {
        self.name = name;
        self
    }

    pub(super) fn perform_pass<Meta>(
        &mut self,
        env: StageEnv<'_, E, EM, S, Z>,
        has_work: impl FnOnce(&S) -> bool,
        take_meta: impl FnOnce(&mut S) -> Meta,
        restore_meta: impl FnOnce(&mut S, Meta),
        run: impl FnOnce(
            RedQueenConfig,
            &[u8],
            usize,
            &Meta,
            &mut FirstByteIndex,
            &mut SeenCmps,
            &mut EvalSink<'_, E, EM, I, S, Z>,
        ) -> Result<(), Error>,
    ) -> Result<(), Error>
    where
        I: ResizableMutator<u8> + HasMutatorBytes + Clone,
        S: HasMetadata + HasMaxSize + HasCorpus<I> + HasCurrentTestcase<I>,
        Z: Evaluator<E, EM, I, S>,
    {
        let mut budget = Budget::new(self.max_count);
        #[cfg(feature = "std")]
        {
            budget = budget.with_max_duration(self.max_duration);
        }
        if budget.is_exhausted() || !has_work(env.state) {
            return Ok(());
        }
        let scratch = {
            let mut tc = env.state.current_testcase_mut()?;
            let input = tc.load_input(env.state.corpus())?;
            let bytes = input.mutator_bytes();
            if bytes.is_empty() {
                return Ok(());
            }
            self.orig_buf.clear();
            cap_retained_vec(&mut self.orig_buf, bytes.len(), MAX_RETAINED_SCRATCH_BYTES);
            self.orig_buf.extend_from_slice(bytes);
            input.clone()
        };
        let meta = take_meta(env.state);
        let max_size = env.state.max_size();
        let mut sink = EvalSink {
            env,
            orig: &self.orig_buf,
            scratch,
            budget,
        };
        let res = run(
            self.config,
            &self.orig_buf,
            max_size,
            &meta,
            &mut self.index,
            &mut self.dedup,
            &mut sink,
        );
        restore_meta(sink.env.state, meta);
        self.dedup.reset();
        res
    }
}

impl<E, EM, I, S, Z> AflppRedQueenStage<E, EM, I, S, Z> {
    /// Creates a new [`AflppRedQueenStage`] with transform and arithmetic passes disabled.
    #[must_use]
    pub fn new() -> Self {
        Self::with_cmplog_options(false, false)
    }

    /// Creates a new [`AflppRedQueenStage`] with the given transform and arithmetic options.
    #[must_use]
    pub fn with_cmplog_options(transform: bool, arith: bool) -> Self {
        Self::init(
            "AflppRedQueenStage",
            REDQUEEN_STAGE_NAME,
            &REDQUEEN_STAGE_ID,
            transform,
            arith,
        )
    }
}

pub(super) struct StageEnv<'a, E, EM, S, Z> {
    pub(super) fuzzer: &'a mut Z,
    pub(super) executor: &'a mut E,
    pub(super) state: &'a mut S,
    pub(super) manager: &'a mut EM,
}

pub(super) struct EvalSink<'a, E, EM, I, S, Z> {
    env: StageEnv<'a, E, EM, S, Z>,
    orig: &'a [u8],
    /// Exact-size clone (`capacity == len`) so `ASan` still catches small over-reads.
    scratch: I,
    budget: Budget,
}

impl<E, EM, I, S, Z> RedQueenSink for EvalSink<'_, E, EM, I, S, Z>
where
    I: ResizableMutator<u8> + HasMutatorBytes + Clone,
    S: HasMetadata,
    Z: Evaluator<E, EM, I, S>,
{
    #[inline]
    fn emit_overwrite(&mut self, offset: usize, patch: &[u8]) -> Result<CandidateAction, Error> {
        if !self.budget.take() {
            return Ok(CandidateAction::Stop);
        }
        let end = offset + patch.len();
        self.scratch.mutator_bytes_mut()[offset..end].copy_from_slice(patch);
        let res = self.env.fuzzer.evaluate_filtered(
            self.env.state,
            self.env.executor,
            self.env.manager,
            &self.scratch,
        );
        self.scratch.mutator_bytes_mut()[offset..end].copy_from_slice(&self.orig[offset..end]);
        Ok(res?.0.into())
    }

    #[inline]
    fn emit_splice(
        &mut self,
        range: Range<usize>,
        replacement: &[u8],
    ) -> Result<CandidateAction, Error> {
        if !self.budget.take() {
            return Ok(CandidateAction::Stop);
        }
        let spliced = self.scratch.clone_spliced(range, replacement);
        let res = self.env.fuzzer.evaluate_filtered(
            self.env.state,
            self.env.executor,
            self.env.manager,
            &spliced,
        )?;
        Ok(res.0.into())
    }

    #[inline]
    fn is_stopped(&mut self) -> bool {
        self.budget.is_exhausted()
    }

    fn add_autotoken(&mut self, token: &[u8]) {
        // Written straight to the state so a crashing target cannot lose the dictionary.
        self.env
            .state
            .metadata_or_insert_with(Tokens::new)
            .add_token(token);
    }
}

impl<E, EM, I, S, Z> Stage<E, EM, S, Z> for AflppRedQueenStage<E, EM, I, S, Z>
where
    S: HasMetadata + HasMaxSize + HasCorpus<I> + HasCurrentTestcase<I> + HasCurrentCorpusId,
    I: ResizableMutator<u8> + HasMutatorBytes + Clone,
    Z: Evaluator<E, EM, I, S>,
{
    fn perform(
        &mut self,
        fuzzer: &mut Z,
        executor: &mut E,
        state: &mut S,
        manager: &mut EM,
    ) -> Result<(), Error> {
        self.perform_pass(
            StageEnv {
                fuzzer,
                executor,
                state,
                manager,
            },
            |s| {
                let meta = s.metadata_map();
                meta.get::<TaintMetadata>()
                    .is_some_and(|m| !m.input_vec().is_empty())
                    && meta
                        .get::<AflppCmpValuesMetadata>()
                        .is_some_and(|m| !m.headers().is_empty())
            },
            |s| {
                (
                    core::mem::take(s.metadata_mut::<AflppCmpValuesMetadata>().unwrap()),
                    core::mem::replace(
                        s.metadata_mut::<TaintMetadata>().unwrap(),
                        TaintMetadata::new(Vec::new(), Vec::new()),
                    ),
                )
            },
            |s, (cmp_meta, taint_meta)| {
                if let Some(slot) = s.metadata_map_mut().get_mut::<AflppCmpValuesMetadata>() {
                    *slot = cmp_meta;
                }
                if let Some(slot) = s.metadata_map_mut().get_mut::<TaintMetadata>() {
                    *slot = taint_meta;
                }
            },
            |cfg, orig_bytes, max_size, (cmp_meta, taint_meta), index, dedup, sink| {
                run_redqueen_pass(
                    &RedQueenPass {
                        cfg,
                        cmp_meta,
                        taint_meta,
                        orig_bytes,
                        max_size,
                    },
                    index,
                    dedup,
                    sink,
                )
            },
        )
    }
}

impl<M, E, EM, I, S, Z> Restartable<S> for RedQueenStage<M, E, EM, I, S, Z>
where
    S: HasMetadata + HasNamedMetadata + HasCurrentCorpusId,
{
    #[inline]
    fn should_restart(&mut self, state: &mut S) -> Result<bool, Error> {
        RetryCountRestartHelper::should_restart(state, &self.name, 3)
    }

    #[inline]
    fn clear_progress(&mut self, state: &mut S) -> Result<(), Error> {
        RetryCountRestartHelper::clear_progress(state, &self.name)
    }
}
