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
use core::{cell::Cell, time::Duration};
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
    mutators::token_mutations::{Tokens, check_if_text},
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

/// Poll the monotonic clock at most once per 256 inner-loop checks to avoid a `clock_gettime`
/// storm while scanning non-matching comparisons.
#[cfg(feature = "std")]
const BUDGET_TIME_CHECK_MASK: u32 = 0xff;

/// Candidate count and optional monotonic wall-clock deadline for a `RedQueen` pass.
#[derive(Debug, Clone)]
pub(crate) struct Budget {
    remaining: Option<usize>,
    #[cfg(feature = "std")]
    deadline: Option<Instant>,
    #[cfg(feature = "std")]
    timed_out: Cell<bool>,
    #[cfg(feature = "std")]
    polls: Cell<u32>,
}

impl Budget {
    #[inline]
    pub(crate) const fn new(remaining: Option<usize>) -> Self {
        Self {
            remaining,
            #[cfg(feature = "std")]
            deadline: None,
            #[cfg(feature = "std")]
            timed_out: Cell::new(false),
            #[cfg(feature = "std")]
            polls: Cell::new(0),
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
    fn check_deadline_now(&self) -> bool {
        if self.timed_out.get() {
            return true;
        }
        if self.deadline.is_some_and(|d| Instant::now() >= d) {
            self.timed_out.set(true);
            return true;
        }
        false
    }

    #[inline]
    pub(crate) fn take(&mut self) -> bool {
        #[cfg(feature = "std")]
        if self.check_deadline_now() {
            return false;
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

    /// Exact exhaustion check for pass entry and outer row boundaries.
    #[inline]
    pub(crate) fn is_exhausted_now(&self) -> bool {
        #[cfg(feature = "std")]
        if self.check_deadline_now() {
            return true;
        }
        self.remaining == Some(0)
    }

    /// Amortized exhaustion check for hot inner loops: reads the clock every 256 polls and stays
    /// latched once expired.
    #[inline]
    pub(crate) fn is_exhausted(&self) -> bool {
        #[cfg(feature = "std")]
        if self.deadline.is_some() {
            if self.timed_out.get() {
                return true;
            }
            let polls = self.polls.get();
            self.polls.set(polls.wrapping_add(1));
            if (polls & BUDGET_TIME_CHECK_MASK) == 0 && self.check_deadline_now() {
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
    fn is_stopped(&self) -> bool;
    /// Exact stop check for pass entry and outer comparison-site boundaries.
    #[inline]
    fn is_stopped_at_row(&self) -> bool {
        self.is_stopped()
    }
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
    fn should_stop(self, sink: &impl RedQueenSink, site_solved: bool) -> bool {
        sink.is_stopped() || self.site_done(site_solved)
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

    /// Emits an in-place overwrite unless stopped or `patch` is already identical to `ctx.orig`.
    #[inline]
    fn emit_overwrite_if_changed<S: RedQueenSink>(
        &mut self,
        ctx: &PassContext<'_>,
        sink: &mut S,
        offset: usize,
        patch: &[u8],
        state: &mut ScanState,
    ) -> Result<(), Error> {
        if !self.should_stop(ctx.cfg, *state) && ctx.orig[offset..offset + patch.len()] != *patch {
            self.emit_overwrite(sink, offset, patch, state)?;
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
        state: &mut ScanState,
    ) -> Result<(), Error> {
        let removed = range.end - range.start;
        if !self.should_stop(ctx.cfg, *state)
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

/// Scans indexed byte positions anchored at `anchor_k`, enforcing bounds, `min_width` taint
/// coverage, and stop conditions before calling `visit(off, taint_len, state, sink)`.
#[inline]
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
        if ctx.cfg.should_stop(sink, state.solved) {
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
    dedup: &mut SeenCmps,
    sink: &mut S,
) -> Result<(), Error> {
    let new_bytes = pass.taint_meta.input_vec();
    if pass.orig_bytes.is_empty()
        || new_bytes.is_empty()
        || pass.cmp_meta.headers().is_empty()
        || sink.is_stopped_at_row()
    {
        return Ok(());
    }
    dedup.reset();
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

    for (w_idx, header, orig_row, new_row) in pass.cmp_meta.iter_paired_rows() {
        if sink.is_stopped_at_row() {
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
                process_rtn_row(
                    &ctx,
                    RtnRow {
                        cmp_meta: pass.cmp_meta,
                        map_idx: w_idx,
                        orig: o,
                        new: n,
                        hshape,
                        is_ascii_or_utf8: is_text,
                    },
                    dedup,
                    sink,
                )?;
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
/// Unlike `MultiMutationalStage<AflppRedQueen>`, this stage never allocates a `Vec<I>` of cloned
/// inputs: it patches and restores an exact-size testcase clone in place for overwrites, evaluates
/// each candidate immediately via [`Evaluator::evaluate_filtered`], and short-circuits redundant
/// fallback passes when a candidate yields new coverage or a solution.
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
        let stage_id = counter.next();
        Self {
            debug_label,
            name: Cow::Owned(format!("{prefix}:{stage_id}")),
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

    /// Runs a streaming pass after checking budgets, work availability, and loading an exact-size
    /// testcase clone (`capacity == len` so `ASan` still catches small over-reads).
    pub(super) fn perform_pass(
        &mut self,
        state: &mut S,
        has_work: impl FnOnce(&S) -> bool,
        run: impl FnOnce(&mut Self, &mut S, I, Budget) -> Result<(), Error>,
    ) -> Result<(), Error>
    where
        I: HasMutatorBytes + Clone,
        S: HasCorpus<I> + HasCurrentTestcase<I>,
    {
        let budget = Budget::new(self.max_count);
        #[cfg(feature = "std")]
        let budget = budget.with_max_duration(self.max_duration);
        if budget.is_exhausted_now() || !has_work(state) {
            return Ok(());
        }
        let scratch = {
            let mut tc = state.current_testcase_mut()?;
            let input = tc.load_input(state.corpus())?;
            let bytes = input.mutator_bytes();
            if bytes.is_empty() {
                return Ok(());
            }
            self.orig_buf.clear();
            cap_retained_vec(&mut self.orig_buf, bytes.len(), MAX_RETAINED_SCRATCH_BYTES);
            self.orig_buf.extend_from_slice(bytes);
            input.clone()
        };
        let res = run(self, state, scratch, budget);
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

pub(super) struct EvalSink<'a, E, EM, I, S, Z> {
    pub(super) fuzzer: &'a mut Z,
    pub(super) executor: &'a mut E,
    pub(super) state: &'a mut S,
    pub(super) manager: &'a mut EM,
    pub(super) orig: &'a [u8],
    /// Exact-size clone of the active testcase (`capacity == len`) so `ASan` still sees over-reads.
    pub(super) scratch: I,
    pub(super) budget: Budget,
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
        let eval_res =
            self.fuzzer
                .evaluate_filtered(self.state, self.executor, self.manager, &self.scratch);
        self.scratch.mutator_bytes_mut()[offset..end].copy_from_slice(&self.orig[offset..end]);
        Ok(eval_res?.0.into())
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
        let mut spliced = self.scratch.clone();
        spliced.splice(range, replacement.iter().copied());
        // Clone once more to drop any spare capacity left by `splice`.
        let spliced = spliced.clone();
        Ok(self
            .fuzzer
            .evaluate_filtered(self.state, self.executor, self.manager, &spliced)?
            .0
            .into())
    }

    #[inline]
    fn is_stopped(&self) -> bool {
        self.budget.is_exhausted()
    }

    #[inline]
    fn is_stopped_at_row(&self) -> bool {
        self.budget.is_exhausted_now()
    }

    fn add_autotoken(&mut self, token: &[u8]) {
        // Written straight to the state so a crashing target cannot lose the dictionary.
        self.state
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
            state,
            |s| {
                s.metadata_map()
                    .get::<TaintMetadata>()
                    .is_some_and(|m| !m.input_vec().is_empty())
                    && s.metadata_map()
                        .get::<AflppCmpValuesMetadata>()
                        .is_some_and(|m| !m.headers().is_empty())
            },
            |stage, state, scratch, budget| {
                // Move metadata out in O(1) so `evaluate_filtered(state, ...)` can borrow `state`
                // mutably.
                let cmp_meta = core::mem::take(
                    state
                        .metadata_map_mut()
                        .get_mut::<AflppCmpValuesMetadata>()
                        .unwrap(),
                );
                let taint_meta =
                    core::mem::take(state.metadata_map_mut().get_mut::<TaintMetadata>().unwrap());
                let max_size = state.max_size();
                let mut sink = EvalSink {
                    fuzzer,
                    executor,
                    state,
                    manager,
                    orig: &stage.orig_buf,
                    scratch,
                    budget,
                };
                let pass_res = run_redqueen_pass(
                    &RedQueenPass {
                        cfg: stage.config,
                        cmp_meta: &cmp_meta,
                        taint_meta: &taint_meta,
                        orig_bytes: &stage.orig_buf,
                        max_size,
                    },
                    &mut stage.index,
                    &mut stage.dedup,
                    &mut sink,
                );
                if let Some(slot) = state.metadata_map_mut().get_mut::<AflppCmpValuesMetadata>() {
                    *slot = cmp_meta;
                }
                if let Some(slot) = state.metadata_map_mut().get_mut::<TaintMetadata>() {
                    *slot = taint_meta;
                }
                pass_res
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
