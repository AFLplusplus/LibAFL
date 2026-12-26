//! Streaming AFL++ `RedQueen` stage and shared comparison-solving engine.
//!
//! [`AflppRedQueenStage`] evaluates candidates in-place on a single reused scratch buffer via
//! [`Evaluator::evaluate_filtered`] instead of materializing a `Vec<I>` of full input clones up
//! front, and uses feedback from each evaluation to short-circuit redundant fallback passes.

mod index;
mod int;
mod rtn;
#[cfg(test)]
mod tests;

use alloc::{
    borrow::{Cow, ToOwned},
    string::ToString,
    vec::Vec,
};
use core::{
    fmt::{self, Debug},
    marker::PhantomData,
    ops::Range,
};

pub(crate) use index::FirstByteIndex;
use index::cap_retained_vec;
use int::{CmpAttr, process_int_row};
use libafl_bolts::Named;
use rtn::process_rtn_row;

use crate::{
    Error, HasMetadata, HasNamedMetadata,
    corpus::HasCurrentCorpusId,
    fuzzer::{Evaluator, ExecuteInputResult},
    inputs::{HasMutatorBytes, ResizableMutator},
    mutators::token_mutations::{TextType, Tokens, check_if_text},
    observers::cmp::{AflppCmpValuesMetadata, CmpRowRef},
    stages::{Restartable, RetryCountRestartHelper, Stage, StageIdCounter, TaintMetadata},
    state::{HasCorpus, HasCurrentTestcase, HasMaxSize},
};

/// Maximum bytes retained in [`AflppRedQueenStage`] scratch buffers across smaller inputs (256 KiB).
const MAX_RETAINED_SCRATCH_BYTES: usize = 256 * 1024;

/// Default stage name prefix for [`AflppRedQueenStage`].
pub const REDQUEEN_STAGE_NAME: &str = "redqueen";
static REDQUEEN_STAGE_ID: StageIdCounter = StageIdCounter::new();

/// Number of candidates a sink may still emit (`None` for unlimited).
#[derive(Debug, Copy, Clone)]
pub(crate) struct Budget(pub(crate) Option<usize>);

impl Budget {
    /// Takes one candidate from the budget, or returns `false` if none is left.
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
    /// Continue generating candidates.
    Continue,
    /// Candidate triggered new coverage or a solution (`its_fuzz()` hit).
    FoundInteresting,
    /// Global candidate budget exhausted; stop the entire `RedQueen` pass.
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
    /// Emit an in-place overwrite `orig[offset..offset + patch.len()] = patch`.
    fn emit_overwrite(&mut self, offset: usize, patch: &[u8]) -> Result<CandidateAction, Error>;

    /// Emit a length-changing splice replacing `orig[range]` with `replacement`.
    fn emit_splice(
        &mut self,
        range: Range<usize>,
        replacement: &[u8],
    ) -> Result<CandidateAction, Error>;

    /// Returns `true` when the global emission budget is exhausted.
    fn is_stopped(&self) -> bool;

    /// Record a comparison operand as a dictionary token.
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
    /// Some replacement completed at an offset without `max_count` truncation, so the operands
    /// need not become autotokens.
    found: bool,
    /// Some candidate was interesting.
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
        match act {
            CandidateAction::FoundInteresting => {
                self.emitted_len = self.emitted_len.max(len);
                state.solved = true;
            }
            CandidateAction::Continue => {
                self.emitted_len = self.emitted_len.max(len);
            }
            CandidateAction::Stop => {
                self.truncated = true;
            }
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
        if sink.is_stopped() {
            self.truncated = true;
            return Ok(());
        }
        let act = sink.emit_overwrite(offset, patch)?;
        self.record_action(act, patch.len(), state);
        Ok(())
    }

    #[inline]
    fn emit_splice<S: RedQueenSink>(
        &mut self,
        sink: &mut S,
        range: Range<usize>,
        replacement: &[u8],
        state: &mut ScanState,
    ) -> Result<(), Error> {
        if sink.is_stopped() {
            self.truncated = true;
            return Ok(());
        }
        let act = sink.emit_splice(range, replacement)?;
        self.record_action(act, replacement.len(), state);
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

/// Parameters for executing a full `RedQueen` pass over a testcase.
pub(crate) struct RedQueenPass<'a> {
    pub(crate) cfg: RedQueenConfig,
    pub(crate) text_type: TextType,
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
    if pass.orig_bytes.is_empty() || pass.cmp_meta.headers().is_empty() || sink.is_stopped() {
        return Ok(());
    }
    let new_bytes = pass.taint_meta.input_vec();
    index.build(pass.orig_bytes, new_bytes, pass.cfg.enable_transform);
    let is_ascii_or_utf8 = pass.text_type.is_ascii_or_utf8();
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
                process_rtn_row(&ctx, o, n, hshape, is_ascii_or_utf8, sink)?;
            }
            (CmpRowRef::U8(_), CmpRowRef::U8(_)) => {}
            (orig_r, new_r) => {
                log::debug!("Skipping mismatched CmpRowRef variants: {orig_r:?} vs {new_r:?}");
            }
        }
    }

    Ok(())
}

/// Streaming AFL++ `RedQueen` [`Stage`].
///
/// Unlike `MultiMutationalStage<AflppRedQueen>`, this stage never allocates a `Vec<I>` of cloned
/// inputs: it patches and restores a single reused scratch buffer in place, evaluates each
/// candidate immediately via [`Evaluator::evaluate_filtered`], and short-circuits redundant
/// fallback passes when a candidate yields new coverage or a solution.
pub struct AflppRedQueenStage<E, EM, I, S, Z> {
    name: Cow<'static, str>,
    config: RedQueenConfig,
    max_count: Option<usize>,
    orig_buf: Vec<u8>,
    scratch: Option<I>,
    scratch_oversized: bool,
    splice_scratch: Option<I>,
    splice_oversized: bool,
    index: FirstByteIndex,
    phantom: PhantomData<(E, EM, S, Z)>,
}

impl<E, EM, I, S, Z> Debug for AflppRedQueenStage<E, EM, I, S, Z> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AflppRedQueenStage")
            .field("name", &self.name)
            .field("config", &self.config)
            .field("max_count", &self.max_count)
            .finish_non_exhaustive()
    }
}

impl<E, EM, I, S, Z> Default for AflppRedQueenStage<E, EM, I, S, Z> {
    fn default() -> Self {
        Self::new()
    }
}

impl<E, EM, I, S, Z> Named for AflppRedQueenStage<E, EM, I, S, Z> {
    fn name(&self) -> &Cow<'static, str> {
        &self.name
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
        let stage_id = REDQUEEN_STAGE_ID.next();
        Self {
            name: Cow::Owned(REDQUEEN_STAGE_NAME.to_owned() + ":" + stage_id.to_string().as_str()),
            config: RedQueenConfig {
                enable_transform: transform,
                enable_arith: arith,
                early_exit_on_find: true,
            },
            max_count: None,
            orig_buf: Vec::new(),
            scratch: None,
            scratch_oversized: false,
            splice_scratch: None,
            splice_oversized: false,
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
}

struct EvalSink<'a, E, EM, I, S, Z> {
    fuzzer: &'a mut Z,
    executor: &'a mut E,
    state: &'a mut S,
    manager: &'a mut EM,
    orig: &'a [u8],
    scratch: &'a mut I,
    splice_scratch: &'a mut Option<I>,
    splice_oversized: &'a mut bool,
    splice_synced: bool,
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
        let eval_res =
            self.fuzzer
                .evaluate_filtered(self.state, self.executor, self.manager, self.scratch);
        // Always restore the modified window even if evaluation returns an error.
        self.scratch.mutator_bytes_mut()[offset..end].copy_from_slice(&self.orig[offset..end]);
        let (exec_res, _) = eval_res?;
        Ok(exec_res.into())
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
        // Lazily synchronize `splice_scratch` from `scratch` (which always holds the current
        // unmodified testcase) so non-byte fields of custom inputs stay up to date without
        // cloning on testcases that never splice.
        if !self.splice_synced {
            match self.splice_scratch {
                Some(s) => s.clone_from(self.scratch),
                None => *self.splice_scratch = Some(self.scratch.clone()),
            }
            self.splice_synced = true;
            *self.splice_oversized |= self.orig.len() > MAX_RETAINED_SCRATCH_BYTES;
        }
        let sp = self.splice_scratch.as_mut().unwrap();
        let new_len = (self.orig.len() - range.len()).saturating_add(replacement.len());
        *self.splice_oversized |= new_len > MAX_RETAINED_SCRATCH_BYTES;
        sp.resize(new_len, 0);
        let dst = sp.mutator_bytes_mut();
        dst[..range.start].copy_from_slice(&self.orig[..range.start]);
        let mid = range.start + replacement.len();
        dst[range.start..mid].copy_from_slice(replacement);
        dst[mid..].copy_from_slice(&self.orig[range.end..]);

        let (exec_res, _) =
            self.fuzzer
                .evaluate_filtered(self.state, self.executor, self.manager, sp)?;
        Ok(exec_res.into())
    }

    #[inline]
    fn is_stopped(&self) -> bool {
        self.budget.is_exhausted()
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
        if self.max_count == Some(0)
            || !state.has_metadata::<TaintMetadata>()
            || state
                .metadata_map()
                .get::<AflppCmpValuesMetadata>()
                .is_none_or(|m| m.headers().is_empty())
        {
            return Ok(());
        }

        let _ = state.current_corpus_id()?.ok_or_else(|| {
            Error::key_not_found(
                "No corpus-id is currently being fuzzed, but called AflppRedQueenStage::perform().",
            )
        })?;

        // Snapshot the current testcase bytes and sync the reusable scratch input once.
        {
            let mut tc = state.current_testcase_mut()?;
            let input = tc.load_input(state.corpus())?;
            let bytes = input.mutator_bytes();
            if bytes.is_empty() {
                return Ok(());
            }
            self.orig_buf.clear();
            cap_retained_vec(&mut self.orig_buf, bytes.len(), MAX_RETAINED_SCRATCH_BYTES);
            self.orig_buf.extend_from_slice(bytes);
            if self.scratch_oversized && bytes.len() <= MAX_RETAINED_SCRATCH_BYTES {
                self.scratch = Some(input.clone());
                self.scratch_oversized = false;
            } else {
                match &mut self.scratch {
                    Some(s) => s.clone_from(input),
                    None => self.scratch = Some(input.clone()),
                }
                self.scratch_oversized |= bytes.len() > MAX_RETAINED_SCRATCH_BYTES;
            }
            if self.splice_oversized && bytes.len() <= MAX_RETAINED_SCRATCH_BYTES {
                self.splice_scratch = None;
                self.splice_oversized = false;
            }
        }

        let text_type = check_if_text(&self.orig_buf, self.orig_buf.len());

        // Move comparison and taint metadata out with O(1) `mem::take` (zero heap copy) so
        // `fuzzer.evaluate_filtered(state, ...)` can borrow `state` mutably during candidate eval.
        let cmp_meta = core::mem::take(
            state
                .metadata_map_mut()
                .get_mut::<AflppCmpValuesMetadata>()
                .unwrap(),
        );
        let taint_meta =
            core::mem::take(state.metadata_map_mut().get_mut::<TaintMetadata>().unwrap());
        let max_size = state.max_size();
        let scratch = self.scratch.as_mut().unwrap();

        let pass_res = {
            let mut sink = EvalSink {
                fuzzer,
                executor,
                state,
                manager,
                orig: &self.orig_buf,
                scratch,
                splice_scratch: &mut self.splice_scratch,
                splice_oversized: &mut self.splice_oversized,
                splice_synced: false,
                budget: Budget(self.max_count),
            };
            run_redqueen_pass(
                &RedQueenPass {
                    cfg: self.config,
                    text_type,
                    cmp_meta: &cmp_meta,
                    taint_meta: &taint_meta,
                    orig_bytes: &self.orig_buf,
                    max_size,
                },
                &mut self.index,
                &mut sink,
            )
        };

        // Always restore metadata before propagating any error.
        if let Some(slot) = state.metadata_map_mut().get_mut::<AflppCmpValuesMetadata>() {
            *slot = cmp_meta;
        }
        if let Some(slot) = state.metadata_map_mut().get_mut::<TaintMetadata>() {
            *slot = taint_meta;
        }
        pass_res
    }
}

impl<E, EM, I, S, Z> Restartable<S> for AflppRedQueenStage<E, EM, I, S, Z>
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
