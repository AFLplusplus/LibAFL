//! Deterministic indexed `RedQueen` solving directly over standard [`CmpValuesMetadata`]
//! (no `ColorizationStage` or dual-run `AflppCmpLogObserver` required).

use core::hash::Hash;

use hashbrown::HashMap;

use super::{
    EvalSink, PassContext, RedQueenSink, RedQueenStage, ScanState, SeenCmps,
    dedup::{UntaintedInt64, UntaintedInt128, UntaintedOutcome},
    int::{IntSide, RedQueenInt, scan_int_ascii_side, scan_int_side_direct},
    rtn::{scan_rtn_cmp_indexed, try_add_autotokens, try_add_rtn_autotoken},
};
use crate::{
    Error, HasMetadata,
    corpus::HasCurrentCorpusId,
    fuzzer::Evaluator,
    inputs::{HasMutatorBytes, ResizableMutator},
    mutators::token_mutations::check_if_text,
    observers::cmp::CmpValuesMetadata,
    stages::{Stage, StageIdCounter},
    state::{HasCorpus, HasCurrentTestcase, HasMaxSize},
};

/// Default stage name prefix for [`CmpValuesRedQueenStage`].
pub const CMP_VALUES_REDQUEEN_STAGE_NAME: &str = "cmp_values_redqueen";
static CMP_VALUES_REDQUEEN_STAGE_ID: StageIdCounter = StageIdCounter::new();

/// Marker type selecting standard [`CmpValuesMetadata`] solving in [`RedQueenStage`].
#[derive(Debug, Default, Copy, Clone)]
pub struct CmpValuesRedQueenMode;

/// Streaming deterministic `RedQueen` [`Stage`] over standard [`CmpValuesMetadata`].
///
/// Gives in-process `CmpLogObserver`, QEMU, and Frida fuzzers indexed BE/LE integer solving,
/// arithmetic `±1` boundary steps, ASCII-integer replacement, and full-replacement-first routine
/// (`memcmp`/`strcmp`) solving without requiring `ColorizationStage` or dual-run tracing.
///
/// Without colorization, comparisons against common values such as `0` can match many offsets; on
/// large or slow targets, set [`RedQueenStage::with_max_count`] and/or a duration budget. Like
/// [`super::AflppRedQueenStage`], 8-bit comparisons are skipped, so pair this stage with
/// `I2SRandReplace` and havoc rather than replacing them on byte-oriented parsers.
pub type CmpValuesRedQueenStage<E, EM, I, S, Z> =
    RedQueenStage<CmpValuesRedQueenMode, E, EM, I, S, Z>;

impl<E, EM, I, S, Z> Default for CmpValuesRedQueenStage<E, EM, I, S, Z> {
    fn default() -> Self {
        Self::new()
    }
}

impl<E, EM, I, S, Z> CmpValuesRedQueenStage<E, EM, I, S, Z> {
    /// Creates a new [`CmpValuesRedQueenStage`] with transform and arithmetic passes disabled.
    #[must_use]
    pub fn new() -> Self {
        Self::with_options(false, false)
    }

    /// Creates a new [`CmpValuesRedQueenStage`] with the given transform (ASCII int, case, hex)
    /// and arithmetic (`±1`) options.
    #[must_use]
    pub fn with_options(transform: bool, arith: bool) -> Self {
        Self::init(
            "CmpValuesRedQueenStage",
            CMP_VALUES_REDQUEEN_STAGE_NAME,
            &CMP_VALUES_REDQUEEN_STAGE_ID,
            transform,
            arith,
        )
    }
}

fn scan_untainted_int_side<T: RedQueenInt, S: RedQueenSink>(
    ctx: &PassContext<'_>,
    pat: T,
    rep: T,
    state: &mut ScanState,
    sink: &mut S,
) -> Result<(), Error> {
    let w = T::WIDTH;
    let arith = if ctx.cfg.enable_arith && T::ALLOW_ARITH {
        [
            Some(rep.wrapping_add(T::ONE)).filter(|&r| r != pat),
            Some(rep.wrapping_sub(T::ONE)).filter(|&r| r != pat),
        ]
    } else {
        [None, None]
    };
    let side = IntSide::untainted(pat, rep);
    if ctx.input_len >= w {
        scan_int_side_direct(ctx, side, arith, w, state, sink)?;
    }
    if ctx.cfg.enable_transform
        && !ctx.index.ascii_ints.is_empty()
        && T::ZERO.as_u64().is_some()
        && !ctx.cfg.should_stop(sink, state.solved)
    {
        scan_int_ascii_side(ctx, side, arith, w, state, sink)?;
    }
    Ok(())
}

#[inline]
fn try_add_const_int_autotoken<T: RedQueenInt>(sink: &mut impl RedQueenSink, val: T) {
    let bytes = val.to_le_bytes();
    let slice = bytes.as_ref();
    if check_if_text(slice, slice.len()).size() == slice.len() {
        try_add_autotokens(&mut |t| sink.add_autotoken(t), slice, slice.len());
    }
}

fn process_untainted_ints<T, K, S>(
    ctx: &PassContext<'_>,
    entries: &[(T, T, bool)],
    seen: &mut HashMap<K, UntaintedOutcome>,
    make_key: impl Fn(T, T) -> K,
    sink: &mut S,
) -> Result<(), Error>
where
    T: RedQueenInt,
    K: Copy + Eq + Hash,
    S: RedQueenSink,
{
    for &(v0, v1, v0_is_const) in entries {
        if sink.is_stopped_at_row() {
            break;
        }
        if v0 == v1 {
            continue;
        }
        let mut solved = false;
        if !v0_is_const {
            let key = make_key(v0, v1);
            if !seen.contains_key(&key) {
                let mut side_state = ScanState::default();
                scan_untainted_int_side(ctx, v0, v1, &mut side_state, sink)?;
                let outcome = if side_state.found {
                    UntaintedOutcome::Matched
                } else {
                    UntaintedOutcome::Unmatched
                };
                seen.insert(key, outcome);
                solved |= side_state.solved;
            }
        }
        if ctx.cfg.should_stop(sink, solved) {
            continue;
        }
        let key = make_key(v1, v0);
        match seen.get_mut(&key) {
            None => {
                let mut side_state = ScanState::default();
                scan_untainted_int_side(ctx, v1, v0, &mut side_state, sink)?;
                let outcome = if side_state.found {
                    UntaintedOutcome::Matched
                } else if T::ADD_AUTOTOKENS && v0_is_const {
                    try_add_const_int_autotoken(sink, v0);
                    UntaintedOutcome::UnmatchedTokenized
                } else {
                    UntaintedOutcome::Unmatched
                };
                seen.insert(key, outcome);
            }
            Some(outcome)
                if *outcome == UntaintedOutcome::Unmatched && T::ADD_AUTOTOKENS && v0_is_const =>
            {
                // A prior `(v0, v1, false)` scanned `(v1, v0)` without matching; still emit `v0`'s
                // const ASCII autotoken now that `v0_is_const` is true.
                try_add_const_int_autotoken(sink, v0);
                *outcome = UntaintedOutcome::UnmatchedTokenized;
            }
            Some(_) => {}
        }
    }
    Ok(())
}

fn process_u64_bucket<T: RedQueenInt + Into<u64>, S: RedQueenSink>(
    ctx: &PassContext<'_>,
    entries: &[(T, T, bool)],
    seen: &mut SeenCmps,
    sink: &mut S,
) -> Result<(), Error> {
    if entries.is_empty() {
        return Ok(());
    }
    let key = |pat: T, rep: T| UntaintedInt64 {
        pat: pat.into(),
        rep: rep.into(),
    };
    process_untainted_ints(ctx, entries, &mut seen.untainted64, key, sink)?;
    seen.clear_untainted64();
    Ok(())
}

fn run_cmp_values_pass<S: RedQueenSink>(
    ctx: &PassContext<'_>,
    cmp_meta: &CmpValuesMetadata,
    seen: &mut SeenCmps,
    is_text: bool,
    sink: &mut S,
) -> Result<(), Error> {
    process_u64_bucket(ctx, cmp_meta.u16s(), seen, sink)?;
    process_u64_bucket(ctx, cmp_meta.u32s(), seen, sink)?;
    process_u64_bucket(ctx, cmp_meta.u64s(), seen, sink)?;
    if !cmp_meta.u128s().is_empty() {
        let key = |pat, rep| UntaintedInt128 { pat, rep };
        process_untainted_ints(ctx, cmp_meta.u128s(), &mut seen.untainted128, key, sink)?;
    }

    let bytes_row = cmp_meta.bytes_row();
    for (i, (v0, v1)) in bytes_row.iter().enumerate() {
        if sink.is_stopped_at_row() {
            break;
        }
        if v0 == v1 || !seen.insert_uncolorized_bytes(bytes_row, i, [v0, v1]) {
            continue;
        }
        let hshape = v0.len().max(v1.len());
        // Require at least 2 matched bytes (unless the pattern is 1 byte) to prevent uncolorized
        // 1-byte coincidences from flooding large inputs.
        if !scan_rtn_cmp_indexed(ctx, [v0, v1], [v0, v1], hshape, 2, sink)? {
            // Restrict uncolorized Bytes autotokens to printable text (`require_text = true`) so
            // binary input slices are not added to the dictionary.
            for tok in [v0, v1] {
                try_add_rtn_autotoken(sink, tok, is_text, true);
            }
        }
    }
    Ok(())
}

impl<E, EM, I, S, Z> Stage<E, EM, S, Z> for CmpValuesRedQueenStage<E, EM, I, S, Z>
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
        let has_ints = |m: &CmpValuesMetadata| {
            !m.u16s().is_empty()
                || !m.u32s().is_empty()
                || !m.u64s().is_empty()
                || !m.u128s().is_empty()
        };
        self.perform_pass(
            state,
            |s| {
                s.metadata_map()
                    .get::<CmpValuesMetadata>()
                    .is_some_and(|m| has_ints(m) || !m.bytes_row().is_empty())
            },
            |stage, state, scratch, budget| {
                let cmp_meta = core::mem::take(
                    state
                        .metadata_map_mut()
                        .get_mut::<CmpValuesMetadata>()
                        .unwrap(),
                );
                let max_size = state.max_size();
                stage.index.build_untainted(
                    &stage.orig_buf,
                    stage.config.enable_transform && has_ints(&cmp_meta),
                );
                let is_text = !cmp_meta.bytes_row().is_empty()
                    && check_if_text(&stage.orig_buf, stage.orig_buf.len()).is_ascii_or_utf8();
                stage.dedup.reset();

                let mut sink = EvalSink {
                    fuzzer,
                    executor,
                    state,
                    manager,
                    orig: &stage.orig_buf,
                    scratch,
                    budget,
                };
                let ctx = PassContext {
                    cfg: stage.config,
                    orig: &stage.orig_buf,
                    new: &stage.orig_buf,
                    taint: &[],
                    input_len: stage.index.indexed_len,
                    max_size,
                    index: &mut stage.index,
                };
                let pass_res =
                    run_cmp_values_pass(&ctx, &cmp_meta, &mut stage.dedup, is_text, &mut sink);
                if let Some(slot) = state.metadata_map_mut().get_mut::<CmpValuesMetadata>() {
                    *slot = cmp_meta;
                }
                pass_res
            },
        )
    }
}
