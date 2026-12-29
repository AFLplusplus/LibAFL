//! Deterministic indexed `RedQueen` solving directly over standard [`CmpValuesMetadata`].

use core::hash::Hash;

use hashbrown::HashMap;

use super::{
    PassContext, RedQueenSink, RedQueenStage, ScanState, SeenCmps, StageEnv,
    dedup::{UntaintedInt, UntaintedOutcome},
    int::{IntSide, RedQueenInt, scan_int_ascii_side, scan_int_side_direct, try_add_int_autotoken},
    rtn::{scan_rtn_cmp_indexed, try_add_rtn_autotoken},
};
use crate::{
    Error, HasMetadata,
    corpus::HasCurrentCorpusId,
    fuzzer::Evaluator,
    inputs::{HasMutatorBytes, ResizableMutator},
    mutators::token_mutations::is_mostly_text,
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
/// Supports in-process `CmpLogObserver`, QEMU, and Frida fuzzers without requiring
/// `ColorizationStage` or dual-run tracing. Like [`super::AflppRedQueenStage`], 8-bit comparisons
/// are skipped, so pair this stage with `I2SRandReplace` and havoc; on large or slow targets, set
/// [`RedQueenStage::with_max_execs`] or a duration budget.
pub type CmpValuesRedQueenStage<E, EM, I, S, Z> =
    RedQueenStage<E, EM, I, CmpValuesRedQueenMode, S, Z>;

impl<E, EM, I, S, Z> Default for CmpValuesRedQueenStage<E, EM, I, S, Z> {
    fn default() -> Self {
        Self::new()
    }
}

impl<E, EM, I, S, Z> CmpValuesRedQueenStage<E, EM, I, S, Z> {
    /// Creates a new [`CmpValuesRedQueenStage`] with transform and arithmetic passes disabled.
    #[must_use]
    pub fn new() -> Self {
        Self::with_cmplog_options(false, false)
    }

    /// Creates a new [`CmpValuesRedQueenStage`] with transform (ASCII int, case) and `±1` options.
    #[must_use]
    pub fn with_cmplog_options(transform: bool, arith: bool) -> Self {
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

fn process_untainted_ints<T: RedQueenInt, K: Copy + Eq + Hash, S: RedQueenSink>(
    ctx: &PassContext<'_>,
    entries: &[(T, T, bool)],
    seen: &mut HashMap<K, UntaintedOutcome>,
    key_of: impl Fn(T, T) -> K,
    sink: &mut S,
) -> Result<(), Error> {
    let visit = |seen: &mut HashMap<K, UntaintedOutcome>,
                 pat: T,
                 rep: T,
                 const_tok: bool,
                 sink: &mut S|
     -> Result<(), Error> {
        let key = key_of(pat, rep);
        if let Some(o) = seen.get_mut(&key) {
            if *o == UntaintedOutcome::Unmatched && T::ADD_AUTOTOKENS && const_tok {
                try_add_int_autotoken(sink, rep, T::WIDTH);
                *o = UntaintedOutcome::UnmatchedTokenized;
            }
            return Ok(());
        }
        let mut st = ScanState::default();
        scan_untainted_int_side(ctx, pat, rep, &mut st, sink)?;
        let outcome = if st.found {
            UntaintedOutcome::Matched
        } else if T::ADD_AUTOTOKENS && const_tok {
            try_add_int_autotoken(sink, rep, T::WIDTH);
            UntaintedOutcome::UnmatchedTokenized
        } else {
            UntaintedOutcome::Unmatched
        };
        seen.insert(key, outcome);
        Ok(())
    };
    for &(v0, v1, v0_is_const) in entries {
        if sink.is_stopped() {
            break;
        }
        if v0 == v1 {
            if v0_is_const && T::ADD_AUTOTOKENS {
                let key = key_of(v0, v1);
                if seen
                    .insert(key, UntaintedOutcome::UnmatchedTokenized)
                    .is_none()
                {
                    try_add_int_autotoken(sink, v0, T::WIDTH);
                }
            }
            continue;
        }
        if !v0_is_const {
            visit(seen, v0, v1, false, sink)?;
        }
        if !sink.is_stopped() {
            visit(seen, v1, v0, v0_is_const, sink)?;
        }
    }
    Ok(())
}

fn has_int_entries(m: &CmpValuesMetadata) -> bool {
    !m.u16s().is_empty() || !m.u32s().is_empty() || !m.u64s().is_empty() || !m.u128s().is_empty()
}

fn run_cmp_values_pass<S: RedQueenSink>(
    ctx: &PassContext<'_>,
    cmp_meta: &CmpValuesMetadata,
    seen: &mut SeenCmps,
    is_text: bool,
    sink: &mut S,
) -> Result<(), Error> {
    macro_rules! bucket64 {
        ($entries:expr) => {
            if !$entries.is_empty() {
                process_untainted_ints(
                    ctx,
                    $entries,
                    &mut seen.untainted64,
                    |pat, rep| UntaintedInt {
                        pat: u64::from(pat),
                        rep: u64::from(rep),
                    },
                    sink,
                )?;
                seen.untainted64.clear();
            }
        };
    }
    bucket64!(cmp_meta.u16s());
    bucket64!(cmp_meta.u32s());
    bucket64!(cmp_meta.u64s());
    if !cmp_meta.u128s().is_empty() {
        process_untainted_ints(
            ctx,
            cmp_meta.u128s(),
            &mut seen.untainted128,
            |pat, rep| UntaintedInt { pat, rep },
            sink,
        )?;
    }

    let bytes_row = cmp_meta.bytes_row();
    for (i, (v0, v1)) in bytes_row.iter().enumerate() {
        if sink.is_stopped() {
            break;
        }
        if !seen.insert_uncolorized_bytes(bytes_row, i, [v0, v1]) {
            continue;
        }
        if v0 == v1 {
            try_add_rtn_autotoken(sink, v0, is_text, true);
            continue;
        }
        if !scan_rtn_cmp_indexed(ctx, [v0, v1], [v0, v1], v0.len().max(v1.len()), 2, sink)? {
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
        self.perform_pass(
            StageEnv {
                fuzzer,
                executor,
                state,
                manager,
            },
            |s| {
                s.metadata_map()
                    .get::<CmpValuesMetadata>()
                    .is_some_and(|m| has_int_entries(m) || !m.bytes_row().is_empty())
            },
            |s| core::mem::take(s.metadata_mut::<CmpValuesMetadata>().unwrap()),
            |s, cmp_meta| {
                if let Some(slot) = s.metadata_map_mut().get_mut::<CmpValuesMetadata>() {
                    *slot = cmp_meta;
                }
            },
            |cfg, orig_bytes, max_size, cmp_meta, index, dedup, sink| {
                index.build_untainted(
                    orig_bytes,
                    cfg.enable_transform && has_int_entries(cmp_meta),
                );
                let is_text = !cmp_meta.bytes_row().is_empty() && is_mostly_text(orig_bytes);
                dedup.reset();
                let ctx = PassContext {
                    cfg,
                    orig: orig_bytes,
                    new: orig_bytes,
                    taint: &[],
                    input_len: index.indexed_len,
                    max_size,
                    index,
                };
                run_cmp_values_pass(&ctx, cmp_meta, dedup, is_text, sink)
            },
        )
    }
}
