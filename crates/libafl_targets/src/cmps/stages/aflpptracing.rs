use alloc::borrow::{Cow, ToOwned};
use core::marker::PhantomData;

use libafl::{
    Error, HasMetadata, HasNamedMetadata,
    corpus::HasCurrentCorpusId,
    executors::{Executor, HasObservers},
    inputs::BytesInput,
    observers::{Observer, ObserversTuple, cmp::AflppCmpValuesMetadata},
    stages::{Restartable, RetryCountRestartHelper, Stage, colorization::TaintMetadata},
    state::{HasCorpus, HasCurrentTestcase},
};
use libafl_bolts::{
    Named,
    tuples::{Handle, MatchNameRef},
};

use crate::cmps::observers::AflppCmpLogObserver;

/// Trace with tainted input
#[derive(Debug, Clone)]
pub struct AflppCmplogTracingStage<'a, EM, TE, S, Z> {
    name: Cow<'static, str>,
    tracer_executor: TE,
    cmplog_observer_handle: Handle<AflppCmpLogObserver<'a>>,
    phantom: PhantomData<(EM, TE, S, Z)>,
}
/// The name for aflpp tracing stage
pub static AFLPP_CMPLOG_TRACING_STAGE_NAME: &str = "aflpptracing";

impl<EM, TE, S, Z> Named for AflppCmplogTracingStage<'_, EM, TE, S, Z> {
    fn name(&self) -> &Cow<'static, str> {
        &self.name
    }
}

impl<E, EM, TE, S, Z> Stage<E, EM, S, Z> for AflppCmplogTracingStage<'_, EM, TE, S, Z>
where
    TE: HasObservers + Executor<EM, BytesInput, S, Z>,
    TE::Observers: MatchNameRef + ObserversTuple<BytesInput, S>,
    S: HasCorpus<BytesInput>
        + HasCurrentTestcase<BytesInput>
        + HasMetadata
        + HasNamedMetadata
        + HasCurrentCorpusId,
{
    #[inline]
    fn perform(
        &mut self,
        fuzzer: &mut Z,
        _executor: &mut E,
        state: &mut S,
        manager: &mut EM,
    ) -> Result<(), Error> {
        // Check taint before running the tracer: if ColorizationStage skipped an empty, oversized,
        // or failing (non-Ok) testcase, clear stale CmpLog metadata and skip both tracing runs.
        let is_empty = match state.metadata_map().get::<TaintMetadata>() {
            Some(meta) => meta.input_vec().is_empty(),
            None => return Err(Error::unknown("No metadata found")),
        };
        if is_empty {
            if let Some(cmp_meta) = state.metadata_map_mut().get_mut::<AflppCmpValuesMetadata>() {
                cmp_meta.clear_orig();
                cmp_meta.clear_new();
            }
            return Ok(());
        }

        // First run with the un-mutated input
        let unmutated_input = state.current_input_cloned()?;
        let mutated_input = {
            let meta = state.metadata::<TaintMetadata>()?;
            // Skip the redundant second trace when colorization left every byte unchanged on a
            // verified-deterministic target (flaky/unverified runs still execute twice so `o == n`
            // filters non-deterministic operands out of autotokens).
            let unchanged_deterministic = meta.is_deterministic()
                && meta.ranges().is_empty()
                && meta.input_vec().as_slice() == unmutated_input.as_ref().as_slice();
            (!unchanged_deterministic).then(|| BytesInput::from(meta.input_vec().as_ref()))
        };

        if let Some(ob) = self
            .tracer_executor
            .observers_mut()
            .get_mut(&self.cmplog_observer_handle)
        {
            ob.set_original(true);
        }

        self.tracer_executor
            .observers_mut()
            .pre_exec_all(state, &unmutated_input)?;

        let exit_kind =
            self.tracer_executor
                .run_target(fuzzer, state, manager, &unmutated_input)?;

        self.tracer_executor
            .observers_mut()
            .post_exec_all(state, &unmutated_input, &exit_kind)?;

        // Reuse the already-captured map as `new` when the second trace would be identical.
        let Some(mutated_input) = mutated_input else {
            if let Some(ob) = self
                .tracer_executor
                .observers_mut()
                .get_mut(&self.cmplog_observer_handle)
            {
                ob.set_original(false);
                ob.post_exec(state, &unmutated_input, &exit_kind)?;
            }
            return Ok(());
        };

        // Second run with the colorized input
        if let Some(ob) = self
            .tracer_executor
            .observers_mut()
            .get_mut(&self.cmplog_observer_handle)
        {
            ob.set_original(false);
        }

        self.tracer_executor
            .observers_mut()
            .pre_exec_all(state, &mutated_input)?;

        let exit_kind = self
            .tracer_executor
            .run_target(fuzzer, state, manager, &mutated_input)?;

        self.tracer_executor
            .observers_mut()
            .post_exec_all(state, &mutated_input, &exit_kind)?;

        Ok(())
    }
}

impl<EM, TE, S, Z> Restartable<S> for AflppCmplogTracingStage<'_, EM, TE, S, Z>
where
    S: HasMetadata + HasNamedMetadata + HasCurrentCorpusId,
{
    fn should_restart(&mut self, state: &mut S) -> Result<bool, Error> {
        // Tracing stage is always deterministic
        // don't restart
        RetryCountRestartHelper::no_retry(state, &self.name)
    }

    fn clear_progress(&mut self, state: &mut S) -> Result<(), Error> {
        // TODO: this may need better resumption? (Or is it always used with a forkserver?)
        RetryCountRestartHelper::clear_progress(state, &self.name)
    }
}

impl<'a, EM, TE, S, Z> AflppCmplogTracingStage<'a, EM, TE, S, Z> {
    /// With cmplog observer
    pub fn new(tracer_executor: TE, observer_handle: Handle<AflppCmpLogObserver<'a>>) -> Self {
        let observer_name = observer_handle.name().clone();
        Self {
            name: Cow::Owned(
                AFLPP_CMPLOG_TRACING_STAGE_NAME.to_owned()
                    + ":"
                    + observer_name.into_owned().as_str(),
            ),
            cmplog_observer_handle: observer_handle,
            tracer_executor,
            phantom: PhantomData,
        }
    }

    /// Gets the underlying tracer executor
    pub fn executor(&self) -> &TE {
        &self.tracer_executor
    }

    /// Gets the underlying tracer executor (mut)
    pub fn executor_mut(&mut self) -> &mut TE {
        &mut self.tracer_executor
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use alloc::{vec, vec::Vec};
    use core::{cell::Cell, ops::Range};

    use libafl::{
        Error, HasMetadata,
        corpus::{Corpus, HasCurrentCorpusId, InMemoryCorpus, Testcase},
        executors::{Executor, ExitKind, HasObservers},
        inputs::BytesInput,
        observers::cmp::{AflppCmpLogHeader, AflppCmpValuesMetadata, CmpObserver},
        stages::{Stage, colorization::TaintMetadata},
        state::{HasCorpus, StdState},
    };
    use libafl_bolts::{
        ownedref::OwnedRefMut,
        rands::StdRand,
        tuples::{Handled, RefIndexable, tuple_list},
    };

    use super::AflppCmplogTracingStage;
    use crate::{
        CMPLOG_MAP_W,
        cmps::{AflppCmpLogMap, AflppCmpLogOperands, observers::AflppCmpLogObserver},
    };

    struct MockTracer<'a> {
        observers: (AflppCmpLogObserver<'a>, ()),
        execs: Cell<usize>,
    }

    impl<EM, S, Z> Executor<EM, BytesInput, S, Z> for MockTracer<'_> {
        fn run_target(
            &mut self,
            _fuzzer: &mut Z,
            _state: &mut S,
            _mgr: &mut EM,
            _input: &BytesInput,
        ) -> Result<ExitKind, Error> {
            let n = self.execs.get() + 1;
            self.execs.set(n);
            let map = self.observers.0.cmp_map_mut();
            map.headers_mut()[0] = AflppCmpLogHeader::new_with_raw_value(1 | (3 << 6));
            map.values_mut().operands_mut()[0][0] = AflppCmpLogOperands::new(n as u64, 0x1337);
            Ok(ExitKind::Ok)
        }
    }

    impl<'a> HasObservers for MockTracer<'a> {
        type Observers = (AflppCmpLogObserver<'a>, ());
        fn observers(&self) -> RefIndexable<&Self::Observers, Self::Observers> {
            RefIndexable::from(&self.observers)
        }
        fn observers_mut(&mut self) -> RefIndexable<&mut Self::Observers, Self::Observers> {
            RefIndexable::from(&mut self.observers)
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn skips_second_trace_only_for_deterministic_unchanged_taint() {
        struct TraceCase<'a> {
            tainted: &'a [u8],
            ranges: Vec<Range<usize>>,
            deterministic: bool,
            expected_execs: usize,
            expect_identical: bool,
        }
        if CMPLOG_MAP_W == 0 {
            return;
        }
        {
            static REGISTER: std::sync::Once = std::sync::Once::new();
            REGISTER.call_once(|| {
                // SAFETY: Registered once before inserting into the test `SerdeAnyMap`.
                unsafe {
                    TaintMetadata::register();
                    AflppCmpValuesMetadata::register();
                }
            });
        }
        let mut map = AflppCmpLogMap::boxed();
        let obs = AflppCmpLogObserver::new("cmplog", OwnedRefMut::Ref(&mut *map), true);
        let handle = obs.handle();
        let tracer = MockTracer {
            observers: tuple_list!(obs),
            execs: Cell::new(0),
        };
        let mut stage = AflppCmplogTracingStage::new(tracer, handle);
        let mut state: StdState<
            InMemoryCorpus<BytesInput>,
            BytesInput,
            StdRand,
            InMemoryCorpus<BytesInput>,
        > = StdState::new(
            StdRand::with_seed(1),
            InMemoryCorpus::new(),
            InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap();
        let id = state
            .corpus_mut()
            .add(Testcase::new(BytesInput::new(b"ABCD".to_vec())))
            .unwrap();
        state.set_corpus_id(id).unwrap();

        for case in [
            TraceCase {
                tainted: b"ABCD",
                ranges: vec![],
                deterministic: false,
                expected_execs: 2,
                expect_identical: false,
            },
            TraceCase {
                tainted: b"ABCD",
                ranges: vec![],
                deterministic: true,
                expected_execs: 1,
                expect_identical: true,
            },
            TraceCase {
                tainted: b"XBCD",
                ranges: core::iter::once(0..1).collect(),
                deterministic: true,
                expected_execs: 2,
                expect_identical: false,
            },
            TraceCase {
                tainted: b"XBCD",
                ranges: vec![],
                deterministic: true,
                expected_execs: 2,
                expect_identical: false,
            },
            TraceCase {
                tainted: b"",
                ranges: vec![],
                deterministic: true,
                expected_execs: 0,
                expect_identical: true,
            },
        ] {
            let mut taint = TaintMetadata::new(case.tainted.to_vec(), case.ranges);
            taint.set_deterministic(case.deterministic);
            state.add_metadata(taint);
            stage.executor().execs.set(0);
            stage
                .perform(&mut (), &mut (), &mut state, &mut ())
                .unwrap();
            assert_eq!(stage.executor().execs.get(), case.expected_execs);
            let cmp = state.metadata::<AflppCmpValuesMetadata>().unwrap();
            if case.expected_execs == 0 {
                assert!(cmp.headers().is_empty());
                assert_eq!(cmp.new_row(0), None);
                assert_eq!(cmp.iter_paired_rows().count(), 0);
            } else {
                let paired: Vec<_> = cmp.iter_paired_rows().collect();
                assert_eq!(paired.len(), 1);
                assert_eq!(paired[0].orig == paired[0].new, case.expect_identical);
            }
        }
    }
}
