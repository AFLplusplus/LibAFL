use alloc::borrow::{Cow, ToOwned};
use core::marker::PhantomData;

use libafl::{
    Error, HasMetadata, HasNamedMetadata,
    corpus::HasCurrentCorpusId,
    executors::{Executor, HasObservers},
    inputs::BytesInput,
    observers::{ObserversTuple, cmp::AflppCmpValuesMetadata},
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
        let mutated_input = match state.metadata_map().get::<TaintMetadata>() {
            Some(meta) if meta.input_vec().is_empty() => {
                if let Some(cmp_meta) = state.metadata_map_mut().get_mut::<AflppCmpValuesMetadata>()
                {
                    cmp_meta.clear_orig();
                    cmp_meta.clear_new();
                }
                return Ok(());
            }
            Some(meta) => BytesInput::from(meta.input_vec().as_ref()),
            None => return Err(Error::unknown("No metadata found")),
        };

        // First run with the un-mutated input
        let unmutated_input = state.current_input_cloned()?;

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
