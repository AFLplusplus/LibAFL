//! The [`StdTMinMutationalStage`] is a stage which will attempt to minimize corpus entries.

use alloc::{
    borrow::{Cow, ToOwned},
    string::ToString,
};
use core::{borrow::BorrowMut, fmt::Debug, hash::Hash, marker::PhantomData};

use libafl_bolts::{
    HasLen, Named, generic_hash_std,
    tuples::{Handle, Handled, MatchName, MatchNameRef},
};
use serde::Serialize;

#[cfg(feature = "track_hit_feedbacks")]
use crate::feedbacks::premature_last_result_err;
#[cfg(feature = "introspection")]
use crate::monitors::stats::PerfFeature;
use crate::{
    Error, ExecutesInput, ExecutionProcessor, HasFeedback, HasMetadata, HasNamedMetadata,
    HasScheduler,
    corpus::{Corpus, HasCurrentCorpusId, Testcase},
    events::EventFirer,
    executors::{ExitKind, HasObservers},
    feedbacks::{Feedback, FeedbackFactory, HasObserverHandle, StateInitializer},
    fuzzer::ExecuteInputResult,
    inputs::Input,
    mark_feature_time,
    mutators::{MutationResult, Mutator},
    observers::ObserversTuple,
    schedulers::RemovableScheduler,
    stages::{
        ExecutionCountRestartHelper, Restartable, Stage,
        mutational::{MutatedTransform, MutatedTransformPost},
    },
    start_timer,
    state::{
        HasCorpus, HasCurrentTestcase, HasExecutions, HasMaxSize, HasSolutions,
        MaybeHasClientPerfMonitor,
    },
};

/// The default corpus entry minimising mutational stage
#[derive(Debug, Clone)]
pub struct StdTMinMutationalStage<E, EM, F, FF, I, M, S, Z> {
    /// The name
    name: Cow<'static, str>,
    /// The mutator(s) this stage uses
    mutator: M,
    /// The factory
    factory: FF,
    /// The runs (=iterations) we are supposed to do
    runs: usize,
    /// The progress helper for this stage, keeping track of resumes after timeouts/crashes
    restart_helper: ExecutionCountRestartHelper,
    phantom: PhantomData<(E, EM, F, I, S, Z)>,
}

impl<E, EM, F, FF, I, M, S, Z> Stage<E, EM, S, Z>
    for StdTMinMutationalStage<E, EM, F, FF, I, M, S, Z>
where
    Z: HasScheduler<I, S>
        + ExecutionProcessor<EM, I, E::Observers, S>
        + ExecutesInput<E, EM, I, S>
        + HasFeedback,
    Z::Scheduler: RemovableScheduler<I, S>,
    E: HasObservers,
    E::Observers: ObserversTuple<I, S> + Serialize,
    EM: EventFirer<I, S>,
    FF: FeedbackFactory<F, E::Observers>,
    F: Feedback<EM, I, E::Observers, S>,
    S: HasMetadata
        + HasCorpus<I>
        + HasExecutions
        + HasSolutions<I>
        + HasMaxSize
        + HasNamedMetadata
        + HasCurrentCorpusId
        + MaybeHasClientPerfMonitor,
    Z::Feedback: Feedback<EM, I, E::Observers, S>,
    M: Mutator<I, S>,
    I: Input + HasLen,
{
    fn perform(
        &mut self,
        fuzzer: &mut Z,
        executor: &mut E,
        state: &mut S,
        manager: &mut EM,
    ) -> Result<(), Error> {
        self.perform_minification(fuzzer, executor, state, manager)?;

        Ok(())
    }
}

impl<E, EM, F, FF, I, M, S, Z> Restartable<S> for StdTMinMutationalStage<E, EM, F, FF, I, M, S, Z>
where
    S: HasNamedMetadata + HasExecutions,
{
    fn should_restart(&mut self, state: &mut S) -> Result<bool, Error> {
        self.restart_helper.should_restart(state, &self.name)
    }

    fn clear_progress(&mut self, state: &mut S) -> Result<(), Error> {
        self.restart_helper.clear_progress::<S>(state, &self.name)
    }
}

impl<E, EM, F, FF, I, M, S, Z> FeedbackFactory<F, E::Observers>
    for StdTMinMutationalStage<E, EM, F, FF, I, M, S, Z>
where
    E: HasObservers,
    FF: FeedbackFactory<F, E::Observers>,
{
    fn create_feedback(&self, ctx: &E::Observers) -> F {
        self.factory.create_feedback(ctx)
    }
}

impl<E, EM, F, FF, I, M, S, Z> Named for StdTMinMutationalStage<E, EM, F, FF, I, M, S, Z> {
    fn name(&self) -> &Cow<'static, str> {
        &self.name
    }
}

/// The counter for giving this stage unique id
static TMIN_STAGE_ID: super::StageIdCounter = super::StageIdCounter::new();
/// The name for tmin stage
pub static TMIN_STAGE_NAME: &str = "tmin";

impl<E, EM, F, FF, I, M, S, Z> StdTMinMutationalStage<E, EM, F, FF, I, M, S, Z>
where
    Z: HasScheduler<I, S>
        + ExecutionProcessor<EM, I, E::Observers, S>
        + ExecutesInput<E, EM, I, S>
        + HasFeedback,
    Z::Scheduler: RemovableScheduler<I, S>,
    E: HasObservers,
    E::Observers: ObserversTuple<I, S> + Serialize,
    EM: EventFirer<I, S>,
    FF: FeedbackFactory<F, E::Observers>,
    F: Feedback<EM, I, E::Observers, S>,
    S: HasMetadata
        + HasExecutions
        + HasSolutions<I>
        + HasCorpus<I>
        + HasMaxSize
        + HasNamedMetadata
        + HasCurrentTestcase<I>
        + HasCurrentCorpusId
        + MaybeHasClientPerfMonitor,
    Z::Feedback: Feedback<EM, I, E::Observers, S>,
    M: Mutator<I, S>,
    I: HasLen + Input,
{
    /// The list of mutators, added to this stage (as mutable ref)
    #[inline]
    fn mutator_mut(&mut self) -> &mut M {
        &mut self.mutator
    }

    /// Gets the number of iterations from a fixed number of runs
    fn iterations(&self, _state: &mut S) -> usize {
        self.runs
    }

    /// Runs this (mutational) stage for new objectives
    fn perform_minification(
        &mut self,
        fuzzer: &mut Z,
        executor: &mut E,
        state: &mut S,
        manager: &mut EM,
    ) -> Result<(), Error> {
        let Some(base_corpus_id) = state.current_corpus_id()? else {
            return Err(Error::illegal_state(
                "state is not currently processing a corpus index",
            ));
        };

        let orig_max_size = state.max_size();
        // basically copy-pasted from mutational.rs
        let num = self
            .iterations(state)
            .saturating_sub(usize::try_from(self.execs_since_progress_start(state)?)?);

        // If num is negative, then quit.
        if num == 0 {
            return Ok(());
        }

        start_timer!(state);
        let mut base = I::try_transform_from(state.current_testcase_mut()?.borrow_mut(), state)?;
        // potential post operation if base is replaced by a shorter input
        let mut base_post = None;
        mark_feature_time!(state, PerfFeature::GetInputFromCorpus);

        fuzzer.execute_input(state, executor, manager, &base)?;
        let observers = executor.observers();

        let mut feedback = self.create_feedback(&*observers);

        let res = (|| -> Result<(), Error> {
            let mut before_len = base.len();
            state.set_max_size(before_len);
            let mut i = 0;
            while i < num && before_len > 0 {
                let mut next_i = i + 1;
                let mut input_transformed = base.clone();

                start_timer!(state);
                let mutated = self.mutator_mut().mutate(state, &mut input_transformed)?;
                mark_feature_time!(state, PerfFeature::Mutate);

                if mutated == MutationResult::Skipped {
                    i = next_i;
                    continue;
                }

                let (input, post) = input_transformed.try_transform_into(state)?;
                let corpus_id = if input.len() < before_len {
                    // run the input
                    let exit_kind = fuzzer.execute_input(state, executor, manager, &input)?;
                    let observers = executor.observers();

                    // let the fuzzer process this execution -- it's possible that we find something
                    // interesting, or even a solution
                    let (exec_res, corpus_id) = fuzzer.evaluate_execution(
                        state,
                        manager,
                        &input,
                        &*observers,
                        &exit_kind,
                        false,
                    )?;

                    if exec_res == ExecuteInputResult::None
                        && feedback.is_interesting(
                            state,
                            manager,
                            &input,
                            &*observers,
                            &exit_kind,
                        )?
                    {
                        // we found a reduced corpus entry! use the smaller base
                        before_len = input.len();
                        state.set_max_size(before_len);
                        base = input;
                        base_post = Some(post);

                        // do more runs! maybe we can minify further
                        next_i = 0;
                    }

                    corpus_id
                } else {
                    // we can't guarantee that the mutators provided will necessarily reduce size, so
                    // skip any mutations that actually increase size so we don't waste eval time
                    None
                };

                start_timer!(state);
                self.mutator_mut().post_exec(state, corpus_id)?;
                post.post_exec(state, corpus_id)?;
                mark_feature_time!(state, PerfFeature::MutatePostExec);

                i = next_i;
            }

            if let Some(base_post) = base_post {
                let exit_kind = fuzzer.execute_input(state, executor, manager, &base)?;
                let observers = executor.observers();
                // assumption: this input should not be marked interesting because it was not
                // marked as interesting above; similarly, it should not trigger objectives
                fuzzer.feedback_mut().is_interesting(
                    state,
                    manager,
                    &base,
                    &*observers,
                    &exit_kind,
                )?;
                let mut testcase = Testcase::from(base);
                testcase.set_executions(*state.executions());
                testcase.set_parent_id(base_corpus_id);

                fuzzer.feedback_mut().append_metadata(
                    state,
                    manager,
                    &*observers,
                    &mut testcase,
                )?;
                let prev = state.corpus_mut().replace(base_corpus_id, testcase)?;
                fuzzer
                    .scheduler_mut()
                    .on_replace(state, base_corpus_id, &prev)?;
                // perform the post operation for the new testcase, e.g. to update metadata.
                base_post.post_exec(state, Some(base_corpus_id))?;
            }
            Ok(())
        })();

        state.set_max_size(orig_max_size);
        res
    }

    fn execs_since_progress_start(&mut self, state: &mut S) -> Result<u64, Error> {
        self.restart_helper
            .execs_since_progress_start(state, &self.name)
    }
}

impl<E, EM, F, FF, I, M, S, Z> StdTMinMutationalStage<E, EM, F, FF, I, M, S, Z> {
    /// Creates a new minimizing mutational stage that will minimize provided corpus entries
    pub fn new(mutator: M, factory: FF, runs: usize) -> Self {
        let stage_id = TMIN_STAGE_ID.next();
        Self {
            name: Cow::Owned(TMIN_STAGE_NAME.to_owned() + ":" + stage_id.to_string().as_str()),
            mutator,
            factory,
            runs,
            restart_helper: ExecutionCountRestartHelper::default(),
            phantom: PhantomData,
        }
    }
}

/// A feedback which checks if the hash of the current observed value is equal to the original hash
/// provided
#[derive(Debug, Clone)]
pub struct ObserverEqualityFeedback<C, M, S> {
    name: Cow<'static, str>,
    observer_handle: Handle<C>,
    orig_hash: u64,
    #[cfg(feature = "track_hit_feedbacks")]
    // The previous run's result of `Self::is_interesting`
    last_result: Option<bool>,
    phantom: PhantomData<(M, S)>,
}

impl<C, M, S> Named for ObserverEqualityFeedback<C, M, S> {
    fn name(&self) -> &Cow<'static, str> {
        &self.name
    }
}

impl<C, M, S> HasObserverHandle for ObserverEqualityFeedback<C, M, S> {
    type Observer = C;

    fn observer_handle(&self) -> &Handle<Self::Observer> {
        &self.observer_handle
    }
}

impl<C, M, S> StateInitializer<S> for ObserverEqualityFeedback<C, M, S> {}

impl<C, EM, I, M, OT, S> Feedback<EM, I, OT, S> for ObserverEqualityFeedback<C, M, S>
where
    M: Hash,
    C: AsRef<M>,
    OT: MatchName,
{
    fn is_interesting(
        &mut self,
        _state: &mut S,
        _manager: &mut EM,
        _input: &I,
        observers: &OT,
        _exit_kind: &ExitKind,
    ) -> Result<bool, Error> {
        let obs = observers
            .get(self.observer_handle())
            .expect("Should have been provided valid observer name.");
        let res = generic_hash_std(obs.as_ref()) == self.orig_hash;
        #[cfg(feature = "track_hit_feedbacks")]
        {
            self.last_result = Some(res);
        }
        Ok(res)
    }
    #[cfg(feature = "track_hit_feedbacks")]
    fn last_result(&self) -> Result<bool, Error> {
        self.last_result.ok_or(premature_last_result_err())
    }
}

/// A feedback factory for ensuring that the values of the observers for minimized inputs are the same
#[derive(Debug, Clone)]
pub struct ObserverEqualityFactory<C, I, M, S> {
    observer_handle: Handle<C>,
    phantom: PhantomData<(C, I, M, S)>,
}

impl<C, I, M, S> ObserverEqualityFactory<C, I, M, S>
where
    M: Hash,
    C: AsRef<M> + Handled,
{
    /// Creates a new observer equality feedback for the given observer
    pub fn new(obs: &C) -> Self {
        Self {
            observer_handle: obs.handle(),
            phantom: PhantomData,
        }
    }
}

impl<C, I, M, S> HasObserverHandle for ObserverEqualityFactory<C, I, M, S> {
    type Observer = C;

    fn observer_handle(&self) -> &Handle<C> {
        &self.observer_handle
    }
}

impl<C, I, M, OT, S> FeedbackFactory<ObserverEqualityFeedback<C, M, S>, OT>
    for ObserverEqualityFactory<C, I, M, S>
where
    M: Hash,
    C: AsRef<M> + Handled,
    OT: ObserversTuple<I, S>,
    S: HasCorpus<I>,
{
    fn create_feedback(&self, observers: &OT) -> ObserverEqualityFeedback<C, M, S> {
        let obs = observers
            .get(self.observer_handle())
            .expect("Should have been provided valid observer name.");
        ObserverEqualityFeedback {
            name: Cow::from("ObserverEq"),
            observer_handle: obs.handle(),
            orig_hash: generic_hash_std(obs.as_ref()),
            #[cfg(feature = "track_hit_feedbacks")]
            last_result: None,
            phantom: PhantomData,
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::{borrow::Cow, vec};

    use libafl_bolts::{Named, rands::StdRand};

    use super::StdTMinMutationalStage;
    use crate::{
        Error, StdFuzzer,
        corpus::{Corpus, HasCurrentCorpusId, InMemoryCorpus, Testcase},
        events::NopEventManager,
        executors::nop::NopExecutor,
        feedbacks::ConstFeedback,
        inputs::{BytesInput, HasMutatorBytes},
        mutators::{MutationResult, Mutator},
        schedulers::QueueScheduler,
        stages::{Restartable, Stage},
        state::{HasCorpus, StdState},
    };

    struct PopByteMutator;

    impl Named for PopByteMutator {
        fn name(&self) -> &Cow<'static, str> {
            static NAME: Cow<'static, str> = Cow::Borrowed("PopByteMutator");
            &NAME
        }
    }

    impl<S> Mutator<BytesInput, S> for PopByteMutator {
        fn mutate(
            &mut self,
            _state: &mut S,
            input: &mut BytesInput,
        ) -> Result<MutationResult, Error> {
            if input.mutator_bytes().len() <= 2 {
                return Ok(MutationResult::Skipped);
            }
            input.as_mut().pop();
            Ok(MutationResult::Mutated)
        }

        fn post_exec(
            &mut self,
            _state: &mut S,
            _new_corpus_id: Option<crate::corpus::CorpusId>,
        ) -> Result<(), Error> {
            Ok(())
        }
    }

    #[test]
    fn tmin_shrinks_iteratively_and_terminates_on_skipped() {
        struct AlwaysInterestingFactory;

        impl super::FeedbackFactory<ConstFeedback, ()> for AlwaysInterestingFactory {
            fn create_feedback(&self, _ctx: &()) -> ConstFeedback {
                ConstFeedback::new(true)
            }
        }

        #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
        unsafe {
            crate::stages::ExecutionCountRestartHelperMetadata::register();
        }

        let mut corpus = InMemoryCorpus::new();
        let id = corpus
            .add(Testcase::new(BytesInput::new(vec![1, 2, 3, 4, 5])))
            .unwrap();
        let mut state = StdState::new(
            StdRand::with_seed(0),
            corpus,
            InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap();
        state.set_corpus_id(id).unwrap();

        let mut fuzzer = StdFuzzer::new(QueueScheduler::new(), (), ());
        let (mut executor, mut mgr) = (NopExecutor::ok(), NopEventManager::new());
        let mut stage = StdTMinMutationalStage::new(PopByteMutator, AlwaysInterestingFactory, 4);
        assert!(stage.should_restart(&mut state).unwrap());
        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();
        stage.clear_progress(&mut state).unwrap();

        // Must shrink iteratively all the way from 5 -> 4 -> 3 -> 2, then terminate when Skipped.
        let minimized = state.corpus().cloned_input_for_id(id).unwrap();
        assert_eq!(minimized.mutator_bytes(), &[1, 2]);
    }
}
