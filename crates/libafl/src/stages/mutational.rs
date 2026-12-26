//| The [`MutationalStage`] is the default stage used during fuzzing.
//! For the current input, it will perform a range of random mutations, and then run them in the executor.

use alloc::{
    borrow::{Cow, ToOwned},
    string::ToString,
};
use core::{marker::PhantomData, num::NonZeroUsize};

use libafl_bolts::{Named, rands::Rand};

#[cfg(feature = "introspection")]
use crate::monitors::stats::PerfFeature;
use crate::{
    Error, HasMetadata, HasNamedMetadata,
    corpus::{Corpus, CorpusId, HasCurrentCorpusId, Testcase},
    fuzzer::Evaluator,
    inputs::Input,
    mark_feature_time,
    mutators::{MultiMutator, MutationResult, Mutator},
    nonzero,
    stages::{Restartable, RetryCountRestartHelper, Stage},
    start_timer,
    state::{HasCorpus, HasCurrentTestcase, HasExecutions, HasRand, MaybeHasClientPerfMonitor},
};

// TODO multi mutators stage

/// Action performed after the un-transformed input is executed (e.g., updating metadata)
pub trait MutatedTransformPost<S>: Sized {
    /// Perform any post-execution steps necessary for the transformed input (e.g., updating metadata)
    #[inline]
    fn post_exec(self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

impl<S> MutatedTransformPost<S> for () {}

/// A type which may both be transformed from and into a given input type, used to perform
/// mutations over inputs which are not necessarily performable on the underlying type
///
/// This trait is implemented such that all testcases inherently transform to their inputs, should
/// the input be cloneable.
pub trait MutatedTransform<I, S>: Sized {
    /// Type indicating actions to be taken after the post-transformation input is executed
    type Post: MutatedTransformPost<S>;

    /// Transform the provided testcase into this type
    fn try_transform_from(base: &mut Testcase<I>, state: &S) -> Result<Self, Error>;

    /// Transform this instance back into the original input type
    fn try_transform_into(self, state: &S) -> Result<(I, Self::Post), Error>;

    /// Optionally recycle an executed input back into `Self` to reuse its allocation across
    /// mutational iterations (overwritten via [`Clone::clone_from`]).
    /// Returns `None` by default; the reflexive impl returns `Some(untransformed)`.
    #[must_use]
    #[inline]
    fn recycle(_untransformed: I) -> Option<Self> {
        None
    }
}

// reflexive definition
impl<I, S> MutatedTransform<I, S> for I
where
    I: Clone,
    S: HasCorpus<I>,
{
    type Post = ();

    #[inline]
    fn try_transform_from(base: &mut Testcase<I>, state: &S) -> Result<Self, Error> {
        state.corpus().load_input_into(base)?;
        Ok(base.input().as_ref().unwrap().clone())
    }

    #[inline]
    fn try_transform_into(self, _state: &S) -> Result<(I, Self::Post), Error> {
        Ok((self, ()))
    }

    #[inline]
    fn recycle(untransformed: I) -> Option<Self> {
        Some(untransformed)
    }
}

/// A Mutational stage is the stage in a fuzzing run that mutates inputs.
/// Mutational stages will usually have a range of mutations that are
/// being applied to the input one by one, between executions.
pub trait MutationalStage<S> {
    /// The mutator of this stage
    type Mutator;

    /// The mutator registered for this stage
    fn mutator(&self) -> &Self::Mutator;

    /// The mutator registered for this stage (mutable)
    fn mutator_mut(&mut self) -> &mut Self::Mutator;

    /// Gets the number of iterations this mutator should run for.
    fn iterations(&self, state: &mut S) -> Result<usize, Error>;
}

/// Default value, how many iterations each stage gets, as an upper bound.
/// It may randomly continue earlier.
pub const DEFAULT_MUTATIONAL_MAX_ITERATIONS: usize = 128;

/// The default mutational stage
#[derive(Debug, Clone)]
pub struct StdMutationalStage<E, EM, I1, I2, M, S, Z> {
    /// The name
    name: Cow<'static, str>,
    /// The mutator(s) to use
    mutator: M,
    /// The maximum amount of iterations we should do each round
    max_iterations: NonZeroUsize,
    phantom: PhantomData<(E, EM, I1, I2, S, Z)>,
}

impl<E, EM, I1, I2, M, S, Z> MutationalStage<S> for StdMutationalStage<E, EM, I1, I2, M, S, Z>
where
    S: HasRand,
{
    type Mutator = M;

    /// The mutator, added to this stage
    #[inline]
    fn mutator(&self) -> &Self::Mutator {
        &self.mutator
    }

    /// The list of mutators, added to this stage (as mutable ref)
    #[inline]
    fn mutator_mut(&mut self) -> &mut Self::Mutator {
        &mut self.mutator
    }

    /// Gets the number of iterations as a random number
    fn iterations(&self, state: &mut S) -> Result<usize, Error> {
        Ok(1 + state.rand_mut().below(self.max_iterations))
    }
}

/// The unique id for mutational stage
static MUTATIONAL_STAGE_ID: super::StageIdCounter = super::StageIdCounter::new();
/// The name for mutational stage
pub static MUTATIONAL_STAGE_NAME: &str = "mutational";

impl<E, EM, I1, I2, M, S, Z> Named for StdMutationalStage<E, EM, I1, I2, M, S, Z> {
    fn name(&self) -> &Cow<'static, str> {
        &self.name
    }
}

impl<E, EM, I1, I2, M, S, Z> Stage<E, EM, S, Z> for StdMutationalStage<E, EM, I1, I2, M, S, Z>
where
    I1: Clone + MutatedTransform<I2, S>,
    I2: Input,
    M: Mutator<I1, S>,
    S: HasRand
        + HasCorpus<I2>
        + HasMetadata
        + HasExecutions
        + HasNamedMetadata
        + HasCurrentCorpusId
        + MaybeHasClientPerfMonitor,
    Z: Evaluator<E, EM, I2, S>,
{
    #[inline]
    fn perform(
        &mut self,
        fuzzer: &mut Z,
        executor: &mut E,
        state: &mut S,
        manager: &mut EM,
    ) -> Result<(), Error> {
        start_timer!(state);
        let num = self.iterations(state)?;
        perform_mutational_iterations(self.mutator_mut(), fuzzer, executor, state, manager, num)
    }
}

impl<E, EM, I1, I2, M, S, Z> Restartable<S> for StdMutationalStage<E, EM, I1, I2, M, S, Z>
where
    S: HasMetadata + HasNamedMetadata + HasCurrentCorpusId,
{
    fn should_restart(&mut self, state: &mut S) -> Result<bool, Error> {
        RetryCountRestartHelper::should_restart(state, &self.name, 3)
    }

    fn clear_progress(&mut self, state: &mut S) -> Result<(), Error> {
        RetryCountRestartHelper::clear_progress(state, &self.name)
    }
}

impl<E, EM, I, M, S, Z> StdMutationalStage<E, EM, I, I, M, S, Z>
where
    M: Mutator<I, S>,
    I: MutatedTransform<I, S> + Input + Clone,
    S: HasCorpus<I> + HasRand + HasCurrentCorpusId + MaybeHasClientPerfMonitor,
    Z: Evaluator<E, EM, I, S>,
{
    /// Creates a new default mutational stage
    pub fn new(mutator: M) -> Self {
        // Safe to unwrap: DEFAULT_MUTATIONAL_MAX_ITERATIONS is never 0.
        Self::transforming_with_max_iterations(mutator, nonzero!(DEFAULT_MUTATIONAL_MAX_ITERATIONS))
    }

    /// Creates a new mutational stage with the given max iterations
    #[inline]
    pub fn with_max_iterations(mutator: M, max_iterations: NonZeroUsize) -> Self {
        Self::transforming_with_max_iterations(mutator, max_iterations)
    }
}

impl<E, EM, I1, I2, M, S, Z> StdMutationalStage<E, EM, I1, I2, M, S, Z>
where
    I1: MutatedTransform<I2, S> + Clone,
    I2: Input,
    M: Mutator<I1, S>,
    S: HasCorpus<I2> + HasRand + HasCurrentCorpusId + MaybeHasClientPerfMonitor,
    Z: Evaluator<E, EM, I2, S>,
{
    /// Creates a new transforming mutational stage with the default max iterations
    pub fn transforming(mutator: M) -> Self {
        // Safe to unwrap: DEFAULT_MUTATIONAL_MAX_ITERATIONS is never 0.
        Self::transforming_with_max_iterations(mutator, nonzero!(DEFAULT_MUTATIONAL_MAX_ITERATIONS))
    }

    /// Creates a new transforming mutational stage with the given max iterations
    #[inline]
    pub fn transforming_with_max_iterations(mutator: M, max_iterations: NonZeroUsize) -> Self {
        let stage_id = MUTATIONAL_STAGE_ID.next();
        let name =
            Cow::Owned(MUTATIONAL_STAGE_NAME.to_owned() + ":" + stage_id.to_string().as_str());
        Self {
            name,
            mutator,
            max_iterations,
            phantom: PhantomData,
        }
    }
}

/// Executes a single mutational iteration on `input`, reusing `scratch`'s allocation via
/// `Clone::clone_from` and [`MutatedTransform::recycle`].
#[inline]
pub(super) fn perform_mutational_step<E, EM, I1, I2, M, S, Z>(
    mutator: &mut M,
    fuzzer: &mut Z,
    executor: &mut E,
    state: &mut S,
    manager: &mut EM,
    input: &I1,
    scratch: &mut Option<I1>,
) -> Result<(), Error>
where
    I1: MutatedTransform<I2, S> + Clone,
    M: Mutator<I1, S>,
    S: MaybeHasClientPerfMonitor,
    Z: Evaluator<E, EM, I2, S>,
{
    let mut mutated_input = match scratch.take() {
        Some(mut buf) => {
            buf.clone_from(input);
            buf
        }
        None => input.clone(),
    };

    start_timer!(state);
    let mutated = mutator.mutate(state, &mut mutated_input)?;
    mark_feature_time!(state, PerfFeature::Mutate);

    if mutated == MutationResult::Skipped {
        *scratch = Some(mutated_input);
        return Ok(());
    }

    let (untransformed, post) = mutated_input.try_transform_into(state)?;
    let (_, corpus_id) = fuzzer.evaluate_filtered(state, executor, manager, &untransformed)?;
    *scratch = I1::recycle(untransformed);

    start_timer!(state);
    mutator.post_exec(state, corpus_id)?;
    post.post_exec(state, corpus_id)?;
    mark_feature_time!(state, PerfFeature::MutatePostExec);

    Ok(())
}

/// Runs `num` mutational iterations on the current corpus testcase, reusing `mutated_input`'s
/// allocation across iterations via `Clone::clone_from` and [`MutatedTransform::recycle`].
pub(super) fn perform_mutational_iterations<E, EM, I1, I2, M, S, Z>(
    mutator: &mut M,
    fuzzer: &mut Z,
    executor: &mut E,
    state: &mut S,
    manager: &mut EM,
    num: usize,
) -> Result<(), Error>
where
    I1: MutatedTransform<I2, S> + Clone,
    M: Mutator<I1, S>,
    S: HasCurrentTestcase<I2> + MaybeHasClientPerfMonitor,
    Z: Evaluator<E, EM, I2, S>,
{
    let mut testcase = state.current_testcase_mut()?;

    let Ok(input) = I1::try_transform_from(&mut testcase, state) else {
        return Ok(());
    };
    drop(testcase);
    mark_feature_time!(state, PerfFeature::GetInputFromCorpus);

    let mut scratch = None;
    for _ in 0..num {
        perform_mutational_step(
            mutator,
            fuzzer,
            executor,
            state,
            manager,
            &input,
            &mut scratch,
        )?;
    }

    Ok(())
}

/// A mutational stage that operates on multiple inputs, as returned by [`MultiMutator::multi_mutate`].
#[derive(Debug, Clone)]
pub struct MultiMutationalStage<E, EM, I, M, S, Z> {
    name: Cow<'static, str>,
    mutator: M,
    phantom: PhantomData<(E, EM, I, S, Z)>,
}

/// The unique id for multi mutational stage
static MULTI_MUTATIONAL_STAGE_ID: super::StageIdCounter = super::StageIdCounter::new();
/// The name for multi mutational stage
pub static MULTI_MUTATIONAL_STAGE_NAME: &str = "multimutational";

impl<E, EM, I, M, S, Z> Named for MultiMutationalStage<E, EM, I, M, S, Z> {
    fn name(&self) -> &Cow<'static, str> {
        &self.name
    }
}

impl<E, EM, I, M, S, Z> Stage<E, EM, S, Z> for MultiMutationalStage<E, EM, I, M, S, Z>
where
    I: Clone + MutatedTransform<I, S>,
    M: MultiMutator<I, S>,
    S: HasRand + HasNamedMetadata + HasCurrentTestcase<I> + HasCurrentCorpusId,
    Z: Evaluator<E, EM, I, S>,
{
    #[inline]
    fn perform(
        &mut self,
        fuzzer: &mut Z,
        executor: &mut E,
        state: &mut S,
        manager: &mut EM,
    ) -> Result<(), Error> {
        let mut testcase = state.current_testcase_mut()?;
        let Ok(input) = I::try_transform_from(&mut testcase, state) else {
            return Ok(());
        };
        drop(testcase);

        let generated = self.mutator.multi_mutate(state, &input, None)?;
        for new_input in generated {
            let (untransformed, post) = new_input.try_transform_into(state)?;
            let (_, corpus_id) =
                fuzzer.evaluate_filtered(state, executor, manager, &untransformed)?;
            self.mutator.multi_post_exec(state, corpus_id)?;
            post.post_exec(state, corpus_id)?;
        }

        Ok(())
    }
}

impl<E, EM, I, M, S, Z> Restartable<S> for MultiMutationalStage<E, EM, I, M, S, Z>
where
    S: HasMetadata + HasNamedMetadata + HasCurrentCorpusId,
{
    #[inline]
    fn should_restart(&mut self, state: &mut S) -> Result<bool, Error> {
        // Make sure we don't get stuck crashing on a single testcase
        RetryCountRestartHelper::should_restart(state, &self.name, 3)
    }

    #[inline]
    fn clear_progress(&mut self, state: &mut S) -> Result<(), Error> {
        RetryCountRestartHelper::clear_progress(state, &self.name)
    }
}

impl<E, EM, I, M, S, Z> MultiMutationalStage<E, EM, I, M, S, Z> {
    /// Creates a new [`MultiMutationalStage`]
    pub fn new(mutator: M) -> Self {
        Self::transforming(mutator)
    }
}

impl<E, EM, I, M, S, Z> MultiMutationalStage<E, EM, I, M, S, Z> {
    /// Creates a new transforming mutational stage
    pub fn transforming(mutator: M) -> Self {
        let stage_id = MULTI_MUTATIONAL_STAGE_ID.next();
        Self {
            name: Cow::Owned(
                MULTI_MUTATIONAL_STAGE_NAME.to_owned() + ":" + stage_id.to_string().as_str(),
            ),
            mutator,
            phantom: PhantomData,
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::{borrow::Cow, vec::Vec};

    use libafl_bolts::{Named, rands::StdRand};

    use super::{MutatedTransform, perform_mutational_iterations};
    use crate::{
        Error, StdFuzzer,
        corpus::{Corpus, CorpusId, HasCurrentCorpusId, InMemoryCorpus, Testcase},
        events::NopEventManager,
        executors::nop::NopExecutor,
        feedbacks::ConstFeedback,
        inputs::{BytesInput, GeneralizedInputMetadata},
        mutators::{MutationResult, Mutator},
        schedulers::QueueScheduler,
        state::{HasCorpus, StdState},
    };

    #[derive(Default)]
    struct TrackingMutator {
        call: usize,
        buf: Option<(*const u8, usize)>,
    }

    impl Named for TrackingMutator {
        fn name(&self) -> &Cow<'static, str> {
            static NAME: Cow<'static, str> = Cow::Borrowed("TrackingMutator");
            &NAME
        }
    }

    impl<S> Mutator<BytesInput, S> for TrackingMutator {
        fn mutate(&mut self, _s: &mut S, input: &mut BytesInput) -> Result<MutationResult, Error> {
            assert_eq!(input.as_ref(), b"seed");
            let idx = self.call;
            self.call += 1;
            if idx == 0 {
                input.as_mut().reserve(256);
                self.buf = Some((input.as_ref().as_ptr(), input.as_ref().capacity()));
                input.as_mut().extend_from_slice(b"_0");
                return Ok(MutationResult::Mutated);
            }
            let cur = Some((input.as_ref().as_ptr(), input.as_ref().capacity()));
            assert_eq!(cur, self.buf);
            if idx == 1 {
                return Ok(MutationResult::Skipped);
            }
            input.as_mut().extend_from_slice(b"_2");
            Ok(MutationResult::Mutated)
        }

        fn post_exec(&mut self, _s: &mut S, _id: Option<CorpusId>) -> Result<(), Error> {
            Ok(())
        }
    }

    #[test]
    fn mutated_transform_recycle_and_stage_buffer_reuse() {
        type S =
            StdState<InMemoryCorpus<BytesInput>, BytesInput, StdRand, InMemoryCorpus<BytesInput>>;

        let none = <GeneralizedInputMetadata as MutatedTransform<BytesInput, S>>::recycle(
            BytesInput::new(b"a".to_vec()),
        );
        assert!(none.is_none());

        let (mut fb, mut obj) = (ConstFeedback::new(true), ());
        let mut corpus = InMemoryCorpus::new();
        let id = corpus
            .add(Testcase::new(BytesInput::new(b"seed".to_vec())))
            .unwrap();
        let sol = InMemoryCorpus::new();
        let mut st: S =
            StdState::new(StdRand::with_seed(0), corpus, sol, &mut fb, &mut obj).unwrap();
        st.set_corpus_id(id).unwrap();

        let mut fuzzer = StdFuzzer::new(QueueScheduler::new(), fb, obj);
        let (mut exec, mut mgr) = (NopExecutor::ok(), NopEventManager::new());
        let mut mutator = TrackingMutator::default();
        perform_mutational_iterations(&mut mutator, &mut fuzzer, &mut exec, &mut st, &mut mgr, 3)
            .unwrap();

        assert_eq!(mutator.call, 3);
        let stored: Vec<Vec<u8>> = st
            .corpus()
            .ids()
            .map(|cid| st.corpus().cloned_input_for_id(cid).unwrap().into())
            .collect();
        // Neither seed nor newly stored corpus entries may be aliased/clobbered by recycled buffers.
        assert_eq!(stored, [b"seed".as_slice(), b"seed_0", b"seed_2"]);
    }
}
