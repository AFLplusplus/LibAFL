//! The replay stage can scan all inputs and executes them once per input

use alloc::{
    borrow::{Cow, ToOwned},
    string::ToString,
    vec::Vec,
};
use core::marker::PhantomData;

use hashbrown::HashSet;
use libafl_bolts::{Named, impl_serdeany};
use serde::{Deserialize, Serialize};

use crate::{
    Error, Evaluator, HasMetadata,
    corpus::{Corpus, CorpusId},
    stages::{Restartable, Stage},
    state::{HasCorpus, HasSolutions},
};

/// Replay all inputs
#[derive(Debug)]
pub struct ReplayStage<H, I> {
    name: Cow<'static, str>,
    phantom: PhantomData<I>,
    hook: H,
}

/// A hook for the replay stage
pub trait ReplayHook<I, S> {
    /// Called before the execution of the input
    fn pre_exec(&mut self, state: &mut S, input: &I, id: CorpusId) -> Result<(), Error>;

    /// Called after the execution of the input
    fn post_exec(&mut self, state: &mut S, input: &I, id: CorpusId) -> Result<(), Error>;
}

impl<I, S> ReplayHook<I, S> for () {
    fn pre_exec(&mut self, _state: &mut S, _input: &I, _id: CorpusId) -> Result<(), Error> {
        Ok(())
    }

    fn post_exec(&mut self, _state: &mut S, _input: &I, _id: CorpusId) -> Result<(), Error> {
        Ok(())
    }
}

impl<I> Default for ReplayStage<(), I> {
    fn default() -> Self {
        Self::new()
    }
}

impl<H, I> Named for ReplayStage<H, I> {
    fn name(&self) -> &Cow<'static, str> {
        &self.name
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
/// Maintains the list of processed corpus or solution entries till now
pub struct ReplayRestarterMetadata {
    done_corpus: HashSet<CorpusId>,
    done_solution: HashSet<CorpusId>,
}

impl_serdeany!(ReplayRestarterMetadata);

impl ReplayRestarterMetadata {
    /// constructor
    #[must_use]
    pub fn new() -> Self {
        Self {
            done_corpus: HashSet::default(),
            done_solution: HashSet::default(),
        }
    }

    /// clear history
    pub fn clear(&mut self) {
        self.done_corpus.clear();
        self.done_solution.clear();
    }

    /// check we've scaned this corpus entry
    pub fn corpus_probe(&mut self, id: &CorpusId) -> bool {
        self.done_corpus.contains(id)
    }

    /// check we've scaned this solution entry
    pub fn solution_probe(&mut self, id: &CorpusId) -> bool {
        self.done_solution.contains(id)
    }

    /// mark this corpus entry as finished
    pub fn corpus_finish(&mut self, id: CorpusId) {
        self.done_corpus.insert(id);
    }

    /// mark this solution entry as finished
    pub fn solution_finish(&mut self, id: CorpusId) {
        self.done_solution.insert(id);
    }
}

/// The counter for giving this stage unique id
static REPLAY_STAGE_ID: super::StageIdCounter = super::StageIdCounter::new();
/// The name for tracing stage
pub static REPLAY_STAGE_NAME: &str = "tracing";

impl<I> ReplayStage<(), I> {
    #[must_use]
    /// Create a new replay stage
    pub fn new() -> Self {
        Self::with_hook(())
    }
}

impl<H, I> ReplayStage<H, I> {
    #[must_use]
    /// Create a new replay stage with a hook
    pub fn with_hook(hook: H) -> Self {
        let stage_id = REPLAY_STAGE_ID.next();

        Self {
            name: Cow::Owned(REPLAY_STAGE_NAME.to_owned() + ":" + stage_id.to_string().as_ref()),
            phantom: PhantomData,
            hook,
        }
    }

    fn replay_entries<C, E, EM, S, Z>(
        &mut self,
        fuzzer: &mut Z,
        executor: &mut E,
        state: &mut S,
        manager: &mut EM,
        get_corpus: fn(&S) -> &C,
        is_solution: bool,
    ) -> Result<(), Error>
    where
        C: Corpus<I>,
        S: HasMetadata,
        Z: Evaluator<E, EM, I, S>,
        I: Clone,
        H: ReplayHook<I, S>,
    {
        let label = if is_solution { "solution" } else { "corpus" };
        let ids: Vec<CorpusId> = get_corpus(state).ids().collect();
        for id in ids {
            {
                let helper = state.metadata_mut::<ReplayRestarterMetadata>()?;
                let seen = if is_solution {
                    !helper.done_solution.insert(id)
                } else {
                    !helper.done_corpus.insert(id)
                };
                if seen {
                    continue;
                }
            }

            log::info!("Replaying {label}: {id}");
            let input = {
                let corpus = get_corpus(state);
                let mut tc = corpus.get(id)?.borrow_mut();
                tc.load_input(corpus)?.clone()
            };

            self.hook.pre_exec(state, &input, id)?;
            fuzzer.evaluate_input(state, executor, manager, &input)?;
            self.hook.post_exec(state, &input, id)?;
        }
        Ok(())
    }
}

impl<E, EM, H, I, S, Z> Stage<E, EM, S, Z> for ReplayStage<H, I>
where
    S: HasCorpus<I> + HasSolutions<I> + HasMetadata,
    Z: Evaluator<E, EM, I, S>,
    I: Clone,
    H: ReplayHook<I, S>,
{
    #[inline]
    fn perform(
        &mut self,
        fuzzer: &mut Z,
        executor: &mut E,
        state: &mut S,
        manager: &mut EM,
    ) -> Result<(), Error> {
        self.replay_entries(fuzzer, executor, state, manager, S::corpus, false)?;
        self.replay_entries(fuzzer, executor, state, manager, S::solutions, true)?;
        log::info!("DONE :)");
        Ok(())
    }
}

impl<H, I, S> Restartable<S> for ReplayStage<H, I>
where
    S: HasMetadata,
{
    fn should_restart(&mut self, state: &mut S) -> Result<bool, Error> {
        state.metadata_or_insert_with(ReplayRestarterMetadata::default);
        Ok(true)
    }

    fn clear_progress(&mut self, state: &mut S) -> Result<(), Error> {
        state.remove_metadata::<ReplayRestarterMetadata>();
        Ok(())
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use alloc::vec::Vec;
    use std::fs;

    use libafl_bolts::rands::StdRand;

    use super::{ReplayHook, ReplayStage};
    use crate::{
        Error, StdFuzzer,
        corpus::{Corpus, CorpusId, InMemoryCorpus, OnDiskCorpus, Testcase},
        events::NopEventManager,
        executors::nop::NopExecutor,
        inputs::{BytesInput, HasMutatorBytes},
        schedulers::QueueScheduler,
        stages::{Restartable, Stage},
        state::{HasSolutions, StdState},
    };

    struct CollectHook(Vec<Vec<u8>>);

    impl<S> ReplayHook<BytesInput, S> for CollectHook {
        fn pre_exec(
            &mut self,
            _state: &mut S,
            input: &BytesInput,
            _id: CorpusId,
        ) -> Result<(), Error> {
            self.0.push(input.mutator_bytes().to_vec());
            Ok(())
        }
        fn post_exec(
            &mut self,
            _state: &mut S,
            _input: &BytesInput,
            _id: CorpusId,
        ) -> Result<(), Error> {
            Ok(())
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn replay_loads_solutions_from_solutions_corpus() {
        #[cfg(not(feature = "serdeany_autoreg"))]
        unsafe {
            super::ReplayRestarterMetadata::register();
        }

        let dir = std::env::temp_dir().join(format!("libafl_replay_sol_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let solutions = OnDiskCorpus::<BytesInput>::no_meta(&dir).unwrap();
        let mut state = StdState::new(
            StdRand::with_seed(0),
            InMemoryCorpus::<BytesInput>::new(),
            solutions,
            &mut (),
            &mut (),
        )
        .unwrap();
        state
            .solutions_mut()
            .add(Testcase::new(BytesInput::new(b"crash!".to_vec())))
            .unwrap();

        let mut fuzzer = StdFuzzer::new(QueueScheduler::new(), (), ());
        let (mut executor, mut mgr) = (NopExecutor::ok(), NopEventManager::new());
        let mut stage = ReplayStage::with_hook(CollectHook(Vec::new()));
        assert!(stage.should_restart(&mut state).unwrap());
        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();
        stage.clear_progress(&mut state).unwrap();

        assert_eq!(stage.hook.0, vec![b"crash!".to_vec()]);
        let _ = fs::remove_dir_all(&dir);
    }
}
