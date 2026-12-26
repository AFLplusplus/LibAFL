//! The [`SyncFromDiskStage`] is a stage that imports inputs from disk for e.g. sync with AFL

use alloc::{
    borrow::{Cow, ToOwned},
    collections::VecDeque,
    vec::Vec,
};
use core::{marker::PhantomData, time::Duration};
use std::path::{Path, PathBuf};

use hashbrown::HashSet;
use libafl_bolts::{
    Named, current_time,
    fs::find_new_files_rec,
    shmem::{ShMem, ShMemProvider},
};
use serde::{Deserialize, Serialize};

use crate::{
    Error, HasMetadata, HasNamedMetadata,
    corpus::{Corpus, CorpusId, HasCurrentCorpusId},
    events::{Event, EventConfig, EventFirer, EventWithStats, llmp::LlmpEventConverter},
    executors::{Executor, ExitKind, HasObservers},
    fuzzer::{Evaluator, EvaluatorObservers, ExecutionProcessor, HasObjective},
    inputs::{Input, InputConverter},
    stages::{Restartable, RetryCountRestartHelper, Stage},
    state::{
        HasCorpus, HasCurrentTestcase, HasExecutions, HasRand, HasSolutions,
        MaybeHasClientPerfMonitor, Stoppable,
    },
};

/// Default name for `SyncFromDiskStage`; derived from AFL++
pub const SYNC_FROM_DISK_STAGE_NAME: &str = "sync";

/// Metadata used to store information about disk sync time
#[cfg_attr(
    any(not(feature = "serdeany_autoreg"), miri),
    expect(clippy::unsafe_derive_deserialize)
)] // for SerdeAny
#[derive(Serialize, Deserialize, Debug)]
pub struct SyncFromDiskMetadata {
    /// The last time the sync was done
    pub last_time: Duration,
    /// The paths that are left to sync, stored deduplicated in first-seen (FIFO) order so
    /// [`SyncFromDiskStage`] pops and evaluates them from the front.
    pub left_to_sync: VecDeque<PathBuf>,
}

libafl_bolts::impl_serdeany!(SyncFromDiskMetadata);

impl SyncFromDiskMetadata {
    /// Create a new [`struct@SyncFromDiskMetadata`]
    #[must_use]
    pub fn new(last_time: Duration, left_to_sync: impl Into<VecDeque<PathBuf>>) -> Self {
        Self {
            last_time,
            left_to_sync: left_to_sync.into(),
        }
    }
}

/// A stage that loads testcases from disk to sync with other fuzzers such as AFL++
/// When syncing, the stage will ignore [`Error::InvalidInput`] and will skip the file.
#[derive(Debug)]
pub struct SyncFromDiskStage<CB, E, EM, I, S, Z> {
    name: Cow<'static, str>,
    sync_dirs: Vec<PathBuf>,
    load_callback: CB,
    interval: Duration,
    phantom: PhantomData<(E, EM, I, S, Z)>,
}

impl<CB, E, EM, I, S, Z> Named for SyncFromDiskStage<CB, E, EM, I, S, Z> {
    fn name(&self) -> &Cow<'static, str> {
        &self.name
    }
}

impl<CB, E, EM, I, S, Z> Stage<E, EM, S, Z> for SyncFromDiskStage<CB, E, EM, I, S, Z>
where
    CB: FnMut(&mut Z, &mut S, &Path) -> Result<I, Error>,
    Z: Evaluator<E, EM, I, S>,
    S: HasCorpus<I>
        + HasRand
        + HasMetadata
        + HasNamedMetadata
        + HasCurrentCorpusId
        + MaybeHasClientPerfMonitor,
{
    #[inline]
    fn perform(
        &mut self,
        fuzzer: &mut Z,
        executor: &mut E,
        state: &mut S,
        manager: &mut EM,
    ) -> Result<(), Error> {
        let last = state
            .metadata_map()
            .get::<SyncFromDiskMetadata>()
            .map(|m| m.last_time);

        if let Some(last) = last
            && current_time().saturating_sub(last) < self.interval
        {
            return Ok(());
        }

        let new_max_time = current_time();

        let mut new_files = vec![];
        for dir in &self.sync_dirs {
            log::debug!("Syncing from dir: {}", dir.display());
            let new_dir_files = find_new_files_rec(dir, &last)?;
            new_files.extend(new_dir_files);
        }

        // Single-dir `find_new_files_rec` yields distinct paths; deduplicate multi-dir syncs in FIFO order.
        if self.sync_dirs.len() > 1 && new_files.len() > 1 {
            let mut seen = HashSet::with_capacity(new_files.len());
            let mut keep = new_files
                .iter()
                .map(|p| seen.insert(p.as_path()))
                .collect::<Vec<_>>()
                .into_iter();
            drop(seen);
            new_files.retain(|_| keep.next().unwrap_or(false));
        }
        let sync_from_disk_metadata = state
            .metadata_or_insert_with(|| SyncFromDiskMetadata::new(new_max_time, VecDeque::new()));
        sync_from_disk_metadata.last_time = new_max_time;
        sync_from_disk_metadata.left_to_sync = VecDeque::from(new_files);

        // Iterate over the paths of files left to sync in first-seen (FIFO) order via `pop_front()`.
        // By keeping track of these files, we ensure that no file is missed during synchronization,
        // even in the event of a target restart.
        log::debug!(
            "Number of files to sync: {:?}",
            sync_from_disk_metadata.left_to_sync.len()
        );
        while let Some(path) = state
            .metadata_mut::<SyncFromDiskMetadata>()?
            .left_to_sync
            .pop_front()
        {
            // Removing each path from `left_to_sync` before evaluating
            // prevents duplicate processing and ensures that each file is evaluated only once. This approach helps
            // avoid potential infinite loops that may occur if a file is an objective or an invalid input.
            let input = match (self.load_callback)(fuzzer, state, &path) {
                Ok(input) => input,
                Err(Error::InvalidInput(reason, _)) => {
                    log::warn!(
                        "Invalid input found in {} when syncing; reason {reason}; skipping;",
                        path.display()
                    );
                    continue;
                }
                Err(e) => return Err(e),
            };
            log::debug!("Syncing and evaluating {}", path.display());
            fuzzer.evaluate_input(state, executor, manager, &input)?;
        }

        Ok(())
    }
}

impl<CB, E, EM, I, S, Z> Restartable<S> for SyncFromDiskStage<CB, E, EM, I, S, Z>
where
    S: HasMetadata + HasNamedMetadata + HasCurrentCorpusId,
{
    #[inline]
    fn should_restart(&mut self, state: &mut S) -> Result<bool, Error> {
        // TODO: Needs proper crash handling for when an imported testcase crashes
        // For now, Make sure we don't get stuck crashing on this testcase
        RetryCountRestartHelper::no_retry(state, &self.name)
    }

    #[inline]
    fn clear_progress(&mut self, state: &mut S) -> Result<(), Error> {
        RetryCountRestartHelper::clear_progress(state, &self.name)
    }
}

impl<CB, E, EM, I, S, Z> SyncFromDiskStage<CB, E, EM, I, S, Z> {
    /// Creates a new [`SyncFromDiskStage`]
    /// To skip a file, you can return [`Error::invalid_input()`] from the provided `load_callback`
    #[must_use]
    pub fn new(sync_dirs: Vec<PathBuf>, load_callback: CB, interval: Duration, name: &str) -> Self {
        Self {
            name: Cow::Owned(SYNC_FROM_DISK_STAGE_NAME.to_owned() + ":" + name),
            phantom: PhantomData,
            sync_dirs,
            interval,
            load_callback,
        }
    }
}

/// Function type when the callback in `SyncFromDiskStage` is not a lambda
pub type SyncFromDiskFunction<I, S, Z> = fn(&mut Z, &mut S, &Path) -> Result<I, Error>;

impl<E, EM, I, S, Z> SyncFromDiskStage<SyncFromDiskFunction<I, S, Z>, E, EM, I, S, Z>
where
    I: Input,
    S: HasCorpus<I>,
    Z: Evaluator<E, EM, I, S>,
{
    /// Creates a new [`SyncFromDiskStage`] invoking `Input::from_file` to load inputs
    #[must_use]
    pub fn with_from_file(sync_dirs: Vec<PathBuf>, interval: Duration) -> Self {
        fn load_callback<I, S, Z>(_: &mut Z, _: &mut S, p: &Path) -> Result<I, Error>
        where
            I: Input,
            S: HasCorpus<I>,
        {
            Input::from_file(p)
        }
        Self {
            interval,
            name: Cow::Borrowed(SYNC_FROM_DISK_STAGE_NAME),
            sync_dirs,
            load_callback: load_callback::<_, _, _>,
            phantom: PhantomData,
        }
    }
}

/// Metadata used to store information about the last sent testcase with `SyncFromBrokerStage`
#[cfg_attr(
    any(not(feature = "serdeany_autoreg"), miri),
    expect(clippy::unsafe_derive_deserialize)
)] // for SerdeAny
#[derive(Serialize, Deserialize, Debug)]
pub struct SyncFromBrokerMetadata {
    /// The `CorpusId` of the last sent testcase
    pub last_id: Option<CorpusId>,
}

libafl_bolts::impl_serdeany!(SyncFromBrokerMetadata);

impl SyncFromBrokerMetadata {
    /// Create a new [`struct@SyncFromBrokerMetadata`]
    #[must_use]
    pub fn new(last_id: Option<CorpusId>) -> Self {
        Self { last_id }
    }
}

/// A stage that loads testcases from disk to sync with other fuzzers such as AFL++
#[derive(Debug)]
pub struct SyncFromBrokerStage<I, IC, ICB, S, SHM, SP> {
    client: LlmpEventConverter<I, IC, ICB, S, SHM, SP>,
}

impl<E, EM, I, IC, ICB, DI, S, SHM, SP, Z> Stage<E, EM, S, Z>
    for SyncFromBrokerStage<I, IC, ICB, S, SHM, SP>
where
    DI: Input,
    EM: EventFirer<I, S>,
    E: HasObservers + Executor<EM, I, S, Z>,
    for<'a> E::Observers: Deserialize<'a>,
    I: Input + Clone,
    IC: InputConverter<S, From = I, To = DI>,
    ICB: InputConverter<S, From = DI, To = I>,
    S: HasExecutions
        + HasRand
        + HasMetadata
        + HasSolutions<I>
        + HasCurrentTestcase<I>
        + Stoppable
        + MaybeHasClientPerfMonitor,
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
    Z: EvaluatorObservers<E, EM, I, S> + ExecutionProcessor<EM, I, E::Observers, S> + HasObjective,
{
    #[inline]
    fn perform(
        &mut self,
        fuzzer: &mut Z,
        executor: &mut E,
        state: &mut S,
        manager: &mut EM,
    ) -> Result<(), Error> {
        if self.client.can_convert() {
            let last_id = state
                .metadata_map()
                .get::<SyncFromBrokerMetadata>()
                .and_then(|m| m.last_id);

            let mut cur_id =
                last_id.map_or_else(|| state.corpus().first(), |id| state.corpus().next(id));

            while let Some(id) = cur_id {
                let input = state.corpus().cloned_input_for_id(id)?;
                let corpus_size = state.corpus().count();

                self.client.fire(
                    state,
                    EventWithStats::with_current_time(
                        Event::NewTestcase {
                            input,
                            observers_buf: None,
                            exit_kind: ExitKind::Ok,
                            corpus_size,
                            client_config: EventConfig::AlwaysUnique,
                            forward_id: None,
                            #[cfg(all(unix, feature = "multi_machine"))]
                            node_id: None,
                        },
                        *state.executions(),
                    ),
                )?;

                cur_id = state.corpus().next(id);
            }

            let last = state.corpus().last();
            if last_id.is_none() {
                state
                    .metadata_map_mut()
                    .insert(SyncFromBrokerMetadata::new(last));
            } else {
                state
                    .metadata_map_mut()
                    .get_mut::<SyncFromBrokerMetadata>()
                    .unwrap()
                    .last_id = last;
            }
        }

        self.client.process(fuzzer, state, executor, manager)?;
        Ok(())
    }
}

impl<I, IC, ICB, S, SHM, SP> Restartable<S> for SyncFromBrokerStage<I, IC, ICB, S, SHM, SP> {
    #[inline]
    fn should_restart(&mut self, _state: &mut S) -> Result<bool, Error> {
        // No restart handling needed - does not execute the target.
        Ok(true)
    }

    #[inline]
    fn clear_progress(&mut self, _state: &mut S) -> Result<(), Error> {
        // Not needed - does not execute the target.
        Ok(())
    }
}

impl<I, IC, ICB, S, SHM, SP> SyncFromBrokerStage<I, IC, ICB, S, SHM, SP> {
    /// Creates a new [`SyncFromBrokerStage`]
    #[must_use]
    pub fn new(client: LlmpEventConverter<I, IC, ICB, S, SHM, SP>) -> Self {
        Self { client }
    }
}

#[cfg(test)]
mod tests {
    use alloc::{collections::VecDeque, vec::Vec};
    use core::time::Duration;
    use std::{fs, path::PathBuf};

    use libafl_bolts::rands::StdRand;

    use super::{SyncFromDiskMetadata, SyncFromDiskStage};
    use crate::{
        HasMetadata, StdFuzzer,
        corpus::{Corpus, InMemoryCorpus},
        events::NopEventManager,
        executors::nop::NopExecutor,
        feedbacks::ConstFeedback,
        inputs::{BytesInput, Input},
        schedulers::QueueScheduler,
        stages::Stage,
        state::{HasCorpus, StdState},
    };

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn sync_from_disk_preserves_first_seen_order_and_deduplicates() {
        #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
        {
            static REG: std::sync::Once = std::sync::Once::new();
            // SAFETY: non-autoreg tests run single-threaded.
            REG.call_once(|| unsafe {
                libafl_bolts::serdeany::RegistryBuilder::register::<SyncFromDiskMetadata>();
            });
        }

        let root = std::env::temp_dir().join(format!("libafl_sync_dedup_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let _guard = TempDirGuard(root.clone());

        let (d1, d2) = (root.join("d1"), root.join("d2"));
        let d1_sub = d1.join("sub");
        for (dir, name, data) in [(&d1_sub, "a", b"aaa"), (&d2, "b", b"bbb")] {
            fs::create_dir_all(dir).unwrap();
            fs::write(dir.join(name), data).unwrap();
        }
        let (fa, fb) = (d1_sub.join("a"), d2.join("b"));

        let (mut fb_true, mut obj) = (ConstFeedback::new(true), ());
        let (c, s) = (InMemoryCorpus::new(), InMemoryCorpus::new());
        let mut st = StdState::new(StdRand::with_seed(1), c, s, &mut fb_true, &mut obj).unwrap();
        let mut fuzzer = StdFuzzer::new(QueueScheduler::new(), fb_true, obj);
        let (mut exec, mut mgr) = (NopExecutor::ok(), NopEventManager::new());

        let (mut visited, mut remaining) = (Vec::new(), Vec::new());
        let mut stage = SyncFromDiskStage::new(
            vec![d1, d2.clone(), d1_sub, d2],
            |_: &mut _, s: &mut StdState<_, _, _, _>, p: &std::path::Path| {
                visited.push(p.to_path_buf());
                let meta = s.metadata::<SyncFromDiskMetadata>().unwrap();
                remaining.push(meta.left_to_sync.clone());
                BytesInput::from_file(p)
            },
            Duration::ZERO,
            "test",
        );
        stage
            .perform(&mut fuzzer, &mut exec, &mut st, &mut mgr)
            .unwrap();

        let corpus_bytes = |st: &StdState<InMemoryCorpus<BytesInput>, _, _, _>| -> Vec<Vec<u8>> {
            let c = st.corpus();
            c.ids()
                .map(|id| c.cloned_input_for_id(id).unwrap().into())
                .collect()
        };
        assert_eq!(visited, vec![fa.clone(), fb.clone()]);
        assert_eq!(remaining, vec![VecDeque::from([fb]), VecDeque::new()]);
        assert_eq!(corpus_bytes(&st), [b"aaa", b"bbb"]);
        assert_eq!(
            SyncFromDiskMetadata::new(Duration::ZERO, vec![fa])
                .left_to_sync
                .len(),
            1
        );

        // Single-dir sync skips dedup and still loads all files.
        st.remove_metadata::<SyncFromDiskMetadata>();
        let mut single = SyncFromDiskStage::with_from_file(vec![root], Duration::ZERO);
        single
            .perform(&mut fuzzer, &mut exec, &mut st, &mut mgr)
            .unwrap();
        let mut all = corpus_bytes(&st);
        all.sort();
        assert_eq!(all, [b"aaa", b"aaa", b"bbb", b"bbb"]);
    }
}
