//! The [`SyncFromDiskStage`] is a stage that imports inputs from disk for e.g. sync with AFL

use alloc::{
    borrow::{Cow, ToOwned},
    vec::Vec,
};
use core::{marker::PhantomData, time::Duration};
use std::path::{Path, PathBuf};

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
    /// The paths that are left to sync, the next one last
    pub left_to_sync: Vec<PathBuf>,
}

libafl_bolts::impl_serdeany!(SyncFromDiskMetadata);

impl SyncFromDiskMetadata {
    /// Create a new [`struct@SyncFromDiskMetadata`]
    #[must_use]
    pub fn new(last_time: Duration, left_to_sync: Vec<PathBuf>) -> Self {
        Self {
            last_time,
            left_to_sync,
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
        let metadata = state.metadata_map().get::<SyncFromDiskMetadata>();
        if metadata.is_none_or(|m| m.left_to_sync.is_empty()) {
            let last = metadata.map(|m| m.last_time);
            let new_max_time = current_time();
            if last.is_some_and(|last| new_max_time.saturating_sub(last) < self.interval) {
                return Ok(());
            }

            let mut new_files = vec![];
            for dir in &self.sync_dirs {
                log::debug!("Syncing from dir: {}", dir.display());
                new_files.extend(find_new_files_rec(dir, &last)?);
            }
            log::debug!("Number of files to sync: {:?}", new_files.len());
            if new_files.is_empty() {
                if let Some(meta) = state.metadata_map_mut().get_mut::<SyncFromDiskMetadata>() {
                    meta.last_time = new_max_time;
                } else {
                    state.add_metadata(SyncFromDiskMetadata::new(new_max_time, new_files));
                }
                return Ok(());
            }
            new_files.reverse();
            state.add_metadata(SyncFromDiskMetadata::new(new_max_time, new_files));
        }

        // Each path leaves `left_to_sync` before it is evaluated. If the target crashes, the stage
        // resumes with the remaining files, and no file is missed or evaluated twice.
        while let Some(path) = state
            .metadata_mut::<SyncFromDiskMetadata>()?
            .left_to_sync
            .pop()
        {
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
        // Resuming the queue is not a retry, as the file that crashed already left it.
        let resume = state.has_named_metadata::<RetryCountRestartHelper>(&self.name)
            && state
                .metadata_map()
                .get::<SyncFromDiskMetadata>()
                .is_some_and(|m| !m.left_to_sync.is_empty());
        Ok(resume || RetryCountRestartHelper::no_retry(state, &self.name)?)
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
    use alloc::{
        string::{String, ToString},
        vec::Vec,
    };
    use core::time::Duration;
    use std::{
        fs::{self, File},
        path::Path,
        time::SystemTime,
    };

    use libafl_bolts::current_time;

    use super::{SyncFromDiskMetadata, SyncFromDiskStage};
    use crate::{
        Error, HasMetadata, StdFuzzer,
        corpus::{Corpus, HasCurrentCorpusId, Testcase},
        events::NopEventManager,
        executors::nop::NopExecutor,
        inputs::NopInput,
        schedulers::QueueScheduler,
        stages::RestartableStage,
        state::{HasCorpus, StdState},
    };

    const FILES: [&str; 4] = ["crash_0", "crash_1", "ok_0", "ok_1"];

    /// Restarts a sync stage until it is done, with `queued` files already in the queue.
    /// Returns the names of all loaded files.
    fn sync(test: &str, queued: &[&str]) -> Vec<String> {
        #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
        // # Safety
        // Tests without `serdeany_autoreg` run on a single thread.
        unsafe {
            SyncFromDiskMetadata::register();
            crate::stages::RetryCountRestartHelper::register();
        }

        let dir = std::env::temp_dir().join(format!("libafl_{test}_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        for file in FILES {
            // Files from the future are new in every scan.
            let modified = SystemTime::now() + Duration::from_secs(600);
            let file = File::create(dir.join(file)).unwrap();
            file.set_len(1).unwrap();
            file.set_modified(modified).unwrap();
        }

        let mut state = StdState::nop().unwrap();
        let id = state.corpus_mut().add(Testcase::new(NopInput {})).unwrap();
        state.set_corpus_id(id).unwrap();
        if !queued.is_empty() {
            let queued = queued.iter().map(|file| dir.join(file)).collect();
            state.add_metadata(SyncFromDiskMetadata::new(current_time(), queued));
        }

        let mut loaded = vec![];
        let load = |_: &mut _, _: &mut _, path: &Path| {
            let name = path.file_name().unwrap().to_str().unwrap().to_string();
            loaded.push(name.clone());
            if name.starts_with("crash") {
                return Err(Error::unknown(name));
            }
            Ok(NopInput {})
        };
        let mut stage = SyncFromDiskStage::new(vec![dir.clone()], load, Duration::ZERO, test);
        let mut fuzzer = StdFuzzer::new(QueueScheduler::new(), (), ());
        let (mut executor, mut manager) = (NopExecutor::ok(), NopEventManager::new());
        let done = (0..=FILES.len()).any(|_| {
            stage
                .perform_restartable(&mut fuzzer, &mut executor, &mut state, &mut manager)
                .is_ok()
        });
        fs::remove_dir_all(dir).unwrap();
        assert!(done, "still crashing");
        loaded.sort();
        loaded
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn crashing_files_are_skipped() {
        assert_eq!(sync("sync_crash", &[]), FILES);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn queued_files_are_synced_first() {
        assert_eq!(sync("sync_queued", &["ok_0"]), ["ok_0"]);
    }
}
