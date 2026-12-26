//! The calibration stage. The fuzzer measures the average exec time and the bitmap size.

use alloc::{
    borrow::{Cow, ToOwned},
    string::ToString,
    vec::Vec,
};
use core::{fmt::Debug, marker::PhantomData, time::Duration};

use hashbrown::HashSet;
use libafl_bolts::{AsIter, Named, current_time, impl_serdeany, tuples::Handle};
use num_traits::Bounded;
use serde::{Deserialize, Serialize};

use crate::{
    Error, HasMetadata, HasNamedMetadata, HasScheduler,
    corpus::{Corpus, EnableDisableCorpus, HasCurrentCorpusId, SchedulerTestcaseMetadata},
    events::{Event, EventFirer, EventWithStats, LogSeverity},
    executors::{Executor, ExitKind, HasObservers},
    feedbacks::{HasObserverHandle, map::MapFeedbackMetadata},
    fuzzer::Evaluator,
    inputs::Input,
    monitors::stats::{
        AggregatorOps, UserStats, UserStatsValue, user_stats::TAG_CALIBRATE_STABILITY,
    },
    observers::{MapObserver, ObserversTuple},
    schedulers::powersched::SchedulerMetadata,
    stages::{Restartable, RetryCountRestartHelper, Stage},
    state::{HasCorpus, HasCurrentTestcase, HasExecutions},
};

/// AFL++'s `CAL_CYCLES_FAST` + 1
const CAL_STAGE_START: usize = 4;
/// AFL++'s `CAL_CYCLES` + 1
const CAL_STAGE_MAX: usize = 8;

/// Default name for `CalibrationStage`; derived from AFL++
pub const CALIBRATION_STAGE_NAME: &str = "calibration";

/// The metadata to keep unstable entries
/// Formula is same as AFL++: number of unstable entries divided by the number of filled entries.
#[cfg_attr(
    any(not(feature = "serdeany_autoreg"), miri),
    expect(clippy::unsafe_derive_deserialize)
)] // for SerdeAny
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct UnstableEntriesMetadata {
    unstable_entries: HashSet<usize>,
    filled_entries_count: usize,
}
impl_serdeany!(UnstableEntriesMetadata);

/// Metadata to mark a testcase as disabled in the calibration stage due to crash or timeout.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct DisabledInCalibrationStageMetadata;
impl_serdeany!(DisabledInCalibrationStageMetadata);

impl UnstableEntriesMetadata {
    #[must_use]
    /// Create a new [`struct@UnstableEntriesMetadata`]
    pub fn new() -> Self {
        Self {
            unstable_entries: HashSet::new(),
            filled_entries_count: 0,
        }
    }

    /// Getter
    #[must_use]
    pub fn unstable_entries(&self) -> &HashSet<usize> {
        &self.unstable_entries
    }

    /// Getter
    #[must_use]
    pub fn filled_entries_count(&self) -> usize {
        self.filled_entries_count
    }
}

impl Default for UnstableEntriesMetadata {
    fn default() -> Self {
        Self::new()
    }
}

/// Runs the target with pre and post execution hooks and returns the exit kind and duration.
pub fn run_target_with_timing<E, EM, Z, S, OT, I>(
    fuzzer: &mut Z,
    executor: &mut E,
    state: &mut S,
    mgr: &mut EM,
    input: &I,
    had_errors: bool,
) -> Result<(ExitKind, Duration, bool), Error>
where
    OT: ObserversTuple<I, S>,
    E: Executor<EM, I, S, Z> + HasObservers<Observers = OT>,
    EM: EventFirer<I, S>,
    I: Input,
    S: HasExecutions,
{
    executor.observers_mut().pre_exec_all(state, input)?;

    let start = current_time();
    let exit_kind = executor.run_target(fuzzer, state, mgr, input)?;
    let mut has_errors = had_errors;
    if exit_kind != ExitKind::Ok && !had_errors {
        mgr.log(
            state,
            LogSeverity::Warn,
            "Corpus entry errored on execution!".into(),
        )?;

        has_errors = true;
    }
    let duration = current_time().checked_sub(start).ok_or_else(|| {
        Error::illegal_state(format!(
            "The time seems to have jumped in CalibrationStage! {start:?}"
        ))
    })?;

    executor
        .observers_mut()
        .post_exec_all(state, input, &exit_kind)?;

    Ok((exit_kind, duration, has_errors))
}

#[inline]
fn record_unstable_entries<T>(
    first: &[T],
    cur: &[T],
    history: &mut [T],
    base: usize,
    num_covered: &mut usize,
    unstable_entries: &mut Vec<usize>,
) where
    T: Bounded + Default + PartialEq,
{
    for (j, ((f, c), h)) in first.iter().zip(cur).zip(history.iter_mut()).enumerate() {
        if *f != *c && *h != T::max_value() {
            // If we just hit a history map entry that was not covered before, but is now flagged as flaky,
            // we need to make sure the `num_covered_map_indexes` is kept in sync.
            *num_covered += usize::from(*h == T::default());
            *h = T::max_value();
            unstable_entries.push(base + j);
        }
    }
}

#[inline]
fn record_unstable_entries_chunked<T>(
    first: &[T],
    cur: &[T],
    history_map: &mut Vec<T>,
    num_covered: &mut usize,
    unstable_entries: &mut Vec<usize>,
) where
    T: Bounded + Clone + Default + PartialEq,
{
    const CHUNK: usize = 32;
    if history_map.len() < first.len() {
        history_map.resize(first.len(), T::default());
    }
    let check_len = first.len().min(cur.len());
    let (first_chunks, first_rem) = first[..check_len].as_chunks::<CHUNK>();
    let (cur_chunks, cur_rem) = cur[..check_len].as_chunks::<CHUNK>();
    let (hist_chunks, hist_rem) = history_map[..check_len].as_chunks_mut::<CHUNK>();
    let mut base = 0usize;
    for ((fc, cc), hc) in first_chunks.iter().zip(cur_chunks).zip(hist_chunks) {
        if fc != cc {
            record_unstable_entries(fc, cc, hc, base, num_covered, unstable_entries);
        }
        base += CHUNK;
    }
    record_unstable_entries(
        first_rem,
        cur_rem,
        hist_rem,
        base,
        num_covered,
        unstable_entries,
    );
}

/// The calibration stage will measure the average exec time and the target's stability for this input.
#[derive(Debug, Clone)]
pub struct CalibrationStage<C, I, O, OT, S> {
    map_observer_handle: Handle<C>,
    map_name: Cow<'static, str>,
    stability_userstats_name: Cow<'static, str>,
    name: Cow<'static, str>,
    stage_max: usize,
    /// If we should track stability
    track_stability: bool,
    phantom: PhantomData<(I, O, OT, S)>,
}

impl<C, E, EM, I, O, OT, S, Z> Stage<E, EM, S, Z> for CalibrationStage<C, I, O, OT, S>
where
    E: Executor<EM, I, S, Z> + HasObservers<Observers = OT>,
    EM: EventFirer<I, S>,
    O: MapObserver,
    C: AsRef<O>,
    for<'de> <O as MapObserver>::Entry:
        Serialize + Deserialize<'de> + 'static + Default + Debug + Bounded,
    OT: ObserversTuple<I, S>,
    S: HasCorpus<I>
        + HasMetadata
        + HasNamedMetadata
        + HasExecutions
        + HasCurrentTestcase<I>
        + HasCurrentCorpusId,
    Z: Evaluator<E, EM, I, S> + HasScheduler<I, S>,
    I: Input,
{
    #[inline]
    #[expect(clippy::too_many_lines, clippy::cast_precision_loss)]
    fn perform(
        &mut self,
        fuzzer: &mut Z,
        executor: &mut E,
        state: &mut S,
        mgr: &mut EM,
    ) -> Result<(), Error> {
        // Run this stage only once for each corpus entry and only if we haven't already inspected it
        {
            let testcase = state.current_testcase()?;
            // println!("calibration; corpus.scheduled_count() : {}", corpus.scheduled_count());

            if testcase.scheduled_count() > 0 {
                return Ok(());
            }
        }

        let mut iter = self.stage_max;

        // If we restarted after a timeout or crash, do less iterations.
        let input = state.current_input_cloned()?;
        let (_, mut total_time, _) =
            run_target_with_timing(fuzzer, executor, state, mgr, &input, false)?;

        let observers = &executor.observers();
        let map_first = observers[&self.map_observer_handle].as_ref();
        let map_first_filled_count = match state
            .named_metadata_map()
            .get::<MapFeedbackMetadata<O::Entry>>(&self.map_name)
        {
            Some(metadata) => metadata.num_covered_map_indexes,
            None => map_first.count_bytes().try_into().map_err(|len| {
                Error::illegal_state(
                    format!(
                        "map's filled entry count ({}) is greater than usize::MAX ({})",
                        len,
                        usize::MAX,
                    )
                    .as_str(),
                )
            })?,
        };
        let map_first_entries = if self.track_stability {
            map_first.to_vec()
        } else {
            Vec::new()
        };
        let mut cur_owned: Vec<O::Entry> = Vec::new();
        let mut unstable_entries: Vec<usize> = vec![];
        // Run CAL_STAGE_START - 1 times, increase by 2 for every time a new
        // run is found to be unstable or to crash with CAL_STAGE_MAX total runs.
        let mut i = 1;
        let mut has_errors = false;

        while i < iter {
            let (exit_kind, duration, has_errors_result) =
                run_target_with_timing(fuzzer, executor, state, mgr, &input, has_errors)?;
            has_errors = has_errors_result;

            total_time += duration;

            if self.track_stability && exit_kind != ExitKind::Timeout {
                let observers = executor.observers();
                let map = observers[&self.map_observer_handle].as_ref();

                let map_state = state
                    .named_metadata_map_mut()
                    .get_mut::<MapFeedbackMetadata<O::Entry>>(&self.map_name)
                    .unwrap();
                let cur_slice = if let Some(slice) = map.as_slice_if_contiguous() {
                    slice
                } else {
                    map.copy_into_vec(&mut cur_owned);
                    &cur_owned
                };
                record_unstable_entries_chunked(
                    &map_first_entries,
                    cur_slice,
                    &mut map_state.history_map,
                    &mut map_state.num_covered_map_indexes,
                    &mut unstable_entries,
                );

                if !unstable_entries.is_empty() && iter < CAL_STAGE_MAX {
                    iter += 2;
                }
            }
            i += 1;
        }

        let mut send_default_stability = false;
        let unstable_found = !unstable_entries.is_empty();
        if unstable_found {
            let metadata = state.metadata_or_insert_with(UnstableEntriesMetadata::new);

            // If we see new unstable entries executing this new corpus entries, then merge with the existing one
            for item in unstable_entries {
                metadata.unstable_entries.insert(item); // Insert newly found items
            }
            metadata.filled_entries_count = map_first_filled_count;
        } else if !state.has_metadata::<UnstableEntriesMetadata>() && map_first_filled_count > 0 {
            send_default_stability = true;
            state.add_metadata(UnstableEntriesMetadata::new());
        }

        // If weighted scheduler or powerscheduler is used, update it
        if state.has_metadata::<SchedulerMetadata>() {
            let observers = executor.observers();
            let map = observers[&self.map_observer_handle].as_ref();

            let bitmap_size = map.count_bytes();

            if bitmap_size < 1 {
                return Err(Error::invalid_corpus(
                    "This testcase does not trigger any edges. Check your instrumentation!"
                        .to_string(),
                ));
            }

            let psmeta = state
                .metadata_map_mut()
                .get_mut::<SchedulerMetadata>()
                .unwrap();
            let handicap = psmeta.queue_cycles();

            psmeta.set_exec_time(psmeta.exec_time() + total_time);
            psmeta.set_cycles(psmeta.cycles() + (iter as u64));
            psmeta.set_bitmap_size(psmeta.bitmap_size() + bitmap_size);
            psmeta.set_bitmap_size_log(psmeta.bitmap_size_log() + libm::log2(bitmap_size as f64));
            psmeta.set_bitmap_entries(psmeta.bitmap_entries() + 1);

            let mut testcase = state.current_testcase_mut()?;

            testcase.set_exec_time(total_time / (iter as u32));
            // log::trace!("time: {:#?}", testcase.exec_time());

            // If the testcase doesn't have its own `SchedulerTestcaseMetadata`, create it.
            let data = if let Ok(metadata) = testcase.metadata_mut::<SchedulerTestcaseMetadata>() {
                metadata
            } else {
                let depth = match testcase.parent_id() {
                    Some(parent_id) => {
                        match (*state.corpus().get(parent_id)?)
                            .borrow()
                            .metadata_map()
                            .get::<SchedulerTestcaseMetadata>()
                        {
                            Some(parent_metadata) => parent_metadata.depth() + 1,
                            _ => 0,
                        }
                    }
                    _ => 0,
                };
                testcase.add_metadata(SchedulerTestcaseMetadata::new(depth));
                testcase
                    .metadata_mut::<SchedulerTestcaseMetadata>()
                    .unwrap()
            };

            data.set_cycle_and_time((total_time, iter));
            data.set_bitmap_size(bitmap_size);
            data.set_handicap(handicap);
        }

        // Send the stability event to the broker
        if unstable_found {
            if let Some(meta) = state.metadata_map().get::<UnstableEntriesMetadata>() {
                let unstable_entries = meta.unstable_entries().len();
                debug_assert_ne!(
                    map_first_filled_count, 0,
                    "The map's filled count must never be 0"
                );
                // In theory `map_first_filled_count - unstable_entries` could be negative.
                // Because `map_first_filled_count` is the filled count of just one single run.
                // While the `unstable_entries` is the number of all the unstable entries across multiple runs.
                // If the target is very unstable (~100%) then this would hit more edges than `map_first_filled_count`.
                // But even in that case, we don't allow negative stability and just show 0% here.
                let stable_count: u64 =
                    map_first_filled_count.saturating_sub(unstable_entries) as u64;
                mgr.fire(
                    state,
                    EventWithStats::with_current_time(
                        Event::UpdateUserStats {
                            name: self.stability_userstats_name.clone(),
                            value: UserStats::with_tag(
                                UserStatsValue::Ratio(stable_count, map_first_filled_count as u64),
                                AggregatorOps::Avg,
                                TAG_CALIBRATE_STABILITY,
                            ),
                            phantom: PhantomData,
                        },
                        *state.executions(),
                    ),
                )?;
            }
        } else if send_default_stability {
            mgr.fire(
                state,
                EventWithStats::with_current_time(
                    Event::UpdateUserStats {
                        name: self.stability_userstats_name.clone(),
                        value: UserStats::with_tag(
                            UserStatsValue::Ratio(
                                map_first_filled_count as u64,
                                map_first_filled_count as u64,
                            ),
                            AggregatorOps::Avg,
                            TAG_CALIBRATE_STABILITY,
                        ),
                        phantom: PhantomData,
                    },
                    *state.executions(),
                ),
            )?;
        }

        Ok(())
    }
}

impl<C, I, O, OT, S> Restartable<S> for CalibrationStage<C, I, O, OT, S>
where
    S: HasMetadata + HasNamedMetadata + HasCurrentCorpusId + HasCorpus<I> + HasCurrentTestcase<I>,
    S::Corpus: EnableDisableCorpus,
{
    fn should_restart(&mut self, state: &mut S) -> Result<bool, Error> {
        // Calibration stage disallow restarts
        // If a testcase that causes crash/timeout in the queue, we need to remove it from the queue immediately.
        let retry = RetryCountRestartHelper::no_retry(state, &self.name)?;
        if !retry {
            let id = state
                .current_corpus_id()?
                .ok_or_else(|| Error::illegal_state("No current corpus id"))?;
            log::info!("Disabling crashing/timeouting testcase {id} during calibration");
            let insert_result = state
                .current_testcase_mut()?
                .try_add_metadata(DisabledInCalibrationStageMetadata);
            if let Err(err) = insert_result {
                log::warn!("Calibration stage called on already disabled testcase {id}: {err:?}.");
            } else {
                state.corpus_mut().disable(id)?;
                state.clear_corpus_id()?;
                self.clear_progress(state)?;
                return Err(Error::skip_remaining_stages());
            }
        }
        Ok(retry)
    }

    fn clear_progress(&mut self, state: &mut S) -> Result<(), Error> {
        RetryCountRestartHelper::clear_progress(state, &self.name)
    }
}

impl<C, I, O, OT, S> CalibrationStage<C, I, O, OT, S>
where
    C: AsRef<O>,
    O: MapObserver,
    for<'it> O: AsIter<'it, Item = O::Entry>,
    OT: ObserversTuple<I, S>,
{
    /// Create a new [`CalibrationStage`].
    #[must_use]
    pub fn new<F>(map_feedback: &F) -> Self
    where
        F: HasObserverHandle<Observer = C> + Named,
    {
        let map_name = map_feedback.name().clone();
        Self {
            map_observer_handle: map_feedback.observer_handle().clone(),
            map_name: map_name.clone(),
            stage_max: CAL_STAGE_START,
            track_stability: true,
            phantom: PhantomData,
            name: Cow::Owned(CALIBRATION_STAGE_NAME.to_owned() + ":" + map_name.as_ref()),
            stability_userstats_name: Cow::Owned(format!("{map_name}_stability")),
        }
    }

    /// Create a new [`CalibrationStage`], but without checking stability.
    #[must_use]
    pub fn ignore_stability<F>(map_feedback: &F) -> Self
    where
        F: HasObserverHandle<Observer = C> + Named,
    {
        let mut ret = Self::new(map_feedback);
        ret.track_stability = false;
        ret
    }
}

impl<C, I, O, OT, S> Named for CalibrationStage<C, I, O, OT, S> {
    fn name(&self) -> &Cow<'static, str> {
        &self.name
    }
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use libafl_bolts::{
        AsIter, Error,
        rands::StdRand,
        simd::MaxReducer,
        tuples::{RefIndexable, tuple_list},
    };

    use super::{UnstableEntriesMetadata, record_unstable_entries_chunked};
    use crate::{
        HasMetadata, HasNamedMetadata,
        corpus::{Corpus, HasCurrentCorpusId, InMemoryCorpus, Testcase},
        events::NopEventManager,
        executors::{Executor, ExitKind, HasObservers},
        feedbacks::{
            DifferentIsNovel, MapFeedback, MapFeedbackMetadata, MaxMapFeedback, StateInitializer,
        },
        fuzzer::StdFuzzer,
        inputs::NopInput,
        observers::{MapObserver, MultiMapObserver, Observer, StdMapObserver},
        schedulers::QueueScheduler,
        stages::{CalibrationStage, Restartable, Stage},
        state::{HasCorpus, StdState},
    };

    fn register_metadata() {
        #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
        {
            #[cfg(not(feature = "std"))]
            extern crate std;
            static REGISTER: std::sync::Once = std::sync::Once::new();
            REGISTER.call_once(|| {
                // # Safety
                // `Once` only synchronizes registration within this module; cross-module
                // non-`serdeany_autoreg` (and Miri) test runs require `--test-threads 1` to avoid
                // racing on the global `SerdeAny` registry.
                unsafe {
                    libafl_bolts::serdeany::RegistryBuilder::register::<
                        super::DisabledInCalibrationStageMetadata,
                    >();
                    libafl_bolts::serdeany::RegistryBuilder::register::<MapFeedbackMetadata<u8>>();
                    libafl_bolts::serdeany::RegistryBuilder::register::<
                        crate::stages::RetryCountRestartHelper,
                    >();
                    libafl_bolts::serdeany::RegistryBuilder::register::<UnstableEntriesMetadata>();
                }
            });
        }
    }

    struct FlakyExecutor<O> {
        observers: (O, ()),
        flaky_indices: Vec<usize>,
        runs: usize,
    }

    impl<O> HasObservers for FlakyExecutor<O> {
        type Observers = (O, ());

        fn observers(&self) -> RefIndexable<&Self::Observers, Self::Observers> {
            RefIndexable::from(&self.observers)
        }

        fn observers_mut(&mut self) -> RefIndexable<&mut Self::Observers, Self::Observers> {
            RefIndexable::from(&mut self.observers)
        }
    }

    impl<EM, I, O, S, Z> Executor<EM, I, S, Z> for FlakyExecutor<O>
    where
        O: MapObserver<Entry = u8>,
    {
        fn run_target(
            &mut self,
            _fuzzer: &mut Z,
            _state: &mut S,
            _mgr: &mut EM,
            _input: &I,
        ) -> Result<ExitKind, Error> {
            // Stable edge at index 1.
            self.observers.0.set(1, 1);
            if self.runs > 0 {
                for &idx in &self.flaky_indices {
                    self.observers.0.set(idx, 2);
                }
            }
            self.runs += 1;
            Ok(ExitKind::Ok)
        }
    }

    fn run_calibration<O>(
        observer: O,
        len: usize,
        flaky_indices: &[usize],
        track_stability: bool,
    ) -> (Vec<usize>, Vec<u8>, usize)
    where
        O: MapObserver<Entry = u8>
            + for<'it> AsIter<'it, Item = u8>
            + Observer<
                NopInput,
                StdState<InMemoryCorpus<NopInput>, NopInput, StdRand, InMemoryCorpus<NopInput>>,
            >,
    {
        register_metadata();
        let name = observer.name().clone();
        let mut feedback: MapFeedback<_, DifferentIsNovel, _, MaxReducer> =
            MapFeedback::new(&observer);
        let mut stage = if track_stability {
            CalibrationStage::new(&feedback)
        } else {
            CalibrationStage::ignore_stability(&feedback)
        };
        let mut objective = ();
        let mut state = StdState::new(
            StdRand::with_seed(0),
            InMemoryCorpus::new(),
            InMemoryCorpus::new(),
            &mut feedback,
            &mut objective,
        )
        .unwrap();
        let mut init_hist = vec![0u8; len];
        init_hist[1] = 1;
        *state
            .named_metadata_map_mut()
            .get_mut::<MapFeedbackMetadata<u8>>(&name)
            .unwrap() = MapFeedbackMetadata::with_history_map(init_hist, 0);

        let id = state.corpus_mut().add(Testcase::new(NopInput {})).unwrap();
        state.set_corpus_id(id).unwrap();

        let mut executor = FlakyExecutor {
            observers: tuple_list!(observer),
            flaky_indices: flaky_indices.to_vec(),
            runs: 0,
        };
        let mut fuzzer = StdFuzzer::new(QueueScheduler::new(), feedback, objective);
        let mut mgr = NopEventManager::new();
        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();

        let mut unstable: Vec<usize> = state
            .metadata::<UnstableEntriesMetadata>()
            .map(|m| m.unstable_entries().iter().copied().collect())
            .unwrap_or_default();
        unstable.sort_unstable();
        let meta = state
            .named_metadata_map()
            .get::<MapFeedbackMetadata<u8>>(&name)
            .unwrap();
        (
            unstable,
            meta.history_map.clone(),
            meta.num_covered_map_indexes,
        )
    }

    #[test]
    fn test_calibration_perform_contiguous_multi_and_ignore_stability() {
        // Exact 32-byte chunk, flaky at last lane (31).
        let (unstable, hist, covered) =
            run_calibration(StdMapObserver::owned("m32", vec![0u8; 32]), 32, &[31], true);
        assert_eq!(unstable, vec![31]);
        assert_eq!(hist[31], u8::MAX);
        assert_eq!(covered, 2);

        // 33 bytes (1 chunk + 1 remainder), flaky at 0, already-covered 1, and remainder 32.
        let (unstable, hist, covered) = run_calibration(
            StdMapObserver::owned("m33", vec![0u8; 33]),
            33,
            &[0, 1, 32],
            true,
        );
        assert_eq!(unstable, vec![0, 1, 32]);
        assert_eq!(hist[0], u8::MAX);
        assert_eq!(hist[1], u8::MAX);
        assert_eq!(hist[32], u8::MAX);
        assert_eq!(covered, 3);

        // Non-contiguous MultiMapObserver (20 + 13 = 33 bytes), exercising `copy_into_vec` reuse.
        let multi = MultiMapObserver::owned("multi", vec![vec![0u8; 20], vec![0u8; 13]]);
        let (unstable, hist, covered) = run_calibration(multi, 33, &[5, 20, 32], true);
        assert_eq!(unstable, vec![5, 20, 32]);
        assert_eq!(hist[5], u8::MAX);
        assert_eq!(hist[20], u8::MAX);
        assert_eq!(hist[32], u8::MAX);
        assert_eq!(covered, 4);

        // `!track_stability` skips marking flaky entries.
        let (unstable, hist, covered) = run_calibration(
            StdMapObserver::owned("notrack", vec![0u8; 33]),
            33,
            &[0, 32],
            false,
        );
        assert_eq!(unstable, [] as [usize; 0]);
        assert_eq!(hist[0], 0);
        assert_eq!(hist[32], 0);
        assert_eq!(covered, 1);

        // Shrunk `cur` slice (10 < 35) and grown `cur` slice with undersized `history_map`
        // clamp to `first.len().min(cur.len())` without panicking.
        let mut first = vec![0u8; 35];
        first[1] = 1;
        first[25] = 7;
        let mut cur = vec![0u8; 10];
        cur[0] = 2;
        cur[1] = 1;
        let mut hist = vec![0u8; 40];
        hist[1] = 1;
        let mut covered = 1;
        let mut unstable = Vec::new();
        record_unstable_entries_chunked(&first, &cur, &mut hist, &mut covered, &mut unstable);
        assert_eq!(unstable, vec![0]);
        assert_eq!(hist[0], u8::MAX);
        assert_eq!(hist[25], 0);
        assert_eq!(covered, 2);

        let mut grown = vec![0u8; 40];
        grown[1] = 1;
        grown[25] = 7;
        grown[34] = 3;
        grown[38] = 9;
        let mut short_hist = vec![0u8, 1];
        covered = 1;
        unstable.clear();
        record_unstable_entries_chunked(
            &first,
            &grown,
            &mut short_hist,
            &mut covered,
            &mut unstable,
        );
        assert_eq!(short_hist.len(), 35);
        assert_eq!(unstable, vec![34]);
        assert_eq!(short_hist[34], u8::MAX);
        assert_eq!(covered, 2);
    }

    #[test]
    fn test_calibration_restart() -> Result<(), Error> {
        register_metadata();

        // Setup
        let mut state = StdState::new(
            StdRand::with_seed(0),
            InMemoryCorpus::new(),
            InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )?;

        let input = NopInput {};
        let testcase = Testcase::new(input);
        let id = state.corpus_mut().add(testcase)?;
        state.set_corpus_id(id)?;

        let observer = StdMapObserver::owned("map", vec![0u8; 16]);
        let mut feedback = MaxMapFeedback::new(&observer);
        feedback.init_state(&mut state)?;
        let mut stage: CalibrationStage<_, _, _, (), _> = CalibrationStage::new(&feedback);

        assert!(stage.should_restart(&mut state)?);

        match stage.should_restart(&mut state) {
            Err(Error::SkipRemainingStages) => (),
            res => panic!("Expected SkipRemainingStages, got {res:?}"),
        }

        assert!(state.corpus().get(id).is_err());
        assert!(state.corpus().get_from_all(id).is_ok());

        Ok(())
    }
}
