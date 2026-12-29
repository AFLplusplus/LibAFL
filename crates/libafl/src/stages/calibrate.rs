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
    schedulers::{powersched::SchedulerMetadata, weighted::WeightedScheduleMetadata},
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

/// Returns the absorbing saturation sentinel used to mark unstable entries in `history_map`.
///
/// When `initial == T::max_value()` (e.g. `MinMapFeedback` / `ShrinkMapFeedback`), `T::max_value()`
/// represents an uncovered entry, so use `T::min_value()` instead of overwriting covered entries
/// back to `initial` and ignoring uncovered flaky entries.
#[inline]
fn unstable_sentinel<T: Bounded + PartialEq>(initial: &T) -> T {
    let max = T::max_value();
    if *initial == max { T::min_value() } else { max }
}

#[inline]
fn record_unstable_entries_chunked<T: Bounded + Clone + PartialEq>(
    first: &[T],
    cur: &[T],
    initial: &T,
    history_map: &mut Vec<T>,
    num_covered: &mut usize,
    unstable_entries: &mut Vec<usize>,
) {
    const CHUNK: usize = 32;
    let sentinel = unstable_sentinel(initial);
    if history_map.len() < first.len() {
        history_map.resize(first.len(), initial.clone());
    }
    let mut record = |f_slice: &[T], c_slice: &[T], h_slice: &mut [T], base: usize| {
        for (j, ((f, c), h)) in f_slice.iter().zip(c_slice).zip(h_slice).enumerate() {
            if *f != *c && *h != sentinel {
                *num_covered += usize::from(h == initial);
                *h = sentinel.clone();
                unstable_entries.push(base + j);
            }
        }
    };
    let check_len = first.len().min(cur.len());
    let (first_chunks, first_rem) = first[..check_len].as_chunks::<CHUNK>();
    let (cur_chunks, cur_rem) = cur[..check_len].as_chunks::<CHUNK>();
    let (hist_chunks, hist_rem) = history_map[..check_len].as_chunks_mut::<CHUNK>();
    for (idx, ((fc, cc), hc)) in first_chunks
        .iter()
        .zip(cur_chunks)
        .zip(hist_chunks)
        .enumerate()
    {
        if fc != cc {
            record(fc, cc, hc, idx * CHUNK);
        }
    }
    if first_rem != cur_rem {
        record(first_rem, cur_rem, hist_rem, first_chunks.len() * CHUNK);
    }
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
                let initial = map.initial();
                record_unstable_entries_chunked(
                    &map_first_entries,
                    cur_slice,
                    &initial,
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
            match testcase.metadata::<SchedulerTestcaseMetadata>() {
                Ok(_) => {}
                Err(Error::KeyNotFound(_, _)) => {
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
                    testcase.try_add_metadata(SchedulerTestcaseMetadata::new(depth))?;
                }
                Err(err) => return Err(err),
            }
            let data = testcase.metadata_mut::<SchedulerTestcaseMetadata>()?;

            data.set_cycle_and_time((total_time, iter));
            data.set_bitmap_size(bitmap_size);
            data.set_handicap(handicap);
            drop(testcase);
            if let Some(wsmeta) = state
                .metadata_map_mut()
                .get_mut::<WeightedScheduleMetadata>()
            {
                wsmeta.invalidate_table();
            }
        }

        // Send the stability event to the broker
        if unstable_found && map_first_filled_count > 0 {
            if let Some(meta) = state.metadata_map().get::<UnstableEntriesMetadata>() {
                let unstable_entries = meta.unstable_entries().len();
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

    type CalState = StdState<InMemoryCorpus<NopInput>, NopInput, StdRand, InMemoryCorpus<NopInput>>;

    fn register_metadata() {
        #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
        {
            #[cfg(not(feature = "std"))]
            extern crate std;
            use libafl_bolts::serdeany::RegistryBuilder as Reg;
            static ONCE: std::sync::Once = std::sync::Once::new();
            ONCE.call_once(|| unsafe {
                Reg::register::<super::DisabledInCalibrationStageMetadata>();
                Reg::register::<MapFeedbackMetadata<u8>>();
                Reg::register::<crate::corpus::SchedulerTestcaseMetadata>();
                Reg::register::<crate::schedulers::powersched::SchedulerMetadata>();
                Reg::register::<crate::schedulers::weighted::WeightedScheduleMetadata>();
                Reg::register::<crate::stages::RetryCountRestartHelper>();
                Reg::register::<UnstableEntriesMetadata>();
            });
        }
    }

    const FLAKY: &[usize] = &[0, 1, 20, 31, 32];

    struct FlakyExec<O>((O, ()), usize);

    impl<O> HasObservers for FlakyExec<O> {
        type Observers = (O, ());
        fn observers(&self) -> RefIndexable<&Self::Observers, Self::Observers> {
            RefIndexable::from(&self.0)
        }
        fn observers_mut(&mut self) -> RefIndexable<&mut Self::Observers, Self::Observers> {
            RefIndexable::from(&mut self.0)
        }
    }

    impl<EM, I, O: MapObserver<Entry = u8>, S, Z> Executor<EM, I, S, Z> for FlakyExec<O> {
        fn run_target(
            &mut self,
            _: &mut Z,
            _: &mut S,
            _: &mut EM,
            _: &I,
        ) -> Result<ExitKind, Error> {
            self.0.0.set(1, 1);
            if self.1 > 0 {
                for &idx in FLAKY {
                    self.0.0.set(idx, 2);
                }
            }
            self.1 += 1;
            Ok(ExitKind::Ok)
        }
    }

    fn assert_cal<
        O: MapObserver<Entry = u8> + for<'it> AsIter<'it, Item = u8> + Observer<NopInput, CalState>,
    >(
        obs: O,
        track: bool,
    ) {
        register_metadata();
        let (name, len) = (obs.name().clone(), obs.len());
        let mut fb: MapFeedback<_, DifferentIsNovel, _, MaxReducer> = MapFeedback::new(&obs);
        let mut stage = if track {
            CalibrationStage::new(&fb)
        } else {
            CalibrationStage::ignore_stability(&fb)
        };
        let (c1, c2) = (InMemoryCorpus::new(), InMemoryCorpus::new());
        let mut state = StdState::new(StdRand::with_seed(0), c1, c2, &mut fb, &mut ()).unwrap();
        let mut hist = vec![0u8; len];
        hist[1] = 1;
        let meta = MapFeedbackMetadata::with_history_map(hist, 0);
        *state.named_metadata_map_mut().get_mut(&name).unwrap() = meta;
        let id = state.corpus_mut().add(Testcase::new(NopInput {})).unwrap();
        state.set_corpus_id(id).unwrap();

        let (mut exec, mut mgr) = (FlakyExec(tuple_list!(obs), 0), NopEventManager::new());
        let mut fuzzer = StdFuzzer::new(QueueScheduler::new(), fb, ());
        stage
            .perform(&mut fuzzer, &mut exec, &mut state, &mut mgr)
            .unwrap();

        let mut unstable: Vec<usize> = state
            .metadata::<UnstableEntriesMetadata>()
            .map(|m| m.unstable_entries().iter().copied().collect())
            .unwrap_or_default();
        unstable.sort_unstable();
        let exp = if track { FLAKY } else { &[] };
        let meta = state
            .named_metadata_map()
            .get::<MapFeedbackMetadata<u8>>(&name)
            .unwrap();
        assert_eq!(
            (unstable.as_slice(), meta.num_covered_map_indexes),
            (exp, if track { 5 } else { 1 })
        );
        assert!(exp.iter().all(|&i| meta.history_map[i] == u8::MAX));
    }

    #[test]
    fn test_calibration_stability_and_chunked_diff() {
        assert_cal(StdMapObserver::owned("m33", vec![0u8; 33]), true);
        assert_cal(
            MultiMapObserver::owned("m", vec![vec![0u8; 20], vec![0u8; 13]]),
            true,
        );
        assert_cal(StdMapObserver::owned("no", vec![0u8; 33]), false);

        // Mismatched lengths clamp to `min(first.len(), cur.len())` and resize undersized `hist`.
        let (mut first, mut cur, mut hist) = (vec![0u8; 35], vec![0u8; 10], vec![0u8; 2]);
        (first[1], first[34], cur[0], cur[1], hist[1]) = (1, 7, 2, 1, 1);
        let (mut cov, mut unstable) = (1, Vec::new());
        record_unstable_entries_chunked(&first, &cur, &0, &mut hist, &mut cov, &mut unstable);
        assert_eq!(
            (hist.len(), &unstable[..], hist[0], cov),
            (35, &[0][..], u8::MAX, 2)
        );

        // Non-zero observer initial value is respected when resizing and tallying `num_covered`.
        let nz_initial = 0x5Au8;
        let nz_first = vec![nz_initial; 4];
        let nz_cur = vec![0x01, nz_initial, 0x02, nz_initial];
        let mut nz_hist = vec![nz_initial, 0x01];
        let (mut nz_covered, mut nz_unstable) = (1, Vec::new());
        record_unstable_entries_chunked(
            &nz_first,
            &nz_cur,
            &nz_initial,
            &mut nz_hist,
            &mut nz_covered,
            &mut nz_unstable,
        );
        assert_eq!(nz_unstable, [0, 2]);
        assert_eq!(nz_hist, [u8::MAX, 0x01, u8::MAX, nz_initial]);
        assert_eq!(nz_covered, 3);

        // When `initial == T::max_value()` (e.g. `MinMapFeedback`), unstable entries pin to
        // `T::min_value()` so covered entries are not reset to `initial` and uncovered flaky
        // entries are still recorded.
        let min_initial = u8::MAX;
        let min_first = vec![0x80, min_initial, 0x20, 0x00];
        let min_cur = vec![0x90, 0x40, 0x20, 0x10];
        let mut min_hist = vec![0x80, min_initial, 0x20, 0x00];
        let (mut min_covered, mut min_unstable) = (3, Vec::new());
        record_unstable_entries_chunked(
            &min_first,
            &min_cur,
            &min_initial,
            &mut min_hist,
            &mut min_covered,
            &mut min_unstable,
        );
        assert_eq!(min_unstable, [0, 1]);
        assert_eq!(min_hist, [u8::MIN, u8::MIN, 0x20, u8::MIN]);
        assert_eq!(min_covered, 4);
    }

    #[test]
    fn test_calibration_with_min_map_feedback_initial_max() {
        use crate::{
            feedbacks::{Feedback, MinMapFeedback},
            fuzzer::HasFeedback,
        };

        struct FlakyMinExec<OT>(OT, usize);

        impl<OT> HasObservers for FlakyMinExec<OT> {
            type Observers = OT;
            fn observers(&self) -> RefIndexable<&Self::Observers, Self::Observers> {
                RefIndexable::from(&self.0)
            }
            fn observers_mut(&mut self) -> RefIndexable<&mut Self::Observers, Self::Observers> {
                RefIndexable::from(&mut self.0)
            }
        }

        impl<EM, S, Z> Executor<EM, NopInput, S, Z>
            for FlakyMinExec<(StdMapObserver<'static, u8, false>, ())>
        {
            fn run_target(
                &mut self,
                _fuzzer: &mut Z,
                _state: &mut S,
                _mgr: &mut EM,
                _input: &NopInput,
            ) -> Result<ExitKind, Error> {
                let map = self.0.0.as_mut();
                map.fill(u8::MAX);
                map[3] = if self.1.is_multiple_of(2) { 0x80 } else { 0x90 };
                map[7] = if self.1.is_multiple_of(2) {
                    u8::MAX
                } else {
                    0x40
                };
                self.1 += 1;
                Ok(ExitKind::Ok)
            }
        }

        register_metadata();
        let mut obs = StdMapObserver::owned("min_ff", vec![u8::MAX; 16]);
        *obs.initial_mut() = u8::MAX;
        let mut fb = MinMapFeedback::new(&obs);
        let mut stage = CalibrationStage::new(&fb);
        let mut state = StdState::new(
            StdRand::with_seed(0),
            InMemoryCorpus::new(),
            InMemoryCorpus::new(),
            &mut fb,
            &mut (),
        )
        .unwrap();
        let mut mgr = NopEventManager::new();
        let mut exec = FlakyMinExec(tuple_list!(obs), 0);
        let mut fuzzer = StdFuzzer::new(QueueScheduler::new(), fb, ());

        let input = NopInput {};
        let exit_kind = exec
            .run_target(&mut fuzzer, &mut state, &mut mgr, &input)
            .unwrap();
        assert!(
            fuzzer
                .feedback_mut()
                .is_interesting(&mut state, &mut mgr, &input, &exec.0, &exit_kind)
                .unwrap()
        );
        let mut tc = Testcase::new(input);
        fuzzer
            .feedback_mut()
            .append_metadata(&mut state, &mut mgr, &exec.0, &mut tc)
            .unwrap();
        let id = state.corpus_mut().add(tc).unwrap();
        state.set_corpus_id(id).unwrap();

        stage
            .perform(&mut fuzzer, &mut exec, &mut state, &mut mgr)
            .unwrap();

        let mut unstable: Vec<usize> = state
            .metadata::<UnstableEntriesMetadata>()
            .unwrap()
            .unstable_entries()
            .iter()
            .copied()
            .collect();
        unstable.sort_unstable();
        let meta = state
            .named_metadata_map()
            .get::<MapFeedbackMetadata<u8>>("min_ff")
            .unwrap();
        assert_eq!(unstable, [3, 7]);
        assert_eq!(meta.history_map[3], u8::MIN);
        assert_eq!(meta.history_map[7], u8::MIN);
        assert_eq!(meta.num_covered_map_indexes, 2);

        // Subsequent `append_metadata` must keep `num_covered_map_indexes` in sync with
        // `history_map` and must not re-discover either pinned flaky entry as novel.
        assert!(
            !fuzzer
                .feedback_mut()
                .is_interesting(&mut state, &mut mgr, &input, &exec.0, &exit_kind)
                .unwrap()
        );
        let mut tc2 = Testcase::new(input);
        fuzzer
            .feedback_mut()
            .append_metadata(&mut state, &mut mgr, &exec.0, &mut tc2)
            .unwrap();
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

    #[test]
    fn test_calibration_zero_filled_unstable_and_invalidates_weighted() -> Result<(), Error> {
        use crate::schedulers::{
            Scheduler, StdWeightedScheduler, weighted::WeightedScheduleMetadata,
        };

        register_metadata();

        let observer = StdMapObserver::owned("map", vec![0u8; 64]);
        let mut feedback = MaxMapFeedback::new(&observer);
        let mut state: CalState = StdState::new(
            StdRand::with_seed(0),
            InMemoryCorpus::new(),
            InMemoryCorpus::new(),
            &mut feedback,
            &mut (),
        )?;
        let mut scheduler = StdWeightedScheduler::new(&mut state, &observer);
        let id0 = state.corpus_mut().add(Testcase::new(NopInput {}))?;
        scheduler.on_add(&mut state, id0)?;
        let _ = scheduler.next(&mut state)?;
        state.set_corpus_id(id0)?;
        assert!(
            !state
                .metadata::<WeightedScheduleMetadata>()?
                .is_table_invalidated()
        );

        let mut stage: CalibrationStage<_, _, _, _, _> = CalibrationStage::new(&feedback);
        let mut fuzzer = StdFuzzer::new(scheduler, feedback, ());
        let mut mgr = NopEventManager::new();
        let mut executor = FlakyExec(tuple_list!(observer), 0);

        // `MapFeedbackMetadata::num_covered_map_indexes` is still 0 while `FlakyExec` triggers
        // unstable entries; calibration must not panic and must invalidate the alias table.
        stage.perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)?;
        assert!(
            !state
                .metadata::<UnstableEntriesMetadata>()?
                .unstable_entries()
                .is_empty()
        );
        assert!(
            state
                .metadata::<WeightedScheduleMetadata>()?
                .is_table_invalidated()
        );
        let _ = crate::HasScheduler::<NopInput, CalState>::scheduler_mut(&mut fuzzer)
            .next(&mut state)?;
        assert!(
            !state
                .metadata::<WeightedScheduleMetadata>()?
                .is_table_invalidated()
        );
        Ok(())
    }
}
