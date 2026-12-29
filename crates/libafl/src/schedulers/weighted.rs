//! An AFL++-style scheduler with a weighted queue.
//!
//! The queue corpus scheduler with weighted queue item selection [from AFL++](https://github.com/AFLplusplus/AFLplusplus/blob/1d4f1e48797c064ee71441ba555b29fc3f467983/src/afl-fuzz-queue.c#L32).
//! This queue corpus scheduler needs calibration stage.

use alloc::vec::Vec;
use core::{hash::Hash, marker::PhantomData};

use hashbrown::HashMap;
use libafl_bolts::{
    Named,
    rands::Rand,
    tuples::{Handle, Handled, MatchName},
};
use serde::{Deserialize, Serialize};

use crate::{
    Error, HasMetadata,
    corpus::{Corpus, CorpusId, HasTestcase, Testcase},
    random_corpus_id,
    schedulers::{
        AflScheduler, HasQueueCycles, RemovableScheduler, Scheduler, on_add_metadata_default,
        on_evaluation_metadata_default, on_next_metadata_default,
        powersched::{BaseSchedule, PowerSchedule, SchedulerMetadata},
        testcase_score::{CorpusWeightTestcaseScore, TestcaseScore},
    },
    state::{HasCorpus, HasRand},
};

const fn default_true() -> bool {
    true
}

/// The Metadata for `WeightedScheduler`
#[cfg_attr(
    any(not(feature = "serdeany_autoreg"), miri),
    expect(clippy::unsafe_derive_deserialize)
)] // for SerdeAny
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct WeightedScheduleMetadata {
    /// The fuzzer execution spent in the current cycles
    runs_in_current_cycle: usize,
    /// Alias table for weighted queue entry selection
    alias_table: HashMap<CorpusId, CorpusId>,
    /// Probability for which queue entry is selected
    alias_probability: HashMap<CorpusId, f64>,
    /// Set by external calibration updates (and on deserialization) so [`WeightedScheduler::next`]
    /// rebuilds the alias table and refreshes `has_positive_weight`.
    #[serde(skip, default = "default_true")]
    table_invalidated: bool,
    /// True when the active alias table has at least one strictly positive testcase weight.
    #[serde(skip)]
    has_positive_weight: bool,
}

impl Default for WeightedScheduleMetadata {
    fn default() -> Self {
        Self::new()
    }
}

impl WeightedScheduleMetadata {
    /// Constructor for `WeightedScheduleMetadata`
    #[must_use]
    pub fn new() -> Self {
        Self {
            runs_in_current_cycle: 0,
            alias_table: HashMap::default(),
            alias_probability: HashMap::default(),
            table_invalidated: false,
            has_positive_weight: false,
        }
    }

    #[inline]
    pub(crate) fn invalidate_table(&mut self) {
        self.table_invalidated = true;
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn is_table_invalidated(&self) -> bool {
        self.table_invalidated
    }

    /// The getter for `runs_in_current_cycle`
    #[must_use]
    pub fn runs_in_current_cycle(&self) -> usize {
        self.runs_in_current_cycle
    }

    /// The setter for `runs_in_current_cycle`
    pub fn set_runs_current_cycle(&mut self, cycles: usize) {
        self.runs_in_current_cycle = cycles;
    }

    /// The getter for `alias_table`
    #[must_use]
    pub fn alias_table(&self) -> &HashMap<CorpusId, CorpusId> {
        &self.alias_table
    }

    /// The setter for `alias_table`
    pub fn set_alias_table(&mut self, table: HashMap<CorpusId, CorpusId>) {
        self.alias_table = table;
    }

    /// The getter for `alias_probability`
    #[must_use]
    pub fn alias_probability(&self) -> &HashMap<CorpusId, f64> {
        &self.alias_probability
    }

    /// The setter for `alias_probability`
    pub fn set_alias_probability(&mut self, probability: HashMap<CorpusId, f64>) {
        self.alias_probability = probability;
    }
}

libafl_bolts::impl_serdeany!(WeightedScheduleMetadata);

/// A corpus scheduler using power schedules with weighted queue item selection algo.
#[derive(Debug, Clone)]
pub struct WeightedScheduler<C, F, O> {
    table_invalidated: bool,
    strat: Option<PowerSchedule>,
    observer_handle: Handle<C>,
    last_hash: usize,
    queue_cycles: u64,
    phantom: PhantomData<(F, O)>,
    /// Cycle `PowerSchedule` on completion of every queue cycle.
    cycle_schedules: bool,
}

impl<C, F, O> WeightedScheduler<C, F, O>
where
    C: Named,
{
    /// Create a new [`WeightedScheduler`] without any power schedule
    #[must_use]
    pub fn new<S>(state: &mut S, observer: &C) -> Self
    where
        S: HasMetadata,
    {
        Self::with_schedule(state, observer, None)
    }

    /// Create a new [`WeightedScheduler`]
    #[must_use]
    pub fn with_schedule<S>(state: &mut S, observer: &C, strat: Option<PowerSchedule>) -> Self
    where
        S: HasMetadata,
    {
        let _ = state.metadata_or_insert_with(|| SchedulerMetadata::new(strat));
        let _ = state.metadata_or_insert_with(WeightedScheduleMetadata::new);

        Self {
            strat,
            observer_handle: observer.handle(),
            last_hash: 0,
            queue_cycles: 0,
            table_invalidated: true,
            cycle_schedules: false,
            phantom: PhantomData,
        }
    }

    /// Cycle the `PowerSchedule` on completion of a queue cycle
    #[must_use]
    pub fn cycling_scheduler(mut self) -> Self {
        self.cycle_schedules = true;
        self
    }

    #[must_use]
    /// Getter for `strat`
    pub fn strat(&self) -> &Option<PowerSchedule> {
        &self.strat
    }

    /// Create a new alias table when the fuzzer finds a new corpus entry.
    ///
    /// Returns an error without modifying the existing alias table if any testcase weight is
    /// negative or non-finite, or if the total weight sum overflows to a non-finite value. When all
    /// weights are `0.0`, falls back to uniform sampling across all entries.
    #[expect(clippy::cast_precision_loss)]
    pub fn create_alias_table<I, S>(&self, state: &mut S) -> Result<(), Error>
    where
        F: TestcaseScore<I, S>,
        S: HasCorpus<I> + HasMetadata,
    {
        let n = state.corpus().count();
        let mut ids: Vec<CorpusId> = Vec::with_capacity(n);
        let mut p_arr: Vec<f64> = Vec::with_capacity(n);

        let mut sum: f64 = 0.0;
        let mut max_weight: f64 = 0.0;
        let mut fallback_id = None;

        for i in state.corpus().ids() {
            let mut testcase = state.corpus().get(i)?.borrow_mut();
            let weight = F::compute(state, &mut *testcase)?;
            if !weight.is_finite() || weight < 0.0 {
                return Err(Error::illegal_state(format!(
                    "Invalid testcase weight {weight} for {i}"
                )));
            }
            if weight > max_weight {
                max_weight = weight;
                fallback_id = Some(i);
            }
            ids.push(i);
            p_arr.push(weight);
            sum += weight;
        }

        if !sum.is_finite() {
            return Err(Error::illegal_state(format!(
                "Invalid weight sum {sum} in WeightedScheduler"
            )));
        }

        let wsmeta = state.metadata_mut::<WeightedScheduleMetadata>()?;
        let len = ids.len();
        wsmeta.alias_probability.clear();
        wsmeta.alias_table.clear();
        wsmeta.table_invalidated = false;
        wsmeta.has_positive_weight = fallback_id.is_some();
        wsmeta.alias_probability.reserve(len);
        wsmeta.alias_table.reserve(len);

        let Some(fallback_id) = fallback_id else {
            for &id in &ids {
                wsmeta.alias_probability.insert(id, 1.0);
                wsmeta.alias_table.insert(id, id);
            }
            return Ok(());
        };

        let n_f64 = len as f64;
        let scale = n_f64 / sum;
        let use_scale = scale.is_normal();

        // Single scratch buffer storing `small` in `0..small_end` and `large` in `large_start..len`.
        let mut work = vec![0usize; len];
        let mut small_end = 0;
        let mut large_start = len;
        // Scale and divide P into two stacks, S and L (iterate reversed to match previous ordering).
        for idx in (0..len).rev() {
            let p = if use_scale {
                p_arr[idx] * scale
            } else {
                (p_arr[idx] / sum) * n_f64
            };
            p_arr[idx] = p;
            if p < 1.0 {
                work[small_end] = idx;
                small_end += 1;
            } else {
                large_start -= 1;
                work[large_start] = idx;
            }
        }

        while small_end > 0 && large_start < len {
            small_end -= 1;
            let a_idx = work[small_end];
            let g_idx = work[large_start];
            large_start += 1;
            let a = ids[a_idx];
            let g = ids[g_idx];
            let pa = p_arr[a_idx];

            wsmeta.alias_probability.insert(a, pa);
            wsmeta.alias_table.insert(a, g);
            // `(pg - 1.0)` is exact by Sterbenz's lemma for `0.5 <= pg <= 2.0`.
            let rem = (p_arr[g_idx] - 1.0) + pa;
            p_arr[g_idx] = rem;

            if rem < 1.0 {
                work[small_end] = g_idx;
                small_end += 1;
            } else {
                large_start -= 1;
                work[large_start] = g_idx;
            }
        }

        for &idx in work[large_start..len].iter().chain(&work[..small_end]) {
            let id = ids[idx];
            if p_arr[idx] > 0.0 {
                wsmeta.alias_probability.insert(id, 1.0);
                wsmeta.alias_table.insert(id, id);
            } else {
                wsmeta.alias_probability.insert(id, 0.0);
                wsmeta.alias_table.insert(id, fallback_id);
            }
        }

        Ok(())
    }

    /// Cycles the strategy of the scheduler; tries to mimic AFL++'s cycling formula
    fn cycle_schedule(&mut self, metadata: &mut SchedulerMetadata) -> Result<(), Error> {
        let mut ps = metadata.strat().ok_or_else(|| {
            Error::illegal_argument(
                "No strategy specified when initializing scheduler; cannot cycle!",
            )
        })?;
        let new_base = match ps.base() {
            BaseSchedule::EXPLORE => BaseSchedule::EXPLOIT,
            BaseSchedule::COE => BaseSchedule::LIN,
            BaseSchedule::LIN => BaseSchedule::QUAD,
            BaseSchedule::FAST => BaseSchedule::COE,
            BaseSchedule::QUAD => BaseSchedule::FAST,
            BaseSchedule::EXPLOIT => BaseSchedule::EXPLORE,
        };
        ps.set_base(new_base);
        metadata.set_strat(Some(ps));
        // We need to recalculate the scores of testcases.
        self.table_invalidated = true;
        Ok(())
    }
}

impl<C, F, I, O, S> RemovableScheduler<I, S> for WeightedScheduler<C, F, O>
where
    S: HasMetadata,
{
    /// This will *NOT* neutralize the effect of this removed testcase from the global data such as `SchedulerMetadata`
    fn on_remove(
        &mut self,
        state: &mut S,
        _id: CorpusId,
        _prev: &Option<Testcase<I>>,
    ) -> Result<(), Error> {
        match state.metadata_mut::<WeightedScheduleMetadata>() {
            Ok(wsmeta) => {
                wsmeta.set_runs_current_cycle(wsmeta.runs_in_current_cycle().saturating_sub(1));
            }
            Err(Error::KeyNotFound(_, _)) => {}
            Err(err) => return Err(err),
        }
        self.table_invalidated = true;
        Ok(())
    }

    /// This will *NOT* neutralize the effect of this removed testcase from the global data such as `SchedulerMetadata`
    fn on_replace(
        &mut self,
        _state: &mut S,
        _id: CorpusId,
        _prev: &Testcase<I>,
    ) -> Result<(), Error> {
        self.table_invalidated = true;
        Ok(())
    }
}

impl<C, F, O> AflScheduler for WeightedScheduler<C, F, O> {
    type ObserverRef = C;

    fn last_hash(&self) -> usize {
        self.last_hash
    }

    fn set_last_hash(&mut self, hash: usize) {
        self.last_hash = hash;
    }

    fn observer_handle(&self) -> &Handle<C> {
        &self.observer_handle
    }
}

impl<C, F, O> HasQueueCycles for WeightedScheduler<C, F, O> {
    fn queue_cycles(&self) -> u64 {
        self.queue_cycles
    }
}

impl<C, F, I, O, S> Scheduler<I, S> for WeightedScheduler<C, F, O>
where
    C: AsRef<O> + Named,
    F: TestcaseScore<I, S>,
    O: Hash,
    S: HasCorpus<I> + HasMetadata + HasRand + HasTestcase<I>,
{
    /// Called when a [`Testcase`] is added to the corpus
    fn on_add(&mut self, state: &mut S, id: CorpusId) -> Result<(), Error> {
        on_add_metadata_default(self, state, id)?;
        self.table_invalidated = true;
        Ok(())
    }

    fn on_evaluation<OT>(&mut self, state: &mut S, _input: &I, observers: &OT) -> Result<(), Error>
    where
        OT: MatchName,
    {
        on_evaluation_metadata_default(self, state, observers)
    }

    fn next(&mut self, state: &mut S) -> Result<CorpusId, Error> {
        let rebuilt = self.table_invalidated;
        if rebuilt {
            self.create_alias_table(state)?;
            self.table_invalidated = false;
        }
        let corpus_counts = state.corpus().count();
        if corpus_counts == 0 {
            Err(Error::empty(
                "No entries in corpus. This often implies the target is not properly instrumented.",
            ))
        } else {
            let s = random_corpus_id!(state.corpus(), state.rand_mut());

            // Choose a random value between 0.0 and 1.0
            let probability = state.rand_mut().next_float();

            let current = if !rebuilt && self.strat.is_some_and(|st| st.avoid_crash()) {
                *state.corpus().current()
            } else {
                None
            };

            let mut wsmeta = state.metadata_mut::<WeightedScheduleMetadata>()?;
            if wsmeta.table_invalidated {
                self.create_alias_table(state)?;
                wsmeta = state.metadata_mut::<WeightedScheduleMetadata>()?;
            } else if wsmeta.has_positive_weight
                && let Some(id) = current
            {
                let avoid_crash_hit = match state.corpus().get(id) {
                    Ok(tc) => tc.borrow().objectives_found() > 0,
                    Err(Error::KeyNotFound(_, _)) => false,
                    Err(err) => return Err(err),
                };
                if avoid_crash_hit {
                    self.create_alias_table(state)?;
                }
                wsmeta = state.metadata_mut::<WeightedScheduleMetadata>()?;
            }

            let runs_in_current_cycle = wsmeta.runs_in_current_cycle();

            if runs_in_current_cycle >= corpus_counts {
                wsmeta.set_runs_current_cycle(0);
            } else {
                wsmeta.set_runs_current_cycle(runs_in_current_cycle + 1);
            }

            let idx = if probability < *wsmeta.alias_probability().get(&s).unwrap() {
                s
            } else {
                *wsmeta.alias_table().get(&s).unwrap()
            };

            // Update depth
            if runs_in_current_cycle >= corpus_counts {
                self.queue_cycles += 1;
                let psmeta = state.metadata_mut::<SchedulerMetadata>()?;
                psmeta.set_queue_cycles(self.queue_cycles());
                if self.cycle_schedules {
                    self.cycle_schedule(psmeta)?;
                }
            }

            self.set_current_scheduled(state, Some(idx))?;
            Ok(idx)
        }
    }

    /// Set current fuzzed corpus id and `scheduled_count`
    fn set_current_scheduled(
        &mut self,
        state: &mut S,
        next_id: Option<CorpusId>,
    ) -> Result<(), Error> {
        on_next_metadata_default(state)?;

        *state.corpus_mut().current_mut() = next_id;
        Ok(())
    }
}

/// The standard corpus weight, same as in `AFL++`
pub type StdWeightedScheduler<C, O> = WeightedScheduler<C, CorpusWeightTestcaseScore, O>;

#[cfg(test)]
mod tests {
    #[cfg(all(not(feature = "std"), any(not(feature = "serdeany_autoreg"), miri)))]
    extern crate std;

    use alloc::vec::Vec;
    use core::time::Duration;

    use hashbrown::HashMap;
    use libafl_bolts::rands::{Rand, StdRand};

    use super::{WeightedScheduleMetadata, WeightedScheduler};
    use crate::{
        Error, HasMetadata,
        corpus::{Corpus, CorpusId, EnableDisableCorpus, InMemoryCorpus, Testcase},
        inputs::{BytesInput, NopInput},
        observers::StdMapObserver,
        schedulers::{Scheduler, StdWeightedScheduler, TestcaseScore},
        state::{HasCorpus, StdState},
    };

    fn register_test_types() {
        #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
        {
            static INIT: std::sync::Once = std::sync::Once::new();
            INIT.call_once(|| {
                // # Safety
                // Synchronized within this module via `Once` (cross-module `no_std` tests run with `--test-threads 1`).
                unsafe {
                    libafl_bolts::serdeany::RegistryBuilder::register::<
                        crate::schedulers::powersched::SchedulerMetadata,
                    >();
                    libafl_bolts::serdeany::RegistryBuilder::register::<WeightedScheduleMetadata>();
                    libafl_bolts::serdeany::RegistryBuilder::register::<
                        crate::corpus::SchedulerTestcaseMetadata,
                    >();
                    libafl_bolts::serdeany::RegistryBuilder::register::<
                        crate::schedulers::minimizer::TopRatedsMetadata,
                    >();
                }
            });
        }
    }

    struct InputWeightScore;

    impl<S> TestcaseScore<BytesInput, S> for InputWeightScore {
        fn compute(_state: &S, entry: &mut Testcase<BytesInput>) -> Result<f64, Error> {
            let bytes: &[u8] = entry.input().as_ref().unwrap().as_ref();
            Ok(f64::from_le_bytes(bytes.try_into().unwrap()))
        }
    }

    struct CoinOneRand;

    impl Rand for CoinOneRand {
        fn set_seed(&mut self, _seed: u64) {}

        fn next(&mut self) -> u64 {
            0
        }

        fn next_float(&mut self) -> f64 {
            1.0
        }
    }

    fn make_weight_testcase(weight: f64) -> Testcase<BytesInput> {
        Testcase::new(BytesInput::new(weight.to_le_bytes().to_vec()))
    }

    #[expect(clippy::cast_precision_loss)]
    fn assert_weighted_distribution(weights: &[f64]) {
        register_test_types();
        let mut corpus = InMemoryCorpus::new();
        let ids: Vec<CorpusId> = weights
            .iter()
            .map(|&w| corpus.add(make_weight_testcase(w)).unwrap())
            .collect();
        let observer = StdMapObserver::owned("map", vec![0u8; 16]);
        let mut state =
            StdState::new(CoinOneRand, corpus, InMemoryCorpus::new(), &mut (), &mut ()).unwrap();
        let mut scheduler: WeightedScheduler<_, InputWeightScore, _> =
            WeightedScheduler::new(&mut state, &observer);
        for &id in &ids {
            scheduler.on_add(&mut state, id).unwrap();
        }
        scheduler.create_alias_table(&mut state).unwrap();

        let wsmeta = state.metadata::<WeightedScheduleMetadata>().unwrap();
        let mut mass: HashMap<CorpusId, f64> = ids.iter().map(|&id| (id, 0.0)).collect();
        for &id in &ids {
            let prob = *wsmeta.alias_probability().get(&id).unwrap();
            let alias = *wsmeta.alias_table().get(&id).unwrap();
            assert!((0.0..=1.0).contains(&prob), "prob {prob} out of [0, 1]");
            *mass.get_mut(&id).unwrap() += prob;
            *mass.get_mut(&alias).unwrap() += 1.0 - prob;
        }

        let sum: f64 = weights.iter().sum();
        let n = weights.len() as f64;
        for (&id, &w) in ids.iter().zip(weights) {
            let actual = mass[&id] / n;
            let expected = w / sum;
            if w == 0.0 {
                assert!(actual == 0.0, "id {id}: zero-weight entry got {actual}");
            } else {
                assert!(
                    (actual - expected).abs() < 1e-12,
                    "id {id}: got {actual}, expected {expected}"
                );
            }
        }

        // Even a custom `Rand` returning `1.0` must never panic in `next()`.
        let picked = scheduler.next(&mut state).unwrap();
        assert!(ids.contains(&picked));
    }

    #[test]
    fn test_weighted_scheduler_testcase_removal() {
        register_test_types();

        let mut corpus = InMemoryCorpus::new();
        let mut testcase1 = Testcase::new(NopInput {});
        testcase1.set_exec_time(Duration::from_millis(1)); // High weight
        let idx1 = corpus.add(testcase1).unwrap();

        let mut testcase2 = Testcase::new(NopInput {});
        testcase2.set_exec_time(Duration::from_secs(1)); // Low weight
        let idx2 = corpus.add(testcase2).unwrap();

        let observer = StdMapObserver::owned("map", vec![0u8; 16]);
        let mut state = StdState::new(
            StdRand::with_seed(0),
            corpus,
            InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap();

        let mut scheduler = StdWeightedScheduler::new(&mut state, &observer);
        scheduler.on_add(&mut state, idx1).unwrap();
        scheduler.on_add(&mut state, idx2).unwrap();

        *state.corpus_mut().current_mut() = Some(idx1);

        state.corpus_mut().disable(idx1).unwrap();
        *state.corpus_mut().current_mut() = None;

        assert_eq!(scheduler.next(&mut state).unwrap(), idx2);
    }

    #[test]
    fn test_weighted_scheduler_multi_entry_and_tiny_weights() {
        assert_weighted_distribution(&[1.0, 2.0, 5.0, 0.0, 12.0]);
        assert_weighted_distribution(&[10.0, 10.0, 10.0]);

        let mut tiny_normal = vec![0.0; 10];
        tiny_normal[9] = f64::MIN_POSITIVE;
        assert_weighted_distribution(&tiny_normal);

        assert_weighted_distribution(&[1e-312, 1e-309]);
        assert_weighted_distribution(&[f64::MAX / 2.0, f64::MAX / 2.0]);
        assert_weighted_distribution(&[1e20, 1e20, 1e20, 1.0, 0.0, 0.0, 0.0, 0.0]);
        assert_weighted_distribution(&[f64::MIN_POSITIVE, 1e20, 1e20, 1e20, 0.0, 0.0, 0.0, 0.0]);
    }

    #[test]
    fn test_weighted_scheduler_all_zero_uniform_fallback() {
        register_test_types();
        let mut corpus = InMemoryCorpus::new();
        let ids: Vec<CorpusId> = [0.0, 0.0, 0.0]
            .iter()
            .map(|&w| corpus.add(make_weight_testcase(w)).unwrap())
            .collect();
        let observer = StdMapObserver::owned("map", vec![0u8; 16]);
        let mut state =
            StdState::new(CoinOneRand, corpus, InMemoryCorpus::new(), &mut (), &mut ()).unwrap();
        let mut scheduler: WeightedScheduler<_, InputWeightScore, _> =
            WeightedScheduler::new(&mut state, &observer);
        for &id in &ids {
            scheduler.on_add(&mut state, id).unwrap();
        }
        scheduler.create_alias_table(&mut state).unwrap();

        let wsmeta = state.metadata::<WeightedScheduleMetadata>().unwrap();
        for &id in &ids {
            assert_eq!(
                wsmeta.alias_probability().get(&id).unwrap().to_bits(),
                1.0_f64.to_bits()
            );
            assert_eq!(*wsmeta.alias_table().get(&id).unwrap(), id);
        }

        // `CoinOneRand` picks the first corpus entry and returns `coin == 1.0`.
        assert_eq!(scheduler.next(&mut state).unwrap(), ids[0]);
    }

    #[test]
    fn test_weighted_scheduler_invalid_weights() {
        register_test_types();
        let invalid_cases: [&[f64]; 5] = [
            &[-1.0, 2.0],
            &[f64::NAN, 1.0],
            &[f64::INFINITY, 1.0],
            &[f64::NEG_INFINITY, 1.0],
            &[f64::MAX, f64::MAX],
        ];
        for weights in invalid_cases {
            let mut corpus = InMemoryCorpus::new();
            let ids: Vec<CorpusId> = weights
                .iter()
                .map(|_| corpus.add(make_weight_testcase(1.0)).unwrap())
                .collect();
            let observer = StdMapObserver::owned("map", vec![0u8; 16]);
            let mut state = StdState::new(
                StdRand::with_seed(0),
                corpus,
                InMemoryCorpus::new(),
                &mut (),
                &mut (),
            )
            .unwrap();
            let scheduler: WeightedScheduler<_, InputWeightScore, StdMapObserver<'_, u8, false>> =
                WeightedScheduler::new(&mut state, &observer);

            // Seed a valid table first and ensure failed validation leaves it intact.
            scheduler.create_alias_table(&mut state).unwrap();
            let prev_probs = state
                .metadata::<WeightedScheduleMetadata>()
                .unwrap()
                .alias_probability()
                .clone();
            let prev_table = state
                .metadata::<WeightedScheduleMetadata>()
                .unwrap()
                .alias_table()
                .clone();

            for (&id, &w) in ids.iter().zip(weights) {
                state
                    .corpus()
                    .get(id)
                    .unwrap()
                    .borrow_mut()
                    .set_input(BytesInput::new(w.to_le_bytes().to_vec()));
            }
            assert!(
                scheduler.create_alias_table(&mut state).is_err(),
                "expected error for weights {weights:?}"
            );
            let wsmeta = state.metadata::<WeightedScheduleMetadata>().unwrap();
            assert_eq!(wsmeta.alias_probability(), &prev_probs);
            assert_eq!(wsmeta.alias_table(), &prev_table);
        }
    }

    #[test]
    fn test_invalidate_and_avoid_crash_rebuild_on_next() {
        use crate::{
            corpus::SchedulerTestcaseMetadata,
            schedulers::{
                minimizer::TopRatedsMetadata,
                powersched::{PowerSchedule, SchedulerMetadata},
            },
        };

        register_test_types();
        let observer = StdMapObserver::owned("map", vec![0u8; 4]);
        let mut strat = PowerSchedule::explore();
        strat.set_avoid_crash();
        let mut state = StdState::new(
            StdRand::with_seed(2),
            InMemoryCorpus::new(),
            InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap();
        let mut sched = StdWeightedScheduler::with_schedule(&mut state, &observer, Some(strat));
        let mut top = TopRatedsMetadata::new();
        top.map_mut().insert(0, CorpusId(0));
        state.add_metadata(top);

        let mut ids = Vec::new();
        for ms in [1_u64, 9] {
            let mut tc = Testcase::new(NopInput {});
            tc.set_exec_time(Duration::from_millis(ms));
            tc.add_metadata(SchedulerTestcaseMetadata::new(0));
            let id = state.corpus_mut().add(tc).unwrap();
            sched.on_add(&mut state, id).unwrap();
            ids.push(id);
        }
        let _ = sched.next(&mut state).unwrap();

        // Simulate calibration completing without adding any new corpus entry.
        for &id in &ids {
            state
                .corpus()
                .get(id)
                .unwrap()
                .borrow_mut()
                .set_scheduled_count(1);
        }
        let psmeta = state.metadata_mut::<SchedulerMetadata>().unwrap();
        psmeta.set_cycles(2);
        psmeta.set_exec_time(Duration::from_millis(10));
        psmeta.set_bitmap_entries(2);
        state
            .metadata_mut::<WeightedScheduleMetadata>()
            .unwrap()
            .invalidate_table();
        let picked = sched.next(&mut state).unwrap();
        assert!(
            state
                .metadata::<WeightedScheduleMetadata>()
                .unwrap()
                .alias_probability()[&ids[1]]
                < 0.5
        );

        // Once the scheduled entry finds an objective (even with `scheduled_count == 0`), `next()` excludes it.
        let mut picked_tc = state.corpus().get(picked).unwrap().borrow_mut();
        picked_tc.set_scheduled_count(0);
        picked_tc.found_objective();
        drop(picked_tc);
        for _ in 0..16 {
            assert_ne!(sched.next(&mut state).unwrap(), picked);
        }

        // Deserializing `WeightedScheduleMetadata` marks the table invalidated so reusing a
        // `WeightedScheduler` rebuilds the alias table and refreshes `has_positive_weight`.
        let bytes =
            postcard::to_allocvec(state.metadata::<WeightedScheduleMetadata>().unwrap()).unwrap();
        let restored: WeightedScheduleMetadata = postcard::from_bytes(&bytes).unwrap();
        assert!(restored.is_table_invalidated());
        assert!(!restored.has_positive_weight);
        *state.metadata_mut::<WeightedScheduleMetadata>().unwrap() = restored;
        assert_ne!(sched.next(&mut state).unwrap(), picked);
        let wsmeta = state.metadata::<WeightedScheduleMetadata>().unwrap();
        assert!(!wsmeta.is_table_invalidated());
        assert!(wsmeta.has_positive_weight);
    }
}
