//! SIMD accelerated map feedback with stable Rust.

use alloc::{borrow::Cow, vec::Vec};
use core::{
    fmt::Debug,
    marker::PhantomData,
    ops::{Deref, DerefMut},
};

use libafl_bolts::{
    AsIter, Error, Named, ToSlice,
    simd::{
        Reducer, SimdReducer, VectorType, covmap_is_interesting_simd_into,
        covmap_update_history_simd,
    },
    tuples::{Handle, MatchName, MatchNameRef},
};
use serde::{Serialize, de::DeserializeOwned};

use super::{
    DifferentIsNovel, Feedback, HasObserverHandle, MapFeedback, StateInitializer,
    map::{MapNoveltiesMetadata, debug_assert_covered_count, finalize_append_metadata},
};
use crate::{
    HasMetadata, HasNamedMetadata,
    corpus::Testcase,
    events::EventFirer,
    executors::ExitKind,
    feedbacks::MapFeedbackMetadata,
    observers::{CanTrack, MapObserver},
    state::HasExecutions,
};

#[inline]
fn prepare_map_and_state<'o, 's, C, O, OT, S>(
    handle: &Handle<C>,
    name: &str,
    state: &'s mut S,
    observers: &'o OT,
) -> (
    &'s mut MapFeedbackMetadata<u8>,
    <O as ToSlice<'o>>::SliceRef,
    usize,
    u8,
)
where
    C: AsRef<O> + 'o,
    O: MapObserver<Entry = u8> + ToSlice<'o, Entry = u8> + 'o,
    OT: MatchName,
    S: HasNamedMetadata,
{
    // TODO Replace with match_name_type when stable
    let observer = observers
        .get(handle)
        .expect("MapObserver not found. This is likely because you entered the crash handler with the wrong executor/observer")
        .as_ref();
    let map_state = state
        .named_metadata_map_mut()
        .get_mut::<MapFeedbackMetadata<u8>>(name)
        .unwrap();
    let size = observer.usable_count();
    let len = observer.len();
    assert!(
        size <= len,
        "MapObserver usable_count ({size}) exceeds len ({len})"
    );
    let initial = observer.initial();
    if map_state.history_map.len() < len {
        map_state.history_map.resize(len, initial);
    }
    let map = observer.to_slice();
    assert!(
        map.len() >= size,
        "MapObserver slice len ({}) is smaller than usable_count ({size})",
        map.len()
    );
    (map_state, map, size, initial)
}

/// Stable Rust wrapper for SIMD accelerated map feedback. Unfortunately, we have to
/// keep this until specialization is stablized (not yet since 2016).
#[derive(Debug, Clone)]
pub struct SimdMapFeedback<C, O, R, V>
where
    R: SimdReducer<V>,
{
    map: MapFeedback<C, DifferentIsNovel, O, R::PrimitiveReducer>,
    _ph: PhantomData<V>,
}

impl<C, O, R, V> SimdMapFeedback<C, O, R, V>
where
    O: MapObserver<Entry = u8> + for<'a> ToSlice<'a, Entry = u8> + for<'a> AsIter<'a, Item = u8>,
    C: CanTrack + AsRef<O>,
    R: SimdReducer<V>,
    V: VectorType + Copy + Eq,
{
    fn is_interesting_u8_simd_optimized<S, OT>(&mut self, state: &mut S, observers: &OT) -> bool
    where
        S: HasNamedMetadata,
        OT: MatchName,
    {
        let (map_state, map, size, initial) = prepare_map_and_state::<C, O, _, _>(
            self.map.observer_handle(),
            self.map.name(),
            state,
            observers,
        );

        let interesting = covmap_is_interesting_simd_into::<R, V>(
            &map_state.history_map,
            &map[..size],
            initial,
            self.map.novelties.as_mut(),
        );
        #[cfg(feature = "track_hit_feedbacks")]
        {
            self.last_result = Some(interesting);
        }
        interesting
    }
}

impl<C, O, R, V> SimdMapFeedback<C, O, R, V>
where
    R: SimdReducer<V>,
{
    /// Wraps an existing map and enable SIMD acceleration. This will use standard SIMD
    /// implementation, which might vary based on target architecture according to our
    /// benchmark.
    #[must_use]
    pub fn wrap(map: MapFeedback<C, DifferentIsNovel, O, R::PrimitiveReducer>) -> Self {
        Self {
            map,
            _ph: PhantomData,
        }
    }
}

/// Implementation that mocks [`MapFeedback`], note the bound of O is intentionally stricter
/// than we we need to hint users when their entry is not `u8`. Without this bound, there
/// would be bound related errors in [`crate::fuzzer::StdFuzzer`], which is super confusing
/// and misleading.
impl<C, O, R, V> SimdMapFeedback<C, O, R, V>
where
    R: SimdReducer<V>,
    C: CanTrack + AsRef<O> + Named,
    O: MapObserver<Entry = u8> + for<'a> ToSlice<'a, Entry = u8> + for<'a> AsIter<'a, Item = u8>,
{
    /// Mock [`MapFeedback::new`]. If you are getting bound errors, your entry is probably not
    /// `u8` and you should use [`MapFeedback`] instead.
    #[must_use]
    pub fn new(map_observer: &C) -> Self {
        let map = MapFeedback::new(map_observer);
        Self {
            map,
            _ph: PhantomData,
        }
    }

    /// Mock [`MapFeedback::with_name`] If you are getting bound errors, your entry is probably not
    /// `u8` and you should use [`MapFeedback`] instead.
    #[must_use]
    pub fn with_name(name: &'static str, map_observer: &C) -> Self {
        let map = MapFeedback::with_name(name, map_observer);
        Self {
            map,
            _ph: PhantomData,
        }
    }
}

impl<C, O, R, V> Deref for SimdMapFeedback<C, O, R, V>
where
    R: SimdReducer<V>,
{
    type Target = MapFeedback<C, DifferentIsNovel, O, R::PrimitiveReducer>;
    fn deref(&self) -> &Self::Target {
        &self.map
    }
}

impl<C, O, R, V> DerefMut for SimdMapFeedback<C, O, R, V>
where
    R: SimdReducer<V>,
{
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.map
    }
}

impl<C, O, S, R, V> StateInitializer<S> for SimdMapFeedback<C, O, R, V>
where
    O: MapObserver,
    O::Entry: 'static + Default + Debug + DeserializeOwned + Serialize,
    S: HasNamedMetadata,
    R: SimdReducer<V>,
{
    fn init_state(&mut self, state: &mut S) -> Result<(), Error> {
        self.map.init_state(state)
    }
}

impl<C, O, R, V> HasObserverHandle for SimdMapFeedback<C, O, R, V>
where
    R: SimdReducer<V>,
{
    type Observer = C;

    #[inline]
    fn observer_handle(&self) -> &Handle<C> {
        self.map.observer_handle()
    }
}

impl<C, O, R, V> Named for SimdMapFeedback<C, O, R, V>
where
    R: SimdReducer<V>,
{
    #[inline]
    fn name(&self) -> &Cow<'static, str> {
        self.map.name()
    }
}

// Delegate implementations to inner mapping except is_interesting and append_metadata
impl<C, O, EM, I, OT, S, R, V> Feedback<EM, I, OT, S> for SimdMapFeedback<C, O, R, V>
where
    C: CanTrack + AsRef<O>,
    EM: EventFirer<I, S>,
    O: MapObserver<Entry = u8> + for<'a> ToSlice<'a, Entry = u8> + for<'a> AsIter<'a, Item = u8>,
    OT: MatchName,
    S: HasNamedMetadata + HasExecutions,
    R: SimdReducer<V>,
    V: VectorType + Copy + Eq,
    R::PrimitiveReducer: Reducer<u8>,
{
    fn is_interesting(
        &mut self,
        state: &mut S,
        _manager: &mut EM,
        _input: &I,
        observers: &OT,
        _exit_kind: &ExitKind,
    ) -> Result<bool, Error> {
        let res = self.is_interesting_u8_simd_optimized(state, observers);
        Ok(res)
    }

    #[cfg(feature = "track_hit_feedbacks")]
    fn last_result(&self) -> Result<bool, Error> {
        // cargo +nightly doc asks so
        <MapFeedback<C, DifferentIsNovel, O, <R as SimdReducer<V>>::PrimitiveReducer> as Feedback<
            EM,
            I,
            OT,
            S,
        >>::last_result(&self.map)
    }

    #[cfg(feature = "track_hit_feedbacks")]
    fn append_hit_feedbacks(&self, list: &mut Vec<Cow<'static, str>>) -> Result<(), Error> {
        // cargo +nightly doc asks so
        <MapFeedback<C, DifferentIsNovel, O, <R as SimdReducer<V>>::PrimitiveReducer> as Feedback<
            EM,
            I,
            OT,
            S,
        >>::append_hit_feedbacks(&self.map, list)
    }

    fn append_metadata(
        &mut self,
        state: &mut S,
        manager: &mut EM,
        observers: &OT,
        testcase: &mut Testcase<I>,
    ) -> Result<(), Error> {
        if let Some(novelties) = self.map.novelties.as_mut().map(core::mem::take) {
            let meta = MapNoveltiesMetadata::new(novelties);
            testcase.add_metadata(meta);
        }
        let (map_state, map, size, initial) = prepare_map_and_state::<C, O, _, _>(
            self.map.observer_handle(),
            self.map.name(),
            state,
            observers,
        );

        let mut indices = C::INDICES.then(Vec::new);
        let newly_covered = covmap_update_history_simd::<R, V>(
            &mut map_state.history_map,
            &map[..size],
            initial,
            indices.as_mut(),
        );
        map_state.num_covered_map_indexes += newly_covered;

        debug_assert_covered_count(
            &map_state.history_map,
            &initial,
            map_state.num_covered_map_indexes,
        );

        let covered = map_state.num_covered_map_indexes;
        let map_len = map_state.history_map.len();
        finalize_append_metadata(
            &self.map.stats_name,
            indices,
            covered,
            map_len,
            state,
            manager,
            testcase,
        )
    }
}

#[cfg(test)]
mod tests {
    use alloc::{borrow::Cow, vec, vec::Vec};

    use libafl_bolts::{
        Error, HasLen, Named, ToSlice,
        rands::StdRand,
        simd::{NopReducer, vector::u8x16},
        tuples::tuple_list,
    };
    use serde::{Deserialize, Serialize};

    use super::SimdMapFeedback;
    use crate::{
        HasMetadata, HasNamedMetadata,
        corpus::{InMemoryCorpus, Testcase},
        events::NopEventManager,
        executors::ExitKind,
        feedbacks::{
            Feedback, MapFeedbackMetadata, MapIndexesMetadata, MapNoveltiesMetadata,
            MaxMapFeedback, MinMapFeedback, StateInitializer,
        },
        inputs::NopInput,
        observers::{CanTrack, MapObserver, StdMapObserver},
        state::StdState,
    };

    #[derive(Debug, Clone, Hash, Serialize, Deserialize)]
    struct TestMapObserver {
        name: Cow<'static, str>,
        map: Vec<u8>,
        reported_len: usize,
        usable: usize,
        initial: u8,
    }

    impl Named for TestMapObserver {
        fn name(&self) -> &Cow<'static, str> {
            &self.name
        }
    }

    impl HasLen for TestMapObserver {
        fn len(&self) -> usize {
            self.reported_len
        }
    }

    impl AsRef<Self> for TestMapObserver {
        fn as_ref(&self) -> &Self {
            self
        }
    }

    impl AsMut<Self> for TestMapObserver {
        fn as_mut(&mut self) -> &mut Self {
            self
        }
    }

    impl<'a> ToSlice<'a> for TestMapObserver {
        type Entry = u8;
        type SliceRef = &'a [u8];

        fn to_slice(&'a self) -> Self::SliceRef {
            &self.map
        }
    }

    impl MapObserver for TestMapObserver {
        type Entry = u8;

        fn get(&self, idx: usize) -> u8 {
            self.map[idx]
        }

        fn set(&mut self, idx: usize, val: u8) {
            self.map[idx] = val;
        }

        fn usable_count(&self) -> usize {
            self.usable
        }

        fn count_bytes(&self) -> u64 {
            libafl_bolts::simd::count_non_initial(&self.map[..self.usable], self.initial)
        }

        fn initial(&self) -> u8 {
            self.initial
        }

        fn reset_map(&mut self) -> Result<(), Error> {
            self.map.fill(self.initial);
            Ok(())
        }

        fn to_vec(&self) -> Vec<u8> {
            self.map[..self.usable].to_vec()
        }

        fn how_many_set(&self, indexes: &[usize]) -> usize {
            indexes
                .iter()
                .filter(|&&i| i < self.usable && self.map[i] != self.initial)
                .count()
        }
    }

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
                    libafl_bolts::serdeany::RegistryBuilder::register::<MapFeedbackMetadata<u8>>();
                    libafl_bolts::serdeany::RegistryBuilder::register::<MapIndexesMetadata>();
                    libafl_bolts::serdeany::RegistryBuilder::register::<MapNoveltiesMetadata>();
                }
            });
        }
    }

    #[test]
    fn test_min_map_feedback_initial_ff_and_flaky_lane() {
        register_metadata();

        // `initial = 0xFF`: history_map must resize with 0xFF, not 0.
        let mut obs = StdMapObserver::owned("min_ff", vec![0xffu8; 130]);
        *obs.initial_mut() = 0xff;
        let tracked = obs.track_indices().track_novelties();
        let mut feedback = MinMapFeedback::new(&tracked);
        let mut state = StdState::new(
            StdRand::with_seed(0),
            InMemoryCorpus::<NopInput>::new(),
            InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap();
        feedback.init_state(&mut state).unwrap();
        let mut mgr = NopEventManager::new();
        let input = NopInput {};
        let mut observers = tuple_list!(tracked);

        // All-initial map is not interesting and initializes history_map to 0xFF.
        assert!(
            !feedback
                .is_interesting(&mut state, &mut mgr, &input, &observers, &ExitKind::Ok)
                .unwrap()
        );
        assert!(
            state
                .named_metadata_map()
                .get::<MapFeedbackMetadata<u8>>("min_ff")
                .unwrap()
                .history_map
                .iter()
                .all(|&b| b == 0xff)
        );

        // Values < 0xFF (including >= 0x80) are interesting.
        observers.0.as_mut()[3] = 0x80;
        observers.0.as_mut()[129] = 0x10;
        assert!(
            feedback
                .is_interesting(&mut state, &mut mgr, &input, &observers, &ExitKind::Ok)
                .unwrap()
        );
        let mut tc = Testcase::new(NopInput {});
        feedback
            .append_metadata(&mut state, &mut mgr, &observers, &mut tc)
            .unwrap();
        assert_eq!(
            tc.metadata::<MapNoveltiesMetadata>().unwrap().list,
            vec![3, 129]
        );
        assert_eq!(
            tc.metadata::<MapIndexesMetadata>().unwrap().list,
            vec![3, 129]
        );

        // Same or higher values (plus 0xFF initial lanes) are not interesting.
        observers.0.as_mut()[3] = 0x90;
        assert!(
            !feedback
                .is_interesting(&mut state, &mut mgr, &input, &observers, &ExitKind::Ok)
                .unwrap()
        );

        // `initial = 0x80` with a `u8::MAX` flaky lane written by `CalibrationStage`:
        // an unhit lane (`map[i] == 0x80`) must be masked so `is_interesting` does not loop.
        let mut obs2 = StdMapObserver::owned("min_80", vec![0x80u8; 130]);
        *obs2.initial_mut() = 0x80;
        let tracked2 = obs2.track_novelties();
        let mut feedback2 = MinMapFeedback::new(&tracked2);
        feedback2.init_state(&mut state).unwrap();
        let mut hist = vec![0x80u8; 130];
        hist[0] = u8::MAX;
        hist[129] = u8::MAX;
        *state
            .named_metadata_map_mut()
            .get_mut::<MapFeedbackMetadata<u8>>("min_80")
            .unwrap() = MapFeedbackMetadata::with_history_map(hist, 0x80);
        let mut observers2 = tuple_list!(tracked2);
        assert!(
            !feedback2
                .is_interesting(&mut state, &mut mgr, &input, &observers2, &ExitKind::Ok)
                .unwrap()
        );
        // A genuinely hit lane (`0x90 != 0x80`, `< 0xFF`) is still detected.
        observers2.0.as_mut()[0] = 0x90;
        assert!(
            feedback2
                .is_interesting(&mut state, &mut mgr, &input, &observers2, &ExitKind::Ok)
                .unwrap()
        );
        let mut tc2 = Testcase::new(NopInput {});
        feedback2
            .append_metadata(&mut state, &mut mgr, &observers2, &mut tc2)
            .unwrap();
        assert_eq!(
            tc2.metadata::<MapNoveltiesMetadata>().unwrap().list,
            vec![0]
        );
    }

    #[test]
    fn test_nop_reducer_masks_initial_lanes() {
        register_metadata();

        let obs = StdMapObserver::owned("nop", vec![0u8; 67]);
        let tracked = obs.track_novelties();
        let mut feedback: SimdMapFeedback<_, _, NopReducer, u8x16> = SimdMapFeedback::new(&tracked);
        let mut state = StdState::new(
            StdRand::with_seed(0),
            InMemoryCorpus::<NopInput>::new(),
            InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap();
        feedback.init_state(&mut state).unwrap();
        let mut mgr = NopEventManager::new();
        let input = NopInput {};
        let mut observers = tuple_list!(tracked);

        observers.0.as_mut()[0] = 5;
        observers.0.as_mut()[66] = 9;
        assert!(
            feedback
                .is_interesting(&mut state, &mut mgr, &input, &observers, &ExitKind::Ok)
                .unwrap()
        );
        let mut tc = Testcase::new(NopInput {});
        feedback
            .append_metadata(&mut state, &mut mgr, &observers, &mut tc)
            .unwrap();
        assert_eq!(
            tc.metadata::<MapNoveltiesMetadata>().unwrap().list,
            vec![0, 66]
        );

        // Returning to initial (0) must NOT trigger a false-interesting loop.
        observers.0.as_mut()[0] = 0;
        observers.0.as_mut()[66] = 0;
        assert!(
            !feedback
                .is_interesting(&mut state, &mut mgr, &input, &observers, &ExitKind::Ok)
                .unwrap()
        );
        assert_eq!(*feedback.map.novelties.as_ref().unwrap(), [] as [usize; 0]);
    }

    #[test]
    fn test_simd_map_feedback_usable_count_less_than_len() {
        register_metadata();

        let mut map = vec![0u8; 64];
        // Populate only entries at or beyond `usable_count` (`19`): these must be ignored.
        map[19] = 9;
        map[31] = 7;
        map[63] = 5;
        let obs = TestMapObserver {
            name: Cow::Borrowed("usable_sub"),
            map,
            reported_len: 64,
            usable: 19,
            initial: 0,
        };
        let tracked = obs.track_indices().track_novelties();
        let mut feedback = MaxMapFeedback::new(&tracked);
        let mut state = StdState::new(
            StdRand::with_seed(0),
            InMemoryCorpus::<NopInput>::new(),
            InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap();
        feedback.init_state(&mut state).unwrap();
        let mut mgr = NopEventManager::new();
        let input = NopInput {};
        let mut observers = tuple_list!(tracked);

        assert!(
            !feedback
                .is_interesting(&mut state, &mut mgr, &input, &observers, &ExitKind::Ok)
                .unwrap()
        );
        let meta = state
            .named_metadata_map()
            .get::<MapFeedbackMetadata<u8>>("usable_sub")
            .unwrap();
        assert_eq!(meta.history_map.len(), 64);
        assert!(meta.history_map.iter().all(|&b| b == 0));

        // Hits inside `0..usable_count` are detected and recorded; tail entries remain untouched.
        observers.0.as_mut().map[2] = 3;
        observers.0.as_mut().map[18] = 4;
        assert!(
            feedback
                .is_interesting(&mut state, &mut mgr, &input, &observers, &ExitKind::Ok)
                .unwrap()
        );
        let mut tc = Testcase::new(NopInput {});
        feedback
            .append_metadata(&mut state, &mut mgr, &observers, &mut tc)
            .unwrap();
        assert_eq!(
            tc.metadata::<MapNoveltiesMetadata>().unwrap().list,
            vec![2, 18]
        );
        assert_eq!(
            tc.metadata::<MapIndexesMetadata>().unwrap().list,
            vec![2, 18]
        );
        let meta = state
            .named_metadata_map()
            .get::<MapFeedbackMetadata<u8>>("usable_sub")
            .unwrap();
        assert_eq!(meta.num_covered_map_indexes, 2);
        assert_eq!(meta.history_map[2], 3);
        assert_eq!(meta.history_map[18], 4);
        assert_eq!(meta.history_map[19], 0);
        assert_eq!(meta.history_map[63], 0);
    }

    #[test]
    #[should_panic(expected = "exceeds len")]
    fn test_simd_map_feedback_usable_count_exceeds_len_panics() {
        register_metadata();

        let obs = TestMapObserver {
            name: Cow::Borrowed("bad_usable"),
            map: vec![0u8; 32],
            reported_len: 16,
            usable: 20,
            initial: 0,
        };
        let mut feedback = MaxMapFeedback::new(&obs);
        let mut state = StdState::new(
            StdRand::with_seed(0),
            InMemoryCorpus::<NopInput>::new(),
            InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap();
        feedback.init_state(&mut state).unwrap();
        let mut mgr = NopEventManager::new();
        let input = NopInput {};
        let observers = tuple_list!(obs);
        let _ = feedback.is_interesting(&mut state, &mut mgr, &input, &observers, &ExitKind::Ok);
    }

    #[test]
    #[should_panic(expected = "smaller than usable_count")]
    fn test_simd_map_feedback_slice_shorter_than_usable_count_panics() {
        register_metadata();

        let obs = TestMapObserver {
            name: Cow::Borrowed("short_slice"),
            map: vec![0u8; 10],
            reported_len: 32,
            usable: 20,
            initial: 0,
        };
        let mut feedback = MaxMapFeedback::new(&obs);
        let mut state = StdState::new(
            StdRand::with_seed(0),
            InMemoryCorpus::<NopInput>::new(),
            InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap();
        feedback.init_state(&mut state).unwrap();
        let mut mgr = NopEventManager::new();
        let input = NopInput {};
        let observers = tuple_list!(obs);
        let _ = feedback.is_interesting(&mut state, &mut mgr, &input, &observers, &ExitKind::Ok);
    }
}
