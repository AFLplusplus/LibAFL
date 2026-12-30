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

/// Stable Rust wrapper for SIMD accelerated map feedback. Unfortunately, we have to
/// keep this until specialization is stablized (not yet since 2016).
#[derive(Debug)]
pub struct SimdMapFeedback<C, O, R, V>
where
    R: SimdReducer<V>,
{
    map: MapFeedback<C, DifferentIsNovel, O, R::PrimitiveReducer>,
    _ph: PhantomData<V>,
}

// Implement `Clone` without requiring `C`, `O`, `R`, or `V` to implement `Clone`;
// otherwise `.clone()` auto-derefs through `Deref` to scalar `MapFeedback`.
impl<C, O, R, V> Clone for SimdMapFeedback<C, O, R, V>
where
    R: SimdReducer<V>,
{
    fn clone(&self) -> Self {
        Self {
            map: self.map.clone(),
            _ph: PhantomData,
        }
    }
}

impl<C, O, R, V> SimdMapFeedback<C, O, R, V>
where
    O: MapObserver<Entry = u8> + for<'a> ToSlice<'a, Entry = u8> + for<'a> AsIter<'a, Item = u8>,
    C: CanTrack + AsRef<O>,
    R: SimdReducer<V>,
    V: VectorType + Copy + Eq,
{
    #[inline]
    fn prepare_map_and_state<'o, 's, OT, S>(
        &self,
        state: &'s mut S,
        observers: &'o OT,
    ) -> (
        &'s mut MapFeedbackMetadata<u8>,
        <O as ToSlice<'o>>::SliceRef,
        usize,
        u8,
    )
    where
        C: 'o,
        O: 'o,
        OT: MatchName,
        S: HasNamedMetadata,
    {
        // TODO Replace with match_name_type when stable
        let observer = observers
            .get(self.map.observer_handle())
            .expect("MapObserver not found. This is likely because you entered the crash handler with the wrong executor/observer")
            .as_ref();
        let map_state = state
            .named_metadata_map_mut()
            .get_mut::<MapFeedbackMetadata<u8>>(self.map.name())
            .unwrap();
        let (size, len, initial) = (observer.usable_count(), observer.len(), observer.initial());
        let map = observer.to_slice();
        assert!(
            size <= len && map.len() >= size,
            "MapObserver usable_count ({size}) exceeds len ({len}) or slice len ({})",
            map.len()
        );
        if map_state.history_map.len() < len {
            map_state.history_map.resize(len, initial);
        }
        (map_state, map, size, initial)
    }

    fn is_interesting_u8_simd_optimized<S, OT>(&mut self, state: &mut S, observers: &OT) -> bool
    where
        S: HasNamedMetadata,
        OT: MatchName,
    {
        let (map_state, map, size, initial) = self.prepare_map_and_state(state, observers);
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
        let (map_state, map, size, initial) = self.prepare_map_and_state(state, observers);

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

        let (covered, map_len) = (
            map_state.num_covered_map_indexes,
            map_state.history_map.len(),
        );
        finalize_append_metadata(
            self.map.stats_name.clone(),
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
    use alloc::vec;

    use libafl_bolts::{
        rands::StdRand,
        simd::{NopReducer, vector::u8x16},
        tuples::tuple_list,
    };

    use super::SimdMapFeedback;
    use crate::{
        HasMetadata, HasNamedMetadata,
        corpus::{InMemoryCorpus, Testcase},
        events::NopEventManager,
        executors::ExitKind,
        feedbacks::{
            Feedback, MapFeedbackMetadata, MapIndexesMetadata, MapNoveltiesMetadata,
            MinMapFeedback, StateInitializer,
        },
        inputs::NopInput,
        observers::{CanTrack, StdMapObserver},
        state::StdState,
    };

    fn is_interesting<F: Feedback<NopEventManager, NopInput, OT, S>, OT, S>(
        fb: &mut F,
        state: &mut S,
        obs: &OT,
    ) -> bool {
        let mut mgr = NopEventManager::new();
        fb.is_interesting(state, &mut mgr, &NopInput {}, obs, &ExitKind::Ok)
            .unwrap()
    }

    #[test]
    fn test_simd_map_feedback_initial_masking_and_metadata() {
        #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
        {
            #[cfg(not(feature = "std"))]
            extern crate std;
            use libafl_bolts::serdeany::RegistryBuilder as Reg;
            static ONCE: std::sync::Once = std::sync::Once::new();
            ONCE.call_once(|| unsafe {
                Reg::register::<MapFeedbackMetadata<u8>>();
                Reg::register::<MapIndexesMetadata>();
                Reg::register::<MapNoveltiesMetadata>();
            });
        }

        let mut state = StdState::new(
            StdRand::with_seed(0),
            InMemoryCorpus::<NopInput>::new(),
            InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap();
        let mut mgr = NopEventManager::new();

        // `MinMapFeedback` with `initial = 0xFF`: history resizes with `0xFF`, collects indices & novelties.
        let mut obs = StdMapObserver::owned("min_ff", vec![0xffu8; 130]);
        *obs.initial_mut() = 0xff;
        let tracked = obs.track_indices().track_novelties();
        let mut fb = MinMapFeedback::new(&tracked);
        fb.init_state(&mut state).unwrap();
        let mut observers = tuple_list!(tracked);

        assert!(!is_interesting(&mut fb, &mut state, &observers));
        let hist = &state
            .named_metadata_map()
            .get::<MapFeedbackMetadata<u8>>("min_ff")
            .unwrap()
            .history_map;
        assert!(hist.iter().all(|&b| b == 0xff));
        observers.0.as_mut()[3] = 0x80;
        observers.0.as_mut()[129] = 0x10;
        assert!(is_interesting(&mut fb, &mut state, &observers));
        let mut tc = Testcase::new(NopInput {});
        fb.append_metadata(&mut state, &mut mgr, &observers, &mut tc)
            .unwrap();
        assert_eq!(
            tc.metadata::<MapNoveltiesMetadata>().unwrap().list,
            [3, 129]
        );
        assert_eq!(tc.metadata::<MapIndexesMetadata>().unwrap().list, [3, 129]);
        observers.0.as_mut()[3] = 0x90;
        assert!(!is_interesting(&mut fb, &mut state, &observers));

        // `NopReducer` masks `initial = 0` lanes and clears novelties when non-interesting.
        let tracked_nop = StdMapObserver::owned("nop", vec![0u8; 67]).track_novelties();
        let mut fb_nop: SimdMapFeedback<_, _, NopReducer, u8x16> =
            SimdMapFeedback::new(&tracked_nop);
        fb_nop.init_state(&mut state).unwrap();
        let mut obs_nop = tuple_list!(tracked_nop);
        (obs_nop.0.as_mut()[0], obs_nop.0.as_mut()[66]) = (5, 9);
        assert!(is_interesting(&mut fb_nop, &mut state, &obs_nop));
        let mut tc = Testcase::new(NopInput {});
        fb_nop
            .append_metadata(&mut state, &mut mgr, &obs_nop, &mut tc)
            .unwrap();
        assert_eq!(tc.metadata::<MapNoveltiesMetadata>().unwrap().list, [0, 66]);
        (obs_nop.0.as_mut()[0], obs_nop.0.as_mut()[66]) = (0, 0);
        assert!(!is_interesting(&mut fb_nop, &mut state, &obs_nop));
        assert_eq!(
            fb_nop.map.novelties.as_ref().unwrap().as_slice(),
            &[] as &[usize]
        );
    }

    #[test]
    fn test_simd_map_feedback_clone_preserves_simd_type() {
        use libafl_bolts::{Named, simd::SimdReducer};

        use crate::feedbacks::{AflMapFeedback, MaxMapFeedback};

        // Calling `.clone()` on `&SimdMapFeedback` must return `SimdMapFeedback`, not auto-deref
        // to scalar `MapFeedback`, even without `Clone` bounds on `C`, `O`, `R`, or `V`.
        fn assert_clone_preserves<C, O, R: SimdReducer<V>, V>(fb: &SimdMapFeedback<C, O, R, V>) {
            let cloned: SimdMapFeedback<C, O, R, V> = fb.clone();
            assert_eq!(cloned.name(), fb.name());
        }

        struct NonCloneObs;
        fn assert_impls_clone<T: Clone>() {}
        assert_impls_clone::<MaxMapFeedback<NonCloneObs, NonCloneObs>>();
        assert_impls_clone::<MinMapFeedback<NonCloneObs, NonCloneObs>>();
        assert_impls_clone::<AflMapFeedback<NonCloneObs, NonCloneObs>>();

        let tracked = StdMapObserver::owned("m", vec![0u8; 32]).track_indices();
        assert_clone_preserves(&MaxMapFeedback::new(&tracked));
        assert_clone_preserves(&MinMapFeedback::new(&tracked));
        assert_clone_preserves(&AflMapFeedback::new(&tracked));
    }
}
