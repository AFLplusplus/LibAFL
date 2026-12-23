//! The [`MinimizerScheduler`]`s` are a family of corpus schedulers that feed the fuzzer
//! with [`Testcase`]`s` only from a subset of the total [`Corpus`].

use alloc::vec::Vec;
use core::{any::type_name, cmp::Ordering, marker::PhantomData};

use hashbrown::{HashMap, HashSet};
use libafl_bolts::{AsIter, HasRefCnt, rands::Rand, serdeany::SerdeAny, tuples::MatchName};
use serde::{Deserialize, Serialize};

use super::HasQueueCycles;
use crate::{
    Error, HasMetadata,
    corpus::{Corpus, CorpusId, Testcase},
    feedbacks::MapIndexesMetadata,
    observers::CanTrack,
    require_index_tracking,
    schedulers::{LenTimeMulTestcasePenalty, RemovableScheduler, Scheduler, TestcasePenalty},
    state::{HasCorpus, HasRand},
};

/// Default probability to skip the non-favored values
pub const DEFAULT_SKIP_NON_FAVORED_PROB: f64 = 0.95;

/// A testcase metadata saying if a testcase is favored
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(
    any(not(feature = "serdeany_autoreg"), miri),
    expect(clippy::unsafe_derive_deserialize)
)] // for SerdeAny
pub struct IsFavoredMetadata {}

libafl_bolts::impl_serdeany!(IsFavoredMetadata);

/// Snapshot of corpus counts recorded by the last completed [`MinimizerScheduler::cull`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CullSnapshot {
    corpus_count: usize,
    disabled_count: usize,
}

/// A state metadata holding a map of favoreds testcases for each map entry
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(
    any(not(feature = "serdeany_autoreg"), miri),
    expect(clippy::unsafe_derive_deserialize)
)] // for SerdeAny
pub struct TopRatedsMetadata {
    /// map index -> corpus index
    map: HashMap<usize, CorpusId>,
    /// Corpus counts at the last [`MinimizerScheduler::cull`], or `None` when dirty.
    #[serde(skip)]
    last_cull: Option<CullSnapshot>,
}

libafl_bolts::impl_serdeany!(TopRatedsMetadata);

impl TopRatedsMetadata {
    /// Creates a new [`struct@TopRatedsMetadata`]
    #[must_use]
    pub fn new() -> Self {
        Self {
            map: HashMap::default(),
            last_cull: None,
        }
    }

    /// Getter for map
    #[must_use]
    pub fn map(&self) -> &HashMap<usize, CorpusId> {
        &self.map
    }

    /// Mutable getter for map.
    ///
    /// Marks this metadata as dirty so the next [`MinimizerScheduler::cull`] recomputes favored entries.
    #[must_use]
    pub fn map_mut(&mut self) -> &mut HashMap<usize, CorpusId> {
        self.last_cull = None;
        &mut self.map
    }

    /// Mark `TopRatedsMetadata` as dirty so the next [`MinimizerScheduler::cull`] recomputes favored entries.
    ///
    /// Call this after equal-count external corpus swaps (such as paired `disable`/`enable`,
    /// `remove`/`add`, or `replace`) performed without calling [`RemovableScheduler::on_remove`] /
    /// [`RemovableScheduler::on_replace`], or after removing [`IsFavoredMetadata`] from testcases
    /// externally.
    pub fn mark_dirty(&mut self) {
        self.last_cull = None;
    }
}

impl Default for TopRatedsMetadata {
    fn default() -> Self {
        Self::new()
    }
}

/// The [`MinimizerScheduler`] employs a genetic algorithm to compute a subset of the
/// corpus that exercise all the requested features.
///
/// E.g., it can use all the coverage seen so far to prioritize [`Testcase`]`s` using a [`TestcasePenalty`].
#[derive(Debug, Clone)]
pub struct MinimizerScheduler<CS, F, I, M, S> {
    base: CS,
    skip_non_favored_prob: f64,
    remove_metadata: bool,
    phantom: PhantomData<(F, I, M, S)>,
}

impl<CS, F, M, I, O, S> RemovableScheduler<I, S> for MinimizerScheduler<CS, F, I, M, O>
where
    CS: RemovableScheduler<I, S> + Scheduler<I, S>,
    F: TestcasePenalty<I, S>,
    M: for<'a> AsIter<'a, Item = usize> + SerdeAny + HasRefCnt,
    S: HasCorpus<I> + HasMetadata,
{
    /// Replaces the [`Testcase`] at the given [`CorpusId`]
    fn on_replace(
        &mut self,
        state: &mut S,
        id: CorpusId,
        testcase: &Testcase<I>,
    ) -> Result<(), Error> {
        self.base.on_replace(state, id, testcase)?;
        if let Some(meta) = state.metadata_map_mut().get_mut::<TopRatedsMetadata>() {
            meta.mark_dirty();
        }
        self.update_score(state, id)
    }

    /// Removes an entry from the corpus
    fn on_remove(
        &mut self,
        state: &mut S,
        id: CorpusId,
        testcase: &Option<Testcase<I>>,
    ) -> Result<(), Error> {
        self.base.on_remove(state, id, testcase)?;
        let mut entries =
            if let Some(meta) = state.metadata_map_mut().get_mut::<TopRatedsMetadata>() {
                let entries = meta
                    .map
                    .extract_if(|_, other_id| *other_id == id)
                    .map(|(entry, _)| entry)
                    .collect::<Vec<_>>();
                if !entries.is_empty() {
                    meta.mark_dirty();
                }
                entries
            } else {
                return Ok(());
            };
        if entries.is_empty() {
            return Ok(());
        }
        entries.sort_unstable(); // this should already be sorted, but just in case
        let mut map = HashMap::new();
        for current_id in state.corpus().ids() {
            let mut old = state.corpus().get(current_id)?.borrow_mut();
            if !old.has_metadata::<M>() {
                continue;
            }
            let factor = F::compute(state, &mut *old)?;
            if let Some(old_map) = old.metadata_map().get::<M>() {
                let mut e_iter = entries.iter();
                let mut map_iter = old_map.as_iter(); // ASSERTION: guaranteed to be in order?

                // manual set intersection
                let mut entry = e_iter.next();
                let mut map_entry = map_iter.next();
                while let Some(e) = entry {
                    match map_entry {
                        Some(ref me) => {
                            match e.cmp(me) {
                                Ordering::Less => {
                                    entry = e_iter.next();
                                }
                                Ordering::Equal => {
                                    // if we found a better factor, prefer it
                                    map.entry(*e)
                                        .and_modify(|(f, id)| {
                                            if *f > factor {
                                                *f = factor;
                                                *id = current_id;
                                            }
                                        })
                                        .or_insert((factor, current_id));
                                    entry = e_iter.next();
                                    map_entry = map_iter.next();
                                }
                                Ordering::Greater => {
                                    map_entry = map_iter.next();
                                }
                            }
                        }
                        _ => {
                            break;
                        }
                    }
                }
            }
        }
        if let Some(mut meta) = state.metadata_map_mut().remove::<TopRatedsMetadata>() {
            let map_iter = map.iter();

            let reserve = if meta.map.is_empty() {
                map_iter.size_hint().0
            } else {
                map_iter.size_hint().0.div_ceil(2)
            };
            meta.map.reserve(reserve);

            for (entry, (_, new_id)) in map_iter {
                let mut new = state.corpus().get(*new_id)?.borrow_mut();
                let new_meta = new.metadata_mut::<M>().map_err(|err| match err {
                    Error::KeyNotFound(_, _) => Error::key_not_found(format!(
                        "{} needed for MinimizerScheduler not found in testcase #{new_id}",
                        type_name::<M>()
                    )),
                    other => other,
                })?;
                *new_meta.refcnt_mut() += 1;
                meta.map.insert(*entry, *new_id);
            }

            // Put back the metadata
            state.metadata_map_mut().insert_boxed(meta);
        }
        Ok(())
    }
}

impl<CS, F, I, M, O, S> Scheduler<I, S> for MinimizerScheduler<CS, F, I, M, O>
where
    CS: Scheduler<I, S> + RemovableScheduler<I, S>,
    F: TestcasePenalty<I, S>,
    M: for<'a> AsIter<'a, Item = usize> + SerdeAny + HasRefCnt,
    S: HasCorpus<I> + HasMetadata + HasRand,
{
    /// Called when a [`Testcase`] is added to the corpus
    fn on_add(&mut self, state: &mut S, id: CorpusId) -> Result<(), Error> {
        self.base.on_add(state, id)?;
        self.update_score(state, id)
    }

    /// An input has been evaluated
    fn on_evaluation<OT>(&mut self, state: &mut S, input: &I, observers: &OT) -> Result<(), Error>
    where
        OT: MatchName,
    {
        self.base.on_evaluation(state, input, observers)
    }

    /// Gets the next entry
    fn next(&mut self, state: &mut S) -> Result<CorpusId, Error> {
        self.cull(state)?;
        let mut id = self.base.next(state)?;
        while {
            !state
                .corpus()
                .get(id)?
                .borrow()
                .has_metadata::<IsFavoredMetadata>()
        } && state.rand_mut().coinflip(self.skip_non_favored_prob)
        {
            id = self.base.next(state)?;
        }
        Ok(id)
    }

    /// Set current fuzzed corpus id and `scheduled_count`
    fn set_current_scheduled(
        &mut self,
        _state: &mut S,
        _next_id: Option<CorpusId>,
    ) -> Result<(), Error> {
        // We do nothing here, the inner scheduler will take care of it
        Ok(())
    }
}

impl<CS, F, I, M, O> MinimizerScheduler<CS, F, I, M, O>
where
    M: for<'a> AsIter<'a, Item = usize> + SerdeAny + HasRefCnt,
{
    /// Update the [`Corpus`] score using the [`MinimizerScheduler`]
    #[expect(clippy::cast_possible_wrap)]
    pub fn update_score<S>(&self, state: &mut S, id: CorpusId) -> Result<(), Error>
    where
        F: TestcasePenalty<I, S>,
        S: HasCorpus<I> + HasMetadata,
    {
        // Create a new top rated meta if not existing
        if state.metadata_map().get::<TopRatedsMetadata>().is_none() {
            state.add_metadata(TopRatedsMetadata::new());
        }

        let mut new_favoreds = vec![];
        let mut new_keys = 0usize;
        {
            let mut entry = state.corpus().get(id)?.borrow_mut();
            let factor = F::compute(state, &mut *entry)?;
            let meta = entry.metadata_mut::<M>().map_err(|err| match err {
                Error::KeyNotFound(_, _) => Error::key_not_found(format!(
                    "Metadata needed for MinimizerScheduler not found in testcase #{id}"
                )),
                other => other,
            })?;
            let top_rateds = state.metadata_map().get::<TopRatedsMetadata>().unwrap();
            let mut last_winning_old: Option<CorpusId> = None;
            for elem in meta.as_iter() {
                if let Some(old_id) = top_rateds.map.get(&*elem) {
                    if *old_id == id {
                        new_favoreds.push(*elem); // always retain current; we'll drop it later otherwise
                        continue;
                    }
                    if last_winning_old == Some(*old_id) {
                        continue;
                    }
                    match state.corpus().get(*old_id) {
                        Ok(testcase) => {
                            let mut old = testcase.borrow_mut();
                            let old_factor = F::compute(state, &mut *old)?;
                            if factor > old_factor {
                                last_winning_old = Some(*old_id);
                                continue;
                            }

                            let must_remove = {
                                let old_meta = old.metadata_mut::<M>().map_err(|err| match err {
                                    Error::KeyNotFound(_, _) => Error::key_not_found(format!(
                                        "{} needed for MinimizerScheduler not found in testcase #{old_id}",
                                        type_name::<M>()
                                    )),
                                    other => other,
                                })?;
                                *old_meta.refcnt_mut() -= 1;
                                old_meta.refcnt() <= 0
                            };

                            if must_remove && self.remove_metadata {
                                drop(old.remove_metadata::<M>());
                            }
                            // Invalidate in case a custom `TestcasePenalty` inspects another
                            // testcase's `M` (e.g. its refcount) via `state.corpus()`.
                            last_winning_old = None;
                        }
                        Err(Error::KeyNotFound(_, _)) => {
                            log::warn!("Corpus entry {old_id} not found");
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                } else {
                    new_keys += 1;
                }

                new_favoreds.push(*elem);
            }

            *meta.refcnt_mut() = new_favoreds.len() as isize;
        }

        if new_favoreds.is_empty() && self.remove_metadata {
            drop(state.corpus().get(id)?.borrow_mut().remove_metadata::<M>());
            return Ok(());
        }

        if !new_favoreds.is_empty() {
            let top_rateds = state
                .metadata_map_mut()
                .get_mut::<TopRatedsMetadata>()
                .unwrap();
            top_rateds.map.reserve(new_keys);
            for elem in new_favoreds {
                top_rateds.map.insert(elem, id);
            }
            top_rateds.mark_dirty();
        }
        Ok(())
    }

    /// Cull the [`Corpus`] using the [`MinimizerScheduler`].
    ///
    /// Skips recomputation when [`TopRatedsMetadata`] is clean and both the enabled and disabled
    /// corpus counts are unchanged since the last cull. Equal-count external corpus swaps performed
    /// without [`RemovableScheduler::on_remove`] / [`RemovableScheduler::on_replace`], or external
    /// removal of [`IsFavoredMetadata`], require calling [`TopRatedsMetadata::mark_dirty`] first.
    pub fn cull<S>(&mut self, state: &mut S) -> Result<(), Error>
    where
        S: HasCorpus<I> + HasMetadata + HasRand,
        CS: RemovableScheduler<I, S>,
        CS: Scheduler<I, S>,
        F: TestcasePenalty<I, S>,
    {
        const BITS: usize = u64::BITS as usize;
        // Roughly match `hashbrown::HashSet<usize>` footprint (value + control byte, 7/8 load
        // factor, and power-of-two rounding is ~2 * `size_of::<usize>()` bytes per entry).
        const MAX_WORDS_PER_ENTRY: usize = (size_of::<usize>() * 2).div_ceil(size_of::<u64>());
        // Floor of 16 words (128 bytes, covering keys 0..1024) for tiny maps.
        const MIN_BITSET_WORDS: usize = 16;

        enum KeySet {
            Bitset(Vec<u64>),
            Hash(HashSet<usize>),
        }

        'cull: loop {
            let snapshot = CullSnapshot {
                corpus_count: state.corpus().count(),
                disabled_count: state.corpus().count_disabled(),
            };
            let Some(top_rated) = state.metadata_map().get::<TopRatedsMetadata>() else {
                return Ok(());
            };
            if top_rated.last_cull == Some(snapshot) {
                return Ok(());
            }

            let map_len = top_rated.map.len();
            if let Some(max_key) = top_rated.map.keys().copied().max() {
                let max_words = map_len
                    .saturating_mul(MAX_WORDS_PER_ENTRY)
                    .max(MIN_BITSET_WORDS);
                let mut acc = if let Some(words) = (max_key / BITS).checked_add(1)
                    && words <= max_words
                {
                    KeySet::Bitset(vec![0u64; words])
                } else {
                    KeySet::Hash(HashSet::with_capacity(map_len))
                };

                for (key, id) in &top_rated.map {
                    let seen = match &acc {
                        KeySet::Bitset(bits) => (bits[*key / BITS] & (1u64 << (*key % BITS))) != 0,
                        KeySet::Hash(set) => set.contains(key),
                    };
                    if seen {
                        continue;
                    }
                    let entry = state.corpus().get(*id);
                    match entry {
                        Ok(entry) => {
                            let mut entry = entry.borrow_mut();
                            let meta = entry.metadata_map().get::<M>().ok_or_else(|| {
                                Error::key_not_found(format!(
                                    "{} needed for MinimizerScheduler not found in testcase #{id}",
                                    type_name::<M>()
                                ))
                            })?;
                            match &mut acc {
                                KeySet::Bitset(bits) => {
                                    for elem in meta.as_iter() {
                                        let e = *elem;
                                        if let Some(word) = bits.get_mut(e / BITS) {
                                            *word |= 1u64 << (e % BITS);
                                        }
                                    }
                                }
                                KeySet::Hash(set) => {
                                    for elem in meta.as_iter() {
                                        set.insert(*elem);
                                    }
                                }
                            }

                            if !entry.has_metadata::<IsFavoredMetadata>() {
                                entry.add_metadata(IsFavoredMetadata {});
                            }
                        }
                        Err(Error::KeyNotFound(_, _)) => {
                            // Fallback for disabled and removed testcases.
                            let stale_id = *id;
                            log::info!(
                                "Removing testcase #{stale_id} from top rateds as it was no longer in the corpus!"
                            );
                            drop(acc);
                            self.on_remove(state, stale_id, &None)?;
                            continue 'cull;
                        }
                        Err(err) => {
                            return Err(err);
                        }
                    }
                }
            }

            let top_rated = state.metadata_mut::<TopRatedsMetadata>()?;
            top_rated.last_cull = Some(snapshot);
            return Ok(());
        }
    }
}
impl<CS, F, I, M, O> HasQueueCycles for MinimizerScheduler<CS, F, I, M, O>
where
    CS: HasQueueCycles,
{
    fn queue_cycles(&self) -> u64 {
        self.base.queue_cycles()
    }
}
impl<CS, F, I, M, O> MinimizerScheduler<CS, F, I, M, O>
where
    O: CanTrack,
{
    /// Get a reference to the base scheduler
    pub fn base(&self) -> &CS {
        &self.base
    }

    /// Get a reference to the base scheduler (mut)
    pub fn base_mut(&mut self) -> &mut CS {
        &mut self.base
    }

    /// Creates a new [`MinimizerScheduler`] that wraps a `base` [`Scheduler`]
    /// and has a default probability to skip non-faved [`Testcase`]s of [`DEFAULT_SKIP_NON_FAVORED_PROB`].
    /// This will remove the metadata `M` when it is no longer needed, after consumption. This might
    /// for example be a `MapIndexesMetadata`.
    ///
    /// When calling, pass the edges observer which will provided the indexes to minimize over.
    pub fn new(_observer: &O, base: CS) -> Self {
        require_index_tracking!("MinimizerScheduler", O);
        Self {
            base,
            skip_non_favored_prob: DEFAULT_SKIP_NON_FAVORED_PROB,
            remove_metadata: true,
            phantom: PhantomData,
        }
    }

    /// Creates a new [`MinimizerScheduler`] that wraps a `base` [`Scheduler`]
    /// and has a default probability to skip non-faved [`Testcase`]s of [`DEFAULT_SKIP_NON_FAVORED_PROB`].
    /// This method will prevent the metadata `M` from being removed at the end of scoring.
    ///
    /// When calling, pass the edges observer which will provided the indexes to minimize over.
    pub fn non_metadata_removing(_observer: &O, base: CS) -> Self {
        require_index_tracking!("MinimizerScheduler", O);
        Self {
            base,
            skip_non_favored_prob: DEFAULT_SKIP_NON_FAVORED_PROB,
            remove_metadata: false,
            phantom: PhantomData,
        }
    }

    /// Creates a new [`MinimizerScheduler`] that wraps a `base` [`Scheduler`]
    /// and has a non-default probability to skip non-faved [`Testcase`]s using (`skip_non_favored_prob`).
    ///
    /// When calling, pass the edges observer which will provided the indexes to minimize over.
    pub fn with_skip_prob(_observer: &O, base: CS, skip_non_favored_prob: f64) -> Self {
        require_index_tracking!("MinimizerScheduler", O);
        Self {
            base,
            skip_non_favored_prob,
            remove_metadata: true,
            phantom: PhantomData,
        }
    }
}

/// A [`MinimizerScheduler`] with [`LenTimeMulTestcasePenalty`] to prioritize quick and small [`Testcase`]`s`.
pub type LenTimeMinimizerScheduler<CS, I, M, O> =
    MinimizerScheduler<CS, LenTimeMulTestcasePenalty, I, M, O>;

/// A [`MinimizerScheduler`] with [`LenTimeMulTestcasePenalty`] to prioritize quick and small [`Testcase`]`s`
/// that exercise all the entries registered in the [`MapIndexesMetadata`].
pub type IndexesLenTimeMinimizerScheduler<CS, I, O> =
    MinimizerScheduler<CS, LenTimeMulTestcasePenalty, I, MapIndexesMetadata, O>;

#[cfg(test)]
mod tests {
    #[cfg(all(not(feature = "std"), any(not(feature = "serdeany_autoreg"), miri)))]
    extern crate std;

    use core::time::Duration;

    use libafl_bolts::rands::StdRand;

    use crate::{
        HasMetadata,
        corpus::{Corpus, CorpusId, EnableDisableCorpus, InMemoryCorpus, Testcase},
        feedbacks::MapIndexesMetadata,
        inputs::{BytesInput, NopInput},
        observers::{CanTrack, StdMapObserver},
        schedulers::{
            IndexesLenTimeMinimizerScheduler, MinimizerScheduler, QueueScheduler,
            RemovableScheduler, Scheduler,
            minimizer::{IsFavoredMetadata, TopRatedsMetadata},
        },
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
                    libafl_bolts::serdeany::RegistryBuilder::register::<TopRatedsMetadata>();
                    libafl_bolts::serdeany::RegistryBuilder::register::<MapIndexesMetadata>();
                    libafl_bolts::serdeany::RegistryBuilder::register::<IsFavoredMetadata>();
                }
            });
        }
    }

    fn is_favored<I, S>(state: &S, id: CorpusId) -> bool
    where
        S: HasCorpus<I>,
    {
        state
            .corpus()
            .get(id)
            .unwrap()
            .borrow()
            .has_metadata::<IsFavoredMetadata>()
    }

    fn is_dirty<S: HasMetadata>(state: &S) -> bool {
        state
            .metadata::<TopRatedsMetadata>()
            .unwrap()
            .last_cull
            .is_none()
    }

    #[test]
    fn test_minimizer_scheduler_update_score_crash() {
        register_test_types();
        let rand = StdRand::with_seed(0);
        let observer = StdMapObserver::owned("map", vec![0u8; 16]).track_indices();
        let mut scheduler: IndexesLenTimeMinimizerScheduler<QueueScheduler, NopInput, _> =
            MinimizerScheduler::new(&observer, QueueScheduler::new());

        let mut corpus = InMemoryCorpus::new();
        let t1 = Testcase::new(NopInput {});
        let _id1 = corpus.add(t1).unwrap();

        let mut state =
            StdState::new(rand, corpus, InMemoryCorpus::new(), &mut (), &mut ()).unwrap();

        state.add_metadata(TopRatedsMetadata::new());
        let top_rateds = state.metadata_mut::<TopRatedsMetadata>().unwrap();

        top_rateds.map_mut().insert(0, 999_usize.into());

        let mut t2 = Testcase::new(NopInput {});
        let map_meta = MapIndexesMetadata::new(vec![0]);
        t2.add_metadata(map_meta);
        let id2 = state.corpus_mut().add(t2).unwrap();

        scheduler.on_add(&mut state, id2).unwrap();
    }

    #[test]
    fn test_minimizer_cull_after_disable_and_sparse_keyset() {
        register_test_types();
        let rand = StdRand::with_seed(1);
        let observer = StdMapObserver::owned("map", vec![0u8; 16]).track_indices();
        let mut scheduler: IndexesLenTimeMinimizerScheduler<QueueScheduler, BytesInput, _> =
            MinimizerScheduler::new(&observer, QueueScheduler::new());

        let mut state = StdState::new(
            rand,
            InMemoryCorpus::new(),
            InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap();
        state.add_metadata(TopRatedsMetadata::new());

        let mut t1 = Testcase::new(BytesInput::new(vec![1]));
        *t1.exec_time_mut() = Some(Duration::from_millis(1));
        t1.add_metadata(MapIndexesMetadata::new(vec![1, 50_000]));
        let id1 = state.corpus_mut().add(t1).unwrap();
        scheduler.on_add(&mut state, id1).unwrap();
        // Second testcase covers the same entries with a worse score, so `id1` wins first cull.
        let mut t2 = Testcase::new(BytesInput::new(vec![1, 2]));
        *t2.exec_time_mut() = Some(Duration::from_millis(100));
        t2.add_metadata(MapIndexesMetadata::new(vec![1, 50_000]));
        let id2 = state.corpus_mut().add(t2).unwrap();
        scheduler.on_add(&mut state, id2).unwrap();

        // First cull records `last_cull` and favors `id1` (using sparse Hash keyset due to 50_000).
        scheduler.cull(&mut state).unwrap();
        assert!(is_favored(&state, id1));

        // Disable `id1` directly without calling `scheduler.on_remove`: `cull()` must detect it
        // via the `CullSnapshot` counts and drop the stale entry from `TopRatedsMetadata`.
        state.corpus_mut().disable(id1).unwrap();
        scheduler.cull(&mut state).unwrap();
        let top = state.metadata_map().get::<TopRatedsMetadata>().unwrap();
        assert!(!top.map().values().any(|&cid| cid == id1));
    }

    #[test]
    fn test_minimizer_cull_bitset_boundaries() {
        register_test_types();
        let observer = StdMapObserver::owned("map", vec![0u8; 16]).track_indices();
        let mut scheduler: IndexesLenTimeMinimizerScheduler<QueueScheduler, NopInput, _> =
            MinimizerScheduler::new(&observer, QueueScheduler::new());
        let mut state = StdState::new(
            StdRand::with_seed(2),
            InMemoryCorpus::new(),
            InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap();
        state.add_metadata(TopRatedsMetadata::new());

        // `max_key == 64` selects `KeySet::Bitset` with 2 words (bits 0..=127).
        // `0` and `64` share `elem % 64 == 0`; `63` and `64` straddle the word boundary;
        // `100` (same word) and `200` (beyond `bits.len()`) exceed `max_key`.
        let mut t0 = Testcase::new(NopInput {});
        t0.add_metadata(MapIndexesMetadata::new(vec![0]));
        let id0 = state.corpus_mut().add(t0).unwrap();

        let mut t1 = Testcase::new(NopInput {});
        t1.add_metadata(MapIndexesMetadata::new(vec![63, 100, 200]));
        let id1 = state.corpus_mut().add(t1).unwrap();

        let mut t2 = Testcase::new(NopInput {});
        t2.add_metadata(MapIndexesMetadata::new(vec![64]));
        let id2 = state.corpus_mut().add(t2).unwrap();

        {
            let map = state.metadata_mut::<TopRatedsMetadata>().unwrap().map_mut();
            map.insert(0, id0);
            map.insert(63, id1);
            map.insert(64, id2);
        }
        scheduler.cull(&mut state).unwrap();
        for id in [id0, id1, id2] {
            assert!(is_favored(&state, id), "expected {id} to be favored");
        }

        // Overlapping coverage across the 63/64 boundary must mark both bits and favor only one.
        let mut t3 = Testcase::new(NopInput {});
        t3.add_metadata(MapIndexesMetadata::new(vec![63, 64, 500]));
        let id3 = state.corpus_mut().add(t3).unwrap();

        let mut t4 = Testcase::new(NopInput {});
        t4.add_metadata(MapIndexesMetadata::new(vec![63, 64, 500]));
        let id4 = state.corpus_mut().add(t4).unwrap();

        {
            let map = state.metadata_mut::<TopRatedsMetadata>().unwrap().map_mut();
            map.clear();
            map.insert(63, id3);
            map.insert(64, id4);
        }
        scheduler.cull(&mut state).unwrap();
        assert_ne!(is_favored(&state, id3), is_favored(&state, id4));
    }

    #[test]
    fn test_minimizer_cull_dirty_tracking_and_serde() {
        register_test_types();
        let observer = StdMapObserver::owned("map", vec![0u8; 16]).track_indices();
        let mut scheduler: IndexesLenTimeMinimizerScheduler<QueueScheduler, BytesInput, _> =
            MinimizerScheduler::new(&observer, QueueScheduler::new());
        let mut state = StdState::new(
            StdRand::with_seed(3),
            InMemoryCorpus::new(),
            InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap();
        state.add_metadata(TopRatedsMetadata::new());

        let mut t1 = Testcase::new(BytesInput::new(vec![1]));
        *t1.exec_time_mut() = Some(Duration::from_millis(10));
        t1.add_metadata(MapIndexesMetadata::new((0..64).collect()));
        let id1 = state.corpus_mut().add(t1).unwrap();
        scheduler.on_add(&mut state, id1).unwrap();
        let cap_after_insert = state
            .metadata::<TopRatedsMetadata>()
            .unwrap()
            .map()
            .capacity();

        // Overwriting all existing keys must not over-reserve capacity.
        let mut t2 = Testcase::new(BytesInput::new(vec![1]));
        *t2.exec_time_mut() = Some(Duration::from_millis(1));
        t2.add_metadata(MapIndexesMetadata::new((0..64).collect()));
        let id2 = state.corpus_mut().add(t2).unwrap();
        scheduler.on_add(&mut state, id2).unwrap();
        assert_eq!(
            state
                .metadata::<TopRatedsMetadata>()
                .unwrap()
                .map()
                .capacity(),
            cap_after_insert
        );

        let mut t3 = Testcase::new(BytesInput::new(vec![1]));
        t3.add_metadata(MapIndexesMetadata::new(vec![0]));
        let id3 = state.corpus_mut().add(t3).unwrap();

        scheduler.cull(&mut state).unwrap();
        assert!(!is_dirty(&state));
        assert!(is_favored(&state, id2));

        // Removing `IsFavoredMetadata` externally leaves `last_cull` intact, so `cull()` returns early.
        let _ = state
            .corpus()
            .get(id2)
            .unwrap()
            .borrow_mut()
            .remove_metadata::<IsFavoredMetadata>();
        scheduler.cull(&mut state).unwrap();
        assert!(!is_favored(&state, id2));

        // `mark_dirty()` forces recomputation.
        state
            .metadata_mut::<TopRatedsMetadata>()
            .unwrap()
            .mark_dirty();
        scheduler.cull(&mut state).unwrap();
        assert!(is_favored(&state, id2));

        // Same-length overwrite via `map_mut()` clears `last_cull` and triggers recomputation.
        {
            let map = state.metadata_mut::<TopRatedsMetadata>().unwrap().map_mut();
            for v in map.values_mut() {
                *v = id3;
            }
        }
        assert!(is_dirty(&state));
        scheduler.cull(&mut state).unwrap();
        assert!(!is_dirty(&state));
        assert!(is_favored(&state, id3));

        // Deserializing a clean `TopRatedsMetadata` resets `last_cull` to `None` (dirty).
        let (bytes, expected_map) = {
            let top = state.metadata::<TopRatedsMetadata>().unwrap();
            assert!(top.last_cull.is_some());
            (postcard::to_allocvec(top).unwrap(), top.map().clone())
        };
        let restored: TopRatedsMetadata = postcard::from_bytes(&bytes).unwrap();
        assert!(restored.last_cull.is_none());
        assert_eq!(restored.map(), &expected_map);
        state.add_metadata(restored);
        let _ = state
            .corpus()
            .get(id3)
            .unwrap()
            .borrow_mut()
            .remove_metadata::<IsFavoredMetadata>();
        scheduler.cull(&mut state).unwrap();
        assert!(is_favored(&state, id3));

        // Equal-count `on_replace` must mark metadata dirty even when `new_favoreds` is empty
        // (both for a non-winning `M` and for an empty `M` replacing a top-rated entry).
        let mut losing = Testcase::new(BytesInput::new(vec![1, 2]));
        *losing.exec_time_mut() = Some(Duration::from_millis(100));
        losing.add_metadata(MapIndexesMetadata::new(vec![0]));
        let prev = state.corpus_mut().replace(id1, losing).unwrap();
        scheduler.on_replace(&mut state, id1, &prev).unwrap();
        assert!(is_dirty(&state));
        scheduler.cull(&mut state).unwrap();
        assert!(!is_dirty(&state));

        let mut non_removing: IndexesLenTimeMinimizerScheduler<QueueScheduler, BytesInput, _> =
            MinimizerScheduler::non_metadata_removing(&observer, QueueScheduler::new());
        let mut empty = Testcase::new(BytesInput::new(vec![1]));
        empty.add_metadata(MapIndexesMetadata::new(vec![]));
        let prev = state.corpus_mut().replace(id3, empty).unwrap();
        non_removing.on_replace(&mut state, id3, &prev).unwrap();
        assert!(is_dirty(&state));
        assert!(!is_favored(&state, id3));
        non_removing.cull(&mut state).unwrap();
        assert!(is_favored(&state, id3));
    }
}
