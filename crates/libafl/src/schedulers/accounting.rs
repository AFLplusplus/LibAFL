//! Coverage accounting corpus scheduler, more details at <https://www.ndss-symposium.org/wp-content/uploads/2020/02/24422-paper.pdf>

use alloc::vec::Vec;
use core::{
    fmt::Debug,
    ops::{Deref, DerefMut},
};

use hashbrown::HashMap;
use libafl_bolts::{HasLen, HasRefCnt, rands::Rand, tuples::MatchName};
use serde::{Deserialize, Serialize};

use super::IndexesLenTimeMinimizerScheduler;
use crate::{
    Error, HasMetadata,
    corpus::{Corpus, CorpusId},
    observers::CanTrack,
    schedulers::{
        RemovableScheduler, Scheduler,
        minimizer::{DEFAULT_SKIP_NON_FAVORED_PROB, IsFavoredMetadata, MinimizerScheduler},
    },
    state::{HasCorpus, HasRand},
};

/// A testcase metadata holding a list of indexes of a map
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(
    any(not(feature = "serdeany_autoreg"), miri),
    expect(clippy::unsafe_derive_deserialize)
)] // for SerdeAny
pub struct AccountingIndexesMetadata {
    /// The list of indexes.
    pub list: Vec<usize>,
    /// A refcount used to know when remove this meta
    pub tcref: isize,
}

libafl_bolts::impl_serdeany!(AccountingIndexesMetadata);

impl Deref for AccountingIndexesMetadata {
    type Target = [usize];
    fn deref(&self) -> &[usize] {
        &self.list
    }
}
impl DerefMut for AccountingIndexesMetadata {
    fn deref_mut(&mut self) -> &mut [usize] {
        &mut self.list
    }
}

impl HasRefCnt for AccountingIndexesMetadata {
    fn refcnt(&self) -> isize {
        self.tcref
    }

    fn refcnt_mut(&mut self) -> &mut isize {
        &mut self.tcref
    }
}

impl AccountingIndexesMetadata {
    /// Creates a new [`struct@AccountingIndexesMetadata`].
    #[must_use]
    pub fn new(list: Vec<usize>) -> Self {
        Self { list, tcref: 0 }
    }

    /// Creates a new [`struct@AccountingIndexesMetadata`] specifying the refcount.
    #[must_use]
    pub fn with_tcref(list: Vec<usize>, tcref: isize) -> Self {
        Self { list, tcref }
    }
}

/// A state metadata holding a map of favoreds testcases for each map entry
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(
    any(not(feature = "serdeany_autoreg"), miri),
    expect(clippy::unsafe_derive_deserialize)
)] // for SerdeAny
pub struct TopAccountingMetadata {
    /// map index -> corpus index
    pub map: HashMap<usize, CorpusId>,
    /// If changed sicne the previous add to the corpus
    pub changed: bool,
    /// The max accounting seen so far
    pub max_accounting: Vec<u32>,
}

libafl_bolts::impl_serdeany!(TopAccountingMetadata);

impl TopAccountingMetadata {
    /// Creates a new [`struct@TopAccountingMetadata`]
    #[must_use]
    pub fn new(acc_len: usize) -> Self {
        Self {
            map: HashMap::default(),
            changed: false,
            max_accounting: vec![0; acc_len],
        }
    }
}

/// A minimizer scheduler using coverage accounting
#[derive(Debug)]
pub struct CoverageAccountingScheduler<'a, CS, I, O> {
    accounting_map: &'a [u32],
    skip_non_favored_prob: f64,
    inner: IndexesLenTimeMinimizerScheduler<CS, I, O>,
}

impl<CS, I, O, S> Scheduler<I, S> for CoverageAccountingScheduler<'_, CS, I, O>
where
    CS: Scheduler<I, S> + RemovableScheduler<I, S>,
    S: HasCorpus<I> + HasMetadata + HasRand,
    I: HasLen,
    O: CanTrack,
{
    fn on_add(&mut self, state: &mut S, id: CorpusId) -> Result<(), Error> {
        self.update_accounting_score(state, id)?;
        self.inner.on_add(state, id)
    }

    fn on_evaluation<OT>(&mut self, state: &mut S, input: &I, observers: &OT) -> Result<(), Error>
    where
        OT: MatchName,
    {
        self.inner.on_evaluation(state, input, observers)
    }

    fn next(&mut self, state: &mut S) -> Result<CorpusId, Error> {
        self.inner.cull(state)?;
        if state
            .metadata_map()
            .get::<TopAccountingMetadata>()
            .is_some_and(|x| x.changed)
        {
            self.accounting_cull(state)?;
            if let Some(meta) = state.metadata_map_mut().get_mut::<TopAccountingMetadata>() {
                meta.changed = false;
            }
        }
        let mut id = self.inner.base_mut().next(state)?;
        while {
            !state
                .corpus()
                .get(id)?
                .borrow()
                .has_metadata::<IsFavoredMetadata>()
        } && state.rand_mut().coinflip(self.skip_non_favored_prob)
        {
            id = self.inner.base_mut().next(state)?;
        }

        // Don't add corpus.curret(). The inner scheduler will take care of it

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

impl<'a, CS, I, O> CoverageAccountingScheduler<'a, CS, I, O>
where
    O: CanTrack,
{
    /// Update the `Corpus` score
    #[expect(clippy::cast_possible_wrap)]
    pub fn update_accounting_score<S>(&self, state: &mut S, id: CorpusId) -> Result<(), Error>
    where
        S: HasCorpus<I> + HasMetadata,
    {
        let mut top_acc = state
            .metadata_map_mut()
            .remove::<TopAccountingMetadata>()
            .unwrap();
        let res = (|| -> Result<(), Error> {
            let mut new_favoreds = vec![];
            for (idx, (&val, max_val)) in self
                .accounting_map
                .iter()
                .zip(top_acc.max_accounting.iter_mut())
                .enumerate()
            {
                if val == 0 || val < *max_val {
                    continue;
                }
                let equal_score = val == *max_val;
                if let Some(&old_id) = top_acc.map.get(&idx) {
                    let mut old = state.corpus().get_from_all(old_id)?.borrow_mut();
                    let must_remove = {
                        let old_meta =
                            old.metadata_mut::<AccountingIndexesMetadata>()
                                .map_err(|err| match err {
                                    Error::KeyNotFound(_, _) => Error::key_not_found(format!(
                                        "AccountingIndexesMetadata, needed by CoverageAccountingScheduler, not found in testcase #{old_id}"
                                    )),
                                    other => other,
                                })?;
                        *old_meta.refcnt_mut() -= 1;
                        old_meta.refcnt() <= 0
                    };
                    if must_remove {
                        drop(old.remove_metadata::<AccountingIndexesMetadata>());
                    }
                }
                // if its accounting is equal to others', it's not favored
                if equal_score {
                    top_acc.map.remove(&idx);
                } else {
                    new_favoreds.push(idx);
                    *max_val = val;
                }
            }

            if new_favoreds.is_empty() {
                return Ok(());
            }

            let indexes = self
                .accounting_map
                .iter()
                .enumerate()
                .filter_map(|(idx, &val)| (val != 0).then_some(idx))
                .collect();
            state
                .corpus()
                .get(id)?
                .borrow_mut()
                .metadata_map_mut()
                .insert(AccountingIndexesMetadata::with_tcref(
                    indexes,
                    new_favoreds.len() as isize,
                ));

            top_acc.changed = true;
            for elem in new_favoreds {
                top_acc.map.insert(elem, id);
            }
            Ok(())
        })();
        state.metadata_map_mut().insert_boxed(top_acc);
        res
    }

    /// Cull the `Corpus`
    pub fn accounting_cull<S>(&self, state: &S) -> Result<(), Error>
    where
        S: HasCorpus<I> + HasMetadata,
    {
        let Some(top_rated) = state.metadata_map().get::<TopAccountingMetadata>() else {
            return Ok(());
        };

        for (_key, id) in &top_rated.map {
            let mut entry = state.corpus().get(*id)?.borrow_mut();
            if entry.scheduled_count() > 0 {
                continue;
            }

            if !entry.has_metadata::<IsFavoredMetadata>() {
                entry.add_metadata(IsFavoredMetadata {});
            }
        }

        Ok(())
    }

    /// Creates a new [`CoverageAccountingScheduler`] that wraps a `base` [`Scheduler`]
    /// and has a default probability to skip non-faved Testcases of [`DEFAULT_SKIP_NON_FAVORED_PROB`].
    ///
    /// Provide the observer responsible for determining new indexes.
    pub fn new<S>(observer: &O, state: &mut S, base: CS, accounting_map: &'a [u32]) -> Self
    where
        S: HasMetadata,
    {
        Self::with_skip_prob(
            observer,
            state,
            base,
            DEFAULT_SKIP_NON_FAVORED_PROB,
            accounting_map,
        )
    }

    /// Creates a new [`CoverageAccountingScheduler`] that wraps a `base` [`Scheduler`]
    /// and has a non-default probability to skip non-faved Testcases using (`skip_non_favored_prob`).
    ///
    /// Provide the observer responsible for determining new indexes.
    pub fn with_skip_prob<S>(
        observer: &O,
        state: &mut S,
        base: CS,
        skip_non_favored_prob: f64,
        accounting_map: &'a [u32],
    ) -> Self
    where
        S: HasMetadata,
    {
        if state
            .metadata_map()
            .get::<TopAccountingMetadata>()
            .is_none_or(|meta| meta.max_accounting.len() != accounting_map.len())
        {
            state.add_metadata(TopAccountingMetadata::new(accounting_map.len()));
        }
        Self {
            accounting_map,
            inner: MinimizerScheduler::with_skip_prob(observer, base, skip_non_favored_prob),
            skip_non_favored_prob,
        }
    }
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use libafl_bolts::rands::StdRand;

    use super::{CoverageAccountingScheduler, TopAccountingMetadata};
    use crate::{
        HasMetadata,
        corpus::{Corpus, InMemoryCorpus, Testcase},
        feedbacks::MapIndexesMetadata,
        inputs::BytesInput,
        observers::{CanTrack, StdMapObserver},
        schedulers::{
            QueueScheduler, Scheduler,
            minimizer::{IsFavoredMetadata, TopRatedsMetadata},
        },
        state::{HasCorpus, StdState},
    };

    fn register_test_types() {
        #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
        {
            #[cfg(not(feature = "std"))]
            extern crate std;
            use libafl_bolts::serdeany::RegistryBuilder as Reg;

            use super::AccountingIndexesMetadata;
            static ONCE: std::sync::Once = std::sync::Once::new();
            ONCE.call_once(|| unsafe {
                Reg::register::<TopAccountingMetadata>();
                Reg::register::<AccountingIndexesMetadata>();
                Reg::register::<TopRatedsMetadata>();
                Reg::register::<MapIndexesMetadata>();
                Reg::register::<IsFavoredMetadata>();
            });
        }
    }

    #[test]
    fn test_accounting_scheduler_resets_changed_flag() {
        register_test_types();

        let obs = StdMapObserver::owned("map", vec![0u8; 8]).track_indices();
        let mut state = StdState::new(
            StdRand::with_seed(0),
            InMemoryCorpus::<BytesInput>::new(),
            InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap();
        let acc_map = [0u32, 5, 0, 3];
        let mut sched =
            CoverageAccountingScheduler::new(&obs, &mut state, QueueScheduler::new(), &acc_map);

        let mut tc = Testcase::new(BytesInput::new(vec![1, 2]));
        tc.add_metadata(MapIndexesMetadata::new(vec![1, 3]));
        let id = state.corpus_mut().add(tc).unwrap();
        sched.on_add(&mut state, id).unwrap();
        assert!(state.metadata::<TopAccountingMetadata>().unwrap().changed);

        let picked = sched.next(&mut state).unwrap();
        assert_eq!(picked, id);
        assert!(!state.metadata::<TopAccountingMetadata>().unwrap().changed);
        assert!(
            state
                .corpus()
                .get(id)
                .unwrap()
                .borrow()
                .has_metadata::<IsFavoredMetadata>()
        );
    }

    #[test]
    fn test_accounting_scheduler_culls_inner_when_changed() {
        register_test_types();

        let obs = StdMapObserver::owned("map", vec![0u8; 8]).track_indices();
        let mut state = StdState::new(
            StdRand::with_seed(0),
            InMemoryCorpus::<BytesInput>::new(),
            InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap();

        // `id1` wins edge 0 in `MinimizerScheduler` only (zero accounting counts).
        let zero_acc = [0u32; 4];
        let mut sched =
            CoverageAccountingScheduler::new(&obs, &mut state, QueueScheduler::new(), &zero_acc);
        let mut tc1 = Testcase::new(BytesInput::new(vec![1]));
        *tc1.exec_time_mut() = Some(Duration::from_millis(1));
        tc1.add_metadata(MapIndexesMetadata::new(vec![0]));
        let id1 = state.corpus_mut().add(tc1).unwrap();
        sched.on_add(&mut state, id1).unwrap();

        // `id2` loses edge 0 in `MinimizerScheduler` (larger and slower) but wins accounting
        // index 1, leaving `TopAccountingMetadata::changed == true`.
        let nonzero_acc = [0u32, 5, 0, 0];
        let mut sched =
            CoverageAccountingScheduler::new(&obs, &mut state, QueueScheduler::new(), &nonzero_acc);
        let mut tc2 = Testcase::new(BytesInput::new(vec![1, 2, 3, 4]));
        *tc2.exec_time_mut() = Some(Duration::from_millis(10));
        tc2.add_metadata(MapIndexesMetadata::new(vec![0]));
        let id2 = state.corpus_mut().add(tc2).unwrap();
        sched.on_add(&mut state, id2).unwrap();

        assert_eq!(
            state.metadata::<TopRatedsMetadata>().unwrap().map().get(&0),
            Some(&id1)
        );
        let top_acc = state.metadata::<TopAccountingMetadata>().unwrap();
        assert!(top_acc.changed);
        assert_eq!(top_acc.map.get(&1), Some(&id2));
        assert!(!top_acc.map.values().any(|&id| id == id1));

        let _ = sched.next(&mut state).unwrap();
        assert!(!state.metadata::<TopAccountingMetadata>().unwrap().changed);
        for id in [id1, id2] {
            assert!(
                state
                    .corpus()
                    .get(id)
                    .unwrap()
                    .borrow()
                    .has_metadata::<IsFavoredMetadata>(),
                "expected {id} to be favored"
            );
        }
    }
}
