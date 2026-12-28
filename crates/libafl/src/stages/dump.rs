//! The [`DumpToDiskStage`] is a stage that dumps the corpus and the solutions to disk to e.g. allow AFL to sync

use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use core::{clone::Clone, marker::PhantomData};
use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
};

use libafl_bolts::impl_serdeany;
use serde::{Deserialize, Serialize};

use crate::{
    Error,
    common::HasMetadata,
    corpus::{Corpus, CorpusId, Testcase},
    fuzzer::HasToTargetBytesConverter,
    inputs::{Input, ToTargetBytesConverter},
    stages::{Restartable, Stage},
    state::{HasCorpus, HasRand, HasSolutions},
};

/// The default function to generate a filename for a testcase
pub fn generate_filename<I: Input>(testcase: &Testcase<I>, id: &CorpusId) -> String {
    [
        Some(id.0.to_string()),
        testcase.filename().clone(),
        testcase
            .input()
            .as_ref()
            .map(|t| t.generate_name(Some(*id))),
    ]
    .iter()
    .flatten()
    .map(String::as_str)
    .collect::<Vec<_>>()
    .join("-")
}

/// The default function to create the directories if they don't exist
fn create_dirs_if_needed<A, B>(corpus_dir: A, solutions_dir: B) -> Result<(PathBuf, PathBuf), Error>
where
    A: Into<PathBuf>,
    B: Into<PathBuf>,
{
    let corpus_dir = corpus_dir.into();
    if let Err(e) = fs::create_dir(&corpus_dir)
        && !corpus_dir.is_dir()
    {
        return Err(Error::os_error(
            e,
            format!("Error creating directory {}", corpus_dir.display()),
        ));
    }
    let solutions_dir = solutions_dir.into();
    if let Err(e) = fs::create_dir(&solutions_dir)
        && !solutions_dir.is_dir()
    {
        return Err(Error::os_error(
            e,
            format!("Error creating directory {}", solutions_dir.display()),
        ));
    }
    Ok((corpus_dir, solutions_dir))
}

/// Returns `true` if `id` is currently enabled in `corpus` without calling `Corpus::get`
/// (which could reload offloaded metadata).
#[inline]
fn is_enabled<C: Corpus<I>, I>(corpus: &C, id: CorpusId) -> bool {
    corpus.last() == Some(id) || corpus.next(id).is_some()
}

/// Per-corpus cursor tracking inspected IDs and entries that were disabled before being dumped.
#[derive(Default, Serialize, Deserialize, Debug, Clone)]
struct DumpCursor {
    /// First [`CorpusId`] not yet inspected (from [`Corpus::peek_free_id`]).
    next_id: usize,
    /// IDs below `next_id` that were not enabled when inspected and have never been dumped.
    pending_disabled: Vec<CorpusId>,
}

impl DumpCursor {
    #[inline]
    fn is_idle<C: Corpus<I>, I>(&self, corpus: &C) -> bool {
        if corpus.peek_free_id().0 > self.next_id {
            return false;
        }
        if self.pending_disabled.is_empty() {
            return true;
        }
        let disabled_count = corpus.count_disabled();
        self.pending_disabled.len() <= disabled_count
            && !self
                .pending_disabled
                .iter()
                .any(|&id| is_enabled(corpus, id))
    }

    /// Appends newly enabled, not-yet-dumped IDs to `out` and advances this cursor.
    /// Returns `true` if the cursor changed and should be persisted.
    fn collect_undumped<C: Corpus<I>, I>(&mut self, corpus: &C, out: &mut Vec<CorpusId>) -> bool {
        let free_id = corpus.peek_free_id().0;
        if free_id <= self.next_id && self.pending_disabled.is_empty() {
            return false;
        }

        let disabled_count = corpus.count_disabled();
        let mut changed = false;

        if !self.pending_disabled.is_empty() {
            let before = self.pending_disabled.len();
            self.pending_disabled.retain(|&id| {
                if is_enabled(corpus, id) {
                    out.push(id);
                    false
                } else {
                    disabled_count > 0
                }
            });
            changed |= self.pending_disabled.len() != before;
        }

        if free_id > self.next_id {
            if corpus.count_all() > 0 {
                for raw in self.next_id..free_id {
                    let id = CorpusId(raw);
                    if is_enabled(corpus, id) {
                        out.push(id);
                    } else if disabled_count > 0 {
                        self.pending_disabled.push(id);
                    }
                }
            }
            self.next_id = free_id;
            changed = true;
        }

        // Prune permanently removed IDs so `pending_disabled` stays bounded by `count_disabled`.
        if self.pending_disabled.len() > disabled_count {
            let enabled_count = corpus.count();
            let all_count = corpus.count_all();
            let mut live: Vec<CorpusId> = (enabled_count..all_count)
                .map(|i| corpus.nth_from_all(i))
                .collect();
            if live.iter().any(|&id| is_enabled(corpus, id)) {
                live.extend((0..enabled_count).map(|i| corpus.nth_from_all(i)));
            }
            live.sort_unstable();
            let before = self.pending_disabled.len();
            self.pending_disabled
                .retain(|id| live.binary_search(id).is_ok());
            changed |= self.pending_disabled.len() != before;
        }

        changed
    }
}

struct DumpPlan {
    meta: DumpToDiskMetadata,
    corpus_ids: Vec<CorpusId>,
    solution_ids: Vec<CorpusId>,
}

fn plan_dump<I, S>(state: &S) -> Option<DumpPlan>
where
    S: HasCorpus<I> + HasSolutions<I> + HasMetadata,
{
    let existing = state.metadata_map().get::<DumpToDiskMetadata>();
    if let Some(meta) = existing {
        if meta.corpus.is_idle(state.corpus()) && meta.solutions.is_idle(state.solutions()) {
            return None;
        }
    } else if state.corpus().peek_free_id().0 == 0 && state.solutions().peek_free_id().0 == 0 {
        return None;
    }

    let mut meta = existing.cloned().unwrap_or_default();
    let mut corpus_ids = Vec::new();
    let mut solution_ids = Vec::new();
    let corpus_changed = meta
        .corpus
        .collect_undumped(state.corpus(), &mut corpus_ids);
    let solutions_changed = meta
        .solutions
        .collect_undumped(state.solutions(), &mut solution_ids);
    if !corpus_changed && !solutions_changed {
        return None;
    }
    Some(DumpPlan {
        meta,
        corpus_ids,
        solution_ids,
    })
}

/// Dump the given `ids` from `corpus` to `dir`.
fn dump_from_corpus<C, F, G, I, P>(
    corpus: &C,
    dir: &Path,
    generate_filename: &mut G,
    get_bytes: &mut F,
    ids: &[CorpusId],
) -> Result<(), Error>
where
    C: Corpus<I>,
    I: Input,
    F: FnMut(&mut Testcase<I>) -> Result<Vec<u8>, Error>,
    G: FnMut(&Testcase<I>, &CorpusId) -> P,
    P: AsRef<Path>,
{
    for &i in ids {
        let mut testcase = corpus.get(i)?.borrow_mut();
        corpus.load_input_into(&mut testcase)?;
        let fname = dir.join(generate_filename(&testcase, &i));
        let bytes = get_bytes(&mut testcase)?;

        let mut f = File::create(fname)?;
        f.write_all(&bytes)?;
    }
    Ok(())
}

/// Metadata used to store information about disk dump indexes for names
#[cfg_attr(
    any(not(feature = "serdeany_autoreg"), miri),
    expect(clippy::unsafe_derive_deserialize)
)] // for SerdeAny
#[derive(Default, Serialize, Deserialize, Debug, Clone)]
pub struct DumpToDiskMetadata {
    corpus: DumpCursor,
    solutions: DumpCursor,
}

impl_serdeany!(DumpToDiskMetadata);

/// The [`DumpToDiskStage`] is a stage that dumps the corpus and the solutions to disk
#[derive(Debug)]
pub struct DumpToDiskStage<CB1, CB2, EM, I, S, Z> {
    solutions_dir: PathBuf,
    corpus_dir: PathBuf,
    to_bytes: CB1,
    generate_filename: CB2,
    phantom: PhantomData<(EM, I, S, Z)>,
}

impl<CB1, CB2, E, EM, I, S, P, Z> Stage<E, EM, S, Z> for DumpToDiskStage<CB1, CB2, EM, I, S, Z>
where
    CB1: FnMut(&Testcase<I>, &S) -> Vec<u8>,
    CB2: FnMut(&Testcase<I>, &CorpusId) -> P,
    S: HasCorpus<I> + HasSolutions<I> + HasRand + HasMetadata,
    I: Input,
    P: AsRef<Path>,
{
    #[inline]
    fn perform(
        &mut self,
        _fuzzer: &mut Z,
        _executor: &mut E,
        state: &mut S,
        _manager: &mut EM,
    ) -> Result<(), Error> {
        let Some(plan) = plan_dump(state) else {
            return Ok(());
        };

        let mut get_bytes = |tc: &mut Testcase<I>| Ok((self.to_bytes)(tc, state));
        dump_from_corpus(
            state.corpus(),
            &self.corpus_dir,
            &mut self.generate_filename,
            &mut get_bytes,
            &plan.corpus_ids,
        )?;
        dump_from_corpus(
            state.solutions(),
            &self.solutions_dir,
            &mut self.generate_filename,
            &mut get_bytes,
            &plan.solution_ids,
        )?;

        state.add_metadata(plan.meta);

        Ok(())
    }
}

impl<CB1, EM, I, S, Z> Restartable<S>
    for DumpToDiskStage<CB1, fn(&Testcase<I>, &CorpusId) -> String, EM, I, S, Z>
{
    #[inline]
    fn should_restart(&mut self, _state: &mut S) -> Result<bool, Error> {
        // Not executing the target, so restart safety is not needed
        Ok(true)
    }

    #[inline]
    fn clear_progress(&mut self, _state: &mut S) -> Result<(), Error> {
        // Not executing the target, so restart safety is not needed
        Ok(())
    }
}

/// Implementation for `DumpToDiskStage` with a default `generate_filename` function.
impl<CB1, EM, I, S, Z> DumpToDiskStage<CB1, fn(&Testcase<I>, &CorpusId) -> String, EM, I, S, Z>
where
    S: HasSolutions<I> + HasRand + HasMetadata,
    I: Input,
{
    /// Create a new [`DumpToDiskStage`] with a default `generate_filename` function.
    pub fn new<A, B>(to_bytes: CB1, corpus_dir: A, solutions_dir: B) -> Result<Self, Error>
    where
        A: Into<PathBuf>,
        B: Into<PathBuf>,
    {
        Self::new_with_custom_filenames(
            to_bytes,
            generate_filename, // This is now of type `fn(&Testcase<EM::Input>, &CorpusId) -> String`
            corpus_dir,
            solutions_dir,
        )
    }
}

impl<CB1, CB2, EM, I, S, Z> DumpToDiskStage<CB1, CB2, EM, I, S, Z>
where
    S: HasMetadata + HasSolutions<I>,
{
    /// Create a new [`DumpToDiskStage`] with a custom `generate_filename` function.
    pub fn new_with_custom_filenames<A, B>(
        to_bytes: CB1,
        generate_filename: CB2,
        corpus_dir: A,
        solutions_dir: B,
    ) -> Result<Self, Error>
    where
        A: Into<PathBuf>,
        B: Into<PathBuf>,
    {
        let (corpus_dir, solutions_dir) = create_dirs_if_needed(corpus_dir, solutions_dir)?;
        Ok(Self {
            to_bytes,
            generate_filename,
            solutions_dir,
            corpus_dir,
            phantom: PhantomData,
        })
    }
}

/// A stage that dumps the corpus and the solutions to disk,
/// using the fuzzer's [`crate::fuzzer::HasToTargetBytesConverter`] (if available).
///
/// Set the converter using the fuzzer builder's [`crate::fuzzer::StdFuzzerBuilder::target_bytes_converter`].
#[derive(Debug)]
pub struct DumpTargetBytesToDiskStage<CB, EM, I, S, Z> {
    solutions_dir: PathBuf,
    corpus_dir: PathBuf,
    generate_filename: CB,
    phantom: PhantomData<(EM, I, S, Z)>,
}

fn dump_target_bytes_from<C, CB, I, P, S, Z>(
    fuzzer: &mut Z,
    state: &mut S,
    get_corpus: fn(&S) -> &C,
    dir: &Path,
    generate_filename: &mut CB,
    ids: &[CorpusId],
) -> Result<(), Error>
where
    C: Corpus<I>,
    CB: FnMut(&Testcase<I>, &CorpusId) -> P,
    P: AsRef<Path>,
    Z: HasToTargetBytesConverter,
    Z::Converter: ToTargetBytesConverter<I, S>,
    I: Input,
{
    for &i in ids {
        let (fname, input) = {
            let corpus = get_corpus(state);
            let mut testcase = corpus.get(i)?.borrow_mut();
            corpus.load_input_into(&mut testcase)?;
            let fname = dir.join(generate_filename(&testcase, &i));
            let input = testcase.input().as_ref().unwrap().clone();
            (fname, input)
        };

        let bytes = fuzzer.convert_to_target_bytes(state, &input);
        let mut f = File::create(fname)?;
        f.write_all(&bytes)?;
    }
    Ok(())
}

impl<CB, E, EM, I, S, P, Z> Stage<E, EM, S, Z> for DumpTargetBytesToDiskStage<CB, EM, I, S, Z>
where
    CB: FnMut(&Testcase<I>, &CorpusId) -> P,
    S: HasCorpus<I> + HasSolutions<I> + HasRand + HasMetadata,
    P: AsRef<Path>,
    Z: HasToTargetBytesConverter,
    Z::Converter: ToTargetBytesConverter<I, S>,
    I: Input,
{
    #[inline]
    fn perform(
        &mut self,
        fuzzer: &mut Z,
        _executor: &mut E,
        state: &mut S,
        _manager: &mut EM,
    ) -> Result<(), Error> {
        let Some(plan) = plan_dump(state) else {
            return Ok(());
        };

        dump_target_bytes_from(
            fuzzer,
            state,
            S::corpus,
            &self.corpus_dir,
            &mut self.generate_filename,
            &plan.corpus_ids,
        )?;
        dump_target_bytes_from(
            fuzzer,
            state,
            S::solutions,
            &self.solutions_dir,
            &mut self.generate_filename,
            &plan.solution_ids,
        )?;

        state.add_metadata(plan.meta);

        Ok(())
    }
}

impl<EM, I, S, Z> Restartable<S>
    for DumpTargetBytesToDiskStage<fn(&Testcase<I>, &CorpusId) -> String, EM, I, S, Z>
{
    #[inline]
    fn should_restart(&mut self, _state: &mut S) -> Result<bool, Error> {
        // Not executing the target, so restart safety is not needed
        Ok(true)
    }

    #[inline]
    fn clear_progress(&mut self, _state: &mut S) -> Result<(), Error> {
        // Not executing the target, so restart safety is not needed
        Ok(())
    }
}

/// Implementation for `DumpTargetBytesToDiskStage` with a default `generate_filename` function.
impl<EM, I, S, Z> DumpTargetBytesToDiskStage<fn(&Testcase<I>, &CorpusId) -> String, EM, I, S, Z>
where
    S: HasSolutions<I> + HasRand + HasMetadata,
    I: Input,
{
    /// Create a new [`DumpTargetBytesToDiskStage`] with a default `generate_filename` function.
    pub fn new<A, B>(corpus_dir: A, solutions_dir: B) -> Result<Self, Error>
    where
        A: Into<PathBuf>,
        B: Into<PathBuf>,
    {
        Self::new_with_custom_filenames(generate_filename, corpus_dir, solutions_dir)
    }
}

impl<CB, EM, I, S, Z> DumpTargetBytesToDiskStage<CB, EM, I, S, Z>
where
    S: HasMetadata + HasSolutions<I>,
    I: Input,
{
    /// Create a new [`DumpTargetBytesToDiskStage`] with a custom `generate_filename` function.
    pub fn new_with_custom_filenames<A, B>(
        generate_filename: CB,
        corpus_dir: A,
        solutions_dir: B,
    ) -> Result<Self, Error>
    where
        A: Into<PathBuf>,
        B: Into<PathBuf>,
    {
        let (corpus_dir, solutions_dir) = create_dirs_if_needed(corpus_dir, solutions_dir)?;
        Ok(Self {
            generate_filename,
            solutions_dir,
            corpus_dir,
            phantom: PhantomData,
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use core::cell::{Cell, RefCell};
    use std::fs;

    use libafl_bolts::rands::StdRand;

    use super::{DumpToDiskMetadata, DumpToDiskStage};
    use crate::{
        Error, HasMetadata,
        corpus::{Corpus, CorpusId, EnableDisableCorpus, InMemoryCorpus, TempDirGuard, Testcase},
        events::NopEventManager,
        executors::nop::NopExecutor,
        fuzzer::NopFuzzer,
        inputs::{BytesInput, HasMutatorBytes},
        stages::Stage,
        state::{HasCorpus, StdState},
    };

    #[derive(Default, serde::Serialize, serde::Deserialize)]
    struct CountingCorpus {
        inner: InMemoryCorpus<BytesInput>,
        #[serde(skip)]
        scan_calls: Cell<usize>,
    }

    impl CountingCorpus {
        fn reset_scans(&self) {
            self.scan_calls.set(0);
        }

        fn bump_scan(&self) {
            self.scan_calls.set(self.scan_calls.get() + 1);
        }
    }

    impl Corpus<BytesInput> for CountingCorpus {
        fn count(&self) -> usize {
            self.inner.count()
        }
        fn count_disabled(&self) -> usize {
            self.inner.count_disabled()
        }
        fn count_all(&self) -> usize {
            self.inner.count_all()
        }
        fn add(&mut self, testcase: Testcase<BytesInput>) -> Result<CorpusId, Error> {
            self.inner.add(testcase)
        }
        fn add_disabled(&mut self, testcase: Testcase<BytesInput>) -> Result<CorpusId, Error> {
            self.inner.add_disabled(testcase)
        }
        fn replace(
            &mut self,
            id: CorpusId,
            testcase: Testcase<BytesInput>,
        ) -> Result<Testcase<BytesInput>, Error> {
            self.inner.replace(id, testcase)
        }
        fn remove(&mut self, id: CorpusId) -> Result<Testcase<BytesInput>, Error> {
            self.inner.remove(id)
        }
        fn get(&self, id: CorpusId) -> Result<&RefCell<Testcase<BytesInput>>, Error> {
            self.bump_scan();
            self.inner.get(id)
        }
        fn get_from_all(&self, id: CorpusId) -> Result<&RefCell<Testcase<BytesInput>>, Error> {
            self.bump_scan();
            self.inner.get_from_all(id)
        }
        fn current(&self) -> &Option<CorpusId> {
            self.inner.current()
        }
        fn current_mut(&mut self) -> &mut Option<CorpusId> {
            self.inner.current_mut()
        }
        fn next(&self, id: CorpusId) -> Option<CorpusId> {
            self.bump_scan();
            self.inner.next(id)
        }
        fn peek_free_id(&self) -> CorpusId {
            self.inner.peek_free_id()
        }
        fn prev(&self, id: CorpusId) -> Option<CorpusId> {
            self.bump_scan();
            self.inner.prev(id)
        }
        fn first(&self) -> Option<CorpusId> {
            self.bump_scan();
            self.inner.first()
        }
        fn last(&self) -> Option<CorpusId> {
            self.inner.last()
        }
        fn nth(&self, nth: usize) -> CorpusId {
            self.inner.nth(nth)
        }
        fn nth_from_all(&self, nth: usize) -> CorpusId {
            self.inner.nth_from_all(nth)
        }
        fn load_input_into(&self, testcase: &mut Testcase<BytesInput>) -> Result<(), Error> {
            self.inner.load_input_into(testcase)
        }
        fn store_input_from(&self, testcase: &Testcase<BytesInput>) -> Result<(), Error> {
            self.inner.store_input_from(testcase)
        }
    }

    impl EnableDisableCorpus for CountingCorpus {
        fn disable(&mut self, id: CorpusId) -> Result<(), Error> {
            self.inner.disable(id)
        }
        fn enable(&mut self, id: CorpusId) -> Result<(), Error> {
            self.inner.enable(id)
        }
    }

    fn register_metadata() {
        #[cfg(not(feature = "serdeany_autoreg"))]
        {
            static REGISTER: std::sync::Once = std::sync::Once::new();
            REGISTER.call_once(|| unsafe {
                DumpToDiskMetadata::register();
            });
        }
    }

    fn tc(bytes: &[u8]) -> Testcase<BytesInput> {
        Testcase::new(BytesInput::new(bytes.to_vec()))
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn dump_to_disk_idle_is_o1_after_tail_remove_or_disable() {
        register_metadata();

        let root = TempDirGuard::new("dump_idle");
        fs::create_dir_all(&root.0).unwrap();

        let mut state = StdState::new(
            StdRand::with_seed(0),
            CountingCorpus::default(),
            InMemoryCorpus::<BytesInput>::new(),
            &mut (),
            &mut (),
        )
        .unwrap();
        let mut ids = Vec::new();
        for i in 0..8u8 {
            ids.push(state.corpus_mut().add(tc(&[i])).unwrap());
        }

        let dumped = RefCell::new(Vec::new());
        let mut stage = DumpToDiskStage::new(
            |tc: &Testcase<BytesInput>, _: &_| {
                let bytes = tc.input().as_ref().unwrap().mutator_bytes().to_vec();
                dumped.borrow_mut().push(bytes.clone());
                bytes
            },
            root.0.join("corpus"),
            root.0.join("solutions"),
        )
        .unwrap();
        let (mut fuzzer, mut executor, mut mgr) =
            (NopFuzzer::new(), NopExecutor::ok(), NopEventManager::new());

        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();
        assert_eq!(dumped.borrow().len(), 8);
        dumped.borrow_mut().clear();

        // Idle call must not scan or rewrite.
        state.corpus().reset_scans();
        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();
        assert!(dumped.borrow().is_empty());
        assert_eq!(state.corpus().scan_calls.get(), 0);

        // Removing the tail must stay O(1) on subsequent idle calls.
        state.corpus_mut().remove(ids[7]).unwrap();
        state.corpus().reset_scans();
        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();
        assert!(dumped.borrow().is_empty());
        assert_eq!(state.corpus().scan_calls.get(), 0);

        // Disabling the new tail (already dumped) must also stay O(1) on idle calls.
        state.corpus_mut().disable(ids[6]).unwrap();
        state.corpus().reset_scans();
        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();
        assert!(dumped.borrow().is_empty());
        assert_eq!(state.corpus().scan_calls.get(), 0);

        // Adding a new entry after tail removal/disable dumps only the new entry.
        state.corpus_mut().add(tc(b"new")).unwrap();
        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();
        assert_eq!(*dumped.borrow(), vec![b"new".to_vec()]);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn dump_to_disk_handles_enable_disable_and_removal() {
        register_metadata();

        let root = TempDirGuard::new("dump_enable_disable");
        fs::create_dir_all(&root.0).unwrap();

        let mut state = StdState::new(
            StdRand::with_seed(0),
            CountingCorpus::default(),
            InMemoryCorpus::<BytesInput>::new(),
            &mut (),
            &mut (),
        )
        .unwrap();

        // Mix of an initially-disabled entry, an entry disabled before first dump, and live ones.
        let id_head = state.corpus_mut().add(tc(b"head")).unwrap();
        let id_dis = state.corpus_mut().add_disabled(tc(b"late0")).unwrap();
        let id_mid = state.corpus_mut().add(tc(b"mid")).unwrap();
        let id_pre_dis = state.corpus_mut().add(tc(b"late1")).unwrap();
        state.corpus_mut().disable(id_pre_dis).unwrap();
        let id_tail = state.corpus_mut().add(tc(b"tail")).unwrap();

        let dumped = RefCell::new(Vec::new());
        let mut stage = DumpToDiskStage::new(
            |tc: &Testcase<BytesInput>, _: &_| {
                let bytes = tc.input().as_ref().unwrap().mutator_bytes().to_vec();
                dumped.borrow_mut().push(bytes.clone());
                bytes
            },
            root.0.join("corpus"),
            root.0.join("solutions"),
        )
        .unwrap();
        let (mut fuzzer, mut executor, mut mgr) =
            (NopFuzzer::new(), NopExecutor::ok(), NopEventManager::new());

        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();
        assert_eq!(
            *dumped.borrow(),
            vec![b"head".to_vec(), b"mid".to_vec(), b"tail".to_vec()]
        );
        dumped.borrow_mut().clear();

        // Enabling a never-dumped interior entry (even while disabling another so counts match)
        // must dump it under both default and `corpus_btreemap` without re-dumping others.
        state.corpus_mut().enable(id_dis).unwrap();
        state.corpus_mut().disable(id_mid).unwrap();
        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();
        assert_eq!(*dumped.borrow(), vec![b"late0".to_vec()]);
        dumped.borrow_mut().clear();

        // Removing that newly-enabled older ID must not re-dump higher already-dumped IDs.
        state.corpus_mut().remove(id_dis).unwrap();
        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();
        assert!(dumped.borrow().is_empty());

        // Re-enabling an already-dumped entry and then removing it must not re-dump anything.
        state.corpus_mut().enable(id_mid).unwrap();
        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();
        assert!(dumped.borrow().is_empty());
        state.corpus_mut().remove(id_mid).unwrap();
        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();
        assert!(dumped.borrow().is_empty());

        // Enabling the entry disabled prior to the first dump dumps it once.
        state.corpus_mut().enable(id_pre_dis).unwrap();
        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();
        assert_eq!(*dumped.borrow(), vec![b"late1".to_vec()]);
        dumped.borrow_mut().clear();

        // Removing never-dumped disabled entries prunes `pending_disabled` and restores O(1) idle.
        let id_drop_a = state.corpus_mut().add_disabled(tc(b"drop_a")).unwrap();
        let id_drop_b = state.corpus_mut().add_disabled(tc(b"drop_b")).unwrap();
        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();
        assert!(dumped.borrow().is_empty());

        state.corpus_mut().remove(id_drop_a).unwrap();
        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();
        assert_eq!(
            state
                .metadata::<DumpToDiskMetadata>()
                .unwrap()
                .corpus
                .pending_disabled,
            vec![id_drop_b]
        );

        state.corpus_mut().remove(id_drop_b).unwrap();
        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();
        assert_eq!(
            state
                .metadata::<DumpToDiskMetadata>()
                .unwrap()
                .corpus
                .pending_disabled,
            [] as [CorpusId; 0]
        );

        state.corpus().reset_scans();
        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();
        assert_eq!(state.corpus().scan_calls.get(), 0);
        assert!(dumped.borrow().is_empty());

        // Keep `id_head` and `id_tail` referenced to verify they remain enabled and untouched.
        assert!(state.corpus().get(id_head).is_ok());
        assert!(state.corpus().get(id_tail).is_ok());
    }
}
