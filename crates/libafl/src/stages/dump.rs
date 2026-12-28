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

/// Returns the next entry after `last`, or `corpus.first()` if nothing has been dumped yet.
/// Returns `None` when `last` is still the final entry so idle runs do not rewrite the corpus,
/// while resuming after `last` if that entry was later removed or disabled.
fn next_to_dump<C: Corpus<I>, I>(corpus: &C, last: Option<CorpusId>) -> Option<CorpusId> {
    let Some(id) = last else {
        return corpus.first();
    };
    if let Some(next) = corpus.next(id) {
        return Some(next);
    }
    if corpus.last() == Some(id) {
        return None;
    }
    corpus.ids().find(|&cid| cid > id)
}

/// Dump all entries starting from `start_id` to `dir`, returning the last dumped id (if any).
fn dump_from_corpus<C, F, G, I, P>(
    corpus: &C,
    dir: &Path,
    generate_filename: &mut G,
    get_bytes: &mut F,
    start_id: Option<CorpusId>,
) -> Result<Option<CorpusId>, Error>
where
    C: Corpus<I>,
    I: Input,
    F: FnMut(&mut Testcase<I>) -> Result<Vec<u8>, Error>,
    G: FnMut(&Testcase<I>, &CorpusId) -> P,
    P: AsRef<Path>,
{
    let mut id = start_id;
    let mut last_dumped = None;
    while let Some(i) = id {
        let mut testcase = corpus.get(i)?.borrow_mut();
        corpus.load_input_into(&mut testcase)?;
        let fname = dir.join(generate_filename(&testcase, &i));
        let bytes = get_bytes(&mut testcase)?;

        let mut f = File::create(fname)?;
        f.write_all(&bytes)?;

        last_dumped = Some(i);
        id = corpus.next(i);
    }
    Ok(last_dumped)
}

/// Metadata used to store information about disk dump indexes for names
#[cfg_attr(
    any(not(feature = "serdeany_autoreg"), miri),
    expect(clippy::unsafe_derive_deserialize)
)] // for SerdeAny
#[derive(Default, Serialize, Deserialize, Debug, Clone)]
pub struct DumpToDiskMetadata {
    last_corpus: Option<CorpusId>,
    last_solution: Option<CorpusId>,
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
        let (prev_corpus, prev_solution) = state
            .metadata_map()
            .get::<DumpToDiskMetadata>()
            .map_or((None, None), |m| (m.last_corpus, m.last_solution));
        let start_corpus = next_to_dump(state.corpus(), prev_corpus);
        let start_solution = next_to_dump(state.solutions(), prev_solution);
        if start_corpus.is_none() && start_solution.is_none() {
            return Ok(());
        }

        let mut get_bytes = |tc: &mut Testcase<I>| Ok((self.to_bytes)(tc, state));
        let dumped_corpus = dump_from_corpus(
            state.corpus(),
            &self.corpus_dir,
            &mut self.generate_filename,
            &mut get_bytes,
            start_corpus,
        )?;
        let dumped_solution = dump_from_corpus(
            state.solutions(),
            &self.solutions_dir,
            &mut self.generate_filename,
            &mut get_bytes,
            start_solution,
        )?;

        state.add_metadata(DumpToDiskMetadata {
            last_corpus: dumped_corpus.or(prev_corpus),
            last_solution: dumped_solution.or(prev_solution),
        });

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
    start_id: Option<CorpusId>,
) -> Result<Option<CorpusId>, Error>
where
    C: Corpus<I>,
    CB: FnMut(&Testcase<I>, &CorpusId) -> P,
    P: AsRef<Path>,
    Z: HasToTargetBytesConverter,
    Z::Converter: ToTargetBytesConverter<I, S>,
    I: Input,
{
    let mut id = start_id;
    let mut last_dumped = None;
    while let Some(i) = id {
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

        last_dumped = Some(i);
        id = get_corpus(state).next(i);
    }
    Ok(last_dumped)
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
        let (prev_corpus, prev_solution) = state
            .metadata_map()
            .get::<DumpToDiskMetadata>()
            .map_or((None, None), |m| (m.last_corpus, m.last_solution));
        let start_corpus = next_to_dump(state.corpus(), prev_corpus);
        let start_solution = next_to_dump(state.solutions(), prev_solution);
        if start_corpus.is_none() && start_solution.is_none() {
            return Ok(());
        }

        let dumped_corpus = dump_target_bytes_from(
            fuzzer,
            state,
            S::corpus,
            &self.corpus_dir,
            &mut self.generate_filename,
            start_corpus,
        )?;
        let dumped_solution = dump_target_bytes_from(
            fuzzer,
            state,
            S::solutions,
            &self.solutions_dir,
            &mut self.generate_filename,
            start_solution,
        )?;

        state.add_metadata(DumpToDiskMetadata {
            last_corpus: dumped_corpus.or(prev_corpus),
            last_solution: dumped_solution.or(prev_solution),
        });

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
    use core::cell::Cell;
    use std::fs;

    use libafl_bolts::rands::StdRand;

    use super::DumpToDiskStage;
    use crate::{
        corpus::{Corpus, InMemoryCorpus, Testcase},
        events::NopEventManager,
        executors::nop::NopExecutor,
        fuzzer::NopFuzzer,
        inputs::{BytesInput, HasMutatorBytes},
        stages::Stage,
        state::{HasCorpus, StdState},
    };

    #[test]
    #[cfg_attr(miri, ignore)]
    fn dump_to_disk_does_not_rewrite_on_idle() {
        #[cfg(not(feature = "serdeany_autoreg"))]
        unsafe {
            super::DumpToDiskMetadata::register();
        }

        let root = std::env::temp_dir().join(format!("libafl_dump_idle_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let corpus_dir = root.join("corpus");
        let solutions_dir = root.join("solutions");
        fs::create_dir_all(&root).unwrap();

        let mut state = StdState::new(
            StdRand::with_seed(0),
            InMemoryCorpus::<BytesInput>::new(),
            InMemoryCorpus::<BytesInput>::new(),
            &mut (),
            &mut (),
        )
        .unwrap();
        state
            .corpus_mut()
            .add(Testcase::new(BytesInput::new(b"seed0".to_vec())))
            .unwrap();

        let dump_calls = Cell::new(0usize);
        let mut stage = DumpToDiskStage::new(
            |tc: &Testcase<BytesInput>, _: &_| {
                dump_calls.set(dump_calls.get() + 1);
                tc.input().as_ref().unwrap().mutator_bytes().to_vec()
            },
            &corpus_dir,
            &solutions_dir,
        )
        .unwrap();
        let (mut fuzzer, mut executor, mut mgr) =
            (NopFuzzer::new(), NopExecutor::ok(), NopEventManager::new());

        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();
        assert_eq!(dump_calls.get(), 1);

        // Idle second call must not rewrite already-dumped corpus entries.
        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();
        assert_eq!(dump_calls.get(), 1);

        // Adding a new entry dumps only the new entry.
        let id1 = state
            .corpus_mut()
            .add(Testcase::new(BytesInput::new(b"seed1".to_vec())))
            .unwrap();
        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();
        assert_eq!(dump_calls.get(), 2);

        // Removing the last-dumped entry must not stall dumping of subsequent entries.
        state.corpus_mut().remove(id1).unwrap();
        state
            .corpus_mut()
            .add(Testcase::new(BytesInput::new(b"seed2".to_vec())))
            .unwrap();
        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();
        assert_eq!(dump_calls.get(), 3);

        let _ = fs::remove_dir_all(&root);
    }
}
