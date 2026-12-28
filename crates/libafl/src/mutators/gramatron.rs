//! [`GramatronRandomMutator`] is a random mutator using grammar automatons to perform grammar-aware fuzzing.
//!
//! See the original gramatron repo [`Gramatron`](https://github.com/HexHive/Gramatron) for more details.
use alloc::{borrow::Cow, vec::Vec};
use core::{cmp::max, num::NonZero};

use hashbrown::HashMap;
use libafl_bolts::{
    Named,
    rands::{Rand, choose},
};
use serde::{Deserialize, Serialize};

use crate::{
    Error, HasMetadata,
    corpus::Corpus,
    generators::GramatronGenerator,
    inputs::{GramatronInput, Terminal},
    mutators::{MutationResult, Mutator},
    nonzero, random_corpus_id,
    state::{HasCorpus, HasRand},
};

const RECUR_THRESHOLD: usize = 5;

/// A random mutator for grammar fuzzing
#[derive(Debug)]
pub struct GramatronRandomMutator<'a, S>
where
    S: HasRand + HasMetadata,
{
    generator: &'a GramatronGenerator<'a, S>,
}

impl<S> Mutator<GramatronInput, S> for GramatronRandomMutator<'_, S>
where
    S: HasRand + HasMetadata,
{
    fn mutate(
        &mut self,
        state: &mut S,
        input: &mut GramatronInput,
    ) -> Result<MutationResult, Error> {
        if !input.terminals().is_empty() {
            // # Safety
            // We can assume that the count of terminals + 1 will never wrap around (otherwise it will break somewhere else).
            // So len + 1 is always non-zero.
            let size = state
                .rand_mut()
                .below(unsafe { NonZero::new_unchecked(input.terminals().len() + 1) });
            input.terminals_mut().truncate(size);
        }
        if self.generator.append_generated_terminals(input, state) > 0 {
            Ok(MutationResult::Mutated)
        } else {
            Ok(MutationResult::Skipped)
        }
    }
    #[inline]
    fn post_exec(
        &mut self,
        _state: &mut S,
        _new_corpus_id: Option<crate::corpus::CorpusId>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl<S> Named for GramatronRandomMutator<'_, S>
where
    S: HasRand + HasMetadata,
{
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("GramatronRandomMutator");
        &NAME
    }
}

impl<'a, S> GramatronRandomMutator<'a, S>
where
    S: HasRand + HasMetadata,
{
    /// Creates a new [`GramatronRandomMutator`].
    #[must_use]
    pub fn new(generator: &'a GramatronGenerator<'a, S>) -> Self {
        Self { generator }
    }
}

/// The metadata used for `gramatron`
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(
    any(not(feature = "serdeany_autoreg"), miri),
    expect(clippy::unsafe_derive_deserialize)
)] // for SerdeAny
pub struct GramatronIdxMapMetadata {
    /// The map containing a vec for each terminal
    pub map: HashMap<usize, Vec<usize>>,
}

libafl_bolts::impl_serdeany!(GramatronIdxMapMetadata);

impl GramatronIdxMapMetadata {
    /// Creates a new [`struct@GramatronIdxMapMetadata`].
    #[must_use]
    pub fn new(input: &GramatronInput) -> Self {
        let mut map = HashMap::default();
        for i in 0..input.terminals().len() {
            let entry = map.entry(input.terminals()[i].state).or_insert(vec![]);
            (*entry).push(i);
        }
        Self { map }
    }
}

/// A [`Mutator`] that mutates a [`GramatronInput`] by splicing inputs together.
#[derive(Default, Debug)]
pub struct GramatronSpliceMutator;

impl<S> Mutator<GramatronInput, S> for GramatronSpliceMutator
where
    S: HasRand + HasCorpus<GramatronInput> + HasMetadata,
{
    fn mutate(
        &mut self,
        state: &mut S,
        input: &mut GramatronInput,
    ) -> Result<MutationResult, Error> {
        let Some(terminals_len) = NonZero::new(input.terminals().len()) else {
            return Ok(MutationResult::Skipped);
        };

        let id = random_corpus_id!(state.corpus(), state.rand_mut());

        let insert_at = state.rand_mut().below(terminals_len);

        let rand_num = state.rand_mut().next();

        let mut other_testcase = state.corpus().get(id)?.borrow_mut();
        other_testcase.load_input(state.corpus())?;

        if !other_testcase.has_metadata::<GramatronIdxMapMetadata>() {
            let meta = GramatronIdxMapMetadata::new(other_testcase.input().as_ref().unwrap());
            other_testcase.add_metadata(meta);
        }
        let meta = other_testcase
            .metadata_map()
            .get::<GramatronIdxMapMetadata>()
            .unwrap();
        let other = other_testcase.input().as_ref().unwrap();

        meta.map.get(&input.terminals()[insert_at].state).map_or(
            Ok(MutationResult::Skipped),
            |splice_points| {
                let from = if let Some(from) = choose(splice_points, rand_num) {
                    *from
                } else {
                    return Ok(MutationResult::Skipped);
                };

                input.terminals_mut().truncate(insert_at);
                input
                    .terminals_mut()
                    .extend_from_slice(&other.terminals()[from..]);

                Ok(MutationResult::Mutated)
            },
        )
    }
    #[inline]
    fn post_exec(
        &mut self,
        _state: &mut S,
        _new_corpus_id: Option<crate::corpus::CorpusId>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl Named for GramatronSpliceMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("GramatronSpliceMutator");
        &NAME
    }
}

impl GramatronSpliceMutator {
    /// Creates a new [`GramatronSpliceMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

/// A mutator that uses Gramatron for grammar fuzzing and mutation.
#[derive(Default, Debug)]
pub struct GramatronRecursionMutator {
    counters: HashMap<usize, (usize, usize, usize)>,
    states: Vec<usize>,
    suffix: Vec<Terminal>,
    feature: Vec<Terminal>,
}

impl<S> Mutator<GramatronInput, S> for GramatronRecursionMutator
where
    S: HasRand + HasMetadata,
{
    fn mutate(
        &mut self,
        state: &mut S,
        input: &mut GramatronInput,
    ) -> Result<MutationResult, Error> {
        if input.terminals().is_empty() {
            return Ok(MutationResult::Skipped);
        }

        self.counters.clear();
        self.states.clear();
        for (i, term) in input.terminals().iter().enumerate() {
            let s = term.state;
            self.counters
                .entry(s)
                .and_modify(|entry| {
                    if entry.0 == 1 {
                        // Keep track only of states with more than one node
                        self.states.push(s);
                    }
                    entry.0 += 1;
                    entry.2 = max(entry.2, i);
                })
                .or_insert((1, i, i));
        }

        if self.states.is_empty() {
            return Ok(MutationResult::Skipped);
        }

        let chosen = *state.rand_mut().choose(&self.states).unwrap();
        let &(chosen_nums, first_idx, last_idx) = self.counters.get(&chosen).unwrap();

        let Some(minus_one) = NonZero::new(chosen_nums - 1) else {
            return Ok(MutationResult::Skipped);
        };

        let first = state.rand_mut().below(minus_one);
        let second = state.rand_mut().between(first + 1, chosen_nums - 1);

        let mut first: isize = first.try_into().unwrap();
        let mut second: isize = second.try_into().unwrap();

        let mut idx_1 = 0;
        let mut idx_2 = 0;
        for (offset, term) in input.terminals()[first_idx..=last_idx].iter().enumerate() {
            if term.state == chosen {
                let i = first_idx + offset;
                if first == 0 {
                    idx_1 = i;
                }
                if second == 0 {
                    idx_2 = i;
                    break;
                }
                first -= 1;
                second -= 1;
            }
        }
        debug_assert!(idx_1 < idx_2);

        let repeats = state.rand_mut().below(nonzero!(RECUR_THRESHOLD));
        match repeats {
            0 => {
                input.terminals_mut().drain(idx_1..idx_2);
                return Ok(MutationResult::Mutated);
            }
            1 => return Ok(MutationResult::Mutated),
            _ => {}
        }

        self.suffix.clear();
        self.suffix.extend(input.terminals_mut().drain(idx_2..));
        self.feature.clear();
        self.feature.extend(input.terminals_mut().drain(idx_1..));

        let terms = input.terminals_mut();
        terms.reserve(
            repeats
                .saturating_mul(self.feature.len())
                .saturating_add(self.suffix.len()),
        );
        for _ in 0..repeats - 1 {
            terms.extend_from_slice(&self.feature);
        }
        terms.append(&mut self.feature);
        terms.append(&mut self.suffix);

        Ok(MutationResult::Mutated)
    }
    #[inline]
    fn post_exec(
        &mut self,
        _state: &mut S,
        _new_corpus_id: Option<crate::corpus::CorpusId>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl Named for GramatronRecursionMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("GramatronRecursionMutator");
        &NAME
    }
}

impl GramatronRecursionMutator {
    /// Creates a new [`GramatronRecursionMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg(test)]
mod tests {
    use alloc::{string::ToString, vec::Vec};

    use libafl_bolts::rands::Rand;

    use super::GramatronRecursionMutator;
    use crate::{
        corpus::InMemoryCorpus,
        inputs::gramatron::{GramatronInput, Terminal},
        mutators::{MutationResult, Mutator},
        state::StdState,
    };

    #[derive(Debug)]
    struct SeqRand {
        values: [u64; 4],
        pos: usize,
    }

    impl Rand for SeqRand {
        fn set_seed(&mut self, _seed: u64) {}

        fn next(&mut self) -> u64 {
            let val = self.values[self.pos];
            self.pos += 1;
            val
        }
    }

    fn sample_input() -> GramatronInput {
        GramatronInput::new(vec![
            Terminal::new(0, 0, "p".to_string()),
            Terminal::new(1, 0, "a".to_string()),
            Terminal::new(2, 0, "b".to_string()),
            Terminal::new(1, 0, "c".to_string()),
            Terminal::new(3, 0, "s".to_string()),
        ])
    }

    #[test]
    fn gramatron_recursion_repeats() {
        let cases: &[(u64, &[u8], bool)] = &[
            (0, b"pcs", false),
            (u64::MAX / 4, b"pabcs", false),
            (u64::MAX / 2, b"pababcs", true),
            (u64::MAX, b"pababababcs", true),
        ];
        for &(repeat_raw, expected, uses_scratch) in cases {
            let mut state: StdState<_, GramatronInput, SeqRand, InMemoryCorpus<GramatronInput>> =
                StdState::new(
                    SeqRand {
                        values: [0, 0, 0, repeat_raw],
                        pos: 0,
                    },
                    InMemoryCorpus::new(),
                    InMemoryCorpus::new(),
                    &mut (),
                    &mut (),
                )
                .unwrap();
            let mut mutator = GramatronRecursionMutator::new();
            let mut input = sample_input();
            assert_eq!(
                mutator.mutate(&mut state, &mut input).unwrap(),
                MutationResult::Mutated
            );
            let mut out = Vec::new();
            input.unparse(&mut out);
            assert_eq!(out, expected);
            assert_eq!(mutator.feature, [] as [Terminal; 0]);
            assert_eq!(mutator.suffix, [] as [Terminal; 0]);
            if !uses_scratch {
                assert_eq!(mutator.feature.capacity(), 0);
                assert_eq!(mutator.suffix.capacity(), 0);
            }
        }
    }

    #[cfg(all(feature = "std", not(miri)))]
    #[test]
    fn gramatron_splice_reloads_evicted_input() {
        use std::{fs, io::ErrorKind, path::PathBuf};

        use super::{GramatronIdxMapMetadata, GramatronSpliceMutator};
        use crate::{
            HasMetadata,
            corpus::{CachedOnDiskCorpus, Corpus, Testcase},
            state::{HasCorpus, HasRand},
        };

        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                if let Err(err) = fs::remove_dir_all(&self.0)
                    && err.kind() != ErrorKind::NotFound
                {
                    assert!(
                        std::thread::panicking(),
                        "failed to remove temp dir {}: {err}",
                        self.0.display()
                    );
                    log::warn!("failed to remove temp dir {}: {err}", self.0.display());
                }
            }
        }

        #[cfg(not(feature = "serdeany_autoreg"))]
        // # Safety
        // `no_std` / non-autoreg tests run single-threaded.
        unsafe {
            libafl_bolts::serdeany::RegistryBuilder::register::<GramatronIdxMapMetadata>();
        }

        let dir = std::env::temp_dir().join(format!(
            "libafl_gramatron_splice_evict_{}",
            std::process::id()
        ));
        if let Err(err) = fs::remove_dir_all(&dir) {
            assert_eq!(
                err.kind(),
                ErrorKind::NotFound,
                "clean stale temp dir: {err}"
            );
        }
        let guard = TempDirGuard(dir);

        let mut corpus = CachedOnDiskCorpus::no_meta(&guard.0, 1).unwrap();
        let id0 = corpus.add(Testcase::new(sample_input())).unwrap();
        let other = GramatronInput::new(vec![Terminal::new(0, 0, "q".to_string())]);
        let id1 = corpus.add(Testcase::new(other)).unwrap();

        let mut state: StdState<_, GramatronInput, SeqRand, InMemoryCorpus<GramatronInput>> =
            StdState::new(
                SeqRand {
                    values: [0; 4],
                    pos: 0,
                },
                corpus,
                InMemoryCorpus::new(),
                &mut (),
                &mut (),
            )
            .unwrap();

        let mut mutator = GramatronSpliceMutator::new();
        let mut input = GramatronInput::new(vec![Terminal::new(0, 0, "x".to_string())]);
        assert_eq!(
            mutator.mutate(&mut state, &mut input).unwrap(),
            MutationResult::Mutated
        );

        // Loading `id1` into a capacity-1 cache evicts `id0`'s input while keeping its metadata.
        state
            .corpus()
            .get(id1)
            .unwrap()
            .borrow_mut()
            .load_input(state.corpus())
            .unwrap();
        {
            let tc0 = state.corpus().get(id0).unwrap().borrow();
            assert!(tc0.input().is_none());
            assert!(tc0.has_metadata::<GramatronIdxMapMetadata>());
        }

        state.rand_mut().pos = 0;
        let mut input = GramatronInput::new(vec![Terminal::new(0, 0, "x".to_string())]);
        assert_eq!(
            mutator.mutate(&mut state, &mut input).unwrap(),
            MutationResult::Mutated
        );
        let mut out = Vec::new();
        input.unparse(&mut out);
        assert_eq!(out, b"pabcs");
    }
}
