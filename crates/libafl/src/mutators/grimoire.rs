//! Grimoire is the rewritten grimoire mutator in rust.
//! See the original repo [`Grimoire`](https://github.com/RUB-SysSec/grimoire) for more details.

use alloc::{borrow::Cow, vec::Vec};
use core::{
    cmp::{max, min},
    marker::PhantomData,
    num::NonZero,
};

use libafl_bolts::{
    Named,
    rands::{Rand, choose},
};

use crate::{
    Error, HasMetadata,
    corpus::Corpus,
    inputs::{GeneralizedInputMetadata, GeneralizedItem},
    mutators::{MutationResult, Mutator, token_mutations::Tokens},
    random_corpus_id,
    state::{HasCorpus, HasRand},
};

const RECURSIVE_REPLACEMENT_DEPTH: [usize; 6] = [2, 4, 8, 16, 32, 64];
const MAX_RECURSIVE_REPLACEMENT_LEN: usize = 64 << 10;
const CHOOSE_SUBINPUT_PROB: f64 = 0.5;

fn extend_with_random_generalized<I, S>(
    state: &mut S,
    items: &mut Vec<GeneralizedItem>,
    gap_indices: &mut Vec<usize>,
) -> Result<MutationResult, Error>
where
    S: HasMetadata + HasRand + HasCorpus<I>,
{
    let id = random_corpus_id!(state.corpus(), state.rand_mut());

    if state.rand_mut().coinflip(CHOOSE_SUBINPUT_PROB) {
        if state.rand_mut().coinflip(0.5) {
            let rand1 = state.rand_mut().next();
            let rand2 = state.rand_mut().next();

            let other_testcase = state.corpus().get(id)?.borrow();
            if let Some(other) = other_testcase
                .metadata_map()
                .get::<GeneralizedInputMetadata>()
            {
                let generalized = other.generalized();

                for (i, _) in generalized
                    .iter()
                    .enumerate()
                    .filter(|&(_, x)| *x == GeneralizedItem::Gap)
                {
                    gap_indices.push(i);
                }
                let min_idx = *choose(&*gap_indices, rand1).unwrap();
                let max_idx = *choose(&*gap_indices, rand2).unwrap();
                let (mut min_idx, max_idx) = (min(min_idx, max_idx), max(min_idx, max_idx));

                gap_indices.clear();

                if items.last() == Some(&GeneralizedItem::Gap) {
                    min_idx += 1;
                }
                items.extend_from_slice(&generalized[min_idx..=max_idx]);

                debug_assert_eq!(items.first(), Some(&GeneralizedItem::Gap));
                debug_assert_eq!(items.last(), Some(&GeneralizedItem::Gap));

                return Ok(MutationResult::Mutated);
            }
        }

        let rand1 = state.rand_mut().next();

        if let Some(meta) = state.metadata_map().get::<Tokens>()
            && !meta.tokens().is_empty()
        {
            let tok = choose(meta.tokens(), rand1).unwrap();
            if items.last() != Some(&GeneralizedItem::Gap) {
                items.push(GeneralizedItem::Gap);
            }
            items.push(GeneralizedItem::Bytes(tok.clone()));
            items.push(GeneralizedItem::Gap);

            debug_assert_eq!(items.first(), Some(&GeneralizedItem::Gap));
            debug_assert_eq!(items.last(), Some(&GeneralizedItem::Gap));

            return Ok(MutationResult::Mutated);
        }
    }

    let other_testcase = state.corpus().get(id)?.borrow();
    match other_testcase
        .metadata_map()
        .get::<GeneralizedInputMetadata>()
    {
        Some(other) => {
            let generalized = other.generalized();

            if items.last() == Some(&GeneralizedItem::Gap)
                && generalized.first() == Some(&GeneralizedItem::Gap)
            {
                items.extend_from_slice(&generalized[1..]);
            } else {
                items.extend_from_slice(generalized);
            }

            debug_assert_eq!(items.first(), Some(&GeneralizedItem::Gap));
            debug_assert_eq!(items.last(), Some(&GeneralizedItem::Gap));

            Ok(MutationResult::Mutated)
        }
        _ => Ok(MutationResult::Skipped),
    }
}

/// Extend the generalized input with another random one from the corpus
#[derive(Debug, Default)]
pub struct GrimoireExtensionMutator<I> {
    gap_indices: Vec<usize>,
    phantom: PhantomData<I>,
}

impl<I, S> Mutator<GeneralizedInputMetadata, S> for GrimoireExtensionMutator<I>
where
    S: HasMetadata + HasRand + HasCorpus<I>,
{
    fn mutate(
        &mut self,
        state: &mut S,
        generalised_meta: &mut GeneralizedInputMetadata,
    ) -> Result<MutationResult, Error> {
        extend_with_random_generalized(
            state,
            generalised_meta.generalized_mut(),
            &mut self.gap_indices,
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

impl<I> Named for GrimoireExtensionMutator<I> {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("GrimoireExtensionMutator");
        &NAME
    }
}

impl<I> GrimoireExtensionMutator<I> {
    /// Creates a new [`GrimoireExtensionMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            gap_indices: vec![],
            phantom: PhantomData,
        }
    }
}

/// Extend the generalized input with another random one from the corpus
#[derive(Debug, Default)]
pub struct GrimoireRecursiveReplacementMutator<I> {
    scratch: Vec<GeneralizedItem>,
    gap_indices: Vec<usize>,
    phantom: PhantomData<I>,
}

impl<I, S> Mutator<GeneralizedInputMetadata, S> for GrimoireRecursiveReplacementMutator<I>
where
    S: HasMetadata + HasRand + HasCorpus<I>,
{
    fn mutate(
        &mut self,
        state: &mut S,
        generalised_meta: &mut GeneralizedInputMetadata,
    ) -> Result<MutationResult, Error> {
        let mut mutated = MutationResult::Skipped;

        let depth = *state
            .rand_mut()
            .choose(&RECURSIVE_REPLACEMENT_DEPTH)
            .unwrap();
        let mut current_len = generalised_meta.generalized_len();
        for _ in 0..depth {
            if current_len >= MAX_RECURSIVE_REPLACEMENT_LEN {
                break;
            }

            let generalized = generalised_meta.generalized_mut();

            self.gap_indices.clear();
            for (i, item) in generalized.iter().enumerate() {
                if *item == GeneralizedItem::Gap {
                    self.gap_indices.push(i);
                }
            }
            if self.gap_indices.is_empty() {
                break;
            }
            let selected = *state.rand_mut().choose(&self.gap_indices).unwrap();
            self.gap_indices.clear();

            self.scratch.clear();
            self.scratch.extend(generalized.drain(selected + 1..));
            let removed = generalized.pop();
            debug_assert_eq!(removed, Some(GeneralizedItem::Gap));
            let before_insert = generalized.len();

            if extend_with_random_generalized(state, generalized, &mut self.gap_indices)?
                == MutationResult::Skipped
            {
                generalized.push(GeneralizedItem::Gap);
            } else {
                current_len -= 1;
                for item in &generalized[before_insert..] {
                    current_len += match item {
                        GeneralizedItem::Bytes(b) => b.len(),
                        GeneralizedItem::Gap => 1,
                    };
                }
            }

            generalized.append(&mut self.scratch);

            mutated = MutationResult::Mutated;
        }

        Ok(mutated)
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

impl<I> Named for GrimoireRecursiveReplacementMutator<I> {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("GrimoireRecursiveReplacementMutator");
        &NAME
    }
}

impl<I> GrimoireRecursiveReplacementMutator<I> {
    /// Creates a new [`GrimoireRecursiveReplacementMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            scratch: vec![],
            gap_indices: vec![],
            phantom: PhantomData,
        }
    }
}

#[inline]
fn find_token(haystack: &[u8], needle: &[u8], start: usize, limit: usize) -> Option<usize> {
    let (&first, rest) = needle.split_first()?;
    let nlen = needle.len();
    let mut pos = start;
    while pos < limit {
        let rel = haystack[pos..limit].iter().position(|&b| b == first)?;
        let idx = pos + rel;
        if &haystack[idx + 1..idx + nlen] == rest {
            return Some(idx);
        }
        pos = idx + 1;
    }
    None
}

fn replace_token_in_bytes(
    bytes: &mut Vec<u8>,
    token_1: &[u8],
    token_2: &[u8],
    stop_at_first: bool,
) -> bool {
    let t1_len = token_1.len();
    let t2_len = token_2.len();
    if bytes.len() <= t1_len {
        return false;
    }
    let limit = bytes.len() - t1_len;
    let Some(first) = find_token(bytes, token_1, 0, limit) else {
        return false;
    };
    if t1_len == t2_len {
        if token_1 == token_2 {
            return false;
        }
        bytes[first..first + t1_len].copy_from_slice(token_2);
        if stop_at_first {
            return true;
        }
        let mut i = first + t1_len;
        while let Some(idx) = find_token(bytes, token_1, i, limit) {
            bytes[idx..idx + t1_len].copy_from_slice(token_2);
            i = idx + t1_len;
        }
        return true;
    }
    if stop_at_first {
        bytes.splice(first..first + t1_len, token_2.iter().copied());
        return true;
    }
    let mut out = Vec::with_capacity((bytes.len() - t1_len).saturating_add(t2_len));
    out.extend_from_slice(&bytes[..first]);
    out.extend_from_slice(token_2);
    let mut i = first + t1_len;
    while let Some(idx) = find_token(bytes, token_1, i, limit) {
        out.extend_from_slice(&bytes[i..idx]);
        out.extend_from_slice(token_2);
        i = idx + t1_len;
    }
    out.extend_from_slice(&bytes[i..]);
    *bytes = out;
    true
}

/// Replace matching tokens with others from the tokens metadata
#[derive(Debug, Default)]
pub struct GrimoireStringReplacementMutator<I> {
    phantom: PhantomData<I>,
}

impl<I, S> Mutator<GeneralizedInputMetadata, S> for GrimoireStringReplacementMutator<I>
where
    S: HasMetadata + HasRand + HasCorpus<I>,
{
    fn mutate(
        &mut self,
        state: &mut S,
        generalised_meta: &mut GeneralizedInputMetadata,
    ) -> Result<MutationResult, Error> {
        let Some(tokens_len) = state
            .metadata_map()
            .get::<Tokens>()
            .and_then(|tokens| NonZero::new(tokens.tokens().len()))
        else {
            return Ok(MutationResult::Skipped);
        };

        let Some(generalized_len) = NonZero::new(generalised_meta.generalized().len()) else {
            return Err(Error::illegal_state("No generalized metadata found."));
        };

        let token_find = state.rand_mut().below(tokens_len);
        let mut token_replace = state.rand_mut().below(tokens_len);
        if token_find == token_replace {
            token_replace = state.rand_mut().below(tokens_len);
        }

        let stop_at_first = state.rand_mut().coinflip(0.5);
        let rand_idx = state.rand_mut().below(generalized_len);

        let meta = state.metadata_map().get::<Tokens>().unwrap();
        let token_1 = &meta.tokens()[token_find];
        let token_2 = &meta.tokens()[token_replace];
        if token_1.is_empty() || token_1 == token_2 {
            return Ok(MutationResult::Skipped);
        }

        let generalized = generalised_meta.generalized_mut();
        let mut mutated = MutationResult::Skipped;

        for item in &mut generalized[..rand_idx] {
            if let GeneralizedItem::Bytes(bytes) = item
                && replace_token_in_bytes(bytes, token_1, token_2, stop_at_first)
            {
                mutated = MutationResult::Mutated;
                if stop_at_first {
                    return Ok(mutated);
                }
            }
        }
        for item in &mut generalized[rand_idx..] {
            if let GeneralizedItem::Bytes(bytes) = item
                && replace_token_in_bytes(bytes, token_1, token_2, stop_at_first)
            {
                mutated = MutationResult::Mutated;
                if stop_at_first {
                    break;
                }
            }
        }

        Ok(mutated)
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

impl<I> Named for GrimoireStringReplacementMutator<I> {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("GrimoireStringReplacementMutator");
        &NAME
    }
}

impl<I> GrimoireStringReplacementMutator<I> {
    /// Creates a new [`GrimoireExtensionMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            phantom: PhantomData,
        }
    }
}

/// Randomly delete a part of the generalized input
#[derive(Debug, Default)]
pub struct GrimoireRandomDeleteMutator<I> {
    gap_indices: Vec<usize>,
    phantom: PhantomData<I>,
}

impl<I, S> Mutator<GeneralizedInputMetadata, S> for GrimoireRandomDeleteMutator<I>
where
    S: HasMetadata + HasRand + HasCorpus<I>,
{
    fn mutate(
        &mut self,
        state: &mut S,
        generalised_meta: &mut GeneralizedInputMetadata,
    ) -> Result<MutationResult, Error> {
        let generalized = generalised_meta.generalized_mut();

        for i in generalized
            .iter()
            .enumerate()
            .filter_map(|(i, x)| (*x == GeneralizedItem::Gap).then_some(i))
        {
            self.gap_indices.push(i);
        }

        let Some(gap_indeces_len) = NonZero::new(self.gap_indices.len()) else {
            return Err(Error::illegal_state(
                "Gap indices may not be empty in grimoire mutator!",
            ));
        };

        let min_idx = self.gap_indices[state.rand_mut().below(gap_indeces_len)];
        let max_idx = self.gap_indices[state.rand_mut().below(gap_indeces_len)];

        let (min_idx, max_idx) = (min(min_idx, max_idx), max(min_idx, max_idx));

        self.gap_indices.clear();

        let result = if min_idx == max_idx {
            MutationResult::Skipped
        } else {
            generalized.drain(min_idx..max_idx);
            MutationResult::Mutated
        };

        Ok(result)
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

impl<I> Named for GrimoireRandomDeleteMutator<I> {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("GrimoireRandomDeleteMutator");
        &NAME
    }
}

impl<I> GrimoireRandomDeleteMutator<I> {
    /// Creates a new [`GrimoireExtensionMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            gap_indices: vec![],
            phantom: PhantomData,
        }
    }
}

#[cfg(test)]
mod tests {
    use libafl_bolts::rands::{Rand, StdRand};

    use super::{
        GeneralizedInputMetadata, GeneralizedItem, GrimoireRecursiveReplacementMutator,
        GrimoireStringReplacementMutator, replace_token_in_bytes,
    };
    use crate::{
        HasMetadata,
        corpus::{Corpus, InMemoryCorpus, Testcase},
        inputs::BytesInput,
        mutators::{MutationResult, Mutator, Tokens},
        state::{HasCorpus, HasRand, StdState},
    };

    #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
    fn register_metadata() {
        #[cfg(not(feature = "std"))]
        extern crate std;

        static REGISTER: std::sync::Once = std::sync::Once::new();
        REGISTER.call_once(|| {
            // # Safety
            // Registered once before constructing any test `SerdeAnyMap` in this module;
            // `no_std` test binaries without `serdeany_autoreg` must run single-threaded
            // to avoid racing with other modules' registrations.
            unsafe {
                libafl_bolts::serdeany::RegistryBuilder::register::<GeneralizedInputMetadata>();
                libafl_bolts::serdeany::RegistryBuilder::register::<Tokens>();
            }
        });
    }

    #[derive(Debug)]
    struct SeqRand {
        values: &'static [u64],
        pos: usize,
    }

    impl SeqRand {
        const fn new(values: &'static [u64]) -> Self {
            Self { values, pos: 0 }
        }
    }

    impl Rand for SeqRand {
        fn set_seed(&mut self, _seed: u64) {}

        fn next(&mut self) -> u64 {
            let val = self.values[self.pos];
            self.pos += 1;
            val
        }
    }

    #[test]
    fn grimoire_string_replacement_skips_empty_search_token() {
        #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
        register_metadata();

        let mut mutator = GrimoireStringReplacementMutator::<BytesInput>::new();
        let mut meta =
            GeneralizedInputMetadata::generalized_from_options(&[Some(b'a'), Some(b'b')]);

        // token_find = 0 (b""), token_replace = 1 (b"x"), stop_at_first = false, rand_idx = 0.
        let mut state: StdState<_, BytesInput, SeqRand, InMemoryCorpus<BytesInput>> =
            StdState::new(
                SeqRand::new(&[0, u64::MAX, u64::MAX, 0]),
                InMemoryCorpus::new(),
                InMemoryCorpus::new(),
                &mut (),
                &mut (),
            )
            .unwrap();
        let mut tokens = Tokens::new();
        assert!(tokens.add_token(&vec![]));
        assert!(tokens.add_token(&b"x".to_vec()));
        state.add_metadata(tokens);

        assert_eq!(
            mutator.mutate(&mut state, &mut meta).unwrap(),
            MutationResult::Skipped
        );
        assert_eq!(meta.generalized_to_bytes(), b"ab");
        assert_eq!(state.rand().pos, 4);

        // Single empty token: token_find = 0, token_replace = 0 (retry 0), stop_at_first = false.
        let mut state: StdState<_, BytesInput, SeqRand, InMemoryCorpus<BytesInput>> =
            StdState::new(
                SeqRand::new(&[0, 0, 0, u64::MAX, 0]),
                InMemoryCorpus::new(),
                InMemoryCorpus::new(),
                &mut (),
                &mut (),
            )
            .unwrap();
        let mut tokens = Tokens::new();
        assert!(tokens.add_token(&vec![]));
        state.add_metadata(tokens);

        assert_eq!(
            mutator.mutate(&mut state, &mut meta).unwrap(),
            MutationResult::Skipped
        );
        assert_eq!(meta.generalized_to_bytes(), b"ab");
        assert_eq!(state.rand().pos, 5);
    }

    #[test]
    fn grimoire_recursive_replacement_clears_stale_scratch() {
        #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
        register_metadata();

        let mut corpus = InMemoryCorpus::<BytesInput>::new();
        let mut tc = Testcase::new(BytesInput::new(b"ab".to_vec()));
        tc.add_metadata(GeneralizedInputMetadata::generalized_from_options(&[
            Some(b'a'),
            None,
            Some(b'b'),
        ]));
        let id = corpus.add(tc).unwrap();
        let mut state: StdState<_, BytesInput, StdRand, InMemoryCorpus<BytesInput>> =
            StdState::new(
                StdRand::with_seed(0x42),
                corpus,
                InMemoryCorpus::new(),
                &mut (),
                &mut (),
            )
            .unwrap();
        *state.corpus_mut().current_mut() = Some(id);

        let mut mutator = GrimoireRecursiveReplacementMutator::<BytesInput>::new();
        // Simulate stale scratch and gap_indices left behind by an earlier error or panic.
        mutator
            .scratch
            .push(GeneralizedItem::Bytes(b"STALE".to_vec()));
        mutator.gap_indices.push(usize::MAX);
        let mut meta =
            GeneralizedInputMetadata::generalized_from_options(&[Some(b'x'), None, Some(b'y')]);
        let res = mutator.mutate(&mut state, &mut meta).unwrap();
        assert_eq!(res, MutationResult::Mutated);
        let flattened = meta.generalized_to_bytes();
        assert!(!flattened.windows(5).any(|w| w == b"STALE"));
        assert_eq!(mutator.scratch, [] as [GeneralizedItem; 0]);
        assert_eq!(mutator.gap_indices, [] as [usize; 0]);
    }

    #[test]
    fn grimoire_string_replacement_missing_or_empty_tokens_skips_without_rng() {
        #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
        register_metadata();

        let mut state: StdState<
            InMemoryCorpus<BytesInput>,
            BytesInput,
            StdRand,
            InMemoryCorpus<BytesInput>,
        > = StdState::new(
            StdRand::with_seed(0x99),
            InMemoryCorpus::new(),
            InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap();
        let mut mutator = GrimoireStringReplacementMutator::<BytesInput>::new();
        let mut empty_meta = GeneralizedInputMetadata::generalized_from_options(&[]);
        empty_meta.generalized_mut().clear();
        assert_eq!(empty_meta.generalized(), []);
        let mut expected_rng = StdRand::with_seed(0x99);

        // Missing Tokens metadata: skip without checking generalized len or consuming RNG.
        assert_eq!(
            mutator.mutate(&mut state, &mut empty_meta).unwrap(),
            MutationResult::Skipped
        );
        assert_eq!(state.rand_mut().next(), expected_rng.next());

        // Empty Tokens metadata: same behavior.
        state.add_metadata(Tokens::new());
        assert_eq!(
            mutator.mutate(&mut state, &mut empty_meta).unwrap(),
            MutationResult::Skipped
        );
        assert_eq!(state.rand_mut().next(), expected_rng.next());

        // Non-empty Tokens metadata reaches the empty generalized check and returns Err.
        let mut tokens = Tokens::new();
        assert!(tokens.add_token(&b"a".to_vec()));
        state.add_metadata(tokens);
        assert!(mutator.mutate(&mut state, &mut empty_meta).is_err());

        // Identical token (only one token in dictionary) skips without mutating.
        let mut meta =
            GeneralizedInputMetadata::generalized_from_options(&[Some(b'a'), Some(b'b')]);
        assert_eq!(
            mutator.mutate(&mut state, &mut meta).unwrap(),
            MutationResult::Skipped
        );
        assert_eq!(meta.generalized_to_bytes(), b"ab");
    }

    #[test]
    fn replace_token_in_bytes_cases() {
        // Equal length (all matches vs stop_at_first).
        let mut buf = b"ab_ab_x".to_vec();
        assert!(replace_token_in_bytes(&mut buf, b"ab", b"XY", false));
        assert_eq!(buf, b"XY_XY_x");

        let mut buf = b"ab_ab_x".to_vec();
        assert!(replace_token_in_bytes(&mut buf, b"ab", b"XY", true));
        assert_eq!(buf, b"XY_ab_x");

        // Shorter replacement (including empty replacement and stop_at_first).
        let mut buf = b"ababx".to_vec();
        assert!(replace_token_in_bytes(&mut buf, b"ab", b"Z", false));
        assert_eq!(buf, b"ZZx");

        let mut buf = b"ababx".to_vec();
        assert!(replace_token_in_bytes(&mut buf, b"ab", b"Z", true));
        assert_eq!(buf, b"Zabx");

        let mut buf = b"ab_ab_x".to_vec();
        assert!(replace_token_in_bytes(&mut buf, b"ab", b"", false));
        assert_eq!(buf, b"__x");

        // Longer replacement (single, multiple, non-overlapping, stop_at_first).
        let mut buf = b"ab_x".to_vec();
        assert!(replace_token_in_bytes(&mut buf, b"ab", b"1234", false));
        assert_eq!(buf, b"1234_x");

        let mut buf = b"ababx".to_vec();
        assert!(replace_token_in_bytes(&mut buf, b"ab", b"123", false));
        assert_eq!(buf, b"123123x");

        let mut buf = b"ababx".to_vec();
        assert!(replace_token_in_bytes(&mut buf, b"ab", b"123", true));
        assert_eq!(buf, b"123abx");

        let mut buf = b"aaax".to_vec();
        assert!(replace_token_in_bytes(&mut buf, b"aa", b"b", false));
        assert_eq!(buf, b"bax");

        // Empty search token, identical token, and no match.
        let mut buf = b"abc".to_vec();
        assert!(!replace_token_in_bytes(&mut buf, b"", b"x", false));
        assert_eq!(buf, b"abc");

        let mut buf = b"ab_x".to_vec();
        assert!(!replace_token_in_bytes(&mut buf, b"ab", b"ab", false));
        assert_eq!(buf, b"ab_x");

        let mut buf = b"ac_ad_x".to_vec();
        assert!(!replace_token_in_bytes(&mut buf, b"ab", b"XY", false));
        assert_eq!(buf, b"ac_ad_x");

        // Match at the exact end is skipped, preserving the pre-existing
        // `i < bytes.len() - token_1.len()` boundary.
        let mut buf = b"ab".to_vec();
        assert!(!replace_token_in_bytes(&mut buf, b"ab", b"XY", false));
        assert_eq!(buf, b"ab");

        let mut buf = b"xxab".to_vec();
        assert!(!replace_token_in_bytes(&mut buf, b"ab", b"XY", false));
        assert_eq!(buf, b"xxab");

        let mut buf = b"abxab".to_vec();
        assert!(replace_token_in_bytes(&mut buf, b"ab", b"Y", false));
        assert_eq!(buf, b"Yxab");
    }
}
