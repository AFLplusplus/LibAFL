//! Mutator definitions for [`MultipartInput`]s. See [`crate::inputs::multi`] for details.

use core::{
    cmp::{Ordering, min},
    num::NonZero,
};

use libafl_bolts::{
    Error,
    rands::{Rand, fast_bound},
};

use crate::{
    corpus::{Corpus, CorpusId},
    impl_default_multipart,
    inputs::{HasMutatorBytes, Input, Keyed as _, ResizableMutator, multi::MultipartInput},
    mutators::{
        MutationResult, Mutator,
        mutations::{
            BitFlipMutator, ByteAddMutator, ByteDecMutator, ByteFlipMutator, ByteIncMutator,
            ByteInterestingMutator, ByteNegMutator, ByteRandMutator, BytesCopyMutator,
            BytesDeleteMutator, BytesExpandMutator, BytesInsertCopyMutator, BytesInsertMutator,
            BytesRandInsertMutator, BytesRandSetMutator, BytesSetMutator, BytesSwapMutator,
            CrossoverInsertMutator as BytesInputCrossoverInsertMutator,
            CrossoverReplaceMutator as BytesInputCrossoverReplaceMutator, DwordAddMutator,
            DwordInterestingMutator, QwordAddMutator, WordAddMutator, WordInterestingMutator,
            range_from_raw,
        },
        token_mutations::{I2SRandReplace, TokenInsert, TokenReplace},
    },
    random_corpus_id,
    state::{HasCorpus, HasMaxSize, HasRand},
};

/// Marker trait for if the default multipart input mutator implementation is appropriate.
///
/// You should implement this type for your mutator if you just want a random part of the input to
/// be selected and mutated. Use [`impl_default_multipart`] to implement this marker trait for many
/// at once.
pub trait DefaultMultipartMutator {}

impl<I, K, M, S> Mutator<MultipartInput<I, K>, S> for M
where
    M: DefaultMultipartMutator + Mutator<I, S>,
    S: HasRand,
{
    fn mutate(
        &mut self,
        state: &mut S,
        input: &mut MultipartInput<I, K>,
    ) -> Result<MutationResult, Error> {
        match NonZero::new(input.len()) {
            None => Ok(MutationResult::Skipped),
            Some(len) => {
                let idx = state.rand_mut().below(len);
                let (_key, part) = &mut input.parts_mut()[idx];
                self.mutate(state, part)
            }
        }
    }

    fn post_exec(&mut self, state: &mut S, new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        M::post_exec(self, state, new_corpus_id)
    }
}

mod macros {
    /// Implements the marker trait [`super::DefaultMultipartMutator`] for one to many types, e.g.:
    ///
    /// ```rs
    /// impl_default_multipart!(
    ///     // --- havoc ---
    ///     BitFlipMutator,
    ///     ByteAddMutator,
    ///     ByteDecMutator,
    ///     ByteFlipMutator,
    ///     ByteIncMutator,
    ///     ...
    /// );
    /// ```
    #[macro_export]
    macro_rules! impl_default_multipart {
        ($mutator: ty, $($mutators: ty),+$(,)?) => {
            impl $crate::mutators::multi::DefaultMultipartMutator for $mutator {}
            impl_default_multipart!($($mutators),+);
        };

        ($mutator: ty) => {
            impl $crate::mutators::multi::DefaultMultipartMutator for $mutator {}
        };
    }
}

impl_default_multipart!(
    // --- havoc ---
    BitFlipMutator,
    ByteAddMutator,
    ByteDecMutator,
    ByteFlipMutator,
    ByteIncMutator,
    ByteInterestingMutator,
    ByteNegMutator,
    ByteRandMutator,
    BytesCopyMutator,
    BytesDeleteMutator,
    BytesExpandMutator,
    BytesInsertCopyMutator,
    BytesInsertMutator,
    BytesRandInsertMutator,
    BytesRandSetMutator,
    BytesSetMutator,
    BytesSwapMutator,
    // crossover has a custom implementation below
    DwordAddMutator,
    DwordInterestingMutator,
    QwordAddMutator,
    WordAddMutator,
    WordInterestingMutator,
    // --- token ---
    TokenInsert,
    TokenReplace,
    // ---  i2s  ---
    I2SRandReplace,
);

fn multipart_crossover<const INSERT: bool, I, K, S>(
    state: &mut S,
    input: &mut MultipartInput<I, K>,
) -> Result<MutationResult, Error>
where
    S: HasCorpus<MultipartInput<I, K>> + HasMaxSize + HasRand,
    I: Input + ResizableMutator<u8> + HasMutatorBytes,
    K: Clone + PartialEq,
{
    let apply = |part: &mut I,
                 size: usize,
                 other_bytes: &[u8],
                 max_size: usize,
                 target_raw: u64,
                 range_raw: [u64; 2]|
     -> MutationResult {
        let Some(nz) = NonZero::new(size) else {
            return MutationResult::Skipped;
        };
        let target = fast_bound(target_raw, nz);
        let max_len = if INSERT {
            min(other_bytes.len(), max_size.saturating_sub(size))
        } else {
            min(other_bytes.len(), size - target)
        };
        let Some(max_len) = NonZero::new(max_len) else {
            return MutationResult::Skipped;
        };
        let range = range_from_raw(range_raw, other_bytes.len(), max_len);
        if INSERT {
            BytesInputCrossoverInsertMutator::crossover_insert(
                part,
                size,
                target,
                range,
                other_bytes,
            )
        } else {
            BytesInputCrossoverReplaceMutator::crossover_replace(part, target, range, other_bytes)
        }
    };

    // Slight modulo bias is acceptable; number of parts is small.
    let key_choice = state.rand_mut().next() as usize;
    let part_choice = state.rand_mut().next() as usize;
    let id = random_corpus_id!(state.corpus(), state.rand_mut());
    let max_size = state.max_size();

    if let Some(cur) = state.corpus().current()
        && id == *cur
    {
        let len = input.len();
        if len == 0 {
            return Ok(MutationResult::Skipped);
        }
        let choice = key_choice % len;
        let (key, part) = &input.parts()[choice];
        if part.mutator_bytes().len() < 2 {
            return Ok(MutationResult::Skipped);
        }
        let parts = input.with_key(key).count() - 1;
        if parts == 0 {
            return Ok(MutationResult::Skipped);
        }
        let Some((part_idx, size)) = input
            .with_key(key)
            .filter(|&(p, _)| p != choice)
            .nth(part_choice % parts)
            .map(|(id, part)| (id, part.mutator_bytes().len()))
        else {
            return Ok(MutationResult::Skipped);
        };
        let target_raw = state.rand_mut().next();
        let range_raw = [state.rand_mut().next(), state.rand_mut().next()];
        let [part, chosen] = match part_idx.cmp(&choice) {
            Ordering::Less => input.parts_at_indices_mut([part_idx, choice]),
            Ordering::Equal => unreachable!("choice should never equal the part idx!"),
            Ordering::Greater => {
                let [chosen, part] = input.parts_at_indices_mut([choice, part_idx]);
                [part, chosen]
            }
        };
        return Ok(apply(
            &mut part.1,
            size,
            chosen.1.mutator_bytes(),
            max_size,
            target_raw,
            range_raw,
        ));
    }

    // Draw before borrowing `other_testcase` so the corpus entry is borrowed only once.
    let target_raw = state.rand_mut().next();
    let range_raw = [state.rand_mut().next(), state.rand_mut().next()];
    let mut other_testcase = state.corpus().get(id)?.borrow_mut();
    let other = other_testcase.load_input(state.corpus())?;
    let other_len = other.len();
    if other_len == 0 {
        return Ok(MutationResult::Skipped);
    }

    let choice = key_choice % other_len;
    let (key, other_part) = &other.parts()[choice];
    let other_bytes = other_part.mutator_bytes();
    if other_bytes.len() < 2 {
        return Ok(MutationResult::Skipped);
    }

    let parts = input.with_key(key).count();
    if parts > 0 {
        let (_, part) = input.with_key_mut(key).nth(part_choice % parts).unwrap();
        let size = part.mutator_bytes().len();
        Ok(apply(
            part,
            size,
            other_bytes,
            max_size,
            target_raw,
            range_raw,
        ))
    } else {
        input.append_part(other.part_at_index(choice).unwrap().clone());
        Ok(MutationResult::Mutated)
    }
}

impl<I, K, S> Mutator<MultipartInput<I, K>, S> for BytesInputCrossoverInsertMutator
where
    S: HasCorpus<MultipartInput<I, K>> + HasMaxSize + HasRand,
    I: Input + ResizableMutator<u8> + HasMutatorBytes,
    K: Clone + PartialEq,
{
    fn mutate(
        &mut self,
        state: &mut S,
        input: &mut MultipartInput<I, K>,
    ) -> Result<MutationResult, Error> {
        multipart_crossover::<true, _, _, _>(state, input)
    }
    #[inline]
    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

impl<I, K, S> Mutator<MultipartInput<I, K>, S> for BytesInputCrossoverReplaceMutator
where
    S: HasCorpus<MultipartInput<I, K>> + HasMaxSize + HasRand,
    I: Input + ResizableMutator<u8> + HasMutatorBytes,
    K: Clone + PartialEq,
{
    fn mutate(
        &mut self,
        state: &mut S,
        input: &mut MultipartInput<I, K>,
    ) -> Result<MutationResult, Error> {
        multipart_crossover::<false, _, _, _>(state, input)
    }
    #[inline]
    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}
