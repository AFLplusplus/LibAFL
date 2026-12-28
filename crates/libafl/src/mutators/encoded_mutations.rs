//! Mutations for [`EncodedInput`]s
use alloc::borrow::Cow;
use core::{
    cmp::{max, min},
    num::NonZero,
};

use libafl_bolts::{
    rands::{Rand, fast_bound},
    tuples::{tuple_list, tuple_list_type},
};

use crate::{
    Error,
    corpus::Corpus,
    inputs::EncodedInput,
    mutators::{
        MutationResult, Mutator, Named,
        mutations::{ARITH_MAX, buffer_copy, buffer_self_copy, self_insert_copy},
    },
    nonzero, random_corpus_id_with_disabled,
    state::{HasCorpus, HasMaxSize, HasRand},
};

macro_rules! encoded_single_mutator_impl {
    ($doc:literal, $name:ident, |$rand:ident, $val:ident| $body:block) => {
        #[doc = $doc]
        #[derive(Debug, Default)]
        pub struct $name;

        impl<S: HasRand> Mutator<EncodedInput, S> for $name {
            fn mutate(
                &mut self,
                state: &mut S,
                input: &mut EncodedInput,
            ) -> Result<MutationResult, Error> {
                if input.codes().is_empty() {
                    Ok(MutationResult::Skipped)
                } else {
                    let $rand = state.rand_mut();
                    let $val = $rand.choose(input.codes_mut()).unwrap();
                    $body
                    Ok(MutationResult::Mutated)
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

        impl Named for $name {
            fn name(&self) -> &Cow<'static, str> {
                static NAME: Cow<'static, str> = Cow::Borrowed(stringify!($name));
                &NAME
            }
        }

        impl $name {
            #[doc = concat!("Creates a new [`", stringify!($name), "`].")]
            #[must_use]
            pub fn new() -> Self {
                Self
            }
        }
    };
}

encoded_single_mutator_impl!(
    "Set a code in the input as a random value",
    EncodedRandMutator,
    |rand, val| {
        *val = rand.next() as u32;
    }
);
encoded_single_mutator_impl!(
    "Increment a random code in the input",
    EncodedIncMutator,
    |_rand, val| {
        *val = val.wrapping_add(1);
    }
);
encoded_single_mutator_impl!(
    "Decrement a random code in the input",
    EncodedDecMutator,
    |_rand, val| {
        *val = val.wrapping_sub(1);
    }
);
encoded_single_mutator_impl!(
    "Adds or subtracts a random value up to `ARITH_MAX` to a random place in the codes [`alloc::vec::Vec`].",
    EncodedAddMutator,
    |rand, val| {
        let num = 1 + rand.below(nonzero!(ARITH_MAX)) as u32;
        *val = match rand.below(nonzero!(2)) {
            0 => val.wrapping_add(num),
            _ => val.wrapping_sub(num),
        };
    }
);

/// Codes delete mutation for encoded inputs
#[derive(Debug, Default)]
pub struct EncodedDeleteMutator;

impl<S: HasRand> Mutator<EncodedInput, S> for EncodedDeleteMutator {
    fn mutate(&mut self, state: &mut S, input: &mut EncodedInput) -> Result<MutationResult, Error> {
        let size = input.codes().len();
        if size <= 2 {
            return Ok(MutationResult::Skipped);
        }
        // # Safety
        // The size is larger than 1 here (checked just above)
        let off = state
            .rand_mut()
            .below(unsafe { NonZero::new_unchecked(size) });
        // # Safety
        // The size of the offset is below size, the value is never 0.
        let len = state
            .rand_mut()
            .below(unsafe { NonZero::new_unchecked(size - off) });
        if len == 0 {
            return Ok(MutationResult::Skipped);
        }
        input.codes_mut().drain(off..off + len);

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

impl Named for EncodedDeleteMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("EncodedDeleteMutator");
        &NAME
    }
}

impl EncodedDeleteMutator {
    /// Creates a new [`EncodedDeleteMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

/// Insert mutation for encoded inputs
#[derive(Debug, Default)]
pub struct EncodedInsertCopyMutator;

impl<S> Mutator<EncodedInput, S> for EncodedInsertCopyMutator
where
    S: HasRand + HasMaxSize,
{
    fn mutate(&mut self, state: &mut S, input: &mut EncodedInput) -> Result<MutationResult, Error> {
        let max_size = state.max_size();
        let size = input.codes().len();
        let Some(nz) = NonZero::new(size) else {
            return Ok(MutationResult::Skipped);
        };
        if size >= max_size {
            return Ok(MutationResult::Skipped);
        }

        // # Safety
        // `size + 1` is non-zero for any valid slice length.
        let off = state
            .rand_mut()
            .below(unsafe { NonZero::new_unchecked(size + 1) });
        let len = min(1 + state.rand_mut().below(nz), max_size - size);

        let from = NonZero::new(size - len).map_or(0, |bound| state.rand_mut().below(bound));

        input.codes_mut().resize(size + len, 0);
        self_insert_copy(input.codes_mut(), from, off, len, size);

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

impl Named for EncodedInsertCopyMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("EncodedInsertCopyMutator");
        &NAME
    }
}

impl EncodedInsertCopyMutator {
    /// Creates a new [`EncodedInsertCopyMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

/// Codes copy mutation for encoded inputs
#[derive(Debug, Default)]
pub struct EncodedCopyMutator;

impl<S: HasRand> Mutator<EncodedInput, S> for EncodedCopyMutator {
    fn mutate(&mut self, state: &mut S, input: &mut EncodedInput) -> Result<MutationResult, Error> {
        let size = input.codes().len();
        if size <= 1 {
            return Ok(MutationResult::Skipped);
        }

        // # Safety
        // it's larger than 1
        let from = state
            .rand_mut()
            .below(unsafe { NonZero::new_unchecked(size) });
        let to = state
            .rand_mut()
            .below(unsafe { NonZero::new_unchecked(size) });
        // # Safety
        // Both from and to are smaller than size, so size minus any of these can never be 0.
        let len = 1 + state
            .rand_mut()
            .below(unsafe { NonZero::new_unchecked(size - max(from, to)) });

        unsafe {
            buffer_self_copy(input.codes_mut(), from, to, len);
        }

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

impl Named for EncodedCopyMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("EncodedCopyMutator");
        &NAME
    }
}

impl EncodedCopyMutator {
    /// Creates a new [`EncodedCopyMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

/// Crossover insert mutation for encoded inputs
#[derive(Debug, Default)]
pub struct EncodedCrossoverInsertMutator;

impl<S> Mutator<EncodedInput, S> for EncodedCrossoverInsertMutator
where
    S: HasRand + HasCorpus<EncodedInput> + HasMaxSize,
{
    fn mutate(&mut self, state: &mut S, input: &mut EncodedInput) -> Result<MutationResult, Error> {
        let size = input.codes().len();
        let max_size = state.max_size();
        if size >= max_size {
            return Ok(MutationResult::Skipped);
        }

        let id = random_corpus_id_with_disabled!(state.corpus(), state.rand_mut());
        // We don't want to use the testcase we're already using for splicing
        if let Some(cur) = state.corpus().current()
            && id == *cur
        {
            return Ok(MutationResult::Skipped);
        }

        let Some(nz) = NonZero::new(size) else {
            return Ok(MutationResult::Skipped);
        };

        // Draw before borrowing `other_testcase` so it is borrowed only once.
        let from_raw = state.rand_mut().next();
        let to = state.rand_mut().below(nz);
        let len_raw = state.rand_mut().next();

        let mut other_testcase = state.corpus().get_from_all(id)?.borrow_mut();
        let other = other_testcase.load_input(state.corpus())?;
        let other_size = other.codes().len();
        if other_size < 2 {
            return Ok(MutationResult::Skipped);
        }

        // # Safety
        // `other_size >= 2` and `from < other_size`.
        let from = fast_bound(from_raw, unsafe { NonZero::new_unchecked(other_size) });
        let len = min(
            1 + fast_bound(len_raw, unsafe {
                NonZero::new_unchecked(other_size - from)
            }),
            max_size - size,
        );

        input.codes_mut().resize(size + len, 0);
        unsafe {
            buffer_self_copy(input.codes_mut(), to, to + len, size - to);
            buffer_copy(input.codes_mut(), other.codes(), from, to, len);
        }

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

impl Named for EncodedCrossoverInsertMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("EncodedCrossoverInsertMutator");
        &NAME
    }
}

impl EncodedCrossoverInsertMutator {
    /// Creates a new [`EncodedCrossoverInsertMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

/// Crossover replace mutation for encoded inputs
#[derive(Debug, Default)]
pub struct EncodedCrossoverReplaceMutator;

impl<S> Mutator<EncodedInput, S> for EncodedCrossoverReplaceMutator
where
    S: HasRand + HasCorpus<EncodedInput>,
{
    fn mutate(&mut self, state: &mut S, input: &mut EncodedInput) -> Result<MutationResult, Error> {
        let size = input.codes().len();
        if size < 2 {
            return Ok(MutationResult::Skipped);
        }

        let id = random_corpus_id_with_disabled!(state.corpus(), state.rand_mut());
        // We don't want to use the testcase we're already using for splicing
        if let Some(cur) = state.corpus().current()
            && id == *cur
        {
            return Ok(MutationResult::Skipped);
        }

        let other_size = {
            // new scope to make the borrow checker happy
            let mut other_testcase = state.corpus().get_from_all(id)?.borrow_mut();
            other_testcase.load_input(state.corpus())?.codes().len()
        };

        if other_size < 2 {
            return Ok(MutationResult::Skipped);
        }
        // # Safety
        // other_size >= 2
        let from = state
            .rand_mut()
            .below(unsafe { NonZero::new_unchecked(other_size) });

        // # Safety
        // size >= 2 (checked above), other_size > from
        let len = state
            .rand_mut()
            .below(unsafe { NonZero::new_unchecked(min(other_size - from, size)) });
        if len == 0 {
            return Ok(MutationResult::Skipped);
        }

        // # Safety
        // size is non-zero, len is below min(size, ...), so the subtraction will always be positive.
        let to = state
            .rand_mut()
            .below(unsafe { NonZero::new_unchecked(size - len) });

        let other_testcase = state.corpus().get_from_all(id)?.borrow_mut();
        // no need to load the input again, it'll already be present at this point.
        let other = other_testcase.input().as_ref().unwrap();

        unsafe {
            buffer_copy(input.codes_mut(), other.codes(), from, to, len);
        }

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

impl Named for EncodedCrossoverReplaceMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("EncodedCrossoverReplaceMutator");
        &NAME
    }
}

impl EncodedCrossoverReplaceMutator {
    /// Creates a new [`EncodedCrossoverReplaceMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

/// Get the mutations that compose the encoded mutator
#[must_use]
pub fn encoded_mutations() -> tuple_list_type!(
    EncodedRandMutator,
    EncodedIncMutator,
    EncodedDecMutator,
    EncodedAddMutator,
    EncodedDeleteMutator,
    EncodedInsertCopyMutator,
    EncodedCopyMutator,
    EncodedCrossoverInsertMutator,
    EncodedCrossoverReplaceMutator,
) {
    tuple_list!(
        EncodedRandMutator::new(),
        EncodedIncMutator::new(),
        EncodedDecMutator::new(),
        EncodedAddMutator::new(),
        EncodedDeleteMutator::new(),
        EncodedInsertCopyMutator::new(),
        EncodedCopyMutator::new(),
        EncodedCrossoverInsertMutator::new(),
        EncodedCrossoverReplaceMutator::new(),
    )
}

#[cfg(test)]
mod tests {
    use libafl_bolts::rands::Rand;

    use super::{EncodedCrossoverReplaceMutator, EncodedDeleteMutator};
    use crate::{
        corpus::{Corpus, InMemoryCorpus, Testcase},
        inputs::EncodedInput,
        mutators::{MutationResult, Mutator},
        state::{HasRand, StdState},
    };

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

    fn make_state(
        values: &'static [u64],
        other: Option<&[u32]>,
    ) -> StdState<InMemoryCorpus<EncodedInput>, EncodedInput, SeqRand, InMemoryCorpus<EncodedInput>>
    {
        let mut corpus = InMemoryCorpus::new();
        if let Some(codes) = other {
            corpus
                .add(Testcase::new(EncodedInput::from(codes)))
                .unwrap();
        }
        StdState::new(
            SeqRand::new(values),
            corpus,
            InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap()
    }

    #[test]
    fn encoded_crossover_replace_skips_empty_and_single_code() {
        let mut state = make_state(&[], Some(&[10, 20, 30]));
        let mut mutator = EncodedCrossoverReplaceMutator::new();

        let mut empty = EncodedInput::new(vec![]);
        assert_eq!(
            mutator.mutate(&mut state, &mut empty).unwrap(),
            MutationResult::Skipped
        );
        assert_eq!(empty.codes(), [] as [u32; 0]);

        let mut single = EncodedInput::new(vec![42]);
        assert_eq!(
            mutator.mutate(&mut state, &mut single).unwrap(),
            MutationResult::Skipped
        );
        assert_eq!(single.codes(), &[42]);
        assert_eq!(state.rand().pos, 0);
    }

    #[test]
    fn encoded_crossover_replace_skips_zero_len() {
        let mut mutator = EncodedCrossoverReplaceMutator::new();

        // id = 0, from = 0, len = 0 -> Skipped without sampling `to`.
        let mut state = make_state(&[0, 0, 0], Some(&[10, 20, 30]));
        let mut input = EncodedInput::new(vec![1, 2, 3]);
        assert_eq!(
            mutator.mutate(&mut state, &mut input).unwrap(),
            MutationResult::Skipped
        );
        assert_eq!(input.codes(), &[1, 2, 3]);
        assert_eq!(state.rand().pos, 3);

        // id = 0, from = other_size - 1 (2), len = below(1) = 0 -> Skipped.
        let mut state = make_state(&[0, u64::MAX, u64::MAX], Some(&[10, 20, 30]));
        assert_eq!(
            mutator.mutate(&mut state, &mut input).unwrap(),
            MutationResult::Skipped
        );
        assert_eq!(input.codes(), &[1, 2, 3]);
        assert_eq!(state.rand().pos, 3);

        // id = 0, from = 0, len = 2, to = 0 -> Mutated.
        let mut state = make_state(&[0, 0, u64::MAX, 0], Some(&[10, 20, 30]));
        assert_eq!(
            mutator.mutate(&mut state, &mut input).unwrap(),
            MutationResult::Mutated
        );
        assert_eq!(input.codes(), &[10, 20, 3]);
        assert_eq!(state.rand().pos, 4);
    }

    #[test]
    fn encoded_delete_skips_zero_len() {
        let mut mutator = EncodedDeleteMutator::new();

        // off = 0, len = 0 -> Skipped.
        let mut state = make_state(&[0, 0], None);
        let mut input = EncodedInput::new(vec![1, 2, 3]);
        assert_eq!(
            mutator.mutate(&mut state, &mut input).unwrap(),
            MutationResult::Skipped
        );
        assert_eq!(input.codes(), &[1, 2, 3]);
        assert_eq!(state.rand().pos, 2);

        // off = 0, len = 2 -> Mutated.
        let mut state = make_state(&[0, u64::MAX], None);
        assert_eq!(
            mutator.mutate(&mut state, &mut input).unwrap(),
            MutationResult::Mutated
        );
        assert_eq!(input.codes(), &[3]);
        assert_eq!(state.rand().pos, 2);
    }
}
