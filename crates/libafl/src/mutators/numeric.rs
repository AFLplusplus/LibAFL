//! Mutators for integer-style inputs

use alloc::borrow::Cow;
use core::marker::PhantomData;

use libafl_bolts::{
    Error, Named,
    rands::Rand,
    tuples::{Map as _, Merge},
};
use tuple_list::{tuple_list, tuple_list_type};
use tuple_list_ex::{map_tuple_list_type, merge_tuple_list_type};

use super::{MutationResult, Mutator, ToMappingMutator, ToStateAwareMappingMutator};
use crate::{
    corpus::Corpus,
    random_corpus_id_with_disabled,
    state::{HasCorpus, HasRand},
};

/// All mutators for integer-like inputs
pub type IntMutatorsType = tuple_list_type!(
    BitFlipMutator,
    NegateMutator,
    IncMutator,
    DecMutator,
    TwosComplementMutator,
    RandMutator,
    CrossoverMutator
);

/// Mutators for integer-like inputs that implement some form of crossover
pub type IntMutatorsCrossoverType = tuple_list_type!(CrossoverMutator);

/// Mapped mutators for integer-like inputs that implement some form of crossover.
pub type MappedIntMutatorsCrossoverType<F, I> = tuple_list_type!(MappedCrossoverMutator<F, I>);

/// Mutators for integer-like inputs without crossover mutations
pub type IntMutatorsNoCrossoverType = tuple_list_type!(
    BitFlipMutator,
    NegateMutator,
    IncMutator,
    DecMutator,
    TwosComplementMutator,
    RandMutator,
);

/// Mutators for integer-like inputs without crossover mutations
#[must_use]
pub fn int_mutators_no_crossover() -> IntMutatorsNoCrossoverType {
    tuple_list!(
        BitFlipMutator,
        NegateMutator,
        IncMutator,
        DecMutator,
        TwosComplementMutator,
        RandMutator,
    )
}

/// Mutators for integer-like inputs that implement some form of crossover
#[must_use]
pub fn int_mutators_crossover() -> IntMutatorsCrossoverType {
    tuple_list!(CrossoverMutator)
}

/// Mutators for integer-like inputs that implement some form of crossover with a mapper to extract the crossed over information.
#[must_use]
pub fn mapped_int_mutators_crossover<F, I>(
    input_mapper: F,
) -> MappedIntMutatorsCrossoverType<F, I> {
    tuple_list!(MappedCrossoverMutator::new(input_mapper))
}

/// Mutators for integer-like inputs
///
/// Modelled after the applicable mutators from [`super::havoc_mutations::havoc_mutations`]
#[must_use]
pub fn int_mutators() -> IntMutatorsType {
    int_mutators_no_crossover().merge(int_mutators_crossover())
}

/// Mapped mutators for integer-like inputs
pub type MappedIntMutatorsType<F1, F2, I> = map_tuple_list_type!(
    merge_tuple_list_type!(IntMutatorsNoCrossoverType, MappedIntMutatorsCrossoverType<F2, I>),
    ToMappingMutator<F1>
);

/// State-aware Mapped mutators for integer-like inputs
pub type StateAwareMappedIntMutatorsType<F1, F2, I> = map_tuple_list_type!(
    merge_tuple_list_type!(IntMutatorsNoCrossoverType, MappedIntMutatorsCrossoverType<F2, I>),
    ToStateAwareMappingMutator<F1>
);

/// Mapped mutators for integer-like inputs
///
/// Modelled after the applicable mutators from [`super::havoc_mutations::havoc_mutations`]
pub fn mapped_int_mutators<F1, F2, IO, II>(
    current_input_mapper: F1,
    input_from_corpus_mapper: F2,
) -> MappedIntMutatorsType<F1, F2, IO>
where
    F1: Clone + FnMut(&mut IO) -> &mut II,
{
    int_mutators_no_crossover()
        .merge(mapped_int_mutators_crossover(input_from_corpus_mapper))
        .map(ToMappingMutator::new(current_input_mapper))
}

/// State-awareMapped mutators for integer-like inputs
///
/// Modelled after the applicable mutators from [`super::havoc_mutations::havoc_mutations`]
pub fn state_aware_mapped_int_mutators<'a, F1, F2, IO, II, S>(
    current_input_mapper: F1,
    input_from_corpus_mapper: F2,
) -> StateAwareMappedIntMutatorsType<F1, F2, IO>
where
    F1: Clone + FnMut(&'a mut IO, &'a mut S) -> (Option<&'a mut II>, &'a mut S),
    IO: 'a,
    II: 'a,
    S: 'a,
{
    int_mutators_no_crossover()
        .merge(mapped_int_mutators_crossover(input_from_corpus_mapper))
        .map(ToStateAwareMappingMutator::new(current_input_mapper))
}

/// Functionality required for Numeric Mutators (see [`int_mutators`])
pub trait Numeric {
    /// Flip all bits of the number.
    fn flip_all_bits(&mut self);

    /// Flip the bit at the specified offset.
    ///
    /// # Safety
    ///
    /// Panics if the `offset` is out of bounds for the type
    fn flip_bit_at(&mut self, offset: usize);

    /// Increment the number by one, wrapping around on overflow.
    fn wrapping_inc(&mut self);

    /// Decrement the number by one, wrapping around on underflow.
    fn wrapping_dec(&mut self);

    /// Compute the two's complement of the number.
    fn twos_complement(&mut self);

    /// Randomizes the value using the provided random number generator.
    fn randomize<R: Rand>(&mut self, rand: &mut R);

    /// Returns the number of bits in the type.
    fn bits(&self) -> usize;
}

macro_rules! impl_numeric {
    (|$rand:ident| { $($t:ty => $rand_expr:expr),+ $(,)? }) => ($(
        impl Numeric for $t {
            #[inline]
            fn flip_all_bits(&mut self) {
                *self = !*self;
            }

            #[inline]
            fn flip_bit_at(&mut self, offset: usize) {
                *self ^= 1 << offset;
            }

            #[inline]
            fn wrapping_inc(&mut self) {
                *self = self.wrapping_add(1);
            }

            #[inline]
            fn wrapping_dec(&mut self) {
                *self = self.wrapping_sub(1);
            }

            #[inline]
            fn twos_complement(&mut self) {
                *self = self.wrapping_neg();
            }

            #[inline]
            fn randomize<R: Rand>(&mut self, $rand: &mut R) {
                *self = $rand_expr;
            }

            #[inline]
            fn bits(&self) -> usize {
                <$t>::BITS as usize
            }
        }
    )+)
}

impl_numeric!(|rand| {
    u8 => rand.next() as u8,
    u16 => rand.next() as u16,
    u32 => rand.next() as u32,
    u64 => rand.next(),
    usize => rand.next() as usize,
    i8 => (rand.next() as u8).cast_signed(),
    i16 => (rand.next() as u16).cast_signed(),
    i32 => (rand.next() as u32).cast_signed(),
    i64 => rand.next().cast_signed(),
    isize => (rand.next() as usize).cast_signed(),
    u128 => (u128::from(rand.next()) << 64) | u128::from(rand.next()),
    i128 => ((u128::from(rand.next()) << 64) | u128::from(rand.next())).cast_signed(),
});

impl<I: Numeric> Numeric for &mut I {
    fn flip_all_bits(&mut self) {
        (*self).flip_all_bits();
    }

    fn flip_bit_at(&mut self, offset: usize) {
        (*self).flip_bit_at(offset);
    }

    fn wrapping_inc(&mut self) {
        (*self).wrapping_inc();
    }

    fn wrapping_dec(&mut self) {
        (*self).wrapping_dec();
    }

    fn twos_complement(&mut self) {
        (*self).twos_complement();
    }

    fn randomize<R: Rand>(&mut self, rand: &mut R) {
        (*self).randomize(rand);
    }

    fn bits(&self) -> usize {
        (**self).bits()
    }
}

macro_rules! impl_numeric_mutator {
    ($doc:literal, $struct_name:ident, $display_name:literal, [$($s_bound:path)*], |$state:ident, $input:ident| $body:block) => {
        #[doc = $doc]
        #[derive(Debug)]
        pub struct $struct_name;

        impl<I, S> Mutator<I, S> for $struct_name
        where
            $(S: $s_bound,)*
            I: Numeric,
        {
            fn mutate(&mut self, $state: &mut S, $input: &mut I) -> Result<MutationResult, Error> {
                $body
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

        impl Named for $struct_name {
            fn name(&self) -> &Cow<'static, str> {
                &Cow::Borrowed($display_name)
            }
        }
    };
}

impl_numeric_mutator!(
    "Bitflip mutation for integer-like inputs",
    BitFlipMutator,
    "BitFlipMutator",
    [HasRand],
    |state, input| {
        let offset = state.rand_mut().choose(0..input.bits()).unwrap();
        input.flip_bit_at(offset);
    }
);
impl_numeric_mutator!(
    "Negate mutation for integer-like inputs, i.e. flip all bits",
    NegateMutator,
    "ByteFlipMutator",
    [],
    |_state, input| {
        input.flip_all_bits();
    }
);
impl_numeric_mutator!(
    "Increment mutation for integer-like inputs. Wraps on overflows.",
    IncMutator,
    "IncMutator",
    [],
    |_state, input| {
        input.wrapping_inc();
    }
);
impl_numeric_mutator!(
    "Decrement mutation for integer-like inputs. Wraps on underflow.",
    DecMutator,
    "DecMutator",
    [],
    |_state, input| {
        input.wrapping_dec();
    }
);
impl_numeric_mutator!(
    "Two's complement mutation for integer-like inputs",
    TwosComplementMutator,
    "NegMutator",
    [],
    |_state, input| {
        input.twos_complement();
    }
);
impl_numeric_mutator!(
    "Randomize mutation for integer-like inputs",
    RandMutator,
    "RandMutator",
    [HasRand],
    |state, input| {
        input.randomize(state.rand_mut());
    }
);

/// Crossover mutation for integer-like inputs
#[derive(Debug)]
pub struct CrossoverMutator;

impl<I, S> Mutator<I, S> for CrossoverMutator
where
    S: HasRand + HasCorpus<I>,
    I: Copy,
{
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        let id = random_corpus_id_with_disabled!(state.corpus(), state.rand_mut());

        if state.corpus().current().is_some_and(|cur| cur == id) {
            return Ok(MutationResult::Skipped);
        }

        let mut other_testcase = state.corpus().get_from_all(id)?.borrow_mut();
        *input = *other_testcase.load_input(state.corpus())?;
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

impl Named for CrossoverMutator {
    fn name(&self) -> &Cow<'static, str> {
        &Cow::Borrowed("CrossoverMutator")
    }
}
/// Crossover mutation for integer-like inputs with custom state extraction function
#[derive(Debug)]
pub struct MappedCrossoverMutator<F, I> {
    input_mapper: F,
    phantom: PhantomData<I>,
}

impl<F, I> MappedCrossoverMutator<F, I> {
    /// Create a new [`MappedCrossoverMutator`]
    pub fn new(input_mapper: F) -> Self {
        Self {
            input_mapper,
            phantom: PhantomData,
        }
    }
}

impl<I, O, S, F> Mutator<O, S> for MappedCrossoverMutator<F, I>
where
    S: HasRand + HasCorpus<I>,
    for<'b> F: Fn(&'b I) -> &'b O,
    O: Clone,
{
    fn mutate(&mut self, state: &mut S, input: &mut O) -> Result<MutationResult, Error> {
        let id = random_corpus_id_with_disabled!(state.corpus(), state.rand_mut());

        if state.corpus().current().is_some_and(|cur| cur == id) {
            return Ok(MutationResult::Skipped);
        }

        let mut other_testcase = state.corpus().get_from_all(id)?.borrow_mut();
        let other_input = other_testcase.load_input(state.corpus())?;
        *input = (self.input_mapper)(other_input).clone();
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

impl<F, I> Named for MappedCrossoverMutator<F, I> {
    fn name(&self) -> &Cow<'static, str> {
        &Cow::Borrowed("MappedCrossoverMutator")
    }
}

#[cfg(test)]
mod tests {

    use libafl_bolts::{
        rands::{Rand, StdRand, XkcdRand},
        tuples::IntoVec as _,
    };
    use serde::{Deserialize, Serialize};

    use super::{BitFlipMutator, Mutator, Numeric, int_mutators};
    use crate::{
        corpus::{Corpus as _, InMemoryCorpus, Testcase},
        inputs::value::{I16Input, U32Input},
        mutators::MutationResult,
        state::StdState,
    };

    #[test]
    fn test_numeric_bits() {
        assert_eq!(0_u8.bits(), 8);
        assert_eq!(0_u16.bits(), 16);
        assert_eq!(0_u32.bits(), 32);
        assert_eq!(0_u64.bits(), 64);
        assert_eq!(0_u128.bits(), 128);
        assert_eq!(0_i8.bits(), 8);
        assert_eq!(0_i16.bits(), 16);
        assert_eq!(0_i32.bits(), 32);
        assert_eq!(0_i64.bits(), 64);
        assert_eq!(0_i128.bits(), 128);
    }

    #[test]
    fn test_bit_flip_mutator_upper_bits() {
        let mut corpus = InMemoryCorpus::new();
        corpus.add(Testcase::new(U32Input::new(0_u32))).unwrap();
        let mut state = StdState::new(
            StdRand::with_seed(0),
            corpus,
            InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap();

        let mut mutator = BitFlipMutator;
        let mut flipped_above_byte = false;

        for _ in 0..100 {
            let mut input = U32Input::new(0_u32);
            mutator.mutate(&mut state, &mut input).unwrap();
            if input.into_inner() >= 16 {
                flipped_above_byte = true;
                break;
            }
        }

        assert!(
            flipped_above_byte,
            "BitFlipMutator never flipped a bit >= 4, check upper bound"
        );
    }

    #[test]
    fn randomized() {
        const RAND_NUM: u64 = 0xAAAAAAAAAAAAAAAA; // 0b10101010..
        #[derive(Serialize, Deserialize, Debug)]
        struct FixedRand;
        impl Rand for FixedRand {
            fn set_seed(&mut self, _seed: u64) {}
            fn next(&mut self) -> u64 {
                RAND_NUM
            }
        }

        let rand = &mut FixedRand;

        let mut i = 0_u8;
        Numeric::randomize(&mut i, rand);
        assert_eq!(0xAA, i);

        let mut i = 0_u128;
        Numeric::randomize(&mut i, rand);
        assert_eq!(((u128::from(RAND_NUM) << 64) | u128::from(RAND_NUM)), i);

        let mut i = 0_i16;
        Numeric::randomize(&mut i, rand);
        assert_eq!(-0b101010101010110, i); // two's complement
    }

    #[test]
    fn all_mutate_owned() {
        let mut corpus = InMemoryCorpus::new();
        corpus.add(Testcase::new(42_i16.into())).unwrap();
        let mut state = StdState::new(
            XkcdRand::new(),
            corpus,
            InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap();

        let mutators = int_mutators().into_vec();

        for mut m in mutators {
            let mut input: I16Input = 1_i16.into();
            assert_eq!(
                MutationResult::Mutated,
                m.mutate(&mut state, &mut input).unwrap(),
                "Errored with {}",
                m.name()
            );
            assert_ne!(1, input.into_inner(), "Errored with {}", m.name());
        }
    }
}
