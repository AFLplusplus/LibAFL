//! An extension to the `ScheduledMutator` which schedules multiple mutations internally.
//!
//! Instead of a random mutator for a random amount of iterations, we can run
//! a specific mutator for a specified amount of iterations

use alloc::{borrow::Cow, vec::Vec};
use core::{fmt::Debug, num::NonZero};

use libafl_bolts::{
    Named, impl_serdeany, math::calculate_cumulative_distribution_in_place, rands::Rand,
    tuples::NamedTuple,
};
use serde::{Deserialize, Serialize};

pub use crate::mutators::{mutations::*, token_mutations::*};
use crate::{
    Error, HasMetadata,
    mutators::{
        ComposedByMutations, MutationId, MutationResult, Mutator, MutatorsTuple, ScheduledMutator,
    },
    state::HasRand,
};

/// Metadata in the state, that controls the behavior of the [`TuneableScheduledMutator`] at runtime
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[cfg_attr(
    any(not(feature = "serdeany_autoreg"), miri),
    expect(clippy::unsafe_derive_deserialize)
)] // for SerdeAny
pub struct TuneableScheduledMutatorMetadata {
    /// The offsets of mutators to run, in order. Clear to fall back to random,
    /// or use `mutation_probabilities`
    pub mutation_ids: Vec<MutationId>,
    /// The next index to read from in the `next` vec
    pub next_id: MutationId,
    /// The cumulative probability distribution for each mutation.
    /// Will not be used when `mutation_ids` are set.
    /// Clear to fall back to random.
    pub mutation_probabilities_cumulative: Vec<f32>,
    /// The count of mutations to stack.
    /// If `mutation_ids` is of length `10`, and this number is `20`,
    /// the mutations will be iterated through twice.
    pub iters: Option<u64>,
    /// The probability of each number of mutations to stack.
    pub iter_probabilities_pow_cumulative: Vec<f32>,
}

impl_serdeany!(TuneableScheduledMutatorMetadata);

impl Default for TuneableScheduledMutatorMetadata {
    fn default() -> Self {
        Self {
            mutation_ids: Vec::default(),
            next_id: 0.into(),
            mutation_probabilities_cumulative: Vec::default(),
            iters: None,
            iter_probabilities_pow_cumulative: Vec::default(),
        }
    }
}

impl TuneableScheduledMutatorMetadata {
    /// Gets the stored metadata, used to alter the [`TuneableScheduledMutator`] behavior
    pub fn get<S: HasMetadata>(state: &S) -> Result<&Self, Error> {
        state
            .metadata_map()
            .get::<Self>()
            .ok_or_else(|| Error::illegal_state("TuneableScheduledMutator not in use"))
    }

    /// Gets the stored metadata, used to alter the [`TuneableScheduledMutator`] behavior, mut
    pub fn get_mut<S: HasMetadata>(state: &mut S) -> Result<&mut Self, Error> {
        state
            .metadata_map_mut()
            .get_mut::<Self>()
            .ok_or_else(|| Error::illegal_state("TuneableScheduledMutator not in use"))
    }
}

/// A [`Mutator`] that schedules one of the embedded mutations on each call.
/// The index of the next mutation can be set.
#[derive(Debug)]
pub struct TuneableScheduledMutator<MT> {
    name: Cow<'static, str>,
    mutations: MT,
    max_stack_pow: usize,
}

impl<I, MT, S> Mutator<I, S> for TuneableScheduledMutator<MT>
where
    MT: MutatorsTuple<I, S>,
    S: HasRand + HasMetadata,
{
    #[inline]
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        self.scheduled_mutate(state, input)
    }
    #[inline]
    fn post_exec(
        &mut self,
        state: &mut S,
        new_corpus_id: Option<crate::corpus::CorpusId>,
    ) -> Result<(), Error> {
        self.mutations.post_exec_all(state, new_corpus_id)
    }
}

impl<MT> ComposedByMutations for TuneableScheduledMutator<MT> {
    type Mutations = MT;
    /// Get the mutations
    #[inline]
    fn mutations(&self) -> &MT {
        &self.mutations
    }

    // Get the mutations (mutable)
    #[inline]
    fn mutations_mut(&mut self) -> &mut MT {
        &mut self.mutations
    }
}

impl<MT> Named for TuneableScheduledMutator<MT> {
    fn name(&self) -> &Cow<'static, str> {
        &self.name
    }
}

#[inline]
fn sample_cumulative(cumulative: &[f32], coin: f32) -> usize {
    const LINEAR_SCAN_MAX_LEN: usize = 64;
    let last = *cumulative.last().expect("empty cumulative distribution");
    // Clamp to at least the smallest positive subnormal so `p > 0.0` folds into one comparison.
    let coin = coin.min(last).max(f32::from_bits(1));
    if cumulative.len() <= LINEAR_SCAN_MAX_LEN {
        cumulative
            .iter()
            .position(|&p| p >= coin)
            .unwrap_or(cumulative.len() - 1)
    } else {
        cumulative
            .partition_point(|&p| p < coin)
            .min(cumulative.len() - 1)
    }
}

impl<I, MT, S> ScheduledMutator<I, S> for TuneableScheduledMutator<MT>
where
    MT: MutatorsTuple<I, S>,
    S: HasRand + HasMetadata,
{
    /// Compute the number of iterations used to apply stacked mutations
    fn iterations(&self, state: &mut S, _: &I) -> u64 {
        let metadata = TuneableScheduledMutatorMetadata::get(state).unwrap();

        if metadata.iter_probabilities_pow_cumulative.is_empty() {
            if let Some(iters) = metadata.iters {
                iters
            } else {
                // fall back to random
                1 << (1 + state.rand_mut().below_or_zero(self.max_stack_pow))
            }
        } else {
            let coin = state.rand_mut().next_float() as f32;
            let metadata = TuneableScheduledMutatorMetadata::get(state).unwrap();
            let power = sample_cumulative(&metadata.iter_probabilities_pow_cumulative, coin);
            1 << (1 + power)
        }
    }

    /// Get the next mutation to apply
    fn schedule(&self, state: &mut S, _: &I) -> MutationId {
        // Assumption: we can not reach this code path without previously adding this metadatum.
        let metadata = TuneableScheduledMutatorMetadata::get_mut(state).unwrap();

        if !metadata.mutation_ids.is_empty() {
            // using pre-set ids.
            let ret = metadata.mutation_ids[metadata.next_id.0];
            metadata.next_id.0 += 1_usize;
            if metadata.next_id.0 >= metadata.mutation_ids.len() {
                metadata.next_id = 0.into();
            }
            debug_assert!(
                self.mutations.len() > ret.0,
                "TuneableScheduler: next vec may not contain id larger than number of mutations!"
            );
            return ret;
        }

        if !metadata.mutation_probabilities_cumulative.is_empty() {
            let coin = state.rand_mut().next_float() as f32;
            let metadata = TuneableScheduledMutatorMetadata::get(state).unwrap();
            debug_assert_eq!(
                self.mutations.len(),
                metadata.mutation_probabilities_cumulative.len(),
                "TuneableScheduler: mutation probabilities do not match with number of mutations"
            );
            return sample_cumulative(&metadata.mutation_probabilities_cumulative, coin).into();
        }

        // fall back to random if no entries in either vec, the scheduling is not tuned.
        state
            .rand_mut()
            .below(NonZero::new(self.mutations.len()).expect("No mutations provided!"))
            .into()
    }
}

impl<MT> TuneableScheduledMutator<MT> {
    /// Create a new [`TuneableScheduledMutator`] instance specifying mutations
    pub fn new<S>(state: &mut S, mutations: MT) -> Self
    where
        MT: NamedTuple,
        S: HasRand + HasMetadata,
    {
        let _ = state.metadata_or_insert_with(TuneableScheduledMutatorMetadata::default);
        TuneableScheduledMutator {
            name: Cow::from(format!("TuneableMutator[{}]", mutations.names().join(", "))),
            mutations,
            max_stack_pow: 7,
        }
    }
}

impl<MT> TuneableScheduledMutator<MT> {
    /// Sets the next iterations count, i.e., how many times to mutate the input
    ///
    /// Using `set_mutation_ids_and_iter` to set multiple values at the same time
    /// will be faster than setting them individually
    /// as it internally only needs a single metadata lookup
    pub fn set_iters<S>(&self, state: &mut S, iters: u64)
    where
        S: HasMetadata,
    {
        let metadata = TuneableScheduledMutatorMetadata::get_mut(state).unwrap();

        metadata.iters = Some(iters);
        metadata.iter_probabilities_pow_cumulative.clear();
    }

    /// Sets the probability of next iteration counts,
    /// i.e., how many times the mutation is likely to get mutated.
    ///
    /// So, setting the `iter_probabilities` to `vec![0.1, 0.7, 0.2]`
    /// would apply 2^1 mutation with the likelihood of 10%, 2^2 mutations with the
    /// a probability of 70% (0.7), and 2^3 mutations with the likelihood of 20%.
    /// These will be applied for each call of this `mutate` function.
    ///
    /// Setting this function will unset everything previously set in `set_iters`.
    pub fn set_iter_probabilities_pow<S>(
        &self,
        state: &mut S,
        mut iter_probabilities_pow: Vec<f32>,
    ) -> Result<(), Error>
    where
        S: HasMetadata,
    {
        if iter_probabilities_pow.len() >= 32 {
            return Err(Error::illegal_argument(
                "Cannot stack more than 2^32 mutations",
            ));
        }
        let metadata = TuneableScheduledMutatorMetadata::get_mut(state).unwrap();
        metadata.iters = None;

        // we precalculate the cumulative probability to be faster when sampling later.
        calculate_cumulative_distribution_in_place(&mut iter_probabilities_pow)?;
        metadata.iter_probabilities_pow_cumulative = iter_probabilities_pow;

        Ok(())
    }

    /// Gets the set amount of iterations
    pub fn get_iters<S>(&self, state: &S) -> Option<u64>
    where
        S: HasMetadata,
    {
        let metadata = TuneableScheduledMutatorMetadata::get(state).unwrap();
        metadata.iters
    }

    /// Sets the mutation ids
    pub fn set_mutation_ids<S>(&self, state: &mut S, mutations: Vec<MutationId>)
    where
        S: HasMetadata,
    {
        let metadata = TuneableScheduledMutatorMetadata::get_mut(state).unwrap();
        metadata.mutation_ids = mutations;
        metadata.next_id = 0.into();
    }

    /// Sets the mutation probabilities.
    /// The `Vec` contains a probability per [`MutationId`]: between 0 and 1, and they have to add
    /// up to 1.
    /// Setting the probabilities will remove the value set through `set_mutation_ids`.
    pub fn set_mutation_probabilities<S>(
        &self,
        state: &mut S,
        mut mutation_probabilities: Vec<f32>,
    ) -> Result<(), Error>
    where
        S: HasMetadata,
    {
        let metadata = TuneableScheduledMutatorMetadata::get_mut(state).unwrap();
        metadata.mutation_ids.clear();
        metadata.next_id = 0.into();

        // we precalculate the cumulative probability to be faster when sampling later.
        calculate_cumulative_distribution_in_place(&mut mutation_probabilities)?;
        metadata.mutation_probabilities_cumulative = mutation_probabilities;
        Ok(())
    }

    /// mutation ids and iterations
    pub fn set_mutation_ids_and_iters<S>(
        &self,
        state: &mut S,
        mutations: Vec<MutationId>,
        iters: u64,
    ) where
        S: HasMetadata,
    {
        let metadata = TuneableScheduledMutatorMetadata::get_mut(state).unwrap();
        metadata.mutation_ids = mutations;
        metadata.next_id = 0.into();
        metadata.iters = Some(iters);
    }

    /// Appends a mutation id to the end of the mutations
    pub fn push_mutation_id<S>(state: &mut S, mutation_id: MutationId)
    where
        S: HasMetadata,
    {
        let metadata = TuneableScheduledMutatorMetadata::get_mut(state).unwrap();
        metadata.mutation_ids.push(mutation_id);
    }

    /// Resets this to a randomic mutational stage
    pub fn reset<S>(self, state: &mut S)
    where
        S: HasMetadata,
    {
        let metadata = state
            .metadata_map_mut()
            .get_mut::<TuneableScheduledMutatorMetadata>()
            .unwrap();
        metadata.mutation_ids.clear();
        metadata.next_id = 0.into();
        metadata.iters = None;
        metadata.mutation_probabilities_cumulative.clear();
        metadata.iter_probabilities_pow_cumulative.clear();
    }
}

#[cfg(test)]
mod test {
    use libafl_bolts::tuples::tuple_list;

    use super::{
        BitFlipMutator, ByteDecMutator, TuneableScheduledMutator, TuneableScheduledMutatorMetadata,
    };
    use crate::{
        inputs::BytesInput,
        mutators::{ByteRandMutator, ScheduledMutator},
        state::NopState,
    };

    #[test]
    fn test_tuning() {
        // # Safety
        // No concurrency per testcase
        #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
        unsafe {
            TuneableScheduledMutatorMetadata::register();
        }

        let mut state: NopState<BytesInput> = NopState::new();
        let mutators = tuple_list!(
            BitFlipMutator::new(),
            ByteDecMutator::new(),
            ByteRandMutator::new()
        );
        let tuneable = TuneableScheduledMutator::new(&mut state, mutators);
        let input = BytesInput::new(vec![42]);
        let metadata = TuneableScheduledMutatorMetadata::get_mut(&mut state).unwrap();
        metadata.mutation_ids.push(1.into());
        metadata.mutation_ids.push(2.into());
        assert_eq!(tuneable.schedule(&mut state, &input), 1.into());
        assert_eq!(tuneable.schedule(&mut state, &input), 2.into());
        assert_eq!(tuneable.schedule(&mut state, &input), 1.into());
    }

    #[test]
    fn test_mutation_distribution() {
        // # Safety
        // No concurrency per testcase
        #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
        unsafe {
            TuneableScheduledMutatorMetadata::register();
        }

        let mut state: NopState<BytesInput> = NopState::new();
        let mutators = tuple_list!(
            BitFlipMutator::new(),
            ByteDecMutator::new(),
            ByteRandMutator::new()
        );
        let tuneable = TuneableScheduledMutator::new(&mut state, mutators);
        let input = BytesInput::new(vec![42]);

        // Basic tests over the probability distribution.
        assert!(
            tuneable
                .set_mutation_probabilities(&mut state, vec![0.0])
                .is_err()
        );
        assert!(
            tuneable
                .set_mutation_probabilities(&mut state, vec![1.0; 3])
                .is_err()
        );
        assert!(
            tuneable
                .set_mutation_probabilities(&mut state, vec![-1.0, 1.0, 1.0])
                .is_err()
        );
        assert!(
            tuneable
                .set_mutation_probabilities(&mut state, vec![])
                .is_err()
        );

        assert!(
            tuneable
                .set_mutation_probabilities(&mut state, vec![0.0, 0.0, 1.0])
                .is_ok()
        );
        assert_eq!(tuneable.schedule(&mut state, &input), 2.into());
        assert!(
            tuneable
                .set_mutation_probabilities(&mut state, vec![0.0, 1.0, 0.0])
                .is_ok()
        );
        assert_eq!(tuneable.schedule(&mut state, &input), 1.into());
        assert!(
            tuneable
                .set_mutation_probabilities(&mut state, vec![1.0, 0.0, 0.0])
                .is_ok()
        );
        assert_eq!(tuneable.schedule(&mut state, &input), 0.into());

        // We should not choose a mutation with p=0.
        assert!(
            tuneable
                .set_mutation_probabilities(&mut state, vec![0.5, 0.0, 0.5])
                .is_ok()
        );
        assert_ne!(tuneable.schedule(&mut state, &input), 1.into());

        // Boundary coins (0.0 and 1.0) must never pick a zero-probability bucket or panic.
        assert_eq!(super::sample_cumulative(&[0.0, 0.0, 1.0], 0.0), 2);
        assert_eq!(super::sample_cumulative(&[0.0, 0.0, 1.0], 1.0), 2);
        assert_eq!(super::sample_cumulative(&[1.0, 1.0, 1.0], 0.0), 0);
        assert_eq!(super::sample_cumulative(&[1.0, 1.0, 1.0], 1.0), 0);
        assert_eq!(super::sample_cumulative(&[0.5, 0.5, 1.0], 0.5), 0);
        assert_eq!(super::sample_cumulative(&[0.5, 0.5, 1.0], 0.5001), 2);
        assert_eq!(super::sample_cumulative(&[0.3, 0.9999], 1.0), 1);

        // Trailing zero-probability buckets must never be chosen, including for user-supplied CDFs
        // whose final plateau is slightly below 1.0, as well as negative or NaN coins.
        assert_eq!(super::sample_cumulative(&[0.3, 0.9999, 0.9999], 1.0), 1);
        assert_eq!(
            super::sample_cumulative(&[0.3, 0.9999, 0.9999], f32::INFINITY),
            1
        );
        assert_eq!(
            super::sample_cumulative(&[0.3, 0.9999, 0.9999], f32::NAN),
            1
        );
        assert_eq!(super::sample_cumulative(&[0.3, 0.9999, 0.9999], -0.5), 0);
        assert_eq!(super::sample_cumulative(&[0.0, 1.0, 1.0], 0.0), 1);
        assert_eq!(super::sample_cumulative(&[0.0, 1.0, 1.0], -0.5), 1);
        assert_eq!(super::sample_cumulative(&[0.0, 1.0, 1.0], 1.0), 1);
        assert_eq!(super::sample_cumulative(&[0.0, 1.0, 1.0], f32::NAN), 1);
        assert_eq!(super::sample_cumulative(&[-0.1, 0.5, 1.0], -1.0), 1);
        for coin in [0.0, 1.0, -1.0, f32::NAN] {
            assert_eq!(super::sample_cumulative(&[1.0], coin), 0);
        }
        assert!(super::sample_cumulative(&[0.3, 0.9999, f32::NAN], 1.0) < 3);
        assert!(super::sample_cumulative(&[0.3, 0.9999, f32::NAN], f32::NAN) < 3);
        assert_eq!(super::sample_cumulative(&[0.0, 0.0, 0.0], 0.5), 2);
        assert_eq!(
            super::sample_cumulative(&[-0.0, 0.0, f32::from_bits(1), 1.0], -0.0),
            2
        );
        assert_eq!(
            super::sample_cumulative(&[-0.0, 0.0, f32::from_bits(1), 1.0], 0.0),
            2
        );

        // Cover both the linear-scan boundary (64) and the `partition_point` fallback (> 64).
        for len in [64usize, 65, 100] {
            let mut large = vec![0.0_f32; len];
            assert_eq!(super::sample_cumulative(&large, 0.0), len - 1);
            assert_eq!(super::sample_cumulative(&large, 1.0), len - 1);

            // Leading zeros [0..2], interior plateau at 0.5 [2..len-3], trailing plateau [len-3..].
            large[2..len - 3].fill(0.5);
            large[len - 3..].fill(0.9999);
            assert_eq!(super::sample_cumulative(&large, -0.5), 2);
            assert_eq!(super::sample_cumulative(&large, -0.0), 2);
            assert_eq!(super::sample_cumulative(&large, 0.0), 2);
            assert_eq!(super::sample_cumulative(&large, 0.5), 2);
            assert_eq!(super::sample_cumulative(&large, 0.5001), len - 3);
            assert_eq!(super::sample_cumulative(&large, 1.0), len - 3);
            assert_eq!(super::sample_cumulative(&large, f32::INFINITY), len - 3);
            assert_eq!(super::sample_cumulative(&large, f32::NAN), len - 3);

            large[len - 1] = f32::NAN;
            assert!(super::sample_cumulative(&large, 1.0) < len);
            assert!(super::sample_cumulative(&large, f32::NAN) < len);
        }

        tuneable
            .set_mutation_probabilities(&mut state, vec![0.3, 0.69995, 0.0])
            .unwrap();
        let cdf = &TuneableScheduledMutatorMetadata::get(&state)
            .unwrap()
            .mutation_probabilities_cumulative;
        assert_eq!(cdf.as_slice(), &[0.3, f32::INFINITY, f32::INFINITY]);
        assert_eq!(super::sample_cumulative(cdf, 0.0), 0);
        assert_eq!(super::sample_cumulative(cdf, 0.99999), 1);
        assert_eq!(super::sample_cumulative(cdf, 1.0), 1);
        assert_eq!(super::sample_cumulative(cdf, f32::NAN), 1);
    }

    #[test]
    #[should_panic(expected = "empty cumulative distribution")]
    fn test_sample_cumulative_empty_panics() {
        let _ = super::sample_cumulative(&[], 0.5);
    }
}
