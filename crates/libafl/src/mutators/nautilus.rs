//! Mutators for the `Nautilus` grammmar fuzzer
//! See <https://www.ndss-symposium.org/ndss-paper/nautilus-fishing-for-deep-bugs-with-grammars/>
use alloc::borrow::Cow;
use core::fmt::Debug;

use libafl_bolts::{
    Named,
    rands::{Rand, RomuDuoJrRand},
};

use crate::{
    Error, HasMetadata,
    common::nautilus::grammartec::{
        context::Context, mutator::Mutator as BackingMutator, tree::TreeLike,
    },
    feedbacks::NautilusChunksMetadata,
    generators::nautilus::NautilusContext,
    inputs::nautilus::NautilusInput,
    mutators::{MutationResult, Mutator},
    state::HasRand,
};

#[inline]
fn mutation_result(mutated: bool) -> MutationResult {
    if mutated {
        MutationResult::Mutated
    } else {
        MutationResult::Skipped
    }
}

/// The randomic mutator for `Nautilus` grammar.
pub struct NautilusRandomMutator<'a> {
    ctx: &'a Context,
    mutator: BackingMutator,
}

impl Debug for NautilusRandomMutator<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "NautilusRandomMutator {{}}")
    }
}

impl<S: HasRand> Mutator<NautilusInput, S> for NautilusRandomMutator<'_> {
    fn mutate(
        &mut self,
        state: &mut S,
        input: &mut NautilusInput,
    ) -> Result<MutationResult, Error> {
        if input.tree.size() == 0 {
            return Ok(MutationResult::Skipped);
        }
        let mutated =
            self.mutator
                .mut_random_in_place(state.rand_mut(), &mut input.tree, self.ctx)?;
        Ok(mutation_result(mutated))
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

impl Named for NautilusRandomMutator<'_> {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("NautilusRandomMutator");
        &NAME
    }
}

impl<'a> NautilusRandomMutator<'a> {
    /// Creates a new [`NautilusRandomMutator`].
    #[must_use]
    pub fn new(context: &'a NautilusContext) -> Self {
        let mutator = BackingMutator::new(&context.ctx);
        Self {
            ctx: &context.ctx,
            mutator,
        }
    }
}

/// The `Nautilus` recursion mutator
// TODO calculate reucursions only for new items in corpus
pub struct NautilusRecursionMutator<'a> {
    ctx: &'a Context,
}

impl Debug for NautilusRecursionMutator<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "NautilusRecursionMutator {{}}")
    }
}

impl<S: HasRand> Mutator<NautilusInput, S> for NautilusRecursionMutator<'_> {
    fn mutate(
        &mut self,
        state: &mut S,
        input: &mut NautilusInput,
    ) -> Result<MutationResult, Error> {
        if input.tree.size() == 0 {
            return Ok(MutationResult::Skipped);
        }
        // TODO don't calc recursions here
        let Some(mut recursions) = input.tree.calc_recursions(self.ctx) else {
            return Ok(MutationResult::Skipped);
        };
        let mutated = BackingMutator::mut_random_recursion_in_place(
            state.rand_mut(),
            &mut input.tree,
            &mut recursions,
            self.ctx,
        );
        Ok(mutation_result(mutated))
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

impl Named for NautilusRecursionMutator<'_> {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("NautilusRecursionMutator");
        &NAME
    }
}

impl<'a> NautilusRecursionMutator<'a> {
    /// Creates a new [`NautilusRecursionMutator`].
    #[must_use]
    pub fn new(context: &'a NautilusContext) -> Self {
        Self { ctx: &context.ctx }
    }
}

/// The splicing mutator for `Nautilus` that can splice inputs together
pub struct NautilusSpliceMutator<'a> {
    ctx: &'a Context,
}

impl Debug for NautilusSpliceMutator<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "NautilusSpliceMutator {{}}")
    }
}

impl<S> Mutator<NautilusInput, S> for NautilusSpliceMutator<'_>
where
    S: HasMetadata + HasRand,
{
    fn mutate(
        &mut self,
        state: &mut S,
        input: &mut NautilusInput,
    ) -> Result<MutationResult, Error> {
        if input.tree.size() == 0 {
            return Ok(MutationResult::Skipped);
        }
        // Create a fast temp mutator to get around borrowing..
        let mut rand_cpy = { RomuDuoJrRand::with_seed(state.rand_mut().next()) };
        let meta = state
            .metadata_map()
            .get::<NautilusChunksMetadata>()
            .expect("NautilusChunksMetadata not in the state");
        let mutated = BackingMutator::mut_splice_in_place(
            &mut rand_cpy,
            &mut input.tree,
            self.ctx,
            &meta.cks,
        )?;
        Ok(mutation_result(mutated))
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

impl Named for NautilusSpliceMutator<'_> {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("NautilusSpliceMutator");
        &NAME
    }
}

impl<'a> NautilusSpliceMutator<'a> {
    /// Creates a new [`NautilusSpliceMutator`].
    #[must_use]
    pub fn new(context: &'a NautilusContext) -> Self {
        Self { ctx: &context.ctx }
    }
}

#[cfg(test)]
mod tests {
    use libafl_bolts::rands::Rand;

    use super::{NautilusRandomMutator, NautilusRecursionMutator};
    use crate::{
        common::nautilus::grammartec::tree::Tree,
        generators::{Generator, NautilusContext, NautilusGenerator},
        inputs::NautilusInput,
        mutators::{MutationResult, Mutator},
        state::{HasRand, NopState},
    };

    #[test]
    fn mutation_result_matches_tree_changes() {
        let rules: [(&str, &[u8]); 4] = [
            ("S", b"({S}{A})"),
            ("S", b"s"),
            ("A", b"[{A}]"),
            ("A", b"a"),
        ];
        let ctx = NautilusContext::with_rules(50, &rules).unwrap();
        let mut state = NopState::<NautilusInput>::new();
        state.rand_mut().set_seed(1);
        let mut random = NautilusRandomMutator::new(&ctx);
        let mut recursion = NautilusRecursionMutator::new(&ctx);
        let mut skipped_recursion = false;
        for _ in 0..200 {
            let mut input = NautilusGenerator::new(&ctx).generate(&mut state).unwrap();
            random.mutate(&mut state, &mut input).unwrap();
            let before = input.tree.clone();
            let result = recursion.mutate(&mut state, &mut input).unwrap();
            assert_eq!(
                result == MutationResult::Skipped,
                before.rules == input.tree.rules
            );
            skipped_recursion |=
                result == MutationResult::Skipped && before.calc_recursions(&ctx.ctx).is_some();
            let rebuilt = Tree::from_rule_vec(input.tree.rules.clone(), &ctx.ctx);
            assert_eq!(input.tree.sizes, rebuilt.sizes);
            assert_eq!(input.tree.paren, rebuilt.paren);
        }
        assert!(skipped_recursion);

        let mut empty = NautilusInput::empty();
        let result = random.mutate(&mut state, &mut empty).unwrap();
        assert_eq!(result, MutationResult::Skipped);
    }
}
