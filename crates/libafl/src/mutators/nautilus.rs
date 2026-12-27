//! Mutators for the `Nautilus` grammmar fuzzer
//! See <https://www.ndss-symposium.org/ndss-paper/nautilus-fishing-for-deep-bugs-with-grammars/>
use alloc::{borrow::Cow, vec::Vec};
use core::{fmt::Debug, ops::Range};

use libafl_bolts::{
    Named,
    rands::{Rand, RomuDuoJrRand},
};

use crate::{
    Error, HasMetadata,
    common::nautilus::grammartec::{
        context::Context,
        mutator::Mutator as BackingMutator,
        tree::{Tree, TreeLike, TreeMutation},
    },
    feedbacks::NautilusChunksMetadata,
    generators::nautilus::NautilusContext,
    inputs::nautilus::NautilusInput,
    mutators::{MutationResult, Mutator},
    state::HasRand,
};

/// Run `mutate` on the tree and apply the [`TreeMutation`] it passes to its callback, if any.
fn mutate_tree(
    tree: &mut Tree,
    ctx: &Context,
    mutate: impl FnOnce(
        &Tree,
        &mut dyn FnMut(&TreeMutation, &Context) -> Result<(), Error>,
    ) -> Result<(), Error>,
) -> Result<MutationResult, Error> {
    if tree.size() == 0 {
        return Ok(MutationResult::Skipped);
    }
    let mut mutation: Option<(Range<usize>, Vec<_>)> = None;
    mutate(tree, &mut |t, _| {
        let replaced = t.prefix.len()..tree.size() - t.postfix.len();
        mutation = Some((replaced, t.repl.to_vec()));
        Ok(())
    })?;
    let Some((replaced, repl)) = mutation else {
        return Ok(MutationResult::Skipped);
    };
    tree.splice(replaced, repl, ctx);
    Ok(MutationResult::Mutated)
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
        mutate_tree(&mut input.tree, self.ctx, |tree, mut tester| {
            self.mutator
                .mut_random(state.rand_mut(), tree, self.ctx, &mut tester)
        })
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
    mutator: BackingMutator,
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
        // TODO don't calc recursions here
        let Some(mut recursions) = input.tree.calc_recursions(self.ctx) else {
            return Ok(MutationResult::Skipped);
        };
        mutate_tree(&mut input.tree, self.ctx, |tree, mut tester| {
            self.mutator.mut_random_recursion(
                state.rand_mut(),
                tree,
                &mut recursions,
                self.ctx,
                &mut tester,
            )
        })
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
        let mutator = BackingMutator::new(&context.ctx);
        Self {
            ctx: &context.ctx,
            mutator,
        }
    }
}

/// The splicing mutator for `Nautilus` that can splice inputs together
pub struct NautilusSpliceMutator<'a> {
    ctx: &'a Context,
    mutator: BackingMutator,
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
        // Create a fast temp mutator to get around borrowing..
        let mut rand_cpy = { RomuDuoJrRand::with_seed(state.rand_mut().next()) };
        let meta = state
            .metadata_map()
            .get::<NautilusChunksMetadata>()
            .expect("NautilusChunksMetadata not in the state");
        mutate_tree(&mut input.tree, self.ctx, |tree, mut tester| {
            self.mutator
                .mut_splice(&mut rand_cpy, tree, self.ctx, &meta.cks, &mut tester)
        })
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
        let mutator = BackingMutator::new(&context.ctx);
        Self {
            ctx: &context.ctx,
            mutator,
        }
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
