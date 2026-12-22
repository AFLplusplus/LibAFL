//! Mutators for the `Nautilus` grammmar fuzzer
//! See <https://www.ndss-symposium.org/ndss-paper/nautilus-fishing-for-deep-bugs-with-grammars/>
use alloc::{borrow::Cow, vec::Vec};
use core::{fmt::Debug, ptr};

use libafl_bolts::{
    Named,
    rands::{Rand, RomuDuoJrRand},
};

use crate::{
    Error, HasMetadata,
    common::nautilus::grammartec::{
        MAX_SCRATCH_CAP,
        context::Context,
        mutator::Mutator as BackingMutator,
        newtypes::{NTermId, NodeId},
        recursion_info::{RecursionInfo, RecursionScratch},
        rule::RuleIdOrCustom,
        tree::{Tree, TreeMutation},
    },
    feedbacks::NautilusChunksMetadata,
    generators::nautilus::NautilusContext,
    inputs::nautilus::NautilusInput,
    mutators::{MutationResult, Mutator},
    state::HasRand,
};

#[derive(Default)]
struct NautilusMutatorScratch {
    rules: Vec<RuleIdOrCustom>,
    parent_stack: Vec<(NTermId, NodeId)>,
}

impl NautilusMutatorScratch {
    fn apply(
        &mut self,
        tree: &mut Tree,
        ctx: &Context,
        run: impl FnOnce(
            &Tree,
            &mut dyn FnMut(&TreeMutation<'_>, &Context) -> Result<(), Error>,
        ) -> Result<(), Error>,
    ) -> MutationResult {
        let mut pending_span = None;
        let rules = &mut self.rules;
        let orig: &Tree = tree;
        run(orig, &mut |t, _| {
            let orig_rules = orig.rules.as_slice();
            let start = t.prefix.len();
            let end = orig_rules.len() - t.postfix.len();
            debug_assert!(start <= end);
            debug_assert!(ptr::eq(t.prefix, &raw const orig_rules[..start]));
            debug_assert!(ptr::eq(t.postfix, &raw const orig_rules[end..]));
            rules.clear();
            rules.extend_from_slice(t.repl);
            pending_span = Some(start..end);
            Ok(())
        })
        .unwrap();
        let Some(range) = pending_span else {
            return MutationResult::Skipped;
        };
        tree.splice_rules_and_recalc_with_scratch(
            range,
            self.rules.drain(..),
            &mut self.parent_stack,
            ctx,
        );
        self.rules.shrink_to(MAX_SCRATCH_CAP);
        self.parent_stack.clear();
        self.parent_stack.shrink_to(MAX_SCRATCH_CAP);
        MutationResult::Mutated
    }
}

/// The randomic mutator for `Nautilus` grammar.
pub struct NautilusRandomMutator<'a> {
    ctx: &'a Context,
    mutator: BackingMutator,
    scratch: NautilusMutatorScratch,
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
        Ok(self
            .scratch
            .apply(&mut input.tree, self.ctx, |orig, mut cb| {
                self.mutator
                    .mut_random(state.rand_mut(), orig, self.ctx, &mut cb)
            }))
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
            scratch: NautilusMutatorScratch::default(),
        }
    }
}

/// The `Nautilus` recursion mutator
// TODO calculate reucursions only for new items in corpus
pub struct NautilusRecursionMutator<'a> {
    ctx: &'a Context,
    mutator: BackingMutator,
    scratch: NautilusMutatorScratch,
    recursion_scratch: RecursionScratch,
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
        if let Some(ref mut recursions) =
            RecursionInfo::find_all(&input.tree, self.ctx, &mut self.recursion_scratch)
        {
            return Ok(self
                .scratch
                .apply(&mut input.tree, self.ctx, |orig, mut cb| {
                    self.mutator.mut_random_recursion(
                        state.rand_mut(),
                        orig,
                        recursions,
                        self.ctx,
                        &mut cb,
                    )
                }));
        }
        Ok(MutationResult::Skipped)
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
            scratch: NautilusMutatorScratch::default(),
            recursion_scratch: RecursionScratch::default(),
        }
    }
}

/// The splicing mutator for `Nautilus` that can splice inputs together
pub struct NautilusSpliceMutator<'a> {
    ctx: &'a Context,
    mutator: BackingMutator,
    scratch: NautilusMutatorScratch,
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
        let mut rand_cpy = RomuDuoJrRand::with_seed(state.rand_mut().next());
        let meta = state
            .metadata_map()
            .get::<NautilusChunksMetadata>()
            .expect("NautilusChunksMetadata not in the state");
        Ok(self
            .scratch
            .apply(&mut input.tree, self.ctx, |orig, mut cb| {
                self.mutator
                    .mut_splice(&mut rand_cpy, orig, self.ctx, &meta.cks, &mut cb)
            }))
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
            scratch: NautilusMutatorScratch::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use libafl_bolts::rands::{Rand, StdRand};

    use super::{
        NautilusMutatorScratch, NautilusRandomMutator, NautilusRecursionMutator,
        NautilusSpliceMutator,
    };
    use crate::{
        HasMetadata,
        common::nautilus::grammartec::{
            context::Context,
            test_utils::{TempWorkDir, recursive_ctx, tree_from_rules},
            tree::{Tree, TreeLike},
        },
        corpus::InMemoryCorpus,
        feedbacks::NautilusChunksMetadata,
        generators::{
            Generator,
            nautilus::{NautilusContext, NautilusGenerator},
        },
        inputs::nautilus::NautilusInput,
        mutators::{MutationResult, Mutator},
        state::{HasRand, StdState},
    };

    fn assert_tree_consistent(tree: &Tree, ctx: &Context) {
        let rebuilt = Tree::from_rule_vec(tree.rules.clone(), ctx);
        assert_eq!((&tree.sizes, &tree.paren), (&rebuilt.sizes, &rebuilt.paren));
        assert_ne!(tree.unparse_to_vec(ctx), b"");
    }

    #[test]
    fn nautilus_mutators_keep_trees_and_scratch_consistent() {
        #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
        {
            static REGISTER: std::sync::Once = std::sync::Once::new();
            REGISTER.call_once(|| unsafe { NautilusChunksMetadata::register() });
        }

        let ctx = NautilusContext {
            ctx: recursive_ctx(20),
        };
        let mut generator = NautilusGenerator::new(&ctx);
        let mut state = StdState::new(
            StdRand::with_seed(0xBEEF),
            InMemoryCorpus::<NautilusInput>::new(),
            InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap();

        let wd = TempWorkDir::new("libafl_nautilus_mut_test");
        let mut chunks = NautilusChunksMetadata::new(wd.as_str().to_string());
        let mut input = generator.generate(&mut state).unwrap();
        let seed_b = generator.generate(&mut state).unwrap();
        chunks.cks.add_tree_ref(&input.tree, &ctx.ctx);
        chunks.cks.add_tree_ref(&seed_b.tree, &ctx.ctx);
        state.add_metadata(chunks);

        let mut random_mut = NautilusRandomMutator::new(&ctx);
        let mut rec_mut = NautilusRecursionMutator::new(&ctx);
        let mut splice_mut = NautilusSpliceMutator::new(&ctx);
        let check = |tree: &Tree, scratch: &NautilusMutatorScratch| {
            assert!(scratch.rules.is_empty() && scratch.parent_stack.is_empty());
            assert_tree_consistent(tree, &ctx.ctx);
        };
        let (mut r_mut, mut rec_m, mut sp_mut) = (false, false, false);
        for _ in 0..10 {
            r_mut |= random_mut.mutate(&mut state, &mut input).unwrap() == MutationResult::Mutated;
            check(&input.tree, &random_mut.scratch);

            rec_m |= rec_mut.mutate(&mut state, &mut input).unwrap() == MutationResult::Mutated;
            assert!(rec_mut.recursion_scratch.is_clean());
            check(&input.tree, &rec_mut.scratch);

            sp_mut |= splice_mut.mutate(&mut state, &mut input).unwrap() == MutationResult::Mutated;
            check(&input.tree, &splice_mut.scratch);
        }
        assert!(r_mut && rec_m && sp_mut);
    }

    #[test]
    fn nautilus_recursion_mutator_skips_zero_recursions() {
        struct ConstRand(u64);
        impl Rand for ConstRand {
            fn set_seed(&mut self, seed: u64) {
                self.0 = seed;
            }
            fn next(&mut self) -> u64 {
                self.0
            }
        }
        impl HasRand for ConstRand {
            type Rand = Self;
            fn rand(&self) -> &Self {
                self
            }
            fn rand_mut(&mut self) -> &mut Self {
                self
            }
        }

        let mut raw = Context::new();
        let rec = raw.add_rule("S", b"{A}{A}{A}{A}{S}");
        let (a, leaf) = (raw.add_term_rule("A", b"a"), raw.add_term_rule("S", b"x"));
        raw.initialize(20);
        let ctx = NautilusContext { ctx: raw };

        // `recursion_len_total = 5`: `between(1,10)==1` => max 4 (0 recs); `==2` => max 8 (1 rec).
        let tree = tree_from_rules(&ctx.ctx, &[rec, a, a, a, a, leaf]);
        let orig = tree.rules.clone();
        let mut input = NautilusInput::new(tree);
        let mut rec_mut = NautilusRecursionMutator::new(&ctx);

        assert_eq!(
            rec_mut.mutate(&mut ConstRand(0), &mut input).unwrap(),
            MutationResult::Skipped
        );
        assert_eq!(input.tree.rules, orig);
        assert!(rec_mut.recursion_scratch.is_clean());

        assert_eq!(
            rec_mut
                .mutate(&mut ConstRand(u64::MAX / 8), &mut input)
                .unwrap(),
            MutationResult::Mutated
        );
        assert_eq!(input.tree.rules.len(), orig.len() + 5);
        assert_tree_consistent(&input.tree, &ctx.ctx);
    }
}
