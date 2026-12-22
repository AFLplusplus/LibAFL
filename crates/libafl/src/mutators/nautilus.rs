//! Mutators for the `Nautilus` grammmar fuzzer
//! See <https://www.ndss-symposium.org/ndss-paper/nautilus-fishing-for-deep-bugs-with-grammars/>
use alloc::{borrow::Cow, vec::Vec};
use core::{fmt::Debug, ops::Range, ptr};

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
        recursion_info::RecursionScratch,
        rule::RuleIdOrCustom,
        tree::{Tree, TreeMutation},
    },
    feedbacks::NautilusChunksMetadata,
    generators::nautilus::NautilusContext,
    inputs::nautilus::NautilusInput,
    mutators::{MutationResult, Mutator},
    state::HasRand,
};

struct NautilusMutatorScratch {
    rules: Vec<RuleIdOrCustom>,
    pending_span: Option<Range<usize>>,
    parent_stack: Vec<(NTermId, NodeId)>,
}

impl NautilusMutatorScratch {
    fn new() -> Self {
        Self {
            rules: Vec::new(),
            pending_span: None,
            parent_stack: Vec::new(),
        }
    }

    #[inline]
    fn reset(&mut self) {
        self.rules.clear();
        self.pending_span = None;
    }

    /// Record only `t.repl` and the replaced `Range<usize>` inside `orig.rules` from a
    /// `TreeMutation` produced by `orig.mutate_replace_from_tree`.
    #[inline]
    fn collect_mutation(&mut self, orig: &Tree, t: &TreeMutation<'_>) {
        let orig_rules = orig.rules.as_slice();
        let prefix_len = t.prefix.len();
        let end = orig_rules.len() - t.postfix.len();
        debug_assert!(
            prefix_len <= end,
            "TreeMutation prefix and postfix overlap target tree rules"
        );
        debug_assert!(
            ptr::eq(t.prefix, &raw const orig_rules[..prefix_len]),
            "TreeMutation::prefix must slice the start of the target tree's rules"
        );
        debug_assert!(
            ptr::eq(t.postfix, &raw const orig_rules[end..]),
            "TreeMutation::postfix must slice the end of the target tree's rules"
        );
        self.rules.clear();
        self.rules.extend_from_slice(t.repl);
        self.pending_span = Some(prefix_len..end);
    }

    #[inline]
    fn apply_to(&mut self, tree: &mut Tree, ctx: &Context) -> MutationResult {
        let Some(range) = self.pending_span.take() else {
            return MutationResult::Skipped;
        };
        // Create the `Drain` first so `self.rules` is always emptied even if slicing or recalc panics.
        let repl = self.rules.drain(..);
        tree.splice_rules_and_recalc_with_scratch(range, repl, &mut self.parent_stack, ctx);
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
        self.scratch.reset();
        let scratch = &mut self.scratch;
        let orig_tree = &input.tree;
        self.mutator
            .mut_random::<_, _>(
                state.rand_mut(),
                orig_tree,
                self.ctx,
                &mut |t: &TreeMutation, _ctx: &Context| {
                    scratch.collect_mutation(orig_tree, t);
                    Ok(())
                },
            )
            .unwrap();
        Ok(self.scratch.apply_to(&mut input.tree, self.ctx))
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
            scratch: NautilusMutatorScratch::new(),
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
        if let Some(ref mut recursions) = input
            .tree
            .calc_recursions_with_scratch(self.ctx, &mut self.recursion_scratch)
        {
            self.scratch.reset();
            let scratch = &mut self.scratch;
            let orig_tree = &input.tree;
            self.mutator
                .mut_random_recursion::<_, _>(
                    state.rand_mut(),
                    orig_tree,
                    recursions,
                    self.ctx,
                    &mut |t: &TreeMutation, _ctx: &Context| {
                        scratch.collect_mutation(orig_tree, t);
                        Ok(())
                    },
                )
                .unwrap();
            return Ok(self.scratch.apply_to(&mut input.tree, self.ctx));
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
            scratch: NautilusMutatorScratch::new(),
            recursion_scratch: RecursionScratch::new(),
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
        self.scratch.reset();
        let scratch = &mut self.scratch;
        let orig_tree = &input.tree;
        // Create a fast temp mutator to get around borrowing..
        let mut rand_cpy = { RomuDuoJrRand::with_seed(state.rand_mut().next()) };
        let meta = state
            .metadata_map()
            .get::<NautilusChunksMetadata>()
            .expect("NautilusChunksMetadata not in the state");
        self.mutator
            .mut_splice::<_, _>(
                &mut rand_cpy,
                orig_tree,
                self.ctx,
                &meta.cks,
                &mut |t: &TreeMutation, _ctx: &Context| {
                    scratch.collect_mutation(orig_tree, t);
                    Ok(())
                },
            )
            .unwrap();
        Ok(self.scratch.apply_to(&mut input.tree, self.ctx))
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
            scratch: NautilusMutatorScratch::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::{string::ToString, vec};

    use libafl_bolts::rands::StdRand;

    use super::{
        MAX_SCRATCH_CAP, NautilusRandomMutator, NautilusRecursionMutator, NautilusSpliceMutator,
    };
    use crate::{
        HasMetadata,
        common::nautilus::grammartec::{
            chunkstore::TempWorkDir,
            context::Context,
            rule::RuleIdOrCustom,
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
        state::StdState,
    };

    fn assert_tree_consistent(tree: &Tree, ctx: &Context) {
        let rebuilt = Tree::from_rule_vec(tree.rules.clone(), ctx);
        assert_eq!(tree.sizes, rebuilt.sizes);
        assert_eq!(tree.paren, rebuilt.paren);
        assert_ne!(tree.unparse_to_vec(ctx), b"");
    }

    #[test]
    fn nautilus_mutators_repeated_calls_reuse_scratch() {
        #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
        {
            static REGISTER: std::sync::Once = std::sync::Once::new();
            REGISTER.call_once(|| {
                // # Safety
                // `Once` only guards re-entry within this test; `register()` mutates the
                // process-global `SerdeAny` registry, so tests built without `serdeany_autoreg`
                // (or under Miri) must be run with `--test-threads 1` to avoid racing with other
                // test modules.
                unsafe {
                    NautilusChunksMetadata::register();
                }
            });
        }

        let rules = vec![
            vec!["START".to_string(), "{A}".to_string()],
            vec!["A".to_string(), "({A}+{A})".to_string()],
            vec!["A".to_string(), "[{A}]".to_string()],
            vec!["A".to_string(), "1".to_string()],
        ];
        let ctx = NautilusContext::new(20, &rules);
        let mut generator = NautilusGenerator::new(&ctx);
        let mut state: StdState<
            InMemoryCorpus<NautilusInput>,
            NautilusInput,
            StdRand,
            InMemoryCorpus<NautilusInput>,
        > = StdState::new(
            StdRand::with_seed(0xBEEF),
            InMemoryCorpus::new(),
            InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap();

        let work_dir = TempWorkDir::new("libafl_nautilus_mut_test");
        let mut chunks = NautilusChunksMetadata::new(work_dir.as_str().to_string());
        let seed_a = generator.generate(&mut state).unwrap();
        let seed_b = generator.generate(&mut state).unwrap();
        chunks.cks.add_tree_ref(&seed_a.tree, &ctx.ctx);
        chunks.cks.add_tree_ref(&seed_b.tree, &ctx.ctx);
        state.add_metadata(chunks);

        let mut input = seed_a;
        let mut random_mut = NautilusRandomMutator::new(&ctx);
        let mut rec_mut = NautilusRecursionMutator::new(&ctx);
        let mut splice_mut = NautilusSpliceMutator::new(&ctx);

        let mut random_mutated = false;
        let mut rec_mutated = false;
        let mut splice_mutated = false;
        let mut random_prev_cap = 0;
        let mut rec_prev_cap = 0;
        let mut splice_prev_cap = 0;
        for _ in 0..10 {
            if random_mut.mutate(&mut state, &mut input).unwrap() == MutationResult::Mutated {
                random_mutated = true;
                assert!(random_mut.scratch.rules.capacity() > 0);
            }
            assert_eq!(random_mut.scratch.rules, []);
            assert!(random_mut.scratch.pending_span.is_none());
            let cap = random_mut.scratch.rules.capacity();
            assert!(cap >= random_prev_cap.min(MAX_SCRATCH_CAP));
            assert!(cap <= MAX_SCRATCH_CAP);
            random_prev_cap = cap;
            assert_tree_consistent(&input.tree, &ctx.ctx);

            if rec_mut.mutate(&mut state, &mut input).unwrap() == MutationResult::Mutated {
                rec_mutated = true;
                assert!(rec_mut.scratch.rules.capacity() > 0);
            }
            assert_eq!(rec_mut.scratch.rules, []);
            assert!(rec_mut.scratch.pending_span.is_none());
            let cap = rec_mut.scratch.rules.capacity();
            assert!(cap >= rec_prev_cap.min(MAX_SCRATCH_CAP));
            assert!(cap <= MAX_SCRATCH_CAP);
            rec_prev_cap = cap;
            assert!(rec_mut.recursion_scratch.is_clean());
            assert_tree_consistent(&input.tree, &ctx.ctx);

            if splice_mut.mutate(&mut state, &mut input).unwrap() == MutationResult::Mutated {
                splice_mutated = true;
                assert!(splice_mut.scratch.rules.capacity() > 0);
            }
            assert_eq!(splice_mut.scratch.rules, []);
            assert!(splice_mut.scratch.pending_span.is_none());
            let cap = splice_mut.scratch.rules.capacity();
            assert!(cap >= splice_prev_cap.min(MAX_SCRATCH_CAP));
            assert!(cap <= MAX_SCRATCH_CAP);
            splice_prev_cap = cap;
            assert_tree_consistent(&input.tree, &ctx.ctx);
        }
        assert!(random_mutated, "NautilusRandomMutator never mutated");
        assert!(rec_mutated, "NautilusRecursionMutator never mutated");
        assert!(splice_mutated, "NautilusSpliceMutator never mutated");
        assert_eq!(rec_mut.recursion_scratch.latest_len(), ctx.ctx.num_nts());

        // Mutating a freshly allocated small input must retain grown scratch capacity instead of
        // swapping it away to the input.
        let start_rule = ctx.ctx.get_rules_for_nt(ctx.ctx.nt_id("START"))[0];
        let a_rules = ctx.ctx.get_rules_for_nt(ctx.ctx.nt_id("A"));
        let mut small = NautilusInput::new(Tree::from_rule_vec(
            vec![
                RuleIdOrCustom::Rule(start_rule),
                RuleIdOrCustom::Rule(a_rules[1]),
                RuleIdOrCustom::Rule(a_rules[0]),
            ],
            &ctx.ctx,
        ));
        let small_cap = small.tree.rules.capacity();
        assert_eq!(
            rec_mut.mutate(&mut state, &mut small).unwrap(),
            MutationResult::Mutated
        );
        assert!(rec_mut.scratch.rules.capacity() >= rec_prev_cap.min(MAX_SCRATCH_CAP));
        assert!(rec_mut.scratch.rules.capacity() > small_cap);
        assert_tree_consistent(&small.tree, &ctx.ctx);
    }

    #[test]
    fn nautilus_recursion_mutator_skips_zero_recursions() {
        use libafl_bolts::rands::Rand;

        use crate::state::HasRand;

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

            fn rand(&self) -> &Self::Rand {
                self
            }

            fn rand_mut(&mut self) -> &mut Self::Rand {
                self
            }
        }

        let mut raw_ctx = Context::new();
        let rec = raw_ctx.add_rule("S", b"{A}{B}{C}{D}{S}");
        let a = raw_ctx.add_term_rule("A", b"a");
        let b = raw_ctx.add_term_rule("B", b"b");
        let c = raw_ctx.add_term_rule("C", b"c");
        let d = raw_ctx.add_term_rule("D", b"d");
        let leaf = raw_ctx.add_term_rule("S", b"x");
        raw_ctx.initialize(20);
        let ctx = NautilusContext { ctx: raw_ctx };

        // `recursion_len_total` is 6 - 1 = 5.
        let orig_rules = vec![
            RuleIdOrCustom::Rule(rec),
            RuleIdOrCustom::Rule(a),
            RuleIdOrCustom::Rule(b),
            RuleIdOrCustom::Rule(c),
            RuleIdOrCustom::Rule(d),
            RuleIdOrCustom::Rule(leaf),
        ];
        let mut input = NautilusInput::new(Tree::from_rule_vec(orig_rules.clone(), &ctx.ctx));
        let mut rec_mut = NautilusRecursionMutator::new(&ctx);

        // `between(1, 10) == 1` => `max_len_of_recursions = 2 << 1 = 4 < 5` => `num_of_recursions == 0`.
        let mut zero_state = ConstRand(0);
        assert_eq!(zero_state.between(1, 10), 1);
        assert_eq!(
            rec_mut.mutate(&mut zero_state, &mut input).unwrap(),
            MutationResult::Skipped
        );
        assert_eq!(input.tree.rules, orig_rules);
        assert!(rec_mut.recursion_scratch.is_clean());

        // `between(1, 10) == 2` => `max_len_of_recursions = 2 << 2 = 8 >= 5` => `num_of_recursions == 1`.
        let mut one_state = ConstRand(u64::MAX / 8);
        assert_eq!(one_state.between(1, 10), 2);
        assert_eq!(
            rec_mut.mutate(&mut one_state, &mut input).unwrap(),
            MutationResult::Mutated
        );
        assert_eq!(input.tree.rules.len(), orig_rules.len() + 5);
        assert_tree_consistent(&input.tree, &ctx.ctx);
    }
}
