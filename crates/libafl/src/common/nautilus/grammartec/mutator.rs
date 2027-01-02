use alloc::vec::Vec;
use core::{mem, num::NonZero};

use hashbrown::HashSet;
use libafl_bolts::{Error, rands::Rand};

use crate::common::nautilus::grammartec::{
    chunkstore::ChunkStore,
    context::Context,
    newtypes::NodeId,
    recursion_info::RecursionInfo,
    rule::RuleIdOrCustom,
    tree::{Tree, TreeLike, TreeMutation},
};

struct SpliceChoice<'a> {
    node: NodeId,
    repl_tree: &'a Tree,
    repl_node: NodeId,
}

struct SubtreeReplacement {
    start: NodeId,
    end: NodeId,
    rules: Vec<RuleIdOrCustom>,
}

/// A mutator for grammar-based fuzzing
#[derive(Debug)]
pub struct Mutator {
    scratchpad: Tree,
}

impl Mutator {
    /// Create a new [`Mutator`]
    #[must_use]
    pub fn new(ctx: &Context) -> Self {
        Mutator {
            scratchpad: Tree::from_rule_vec(vec![], ctx),
        }
    }

    /// Minimize a tree
    ///
    /// Return value indicates if minimization is complete: true: complete, false: not complete
    #[expect(clippy::too_many_arguments)]
    pub fn minimize_tree<F, R: Rand>(
        &mut self,
        rand: &mut R,
        tree: &mut Tree,
        bits: &HashSet<usize>,
        ctx: &Context,
        start_index: usize,
        end_index: usize,
        tester: &mut F,
    ) -> Result<bool, Error>
    where
        F: FnMut(&TreeMutation, &HashSet<usize>, &Context) -> Result<bool, Error>,
    {
        let mut i = start_index;
        while i < tree.size() {
            let n = NodeId::from(i);
            let nt = tree.get_rule(n, ctx).nonterm();
            if tree.subtree_size(n) > ctx.get_min_len_for_nt(nt) {
                self.scratchpad
                    .generate_from_nt(rand, nt, ctx.get_min_len_for_nt(nt), ctx);
                if let Some(t) = Mutator::test_and_convert(
                    tree,
                    n,
                    &self.scratchpad,
                    NodeId::from(0),
                    ctx,
                    bits,
                    tester,
                )? {
                    let _ = mem::replace(tree, t);
                }
            }
            i += 1;
            if i == end_index {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Minimize a tree recursively
    ///
    /// Return value indicates if minimization is complete: true: complete, false: not complete
    pub fn minimize_rec<F>(
        &mut self,
        tree: &mut Tree,
        bits: &HashSet<usize>,
        ctx: &Context,
        start_index: usize,
        end_index: usize,
        tester: &mut F,
    ) -> Result<bool, Error>
    where
        F: FnMut(&TreeMutation, &HashSet<usize>, &Context) -> Result<bool, Error>,
    {
        let mut i = start_index;
        while i < tree.size() {
            let n = NodeId::from(i);
            if let Some(parent) = Mutator::find_parent_with_nt(tree, n, ctx)
                && let Some(t) =
                    Mutator::test_and_convert(tree, parent, tree, n, ctx, bits, tester)?
            {
                let _ = mem::replace(tree, t);
                i = parent.into();
            }
            i += 1;
            if i == end_index {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Mutate rules in a tree
    pub fn mut_rules<F, R: Rand>(
        &mut self,
        rand: &mut R,
        tree: &Tree,
        ctx: &Context,
        start_index: usize,
        end_index: usize,
        tester: &mut F,
    ) -> Result<bool, Error>
    where
        F: FnMut(&TreeMutation, &Context) -> Result<(), Error>,
    {
        for i in start_index..end_index {
            if i == tree.size() {
                return Ok(true);
            }
            let n = NodeId::from(i);
            let old_rule_id = tree.get_rule_id(n);
            let rule_ids = ctx.get_rules_for_nt(ctx.get_nt(&RuleIdOrCustom::Rule(old_rule_id)));
            for &new_rule_id in rule_ids {
                if old_rule_id != new_rule_id {
                    let random_size = ctx.get_random_len_for_ruleid(&new_rule_id);
                    self.scratchpad
                        .generate_from_rule(rand, new_rule_id, random_size, ctx);
                    let repl = tree.mutate_replace_from_tree(n, &self.scratchpad, NodeId::from(0));
                    tester(&repl, ctx)?;
                }
            }
        }
        Ok(false)
    }

    /// Mutate a tree by splicing
    pub fn mut_splice<F, R: Rand>(
        &mut self,
        rand: &mut R,
        tree: &Tree,
        ctx: &Context,
        cks: &ChunkStore,
        tester: &mut F,
    ) -> Result<(), Error>
    where
        F: FnMut(&TreeMutation, &Context) -> Result<(), Error>,
    {
        if let Some(choice) = Self::pick_splice(rand, tree, ctx, cks)? {
            let repl =
                tree.mutate_replace_from_tree(choice.node, choice.repl_tree, choice.repl_node);
            tester(&repl, ctx)?;
        }
        Ok(())
    }

    /// Mutate a tree by splicing in place without allocating an intermediate replacement buffer
    pub(crate) fn mut_splice_in_place<R: Rand>(
        rand: &mut R,
        tree: &mut Tree,
        ctx: &Context,
        cks: &ChunkStore,
    ) -> Result<bool, Error> {
        let Some(choice) = Self::pick_splice(rand, tree, ctx, cks)? else {
            return Ok(false);
        };
        let start = choice.node.to_i();
        let end = start + tree.subtree_size(choice.node);
        let repl_end = choice.repl_node + choice.repl_tree.subtree_size(choice.repl_node);
        tree.splice(
            start..end,
            choice
                .repl_tree
                .slice(choice.repl_node, repl_end)
                .iter()
                .cloned(),
            ctx,
        );
        Ok(true)
    }

    fn pick_splice<'a, R: Rand>(
        rand: &mut R,
        tree: &Tree,
        ctx: &Context,
        cks: &'a ChunkStore,
    ) -> Result<Option<SpliceChoice<'a>>, Error> {
        let Some(tree_size) = NonZero::new(tree.size()) else {
            return Err(Error::illegal_argument("Empty tree in mut_splice"));
        };
        let node = NodeId::from(rand.below(tree_size));
        let old_rule_id = tree.get_rule_id(node);
        Ok(cks
            .get_alternative_to(rand, old_rule_id, ctx)
            .map(|(repl_tree, repl_node)| SpliceChoice {
                node,
                repl_tree,
                repl_node,
            }))
    }

    /// Mutate a tree randomly
    pub fn mut_random<F, R: Rand>(
        &mut self,
        rand: &mut R,
        tree: &Tree,
        ctx: &Context,
        tester: &mut F,
    ) -> Result<(), Error>
    where
        F: FnMut(&TreeMutation, &Context) -> Result<(), Error>,
    {
        if let Some(node) = self.gen_random_subtree(rand, tree, ctx)? {
            let repl = tree.mutate_replace_from_tree(node, &self.scratchpad, NodeId::from(0));
            tester(&repl, ctx)?;
        }
        Ok(())
    }

    /// Mutate a tree randomly in place, moving generated rules out of the scratchpad without cloning
    pub(crate) fn mut_random_in_place<R: Rand>(
        &mut self,
        rand: &mut R,
        tree: &mut Tree,
        ctx: &Context,
    ) -> Result<bool, Error> {
        let Some(node) = self.gen_random_subtree(rand, tree, ctx)? else {
            return Ok(false);
        };
        let start = node.to_i();
        let end = start + tree.subtree_size(node);
        tree.splice(start..end, self.scratchpad.drain_rules(), ctx);
        Ok(true)
    }

    fn gen_random_subtree<R: Rand>(
        &mut self,
        rand: &mut R,
        tree: &Tree,
        ctx: &Context,
    ) -> Result<Option<NodeId>, Error> {
        let Some(tree_size) = NonZero::new(tree.size()) else {
            return Err(Error::illegal_argument("Empty tree in mut_random"));
        };
        let node = NodeId::from(rand.below(tree_size));
        let nterm = tree.get_rule(node, ctx).nonterm();
        if !ctx.check_if_nterm_has_multiple_possiblities(&nterm) {
            return Ok(None);
        }
        let len = ctx.get_random_len_for_nt(&nterm);
        self.scratchpad.generate_from_nt(rand, nterm, len, ctx);
        Ok(Some(node))
    }

    /// Mutate a tree by random recursion
    pub fn mut_random_recursion<F, R: Rand>(
        &mut self,
        rand: &mut R,
        tree: &Tree,
        recursions: &mut [RecursionInfo],
        ctx: &Context,
        tester: &mut F,
    ) -> Result<(), Error>
    where
        F: FnMut(&TreeMutation, &Context) -> Result<(), Error>,
    {
        if let Some(sub) = Self::build_random_recursion(rand, tree, recursions) {
            let repl = TreeMutation {
                prefix: tree.slice(0.into(), sub.start),
                repl: &sub.rules,
                postfix: tree.slice(sub.end, tree.size().into()),
            };
            tester(&repl, ctx)?;
        }
        Ok(())
    }

    /// Mutate a tree by random recursion in place without cloning the assembled rule vector
    pub(crate) fn mut_random_recursion_in_place<R: Rand>(
        rand: &mut R,
        tree: &mut Tree,
        recursions: &mut [RecursionInfo],
        ctx: &Context,
    ) -> bool {
        if let Some(sub) = Self::build_random_recursion(rand, tree, recursions) {
            tree.splice(sub.start.to_i()..sub.end.to_i(), sub.rules, ctx);
            return true;
        }
        false
    }

    fn build_random_recursion<R: Rand>(
        rand: &mut R,
        tree: &Tree,
        recursions: &mut [RecursionInfo],
    ) -> Option<SubtreeReplacement> {
        let max_len_of_recursions = 2 << rand.between(1, 10);
        let recursion_info = rand.choose(recursions)?;
        let (outer, inner) = recursion_info.get_random_recursion_pair(rand);
        let inner_end = inner + tree.subtree_size(inner);
        let outer_end = outer + tree.subtree_size(outer);
        let pre = tree.slice(outer, inner);
        let post = tree.slice(inner_end, outer_end);
        let recursion_len = pre.len() + post.len();
        let num_of_recursions = max_len_of_recursions / recursion_len;
        if num_of_recursions == 0 {
            return None;
        }
        let mut rules =
            Vec::with_capacity(recursion_len * num_of_recursions + tree.subtree_size(inner));
        for _ in 0..num_of_recursions {
            rules.extend_from_slice(pre);
        }
        rules.extend_from_slice(tree.slice(inner, inner_end));
        for _ in 0..num_of_recursions {
            rules.extend_from_slice(post);
        }
        Some(SubtreeReplacement {
            start: inner,
            end: inner_end,
            rules,
        })
    }

    fn find_parent_with_nt(tree: &Tree, mut node: NodeId, ctx: &Context) -> Option<NodeId> {
        let nt = tree.get_rule(node, ctx).nonterm();
        while let Some(parent) = tree.get_parent(node) {
            if tree.get_rule(parent, ctx).nonterm() == nt {
                return Some(parent);
            }
            node = parent;
        }
        None
    }

    fn test_and_convert<F>(
        tree_a: &Tree,
        n_a: NodeId,
        tree_b: &Tree,
        n_b: NodeId,
        ctx: &Context,
        fresh_bits: &HashSet<usize>,
        tester: &mut F,
    ) -> Result<Option<Tree>, Error>
    where
        F: FnMut(&TreeMutation, &HashSet<usize>, &Context) -> Result<bool, Error>,
    {
        let repl = tree_a.mutate_replace_from_tree(n_a, tree_b, n_b);
        if tester(&repl, fresh_bits, ctx)? {
            return Ok(Some(repl.to_tree(ctx)));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use alloc::{
        string::{String, ToString},
        vec::Vec,
    };
    use core::str;

    use hashbrown::HashSet;
    use libafl_bolts::rands::StdRand;

    use crate::{
        common::nautilus::grammartec::{
            chunkstore::ChunkStore,
            context::Context,
            newtypes::RuleId,
            rule::RuleIdOrCustom,
            tree::{Tree, TreeLike, TreeMutation},
        },
        nautilus::grammartec::mutator::Mutator,
    };

    #[test]
    fn check_mut_random_recursion() {
        let mut rand = StdRand::new();
        let r1 = RuleId::from(0);
        let r2 = RuleId::from(1);
        let r3 = RuleId::from(2);
        let r4 = RuleId::from(3);
        let r5 = RuleId::from(4);

        let mut ctx = Context::new();
        ctx.add_rule("N1", b"r1{N2}{N3}{N4}");
        ctx.add_rule("N2", b"r2");
        ctx.add_rule("N3", b"r3{N1}");
        ctx.add_rule("N1", b"r4");
        ctx.add_rule("N4", b"r5");

        let rules = [r1, r2, r3, r4, r5]
            .iter()
            .map(|x| RuleIdOrCustom::Rule(*x))
            .collect::<Vec<_>>();
        let tree = Tree::from_rule_vec(rules, &ctx);

        println!("tree: {tree:?}");
        let mut mutator = Mutator::new(&ctx);
        let mut tester = |tree_mut: &TreeMutation, _ctx: &Context| {
            println!("prefix: {:?}", tree_mut.prefix);
            println!("repl: {:?}", tree_mut.repl);
            println!("postfix: {:?}", tree_mut.postfix);
            println!("mutated tree: ");
            assert_eq!(
                tree_mut.prefix,
                &[r1, r2, r3]
                    .iter()
                    .map(|x| RuleIdOrCustom::Rule(*x))
                    .collect::<Vec<_>>()[..]
            );
            assert_eq!(
                tree_mut.postfix,
                &[r5]
                    .iter()
                    .map(|x| RuleIdOrCustom::Rule(*x))
                    .collect::<Vec<_>>()[..]
            );

            assert_eq!(
                tree_mut.repl[0..3],
                [r1, r2, r3]
                    .iter()
                    .map(|x| RuleIdOrCustom::Rule(*x))
                    .collect::<Vec<_>>()[..]
            );
            assert_eq!(tree_mut.repl.last(), Some(&RuleIdOrCustom::Rule(r5)));
            Ok(())
        };
        let mut recursions = tree.calc_recursions(&ctx).expect("RAND_3407743327");
        println!("Recursions:\n{recursions:?}");
        mutator
            .mut_random_recursion(&mut rand, &tree, &mut recursions, &ctx, &mut tester)
            .expect("RAND_4227583404");
    }

    #[test]
    fn check_minimize_tree() {
        let mut rand = StdRand::new();
        let mut ctx = Context::new();
        let r1 = ctx.add_rule("S", b"s1 {A}");
        let _ = ctx.add_rule("S", b"s2");
        let _ = ctx.add_rule("S", b"a1");
        let r2 = ctx.add_rule("A", b"a1 {B}");
        let _ = ctx.add_rule("A", b"a1");
        let _ = ctx.add_rule("A", b"a2");
        let r3 = ctx.add_rule("B", b"b1");
        let _ = ctx.add_rule("B", b"b2");
        let _ = ctx.add_rule("B", b"b3{B}");
        ctx.initialize(10);
        for _ in 0..100 {
            let mut tree = Tree::from_rule_vec(
                [r1, r2, r3]
                    .iter()
                    .map(|x| RuleIdOrCustom::Rule(*x))
                    .collect::<Vec<_>>(),
                &ctx,
            );
            let mut mutator = Mutator::new(&ctx);
            {
                let mut tester =
                    |tree_mut: &TreeMutation, _bits: &HashSet<usize>, ctx: &Context| {
                        if String::from_utf8(tree_mut.unparse_to_vec(ctx))
                            .expect("RAND_2486760939")
                            .contains("a1")
                        {
                            Ok(true)
                        } else {
                            Ok(false)
                        }
                    };
                let tree_size = tree.size();
                mutator
                    .minimize_tree(
                        &mut rand,
                        &mut tree,
                        &HashSet::new(),
                        &ctx,
                        0,
                        tree_size,
                        &mut tester,
                    )
                    .expect("RAND_4046907857");
            }
            let unparse = String::from_utf8(tree.unparse_to_vec(&ctx)).expect("RAND_380778776");
            println!("unparse: {unparse}");
            assert!(unparse.contains("a1"));

            assert!(!unparse.contains("a2"));
            assert!(!unparse.contains("b2"));
            assert!(!unparse.contains("b3"));
        }
    }

    #[test]
    fn check_minimize_rec() {
        let mut ctx = Context::new();
        let r1 = ctx.add_rule("S", b"s1 {A}");
        let _ = ctx.add_rule("S", b"s2");
        let r2 = ctx.add_rule("A", b"a1 {B}");
        let _ = ctx.add_rule("A", b"a1");
        let _ = ctx.add_rule("A", b"a2");
        let r3 = ctx.add_rule("B", b"b1");
        let _ = ctx.add_rule("B", b"b2");
        let _ = ctx.add_rule("B", b"b3{B}");
        ctx.initialize(10);
        for _ in 0..100 {
            let mut tree = Tree::from_rule_vec(
                [r1, r2, r3]
                    .iter()
                    .map(|x| RuleIdOrCustom::Rule(*x))
                    .collect::<Vec<_>>(),
                &ctx,
            );
            let mut mutator = Mutator::new(&ctx);
            {
                let mut tester =
                    |tree_mut: &TreeMutation, _bits: &HashSet<usize>, ctx: &Context| {
                        if String::from_utf8(tree_mut.unparse_to_vec(ctx))
                            .expect("RAND_1958219388")
                            .contains("a1")
                        {
                            Ok(true)
                        } else {
                            Ok(false)
                        }
                    };
                let tree_size = tree.size();
                mutator
                    .minimize_rec(&mut tree, &HashSet::new(), &ctx, 0, tree_size, &mut tester)
                    .expect("RAND_1814454842");
            }
            let unparse = String::from_utf8(tree.unparse_to_vec(&ctx)).expect("RAND_3329325316");
            println!("unparse: {unparse}");
            assert!(unparse.contains("a1"));

            assert!(!unparse.contains("a2"));
            assert!(!unparse.contains("b2"));
            assert!(!unparse.contains("b3"));
        }
    }

    #[test]
    fn deterministic_rule() {
        let mut rand = StdRand::new();
        let mut ctx = Context::new();
        let r1 = ctx.add_rule("A", b"a {A:a}");
        let _ = ctx.add_rule("A", b"b {A:a}");
        let _ = ctx.add_rule("A", b"a");
        ctx.initialize(101);
        for _ in 0..100 {
            let tree = ctx.generate_tree_from_rule(&mut rand, r1, 100);
            let mut mutator = Mutator::new(&ctx);
            let unparse = tree.unparse_to_vec(&ctx);
            let mut count = 0;
            {
                let mut tester = |tree_mut: &TreeMutation, ctx: &Context| {
                    assert_ne!(tree_mut.unparse_to_vec(ctx), unparse);
                    count += 1;
                    Ok(())
                };
                mutator
                    .mut_rules(&mut rand, &tree, &ctx, 0, tree.size(), &mut tester)
                    .expect("RAND_3708258673");
            }
            assert!(count > 2);
        }
    }

    #[test]
    fn deterministic_splice() {
        let _ = std::fs::create_dir_all("/tmp/outputs/chunks");
        let mut ctx = Context::new();
        let mut rand = StdRand::new();
        let mut cks = ChunkStore::new("/tmp/".to_string());
        let r1 = ctx.add_rule("A", b"a {A:a}");
        let _ = ctx.add_rule("A", b"b {A:a}");
        let r3 = ctx.add_rule("A", b"c {A:a}");
        let _ = ctx.add_rule("A", b"a");
        ctx.initialize(101);
        let tree = ctx.generate_tree_from_rule(&mut rand, r3, 100);
        cks.add_tree(tree, &ctx);
        for _ in 0..100 {
            let tree = ctx.generate_tree_from_rule(&mut rand, r1, 100);
            let mut mutator = Mutator::new(&ctx);
            let unparse = tree.unparse_to_vec(&ctx);
            let mut tester = |tree_mut: &TreeMutation, ctx: &Context| {
                assert_ne!(tree_mut.unparse_to_vec(ctx), unparse);
                Ok(())
            };
            mutator
                .mut_splice(&mut rand, &tree, &ctx, &cks, &mut tester)
                .expect("RAND_236145345");
        }
    }

    #[test]
    fn check_det_rules_values() {
        let mut rand = StdRand::new();
        let mut ctx = Context::new();
        let r1 = ctx.add_rule("S", b"s1 {A}");
        let _ = ctx.add_rule("S", b"s2 {A}");
        let r2 = ctx.add_rule("A", b"a1 {B}");
        let _ = ctx.add_rule("A", b"a2 {B}");
        let r3 = ctx.add_rule("B", b"b1");
        let _ = ctx.add_rule("B", b"b2");
        ctx.initialize(10);
        for _ in 0..100 {
            let tree = Tree::from_rule_vec(
                [r1, r2, r3]
                    .iter()
                    .map(|x| RuleIdOrCustom::Rule(*x))
                    .collect::<Vec<_>>(),
                &ctx,
            );
            let mut mutator = Mutator::new(&ctx);
            let mut unparses = HashSet::new();
            {
                let mut tester = |tree_mut: &TreeMutation, ctx: &Context| {
                    unparses.insert(tree_mut.unparse_to_vec(ctx));
                    Ok(())
                };
                mutator
                    .mut_rules(&mut rand, &tree, &ctx, 0, tree.size(), &mut tester)
                    .expect("RAND_3954705736");
            }
            println!(
                "{:?}",
                unparses
                    .iter()
                    .map(|v| str::from_utf8(v).expect("RAND_3927087882"))
                    .collect::<Vec<_>>()
            );
            assert!(unparses.contains("s1 a1 b2".as_bytes()));

            assert!(
                unparses.contains("s1 a2 b1".as_bytes())
                    || unparses.contains("s1 a2 b2".as_bytes())
            );

            assert!(
                unparses.contains("s2 a1 b1".as_bytes())
                    || unparses.contains("s2 a2 b2".as_bytes())
                    || unparses.contains("s2 a1 b2".as_bytes())
                    || unparses.contains("s2 a2 b1".as_bytes())
            );
        }
    }

    #[test]
    fn check_mut_random_in_place_preserves_scratchpad_invariant() {
        let mut rand = StdRand::with_seed(7);
        let mut ctx = Context::new();
        let _ = ctx.add_rule("S", b"({S}{A})");
        let _ = ctx.add_rule("S", b"s");
        let _ = ctx.add_rule("A", b"[{A}]");
        let _ = ctx.add_rule("A", b"a");
        ctx.initialize(20);

        let mut tree = Tree::from_rule_vec(vec![], &ctx);
        tree.generate_from_nt(&mut rand, ctx.nt_id("S"), 20, &ctx);
        let mut mutator = Mutator::new(&ctx);
        let mut mutated_count = 0;
        for _ in 0..32 {
            let mutated = mutator
                .mut_random_in_place(&mut rand, &mut tree, &ctx)
                .unwrap();
            assert_eq!(
                mutator.scratchpad.rules.len(),
                mutator.scratchpad.sizes.len()
            );
            assert_eq!(
                mutator.scratchpad.rules.len(),
                mutator.scratchpad.paren.len()
            );
            if mutated {
                mutated_count += 1;
                assert_eq!(mutator.scratchpad.size(), 0);
            }
            let rebuilt = Tree::from_rule_vec(tree.rules.clone(), &ctx);
            assert_eq!(tree.sizes, rebuilt.sizes);
            assert_eq!(tree.paren, rebuilt.paren);
            assert_eq!(tree.unparse_to_vec(&ctx), rebuilt.unparse_to_vec(&ctx));
        }
        assert!(mutated_count > 0);
    }
}
