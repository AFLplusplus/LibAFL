use alloc::vec::Vec;
use core::num::NonZero;

use libafl_bolts::rands::Rand;

use crate::common::nautilus::grammartec::{
    context::Context,
    newtypes::{NTermId, NodeId},
    tree::Tree,
};

/// A node and its closest ancestor with the same nonterminal
#[derive(Debug, PartialEq)]
struct Recursion {
    ancestor: NodeId,
    node: NodeId,
    /// Depth of `node` in the tree, used as its sampling weight
    depth: usize,
}

/// Information about the recursions of one nonterminal in a tree
#[derive(Debug)]
pub struct RecursionInfo {
    recursions: Vec<Recursion>,
    total_depth: usize,
}

/// What [`RecursionInfo::find_all`] knows about a nonterminal at the current node
#[derive(Clone, Default)]
struct NTermState {
    closest: Option<NodeId>,
    info_idx: Option<usize>,
}

/// A node on the path from the root to the current node
struct PathNode {
    node: NodeId,
    nt: NTermId,
    /// The closest ancestor of `node` with the same nonterminal
    ancestor: Option<NodeId>,
}

impl RecursionInfo {
    /// Create a new [`RecursionInfo`]
    #[must_use]
    pub fn new(t: &Tree, n: NTermId, ctx: &Context) -> Option<Self> {
        Self::find_all(t, ctx)
            .into_iter()
            .find(|info| ctx.get_nt(&t.rules[info.recursions[0].node.to_i()]) == n)
    }

    /// Find the recursions of all nonterminals in one pass over the tree
    pub(crate) fn find_all(t: &Tree, ctx: &Context) -> Vec<Self> {
        let mut infos: Vec<Self> = vec![];
        let mut nts = vec![NTermState::default(); ctx.num_nts()];
        let mut path: Vec<PathNode> = vec![];
        for (i, (rule, parent)) in t.rules.iter().zip(&t.paren).enumerate() {
            while let Some(left) = path.pop_if(|last| last.node != *parent) {
                nts[left.nt.to_i()].closest = left.ancestor;
            }
            let node = NodeId::from(i);
            let nt = ctx.get_nt(rule);
            let state = &mut nts[nt.to_i()];
            let ancestor = state.closest.replace(node);
            if let Some(ancestor) = ancestor {
                let info_idx = *state.info_idx.get_or_insert_with(|| {
                    infos.push(Self {
                        recursions: vec![],
                        total_depth: 0,
                    });
                    infos.len() - 1
                });
                let depth = path.len();
                infos[info_idx].total_depth += depth;
                infos[info_idx].recursions.push(Recursion {
                    ancestor,
                    node,
                    depth,
                });
            }
            path.push(PathNode { node, nt, ancestor });
        }
        infos
    }

    /// Get a random recursion pair, weighted by the depth of the inner node
    pub fn get_random_recursion_pair<R: Rand>(&mut self, rand: &mut R) -> (NodeId, NodeId) {
        let total_depth = NonZero::new(self.total_depth).expect("there is at least one recursion");
        let mut remaining = rand.below(total_depth);
        let mut offset = 0;
        while remaining >= self.recursions[offset].depth {
            remaining -= self.recursions[offset].depth;
            offset += 1;
        }
        self.get_recursion_pair_by_offset(offset)
    }

    /// Get a recursion pair by offset
    #[must_use]
    pub fn get_recursion_pair_by_offset(&self, offset: usize) -> (NodeId, NodeId) {
        let recursion = &self.recursions[offset];
        (recursion.ancestor, recursion.node)
    }

    /// Get the number of recursions
    #[must_use]
    pub fn get_number_of_recursions(&self) -> usize {
        self.recursions.len()
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use libafl_bolts::rands::StdRand;

    use super::{Recursion, RecursionInfo};
    use crate::common::nautilus::grammartec::{
        context::Context, newtypes::NodeId, rule::RuleIdOrCustom, tree::Tree,
    };

    #[test]
    fn recursions_match_ancestor_walk() {
        let mut rand = StdRand::with_seed(1);
        let mut ctx = Context::new();
        ctx.add_rule("S", b"{A}{S}");
        ctx.add_rule("S", b"s");
        ctx.add_rule("A", b"({S}{A})");
        ctx.add_rule("A", b"a");
        ctx.initialize(60);
        for _ in 0..100 {
            let tree = ctx.generate_tree_from_nt(&mut rand, ctx.nt_id("S"), 60);
            let nt = |n: NodeId| ctx.get_nt(&tree.rules[n.to_i()]);
            let ancestors = |n| core::iter::successors(tree.get_parent(n), |p| tree.get_parent(*p));
            for expected_nt in ["S", "A"].map(|name| ctx.nt_id(name)) {
                let nodes = (0..tree.rules.len()).map(NodeId::from);
                let expected: Vec<_> = nodes
                    .filter(|node| nt(*node) == expected_nt)
                    .filter_map(|node| {
                        Some(Recursion {
                            ancestor: ancestors(node).find(|a| nt(*a) == expected_nt)?,
                            node,
                            depth: ancestors(node).count(),
                        })
                    })
                    .collect();
                let info = RecursionInfo::new(&tree, expected_nt, &ctx);
                assert_eq!(info.map_or(vec![], |info| info.recursions), expected);
            }
        }
    }

    #[test]
    fn recursion_pairs_are_weighted_by_tree_depth() {
        const DRAWS: usize = 8000;
        let mut ctx = Context::new();
        ctx.add_rule("S", b"{A}");
        ctx.add_rule("A", b"{B}");
        ctx.add_rule("B", b"{A}");
        ctx.add_rule("A", b"a");
        let rules = [0, 1, 2, 1, 2, 3].map(|r| RuleIdOrCustom::Rule(r.into()));
        let tree = Tree::from_rule_vec(rules.to_vec(), &ctx);
        let mut info = RecursionInfo::new(&tree, ctx.nt_id("A"), &ctx).unwrap();
        let mut rand = StdRand::with_seed(1);
        // The inner nodes are at the depths 3 and 5
        let deeper = (0..DRAWS)
            .filter(|_| info.get_random_recursion_pair(&mut rand) == (3.into(), 5.into()))
            .count();
        assert!(deeper.abs_diff(DRAWS * 5 / 8) < DRAWS / 50, "{deeper}");
    }
}
