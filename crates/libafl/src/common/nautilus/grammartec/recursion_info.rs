use alloc::{fmt, vec::Vec};

use libafl_bolts::{
    Error,
    rands::{Rand, loaded_dice::LoadedDiceSampler},
};

use crate::common::nautilus::grammartec::{
    MAX_SCRATCH_CAP,
    context::Context,
    newtypes::{NTermId, NodeId},
    tree::Tree,
};

const NO_IDX: usize = usize::MAX;

#[derive(Debug, Default)]
struct CollectedRecursions {
    parents: Vec<NodeId>,
    nodes: Vec<NodeId>,
    depths: Vec<usize>,
}

impl CollectedRecursions {
    #[inline]
    fn push(&mut self, parent: NodeId, node: NodeId, depth: usize) {
        self.parents.push(parent);
        self.nodes.push(node);
        self.depths.push(depth);
    }
}

#[derive(Debug, Copy, Clone)]
struct ActiveAncestor {
    end: usize,
    nt: NTermId,
    prev: usize,
}

/// Reusable scratch buffers for [`RecursionInfo::find_all`].
#[derive(Debug, Default)]
pub(crate) struct RecursionScratch {
    /// Per-NT `(latest_ancestor_idx, group_slot)` indexed by `NTermId`.
    nt_state: Vec<(usize, usize)>,
    active: Vec<ActiveAncestor>,
    touched: Vec<NTermId>,
    groups: Vec<CollectedRecursions>,
}

impl RecursionScratch {
    fn reset(&mut self) {
        while let Some(a) = self.active.pop() {
            self.nt_state[a.nt.to_i()].0 = a.prev;
        }
        for nt in self.touched.drain(..) {
            self.nt_state[nt.to_i()].1 = NO_IDX;
        }
        self.groups.clear();
        self.active.shrink_to(MAX_SCRATCH_CAP);
        self.touched.shrink_to(MAX_SCRATCH_CAP);
        self.groups.shrink_to(MAX_SCRATCH_CAP);
    }

    #[cfg(test)]
    pub(crate) fn is_clean(&self) -> bool {
        self.active.is_empty()
            && self.touched.is_empty()
            && self.groups.is_empty()
            && self.nt_state.iter().all(|&s| s == (NO_IDX, NO_IDX))
    }
}

/// Information about recursions in a tree
pub struct RecursionInfo {
    parent_by_offset: Vec<NodeId>,
    sampler: LoadedDiceSampler,
    depth_by_offset: Vec<usize>,
    node_by_offset: Vec<NodeId>,
}

impl fmt::Debug for RecursionInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecursionInfo")
            .field("parent_by_offset", &self.parent_by_offset)
            .field("depth_by_offset", &self.depth_by_offset)
            .field("node_by_offset", &self.node_by_offset)
            .finish_non_exhaustive()
    }
}

impl RecursionInfo {
    /// Create a new [`RecursionInfo`]
    #[must_use]
    pub fn new(t: &Tree, n: NTermId, ctx: &Context) -> Option<Self> {
        Some(Self::from_collected(Self::find_parents(t, n, ctx)?))
    }

    /// Compute [`RecursionInfo`] for every recursive nonterminal in a single `O(N)` pass.
    #[must_use]
    pub(crate) fn find_all(
        t: &Tree,
        ctx: &Context,
        scratch: &mut RecursionScratch,
    ) -> Option<Vec<Self>> {
        struct ResetGuard<'a>(&'a mut RecursionScratch);
        impl Drop for ResetGuard<'_> {
            fn drop(&mut self) {
                self.0.reset();
            }
        }

        let len = t.rules.len();
        assert_eq!(
            t.sizes.len(),
            len,
            "tree sizes length must match rules length"
        );
        if len == 0 {
            return None;
        }
        let num_nts = ctx.num_nts();
        if scratch.nt_state.len() < num_nts {
            scratch.nt_state.resize(num_nts, (NO_IDX, NO_IDX));
        }
        scratch.active.reserve(64.min(len));
        let guard = ResetGuard(scratch);
        let s = &mut *guard.0;

        for (i, (rule, &subtree_size)) in t.rules.iter().zip(&t.sizes[..len]).enumerate() {
            while let Some(&a) = s.active.last()
                && i >= a.end
            {
                s.nt_state[a.nt.to_i()].0 = a.prev;
                s.active.pop();
            }

            let nt = ctx.get_nt(rule);
            let state = &mut s.nt_state[nt.to_i()];
            let prev = state.0;
            if prev != NO_IDX {
                let slot = if state.1 == NO_IDX {
                    let slot = s.groups.len();
                    s.groups.push(CollectedRecursions::default());
                    s.touched.push(nt);
                    state.1 = slot;
                    slot
                } else {
                    state.1
                };
                s.groups[slot].push(NodeId::from(prev), NodeId::from(i), s.active.len());
            }

            if subtree_size > 1 {
                let end = i
                    .checked_add(subtree_size)
                    .filter(|&end| end <= len)
                    .expect("tree subtree size exceeds tree length");
                s.active.push(ActiveAncestor { end, nt, prev });
                state.0 = i;
            }
        }

        (!s.groups.is_empty()).then(|| s.groups.drain(..).map(Self::from_collected).collect())
    }

    fn from_collected(collected: CollectedRecursions) -> Self {
        let sampler = RecursionInfo::build_sampler(&collected.depths)
            .expect("Sampler depth_by_offset invalid");
        Self {
            parent_by_offset: collected.parents,
            sampler,
            depth_by_offset: collected.depths,
            node_by_offset: collected.nodes,
        }
    }

    // Constructs a tree where each node points to the first ancestor with the same nonterminal (e.g. each node points the next node above it, were the pair forms a recursive occurrence of a nonterminal).
    // `depth_by_offset` stores each node's tree depth as its sampling weight, while `parent_by_offset`
    // intentionally preserves the prior behavior of returning only the immediate same-nonterminal ancestor.
    fn find_parents(t: &Tree, nt: NTermId, ctx: &Context) -> Option<CollectedRecursions> {
        let mut stack = vec![(None, 0)];
        let mut res: Option<CollectedRecursions> = None;
        for (i, rule) in t.rules.iter().enumerate() {
            let node = NodeId::from(i);
            let (mut maybe_parent, depth) = stack.pop().expect("RAND_3404900492");
            if ctx.get_nt(rule) == nt {
                if let Some(parent) = maybe_parent {
                    res.get_or_insert_default().push(parent, node, depth);
                }
                maybe_parent = Some(node);
            }
            for _ in 0..ctx.get_num_children(rule) {
                stack.push((maybe_parent, depth + 1));
            }
        }
        res
    }

    #[expect(clippy::cast_precision_loss)]
    fn build_sampler(depths: &[usize]) -> Result<LoadedDiceSampler, Error> {
        let mut weights = depths.iter().map(|x| *x as f64).collect::<Vec<_>>();
        let norm: f64 = weights.iter().sum();
        assert!(norm > 0.0);
        for v in &mut weights {
            *v /= norm;
        }
        LoadedDiceSampler::new(&weights).map_err(|err| {
            Error::illegal_argument(format!(
                "Could not crate LoadedDiceSampler for depths {depths:?}: {err:?}"
            ))
        })
    }

    /// Get a random recursion pair
    pub fn get_random_recursion_pair<R: Rand>(&mut self, rand: &mut R) -> (NodeId, NodeId) {
        let offset = self.sampler.sample(rand);
        self.get_recursion_pair_by_offset(offset)
    }

    /// Get a recursion pair by offset
    #[must_use]
    pub fn get_recursion_pair_by_offset(&self, offset: usize) -> (NodeId, NodeId) {
        let node1 = self.node_by_offset[offset];
        let node2 = self.parent_by_offset[offset];
        (node2, node1)
    }

    /// Get the number of recursions
    #[must_use]
    pub fn get_number_of_recursions(&self) -> usize {
        self.node_by_offset.len()
    }

    #[cfg(test)]
    pub(crate) fn depths(&self) -> &[usize] {
        &self.depth_by_offset
    }
}
