use alloc::{fmt, vec::Vec};
use core::num::NonZero;

use hashbrown::HashMap;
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

/// Compact, niche-optimized optional index storing `idx + 1` so it stays word-sized
/// (matching `usize`) without exposing a raw sentinel.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct OptIndex(Option<NonZero<usize>>);

const _: () = assert!(size_of::<OptIndex>() == size_of::<usize>());

impl OptIndex {
    const NONE: Self = Self(None);

    #[inline]
    fn some(idx: usize) -> Self {
        Self(Some(
            idx.checked_add(1)
                .and_then(NonZero::new)
                .expect("index must be strictly less than usize::MAX"),
        ))
    }

    #[inline]
    fn get(self) -> Option<usize> {
        self.0.map(|nz| nz.get() - 1)
    }

    #[inline]
    fn from_node(node: Option<NodeId>) -> Self {
        node.map_or(Self::NONE, |n| Self::some(n.to_i()))
    }

    #[inline]
    fn to_node(self) -> Option<NodeId> {
        self.get().map(NodeId::from)
    }
}

#[derive(Debug, Copy, Clone)]
struct ActiveAncestor {
    end: usize,
    nt: NTermId,
    prev: OptIndex,
}

trait RecursionIndex {
    fn get_latest(&self, nt: NTermId) -> OptIndex;
    fn set_latest(&mut self, nt: NTermId, node: OptIndex);
    fn group_slot(&mut self, nt: NTermId, groups: &mut Vec<CollectedRecursions>) -> usize;
}

struct DenseIndex<'a> {
    latest: &'a mut [OptIndex],
    slot_by_nt: &'a mut [OptIndex],
    touched: Option<&'a mut Vec<NTermId>>,
}

impl RecursionIndex for DenseIndex<'_> {
    #[inline]
    fn get_latest(&self, nt: NTermId) -> OptIndex {
        self.latest[nt.to_i()]
    }

    #[inline]
    fn set_latest(&mut self, nt: NTermId, node: OptIndex) {
        self.latest[nt.to_i()] = node;
    }

    #[inline]
    fn group_slot(&mut self, nt: NTermId, groups: &mut Vec<CollectedRecursions>) -> usize {
        let entry = &mut self.slot_by_nt[nt.to_i()];
        if let Some(slot) = entry.get() {
            return slot;
        }
        let slot = groups.len();
        groups.push(CollectedRecursions::default());
        if let Some(touched) = &mut self.touched {
            touched.push(nt);
        }
        *entry = OptIndex::some(slot);
        slot
    }
}

struct SparseIndex {
    latest: HashMap<NTermId, NodeId>,
    slot_by_nt: HashMap<NTermId, usize>,
}

impl RecursionIndex for SparseIndex {
    #[inline]
    fn get_latest(&self, nt: NTermId) -> OptIndex {
        OptIndex::from_node(self.latest.get(&nt).copied())
    }

    #[inline]
    fn set_latest(&mut self, nt: NTermId, node: OptIndex) {
        if let Some(node) = node.to_node() {
            self.latest.insert(nt, node);
        } else {
            self.latest.remove(&nt);
        }
    }

    #[inline]
    fn group_slot(&mut self, nt: NTermId, groups: &mut Vec<CollectedRecursions>) -> usize {
        *self.slot_by_nt.entry(nt).or_insert_with(|| {
            let slot = groups.len();
            groups.push(CollectedRecursions::default());
            slot
        })
    }
}

const SPARSE_NT_RATIO: usize = 4;
const INITIAL_ACTIVE_CAP: usize = 64;

/// Reusable `O(|V|)`-indexed scratch buffers for [`RecursionInfo::find_all_with_scratch`].
///
/// `latest` and `slot_by_nt` hold `Copy`, word-sized `OptIndex` entries (half the size of
/// `Option<NodeId>`, with no per-nonterminal `Drop` scan), and each traversal resets only
/// the visited `active` and `touched` entries.
#[derive(Debug, Default)]
pub(crate) struct RecursionScratch {
    latest: Vec<OptIndex>,
    slot_by_nt: Vec<OptIndex>,
    active: Vec<ActiveAncestor>,
    touched: Vec<NTermId>,
    groups: Vec<CollectedRecursions>,
}

impl RecursionScratch {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn reset(&mut self) {
        while let Some(ancestor) = self.active.pop() {
            self.latest[ancestor.nt.to_i()] = ancestor.prev;
        }
        for nt in self.touched.drain(..) {
            self.slot_by_nt[nt.to_i()] = OptIndex::NONE;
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
            && self.latest.iter().all(|&v| v == OptIndex::NONE)
            && self.slot_by_nt.iter().all(|&v| v == OptIndex::NONE)
    }

    #[cfg(test)]
    pub(crate) fn latest_len(&self) -> usize {
        self.latest.len()
    }
}

struct RecursionScratchGuard<'a>(&'a mut RecursionScratch);

impl Drop for RecursionScratchGuard<'_> {
    fn drop(&mut self) {
        self.0.reset();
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

    /// Compute [`RecursionInfo`] for every nonterminal with at least one recursion.
    ///
    /// Runs an `O(N)` traversal (using a sparse `HashMap` when `len * 4 < num_nts` to avoid
    /// `O(|V|)` allocation on large grammars, or dense index tables otherwise), plus
    /// [`LoadedDiceSampler`] construction for each recursive nonterminal.
    #[must_use]
    pub(crate) fn find_all(t: &Tree, ctx: &Context) -> Option<Vec<Self>> {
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
        let mut active = Vec::with_capacity(INITIAL_ACTIVE_CAP.min(len));
        let mut groups = Vec::new();
        if len.saturating_mul(SPARSE_NT_RATIO) < num_nts {
            let mut index = SparseIndex {
                latest: HashMap::new(),
                slot_by_nt: HashMap::new(),
            };
            Self::collect_recursions(t, ctx, &mut index, &mut active, &mut groups);
        } else {
            // Throwaway tables: skip tracking `touched` and running `RecursionScratch::reset`.
            let mut latest = vec![OptIndex::NONE; num_nts];
            let mut slot_by_nt = vec![OptIndex::NONE; num_nts];
            let mut index = DenseIndex {
                latest: &mut latest,
                slot_by_nt: &mut slot_by_nt,
                touched: None,
            };
            Self::collect_recursions(t, ctx, &mut index, &mut active, &mut groups);
        }
        Self::build_from_groups(groups.into_iter())
    }

    /// Compute [`RecursionInfo`] for every nonterminal with at least one recursion, reusing `scratch`.
    ///
    /// Once `scratch` has grown to `ctx.num_nts()`, runs an `O(N)` traversal and resets only the
    /// visited entries (no `O(|V|)` work), plus [`LoadedDiceSampler`] construction for each
    /// recursive nonterminal.
    #[must_use]
    pub(crate) fn find_all_with_scratch(
        t: &Tree,
        ctx: &Context,
        scratch: &mut RecursionScratch,
    ) -> Option<Vec<Self>> {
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
        if scratch.latest.len() < num_nts {
            scratch.latest.resize(num_nts, OptIndex::NONE);
        }
        if scratch.slot_by_nt.len() < num_nts {
            scratch.slot_by_nt.resize(num_nts, OptIndex::NONE);
        }
        debug_assert!(scratch.active.is_empty());
        debug_assert_eq!(scratch.touched, []);
        debug_assert!(scratch.groups.is_empty());
        scratch.active.reserve(INITIAL_ACTIVE_CAP.min(len));

        let guard = RecursionScratchGuard(scratch);
        let scratch = &mut *guard.0;
        let mut index = DenseIndex {
            latest: &mut scratch.latest,
            slot_by_nt: &mut scratch.slot_by_nt,
            touched: Some(&mut scratch.touched),
        };
        Self::collect_recursions(t, ctx, &mut index, &mut scratch.active, &mut scratch.groups);
        Self::build_from_groups(scratch.groups.drain(..))
    }

    fn collect_recursions<T: RecursionIndex>(
        t: &Tree,
        ctx: &Context,
        index: &mut T,
        active: &mut Vec<ActiveAncestor>,
        groups: &mut Vec<CollectedRecursions>,
    ) {
        let len = t.rules.len();
        let sizes = &t.sizes[..len];
        for (i, rule) in t.rules.iter().enumerate() {
            while let Some(&ancestor) = active.last() {
                if i >= ancestor.end {
                    index.set_latest(ancestor.nt, ancestor.prev);
                    active.pop();
                } else {
                    break;
                }
            }

            let nt = ctx.get_nt(rule);
            let prev = index.get_latest(nt);
            if let Some(parent) = prev.to_node() {
                let slot = index.group_slot(nt, groups);
                groups[slot].push(parent, NodeId::from(i), active.len());
            }

            let subtree_size = sizes[i];
            if subtree_size > 1 {
                let end = i
                    .checked_add(subtree_size)
                    .filter(|&end| end <= len)
                    .expect("tree subtree size exceeds tree length");
                active.push(ActiveAncestor { end, nt, prev });
                index.set_latest(nt, OptIndex::some(i));
            }
        }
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

    fn build_from_groups<I>(groups: I) -> Option<Vec<Self>>
    where
        I: ExactSizeIterator<Item = CollectedRecursions>,
    {
        if groups.len() == 0 {
            return None;
        }
        Some(groups.map(Self::from_collected).collect())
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
