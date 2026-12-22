use alloc::{string::String, vec::Vec};
use core::{num::NonZero, sync::atomic::AtomicBool};
use std::{
    path::{Path, PathBuf},
    sync::RwLock,
};

use hashbrown::{HashMap, HashSet};
use libafl_bolts::rands::Rand;
use serde::{Deserialize, Serialize};

use super::{
    context::Context,
    newtypes::{NTermId, NodeId, RuleId},
    rule::RuleIdOrCustom,
    tree::{Tree, TreeLike},
};

/// A wrapper around [`ChunkStore`] that allows for concurrent access
#[derive(Debug)]
pub struct ChunkStoreWrapper {
    /// The wrapped [`ChunkStore`]
    pub chunkstore: RwLock<ChunkStore>,
    /// Whether the store is locked
    pub is_locked: AtomicBool,
}
impl ChunkStoreWrapper {
    /// Create a new [`ChunkStoreWrapper`]
    #[must_use]
    pub fn new(work_dir: String) -> Self {
        ChunkStoreWrapper {
            chunkstore: RwLock::new(ChunkStore::new(work_dir)),
            is_locked: AtomicBool::new(false),
        }
    }
}

const MAX_CHUNK_NODES: usize = 30;
const ALT_REJECTION_PROBES: usize = 8;

/// Returns the on-disk directory where Nautilus stores discovered chunks for `work_dir`.
pub(crate) fn chunks_dir(work_dir: &str) -> PathBuf {
    Path::new(work_dir).join("outputs").join("chunks")
}

/// A store for chunks of trees
#[derive(Debug, Serialize, Deserialize)]
pub struct ChunkStore {
    nts_to_chunks: HashMap<NTermId, Vec<(usize, NodeId)>>,
    seen_outputs: HashSet<Vec<u8>>,
    trees: Vec<Tree>,
    work_dir: String,
    number_of_chunks: usize,
}

impl ChunkStore {
    /// Create a new [`ChunkStore`]
    #[must_use]
    pub fn new(work_dir: String) -> Self {
        ChunkStore {
            nts_to_chunks: HashMap::new(),
            seen_outputs: HashSet::new(),
            trees: vec![],
            work_dir,
            number_of_chunks: 0,
        }
    }

    fn record_chunk(
        &mut self,
        tree: &Tree,
        ctx: &Context,
        id: usize,
        n: NodeId,
        chunk: &[u8],
    ) -> bool {
        if self.seen_outputs.contains(chunk) {
            return false;
        }
        self.seen_outputs.insert(chunk.to_vec());
        self.nts_to_chunks
            .entry(tree.get_rule(n, ctx).nonterm())
            .or_default()
            .push((id, n));
        let chunk_path =
            chunks_dir(&self.work_dir).join(format!("chunk_{:09}", self.number_of_chunks));
        std::fs::write(&chunk_path, chunk).unwrap_or_else(|err| {
            panic!(
                "failed to write Nautilus chunk file {}: {err}",
                chunk_path.display()
            )
        });
        self.number_of_chunks += 1;
        true
    }

    fn record_new_chunks(&mut self, tree: &Tree, ctx: &Context) -> bool {
        let id = self.trees.len();
        let mut contains_new_chunk = false;
        let mut unparse_buf = Vec::new();
        let mut spans_buf = [const { 0..0 }; MAX_CHUNK_NODES];
        let len = tree.size();
        let mut i = 0;
        while i < len {
            let subtree_size = tree.sizes[i];
            if subtree_size > MAX_CHUNK_NODES {
                i += 1;
                continue;
            }
            let end = i + subtree_size;
            let spans = &mut spans_buf[..subtree_size];
            if tree.unparse_subtree_spans(NodeId::from(i), ctx, &mut unparse_buf, spans) {
                for (offset, span) in spans.iter().enumerate() {
                    contains_new_chunk |= self.record_chunk(
                        tree,
                        ctx,
                        id,
                        NodeId::from(i + offset),
                        &unparse_buf[span.clone()],
                    );
                }
            } else {
                for j in i..end {
                    unparse_buf.clear();
                    let n = NodeId::from(j);
                    tree.unparse(n, ctx, &mut unparse_buf);
                    contains_new_chunk |= self.record_chunk(tree, ctx, id, n, &unparse_buf);
                }
            }
            i = end;
        }
        contains_new_chunk
    }

    /// Add a tree to the store
    pub fn add_tree(&mut self, tree: Tree, ctx: &Context) {
        if self.record_new_chunks(&tree, ctx) {
            self.trees.push(tree);
        }
    }

    /// Add a borrowed tree to the store, cloning it only if it contains a new chunk.
    pub(crate) fn add_tree_ref(&mut self, tree: &Tree, ctx: &Context) {
        if self.record_new_chunks(tree, ctx) {
            self.trees.push(tree.clone());
        }
    }

    /// Get an alternative tree for a given rule
    pub fn get_alternative_to<R: Rand>(
        &self,
        rand: &mut R,
        r: RuleId,
        ctx: &Context,
    ) -> Option<(&Tree, NodeId)> {
        let nt = ctx.get_nt(&RuleIdOrCustom::Rule(r));
        if !ctx.check_if_nterm_has_multiple_possiblities(&nt) {
            return None;
        }
        let vec = self.nts_to_chunks.get(&nt)?;
        let len = NonZero::new(vec.len())?;
        // O(1) rejection sampling avoids O(C) reservoir scanning on large chunk stores.
        if vec.len() > ALT_REJECTION_PROBES {
            for _ in 0..ALT_REJECTION_PROBES {
                let (tid, nid) = vec[rand.below(len)];
                let tree = &self.trees[tid];
                if tree.get_rule_id(nid) != r {
                    return Some((tree, nid));
                }
            }
        }
        let relevant = vec
            .iter()
            .filter(move |&&(tid, nid)| self.trees[tid].get_rule_id(nid) != r);
        rand.choose(relevant)
            .map(|&(tid, nid)| (&self.trees[tid], nid))
    }

    /// Get the number of trees in the store
    #[must_use]
    pub fn trees(&self) -> usize {
        self.trees.len()
    }
}

#[cfg(test)]
mod tests {
    use alloc::{string::ToString, vec::Vec};

    use libafl_bolts::rands::StdRand;

    use super::{ChunkStore, chunks_dir};
    use crate::common::nautilus::grammartec::{
        context::Context,
        test_utils::{TempWorkDir, tree_from_rules},
        tree::TreeLike,
    };

    #[test]
    fn chunk_store() {
        let mut rand = StdRand::new();
        let mut ctx = Context::new();
        let r1 = ctx.add_rule("A", b"a {B:a}");
        let r2 = ctx.add_rule("B", b"b {C:a}");
        let _ = ctx.add_rule("C", b"c");
        ctx.initialize(101);
        let random_size = ctx.get_random_len_for_ruleid(&r1);
        println!("random_size: {random_size}");
        let tree = ctx.generate_tree_from_rule(&mut rand, r1, random_size);
        let work_dir = TempWorkDir::new("libafl_nautilus_chunk_store");
        let mut cks = ChunkStore::new(work_dir.as_str().to_string());
        cks.add_tree(tree, &ctx);
        // assert!(cks.seen_outputs.contains("a b c".as_bytes()));
        // assert!(cks.seen_outputs.contains("b c".as_bytes()));
        // assert!(cks.seen_outputs.contains("c".as_bytes()));
        assert_eq!(cks.nts_to_chunks[&ctx.nt_id("A")].len(), 1);
        let (tree_id, _) = cks.nts_to_chunks[&ctx.nt_id("A")][0];
        assert_eq!(cks.trees[tree_id].unparse_to_vec(&ctx), "a b c".as_bytes());

        let random_size = ctx.get_random_len_for_ruleid(&r2);
        let tree = ctx.generate_tree_from_rule(&mut rand, r2, random_size);
        cks.add_tree(tree, &ctx);
        // assert_eq!(cks.seen_outputs.len(), 3);
        // assert_eq!(cks.nts_to_chunks[&ctx.nt_id("B")].len(), 1);
        let (tree_id, node_id) = cks.nts_to_chunks[&ctx.nt_id("B")][0];
        assert_eq!(
            cks.trees[tree_id].unparse_node_to_vec(node_id, &ctx),
            "b c".as_bytes()
        );
    }

    #[test]
    fn chunk_store_dedup_cutoff_and_alternatives() {
        let mut rand = StdRand::with_seed(0x1234);
        let mut ctx = Context::new();
        let (r1, r2) = (ctx.add_rule("A", b"{B}"), ctx.add_rule("A", b"y"));
        let b_rules: Vec<_> = (0..10)
            .map(|i| ctx.add_rule("B", format!("b{i}").as_bytes()))
            .collect();
        let single = ctx.add_term_rule("SINGLE", b"s");
        let (rec, leaf) = (
            ctx.add_rule("CHAIN", b"c{CHAIN}"),
            ctx.add_term_rule("CHAIN", b"z"),
        );
        ctx.initialize(40);

        let wd = TempWorkDir::new("libafl_nautilus_cks_test");
        let mut cks = ChunkStore::new(wd.as_str().to_string());
        let alt = |cks: &ChunkStore, r: &mut StdRand, id| {
            cks.get_alternative_to(r, id, &ctx)
                .map(|(t, n)| t.get_rule_id(n))
        };

        cks.add_tree(tree_from_rules(&ctx, &[r1, b_rules[0]]), &ctx);
        assert_eq!(alt(&cks, &mut rand, r1), None);
        assert!(chunks_dir(wd.as_str()).join("chunk_000000000").exists());

        // `add_tree_ref` deduplicates; small and >8 buckets both find alternatives; single-rule NT skips.
        let t2 = ctx.generate_tree_from_rule(&mut rand, r2, 1);
        cks.add_tree_ref(&t2, &ctx);
        let prev = (cks.trees(), cks.number_of_chunks);
        cks.add_tree_ref(&t2, &ctx);
        assert_eq!((cks.trees(), cks.number_of_chunks), prev);
        assert_eq!(alt(&cks, &mut rand, r1), Some(r2));
        for &br in &b_rules[1..] {
            cks.add_tree(tree_from_rules(&ctx, &[r1, br]), &ctx);
        }
        assert_eq!(alt(&cks, &mut rand, r1), Some(r2));
        cks.add_tree(tree_from_rules(&ctx, &[single]), &ctx);
        assert_eq!(alt(&cks, &mut rand, single), None);

        // Subtrees > 30 nodes are skipped while maximal <= 30-node subtrees are recorded.
        let mut chain_rules = vec![rec; 34];
        chain_rules.push(leaf);
        let chain = tree_from_rules(&ctx, &chain_rules);
        assert_eq!((chain.sizes[4], chain.sizes[5]), (31, 30));
        cks.add_tree_ref(&chain, &ctx);
        let has = |idx: usize| {
            cks.seen_outputs
                .contains(chain.unparse_node_to_vec(idx.into(), &ctx).as_slice())
        };
        assert!(!has(4) && has(5));
    }

    #[test]
    #[cfg(feature = "nautilus_py")]
    #[cfg_attr(miri, ignore)]
    fn chunk_store_script_rule_fallback() {
        use crate::common::nautilus::grammartec::python_grammar_loader::load_python_grammar;

        let mut ctx = load_python_grammar(
            "ctx.script('WRAP', ['LEAF'], lambda b: b.upper())\n\
             ctx.rule('LEAF', 'abc')\n\
             ctx.rule('CHAIN', 'x{CHAIN}')\n\
             ctx.rule('CHAIN', 'z')\n\
             ctx.script('BIG', ['CHAIN'], lambda b: 1 / 0)\n",
        );
        ctx.initialize(40);
        let first = |nt| ctx.get_rules_for_nt(ctx.nt_id(nt))[0];

        let small = tree_from_rules(&ctx, &[first("WRAP"), first("LEAF")]);
        let (mut out, mut spans) = (b"stale".to_vec(), [0..5, 0..5]);
        assert!(!small.unparse_subtree_spans(0.into(), &ctx, &mut out, &mut spans));
        assert_eq!(out, b"");

        let wd = TempWorkDir::new("libafl_nautilus_cks_py");
        let mut cks = ChunkStore::new(wd.as_str().to_string());
        cks.add_tree_ref(&small, &ctx);
        assert!(
            cks.seen_outputs.contains(b"ABC".as_slice())
                && cks.seen_outputs.contains(b"abc".as_slice())
        );

        // A >30-node script wrapper is skipped without invoking Python.
        let ch = ctx.get_rules_for_nt(ctx.nt_id("CHAIN"));
        let mut big_rules = vec![first("BIG")];
        big_rules.extend(core::iter::repeat_n(ch[1], 30));
        big_rules.push(ch[0]);
        let big = tree_from_rules(&ctx, &big_rules);
        cks.add_tree_ref(&big, &ctx);
        let has = |idx: usize| {
            cks.seen_outputs
                .contains(big.unparse_node_to_vec(idx.into(), &ctx).as_slice())
        };
        assert!(!has(1) && has(2));
    }
}
