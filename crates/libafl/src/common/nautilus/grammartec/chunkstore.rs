use alloc::{string::String, vec::Vec};
use core::{num::NonZero, ops::Range, sync::atomic::AtomicBool};
use std::{
    fs::File,
    io::Write,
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
const MAX_UNPARSE_BUF_CAP: usize = 64 * 1024;
const MAX_UNPARSE_SPANS_CAP: usize = MAX_CHUNK_NODES;
/// Number of uniform rejection-sampling probes before falling back to a full filtered scan.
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
    #[serde(skip)]
    unparse_buf: Vec<u8>,
    #[serde(skip)]
    unparse_spans: Vec<Range<usize>>,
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
            unparse_buf: Vec::new(),
            unparse_spans: Vec::new(),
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
        let mut file = File::create(&chunk_path).unwrap_or_else(|err| {
            panic!(
                "failed to create Nautilus chunk file {}: {err}",
                chunk_path.display()
            )
        });
        self.number_of_chunks += 1;
        file.write_all(chunk).unwrap_or_else(|err| {
            panic!(
                "failed to write Nautilus chunk file {}: {err}",
                chunk_path.display()
            )
        });
        true
    }

    fn record_new_chunks(&mut self, tree: &Tree, ctx: &Context) -> bool {
        let id = self.trees.len();
        let mut contains_new_chunk = false;
        let mut unparse_buf = core::mem::take(&mut self.unparse_buf);
        let mut unparse_spans = core::mem::take(&mut self.unparse_spans);
        let mut span_stack = Vec::new();
        let len = tree.size();
        let mut i = 0;
        while i < len {
            let subtree_size = tree.sizes[i];
            if subtree_size > MAX_CHUNK_NODES {
                i += 1;
                continue;
            }
            assert!(subtree_size > 0, "tree subtree size must be non-zero");
            let end = i + subtree_size;
            if tree.unparse_subtree_spans(
                NodeId::from(i),
                ctx,
                &mut unparse_buf,
                &mut unparse_spans,
                &mut span_stack,
            ) {
                for (offset, span) in unparse_spans.iter().enumerate() {
                    let chunk = &unparse_buf[span.clone()];
                    contains_new_chunk |=
                        self.record_chunk(tree, ctx, id, NodeId::from(i + offset), chunk);
                }
            } else {
                // Fallback for subtrees containing Python script rules.
                for j in i..end {
                    unparse_buf.clear();
                    let n = NodeId::from(j);
                    tree.unparse(n, ctx, &mut unparse_buf);
                    contains_new_chunk |= self.record_chunk(tree, ctx, id, n, &unparse_buf);
                }
            }
            i = end;
        }
        unparse_buf.clear();
        unparse_buf.shrink_to(MAX_UNPARSE_BUF_CAP);
        unparse_spans.clear();
        unparse_spans.shrink_to(MAX_UNPARSE_SPANS_CAP);
        self.unparse_buf = unparse_buf;
        self.unparse_spans = unparse_spans;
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
pub(crate) struct TempWorkDir {
    path: PathBuf,
}

#[cfg(test)]
impl TempWorkDir {
    pub(crate) fn new(prefix: &str) -> Self {
        use core::sync::atomic::{AtomicUsize, Ordering};
        static COUNTER: AtomicUsize = AtomicUsize::new(0);

        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{prefix}_{}_{id}", std::process::id()));
        let _ = path.to_str().expect("temp_dir must be valid UTF-8");
        let _ = std::fs::remove_dir_all(&path);
        let guard = Self { path };
        std::fs::create_dir_all(chunks_dir(guard.as_str())).expect("create temp chunkstore dir");
        guard
    }

    pub(crate) fn as_str(&self) -> &str {
        self.path.to_str().expect("temp_dir must be valid UTF-8")
    }
}

#[cfg(test)]
impl Drop for TempWorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use alloc::{string::ToString, vec::Vec};
    use core::{iter, ops::Range};

    use libafl_bolts::rands::StdRand;

    use super::{ChunkStore, MAX_UNPARSE_BUF_CAP, MAX_UNPARSE_SPANS_CAP, TempWorkDir, chunks_dir};
    use crate::common::nautilus::grammartec::{
        context::Context,
        newtypes::NodeId,
        rule::RuleIdOrCustom,
        tree::{Tree, TreeLike},
    };

    const EMPTY_SPANS: [Range<usize>; 0] = [];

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
    fn chunk_store_serde_and_alternative_fallback() {
        let mut rand = StdRand::with_seed(0x1234);
        let mut ctx = Context::new();
        let r1 = ctx.add_rule("A", b"{B}");
        let r2 = ctx.add_rule("A", b"y");
        let b_rules: Vec<_> = (0..16)
            .map(|i| ctx.add_rule("B", format!("b{i}").as_bytes()))
            .collect();
        let single_rule = ctx.add_regex("SINGLE", "[a-z]+");
        let small_1 = ctx.add_term_rule("SMALL", b"s1");
        let small_2 = ctx.add_term_rule("SMALL", b"s2");
        let chain_rec = ctx.add_rule("CHAIN", b"c{CHAIN}");
        let chain_leaf = ctx.add_term_rule("CHAIN", b"z");
        ctx.initialize(40);

        let work_dir = TempWorkDir::new("libafl_nautilus_cks_test");
        let mut cks = ChunkStore::new(work_dir.as_str().to_string());
        for &br in &b_rules {
            let tree = Tree::from_rule_vec(
                vec![RuleIdOrCustom::Rule(r1), RuleIdOrCustom::Rule(br)],
                &ctx,
            );
            cks.add_tree(tree, &ctx);
        }
        // Only r1 exists for nonterminal A so far.
        assert!(cks.get_alternative_to(&mut rand, r1, &ctx).is_none());
        assert!(
            chunks_dir(work_dir.as_str())
                .join("chunk_000000000")
                .exists()
        );

        let t2 = ctx.generate_tree_from_rule(&mut rand, r2, 1);
        cks.add_tree_ref(&t2, &ctx);
        let trees_after_t2 = cks.trees();
        let chunks_after_t2 = cks.number_of_chunks;
        assert_eq!(trees_after_t2, b_rules.len() + 1);
        // Duplicate tree must not be cloned into `trees` or emit new chunk files.
        cks.add_tree_ref(&t2, &ctx);
        assert_eq!(cks.trees(), trees_after_t2);
        assert_eq!(cks.number_of_chunks, chunks_after_t2);

        for _ in 0..8 {
            let (alt_tree, alt_node) = cks
                .get_alternative_to(&mut rand, r1, &ctx)
                .expect("should find alternative rule r2");
            assert_eq!(alt_tree.get_rule_id(alt_node), r2);
        }

        // Tiny bucket (<= 8 entries) skips rejection probing and still finds the alternative.
        cks.add_tree(
            Tree::from_rule_vec(vec![RuleIdOrCustom::Rule(small_1)], &ctx),
            &ctx,
        );
        cks.add_tree(
            Tree::from_rule_vec(vec![RuleIdOrCustom::Rule(small_2)], &ctx),
            &ctx,
        );
        let (small_alt, small_node) = cks
            .get_alternative_to(&mut rand, small_1, &ctx)
            .expect("should find alternative rule small_2");
        assert_eq!(small_alt.get_rule_id(small_node), small_2);

        // Single-rule nonterminal returns None immediately, and oversized scratch is shrunk.
        let large_payload = vec![b'a'; MAX_UNPARSE_BUF_CAP + 4096];
        let single_tree = Tree::from_rule_vec(
            vec![RuleIdOrCustom::Custom(single_rule, large_payload)],
            &ctx,
        );
        cks.add_tree_ref(&single_tree, &ctx);
        assert!(
            cks.get_alternative_to(&mut rand, single_rule, &ctx)
                .is_none()
        );
        assert_eq!(cks.unparse_buf, b"");
        assert_eq!(cks.unparse_spans, EMPTY_SPANS);
        assert!(cks.unparse_buf.capacity() <= MAX_UNPARSE_BUF_CAP);
        assert!(cks.unparse_spans.capacity() <= MAX_UNPARSE_SPANS_CAP);

        // Subtrees with > 30 nodes are skipped while maximal <= 30-node subtrees are recorded.
        let mut chain_rules: Vec<_> = iter::repeat_n(RuleIdOrCustom::Rule(chain_rec), 34).collect();
        chain_rules.push(RuleIdOrCustom::Rule(chain_leaf));
        let chain = Tree::from_rule_vec(chain_rules, &ctx);
        assert_eq!(chain.sizes[0], 35);
        assert_eq!(chain.sizes[4], 31);
        assert_eq!(chain.sizes[5], 30);
        cks.add_tree_ref(&chain, &ctx);
        assert!(
            !cks.seen_outputs
                .contains(chain.unparse_node_to_vec(NodeId::from(4), &ctx).as_slice())
        );
        assert!(
            cks.seen_outputs
                .contains(chain.unparse_node_to_vec(NodeId::from(5), &ctx).as_slice())
        );
        assert_eq!(cks.unparse_buf, b"");
        assert_eq!(cks.unparse_spans, EMPTY_SPANS);
        assert!(cks.unparse_spans.capacity() <= MAX_UNPARSE_SPANS_CAP);

        // Verify #[serde(skip)] scratch buffers default cleanly across serde round-trip.
        let encoded = postcard::to_allocvec(&cks).expect("serialize chunkstore");
        let decoded: ChunkStore = postcard::from_bytes(&encoded).expect("deserialize chunkstore");
        assert_eq!(decoded.trees(), cks.trees());
        assert_eq!(decoded.number_of_chunks, cks.number_of_chunks);
        assert_eq!(decoded.unparse_buf, b"");
        assert_eq!(decoded.unparse_spans, EMPTY_SPANS);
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

        let wrap_rule = ctx.get_rules_for_nt(ctx.nt_id("WRAP"))[0];
        let leaf_rule = ctx.get_rules_for_nt(ctx.nt_id("LEAF"))[0];
        let small = Tree::from_rule_vec(
            vec![
                RuleIdOrCustom::Rule(wrap_rule),
                RuleIdOrCustom::Rule(leaf_rule),
            ],
            &ctx,
        );

        let mut out = b"stale".to_vec();
        let mut spans = core::slice::from_ref(&(0..5)).to_vec();
        let mut stack = Vec::new();
        assert!(!small.unparse_subtree_spans(
            NodeId::from(0),
            &ctx,
            &mut out,
            &mut spans,
            &mut stack,
        ));
        assert_eq!(out, b"");
        assert_eq!(spans, EMPTY_SPANS);
        assert!(stack.is_empty());

        assert!(small.unparse_subtree_spans(
            NodeId::from(1),
            &ctx,
            &mut out,
            &mut spans,
            &mut stack,
        ));
        assert_eq!(out, b"abc");
        assert_eq!(spans, core::slice::from_ref(&(0..3)));
        assert!(stack.is_empty());

        let work_dir = TempWorkDir::new("libafl_nautilus_cks_py");
        let mut cks = ChunkStore::new(work_dir.as_str().to_string());
        cks.add_tree_ref(&small, &ctx);
        assert_eq!(cks.trees(), 1);
        for i in 0..small.size() {
            let expected = small.unparse_node_to_vec(NodeId::from(i), &ctx);
            assert!(cks.seen_outputs.contains(expected.as_slice()));
        }
        assert!(cks.seen_outputs.contains(b"ABC".as_slice()));
        assert_eq!(cks.unparse_buf, b"");
        assert_eq!(cks.unparse_spans, EMPTY_SPANS);

        // A root script wrapper with subtree size > 30 is skipped without invoking Python.
        let big_rule = ctx.get_rules_for_nt(ctx.nt_id("BIG"))[0];
        let chain_rules = ctx.get_rules_for_nt(ctx.nt_id("CHAIN"));
        let chain_leaf = chain_rules[0];
        let chain_rec = chain_rules[1];
        let mut big_rules = Vec::with_capacity(32);
        big_rules.push(RuleIdOrCustom::Rule(big_rule));
        big_rules.extend(iter::repeat_n(RuleIdOrCustom::Rule(chain_rec), 30));
        big_rules.push(RuleIdOrCustom::Rule(chain_leaf));
        let big = Tree::from_rule_vec(big_rules, &ctx);
        assert_eq!(big.sizes[0], 32);
        assert_eq!(big.sizes[1], 31);
        assert_eq!(big.sizes[2], 30);

        cks.add_tree_ref(&big, &ctx);
        assert_eq!(cks.trees(), 2);
        assert!(
            !cks.seen_outputs
                .contains(big.unparse_node_to_vec(NodeId::from(1), &ctx).as_slice())
        );
        assert!(
            cks.seen_outputs
                .contains(big.unparse_node_to_vec(NodeId::from(2), &ctx).as_slice())
        );
        assert_eq!(cks.unparse_buf, b"");
        assert_eq!(cks.unparse_spans, EMPTY_SPANS);
    }
}
