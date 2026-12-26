// core::io::Cursor is unstable (core_io), so we keep using std::io here.
#![allow(clippy::std_instead_of_core)]

use alloc::vec::Vec;
use core::{cmp, marker::Sized, ops::Range};
#[cfg(feature = "nautilus_py")]
use std::io::Cursor;
use std::io::{Write, stdout};

use libafl_bolts::rands::Rand;
#[cfg(feature = "nautilus_py")]
use pyo3::{
    PyTypeInfo,
    prelude::{Py, PyAny, PyResult, Python},
    types::{PyBytes, PyBytesMethods, PyString, PyStringMethods, PyTuple},
};
use serde::{Deserialize, Serialize};

#[cfg(feature = "nautilus_py")]
use super::rule::ScriptRule;
use super::{
    super::regex_mutator,
    context::Context,
    newtypes::{NTermId, NodeId, RuleId},
    recursion_info::{RecursionInfo, RecursionScratch},
    rule::{PlainRule, RegExpRule, Rule, RuleChild, RuleIdOrCustom},
};

/// Scratch stack entry for [`Tree::unparse_subtree_spans`].
pub(crate) enum SpanStep<'dat> {
    Term(&'dat [u8]),
    EnterNode(NTermId),
    ExitNode(usize),
}

/// A step in the unparsing process
enum UnparseStep<'dat> {
    Term(&'dat [u8]),
    Nonterm(NTermId),
    #[cfg(feature = "nautilus_py")]
    Script(usize, Py<PyAny>),
    #[cfg(feature = "nautilus_py")]
    PushBuffer(),
}

struct Unparser<'data, 'tree: 'data, 'ctx: 'data, W: Write, T: TreeLike> {
    tree: &'tree T,
    stack: Vec<UnparseStep<'data>>,
    #[cfg(feature = "nautilus_py")]
    buffers: Vec<Cursor<Vec<u8>>>,
    w: W,
    i: usize,
    ctx: &'ctx Context,
}

impl<'data, 'tree: 'data, 'ctx: 'data, W: Write, T: TreeLike> Unparser<'data, 'tree, 'ctx, W, T> {
    fn new(nid: NodeId, w: W, tree: &'tree T, ctx: &'ctx Context) -> Self {
        let i = nid.to_i();
        let nt = tree.get_rule(NodeId::from(i), ctx).nonterm();
        let op = UnparseStep::<'data>::Nonterm(nt);
        let mut stack = Vec::with_capacity(64.min(tree.size() - i));
        stack.push(op);
        Self {
            tree,
            stack,
            #[cfg(feature = "nautilus_py")]
            buffers: vec![],
            w,
            i,
            ctx,
        }
    }

    fn unparse_step(&mut self) -> bool {
        match self.stack.pop() {
            Some(UnparseStep::Term(data)) => self.write(data),
            Some(UnparseStep::Nonterm(nt)) => self.nonterm(nt),
            #[cfg(feature = "nautilus_py")]
            Some(UnparseStep::Script(num, expr)) => self.unwrap_script(num, &expr),
            #[cfg(feature = "nautilus_py")]
            Some(UnparseStep::PushBuffer()) => self.push_buffer(),
            None => return false,
        }
        true
    }

    #[inline]
    fn write(&mut self, data: &[u8]) {
        #[cfg(feature = "nautilus_py")]
        if let Some(buff) = self.buffers.last_mut() {
            buff.write_all(data).unwrap();
            return;
        }
        self.w.write_all(data).unwrap();
    }

    fn nonterm(&mut self, nt: NTermId) {
        self.next_rule(nt);
    }

    #[cfg(feature = "nautilus_py")]
    fn unwrap_script(&mut self, num: usize, expr: &Py<PyAny>) {
        Python::attach(|py| {
            self.script(py, num, expr)
                .map_err(|e| e.print_and_set_sys_last_vars(py))
                .unwrap();
        });
    }

    #[cfg(feature = "nautilus_py")]
    fn script(&mut self, py: Python, num: usize, expr: &Py<PyAny>) -> PyResult<()> {
        let bufs = self.buffers.split_off(self.buffers.len() - num);
        let bufs = bufs.into_iter().map(Cursor::into_inner).collect::<Vec<_>>();
        let byte_arrays = bufs.iter().map(|b| PyBytes::new(py, b));
        let res = expr.call1(py, PyTuple::new(py, byte_arrays)?)?;
        let bound = res.bind(py);
        if PyString::is_type_of(bound) {
            let pystr = bound.cast::<PyString>()?;
            self.write(pystr.to_string_lossy().as_bytes());
        } else if PyBytes::is_type_of(bound) {
            let pybytes = bound.cast::<PyBytes>()?;
            self.write(pybytes.as_bytes());
        } else {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "script function should return string or bytes",
            ));
        }
        Ok(())
    }

    #[cfg(feature = "nautilus_py")]
    fn push_buffer(&mut self) {
        self.buffers.push(Cursor::new(vec![]));
    }

    fn next_rule(&mut self, nt: NTermId) {
        let nid = NodeId::from(self.i);
        let rule: &'ctx Rule = self.tree.get_rule(nid, self.ctx);
        assert_eq!(nt, rule.nonterm());
        self.i += 1;
        match rule {
            Rule::Plain(r) => self.next_plain(r),
            #[cfg(feature = "nautilus_py")]
            Rule::Script(r) => self.next_script(r),
            Rule::RegExp(_) => self.next_regexp(self.tree.get_custom_rule_data(nid)),
        }
    }

    fn next_plain(&mut self, r: &'ctx PlainRule) {
        for rule_child in r.children.iter().rev() {
            let op = match rule_child {
                RuleChild::Term(data) => UnparseStep::<'data>::Term(data),
                RuleChild::NTerm(id) => UnparseStep::<'data>::Nonterm(*id),
            };
            self.stack.push(op);
        }
    }

    #[cfg(feature = "nautilus_py")]
    fn next_script(&mut self, r: &ScriptRule) {
        Python::attach(|py| {
            self.stack.push(UnparseStep::Script(
                r.nonterms.len(),
                r.script.clone_ref(py),
            ));
        });
        for nterm in r.nonterms.iter().rev() {
            self.stack.push(UnparseStep::Nonterm(*nterm));
            self.stack.push(UnparseStep::PushBuffer());
        }
    }

    fn next_regexp(&mut self, data: &'tree [u8]) {
        self.stack.push(UnparseStep::<'data>::Term(data));
    }

    fn unparse(&mut self) -> NodeId {
        while self.unparse_step() {}
        NodeId::from(self.i)
    }
}

/// A trait for tree-like structures
pub trait TreeLike
where
    Self: Sized,
{
    /// Get the rule ID at the given node
    fn get_rule_id(&self, n: NodeId) -> RuleId;
    /// Get the size of the tree
    fn size(&self) -> usize;
    /// Convert to a [`Tree`]
    fn to_tree(&self, _: &Context) -> Tree;
    /// Get the rule at the given node
    fn get_rule<'c>(&self, n: NodeId, ctx: &'c Context) -> &'c Rule;
    /// Get the rule or custom rule at the given node
    fn get_rule_or_custom(&self, n: NodeId) -> &RuleIdOrCustom;
    /// Get the custom rule data at the given node
    fn get_custom_rule_data(&self, n: NodeId) -> &[u8];
    /// Get the nonterminal ID at the given node
    fn get_nonterm_id(&self, n: NodeId, ctx: &Context) -> NTermId {
        self.get_rule(n, ctx).nonterm()
    }

    /// Unparse the tree to a writer
    fn unparse<W: Write>(&self, id: NodeId, ctx: &Context, w: &mut W) {
        Unparser::new(id, w, self, ctx).unparse();
    }

    /// Unparse the tree to a writer (from root)
    fn unparse_to<W: Write>(&self, ctx: &Context, w: &mut W) {
        self.unparse(NodeId::from(0), ctx, w);
    }

    /// Unparse the tree to a vector
    fn unparse_to_vec(&self, ctx: &Context) -> Vec<u8> {
        self.unparse_node_to_vec(NodeId::from(0), ctx)
    }

    /// Unparse a node to a vector
    fn unparse_node_to_vec(&self, n: NodeId, ctx: &Context) -> Vec<u8> {
        let mut data = vec![];
        self.unparse(n, ctx, &mut data);
        data
    }

    /// Unparse the tree to stdout
    fn unparse_print(&self, ctx: &Context) {
        self.unparse_to(ctx, &mut stdout());
    }
}

/// A tree representation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tree {
    /// The rules in the tree
    pub rules: Vec<RuleIdOrCustom>,
    /// The sizes of the subtrees
    pub sizes: Vec<usize>,
    /// The parents of the nodes
    pub paren: Vec<NodeId>,
}

impl TreeLike for Tree {
    fn get_rule_id(&self, n: NodeId) -> RuleId {
        self.rules[n.to_i()].id()
    }

    fn size(&self) -> usize {
        self.rules.len()
    }

    fn to_tree(&self, _ctx: &Context) -> Tree {
        self.clone()
    }

    fn get_rule<'c>(&self, n: NodeId, ctx: &'c Context) -> &'c Rule {
        ctx.get_rule(self.get_rule_id(n))
    }

    fn get_custom_rule_data(&self, n: NodeId) -> &[u8] {
        self.rules[n.to_i()].data()
    }

    fn get_rule_or_custom(&self, n: NodeId) -> &RuleIdOrCustom {
        &self.rules[n.to_i()]
    }
}

impl Tree {
    /// Create a new tree from a vector of rules
    #[must_use]
    pub fn from_rule_vec(rules: Vec<RuleIdOrCustom>, ctx: &Context) -> Self {
        let sizes = vec![1; rules.len()];
        let paren = vec![NodeId::from(0); rules.len()];
        let mut res = Tree {
            rules,
            sizes,
            paren,
        };
        if !res.rules.is_empty() {
            let mut stack = Vec::new();
            res.calc_parents_with_stack(ctx, &mut stack);
            res.calc_sizes_initialized();
        }
        res
    }

    /// Get the rule ID at the given node
    #[must_use]
    pub fn get_rule_id(&self, n: NodeId) -> RuleId {
        self.rules[n.to_i()].id()
    }

    #[expect(dead_code)]
    fn get_rule_or_custom(&self, n: NodeId) -> &RuleIdOrCustom {
        &self.rules[n.to_i()]
    }

    /// Get the size of the subtree at the given node
    #[must_use]
    pub fn subtree_size(&self, n: NodeId) -> usize {
        self.sizes[n.to_i()]
    }

    /// Create a mutation that replaces a subtree
    #[must_use]
    pub fn mutate_replace_from_tree<'a>(
        &'a self,
        n: NodeId,
        other: &'a Tree,
        other_node: NodeId,
    ) -> TreeMutation<'a> {
        let old_size = self.subtree_size(n);
        let new_size = other.subtree_size(other_node);
        TreeMutation {
            prefix: self.slice(0.into(), n),
            repl: other.slice(other_node, other_node + new_size),
            postfix: self.slice(n + old_size, self.rules.len().into()),
        }
    }

    /// Unparse the subtree rooted at `root` (`root..root + self.sizes[root]`) into `out` in a
    /// single pass and populate `spans[k]` with the exact byte range of node `root + k` inside
    /// `out`, reusing `stack` across calls.
    ///
    /// Returns `false` if a Python script rule is encountered, leaving `out`, `spans`, and `stack`
    /// cleared (caller should fall back to per-node unparsing).
    pub(crate) fn unparse_subtree_spans<'ctx>(
        &self,
        root: NodeId,
        ctx: &'ctx Context,
        out: &mut Vec<u8>,
        spans: &mut Vec<Range<usize>>,
        stack: &mut Vec<SpanStep<'ctx>>,
    ) -> bool {
        out.clear();
        spans.clear();
        stack.clear();
        assert_eq!(
            self.sizes.len(),
            self.rules.len(),
            "tree sizes length must match rules length"
        );
        let root_idx = root.to_i();
        let len = self.sizes[root_idx];
        let end = root_idx
            .checked_add(len)
            .expect("tree subtree end overflowed");
        assert!(
            len > 0 && end <= self.rules.len(),
            "tree subtree size must be non-zero and within tree bounds"
        );
        spans.resize(len, 0..0);
        out.reserve(len.saturating_mul(4));
        let mut step = SpanStep::EnterNode(self.get_rule(root, ctx).nonterm());
        let mut i = root_idx;
        loop {
            match step {
                SpanStep::Term(data) => out.extend_from_slice(data),
                SpanStep::ExitNode(rel) => spans[rel].end = out.len(),
                SpanStep::EnterNode(nt) => {
                    let nid = i;
                    let rel = nid - root_idx;
                    i += 1;
                    let rule = self.get_rule(NodeId::from(nid), ctx);
                    assert_eq!(nt, rule.nonterm());
                    spans[rel].start = out.len();
                    match rule {
                        Rule::Plain(r) if r.nonterms.is_empty() => {
                            for child in &r.children {
                                match child {
                                    RuleChild::Term(data) => out.extend_from_slice(data),
                                    RuleChild::NTerm(_) => {
                                        unreachable!("PlainRule with empty nonterms contains NTerm")
                                    }
                                }
                            }
                            spans[rel].end = out.len();
                        }
                        Rule::Plain(r) => {
                            stack.reserve(r.children.len() + 1);
                            stack.push(SpanStep::ExitNode(rel));
                            for child in r.children.iter().rev() {
                                let op = match child {
                                    RuleChild::Term(data) => SpanStep::Term(data),
                                    RuleChild::NTerm(id) => SpanStep::EnterNode(*id),
                                };
                                stack.push(op);
                            }
                        }
                        Rule::RegExp(_) => {
                            out.extend_from_slice(self.get_custom_rule_data(NodeId::from(nid)));
                            spans[rel].end = out.len();
                        }
                        #[cfg(feature = "nautilus_py")]
                        Rule::Script(_) => {
                            out.clear();
                            spans.clear();
                            stack.clear();
                            return false;
                        }
                    }
                }
            }
            let Some(next) = stack.pop() else {
                break;
            };
            step = next;
        }
        assert_eq!(i, end, "tree subtree size does not match actual subtree");
        true
    }

    /// Splice `repl` into `self.rules[range]` and recompute `sizes`/`paren` reusing `parent_stack`.
    ///
    /// Truncates `self` to a consistent empty tree if recalculation panics.
    pub(crate) fn splice_rules_and_recalc_with_scratch<I>(
        &mut self,
        range: Range<usize>,
        repl: I,
        parent_stack: &mut Vec<(NTermId, NodeId)>,
        ctx: &Context,
    ) where
        I: IntoIterator<Item = RuleIdOrCustom>,
    {
        struct TruncateOnPanic<'a> {
            tree: &'a mut Tree,
            done: bool,
        }
        impl Drop for TruncateOnPanic<'_> {
            fn drop(&mut self) {
                if !self.done {
                    self.tree.truncate();
                }
            }
        }

        let mut guard = TruncateOnPanic {
            tree: self,
            done: false,
        };
        guard.tree.rules.splice(range, repl);
        let len = guard.tree.rules.len();
        guard.tree.sizes.clear();
        guard.tree.sizes.resize(len, 1);
        guard.tree.paren.resize(len, NodeId::from(0));
        if len != 0 {
            guard.tree.calc_parents_with_stack(ctx, parent_stack);
            guard.tree.calc_sizes_initialized();
        }
        guard.done = true;
    }

    fn calc_parents_with_stack(&mut self, ctx: &Context, stack: &mut Vec<(NTermId, NodeId)>) {
        let len = self.rules.len();
        if len == 0 {
            return;
        }
        stack.clear();
        stack.reserve(64.min(len));
        let rules = &self.rules[..len];
        let paren = &mut self.paren[..len];
        stack.push((ctx.get_rule(rules[0].id()).nonterm(), NodeId::from(0)));
        for (i, rule_or_custom) in rules.iter().enumerate() {
            let rule = ctx.get_rule(rule_or_custom.id());
            let nonterm = rule.nonterm();

            // This should never panic!
            let (nterm_id, node) = stack.pop().expect("Not a valid tree for unparsing!");
            if nterm_id == nonterm {
                paren[i] = node;
            } else {
                panic!("Not a valid tree for unparsing!");
            }
            let node_id = NodeId::from(i);
            for nonterm in rule.nonterms().iter().rev() {
                stack.push((*nonterm, node_id));
            }
        }
    }

    fn calc_sizes_initialized(&mut self) {
        let len = self.rules.len();
        let (paren, sizes) = (&self.paren[..len], &mut self.sizes[..len]);
        for i in (1..len).rev() {
            sizes[paren[i].to_i()] += sizes[i];
        }
    }

    fn slice(&self, from: NodeId, to: NodeId) -> &[RuleIdOrCustom] {
        &self.rules[from.into()..to.into()]
    }

    /// Get the parent of the given node
    #[must_use]
    pub fn get_parent(&self, n: NodeId) -> Option<NodeId> {
        if n == NodeId::from(0) {
            None
        } else {
            Some(self.paren[n.to_i()])
        }
    }

    /// Truncate the tree
    pub fn truncate(&mut self) {
        self.rules.clear();
        self.sizes.clear();
        self.paren.clear();
    }

    /// Generate a tree from a nonterminal
    pub fn generate_from_nt<R: Rand>(
        &mut self,
        rand: &mut R,
        start: NTermId,
        len: usize,
        ctx: &Context,
    ) {
        let ruleid = ctx.get_random_rule_for_nt(rand, start, len);
        self.generate_from_rule(rand, ruleid, len - 1, ctx);
    }

    /// Generate a tree from a rule
    pub fn generate_from_rule<R: Rand>(
        &mut self,
        rand: &mut R,
        ruleid: RuleId,
        max_len: usize,
        ctx: &Context,
    ) {
        let mut plain_or_script_rule = || {
            self.truncate();
            self.rules.push(RuleIdOrCustom::Rule(ruleid));
            self.sizes.push(0);
            self.paren.push(NodeId::from(0));
            ctx.get_rule(ruleid).generate(rand, self, ctx, max_len);
            self.sizes[0] = self.rules.len();
        };
        match ctx.get_rule(ruleid) {
            Rule::Plain(..) => plain_or_script_rule(),
            #[cfg(feature = "nautilus_py")]
            Rule::Script(..) => plain_or_script_rule(),
            Rule::RegExp(RegExpRule { hir, .. }) => {
                let rid = RuleIdOrCustom::Custom(ruleid, regex_mutator::generate(rand, hir));
                self.truncate();
                self.rules.push(rid);
                self.sizes.push(0);
                self.paren.push(NodeId::from(0));
                self.sizes[0] = self.rules.len();
            }
        }
    }

    /// Calculate recursions in the tree
    #[must_use]
    pub fn calc_recursions(&self, ctx: &Context) -> Option<Vec<RecursionInfo>> {
        RecursionInfo::find_all(self, ctx)
    }

    /// Calculate recursions in the tree, reusing caller-provided scratch buffers.
    #[must_use]
    pub(crate) fn calc_recursions_with_scratch(
        &self,
        ctx: &Context,
        scratch: &mut RecursionScratch,
    ) -> Option<Vec<RecursionInfo>> {
        RecursionInfo::find_all_with_scratch(self, ctx, scratch)
    }

    #[expect(dead_code)]
    fn find_recursions_iter(&self, ctx: &Context) -> Vec<(NodeId, NodeId)> {
        let mut found_recursions = Vec::new();
        //Only search for iterations for up to 10000 nodes
        for i in 1..cmp::min(self.size(), 10000) {
            let node_id = NodeId::from(self.size() - i);
            let current_nterm: NTermId = self.get_rule(node_id, ctx).nonterm();
            let mut current_node_id = self.paren[node_id.to_i()];
            let mut depth = 0;
            while current_node_id != NodeId::from(0) {
                if self.get_rule(current_node_id, ctx).nonterm() == current_nterm {
                    found_recursions.push((current_node_id, node_id));
                }
                current_node_id = self.paren[current_node_id.to_i()];
                if depth > 15 {
                    break;
                }
                depth += 1;
            }
        }
        found_recursions
    }
}

/// A mutation of a tree
#[derive(Debug)]
pub struct TreeMutation<'a> {
    /// The prefix of the mutation
    pub prefix: &'a [RuleIdOrCustom],
    /// The replacement part of the mutation
    pub repl: &'a [RuleIdOrCustom],
    /// The postfix of the mutation
    pub postfix: &'a [RuleIdOrCustom],
}

impl<'a> TreeMutation<'a> {
    /// Get the rule at the given node
    #[must_use]
    pub fn get_at(&self, n: NodeId) -> &'a RuleIdOrCustom {
        let i = n.to_i();
        let end0 = self.prefix.len();
        let end1 = end0 + self.repl.len();
        let end2 = end1 + self.postfix.len();
        if i < end0 {
            return &self.prefix[i];
        }
        if i < end1 {
            return &self.repl[i - end0];
        }
        if i < end2 {
            return &self.postfix[i - end1];
        }
        panic!("index out of bound for rule access");
    }
}

impl TreeLike for TreeMutation<'_> {
    fn get_rule_id(&self, n: NodeId) -> RuleId {
        self.get_at(n).id()
    }

    fn size(&self) -> usize {
        self.prefix.len() + self.repl.len() + self.postfix.len()
    }

    fn get_rule_or_custom(&self, n: NodeId) -> &RuleIdOrCustom {
        self.get_at(n)
    }

    fn to_tree(&self, ctx: &Context) -> Tree {
        let mut vec = Vec::with_capacity(self.size());
        vec.extend_from_slice(self.prefix);
        vec.extend_from_slice(self.repl);
        vec.extend_from_slice(self.postfix);
        Tree::from_rule_vec(vec, ctx)
    }

    fn get_rule<'c>(&self, n: NodeId, ctx: &'c Context) -> &'c Rule {
        ctx.get_rule(self.get_rule_id(n))
    }
    fn get_custom_rule_data(&self, n: NodeId) -> &[u8] {
        self.get_at(n).data()
    }
}

#[cfg(test)]
mod tests {
    use libafl_bolts::rands::StdRand;

    use super::{
        super::{context::Context, newtypes::NodeId},
        *,
    };

    fn calc_subtree_sizes_and_parents_rec_test(tree: &mut Tree, n: NodeId, ctx: &Context) -> usize {
        let mut cur = n + 1;
        let mut size = 1;
        for _ in 0..tree.get_rule(n, ctx).number_of_nonterms() {
            tree.paren[cur.to_i()] = n;
            let sub_size = calc_subtree_sizes_and_parents_rec_test(tree, cur, ctx);
            cur = cur + sub_size;
            size += sub_size;
        }
        tree.sizes[n.to_i()] = size;
        size
    }

    #[test]
    fn check_calc_sizes_iter() {
        let mut rand = StdRand::new();
        let mut ctx = Context::new();
        let _ = ctx.add_rule("C", b"c{B}c3");
        let _ = ctx.add_rule("B", b"b{A}b23");
        let _ = ctx.add_rule("A", b"aasdf {A}");
        let _ = ctx.add_rule("A", b"a2 {A}");
        let _ = ctx.add_rule("A", b"a sdf{A}");
        let _ = ctx.add_rule("A", b"a 34{A}");
        let _ = ctx.add_rule("A", b"adfe {A}");
        let _ = ctx.add_rule("A", b"a32");
        ctx.initialize(50);
        let mut tree = Tree::from_rule_vec(vec![], &ctx);
        for _ in 0..100 {
            tree.truncate();
            tree.generate_from_nt(&mut rand, ctx.nt_id("C"), 50, &ctx);
            calc_subtree_sizes_and_parents_rec_test(&mut tree, NodeId::from(0), &ctx);
            let vec1 = tree.sizes.clone();
            tree.sizes.fill(1);
            tree.calc_sizes_initialized();
            let vec2 = tree.sizes.clone();
            assert_eq!(vec1, vec2);
        }
    }

    #[test]
    fn check_calc_paren_iter() {
        let mut rand = StdRand::new();
        let mut ctx = Context::new();
        let _ = ctx.add_rule("C", b"c{B}c3");
        let _ = ctx.add_rule("B", b"b{A}b23");
        let _ = ctx.add_rule("A", b"aasdf {A}");
        let _ = ctx.add_rule("A", b"a2 {A}");
        let _ = ctx.add_rule("A", b"a sdf{A}");
        let _ = ctx.add_rule("A", b"a 34{A}");
        let _ = ctx.add_rule("A", b"adfe {A}");
        let _ = ctx.add_rule("A", b"a32");
        ctx.initialize(50);
        let mut tree = Tree::from_rule_vec(vec![], &ctx);
        let mut stack = Vec::new();
        for _ in 0..100 {
            tree.truncate();
            tree.generate_from_nt(&mut rand, ctx.nt_id("C"), 50, &ctx);
            calc_subtree_sizes_and_parents_rec_test(&mut tree, NodeId::from(0), &ctx);
            let vec1 = tree.paren.clone();
            tree.calc_parents_with_stack(&ctx, &mut stack);
            let vec2 = tree.paren.clone();
            assert_eq!(vec1, vec2);
        }
    }

    #[test]
    fn check_unparse_iter() {
        let mut rand = StdRand::new();
        let mut ctx = Context::new();
        let _ = ctx.add_rule("C", b"c{B}c3");
        let _ = ctx.add_rule("B", b"b{A}b23");
        let _ = ctx.add_rule("A", b"aasdf {A}");
        let _ = ctx.add_rule("A", b"a2 {A}");
        let _ = ctx.add_rule("A", b"a sdf{A}");
        let _ = ctx.add_rule("A", b"a 34{A}");
        let _ = ctx.add_rule("A", b"adfe {A}");
        let _ = ctx.add_rule("A", b"a32");
        ctx.initialize(50);
        let mut tree = Tree::from_rule_vec(vec![], &ctx);
        for _ in 0..100 {
            tree.truncate();
            tree.generate_from_nt(&mut rand, ctx.nt_id("C"), 50, &ctx);
            let mut vec1 = vec![];
            let mut vec2 = vec![];
            tree.unparse(NodeId::from(0), &ctx, &mut vec1);
            tree.unparse(NodeId::from(0), &ctx, &mut vec2);
            assert_eq!(vec1, vec2);
        }
    }

    #[test]
    fn check_find_recursions() {
        let mut rand = StdRand::new();
        let mut ctx = Context::new();
        let _ = ctx.add_rule("C", b"c{B}c");
        let _ = ctx.add_rule("B", b"b{A}b");
        let _ = ctx.add_rule("A", b"a {A}");
        let _ = ctx.add_rule("A", b"a {A}");
        let _ = ctx.add_rule("A", b"a {A}");
        let _ = ctx.add_rule("A", b"a {A}");
        let _ = ctx.add_rule("A", b"a {A}");
        let _ = ctx.add_rule("A", b"a");
        ctx.initialize(20);
        let mut tree = Tree::from_rule_vec(vec![], &ctx);
        let mut some_recursions = false;
        for _ in 0..100 {
            tree.truncate();
            tree.generate_from_nt(&mut rand, ctx.nt_id("C"), 20, &ctx);
            if let Some(recursions) = tree.calc_recursions(&ctx) {
                assert_ne!(recursions.len(), 0);
                for recursion_info in recursions {
                    for offset in 0..recursion_info.get_number_of_recursions() {
                        let tuple = recursion_info.get_recursion_pair_by_offset(offset);
                        some_recursions = true;
                        assert!(tuple.0.to_i() < tuple.1.to_i());
                    }
                }
            }
        }
        assert!(some_recursions);
    }

    type RecursionGroup = (usize, Vec<(usize, usize, usize)>);

    fn collect_recursion_groups(
        infos: Vec<RecursionInfo>,
        tree: &Tree,
        ctx: &Context,
    ) -> Vec<RecursionGroup> {
        let mut groups: Vec<RecursionGroup> = infos
            .into_iter()
            .map(|info| {
                let count = info.get_number_of_recursions();
                assert!(count > 0);
                let depths = info.depths();
                assert_eq!(depths.len(), count);
                let first_nt = tree
                    .get_rule(info.get_recursion_pair_by_offset(0).0, ctx)
                    .nonterm();
                let entries = (0..count)
                    .map(|off| {
                        let (p, n) = info.get_recursion_pair_by_offset(off);
                        assert_eq!(tree.get_rule(p, ctx).nonterm(), first_nt);
                        assert_eq!(tree.get_rule(n, ctx).nonterm(), first_nt);
                        (p.to_i(), n.to_i(), depths[off])
                    })
                    .collect();
                (first_nt.to_i(), entries)
            })
            .collect();
        groups.sort_unstable_by_key(|&(nt, _)| nt);
        groups
    }

    #[test]
    fn calc_recursions_matches_per_nt() {
        let mut rand = StdRand::with_seed(0x5EED);
        let mut ctx = Context::new();
        ctx.add_rule("S", b"({S}+{E})");
        ctx.add_rule("S", b"[{E}]");
        ctx.add_rule("E", b"{E},{A}");
        ctx.add_rule("E", b"{A}");
        ctx.add_rule("A", b"a({A})");
        ctx.add_rule("A", b"x");
        ctx.initialize(25);
        let mut tree = Tree::from_rule_vec(vec![], &ctx);
        let mut scratch = RecursionScratch::new();
        let mut saw_multi_nt = false;
        for _ in 0..50 {
            tree.truncate();
            tree.generate_from_nt(&mut rand, ctx.nt_id("S"), 25, &ctx);
            let fast_groups = collect_recursion_groups(
                tree.calc_recursions(&ctx).unwrap_or_default(),
                &tree,
                &ctx,
            );
            let scratch_groups = collect_recursion_groups(
                tree.calc_recursions_with_scratch(&ctx, &mut scratch)
                    .unwrap_or_default(),
                &tree,
                &ctx,
            );
            assert!(scratch.is_clean());
            let ref_infos = (0..ctx.num_nts())
                .filter_map(|i| RecursionInfo::new(&tree, NTermId::from(i), &ctx))
                .collect();
            let ref_groups = collect_recursion_groups(ref_infos, &tree, &ctx);
            assert_eq!(fast_groups, ref_groups);
            assert_eq!(scratch_groups, ref_groups);
            saw_multi_nt |= ref_groups.len() >= 2;
        }
        assert!(saw_multi_nt);
    }

    #[test]
    fn calc_recursions_large_grammar_small_tree() {
        let mut ctx = Context::new();
        let s_e = ctx.add_rule("S", b"({E})");
        let s_pair = ctx.add_rule("S", b"{E}{E}");
        let s_leaf = ctx.add_term_rule("S", b"s");
        let e_e = ctx.add_rule("E", b"[{E}]");
        let e_s = ctx.add_rule("E", b"<{S}>");
        let e_leaf = ctx.add_term_rule("E", b"e");
        for i in 0..1000 {
            ctx.add_term_rule(&format!("U{i}"), b"u");
        }
        ctx.initialize(15);

        let mut scratch = RecursionScratch::new();
        let tree = Tree::from_rule_vec(
            vec![
                RuleIdOrCustom::Rule(s_e),
                RuleIdOrCustom::Rule(e_e),
                RuleIdOrCustom::Rule(e_s),
                RuleIdOrCustom::Rule(s_leaf),
            ],
            &ctx,
        );
        // Ensure standalone `calc_recursions` takes the sparse HashMap path.
        assert!(tree.size() * 4 < ctx.num_nts());

        let sparse_groups = collect_recursion_groups(
            tree.calc_recursions(&ctx).expect("has recursions"),
            &tree,
            &ctx,
        );
        let scratch_groups = collect_recursion_groups(
            tree.calc_recursions_with_scratch(&ctx, &mut scratch)
                .expect("has recursions"),
            &tree,
            &ctx,
        );
        assert!(scratch.is_clean());
        assert_eq!(scratch.latest_len(), ctx.num_nts());

        let ref_infos = [ctx.nt_id("S"), ctx.nt_id("E")]
            .into_iter()
            .filter_map(|nt| RecursionInfo::new(&tree, nt, &ctx))
            .collect();
        let ref_groups = collect_recursion_groups(ref_infos, &tree, &ctx);
        assert_eq!(ref_groups.len(), 2);
        assert_eq!(sparse_groups, ref_groups);
        assert_eq!(scratch_groups, ref_groups);

        // Sibling `E` subtrees must pop and remove the first `E` (no spurious recursion).
        let siblings = Tree::from_rule_vec(
            vec![
                RuleIdOrCustom::Rule(s_pair),
                RuleIdOrCustom::Rule(e_e),
                RuleIdOrCustom::Rule(e_leaf),
                RuleIdOrCustom::Rule(e_leaf),
            ],
            &ctx,
        );
        let sib_groups = collect_recursion_groups(
            siblings.calc_recursions(&ctx).expect("has one E recursion"),
            &siblings,
            &ctx,
        );
        assert_eq!(sib_groups, vec![(ctx.nt_id("E").to_i(), vec![(1, 2, 2)])]);

        // Non-recursive tree after a recursive tree must return None without stale scratch state.
        let flat = Tree::from_rule_vec(vec![RuleIdOrCustom::Rule(s_leaf)], &ctx);
        assert!(flat.calc_recursions(&ctx).is_none());
        assert!(
            flat.calc_recursions_with_scratch(&ctx, &mut scratch)
                .is_none()
        );
        assert!(scratch.is_clean());
    }

    #[test]
    #[should_panic(expected = "tree subtree size exceeds tree length")]
    fn calc_recursions_rejects_overflowing_subtree_size() {
        let mut ctx = Context::new();
        let s_rec = ctx.add_rule("S", b"({S})");
        let s_leaf = ctx.add_term_rule("S", b"x");
        let mut tree = Tree::from_rule_vec(
            vec![RuleIdOrCustom::Rule(s_rec), RuleIdOrCustom::Rule(s_leaf)],
            &ctx,
        );
        tree.sizes[1] = usize::MAX;
        let _ = tree.calc_recursions(&ctx);
    }

    #[test]
    fn unparse_subtree_spans_matches_per_node_unparse() {
        let mut rand = StdRand::with_seed(0x00C0_FFEE);
        let mut ctx = Context::new();
        ctx.add_rule("S", b"({S}+{E})");
        ctx.add_rule("S", b"[{E}]");
        ctx.add_rule("E", b"{E},{A}");
        ctx.add_rule("E", b"{A}");
        ctx.add_rule("A", b"a({A})");
        ctx.add_rule("A", b"x");
        ctx.initialize(25);
        let mut tree = Tree::from_rule_vec(vec![], &ctx);
        let mut out = Vec::new();
        let mut spans = Vec::new();
        let mut stack = Vec::new();
        for _ in 0..20 {
            tree.truncate();
            tree.generate_from_nt(&mut rand, ctx.nt_id("S"), 25, &ctx);
            for root in 0..tree.size() {
                assert!(tree.unparse_subtree_spans(
                    NodeId::from(root),
                    &ctx,
                    &mut out,
                    &mut spans,
                    &mut stack,
                ));
                assert!(stack.is_empty());
                assert_eq!(spans.len(), tree.sizes[root]);
                for (offset, span) in spans.iter().enumerate() {
                    assert_eq!(
                        &out[span.clone()],
                        tree.unparse_node_to_vec(NodeId::from(root + offset), &ctx)
                    );
                }
            }
        }
    }

    #[test]
    fn unparse_subtree_spans_terminal_and_regexp() {
        let mut ctx = Context::new();
        ctx.add_rule("S", b"[{R}]");
        ctx.add_regex("R", "[a-z]+");
        let lit = ctx.add_term_rule("T", b"hello");
        let empty_lit = ctx.add_term_rule("T", b"");
        ctx.initialize(10);

        let mut out = Vec::new();
        let mut spans = Vec::new();
        let mut stack = Vec::new();

        // Terminal plain rules take the fast path without allocating on `stack`.
        let leaf = Tree::from_rule_vec(vec![RuleIdOrCustom::Rule(lit)], &ctx);
        assert!(leaf.unparse_subtree_spans(
            NodeId::from(0),
            &ctx,
            &mut out,
            &mut spans,
            &mut stack,
        ));
        assert_eq!(out, b"hello");
        assert_eq!(spans, core::slice::from_ref(&(0..5)));
        assert_eq!(stack.capacity(), 0);

        let mut rand = StdRand::with_seed(42);
        let mut tree = Tree::from_rule_vec(vec![], &ctx);
        tree.generate_from_nt(&mut rand, ctx.nt_id("S"), 10, &ctx);
        assert!(tree.unparse_subtree_spans(
            NodeId::from(0),
            &ctx,
            &mut out,
            &mut spans,
            &mut stack,
        ));
        assert_ne!(out, b"");
        assert!(stack.is_empty());
        assert_eq!(spans.len(), tree.size());
        for (i, span) in spans.iter().enumerate() {
            assert_eq!(
                &out[span.clone()],
                tree.unparse_node_to_vec(NodeId::from(i), &ctx)
            );
        }

        // Reusing non-empty buffers on an empty terminal clears prior output and spans.
        let empty_leaf = Tree::from_rule_vec(vec![RuleIdOrCustom::Rule(empty_lit)], &ctx);
        assert!(empty_leaf.unparse_subtree_spans(
            NodeId::from(0),
            &ctx,
            &mut out,
            &mut spans,
            &mut stack,
        ));
        assert_eq!(out, b"");
        assert_eq!(spans, core::slice::from_ref(&(0..0)));
        assert!(stack.is_empty());
    }

    #[test]
    #[should_panic(expected = "tree subtree size does not match actual subtree")]
    fn unparse_subtree_spans_rejects_oversized_subtree() {
        let mut ctx = Context::new();
        let pair = ctx.add_rule("S", b"{A}{A}");
        let leaf = ctx.add_term_rule("A", b"x");
        let mut tree = Tree::from_rule_vec(
            vec![
                RuleIdOrCustom::Rule(pair),
                RuleIdOrCustom::Rule(leaf),
                RuleIdOrCustom::Rule(leaf),
            ],
            &ctx,
        );
        // Still <= tree.rules.len(), but strictly larger than node 1's actual 1-node subtree.
        tree.sizes[1] = 2;
        let mut out = Vec::new();
        let mut spans = Vec::new();
        let mut stack = Vec::new();
        let _ = tree.unparse_subtree_spans(NodeId::from(1), &ctx, &mut out, &mut spans, &mut stack);
    }
}
