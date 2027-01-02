// core::io::Cursor is unstable (core_io), so we keep using std::io here.
#![allow(clippy::std_instead_of_core)]

use alloc::vec::Vec;
use core::{cell::Cell, cmp, marker::Sized, mem, ops::Range};
#[cfg(feature = "nautilus_py")]
use std::io::Cursor;
use std::{
    io::{Write, stdout},
    thread::LocalKey,
};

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
    recursion_info::RecursionInfo,
    rule::{PlainRule, RegExpRule, Rule, RuleChild, RuleIdOrCustom},
};

/// Maximum retained capacity of thread-local scratch stacks to bound peak memory use.
const MAX_REUSABLE_VEC_CAP: usize = 65_536;

/// RAII guard borrowing a thread-local scratch [`Vec`] and returning it cleared on drop.
struct ReusableVec<T: 'static> {
    slot: &'static LocalKey<Cell<Vec<T>>>,
    vec: Vec<T>,
}

impl<T: 'static> ReusableVec<T> {
    #[inline]
    fn take(slot: &'static LocalKey<Cell<Vec<T>>>) -> Self {
        let mut vec = slot.try_with(Cell::take).unwrap_or_default();
        vec.clear();
        Self { slot, vec }
    }
}

impl<T: 'static> Drop for ReusableVec<T> {
    fn drop(&mut self) {
        self.vec.clear();
        if self.vec.capacity() <= MAX_REUSABLE_VEC_CAP
            && self
                .slot
                .try_with(|cell| cell.set(mem::take(&mut self.vec)))
                .is_err()
        {
            // Thread-local storage is already destroyed during thread teardown;
            // release the scratch allocation cleanly instead of panicking.
            self.vec = Vec::new();
        }
    }
}

/// Pending child frame while computing parent links over a preorder rule slice.
#[derive(Copy, Clone)]
struct ParentFrame {
    nonterm: NTermId,
    parent: NodeId,
}

#[derive(Copy, Clone)]
struct CompactRuleId(u32);

impl CompactRuleId {
    #[inline]
    fn from_rule_id(rule_id: RuleId) -> Self {
        Self(u32::try_from(rule_id.to_i()).expect("rule_id exceeds u32::MAX"))
    }

    #[inline]
    fn into_rule_id(self) -> RuleId {
        RuleId::from(self.0 as usize)
    }
}

#[derive(Copy, Clone)]
struct RuleChildIdx(u32);

impl RuleChildIdx {
    #[inline]
    fn from_index(index: usize) -> Self {
        Self(u32::try_from(index).expect("rule child index exceeds u32::MAX"))
    }

    #[inline]
    fn as_usize(self) -> usize {
        self.0 as usize
    }
}

/// Compact, strongly-typed reference to a terminal child inside a [`PlainRule`].
#[derive(Copy, Clone)]
struct PlainTermRef {
    rule_id: CompactRuleId,
    child_idx: RuleChildIdx,
}

impl PlainTermRef {
    #[inline]
    fn new(rule_id: RuleId, child_idx: usize) -> Self {
        Self {
            rule_id: CompactRuleId::from_rule_id(rule_id),
            child_idx: RuleChildIdx::from_index(child_idx),
        }
    }

    #[inline]
    fn bytes(self, ctx: &Context) -> &[u8] {
        let Rule::Plain(r) = ctx.get_rule(self.rule_id.into_rule_id()) else {
            unreachable!();
        };
        let RuleChild::Term(data) = &r.children[self.child_idx.as_usize()] else {
            unreachable!();
        };
        data
    }
}

/// A step in the unparsing process
enum UnparseStep {
    Term(PlainTermRef),
    Nonterm(NTermId),
    #[cfg(feature = "nautilus_py")]
    Script(usize, Py<PyAny>),
    #[cfg(feature = "nautilus_py")]
    PushBuffer(),
}

#[cfg(all(target_pointer_width = "64", not(feature = "nautilus_py")))]
const _: () = assert!(size_of::<UnparseStep>() == 16);

std::thread_local! {
    static UNPARSE_STACK: Cell<Vec<UnparseStep>> = const { Cell::new(Vec::new()) };
    static PARENT_STACK: Cell<Vec<ParentFrame>> = const { Cell::new(Vec::new()) };
}

struct Unparser<'tree, 'ctx, W: Write, T: TreeLike> {
    tree: &'tree T,
    stack: ReusableVec<UnparseStep>,
    #[cfg(feature = "nautilus_py")]
    buffers: Vec<Cursor<Vec<u8>>>,
    w: W,
    i: usize,
    ctx: &'ctx Context,
}

impl<'tree, 'ctx, W: Write, T: TreeLike> Unparser<'tree, 'ctx, W, T> {
    fn new(nid: NodeId, w: W, tree: &'tree T, ctx: &'ctx Context) -> Self {
        let i = nid.to_i();
        let nt = tree.get_rule(NodeId::from(i), ctx).nonterm();
        let mut stack = ReusableVec::take(&UNPARSE_STACK);
        stack.vec.push(UnparseStep::Nonterm(nt));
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

    #[inline]
    fn unparse_step(&mut self) -> bool {
        match self.stack.vec.pop() {
            Some(UnparseStep::Term(term)) => self.write(term.bytes(self.ctx)),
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
        let rule_id = self.tree.get_rule_id(nid);
        let rule = self.ctx.get_rule(rule_id);
        assert_eq!(nt, rule.nonterm());
        self.i += 1;
        match rule {
            Rule::Plain(r) => self.next_plain(rule_id, r),
            #[cfg(feature = "nautilus_py")]
            Rule::Script(r) => self.next_script(r),
            Rule::RegExp(_) => self.next_regexp(self.tree.get_custom_rule_data(nid)),
        }
    }

    #[inline]
    fn next_plain(&mut self, rule_id: RuleId, r: &'ctx PlainRule) {
        let mut first_nonterm = 0;
        while let Some(RuleChild::Term(data)) = r.children.get(first_nonterm) {
            self.write(data);
            first_nonterm += 1;
        }
        for (offset, rule_child) in r.children[first_nonterm..].iter().enumerate().rev() {
            let op = match rule_child {
                RuleChild::Term(_) => {
                    UnparseStep::Term(PlainTermRef::new(rule_id, first_nonterm + offset))
                }
                RuleChild::NTerm(id) => UnparseStep::Nonterm(*id),
            };
            self.stack.vec.push(op);
        }
    }

    #[cfg(feature = "nautilus_py")]
    fn next_script(&mut self, r: &ScriptRule) {
        Python::attach(|py| {
            self.stack.vec.push(UnparseStep::Script(
                r.nonterms.len(),
                r.script.clone_ref(py),
            ));
        });
        for nterm in r.nonterms.iter().rev() {
            self.stack.vec.push(UnparseStep::Nonterm(*nterm));
            self.stack.vec.push(UnparseStep::PushBuffer());
        }
    }

    #[inline]
    fn next_regexp(&mut self, data: &'tree [u8]) {
        self.write(data);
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
        if self.size() == 0 {
            return;
        }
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
        let len = rules.len();
        let sizes = vec![1; len];
        let paren = vec![NodeId::from(0); len];
        let mut res = Tree {
            rules,
            sizes,
            paren,
        };
        if len > 0 {
            let root_nonterm = ctx.get_rule(res.rules[0].id()).nonterm();
            res.calc_parents_range(0..len, NodeId::from(0), root_nonterm, ctx);
            res.calc_sizes_range_filled(0..len);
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

    /// Replace the rules in `range` with `repl`
    pub(crate) fn splice(
        &mut self,
        range: Range<usize>,
        repl: impl IntoIterator<Item = RuleIdOrCustom>,
        ctx: &Context,
    ) {
        let old_total = self.rules.len();
        let start = range.start;
        let end = range.end;
        let is_single_subtree = self.sizes.len() == old_total
            && self.paren.len() == old_total
            && start > 0
            && start < old_total
            && end > start
            && end <= old_total
            && end - start == self.sizes[start];
        let expected_nonterm =
            is_single_subtree.then(|| ctx.get_rule(self.rules[start].id()).nonterm());

        self.rules.splice(range, repl);
        let new_total = self.rules.len();
        let old_len = end - start;
        let repl_len = new_total - (old_total - old_len);
        let new_end = start + repl_len;

        let Some(expected_nonterm) = expected_nonterm.filter(|_| repl_len > 0) else {
            self.sizes.resize(new_total, 0);
            self.paren.resize(new_total, 0.into());
            self.calc_subtree_sizes_and_parents(ctx);
            return;
        };

        let root_parent = self.paren[start];
        if new_total > old_total {
            self.sizes.resize(new_total, 1);
            self.paren.resize(new_total, 0.into());
            self.sizes.copy_within(end..old_total, new_end);
            self.paren.copy_within(end..old_total, new_end);
        } else if new_total < old_total {
            self.sizes.copy_within(end..old_total, new_end);
            self.paren.copy_within(end..old_total, new_end);
            self.sizes.truncate(new_total);
            self.paren.truncate(new_total);
        }

        self.calc_parents_range(start..new_end, root_parent, expected_nonterm, ctx);
        self.sizes[start..new_end].fill(1);
        self.calc_sizes_range_filled(start..new_end);

        if repl_len != old_len {
            let delta = repl_len.wrapping_sub(old_len);
            let mut cur = start;
            while cur > 0 {
                cur = self.paren[cur].to_i();
                self.sizes[cur] = self.sizes[cur].wrapping_add(delta);
            }
            for p in &mut self.paren[new_end..] {
                if p.to_i() >= end {
                    *p = NodeId::from(p.to_i().wrapping_add(delta));
                }
            }
        }
    }

    fn calc_subtree_sizes_and_parents(&mut self, ctx: &Context) {
        self.calc_parents(ctx);
        self.calc_sizes();
    }

    fn calc_parents(&mut self, ctx: &Context) {
        let len = self.size();
        if len == 0 {
            return;
        }
        let root_nonterm = ctx.get_rule(self.rules[0].id()).nonterm();
        self.calc_parents_range(0..len, NodeId::from(0), root_nonterm, ctx);
    }

    fn calc_parents_range(
        &mut self,
        range: Range<usize>,
        root_parent: NodeId,
        expected_nonterm: NTermId,
        ctx: &Context,
    ) {
        if range.is_empty() {
            return;
        }
        let mut stack = ReusableVec::take(&PARENT_STACK);
        stack.vec.push(ParentFrame {
            nonterm: expected_nonterm,
            parent: root_parent,
        });
        for i in range {
            let rule = ctx.get_rule(self.rules[i].id());
            // This should never panic!
            let frame = stack.vec.pop().expect("Not a valid tree for unparsing!");
            assert_eq!(
                frame.nonterm,
                rule.nonterm(),
                "Not a valid tree for unparsing!"
            );
            self.paren[i] = frame.parent;
            let parent = NodeId::from(i);
            for &nt in rule.nonterms().iter().rev() {
                stack.vec.push(ParentFrame {
                    nonterm: nt,
                    parent,
                });
            }
        }
        assert!(stack.vec.is_empty(), "Not a valid tree for unparsing!");
    }

    fn calc_sizes(&mut self) {
        self.sizes.fill(1);
        self.calc_sizes_range_filled(0..self.size());
    }

    fn calc_sizes_range_filled(&mut self, range: Range<usize>) {
        for i in (range.start + 1..range.end).rev() {
            self.sizes[self.paren[i].to_i()] += self.sizes[i];
        }
    }

    pub(crate) fn slice(&self, from: NodeId, to: NodeId) -> &[RuleIdOrCustom] {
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

    /// Clear cached sizes and parents and drain all rules from the tree.
    pub(crate) fn drain_rules(&mut self) -> alloc::vec::Drain<'_, RuleIdOrCustom> {
        self.sizes.clear();
        self.paren.clear();
        self.rules.drain(..)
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
        let recursions = RecursionInfo::find_all(self, ctx);
        (!recursions.is_empty()).then_some(recursions)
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
            tree.calc_sizes();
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
        for _ in 0..100 {
            tree.truncate();
            tree.generate_from_nt(&mut rand, ctx.nt_id("C"), 50, &ctx);
            calc_subtree_sizes_and_parents_rec_test(&mut tree, NodeId::from(0), &ctx);
            let vec1 = tree.paren.clone();
            tree.calc_parents(&ctx);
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

    #[test]
    fn check_splice_matches_rebuild() {
        let mut rand = StdRand::with_seed(1);
        let mut ctx = Context::new();
        let _ = ctx.add_rule("S", b"({S}{A})");
        let _ = ctx.add_rule("S", b"s");
        let _ = ctx.add_rule("A", b"[{A}]");
        let _ = ctx.add_rule("A", b"a");
        ctx.initialize(30);

        let mut tree = Tree::from_rule_vec(vec![], &ctx);
        tree.generate_from_nt(&mut rand, ctx.nt_id("S"), 30, &ctx);
        let mut repl = Tree::from_rule_vec(vec![], &ctx);
        for _ in 0..50 {
            let start = rand.below(core::num::NonZero::new(tree.size()).unwrap());
            let end = start + tree.subtree_size(NodeId::from(start));
            let nt = tree.get_rule(NodeId::from(start), &ctx).nonterm();
            let len = ctx.get_random_len_for_nt(&nt);
            repl.generate_from_nt(&mut rand, nt, len, &ctx);
            tree.splice(start..end, repl.drain_rules(), &ctx);

            let rebuilt = Tree::from_rule_vec(tree.rules.clone(), &ctx);
            assert_eq!(tree.sizes, rebuilt.sizes);
            assert_eq!(tree.paren, rebuilt.paren);
            assert_eq!(tree.unparse_to_vec(&ctx), rebuilt.unparse_to_vec(&ctx));
        }
    }

    #[test]
    fn check_splice_recovers_from_stale_metadata() {
        let mut ctx = Context::new();
        let r_s_rec = ctx.add_rule("S", b"({S}{A})");
        let r_s_leaf = ctx.add_rule("S", b"s");
        let r_a_leaf = ctx.add_rule("A", b"a");
        ctx.initialize(10);

        let initial = || {
            Tree::from_rule_vec(
                vec![
                    RuleIdOrCustom::Rule(r_s_rec),
                    RuleIdOrCustom::Rule(r_s_leaf),
                    RuleIdOrCustom::Rule(r_a_leaf),
                ],
                &ctx,
            )
        };
        let replacement = [
            RuleIdOrCustom::Rule(r_s_rec),
            RuleIdOrCustom::Rule(r_s_leaf),
            RuleIdOrCustom::Rule(r_a_leaf),
        ];

        // Case 1: cleared sizes/paren
        let mut tree = initial();
        tree.sizes.clear();
        tree.paren.clear();
        tree.splice(1..2, replacement.clone(), &ctx);
        let rebuilt = Tree::from_rule_vec(tree.rules.clone(), &ctx);
        assert_eq!(tree.sizes, rebuilt.sizes);
        assert_eq!(tree.paren, rebuilt.paren);

        // Case 2: overflowing stale sizes entry
        let mut tree = initial();
        tree.sizes[1] = usize::MAX;
        tree.splice(1..2, replacement.clone(), &ctx);
        let rebuilt = Tree::from_rule_vec(tree.rules.clone(), &ctx);
        assert_eq!(tree.sizes, rebuilt.sizes);
        assert_eq!(tree.paren, rebuilt.paren);

        // Case 3: truncated paren with matching sizes
        let mut tree = initial();
        tree.paren.pop();
        tree.splice(1..2, replacement, &ctx);
        let rebuilt = Tree::from_rule_vec(tree.rules.clone(), &ctx);
        assert_eq!(tree.sizes, rebuilt.sizes);
        assert_eq!(tree.paren, rebuilt.paren);
    }

    #[test]
    #[should_panic(expected = "Not a valid tree for unparsing!")]
    fn check_splice_mismatched_nonterm_panics() {
        let mut ctx = Context::new();
        let r_s_rec = ctx.add_rule("S", b"({S}{A})");
        let r_s_leaf = ctx.add_rule("S", b"s");
        let r_a_leaf = ctx.add_rule("A", b"a");
        ctx.initialize(10);

        let mut tree = Tree::from_rule_vec(
            vec![
                RuleIdOrCustom::Rule(r_s_rec),
                RuleIdOrCustom::Rule(r_s_leaf),
                RuleIdOrCustom::Rule(r_a_leaf),
            ],
            &ctx,
        );
        // Node 1 expects nonterminal S, not A; incremental splice must still validate it.
        tree.splice(1..2, [RuleIdOrCustom::Rule(r_a_leaf)], &ctx);
    }
}
