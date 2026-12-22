use alloc::{
    borrow::ToOwned,
    boxed::Box,
    string::{String, ToString},
    vec::Vec,
};
use core::num::NonZero;
use std::sync::OnceLock;

use hashbrown::HashMap;
use libafl_bolts::{
    Error, nonzero,
    rands::{Rand, RomuDuoJrRand},
};
#[cfg(feature = "nautilus_py")]
use pyo3::prelude::{Py, PyAny};

use super::{
    newtypes::{NTermId, RuleId},
    rule::{Rule, RuleIdOrCustom},
    tree::Tree,
};

/// Exclusive upper bound for the short-rule inclusion roll (`0..=99`).
const SHORT_RULE_PROB_BOUND: NonZero<usize> = nonzero!(100);
/// Because `rand.below(SHORT_RULE_PROB_BOUND)` yields at most `99`, any threshold at or above this
/// value always satisfies `roll <= p_include_short_rules`.
const SHORT_RULE_ALWAYS_INCLUDE: usize = SHORT_RULE_PROB_BOUND.get() - 1;

/// The context for the grammar, containing rules and other metadata
#[derive(Debug, Clone)]
pub struct Context {
    rules: Vec<Rule>,
    nts_to_rules: Vec<Vec<RuleId>>,
    nt_ids_to_name: Vec<String>,
    names_to_nt_id: HashMap<String, NTermId>,
    rules_to_min_size: Vec<Option<NonZero<usize>>>,
    nts_to_min_size: Vec<Option<NonZero<usize>>>,
    rules_to_num_options: Vec<usize>,
    nts_to_num_options: Vec<usize>,
    max_len: usize,
    regex_cache: OnceLock<Vec<OnceLock<Box<regex::bytes::Regex>>>>,
}

impl Default for Context {
    fn default() -> Self {
        Self::new()
    }
}

impl Context {
    /// Create a new [`Context`]
    #[must_use]
    pub fn new() -> Self {
        Context {
            rules: vec![],
            nts_to_rules: vec![],
            nt_ids_to_name: vec![],
            names_to_nt_id: HashMap::new(),
            rules_to_min_size: vec![],
            nts_to_min_size: vec![],
            rules_to_num_options: vec![],
            nts_to_num_options: vec![],
            max_len: 0,
            regex_cache: OnceLock::new(),
        }
    }

    #[must_use]
    #[inline]
    pub(crate) fn num_nts(&self) -> usize {
        self.nt_ids_to_name.len()
    }

    /// Return the lazily compiled byte regex for a [`Rule::RegExp`] rule, caching it across parses.
    pub(crate) fn get_or_compile_regex(
        &self,
        rule_id: RuleId,
    ) -> Result<&regex::bytes::Regex, Error> {
        let Rule::RegExp(rule) = self.get_rule(rule_id) else {
            return Err(Error::illegal_argument(format!(
                "Rule {} is not a RegExp rule",
                rule_id.to_i()
            )));
        };
        let cache = self.regex_cache.get_or_init(|| {
            let mut slots = Vec::with_capacity(self.rules.len());
            slots.resize_with(self.rules.len(), OnceLock::new);
            slots
        });
        let slot = &cache[rule_id.to_i()];
        if let Some(re) = slot.get() {
            return Ok(re);
        }
        let re_str = rule.hir.to_string();
        let compiled = regex::bytes::Regex::new(&re_str)
            .map_err(|e| Error::illegal_argument(format!("Invalid regex: {e}")))?;
        Ok(slot.get_or_init(|| Box::new(compiled)))
    }

    #[cfg(test)]
    pub(crate) fn cached_regex(&self, rule_id: RuleId) -> Option<&regex::bytes::Regex> {
        self.regex_cache
            .get()
            .and_then(|slots| slots.get(rule_id.to_i()))
            .and_then(OnceLock::get)
            .map(Box::as_ref)
    }

    /// Initialize the context with a maximum length
    pub fn initialize(&mut self, max_len: usize) {
        self.calc_min_len();
        self.calc_num_options();
        self.max_len = max_len + 2;
    }

    /// Get a rule by ID
    #[must_use]
    #[inline]
    pub fn get_rule(&self, r: RuleId) -> &Rule {
        let id: usize = r.into();
        &self.rules[id]
    }

    /// Get the nonterminal ID for a rule
    #[must_use]
    #[inline]
    pub fn get_nt(&self, r: &RuleIdOrCustom) -> NTermId {
        self.get_rule(r.id()).nonterm()
    }

    /// Get the number of children (nonterminals) for a rule
    #[must_use]
    #[inline]
    pub fn get_num_children(&self, r: &RuleIdOrCustom) -> usize {
        self.get_rule(r.id()).number_of_nonterms()
    }

    fn push_rule(&mut self, rule: Rule) -> RuleId {
        let rid = RuleId::from(self.rules.len());
        let ntid = rule.nonterm();
        self.rules.push(rule);
        self.nts_to_rules[ntid.to_i()].push(rid);
        // `self.rules` is strictly append-only, so extend an initialized cache in place
        // instead of discarding already-compiled regexes.
        if let Some(slots) = self.regex_cache.get_mut() {
            slots.push(OnceLock::new());
        }
        rid
    }

    /// Add a rule to the context
    pub fn add_rule(&mut self, nt: &str, format: &[u8]) -> RuleId {
        let rule = Rule::from_format(self, nt, format);
        self.push_rule(rule)
    }

    /// Add a script rule to the context
    #[cfg(feature = "nautilus_py")]
    pub fn add_script(&mut self, nt: &str, nts: &[String], script: Py<PyAny>) -> RuleId {
        let rule = Rule::from_script(self, nt, nts, script);
        self.push_rule(rule)
    }

    /// Add a regex rule to the context
    pub fn add_regex(&mut self, nt: &str, regex: &str) -> RuleId {
        let rule = Rule::from_regex(self, nt, regex);
        self.push_rule(rule)
    }

    /// Add a terminal rule to the context
    pub fn add_term_rule(&mut self, nt: &str, term: &[u8]) -> RuleId {
        let ntid = self.aquire_nt_id(nt);
        self.push_rule(Rule::from_term(ntid, term))
    }

    /// Acquire a nonterminal ID, creating it if it doesn't exist
    pub fn aquire_nt_id(&mut self, nt: &str) -> NTermId {
        if let Some(&id) = self.names_to_nt_id.get(nt) {
            return id;
        }
        let id = NTermId::from(self.nt_ids_to_name.len());
        self.nt_ids_to_name.push(nt.to_owned());
        self.nts_to_rules.push(Vec::new());
        self.nts_to_min_size.push(None);
        self.nts_to_num_options.push(0);
        self.names_to_nt_id.insert(nt.to_owned(), id);
        id
    }

    /// Get the ID of a nonterminal
    #[must_use]
    pub fn nt_id(&self, nt: &str) -> NTermId {
        *self
            .names_to_nt_id
            .get(nt)
            .unwrap_or_else(|| panic!("{}", ("no such nonterminal: ".to_owned() + nt)))
    }

    /// Get the name of a nonterminal from its ID
    #[must_use]
    pub fn nt_id_to_s(&self, nt: NTermId) -> String {
        self.nt_ids_to_name[nt.to_i()].clone()
    }

    fn calc_min_len_for_rule(&self, r: RuleId) -> Option<NonZero<usize>> {
        let mut res = NonZero::<usize>::MIN;
        for nt_id in self.get_rule(r).nonterms() {
            let min = self.nts_to_min_size[nt_id.to_i()]?;
            res = res.saturating_add(min.get());
        }
        Some(res)
    }

    /// Calculate the minimum length for all nonterminals
    pub fn calc_min_len(&mut self) {
        self.rules_to_min_size.clear();
        self.rules_to_min_size.resize(self.rules.len(), None);
        self.nts_to_min_size.fill(None);

        let mut something_changed = true;
        while something_changed {
            //TODO: find a better solution to prevent  consumed_len >= ctx.get_min_len_for_nt(*nt)' Assertions
            let mut unknown_rules = (0..self.rules.len()).map(RuleId::from).collect::<Vec<_>>();
            something_changed = false;
            while !unknown_rules.is_empty() {
                let last_len = unknown_rules.len();
                unknown_rules.retain(|rule| {
                    if let Some(min) = self.calc_min_len_for_rule(*rule) {
                        let nt_idx = self.get_rule(*rule).nonterm().to_i();
                        let e = &mut self.nts_to_min_size[nt_idx];
                        match *e {
                            None => *e = Some(min),
                            Some(prev) if prev > min => {
                                *e = Some(min);
                                something_changed = true;
                            }
                            Some(_) => {}
                        }
                        self.rules_to_min_size[rule.to_i()] = Some(min);
                        false
                    } else {
                        true
                    }
                });
                if last_len == unknown_rules.len() {
                    println!("Found unproductive rules: (missing base/non recursive case?)");
                    for r in unknown_rules {
                        println!("{}", self.get_rule(r).debug_show(self));
                    }
                    // Clear partially populated, unsorted entries in case a caller catches the unwind.
                    self.rules_to_min_size.fill(None);
                    panic!("Broken Grammar");
                }
            }
        }
        self.calc_rule_order();
    }

    fn calc_num_options_for_rule(&self, r: RuleId) -> usize {
        let mut res = 1_usize;
        for nt_id in self.get_rule(r).nonterms() {
            let opts = self.nts_to_num_options[nt_id.to_i()];
            res = res.saturating_mul(opts.max(1));
        }
        res
    }

    /// Calculate the number of options for all nonterminals
    pub fn calc_num_options(&mut self) {
        self.rules_to_num_options.clear();
        self.rules_to_num_options.resize(self.rules.len(), 0);
        for (nt_idx, rules) in self.nts_to_rules.iter().enumerate() {
            self.nts_to_num_options[nt_idx] = rules.len();
        }

        let mut something_changed = true;
        while something_changed {
            something_changed = false;

            for rid in (0..self.rules.len()).map(RuleId::from) {
                let num = self.calc_num_options_for_rule(rid);
                let nt_idx = self.get_rule(rid).nonterm().to_i();
                let e = &mut self.nts_to_num_options[nt_idx];
                if *e < num {
                    *e = num;
                    something_changed = true;
                }
                self.rules_to_num_options[rid.to_i()] = num;
            }
        }
    }

    fn calc_rule_order(&mut self) {
        let rules_to_min_size = &self.rules_to_min_size;
        for rules in &mut self.nts_to_rules {
            rules.sort_by_key(|r| {
                rules_to_min_size[r.to_i()].expect("rule minimum length must be computed")
            });
        }
    }

    /// Check if a nonterminal has multiple possibilities
    #[must_use]
    pub fn check_if_nterm_has_multiple_possiblities(&self, nt: &NTermId) -> bool {
        self.get_rules_for_nt(*nt).len() > 1
    }

    /// Get a random length for a rule
    #[inline]
    pub fn get_random_len<R: Rand>(rand: &mut R, len: usize, rhs_of_rule: &[NTermId]) -> usize {
        Self::simple_get_random_len(rand, rhs_of_rule.len(), len)
    }

    //we need to get maximal sizes for all subtrees. To generate trees fairly, we want to split the
    //available size fairly to all nodes. (e.g. all children have the same expected size,
    //regardless of its index in the current rule. We use this version of the algorithm described
    //here: https://stackoverflow.com/a/8068956 to get the first value.
    #[inline]
    fn simple_get_random_len<R: Rand>(
        rand: &mut R,
        number_of_children: usize,
        total_remaining_len: usize,
    ) -> usize {
        let mut res = total_remaining_len;
        let iters = i32::try_from(number_of_children).unwrap() - 1;
        for _ in 0..iters {
            let proposal = rand.between(0, total_remaining_len);
            if proposal < res {
                res = proposal;
            }
        }
        res
    }

    #[inline]
    fn min_len_for_rule(&self, r: RuleId) -> usize {
        self.rules_to_min_size
            .get(r.to_i())
            .copied()
            .flatten()
            .unwrap_or_else(|| {
                panic!(
                    "rule {} has no computed minimum length (call calc_min_len() first, or it has no finite derivation)",
                    r.to_i()
                )
            })
            .get()
    }

    /// Get the minimum length for a nonterminal
    #[must_use]
    #[inline]
    pub fn get_min_len_for_nt(&self, nt: NTermId) -> usize {
        self.nts_to_min_size[nt.to_i()]
            .unwrap_or_else(|| {
                panic!(
                    "nonterminal {} has no computed minimum length (call calc_min_len() first, or it has no finite derivation)",
                    self.nt_ids_to_name[nt.to_i()]
                )
            })
            .get()
    }

    /// Get a random rule for a nonterminal
    #[inline]
    pub fn get_random_rule_for_nt<R: Rand>(&self, rand: &mut R, nt: NTermId, len: usize) -> RuleId {
        self.simple_get_random_rule_for_nt(rand, nt, len)
    }

    /// Get applicable rules for a nonterminal with a maximum length
    pub fn get_applicable_rules<'a, R: Rand>(
        &'a self,
        rand: &'a mut R,
        max_len: usize,
        nt: NTermId,
        p_include_short_rules: usize,
    ) -> impl Iterator<Item = &'a RuleId> + 'a {
        self.nts_to_rules[nt.to_i()]
            .iter()
            .take_while(move |r| self.min_len_for_rule(**r) <= max_len)
            .filter(move |r| {
                self.rules_to_num_options[r.to_i()] > 1
                    || rand.below(SHORT_RULE_PROB_BOUND) <= p_include_short_rules
            })
    }

    /// Choose an applicable rule for a nonterminal
    #[inline]
    pub fn choose_applicable_rule<R: Rand>(
        &self,
        rand: &mut R,
        max_len: usize,
        nt: NTermId,
        p_include_short_rules: usize,
    ) -> Option<RuleId> {
        let rules = &self.nts_to_rules[nt.to_i()];
        let last = rules.last()?;
        let applicable_len = if self.min_len_for_rule(*last) <= max_len {
            rules.len()
        } else {
            rules.partition_point(|r| self.min_len_for_rule(*r) <= max_len)
        };
        if p_include_short_rules >= SHORT_RULE_ALWAYS_INCLUDE {
            return NonZero::new(applicable_len).map(|nz| rules[rand.below(nz)]);
        }
        // Create a tmp rand to get around borrowing. We hardcode the fatest rand here, because why not.
        let mut rand_cpy = RomuDuoJrRand::with_seed(rand.next());
        let filtered = rules[..applicable_len].iter().filter(|r| {
            self.rules_to_num_options[r.to_i()] > 1
                || rand.below(SHORT_RULE_PROB_BOUND) <= p_include_short_rules
        });
        rand_cpy.choose(filtered).copied()
    }

    #[inline]
    fn simple_get_random_rule_for_nt<R: Rand>(
        &self,
        rand: &mut R,
        nt: NTermId,
        max_len: usize,
    ) -> RuleId {
        if let Some(opt) = self.choose_applicable_rule(rand, max_len, nt, 100) {
            opt
        } else {
            panic!(
                "there is no way to derive {} within {} steps",
                self.nt_ids_to_name[nt.to_i()],
                max_len
            )
        }
    }

    /// Get a random length for a rule ID
    #[must_use]
    pub fn get_random_len_for_ruleid(&self, _rule_id: &RuleId) -> usize {
        self.max_len //TODO?????
    }

    /// Get a random length for a nonterminal
    #[must_use]
    pub fn get_random_len_for_nt(&self, _nt: &NTermId) -> usize {
        self.max_len
    }

    /// Get the rules for a nonterminal
    #[must_use]
    #[inline]
    pub fn get_rules_for_nt(&self, nt: NTermId) -> &[RuleId] {
        &self.nts_to_rules[nt.to_i()]
    }

    /// Generate a tree from a nonterminal
    pub fn generate_tree_from_nt<R: Rand>(
        &self,
        rand: &mut R,
        nt: NTermId,
        max_len: usize,
    ) -> Tree {
        let random_rule = self.get_random_rule_for_nt(rand, nt, max_len);
        self.generate_tree_from_rule(rand, random_rule, max_len - 1)
    }

    /// Generate a tree from a rule
    pub fn generate_tree_from_rule<R: Rand>(&self, rand: &mut R, r: RuleId, len: usize) -> Tree {
        let mut tree = Tree::from_rule_vec(vec![], self);
        tree.generate_from_rule(rand, r, len, self);
        tree
    }
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec::Vec};

    use libafl_bolts::rands::StdRand;

    use crate::common::nautilus::grammartec::{
        context::Context,
        rule::{Rule, RuleChild, RuleIdOrCustom},
        tree::{Tree, TreeLike},
    };

    // Some (but not all) versions of clippy think the from_nt things are format strings.
    #[allow(clippy::literal_string_with_formatting_args)]
    #[test]
    fn simple_context() {
        let mut ctx = Context::new();
        let r = Rule::from_format(&mut ctx, "F", b"foo{A:a}\\{bar\\}{B:b}asd{C}");
        let soll = vec![
            RuleChild::from_lit(b"foo"),
            RuleChild::from_nt("{A:a}", &mut ctx),
            RuleChild::from_lit(b"{bar}"),
            RuleChild::from_nt("{B:b}", &mut ctx),
            RuleChild::from_lit(b"asd"),
            RuleChild::from_nt("{C}", &mut ctx),
        ];
        if let Rule::Plain(rl) = &r {
            assert_eq!(&rl.children, &soll);
        } else {
            unreachable!();
        }
        assert_eq!(r.nonterms()[0], ctx.nt_id("A"));
        assert_eq!(r.nonterms()[1], ctx.nt_id("B"));
        assert_eq!(r.nonterms()[2], ctx.nt_id("C"));
    }

    #[test]
    fn test_context() {
        let mut rand = StdRand::new();
        let mut ctx = Context::new();
        let r0 = ctx.add_rule("C", b"c{B}c");
        let r1 = ctx.add_rule("B", b"b{A}b");
        let _ = ctx.add_rule("A", b"a {A}");
        let _ = ctx.add_rule("A", b"a {A}");
        let _ = ctx.add_rule("A", b"a {A}");
        let _ = ctx.add_rule("A", b"a {A}");
        let _ = ctx.add_rule("A", b"a {A}");
        let r3 = ctx.add_rule("A", b"a");
        ctx.initialize(5);
        assert_eq!(ctx.get_min_len_for_nt(ctx.nt_id("A")), 1);
        assert_eq!(ctx.get_min_len_for_nt(ctx.nt_id("B")), 2);
        assert_eq!(ctx.get_min_len_for_nt(ctx.nt_id("C")), 3);
        let mut tree = Tree::from_rule_vec(vec![], &ctx);
        tree.generate_from_nt(&mut rand, ctx.nt_id("C"), 3, &ctx);
        assert_eq!(
            tree.rules,
            vec![
                RuleIdOrCustom::Rule(r0),
                RuleIdOrCustom::Rule(r1),
                RuleIdOrCustom::Rule(r3),
            ]
        );
        let mut data: Vec<u8> = vec![];
        tree.unparse_to(&ctx, &mut data);
        assert_eq!(String::from_utf8(data).expect("RAND_3377050372"), "cbabc");
    }

    #[test]
    fn test_generate_len() {
        let mut rand = StdRand::new();
        let mut ctx = Context::new();
        let r0 = ctx.add_rule("E", b"({E}+{E})");
        let r1 = ctx.add_rule("E", b"({E}*{E})");
        let r2 = ctx.add_rule("E", b"({E}-{E})");
        let r3 = ctx.add_rule("E", b"({E}/{E})");
        let r4 = ctx.add_rule("E", b"1");
        ctx.initialize(11);
        assert_eq!(ctx.get_min_len_for_nt(ctx.nt_id("E")), 1);

        for _ in 0..100 {
            let mut tree = Tree::from_rule_vec(vec![], &ctx);
            tree.generate_from_nt(&mut rand, ctx.nt_id("E"), 9, &ctx);
            assert!(tree.rules.len() < 10);
            assert_ne!(tree.rules.len(), 0);
        }

        let rules = [r0, r1, r4, r4, r4]
            .iter()
            .map(|x| RuleIdOrCustom::Rule(*x))
            .collect::<Vec<_>>();
        let tree = Tree::from_rule_vec(rules, &ctx);
        let mut data: Vec<u8> = vec![];
        tree.unparse_to(&ctx, &mut data);
        assert_eq!(
            String::from_utf8(data).expect("RAND_3492562908"),
            "((1*1)+1)"
        );

        let rules = [r0, r1, r2, r3, r4, r4, r4, r4, r4]
            .iter()
            .map(|x| RuleIdOrCustom::Rule(*x))
            .collect::<Vec<_>>();
        let tree = Tree::from_rule_vec(rules, &ctx);
        let mut data: Vec<u8> = vec![];
        tree.unparse_to(&ctx, &mut data);
        assert_eq!(
            String::from_utf8(data).expect("RAND_4245419893"),
            "((((1/1)-1)*1)+1)"
        );
    }

    #[test]
    fn calc_num_options_incomplete_and_min_len_usize_max() {
        // Incomplete grammar: `MISSING` has no rules yet, so `calc_num_options` treats it as 1.
        let mut incomplete = Context::new();
        let r = incomplete.add_rule("S", b"{A}{MISSING}");
        incomplete.add_term_rule("A", b"1");
        incomplete.add_term_rule("A", b"2");
        incomplete.calc_num_options();
        assert_eq!(incomplete.rules_to_num_options[r.to_i()], 2);
        assert_eq!(incomplete.get_rules_for_nt(incomplete.nt_id("MISSING")), []);

        // Doubling grammar reaches min_len == usize::MAX, and wrapping it saturates instead of wrapping.
        let mut doubling = Context::new();
        doubling.add_term_rule("A0", b"x");
        for k in 1..usize::BITS {
            let name = format!("A{k}");
            let prev = k - 1;
            let rhs = format!("{{A{prev}}}{{A{prev}}}");
            doubling.add_rule(&name, rhs.as_bytes());
        }
        let top = format!("A{}", usize::BITS - 1);
        doubling.add_rule("WRAP", format!("{{{top}}}").as_bytes());
        doubling.calc_min_len();
        assert_eq!(
            doubling.get_min_len_for_nt(doubling.nt_id(&top)),
            usize::MAX
        );
        assert_eq!(
            doubling.get_min_len_for_nt(doubling.nt_id("WRAP")),
            usize::MAX
        );
    }

    #[test]
    #[should_panic(expected = "MISSING_NT")]
    fn get_min_len_for_nt_panics_with_name() {
        let mut ctx = Context::new();
        let nt = ctx.aquire_nt_id("MISSING_NT");
        let _ = ctx.get_min_len_for_nt(nt);
    }

    #[test]
    #[should_panic(expected = "no computed minimum length")]
    fn choose_applicable_rule_panics_after_failed_calc_min_len() {
        let mut ctx = Context::new();
        ctx.add_rule("S", b"{BAD}");
        ctx.add_rule("BAD", b"{BAD}");
        ctx.add_term_rule("S", b"x");
        let nt = ctx.nt_id("S");
        let res = std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| ctx.calc_min_len()));
        assert!(res.is_err());
        let mut rand = StdRand::with_seed(1);
        let _ = ctx.choose_applicable_rule(&mut rand, 10, nt, 100);
    }
}
