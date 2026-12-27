use alloc::{borrow::ToOwned, string::String, vec::Vec};
use core::num::NonZero;

use hashbrown::HashMap;
use libafl_bolts::{
    nonzero,
    rands::{Rand, RomuDuoJrRand},
};
#[cfg(feature = "nautilus_py")]
use pyo3::prelude::{Py, PyAny};

use super::{
    newtypes::{NTermId, RuleId},
    rule::{Rule, RuleIdOrCustom},
    tree::Tree,
};

/// The `p_include_short_rules` percentage that includes all short rules
const ALL_SHORT_RULES: NonZero<usize> = nonzero!(100);

/// The context for the grammar, containing rules and other metadata
#[derive(Debug, Clone, Default)]
pub struct Context {
    rules: Vec<Rule>,
    nts_to_rules: Vec<Vec<RuleId>>,
    nt_ids_to_name: Vec<String>,
    names_to_nt_id: HashMap<String, NTermId>,
    rules_to_min_size: Vec<usize>,
    nts_to_min_size: Vec<Option<usize>>,
    rules_to_num_options: Vec<usize>,
    nts_to_num_options: Vec<usize>,
    max_len: usize,
}

impl Context {
    /// Create a new [`Context`]
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Initialize the context with a maximum length
    pub fn initialize(&mut self, max_len: usize) {
        self.calc_min_len();
        self.calc_num_options();
        self.max_len = max_len + 2;
    }

    /// Get a rule by ID
    #[must_use]
    pub fn get_rule(&self, r: RuleId) -> &Rule {
        let id: usize = r.into();
        &self.rules[id]
    }

    /// Get the nonterminal ID for a rule
    #[must_use]
    pub fn get_nt(&self, r: &RuleIdOrCustom) -> NTermId {
        self.get_rule(r.id()).nonterm()
    }

    /// Get the number of children (nonterminals) for a rule
    #[must_use]
    pub fn get_num_children(&self, r: &RuleIdOrCustom) -> usize {
        self.get_rule(r.id()).number_of_nonterms()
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

    fn push_rule(&mut self, rule: Rule) -> RuleId {
        let rid = self.rules.len().into();
        self.nts_to_rules[rule.nonterm().to_i()].push(rid);
        self.rules.push(rule);
        rid
    }

    /// Acquire a nonterminal ID, creating it if it doesn't exist
    pub fn aquire_nt_id(&mut self, nt: &str) -> NTermId {
        if let Some(id) = self.names_to_nt_id.get(nt) {
            return *id;
        }
        let id = self.num_nts().into();
        self.names_to_nt_id.insert(nt.into(), id);
        self.nt_ids_to_name.push(nt.into());
        self.nts_to_rules.push(vec![]);
        self.nts_to_min_size.push(None);
        self.nts_to_num_options.push(1);
        id
    }

    /// Get the number of nonterminals
    pub(crate) fn num_nts(&self) -> usize {
        self.nt_ids_to_name.len()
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

    fn calc_min_len_for_rule(&self, r: RuleId) -> Option<usize> {
        let mut res = 1;
        for nt_id in self.get_rule(r).nonterms() {
            let min = self.nts_to_min_size[nt_id.to_i()]?;
            //println!("Calculating length for Rule(calc_min_len_for_rule): {}, current: {}, adding: {}, because of rule: {}", self.nt_id_to_s(self.get_rule(r).nonterm().clone()), res, min, self.nt_id_to_s(nt_id.clone()));
            res += min;
        }
        //println!("Calculated length for Rule(calc_min_len_for_rule): {}, Length: {}", self.nt_id_to_s(self.get_rule(r).nonterm().clone()), res);
        Some(res)
    }

    /// Calculate the minimum length for all nonterminals
    pub fn calc_min_len(&mut self) {
        let mut something_changed = true;
        while something_changed {
            //TODO: find a better solution to prevent  consumed_len >= ctx.get_min_len_for_nt(*nt)' Assertions
            let mut unknown_rules = (0..self.rules.len()).map(RuleId::from).collect::<Vec<_>>();
            something_changed = false;
            while !unknown_rules.is_empty() {
                let last_len = unknown_rules.len();
                unknown_rules.retain(|rule| {
                    if let Some(min) = self.calc_min_len_for_rule(*rule) {
                        let nt = self.get_rule(*rule).nonterm();
                        //let name = self.nt_id_to_s(nt.clone()); //DEBUGGING
                        let e = self.nts_to_min_size[nt.to_i()].get_or_insert(min);
                        if *e > min {
                            *e = min;
                            something_changed = true;
                        }
                        //println!("Calculated length for Rule: {}, Length: {}, Min_length_of_nt: {}", name, min, *e);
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
                    panic!("Broken Grammar");
                }
            }
        }
        self.rules_to_min_size = (0..self.rules.len())
            .map(|r| {
                self.calc_min_len_for_rule(r.into())
                    .expect("all nonterminals have a minimum length")
            })
            .collect();
        self.calc_rule_order();
    }

    fn calc_num_options_for_rule(&self, r: RuleId) -> usize {
        let mut res = 1_usize;
        for nt_id in self.get_rule(r).nonterms() {
            res = res.saturating_mul(self.nts_to_num_options[nt_id.to_i()]);
        }
        res
    }

    /// Calculate the number of options for all nonterminals
    pub fn calc_num_options(&mut self) {
        for (num, rules) in self.nts_to_num_options.iter_mut().zip(&self.nts_to_rules) {
            *num = rules.len().max(*num);
        }

        let mut something_changed = true;
        while something_changed {
            something_changed = false;

            for rid in (0..self.rules.len()).map(RuleId::from) {
                let num = self.calc_num_options_for_rule(rid);
                let nt = self.get_rule(rid).nonterm();
                let e = &mut self.nts_to_num_options[nt.to_i()];
                if *e < num {
                    *e = num;
                    something_changed = true;
                }
                //println!("Calculated length for Rule: {}, Length: {}, Min_length_of_nt: {}", name, min, *e);
            }
        }
        self.rules_to_num_options = (0..self.rules.len())
            .map(|r| self.calc_num_options_for_rule(r.into()))
            .collect();
    }

    fn calc_rule_order(&mut self) {
        let rules_to_min_size = &self.rules_to_min_size;
        for rules in &mut self.nts_to_rules {
            rules.sort_by_key(|r| rules_to_min_size[r.to_i()]);
        }
    }

    /// Check if a nonterminal has multiple possibilities
    #[must_use]
    pub fn check_if_nterm_has_multiple_possiblities(&self, nt: &NTermId) -> bool {
        self.get_rules_for_nt(*nt).len() > 1
    }

    /// Get a random length for a rule
    pub fn get_random_len<R: Rand>(rand: &mut R, len: usize, rhs_of_rule: &[NTermId]) -> usize {
        Self::simple_get_random_len(rand, rhs_of_rule.len(), len)
    }

    //we need to get maximal sizes for all subtrees. To generate trees fairly, we want to split the
    //available size fairly to all nodes. (e.g. all children have the same expected size,
    //regardless of its index in the current rule. We use this version of the algorithm described
    //here: https://stackoverflow.com/a/8068956 to get the first value.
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

    /// Get the minimum length for a nonterminal
    #[must_use]
    pub fn get_min_len_for_nt(&self, nt: NTermId) -> usize {
        self.nts_to_min_size[nt.to_i()].expect("the context must be initialized")
    }

    /// Get a random rule for a nonterminal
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
            .take_while(move |r| self.rules_to_min_size[r.to_i()] <= max_len)
            .filter(move |r| {
                self.rules_to_num_options[r.to_i()] > 1
                    || rand.below(ALL_SHORT_RULES) <= p_include_short_rules
            })
    }

    /// Choose an applicable rule for a nonterminal
    pub fn choose_applicable_rule<R: Rand>(
        &self,
        rand: &mut R,
        max_len: usize,
        nt: NTermId,
        p_include_short_rules: usize,
    ) -> Option<RuleId> {
        if p_include_short_rules >= ALL_SHORT_RULES.get() {
            // The rules are sorted by their minimum size
            let rules = &self.nts_to_rules[nt.to_i()];
            let fits = |r: &RuleId| self.rules_to_min_size[r.to_i()] <= max_len;
            // Usually all rules fit, which saves the search
            let applicable = if rules.last().is_some_and(fits) {
                rules.len()
            } else {
                rules.partition_point(fits)
            };
            return rand.choose(&rules[..applicable]).copied();
        }
        // Create a tmp rand to get around borrowing. We hardcode the fatest rand here, because why not.
        let mut rand_cpy = RomuDuoJrRand::with_seed(rand.next());
        let rules = self.get_applicable_rules(rand, max_len, nt, p_include_short_rules);
        rand_cpy.choose(rules).copied()
    }

    fn simple_get_random_rule_for_nt<R: Rand>(
        &self,
        rand: &mut R,
        nt: NTermId,
        max_len: usize,
    ) -> RuleId {
        self.choose_applicable_rule(rand, max_len, nt, ALL_SHORT_RULES.get())
            .unwrap_or_else(|| {
                panic!(
                    "there is no way to derive {} within {max_len} steps",
                    self.nt_ids_to_name[nt.to_i()]
                )
            })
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
    pub fn get_rules_for_nt(&self, nt: NTermId) -> &Vec<RuleId> {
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
}
