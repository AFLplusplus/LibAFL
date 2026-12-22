//! The grammartec module contains the grammar-based mutator and related structures.
/// Chunkstore module
pub mod chunkstore;
/// Context module
pub mod context;
/// Mutator module
pub mod mutator;
/// Newtypes module
pub mod newtypes;
#[cfg(feature = "nautilus_py")]
/// Module to load grammars from Python scripts
pub mod python_grammar_loader;
/// Recursion info module
pub mod recursion_info;
/// Rule module
pub mod rule;
/// Maximum retained element capacity for reusable Nautilus scratch vectors between calls.
pub(crate) const MAX_SCRATCH_CAP: usize = 4096;

/// Tree module
pub mod tree;

#[cfg(test)]
pub(crate) mod test_utils {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::path::PathBuf;

    use super::{
        chunkstore::chunks_dir, context::Context, newtypes::RuleId, rule::RuleIdOrCustom,
        tree::Tree,
    };

    pub(crate) struct TempWorkDir(PathBuf);

    impl TempWorkDir {
        pub(crate) fn new(prefix: &str) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("{prefix}_{}_{id}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(chunks_dir(path.to_str().expect("temp_dir must be UTF-8")))
                .expect("create temp chunkstore dir");
            Self(path)
        }

        pub(crate) fn as_str(&self) -> &str {
            self.0.to_str().expect("temp_dir must be UTF-8")
        }
    }

    impl Drop for TempWorkDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    pub(crate) fn tree_from_rules(ctx: &Context, rules: &[RuleId]) -> Tree {
        Tree::from_rule_vec(
            rules.iter().copied().map(RuleIdOrCustom::Rule).collect(),
            ctx,
        )
    }

    pub(crate) fn recursive_ctx(max_len: usize) -> Context {
        let mut ctx = Context::new();
        ctx.add_rule("START", b"({START}+{E})");
        ctx.add_rule("START", b"[{E}]");
        ctx.add_rule("E", b"{E},{A}");
        ctx.add_rule("E", b"{A}");
        ctx.add_rule("A", b"a({A})");
        ctx.add_term_rule("A", b"x");
        ctx.initialize(max_len);
        ctx
    }
}
