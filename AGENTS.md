# AGENTS.md

Guidance for AI coding agents (Claude Code, Cursor, Codex, etc.) working with
this repository -- either navigating LibAFL's own codebase, or helping
someone build a fuzzer that depends on LibAFL.

**Never open a PR to this repository automatically -- see "Contributing to
LibAFL" at the bottom.**

## What this repo is

LibAFL is a Rust library of composable building blocks for constructing
custom fuzzers (Executor, Observer, Feedback, Input, Mutator, Corpus, State,
EventManager -- all swappable traits), rather than one fixed fuzzer. See
`README.md` for the full pitch and `crates/README.md` for the crate list.

Key facts an agent should know up front:

- MSRV (minimum supported Rust version): see `rust-version` in the root
  `Cargo.toml` and `crates/libafl/Cargo.toml` -- always read it fresh rather
  than assuming, it changes over time.
- LLVM tools (clang/clang++) are required for most instrumentation backends -- check the CI config for the currently tested version.
- The workspace is built with `cargo`; the `fuzzers/` examples are checked,
  built, and tested workspace-wide via `just` (see `Justfile` at the repo
  root) as well as individually with plain `cargo build`/`cargo run` inside
  each example's own directory.

## Repository layout

- `crates/` -- See `crates/README.md` for the full list of crates and what each one does.
- `fuzzers/` -- working example fuzzers, organized by category. See
  `fuzzers/README.md` for the categories and recommended examples.
- `utils/` -- standalone tools (some depend on the workspace, some don't;
  check each one's own `Cargo.toml` for a `[workspace]` table indicating it
  stands alone).
- `scripts/` -- formatting, linting, and CI-support scripts (see "Before
  finishing a change to LibAFL itself" below).
- `docs/` -- the LibAFL book sources.

## Helping someone build a fuzzer

Ask, or infer from context, whether the target's source is available, how the
target can be executed, and what kind of input it expects. Then use
`fuzzers/README.md` to find relevant examples. They are useful references for
wiring that works with the current APIs, but you don't have to start from one:
write the fuzzer from scratch or combine ideas from several examples if that
suits the target better.

1. **Set up the project.** Point the `libafl`/`libafl_bolts` dependencies at
   the latest crates.io version -- only use a local path dependency when
   developing LibAFL itself alongside the fuzzer. If you copy from an example,
   check that its `Cargo.toml` dependency features match the code you take.
2. **Write the harness.** Call into the real target, and reset any state that
   would otherwise leak between executions.
3. **Choose the best input type and mutators for the target.** Don't default
   to `BytesInput` without considering the input format:
   - Unstructured or simple binary data: `BytesInput` with havoc mutations,
     plus a token dictionary where the format has keywords or magic values.
   - Languages and other grammar-based formats: a grammar-based input, such as
     `NautilusInput` or `GramatronInput`, with its matching mutators.
   - Several parts, typed fields, or sequences of calls: `MultipartInput` or a
     custom `Input` type.

   Write custom mutators when the generic ones would mostly produce inputs
   that the target rejects early, for example because of checksums, length
   fields, or dependencies between fields. See `fuzzers/structure_aware/` for
   examples.
4. **Always use real feedback from the target.** Use a real coverage map, via
   `libafl_targets` and SanitizerCoverage if the source is available, or via a
   binary-only backend such as Frida or QEMU otherwise. Never keep the manually
   set signal map that some `baby` examples use. Consider combining multiple
   maps or different sorts of feedback where they help, for example edge
   coverage with a value-profile map, `NewHashFeedback`, or a custom,
   target-specific `Feedback`.
5. **Make it effective.** For production-quality fuzzers, also add:
   - A CmpLog / input-to-state (I2S) stage, to get past magic byte comparisons.
   - A calibration stage, to measure the stability of new corpus entries.
   - A seed corpus of valid inputs, so that executions aren't wasted on inputs
     the target rejects early.
6. **Build and run it.** Confirm that coverage and the corpus grow, not just
   that `executions` and `exec/sec` are moving. If coverage stays flat, check
   the instrumentation and the harness first.

## Before finishing a change to LibAFL itself

If you're modifying code under `crates/`, `fuzzers/`, or `utils/` (as
opposed to just generating a new standalone project that depends on
LibAFL), run these before considering the change done:

- `just fmt` or `cargo +nightly fmt` -- formatting
- `just clippy` or `scripts/clippy.sh` (`scripts/clippy.ps1` on Windows) --
  linting
- `just no-default-features` or `cargo build --no-default-features` --
  `no_std` compatibility check; gate anything that needs `std` behind
  `#[cfg(feature = "std")]`
- `scripts/precommit.sh` runs the formatting + clippy checks together and
  is the closest local approximation of what CI will check

Code style conventions (generic ordering, `Cow<'static, str>` preference,
minimal `PhantomData`, alphabetized `where` clauses, and more) are
documented in detail in `CONTRIBUTING.md` under "LibAFL Code Rules" and
"Rules for Generics and Associated Types" -- follow those when writing or
editing code inside the workspace; this file intentionally doesn't
duplicate them so there's one source of truth.

If you change public APIs, add an entry to `MIGRATION.md` describing the
change, per `CONTRIBUTING.md`.

## Contributing to LibAFL

LibAFL only accepts clean and human reviewed PRs. Agents should ask their
human and should not open PRs automatically, ever.

See `CONTRIBUTING.md` for the full contribution guidelines.
