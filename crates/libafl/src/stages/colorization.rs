//! The colorization stage from `colorization()` in AFL++.
use alloc::{
    borrow::{Cow, ToOwned},
    collections::binary_heap::BinaryHeap,
    vec::Vec,
};
#[cfg(feature = "std")]
use core::time::Duration;
use core::{cmp::Ordering, fmt::Debug, hash::Hash, marker::PhantomData, ops::Range};
#[cfg(feature = "std")]
use std::time::Instant;

use libafl_bolts::{
    Named, generic_hash_std,
    rands::Rand,
    tuples::{Handle, Handled},
};
use serde::{Deserialize, Serialize};

use crate::{
    Error, HasMetadata, HasNamedMetadata,
    corpus::HasCurrentCorpusId,
    events::EventFirer,
    executors::{Executor, ExitKind, HasObservers},
    inputs::{HasMutatorBytes, ResizableMutator},
    observers::ObserversTuple,
    stages::{Restartable, RetryCountRestartHelper, Stage},
    state::{HasCorpus, HasCurrentTestcase, HasRand},
};

// Bigger range is better.
#[derive(Debug, PartialEq, Eq)]
struct Bigger(Range<usize>);

impl PartialOrd for Bigger {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Bigger {
    fn cmp(&self, other: &Bigger) -> Ordering {
        self.0.len().cmp(&other.0.len())
    }
}

/// Default name for `ColorizationStage`; derived from AFL++.
pub const COLORIZATION_STAGE_NAME: &str = "colorization";

/// Stage that finds coverage-insensitive byte ranges (taint) by binary-splitting randomized
/// replacements, matching AFL++'s `colorization()`.
#[derive(Debug, Clone)]
pub struct ColorizationStage<C, E, EM, I, O, S, Z> {
    map_observer_handle: Handle<C>,
    name: Cow<'static, str>,
    max_execs: Option<usize>,
    #[cfg(feature = "std")]
    max_duration: Option<Duration>,
    max_input_len: Option<usize>,
    phantom: PhantomData<(E, EM, I, O, S, Z)>,
}

impl<C, E, EM, I, O, S, Z> Named for ColorizationStage<C, E, EM, I, O, S, Z> {
    fn name(&self) -> &Cow<'static, str> {
        &self.name
    }
}

impl<C, E, EM, I, O, S, Z> Stage<E, EM, S, Z> for ColorizationStage<C, E, EM, I, O, S, Z>
where
    EM: EventFirer<I, S>,
    E: HasObservers + Executor<EM, I, S, Z>,
    S: HasCorpus<I> + HasMetadata + HasRand + HasNamedMetadata + HasCurrentCorpusId,
    E::Observers: ObserversTuple<I, S>,
    I: ResizableMutator<u8> + HasMutatorBytes + Clone,
    O: Hash,
    C: AsRef<O> + Named,
{
    #[inline]
    fn perform(
        &mut self,
        fuzzer: &mut Z,
        executor: &mut E,
        state: &mut S,
        manager: &mut EM,
    ) -> Result<(), Error> {
        self.colorize(fuzzer, executor, state, manager)
    }
}

impl<C, E, EM, I, O, S, Z> Restartable<S> for ColorizationStage<C, E, EM, I, O, S, Z>
where
    S: HasMetadata + HasNamedMetadata + HasCurrentCorpusId,
{
    fn should_restart(&mut self, state: &mut S) -> Result<bool, Error> {
        // This is a deterministic stage; once it failed, don't retry.
        RetryCountRestartHelper::no_retry(state, &self.name)
    }

    fn clear_progress(&mut self, state: &mut S) -> Result<(), Error> {
        RetryCountRestartHelper::clear_progress::<S>(state, &self.name)
    }
}

/// Store the taint and the input
#[derive(Debug, Default, Serialize, Deserialize)]
#[cfg_attr(
    any(not(feature = "serdeany_autoreg"), miri),
    expect(clippy::unsafe_derive_deserialize)
)] // for SerdeAny
pub struct TaintMetadata {
    input_vec: Vec<u8>,
    ranges: Vec<Range<usize>>,
    #[serde(default)]
    deterministic: bool,
}

impl TaintMetadata {
    #[must_use]
    /// Constructor for taint metadata
    pub fn new(input_vec: Vec<u8>, ranges: Vec<Range<usize>>) -> Self {
        Self {
            input_vec,
            ranges,
            deterministic: false,
        }
    }

    /// Set input and ranges, resetting `deterministic` to `false`.
    pub fn update(&mut self, input: Vec<u8>, ranges: Vec<Range<usize>>) {
        self.input_vec = input;
        self.ranges = ranges;
        self.deterministic = false;
    }

    #[must_use]
    /// Getter for `input_vec`
    pub fn input_vec(&self) -> &Vec<u8> {
        &self.input_vec
    }

    #[must_use]
    /// Getter for `ranges`
    pub fn ranges(&self) -> &Vec<Range<usize>> {
        &self.ranges
    }

    /// Returns `true` when the baseline coverage hash was verified reproducible on a second
    /// unmodified run (so downstream tracing can skip a duplicate run when no bytes changed).
    #[must_use]
    pub fn is_deterministic(&self) -> bool {
        self.deterministic
    }

    /// Marks whether the baseline execution was verified deterministic.
    pub fn set_deterministic(&mut self, deterministic: bool) {
        self.deterministic = deterministic;
    }
}

libafl_bolts::impl_serdeany!(TaintMetadata);

impl<C, E, EM, I, O, S, Z> ColorizationStage<C, E, EM, I, O, S, Z> {
    /// Sets an optional cap on target executions per testcase (default: `None`, bounded only by
    /// `2 * input_len + 1`).
    #[must_use]
    pub fn with_max_execs(mut self, max_execs: Option<usize>) -> Self {
        self.max_execs = max_execs;
        self
    }

    /// Sets an optional wall-clock time budget per testcase (default: `None`).
    #[cfg(feature = "std")]
    #[must_use]
    pub fn with_max_duration(mut self, max_duration: Option<Duration>) -> Self {
        self.max_duration = max_duration;
        self
    }

    /// Skips colorization when the active testcase exceeds `max_input_len` bytes, clearing
    /// [`TaintMetadata`] so downstream stages do not consume stale taint (default: `None`).
    #[must_use]
    pub fn with_max_input_len(mut self, max_input_len: Option<usize>) -> Self {
        self.max_input_len = max_input_len;
        self
    }

    /// Creates a new [`ColorizationStage`]
    #[must_use]
    pub fn new(map_observer: &C) -> Self
    where
        C: Named + Handled,
    {
        let obs_name = map_observer.name().clone().into_owned();
        Self {
            map_observer_handle: map_observer.handle(),
            name: Cow::Owned(COLORIZATION_STAGE_NAME.to_owned() + ":" + obs_name.as_str()),
            max_execs: None,
            #[cfg(feature = "std")]
            max_duration: None,
            max_input_len: None,
            phantom: PhantomData,
        }
    }
}

impl<C, E, EM, I, O, S, Z> ColorizationStage<C, E, EM, I, O, S, Z>
where
    EM: EventFirer<I, S>,
    O: Hash,
    C: AsRef<O> + Named,
    E: HasObservers + Executor<EM, I, S, Z>,
    E::Observers: ObserversTuple<I, S>,
    S: HasCorpus<I> + HasMetadata + HasRand + HasCurrentCorpusId + HasCurrentTestcase<I>,
    I: ResizableMutator<u8> + HasMutatorBytes + Clone,
{
    fn store_taint(
        state: &mut S,
        bytes: Vec<u8>,
        ok_ranges: Vec<Range<usize>>,
        deterministic: bool,
    ) {
        if let Some(meta) = state.metadata_map_mut().get_mut::<TaintMetadata>() {
            meta.update(bytes, ok_ranges);
            meta.set_deterministic(deterministic);
        } else {
            let mut meta = TaintMetadata::new(bytes, ok_ranges);
            meta.set_deterministic(deterministic);
            state.add_metadata(meta);
        }
    }

    #[inline]
    fn colorize(
        &mut self,
        fuzzer: &mut Z,
        executor: &mut E,
        state: &mut S,
        manager: &mut EM,
    ) -> Result<(), Error> {
        let (mut input, backup) = {
            let mut tc = state.current_testcase_mut()?;
            let input = tc.load_input(state.corpus())?;
            let bytes = input.mutator_bytes();
            let len = bytes.len();
            if len == 0 || self.max_input_len.is_some_and(|max| len > max) {
                drop(tc);
                Self::store_taint(state, Vec::new(), Vec::new(), false);
                return Ok(());
            }
            let backup = bytes.to_vec();
            if self.max_execs == Some(0) {
                drop(tc);
                Self::store_taint(state, backup, Vec::new(), false);
                return Ok(());
            }
            // Fresh clone keeps zero spare capacity behind the input so ASan catches over-reads.
            (input.clone(), backup)
        };

        #[cfg(feature = "std")]
        let deadline = self
            .max_duration
            .and_then(|d| Instant::now().checked_add(d));
        let deadline_expired = || {
            #[cfg(feature = "std")]
            {
                deadline.is_some_and(|d| Instant::now() >= d)
            }
            #[cfg(not(feature = "std"))]
            {
                false
            }
        };

        // Run the unmodified input once to get the baseline coverage hash.
        let (orig_exit, orig_hash) = Self::get_raw_map_hash_run(
            fuzzer,
            executor,
            state,
            manager,
            &input,
            &self.map_observer_handle,
        )?;
        if orig_exit != ExitKind::Ok {
            Self::store_taint(state, Vec::new(), Vec::new(), false);
            return Ok(());
        }

        let input_len = backup.len();
        let mut execs = 1usize;
        let max_execs = self
            .max_execs
            .unwrap_or_else(|| input_len.saturating_mul(2).saturating_add(1));
        if execs >= max_execs || deadline_expired() {
            Self::store_taint(state, backup, Vec::new(), false);
            return Ok(());
        }

        let changed: Vec<u8> = {
            let rand = state.rand_mut();
            backup.iter().map(|&b| type_replace_byte(b, rand)).collect()
        };
        let mut ranges = BinaryHeap::new();
        ranges.push(Bigger(0..input_len));
        let mut ok_ranges: Vec<Range<usize>> = Vec::new();
        let mut stability_verified = false;

        while execs < max_execs && !deadline_expired() {
            let Some(Bigger(r)) = ranges.pop() else {
                break;
            };
            let range_start = r.start;
            let range_end = r.end;
            let copy_len = r.len();

            input.mutator_bytes_mut()[range_start..range_end]
                .copy_from_slice(&changed[range_start..range_end]);

            let (changed_exit, changed_hash) = Self::get_raw_map_hash_run(
                fuzzer,
                executor,
                state,
                manager,
                &input,
                &self.map_observer_handle,
            )?;
            execs += 1;

            if changed_exit == ExitKind::Ok && orig_hash == changed_hash {
                ok_ranges.push(range_start..range_end);
            } else {
                // Revert the range back to the original bytes.
                input.mutator_bytes_mut()[range_start..range_end]
                    .copy_from_slice(&backup[range_start..range_end]);

                // Lazily verify baseline stability on the first failed split so non-deterministic
                // targets stop here instead of bisecting the entire input. Storing the unchanged
                // bytes with empty ranges preserves downstream tracing/autotoken extraction while
                // avoiding further colorization executions.
                if !stability_verified && copy_len > 1 && execs < max_execs && !deadline_expired() {
                    stability_verified = true;
                    let (verify_exit, verify_hash) = Self::get_raw_map_hash_run(
                        fuzzer,
                        executor,
                        state,
                        manager,
                        &input,
                        &self.map_observer_handle,
                    )?;
                    execs += 1;
                    if verify_exit != ExitKind::Ok {
                        Self::store_taint(state, Vec::new(), Vec::new(), false);
                        return Ok(());
                    }
                    if verify_hash != orig_hash {
                        Self::store_taint(state, backup, Vec::new(), false);
                        return Ok(());
                    }
                }

                if copy_len > 1 {
                    let mid = range_start + copy_len / 2;
                    ranges.push(Bigger(range_start..mid));
                    ranges.push(Bigger(mid..range_end));
                }
            }
        }

        // Sort and coalesce adjacent ranges in-place.
        ok_ranges.sort_unstable_by_key(|r| r.start);
        ok_ranges.dedup_by(|next, prev| {
            if prev.end == next.start {
                prev.end = next.end;
                true
            } else {
                false
            }
        });

        Self::store_taint(
            state,
            input.mutator_bytes().to_vec(),
            ok_ranges,
            stability_verified,
        );
        Ok(())
    }

    // Run the target and get map hash before hitcounts's post_exec runs.
    fn get_raw_map_hash_run(
        fuzzer: &mut Z,
        executor: &mut E,
        state: &mut S,
        manager: &mut EM,
        input: &I,
        observer_handle: &Handle<C>,
    ) -> Result<(ExitKind, u64), Error> {
        executor.observers_mut().pre_exec_all(state, input)?;

        let exit_kind = executor.run_target(fuzzer, state, manager, input)?;

        let observers = executor.observers();
        let observer = observers[observer_handle].as_ref();

        let hash = generic_hash_std(observer);

        executor
            .observers_mut()
            .post_exec_all(state, input, &exit_kind)?;

        Ok((exit_kind, hash))
    }
}

/// Picks a uniformly random byte in `LO..=HI` guaranteed to differ from `byte` (`LO < HI`).
#[inline]
fn pick_other<const LO: u8, const HI: u8>(byte: u8, rand: &mut impl Rand) -> u8 {
    let span = const { core::num::NonZeroUsize::new((HI - LO) as usize).unwrap() };
    let cand = LO + rand.below(span) as u8;
    if cand >= byte { cand + 1 } else { cand }
}

/// Replaces one byte following AFL++ character-class rules, always differing from `b` so
/// `colorize` never mistakes an unchanged byte for an insensitive one.
#[inline]
fn type_replace_byte(b: u8, rand: &mut impl Rand) -> u8 {
    match b {
        b'A'..=b'F' => pick_other::<b'A', b'F'>(b, rand),
        b'a'..=b'f' => pick_other::<b'a', b'f'>(b, rand),
        b'0' => b'1',
        b'1' => b'0',
        b'2'..=b'9' => pick_other::<b'2', b'9'>(b, rand),
        b'G'..=b'Z' => pick_other::<b'G', b'Z'>(b, rand),
        b'g'..=b'z' => pick_other::<b'g', b'z'>(b, rand),
        b'!'..=b'*' => pick_other::<b'!', b'*'>(b, rand),
        b','..=b'.' => pick_other::<b',', b'.'>(b, rand),
        b':'..=b'@' => pick_other::<b':', b'@'>(b, rand),
        b'['..=b'`' => pick_other::<b'[', b'`'>(b, rand),
        b'{'..=b'~' => pick_other::<b'{', b'~'>(b, rand),
        b'+' => b'/',
        b'/' => b'+',
        b' ' => b'\t',
        b'\t' => b' ',
        b'\r' => b'\n',
        b'\n' => b'\r',
        0x00 => 0x01,
        0x01 | 0xff => 0x00,
        b if b < 32 => b ^ 0x1f,
        b => b ^ 0x7f,
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use alloc::{vec, vec::Vec};
    use core::{cell::Cell, ops::Range, time::Duration};

    use libafl_bolts::{rands::StdRand, tuples::tuple_list};

    use super::{ColorizationStage, TaintMetadata, type_replace_byte};
    use crate::{
        Error, HasMetadata,
        corpus::{Corpus, HasCurrentCorpusId, InMemoryCorpus, Testcase},
        events::NopEventManager,
        executors::{Executor, ExitKind, HasObservers},
        feedbacks::MaxMapFeedback,
        fuzzer::StdFuzzer,
        inputs::{BytesInput, HasTargetBytes},
        observers::{CanTrack, StdMapObserver},
        schedulers::QueueScheduler,
        stages::Stage,
        state::{HasCorpus, StdState},
    };

    struct MockExec<F, OT> {
        target: F,
        observers: OT,
        map_ptr: *mut u8,
        map_len: usize,
        execs: Cell<usize>,
    }

    impl<EM, F, OT, S, Z> Executor<EM, BytesInput, S, Z> for MockExec<F, OT>
    where
        F: FnMut(&[u8], &mut [u8]) -> ExitKind,
    {
        fn run_target(
            &mut self,
            _fuzzer: &mut Z,
            _state: &mut S,
            _mgr: &mut EM,
            input: &BytesInput,
        ) -> Result<ExitKind, Error> {
            self.execs.set(self.execs.get() + 1);
            let inner: &Vec<u8> = input.as_ref();
            assert_eq!(
                inner.capacity(),
                inner.len(),
                "ColorizationStage must pass exact-size inputs with no spare capacity"
            );
            // SAFETY: `map_ptr` points to the test-owned map buffer for `map_len` bytes.
            let slice = unsafe { core::slice::from_raw_parts_mut(self.map_ptr, self.map_len) };
            slice.fill(0);
            Ok((self.target)(input.target_bytes().as_ref(), slice))
        }
    }

    impl<F, OT> HasObservers for MockExec<F, OT> {
        type Observers = OT;
        fn observers(
            &self,
        ) -> libafl_bolts::tuples::RefIndexable<&Self::Observers, Self::Observers> {
            libafl_bolts::tuples::RefIndexable::from(&self.observers)
        }
        fn observers_mut(
            &mut self,
        ) -> libafl_bolts::tuples::RefIndexable<&mut Self::Observers, Self::Observers> {
            libafl_bolts::tuples::RefIndexable::from(&mut self.observers)
        }
    }

    struct RunReport {
        execs: usize,
        tainted: Vec<u8>,
        ranges: Vec<Range<usize>>,
        deterministic: bool,
    }

    fn run_colorize(
        seed: Vec<u8>,
        max_execs: Option<usize>,
        max_duration: Option<Duration>,
        max_input_len: Option<usize>,
        target: impl FnMut(&[u8], &mut [u8]) -> ExitKind,
    ) -> RunReport {
        let mut map_buf = vec![0u8; 64];
        let (map_ptr, map_len) = (map_buf.as_mut_ptr(), map_buf.len());
        // SAFETY: `map_ptr` remains valid for the duration of this test.
        let obs =
            unsafe { StdMapObserver::from_mut_ptr("edges", map_ptr, map_len) }.track_indices();
        let mut fb = MaxMapFeedback::new(&obs);
        let mut state = StdState::new(
            StdRand::with_seed(0x5eed),
            InMemoryCorpus::<BytesInput>::new(),
            InMemoryCorpus::<BytesInput>::new(),
            &mut fb,
            &mut (),
        )
        .unwrap();
        let mut mgr = NopEventManager::new();
        let mut fuzzer = StdFuzzer::new(QueueScheduler::new(), fb, ());
        let id = state
            .corpus_mut()
            .add(Testcase::new(BytesInput::new(seed)))
            .unwrap();
        state.set_corpus_id(id).unwrap();
        let mut stage = ColorizationStage::new(&obs)
            .with_max_execs(max_execs)
            .with_max_duration(max_duration)
            .with_max_input_len(max_input_len);
        let mut executor = MockExec {
            target,
            observers: tuple_list!(obs),
            map_ptr,
            map_len,
            execs: Cell::new(0),
        };
        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();
        let meta = state.metadata::<TaintMetadata>().unwrap();
        RunReport {
            execs: executor.execs.get(),
            tainted: meta.input_vec().clone(),
            ranges: meta.ranges().clone(),
            deterministic: meta.is_deterministic(),
        }
    }

    const EMPTY_RANGES: &[Range<usize>] = &[];

    #[test]
    fn colorization_finds_taint_and_stops_early_on_flaky_targets() {
        let det = run_colorize(b"MAGIC___TAIL".to_vec(), None, None, None, |b, map| {
            map[0] = 1;
            map[1] = u8::from(b.starts_with(b"MAGIC"));
            map[2] = u8::from(b.ends_with(b"TAIL"));
            ExitKind::Ok
        });
        assert_eq!(
            (&det.tainted[..5], &det.tainted[8..]),
            (&b"MAGIC"[..], &b"TAIL"[..])
        );
        assert_ne!(&det.tainted[5..8], b"___");
        assert_eq!(det.ranges, core::slice::from_ref(&(5..8)));
        assert!(det.deterministic);

        // Non-deterministic target stops after baseline + failed split + stability check (3 execs).
        let counter = Cell::new(0u8);
        let flaky = run_colorize(vec![b'X'; 4096], None, None, None, |_, map| {
            let c = counter.get().wrapping_add(1);
            counter.set(c);
            map[(c as usize) % map.len()] = c | 1;
            ExitKind::Ok
        });
        assert_eq!((flaky.execs, flaky.tainted.len()), (3, 4096));
        assert!(flaky.tainted.iter().all(|&b| b == b'X'));
        assert_eq!(flaky.ranges, EMPTY_RANGES);
        assert!(!flaky.deterministic);

        // 1-byte sensitive seed has nothing left to bisect, so skip the stability check.
        let one = run_colorize(vec![b'A'], None, None, None, |b, map| {
            (map[0], map[1]) = (1, u8::from(b[0] != b'A'));
            ExitKind::Ok
        });
        assert_eq!(
            (one.execs, one.tainted, one.ranges),
            (2, vec![b'A'], vec![])
        );
        assert!(!one.deterministic);
    }

    #[test]
    fn colorization_respects_exec_len_failure_timeout_and_crash_guardrails() {
        let ok_map = |_: &[u8], map: &mut [u8]| {
            map[0] = 1;
            ExitKind::Ok
        };
        let seed = vec![b'A'; 1024];
        let seed_ref = seed.clone();
        let capped = run_colorize(seed, Some(10), None, None, move |b, map| {
            (map[0], map[1]) = (1, u8::from(b != seed_ref.as_slice()));
            ExitKind::Ok
        });
        assert_eq!(capped.execs, 10);
        assert!(capped.deterministic);

        let zero = run_colorize(b"ABCD".to_vec(), Some(0), None, None, ok_map);
        assert_eq!((zero.execs, zero.tainted), (0, b"ABCD".to_vec()));
        assert_eq!(zero.ranges, EMPTY_RANGES);
        assert!(!zero.deterministic);

        let skipped = run_colorize(vec![b'A'; 512], None, None, Some(256), ok_map);
        assert_eq!((skipped.execs, skipped.tainted), (0, Vec::<u8>::new()));
        assert_eq!(skipped.ranges, EMPTY_RANGES);

        // Crash on mutated input must never be recorded as a safe ok_range even if map matches.
        let crashed = run_colorize(b"ABCD".to_vec(), None, None, None, |b, map| {
            map[0] = 1;
            if b == b"ABCD" {
                ExitKind::Ok
            } else {
                ExitKind::Crash
            }
        });
        assert_eq!(crashed.ranges, EMPTY_RANGES);

        // Zero duration stops after baseline; expiring mid-split skips the stability re-run.
        let zero_dur = run_colorize(vec![b'A'; 128], None, Some(Duration::ZERO), None, ok_map);
        assert_eq!(zero_dur.execs, 1);
        assert!(!zero_dur.deterministic);
        let expired = run_colorize(
            b"ABCD".to_vec(),
            None,
            Some(Duration::from_millis(100)),
            None,
            |b, map| {
                map[0] = 1;
                if b != b"ABCD" {
                    std::thread::sleep(Duration::from_millis(120));
                    map[1] = 1;
                }
                ExitKind::Ok
            },
        );
        assert_eq!(expired.execs, 2);
        assert!(!expired.deterministic);

        // Non-Ok baseline (crash or timeout) yields empty taint in 1 exec so tracing skips it.
        for exit in [ExitKind::Crash, ExitKind::Timeout] {
            let bad = run_colorize(b"ABCD".to_vec(), None, None, None, move |_, map| {
                map[0] = 1;
                exit
            });
            assert_eq!((bad.execs, bad.tainted), (1, Vec::<u8>::new()));
            assert_eq!(bad.ranges, EMPTY_RANGES);
        }

        // `type_replace_byte` must strictly change every byte value across repeated calls.
        let mut rand = StdRand::with_seed(0x1234);
        for _ in 0..32 {
            for b in 0..=u8::MAX {
                assert_ne!(type_replace_byte(b, &mut rand), b);
            }
        }
    }
}
