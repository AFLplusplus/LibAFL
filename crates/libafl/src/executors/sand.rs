//! Implementation for "SAND: Decoupling Sanitization from Fuzzing for Low Overhead"
//! Reference Implementation: <https://github.com/wtdcode/sand-aflpp>
//! Detailed docs: <https://github.com/AFLplusplus/AFLplusplus/blob/stable/docs/SAND.md>
//! Maintainer: Ziqiao Kong (<https://github.com/wtdcode>)
//! Preprint: <https://arxiv.org/abs/2402.16497> accepted by ICSE'25

use alloc::vec::Vec;
use core::{
    fmt::{self, Debug, Formatter},
    marker::PhantomData,
};

use libafl_bolts::{
    AsIter, Error, Named, hash_std,
    simd::std_simplify_map,
    tuples::{Handle, MatchName, MatchNameRef},
};

use super::{Executor, ExecutorsTuple, ExitKind, HasObservers, HasTimeout};
use crate::{
    HasNamedMetadata,
    executors::SetTimeout,
    observers::{MapObserver, classify_counts},
};

/// The execution pattern of the [`SANDExecutor`]. The default value used in our paper is
/// [`SANDExecutionPattern::SimplifiedTrace`] and we by design don't include coverage
/// increasing pattern here as it will miss at least 25% bugs and easy enough to implement
/// by iterating the crash corpus.
#[derive(Debug, Clone, Default, Copy)]
pub enum SANDExecutionPattern {
    /// The simplified trace, captures ~92% bug triggering inputs with ~20% overhead
    /// on overage (less than 5% overhead on most targets during evaluation)
    #[default]
    SimplifiedTrace,
    /// The unique trace, captures ~99.9% bug-triggering inputs with more than >50% overhead.
    /// Only use this pattern if you are really scared of missing any bugs =).
    UniqueTrace,
    /// The unclassified unique trace, captures even more bug-triggering inputs compared to
    /// unique trace. Not discussed in the paper but internally evaluated. Not adopted because
    /// incurring tooooo much overhead
    UnclassifiedTrace,
}

/// The core executor implementation. It wraps another executor and a list of extra executors.
/// Please refer to [SAND.md](https://github.com/AFLplusplus/AFLplusplus/blob/stable/docs/SAND.md) for
/// how to build `sand_executors`.
#[derive(Clone)]
pub struct SANDExecutor<E, ET, C, O> {
    executor: E,
    sand_executors: ET,
    bitmap: Vec<u8>,
    covs_buf: Vec<u8>,
    ob_ref: Handle<C>,
    pattern: SANDExecutionPattern,
    ph: PhantomData<O>,
}

impl<C, E, ET, O> Debug for SANDExecutor<E, ET, C, O>
where
    E: Debug,
    ET: Debug,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SANDExecutor")
            .field("executor", &self.executor)
            .field("sand_executors", &self.sand_executors)
            .field("bitmap_len", &self.bitmap.len())
            .field("covs_buf_capacity", &self.covs_buf.capacity())
            .field("ob_ref", &self.ob_ref)
            .field("pattern", &self.pattern)
            .finish_non_exhaustive()
    }
}

impl<E, ET, C, O> SANDExecutor<E, ET, C, O>
where
    C: Named,
{
    fn bitmap_set(&mut self, idx: usize) {
        let bidx = idx % 8;
        let idx = (idx / 8) % self.bitmap.len();
        *self.bitmap.get_mut(idx).unwrap() |= 1u8 << bidx;
    }

    fn bitmap_read(&mut self, idx: usize) -> u8 {
        let bidx = idx % 8;
        let idx = (idx / 8) % self.bitmap.len();
        (self.bitmap[idx] >> bidx) & 1
    }

    /// Create a new [`SANDExecutor`], the observer handle is supposed to be _raw_ edge observer.
    pub fn new(
        executor: E,
        sand_extra_executors: ET,
        observer_handle: Handle<C>,
        bitmap_size: usize,
        pattern: SANDExecutionPattern,
    ) -> Self {
        Self {
            executor,
            sand_executors: sand_extra_executors,
            bitmap: vec![0; bitmap_size],
            covs_buf: Vec::new(),
            ob_ref: observer_handle,
            pattern,
            ph: PhantomData,
        }
    }

    /// Create a new [`SANDExecutor`] using paper setup, the observer handle is supposed to be
    /// _raw_ edge observer.
    pub fn new_paper(executor: E, sand_extra_executors: ET, observer_handle: Handle<C>) -> Self {
        Self::new(
            executor,
            sand_extra_executors,
            observer_handle,
            1 << 29,
            SANDExecutionPattern::SimplifiedTrace,
        )
    }
}

impl<E, ET, C, O> HasTimeout for SANDExecutor<E, ET, C, O>
where
    E: HasTimeout,
{
    fn timeout(&self) -> core::time::Duration {
        self.executor.timeout()
    }
}

impl<E, ET, C, O> SetTimeout for SANDExecutor<E, ET, C, O>
where
    E: SetTimeout,
{
    fn set_timeout(&mut self, timeout: core::time::Duration) {
        self.executor.set_timeout(timeout);
    }
}

impl<E, ET, C, O> HasObservers for SANDExecutor<E, ET, C, O>
where
    E: HasObservers,
{
    type Observers = E::Observers;
    fn observers(&self) -> libafl_bolts::tuples::RefIndexable<&Self::Observers, Self::Observers> {
        self.executor.observers()
    }

    fn observers_mut(
        &mut self,
    ) -> libafl_bolts::tuples::RefIndexable<&mut Self::Observers, Self::Observers> {
        self.executor.observers_mut()
    }
}

impl<E, ET, C, O, EM, I, S, Z, OT> Executor<EM, I, S, Z> for SANDExecutor<E, ET, C, O>
where
    ET: ExecutorsTuple<EM, I, S, Z>,
    E: Executor<EM, I, S, Z> + HasObservers<Observers = OT>,
    OT: MatchName,
    O: MapObserver<Entry = u8> + for<'it> AsIter<'it, Item = u8>,
    C: AsRef<O> + Named,
    S: HasNamedMetadata,
{
    fn run_target(
        &mut self,
        fuzzer: &mut Z,
        state: &mut S,
        mgr: &mut EM,
        input: &I,
    ) -> Result<ExitKind, Error> {
        let kind = self.executor.run_target(fuzzer, state, mgr, input)?;
        let pattern_hash = {
            let ot = self.executor.observers();
            let ob = ot.get(&self.ob_ref).unwrap().as_ref();
            // Our paper uses xxh32 but it shouldn't have significant collision for most hashing algorithms.
            let hash = if matches!(self.pattern, SANDExecutionPattern::UnclassifiedTrace)
                && let Some(slice) = ob.as_slice_if_contiguous()
            {
                hash_std(slice)
            } else {
                ob.copy_into_vec(&mut self.covs_buf);
                match self.pattern {
                    SANDExecutionPattern::SimplifiedTrace => std_simplify_map(&mut self.covs_buf),
                    SANDExecutionPattern::UniqueTrace => {
                        classify_counts(self.covs_buf.as_mut_slice());
                    }
                    SANDExecutionPattern::UnclassifiedTrace => {}
                }
                let h = hash_std(&self.covs_buf);
                self.covs_buf.clear();
                h
            };
            hash as usize
        };

        let ret = if kind == ExitKind::Ok {
            if self.bitmap_read(pattern_hash) == 0 {
                let sand_kind = self
                    .sand_executors
                    .run_target_all(fuzzer, state, mgr, input)?;
                if sand_kind == ExitKind::Crash {
                    Ok(sand_kind)
                } else {
                    Ok(kind)
                }
            } else {
                Ok(kind)
            }
        } else {
            Ok(kind)
        };

        self.bitmap_set(pattern_hash);
        ret
    }
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use libafl_bolts::{
        AsIter, Error,
        tuples::{Handled, RefIndexable, tuple_list},
    };

    use super::{SANDExecutionPattern, SANDExecutor};
    use crate::{
        executors::{Executor, ExitKind, HasObservers},
        inputs::NopInput,
        observers::{MapObserver, MultiMapObserver, StdMapObserver},
        state::NopState,
    };

    #[derive(Debug)]
    struct ScriptedExecutor<O> {
        observers: (O, ()),
        values: Vec<u8>,
        step: usize,
    }

    impl<O> HasObservers for ScriptedExecutor<O> {
        type Observers = (O, ());

        fn observers(&self) -> RefIndexable<&Self::Observers, Self::Observers> {
            RefIndexable::from(&self.observers)
        }

        fn observers_mut(&mut self) -> RefIndexable<&mut Self::Observers, Self::Observers> {
            RefIndexable::from(&mut self.observers)
        }
    }

    impl<EM, I, O, S, Z> Executor<EM, I, S, Z> for ScriptedExecutor<O>
    where
        O: MapObserver<Entry = u8>,
    {
        fn run_target(
            &mut self,
            _fuzzer: &mut Z,
            _state: &mut S,
            _mgr: &mut EM,
            _input: &I,
        ) -> Result<ExitKind, Error> {
            self.observers.0.set(0, self.values[self.step]);
            self.step += 1;
            Ok(ExitKind::Ok)
        }
    }

    #[derive(Debug, Default)]
    struct CountingExecutor {
        runs: usize,
    }

    impl<EM, I, S, Z> Executor<EM, I, S, Z> for CountingExecutor {
        fn run_target(
            &mut self,
            _fuzzer: &mut Z,
            _state: &mut S,
            _mgr: &mut EM,
            _input: &I,
        ) -> Result<ExitKind, Error> {
            self.runs += 1;
            Ok(ExitKind::Ok)
        }
    }

    fn assert_sand_run<O>(
        obs: O,
        pattern: SANDExecutionPattern,
        values: [u8; 3],
        expected_runs: usize,
        min_buf_cap: Option<usize>,
    ) where
        O: MapObserver<Entry = u8> + for<'it> AsIter<'it, Item = u8>,
    {
        let mut state = NopState::<NopInput>::new();
        let input = NopInput {};
        let handle = obs.handle();
        let exec = ScriptedExecutor {
            observers: tuple_list!(obs),
            values: values.to_vec(),
            step: 0,
        };
        let mut sand = SANDExecutor::<_, _, O, O>::new(
            exec,
            vec![CountingExecutor::default()],
            handle,
            1024,
            pattern,
        );
        sand.run_target(&mut (), &mut state, &mut (), &input)
            .unwrap();
        let ptr = sand.covs_buf.as_ptr();
        let cap = sand.covs_buf.capacity();
        match min_buf_cap {
            Some(min_cap) => assert!(cap >= min_cap),
            None => assert_eq!(cap, 0),
        }
        assert_eq!(sand.covs_buf, [] as [u8; 0]);
        for _ in 1..values.len() {
            sand.run_target(&mut (), &mut state, &mut (), &input)
                .unwrap();
            assert_eq!(sand.covs_buf, [] as [u8; 0]);
        }
        assert_eq!(sand.covs_buf.as_ptr(), ptr);
        assert_eq!(sand.covs_buf.capacity(), cap);
        assert_eq!(sand.sand_executors[0].runs, expected_runs);
    }

    #[test]
    fn test_sand_executor_buffer_reuse_and_zero_copy() {
        // Contiguous + UnclassifiedTrace: hashes backing slice directly with zero allocation.
        assert_sand_run(
            StdMapObserver::owned("edges", vec![0u8; 64]),
            SANDExecutionPattern::UnclassifiedTrace,
            [1, 1, 2],
            2,
            None,
        );

        // Contiguous + SimplifiedTrace: 1 and 5 collapse to the same trace; buffer is reused.
        assert_sand_run(
            StdMapObserver::owned("edges", vec![0u8; 64]),
            SANDExecutionPattern::SimplifiedTrace,
            [1, 5, 0],
            2,
            Some(64),
        );

        // Contiguous + UniqueTrace: 4 and 7 share bucket 8, 3 maps to bucket 4; buffer is reused.
        assert_sand_run(
            StdMapObserver::owned("edges", vec![0u8; 64]),
            SANDExecutionPattern::UniqueTrace,
            [4, 7, 3],
            2,
            Some(64),
        );

        // Non-contiguous MultiMapObserver + UnclassifiedTrace: reuses `covs_buf` via `copy_into_vec`.
        assert_sand_run(
            MultiMapObserver::owned("multi", vec![vec![0u8; 20], vec![0u8; 44]]),
            SANDExecutionPattern::UnclassifiedTrace,
            [1, 1, 2],
            2,
            Some(64),
        );
    }
}
