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
            let hash = if let (SANDExecutionPattern::UnclassifiedTrace, Some(slice)) =
                (self.pattern, ob.as_slice_if_contiguous())
            {
                hash_std(slice)
            } else {
                ob.copy_into_vec(&mut self.covs_buf);
                match self.pattern {
                    SANDExecutionPattern::SimplifiedTrace => {
                        std_simplify_map(&mut self.covs_buf);
                    }
                    SANDExecutionPattern::UniqueTrace => classify_counts(&mut self.covs_buf),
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
    use alloc::vec;
    use core::time::Duration;

    use libafl_bolts::{
        AsIter, Error,
        tuples::{Handled, tuple_list},
    };

    use super::{SANDExecutionPattern, SANDExecutor};
    use crate::{
        executors::{Executor, ExitKind, HasObservers, nop::ConstantExecutor},
        inputs::NopInput,
        observers::{MapObserver, MultiMapObserver, StdMapObserver},
        state::NopState,
    };

    #[derive(Debug, Default)]
    struct CountingExec(usize);

    impl<EM, I, S, Z> Executor<EM, I, S, Z> for CountingExec {
        fn run_target(
            &mut self,
            _: &mut Z,
            _: &mut S,
            _: &mut EM,
            _: &I,
        ) -> Result<ExitKind, Error> {
            self.0 += 1;
            Ok(ExitKind::Ok)
        }
    }

    fn check_sand<O: MapObserver<Entry = u8> + for<'it> AsIter<'it, Item = u8>>(
        obs: O,
        pattern: SANDExecutionPattern,
        vals: [u8; 3],
        allocs_buf: bool,
    ) {
        let (mut state, input, handle) = (NopState::<NopInput>::new(), NopInput {}, obs.handle());
        let exec = ConstantExecutor::new(ExitKind::Ok, Duration::default(), tuple_list!(obs));
        let mut sand =
            SANDExecutor::<_, _, O, O>::new(exec, vec![CountingExec(0)], handle, 1024, pattern);
        let mut buf_id = None;
        for v in vals {
            sand.observers_mut().0.set(0, v);
            sand.run_target(&mut (), &mut state, &mut (), &input)
                .unwrap();
            assert_eq!(sand.covs_buf, [] as [u8; 0]);
            let cur = (sand.covs_buf.as_ptr(), sand.covs_buf.capacity());
            assert_eq!(cur.1 >= 64, allocs_buf);
            assert_eq!(*buf_id.get_or_insert(cur), cur);
        }
        assert_eq!(sand.sand_executors[0].0, 2);
    }

    #[test]
    fn test_sand_executor_patterns_and_buffer_reuse() {
        use SANDExecutionPattern as Pat;
        for (pat, vals, allocs) in [
            (Pat::UnclassifiedTrace, [1, 1, 2], false),
            (Pat::SimplifiedTrace, [1, 5, 0], true),
            (Pat::UniqueTrace, [4, 7, 3], true),
        ] {
            let obs = StdMapObserver::owned("e", vec![0u8; 64]);
            check_sand(obs, pat, vals, allocs);
        }
        let multi = MultiMapObserver::owned("m", vec![vec![0u8; 20], vec![0u8; 44]]);
        check_sand(multi, Pat::UnclassifiedTrace, [1, 1, 2], true);
    }
}
