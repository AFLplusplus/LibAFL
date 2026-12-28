use alloc::{borrow::Cow, vec::Vec};
use core::{cell::Cell, marker::PhantomData};

use fast_rands::Rand;
use libafl::{
    corpus::{Corpus, CorpusId},
    inputs::{BytesInput, HasMutatorBytes, ResizableMutator},
    mutators::{
        ComposedByMutations, MutationId, MutationResult, Mutator, MutatorsTuple, ScheduledMutator,
    },
    random_corpus_id_with_disabled,
    state::{HasCorpus, HasMaxSize, HasRand},
};
use libafl_core::{Error, Named};

unsafe extern "C" {
    fn libafl_targets_has_libfuzzer_custom_mutator() -> core::ffi::c_int;
    fn libafl_targets_libfuzzer_custom_mutator(
        data: *mut u8,
        size: usize,
        max_size: usize,
        seed: u32,
    ) -> usize;

    fn libafl_targets_has_libfuzzer_custom_crossover() -> core::ffi::c_int;
    fn libafl_targets_libfuzzer_custom_crossover(
        data1: *const u8,
        size1: usize,
        data2: *const u8,
        size2: usize,
        out: *mut u8,
        max_out_size: usize,
        seed: u32,
    ) -> usize;
}

/// Detect the presence of a user-defined custom mutator
#[must_use]
pub fn has_custom_mutator() -> bool {
    unsafe { libafl_targets_has_libfuzzer_custom_mutator() != 0 }
}

/// Detect the presence of a user-defined custom crossover
#[must_use]
pub fn has_custom_crossover() -> bool {
    unsafe { libafl_targets_has_libfuzzer_custom_crossover() != 0 }
}

/// Stack-allocated erased callback installed in thread-local storage for `LLVMFuzzerMutate`.
#[derive(Copy, Clone)]
struct ActiveMutator {
    ctx: *mut (),
    mutate_fn: unsafe fn(*mut (), *mut u8, usize, usize) -> usize,
}

thread_local! {
    /// The globally accessible mutator callback for the current custom mutator call, if any.
    static MUTATOR: Cell<Option<ActiveMutator>> = const { Cell::new(None) };
}

/// RAII guard restoring the previous thread-local mutator on normal return or unwind.
struct ActiveMutatorGuard {
    prev: Option<ActiveMutator>,
}

impl ActiveMutatorGuard {
    fn enter(active: ActiveMutator) -> Self {
        let prev = MUTATOR.with(|slot| slot.replace(Some(active)));
        Self { prev }
    }
}

impl Drop for ActiveMutatorGuard {
    fn drop(&mut self) {
        MUTATOR.with(|slot| slot.set(self.prev));
    }
}

/// Maximum retained crossover scratch capacity once `max_len` drops back to or below this size.
const SCRATCH_SHRINK_THRESHOLD: usize = 256 * 1024;

fn replace_bytes(input: &mut BytesInput, src: &[u8]) {
    let buf = input.as_mut();
    buf.clear();
    buf.extend_from_slice(src);
}

struct ActiveContext<'a, S, SM> {
    state: &'a mut S,
    mutator: &'a mut SM,
    intermediary: &'a mut BytesInput,
    result: Result<MutationResult, Error>,
}

unsafe fn invoke_active_mutator<S, SM>(
    ctx: *mut (),
    data: *mut u8,
    size: usize,
    max_size: usize,
) -> usize
where
    S: HasMaxSize,
    SM: ScheduledMutator<BytesInput, S>,
    SM::Mutations: MutatorsTuple<BytesInput, S>,
{
    let ctx = unsafe { &mut *ctx.cast::<ActiveContext<'_, S, SM>>() };
    let clamped_size = size.min(max_size);
    replace_bytes(ctx.intermediary, unsafe {
        core::slice::from_raw_parts(data, clamped_size)
    });

    let old = ctx.state.max_size();
    ctx.state.set_max_size(max_size);
    let res = ctx.mutator.scheduled_mutate(ctx.state, ctx.intermediary);
    ctx.state.set_max_size(old);

    let succeeded = res.is_ok();
    if ctx.result.is_ok() {
        ctx.result = res;
    }
    if !succeeded {
        return 0;
    }

    let target = ctx.intermediary.mutator_bytes();
    if target.len() > max_size {
        if ctx.result.is_ok() {
            ctx.result = Err(Error::illegal_state("Mutation result was too long!"));
        }
        return 0;
    }

    // `data[clamped_size..max_size]` may be uninitialized in C callers.
    unsafe {
        core::ptr::copy_nonoverlapping(target.as_ptr(), data, target.len());
    }
    target.len()
}

fn with_active_mutator<S, SM, F>(
    state: &mut S,
    mutator: &mut SM,
    intermediary: &mut BytesInput,
    f: F,
) -> Result<usize, Error>
where
    S: HasMaxSize,
    SM: ScheduledMutator<BytesInput, S>,
    SM::Mutations: MutatorsTuple<BytesInput, S>,
    F: FnOnce() -> usize,
{
    let mut ctx = ActiveContext {
        state,
        mutator,
        intermediary,
        result: Ok(MutationResult::Mutated),
    };
    let new_len = {
        let _guard = ActiveMutatorGuard::enter(ActiveMutator {
            ctx: (&raw mut ctx).cast::<()>(),
            mutate_fn: invoke_active_mutator::<S, SM>,
        });
        f()
    };
    ctx.result?;
    Ok(new_len)
}

/// Mutator which is available for user-defined mutator/crossover
/// See: [Structure-Aware Fuzzing with libFuzzer](https://github.com/google/fuzzing/blob/master/docs/structure-aware-fuzzing.md)
/// # Safety
/// If `max_size > 0`, `data` must be non-null and valid for reads of `size.min(max_size)` bytes
/// and writes of `max_size` bytes within a single live allocation for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn LLVMFuzzerMutate(data: *mut u8, size: usize, max_size: usize) -> usize {
    if data.is_null() || max_size == 0 {
        return 0;
    }
    // Temporarily clear the TLS slot during invocation so re-entrant calls cannot alias `&mut ActiveContext`.
    let Some(active) = MUTATOR.with(Cell::take) else {
        unreachable!("Couldn't get mutator!");
    };
    let _restore = ActiveMutatorGuard { prev: Some(active) };
    unsafe { (active.mutate_fn)(active.ctx, data, size, max_size) }
}

/// A mutator which invokes a libFuzzer-like custom mutator or crossover.
///
/// The `CROSSOVER` constant
/// controls whether this mutator invokes `LLVMFuzzerCustomMutate` and `LLVMFuzzerCustomCrossover`.
/// You should avoid using crossover-like mutators with custom mutators as this may lead to the
/// injection of some input portions to another in ways which violate structure.
#[derive(Debug)]
pub struct LLVMCustomMutator<S, SM, const CROSSOVER: bool> {
    mutator: SM,
    intermediary: BytesInput,
    scratch: Vec<u8>,
    scratch_dirty: usize,
    other_buf: Vec<u8>,
    phantom: PhantomData<S>,
}

impl<S, SM, const CROSSOVER: bool> LLVMCustomMutator<S, SM, CROSSOVER> {
    fn from_inner(mutator: SM) -> Self {
        Self {
            mutator,
            intermediary: BytesInput::new(Vec::new()),
            scratch: Vec::new(),
            scratch_dirty: 0,
            other_buf: Vec::new(),
            phantom: PhantomData,
        }
    }
}

impl<S, SM> LLVMCustomMutator<S, SM, false> {
    /// Create the mutator which will invoke the custom mutator, emitting an error if the custom mutator is not present
    ///
    /// # Safety
    /// Will create the specified libfuzzer custom mutator `mutate` fn.
    /// Only safe if the custom mutator implementation is correct.
    pub unsafe fn mutate(mutator: SM) -> Result<Self, Error> {
        if has_custom_mutator() {
            Ok(unsafe { Self::mutate_unchecked(mutator) })
        } else {
            Err(Error::illegal_state(
                "Cowardly refusing to create a LLVMFuzzerMutator if a custom mutator is not defined.",
            ))
        }
    }

    /// Create the mutator which will invoke the custom mutator without checking if it exists first
    ///
    /// # Safety
    /// Will create the specified libfuzzer custom mutator and not check if it exists.
    /// Only safe if the custom mutator implementation is correct and exists.
    pub unsafe fn mutate_unchecked(mutator: SM) -> Self {
        Self::from_inner(mutator)
    }
}

impl<S, SM> LLVMCustomMutator<S, SM, true> {
    /// Create the mutator which will invoke the custom crossover, emitting an error if the custom crossover is not present
    ///
    /// # Safety
    /// Will create the specified libfuzzer custom crossover mutator.
    /// Only safe if the custom mutator crossover implementation is correct.
    pub unsafe fn crossover(mutator: SM) -> Result<Self, Error> {
        if has_custom_crossover() {
            Ok(unsafe { Self::crossover_unchecked(mutator) })
        } else {
            Err(Error::illegal_state(
                "Cowardly refusing to create a LLVMFuzzerMutator if a custom crossover is not defined.",
            ))
        }
    }

    /// Create the mutator which will invoke the custom crossover without checking if it exists first
    ///
    /// # Safety
    /// Will create the specified libfuzzer custom mutator crossover and not check if it exists.
    /// Only safe if the custom mutator crossover implementation is correct and exists.
    pub unsafe fn crossover_unchecked(mutator: SM) -> Self {
        Self::from_inner(mutator)
    }

    /// Ensure `self.scratch` holds at least `max_len` initialized bytes without re-zeroing the
    /// entire buffer on every call.
    ///
    /// Clears only the prefix marked dirty by the previous call (`..self.scratch_dirty`), keeping
    /// all bytes initialized while matching libFuzzer's contract that `Out` is an output buffer
    /// (bytes scribbled past a previously returned length stay initialized, not re-zeroed).
    fn prepare_scratch(&mut self, max_len: usize) {
        if max_len > self.scratch.capacity().saturating_mul(2) {
            // Allocate freshly zeroed memory so large `max_len` values can use lazily zeroed OS
            // pages and skip copying dead bytes from a much smaller buffer.
            self.scratch = vec![0u8; max_len];
            self.scratch_dirty = 0;
        } else if self.scratch.len() < max_len {
            self.scratch.resize(max_len, 0);
        } else if max_len <= SCRATCH_SHRINK_THRESHOLD
            && self.scratch.capacity() > SCRATCH_SHRINK_THRESHOLD
        {
            self.scratch.truncate(max_len);
            self.scratch.shrink_to(SCRATCH_SHRINK_THRESHOLD);
            self.scratch_dirty = self.scratch_dirty.min(max_len);
        }

        let dirty_end = self.scratch_dirty.min(self.scratch.len());
        self.scratch[..dirty_end].fill(0);
        // Treat the full window as dirty until the callback returns a valid length so errors and
        // unwinds still clear anything it may have written.
        self.scratch_dirty = max_len;
    }
}

impl<S, SM, const CROSSOVER: bool> ComposedByMutations for LLVMCustomMutator<S, SM, CROSSOVER>
where
    SM: ScheduledMutator<BytesInput, S>,
    SM::Mutations: MutatorsTuple<BytesInput, S>,
{
    type Mutations = SM::Mutations;
    fn mutations(&self) -> &Self::Mutations {
        self.mutator.mutations()
    }

    fn mutations_mut(&mut self) -> &mut Self::Mutations {
        self.mutator.mutations_mut()
    }
}

impl<S, SM, const CROSSOVER: bool> Named for LLVMCustomMutator<S, SM, CROSSOVER> {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("LLVMCustomMutator");
        &NAME
    }
}

impl<S, SM> Mutator<BytesInput, S> for LLVMCustomMutator<S, SM, false>
where
    S: HasRand + HasMaxSize,
    SM: ScheduledMutator<BytesInput, S>,
    SM::Mutations: MutatorsTuple<BytesInput, S>,
{
    #[inline]
    fn mutate(&mut self, state: &mut S, input: &mut BytesInput) -> Result<MutationResult, Error> {
        self.scheduled_mutate(state, input)
    }

    #[inline]
    fn post_exec(&mut self, state: &mut S, new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        self.mutator.post_exec(state, new_corpus_id)
    }
}

impl<S, SM> ScheduledMutator<BytesInput, S> for LLVMCustomMutator<S, SM, false>
where
    SM: ScheduledMutator<BytesInput, S>,
    S: HasRand + HasMaxSize,
    SM::Mutations: MutatorsTuple<BytesInput, S>,
{
    fn iterations(&self, state: &mut S, input: &BytesInput) -> u64 {
        self.mutator.iterations(state, input)
    }

    fn schedule(&self, state: &mut S, input: &BytesInput) -> MutationId {
        self.mutator.schedule(state, input)
    }

    fn scheduled_mutate(
        &mut self,
        state: &mut S,
        input: &mut BytesInput,
    ) -> Result<MutationResult, Error> {
        let max_len = state.max_size();
        if max_len == 0 {
            return Ok(MutationResult::Skipped);
        }
        let seed = state.rand_mut().next();
        let len_orig = input.mutator_bytes().len().min(max_len);
        input.resize(max_len, 0);

        let new_len = with_active_mutator(
            state,
            &mut self.mutator,
            &mut self.intermediary,
            || unsafe {
                libafl_targets_libfuzzer_custom_mutator(
                    input.mutator_bytes_mut().as_mut_ptr(),
                    len_orig,
                    max_len,
                    seed as u32,
                )
            },
        )?;

        if new_len > max_len {
            return Err(Error::illegal_state(format!(
                "LLVMFuzzerCustomMutator returned more bytes than allowed. Expected up to {max_len} but got {new_len}"
            )));
        }
        input.resize(new_len, 0);
        Ok(MutationResult::Mutated)
    }
}

impl<S, SM> Mutator<BytesInput, S> for LLVMCustomMutator<S, SM, true>
where
    S: HasRand + HasMaxSize + HasCorpus<BytesInput>,
    SM: ScheduledMutator<BytesInput, S>,
    SM::Mutations: MutatorsTuple<BytesInput, S>,
{
    #[inline]
    fn mutate(&mut self, state: &mut S, input: &mut BytesInput) -> Result<MutationResult, Error> {
        self.scheduled_mutate(state, input)
    }

    #[inline]
    fn post_exec(&mut self, state: &mut S, new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        self.mutator.post_exec(state, new_corpus_id)
    }
}

impl<S, SM> ScheduledMutator<BytesInput, S> for LLVMCustomMutator<S, SM, true>
where
    SM: ScheduledMutator<BytesInput, S>,
    S: HasRand + HasMaxSize + HasCorpus<BytesInput>,
    SM::Mutations: MutatorsTuple<BytesInput, S>,
{
    fn iterations(&self, state: &mut S, input: &BytesInput) -> u64 {
        self.mutator.iterations(state, input)
    }

    fn schedule(&self, state: &mut S, input: &BytesInput) -> MutationId {
        self.mutator.schedule(state, input)
    }

    fn scheduled_mutate(
        &mut self,
        state: &mut S,
        input: &mut BytesInput,
    ) -> Result<MutationResult, Error> {
        let max_len = state.max_size();
        if max_len == 0 {
            return Ok(MutationResult::Skipped);
        }
        let id = random_corpus_id_with_disabled!(state.corpus(), state.rand_mut());
        // We don't want to use the testcase we're already using for splicing
        if let Some(cur) = state.corpus().current()
            && id == *cur
        {
            return Ok(MutationResult::Skipped);
        }

        let mut other_testcase = state.corpus().get_from_all(id)?.borrow_mut();
        let other = other_testcase.load_input(state.corpus())?;
        self.other_buf.clear();
        self.other_buf.extend_from_slice(other.mutator_bytes());
        drop(other_testcase);

        let seed = state.rand_mut().next();
        self.prepare_scratch(max_len);
        let len_orig = input.mutator_bytes().len();
        let out_ptr = self.scratch.as_mut_ptr();
        let data2_ptr = self.other_buf.as_ptr();
        let data2_len = self.other_buf.len();

        let new_len = with_active_mutator(
            state,
            &mut self.mutator,
            &mut self.intermediary,
            || unsafe {
                libafl_targets_libfuzzer_custom_crossover(
                    input.mutator_bytes().as_ptr(),
                    len_orig,
                    data2_ptr,
                    data2_len,
                    out_ptr,
                    max_len,
                    seed as u32,
                )
            },
        )?;

        if new_len > max_len {
            return Err(Error::illegal_state(format!(
                "LLVMFuzzerCustomCrossOver returned more bytes than allowed. Expected up to {max_len} but got {new_len}"
            )));
        }

        self.scratch_dirty = new_len;
        replace_bytes(input, &self.scratch[..new_len]);
        Ok(MutationResult::Mutated)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use core::ptr;

    use fast_rands::StdRand;
    use libafl::{
        corpus::InMemoryCorpus,
        inputs::BytesInput,
        mutators::{HavocScheduledMutator, havoc_mutations_no_crossover},
        state::StdState,
    };

    use super::{
        LLVMCustomMutator, LLVMFuzzerMutate, MUTATOR, SCRATCH_SHRINK_THRESHOLD, with_active_mutator,
    };

    #[test]
    fn test_llvm_fuzzer_mutate_null_and_zero_max_size() {
        let mut buf = [1u8, 2, 3, 4];
        assert_eq!(unsafe { LLVMFuzzerMutate(ptr::null_mut(), 4, 4) }, 0);
        assert_eq!(unsafe { LLVMFuzzerMutate(buf.as_mut_ptr(), 4, 0) }, 0);
    }

    #[test]
    fn test_active_mutator_roundtrip_and_restore() {
        let mut state = StdState::new(
            StdRand::with_seed(1),
            InMemoryCorpus::<BytesInput>::new(),
            InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap();
        let mut mutator = HavocScheduledMutator::new(havoc_mutations_no_crossover());
        let mut intermediary = BytesInput::new(Vec::new());
        let mut buf = [0x41u8; 16];

        let new_len = with_active_mutator(&mut state, &mut mutator, &mut intermediary, || unsafe {
            LLVMFuzzerMutate(buf.as_mut_ptr(), 8, buf.len())
        })
        .unwrap();
        assert!(new_len <= buf.len());
        assert!(MUTATOR.with(|slot| slot.get().is_none()));
    }

    #[test]
    fn test_prepare_scratch_reuses_clears_dirty_and_shrinks_outlier() {
        let mut mutator: LLVMCustomMutator<(), _, true> =
            unsafe { LLVMCustomMutator::crossover_unchecked(()) };

        mutator.prepare_scratch(1024);
        let ptr = mutator.scratch.as_ptr();
        assert_eq!(mutator.scratch.len(), 1024);
        assert!(mutator.scratch.iter().all(|&b| b == 0));
        assert_eq!(mutator.scratch_dirty, 1024);

        // Simulate a callback returning 16 bytes; a sentinel past `scratch_dirty` verifies that
        // the untouched tail is not re-zeroed on the next call.
        mutator.scratch[..16].fill(0xAA);
        mutator.scratch[512] = 0x55;
        mutator.scratch_dirty = 16;

        mutator.prepare_scratch(1024);
        assert_eq!(mutator.scratch.as_ptr(), ptr);
        assert!(mutator.scratch[..16].iter().all(|&b| b == 0));
        assert_eq!(mutator.scratch[512], 0x55);

        // Leaving `scratch_dirty` at `max_len` (error/unwind path) clears the whole window.
        mutator.prepare_scratch(1024);
        assert_eq!(mutator.scratch[512], 0);

        // A smaller `max_len` below the shrink threshold still clears the full prior dirty prefix
        // so later growth back to 1024 cannot observe stale bytes.
        mutator.scratch[..200].fill(0xCC);
        mutator.scratch_dirty = 200;
        mutator.prepare_scratch(64);
        assert!(mutator.scratch[..200].iter().all(|&b| b == 0));
        mutator.scratch_dirty = 8;

        // Large outlier is reused while `max_len` stays large, then shrunk once `max_len` drops.
        let large = SCRATCH_SHRINK_THRESHOLD * 4;
        mutator.prepare_scratch(large);
        let large_ptr = mutator.scratch.as_ptr();
        mutator.scratch[..16].fill(0xDD);
        mutator.scratch_dirty = 16;
        mutator.prepare_scratch(large);
        assert_eq!(mutator.scratch.as_ptr(), large_ptr);
        assert!(mutator.scratch[..16].iter().all(|&b| b == 0));

        mutator.scratch[..32].fill(0xEE);
        mutator.scratch_dirty = 32;
        mutator.prepare_scratch(1024);
        assert!(mutator.scratch.capacity() <= SCRATCH_SHRINK_THRESHOLD);
        assert_eq!(mutator.scratch.len(), 1024);
        assert!(mutator.scratch[..32].iter().all(|&b| b == 0));
    }
}
