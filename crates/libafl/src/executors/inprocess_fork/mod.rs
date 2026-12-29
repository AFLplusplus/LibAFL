//! The `GenericInProcessForkExecutor` to do forking before executing the harness in-processly
use core::{
    fmt::{self, Debug, Formatter},
    time::Duration,
};

use libafl_bolts::{
    os::unix_signals::{Signal, ucontext_t},
    shmem::ShMemProvider,
    tuples::{RefIndexable, tuple_list},
};
use libc::siginfo_t;
use nix::unistd::{ForkResult, fork};

use super::hooks::ExecutorHooksTuple;
use crate::{
    Error,
    executors::{
        Executor, ExitKind, HasObservers, hooks::inprocess_fork::InProcessForkExecutorGlobalData,
        inprocess_fork::inner::GenericInProcessForkExecutorInner,
    },
    observers::ObserversTuple,
    state::HasExecutions,
};

/// The signature of the crash handler function
///
/// # Safety
/// Must only be called from a child signal handler while `data` holds pointers matching the
/// concrete executor, input, and state types for which the handler was monomorphized.
#[cfg_attr(miri, allow(dead_code))]
pub(crate) type ForkHandlerFuncPtr = unsafe fn(
    Signal,
    &mut siginfo_t,
    Option<&mut ucontext_t>,
    data: &InProcessForkExecutorGlobalData,
);

/// The inner structure of `InProcessForkExecutor`.
pub mod inner;
pub mod stateful;

/// The `InProcessForkExecutor` with no user hooks.
///
/// On Linux, when fuzzing a Rust target, set `panic = "abort"` in your `Cargo.toml` (see [Cargo documentation](https://doc.rust-lang.org/cargo/reference/profiles.html#panic)).
/// Else panics can not be caught by `LibAFL`.
pub type InProcessForkExecutor<EM, H, I, OT, S, SP, Z> =
    GenericInProcessForkExecutor<EM, H, (), I, OT, S, SP, Z>;

impl<H, I, OT, S, SP, EM, Z> InProcessForkExecutor<EM, H, I, OT, S, SP, Z>
where
    OT: ObserversTuple<I, S>,
{
    /// The constructor for `InProcessForkExecutor`
    pub fn new(
        harness_fn: H,
        observers: OT,
        fuzzer: &mut Z,
        state: &mut S,
        event_mgr: &mut EM,
        timeout: Duration,
        shmem_provider: SP,
    ) -> Result<Self, Error> {
        Self::with_hooks(
            tuple_list!(),
            harness_fn,
            observers,
            fuzzer,
            state,
            event_mgr,
            timeout,
            shmem_provider,
        )
    }
}

/// [`GenericInProcessForkExecutor`] is an executor that forks the current process before each execution.
///
/// On Linux, when fuzzing a Rust target, set `panic = "abort"` in your `Cargo.toml` (see [Cargo documentation](https://doc.rust-lang.org/cargo/reference/profiles.html#panic)).
/// Else panics can not be caught by `LibAFL`.
pub struct GenericInProcessForkExecutor<EM, H, HT, I, OT, S, SP, Z> {
    harness_fn: H,
    inner: GenericInProcessForkExecutorInner<EM, HT, I, OT, S, SP, Z>,
}

impl<H, HT, I, OT, S, SP, EM, Z> Debug for GenericInProcessForkExecutor<EM, H, HT, I, OT, S, SP, Z>
where
    HT: Debug,
    OT: Debug,
    SP: Debug,
{
    #[cfg(target_os = "linux")]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("GenericInProcessForkExecutor")
            .field("GenericInProcessForkExecutorInner", &self.inner)
            .finish()
    }

    #[cfg(not(target_os = "linux"))]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        #[cfg(not(target_os = "linux"))]
        return f
            .debug_struct("GenericInProcessForkExecutor")
            .field("GenericInProcessForkExecutorInner", &self.inner)
            .finish();
    }
}

impl<EM, H, HT, I, OT, S, SP, Z> Executor<EM, I, S, Z>
    for GenericInProcessForkExecutor<EM, H, HT, I, OT, S, SP, Z>
where
    H: FnMut(&I) -> ExitKind + Sized,
    HT: ExecutorHooksTuple<I, S>,
    OT: ObserversTuple<I, S>,
    S: HasExecutions,
    SP: ShMemProvider,
{
    #[inline]
    fn run_target(
        &mut self,
        fuzzer: &mut Z,
        state: &mut S,
        mgr: &mut EM,
        input: &I,
    ) -> Result<ExitKind, Error> {
        *state.executions_mut() += 1;

        unsafe {
            self.inner.shmem_provider.pre_fork()?;
            match fork() {
                Ok(ForkResult::Child) => {
                    // Child
                    self.inner.pre_run_target_child(fuzzer, state, mgr, input)?;
                    (self.harness_fn)(input);
                    crate::executors::hooks::inprocess_fork::FORK_EXECUTOR_GLOBAL_DATA
                        .leave_or_wait();
                    self.inner.post_run_target_child(fuzzer, state, mgr, input);
                    Ok(ExitKind::Ok)
                }
                Ok(ForkResult::Parent { child }) => {
                    // Parent
                    self.inner.parent(child)
                }
                Err(err) => Err(self.inner.fork_failed(err)),
            }
        }
    }
}

impl<H, HT, I, OT, S, SP, EM, Z> GenericInProcessForkExecutor<EM, H, HT, I, OT, S, SP, Z>
where
    HT: ExecutorHooksTuple<I, S>,
    OT: ObserversTuple<I, S>,
{
    /// Creates a new [`GenericInProcessForkExecutor`] with custom hooks
    #[expect(clippy::too_many_arguments)]
    pub fn with_hooks(
        userhooks: HT,
        harness_fn: H,
        observers: OT,
        fuzzer: &mut Z,
        state: &mut S,
        event_mgr: &mut EM,
        timeout: Duration,
        shmem_provider: SP,
    ) -> Result<Self, Error> {
        Ok(Self {
            harness_fn,
            inner: GenericInProcessForkExecutorInner::with_hooks(
                userhooks,
                observers,
                fuzzer,
                state,
                event_mgr,
                timeout,
                shmem_provider,
            )?,
        })
    }

    /// Retrieve the harness function.
    #[inline]
    #[must_use]
    pub fn harness(&self) -> &H {
        &self.harness_fn
    }

    /// Retrieve the harness function for a mutable reference.
    #[inline]
    #[must_use]
    pub fn harness_mut(&mut self) -> &mut H {
        &mut self.harness_fn
    }
}

impl<H, HT, I, OT, S, SP, EM, Z> HasObservers
    for GenericInProcessForkExecutor<EM, H, HT, I, OT, S, SP, Z>
{
    type Observers = OT;
    #[inline]
    fn observers(&self) -> RefIndexable<&Self::Observers, Self::Observers> {
        self.inner.observers()
    }

    #[inline]
    fn observers_mut(&mut self) -> RefIndexable<&mut Self::Observers, Self::Observers> {
        self.inner.observers_mut()
    }
}

/// signal hooks and `panic_hooks` for the child process
pub mod child_signal_handlers {
    use alloc::boxed::Box;
    use std::panic;

    use libafl_bolts::os::unix_signals::{Signal, ucontext_t};
    use libc::siginfo_t;

    use crate::{
        executors::{
            ExitKind, HasObservers,
            hooks::inprocess_fork::{FORK_EXECUTOR_GLOBAL_DATA, InProcessForkExecutorGlobalData},
        },
        observers::ObserversTuple,
    };

    /// invokes the `post_exec` hook on all observer in case the child process panics
    ///
    /// # Safety
    /// Caller must ensure that `E`, `I`, and `S` match the concrete types stored in
    /// `FORK_EXECUTOR_GLOBAL_DATA` whenever `current_input_ptr` is non-null.
    pub unsafe fn setup_child_panic_hook<E, I, S>()
    where
        E: HasObservers,
        E::Observers: ObserversTuple<I, S>,
    {
        let old_hook = panic::take_hook();
        // # Safety
        // `setup_child_panic_hook`'s caller guarantees `E`, `I`, and `S` match the pointers in
        // `FORK_EXECUTOR_GLOBAL_DATA`; `take_current_input` atomically ensures single-winner
        // access to `executor_mut` and `state_mut`, and `_exit_guard` terminates via `_exit`.
        panic::set_hook(Box::new(move |panic_info| unsafe {
            old_hook(panic_info);
            let data = &FORK_EXECUTOR_GLOBAL_DATA;
            if let Some(input) = data.take_current_input::<I>() {
                let _exit_guard = ExitOnDrop(128 + 6);
                let executor = data.executor_mut::<E>();
                let mut observers = executor.observers_mut();
                let state = data.state_mut::<S>();
                observers
                    .post_exec_all(state, input, &ExitKind::Crash)
                    .expect("Failed to run post_exec on observers");
            }
        }));
    }

    struct ExitOnDrop(i32);

    impl Drop for ExitOnDrop {
        fn drop(&mut self) {
            // # Safety
            // `libc::_exit` is async-signal-safe, takes only an integer status code, and
            // immediately terminates the forked child process.
            unsafe {
                libc::_exit(self.0);
            }
        }
    }

    /// # Safety
    /// Must only be called from a child signal handler while `data`'s non-null pointers point to
    /// valid `E`, `I`, and `S` instances that remain alive until the child exits via `_exit`.
    #[cfg(unix)]
    unsafe fn handle_child_signal<E, I, S>(
        signal: Signal,
        data: &InProcessForkExecutorGlobalData,
        exit_kind: ExitKind,
    ) where
        E: HasObservers,
        E::Observers: ObserversTuple<I, S>,
    {
        let _exit_guard = ExitOnDrop(128 + (signal as i32));
        // # Safety
        // The caller guarantees `data` holds valid `E`, `I`, and `S` pointers; atomic claiming in
        // `take_current_input` ensures single exclusive access to `executor_mut` and `state_mut`,
        // and `_exit_guard` guarantees `_exit` runs before returning.
        unsafe {
            if let Some(input) = data.take_current_input::<I>() {
                let executor = data.executor_mut::<E>();
                let mut observers = executor.observers_mut();
                let state = data.state_mut::<S>();
                observers
                    .post_exec_all(state, input, &exit_kind)
                    .expect("Failed to run post_exec on observers");
            }
        }
    }

    /// invokes the `post_exec` hook on all observer in case the child process crashes
    ///
    /// # Safety
    /// The function should only be called from a child crash handler.
    /// It will dereference the `data` pointers and assume they are valid.
    #[cfg(unix)]
    #[allow(clippy::needless_pass_by_value)] // nightly no longer requires this
    pub(crate) unsafe fn child_crash_handler<E, I, S>(
        signal: Signal,
        _info: &mut siginfo_t,
        _context: Option<&mut ucontext_t>,
        data: &InProcessForkExecutorGlobalData,
    ) where
        E: HasObservers,
        E::Observers: ObserversTuple<I, S>,
    {
        // # Safety
        // The caller guarantees this runs in a child crash signal handler with valid `data`
        // pointers matching `E`, `I`, and `S`.
        unsafe { handle_child_signal::<E, I, S>(signal, data, ExitKind::Crash) };
    }

    /// Invokes the `post_exec` hook on all observers in case the child process times out.
    ///
    /// # Safety
    /// Must only be called from a child timeout signal handler while `data`'s non-null pointers
    /// match `E`, `I`, and `S` and remain valid until `_exit`.
    #[cfg(unix)]
    #[allow(clippy::needless_pass_by_value)] // nightly no longer requires this
    pub(crate) unsafe fn child_timeout_handler<E, I, S>(
        signal: Signal,
        _info: &mut siginfo_t,
        _context: Option<&mut ucontext_t>,
        data: &InProcessForkExecutorGlobalData,
    ) where
        E: HasObservers,
        E::Observers: ObserversTuple<I, S>,
    {
        // # Safety
        // The caller guarantees this runs in a child timeout signal handler with valid `data`
        // pointers matching `E`, `I`, and `S`.
        unsafe { handle_child_signal::<E, I, S>(signal, data, ExitKind::Timeout) };
    }
}

#[cfg(test)]
#[cfg(all(feature = "fork", unix))]
mod tests {
    use libafl_bolts::tuples::tuple_list;
    use serial_test::serial;

    use crate::{
        executors::{Executor, ExitKind, inprocess_fork::GenericInProcessForkExecutorInner},
        inputs::NopInput,
    };

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore)]
    fn test_inprocessfork_exec() {
        use core::marker::PhantomData;

        use libafl_bolts::shmem::{ShMemProvider, StdShMemProvider};
        #[cfg(target_os = "linux")]
        use libc::{itimerspec, timespec};

        #[cfg(not(target_os = "linux"))]
        use crate::executors::hooks::timer::{Itimerval, Timeval};
        use crate::{
            events::SimpleEventManager,
            executors::{
                hooks::inprocess_fork::InChildProcessHooks,
                inprocess_fork::GenericInProcessForkExecutor,
            },
            fuzzer::NopFuzzer,
            state::NopState,
        };

        let provider = StdShMemProvider::new().unwrap();

        #[cfg(target_os = "linux")]
        let timespec = timespec {
            tv_sec: 5,
            tv_nsec: 0,
        };
        #[cfg(target_os = "linux")]
        let itimerspec = itimerspec {
            it_interval: timespec,
            it_value: timespec,
        };

        #[cfg(not(target_os = "linux"))]
        let timespec = Timeval {
            tv_sec: 5,
            tv_usec: 0,
        };
        #[cfg(not(target_os = "linux"))]
        let itimerspec = Itimerval {
            it_interval: timespec,
            it_value: timespec,
        };

        let mut harness = |_buf: &NopInput| ExitKind::Ok;
        let default = InChildProcessHooks::<NopInput, NopState<NopInput>>::nop();
        #[cfg(target_os = "linux")]
        let mut in_process_fork_executor = GenericInProcessForkExecutor {
            harness_fn: &mut harness,
            inner: GenericInProcessForkExecutorInner {
                hooks: tuple_list!(default),
                shmem_provider: provider,
                observers: tuple_list!(),
                itimerspec,
                phantom: PhantomData,
            },
        };
        #[cfg(not(target_os = "linux"))]
        let mut in_process_fork_executor = GenericInProcessForkExecutor {
            harness_fn: &mut harness,
            inner: GenericInProcessForkExecutorInner {
                hooks: tuple_list!(default),
                shmem_provider: provider,
                observers: tuple_list!(),
                itimerval: itimerspec,
                phantom: PhantomData,
            },
        };
        let input = NopInput {};
        let mut fuzzer: NopFuzzer = NopFuzzer::new();
        let mut state = NopState::new();
        let mut mgr: SimpleEventManager<NopInput, _, NopState<NopInput>> =
            SimpleEventManager::printing();
        in_process_fork_executor
            .run_target(&mut fuzzer, &mut state, &mut mgr, &input)
            .unwrap();
    }

    #[test]
    fn test_fork_global_data_take_current_input_is_single_claim() {
        use core::{
            ptr::{from_ref, null_mut},
            sync::atomic::Ordering,
        };

        use crate::executors::hooks::inprocess_fork::FORK_EXECUTOR_GLOBAL_DATA;

        // Repeated/idle `leave_or_wait()` must return immediately without hanging.
        FORK_EXECUTOR_GLOBAL_DATA
            .current_input_ptr
            .store(null_mut(), Ordering::Release);
        FORK_EXECUTOR_GLOBAL_DATA.leave_or_wait();
        FORK_EXECUTOR_GLOBAL_DATA.leave_or_wait();

        let input = NopInput {};
        FORK_EXECUTOR_GLOBAL_DATA
            .current_input_ptr
            .store(from_ref(&input).cast_mut().cast(), Ordering::Release);
        // # Safety
        // `current_input_ptr` points to the live stack `NopInput` `input`, the returned borrow is
        // dropped immediately by `.is_some()`, and `current_input_ptr` is cleared before exit.
        assert!(unsafe { FORK_EXECUTOR_GLOBAL_DATA.take_current_input::<NopInput>() }.is_some());
        // # Safety
        // `current_input_ptr` now holds the `HANDLER_CLAIMED` sentinel from the first call, so
        // `take_current_input` returns `None` without dereferencing any pointer.
        assert!(unsafe { FORK_EXECUTOR_GLOBAL_DATA.take_current_input::<NopInput>() }.is_none());
        FORK_EXECUTOR_GLOBAL_DATA
            .current_input_ptr
            .store(null_mut(), Ordering::Release);
    }

    #[test]
    #[serial]
    #[cfg(all(feature = "regex", not(miri)))]
    fn test_backtrace_observer_child_collects_distinct_crash_hashes() {
        use core::time::Duration;

        use libafl_bolts::shmem::{ShMem, ShMemProvider, StdShMemProvider};

        use crate::{
            events::SimpleEventManager,
            executors::{HasObservers, inprocess_fork::InProcessForkExecutor},
            fuzzer::NopFuzzer,
            inputs::BytesInput,
            observers::{BacktraceObserver, HarnessType, ObserverWithHashField, ObserversTuple},
            state::NopState,
        };

        #[inline(never)]
        fn crash_site_a() -> ! {
            std::process::abort()
        }

        #[inline(never)]
        fn crash_site_b() -> ! {
            let x = core::hint::black_box(1u8);
            core::hint::black_box(x);
            std::process::abort()
        }

        let mut provider = StdShMemProvider::new().unwrap();
        let mut bt_shmem = provider.new_shmem(size_of::<Option<u64>>()).unwrap();
        // # Safety
        // `bt_shmem` is freshly allocated and aligned for `Option<u64>`; initialize before reading.
        let bt_observer = unsafe {
            let slot: *mut Option<u64> = bt_shmem.as_mut_ptr_of().unwrap();
            slot.write(None);
            BacktraceObserver::from_shmem("bt", &mut bt_shmem, HarnessType::Child)
        };

        let mut harness = |input: &BytesInput| match input.as_ref().first().copied() {
            Some(1) => crash_site_a(),
            Some(2) => crash_site_b(),
            // # Safety
            // Immediately terminates only the forked child process without invoking handlers.
            Some(3) => unsafe {
                libc::raise(libc::SIGKILL);
                unreachable!()
            },
            _ => ExitKind::Ok,
        };

        let mut fuzzer = NopFuzzer::new();
        let mut state = NopState::<BytesInput>::new();
        let mut mgr: SimpleEventManager<BytesInput, _, NopState<BytesInput>> =
            SimpleEventManager::printing();
        let mut executor = InProcessForkExecutor::new(
            &mut harness,
            tuple_list!(bt_observer),
            &mut fuzzer,
            &mut state,
            &mut mgr,
            Duration::from_secs(5),
            provider,
        )
        .unwrap();

        let mut run = |byte: u8, expected: ExitKind| {
            let input = BytesInput::new(vec![byte]);
            let kind = executor
                .run_target(&mut fuzzer, &mut state, &mut mgr, &input)
                .unwrap();
            assert_eq!(kind, expected);
            // Simulate the parent's `post_exec_all`, which must not overwrite the child's hash.
            executor
                .observers_mut()
                .post_exec_all(&mut state, &input, &kind)
                .unwrap();
            executor.observers().0.hash()
        };

        assert_eq!(run(0, ExitKind::Ok), None);
        let hash_a = run(1, ExitKind::Crash);
        let hash_b = run(2, ExitKind::Crash);
        assert!(hash_a.is_some());
        assert!(hash_b.is_some());
        assert_ne!(hash_a, hash_b);
        // An unhooked SIGKILL must not inherit `hash_b` from the preceding crash.
        assert_eq!(run(3, ExitKind::Crash), None);
        assert_eq!(run(0, ExitKind::Ok), None);
    }
}
