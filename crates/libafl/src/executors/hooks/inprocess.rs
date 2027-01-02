//! The hook for `InProcessExecutor`
#[cfg(all(feature = "std", any(unix, windows)))]
use core::cell::Cell;
#[cfg(any(unix, all(windows, feature = "std")))]
use core::sync::atomic::{Ordering, compiler_fence};
use core::{
    ffi::c_void,
    marker::PhantomData,
    ptr::{null, null_mut},
    time::Duration,
};

#[cfg(all(unix, feature = "std"))]
use libafl_bolts::minibsod::{BsodInfo, generate_minibsod_to_vec};
#[cfg(all(unix, feature = "std", not(miri)))]
use libafl_bolts::os::unix_signals::setup_signal_handler;
#[cfg(all(windows, feature = "std"))]
use libafl_bolts::os::windows_exceptions::setup_exception_handler;
#[cfg(all(windows, feature = "std"))]
use windows::Win32::System::Threading::{CRITICAL_SECTION, PTP_TIMER};

#[cfg(feature = "std")]
use crate::executors::hooks::timer::TimerStruct;
use crate::{
    Error, HasObjective,
    events::{EventFirer, EventRestarter},
    executors::{Executor, HasObservers, hooks::ExecutorHook, inprocess::HasInProcessHooks},
    feedbacks::Feedback,
    state::{HasExecutions, HasSolutions},
};
#[cfg(all(unix, feature = "std"))]
use crate::{
    executors::{
        ExitKind, hooks::unix::unix_signal_handler, inprocess::run_observers_and_save_state,
    },
    state::HasCorpus,
};
#[cfg(any(unix, windows))]
use crate::{inputs::Input, observers::ObserversTuple, state::HasCurrentTestcase};

/// # Safety
/// `data` must point to a valid, exclusively accessed `InProcessExecutorHandlerData` whose
/// non-null pointers match the concrete types expected by the monomorphized panic handler.
#[cfg(all(feature = "std", any(unix, windows)))]
pub(crate) type PanicHandlerFuncPtr = unsafe fn(*mut InProcessExecutorHandlerData);

#[cfg(all(feature = "std", any(unix, windows)))]
std::thread_local! {
    /// Per-thread panic handler installed by [`InProcessHooks::pre_exec`] and cleared in
    /// [`InProcessHooks::post_exec`] so unrelated threads panicking cannot race on `GLOBAL_STATE`.
    pub(crate) static CURRENT_PANIC_HANDLER: Cell<Option<PanicHandlerFuncPtr>> =
        const { Cell::new(None) };
}

/// Timeout scheduling strategy for in-process execution timers.
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub enum TimeoutMode {
    /// Arm and disarm the OS timer around every execution (default).
    ///
    /// Never delivers `SIGALRM` unless a single execution exceeds the timeout.
    #[default]
    PerExec,
    /// Amortize timer syscalls across fast executions using a monotonic absolute deadline.
    ///
    /// On Linux, keeps a single `CLOCK_MONOTONIC` timer armed with `TIMER_ABSTIME` and updates an
    /// atomic deadline per execution (zero syscalls on fast runs) while still firing genuine
    /// timeouts at the exact configured duration. Because the one-shot `SIGALRM` fires at most
    /// once per timeout interval to advance the deadline, targets must tolerate `EINTR` or be
    /// CPU-bound. On other platforms, falls back to [`Self::PerExec`].
    Amortized,
}

/// The inmem executor's handlers.
#[expect(missing_debug_implementations)]
pub struct InProcessHooks<I, S> {
    /// On crash C function pointer
    #[cfg(feature = "std")]
    pub crash_handler: *const c_void,
    /// On timeout C function pointer
    #[cfg(feature = "std")]
    pub timeout_handler: *const c_void,
    /// On panic handler function pointer
    #[cfg(all(feature = "std", any(unix, windows)))]
    panic_handler: Option<PanicHandlerFuncPtr>,
    /// `TImer` struct
    #[cfg(feature = "std")]
    pub timer: TimerStruct,
    phantom: PhantomData<(I, S)>,
}

/// Any hooks that is about timeout
pub trait HasTimeout {
    /// Return ref to timer
    #[cfg(feature = "std")]
    fn timer(&self) -> &TimerStruct;
    /// Return mut ref to timer
    #[cfg(feature = "std")]
    fn timer_mut(&mut self) -> &mut TimerStruct;
    #[cfg(all(feature = "std", windows))]
    /// The timer object
    #[cfg(all(feature = "std", windows))]
    fn ptp_timer(&self) -> &PTP_TIMER;
    #[cfg(all(feature = "std", windows))]
    /// The critical section
    fn critical(&self) -> &CRITICAL_SECTION;
    #[cfg(all(feature = "std", windows))]
    /// The critical section (mut)
    fn critical_mut(&mut self) -> &mut CRITICAL_SECTION;
    #[cfg(all(feature = "std", windows))]
    /// The timeout in milli sec
    #[cfg(all(feature = "std", windows))]
    fn milli_sec(&self) -> i64;
    #[cfg(all(feature = "std", windows))]
    /// The timeout in milli sec (mut ref)
    fn millis_sec_mut(&mut self) -> &mut i64;
    #[cfg(not(all(unix, feature = "std")))]
    /// Handle timeout for batch mode timeout
    fn handle_timeout(&mut self) -> bool;
    #[cfg(all(unix, feature = "std"))]
    /// Handle timeout for batch mode timeout
    fn handle_timeout(&mut self, data: &mut InProcessExecutorHandlerData) -> bool;
}

impl<I, S> HasTimeout for InProcessHooks<I, S> {
    #[cfg(feature = "std")]
    fn timer(&self) -> &TimerStruct {
        &self.timer
    }
    #[cfg(feature = "std")]
    fn timer_mut(&mut self) -> &mut TimerStruct {
        &mut self.timer
    }

    #[cfg(all(feature = "std", windows))]
    fn ptp_timer(&self) -> &PTP_TIMER {
        self.timer().ptp_timer()
    }

    #[cfg(all(feature = "std", windows))]
    fn critical(&self) -> &CRITICAL_SECTION {
        self.timer().critical()
    }

    #[cfg(all(feature = "std", windows))]
    fn critical_mut(&mut self) -> &mut CRITICAL_SECTION {
        self.timer_mut().critical_mut()
    }

    #[cfg(all(feature = "std", windows))]
    fn milli_sec(&self) -> i64 {
        self.timer().milli_sec()
    }

    #[cfg(all(feature = "std", windows))]
    fn millis_sec_mut(&mut self) -> &mut i64 {
        self.timer_mut().milli_sec_mut()
    }

    #[cfg(not(all(unix, feature = "std")))]
    fn handle_timeout(&mut self) -> bool {
        false
    }

    #[cfg(all(unix, feature = "std"))]
    fn handle_timeout(&mut self, _data: &mut InProcessExecutorHandlerData) -> bool {
        false
    }
}

impl<I, S> ExecutorHook<I, S> for InProcessHooks<I, S> {
    fn init(&mut self, _state: &mut S) {}
    /// Call before running a target.
    fn pre_exec(&mut self, _state: &mut S, _input: &I) {
        #[cfg(feature = "std")]
        // This is very important!!!!!
        // Don't remove these pointer settings.
        // Imagine there are two executors, you have to set the correct crash handlers for each of the executor.
        unsafe {
            let data = &raw mut GLOBAL_STATE;
            assert!((*data).crash_handler.is_null());
            // usually timeout handler and crash handler is set together
            // so no check for timeout handler is null or not
            (*data).crash_handler = self.crash_handler;
            (*data).timeout_handler = self.timeout_handler;
        }
        #[cfg(all(feature = "std", any(unix, windows)))]
        CURRENT_PANIC_HANDLER.set(self.panic_handler);

        #[cfg(all(feature = "std", not(all(miri, target_vendor = "apple"))))]
        self.timer_mut().set_timer();
    }

    /// Call after running a target.
    fn post_exec(&mut self, _state: &mut S, _input: &I) {
        // # Safety
        // We're calling this only once per execution, in a single thread.
        #[cfg(all(feature = "std", not(all(miri, target_vendor = "apple"))))]
        self.timer_mut().unset_timer();
        #[cfg(all(feature = "std", any(unix, windows)))]
        CURRENT_PANIC_HANDLER.set(None);
        // # Safety
        // `GLOBAL_STATE` is a valid static accessed on the single fuzzing thread after the timer
        // is disarmed and target execution has completed, with no concurrent borrows.
        #[cfg(feature = "std")]
        unsafe {
            let data = &raw mut GLOBAL_STATE;
            (*data).crash_handler = null();
            (*data).timeout_handler = null();
        }
    }
}

#[cfg(all(feature = "std", any(unix, windows)))]
#[cfg_attr(miri, allow(dead_code))]
pub(crate) struct InProcessSignalHandler;

impl<I, S> InProcessHooks<I, S> {
    /// Create new [`InProcessHooks`].
    #[cfg(any(unix, windows))]
    pub fn new<E, EM, OF, Z>(exec_tmout: Duration) -> Result<Self, Error>
    where
        E: Executor<EM, I, S, Z> + HasObservers + HasInProcessHooks<I, S>,
        E::Observers: ObserversTuple<I, S>,
        EM: EventFirer<I, S> + EventRestarter<S>,
        OF: Feedback<EM, I, E::Observers, S>,
        S: HasExecutions + HasSolutions<I> + HasCurrentTestcase<I>,
        Z: HasObjective<Objective = OF>,
        I: Input + Clone,
    {
        Self::with_timeout_mode::<E, EM, OF, Z>(exec_tmout, TimeoutMode::PerExec)
    }

    /// Create new [`InProcessHooks`] with an explicit [`TimeoutMode`].
    #[cfg(unix)]
    pub fn with_timeout_mode<E, EM, OF, Z>(
        exec_tmout: Duration,
        timeout_mode: TimeoutMode,
    ) -> Result<Self, Error>
    where
        E: Executor<EM, I, S, Z> + HasObservers + HasInProcessHooks<I, S>,
        E::Observers: ObserversTuple<I, S>,
        EM: EventFirer<I, S> + EventRestarter<S>,
        OF: Feedback<EM, I, E::Observers, S>,
        S: HasExecutions + HasSolutions<I> + HasCurrentTestcase<I>,
        Z: HasObjective<Objective = OF>,
        I: Input + Clone,
    {
        #[cfg(not(feature = "std"))]
        let (_exec_tmout, _timeout_mode) = (exec_tmout, timeout_mode);
        #[cfg(feature = "std")]
        unix_signal_handler::ensure_panic_hook_installed();
        // # Safety
        // `InProcessSignalHandler` is a ZST, so `NonNull::dangling()` is non-null, aligned, and
        // valid for `'static`, and signal dispatch checks `GLOBAL_STATE` handler pointers.
        #[cfg(all(not(miri), unix, feature = "std"))]
        unsafe {
            setup_signal_handler(
                core::ptr::NonNull::<InProcessSignalHandler>::dangling().as_ptr(),
            )?;
        }

        compiler_fence(Ordering::SeqCst);
        Ok(Self {
            #[cfg(feature = "std")]
            crash_handler: unix_signal_handler::inproc_crash_handler::<E, EM, I, OF, S, Z>
                as *const c_void,
            #[cfg(feature = "std")]
            timeout_handler: unix_signal_handler::inproc_timeout_handler::<E, EM, I, OF, S, Z>
                as *const _,
            #[cfg(feature = "std")]
            panic_handler: Some(unix_signal_handler::inproc_panic_handler::<E, EM, I, OF, S, Z>),
            #[cfg(feature = "std")]
            timer: TimerStruct::with_mode(exec_tmout, timeout_mode),
            phantom: PhantomData,
        })
    }

    /// Create new [`InProcessHooks`] with an explicit [`TimeoutMode`].
    #[cfg(windows)]
    pub fn with_timeout_mode<E, EM, OF, Z>(
        exec_tmout: Duration,
        _timeout_mode: TimeoutMode,
    ) -> Result<Self, Error>
    where
        E: Executor<EM, I, S, Z> + HasObservers + HasInProcessHooks<I, S>,
        E::Observers: ObserversTuple<I, S>,
        EM: EventFirer<I, S> + EventRestarter<S>,
        I: Input + Clone,
        OF: Feedback<EM, I, E::Observers, S>,
        S: HasExecutions + HasSolutions<I> + HasCurrentTestcase<I>,
        Z: HasObjective<Objective = OF>,
    {
        let ret;
        // # Safety
        // `InProcessSignalHandler` is a ZST so `NonNull::dangling()` is valid for `'static`, and
        // the handler pointers match `GLOBAL_STATE` types and are null-checked before dispatch.
        #[cfg(feature = "std")]
        unsafe {
            crate::executors::hooks::windows::windows_exception_handler::ensure_panic_hook_installed();
            setup_exception_handler(
                core::ptr::NonNull::<InProcessSignalHandler>::dangling().as_ptr(),
            )?;
            compiler_fence(Ordering::SeqCst);
            let crash_handler =
                crate::executors::hooks::windows::windows_exception_handler::inproc_crash_handler::<
                    E,
                    EM,
                    I,
                    OF,
                    S,
                    Z,
                > as *const _;
            let timeout_handler =
                crate::executors::hooks::windows::windows_exception_handler::inproc_timeout_handler::<
                    E,
                    EM,
                    I,
                    OF,
                    S,
                    Z,
                > as *const c_void;
            let panic_handler: Option<PanicHandlerFuncPtr> = Some(
                crate::executors::hooks::windows::windows_exception_handler::inproc_panic_handler::<
                    E,
                    EM,
                    I,
                    OF,
                    S,
                    Z,
                >,
            );
            let timer = TimerStruct::new(exec_tmout, timeout_handler);
            ret = Ok(Self {
                crash_handler,
                timeout_handler,
                panic_handler,
                timer,
                phantom: PhantomData,
            });
        }
        #[cfg(not(feature = "std"))]
        {
            let _exec_tmout = exec_tmout;
            ret = Ok(Self {
                phantom: PhantomData,
            });
        }

        ret
    }

    /// Create a new [`InProcessHooks`]
    #[cfg(all(not(unix), not(windows)))]
    pub fn new<E, EM, OF, Z>(exec_tmout: Duration) -> Result<Self, Error>
    where
        E: Executor<EM, I, S, Z> + HasObservers + HasInProcessHooks<I, S>,
        EM: EventFirer<I, S> + EventRestarter<S>,
        OF: Feedback<EM, I, E::Observers, S>,
        S: HasExecutions + HasSolutions<I>,
        Z: HasObjective<Objective = OF>,
    {
        Self::with_timeout_mode::<E, EM, OF, Z>(exec_tmout, TimeoutMode::PerExec)
    }

    /// Create a new [`InProcessHooks`] with an explicit [`TimeoutMode`].
    #[cfg(all(not(unix), not(windows)))]
    pub fn with_timeout_mode<E, EM, OF, Z>(
        _exec_tmout: Duration,
        _timeout_mode: TimeoutMode,
    ) -> Result<Self, Error>
    where
        E: Executor<EM, I, S, Z> + HasObservers + HasInProcessHooks<I, S>,
        EM: EventFirer<I, S> + EventRestarter<S>,
        OF: Feedback<EM, I, E::Observers, S>,
        S: HasExecutions + HasSolutions<I>,
        Z: HasObjective<Objective = OF>,
    {
        Ok(Self {
            phantom: PhantomData,
        })
    }

    /// Replace the handlers with `nop` handlers, deactivating the handlers
    #[must_use]
    #[cfg(not(windows))]
    pub fn nop() -> Self {
        Self {
            #[cfg(feature = "std")]
            crash_handler: null(),
            #[cfg(feature = "std")]
            timeout_handler: null(),
            #[cfg(all(feature = "std", unix))]
            panic_handler: None,
            #[cfg(feature = "std")]
            timer: TimerStruct::new(Duration::ZERO),
            phantom: PhantomData,
        }
    }
}

/// The global state of the in-process harness.
#[derive(Debug)]
pub struct InProcessExecutorHandlerData {
    /// the pointer to the state
    pub state_ptr: *mut c_void,
    /// the pointer to the event mgr
    pub event_mgr_ptr: *mut c_void,
    /// the pointer to the fuzzer
    pub fuzzer_ptr: *mut c_void,
    /// the pointer to the executor
    pub executor_ptr: *const c_void,
    pub(crate) current_input_ptr: *const c_void,

    #[cfg(feature = "std")]
    pub(crate) signal_handler_depth: usize,

    /// The timeout handler
    #[cfg(feature = "std")]
    pub crash_handler: *const c_void,
    /// The timeout handler
    #[cfg(feature = "std")]
    pub timeout_handler: *const c_void,

    #[cfg(all(windows, feature = "std"))]
    pub(crate) ptp_timer: Option<PTP_TIMER>,
    #[cfg(all(windows, feature = "std"))]
    pub(crate) in_target: u64,
    #[cfg(all(windows, feature = "std"))]
    pub(crate) critical: *mut c_void,
    /// Whether to generate a crash dump (minibsod) on crash. Defaults to true.
    pub(crate) crashdump: bool,
}

unsafe impl Send for InProcessExecutorHandlerData {}
unsafe impl Sync for InProcessExecutorHandlerData {}

impl InProcessExecutorHandlerData {
    #[cfg(feature = "std")]
    const SIGNAL_HANDLER_MAX_DEPTH: usize = 3;

    /// # Safety
    /// Only safe if not called twice and if the executor is not used from another borrow after this.
    #[cfg(all(feature = "std", any(unix, windows)))]
    pub(crate) unsafe fn executor_mut<'a, E>(&self) -> &'a mut E {
        unsafe { (self.executor_ptr as *mut E).as_mut().unwrap() }
    }

    /// # Safety
    /// Only safe if not called twice and if the state is not used from another borrow after this.
    #[cfg(all(feature = "std", any(unix, windows)))]
    pub(crate) unsafe fn state_mut<'a, S>(&self) -> &'a mut S {
        unsafe { (self.state_ptr as *mut S).as_mut().unwrap() }
    }

    /// # Safety
    /// Only safe if not called twice and if the event manager is not used from another borrow after this.
    #[cfg(all(feature = "std", any(unix, windows)))]
    pub(crate) unsafe fn event_mgr_mut<'a, EM>(&self) -> &'a mut EM {
        unsafe { (self.event_mgr_ptr as *mut EM).as_mut().unwrap() }
    }

    /// # Safety
    /// Only safe if not called twice and if the fuzzer is not used from another borrow after this.
    #[cfg(all(feature = "std", any(unix, windows)))]
    pub(crate) unsafe fn fuzzer_mut<'a, Z>(&self) -> &'a mut Z {
        unsafe { (self.fuzzer_ptr as *mut Z).as_mut().unwrap() }
    }

    /// # Safety
    /// Only safe if not called concurrently.
    #[cfg(all(feature = "std", any(unix, windows)))]
    pub(crate) unsafe fn take_current_input<'a, I>(&mut self) -> &'a I {
        let r = unsafe { (self.current_input_ptr as *const I).as_ref().unwrap() };
        self.current_input_ptr = null();
        r
    }

    #[cfg(all(feature = "std", any(unix, windows)))]
    pub(crate) fn is_valid(&self) -> bool {
        !self.current_input_ptr.is_null()
    }

    /// Returns true if signal handling max depth has been reached, false otherwise
    #[cfg(all(feature = "std", any(unix, windows)))]
    pub(crate) fn signal_handler_enter(&mut self) -> (bool, usize) {
        self.signal_handler_depth += 1;
        (
            self.signal_handler_depth >= Self::SIGNAL_HANDLER_MAX_DEPTH,
            self.signal_handler_depth,
        )
    }

    #[cfg(all(feature = "std", any(unix, windows)))]
    pub(crate) fn signal_handler_exit(&mut self) {
        self.signal_handler_depth -= 1;
    }

    /// if data is valid, safely report a crash and return true.
    /// return false otherwise.
    ///
    /// # Safety
    ///
    /// Should only be called to signal a crash in the target
    #[cfg(all(unix, feature = "std"))]
    pub unsafe fn maybe_report_crash<E, EM, I, OF, S, Z>(
        &mut self,
        bsod_info: Option<BsodInfo>,
    ) -> bool
    where
        E: Executor<EM, I, S, Z> + HasObservers,
        E::Observers: ObserversTuple<I, S>,
        EM: EventFirer<I, S> + EventRestarter<S>,
        OF: Feedback<EM, I, E::Observers, S>,
        S: HasExecutions + HasSolutions<I> + HasCorpus<I> + HasCurrentTestcase<I>,
        Z: HasObjective<Objective = OF>,
        I: Input + Clone,
    {
        unsafe {
            if self.is_valid() {
                let executor = self.executor_mut::<E>();
                // disarms timeout in case of timeout
                let state = self.state_mut::<S>();
                let event_mgr = self.event_mgr_mut::<EM>();
                let fuzzer = self.fuzzer_mut::<Z>();
                let input = self.take_current_input::<I>();

                log::error!("Target crashed!");

                if GLOBAL_STATE.crashdump
                    && let Some(bsod_info) = bsod_info
                {
                    let bsod = generate_minibsod_to_vec(
                        bsod_info.signal,
                        &bsod_info.siginfo,
                        bsod_info.ucontext.as_ref(),
                    );

                    if let Ok(bsod) = bsod
                        && let Ok(r) = core::str::from_utf8(&bsod)
                    {
                        log::error!("{r}");
                    }
                }

                run_observers_and_save_state::<E, EM, I, OF, S, Z>(
                    executor,
                    state,
                    input,
                    fuzzer,
                    event_mgr,
                    ExitKind::Crash,
                );

                return true;
            }

            false
        }
    }
}

/// Exception handling needs some nasty globals.
pub(crate) static mut GLOBAL_STATE: InProcessExecutorHandlerData = InProcessExecutorHandlerData {
    // The state ptr for signal handling
    state_ptr: null_mut(),
    // The event manager ptr for signal handling
    event_mgr_ptr: null_mut(),
    // The fuzzer ptr for signal handling
    fuzzer_ptr: null_mut(),
    // The executor ptr for signal handling
    executor_ptr: null(),
    // The current input for signal handling
    current_input_ptr: null(),

    #[cfg(feature = "std")]
    signal_handler_depth: 0,

    // The crash handler fn
    #[cfg(feature = "std")]
    crash_handler: null(),
    // The timeout handler fn
    #[cfg(feature = "std")]
    timeout_handler: null(),
    #[cfg(all(windows, feature = "std"))]
    ptp_timer: None,
    #[cfg(all(windows, feature = "std"))]
    in_target: 0,
    #[cfg(all(windows, feature = "std"))]
    critical: null_mut(),
    crashdump: true,
};

/// Get the inprocess State
///
/// # Safety
/// This is a *very* dangerous and mainly for internal use (unless you _really_ know what you're doing.
/// The type is not checked and needs to be specified correctly.
/// Only safe if not called twice and if the state is not accessed from another borrow while this one is alive.
#[must_use]
pub unsafe fn inprocess_get_state<'a, S>() -> Option<&'a mut S> {
    // # Safety
    // As unsafe as it gets, but the function is documented accordingly.
    unsafe { (GLOBAL_STATE.state_ptr as *mut S).as_mut() }
}
