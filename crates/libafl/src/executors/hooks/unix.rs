/// The inprocess executor singal handling code for unix
#[cfg(unix)]
pub mod unix_signal_handler {
    use alloc::{boxed::Box, vec::Vec};
    use core::mem::transmute;
    use std::{io::Write, panic};

    use libafl_bolts::os::{
        SIGNAL_RECURSION_EXIT,
        unix_signals::{Signal, SignalHandler, ucontext_t},
    };
    use libc::siginfo_t;

    use crate::{
        events::{EventFirer, EventRestarter},
        executors::{
            Executor, ExitKind, HasObservers, common_signals,
            hooks::inprocess::{
                CURRENT_PANIC_HANDLER, GLOBAL_STATE, HasTimeout, InProcessExecutorHandlerData,
            },
            inprocess::{HasInProcessHooks, run_observers_and_save_state},
        },
        feedbacks::Feedback,
        fuzzer::HasObjective,
        inputs::Input,
        observers::ObserversTuple,
        state::{HasCurrentTestcase, HasExecutions, HasSolutions},
    };

    pub(crate) type HandlerFuncPtr = unsafe fn(
        Signal,
        &mut siginfo_t,
        Option<&mut ucontext_t>,
        data: *mut InProcessExecutorHandlerData,
    );

    // A handler that does nothing.
    /*pub fn nop_handler(
        _signal: Signal,
        _info: &mut siginfo_t,
        _context: Option<&mut ucontext_t>,
        _data: &mut InProcessExecutorHandlerData,
    ) {
    }*/

    impl SignalHandler for crate::executors::hooks::inprocess::InProcessSignalHandler {
        /// # Safety
        /// Must be called from a Unix signal handler on the fuzzing thread with valid `info` and
        /// `context` while `GLOBAL_STATE` is not concurrently borrowed and handler types match.
        unsafe fn handle(
            &self,
            signal: Signal,
            info: &mut siginfo_t,
            context: Option<&mut ucontext_t>,
        ) {
            // # Safety
            // The caller upholds the signal-handler context and `GLOBAL_STATE` invariants required
            // by `handle_inprocess_signal`.
            unsafe { handle_inprocess_signal(signal, info, context) };
        }

        fn signals(&self) -> Vec<Signal> {
            common_signals()
        }
    }

    impl SignalHandler for InProcessExecutorHandlerData {
        /// # Safety
        /// This will mutably access `GLOBAL_STATE`, so `self` must not alias `GLOBAL_STATE` and
        /// `GLOBAL_STATE` must not be concurrently borrowed.
        unsafe fn handle(
            &self,
            signal: Signal,
            info: &mut siginfo_t,
            context: Option<&mut ucontext_t>,
        ) {
            // # Safety
            // The caller upholds the signal-handler context and `GLOBAL_STATE` invariants required
            // by `handle_inprocess_signal`.
            unsafe { handle_inprocess_signal(signal, info, context) };
        }

        fn signals(&self) -> Vec<Signal> {
            common_signals()
        }
    }

    /// # Safety
    /// Must be invoked from a signal handler on the fuzzing thread with valid `info` and
    /// `context`, with no concurrent access to `GLOBAL_STATE` and matching handler function types.
    unsafe fn handle_inprocess_signal(
        signal: Signal,
        info: &mut siginfo_t,
        context: Option<&mut ucontext_t>,
    ) {
        // # Safety
        // This runs in a signal handler, no other threads access these variables/borrows anymore.
        unsafe {
            let data = &raw mut GLOBAL_STATE;
            let (max_depth_reached, signal_depth) = (*data).signal_handler_enter();

            if max_depth_reached {
                log::error!(
                    "The in process signal handler has been triggered {signal_depth} times recursively, which is not expected. Exiting with error code {SIGNAL_RECURSION_EXIT}..."
                );
                libc::exit(SIGNAL_RECURSION_EXIT);
            }

            match signal {
                Signal::SigUser2 | Signal::SigAlarm => {
                    if !(*data).timeout_handler.is_null() {
                        let func: HandlerFuncPtr = transmute((*data).timeout_handler);
                        (func)(signal, info, context, data);
                    }
                }
                _ => {
                    if (*data).crash_handler.is_null() {
                        reraise_default(signal);
                    } else {
                        let func: HandlerFuncPtr = transmute((*data).crash_handler);
                        func(signal, info, context, data);
                    }
                }
            }
            (*data).signal_handler_exit();
        }
    }

    /// Lets `signal` kill the process once the signal handler returns, as nobody handles it. Only
    /// returning would run into the same fault again, forever.
    pub(crate) fn reraise_default(signal: Signal) {
        // SAFETY: Both functions are async-signal-safe.
        unsafe {
            libc::signal(signal.into(), libc::SIG_DFL);
            libc::raise(signal.into());
        }
    }

    /// # Safety
    /// `data` must be a valid, non-null pointer to `InProcessExecutorHandlerData` accessed without
    /// concurrent borrows, and when `is_valid()` holds its pointers must match `E, EM, I, OF, S, Z`.
    pub(crate) unsafe fn inproc_panic_handler<E, EM, I, OF, S, Z>(
        data: *mut InProcessExecutorHandlerData,
    ) where
        E: Executor<EM, I, S, Z> + HasObservers,
        E::Observers: ObserversTuple<I, S>,
        EM: EventFirer<I, S> + EventRestarter<S>,
        OF: Feedback<EM, I, E::Observers, S>,
        S: HasExecutions + HasSolutions<I> + HasCurrentTestcase<I>,
        Z: HasObjective<Objective = OF>,
        I: Input + Clone,
    {
        // # Safety
        // The caller guarantees `data` is valid and unaliased and that all stored pointers in
        // `*data` match the concrete type parameters `E, EM, I, OF, S, Z` when `is_valid()` is true.
        unsafe {
            let (max_depth_reached, signal_depth) = (*data).signal_handler_enter();
            if max_depth_reached {
                log::error!(
                    "The in process signal handler has been triggered {signal_depth} times recursively, which is not expected. Exiting with error code {SIGNAL_RECURSION_EXIT}..."
                );
                libc::exit(SIGNAL_RECURSION_EXIT);
            }
            if (*data).is_valid() {
                let input = (*data).take_current_input::<I>();
                let executor = (*data).executor_mut::<E>();
                let state = (*data).state_mut::<S>();
                let fuzzer = (*data).fuzzer_mut::<Z>();
                let event_mgr = (*data).event_mgr_mut::<EM>();
                run_observers_and_save_state::<E, EM, I, OF, S, Z>(
                    executor,
                    state,
                    input,
                    fuzzer,
                    event_mgr,
                    ExitKind::Crash,
                );
                libafl_bolts::os::exit(128 + 6);
            }
            (*data).signal_handler_exit();
        }
    }

    pub(crate) fn ensure_panic_hook_installed() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let old_hook = panic::take_hook();
            panic::set_hook(Box::new(move |panic_info| {
                old_hook(panic_info);
                if let Some(func) = CURRENT_PANIC_HANDLER.get() {
                    // # Safety
                    // `CURRENT_PANIC_HANDLER` is thread-local and only populated during
                    // `InProcessHooks::pre_exec`..`post_exec` on the fuzzing thread with a
                    // `PanicHandlerFuncPtr` matching `GLOBAL_STATE`'s concrete types.
                    unsafe { func(&raw mut GLOBAL_STATE) };
                }
            }));
        });
    }

    /// Invokes the `post_exec` hook on all observers in case of panic.
    ///
    /// # Safety
    /// Type parameters must match the concrete types stored in `GLOBAL_STATE` whenever `is_valid()` is `true`.
    pub unsafe fn setup_panic_hook<E, EM, I, OF, S, Z>()
    where
        E: Executor<EM, I, S, Z> + HasObservers,
        E::Observers: ObserversTuple<I, S>,
        EM: EventFirer<I, S> + EventRestarter<S>,
        OF: Feedback<EM, I, E::Observers, S>,
        S: HasExecutions + HasSolutions<I> + HasCurrentTestcase<I>,
        Z: HasObjective<Objective = OF>,
        I: Input + Clone,
    {
        let old_hook = panic::take_hook();
        panic::set_hook(Box::new(move |panic_info| {
            old_hook(panic_info);
            // # Safety
            // `&raw mut GLOBAL_STATE` is valid and the caller of `setup_panic_hook` guarantees the
            // type parameters `E, EM, I, OF, S, Z` match `GLOBAL_STATE` whenever `is_valid()` holds.
            unsafe { inproc_panic_handler::<E, EM, I, OF, S, Z>(&raw mut GLOBAL_STATE) };
        }));
    }

    /// Timeout-Handler for in-process fuzzing.
    /// It will store the current State to shmem, then exit.
    ///
    /// # Safety
    /// Well, signal handling is not safe
    #[cfg(unix)]
    #[allow(clippy::needless_pass_by_value)] // nightly no longer requires this
    pub unsafe fn inproc_timeout_handler<E, EM, I, OF, S, Z>(
        _signal: Signal,
        _info: &mut siginfo_t,
        _context: Option<&mut ucontext_t>,
        data: &mut InProcessExecutorHandlerData,
    ) where
        E: HasInProcessHooks<I, S> + HasObservers,
        E::Observers: ObserversTuple<I, S>,
        EM: EventFirer<I, S> + EventRestarter<S>,
        OF: Feedback<EM, I, E::Observers, S>,
        S: HasExecutions + HasSolutions<I> + HasCurrentTestcase<I>,
        Z: HasObjective<Objective = OF>,
        I: Input + Clone,
    {
        unsafe {
            // this stuff is for batch timeout; avoid forming `&mut E` on nested signal entry
            if data.signal_handler_depth == 1
                && !data.executor_ptr.is_null()
                && data
                    .executor_mut::<E>()
                    .inprocess_hooks_mut()
                    .handle_timeout(data)
            {
                return;
            }

            if !data.is_valid() {
                log::warn!("TIMEOUT or SIGUSR2 happened, but currently not fuzzing.");
                return;
            }

            let input = data.take_current_input::<I>();
            let executor = data.executor_mut::<E>();
            let state = data.state_mut::<S>();
            let event_mgr = data.event_mgr_mut::<EM>();
            let fuzzer = data.fuzzer_mut::<Z>();

            log::error!("Timeout in fuzz run.");

            run_observers_and_save_state::<E, EM, I, OF, S, Z>(
                executor,
                state,
                input,
                fuzzer,
                event_mgr,
                ExitKind::Timeout,
            );
            log::info!("Exiting");
            libafl_bolts::os::exit(55);
        }
    }

    /// Crash-Handler for in-process fuzzing.
    /// Will be used for signal handling.
    /// It will store the current State to shmem, then exit.
    ///
    /// # Safety
    /// Well, signal handling is not safe
    #[allow(clippy::needless_pass_by_value)] // nightly no longer requires this
    pub unsafe fn inproc_crash_handler<E, EM, I, OF, S, Z>(
        signal: Signal,
        _info: &mut siginfo_t,
        _context: Option<&mut ucontext_t>,
        data: &mut InProcessExecutorHandlerData,
    ) where
        E: Executor<EM, I, S, Z> + HasObservers,
        E::Observers: ObserversTuple<I, S>,
        EM: EventFirer<I, S> + EventRestarter<S>,
        OF: Feedback<EM, I, E::Observers, S>,
        S: HasExecutions + HasSolutions<I> + HasCurrentTestcase<I>,
        Z: HasObjective<Objective = OF>,
        I: Input + Clone,
    {
        unsafe {
            #[cfg(all(target_os = "android", target_arch = "aarch64"))]
            let _context = _context.map(|p| {
                &mut *(((core::ptr::from_mut(p) as *mut libc::c_void as usize) + 128)
                    as *mut libc::c_void as *mut ucontext_t)
            });

            log::error!("Crashed with {signal}");
            if data.is_valid() {
                let input = data.take_current_input::<I>();
                let executor = data.executor_mut::<E>();
                // disarms timeout in case of timeout
                let state = data.state_mut::<S>();
                let event_mgr = data.event_mgr_mut::<EM>();
                let fuzzer = data.fuzzer_mut::<Z>();

                log::error!("Child crashed!");

                if GLOBAL_STATE.crashdump {
                    let mut bsod = Vec::new();
                    {
                        let mut writer = std::io::BufWriter::new(&mut bsod);
                        let _ = writeln!(writer, "input: {:?}", input.generate_name(None));
                        let bsod = libafl_bolts::minibsod::generate_minibsod(
                            &mut writer,
                            signal,
                            _info,
                            _context.as_deref(),
                        );
                        if let Err(err) = bsod {
                            log::error!("generate_minibsod failed: {err}");
                        }
                        let _ = writer.flush();
                    }
                    if let Ok(r) = core::str::from_utf8(&bsod) {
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
            } else {
                {
                    log::error!("Double crash\n");
                    #[cfg(target_os = "android")]
                    let si_addr = (_info._pad[0] as i64) | ((_info._pad[1] as i64) << 32);
                    #[cfg(not(target_os = "android"))]
                    let si_addr = { _info.si_addr() as usize };

                    log::error!(
                        "We crashed at addr 0x{si_addr:x}, but are not in the target... Bug in the fuzzer? Exiting."
                    );

                    if GLOBAL_STATE.crashdump {
                        let mut bsod = Vec::new();
                        {
                            let mut writer = std::io::BufWriter::new(&mut bsod);
                            let bsod = libafl_bolts::minibsod::generate_minibsod(
                                &mut writer,
                                signal,
                                _info,
                                _context.as_deref(),
                            );
                            if let Err(err) = bsod {
                                log::error!("generate_minibsod failed: {err}");
                            }
                            let _ = writer.flush();
                        }
                        if let Ok(r) = core::str::from_utf8(&bsod) {
                            log::error!("{r}");
                        }
                    }
                }

                {
                    log::error!("Type QUIT to restart the child");
                    crate::executors::hooks::wait_for_quit();
                }

                // TODO tell the parent to not restart
            }

            libafl_bolts::os::exit(128 + (signal as i32));
        }
    }
}

#[cfg(all(test, feature = "std", not(miri)))]
mod tests {
    use libafl_bolts::os::unix_signals::setup_signal_handler;
    use serial_test::serial;

    use crate::executors::hooks::inprocess::InProcessSignalHandler;

    #[test]
    #[serial]
    fn test_crash_outside_of_target_kills_process() {
        const TIMEOUT_SECS: libc::c_uint = 5;

        let mut status = 0;
        // SAFETY: The child installs the ZST handler while no target runs (avoiding aliasing
        // `GLOBAL_STATE`), and crashes right away.
        unsafe {
            let pid = libc::fork();
            assert!(pid >= 0);
            if pid == 0 {
                if setup_signal_handler(
                    core::ptr::NonNull::<InProcessSignalHandler>::dangling().as_ptr(),
                )
                .is_ok()
                {
                    libc::signal(libc::SIGALRM, libc::SIG_DFL);
                    libc::alarm(TIMEOUT_SECS);
                    core::ptr::null_mut::<u8>().write_volatile(0);
                }
                libc::_exit(0);
            }
            assert_eq!(libc::waitpid(pid, &raw mut status, 0), pid);
        }
        assert!(libc::WIFSIGNALED(status));
        assert_eq!(libc::WTERMSIG(status), libc::SIGSEGV);
    }
}
