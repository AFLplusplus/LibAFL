#[cfg(all(unix, not(miri)))]
use core::mem::ManuallyDrop;
use core::{cell::Cell, marker::PhantomData};
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

use hashbrown::HashMap;
use libafl::executors::hooks::ExecutorHook;

/// The list of functions that this execution has observed, synchronized across threads.
///
/// On Unix, initialize this (for example via [`CallHook::init`] or [`LazyLock::force`]) before
/// forking from a multithreaded process so the `pthread_atfork` callbacks are registered first,
/// and do not fork while holding the lock.
pub static FUNCTION_LIST: LazyLock<Mutex<HashMap<usize, usize>>> = LazyLock::new(|| {
    #[cfg(all(unix, not(miri)))]
    // SAFETY: The callbacks only take and release the lock.
    let res =
        unsafe { libc::pthread_atfork(Some(before_fork), Some(after_fork), Some(after_fork)) };
    #[cfg(all(unix, not(miri)))]
    assert_eq!(res, 0, "Failed to register the fork callbacks");
    Mutex::new(HashMap::new())
});

std::thread_local! {
    static IN_CALL_HOOK: Cell<bool> = const { Cell::new(false) };
    /// `ManuallyDrop`, so that this stays usable while the thread exits.
    #[cfg(all(unix, not(miri)))]
    static FORK_GUARD: Cell<Option<ManuallyDrop<FunctionListGuard>>> = const { Cell::new(None) };
}

type FunctionListGuard = MutexGuard<'static, HashMap<usize, usize>>;

fn lock_function_list() -> FunctionListGuard {
    FUNCTION_LIST.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Holds the lock during a fork, or the child could inherit it from a thread that it does not have.
#[cfg(all(unix, not(miri)))]
extern "C" fn before_fork() {
    // Within the hook, this thread holds the lock already.
    if !IN_CALL_HOOK.get() {
        FORK_GUARD.set(Some(ManuallyDrop::new(lock_function_list())));
    }
}

#[cfg(all(unix, not(miri)))]
extern "C" fn after_fork() {
    drop(FORK_GUARD.take().map(ManuallyDrop::into_inner));
}

struct CallHookGuard;

impl Drop for CallHookGuard {
    fn drop(&mut self) {
        IN_CALL_HOOK.set(false);
    }
}

#[unsafe(no_mangle)]
/// The runtime code inserted at every callinst invocation (if you used `function-logging.cc`).
///
/// # Safety
/// Must not be called from an async-signal handler, as it acquires [`FUNCTION_LIST`]'s mutex.
pub unsafe extern "C" fn __libafl_target_call_hook(id: usize) {
    // Guard against same-thread re-entry (e.g. an instrumented allocator during map growth)
    // and skip calls during thread-local storage teardown.
    if !matches!(IN_CALL_HOOK.try_with(|flag| flag.replace(true)), Ok(false)) {
        return;
    }
    let _guard = CallHookGuard;
    let mut list = lock_function_list();
    let count = list.entry(id).or_insert(0);
    *count = count.saturating_add(1);
}

/// The empty struct to clear the `FUNCTION_LIST` before the execution
#[derive(Debug, Copy, Clone, Default)]
pub struct CallHook<I, S> {
    phantom: PhantomData<(I, S)>,
}

impl<I, S> CallHook<I, S> {
    /// The constructor
    #[must_use]
    pub fn new() -> Self {
        Self {
            phantom: PhantomData,
        }
    }
}

impl<I, S> ExecutorHook<I, S> for CallHook<I, S> {
    fn init(&mut self, _state: &mut S) {
        // Registers the fork callbacks before the target starts any threads.
        LazyLock::force(&FUNCTION_LIST);
    }

    fn pre_exec(&mut self, _state: &mut S, _input: &I) {
        lock_function_list().clear();
    }

    fn post_exec(&mut self, _state: &mut S, _input: &I) {}
}

#[cfg(test)]
mod tests {
    #[cfg(all(unix, not(miri)))]
    use core::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    use libafl::executors::hooks::ExecutorHook;

    use super::{__libafl_target_call_hook, CallHook, FUNCTION_LIST};

    #[test]
    fn test_call_hook_concurrent_access() {
        /// Only this test uses this id. Other tests may add their own ones at any time.
        const ID: usize = 0xDEAD_BEEF;

        let mut hook = CallHook::<(), ()>::new();
        hook.pre_exec(&mut (), &());

        thread::scope(|s| {
            for t in 0..4usize {
                s.spawn(move || {
                    for i in 0..64usize {
                        unsafe {
                            __libafl_target_call_hook((t << 8) | i);
                        }
                    }
                });
            }
            s.spawn(|| {
                let mut h = CallHook::<(), ()>::new();
                for _ in 0..8 {
                    h.pre_exec(&mut (), &());
                }
            });
        });

        unsafe {
            __libafl_target_call_hook(ID);
        }
        assert!(FUNCTION_LIST.lock().unwrap().contains_key(&ID));
        hook.pre_exec(&mut (), &());
        assert!(!FUNCTION_LIST.lock().unwrap().contains_key(&ID));
    }

    #[cfg(all(unix, not(miri)))]
    #[test]
    fn test_call_hook_works_in_forked_child() {
        const FORKS: usize = 64;
        const TIMEOUT_SECS: libc::c_uint = 5;

        // Register the `pthread_atfork` callbacks before spawning threads or forking.
        let mut hook = CallHook::<(), ()>::new();
        hook.init(&mut ());

        let stop = AtomicBool::new(false);
        thread::scope(|s| {
            s.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    unsafe { __libafl_target_call_hook(0) };
                }
            });
            let mut status = 0;
            for _ in 0..FORKS {
                // SAFETY: The child only calls the hook, and exits.
                unsafe {
                    let pid = libc::fork();
                    assert!(pid >= 0);
                    if pid == 0 {
                        libc::alarm(TIMEOUT_SECS);
                        __libafl_target_call_hook(1);
                        libc::_exit(0);
                    }
                    assert_eq!(libc::waitpid(pid, &raw mut status, 0), pid);
                }
                if status != 0 {
                    break;
                }
            }
            stop.store(true, Ordering::Relaxed);
            assert_eq!(status, 0);
        });
    }
}
