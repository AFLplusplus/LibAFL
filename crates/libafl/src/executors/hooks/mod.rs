//! Hooks for the executors.
//! These will be executed right before and after the executor's harness run.

#[cfg(all(feature = "std", any(unix, windows)))]
use alloc::string::String;

/// windows crash/timeout handler and asan death callback
#[cfg(all(windows, feature = "std"))]
pub mod windows;

/// *nix crash handler
#[cfg(all(unix, feature = "std"))]
pub mod unix;

#[cfg(all(feature = "std", unix))]
/// The hook for inprocess fork executor
pub mod inprocess_fork;

/// The hook for inprocess executor
pub mod inprocess;

/// Timer-related stuff
#[cfg(feature = "std")]
pub mod timer;

/// Intel Processor Trace (PT)
#[cfg(all(
    feature = "intel_pt",
    any(windows, target_os = "linux"),
    target_arch = "x86_64"
))]
pub mod intel_pt;

/// Blocks until the user types `QUIT`, or stdin is closed or fails.
#[cfg(all(feature = "std", any(unix, windows)))]
pub(crate) fn wait_for_quit() {
    let mut line = String::new();
    loop {
        line.clear();
        match std::io::stdin().read_line(&mut line) {
            Ok(0) => {
                log::error!("Stdin was closed while waiting for QUIT, continuing");
                return;
            }
            Ok(_) if line.trim() == "QUIT" => return,
            Ok(_) => {}
            Err(err) => {
                log::error!("Could not read stdin while waiting for QUIT, continuing: {err}");
                return;
            }
        }
    }
}

/// The hook that runs before and after the executor runs the target
pub trait ExecutorHook<I, S> {
    /// Init this hook
    fn init(&mut self, state: &mut S);
    /// The hook that runs before runs the target
    fn pre_exec(&mut self, state: &mut S, input: &I);
    /// The hook that runs before runs the target
    fn post_exec(&mut self, state: &mut S, input: &I);
}

/// The hook that runs before and after the executor runs the target
pub trait ExecutorHooksTuple<I, S> {
    /// Init these hooks
    fn init_all(&mut self, state: &mut S);
    /// The hooks that runs before runs the target
    fn pre_exec_all(&mut self, state: &mut S, input: &I);
    /// The hooks that runs after runs the target
    fn post_exec_all(&mut self, state: &mut S, input: &I);
}

impl<I, S> ExecutorHooksTuple<I, S> for () {
    fn init_all(&mut self, _state: &mut S) {}
    fn pre_exec_all(&mut self, _state: &mut S, _input: &I) {}
    fn post_exec_all(&mut self, _state: &mut S, _input: &I) {}
}

impl<Head, Tail, I, S> ExecutorHooksTuple<I, S> for (Head, Tail)
where
    Head: ExecutorHook<I, S>,
    Tail: ExecutorHooksTuple<I, S>,
{
    fn init_all(&mut self, state: &mut S) {
        self.0.init(state);
        self.1.init_all(state);
    }

    fn pre_exec_all(&mut self, state: &mut S, input: &I) {
        self.0.pre_exec(state, input);
        self.1.pre_exec_all(state, input);
    }

    fn post_exec_all(&mut self, state: &mut S, input: &I) {
        self.0.post_exec(state, input);
        self.1.post_exec_all(state, input);
    }
}
