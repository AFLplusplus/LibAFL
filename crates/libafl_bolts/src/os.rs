//! Operating System specific abstractions

#[cfg(all(unix, feature = "std"))]
use alloc::{borrow::Cow, ffi::CString, string::ToString};
#[cfg(all(unix, feature = "std"))]
use std::io::{stderr, stdout};
#[cfg(feature = "std")]
use std::{env, process::Command};
#[cfg(all(unix, feature = "std"))]
use std::{
    fs::File,
    os::fd::{AsRawFd, RawFd},
    sync::OnceLock,
};

#[cfg(unix)]
pub use exceptional::unix_signals;
#[cfg(unix)]
pub use exceptional::unix_signals::CTRL_C_EXIT;
#[cfg(all(windows, feature = "std"))]
pub use exceptional::windows_exceptions;
#[cfg(unix)]
use libafl_core::format;
// Allow a few extra features we need for the whole module
#[cfg(unix)]
use libc::pid_t;
#[cfg(all(unix, feature = "std"))]
pub use shmem_providers::pipes;
#[cfg(all(windows, feature = "std"))]
pub use windows_exceptions::CTRL_C_EXIT;

#[cfg(any(unix, all(windows, feature = "std")))]
use crate::Error;

/// A file that we keep open, pointing to /dev/null
#[cfg(all(feature = "std", unix))]
static NULL_FILE: OnceLock<File> = OnceLock::new();

/// Child Process Handle
#[cfg(unix)]
#[derive(Debug)]
pub struct ChildHandle {
    /// The process id
    pub pid: pid_t,
}

/// The special exit code when the target signal handler is crashing recursively
pub const SIGNAL_RECURSION_EXIT: i32 = 101;

#[cfg(unix)]
impl ChildHandle {
    /// Block until the child exited and the status code becomes available
    #[must_use]
    pub fn status(&self) -> i32 {
        waitpid_with_signals(self.pid)
    }
}

/// Returns the last OS error (errno).
#[must_use]
#[cfg(feature = "std")]
pub fn last_os_error() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Waits for a pid and returns the status
#[must_use]
#[cfg(unix)]
pub fn waitpid_with_signals(pid: i32) -> i32 {
    unsafe {
        let mut status = 0;
        #[cfg_attr(not(feature = "std"), expect(unused_mut))]
        let mut res = libc::waitpid(pid, &raw mut status, 0);
        #[cfg(feature = "std")]
        while res < 0 && last_os_error() == libc::EINTR {
            res = libc::waitpid(pid, &raw mut status, 0);
        }
        if res < 0 {
            return 0;
        }
        if libc::WIFSIGNALED(status) {
            let sig = libc::WTERMSIG(status);
            if sig == libc::SIGINT || sig == libc::SIGTERM {
                return CTRL_C_EXIT;
            }
            return 128 + sig;
        }
        libc::WEXITSTATUS(status)
    }
}

/// The `ForkResult` (result of a fork)
#[cfg(unix)]
#[derive(Debug)]
pub enum ForkResult {
    /// The fork finished, we are the parent process.
    /// The child has the handle `ChildHandle`.
    Parent(ChildHandle),
    /// The fork finished, we are the child process.
    Child,
}

/// Handles a signal until dropped, which restores the previous handler.
#[cfg(all(unix, feature = "std"))]
#[must_use]
pub struct SignalGuard {
    signal: unix_signals::Signal,
    previous: libc::sigaction,
}

#[cfg(all(unix, feature = "std"))]
impl core::fmt::Debug for SignalGuard {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SignalGuard")
            .field("signal", &self.signal)
            .finish_non_exhaustive()
    }
}

#[cfg(all(unix, feature = "std"))]
impl SignalGuard {
    /// Installs `handler`, which can also be [`libc::SIG_IGN`] or [`libc::SIG_DFL`].
    ///
    /// # Safety
    /// `handler` has to be an async-signal-safe `extern "C" fn(c_int)`, or one of the constants.
    pub unsafe fn new(
        signal: unix_signals::Signal,
        handler: libc::sighandler_t,
    ) -> Result<Self, Error> {
        // SAFETY: A zeroed `sigaction` is valid, with an empty mask.
        unsafe {
            let mut action: libc::sigaction = core::mem::zeroed();
            action.sa_sigaction = handler;
            action.sa_flags = libc::SA_RESTART;
            let mut previous = core::mem::zeroed();
            if libc::sigaction(signal.into(), &raw const action, &raw mut previous) != 0 {
                return Err(Error::last_os_error(format!("Failed to handle {signal}")));
            }
            Ok(Self { signal, previous })
        }
    }
}

#[cfg(all(unix, feature = "std"))]
impl Drop for SignalGuard {
    fn drop(&mut self) {
        // SAFETY: `previous` was returned by `sigaction`.
        if unsafe {
            libc::sigaction(
                self.signal.into(),
                &raw const self.previous,
                core::ptr::null_mut(),
            )
        } != 0
        {
            log::warn!(
                "Failed to restore the {} handler: {}",
                self.signal,
                std::io::Error::last_os_error()
            );
        }
    }
}

/// Unix has forks.
/// # Safety
/// A Normal fork. Runs on in two processes. Should be memory safe in general.
#[cfg(unix)]
pub unsafe fn fork() -> Result<ForkResult, Error> {
    unsafe {
        match libc::fork() {
            pid if pid > 0 => Ok(ForkResult::Parent(ChildHandle { pid })),
            pid if pid < 0 => {
                // Getting errno from rust is hard, we'll just let the libc print to stderr for now.
                // In any case, this should usually not happen.
                #[cfg(feature = "std")]
                {
                    let err_str = CString::new("Fork failed").unwrap();
                    libc::perror(err_str.as_ptr());
                }
                Err(Error::unknown(format!("Fork failed ({pid})")))
            }
            _ => Ok(ForkResult::Child),
        }
    }
}

/// Executes the current process from the beginning, as subprocess.
/// use `start_self.status()?` to wait for the child
#[cfg(feature = "std")]
pub fn startable_self() -> Result<Command, Error> {
    let mut startable = Command::new(env::current_exe()?);
    startable
        .current_dir(env::current_dir()?)
        .args(env::args().skip(1));
    Ok(startable)
}

/// "Safe" wrapper around `dup`, duplicating the given file descriptor
///
/// # Safety
/// The fd need to be a legal fd.
#[cfg(all(unix, feature = "std"))]
pub unsafe fn dup(fd: RawFd) -> Result<RawFd, Error> {
    match unsafe { libc::dup(fd) } {
        -1 => Err(Error::last_os_error(format!("Error calling dup({fd})"))),
        new_fd => Ok(new_fd),
    }
}

// Derived from https://github.com/RustPython/RustPython/blob/7996a10116681e9f85eda03413d5011b805e577f/stdlib/src/resource.rs#L113
// LICENSE: MIT https://github.com/RustPython/RustPython/commit/37355d612a451fba7fef8f13a1b9fdd51310b37e
/// Get the peak rss (Resident Set Size) of the all child processes
/// that have terminated and been waited for
#[cfg(all(unix, feature = "std"))]
pub fn peak_rss_mb_child_processes() -> Result<i64, Error> {
    use core::mem;
    use std::io;

    use libc::{RUSAGE_CHILDREN, rusage};

    let rss = unsafe {
        let mut rusage = mem::MaybeUninit::<rusage>::uninit();
        if libc::getrusage(RUSAGE_CHILDREN, rusage.as_mut_ptr()) == -1 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rusage.assume_init())
        }
    }?;
    let result = rss.ru_maxrss >> 10;
    // on 32 bit pointer size, we need to convert the result.
    #[cfg(target_pointer_width = "32")]
    let result = result.into();
    Ok(result)
}

/// "Safe" wrapper around dup2
///
/// # Safety
/// The fds need to be legal fds.
#[cfg(all(unix, feature = "std"))]
pub unsafe fn dup2(fd: RawFd, device: RawFd) -> Result<(), Error> {
    match unsafe { libc::dup2(fd, device) } {
        -1 => Err(Error::last_os_error(format!(
            "Error calling dup2({fd}, {device})"
        ))),
        _ => Ok(()),
    }
}

/// Closes `stdout` and `stderr` and returns a new `stdout` and `stderr`
/// to be used in the fuzzer for further logging.
///
/// # Safety
/// The function in itiself is safe, but it might have undesirable side effects since it closes `stdout` and `stderr`.
#[cfg(all(unix, feature = "std"))]
#[expect(unused_qualifications)]
pub unsafe fn dup_and_mute_outputs() -> Result<(RawFd, RawFd), Error> {
    let old_stdout = stdout().as_raw_fd();
    let old_stderr = stderr().as_raw_fd();
    let null_fd = crate::os::null_fd()?;

    // # Safety
    // Duplicates the corect file descriptors.
    unsafe {
        let new_stdout = crate::os::dup(old_stdout)?;
        let new_stderr = crate::os::dup(old_stderr)?;

        crate::os::dup2(null_fd, old_stdout)?;
        crate::os::dup2(null_fd, old_stderr)?;

        Ok((new_stdout, new_stderr))
    }
}

/// Gets the stringified version of the last `errno`, formatted via [`std::io::Error`]
/// (including its `(os error N)` suffix).
#[cfg(all(unix, feature = "std"))]
#[must_use]
pub fn last_error_str<'a>() -> Option<Cow<'a, str>> {
    let err = std::io::Error::last_os_error();
    err.raw_os_error().map(|_| Cow::Owned(err.to_string()))
}

/// Get a file descriptor ([`RawFd`]) pointing to "/dev/null"
#[cfg(all(unix, feature = "std"))]
pub fn null_fd() -> Result<RawFd, Error> {
    // We don't care about opening the file twice here - races are ok.
    if let Some(file) = NULL_FILE.get() {
        Ok(file.as_raw_fd())
    } else {
        let null_file = File::open("/dev/null")?;
        Ok(NULL_FILE.get_or_init(move || null_file).as_raw_fd())
    }
}

/// A cross-platform exit function that uses the safest method for the current OS.
/// On Linux, it uses `SYS_exit_group` to bypass potential deadlocks (like with Frida).
/// On other Unix systems, it uses `libc::_exit`.
/// On Windows, it uses `ExitProcess`.
pub fn exit(code: i32) -> ! {
    #[cfg(target_os = "linux")]
    unsafe {
        libc::syscall(libc::SYS_exit_group, code);
        // This should be unreachable, but just in case
        libc::_exit(code);
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    unsafe {
        libc::_exit(code);
    }

    #[cfg(windows)]
    unsafe {
        #[allow(clippy::cast_sign_loss)]
        windows::Win32::System::Threading::ExitProcess(code as u32);
    }

    #[cfg(not(any(unix, windows)))]
    {
        #[cfg(feature = "std")]
        std::process::exit(code);
        #[cfg(not(feature = "std"))]
        panic!("exit called with {code} on unsupported no_std platform");
    }
}

#[cfg(all(test, unix, feature = "std"))]
mod tests {
    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_last_error_str_returns_owned_non_empty() {
        assert!(std::fs::File::open("/nonexistent_libafl_bolts_test_path_9f8e7d").is_err());
        let s1 = super::last_error_str().expect("errno should be populated");
        assert!(matches!(s1, alloc::borrow::Cow::Owned(_)));
        assert!(!s1.is_empty());
    }
}
