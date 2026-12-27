//! The [`Launcher`] spawns and supervises multiple fuzzer instances in parallel across CPU cores.
//!
//! It is transport-agnostic: pass any [`LaunchableEventManager`] backend to [`Launcher::launch`],
//! such as an LLMP, TCP, simple, or custom backend, optionally wrapped in a
//! [`crate::events::RestartingMgr`].
//!
//! Unless the `LIBAFL_DEBUG_OUTPUT` environment variable is set, `SpawnMode::Spawn` suppresses
//! child stdout/stderr when no files are configured, and both modes redirect to `stdout_file` /
//! `stderr_file` when provided.

use alloc::string::String;
use core::{num::NonZeroUsize, time::Duration};
#[cfg(not(unix))]
use std::process::Child;
#[cfg(unix)]
use std::{
    fs::File,
    os::unix::{io::AsRawFd, process::ExitStatusExt},
};
use std::{process::Stdio, thread, time::Instant};

#[cfg(unix)]
use libafl_bolts::os::{CTRL_C_EXIT, ForkResult, dup2, fork, waitpid_with_signals};
use libafl_bolts::{
    core_affinity::{CoreId, Cores, get_core_ids},
    os::startable_self,
};
use serde::{Deserialize, Serialize};
use typed_builder::TypedBuilder;

use crate::Error;

/// Internal environment variable indicating a spawned process is running as a client.
const AFL_LAUNCHER_CLIENT: &str = "AFL_LAUNCHER_CLIENT";

/// Environment variable that keeps child stdout and stderr attached for debugging.
const LIBAFL_DEBUG_OUTPUT: &str = "LIBAFL_DEBUG_OUTPUT";

/// Default delay in milliseconds between spawning consecutive clients.
pub const DEFAULT_LAUNCH_DELAY_MS: u64 = 10;

/// Default number of clients spawned per configured core.
const DEFAULT_OVERCOMMIT: usize = 1;

/// How long clients may take to exit on their own, once the broker is done.
const CLIENT_EXIT_TIMEOUT: Duration = Duration::from_secs(2);

/// How often to check if clients exited.
const CLIENT_EXIT_POLL_INTERVAL: Duration = Duration::from_millis(5);

/// A client process started by the [`Launcher`].
#[cfg(unix)]
type ClientProcess = libc::pid_t;
#[cfg(not(unix))]
type ClientProcess = Child;

/// Strategy used to start child processes.
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub enum SpawnMode {
    /// Fork the current process.
    #[cfg(unix)]
    #[default]
    Fork,
    /// Re-execute the current binary with the same command-line arguments.
    #[cfg_attr(not(unix), default)]
    Spawn,
}

impl SpawnMode {
    /// Select [`SpawnMode::Fork`] when `use_fork` is `true`, otherwise [`SpawnMode::Spawn`].
    #[cfg(unix)]
    #[must_use]
    pub const fn from_fork(use_fork: bool) -> Self {
        if use_fork { Self::Fork } else { Self::Spawn }
    }
}

/// Identity and core assignment for a client launched by [`Launcher`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientDescription {
    id: usize,
    overcommit_id: usize,
    core_id: CoreId,
}

impl ClientDescription {
    /// Create a [`ClientDescription`].
    #[must_use]
    pub const fn new(id: usize, overcommit_id: usize, core_id: CoreId) -> Self {
        Self {
            id,
            overcommit_id,
            core_id,
        }
    }

    /// Unique 1-based identifier among all clients spawned by this launcher.
    #[must_use]
    pub const fn id(&self) -> usize {
        self.id
    }

    /// [`CoreId`] this client is bound to.
    #[must_use]
    pub const fn core_id(&self) -> CoreId {
        self.core_id
    }

    /// Incremental 0-based identifier among clients sharing the same core.
    #[must_use]
    pub const fn overcommit_id(&self) -> usize {
        self.overcommit_id
    }

    /// Encode this description into an environment-variable-safe string.
    #[must_use]
    pub fn to_safe_string(&self) -> String {
        format!("{}_{}_{}", self.id, self.overcommit_id, self.core_id.0)
    }

    /// Parse a string produced by [`Self::to_safe_string`].
    pub fn try_from_safe_string(input: &str) -> Result<Self, Error> {
        let mut parts = input.split('_');
        let parse_next = |part: Option<&str>| -> Result<usize, Error> {
            part.ok_or_else(|| {
                Error::illegal_argument(format!("Malformed client description: {input}"))
            })?
            .parse::<usize>()
            .map_err(|err| {
                Error::illegal_argument(format!("Invalid client description `{input}`: {err}"))
            })
        };
        let id = parse_next(parts.next())?;
        let overcommit_id = parse_next(parts.next())?;
        let core_id = CoreId(parse_next(parts.next())?);
        if parts.next().is_some() {
            return Err(Error::illegal_argument(format!(
                "Unexpected trailing fields in client description: {input}"
            )));
        }
        Ok(Self {
            id,
            overcommit_id,
            core_id,
        })
    }
}

/// Transport backend that [`Launcher`] can supervise across multiple client processes.
///
/// Implement this trait for any event manager transport to plug it into [`Launcher::launch`].
/// Backends that also support crash/timeout recovery implement
/// [`crate::events::RestartableEventManager`] so they can be wrapped in
/// [`crate::events::RestartingMgr`].
pub trait LaunchableEventManager<I, S>: Sized {
    /// Event manager instance handed to each client callback.
    type Manager;

    /// Validate backend configuration before any child processes are started.
    fn validate(&self) -> Result<(), Error> {
        Ok(())
    }

    /// Whether the launcher parent process should run [`Self::run_broker`] after spawning clients.
    ///
    /// When `false`, the launcher waits for all client processes to finish on their own.
    fn spawns_broker(&self) -> bool {
        false
    }

    /// Hook called in the parent immediately before each `fork()`.
    fn pre_fork(&mut self) -> Result<(), Error> {
        Ok(())
    }

    /// Hook called in both parent and child immediately after each `fork()`.
    fn post_fork(&mut self, _is_child: bool) -> Result<(), Error> {
        Ok(())
    }

    /// Construct the client event manager and optional restored state inside a client process.
    fn build_client(
        self,
        client: &ClientDescription,
        spawn_mode: SpawnMode,
    ) -> Result<(Option<S>, Self::Manager), Error>;

    /// Run the broker loop in the parent process for `expected_clients` clients.
    ///
    /// The broker should also stop once `all_clients_exited` returns `true`, because clients that
    /// got killed do not disconnect.
    fn run_broker(
        self,
        _expected_clients: NonZeroUsize,
        _all_clients_exited: &mut dyn FnMut() -> bool,
    ) -> Result<(), Error> {
        Ok(())
    }
}

/// Process supervisor that launches a fuzzer client per configured core and optionally runs a
/// backend broker in the parent process.
#[derive(Debug, TypedBuilder)]
pub struct Launcher<'a> {
    /// CPU cores to spawn clients on.
    cores: &'a Cores,
    /// Number of clients to spawn on each selected core.
    #[builder(default = DEFAULT_OVERCOMMIT)]
    overcommit: usize,
    /// Delay in milliseconds between consecutive client launches.
    #[builder(default = DEFAULT_LAUNCH_DELAY_MS)]
    launch_delay: u64,
    /// Optional path to redirect client stdout to on Unix.
    #[cfg(unix)]
    #[builder(default)]
    stdout_file: Option<&'a str>,
    /// Optional path to redirect client stderr to on Unix. Falls back to `stdout_file` when unset.
    #[cfg(unix)]
    #[builder(default)]
    stderr_file: Option<&'a str>,
    /// How child processes are started.
    #[builder(default)]
    spawn_mode: SpawnMode,
}

impl Launcher<'_> {
    /// Launch all configured clients using `backend` and run the broker when requested.
    pub fn launch<B, CF, I, S>(self, backend: B, run_client: CF) -> Result<(), Error>
    where
        B: LaunchableEventManager<I, S>,
        CF: FnOnce(Option<S>, B::Manager, ClientDescription) -> Result<(), Error>,
    {
        match self.spawn_mode {
            #[cfg(unix)]
            SpawnMode::Fork => self.launch_fork(backend, run_client),
            SpawnMode::Spawn => self.launch_spawn(backend, run_client),
        }
    }

    fn validate_common<B, I, S>(&self, backend: &B) -> Result<(), Error>
    where
        B: LaunchableEventManager<I, S>,
    {
        if self.cores.ids.is_empty() {
            return Err(Error::illegal_argument(
                "No cores to spawn on given, cannot launch anything.",
            ));
        }
        if self.overcommit == 0 {
            return Err(Error::illegal_argument(
                "Overcommit count must be at least 1.",
            ));
        }
        backend.validate()
    }

    fn selected_clients(&self) -> Result<alloc::vec::Vec<ClientDescription>, Error> {
        let available = get_core_ids()?;
        let mut clients = alloc::vec::Vec::new();
        let mut index = 0_usize;
        for core_id in available {
            if self.cores.ids.contains(&core_id) {
                for overcommit_id in 0..self.overcommit {
                    index += 1;
                    clients.push(ClientDescription::new(index, overcommit_id, core_id));
                }
            }
        }
        if clients.is_empty() {
            return Err(Error::illegal_argument(
                "None of the requested cores are available on this host.",
            ));
        }
        Ok(clients)
    }

    #[cfg(unix)]
    fn open_output_files(&self) -> Result<(Option<File>, Option<File>), Error> {
        let stdout = self.stdout_file.map(File::create).transpose()?;
        let stderr = self.stderr_file.map(File::create).transpose()?;
        Ok((stdout, stderr))
    }

    #[cfg(unix)]
    fn redirect_stdio(stdout: Option<&File>, stderr: Option<&File>) -> Result<(), Error> {
        if let Some(out) = stdout {
            // SAFETY: `out` and optional `stderr` are open, valid file descriptors.
            unsafe {
                dup2(out.as_raw_fd(), libc::STDOUT_FILENO)?;
                let err_fd = stderr.map_or(out.as_raw_fd(), AsRawFd::as_raw_fd);
                dup2(err_fd, libc::STDERR_FILENO)?;
            }
        } else if let Some(err) = stderr {
            // SAFETY: `err` is an open, valid file descriptor.
            unsafe {
                dup2(err.as_raw_fd(), libc::STDERR_FILENO)?;
            }
        }
        Ok(())
    }

    fn run_broker_and_log<B, I, S>(
        backend: B,
        expected_clients: NonZeroUsize,
        all_clients_exited: &mut dyn FnMut() -> bool,
    ) -> Result<(), Error>
    where
        B: LaunchableEventManager<I, S>,
    {
        log::info!("Running broker for {expected_clients} client(s).");
        match backend.run_broker(expected_clients, all_clients_exited) {
            Ok(()) => Ok(()),
            Err(Error::ShuttingDown) => {
                log::info!("Broker shutting down");
                Ok(())
            }
            Err(err) => {
                log::error!("Broker exited with error: {err:?}");
                Err(err)
            }
        }
    }
}

struct SpawnGuard<F: FnOnce(&mut alloc::vec::Vec<T>), T> {
    items: alloc::vec::Vec<T>,
    on_drop: Option<F>,
}

impl<F: FnOnce(&mut alloc::vec::Vec<T>), T> SpawnGuard<F, T> {
    fn new(capacity: usize, on_drop: F) -> Self {
        Self {
            items: alloc::vec::Vec::with_capacity(capacity),
            on_drop: Some(on_drop),
        }
    }

    fn push(&mut self, item: T) {
        self.items.push(item);
    }

    #[cfg(unix)]
    fn disarm(&mut self) {
        self.on_drop = None;
    }

    fn into_inner(mut self) -> alloc::vec::Vec<T> {
        self.on_drop = None;
        core::mem::take(&mut self.items)
    }
}

impl<F: FnOnce(&mut alloc::vec::Vec<T>), T> Drop for SpawnGuard<F, T> {
    fn drop(&mut self) {
        if let Some(on_drop) = self.on_drop.take() {
            on_drop(&mut self.items);
        }
    }
}

#[cfg(windows)]
struct WindowsJob(windows::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl WindowsJob {
    fn new() -> Result<Self, Error> {
        use core::{ffi::c_void, mem::size_of};

        use windows::{
            Win32::System::JobObjects::{
                CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
                SetInformationJobObject,
            },
            core::PCWSTR,
        };

        // SAFETY: Creates an anonymous job object and configures kill-on-close so terminating or
        // closing the job tears down spawned clients together with any restarted grandchildren.
        unsafe {
            let handle = CreateJobObjectW(None, PCWSTR::null()).map_err(|err| {
                Error::unknown(format!("Failed to create Windows Job Object: {err}"))
            })?;
            let job = Self(handle);
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let info_len = u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
                .map_err(|err| {
                    Error::unknown(format!("Windows Job Object info size overflow: {err}"))
                })?;
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast::<c_void>(),
                info_len,
            )
            .map_err(|err| {
                Error::unknown(format!(
                    "Failed to configure Windows Job Object kill-on-close: {err}"
                ))
            })?;
            Ok(job)
        }
    }

    fn assign(&self, child: &Child) -> Result<(), Error> {
        use std::os::windows::io::AsRawHandle;

        use windows::Win32::{Foundation::HANDLE, System::JobObjects::AssignProcessToJobObject};

        // SAFETY: `self.0` is a valid job handle and `child` holds an open process handle.
        unsafe { AssignProcessToJobObject(self.0, HANDLE(child.as_raw_handle())) }.map_err(|err| {
            Error::unknown(format!(
                "Failed to assign child process {} to Windows Job Object: {err}",
                child.id()
            ))
        })
    }

    fn terminate(&self) {
        use windows::Win32::System::JobObjects::TerminateJobObject;

        // SAFETY: `self.0` is a valid job handle owned by `self`.
        if let Err(err) = unsafe { TerminateJobObject(self.0, 1) } {
            log::warn!("Failed to terminate Windows Job Object: {err}");
        }
    }
}

#[cfg(windows)]
impl Drop for WindowsJob {
    fn drop(&mut self) {
        use windows::Win32::Foundation::CloseHandle;

        // SAFETY: `self.0` is a valid job handle exclusively owned by `self`.
        if let Err(err) = unsafe { CloseHandle(self.0) } {
            log::warn!("Failed to close Windows Job Object handle: {err}");
        }
    }
}

impl Launcher<'_> {
    #[cfg(unix)]
    fn launch_fork<B, CF, I, S>(self, mut backend: B, run_client: CF) -> Result<(), Error>
    where
        B: LaunchableEventManager<I, S>,
        CF: FnOnce(Option<S>, B::Manager, ClientDescription) -> Result<(), Error>,
    {
        self.validate_common(&backend)?;
        let clients = self.selected_clients()?;
        let expected_clients = NonZeroUsize::try_from(clients.len())
            .map_err(|err| Error::illegal_state(format!("No clients to spawn: {err}")))?;
        let debug_output = std::env::var_os(LIBAFL_DEBUG_OUTPUT).is_some();
        let (opened_stdout, opened_stderr) = if debug_output {
            (None, None)
        } else {
            self.open_output_files()?
        };

        log::info!(
            "Spawning {expected_clients} client(s) on cores: {:?}",
            self.cores
        );
        let mut handles = SpawnGuard::new(clients.len(), Self::terminate_clients);
        for client_description in clients {
            backend.pre_fork()?;
            // SAFETY: Callers invoke `Launcher::launch` before spawning worker threads, and
            // `backend.pre_fork`/`post_fork` coordinate shared-memory state across the fork.
            let fork_res = match unsafe { fork() } {
                Ok(res) => res,
                Err(err) => {
                    if let Err(post_err) = backend.post_fork(false) {
                        log::warn!("Failed to run backend post_fork after fork error: {post_err}");
                    }
                    return Err(err);
                }
            };
            match fork_res {
                ForkResult::Parent(child) => {
                    handles.push(child.pid);
                    backend.post_fork(false)?;
                    log::info!(
                        "Child spawned with id {} on core {:?}",
                        client_description.id(),
                        client_description.core_id()
                    );
                }
                ForkResult::Child => {
                    // Disarm immediately so the child never signals earlier siblings on exit.
                    handles.disarm();
                    backend.post_fork(true)?;
                    thread::sleep(Duration::from_millis(
                        client_description.id() as u64 * self.launch_delay,
                    ));
                    client_description.core_id().set_affinity()?;
                    if !debug_output {
                        Self::redirect_stdio(opened_stdout.as_ref(), opened_stderr.as_ref())?;
                    }
                    drop((opened_stdout, opened_stderr));
                    let (state, mgr) =
                        backend.build_client(&client_description, SpawnMode::Fork)?;
                    return run_client(state, mgr, client_description);
                }
            }
        }
        drop((opened_stdout, opened_stderr));

        Self::supervise(backend, expected_clients, handles)
    }

    fn launch_spawn<B, CF, I, S>(self, backend: B, run_client: CF) -> Result<(), Error>
    where
        B: LaunchableEventManager<I, S>,
        CF: FnOnce(Option<S>, B::Manager, ClientDescription) -> Result<(), Error>,
    {
        match std::env::var(AFL_LAUNCHER_CLIENT) {
            Ok(core_conf) => {
                let client_description = ClientDescription::try_from_safe_string(&core_conf)?;
                client_description.core_id().set_affinity()?;
                let (state, mgr) = backend.build_client(&client_description, SpawnMode::Spawn)?;
                return run_client(state, mgr, client_description);
            }
            Err(std::env::VarError::NotPresent) => {}
            Err(err) => {
                return Err(Error::illegal_state(format!(
                    "Failed to read {AFL_LAUNCHER_CLIENT}: {err}"
                )));
            }
        }

        self.validate_common(&backend)?;
        let clients = self.selected_clients()?;
        let expected_clients = NonZeroUsize::try_from(clients.len())
            .map_err(|err| Error::illegal_state(format!("No clients to spawn: {err}")))?;
        let debug_output = std::env::var_os(LIBAFL_DEBUG_OUTPUT).is_some();

        log::info!(
            "Spawning {expected_clients} client(s) on cores: {:?}",
            self.cores
        );
        #[cfg(unix)]
        let (opened_stdout, opened_stderr) = if debug_output {
            (None, None)
        } else {
            self.open_output_files()?
        };

        #[cfg(windows)]
        let job = WindowsJob::new()?;
        let mut handles = SpawnGuard::new(clients.len(), |children| {
            #[cfg(windows)]
            job.terminate();
            Self::terminate_clients(children);
        });
        for (idx, client_description) in clients.into_iter().enumerate() {
            if idx > 0 && self.launch_delay > 0 {
                thread::sleep(Duration::from_millis(self.launch_delay));
            }
            let mut cmd = startable_self()?;
            cmd.env(AFL_LAUNCHER_CLIENT, client_description.to_safe_string());
            if !debug_output {
                #[cfg(unix)]
                {
                    let out = match &opened_stdout {
                        Some(f) => Stdio::from(f.try_clone()?),
                        None => Stdio::null(),
                    };
                    let err = match opened_stderr.as_ref().or(opened_stdout.as_ref()) {
                        Some(f) => Stdio::from(f.try_clone()?),
                        None => Stdio::null(),
                    };
                    cmd.stdout(out).stderr(err);
                }
                #[cfg(not(unix))]
                cmd.stdout(Stdio::null()).stderr(Stdio::null());
            }
            let child = cmd.spawn()?;
            #[cfg(windows)]
            let assign_res = job.assign(&child);
            #[cfg(unix)]
            let child = child.id().cast_signed();
            handles.push(child);
            #[cfg(windows)]
            assign_res?;
        }
        #[cfg(unix)]
        drop((opened_stdout, opened_stderr));

        Self::supervise(backend, expected_clients, handles)
    }

    /// Runs the broker, if the backend has one, until all clients exited.
    fn supervise<B, F, I, S>(
        backend: B,
        expected_clients: NonZeroUsize,
        mut clients: SpawnGuard<F, ClientProcess>,
    ) -> Result<(), Error>
    where
        B: LaunchableEventManager<I, S>,
        F: FnOnce(&mut alloc::vec::Vec<ClientProcess>),
    {
        if !backend.spawns_broker() {
            for client in &mut clients.into_inner() {
                Self::wait_for_client(client);
            }
            return Ok(());
        }
        let mut all_exited = || {
            clients.items.retain_mut(|client| !Self::has_exited(client));
            clients.items.is_empty()
        };
        Self::run_broker_and_log(backend, expected_clients, &mut all_exited)?;
        // Clients that exit on their own can still remove their shared memory.
        let start = Instant::now();
        while !all_exited() && start.elapsed() < CLIENT_EXIT_TIMEOUT {
            thread::sleep(CLIENT_EXIT_POLL_INTERVAL);
        }
        // Dropping `clients` terminates the remaining ones, also if the broker fails or panics.
        Ok(())
    }

    /// Checks if a client exited, without blocking. This may only return `true` once per client.
    #[cfg(unix)]
    fn has_exited(pid: &mut ClientProcess) -> bool {
        let mut status = 0;
        // SAFETY: `pid` is a child of this process that was not reaped yet.
        match unsafe { libc::waitpid(*pid, &raw mut status, libc::WNOHANG) } {
            0 => false,
            -1 => {
                let err = std::io::Error::last_os_error();
                log::warn!("Failed to wait for client with pid {pid}: {err}");
                // Something else in this process already reaped it.
                err.raw_os_error() == Some(libc::ECHILD)
            }
            _ => {
                let status = std::process::ExitStatus::from_raw(status);
                log::info!("Client with pid {pid} exited with {status}");
                true
            }
        }
    }

    #[cfg(not(unix))]
    fn has_exited(child: &mut ClientProcess) -> bool {
        match child.try_wait() {
            Ok(status) => status.is_some(),
            Err(err) => {
                log::warn!("Failed to wait for client with pid {}: {err}", child.id());
                false
            }
        }
    }

    #[cfg(unix)]
    fn wait_for_client(pid: &mut ClientProcess) {
        log::info!("Waiting for client with pid {pid} to exit...");
        let status = waitpid_with_signals(*pid);
        if status == CTRL_C_EXIT {
            log::info!("Client with pid {pid} exited with SIGINT/SIGTERM");
        } else if status != 0 {
            log::info!("Client with pid {pid} exited with status {status}");
        }
    }

    #[cfg(not(unix))]
    fn wait_for_client(child: &mut ClientProcess) {
        match child.wait() {
            Ok(status) => log::info!("Client with pid {} exited with {status}", child.id()),
            Err(err) => log::warn!("Failed to wait for client with pid {}: {err}", child.id()),
        }
    }

    fn terminate_clients(clients: &mut alloc::vec::Vec<ClientProcess>) {
        for client in &mut *clients {
            // Send SIGTERM (not SIGINT) so RestartingMgr supervisors forward shutdown to their
            // active child instead of ignoring it via SIGINT = SIG_IGN.
            // SAFETY: `client` is a child of this process that was not reaped yet.
            #[cfg(unix)]
            if unsafe { libc::kill(*client, libc::SIGTERM) } != 0 {
                let err = std::io::Error::last_os_error();
                log::warn!("Failed to send SIGTERM to client with pid {client}: {err}");
            }
            #[cfg(not(unix))]
            if let Err(err) = client.kill() {
                log::warn!("Failed to kill client with pid {}: {err}", client.id());
            }
        }
        for client in clients {
            Self::wait_for_client(client);
        }
    }
}

#[cfg(all(test, unix, not(miri)))]
mod tests {
    use std::process::Command;

    use super::Launcher;

    #[test]
    fn reaped_clients_have_exited() {
        let mut child = Command::new("true").spawn().unwrap();
        child.wait().unwrap();
        assert!(Launcher::has_exited(&mut child.id().cast_signed()));
    }
}
