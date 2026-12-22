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
#[cfg(unix)]
use std::{fs::File, os::unix::io::AsRawFd};
use std::{
    process::{Child, Stdio},
    thread,
};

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

    /// Prepare shared resources in the parent process immediately before spawning the first child.
    fn prepare_launch(&mut self) -> Result<(), Error> {
        Ok(())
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
    fn run_broker(self, _expected_clients: NonZeroUsize) -> Result<(), Error> {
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

    fn run_broker_and_log<B, I, S>(backend: B, expected_clients: NonZeroUsize) -> Result<(), Error>
    where
        B: LaunchableEventManager<I, S>,
    {
        log::info!("Running broker for {expected_clients} client(s).");
        match backend.run_broker(expected_clients) {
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
        let spawn_broker = backend.spawns_broker();

        log::info!(
            "Spawning {expected_clients} client(s) on cores: {:?}",
            self.cores
        );
        backend.prepare_launch()?;

        let mut handles = SpawnGuard::new(clients.len(), |pids| Self::wait_for_pids(pids, true));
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

        // Keep `handles` guarded across `run_broker_and_log` so a panicking broker still cleans
        // up spawned children.
        let broker_res = if spawn_broker {
            Self::run_broker_and_log(backend, expected_clients)
        } else {
            Ok(())
        };
        let handles = handles.into_inner();
        Self::wait_for_pids(&handles, spawn_broker);
        broker_res
    }

    fn launch_spawn<B, CF, I, S>(self, mut backend: B, run_client: CF) -> Result<(), Error>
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
        let spawn_broker = backend.spawns_broker();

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

        backend.prepare_launch()?;

        #[cfg(windows)]
        let job = WindowsJob::new()?;
        let mut handles = SpawnGuard::new(clients.len(), |children| {
            Self::wait_for_child_processes(
                children,
                true,
                #[cfg(windows)]
                &job,
            );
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
            handles.push(child);
            #[cfg(windows)]
            assign_res?;
        }
        #[cfg(unix)]
        drop((opened_stdout, opened_stderr));

        // Keep `handles` guarded across `run_broker_and_log` so a panicking broker still cleans
        // up spawned children.
        let broker_res = if spawn_broker {
            Self::run_broker_and_log(backend, expected_clients)
        } else {
            Ok(())
        };
        let mut handles = handles.into_inner();
        Self::wait_for_child_processes(
            &mut handles,
            spawn_broker,
            #[cfg(windows)]
            &job,
        );
        broker_res
    }

    #[cfg(unix)]
    fn wait_for_pids(handles: &[libc::pid_t], kill_children: bool) {
        if kill_children {
            for &pid in handles {
                // Send SIGTERM (not SIGINT) so RestartingMgr supervisors forward shutdown to their
                // active child instead of ignoring it via SIGINT = SIG_IGN.
                // SAFETY: `pid` is a direct child process spawned by this launcher.
                if unsafe { libc::kill(pid, libc::SIGTERM) } != 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::ESRCH) {
                        log::warn!("Failed to send SIGTERM to child process {pid}: {err}");
                    }
                }
            }
            for &pid in handles {
                let status = waitpid_with_signals(pid);
                if status != 0 && status != CTRL_C_EXIT {
                    log::debug!("Client with pid {pid} exited with status {status}");
                }
            }
        } else {
            for &pid in handles {
                log::info!("Waiting for client with pid {pid} to exit...");
                let status = waitpid_with_signals(pid);
                if status != 0 {
                    if status == CTRL_C_EXIT {
                        log::info!("Client with pid {pid} exited with SIGINT/SIGTERM");
                    } else {
                        log::info!("Client with pid {pid} exited with status {status}");
                    }
                }
            }
        }
    }

    fn wait_for_child_processes(
        handles: &mut [Child],
        kill_children: bool,
        #[cfg(windows)] job: &WindowsJob,
    ) {
        if kill_children {
            #[cfg(unix)]
            {
                for handle in &mut *handles {
                    match libc::pid_t::try_from(handle.id()) {
                        Ok(pid) => {
                            // Send SIGTERM first so RestartingMgr supervisors cleanly shut down and
                            // reap their grandchildren rather than being SIGKILLed and orphaning them.
                            // SAFETY: `pid` is a direct child process spawned by this launcher.
                            if unsafe { libc::kill(pid, libc::SIGTERM) } != 0 {
                                let err = std::io::Error::last_os_error();
                                if err.raw_os_error() != Some(libc::ESRCH) {
                                    log::warn!(
                                        "Failed to send SIGTERM to child process {pid}: {err}"
                                    );
                                    if let Err(kill_err) = handle.kill() {
                                        log::warn!(
                                            "Failed to kill child process {pid}: {kill_err}"
                                        );
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            log::warn!("Child PID {} out of range for SIGTERM: {err}", handle.id());
                            if let Err(kill_err) = handle.kill() {
                                log::warn!(
                                    "Failed to kill child process {}: {kill_err}",
                                    handle.id()
                                );
                            }
                        }
                    }
                }
                for handle in &mut *handles {
                    if let Err(err) = handle.wait() {
                        log::debug!("Failed to wait on child process {}: {err}", handle.id());
                    }
                }
            }
            #[cfg(windows)]
            {
                job.terminate();
                for handle in &mut *handles {
                    if let Err(err) = handle.kill()
                        && err.kind() != std::io::ErrorKind::InvalidInput
                    {
                        log::warn!("Failed to kill child process {}: {err}", handle.id());
                    }
                    if let Err(err) = handle.wait() {
                        log::debug!("Failed to wait on child process {}: {err}", handle.id());
                    }
                }
            }
            #[cfg(all(not(unix), not(windows)))]
            for handle in &mut *handles {
                if let Err(err) = handle.kill() {
                    log::debug!("Failed to kill child process {}: {err}", handle.id());
                }
                if let Err(err) = handle.wait() {
                    log::debug!("Failed to wait on child process {}: {err}", handle.id());
                }
            }
        } else {
            for handle in &mut *handles {
                match handle.wait() {
                    Ok(status) if !status.success() => {
                        log::info!("Client with pid {} exited with {status}", handle.id());
                    }
                    Ok(_) => {}
                    Err(err) => {
                        log::warn!("Failed to wait on child process {}: {err}", handle.id());
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use libafl_bolts::core_affinity::CoreId;

    use super::ClientDescription;

    #[test]
    fn client_description_roundtrip_and_validation() {
        let desc = ClientDescription::new(3, 1, CoreId(7));
        let encoded = desc.to_safe_string();
        assert_eq!(encoded, "3_1_7");
        assert_eq!(
            ClientDescription::try_from_safe_string(&encoded).unwrap(),
            desc
        );
        assert!(ClientDescription::try_from_safe_string("3_1").is_err());
        assert!(ClientDescription::try_from_safe_string("3_1_7_9").is_err());
        assert!(ClientDescription::try_from_safe_string("3_x_7").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_job_terminates_child_tree() {
        use std::process::Command;

        use super::WindowsJob;

        let job = WindowsJob::new().expect("create Windows Job Object");
        let mut child = Command::new("cmd")
            .args(["/C", "ping -n 30 127.0.0.1 > nul"])
            .spawn()
            .expect("spawn cmd child");
        job.assign(&child)
            .expect("assign child to Windows Job Object");
        job.terminate();
        let status = child.wait().expect("wait on terminated child");
        assert!(
            !status.success(),
            "terminated job child should exit nonzero"
        );
    }
}
