//! Generic restarting event manager and respawn supervisor.
//!
//! [`RestartingEventManager`] wraps any [`Restorable`] event manager to persist the fuzzer state
//! and the transport's compact reconnection handle across process crashes and timeouts.
//! [`RestartingMgr`] wraps any [`RestartableEventManager`] so it can be launched standalone via
//! [`RestartingMgr::launch`] or across multiple cores via [`crate::events::Launcher`].

#[cfg(unix)]
use core::sync::atomic::{AtomicBool, AtomicI32};
use core::{fmt::Debug, num::NonZeroUsize, sync::atomic::Ordering, time::Duration};

#[cfg(all(unix, not(miri)))]
use libafl_bolts::os::unix_signals::setup_signal_handler;
#[cfg(unix)]
use libafl_bolts::os::{ForkResult, fork};
use libafl_bolts::{
    os::{CTRL_C_EXIT, startable_self},
    shmem::{ShMemProvider, StdShMemProvider},
    staterestore::StateRestorer,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use typed_builder::TypedBuilder;

#[cfg(all(unix, not(miri)))]
use crate::events::EVENTMGR_SIGHANDLER_STATE;
use crate::{
    Error,
    events::{
        AwaitRestartSafe, EventFirer, EventManagerId, EventReceiver, EventRestarter,
        EventWithStats, HasEventManagerId, NopEventManager, ProgressReporter, SendExiting,
        ShouldSaveState,
        launcher::{ClientDescription, LaunchableEventManager, SpawnMode},
    },
    inputs::NopInput,
    state::{HasCurrentStageId, HasLastReportTime},
};

/// Environment variable storing the [`StateRestorer`] shared-memory descriptor across spawns.
pub const ENV_FUZZER_SENDER: &str = "_AFL_ENV_FUZZER_SENDER";

/// Default size in bytes of the shared-memory buffer allocated for [`StateRestorer`].
pub const DEFAULT_STATE_RESTORER_SIZE: usize = 256 * 1024 * 1024;

#[cfg(unix)]
static RESPAWN_SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
#[cfg(unix)]
static RESPAWN_ACTIVE_CHILD_PID: AtomicI32 = AtomicI32::new(0);

#[cfg(unix)]
extern "C" fn respawn_supervisor_sigterm_handler(_sig: libc::c_int) {
    RESPAWN_SHUTDOWN_REQUESTED.store(true, Ordering::Release);
    let child_pid = RESPAWN_ACTIVE_CHILD_PID.load(Ordering::Acquire);
    if child_pid > 0 {
        // SAFETY: `libc::kill` is async-signal-safe and `child_pid` is our active direct child.
        unsafe {
            libc::kill(child_pid, libc::SIGTERM);
        }
    }
}

#[cfg(unix)]
fn install_respawn_supervisor_handlers() -> Result<(), Error> {
    RESPAWN_SHUTDOWN_REQUESTED.store(false, Ordering::Release);
    RESPAWN_ACTIVE_CHILD_PID.store(0, Ordering::Release);
    // SAFETY: Installs an async-signal-safe SIGTERM handler for this supervisor process and ignores
    // SIGINT so Ctrl-C is handled by the active child process.
    unsafe {
        if libc::signal(libc::SIGINT, libc::SIG_IGN) == libc::SIG_ERR {
            return Err(Error::os_error(
                std::io::Error::last_os_error(),
                "Failed to ignore SIGINT in respawn supervisor",
            ));
        }
        let mut sa: libc::sigaction = core::mem::zeroed();
        sa.sa_sigaction = respawn_supervisor_sigterm_handler as *const () as usize;
        if libc::sigemptyset(&raw mut sa.sa_mask) != 0 {
            return Err(Error::os_error(
                std::io::Error::last_os_error(),
                "sigemptyset failed in respawn supervisor",
            ));
        }
        sa.sa_flags = libc::SA_RESTART;
        if libc::sigaction(libc::SIGTERM, &raw const sa, core::ptr::null_mut()) != 0 {
            return Err(Error::os_error(
                std::io::Error::last_os_error(),
                "sigaction(SIGTERM) failed in respawn supervisor",
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn reset_child_signal_handlers() -> Result<(), Error> {
    // SAFETY: Restores default SIGINT/SIGTERM dispositions in a freshly forked child process.
    unsafe {
        if libc::signal(libc::SIGINT, libc::SIG_DFL) == libc::SIG_ERR {
            return Err(Error::os_error(
                std::io::Error::last_os_error(),
                "Failed to restore SIGINT in child process",
            ));
        }
        if libc::signal(libc::SIGTERM, libc::SIG_DFL) == libc::SIG_ERR {
            return Err(Error::os_error(
                std::io::Error::last_os_error(),
                "Failed to restore SIGTERM in child process",
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum ChildExit {
    Code(i32),
    #[cfg(unix)]
    Signal(i32),
    Unknown,
}

impl ChildExit {
    fn from_exit_status(status: std::process::ExitStatus) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            if let Some(sig) = status.signal() {
                return Self::Signal(sig);
            }
        }
        status.code().map_or(Self::Unknown, Self::Code)
    }

    fn is_graceful_interrupt(self) -> bool {
        match self {
            Self::Code(code) => code == CTRL_C_EXIT,
            #[cfg(unix)]
            Self::Signal(sig) => sig == libc::SIGINT || sig == libc::SIGTERM,
            Self::Unknown => false,
        }
    }
}

#[cfg(unix)]
fn wait_child_pid(pid: libc::pid_t) -> Result<ChildExit, Error> {
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: `pid` is a direct child process spawned by this supervisor.
        let res = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        if res < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(Error::os_error(err, format!("waitpid({pid}) failed")));
        }
        if libc::WIFSIGNALED(status) {
            return Ok(ChildExit::Signal(libc::WTERMSIG(status)));
        }
        if libc::WIFEXITED(status) {
            return Ok(ChildExit::Code(libc::WEXITSTATUS(status)));
        }
        return Ok(ChildExit::Unknown);
    }
}

/// Payload stored inside [`StateRestorer`] across a client restart.
#[derive(Debug, Serialize, Deserialize)]
struct RestartEnvelope<R, S> {
    state: Option<S>,
    restart_state: R,
}

/// Transport-specific reconnection state saved alongside the fuzzer state on restart.
///
/// All fuzzer state lives in the fuzzer's `S` type; `RestartState` carries only the minimal
/// handle needed to reattach the transport (such as a client ID or shared-memory descriptor),
/// including when `S` itself is omitted under [`ShouldSaveState::Never`] or OOM recovery.
pub trait Restorable {
    /// Serializable transport handle used to reattach after a restart.
    type RestartState: Serialize + DeserializeOwned;

    /// Capture the transport's reconnection handle before exiting for a restart.
    fn restart_state(&mut self) -> Result<Self::RestartState, Error>;

    /// Capture a reconnection handle once immediately after client startup under an OOM-safe
    /// policy.
    ///
    /// Defaults to [`Self::oom_restart_state`]. Transports with an immutable handle (such as a
    /// fixed client ID) can override only this method so per-event `fire()` calls remain free.
    fn initial_oom_restart_state(&mut self) -> Result<Option<Self::RestartState>, Error> {
        self.oom_restart_state()
    }

    /// Capture an updated reconnection handle after sending an event when an OOM-safe policy is
    /// enabled (for transports whose handle advances per message, such as LLMP offsets/pages).
    fn oom_restart_state(&mut self) -> Result<Option<Self::RestartState>, Error> {
        Ok(None)
    }

    /// Capture an updated reconnection handle after `try_receive()` when an OOM-safe policy is
    /// enabled, returning `Ok(None)` if the receiver cursor did not advance.
    fn oom_restart_state_on_receive(&mut self) -> Result<Option<Self::RestartState>, Error> {
        Ok(None)
    }
}

/// A [`LaunchableEventManager`] backend whose client instances can reattach after a restart.
pub trait RestartableEventManager<I, S>: LaunchableEventManager<I, S>
where
    Self::Manager: Restorable,
{
    /// Connect a fresh client when `restart_state` is `None`, or reattach using the saved handle.
    fn build_restarting_client(
        self,
        restart_state: Option<<Self::Manager as Restorable>::RestartState>,
    ) -> Result<Self::Manager, Error>;

    /// Attempt to claim and run the broker role directly during a standalone launch.
    ///
    /// Running the broker before entering the restart loop avoids allocating a [`StateRestorer`]
    /// map or spawning a wrapper process for the broker. Returns `Ok(Some(self))` if this process
    /// should proceed as a restarting client, or `Ok(None)` if the broker ran to completion.
    fn try_run_broker_or_client(self) -> Result<Option<Self>, Error> {
        Ok(Some(self))
    }
}

/// Wrapper around an event manager that saves fuzzer and transport state across restarts.
#[derive(Debug)]
pub struct RestartingEventManager<EM, SP>
where
    SP: ShMemProvider,
{
    /// Underlying transport event manager.
    pub inner: EM,
    /// Shared-memory state restorer used to hand state to the respawned client.
    pub staterestorer: StateRestorer<SP::ShMem, SP>,
    save_state: ShouldSaveState,
    has_oom_token: bool,
}

impl<EM, SP> RestartingEventManager<EM, SP>
where
    SP: ShMemProvider,
{
    /// Create a new [`RestartingEventManager`] with the given state-saving policy.
    pub const fn new(
        inner: EM,
        staterestorer: StateRestorer<SP::ShMem, SP>,
        save_state: ShouldSaveState,
    ) -> Self {
        Self {
            inner,
            staterestorer,
            save_state,
            has_oom_token: false,
        }
    }

    /// Return the configured state-saving policy.
    #[must_use]
    pub const fn save_state(&self) -> ShouldSaveState {
        self.save_state
    }

    #[inline]
    fn write_oom_token<R: Serialize>(&mut self, token: &R) -> Result<(), Error> {
        self.has_oom_token = false;
        save_oom_token(&mut self.staterestorer, token)?;
        self.has_oom_token = true;
        Ok(())
    }

    #[inline]
    fn seed_oom_token(&mut self) -> Result<(), Error>
    where
        EM: Restorable,
    {
        if self.save_state.oom_safe()
            && let Some(token) = self.inner.initial_oom_restart_state()?
        {
            self.write_oom_token(&token)?;
        }
        Ok(())
    }

    #[inline]
    fn refresh_oom_token(&mut self) -> Result<(), Error>
    where
        EM: Restorable,
    {
        if self.save_state.oom_safe()
            && let Some(token) = self.inner.oom_restart_state()?
        {
            self.write_oom_token(&token)?;
        }
        Ok(())
    }
}

impl<EM, SP> Drop for RestartingEventManager<EM, SP>
where
    SP: ShMemProvider,
{
    fn drop(&mut self) {
        if self.has_oom_token && !self.staterestorer.wants_to_exit() {
            self.staterestorer.reset();
        }
    }
}

impl<EM, I, S, SP> EventFirer<I, S> for RestartingEventManager<EM, SP>
where
    EM: EventFirer<I, S> + Restorable,
    SP: ShMemProvider,
{
    fn should_send(&self) -> bool {
        self.inner.should_send()
    }

    fn fire(&mut self, state: &mut S, event: EventWithStats<I>) -> Result<(), Error> {
        self.inner.fire(state, event)?;
        self.refresh_oom_token()
    }

    fn configuration(&self) -> crate::events::EventConfig {
        self.inner.configuration()
    }
}

impl<EM, S, SP> EventRestarter<S> for RestartingEventManager<EM, SP>
where
    EM: Restorable + AwaitRestartSafe,
    SP: ShMemProvider,
    S: HasCurrentStageId + Serialize,
{
    fn on_restart(&mut self, state: &mut S) -> Result<(), Error> {
        state.on_restart()?;
        let inner_state = self.inner.restart_state()?;
        let envelope = RestartEnvelope {
            state: self.save_state.on_restart().then_some(&*state),
            restart_state: inner_state,
        };

        self.has_oom_token = false;
        self.staterestorer.reset();
        self.staterestorer.save(&envelope)?;

        self.inner.await_restart_safe();
        Ok(())
    }
}

impl<EM, I, S, SP> EventReceiver<I, S> for RestartingEventManager<EM, SP>
where
    EM: EventReceiver<I, S> + Restorable,
    SP: ShMemProvider,
{
    fn try_receive(&mut self, state: &mut S) -> Result<Option<(EventWithStats<I>, bool)>, Error> {
        let res = self.inner.try_receive(state)?;
        if self.save_state.oom_safe()
            && let Some(token) = self.inner.oom_restart_state_on_receive()?
        {
            self.write_oom_token(&token)?;
        }
        Ok(res)
    }

    fn on_interesting(&mut self, state: &mut S, event: EventWithStats<I>) -> Result<(), Error> {
        self.inner.on_interesting(state, event)
    }
}

impl<EM, S, SP> ProgressReporter<S> for RestartingEventManager<EM, SP>
where
    EM: ProgressReporter<S> + Restorable,
    S: HasLastReportTime,
    SP: ShMemProvider,
{
    fn maybe_report_progress(
        &mut self,
        state: &mut S,
        monitor_timeout: Duration,
    ) -> Result<(), Error> {
        let prev_report_time = *state.last_report_time();
        self.inner.maybe_report_progress(state, monitor_timeout)?;
        if self.save_state.oom_safe()
            && prev_report_time.is_some()
            && (monitor_timeout.is_zero() || *state.last_report_time() != prev_report_time)
        {
            self.refresh_oom_token()?;
        }
        Ok(())
    }

    fn report_progress(&mut self, state: &mut S) -> Result<(), Error> {
        self.inner.report_progress(state)?;
        self.refresh_oom_token()
    }
}

impl<EM, SP> HasEventManagerId for RestartingEventManager<EM, SP>
where
    EM: HasEventManagerId,
    SP: ShMemProvider,
{
    fn mgr_id(&self) -> EventManagerId {
        self.inner.mgr_id()
    }
}

impl<EM, SP> AwaitRestartSafe for RestartingEventManager<EM, SP>
where
    EM: AwaitRestartSafe,
    SP: ShMemProvider,
{
    fn await_restart_safe(&mut self) {
        self.inner.await_restart_safe();
    }
}

impl<EM, SP> SendExiting for RestartingEventManager<EM, SP>
where
    EM: SendExiting,
    SP: ShMemProvider,
{
    fn send_exiting(&mut self) -> Result<(), Error> {
        // Mark exiting before notifying the inner transport so an inner failure cannot trigger
        // an endless OOM-safe respawn loop.
        self.has_oom_token = false;
        self.staterestorer.send_exiting();
        self.inner.send_exiting()
    }

    fn on_shutdown(&mut self) -> Result<(), Error> {
        self.has_oom_token = false;
        self.staterestorer.send_exiting();
        self.inner.on_shutdown()
    }
}

/// Generic process-respawning wrapper for any [`RestartableEventManager`].
///
/// Use [`Self::launch`] for standalone (single-process or manual multi-process) runs, or pass a
/// [`RestartingMgr`] directly to [`crate::events::Launcher::launch`]. Brokers always execute
/// outside the respawn loop so they do not allocate a [`StateRestorer`] or fork an extra wrapper.
#[derive(Debug, TypedBuilder)]
pub struct RestartingMgr<B, SP> {
    /// Transport backend used to construct or reattach client event managers.
    inner: B,
    /// Shared-memory provider backing the [`StateRestorer`].
    shmem_provider: SP,
    /// Whether and how the fuzzer state is persisted across restarts.
    #[builder(default = ShouldSaveState::OnRestart)]
    save_state: ShouldSaveState,
    /// Size in bytes of the shared-memory region allocated for [`StateRestorer`].
    #[builder(default = DEFAULT_STATE_RESTORER_SIZE)]
    state_restorer_size: usize,
    /// Process creation mode used for standalone [`Self::launch`].
    #[builder(default)]
    spawn_mode: SpawnMode,
}

impl<B, SP> RestartingMgr<B, SP> {
    /// Override the state-saving policy.
    #[must_use]
    pub const fn save_state(mut self, save_state: ShouldSaveState) -> Self {
        self.save_state = save_state;
        self
    }

    /// Override the [`StateRestorer`] shared-memory buffer size in bytes.
    #[must_use]
    pub const fn state_restorer_size(mut self, size: usize) -> Self {
        self.state_restorer_size = size;
        self
    }

    /// Override the child process spawning strategy for standalone [`Self::launch`].
    #[must_use]
    pub const fn spawn_mode(mut self, spawn_mode: SpawnMode) -> Self {
        self.spawn_mode = spawn_mode;
        self
    }

    /// Borrow the wrapped backend.
    #[must_use]
    pub const fn inner(&self) -> &B {
        &self.inner
    }

    /// Consume this wrapper and return the underlying backend.
    #[must_use]
    pub fn into_inner(self) -> B {
        self.inner
    }

    /// Borrow the shared-memory provider.
    #[must_use]
    pub const fn shmem_provider(&self) -> &SP {
        &self.shmem_provider
    }
}

/// Result returned when starting or restoring a client through [`RestartingMgr`].
pub type RestartLaunchResult<EM, S, SP> =
    Result<(Option<S>, RestartingEventManager<EM, SP>), Error>;

impl<B, SP> RestartingMgr<B, SP>
where
    SP: ShMemProvider,
{
    /// Launch a standalone restarting fuzzer process.
    ///
    /// If the backend supports a broker and no broker is listening yet, this process runs the
    /// broker directly and returns [`Error::ShuttingDown`] when the broker exits. Otherwise, this
    /// process supervises and respawns the fuzzing child on crashes and timeouts.
    pub fn launch<I, S>(self) -> RestartLaunchResult<B::Manager, S, SP>
    where
        B: RestartableEventManager<I, S>,
        B::Manager: Restorable,
        S: Serialize + DeserializeOwned,
    {
        let Self {
            inner,
            shmem_provider,
            save_state,
            state_restorer_size,
            spawn_mode,
        } = self;

        let inner = if std::env::var_os(ENV_FUZZER_SENDER).is_none() {
            inner.validate()?;
            match inner.try_run_broker_or_client()? {
                Some(client_backend) => client_backend,
                None => return Err(Error::shutting_down()),
            }
        } else {
            inner
        };

        run_restarting_client(
            inner,
            shmem_provider,
            save_state,
            state_restorer_size,
            spawn_mode,
        )
    }
}

impl<B, I, S, SP> LaunchableEventManager<I, S> for RestartingMgr<B, SP>
where
    B: RestartableEventManager<I, S>,
    B::Manager: Restorable,
    S: Serialize + DeserializeOwned,
    SP: ShMemProvider,
{
    type Manager = RestartingEventManager<B::Manager, SP>;

    fn validate(&self) -> Result<(), Error> {
        self.inner.validate()
    }

    fn spawns_broker(&self) -> bool {
        self.inner.spawns_broker()
    }

    fn prepare_launch(&mut self) -> Result<(), Error> {
        self.inner.prepare_launch()
    }

    fn pre_fork(&mut self) -> Result<(), Error> {
        self.inner.pre_fork()?;
        self.shmem_provider.pre_fork()
    }

    fn post_fork(&mut self, is_child: bool) -> Result<(), Error> {
        let inner_res = self.inner.post_fork(is_child);
        let shmem_res = self.shmem_provider.post_fork(is_child);
        if inner_res.is_err()
            && let Err(shmem_err) = &shmem_res
        {
            log::warn!("Additional shmem post_fork error: {shmem_err}");
        }
        inner_res.and(shmem_res)
    }

    fn build_client(
        self,
        _client: &ClientDescription,
        spawn_mode: SpawnMode,
    ) -> Result<(Option<S>, Self::Manager), Error> {
        run_restarting_client(
            self.inner,
            self.shmem_provider,
            self.save_state,
            self.state_restorer_size,
            spawn_mode,
        )
    }

    fn run_broker(self, expected_clients: NonZeroUsize) -> Result<(), Error> {
        self.inner.run_broker(expected_clients)
    }
}

fn run_restarting_client<B, I, S, SP>(
    mut backend: B,
    mut shmem_provider: SP,
    save_state: ShouldSaveState,
    state_restorer_size: usize,
    spawn_mode: SpawnMode,
) -> RestartLaunchResult<B::Manager, S, SP>
where
    B: RestartableEventManager<I, S>,
    B::Manager: Restorable,
    S: Serialize + DeserializeOwned,
    SP: ShMemProvider,
{
    let mut staterestorer: StateRestorer<SP::ShMem, SP> =
        if std::env::var_os(ENV_FUZZER_SENDER).is_none() {
            let staterestorer = StateRestorer::new(shmem_provider.new_shmem(state_restorer_size)?);
            // SAFETY: Called before spawning/forking the restarting client child.
            unsafe {
                staterestorer.write_to_env(ENV_FUZZER_SENDER)?;
            }
            respawn_loop(
                &mut backend,
                #[cfg(unix)]
                &mut shmem_provider,
                &staterestorer,
                spawn_mode,
            )?;
            staterestorer
        } else {
            StateRestorer::from_env(&mut shmem_provider, ENV_FUZZER_SENDER)?
        };

    #[cfg(all(unix, not(miri)))]
    // SAFETY: Installs the process-wide signal handler for the fuzzing child.
    if let Err(err) = unsafe { setup_signal_handler(&raw mut EVENTMGR_SIGHANDLER_STATE) } {
        staterestorer.reset();
        return Err(err);
    }

    let restored = match staterestorer
        .restore::<RestartEnvelope<<B::Manager as Restorable>::RestartState, S>>()
    {
        Ok(restored) => restored,
        Err(err) => {
            staterestorer.reset();
            return Err(err);
        }
    };
    let (state, restart_state) = match restored {
        None => {
            log::info!("First run. Setting up event manager.");
            (None, None)
        }
        Some(envelope) => {
            log::info!("Subsequent run. Loaded previous state.");
            (envelope.state, Some(envelope.restart_state))
        }
    };

    let mgr = match backend.build_restarting_client(restart_state) {
        Ok(mgr) => mgr,
        Err(Error::ShuttingDown) => {
            staterestorer.send_exiting();
            return Err(Error::shutting_down());
        }
        Err(err) => {
            staterestorer.reset();
            return Err(err);
        }
    };

    staterestorer.reset();
    let mut restarting = RestartingEventManager::new(mgr, staterestorer, save_state);
    restarting.seed_oom_token()?;
    Ok((state, restarting))
}

fn save_oom_token<R, SP>(
    staterestorer: &mut StateRestorer<SP::ShMem, SP>,
    token: &R,
) -> Result<(), Error>
where
    R: Serialize,
    SP: ShMemProvider,
{
    staterestorer.reset();
    // `None::<()>` encodes identically to `Option::<S>::None` in serde/postcard.
    staterestorer.save(&RestartEnvelope {
        state: None::<()>,
        restart_state: token,
    })
}

#[cfg(unix)]
struct ActiveChildGuard;

#[cfg(unix)]
impl ActiveChildGuard {
    fn track(pid: libc::pid_t) -> Self {
        if pid > 0 {
            RESPAWN_ACTIVE_CHILD_PID.store(pid, Ordering::Release);
            if RESPAWN_SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
                // SAFETY: `pid` is our active direct child process.
                if unsafe { libc::kill(pid, libc::SIGTERM) } != 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::ESRCH) {
                        log::warn!("Failed to forward SIGTERM to child process {pid}: {err}");
                    }
                }
            }
        }
        Self
    }
}

#[cfg(unix)]
impl Drop for ActiveChildGuard {
    fn drop(&mut self) {
        RESPAWN_ACTIVE_CHILD_PID.store(0, Ordering::Release);
    }
}

#[cfg(unix)]
struct SigTermBlockGuard {
    prev: libc::sigset_t,
}

#[cfg(unix)]
impl SigTermBlockGuard {
    fn block() -> Result<Self, Error> {
        // SAFETY: Blocks SIGTERM around fork so the parent records the child PID before any
        // pending SIGTERM is delivered, and the child resets handlers before unblocking.
        unsafe {
            let mut set: libc::sigset_t = core::mem::zeroed();
            let mut prev: libc::sigset_t = core::mem::zeroed();
            if libc::sigemptyset(&raw mut set) != 0 {
                return Err(Error::os_error(
                    std::io::Error::last_os_error(),
                    "sigemptyset failed while blocking SIGTERM",
                ));
            }
            if libc::sigaddset(&raw mut set, libc::SIGTERM) != 0 {
                return Err(Error::os_error(
                    std::io::Error::last_os_error(),
                    "sigaddset(SIGTERM) failed while blocking SIGTERM",
                ));
            }
            if libc::sigprocmask(libc::SIG_BLOCK, &raw const set, &raw mut prev) != 0 {
                return Err(Error::os_error(
                    std::io::Error::last_os_error(),
                    "sigprocmask(SIG_BLOCK, SIGTERM) failed",
                ));
            }
            Ok(Self { prev })
        }
    }
}

#[cfg(unix)]
impl Drop for SigTermBlockGuard {
    fn drop(&mut self) {
        // SAFETY: Restores the previous signal mask saved in `Self::block`.
        if unsafe {
            libc::sigprocmask(
                libc::SIG_SETMASK,
                &raw const self.prev,
                core::ptr::null_mut(),
            )
        } != 0
        {
            log::warn!(
                "Failed to restore SIGTERM mask: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}

fn respawn_loop<B, I, S, SP>(
    #[cfg_attr(not(unix), allow(unused_variables))] backend: &mut B,
    #[cfg(unix)] shmem_provider: &mut SP,
    staterestorer: &StateRestorer<SP::ShMem, SP>,
    spawn_mode: SpawnMode,
) -> Result<(), Error>
where
    B: LaunchableEventManager<I, S>,
    SP: ShMemProvider,
{
    #[cfg(unix)]
    install_respawn_supervisor_handlers()?;

    let mut ctr: u64 = 0;
    loop {
        #[cfg(unix)]
        if RESPAWN_SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
            return Err(Error::shutting_down());
        }

        log::info!("Spawning next client (id {ctr})");
        let child_exit = match spawn_mode {
            #[cfg(unix)]
            SpawnMode::Fork => {
                let sigterm_guard = SigTermBlockGuard::block()?;
                if RESPAWN_SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
                    return Err(Error::shutting_down());
                }
                backend.pre_fork()?;
                if let Err(err) = shmem_provider.pre_fork() {
                    if let Err(post_err) = backend.post_fork(false) {
                        log::warn!(
                            "Failed to run backend post_fork after shmem pre_fork error: {post_err}"
                        );
                    }
                    return Err(err);
                }
                // SAFETY: `pre_fork`/`post_fork` synchronize backend and shared-memory state
                // around the fork, while `sigterm_guard` prevents SIGTERM races around tracking.
                let fork_res = match unsafe { fork() } {
                    Ok(res) => res,
                    Err(err) => {
                        if let Err(post_err) = backend.post_fork(false) {
                            log::warn!(
                                "Failed to run backend post_fork after fork error: {post_err}"
                            );
                        }
                        if let Err(post_err) = shmem_provider.post_fork(false) {
                            log::warn!(
                                "Failed to run shmem post_fork after fork error: {post_err}"
                            );
                        }
                        return Err(err);
                    }
                };
                match fork_res {
                    ForkResult::Parent(handle) => {
                        let _active = ActiveChildGuard::track(handle.pid);
                        let backend_post = backend.post_fork(false);
                        let shmem_post = shmem_provider.post_fork(false);
                        drop(sigterm_guard);
                        let exit = wait_child_pid(handle.pid);
                        backend_post?;
                        shmem_post?;
                        exit?
                    }
                    ForkResult::Child => {
                        reset_child_signal_handlers()?;
                        drop(sigterm_guard);
                        if RESPAWN_SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
                            // SAFETY: Supervisor already received SIGTERM before fork completed.
                            unsafe {
                                libc::_exit(CTRL_C_EXIT);
                            }
                        }
                        backend.post_fork(true)?;
                        shmem_provider.post_fork(true)?;
                        return Ok(());
                    }
                }
            }
            SpawnMode::Spawn => {
                let mut cmd = startable_self()?;
                #[cfg(unix)]
                let sigterm_guard = {
                    use std::os::unix::process::CommandExt;
                    let guard = SigTermBlockGuard::block()?;
                    if RESPAWN_SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
                        return Err(Error::shutting_down());
                    }
                    // SAFETY: Async-signal-safe calls avoiding leaked `SIGINT = SIG_IGN`,
                    // supervisor `SIGTERM`, or blocked `SIGTERM` mask across `exec`.
                    unsafe {
                        cmd.pre_exec(|| {
                            if libc::signal(libc::SIGINT, libc::SIG_DFL) == libc::SIG_ERR
                                || libc::signal(libc::SIGTERM, libc::SIG_DFL) == libc::SIG_ERR
                            {
                                return Err(std::io::Error::last_os_error());
                            }
                            let mut set: libc::sigset_t = core::mem::zeroed();
                            if libc::sigemptyset(&raw mut set) != 0
                                || libc::sigaddset(&raw mut set, libc::SIGTERM) != 0
                                || libc::sigprocmask(
                                    libc::SIG_UNBLOCK,
                                    &raw const set,
                                    core::ptr::null_mut(),
                                ) != 0
                            {
                                return Err(std::io::Error::last_os_error());
                            }
                            Ok(())
                        });
                    }
                    guard
                };
                let mut child = cmd.spawn()?;
                #[cfg(unix)]
                let child_pid = libc::pid_t::try_from(child.id()).map_err(|err| {
                    let pid = child.id();
                    if let Err(kill_err) = child.kill() {
                        log::warn!("Failed to kill child process {pid}: {kill_err}");
                    }
                    if let Err(wait_err) = child.wait() {
                        log::warn!("Failed to reap child process {pid}: {wait_err}");
                    }
                    Error::illegal_state(format!("Spawned child PID {pid} out of range: {err}"))
                })?;
                #[cfg(unix)]
                let _active = ActiveChildGuard::track(child_pid);
                #[cfg(unix)]
                drop(sigterm_guard);
                ChildExit::from_exit_status(child.wait()?)
            }
        };

        core::sync::atomic::compiler_fence(Ordering::SeqCst);

        #[cfg(unix)]
        let shutdown_requested = RESPAWN_SHUTDOWN_REQUESTED.load(Ordering::Acquire);
        #[cfg(not(unix))]
        let shutdown_requested = false;

        if child_exit.is_graceful_interrupt() || staterestorer.wants_to_exit() || shutdown_requested
        {
            return Err(Error::shutting_down());
        }

        #[cfg(all(unix, not(miri)))]
        if child_exit == ChildExit::Code(libafl_bolts::os::SIGNAL_RECURSION_EXIT) {
            return Err(Error::illegal_state(
                "The fuzzer crashed inside a crash handler; this is likely a bug in the fuzzer or libafl.",
            ));
        }

        if !staterestorer.has_content() {
            #[cfg(unix)]
            if child_exit == ChildExit::Signal(libc::SIGKILL) {
                return Err(Error::illegal_state(
                    "Target received SIGKILL and could not save state to restart (possible OOM or external kill).",
                ));
            }
            return Err(Error::illegal_state(format!(
                "Fuzzer-respawner: storing state in crashed fuzzer instance did not work (child exited with: {child_exit:?})."
            )));
        }

        ctr = ctr.wrapping_add(1);
    }
}

impl NopEventManager {
    /// Wrap this event manager in a [`RestartingMgr`] backed by a fresh [`StdShMemProvider`].
    pub fn restarting(self) -> Result<RestartingMgr<Self, StdShMemProvider>, Error> {
        Ok(self.restarting_with(StdShMemProvider::new()?))
    }

    /// Wrap this event manager in a [`RestartingMgr`] using `shmem_provider` for state snapshots.
    #[must_use]
    pub fn restarting_with<SP>(self, shmem_provider: SP) -> RestartingMgr<Self, SP> {
        RestartingMgr::builder()
            .inner(self)
            .shmem_provider(shmem_provider)
            .build()
    }
}

impl Restorable for NopEventManager {
    type RestartState = ();

    fn restart_state(&mut self) -> Result<Self::RestartState, Error> {
        Ok(())
    }

    fn initial_oom_restart_state(&mut self) -> Result<Option<Self::RestartState>, Error> {
        Ok(Some(()))
    }
}

// `NopEventManager` never transports inputs, so its launcher input type is pinned to `NopInput`.
// Otherwise `I` would be unconstrained and `Launcher::launch` would need a turbofish. The
// handed-out manager still implements `EventFirer<I, S>` for every `I`, so any fuzzer can use it.
impl<S> LaunchableEventManager<NopInput, S> for NopEventManager {
    type Manager = Self;

    fn build_client(
        self,
        _client: &ClientDescription,
        _spawn_mode: SpawnMode,
    ) -> Result<(Option<S>, Self::Manager), Error> {
        Ok((None, self))
    }
}

impl<S> RestartableEventManager<NopInput, S> for NopEventManager {
    fn build_restarting_client(self, _restart_state: Option<()>) -> Result<Self::Manager, Error> {
        Ok(self)
    }
}
