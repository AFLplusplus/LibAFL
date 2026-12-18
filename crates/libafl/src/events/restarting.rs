//! Generic restarting event manager and respawn supervisor.
//!
//! [`RestartingEventManager`] wraps any [`Restorable`] event manager to persist the fuzzer state
//! and the transport's compact reconnection handle across process crashes and timeouts.
//! [`RestartingMgr`] wraps any [`RestartableEventManager`] so it can be launched standalone via
//! [`RestartingMgr::launch`] or across multiple cores via [`crate::events::Launcher`].

use core::{fmt::Debug, num::NonZeroUsize, sync::atomic::Ordering, time::Duration};

#[cfg(all(unix, not(miri)))]
use libafl_bolts::os::unix_signals::setup_signal_handler;
#[cfg(unix)]
use libafl_bolts::os::{ForkResult, fork};
use libafl_bolts::{
    os::{CTRL_C_EXIT, startable_self},
    shmem::ShMemProvider,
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
    state::HasCurrentStageId,
};

/// Environment variable storing the [`StateRestorer`] shared-memory descriptor across spawns.
pub const ENV_FUZZER_SENDER: &str = "_AFL_ENV_FUZZER_SENDER";

/// Default size in bytes of the shared-memory buffer allocated for [`StateRestorer`].
pub const DEFAULT_STATE_RESTORER_SIZE: usize = 256 * 1024 * 1024;

/// Payload stored inside [`StateRestorer`] across a client restart.
#[derive(Debug, Serialize, Deserialize)]
struct RestartEnvelope<S, R> {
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

    /// Capture a reconnection handle after firing an event when an OOM-safe policy is enabled.
    fn oom_restart_state(&mut self) -> Result<Option<Self::RestartState>, Error> {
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
        }
    }

    /// Return the configured state-saving policy.
    #[must_use]
    pub const fn save_state(&self) -> ShouldSaveState {
        self.save_state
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
        if self.save_state.oom_safe()
            && let Some(token) = self.inner.oom_restart_state()?
        {
            save_oom_token(&mut self.staterestorer, &token)?;
        }
        Ok(())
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

        self.staterestorer.reset();
        self.staterestorer.save(&envelope)?;

        self.inner.await_restart_safe();
        Ok(())
    }
}

impl<EM, I, S, SP> EventReceiver<I, S> for RestartingEventManager<EM, SP>
where
    EM: EventReceiver<I, S>,
    SP: ShMemProvider,
{
    fn try_receive(&mut self, state: &mut S) -> Result<Option<(EventWithStats<I>, bool)>, Error> {
        self.inner.try_receive(state)
    }

    fn on_interesting(&mut self, state: &mut S, event: EventWithStats<I>) -> Result<(), Error> {
        self.inner.on_interesting(state, event)
    }
}

impl<EM, S, SP> ProgressReporter<S> for RestartingEventManager<EM, SP>
where
    EM: ProgressReporter<S>,
    SP: ShMemProvider,
{
    fn maybe_report_progress(
        &mut self,
        state: &mut S,
        monitor_timeout: Duration,
    ) -> Result<(), Error> {
        self.inner.maybe_report_progress(state, monitor_timeout)
    }

    fn report_progress(&mut self, state: &mut S) -> Result<(), Error> {
        self.inner.report_progress(state)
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
        self.inner.send_exiting()?;
        self.staterestorer.send_exiting();
        Ok(())
    }

    fn on_shutdown(&mut self) -> Result<(), Error> {
        self.inner.on_shutdown()?;
        self.staterestorer.send_exiting();
        Ok(())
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
pub type RestartLaunchResult<S, EM, SP> =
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
    pub fn launch<I, S>(self) -> RestartLaunchResult<S, B::Manager, SP>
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

        let inner = if std::env::var(ENV_FUZZER_SENDER).is_err() {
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
        self.shmem_provider.pre_fork()
    }

    fn post_fork(&mut self, is_child: bool) -> Result<(), Error> {
        self.shmem_provider.post_fork(is_child)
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
    backend: B,
    mut shmem_provider: SP,
    save_state: ShouldSaveState,
    state_restorer_size: usize,
    spawn_mode: SpawnMode,
) -> RestartLaunchResult<S, B::Manager, SP>
where
    B: RestartableEventManager<I, S>,
    B::Manager: Restorable,
    S: Serialize + DeserializeOwned,
    SP: ShMemProvider,
{
    let mut staterestorer: StateRestorer<SP::ShMem, SP> =
        if std::env::var(ENV_FUZZER_SENDER).is_err() {
            let staterestorer = StateRestorer::new(shmem_provider.new_shmem(state_restorer_size)?);
            // SAFETY: Called before spawning/forking the restarting client child.
            unsafe {
                staterestorer.write_to_env(ENV_FUZZER_SENDER)?;
            }
            respawn_loop(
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
        log::error!("Failed to setup signal handlers: {err}");
    }

    let restored =
        staterestorer.restore::<RestartEnvelope<S, <B::Manager as Restorable>::RestartState>>()?;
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

    let mut mgr = match backend.build_restarting_client(restart_state) {
        Ok(mgr) => mgr,
        Err(Error::ShuttingDown) => {
            staterestorer.send_exiting();
            return Err(Error::shutting_down());
        }
        Err(err) => return Err(err),
    };

    staterestorer.reset();
    if save_state.oom_safe()
        && let Some(token) = mgr.oom_restart_state()?
    {
        // Seed the reconnect handle immediately so an abrupt SIGKILL/OOM before the first event
        // still allows the respawned client to reattach with `state = None`.
        save_oom_token(&mut staterestorer, &token)?;
    }
    Ok((
        state,
        RestartingEventManager::new(mgr, staterestorer, save_state),
    ))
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

fn respawn_loop<SP>(
    #[cfg(unix)] shmem_provider: &mut SP,
    staterestorer: &StateRestorer<SP::ShMem, SP>,
    spawn_mode: SpawnMode,
) -> Result<(), Error>
where
    SP: ShMemProvider,
{
    let mut ctr: u64 = 0;
    loop {
        log::info!("Spawning next client (id {ctr})");
        let child_status = match spawn_mode {
            #[cfg(unix)]
            SpawnMode::Fork => {
                shmem_provider.pre_fork()?;
                // SAFETY: `pre_fork`/`post_fork` synchronize shared-memory state around the fork.
                match unsafe { fork() }? {
                    ForkResult::Parent(handle) => {
                        // SAFETY: Ignoring SIGINT in the supervisor lets the child handle shutdown.
                        unsafe {
                            libc::signal(libc::SIGINT, libc::SIG_IGN);
                        }
                        shmem_provider.post_fork(false)?;
                        handle.status()
                    }
                    ForkResult::Child => {
                        shmem_provider.post_fork(true)?;
                        return Ok(());
                    }
                }
            }
            SpawnMode::Spawn => {
                #[cfg(unix)]
                // SAFETY: Ignoring SIGINT in the supervisor lets the child handle shutdown.
                unsafe {
                    libc::signal(libc::SIGINT, libc::SIG_IGN);
                }
                let mut cmd = startable_self()?;
                let status = cmd.status()?;
                #[cfg(unix)]
                {
                    use std::os::unix::process::ExitStatusExt;
                    status.code().or_else(|| status.signal()).unwrap_or(1)
                }
                #[cfg(not(unix))]
                {
                    status.code().unwrap_or(1)
                }
            }
        };

        core::sync::atomic::compiler_fence(Ordering::SeqCst);

        if child_status == CTRL_C_EXIT || staterestorer.wants_to_exit() {
            return Err(Error::shutting_down());
        }

        #[cfg(all(unix, feature = "std", not(miri)))]
        if child_status == libafl_bolts::os::SIGNAL_RECURSION_EXIT {
            return Err(Error::illegal_state(
                "The fuzzer crashed inside a crash handler; this is likely a bug in the fuzzer or libafl.",
            ));
        }

        if !staterestorer.has_content() {
            #[cfg(unix)]
            if child_status == libc::SIGKILL {
                return Err(Error::illegal_state(
                    "Target received SIGKILL and could not save state to restart (possible OOM or external kill).",
                ));
            }
            return Err(Error::illegal_state(format!(
                "Fuzzer-respawner: storing state in crashed fuzzer instance did not work (child exited with: {child_status})."
            )));
        }

        ctr = ctr.wrapping_add(1);
    }
}

impl Restorable for NopEventManager {
    type RestartState = ();

    fn restart_state(&mut self) -> Result<Self::RestartState, Error> {
        Ok(())
    }
}

impl<I, S> LaunchableEventManager<I, S> for NopEventManager {
    type Manager = Self;

    fn build_client(
        self,
        _client: &ClientDescription,
        _spawn_mode: SpawnMode,
    ) -> Result<(Option<S>, Self::Manager), Error> {
        Ok((None, self))
    }
}

impl<I, S> RestartableEventManager<I, S> for NopEventManager {
    fn build_restarting_client(self, _restart_state: Option<()>) -> Result<Self::Manager, Error> {
        Ok(self)
    }
}
