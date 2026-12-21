//! LLMP broker, runtime configuration, zero-copy read-only hook dispatch,
//! batched forwarding, fairness scheduling, and full-duplex B2B proxying.

#[cfg(feature = "std")]
mod net;

#[cfg(feature = "std")]
use alloc::boxed::Box;
#[cfg(feature = "std")]
use alloc::sync::Arc;
use alloc::{vec, vec::Vec};
#[cfg(not(feature = "std"))]
use core::cmp::max;
#[cfg(feature = "std")]
use core::net::IpAddr;
#[cfg(feature = "std")]
use core::sync::atomic::{AtomicBool, AtomicU32};
use core::{
    fmt::Debug, mem::size_of, num::NonZeroUsize, slice, sync::atomic::Ordering, time::Duration,
};
#[cfg(all(unix, feature = "std"))]
use std::path::Path;
#[cfg(feature = "std")]
use std::{thread, time::Instant};

#[cfg(all(unix, feature = "std", not(miri)))]
use exceptional::unix_signals::setup_signal_handler;
#[cfg(all(unix, feature = "std"))]
use exceptional::unix_signals::{Signal, SignalHandler, siginfo_t, ucontext_t};
#[cfg(all(windows, feature = "std"))]
use exceptional::windows_exceptions::{CtrlHandler, setup_ctrl_handler};
use libafl_core::{ClientId, Error, format};
use shmem_providers::{ShMem, ShMemDescription, ShMemId, ShMemProvider};

#[cfg(feature = "std")]
use crate::transport::{ListenerTracker, ShutdownOutcome, WakeTarget};
use crate::{
    AtomicMsgId, BrokerId, Flags, LLMP_CFG_INITIAL_MAP_SIZE, LLMP_SLOW_RECEIVER_PANIC,
    LLMP_TAG_CLIENT_EXIT, LLMP_TAG_EXITING, LLMP_TAG_NEW_SHM_CLIENT, LlmpHookTuple,
    LlmpMsgHookResult, LlmpPayloadSharedMapInfo, LlmpReceiver, LlmpSender, LlmpSharedMap, MsgIdInt,
    PageRetention, PublishMode, ReceiverMode, SenderConfig, Tag, llmp_msg_buf_mut_ptr,
};
#[cfg(feature = "std")]
use crate::{LLMP_BIND_IP, RetentionState};

/// Default fairness budget: maximum messages drained from one client per `broker_once` turn.
pub const DEFAULT_MAX_MSGS_PER_CLIENT_TURN: usize = 256;

/// Global shutdown flag toggled by [`LlmpShutdownSignalHandler`].
#[cfg(all(feature = "std", any(unix, windows)))]
static LLMP_SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);

/// Cloneable handle to trigger graceful shutdown of a single [`LlmpBroker`] without
/// relying on process-global signal handlers.
#[cfg(feature = "std")]
#[derive(Debug, Clone)]
pub struct ShutdownHandle {
    flag: Arc<AtomicBool>,
}

#[cfg(feature = "std")]
impl ShutdownHandle {
    /// Signal the associated broker to shut down cleanly.
    #[inline]
    pub fn shutdown(&self) {
        self.flag.store(true, Ordering::Release);
    }

    /// Returns `true` if shutdown has been requested.
    #[inline]
    #[must_use]
    pub fn is_shutting_down(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }
}

/// Runtime configuration for [`LlmpBroker`] / [`LlmpBrokerInner`].
#[derive(Debug, Clone)]
pub struct BrokerConfig {
    /// Initial broadcast page size in bytes.
    pub initial_map_size: usize,
    /// Sealed broadcast page retention policy.
    pub retention: PageRetention,
    /// Maximum messages drained from a single client in one `broker_once` pass (fairness cap).
    pub max_msgs_per_client_turn: usize,
    /// Bind address used when creating a TCP listener.
    #[cfg(feature = "std")]
    pub bind_addr: IpAddr,
    /// Whether `loop_forever` / `loop_with_timeouts` should install process-wide OS signal handlers.
    pub install_signal_handlers: bool,
    /// Optional per-broker shutdown flag (checked in addition to signal shutdown if enabled).
    #[cfg(feature = "std")]
    pub shutdown_flag: Option<Arc<AtomicBool>>,
}

impl Default for BrokerConfig {
    fn default() -> Self {
        Self::new(PageRetention::KeepForever)
    }
}

impl From<PageRetention> for BrokerConfig {
    #[inline]
    fn from(retention: PageRetention) -> Self {
        Self::new(retention)
    }
}

impl BrokerConfig {
    /// Create a default configuration with the given [`PageRetention`].
    #[must_use]
    pub fn new(retention: PageRetention) -> Self {
        Self {
            initial_map_size: LLMP_CFG_INITIAL_MAP_SIZE,
            retention,
            max_msgs_per_client_turn: DEFAULT_MAX_MSGS_PER_CLIENT_TURN,
            #[cfg(feature = "std")]
            bind_addr: LLMP_BIND_IP,
            install_signal_handlers: true,
            #[cfg(feature = "std")]
            shutdown_flag: None,
        }
    }

    /// Set the initial broadcast page size in bytes.
    #[must_use]
    pub const fn with_initial_map_size(mut self, initial_map_size: usize) -> Self {
        self.initial_map_size = initial_map_size;
        self
    }

    /// Set the per-client fairness budget per `broker_once` pass (`0` means unlimited).
    #[must_use]
    pub const fn with_max_msgs_per_client_turn(mut self, max_msgs: usize) -> Self {
        self.max_msgs_per_client_turn = max_msgs;
        self
    }

    /// Set the TCP bind IP address (e.g. `127.0.0.1` or `0.0.0.0`).
    #[cfg(feature = "std")]
    #[must_use]
    pub const fn with_bind_addr(mut self, bind_addr: IpAddr) -> Self {
        self.bind_addr = bind_addr;
        self
    }

    /// Control whether broker loops install process-global OS signal handlers.
    #[must_use]
    pub const fn with_signal_handlers(mut self, install: bool) -> Self {
        self.install_signal_handlers = install;
        self
    }

    /// Attach a custom per-broker shutdown atomic flag.
    #[cfg(feature = "std")]
    #[must_use]
    pub fn with_shutdown_flag(mut self, flag: Arc<AtomicBool>) -> Self {
        self.shutdown_flag = Some(flag);
        self
    }
}

/// Message payload when a client is announced by a background listener thread.
#[derive(Debug, Copy, Clone)]
#[repr(C)]
struct LlmpNewClientInfo {
    pub map_info: LlmpPayloadSharedMapInfo,
    pub client_id: ClientId,
    /// Explicit zero padding on 64-bit targets so `write_unaligned` never writes uninit bytes.
    #[cfg(target_pointer_width = "64")]
    pub _pad: [u8; 4],
}

const _: () = assert!(
    size_of::<LlmpNewClientInfo>()
        == size_of::<LlmpPayloadSharedMapInfo>()
            + size_of::<ClientId>()
            + if size_of::<usize>() == 8 { 4 } else { 0 }
);

/// Message payload when a client exit is announced over TCP/UDS.
#[derive(Debug, Copy, Clone)]
#[repr(C, align(8))]
struct LlmpClientExitInfo {
    pub client_id: ClientId,
    /// Explicit zero padding so `write_unaligned` never writes uninit bytes.
    pub _pad: [u8; 4],
}

const _: () = assert!(size_of::<LlmpClientExitInfo>() == size_of::<ClientId>() + 4);

/// Compact 16-byte hot polling entry kept in parallel with `llmp_clients` so idle scans
/// touch only 16 bytes per client instead of striding across full `LlmpReceiver` structs.
#[derive(Debug, Copy, Clone)]
struct ClientPollSlot {
    cur_msg_id: *const AtomicMsgId,
    last_msg_id: MsgIdInt,
}

// SAFETY: `cur_msg_id` points into the address-stable `LlmpPage` owned by the `LlmpReceiver`
// at the matching index in `llmp_clients`.
unsafe impl Send for ClientPollSlot {}
unsafe impl Sync for ClientPollSlot {}

impl ClientPollSlot {
    #[inline]
    fn from_receiver<SHM, SP>(rx: &LlmpReceiver<SHM, SP>) -> Self {
        Self {
            cur_msg_id: rx.current_msg_id_ptr,
            last_msg_id: rx.last_msg_id.0,
        }
    }
}

/// Scan `slots` from `i` using single-pass XOR checks to find the first client whose
/// `current_msg_id` differs from `last_msg_id`, using only caller-saved registers so
/// idle `broker_once` calls execute with zero stack spills.
#[inline]
fn find_first_active_slot(slots: &[ClientPollSlot], mut i: usize) -> Option<usize> {
    let len = slots.len();
    let ptr = slots.as_ptr();
    while i < len {
        unsafe {
            let s = *ptr.add(i);
            if (*s.cur_msg_id).load(Ordering::Relaxed) != s.last_msg_id {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

/// The inner state of [`LlmpBroker`].
#[derive(Debug)]
pub struct LlmpBrokerInner<SHM, SP> {
    /// Compact hot-poll metadata parallel to `llmp_clients` (placed first for single-line idle polls).
    poll_slots: Vec<ClientPollSlot>,
    /// Clients scheduled for removal at the end of `broker_once`.
    pub(crate) clients_to_remove: Vec<ClientId>,
    /// Cached flag so idle `broker_once` skips touching `llmp_out` for non-unlink retention policies.
    #[cfg(feature = "std")]
    has_unlink_retention: bool,
    /// Incoming per-client receivers, kept sorted by [`ClientId`].
    pub(crate) llmp_clients: Vec<LlmpReceiver<SHM, SP>>,
    /// Broadcast map from broker to all clients.
    pub(crate) llmp_out: LlmpSender<SHM, SP>,
    /// Listener clients spawned via `launch_listener`.
    pub(crate) listeners: Vec<ClientId>,
    /// Total number of clients historically registered (including disconnected and listeners).
    pub(crate) num_clients_seen: usize,
    /// Monotonic counter used to atomically reserve unique [`ClientId`]s across threads.
    #[cfg(feature = "std")]
    pub(crate) next_client_id: Arc<AtomicU32>,
    /// Monotonic counter used to assign unique [`ClientId`]s in `no_std` builds.
    #[cfg(not(feature = "std"))]
    pub(crate) next_client_id: u32,
    /// Optional client count after which the broker exits cleanly once all clients leave.
    pub exit_cleanly_after: Option<NonZeroUsize>,
    /// Fairness cap: maximum messages drained per client per `broker_once` pass.
    pub(crate) max_msgs_per_client_turn: usize,
    /// Whether `loop_forever`/`loop_with_timeouts` should install global signal handlers.
    #[cfg_attr(not(all(feature = "std", any(unix, windows))), expect(dead_code))]
    pub(crate) install_signal_handlers: bool,
    /// Per-broker shutdown flag.
    #[cfg(feature = "std")]
    pub(crate) shutdown_flag: Arc<AtomicBool>,
    /// PID that created this broker, so forked children skip shutting down parent threads.
    #[cfg(feature = "std")]
    owner_pid: u32,
    /// Coordinates clean shutdown of spawned listener and B2B proxy threads on [`Drop`].
    #[cfg(feature = "std")]
    pub(crate) listener_tracker: Arc<ListenerTracker>,
    /// Wake targets poked on [`Drop`] to unblock `accept()`.
    #[cfg(feature = "std")]
    listener_wake_targets: Vec<WakeTarget>,
    /// Internally spawned listener thread handles joined on [`Drop`].
    #[cfg(feature = "std")]
    pub(crate) listener_threads: Vec<thread::JoinHandle<()>>,
    /// The `ShMemProvider` to use.
    pub(crate) shmem_provider: SP,
}

impl<SHM, SP> Drop for LlmpBrokerInner<SHM, SP> {
    fn drop(&mut self) {
        #[cfg(feature = "std")]
        {
            const LLMP_LISTENER_WAKE_TIMEOUT: Duration = Duration::from_millis(50);
            const LLMP_LISTENER_SHUTDOWN_WAIT: Duration = Duration::from_secs(2);

            if std::process::id() != self.owner_pid {
                return;
            }
            let wake_targets = core::mem::take(&mut self.listener_wake_targets);
            let outcome = self.listener_tracker.shutdown_and_wait(
                &wake_targets,
                LLMP_LISTENER_WAKE_TIMEOUT,
                LLMP_LISTENER_SHUTDOWN_WAIT,
            );
            let handles = core::mem::take(&mut self.listener_threads);
            match outcome {
                ShutdownOutcome::AllStopped => {
                    for handle in handles {
                        if let Err(err) = handle.join() {
                            log::warn!("LLMP listener thread panicked during shutdown: {err:?}");
                        }
                    }
                }
                ShutdownOutcome::TimedOut => {
                    log::warn!(
                        "LLMP background thread did not exit within {LLMP_LISTENER_SHUTDOWN_WAIT:?}; detaching"
                    );
                }
            }
            #[cfg(unix)]
            for target in wake_targets {
                if let WakeTarget::Unix(path) = target
                    && let Err(err) = std::fs::remove_file(&path)
                    && err.kind() != std::io::ErrorKind::NotFound
                {
                    log::warn!(
                        "Failed to remove UDS socket {} on broker drop: {err}",
                        path.display()
                    );
                }
            }
        }
    }
}

/// The broker (node 0).
#[derive(Debug)]
pub struct LlmpBroker<HT, SHM, SP> {
    /// The inner broker state.
    pub(crate) inner: LlmpBrokerInner<SHM, SP>,
    /// Message hooks.
    hooks: HT,
    /// Reusable staging buffer for mutable hooks only (untouched for hookless / read-only hooks).
    staging_buf: Vec<u8>,
    /// Reusable scratch vector for hook-emitted `new_msgs`.
    new_msgs_buf: Vec<(Tag, Flags, Vec<u8>)>,
}

/// Trait for type-erased broker loops (used by [`Brokers`]).
pub trait Broker {
    /// Getter for `is_shutting_down`.
    fn is_shutting_down(&self) -> bool;

    /// Run `on_timeout` hooks.
    fn on_timeout(&mut self) -> Result<(), Error>;

    /// Poll all clients once and broadcast forwarded messages.
    fn broker_once(&mut self) -> Result<bool, Error>;

    /// Getter for `exit_after`.
    fn exit_after(&self) -> Option<NonZeroUsize>;

    /// Setter for `exit_after`.
    fn set_exit_after(&mut self, n_clients: NonZeroUsize);

    /// Getter for `has_clients`.
    fn has_clients(&self) -> bool;

    /// Send a buffer on the broadcast channel.
    fn send_buf(&mut self, tag: Tag, buf: &[u8]) -> Result<(), Error>;

    /// Getter for `num_clients_seen`.
    fn num_clients_seen(&self) -> usize;

    /// Getter for `nb_listeners`.
    fn nb_listeners(&self) -> usize;
}

impl<HT, SHM, SP> Broker for LlmpBroker<HT, SHM, SP>
where
    HT: LlmpHookTuple<SHM, SP>,
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    fn is_shutting_down(&self) -> bool {
        self.inner.is_shutting_down()
    }

    fn on_timeout(&mut self) -> Result<(), Error> {
        self.hooks.on_timeout_all()
    }

    fn broker_once(&mut self) -> Result<bool, Error> {
        self.broker_once()
    }

    fn exit_after(&self) -> Option<NonZeroUsize> {
        self.inner.exit_cleanly_after
    }

    fn set_exit_after(&mut self, n_clients: NonZeroUsize) {
        self.inner.set_exit_cleanly_after(n_clients);
    }

    fn has_clients(&self) -> bool {
        self.inner.has_clients()
    }

    fn send_buf(&mut self, tag: Tag, buf: &[u8]) -> Result<(), Error> {
        self.inner.llmp_out.send_buf(tag, buf)
    }

    fn num_clients_seen(&self) -> usize {
        self.inner.num_clients_seen
    }

    fn nb_listeners(&self) -> usize {
        self.inner.listeners.len()
    }
}

/// A set of brokers driven together in a single event loop.
#[cfg(feature = "std")]
#[derive(Default)]
pub struct Brokers {
    llmp_brokers: Vec<Box<dyn Broker>>,
}

#[cfg(feature = "std")]
impl Debug for Brokers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        Debug::fmt("Brokers", f)
    }
}

/// A signal handler for [`LlmpBroker`].
#[cfg(all(feature = "std", any(unix, windows)))]
#[derive(Debug, Copy, Clone, Default)]
pub struct LlmpShutdownSignalHandler;

#[cfg(all(unix, feature = "std"))]
impl SignalHandler for LlmpShutdownSignalHandler {
    unsafe fn handle(
        &mut self,
        _signal: Signal,
        _info: &mut siginfo_t,
        _context: Option<&mut ucontext_t>,
    ) {
        LLMP_SHUTTING_DOWN.store(true, Ordering::Relaxed);
    }

    fn signals(&self) -> Vec<Signal> {
        vec![Signal::SigTerm, Signal::SigInterrupt, Signal::SigQuit]
    }
}

#[cfg(all(windows, feature = "std"))]
impl CtrlHandler for LlmpShutdownSignalHandler {
    fn handle(&mut self, ctrl_type: u32) -> bool {
        log::info!("LLMP: Received shutdown signal, ctrl_type {ctrl_type:?}");
        LLMP_SHUTTING_DOWN.store(true, Ordering::Relaxed);
        true
    }
}

#[cfg(all(feature = "std", any(unix, windows)))]
fn setup_shutdown_handlers() {
    #[cfg(all(unix, not(miri)))]
    {
        let handler_ptr = core::ptr::NonNull::<LlmpShutdownSignalHandler>::dangling().as_ptr();
        if let Err(e) = unsafe { setup_signal_handler(handler_ptr) } {
            log::info!("Failed to setup signal handlers: {e}");
        } else {
            log::info!("Successfully setup signal handlers");
        }
    }

    #[cfg(all(windows, feature = "std"))]
    {
        let handler_ptr = core::ptr::NonNull::<LlmpShutdownSignalHandler>::dangling().as_ptr();
        if let Err(e) = unsafe { setup_ctrl_handler(handler_ptr) } {
            log::info!("Failed to setup control handlers: {e}");
        } else {
            log::info!(
                "{}: Broker successfully setup control handlers",
                std::process::id()
            );
        }
    }
}

#[cfg(feature = "std")]
impl Brokers {
    /// Create an empty broker collection.
    #[must_use]
    pub fn new() -> Self {
        Self {
            llmp_brokers: Vec::new(),
        }
    }

    /// Add another broker.
    pub fn add(&mut self, broker: Box<dyn Broker>) {
        self.llmp_brokers.push(broker);
    }

    /// Loops until the last client quits the last broker, calling `on_timeout` after `timeout`.
    pub fn loop_with_timeouts(&mut self, timeout: Duration, sleep_time: Option<Duration>) {
        #[cfg(any(all(unix, feature = "alloc"), all(windows, feature = "std")))]
        setup_shutdown_handlers();

        let mut next_timeout = Instant::now() + timeout;

        loop {
            let mut any_activity = false;
            self.llmp_brokers.retain_mut(|broker| {
                if broker.is_shutting_down() {
                    broker.send_buf(LLMP_TAG_EXITING, &[]).expect(
                        "Error when shutting down broker: Could not send LLMP_TAG_EXITING msg.",
                    );
                    return false;
                }

                if Instant::now() >= next_timeout {
                    broker
                        .on_timeout()
                        .expect("An error occurred in broker timeout. Exiting.");
                    next_timeout = Instant::now() + timeout;
                }

                if broker
                    .broker_once()
                    .expect("An error occurred when brokering. Exiting.")
                {
                    any_activity = true;
                    next_timeout = Instant::now() + timeout;
                }

                if let Some(exit_after_count) = broker.exit_after()
                    && !broker.has_clients()
                    && (broker.num_clients_seen() - broker.nb_listeners())
                        >= exit_after_count.into()
                {
                    return false;
                }

                true
            });

            if self.llmp_brokers.is_empty() {
                break;
            }

            if !any_activity && let Some(time) = sleep_time {
                thread::sleep(time);
            }
        }
    }
}

impl<SHM, SP> LlmpBroker<(), SHM, SP> {
    /// Add hooks to a hookless [`LlmpBroker`].
    pub fn add_hooks<HT>(self, hooks: HT) -> LlmpBroker<HT, SHM, SP>
    where
        HT: LlmpHookTuple<SHM, SP>,
    {
        LlmpBroker {
            inner: self.inner,
            hooks,
            staging_buf: self.staging_buf,
            new_msgs_buf: self.new_msgs_buf,
        }
    }
}

impl<HT, SHM, SP> LlmpBroker<HT, SHM, SP>
where
    HT: LlmpHookTuple<SHM, SP>,
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    #[inline]
    fn from_inner(inner: LlmpBrokerInner<SHM, SP>, hooks: HT) -> Self {
        LlmpBroker {
            inner,
            hooks,
            staging_buf: Vec::new(),
            new_msgs_buf: Vec::new(),
        }
    }

    /// Create and initialize a new [`LlmpBroker`] associated with some hooks.
    pub fn new(shmem_provider: SP, hooks: HT) -> Result<Self, Error> {
        Self::with_page_retention(shmem_provider, hooks, PageRetention::KeepForever)
    }

    /// Create and initialize a new [`LlmpBroker`] with an explicit [`PageRetention`] policy.
    pub fn with_page_retention(
        shmem_provider: SP,
        hooks: HT,
        retention: PageRetention,
    ) -> Result<Self, Error> {
        Self::with_config(shmem_provider, hooks, BrokerConfig::new(retention))
    }

    /// Create and initialize a new [`LlmpBroker`] with an explicit [`BrokerConfig`].
    pub fn with_config(shmem_provider: SP, hooks: HT, config: BrokerConfig) -> Result<Self, Error> {
        Ok(Self::from_inner(
            LlmpBrokerInner::with_config(shmem_provider, config)?,
            hooks,
        ))
    }

    /// Create a new [`LlmpBroker`] attaching to a TCP port.
    #[cfg(feature = "std")]
    pub fn create_attach_to_tcp(shmem_provider: SP, hooks: HT, port: u16) -> Result<Self, Error> {
        log::info!("LlmpBroker: creating on port {port}");
        let inner = LlmpBrokerInner::create_attach_to_tcp(shmem_provider, port)?;
        log::info!("LlmpBroker: created inner on port {port}");
        Ok(Self::from_inner(inner, hooks))
    }

    /// Create a new [`LlmpBroker`] attaching to a TCP port with an explicit [`PageRetention`] policy.
    #[cfg(feature = "std")]
    pub fn with_page_retention_attach_to_tcp(
        shmem_provider: SP,
        hooks: HT,
        port: u16,
        retention: PageRetention,
    ) -> Result<Self, Error> {
        Ok(Self::from_inner(
            LlmpBrokerInner::with_page_retention_attach_to_tcp(shmem_provider, port, retention)?,
            hooks,
        ))
    }

    /// Create a new [`LlmpBroker`] attaching to a TCP port with an explicit [`BrokerConfig`].
    #[cfg(feature = "std")]
    pub fn with_config_attach_to_tcp(
        shmem_provider: SP,
        hooks: HT,
        port: u16,
        config: BrokerConfig,
    ) -> Result<Self, Error> {
        Ok(Self::from_inner(
            LlmpBrokerInner::with_config_attach_to_tcp(shmem_provider, port, config)?,
            hooks,
        ))
    }

    /// Create a new [`LlmpBroker`] listening on a Unix domain socket path.
    #[cfg(all(unix, feature = "std"))]
    pub fn create_attach_to_uds<P: AsRef<Path>>(
        shmem_provider: SP,
        hooks: HT,
        path: P,
        config: BrokerConfig,
    ) -> Result<Self, Error> {
        Ok(Self::from_inner(
            LlmpBrokerInner::create_attach_to_uds(shmem_provider, path, config)?,
            hooks,
        ))
    }

    /// Get a cloneable [`ShutdownHandle`] to stop this broker cleanly from another thread.
    #[cfg(feature = "std")]
    #[must_use]
    pub fn shutdown_handle(&self) -> ShutdownHandle {
        self.inner.shutdown_handle()
    }

    /// Get the inner state of the broker.
    #[inline]
    pub fn inner(&self) -> &LlmpBrokerInner<SHM, SP> {
        &self.inner
    }

    /// Get the inner mutable state of the broker.
    #[inline]
    pub fn inner_mut(&mut self) -> &mut LlmpBrokerInner<SHM, SP> {
        &mut self.inner
    }

    /// Fallible version of [`Self::loop_forever`] that returns errors instead of panicking.
    pub fn try_loop_forever(&mut self, sleep_time: Option<Duration>) -> Result<(), Error> {
        #[cfg(all(feature = "std", any(unix, windows)))]
        if self.inner.install_signal_handlers {
            setup_shutdown_handlers();
        }

        while !self.inner.is_shutting_down() {
            let had_activity = self.broker_once()?;

            if self.inner.should_exit_cleanly() {
                break;
            }

            if !had_activity {
                #[cfg(feature = "std")]
                if let Some(time) = sleep_time {
                    thread::sleep(time);
                }

                #[cfg(not(feature = "std"))]
                if let Some(time) = sleep_time {
                    return Err(Error::unsupported(format!(
                        "Cannot sleep on no_std platform (requested {time:?})"
                    )));
                }
            }
        }
        self.inner.llmp_out.send_buf(LLMP_TAG_EXITING, &[])
    }

    /// Loops until the last client quits or shutdown is requested.
    pub fn loop_forever(&mut self, sleep_time: Option<Duration>) {
        self.try_loop_forever(sleep_time)
            .expect("An error occurred when brokering. Exiting.");
    }

    /// Fallible version of [`Self::loop_with_timeouts`] returning errors instead of panicking.
    #[cfg(feature = "std")]
    pub fn try_loop_with_timeouts(
        &mut self,
        timeout: Duration,
        sleep_time: Option<Duration>,
    ) -> Result<(), Error> {
        #[cfg(all(feature = "std", any(unix, windows)))]
        if self.inner.install_signal_handlers {
            setup_shutdown_handlers();
        }

        let mut next_timeout = Instant::now() + timeout;

        while !self.inner.is_shutting_down() {
            if Instant::now() >= next_timeout {
                self.hooks.on_timeout_all()?;
                next_timeout = Instant::now() + timeout;
            }

            let had_activity = self.broker_once()?;
            if had_activity {
                next_timeout = Instant::now() + timeout;
            }

            if self.inner.should_exit_cleanly() {
                break;
            }

            if !had_activity && let Some(time) = sleep_time {
                thread::sleep(time);
            }
        }
        self.inner.llmp_out.send_buf(LLMP_TAG_EXITING, &[])
    }

    /// Loops until the last client quits, calling `on_timeout` roughly after `timeout`.
    #[cfg(feature = "std")]
    pub fn loop_with_timeouts(&mut self, timeout: Duration, sleep_time: Option<Duration>) {
        self.try_loop_with_timeouts(timeout, sleep_time)
            .expect("An error occurred in broker loop. Exiting.");
    }

    #[inline]
    fn finish_broker_turn(&mut self) {
        if !self.inner.clients_to_remove.is_empty() {
            self.remove_queued_clients();
        }
        #[cfg(feature = "std")]
        if self.inner.has_unlink_retention {
            let evicted = self.inner.llmp_out.prune_expired_pages();
            if evicted > 0 {
                log::debug!("LLMP broker unlinked {evicted} expired broadcast page(s)");
            }
        }
    }

    /// Poll all client pages once, forwarding messages to the broadcast page.
    ///
    /// Idle clients are skipped via a compact 16-byte poll-slot scan (1 cache line per
    /// 4 clients) without spilling registers or touching full [`LlmpReceiver`] structs.
    /// Forwards within a pass share a single batched `Ordering::Release` publish on `llmp_out`.
    #[inline]
    pub fn broker_once(&mut self) -> Result<bool, Error> {
        if let Some(first_active) = find_first_active_slot(&self.inner.poll_slots, 0) {
            return self.broker_once_active(first_active);
        }
        self.finish_broker_turn();
        Ok(false)
    }

    #[inline(never)]
    fn broker_once_active(&mut self, first_active: usize) -> Result<bool, Error> {
        let mut new_messages = false;
        let mut i = first_active;
        loop {
            let client_id = self.inner.llmp_clients[i].id;
            let prev_out = (
                self.inner.llmp_out.active_page,
                self.inner.llmp_out.current_msg_id,
            );
            let res = unsafe { self.handle_client_msgs(i, client_id) };
            if (
                self.inner.llmp_out.active_page,
                self.inner.llmp_out.current_msg_id,
            ) != prev_out
            {
                new_messages = true;
            }
            let next_i = if self
                .inner
                .llmp_clients
                .get(i)
                .is_some_and(|c| c.id == client_id)
            {
                self.inner.poll_slots[i] =
                    ClientPollSlot::from_receiver(&self.inner.llmp_clients[i]);
                i + 1
            } else {
                let next_i = self
                    .inner
                    .llmp_clients
                    .partition_point(|c| c.id <= client_id);
                if next_i > 0
                    && self
                        .inner
                        .llmp_clients
                        .get(next_i - 1)
                        .is_some_and(|c| c.id == client_id)
                {
                    self.inner.poll_slots[next_i - 1] =
                        ClientPollSlot::from_receiver(&self.inner.llmp_clients[next_i - 1]);
                }
                next_i
            };
            match res {
                Ok(has_messages) => {
                    new_messages |= has_messages;
                }
                Err(Error::ShuttingDown) => {
                    self.inner.clients_to_remove.push(client_id);
                }
                Err(err) => {
                    self.inner.llmp_out.flush();
                    return Err(err);
                }
            }
            i = next_i;

            let Some(next_active) = find_first_active_slot(&self.inner.poll_slots, i) else {
                break;
            };
            i = next_active;
        }

        // Flush any batched forwards with a single Release barrier across all clients in this pass.
        self.inner.llmp_out.flush();
        self.finish_broker_turn();
        Ok(new_messages)
    }

    #[cold]
    #[inline(never)]
    fn remove_queued_clients(&mut self) {
        self.inner.clients_to_remove.sort_unstable();
        self.inner.clients_to_remove.dedup();
        log::trace!("Removing {:#?}", self.inner.clients_to_remove);
        for idx in (0..self.inner.llmp_clients.len()).rev() {
            let client_id = self.inner.llmp_clients[idx].id;
            if self
                .inner
                .clients_to_remove
                .binary_search(&client_id)
                .is_ok()
            {
                log::info!("Client {client_id:#?} wants to exit. Removing.");
                self.inner.llmp_clients.remove(idx);
                self.inner.poll_slots.remove(idx);
            }
        }
        self.inner.clients_to_remove.clear();
    }

    /// Handle internal LLMP control tags (`LLMP_SLOW_RECEIVER_PANIC`, `LLMP_TAG_CLIENT_EXIT`,
    /// `LLMP_TAG_NEW_SHM_CLIENT`).
    #[cold]
    #[inline(never)]
    unsafe fn handle_internal_tag(
        &mut self,
        client_id: ClientId,
        msg: *mut crate::LlmpMsg,
        tag: Tag,
        checked_len: usize,
    ) -> Result<(), Error> {
        unsafe {
            match tag {
                LLMP_SLOW_RECEIVER_PANIC => Err(Error::unknown(format!(
                    "The broker was too slow to handle messages of client {client_id:?} in time, so it quit. Either the client sent messages too fast, or we (the broker) got stuck!"
                ))),
                LLMP_TAG_CLIENT_EXIT => {
                    if checked_len < size_of::<LlmpClientExitInfo>() {
                        log::info!(
                            "Ignoring broken CLIENT_EXIT msg due to incorrect size. Expected {} but got {checked_len}",
                            size_of::<LlmpClientExitInfo>(),
                        );
                        #[cfg(not(feature = "std"))]
                        return Err(Error::unknown(format!(
                            "Broken CLIENT_EXIT msg with incorrect size received. Expected {} but got {checked_len}",
                            size_of::<LlmpClientExitInfo>(),
                        )));
                        #[cfg(feature = "std")]
                        return Ok(());
                    }
                    let exitinfo = llmp_msg_buf_mut_ptr(msg)
                        .cast::<LlmpClientExitInfo>()
                        .read_unaligned();
                    let exit_id = exitinfo.client_id;
                    log::info!(
                        "Client exit message received!, we are removing clients whose client_group_id is {exit_id:#?}"
                    );
                    self.inner.clients_to_remove.push(exit_id);
                    Ok(())
                }
                LLMP_TAG_NEW_SHM_CLIENT => {
                    #[cfg(feature = "std")]
                    if !self.inner.listeners.contains(&client_id) {
                        log::info!("Ignoring CLIENT_ADDED msg from non-listener {client_id:?}");
                        return Ok(());
                    }
                    if checked_len < size_of::<LlmpNewClientInfo>() {
                        log::info!(
                            "Ignoring broken CLIENT_ADDED msg due to incorrect size. Expected {} but got {checked_len}",
                            size_of::<LlmpNewClientInfo>(),
                        );
                        #[cfg(not(feature = "std"))]
                        return Err(Error::unknown(format!(
                            "Broken CLIENT_ADDED msg with incorrect size received. Expected {} but got {checked_len}",
                            size_of::<LlmpNewClientInfo>(),
                        )));
                        #[cfg(feature = "std")]
                        return Ok(());
                    }
                    let info = llmp_msg_buf_mut_ptr(msg)
                        .cast::<LlmpNewClientInfo>()
                        .read_unaligned();
                    let reserved_id = info.client_id;
                    let duplicate = self
                        .inner
                        .llmp_clients
                        .binary_search_by_key(&reserved_id, |c| c.id)
                        .is_ok();
                    #[cfg(feature = "std")]
                    let unreserved =
                        reserved_id.0 >= self.inner.next_client_id.load(Ordering::Relaxed);
                    #[cfg(not(feature = "std"))]
                    let unreserved = false;
                    if duplicate || unreserved {
                        log::info!(
                            "Ignoring invalid CLIENT_ADDED msg for {reserved_id:?} (duplicate={duplicate}, unreserved={unreserved})"
                        );
                        #[cfg(not(feature = "std"))]
                        return Err(Error::unknown(format!(
                            "Duplicate CLIENT_ADDED msg for {reserved_id:?}"
                        )));
                        #[cfg(feature = "std")]
                        return Ok(());
                    }
                    let mut client_provider = self.inner.shmem_provider.clone();
                    match client_provider.shmem_from_id_and_size(
                        ShMemId::from_array(&info.map_info.shm_str),
                        info.map_info.map_size,
                    ) {
                        Ok(new_shmem) => {
                            match LlmpSharedMap::try_existing_matching(
                                new_shmem,
                                crate::page::ExpectedPage::Unanchored,
                            ) {
                                Ok(validated) => {
                                    self.inner.register_client_with_id(
                                        reserved_id,
                                        validated,
                                        client_provider,
                                    );
                                }
                                Err(rejected) => {
                                    let e = rejected.release_into(&mut client_provider);
                                    log::info!("Rejected invalid client map: {e:?}");
                                    #[cfg(not(feature = "std"))]
                                    return Err(e);
                                }
                            }
                        }
                        Err(e) => {
                            log::info!("Error adding client! Ignoring: {e:?}");
                            #[cfg(not(feature = "std"))]
                            return Err(Error::unknown(format!(
                                "Error adding client! PANIC! {e:?}"
                            )));
                        }
                    }
                    Ok(())
                }
                _ => unreachable!(),
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn flush_hook_emitted_msgs(&mut self, publish: PublishMode) -> Result<(), Error> {
        for (new_msg_tag, new_msg_flag, new_msg) in self.new_msgs_buf.drain(..) {
            self.inner.llmp_out.send_buf_inner(
                new_msg_tag,
                new_msg_flag,
                new_msg.as_ref(),
                publish,
            )?;
        }
        Ok(())
    }

    #[inline]
    fn resync_client_pos(&self, pos: usize, client_id: ClientId) -> Option<usize> {
        if self
            .inner
            .llmp_clients
            .get(pos)
            .is_some_and(|c| c.id == client_id)
        {
            Some(pos)
        } else {
            self.inner
                .llmp_clients
                .binary_search_by_key(&client_id, |c| c.id)
                .ok()
        }
    }

    #[cold]
    #[inline(never)]
    unsafe fn handle_mutable_hook_msg(
        &mut self,
        client_id: ClientId,
        msg: *mut crate::LlmpMsg,
        mut local_tag: Tag,
        checked_len: usize,
    ) -> Result<(), Error> {
        unsafe {
            let orig_sender = (*msg).sender;
            let orig_broker = (*msg).broker;
            let mut local_flags = (*msg).flags;
            let payload = slice::from_raw_parts(llmp_msg_buf_mut_ptr(msg), checked_len);

            // Flush before invoking mutable hooks in case they inspect or send on `inner`.
            self.inner.llmp_out.flush();
            self.staging_buf.clear();
            self.staging_buf.extend_from_slice(payload);

            self.new_msgs_buf.clear();
            let hook_res = self.hooks.on_new_message_all(
                &mut self.inner,
                client_id,
                &mut local_tag,
                &mut local_flags,
                &mut self.staging_buf,
                &mut self.new_msgs_buf,
            );
            let hook_result = match hook_res {
                Ok(res) => res,
                Err(err) => {
                    self.new_msgs_buf.clear();
                    return Err(err);
                }
            };
            if let LlmpMsgHookResult::ForwardToClients = hook_result {
                self.inner.forward_msg(
                    orig_sender,
                    orig_broker,
                    local_tag,
                    local_flags,
                    &self.staging_buf,
                )?;
            }

            if !self.new_msgs_buf.is_empty() {
                self.flush_hook_emitted_msgs(PublishMode::Immediate)?;
            }
            Ok(())
        }
    }

    /// Unified per-client drain loop:
    /// - Hookless and read-only hooks stay entirely inside the zero-copy disjoint-borrow burst loop
    ///   with batched deferred publish (`PublishMode::Deferred`).
    /// - Mutable hooks break out to `handle_mutable_hook_msg` (dead-code-eliminated at
    ///   monomorphization when `!HT::HAS_HOOKS || HT::IS_READ_ONLY`).
    #[inline]
    unsafe fn handle_client_msgs(
        &mut self,
        mut pos: usize,
        client_id: ClientId,
    ) -> Result<bool, Error> {
        enum StepAction {
            Done,
            Internal(*mut crate::LlmpMsg, Tag, usize),
            FlushEmitted,
            MutableHook(*mut crate::LlmpMsg, Tag, usize),
        }

        unsafe {
            let mut new_messages = false;
            let mut count = 0usize;
            let budget = if self.inner.max_msgs_per_client_turn == 0 {
                usize::MAX
            } else {
                self.inner.max_msgs_per_client_turn
            };

            loop {
                let mut action = StepAction::Done;

                {
                    // Hoist disjoint borrows outside the inner burst loop so `client` and
                    // `llmp_out` stay in registers with zero per-message Vec bounds checks.
                    let client = &mut self.inner.llmp_clients[pos];
                    let llmp_out = &mut self.inner.llmp_out;
                    let hooks = &mut self.hooks;
                    let new_msgs_buf = &mut self.new_msgs_buf;

                    while count < budget {
                        let Some((msg, tag, checked_len)) = client.recv_checked()? else {
                            return Ok(new_messages);
                        };
                        new_messages = true;
                        count += 1;

                        if tag.is_broker_control() {
                            action = StepAction::Internal(msg, tag, checked_len);
                            break;
                        }

                        if !HT::HAS_HOOKS {
                            let payload =
                                slice::from_raw_parts(llmp_msg_buf_mut_ptr(msg), checked_len);
                            llmp_out.forward_buf_inner(
                                (*msg).sender,
                                (*msg).broker,
                                tag,
                                (*msg).flags,
                                payload,
                                PublishMode::Deferred,
                            )?;
                        } else if HT::IS_READ_ONLY {
                            let orig_sender = (*msg).sender;
                            let orig_broker = (*msg).broker;
                            let mut local_tag = tag;
                            let mut local_flags = (*msg).flags;
                            let payload =
                                slice::from_raw_parts(llmp_msg_buf_mut_ptr(msg), checked_len);

                            new_msgs_buf.clear();
                            let hook_res = hooks.on_new_message_ro_all(
                                client_id,
                                &mut local_tag,
                                &mut local_flags,
                                payload,
                                new_msgs_buf,
                            );
                            let hook_result = match hook_res {
                                Ok(res) => res,
                                Err(err) => {
                                    new_msgs_buf.clear();
                                    return Err(err);
                                }
                            };
                            if let LlmpMsgHookResult::ForwardToClients = hook_result {
                                llmp_out.forward_buf_inner(
                                    orig_sender,
                                    orig_broker,
                                    local_tag,
                                    local_flags,
                                    payload,
                                    PublishMode::Deferred,
                                )?;
                            }
                            if !new_msgs_buf.is_empty() {
                                action = StepAction::FlushEmitted;
                                break;
                            }
                        } else {
                            action = StepAction::MutableHook(msg, tag, checked_len);
                            break;
                        }
                    }
                }

                match action {
                    StepAction::Done => return Ok(new_messages),
                    StepAction::Internal(msg, tag, checked_len) => {
                        self.handle_internal_tag(client_id, msg, tag, checked_len)?;
                        let Some(new_pos) = self.resync_client_pos(pos, client_id) else {
                            return Ok(new_messages);
                        };
                        pos = new_pos;
                    }
                    StepAction::FlushEmitted => {
                        self.flush_hook_emitted_msgs(PublishMode::Deferred)?;
                    }
                    StepAction::MutableHook(msg, tag, checked_len) => {
                        self.handle_mutable_hook_msg(client_id, msg, tag, checked_len)?;
                        let Some(new_pos) = self.resync_client_pos(pos, client_id) else {
                            return Ok(new_messages);
                        };
                        pos = new_pos;
                    }
                }
            }
        }
    }
}

impl<SHM, SP> LlmpBrokerInner<SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    /// Create and initialize a new [`LlmpBrokerInner`].
    pub fn new(shmem_provider: SP) -> Result<Self, Error> {
        Self::with_page_retention(shmem_provider, PageRetention::KeepForever)
    }

    /// Create and initialize a new [`LlmpBrokerInner`] with an explicit [`PageRetention`] policy.
    pub fn with_page_retention(
        shmem_provider: SP,
        retention: PageRetention,
    ) -> Result<Self, Error> {
        Self::with_config(shmem_provider, BrokerConfig::new(retention))
    }

    /// Create and initialize a new [`LlmpBrokerInner`] with an explicit [`BrokerConfig`].
    #[cfg_attr(not(feature = "std"), expect(clippy::needless_pass_by_value))]
    pub fn with_config(shmem_provider: SP, config: BrokerConfig) -> Result<Self, Error> {
        let sender_cfg =
            SenderConfig::new(config.retention).with_initial_map_size(config.initial_map_size);
        let llmp_out = LlmpSender::with_config(shmem_provider.clone(), ClientId(0), sender_cfg)?;
        #[cfg(feature = "std")]
        let has_unlink_retention = matches!(llmp_out.retention, RetentionState::UnlinkAfter(_));
        Ok(LlmpBrokerInner {
            llmp_out,
            llmp_clients: vec![],
            poll_slots: vec![],
            clients_to_remove: Vec::new(),
            #[cfg(feature = "std")]
            has_unlink_retention,
            listeners: vec![],
            exit_cleanly_after: None,
            max_msgs_per_client_turn: config.max_msgs_per_client_turn,
            install_signal_handlers: config.install_signal_handlers,
            #[cfg(feature = "std")]
            shutdown_flag: config
                .shutdown_flag
                .unwrap_or_else(|| Arc::new(AtomicBool::new(false))),
            num_clients_seen: 0,
            #[cfg(feature = "std")]
            next_client_id: Arc::new(AtomicU32::new(0)),
            #[cfg(not(feature = "std"))]
            next_client_id: 0,
            #[cfg(feature = "std")]
            owner_pid: std::process::id(),
            #[cfg(feature = "std")]
            listener_tracker: Arc::default(),
            #[cfg(feature = "std")]
            listener_wake_targets: Vec::new(),
            #[cfg(feature = "std")]
            listener_threads: Vec::new(),
            shmem_provider,
        })
    }

    /// Return a cloneable [`ShutdownHandle`] that stops this broker cleanly.
    #[cfg(feature = "std")]
    #[must_use]
    pub fn shutdown_handle(&self) -> ShutdownHandle {
        ShutdownHandle {
            flag: Arc::clone(&self.shutdown_flag),
        }
    }

    /// Description of the broadcast entry-point shared map for new receivers.
    #[must_use]
    pub fn initial_shmem_description(&self) -> ShMemDescription {
        self.llmp_out.initial_shmem_description()
    }

    /// Unlink and drop sealed broadcast pages eligible for eviction under [`PageRetention::UnlinkAfter`].
    #[cfg(feature = "std")]
    #[inline]
    pub fn prune_expired_pages(&mut self) -> usize {
        self.llmp_out.prune_expired_pages()
    }

    #[inline]
    fn next_client_id_value(cur: u32) -> u32 {
        cur.checked_add(1).expect("More than u32::MAX clients!")
    }

    #[cfg(feature = "std")]
    #[inline]
    fn reserve_client_id(next_client_id: &AtomicU32) -> ClientId {
        let mut cur = next_client_id.load(Ordering::Relaxed);
        loop {
            let next = Self::next_client_id_value(cur);
            match next_client_id.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return ClientId(cur),
                Err(actual) => cur = actual,
            }
        }
    }

    #[inline]
    fn reserve_next_client_id(&mut self) -> ClientId {
        #[cfg(feature = "std")]
        {
            Self::reserve_client_id(&self.next_client_id)
        }
        #[cfg(not(feature = "std"))]
        {
            let id = self.next_client_id;
            self.next_client_id = Self::next_client_id_value(id);
            ClientId(id)
        }
    }

    /// Gets the [`ClientId`] the next client attaching to this broker will get if no concurrent
    /// listener thread reserves it first.
    #[must_use]
    #[inline]
    pub fn peek_next_client_id(&self) -> ClientId {
        #[cfg(feature = "std")]
        let next = self.next_client_id.load(Ordering::Relaxed);
        #[cfg(not(feature = "std"))]
        let next = self.next_client_id;
        ClientId(next)
    }

    /// Set this broker to exit after at least `n_clients` clients attached and all clients exited.
    pub fn set_exit_cleanly_after(&mut self, n_clients: NonZeroUsize) {
        self.exit_cleanly_after = Some(n_clients);
    }

    #[inline]
    fn should_exit_cleanly(&self) -> bool {
        self.exit_cleanly_after.is_some_and(|exit_after_count| {
            !self.has_clients()
                && (self.num_clients_seen - self.listeners.len()) >= exit_after_count.into()
        })
    }

    fn add_client_with_id(&mut self, client_receiver: LlmpReceiver<SHM, SP>) {
        let id = client_receiver.id;
        let pos = self.llmp_clients.partition_point(|c| c.id < id);
        debug_assert!(
            self.llmp_clients.get(pos).is_none_or(|c| c.id != id),
            "Duplicate ClientId {id:?} inserted into llmp_clients"
        );
        let slot = ClientPollSlot::from_receiver(&client_receiver);
        self.llmp_clients.insert(pos, client_receiver);
        self.poll_slots.insert(pos, slot);
        self.num_clients_seen += 1;
        #[cfg(not(feature = "std"))]
        if let Some(after) = id.0.checked_add(1) {
            self.next_client_id = max(self.next_client_id, after);
        }
    }

    /// Add a client receiver to this broker, assigning and returning its [`ClientId`].
    pub fn add_client(&mut self, mut client_receiver: LlmpReceiver<SHM, SP>) -> ClientId {
        let id = self.reserve_next_client_id();
        client_receiver.id = id;
        self.add_client_with_id(client_receiver);
        id
    }

    fn register_client_with_id(
        &mut self,
        id: ClientId,
        mut client_page: LlmpSharedMap<SHM>,
        client_provider: SP,
    ) {
        client_page.mark_safe_to_unmap();
        self.add_client_with_id(LlmpReceiver::from_parts(
            id,
            client_provider,
            client_page,
            ReceiverMode::refcounted_joined(),
        ));
    }

    /// Registers a new client for the given shared map and returns its [`ClientId`].
    pub fn register_client(&mut self, client_page: LlmpSharedMap<SHM>) -> ClientId {
        let id = self.reserve_next_client_id();
        let client_provider = self.shmem_provider.clone();
        self.register_client_with_id(id, client_page, client_provider);
        id
    }

    /// Forward a validated message to the broadcast out map.
    #[inline]
    pub(crate) fn forward_msg(
        &mut self,
        sender: ClientId,
        broker: BrokerId,
        tag: Tag,
        flags: Flags,
        payload: &[u8],
    ) -> Result<(), Error> {
        self.llmp_out
            .forward_buf_inner(sender, broker, tag, flags, payload, PublishMode::Immediate)
    }

    /// Returns `true` when shutdown has been requested (via per-broker handle or OS signal).
    #[inline]
    #[cfg_attr(not(feature = "std"), expect(clippy::unused_self))]
    pub(crate) fn is_shutting_down(&self) -> bool {
        #[cfg(feature = "std")]
        if self.shutdown_flag.load(Ordering::Acquire) {
            return true;
        }
        #[cfg(all(feature = "std", any(unix, windows)))]
        if self.install_signal_handlers && LLMP_SHUTTING_DOWN.load(Ordering::Relaxed) {
            return true;
        }
        false
    }

    /// Returns `true` if any non-listener clients are currently connected.
    #[inline]
    pub(crate) fn has_clients(&self) -> bool {
        self.llmp_clients.len() > self.listeners.len()
    }

    /// Broadcasts `buf` to all clients.
    #[inline]
    pub fn send_buf(&mut self, tag: Tag, buf: &[u8]) -> Result<(), Error> {
        self.llmp_out.send_buf(tag, buf)
    }

    /// Broadcasts `buf` with explicit `flags` to all clients.
    #[inline]
    pub fn send_buf_with_flags(&mut self, tag: Tag, flags: Flags, buf: &[u8]) -> Result<(), Error> {
        self.llmp_out.send_buf_with_flags(tag, flags, buf)
    }

    /// Reserve a zero-copy writable slice directly on the broker's broadcast page.
    #[inline]
    pub fn reserve(&mut self, len: usize) -> Result<crate::SendGrant<'_, SHM, SP>, Error> {
        self.llmp_out.reserve(len)
    }

    /// Serialize `value` zero-copy directly onto the broker's broadcast page.
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn send_serialized<T: serde::Serialize>(
        &mut self,
        tag: Tag,
        value: &T,
    ) -> Result<usize, Error> {
        self.llmp_out.send_serialized(tag, value)
    }
}
