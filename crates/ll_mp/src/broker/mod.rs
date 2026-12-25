//! LLMP broker, multi-broker runner, and shutdown signal handling.

#[cfg(feature = "std")]
mod net;

#[cfg(feature = "std")]
use alloc::{boxed::Box, sync::Arc};
use alloc::{vec, vec::Vec};
#[cfg(not(feature = "std"))]
use core::cmp::max;
#[cfg(feature = "std")]
use core::fmt::Debug;
#[cfg(any(all(unix, feature = "alloc", not(miri)), all(windows, feature = "std")))]
use core::ptr;
#[cfg(any(unix, all(windows, feature = "std")))]
use core::sync::atomic::AtomicBool;
#[cfg(any(unix, feature = "std"))]
use core::sync::atomic::Ordering;
use core::{mem::size_of, num::NonZeroUsize, slice, time::Duration};
#[cfg(feature = "std")]
use core::{net::SocketAddr, sync::atomic::AtomicU32};
#[cfg(feature = "std")]
use std::{thread, time::Instant};

#[cfg(all(unix, feature = "alloc", not(miri)))]
use exceptional::unix_signals::setup_signal_handler;
#[cfg(all(unix, feature = "alloc"))]
use exceptional::unix_signals::{Signal, SignalHandler, siginfo_t, ucontext_t};
#[cfg(all(windows, feature = "std"))]
use exceptional::windows_exceptions::{CtrlHandler, setup_ctrl_handler};
use libafl_core::{ClientId, Error, format};
use shmem_providers::{ShMem, ShMemDescription, ShMemId, ShMemProvider};

#[cfg(feature = "std")]
use crate::transport::{ListenerTracker, ShutdownOutcome};
use crate::{
    BrokerId, ExpectedPage, Flags, LLMP_CFG_INITIAL_MAP_SIZE, LLMP_SLOW_RECEIVER_PANIC,
    LLMP_TAG_CLIENT_EXIT, LLMP_TAG_EXITING, LLMP_TAG_NEW_SHM_CLIENT, LlmpHookTuple,
    LlmpMsgHookResult, LlmpPayloadSharedMapInfo, LlmpReceiver, LlmpSender, LlmpSharedMap,
    PageRetention, PublishMode, ReceiverMode, Tag, llmp_msg_buf_mut_ptr,
};

/// The llmp broker registers a signal handler for cleanups on `SIGINT`.
#[cfg(any(unix, all(windows, feature = "std")))]
static LLMP_SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);

const NEW_CLIENT_INFO_PAD: usize =
    (align_of::<usize>() - (size_of::<u32>() % align_of::<usize>())) % align_of::<usize>();

/// Message payload when a client got added
/// This is an internal message!
#[derive(Debug, Copy, Clone)]
#[repr(C)]
struct LlmpNewClientInfo {
    /// The client's initial shared map info
    pub map_info: LlmpPayloadSharedMapInfo,
    /// The [`ClientId`] atomically reserved for this client
    pub client_id: u32,
    /// Explicit zero padding so `write_unaligned` never writes uninit bytes.
    _pad: [u8; NEW_CLIENT_INFO_PAD],
}

#[cfg(feature = "std")]
impl LlmpNewClientInfo {
    #[inline]
    #[must_use]
    const fn new(map_info: LlmpPayloadSharedMapInfo, client_id: u32) -> Self {
        Self {
            map_info,
            client_id,
            _pad: [0; NEW_CLIENT_INFO_PAD],
        }
    }
}

const _: () = assert!(
    size_of::<LlmpNewClientInfo>()
        == size_of::<LlmpPayloadSharedMapInfo>() + size_of::<u32>() + NEW_CLIENT_INFO_PAD
);

/// Message payload when a client got removed
/// This is an internal message!
#[derive(Debug, Copy, Clone)]
#[repr(C, align(8))]
struct LlmpClientExitInfo {
    /// The restarter process id of the client
    pub client_id: u32,
    /// Explicit zero padding so `write_unaligned` never writes uninit bytes.
    pub _pad: [u8; 4],
}

const _: () = assert!(size_of::<LlmpClientExitInfo>() == size_of::<u32>() + 4);

/// The inner state of [`LlmpBroker`]
#[derive(Debug)]
pub struct LlmpBrokerInner<SHM, SP> {
    /// Broadcast map from broker to all clients
    pub(crate) llmp_out: LlmpSender<SHM, SP>,
    /// Users of Llmp can add message handlers in the broker.
    /// This allows us to intercept messages right in the broker.
    /// This keeps the out map clean.
    /// The backing values of `llmp_clients` [`ClientId`]s will always be sorted (but not gapless)
    /// Make sure to always increase `num_clients_seen` when pushing a new [`LlmpReceiver`] to  `llmp_clients`!
    pub(crate) llmp_clients: Vec<LlmpReceiver<SHM, SP>>,
    /// The own listeners we spawned via `launch_listener` or `crate_attach_to_tcp`.
    /// Listeners will be ignored for `exit_cleanly_after` and they are never considered to have timed out.
    pub(crate) listeners: Vec<ClientId>,
    /// The total amount of clients we had, historically, including those that disconnected, and our listeners.
    pub(crate) num_clients_seen: usize,
    /// Monotonic counter used to atomically reserve unique [`ClientId`]s across the broker and background listener threads.
    #[cfg(feature = "std")]
    next_client_id: Arc<AtomicU32>,
    /// Monotonic counter used to assign unique [`ClientId`]s in `no_std` builds.
    #[cfg(not(feature = "std"))]
    next_client_id: u32,
    /// The amount of total clients that should have connected and (and disconnected)
    /// after which the broker loop should quit gracefully.
    pub exit_cleanly_after: Option<NonZeroUsize>,
    /// Clients that should be removed soon
    clients_to_remove: Vec<ClientId>,
    /// PID that created this broker, so forked children skip shutting down the parent's threads.
    #[cfg(feature = "std")]
    owner_pid: u32,
    /// Coordinates clean shutdown of spawned listener and B2B proxy threads on [`Drop`].
    #[cfg(feature = "std")]
    pub(crate) listener_tracker: Arc<ListenerTracker>,
    /// Local loopback addresses poked on [`Drop`] to unblock `TcpListener::accept`.
    #[cfg(feature = "std")]
    listener_wake_addrs: Vec<SocketAddr>,
    /// Internally spawned listener thread handles joined on [`Drop`].
    #[cfg(feature = "std")]
    pub(crate) listener_threads: Vec<thread::JoinHandle<()>>,
    /// The `ShMemProvider` to use
    pub(crate) shmem_provider: SP,
}

impl<SHM, SP> Drop for LlmpBrokerInner<SHM, SP> {
    fn drop(&mut self) {
        #[cfg(feature = "std")]
        {
            const LLMP_LISTENER_WAKE_TIMEOUT: Duration = Duration::from_millis(50);
            const LLMP_LISTENER_SHUTDOWN_WAIT: Duration = Duration::from_secs(2);

            // A forked child does not inherit the parent's background threads; avoid poking or
            // shutting down the parent's sockets or stalling on the inherited active count.
            if std::process::id() != self.owner_pid {
                return;
            }
            let wake_addrs = core::mem::take(&mut self.listener_wake_addrs);
            let outcome = self.listener_tracker.shutdown_and_wait(
                &wake_addrs,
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
        }
    }
}

/// The broker (node 0)
#[derive(Debug)]
pub struct LlmpBroker<HT, SHM, SP> {
    /// The broker
    pub(crate) inner: LlmpBrokerInner<SHM, SP>,
    /// Llmp hooks
    hooks: HT,
    /// Reusable staging buffer for message payload copies before invoking hooks
    staging_buf: Vec<u8>,
}

/// The trait for brokers.
pub trait Broker {
    /// Getter to `is_shutting_down`
    fn is_shutting_down(&self) -> bool;

    /// The hooks run for `on_timeout`
    fn on_timeout(&mut self) -> Result<(), Error>;

    /// The main thing the `broker` does
    fn broker_once(&mut self) -> Result<bool, Error>;

    /// Getter to `exit_after`
    fn exit_after(&self) -> Option<NonZeroUsize>;

    /// Setter for `exit_after`
    fn set_exit_after(&mut self, n_clients: NonZeroUsize);

    /// Getter to `has_clients`
    fn has_clients(&self) -> bool;

    /// Send the buffer out
    fn send_buf(&mut self, tag: Tag, buf: &[u8]) -> Result<(), Error>;

    /// Getter to `num_clients_seen`
    fn num_clients_seen(&self) -> usize;

    /// Getter to `nb_listeners`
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

/// A set of brokers.
/// Limitation: the hooks must be the same.
#[cfg(feature = "std")]
#[derive(Default)]
pub struct Brokers {
    /// Registered brokers paired with whether each broker is primary (`true`) or auxiliary (`false`).
    llmp_brokers: Vec<(Box<dyn Broker>, bool)>,
}

#[cfg(feature = "std")]
impl Debug for Brokers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        Debug::fmt("Brokers", f)?;
        Ok(())
    }
}

/// A signal handler for the [`LlmpBroker`].
/// On unix, it handles signals
/// On Windows - control signals (e.g., CTRL+C)
#[cfg(any(unix, all(windows, feature = "std")))]
#[derive(Debug, Copy, Clone, Default)]
pub struct LlmpShutdownSignalHandler;

#[cfg(all(unix, feature = "alloc"))]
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

#[cfg(feature = "std")]
impl<SHM, SP> LlmpBrokerInner<SHM, SP> {
    /// Local addresses of TCP listeners launched on this broker (with wildcard bind addresses normalized to loopback).
    ///
    /// Useful when binding an ephemeral port (`0`) to discover the OS-assigned port.
    #[must_use = "returns the broker's bound listener addresses"]
    pub fn listener_addrs(&self) -> &[SocketAddr] {
        &self.listener_wake_addrs
    }
}

#[cfg(feature = "std")]
impl<HT, SHM, SP> LlmpBroker<HT, SHM, SP> {
    /// Local addresses of TCP listeners launched on this broker (with wildcard bind addresses normalized to loopback).
    ///
    /// Useful when binding an ephemeral port (`0`) to discover the OS-assigned port.
    #[must_use = "returns the broker's bound listener addresses"]
    pub fn listener_addrs(&self) -> &[SocketAddr] {
        self.inner.listener_addrs()
    }
}

impl<SHM, SP> LlmpBroker<(), SHM, SP> {
    /// Add hooks to a hookless [`LlmpBroker`].
    /// We do not support replacing hooks for now.
    pub fn add_hooks<HT>(self, hooks: HT) -> LlmpBroker<HT, SHM, SP>
    where
        HT: LlmpHookTuple<SHM, SP>,
    {
        LlmpBroker {
            inner: self.inner,
            hooks,
            staging_buf: self.staging_buf,
        }
    }
}

#[cfg(any(all(unix, feature = "alloc", not(miri)), all(windows, feature = "std")))]
fn setup_shutdown_handlers() {
    // # Safety
    // `LlmpShutdownSignalHandler` is a ZST, so a dangling aligned non-null pointer is valid for
    // zero-sized handler references registered with the OS signal/control handlers.
    let handler_ptr = ptr::NonNull::<LlmpShutdownSignalHandler>::dangling().as_ptr();
    #[cfg(all(unix, not(miri)))]
    if let Err(e) = unsafe { setup_signal_handler(handler_ptr) } {
        // We can live without a proper ctrl+c signal handler - Ignore.
        log::info!("Failed to setup signal handlers: {e}");
    } else {
        log::info!("Successfully setup signal handlers");
    }

    #[cfg(all(windows, feature = "std"))]
    if let Err(e) = unsafe { setup_ctrl_handler(handler_ptr) } {
        // We can live without a proper ctrl+c signal handler - Ignore.
        log::info!("Failed to setup control handlers: {e}");
    } else {
        log::info!(
            "{}: Broker successfully setup control handlers",
            std::process::id()
        );
    }
}

#[cfg(feature = "std")]
impl Brokers {
    /// The constructor
    #[must_use]
    pub fn new() -> Self {
        Self {
            llmp_brokers: Vec::new(),
        }
    }

    /// Add a primary broker.
    pub fn add(&mut self, broker: Box<dyn Broker>) {
        self.llmp_brokers.push((broker, true));
    }

    /// Add an auxiliary broker that stops once all primary brokers have exited.
    pub fn add_auxiliary(&mut self, broker: Box<dyn Broker>) {
        self.llmp_brokers.push((broker, false));
    }

    /// Loops until the last client quits the last broker,
    /// forwarding and handling all incoming messages from clients for each broker.
    /// Will call `on_timeout` roughly after `timeout`
    /// Panics on error.
    /// 5 millis of sleep can't hurt to keep busywait not at 100%
    #[cfg(feature = "std")]
    pub fn loop_with_timeouts(&mut self, timeout: Duration, sleep_time: Option<Duration>) {
        #[cfg(any(all(unix, feature = "alloc", not(miri)), all(windows, feature = "std")))]
        setup_shutdown_handlers();

        let has_primary = self.llmp_brokers.iter().any(|(_, primary)| *primary);
        let mut last_activity = Instant::now();

        loop {
            self.llmp_brokers.retain_mut(|(broker, _)| {
                if broker.is_shutting_down() {
                    broker.send_buf(LLMP_TAG_EXITING, &[]).expect(
                        "Error when shutting down broker: Could not send LLMP_TAG_EXITING msg.",
                    );

                    return false;
                }

                if last_activity.elapsed() >= timeout {
                    broker
                        .on_timeout()
                        .expect("An error occurred in broker timeout. Exiting.");
                    last_activity = Instant::now();
                }

                if broker
                    .broker_once()
                    .expect("An error occurred when brokering. Exiting.")
                {
                    last_activity = Instant::now();
                }

                if let Some(exit_after_count) = broker.exit_after() {
                    // log::trace!(
                    //     "Clients connected: {} && > {} - {} >= {}",
                    //     self.has_clients(),
                    //     self.num_clients_seen,
                    //     self.listeners.len(),
                    //     exit_after_count
                    // );
                    if !broker.has_clients()
                        && (broker.num_clients_seen() - broker.nb_listeners())
                            >= exit_after_count.into()
                    {
                        // No more clients connected, and the amount of clients we were waiting for was previously connected.
                        // exit cleanly.
                        return false;
                    }
                }

                true
            });

            if self.llmp_brokers.is_empty()
                || (has_primary && !self.llmp_brokers.iter().any(|(_, primary)| *primary))
            {
                break;
            }

            #[cfg(feature = "std")]
            if let Some(time) = sleep_time {
                thread::sleep(time);
            }

            #[cfg(not(feature = "std"))]
            if let Some(time) = sleep_time {
                panic!("Cannot sleep on no_std platform (requested {time:?})");
            }
        }
    }
}

impl<HT, SHM, SP> LlmpBroker<HT, SHM, SP>
where
    HT: LlmpHookTuple<SHM, SP>,
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    /// Create and initialize a new [`LlmpBroker`], associated with some hooks.
    pub fn new(shmem_provider: SP, hooks: HT) -> Result<Self, Error> {
        Self::with_page_retention(shmem_provider, hooks, PageRetention::KeepForever)
    }

    /// Create and initialize a new [`LlmpBroker`] with an explicit [`PageRetention`] policy.
    pub fn with_page_retention(
        shmem_provider: SP,
        hooks: HT,
        retention: PageRetention,
    ) -> Result<Self, Error> {
        Self::with_initial_map_size(shmem_provider, hooks, retention, LLMP_CFG_INITIAL_MAP_SIZE)
    }

    /// Create and initialize a new [`LlmpBroker`] with an explicit initial broadcast map size.
    pub(crate) fn with_initial_map_size(
        shmem_provider: SP,
        hooks: HT,
        retention: PageRetention,
        initial_map_size: usize,
    ) -> Result<Self, Error> {
        Ok(LlmpBroker {
            inner: LlmpBrokerInner::with_initial_map_size(
                shmem_provider,
                retention,
                initial_map_size,
            )?,
            hooks,
            staging_buf: Vec::new(),
        })
    }

    /// Create a new [`LlmpBroker`] attaching to a TCP port
    #[cfg(feature = "std")]
    pub fn create_attach_to_tcp(shmem_provider: SP, hooks: HT, port: u16) -> Result<Self, Error> {
        log::info!("LlmpBroker: creating on port {port}");
        let inner = LlmpBrokerInner::create_attach_to_tcp(shmem_provider, port)?;
        log::info!("LlmpBroker: created inner on port {port}");
        Ok(LlmpBroker {
            inner,
            hooks,
            staging_buf: Vec::new(),
        })
    }

    /// Create a new [`LlmpBroker`] attaching to a TCP port with an explicit [`PageRetention`] policy.
    #[cfg(feature = "std")]
    pub fn with_page_retention_attach_to_tcp(
        shmem_provider: SP,
        hooks: HT,
        port: u16,
        retention: PageRetention,
    ) -> Result<Self, Error> {
        Ok(LlmpBroker {
            inner: LlmpBrokerInner::with_page_retention_attach_to_tcp(
                shmem_provider,
                port,
                retention,
            )?,
            hooks,
            staging_buf: Vec::new(),
        })
    }

    /// Create a new [`LlmpBroker`] attached to an OS-assigned ephemeral TCP port, returning the
    /// broker and the assigned port.
    #[cfg(feature = "std")]
    pub fn create_attach_to_ephemeral_tcp(
        shmem_provider: SP,
        hooks: HT,
    ) -> Result<(Self, u16), Error> {
        Self::with_page_retention_attach_to_ephemeral_tcp(
            shmem_provider,
            hooks,
            PageRetention::KeepForever,
        )
    }

    /// Create a new [`LlmpBroker`] attached to an OS-assigned ephemeral TCP port with an explicit
    /// [`PageRetention`] policy, returning the broker and the assigned port.
    #[cfg(feature = "std")]
    pub fn with_page_retention_attach_to_ephemeral_tcp(
        shmem_provider: SP,
        hooks: HT,
        retention: PageRetention,
    ) -> Result<(Self, u16), Error> {
        retention.validate_for_tcp_broker()?;
        let mut broker = Self::with_page_retention(shmem_provider, hooks, retention)?;
        let (port, listener_thread) = broker.inner_mut().launch_ephemeral_tcp_listener()?;
        broker.inner_mut().listener_threads.push(listener_thread);
        Ok((broker, port))
    }

    /// Get the inner state of the broker
    pub fn inner(&self) -> &LlmpBrokerInner<SHM, SP> {
        &self.inner
    }

    /// Get the inner mutable state of the broker
    pub fn inner_mut(&mut self) -> &mut LlmpBrokerInner<SHM, SP> {
        &mut self.inner
    }

    /// Loops unitl the last client quit,
    /// forwarding and handling all incoming messages from clients.
    /// 5 millis of sleep can't hurt to keep busywait not at 100%
    /// On std, if you need to run code even if no update got sent, use `Self::loop_with_timeout` (needs the `std` feature).
    pub fn loop_forever(&mut self, sleep_time: Option<Duration>) {
        #[cfg(any(all(unix, feature = "alloc", not(miri)), all(windows, feature = "std")))]
        setup_shutdown_handlers();

        while !self.inner.is_shutting_down() {
            self.broker_once()
                .expect("An error occurred when brokering. Exiting.");

            if let Some(exit_after_count) = self.inner.exit_cleanly_after
                && !self.inner.has_clients()
                && (self.inner.num_clients_seen - self.inner.listeners.len())
                    >= exit_after_count.into()
            {
                // No more clients connected, and the amount of clients we were waiting for was previously connected.
                // exit cleanly.
                break;
            }

            #[cfg(feature = "std")]
            if let Some(time) = sleep_time {
                thread::sleep(time);
            }

            #[cfg(not(feature = "std"))]
            if let Some(time) = sleep_time {
                panic!("Cannot sleep on no_std platform (requested {time:?})");
            }
        }
        self.inner
            .llmp_out
            .send_buf(LLMP_TAG_EXITING, &[])
            .expect("Error when shutting down broker: Could not send LLMP_TAG_EXITING msg.");
    }

    /// Loops until the last client quits,
    /// forwarding and handling all incoming messages from clients.
    /// Will call `on_timeout` roughly after `timeout`
    /// Panics on error.
    /// 5 millis of sleep can't hurt to keep busywait not at 100%
    #[cfg(feature = "std")]
    pub fn loop_with_timeouts(&mut self, timeout: Duration, sleep_time: Option<Duration>) {
        #[cfg(any(all(unix, feature = "alloc", not(miri)), all(windows, feature = "std")))]
        setup_shutdown_handlers();

        let mut last_activity = Instant::now();

        while !self.inner.is_shutting_down() {
            if last_activity.elapsed() >= timeout {
                self.hooks
                    .on_timeout_all()
                    .expect("An error occurred in broker timeout. Exiting.");
                last_activity = Instant::now();
            }

            if self
                .broker_once()
                .expect("An error occurred when brokering. Exiting.")
            {
                last_activity = Instant::now();
            }

            if let Some(exit_after_count) = self.inner.exit_cleanly_after {
                // log::trace!(
                //     "Clients connected: {} && > {} - {} >= {}",
                //     self.has_clients(),
                //     self.num_clients_seen,
                //     self.listeners.len(),
                //     exit_after_count
                // );
                if !self.inner.has_clients()
                    && (self.inner.num_clients_seen - self.inner.listeners.len())
                        >= exit_after_count.into()
                {
                    // No more clients connected, and the amount of clients we were waiting for was previously connected.
                    // exit cleanly.
                    break;
                }
            }

            #[cfg(feature = "std")]
            if let Some(time) = sleep_time {
                thread::sleep(time);
            }

            #[cfg(not(feature = "std"))]
            if let Some(time) = sleep_time {
                panic!("Cannot sleep on no_std platform (requested {time:?})");
            }
        }
        self.inner
            .llmp_out
            .send_buf(LLMP_TAG_EXITING, &[])
            .expect("Error when shutting down broker: Could not send LLMP_TAG_EXITING msg.");
    }

    /// The broker walks all pages and looks for changes, then broadcasts them on
    /// its own shared page, once.
    #[inline]
    pub fn broker_once(&mut self) -> Result<bool, Error> {
        let mut new_messages = false;
        let mut i = 0;
        while i < self.inner.llmp_clients.len() {
            let client_id = self.inner.llmp_clients[i].id;
            match unsafe { self.handle_new_msgs(client_id) } {
                Ok(has_messages) => {
                    new_messages |= has_messages;
                }
                Err(Error::ShuttingDown) => {
                    self.inner.clients_to_remove.push(client_id);
                }
                Err(err) => return Err(err),
            }
            if self
                .inner
                .llmp_clients
                .get(i)
                .is_some_and(|c| c.id == client_id)
            {
                i += 1;
            } else {
                // Re-sync if a client with a smaller ID was inserted before `i` (e.g. in `no_std`).
                i = self
                    .inner
                    .llmp_clients
                    .partition_point(|c| c.id <= client_id);
            }
        }

        let possible_remove = self.inner.clients_to_remove.len();
        if possible_remove > 0 {
            self.inner.clients_to_remove.sort_unstable();
            self.inner.clients_to_remove.dedup();
            log::trace!("Removing {:#?}", self.inner.clients_to_remove);
            // rev() to make it works
            // commit the change to llmp_clients
            for idx in (0..self.inner.llmp_clients.len()).rev() {
                let client_id = self.inner.llmp_clients[idx].id;
                if self.inner.clients_to_remove.contains(&client_id) {
                    log::info!("Client {client_id:#?} wants to exit. Removing.");
                    self.inner.llmp_clients.remove(idx);
                }
            }
            // log::trace!("{:#?}", self.llmp_clients);
        }

        self.inner.clients_to_remove.clear();
        #[cfg(feature = "std")]
        {
            let evicted = self.inner.llmp_out.prune_expired_pages();
            if evicted > 0 {
                log::debug!("LLMP broker unlinked {evicted} expired broadcast page(s)");
            }
        }
        Ok(new_messages)
    }

    /// Broker broadcast to its own page for all others to read
    /// Returns `true` if new messages were broker-ed
    /// It is supposed that the message is never unmapped.
    #[inline]
    #[expect(clippy::too_many_lines)]
    pub(crate) unsafe fn handle_new_msgs(&mut self, client_id: ClientId) -> Result<bool, Error> {
        unsafe {
            let mut new_messages = false;

            // TODO: We could memcpy a range of pending messages, instead of one by one.
            loop {
                // log::trace!("{:#?}", self.llmp_clients);
                let (msg, tag, checked_len) = {
                    let pos = if (client_id.0 as usize) < self.inner.llmp_clients.len()
                        && self.inner.llmp_clients[client_id.0 as usize].id == client_id
                    {
                        // Fast path when no client before this one was removed
                        client_id.0 as usize
                    } else if let Ok(pos) = self
                        .inner
                        .llmp_clients
                        .binary_search_by_key(&client_id, |x| x.id)
                    {
                        pos
                    } else {
                        // Client was removed or `self.inner` was replaced by an earlier hook.
                        return Ok(new_messages);
                    };
                    let client = &mut self.inner.llmp_clients[pos];
                    let Some((msg, tag, checked_len)) = client.recv_checked()? else {
                        // We're done handling this client
                        return Ok(new_messages);
                    };
                    (msg, tag, checked_len)
                };
                new_messages = true;

                match tag {
                    // first, handle the special, llmp-internal messages
                    LLMP_SLOW_RECEIVER_PANIC => {
                        return Err(Error::unknown(format!(
                            "The broker was too slow to handle messages of client {client_id:?} in time, so it quit. Either the client sent messages too fast, or we (the broker) got stuck!"
                        )));
                    }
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
                            continue;
                        }
                        let exitinfo = llmp_msg_buf_mut_ptr(msg)
                            .cast::<LlmpClientExitInfo>()
                            .read_unaligned();
                        let client_id = ClientId(exitinfo.client_id);
                        log::info!(
                            "Client exit message received!, we are removing clients whose client_group_id is {client_id:#?}"
                        );

                        self.inner.clients_to_remove.push(client_id);
                    }
                    LLMP_TAG_NEW_SHM_CLIENT => {
                        /* This client informs us about yet another new client
                        add it to the list! Also, no need to forward this msg. */
                        #[cfg(feature = "std")]
                        if !self.inner.listeners.contains(&client_id) {
                            log::info!("Ignoring CLIENT_ADDED msg from non-listener {client_id:?}");
                            continue;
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
                            continue;
                        }
                        let info = llmp_msg_buf_mut_ptr(msg)
                            .cast::<LlmpNewClientInfo>()
                            .read_unaligned();
                        let reserved_id = ClientId(info.client_id);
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
                            continue;
                        }
                        let mut client_provider = self.inner.shmem_provider.clone();
                        match client_provider.shmem_from_id_and_size(
                            ShMemId::from_array(&info.map_info.shm_str),
                            info.map_info.map_size,
                        ) {
                            Ok(new_shmem) => {
                                match LlmpSharedMap::try_existing_matching(
                                    new_shmem,
                                    ExpectedPage::Unanchored,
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
                                        log::warn!("Rejected invalid client map: {e:?}");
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
                    }
                    // handle all other messages
                    _ => {
                        let orig_sender = (*msg).sender;
                        let orig_broker = (*msg).broker;
                        let mut local_tag = tag;
                        let mut local_flags = (*msg).flags;

                        let payload = slice::from_raw_parts(llmp_msg_buf_mut_ptr(msg), checked_len);
                        if HT::HAS_HOOKS {
                            self.staging_buf.clear();
                            self.staging_buf.extend_from_slice(payload);

                            let mut new_msgs: Vec<(Tag, Flags, Vec<u8>)> = Vec::new();
                            if let LlmpMsgHookResult::ForwardToClients =
                                self.hooks.on_new_message_all(
                                    &mut self.inner,
                                    client_id,
                                    &mut local_tag,
                                    &mut local_flags,
                                    &mut self.staging_buf,
                                    &mut new_msgs,
                                )?
                            {
                                self.inner.forward_msg(
                                    orig_sender,
                                    orig_broker,
                                    local_tag,
                                    local_flags,
                                    &self.staging_buf,
                                )?;
                            }

                            log::debug!("New msg vector: {}", new_msgs.len());
                            for (new_msg_tag, new_msg_flag, new_msg) in new_msgs {
                                self.inner.llmp_out.send_buf_with_flags(
                                    new_msg_tag,
                                    new_msg_flag,
                                    new_msg.as_ref(),
                                )?;
                            }
                        } else {
                            self.inner.forward_msg(
                                orig_sender,
                                orig_broker,
                                local_tag,
                                local_flags,
                                payload,
                            )?;
                        }
                    }
                }
            }
        }
    }
}

/// The broker forwards all messages to its own bus-like broadcast map.
/// It may intercept messages passing through.
impl<SHM, SP> LlmpBrokerInner<SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    /// Create and initialize a new [`LlmpBrokerInner`], associated with some hooks.
    pub fn new(shmem_provider: SP) -> Result<Self, Error> {
        Self::with_page_retention(shmem_provider, PageRetention::KeepForever)
    }

    /// Create and initialize a new [`LlmpBrokerInner`] with an explicit [`PageRetention`] policy.
    pub fn with_page_retention(
        shmem_provider: SP,
        retention: PageRetention,
    ) -> Result<Self, Error> {
        Self::with_initial_map_size(shmem_provider, retention, LLMP_CFG_INITIAL_MAP_SIZE)
    }

    /// Create and initialize a new [`LlmpBrokerInner`] with an explicit initial broadcast map size.
    pub(crate) fn with_initial_map_size(
        shmem_provider: SP,
        retention: PageRetention,
        initial_map_size: usize,
    ) -> Result<Self, Error> {
        let llmp_out = LlmpSender::with_initial_map_size(
            shmem_provider.clone(),
            ClientId(0),
            retention,
            initial_map_size,
        )?;
        Ok(LlmpBrokerInner {
            llmp_out,
            llmp_clients: vec![],
            clients_to_remove: Vec::new(),
            listeners: vec![],
            exit_cleanly_after: None,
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
            listener_wake_addrs: Vec::new(),
            #[cfg(feature = "std")]
            listener_threads: Vec::new(),
            shmem_provider,
        })
    }

    /// Description of the broadcast entry-point shared map for new receivers (the anchor page
    /// under `PageRetention::UnlinkAfter`, or the oldest retained data page otherwise).
    #[must_use]
    pub fn initial_shmem_description(&self) -> ShMemDescription {
        self.llmp_out.initial_shmem_description()
    }

    /// Unlink and drop sealed broadcast pages eligible for eviction under
    /// [`PageRetention::UnlinkAfter`], returning the number of evicted pages.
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
    /// Calling `peek_next_client_id` multiple times (without adding or reserving a client) will yield the same value.
    #[must_use]
    #[inline]
    pub fn peek_next_client_id(&self) -> ClientId {
        #[cfg(feature = "std")]
        let next = self.next_client_id.load(Ordering::Relaxed);
        #[cfg(not(feature = "std"))]
        let next = self.next_client_id;
        ClientId(next)
    }

    /// Set this broker to exit after at least `n_clients` clients attached and all client exited.
    /// Will ignore the own listener thread, if `create_attach_to_tcp`
    ///
    /// So, if the `n_client` value is `2`, the broker will not exit after client 1 connected and disconnected,
    /// but it will quit after client 2 connected and disconnected.
    pub fn set_exit_cleanly_after(&mut self, n_clients: NonZeroUsize) {
        self.exit_cleanly_after = Some(n_clients);
    }

    fn add_client_with_id(&mut self, client_receiver: LlmpReceiver<SHM, SP>) {
        let id = client_receiver.id;
        let pos = self.llmp_clients.partition_point(|c| c.id < id);
        debug_assert!(
            self.llmp_clients.get(pos).is_none_or(|c| c.id != id),
            "Duplicate ClientId {id:?} inserted into llmp_clients"
        );
        self.llmp_clients.insert(pos, client_receiver);
        self.num_clients_seen += 1;
        #[cfg(not(feature = "std"))]
        if let Some(after) = id.0.checked_add(1) {
            self.next_client_id = max(self.next_client_id, after);
        }
    }

    /// Add a client to this broker.
    /// Will set an appropriate [`ClientId`] before inserting the client into the internal vec.
    /// Will increase `num_clients_seen`.
    /// The backing values of `llmp_clients` [`ClientId`]s will always be sorted (but not gapless)
    /// returns the [`ClientId`] of the new client.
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
        // Tell the client it may unmap its initial allocated shmem page now.
        // Since we now have a handle to it, it won't be umapped too early (only after we also unmap it)
        client_page.mark_safe_to_unmap();

        self.add_client_with_id(LlmpReceiver::from_parts(
            id,
            client_provider,
            client_page,
            ReceiverMode::refcounted_joined(),
        ));
    }

    /// Registers a new client for the given sharedmap str and size.
    /// Returns the [`ClientId`] of the newly registered client.
    pub fn register_client(&mut self, client_page: LlmpSharedMap<SHM>) -> ClientId {
        let id = self.reserve_next_client_id();
        let client_provider = self.shmem_provider.clone();
        self.register_client_with_id(id, client_page, client_provider);
        id
    }

    /// For internal use: Forward a validated, broker-staged message to the broadcast out map.
    fn forward_msg(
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

    /// Internal function, returns true when shuttdown is requested by a `SIGINT` signal
    #[inline]
    #[cfg(any(unix, all(windows, feature = "std")))]
    #[expect(clippy::unused_self)]
    fn is_shutting_down(&self) -> bool {
        LLMP_SHUTTING_DOWN.load(Ordering::Relaxed)
    }

    /// Always returns true on platforms, where no shutdown signal handlers are supported
    #[inline]
    #[cfg(not(any(unix, all(windows, feature = "std"))))]
    #[expect(clippy::unused_self)]
    fn is_shutting_down(&self) -> bool {
        false
    }

    /// Returns if any clients are currently connected.
    /// Ignores listener threads that belong to the broker,
    /// talking to other brokers via TCP, and accepting new clients over this port.
    #[inline]
    pub(crate) fn has_clients(&self) -> bool {
        self.llmp_clients.len() > self.listeners.len()
    }

    /// Broadcasts the given buf to all clients
    pub fn send_buf(&mut self, tag: Tag, buf: &[u8]) -> Result<(), Error> {
        self.llmp_out.send_buf(tag, buf)
    }

    /// Sends a `buf` with the given `flags`.
    pub fn send_buf_with_flags(&mut self, tag: Tag, flags: Flags, buf: &[u8]) -> Result<(), Error> {
        self.llmp_out.send_buf_with_flags(tag, flags, buf)
    }
}
