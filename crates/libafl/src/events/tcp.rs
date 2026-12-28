//! TCP-backed event manager for scalable multi-processed fuzzing

use alloc::{sync::Arc, vec::Vec};
#[cfg(unix)]
use core::sync::atomic::{AtomicBool, Ordering};
use core::{marker::PhantomData, num::NonZeroUsize, time::Duration};
use std::{
    env,
    io::{self, Read, Write},
    net::{TcpListener, TcpStream, ToSocketAddrs},
    thread,
};

use hashbrown::HashSet;
#[cfg(feature = "tcp_compression")]
use libafl_bolts::compress::GzipCompressor;
#[cfg(unix)]
use libafl_bolts::os::{SignalGuard, unix_signals::Signal};
use libafl_bolts::{
    ClientId,
    shmem::{ShMemProvider, StdShMemProvider},
};
use libafl_core::IP_LOCALHOST;
use serde::{Serialize, de::DeserializeOwned};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{broadcast, broadcast::error::RecvError, mpsc},
    task::{JoinHandle, JoinSet, spawn},
};

use super::{AwaitRestartSafe, SendExiting, std_maybe_report_progress, std_report_progress};
use crate::{
    Error, HasMetadata,
    events::{
        BrokerEventResult, DEFAULT_BROKER_PORT, Event, EventConfig, EventFirer,
        EventManagerHooksTuple, EventManagerId, EventReceiver, EventRestarter, EventWithStats,
        HasEventManagerId, ProgressReporter, RestartableEventManager, RestartingEventManager,
        RestartingMgr, Restorable,
        launcher::{ClientDescription, LaunchableEventManager, SpawnMode},
        std_on_restart,
    },
    inputs::Input,
    monitors::{Monitor, NopMonitor, stats::ClientStatsManager},
    state::{
        HasCurrentStageId, HasCurrentTestcase, HasExecutions, HasImported, HasLastReportTime,
        HasSolutions, MaybeHasClientPerfMonitor, Stoppable,
    },
};

/// Maximum number of connection attempts while waiting for a TCP broker to start listening.
const TCP_CONNECT_MAX_RETRIES: usize = 200;

/// Delay between TCP broker connection retries.
const TCP_CONNECT_RETRY_DELAY: Duration = Duration::from_millis(25);

/// Maximum time to wait for open client reader tasks to drain after all clients have exited.
const TCP_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Framing length sentinel sent by a client before its 4-byte `ClientId` to signal a clean exit.
const TCP_CLIENT_EXIT_LEN: u32 = 0;

/// Maximum size, in bytes, we are willing to allocate for a single incoming
/// framed TCP message. Guards against a peer sending a bogus/huge size
/// prefix and forcing an oversized allocation before any real data has been
/// validated.
const TCP_MAX_MSG_LEN: u32 = 128 * 1024 * 1024;

/// Tries to create (synchronously) a [`TcpListener`] that is `nonblocking` (for later use in tokio).
/// Will error if the port is already in use (or other errors occur)
fn create_nonblocking_listener<A: ToSocketAddrs>(addr: A) -> Result<TcpListener, Error> {
    let listener = TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

fn is_tcp_disconnect(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    )
}

/// An TCP-backed event manager for simple multi-processed fuzzing
#[derive(Debug)]
pub struct TcpEventBroker<I, MT>
where
    I: Input,
    MT: Monitor,
    //CE: CustomEvent<I>,
{
    monitor: MT,
    /// A `nonblocking` [`TcpListener`] that we will `take` and convert to a Tokio listener in [`Self::broker_loop()`].
    listener: Option<TcpListener>,
    /// Amount of all clients ever, after which (when all are disconnected) this broker should quit.
    exit_cleanly_after: Option<NonZeroUsize>,
    client_stats_manager: ClientStatsManager,
    phantom: PhantomData<I>,
}

const UNDEFINED_CLIENT_ID: ClientId = ClientId(0xffffffff);

#[cfg(unix)]
static TCP_BROKER_SHUTDOWN: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn tcp_broker_shutdown_handler(_sig: libc::c_int) {
    TCP_BROKER_SHUTDOWN.store(true, Ordering::Release);
}

impl<I, MT> TcpEventBroker<I, MT>
where
    I: Input,
    MT: Monitor,
{
    /// Create a TCP broker, listening on the given address.
    pub fn new<A: ToSocketAddrs>(addr: A, monitor: MT) -> Result<Self, Error> {
        Ok(Self::with_listener(
            create_nonblocking_listener(addr)?,
            monitor,
        ))
    }

    /// Create a TCP broker, with a listener that needs to already be bound to an address.
    pub fn with_listener(listener: TcpListener, monitor: MT) -> Self {
        Self {
            listener: Some(listener),
            monitor,
            client_stats_manager: ClientStatsManager::default(),
            phantom: PhantomData,
            exit_cleanly_after: None,
        }
    }

    /// Exit the broker process cleanly after at least `n` clients attached and all of them disconnected again
    pub fn set_exit_cleanly_after(&mut self, n_clients: NonZeroUsize) {
        self.exit_cleanly_after = Some(n_clients);
    }

    /// Run in the broker until all clients exit
    pub fn broker_loop(&mut self) -> Result<(), Error> {
        self.broker_loop_until(|| false)
    }

    /// Like [`Self::broker_loop`], but also stops after draining messages sent before
    /// `all_clients_exited` returned `true` (bounded by [`TCP_SHUTDOWN_DRAIN_TIMEOUT`]).
    fn broker_loop_until(&mut self, all_clients_exited: impl FnMut() -> bool) -> Result<(), Error> {
        self.broker_loop_until_with_drain_timeout(all_clients_exited, TCP_SHUTDOWN_DRAIN_TIMEOUT)
    }

    #[tokio::main(flavor = "current_thread")]
    #[expect(clippy::too_many_lines)]
    async fn broker_loop_until_with_drain_timeout(
        &mut self,
        mut all_clients_exited: impl FnMut() -> bool,
        drain_timeout: Duration,
    ) -> Result<(), Error> {
        #[cfg(unix)]
        let _signal_guards = {
            TCP_BROKER_SHUTDOWN.store(false, Ordering::Release);
            let handler = tcp_broker_shutdown_handler as *const () as libc::sighandler_t;
            // SAFETY: The handler only sets an `AtomicBool`.
            unsafe {
                [
                    SignalGuard::new(Signal::SigInterrupt, handler)?,
                    SignalGuard::new(Signal::SigTerm, handler)?,
                ]
            }
        };

        let (tx_bc, rx) = broadcast::channel(65536);
        let (tx, mut rx_mpsc) = mpsc::channel(65536);

        let exit_cleanly_after = self.exit_cleanly_after;

        let listener = self
            .listener
            .take()
            .ok_or_else(|| Error::illegal_state("Listener has already been used / was none"))?;
        let listener = tokio::net::TcpListener::from_std(listener)?;

        let readers: Arc<tokio::sync::Mutex<JoinSet<()>>> =
            Arc::new(tokio::sync::Mutex::new(JoinSet::new()));
        let readers_inner = Arc::clone(&readers);

        let tokio_broker = spawn(async move {
            struct BrokerClient {
                rx: Arc<tokio::sync::Mutex<broadcast::Receiver<Vec<u8>>>>,
                send: JoinHandle<()>,
            }

            let mut clients: Vec<BrokerClient> = vec![];

            loop {
                let mut reached_max = false;
                if let Some(max_clients) = exit_cleanly_after
                    && max_clients.get() <= clients.len()
                {
                    // we waited for all the clients we wanted to see attached. Now wait for them to close their tcp connections.
                    reached_max = true;
                }

                // Asynchronously wait for an inbound socket.
                let (socket, _) = match listener.accept().await {
                    Ok(accepted) => accepted,
                    Err(e) => {
                        log::error!("Error accepting tcp connection: {e:?}");
                        continue;
                    }
                };
                let (mut read, mut write) = tokio::io::split(socket);

                // Protocol: the new client communicate its old ClientId or -1 if new
                let mut this_client_id = [0; 4];
                if let Err(err) = read.read_exact(&mut this_client_id).await {
                    // The peer disconnected before sending its client id - ignore and
                    // keep accepting other connections instead of tearing down the broker.
                    log::info!("Client disconnected before sending its client id: {err}");
                    continue;
                }
                let this_client_id = ClientId(u32::from_le_bytes(this_client_id));

                let (this_client_id, is_old) = if this_client_id == UNDEFINED_CLIENT_ID {
                    if reached_max {
                        (UNDEFINED_CLIENT_ID, false) // Dumb id
                    } else {
                        // ClientIds for this broker start at 0.
                        match u32::try_from(clients.len()) {
                            Ok(id) if ClientId(id) != UNDEFINED_CLIENT_ID => (ClientId(id), false),
                            _ => {
                                log::error!(
                                    "Rejecting TCP client: ClientId space exhausted ({} clients)",
                                    clients.len()
                                );
                                continue;
                            }
                        }
                    }
                } else if (this_client_id.0 as usize) >= clients.len() {
                    log::warn!("Rejecting unknown returning TCP client id {this_client_id:?}");
                    if let Err(err) = write.write_all(&UNDEFINED_CLIENT_ID.0.to_le_bytes()).await {
                        log::warn!("Failed to reject unknown TCP client {this_client_id:?}: {err}");
                    }
                    continue;
                } else {
                    (this_client_id, true)
                };

                let this_client_id_bytes = this_client_id.0.to_le_bytes();

                // Protocol: Send the client id for this node;
                if let Err(e) = write.write_all(&this_client_id_bytes).await {
                    log::error!("Error sending client id back to client: {e:?}");
                    continue;
                }

                if !is_old && reached_max {
                    continue;
                }

                let tx_inner = tx.clone();

                let handle = async move {
                    // In a loop, read data from the socket and write the data back.
                    loop {
                        let mut len_buf = [0; 4];

                        if read.read_exact(&mut len_buf).await.is_err() {
                            // The socket is closed, the client is restarting
                            log::info!("Socket closed, client restarting");
                            return;
                        }

                        let raw_len = u32::from_le_bytes(len_buf);
                        if raw_len == TCP_CLIENT_EXIT_LEN {
                            let mut buf = vec![0; 4];
                            match read.read_exact(&mut buf).await {
                                Ok(_) => {
                                    if let Err(err) = tx_inner.send(buf).await {
                                        log::warn!(
                                            "Failed to forward TCP client exit frame: {err}"
                                        );
                                    }
                                }
                                Err(err) => {
                                    log::warn!("Failed to read TCP client exit frame: {err}");
                                }
                            }
                            return;
                        }
                        // we forward the sender id as well, so we add 4 bytes to the message length
                        let Some(len) = raw_len.checked_add(4) else {
                            log::error!("TCP message length overflow");
                            return;
                        };
                        log::debug!("TCP Manager - len = {len:?}");

                        if len > TCP_MAX_MSG_LEN {
                            log::error!(
                                "Refusing to allocate {len} bytes for an incoming tcp message (max {TCP_MAX_MSG_LEN})"
                            );
                            return;
                        }

                        let mut buf = vec![0; len as usize];

                        if read
                            .read_exact(&mut buf)
                            .await
                            // .expect("Failed to read data from socket"); // TODO verify if we have to handle this error
                            .is_err()
                        {
                            // The socket is closed, the client is restarting
                            log::info!("Socket closed, client restarting");
                            return;
                        }

                        log::debug!("TCP Manager - len: {len:?} - {buf:?}");
                        if tx_inner.send(buf).await.is_err() {
                            return;
                        }
                    }
                };

                let client_idx = this_client_id.0 as usize;

                // Stop the old sender on reconnect, so it cannot consume broadcasts intended for the
                // restarted client. The old receiver ends once it read all events of the old client.
                let rx_inner = if is_old {
                    let client = &mut clients[client_idx];
                    client.send.abort();
                    if let Err(err) = (&mut client.send).await
                        && !err.is_cancelled()
                    {
                        log::warn!("TCP client {this_client_id:?} send task failed: {err}");
                    }
                    Arc::clone(&client.rx)
                } else {
                    Arc::new(tokio::sync::Mutex::new(rx.resubscribe()))
                };

                {
                    let mut readers = readers_inner.lock().await;
                    while let Some(res) = readers.try_join_next() {
                        if let Err(err) = res
                            && !err.is_cancelled()
                        {
                            log::warn!("TCP client read task failed: {err}");
                        }
                    }
                    readers.spawn(handle);
                }
                let send_handle = spawn({
                    let rx_inner = Arc::clone(&rx_inner);
                    async move {
                        // In a loop, read data from the socket and write the data back.
                        loop {
                            let buf: Vec<u8> = match rx_inner.lock().await.recv().await {
                                Ok(buf) => buf,
                                Err(RecvError::Lagged(num)) => {
                                    log::error!("Receiver lagged, skipping {num} messages");
                                    continue;
                                }
                                Err(RecvError::Closed) => return,
                            };

                            log::debug!("TCP Manager - {buf:?}");

                            if buf.len() <= 4 {
                                log::warn!(
                                    "We got no contents (or only the length) in a broadcast"
                                );
                                continue;
                            }

                            if buf[..4] == this_client_id_bytes {
                                log::debug!(
                                    "TCP Manager - Not forwarding message from this very client ({this_client_id:?})."
                                );
                                continue;
                            }
                            log::info!(
                                "TCP Manager - Forwarding message from {this_client_id:?} (buf starts with {:?})",
                                &buf[..4]
                            );

                            // subtract 4 since the client_id isn't part of the actual message.
                            let Ok(len) = u32::try_from(buf.len() - 4) else {
                                log::error!("TCP broadcast payload length overflow");
                                continue;
                            };
                            let len_buf: [u8; 4] = len.to_le_bytes();

                            // Write message length
                            if write.write_all(&len_buf).await.is_err() {
                                // The socket is closed, the client is restarting
                                log::info!("Socket closed, client restarting");
                                return;
                            }
                            // Write the rest
                            if write.write_all(&buf).await.is_err() {
                                // The socket is closed, the client is restarting
                                log::info!("Socket closed, client restarting");
                                return;
                            }
                        }
                    }
                });
                if is_old {
                    clients[client_idx].send = send_handle;
                } else {
                    clients.push(BrokerClient {
                        rx: rx_inner,
                        send: send_handle,
                    });
                }
            }
        });

        let mut exited_clients = HashSet::new();
        let mut drain_deadline: Option<tokio::time::Instant> = None;
        loop {
            #[cfg(unix)]
            if TCP_BROKER_SHUTDOWN.load(Ordering::Acquire) {
                tokio_broker.abort();
                break;
            }

            let wait = match drain_deadline {
                Some(deadline) => {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        log::warn!(
                            "TCP Manager - Timed out draining client connections; aborting remaining readers."
                        );
                        break;
                    }
                    remaining.min(Duration::from_millis(50))
                }
                None => Duration::from_millis(50),
            };

            let buf = match tokio::time::timeout(wait, rx_mpsc.recv()).await {
                Ok(Some(buf)) => buf,
                Ok(None) => break,
                Err(_elapsed) if drain_deadline.is_some() => continue,
                Err(_elapsed) => {
                    if tokio_broker.is_finished() {
                        tokio_broker.await.map_err(|err| {
                            Error::unknown(format!("TCP broker task failed: {err}"))
                        })?;
                        break;
                    }
                    if all_clients_exited() {
                        // `rx_mpsc` closes once the connections are drained, or we abort on expiry.
                        drain_deadline = Some(tokio::time::Instant::now() + drain_timeout);
                        tokio_broker.abort();
                    }
                    continue;
                }
            };

            // read client ID.
            let mut client_id_buf = [0_u8; 4];
            client_id_buf.copy_from_slice(&buf[..4]);

            let client_id = ClientId(u32::from_le_bytes(client_id_buf));

            if buf.len() == 4 {
                exited_clients.insert(client_id);
                if let Some(max_clients) = exit_cleanly_after
                    && exited_clients.len() >= max_clients.get()
                {
                    tokio_broker.abort();
                    break;
                }
                continue;
            }

            // cut off the ID.
            let event_bytes = &buf[4..];

            #[cfg(feature = "tcp_compression")]
            let event_bytes = &GzipCompressor::new().decompress(event_bytes)?;

            let event: EventWithStats<I> = postcard::from_bytes(event_bytes)?;
            match Self::handle_in_broker(
                &mut self.monitor,
                &mut self.client_stats_manager,
                client_id,
                event,
            )? {
                BrokerEventResult::Forward => {
                    if let Err(err) = tx_bc.send(buf) {
                        log::debug!("No active TCP receivers for broadcast event: {err}");
                    }
                }
                BrokerEventResult::Handled => (),
            }

            if drain_deadline.is_none() && tokio_broker.is_finished() {
                tokio_broker
                    .await
                    .map_err(|err| Error::unknown(format!("TCP broker task failed: {err}")))?;
                break;
            }
        }
        {
            let mut readers = readers.lock().await;
            readers.abort_all();
            while let Some(res) = readers.join_next().await {
                if let Err(err) = res
                    && !err.is_cancelled()
                {
                    log::warn!("TCP client read task failed: {err}");
                }
            }
        }
        log::info!("TCP Manager - The last client quit. Exiting.");

        Err(Error::shutting_down())
    }

    /// Handle arriving events in the broker
    fn handle_in_broker(
        monitor: &mut MT,
        client_stats_manager: &mut ClientStatsManager,
        client_id: ClientId,
        event: EventWithStats<I>,
    ) -> Result<BrokerEventResult, Error> {
        let (event, stats) = event.into_parts();

        client_stats_manager.client_stats_insert(client_id)?;
        client_stats_manager.update_client_stats_for(client_id, |client_stat| {
            client_stat.update_executions(stats.executions, stats.time);
        })?;

        match event {
            Event::NewTestcase {
                corpus_size,
                forward_id,
                ..
            } => {
                let id = if let Some(id) = forward_id {
                    id
                } else {
                    client_id
                };
                client_stats_manager.client_stats_insert(id)?;
                client_stats_manager.update_client_stats_for(id, |client| {
                    client.update_corpus_size(corpus_size as u64);
                })?;
                monitor.display(client_stats_manager, event.name(), id)?;
                Ok(BrokerEventResult::Forward)
            }
            Event::Heartbeat => Ok(BrokerEventResult::Handled),
            Event::UpdateUserStats {
                ref name,
                ref value,
                phantom: _,
            } => {
                client_stats_manager.client_stats_insert(client_id)?;
                client_stats_manager.update_client_stats_for(client_id, |client| {
                    client.update_user_stats(name.clone(), value.clone());
                })?;
                client_stats_manager.aggregate(name);
                monitor.display(client_stats_manager, event.name(), client_id)?;
                Ok(BrokerEventResult::Handled)
            }
            #[cfg(feature = "introspection")]
            Event::UpdatePerfMonitor {
                ref introspection_stats,
                phantom: _,
            } => {
                // TODO: The monitor buffer should be added on client add.

                // Get the client for the staterestorer ID
                client_stats_manager.client_stats_insert(client_id)?;
                client_stats_manager.update_client_stats_for(client_id, |client| {
                    // Update the performance monitor for this client
                    client.update_introspection_stats(introspection_stats);
                })?;

                // Display the monitor via `.display` only on core #1
                monitor.display(client_stats_manager, event.name(), client_id)?;

                // Correctly handled the event
                Ok(BrokerEventResult::Handled)
            }
            Event::Objective { objective_size, .. } => {
                client_stats_manager.client_stats_insert(client_id)?;
                client_stats_manager.update_client_stats_for(client_id, |client_stat| {
                    client_stat.update_objective_size(objective_size as u64);
                })?;
                monitor.display(client_stats_manager, event.name(), client_id)?;
                Ok(BrokerEventResult::Handled)
            }
            Event::Log {
                severity_level,
                message,
                phantom: _,
            } => {
                // TODO rely on Monitor
                log::log!(severity_level.into(), "{message}");
                Ok(BrokerEventResult::Handled)
            }
            Event::UpdateUserStatsMap {
                ref stats,
                phantom: _,
            } => {
                client_stats_manager.client_stats_insert(client_id)?;
                // Collect keys to avoid borrowing stats while updating (if we needed to, but here we clone keys anyway)
                let keys: Vec<_> = stats.keys().cloned().collect();

                client_stats_manager.update_client_stats_for(client_id, |client| {
                    for (name, value) in stats {
                        client.update_user_stats(name.clone(), value.clone());
                    }
                })?;
                for name in keys {
                    client_stats_manager.aggregate(&name);
                }
                monitor.display(client_stats_manager, event.name(), client_id)?;
                Ok(BrokerEventResult::Handled)
            }
            Event::Stop => Ok(BrokerEventResult::Forward),
            //_ => Ok(BrokerEventResult::Forward),
        }
    }
}

/// An `EventManager` that forwards all events to other attached via tcp.
pub struct TcpEventManager<EMH, I, S> {
    /// We send message every `throttle` second
    throttle: Option<Duration>,
    /// When we sent the last message
    last_sent: Duration,
    hooks: EMH,
    /// The TCP stream for inter process communication
    tcp: TcpStream,
    /// Our `CientId`
    client_id: ClientId,
    #[cfg(feature = "tcp_compression")]
    compressor: GzipCompressor,
    /// The configuration defines this specific fuzzer.
    /// A node will not re-use the observer values sent over TCP
    /// from nodes with other configurations.
    configuration: EventConfig,
    /// Tracks whether this client already sent its clean-exit frame to the broker.
    exited: bool,
    phantom: PhantomData<(I, S)>,
}

impl TcpEventManager<(), (), ()> {
    /// Create a builder for [`TcpEventManager`].
    #[must_use]
    pub fn builder() -> TcpEventManagerBuilder {
        TcpEventManagerBuilder::new()
    }
}

/// Builder for [`TcpEventManager`].
///
/// Call [`Self::build_on_port`] / [`Self::build_from_client`] directly, or pass the builder to
/// [`crate::events::Launcher::launch`] (optionally wrapped via [`Self::restarting`]).
#[derive(Debug, Copy, Clone)]
pub struct TcpEventManagerBuilder<EMH = (), MT = NopMonitor> {
    throttle: Option<Duration>,
    hooks: EMH,
    configuration: EventConfig,
    monitor: Option<MT>,
    broker_port: u16,
    spawn_broker: bool,
    exit_cleanly_after: Option<NonZeroUsize>,
}

impl Default for TcpEventManagerBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl TcpEventManagerBuilder {
    /// Create a new [`TcpEventManagerBuilder`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            throttle: None,
            hooks: (),
            configuration: EventConfig::AlwaysUnique,
            monitor: None,
            broker_port: DEFAULT_BROKER_PORT,
            spawn_broker: true,
            exit_cleanly_after: None,
        }
    }
}

impl<EMH, MT> TcpEventManagerBuilder<EMH, MT> {
    /// Attach event manager hooks to each built client.
    #[must_use]
    pub fn hooks<NewEMH>(self, hooks: NewEMH) -> TcpEventManagerBuilder<NewEMH, MT> {
        TcpEventManagerBuilder {
            throttle: self.throttle,
            hooks,
            configuration: self.configuration,
            monitor: self.monitor,
            broker_port: self.broker_port,
            spawn_broker: self.spawn_broker,
            exit_cleanly_after: self.exit_cleanly_after,
        }
    }

    /// Set the monitor used when this builder spawns a broker.
    #[must_use]
    pub fn monitor<NewMT>(self, monitor: NewMT) -> TcpEventManagerBuilder<EMH, NewMT> {
        TcpEventManagerBuilder {
            throttle: self.throttle,
            hooks: self.hooks,
            configuration: self.configuration,
            monitor: Some(monitor),
            broker_port: self.broker_port,
            spawn_broker: self.spawn_broker,
            exit_cleanly_after: self.exit_cleanly_after,
        }
    }

    /// Set the fuzzer configuration tag used to match compatible nodes.
    #[must_use]
    pub const fn configuration(mut self, configuration: EventConfig) -> Self {
        self.configuration = configuration;
        self
    }

    /// Set the TCP port on which the broker listens.
    #[must_use]
    pub const fn broker_port(mut self, broker_port: u16) -> Self {
        self.broker_port = broker_port;
        self
    }

    /// Set whether this builder spawns a broker when launched.
    ///
    /// When `true` and launched via [`RestartingMgr::launch`], this tries to bind `broker_port`
    /// and run the broker; if the port is already in use ([`io::ErrorKind::AddrInUse`]), it falls
    /// back to launching as a client connected to the existing broker. When `false`, it always
    /// launches as a client. To fail instead of falling back when the port is busy, construct and
    /// run [`TcpEventBroker`] directly (or call [`LaunchableEventManager::run_broker`]).
    #[must_use]
    pub const fn spawn_broker(mut self, spawn_broker: bool) -> Self {
        self.spawn_broker = spawn_broker;
        self
    }

    /// Set an optional client count after which a standalone broker exits cleanly.
    #[must_use]
    pub const fn exit_cleanly_after(mut self, count: Option<NonZeroUsize>) -> Self {
        self.exit_cleanly_after = count;
        self
    }

    /// Set the minimum interval between outgoing events.
    #[must_use]
    pub const fn throttle(mut self, throttle: Duration) -> Self {
        self.throttle = Some(throttle);
        self
    }

    /// Wrap this builder in a [`RestartingMgr`] backed by a fresh [`StdShMemProvider`].
    pub fn restarting(self) -> Result<RestartingMgr<Self, StdShMemProvider>, Error> {
        Ok(self.restarting_with(StdShMemProvider::new()?))
    }

    /// Wrap this builder in a [`RestartingMgr`] using `shmem_provider` for state snapshots.
    #[must_use]
    pub fn restarting_with<SP>(self, shmem_provider: SP) -> RestartingMgr<Self, SP> {
        RestartingMgr::builder()
            .inner(self)
            .shmem_provider(shmem_provider)
            .build()
    }

    /// Create a manager connected to `addr` with the given `client_id`, using this builder's
    /// hooks, configuration, and throttle.
    pub fn build_from_client<A: ToSocketAddrs, I, S>(
        self,
        addr: &A,
        client_id: ClientId,
    ) -> Result<TcpEventManager<EMH, I, S>, Error> {
        let mut tcp = connect_with_retry(addr)?;

        let map_disconnect = |e: io::Error| {
            if is_tcp_disconnect(&e) {
                Error::shutting_down()
            } else {
                Error::from(e)
            }
        };
        let mut our_client_id_buf = client_id.0.to_le_bytes();
        tcp.write_all(&our_client_id_buf).map_err(map_disconnect)?;
        tcp.read_exact(&mut our_client_id_buf)
            .map_err(map_disconnect)?;
        let client_id = ClientId(u32::from_le_bytes(our_client_id_buf));

        if client_id == UNDEFINED_CLIENT_ID {
            return Err(Error::shutting_down());
        }

        let mgr = TcpEventManager {
            throttle: self.throttle,
            last_sent: Duration::from_secs(0),
            hooks: self.hooks,
            tcp,
            client_id,
            #[cfg(feature = "tcp_compression")]
            compressor: GzipCompressor::new(),
            configuration: self.configuration,
            exited: false,
            phantom: PhantomData,
        };

        Ok(mgr)
    }

    /// Create a TCP event manager connected to localhost on the configured `broker_port`.
    pub fn build_on_port<I, S>(
        self,
        client_id: ClientId,
    ) -> Result<TcpEventManager<EMH, I, S>, Error> {
        let port = self.broker_port;
        self.build_from_client(&(IP_LOCALHOST, port), client_id)
    }

    /// Create a TCP event manager reading its previous `ClientId` from `env_name`.
    pub fn build_existing_client_from_env<A: ToSocketAddrs, I, S>(
        self,
        addr: &A,
        env_name: &str,
    ) -> Result<TcpEventManager<EMH, I, S>, Error> {
        let this_id = ClientId(str::parse::<u32>(&env::var(env_name)?)?);
        self.build_from_client(addr, this_id)
    }
}

impl<EMH, I, S> core::fmt::Debug for TcpEventManager<EMH, I, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut debug_struct = f.debug_struct("TcpEventManager");
        let debug = debug_struct.field("tcp", &self.tcp);
        //.field("custom_buf_handlers", &self.custom_buf_handlers)
        #[cfg(feature = "tcp_compression")]
        let debug = debug.field("compressor", &self.compressor);
        debug
            .field("configuration", &self.configuration)
            .field("phantom", &self.phantom)
            .finish_non_exhaustive()
    }
}

impl<EMH, I, S> Drop for TcpEventManager<EMH, I, S> {
    fn drop(&mut self) {
        self.await_restart_safe();
    }
}

impl<EMH, I, S> TcpEventManager<EMH, I, S>
where
    EMH: EventManagerHooksTuple<I, S>,
    S: HasExecutions + HasMetadata + HasImported + Stoppable,
{
    /// Write the client id for a client `EventManager` to env vars
    ///
    /// # Safety
    /// Writes to env variables and may only be done single-threaded.
    pub unsafe fn to_env(&self, env_name: &str) {
        unsafe {
            env::set_var(env_name, format!("{}", self.client_id.0));
        }
    }
}

impl<EMH, I, S> Restorable for TcpEventManager<EMH, I, S> {
    type RestartState = ClientId;

    fn restart_state(&mut self) -> Result<Self::RestartState, Error> {
        Ok(self.client_id)
    }

    fn initial_oom_restart_state(&mut self) -> Result<Option<Self::RestartState>, Error> {
        // `ClientId` is immutable for the lifetime of the client, so seed it once at startup
        // without re-serializing on every `fire()`.
        Ok(Some(self.client_id))
    }
}

impl<EMH, I, S> TcpEventManager<EMH, I, S> {
    /// Send information that this client is exiting.
    /// The other side may free up all allocated memory.
    /// We are no longer allowed to send anything afterwards.
    pub fn send_exiting(&mut self) -> Result<(), Error> {
        if self.exited {
            return Ok(());
        }
        self.exited = true;
        self.tcp.write_all(&TCP_CLIENT_EXIT_LEN.to_le_bytes())?;
        self.tcp.write_all(&self.client_id.0.to_le_bytes())?;
        self.tcp.flush()?;
        Ok(())
    }

    /// Probes the socket for the next 4-byte little-endian frame length without leaving the
    /// socket in non-blocking mode or losing a partially delivered header.
    fn try_read_frame_len(&mut self) -> Result<Option<u32>, Error> {
        let mut len_buf = [0_u8; 4];
        self.tcp.set_nonblocking(true)?;
        let first = loop {
            match self.tcp.read(&mut len_buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                res => break res,
            }
        };
        let restore = self.tcp.set_nonblocking(false);
        let log_restore_err = |res: io::Result<()>| {
            if let Err(restore_err) = res {
                log::warn!("Failed to restore TCP blocking mode: {restore_err}");
            }
        };
        match first {
            Ok(0) => {
                log_restore_err(restore);
                Err(Error::shutting_down())
            }
            Ok(n) => {
                restore?;
                if n < len_buf.len() {
                    self.tcp.read_exact(&mut len_buf[n..]).map_err(|e| {
                        if is_tcp_disconnect(&e) {
                            Error::shutting_down()
                        } else {
                            Error::from(e)
                        }
                    })?;
                }
                Ok(Some(u32::from_le_bytes(len_buf)))
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                restore?;
                Ok(None)
            }
            Err(e) if is_tcp_disconnect(&e) => {
                log_restore_err(restore);
                Err(Error::shutting_down())
            }
            Err(e) => {
                log_restore_err(restore);
                Err(Error::from(e))
            }
        }
    }
}

impl<EMH, I, S> EventFirer<I, S> for TcpEventManager<EMH, I, S>
where
    EMH: EventManagerHooksTuple<I, S>,
    I: Serialize,
{
    fn should_send(&self) -> bool {
        if let Some(throttle) = self.throttle {
            libafl_bolts::current_time()
                .checked_sub(self.last_sent)
                .unwrap_or(throttle)
                >= throttle
        } else {
            true
        }
    }

    fn fire(&mut self, _state: &mut S, event: EventWithStats<I>) -> Result<(), Error> {
        let serialized = postcard::to_allocvec(&event)?;

        #[cfg(feature = "tcp_compression")]
        let serialized = self.compressor.compress(&serialized);

        let map_disconnect = |e: io::Error| {
            if is_tcp_disconnect(&e) {
                Error::shutting_down()
            } else {
                Error::from(e)
            }
        };
        let size = u32::try_from(serialized.len())?;
        self.tcp
            .write_all(&size.to_le_bytes())
            .map_err(map_disconnect)?;
        self.tcp
            .write_all(&self.client_id.0.to_le_bytes())
            .map_err(map_disconnect)?;
        self.tcp.write_all(&serialized).map_err(map_disconnect)?;

        self.last_sent = libafl_bolts::current_time();
        Ok(())
    }

    fn configuration(&self) -> EventConfig {
        self.configuration
    }
}

impl<EMH, I, S> EventRestarter<S> for TcpEventManager<EMH, I, S>
where
    S: HasCurrentStageId,
{
    fn on_restart(&mut self, state: &mut S) -> Result<(), Error> {
        std_on_restart(self, state)
    }
}

impl<EMH, I, S> EventReceiver<I, S> for TcpEventManager<EMH, I, S>
where
    EMH: EventManagerHooksTuple<I, S>,
    S: HasExecutions
        + HasMetadata
        + HasImported
        + HasSolutions<I>
        + HasCurrentTestcase<I>
        + Stoppable,
    I: DeserializeOwned,
{
    fn try_receive(&mut self, state: &mut S) -> Result<Option<(EventWithStats<I>, bool)>, Error> {
        // TODO: Get around local event copy by moving handle_in_client
        let self_id = self.client_id;
        // read all pending messages
        while let Some(len) = self.try_read_frame_len()? {
            if len > TCP_MAX_MSG_LEN {
                return Err(Error::illegal_state(format!(
                    "TCP message length {len} exceeds maximum allowed {TCP_MAX_MSG_LEN}"
                )));
            }
            let total_len = 4_usize
                .checked_add(len as usize)
                .ok_or_else(|| Error::illegal_state("TCP message length overflow"))?;
            let mut buf = vec![0_u8; total_len];
            self.tcp.read_exact(&mut buf).map_err(|e| {
                if is_tcp_disconnect(&e) {
                    Error::shutting_down()
                } else {
                    Error::from(e)
                }
            })?;

            let mut client_id_buf = [0_u8; 4];
            client_id_buf.copy_from_slice(&buf[..4]);

            let other_client_id = ClientId(u32::from_le_bytes(client_id_buf));

            assert_ne!(
                self_id, other_client_id,
                "Own ID should never have been sent by the broker"
            );

            let buf = &buf[4..];
            #[cfg(feature = "tcp_compression")]
            let buf = &self.compressor.decompress(buf)?;

            // make decompressed vec and slice compatible
            let event: EventWithStats<I> = postcard::from_bytes(buf)?;

            if !self.hooks.pre_receive_all(state, other_client_id, &event)? {
                continue;
            }
            match event.event() {
                Event::NewTestcase {
                    client_config,
                    observers_buf,
                    forward_id,
                    ..
                } => {
                    log::info!(
                        "Received new Testcase from {other_client_id:?} ({client_config:?}, forward {forward_id:?})"
                    );
                    if client_config.match_with(&self.configuration) && observers_buf.is_some() {
                        return Ok(Some((event, true)));
                    }
                    return Ok(Some((event, false)));
                }
                Event::Objective { .. } => {
                    log::info!("Received new Objective");
                    return Ok(Some((event, false)));
                }
                Event::Stop => {
                    state.request_stop();
                }
                _ => {
                    return Err(Error::unknown(format!(
                        "Received illegal message that message should not have arrived: {:?}.",
                        event.event().name()
                    )));
                }
            }
        }
        Ok(None)
    }

    fn on_interesting(&mut self, _state: &mut S, _event: EventWithStats<I>) -> Result<(), Error> {
        Ok(())
    }
}

impl<EMH, I, S> AwaitRestartSafe for TcpEventManager<EMH, I, S> {
    fn await_restart_safe(&mut self) {
        // TCP connections do not rely on shared-memory pages that must stay mapped until mapped by a broker.
    }
}

impl<EMH, I, S> SendExiting for TcpEventManager<EMH, I, S> {
    fn send_exiting(&mut self) -> Result<(), Error> {
        Self::send_exiting(self)
    }

    fn on_shutdown(&mut self) -> Result<(), Error> {
        self.send_exiting()
    }
}

impl<EMH, I, S> ProgressReporter<S> for TcpEventManager<EMH, I, S>
where
    EMH: EventManagerHooksTuple<I, S>,
    I: Serialize,
    S: HasExecutions + HasMetadata + HasLastReportTime + MaybeHasClientPerfMonitor,
{
    fn maybe_report_progress(
        &mut self,
        state: &mut S,
        monitor_timeout: Duration,
    ) -> Result<(), Error> {
        std_maybe_report_progress(self, state, monitor_timeout)
    }

    fn report_progress(&mut self, state: &mut S) -> Result<(), Error> {
        std_report_progress(self, state)
    }
}

impl<EMH, I, S> HasEventManagerId for TcpEventManager<EMH, I, S> {
    /// Gets the id assigned to this staterestorer.
    fn mgr_id(&self) -> EventManagerId {
        EventManagerId(self.client_id.0 as usize)
    }
}

fn connect_with_retry<A: ToSocketAddrs>(addr: &A) -> Result<TcpStream, io::Error> {
    let mut attempts = 0_usize;
    loop {
        match TcpStream::connect(addr) {
            Ok(stream) => return Ok(stream),
            Err(err)
                if err.kind() == io::ErrorKind::ConnectionRefused
                    && attempts < TCP_CONNECT_MAX_RETRIES =>
            {
                attempts += 1;
                thread::sleep(TCP_CONNECT_RETRY_DELAY);
            }
            Err(err) => return Err(err),
        }
    }
}

/// A [`TcpEventManager`] wrapped in [`RestartingEventManager`] for crash and timeout recovery.
pub type TcpRestartingEventManager<EMH, I, S, SP> =
    RestartingEventManager<TcpEventManager<EMH, I, S>, SP>;

impl<EMH, I, MT, S> LaunchableEventManager<I, S> for TcpEventManagerBuilder<EMH, MT>
where
    EMH: EventManagerHooksTuple<I, S>,
    I: Input,
    MT: Monitor,
{
    type Manager = TcpEventManager<EMH, I, S>;

    fn validate(&self) -> Result<(), Error> {
        if self.spawn_broker && self.monitor.is_none() {
            return Err(Error::illegal_argument(
                "Monitor must be provided when spawning a TCP broker",
            ));
        }
        Ok(())
    }

    fn spawns_broker(&self) -> bool {
        self.spawn_broker
    }

    fn build_client(
        self,
        _client: &ClientDescription,
        _spawn_mode: SpawnMode,
    ) -> Result<(Option<S>, Self::Manager), Error> {
        Ok((None, self.build_on_port(UNDEFINED_CLIENT_ID)?))
    }

    fn run_broker(
        self,
        expected_clients: NonZeroUsize,
        all_clients_exited: &mut dyn FnMut() -> bool,
    ) -> Result<(), Error> {
        let monitor = self.monitor.ok_or_else(|| {
            Error::illegal_argument("Monitor must be provided when spawning a TCP broker")
        })?;
        let mut broker = TcpEventBroker::<I, MT>::new((IP_LOCALHOST, self.broker_port), monitor)?;
        let exit_after = self.exit_cleanly_after.unwrap_or(expected_clients);
        broker.set_exit_cleanly_after(exit_after);
        broker.broker_loop_until(|| exit_after <= expected_clients && all_clients_exited())?;
        Err(Error::shutting_down())
    }
}

impl<EMH, I, MT, S> RestartableEventManager<I, S> for TcpEventManagerBuilder<EMH, MT>
where
    EMH: EventManagerHooksTuple<I, S>,
    I: Input,
    MT: Monitor,
{
    fn build_restarting_client(
        self,
        restart_state: Option<ClientId>,
    ) -> Result<Self::Manager, Error> {
        self.build_on_port(restart_state.unwrap_or(UNDEFINED_CLIENT_ID))
    }

    fn try_run_broker_or_client(self) -> Result<Option<Self>, Error> {
        if !self.spawn_broker {
            return Ok(Some(self));
        }
        match create_nonblocking_listener((IP_LOCALHOST, self.broker_port)) {
            Ok(listener) => {
                let monitor = self.monitor.ok_or_else(|| {
                    Error::illegal_argument("Monitor must be provided when spawning a TCP broker")
                })?;
                let mut broker = TcpEventBroker::<I, MT>::with_listener(listener, monitor);
                if let Some(count) = self.exit_cleanly_after {
                    broker.set_exit_cleanly_after(count);
                }
                log::info!(
                    "Doing broker things. Run this tool again to start fuzzing in a client."
                );
                broker.broker_loop()?;
                Ok(None)
            }
            Err(Error::OsError(err, ..)) if err.kind() == io::ErrorKind::AddrInUse => {
                log::info!(
                    "Broker port {} already bound; launching as client.",
                    self.broker_port
                );
                Ok(Some(self))
            }
            Err(err) => Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use core::{marker::PhantomData, time::Duration};
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        thread,
        time::Instant,
    };

    #[cfg(feature = "tcp_compression")]
    use libafl_bolts::compress::GzipCompressor;
    use libafl_bolts::{ClientId, rands::StdRand};

    use super::{
        TCP_MAX_MSG_LEN, TcpEventBroker, TcpEventManager, UNDEFINED_CLIENT_ID,
        create_nonblocking_listener,
    };
    use crate::{
        Error,
        corpus::InMemoryCorpus,
        events::{Event, EventConfig, EventReceiver, EventWithStats, ExecStats},
        feedbacks::ConstFeedback,
        inputs::BytesInput,
        monitors::SimpleMonitor,
        state::StdState,
    };

    type TestState =
        StdState<InMemoryCorpus<BytesInput>, BytesInput, StdRand, InMemoryCorpus<BytesInput>>;

    fn loopback_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    fn test_manager(tcp: TcpStream) -> TcpEventManager<(), BytesInput, TestState> {
        TcpEventManager {
            throttle: None,
            last_sent: Duration::ZERO,
            hooks: (),
            tcp,
            client_id: ClientId(1),
            #[cfg(feature = "tcp_compression")]
            compressor: GzipCompressor::new(),
            configuration: EventConfig::AlwaysUnique,
            exited: false,
            phantom: PhantomData,
        }
    }

    fn test_state() -> TestState {
        let rand = StdRand::with_seed(0);
        let corpus = InMemoryCorpus::<BytesInput>::new();
        let solutions = InMemoryCorpus::<BytesInput>::new();
        let mut feedback = ConstFeedback::new(false);
        let mut objective = ConstFeedback::new(false);
        StdState::new(rand, corpus, solutions, &mut feedback, &mut objective).unwrap()
    }

    /// Polls a non-blocking TCP probe until loopback data or EOF arrives, avoiding races where
    /// `write_all` / `drop` has not yet been delivered to the peer receive queue under CI load.
    fn poll_until_ready<T>(mut f: impl FnMut() -> Result<Option<T>, Error>) -> Result<T, Error> {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match f() {
                Ok(Some(val)) => return Ok(val),
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(1)),
                Ok(None) => panic!("timed out waiting for TCP loopback data or EOF"),
                Err(err) => return Err(err),
            }
        }
    }

    #[test]
    fn try_read_frame_len_handles_partial_header_wouldblock_and_eof() {
        let (client, mut server) = loopback_pair();
        let mut mgr = test_manager(client);

        assert!(mgr.try_read_frame_len().unwrap().is_none());

        let header = 42_u32.to_le_bytes();
        server.write_all(&header[..2]).unwrap();
        let sender = thread::spawn(move || {
            thread::sleep(Duration::from_millis(25));
            server.write_all(&header[2..]).unwrap();
            server
        });
        assert_eq!(poll_until_ready(|| mgr.try_read_frame_len()).unwrap(), 42);
        let server = sender.join().unwrap();

        drop(server);
        assert!(matches!(
            poll_until_ready(|| mgr.try_read_frame_len()),
            Err(Error::ShuttingDown)
        ));
    }

    /// An event from client 0, as sent over TCP.
    fn objective_frame() -> Vec<u8> {
        let event = EventWithStats::new(
            Event::Objective {
                input: Some(BytesInput::new(vec![1, 2, 3])),
                objective_size: 1,
            },
            ExecStats::new(Duration::ZERO, 1),
        );
        let payload = postcard::to_allocvec(&event).unwrap();
        #[cfg(feature = "tcp_compression")]
        let payload = GzipCompressor::new().compress(&payload);
        let len = u32::try_from(payload.len()).unwrap().to_le_bytes();
        [&len[..], &ClientId(0).0.to_le_bytes(), &payload].concat()
    }

    /// The broker handles all events of a client that is gone, whether it reconnected or not.
    #[test]
    #[serial_test::serial]
    fn broker_drains_closed_connections() {
        const COUNT: usize = 500;

        let mut displayed = 0;
        let monitor = SimpleMonitor::new(|msg| displayed += usize::from(msg.contains("Objective")));
        let listener = create_nonblocking_listener("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut broker = TcpEventBroker::<BytesInput, _>::with_listener(listener, monitor);

        let client = thread::spawn(move || {
            let mut id = UNDEFINED_CLIENT_ID.0.to_le_bytes();
            for _ in 0..2 {
                let mut stream = TcpStream::connect(addr).unwrap();
                stream.write_all(&id).unwrap();
                stream.read_exact(&mut id).unwrap();
                stream.write_all(&objective_frame().repeat(COUNT)).unwrap();
            }
        });
        let res = broker.broker_loop_until(|| client.is_finished());
        assert!(matches!(res, Err(Error::ShuttingDown)));
        drop(broker);
        assert_eq!(displayed, 2 * COUNT);
    }

    /// Shutdown finishes once the drain deadline expires even if a client socket stays open (for
    /// example, held by a forked grandchild or a stray connection).
    #[test]
    #[serial_test::serial]
    fn broker_shutdown_does_not_hang_on_open_connection() {
        use alloc::sync::Arc;
        use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::mpsc;

        let displayed = Arc::new(AtomicUsize::new(0));
        let displayed_in_monitor = Arc::clone(&displayed);
        let monitor = SimpleMonitor::new(move |msg| {
            if msg.contains("Objective") {
                displayed_in_monitor.fetch_add(1, Ordering::Relaxed);
            }
        });
        let listener = create_nonblocking_listener("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let exited = Arc::new(AtomicBool::new(false));
        let exited_for_broker = Arc::clone(&exited);
        let (done_tx, done_rx) = mpsc::channel();

        let broker_thread = thread::spawn(move || {
            let mut broker = TcpEventBroker::<BytesInput, _>::with_listener(listener, monitor);
            let res = broker.broker_loop_until_with_drain_timeout(
                || exited_for_broker.load(Ordering::Acquire),
                Duration::from_millis(200),
            );
            done_tx.send(res).unwrap();
        });

        let mut stream = TcpStream::connect(addr).unwrap();
        let mut id = UNDEFINED_CLIENT_ID.0.to_le_bytes();
        stream.write_all(&id).unwrap();
        stream.read_exact(&mut id).unwrap();
        stream.write_all(&objective_frame()).unwrap();
        exited.store(true, Ordering::Release);

        let res = done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("TCP broker hung waiting on an open client socket");
        assert!(matches!(res, Err(Error::ShuttingDown)));
        broker_thread.join().unwrap();
        assert_eq!(displayed.load(Ordering::Relaxed), 1);

        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0_u8; 1];
        assert_eq!(stream.read(&mut buf).unwrap(), 0);
    }

    #[test]
    fn try_receive_restores_blocking_rejects_oversized_and_handles_disconnect() {
        let (client, mut server) = loopback_pair();
        let mut mgr = test_manager(client);
        let mut state = test_state();

        server.write_all(&objective_frame()).unwrap();

        let (received, execute) = poll_until_ready(|| mgr.try_receive(&mut state)).unwrap();
        assert!(!execute);
        assert!(matches!(
            received.event(),
            Event::Objective {
                objective_size: 1,
                ..
            }
        ));

        // Verify `try_receive` restored blocking mode: a delayed byte must wait instead of
        // returning `WouldBlock`.
        let sender = thread::spawn(move || {
            thread::sleep(Duration::from_millis(15));
            server.write_all(b"X").unwrap();
            server
        });
        let mut byte = [0_u8; 1];
        mgr.tcp.read_exact(&mut byte).unwrap();
        assert_eq!(&byte, b"X");
        let mut server = sender.join().unwrap();

        server
            .write_all(&(TCP_MAX_MSG_LEN + 1).to_le_bytes())
            .unwrap();
        assert!(matches!(
            poll_until_ready(|| mgr.try_receive(&mut state)),
            Err(Error::IllegalState(..))
        ));

        drop(server);
        assert!(matches!(
            poll_until_ready(|| mgr.try_receive(&mut state)),
            Err(Error::ShuttingDown)
        ));
    }
}
