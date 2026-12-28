//! TCP listener and full-duplex broker-to-broker (B2B) networking for [`LlmpBrokerInner`].

use alloc::{string::String, sync::Arc, vec::Vec};
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::ControlFlow,
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
    time::Duration,
};
use std::{
    io,
    net::{Shutdown, TcpStream, ToSocketAddrs},
    sync::mpsc::{Receiver, Sender, TryRecvError, channel},
    thread,
    time::Instant,
};

use libafl_core::{ClientId, Error, format};
use shmem_providers::{ShMem, ShMemDescription, ShMemProvider};

use super::{LlmpBrokerInner, LlmpClientExitInfo, LlmpNewClientInfo, reserve_client_id};
use crate::{
    Backoff, BrokerId, ExpectedPage, FIRST_PAGE_SEQ, LLMP_CFG_INITIAL_MAP_SIZE,
    LLMP_CFG_MAX_PENDING_UNREAD_PAGES, LLMP_FLAG_FROM_B2B, LLMP_TAG_CLIENT_EXIT,
    LLMP_TAG_NEW_SHM_CLIENT, Listener, ListenerStream, LlmpPayloadSharedMapInfo, LlmpReceiver,
    LlmpSender, LlmpSharedMap, MIN_PAGE_SIZE, PageRetention, PageReuse, PublishMode,
    RetentionState, TcpRequest, TcpResponse,
    transport::{
        LLMP_TCP_MAX_HANDSHAKE_LEN, LLMP_TCP_MAX_MSG_LEN, ListenerTracker, RecvOutcome,
        SendOutcome, TcpRemoteNewMessageRef, TrackedStreamGuard, recv_stream_msg,
        recv_stream_msg_into, recv_stream_msg_into_interruptible, send_remote_msg_interruptible,
        send_stream_msg, send_stream_msg_with_limit, shrink_stream_buf, tcp_bind,
    },
};

/// Generous handshake timeout for loaded starts (e.g. allocating a 256 MiB map or serialized
/// `ServedShMem` RPCs); `LlmpBrokerInner::drop` interrupts active listener handshakes immediately
/// via `Shutdown::Both` rather than waiting for this timeout.
const LLMP_TCP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Periodic I/O timeout on B2B proxy sockets so shutdown/disconnect is observed promptly even when
/// `shutdown` on a duplicated handle does not unblock a concurrent blocking call (applied to RX on
/// all platforms and to TX outside Windows; see `b2b_thread_on`).
const B2B_IO_TIMEOUT: Duration = Duration::from_millis(500);

/// Maximum time a B2B RX thread waits for the broker to map its latest page (an announced initial
/// page or an unmapped EOP rollover page) before dropping `new_sender` on peer disconnect (aborted
/// immediately on broker shutdown).
const B2B_ATTACH_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

/// Derive a locally unique non-zero [`BrokerId`] (distinct from [`BrokerId::LOCAL`]) from a B2B
/// link's reserved local [`ClientId`].
fn local_b2b_broker_id(b2b_client_id: ClientId) -> Result<BrokerId, Error> {
    b2b_client_id
        .0
        .checked_add(1)
        .map(BrokerId)
        .ok_or_else(|| Error::illegal_state("Exhausted local B2B BrokerId space"))
}

fn local_hostname() -> String {
    #[cfg(any(unix, windows))]
    {
        hostname::get()
            .unwrap_or_else(|_| "<unknown>".into())
            .to_string_lossy()
            .into()
    }
    #[cfg(not(any(unix, windows)))]
    {
        "<unknown>".into()
    }
}

fn shutdown_stream_both(stream: &TcpStream) {
    if let Err(err) = stream.shutdown(Shutdown::Both) {
        // On macOS/BSD, `shutdown(SHUT_RDWR)` fails with `ENOTCONN` once the peer has already
        // half-closed (`CLOSE_WAIT`), leaving the write half open while cloned handles remain.
        // Fall back to `Shutdown::Write` so FIN is sent and any blocked TX wakes promptly.
        if err.kind() == io::ErrorKind::NotConnected {
            if let Err(write_err) = stream.shutdown(Shutdown::Write) {
                log::trace!("B2B stream write shutdown returned: {write_err}");
            }
        } else {
            log::trace!("B2B stream shutdown returned: {err}");
        }
    }
}

/// Ensures a B2B TX or RX thread marks the link disconnected and shuts down its socket on every
/// exit path (normal return, early init error, or panic unwind).
struct B2bDisconnectGuard<'a> {
    stream: TcpStream,
    peer_disconnected: &'a AtomicBool,
}

impl Drop for B2bDisconnectGuard<'_> {
    fn drop(&mut self) {
        self.peer_disconnected.store(true, Ordering::Release);
        shutdown_stream_both(&self.stream);
    }
}

/// Cancels both spawned B2B proxy threads unless the caller completes registration via
/// [`Self::finish`].
struct B2bAttachGuard {
    peer_disconnected: Arc<AtomicBool>,
    stream_guard: Arc<TrackedStreamGuard>,
    attach_tx: Option<Sender<()>>,
}

impl B2bAttachGuard {
    fn finish(mut self) {
        if let Some(tx) = self.attach_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for B2bAttachGuard {
    fn drop(&mut self) {
        if self.attach_tx.take().is_some() {
            self.peer_disconnected.store(true, Ordering::Release);
            self.stream_guard.shutdown_both();
        }
    }
}

/// Shared immutable parameters for a full-duplex B2B link.
#[derive(Copy, Clone)]
struct B2bLinkConfig {
    b2b_client_id: ClientId,
    remote_broker_id: BrokerId,
    broker_shmem_description: ShMemDescription,
    initial_map_size: usize,
}

/// Per-listener-thread state bundled so handshake helpers reuse scratch buffers without long
/// argument lists.
struct ListenerWorker<SHM, SP> {
    broker_hello: TcpResponse,
    broker_shmem_description: ShMemDescription,
    initial_map_size: usize,
    next_client_id: Arc<AtomicU32>,
    sender: LlmpSender<SHM, SP>,
    tracker: Arc<ListenerTracker>,
    send_buf: Vec<u8>,
    recv_buf: Vec<u8>,
}

impl<SHM, SP> ListenerWorker<SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    fn exchange_hello(&mut self, stream: &mut TcpStream) -> Option<TcpRequest> {
        // Send initial information without waiting for a request so new clients can map the
        // broker page right away.
        if let Err(e) = send_stream_msg_with_limit(
            stream,
            &self.broker_hello,
            &mut self.send_buf,
            LLMP_TCP_MAX_HANDSHAKE_LEN,
        ) {
            log::error!("Error sending initial hello: {e:?}");
            return None;
        }
        if let Err(e) = recv_stream_msg_into(stream, &mut self.recv_buf, LLMP_TCP_MAX_HANDSHAKE_LEN)
        {
            log::error!("Error receiving from tcp: {e:?}");
            return None;
        }
        match postcard::from_bytes(&self.recv_buf) {
            Ok(req) => Some(req),
            Err(e) => {
                log::error!("Could not deserialize tcp message: {e:?}");
                None
            }
        }
    }

    fn handle_request(
        &mut self,
        mut stream: TcpStream,
        stream_guard: TrackedStreamGuard,
        request: &TcpRequest,
    ) {
        match request {
            TcpRequest::ClientQuit { client_id } => {
                if let Err(e) = LlmpBrokerInner::announce_client_exit(&mut self.sender, client_id.0)
                {
                    log::info!("Error announcing client exit: {e:?}");
                }
            }
            TcpRequest::LocalClientHello { shmem_description } => {
                let assigned_id = reserve_client_id(&self.next_client_id);
                if let Err(e) = LlmpBrokerInner::announce_new_client(
                    &mut self.sender,
                    assigned_id,
                    shmem_description,
                ) {
                    log::info!("Error forwarding client on map: {e:?}");
                    return;
                }
                if let Err(e) = send_stream_msg_with_limit(
                    &mut stream,
                    &TcpResponse::LocalClientAccepted {
                        client_id: assigned_id,
                    },
                    &mut self.send_buf,
                    LLMP_TCP_MAX_HANDSHAKE_LEN,
                ) {
                    log::info!("An error occurred sending via tcp {e}");
                }
            }
            TcpRequest::RemoteBrokerHello { hostname } => {
                log::info!("B2B new client: {hostname}");
                let assigned_id = reserve_client_id(&self.next_client_id);
                let broker_id = match local_b2b_broker_id(assigned_id) {
                    Ok(id) => id,
                    Err(err) => {
                        log::warn!("B2B: Error allocating broker ID for {hostname}: {err}");
                        return;
                    }
                };

                if let Err(err) = send_stream_msg_with_limit(
                    &mut stream,
                    &TcpResponse::RemoteBrokerAccepted { broker_id },
                    &mut self.send_buf,
                    LLMP_TCP_MAX_HANDSHAKE_LEN,
                ) {
                    log::warn!("Error accepting broker: {err}");
                    return;
                }

                let link = B2bLinkConfig {
                    b2b_client_id: assigned_id,
                    remote_broker_id: broker_id,
                    broker_shmem_description: self.broker_shmem_description,
                    initial_map_size: self.initial_map_size,
                };
                match LlmpBrokerInner::<SHM, SP>::b2b_thread_on(
                    stream,
                    Arc::new(stream_guard),
                    link,
                    Arc::clone(&self.tracker),
                ) {
                    Ok((shmem_description, attach_guard)) => {
                        if let Err(err) = LlmpBrokerInner::announce_new_client(
                            &mut self.sender,
                            assigned_id,
                            &shmem_description,
                        ) {
                            log::warn!("B2B: Error announcing client {shmem_description:?}: {err}");
                            // `attach_guard` drops here and shuts down both TX and RX threads.
                        } else {
                            attach_guard.finish();
                        }
                    }
                    Err(err) => {
                        log::warn!("B2B: Error starting proxy threads for {hostname}: {err}");
                    }
                }
            }
        }
    }

    fn handle_accepted(&mut self, accepted: ListenerStream) -> ControlFlow<()> {
        match accepted {
            ListenerStream::Tcp(mut stream, addr) => {
                let stream_guard = match self.tracker.track_stream(&stream) {
                    Ok(guard) => guard,
                    Err(Error::ShuttingDown) => return ControlFlow::Break(()),
                    Err(err) => {
                        log::warn!("Failed to clone TCP stream for shutdown tracking: {err}");
                        return ControlFlow::Continue(());
                    }
                };
                if let Err(err) = stream.set_nodelay(true) {
                    log::debug!("Failed to enable TCP_NODELAY: {err}");
                }
                if let Err(err) = stream.set_read_timeout(Some(LLMP_TCP_HANDSHAKE_TIMEOUT)) {
                    log::warn!("Failed to set TCP listener read timeout: {err}");
                    return ControlFlow::Continue(());
                }
                if let Err(err) = stream.set_write_timeout(Some(LLMP_TCP_HANDSHAKE_TIMEOUT)) {
                    log::warn!("Failed to set TCP listener write timeout: {err}");
                    return ControlFlow::Continue(());
                }
                log::info!(
                    "New connection: {:?}/{:?}",
                    addr,
                    stream.peer_addr().unwrap_or(addr)
                );

                if let Some(req) = self.exchange_hello(&mut stream) {
                    self.handle_request(stream, stream_guard, &req);
                }
            }
            ListenerStream::Empty() => {}
        }
        ControlFlow::Continue(())
    }
}

impl<SHM, SP> LlmpBrokerInner<SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    /// Create a new [`LlmpBrokerInner`] attaching to a TCP port
    pub fn create_attach_to_tcp(shmem_provider: SP, port: u16) -> Result<Self, Error> {
        Self::with_page_retention_attach_to_tcp(shmem_provider, port, PageRetention::KeepForever)
    }

    /// Create a new [`LlmpBrokerInner`] attaching to a TCP port with an explicit [`PageRetention`] policy.
    pub fn with_page_retention_attach_to_tcp(
        shmem_provider: SP,
        port: u16,
        retention: PageRetention,
    ) -> Result<Self, Error> {
        Self::with_page_retention_attach_to_tcp_and_port(shmem_provider, port, retention)
            .map(|(broker, _)| broker)
    }

    /// Create a new [`LlmpBrokerInner`] attached to an OS-assigned ephemeral TCP port, returning
    /// the broker and the assigned port.
    pub fn create_attach_to_ephemeral_tcp(shmem_provider: SP) -> Result<(Self, u16), Error> {
        Self::with_page_retention_attach_to_ephemeral_tcp(
            shmem_provider,
            PageRetention::KeepForever,
        )
    }

    /// Create a new [`LlmpBrokerInner`] attached to an OS-assigned ephemeral TCP port with an
    /// explicit [`PageRetention`] policy, returning the broker and the assigned port.
    pub fn with_page_retention_attach_to_ephemeral_tcp(
        shmem_provider: SP,
        retention: PageRetention,
    ) -> Result<(Self, u16), Error> {
        Self::with_page_retention_attach_to_tcp_and_port(shmem_provider, 0, retention)
    }

    fn with_page_retention_attach_to_tcp_and_port(
        shmem_provider: SP,
        port: u16,
        retention: PageRetention,
    ) -> Result<(Self, u16), Error> {
        retention.validate_for_tcp_broker()?;
        let listener = tcp_bind(port)?;
        let bound_port = listener.local_addr()?.port();
        let mut broker = LlmpBrokerInner::with_page_retention(shmem_provider, retention)?;
        let listener_thread = broker.launch_listener(Listener::Tcp(listener))?;
        broker.listener_threads.push(listener_thread);
        Ok((broker, bound_port))
    }

    /// Connects to a broker running on another machine over TCP and spawns full-duplex B2B proxy
    /// threads registered as a local client.
    pub fn connect_b2b<A>(&mut self, addr: A) -> Result<(), Error>
    where
        A: ToSocketAddrs,
    {
        let mut stream = TcpStream::connect(addr)?;
        if let Err(err) = stream.set_nodelay(true) {
            log::debug!("Failed to enable TCP_NODELAY: {err}");
        }
        stream.set_read_timeout(Some(LLMP_TCP_HANDSHAKE_TIMEOUT))?;
        stream.set_write_timeout(Some(LLMP_TCP_HANDSHAKE_TIMEOUT))?;
        log::info!("B2B: Connected to {stream:?}");

        match TcpResponse::try_from(recv_stream_msg(&mut stream, LLMP_TCP_MAX_HANDSHAKE_LEN)?)? {
            TcpResponse::BrokerConnectHello {
                broker_shmem_description: _,
                hostname,
            } => log::info!("B2B: Connected to {hostname}"),
            other => {
                return Err(Error::illegal_state(format!(
                    "Unexpected response from B2B server during hello: {other:?}"
                )));
            }
        }

        let hostname = local_hostname();
        send_stream_msg(
            &mut stream,
            &TcpRequest::RemoteBrokerHello { hostname },
            LLMP_TCP_MAX_HANDSHAKE_LEN,
        )?;

        match TcpResponse::try_from(recv_stream_msg(&mut stream, LLMP_TCP_MAX_HANDSHAKE_LEN)?)? {
            TcpResponse::RemoteBrokerAccepted { broker_id } => {
                log::info!("B2B: Got Connection Ack, remote assigned us {broker_id:?}");
            }
            other => {
                return Err(Error::illegal_state(format!(
                    "Unexpected response from B2B server during accept: {other:?}"
                )));
            }
        }

        let stream_guard = Arc::new(self.listener_tracker.track_stream(&stream)?);
        let b2b_client_id = self.reserve_next_client_id();
        // Stamp a locally unique non-zero ID rather than the peer-assigned ID so peers cannot
        // spoof `BrokerId::LOCAL` or collide with other inbound/outbound B2B links.
        let remote_broker_id = local_b2b_broker_id(b2b_client_id)?;
        let link = B2bLinkConfig {
            b2b_client_id,
            remote_broker_id,
            broker_shmem_description: self.llmp_out.initial_shmem_description(),
            initial_map_size: self.llmp_out.initial_map_size,
        };
        let (map_description, attach_guard) = Self::b2b_thread_on(
            stream,
            stream_guard,
            link,
            Arc::clone(&self.listener_tracker),
        )?;

        // If mapping or validation fails, `attach_guard` drops and shuts down both TX and RX.
        let mut client_provider = self.shmem_provider.clone();
        let raw_shmem = client_provider.shmem_from_description(map_description)?;
        let new_shmem = LlmpSharedMap::try_existing_matching(raw_shmem, ExpectedPage::Unanchored)
            .map_err(|rejected| rejected.release_into(&mut client_provider))?;

        self.register_client_with_id(b2b_client_id, new_shmem, client_provider);
        attach_guard.finish();

        Ok(())
    }

    /// Launches a thread using a tcp listener socket, on which new clients may connect to this broker.
    /// Does so on the given port.
    pub fn launch_tcp_listener_on(&mut self, port: u16) -> Result<thread::JoinHandle<()>, Error> {
        let listener = tcp_bind(port)?;
        log::info!("Server listening on port {port}");
        self.launch_listener(Listener::Tcp(listener))
    }

    /// Launches a thread using a TCP listener socket bound to an OS-assigned ephemeral port,
    /// returning the assigned port and listener thread handle.
    pub fn launch_ephemeral_tcp_listener(
        &mut self,
    ) -> Result<(u16, thread::JoinHandle<()>), Error> {
        let listener = tcp_bind(0)?;
        let port = listener.local_addr()?.port();
        log::info!("Server listening on ephemeral port {port}");
        let handle = self.launch_listener(Listener::Tcp(listener))?;
        Ok((port, handle))
    }

    /// Announces a new client on the given shared map.
    /// Called from a background thread, typically.
    /// Upon receiving this message, the broker should map the announced page and start tracking it for new messages.
    fn announce_new_client(
        sender: &mut LlmpSender<SHM, SP>,
        client_id: ClientId,
        shmem_description: &ShMemDescription,
    ) -> Result<(), Error> {
        // # Safety
        // `LlmpNewClientInfo` is `#[repr(C)]` with explicit zero-initialized padding and no
        // uninitialized bytes (verified by its compile-time `size_of` assertion).
        unsafe {
            sender.send_control_struct(
                LLMP_TAG_NEW_SHM_CLIENT,
                LlmpNewClientInfo::new(
                    LlmpPayloadSharedMapInfo::from_description(*shmem_description),
                    client_id.0,
                ),
            )
        }
    }

    /// Tell the broker to disconnect this client from it.
    pub(crate) fn announce_client_exit(
        sender: &mut LlmpSender<SHM, SP>,
        client_id: u32,
    ) -> Result<(), Error> {
        // # Safety
        // `LlmpClientExitInfo` is `#[repr(C, align(8))]` with explicit zero-initialized padding
        // and no uninitialized bytes (verified by its compile-time `size_of` assertion).
        unsafe {
            sender.send_control_struct(
                LLMP_TAG_CLIENT_EXIT,
                LlmpClientExitInfo {
                    client_id,
                    _pad: [0; 4],
                },
            )
        }
    }

    /// Full-duplex B2B writer thread (local broadcast shmem -> remote TCP).
    fn b2b_tx_loop(
        write_stream: TcpStream,
        link: B2bLinkConfig,
        tracker: &ListenerTracker,
        peer_disconnected: &AtomicBool,
        init_tx: &Sender<Result<(), Error>>,
    ) {
        let mut conn = B2bDisconnectGuard {
            stream: write_stream,
            peer_disconnected,
        };

        let init_res = (|| -> Result<LlmpReceiver<SHM, SP>, Error> {
            let mut shmem_provider_bg = SP::new()?;
            let broker_shmem =
                shmem_provider_bg.shmem_from_description(link.broker_shmem_description)?;
            LlmpReceiver::on_existing_shmem(shmem_provider_bg, broker_shmem, None)
        })();
        let mut local_receiver = match init_res {
            Ok(rx) => rx,
            Err(err) => {
                log::error!("B2B TX: failed to initialize local receiver: {err}");
                let _ = init_tx.send(Err(err));
                return;
            }
        };
        if init_tx.send(Ok(())).is_err() {
            return;
        }

        let mut backoff = Backoff::new();

        while !tracker.is_shutting_down() && !peer_disconnected.load(Ordering::Acquire) {
            let mut saw_any = false;
            while !tracker.is_shutting_down() && !peer_disconnected.load(Ordering::Acquire) {
                match local_receiver.recv_buf_with_flags() {
                    Ok(None) => break,
                    Ok(Some((client_id, tag, flags, payload))) => {
                        saw_any = true;
                        // Skip only messages injected by this B2B link itself; keep forwarding
                        // `LLMP_FLAG_FROM_B2B` frames from other links so 3+-node hub-and-spoke
                        // (star/tree) topologies work.
                        if client_id == link.b2b_client_id {
                            continue;
                        }

                        #[cfg(feature = "llmp_debug")]
                        log::info!(
                            "Forwarding message ({} bytes) via broker2broker connection",
                            payload.len()
                        );

                        let wire_msg = TcpRemoteNewMessageRef {
                            client_id,
                            tag,
                            flags,
                            payload,
                        };
                        match send_remote_msg_interruptible(
                            &mut conn.stream,
                            &wire_msg,
                            LLMP_TCP_MAX_MSG_LEN,
                            || {
                                tracker.is_shutting_down()
                                    || peer_disconnected.load(Ordering::Acquire)
                            },
                        ) {
                            Ok(SendOutcome::Sent) => {}
                            Ok(SendOutcome::Stopped) => return,
                            Err(err) => {
                                if !tracker.is_shutting_down()
                                    && !peer_disconnected.load(Ordering::Acquire)
                                {
                                    log::info!("B2B TX: forward error ({err}), exiting");
                                }
                                return;
                            }
                        }
                    }
                    Err(Error::ShuttingDown) => {
                        log::info!("B2B TX: local broker shutting down, exiting");
                        return;
                    }
                    Err(err) => {
                        log::error!("B2B TX: error reading local page: {err}");
                        return;
                    }
                }
            }

            if saw_any {
                backoff.reset();
            } else {
                backoff.snooze_with_sleep(Duration::from_millis(1));
            }
        }
    }

    /// Finish tearing down an RX sender after the caller finishes registering its initial page.
    fn finish_b2b_rx_sender(
        new_sender: &mut LlmpSender<SHM, SP>,
        attached: bool,
        tracker: &ListenerTracker,
    ) {
        if attached {
            if new_sender.can_fit_without_eop(0)
                || new_sender.has_rollover_headroom(LLMP_CFG_MAX_PENDING_UNREAD_PAGES)
            {
                if let Err(err) = new_sender.send_exiting() {
                    log::warn!("B2B RX: failed to send exiting notice to local broker: {err}");
                }
            } else {
                log::warn!(
                    "B2B RX: skipping exiting notice because local broker has not drained pending pages"
                );
            }
            // Even when the caller joined page 0 synchronously (`connect_b2b`), an incoming frame
            // or `send_exiting()` above may have rolled over to a newer page the broker has not
            // mapped yet. Because EOP transitions join pages sequentially, once the latest page
            // reports `safe_to_unmap()`, every prior page is joined too.
            if !new_sender.safe_to_unmap() {
                let wait_start = Instant::now();
                let mut backoff = Backoff::new();
                while !new_sender.safe_to_unmap()
                    && !tracker.is_shutting_down()
                    && wait_start.elapsed() < B2B_ATTACH_WAIT_TIMEOUT
                {
                    backoff.snooze_with_sleep(Duration::from_millis(1));
                }
            }
        }
    }

    /// Waits until `sender` can write `payload_len` bytes without rolling over past
    /// `max_unjoined` unjoined sealed pages.
    ///
    /// Returns `false` only on local broker shutdown or if the caller aborted registration before
    /// attaching `sender`; an already-read frame is not dropped on `peer_disconnected`.
    fn wait_for_b2b_rollover_headroom(
        sender: &LlmpSender<SHM, SP>,
        payload_len: usize,
        max_unjoined: usize,
        tracker: &ListenerTracker,
        attach_rx: &Receiver<()>,
        attach_state: &mut Option<bool>,
    ) -> bool {
        if sender.can_fit_without_eop(payload_len) || sender.has_rollover_headroom(max_unjoined) {
            return true;
        }
        let mut backoff = Backoff::new();
        while !sender.has_rollover_headroom(max_unjoined) {
            if tracker.is_shutting_down() {
                return false;
            }
            if attach_state.is_none() {
                match attach_rx.try_recv() {
                    Ok(()) => *attach_state = Some(true),
                    Err(TryRecvError::Empty) => {}
                    Err(TryRecvError::Disconnected) => {
                        *attach_state = Some(false);
                        return false;
                    }
                }
            }
            backoff.snooze_with_sleep(Duration::from_millis(1));
        }
        true
    }

    /// Full-duplex B2B reader thread (remote TCP -> local sender shmem).
    fn b2b_rx_loop(
        stream: TcpStream,
        link: B2bLinkConfig,
        tracker: &ListenerTracker,
        peer_disconnected: &AtomicBool,
        init_tx: &Sender<Result<ShMemDescription, Error>>,
        attach_rx: &Receiver<()>,
    ) {
        let mut conn = B2bDisconnectGuard {
            stream,
            peer_disconnected,
        };

        let init_res = SP::new().and_then(|shmem_provider_bg| {
            LlmpSender::with_initial_map_size(
                shmem_provider_bg,
                link.b2b_client_id,
                PageRetention::PruneWhenDrained,
                link.initial_map_size,
            )
        });
        let mut new_sender = match init_res {
            Ok(s) => s,
            Err(err) => {
                if let Err(send_err) = init_tx.send(Err(err)) {
                    log::error!(
                        "B2B RX startup failed after caller dropped receiver: {:?}",
                        send_err.0
                    );
                }
                return;
            }
        };

        if init_tx
            .send(Ok(new_sender.initial_shmem_description()))
            .is_err()
        {
            return;
        }

        let mut attach_state = None;
        let mut recv_buf = Vec::with_capacity(4096);
        while !tracker.is_shutting_down() && !peer_disconnected.load(Ordering::Acquire) {
            match recv_stream_msg_into_interruptible(
                &mut conn.stream,
                &mut recv_buf,
                LLMP_TCP_MAX_MSG_LEN,
                || tracker.is_shutting_down() || peer_disconnected.load(Ordering::Acquire),
            ) {
                Ok(RecvOutcome::Message) => {
                    let msg: TcpRemoteNewMessageRef<'_> = match postcard::from_bytes(&recv_buf) {
                        Ok(m) => m,
                        Err(err) => {
                            log::warn!("B2B RX: invalid frame ({err}), disconnecting");
                            break;
                        }
                    };
                    if msg.tag.is_reserved_internal()
                        || msg.tag.is_receiver_control()
                        || msg.tag.is_broker_control()
                    {
                        log::warn!(
                            "B2B RX: rejected forbidden control tag {:?} from remote broker {:?}, disconnecting",
                            msg.tag,
                            link.remote_broker_id
                        );
                        break;
                    }

                    #[cfg(feature = "llmp_debug")]
                    log::info!(
                        "Forwarding incoming message ({} bytes) from broker2broker connection",
                        msg.payload.len()
                    );

                    // Let TCP flow control throttle bursts only when a frame needs an EOP rollover
                    // and headroom is exhausted. Reserve one slot for `send_exiting()`.
                    if !Self::wait_for_b2b_rollover_headroom(
                        &new_sender,
                        msg.payload.len(),
                        LLMP_CFG_MAX_PENDING_UNREAD_PAGES.saturating_sub(1),
                        tracker,
                        attach_rx,
                        &mut attach_state,
                    ) {
                        break;
                    }

                    if let Err(err) = new_sender.forward_buf_inner(
                        link.b2b_client_id,
                        link.remote_broker_id,
                        msg.tag,
                        msg.flags | LLMP_FLAG_FROM_B2B,
                        msg.payload,
                        PublishMode::Immediate,
                    ) {
                        log::warn!("B2B RX: failed forwarding to local broker: {err}");
                        break;
                    }
                    shrink_stream_buf(&mut recv_buf);
                }
                Ok(RecvOutcome::Eof) => {
                    log::info!("B2B RX: remote broker disconnected, exiting");
                    break;
                }
                Ok(RecvOutcome::Stopped) => break,
                Err(err) => {
                    if !tracker.is_shutting_down() && !peer_disconnected.load(Ordering::Acquire) {
                        log::info!("B2B RX: peer disconnected or error ({err}), exiting");
                    }
                    break;
                }
            }
        }
        drop(recv_buf);

        // Signal TX and shut down the socket promptly before waiting on attach / `safe_to_unmap`
        // (the spawning closure's `_stream_guard` retains its cloned handle, so the socket is shut
        // down rather than fully closed until `finish_b2b_rx_sender` returns).
        drop(conn);

        // Wait for the caller to finish attaching/announcing (or abort) before dropping
        // `new_sender` and unlinking its shared-memory pages.
        let attached = attach_state.unwrap_or_else(|| attach_rx.recv().is_ok());
        Self::finish_b2b_rx_sender(&mut new_sender, attached, tracker);
    }

    /// Launches full-duplex TX and RX proxy threads for a broker-to-broker TCP connection.
    ///
    /// Returns the [`ShMemDescription`] used by the RX thread for incoming messages together with
    /// a [`B2bAttachGuard`] that cancels both threads if dropped before registration finishes.
    fn b2b_thread_on(
        stream: TcpStream,
        stream_guard: Arc<TrackedStreamGuard>,
        link: B2bLinkConfig,
        tracker: Arc<ListenerTracker>,
    ) -> Result<(ShMemDescription, B2bAttachGuard), Error> {
        stream.set_read_timeout(Some(B2B_IO_TIMEOUT))?;
        // On POSIX, `SO_SNDTIMEO` returns `Ok(n)` for bytes accepted before expiry and only
        // returns `WouldBlock` when zero bytes were sent, so `send_remote_msg_interruptible` can
        // safely retry while polling for shutdown. On Winsock, a timed-out blocking `WSASend`
        // leaves the socket state indeterminate (retrying risks duplicating a partial write, while
        // treating a 500 ms timeout as fatal would drop slow large frames), so clear the handshake
        // write timeout instead.
        #[cfg(not(windows))]
        stream.set_write_timeout(Some(B2B_IO_TIMEOUT))?;
        #[cfg(windows)]
        stream.set_write_timeout(None)?;

        let write_stream = stream.try_clone()?;
        let read_exit_guard = tracker.enter_thread()?;
        let write_exit_guard = tracker.enter_thread()?;
        let write_stream_guard = Arc::clone(&stream_guard);
        let read_stream_guard = Arc::clone(&stream_guard);

        let peer_disconnected = Arc::new(AtomicBool::new(false));
        let peer_disconnected_w = Arc::clone(&peer_disconnected);
        let peer_disconnected_r = Arc::clone(&peer_disconnected);
        let tracker_w = Arc::clone(&tracker);

        let (tx_init_tx, tx_init_rx) = channel::<Result<(), Error>>();
        let (rx_init_tx, rx_init_rx) = channel::<Result<ShMemDescription, Error>>();
        let (attach_tx, attach_rx) = channel::<()>();

        // Dropping `attach_guard` on any subsequent error/panic shuts down already-spawned threads.
        let attach_guard = B2bAttachGuard {
            peer_disconnected,
            stream_guard,
            attach_tx: Some(attach_tx),
        };

        thread::Builder::new()
            .name("llmp_b2b_tx".into())
            .spawn(move || {
                // Keep `_exit_guard` declared first so the socket, receiver, and stream guard drop
                // before `active` reaches 0.
                let _exit_guard = write_exit_guard;
                let _stream_guard = write_stream_guard;
                Self::b2b_tx_loop(
                    write_stream,
                    link,
                    &tracker_w,
                    &peer_disconnected_w,
                    &tx_init_tx,
                );
            })?;

        thread::Builder::new()
            .name("llmp_b2b_rx".into())
            .spawn(move || {
                // Keep `_exit_guard` declared first so the socket, sender, and stream guard drop
                // before `active` reaches 0.
                let _exit_guard = read_exit_guard;
                let _stream_guard = read_stream_guard;
                Self::b2b_rx_loop(
                    stream,
                    link,
                    &tracker,
                    &peer_disconnected_r,
                    &rx_init_tx,
                    &attach_rx,
                );
            })?;

        match tx_init_rx.recv() {
            Ok(Ok(())) => {}
            Ok(Err(err)) => return Err(err),
            Err(err) => {
                return Err(Error::unknown(format!(
                    "Error launching B2B TX background thread: {err:?}"
                )));
            }
        }

        let desc = match rx_init_rx.recv() {
            Ok(Ok(desc)) => desc,
            Ok(Err(err)) => return Err(err),
            Err(err) => {
                return Err(Error::unknown(format!(
                    "Error launching B2B RX background thread: {err:?}"
                )));
            }
        };

        #[cfg(feature = "llmp_debug")]
        log::info!(
            "B2B: started full-duplex proxy threads for {:?}",
            link.b2b_client_id
        );

        Ok((desc, attach_guard))
    }

    /// Launches a thread using a listener socket, on which new clients may connect to this broker
    pub fn launch_listener(&mut self, listener: Listener) -> Result<thread::JoinHandle<()>, Error> {
        const LLMP_TCP_LISTENER_MAP_SIZE: usize = 64 * 1024;
        // New clients always attach to the broker's initial entry-point map (the permanent anchor
        // page under `PageRetention::UnlinkAfter`, or the first data page otherwise).

        if matches!(
            self.llmp_out.retention,
            RetentionState::PruneWhenDrained { .. }
        ) {
            PageRetention::PruneWhenDrained.validate_for_tcp_broker()?;
        }

        let wake_addr = match &listener {
            Listener::Tcp(tcp) => {
                let mut addr = tcp.local_addr()?;
                if addr.ip().is_unspecified() {
                    let loopback = if addr.is_ipv4() {
                        IpAddr::V4(Ipv4Addr::LOCALHOST)
                    } else {
                        IpAddr::V6(Ipv6Addr::LOCALHOST)
                    };
                    addr.set_ip(loopback);
                }
                addr
            }
        };

        let broker_shmem_description = self.llmp_out.initial_shmem_description();
        let initial_map_size = self.llmp_out.initial_map_size;
        let hostname = local_hostname();
        let broker_hello = TcpResponse::BrokerConnectHello {
            broker_shmem_description,
            hostname,
        };

        // Tcp out map sends small handshake/exit messages from background listener thread to foreground broker.
        let tracker = Arc::clone(&self.listener_tracker);
        let exit_guard = tracker.enter_thread()?;
        let mut listener_provider = self.shmem_provider.clone();
        let tcp_map_size = initial_map_size.min(LLMP_TCP_LISTENER_MAP_SIZE);
        let raw_shmem = listener_provider.new_shmem(tcp_map_size)?;
        // Match `LlmpSender::on_existing_shmem`'s derived standard page size so `PageReuse` agrees
        // with whether the listener's sender will recycle this page after an OS size round-up.
        let actual_map_size = raw_shmem.map_size();
        let sender_map_size = actual_map_size
            .clamp(MIN_PAGE_SIZE, LLMP_CFG_INITIAL_MAP_SIZE)
            .next_power_of_two();
        let tcp_reuse = if actual_map_size == sender_map_size {
            PageReuse::Recyclable
        } else {
            PageReuse::OneShot
        };
        let llmp_tcp_id = self.reserve_next_client_id();
        let mut tcp_out_shmem = LlmpSharedMap::new_with_identity(
            llmp_tcp_id,
            None,
            FIRST_PAGE_SEQ,
            tcp_reuse,
            raw_shmem,
        );
        let tcp_out_shmem_description = tcp_out_shmem.description();
        let next_client_id = Arc::clone(&self.next_client_id);

        let (init_tx, init_rx) = channel::<Result<(), Error>>();

        let spawn_res = thread::Builder::new()
            .name("llmp_listener".into())
            .spawn(move || {
                // Keep `_exit_guard` declared first and move `listener` into a local immediately
                // after it (otherwise `listener` stays in the closure's capture struct and drops
                // after `_exit_guard`), so `listener` and `worker` drop before `active` reaches 0
                // (allowing immediate port rebind after `Drop`).
                let _exit_guard = exit_guard;
                let listener = listener;
                let init_res = (|| -> Result<LlmpSender<SHM, SP>, Error> {
                    let mut shmem_provider_bg = SP::new()?;
                    let tcp_shmem =
                        shmem_provider_bg.shmem_from_description(tcp_out_shmem_description)?;
                    LlmpSender::on_existing_shmem(shmem_provider_bg, tcp_shmem, None)
                })();
                let sender = match init_res {
                    Ok(s) => s,
                    Err(err) => {
                        log::error!("LLMP listener failed to initialize control sender: {err}");
                        let _ = init_tx.send(Err(err));
                        return;
                    }
                };
                if init_tx.send(Ok(())).is_err() {
                    return;
                }
                drop(init_tx);

                let mut worker = ListenerWorker {
                    broker_hello,
                    broker_shmem_description,
                    initial_map_size,
                    next_client_id,
                    sender,
                    tracker: Arc::clone(&tracker),
                    send_buf: Vec::with_capacity(256),
                    recv_buf: Vec::with_capacity(256),
                };

                while !tracker.is_shutting_down() {
                    match listener.accept() {
                        Ok(accepted) => {
                            if worker.handle_accepted(accepted).is_break() {
                                break;
                            }
                        }
                        Err(err)
                            if matches!(
                                err.kind(),
                                io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                            ) => {}
                        Err(err) => {
                            log::error!(
                                "Fatal accept error on listener: {err:?}, terminating listener thread."
                            );
                            break;
                        }
                    }
                }
            });
        // `exit_guard` drops with the unspawned closure on `Err`, decrementing `active`.
        let ret =
            spawn_res.inspect_err(|_| listener_provider.release_shmem(&mut tcp_out_shmem.shmem))?;

        let init_err = match init_rx.recv() {
            Ok(Ok(())) => None,
            Ok(Err(err)) => Some(err),
            Err(err) => Some(Error::unknown(format!(
                "Error launching LLMP listener background thread: {err:?}"
            ))),
        };
        if let Some(err) = init_err {
            if let Err(panic_err) = ret.join() {
                log::warn!("LLMP listener thread panicked during startup: {panic_err:?}");
            }
            listener_provider.release_shmem(&mut tcp_out_shmem.shmem);
            return Err(err);
        }

        self.register_client_with_id(llmp_tcp_id, tcp_out_shmem, listener_provider);
        self.listener_wake_addrs.push(wake_addr);
        self.listeners.push(llmp_tcp_id);

        Ok(ret)
    }
}
