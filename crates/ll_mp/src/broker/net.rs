//! Network listeners (TCP/UDS) and full-duplex broker-to-broker (B2B) proxy threads.

use alloc::{string::ToString, sync::Arc, vec::Vec};
use core::{
    slice,
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
    time::Duration,
};
#[cfg(unix)]
use std::path::Path;
use std::{
    io::{self, Write},
    net::{TcpStream, ToSocketAddrs},
    sync::mpsc::{Sender, channel},
    thread,
};

use libafl_core::{ClientId, Error, format};
use shmem_providers::{ShMem, ShMemDescription, ShMemProvider};

use super::{LlmpClientExitInfo, LlmpNewClientInfo};
#[cfg(unix)]
use crate::transport::uds_bind;
use crate::{
    Backoff, BrokerConfig, BrokerId, ExpectedPage, LLMP_FLAG_FROM_B2B, LLMP_TAG_CLIENT_EXIT,
    LLMP_TAG_NEW_SHM_CLIENT, LlmpBrokerInner, LlmpPayloadSharedMapInfo, LlmpReceiver, LlmpSender,
    LlmpSharedMap, PageRetention, PublishMode, RetentionState, llmp_msg_buf_mut_ptr,
    transport::{
        Listener, ListenerStream, ListenerTracker, TcpRemoteNewMessageRef, TcpRequest, TcpResponse,
        WakeTarget, recv_stream_msg, recv_stream_msg_into, send_stream_msg,
        send_stream_msg_with_buf, tcp_bind, tcp_bind_ip, wake_addr_for_tcp,
    },
};

fn local_hostname() -> alloc::string::String {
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
    if let Err(err) = stream.shutdown(std::net::Shutdown::Both) {
        log::trace!("B2B stream shutdown returned: {err}");
    }
}

/// Per-listener-thread state bundled so handshake helpers take no sprawling argument lists.
struct ListenerWorker<SHM, SP> {
    broker_hello: TcpResponse,
    broker_shmem_description: ShMemDescription,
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
    fn exchange_hello<S: io::Read + Write>(
        &mut self,
        stream: &mut S,
        transport: &str,
    ) -> Option<TcpRequest> {
        if let Err(e) = send_stream_msg_with_buf(stream, &self.broker_hello, &mut self.send_buf) {
            log::error!("Error sending initial {transport} hello: {e:?}");
            return None;
        }
        if let Err(e) = recv_stream_msg_into(stream, &mut self.recv_buf) {
            log::error!("Error receiving from {transport}: {e:?}");
            return None;
        }
        match postcard::from_bytes(&self.recv_buf) {
            Ok(req) => Some(req),
            Err(e) => {
                log::error!("Could not deserialize {transport} message: {e:?}");
                None
            }
        }
    }

    fn handle_request<S: Write>(
        &mut self,
        mut stream: S,
        tcp_stream_for_b2b: Option<TcpStream>,
        request: &TcpRequest,
    ) {
        match request {
            TcpRequest::ClientQuit { client_id } => {
                if let Err(e) = LlmpBrokerInner::announce_client_exit(&mut self.sender, *client_id)
                {
                    log::info!("Error announcing client exit: {e:?}");
                }
            }
            TcpRequest::LocalClientHello { shmem_description } => {
                let assigned_id =
                    LlmpBrokerInner::<SHM, SP>::reserve_client_id(&self.next_client_id);
                if let Err(e) = LlmpBrokerInner::announce_new_client(
                    &mut self.sender,
                    assigned_id,
                    shmem_description,
                ) {
                    log::info!("Error forwarding client on map: {e:?}");
                    return;
                }
                if let Err(e) = send_stream_msg_with_buf(
                    &mut stream,
                    &TcpResponse::LocalClientAccepted {
                        client_id: assigned_id,
                    },
                    &mut self.send_buf,
                ) {
                    log::info!("An error occurred sending acceptance: {e}");
                }
            }
            TcpRequest::RemoteBrokerHello { hostname } => {
                let Some(mut tcp_stream) = tcp_stream_for_b2b else {
                    if let Err(err) = send_stream_msg_with_buf(
                        &mut stream,
                        &TcpResponse::Error {
                            description: "B2B requires a TCP stream".to_string(),
                        },
                        &mut self.send_buf,
                    ) {
                        log::debug!("Failed to send UDS B2B rejection response: {err}");
                    }
                    return;
                };
                log::info!("B2B new client: {hostname}");
                let assigned_id =
                    LlmpBrokerInner::<SHM, SP>::reserve_client_id(&self.next_client_id);
                let broker_id = BrokerId(assigned_id.0);

                if let Err(err) = send_stream_msg(
                    &mut tcp_stream,
                    &TcpResponse::RemoteBrokerAccepted { broker_id },
                ) {
                    log::warn!("Error accepting broker: {err}");
                    return;
                }

                match LlmpBrokerInner::<SHM, SP>::b2b_thread_on(
                    tcp_stream,
                    assigned_id,
                    broker_id,
                    &self.broker_shmem_description,
                    Arc::clone(&self.tracker),
                ) {
                    Ok((shmem_description, _attach_tx)) => {
                        if let Err(err) = LlmpBrokerInner::announce_new_client(
                            &mut self.sender,
                            assigned_id,
                            &shmem_description,
                        ) {
                            log::warn!("B2B: Error announcing client {shmem_description:?}: {err}");
                        }
                    }
                    Err(err) => {
                        log::warn!("B2B: Error starting proxy threads for {hostname}: {err}");
                    }
                }
            }
        }
    }

    fn handle_accepted(&mut self, accepted: ListenerStream, timeout: Duration) -> bool {
        match accepted {
            ListenerStream::Tcp(mut stream, addr) => {
                let _stream_guard = match self.tracker.track_stream(&stream) {
                    Ok(guard) => guard,
                    Err(Error::ShuttingDown) => return false,
                    Err(err) => {
                        log::warn!("Failed to clone TCP stream for shutdown tracking: {err}");
                        return true;
                    }
                };
                if let Err(err) = stream.set_nodelay(true) {
                    log::debug!("Failed to enable TCP_NODELAY: {err}");
                }
                if let Err(err) = stream.set_read_timeout(Some(timeout)) {
                    log::warn!("Failed to set TCP listener read timeout: {err}");
                    return true;
                }
                if let Err(err) = stream.set_write_timeout(Some(timeout)) {
                    log::warn!("Failed to set TCP listener write timeout: {err}");
                    return true;
                }
                log::info!(
                    "New connection: {:?}/{:?}",
                    addr,
                    stream.peer_addr().unwrap_or(addr)
                );

                let Some(req) = self.exchange_hello(&mut stream, "tcp") else {
                    return true;
                };
                if matches!(req, TcpRequest::RemoteBrokerHello { .. }) {
                    self.handle_request(io::sink(), Some(stream), &req);
                } else {
                    self.handle_request(stream, None, &req);
                }
            }
            #[cfg(unix)]
            ListenerStream::Unix(mut stream) => {
                let _stream_guard = match self.tracker.track_unix_stream(&stream) {
                    Ok(guard) => guard,
                    Err(Error::ShuttingDown) => return false,
                    Err(err) => {
                        log::warn!("Failed to clone UDS stream for shutdown tracking: {err}");
                        return true;
                    }
                };
                if let Err(err) = stream.set_read_timeout(Some(timeout)) {
                    log::warn!("Failed to set UDS listener read timeout: {err}");
                    return true;
                }
                if let Err(err) = stream.set_write_timeout(Some(timeout)) {
                    log::warn!("Failed to set UDS listener write timeout: {err}");
                    return true;
                }

                let Some(req) = self.exchange_hello(&mut stream, "UDS") else {
                    return true;
                };
                self.handle_request(stream, None, &req);
            }
            ListenerStream::Empty() => {}
        }
        true
    }
}

impl<SHM, SP> LlmpBrokerInner<SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    /// Create a new [`LlmpBrokerInner`] attaching to a TCP port.
    pub fn create_attach_to_tcp(shmem_provider: SP, port: u16) -> Result<Self, Error> {
        Self::with_page_retention_attach_to_tcp(shmem_provider, port, PageRetention::KeepForever)
    }

    /// Create a new [`LlmpBrokerInner`] attaching to a TCP port with an explicit [`PageRetention`].
    pub fn with_page_retention_attach_to_tcp(
        shmem_provider: SP,
        port: u16,
        retention: PageRetention,
    ) -> Result<Self, Error> {
        Self::with_config_attach_to_tcp(shmem_provider, port, BrokerConfig::new(retention))
    }

    fn with_listener(
        shmem_provider: SP,
        config: BrokerConfig,
        listener: Listener,
    ) -> Result<Self, Error> {
        let mut broker = LlmpBrokerInner::with_config(shmem_provider, config)?;
        let listener_thread = broker.launch_listener(listener)?;
        broker.listener_threads.push(listener_thread);
        Ok(broker)
    }

    /// Create a new [`LlmpBrokerInner`] attaching to a TCP port with an explicit [`BrokerConfig`].
    pub fn with_config_attach_to_tcp(
        shmem_provider: SP,
        port: u16,
        config: BrokerConfig,
    ) -> Result<Self, Error> {
        config.retention.validate_for_tcp_broker()?;
        let listener = tcp_bind_ip(config.bind_addr, port)?;
        Self::with_listener(shmem_provider, config, Listener::Tcp(listener))
    }

    /// Create a new [`LlmpBrokerInner`] listening on a Unix domain socket path.
    #[cfg(unix)]
    pub fn create_attach_to_uds<P: AsRef<Path>>(
        shmem_provider: SP,
        path: P,
        config: BrokerConfig,
    ) -> Result<Self, Error> {
        config.retention.validate_for_tcp_broker()?;
        let listener = uds_bind(path.as_ref())?;
        Self::with_listener(shmem_provider, config, Listener::Unix(listener))
    }

    /// Connects to a remote broker over TCP and spawns full-duplex B2B proxy threads.
    pub fn connect_b2b<A>(&mut self, addr: A) -> Result<(), Error>
    where
        A: ToSocketAddrs,
    {
        const B2B_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
        let mut stream = TcpStream::connect(addr)?;
        if let Err(err) = stream.set_nodelay(true) {
            log::debug!("Failed to enable TCP_NODELAY: {err}");
        }
        stream.set_read_timeout(Some(B2B_HANDSHAKE_TIMEOUT))?;
        stream.set_write_timeout(Some(B2B_HANDSHAKE_TIMEOUT))?;
        log::info!("B2B: Connected to {stream:?}");

        match recv_stream_msg(&mut stream)?.try_into()? {
            TcpResponse::BrokerConnectHello {
                broker_shmem_description: _,
                hostname,
            } => log::info!("B2B: Connected to {hostname}"),
            _ => {
                return Err(Error::illegal_state(
                    "Unexpected response from B2B server received.".to_string(),
                ));
            }
        }

        let hostname = local_hostname();

        send_stream_msg(&mut stream, &TcpRequest::RemoteBrokerHello { hostname })?;

        let broker_id = match recv_stream_msg(&mut stream)?.try_into()? {
            TcpResponse::RemoteBrokerAccepted { broker_id } => {
                log::info!("B2B: Got Connection Ack, broker_id {broker_id:?}");
                broker_id
            }
            _ => {
                return Err(Error::illegal_state(
                    "Unexpected response from B2B server received.".to_string(),
                ));
            }
        };

        let b2b_client_id = self.reserve_next_client_id();
        let (map_description, attach_tx) = Self::b2b_thread_on(
            stream,
            b2b_client_id,
            broker_id,
            &self.llmp_out.initial_shmem_description(),
            Arc::clone(&self.listener_tracker),
        )?;

        let mut client_provider = self.shmem_provider.clone();
        let raw_shmem = client_provider.shmem_from_description(map_description);
        drop(attach_tx);
        let raw_shmem = raw_shmem?;
        let new_shmem = LlmpSharedMap::try_existing_matching(raw_shmem, ExpectedPage::Unanchored)
            .map_err(|rejected| rejected.release_into(&mut client_provider))?;

        self.register_client_with_id(b2b_client_id, new_shmem, client_provider);

        Ok(())
    }

    /// Launches a thread using a TCP listener socket on `port`.
    pub fn launch_tcp_listener_on(&mut self, port: u16) -> Result<thread::JoinHandle<()>, Error> {
        let listener = tcp_bind(port)?;
        log::info!("Server listening on port {port}");
        self.launch_listener(Listener::Tcp(listener))
    }

    /// Launches a thread using a Unix domain socket listener on `path`.
    #[cfg(unix)]
    pub fn launch_uds_listener_on<P: AsRef<Path>>(
        &mut self,
        path: P,
    ) -> Result<thread::JoinHandle<()>, Error> {
        let path = path.as_ref();
        let listener = uds_bind(path)?;
        log::info!("Server listening on UDS {}", path.display());
        self.launch_listener(Listener::Unix(listener))
    }

    fn announce_new_client(
        sender: &mut LlmpSender<SHM, SP>,
        client_id: ClientId,
        shmem_description: &ShMemDescription,
    ) -> Result<(), Error> {
        sender.send_control_struct(
            LLMP_TAG_NEW_SHM_CLIENT,
            LlmpNewClientInfo {
                map_info: LlmpPayloadSharedMapInfo::from_description(*shmem_description),
                client_id,
                #[cfg(target_pointer_width = "64")]
                _pad: [0; 4],
            },
        )
    }

    pub(crate) fn announce_client_exit(
        sender: &mut LlmpSender<SHM, SP>,
        client_id: ClientId,
    ) -> Result<(), Error> {
        sender.send_control_struct(
            LLMP_TAG_CLIENT_EXIT,
            LlmpClientExitInfo {
                client_id,
                _pad: [0; 4],
            },
        )
    }

    /// Full-duplex B2B writer thread (local broadcast shmem -> remote TCP).
    fn b2b_tx_loop(
        mut write_stream: TcpStream,
        b2b_client_id: ClientId,
        remote_broker_id: BrokerId,
        broker_shmem_description: ShMemDescription,
        tracker: &ListenerTracker,
        peer_disconnected: &AtomicBool,
    ) {
        let mut shmem_provider_bg = match SP::new() {
            Ok(sp) => sp,
            Err(err) => {
                log::error!("B2B TX: failed to create ShMemProvider: {err}");
                return;
            }
        };
        let broker_shmem = match shmem_provider_bg.shmem_from_description(broker_shmem_description)
        {
            Ok(s) => s,
            Err(err) => {
                log::error!("B2B TX: failed to map local broker page: {err}");
                return;
            }
        };
        let mut local_receiver =
            match LlmpReceiver::on_existing_shmem(shmem_provider_bg, broker_shmem, None) {
                Ok(rx) => rx,
                Err(err) => {
                    log::error!("B2B TX: failed to attach local receiver: {err}");
                    return;
                }
            };

        let mut frame_buf = Vec::with_capacity(4096);
        let mut backoff = Backoff::new();

        while !tracker.is_shutting_down() && !peer_disconnected.load(Ordering::Acquire) {
            let mut sent_any = false;
            loop {
                match unsafe { local_receiver.recv_checked() } {
                    Ok(None) => break,
                    Ok(Some((msg, tag, checked_len))) => {
                        sent_any = true;
                        let (client_id, orig_broker, flags, payload) = unsafe {
                            (
                                (*msg).sender,
                                (*msg).broker,
                                (*msg).flags,
                                slice::from_raw_parts(llmp_msg_buf_mut_ptr(msg), checked_len),
                            )
                        };
                        // Prevent echo and multi-hop cycle loops back across B2B links.
                        if client_id == b2b_client_id
                            || (!orig_broker.is_local() && orig_broker == remote_broker_id)
                            || (flags & LLMP_FLAG_FROM_B2B) == LLMP_FLAG_FROM_B2B
                        {
                            continue;
                        }

                        let wire_msg = TcpRemoteNewMessageRef {
                            client_id,
                            tag,
                            flags,
                            payload,
                        };
                        if let Err(err) =
                            send_stream_msg_with_buf(&mut write_stream, &wire_msg, &mut frame_buf)
                        {
                            log::info!("B2B TX: forward error ({err}), exiting");
                            peer_disconnected.store(true, Ordering::Release);
                            shutdown_stream_both(&write_stream);
                            return;
                        }
                    }
                    Err(Error::ShuttingDown) => {
                        log::info!("B2B TX: local broker shutting down, exiting");
                        peer_disconnected.store(true, Ordering::Release);
                        shutdown_stream_both(&write_stream);
                        return;
                    }
                    Err(err) => {
                        log::error!("B2B TX: error reading local page: {err}");
                        peer_disconnected.store(true, Ordering::Release);
                        shutdown_stream_both(&write_stream);
                        return;
                    }
                }
            }

            if sent_any {
                backoff.reset();
            } else {
                backoff.snooze_with_sleep(Duration::from_millis(1));
            }
        }
    }

    /// Full-duplex B2B reader thread (remote TCP -> local sender shmem).
    fn b2b_rx_loop(
        mut stream: TcpStream,
        b2b_client_id: ClientId,
        remote_broker_id: BrokerId,
        tracker: &ListenerTracker,
        peer_disconnected: &AtomicBool,
        send: &Sender<Result<ShMemDescription, Error>>,
        attach_rx: &std::sync::mpsc::Receiver<core::convert::Infallible>,
    ) {
        let shmem_provider_bg = match SP::new() {
            Ok(sp) => sp,
            Err(err) => {
                if let Err(send_err) = send.send(Err(err)) {
                    log::error!(
                        "B2B RX startup failed after caller dropped receiver: {:?}",
                        send_err.0
                    );
                }
                peer_disconnected.store(true, Ordering::Release);
                shutdown_stream_both(&stream);
                return;
            }
        };

        let mut new_sender = match LlmpSender::new(
            shmem_provider_bg,
            b2b_client_id,
            PageRetention::PruneWhenDrained,
        ) {
            Ok(s) => s,
            Err(err) => {
                if let Err(send_err) = send.send(Err(err)) {
                    log::error!(
                        "B2B RX startup failed after caller dropped receiver: {:?}",
                        send_err.0
                    );
                }
                peer_disconnected.store(true, Ordering::Release);
                shutdown_stream_both(&stream);
                return;
            }
        };

        if send
            .send(Ok(new_sender.initial_shmem_description()))
            .is_err()
        {
            peer_disconnected.store(true, Ordering::Release);
            shutdown_stream_both(&stream);
            return;
        }

        let mut recv_buf = Vec::with_capacity(4096);
        while !tracker.is_shutting_down() && !peer_disconnected.load(Ordering::Acquire) {
            match recv_stream_msg_into(&mut stream, &mut recv_buf) {
                Ok(()) => {
                    let msg: TcpRemoteNewMessageRef<'_> = match postcard::from_bytes(&recv_buf) {
                        Ok(m) => m,
                        Err(err) => {
                            log::warn!("B2B RX: invalid frame ({err}), disconnecting");
                            break;
                        }
                    };
                    if msg.tag.is_reserved_for_user()
                        || msg.tag.is_receiver_control()
                        || msg.tag.is_broker_control()
                    {
                        log::warn!(
                            "B2B RX: rejected forbidden control tag {:?} from remote broker {remote_broker_id:?}, disconnecting",
                            msg.tag
                        );
                        break;
                    }
                    if let Err(err) = new_sender.forward_buf_inner(
                        b2b_client_id,
                        remote_broker_id,
                        msg.tag,
                        msg.flags | LLMP_FLAG_FROM_B2B,
                        msg.payload,
                        PublishMode::Immediate,
                    ) {
                        log::warn!("B2B RX: failed forwarding to local broker: {err}");
                        break;
                    }
                }
                Err(err) => {
                    if !tracker.is_shutting_down() {
                        log::info!("B2B RX: peer disconnected or error ({err}), exiting");
                    }
                    break;
                }
            }
        }
        // Wait for `connect_b2b` to attach (or abort) before dropping `new_sender` and unlinking
        // its initial shared-memory page on immediate disconnect / invalid-tag rejection.
        let Err(std::sync::mpsc::RecvError) = attach_rx.recv();
        if let Err(err) = new_sender.send_exiting() {
            log::warn!("B2B RX: failed to send exiting notice to local broker: {err}");
        }
        peer_disconnected.store(true, Ordering::Release);
        shutdown_stream_both(&stream);
    }

    fn b2b_thread_on(
        stream: TcpStream,
        b2b_client_id: ClientId,
        remote_broker_id: BrokerId,
        broker_shmem_description: &ShMemDescription,
        tracker: Arc<ListenerTracker>,
    ) -> Result<(ShMemDescription, Sender<core::convert::Infallible>), Error> {
        let broker_shmem_description = *broker_shmem_description;
        if let Err(err) = stream.set_nodelay(true) {
            log::debug!("Failed to enable TCP_NODELAY: {err}");
        }
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(None)?;

        let write_stream = stream.try_clone()?;
        let shutdown_stream = stream.try_clone()?;
        let read_exit_guard = tracker.enter_thread()?;
        let write_exit_guard = tracker.enter_thread()?;
        let read_stream_guard = tracker.track_stream(&stream)?;
        let write_stream_guard = tracker.track_stream(&write_stream)?;

        let peer_disconnected = Arc::new(AtomicBool::new(false));
        let peer_disconnected_w = Arc::clone(&peer_disconnected);
        let peer_disconnected_on_err = Arc::clone(&peer_disconnected);
        let tracker_w = Arc::clone(&tracker);

        let (send, recv) = channel::<Result<ShMemDescription, Error>>();
        let (attach_tx, attach_rx) = channel::<core::convert::Infallible>();

        thread::Builder::new()
            .name("llmp_b2b_tx".into())
            .spawn(move || {
                let _exit_guard = write_exit_guard;
                let _stream_guard = write_stream_guard;
                Self::b2b_tx_loop(
                    write_stream,
                    b2b_client_id,
                    remote_broker_id,
                    broker_shmem_description,
                    &tracker_w,
                    &peer_disconnected_w,
                );
            })?;

        if let Err(err) = thread::Builder::new()
            .name("llmp_b2b_rx".into())
            .spawn(move || {
                let _exit_guard = read_exit_guard;
                let _stream_guard = read_stream_guard;
                Self::b2b_rx_loop(
                    stream,
                    b2b_client_id,
                    remote_broker_id,
                    &tracker,
                    &peer_disconnected,
                    &send,
                    &attach_rx,
                );
            })
        {
            // Ensure the already-spawned TX thread terminates cleanly instead of leaking.
            peer_disconnected_on_err.store(true, Ordering::Release);
            shutdown_stream_both(&shutdown_stream);
            return Err(err.into());
        }

        match recv.recv() {
            Ok(Ok(desc)) => Ok((desc, attach_tx)),
            Ok(Err(err)) => Err(err),
            Err(err) => Err(Error::unknown(format!(
                "Error launching background thread for b2b communication: {err:?}"
            ))),
        }
    }

    /// Launches a thread listening on `listener` (TCP or Unix domain socket) for incoming clients.
    pub fn launch_listener(&mut self, listener: Listener) -> Result<thread::JoinHandle<()>, Error> {
        const LLMP_TCP_LISTENER_MAP_SIZE: usize = 64 * 1024;
        const LLMP_TCP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

        if matches!(
            self.llmp_out.retention,
            RetentionState::PruneWhenDrained { .. }
        ) {
            PageRetention::PruneWhenDrained.validate_for_tcp_broker()?;
        }

        let wake_target = match &listener {
            Listener::Tcp(tcp) => WakeTarget::Tcp(wake_addr_for_tcp(tcp)?),
            #[cfg(unix)]
            Listener::Unix(uds) => {
                let addr = uds.local_addr()?;
                let path = addr
                    .as_pathname()
                    .ok_or_else(|| Error::illegal_argument("UnixListener must have a pathname"))?
                    .to_path_buf();
                WakeTarget::Unix(path)
            }
        };

        let broker_shmem_description = self.llmp_out.initial_shmem_description();
        let hostname = local_hostname();
        let broker_hello = TcpResponse::BrokerConnectHello {
            broker_shmem_description,
            hostname,
        };

        let tracker = Arc::clone(&self.listener_tracker);
        let exit_guard = tracker.enter_thread()?;
        let mut listener_provider = self.shmem_provider.clone();
        let raw_shmem = listener_provider.new_shmem(
            self.llmp_out
                .initial_map_size
                .min(LLMP_TCP_LISTENER_MAP_SIZE),
        )?;
        let llmp_tcp_id = self.reserve_next_client_id();
        let mut tcp_out_shmem = LlmpSharedMap::new(llmp_tcp_id, raw_shmem);
        let tcp_out_shmem_description = tcp_out_shmem.description();
        let next_client_id = Arc::clone(&self.next_client_id);

        let spawn_res = thread::Builder::new()
            .name("llmp_listener".into())
            .spawn(move || {
                let _exit_guard = exit_guard;
                let mut shmem_provider_bg = match SP::new() {
                    Ok(sp) => sp,
                    Err(err) => {
                        log::error!("LLMP listener failed to initialize ShMemProvider: {err}");
                        return;
                    }
                };
                let tcp_shmem = match shmem_provider_bg
                    .shmem_from_description(tcp_out_shmem_description)
                {
                    Ok(s) => s,
                    Err(err) => {
                        log::error!("LLMP listener failed to map control page: {err}");
                        return;
                    }
                };
                let sender = match LlmpSender::on_existing_shmem(
                    shmem_provider_bg,
                    tcp_shmem,
                    None,
                ) {
                    Ok(s) => s,
                    Err(err) => {
                        log::error!("LLMP listener failed to attach control sender: {err}");
                        return;
                    }
                };

                let mut worker = ListenerWorker {
                    broker_hello,
                    broker_shmem_description,
                    next_client_id,
                    sender,
                    tracker: Arc::clone(&tracker),
                    send_buf: Vec::with_capacity(256),
                    recv_buf: Vec::with_capacity(256),
                };

                while !tracker.is_shutting_down() {
                    match listener.accept() {
                        Ok(accepted) => {
                            if !worker.handle_accepted(accepted, LLMP_TCP_HANDSHAKE_TIMEOUT) {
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
        let ret =
            spawn_res.inspect_err(|_| listener_provider.release_shmem(&mut tcp_out_shmem.shmem))?;

        self.register_client_with_id(llmp_tcp_id, tcp_out_shmem, listener_provider);
        self.listener_wake_targets.push(wake_target);
        self.listeners.push(llmp_tcp_id);

        Ok(ret)
    }
}
