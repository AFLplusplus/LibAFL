//! TCP listener and broker-to-broker (B2B) networking for [`LlmpBrokerInner`].

use alloc::{
    string::{String, ToString},
    sync::Arc,
};
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::atomic::AtomicU32,
    time::Duration,
};
use std::{
    io,
    net::{TcpStream, ToSocketAddrs},
    sync::mpsc::channel,
    thread,
};

use libafl_core::{ClientId, Error, format};
use shmem_providers::{ShMem, ShMemDescription, ShMemProvider};

use super::{LlmpBrokerInner, LlmpClientExitInfo, LlmpNewClientInfo};
use crate::{
    BrokerId, ExpectedPage, FIRST_PAGE_SEQ, LLMP_B2B_BLOCK_TIME, LLMP_CFG_INITIAL_MAP_SIZE,
    LLMP_FLAG_FROM_B2B, LLMP_TAG_CLIENT_EXIT, LLMP_TAG_NEW_SHM_CLIENT, Listener, ListenerStream,
    LlmpPayloadSharedMapInfo, LlmpReceiver, LlmpSender, LlmpSharedMap, PageRetention, PageReuse,
    RetentionState, TcpRemoteNewMessage, TcpRequest, TcpResponse, recv_tcp_msg, send_tcp_msg,
    transport::{ListenerTracker, tcp_bind},
};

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

impl<SHM, SP> LlmpBrokerInner<SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    /// Create a new [`LlmpBrokerInner`] attaching to a TCP port
    #[cfg(feature = "std")]
    pub fn create_attach_to_tcp(shmem_provider: SP, port: u16) -> Result<Self, Error> {
        Self::with_page_retention_attach_to_tcp(shmem_provider, port, PageRetention::KeepForever)
    }

    /// Create a new [`LlmpBrokerInner`] attaching to a TCP port with an explicit [`PageRetention`] policy.
    #[cfg(feature = "std")]
    pub fn with_page_retention_attach_to_tcp(
        shmem_provider: SP,
        port: u16,
        retention: PageRetention,
    ) -> Result<Self, Error> {
        retention.validate_for_tcp_broker()?;
        match tcp_bind(port) {
            Ok(listener) => {
                let mut broker = LlmpBrokerInner::with_page_retention(shmem_provider, retention)?;
                let listener_thread = broker.launch_listener(Listener::Tcp(listener))?;
                broker.listener_threads.push(listener_thread);
                Ok(broker)
            }
            Err(e) => Err(e),
        }
    }

    /// Connects to a broker running on another machine.
    /// This will spawn a new background thread, registered as client, that proxies all messages to a remote machine.
    /// Returns the description of the new page that still needs to be announced/added to the broker afterwards.
    #[cfg(feature = "std")]
    pub fn connect_b2b<A>(&mut self, addr: A) -> Result<(), Error>
    where
        A: ToSocketAddrs,
    {
        let mut stream = TcpStream::connect(addr)?;
        log::info!("B2B: Connected to {stream:?}");

        match recv_tcp_msg(&mut stream)?.try_into()? {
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

        send_tcp_msg(&mut stream, &TcpRequest::RemoteBrokerHello { hostname })?;

        let broker_id = match recv_tcp_msg(&mut stream)?.try_into()? {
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

        // TODO: use broker ids!
        log::info!("B2B: We are broker {broker_id:?}");

        // TODO: handle broker_ids properly/at all.
        let b2b_client_id = self.reserve_next_client_id();
        let map_description = Self::b2b_thread_on(
            stream,
            b2b_client_id,
            &self.llmp_out.initial_shmem_description(),
            Arc::clone(&self.listener_tracker),
        )?;

        let mut client_provider = self.shmem_provider.clone();
        let raw_shmem = client_provider.shmem_from_description(map_description)?;
        let new_shmem = LlmpSharedMap::try_existing_matching(raw_shmem, ExpectedPage::Unanchored)
            .map_err(|rejected| rejected.release_into(&mut client_provider))?;

        self.register_client_with_id(b2b_client_id, new_shmem, client_provider);

        Ok(())
    }

    /// Launches a thread using a tcp listener socket, on which new clients may connect to this broker.
    /// Does so on the given port.
    #[cfg(feature = "std")]
    pub fn launch_tcp_listener_on(&mut self, port: u16) -> Result<thread::JoinHandle<()>, Error> {
        let listener = tcp_bind(port)?;
        // accept connections and process them, spawning a new thread for each one
        log::info!("Server listening on port {port}");
        self.launch_listener(Listener::Tcp(listener))
    }

    /// Announces a new client on the given shared map.
    /// Called from a background thread, typically.
    /// Upon receiving this message, the broker should map the announced page and start tracking it for new messages.
    #[cfg(feature = "std")]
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
    #[cfg(feature = "std")]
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

    /// For broker to broker connections:
    /// Launches a proxy thread.
    /// It will read outgoing messages from the given broker map (and handle EOP by mapping a new page).
    /// This function returns the [`ShMemDescription`] the client uses to place incoming messages.
    /// The thread exits, when the remote broker disconnects.
    #[cfg(feature = "std")]
    #[expect(clippy::too_many_lines)]
    fn b2b_thread_on(
        stream: TcpStream,
        b2b_client_id: ClientId,
        broker_shmem_description: &ShMemDescription,
        tracker: Arc<ListenerTracker>,
    ) -> Result<ShMemDescription, Error> {
        let broker_shmem_description = *broker_shmem_description;
        let exit_guard = tracker.enter_thread()?;
        let stream_guard = tracker.track_stream(&stream)?;
        // Block on incoming data for `LLMP_B2B_BLOCK_TIME` before checking for local messages,
        // and clear any handshake write timeout inherited from `launch_listener`.
        stream.set_read_timeout(Some(LLMP_B2B_BLOCK_TIME))?;
        stream.set_write_timeout(None)?;

        // A channel to get the new "client's" sharedmap id from
        let (send, recv) = channel();

        // (For now) the thread remote broker 2 broker just acts like a "normal" llmp client, except it proxies all messages to the attached socket, in both directions.
        thread::Builder::new().name("llmp_b2b".into()).spawn(move || {
            // Keep `_exit_guard` declared first so all maps and sockets drop before `active` reaches 0.
            let _exit_guard = exit_guard;
            let _stream_guard = stream_guard;
            let mut stream = stream;
            // Crete a new ShMemProvider for this background thread
            let mut shmem_provider_bg = SP::new().unwrap();

            #[cfg(feature = "llmp_debug")]
            log::info!("B2b: Spawned proxy thread");

            let mut new_sender = match LlmpSender::new(
                shmem_provider_bg.clone(),
                b2b_client_id,
                PageRetention::PruneWhenDrained,
            ) {
                Ok(new_sender) => new_sender,
                Err(e) => {
                    panic!("B2B: Could not map shared map: {e}");
                }
            };

            // the receiver receives from the local broker, and forwards it to the tcp stream.
            let broker_shmem = shmem_provider_bg
                .shmem_from_description(broker_shmem_description)
                .expect("Failed to map local page in broker 2 broker thread!");
            let mut local_receiver =
                LlmpReceiver::on_existing_shmem(shmem_provider_bg, broker_shmem, None)
                    .expect("Failed to attach local page in broker 2 broker thread!");

            send.send(new_sender.initial_shmem_description())
                .expect("B2B: Error sending map description to channel!");

            #[cfg(feature = "llmp_debug")]
            log::info!("B2B: Starting proxy loop :)");

            let peer_address = match stream.peer_addr() {
                Ok(addr) => addr,
                Err(err) => {
                    log::info!("B2B: Could not read peer address ({err}), exiting thread");
                    return;
                }
            };

            while !tracker.is_shutting_down() {
                // first, forward all data we have.
                loop {
                    match local_receiver.recv_buf_with_flags() {
                        Ok(None) => break, // no more data to forward
                        Ok(Some((client_id, tag, flags, payload))) => {
                            if client_id == b2b_client_id {
                                log::info!(
                                    "Ignored message we probably sent earlier (same id), TAG: {tag:?}"
                                );
                                continue;
                            }

                            #[cfg(feature = "llmp_debug")]
                            log::info!(
                                "Fowarding message ({} bytes) via broker2broker connection",
                                payload.len()
                            );
                            // We got a new message! Forward...
                            if let Err(e) = send_tcp_msg(
                                &mut stream,
                                &TcpRemoteNewMessage {
                                    client_id,
                                    tag,
                                    flags,
                                    payload: payload.to_vec(),
                                },
                            ) {
                                log::info!(
                                    "Got error {e} while trying to forward a message to broker {peer_address}, exiting thread"
                                );
                                return;
                            }
                        }
                        Err(Error::ShuttingDown) => {
                            log::info!("Local broker is shutting down, exiting thread");
                            return;
                        }
                        Err(e) => panic!("Error reading from local page! {e}"),
                    }
                }

                // Then, see if we can receive something.
                // We set a timeout on the receive earlier.
                // This makes sure we will still forward our own stuff.
                // Forwarding happens between each recv, too, as simplification.
                // We ignore errors completely as they may be timeout, or stream closings.
                // Instead, we catch stream close when/if we next try to send.
                match recv_tcp_msg(&mut stream) {
                    Ok(val) => {
                        let msg: TcpRemoteNewMessage = val.try_into().expect(
                            "Illegal message received from broker 2 broker connection - shutting down.",
                        );

                        #[cfg(feature = "llmp_debug")]
                        log::info!(
                            "Fowarding incoming message ({} bytes) from broker2broker connection",
                            msg.payload.len()
                        );

                        // TODO: Could probably optimize this somehow to forward all queued messages between locks... oh well.
                        // Todo: somehow mangle in the other broker id? ClientId?
                        new_sender
                            .send_buf_with_flags(
                                msg.tag,
                                msg.flags | LLMP_FLAG_FROM_B2B,
                                &msg.payload,
                            )
                            .expect("B2B: Error forwarding message. Exiting.");
                    }
                    Err(e) => {
                        if tracker.is_shutting_down() {
                            return;
                        }
                        if let Error::OsError(e, ..) = e
                            && e.kind() == io::ErrorKind::UnexpectedEof
                        {
                            log::info!("Broker {peer_address} seems to have disconnected, exiting");
                            return;
                        }

                        #[cfg(feature = "llmp_debug")]
                        log::info!("Received no input, timeout or closed. Looping back up :)");
                    }
                }
            }
        })?;

        let ret = recv.recv().map_err(|err| {
            Error::unknown(format!(
                "Error launching background thread for b2b communcation: {err:?}"
            ))
        });

        #[cfg(feature = "llmp_debug")]
        log::info!("B2B: returning from loop. Success: {}", ret.is_ok());

        ret
    }

    /// handles a single tcp request in the current context.
    #[cfg(feature = "std")]
    fn handle_tcp_request(
        mut stream: TcpStream,
        request: &TcpRequest,
        next_client_id: &AtomicU32,
        sender: &mut LlmpSender<SHM, SP>,
        broker_shmem_description: &ShMemDescription,
        tracker: &Arc<ListenerTracker>,
    ) {
        match request {
            TcpRequest::ClientQuit { client_id } => {
                // todo search the ancestor_id and remove it.
                match Self::announce_client_exit(sender, client_id.0) {
                    Ok(()) => (),
                    Err(e) => log::info!("Error announcing client exit: {e:?}"),
                }
            }
            TcpRequest::LocalClientHello { shmem_description } => {
                let assigned_id = Self::reserve_client_id(next_client_id);
                if let Err(e) = Self::announce_new_client(sender, assigned_id, shmem_description) {
                    log::info!("Error forwarding client on map: {e:?}");
                    return;
                }

                if let Err(e) = send_tcp_msg(
                    &mut stream,
                    &TcpResponse::LocalClientAccepted {
                        client_id: assigned_id,
                    },
                ) {
                    log::info!("An error occurred sending via tcp {e}");
                }
            }
            TcpRequest::RemoteBrokerHello { hostname } => {
                log::info!("B2B new client: {hostname}");
                let assigned_id = Self::reserve_client_id(next_client_id);

                // TODO: Clean up broker ids.
                if send_tcp_msg(
                    &mut stream,
                    &TcpResponse::RemoteBrokerAccepted {
                        broker_id: BrokerId(assigned_id.0),
                    },
                )
                .is_err()
                {
                    log::info!("Error accepting broker, ignoring.");
                    return;
                }

                if let Ok(shmem_description) = Self::b2b_thread_on(
                    stream,
                    assigned_id,
                    broker_shmem_description,
                    Arc::clone(tracker),
                ) && Self::announce_new_client(sender, assigned_id, &shmem_description).is_err()
                {
                    log::info!("B2B: Error announcing client {shmem_description:?}");
                }
            }
        }
    }

    #[cfg(feature = "std")]
    /// Launches a thread using a listener socket, on which new clients may connect to this broker
    pub fn launch_listener(&mut self, listener: Listener) -> Result<thread::JoinHandle<()>, Error> {
        const LLMP_TCP_LISTENER_MAP_SIZE: usize = 64 * 1024;
        // Generous enough for loaded starts (e.g. allocating a 256 MiB map or serialized
        // `ServedShMem` RPCs); `LlmpBrokerInner::drop` interrupts active handshakes immediately via
        // `Shutdown::Both` rather than waiting for this timeout.
        const LLMP_TCP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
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
        let hostname = local_hostname();
        let broker_hello = TcpResponse::BrokerConnectHello {
            broker_shmem_description,
            hostname,
        };

        // Tcp out map sends small handshake/exit messages from background listener thread to foreground broker.
        let tracker = Arc::clone(&self.listener_tracker);
        let exit_guard = tracker.enter_thread()?;
        let mut listener_provider = self.shmem_provider.clone();
        let tcp_map_size = LLMP_CFG_INITIAL_MAP_SIZE.min(LLMP_TCP_LISTENER_MAP_SIZE);
        let raw_shmem = listener_provider.new_shmem(tcp_map_size)?;
        let tcp_reuse = if raw_shmem.map_size() == tcp_map_size {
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

        let spawn_res = thread::Builder::new()
            .name("llmp_listener".into())
            .spawn(move || {
                // Keep `_exit_guard` declared first so `listener` and `tcp_incoming_sender` drop
                // before `active` reaches 0 (allowing immediate port rebind after `Drop`).
                let _exit_guard = exit_guard;
                let listener = listener;
                // Create a new ShMemProvider for this background thread.
                let mut shmem_provider_bg = SP::new().unwrap();

                let tcp_shmem = shmem_provider_bg
                    .shmem_from_description(tcp_out_shmem_description)
                    .unwrap();
                let mut tcp_incoming_sender =
                    LlmpSender::on_existing_shmem(shmem_provider_bg, tcp_shmem, None).unwrap();

                while !tracker.is_shutting_down() {
                    match listener.accept() {
                        Ok(ListenerStream::Tcp(mut stream, addr)) => {
                            let _stream_guard = match tracker.track_stream(&stream) {
                                Ok(guard) => guard,
                                Err(Error::ShuttingDown) => break,
                                Err(err) => {
                                    log::warn!(
                                        "Failed to clone TCP stream for shutdown tracking: {err}"
                                    );
                                    continue;
                                }
                            };
                            if let Err(err) =
                                stream.set_read_timeout(Some(LLMP_TCP_HANDSHAKE_TIMEOUT))
                            {
                                log::warn!("Failed to set TCP listener read timeout: {err}");
                                continue;
                            }
                            if let Err(err) =
                                stream.set_write_timeout(Some(LLMP_TCP_HANDSHAKE_TIMEOUT))
                            {
                                log::warn!("Failed to set TCP listener write timeout: {err}");
                                continue;
                            }
                            log::info!(
                                "New connection: {:?}/{:?}",
                                addr,
                                stream.peer_addr().unwrap_or(addr)
                            );

                            // Send initial information, without anyone asking.
                            // This makes it a tiny bit easier to map the broker map for new Clients.
                            if let Err(e) = send_tcp_msg(&mut stream, &broker_hello) {
                                log::error!("Error sending initial hello: {e:?}");
                                continue;
                            }

                            let buf = match recv_tcp_msg(&mut stream) {
                                Ok(buf) => buf,
                                Err(e) => {
                                    log::error!("Error receving from tcp: {e:?}");
                                    continue;
                                }
                            };

                            let req = match buf.try_into() {
                                Ok(req) => req,
                                Err(e) => {
                                    log::error!("Could not deserialize tcp message: {e:?}");
                                    continue;
                                }
                            };

                            Self::handle_tcp_request(
                                stream,
                                &req,
                                &next_client_id,
                                &mut tcp_incoming_sender,
                                &broker_shmem_description,
                                &tracker,
                            );
                        }
                        Ok(ListenerStream::Empty()) => {}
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

        self.register_client_with_id(llmp_tcp_id, tcp_out_shmem, listener_provider);
        self.listener_wake_addrs.push(wake_addr);
        self.listeners.push(llmp_tcp_id);

        Ok(ret)
    }
}
