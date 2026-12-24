//! TCP wire protocol, framing, handshake helpers, and background listener shutdown tracking.

use alloc::{string::String, vec::Vec};
#[cfg(feature = "std")]
use alloc::{string::ToString, sync::Arc, vec};
#[cfg(feature = "std")]
use core::{
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
#[cfg(feature = "std")]
use std::{
    io::{self, Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    sync::{Condvar, Mutex, MutexGuard, PoisonError},
    thread,
};

use libafl_core::ClientId;
#[cfg(feature = "std")]
use libafl_core::{Error, IP_LOCALHOST, format};
#[cfg(all(unix, feature = "std"))]
#[cfg(not(any(target_os = "solaris", target_os = "illumos")))]
use nix::sys::socket;
use serde::{Deserialize, Serialize};
use shmem_providers::ShMemDescription;
#[cfg(feature = "std")]
use shmem_providers::{ShMem, ShMemProvider};

use crate::{BrokerId, Flags, Tag};
#[cfg(feature = "std")]
use crate::{LLMP_BIND_ADDR, LlmpSender};

/// This is for the server the broker will spawn.
/// If an `llmp` connection is local - use sharedmaps
/// or remote (`broker2broker`) - forwarded via tcp
#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum TcpRequest {
    /// We would like to be a local client.
    LocalClientHello {
        /// The sharedmem description of the connecting client.
        shmem_description: ShMemDescription,
    },
    /// We would like to establish a b2b connection.
    RemoteBrokerHello {
        /// The hostname of our broker, trying to connect.
        hostname: String,
    },
    /// Notify the broker the the othe side is dying so remove this client
    /// `client_id` is the pid of the very initial client
    ClientQuit {
        /// Tell the broker that remove the client with this `client_id`. `client_id` is equal to the one of event restarter
        client_id: ClientId,
    },
}

#[cfg(feature = "std")]
impl TryFrom<&Vec<u8>> for TcpRequest {
    type Error = Error;

    fn try_from(bytes: &Vec<u8>) -> Result<Self, Error> {
        Ok(postcard::from_bytes(bytes)?)
    }
}

#[cfg(feature = "std")]
impl TryFrom<Vec<u8>> for TcpRequest {
    type Error = Error;

    fn try_from(bytes: Vec<u8>) -> Result<Self, Error> {
        Ok(postcard::from_bytes(&bytes)?)
    }
}

/// Messages for broker 2 broker connection.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TcpRemoteNewMessage {
    // The client ID of the original broker
    pub(crate) client_id: ClientId,
    // The message tag
    pub(crate) tag: Tag,
    // The flags
    pub(crate) flags: Flags,
    // The actual content of the message
    pub(crate) payload: Vec<u8>,
}

#[cfg(feature = "std")]
impl TryFrom<&Vec<u8>> for TcpRemoteNewMessage {
    type Error = Error;

    fn try_from(bytes: &Vec<u8>) -> Result<Self, Error> {
        Ok(postcard::from_bytes(bytes)?)
    }
}

#[cfg(feature = "std")]
impl TryFrom<Vec<u8>> for TcpRemoteNewMessage {
    type Error = Error;

    fn try_from(bytes: Vec<u8>) -> Result<Self, Error> {
        Ok(postcard::from_bytes(&bytes)?)
    }
}

/// Responses for requests to the server.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum TcpResponse {
    /// After receiving a new connection, the broker immediately sends a Hello.
    BrokerConnectHello {
        /// The broker page a new local client can listen on
        broker_shmem_description: ShMemDescription,
        /// This broker's hostname
        hostname: String,
    },
    /// Notify the client on the other side that it has been accepted.
    LocalClientAccepted {
        /// The `ClientId` this client should send messages as.
        /// Mainly used for client-side deduplication of incoming messages
        client_id: ClientId,
    },
    /// Notify the remote broker has been accepted.
    RemoteBrokerAccepted {
        /// The broker id of this element
        broker_id: BrokerId,
    },
    /// Something went wrong when processing the request.
    Error {
        /// Error description
        description: String,
    },
}

#[cfg(feature = "std")]
impl TryFrom<&Vec<u8>> for TcpResponse {
    type Error = Error;

    fn try_from(bytes: &Vec<u8>) -> Result<Self, Error> {
        Ok(postcard::from_bytes(bytes)?)
    }
}

#[cfg(feature = "std")]
impl TryFrom<Vec<u8>> for TcpResponse {
    type Error = Error;

    fn try_from(bytes: Vec<u8>) -> Result<Self, Error> {
        Ok(postcard::from_bytes(&bytes)?)
    }
}

/// Abstraction for listeners
#[cfg(feature = "std")]
#[derive(Debug)]
pub enum Listener {
    /// Listener listening on `tcp`.
    Tcp(TcpListener),
}

/// A listener stream abstraction
#[cfg(feature = "std")]
#[derive(Debug)]
pub enum ListenerStream {
    /// Listener listening on `tcp`.
    Tcp(TcpStream, SocketAddr),
    /// No listener provided.
    Empty(),
}

#[cfg(feature = "std")]
impl Listener {
    pub(crate) fn accept(&self) -> Result<ListenerStream, io::Error> {
        match self {
            Listener::Tcp(inner) => match inner.accept() {
                Ok(res) => Ok(ListenerStream::Tcp(res.0, res.1)),
                Err(err) => Err(err),
            },
        }
    }
}

/// Bind to a tcp port on the [`LLMP_BIND_ADDR`] (local, or global)
/// on a given `port`.
/// Will set `SO_REUSEADDR` on unix.
#[cfg(feature = "std")]
pub(crate) fn tcp_bind(port: u16) -> Result<TcpListener, Error> {
    let listener = TcpListener::bind((LLMP_BIND_ADDR, port)).map_err(|err| {
        let err_msg = format!("Failed to bind to port {port}: {err}");
        Error::os_error(err, err_msg)
    })?;

    #[cfg(unix)]
    #[cfg(not(any(target_os = "solaris", target_os = "illumos")))]
    socket::setsockopt(&listener, socket::sockopt::ReuseAddr, &true)?;

    Ok(listener)
}

/// Send one message as `u32` len and `[u8;len]` bytes
#[cfg(feature = "std")]
pub fn send_tcp_msg<T>(stream: &mut TcpStream, msg: &T) -> Result<(), Error>
where
    T: Serialize,
{
    let msg = postcard::to_allocvec(msg)?;
    if msg.len() > u32::MAX as usize {
        return Err(Error::illegal_state(format!(
            "Trying to send message a tcp message > u32! (size: {})",
            msg.len()
        )));
    }

    #[cfg(feature = "llmp_debug")]
    log::trace!("LLMP TCP: Sending {} bytes", msg.len());

    let size_bytes = (msg.len() as u32).to_be_bytes();
    stream.write_all(&size_bytes)?;
    stream.write_all(&msg)?;

    #[cfg(feature = "llmp_debug")]
    log::trace!("LLMP TCP: Sending {} bytes finished.", msg.len());

    Ok(())
}

/// Maximum size, in bytes, we are willing to allocate for a single incoming
/// TCP message. Guards against a peer sending a bogus/huge size prefix and
/// forcing an oversized allocation before any real data has been validated.
#[cfg(feature = "std")]
const LLMP_TCP_MAX_MSG_LEN: u32 = 128 * 1024 * 1024;

/// Receive one message of `u32` len and `[u8; len]` bytes
#[cfg(feature = "std")]
pub fn recv_tcp_msg(stream: &mut TcpStream) -> Result<Vec<u8>, Error> {
    // Always receive one be u32 of size, then the command.

    #[cfg(feature = "llmp_debug")]
    log::trace!(
        "LLMP TCP: Waiting for packet... (Timeout: {:?})",
        stream.read_timeout().unwrap_or(None)
    );

    let mut size_bytes = [0_u8; 4];
    stream.read_exact(&mut size_bytes)?;
    let size = u32::from_be_bytes(size_bytes);

    if size > LLMP_TCP_MAX_MSG_LEN {
        return Err(Error::illegal_state(format!(
            "Refusing to allocate {size} bytes for an incoming TCP message (max {LLMP_TCP_MAX_MSG_LEN})"
        )));
    }

    let mut bytes = vec![0; size as usize];

    #[cfg(feature = "llmp_debug")]
    log::trace!("LLMP TCP: Receiving payload of size {size}");

    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}

#[cfg(feature = "std")]
pub(crate) struct BrokerHandshake {
    pub(crate) stream: TcpStream,
    pub(crate) broker_shmem_description: ShMemDescription,
}

#[cfg(feature = "std")]
pub(crate) fn tcp_connect_broker(port: u16) -> Result<BrokerHandshake, Error> {
    const CONNECT_RETRY_DELAY: Duration = Duration::from_millis(50);

    let mut stream = loop {
        match TcpStream::connect((IP_LOCALHOST, port)) {
            Ok(stream) => break stream,
            Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
                log::debug!("Connection refused on port {port}. Retrying...");
                thread::sleep(CONNECT_RETRY_DELAY);
            }
            Err(err) => return Err(Error::illegal_state(err.to_string())),
        }
    };
    log::info!("Connected to port {port}");

    let TcpResponse::BrokerConnectHello {
        broker_shmem_description,
        hostname: _,
    } = recv_tcp_msg(&mut stream)?.try_into()?
    else {
        return Err(Error::illegal_state("Received unexpected Broker Hello"));
    };

    Ok(BrokerHandshake {
        stream,
        broker_shmem_description,
    })
}

#[cfg(feature = "std")]
pub(crate) fn register_sender_over_tcp<SHM, SP>(
    stream: &mut TcpStream,
    sender: &mut LlmpSender<SHM, SP>,
) -> Result<(), Error>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    let client_hello_req = TcpRequest::LocalClientHello {
        shmem_description: sender.initial_shmem_description(),
    };
    send_tcp_msg(stream, &client_hello_req)?;

    let TcpResponse::LocalClientAccepted {
        client_id: client_sender_id,
    } = recv_tcp_msg(stream)?.try_into()?
    else {
        return Err(Error::illegal_state("Unexpected Response from Broker"));
    };

    sender.id = client_sender_id;
    let first_page = sender
        .out_shmems
        .first_mut()
        .ok_or_else(|| Error::illegal_state("LLMP sender has no initial shared map"))?;
    // # Safety
    // `first_page` is a freshly allocated `LlmpPage` owned by `sender` before any messages are sent.
    unsafe {
        (*first_page.page_mut()).sender_id = client_sender_id;
    }
    Ok(())
}

#[cfg(feature = "std")]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
struct StreamId(u64);

#[cfg(feature = "std")]
impl StreamId {
    fn next(&mut self) -> Self {
        let id = *self;
        self.0 = self.0.wrapping_add(1);
        id
    }
}

#[cfg(feature = "std")]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum ShutdownOutcome {
    AllStopped,
    TimedOut,
}

#[cfg(feature = "std")]
#[derive(Debug)]
struct TrackedStream {
    id: StreamId,
    stream: TcpStream,
}

#[cfg(feature = "std")]
#[derive(Debug, Default)]
pub(crate) struct ListenerState {
    pub(crate) active: usize,
    next_stream_id: StreamId,
    streams: Vec<TrackedStream>,
}

/// Coordinates clean shutdown of background TCP listener and B2B proxy threads on [`Drop`].
#[cfg(feature = "std")]
#[derive(Debug, Default)]
pub(crate) struct ListenerTracker {
    shutdown: AtomicBool,
    state: Mutex<ListenerState>,
    cvar: Condvar,
}

#[cfg(feature = "std")]
impl ListenerTracker {
    #[inline]
    pub(crate) fn lock_state(&self) -> MutexGuard<'_, ListenerState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[inline]
    pub(crate) fn is_shutting_down(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
    }

    pub(crate) fn enter_thread(self: &Arc<Self>) -> Result<ListenerExitGuard, Error> {
        let mut state = self.lock_state();
        if self.is_shutting_down() {
            return Err(Error::shutting_down());
        }
        state.active += 1;
        Ok(ListenerExitGuard(Arc::clone(self)))
    }

    /// Track `stream` so `shutdown_and_wait` immediately unblocks in-flight reads/writes.
    /// Returns [`Error::ShuttingDown`] if shutdown has already begun, or the I/O error if cloning
    /// the socket fails.
    pub(crate) fn track_stream(
        self: &Arc<Self>,
        stream: &TcpStream,
    ) -> Result<TrackedStreamGuard, Error> {
        let cloned = stream.try_clone()?;
        let mut state = self.lock_state();
        if self.is_shutting_down() {
            return Err(Error::shutting_down());
        }
        let id = state.next_stream_id.next();
        state.streams.push(TrackedStream { id, stream: cloned });
        Ok(TrackedStreamGuard {
            tracker: Arc::clone(self),
            id,
        })
    }

    pub(crate) fn shutdown_and_wait(
        &self,
        wake_addrs: &[SocketAddr],
        wake_timeout: Duration,
        wait_timeout: Duration,
    ) -> ShutdownOutcome {
        let streams = {
            let mut state = self.lock_state();
            self.shutdown.store(true, Ordering::Release);
            core::mem::take(&mut state.streams)
        };
        for tracked in streams {
            if let Err(err) = tracked.stream.shutdown(Shutdown::Both) {
                log::trace!("LLMP stream shutdown returned: {err}");
            }
        }
        for addr in wake_addrs {
            if let Err(err) = TcpStream::connect_timeout(addr, wake_timeout) {
                log::trace!("LLMP listener wake connect to {addr} returned: {err}");
            }
        }
        let (state, _) = self
            .cvar
            .wait_timeout_while(self.lock_state(), wait_timeout, |s| s.active > 0)
            .unwrap_or_else(PoisonError::into_inner);
        if state.active == 0 {
            ShutdownOutcome::AllStopped
        } else {
            ShutdownOutcome::TimedOut
        }
    }
}

#[cfg(feature = "std")]
pub(crate) struct ListenerExitGuard(Arc<ListenerTracker>);

#[cfg(feature = "std")]
impl Drop for ListenerExitGuard {
    fn drop(&mut self) {
        let mut state = self.0.lock_state();
        debug_assert!(state.active > 0);
        state.active -= 1;
        if state.active == 0 {
            self.0.cvar.notify_all();
        }
    }
}

#[cfg(feature = "std")]
pub(crate) struct TrackedStreamGuard {
    tracker: Arc<ListenerTracker>,
    id: StreamId,
}

#[cfg(feature = "std")]
impl Drop for TrackedStreamGuard {
    fn drop(&mut self) {
        self.tracker
            .lock_state()
            .streams
            .retain(|s| s.id != self.id);
    }
}
