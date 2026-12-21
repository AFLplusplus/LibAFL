//! Network and local-socket transport for LLMP handshakes and full-duplex broker-to-broker (B2B) proxying.

#[cfg(feature = "std")]
use alloc::string::ToString;
#[cfg(feature = "std")]
use alloc::sync::Arc;
use alloc::{string::String, vec::Vec};
#[cfg(feature = "std")]
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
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
#[cfg(all(unix, feature = "std"))]
use std::{
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
};

use libafl_core::ClientId;
#[cfg(feature = "std")]
use libafl_core::IP_LOCALHOST;
#[cfg(feature = "std")]
use libafl_core::{Error, format};
#[cfg(all(unix, feature = "std"))]
#[cfg(not(any(target_os = "solaris", target_os = "illumos")))]
use nix::sys::socket;
use serde::{Deserialize, Serialize};
use shmem_providers::ShMemDescription;
#[cfg(feature = "std")]
use shmem_providers::{ShMem, ShMemProvider};

use crate::{BrokerId, Flags, Tag};
#[cfg(feature = "std")]
use crate::{LLMP_BIND_IP, LlmpSender};

/// Maximum size, in bytes, we are willing to allocate for a single incoming
/// framed transport message.
#[cfg(feature = "std")]
const LLMP_TCP_MAX_MSG_LEN: u32 = 128 * 1024 * 1024;

#[cfg(feature = "std")]
macro_rules! impl_postcard_try_from {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl TryFrom<&[u8]> for $ty {
                type Error = Error;

                fn try_from(bytes: &[u8]) -> Result<Self, Error> {
                    Ok(postcard::from_bytes(bytes)?)
                }
            }

            impl TryFrom<&Vec<u8>> for $ty {
                type Error = Error;

                fn try_from(bytes: &Vec<u8>) -> Result<Self, Error> {
                    Self::try_from(bytes.as_slice())
                }
            }

            impl TryFrom<Vec<u8>> for $ty {
                type Error = Error;

                fn try_from(bytes: Vec<u8>) -> Result<Self, Error> {
                    Self::try_from(bytes.as_slice())
                }
            }
        )+
    };
}

/// Handshake request sent by local clients or remote brokers over TCP/UDS.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum TcpRequest {
    /// Request to register as a local shared-memory client.
    LocalClientHello {
        /// The sharedmem description of the connecting client.
        shmem_description: ShMemDescription,
    },
    /// Request to establish a broker-to-broker (B2B) connection.
    RemoteBrokerHello {
        /// The hostname of the connecting broker.
        hostname: String,
    },
    /// Notify the broker that the client with `client_id` is exiting.
    ClientQuit {
        /// The `ClientId` to remove.
        client_id: ClientId,
    },
}

/// Wire message for broker-to-broker communication.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TcpRemoteNewMessage {
    /// The client ID on the originating broker.
    pub(crate) client_id: ClientId,
    /// The message tag.
    pub(crate) tag: Tag,
    /// The message flags.
    pub(crate) flags: Flags,
    /// The actual payload bytes.
    pub(crate) payload: Vec<u8>,
}

/// Zero-copy borrowed serialization/deserialization counterpart to [`TcpRemoteNewMessage`].
/// Produces identical `postcard` wire bytes without cloning or allocating `payload`.
#[cfg(feature = "std")]
#[derive(Serialize, Deserialize)]
pub(crate) struct TcpRemoteNewMessageRef<'a> {
    pub(crate) client_id: ClientId,
    pub(crate) tag: Tag,
    pub(crate) flags: Flags,
    #[serde(borrow)]
    pub(crate) payload: &'a [u8],
}

/// Responses for requests sent to a broker listener.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum TcpResponse {
    /// Immediately sent by the broker upon accepting a new connection.
    BrokerConnectHello {
        /// The broker page (or anchor page) a new local client can attach to.
        broker_shmem_description: ShMemDescription,
        /// This broker's hostname.
        hostname: String,
    },
    /// Notify a local client that it has been accepted.
    LocalClientAccepted {
        /// The `ClientId` assigned to this client.
        client_id: ClientId,
    },
    /// Notify a remote broker that it has been accepted.
    RemoteBrokerAccepted {
        /// The broker id assigned to this remote broker.
        broker_id: BrokerId,
    },
    /// Something went wrong when processing the request.
    Error {
        /// Error description.
        description: String,
    },
}

#[cfg(feature = "std")]
impl_postcard_try_from!(TcpRequest, TcpRemoteNewMessage, TcpResponse);

/// Abstraction for broker listeners (TCP and Unix domain sockets on Unix).
#[cfg(feature = "std")]
#[derive(Debug)]
pub enum Listener {
    /// Listener listening on TCP.
    Tcp(TcpListener),
    /// Listener listening on a Unix domain socket.
    #[cfg(unix)]
    Unix(UnixListener),
}

/// A listener stream abstraction.
#[cfg(feature = "std")]
#[derive(Debug)]
pub enum ListenerStream {
    /// Accepted TCP stream.
    Tcp(TcpStream, SocketAddr),
    /// Accepted Unix domain socket stream.
    #[cfg(unix)]
    Unix(UnixStream),
    /// No listener provided.
    Empty(),
}

#[cfg(feature = "std")]
impl Listener {
    pub(crate) fn accept(&self) -> Result<ListenerStream, io::Error> {
        match self {
            Listener::Tcp(inner) => inner
                .accept()
                .map(|(stream, addr)| ListenerStream::Tcp(stream, addr)),
            #[cfg(unix)]
            Listener::Unix(inner) => inner
                .accept()
                .map(|(stream, _)| ListenerStream::Unix(stream)),
        }
    }
}

/// Bind to a TCP port on the configured default [`LLMP_BIND_IP`].
/// Sets `SO_REUSEADDR` on Unix.
#[cfg(feature = "std")]
pub(crate) fn tcp_bind(port: u16) -> Result<TcpListener, Error> {
    tcp_bind_ip(LLMP_BIND_IP, port)
}

/// Bind to a TCP port on a specific [`IpAddr`].
#[cfg(feature = "std")]
pub(crate) fn tcp_bind_ip(ip: IpAddr, port: u16) -> Result<TcpListener, Error> {
    let listener = TcpListener::bind((ip, port)).map_err(|err| {
        let err_msg = format!("Failed to bind to {ip}:{port}: {err}");
        Error::os_error(err, err_msg)
    })?;

    #[cfg(unix)]
    #[cfg(not(any(target_os = "solaris", target_os = "illumos")))]
    socket::setsockopt(&listener, socket::sockopt::ReuseAddr, &true)?;

    Ok(listener)
}

/// Bind a Unix domain socket listener at `path`, removing any stale socket file first.
#[cfg(all(unix, feature = "std"))]
pub(crate) fn uds_bind(path: &Path) -> Result<UnixListener, Error> {
    use std::os::unix::fs::FileTypeExt;

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(Error::illegal_state(format!(
                    "Refusing to overwrite non-socket path {}",
                    path.display()
                )));
            }
            match UnixStream::connect(path) {
                Ok(_) => {
                    return Err(Error::illegal_state(format!(
                        "UDS socket {} is already in use by an active broker",
                        path.display()
                    )));
                }
                Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(path).map_err(|rm_err| {
                        let msg =
                            format!("Failed to remove stale UDS {}: {rm_err}", path.display());
                        Error::os_error(rm_err, msg)
                    })?;
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    let msg = format!("Failed to probe existing UDS {}: {err}", path.display());
                    return Err(Error::os_error(err, msg));
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            let msg = format!("Failed to inspect UDS path {}: {err}", path.display());
            return Err(Error::os_error(err, msg));
        }
    }
    UnixListener::bind(path).map_err(|err| {
        let msg = format!("Failed to bind UDS {}: {err}", path.display());
        Error::os_error(err, msg)
    })
}

/// Send one framed message (`be u32` length prefix + `postcard` payload) over any [`Write`]
/// stream in a **single** `write_all` syscall using a reusable framing buffer.
#[cfg(feature = "std")]
pub(crate) fn send_stream_msg_with_buf<W: Write, T: Serialize>(
    stream: &mut W,
    msg: &T,
    frame_buf: &mut Vec<u8>,
) -> Result<(), Error> {
    frame_buf.clear();
    frame_buf.extend_from_slice(&[0u8; 4]);
    let body = postcard::to_extend(msg, core::mem::take(frame_buf))?;
    *frame_buf = body;
    let payload_len = frame_buf.len() - 4;
    if payload_len > u32::MAX as usize {
        return Err(Error::illegal_state(format!(
            "Trying to send a framed message > u32! (size: {payload_len})"
        )));
    }
    frame_buf[..4].copy_from_slice(&(payload_len as u32).to_be_bytes());

    #[cfg(feature = "llmp_debug")]
    log::trace!("LLMP stream: Sending {payload_len} bytes");

    stream.write_all(frame_buf)?;

    #[cfg(feature = "llmp_debug")]
    log::trace!("LLMP stream: Sending {payload_len} bytes finished.");

    Ok(())
}

/// Send one framed message over any [`Write`] stream in a single syscall.
#[cfg(feature = "std")]
pub(crate) fn send_stream_msg<W: Write, T: Serialize>(
    stream: &mut W,
    msg: &T,
) -> Result<(), Error> {
    let mut frame_buf = Vec::new();
    send_stream_msg_with_buf(stream, msg, &mut frame_buf)
}

/// Send one message as `u32` len and `[u8; len]` bytes over a [`TcpStream`].
#[cfg(feature = "std")]
pub fn send_tcp_msg<T>(stream: &mut TcpStream, msg: &T) -> Result<(), Error>
where
    T: Serialize,
{
    send_stream_msg(stream, msg)
}

/// Receive one framed message (`be u32` len + payload) into a reusable buffer `buf`.
#[cfg(feature = "std")]
pub(crate) fn recv_stream_msg_into<R: Read>(
    stream: &mut R,
    buf: &mut Vec<u8>,
) -> Result<(), Error> {
    let mut size_bytes = [0_u8; 4];
    stream.read_exact(&mut size_bytes)?;
    let size = u32::from_be_bytes(size_bytes);

    if size > LLMP_TCP_MAX_MSG_LEN {
        return Err(Error::illegal_state(format!(
            "Refusing to allocate {size} bytes for an incoming TCP message (max {LLMP_TCP_MAX_MSG_LEN})"
        )));
    }

    let size_usize = size as usize;
    buf.clear();
    buf.resize(size_usize, 0);

    #[cfg(feature = "llmp_debug")]
    log::trace!("LLMP stream: Receiving payload of size {size}");

    stream.read_exact(buf)?;
    Ok(())
}

/// Receive one framed message from any [`Read`] stream.
#[cfg(feature = "std")]
pub(crate) fn recv_stream_msg<R: Read>(stream: &mut R) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    recv_stream_msg_into(stream, &mut bytes)?;
    Ok(bytes)
}

/// Receive one message of `u32` len and `[u8; len]` bytes from a [`TcpStream`].
#[cfg(feature = "std")]
pub fn recv_tcp_msg(stream: &mut TcpStream) -> Result<Vec<u8>, Error> {
    #[cfg(feature = "llmp_debug")]
    log::trace!(
        "LLMP TCP: Waiting for packet... (Timeout: {:?})",
        stream.read_timeout().unwrap_or(None)
    );
    recv_stream_msg(stream)
}

/// Handshake result containing the connected stream and broker entry-point shmem descriptor.
#[cfg(feature = "std")]
pub(crate) struct BrokerHandshake<S> {
    pub(crate) stream: S,
    pub(crate) broker_shmem_description: ShMemDescription,
}

#[cfg(feature = "std")]
fn receive_broker_hello<S: Read>(mut stream: S) -> Result<BrokerHandshake<S>, Error> {
    let TcpResponse::BrokerConnectHello {
        broker_shmem_description,
        hostname: _,
    } = recv_stream_msg(&mut stream)?.try_into()?
    else {
        return Err(Error::illegal_state("Received unexpected Broker Hello"));
    };

    Ok(BrokerHandshake {
        stream,
        broker_shmem_description,
    })
}

#[cfg(feature = "std")]
pub(crate) fn tcp_connect_broker(port: u16) -> Result<BrokerHandshake<TcpStream>, Error> {
    const CONNECT_RETRY_DELAY: Duration = Duration::from_millis(50);

    let stream = loop {
        match TcpStream::connect((IP_LOCALHOST, port)) {
            Ok(stream) => break stream,
            Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
                log::debug!("Connection refused on port {port}. Retrying...");
                thread::sleep(CONNECT_RETRY_DELAY);
            }
            Err(err) => return Err(Error::illegal_state(err.to_string())),
        }
    };
    if let Err(err) = stream.set_nodelay(true) {
        log::debug!("Failed to enable TCP_NODELAY: {err}");
    }
    log::info!("Connected to port {port}");
    receive_broker_hello(stream)
}

#[cfg(all(unix, feature = "std"))]
pub(crate) fn uds_connect_broker(path: &Path) -> Result<BrokerHandshake<UnixStream>, Error> {
    const CONNECT_RETRY_DELAY: Duration = Duration::from_millis(50);
    const MAX_CONNECT_WAIT: Duration = Duration::from_secs(30);

    let start = std::time::Instant::now();
    let stream = loop {
        match UnixStream::connect(path) {
            Ok(stream) => break stream,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                ) =>
            {
                if start.elapsed() >= MAX_CONNECT_WAIT {
                    let msg = format!(
                        "Timed out waiting for UDS broker {} after {MAX_CONNECT_WAIT:?}: {err}",
                        path.display()
                    );
                    return Err(Error::os_error(err, msg));
                }
                log::debug!(
                    "UDS connect to {} refused/not found. Retrying...",
                    path.display()
                );
                thread::sleep(CONNECT_RETRY_DELAY);
            }
            Err(err) => return Err(Error::illegal_state(err.to_string())),
        }
    };
    log::info!("Connected to UDS {}", path.display());
    receive_broker_hello(stream)
}

#[cfg(feature = "std")]
pub(crate) fn register_sender_over_stream<S, SHM, SP>(
    stream: &mut S,
    sender: &mut LlmpSender<SHM, SP>,
) -> Result<(), Error>
where
    S: Read + Write,
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    let client_hello_req = TcpRequest::LocalClientHello {
        shmem_description: sender.initial_shmem_description(),
    };
    send_stream_msg(stream, &client_hello_req)?;

    let TcpResponse::LocalClientAccepted {
        client_id: client_sender_id,
    } = recv_stream_msg(stream)?.try_into()?
    else {
        return Err(Error::illegal_state("Unexpected Response from Broker"));
    };

    sender.id = client_sender_id;
    let first_page = sender
        .out_shmems
        .first_mut()
        .ok_or_else(|| Error::illegal_state("LLMP sender has no initial shared map"))?;
    unsafe {
        (*first_page.page_mut()).sender_id = client_sender_id;
    }
    Ok(())
}

// --- Listener shutdown & stream tracking ---

#[cfg(feature = "std")]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub(crate) struct StreamId(u64);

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
pub(crate) enum WakeTarget {
    Tcp(SocketAddr),
    #[cfg(unix)]
    Unix(PathBuf),
}

#[cfg(feature = "std")]
#[derive(Debug)]
enum TrackedSocket {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

#[cfg(feature = "std")]
impl TrackedSocket {
    fn shutdown_both(&self) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.shutdown(Shutdown::Both),
            #[cfg(unix)]
            Self::Unix(s) => s.shutdown(Shutdown::Both),
        }
    }
}

#[cfg(feature = "std")]
#[derive(Debug)]
struct TrackedStream {
    id: StreamId,
    socket: TrackedSocket,
}

#[cfg(feature = "std")]
#[derive(Debug, Default)]
pub(crate) struct ListenerState {
    pub(crate) active: usize,
    next_stream_id: StreamId,
    streams: Vec<TrackedStream>,
}

/// Coordinates clean shutdown of background listener and B2B proxy threads on [`Drop`].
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

    pub(crate) fn track_stream(
        self: &Arc<Self>,
        stream: &TcpStream,
    ) -> Result<TrackedStreamGuard, Error> {
        let cloned = stream.try_clone()?;
        self.track_socket(TrackedSocket::Tcp(cloned))
    }

    #[cfg(unix)]
    pub(crate) fn track_unix_stream(
        self: &Arc<Self>,
        stream: &UnixStream,
    ) -> Result<TrackedStreamGuard, Error> {
        let cloned = stream.try_clone()?;
        self.track_socket(TrackedSocket::Unix(cloned))
    }

    fn track_socket(self: &Arc<Self>, socket: TrackedSocket) -> Result<TrackedStreamGuard, Error> {
        let mut state = self.lock_state();
        if self.is_shutting_down() {
            return Err(Error::shutting_down());
        }
        let id = state.next_stream_id.next();
        state.streams.push(TrackedStream { id, socket });
        Ok(TrackedStreamGuard {
            tracker: Arc::clone(self),
            id,
        })
    }

    pub(crate) fn shutdown_and_wait(
        &self,
        wake_targets: &[WakeTarget],
        wake_timeout: Duration,
        wait_timeout: Duration,
    ) -> ShutdownOutcome {
        let streams = {
            let mut state = self.lock_state();
            self.shutdown.store(true, Ordering::Release);
            core::mem::take(&mut state.streams)
        };
        for tracked in streams {
            if let Err(err) = tracked.socket.shutdown_both() {
                log::trace!("LLMP stream shutdown returned: {err}");
            }
        }
        for target in wake_targets {
            match target {
                WakeTarget::Tcp(addr) => {
                    if let Err(err) = TcpStream::connect_timeout(addr, wake_timeout) {
                        log::trace!("LLMP listener wake connect to {addr} returned: {err}");
                    }
                }
                #[cfg(unix)]
                WakeTarget::Unix(path) => {
                    if let Err(err) = UnixStream::connect(path) {
                        log::trace!(
                            "LLMP UDS listener wake connect to {} returned: {err}",
                            path.display()
                        );
                    }
                }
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

#[cfg(feature = "std")]
pub(crate) fn wake_addr_for_tcp(listener: &TcpListener) -> Result<SocketAddr, io::Error> {
    let mut addr = listener.local_addr()?;
    if addr.ip().is_unspecified() {
        let loopback = if addr.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        };
        addr.set_ip(loopback);
    }
    Ok(addr)
}
