//! TCP wire protocol, framing, handshake helpers, and background listener shutdown tracking.

use alloc::{string::String, vec::Vec};
#[cfg(feature = "std")]
use alloc::{string::ToString, sync::Arc};
#[cfg(feature = "std")]
use core::{
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
#[cfg(feature = "std")]
use std::{
    io::{self, IoSlice, Read, Write},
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
#[cfg(feature = "std")]
use serde::Serializer;
use serde::{Deserialize, Serialize};
use shmem_providers::ShMemDescription;
#[cfg(feature = "std")]
use shmem_providers::{ShMem, ShMemProvider};

use crate::{BrokerId, Flags, Tag};
#[cfg(feature = "std")]
use crate::{LLMP_BIND_ADDR, LlmpSender};

/// Maximum size, in bytes, we are willing to send or allocate for a single
/// framed TCP message. Guards against a peer sending a bogus/huge size prefix and
/// forcing an oversized allocation before any real data has been validated.
#[cfg(feature = "std")]
pub const LLMP_TCP_MAX_MSG_LEN: u32 = 128 * 1024 * 1024;

/// Byte length of the big-endian `u32` frame length prefix.
#[cfg(feature = "std")]
const FRAME_LEN_SIZE: usize = size_of::<u32>();

/// Maximum unsigned LEB128 varint length, in bytes, for an integer type `T`.
#[cfg(feature = "std")]
const fn varint_max<T>() -> usize {
    (size_of::<T>() * 8).div_ceil(7)
}

/// Maximum size, in bytes, sent or accepted for a single `TcpRequest` or `TcpResponse` handshake
/// frame.
#[cfg(feature = "std")]
pub(crate) const LLMP_TCP_MAX_HANDSHAKE_LEN: u32 = 64 * 1024;

/// Target capacity when shrinking reusable framing scratch buffers.
#[cfg(feature = "std")]
pub(crate) const LLMP_STREAM_BUF_SHRINK_TO: usize = 64 * 1024;

/// High-water mark above which reusable framing scratch buffers are shrunk back to
/// [`LLMP_STREAM_BUF_SHRINK_TO`].
#[cfg(feature = "std")]
const LLMP_STREAM_BUF_HIGH_WATER: usize = 1024 * 1024;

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
fn serialize_byte_slice<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_bytes(bytes)
}

/// Borrowed counterpart to [`TcpRemoteNewMessage`] with identical `postcard` wire format.
///
/// Borrows `payload` directly from the receive buffer on deserialization and encodes `payload` in
/// bulk via [`Serializer::serialize_bytes`] on serialization. Use
/// [`send_remote_msg_interruptible`] to stream `(header, payload)` directly without copying
/// `payload` into a framing buffer.
#[cfg(feature = "std")]
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct TcpRemoteNewMessageRef<'a> {
    pub(crate) client_id: ClientId,
    pub(crate) tag: Tag,
    pub(crate) flags: Flags,
    #[serde(borrow, serialize_with = "serialize_byte_slice")]
    pub(crate) payload: &'a [u8],
}

/// Wire prefix of [`TcpRemoteNewMessage`] preceding the raw `payload` bytes.
///
/// In `postcard`, `usize` serializes as an unsigned LEB128 varint, matching the length prefix
/// written by `serialize_bytes` and `Vec<u8>`'s `serialize_seq`.
#[cfg(feature = "std")]
#[derive(Serialize)]
struct TcpRemoteNewMessageHeader {
    client_id: ClientId,
    tag: Tag,
    flags: Flags,
    payload_len: usize,
}

#[cfg(feature = "std")]
impl TcpRemoteNewMessageRef<'_> {
    /// Upper bound on the frame length prefix plus `postcard` varints for `client_id`, `tag`,
    /// `flags`, and `payload.len()`.
    pub(crate) const MAX_ENCODED_HEADER_LEN: usize = FRAME_LEN_SIZE
        + varint_max::<ClientId>()
        + varint_max::<Tag>()
        + varint_max::<Flags>()
        + varint_max::<usize>();

    /// Encode the big-endian frame length prefix and `postcard` message header (excluding the raw
    /// `payload` bytes) into `buf`, rejecting frames whose encoded body exceeds `max_len`.
    fn encode_frame_header<'b>(
        &self,
        buf: &'b mut [u8; TcpRemoteNewMessageRef::<'static>::MAX_ENCODED_HEADER_LEN],
        max_len: u32,
    ) -> Result<&'b [u8], Error> {
        let header = TcpRemoteNewMessageHeader {
            client_id: self.client_id,
            tag: self.tag,
            flags: self.flags,
            payload_len: self.payload.len(),
        };
        let body_header_len = postcard::to_slice(&header, &mut buf[FRAME_LEN_SIZE..])?.len();
        let body_len = body_header_len
            .checked_add(self.payload.len())
            .and_then(|len| u32::try_from(len).ok())
            .filter(|&len| len <= max_len)
            .ok_or_else(|| {
                Error::illegal_state(format!(
                    "Refusing to send a framed message of {} bytes (max {max_len})",
                    body_header_len.saturating_add(self.payload.len())
                ))
            })?;
        buf[..FRAME_LEN_SIZE].copy_from_slice(&body_len.to_be_bytes());
        Ok(&buf[..FRAME_LEN_SIZE + body_header_len])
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
impl_postcard_try_from!(TcpRequest, TcpRemoteNewMessage, TcpResponse);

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

/// Clear and shrink a reusable framing buffer if its capacity exceeds the high-water mark.
///
/// Leaves `buf` untouched (including its initialized length) below the high-water mark so
/// subsequent [`recv_stream_msg_into`] calls avoid re-zeroing already-initialized bytes.
#[cfg(feature = "std")]
#[inline]
pub(crate) fn shrink_stream_buf(buf: &mut Vec<u8>) {
    if buf.capacity() > LLMP_STREAM_BUF_HIGH_WATER {
        buf.clear();
        buf.shrink_to(LLMP_STREAM_BUF_SHRINK_TO);
    }
}

#[cfg(feature = "std")]
#[inline]
fn clear_and_shrink_stream_buf(buf: &mut Vec<u8>) {
    buf.clear();
    if buf.capacity() > LLMP_STREAM_BUF_SHRINK_TO {
        buf.shrink_to(LLMP_STREAM_BUF_SHRINK_TO);
    }
}

/// Grow `buf` to hold at least `needed` total bytes (up to `max_total`), clamping exponential
/// doubling so it neither overshoots `max_total` nor crosses [`LLMP_STREAM_BUF_HIGH_WATER`] when
/// `needed` still fits within it (preventing grow-then-shrink thrashing while keeping byte-by-byte
/// growth amortized `O(1)`).
#[cfg(feature = "std")]
#[cold]
fn reserve_stream_buf(buf: &mut Vec<u8>, needed: usize, max_total: usize) {
    // Matches `Vec<u8>`'s minimum non-zero amortized capacity so `reserve` cannot overshoot a
    // tiny `max_total`.
    const MIN_NON_ZERO_CAP: usize = 8;

    debug_assert!(needed > buf.capacity() && needed <= max_total);
    let cap_limit = if needed <= LLMP_STREAM_BUF_HIGH_WATER {
        max_total.min(LLMP_STREAM_BUF_HIGH_WATER)
    } else {
        max_total
    };
    let doubled = buf
        .capacity()
        .saturating_mul(2)
        .max(needed)
        .max(MIN_NON_ZERO_CAP);
    if doubled > cap_limit {
        buf.reserve_exact(cap_limit - buf.len());
    } else {
        buf.reserve(needed - buf.len());
    }
}

/// `postcard` serialization flavor that appends into a borrowed `Vec<u8>` without exceeding
/// `max_total` bytes or moving the caller's buffer out on error.
#[cfg(feature = "std")]
struct BoundedVec<'a> {
    buf: &'a mut Vec<u8>,
    max_total: usize,
}

#[cfg(feature = "std")]
impl postcard::ser_flavors::Flavor for BoundedVec<'_> {
    type Output = ();

    #[inline]
    fn try_push(&mut self, data: u8) -> postcard::Result<()> {
        let needed = self
            .buf
            .len()
            .checked_add(1)
            .filter(|&n| n <= self.max_total)
            .ok_or(postcard::Error::SerializeBufferFull)?;
        if needed > self.buf.capacity() {
            reserve_stream_buf(self.buf, needed, self.max_total);
        }
        self.buf.push(data);
        Ok(())
    }

    #[inline]
    fn try_extend(&mut self, data: &[u8]) -> postcard::Result<()> {
        let needed = self
            .buf
            .len()
            .checked_add(data.len())
            .filter(|&n| n <= self.max_total)
            .ok_or(postcard::Error::SerializeBufferFull)?;
        if needed > self.buf.capacity() {
            reserve_stream_buf(self.buf, needed, self.max_total);
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }

    #[inline]
    fn finalize(self) -> postcard::Result<Self::Output> {
        Ok(())
    }
}

/// Serialize `msg` with a big-endian `u32` length prefix into `frame_buf` (stopping at `max_len`
/// encoded payload bytes) and write it in a single `write_all` call without shrinking `frame_buf`.
#[cfg(feature = "std")]
fn encode_and_send_frame<T, W>(
    stream: &mut W,
    msg: &T,
    frame_buf: &mut Vec<u8>,
    max_len: u32,
) -> Result<(), Error>
where
    T: Serialize + ?Sized,
    W: Write,
{
    let max_total = (max_len as usize).saturating_add(FRAME_LEN_SIZE);
    frame_buf.clear();
    if FRAME_LEN_SIZE > frame_buf.capacity() {
        reserve_stream_buf(frame_buf, FRAME_LEN_SIZE, max_total);
    }
    frame_buf.extend_from_slice(&[0_u8; FRAME_LEN_SIZE]);
    match postcard::serialize_with_flavor(
        msg,
        BoundedVec {
            buf: frame_buf,
            max_total,
        },
    ) {
        Ok(()) => {}
        Err(postcard::Error::SerializeBufferFull) => {
            return Err(Error::illegal_state(format!(
                "Refusing to send a framed message exceeding {max_len} bytes"
            )));
        }
        Err(err) => return Err(err.into()),
    }
    let payload_len = frame_buf.len() - FRAME_LEN_SIZE;
    let payload_len_u32 = u32::try_from(payload_len)
        .ok()
        .filter(|&len| len <= max_len)
        .ok_or_else(|| {
            Error::illegal_state(format!(
                "Refusing to send a framed message of {payload_len} bytes (max {max_len})"
            ))
        })?;
    frame_buf[..FRAME_LEN_SIZE].copy_from_slice(&payload_len_u32.to_be_bytes());

    #[cfg(feature = "llmp_debug")]
    log::trace!("LLMP TCP: Sending {payload_len} bytes");

    stream.write_all(frame_buf)?;

    #[cfg(feature = "llmp_debug")]
    log::trace!("LLMP TCP: Sending {payload_len} bytes finished.");

    Ok(())
}

/// Send one framed message (`be u32` length prefix + `postcard` payload) over any [`Write`]
/// stream in a single `write_all` call using a reusable framing buffer, rejecting encoded payloads
/// larger than `max_len` without allocating past the limit.
#[cfg(feature = "std")]
pub(crate) fn send_stream_msg_with_limit<T, W>(
    stream: &mut W,
    msg: &T,
    frame_buf: &mut Vec<u8>,
    max_len: u32,
) -> Result<(), Error>
where
    T: Serialize,
    W: Write,
{
    let res = encode_and_send_frame(stream, msg, frame_buf, max_len);
    if res.is_err() {
        clear_and_shrink_stream_buf(frame_buf);
    } else {
        shrink_stream_buf(frame_buf);
    }
    res
}

/// Send one framed message (up to `max_len` encoded payload bytes) using a temporary buffer
/// without shrinking before drop.
#[cfg(feature = "std")]
pub(crate) fn send_stream_msg<T, W>(stream: &mut W, msg: &T, max_len: u32) -> Result<(), Error>
where
    T: Serialize + ?Sized,
    W: Write,
{
    let mut frame_buf = Vec::new();
    encode_and_send_frame(stream, msg, &mut frame_buf, max_len)
}

/// Send one message as `u32` len and `[u8; len]` bytes (up to [`LLMP_TCP_MAX_MSG_LEN`]).
#[cfg(feature = "std")]
pub fn send_tcp_msg<T>(stream: &mut TcpStream, msg: &T) -> Result<(), Error>
where
    T: Serialize + ?Sized,
{
    send_stream_msg(stream, msg, LLMP_TCP_MAX_MSG_LEN)
}

/// Outcome of [`send_remote_msg_interruptible`].
#[cfg(feature = "std")]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum SendOutcome {
    /// The complete frame (header and payload) was written.
    Sent,
    /// `should_stop` returned `true` before the frame finished writing.
    Stopped,
}

#[cfg(feature = "std")]
#[inline]
const fn is_retryable_write_err(kind: io::ErrorKind) -> bool {
    // On Winsock, `WSAETIMEDOUT` leaves a blocking TCP socket in an indeterminate state (and may
    // follow a partial `WSASend`), so never retry `TimedOut` on Windows.
    #[cfg(windows)]
    {
        matches!(kind, io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock)
    }
    #[cfg(not(windows))]
    {
        matches!(
            kind,
            io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        )
    }
}

/// Write `first` followed by `second` via vectored I/O while both remain non-empty, preserving
/// partial-write progress across retryable errors and polling `should_stop` between attempts.
///
/// Expects a blocking stream (optionally configured with a write timeout outside Windows) to avoid
/// busy-spinning on `WouldBlock`.
#[cfg(feature = "std")]
fn write_pair_interruptible<F, W>(
    stream: &mut W,
    mut first: &[u8],
    mut second: &[u8],
    should_stop: &mut F,
) -> io::Result<SendOutcome>
where
    F: FnMut() -> bool,
    W: Write,
{
    loop {
        let res = match (first.is_empty(), second.is_empty()) {
            (false, false) => stream.write_vectored(&[IoSlice::new(first), IoSlice::new(second)]),
            (false, true) => stream.write(first),
            (true, false) => stream.write(second),
            (true, true) => return Ok(SendOutcome::Sent),
        };
        match res {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ));
            }
            Ok(n) => {
                let from_first = n.min(first.len());
                first = &first[from_first..];
                second = &second[n - from_first..];
                if (!first.is_empty() || !second.is_empty()) && should_stop() {
                    return Ok(SendOutcome::Stopped);
                }
            }
            Err(err) if is_retryable_write_err(err.kind()) => {
                if should_stop() {
                    return Ok(SendOutcome::Stopped);
                }
            }
            Err(err) => return Err(err),
        }
    }
}

/// Send a [`TcpRemoteNewMessageRef`] without allocating or copying `payload`, encoding the frame
/// length prefix and `postcard` header into a stack buffer and writing `(header, payload)` via
/// vectored I/O.
///
/// Rejects frames whose encoded body exceeds `max_len` before writing any bytes.
#[cfg(feature = "std")]
pub(crate) fn send_remote_msg_interruptible<F, W>(
    stream: &mut W,
    msg: &TcpRemoteNewMessageRef<'_>,
    max_len: u32,
    mut should_stop: F,
) -> Result<SendOutcome, Error>
where
    F: FnMut() -> bool,
    W: Write,
{
    let mut header_buf = [0_u8; TcpRemoteNewMessageRef::MAX_ENCODED_HEADER_LEN];
    let header = msg.encode_frame_header(&mut header_buf, max_len)?;

    #[cfg(feature = "llmp_debug")]
    let body_len = header.len() - FRAME_LEN_SIZE + msg.payload.len();
    #[cfg(feature = "llmp_debug")]
    log::trace!("LLMP TCP: Sending {body_len} bytes");

    let outcome = write_pair_interruptible(stream, header, msg.payload, &mut should_stop)?;

    #[cfg(feature = "llmp_debug")]
    if outcome == SendOutcome::Sent {
        log::trace!("LLMP TCP: Sending {body_len} bytes finished.");
    }

    Ok(outcome)
}

#[cfg(feature = "std")]
fn prepare_recv_buf(
    size_bytes: [u8; FRAME_LEN_SIZE],
    buf: &mut Vec<u8>,
    max_len: u32,
) -> Result<u32, Error> {
    let size = u32::from_be_bytes(size_bytes);
    if size > max_len {
        clear_and_shrink_stream_buf(buf);
        return Err(Error::illegal_state(format!(
            "Refusing to allocate {size} bytes for an incoming TCP message (max {max_len})"
        )));
    }
    // Resize directly without clearing so already-initialized bytes are not re-zeroed.
    let size_usize = size as usize;
    let was_above_high_water = buf.capacity() > LLMP_STREAM_BUF_HIGH_WATER;
    if size_usize > buf.capacity() {
        reserve_stream_buf(buf, size_usize, max_len as usize);
    }
    buf.resize(size_usize, 0);
    if was_above_high_water && size_usize <= LLMP_STREAM_BUF_HIGH_WATER {
        buf.shrink_to(LLMP_STREAM_BUF_SHRINK_TO);
    }
    Ok(size)
}

/// Receive one framed message (`be u32` len + payload, up to `max_len` bytes) into `buf`.
///
/// Does not clear `buf` before resizing; clears and shrinks `buf` on error.
#[cfg(feature = "std")]
pub(crate) fn recv_stream_msg_into<R>(
    stream: &mut R,
    buf: &mut Vec<u8>,
    max_len: u32,
) -> Result<(), Error>
where
    R: Read,
{
    let mut size_bytes = [0_u8; FRAME_LEN_SIZE];
    if let Err(err) = stream.read_exact(&mut size_bytes) {
        clear_and_shrink_stream_buf(buf);
        return Err(err.into());
    }
    let size = prepare_recv_buf(size_bytes, buf, max_len)?;

    #[cfg(feature = "llmp_debug")]
    log::trace!("LLMP TCP: Receiving payload of size {size}");
    #[cfg(not(feature = "llmp_debug"))]
    let _ = size;

    if let Err(err) = stream.read_exact(buf) {
        clear_and_shrink_stream_buf(buf);
        return Err(err.into());
    }
    Ok(())
}

/// Outcome of [`recv_stream_msg_into_interruptible`].
#[cfg(feature = "std")]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum RecvOutcome {
    /// A complete frame was read into `buf`.
    Message,
    /// The peer closed the connection cleanly on a frame boundary.
    Eof,
    /// `should_stop` returned `true` after a partial read, interrupt, or read timeout.
    Stopped,
}

#[cfg(feature = "std")]
enum ReadExactOutcome {
    Complete,
    EofAtStart,
    Stopped,
}

#[cfg(feature = "std")]
fn unexpected_eof() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "failed to fill whole buffer")
}

/// Read until `buf` is completely filled, preserving partial progress across `Interrupted`,
/// `WouldBlock`, and `TimedOut` (unlike [`Read::read_exact`], which discards partial reads).
///
/// Expects a blocking stream configured with a read timeout to avoid busy-spinning on
/// `WouldBlock`.
#[cfg(feature = "std")]
fn read_exact_interruptible<F, R>(
    stream: &mut R,
    buf: &mut [u8],
    should_stop: &mut F,
) -> io::Result<ReadExactOutcome>
where
    F: FnMut() -> bool,
    R: Read,
{
    let mut filled = 0;
    while filled < buf.len() {
        match stream.read(&mut buf[filled..]) {
            Ok(0) if filled == 0 => return Ok(ReadExactOutcome::EofAtStart),
            Ok(0) => return Err(unexpected_eof()),
            Ok(n) => {
                filled += n;
                if filled < buf.len() && should_stop() {
                    return Ok(ReadExactOutcome::Stopped);
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                ) =>
            {
                if should_stop() {
                    return Ok(ReadExactOutcome::Stopped);
                }
            }
            Err(err) => return Err(err),
        }
    }
    Ok(ReadExactOutcome::Complete)
}

/// Receive one framed message into `buf`, retrying on `Interrupted` and polling `should_stop` on
/// partial reads and `WouldBlock`/`TimedOut` without discarding partial bytes already read.
#[cfg(feature = "std")]
pub(crate) fn recv_stream_msg_into_interruptible<F, R>(
    stream: &mut R,
    buf: &mut Vec<u8>,
    max_len: u32,
    mut should_stop: F,
) -> Result<RecvOutcome, Error>
where
    F: FnMut() -> bool,
    R: Read,
{
    let mut size_bytes = [0_u8; FRAME_LEN_SIZE];
    match read_exact_interruptible(stream, &mut size_bytes, &mut should_stop) {
        Ok(ReadExactOutcome::Complete) => {}
        Ok(ReadExactOutcome::EofAtStart) => {
            clear_and_shrink_stream_buf(buf);
            return Ok(RecvOutcome::Eof);
        }
        Ok(ReadExactOutcome::Stopped) => {
            clear_and_shrink_stream_buf(buf);
            return Ok(RecvOutcome::Stopped);
        }
        Err(err) => {
            clear_and_shrink_stream_buf(buf);
            return Err(err.into());
        }
    }

    let size = prepare_recv_buf(size_bytes, buf, max_len)?;

    #[cfg(feature = "llmp_debug")]
    log::trace!("LLMP TCP: Receiving payload of size {size}");
    #[cfg(not(feature = "llmp_debug"))]
    let _ = size;

    match read_exact_interruptible(stream, buf, &mut should_stop) {
        Ok(ReadExactOutcome::Complete) => Ok(RecvOutcome::Message),
        Ok(ReadExactOutcome::EofAtStart) => {
            clear_and_shrink_stream_buf(buf);
            Err(unexpected_eof().into())
        }
        Ok(ReadExactOutcome::Stopped) => {
            clear_and_shrink_stream_buf(buf);
            Ok(RecvOutcome::Stopped)
        }
        Err(err) => {
            clear_and_shrink_stream_buf(buf);
            Err(err.into())
        }
    }
}

/// Receive one framed message (up to `max_len` bytes) from any [`Read`] stream.
#[cfg(feature = "std")]
pub(crate) fn recv_stream_msg<R>(stream: &mut R, max_len: u32) -> Result<Vec<u8>, Error>
where
    R: Read,
{
    let mut bytes = Vec::new();
    recv_stream_msg_into(stream, &mut bytes, max_len)?;
    Ok(bytes)
}

/// Receive one message of `u32` len and `[u8; len]` bytes (up to [`LLMP_TCP_MAX_MSG_LEN`]).
#[cfg(feature = "std")]
pub fn recv_tcp_msg(stream: &mut TcpStream) -> Result<Vec<u8>, Error> {
    #[cfg(feature = "llmp_debug")]
    log::trace!(
        "LLMP TCP: Waiting for packet... (Timeout: {:?})",
        stream.read_timeout().unwrap_or(None)
    );
    recv_stream_msg(stream, LLMP_TCP_MAX_MSG_LEN)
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
    if let Err(err) = stream.set_nodelay(true) {
        log::debug!("Failed to enable TCP_NODELAY: {err}");
    }
    log::info!("Connected to port {port}");

    let broker_shmem_description =
        match TcpResponse::try_from(recv_stream_msg(&mut stream, LLMP_TCP_MAX_HANDSHAKE_LEN)?)? {
            TcpResponse::BrokerConnectHello {
                broker_shmem_description,
                hostname: _,
            } => broker_shmem_description,
            other => {
                return Err(Error::illegal_state(format!(
                    "Received unexpected Broker Hello: {other:?}"
                )));
            }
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
    send_stream_msg(stream, &client_hello_req, LLMP_TCP_MAX_HANDSHAKE_LEN)?;

    let client_sender_id =
        match TcpResponse::try_from(recv_stream_msg(stream, LLMP_TCP_MAX_HANDSHAKE_LEN)?)? {
            TcpResponse::LocalClientAccepted { client_id } => client_id,
            other => {
                return Err(Error::illegal_state(format!(
                    "Unexpected response from broker during client attach: {other:?}"
                )));
            }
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
impl TrackedStreamGuard {
    /// Shut down both halves of the tracked socket if it has not already been drained by
    /// [`ListenerTracker::shutdown_and_wait`].
    pub(crate) fn shutdown_both(&self) {
        let state = self.tracker.lock_state();
        if let Some(tracked) = state.streams.iter().find(|s| s.id == self.id)
            && let Err(err) = tracked.stream.shutdown(Shutdown::Both)
        {
            log::trace!("LLMP stream shutdown returned: {err}");
        }
    }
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
