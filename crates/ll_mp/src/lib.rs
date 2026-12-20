/*!
A library for low level message passing

To send new messages, the clients place a new message at the end of their
`client_out_mem`. If the current map is filled up, they place an end of page (`EOP`)
msg and alloc a new [`ShMem`].
Once the broker mapped this same page, it flags it as safe for unmapping.

```text
[client0]        [client1]    ...    [clientN]
  |                  |                 /
[client0_out] [client1_out] ... [clientN_out]
  |                 /                /
  |________________/                /
  |________________________________/
 \|/
[broker]
```

After the broker received a new message for clientN, (`clientN_out->current_id
!= last_message->message_id`) the broker will copy the message content to its
own, centralized page.

The clients periodically check (`current_broadcast_shmem->current_id !=
last_message->message_id`) for new incoming messages. If the page is filled up,
the broker instead creates a new page and places an end of page (`EOP`)
message in its queue. The `EOP` buf contains the new description to
access the shared map. The clients then switch over to read from that new
current map.

```text
[broker]
  |
[current_broadcast_shmem]
  |
  |___________________________________
  |_________________                  \
  |                 \                  \
  |                  |                  |
 \|/                \|/                \|/
[client0]        [client1]    ...    [clientN]
```

In the future, if we would need zero copy, the `current_broadcast_shmem` could instead
list the `client_out_shmem` ID an offset for each message. In that case, the clients
also need to create a new [`ShMem`] each time their bufs are filled up.


To use, you will have to create a broker using [`LlmpBroker::new()`].
Then, create some [`LlmpClient`]`s` in other threads and register them
with the main thread using [`LlmpBrokerInner::register_client`].
Finally, call [`LlmpBroker::loop_forever()`].

For broker2broker communication, all messages are forwarded via network sockets.

Check out the `llmp_test` example in ./examples, or build it with `cargo run --example llmp_test`.

*/
#![doc = include_str!("../README.md")]
/*! */
#![cfg_attr(feature = "document-features", doc = document_features::document_features!())]
#![no_std]
#![cfg_attr(not(test), warn(
    missing_debug_implementations,
    missing_docs,
    //trivial_casts,
    trivial_numeric_casts,
    unused_extern_crates,
    unused_import_braces,
    unused_qualifications,
    //unused_results
))]
#![cfg_attr(test, deny(
    missing_debug_implementations,
    missing_docs,
    //trivial_casts,
    trivial_numeric_casts,
    unused_extern_crates,
    unused_import_braces,
    unused_qualifications,
    unused_must_use,
    //unused_results
))]
#![cfg_attr(
    test,
    deny(
        bad_style,
        dead_code,
        improper_ctypes,
        non_shorthand_field_patterns,
        overflowing_literals,
        path_statements,
        patterns_in_fns_without_body,
        unconditional_recursion,
        unused,
        unused_allocation,
        unused_comparisons,
        unused_parens,
        while_true
    )
)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

#[cfg(all(feature = "std", not(target_has_atomic = "32")))]
compile_error!("ll_mp `std` requires 32-bit atomics");

#[cfg(feature = "std")]
mod anchor;
#[cfg(all(test, feature = "std"))]
mod unlink_tests;

#[cfg(feature = "std")]
use alloc::boxed::Box;
#[cfg(feature = "std")]
use alloc::string::ToString;
#[cfg(feature = "std")]
use alloc::sync::Arc;
use alloc::{string::String, vec, vec::Vec};
#[cfg(feature = "std")]
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(any(unix, feature = "std"))]
use core::sync::atomic::AtomicBool;
#[cfg(any(
    feature = "std",
    not(target_pointer_width = "64"),
    not(target_has_atomic = "64")
))]
use core::sync::atomic::AtomicU32;
#[cfg(any(target_pointer_width = "64", target_has_atomic = "64"))]
use core::sync::atomic::AtomicU64;
use core::{
    cell::Cell,
    cmp::max,
    fmt::Debug,
    hint,
    mem::size_of,
    num::{NonZeroU64, NonZeroUsize},
    ops::{BitAnd, BitOr, Not},
    ptr, slice,
    sync::atomic::{AtomicU16, Ordering, fence},
    time::Duration,
};
#[cfg(all(debug_assertions, feature = "llmp_debug", feature = "std"))]
use std::backtrace::Backtrace;
#[cfg(feature = "std")]
use std::{
    env,
    io::{self, Read, Write},
    net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs},
    sync::{Condvar, Mutex, MutexGuard, PoisonError, mpsc::channel},
    thread,
};

#[cfg(feature = "std")]
pub use anchor::UnlinkPolicy;
#[cfg(feature = "std")]
use anchor::{
    AnchorDescription, LlmpAnchorMap, OpenedAnchor, PruneTiming, UnlinkSenderState,
    generate_channel_id,
};
#[cfg(all(unix, feature = "alloc"))]
use exceptional::unix_signals::SignalHandler;
#[cfg(all(unix, feature = "alloc", not(miri)))]
use exceptional::unix_signals::setup_signal_handler;
#[cfg(all(unix, feature = "alloc"))]
use exceptional::unix_signals::{Signal, siginfo_t, ucontext_t};
#[cfg(all(windows, feature = "std"))]
use exceptional::windows_exceptions::{CtrlHandler, setup_ctrl_handler};
#[cfg(feature = "std")]
use libafl_core::IP_LOCALHOST;
use libafl_core::{ClientId, Error, format};
#[cfg(all(unix, feature = "std"))]
#[cfg(not(any(target_os = "solaris", target_os = "illumos")))]
use nix::sys::socket;
#[cfg(feature = "std")]
use no_std_time::current_time;
use serde::{Deserialize, Serialize};
use shmem_providers::{SHMEM_ALIGN, ShMem, ShMemDescription, ShMemId, ShMemProvider};
#[cfg(feature = "std")]
use tuple_list::tuple_list;

/// The max number of pages a client may have mapped that were not yet read by the broker
/// Usually, this value should not exceed `1`, else the broker cannot keep up with the amount of incoming messages.
/// Instead of increasing this value, you may consider sending new messages at a lower rate, else your Sender will eventually `OOM`.
const LLMP_CFG_MAX_PENDING_UNREAD_PAGES: usize = 3;
/// We'll start off with 256 megabyte maps per fuzzer client
#[cfg(not(feature = "llmp_small_maps"))]
const LLMP_CFG_INITIAL_MAP_SIZE: usize = 1 << 28;
/// If the `llmp_small_maps` feature is set, we start off with 1 meg.
#[cfg(feature = "llmp_small_maps")]
const LLMP_CFG_INITIAL_MAP_SIZE: usize = 1 << 20;
/// What byte count to align messages to
/// [`LlmpMsg`] sizes (including header) will always be rounded up to be a multiple of this value.
const LLMP_CFG_ALIGNNMENT: usize = 64;

/// A msg fresh from the press: No tag got sent by the user yet
const LLMP_TAG_UNSET: Tag = Tag(0xDEADAF);
/// This message should not exist yet. Some bug in unsafe code!
const LLMP_TAG_UNINITIALIZED: Tag = Tag(0xA143AF11);
/// The end of page message
/// When receiving this, a new sharedmap needs to be allocated.
const LLMP_TAG_END_OF_PAGE: Tag = Tag(0xAF1E0F1);
/// A new client for this broker got added.
const LLMP_TAG_NEW_SHM_CLIENT: Tag = Tag(0xC11E471);
/// A client wants to disconnect from this broker
const LLMP_TAG_CLIENT_EXIT: Tag = Tag(0xC11E472);
/// The sender on this map is exiting (if broker exits, clients should exit gracefully);
const LLMP_TAG_EXITING: Tag = Tag(0x13C5171);
/// Client gave up as the receiver/broker was too slow
const LLMP_SLOW_RECEIVER_PANIC: Tag = Tag(0x70051041);

/// Unused...
pub const LLMP_FLAG_INITIALIZED: Flags = Flags(0x0);
/// This message was compressed in transit
pub const LLMP_FLAG_COMPRESSED: Flags = Flags(0x1);
/// From another broker.
pub const LLMP_FLAG_FROM_B2B: Flags = Flags(0x2);
/// From another machine (with the `multi_machine` mode)
pub const LLMP_FLAG_FROM_MM: Flags = Flags(0x4);

/// Timt the broker 2 broker connection waits for incoming data,
/// before checking for own data to forward again.
#[cfg(feature = "std")]
const LLMP_B2B_BLOCK_TIME: Duration = Duration::from_secs(3);

/// If broker2broker is enabled, bind to public IP
#[cfg(all(feature = "std", feature = "llmp_bind_public"))]
const LLMP_BIND_ADDR: &str = "0.0.0.0";

/// If broker2broker is disabled, bind to localhost
#[cfg(all(feature = "std", not(feature = "llmp_bind_public")))]
const LLMP_BIND_ADDR: &str = "127.0.0.1";

/// An env var of this value indicates that the set value was a NULL PTR
#[cfg(feature = "std")]
const NULL_ENV_STR: &str = "_NULL";

/// Magic indicating that a got initialized correctly
const PAGE_INITIALIZED_MAGIC: u64 = 0x1A1A1A1A1A1A1AF1;

/// Magic indicating that a got deinitialized correctly, after use
const PAGE_DEINITIALIZED_MAGIC: u64 = 0xDEADC0FEAF1BEEF1;

/// First monotonic data-page sequence number assigned by [`LlmpSender::new`].
const FIRST_PAGE_SEQ: u64 = 1;

/// Size of a new page message, header, payload, and alignment
const EOP_MSG_SIZE: usize = llmp_align(size_of::<LlmpMsg>() + size_of::<LlmpPageLink>());
/// The header length of a llmp page in a shared map (until messages start)
const LLMP_PAGE_HEADER_LEN: usize = size_of::<LlmpPage>();

const _: () = assert!(
    LLMP_CFG_ALIGNNMENT.is_power_of_two() && LLMP_CFG_ALIGNNMENT >= align_of::<LlmpMsg>(),
    "LLMP_CFG_ALIGNNMENT must be a power of two and at least align_of::<LlmpMsg>() so padded message slots remain aligned"
);

/// Max payload length guaranteeing `next_shmem_size` never overflows `usize`.
const LLMP_MAX_ALLOC_BUF_LEN: usize = (1usize << (usize::BITS - 2))
    - LLMP_PAGE_HEADER_LEN
    - EOP_MSG_SIZE
    - size_of::<LlmpMsg>()
    - LLMP_CFG_ALIGNNMENT;

/// The llmp broker registers a signal handler for cleanups on `SIGINT`.
#[cfg(any(unix, all(windows, feature = "std")))]
static LLMP_SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);

/// TAGs used throughout llmp
#[repr(transparent)]
#[derive(Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Tag(pub u32);

impl Debug for Tag {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_fmt(format_args!("Tag({:X})", self.0))
    }
}

/// The broker ID, for broker 2 broker communication.
#[repr(transparent)]
#[derive(
    Debug, Default, Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
pub struct BrokerId(pub u32);
/// The flags, indicating, for example, enabled compression.
#[repr(transparent)]
#[derive(Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Flags(pub u32);

impl Debug for Flags {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_fmt(format_args!("Flags{:x}( ", self.0))?;
        // Initialized is the default value, no need to print.
        if *self & LLMP_FLAG_COMPRESSED == LLMP_FLAG_COMPRESSED {
            f.write_str("COMPRESSED")?;
        }
        if *self & LLMP_FLAG_FROM_B2B == LLMP_FLAG_FROM_B2B {
            f.write_str("FROM_B2B")?;
        }
        f.write_str(" )")
    }
}

impl BitAnd for Flags {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl BitOr for Flags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl Not for Flags {
    type Output = Self;

    fn not(self) -> Self::Output {
        Self(!self.0)
    }
}

/// The message ID, an ever-increasing number, unique only to a sharedmap/page.
#[cfg(target_pointer_width = "64")]
#[repr(transparent)]
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MessageId(u64);
/// The message ID, an ever-increasing number, unique only to a sharedmap/page.
#[cfg(not(target_pointer_width = "64"))]
#[repr(transparent)]
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MessageId(u32);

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
    client_id: ClientId,
    // The message tag
    tag: Tag,
    // The flags
    flags: Flags,
    // The actual content of the message
    payload: Vec<u8>,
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
    fn accept(&self) -> Result<ListenerStream, io::Error> {
        match self {
            Listener::Tcp(inner) => match inner.accept() {
                Ok(res) => Ok(ListenerStream::Tcp(res.0, res.1)),
                Err(err) => Err(err),
            },
        }
    }
}

/// Get sharedmem from a page, verifying minimum size and [`LlmpPage`] alignment
/// without forming a `&[u8]` or `&mut [u8]` slice over the mapping.
#[inline]
unsafe fn shmem2page_mut<SHM: ShMem>(afl_shmem: &mut SHM) -> *mut LlmpPage {
    let map_size = afl_shmem.map_size();
    assert!(
        map_size >= LLMP_PAGE_HEADER_LEN + EOP_MSG_SIZE,
        "Invalid LLMP ShMem size ({map_size})"
    );
    afl_shmem
        .as_mut_ptr_of::<LlmpPage>()
        .expect("Invalid LLMP ShMem alignment")
}

#[inline]
const unsafe fn llmp_page_messages_mut_ptr(page: *mut LlmpPage) -> *mut LlmpMsg {
    unsafe { page.byte_add(LLMP_PAGE_HEADER_LEN).cast::<LlmpMsg>() }
}

#[inline]
const unsafe fn llmp_msg_buf_mut_ptr(msg: *mut LlmpMsg) -> *mut u8 {
    unsafe { (msg as *mut u8).add(size_of::<LlmpMsg>()) }
}

#[inline]
fn checked_msg_page_offset<SHM: ShMem>(
    map: &LlmpSharedMap<SHM>,
    msg: *const LlmpMsg,
) -> Option<usize> {
    let offset = (msg as usize).checked_sub(unsafe { map.page() } as usize)?;
    (msg.is_aligned()
        && offset >= LLMP_PAGE_HEADER_LEN
        && offset.checked_add(size_of::<LlmpMsg>())? <= map.map_size)
        .then_some(offset)
}

#[inline]
fn llmp_msg_in_map<SHM: ShMem>(map: &LlmpSharedMap<SHM>, msg: *const LlmpMsg) -> bool {
    checked_msg_page_offset(map, msg).is_some()
}

#[inline]
const fn llmp_pad_len(msg_addr: usize, buf_len: usize) -> usize {
    const MASK: usize = LLMP_CFG_ALIGNNMENT - 1;
    let rem = ((msg_addr & MASK) + (size_of::<LlmpMsg>() & MASK) + (buf_len & MASK)) & MASK;
    buf_len + ((LLMP_CFG_ALIGNNMENT - rem) & MASK)
}

/// Align the page to `LLMP_CFG_ALIGNNMENT=64` bytes
#[inline]
const fn llmp_align(to_align: usize) -> usize {
    // check if we need to align first
    if LLMP_CFG_ALIGNNMENT == 0 {
        return to_align;
    }
    // Then do the alignment
    let modulo = to_align % LLMP_CFG_ALIGNNMENT;
    if modulo == 0 {
        to_align
    } else {
        to_align + LLMP_CFG_ALIGNNMENT - modulo
    }
}

/// Reads the stored message offset for the given `env_name` (by appending `_OFFSET`).
/// If the content of the env is `_NULL`, returns [`Option::None`].
#[cfg(feature = "std")]
#[inline]
fn msg_offset_from_env(env_name: &str) -> Result<Option<u64>, Error> {
    let msg_offset_str = env::var(format!("{env_name}_OFFSET"))?;
    Ok(if msg_offset_str == NULL_ENV_STR {
        None
    } else {
        Some(msg_offset_str.parse()?)
    })
}

/// Bind to a tcp port on the [`LLMP_BIND_ADDR`] (local, or global)
/// on a given `port`.
/// Will set `SO_REUSEADDR` on unix.
#[cfg(feature = "std")]
fn tcp_bind(port: u16) -> Result<TcpListener, Error> {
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

/// In case we don't have enough space, make sure the next page will be large
/// enough. For now, we want to have at least enough space to store 2 of the
/// largest messages we encountered (plus message one `new_page` message).
#[inline]
fn next_shmem_size(max_alloc: usize) -> usize {
    let min_needed = max_alloc
        .saturating_mul(2)
        .saturating_add(EOP_MSG_SIZE)
        .saturating_add(LLMP_PAGE_HEADER_LEN);
    max(min_needed, LLMP_CFG_INITIAL_MAP_SIZE - 1)
        .checked_next_power_of_two()
        .expect("next_shmem_size overflowed usize")
}

/// Whether [`llmp_page_init`] requires an uninitialized/deinitialized page or permits resetting
/// an already-initialized page in place.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum PageInitMode {
    Fresh,
    Reinit,
}

/// Initialize a new `llmp_page`. The size should be relative to
/// `llmp_page->messages`
///
/// # Safety
/// Will write to the raw SHM page header, should be safe for correct [`ShMem`] implementations
pub(crate) unsafe fn llmp_page_init<SHM: ShMem>(
    shmem: &mut SHM,
    sender_id: ClientId,
    channel_id: Option<NonZeroU64>,
    page_seq: u64,
    mode: PageInitMode,
) -> *mut LlmpPage {
    unsafe {
        #[cfg(feature = "llmp_debug")]
        log::trace!("llmp_page_init: shmem {shmem:?}");
        let map_size = shmem.map_size();
        let page = shmem2page_mut(shmem);
        if mode == PageInitMode::Fresh {
            assert!(
                (*page).magic.load_acquire() != PAGE_INITIALIZED_MAGIC,
                "Tried to initialize page {page:?} twice (for shmem {shmem:?})"
            );
        }

        // On targets without 64-bit atomics, order any prior `PAGE_DEINITIALIZED_MAGIC` store
        // before overwriting `channel_id`/`page_seq`, pairing with `try_existing_matching`'s
        // `Acquire` fence.
        #[cfg(not(target_has_atomic = "64"))]
        fence(Ordering::Release);
        (*page)
            .channel_id
            .store_relaxed(channel_id.map_or(0, NonZeroU64::get));
        (*page).page_seq.store_relaxed(page_seq);
        (*page).sender_id = sender_id;
        (*page).current_msg_id.store(0, Ordering::Relaxed);
        (*page).max_alloc_size = 0;
        // Don't forget to subtract our own header size
        (*page).size_total = map_size - LLMP_PAGE_HEADER_LEN;
        (*page).size_used = 0;
        let first_msg = llmp_page_messages_mut_ptr(page);
        (*first_msg).message_id = MessageId(0);
        (*first_msg).tag = LLMP_TAG_UNSET;
        (*page).receivers_left_count.store(0, Ordering::Relaxed);
        (*page).receivers_joined_count.store(0, Ordering::Relaxed);
        // Publish `magic` last with `Release` so readers probing a freshly allocated or
        // reused segment with `load_acquire` observe all header fields initialized.
        (*page).magic.store_release(PAGE_INITIALIZED_MAGIC);
        page
    }
}

/// Get the next pointer and make sure it's in the current page, and has enough space.
///
/// # Safety
/// Will dereference `last_msg`
#[inline]
unsafe fn llmp_next_msg_ptr_checked<SHM: ShMem>(
    map: &mut LlmpSharedMap<SHM>,
    last_msg: *const LlmpMsg,
    alloc_size: usize,
) -> Result<*mut LlmpMsg, Error> {
    let Some(last_off) = checked_msg_page_offset(map, last_msg) else {
        return Err(Error::illegal_state(
            "last_msg is misaligned or outside sharedmap bounds",
        ));
    };
    unsafe {
        let padded = (*last_msg).buf_len_padded;
        let next_off = usize::try_from(padded)
            .ok()
            .and_then(|p| last_off.checked_add(size_of::<LlmpMsg>())?.checked_add(p));
        let page = map.page_mut();
        if let Some(off) = next_off
            && off
                .checked_add(alloc_size)
                .is_some_and(|end| end <= map.map_size)
        {
            let next_ptr = page.byte_add(off).cast::<LlmpMsg>();
            if next_ptr.is_aligned() {
                return Ok(next_ptr);
            }
        }
        Err(Error::illegal_state(format!(
            "Inconsistent data on sharedmap, or Bug (next_off was {next_off:?}, page was {page:p})"
        )))
    }
}

/// Description of a shared map.
/// May be used to restore the map by id.
#[derive(Debug, Copy, Clone, Serialize, Deserialize)]
pub struct LlmpDescription {
    /// Info about the [`ShMem`] in use
    shmem: ShMemDescription,
    /// The last message sent or received, depnding on page type
    last_message_offset: Option<u64>,
    /// Anchor page and expected page identity for [`PageRetention::UnlinkAfter`] receivers.
    #[cfg(feature = "std")]
    anchor: Option<AnchorDescription>,
}

#[derive(Debug, Copy, Clone)]
/// Result of an LLMP Message hook
pub enum LlmpMsgHookResult {
    /// This has been handled in the broker. No need to forward.
    Handled,
    /// Forward this to the clients. We are not done here.
    ForwardToClients,
}

/// Message sent over the "wire"
#[derive(Debug, Copy, Clone)]
#[repr(C)]
pub struct LlmpMsg {
    /// A tag
    pub tag: Tag, //u32
    /// Sender of this message
    pub sender: ClientId, //u32
    /// ID of another Broker, for b2b messages
    pub broker: BrokerId, //u32
    /// flags, currently only used for indicating compression
    pub flags: Flags, //u32
    /// The message ID, unique per page
    pub message_id: MessageId, //u64 on 64 bit, else u32
    /// Buffer length as specified by the user
    pub buf_len: u64,
    /// (Actual) buffer length after padding
    // Padding makes sure the next msg is aligned.
    pub buf_len_padded: u64,
    /// The actual payload buf
    // We try to keep the start of buf 64-bit aligned!
    pub buf: [u8; 0],
}

/// The message we receive
impl LlmpMsg {
    /// Gets the buffer from a raw pointer to a message as a slice, with the correct length.
    ///
    /// # Safety
    /// `this` and its `buf_len` payload bytes must be valid, initialized, and not concurrently mutated.
    #[must_use]
    pub unsafe fn as_slice_raw<'a>(this: *const Self) -> &'a [u8] {
        unsafe {
            let ptr = (this as *const u8).add(size_of::<Self>());
            let len =
                usize::try_from((*this).buf_len).expect("LlmpMsg::buf_len exceeds usize::MAX");
            slice::from_raw_parts(ptr, len)
        }
    }

    /// Gets the buffer from a raw pointer to a message as a mutable slice, with the correct length.
    ///
    /// # Safety
    /// `this` and its `buf_len` payload bytes must be valid, initialized, and exclusively accessed.
    #[must_use]
    pub unsafe fn as_slice_mut_raw<'a>(this: *mut Self) -> &'a mut [u8] {
        unsafe {
            let ptr = (this as *mut u8).add(size_of::<Self>());
            let len =
                usize::try_from((*this).buf_len).expect("LlmpMsg::buf_len exceeds usize::MAX");
            slice::from_raw_parts_mut(ptr, len)
        }
    }

    #[inline]
    fn checked_buf_len<SHM: ShMem>(this: *const Self, map: &LlmpSharedMap<SHM>) -> Option<usize> {
        let offset = checked_msg_page_offset(map, this)?;
        let max_buf_len = (map.map_size - offset - size_of::<LlmpMsg>()) as u64;
        let (buf_len, buf_len_padded) = unsafe { ((*this).buf_len, (*this).buf_len_padded) };
        (buf_len <= buf_len_padded && buf_len_padded <= max_buf_len).then_some(buf_len as usize)
    }

    /// Gets the buffer from this message as slice, with the correct length.
    ///
    /// # Safety
    /// The message payload must be initialized and not concurrently mutated during `'a`.
    #[inline]
    pub unsafe fn try_as_slice<'a, SHM: ShMem>(
        &self,
        map: &'a LlmpSharedMap<SHM>,
    ) -> Result<&'a [u8], Error> {
        if let Some(len) = Self::checked_buf_len(ptr::from_ref(self), map) {
            let page_ptr = unsafe { map.page().cast::<u8>() };
            let buf_addr = (ptr::from_ref(self) as usize) + size_of::<Self>();
            Ok(unsafe { slice::from_raw_parts(page_ptr.with_addr(buf_addr), len) })
        } else {
            Err(Error::illegal_state(
                "Current message not in page. The sharedmap get tampered with or we have a BUG.",
            ))
        }
    }

    /// Gets the buffer from this message as mutable slice, with the correct length.
    ///
    /// # Safety
    /// The message payload must be initialized and exclusively accessed during `'a`.
    #[inline]
    pub unsafe fn try_as_slice_mut<'a, SHM: ShMem>(
        &mut self,
        map: &'a mut LlmpSharedMap<SHM>,
    ) -> Result<&'a mut [u8], Error> {
        if let Some(len) = Self::checked_buf_len(ptr::from_ref(self), map) {
            let page_ptr = unsafe { map.page_mut().cast::<u8>() };
            let buf_addr = (ptr::from_ref(self) as usize) + size_of::<Self>();
            Ok(unsafe { slice::from_raw_parts_mut(page_ptr.with_addr(buf_addr), len) })
        } else {
            Err(Error::illegal_state(
                "Current message not in page. The sharedmap get tampered with or we have a BUG.",
            ))
        }
    }

    /// Returns `true`, if the pointer is, indeed, in the page of this shared map.
    #[inline]
    pub fn in_shmem<SHM: ShMem>(&self, map: &LlmpSharedMap<SHM>) -> bool {
        Self::checked_buf_len(ptr::from_ref(self), map).is_some()
    }
}

/// An Llmp instance
#[derive(Debug)]
pub enum LlmpConnection<HT, SHM, SP> {
    /// A broker and a thread using this tcp background thread
    IsBroker {
        /// The [`LlmpBroker`] of this [`LlmpConnection`].
        broker: LlmpBroker<HT, SHM, SP>,
    },
    /// A client, connected to the port
    IsClient {
        /// The [`LlmpClient`] of this [`LlmpConnection`].
        client: LlmpClient<SHM, SP>,
    },
}

impl<SHM, SP> LlmpConnection<(), SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    #[cfg(feature = "std")]
    /// Creates either a broker, if the tcp port is not bound, or a client, connected to this port.
    /// This will make a new connection to the broker if it ends up a client
    /// In that case this function will return its new [`ClientId`], too.
    pub fn on_port(shmem_provider: SP, port: u16) -> Result<Self, Error> {
        Self::on_port_with_page_retention(shmem_provider, port, PageRetention::KeepForever)
    }

    #[cfg(feature = "std")]
    /// Creates either a broker with the given [`PageRetention`] policy if the TCP port is not
    /// bound, or a client connected to this port.
    pub fn on_port_with_page_retention(
        shmem_provider: SP,
        port: u16,
        retention: PageRetention,
    ) -> Result<Self, Error> {
        retention.validate_for_tcp_broker()?;
        match tcp_bind(port) {
            Ok(listener) => {
                // We got the port. We are the broker! :)
                log::info!("We're the broker");

                let mut broker =
                    LlmpBroker::with_page_retention(shmem_provider, tuple_list!(), retention)?;
                let listener_thread = broker
                    .inner_mut()
                    .launch_listener(Listener::Tcp(listener))?;
                broker.inner_mut().listener_threads.push(listener_thread);
                Ok(LlmpConnection::IsBroker { broker })
            }
            Err(Error::OsError(e, ..)) if e.kind() == io::ErrorKind::AddrInUse => {
                // We are the client :)
                log::info!("We're the client (internal port already bound by broker, {e:#?})");
                let client = LlmpClient::create_attach_to_tcp(shmem_provider, port)?;
                let conn = LlmpConnection::IsClient { client };
                Ok(conn)
            }
            Err(e) => {
                log::error!("{e:?}");
                Err(e)
            }
        }
    }

    /// Creates a new broker on the given port
    #[cfg(feature = "std")]
    pub fn broker_on_port(shmem_provider: SP, port: u16) -> Result<Self, Error> {
        Ok(LlmpConnection::IsBroker {
            broker: LlmpBroker::create_attach_to_tcp(shmem_provider, tuple_list!(), port)?,
        })
    }

    /// Creates a new client on the given port
    /// This will make a new connection to the broker if it ends up a client
    /// In that case this function will return its new [`ClientId`], too.
    #[cfg(feature = "std")]
    pub fn client_on_port(shmem_provider: SP, port: u16) -> Result<Self, Error> {
        let client = LlmpClient::create_attach_to_tcp(shmem_provider, port)?;
        let conn = LlmpConnection::IsClient { client };
        Ok(conn)
    }
}

impl<MT, SHM, SP> LlmpConnection<MT, SHM, SP>
where
    MT: LlmpHookTuple<SHM, SP>,
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    /// Describe this in a reproducible fashion, if it's a client
    pub fn describe(&self) -> Result<LlmpClientDescription, Error> {
        Ok(match self {
            LlmpConnection::IsClient { client } => client.describe()?,
            LlmpConnection::IsBroker { .. } => todo!("Only client can be described atm."),
        })
    }

    /// Recreate an existing client from the stored description
    pub fn existing_client_from_description(
        shmem_provider: SP,
        description: &LlmpClientDescription,
    ) -> Result<LlmpConnection<MT, SHM, SP>, Error> {
        Ok(LlmpConnection::IsClient {
            client: LlmpClient::existing_client_from_description(shmem_provider, description)?,
        })
    }

    /// Sends the given buffer over this connection, no matter if client or broker.
    pub fn send_buf(&mut self, tag: Tag, buf: &[u8]) -> Result<(), Error> {
        match self {
            LlmpConnection::IsBroker { broker } => broker.inner.send_buf(tag, buf),
            LlmpConnection::IsClient { client } => client.send_buf(tag, buf),
        }
    }

    /// Send the `buf` with given `flags`.
    pub fn send_buf_with_flags(&mut self, tag: Tag, buf: &[u8], flags: Flags) -> Result<(), Error> {
        match self {
            LlmpConnection::IsBroker { broker } => {
                broker.inner.send_buf_with_flags(tag, flags, buf)
            }
            LlmpConnection::IsClient { client } => client.send_buf_with_flags(tag, flags, buf),
        }
    }
}

#[cfg(any(not(target_has_atomic = "64"), feature = "std"))]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) struct U64Halves {
    pub(crate) lo: u32,
    pub(crate) hi: u32,
}

#[cfg(any(not(target_has_atomic = "64"), feature = "std"))]
#[inline]
pub(crate) const fn split_u64(val: u64) -> U64Halves {
    let b = val.to_le_bytes();
    U64Halves {
        lo: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        hi: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
    }
}

#[cfg(not(target_has_atomic = "64"))]
#[inline]
pub(crate) const fn join_u64(halves: U64Halves) -> u64 {
    let lo = halves.lo.to_le_bytes();
    let hi = halves.hi.to_le_bytes();
    u64::from_le_bytes([lo[0], lo[1], lo[2], lo[3], hi[0], hi[1], hi[2], hi[3]])
}

/// A 64-bit atomic word in shared memory.
///
/// Uses a single `AtomicU64` when the target provides 64-bit atomics, and falls back to
/// two little-endian `AtomicU32` halves (load/store only, no CAS required) on targets
/// without 64-bit atomics such as 32-bit ARM Cortex-M.
#[derive(Debug)]
#[repr(C)]
pub struct AtomicPageU64 {
    #[cfg(target_has_atomic = "64")]
    inner: AtomicU64,
    #[cfg(not(target_has_atomic = "64"))]
    lo: AtomicU32,
    #[cfg(not(target_has_atomic = "64"))]
    hi: AtomicU32,
}

impl AtomicPageU64 {
    /// Load with `Acquire` ordering (loading the high half first on 32-bit-only targets to
    /// pair with release stores that write the high half last).
    #[inline]
    #[must_use]
    pub fn load_acquire(&self) -> u64 {
        #[cfg(target_has_atomic = "64")]
        {
            self.inner.load(Ordering::Acquire)
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            let hi = self.hi.load(Ordering::Acquire);
            let lo = self.lo.load(Ordering::Acquire);
            join_u64(U64Halves { lo, hi })
        }
    }

    /// Load with `Relaxed` ordering.
    #[inline]
    #[must_use]
    pub fn load_relaxed(&self) -> u64 {
        #[cfg(target_has_atomic = "64")]
        {
            self.inner.load(Ordering::Relaxed)
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            let lo = self.lo.load(Ordering::Relaxed);
            let hi = self.hi.load(Ordering::Relaxed);
            join_u64(U64Halves { lo, hi })
        }
    }

    /// Store with `Relaxed` ordering.
    #[inline]
    pub(crate) fn store_relaxed(&self, val: u64) {
        #[cfg(target_has_atomic = "64")]
        {
            self.inner.store(val, Ordering::Relaxed);
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            let halves = split_u64(val);
            self.lo.store(halves.lo, Ordering::Relaxed);
            self.hi.store(halves.hi, Ordering::Relaxed);
        }
    }

    /// Publish `val` with `Release` ordering (storing the high half last on 32-bit-only targets).
    #[inline]
    pub(crate) fn store_release(&self, val: u64) {
        #[cfg(target_has_atomic = "64")]
        {
            self.inner.store(val, Ordering::Release);
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            let halves = split_u64(val);
            self.lo.store(halves.lo, Ordering::Relaxed);
            self.hi.store(halves.hi, Ordering::Release);
        }
    }

    /// Overwrite `val` when invalidating a published word (storing the high half first on
    /// 32-bit-only targets so concurrent [`Self::load_acquire`] callers observe invalidation
    /// immediately).
    #[inline]
    pub(crate) fn store_clear_release(&self, val: u64) {
        #[cfg(target_has_atomic = "64")]
        {
            self.inner.store(val, Ordering::Release);
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            let halves = split_u64(val);
            self.hi.store(halves.hi, Ordering::Release);
            self.lo.store(halves.lo, Ordering::Release);
        }
    }
}

/// Controls how an [`LlmpSender`] or [`LlmpBroker`] retains sealed shared-memory pages.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum PageRetention {
    /// Never drop or unlink sealed pages so late-joining receivers can replay the full history.
    KeepForever,
    /// Prune and recycle sealed pages into an internal cache once every joined receiver has left.
    ///
    /// Intended for 1-to-1 channels (such as client-to-broker) where no new receivers attach to
    /// older pages.
    PruneWhenDrained,
    /// Unlink and drop sealed 1-to-many broadcast pages according to [`UnlinkPolicy`],
    /// publishing the oldest remaining live page through a small permanent anchor page.
    ///
    /// Evicted pages with any attached reader stay intact in the OS until that reader detaches,
    /// while slow or restarting receivers whose target page is gone jump forward to the anchor's
    /// oldest live page. Standard-size pages confirmed by the OS to have zero external mappings
    /// (`ShMem::is_sole_mapping`) may be reinitialized with a new monotonic `page_seq` for reuse.
    #[cfg(feature = "std")]
    UnlinkAfter(UnlinkPolicy),
}

#[cfg(feature = "std")]
impl PageRetention {
    /// Validate that this policy is safe for a broker accepting TCP client connections.
    ///
    /// Rejects [`PageRetention::PruneWhenDrained`] because a TCP listener advertises a single
    /// initial entry-point map to all late-joining or restarting clients, and validates the
    /// [`UnlinkPolicy`] bounds for [`PageRetention::UnlinkAfter`].
    pub fn validate_for_tcp_broker(&self) -> Result<(), Error> {
        match self {
            Self::KeepForever => Ok(()),
            Self::PruneWhenDrained => Err(Error::illegal_argument(
                "TCP broker listeners cannot use PageRetention::PruneWhenDrained; use KeepForever or UnlinkAfter",
            )),
            Self::UnlinkAfter(policy) => policy.validate(),
        }
    }
}

/// Contents of the share mem pages, used by llmp internally
#[derive(Debug)]
#[repr(C)]
pub struct LlmpPage {
    /// to check if this page got initialized properly (published last with `Release`)
    pub magic: AtomicPageU64,
    /// Unique non-zero channel identifier for `PageRetention::UnlinkAfter` ABA checks (`0` otherwise)
    pub channel_id: AtomicPageU64,
    /// Monotonic page sequence number within the channel for ABA checks and skip accounting
    pub page_seq: AtomicPageU64,
    /// The id of the sender
    pub sender_id: ClientId,
    /// Set to != 1 by the receiver, once it got mapped.
    /// It's not safe for the sender to unmap this page before
    /// (The os may have tidied up the memory when the receiver starts to map)
    pub receivers_joined_count: AtomicU16,
    /// Set to != 1 by the receiver, once it left again after joining.
    /// It's not safe for the sender to re-map this page before this is equal to `receivers_joined_count`
    pub receivers_left_count: AtomicU16,
    #[cfg(target_pointer_width = "64")]
    /// The current message ID
    /// It also servers to know whether the next message can be read or not.
    pub current_msg_id: AtomicU64,
    #[cfg(not(target_pointer_width = "64"))]
    /// The current message ID
    pub current_msg_id: AtomicU32,
    /// How much space is available on this page in bytes
    pub size_total: usize,
    /// How much space is used on this page in bytes
    pub size_used: usize,
    /// The maximum amount of bytes that ever got allocated on this page in one go.
    /// An inidactor of what to use as size for future pages
    pub max_alloc_size: usize,
    /// Pointer to the messages, from here on.
    pub messages: [LlmpMsg; 0],
}

const _: () = assert!(align_of::<LlmpPage>() <= SHMEM_ALIGN);

impl LlmpPage {
    #[inline]
    unsafe fn receiver_joined(this: *const Self) {
        let count = unsafe { &(*this).receivers_joined_count };
        #[cfg(target_has_atomic = "16")]
        count.fetch_add(1, Ordering::AcqRel);
        #[cfg(not(target_has_atomic = "16"))]
        count.store(
            count.load(Ordering::Acquire).wrapping_add(1),
            Ordering::Release,
        );
    }

    #[inline]
    unsafe fn receiver_join_if_unjoined(this: *const Self) {
        let count = unsafe { &(*this).receivers_joined_count };
        #[cfg(target_has_atomic = "16")]
        {
            count.fetch_max(1, Ordering::AcqRel);
        }
        #[cfg(not(target_has_atomic = "16"))]
        if count.load(Ordering::Acquire) == 0 {
            count.store(1, Ordering::Release);
        }
    }

    #[inline]
    unsafe fn receiver_left(this: *const Self) {
        let count = unsafe { &(*this).receivers_left_count };
        #[cfg(target_has_atomic = "16")]
        count.fetch_add(1, Ordering::AcqRel);
        #[cfg(not(target_has_atomic = "16"))]
        count.store(
            count.load(Ordering::Acquire).wrapping_add(1),
            Ordering::Release,
        );
    }
}

/// Message payload describing a shared map (used for new-client notices and inside [`LlmpPageLink`]).
/// This is an internal message!
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(C)]
pub(crate) struct LlmpPayloadSharedMapInfo {
    /// The map size
    pub map_size: usize,
    /// The id of this map, as a NUL-terminated C string
    pub shm_str: [u8; ShMemId::LEN],
}

impl LlmpPayloadSharedMapInfo {
    #[inline]
    #[must_use]
    const fn from_description(desc: ShMemDescription) -> Self {
        Self {
            map_size: desc.size,
            shm_str: *desc.id.as_array(),
        }
    }
}

/// Sequenced link to a data page (used for EOP messages and anchor slots).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(C)]
pub(crate) struct LlmpPageLink {
    /// Monotonic sequence number of this page within its channel.
    pub page_seq: u64,
    /// Target shared-memory descriptor.
    pub map: LlmpPayloadSharedMapInfo,
}

impl LlmpPageLink {
    #[inline]
    #[must_use]
    pub(crate) const fn from_description(page_seq: u64, desc: ShMemDescription) -> Self {
        Self {
            page_seq,
            map: LlmpPayloadSharedMapInfo::from_description(desc),
        }
    }

    #[cfg(feature = "std")]
    #[inline]
    #[must_use]
    pub(crate) fn to_description(self) -> ShMemDescription {
        ShMemDescription {
            id: ShMemId::from_array(&self.map.shm_str),
            size: self.map.map_size,
        }
    }
}

/// Expected page identity checked by [`LlmpSharedMap::try_existing_matching`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum ExpectedPage {
    /// Standard non-anchored page (`channel_id == 0`).
    Unanchored,
    /// Specific page belonging to a [`PageRetention::UnlinkAfter`] channel.
    #[cfg(feature = "std")]
    Anchored {
        channel_id: NonZeroU64,
        page_seq: u64,
    },
}

/// A rejected [`ShMem`] returned alongside the error so callers can release it cleanly.
pub(crate) struct RejectedShMem<SHM> {
    pub(crate) shmem: SHM,
    pub(crate) err: Error,
}

impl<SHM> RejectedShMem<SHM> {
    #[inline]
    pub(crate) fn release_into<SP: ShMemProvider<ShMem = SHM>>(mut self, sp: &mut SP) -> Error {
        sp.release_shmem(&mut self.shmem);
        self.err
    }
}

/// Message payload when a client got added
/// This is an internal message!
#[derive(Debug, Copy, Clone)]
#[repr(C)]
struct LlmpNewClientInfo {
    /// The client's initial shared map info
    pub map_info: LlmpPayloadSharedMapInfo,
    /// The [`ClientId`] atomically reserved for this client
    pub client_id: u32,
}

/// Message payload when a client got removed
/// This is an internal message!
#[derive(Debug, Copy, Clone)]
#[repr(C, align(8))]
struct LlmpClientExitInfo {
    /// The restarter process id of the client
    pub client_id: u32,
}

/// Per-policy runtime state owned by [`LlmpSender`].
#[derive(Debug)]
enum RetentionState<SHM> {
    KeepForever,
    /// Pages that all receivers have left, kept for reuse when still large enough so the OS does
    /// not have to zero and tear down pages on every rollover.
    PruneWhenDrained {
        unused_shmem_cache: Vec<LlmpSharedMap<SHM>>,
    },
    #[cfg(feature = "std")]
    UnlinkAfter(UnlinkSenderState<SHM>),
}

/// Sending end on a (unidirectional) sharedmap channel
#[derive(Debug)]
pub struct LlmpSender<SHM, SP> {
    /// ID of this sender.
    id: ClientId,
    /// Ref to the last message this sender sent on the last page.
    /// If null, a new page (just) started.
    last_msg_sent: *const LlmpMsg,
    /// A vec of page wrappers, each containing an initialized [`ShMem`]
    out_shmems: Vec<LlmpSharedMap<SHM>>,
    /// Policy and associated state controlling how sealed pages are retained, recycled, or unlinked.
    retention: RetentionState<SHM>,
    /// Sequence number assigned to the next allocated data page.
    next_page_seq: u64,
    /// True, if we allocatd a message, but didn't call [`Self::send()`] yet
    has_unsent_message: bool,
    /// Set when the current active page was exported via `to_env` or [`Self::describe`] for restart.
    handed_off: Cell<bool>,
    /// Type-erased `SP::release_shmem` hook so [`Drop`] needs no trait bounds on `LlmpSender`.
    release_fn: fn(&mut SP, &mut SHM),
    /// The sharedmem provider to get new sharaed maps if we're full
    shmem_provider: SP,
}

impl<SHM, SP> Drop for LlmpSender<SHM, SP> {
    fn drop(&mut self) {
        // Release active/sealed data pages before retention metadata so an anchor outlives them.
        if !self.handed_off.get() {
            for mut map in self.out_shmems.drain(..) {
                (self.release_fn)(&mut self.shmem_provider, &mut map.shmem);
            }
        }
        match &mut self.retention {
            RetentionState::KeepForever => {}
            RetentionState::PruneWhenDrained { unused_shmem_cache } => {
                for mut map in unused_shmem_cache.drain(..) {
                    (self.release_fn)(&mut self.shmem_provider, &mut map.shmem);
                }
            }
            #[cfg(feature = "std")]
            RetentionState::UnlinkAfter(state) => {
                debug_assert!(!self.handed_off.get());
                if let Some(mut cached) = state.reusable_page.take() {
                    (self.release_fn)(&mut self.shmem_provider, &mut cached.shmem);
                }
                (self.release_fn)(&mut self.shmem_provider, &mut state.anchor.shmem);
            }
        }
    }
}

/// An actor on the sending part of the shared map
impl<SHM, SP> LlmpSender<SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    fn from_parts(
        id: ClientId,
        shmem_provider: SP,
        first_map: LlmpSharedMap<SHM>,
        retention: RetentionState<SHM>,
        next_page_seq: u64,
    ) -> Self {
        Self {
            id,
            last_msg_sent: ptr::null_mut(),
            out_shmems: vec![first_map],
            retention,
            next_page_seq,
            has_unsent_message: false,
            handed_off: Cell::new(false),
            release_fn: SP::release_shmem,
            shmem_provider,
        }
    }

    /// Create a new [`LlmpSender`] using a given [`ShMemProvider`], `id`, and [`PageRetention`].
    pub fn new(
        mut shmem_provider: SP,
        id: ClientId,
        retention: PageRetention,
    ) -> Result<Self, Error> {
        enum RetentionPlan {
            KeepForever,
            PruneWhenDrained,
            #[cfg(feature = "std")]
            UnlinkAfter {
                policy: UnlinkPolicy,
                channel_id: NonZeroU64,
            },
        }

        #[cfg(feature = "llmp_debug")]
        log::info!(
            "PID: {:#?} Initializing LlmpSender {:#?}",
            std::process::id(),
            id
        );
        let plan = match retention {
            PageRetention::KeepForever => RetentionPlan::KeepForever,
            PageRetention::PruneWhenDrained => RetentionPlan::PruneWhenDrained,
            #[cfg(feature = "std")]
            PageRetention::UnlinkAfter(policy) => {
                policy.validate()?;
                RetentionPlan::UnlinkAfter {
                    policy,
                    channel_id: generate_channel_id(),
                }
            }
        };
        let channel_id = match &plan {
            #[cfg(feature = "std")]
            RetentionPlan::UnlinkAfter { channel_id, .. } => Some(*channel_id),
            RetentionPlan::KeepForever | RetentionPlan::PruneWhenDrained => None,
        };
        let first_map = LlmpSharedMap::new_with_identity(
            id,
            channel_id,
            FIRST_PAGE_SEQ,
            shmem_provider.new_shmem(LLMP_CFG_INITIAL_MAP_SIZE)?,
        );
        let (first_map, retention) = match plan {
            RetentionPlan::KeepForever => (first_map, RetentionState::KeepForever),
            RetentionPlan::PruneWhenDrained => (
                first_map,
                RetentionState::PruneWhenDrained {
                    unused_shmem_cache: Vec::new(),
                },
            ),
            #[cfg(feature = "std")]
            RetentionPlan::UnlinkAfter { policy, channel_id } => {
                let mut first_map = first_map;
                let initial_link =
                    LlmpPageLink::from_description(FIRST_PAGE_SEQ, first_map.description());
                let state =
                    UnlinkSenderState::new(&mut shmem_provider, policy, channel_id, initial_link)
                        .inspect_err(|_| shmem_provider.release_shmem(&mut first_map.shmem))?;
                (first_map, RetentionState::UnlinkAfter(state))
            }
        };

        Ok(Self::from_parts(
            id,
            shmem_provider,
            first_map,
            retention,
            FIRST_PAGE_SEQ + 1,
        ))
    }

    /// Connect to a broker on `port` and register a sender-only channel without mapping or
    /// joining the broker's broadcast page.
    #[cfg(feature = "std")]
    pub fn create_attach_to_tcp(shmem_provider: SP, port: u16) -> Result<Self, Error> {
        let mut handshake = tcp_connect_broker(port)?;
        let mut sender = Self::new(shmem_provider, ClientId(0), PageRetention::PruneWhenDrained)?;
        register_sender_over_tcp(&mut handshake.stream, &mut sender)?;
        Ok(sender)
    }

    /// Reattach to a vacant `out_shmem`, to with a previous sender stored the information in an env before.
    #[cfg(feature = "std")]
    pub fn on_existing_from_env(mut shmem_provider: SP, env_name: &str) -> Result<Self, Error> {
        let msg_sent_offset = msg_offset_from_env(env_name)?;
        let client_id = Self::client_id_from_env(env_name)?.unwrap_or_default();
        let existing = shmem_provider.existing_from_env(env_name)?;
        let mut ret = Self::on_existing_shmem(shmem_provider, existing, msg_sent_offset)?;
        ret.id = client_id;
        #[cfg(feature = "llmp_debug")]
        log::info!(
            "PID: {:#?} Initializing LlmpSender from on_existing_from_env {:#?}",
            std::process::id(),
            ret.id
        );
        Ok(ret)
    }

    /// Reattach to a vacant `out_shmem`.
    /// It is essential, that the receiver (or someone else) keeps a pointer to this map
    /// else reattach will get a new, empty page, from the OS, or fail.
    pub fn on_existing_shmem(
        mut shmem_provider: SP,
        current_out_shmem: SHM,
        last_msg_sent_offset: Option<u64>,
    ) -> Result<Self, Error> {
        #[cfg(feature = "std")]
        let current_out_shmem = match LlmpAnchorMap::try_open(current_out_shmem) {
            Ok(OpenedAnchor::Anchor(mut anchor)) => {
                shmem_provider.release_shmem(&mut anchor.shmem);
                return Err(Error::illegal_argument(
                    "Cannot attach LlmpSender to an LLMP anchor page",
                ));
            }
            Ok(OpenedAnchor::NotAnchor(shm)) => shm,
            Err(rejected) => return Err(rejected.release_into(&mut shmem_provider)),
        };
        let out_shmem =
            LlmpSharedMap::try_existing_matching(current_out_shmem, ExpectedPage::Unanchored)
                .map_err(|rejected| rejected.release_into(&mut shmem_provider))?;
        let expected_size_total = out_shmem.map_size - LLMP_PAGE_HEADER_LEN;
        // # Safety
        // `out_shmem` was validated as an initialized non-anchored `LlmpPage` above.
        let (size_used, client_id, page_seq) = unsafe {
            let page = out_shmem.page();
            (
                (*page).size_used,
                (*page).sender_id,
                (*page).page_seq.load_relaxed(),
            )
        };
        // Construct `Self` before validating header fields so `Drop` releases `out_shmem` on `Err`.
        let mut sender = Self::from_parts(
            client_id,
            shmem_provider,
            out_shmem,
            // drop pages to the broker if it already read them
            RetentionState::PruneWhenDrained {
                unused_shmem_cache: Vec::new(),
            },
            0,
        );
        sender.next_page_seq = page_seq
            .checked_add(1)
            .ok_or_else(|| Error::illegal_state("LLMP sender page_seq overflow"))?;
        if size_used > expected_size_total || !size_used.is_multiple_of(align_of::<LlmpMsg>()) {
            return Err(Error::illegal_state(format!(
                "Corrupted LLMP sender page size_used ({size_used} / {expected_size_total})"
            )));
        }
        if let Some(offset) = last_msg_sent_offset {
            sender.last_msg_sent = sender.out_shmems[0].msg_from_offset(offset)?;
        }

        #[cfg(feature = "llmp_debug")]
        log::info!(
            "PID: {:#?} Initializing LlmpSender from on_existing_shmem {:#?}",
            std::process::id(),
            client_id
        );
        Ok(sender)
    }

    /// For non zero-copy, we want to get rid of old pages with duplicate messages in the client
    /// eventually. This function sees if we can deallocate older pages.
    /// The broker would have informed us by setting the safe_to_unmap-flag.
    unsafe fn prune_old_pages(&mut self) {
        unsafe {
            // Exclude the current page; load `left` before `joined` (both Acquire) to avoid ABA.
            let old_pages = self.out_shmems.split_last_mut().unwrap().1;
            let mut unmap_until_excl = 0;
            for map in &*old_pages {
                let page = map.page();
                let left = (*page).receivers_left_count.load(Ordering::Acquire);
                if left == 0 {
                    break;
                }
                let joined = (*page).receivers_joined_count.load(Ordering::Acquire);
                debug_assert!(
                    left <= joined,
                    "LLMP page has more leaves ({left}) than joins ({joined})"
                );
                if joined != left {
                    break;
                }
                unmap_until_excl += 1;
            }

            if unmap_until_excl == 0
                && old_pages
                    .iter()
                    .filter(|map| (*map.page()).receivers_joined_count.load(Ordering::Acquire) == 0)
                    .count()
                    >= LLMP_CFG_MAX_PENDING_UNREAD_PAGES
            {
                // Looks like nobody is listening to our pages anymore! :/
                // The n old pages have not been touched yet.
                // We send one last information to the broker before quitting, if space remains on the current page.
                if !self.has_unsent_message
                    && let Some(msg) = self.alloc_next_if_space(0)
                {
                    (*msg).tag = LLMP_SLOW_RECEIVER_PANIC;
                    (*msg).flags = LLMP_FLAG_INITIALIZED;
                    self.send(msg, true).unwrap();
                }
                panic!(
                    "The receiver/broker could not process our sent llmp messages in time. Either we're sending too many messages too fast, the broker got stuck, or it crashed. Giving up."
                );
            }

            // Remove all maps that all receivers have left, move them to our unused pages cache.
            let RetentionState::PruneWhenDrained { unused_shmem_cache } = &mut self.retention
            else {
                return;
            };
            unused_shmem_cache.reserve(unmap_until_excl);
            for mut map in self.out_shmems.drain(..unmap_until_excl) {
                let page = map.page_mut();
                assert!(
                    (*page).magic.load_acquire() == PAGE_INITIALIZED_MAGIC,
                    "LLMP: Tried to free uninitialized shared map at addr {:#}!",
                    page as usize
                );
                (*page).magic.store_clear_release(PAGE_DEINITIALIZED_MAGIC);

                #[cfg(feature = "llmp_debug")]
                log::debug!("Moving unused map to cache: {map:?} {:x?}", map.page());
                unused_shmem_cache.push(map);
            }
        }
    }

    /// Unlink and drop sealed pages eligible for eviction under [`PageRetention::UnlinkAfter`].
    ///
    /// Returns the number of evicted pages. Inline fast path avoids an out-of-line call in
    /// `broker_once` for non-unlinking policies or when no sealed page can be evicted.
    #[cfg(feature = "std")]
    #[inline]
    pub fn prune_expired_pages(&mut self) -> usize {
        let RetentionState::UnlinkAfter(state) = &mut self.retention else {
            return 0;
        };
        if self.out_shmems.len().saturating_sub(1) <= state.policy.min_retained_pages {
            return 0;
        }
        state.prune_expired(
            &mut self.shmem_provider,
            &mut self.out_shmems,
            None,
            PruneTiming::Current,
        )
    }

    /// Grab an unused `LlmpSharedMap` from `unused_shmem_cache` or allocate a new map,
    /// if no suitable maps could be found.
    unsafe fn new_or_unused_shmem(
        &mut self,
        sender_id: ClientId,
        page_seq: u64,
        next_min_shmem_size: usize,
    ) -> Result<LlmpSharedMap<SHM>, Error> {
        unsafe {
            if let RetentionState::PruneWhenDrained { unused_shmem_cache } = &mut self.retention {
                // Find a cached shared map that all receivers have left (`left` loaded before `joined`).
                while let Some(pos) = unused_shmem_cache.iter().position(|cached_shmem| {
                    let page = cached_shmem.page();
                    let left = (*page).receivers_left_count.load(Ordering::Acquire);
                    let joined = (*page).receivers_joined_count.load(Ordering::Acquire);
                    debug_assert!(joined >= left);
                    left != 0 && joined == left
                }) {
                    let mut cached_shmem = unused_shmem_cache.swap_remove(pos);
                    if cached_shmem.map_size < next_min_shmem_size {
                        // Too small for `PruneWhenDrained` (allocation sizes never shrink there).
                        #[cfg(feature = "llmp_debug")]
                        log::info!("Dropping too small shmem {cached_shmem:?}");
                        self.shmem_provider.release_shmem(&mut cached_shmem.shmem);
                        continue;
                    }
                    #[cfg(feature = "llmp_debug")]
                    log::info!("Returning cached shmem {cached_shmem:?}");
                    cached_shmem.page = llmp_page_init(
                        &mut cached_shmem.shmem,
                        sender_id,
                        None,
                        page_seq,
                        PageInitMode::Fresh,
                    );
                    return Ok(cached_shmem);
                }
            }

            // No cached maps that fit our need, let's allocate a new one.
            Ok(LlmpSharedMap::new_with_identity(
                sender_id,
                None,
                page_seq,
                self.shmem_provider.new_shmem(next_min_shmem_size)?,
            ))
        }
    }

    /// listener about it using a EOP message.
    #[cold]
    #[inline(never)]
    unsafe fn handle_out_eop(
        &mut self,
        #[cfg(feature = "std")] pending_alloc: usize,
        #[cfg(not(feature = "std"))] _pending_alloc: usize,
    ) -> Result<(), Error> {
        unsafe {
            #[cfg(all(feature = "llmp_debug", feature = "std"))]
            {
                #[cfg(debug_assertions)]
                let bt = Backtrace::capture();
                #[cfg(not(debug_assertions))]
                let bt = "<n/a (release)>";
                let shm = self.out_shmems.last().unwrap();
                log::info!(
                    "LLMP_DEBUG: End of page reached for map {} with len {}, sending EOP, bt: {:?}",
                    shm.id,
                    shm.map_size,
                    bt
                );
            }

            let new_page_seq = self.next_page_seq;
            let after_page_seq = new_page_seq
                .checked_add(1)
                .ok_or_else(|| Error::illegal_state("LLMP sender exhausted u64 page_seq"))?;

            // Read metadata from the active page (never evicted by pruning).
            let old_map = self.out_shmems.last().unwrap().page();
            let old_max_alloc = (*old_map).max_alloc_size;
            let old_sender_id = (*old_map).sender_id;

            #[cfg(feature = "std")]
            let mut sealed_at_now = None;
            let mut new_map_shmem = match &mut self.retention {
                #[cfg(feature = "std")]
                RetentionState::UnlinkAfter(state) => {
                    let now = std::time::Instant::now();
                    sealed_at_now = Some(now);
                    // Evict expired or over-cap pages accounting for the active page being sealed
                    // so a sole-owner page is reused immediately without an extra spare segment.
                    let evicted = state.prune_expired(
                        &mut self.shmem_provider,
                        &mut self.out_shmems,
                        Some(now),
                        PruneTiming::BeforeSeal,
                    );
                    if evicted > 0 {
                        log::debug!("LLMP unlinked {evicted} expired page(s) before EOP");
                    }
                    // Size strictly from the pending allocation (floored at
                    // `LLMP_CFG_INITIAL_MAP_SIZE`) so one large message never latches huge pages.
                    let next_min_shmem_size = next_shmem_size(pending_alloc);
                    #[cfg(feature = "llmp_debug")]
                    log::info!("Next min ShMem Size {next_min_shmem_size}");
                    state.take_or_alloc(
                        &mut self.shmem_provider,
                        old_sender_id,
                        new_page_seq,
                        next_min_shmem_size,
                    )?
                }
                RetentionState::KeepForever | RetentionState::PruneWhenDrained { .. } => {
                    if matches!(self.retention, RetentionState::PruneWhenDrained { .. }) {
                        #[cfg(feature = "llmp_debug")]
                        log::debug!("LLMP DEBUG: pruning old pages");
                        self.prune_old_pages();
                    }
                    let next_min_shmem_size = next_shmem_size(old_max_alloc);
                    #[cfg(feature = "llmp_debug")]
                    log::info!("Next min ShMem Size {next_min_shmem_size}");
                    let mut map =
                        self.new_or_unused_shmem(old_sender_id, new_page_seq, next_min_shmem_size)?;
                    // Allocations may never shrink for non-unlinking senders:
                    // keep track of the max message size we allocated across maps.
                    (*map.page_mut()).max_alloc_size = old_max_alloc;
                    map
                }
            };
            let new_map = new_map_shmem.page_mut();

            #[cfg(feature = "llmp_debug")]
            log::info!("got new map at: {new_map:?}, max alloc: {old_max_alloc:?}");

            // New maps always start with 0 as message id -> No messages yet.
            (*new_map).current_msg_id.store(0, Ordering::Release);

            /* On the old map, place a last message linking to the new map for the clients
             * to consume */
            let out = self
                .alloc_eop()
                .inspect_err(|_| self.shmem_provider.release_shmem(&mut new_map_shmem.shmem))?;

            llmp_msg_buf_mut_ptr(out)
                .cast::<LlmpPageLink>()
                .write_unaligned(LlmpPageLink::from_description(
                    new_page_seq,
                    new_map_shmem.description(),
                ));

            /* Send the last msg (the EOP message) on the old buf */
            self.send(out, true)
                .inspect_err(|_| self.shmem_provider.release_shmem(&mut new_map_shmem.shmem))?;

            // Set the new page as current page.
            self.out_shmems.push(new_map_shmem);
            self.next_page_seq = after_page_seq;
            // We never sent a msg on the new buf */
            self.last_msg_sent = ptr::null_mut();
            self.handed_off.set(false);

            #[cfg(feature = "std")]
            if let (RetentionState::UnlinkAfter(state), Some(now)) =
                (&mut self.retention, sealed_at_now)
            {
                state.sealed_at.push(now);
                let evicted = state.prune_expired(
                    &mut self.shmem_provider,
                    &mut self.out_shmems,
                    Some(now),
                    PruneTiming::Current,
                );
                if evicted > 0 {
                    log::debug!("LLMP unlinked {evicted} expired page(s) after EOP");
                }
            }

            Ok(())
        }
    }

    /// Allocates the next space on this sender page
    pub fn alloc_next(&mut self, buf_len: usize) -> Result<*mut LlmpMsg, Error> {
        if buf_len > LLMP_MAX_ALLOC_BUF_LEN {
            return Err(Error::illegal_argument(format!(
                "Requested LLMP message size {buf_len} exceeds maximum {LLMP_MAX_ALLOC_BUF_LEN}"
            )));
        }
        if let Some(msg) = unsafe { self.alloc_next_if_space(buf_len) } {
            return Ok(msg);
        }

        /* no more space left! We'll have to start a new page */
        let pending_alloc = size_of::<LlmpMsg>() + buf_len + LLMP_CFG_ALIGNNMENT;
        unsafe {
            self.handle_out_eop(pending_alloc)?;
        }

        #[cfg(feature = "llmp_debug")]
        log::debug!("Handled out eop");

        match unsafe { self.alloc_next_if_space(buf_len) } {
            Some(msg) => Ok(msg),
            None => Err(Error::unknown(format!(
                "Error allocating {buf_len} bytes in shmap"
            ))),
        }
    }

    /// Cancel send of the next message, this allows us to allocate a new message without sending this one.
    /// # Safety
    /// They msg pointer may no longer be used after `cancel_send`
    pub unsafe fn cancel_send(&mut self, msg: *mut LlmpMsg) {
        unsafe {
            assert!(
                self.has_unsent_message,
                "cancel_send called with no unsent message"
            );
            let map = self.out_shmems.last_mut().unwrap();
            assert!(
                llmp_msg_in_map(map, msg),
                "cancel_send msg {msg:p} is misaligned or out of current map"
            );
            let page = map.page_mut();
            let padded = usize::try_from((*msg).buf_len_padded)
                .expect("invalid buf_len_padded in cancel_send");
            let step = padded
                .checked_add(size_of::<LlmpMsg>())
                .expect("cancel_send size overflow");
            (*msg).tag = LLMP_TAG_UNSET;
            (*page).size_used = (*page)
                .size_used
                .checked_sub(step)
                .expect("cancel_send size_used underflow");
            self.has_unsent_message = false;
        }
    }

    /// Shrinks the allocated [`LlmpMsg`] to a given size.
    ///
    /// # Safety
    /// The msg pointer will be dereferenced, if it's not `null`.
    pub unsafe fn shrink_alloced(
        &mut self,
        msg: *mut LlmpMsg,
        shrinked_len: usize,
    ) -> Result<(), Error> {
        unsafe {
            if msg.is_null() {
                return Err(Error::illegal_argument("Null msg passed to shrink_alloced"));
            } else if !self.has_unsent_message {
                return Err(Error::illegal_state(
                    "Called shrink_alloced, but the msg was not unsent",
                ));
            }

            let map = self.out_shmems.last_mut().unwrap();
            let Some(msg_off) = checked_msg_page_offset(map, msg) else {
                return Err(Error::illegal_argument(
                    "shrink_alloced msg is misaligned or not in current map",
                ));
            };
            let size_total = map.map_size - LLMP_PAGE_HEADER_LEN;
            let old_len_padded = usize::try_from((*msg).buf_len_padded)
                .ok()
                .filter(|&p| p <= size_total)
                .ok_or_else(|| {
                    Error::illegal_state("Corrupted buf_len_padded in shrink_alloced")
                })?;
            let old_buf_len = (*msg).buf_len;
            // Make sure the end of our msg is aligned.
            let buf_len_padded = (shrinked_len <= old_len_padded)
                .then(|| llmp_pad_len(msg as usize, shrinked_len))
                .filter(|&padded| padded <= old_len_padded)
                .ok_or_else(|| {
                    Error::illegal_argument(format!(
                        "Cannot shrink msg of size {old_buf_len} (padded: {old_len_padded}) to {shrinked_len}"
                    ))
                })?;
            if msg_off
                .checked_add(size_of::<LlmpMsg>() * 2)
                .and_then(|o| o.checked_add(buf_len_padded))
                .is_none_or(|end| end > map.map_size)
            {
                return Err(Error::illegal_argument(
                    "shrink_alloced trailing sentinel exceeds map bounds",
                ));
            }

            let page = map.page_mut();
            let size_used = (*page).size_used;
            let new_size_used = size_used
                .checked_sub(old_len_padded)
                .and_then(|s| s.checked_add(buf_len_padded))
                .filter(|&s| {
                    s.checked_add(size_of::<LlmpMsg>())
                        .is_some_and(|e| e <= size_total)
                })
                .ok_or_else(|| {
                    Error::illegal_state("Corrupted page size_used in shrink_alloced")
                })?;

            (*msg).buf_len = shrinked_len as u64;
            (*msg).buf_len_padded = buf_len_padded as u64;
            (*page).size_used = new_size_used;
            let next_msg = msg.byte_add(size_of::<LlmpMsg>() + buf_len_padded);
            (*next_msg).tag = LLMP_TAG_UNSET;

            Ok(())
        }
    }

    /// Allocates a message of the given size, tags it, and sends it off.
    pub fn send_buf(&mut self, tag: Tag, buf: &[u8]) -> Result<(), Error> {
        self.send_buf_with_flags(tag, LLMP_FLAG_INITIALIZED, buf)
    }

    /// Send a `buf` with the given `flags`.
    pub fn send_buf_with_flags(&mut self, tag: Tag, flags: Flags, buf: &[u8]) -> Result<(), Error> {
        // Make sure we don't reuse already allocated tags
        if tag == LLMP_TAG_NEW_SHM_CLIENT
            || tag == LLMP_TAG_END_OF_PAGE
            || tag == LLMP_TAG_UNINITIALIZED
            || tag == LLMP_TAG_UNSET
        {
            return Err(Error::unknown(format!(
                "Reserved tag supplied to send_buf ({tag:?})"
            )));
        }

        unsafe {
            let msg = self.alloc_next(buf.len())?;
            (*msg).tag = tag;
            (*msg).flags = flags;
            buf.as_ptr()
                .copy_to_nonoverlapping(llmp_msg_buf_mut_ptr(msg), buf.len());
            self.send(msg, true)
        }
    }

    /// Create this client on an existing map from the given description.
    /// Acquired with [`LlmpSender::describe`].
    pub fn on_existing_from_description(
        mut shmem_provider: SP,
        description: &LlmpDescription,
    ) -> Result<Self, Error> {
        let existing = shmem_provider.shmem_from_description(description.shmem)?;
        Self::on_existing_shmem(shmem_provider, existing, description.last_message_offset)
    }

    /// Send information that this client is exiting.
    /// The other side may free up all allocated memory.
    /// We are no longer allowed to send anything afterwards.
    pub fn send_exiting(&mut self) -> Result<(), Error> {
        self.handed_off.set(false);
        self.send_buf(LLMP_TAG_EXITING, &[])
    }
}

impl<SHM, SP> LlmpSender<SHM, SP>
where
    SHM: ShMem,
{
    /// ID of this sender.
    #[must_use]
    pub fn id(&self) -> ClientId {
        self.id
    }

    /// Borrow the underlying shared-memory provider.
    #[must_use]
    #[inline]
    pub const fn shmem_provider(&self) -> &SP {
        &self.shmem_provider
    }

    /// Set the ID of this sender.
    pub fn set_id(&mut self, id: ClientId) {
        self.id = id;
    }

    /// Description of the entry-point shared map that new receivers should attach to.
    ///
    /// Returns the permanent anchor page when using `PageRetention::UnlinkAfter`,
    /// and the oldest currently retained data page otherwise.
    #[must_use]
    pub fn initial_shmem_description(&self) -> ShMemDescription {
        #[cfg(feature = "std")]
        if let RetentionState::UnlinkAfter(state) = &self.retention {
            return state.anchor.description();
        }
        self.out_shmems.first().unwrap().description()
    }

    /// Completely reset the current sender map.
    /// Afterwards, no receiver should read from it at a different location.
    /// This is only useful if all connected llmp parties start over, for example after a crash.
    ///
    /// # Panics
    /// Panics if called on a `PageRetention::UnlinkAfter` sender, whose pages are initialized
    /// once and never reset in place while receivers may probe them.
    ///
    /// # Safety
    /// Only safe if you really really restart the page on everything connected
    /// No receiver should read from this page at a different location.
    pub unsafe fn reset(&mut self) {
        #[cfg(feature = "std")]
        assert!(
            !matches!(self.retention, RetentionState::UnlinkAfter(_)),
            "LlmpSender::reset is not supported for PageRetention::UnlinkAfter"
        );
        unsafe {
            let current_out_shmem = self.out_shmems.last_mut().unwrap();
            let page_seq = (*current_out_shmem.page()).page_seq.load_relaxed();
            current_out_shmem.page = llmp_page_init(
                &mut current_out_shmem.shmem,
                self.id,
                None,
                page_seq,
                PageInitMode::Reinit,
            );
            self.last_msg_sent = ptr::null_mut();
            self.has_unsent_message = false;
            self.handed_off.set(false);
        }
    }

    /// Reads the stored sender / client id for the given `env_name` (by appending `_CLIENT_ID`).
    /// If the content of the env is `_NULL`, returns [`Option::None`].
    #[cfg(feature = "std")]
    #[inline]
    fn client_id_from_env(env_name: &str) -> Result<Option<ClientId>, Error> {
        let client_id_str = env::var(format!("{env_name}_CLIENT_ID"))?;
        Ok(if client_id_str == NULL_ENV_STR {
            None
        } else {
            Some(ClientId(client_id_str.parse()?))
        })
    }

    /// Writes the `id` to an env var
    #[cfg(feature = "std")]
    fn client_id_to_env(env_name: &str, id: ClientId) {
        // TODO: Audit that the environment access only happens in single-threaded code.
        unsafe { env::set_var(format!("{env_name}_CLIENT_ID"), format!("{}", id.0)) };
    }

    /// Store the info to this sender to env.
    /// A new client can reattach to it using [`LlmpSender::on_existing_from_env()`].
    ///
    /// # Safety
    /// Writes to env variables and may only be done single-threaded.
    #[cfg(feature = "std")]
    pub unsafe fn to_env(&self, env_name: &str) -> Result<(), Error> {
        if matches!(self.retention, RetentionState::UnlinkAfter(_)) {
            return Err(Error::illegal_state(
                "Cannot export an UnlinkAfter LlmpSender to env for restart",
            ));
        }
        unsafe {
            let current_out_shmem = self.out_shmems.last().unwrap();
            current_out_shmem.write_to_env(env_name);
            Self::client_id_to_env(env_name, self.id);
            current_out_shmem.msg_to_env(self.last_msg_sent, env_name)?;
        }
        self.handed_off.set(true);
        Ok(())
    }

    /// Waits for this sender to be save to unmap.
    /// If a receiver is involved, this function should always be called.
    pub fn await_safe_to_unmap_blocking(&self) {
        #[cfg(feature = "std")]
        let mut ctr = 0_u16;
        loop {
            if self.safe_to_unmap() {
                return;
            }
            hint::spin_loop();
            // We log that we're looping -> see when we're blocking.
            #[cfg(feature = "std")]
            {
                ctr = ctr.wrapping_add(1);
                if ctr == 0 {
                    log::info!("Awaiting safe_to_unmap_blocking");
                }
            }
        }
    }

    /// If we are allowed to unmap this sender's current page.
    ///
    /// Always returns `true` under `PageRetention::UnlinkAfter`, because anchored receivers do
    /// not increment `receivers_joined_count` and rely on OS mapping reference counts instead.
    pub fn safe_to_unmap(&self) -> bool {
        #[cfg(feature = "std")]
        if matches!(self.retention, RetentionState::UnlinkAfter(_)) {
            return true;
        }
        let current_out_shmem = self.out_shmems.last().unwrap();
        unsafe {
            (*current_out_shmem.page())
                .receivers_joined_count
                .load(Ordering::Acquire)
                >= 1
        }
    }

    /// For debug purposes: Mark save to unmap, even though it might not have been read by a receiver yet.
    /// # Safety
    /// If this method is called, the page may be unmapped before it is read by any receiver.
    pub unsafe fn mark_safe_to_unmap(&mut self) {
        unsafe {
            let page = self.out_shmems.last_mut().unwrap().page_mut();
            LlmpPage::receiver_joined(page);
            LlmpPage::receiver_left(page);
        }
    }

    /// Intern: Special allocation function for `EOP` messages (and nothing else!)
    /// The normal alloc will fail if there is not enough space for `buf_len_padded + EOP`
    /// So if [`Self::alloc_next`] fails, create new page if necessary, use this function,
    /// place `EOP`, commit `EOP`, reset, alloc again on the new space.
    unsafe fn alloc_eop(&mut self) -> Result<*mut LlmpMsg, Error> {
        unsafe {
            let map = self.out_shmems.last_mut().unwrap();
            let size_total = map.map_size - LLMP_PAGE_HEADER_LEN;
            let page = map.page_mut();
            let last_msg = self.last_msg_sent;
            let size_used = (*page).size_used;
            assert!(
                size_used.is_multiple_of(align_of::<LlmpMsg>())
                    && size_used.saturating_add(EOP_MSG_SIZE) <= size_total,
                "PROGRAM ABORT : BUG: EOP does not fit or size_used misaligned! page {page:?}, size_used {size_used}, size_total {size_total}"
            );

            let ret: *mut LlmpMsg = if last_msg.is_null() {
                page.byte_add(LLMP_PAGE_HEADER_LEN + size_used)
                    .cast::<LlmpMsg>()
            } else {
                llmp_next_msg_ptr_checked(map, last_msg, EOP_MSG_SIZE)?
            };
            assert!(
                !self.has_unsent_message && (*ret).tag != LLMP_TAG_UNINITIALIZED,
                "Did not call send() on last message!"
            );

            let eop_len = size_of::<LlmpPageLink>() as u64;
            (*ret).buf_len = eop_len;

            // We don't need to pad the EOP message: it'll always be the last in this page.
            (*ret).buf_len_padded = eop_len;
            let next_id = if last_msg.is_null() {
                MessageId((*page).current_msg_id.load(Ordering::Relaxed) + 1)
            } else {
                MessageId((*last_msg).message_id.0 + 1)
            };
            (*ret).broker = BrokerId(0);
            (*ret).flags = LLMP_FLAG_INITIALIZED;
            (*ret).message_id = next_id;
            (*ret).tag = LLMP_TAG_END_OF_PAGE;
            (*page).size_used = size_used + EOP_MSG_SIZE;
            Ok(ret)
        }
    }

    /// Intern: Will return a ptr to the next msg buf, or None if map is full.
    /// Never call [`Self::alloc_next`] without either sending or cancelling the last allocated message for this page!
    /// There can only ever be up to one message allocated per page at each given time.
    unsafe fn alloc_next_if_space(&mut self, buf_len: usize) -> Option<*mut LlmpMsg> {
        debug_assert!(buf_len <= LLMP_MAX_ALLOC_BUF_LEN);
        unsafe {
            let map = self.out_shmems.last_mut().unwrap();
            let size_total = map.map_size - LLMP_PAGE_HEADER_LEN;
            let page = map.page_mut();
            let last_msg = self.last_msg_sent;

            assert!(
                !self.has_unsent_message,
                "Called alloc without calling send inbetween"
            );

            #[cfg(feature = "llmp_debug")]
            log::info!(
                "Allocating {} bytes on page {:?} / map {:?} (last msg: {:?})",
                buf_len,
                page,
                map.id.as_str(),
                last_msg
            );

            let size_used = (*page).size_used;
            assert!(
                size_used <= size_total && size_used.is_multiple_of(align_of::<LlmpMsg>()),
                "Corrupted LLMP page size_used ({size_used} / {size_total}) on page {page:p}"
            );

            let msg_addr = (page as usize) + LLMP_PAGE_HEADER_LEN + size_used;
            // Make sure the end of our msg is aligned.
            let buf_len_padded = llmp_pad_len(msg_addr, buf_len);
            let alloc_padded = size_of::<LlmpMsg>() + buf_len_padded;

            #[cfg(feature = "llmp_debug")]
            log::trace!(
                "{page:p} size_used={size_used:x} buf_len_padded={buf_len_padded:x} EOP_MSG_SIZE={EOP_MSG_SIZE:x} size_total={size_total}"
            );

            // For future allocs, keep track of the maximum (aligned) alloc size we used
            (*page).max_alloc_size = max((*page).max_alloc_size, alloc_padded);

            // We need enough space for the current page size_used + payload + padding
            if alloc_padded + EOP_MSG_SIZE > size_total - size_used {
                #[cfg(feature = "llmp_debug")]
                log::info!("LLMP: Page full.");
                return None;
            }

            let ret = page
                .byte_add(LLMP_PAGE_HEADER_LEN + size_used)
                .cast::<LlmpMsg>();

            /* We need to start with 1 for ids, as current message id is initialized
             * with 0... */
            let next_msg_id = if last_msg.is_null() {
                MessageId((*page).current_msg_id.load(Ordering::Relaxed) + 1)
            } else {
                let last_id = (*last_msg).message_id;
                if (*page).current_msg_id.load(Ordering::Relaxed) == last_id.0 {
                    MessageId(last_id.0 + 1)
                } else {
                    /* Oops, wrong usage! */
                    panic!(
                        "BUG: The current message never got committed using send! (page->current_msg_id {:?}, last_msg->message_id: {last_id:?})",
                        &raw const (*page).current_msg_id,
                    );
                }
            };
            (*ret).broker = BrokerId(0);
            (*ret).flags = LLMP_FLAG_INITIALIZED;
            (*ret).message_id = next_msg_id;
            (*ret).buf_len = buf_len as u64;
            (*ret).buf_len_padded = buf_len_padded as u64;
            (*page).size_used = size_used + alloc_padded;

            let next_sentinel = ret.byte_add(alloc_padded);
            (*next_sentinel).tag = LLMP_TAG_UNSET;
            (*ret).tag = LLMP_TAG_UNINITIALIZED;

            self.has_unsent_message = true;

            Some(ret)
        }
    }

    /// Commit the message last allocated by [`Self::alloc_next`] to the queue.
    /// After commiting, the msg shall no longer be altered!
    /// It will be read by the consuming threads (`broker->clients` or `client->broker`)
    /// If `overwrite_client_id` is `false`, the message's `sender` won't be touched (for broker forwarding)
    #[inline(never)] // Not inlined to make cpu-level reodering (hopefully?) improbable
    unsafe fn send(&mut self, msg: *mut LlmpMsg, overwrite_client_id: bool) -> Result<(), Error> {
        unsafe {
            assert!(
                !ptr::addr_eq(self.last_msg_sent, msg),
                "Message sent twice!"
            );
            let map = self.out_shmems.last_mut().unwrap();
            if !llmp_msg_in_map(map, msg) {
                return Err(Error::unknown(format!(
                    "Llmp Message {msg:?} is null or not in current page"
                )));
            }
            assert!(
                (*msg).tag != LLMP_TAG_UNSET,
                "No tag set on message with id {:?}",
                (*msg).message_id
            );
            // A client gets the sender id assigned to by the broker during the initial handshake.
            if overwrite_client_id {
                (*msg).sender = self.id;
            }
            let page = map.page_mut();

            let mid = (*page).current_msg_id.load(Ordering::Relaxed) + 1;
            (*msg).message_id.0 = mid;

            // Make sure all things have been written to the page, and commit the message to the page
            (*page).current_msg_id.store(mid, Ordering::Release);

            self.last_msg_sent = msg;
            self.has_unsent_message = false;

            log::debug!(
                "[{} - {:#x}] Send message with id {}",
                self.id.0,
                ptr::from_ref::<Self>(self) as u64,
                mid
            );

            Ok(())
        }
    }

    /// Snapshot this [`LlmpSender`]'s descriptor without transferring ownership.
    ///
    /// Unlike [`Self::describe`], this leaves the live sender responsible for releasing its shared
    /// memory on normal [`Drop`], making it suitable for periodic OOM-recovery checkpoints.
    pub fn snapshot_description(&self) -> Result<LlmpDescription, Error> {
        #[cfg(feature = "std")]
        if matches!(self.retention, RetentionState::UnlinkAfter(_)) {
            return Err(Error::illegal_state(
                "Cannot describe an UnlinkAfter LlmpSender for restart",
            ));
        }
        let map = self.out_shmems.last().unwrap();
        let last_message_offset = if self.last_msg_sent.is_null() {
            None
        } else {
            Some(unsafe { map.msg_to_offset(self.last_msg_sent) }?)
        };
        Ok(LlmpDescription {
            shmem: map.description(),
            last_message_offset,
            #[cfg(feature = "std")]
            anchor: None,
        })
    }

    /// Describe this [`LlmpClient`] in a way that it can be restored later, using [`Self::on_existing_from_description`].
    pub fn describe(&self) -> Result<LlmpDescription, Error> {
        let desc = self.snapshot_description()?;
        self.handed_off.set(true);
        Ok(desc)
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum ReceiverJoin {
    /// Register a new receiver on the page (increments `receivers_joined_count`).
    Fresh,
    /// Inherit a join slot previously handed off via `to_env` or `describe`.
    Inherit,
}

#[cfg(feature = "std")]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum SkipAccounting {
    /// Initial anchor attach: evictions before attaching are not counted as skipped.
    Discard,
    /// Restoring a saved page cursor: count pages skipped while jumping forward.
    Record,
}

/// Per-channel receiver bookkeeping: either hand-over-hand refcounted or anchored.
#[derive(Debug)]
enum ReceiverMode<SHM> {
    Refcounted {
        /// Cleared when handing off the join slot via `to_env` or [`LlmpReceiver::describe`].
        leave_on_drop: Cell<bool>,
        #[cfg(not(feature = "std"))]
        _phantom: core::marker::PhantomData<SHM>,
    },
    #[cfg(feature = "std")]
    Anchored {
        anchor: LlmpAnchorMap<SHM>,
        skipped_pages: u64,
    },
}

impl<SHM> ReceiverMode<SHM> {
    #[inline]
    fn refcounted_joined() -> Self {
        Self::Refcounted {
            leave_on_drop: Cell::new(true),
            #[cfg(not(feature = "std"))]
            _phantom: core::marker::PhantomData,
        }
    }

    #[inline]
    fn refcounted_unjoined() -> Self {
        Self::Refcounted {
            leave_on_drop: Cell::new(false),
            #[cfg(not(feature = "std"))]
            _phantom: core::marker::PhantomData,
        }
    }

    #[inline]
    fn leave_on_drop(&self) -> bool {
        match self {
            Self::Refcounted { leave_on_drop, .. } => leave_on_drop.get(),
            #[cfg(feature = "std")]
            Self::Anchored { .. } => false,
        }
    }

    #[inline]
    fn set_leave_on_drop(&self, leave: bool) {
        match self {
            Self::Refcounted { leave_on_drop, .. } => leave_on_drop.set(leave),
            #[cfg(feature = "std")]
            Self::Anchored { .. } => {}
        }
    }
}

/// Receiving end on a (unidirectional) sharedmap channel
#[derive(Debug)]
pub struct LlmpReceiver<SHM, SP> {
    /// Client Id of this receiver
    id: ClientId,
    /// Pointer to the last message received
    last_msg_recvd: *const LlmpMsg,
    /// Time we received the last message from this receiver
    #[cfg(feature = "std")]
    last_msg_time: Duration,
    /// The shmem provider
    shmem_provider: SP,
    /// current page. After EOP, this gets replaced with the new one
    current_recv_shmem: LlmpSharedMap<SHM>,
    /// Caches the highest msg id we've seen so far
    highest_msg_id: MessageId,
    /// Refcounted join slot or permanent [`PageRetention::UnlinkAfter`] anchor state.
    mode: ReceiverMode<SHM>,
    /// Type-erased `SP::release_shmem` hook so [`Drop`] needs no trait bounds on `LlmpReceiver`.
    release_fn: fn(&mut SP, &mut SHM),
}

impl<SHM, SP> Drop for LlmpReceiver<SHM, SP> {
    fn drop(&mut self) {
        if self.mode.leave_on_drop() {
            // # Safety
            // `self.current_recv_shmem` owns a valid non-null `page` mapping until `release_fn`
            // runs below, and `leave_on_drop` is true only while this receiver still owns an
            // un-transferred join slot on `page`.
            unsafe {
                LlmpPage::receiver_left(self.current_recv_shmem.page);
            }
        }
        // `LlmpReceiver` never owns/unlinks segment names; releasing always cleans up only this
        // receiver's local mapping/client handle (and respects `ServedShMemProvider::on_restart`).
        (self.release_fn)(&mut self.shmem_provider, &mut self.current_recv_shmem.shmem);
        #[cfg(feature = "std")]
        if let ReceiverMode::Anchored { anchor, .. } = &mut self.mode {
            (self.release_fn)(&mut self.shmem_provider, &mut anchor.shmem);
        }
    }
}

impl<SHM, SP> LlmpReceiver<SHM, SP> {
    /// Borrow the underlying shared-memory provider.
    #[must_use]
    #[inline]
    pub const fn shmem_provider(&self) -> &SP {
        &self.shmem_provider
    }

    /// Return the current broadcast page ID and the ID of the last consumed message.
    #[must_use]
    #[inline]
    pub fn recv_cursor(&self) -> (ShMemId, MessageId)
    where
        SHM: ShMem,
    {
        let last_msg_id = if self.last_msg_recvd.is_null() {
            MessageId(0)
        } else {
            // SAFETY: `self.last_msg_recvd` is either null or points to a validated `LlmpMsg`
            // inside `self.current_recv_shmem` (same invariant as `recv_checked`).
            unsafe { (*self.last_msg_recvd).message_id }
        };
        (self.current_recv_shmem.shmem.id(), last_msg_id)
    }
}

impl<SHM, SP> LlmpReceiver<SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    fn from_parts(
        id: ClientId,
        shmem_provider: SP,
        current_recv_shmem: LlmpSharedMap<SHM>,
        mode: ReceiverMode<SHM>,
    ) -> Self {
        Self {
            id,
            current_recv_shmem,
            last_msg_recvd: ptr::null(),
            shmem_provider,
            highest_msg_id: MessageId(0),
            mode,
            release_fn: SP::release_shmem,
            // We don't know the last received time, just assume the current time.
            #[cfg(feature = "std")]
            last_msg_time: current_time(),
        }
    }

    #[cfg(feature = "std")]
    fn from_anchor(
        mut shmem_provider: SP,
        mut anchor: LlmpAnchorMap<SHM>,
        target: LlmpPageLink,
        last_msg_recvd_offset: Option<u64>,
        skip_accounting: SkipAccounting,
    ) -> Result<Self, Error> {
        let attached = attach_anchored_page(&mut shmem_provider, &anchor, target)
            .inspect_err(|_| shmem_provider.release_shmem(&mut anchor.shmem))?;
        let skipped_pages = match skip_accounting {
            SkipAccounting::Discard => 0,
            SkipAccounting::Record => attached.skipped,
        };
        // Construct `Self` before validating the offset so `Drop` releases both `map` and `anchor`.
        let mut rx = Self::from_parts(
            ClientId(0),
            shmem_provider,
            attached.map,
            ReceiverMode::Anchored {
                anchor,
                skipped_pages,
            },
        );
        // Only apply the saved message offset when reattaching to the exact saved page.
        if attached.page_seq == target.page_seq
            && let Some(offset) = last_msg_recvd_offset
        {
            rx.last_msg_recvd = rx.current_recv_shmem.msg_from_offset(offset)?.cast_const();
        }
        Ok(rx)
    }

    /// Reattach to a vacant `recv_shmem`, to with a previous sender stored the information in an env before.
    #[cfg(feature = "std")]
    pub fn on_existing_from_env(shmem_provider: SP, env_name: &str) -> Result<Self, Error> {
        // Parse and validate all env metadata before opening any shmem handle so malformed env
        // vars cannot leak mappings on connection-scoped providers (e.g. bare `ServedShMem`).
        let description = LlmpDescription {
            anchor: AnchorDescription::from_env(env_name)?,
            shmem: ShMemDescription::from_env(env_name)?,
            last_message_offset: msg_offset_from_env(env_name)?,
        };
        Self::on_existing_from_description(shmem_provider, &description)
    }

    /// Create a Receiver, reattaching to an existing sender map.
    /// It is essential, that the sender (or someone else) keeps a pointer to the `sender_shmem`
    /// else reattach will get a new, empty page, from the OS, or fail.
    ///
    /// For non-anchored pages, registers a fresh receiver join slot (to inherit a slot handed off
    /// by `to_env` or [`Self::describe`], use `on_existing_from_env` or
    /// [`Self::on_existing_from_description`] instead). For `PageRetention::UnlinkAfter` anchor
    /// pages, attaches to the anchor's oldest live data page without modifying receiver counts;
    /// `last_msg_recvd_offset` must be `None`, and `current_sender_shmem` is released via
    /// [`ShMemProvider::release_shmem`] if attaching fails (pass the same provider instance that
    /// opened `current_sender_shmem` when using a bare connection-scoped provider such as
    /// `ServedShMemProvider`).
    pub fn on_existing_shmem(
        shmem_provider: SP,
        current_sender_shmem: SHM,
        last_msg_recvd_offset: Option<u64>,
    ) -> Result<Self, Error> {
        Self::on_existing_shmem_inner(
            shmem_provider,
            current_sender_shmem,
            last_msg_recvd_offset,
            ReceiverJoin::Fresh,
        )
    }

    fn on_existing_shmem_inner(
        mut shmem_provider: SP,
        current_sender_shmem: SHM,
        last_msg_recvd_offset: Option<u64>,
        join: ReceiverJoin,
    ) -> Result<Self, Error> {
        #[cfg(feature = "std")]
        let current_sender_shmem = match LlmpAnchorMap::try_open(current_sender_shmem) {
            Ok(OpenedAnchor::Anchor(mut anchor)) => {
                if last_msg_recvd_offset.is_some() {
                    shmem_provider.release_shmem(&mut anchor.shmem);
                    return Err(Error::illegal_argument(
                        "Cannot resume at a message offset directly on an LLMP anchor page",
                    ));
                }
                let initial = anchor.oldest_live();
                return Self::from_anchor(
                    shmem_provider,
                    anchor,
                    initial,
                    None,
                    SkipAccounting::Discard,
                );
            }
            Ok(OpenedAnchor::NotAnchor(shm)) => shm,
            Err(rejected) => return Err(rejected.release_into(&mut shmem_provider)),
        };

        let current_recv_shmem =
            LlmpSharedMap::try_existing_matching(current_sender_shmem, ExpectedPage::Unanchored)
                .map_err(|rejected| rejected.release_into(&mut shmem_provider))?;
        // Leave unjoined until offset validation succeeds so `Drop` releases without calling `receiver_left`.
        let mut rx = Self::from_parts(
            ClientId(0),
            shmem_provider,
            current_recv_shmem,
            ReceiverMode::refcounted_unjoined(),
        );
        if let Some(offset) = last_msg_recvd_offset {
            rx.last_msg_recvd = rx.current_recv_shmem.msg_from_offset(offset)?.cast_const();
        }
        unsafe {
            match join {
                ReceiverJoin::Fresh => LlmpPage::receiver_joined(rx.current_recv_shmem.page_mut()),
                ReceiverJoin::Inherit => {
                    LlmpPage::receiver_join_if_unjoined(rx.current_recv_shmem.page_mut());
                }
            }
        }
        rx.mode.set_leave_on_drop(true);
        Ok(rx)
    }

    #[cfg(feature = "std")]
    fn on_existing_anchored(
        mut shmem_provider: SP,
        anchor_shmem: SHM,
        expected_channel_id: NonZeroU64,
        target: LlmpPageLink,
        last_msg_recvd_offset: Option<u64>,
    ) -> Result<Self, Error> {
        let mut anchor = match LlmpAnchorMap::try_open(anchor_shmem) {
            Ok(OpenedAnchor::Anchor(anchor)) => anchor,
            Ok(OpenedAnchor::NotAnchor(mut shm)) => {
                shmem_provider.release_shmem(&mut shm);
                return Err(Error::illegal_state(
                    "Expected LLMP anchor page when restoring anchored receiver",
                ));
            }
            Err(rejected) => return Err(rejected.release_into(&mut shmem_provider)),
        };
        if anchor.channel_id() != expected_channel_id {
            let actual = anchor.channel_id();
            shmem_provider.release_shmem(&mut anchor.shmem);
            return Err(Error::illegal_state(format!(
                "LLMP anchor channel_id mismatch (expected {expected_channel_id:#x}, got {actual:#x})"
            )));
        }
        Self::from_anchor(
            shmem_provider,
            anchor,
            target,
            last_msg_recvd_offset,
            SkipAccounting::Record,
        )
    }

    #[cold]
    #[inline(never)]
    unsafe fn transition_eop(
        &mut self,
        page: *const LlmpPage,
        pageinfo: &LlmpPageLink,
    ) -> Result<(), Error> {
        let next_recv_shmem = match &mut self.mode {
            #[cfg(feature = "std")]
            ReceiverMode::Anchored {
                anchor,
                skipped_pages,
            } => {
                // # Safety
                // `page` is `self.current_recv_shmem`'s live, initialized header.
                let cur_seq = unsafe { (*page).page_seq.load_relaxed() };
                if pageinfo.page_seq <= cur_seq {
                    return Err(Error::illegal_state(format!(
                        "Non-monotonic EOP page_seq ({} <= {cur_seq}) in anchored LLMP map",
                        pageinfo.page_seq
                    )));
                }
                let attached = attach_anchored_page(&mut self.shmem_provider, anchor, *pageinfo)?;
                *skipped_pages = skipped_pages.saturating_add(attached.skipped);
                attached.map
            }
            ReceiverMode::Refcounted { leave_on_drop, .. } => {
                let next_id = ShMemId::from_array(&pageinfo.map.shm_str);
                if next_id == self.current_recv_shmem.id {
                    return Err(Error::illegal_state(
                        "Illegal self-referencing EOP message in LLMP map",
                    ));
                }
                let next_shm = self
                    .shmem_provider
                    .shmem_from_id_and_size(next_id, pageinfo.map.map_size)?;
                let mut next =
                    LlmpSharedMap::try_existing_matching(next_shm, ExpectedPage::Unanchored)
                        .map_err(|rejected| rejected.release_into(&mut self.shmem_provider))?;
                // Join the next page before leaving the old page (hand-over-hand refcount).
                // # Safety
                // Both `next` and `page` are valid initialized `LlmpPage` mappings.
                unsafe {
                    LlmpPage::receiver_joined(next.page_mut());
                    if leave_on_drop.replace(true) {
                        LlmpPage::receiver_left(page);
                    }
                }
                next
            }
        };
        self.last_msg_recvd = ptr::null();
        self.highest_msg_id = MessageId(0);
        let mut old = core::mem::replace(&mut self.current_recv_shmem, next_recv_shmem);
        self.shmem_provider.release_shmem(&mut old.shmem);
        Ok(())
    }

    // Never inline, to not get some strange effects
    /// Read next message with its single-fetched [`Tag`] and validated length (without updating `last_msg_time`).
    #[inline(never)]
    unsafe fn recv_checked(&mut self) -> Result<Option<(*mut LlmpMsg, Tag, usize)>, Error> {
        unsafe {
            loop {
                let page = self.current_recv_shmem.page_mut();
                let last_msg = self.last_msg_recvd;
                let last_id = if last_msg.is_null() {
                    MessageId(0)
                } else {
                    (*last_msg).message_id
                };

                if self.highest_msg_id <= last_id {
                    let cur = MessageId((*page).current_msg_id.load(Ordering::Relaxed));
                    if cur <= last_id {
                        return Ok(None);
                    }
                    fence(Ordering::Acquire);
                    self.highest_msg_id = cur;
                }

                let msg = if last_msg.is_null() {
                    llmp_page_messages_mut_ptr(page)
                } else {
                    // We don't know how big the msg wants to be, assert at least the header has space.
                    llmp_next_msg_ptr_checked(
                        &mut self.current_recv_shmem,
                        last_msg,
                        size_of::<LlmpMsg>(),
                    )?
                };

                let Some(checked_len) = LlmpMsg::checked_buf_len(msg, &self.current_recv_shmem)
                else {
                    return Err(Error::illegal_state(
                        "Unexpected message in map (out of map bounds) - buggy client or tampered shared map detected!",
                    ));
                };

                log::debug!(
                    "[{} - {:#x}] Received message with ID {}...",
                    self.id.0,
                    ptr::from_ref::<Self>(self) as u64,
                    (*msg).message_id.0
                );

                // Handle special, LLMP internal, messages using single-fetched `checked_len`.
                let tag = (*msg).tag;
                match tag {
                    LLMP_TAG_UNSET => {
                        panic!("BUG: Read unallocated msg (tag was {LLMP_TAG_UNSET:?})")
                    }
                    LLMP_TAG_EXITING => {
                        // The other side is done.
                        if checked_len != 0 {
                            return Err(Error::illegal_state(format!(
                                "Non-empty LLMP_TAG_EXITING message (len {checked_len})"
                            )));
                        }
                        return Err(Error::shutting_down());
                    }
                    LLMP_TAG_END_OF_PAGE => {
                        log::debug!("Received end of page, allocating next");
                        if checked_len < size_of::<LlmpPageLink>() {
                            return Err(Error::illegal_state(format!(
                                "Illegal message length for EOP (got {checked_len}, expected at least {})",
                                size_of::<LlmpPageLink>()
                            )));
                        }

                        let pageinfo_cpy = llmp_msg_buf_mut_ptr(msg)
                            .cast::<LlmpPageLink>()
                            .read_unaligned();

                        self.transition_eop(page.cast_const(), &pageinfo_cpy)?;

                        #[cfg(feature = "llmp_debug")]
                        log::info!(
                            "LLMP_DEBUG: Got a new recv map {} with len {:?}",
                            self.current_recv_shmem.id,
                            self.current_recv_shmem.map_size
                        );
                    }
                    _ => {
                        self.last_msg_recvd = msg;
                        return Ok(Some((msg, tag, checked_len)));
                    }
                }
            }
        }
    }

    /// Read next message.
    /// Returns a pointer to the [`LlmpMsg`], `None` of no message exists, or an [`Error`].
    ///
    /// Will *not* update `self.last_msg_time`.
    #[inline]
    unsafe fn recv(&mut self) -> Result<Option<*mut LlmpMsg>, Error> {
        unsafe { Ok(self.recv_checked()?.map(|(msg, _, _)| msg)) }
    }

    unsafe fn recv_blocking_checked(&mut self) -> Result<(*mut LlmpMsg, Tag, usize), Error> {
        loop {
            if let Some(res) = unsafe { self.recv_checked()? } {
                return Ok(res);
            }
            hint::spin_loop();
        }
    }

    /// Blocks/spins until the next message gets posted to the page,
    /// then returns that message.
    /// # Safety
    /// Returns a raw ptr, on the recv map. Should be safe in general
    pub unsafe fn recv_blocking(&mut self) -> Result<*mut LlmpMsg, Error> {
        unsafe { Ok(self.recv_blocking_checked()?.0) }
    }

    /// Returns the next message, tag, buf, if available, else None
    #[expect(clippy::type_complexity)]
    #[inline]
    pub fn recv_buf(&mut self) -> Result<Option<(ClientId, Tag, &[u8])>, Error> {
        if let Some((sender, tag, _flags, buf)) = self.recv_buf_with_flags()? {
            Ok(Some((sender, tag, buf)))
        } else {
            Ok(None)
        }
    }

    /// Receive the buffer, also reading the LLMP internal message flags
    #[expect(clippy::type_complexity)]
    #[inline]
    pub fn recv_buf_with_flags(&mut self) -> Result<Option<(ClientId, Tag, Flags, &[u8])>, Error> {
        // # Safety
        // No user-provided potentially unsafe parameters.
        unsafe {
            match self.recv_checked()? {
                Some((msg, tag, checked_len)) => {
                    let sender = (*msg).sender;
                    let flags = (*msg).flags;
                    let buf = slice::from_raw_parts(llmp_msg_buf_mut_ptr(msg), checked_len);
                    Ok(Some((sender, tag, flags, buf)))
                }
                None => Ok(None),
            }
        }
    }

    /// Receive the buffer, also reading the LLMP internal message flags
    #[inline]
    pub fn recv_buf_blocking_with_flags(&mut self) -> Result<(ClientId, Tag, Flags, &[u8]), Error> {
        // # Safety
        // No user-provided potentially unsafe parameters.
        unsafe {
            let (msg, tag, checked_len) = self.recv_blocking_checked()?;
            let sender = (*msg).sender;
            let flags = (*msg).flags;
            let buf = slice::from_raw_parts(llmp_msg_buf_mut_ptr(msg), checked_len);
            Ok((sender, tag, flags, buf))
        }
    }

    /// Returns the next sender, tag, buf, looping until it becomes available
    #[inline]
    pub fn recv_buf_blocking(&mut self) -> Result<(ClientId, Tag, &[u8]), Error> {
        let (sender, tag, _flags, buf) = self.recv_buf_blocking_with_flags()?;
        Ok((sender, tag, buf))
    }

    /// Create this client on an existing map from the given description. acquired with `self.describe`
    pub fn on_existing_from_description(
        mut shmem_provider: SP,
        description: &LlmpDescription,
    ) -> Result<Self, Error> {
        #[cfg(feature = "std")]
        if let Some(anchor_desc) = description.anchor {
            let anchor_shmem = shmem_provider.shmem_from_description(anchor_desc.shmem)?;
            return Self::on_existing_anchored(
                shmem_provider,
                anchor_shmem,
                anchor_desc.channel_id,
                LlmpPageLink::from_description(anchor_desc.page_seq, description.shmem),
                description.last_message_offset,
            );
        }
        let existing = shmem_provider.shmem_from_description(description.shmem)?;
        Self::on_existing_shmem_inner(
            shmem_provider,
            existing,
            description.last_message_offset,
            ReceiverJoin::Inherit,
        )
    }
}

/// Receiving end of an llmp channel
impl<SHM, SP> LlmpReceiver<SHM, SP> {
    /// Total number of evicted broadcast pages skipped by this receiver across EOP
    /// transitions or when restoring from a description/env whose saved page was evicted.
    ///
    /// Pages already evicted before a fresh [`Self::on_existing_shmem`] attach are not counted.
    #[cfg(feature = "std")]
    #[must_use]
    #[inline]
    pub const fn skipped_pages(&self) -> u64 {
        match &self.mode {
            ReceiverMode::Refcounted { .. } => 0,
            ReceiverMode::Anchored { skipped_pages, .. } => *skipped_pages,
        }
    }
}

/// Receiving end of an llmp channel
impl<SHM, SP> LlmpReceiver<SHM, SP>
where
    SHM: ShMem,
{
    #[cfg(feature = "std")]
    fn anchor_description(&self) -> Option<AnchorDescription> {
        let ReceiverMode::Anchored { anchor, .. } = &self.mode else {
            return None;
        };
        Some(AnchorDescription {
            shmem: anchor.description(),
            channel_id: anchor.channel_id(),
            // # Safety
            // `current_recv_shmem` is a live initialized `LlmpPage` with immutable `page_seq`.
            page_seq: unsafe { (*self.current_recv_shmem.page()).page_seq.load_relaxed() },
        })
    }

    /// Store the info to this receiver to env.
    /// A new client can reattach to it using [`LlmpReceiver::on_existing_from_env()`].
    ///
    /// Transfers this receiver's join slot on the current page to the future reattaching receiver,
    /// so this receiver will not decrement the current page's receiver count on drop or EOP.
    ///
    /// # Safety
    /// Alters the env. Should only be called from a single thread.
    #[cfg(feature = "std")]
    pub unsafe fn to_env(&self, env_name: &str) -> Result<(), Error> {
        let current_out_shmem = &self.current_recv_shmem;
        unsafe {
            current_out_shmem.write_to_env(env_name);
            current_out_shmem.msg_to_env(self.last_msg_recvd, env_name)?;
            match self.anchor_description() {
                Some(desc) => desc.write_to_env(env_name),
                None => AnchorDescription::remove_from_env(env_name),
            }
        }
        self.mode.set_leave_on_drop(false);
        Ok(())
    }

    /// Snapshot this [`LlmpReceiver`]'s descriptor without transferring its page join slot.
    ///
    /// Unlike [`Self::describe`], this keeps `leave_on_drop` enabled so a live receiver continues
    /// to release its join slot on EOP transitions and clean drops.
    pub fn snapshot_description(&self) -> Result<LlmpDescription, Error> {
        let map = &self.current_recv_shmem;
        let last_message_offset = if self.last_msg_recvd.is_null() {
            None
        } else {
            Some(unsafe { map.msg_to_offset(self.last_msg_recvd) }?)
        };
        #[cfg(feature = "std")]
        let anchor = self.anchor_description();
        Ok(LlmpDescription {
            shmem: map.description(),
            last_message_offset,
            #[cfg(feature = "std")]
            anchor,
        })
    }

    /// Describe this client in a way, that it can be restored later with [`Self::on_existing_from_description`].
    ///
    /// Transfers this receiver's join slot on the current page to the future restored receiver,
    /// so this receiver will not decrement the current page's receiver count on drop or EOP.
    pub fn describe(&self) -> Result<LlmpDescription, Error> {
        let desc = self.snapshot_description()?;
        self.mode.set_leave_on_drop(false);
        Ok(desc)
    }
}

#[cfg(feature = "std")]
struct AttachedPage<SHM> {
    map: LlmpSharedMap<SHM>,
    page_seq: u64,
    skipped: u64,
}

#[cfg(feature = "std")]
#[cold]
#[inline(never)]
fn attach_anchored_page<SHM, SP>(
    shmem_provider: &mut SP,
    anchor: &LlmpAnchorMap<SHM>,
    initial_target: LlmpPageLink,
) -> Result<AttachedPage<SHM>, Error>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    let channel_id = anchor.channel_id();
    let start_seq = initial_target.page_seq;
    // Fast-forward past already-evicted pages before issuing an OS attach or shmem-server RPC.
    let oldest = anchor.oldest_live();
    let mut target = if oldest.page_seq > initial_target.page_seq {
        oldest
    } else {
        initial_target
    };
    loop {
        let expected = ExpectedPage::Anchored {
            channel_id,
            page_seq: target.page_seq,
        };
        let open_err = match shmem_provider.shmem_from_description(target.to_description()) {
            Ok(shm) => match LlmpSharedMap::try_existing_matching(shm, expected) {
                Ok(map) => {
                    return Ok(AttachedPage {
                        map,
                        page_seq: target.page_seq,
                        skipped: target.page_seq.saturating_sub(start_seq),
                    });
                }
                Err(rejected) => rejected.release_into(shmem_provider),
            },
            Err(err) => err,
        };

        // The sender publishes the new `oldest_live` before unlinking/dropping any evicted page.
        // If `target` failed due to eviction (or OS ID reuse after eviction), `oldest_live` must
        // already be strictly ahead; otherwise return the real error immediately without spinning.
        // Each retry strictly increases `target.page_seq`, so the loop cannot cycle.
        let oldest = anchor.oldest_live();
        if oldest.page_seq > target.page_seq {
            target = oldest;
            continue;
        }
        return Err(open_err);
    }
}

/// A page wrapper
pub struct LlmpSharedMap<SHM> {
    /// Shmem containg the actual (unsafe) page,
    /// shared between one `LlmpSender` and one `LlmpReceiver`
    shmem: SHM,
    id: ShMemId,
    page: *mut LlmpPage,
    map_size: usize,
}

impl<SHM> Debug for LlmpSharedMap<SHM> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LlmpSharedMap")
            .field("id", &self.id)
            .field("page", &self.page)
            .field("map_size", &self.map_size)
            .finish_non_exhaustive()
    }
}

// SAFETY: `self.page` aliases the address-stable mapping owned by `self.shmem`, and raw accesses remain `unsafe`.
unsafe impl<SHM: Send> Send for LlmpSharedMap<SHM> {}
unsafe impl<SHM: Sync> Sync for LlmpSharedMap<SHM> {}

// TODO: May be obsolete
/// The page struct, placed on a shared mem instance.
/// A thin wrapper around a [`ShMem`] implementation, with `llmp`-specific functionality
impl<SHM> LlmpSharedMap<SHM>
where
    SHM: ShMem,
{
    /// Creates a new page, initializing the passed shared mem struct
    pub fn new(sender: ClientId, new_shmem: SHM) -> Self {
        Self::new_with_identity(sender, None, 0, new_shmem)
    }

    pub(crate) fn new_with_identity(
        sender: ClientId,
        channel_id: Option<NonZeroU64>,
        page_seq: u64,
        mut new_shmem: SHM,
    ) -> Self {
        let id = new_shmem.id();
        let map_size = new_shmem.map_size();
        #[cfg(feature = "llmp_debug")]
        log::info!("LLMP_DEBUG: Initializing map on {id} with size {map_size}");

        let page = unsafe {
            llmp_page_init(
                &mut new_shmem,
                sender,
                channel_id,
                page_seq,
                PageInitMode::Fresh,
            )
        };
        Self {
            shmem: new_shmem,
            id,
            page,
            map_size,
        }
    }

    #[inline]
    #[must_use]
    fn channel_id(&self) -> Option<NonZeroU64> {
        // # Safety
        // `self.page` is a valid initialized `LlmpPage` and `channel_id` is atomic.
        NonZeroU64::new(unsafe { (*self.page()).channel_id.load_relaxed() })
    }

    /// Maps and wraps an existing
    pub fn existing(mut existing_shmem: SHM) -> Self {
        let id = existing_shmem.id();
        let map_size = existing_shmem.map_size();
        #[cfg(feature = "llmp_debug")]
        log::info!("LLMP_DEBUG: Using existing map {id} with size {map_size}");

        let page = unsafe { shmem2page_mut(&mut existing_shmem) };
        let ret = Self {
            shmem: existing_shmem,
            id,
            page,
            map_size,
        };
        unsafe {
            let page = ret.page();
            assert!(
                (*page).magic.load_acquire() == PAGE_INITIALIZED_MAGIC,
                "Map was not priviously initialized at {ret:?}"
            );
            let max_size_total = map_size - LLMP_PAGE_HEADER_LEN;
            let size_total = (*page).size_total;
            assert!(
                size_total <= max_size_total,
                "Corrupted LLMP page size_total at {ret:?} (size_total={size_total}, max={max_size_total})"
            );
        }
        ret
    }

    /// Non-panicking attach that verifies `magic`, expected identity, and `size_total` without
    /// forming a slice over `existing_shmem` or mutating the page.
    pub(crate) fn try_existing_matching(
        mut existing_shmem: SHM,
        expected: ExpectedPage,
    ) -> Result<Self, RejectedShMem<SHM>> {
        let map_size = existing_shmem.map_size();
        if map_size < LLMP_PAGE_HEADER_LEN + EOP_MSG_SIZE {
            return Err(RejectedShMem {
                shmem: existing_shmem,
                err: Error::illegal_state(format!("Invalid LLMP ShMem size ({map_size})")),
            });
        }
        let Some(page) = existing_shmem.as_mut_ptr_of::<LlmpPage>() else {
            return Err(RejectedShMem {
                shmem: existing_shmem,
                err: Error::illegal_state("Invalid LLMP ShMem alignment"),
            });
        };
        // # Safety
        // `page` is aligned and in-bounds for `LlmpPage`. `magic`, `channel_id`, and `page_seq`
        // are all atomic, so probing a concurrently initialized or reused segment is race-free.
        // Non-atomic `size_total` is read only after `magic` (`Acquire`) and identity match our
        // expected live page (which cannot be reclaimed while we hold `existing_shmem` attached).
        let validate = || -> Result<(), Error> {
            unsafe {
                let magic = (*page).magic.load_acquire();
                let actual_channel = NonZeroU64::new((*page).channel_id.load_relaxed());
                if matches!(expected, ExpectedPage::Unanchored) && actual_channel.is_some() {
                    return Err(Error::illegal_argument(
                        "Cannot attach directly to an UnlinkAfter data page; attach via its anchor page",
                    ));
                }
                if magic != PAGE_INITIALIZED_MAGIC {
                    return Err(Error::illegal_state(format!(
                        "LLMP page magic mismatch (got {magic:#x}, expected {PAGE_INITIALIZED_MAGIC:#x})"
                    )));
                }
                #[cfg(feature = "std")]
                let actual_seq = match expected {
                    ExpectedPage::Unanchored => None,
                    ExpectedPage::Anchored { .. } => Some((*page).page_seq.load_relaxed()),
                };
                #[cfg(not(target_has_atomic = "64"))]
                {
                    // Pairs with `fence(Release)` in `llmp_page_init`: any subsequent invalidation
                    // clears `magic` before re-initializing `channel_id`/`page_seq`.
                    fence(Ordering::Acquire);
                    if (*page).magic.load_relaxed() != PAGE_INITIALIZED_MAGIC {
                        return Err(Error::illegal_state("LLMP page magic changed during probe"));
                    }
                }
                #[cfg(feature = "std")]
                if let ExpectedPage::Anchored {
                    channel_id,
                    page_seq,
                } = expected
                    && (actual_channel != Some(channel_id) || actual_seq != Some(page_seq))
                {
                    return Err(Error::illegal_state(format!(
                        "LLMP page identity mismatch (expected channel {channel_id:#x} seq {page_seq}, got channel {actual_channel:?} seq {actual_seq:?})"
                    )));
                }
                let max_size_total = map_size - LLMP_PAGE_HEADER_LEN;
                let size_total = (*page).size_total;
                if size_total > max_size_total {
                    return Err(Error::illegal_state(format!(
                        "Corrupted LLMP page size_total ({size_total} > {max_size_total})"
                    )));
                }
            }
            Ok(())
        };
        if let Err(err) = validate() {
            return Err(RejectedShMem {
                shmem: existing_shmem,
                err,
            });
        }
        let id = existing_shmem.id();
        Ok(Self {
            shmem: existing_shmem,
            id,
            page,
            map_size,
        })
    }

    // Use cached `id` and `map_size` so we never recompute `id()` or invoke a third-party
    // `ShMem`'s default dereferencing `map_size()` over a live shared page.
    #[inline]
    #[must_use]
    const fn description(&self) -> ShMemDescription {
        ShMemDescription {
            size: self.map_size,
            id: self.id,
        }
    }

    #[cfg(feature = "std")]
    unsafe fn write_to_env(&self, env_name: &str) {
        // # Safety
        // Caller guarantees single-threaded environment access.
        unsafe { self.description().write_to_env(env_name) };
    }

    /// Registers a receiver join slot on the containing page.
    /// The sender may prune and reuse the page once all joined receivers have left.
    #[inline]
    pub fn mark_safe_to_unmap(&mut self) {
        // # Safety
        // No user-provided potentially unsafe parameters.
        unsafe {
            LlmpPage::receiver_joined(self.page_mut());
        }
    }

    /// Get the unsafe ptr to this page, situated on the shared map
    /// # Safety
    /// The unsafe page pointer is obviously unsafe.
    #[inline]
    pub unsafe fn page_mut(&mut self) -> *mut LlmpPage {
        self.page
    }

    /// Get the unsafe ptr to this page, situated on the shared map
    /// # Safety
    /// The unsafe page pointer is obviously unsafe.
    #[inline]
    pub unsafe fn page(&self) -> *const LlmpPage {
        self.page.cast_const()
    }

    /// Gets the offset of a message on this here page.
    /// Will return [`crate::Error::illegal_argument`] error if msg is not on page.
    ///
    /// # Safety
    /// This dereferences msg, make sure to pass a proper pointer to it.
    pub unsafe fn msg_to_offset(&self, msg: *const LlmpMsg) -> Result<u64, Error> {
        if let Some(page_offset) = checked_msg_page_offset(self, msg) {
            Ok((page_offset - LLMP_PAGE_HEADER_LEN) as u64)
        } else {
            let page = unsafe { self.page() };
            Err(Error::illegal_argument(format!(
                "Message ({msg:p}) not in page ({page:p})"
            )))
        }
    }

    /// Retrieve the stored msg from `env_name` + `_OFFSET`.
    /// It will restore the stored offset by `env_name` and return the message.
    #[cfg(feature = "std")]
    pub fn msg_from_env(&mut self, map_env_name: &str) -> Result<*mut LlmpMsg, Error> {
        match msg_offset_from_env(map_env_name)? {
            Some(offset) => self.msg_from_offset(offset),
            None => Ok(ptr::null_mut()),
        }
    }

    /// Store this msg offset to `env_name` + `_OFFSET` env variable.
    /// It can be restored using [`LlmpSharedMap::msg_from_env()`] with the same `env_name` later.
    ///
    /// # Safety
    /// This function will dereference the msg ptr, make sure it's valid.
    #[cfg(feature = "std")]
    pub unsafe fn msg_to_env(&self, msg: *const LlmpMsg, map_env_name: &str) -> Result<(), Error> {
        if msg.is_null() {
            // TODO: Audit that the environment access only happens in single-threaded code.
            unsafe { env::set_var(format!("{map_env_name}_OFFSET"), NULL_ENV_STR) };
        } else {
            // TODO: Audit that the environment access only happens in single-threaded code.
            unsafe {
                env::set_var(
                    format!("{map_env_name}_OFFSET"),
                    format!("{}", self.msg_to_offset(msg)?),
                );
            };
        }
        Ok(())
    }

    /// Gets this message from this page, at the indicated offset.
    /// Will return [`crate::Error::illegal_argument`] error if the offset is out of bounds or unaligned.
    pub fn msg_from_offset(&mut self, offset: u64) -> Result<*mut LlmpMsg, Error> {
        let page = unsafe { self.page_mut() };
        let page_size = self.map_size.saturating_sub(size_of::<LlmpPage>());
        let Some(offset) = usize::try_from(offset).ok().filter(|offset| {
            offset.is_multiple_of(align_of::<LlmpMsg>())
                && offset
                    .checked_add(size_of::<LlmpMsg>())
                    .is_some_and(|end| end <= page_size)
        }) else {
            return Err(Error::illegal_argument(format!(
                "Msg offset out of bounds or unaligned (size: {page_size}, requested offset: {offset})"
            )));
        };
        unsafe { Ok(llmp_page_messages_mut_ptr(page).byte_add(offset)) }
    }
}

/// The inner state of [`LlmpBroker`]
#[derive(Debug)]
pub struct LlmpBrokerInner<SHM, SP> {
    /// Broadcast map from broker to all clients
    llmp_out: LlmpSender<SHM, SP>,
    /// Users of Llmp can add message handlers in the broker.
    /// This allows us to intercept messages right in the broker.
    /// This keeps the out map clean.
    /// The backing values of `llmp_clients` [`ClientId`]s will always be sorted (but not gapless)
    /// Make sure to always increase `num_clients_seen` when pushing a new [`LlmpReceiver`] to  `llmp_clients`!
    llmp_clients: Vec<LlmpReceiver<SHM, SP>>,
    /// The own listeners we spawned via `launch_listener` or `crate_attach_to_tcp`.
    /// Listeners will be ignored for `exit_cleanly_after` and they are never considered to have timed out.
    listeners: Vec<ClientId>,
    /// The total amount of clients we had, historically, including those that disconnected, and our listeners.
    num_clients_seen: usize,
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
    listener_tracker: Arc<ListenerTracker>,
    /// Local loopback addresses poked on [`Drop`] to unblock `TcpListener::accept`.
    #[cfg(feature = "std")]
    listener_wake_addrs: Vec<SocketAddr>,
    /// Internally spawned listener thread handles joined on [`Drop`].
    #[cfg(feature = "std")]
    listener_threads: Vec<thread::JoinHandle<()>>,
    /// The `ShMemProvider` to use
    shmem_provider: SP,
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
enum ShutdownOutcome {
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
struct ListenerState {
    active: usize,
    next_stream_id: StreamId,
    streams: Vec<TrackedStream>,
}

/// Coordinates clean shutdown of background TCP listener and B2B proxy threads on [`Drop`].
#[cfg(feature = "std")]
#[derive(Debug, Default)]
struct ListenerTracker {
    shutdown: AtomicBool,
    state: Mutex<ListenerState>,
    cvar: Condvar,
}

#[cfg(feature = "std")]
impl ListenerTracker {
    #[inline]
    fn lock_state(&self) -> MutexGuard<'_, ListenerState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[inline]
    fn is_shutting_down(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
    }

    fn enter_thread(self: &Arc<Self>) -> Result<ListenerExitGuard, Error> {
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
    fn track_stream(self: &Arc<Self>, stream: &TcpStream) -> Result<TrackedStreamGuard, Error> {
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

    fn shutdown_and_wait(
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
struct ListenerExitGuard(Arc<ListenerTracker>);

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
struct TrackedStreamGuard {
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
    inner: LlmpBrokerInner<SHM, SP>,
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

/// Llmp hooks
pub trait LlmpHook<SHM, SP> {
    /// Hook called whenever a new message is received. It receives an llmp message as input, does
    /// something with it (read, transform, forward, etc...) and decides to discard it or not.
    fn on_new_message(
        &mut self,
        broker_inner: &mut LlmpBrokerInner<SHM, SP>,
        client_id: ClientId,
        msg_tag: &mut Tag,
        msg_flags: &mut Flags,
        msg: &mut [u8],
        new_msgs: &mut Vec<(Tag, Flags, Vec<u8>)>,
    ) -> Result<LlmpMsgHookResult, Error>;

    /// Hook called whenever there is a timeout.
    fn on_timeout(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

/// A tuple of Llmp hooks. They are evaluated sequentially, and returns if one decides to filter out the evaluated message.
pub trait LlmpHookTuple<SHM, SP> {
    /// Whether this hook tuple contains any active hooks.
    const HAS_HOOKS: bool = true;

    /// Call all hook callbacks on new message.
    fn on_new_message_all(
        &mut self,
        inner: &mut LlmpBrokerInner<SHM, SP>,
        client_id: ClientId,
        msg_tag: &mut Tag,
        msg_flags: &mut Flags,
        msg: &mut [u8],
        new_msgs: &mut Vec<(Tag, Flags, Vec<u8>)>,
    ) -> Result<LlmpMsgHookResult, Error>;

    /// Call all hook callbacks on timeout.
    fn on_timeout_all(&mut self) -> Result<(), Error>;
}

impl<SHM, SP> LlmpHookTuple<SHM, SP> for () {
    const HAS_HOOKS: bool = false;

    fn on_new_message_all(
        &mut self,
        _inner: &mut LlmpBrokerInner<SHM, SP>,
        _client_id: ClientId,
        _msg_tag: &mut Tag,
        _msg_flags: &mut Flags,
        _msg: &mut [u8],
        _new_msgs: &mut Vec<(Tag, Flags, Vec<u8>)>,
    ) -> Result<LlmpMsgHookResult, Error> {
        Ok(LlmpMsgHookResult::ForwardToClients)
    }

    fn on_timeout_all(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

impl<Head, Tail, SHM, SP> LlmpHookTuple<SHM, SP> for (Head, Tail)
where
    Head: LlmpHook<SHM, SP>,
    Tail: LlmpHookTuple<SHM, SP>,
{
    fn on_new_message_all(
        &mut self,
        inner: &mut LlmpBrokerInner<SHM, SP>,
        client_id: ClientId,
        msg_tag: &mut Tag,
        msg_flags: &mut Flags,
        msg: &mut [u8],
        new_msgs: &mut Vec<(Tag, Flags, Vec<u8>)>,
    ) -> Result<LlmpMsgHookResult, Error> {
        match self
            .0
            .on_new_message(inner, client_id, msg_tag, msg_flags, msg, new_msgs)?
        {
            LlmpMsgHookResult::Handled => {
                // message handled, stop early
                Ok(LlmpMsgHookResult::Handled)
            }
            LlmpMsgHookResult::ForwardToClients => {
                // message should be forwarded, continue iterating
                self.1
                    .on_new_message_all(inner, client_id, msg_tag, msg_flags, msg, new_msgs)
            }
        }
    }

    fn on_timeout_all(&mut self) -> Result<(), Error> {
        self.0.on_timeout()?;
        self.1.on_timeout_all()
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
        use no_std_time::current_milliseconds;

        #[cfg(any(all(unix, feature = "alloc", not(miri)), all(windows, feature = "std")))]
        setup_shutdown_handlers();

        let has_primary = self.llmp_brokers.iter().any(|(_, primary)| *primary);
        let timeout = timeout.as_millis() as u64;
        let mut end_time = current_milliseconds() + timeout;

        loop {
            self.llmp_brokers.retain_mut(|(broker, _)| {
                if broker.is_shutting_down() {
                    broker.send_buf(LLMP_TAG_EXITING, &[]).expect(
                        "Error when shutting down broker: Could not send LLMP_TAG_EXITING msg.",
                    );

                    return false;
                }

                if current_milliseconds() > end_time {
                    broker
                        .on_timeout()
                        .expect("An error occurred in broker timeout. Exiting.");
                    end_time = current_milliseconds() + timeout;
                }

                if broker
                    .broker_once()
                    .expect("An error occurred when brokering. Exiting.")
                {
                    end_time = current_milliseconds() + timeout;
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
        Ok(LlmpBroker {
            inner: LlmpBrokerInner::with_page_retention(shmem_provider, retention)?,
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
        use no_std_time::current_milliseconds;

        #[cfg(any(all(unix, feature = "alloc", not(miri)), all(windows, feature = "std")))]
        setup_shutdown_handlers();

        let timeout = timeout.as_millis() as u64;
        let mut end_time = current_milliseconds() + timeout;

        while !self.inner.is_shutting_down() {
            if current_milliseconds() > end_time {
                self.hooks
                    .on_timeout_all()
                    .expect("An error occurred in broker timeout. Exiting.");
                end_time = current_milliseconds() + timeout;
            }

            if self
                .broker_once()
                .expect("An error occurred when brokering. Exiting.")
            {
                end_time = current_milliseconds() + timeout;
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
    unsafe fn handle_new_msgs(&mut self, client_id: ClientId) -> Result<bool, Error> {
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
                        #[cfg(feature = "std")]
                        if new_messages {
                            // set the recv time
                            // We don't do that in recv() to keep calls to `current_time` to a minimum.
                            client.last_msg_time = current_time();
                        }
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
                                self.inner.register_client_with_id(
                                    reserved_id,
                                    LlmpSharedMap::existing(new_shmem),
                                    client_provider,
                                );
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
        let llmp_out = LlmpSender::new(shmem_provider.clone(), ClientId(0), retention)?;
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

    /// Allocate the next message on the outgoing map
    unsafe fn alloc_next(&mut self, buf_len: usize) -> Result<*mut LlmpMsg, Error> {
        self.llmp_out.alloc_next(buf_len)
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

        let hostname = hostname::get()
            .unwrap_or_else(|_| "<unknown>".into())
            .to_string_lossy()
            .into();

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

    /// For internal use: Forward a validated, broker-staged message to the broadcast out map.
    fn forward_msg(
        &mut self,
        sender: ClientId,
        broker: BrokerId,
        tag: Tag,
        flags: Flags,
        payload: &[u8],
    ) -> Result<(), Error> {
        unsafe {
            let out: *mut LlmpMsg = self.alloc_next(payload.len())?;
            (*out).sender = sender;
            (*out).broker = broker;
            (*out).tag = tag;
            (*out).flags = flags;
            payload
                .as_ptr()
                .copy_to_nonoverlapping(llmp_msg_buf_mut_ptr(out), payload.len());
            if let Err(e) = self.llmp_out.send(out, false) {
                panic!("Error sending msg: {e:?}");
            }
            Ok(())
        }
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
    fn has_clients(&self) -> bool {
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
        unsafe {
            let msg = sender
                .alloc_next(size_of::<LlmpNewClientInfo>())
                .expect("Could not allocate a new message in shared map.");
            (*msg).tag = LLMP_TAG_NEW_SHM_CLIENT;
            llmp_msg_buf_mut_ptr(msg)
                .cast::<LlmpNewClientInfo>()
                .write_unaligned(LlmpNewClientInfo {
                    map_info: LlmpPayloadSharedMapInfo::from_description(*shmem_description),
                    client_id: client_id.0,
                });
            sender.send(msg, true)
        }
    }

    /// Tell the broker to disconnect this client from it.
    #[cfg(feature = "std")]
    fn announce_client_exit(sender: &mut LlmpSender<SHM, SP>, client_id: u32) -> Result<(), Error> {
        // # Safety
        // No user-provided potentially unsafe parameters.
        unsafe {
            let msg = sender
                .alloc_next(size_of::<LlmpClientExitInfo>())
                .expect("Could not allocate a new message in shared map.");
            (*msg).tag = LLMP_TAG_CLIENT_EXIT;
            llmp_msg_buf_mut_ptr(msg)
                .cast::<LlmpClientExitInfo>()
                .write_unaligned(LlmpClientExitInfo { client_id });
            sender.send(msg, true)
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
        let hostname = hostname::get()
            .unwrap_or_else(|_| "<unknown>".into())
            .to_string_lossy()
            .into();
        let broker_hello = TcpResponse::BrokerConnectHello {
            broker_shmem_description,
            hostname,
        };

        // Tcp out map sends small handshake/exit messages from background listener thread to foreground broker.
        let tracker = Arc::clone(&self.listener_tracker);
        let exit_guard = tracker.enter_thread()?;
        let mut listener_provider = self.shmem_provider.clone();
        let raw_shmem = listener_provider
            .new_shmem(LLMP_CFG_INITIAL_MAP_SIZE.min(LLMP_TCP_LISTENER_MAP_SIZE))?;
        let llmp_tcp_id = self.reserve_next_client_id();
        let mut tcp_out_shmem = LlmpSharedMap::new(llmp_tcp_id, raw_shmem);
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

/// A restorable client description
#[derive(Debug, Copy, Clone, Serialize, Deserialize)]
pub struct LlmpClientDescription {
    /// Description of the sender
    sender: LlmpDescription,
    /// Description of the receiver
    receiver: LlmpDescription,
}

/// Client side of LLMP
#[derive(Debug)]
pub struct LlmpClient<SHM, SP> {
    /// Outgoing channel to the broker
    sender: LlmpSender<SHM, SP>,
    /// Incoming (broker) broadcast map
    receiver: LlmpReceiver<SHM, SP>,
}

/// `n` clients connect to a broker. They share an outgoing map with the broker,
/// and get incoming messages from the shared broker bus
impl<SHM, SP> LlmpClient<SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    /// Creates a new [`LlmpClient`] on a non-anchored broker [`LlmpSharedMap`].
    ///
    /// To attach to a `PageRetention::UnlinkAfter` broker, use `create_attach_to_tcp`,
    /// `create_using_env`, or [`LlmpReceiver::on_existing_shmem`] with the broker's
    /// [`LlmpBrokerInner::initial_shmem_description`].
    pub fn new(
        mut shmem_provider: SP,
        mut initial_broker_shmem: LlmpSharedMap<SHM>,
        sender_id: ClientId,
    ) -> Result<Self, Error> {
        if initial_broker_shmem.channel_id().is_some() {
            shmem_provider.release_shmem(&mut initial_broker_shmem.shmem);
            return Err(Error::illegal_argument(
                "Cannot pass an UnlinkAfter data page to LlmpClient::new; attach via its anchor page",
            ));
        }
        let sender = LlmpSender::new(
            shmem_provider.clone(),
            sender_id,
            PageRetention::PruneWhenDrained,
        )
        .inspect_err(|_| shmem_provider.release_shmem(&mut initial_broker_shmem.shmem))?;
        initial_broker_shmem.mark_safe_to_unmap();
        Ok(Self {
            sender,
            receiver: LlmpReceiver::from_parts(
                ClientId(0),
                shmem_provider,
                initial_broker_shmem,
                ReceiverMode::refcounted_joined(),
            ),
        })
    }

    /// Create a point-to-point channel instead of using a broker-client channel
    pub fn new_p2p(mut shmem_provider: SP, sender_id: ClientId) -> Result<Self, Error> {
        let sender = LlmpSender::new(
            shmem_provider.clone(),
            sender_id,
            PageRetention::PruneWhenDrained,
        )?;
        let shmem = shmem_provider.clone_ref(&sender.out_shmems[0].shmem)?;
        let receiver = LlmpReceiver::on_existing_shmem(shmem_provider, shmem, None)?;
        Ok(Self { sender, receiver })
    }

    /// Reattach to a vacant client map.
    /// It is essential, that the broker (or someone else) kept a pointer to the `out_shmem`
    /// else reattach will get a new, empty page, from the OS, or fail.
    /// Inherits the previous receiver's join slot on `current_broker_shmem`.
    pub fn on_existing_shmem(
        mut shmem_provider: SP,
        mut current_out_shmem: SHM,
        last_msg_sent_offset: Option<u64>,
        current_broker_shmem: SHM,
        last_msg_recvd_offset: Option<u64>,
    ) -> Result<Self, Error> {
        let receiver = LlmpReceiver::on_existing_shmem_inner(
            shmem_provider.clone(),
            current_broker_shmem,
            last_msg_recvd_offset,
            ReceiverJoin::Inherit,
        )
        .inspect_err(|_| shmem_provider.release_shmem(&mut current_out_shmem))?;
        let sender =
            LlmpSender::on_existing_shmem(shmem_provider, current_out_shmem, last_msg_sent_offset)?;
        Ok(Self { sender, receiver })
    }

    /// Recreate this client from a previous [`LlmpClient::to_env`]
    #[cfg(feature = "std")]
    pub fn on_existing_from_env(shmem_provider: SP, env_name: &str) -> Result<Self, Error> {
        Ok(Self {
            sender: LlmpSender::on_existing_from_env(
                shmem_provider.clone(),
                &format!("{env_name}_SENDER"),
            )?,
            receiver: LlmpReceiver::on_existing_from_env(
                shmem_provider,
                &format!("{env_name}_RECEIVER"),
            )?,
        })
    }

    /// Create an existing client from description
    pub fn existing_client_from_description(
        shmem_provider: SP,
        description: &LlmpClientDescription,
    ) -> Result<Self, Error> {
        Ok(Self {
            sender: LlmpSender::on_existing_from_description(
                shmem_provider.clone(),
                &description.sender,
            )?,
            receiver: LlmpReceiver::on_existing_from_description(
                shmem_provider,
                &description.receiver,
            )?,
        })
    }

    /// Allocates a message of the given size, tags it, and sends it off.
    pub fn send_buf(&mut self, tag: Tag, buf: &[u8]) -> Result<(), Error> {
        self.sender.send_buf(tag, buf)
    }

    /// Send a `buf` with the given `flags`.
    pub fn send_buf_with_flags(&mut self, tag: Tag, flags: Flags, buf: &[u8]) -> Result<(), Error> {
        self.sender.send_buf_with_flags(tag, flags, buf)
    }

    /// A client receives a broadcast message.
    /// Returns null if no message is availiable
    /// # Safety
    /// Should be save, unless the internal state is corrupt. Returns raw ptr.
    #[inline]
    pub unsafe fn recv(&mut self) -> Result<Option<*mut LlmpMsg>, Error> {
        unsafe { self.receiver.recv() }
    }

    /// A client blocks/spins until the next message gets posted to the page,
    /// then returns that message.
    /// # Safety
    /// Should be save, unless the internal state is corrupt. Returns raw ptr.
    #[inline]
    pub unsafe fn recv_blocking(&mut self) -> Result<*mut LlmpMsg, Error> {
        unsafe { self.receiver.recv_blocking() }
    }

    /// The current page could have changed in recv (EOP).
    /// Alloc the next message, internally handling end of page by allocating a new one.
    /// # Safety
    /// Should be safe, but returns an unsafe ptr
    #[inline]
    pub unsafe fn alloc_next(&mut self, buf_len: usize) -> Result<*mut LlmpMsg, Error> {
        self.sender.alloc_next(buf_len)
    }

    /// Returns the next message, tag, buf, if available, else None
    #[expect(clippy::type_complexity)]
    #[inline]
    pub fn recv_buf(&mut self) -> Result<Option<(ClientId, Tag, &[u8])>, Error> {
        self.receiver.recv_buf()
    }

    /// Receives a buf from the broker, looping until a message becomes available
    #[inline]
    pub fn recv_buf_blocking(&mut self) -> Result<(ClientId, Tag, &[u8]), Error> {
        self.receiver.recv_buf_blocking()
    }

    /// Receive a `buf` from the broker, including the `flags` used during transmission.
    #[expect(clippy::type_complexity)]
    pub fn recv_buf_with_flags(&mut self) -> Result<Option<(ClientId, Tag, Flags, &[u8])>, Error> {
        self.receiver.recv_buf_with_flags()
    }

    /// Receive a `buf` from the broker, including the `flags` used during transmission.
    pub fn recv_buf_blocking_with_flags(&mut self) -> Result<(ClientId, Tag, Flags, &[u8]), Error> {
        self.receiver.recv_buf_blocking_with_flags()
    }

    #[cfg(feature = "std")]
    /// Creates a new [`LlmpClient`], reading the map id and len from env
    pub fn create_using_env(mut shmem_provider: SP, env_var: &str) -> Result<Self, Error> {
        let sender_provider = shmem_provider.clone();
        let broker_shmem = shmem_provider.existing_from_env(env_var)?;
        let receiver = LlmpReceiver::on_existing_shmem(shmem_provider, broker_shmem, None)?;
        let client_id = unsafe { (*receiver.current_recv_shmem.page()).sender_id };
        let sender = LlmpSender::new(sender_provider, client_id, PageRetention::PruneWhenDrained)?;
        Ok(Self { sender, receiver })
    }

    #[cfg(feature = "std")]
    /// Create a [`LlmpClient`], getting the ID from a given port, then also tell the restarter's ID so we ask to be removed later
    /// This is called when, for the first time, the restarter attaches to this process.
    pub fn create_attach_to_tcp(mut shmem_provider: SP, port: u16) -> Result<Self, Error> {
        let mut handshake = tcp_connect_broker(port)?;

        // Allocate `sender` first so its `Drop` cleans up automatically if attaching to the broker
        // fails (`on_existing_shmem` handles both data pages and `UnlinkAfter` anchor pages).
        let mut sender = LlmpSender::new(
            shmem_provider.clone(),
            ClientId(0),
            PageRetention::PruneWhenDrained,
        )?;
        let broker_shmem =
            shmem_provider.shmem_from_description(handshake.broker_shmem_description)?;
        let receiver = LlmpReceiver::on_existing_shmem(shmem_provider, broker_shmem, None)?;

        register_sender_over_tcp(&mut handshake.stream, &mut sender)?;
        Ok(Self { sender, receiver })
    }
}

#[cfg(feature = "std")]
struct BrokerHandshake {
    stream: TcpStream,
    broker_shmem_description: ShMemDescription,
}

#[cfg(feature = "std")]
fn tcp_connect_broker(port: u16) -> Result<BrokerHandshake, Error> {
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
fn register_sender_over_tcp<SHM, SP>(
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

impl<SHM, SP> LlmpClient<SHM, SP>
where
    SHM: ShMem,
{
    /// Waits for the sender to be save to unmap.
    /// If a receiver is involved on the other side, this function should always be called.
    pub fn await_safe_to_unmap_blocking(&self) {
        self.sender.await_safe_to_unmap_blocking();
    }

    /// If we are allowed to unmap this client
    pub fn safe_to_unmap(&self) -> bool {
        self.sender.safe_to_unmap()
    }

    /// For debug purposes: mark the client as save to unmap, even though it might not have been read.
    ///
    /// # Safety
    /// This should only be called in a debug scenario.
    /// Calling this in other contexts may lead to a premature page unmap and result in a crash in another process,
    /// or an unexpected read from an empty page in a receiving process.
    pub unsafe fn mark_safe_to_unmap(&mut self) {
        unsafe {
            self.sender.mark_safe_to_unmap();
        }
    }

    /// Commits a msg to the client's out map
    /// # Safety
    /// Needs to be called with a proper msg pointer
    pub unsafe fn send(&mut self, msg: *mut LlmpMsg) -> Result<(), Error> {
        unsafe { self.sender.send(msg, true) }
    }

    /// Write the current state to env.
    /// A new client can attach to exactly the same state by calling [`LlmpClient::on_existing_shmem()`].
    ///
    /// # Safety
    /// Writes to env variables and may only be done single-threaded.
    #[cfg(feature = "std")]
    pub unsafe fn to_env(&self, env_name: &str) -> Result<(), Error> {
        let prev_leave = self.receiver.mode.leave_on_drop();
        unsafe {
            self.receiver.to_env(&format!("{env_name}_RECEIVER"))?;
            self.sender
                .to_env(&format!("{env_name}_SENDER"))
                .inspect_err(|_| self.receiver.mode.set_leave_on_drop(prev_leave))?;
        }
        Ok(())
    }

    /// Snapshot this client's descriptor without transferring sender/receiver ownership.
    ///
    /// Suitable for periodic OOM-recovery checkpoints on a live client.
    pub fn snapshot_description(&self) -> Result<LlmpClientDescription, Error> {
        let receiver = self.receiver.snapshot_description()?;
        let sender = self.sender.snapshot_description()?;
        Ok(LlmpClientDescription { sender, receiver })
    }

    /// Describe this client in a way that it can be recreated, for example after crash
    pub fn describe(&self) -> Result<LlmpClientDescription, Error> {
        let prev_leave = self.receiver.mode.leave_on_drop();
        let receiver = self.receiver.describe()?;
        let sender = self
            .sender
            .describe()
            .inspect_err(|_| self.receiver.mode.set_leave_on_drop(prev_leave))?;
        Ok(LlmpClientDescription { sender, receiver })
    }
}

impl<SHM, SP> LlmpClient<SHM, SP> {
    /// Outgoing channel to the broker
    #[must_use]
    pub fn sender(&self) -> &LlmpSender<SHM, SP> {
        &self.sender
    }

    /// Borrow the underlying shared-memory provider.
    #[must_use]
    #[inline]
    pub const fn shmem_provider(&self) -> &SP {
        &self.sender.shmem_provider
    }

    /// Outgoing channel to the broker (mut)
    #[must_use]
    pub fn sender_mut(&mut self) -> &mut LlmpSender<SHM, SP> {
        &mut self.sender
    }

    /// Consume this client and return only its outgoing sender, dropping the broadcast receiver.
    #[must_use]
    pub fn into_sender(self) -> LlmpSender<SHM, SP> {
        self.sender
    }

    /// Incoming (broker) broadcast map
    #[must_use]
    pub fn receiver(&self) -> &LlmpReceiver<SHM, SP> {
        &self.receiver
    }

    /// Incoming (broker) broadcast map (mut)
    #[must_use]
    pub fn receiver_mut(&mut self) -> &mut LlmpReceiver<SHM, SP> {
        &mut self.receiver
    }

    /// Total number of evicted broadcast pages skipped by this client's receiver.
    #[cfg(feature = "std")]
    #[must_use]
    #[inline]
    pub const fn skipped_pages(&self) -> u64 {
        self.receiver.skipped_pages()
    }
}

#[cfg(test)]
#[cfg(all(unix, feature = "std", not(target_os = "haiku")))]
mod tests {

    use alloc::vec;
    use core::time::Duration;
    use std::thread::sleep;

    use serial_test::serial;
    use shmem_providers::{ShMem, ShMemProvider, StdShMemProvider};

    use super::{
        ClientId, LlmpClient,
        LlmpConnection::{self, IsBroker, IsClient},
        LlmpPage, LlmpSharedMap, Tag,
    };

    #[derive(Copy, Clone)]
    struct SendPagePtr(*mut LlmpPage);
    unsafe impl Send for SendPagePtr {}

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore)]
    fn test_llmp_connection() {
        let shmem_provider = StdShMemProvider::new().unwrap();
        let mut broker = match LlmpConnection::on_port(shmem_provider.clone(), 1337).unwrap() {
            IsClient { client: _ } => panic!("Could not bind to port as broker"),
            IsBroker { broker } => broker,
        };

        // Add the first client (2nd, actually, because of the tcp listener client)
        let mut client = match LlmpConnection::on_port(shmem_provider.clone(), 1337).unwrap() {
            IsBroker { broker: _ } => panic!("Second connect should be a client!"),
            IsClient { client } => client,
        };

        // Give the (background) tcp thread a few millis to post the message
        sleep(Duration::from_millis(100));
        broker.broker_once().unwrap();

        let tag: Tag = Tag(0x1337);
        let arr: [u8; 1] = [1_u8];
        // Send stuff
        client.send_buf(tag, &arr).unwrap();

        // # Safety
        // Test only. Should run one instance.
        unsafe {
            client.to_env("_ENV_TEST").unwrap();
        }
        #[cfg(all(feature = "llmp_debug", feature = "std"))]
        log::info!("{:?}", std::env::vars());

        for (key, value) in std::env::vars_os() {
            log::info!("{key:?}: {value:?}");
        }

        /* recreate the client from env, check if it still works */
        client = LlmpClient::on_existing_from_env(shmem_provider, "_ENV_TEST").unwrap();

        client.send_buf(tag, &arr).unwrap();

        // Forward stuff to clients
        broker.broker_once().unwrap();
        let (_sender_id, tag2, arr2) = client.recv_buf_blocking().unwrap();
        assert_eq!(tag, tag2);
        assert_eq!(arr[0], arr2[0]);

        // We want at least the tcp and sender clients.
        assert_eq!(broker.inner.llmp_clients.len(), 2);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_recv_tcp_msg_truncated_does_not_panic() {
        use std::{
            io::Write,
            net::{TcpListener, TcpStream},
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();

            let result = super::recv_tcp_msg(&mut stream);

            assert!(
                result.is_err(),
                "expected an Err, not a panic, on a truncated message"
            );
        });

        let mut client = TcpStream::connect(addr).unwrap();

        // Claim a 100-byte body...
        client.write_all(&100u32.to_be_bytes()).unwrap();

        // ...but disconnect before sending it.
        drop(client);

        handle
            .join()
            .expect("recv_tcp_msg must not panic on a truncated message");
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_recv_tcp_msg_rejects_oversized_len() {
        use std::{
            io::Write,
            net::{TcpListener, TcpStream},
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let result = super::recv_tcp_msg(&mut stream);
            assert!(
                result.is_err(),
                "a bogus u32::MAX length prefix must be rejected before allocating"
            );
        });

        let mut client = TcpStream::connect(addr).unwrap();
        client.write_all(&u32::MAX.to_be_bytes()).unwrap();
        // No body sent at all - the size cap should reject before trying to read it.

        handle.join().unwrap();
    }

    #[test]
    #[serial]
    #[should_panic(expected = "Map was not priviously initialized at")]
    fn test_llmp_assert_uninitialized_map() {
        #[cfg(not(miri))]
        let mut shmem_provider = StdShMemProvider::new().unwrap();
        #[cfg(miri)]
        let mut shmem_provider = shmem_providers::NopShMemProvider::new().unwrap();
        let shmem = shmem_provider.new_shmem(1024).unwrap();
        let map = LlmpSharedMap::existing(shmem);
        drop(map);
    }

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore)]
    fn test_llmp_on_existing_shmem() {
        let mut shmem_provider = StdShMemProvider::new().unwrap();
        let mut broker = match LlmpConnection::on_port(shmem_provider.clone(), 1338).unwrap() {
            IsClient { client: _ } => panic!("Could not bind to port as broker"),
            IsBroker { broker } => broker,
        };

        let client = match LlmpConnection::on_port(shmem_provider.clone(), 1338).unwrap() {
            IsBroker { broker: _ } => panic!("Second connect should be a client!"),
            IsClient { client } => client,
        };

        sleep(Duration::from_millis(100));
        broker.broker_once().unwrap();

        let out_shmem = shmem_provider
            .clone_ref(&client.sender().out_shmems.first().unwrap().shmem)
            .unwrap();

        let broker_shmem = shmem_provider
            .clone_ref(&client.receiver().current_recv_shmem.shmem)
            .unwrap();

        let mut reattached_client =
            LlmpClient::on_existing_shmem(shmem_provider, out_shmem, None, broker_shmem, None)
                .unwrap();

        let tag = Tag(0x4242);
        let payload = [0x42_u8];
        reattached_client.send_buf(tag, &payload).unwrap();

        broker.broker_once().unwrap();
        let (_sender_id, tag2, payload2) = reattached_client.recv_buf_blocking().unwrap();
        assert_eq!(tag, tag2);
        assert_eq!(payload[0], payload2[0]);
    }

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore)]
    fn test_llmp_in_shmem_bounds_edge_cases() {
        use core::mem::size_of;

        use super::{LlmpMsg, LlmpPage};

        let mut shmem_provider = StdShMemProvider::new().unwrap();
        let map_size = 1024;
        let shmem = shmem_provider.new_shmem(map_size).unwrap();
        let map = LlmpSharedMap::new(ClientId(0), shmem);

        let page_ptr = unsafe { map.page().cast_mut().cast::<u8>() };

        // Valid message header right after page header
        #[expect(clippy::cast_ptr_alignment)]
        let valid_msg_ptr = unsafe { page_ptr.add(size_of::<LlmpPage>()).cast::<LlmpMsg>() };
        let valid_msg = unsafe { &mut *valid_msg_ptr };
        valid_msg.buf_len_padded = 64;

        assert!(valid_msg.in_shmem(&map));

        // Message that extends exactly up to map_size
        let exact_fit_len = map_size - size_of::<LlmpPage>() - size_of::<LlmpMsg>();
        valid_msg.buf_len_padded = exact_fit_len as u64;
        assert!(valid_msg.in_shmem(&map));

        // Message that extends 1 byte past map_size (must be REJECTED)
        valid_msg.buf_len_padded = (exact_fit_len + 1) as u64;
        assert!(!valid_msg.in_shmem(&map));

        // Malicious huge buf_len_padded causing usize overflow (must be REJECTED)
        valid_msg.buf_len_padded = u64::MAX;
        assert!(!valid_msg.in_shmem(&map));

        // Header positioned inside the page header region (must be REJECTED)
        #[expect(clippy::cast_ptr_alignment)]
        let invalid_header_ptr = unsafe { page_ptr.add(16).cast::<LlmpMsg>() };
        let invalid_msg = unsafe { &mut *invalid_header_ptr };
        invalid_msg.buf_len_padded = 16;
        assert!(!invalid_msg.in_shmem(&map));

        // buf_len exceeding buf_len_padded (must be REJECTED)
        valid_msg.buf_len_padded = 64;
        valid_msg.buf_len = 65;
        assert!(!valid_msg.in_shmem(&map));
        valid_msg.buf_len = 64;
        assert!(valid_msg.in_shmem(&map));
    }

    #[test]
    fn test_llmp_in_shmem_miri() {
        use core::mem::size_of;

        use shmem_providers::NopShMemProvider;

        use super::{BrokerId, Flags, LlmpMsg, LlmpPage, MessageId};

        let mut shmem_provider = NopShMemProvider::new().unwrap();
        let map_size = 1024;
        let shmem = shmem_provider.new_shmem(map_size).unwrap();
        let mut map = LlmpSharedMap::new(ClientId(0), shmem);

        let page_ptr = unsafe { map.page_mut().cast::<u8>() };
        // `description()` must not deref `self.shmem` and invalidate `page_ptr`'s provenance.
        assert_eq!(map.description().size, map_size);

        // 1. Valid message header right after page header
        #[expect(clippy::cast_ptr_alignment)]
        let valid_msg_ptr = unsafe { page_ptr.add(size_of::<LlmpPage>()).cast::<LlmpMsg>() };
        unsafe {
            (*valid_msg_ptr).buf_len = 64;
            (*valid_msg_ptr).buf_len_padded = 64;
        };
        assert!(unsafe { (*valid_msg_ptr).in_shmem(&map) });

        // buf_len exceeding buf_len_padded (must be REJECTED)
        unsafe { (*valid_msg_ptr).buf_len = 65 };
        assert!(!unsafe { (*valid_msg_ptr).in_shmem(&map) });
        unsafe { (*valid_msg_ptr).buf_len = 64 };

        // 2. Message that extends exactly up to map_size
        let exact_fit_len = map_size - size_of::<LlmpPage>() - size_of::<LlmpMsg>();
        unsafe {
            (*valid_msg_ptr).buf_len = exact_fit_len as u64;
            (*valid_msg_ptr).buf_len_padded = exact_fit_len as u64;
        };
        assert!(unsafe { (*valid_msg_ptr).in_shmem(&map) });

        // 3. Message that extends 1 byte past map_size (must be REJECTED)
        unsafe { (*valid_msg_ptr).buf_len_padded = (exact_fit_len + 1) as u64 };
        assert!(!unsafe { (*valid_msg_ptr).in_shmem(&map) });

        // 4. Malicious huge buf_len_padded causing u64/usize overflow (must be REJECTED)
        unsafe { (*valid_msg_ptr).buf_len_padded = u64::MAX };
        assert!(!unsafe { (*valid_msg_ptr).in_shmem(&map) });

        unsafe { (*valid_msg_ptr).buf_len_padded = (usize::MAX - size_of::<LlmpMsg>()) as u64 };
        assert!(!unsafe { (*valid_msg_ptr).in_shmem(&map) });

        // 5. Header positioned inside page header region (offset = 16, must be REJECTED)
        #[expect(clippy::cast_ptr_alignment)]
        let invalid_header_ptr = unsafe { page_ptr.add(16).cast::<LlmpMsg>() };
        unsafe { (*invalid_header_ptr).buf_len_padded = 16 };
        assert!(!unsafe { (*invalid_header_ptr).in_shmem(&map) });

        // 6. Address before page_start (must be REJECTED)
        let before_page_dummy = LlmpMsg {
            tag: Tag(0),
            sender: ClientId(0),
            broker: BrokerId(0),
            flags: Flags(0),
            message_id: MessageId(0),
            buf_len: 10,
            buf_len_padded: 16,
            buf: [],
        };
        assert!(!before_page_dummy.in_shmem(&map));
    }

    #[test]
    #[cfg(feature = "std")]
    fn test_llmp_page_concurrent_receivers() {
        use core::sync::atomic::Ordering;
        use std::thread;

        use shmem_providers::NopShMemProvider;

        use super::{LlmpPage, PageInitMode, llmp_page_init, shmem2page_mut};

        let mut shmem_provider = NopShMemProvider::new().unwrap();
        let mut shmem = shmem_provider.new_shmem(1024).unwrap();
        unsafe {
            llmp_page_init(&mut shmem, ClientId(0), None, 0, PageInitMode::Fresh);
        }

        let page_ptr = SendPagePtr(unsafe { shmem2page_mut(&mut shmem) });
        let mut handles = vec![];

        for _ in 0..10 {
            handles.push(thread::spawn(move || {
                let page_ptr = page_ptr;
                let page = page_ptr.0.cast_const();
                for _ in 0..100 {
                    unsafe {
                        LlmpPage::receiver_joined(page);
                        LlmpPage::receiver_left(page);
                    }
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        let page = unsafe { &*page_ptr.0 };
        assert_eq!(page.receivers_joined_count.load(Ordering::Relaxed), 1000);
        assert_eq!(page.receivers_left_count.load(Ordering::Relaxed), 1000);
    }

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore)]
    fn test_llmp_resume_from_offset() {
        let mut shmem_provider = StdShMemProvider::new().unwrap();
        let mut broker = match LlmpConnection::on_port(shmem_provider.clone(), 1339).unwrap() {
            IsClient { client: _ } => panic!("Could not bind to port as broker"),
            IsBroker { broker } => broker,
        };

        let mut client = match LlmpConnection::on_port(shmem_provider.clone(), 1339).unwrap() {
            IsBroker { broker: _ } => panic!("Second connect should be a client!"),
            IsClient { client } => client,
        };

        broker.broker_once().unwrap();

        let tag1 = Tag(0x1111);
        let payload1 = [0x11_u8];
        client.send_buf(tag1, &payload1).unwrap();
        broker.broker_once().unwrap();
        let (_sender_id, _tag, _recv_payload) = client.recv_buf_blocking().unwrap();

        let last_sent_msg = client.sender().last_msg_sent;
        let last_sent_offset = if last_sent_msg.is_null() {
            None
        } else {
            unsafe {
                client
                    .sender()
                    .out_shmems
                    .first()
                    .unwrap()
                    .msg_to_offset(last_sent_msg)
                    .ok()
            }
        };

        let last_recvd_msg = client.receiver().last_msg_recvd;
        let last_recvd_offset = if last_recvd_msg.is_null() {
            None
        } else {
            unsafe {
                client
                    .receiver()
                    .current_recv_shmem
                    .msg_to_offset(last_recvd_msg)
                    .ok()
            }
        };

        let out_shmem = shmem_provider
            .clone_ref(&client.sender().out_shmems.first().unwrap().shmem)
            .unwrap();

        let broker_shmem = shmem_provider
            .clone_ref(&client.receiver().current_recv_shmem.shmem)
            .unwrap();

        let mut resumed_client = LlmpClient::on_existing_shmem(
            shmem_provider,
            out_shmem,
            last_sent_offset,
            broker_shmem,
            last_recvd_offset,
        )
        .unwrap();

        let tag2 = Tag(0x2222);
        let payload2 = [0x22_u8];
        resumed_client.send_buf(tag2, &payload2).unwrap();

        broker.broker_once().unwrap();
        let (_sender_id2, recvd_tag2, recvd_payload2) = resumed_client.recv_buf_blocking().unwrap();
        assert_eq!(tag2, recvd_tag2);
        assert_eq!(payload2[0], recvd_payload2[0]);
    }

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore)]
    fn test_llmp_eop_page_rollover() {
        use crate::{LlmpReceiver, LlmpSender};

        let mut shmem_provider = StdShMemProvider::new().unwrap();
        let mut sender = LlmpSender::new(
            shmem_provider.clone(),
            ClientId(0),
            crate::PageRetention::PruneWhenDrained,
        )
        .unwrap();
        let sender_shmem = shmem_provider
            .clone_ref(&sender.out_shmems.first().unwrap().shmem)
            .unwrap();
        let mut receiver =
            LlmpReceiver::on_existing_shmem(shmem_provider, sender_shmem, None).unwrap();

        let msg_tag = Tag(0xABC);
        let large_buf = vec![0x42_u8; 120];

        for i in 0..5 {
            let mut buf = large_buf.clone();
            buf[0] = i;
            sender.send_buf(msg_tag, &buf).unwrap();
        }

        for i in 0..5 {
            let msg = unsafe { receiver.recv() }
                .unwrap()
                .expect("Should receive message");
            let slice = unsafe { crate::LlmpMsg::as_slice_raw(msg) };
            assert_eq!(slice[0], i);
            assert_eq!(unsafe { (*msg).tag }, msg_tag);
        }
    }

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore)]
    fn test_llmp_describe_handoff_across_eop() {
        use core::sync::atomic::Ordering;

        use crate::{LlmpReceiver, LlmpSender};

        let mut shmem_provider = StdShMemProvider::new().unwrap();
        let mut sender = LlmpSender::new(
            shmem_provider.clone(),
            ClientId(0),
            crate::PageRetention::PruneWhenDrained,
        )
        .unwrap();
        let first_map_size = sender.out_shmems[0].map_size;
        let sender_shmem = shmem_provider
            .clone_ref(&sender.out_shmems[0].shmem)
            .unwrap();
        let mut receiver =
            LlmpReceiver::on_existing_shmem(shmem_provider.clone(), sender_shmem, None).unwrap();

        let tag = Tag(0xDEF);
        sender.send_buf(tag, b"first").unwrap();
        let desc = receiver.describe().unwrap();

        // Force rollover onto a second page.
        let second_payload = vec![0x55_u8; first_map_size];
        sender.send_buf(tag, &second_payload).unwrap();
        assert_eq!(sender.out_shmems.len(), 2);

        // The original receiver keeps reading across EOP; because `describe()` handed off its
        // join slot on page 0, page 0 must remain joined (left == 0) for the restored receiver.
        assert_eq!(receiver.recv_buf().unwrap().unwrap().2, b"first");
        assert_eq!(
            receiver.recv_buf().unwrap().unwrap().2,
            second_payload.as_slice()
        );
        unsafe {
            let page0 = sender.out_shmems[0].page();
            assert_eq!((*page0).receivers_joined_count.load(Ordering::Acquire), 1);
            assert_eq!((*page0).receivers_left_count.load(Ordering::Acquire), 0);
        }

        // The restored receiver inherits page 0's join slot and leaves it once on EOP.
        let mut restored =
            LlmpReceiver::on_existing_from_description(shmem_provider, &desc).unwrap();
        assert_eq!(restored.recv_buf().unwrap().unwrap().2, b"first");
        assert_eq!(
            restored.recv_buf().unwrap().unwrap().2,
            second_payload.as_slice()
        );
        unsafe {
            let page0 = sender.out_shmems[0].page();
            assert_eq!((*page0).receivers_joined_count.load(Ordering::Acquire), 1);
            assert_eq!((*page0).receivers_left_count.load(Ordering::Acquire), 1);
            sender.prune_old_pages();
        }
        assert_eq!(sender.out_shmems.len(), 1);

        drop(receiver);
        drop(restored);
        unsafe {
            let page1 = sender.out_shmems[0].page();
            assert_eq!((*page1).receivers_joined_count.load(Ordering::Acquire), 2);
            assert_eq!((*page1).receivers_left_count.load(Ordering::Acquire), 2);
        }
    }

    #[test]
    fn test_llmp_bounds_and_sender_lifecycle() {
        use core::{mem::size_of, ptr};

        use shmem_providers::NopShMemProvider;

        use crate::{
            BrokerId, Flags, LLMP_FLAG_INITIALIZED, LLMP_PAGE_HEADER_LEN, LLMP_TAG_END_OF_PAGE,
            LlmpMsg, LlmpSender, PAGE_DEINITIALIZED_MAGIC, llmp_msg_in_map,
            llmp_next_msg_ptr_checked, llmp_page_messages_mut_ptr,
        };

        let mut sp = NopShMemProvider::new().unwrap();
        let mut sender =
            LlmpSender::new(sp, ClientId(1), crate::PageRetention::PruneWhenDrained).unwrap();
        assert!(!sender.safe_to_unmap());
        assert!(sender.alloc_next(usize::MAX / 2).is_err());

        sender.send_buf(Tag(0x1337), &[1, 2, 3, 4]).unwrap();
        let last = sender.last_msg_sent;
        let off = unsafe { sender.out_shmems[0].msg_to_offset(last).unwrap() };
        let rt = sender.out_shmems[0].msg_from_offset(off).unwrap();
        assert_eq!(rt.cast_const(), last);
        assert_eq!(
            unsafe { (*rt).try_as_slice(&sender.out_shmems[0]).unwrap() },
            &[1, 2, 3, 4]
        );

        // shrink_alloced, corrupted size_used, cancel_send, and reset.
        let m = sender.alloc_next(128).unwrap();
        unsafe {
            sender.shrink_alloced(m, 16).unwrap();
            assert!(sender.shrink_alloced(m, 256).is_err());
            let page = sender.out_shmems.last_mut().unwrap().page_mut();
            let saved = (*page).size_used;
            (*page).size_used = usize::MAX - 8;
            assert!(sender.shrink_alloced(m, 8).is_err());
            (*page).size_used = saved;
            sender.cancel_send(m);
            assert_eq!(sender.alloc_next(32).unwrap(), m);
            sender.reset();
            let m2 = sender.alloc_next(32).unwrap();
            sender.cancel_send(m2);
        }

        // Offset bounds, alignment, and raw slice provenance checks.
        let map_size = 1024;
        let mut map = LlmpSharedMap::new(ClientId(0), sp.new_shmem(map_size).unwrap());
        let page_size = (map_size - LLMP_PAGE_HEADER_LEN) as u64;
        let msg_sz = size_of::<LlmpMsg>() as u64;
        assert!(map.msg_from_offset(1).is_err());
        assert!(map.msg_from_offset(page_size).is_err());
        assert!(map.msg_from_offset(page_size - msg_sz + 1).is_err());
        assert!(map.msg_from_offset(page_size - msg_sz).is_ok());
        unsafe {
            let page = map.page_mut();
            assert!(!llmp_msg_in_map(&map, page.byte_add(16).cast::<LlmpMsg>()));
            let tail = page
                .byte_add(map_size - size_of::<LlmpMsg>() - 8)
                .cast::<LlmpMsg>();
            (*tail).buf_len = 8;
            (*tail).buf_len_padded = 8;
            assert!((*tail).in_shmem(&map));

            let first = llmp_page_messages_mut_ptr(map.page_mut());
            (*first).buf_len = 16;
            (*first).buf_len_padded = 16;
            LlmpMsg::as_slice_mut_raw(first)[0] = 42;
            assert_eq!(LlmpMsg::as_slice_raw(first)[0], 42);
            assert!(llmp_next_msg_ptr_checked(&mut map, first, map_size + 1).is_err());
            (*first).buf_len_padded = u64::MAX;
            assert!(llmp_next_msg_ptr_checked(&mut map, first, 16).is_err());
            (*first).buf_len_padded = 1;
            assert!(llmp_next_msg_ptr_checked(&mut map, first, size_of::<LlmpMsg>()).is_err());
        }

        // Recycled page resets stale `broker`/`flags` on `alloc_next`.
        let mut dirty = LlmpSharedMap::new(ClientId(7), sp.new_shmem(4096).unwrap());
        unsafe {
            let first = llmp_page_messages_mut_ptr(dirty.page_mut());
            (*first).broker = BrokerId(0xDEAD);
            (*first).flags = Flags(0x7);
            (*dirty.page_mut())
                .magic
                .store_clear_release(PAGE_DEINITIALIZED_MAGIC);
            LlmpPage::receiver_joined(dirty.page_mut());
            LlmpPage::receiver_left(dirty.page_mut());
        }
        let mut recycle = LlmpSender {
            id: ClientId(7),
            last_msg_sent: ptr::null(),
            out_shmems: vec![LlmpSharedMap::new(ClientId(7), sp.new_shmem(4096).unwrap())],
            retention: crate::RetentionState::PruneWhenDrained {
                unused_shmem_cache: vec![dirty],
            },
            next_page_seq: 2,
            has_unsent_message: false,
            handed_off: core::cell::Cell::new(false),
            release_fn: NopShMemProvider::release_shmem,
            shmem_provider: sp,
        };
        unsafe {
            recycle.out_shmems[0] = recycle.new_or_unused_shmem(ClientId(7), 2, 1024).unwrap();
            let fresh = recycle.alloc_next(8).unwrap();
            assert_eq!(
                ((*fresh).broker, (*fresh).flags),
                (BrokerId(0), LLMP_FLAG_INITIALIZED)
            );
            recycle.cancel_send(fresh);
        }

        // Reattaching with `None` offset on a non-empty page must not overwrite msg 1 on EOP.
        let m = LlmpSharedMap::new(ClientId(0), sp.new_shmem(1024).unwrap());
        let mut s1 = LlmpSender::on_existing_shmem(sp, m.shmem, None).unwrap();
        s1.send_buf(Tag(0x1111), &[0x42; 8]).unwrap();
        let mut s2 =
            LlmpSender::on_existing_shmem(sp, s1.out_shmems.pop().unwrap().shmem, None).unwrap();
        unsafe {
            let eop = s2.alloc_eop().unwrap();
            let msg1 = llmp_page_messages_mut_ptr(s2.out_shmems[0].page_mut());
            assert_ne!(eop, msg1);
            assert_eq!((*msg1).tag, Tag(0x1111));
            assert_eq!(
                ((*eop).tag, (*eop).message_id.0),
                (LLMP_TAG_END_OF_PAGE, (*msg1).message_id.0 + 1)
            );
        }
    }

    #[test]
    #[should_panic(
        expected = "The receiver/broker could not process our sent llmp messages in time"
    )]
    fn test_llmp_prune_slow_receiver_panics() {
        use shmem_providers::NopShMemProvider;

        use crate::{EOP_MSG_SIZE, LLMP_CFG_MAX_PENDING_UNREAD_PAGES, LlmpSender};

        let mut sp = NopShMemProvider::new().unwrap();
        let mut sender =
            LlmpSender::new(sp, ClientId(0), crate::PageRetention::PruneWhenDrained).unwrap();
        sender.out_shmems = (0..=LLMP_CFG_MAX_PENDING_UNREAD_PAGES)
            .map(|_| LlmpSharedMap::new(ClientId(0), sp.new_shmem(1024).unwrap()))
            .collect();
        unsafe {
            let last = sender.out_shmems.last_mut().unwrap().page_mut();
            (*last).size_used = (*last).size_total - EOP_MSG_SIZE;
        }
        sender.alloc_next(16).unwrap();
    }

    #[test]
    fn test_llmp_page_reuse_ordering() {
        use core::sync::atomic::Ordering;

        use shmem_providers::NopShMemProvider;

        use crate::{
            LLMP_TAG_UNSET, LlmpSender, PAGE_DEINITIALIZED_MAGIC, llmp_page_messages_mut_ptr,
        };

        let mut sp = NopShMemProvider::new().unwrap();
        let mut sender =
            LlmpSender::new(sp, ClientId(0), crate::PageRetention::PruneWhenDrained).unwrap();
        let active = SendPagePtr(unsafe { sender.out_shmems[0].page_mut() });
        let mut cached = LlmpSharedMap::new(ClientId(0), sp.new_shmem(1024).unwrap());
        cached.mark_safe_to_unmap();
        let cached_ptr = SendPagePtr(unsafe { cached.page_mut() });
        unsafe {
            (*cached_ptr.0)
                .magic
                .store_clear_release(PAGE_DEINITIALIZED_MAGIC);
        };
        let crate::RetentionState::PruneWhenDrained { unused_shmem_cache } = &mut sender.retention
        else {
            panic!("expected PruneWhenDrained sender");
        };
        unused_shmem_cache.push(cached);

        std::thread::scope(|s| {
            s.spawn(move || unsafe {
                let (active, cached_ptr) = (active, cached_ptr);
                LlmpPage::receiver_joined(active.0.cast_const());
                assert_eq!(
                    (*llmp_page_messages_mut_ptr(cached_ptr.0)).tag,
                    LLMP_TAG_UNSET
                );
                LlmpPage::receiver_left(cached_ptr.0.cast_const());
            });
            unsafe {
                (*active.0).size_used = 64;
                (*active.0).max_alloc_size = 64;
                while (*cached_ptr.0).receivers_left_count.load(Ordering::Relaxed) == 0 {
                    core::hint::spin_loop();
                }
                let reused = sender.new_or_unused_shmem(ClientId(0), 2, 512).unwrap();
                assert_eq!(reused.page(), cached_ptr.0.cast_const());
                assert!(matches!(
                    &sender.retention,
                    crate::RetentionState::PruneWhenDrained { unused_shmem_cache }
                        if unused_shmem_cache.is_empty()
                ));
            }
        });
    }

    #[test]
    fn test_llmp_broker_hooks_and_forwarding() {
        use alloc::vec::Vec;
        use core::{mem::size_of, num::NonZeroUsize};

        use shmem_providers::NopShMemProvider;
        use tuple_list::tuple_list;

        use crate::{
            Broker, Flags, LLMP_TAG_CLIENT_EXIT, LlmpBroker, LlmpBrokerInner, LlmpHook, LlmpMsg,
            LlmpMsgHookResult, LlmpReceiver, LlmpSender,
        };

        #[derive(Debug)]
        struct TestHook;
        impl<SHM: ShMem, SP: ShMemProvider<ShMem = SHM>> LlmpHook<SHM, SP> for TestHook {
            fn on_new_message(
                &mut self,
                inner: &mut LlmpBrokerInner<SHM, SP>,
                _client_id: ClientId,
                tag: &mut Tag,
                flags: &mut Flags,
                msg: &mut [u8],
                _new_msgs: &mut Vec<(Tag, Flags, Vec<u8>)>,
            ) -> Result<LlmpMsgHookResult, libafl_core::Error> {
                match *tag {
                    Tag(0x1) => Ok(LlmpMsgHookResult::Handled),
                    Tag(0x10) => {
                        let extra = LlmpSharedMap::new(
                            ClientId(99),
                            inner.shmem_provider.new_shmem(1024).unwrap(),
                        );
                        inner.register_client(extra);
                        *tag = Tag(0x20);
                        *flags = Flags(0x3);
                        msg[0] ^= 0xFF;
                        Ok(LlmpMsgHookResult::ForwardToClients)
                    }
                    Tag(0x30) => {
                        *inner = LlmpBrokerInner::new(inner.shmem_provider.clone()).unwrap();
                        msg.reverse();
                        Ok(LlmpMsgHookResult::ForwardToClients)
                    }
                    _ => Ok(LlmpMsgHookResult::ForwardToClients),
                }
            }
        }

        let sp = NopShMemProvider::new().unwrap();
        let mut broker = LlmpBroker::new(sp, tuple_list!(TestHook)).unwrap();
        let mut s0 = LlmpSender::new(sp, ClientId(1), crate::PageRetention::KeepForever).unwrap();
        s0.send_buf(LLMP_TAG_CLIENT_EXIT, &[]).unwrap();
        s0.send_buf(Tag(0x1), &[0xAA]).unwrap();
        s0.send_buf(Tag(0x10), &[0xAA]).unwrap();
        unsafe {
            let last = s0.last_msg_sent;
            let after = last
                .cast_mut()
                .cast::<u8>()
                .add(size_of::<LlmpMsg>() + (*last).buf_len_padded as usize);
            core::ptr::write_bytes(after, 0xFE, 16);
        }
        let mut idle = LlmpSender::new(sp, ClientId(2), crate::PageRetention::KeepForever).unwrap();
        for s in [&mut s0, &mut idle] {
            let rx = LlmpReceiver::on_existing_shmem(sp, s.out_shmems.pop().unwrap().shmem, None)
                .unwrap();
            broker.inner_mut().add_client(rx);
        }
        assert!(broker.broker_once().unwrap());
        unsafe {
            let fwd = broker.inner().llmp_out.last_msg_sent;
            let tail = core::slice::from_raw_parts(
                fwd.cast::<u8>().add(size_of::<LlmpMsg>() + 1),
                (*fwd).buf_len_padded as usize - 1,
            );
            assert!(tail.iter().all(|&b| b == 0));
        }
        let mut out_rx = LlmpReceiver::on_existing_shmem(
            sp,
            broker.inner_mut().llmp_out.out_shmems.pop().unwrap().shmem,
            None,
        )
        .unwrap();
        assert_eq!(
            out_rx.recv_buf_with_flags().unwrap().unwrap(),
            (ClientId(1), Tag(0x20), Flags(0x3), &[0x55][..])
        );

        // Replacing `*inner` mid-hook must not UAF `recv_shmem`.
        let mut broker2 = LlmpBroker::new(sp, tuple_list!(TestHook)).unwrap();
        let mut s1 = LlmpSender::new(sp, ClientId(3), crate::PageRetention::KeepForever).unwrap();
        s1.send_buf(Tag(0x30), &[1, 2, 3, 4]).unwrap();
        let id = broker2
            .inner_mut()
            .register_client(LlmpSharedMap::existing(s1.out_shmems.pop().unwrap().shmem));
        unsafe { broker2.handle_new_msgs(id).unwrap() };
        let mut out_rx2 = LlmpReceiver::on_existing_shmem(
            sp,
            broker2.inner_mut().llmp_out.out_shmems.pop().unwrap().shmem,
            None,
        )
        .unwrap();
        assert_eq!(out_rx2.recv_buf().unwrap().unwrap().2, &[4, 3, 2, 1]);

        // `announce_client_exit` + `exit_cleanly_after = 1`.
        let mut broker3 = LlmpBroker::new(sp, tuple_list!()).unwrap();
        broker3.set_exit_after(NonZeroUsize::new(1).unwrap());
        let mut s2 = LlmpSender::new(sp, ClientId(0), crate::PageRetention::KeepForever).unwrap();
        LlmpBrokerInner::announce_client_exit(&mut s2, 0).unwrap();
        let rx2 =
            LlmpReceiver::on_existing_shmem(sp, s2.out_shmems.pop().unwrap().shmem, None).unwrap();
        broker3.inner_mut().add_client(rx2);
        broker3.loop_forever(None);
        assert!(!broker3.has_clients());
    }

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore)]
    fn test_llmp_eop_rollover_and_reattach() {
        use core::sync::atomic::Ordering;

        use tuple_list::tuple_list;

        use crate::{LLMP_CFG_INITIAL_MAP_SIZE, LlmpBroker, LlmpReceiver, LlmpSender};

        let mut sp = StdShMemProvider::new().unwrap();
        let half_plus = vec![0x42u8; (LLMP_CFG_INITIAL_MAP_SIZE / 2) + 1024];

        // `recv_blocking` across EOP.
        let mut s_block =
            LlmpSender::new(sp.clone(), ClientId(0), crate::PageRetention::KeepForever).unwrap();
        let desc0 = s_block.initial_shmem_description();
        unsafe { s_block.handle_out_eop(0).unwrap() };
        let waiter = std::thread::spawn(move || unsafe {
            let mut bg = StdShMemProvider::new().unwrap();
            let shm = bg.shmem_from_description(desc0).unwrap();
            let mut rx = LlmpReceiver::on_existing_shmem(bg, shm, None).unwrap();
            assert_eq!((*rx.recv_blocking().unwrap()).tag, Tag(0x7777));
        });
        while unsafe {
            (*s_block.out_shmems[1].page())
                .receivers_joined_count
                .load(Ordering::Acquire)
        } == 0
        {
            core::hint::spin_loop();
        }
        s_block.send_buf(Tag(0x7777), &[0x99]).unwrap();
        waiter.join().unwrap();

        // Repeated client restart handoff preserves single join slot without premature pruning.
        let mut broker = LlmpBroker::with_page_retention(
            sp.clone(),
            tuple_list!(),
            crate::PageRetention::PruneWhenDrained,
        )
        .unwrap();
        let init_bcast = LlmpSharedMap::existing(
            sp.clone_ref(&broker.inner().llmp_out.out_shmems[0].shmem)
                .unwrap(),
        );
        let mut client = LlmpClient::new(sp.clone(), init_bcast, ClientId(1)).unwrap();
        let _keep = sp.clone_ref(&client.sender().out_shmems[0].shmem).unwrap();
        for round in 0..6u8 {
            let cdesc = client.describe().unwrap();
            drop(client);
            broker.inner_mut().send_buf(Tag(0x500), &[round]).unwrap();
            client = LlmpClient::existing_client_from_description(sp.clone(), &cdesc).unwrap();
            unsafe {
                let page = client.receiver().current_recv_shmem.page();
                assert_eq!((*page).receivers_joined_count.load(Ordering::Acquire), 1);
                assert_eq!((*page).receivers_left_count.load(Ordering::Acquire), 0);
            }
            assert_eq!(client.recv_buf().unwrap().unwrap().2, &[round]);
            broker.inner_mut().send_buf(Tag(0x501), &half_plus).unwrap();
            assert_eq!(client.recv_buf().unwrap().unwrap().2.len(), half_plus.len());
        }

        // Multi-receiver hand-over-hand refcounting holds pages until slowest receiver leaves.
        let mut bcast = LlmpBroker::with_page_retention(
            sp.clone(),
            tuple_list!(),
            crate::PageRetention::PruneWhenDrained,
        )
        .unwrap();
        let p0 = bcast.inner().initial_shmem_description();
        let mut fast = LlmpReceiver::on_existing_shmem(
            sp.clone(),
            sp.shmem_from_description(p0).unwrap(),
            None,
        )
        .unwrap();
        let mut slow = LlmpReceiver::on_existing_shmem(
            sp.clone(),
            sp.shmem_from_description(p0).unwrap(),
            None,
        )
        .unwrap();
        for t in [Tag(0x101), Tag(0x102), Tag(0x103)] {
            bcast.inner_mut().send_buf(t, &half_plus).unwrap();
            assert_eq!(fast.recv_buf().unwrap().unwrap().1, t);
        }
        assert!(matches!(
            &bcast.inner().llmp_out.retention,
            crate::RetentionState::PruneWhenDrained { unused_shmem_cache }
                if unused_shmem_cache.is_empty()
        ));
        for t in [Tag(0x101), Tag(0x102), Tag(0x103)] {
            assert_eq!(slow.recv_buf().unwrap().unwrap().1, t);
        }

        // `new_p2p` recycles across rollovers and explicit-offset receiver joins its own slot.
        let mut p2p = LlmpClient::new_p2p(sp.clone(), ClientId(8)).unwrap();
        for i in 0..8u32 {
            p2p.send_buf(Tag(0x4400 + i), &half_plus).unwrap();
            assert_eq!(p2p.recv_buf().unwrap().unwrap().1, Tag(0x4400 + i));
        }
        let off = p2p.receiver().describe().unwrap().last_message_offset;
        let shm2 = sp
            .clone_ref(&p2p.receiver().current_recv_shmem.shmem)
            .unwrap();
        let mut rx2 = LlmpReceiver::on_existing_shmem(sp, shm2, off).unwrap();
        unsafe {
            let page = rx2.current_recv_shmem.page();
            assert_eq!((*page).receivers_joined_count.load(Ordering::Acquire), 2);
        }
        p2p.send_buf(Tag(0x5555), &[9u8]).unwrap();
        assert_eq!(p2p.recv_buf().unwrap().unwrap().1, Tag(0x5555));
        assert_eq!(rx2.recv_buf().unwrap().unwrap().1, Tag(0x5555));
    }

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore)]
    fn test_llmp_tcp_listener_ids() {
        use tuple_list::tuple_list;

        use crate::{Listener, LlmpBroker, tcp_bind};

        let mut sp = StdShMemProvider::new().unwrap();
        let l1 = tcp_bind(0).unwrap();
        let p1 = l1.local_addr().unwrap().port();
        let mut broker = LlmpBroker::new(sp.clone(), tuple_list!()).unwrap();
        broker
            .inner_mut()
            .launch_listener(Listener::Tcp(l1))
            .unwrap();

        let mut c1 = LlmpClient::create_attach_to_tcp(sp.clone(), p1).unwrap();
        assert_eq!(c1.sender().id(), ClientId(1));
        let b2b_map = LlmpSharedMap::new(ClientId(2), sp.new_shmem(4096).unwrap());
        assert_eq!(broker.inner_mut().register_client(b2b_map), ClientId(2));

        let l2 = tcp_bind(0).unwrap();
        let p2 = l2.local_addr().unwrap().port();
        broker
            .inner_mut()
            .launch_listener(Listener::Tcp(l2))
            .unwrap();
        let c2 = LlmpClient::create_attach_to_tcp(sp, p2).unwrap();
        assert_eq!(c2.sender().id(), ClientId(4));

        c1.send_buf(Tag(0xBEEF), b"hi").unwrap();
        while broker.inner().llmp_clients.len() < 5 {
            broker.broker_once().unwrap();
            std::thread::yield_now();
        }
        assert!(broker.inner().llmp_clients.iter().map(|c| c.id.0).eq(0..5));
        assert_eq!(broker.inner().num_clients_seen, 5);
        broker.broker_once().unwrap();
        assert_eq!(
            c1.recv_buf().unwrap().unwrap(),
            (ClientId(1), Tag(0xBEEF), b"hi".as_slice())
        );
    }

    #[test]
    fn test_recv_cursor_tracks_consumed_messages() {
        let sp = StdShMemProvider::new().unwrap();
        let mut client = LlmpClient::new_p2p(sp, ClientId(1)).unwrap();

        client.send_buf(Tag(1), b"a").unwrap();
        client.send_buf(Tag(2), b"b").unwrap();
        client.send_buf(Tag(3), b"c").unwrap();

        let c0 = client.receiver().recv_cursor();
        assert_eq!(client.recv_buf().unwrap().unwrap().1, Tag(1));
        let c1 = client.receiver().recv_cursor();
        assert_eq!(client.recv_buf().unwrap().unwrap().1, Tag(2));
        let c2 = client.receiver().recv_cursor();
        assert_eq!(client.recv_buf().unwrap().unwrap().1, Tag(3));
        let c3 = client.receiver().recv_cursor();

        assert_ne!(c0, c1, "cursor must advance after first message");
        assert_ne!(c1, c2, "cursor must advance after second message in burst");
        assert_ne!(c2, c3, "cursor must advance after third message in burst");
    }
}
