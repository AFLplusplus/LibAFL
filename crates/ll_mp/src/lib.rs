/*!
A library for low level message passing

To send new messages, the clients place a new message at the end of their
`client_out_mem` (zero-copy via [`LlmpSender::reserve`] / `LlmpSender::send_serialized`,
or via [`LlmpSender::send_buf`]). If the current map is filled up, they place an end of page (`EOP`)
msg and roll over to a recycled or newly allocated [`ShMem`].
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
mod broker;
mod client;
mod hooks;
mod page;
mod receiver;
mod sender;
mod transport;
#[cfg(all(test, feature = "std"))]
mod unlink_tests;

#[cfg(feature = "std")]
use core::time::Duration;
use core::{
    fmt::Debug,
    ops::{BitAnd, BitOr, Not},
};

#[cfg(feature = "std")]
pub(crate) use anchor::AnchorDescription;
#[cfg(feature = "std")]
pub use anchor::UnlinkPolicy;
#[cfg(feature = "std")]
pub use broker::Brokers;
#[cfg(any(unix, all(windows, feature = "std")))]
pub use broker::LlmpShutdownSignalHandler;
pub use broker::{Broker, LlmpBroker, LlmpBrokerInner};
pub use client::{LlmpClient, LlmpClientDescription, LlmpConnection};
pub use hooks::{LlmpHook, LlmpHookContext, LlmpHookTuple, LlmpMsgHookResult};
#[cfg(all(test, unix, feature = "std", not(target_os = "haiku")))]
use libafl_core::ClientId;
#[cfg(feature = "std")]
use libafl_core::Error;
#[cfg(feature = "std")]
pub(crate) use page::max_reusable_pages;
#[cfg(all(test, unix, feature = "std", not(target_os = "haiku")))]
pub(crate) use page::shmem2page_mut;
#[cfg(feature = "std")]
pub(crate) use page::split_u64;
pub(crate) use page::{
    AtomicMsgId, EOP_MSG_SIZE, ExpectedPage, FIRST_PAGE_SEQ, LLMP_MAX_ALLOC_BUF_LEN,
    LLMP_PAGE_HEADER_LEN, LlmpPageLink, LlmpPayloadSharedMapInfo, MAX_CACHED_PAGE_BYTES,
    MAX_CACHED_PAGES, MAX_MAP_SIZE, MIN_PAGE_SIZE, MsgIdInt, PAGE_DEINITIALIZED_MAGIC,
    PAGE_INITIALIZED_MAGIC, PAGE_PARKED_MAGIC, PageInitMode, PageReuse, is_recyclable_page_size,
    llmp_msg_buf_mut_ptr, llmp_pad_len, llmp_page_init, llmp_page_messages_mut_ptr,
    next_shmem_size, reuse_pool_budget,
};
pub use page::{AtomicPageU64, LlmpMsg, LlmpPage, LlmpSharedMap};
#[cfg(feature = "std")]
pub(crate) use page::{RejectedShMem, msg_offset_from_env};
pub use receiver::LlmpReceiver;
pub(crate) use receiver::{ReceiverJoin, ReceiverMode};
pub(crate) use sender::PublishMode;
#[cfg(feature = "std")]
pub(crate) use sender::RetentionState;
pub use sender::{LlmpSender, SendGrant};
use serde::{Deserialize, Serialize};
#[cfg(doc)]
use shmem_providers::ShMem;
use shmem_providers::ShMemDescription;
#[cfg(all(test, unix, feature = "std", not(target_os = "haiku")))]
pub(crate) use transport::tcp_bind;
#[cfg(feature = "std")]
pub use transport::{LLMP_TCP_MAX_MSG_LEN, Listener, ListenerStream, recv_tcp_msg, send_tcp_msg};
pub use transport::{TcpRemoteNewMessage, TcpRequest, TcpResponse};

/// The max number of pages a client may have mapped that were not yet read by the broker
/// Usually, this value should not exceed `1`, else the broker cannot keep up with the amount of incoming messages.
/// Instead of increasing this value, you may consider sending new messages at a lower rate, else your Sender will eventually `OOM`.
pub(crate) const LLMP_CFG_MAX_PENDING_UNREAD_PAGES: usize = 3;
/// We'll start off with 256 megabyte maps per fuzzer client
#[cfg(not(feature = "llmp_small_maps"))]
pub(crate) const LLMP_CFG_INITIAL_MAP_SIZE: usize = 1 << 28;
/// If the `llmp_small_maps` feature is set, we start off with 1 meg.
#[cfg(feature = "llmp_small_maps")]
pub(crate) const LLMP_CFG_INITIAL_MAP_SIZE: usize = 1 << 20;
/// What byte count to align messages to
/// [`LlmpMsg`] sizes (including header) will always be rounded up to be a multiple of this value.
///
/// Keeping small messages on separate [`page::MIN_CACHE_LINE_SIZE`]-byte slots avoids cross-core
/// false sharing between a receiver reading message `N` and the sender writing message `N + 1`,
/// which dominates cross-process round-trip latency for small messages.
pub(crate) const LLMP_CFG_ALIGNNMENT: usize = page::MIN_CACHE_LINE_SIZE;

/// A msg fresh from the press: No tag got sent by the user yet
pub(crate) const LLMP_TAG_UNSET: Tag = Tag(0xDEADAF);
/// This message should not exist yet. Some bug in unsafe code!
pub(crate) const LLMP_TAG_UNINITIALIZED: Tag = Tag(0xA143AF11);
/// The end of page message
/// When receiving this, a new sharedmap needs to be allocated.
pub(crate) const LLMP_TAG_END_OF_PAGE: Tag = Tag(0xAF1E0F1);
/// A new client for this broker got added.
pub(crate) const LLMP_TAG_NEW_SHM_CLIENT: Tag = Tag(0xC11E471);
/// A client wants to disconnect from this broker
pub(crate) const LLMP_TAG_CLIENT_EXIT: Tag = Tag(0xC11E472);
/// The sender on this map is exiting (if broker exits, clients should exit gracefully);
pub(crate) const LLMP_TAG_EXITING: Tag = Tag(0x13C5171);
/// Client gave up as the receiver/broker was too slow
pub(crate) const LLMP_SLOW_RECEIVER_PANIC: Tag = Tag(0x70051041);

/// Unused...
pub const LLMP_FLAG_INITIALIZED: Flags = Flags(0x0);
/// This message was compressed in transit
pub const LLMP_FLAG_COMPRESSED: Flags = Flags(0x1);
/// From another broker.
pub const LLMP_FLAG_FROM_B2B: Flags = Flags(0x2);
/// From another machine (with the `multi_machine` mode)
pub const LLMP_FLAG_FROM_MM: Flags = Flags(0x4);

/// If broker2broker is enabled, bind to public IP
#[cfg(all(feature = "std", feature = "llmp_bind_public"))]
pub(crate) const LLMP_BIND_ADDR: &str = "0.0.0.0";

/// If broker2broker is disabled, bind to localhost
#[cfg(all(feature = "std", not(feature = "llmp_bind_public")))]
pub(crate) const LLMP_BIND_ADDR: &str = "127.0.0.1";

/// An env var of this value indicates that the set value was a NULL PTR
#[cfg(feature = "std")]
pub(crate) const NULL_ENV_STR: &str = "_NULL";

/// Internal broker-side control message tags decoded by [`Tag::as_broker_control`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum BrokerControlTag {
    /// Client gave up because the broker was too slow.
    SlowReceiverPanic,
    /// Client requested disconnection from the broker.
    ClientExit,
    /// A new shared-memory client was announced to the broker.
    NewShmClient,
}

/// TAGs used throughout llmp
#[repr(transparent)]
#[derive(Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Tag(pub u32);

impl Tag {
    /// Returns `true` if `self` is reserved for LLMP internal protocol framing and must not be
    /// sent directly by user callers or forwarded onto the broadcast page.
    #[inline]
    pub(crate) const fn is_reserved_internal(self) -> bool {
        matches!(
            self,
            LLMP_TAG_NEW_SHM_CLIENT
                | LLMP_TAG_END_OF_PAGE
                | LLMP_TAG_UNINITIALIZED
                | LLMP_TAG_UNSET
        )
    }

    /// Returns `true` if `self` requires receiver-side control handling (EOP, exit, or unset).
    #[inline]
    pub(crate) const fn is_receiver_control(self) -> bool {
        matches!(
            self,
            LLMP_TAG_END_OF_PAGE | LLMP_TAG_EXITING | LLMP_TAG_UNSET
        )
    }

    /// Decodes `self` into a [`BrokerControlTag`] if it is an internal broker control message.
    #[inline]
    pub(crate) const fn as_broker_control(self) -> Option<BrokerControlTag> {
        match self {
            LLMP_SLOW_RECEIVER_PANIC => Some(BrokerControlTag::SlowReceiverPanic),
            LLMP_TAG_CLIENT_EXIT => Some(BrokerControlTag::ClientExit),
            LLMP_TAG_NEW_SHM_CLIENT => Some(BrokerControlTag::NewShmClient),
            _ => None,
        }
    }

    /// Returns `true` if `self` is an internal broker control message.
    #[cfg(feature = "std")]
    #[inline]
    pub(crate) const fn is_broker_control(self) -> bool {
        self.as_broker_control().is_some()
    }
}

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

impl BrokerId {
    /// Sentinel ID representing a message originating from the local broker.
    pub(crate) const LOCAL: Self = Self(0);
}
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
        if *self & LLMP_FLAG_FROM_MM == LLMP_FLAG_FROM_MM {
            f.write_str("FROM_MM")?;
        }
        f.write_str(" )")
    }
}

impl BitAnd for Flags {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl BitOr for Flags {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl Not for Flags {
    type Output = Self;

    #[inline]
    fn not(self) -> Self::Output {
        Self(!self.0)
    }
}

/// The message ID, an ever-increasing number, unique only to a sharedmap/page.
#[cfg(target_pointer_width = "64")]
#[repr(transparent)]
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MessageId(pub(crate) u64);
/// The message ID, an ever-increasing number, unique only to a sharedmap/page.
#[cfg(not(target_pointer_width = "64"))]
#[repr(transparent)]
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MessageId(pub(crate) u32);

/// Description of a shared map.
/// May be used to restore the map by id.
#[derive(Debug, Copy, Clone, Serialize, Deserialize)]
pub struct LlmpDescription {
    /// Info about the [`ShMem`] in use
    pub(crate) shmem: ShMemDescription,
    /// The last message sent or received, depnding on page type
    pub(crate) last_message_offset: Option<u64>,
    /// Anchor page and expected page identity for [`PageRetention::UnlinkAfter`] receivers.
    #[cfg(feature = "std")]
    pub(crate) anchor: Option<AnchorDescription>,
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

/// Adaptive spin-then-yield (and optional sleep) backoff for lock-free polling loops.
pub(crate) struct Backoff {
    step: u32,
}

impl Backoff {
    /// Spin iterations before yielding: long enough (tens of microseconds) to cover a peer
    /// copying a multi-MiB message, so blocking receives keep spin-wait latency instead of
    /// paying a scheduler round trip in request/response exchanges.
    const SPIN_LIMIT: u32 = 4096;
    #[cfg(feature = "std")]
    const YIELD_LIMIT: u32 = Self::SPIN_LIMIT + 64;

    #[inline]
    pub(crate) const fn new() -> Self {
        Self { step: 0 }
    }

    #[cfg(feature = "std")]
    #[inline]
    pub(crate) fn reset(&mut self) {
        self.step = 0;
    }

    #[inline]
    pub(crate) fn snooze(&mut self) {
        if self.step < Self::SPIN_LIMIT {
            core::hint::spin_loop();
            self.step += 1;
        } else {
            #[cfg(feature = "std")]
            std::thread::yield_now();
            #[cfg(not(feature = "std"))]
            core::hint::spin_loop();
        }
    }

    #[cfg(feature = "std")]
    #[inline]
    pub(crate) fn snooze_with_sleep(&mut self, sleep_dur: Duration) {
        if self.step < Self::SPIN_LIMIT {
            core::hint::spin_loop();
            self.step += 1;
        } else if self.step < Self::YIELD_LIMIT {
            std::thread::yield_now();
            self.step += 1;
        } else {
            std::thread::sleep(sleep_dur);
        }
    }
}

#[cfg(test)]
#[cfg(all(unix, feature = "std", not(target_os = "haiku")))]
mod tests;
