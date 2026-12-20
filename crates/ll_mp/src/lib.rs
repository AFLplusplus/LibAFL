/*!
A library for low level message passing (LLMP).

To send new messages, clients place a new message at the end of their
`client_out_mem` (zero-copy via [`LlmpSender::reserve`] / [`LlmpSender::send_serialized`],
or via [`LlmpSender::send_buf`]). If the current map fills up, they place an end-of-page
(`EOP`) message and roll over to a recycled or newly allocated [`shmem_providers::ShMem`].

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

The broker polls active clients, runs zero-copy read-only hooks ([`LlmpHook::IS_READ_ONLY`])
or mutating hooks, and broadcasts forwarded messages onto its centralized broadcast map
with batched atomic publication:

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

Check out the `llmp_test` example in `./examples`, or run `cargo run --example llmp_test`.
*/
#![doc = include_str!("../README.md")]
/*! */
#![cfg_attr(feature = "document-features", doc = document_features::document_features!())]
#![no_std]
#![cfg_attr(
    not(test),
    warn(
        missing_debug_implementations,
        missing_docs,
        trivial_numeric_casts,
        unused_extern_crates,
        unused_import_braces,
        unused_qualifications,
    )
)]
#![cfg_attr(
    test,
    deny(
        missing_debug_implementations,
        missing_docs,
        trivial_numeric_casts,
        unused_extern_crates,
        unused_import_braces,
        unused_qualifications,
        unused_must_use,
    )
)]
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

use core::{
    fmt::Debug,
    ops::{BitAnd, BitOr, Not},
};

#[cfg(feature = "std")]
use libafl_core::Error;
use serde::{Deserialize, Serialize};
use shmem_providers::ShMemDescription;

#[cfg(feature = "std")]
pub use anchor::UnlinkPolicy;
#[cfg(all(feature = "std", any(unix, windows)))]
pub use broker::LlmpShutdownSignalHandler;
pub use broker::{
    Broker, BrokerConfig, DEFAULT_MAX_MSGS_PER_CLIENT_TURN, LlmpBroker, LlmpBrokerInner,
};
#[cfg(feature = "std")]
pub use broker::{Brokers, ShutdownHandle};
pub use client::{LlmpClient, LlmpClientDescription, LlmpConnection};
pub use hooks::{LlmpHook, LlmpHookTuple, LlmpMsgHookResult, ReadOnlyHookFn};
pub use page::{AtomicPageU64, LlmpMsg, LlmpPage, LlmpSharedMap};
pub use receiver::LlmpReceiver;
pub use sender::{LlmpSender, SendBatch, SendGrant, SenderConfig, SlowReceiverPolicy};
#[cfg(feature = "std")]
pub use transport::{Listener, ListenerStream, recv_tcp_msg, send_tcp_msg};
pub use transport::{TcpRemoteNewMessage, TcpRequest, TcpResponse};

#[cfg(feature = "std")]
pub(crate) use anchor::AnchorDescription;
#[cfg(all(test, unix, feature = "std", not(target_os = "haiku")))]
pub(crate) use page::llmp_msg_in_map;
#[cfg(feature = "std")]
pub(crate) use page::split_u64;
pub(crate) use page::{
    AtomicMsgId, EOP_MSG_SIZE, ExpectedPage, FIRST_PAGE_SEQ, LLMP_MAX_ALLOC_BUF_LEN,
    LLMP_PAGE_HEADER_LEN, LlmpPageLink, LlmpPayloadSharedMapInfo, MsgIdInt,
    PAGE_DEINITIALIZED_MAGIC, PAGE_INITIALIZED_MAGIC, PageInitMode, llmp_msg_buf_mut_ptr,
    llmp_next_msg_ptr_checked, llmp_pad_len, llmp_page_init, llmp_page_messages_mut_ptr,
    next_shmem_size,
};
#[cfg(feature = "std")]
pub(crate) use page::{RejectedShMem, msg_offset_from_env};
pub(crate) use receiver::{ReceiverJoin, ReceiverMode};
pub(crate) use sender::PublishMode;
#[cfg(feature = "std")]
pub(crate) use sender::RetentionState;

/// Default max number of unread pages a client may accumulate before triggering slow-receiver handling.
pub(crate) const LLMP_CFG_MAX_PENDING_UNREAD_PAGES: usize = 3;
/// Default initial map size (256 MiB unless `llmp_small_maps` is enabled).
#[cfg(not(feature = "llmp_small_maps"))]
pub(crate) const LLMP_CFG_INITIAL_MAP_SIZE: usize = 1 << 28;
/// Default initial map size when `llmp_small_maps` is enabled (1 MiB).
#[cfg(feature = "llmp_small_maps")]
pub(crate) const LLMP_CFG_INITIAL_MAP_SIZE: usize = 1 << 20;
/// Message alignment in bytes (each padded message slot ends on a multiple of this value).
pub(crate) const LLMP_CFG_ALIGNNMENT: usize = 8;

/// A msg fresh from the press: No tag got sent by the user yet.
pub(crate) const LLMP_TAG_UNSET: Tag = Tag(0xDEADAF);
/// This message should not exist yet.
pub(crate) const LLMP_TAG_UNINITIALIZED: Tag = Tag(0xA143AF11);
/// End-of-page marker pointing to the next shared map.
pub(crate) const LLMP_TAG_END_OF_PAGE: Tag = Tag(0xAF1E0F1);
/// A new client was registered on a background listener thread.
pub(crate) const LLMP_TAG_NEW_SHM_CLIENT: Tag = Tag(0xC11E471);
/// A client wants to disconnect from this broker.
pub(crate) const LLMP_TAG_CLIENT_EXIT: Tag = Tag(0xC11E472);
/// The sender on this map is exiting.
pub(crate) const LLMP_TAG_EXITING: Tag = Tag(0x13C5171);
/// Client gave up as the receiver/broker was too slow.
pub(crate) const LLMP_SLOW_RECEIVER_PANIC: Tag = Tag(0x70051041);

/// Default empty flags value.
pub const LLMP_FLAG_INITIALIZED: Flags = Flags(0x0);
/// This message was compressed in transit.
pub const LLMP_FLAG_COMPRESSED: Flags = Flags(0x1);
/// Message originated from another broker (B2B).
pub const LLMP_FLAG_FROM_B2B: Flags = Flags(0x2);
/// Message originated from another machine (`multi_machine` mode).
pub const LLMP_FLAG_FROM_MM: Flags = Flags(0x4);

/// Default TCP bind IP address when `llmp_bind_public` is enabled.
#[cfg(all(feature = "std", feature = "llmp_bind_public"))]
pub(crate) const LLMP_BIND_IP: core::net::IpAddr =
    core::net::IpAddr::V4(core::net::Ipv4Addr::UNSPECIFIED);

/// Default TCP bind IP address when `llmp_bind_public` is disabled.
#[cfg(all(feature = "std", not(feature = "llmp_bind_public")))]
pub(crate) const LLMP_BIND_IP: core::net::IpAddr =
    core::net::IpAddr::V4(core::net::Ipv4Addr::LOCALHOST);

/// An env var of this value indicates that the stored message pointer was null.
#[cfg(feature = "std")]
pub(crate) const NULL_ENV_STR: &str = "_NULL";

/// Message tag used throughout LLMP.
#[repr(transparent)]
#[derive(Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Tag(pub u32);

impl Tag {
    /// Returns `true` if `self` is reserved for LLMP internal protocol framing and must not be
    /// sent directly by user callers.
    #[inline]
    pub(crate) const fn is_reserved_for_user(self) -> bool {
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

    /// Returns `true` if `self` is an internal broker control message.
    #[inline]
    pub(crate) const fn is_broker_control(self) -> bool {
        matches!(
            self,
            LLMP_SLOW_RECEIVER_PANIC | LLMP_TAG_CLIENT_EXIT | LLMP_TAG_NEW_SHM_CLIENT
        )
    }
}

impl Debug for Tag {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_fmt(format_args!("Tag({:X})", self.0))
    }
}

/// The broker ID, used for broker-to-broker (B2B) communication and loop prevention.
#[repr(transparent)]
#[derive(
    Debug, Default, Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
pub struct BrokerId(pub u32);

impl BrokerId {
    /// Sentinel ID representing a message originating from the local broker.
    pub const LOCAL: Self = Self(0);

    /// Returns `true` if this ID represents the local broker.
    #[inline]
    #[must_use]
    pub const fn is_local(self) -> bool {
        self.0 == Self::LOCAL.0
    }
}

/// Bitflags attached to LLMP messages (e.g. compression, B2B, or user-defined bits).
#[repr(transparent)]
#[derive(Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Flags(pub u32);

impl Debug for Flags {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_fmt(format_args!("Flags{:x}( ", self.0))?;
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

/// The message ID, an ever-increasing number unique per shared page.
#[cfg(target_pointer_width = "64")]
#[repr(transparent)]
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MessageId(pub(crate) u64);

/// The message ID, an ever-increasing number unique per shared page.
#[cfg(not(target_pointer_width = "64"))]
#[repr(transparent)]
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MessageId(pub(crate) u32);

/// Description of a shared map that can be used to restore a sender or receiver by ID.
#[derive(Debug, Copy, Clone, Serialize, Deserialize)]
pub struct LlmpDescription {
    /// Info about the [`shmem_providers::ShMem`] in use.
    pub(crate) shmem: ShMemDescription,
    /// Offset of the last message sent or received on this page.
    pub(crate) last_message_offset: Option<u64>,
    /// Anchor page and expected page identity for [`PageRetention::UnlinkAfter`] receivers.
    #[cfg(feature = "std")]
    pub(crate) anchor: Option<AnchorDescription>,
}

/// Controls how an [`LlmpSender`] or [`LlmpBroker`] retains sealed shared-memory pages.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum PageRetention {
    /// Never drop or unlink sealed pages so late-joining receivers can replay full history.
    KeepForever,
    /// Prune and recycle sealed pages into an internal cache once every joined receiver has left.
    PruneWhenDrained,
    /// Unlink and drop sealed 1-to-many broadcast pages according to [`UnlinkPolicy`],
    /// publishing the oldest remaining live page through a small permanent anchor page.
    #[cfg(feature = "std")]
    UnlinkAfter(UnlinkPolicy),
}

#[cfg(feature = "std")]
impl PageRetention {
    /// Validate that this policy is safe for a broker accepting listener connections.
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

/// Adaptive spin -> yield (-> optional sleep) backoff for lock-free polling loops.
pub(crate) struct Backoff {
    step: u32,
}

impl Backoff {
    const SPIN_LIMIT: u32 = 64;
    #[cfg(feature = "std")]
    const YIELD_LIMIT: u32 = 128;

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
    pub(crate) fn snooze_with_sleep(&mut self, sleep_dur: core::time::Duration) {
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
