//! Broker message-interception hooks.

use alloc::{boxed::Box, vec::Vec};
use core::num::NonZeroUsize;
#[cfg(feature = "std")]
use core::sync::atomic::AtomicU32;

use libafl_core::{ClientId, Error};
use shmem_providers::ShMemDescription;

use crate::{
    BrokerId, Flags, LlmpPayloadSharedMapInfo, Tag,
    broker::{LlmpNewClientInfo, reserve_client_id},
};

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
/// Result of an LLMP Message hook
pub enum LlmpMsgHookResult {
    /// This has been handled in the broker. No need to forward.
    Handled,
    /// Forward this to the clients. We are not done here.
    ForwardToClients,
}

/// A message queued by a hook for broadcast.
#[derive(Debug)]
pub(crate) struct HookMsg {
    pub(crate) sender: ClientId,
    pub(crate) broker: BrokerId,
    pub(crate) tag: Tag,
    pub(crate) flags: Flags,
    pub(crate) payload: Vec<u8>,
}

/// The broker as seen by an [`LlmpHook`] while it handles a message.
///
/// New messages and clients are only added once all hooks for the current message returned `Ok`.
#[derive(Debug)]
pub struct LlmpHookContext<'a> {
    pub(crate) sender: ClientId,
    pub(crate) broker: BrokerId,
    pub(crate) new_msgs: &'a mut Vec<HookMsg>,
    pub(crate) new_clients: &'a mut Vec<LlmpNewClientInfo>,
    pub(crate) exit_cleanly_after: &'a mut Option<NonZeroUsize>,
    #[cfg(feature = "std")]
    pub(crate) next_client_id: &'a AtomicU32,
    #[cfg(not(feature = "std"))]
    pub(crate) next_client_id: &'a mut u32,
}

impl LlmpHookContext<'_> {
    /// The client that sent the current message, possibly via another broker.
    #[must_use]
    pub const fn sender(&self) -> ClientId {
        self.sender
    }

    /// The broker that the current message came from.
    #[must_use]
    pub const fn broker(&self) -> BrokerId {
        self.broker
    }

    /// Broadcast a new message from the broker itself (`ClientId(0)`).
    pub fn emit(&mut self, tag: Tag, flags: Flags, payload: impl Into<Vec<u8>>) {
        self.new_msgs.push(HookMsg {
            sender: ClientId(0),
            broker: BrokerId::LOCAL,
            tag,
            flags,
            payload: payload.into(),
        });
    }

    /// Broadcast a message with the sender and broker of the current message.
    ///
    /// Return [`LlmpMsgHookResult::Handled`] as well to replace the current message.
    pub fn emit_as_sender(&mut self, tag: Tag, flags: Flags, payload: impl Into<Vec<u8>>) {
        self.new_msgs.push(HookMsg {
            sender: self.sender,
            broker: self.broker,
            tag,
            flags,
            payload: payload.into(),
        });
    }

    /// Register a new client by the description of its outgoing map, and return its id.
    ///
    /// If the map is invalid, the broker ignores the client under `std`, and fails otherwise.
    pub fn register_client(&mut self, description: ShMemDescription) -> ClientId {
        let id = reserve_client_id(self.next_client_id);
        let map_info = LlmpPayloadSharedMapInfo::from_description(description);
        self.new_clients
            .push(LlmpNewClientInfo::new(map_info, id.0));
        id
    }

    /// See [`crate::LlmpBrokerInner::set_exit_cleanly_after`].
    ///
    /// Unlike [`Self::emit`], [`Self::emit_as_sender`], and [`Self::register_client`], this takes
    /// effect immediately even if a later hook for the current message returns `Err`.
    pub fn set_exit_cleanly_after(&mut self, n_clients: NonZeroUsize) {
        *self.exit_cleanly_after = Some(n_clients);
    }
}

/// Broker-side LLMP message hook.
///
/// Hooks inspect each message the broker receives from its clients and decide whether to forward
/// it. `msg` borrows directly from the client's shared-memory page (no copies).
///
/// A hook may update `msg_tag` / `msg_flags` before returning
/// [`LlmpMsgHookResult::ForwardToClients`] to forward the unchanged payload with a new tag or new
/// flags. To replace the payload, call [`LlmpHookContext::emit_as_sender`] and return
/// [`LlmpMsgHookResult::Handled`].
///
/// Forwarded and emitted tags must not be reserved internal LLMP framing tags, or the broker
/// returns an [`Error`].
///
/// `LlmpHook` is dyn-compatible; `Box<dyn LlmpHook>` implements `LlmpHook` and can be used in a
/// hook tuple.
///
/// ```
/// use libafl_core::{ClientId, Error};
/// use ll_mp::{Flags, LlmpHook, LlmpHookContext, LlmpMsgHookResult, Tag};
///
/// /// Uppercases all text messages, and forwards everything else.
/// struct Uppercase;
///
/// const TEXT: Tag = Tag(0x1);
///
/// impl LlmpHook for Uppercase {
///     fn on_new_message(
///         &mut self,
///         ctx: &mut LlmpHookContext<'_>,
///         _client_id: ClientId,
///         msg_tag: &mut Tag,
///         msg_flags: &mut Flags,
///         msg: &[u8],
///     ) -> Result<LlmpMsgHookResult, Error> {
///         if *msg_tag != TEXT {
///             return Ok(LlmpMsgHookResult::ForwardToClients);
///         }
///         ctx.emit_as_sender(*msg_tag, *msg_flags, msg.to_ascii_uppercase());
///         Ok(LlmpMsgHookResult::Handled)
///     }
/// }
/// ```
#[cfg_attr(
    doctest,
    doc = "\n```compile_fail,E0046\nuse ll_mp::LlmpHook;\n\nstruct Empty;\nimpl LlmpHook for Empty {}\n```"
)]
pub trait LlmpHook {
    /// Hook called whenever a new message is received. It receives an LLMP message as input,
    /// does something with it (read, forward, emit new messages, etc.), and decides whether to
    /// discard or forward it.
    ///
    /// `client_id` is the ID of the local receiver on this broker that delivered the message,
    /// whereas [`LlmpHookContext::sender`] is the original sender recorded in the message header
    /// (which may differ for messages forwarded from another broker or sender).
    fn on_new_message(
        &mut self,
        ctx: &mut LlmpHookContext<'_>,
        client_id: ClientId,
        msg_tag: &mut Tag,
        msg_flags: &mut Flags,
        msg: &[u8],
    ) -> Result<LlmpMsgHookResult, Error>;

    /// Hook called whenever there is a timeout.
    fn on_timeout(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

impl<H> LlmpHook for Box<H>
where
    H: LlmpHook + ?Sized,
{
    #[inline]
    fn on_new_message(
        &mut self,
        ctx: &mut LlmpHookContext<'_>,
        client_id: ClientId,
        msg_tag: &mut Tag,
        msg_flags: &mut Flags,
        msg: &[u8],
    ) -> Result<LlmpMsgHookResult, Error> {
        (**self).on_new_message(ctx, client_id, msg_tag, msg_flags, msg)
    }

    #[inline]
    fn on_timeout(&mut self) -> Result<(), Error> {
        (**self).on_timeout()
    }
}

/// A tuple of Llmp hooks. They are evaluated sequentially, and returns if one decides to filter out the evaluated message.
pub trait LlmpHookTuple {
    /// Whether this hook tuple contains any active hooks.
    const HAS_HOOKS: bool = true;

    /// Call all hook callbacks on new message.
    fn on_new_message_all(
        &mut self,
        ctx: &mut LlmpHookContext<'_>,
        client_id: ClientId,
        msg_tag: &mut Tag,
        msg_flags: &mut Flags,
        msg: &[u8],
    ) -> Result<LlmpMsgHookResult, Error>;

    /// Call all hook callbacks on timeout.
    fn on_timeout_all(&mut self) -> Result<(), Error>;
}

impl LlmpHookTuple for () {
    const HAS_HOOKS: bool = false;

    #[inline]
    fn on_new_message_all(
        &mut self,
        _ctx: &mut LlmpHookContext<'_>,
        _client_id: ClientId,
        _msg_tag: &mut Tag,
        _msg_flags: &mut Flags,
        _msg: &[u8],
    ) -> Result<LlmpMsgHookResult, Error> {
        Ok(LlmpMsgHookResult::ForwardToClients)
    }

    #[inline]
    fn on_timeout_all(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

impl<Head, Tail> LlmpHookTuple for (Head, Tail)
where
    Head: LlmpHook,
    Tail: LlmpHookTuple,
{
    #[inline]
    fn on_new_message_all(
        &mut self,
        ctx: &mut LlmpHookContext<'_>,
        client_id: ClientId,
        msg_tag: &mut Tag,
        msg_flags: &mut Flags,
        msg: &[u8],
    ) -> Result<LlmpMsgHookResult, Error> {
        match self
            .0
            .on_new_message(ctx, client_id, msg_tag, msg_flags, msg)?
        {
            LlmpMsgHookResult::Handled => {
                // message handled, stop early
                Ok(LlmpMsgHookResult::Handled)
            }
            LlmpMsgHookResult::ForwardToClients => {
                // message should be forwarded, continue iterating
                self.1
                    .on_new_message_all(ctx, client_id, msg_tag, msg_flags, msg)
            }
        }
    }

    #[inline]
    fn on_timeout_all(&mut self) -> Result<(), Error> {
        self.0.on_timeout()?;
        self.1.on_timeout_all()
    }
}
