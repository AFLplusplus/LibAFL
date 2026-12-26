//! Broker message-interception hooks.

use alloc::{boxed::Box, vec::Vec};

use libafl_core::{ClientId, Error};

use crate::{Flags, Tag};

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
/// Result of an LLMP Message hook
pub enum LlmpMsgHookResult {
    /// This has been handled in the broker. No need to forward.
    Handled,
    /// Forward this to the clients. We are not done here.
    ForwardToClients,
}

/// Broker-side LLMP message hook.
///
/// Hooks inspect each message the broker receives from its clients and decide whether to forward
/// it. `msg` borrows directly from the client's shared-memory page (no copies).
///
/// A hook may update `msg_tag` / `msg_flags` before returning
/// [`LlmpMsgHookResult::ForwardToClients`] to forward the unchanged payload with a new tag or new
/// flags (preserving the incoming message's sender and broker IDs). To rewrite a payload, push the
/// replacement `(tag, flags, payload)` to `new_msgs` and return [`LlmpMsgHookResult::Handled`];
/// every entry in `new_msgs` is broadcast to all clients after the hook tuple returns with the
/// broker's sender ID (`ClientId(0)`, local broker) rather than the incoming message's sender or
/// broker ID.
///
/// Forwarded tags and tags in `new_msgs` must not be reserved internal LLMP framing tags, or the
/// broker returns an [`Error`].
///
/// `LlmpHook` is dyn-compatible; `Box<dyn LlmpHook>` implements `LlmpHook` and can be used in a
/// hook tuple.
///
/// # Migrating an existing hook
///
/// Remove the shared-memory type parameters and broker argument. Borrow the payload as a
/// slice instead of a mutable slice. A hook that only observes messages can simply forward them:
///
/// ```
/// use libafl_core::{ClientId, Error};
/// use ll_mp::{Flags, LlmpHook, LlmpMsgHookResult, Tag};
///
/// #[derive(Default)]
/// struct Count(usize);
///
/// impl LlmpHook for Count {
///     fn on_new_message(
///         &mut self,
///         _: ClientId,
///         _: &mut Tag,
///         _: &mut Flags,
///         _: &[u8],
///         _: &mut Vec<(Tag, Flags, Vec<u8>)>,
///     ) -> Result<LlmpMsgHookResult, Error> {
///         self.0 += 1;
///         Ok(LlmpMsgHookResult::ForwardToClients)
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
    fn on_new_message(
        &mut self,
        client_id: ClientId,
        msg_tag: &mut Tag,
        msg_flags: &mut Flags,
        msg: &[u8],
        new_msgs: &mut Vec<(Tag, Flags, Vec<u8>)>,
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
        client_id: ClientId,
        msg_tag: &mut Tag,
        msg_flags: &mut Flags,
        msg: &[u8],
        new_msgs: &mut Vec<(Tag, Flags, Vec<u8>)>,
    ) -> Result<LlmpMsgHookResult, Error> {
        (**self).on_new_message(client_id, msg_tag, msg_flags, msg, new_msgs)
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
        client_id: ClientId,
        msg_tag: &mut Tag,
        msg_flags: &mut Flags,
        msg: &[u8],
        new_msgs: &mut Vec<(Tag, Flags, Vec<u8>)>,
    ) -> Result<LlmpMsgHookResult, Error>;

    /// Call all hook callbacks on timeout.
    fn on_timeout_all(&mut self) -> Result<(), Error>;
}

impl LlmpHookTuple for () {
    const HAS_HOOKS: bool = false;

    #[inline]
    fn on_new_message_all(
        &mut self,
        _client_id: ClientId,
        _msg_tag: &mut Tag,
        _msg_flags: &mut Flags,
        _msg: &[u8],
        _new_msgs: &mut Vec<(Tag, Flags, Vec<u8>)>,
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
        client_id: ClientId,
        msg_tag: &mut Tag,
        msg_flags: &mut Flags,
        msg: &[u8],
        new_msgs: &mut Vec<(Tag, Flags, Vec<u8>)>,
    ) -> Result<LlmpMsgHookResult, Error> {
        match self
            .0
            .on_new_message(client_id, msg_tag, msg_flags, msg, new_msgs)?
        {
            LlmpMsgHookResult::Handled => {
                // message handled, stop early
                Ok(LlmpMsgHookResult::Handled)
            }
            LlmpMsgHookResult::ForwardToClients => {
                // message should be forwarded, continue iterating
                self.1
                    .on_new_message_all(client_id, msg_tag, msg_flags, msg, new_msgs)
            }
        }
    }

    #[inline]
    fn on_timeout_all(&mut self) -> Result<(), Error> {
        self.0.on_timeout()?;
        self.1.on_timeout_all()
    }
}
