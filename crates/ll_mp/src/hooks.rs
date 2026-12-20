//! Broker message hooks with zero-copy read-only fast path.

use alloc::vec::Vec;
use core::fmt::{self, Debug};

use libafl_core::{ClientId, Error};

use crate::{Flags, LlmpBrokerInner, Tag};

/// Result of an LLMP message hook.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum LlmpMsgHookResult {
    /// This message has been handled in the broker; do not forward to clients.
    Handled,
    /// Forward this message to clients.
    ForwardToClients,
}

/// Broker-side message hook.
///
/// Hooks that only inspect messages without mutating the payload bytes or
/// `LlmpBrokerInner` should set [`Self::IS_READ_ONLY`] to `true` and implement
/// [`Self::on_new_message_ro`]. This allows [`crate::LlmpBroker`] to pass a
/// zero-copy `&[u8]` slice directly from the client's shared-memory page,
/// eliminating staging copies and per-message client-table re-lookups.
pub trait LlmpHook<SHM, SP> {
    /// Whether this hook only inspects messages via [`Self::on_new_message_ro`]
    /// without mutating payload bytes or [`LlmpBrokerInner`].
    const IS_READ_ONLY: bool = false;

    /// Hook called whenever a new message is received (mutable / full-access path).
    ///
    /// Defaults to delegating to [`Self::on_new_message_ro`], so read-only hooks only need
    /// to set `const IS_READ_ONLY: bool = true;` and implement [`Self::on_new_message_ro`].
    fn on_new_message(
        &mut self,
        _broker_inner: &mut LlmpBrokerInner<SHM, SP>,
        client_id: ClientId,
        msg_tag: &mut Tag,
        msg_flags: &mut Flags,
        msg: &mut [u8],
        new_msgs: &mut Vec<(Tag, Flags, Vec<u8>)>,
    ) -> Result<LlmpMsgHookResult, Error> {
        <Self as LlmpHook<SHM, SP>>::on_new_message_ro(
            self, client_id, msg_tag, msg_flags, msg, new_msgs,
        )
    }

    /// Zero-copy read-only hook called when [`Self::IS_READ_ONLY`] is `true`.
    ///
    /// `msg` borrows directly from the client's shared-memory page without copying.
    fn on_new_message_ro(
        &mut self,
        _client_id: ClientId,
        _msg_tag: &mut Tag,
        _msg_flags: &mut Flags,
        _msg: &[u8],
        _new_msgs: &mut Vec<(Tag, Flags, Vec<u8>)>,
    ) -> Result<LlmpMsgHookResult, Error> {
        Ok(LlmpMsgHookResult::ForwardToClients)
    }

    /// Hook called whenever there is a timeout.
    fn on_timeout(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

/// Ergonomic closure-based zero-copy read-only broker hook.
///
/// Inspects each incoming payload zero-copy directly from shared memory and
/// decides whether to [`LlmpMsgHookResult::Handled`] or
/// [`LlmpMsgHookResult::ForwardToClients`].
pub struct ReadOnlyHookFn<F> {
    f: F,
}

impl<F> Debug for ReadOnlyHookFn<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadOnlyHookFn").finish_non_exhaustive()
    }
}

impl<F> ReadOnlyHookFn<F>
where
    F: FnMut(ClientId, &mut Tag, &mut Flags, &[u8]) -> Result<LlmpMsgHookResult, Error>,
{
    /// Wrap a closure as a zero-copy read-only [`LlmpHook`].
    #[must_use]
    pub const fn new(f: F) -> Self {
        Self { f }
    }
}

impl<F, SHM, SP> LlmpHook<SHM, SP> for ReadOnlyHookFn<F>
where
    F: FnMut(ClientId, &mut Tag, &mut Flags, &[u8]) -> Result<LlmpMsgHookResult, Error>,
{
    const IS_READ_ONLY: bool = true;

    #[inline]
    fn on_new_message_ro(
        &mut self,
        client_id: ClientId,
        msg_tag: &mut Tag,
        msg_flags: &mut Flags,
        msg: &[u8],
        _new_msgs: &mut Vec<(Tag, Flags, Vec<u8>)>,
    ) -> Result<LlmpMsgHookResult, Error> {
        (self.f)(client_id, msg_tag, msg_flags, msg)
    }
}

/// A tuple of LLMP hooks evaluated sequentially, stopping early if one returns
/// [`LlmpMsgHookResult::Handled`].
pub trait LlmpHookTuple<SHM, SP> {
    /// Whether this hook tuple contains any active hooks.
    const HAS_HOOKS: bool = true;

    /// Whether every hook in this tuple supports the zero-copy read-only fast path.
    const IS_READ_ONLY: bool = false;

    /// Call all hook callbacks on a new message (mutable staging path).
    fn on_new_message_all(
        &mut self,
        inner: &mut LlmpBrokerInner<SHM, SP>,
        client_id: ClientId,
        msg_tag: &mut Tag,
        msg_flags: &mut Flags,
        msg: &mut [u8],
        new_msgs: &mut Vec<(Tag, Flags, Vec<u8>)>,
    ) -> Result<LlmpMsgHookResult, Error>;

    /// Call all hook callbacks on a new message using the zero-copy read-only path.
    fn on_new_message_ro_all(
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

impl<SHM, SP> LlmpHookTuple<SHM, SP> for () {
    const HAS_HOOKS: bool = false;
    const IS_READ_ONLY: bool = true;

    #[inline]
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

    #[inline]
    fn on_new_message_ro_all(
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

impl<Head, Tail, SHM, SP> LlmpHookTuple<SHM, SP> for (Head, Tail)
where
    Head: LlmpHook<SHM, SP>,
    Tail: LlmpHookTuple<SHM, SP>,
{
    const IS_READ_ONLY: bool = Head::IS_READ_ONLY && Tail::IS_READ_ONLY;

    #[inline]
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
            LlmpMsgHookResult::Handled => Ok(LlmpMsgHookResult::Handled),
            LlmpMsgHookResult::ForwardToClients => self
                .1
                .on_new_message_all(inner, client_id, msg_tag, msg_flags, msg, new_msgs),
        }
    }

    #[inline]
    fn on_new_message_ro_all(
        &mut self,
        client_id: ClientId,
        msg_tag: &mut Tag,
        msg_flags: &mut Flags,
        msg: &[u8],
        new_msgs: &mut Vec<(Tag, Flags, Vec<u8>)>,
    ) -> Result<LlmpMsgHookResult, Error> {
        match self
            .0
            .on_new_message_ro(client_id, msg_tag, msg_flags, msg, new_msgs)?
        {
            LlmpMsgHookResult::Handled => Ok(LlmpMsgHookResult::Handled),
            LlmpMsgHookResult::ForwardToClients => self
                .1
                .on_new_message_ro_all(client_id, msg_tag, msg_flags, msg, new_msgs),
        }
    }

    #[inline]
    fn on_timeout_all(&mut self) -> Result<(), Error> {
        self.0.on_timeout()?;
        self.1.on_timeout_all()
    }
}
