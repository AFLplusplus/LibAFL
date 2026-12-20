//! LLMP client and connection wrapper (`LlmpClient`, `LlmpConnection`).

#[cfg(feature = "std")]
use core::time::Duration;
#[cfg(feature = "std")]
use std::io;
#[cfg(all(unix, feature = "std"))]
use std::path::Path;

#[cfg(feature = "std")]
use libafl_core::format;
use libafl_core::{ClientId, Error};
#[cfg(feature = "alloc")]
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use shmem_providers::{ShMem, ShMemProvider};

#[cfg(all(unix, feature = "std"))]
use crate::transport::uds_connect_broker;
#[cfg(feature = "std")]
use crate::transport::{
    BrokerHandshake, Listener, register_sender_over_stream, tcp_bind, tcp_connect_broker,
};
use crate::{
    Flags, LlmpBroker, LlmpDescription, LlmpHookTuple, LlmpMsg, LlmpReceiver, LlmpSender,
    LlmpSharedMap, PageRetention, ReceiverJoin, ReceiverMode, SendBatch, SendGrant, Tag,
};

/// An LLMP instance that is either a broker or a connected client.
#[derive(Debug)]
pub enum LlmpConnection<HT, SHM, SP> {
    /// A broker and its background listener thread.
    IsBroker {
        /// The [`LlmpBroker`] of this [`LlmpConnection`].
        broker: LlmpBroker<HT, SHM, SP>,
    },
    /// A client connected to the broker.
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
    /// Creates either a broker if the TCP port is not bound, or a client connected to this port.
    #[cfg(feature = "std")]
    pub fn on_port(shmem_provider: SP, port: u16) -> Result<Self, Error> {
        Self::on_port_with_page_retention(shmem_provider, port, PageRetention::KeepForever)
    }

    /// Creates either a broker with the given [`PageRetention`] policy if the TCP port is not
    /// bound, or a client connected to this port.
    #[cfg(feature = "std")]
    pub fn on_port_with_page_retention(
        shmem_provider: SP,
        port: u16,
        retention: PageRetention,
    ) -> Result<Self, Error> {
        retention.validate_for_tcp_broker()?;
        match tcp_bind(port) {
            Ok(listener) => {
                log::info!("We're the broker");
                let mut broker = LlmpBroker::with_page_retention(shmem_provider, (), retention)?;
                let listener_thread = broker
                    .inner_mut()
                    .launch_listener(Listener::Tcp(listener))?;
                broker.inner_mut().listener_threads.push(listener_thread);
                Ok(LlmpConnection::IsBroker { broker })
            }
            Err(Error::OsError(e, ..)) if e.kind() == io::ErrorKind::AddrInUse => {
                log::info!("We're the client (internal port already bound by broker, {e:#?})");
                let client = LlmpClient::create_attach_to_tcp(shmem_provider, port)?;
                Ok(LlmpConnection::IsClient { client })
            }
            Err(e) => {
                log::error!("{e:?}");
                Err(e)
            }
        }
    }

    /// Creates a new broker on the given TCP port.
    #[cfg(feature = "std")]
    pub fn broker_on_port(shmem_provider: SP, port: u16) -> Result<Self, Error> {
        Ok(LlmpConnection::IsBroker {
            broker: LlmpBroker::create_attach_to_tcp(shmem_provider, (), port)?,
        })
    }

    /// Creates a new client on the given TCP port.
    #[cfg(feature = "std")]
    pub fn client_on_port(shmem_provider: SP, port: u16) -> Result<Self, Error> {
        let client = LlmpClient::create_attach_to_tcp(shmem_provider, port)?;
        Ok(LlmpConnection::IsClient { client })
    }
}

impl<MT, SHM, SP> LlmpConnection<MT, SHM, SP>
where
    MT: LlmpHookTuple<SHM, SP>,
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    /// Describe this connection in a reproducible fashion if it is a client.
    pub fn describe(&self) -> Result<LlmpClientDescription, Error> {
        match self {
            LlmpConnection::IsClient { client } => client.describe(),
            LlmpConnection::IsBroker { .. } => Err(Error::unsupported(
                "Only client connections can be described for restart",
            )),
        }
    }

    /// Recreate an existing client from a stored description.
    pub fn existing_client_from_description(
        shmem_provider: SP,
        description: &LlmpClientDescription,
    ) -> Result<LlmpConnection<MT, SHM, SP>, Error> {
        Ok(LlmpConnection::IsClient {
            client: LlmpClient::existing_client_from_description(shmem_provider, description)?,
        })
    }

    /// Sends the given buffer over this connection, whether client or broker.
    #[inline]
    pub fn send_buf(&mut self, tag: Tag, buf: &[u8]) -> Result<(), Error> {
        match self {
            LlmpConnection::IsBroker { broker } => broker.inner.send_buf(tag, buf),
            LlmpConnection::IsClient { client } => client.send_buf(tag, buf),
        }
    }

    /// Send `buf` with explicit `flags`.
    #[inline]
    pub fn send_buf_with_flags(&mut self, tag: Tag, buf: &[u8], flags: Flags) -> Result<(), Error> {
        match self {
            LlmpConnection::IsBroker { broker } => {
                broker.inner.send_buf_with_flags(tag, flags, buf)
            }
            LlmpConnection::IsClient { client } => client.send_buf_with_flags(tag, flags, buf),
        }
    }
}

/// A restorable client description.
#[derive(Debug, Copy, Clone, Serialize, Deserialize)]
pub struct LlmpClientDescription {
    /// Description of the sender.
    pub(crate) sender: LlmpDescription,
    /// Description of the receiver.
    pub(crate) receiver: LlmpDescription,
}

/// Client side of LLMP (outgoing sender + incoming broadcast receiver).
#[derive(Debug)]
pub struct LlmpClient<SHM, SP> {
    /// Outgoing channel to the broker.
    sender: LlmpSender<SHM, SP>,
    /// Incoming (broker) broadcast map.
    receiver: LlmpReceiver<SHM, SP>,
}

impl<SHM, SP> LlmpClient<SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    /// Creates a new [`LlmpClient`] on a non-anchored broker [`LlmpSharedMap`].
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

    /// Create a point-to-point channel instead of using a broker-client channel.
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

    /// Reattach to vacant client maps, inheriting the previous receiver's join slot.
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

    /// Recreate this client from a previous [`LlmpClient::to_env`].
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

    /// Create an existing client from description.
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

    /// Reserve a zero-copy writable slice directly in the outgoing shared-memory page.
    #[inline]
    pub fn reserve(&mut self, len: usize) -> Result<SendGrant<'_, SHM, SP>, Error> {
        self.sender.reserve(len)
    }

    /// Begin a batched send session with a single `Ordering::Release` publish on flush/drop.
    #[inline]
    pub fn batch(&mut self) -> SendBatch<'_, SHM, SP> {
        self.sender.batch()
    }

    /// Write a message zero-copy directly into shared memory via closure `f`.
    #[inline]
    pub fn send_with<F>(
        &mut self,
        tag: Tag,
        flags: Flags,
        max_len: usize,
        f: F,
    ) -> Result<usize, Error>
    where
        F: FnOnce(&mut [u8]) -> Result<usize, Error>,
    {
        self.sender.send_with(tag, flags, max_len, f)
    }

    /// Serialize `value` zero-copy directly into shared memory using `postcard`.
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn send_serialized<T: Serialize>(&mut self, tag: Tag, value: &T) -> Result<usize, Error> {
        self.sender.send_serialized(tag, value)
    }

    /// Serialize `value` with explicit `flags` zero-copy directly into shared memory.
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn send_serialized_with_flags<T: Serialize>(
        &mut self,
        tag: Tag,
        flags: Flags,
        value: &T,
    ) -> Result<usize, Error> {
        self.sender.send_serialized_with_flags(tag, flags, value)
    }

    /// Allocates a message of the given size, tags it, and sends it off.
    #[inline]
    pub fn send_buf(&mut self, tag: Tag, buf: &[u8]) -> Result<(), Error> {
        self.sender.send_buf(tag, buf)
    }

    /// Send a `buf` with the given `flags`.
    #[inline]
    pub fn send_buf_with_flags(&mut self, tag: Tag, flags: Flags, buf: &[u8]) -> Result<(), Error> {
        self.sender.send_buf_with_flags(tag, flags, buf)
    }

    /// Receive a raw pointer to the next broadcast message.
    ///
    /// # Safety
    /// Returns a raw pointer into the receive mapping.
    #[inline]
    pub unsafe fn recv(&mut self) -> Result<Option<*mut LlmpMsg>, Error> {
        unsafe { self.receiver.recv() }
    }

    /// Wait until the next message arrives and return a raw pointer to it.
    ///
    /// # Safety
    /// Returns a raw pointer into the receive mapping.
    #[inline]
    pub unsafe fn recv_blocking(&mut self) -> Result<*mut LlmpMsg, Error> {
        unsafe { self.receiver.recv_blocking() }
    }

    /// Returns the next `(sender, tag, buf)` zero-copy slice if available, else `None`.
    #[expect(clippy::type_complexity)]
    #[inline]
    pub fn recv_buf(&mut self) -> Result<Option<(ClientId, Tag, &[u8])>, Error> {
        self.receiver.recv_buf()
    }

    /// Wait until a message becomes available and return `(sender, tag, buf)` zero-copy.
    #[inline]
    pub fn recv_buf_blocking(&mut self) -> Result<(ClientId, Tag, &[u8]), Error> {
        self.receiver.recv_buf_blocking()
    }

    /// Receive a zero-copy slice including transmission `flags`.
    #[expect(clippy::type_complexity)]
    #[inline]
    pub fn recv_buf_with_flags(&mut self) -> Result<Option<(ClientId, Tag, Flags, &[u8])>, Error> {
        self.receiver.recv_buf_with_flags()
    }

    /// Wait until a message becomes available and return `(sender, tag, flags, buf)` zero-copy.
    #[inline]
    pub fn recv_buf_blocking_with_flags(&mut self) -> Result<(ClientId, Tag, Flags, &[u8]), Error> {
        self.receiver.recv_buf_blocking_with_flags()
    }

    /// Wait up to `timeout` for the next message, returning `Ok(None)` on timeout.
    #[cfg(feature = "std")]
    #[expect(clippy::type_complexity)]
    #[inline]
    pub fn recv_buf_timeout(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<(ClientId, Tag, &[u8])>, Error> {
        self.receiver.recv_buf_timeout(timeout)
    }

    /// Receive and deserialize a `postcard`-encoded message directly from shared memory.
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn recv_deserialized<T: DeserializeOwned>(
        &mut self,
    ) -> Result<Option<(ClientId, Tag, Flags, T)>, Error> {
        self.receiver.recv_deserialized()
    }

    /// Block until a message arrives and deserialize it directly from shared memory.
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn recv_deserialized_blocking<T: DeserializeOwned>(
        &mut self,
    ) -> Result<(ClientId, Tag, Flags, T), Error> {
        self.receiver.recv_deserialized_blocking()
    }

    /// Creates a new [`LlmpClient`], reading the broker map id and len from env.
    #[cfg(feature = "std")]
    pub fn create_using_env(mut shmem_provider: SP, env_var: &str) -> Result<Self, Error> {
        let sender_provider = shmem_provider.clone();
        let broker_shmem = shmem_provider.existing_from_env(env_var)?;
        let receiver = LlmpReceiver::on_existing_shmem(shmem_provider, broker_shmem, None)?;
        let client_id = unsafe { (*receiver.current_recv_shmem.page()).sender_id };
        let sender = LlmpSender::new(sender_provider, client_id, PageRetention::PruneWhenDrained)?;
        Ok(Self { sender, receiver })
    }

    #[cfg(feature = "std")]
    fn from_broker_handshake<S: io::Read + io::Write>(
        mut shmem_provider: SP,
        mut handshake: BrokerHandshake<S>,
    ) -> Result<Self, Error> {
        let mut sender = LlmpSender::new(
            shmem_provider.clone(),
            ClientId(0),
            PageRetention::PruneWhenDrained,
        )?;
        let broker_shmem =
            shmem_provider.shmem_from_description(handshake.broker_shmem_description)?;
        let receiver = LlmpReceiver::on_existing_shmem(shmem_provider, broker_shmem, None)?;
        register_sender_over_stream(&mut handshake.stream, &mut sender)?;
        Ok(Self { sender, receiver })
    }

    /// Connect to a broker on TCP `port` and attach both sender and broadcast receiver.
    #[cfg(feature = "std")]
    pub fn create_attach_to_tcp(shmem_provider: SP, port: u16) -> Result<Self, Error> {
        Self::from_broker_handshake(shmem_provider, tcp_connect_broker(port)?)
    }

    /// Connect to a broker over a Unix domain socket and attach both sender and broadcast receiver.
    #[cfg(all(unix, feature = "std"))]
    pub fn create_attach_to_uds<P: AsRef<Path>>(
        shmem_provider: SP,
        path: P,
    ) -> Result<Self, Error> {
        Self::from_broker_handshake(shmem_provider, uds_connect_broker(path.as_ref())?)
    }
}

impl<SHM, SP> LlmpClient<SHM, SP>
where
    SHM: ShMem,
{
    /// Waits for the sender to be safe to unmap.
    pub fn await_safe_to_unmap_blocking(&self) {
        self.sender.await_safe_to_unmap_blocking();
    }

    /// Returns whether this client's outgoing page is safe to unmap.
    #[inline]
    pub fn safe_to_unmap(&self) -> bool {
        self.sender.safe_to_unmap()
    }

    /// For debug purposes: mark the client as safe to unmap even if unread.
    ///
    /// # Safety
    /// May cause premature unmapping if a receiver has not yet attached.
    pub unsafe fn mark_safe_to_unmap(&mut self) {
        unsafe {
            self.sender.mark_safe_to_unmap();
        }
    }

    /// Write the current state to env for restart restoration.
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

    /// Describe this client so it can be restored later (e.g. after a crash).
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
    /// Outgoing channel to the broker.
    #[inline]
    #[must_use]
    pub fn sender(&self) -> &LlmpSender<SHM, SP> {
        &self.sender
    }

    /// Outgoing channel to the broker (mut).
    #[inline]
    #[must_use]
    pub fn sender_mut(&mut self) -> &mut LlmpSender<SHM, SP> {
        &mut self.sender
    }

    /// Consume this client and return only its outgoing sender, dropping the broadcast receiver.
    #[must_use]
    pub fn into_sender(self) -> LlmpSender<SHM, SP> {
        self.sender
    }

    /// Incoming (broker) broadcast map.
    #[inline]
    #[must_use]
    pub fn receiver(&self) -> &LlmpReceiver<SHM, SP> {
        &self.receiver
    }

    /// Incoming (broker) broadcast map (mut).
    #[inline]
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
