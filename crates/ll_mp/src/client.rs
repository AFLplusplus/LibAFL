//! High-level [`LlmpClient`] and [`LlmpConnection`] wrappers.

#[cfg(feature = "std")]
use std::io;

#[cfg(feature = "std")]
use libafl_core::format;
use libafl_core::{ClientId, Error};
use serde::{Deserialize, Serialize};
use shmem_providers::{ShMem, ShMemProvider};

#[cfg(doc)]
use crate::LlmpBrokerInner;
use crate::{
    Flags, LlmpBroker, LlmpDescription, LlmpHookTuple, LlmpMsg, LlmpReceiver, LlmpSender,
    LlmpSharedMap, PageRetention, ReceiverJoin, ReceiverMode, SendGrant, Tag,
};
#[cfg(feature = "std")]
use crate::{
    Listener,
    transport::{register_sender_over_tcp, tcp_bind, tcp_connect_broker},
};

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

                let mut broker = LlmpBroker::with_page_retention(shmem_provider, (), retention)?;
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
            broker: LlmpBroker::create_attach_to_tcp(shmem_provider, (), port)?,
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
    MT: LlmpHookTuple,
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    /// Describe this in a reproducible fashion, if it's a client.
    ///
    /// Transfers client ownership just like [`LlmpClient::describe`], returning
    /// [`Error::IllegalState`] if already handed off.
    pub fn describe(&mut self) -> Result<LlmpClientDescription, Error> {
        match self {
            LlmpConnection::IsClient { client } => client.describe(),
            LlmpConnection::IsBroker { .. } => Err(Error::unsupported(
                "Only client connections can be described for restart",
            )),
        }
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
    pub fn send_buf_with_flags(&mut self, tag: Tag, flags: Flags, buf: &[u8]) -> Result<(), Error> {
        match self {
            LlmpConnection::IsBroker { broker } => {
                broker.inner.send_buf_with_flags(tag, flags, buf)
            }
            LlmpConnection::IsClient { client } => client.send_buf_with_flags(tag, flags, buf),
        }
    }
}

/// A restorable client description
#[derive(Debug, Copy, Clone, Serialize, Deserialize)]
pub struct LlmpClientDescription {
    /// Description of the sender
    pub(crate) sender: LlmpDescription,
    /// Description of the receiver
    pub(crate) receiver: LlmpDescription,
}

/// Client side of LLMP
#[derive(Debug)]
pub struct LlmpClient<SHM, SP> {
    /// Outgoing channel to the broker
    pub(crate) sender: LlmpSender<SHM, SP>,
    /// Incoming (broker) broadcast map
    pub(crate) receiver: LlmpReceiver<SHM, SP>,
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

    /// Reserve a zero-copy writable slice of `len` bytes directly in the outgoing shared-memory
    /// page, rolling over to a new page if needed.
    ///
    /// See [`LlmpSender::reserve`] for details.
    #[inline]
    pub fn reserve(&mut self, len: usize) -> Result<SendGrant<'_, SHM, SP>, Error> {
        self.sender.reserve(len)
    }

    /// Try to reserve all contiguous spare payload capacity remaining on the current outgoing page
    /// without rolling over.
    ///
    /// See [`LlmpSender::try_reserve_spare`] for details.
    #[must_use]
    #[inline]
    pub fn try_reserve_spare(&mut self) -> Option<SendGrant<'_, SHM, SP>> {
        self.sender.try_reserve_spare()
    }

    /// Serialize `value` using `postcard` directly into the outgoing shared-memory page with zero
    /// heap allocations and zero intermediate copies.
    ///
    /// `T::serialize` may be called up to three times on rollover and must be deterministic; see
    /// [`LlmpSender::send_serialized`].
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn send_serialized<T: Serialize + ?Sized>(
        &mut self,
        tag: Tag,
        value: &T,
    ) -> Result<usize, Error> {
        self.sender.send_serialized(tag, value)
    }

    /// Serialize `value` with explicit `flags` using `postcard` directly into the outgoing
    /// shared-memory page with zero heap allocations and zero intermediate copies.
    ///
    /// `T::serialize` may be called up to three times on rollover and must be deterministic; see
    /// [`LlmpSender::send_serialized_with_flags`].
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn send_serialized_with_flags<T: Serialize + ?Sized>(
        &mut self,
        tag: Tag,
        flags: Flags,
        value: &T,
    ) -> Result<usize, Error> {
        self.sender.send_serialized_with_flags(tag, flags, value)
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
    #[must_use]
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

    /// Write the current state to env.
    /// A new client can attach to exactly the same state by calling [`LlmpClient::on_existing_from_env()`].
    ///
    /// Transfers both the sender's page ownership and the receiver's join slot on the current page,
    /// returning [`Error::IllegalState`] if either half has already been handed off.
    ///
    /// # Safety
    /// Writes to env variables and may only be done single-threaded.
    #[cfg(feature = "std")]
    pub unsafe fn to_env(&mut self, env_name: &str) -> Result<(), Error> {
        self.receiver.ensure_can_handoff()?;
        self.sender.ensure_can_handoff()?;
        let prev_handed_off = self.receiver.mode.is_handed_off();
        unsafe {
            self.receiver.to_env(&format!("{env_name}_RECEIVER"))?;
            self.sender
                .to_env(&format!("{env_name}_SENDER"))
                .inspect_err(|_| self.receiver.mode.set_handed_off(prev_handed_off))?;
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

    /// Describe this client in a way that it can be recreated, for example after a crash.
    ///
    /// Transfers both the sender's page ownership and the receiver's join slot on the current page
    /// to the future restored client, returning [`Error::IllegalState`] if either half has already
    /// been handed off (and leaving the receiver unchanged if describing the sender fails). Use
    /// [`Self::snapshot_description`] to inspect the descriptor without transferring ownership.
    pub fn describe(&mut self) -> Result<LlmpClientDescription, Error> {
        let prev_handed_off = self.receiver.mode.is_handed_off();
        let receiver = self.receiver.describe()?;
        let sender = self
            .sender
            .describe()
            .inspect_err(|_| self.receiver.mode.set_handed_off(prev_handed_off))?;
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
