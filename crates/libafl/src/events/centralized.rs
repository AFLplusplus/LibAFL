//! Centralized event manager is a special event manager that will be used to achieve a more efficient message passing architecture.

// Some technical details..
// A very standard multi-process fuzzing using centralized event manager will consist of 4 components
// 1. The "fuzzer clients", the fuzzer that will do the "normal" fuzzing
// 2. The "centralized broker, the broker that gathers all the testcases from all the fuzzer clients
// 3. The "main evaluator", the evaluator node that will evaluate all the testcases pass by the centralized event manager to see if the testcases are worth propagating
// 4. The "main broker", the gathers the stats from the fuzzer clients and broadcast the newly found testcases from the main evaluator.

#[cfg(feature = "llmp_compression")]
use alloc::vec::Vec;
use alloc::{boxed::Box, string::String};
#[cfg(feature = "multi_machine")]
use core::net::SocketAddr;
use core::{fmt::Debug, marker::PhantomData, num::NonZeroUsize, time::Duration};
use std::process;

use libafl_bolts::{
    ClientId,
    llmp::{
        Broker, Brokers, LlmpBroker, LlmpClient, LlmpClientDescription, LlmpDescription,
        LlmpHookTuple, LlmpSender, PageRetention, Tag,
    },
    shmem::{ShMem, ShMemProvider},
    tuples::tuple_list,
};
#[cfg(feature = "llmp_compression")]
use libafl_bolts::{compress::GzipCompressor, llmp::LLMP_FLAG_COMPRESSED};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use super::{AwaitRestartSafe, EventWithStats};
#[cfg(feature = "llmp_compression")]
use crate::events::llmp::COMPRESS_THRESHOLD;
#[cfg(feature = "multi_machine")]
use crate::events::multi_machine::{NodeDescriptor, TcpMultiMachineHooks};
use crate::{
    Error,
    common::HasMetadata,
    events::{
        CentralizedLlmpHook, DEFAULT_BROKER_PAGE_RETENTION, Event, EventConfig, EventFirer,
        EventManagerHooksTuple, EventManagerId, EventReceiver, EventRestarter, HasEventManagerId,
        LlmpEventManagerBuilder, LlmpRestartingEventManager, LogSeverity, ProgressReporter,
        RestartableEventManager, RestartingMgr, Restorable, SendExiting, StdLlmpEventHook,
        launcher::{ClientDescription, LaunchableEventManager, SpawnMode},
        llmp::{BROKER_IDLE_SLEEP, BROKER_LOOP_TIMEOUT, send_event_with_stats},
        std_maybe_report_progress, std_report_progress,
    },
    inputs::Input,
    monitors::Monitor,
    state::{
        HasCurrentTestcase, HasExecutions, HasImported, HasLastReportTime, HasSolutions,
        MaybeHasClientPerfMonitor, Stoppable,
    },
};

pub(crate) const LLMP_TAG_TO_MAIN: Tag = Tag(0x3453453);

/// Default TCP port used by the secondary centralized LLMP broker.
pub const DEFAULT_CENTRALIZED_BROKER_PORT: u16 = 1338;

/// Standard inner manager type used by [`CentralizedEventManagerBuilder`].
pub type StdCentralizedInnerMgr<I, S, SHM, SP> = LlmpRestartingEventManager<(), I, S, SHM, SP>;

/// Role-specific LLMP connection to the centralized broker.
///
/// Secondary workers only forward candidate events to the centralized broker and never read its
/// broadcast channel, so they hold a sender-only handle to avoid mapping or pinning broadcast pages.
#[derive(Debug)]
enum CentralizedLink<SHM, SP> {
    Main(LlmpClient<SHM, SP>),
    Secondary(LlmpSender<SHM, SP>),
}

impl<SHM, SP> CentralizedLink<SHM, SP> {
    #[inline]
    fn sender(&self) -> &LlmpSender<SHM, SP> {
        match self {
            Self::Main(client) => client.sender(),
            Self::Secondary(sender) => sender,
        }
    }

    #[inline]
    fn sender_mut(&mut self) -> &mut LlmpSender<SHM, SP> {
        match self {
            Self::Main(client) => client.sender_mut(),
            Self::Secondary(sender) => sender,
        }
    }

    #[inline]
    const fn is_main(&self) -> bool {
        matches!(self, Self::Main(_))
    }
}

/// A wrapper manager to implement a main-secondary architecture with another broker
#[derive(Debug)]
pub struct CentralizedEventManager<EM, I, S, SHM, SP> {
    inner: EM,
    /// The centralized LLMP connection for inter-process communication
    link: CentralizedLink<SHM, SP>,
    #[cfg(feature = "llmp_compression")]
    compressor: GzipCompressor,
    /// Reusable scratch buffer for `forward_to_main`, capped at `EVENT_BUFFER_MAX_RETAINED`.
    #[cfg(feature = "llmp_compression")]
    event_buffer: Vec<u8>,
    phantom: PhantomData<(I, S)>,
}

impl CentralizedEventManager<(), (), (), (), ()> {
    /// Creates a builder for [`CentralizedEventManager`]
    #[must_use]
    pub fn builder() -> CentralizedEventManagerBuilder {
        CentralizedEventManagerBuilder::new()
    }
}

/// Builder for [`CentralizedEventManager`].
///
/// Call [`Self::build_on_port`] / [`Self::build_from_client`] directly, or attach a
/// [`CentralizedInnerBackend`] via [`Self::inner`] and pass the builder to
/// [`crate::events::Launcher::launch`]. The first launched client (`client.id() == 1`) becomes the
/// main evaluator node; all others attach as sender-only secondary nodes.
#[derive(Debug)]
pub struct CentralizedEventManagerBuilder<B = (), SP = ()> {
    is_main: bool,
    inner: B,
    shmem_provider: SP,
    centralized_broker_port: u16,
    centralized_page_retention: PageRetention,
    #[cfg(feature = "multi_machine")]
    multi_machine_node_descriptor: Option<NodeDescriptor<SocketAddr>>,
}

impl Default for CentralizedEventManagerBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl CentralizedEventManagerBuilder {
    /// Create a new [`CentralizedEventManagerBuilder`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            is_main: false,
            inner: (),
            shmem_provider: (),
            centralized_broker_port: DEFAULT_CENTRALIZED_BROKER_PORT,
            centralized_page_retention: DEFAULT_BROKER_PAGE_RETENTION,
            #[cfg(feature = "multi_machine")]
            multi_machine_node_descriptor: None,
        }
    }

    /// Attach the backend used for the main broadcast channel when launching via
    /// [`crate::events::Launcher::launch`], usually a restarting [`LlmpEventManagerBuilder`].
    #[must_use]
    pub fn inner<B>(self, inner: B) -> CentralizedEventManagerBuilder<B> {
        CentralizedEventManagerBuilder {
            is_main: self.is_main,
            inner,
            shmem_provider: (),
            centralized_broker_port: self.centralized_broker_port,
            centralized_page_retention: self.centralized_page_retention,
            #[cfg(feature = "multi_machine")]
            multi_machine_node_descriptor: self.multi_machine_node_descriptor,
        }
    }
}

impl<B, SP> CentralizedEventManagerBuilder<B, SP> {
    /// Make this a main evaluator node.
    #[must_use]
    pub const fn is_main(mut self, is_main: bool) -> Self {
        self.is_main = is_main;
        self
    }

    /// Set the shared-memory provider used when connecting directly to the centralized broker.
    #[must_use]
    pub fn shmem_provider<NewSP>(
        self,
        shmem_provider: NewSP,
    ) -> CentralizedEventManagerBuilder<B, NewSP> {
        CentralizedEventManagerBuilder {
            is_main: self.is_main,
            inner: self.inner,
            shmem_provider,
            centralized_broker_port: self.centralized_broker_port,
            centralized_page_retention: self.centralized_page_retention,
            #[cfg(feature = "multi_machine")]
            multi_machine_node_descriptor: self.multi_machine_node_descriptor,
        }
    }

    /// Set the TCP port for the centralized broker that collects candidate testcases.
    #[must_use]
    pub const fn centralized_broker_port(mut self, port: u16) -> Self {
        self.centralized_broker_port = port;
        self
    }

    /// Set the broadcast page retention policy for the centralized broker.
    #[must_use]
    pub const fn centralized_page_retention(mut self, retention: PageRetention) -> Self {
        self.centralized_page_retention = retention;
        self
    }

    /// Return the configured page retention policy for the centralized broker.
    #[must_use]
    pub const fn broker_page_retention(&self) -> PageRetention {
        self.centralized_page_retention
    }

    /// Set the multi-machine cluster descriptor for forwarding across hosts.
    #[cfg(feature = "multi_machine")]
    #[must_use]
    pub fn multi_machine_node_descriptor(mut self, desc: NodeDescriptor<SocketAddr>) -> Self {
        self.multi_machine_node_descriptor = Some(desc);
        self
    }
}

impl<SP> CentralizedEventManagerBuilder<(), SP> {
    fn build_from_link<EM, I, LSP, S, SHM>(
        inner: EM,
        link: CentralizedLink<SHM, LSP>,
    ) -> CentralizedEventManager<EM, I, S, SHM, LSP> {
        CentralizedEventManager {
            inner,
            link,
            #[cfg(feature = "llmp_compression")]
            compressor: GzipCompressor::with_threshold(COMPRESS_THRESHOLD),
            #[cfg(feature = "llmp_compression")]
            event_buffer: Vec::new(),
            phantom: PhantomData,
        }
    }

    /// Creates a new [`CentralizedEventManager`].
    pub fn build_from_client<CSP, EM, I, S>(
        self,
        inner: EM,
        client: LlmpClient<CSP::ShMem, CSP>,
    ) -> Result<CentralizedEventManager<EM, I, S, CSP::ShMem, CSP>, Error>
    where
        CSP: ShMemProvider,
    {
        let link = if self.is_main {
            CentralizedLink::Main(client)
        } else {
            CentralizedLink::Secondary(client.into_sender())
        };
        Ok(Self::build_from_link(inner, link))
    }
}

impl<SP> CentralizedEventManagerBuilder<(), SP>
where
    SP: ShMemProvider,
{
    /// Create a centralized event manager connected to the configured centralized broker port
    /// using this builder's `shmem_provider`.
    ///
    /// Main evaluator nodes attach a full bidirectional client, while secondary nodes attach a
    /// sender-only channel so they never map or pin the centralized broker's broadcast pages.
    pub fn build_on_port<EM, I, S>(
        self,
        inner: EM,
    ) -> Result<CentralizedEventManager<EM, I, S, SP::ShMem, SP>, Error> {
        let port = self.centralized_broker_port;
        let link = if self.is_main {
            CentralizedLink::Main(LlmpClient::create_attach_to_tcp(self.shmem_provider, port)?)
        } else {
            CentralizedLink::Secondary(LlmpSender::create_attach_to_tcp(self.shmem_provider, port)?)
        };
        Ok(Self::build_from_link(inner, link))
    }

    /// If a client respawns, it may reuse the existing connection, previously
    /// stored by [`CentralizedEventManager::to_env()`], using this builder's `shmem_provider`.
    pub fn build_existing_client_from_env<EM, I, S>(
        self,
        inner: EM,
        env_name: &str,
    ) -> Result<CentralizedEventManager<EM, I, S, SP::ShMem, SP>, Error> {
        let link = if self.is_main {
            CentralizedLink::Main(LlmpClient::on_existing_from_env(
                self.shmem_provider,
                env_name,
            )?)
        } else {
            CentralizedLink::Secondary(LlmpSender::on_existing_from_env(
                self.shmem_provider,
                env_name,
            )?)
        };
        Ok(Self::build_from_link(inner, link))
    }

    /// Reattach to an existing client from `description` using this builder's `shmem_provider`.
    ///
    /// Returns [`Error::IllegalArgument`] if `description`'s variant does not match
    /// [`Self::is_main`].
    pub fn build_existing_client_from_description<EM, I, S>(
        self,
        inner: EM,
        description: &CentralizedDescription,
    ) -> Result<CentralizedEventManager<EM, I, S, SP::ShMem, SP>, Error> {
        let link = match (self.is_main, description) {
            (true, CentralizedDescription::Main(desc)) => CentralizedLink::Main(
                LlmpClient::existing_client_from_description(self.shmem_provider, desc)?,
            ),
            (false, CentralizedDescription::Secondary(desc)) => CentralizedLink::Secondary(
                LlmpSender::on_existing_from_description(self.shmem_provider, desc)?,
            ),
            (true, CentralizedDescription::Secondary(_)) => {
                return Err(Error::illegal_argument(
                    "Cannot restore a main CentralizedEventManager from a secondary description",
                ));
            }
            (false, CentralizedDescription::Main(_)) => {
                return Err(Error::illegal_argument(
                    "Cannot restore a secondary CentralizedEventManager from a main description",
                ));
            }
        };
        Ok(Self::build_from_link(inner, link))
    }
}

/// A restorable description of a [`CentralizedEventManager`]'s centralized LLMP link.
#[derive(Debug, Copy, Clone, Serialize, Deserialize)]
pub enum CentralizedDescription {
    /// Full LLMP client description for a main (evaluator) node.
    Main(LlmpClientDescription),
    /// Sender-only LLMP description for a secondary (worker) node.
    Secondary(LlmpDescription),
}

/// Backend for the main broadcast channel of a launched [`CentralizedEventManager`].
///
/// Implement this together with [`LaunchableEventManager`] to use a custom inner event manager. It
/// has to connect to the LLMP broker described by [`Self::into_llmp`].
pub trait CentralizedInnerBackend<I, S>: LaunchableEventManager<I, S> {
    /// Hooks of the LLMP builder.
    type Hooks;
    /// Monitor of the broker.
    type Monitor: Monitor + 'static;
    /// Provider for the shared memory of the brokers and the centralized connections.
    type ShMemProvider: ShMemProvider + 'static;

    /// The configuration of the broker for the broadcast channel.
    fn into_llmp(self) -> LlmpEventManagerBuilder<Self::Hooks, Self::Monitor, Self::ShMemProvider>;

    /// The provider for a client's centralized connection. It has to be usable after a fork.
    fn client_shmem_provider(manager: &Self::Manager) -> Self::ShMemProvider;
}

impl<EMH, I, MT, S, SP> CentralizedInnerBackend<I, S> for LlmpEventManagerBuilder<EMH, MT, SP>
where
    EMH: EventManagerHooksTuple<I, S>,
    I: Input + 'static,
    MT: Monitor + 'static,
    S: HasExecutions + HasMetadata + HasImported + HasSolutions<I> + HasCurrentTestcase<I>,
    SP: ShMemProvider + 'static,
{
    type Hooks = EMH;
    type Monitor = MT;
    type ShMemProvider = SP;

    fn into_llmp(self) -> Self {
        self
    }

    fn client_shmem_provider(manager: &Self::Manager) -> SP {
        manager.llmp.shmem_provider().clone()
    }
}

impl<B, I, S, SP> CentralizedInnerBackend<I, S> for RestartingMgr<B, SP>
where
    B: CentralizedInnerBackend<I, S> + RestartableEventManager<I, S>,
    B::Manager: Restorable,
    S: Serialize + DeserializeOwned,
    SP: ShMemProvider,
{
    type Hooks = B::Hooks;
    type Monitor = B::Monitor;
    type ShMemProvider = B::ShMemProvider;

    fn into_llmp(self) -> LlmpEventManagerBuilder<B::Hooks, B::Monitor, B::ShMemProvider> {
        self.into_inner().into_llmp()
    }

    fn client_shmem_provider(manager: &Self::Manager) -> B::ShMemProvider {
        B::client_shmem_provider(&manager.inner)
    }
}

impl<B> CentralizedEventManagerBuilder<B> {
    /// Runs the centralized broker, and the broadcast broker unless another process runs it.
    fn run_brokers<CHT, HT, I, S>(
        self,
        centralized_hooks: CHT,
        broadcast_hooks: HT,
        expected_clients: NonZeroUsize,
        all_clients_exited: &mut dyn FnMut() -> bool,
    ) -> Result<(), Error>
    where
        B: CentralizedInnerBackend<I, S>,
        CHT: LlmpHookTuple + 'static,
        HT: LlmpHookTuple + 'static,
        I: Input + 'static,
    {
        let llmp = self.inner.into_llmp();
        let spawn_broker = llmp.broker.spawn_broker;
        let exit_after = llmp.broker.exit_cleanly_after.unwrap_or(expected_clients);
        let centralized_broker = Box::new(LlmpBroker::with_page_retention_attach_to_tcp(
            llmp.shmem_provider.clone(),
            centralized_hooks,
            self.centralized_broker_port,
            self.centralized_page_retention,
        )?);
        let mut brokers = Brokers::new();
        if spawn_broker {
            let monitor = llmp.monitor.ok_or_else(|| {
                Error::illegal_argument("Monitor must be provided when spawning an LLMP broker")
            })?;
            let mut broker = LlmpBroker::with_page_retention_attach_to_tcp(
                llmp.shmem_provider,
                (
                    StdLlmpEventHook::<I, B::Monitor>::new(monitor)?,
                    broadcast_hooks,
                ),
                llmp.broker.broker_port,
                llmp.broker.page_retention,
            )?;
            if let Some(remote_broker_addr) = llmp.broker.remote_broker_addr {
                log::info!("B2b: Connecting to {remote_broker_addr:?}");
                broker.inner_mut().connect_b2b(remote_broker_addr)?;
            }
            broker.set_exit_after(exit_after);
            // Keep centralized_broker alive across client restarts; the primary broadcast broker
            // governs clean exit once all expected workers have exited.
            brokers.add_auxiliary(centralized_broker);
            brokers.add(Box::new(broker));
        } else {
            brokers.add(centralized_broker);
        }

        brokers.loop_with_timeouts_until(
            BROKER_LOOP_TIMEOUT,
            Some(BROKER_IDLE_SLEEP),
            |attached| {
                // Clients of other launchers only use the broadcast broker.
                let is_shared = spawn_broker
                    && (exit_after > expected_clients || attached > expected_clients.get());
                !is_shared && all_clients_exited()
            },
        );
        #[cfg(feature = "llmp_debug")]
        log::info!("The last client quit. Exiting.");
        Err(Error::shutting_down())
    }
}

impl<B, I, S> LaunchableEventManager<I, S> for CentralizedEventManagerBuilder<B>
where
    B: CentralizedInnerBackend<I, S>,
    B::Manager: SendExiting,
    I: Input + Send + Sync + 'static,
{
    type Manager = CentralizedEventManager<
        B::Manager,
        I,
        S,
        <B::ShMemProvider as ShMemProvider>::ShMem,
        B::ShMemProvider,
    >;

    fn validate(&self) -> Result<(), Error> {
        // The centralized broker always runs locally in `run_broker`, so validate its retention
        // policy regardless of whether the main broadcast broker is spawned here.
        self.centralized_page_retention.validate_for_tcp_broker()?;
        self.inner.validate()?;
        #[cfg(feature = "multi_machine")]
        if self.multi_machine_node_descriptor.is_some() && !self.inner.spawns_broker() {
            return Err(Error::illegal_argument(
                "Multi-machine mode requires spawn_broker to be enabled.",
            ));
        }
        Ok(())
    }

    fn spawns_broker(&self) -> bool {
        true
    }

    fn pre_fork(&mut self) -> Result<(), Error> {
        self.inner.pre_fork()
    }

    fn post_fork(&mut self, is_child: bool) -> Result<(), Error> {
        self.inner.post_fork(is_child)
    }

    fn build_client(
        self,
        client: &ClientDescription,
        spawn_mode: SpawnMode,
    ) -> Result<(Option<S>, Self::Manager), Error> {
        let (state, mut inner_mgr) = self.inner.build_client(client, spawn_mode)?;
        // Clone after `build_client` returns so forked children using `ServedShMemProvider`
        // (macOS/Android) get a fresh client handle instead of inheriting a pre-fork socket fd.
        let shmem_provider = B::client_shmem_provider(&inner_mgr);
        let port = self.centralized_broker_port;
        let link_res = if client.id() == 1 {
            LlmpClient::create_attach_to_tcp(shmem_provider, port).map(CentralizedLink::Main)
        } else {
            LlmpSender::create_attach_to_tcp(shmem_provider, port).map(CentralizedLink::Secondary)
        };
        let link = match link_res {
            Ok(link) => link,
            Err(Error::ShuttingDown) => {
                if let Err(err) = inner_mgr.send_exiting() {
                    log::warn!("Failed to notify inner event manager of shutdown: {err}");
                }
                return Err(Error::shutting_down());
            }
            Err(err) => return Err(err),
        };
        let c_mgr = CentralizedEventManagerBuilder::<(), ()>::build_from_link(inner_mgr, link);
        Ok((state, c_mgr))
    }

    fn run_broker(
        self,
        expected_clients: NonZeroUsize,
        all_clients_exited: &mut dyn FnMut() -> bool,
    ) -> Result<(), Error> {
        let centralized_hook = CentralizedLlmpHook::<I>::new()?;
        #[cfg(feature = "multi_machine")]
        if let Some(node_descriptor) = self.multi_machine_node_descriptor.clone() {
            // SAFETY: The shared-memory region backing incoming messages outlives the async worker.
            let TcpMultiMachineHooks { sender, receiver } = unsafe {
                TcpMultiMachineHooks::builder()
                    .node_descriptor(node_descriptor)
                    .build::<I>()?
            };
            return self.run_brokers(
                tuple_list!(centralized_hook, receiver),
                tuple_list!(sender),
                expected_clients,
                all_clients_exited,
            );
        }
        self.run_brokers(
            tuple_list!(centralized_hook),
            (),
            expected_clients,
            all_clients_exited,
        )
    }
}

impl<EM, I, S, SHM, SP> EventFirer<I, S> for CentralizedEventManager<EM, I, S, SHM, SP>
where
    EM: HasEventManagerId + EventFirer<I, S>,
    S: Stoppable,
    I: Input,
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    fn should_send(&self) -> bool {
        self.inner.should_send()
    }

    #[expect(clippy::match_same_arms)]
    fn fire(&mut self, state: &mut S, mut event: EventWithStats<I>) -> Result<(), Error> {
        if !self.link.is_main() {
            // secondary node
            let mut is_tc = false;
            // Forward to main only if new tc, heartbeat, or optionally, a new objective
            let should_be_forwarded = match event.event_mut() {
                Event::NewTestcase { forward_id, .. } => {
                    *forward_id = Some(ClientId(self.inner.mgr_id().0 as u32));
                    is_tc = true;
                    true
                }
                Event::Heartbeat => true, // the only purpose is to keep this client alive else the broker thinks it is dead and will dc it
                Event::Objective { .. } => true,
                Event::Stop => true,
                _ => false,
            };

            if should_be_forwarded {
                self.forward_to_main(&event)?;
                if is_tc {
                    // early return here because we only send it to centralized not main broker.
                    return Ok(());
                }
            }
        }

        // now inner llmp manager will process it if it's not a new testcase from a secondary node.
        self.inner.fire(state, event)
    }

    fn log(
        &mut self,
        state: &mut S,
        severity_level: LogSeverity,
        message: String,
    ) -> Result<(), Error>
    where
        S: HasExecutions,
    {
        self.inner.log(state, severity_level, message)
    }

    fn configuration(&self) -> EventConfig {
        self.inner.configuration()
    }
}

impl<EM, I, S, SHM, SP> EventRestarter<S> for CentralizedEventManager<EM, I, S, SHM, SP>
where
    EM: EventRestarter<S>,
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    #[inline]
    fn on_restart(&mut self, state: &mut S) -> Result<(), Error> {
        // Persist state to the restorer before closing or waiting on the centralized link.
        self.inner.on_restart(state)?;
        // Both main and secondary nodes open a fresh centralized connection on respawn, so notify
        // the centralized broker immediately instead of stranding a dead client slot.
        self.link.sender_mut().send_exiting()?;
        self.link.sender().await_safe_to_unmap_blocking();
        // The process usually exits without dropping the sender.
        self.link.sender_mut().unlink_out_maps();
        Ok(())
    }
}

impl<EM, I, S, SHM, SP> SendExiting for CentralizedEventManager<EM, I, S, SHM, SP>
where
    EM: SendExiting,
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    fn send_exiting(&mut self) -> Result<(), Error> {
        // Mark the inner restarter exiting first so a centralized send error cannot trigger an
        // endless OOM-safe respawn loop.
        let inner_res = self.inner.send_exiting();
        let link_res = self.link.sender_mut().send_exiting();
        if inner_res.is_err()
            && let Err(link_err) = &link_res
        {
            log::warn!("Additional centralized send_exiting error: {link_err}");
        }
        inner_res.and(link_res)
    }

    fn on_shutdown(&mut self) -> Result<(), Error> {
        let inner_res = self.inner.on_shutdown();
        let link_res = self.link.sender_mut().send_exiting();
        if inner_res.is_err()
            && let Err(link_err) = &link_res
        {
            log::warn!("Additional centralized on_shutdown send_exiting error: {link_err}");
        }
        inner_res.and(link_res)
    }
}

impl<EM, I, S, SHM, SP> AwaitRestartSafe for CentralizedEventManager<EM, I, S, SHM, SP>
where
    SHM: ShMem,
    EM: AwaitRestartSafe,
{
    #[inline]
    fn await_restart_safe(&mut self) {
        self.link.sender().await_safe_to_unmap_blocking();
        self.inner.await_restart_safe();
    }
}

impl<EM, I, S, SHM, SP> EventReceiver<I, S> for CentralizedEventManager<EM, I, S, SHM, SP>
where
    EM: EventReceiver<I, S> + HasEventManagerId + EventFirer<I, S>,
    I: Input,
    S: Stoppable,
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    fn try_receive(&mut self, state: &mut S) -> Result<Option<(EventWithStats<I>, bool)>, Error> {
        let config = self.inner.configuration();
        match &mut self.link {
            CentralizedLink::Main(client) => Self::receive_from_secondary(
                client,
                #[cfg(feature = "llmp_compression")]
                &self.compressor,
                &config,
                state,
            ),
            CentralizedLink::Secondary(_) => {
                let self_id = ClientId(self.inner.mgr_id().0 as u32);
                while let Some((event, with_observers)) = self.inner.try_receive(state)? {
                    if matches!(
                        event.event(),
                        Event::NewTestcase {
                            forward_id: Some(fid),
                            ..
                        } if *fid == self_id
                    ) {
                        continue;
                    }
                    return Ok(Some((event, with_observers)));
                }
                Ok(None)
            }
        }
    }

    fn on_interesting(&mut self, state: &mut S, event: EventWithStats<I>) -> Result<(), Error> {
        if self.link.is_main() {
            self.inner.fire(state, event)
        } else {
            self.inner.on_interesting(state, event)
        }
    }
}

impl<EM, I, S, SHM, SP> ProgressReporter<S> for CentralizedEventManager<EM, I, S, SHM, SP>
where
    EM: EventFirer<I, S> + HasEventManagerId,
    I: Input,
    S: HasExecutions + HasMetadata + HasLastReportTime + Stoppable + MaybeHasClientPerfMonitor,
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    fn maybe_report_progress(
        &mut self,
        state: &mut S,
        monitor_timeout: Duration,
    ) -> Result<(), Error> {
        std_maybe_report_progress(self, state, monitor_timeout)
    }

    fn report_progress(&mut self, state: &mut S) -> Result<(), Error> {
        std_report_progress(self, state)
    }
}

impl<EM, I, S, SHM, SP> HasEventManagerId for CentralizedEventManager<EM, I, S, SHM, SP>
where
    EM: HasEventManagerId,
{
    fn mgr_id(&self) -> EventManagerId {
        self.inner.mgr_id()
    }
}

impl<EM, I, S, SHM, SP> CentralizedEventManager<EM, I, S, SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    /// Describe this node's centralized LLMP link in a restorable fashion.
    ///
    /// Transfers ownership of the sender's active page (and, on main nodes, the receiver's join
    /// slot on the current page) to the future restored manager, returning
    /// [`Error::IllegalState`] if already handed off.
    pub fn describe(&mut self) -> Result<CentralizedDescription, Error> {
        match &mut self.link {
            CentralizedLink::Main(client) => client.describe().map(CentralizedDescription::Main),
            CentralizedLink::Secondary(sender) => {
                sender.describe().map(CentralizedDescription::Secondary)
            }
        }
    }

    /// Write the config for a client `EventManager` to env vars, a new
    /// client can reattach using [`CentralizedEventManagerBuilder::build_existing_client_from_env()`].
    ///
    /// # Safety
    /// Writes to env variables and may only be done single-threaded.
    pub unsafe fn to_env(&mut self, env_name: &str) {
        unsafe {
            match &mut self.link {
                CentralizedLink::Main(client) => client.to_env(env_name).unwrap(),
                CentralizedLink::Secondary(sender) => sender.to_env(env_name).unwrap(),
            }
        }
    }

    /// Know if this instance is main or secondary
    #[must_use]
    pub const fn is_main(&self) -> bool {
        self.link.is_main()
    }

    /// Total number of evicted centralized broadcast pages skipped by this manager.
    ///
    /// Always returns `0` for secondary nodes because they do not read the centralized broadcast.
    #[must_use]
    #[inline]
    pub const fn skipped_pages(&self) -> u64 {
        match &self.link {
            CentralizedLink::Main(client) => client.skipped_pages(),
            CentralizedLink::Secondary(_) => 0,
        }
    }
}

impl<EM, I, S, SHM, SP> CentralizedEventManager<EM, I, S, SHM, SP>
where
    EM: HasEventManagerId + EventFirer<I, S>,
    I: Input,
    S: Stoppable,
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    fn forward_to_main(&mut self, event: &EventWithStats<I>) -> Result<(), Error> {
        send_event_with_stats(
            self.link.sender_mut(),
            LLMP_TAG_TO_MAIN,
            event,
            #[cfg(feature = "llmp_compression")]
            &self.compressor,
            #[cfg(feature = "llmp_compression")]
            &mut self.event_buffer,
        )
    }

    fn receive_from_secondary(
        client: &mut LlmpClient<SHM, SP>,
        #[cfg(feature = "llmp_compression")] compressor: &GzipCompressor,
        config: &EventConfig,
        state: &mut S,
    ) -> Result<Option<(EventWithStats<I>, bool)>, Error> {
        // TODO: Get around local event copy by moving handle_in_client
        let self_id = client.sender().id();
        while let Some((client_id, tag, _flags, msg)) = client.recv_buf_with_flags()? {
            assert!(
                tag == LLMP_TAG_TO_MAIN,
                "Only _LLMP_TAG_TO_MAIN parcel should have arrived in the main node!"
            );

            if client_id == self_id {
                continue;
            }
            #[cfg(not(feature = "llmp_compression"))]
            let event_bytes = msg;
            #[cfg(feature = "llmp_compression")]
            let compressed;
            #[cfg(feature = "llmp_compression")]
            let event_bytes = if _flags & LLMP_FLAG_COMPRESSED == LLMP_FLAG_COMPRESSED {
                compressed = compressor.decompress(msg)?;
                &compressed
            } else {
                msg
            };
            let event: EventWithStats<I> = postcard::from_bytes(event_bytes)?;
            let event_name = if log::log_enabled!(log::Level::Debug) {
                let name = event.event().name_detailed();
                log::debug!("Processor received message {name}");
                Some(name)
            } else {
                None
            };

            match event.event() {
                Event::NewTestcase {
                    client_config,
                    observers_buf,
                    forward_id,
                    ..
                } => {
                    if let Some(event_name) = &event_name {
                        log::debug!(
                            "Received {event_name} from {client_id:?} ({client_config:?}, forward {forward_id:?})"
                        );

                        log::debug!(
                            "[{}] Running fuzzer with event {}",
                            process::id(),
                            event_name
                        );
                    }

                    if client_config.match_with(config) && observers_buf.is_some() {
                        return Ok(Some((event, true)));
                    }
                    return Ok(Some((event, false)));
                }
                Event::Stop => {
                    state.request_stop();
                }
                _ => {
                    return Err(Error::illegal_state(format!(
                        "Received illegal message that message should not have arrived: {:?}.",
                        event.event().name()
                    )));
                }
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use core::{sync::atomic::Ordering, time::Duration};
    use std::thread;

    use libafl_bolts::{
        llmp::{LlmpBroker, LlmpClient, LlmpPage, PageRetention, UnlinkPolicy},
        shmem::{ShMem, ShMemProvider, StdShMemProvider},
        tuples::tuple_list,
    };
    use serial_test::serial;

    use crate::{
        events::{
            CentralizedDescription, CentralizedEventManager, CentralizedLlmpHook, Event,
            EventConfig, EventFirer, EventReceiver, EventWithStats, NopEventManager, SendExiting,
        },
        inputs::BytesInput,
        state::{NopState, Stoppable},
    };

    const TEST_TTL: Duration = Duration::from_secs(60);

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore)]
    fn centralized_secondary_is_sender_only_and_forwards_with_unlink_after() {
        let sp = StdShMemProvider::new().unwrap();
        let retention = PageRetention::UnlinkAfter(
            UnlinkPolicy::new(TEST_TTL).with_max_retained_pages(Some(1)),
        );
        let (mut broker, port) = LlmpBroker::with_page_retention_attach_to_ephemeral_tcp(
            sp.clone(),
            tuple_list!(CentralizedLlmpHook::<BytesInput>::new().unwrap()),
            retention,
        )
        .unwrap();

        let mut main_mgr: CentralizedEventManager<NopEventManager, BytesInput, NopState<_>, _, _> =
            CentralizedEventManager::builder()
                .is_main(true)
                .shmem_provider(sp.clone())
                .centralized_broker_port(port)
                .build_on_port(NopEventManager::new())
                .unwrap();
        let mut sec_mgr: CentralizedEventManager<NopEventManager, BytesInput, NopState<_>, _, _> =
            CentralizedEventManager::builder()
                .shmem_provider(sp.clone())
                .centralized_broker_port(port)
                .build_on_port(NopEventManager::new())
                .unwrap();

        assert!(main_mgr.is_main());
        assert!(!sec_mgr.is_main());
        assert_eq!(sec_mgr.skipped_pages(), 0);
        assert_eq!(main_mgr.skipped_pages(), 0);

        let mut state: NopState<BytesInput> = NopState::new();
        // Heartbeat is consumed by CentralizedLlmpHook; NewTestcase is forwarded to main.
        sec_mgr
            .fire(
                &mut state,
                EventWithStats::with_current_time(Event::Heartbeat, 1),
            )
            .unwrap();
        let expected_input = BytesInput::new(b"hello-centralized".to_vec());
        sec_mgr
            .fire(
                &mut state,
                EventWithStats::with_current_time(
                    Event::NewTestcase {
                        input: expected_input.clone(),
                        observers_buf: None,
                        exit_kind: crate::executors::ExitKind::Ok,
                        corpus_size: 1,
                        client_config: EventConfig::AlwaysUnique,
                        forward_id: None,
                        #[cfg(all(unix, feature = "std", feature = "multi_machine"))]
                        node_id: None,
                    },
                    2,
                ),
            )
            .unwrap();

        let mut received = None;
        while received.is_none() {
            broker.broker_once().unwrap();
            received = main_mgr.try_receive(&mut state).unwrap();
            thread::yield_now();
        }
        let (event, _matched) = received.unwrap();
        match event.event() {
            Event::NewTestcase {
                input, forward_id, ..
            } => {
                assert_eq!(input, &expected_input);
                assert!(forward_id.is_some());
            }
            other => panic!("unexpected event: {:?}", other.name()),
        }

        // Both main and secondary nodes round-trip through `CentralizedDescription`, rejecting
        // double handoff and mismatched `is_main` roles.
        while !sec_mgr.link.sender().safe_to_unmap() || !main_mgr.link.sender().safe_to_unmap() {
            broker.broker_once().unwrap();
            thread::yield_now();
        }
        let sec_desc = sec_mgr.describe().unwrap();
        assert!(matches!(sec_desc, CentralizedDescription::Secondary(_)));
        assert!(sec_mgr.describe().is_err());
        drop(sec_mgr);
        assert!(
            CentralizedEventManager::builder()
                .is_main(true)
                .shmem_provider(sp.clone())
                .build_existing_client_from_description::<_, BytesInput, NopState<BytesInput>>(
                    NopEventManager::new(),
                    &sec_desc,
                )
                .is_err()
        );
        let mut sec_mgr: CentralizedEventManager<NopEventManager, BytesInput, NopState<_>, _, _> =
            CentralizedEventManager::builder()
                .shmem_provider(sp.clone())
                .build_existing_client_from_description(NopEventManager::new(), &sec_desc)
                .unwrap();
        assert!(!sec_mgr.is_main());

        let main_desc = main_mgr.describe().unwrap();
        assert!(matches!(main_desc, CentralizedDescription::Main(_)));
        assert!(main_mgr.describe().is_err());
        drop(main_mgr);
        assert!(
            CentralizedEventManager::builder()
                .shmem_provider(sp.clone())
                .build_existing_client_from_description::<_, BytesInput, NopState<BytesInput>>(
                    NopEventManager::new(),
                    &main_desc,
                )
                .is_err()
        );
        let mut main_mgr: CentralizedEventManager<NopEventManager, BytesInput, NopState<_>, _, _> =
            CentralizedEventManager::builder()
                .is_main(true)
                .shmem_provider(sp)
                .build_existing_client_from_description(NopEventManager::new(), &main_desc)
                .unwrap();
        assert!(main_mgr.is_main());

        // Secondary never drains centralized broadcast; Stop event reaches main and requests stop.
        sec_mgr
            .fire(
                &mut state,
                EventWithStats::with_current_time(Event::Stop, 3),
            )
            .unwrap();
        while !state.stop_requested() {
            broker.broker_once().unwrap();
            assert!(main_mgr.try_receive(&mut state).unwrap().is_none());
            thread::yield_now();
        }
        assert_eq!(main_mgr.skipped_pages(), 0);

        sec_mgr.send_exiting().unwrap();
        main_mgr.send_exiting().unwrap();
    }

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore)]
    fn centralized_secondary_build_from_client_drops_broadcast_receiver() {
        let mut sp = StdShMemProvider::new().unwrap();
        let (broker, port) = LlmpBroker::with_page_retention_attach_to_ephemeral_tcp(
            sp.clone(),
            tuple_list!(CentralizedLlmpHook::<BytesInput>::new().unwrap()),
            PageRetention::KeepForever,
        )
        .unwrap();
        let bcast_desc = broker.inner().initial_shmem_description();
        let mut probe = sp.shmem_from_description(bcast_desc).unwrap();
        let page = probe.as_mut_ptr_of::<LlmpPage>().unwrap();

        // Direct secondary `build_on_port` never joins the broadcast page.
        let _sec_direct: CentralizedEventManager<
            NopEventManager,
            BytesInput,
            NopState<BytesInput>,
            _,
            _,
        > = CentralizedEventManager::builder()
            .shmem_provider(sp.clone())
            .centralized_broker_port(port)
            .build_on_port(NopEventManager::new())
            .unwrap();
        // SAFETY: `page` points to the live initialized broadcast `LlmpPage` owned by `broker`.
        unsafe {
            assert_eq!((*page).receivers_joined_count.load(Ordering::Acquire), 0);
            assert_eq!((*page).receivers_left_count.load(Ordering::Acquire), 0);
        }

        // `build_from_client` on a secondary immediately drops the unused receiver.
        let full_client = LlmpClient::create_attach_to_tcp(sp.clone(), port).unwrap();
        let _sec_from_client: CentralizedEventManager<
            NopEventManager,
            BytesInput,
            NopState<BytesInput>,
            _,
            _,
        > = CentralizedEventManager::builder()
            .build_from_client(NopEventManager::new(), full_client)
            .unwrap();
        // SAFETY: `page` points to the live initialized broadcast `LlmpPage` owned by `broker`.
        unsafe {
            assert_eq!((*page).receivers_joined_count.load(Ordering::Acquire), 1);
            assert_eq!((*page).receivers_left_count.load(Ordering::Acquire), 1);
        }

        sp.release_shmem(&mut probe);
    }

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore)]
    fn centralized_secondary_to_env_roundtrip_subprocess() {
        const CHILD_ENV: &str = "LIBAFL_CENTRALIZED_SEC_ENV_CHILD";
        const PREFIX: &str = "LIBAFL_CENTRALIZED_SEC_TEST";

        if std::env::var_os(CHILD_ENV).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .env(CHILD_ENV, "1")
                .args([
                    "--exact",
                    "events::centralized::tests::centralized_secondary_to_env_roundtrip_subprocess",
                ])
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }

        let sp = StdShMemProvider::new().unwrap();
        let (mut broker, port) = LlmpBroker::with_page_retention_attach_to_ephemeral_tcp(
            sp.clone(),
            tuple_list!(CentralizedLlmpHook::<BytesInput>::new().unwrap()),
            PageRetention::UnlinkAfter(
                UnlinkPolicy::new(TEST_TTL).with_max_retained_pages(Some(1)),
            ),
        )
        .unwrap();

        let mut main_mgr: CentralizedEventManager<
            NopEventManager,
            BytesInput,
            NopState<BytesInput>,
            _,
            _,
        > = CentralizedEventManager::builder()
            .is_main(true)
            .shmem_provider(sp.clone())
            .centralized_broker_port(port)
            .build_on_port(NopEventManager::new())
            .unwrap();
        let mut sec_mgr: CentralizedEventManager<
            NopEventManager,
            BytesInput,
            NopState<BytesInput>,
            _,
            _,
        > = CentralizedEventManager::builder()
            .shmem_provider(sp.clone())
            .centralized_broker_port(port)
            .build_on_port(NopEventManager::new())
            .unwrap();

        // Wait for the broker to register the secondary's outgoing map before handing it off.
        while !sec_mgr.link.sender().safe_to_unmap() {
            broker.broker_once().unwrap();
            thread::yield_now();
        }
        // SAFETY: Dedicated single-test child process; no other thread accesses env vars.
        unsafe { sec_mgr.to_env(PREFIX) };
        drop(sec_mgr);

        let mut restored: CentralizedEventManager<
            NopEventManager,
            BytesInput,
            NopState<BytesInput>,
            _,
            _,
        > = CentralizedEventManager::builder()
            .shmem_provider(sp)
            .build_existing_client_from_env(NopEventManager::new(), PREFIX)
            .unwrap();
        assert!(!restored.is_main());

        let mut state: NopState<BytesInput> = NopState::new();
        restored
            .fire(
                &mut state,
                EventWithStats::with_current_time(Event::Stop, 1),
            )
            .unwrap();
        while !state.stop_requested() {
            broker.broker_once().unwrap();
            assert!(main_mgr.try_receive(&mut state).unwrap().is_none());
            thread::yield_now();
        }
        restored.send_exiting().unwrap();
        main_mgr.send_exiting().unwrap();
    }

    #[test]
    #[serial]
    fn centralized_backend_page_retention_validation_and_defaults() {
        use libafl_bolts::{core_affinity::Cores, rands::StdRand};

        use crate::{
            corpus::InMemoryCorpus,
            events::{DEFAULT_BROKER_PAGE_RETENTION, Launcher, LlmpEventManager},
            monitors::NopMonitor,
            state::StdState,
        };

        type TestState =
            StdState<InMemoryCorpus<BytesInput>, BytesInput, StdRand, InMemoryCorpus<BytesInput>>;

        let sp = StdShMemProvider::new().unwrap();
        let cores = Cores::from(vec![0]);
        let valid_unlink = PageRetention::UnlinkAfter(
            UnlinkPolicy::new(Duration::from_secs(60)).with_max_retained_pages(Some(2)),
        );
        let invalid_unlink = PageRetention::UnlinkAfter(
            UnlinkPolicy::new(Duration::from_secs(60))
                .with_min_retained_pages(3)
                .with_max_retained_pages(Some(1)),
        );

        let make_llmp = |retention| {
            LlmpEventManager::builder()
                .shmem_provider(sp.clone())
                .configuration(EventConfig::AlwaysUnique)
                .monitor(NopMonitor::new())
                .page_retention(retention)
                .restarting()
        };

        let default_builder =
            CentralizedEventManager::builder().inner(make_llmp(DEFAULT_BROKER_PAGE_RETENTION));
        assert_eq!(
            default_builder.broker_page_retention(),
            DEFAULT_BROKER_PAGE_RETENTION
        );

        let configured = CentralizedEventManager::builder()
            .inner(make_llmp(valid_unlink))
            .centralized_page_retention(valid_unlink);
        assert_eq!(configured.broker_page_retention(), valid_unlink);

        for bad in [PageRetention::PruneWhenDrained, invalid_unlink] {
            let bad_centralized = CentralizedEventManager::builder()
                .inner(make_llmp(DEFAULT_BROKER_PAGE_RETENTION))
                .centralized_page_retention(bad);
            let res = Launcher::builder().cores(&cores).build().launch(
                bad_centralized,
                |_state: Option<TestState>, _mgr, _desc| {
                    panic!("client must not spawn when centralized retention is invalid")
                },
            );
            assert!(res.is_err());

            let bad_main = CentralizedEventManager::builder().inner(make_llmp(bad));
            let res_main = Launcher::builder().cores(&cores).build().launch(
                bad_main,
                |_state: Option<TestState>, _mgr, _desc| {
                    panic!("client must not spawn when main retention is invalid")
                },
            );
            assert!(res_main.is_err());
        }
    }

    #[cfg(not(target_os = "haiku"))]
    #[test]
    #[serial]
    #[cfg_attr(miri, ignore)]
    fn centralized_forward_to_main_in_place_and_fallback() {
        use libafl_bolts::{
            ClientId,
            llmp::{LlmpReceiver, LlmpSender, LlmpSharedMap},
        };

        use super::{CentralizedEventManagerBuilder, CentralizedLink, LLMP_TAG_TO_MAIN};

        const MAP_SIZE: usize = 64 * 1024;
        let mut sp = StdShMemProvider::new().unwrap();
        let out_shm = sp.new_shmem(MAP_SIZE).unwrap();
        let out_desc = out_shm.description();
        drop(LlmpSharedMap::new(
            ClientId(2),
            sp.shmem_from_description(out_desc).unwrap(),
        ));
        let sender = LlmpSender::on_existing_shmem(sp.clone(), out_shm, None).unwrap();
        let rx_shm = sp
            .shmem_from_description(sender.initial_shmem_description())
            .unwrap();
        let mut rx = LlmpReceiver::on_existing_shmem(sp, rx_shm, None).unwrap();

        let mut sec: CentralizedEventManager<
            NopEventManager,
            BytesInput,
            NopState<BytesInput>,
            _,
            _,
        > = CentralizedEventManagerBuilder::<(), ()>::build_from_link(
            NopEventManager::new(),
            CentralizedLink::Secondary(sender),
        );

        // Small event stays in-place without allocating `event_buffer`.
        let small = EventWithStats::with_current_time(
            Event::NewTestcase {
                input: BytesInput::new(b"small".to_vec()),
                observers_buf: None,
                exit_kind: crate::executors::ExitKind::Ok,
                corpus_size: 1,
                client_config: EventConfig::AlwaysUnique,
                forward_id: None,
                #[cfg(all(unix, feature = "std", feature = "multi_machine"))]
                node_id: None,
            },
            1,
        );
        sec.forward_to_main(&small).unwrap();
        #[cfg(feature = "llmp_compression")]
        assert_eq!(sec.event_buffer.capacity(), 0);
        let (_, tag, _, buf) = rx.recv_buf_with_flags().unwrap().unwrap();
        assert_eq!(tag, LLMP_TAG_TO_MAIN);
        let decoded: EventWithStats<BytesInput> = postcard::from_bytes(buf).unwrap();
        assert!(matches!(
            decoded.event(),
            Event::NewTestcase { input, .. } if *input == BytesInput::new(b"small".to_vec())
        ));

        // Compressible `observers_buf` larger than the 64 KiB page exercises the fallback path
        // (compressing from the reusable `event_buffer` under `llmp_compression`, or rolling over).
        let obs = alloc::vec![0x7A_u8; 80 * 1024];
        let big = EventWithStats::with_current_time(
            Event::NewTestcase {
                input: BytesInput::new(b"big".to_vec()),
                observers_buf: Some(obs.clone()),
                exit_kind: crate::executors::ExitKind::Ok,
                corpus_size: 2,
                client_config: EventConfig::AlwaysUnique,
                forward_id: None,
                #[cfg(all(unix, feature = "std", feature = "multi_machine"))]
                node_id: None,
            },
            2,
        );
        sec.forward_to_main(&big).unwrap();
        let (_, tag, flags, buf) = rx.recv_buf_with_flags().unwrap().unwrap();
        assert_eq!(tag, LLMP_TAG_TO_MAIN);
        #[cfg(feature = "llmp_compression")]
        let decompressed = {
            assert_eq!(
                flags & libafl_bolts::llmp::LLMP_FLAG_COMPRESSED,
                libafl_bolts::llmp::LLMP_FLAG_COMPRESSED
            );
            assert!(sec.event_buffer.len() >= obs.len());
            sec.compressor.decompress(buf).unwrap()
        };
        #[cfg(feature = "llmp_compression")]
        let raw = decompressed.as_slice();
        #[cfg(not(feature = "llmp_compression"))]
        let raw = {
            let _ = flags;
            buf
        };
        let decoded: EventWithStats<BytesInput> = postcard::from_bytes(raw).unwrap();
        assert!(matches!(
            decoded.event(),
            Event::NewTestcase { observers_buf: Some(got), .. } if got.as_slice() == obs.as_slice()
        ));
    }

    #[test]
    fn centralized_secondary_skips_self_forward_and_does_not_rebroadcast() {
        use alloc::collections::VecDeque;

        use libafl_bolts::{ClientId, llmp::LlmpSender};

        use super::{CentralizedEventManagerBuilder, CentralizedLink};
        use crate::{
            Error,
            events::{
                BrokerEventResult, EventManagerId, HasEventManagerId,
                simple::handle_event_in_broker,
            },
            monitors::{NopMonitor, stats::ClientStatsManager},
        };

        struct RecordingInner {
            id: EventManagerId,
            incoming: VecDeque<EventWithStats<BytesInput>>,
            fired: alloc::vec::Vec<EventWithStats<BytesInput>>,
            on_interesting_calls: usize,
        }

        impl HasEventManagerId for RecordingInner {
            fn mgr_id(&self) -> EventManagerId {
                self.id
            }
        }

        impl EventFirer<BytesInput, NopState<BytesInput>> for RecordingInner {
            fn should_send(&self) -> bool {
                true
            }
            fn fire(
                &mut self,
                _state: &mut NopState<BytesInput>,
                event: EventWithStats<BytesInput>,
            ) -> Result<(), Error> {
                self.fired.push(event);
                Ok(())
            }
            fn configuration(&self) -> EventConfig {
                EventConfig::AlwaysUnique
            }
        }

        impl EventReceiver<BytesInput, NopState<BytesInput>> for RecordingInner {
            fn try_receive(
                &mut self,
                _state: &mut NopState<BytesInput>,
            ) -> Result<Option<(EventWithStats<BytesInput>, bool)>, Error> {
                Ok(self.incoming.pop_front().map(|e| (e, false)))
            }
            fn on_interesting(
                &mut self,
                _state: &mut NopState<BytesInput>,
                _event: EventWithStats<BytesInput>,
            ) -> Result<(), Error> {
                self.on_interesting_calls += 1;
                Ok(())
            }
        }

        let make_tc = |tag: &[u8], forward_id: Option<ClientId>, corpus_size: usize, execs: u64| {
            EventWithStats::new(
                Event::NewTestcase {
                    input: BytesInput::new(tag.to_vec()),
                    observers_buf: None,
                    exit_kind: crate::executors::ExitKind::Ok,
                    corpus_size,
                    client_config: EventConfig::AlwaysUnique,
                    forward_id,
                    #[cfg(all(unix, feature = "std", feature = "multi_machine"))]
                    node_id: None,
                },
                crate::events::ExecStats::new(Duration::from_secs(1), execs),
            )
        };

        let mut sp = StdShMemProvider::new().unwrap();
        let out_shm = sp.new_shmem(64 * 1024).unwrap();
        let out_desc = out_shm.description();
        drop(libafl_bolts::llmp::LlmpSharedMap::new(
            ClientId(2),
            sp.shmem_from_description(out_desc).unwrap(),
        ));
        let sender = LlmpSender::on_existing_shmem(sp, out_shm, None).unwrap();

        let mut inner = RecordingInner {
            id: EventManagerId(2),
            incoming: VecDeque::new(),
            fired: alloc::vec::Vec::new(),
            on_interesting_calls: 0,
        };
        inner
            .incoming
            .push_back(make_tc(b"self", Some(ClientId(2)), 5, 100));
        inner
            .incoming
            .push_back(make_tc(b"peer", Some(ClientId(3)), 7, 200));

        let mut sec: CentralizedEventManager<_, BytesInput, NopState<BytesInput>, _, _> =
            CentralizedEventManagerBuilder::<(), ()>::build_from_link(
                inner,
                CentralizedLink::Secondary(sender),
            );
        let mut state = NopState::new();

        // Self-originated broadcast bounced back through main is skipped; peer event is delivered.
        let (peer_event, _) = sec.try_receive(&mut state).unwrap().unwrap();
        assert!(matches!(
            peer_event.event(),
            Event::NewTestcase { input, .. } if input.as_ref() == b"peer"
        ));
        assert!(sec.try_receive(&mut state).unwrap().is_none());

        // Secondary must delegate `on_interesting` instead of re-firing onto the inner broker.
        sec.on_interesting(&mut state, peer_event.clone()).unwrap();
        assert!(sec.inner.fired.is_empty());
        assert_eq!(sec.inner.on_interesting_calls, 1);

        // Broker must not credit a forwarded testcase's foreign `executions` onto the forwarder,
        // nor falsely trigger a restart-sum on an out-of-order stale forwarded count.
        let mut monitor = NopMonitor::new();
        let mut stats = ClientStatsManager::default();
        let hb_main = EventWithStats::new(
            Event::<BytesInput>::Heartbeat,
            crate::events::ExecStats::new(Duration::from_secs(1), 4),
        );
        let hb_peer = EventWithStats::new(
            Event::<BytesInput>::Heartbeat,
            crate::events::ExecStats::new(Duration::from_secs(1), 50_000),
        );
        handle_event_in_broker(
            &mut monitor,
            &mut stats,
            ClientId(1),
            &hb_main,
            BrokerEventResult::Handled,
        )
        .unwrap();
        handle_event_in_broker(
            &mut monitor,
            &mut stats,
            ClientId(3),
            &hb_peer,
            BrokerEventResult::Handled,
        )
        .unwrap();
        for i in 1..=5 {
            let fwd = make_tc(b"peer", Some(ClientId(3)), 10 + i, 40_000 + i as u64);
            handle_event_in_broker(
                &mut monitor,
                &mut stats,
                ClientId(1),
                &fwd,
                BrokerEventResult::Forward,
            )
            .unwrap();
            handle_event_in_broker(
                &mut monitor,
                &mut stats,
                ClientId(1),
                &hb_main,
                BrokerEventResult::Handled,
            )
            .unwrap();
        }
        assert_eq!(stats.client_stats()[&ClientId(1)].executions(), 4);
        assert_eq!(stats.client_stats()[&ClientId(3)].executions(), 50_000);
        assert_eq!(stats.client_stats()[&ClientId(3)].corpus_size(), 15);
    }
}
