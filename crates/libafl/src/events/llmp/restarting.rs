//! LLMP restarting event manager alias and launchable [`LlmpBackend`].

use alloc::string::ToString;
use core::{net::SocketAddr, num::NonZeroUsize, time::Duration};
use std::{io, net::TcpStream};

use libafl_bolts::{
    llmp::{
        Broker, LlmpBroker, LlmpClientDescription, PageRetention, TcpRequest, TcpResponse,
        UnlinkPolicy, recv_tcp_msg, send_tcp_msg,
    },
    shmem::{ShMem, ShMemProvider},
    tuples::tuple_list,
};
use libafl_core::IP_LOCALHOST;
use serde::de::DeserializeOwned;
use typed_builder::TypedBuilder;

use super::{LlmpEventManager, LlmpEventManagerBuilder};
use crate::{
    Error, HasMetadata,
    events::{
        EventConfig, EventManagerHooksTuple, RestartableBackend, RestartingEventManager,
        RestartingMgr, StdLlmpEventHook,
        launcher::{ClientDescription, LaunchableEventManager, SpawnMode},
    },
    inputs::Input,
    monitors::{Monitor, NopMonitor},
    state::{HasCurrentTestcase, HasExecutions, HasImported, HasSolutions},
};

/// Default TCP port used by LLMP and TCP brokers.
pub const DEFAULT_BROKER_PORT: u16 = 1337;

/// Default minimum age before a sealed broker broadcast page is eligible for unlinking.
pub const DEFAULT_BROKER_UNLINK_TTL: Duration = Duration::from_mins(10);

/// Default minimum number of sealed broker broadcast pages retained regardless of TTL.
pub const DEFAULT_BROKER_MIN_RETAINED_PAGES: usize = 1;

/// Default broadcast [`PageRetention`] policy for LLMP brokers.
///
/// Retains sealed pages for at least [`DEFAULT_BROKER_UNLINK_TTL`] and keeps at least
/// [`DEFAULT_BROKER_MIN_RETAINED_PAGES`] sealed page in addition to the active page.
pub const DEFAULT_BROKER_PAGE_RETENTION: PageRetention = PageRetention::UnlinkAfter(
    UnlinkPolicy::new(DEFAULT_BROKER_UNLINK_TTL)
        .with_min_retained_pages(DEFAULT_BROKER_MIN_RETAINED_PAGES),
);

/// Default broker poll timeout for LLMP event loops.
pub(crate) const BROKER_LOOP_TIMEOUT: Duration = Duration::from_secs(30);

/// Default broker sleep interval when idle.
pub(crate) const BROKER_IDLE_SLEEP: Duration = Duration::from_millis(5);

/// An [`LlmpEventManager`] wrapped in [`RestartingEventManager`] for crash and timeout recovery.
pub type LlmpRestartingEventManager<EMH, I, S, SHM, SP> =
    RestartingEventManager<LlmpEventManager<EMH, I, S, SHM, SP>, SP>;

impl<EMH, I, S, SHM, SP> LlmpRestartingEventManager<EMH, I, S, SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    /// Notify the LLMP broker over TCP that this client is exiting.
    ///
    /// Call this from the supervising restarter rather than the fuzzing client itself; the
    /// fuzzing client should call `send_exiting()` instead.
    pub fn detach_from_broker(&self, broker_port: u16) -> Result<(), Error> {
        let client_id = self.inner.llmp.sender().id();
        let Ok(mut stream) = TcpStream::connect((IP_LOCALHOST, broker_port)) else {
            log::error!("Connection refused.");
            return Ok(());
        };
        let TcpResponse::BrokerConnectHello { .. } = recv_tcp_msg(&mut stream)?.try_into()? else {
            return Err(Error::illegal_state(
                "Received unexpected Broker Hello".to_string(),
            ));
        };
        let msg = TcpRequest::ClientQuit { client_id };
        if let Err(err) = send_tcp_msg(&mut stream, &msg) {
            log::error!("Failed to send tcp message {err:#?}");
        }
        log::debug!("Asking the broker to be disconnected");
        Ok(())
    }
}

/// Launchable and restartable backend for LLMP-based fuzzing.
///
/// Pass directly to [`crate::events::Launcher::launch`] for non-restarting clients, or call
/// [`Self::restarting`] to wrap it in a [`RestartingMgr`] for standalone or multi-core restarting
/// runs.
#[derive(Debug, TypedBuilder)]
#[builder(builder_method(vis = "", name = raw_builder))]
pub struct LlmpBackend<SP, MT = NopMonitor, EMH = ()> {
    /// Shared-memory provider used by LLMP pages and clients.
    pub(crate) shmem_provider: SP,
    /// Fuzzer configuration tag used to match compatible nodes.
    pub(crate) configuration: EventConfig,
    /// Monitor used when this backend spawns a broker.
    #[builder(default, setter(strip_option))]
    pub(crate) monitor: Option<MT>,
    /// TCP port on which the LLMP broker listens for initial handshakes.
    #[builder(default = DEFAULT_BROKER_PORT)]
    pub(crate) broker_port: u16,
    /// Broadcast page retention policy for the spawned broker.
    #[builder(default = DEFAULT_BROKER_PAGE_RETENTION)]
    pub(crate) page_retention: PageRetention,
    /// Optional remote broker address for broker-to-broker forwarding.
    #[builder(default)]
    pub(crate) remote_broker_addr: Option<SocketAddr>,
    /// Whether this backend should spawn a broker when launched by [`crate::events::Launcher`].
    #[builder(default = true)]
    pub(crate) spawn_broker: bool,
    /// Optional minimum interval between outgoing events.
    #[builder(default)]
    pub(crate) throttle: Option<Duration>,
    /// Optional client count after which a standalone broker exits cleanly.
    #[builder(default)]
    pub(crate) exit_cleanly_after: Option<NonZeroUsize>,
    /// Event manager hooks attached to each client.
    pub(crate) hooks: EMH,
}

/// Builder returned by [`LlmpBackend::builder`] with default empty hooks already set.
type DefaultLlmpBackendBuilder<SP, MT> =
    LlmpBackendBuilder<SP, MT, (), ((), (), (), (), (), (), (), (), (), ((),))>;

impl<SP, MT> LlmpBackend<SP, MT, ()> {
    /// Create a builder for an [`LlmpBackend`] with default empty hooks.
    pub fn builder() -> DefaultLlmpBackendBuilder<SP, MT> {
        Self::raw_builder().hooks(())
    }

    /// Attach custom event manager hooks to this backend.
    #[must_use]
    pub fn with_hooks<EMH>(self, hooks: EMH) -> LlmpBackend<SP, MT, EMH> {
        LlmpBackend {
            shmem_provider: self.shmem_provider,
            configuration: self.configuration,
            monitor: self.monitor,
            broker_port: self.broker_port,
            page_retention: self.page_retention,
            remote_broker_addr: self.remote_broker_addr,
            spawn_broker: self.spawn_broker,
            throttle: self.throttle,
            exit_cleanly_after: self.exit_cleanly_after,
            hooks,
        }
    }
}

impl<SP> LlmpBackend<SP, NopMonitor, ()> {
    /// Create a builder for a client-only [`LlmpBackend`] that does not require a monitor type.
    pub fn client_builder() -> DefaultLlmpBackendBuilder<SP, NopMonitor> {
        Self::raw_builder().hooks(())
    }
}

impl<SP, MT, EMH> LlmpBackend<SP, MT, EMH> {
    /// Return the configured broker broadcast page retention policy.
    #[must_use]
    pub const fn page_retention(&self) -> PageRetention {
        self.page_retention
    }

    /// Wrap this backend in a [`RestartingMgr`] sharing the same shared-memory provider.
    #[must_use]
    pub fn restarting(self) -> RestartingMgr<Self, SP>
    where
        SP: Clone,
    {
        let shmem_provider = self.shmem_provider.clone();
        RestartingMgr::builder()
            .inner(self)
            .shmem_provider(shmem_provider)
            .build()
    }

    fn run_broker_loop<HT>(
        mut broker: LlmpBroker<HT, SP::ShMem, SP>,
        remote_broker_addr: Option<SocketAddr>,
        exit_cleanly_after: Option<NonZeroUsize>,
    ) -> Result<(), Error>
    where
        SP: ShMemProvider,
        HT: libafl_bolts::llmp::LlmpHookTuple<SP::ShMem, SP>,
    {
        if let Some(addr) = remote_broker_addr {
            log::info!("B2b: Connecting to {addr:?}");
            broker.inner_mut().connect_b2b(addr)?;
        }
        if let Some(count) = exit_cleanly_after {
            broker.set_exit_after(count);
        }
        broker.loop_with_timeouts(BROKER_LOOP_TIMEOUT, Some(BROKER_IDLE_SLEEP));
        #[cfg(feature = "llmp_debug")]
        log::info!("The last client quit. Exiting.");
        Err(Error::shutting_down())
    }

    fn client_builder_from_parts(
        hooks: EMH,
        throttle: Option<Duration>,
    ) -> LlmpEventManagerBuilder<EMH> {
        let mut builder = LlmpEventManagerBuilder::new().hooks(hooks);
        if let Some(throttle) = throttle {
            builder = builder.throttle(throttle);
        }
        builder
    }
}

impl<EMH, I, MT, S, SP> LaunchableEventManager<I, S> for LlmpBackend<SP, MT, EMH>
where
    EMH: EventManagerHooksTuple<I, S>,
    I: DeserializeOwned + Input,
    MT: Monitor,
    S: HasExecutions + HasMetadata + HasImported + HasSolutions<I> + HasCurrentTestcase<I>,
    SP: ShMemProvider,
{
    type Manager = LlmpEventManager<EMH, I, S, SP::ShMem, SP>;

    fn validate(&self) -> Result<(), Error> {
        if self.spawn_broker {
            self.page_retention.validate_for_tcp_broker()?;
            if self.monitor.is_none() {
                return Err(Error::illegal_argument(
                    "Monitor must be provided when spawning an LLMP broker",
                ));
            }
        }
        Ok(())
    }

    fn spawns_broker(&self) -> bool {
        self.spawn_broker
    }

    fn pre_fork(&mut self) -> Result<(), Error> {
        self.shmem_provider.pre_fork()
    }

    fn post_fork(&mut self, is_child: bool) -> Result<(), Error> {
        self.shmem_provider.post_fork(is_child)
    }

    fn build_client(
        self,
        _client: &ClientDescription,
        _spawn_mode: SpawnMode,
    ) -> Result<(Option<S>, Self::Manager), Error> {
        let mgr = Self::client_builder_from_parts(self.hooks, self.throttle).build_on_port(
            self.shmem_provider,
            self.broker_port,
            self.configuration,
        )?;
        Ok((None, mgr))
    }

    fn run_broker(self, expected_clients: NonZeroUsize) -> Result<(), Error> {
        let monitor = self.monitor.ok_or_else(|| {
            Error::illegal_argument("Monitor must be provided when spawning an LLMP broker")
        })?;
        let llmp_hook = StdLlmpEventHook::<I, MT>::new(monitor)?;
        let broker = LlmpBroker::with_page_retention_attach_to_tcp(
            self.shmem_provider,
            tuple_list!(llmp_hook),
            self.broker_port,
            self.page_retention,
        )?;
        Self::run_broker_loop(
            broker,
            self.remote_broker_addr,
            self.exit_cleanly_after.or(Some(expected_clients)),
        )
    }
}

impl<EMH, I, MT, S, SP> RestartableBackend<I, S> for LlmpBackend<SP, MT, EMH>
where
    EMH: EventManagerHooksTuple<I, S>,
    I: DeserializeOwned + Input,
    MT: Monitor,
    S: HasExecutions + HasMetadata + HasImported + HasSolutions<I> + HasCurrentTestcase<I>,
    SP: ShMemProvider,
{
    fn build_restarting_client(
        self,
        restart_state: Option<LlmpClientDescription>,
    ) -> Result<Self::Manager, Error> {
        let builder = Self::client_builder_from_parts(self.hooks, self.throttle);
        if let Some(desc) = restart_state {
            builder.build_existing_client_from_description(
                self.shmem_provider,
                &desc,
                self.configuration,
            )
        } else {
            builder.build_on_port(self.shmem_provider, self.broker_port, self.configuration)
        }
    }

    fn try_run_broker_or_client(self) -> Result<Option<Self>, Error> {
        if !self.spawn_broker {
            return Ok(Some(self));
        }
        match LlmpBroker::with_page_retention_attach_to_tcp(
            self.shmem_provider.clone(),
            tuple_list!(),
            self.broker_port,
            self.page_retention,
        ) {
            Ok(broker) => {
                let monitor = self.monitor.ok_or_else(|| {
                    Error::illegal_argument("Monitor must be provided when spawning an LLMP broker")
                })?;
                let llmp_hook = StdLlmpEventHook::<I, MT>::new(monitor)?;
                log::info!(
                    "Doing broker things. Run this tool again to start fuzzing in a client."
                );
                Self::run_broker_loop(
                    broker.add_hooks(tuple_list!(llmp_hook)),
                    self.remote_broker_addr,
                    self.exit_cleanly_after,
                )?;
                Ok(None)
            }
            Err(Error::OsError(err, ..)) if err.kind() == io::ErrorKind::AddrInUse => {
                log::info!(
                    "Broker port {} already bound; launching as client.",
                    self.broker_port
                );
                Ok(Some(self))
            }
            Err(err) => Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use core::{
        sync::atomic::{Ordering, compiler_fence},
        time::Duration,
    };

    use libafl_bolts::{
        ClientId,
        core_affinity::Cores,
        llmp::{LlmpClient, LlmpSharedMap, PageRetention, UnlinkPolicy},
        rands::StdRand,
        shmem::{ShMemProvider, StdShMem, StdShMemProvider},
        staterestore::StateRestorer,
        tuples::tuple_list,
    };
    use serial_test::serial;

    use super::{DEFAULT_BROKER_PAGE_RETENTION, LlmpBackend};
    use crate::{
        StdFuzzer,
        corpus::{Corpus, InMemoryCorpus, Testcase},
        events::{EventConfig, Launcher, restarting::ENV_FUZZER_SENDER},
        executors::{ExitKind, InProcessExecutor},
        feedbacks::ConstFeedback,
        fuzzer::Fuzzer,
        inputs::BytesInput,
        monitors::NopMonitor,
        mutators::BitFlipMutator,
        observers::TimeObserver,
        schedulers::RandScheduler,
        stages::StdMutationalStage,
        state::StdState,
    };

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore)]
    fn test_mgr_state_restore() {
        #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
        unsafe {
            crate::stages::RetryCountRestartHelper::register();
        }

        let rand = StdRand::with_seed(0);
        let time = TimeObserver::new("time");

        let mut corpus = InMemoryCorpus::<BytesInput>::new();
        let testcase = Testcase::new(vec![0; 4].into());
        corpus.add(testcase).unwrap();

        let solutions = InMemoryCorpus::<BytesInput>::new();
        let mut feedback = ConstFeedback::new(false);
        let mut objective = ConstFeedback::new(false);

        let mut state =
            StdState::new(rand, corpus, solutions, &mut feedback, &mut objective).unwrap();

        let mut shmem_provider = StdShMemProvider::new().unwrap();
        let mut llmp_client = LlmpClient::new(
            shmem_provider.clone(),
            LlmpSharedMap::new(ClientId(0), shmem_provider.new_shmem(1024).unwrap()),
            ClientId(0),
        )
        .unwrap();

        // A little hack for CI. Don't do that in a real-world scenario.
        unsafe {
            llmp_client.mark_safe_to_unmap();
        }

        let mut llmp_mgr = crate::events::llmp::LlmpEventManagerBuilder::new()
            .build_from_client(llmp_client, "fuzzer".into())
            .unwrap();

        let scheduler = RandScheduler::new();
        let feedback = ConstFeedback::new(true);
        let objective = ConstFeedback::new(false);
        let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);

        let mut harness = |_buf: &BytesInput| ExitKind::Ok;
        let mut executor = InProcessExecutor::builder()
            .harness(&mut harness)
            .observers(tuple_list!(time))
            .fuzzer(&mut fuzzer)
            .state(&mut state)
            .event_mgr(&mut llmp_mgr)
            .build()
            .unwrap();

        let mutator = BitFlipMutator::new();
        let mut stages = tuple_list!(StdMutationalStage::new(mutator));

        let mut staterestorer = StateRestorer::<StdShMem, StdShMemProvider>::new(
            shmem_provider.new_shmem(1024 * 1024).unwrap(),
        );

        staterestorer.reset();
        staterestorer
            .save(&(&mut state, &llmp_mgr.describe().unwrap()))
            .unwrap();
        assert!(staterestorer.has_content());

        unsafe {
            staterestorer.write_to_env(ENV_FUZZER_SENDER).unwrap();
        }

        compiler_fence(Ordering::SeqCst);

        let sc_cpy = StateRestorer::from_env(&mut shmem_provider, ENV_FUZZER_SENDER).unwrap();
        assert!(sc_cpy.has_content());

        let (mut state_clone, mgr_description) = staterestorer.restore().unwrap().unwrap();
        let mut llmp_clone = crate::events::llmp::LlmpEventManagerBuilder::new()
            .build_existing_client_from_description(
                shmem_provider,
                &mgr_description,
                "fuzzer".into(),
            )
            .unwrap();

        fuzzer
            .fuzz_one(
                &mut stages,
                &mut executor,
                &mut state_clone,
                &mut llmp_clone,
            )
            .unwrap();
    }

    #[test]
    fn test_llmp_backend_page_retention_validation_and_defaults() {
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

        assert!(
            DEFAULT_BROKER_PAGE_RETENTION
                .validate_for_tcp_broker()
                .is_ok()
        );

        let default_backend = LlmpBackend::builder()
            .shmem_provider(sp.clone())
            .configuration(EventConfig::AlwaysUnique)
            .monitor(NopMonitor::new())
            .build();
        assert_eq!(
            default_backend.page_retention(),
            DEFAULT_BROKER_PAGE_RETENTION
        );

        let configured = LlmpBackend::builder()
            .shmem_provider(sp.clone())
            .configuration(EventConfig::AlwaysUnique)
            .monitor(NopMonitor::new())
            .page_retention(valid_unlink)
            .build();
        assert_eq!(configured.page_retention(), valid_unlink);

        for bad in [PageRetention::PruneWhenDrained, invalid_unlink] {
            let backend = LlmpBackend::builder()
                .shmem_provider(sp.clone())
                .configuration(EventConfig::AlwaysUnique)
                .monitor(NopMonitor::new())
                .page_retention(bad)
                .build()
                .restarting();
            let res = Launcher::builder().cores(&cores).build().launch(
                backend,
                |_state: Option<TestState>, _mgr, _desc| {
                    panic!("client must not spawn when page_retention is invalid")
                },
            );
            assert!(res.is_err());
        }
    }
}
