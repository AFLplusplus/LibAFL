//! End-to-end integration tests for [`Launcher`], [`RestartingMgr`], and all event manager backends
//! covering in-process crashes, timeouts, multiple monitors, multicore/overcommit, fork vs spawn,
//! standalone broker/client auto-reattach, centralized mode, and forkserver execution.

#[cfg(all(feature = "std", unix, not(target_os = "haiku"), not(miri)))]
mod unix_suite {
    use core::{num::NonZeroUsize, time::Duration};
    use std::{
        env,
        fs::{self, File, OpenOptions},
        io::{self, Read, Write},
        net::TcpListener,
        os::fd::FromRawFd,
        path::{Path, PathBuf},
        process::{Child, Command, Stdio},
        thread,
    };

    #[cfg(feature = "multi_machine")]
    use libafl::events::multi_machine::NodeDescriptor;
    use libafl::{
        Error,
        corpus::{Corpus, InMemoryCorpus, Testcase},
        events::{
            AwaitRestartSafe, CentralizedEventManager, CentralizedInnerBackend, ClientDescription,
            EventConfig, EventFirer, EventReceiver, EventRestarter, HasEventManagerId,
            LaunchableEventManager, Launcher, LlmpEventManager, LlmpEventManagerBuilder,
            NopEventManager, ProgressReporter, RestartingMgr, SendExiting, ShouldSaveState,
            SimpleEventManager, SpawnMode,
        },
        executors::{
            Executor, ExitKind, ForkserverExecutor, InProcessExecutor, forkserver::FORKSRV_FD,
        },
        feedbacks::{ConstFeedback, CrashFeedback, MaxMapFeedback, TimeoutFeedback},
        fuzzer::{Fuzzer, StdFuzzer},
        inputs::BytesInput,
        monitors::{MultiMonitor, NopMonitor, SimpleMonitor},
        mutators::{BitFlipMutator, HavocScheduledMutator, havoc_mutations},
        observers::{ConstMapObserver, HitcountsMapObserver, TimeObserver},
        schedulers::QueueScheduler,
        stages::{StageId, StdMutationalStage},
        state::{
            HasCurrentStageId, HasExecutions, HasNestedStage, HasSolutions, NopState, StdState,
        },
    };
    use libafl_bolts::{
        StdTargetArgs,
        core_affinity::{CoreId, Cores, get_core_ids},
        rands::StdRand,
        shmem::{ShMem, ShMemProvider, StdShMemProvider, UnixShMemProvider},
        tuples::tuple_list,
    };
    use wait_timeout::ChildExt;

    const SCENARIO_ENV: &str = "LIBAFL_LAUNCHER_TEST_SCENARIO";
    const DIR_ENV: &str = "LIBAFL_LAUNCHER_TEST_DIR";
    const PORT_ENV: &str = "LIBAFL_LAUNCHER_TEST_PORT";
    const PORT2_ENV: &str = "LIBAFL_LAUNCHER_TEST_PORT2";
    const TEST_RESTORER_BYTES: usize = 2 * 1024 * 1024;
    const SCENARIO_TIMEOUT: Duration = Duration::from_secs(25);
    const INPROC_TIMEOUT: Duration = Duration::from_millis(200);
    const FORKSERVER_MAP_SIZE: usize = 256;
    const TEST_SEED: u64 = 0x1234_5678;

    type TestState =
        StdState<InMemoryCorpus<BytesInput>, BytesInput, StdRand, InMemoryCorpus<BytesInput>>;

    struct TempDirGuard {
        path: PathBuf,
        owner_pid: u32,
    }

    impl TempDirGuard {
        fn new(name: &str) -> Self {
            let owner_pid = std::process::id();
            let path = env::temp_dir().join(format!("libafl_lr_{name}_{owner_pid}"));
            if path.exists() {
                fs::remove_dir_all(&path).expect("clean stale temp dir");
            }
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path, owner_pid }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            if std::process::id() != self.owner_pid {
                return;
            }
            if let Err(err) = fs::remove_dir_all(&self.path)
                && err.kind() != io::ErrorKind::NotFound
            {
                eprintln!("failed to clean temp dir {}: {err}", self.path.display());
            }
        }
    }

    /// Bind a free port outside the OS ephemeral range (`32768..=65535`) so outbound connections
    /// cannot steal it before a child subprocess binds it.
    fn bind_free_port() -> TcpListener {
        use core::sync::atomic::{AtomicU16, Ordering};
        const BASE: u16 = 15_000;
        const SPAN: u16 = 15_000;
        static NEXT: AtomicU16 = AtomicU16::new(0);
        let seed = ((std::process::id() as u16).wrapping_mul(251)) % SPAN;
        for _ in 0..256 {
            let off = NEXT.fetch_add(1, Ordering::Relaxed);
            let port = BASE + seed.wrapping_add(off) % SPAN;
            if let Ok(listener) = TcpListener::bind(("0.0.0.0", port)) {
                return listener;
            }
        }
        TcpListener::bind("0.0.0.0:0").expect("bind ephemeral port")
    }

    fn free_port() -> u16 {
        bind_free_port().local_addr().expect("local_addr").port()
    }

    fn free_port_pair() -> (u16, u16) {
        let l1 = bind_free_port();
        let l2 = bind_free_port();
        (
            l1.local_addr().expect("local_addr").port(),
            l2.local_addr().expect("local_addr").port(),
        )
    }

    fn first_core() -> CoreId {
        *get_core_ids()
            .expect("get_core_ids")
            .first()
            .expect("at least one core")
    }

    fn two_cores_or_overcommit() -> (Cores, usize) {
        let ids = get_core_ids().expect("get_core_ids");
        if ids.len() >= 2 {
            (Cores::from(vec![ids[0].0, ids[1].0]), 1)
        } else {
            (Cores::from(vec![ids[0].0]), 2)
        }
    }

    fn ensure_metadata_registered() {
        #[cfg(not(feature = "serdeany_autoreg"))]
        // SAFETY: Called once at the start of single-threaded `main`.
        unsafe {
            libafl::stages::RetryCountRestartHelper::register();
            libafl_bolts::serdeany::RegistryBuilder::register::<ExitKind>();
            libafl_bolts::serdeany::RegistryBuilder::register::<
                libafl::feedbacks::MapFeedbackMetadata<u8>,
            >();
        }
    }

    fn append_line(path: &Path, line: &str) {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .expect("open log file");
        writeln!(file, "{line}").expect("write log line");
    }

    fn read_env_path() -> PathBuf {
        PathBuf::from(env::var_os(DIR_ENV).expect("DIR_ENV must be set"))
    }

    fn read_env_port(var: &str) -> u16 {
        env::var(var)
            .expect("port env var must be set")
            .parse::<u16>()
            .expect("valid port")
    }

    #[derive(Copy, Clone)]
    enum FaultKind {
        Crash,
        Timeout,
        SigKill,
    }

    fn run_fault_client<EM>(
        state_opt: Option<TestState>,
        mut mgr: EM,
        marker_prefix: &Path,
        fault: FaultKind,
        expect_saved_state: bool,
    ) -> Result<(), Error>
    where
        EM: EventFirer<BytesInput, TestState>
            + EventReceiver<BytesInput, TestState>
            + EventRestarter<TestState>
            + ProgressReporter<TestState>
            + HasEventManagerId
            + SendExiting,
    {
        let first_run_marker = marker_prefix.with_extension("first");
        let done_marker = marker_prefix.with_extension("done");
        let is_restart = first_run_marker.exists();
        let mgr_id = mgr.mgr_id().0;

        if is_restart {
            let prev_id = fs::read_to_string(&first_run_marker)
                .expect("read first marker")
                .trim()
                .parse::<usize>()
                .expect("parse mgr id");
            assert_eq!(mgr_id, prev_id, "restarted client must keep its manager id");

            let mut state = if expect_saved_state {
                let s = state_opt.expect("state must be restored on restart");
                assert_eq!(
                    s.solutions().count(),
                    1,
                    "expected 1 recorded crash/timeout solution after restart"
                );
                let outer_stage: StageId = postcard::from_bytes(&[7]).expect("decode StageId");
                assert_eq!(
                    s.current_stage_id()?,
                    Some(outer_stage),
                    "state.on_restart() must reset stage_depth to 0 so the outer stage is visible"
                );
                s
            } else {
                assert!(
                    state_opt.is_none(),
                    "state must be None under ShouldSaveState::Never"
                );
                make_initial_state()
            };

            mgr.report_progress(&mut state)?;
            fs::write(
                &done_marker,
                format!("ok:{mgr_id}:{}", state.solutions().count()),
            )
            .expect("write done marker");
            mgr.send_exiting()?;
            return Ok(());
        }

        assert!(
            state_opt.is_none(),
            "first run must start with no saved state"
        );
        fs::write(&first_run_marker, mgr_id.to_string()).expect("write first marker");

        let mut state = make_initial_state();
        let outer_stage: StageId = postcard::from_bytes(&[7]).expect("decode StageId");
        state.set_current_stage_id(outer_stage)?;
        state.enter_inner_stage()?;
        let feedback = ConstFeedback::new(false);
        let scheduler = QueueScheduler::new();

        match fault {
            FaultKind::SigKill => {
                // SAFETY: Simulate an abrupt OOM/SIGKILL before any event is fired.
                unsafe {
                    libc::raise(libc::SIGKILL);
                    libc::_exit(1);
                }
            }
            FaultKind::Timeout => {
                let mut fuzzer = StdFuzzer::new(scheduler, feedback, TimeoutFeedback::new());
                let mut harness = |_input: &BytesInput| {
                    thread::sleep(Duration::from_secs(2));
                    ExitKind::Ok
                };
                let mut executor = InProcessExecutor::builder()
                    .harness(&mut harness)
                    .observers(tuple_list!(TimeObserver::new("time")))
                    .fuzzer(&mut fuzzer)
                    .state(&mut state)
                    .event_mgr(&mut mgr)
                    .timeout(INPROC_TIMEOUT)
                    .build()?;
                let mut stages = tuple_list!(StdMutationalStage::new(BitFlipMutator::new()));
                fuzzer.fuzz_one(&mut stages, &mut executor, &mut state, &mut mgr)?;
            }
            FaultKind::Crash => {
                let mut fuzzer = StdFuzzer::new(scheduler, feedback, CrashFeedback::new());
                let mut harness = |_input: &BytesInput| -> ExitKind {
                    // SAFETY: Intentional SIGABRT inside the in-process harness to test crash recovery.
                    unsafe { libc::abort() }
                };
                let mut executor = InProcessExecutor::builder()
                    .harness(&mut harness)
                    .observers(tuple_list!(TimeObserver::new("time")))
                    .fuzzer(&mut fuzzer)
                    .state(&mut state)
                    .event_mgr(&mut mgr)
                    .build()?;
                let mut stages = tuple_list!(StdMutationalStage::new(BitFlipMutator::new()));
                fuzzer.fuzz_one(&mut stages, &mut executor, &mut state, &mut mgr)?;
            }
        }

        Err(Error::illegal_state(
            "harness should have crashed or timed out",
        ))
    }

    fn make_initial_state() -> TestState {
        let mut corpus = InMemoryCorpus::<BytesInput>::new();
        let _id = corpus
            .add(Testcase::new(BytesInput::new(b"seed".to_vec())))
            .expect("add seed");
        let solutions = InMemoryCorpus::<BytesInput>::new();
        let mut feedback = ConstFeedback::new(false);
        let mut objective = ConstFeedback::new(false);
        StdState::new(
            StdRand::with_seed(TEST_SEED),
            corpus,
            solutions,
            &mut feedback,
            &mut objective,
        )
        .expect("create StdState")
    }

    fn scenario_nop_multicore() {
        let dir = read_env_path();
        let cores = Cores::from(vec![first_core().0]);
        let res = Launcher::builder()
            .cores(&cores)
            .overcommit(2)
            .launch_delay(1)
            .build()
            .launch(
                NopEventManager::new(),
                |state: Option<NopState<BytesInput>>, mut mgr, desc| {
                    assert!(state.is_none());
                    fs::write(
                        dir.join(format!("nop_{}.done", desc.id())),
                        format!("{}_{}", desc.id(), desc.overcommit_id()),
                    )
                    .expect("write nop marker");
                    mgr.send_exiting()?;
                    Ok(())
                },
            );
        res.expect("nop launcher should succeed");
    }

    fn scenario_simple_inprocess(fault: FaultKind) {
        let dir = read_env_path();
        let mon_log = dir.join("monitor.log");
        let mon = SimpleMonitor::new(move |msg| append_line(&mon_log, msg));
        match SimpleEventManager::new(mon)
            .restarting()
            .expect("shmem provider")
            .state_restorer_size(TEST_RESTORER_BYTES)
            .launch()
        {
            Ok((state, mgr)) => {
                run_fault_client(state, mgr, &dir.join("client"), fault, true)
                    .expect("simple client");
            }
            Err(Error::ShuttingDown) => {}
            Err(err) => panic!("simple restarting failed: {err:?}"),
        }
    }

    fn scenario_llmp<MT: libafl::monitors::Monitor>(
        monitor: MT,
        overcommit: usize,
        spawn_mode: SpawnMode,
        save_state: ShouldSaveState,
        fault: FaultKind,
        expect_saved_state: bool,
    ) {
        let dir = read_env_path();
        let backend = LlmpEventManager::builder()
            .shmem_provider(StdShMemProvider::new().expect("shmem provider"))
            .configuration(EventConfig::AlwaysUnique)
            .monitor(monitor)
            .broker_port(read_env_port(PORT_ENV))
            .restarting()
            .save_state(save_state)
            .state_restorer_size(TEST_RESTORER_BYTES);
        let cores = Cores::from(vec![first_core().0]);
        let res = Launcher::builder()
            .cores(&cores)
            .overcommit(overcommit)
            .launch_delay(5)
            .spawn_mode(spawn_mode)
            .build()
            .launch(backend, |state, mgr, desc| {
                let prefix = dir.join(format!("client_{}", desc.id()));
                run_fault_client(state, mgr, &prefix, fault, expect_saved_state)
            });
        assert!(
            matches!(res, Ok(()) | Err(Error::ShuttingDown)),
            "llmp failed: {res:?}"
        );
    }

    fn scenario_llmp_standalone() {
        let dir = read_env_path();
        let port = read_env_port(PORT_ENV);
        let mon_log = dir.join("monitor.log");
        let mon = SimpleMonitor::new(move |msg| append_line(&mon_log, msg));
        let sp = StdShMemProvider::new().expect("shmem provider");
        let res = LlmpEventManager::builder()
            .shmem_provider(sp)
            .configuration(EventConfig::from_name("standalone"))
            .monitor(mon)
            .broker_port(port)
            .exit_cleanly_after(Some(NonZeroUsize::MIN))
            .restarting()
            .state_restorer_size(TEST_RESTORER_BYTES)
            .launch();
        match res {
            Ok((state, mgr)) => {
                run_fault_client(state, mgr, &dir.join("client"), FaultKind::Crash, true)
                    .expect("standalone client");
            }
            Err(Error::ShuttingDown) => {}
            Err(err) => panic!("llmp standalone failed: {err:?}"),
        }
    }

    fn scenario_centralized_multicore_crash() {
        let dir = read_env_path();
        let port = read_env_port(PORT_ENV);
        let cport = read_env_port(PORT2_ENV);
        let mon_log = dir.join("monitor.log");
        let mon = MultiMonitor::new(move |msg| append_line(&mon_log, msg));
        let sp = StdShMemProvider::new().expect("shmem provider");
        let llmp = LlmpEventManager::builder()
            .shmem_provider(sp)
            .configuration(EventConfig::from_name("centralized"))
            .monitor(mon)
            .broker_port(port)
            .restarting()
            .state_restorer_size(TEST_RESTORER_BYTES);
        let backend = CentralizedEventManager::builder()
            .inner(llmp)
            .centralized_broker_port(cport);

        let (cores, overcommit) = two_cores_or_overcommit();
        let res = Launcher::builder()
            .cores(&cores)
            .overcommit(overcommit)
            .launch_delay(5)
            .build()
            .launch(backend, |state, mut mgr, desc| {
                if mgr.is_main() {
                    let main_crashed = dir.join("main.crashed");
                    if !main_crashed.exists() {
                        fs::write(&main_crashed, "1").expect("write main.crashed");
                        let mut st = state.unwrap_or_else(make_initial_state);
                        let mut fuzzer =
                            StdFuzzer::new(QueueScheduler::new(), (), CrashFeedback::new());
                        let mut harness =
                            |_input: &BytesInput| -> ExitKind { std::process::abort() };
                        let mut executor = InProcessExecutor::builder()
                            .harness(&mut harness)
                            .observers(tuple_list!())
                            .fuzzer(&mut fuzzer)
                            .state(&mut st)
                            .event_mgr(&mut mgr)
                            .timeout(Duration::from_secs(2))
                            .build()?;
                        let res = executor.run_target(
                            &mut fuzzer,
                            &mut st,
                            &mut mgr,
                            &BytesInput::from(vec![0xCC]),
                        )?;
                        panic!(
                            "expected crash handler to abort before run_target returned {res:?}"
                        );
                    }
                    let mut st = state.expect("main state must be restored after crash");
                    assert!(
                        st.solutions().count() >= 1,
                        "main post-crash state must preserve crash solution"
                    );
                    let sec_done = dir.join("sec.done");
                    for _ in 0..2_000 {
                        if let Some((_ev, _new)) = mgr.try_receive(&mut st)? {
                            // Drain incoming events from the secondary node.
                        }
                        if sec_done.exists() {
                            break;
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    assert!(
                        sec_done.exists(),
                        "secondary did not finish before main exited"
                    );
                    mgr.report_progress(&mut st)?;
                    fs::write(dir.join("main.done"), format!("main:{}", desc.id()))
                        .expect("write main.done");
                    mgr.send_exiting()?;
                    Ok(())
                } else {
                    run_fault_client(state, mgr, &dir.join("sec"), FaultKind::Crash, true)
                }
            });
        match res {
            Ok(()) | Err(Error::ShuttingDown) => {}
            Err(err) => panic!("centralized multicore failed: {err:?}"),
        }
    }

    fn scenario_forkserver_target() {
        // Minimal AFL forkserver speaking the standard fd 198 (ctl) / 199 (st) protocol.
        // SAFETY: ForkserverExecutor duplicates the control and status pipes onto 198 and 199.
        let mut ctl = unsafe { File::from_raw_fd(FORKSRV_FD) };
        // SAFETY: Status pipe write end is always FORKSRV_FD + 1 (199).
        let mut st = unsafe { File::from_raw_fd(FORKSRV_FD + 1) };

        let mut sp = UnixShMemProvider::new().expect("target shmem provider");
        let mut map_shmem = sp
            .existing_from_env("__AFL_SHM_ID")
            .expect("attach __AFL_SHM_ID");

        // Send initial hello status (0 = basic forkserver without extra flags).
        st.write_all(&0_u32.to_ne_bytes()).expect("send hello");

        let mut cmd = [0_u8; 4];
        let mut run_idx: u8 = 0;
        while ctl.read_exact(&mut cmd).is_ok() {
            // SAFETY: Single-threaded minimal forkserver child.
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                let mut input = [0_u8; 64];
                let n = loop {
                    match io::stdin().read(&mut input) {
                        Ok(n) => break n,
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                        Err(err) => panic!("read stdin in forkserver target: {err}"),
                    }
                };
                let bucket = if n > 0 {
                    usize::from(input[0]) % FORKSERVER_MAP_SIZE
                } else {
                    0
                };
                map_shmem[bucket] = map_shmem[bucket].wrapping_add(1);
                map_shmem[usize::from(run_idx) % FORKSERVER_MAP_SIZE] = 1;
                // SAFETY: Exit target child immediately without running parent destructors.
                unsafe { libc::_exit(0) };
            }
            assert!(pid > 0, "fork failed in forkserver target");
            st.write_all(&pid.to_ne_bytes()).expect("write child pid");
            let mut status: libc::c_int = 0;
            // SAFETY: `pid` is our direct child and `status` is a valid out-pointer.
            let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
            assert_eq!(waited, pid);
            st.write_all(&status.to_ne_bytes())
                .expect("write child status");
            run_idx = run_idx.wrapping_add(1);
        }
    }

    fn scenario_forkserver_multicore() {
        let dir = read_env_path();
        let port = read_env_port(PORT_ENV);
        let mon_log = dir.join("monitor.log");
        let mon = MultiMonitor::new(move |msg| append_line(&mon_log, msg));
        let sp = StdShMemProvider::new().expect("shmem provider");
        // Non-restarting LlmpEventManager: forkserver targets crash out-of-process so no StateRestorer is needed.
        let backend = LlmpEventManager::builder()
            .shmem_provider(sp)
            .configuration(EventConfig::AlwaysUnique)
            .monitor(mon)
            .broker_port(port);

        let exe = env::current_exe().expect("current_exe");
        let (cores, overcommit) = two_cores_or_overcommit();
        let res = Launcher::builder()
            .cores(&cores)
            .overcommit(overcommit)
            .launch_delay(5)
            .build()
            .launch(backend, |state: Option<TestState>, mut mgr, desc| {
                assert!(state.is_none());
                let mut fs_sp = UnixShMemProvider::new()?;
                let mut map_shmem = fs_sp.new_shmem(FORKSERVER_MAP_SIZE)?;
                // SAFETY: Single-threaded client process before launching its forkserver child.
                unsafe {
                    map_shmem.write_to_env("__AFL_SHM_ID")?;
                }
                let map_buf: &mut [u8; FORKSERVER_MAP_SIZE] = (&mut *map_shmem)
                    .try_into()
                    .map_err(|err| Error::illegal_state(format!("map slice: {err}")))?;
                let edges = HitcountsMapObserver::new(
                    ConstMapObserver::<_, FORKSERVER_MAP_SIZE>::new("shared_mem", map_buf),
                );
                let mut feedback = MaxMapFeedback::new(&edges);
                let mut objective = ConstFeedback::new(false);
                let mut corpus = InMemoryCorpus::<BytesInput>::new();
                let _seed = corpus.add(Testcase::new(BytesInput::new(b"abc".to_vec())))?;
                let mut state = StdState::new(
                    StdRand::with_seed(TEST_SEED + desc.id() as u64),
                    corpus,
                    InMemoryCorpus::<BytesInput>::new(),
                    &mut feedback,
                    &mut objective,
                )?;
                let mut fuzzer = StdFuzzer::new(QueueScheduler::new(), feedback, objective);
                let mut executor = ForkserverExecutor::builder()
                    .program(&exe)
                    .env(SCENARIO_ENV, "forkserver_target")
                    .coverage_map_size(FORKSERVER_MAP_SIZE)
                    .shmem_provider(&mut fs_sp)
                    .build::<BytesInput, _, _>(tuple_list!(edges))?;
                let mut stages = tuple_list!(StdMutationalStage::with_max_iterations(
                    HavocScheduledMutator::new(havoc_mutations()),
                    NonZeroUsize::new(4).expect("non-zero"),
                ));
                fuzzer.fuzz_loop_for(&mut stages, &mut executor, &mut state, &mut mgr, 2)?;
                assert!(*state.executions() >= 2);
                mgr.report_progress(&mut state)?;
                fs::write(
                    dir.join(format!("fs_{}.done", desc.id())),
                    state.executions().to_string(),
                )
                .expect("write fs marker");
                mgr.send_exiting()?;
                mgr.await_restart_safe();
                Ok(())
            });
        match res {
            Ok(()) | Err(Error::ShuttingDown) => {}
            Err(err) => panic!("forkserver multicore failed: {err:?}"),
        }
    }

    #[cfg(feature = "tcp_manager")]
    fn scenario_tcp_standalone(role: &str) {
        use libafl::events::tcp::TcpEventManager;

        let dir = read_env_path();
        let port = read_env_port(PORT_ENV);
        let mon_log = dir.join("monitor.log");
        let mon = SimpleMonitor::new(move |msg| append_line(&mon_log, msg));
        let spawn_broker = role == "broker";
        let res = TcpEventManager::builder()
            .configuration(EventConfig::from_name("tcp"))
            .monitor(mon)
            .broker_port(port)
            .spawn_broker(spawn_broker)
            .exit_cleanly_after(spawn_broker.then(|| NonZeroUsize::new(1).expect("non-zero")))
            .restarting()
            .expect("shmem provider")
            .state_restorer_size(TEST_RESTORER_BYTES)
            .launch();
        match res {
            Ok((state, mgr)) => {
                run_fault_client(state, mgr, &dir.join("tcp_client"), FaultKind::Crash, true)
                    .expect("tcp client");
            }
            Err(Error::ShuttingDown) => {}
            Err(err) => panic!("tcp {role} failed: {err:?}"),
        }
    }

    #[cfg(feature = "tcp_manager")]
    fn scenario_tcp_launcher_multicore_crash() {
        use libafl::events::tcp::TcpEventManager;

        let dir = read_env_path();
        let port = read_env_port(PORT_ENV);
        let mon_log = dir.join("monitor.log");
        let mon = MultiMonitor::new(move |msg| append_line(&mon_log, msg));
        let backend = TcpEventManager::builder()
            .configuration(EventConfig::from_name("tcp_launcher"))
            .monitor(mon)
            .broker_port(port)
            .restarting()
            .expect("shmem provider")
            .state_restorer_size(TEST_RESTORER_BYTES);
        let (cores, overcommit) = two_cores_or_overcommit();
        let res = Launcher::builder()
            .cores(&cores)
            .overcommit(overcommit)
            .launch_delay(5)
            .build()
            .launch(backend, |state, mgr, desc| {
                let prefix = dir.join(format!("tcp_{}", desc.id()));
                run_fault_client(state, mgr, &prefix, FaultKind::Crash, true)
            });
        match res {
            Ok(()) | Err(Error::ShuttingDown) => {}
            Err(err) => panic!("tcp_launcher_multicore_crash failed: {err:?}"),
        }
    }

    fn spawn_scenario(
        name: &str,
        dir: &Path,
        port: Option<u16>,
        port2: Option<u16>,
    ) -> std::process::Child {
        let exe = env::current_exe().expect("current_exe");
        let mut cmd = Command::new(exe);
        let open_log = |ext: &str| {
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join(format!("{name}.{ext}")))
                .expect("open log")
        };
        let out_file = open_log("stdout");
        let err_file = open_log("stderr");
        cmd.current_dir(dir)
            .env(SCENARIO_ENV, name)
            .env(DIR_ENV, dir)
            .env("LIBAFL_DEBUG_OUTPUT", "1")
            .stdout(Stdio::from(out_file))
            .stderr(Stdio::from(err_file));
        if let Some(p) = port {
            cmd.env(PORT_ENV, p.to_string());
        }
        if let Some(p2) = port2 {
            cmd.env(PORT2_ENV, p2.to_string());
        }
        cmd.spawn().expect("spawn scenario")
    }

    fn run_and_wait(name: &str, dir: &Path, port: Option<u16>, port2: Option<u16>) {
        let mut child = spawn_scenario(name, dir, port, port2);
        let read_log = |ext: &str| {
            let path = dir.join(format!("{name}.{ext}"));
            fs::read_to_string(&path)
                .unwrap_or_else(|err| format!("<failed to read {}: {err}>", path.display()))
        };
        let read_logs = || (read_log("stdout"), read_log("stderr"));
        if let Some(status) = child.wait_timeout(SCENARIO_TIMEOUT).expect("wait_timeout") {
            if !status.success() {
                let (out, err) = read_logs();
                panic!("scenario `{name}` failed with {status}\nstdout:\n{out}\nstderr:\n{err}");
            }
        } else {
            if let Err(e) = child.kill() {
                eprintln!("failed to kill `{name}`: {e}");
            }
            if let Err(e) = child.wait() {
                eprintln!("failed to wait on `{name}`: {e}");
            }
            let (out, err) = read_logs();
            panic!(
                "scenario `{name}` timed out after {SCENARIO_TIMEOUT:?}\nstdout:\n{out}\nstderr:\n{err}"
            );
        }
    }

    /// Abruptly `SIGKILL`s the current process, panicking if the signal could not be sent.
    fn sigkill_self() -> ! {
        // SAFETY: Terminates only this (child) process.
        let rc = unsafe { libc::kill(libc::getpid(), libc::SIGKILL) };
        panic!(
            "SIGKILL to self returned {rc}: {}",
            io::Error::last_os_error()
        );
    }

    fn assert_non_empty(path: &Path) {
        let content = fs::read_to_string(path)
            .unwrap_or_else(|err| panic!("expected file {}: {err}", path.display()));
        assert!(
            !content.trim().is_empty(),
            "expected non-empty file {}",
            path.display()
        );
    }

    fn scenario_llmp_oom_progress_sigkill() {
        let dir = read_env_path();
        let port = read_env_port(PORT_ENV);
        let mon_path = dir.join("monitor.log");
        let monitor = SimpleMonitor::new(move |m| append_line(&mon_path, m));
        let shmem_provider = StdShMemProvider::new().expect("shmem provider");
        let backend = LlmpEventManager::builder()
            .shmem_provider(shmem_provider)
            .monitor(monitor)
            .broker_port(port)
            .restarting()
            .save_state(ShouldSaveState::OOMSafeOnRestart)
            .state_restorer_size(2 * 1024 * 1024);

        let cores = Cores::from(vec![first_core().0]);
        let res = Launcher::builder()
            .cores(&cores)
            .launch_delay(5)
            .build()
            .launch(backend, |state, mut mgr, desc| {
                let had_state = state.is_some();
                let mut st = state.unwrap_or_else(make_initial_state);
                let stage1 = dir.join(format!("client_{}.sigkill", desc.id()));
                let stage2 = dir.join(format!("client_{}.crash", desc.id()));
                let stage3 = dir.join(format!("client_{}.timeout", desc.id()));

                if !stage1.exists() {
                    // Stage 1: send Heartbeat via ProgressReporter before abrupt SIGKILL;
                    // RestartingEventManager must refresh the OOM token so respawn reattaches.
                    mgr.report_progress(&mut st)?;
                    fs::write(&stage1, "1").expect("write stage1");
                    // Simulate an abrupt OOM SIGKILL.
                    sigkill_self();
                }

                if !stage2.exists() {
                    assert!(
                        !had_state,
                        "SIGKILL recovery should respawn with state = None"
                    );
                    *st.executions_mut() += 41;
                    mgr.report_progress(&mut st)?;
                    fs::write(&stage2, "1").expect("write stage2");
                    // Stage 2: real in-process crash under OOMSafeOnRestart must overwrite the OOM
                    // token with the full serialized state.
                    let mut fuzzer =
                        StdFuzzer::new(QueueScheduler::new(), (), CrashFeedback::new());
                    let mut harness = |_input: &BytesInput| -> ExitKind { std::process::abort() };
                    let mut executor = InProcessExecutor::builder()
                        .harness(&mut harness)
                        .observers(tuple_list!())
                        .fuzzer(&mut fuzzer)
                        .state(&mut st)
                        .event_mgr(&mut mgr)
                        .timeout(Duration::from_secs(2))
                        .build()?;
                    let res = executor.run_target(
                        &mut fuzzer,
                        &mut st,
                        &mut mgr,
                        &BytesInput::from(vec![0xAA]),
                    )?;
                    panic!("expected crash handler to abort before run_target returned {res:?}");
                }

                if !stage3.exists() {
                    assert!(
                        had_state,
                        "in-process crash under OOMSafeOnRestart must restore full state"
                    );
                    assert!(
                        *st.executions() >= 41 && st.solutions().count() >= 1,
                        "post-crash state must preserve executions and crash solution"
                    );
                    *st.executions_mut() += 100;
                    fs::write(&stage3, "1").expect("write stage3");
                    // Stage 3: real in-process timeout under OOMSafeOnRestart must also persist full state.
                    let mut fuzzer =
                        StdFuzzer::new(QueueScheduler::new(), (), TimeoutFeedback::new());
                    let mut harness = |_input: &BytesInput| -> ExitKind {
                        loop {
                            core::hint::spin_loop();
                        }
                    };
                    let mut executor = InProcessExecutor::builder()
                        .harness(&mut harness)
                        .observers(tuple_list!())
                        .fuzzer(&mut fuzzer)
                        .state(&mut st)
                        .event_mgr(&mut mgr)
                        .timeout(Duration::from_millis(100))
                        .build()?;
                    let res = executor.run_target(
                        &mut fuzzer,
                        &mut st,
                        &mut mgr,
                        &BytesInput::from(vec![0xBB]),
                    )?;
                    panic!("expected timeout handler to exit before run_target returned {res:?}");
                }

                assert!(
                    had_state,
                    "in-process timeout under OOMSafeOnRestart must restore full state"
                );
                assert!(
                    *st.executions() >= 141 && st.solutions().count() >= 2,
                    "post-timeout state must preserve executions and both solutions"
                );
                mgr.report_progress(&mut st)?;
                fs::write(dir.join("client.done"), "ok").expect("write done");
                mgr.send_exiting()?;
                Ok(())
            });
        match res {
            Ok(()) | Err(Error::ShuttingDown) => {}
            Err(err) => panic!("llmp_oom_progress_sigkill failed: {err:?}"),
        }
    }

    fn scenario_launcher_broker_err_cleanup() {
        let dir = read_env_path();
        let port = read_env_port(PORT_ENV);
        // Hold the broker port open so `run_broker` fails immediately after spawning children.
        let _occupied = TcpListener::bind(("127.0.0.1", port)).expect("occupy broker port");
        let shmem_provider = StdShMemProvider::new().expect("shmem provider");
        let backend = LlmpEventManager::builder()
            .shmem_provider(shmem_provider)
            .monitor(NopMonitor::new())
            .broker_port(port)
            .restarting()
            .state_restorer_size(2 * 1024 * 1024);

        let cores = Cores::from(vec![first_core().0]);
        let res = Launcher::builder()
            .cores(&cores)
            .launch_delay(20)
            .build()
            .launch(backend, |_: Option<TestState>, _mgr, _desc| {
                thread::sleep(Duration::from_secs(30));
                Ok(())
            });
        assert!(
            res.is_err(),
            "Launcher::launch should return an error when broker port is already in use"
        );
        fs::write(dir.join("broker_err.done"), "ok").expect("write marker");
    }

    fn scenario_simple_oom_sigkill() {
        let dir = read_env_path();
        let mon_log = dir.join("monitor.log");
        let mon = SimpleMonitor::new(move |msg| append_line(&mon_log, msg));
        match SimpleEventManager::new(mon)
            .restarting()
            .expect("shmem provider")
            .save_state(ShouldSaveState::OOMSafeOnRestart)
            .state_restorer_size(TEST_RESTORER_BYTES)
            .launch()
        {
            Ok((state, mut mgr)) => {
                let stage1 = dir.join("client.sigkill");
                let stage2 = dir.join("client.crash");
                if !stage1.exists() {
                    assert!(state.is_none(), "first run must start with state = None");
                    fs::write(&stage1, "1").expect("write sigkill marker");
                    // SAFETY: Terminates only this child process to simulate an abrupt OOM SIGKILL.
                    unsafe {
                        libc::raise(libc::SIGKILL);
                        libc::_exit(1);
                    }
                }
                if !stage2.exists() {
                    assert!(
                        state.is_none(),
                        "SIGKILL recovery under OOMSafeOnRestart must respawn with state = None"
                    );
                    let mut st = make_initial_state();
                    *st.executions_mut() += 17;
                    fs::write(&stage2, "1").expect("write crash marker");
                    let mut fuzzer =
                        StdFuzzer::new(QueueScheduler::new(), (), CrashFeedback::new());
                    let mut harness = |_input: &BytesInput| -> ExitKind {
                        // SAFETY: Intentional SIGABRT to verify full state save after SIGKILL recovery.
                        unsafe { libc::abort() }
                    };
                    let mut executor = InProcessExecutor::builder()
                        .harness(&mut harness)
                        .observers(tuple_list!())
                        .fuzzer(&mut fuzzer)
                        .state(&mut st)
                        .event_mgr(&mut mgr)
                        .build()
                        .expect("build executor");
                    let res = executor
                        .run_target(
                            &mut fuzzer,
                            &mut st,
                            &mut mgr,
                            &BytesInput::from(vec![0xCC]),
                        )
                        .expect("run_target");
                    panic!("expected crash handler to abort before run_target returned {res:?}");
                }
                let mut st = state.expect("in-process crash must restore full state");
                assert!(
                    *st.executions() >= 17 && st.solutions().count() >= 1,
                    "post-crash state must preserve executions and crash solution"
                );
                mgr.report_progress(&mut st).expect("report progress");
                fs::write(dir.join("client.done"), "ok").expect("write done marker");
                mgr.send_exiting().expect("send exiting");
            }
            Err(Error::ShuttingDown) => {}
            Err(err) => panic!("simple_oom_sigkill failed: {err:?}"),
        }
    }

    fn scenario_oom_client_err_no_loop() {
        let dir = read_env_path();
        let attempt_marker = dir.join("client.attempts");
        let res = SimpleEventManager::new(NopMonitor::new())
            .restarting()
            .expect("shmem provider")
            .save_state(ShouldSaveState::OOMSafeOnRestart)
            .state_restorer_size(TEST_RESTORER_BYTES)
            .launch();
        match res {
            Ok((state, mut mgr)) => {
                assert!(
                    !attempt_marker.exists(),
                    "OOMSafeOnRestart must not respawn after client drops mgr and exits"
                );
                fs::write(&attempt_marker, "1").expect("write attempt marker");
                // Constrain `I` and `S` without turbofish by exercising `try_receive`.
                let mut st = state.unwrap_or_else(make_initial_state);
                let _: Option<(libafl::events::EventWithStats<BytesInput>, bool)> =
                    mgr.try_receive(&mut st).expect("try_receive");
                drop(mgr);
                std::process::exit(1);
            }
            Err(Error::ShuttingDown) => {
                panic!(
                    "expected supervisor error after non-graceful client exit, not ShuttingDown"
                );
            }
            Err(err) => {
                assert_eq!(
                    fs::read_to_string(&attempt_marker).expect("read attempt marker"),
                    "1",
                    "client must execute exactly once (supervisor error: {err})"
                );
                fs::write(dir.join("oom_err.done"), "ok").expect("write oom_err marker");
            }
        }
    }

    fn wait_for_file(path: &Path, timeout: Duration, label: &str) {
        let deadline = std::time::Instant::now() + timeout;
        while !path.exists() && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            path.exists(),
            "timed out waiting for {label} ({})",
            path.display()
        );
    }

    /// Sends `sig` to the direct child `pid`, treating an already-exited child (`ESRCH`) as done.
    fn signal_child(pid: libc::pid_t, sig: libc::c_int) {
        // SAFETY: `pid` is a direct child of this process.
        if unsafe { libc::kill(pid, sig) } != 0 {
            let err = io::Error::last_os_error();
            assert_eq!(
                err.raw_os_error(),
                Some(libc::ESRCH),
                "kill({pid}, {sig}) failed: {err}"
            );
        }
    }

    /// Calls `waitpid(pid, flags)`, retrying on `EINTR`; returns `true` once `pid` is reaped.
    fn waitpid_child(pid: libc::pid_t, status: &mut libc::c_int, flags: libc::c_int) -> bool {
        loop {
            // SAFETY: `pid` is a direct child of this process and `status` is a valid out-pointer.
            match unsafe { libc::waitpid(pid, status, flags) } {
                w if w == pid => return true,
                0 => return false,
                _ => {
                    let err = io::Error::last_os_error();
                    assert_eq!(
                        err.kind(),
                        io::ErrorKind::Interrupted,
                        "waitpid({pid}, {flags}) failed: {err}"
                    );
                }
            }
        }
    }

    /// `SIGKILL`s the direct child `pid` and blocks until it is reaped.
    fn kill_and_reap(pid: libc::pid_t) {
        signal_child(pid, libc::SIGKILL);
        let mut status: libc::c_int = 0;
        assert!(
            waitpid_child(pid, &mut status, 0),
            "waitpid({pid}) did not reap"
        );
    }

    /// Kills and reaps a spawned helper process.
    fn stop_child(child: &mut Child) {
        child.kill().expect("kill helper process");
        child.wait().expect("wait on helper process");
    }

    /// Reads the launcher result written by the forked launcher child, if any.
    fn read_launch_res(dir: &Path) -> String {
        let path = dir.join("ext_launch.res");
        match fs::read_to_string(&path) {
            Ok(res) => res,
            Err(err) if err.kind() == io::ErrorKind::NotFound => "<not written>".to_owned(),
            Err(err) => panic!("failed to read {}: {err}", path.display()),
        }
    }

    fn scenario_llmp_external_broker() {
        use libafl_bolts::llmp::LlmpBroker;

        let dir = read_env_path();
        let port = read_env_port(PORT_ENV);
        let sp = StdShMemProvider::new().expect("external broker shmem");
        let mut broker = LlmpBroker::create_attach_to_tcp(sp, tuple_list!(), port)
            .expect("external broker bind");
        fs::write(dir.join("ext_broker.ready"), "1").expect("write ext_broker.ready");
        broker.loop_with_timeouts(Duration::from_millis(50), Some(Duration::from_millis(5)));
    }

    fn scenario_centralized_external_broker(save_state: ShouldSaveState) {
        use libafl::events::{CentralizedEventManager, LlmpEventManager};

        let dir = read_env_path();
        let port = read_env_port(PORT_ENV);
        let cport = read_env_port(PORT2_ENV);

        // Host the primary broadcast LLMP broker in a separate process so we never fork after spawning threads.
        let ext_broker_bin = env::current_exe().expect("current_exe");
        let mut ext_broker = Command::new(ext_broker_bin)
            .env(SCENARIO_ENV, "llmp_external_broker")
            .env(DIR_ENV, &dir)
            .env(PORT_ENV, port.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn external broker");
        wait_for_file(
            &dir.join("ext_broker.ready"),
            Duration::from_secs(10),
            "external broker ready",
        );

        let done_path = dir.join("ext_client.done");
        let crashed_path = dir.join("ext_crashed");
        let dir_child = dir.clone();
        let done_child = done_path.clone();

        // SAFETY: Single-threaded scenario subprocess before spawning launcher workers.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            let launcher_pid = std::process::id();
            let sp = StdShMemProvider::new().expect("child shmem");
            let llmp = LlmpEventManager::builder()
                .shmem_provider(sp)
                .configuration(EventConfig::from_name("ext_cent"))
                .broker_port(port)
                .spawn_broker(false)
                .restarting()
                .save_state(save_state)
                .state_restorer_size(TEST_RESTORER_BYTES);
            let backend = CentralizedEventManager::builder()
                .inner(llmp)
                .centralized_broker_port(cport);
            let cores = Cores::from(vec![first_core().0]);
            let res = Launcher::builder()
                .cores(&cores)
                .launch_delay(5)
                .build()
                .launch(backend, |state, mut mgr, desc| {
                    let mut st = state.unwrap_or_else(make_initial_state);
                    if !crashed_path.exists() {
                        fs::write(&crashed_path, "1").expect("write ext_crashed");
                        if save_state.oom_safe() {
                            mgr.report_progress(&mut st)?;
                            sigkill_self();
                        }
                        mgr.on_restart(&mut st)?;
                        std::process::abort();
                    }
                    mgr.report_progress(&mut st)?;
                    fs::write(&done_child, format!("ok:{}", desc.id()))
                        .expect("write ext_client.done");
                    mgr.send_exiting()?;
                    Ok(())
                });
            // `launch` also returns in the forked clients.
            if std::process::id() == launcher_pid {
                fs::write(dir_child.join("ext_launch.res"), format!("{res:?}"))
                    .expect("write ext_launch.res");
            }
            // SAFETY: Exit forked launcher child immediately.
            unsafe { libc::_exit(0) };
        }

        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while !done_path.exists() && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        if !done_path.exists() {
            kill_and_reap(pid);
            stop_child(&mut ext_broker);
            panic!(
                "centralized client did not restart and finish with spawn_broker(false); res={}",
                read_launch_res(&dir)
            );
        }

        // The restart must not end the centralized broker, but the launcher has to return on its
        // own once the client finished, even though the broadcast broker keeps running.
        let mut status: libc::c_int = 0;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut reaped = waitpid_child(pid, &mut status, libc::WNOHANG);
        while !reaped && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
            reaped = waitpid_child(pid, &mut status, libc::WNOHANG);
        }
        if !reaped {
            kill_and_reap(pid);
        }
        stop_child(&mut ext_broker);
        assert!(
            reaped,
            "launcher with spawn_broker(false) did not return after its client finished"
        );
        assert_eq!(read_launch_res(&dir), "Ok(())");
    }

    /// Launches a client that gets killed and cannot be restored.
    fn scenario_sigkill<B>(backend: B)
    where
        B: LaunchableEventManager<BytesInput, TestState>,
        B::Manager: ProgressReporter<TestState>,
    {
        let dir = read_env_path();
        Launcher::builder()
            .cores(&Cores::from(vec![first_core().0]))
            .build()
            .launch(backend, |state, mut mgr, _desc| {
                mgr.report_progress(&mut state.unwrap_or_else(make_initial_state))?;
                fs::write(dir.join("killed"), "1")?;
                sigkill_self();
            })
            .expect("launcher with a killed client");
    }

    fn sigkill_llmp_builder() -> RestartingMgr<TestLlmpBuilder, StdShMemProvider> {
        LlmpEventManager::builder()
            .shmem_provider(StdShMemProvider::new().expect("shmem provider"))
            .configuration(EventConfig::AlwaysUnique)
            .monitor(NopMonitor::new())
            .broker_port(read_env_port(PORT_ENV))
            .restarting()
            .state_restorer_size(TEST_RESTORER_BYTES)
    }

    fn scenario_centralized_sigkill() {
        let backend = CentralizedEventManager::builder()
            .inner(sigkill_llmp_builder())
            .centralized_broker_port(read_env_port(PORT2_ENV));
        #[cfg(feature = "multi_machine")]
        let backend = backend.multi_machine_node_descriptor(
            NodeDescriptor::builder()
                .parent_addr(None)
                .node_listening_port(Some(free_port()))
                .build(),
        );
        scenario_sigkill(backend);
    }

    type TestLlmpBuilder = LlmpEventManagerBuilder<(), NopMonitor, StdShMemProvider>;

    /// Runs centralized clients without a [`RestartingMgr`].
    struct CustomInner(TestLlmpBuilder);

    impl LaunchableEventManager<BytesInput, TestState> for CustomInner {
        type Manager = <TestLlmpBuilder as LaunchableEventManager<BytesInput, TestState>>::Manager;

        fn spawns_broker(&self) -> bool {
            true
        }

        fn pre_fork(&mut self) -> Result<(), Error> {
            LaunchableEventManager::<BytesInput, TestState>::pre_fork(&mut self.0)
        }

        fn post_fork(&mut self, is_child: bool) -> Result<(), Error> {
            LaunchableEventManager::<BytesInput, TestState>::post_fork(&mut self.0, is_child)
        }

        fn build_client(
            self,
            _client: &ClientDescription,
            _spawn_mode: SpawnMode,
        ) -> Result<(Option<TestState>, Self::Manager), Error> {
            Ok((None, self.0.build_on_port()?))
        }
    }

    impl CentralizedInnerBackend<BytesInput, TestState> for CustomInner {
        type Hooks = ();
        type Monitor = NopMonitor;
        type ShMemProvider = StdShMemProvider;

        fn into_llmp(self) -> TestLlmpBuilder {
            self.0
        }

        fn client_shmem_provider(manager: &Self::Manager) -> StdShMemProvider {
            manager.llmp.shmem_provider().clone()
        }
    }

    fn scenario_centralized_custom_inner() {
        let dir = read_env_path();
        let llmp = LlmpEventManager::builder()
            .shmem_provider(StdShMemProvider::new().expect("shmem provider"))
            .configuration(EventConfig::AlwaysUnique)
            .monitor(NopMonitor::new())
            .broker_port(read_env_port(PORT_ENV));
        let backend = CentralizedEventManager::builder()
            .inner(CustomInner(llmp))
            .centralized_broker_port(read_env_port(PORT2_ENV));
        let (cores, overcommit) = two_cores_or_overcommit();
        Launcher::builder()
            .cores(&cores)
            .overcommit(overcommit)
            .build()
            .launch(backend, |_state, mut mgr, _desc| {
                mgr.report_progress(&mut make_initial_state())?;
                let role = if mgr.is_main() { "main" } else { "sec" };
                fs::write(dir.join(format!("{role}.done")), "1")?;
                mgr.send_exiting()
            })
            .expect("centralized launch with custom inner backend");
    }

    fn scenario_centralized_oom_shutting_down() {
        use libafl::events::{
            CentralizedEventManager, ClientDescription, LaunchableEventManager, LlmpEventManager,
            restarting::ENV_FUZZER_SENDER,
        };
        use libafl_bolts::shmem::ShMemDescription;
        type TestState =
            StdState<InMemoryCorpus<BytesInput>, BytesInput, StdRand, InMemoryCorpus<BytesInput>>;

        let dir = read_env_path();
        let port = read_env_port(PORT_ENV);
        let cport = read_env_port(PORT2_ENV);

        let ext_broker_bin = env::current_exe().expect("current_exe");
        let mut ext_broker = Command::new(ext_broker_bin)
            .env(SCENARIO_ENV, "llmp_external_broker")
            .env(DIR_ENV, &dir)
            .env(PORT_ENV, port.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn external broker");
        wait_for_file(
            &dir.join("ext_broker.ready"),
            Duration::from_secs(10),
            "external broker ready",
        );

        // Bind a listener on cport in a forked child so this process stays single-threaded before fork.
        let listener = TcpListener::bind(("127.0.0.1", cport)).expect("bind cport");
        // SAFETY: Single-threaded scenario subprocess; child accepts once, closes, and exits.
        let fake_c_pid = unsafe { libc::fork() };
        assert!(fake_c_pid >= 0, "fork fake_c failed");
        if fake_c_pid == 0 {
            let (stream, _) = listener.accept().expect("accept in mock broker");
            drop(stream);
            // SAFETY: Exit forked mock-broker child immediately.
            unsafe { libc::_exit(0) };
        }
        drop(listener);

        let owner_pid = std::process::id();
        let sp = StdShMemProvider::new().expect("client shmem");
        let llmp = LlmpEventManager::builder()
            .shmem_provider(sp)
            .configuration(EventConfig::from_name("oom_sd"))
            .broker_port(port)
            .spawn_broker(false)
            .restarting()
            .save_state(ShouldSaveState::OOMSafeOnRestart)
            .state_restorer_size(TEST_RESTORER_BYTES);
        let backend = CentralizedEventManager::builder()
            .inner(llmp)
            .centralized_broker_port(cport);
        let desc = ClientDescription::new(1, 0, first_core());
        let res: Result<(Option<TestState>, _), Error> =
            backend.build_client(&desc, SpawnMode::Fork);
        if std::process::id() != owner_pid {
            // SAFETY: Exit forked worker child immediately without touching parent subprocesses.
            unsafe { libc::_exit(i32::from(res.is_ok())) };
        }
        assert!(
            res.is_err(),
            "build_client must fail when centralized broker closes"
        );

        kill_and_reap(fake_c_pid);
        stop_child(&mut ext_broker);

        // Clear ENV_FUZZER_SENDER while single-threaded before running the Drop guard check.
        // SAFETY: Single-threaded test scenario process.
        unsafe {
            ShMemDescription::remove_from_env(ENV_FUZZER_SENDER);
        }

        // Verify RestartingEventManager::drop preserves `wants_to_exit()` even when `has_oom_token` is set
        // (seeded by `launch()` under `OOMSafeOnRestart`).
        let drop_res = SimpleEventManager::new(NopMonitor::new())
            .restarting()
            .expect("shmem provider")
            .save_state(ShouldSaveState::OOMSafeOnRestart)
            .state_restorer_size(TEST_RESTORER_BYTES)
            .launch();
        match drop_res {
            Ok((state, mut mgr)) => {
                let mut st = state.unwrap_or_else(make_initial_state);
                let _: Option<(libafl::events::EventWithStats<BytesInput>, bool)> =
                    mgr.try_receive(&mut st).expect("try_receive");
                mgr.send_exiting().expect("send_exiting");
                drop(mgr);
                std::process::exit(0);
            }
            Err(Error::ShuttingDown) => {}
            Err(err) => panic!(
                "OOMSafe RestartingEventManager::drop did not preserve wants_to_exit: {err:?}"
            ),
        }

        fs::write(dir.join("oom_shutting_down.done"), "ok").expect("write oom_shutting_down.done");
    }

    fn scenario_llmp_oom_rx_cursor_sigkill() {
        use libafl::events::{Event, EventWithStats, ExecStats};

        let dir = read_env_path();
        let port = read_env_port(PORT_ENV);
        let sp = StdShMemProvider::new().expect("shmem provider");
        let backend = LlmpEventManager::builder()
            .shmem_provider(sp)
            .monitor(NopMonitor::new())
            .broker_port(port)
            .restarting()
            .save_state(ShouldSaveState::OOMSafeOnRestart)
            .state_restorer_size(TEST_RESTORER_BYTES);

        let (cores, overcommit) = two_cores_or_overcommit();
        let res = Launcher::builder()
            .cores(&cores)
            .overcommit(overcommit)
            .launch_delay(5)
            .build()
            .launch(backend, |state, mut mgr, desc| {
                let had_state = state.is_some();
                let mut st = state.unwrap_or_else(make_initial_state);
                let sent_flag = dir.join("sender.sent");
                let rx_seen = dir.join("rx.seen");
                let rx_done = dir.join("rx_cursor.done");

                if desc.id() == 1 {
                    let ev = EventWithStats::new(
                        Event::NewTestcase {
                            input: BytesInput::from(b"cursor-sentinel".to_vec()),
                            observers_buf: None,
                            exit_kind: ExitKind::Ok,
                            corpus_size: 1,
                            client_config: EventConfig::AlwaysUnique,
                            forward_id: None,
                            #[cfg(all(unix, feature = "std", feature = "multi_machine"))]
                            node_id: None,
                        },
                        ExecStats::new(Duration::ZERO, 0),
                    );
                    mgr.fire(&mut st, ev)?;
                    fs::write(&sent_flag, "1").expect("write sender.sent");
                    while !rx_done.exists() {
                        thread::sleep(Duration::from_millis(10));
                    }
                    mgr.send_exiting()?;
                    Ok(())
                } else if !rx_seen.exists() {
                    let deadline = std::time::Instant::now() + SCENARIO_TIMEOUT;
                    let mut saw_sentinel = false;
                    while std::time::Instant::now() < deadline {
                        if let Some((ev, _)) = mgr.try_receive(&mut st)?
                            && matches!(
                                ev.event(),
                                Event::NewTestcase { input, .. }
                                    if input.as_ref() == b"cursor-sentinel"
                            )
                        {
                            saw_sentinel = true;
                            break;
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    assert!(saw_sentinel, "client 2 did not receive cursor-sentinel");
                    fs::write(&rx_seen, "1").expect("write rx.seen");
                    // Simulate an OOM SIGKILL after try_receive advanced recv_cursor.
                    sigkill_self();
                } else {
                    assert!(!had_state, "SIGKILL must respawn with state = None");
                    for _ in 0..20 {
                        if let Some((ev, _)) = mgr.try_receive(&mut st)? {
                            assert!(
                                !matches!(
                                    ev.event(),
                                    Event::NewTestcase { input, .. }
                                        if input.as_ref() == b"cursor-sentinel"
                                ),
                                "cursor-sentinel must not be replayed after OOMSafe SIGKILL"
                            );
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    fs::write(&rx_done, "ok").expect("write rx_cursor.done");
                    mgr.send_exiting()?;
                    Ok(())
                }
            });
        match res {
            Ok(()) | Err(Error::ShuttingDown) => {}
            Err(err) => panic!("llmp_oom_rx_cursor_sigkill failed: {err:?}"),
        }
    }

    struct ScenarioCase {
        name: &'static str,
        ports: u8,
        expected: &'static [&'static str],
    }

    impl ScenarioCase {
        const fn new(name: &'static str, ports: u8, expected: &'static [&'static str]) -> Self {
            Self {
                name,
                ports,
                expected,
            }
        }
    }

    pub fn main() {
        ensure_metadata_registered();
        let scenario = match env::var(SCENARIO_ENV) {
            Ok(scenario) => Some(scenario),
            Err(env::VarError::NotPresent) => None,
            Err(err) => panic!("failed to read {SCENARIO_ENV}: {err}"),
        };
        if let Some(scenario) = scenario {
            let mon_log = || read_env_path().join("monitor.log");
            match scenario.as_str() {
                "nop_multicore" => scenario_nop_multicore(),
                "simple_crash" => scenario_simple_inprocess(FaultKind::Crash),
                "simple_timeout" => scenario_simple_inprocess(FaultKind::Timeout),
                "simple_oom_sigkill" => scenario_simple_oom_sigkill(),
                "oom_client_err_no_loop" => scenario_oom_client_err_no_loop(),
                "llmp_multicore_crash" => {
                    let p = mon_log();
                    scenario_llmp(
                        MultiMonitor::new(move |m| append_line(&p, m)),
                        2,
                        SpawnMode::Fork,
                        ShouldSaveState::OnRestart,
                        FaultKind::Crash,
                        true,
                    );
                }
                "llmp_timeout" => {
                    let p = mon_log();
                    scenario_llmp(
                        MultiMonitor::new(move |m| append_line(&p, m)),
                        1,
                        SpawnMode::Fork,
                        ShouldSaveState::OnRestart,
                        FaultKind::Timeout,
                        true,
                    );
                }
                "llmp_spawn_crash" => {
                    let p = mon_log();
                    scenario_llmp(
                        SimpleMonitor::new(move |m| append_line(&p, m)),
                        1,
                        SpawnMode::Spawn,
                        ShouldSaveState::OnRestart,
                        FaultKind::Crash,
                        true,
                    );
                }
                "llmp_save_state_never" => scenario_llmp(
                    NopMonitor::new(),
                    1,
                    SpawnMode::Fork,
                    ShouldSaveState::Never,
                    FaultKind::Crash,
                    false,
                ),
                "llmp_oom_safe_sigkill" => scenario_llmp(
                    NopMonitor::new(),
                    1,
                    SpawnMode::Fork,
                    ShouldSaveState::OOMSafeOnRestart,
                    FaultKind::SigKill,
                    false,
                ),
                "llmp_oom_progress_sigkill" => scenario_llmp_oom_progress_sigkill(),
                "launcher_broker_err_cleanup" => scenario_launcher_broker_err_cleanup(),
                "llmp_external_broker" => scenario_llmp_external_broker(),
                "llmp_standalone_broker" | "llmp_standalone_client" => scenario_llmp_standalone(),
                "centralized_multicore_crash" => scenario_centralized_multicore_crash(),
                "centralized_external_broker" => {
                    scenario_centralized_external_broker(ShouldSaveState::OnRestart);
                }
                "centralized_external_broker_sigkill" => {
                    scenario_centralized_external_broker(ShouldSaveState::OOMSafeOnRestart);
                }
                "centralized_sigkill" => scenario_centralized_sigkill(),
                "centralized_custom_inner" => scenario_centralized_custom_inner(),
                "centralized_oom_shutting_down" => scenario_centralized_oom_shutting_down(),
                "llmp_oom_rx_cursor_sigkill" => scenario_llmp_oom_rx_cursor_sigkill(),
                "llmp_sigkill" => scenario_sigkill(sigkill_llmp_builder()),
                "forkserver_target" => scenario_forkserver_target(),
                "forkserver_multicore" => scenario_forkserver_multicore(),
                #[cfg(feature = "tcp_manager")]
                "tcp_broker" => scenario_tcp_standalone("broker"),
                #[cfg(feature = "tcp_manager")]
                "tcp_client" => scenario_tcp_standalone("client"),
                #[cfg(feature = "tcp_manager")]
                "tcp_launcher_multicore_crash" => scenario_tcp_launcher_multicore_crash(),
                #[cfg(feature = "tcp_manager")]
                "tcp_sigkill" => scenario_sigkill(
                    libafl::events::tcp::TcpEventManager::builder()
                        .configuration(EventConfig::AlwaysUnique)
                        .monitor(NopMonitor::new())
                        .broker_port(read_env_port(PORT_ENV))
                        .restarting()
                        .expect("shmem provider")
                        .state_restorer_size(TEST_RESTORER_BYTES),
                ),
                other => panic!("unknown scenario: {other}"),
            }
            return;
        }

        let d = TempDirGuard::new("nop");
        run_and_wait("nop_multicore", d.path(), None, None);
        assert_eq!(
            fs::read_to_string(d.path().join("nop_1.done")).unwrap(),
            "1_0"
        );
        assert_eq!(
            fs::read_to_string(d.path().join("nop_2.done")).unwrap(),
            "2_1"
        );
        println!("ok: nop_multicore");

        let cases = [
            ScenarioCase::new("simple_crash", 0, &["client.done", "monitor.log"]),
            ScenarioCase::new("simple_timeout", 0, &["client.done"]),
            ScenarioCase::new("simple_oom_sigkill", 0, &["client.done", "monitor.log"]),
            ScenarioCase::new("oom_client_err_no_loop", 0, &["oom_err.done"]),
            ScenarioCase::new(
                "llmp_multicore_crash",
                1,
                &["client_1.done", "client_2.done", "monitor.log"],
            ),
            ScenarioCase::new("llmp_timeout", 1, &["client_1.done", "monitor.log"]),
            ScenarioCase::new("llmp_spawn_crash", 1, &["client_1.done", "monitor.log"]),
            ScenarioCase::new("llmp_save_state_never", 1, &["client_1.done"]),
            ScenarioCase::new("llmp_oom_safe_sigkill", 1, &["client_1.done"]),
            ScenarioCase::new(
                "llmp_oom_progress_sigkill",
                1,
                &["client.done", "monitor.log"],
            ),
            ScenarioCase::new("llmp_oom_rx_cursor_sigkill", 1, &["rx_cursor.done"]),
            ScenarioCase::new("launcher_broker_err_cleanup", 1, &["broker_err.done"]),
            ScenarioCase::new(
                "centralized_multicore_crash",
                2,
                &["main.done", "sec.done", "monitor.log"],
            ),
            ScenarioCase::new("centralized_external_broker", 2, &["ext_client.done"]),
            ScenarioCase::new(
                "centralized_external_broker_sigkill",
                2,
                &["ext_client.done"],
            ),
            ScenarioCase::new("centralized_sigkill", 2, &["killed"]),
            ScenarioCase::new("centralized_custom_inner", 2, &["main.done", "sec.done"]),
            ScenarioCase::new(
                "centralized_oom_shutting_down",
                2,
                &["oom_shutting_down.done"],
            ),
            ScenarioCase::new("llmp_sigkill", 1, &["killed"]),
            ScenarioCase::new(
                "forkserver_multicore",
                1,
                &["fs_1.done", "fs_2.done", "monitor.log"],
            ),
            #[cfg(feature = "tcp_manager")]
            ScenarioCase::new(
                "tcp_launcher_multicore_crash",
                1,
                &["tcp_1.done", "tcp_2.done", "monitor.log"],
            ),
            #[cfg(feature = "tcp_manager")]
            ScenarioCase::new("tcp_sigkill", 1, &["killed"]),
        ];
        for case in cases {
            let d = TempDirGuard::new(case.name);
            let (p1, p2) = match case.ports {
                0 => (None, None),
                1 => (Some(free_port()), None),
                _ => {
                    let (a, b) = free_port_pair();
                    (Some(a), Some(b))
                }
            };
            run_and_wait(case.name, d.path(), p1, p2);
            for file in case.expected {
                assert_non_empty(&d.path().join(file));
            }
            println!("ok: {}", case.name);
        }

        // Standalone LlmpEventManager broker (outside RestartingMgr) + standalone crashing client.
        let d = TempDirGuard::new("llmp_standalone");
        let port = free_port();
        let mut broker = spawn_scenario("llmp_standalone_broker", d.path(), Some(port), None);
        thread::sleep(Duration::from_millis(150));
        run_and_wait("llmp_standalone_client", d.path(), Some(port), None);
        let bstatus = broker
            .wait_timeout(SCENARIO_TIMEOUT)
            .expect("wait broker")
            .expect("broker did not exit cleanly");
        assert!(bstatus.success(), "standalone broker exited with {bstatus}");
        assert_non_empty(&d.path().join("client.done"));
        assert_non_empty(&d.path().join("monitor.log"));
        println!("ok: llmp_standalone");

        // 10. TcpEventManager + SimpleMonitor in-process crash recovery + ClientId preservation
        //     and automatic broker exit via `exit_cleanly_after`.
        #[cfg(feature = "tcp_manager")]
        {
            let d = TempDirGuard::new("tcp_crash");
            let port = free_port();
            let mut broker = spawn_scenario("tcp_broker", d.path(), Some(port), None);
            run_and_wait("tcp_client", d.path(), Some(port), None);
            let bstatus = broker
                .wait_timeout(SCENARIO_TIMEOUT)
                .expect("wait tcp broker")
                .expect("tcp broker did not exit cleanly");
            assert!(
                bstatus.success(),
                "standalone tcp broker exited with {bstatus}"
            );
            assert_non_empty(&d.path().join("tcp_client.done"));
            assert_non_empty(&d.path().join("monitor.log"));
            println!("ok: tcp_crash");
        }

        println!("launcher_restarting: all scenarios passed");
    }
}

fn main() {
    #[cfg(all(feature = "std", unix, not(target_os = "haiku"), not(miri)))]
    unix_suite::main();
}
