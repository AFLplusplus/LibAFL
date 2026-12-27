//! Single-threaded (`harness = false`) integration test for `CachedOnDiskCorpus` and `OnDiskCorpus`
//! metadata offloading across `fork()` + `SIGKILL`, `chdir()`, and `exec()` using `StateRestorer`.

#[cfg(all(feature = "std", unix, not(target_os = "haiku"), not(miri)))]
mod unix_restart {
    use core::{num::NonZeroUsize, panic::AssertUnwindSafe};
    use std::{
        env, fs, io,
        panic::catch_unwind,
        path::{Path, PathBuf},
        process::Command,
    };

    use libafl::{
        HasMetadata,
        corpus::{
            CachedOnDiskCorpus, Corpus, HasTestcase, OnDiskCorpus, SchedulerTestcaseMetadata,
            Testcase, ondisk::OnDiskMetadataFormat,
        },
        feedbacks::MapIndexesMetadata,
        inputs::BytesInput,
        state::{HasCorpus, HasSolutions, StdState},
    };
    use libafl_bolts::{
        os::{ForkResult, fork},
        rands::StdRand,
        shmem::{ShMemProvider, StdShMem, StdShMemProvider},
        staterestore::StateRestorer,
    };

    const ROLE_ENV: &str = "LIBAFL_META_OFFLOAD_TEST_ROLE";
    const RESTORER_ENV: &str = "LIBAFL_META_OFFLOAD_RESTORER";
    const REEXEC_CWD_ENV: &str = "LIBAFL_META_OFFLOAD_REEXEC_CWD";
    const ROLE_REEXEC: &str = "reexec_child";
    const FORK_SHMEM_BYTES: usize = 256 * 1024;
    const FORK_INDEX_COUNT: usize = 256;
    const INDEX_BASE: usize = 100_000;
    const TEST_SEED: u64 = 0x5eed_cafe;

    type TestState =
        StdState<CachedOnDiskCorpus<BytesInput>, BytesInput, StdRand, OnDiskCorpus<BytesInput>>;

    struct TempDirGuard {
        path: PathBuf,
        owner_pid: u32,
    }

    impl TempDirGuard {
        fn new(name: &str) -> Self {
            let owner_pid = std::process::id();
            let path = env::temp_dir().join(format!("libafl_{name}_{owner_pid}"));
            if path.exists() {
                fs::remove_dir_all(&path).expect("remove stale temp dir");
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

    fn ensure_test_metadata_registered() {
        #[cfg(not(feature = "serdeany_autoreg"))]
        {
            // SAFETY: Called once at the start of single-threaded `main` before any `SerdeAnyMap`
            // use, `fork()`, or `exec()`.
            unsafe {
                libafl_bolts::serdeany::RegistryBuilder::register::<SchedulerTestcaseMetadata>();
                libafl_bolts::serdeany::RegistryBuilder::register::<MapIndexesMetadata>();
                libafl_bolts::serdeany::RegistryBuilder::register::<libafl::executors::ExitKind>();
            }
        }
    }

    fn make_indexes(tag: usize, count: usize) -> Vec<usize> {
        (0..count).map(|i| INDEX_BASE + tag * count + i).collect()
    }

    fn make_testcase(byte: u8, depth: u64, indexes: Vec<usize>) -> Testcase<BytesInput> {
        let mut tc = Testcase::new(BytesInput::from(vec![byte]));
        tc.add_metadata(SchedulerTestcaseMetadata::new(depth));
        tc.add_metadata(MapIndexesMetadata::new(indexes));
        tc
    }

    fn stale_tmp_path(meta_path: &Path, pid: u32) -> PathBuf {
        let name = meta_path
            .file_name()
            .expect("meta file name")
            .to_string_lossy();
        meta_path.with_file_name(format!("{name}.{pid}.99.tmp"))
    }

    fn run_in_forked_child<F: FnOnce()>(f: F) -> ! {
        let res = catch_unwind(AssertUnwindSafe(f));
        let code = i32::from(res.is_err());
        // SAFETY: Exit forked child immediately without unwinding into or running parent drops.
        unsafe { libc::_exit(code) };
    }

    fn child1_body(cwd: &Path, restorer: &mut StateRestorer<StdShMem, StdShMemProvider>) {
        env::set_current_dir(cwd).expect("child1 chdir");
        let corpus = CachedOnDiskCorpus::<BytesInput>::with_meta_format(
            "rel_corpus",
            2,
            Some(OnDiskMetadataFormat::Postcard),
        )
        .expect("create rel_corpus")
        .with_metadata_cache_max_len(Some(NonZeroUsize::new(2).unwrap()))
        .expect("enable metadata cache");
        let solutions = OnDiskCorpus::<BytesInput>::with_meta_format(
            "rel_solutions",
            OnDiskMetadataFormat::Postcard,
        )
        .and_then(|c| c.with_metadata_cache_max_len(Some(NonZeroUsize::MIN)))
        .expect("create rel_solutions");

        let mut feedback = ();
        let mut objective = ();
        let mut state: TestState = StdState::new(
            StdRand::with_seed(TEST_SEED),
            corpus,
            solutions,
            &mut feedback,
            &mut objective,
        )
        .expect("create state");

        let mut ids = Vec::new();
        for i in 0..4u8 {
            let tc = make_testcase(
                i,
                u64::from(i) + 10,
                make_indexes(usize::from(i), FORK_INDEX_COUNT),
            );
            ids.push(state.corpus_mut().add(tc).expect("add testcase"));
        }
        // Mutate id3 without flushing so it is dirty in the snapshot.
        state
            .corpus()
            .testcase_mut(ids[3])
            .expect("borrow id3")
            .metadata_map_mut()
            .get_mut::<SchedulerTestcaseMetadata>()
            .expect("sched meta")
            .set_depth(133);

        let sol = make_testcase(0xEE, 900, make_indexes(9, FORK_INDEX_COUNT));
        let _sol_id = state.solutions_mut().add(sol).expect("add solution");

        restorer.save(&state).expect("child1 save state");

        // Leave a truncated temp file matching `write_metadata_file`'s naming format next to
        // id0's metadata file to simulate a crash mid-write before atomic rename.
        let id0_meta = state
            .corpus()
            .inner()
            .get(ids[0])
            .expect("id0")
            .borrow()
            .metadata_path()
            .clone()
            .expect("id0 meta path");
        let stale_tmp = stale_tmp_path(&id0_meta, std::process::id());
        fs::write(&stale_tmp, b"truncated").expect("write stale tmp");

        // SAFETY: Intentional abrupt termination simulating a crashing fuzzer child.
        unsafe {
            libc::raise(libc::SIGKILL);
            libc::_exit(1);
        }
    }

    fn child2_body(
        cwd: &Path,
        child1_pid: u32,
        restorer: &mut StateRestorer<StdShMem, StdShMemProvider>,
    ) {
        env::set_current_dir(cwd).expect("child2 chdir");
        let mut state: TestState = restorer
            .restore()
            .expect("child2 restore")
            .expect("state present");
        restorer.reset();

        assert!(state.corpus().inner().dir_path().is_absolute());
        assert!(state.solutions().dir_path().is_absolute());
        assert_eq!(state.corpus().count(), 4);

        let id0 = state.corpus().nth(0);
        let id0_meta = state
            .corpus()
            .inner()
            .get(id0)
            .expect("id0")
            .borrow()
            .metadata_path()
            .clone()
            .expect("id0 meta path");
        assert!(
            stale_tmp_path(&id0_meta, child1_pid).exists(),
            "stale temp file from child1 should still be present alongside intact metadata"
        );

        let expected_depths = [10u64, 11, 12, 133];
        for (idx, expected_depth) in expected_depths.into_iter().enumerate() {
            let id = state.corpus().nth(idx);
            let tc = state.corpus().testcase(id).expect("load testcase");
            assert_eq!(
                tc.metadata::<SchedulerTestcaseMetadata>().unwrap().depth(),
                expected_depth
            );
            assert_eq!(
                tc.metadata::<MapIndexesMetadata>().unwrap().list,
                make_indexes(idx, FORK_INDEX_COUNT)
            );
        }

        let sol_id = state.solutions().nth(0);
        assert_eq!(
            state
                .solutions()
                .testcase(sol_id)
                .expect("load solution")
                .metadata::<SchedulerTestcaseMetadata>()
                .unwrap()
                .depth(),
            900
        );

        // Mutate id3 again, flush/evict under child2's PID, and add id4.
        let id3 = state.corpus().nth(3);
        state
            .corpus()
            .testcase_mut(id3)
            .expect("borrow id3")
            .metadata_map_mut()
            .get_mut::<SchedulerTestcaseMetadata>()
            .expect("sched meta")
            .set_depth(233);
        state.corpus().evict_all_metadata().expect("evict all");

        let tc4 = make_testcase(4, 44, make_indexes(4, FORK_INDEX_COUNT));
        let _id4 = state.corpus_mut().add(tc4).expect("add id4");

        restorer.save(&state).expect("child2 save state");
    }

    fn run_reexec_child() {
        // Attach to the supervisor's shmem before changing CWD because on Apple targets
        // `ServedShMemProvider` connects to a CWD-relative `./libafl_unix_shmem_server` socket.
        let mut shmem_provider = StdShMemProvider::new().expect("shmem provider");
        let restorer = StateRestorer::<StdShMem, StdShMemProvider>::from_env(
            &mut shmem_provider,
            RESTORER_ENV,
        )
        .expect("restorer from env");

        let cwd3 = env::var_os(REEXEC_CWD_ENV).expect("reexec cwd env");
        env::set_current_dir(cwd3).expect("child3 chdir");

        let mut state: TestState = restorer
            .restore()
            .expect("child3 restore")
            .expect("state present");

        assert_eq!(state.corpus().count(), 5);
        let expected_depths = [10u64, 11, 12, 233, 44];
        for (idx, expected_depth) in expected_depths.into_iter().enumerate() {
            let id = state.corpus().nth(idx);
            let tc = state.corpus().testcase(id).expect("load testcase");
            assert_eq!(
                tc.metadata::<SchedulerTestcaseMetadata>().unwrap().depth(),
                expected_depth
            );
        }

        let id0 = state.corpus().nth(0);
        let removed = state.corpus_mut().remove(id0).expect("remove id0");
        assert!(!removed.metadata_path().as_ref().unwrap().exists());
        assert_eq!(
            removed
                .metadata::<SchedulerTestcaseMetadata>()
                .unwrap()
                .depth(),
            10
        );
    }

    fn wait_child(pid: libc::pid_t) -> libc::c_int {
        let mut status: libc::c_int = 0;
        loop {
            // SAFETY: `pid` is a valid direct child PID and `status` is a valid out-pointer.
            let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
            if waited == -1 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                panic!("waitpid({pid}) failed: {err}");
            }
            assert_eq!(waited, pid, "unexpected waitpid return");
            return status;
        }
    }

    fn run_inprocess_crash_and_timeout_roundtrip() {
        use core::time::Duration;

        use libafl::{
            StdFuzzer,
            events::{
                ShouldSaveState, SimpleEventManager, SimpleRestartState,
                SimpleRestartingEventManager,
            },
            executors::{Executor, ExitKind, InProcessExecutor},
            feedbacks::{CrashFeedback, TimeoutFeedback},
            monitors::NopMonitor,
            schedulers::QueueScheduler,
        };
        use libafl_bolts::tuples::tuple_list;

        type RestoredTuple = (Option<TestState>, SimpleRestartState);

        let root = TempDirGuard::new("meta_inproc_crash_timeout");
        let corpus_dir = root.path().join("corpus");
        let solutions_dir = root.path().join("solutions");
        let mut shmem_provider = StdShMemProvider::new().expect("shmem provider");
        let shmem = shmem_provider
            .new_shmem(FORK_SHMEM_BYTES)
            .expect("alloc shmem");
        let mut restorer = StateRestorer::<StdShMem, StdShMemProvider>::new(shmem);

        // Child 1: trigger a real in-process crash (SIGABRT) with offloaded + dirty corpus entries
        // and offloaded OnDiskCorpus solutions.
        shmem_provider.pre_fork().expect("pre_fork crash");
        // SAFETY: `harness = false` process with `pre_fork`/`post_fork`; child exits via SIGKILL or `_exit`.
        match unsafe { fork() }.expect("fork crash") {
            ForkResult::Child => run_in_forked_child(|| {
                shmem_provider.post_fork(true).expect("post_fork crash");
                let mut corpus = CachedOnDiskCorpus::<BytesInput>::with_meta_format(
                    &corpus_dir,
                    2,
                    Some(OnDiskMetadataFormat::Postcard),
                )
                .unwrap()
                .with_metadata_cache_max_len(Some(NonZeroUsize::MIN))
                .unwrap();
                let id0 = corpus
                    .add(make_testcase(1, 10, make_indexes(0, 16)))
                    .unwrap();
                let id1 = corpus
                    .add(make_testcase(2, 20, make_indexes(1, 16)))
                    .unwrap();
                assert!(
                    corpus
                        .inner()
                        .get(id0)
                        .unwrap()
                        .borrow()
                        .is_metadata_offloaded()
                );
                // Leave `id1` dirty in RAM before the crash.
                corpus
                    .testcase_mut(id1)
                    .unwrap()
                    .metadata_mut::<SchedulerTestcaseMetadata>()
                    .unwrap()
                    .set_depth(222);

                let solutions = OnDiskCorpus::<BytesInput>::with_meta_format(
                    &solutions_dir,
                    OnDiskMetadataFormat::Postcard,
                )
                .and_then(|c| c.with_metadata_cache_max_len(Some(NonZeroUsize::MIN)))
                .unwrap();
                let mut state = StdState::new(
                    StdRand::with_seed(TEST_SEED),
                    corpus,
                    solutions,
                    &mut (),
                    &mut (),
                )
                .unwrap();
                let mut mgr = SimpleRestartingEventManager::new(
                    SimpleEventManager::new(NopMonitor::new()),
                    restorer,
                    ShouldSaveState::OnRestart,
                );
                let mut fuzzer = StdFuzzer::new(QueueScheduler::new(), (), CrashFeedback::new());
                let mut harness = |_input: &BytesInput| -> ExitKind { std::process::abort() };
                let mut executor = InProcessExecutor::builder()
                    .harness(&mut harness)
                    .observers(tuple_list!())
                    .fuzzer(&mut fuzzer)
                    .state(&mut state)
                    .event_mgr(&mut mgr)
                    .timeout(Duration::from_secs(2))
                    .build()
                    .unwrap();
                let res = executor.run_target(
                    &mut fuzzer,
                    &mut state,
                    &mut mgr,
                    &BytesInput::from(vec![0xAA]),
                );
                panic!("expected crash handler to exit child, but run_target returned {res:?}");
            }),
            ForkResult::Parent(child) => {
                shmem_provider.post_fork(false).expect("post_fork crash");
                let status = wait_child(child.pid);
                assert!(libc::WIFEXITED(status), "crash child status={status}");
                assert_eq!(libc::WEXITSTATUS(status), 128 + libc::SIGABRT);
            }
        }

        // Child 2: restore post-crash state, verify dirty + offloaded metadata and solution, then
        // trigger a real in-process timeout (SIGALRM).
        shmem_provider.pre_fork().expect("pre_fork timeout");
        // SAFETY: `harness = false` process with `pre_fork`/`post_fork`; child exits via SIGALRM or `_exit`.
        match unsafe { fork() }.expect("fork timeout") {
            ForkResult::Child => run_in_forked_child(|| {
                shmem_provider.post_fork(true).expect("post_fork timeout");
                let mut state = restorer
                    .restore::<RestoredTuple>()
                    .expect("restore post-crash")
                    .expect("some post-crash envelope")
                    .0
                    .expect("some post-crash state");
                assert_eq!(state.solutions().count(), 1);
                let id0 = state.corpus().nth(0);
                let id1 = state.corpus().nth(1);
                assert_eq!(
                    state
                        .corpus()
                        .testcase(id1)
                        .unwrap()
                        .metadata::<SchedulerTestcaseMetadata>()
                        .unwrap()
                        .depth(),
                    222
                );
                assert_eq!(
                    state
                        .corpus()
                        .testcase(id0)
                        .unwrap()
                        .metadata::<SchedulerTestcaseMetadata>()
                        .unwrap()
                        .depth(),
                    10
                );
                // Mutate `id0` before timing out to verify dirty preservation across timeouts too.
                state
                    .corpus()
                    .testcase_mut(id0)
                    .unwrap()
                    .metadata_mut::<SchedulerTestcaseMetadata>()
                    .unwrap()
                    .set_depth(111);

                restorer.reset();
                let mut mgr = SimpleRestartingEventManager::new(
                    SimpleEventManager::new(NopMonitor::new()),
                    restorer,
                    ShouldSaveState::OnRestart,
                );
                let mut fuzzer = StdFuzzer::new(QueueScheduler::new(), (), TimeoutFeedback::new());
                let mut harness = |_input: &BytesInput| -> ExitKind {
                    loop {
                        core::hint::spin_loop();
                    }
                };
                let mut executor = InProcessExecutor::builder()
                    .harness(&mut harness)
                    .observers(tuple_list!())
                    .fuzzer(&mut fuzzer)
                    .state(&mut state)
                    .event_mgr(&mut mgr)
                    .timeout(Duration::from_millis(100))
                    .build()
                    .unwrap();
                let res = executor.run_target(
                    &mut fuzzer,
                    &mut state,
                    &mut mgr,
                    &BytesInput::from(vec![0xBB]),
                );
                panic!("expected timeout handler to exit child, but run_target returned {res:?}");
            }),
            ForkResult::Parent(child) => {
                shmem_provider.post_fork(false).expect("post_fork timeout");
                let status = wait_child(child.pid);
                assert!(libc::WIFEXITED(status), "timeout child status={status}");
                assert_eq!(libc::WEXITSTATUS(status), 55);
            }
        }

        // Verify post-timeout restored state preserved both solutions and both dirty mutations.
        let state = restorer
            .restore::<RestoredTuple>()
            .expect("restore post-timeout")
            .expect("some post-timeout envelope")
            .0
            .expect("some post-timeout state");
        assert_eq!(state.solutions().count(), 2);
        let id0 = state.corpus().nth(0);
        let id1 = state.corpus().nth(1);
        assert_eq!(
            state
                .corpus()
                .testcase(id0)
                .unwrap()
                .metadata::<SchedulerTestcaseMetadata>()
                .unwrap()
                .depth(),
            111
        );
        assert_eq!(
            state
                .corpus()
                .testcase(id1)
                .unwrap()
                .metadata::<SchedulerTestcaseMetadata>()
                .unwrap()
                .depth(),
            222
        );
        restorer.reset();
    }

    pub fn run() {
        ensure_test_metadata_registered();
        match env::var(ROLE_ENV).as_deref() {
            Ok(ROLE_REEXEC) => {
                run_reexec_child();
                return;
            }
            Ok(other) => panic!("unexpected {ROLE_ENV}={other}"),
            Err(env::VarError::NotPresent) => {}
            Err(err) => panic!("failed to read {ROLE_ENV}: {err}"),
        }

        let root = TempDirGuard::new("meta_multigen");
        let cwd1 = root.path().join("cwd1");
        let cwd2 = root.path().join("cwd2");
        let cwd3 = root.path().join("cwd3");
        for dir in [&cwd1, &cwd2, &cwd3] {
            fs::create_dir_all(dir).expect("create cwd");
        }
        // Isolate any CWD-relative shmem server socket (e.g. macOS `ServedShMemProvider`) inside
        // the guarded temp directory.
        env::set_current_dir(root.path()).expect("supervisor chdir");

        let mut shmem_provider = StdShMemProvider::new().expect("shmem provider");
        let shmem = shmem_provider
            .new_shmem(FORK_SHMEM_BYTES)
            .expect("alloc shmem");
        let mut restorer = StateRestorer::<StdShMem, StdShMemProvider>::new(shmem);
        // SAFETY: `harness = false` binary; called before forking/spawning children.
        unsafe {
            restorer.write_to_env(RESTORER_ENV).expect("write_to_env");
        }

        shmem_provider.pre_fork().expect("pre_fork child1");
        // SAFETY: `harness = false` process with `pre_fork`/`post_fork`; child exits via SIGKILL or `_exit`.
        let child1_pid = match unsafe { fork() }.expect("fork child1") {
            ForkResult::Child => run_in_forked_child(|| {
                shmem_provider.post_fork(true).expect("post_fork child1");
                child1_body(&cwd1, &mut restorer);
            }),
            ForkResult::Parent(child) => {
                shmem_provider.post_fork(false).expect("post_fork parent1");
                let status = wait_child(child.pid);
                assert!(libc::WIFSIGNALED(status), "child1 status={status}");
                assert_eq!(libc::WTERMSIG(status), libc::SIGKILL);
                u32::try_from(child.pid).expect("positive pid")
            }
        };

        shmem_provider.pre_fork().expect("pre_fork child2");
        // SAFETY: `harness = false` process with `pre_fork`/`post_fork`; child exits via `_exit`.
        match unsafe { fork() }.expect("fork child2") {
            ForkResult::Child => run_in_forked_child(|| {
                shmem_provider.post_fork(true).expect("post_fork child2");
                child2_body(&cwd2, child1_pid, &mut restorer);
            }),
            ForkResult::Parent(child) => {
                shmem_provider.post_fork(false).expect("post_fork parent2");
                let status = wait_child(child.pid);
                assert!(libc::WIFEXITED(status), "child2 status={status}");
                assert_eq!(libc::WEXITSTATUS(status), 0);
            }
        }

        let exe = env::current_exe().expect("current_exe");
        let output = Command::new(exe)
            .current_dir(root.path())
            .env(ROLE_ENV, ROLE_REEXEC)
            .env(REEXEC_CWD_ENV, &cwd3)
            .output()
            .expect("spawn reexec child");
        assert!(
            output.status.success(),
            "reexec child failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        restorer.reset();
        run_inprocess_crash_and_timeout_roundtrip();
        println!("corpus_metadata_offload_fork: ok");
    }
}

fn main() {
    #[cfg(all(feature = "std", unix, not(target_os = "haiku"), not(miri)))]
    unix_restart::run();
}
