//! A `libfuzzer`-like fuzzer with `llmp`-multithreading support and restarts
//! The example harness is built for `gdiplus`.
//! NOTE: This file is 1-to-1 copy of `../../frida_libpng/fuzzer.rs`, which
//! is platform independent. Hence, this file contains code for other platforms
//! but it's only meaningful for Windows because of the `gdiplus` target. If you
//! going to make it compilable only for Windows, don't forget to modify the
//! `scripts/test_fuzzer.sh` to opt-out this fuzzer from that test.

use mimalloc::MiMalloc;
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

use std::{cell::RefCell, path::PathBuf, rc::Rc};

use frida_gum::Gum;
use libafl::{
    corpus::{CachedOnDiskCorpus, Corpus, OnDiskCorpus},
    events::{
        launcher::Launcher, llmp::LlmpRestartingEventManager, ClientDescription, EventConfig,
    },
    executors::{inprocess::InProcessExecutor, ExitKind, ShadowExecutor},
    feedback_and_fast, feedback_or, feedback_or_fast,
    feedbacks::{ConstFeedback, CrashFeedback, MaxMapFeedback, TimeFeedback, TimeoutFeedback},
    fuzzer::{Fuzzer, StdFuzzer},
    inputs::{BytesInput, HasTargetBytes},
    monitors::MultiMonitor,
    mutators::{
        havoc_mutations::havoc_mutations,
        scheduled::{tokens_mutations, HavocScheduledMutator},
        token_mutations::{I2SRandReplace, Tokens},
    },
    observers::{CanTrack, HitcountsMapObserver, StdMapObserver, TimeObserver},
    schedulers::{IndexesLenTimeMinimizerScheduler, QueueScheduler},
    stages::{ShadowTracingStage, StdMutationalStage},
    state::{HasCorpus, StdState},
    Error, HasMetadata,
};
use libafl_bolts::{
    cli::{parse_args, FuzzerOptions},
    rands::StdRand,
    shmem::{ShMemProvider, StdShMemProvider},
    tuples::{tuple_list, Merge},
};
use libafl_frida::{
    asan::{
        asan_rt::AsanRuntime,
        errors::{AsanErrorsFeedback, AsanErrorsObserver},
    },
    cmplog_rt::CmpLogRuntime,
    coverage_rt::{CoverageRuntime, MAP_SIZE},
    executor::FridaInProcessExecutor,
    frida_helper_shutdown_observer::FridaHelperObserver,
    helper::FridaInstrumentationHelper,
};
use libafl_targets::cmplog::CmpLogObserver;

/// The main fn, usually parsing parameters, and starting the fuzzer
pub fn main() {
    env_logger::init();
    color_backtrace::install();

    let options = parse_args();

    unsafe {
        match fuzz(&options) {
            Ok(()) | Err(Error::ShuttingDown) => println!("\nFinished fuzzing. Good bye."),
            Err(e) => panic!("Error during fuzzing: {e:?}"),
        }
    }
}

/// The actual fuzzer
#[expect(clippy::too_many_lines)]
unsafe fn fuzz(options: &FuzzerOptions) -> Result<(), Error> {
    // 'While the stats are state, they are usually used in the broker - which is likely never restarted
    let monitor = MultiMonitor::new(|s| println!("{s}"));

    let shmem_provider = StdShMemProvider::new()?;

    let mut run_client = |state: Option<_>,
                          mgr: LlmpRestartingEventManager<_, _, _, _, _>,
                          client_description: ClientDescription| {
        // The restarting state will spawn the same process again as child, then restarted it each time it crashes.

        // println!("{:?}", mgr.mgr_id());

        let lib = libloading::Library::new(options.clone().harness.unwrap()).unwrap();
        let target_func: libloading::Symbol<
            unsafe extern "C" fn(data: *const u8, size: usize) -> i32,
        > = lib.get(options.harness_function.as_bytes()).unwrap();

        let mut frida_harness = |input: &BytesInput| {
            let target = input.target_bytes();
            let buf = &target;
            (target_func)(buf.as_ptr(), buf.len());
            ExitKind::Ok
        };

        if options.asan && options.asan_cores.contains(client_description.core_id()) {
            (|state: Option<_>,
              mut mgr: LlmpRestartingEventManager<_, _, _, _, _>,
              _client_description| {
                let gum = Gum::obtain();

                let coverage = CoverageRuntime::new();
                let asan = AsanRuntime::new(options);

                let frida_helper = Rc::new(RefCell::new(FridaInstrumentationHelper::new(
                    &gum,
                    options,
                    tuple_list!(coverage, asan),
                )));
                //
                // Create an observation channel using the coverage map
                let edges_observer = HitcountsMapObserver::new(StdMapObserver::from_mut_ptr(
                    "edges",
                    frida_helper.borrow_mut().map_mut_ptr().unwrap(),
                    MAP_SIZE,
                ))
                .track_indices();

                // Create an observation channel to keep track of the execution time
                let time_observer = TimeObserver::new("time");

                let asan_observer = AsanErrorsObserver::from_static_asan_errors();

                let frida_helper_observer = FridaHelperObserver::new(Rc::clone(&frida_helper));

                // Feedback to rate the interestingness of an input
                // This one is composed by two Feedbacks in OR
                let mut feedback = feedback_or!(
                    // New maximization map feedback linked to the edges observer and the feedback state
                    MaxMapFeedback::new(&edges_observer),
                    // Time feedback, this one does not need a feedback state
                    TimeFeedback::new(&time_observer)
                );

                // Feedbacks to recognize an input as solution
                let mut objective = feedback_or_fast!(
                    CrashFeedback::new(),
                    // TimeoutFeedback::new(),
                    // true enables the AsanErrorFeedback
                    feedback_and_fast!(
                        ConstFeedback::from(true),
                        AsanErrorsFeedback::new(&asan_observer)
                    )
                );

                // If not restarting, create a State from scratch
                let mut state = state.unwrap_or_else(|| {
                    StdState::new(
                        // RNG
                        StdRand::new(),
                        // Corpus that will be evolved, we keep it in memory for performance
                        CachedOnDiskCorpus::new(PathBuf::from("./corpus_discovered"), 64).unwrap(),
                        // Corpus in which we store solutions (crashes in this example),
                        // on disk so the user can get them after stopping the fuzzer
                        OnDiskCorpus::new(&options.output).unwrap(),
                        &mut feedback,
                        &mut objective,
                    )
                    .unwrap()
                });

                println!("We're a client, let's fuzz :)");

                // Create a PNG dictionary if not existing
                if state.metadata_map().get::<Tokens>().is_none() {
                    state.add_metadata(Tokens::from([
                        vec![137, 80, 78, 71, 13, 10, 26, 10], // PNG header
                        b"IHDR".to_vec(),
                        b"IDAT".to_vec(),
                        b"PLTE".to_vec(),
                        b"IEND".to_vec(),
                    ]));
                }

                // Setup a basic mutator with a mutational stage
                let mutator =
                    HavocScheduledMutator::new(havoc_mutations().merge(tokens_mutations()));

                // A minimization+queue policy to get testcasess from the corpus
                let scheduler =
                    IndexesLenTimeMinimizerScheduler::new(&edges_observer, QueueScheduler::new());

                // A fuzzer with feedbacks and a corpus scheduler
                let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);

                let observers = tuple_list!(
                    frida_helper_observer,
                    edges_observer,
                    time_observer,
                    asan_observer,
                );

                // Create the executor for an in-process function with just one observer for edge coverage
                let mut executor = FridaInProcessExecutor::new(
                    &gum,
                    InProcessExecutor::builder()
                        .timeout(options.timeout)
                        .harness(&mut frida_harness)
                        .observers(observers)
                        .fuzzer(&mut fuzzer)
                        .state(&mut state)
                        .event_mgr(&mut mgr)
                        .build()?,
                    Rc::clone(&frida_helper),
                );

                // In case the corpus is empty (on first run), reset
                if state.must_load_initial_inputs() {
                    state
                        .load_initial_inputs(&mut fuzzer, &mut executor, &mut mgr, &options.input)
                        .unwrap_or_else(|err| {
                            panic!(
                                "Failed to load initial corpus at {:?}: {err}",
                                options.input
                            )
                        });
                    println!("We imported {} inputs from disk.", state.corpus().count());
                }

                let mut stages = tuple_list!(StdMutationalStage::new(mutator));

                fuzzer.fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)?;

                Ok(())
            })(state, mgr, client_description)
        } else if options.cmplog && options.cmplog_cores.contains(client_description.core_id()) {
            (|state: Option<_>,
              mut mgr: LlmpRestartingEventManager<_, _, _, _, _>,
              _client_description| {
                let gum = Gum::obtain();

                let coverage = CoverageRuntime::new();
                let cmplog = CmpLogRuntime::new();
                let frida_helper = Rc::new(RefCell::new(FridaInstrumentationHelper::new(
                    &gum,
                    options,
                    tuple_list!(coverage, cmplog),
                )));

                // Create an observation channel using the coverage map
                let edges_observer = HitcountsMapObserver::new(StdMapObserver::from_mut_ptr(
                    "edges",
                    frida_helper.borrow_mut().map_mut_ptr().unwrap(),
                    MAP_SIZE,
                ))
                .track_indices();

                // Create an observation channel to keep track of the execution time
                let time_observer = TimeObserver::new("time");
                let asan_observer = AsanErrorsObserver::from_static_asan_errors();
                let frida_helper_observer = FridaHelperObserver::new(Rc::clone(&frida_helper));

                // Feedback to rate the interestingness of an input
                // This one is composed by two Feedbacks in OR
                let mut feedback = feedback_or!(
                    // New maximization map feedback linked to the edges observer and the feedback state
                    MaxMapFeedback::new(&edges_observer),
                    // Time feedback, this one does not need a feedback state
                    TimeFeedback::new(&time_observer)
                );

                let mut objective = feedback_or_fast!(
                    CrashFeedback::new(),
                    TimeoutFeedback::new(),
                    feedback_and_fast!(
                        ConstFeedback::from(false),
                        AsanErrorsFeedback::new(&asan_observer)
                    )
                );

                // If not restarting, create a State from scratch
                let mut state = state.unwrap_or_else(|| {
                    StdState::new(
                        // RNG
                        StdRand::new(),
                        // Corpus that will be evolved, we keep it in memory for performance
                        CachedOnDiskCorpus::no_meta(PathBuf::from("./corpus_discovered"), 64)
                            .unwrap(),
                        // Corpus in which we store solutions (crashes in this example),
                        // on disk so the user can get them after stopping the fuzzer
                        OnDiskCorpus::new(&options.output).unwrap(),
                        &mut feedback,
                        &mut objective,
                    )
                    .unwrap()
                });

                println!("We're a client, let's fuzz :)");

                // Create a PNG dictionary if not existing
                if state.metadata_map().get::<Tokens>().is_none() {
                    state.add_metadata(Tokens::from([
                        vec![137, 80, 78, 71, 13, 10, 26, 10], // PNG header
                        b"IHDR".to_vec(),
                        b"IDAT".to_vec(),
                        b"PLTE".to_vec(),
                        b"IEND".to_vec(),
                    ]));
                }

                // Setup a basic mutator with a mutational stage
                let mutator =
                    HavocScheduledMutator::new(havoc_mutations().merge(tokens_mutations()));

                // A minimization+queue policy to get testcasess from the corpus
                let scheduler =
                    IndexesLenTimeMinimizerScheduler::new(&edges_observer, QueueScheduler::new());

                // A fuzzer with feedbacks and a corpus scheduler
                let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);

                let observers = tuple_list!(
                    frida_helper_observer,
                    edges_observer,
                    time_observer,
                    asan_observer
                );

                // Create the executor for an in-process function with just one observer for edge coverage
                let mut executor = FridaInProcessExecutor::new(
                    &gum,
                    InProcessExecutor::new(
                        &mut frida_harness,
                        observers,
                        &mut fuzzer,
                        &mut state,
                        &mut mgr,
                    )?,
                    Rc::clone(&frida_helper),
                );

                // In case the corpus is empty (on first run), reset
                if state.must_load_initial_inputs() {
                    state
                        .load_initial_inputs(&mut fuzzer, &mut executor, &mut mgr, &options.input)
                        .unwrap_or_else(|err| {
                            panic!(
                                "Failed to load initial corpus at {:?}: {err}",
                                options.input
                            )
                        });
                    println!("We imported {} inputs from disk.", state.corpus().count());
                }

                println!("Cmplog observer is enabled");
                // Create an observation channel using cmplog map
                // # Safety
                // `libafl_cmplog_map_ptr` points to the `'static` `libafl_cmplog_map` initialized
                // by `libafl_targets`, and this is the sole `CmpLogObserver` in this client.
                let cmplog_observer = unsafe { CmpLogObserver::new("cmplog", true) };

                let mut executor = ShadowExecutor::new(executor, tuple_list!(cmplog_observer));

                let tracing = ShadowTracingStage::new();

                // Setup a randomic Input2State stage
                let i2s = StdMutationalStage::new(HavocScheduledMutator::new(tuple_list!(
                    I2SRandReplace::new()
                )));

                // Setup a basic mutator
                let mutational = StdMutationalStage::new(mutator);

                // The order of the stages matter!
                let mut stages = tuple_list!(tracing, i2s, mutational);

                fuzzer.fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)?;

                Ok(())
            })(state, mgr, client_description)
        } else {
            (|state: Option<_>,
              mut mgr: LlmpRestartingEventManager<_, _, _, _, _>,
              _client_description| {
                let gum = Gum::obtain();

                let coverage = CoverageRuntime::new();

                let frida_helper = Rc::new(RefCell::new(FridaInstrumentationHelper::new(
                    &gum,
                    options,
                    tuple_list!(coverage),
                )));

                // Create an observation channel using the coverage map
                let edges_observer = HitcountsMapObserver::new(StdMapObserver::from_mut_ptr(
                    "edges",
                    frida_helper.borrow_mut().map_mut_ptr().unwrap(),
                    MAP_SIZE,
                ))
                .track_indices();

                // Create an observation channel to keep track of the execution time
                let time_observer = TimeObserver::new("time");

                let asan_observer = AsanErrorsObserver::from_static_asan_errors();

                let frida_helper_observer = FridaHelperObserver::new(Rc::clone(&frida_helper));

                // Feedback to rate the interestingness of an input
                // This one is composed by two Feedbacks in OR
                let mut feedback = feedback_or!(
                    // New maximization map feedback linked to the edges observer and the feedback state
                    MaxMapFeedback::new(&edges_observer),
                    // Time feedback, this one does not need a feedback state
                    TimeFeedback::new(&time_observer)
                );

                let mut objective = feedback_or_fast!(
                    CrashFeedback::new(),
                    TimeoutFeedback::new(),
                    feedback_and_fast!(
                        ConstFeedback::from(false),
                        AsanErrorsFeedback::new(&asan_observer)
                    )
                );

                // If not restarting, create a State from scratch
                let mut state = state.unwrap_or_else(|| {
                    StdState::new(
                        // RNG
                        StdRand::new(),
                        // Corpus that will be evolved, we keep it in memory for performance
                        CachedOnDiskCorpus::no_meta(PathBuf::from("./corpus_discovered"), 64)
                            .unwrap(),
                        // Corpus in which we store solutions (crashes in this example),
                        // on disk so the user can get them after stopping the fuzzer
                        OnDiskCorpus::new(&options.output).unwrap(),
                        &mut feedback,
                        &mut objective,
                    )
                    .unwrap()
                });

                println!("We're a client, let's fuzz :)");

                // Create a PNG dictionary if not existing
                if state.metadata_map().get::<Tokens>().is_none() {
                    state.add_metadata(Tokens::from([
                        vec![137, 80, 78, 71, 13, 10, 26, 10], // PNG header
                        b"IHDR".to_vec(),
                        b"IDAT".to_vec(),
                        b"PLTE".to_vec(),
                        b"IEND".to_vec(),
                    ]));
                }

                // Setup a basic mutator with a mutational stage
                let mutator =
                    HavocScheduledMutator::new(havoc_mutations().merge(tokens_mutations()));

                // A minimization+queue policy to get testcasess from the corpus
                let scheduler =
                    IndexesLenTimeMinimizerScheduler::new(&edges_observer, QueueScheduler::new());

                // A fuzzer with feedbacks and a corpus scheduler
                let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);

                let observers = tuple_list!(
                    frida_helper_observer,
                    edges_observer,
                    time_observer,
                    asan_observer
                );

                // Create the executor for an in-process function with just one observer for edge coverage
                let mut executor = FridaInProcessExecutor::new(
                    &gum,
                    InProcessExecutor::builder()
                        .timeout(options.timeout)
                        .harness(&mut frida_harness)
                        .observers(observers)
                        .fuzzer(&mut fuzzer)
                        .state(&mut state)
                        .event_mgr(&mut mgr)
                        .build()?,
                    Rc::clone(&frida_helper),
                );

                // In case the corpus is empty (on first run), reset
                if state.must_load_initial_inputs() {
                    state
                        .load_initial_inputs(&mut fuzzer, &mut executor, &mut mgr, &options.input)
                        .unwrap_or_else(|err| {
                            panic!(
                                "Failed to load initial corpus at {:?}: {err}",
                                options.input
                            )
                        });
                    println!("We imported {} inputs from disk.", state.corpus().count());
                }

                let mut stages = tuple_list!(StdMutationalStage::new(mutator));

                fuzzer
                    .fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)
                    .unwrap();

                Ok(())
            })(state, mgr, client_description)
        }
    };

    let builder = Launcher::builder()
        .configuration(EventConfig::AlwaysUnique)
        .shmem_provider(shmem_provider)
        .monitor(monitor)
        .launch_delay(100)
        .run_client(&mut run_client)
        .cores(&options.cores)
        .broker_port(options.broker_port)
        .remote_broker_addr(options.remote_broker_addr);

    #[cfg(all(unix, feature = "std"))]
    {
        builder.stdout_file(Some(&options.stdout)).build().launch()
    }

    #[cfg(not(all(unix, feature = "std")))]
    {
        return builder.build().launch();
    }
}
