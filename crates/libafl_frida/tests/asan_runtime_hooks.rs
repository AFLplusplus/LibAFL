//! Address sanitizer runtime tests that need the real allocator hooks and the system allocator.
//! The unit tests install mimalloc as the global allocator, so the runtime's own frees never
//! reach the hooked heap functions there.
#![cfg(windows)]

use core::sync::atomic::{AtomicU8, Ordering};
use std::{
    io::{self, Write},
    path::Path,
    sync::mpsc::{self, RecvTimeoutError},
    thread,
    time::Duration,
};

use clap::Parser;
use frida_gum::{
    Gum,
    stalker::{NoneEventSink, Stalker},
};
use libafl_bolts::{cli::FuzzerOptions, tuples::tuple_list};
use libafl_frida::{
    asan::{asan_rt::AsanRuntime, errors::AsanErrors},
    helper::FridaInstrumentationHelper,
};

const PHASES: [&str; 4] = ["setting up", "pre_exec", "post_exec", "reporting an error"];

/// Index into [`PHASES`] of what the test thread is doing
static PHASE: AtomicU8 = AtomicU8::new(0);

/// The runtime maps shadow memory before a run, resets its allocations after it and looks up
/// the allocation behind a bad access, and all of these free memory while holding the
/// allocator lock. The free hooks stay enabled between runs and take that lock too, so they
/// have to let the runtime's own frees through.
#[test]
fn runtime_does_not_wait_for_its_own_allocator_lock() {
    if std::env::var("CI").is_ok() {
        println!("Skipping Frida ASAN test in CI");
        return;
    }
    let Ok(out_dir) = std::env::var("OUT_DIR") else {
        println!("OUT_DIR is not set!");
        return;
    };
    let test_harness = Path::new(&out_dir).join("test_harness.dll");
    if !test_harness.exists() {
        println!("Skipping test, {} not found", test_harness.display());
        return;
    }

    let (done, finished) = mpsc::channel();
    thread::spawn(move || {
        let gum = Gum::obtain();
        let options = FuzzerOptions::try_parse_from([
            "libafl_frida_test",
            "-A",
            "--continue-on-error",
            "-H",
            test_harness.to_str().unwrap(),
        ])
        .unwrap();
        let lib = unsafe { libloading::Library::new(&test_harness).unwrap() };
        let heap_oob_read: libloading::Symbol<
            unsafe extern "C" fn(data: *const u8, size: usize) -> i32,
        > = unsafe { lib.get(b"heap_oob_read").unwrap() };
        let mut helper = FridaInstrumentationHelper::new(
            &gum,
            &options,
            tuple_list!(AsanRuntime::new(&options)),
        );

        // Allocated after the runtime mapped shadow for the existing memory, so unpoisoning it
        // has to map new shadow.
        let input = vec![0_u8; 16 << 20];
        PHASE.store(1, Ordering::SeqCst);
        helper.pre_exec(&input).unwrap();

        // Served by the ASan allocator and still live when the run ends.
        let live = unsafe { libc::malloc(64) };
        assert!(!live.is_null());
        PHASE.store(2, Ordering::SeqCst);
        helper.post_exec(&input).unwrap();

        PHASE.store(3, Ordering::SeqCst);
        helper.pre_exec(&input).unwrap();
        let mut stalker = Stalker::new(&gum);
        stalker.follow_me::<NoneEventSink>(helper.transformer(), None);
        unsafe { heap_oob_read(input.as_ptr(), input.len()) };
        stalker.unfollow_me();
        helper.post_exec(&input).unwrap();
        let reported = !AsanErrors::get_mut_blocking().is_empty();

        helper.deinit(&gum);
        done.send(reported).unwrap();
    });

    match finished.recv_timeout(Duration::from_secs(60)) {
        Ok(reported) => assert!(reported, "the out-of-bounds read was not reported"),
        Err(RecvTimeoutError::Timeout) => {
            // Written directly: the test harness only shows captured output after the test.
            writeln!(
                io::stderr(),
                "deadlocked in {}",
                PHASES[usize::from(PHASE.load(Ordering::SeqCst))]
            )
            .unwrap();
            // The hooks are still installed and the stuck thread holds the allocator lock, so
            // a normal exit would hang on the frees it does.
            std::process::abort();
        }
        Err(RecvTimeoutError::Disconnected) => panic!("the test thread panicked"),
    }
}
