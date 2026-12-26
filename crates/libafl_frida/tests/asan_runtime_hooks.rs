//! Address sanitizer runtime tests that need the real allocator hooks and the system allocator.
//! The unit tests install mimalloc as the global allocator, so the runtime's own frees never
//! reach the hooked heap functions there.
#![cfg(windows)]

use core::{
    ffi::c_void,
    hint::black_box,
    sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering},
    time::Duration,
};
use std::{
    io::{self, Write},
    path::Path,
    sync::mpsc::{self, RecvTimeoutError},
    thread,
};

use clap::Parser;
use frida_gum::{
    Gum, Process,
    interceptor::{Interceptor, InvocationContext, InvocationListener},
    stalker::{NoneEventSink, Stalker},
};
use libafl_bolts::{
    cli::FuzzerOptions,
    tuples::{tuple_list, tuple_list_type},
};
use libafl_frida::{
    asan::{
        asan_rt::{AsanInHookGuard, AsanRuntime},
        errors::AsanErrors,
    },
    helper::FridaInstrumentationHelper,
};

type Helper<'a> = FridaInstrumentationHelper<'a, tuple_list_type!(AsanRuntime)>;

const PHASES: [&str; 6] = [
    "setting up",
    "pre_exec",
    "post_exec",
    "reporting an error",
    "running other threads",
    "starting and ending threads",
];

/// Index into [`PHASES`] of what the test thread is doing
static PHASE: AtomicU8 = AtomicU8::new(0);

const OTHER_THREADS: usize = 4;

/// What the test thread found. It is checked once the hooks are removed, as a panic while
/// they are installed takes the process down.
struct Outcome {
    out_of_bounds_reports: usize,
    other_threads_reports: usize,
    without_tls: WithoutTls,
}

/// Allocates like the target does. The compiler knows `malloc` and `free`, and removes the
/// calls it can see through.
fn malloc(size: usize) -> *mut c_void {
    black_box(unsafe { libc::malloc(black_box(size)) })
}

/// Frees like the target does, see [`malloc`]
unsafe fn free(ptr: *mut c_void) {
    unsafe { libc::free(black_box(ptr)) }
}

/// Returns how many errors the runtime reported since the last call
fn take_reported_errors() -> usize {
    let mut errors = AsanErrors::get_mut_blocking();
    let reported = errors.len();
    errors.clear();
    reported
}

/// The runtime maps shadow memory before a run, resets its allocations after it and looks up
/// the allocation behind a bad access, and all of these free memory while holding the
/// allocator lock. The free hooks stay enabled between runs and take that lock too, so they
/// have to let the runtime's own frees through.
///
/// Returns how many errors the out-of-bounds read was reported as.
fn runtime_frees_while_holding_the_allocator_lock(
    gum: &Gum,
    helper: &mut Helper,
    heap_oob_read: unsafe extern "C" fn(data: *const u8, size: usize) -> i32,
) -> usize {
    // Allocated after the runtime mapped shadow for the existing memory, so unpoisoning it
    // has to map new shadow.
    let input = vec![0_u8; 16 << 20];
    PHASE.store(1, Ordering::SeqCst);
    helper.pre_exec(&input).unwrap();

    // Served by the ASan allocator and still live when the run ends.
    let _live = malloc(64);
    PHASE.store(2, Ordering::SeqCst);
    helper.post_exec(&input).unwrap();

    PHASE.store(3, Ordering::SeqCst);
    helper.pre_exec(&input).unwrap();
    let mut stalker = Stalker::new(gum);
    stalker.follow_me::<NoneEventSink>(helper.transformer(), None);
    unsafe { heap_oob_read(input.as_ptr(), input.len()) };
    stalker.unfollow_me();
    helper.post_exec(&input).unwrap();

    take_reported_errors()
}

/// The runtime only lets the frees of its own thread through: while it holds the guard and
/// maps shadow memory, other threads still get their memory from the `ASan` allocator, wait
/// for the allocator lock like any other caller, and have their frees checked.
///
/// Returns how many errors the double frees, one for each thread, were reported as.
fn other_threads_keep_going_through_the_hooks(helper: &mut Helper) -> usize {
    static READY: AtomicUsize = AtomicUsize::new(0);
    static GO: AtomicBool = AtomicBool::new(false);

    PHASE.store(4, Ordering::SeqCst);
    // Allocated while the hooks are disabled, like the threads, so that this thread has
    // nothing to allocate while the others run.
    let inputs: Vec<Vec<u8>> = (0..4).map(|_| vec![0_u8; 4 << 20]).collect();
    let threads: Vec<_> = (0..OTHER_THREADS)
        .map(|_| {
            thread::spawn(|| {
                READY.fetch_add(1, Ordering::SeqCst);
                while !GO.load(Ordering::SeqCst) {
                    thread::yield_now();
                }
                unsafe {
                    for _ in 0..64 {
                        let ptr = malloc(64);
                        ptr.cast::<u8>().write_bytes(0x41, 64);
                        free(ptr);
                    }
                    // Only the ASan allocator reports this one, so it shows that the hooks
                    // served this thread. The real allocator would corrupt its heap instead.
                    let ptr = malloc(64);
                    free(ptr);
                    free(ptr);
                }
            })
        })
        .collect();
    while READY.load(Ordering::SeqCst) < OTHER_THREADS {
        thread::yield_now();
    }

    helper.pre_exec(&inputs[0]).unwrap();
    {
        let _in_runtime = AsanInHookGuard::new();
        GO.store(true, Ordering::SeqCst);
        while !threads.iter().all(thread::JoinHandle::is_finished) {
            for input in &inputs {
                helper.pre_exec(input).unwrap();
            }
        }
    }
    helper.post_exec(&inputs[0]).unwrap();

    for thread in threads {
        thread.join().unwrap();
    }
    take_reported_errors()
}

/// Counts the calls of a hooked function that come from a thread without TLS
struct CallsWithoutTls(&'static AtomicUsize);

impl InvocationListener for CallsWithoutTls {
    fn on_enter(&mut self, _context: InvocationContext) {
        if !libafl_bolts::has_tls() {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn on_leave(&mut self, _context: InvocationContext) {}
}

/// What [`threads_start_and_exit`] found
struct WithoutTls {
    allocations: usize,
    frees: usize,
    reports: usize,
}

/// While Windows starts and ends threads, it calls the hooked heap functions on threads that
/// have no TLS. The hooks must not access `ASAN_IN_HOOK` there, and the free hooks, which check
/// these calls too, have to get the allocator lock that the runtime holds while it maps
/// shadow memory.
fn threads_start_and_exit(gum: &Gum, helper: &mut Helper) -> WithoutTls {
    static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
    static FREES: AtomicUsize = AtomicUsize::new(0);
    static GO: AtomicBool = AtomicBool::new(false);

    PHASE.store(5, Ordering::SeqCst);
    let inputs: Vec<Vec<u8>> = (0..4).map(|_| vec![0_u8; 4 << 20]).collect();
    // These only count: it is the hooks of the runtime that have to cope with the calls.
    let ntdll = Process::obtain(gum).find_module_by_name("ntdll").unwrap();
    let mut interceptor = Interceptor::obtain(gum);
    let mut allocations = CallsWithoutTls(&ALLOCATIONS);
    let mut frees = CallsWithoutTls(&FREES);
    let listeners = [
        interceptor
            .attach(
                ntdll.find_export_by_name("RtlAllocateHeap").unwrap(),
                &mut allocations,
            )
            .unwrap(),
        interceptor
            .attach(
                ntdll.find_export_by_name("RtlFreeHeap").unwrap(),
                &mut frees,
            )
            .unwrap(),
    ];
    let starter = thread::spawn(|| {
        while !GO.load(Ordering::SeqCst) {
            thread::yield_now();
        }
        for _ in 0..32 {
            thread::spawn(|| unsafe { free(malloc(64)) })
                .join()
                .unwrap();
        }
    });

    helper.pre_exec(&inputs[0]).unwrap();
    GO.store(true, Ordering::SeqCst);
    while !starter.is_finished() {
        for input in &inputs {
            helper.pre_exec(input).unwrap();
        }
    }
    helper.post_exec(&inputs[0]).unwrap();

    starter.join().unwrap();
    for listener in listeners {
        interceptor.detach(listener);
    }
    WithoutTls {
        allocations: ALLOCATIONS.load(Ordering::SeqCst),
        frees: FREES.load(Ordering::SeqCst),
        reports: take_reported_errors(),
    }
}

#[test]
fn runtime_does_not_wait_for_its_own_allocator_lock() {
    let test_harness = Path::new(env!("OUT_DIR")).join("test_harness.dll");
    assert!(
        test_harness.exists(),
        "{} not found",
        test_harness.display()
    );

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

        let outcome = Outcome {
            out_of_bounds_reports: runtime_frees_while_holding_the_allocator_lock(
                &gum,
                &mut helper,
                *heap_oob_read,
            ),
            other_threads_reports: other_threads_keep_going_through_the_hooks(&mut helper),
            without_tls: threads_start_and_exit(&gum, &mut helper),
        };

        helper.deinit(&gum);
        done.send(outcome).unwrap();
    });

    let outcome = match finished.recv_timeout(Duration::from_secs(120)) {
        Ok(outcome) => outcome,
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
    };

    assert_eq!(
        outcome.out_of_bounds_reports, 1,
        "the out-of-bounds read was not reported"
    );
    assert_eq!(
        outcome.other_threads_reports, OTHER_THREADS,
        "the hooks did not check the frees of the other threads"
    );
    let without_tls = outcome.without_tls;
    assert!(
        without_tls.allocations + without_tls.frees > 0,
        "no thread called the hooks without TLS"
    );
    assert_eq!(
        without_tls.reports, 0,
        "errors were reported while threads started and ended"
    );
}
