use libafl_bolts::shmem::{ShMemProvider, StdShMemProvider};
use libafl_targets::{
    map_input_shared_memory, map_shared_memory, start_forkserver, MaybePersistentForkserverParent,
};

/// Initializes shared memory mappings and starts the LibAFL forkserver loop.
///
/// # Safety
/// Must be called at most once in a single-threaded target process before fuzzing begins, with any
/// `__AFL_SHM_*` environment variables and forkserver file descriptors either unset or validly
/// configured by the parent fuzzer.
#[no_mangle]
pub unsafe extern "C" fn libafl_start_forkserver() {
    let mut shm_provider = match StdShMemProvider::new() {
        Ok(shm_provider) => shm_provider,
        Err(err) => {
            eprintln!("Forkserver failed to create shared memory provider: {err}");
            std::process::exit(1);
        }
    };

    // Map shared memory region for the edge coverage map
    // # Safety
    // Upheld by the caller of `libafl_start_forkserver`: called once during single-threaded
    // startup before `EDGES_MAP_PTR` is accessed, with valid `__AFL_SHM_ID` if set.
    if let Err(err) = unsafe { map_shared_memory(&mut shm_provider) } {
        eprintln!("Forkserver failed to create edge map: {err}");
        std::process::exit(1);
    }
    // Map shared memory region for input and its len
    // # Safety
    // Upheld by the caller of `libafl_start_forkserver`: called once during single-threaded
    // startup before `INPUT_PTR`/`INPUT_LENGTH_PTR` are read, with valid `__AFL_SHM_FUZZ_ID`.
    if let Err(err) = unsafe { map_input_shared_memory(&mut shm_provider) } {
        eprintln!("Forkserver failed to create input map: {err}");
        std::process::exit(1);
    }
    // Start the forkserver
    // # Safety
    // Called once in a single-threaded process after shared memory globals are initialized, with
    // forkserver control/status file descriptors validly configured or unused.
    if let Err(err) = unsafe { start_forkserver(&mut MaybePersistentForkserverParent::new()) } {
        eprintln!("Forkserver unexpected error: {err}");
        std::process::exit(1);
    }
}
