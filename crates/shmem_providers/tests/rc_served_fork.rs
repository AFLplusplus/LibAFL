//! Fork synchronization test for cloned `RcShMemProvider<ServedShMemProvider<_>>`.
//!
//! Kept in a dedicated single-test binary so `libc::fork()` never runs concurrently with other
//! unit tests (such as fd-leak pipe checks) in the same process.

#[cfg(all(feature = "std", any(target_os = "linux", target_vendor = "apple")))]
#[test]
#[cfg_attr(miri, ignore)]
fn rc_served_shmem_cloned_pre_post_fork() -> Result<(), shmem_providers::Error> {
    use shmem_providers::{RcShMemProvider, ServedShMemProvider, ShMemProvider};
    #[cfg(target_vendor = "apple")]
    type InnerProvider = shmem_providers::MmapShMemProvider;
    #[cfg(target_os = "linux")]
    type InnerProvider = shmem_providers::unix_shmem::memfd::MemfdShMemProvider;

    // # Safety
    // `_SC_PAGESIZE` is a standard read-only `sysconf` query.
    let page_size = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) })
        .expect("sysconf(_SC_PAGESIZE) returned invalid size");

    let mut sp1 = RcShMemProvider::<ServedShMemProvider<InnerProvider>>::new()?;
    let mut sp2 = sp1.clone();
    let _map = sp1.new_shmem(page_size)?;

    // A failed `fork()` has no child to synchronize with. Completing it must neither block nor raise
    // `SIGPIPE`, and must leave the provider usable for the forks below.
    // # Safety
    // This binary runs only this single test. Rust ignores `SIGPIPE`, but C hosts may not.
    let prev = unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    assert_ne!(prev, libc::SIG_ERR);
    sp1.pre_fork()?;
    assert!(sp1.post_fork(false).is_err());

    for _ in 0..2 {
        sp1.pre_fork()?;
        sp2.pre_fork()?;
        // # Safety
        // This integration test binary runs only this single test, and the child exits immediately
        // via `_exit` without running parent test harness destructors.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            let ok = sp1.post_fork(true).is_ok()
                && sp2.post_fork(true).is_ok()
                && sp2.new_shmem(page_size).is_ok();
            // # Safety
            // Exit child immediately without running parent test harness destructors.
            unsafe {
                libc::_exit(i32::from(!ok));
            }
        }
        let r1 = sp1.post_fork(false);
        let r2 = sp2.post_fork(false);
        let mut status: libc::c_int = 0;
        // # Safety
        // `pid` is our direct child process and `status` is valid writable memory.
        let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        assert_eq!(waited, pid);
        assert!(r1.is_ok(), "sp1 post_fork failed: {r1:?}");
        assert!(r2.is_ok(), "sp2 post_fork failed: {r2:?}");
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "child exited abnormally: status={status}"
        );
    }
    Ok(())
}
