//! Lifecycle, ownership, and provenance tests for `shmem_providers`.

#[cfg(feature = "alloc")]
#[test]
fn nop_shmem_as_mut_ptr_of_and_metadata_preserve_provenance() {
    use core::ops::{Deref, DerefMut};

    use shmem_providers::{NopShMemProvider, ShMem, ShMemId, ShMemProvider};

    #[derive(Debug)]
    struct DefaultMethodsShMem(Vec<u64>);

    impl Deref for DefaultMethodsShMem {
        type Target = [u8];

        fn deref(&self) -> &[u8] {
            // # Safety
            // `self.0` holds initialized `u64` elements.
            unsafe {
                core::slice::from_raw_parts(self.0.as_ptr().cast(), self.0.len() * size_of::<u64>())
            }
        }
    }

    impl DerefMut for DefaultMethodsShMem {
        fn deref_mut(&mut self) -> &mut [u8] {
            // # Safety
            // `self.0` holds initialized `u64` elements.
            unsafe {
                core::slice::from_raw_parts_mut(
                    self.0.as_mut_ptr().cast(),
                    self.0.len() * size_of::<u64>(),
                )
            }
        }
    }

    // # Safety
    // `Vec<u64>` is 8-byte aligned and `id()` does not dereference the buffer.
    unsafe impl ShMem for DefaultMethodsShMem {
        fn id(&self) -> ShMemId {
            ShMemId::default()
        }
    }

    #[derive(Debug)]
    struct NoDerefShMem {
        buf: Vec<u64>,
        size: usize,
    }

    impl Deref for NoDerefShMem {
        type Target = [u8];

        fn deref(&self) -> &[u8] {
            panic!("ShMem metadata/raw-pointer methods must not call Deref::deref");
        }
    }

    impl DerefMut for NoDerefShMem {
        fn deref_mut(&mut self) -> &mut [u8] {
            panic!("ShMem::as_mut_ptr_of must not call DerefMut::deref_mut");
        }
    }

    // # Safety
    // `Vec<u64>` is 8-byte aligned; `id`, `map_size`, and `as_raw_mut_ptr` never deref.
    unsafe impl ShMem for NoDerefShMem {
        fn id(&self) -> ShMemId {
            ShMemId::default()
        }

        fn map_size(&self) -> usize {
            self.size
        }

        fn as_raw_ptr(&self) -> *const u8 {
            self.buf.as_ptr().cast()
        }

        fn as_raw_mut_ptr(&mut self) -> *mut u8 {
            self.buf.as_mut_ptr().cast()
        }
    }

    let mut no_deref = NoDerefShMem {
        buf: vec![0_u64; 2],
        size: size_of::<u64>() * 2,
    };
    let nd_ptr = no_deref.as_mut_ptr_of::<u64>().unwrap();
    assert_eq!(no_deref.description().size, size_of::<u64>() * 2);
    assert_eq!(no_deref.map_size(), size_of::<u64>() * 2);
    assert!(no_deref.as_mut_ptr_of::<[u64; 4]>().is_none());
    assert!(no_deref.as_ptr_of::<[u64; 4]>().is_none());
    // # Safety
    // `nd_ptr` is aligned and valid for `u64`.
    unsafe {
        nd_ptr.write(0xCAFE_BABE_0000_0001);
        assert_eq!(nd_ptr.read(), 0xCAFE_BABE_0000_0001);
    }
    let nd_const_ptr = no_deref.as_ptr_of::<u64>().unwrap();
    // # Safety
    // `nd_const_ptr` is aligned and valid for `u64` and was obtained without `Deref::deref`.
    unsafe {
        assert_eq!(nd_const_ptr.read(), 0xCAFE_BABE_0000_0001);
    }

    let mut provider = NopShMemProvider::new().unwrap();
    let mut shmem = provider.new_shmem(size_of::<u64>() * 2).unwrap();

    // `as_mut_ptr_of` must check `map_size()` before deriving the mutable pointer so
    // no shared `&[u8]` reborrow invalidates it under Stacked Borrows / Miri.
    let ptr = shmem.as_mut_ptr_of::<u64>().unwrap();
    let desc = shmem.description();
    assert_eq!(desc.size, size_of::<u64>() * 2);
    assert_eq!(shmem.map_size(), size_of::<u64>() * 2);
    let cloned = provider.clone_ref(&shmem).unwrap();
    assert_eq!(cloned.map_size(), desc.size);

    // # Safety
    // `ptr` is aligned and valid for `u64`, and none of the metadata calls above
    // dereferenced `shmem` into a shared slice.
    unsafe {
        ptr.write(0xDEAD_BEEF_CAFE_BABE);
        assert_eq!(ptr.read(), 0xDEAD_BEEF_CAFE_BABE);
    }

    // Also verify a pointer derived through `DerefMut::as_mut_ptr` is not invalidated by
    // `description()`, `map_size()`, `id()`, or `clone_ref()` (write both before and after
    // so the pointer is `Active` under Tree Borrows as well as Stacked Borrows).
    let slice_ptr = shmem.as_mut_ptr();
    // # Safety
    // `slice_ptr` is valid for `u8` and uniquely derived from `shmem`.
    unsafe {
        slice_ptr.write(0xAA);
    }
    assert_eq!(shmem.description().size, size_of::<u64>() * 2);
    assert_eq!(shmem.map_size(), size_of::<u64>() * 2);
    assert_eq!(shmem.id(), desc.id);
    assert_eq!(provider.clone_ref(&shmem).unwrap().map_size(), desc.size);
    // # Safety
    // `slice_ptr` is valid for `u8` and was not invalidated by metadata reads.
    unsafe {
        slice_ptr.write(0xAB);
        assert_eq!(slice_ptr.read(), 0xAB);
    }

    // Also verify a default-`as_raw_mut_ptr` / default-`map_size` `ShMem` does not
    // invalidate the pointer returned by `as_mut_ptr_of` (size checked before `as_mut_ptr`).
    let mut default_shm = DefaultMethodsShMem(vec![0_u64; 2]);
    let default_ptr = default_shm.as_mut_ptr_of::<u64>().unwrap();
    // # Safety
    // `default_ptr` is aligned and valid for `u64` and `as_mut_ptr_of` checked size first.
    unsafe {
        default_ptr.write(0xFEED_FACE_DEAD_C0DE);
        assert_eq!(default_ptr.read(), 0xFEED_FACE_DEAD_C0DE);
    }

    assert!(shmem.as_mut_ptr_of::<[u64; 4]>().is_none());
    assert!(shmem.as_ptr_of::<[u64; 4]>().is_none());
}

#[cfg(all(
    unix,
    feature = "std",
    not(any(target_os = "android", target_os = "haiku"))
))]
mod unix_lifecycle {
    use core::ffi::CStr;
    use std::{ffi::OsStr, io, os::unix::ffi::OsStrExt, process};

    use serial_test::serial;
    use shmem_providers::{
        MmapShMem, MmapShMemProvider, RcShMemProvider, ShMem, ShMemProvider, UnixShMemProvider,
        unix_shmem::{MAX_MMAP_FILENAME_LEN, MAX_MMAP_NAME_BYTES},
    };

    fn os_page_size() -> usize {
        // # Safety
        // `_SC_PAGESIZE` is a standard read-only `sysconf` query.
        let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(size).expect("sysconf(_SC_PAGESIZE) returned invalid size")
    }

    fn shm_exists(path: &[u8; MAX_MMAP_FILENAME_LEN]) -> bool {
        let c_path = CStr::from_bytes_until_nul(path).unwrap();
        // # Safety
        // `c_path` is a valid NUL-terminated POSIX shared memory name.
        let fd = unsafe { libc::shm_open(c_path.as_ptr(), libc::O_RDONLY, 0) };
        if fd == -1 {
            let err = io::Error::last_os_error();
            assert_eq!(
                err.kind(),
                io::ErrorKind::NotFound,
                "unexpected shm_open error: {err}"
            );
            false
        } else {
            // # Safety
            // `fd` was just returned by `shm_open`.
            assert_eq!(unsafe { libc::close(fd) }, 0);
            true
        }
    }

    fn sysv_nattch(shmid: i32) -> Option<i128> {
        let mut ds = core::mem::MaybeUninit::<libc::shmid_ds>::zeroed();
        // # Safety
        // `ds` is valid writable storage for `libc::shmid_ds`.
        let rc = unsafe { libc::shmctl(shmid, libc::IPC_STAT, ds.as_mut_ptr()) };
        if rc != 0 {
            return None;
        }
        // # Safety
        // `shmctl(IPC_STAT)` succeeded and initialized `ds`.
        let nattch = unsafe { ds.assume_init_ref().shm_nattch };
        Some(i128::from(nattch))
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn mmap_shmem_fd_mode_unlinks_on_drop() {
        let name = format!("la_fd_{:x}", process::id());
        let mut owner = MmapShMem::new(os_page_size(), &name, true).unwrap();
        owner[..4].copy_from_slice(b"PING");
        let path = owner.filename_path().unwrap();
        assert!(shm_exists(&path));
        assert_eq!(owner.map_size(), os_page_size());

        drop(owner);
        assert!(!shm_exists(&path));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn mmap_shmem_filename_mode_release_unlinks_while_peer_stays_readable() {
        let mut provider = MmapShMemProvider::with_filename_as_id();

        // Dropping without `release_shmem` keeps the name linked for restarting peers.
        let mut restartable = provider.new_shmem(os_page_size()).unwrap();
        restartable[..4].copy_from_slice(b"KEEP");
        let restart_id = restartable.id();
        let restart_path = restartable.filename_path().unwrap();
        drop(restartable);
        let reopened = provider
            .shmem_from_id_and_size(restart_id, os_page_size())
            .unwrap();
        assert_eq!(&reopened[..4], b"KEEP");
        drop(reopened);
        // # Safety
        // `restart_path` is NUL-terminated and created solely by this test.
        assert_eq!(unsafe { libc::shm_unlink(restart_path.as_ptr().cast()) }, 0);

        // A peer only unlinks the name after it took over the ownership.
        let mut owner = provider.new_shmem(os_page_size()).unwrap();
        let path = owner.filename_path().unwrap();
        let mut peer = provider
            .shmem_from_id_and_size(owner.id(), os_page_size())
            .unwrap();
        owner.release_ownership();
        owner.unlink_backing();
        peer.unlink_backing();
        assert!(shm_exists(&path));
        peer.take_ownership();
        peer.unlink_backing();
        assert!(!shm_exists(&path));

        // Explicit `release_shmem` unlinks the name while an attached peer stays readable.
        let mut owner = provider.new_shmem(os_page_size()).unwrap();
        owner[..4].copy_from_slice(b"LIVE");
        let id = owner.id();
        let path = owner.filename_path().unwrap();
        let peer = provider.shmem_from_id_and_size(id, os_page_size()).unwrap();

        provider.release_shmem(&mut owner);
        assert!(owner.filename_path().is_none());
        assert!(!shm_exists(&path));
        assert!(provider.shmem_from_id_and_size(id, os_page_size()).is_err());
        assert_eq!(&peer[..4], b"LIVE");

        // Releasing again and dropping both handles must not double-close or double-unlink.
        provider.release_shmem(&mut owner);
        drop(owner);
        assert_eq!(&peer[..4], b"LIVE");
        drop(peer);
    }

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore)]
    fn mmap_shmem_forked_child_does_not_unlink_parent() {
        let name = format!("la_fk_{:x}", process::id());
        let owner = MmapShMem::new(os_page_size(), &name, true).unwrap();
        let path = owner.filename_path().unwrap();

        // # Safety
        // Child immediately drops `owner` (only `munmap`, `close`, and `getpid` when
        // `owner_pid` differs) and exits via `_exit` without touching shared locks or stdio.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed: {}", io::Error::last_os_error());
        if pid == 0 {
            drop(owner);
            // # Safety
            // Terminates the forked child immediately without running parent atexit handlers.
            unsafe { libc::_exit(0) };
        }

        let mut status: libc::c_int = 0;
        // # Safety
        // `pid` is the live child process created above and `status` is valid writable memory.
        assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);

        assert!(shm_exists(&path));
        drop(owner);
        assert!(!shm_exists(&path));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn mmap_shmem_invalid_utf8_rejected_before_shm_open() {
        let raw_name = b"la_bad_\xff";
        let res = MmapShMem::new(os_page_size(), OsStr::from_bytes(raw_name), false);
        assert!(res.is_err());

        let mut path = [0_u8; MAX_MMAP_FILENAME_LEN];
        path[0] = b'/';
        path[1..=raw_name.len()].copy_from_slice(raw_name);
        assert!(!shm_exists(&path));

        // Valid multi-byte UTF-8 crossing `MAX_MMAP_NAME_BYTES` truncates on a char boundary.
        let mut long_utf8 = format!("la_m_{:x}_", process::id());
        while long_utf8.len() < MAX_MMAP_NAME_BYTES - 1 {
            long_utf8.push('a');
        }
        long_utf8.push('ä');
        let mut provider = MmapShMemProvider::with_filename_as_id();
        let mut shm = provider
            .new_shmem_with_id(os_page_size(), &long_utf8)
            .unwrap();
        // Leading '/' + `MAX_MMAP_NAME_BYTES - 1` ASCII bytes (the 2-byte 'ä' was dropped).
        assert_eq!(shm.id().as_str().len(), MAX_MMAP_NAME_BYTES);
        provider.release_shmem(&mut shm);
    }

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore)]
    fn common_unix_shmem_detaches_on_oversized_attach_and_reclaims_after_rmid() {
        let mut provider = UnixShMemProvider::new().unwrap();
        let mut owner = provider.new_shmem(os_page_size()).unwrap();
        owner[..4].copy_from_slice(b"SYSV");
        let id = owner.id();
        let shmid: i32 = id.into();
        assert_eq!(sysv_nattch(shmid), Some(1));

        // Oversized attach must fail and detach its temporary `shmat` mapping.
        assert!(
            provider
                .shmem_from_id_and_size(id, os_page_size() * 16)
                .is_err()
        );
        assert_eq!(sysv_nattch(shmid), Some(1));

        let peer = provider.shmem_from_id_and_size(id, os_page_size()).unwrap();
        assert_eq!(sysv_nattch(shmid), Some(2));

        #[cfg(target_os = "linux")]
        {
            assert!(!owner.is_sole_mapping());
            assert!(!peer.is_sole_mapping());
            drop(peer);
            assert!(owner.is_sole_mapping());

            let peer2 = provider.shmem_from_id_and_size(id, os_page_size()).unwrap();
            assert!(!owner.is_sole_mapping());
            drop(owner);
            assert_eq!(&peer2[..4], b"SYSV");
            assert_eq!(sysv_nattch(shmid), Some(1));
            assert!(!peer2.is_sole_mapping());
            drop(peer2);
            assert_eq!(sysv_nattch(shmid), None);
            assert!(provider.shmem_from_id_and_size(id, os_page_size()).is_err());
        }
        #[cfg(not(target_os = "linux"))]
        {
            drop(peer);
            drop(owner);
        }
    }

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore)]
    fn rc_shmem_drops_inner_sysv_and_mmap_mappings() {
        let mut sysv_rc = RcShMemProvider::<UnixShMemProvider>::new().unwrap();
        let rc_map = sysv_rc.new_shmem(os_page_size()).unwrap();
        let shmid: i32 = rc_map.id().into();
        assert_eq!(sysv_nattch(shmid), Some(1));
        #[cfg(target_os = "linux")]
        assert!(rc_map.is_sole_mapping());
        drop(rc_map);
        assert_eq!(sysv_nattch(shmid), None);

        let mut mmap_rc = RcShMemProvider::<MmapShMemProvider>::new().unwrap();
        let rc_mmap = mmap_rc.new_shmem(os_page_size()).unwrap();
        let mmap_id = rc_mmap.id();
        drop(rc_mmap);
        assert!(
            mmap_rc
                .shmem_from_id_and_size(mmap_id, os_page_size())
                .is_err()
        );
    }

    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    #[test]
    #[cfg_attr(miri, ignore)]
    fn memfd_clone_ref_duplicates_fd() {
        use shmem_providers::unix_shmem::memfd::MemfdShMemProvider;

        let mut provider = MemfdShMemProvider::new().unwrap();
        let mut owner = provider.new_shmem(os_page_size()).unwrap();
        owner[..4].copy_from_slice(b"MEMF");
        let cloned = provider.clone_ref(&owner).unwrap();
        assert_ne!(cloned.id(), owner.id());
        assert_eq!(&cloned[..4], b"MEMF");
        drop(cloned);

        let owner_fd: i32 = owner.id().into();
        // # Safety
        // `F_GETFD` only queries whether `owner_fd` is still open.
        assert_ne!(unsafe { libc::fcntl(owner_fd, libc::F_GETFD) }, -1);
        assert_eq!(&owner[..4], b"MEMF");
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[serial]
    #[cfg_attr(miri, ignore)]
    fn common_unix_shmem_fork_child_drop_does_not_rmid() {
        let mut provider = UnixShMemProvider::new().unwrap();
        let owner = provider.new_shmem(os_page_size()).unwrap();
        let shmid: i32 = owner.id().into();
        let read_mode = || {
            let mut ds = core::mem::MaybeUninit::<libc::shmid_ds>::zeroed();
            // # Safety
            // `ds` is valid writable storage for `libc::shmid_ds`.
            assert_eq!(
                unsafe { libc::shmctl(shmid, libc::IPC_STAT, ds.as_mut_ptr()) },
                0
            );
            // # Safety
            // `shmctl(IPC_STAT)` succeeded and initialized `ds`.
            unsafe { ds.assume_init_ref().shm_perm.mode }
        };
        let mode_before = read_mode();

        // # Safety
        // Child immediately drops `owner` (only calling `shmdt`, no allocator/mutex work on
        // success) and exits via `_exit`.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed: {}", io::Error::last_os_error());
        if pid == 0 {
            let child_is_owner = owner.is_owner();
            drop(owner);
            unsafe { libc::_exit(i32::from(child_is_owner)) };
        }
        let mut status = 0;
        let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        assert_eq!(waited, pid);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);

        // `IPC_RMID` flips `SHM_DEST` in `shm_perm.mode`; confirm the child left it untouched.
        assert_eq!(
            read_mode(),
            mode_before,
            "forked child must not mark parent's SysV segment for removal"
        );
        // Confirm the parent's own `Drop` does mark the segment for removal and destroy it.
        let attached = provider
            .shmem_from_id_and_size(owner.id(), os_page_size())
            .unwrap();
        drop(owner);
        assert_ne!(
            read_mode(),
            mode_before,
            "parent drop must mark segment for removal"
        );
        drop(attached);
        assert_eq!(sysv_nattch(shmid), None);
    }
}
