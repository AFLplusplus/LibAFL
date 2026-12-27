use core::num::NonZeroU64;
use std::{
    fs::File,
    io::{Read, Write},
    os::{fd::AsRawFd, unix::net::UnixStream},
};

use nix::{
    fcntl::{FcntlArg, FdFlag, fcntl},
    unistd::pipe,
};

use super::{ShMemId, format_map_id, parse_map_id, recv_exact_fd, send_msg};

#[cfg(target_os = "linux")]
fn os_page_size() -> usize {
    // # Safety
    // `_SC_PAGESIZE` is a standard read-only `sysconf` query.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(size).expect("sysconf(_SC_PAGESIZE) returned invalid size")
}

#[test]
fn format_parse_map_id_roundtrip() {
    for raw in [1_u64, 0x10, 0xdead_beef, u64::MAX] {
        let val = NonZeroU64::new(raw).unwrap();
        let id = format_map_id(val);
        assert!(id.as_array().contains(&0));
        assert_eq!(parse_map_id(id).unwrap(), val);
    }

    assert!(parse_map_id(ShMemId::from_string("")).is_err());
    assert!(parse_map_id(ShMemId::from_string("0")).is_err());
    assert!(parse_map_id(ShMemId::from_string("1:2")).is_err());
    assert!(parse_map_id(ShMemId::from_string("xyz")).is_err());
    assert!(parse_map_id(ShMemId::from_string("+a")).is_err());
    assert!(parse_map_id(ShMemId::from_string("A")).is_err());
    assert!(parse_map_id(ShMemId::from_string("0a")).is_err());
    assert!(parse_map_id(ShMemId::from_string("00")).is_err());
    assert!(parse_map_id(ShMemId::from_array(&[b'a'; ShMemId::LEN])).is_err());
    let mut trailing = [0_u8; ShMemId::LEN];
    trailing[0] = b'a';
    trailing[2] = b'x';
    assert!(parse_map_id(ShMemId::from_array(&trailing)).is_err());
    let mut bad_utf8 = [0_u8; ShMemId::LEN];
    bad_utf8[0] = 0xff;
    assert!(parse_map_id(ShMemId::from_array(&bad_utf8)).is_err());
}

#[test]
#[cfg_attr(miri, ignore)]
fn scm_rights_roundtrip_split_and_eof() {
    let (tx, rx) = UnixStream::pair().unwrap();
    let (pr, pw) = pipe().unwrap();
    let id = ShMemId::from_int(42);
    send_msg(&tx, &id.id, &[pr.as_raw_fd()]).unwrap();
    drop(pr);

    let mut buf = [0_u8; ShMemId::LEN];
    let fd = recv_exact_fd(&rx, &mut buf).unwrap().unwrap();
    assert_eq!(buf, id.id);
    let flags = FdFlag::from_bits_truncate(fcntl(&fd, FcntlArg::F_GETFD).unwrap());
    assert!(flags.contains(FdFlag::FD_CLOEXEC));

    File::from(pw).write_all(b"ok").unwrap();
    let mut out = [0_u8; 2];
    File::from(fd).read_exact(&mut out).unwrap();
    assert_eq!(&out, b"ok");

    let id2 = ShMemId::from_int(7);
    send_msg(&tx, &id2.id[..5], &[]).unwrap();
    send_msg(&tx, &id2.id[5..], &[]).unwrap();
    assert!(recv_exact_fd(&rx, &mut buf).unwrap().is_none());
    assert_eq!(buf, id2.id);

    drop(tx);
    assert!(recv_exact_fd(&rx, &mut buf).is_err());
}

#[cfg(target_os = "linux")]
#[test]
#[cfg_attr(miri, ignore)]
fn ctrunc_does_not_leak_fds() {
    let (tx, rx) = UnixStream::pair().unwrap();
    let pipes = [
        pipe().unwrap(),
        pipe().unwrap(),
        pipe().unwrap(),
        pipe().unwrap(),
    ];
    let write_fds = pipes.each_ref().map(|(_, w)| w.as_raw_fd());
    send_msg(&tx, &ShMemId::from_int(99).id, &write_fds).unwrap();
    // Drop local write ends so only the in-flight SCM_RIGHTS copies keep each pipe open.
    let reads = pipes.map(|(r, _w)| r);
    assert!(recv_exact_fd(&rx, &mut [0_u8; ShMemId::LEN]).is_err());
    drop(tx);
    drop(rx);
    for r in reads {
        fcntl(&r, FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK)).unwrap();
        assert_eq!(File::from(r).read(&mut [0_u8; 1]).unwrap(), 0);
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct FdIdentity {
    dev: libc::dev_t,
    ino: libc::ino_t,
}

#[cfg(target_os = "linux")]
fn fd_identity(fd: i32) -> Option<FdIdentity> {
    let mut stat = core::mem::MaybeUninit::<libc::stat>::zeroed();
    // # Safety
    // `stat` is valid writable storage for `libc::stat`; `fstat` returns `-1` for closed fds.
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
        return None;
    }
    // # Safety
    // `fstat` succeeded and initialized `stat`.
    let stat = unsafe { stat.assume_init_ref() };
    Some(FdIdentity {
        dev: stat.st_dev,
        ino: stat.st_ino,
    })
}

#[cfg(target_os = "linux")]
#[test]
#[serial_test::serial]
#[cfg_attr(miri, ignore)]
fn served_memfd_end_to_end() {
    use super::ServedShMemRequest;
    use crate::{ShMem, ShMemProvider, unix_shmem::memfd::MemfdShMemProvider};

    let mut sp1 = super::ServedShMemProvider::<MemfdShMemProvider>::new().unwrap();
    let mut sp2 = super::ServedShMemProvider::<MemfdShMemProvider>::new().unwrap();
    let mut m1 = sp1.new_shmem(os_page_size()).unwrap();
    m1[..4].copy_from_slice(b"ABXY");
    let mut m2 = sp2.shmem_from_id_and_size(m1.id(), os_page_size()).unwrap();
    assert_eq!(m1.id(), m2.id());
    assert_eq!(&m2[..4], b"ABXY");

    let m1_fd: i32 = m1.inner.as_ref().unwrap().id().into();
    let m1_ident = fd_identity(m1_fd).unwrap();

    // Malformed, empty, unknown-map, and missing-parent requests must return errors without hanging.
    assert!(
        sp1.shmem_from_id_and_size(ShMemId::from_string("not-hex!"), os_page_size())
            .is_err()
    );
    assert!(
        sp1.shmem_from_id_and_size(ShMemId::from_string(""), os_page_size())
            .is_err()
    );
    assert!(
        sp1.send_receive(ServedShMemRequest::ExistingMap(NonZeroU64::MAX))
            .is_err()
    );
    assert!(
        sp1.send_receive(ServedShMemRequest::PostForkChildHello(-99))
            .is_err()
    );

    // Oversized local attach fails and must deregister its server-side reference.
    assert!(
        sp2.shmem_from_id_and_size(m1.id(), os_page_size() * 16)
            .is_err()
    );

    // Releasing `m1` while `m2` is still live must close `m1`'s local fd while keeping `m2` valid.
    // Compare `(st_dev, st_ino)` so a concurrent test reusing the fd number cannot flake this.
    let m1_id = m1.id();
    sp1.release_shmem(&mut m1);
    assert_eq!(m1.map_size(), 0);
    assert_ne!(fd_identity(m1_fd), Some(m1_ident));
    assert_eq!(&m2[..4], b"ABXY");

    sp2.release_shmem(&mut m2);

    // Released map returns an error instead of panicking/hanging, and IDs are never reused.
    assert!(sp1.shmem_from_id_and_size(m1_id, os_page_size()).is_err());
    let mut m3 = sp1.new_shmem(os_page_size()).unwrap();
    assert_ne!(m3.id(), m1_id);
    sp1.release_shmem(&mut m3);
}

#[cfg(target_os = "linux")]
#[test]
#[cfg_attr(miri, ignore)]
fn worker_prunes_dead_entries_on_deregister_and_disconnect() {
    use super::{
        ServedShMemRequest, ServedShMemResponse, ServedShMemServiceWorker, SharedShMemClient,
    };
    use crate::unix_shmem::memfd::MemfdShMemProvider;

    let mut worker = ServedShMemServiceWorker::<_, MemfdShMemProvider>::new().unwrap();
    let (s1, _c1) = UnixStream::pair().unwrap();
    let (s2, _c2) = UnixStream::pair().unwrap();
    let id1 = s1.as_raw_fd();
    let id2 = s2.as_raw_fd();
    worker.clients.insert(id1, SharedShMemClient::new(s1));
    worker.clients.insert(id2, SharedShMemClient::new(s2));

    let ServedShMemResponse::Mapping { map_id, mapping } = worker
        .process_request(id1, ServedShMemRequest::NewMap(os_page_size()))
        .unwrap()
    else {
        panic!("expected Mapping response");
    };
    worker
        .clients
        .get_mut(&id1)
        .unwrap()
        .maps
        .entry(map_id)
        .or_default()
        .push(mapping);
    assert_eq!(worker.all_shmems.len(), 1);

    // Deregistering an unknown map must not insert an empty `Vec` entry.
    worker
        .process_request(id2, ServedShMemRequest::Deregister(map_id))
        .unwrap();
    assert!(worker.clients[&id2].maps.is_empty());

    // Deregistering the sole holder prunes both `client.maps` and `all_shmems`.
    worker
        .process_request(id1, ServedShMemRequest::Deregister(map_id))
        .unwrap();
    assert!(worker.clients[&id1].maps.is_empty());
    assert!(worker.all_shmems.is_empty());

    // Disconnecting a client prunes its maps from `all_shmems`, and pre-fork keeps them alive
    // until the forked child claims and disconnects.
    let ServedShMemResponse::Mapping {
        map_id: map_id2,
        mapping: mapping2,
    } = worker
        .process_request(id1, ServedShMemRequest::NewMap(os_page_size()))
        .unwrap()
    else {
        panic!("expected Mapping response");
    };
    assert!(map_id2 > map_id);
    worker
        .clients
        .get_mut(&id1)
        .unwrap()
        .maps
        .entry(map_id2)
        .or_default()
        .push(mapping2);
    worker
        .process_request(id1, ServedShMemRequest::PreFork())
        .unwrap();
    worker.remove_client(id1);
    assert_eq!(worker.all_shmems.len(), 1);

    worker
        .process_request(id2, ServedShMemRequest::PostForkChildHello(id1))
        .unwrap();
    worker.remove_client(id2);
    assert!(worker.all_shmems.is_empty());
}

#[test]
#[cfg_attr(miri, ignore)]
fn client_stream_poisons_on_oversized_error_frame() {
    use core::marker::PhantomData;

    use super::{MAX_FRAME_LEN, ServedShMemProvider, ServedShMemRequest, ShMemService};
    use crate::NopShMemProvider;

    let (client_stream, server_stream) = UnixStream::pair().unwrap();
    let mut provider = ServedShMemProvider {
        stream: client_stream,
        inner: NopShMemProvider,
        id: 1,
        owner_pid: std::process::id(),
        service: ShMemService::Failed {
            err_msg: alloc::string::String::new(),
            phantom: PhantomData,
        },
        about_to_restart: false,
        poisoned: false,
    };
    let bad_len = (MAX_FRAME_LEN + 1).to_be_bytes();
    send_msg(&server_stream, &bad_len, &[]).unwrap();

    assert!(provider.send_receive(ServedShMemRequest::Hello()).is_err());
    assert!(provider.poisoned);
    // Subsequent calls fail immediately without reading desynchronized bytes.
    assert!(provider.send_receive(ServedShMemRequest::Hello()).is_err());
}

#[test]
#[cfg_attr(miri, ignore)]
fn release_shmem_skips_deregister_for_foreign_pid() {
    use core::{marker::PhantomData, mem::ManuallyDrop, num::NonZeroU64};
    use std::io::{ErrorKind, Read};

    use super::{ServedShMem, ServedShMemProvider, ShMemService};
    use crate::{NopShMemProvider, ShMemProvider};

    let (client_stream, mut server_stream) = UnixStream::pair().unwrap();
    server_stream.set_nonblocking(true).unwrap();
    let mut provider = ServedShMemProvider {
        stream: client_stream,
        inner: NopShMemProvider,
        id: 1,
        owner_pid: std::process::id().wrapping_add(1),
        service: ShMemService::Failed {
            err_msg: alloc::string::String::new(),
            phantom: PhantomData,
        },
        about_to_restart: false,
        poisoned: false,
    };
    let local = NopShMemProvider.new_shmem(64).unwrap();
    let mut map = ServedShMem {
        inner: Some(ManuallyDrop::new(local)),
        map_id: NonZeroU64::MIN,
    };

    provider.release_shmem(&mut map);
    assert!(map.inner.is_none());
    assert!(!provider.poisoned);
    let mut buf = [0_u8; 1];
    assert_eq!(
        server_stream.read(&mut buf).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
}

#[cfg(target_os = "linux")]
#[test]
#[cfg_attr(miri, ignore)]
fn served_filename_mmap_error_releases_segment() {
    use alloc::{sync::Arc, vec::Vec};
    use std::{path::Path, sync::Mutex};

    use super::{
        ServedShMemRequest, ServedShMemServiceWorker, SharedShMemClient, WireReply, recv_framed,
        send_framed,
    };
    use crate::{Error, MmapShMem, MmapShMemProvider, ShMem, ShMemProvider};

    #[derive(Debug, Clone, Default)]
    struct RecordingMmap {
        inner: MmapShMemProvider,
        created: Arc<Mutex<Vec<ShMemId>>>,
        released: Arc<Mutex<Vec<ShMemId>>>,
    }

    impl ShMemProvider for RecordingMmap {
        type ShMem = MmapShMem;

        fn new() -> Result<Self, Error> {
            Ok(Self {
                inner: MmapShMemProvider::with_filename_as_id(),
                created: Arc::default(),
                released: Arc::default(),
            })
        }

        fn new_shmem(&mut self, map_size: usize) -> Result<Self::ShMem, Error> {
            let shm = self.inner.new_shmem(map_size)?;
            self.created.lock().unwrap().push(shm.id());
            Ok(shm)
        }

        fn shmem_from_id_and_size(
            &mut self,
            id: ShMemId,
            size: usize,
        ) -> Result<Self::ShMem, Error> {
            self.inner.shmem_from_id_and_size(id, size)
        }

        fn release_shmem(&mut self, shmem: &mut Self::ShMem) {
            self.released.lock().unwrap().push(shmem.id());
            self.inner.release_shmem(shmem);
        }
    }

    let mut worker = ServedShMemServiceWorker::<_, RecordingMmap>::new().unwrap();
    let created = Arc::clone(&worker.provider.created);
    let released = Arc::clone(&worker.provider.released);
    let (server_stream, client_stream) = UnixStream::pair().unwrap();
    let client_id = server_stream.as_raw_fd();
    worker
        .clients
        .insert(client_id, SharedShMemClient::new(server_stream));

    // Filename-addressed `MmapShMem` cannot be forwarded as an fd, so the worker must reply with
    // an error and call `release_shmem` (unlinking the `/dev/shm` entry) instead of leaking it.
    send_framed(
        &client_stream,
        &ServedShMemRequest::NewMap(os_page_size()),
        &[],
    )
    .unwrap();
    worker.handle_client(client_id).unwrap();
    let reply: WireReply = recv_framed(&client_stream).unwrap().msg;
    assert!(reply.is_err());

    let created_ids = created.lock().unwrap().clone();
    assert_eq!(created_ids.len(), 1);
    assert_eq!(*released.lock().unwrap(), created_ids);
    assert!(worker.all_shmems.is_empty());
    let name = created_ids[0].as_str().trim_start_matches('/');
    assert!(!Path::new("/dev/shm").join(name).exists());
}

/// Every provider must keep the in-process service alive, not just the one that started it.
#[test]
#[serial_test::serial]
#[cfg_attr(miri, ignore)]
fn service_outlives_the_provider_that_started_it() {
    use alloc::sync::Weak as ArcWeak;
    use std::thread;

    use crate::{NopShMemProvider, ShMemProvider};

    type Provider = super::ServedShMemProvider<NopShMemProvider>;

    let first = Provider::new().unwrap();
    let mut second = Provider::new().unwrap();
    drop(first);
    // Any request works as a liveness check, independent of how the backend shares its maps.
    second.pre_fork().unwrap();
    drop(second);
    assert!(ArcWeak::ptr_eq(
        &super::LOCAL_SERVICE.lock().unwrap().thread,
        &ArcWeak::new(),
    ));

    // Start, use, and stop the service from several threads at once.
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                for _ in 0..50 {
                    Provider::new().unwrap().pre_fork().unwrap();
                }
            });
        }
    });
}

#[test]
#[serial_test::serial]
#[cfg_attr(miri, ignore)]
fn clone_from_failed_service_keeps_newly_started_service() {
    use core::marker::PhantomData;

    use super::{ServedShMemProvider, ShMemService};
    use crate::{NopShMemProvider, ShMemProvider};

    let (client_stream, _server_stream) = UnixStream::pair().unwrap();
    let provider = ServedShMemProvider {
        stream: client_stream,
        inner: NopShMemProvider,
        id: 1,
        owner_pid: std::process::id(),
        service: ShMemService::Failed {
            err_msg: alloc::string::String::new(),
            phantom: PhantomData,
        },
        about_to_restart: false,
        poisoned: false,
    };

    let mut cloned = provider.clone();
    assert!(matches!(cloned.service, ShMemService::Started { .. }));
    cloned.pre_fork().unwrap();
}
