/*!
On `Android`, we can only share maps between processes by serializing fds over sockets.
On `MacOS`, we cannot rely on reference counting for Maps.
Hence, the `unix_shmem_server` keeps track of existing maps, creates new maps for clients,
and forwards them over unix domain sockets.
*/

use alloc::{
    rc::{Rc, Weak},
    sync::Arc,
};
#[cfg(feature = "std")]
use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use core::{
    cell::RefCell,
    fmt::Debug,
    marker::PhantomData,
    mem::{self, ManuallyDrop, size_of},
    ops::{Deref, DerefMut},
    ptr,
};
#[cfg(not(any(target_os = "linux", target_os = "android")))]
use std::fs;
#[cfg(target_os = "android")]
use std::os::android::net::SocketAddrExt;
#[cfg(target_os = "linux")]
use std::os::linux::net::SocketAddrExt;
use std::{
    env,
    io::{self, Read},
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd},
        unix::net::{SocketAddr, UnixListener, UnixStream},
    },
    sync::{Condvar, Mutex},
    thread::{self, JoinHandle},
};

#[cfg(feature = "alloc")]
use hashbrown::HashMap;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use serde::{Deserialize, Serialize};

use crate::{Error, ShMem, ShMemDescription, ShMemId, ShMemProvider};

/// Default abstract socket name on Linux/Android.
#[cfg(any(target_os = "linux", target_os = "android"))]
const UNIX_SERVER_ABSTRACT_NAME: &[u8] = b"libafl_unix_shmem_server";
/// On-disk socket path on Unix platforms without abstract sockets (macOS, BSDs, Solaris/illumos).
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const UNIX_SERVER_PATH: &str = "./libafl_unix_shmem_server";

#[cfg(any(target_os = "linux", target_os = "android"))]
const STALE_SOCKET_HINT: &str = "";
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const STALE_SOCKET_HINT: &str =
    " You may need to remove the './libafl_unix_shmem_server' file and retry.";

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "solaris",
    target_os = "illumos",
    target_os = "fuchsia"
))]
const SENDMSG_FLAGS: libc::c_int = libc::MSG_NOSIGNAL;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "solaris",
    target_os = "illumos",
    target_os = "fuchsia"
)))]
const SENDMSG_FLAGS: libc::c_int = 0;

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd"
))]
const RECVMSG_FLAGS: libc::c_int = libc::MSG_CMSG_CLOEXEC;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd"
)))]
const RECVMSG_FLAGS: libc::c_int = 0;

#[repr(C)]
struct CmsgBuf([libc::cmsghdr; 0], [u8; 64]);

fn cmsg_cast<A, B: TryFrom<A>>(val: A) -> B {
    B::try_from(val).ok().expect("cmsg length overflow")
}

fn service_addr() -> io::Result<SocketAddr> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        SocketAddr::from_abstract_name(UNIX_SERVER_ABSTRACT_NAME)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        SocketAddr::from_pathname(UNIX_SERVER_PATH)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn remove_socket_file() {
    if let Err(err) = fs::remove_file(UNIX_SERVER_PATH)
        && err.kind() != io::ErrorKind::NotFound
    {
        log::warn!("Failed to remove socket file {UNIX_SERVER_PATH}: {err}");
    }
}

/// Set `SO_NOSIGPIPE` on accepted Apple sockets (`std`'s `accept()` does not set it).
#[cfg(target_vendor = "apple")]
fn set_nosigpipe(stream: &UnixStream) -> io::Result<()> {
    let one: libc::c_int = 1;
    // # Safety
    // `stream` is an open socket fd and `one` is a valid `c_int` option value.
    let rc = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NOSIGPIPE,
            (&raw const one).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    (rc != -1)
        .then_some(())
        .ok_or_else(io::Error::last_os_error)
}

/// Send `payload` over `stream`, optionally attaching `SCM_RIGHTS` fds (zero-alloc, `EINTR`-safe).
fn send_msg(stream: &UnixStream, payload: &[u8], fds: &[RawFd]) -> Result<(), Error> {
    if payload.is_empty() {
        return if fds.is_empty() {
            Ok(())
        } else {
            Err(Error::illegal_argument(
                "Cannot send fds with empty payload",
            ))
        };
    }
    let mut cmsg_buf = CmsgBuf([], [0; 64]);
    let mut sent = 0_usize;
    let mut pending = fds;
    while sent < payload.len() {
        let chunk = &payload[sent..];
        let mut iov = libc::iovec {
            iov_base: chunk.as_ptr().cast_mut().cast(),
            iov_len: chunk.len(),
        };
        // # Safety
        // `msghdr` is zero-initialized and points to live stack buffers `iov` and `cmsg_buf`.
        let n = unsafe {
            let mut msg: libc::msghdr = mem::zeroed();
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            if !pending.is_empty() {
                let data_len: libc::c_uint = cmsg_cast(size_of_val(pending));
                let space = libc::CMSG_SPACE(data_len);
                assert!((space as usize) <= cmsg_buf.1.len());
                cmsg_buf.1[..space as usize].fill(0);
                msg.msg_control = cmsg_buf.1.as_mut_ptr().cast();
                msg.msg_controllen = cmsg_cast(space);
                let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = cmsg_cast(libc::CMSG_LEN(data_len));
                ptr::copy_nonoverlapping(
                    pending.as_ptr().cast::<u8>(),
                    libc::CMSG_DATA(cmsg),
                    size_of_val(pending),
                );
            }
            libc::sendmsg(stream.as_raw_fd(), &raw const msg, SENDMSG_FLAGS)
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err.into());
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "sendmsg wrote 0 bytes").into());
        }
        sent += n.cast_unsigned();
        pending = &[];
    }
    Ok(())
}

fn send_request(stream: &UnixStream, request: &ServedShMemRequest) -> Result<(), Error> {
    let body = postcard::to_allocvec(request)?;
    let len = u32::try_from(body.len())
        .map_err(|_| Error::illegal_argument("ServedShMemRequest exceeds u32 length"))?;
    let mut msg = Vec::with_capacity(4 + body.len());
    msg.extend_from_slice(&len.to_be_bytes());
    msg.extend_from_slice(&body);
    send_msg(stream, &msg, &[])
}

/// Receive `buf.len()` bytes and at most one `SCM_RIGHTS` fd, closing extras and any fds on `MSG_CTRUNC`.
fn recv_exact_fd(stream: &UnixStream, buf: &mut [u8]) -> Result<Option<OwnedFd>, Error> {
    // # Safety
    // Pure `CMSG_*` size calculations for a single `RawFd`.
    let (space, hdr_len) = unsafe {
        let fd_sz: libc::c_uint = cmsg_cast(size_of::<RawFd>());
        (libc::CMSG_SPACE(fd_sz), libc::CMSG_LEN(0) as usize)
    };
    let mut cmsg_buf = CmsgBuf([], [0; 64]);
    assert!((space as usize) <= cmsg_buf.1.len());
    let mut received: Option<OwnedFd> = None;
    let mut read_total = 0_usize;

    while read_total < buf.len() {
        let chunk = &mut buf[read_total..];
        let mut iov = libc::iovec {
            iov_base: chunk.as_mut_ptr().cast(),
            iov_len: chunk.len(),
        };
        cmsg_buf.1[..space as usize].fill(0);
        // # Safety
        // `msghdr` points to live `chunk` and aligned `cmsg_buf`; all received fds are wrapped in `OwnedFd`.
        let (n, flags) = unsafe {
            let mut msg: libc::msghdr = mem::zeroed();
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.1.as_mut_ptr().cast();
            msg.msg_controllen = cmsg_cast(space);
            let n = libc::recvmsg(stream.as_raw_fd(), &raw mut msg, RECVMSG_FLAGS);
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err.into());
            }
            let mut cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                    let len: usize = cmsg_cast((*cmsg).cmsg_len);
                    let count = len.saturating_sub(hdr_len) / size_of::<RawFd>();
                    let data = libc::CMSG_DATA(cmsg);
                    for i in 0..count {
                        let mut raw: RawFd = -1;
                        ptr::copy_nonoverlapping(
                            data.add(i * size_of::<RawFd>()),
                            (&raw mut raw).cast(),
                            size_of::<RawFd>(),
                        );
                        let owned = OwnedFd::from_raw_fd(raw);
                        if received.is_none() {
                            received = Some(owned);
                        }
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&raw const msg, cmsg);
            }
            (n, msg.msg_flags)
        };
        if (flags & libc::MSG_CTRUNC) != 0 {
            return Err(Error::illegal_state(
                "Ancillary data truncated on unix shmem socket",
            ));
        }
        if n == 0 {
            return Err(Error::illegal_state(
                "Unix shmem server closed the connection",
            ));
        }
        read_total += n.cast_unsigned();
    }
    if RECVMSG_FLAGS == 0
        && let Some(ref fd) = received
    {
        // # Safety
        // `fd` is an open descriptor owned by this caller.
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
            return Err(io::Error::last_os_error().into());
        }
    }
    Ok(received)
}

/// Env variable. If set, we won't try to spawn the service
const AFL_SHMEM_SERVICE_STARTED: &str = "AFL_SHMEM_SERVICE_STARTED";

/// Serializes in-process [`ShMemService`] startup and teardown.
static SHMEM_SERVICE_RUNNING: Mutex<bool> = Mutex::new(false);

///     s out served shared maps, as used on Android.
#[derive(Debug)]
pub struct ServedShMemProvider<SP> {
    stream: UnixStream,
    inner: SP,
    id: i32,
    /// A referencde to the [`ShMemService`] backing this provider.
    /// It will be started only once for all processes and providers.
    service: ShMemService<SP>,
    about_to_restart: bool,
}

/// [`ShMem`] that got served from a [`ShMemService`] via domain sockets and can now be used in this program.
/// It works around Android's lack of "proper" shared maps.
#[derive(Debug, Clone)]
pub struct ServedShMem<SHM> {
    inner: Option<ManuallyDrop<SHM>>,
    client_id: ShMemId,
    server_fd: i32,
}

impl<SHM> Deref for ServedShMem<SHM>
where
    SHM: Deref<Target = [u8]>,
{
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        match &self.inner {
            Some(shm) => shm,
            None => &[],
        }
    }
}

impl<SHM> DerefMut for ServedShMem<SHM>
where
    SHM: DerefMut<Target = [u8]>,
{
    fn deref_mut(&mut self) -> &mut Self::Target {
        match &mut self.inner {
            Some(shm) => shm,
            None => &mut [],
        }
    }
}

// # Safety
// `ServedShMem` wraps an inner `SHM: ShMem` served via IPC socket, inheriting the underlying 8-byte/page alignment.
unsafe impl<SHM> ShMem for ServedShMem<SHM>
where
    SHM: ShMem,
{
    fn id(&self) -> ShMemId {
        ShMemId::from_string(&format!("{}:{}", self.server_fd, self.client_id))
    }
}

impl<SP> ServedShMemProvider<SP> {
    /// Send a request to the server, and wait for a response
    fn send_receive(
        &mut self,
        request: ServedShMemRequest,
    ) -> Result<(i32, Option<OwnedFd>), Error> {
        send_request(&self.stream, &request)?;
        let mut shm_slice = [0_u8; 20];
        let fd = recv_exact_fd(&self.stream, &mut shm_slice)?;
        let server_fd = crate::parse_shmem_id_i32(ShMemId::from_array(&shm_slice))?;
        Ok((server_fd, fd))
    }

    /// Tell the provider that we are about to restart and the worker should not kill the shared memory
    pub fn on_restart(&mut self) {
        self.about_to_restart = true;
    }
}

impl<SP> Default for ServedShMemProvider<SP>
where
    SP: ShMemProvider,
{
    fn default() -> Self {
        Self::new().unwrap()
    }
}

impl<SP> Clone for ServedShMemProvider<SP>
where
    SP: ShMemProvider,
{
    fn clone(&self) -> Self {
        let mut cloned = Self::new().unwrap();
        cloned.service = self.service.clone();
        cloned
    }
}

impl<SP> ShMemProvider for ServedShMemProvider<SP>
where
    SP: ShMemProvider,
{
    type ShMem = ServedShMem<SP::ShMem>;

    /// Connect to the server and return a new [`ServedShMemProvider`]
    /// Will try to spawn a [`ShMemService`]. This will only work for the first try.
    fn new() -> Result<Self, Error> {
        // Needed for `MacOS` and Android to get sharedmaps working.
        let service = ShMemService::<SP>::start();

        let stream = UnixStream::connect_addr(&service_addr()?).map_err(|err| {
            Error::illegal_state(format!(
                "The ServedShMemProvider was not started or is no longer running.{STALE_SOCKET_HINT} Error details: {err:?}"
            ))
        })?;
        let mut res = Self {
            stream,
            inner: SP::new()?,
            id: -1,
            service,
            about_to_restart: false,
        };
        let (id, _) = res.send_receive(ServedShMemRequest::Hello())?;
        res.id = id;
        Ok(res)
    }

    fn new_shmem(&mut self, map_size: usize) -> Result<Self::ShMem, Error> {
        let (server_fd, client_fd) = self.send_receive(ServedShMemRequest::NewMap(map_size))?;
        let client_fd = client_fd
            .ok_or_else(|| Error::illegal_state("Shmem server did not send an fd for NewMap"))?;
        let shm = self
            .inner
            .shmem_from_id_and_size(ShMemId::from_int(client_fd.as_raw_fd()), map_size)?;
        mem::forget(client_fd);
        let client_id = shm.id();

        Ok(ServedShMem {
            inner: Some(ManuallyDrop::new(shm)),
            client_id,
            server_fd,
        })
    }

    fn shmem_from_id_and_size(&mut self, id: ShMemId, size: usize) -> Result<Self::ShMem, Error> {
        let id_str = core::ffi::CStr::from_bytes_until_nul(&id.id)
            .ok()
            .and_then(|c| c.to_str().ok())
            .ok_or_else(|| Error::illegal_argument(format!("Invalid ShMemId {id:?}")))?;
        let server_id_str = id_str.split(':').next().unwrap_or(id_str);
        let (server_fd, client_fd) = self.send_receive(ServedShMemRequest::ExistingMap(
            ShMemDescription::from_string_and_size(server_id_str, size),
        ))?;
        let client_fd = client_fd.ok_or_else(|| {
            Error::illegal_state("Shmem server did not send an fd for ExistingMap")
        })?;
        let shm = self
            .inner
            .shmem_from_id_and_size(ShMemId::from_int(client_fd.as_raw_fd()), size)?;
        mem::forget(client_fd);
        let client_id = shm.id();
        Ok(ServedShMem {
            inner: Some(ManuallyDrop::new(shm)),
            client_id,
            server_fd,
        })
    }

    fn pre_fork(&mut self) -> Result<(), Error> {
        self.send_receive(ServedShMemRequest::PreFork())?;
        Ok(())
    }

    fn post_fork(&mut self, is_child: bool) -> Result<(), Error> {
        if is_child {
            // After fork, only the parent keeps the join handle.
            if let ShMemService::Started { bg_thread, .. } = &self.service {
                bg_thread.lock().unwrap().join_handle = None;
            }
            // After fork, the child needs to reconnect as to not share the fds with the parent.
            self.stream = UnixStream::connect_addr(&service_addr()?)?;
            let (id, _) = self.send_receive(ServedShMemRequest::PostForkChildHello(self.id))?;
            self.id = id;
        }
        Ok(())
    }

    fn release_shmem(&mut self, map: &mut Self::ShMem) {
        if self.about_to_restart {
            return;
        }
        let Some(inner) = map.inner.take() else {
            return;
        };

        let (refcount, _) = self
            .send_receive(ServedShMemRequest::Deregister(map.server_fd))
            .expect("Could not communicate with ServedShMem server!");
        if refcount == 1 {
            ManuallyDrop::into_inner(inner);
        }
    }
}

/// A request sent to the [`ShMem`] server to receive a fd to a shared map
#[derive(Debug, Copy, Clone, Serialize, Deserialize)]
pub enum ServedShMemRequest {
    /// Register a new map with a given size.
    NewMap(usize),
    /// Another client already has a map with this description mapped.
    ExistingMap(ShMemDescription),
    /// A client tells us it unregisters the previously allocated map
    Deregister(i32),
    /// A message that tells us hello, and optionally which other client we were created from, we
    /// return a client id.
    Hello(),
    /// A client tells us that it's about to fork. Already clone all of the maps now so that they will be available by the time the child sends a [`ServedShMemRequest::PostForkChildHello`] request.
    PreFork(),
    /// The client's child re-registers with us after it forked.
    PostForkChildHello(i32),
    /// The `ShMem` Service should exit. This is sually sent internally on `drop`, but feel free to do whatever with it?
    Exit,
}

/// Client side communicating with the [`ShMemServiceThread`]
#[derive(Debug)]
struct SharedShMemClient<SHM> {
    stream: UnixStream,
    maps: HashMap<i32, Vec<Rc<RefCell<SHM>>>>,
}

impl<SHM> SharedShMemClient<SHM> {
    fn new(stream: UnixStream) -> Self {
        Self {
            stream,
            maps: HashMap::new(),
        }
    }
}

/// Response from Server to Client
#[derive(Debug)]
enum ServedShMemResponse<SHM> {
    Mapping(Rc<RefCell<SHM>>),
    Id(i32),
    RefCount(u32),
}

/// Report the status of the [`ShMem`] background thread start status
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum ShMemServiceStatus {
    Starting,
    Started,
    Failed,
}

/// The [`ShMemService`] is a service handing out [`ShMem`] pages via unix domain sockets.
/// It is mainly used and needed on Android.
#[derive(Debug, Clone)]
pub enum ShMemService<SP> {
    /// A started service
    Started {
        /// The background thread
        bg_thread: Arc<Mutex<ShMemServiceThread>>,
        /// The phantom data
        phantom: PhantomData<SP>,
    },
    /// A failed service
    Failed {
        /// The error message
        err_msg: String,
        /// The phantom data
        phantom: PhantomData<SP>,
    },
}

/// Wrapper for the service background thread.
/// When this is dropped, the background thread will get killed and joined.
#[derive(Debug)]
pub struct ShMemServiceThread {
    join_handle: Option<JoinHandle<Result<(), Error>>>,
}

impl Drop for ShMemServiceThread {
    fn drop(&mut self) {
        if let Some(handle) = self.join_handle.take() {
            let mut running = SHMEM_SERVICE_RUNNING
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            log::info!("Stopping ShMemService");
            if let Ok(addr) = service_addr()
                && let Ok(stream) = UnixStream::connect_addr(&addr)
            {
                if let Err(err) = send_request(&stream, &ServedShMemRequest::Exit) {
                    log::warn!("Failed to send bye-message to ShMemService: {err}");
                } else {
                    match handle.join() {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => log::warn!("ShMemService thread error: {err}"),
                        Err(err) => log::warn!("Failed to join ShMemService thread: {err:?}"),
                    }
                }
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            remove_socket_file();

            *running = false;
        }
    }
}

impl<SP> ShMemService<SP>
where
    SP: ShMemProvider,
{
    /// Create a new [`ShMemService`], then listen and service incoming connections in a new thread.
    /// Returns [`ShMemService::Failed`] on error.
    #[must_use]
    pub fn start() -> Self {
        if env::var_os(AFL_SHMEM_SERVICE_STARTED).is_some() {
            return Self::Failed {
                err_msg: "ShMemService already started".to_string(),
                phantom: PhantomData,
            };
        }
        let mut running = SHMEM_SERVICE_RUNNING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *running {
            return Self::Failed {
                err_msg: "ShMemService already started".to_string(),
                phantom: PhantomData,
            };
        }

        let syncpair = Arc::new((Mutex::new(ShMemServiceStatus::Starting), Condvar::new()));
        let childsyncpair = Arc::clone(&syncpair);
        let join_handle = thread::spawn(move || {
            let mut worker = match ServedShMemServiceWorker::<SP::ShMem, SP>::new() {
                Ok(worker) => worker,
                Err(e) => {
                    // Make sure the parent processes can continue
                    let (lock, cvar) = &*childsyncpair;
                    *lock.lock().unwrap() = ShMemServiceStatus::Failed;
                    cvar.notify_one();

                    log::error!("Error creating ShMemService: {e:?}");
                    return Err(e);
                }
            };
            match worker.listen(&childsyncpair) {
                Err(e) => {
                    log::error!("Error spawning ShMemService: {e:?}");
                    Err(e)
                }
                _ => Ok(()),
            }
        });

        let (lock, cvar) = &*syncpair;
        let mut success = lock.lock().unwrap();
        while *success == ShMemServiceStatus::Starting {
            success = cvar.wait(success).unwrap();
        }

        let status = *success;
        match status {
            ShMemServiceStatus::Starting => panic!("Unreachable"),
            ShMemServiceStatus::Started => {
                *running = true;
                log::info!("Started ShMem Service");
                Self::Started {
                    bg_thread: Arc::new(Mutex::new(ShMemServiceThread {
                        join_handle: Some(join_handle),
                    })),
                    phantom: PhantomData,
                }
            }
            ShMemServiceStatus::Failed => {
                // We ignore errors as multiple threads may call start.
                let err = join_handle.join();
                let err = err.expect("Failed to join ShMemService thread!");
                let err = err.expect_err("Expected service start to have failed, but it didn't?");

                Self::Failed {
                    err_msg: format!("{err}"),
                    phantom: PhantomData,
                }
            }
        }
    }
}

/// The struct for the worker, handling incoming requests for [`ShMem`].
#[expect(clippy::type_complexity)]
struct ServedShMemServiceWorker<SHM, SP> {
    provider: SP,
    clients: HashMap<RawFd, SharedShMemClient<SHM>>,
    /// Maps from a pre-fork (parent) client id to its cloned maps.
    forking_clients: HashMap<RawFd, HashMap<i32, Vec<Rc<RefCell<SHM>>>>>,
    all_shmems: HashMap<i32, Weak<RefCell<SHM>>>,
}

impl<SHM, SP> ServedShMemServiceWorker<SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    /// Create a new [`ShMemService`]
    fn new() -> Result<Self, Error> {
        Ok(Self {
            provider: SP::new()?,
            clients: HashMap::new(),
            all_shmems: HashMap::new(),
            forking_clients: HashMap::new(),
        })
    }

    fn upgrade_shmem_with_id(&mut self, description_id: i32) -> Rc<RefCell<SHM>> {
        self.all_shmems
            .get_mut(&description_id)
            .unwrap()
            .clone()
            .upgrade()
            .unwrap()
    }

    /// Read and handle the client request, send the answer over unix fd.
    fn handle_request(&mut self, client_id: RawFd) -> Result<ServedShMemResponse<SHM>, Error> {
        let request = self.read_request(client_id)?;

        // log::trace!("got ashmem client: {}, request:{:?}", client_id, request);

        // Handle the client request
        match request {
            ServedShMemRequest::Hello() => Ok(ServedShMemResponse::Id(client_id)),
            ServedShMemRequest::PreFork() => {
                // We clone the provider already, waiting for it to reconnect [`PostFork`].
                // That wa, even if the parent dies before the child sends its `PostFork`, we should be good.
                // See issue https://github.com/AFLplusplus/LibAFL/issues/276
                //let forking_client = self.clients[&client_id].maps.clone();
                self.forking_clients
                    .insert(client_id, self.clients[&client_id].maps.clone());
                // Technically, no need to send the client_id here but it keeps the code easier.

                /*
                // remove temporarily
                let client = self.clients.remove(&client_id);
                let mut forking_shmems = HashMap::new();
                for (id, map) in client.as_ref().unwrap().maps.iter() {
                    forking_shmems.insert(*id, map.clone());
                }
                self.forking_clients.insert(client_id, forking_shmems);
                self.clients.insert(client_id, client.unwrap());
                */

                Ok(ServedShMemResponse::Id(client_id))
            }
            ServedShMemRequest::PostForkChildHello(other_id) => {
                let client = self.clients.get_mut(&client_id).unwrap();
                client.maps = self.forking_clients.remove(&other_id).unwrap();
                Ok(ServedShMemResponse::Id(client_id))
            }
            ServedShMemRequest::NewMap(map_size) => {
                let new_shmem = self.provider.new_shmem(map_size)?;
                let description = new_shmem.description();
                let new_rc = Rc::new(RefCell::new(new_shmem));
                self.all_shmems
                    .insert(description.id.into(), Rc::downgrade(&new_rc));
                Ok(ServedShMemResponse::Mapping(new_rc))
            }
            ServedShMemRequest::ExistingMap(description) => {
                let client = self.clients.get_mut(&client_id).unwrap();

                if description.id.is_empty() {
                    return Err(Error::illegal_state(
                        "Received empty ShMemId from unix shmem client. Are the shmem limits set correctly? Did a client crash?",
                    ));
                }

                let description_id: i32 = description.id.into();

                if !self.all_shmems.contains_key(&description_id) {
                    // We should never get here, but it may happen if the OS ran out of shmem pages at some point//reached limits.
                    return Err(Error::illegal_state(format!(
                        "Client wanted to read from existing map with id {description_id}/{description:?}, but it was not allocated by this shmem server. Are the shmem limits set correctly? Did a client crash?"
                    )));
                }

                if client.maps.contains_key(&description_id) {
                    // Using let else here as self needs to be accessed in the else branch.
                    #[expect(clippy::option_if_let_else)]
                    Ok(ServedShMemResponse::Mapping(
                        match client
                            .maps
                            .get_mut(&description_id)
                            .as_mut()
                            .unwrap()
                            .first()
                            .as_mut()
                        {
                            Some(map) => map.clone(),
                            _ => self.upgrade_shmem_with_id(description_id),
                        },
                    ))
                } else {
                    Ok(ServedShMemResponse::Mapping(
                        self.upgrade_shmem_with_id(description_id),
                    ))
                }
            }
            ServedShMemRequest::Deregister(map_id) => {
                let client = self.clients.get_mut(&client_id).unwrap();
                let maps = client.maps.entry(map_id).or_default();
                if maps.is_empty() {
                    Ok(ServedShMemResponse::RefCount(0_u32))
                } else {
                    Ok(ServedShMemResponse::RefCount(
                        Rc::strong_count(&maps.pop().unwrap()) as u32,
                    ))
                }
            }
            ServedShMemRequest::Exit => {
                log::info!("ShMemService - Exiting");
                // stopping the server
                Err(Error::shutting_down())
            }
        }
        // log::info!("send ashmem client: {}, response: {:?}", client_id, &response);
    }

    fn read_request(&mut self, client_id: RawFd) -> Result<ServedShMemRequest, Error> {
        // Maximum size, in bytes, we are willing to allocate for a single
        // incoming request. Guards against a peer sending a bogus/huge size
        // prefix and forcing an oversized allocation before any real data
        // has been validated.
        const MAX_REQUEST_LEN: u32 = 128 * 1024 * 1024;

        let client = self.clients.get_mut(&client_id).unwrap();

        // Always receive one be u32 of size, then the command.
        let mut size_bytes = [0_u8; 4];
        client.stream.read_exact(&mut size_bytes)?;
        let size = u32::from_be_bytes(size_bytes);

        if size > MAX_REQUEST_LEN {
            return Err(Error::illegal_state(format!(
                "Refusing to allocate {size} bytes for an incoming shmem service request (max {MAX_REQUEST_LEN})"
            )));
        }

        let mut bytes = vec![0; size as usize];
        client.stream.read_exact(&mut bytes)?;
        let request: ServedShMemRequest = postcard::from_bytes(&bytes)?;

        Ok(request)
    }
    fn handle_client(&mut self, client_id: RawFd) -> Result<(), Error> {
        let response = self.handle_request(client_id)?;

        match response {
            ServedShMemResponse::Mapping(mapping) => {
                let id = mapping.as_ref().borrow().id();
                let server_fd = crate::parse_shmem_id_i32(id)?;
                let client = self.clients.get_mut(&client_id).unwrap();
                send_msg(&client.stream, &id.id, &[server_fd])?;
                client.maps.entry(server_fd).or_default().push(mapping);
            }
            ServedShMemResponse::Id(id) => {
                let client = self.clients.get_mut(&client_id).unwrap();
                send_msg(&client.stream, &ShMemId::from_int(id).id, &[])?;
            }
            ServedShMemResponse::RefCount(refcount) => {
                let payload = ShMemId::from_string(&refcount.to_string());
                let client = self.clients.get_mut(&client_id).unwrap();
                send_msg(&client.stream, &payload.id, &[])?;
            }
        }
        Ok(())
    }

    /// Listen on the service address for new connections and serve them.
    fn listen(
        &mut self,
        syncpair: &Arc<(Mutex<ShMemServiceStatus>, Condvar)>,
    ) -> Result<(), Error> {
        let addr = service_addr()?;
        let bind_res = UnixListener::bind_addr(&addr);
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let bind_res = match bind_res {
            Err(err)
                if err.kind() == io::ErrorKind::AddrInUse
                    && UnixStream::connect_addr(&addr)
                        .is_err_and(|e| e.kind() == io::ErrorKind::ConnectionRefused) =>
            {
                remove_socket_file();
                UnixListener::bind_addr(&addr)
            }
            other => other,
        };
        let listener = match bind_res {
            Ok(listener) => listener,
            Err(err) => {
                let (lock, cvar) = &**syncpair;
                *lock.lock().unwrap() = ShMemServiceStatus::Failed;
                cvar.notify_one();

                return Err(Error::unknown(format!(
                    "The ShMem server appears to already be running. We are probably a client. Error: {err:?}"
                )));
            }
        };

        let mut poll_fds: Vec<PollFd> = vec![PollFd::new(
            listener.as_fd(),
            PollFlags::POLLIN | PollFlags::POLLRDNORM | PollFlags::POLLRDBAND,
        )];

        let (lock, cvar) = &**syncpair;
        *lock.lock().unwrap() = ShMemServiceStatus::Started;
        cvar.notify_one();

        loop {
            match poll(&mut poll_fds, PollTimeout::NONE) {
                Ok(num_fds) if num_fds > 0 => (),
                Ok(_) => continue,
                Err(e) => {
                    log::error!("Error polling for activity: {e:?}");
                    continue;
                }
            }
            let copied_poll_fds: Vec<PollFd> = poll_fds.clone();
            for poll_fd in copied_poll_fds {
                let revents = poll_fd.revents().expect("revents should not be None");
                let raw_polled_fd = poll_fd.as_fd().as_raw_fd();
                if revents.contains(PollFlags::POLLHUP) {
                    poll_fds.remove(poll_fds.iter().position(|item| *item == poll_fd).unwrap());
                    self.clients.remove(&raw_polled_fd);
                } else if revents.contains(PollFlags::POLLIN) {
                    if self.clients.contains_key(&raw_polled_fd) {
                        match self.handle_client(raw_polled_fd) {
                            Ok(()) => (),
                            Err(e) => {
                                log::info!("Ignoring failed read from client {e:?} {poll_fd:?}");
                            }
                        }
                    } else {
                        let (stream, _addr) = match listener.accept() {
                            Ok(stream_val) => stream_val,
                            Err(e) => {
                                log::error!("Error accepting client: {e:?}");
                                continue;
                            }
                        };
                        #[cfg(target_vendor = "apple")]
                        if let Err(e) = set_nosigpipe(&stream) {
                            log::error!("Error setting SO_NOSIGPIPE on client socket: {e:?}");
                            continue;
                        }

                        log::info!("Received connection from {_addr:?}");

                        let pollfd = PollFd::new(
                            // # Safety
                            // Going through a raw fd will make `PollFd::new` ignore the lifetime of our stream.
                            // As of nix 0.27, the `PollFd` is safer, in that it checks the lifetime of the given stream.
                            // We did not develop this server with that new constraint in mind, but it is upheld by our code.
                            unsafe { BorrowedFd::borrow_raw(stream.as_raw_fd()) },
                            PollFlags::POLLIN | PollFlags::POLLRDNORM | PollFlags::POLLRDBAND,
                        );

                        let client = SharedShMemClient::new(stream);

                        poll_fds.push(pollfd);
                        let client_id = client.stream.as_raw_fd();
                        self.clients.insert(client_id, client);
                        match self.handle_client(client_id) {
                            Ok(()) => (),
                            Err(Error::ShuttingDown) => {
                                log::info!("Shutting down");
                                return Ok(());
                            }
                            Err(e) => {
                                log::info!("Ignoring failed read from client {e:?}");
                            }
                        }
                    }
                } else {
                    //log::warn!("Unknown revents flags: {:?}", revents);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs::File,
        io::{Read, Write},
        os::{fd::AsRawFd, unix::net::UnixStream},
    };

    use nix::{
        fcntl::{FcntlArg, FdFlag, fcntl},
        unistd::pipe,
    };

    use super::{ShMemId, recv_exact_fd, send_msg};

    #[test]
    fn scm_rights_roundtrip_split_and_eof() {
        let (tx, rx) = UnixStream::pair().unwrap();
        let (pr, pw) = pipe().unwrap();
        let id = ShMemId::from_int(42);
        send_msg(&tx, &id.id, &[pr.as_raw_fd()]).unwrap();
        drop(pr);

        let mut buf = [0_u8; 20];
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
        assert!(recv_exact_fd(&rx, &mut [0_u8; 20]).is_err());
        drop(tx);
        drop(rx);
        for r in reads {
            fcntl(&r, FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK)).unwrap();
            assert_eq!(File::from(r).read(&mut [0_u8; 1]).unwrap(), 0);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[serial_test::serial]
    fn served_memfd_end_to_end() {
        use crate::{ShMem, ShMemProvider, unix_shmem::memfd::MemfdShMemProvider};
        let mut sp1 = super::ServedShMemProvider::<MemfdShMemProvider>::new().unwrap();
        let mut sp2 = super::ServedShMemProvider::<MemfdShMemProvider>::new().unwrap();
        let mut m1 = sp1.new_shmem(4096).unwrap();
        m1[..4].copy_from_slice(b"ABXY");
        let mut m2 = sp2.shmem_from_id_and_size(m1.id(), 4096).unwrap();
        assert_eq!(&m2[..4], b"ABXY");
        sp1.release_shmem(&mut m1);
        sp2.release_shmem(&mut m2);
    }
}
