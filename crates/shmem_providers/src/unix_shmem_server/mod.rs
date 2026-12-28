/*!
On `Android`, we can only share maps between processes by serializing fds over sockets.
On `MacOS`, we cannot rely on reference counting for Maps.
Hence, the `unix_shmem_server` keeps track of existing maps, creates new maps for clients,
and forwards them over unix domain sockets.
*/

use alloc::{
    rc::{Rc, Weak},
    sync::{Arc, Weak as ArcWeak},
};
#[cfg(feature = "std")]
use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use core::{
    cell::RefCell,
    ffi::CStr,
    fmt::Debug,
    marker::PhantomData,
    mem::{self, ManuallyDrop, size_of},
    num::NonZeroU64,
    ops::{Deref, DerefMut},
    ptr::{self, NonNull},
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
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{Error, ShMem, ShMemAlignedWord, ShMemId, ShMemProvider};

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

/// Upper bound on serialized `postcard` frame payloads in either direction (requests and replies).
const MAX_FRAME_LEN: u32 = 4096;
/// Radix used to encode monotonic `NonZeroU64` map IDs inside a NUL-terminated [`ShMemId`].
const MAP_ID_RADIX: u32 = 16;

// Every `u64` formatted in `MAP_ID_RADIX` must fit in `ShMemId` with a trailing NUL byte.
const _: () = assert!(u64::MAX.ilog(MAP_ID_RADIX as u64) as usize + 1 < ShMemId::LEN);

type ClientMaps<SHM> = HashMap<NonZeroU64, Vec<Rc<RefCell<SHM>>>>;

/// Wire reply sent from [`ShMemService`] to [`ServedShMemProvider`].
#[derive(Debug, Clone, Serialize, Deserialize)]
enum ServedShMemReply {
    Map(NonZeroU64),
    ClientId(i32),
    Ack,
}

type WireReply = Result<ServedShMemReply, String>;

struct FramedMsg<T> {
    msg: T,
    fd: Option<OwnedFd>,
}

#[inline]
const fn format_map_id(map_id: NonZeroU64) -> ShMemId {
    let radix = MAP_ID_RADIX as u64;
    let mut val = map_id.get();
    let mut id = [0_u8; ShMemId::LEN];
    let mut pos = val.ilog(radix) as usize + 1;
    while pos > 0 {
        pos -= 1;
        let digit = (val % radix) as u32;
        id[pos] = char::from_digit(digit, MAP_ID_RADIX).expect("digit < MAP_ID_RADIX") as u8;
        val /= radix;
    }
    ShMemId { id }
}

fn parse_map_id(id: ShMemId) -> Result<NonZeroU64, Error> {
    let cstr = CStr::from_bytes_until_nul(&id.id).map_err(|_| {
        Error::illegal_argument(format!("Invalid non-NUL-terminated ShMemId {id:?}"))
    })?;
    let s = cstr
        .to_str()
        .map_err(|_| Error::illegal_argument(format!("Invalid UTF-8 in ShMemId {id:?}")))?;
    let raw = u64::from_str_radix(s, MAP_ID_RADIX)
        .map_err(|_| Error::illegal_argument(format!("Invalid served ShMemId {s:?}")))?;
    let val = NonZeroU64::new(raw)
        .ok_or_else(|| Error::illegal_argument(format!("Invalid zero served ShMemId {id:?}")))?;
    // Require canonical lowercase hex (no `+`, uppercase, leading zeros, or trailing bytes)
    // so distinct `ShMemId` byte patterns cannot alias the same served mapping.
    if format_map_id(val) != id {
        return Err(Error::illegal_argument(format!(
            "Non-canonical served ShMemId {id:?}"
        )));
    }
    Ok(val)
}

fn send_framed<T: Serialize>(stream: &UnixStream, msg: &T, fds: &[RawFd]) -> Result<(), Error> {
    let mut frame = postcard::to_extend(msg, vec![0_u8; size_of::<u32>()])?;
    let body_len = frame.len() - size_of::<u32>();
    let len = u32::try_from(body_len).map_err(|err| {
        Error::illegal_argument(format!("Shmem service frame length overflows u32: {err}"))
    })?;
    if len > MAX_FRAME_LEN {
        return Err(Error::illegal_argument(format!(
            "Shmem service frame length {len} exceeds max {MAX_FRAME_LEN}"
        )));
    }
    frame[..size_of::<u32>()].copy_from_slice(&len.to_be_bytes());
    send_msg(stream, &frame, fds)
}

fn send_err_reply(stream: &UnixStream, err: &Error) -> Result<(), Error> {
    // Reserve room for postcard's `Result::Err` discriminant and worst-case LEB128 `u32` length.
    const LEB128_BITS_PER_BYTE: usize = 7;
    const ERR_OVERHEAD: usize =
        size_of::<u8>() + (u32::BITS as usize).div_ceil(LEB128_BITS_PER_BYTE);
    let mut msg = err.to_string();
    msg.truncate(msg.floor_char_boundary(MAX_FRAME_LEN as usize - ERR_OVERHEAD));
    send_framed(stream, &WireReply::Err(msg), &[])
}

/// Receive one length-prefixed `postcard` frame and at most one `SCM_RIGHTS` fd attached to it.
fn recv_framed<T: DeserializeOwned>(mut stream: &UnixStream) -> Result<FramedMsg<T>, Error> {
    let mut len_bytes = [0_u8; size_of::<u32>()];
    let fd = recv_exact_fd(stream, &mut len_bytes)?;
    let len = u32::from_be_bytes(len_bytes);
    if len > MAX_FRAME_LEN {
        return Err(Error::illegal_state(format!(
            "Refusing to allocate {len} bytes for shmem service frame (max {MAX_FRAME_LEN})"
        )));
    }
    let mut body = vec![0_u8; len as usize];
    stream.read_exact(&mut body)?;
    Ok(FramedMsg {
        msg: postcard::from_bytes(&body)?,
        fd,
    })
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

/// The service thread of this process, shared by all of its providers.
struct LocalService {
    /// Stays `true` until the thread has fully stopped, so it outlasts the last strong `thread` ref.
    running: bool,
    thread: ArcWeak<Mutex<ShMemServiceThread>>,
}

/// Serializes in-process [`ShMemService`] startup and teardown.
static LOCAL_SERVICE: Mutex<LocalService> = Mutex::new(LocalService {
    running: false,
    thread: ArcWeak::new(),
});

/// Notified once a stopping service has released the service address.
static LOCAL_SERVICE_STOPPED: Condvar = Condvar::new();

///     s out served shared maps, as used on Android.
#[derive(Debug)]
pub struct ServedShMemProvider<SP> {
    stream: UnixStream,
    inner: SP,
    id: i32,
    /// PID that owns `stream`; updated on `post_fork(true)` after reconnecting.
    owner_pid: u32,
    /// A referencde to the [`ShMemService`] backing this provider.
    /// It will be started only once for all processes and providers.
    service: ShMemService<SP>,
    about_to_restart: bool,
    /// Set if a framing or I/O error may have left `stream` desynchronized.
    poisoned: bool,
}

/// [`ShMem`] that got served from a [`ShMemService`] via domain sockets and can now be used in this program.
/// It works around Android's lack of "proper" shared maps.
#[derive(Debug, Clone)]
pub struct ServedShMem<SHM> {
    inner: Option<ManuallyDrop<SHM>>,
    map_id: NonZeroU64,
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
        format_map_id(self.map_id)
    }

    fn map_size(&self) -> usize {
        self.inner.as_ref().map_or(0, |shm| SHM::map_size(shm))
    }

    fn as_raw_ptr(&self) -> *const u8 {
        self.inner.as_ref().map_or_else(
            || {
                NonNull::<ShMemAlignedWord>::dangling()
                    .as_ptr()
                    .cast_const()
                    .cast()
            },
            |shm| SHM::as_raw_ptr(shm),
        )
    }

    fn as_raw_mut_ptr(&mut self) -> *mut u8 {
        self.inner.as_mut().map_or_else(
            || NonNull::<ShMemAlignedWord>::dangling().as_ptr().cast(),
            |shm| SHM::as_raw_mut_ptr(shm),
        )
    }
}

impl<SP> ServedShMemProvider<SP> {
    /// Send a request to the server, and wait for a response
    fn send_receive(
        &mut self,
        request: ServedShMemRequest,
    ) -> Result<FramedMsg<ServedShMemReply>, Error> {
        if self.poisoned {
            return Err(Error::illegal_state(
                "ServedShMemProvider stream is poisoned after a prior protocol or I/O error",
            ));
        }
        // Mark poisoned until a complete, valid response frame is read.
        self.poisoned = true;
        send_framed(&self.stream, &request, &[])?;
        let framed: FramedMsg<WireReply> = recv_framed(&self.stream)?;
        self.poisoned = false;
        match framed.msg {
            Ok(msg) => Ok(FramedMsg { msg, fd: framed.fd }),
            Err(err_msg) => Err(Error::illegal_state(err_msg)),
        }
    }

    fn send_receive_client_id(&mut self, request: ServedShMemRequest) -> Result<i32, Error> {
        match self.send_receive(request)?.msg {
            ServedShMemReply::ClientId(id) => Ok(id),
            other => Err(Error::illegal_state(format!(
                "Unexpected shmem server reply (expected ClientId, got {other:?})"
            ))),
        }
    }

    fn deregister_best_effort(&mut self, map_id: NonZeroU64) {
        if let Err(err) = self.send_receive(ServedShMemRequest::Deregister(map_id)) {
            log::warn!("Failed to deregister ServedShMem {map_id:x} from server: {err}");
        }
    }

    fn attach_received_map(
        &mut self,
        resp: FramedMsg<ServedShMemReply>,
        size: usize,
        op: &str,
    ) -> Result<ServedShMem<SP::ShMem>, Error>
    where
        SP: ShMemProvider,
    {
        let ServedShMemReply::Map(map_id) = resp.msg else {
            return Err(Error::illegal_state(format!(
                "Unexpected shmem server reply for {op}: {:?}",
                resp.msg
            )));
        };
        let attach_res = match resp.fd {
            // fd-backed `ShMemProvider::shmem_from_id_and_size` duplicates the fd with
            // `F_DUPFD_CLOEXEC`, so `client_fd` is always dropped here.
            Some(client_fd) => self
                .inner
                .shmem_from_id_and_size(ShMemId::from_int(client_fd.as_raw_fd()), size),
            None => Err(Error::illegal_state(format!(
                "Shmem server did not send an fd for {op}"
            ))),
        };
        match attach_res {
            Ok(shm) => Ok(ServedShMem {
                inner: Some(ManuallyDrop::new(shm)),
                map_id,
            }),
            Err(err) => {
                self.deregister_best_effort(map_id);
                Err(err)
            }
        }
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
    /// Opens a new connection (and distinct server-side client ID) to the [`ShMemService`].
    ///
    /// Because map registrations are tracked per client connection, a bare [`ServedShMem`] must be
    /// released through the same [`ServedShMemProvider`] instance that created or opened it (or
    /// wrap the provider in [`crate::RcShMemProvider`] to share one connection).
    fn clone(&self) -> Self {
        let mut cloned = Self::new().unwrap();
        // Keep `self`'s live service handle if `Self::new()` returned `Failed` (e.g. when
        // `AFL_SHMEM_SERVICE_STARTED` is set), without replacing a `Started` handle in `cloned`.
        if matches!(cloned.service, ShMemService::Failed { .. })
            && matches!(self.service, ShMemService::Started { .. })
        {
            cloned.service = self.service.clone();
        }
        cloned
    }
}

impl<SP> ShMemProvider for ServedShMemProvider<SP>
where
    SP: ShMemProvider,
{
    type ShMem = ServedShMem<SP::ShMem>;

    /// Connect to the server and return a new [`ServedShMemProvider`].
    /// Joins an existing in-process [`ShMemService`], or tries to start one if none is running yet.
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
            owner_pid: std::process::id(),
            service,
            about_to_restart: false,
            poisoned: false,
        };
        res.id = res.send_receive_client_id(ServedShMemRequest::Hello())?;
        Ok(res)
    }

    fn new_shmem(&mut self, map_size: usize) -> Result<Self::ShMem, Error> {
        let resp = self.send_receive(ServedShMemRequest::NewMap(map_size))?;
        self.attach_received_map(resp, map_size, "NewMap")
    }

    fn shmem_from_id_and_size(&mut self, id: ShMemId, size: usize) -> Result<Self::ShMem, Error> {
        let map_id = parse_map_id(id)?;
        let resp = self.send_receive(ServedShMemRequest::ExistingMap(map_id))?;
        self.attach_received_map(resp, size, "ExistingMap")
    }

    fn pre_fork(&mut self) -> Result<(), Error> {
        self.send_receive(ServedShMemRequest::PreFork())?;
        Ok(())
    }

    fn post_fork(&mut self, is_child: bool) -> Result<(), Error> {
        if is_child {
            // After fork, only the parent keeps the join handle; forget it instead of dropping so
            // the child does not call `pthread_detach` on the parent's `pthread_t`.
            if let ShMemService::Started { bg_thread, .. } = &self.service {
                mem::forget(bg_thread.lock().unwrap().join_handle.take());
            }
            // After fork, the child needs to reconnect as to not share the fds with the parent.
            self.stream = UnixStream::connect_addr(&service_addr()?)?;
            self.owner_pid = std::process::id();
            self.poisoned = false;
            self.id =
                self.send_receive_client_id(ServedShMemRequest::PostForkChildHello(self.id))?;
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

        // Always drop this client's own local mapping and fd; the server holds the
        // owning handle until the last client deregisters.
        drop(ManuallyDrop::into_inner(inner));
        // Skip deregistration in a forked child that has not reconnected via `post_fork(true)` so
        // it cannot drop the parent's registration or desynchronize the inherited socket.
        if self.owner_pid == std::process::id() {
            self.deregister_best_effort(map.map_id);
        }
    }
}

/// A request sent to the [`ShMem`] server to receive a fd to a shared map
#[derive(Debug, Copy, Clone, Serialize, Deserialize)]
pub enum ServedShMemRequest {
    /// Register a new map with a given size.
    NewMap(usize),
    /// Another client already has a map with this monotonic ID mapped.
    ExistingMap(NonZeroU64),
    /// A client tells us it unregisters the previously allocated map by its monotonic ID.
    Deregister(NonZeroU64),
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
    maps: ClientMaps<SHM>,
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
    Mapping {
        map_id: NonZeroU64,
        mapping: Rc<RefCell<SHM>>,
    },
    Id(i32),
    Deregistered,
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
    owner_pid: u32,
}

impl Drop for ShMemServiceThread {
    fn drop(&mut self) {
        // In a forked child that did not call `post_fork(true)`, the service thread does not
        // exist in this process and the socket belongs to the parent; never stop the parent's
        // service or hang trying to join a nonexistent thread.
        if std::process::id() != self.owner_pid {
            // Forget rather than drop to avoid calling `pthread_detach` on the parent's `pthread_t`.
            mem::forget(self.join_handle.take());
            return;
        }
        let mut service = LOCAL_SERVICE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // `None` in forked children, where the service belongs to the parent.
        if let Some(handle) = self.join_handle.take() {
            log::info!("Stopping ShMemService");
            if let Ok(addr) = service_addr()
                && let Ok(stream) = UnixStream::connect_addr(&addr)
            {
                if let Err(err) = send_framed(&stream, &ServedShMemRequest::Exit, &[]) {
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
        }
        service.running = false;
        service.thread = ArcWeak::new();
        LOCAL_SERVICE_STOPPED.notify_all();
    }
}

impl<SP> ShMemService<SP>
where
    SP: ShMemProvider,
{
    /// Join the [`ShMemService`] of this process, or start one that serves connections in a new thread.
    /// It stops once the last [`ShMemService::Started`] handle is dropped.
    /// Returns [`ShMemService::Failed`] on error, or if another process already runs the service.
    #[must_use]
    pub fn start() -> Self {
        if env::var_os(AFL_SHMEM_SERVICE_STARTED).is_some() {
            return Self::Failed {
                err_msg: "ShMemService already started".to_string(),
                phantom: PhantomData,
            };
        }
        let mut service = LOCAL_SERVICE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while service.running {
            if let Some(bg_thread) = service.thread.upgrade() {
                return Self::Started {
                    bg_thread,
                    phantom: PhantomData,
                };
            }
            // The last handle is gone but its service is still stopping.
            service = LOCAL_SERVICE_STOPPED
                .wait(service)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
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
                log::info!("Started ShMem Service");
                let bg_thread = Arc::new(Mutex::new(ShMemServiceThread {
                    join_handle: Some(join_handle),
                    owner_pid: std::process::id(),
                }));
                service.running = true;
                service.thread = Arc::downgrade(&bg_thread);
                Self::Started {
                    bg_thread,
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
struct ServedShMemServiceWorker<SHM, SP> {
    provider: SP,
    clients: HashMap<RawFd, SharedShMemClient<SHM>>,
    /// Maps from a pre-fork (parent) client id to its cloned maps.
    forking_clients: HashMap<RawFd, ClientMaps<SHM>>,
    all_shmems: HashMap<NonZeroU64, Weak<RefCell<SHM>>>,
    next_map_id: NonZeroU64,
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
            next_map_id: NonZeroU64::MIN,
        })
    }

    fn client_mut(&mut self, client_id: RawFd) -> Result<&mut SharedShMemClient<SHM>, Error> {
        self.clients
            .get_mut(&client_id)
            .ok_or_else(|| Error::illegal_state(format!("Unknown shmem client {client_id}")))
    }

    fn release_mapping(&mut self, map_id: NonZeroU64, mapping: Rc<RefCell<SHM>>) {
        if let Some(cell) = Rc::into_inner(mapping) {
            let mut shm = cell.into_inner();
            self.provider.release_shmem(&mut shm);
            self.all_shmems.remove(&map_id);
        }
    }

    fn drop_and_prune_maps(&mut self, maps: ClientMaps<SHM>) {
        for (map_id, handles) in maps {
            for mapping in handles {
                self.release_mapping(map_id, mapping);
            }
        }
    }

    fn remove_client(&mut self, client_id: RawFd) {
        if let Some(client) = self.clients.remove(&client_id) {
            let maps = client.maps;
            drop(client.stream);
            self.drop_and_prune_maps(maps);
        }
    }

    fn upgrade_shmem_with_id(&mut self, map_id: NonZeroU64) -> Option<Rc<RefCell<SHM>>> {
        let upgraded = self.all_shmems.get(&map_id)?.upgrade();
        if upgraded.is_none() {
            self.all_shmems.remove(&map_id);
        }
        upgraded
    }

    /// Process a decoded client request.
    fn process_request(
        &mut self,
        client_id: RawFd,
        request: ServedShMemRequest,
    ) -> Result<ServedShMemResponse<SHM>, Error> {
        match request {
            ServedShMemRequest::Hello() => Ok(ServedShMemResponse::Id(client_id)),
            ServedShMemRequest::PreFork() => {
                // Clone the client's maps before `fork` so they stay alive even if the parent
                // exits before the child sends `PostForkChildHello` (issue #276).
                let cloned = self.client_mut(client_id)?.maps.clone();
                if let Some(replaced) = self.forking_clients.insert(client_id, cloned) {
                    self.drop_and_prune_maps(replaced);
                }
                Ok(ServedShMemResponse::Id(client_id))
            }
            ServedShMemRequest::PostForkChildHello(other_id) => {
                if !self.clients.contains_key(&client_id) {
                    return Err(Error::illegal_state(format!(
                        "Unknown shmem client {client_id}"
                    )));
                }
                let forked_maps = self.forking_clients.remove(&other_id).ok_or_else(|| {
                    Error::illegal_state(format!(
                        "No pending pre-fork maps found for parent client {other_id}"
                    ))
                })?;
                let prev = mem::replace(&mut self.client_mut(client_id)?.maps, forked_maps);
                self.drop_and_prune_maps(prev);
                Ok(ServedShMemResponse::Id(client_id))
            }
            ServedShMemRequest::NewMap(map_size) => {
                let map_id = self.next_map_id;
                let next_id = map_id.checked_add(1).ok_or_else(|| {
                    Error::illegal_state("ShMemService exhausted monotonic map IDs")
                })?;
                let new_shmem = self.provider.new_shmem(map_size)?;
                self.next_map_id = next_id;
                let new_rc = Rc::new(RefCell::new(new_shmem));
                self.all_shmems.insert(map_id, Rc::downgrade(&new_rc));
                Ok(ServedShMemResponse::Mapping {
                    map_id,
                    mapping: new_rc,
                })
            }
            ServedShMemRequest::ExistingMap(map_id) => {
                let mapping = self.upgrade_shmem_with_id(map_id).ok_or_else(|| {
                    Error::illegal_state(format!(
                        "Client requested existing map {map_id:x}, which is unknown or already released"
                    ))
                })?;
                Ok(ServedShMemResponse::Mapping { map_id, mapping })
            }
            ServedShMemRequest::Deregister(map_id) => {
                let removed = {
                    let client = self.client_mut(client_id)?;
                    let Some(maps) = client.maps.get_mut(&map_id) else {
                        return Ok(ServedShMemResponse::Deregistered);
                    };
                    let popped = maps.pop();
                    if maps.is_empty() {
                        client.maps.remove(&map_id);
                    }
                    popped
                };
                if let Some(removed) = removed {
                    self.release_mapping(map_id, removed);
                }
                Ok(ServedShMemResponse::Deregistered)
            }
            ServedShMemRequest::Exit => {
                log::info!("ShMemService - Exiting");
                Err(Error::shutting_down())
            }
        }
    }

    fn handle_client(&mut self, client_id: RawFd) -> Result<(), Error> {
        let request: ServedShMemRequest = recv_framed(&self.client_mut(client_id)?.stream)?.msg;
        let response = match self.process_request(client_id, request) {
            Ok(response) => response,
            Err(Error::ShuttingDown) => return Err(Error::ShuttingDown),
            Err(err) => {
                log::debug!("ShMemService request from client {client_id} failed: {err}");
                return send_err_reply(&self.client_mut(client_id)?.stream, &err);
            }
        };

        match response {
            ServedShMemResponse::Mapping { map_id, mapping } => {
                let raw_id = mapping.as_ref().borrow().id();
                let server_fd = match crate::parse_shmem_id_i32(raw_id) {
                    Ok(fd) => fd,
                    Err(err) => {
                        self.release_mapping(map_id, mapping);
                        return send_err_reply(&self.client_mut(client_id)?.stream, &err);
                    }
                };
                let client = self.client_mut(client_id)?;
                if let Err(err) = send_framed(
                    &client.stream,
                    &WireReply::Ok(ServedShMemReply::Map(map_id)),
                    &[server_fd],
                ) {
                    self.release_mapping(map_id, mapping);
                    return Err(err);
                }
                client.maps.entry(map_id).or_default().push(mapping);
            }
            ServedShMemResponse::Id(id) => {
                send_framed(
                    &self.client_mut(client_id)?.stream,
                    &WireReply::Ok(ServedShMemReply::ClientId(id)),
                    &[],
                )?;
            }
            ServedShMemResponse::Deregistered => {
                send_framed(
                    &self.client_mut(client_id)?.stream,
                    &WireReply::Ok(ServedShMemReply::Ack),
                    &[],
                )?;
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
                if revents.intersects(PollFlags::POLLHUP | PollFlags::POLLERR | PollFlags::POLLNVAL)
                    && self.clients.contains_key(&raw_polled_fd)
                {
                    poll_fds.retain(|item| item.as_fd().as_raw_fd() != raw_polled_fd);
                    self.remove_client(raw_polled_fd);
                } else if revents.contains(PollFlags::POLLIN) {
                    let active_client_id = if self.clients.contains_key(&raw_polled_fd) {
                        raw_polled_fd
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
                            // `stream` stays open inside `self.clients` for as long as `pollfd`
                            // remains in `poll_fds`; both are removed together on disconnect.
                            unsafe { BorrowedFd::borrow_raw(stream.as_raw_fd()) },
                            PollFlags::POLLIN | PollFlags::POLLRDNORM | PollFlags::POLLRDBAND,
                        );
                        let client = SharedShMemClient::new(stream);
                        let client_id = client.stream.as_raw_fd();
                        poll_fds.push(pollfd);
                        self.clients.insert(client_id, client);
                        client_id
                    };
                    match self.handle_client(active_client_id) {
                        Ok(()) => (),
                        Err(Error::ShuttingDown) => {
                            log::info!("Shutting down");
                            return Ok(());
                        }
                        Err(e) => {
                            log::info!(
                                "Disconnecting shmem client {active_client_id} after error: {e:?}"
                            );
                            poll_fds.retain(|item| item.as_fd().as_raw_fd() != active_client_id);
                            self.remove_client(active_client_id);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
