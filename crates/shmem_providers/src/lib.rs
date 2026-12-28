//! A generic shared memory region to be used by any functions (queues or feedbacks
//! too.)
#![doc = include_str!("../README.md")]
/*! */
#![cfg_attr(feature = "document-features", doc = document_features::document_features!())]
#![no_std]
#![cfg_attr(not(test), warn(
    missing_debug_implementations,
    missing_docs,
    //trivial_casts,
    trivial_numeric_casts,
    unused_extern_crates,
    unused_import_braces,
    unused_qualifications,
    //unused_results
))]
#![cfg_attr(test, deny(
    missing_debug_implementations,
    missing_docs,
    //trivial_casts,
    trivial_numeric_casts,
    unused_extern_crates,
    unused_import_braces,
    unused_qualifications,
    unused_must_use,
    //unused_results
))]
#![cfg_attr(
    test,
    deny(
        bad_style,
        dead_code,
        improper_ctypes,
        non_shorthand_field_patterns,
        overflowing_literals,
        path_statements,
        patterns_in_fns_without_body,
        unconditional_recursion,
        unused,
        unused_allocation,
        unused_comparisons,
        unused_parens,
        while_true
    )
)]

#[cfg(feature = "std")]
#[macro_use]
extern crate std;
#[doc(hidden)]
pub extern crate alloc;

pub use libafl_core::Error;

#[cfg(all(unix, feature = "std"))]
pub mod pipes;
#[cfg(all(feature = "std", unix, not(target_os = "haiku")))]
pub mod unix_shmem_server;

#[cfg(feature = "alloc")]
use alloc::{rc::Rc, string::ToString, vec::Vec};
#[cfg(feature = "alloc")]
use core::{cell::RefCell, fmt, fmt::Display};
use core::{
    fmt::Debug,
    mem::size_of,
    ops::{Deref, DerefMut},
};
#[cfg(feature = "std")]
use std::env;
#[cfg(all(unix, feature = "std", not(target_os = "haiku")))]
use std::io::Read;
#[cfg(all(feature = "std", not(target_os = "haiku")))]
use std::io::Write;

use serde::{Deserialize, Serialize};
#[cfg(all(
    feature = "std",
    unix,
    not(any(target_os = "android", target_os = "haiku"))
))]
pub use unix_shmem::{MmapShMem, MmapShMemProvider};
#[cfg(all(feature = "std", unix, not(target_os = "haiku")))]
pub use unix_shmem::{UnixShMem, UnixShMemProvider};
#[cfg(all(windows, feature = "std"))]
pub use win32_shmem::{Win32ShMem, Win32ShMemProvider};

#[cfg(all(unix, feature = "std", not(target_os = "haiku")))]
use crate::pipes::Pipe;
#[cfg(all(feature = "std", unix, not(target_os = "haiku")))]
pub use crate::unix_shmem_server::{ServedShMem, ServedShMemProvider, ShMemService};

/// The standard sharedmem provider
#[cfg(all(windows, feature = "std"))]
pub type StdShMemProvider = Win32ShMemProvider;
/// The standard sharedmem
#[cfg(all(windows, feature = "std"))]
pub type StdShMem = Win32ShMem;

/// The standard sharedmem
#[cfg(all(target_os = "android", feature = "std"))]
pub type StdShMem = RcShMem<
    ServedShMem<unix_shmem::ashmem::AshmemShMem>,
    ServedShMemProvider<unix_shmem::ashmem::AshmemShMemProvider>,
>;

/// The standard sharedmem provider
#[cfg(all(target_os = "android", feature = "std"))]
pub type StdShMemProvider =
    RcShMemProvider<ServedShMemProvider<unix_shmem::ashmem::AshmemShMemProvider>>;

/// The standard sharedmem service
#[cfg(all(target_os = "android", feature = "std"))]
pub type StdShMemService = ShMemService<unix_shmem::ashmem::AshmemShMemProvider>;

/// The standard sharedmem
#[cfg(all(feature = "std", target_vendor = "apple"))]
pub type StdShMem = RcShMem<ServedShMem<MmapShMem>, ServedShMemProvider<MmapShMemProvider>>;

/// The standard sharedmem provider
#[cfg(all(feature = "std", target_vendor = "apple"))]
pub type StdShMemProvider = RcShMemProvider<ServedShMemProvider<MmapShMemProvider>>;
#[cfg(all(feature = "std", target_vendor = "apple"))]
/// The standard sharedmem service
pub type StdShMemService = ShMemService<MmapShMemProvider>;

/// The default [`ShMem`].
#[cfg(all(
    feature = "std",
    unix,
    not(any(target_os = "android", target_vendor = "apple", target_os = "haiku"))
))]
pub type StdShMem = UnixShMem;
/// The default [`ShMemProvider`] for this os.
#[cfg(all(
    feature = "std",
    unix,
    not(any(target_os = "android", target_vendor = "apple", target_os = "haiku"))
))]
pub type StdShMemProvider = UnixShMemProvider;
/// The standard sharedmem service
#[cfg(any(
    not(any(target_os = "android", target_vendor = "apple", target_os = "haiku")),
    not(feature = "std")
))]
pub type StdShMemService = DummyShMemService;

// for unix only
/// The standard served shmem provider
#[cfg(all(target_os = "android", feature = "std"))]
pub type StdServedShMemProvider =
    RcShMemProvider<ServedShMemProvider<unix_shmem::ashmem::AshmemShMemProvider>>;
/// The standard served shmem provider
#[cfg(all(feature = "std", target_vendor = "apple"))]
pub type StdServedShMemProvider = RcShMemProvider<ServedShMemProvider<MmapShMemProvider>>;
/// The standard served shmem provider
#[cfg(all(
    feature = "std",
    unix,
    not(any(target_os = "android", target_vendor = "apple", target_os = "haiku"))
))]
pub type StdServedShMemProvider = RcShMemProvider<ServedShMemProvider<MmapShMemProvider>>;

/// Minimum base-pointer alignment (in bytes) guaranteed by every [`ShMem`] implementation.
///
/// Explicitly `8` rather than `align_of::<u64>()` because 32-bit targets such as `i686` have
/// `align_of::<u64>() == 4` while `align_of::<AtomicU64>() == 8`.
pub const SHMEM_ALIGN: usize = 8;

const _: () = assert!(SHMEM_ALIGN >= align_of::<u64>());

/// Storage unit aligned to [`SHMEM_ALIGN`] on every target, including 32-bit `i686`.
#[cfg(feature = "alloc")]
#[derive(Debug, Copy, Clone, Default)]
#[repr(C, align(8))]
pub(crate) struct ShMemAlignedWord(u64);

#[cfg(feature = "alloc")]
const _: () = assert!(
    align_of::<ShMemAlignedWord>() == SHMEM_ALIGN && size_of::<ShMemAlignedWord>() == SHMEM_ALIGN
);

/// Suffix appended to an environment variable name when storing a [`ShMemDescription`]'s byte size.
#[cfg(feature = "std")]
const ENV_SIZE_SUFFIX: &str = "_SIZE";

/// Description of a shared map.
/// May be used to restore the map by id.
#[derive(Debug, Copy, Clone, Serialize, Deserialize)]
pub struct ShMemDescription {
    /// Size of this map
    pub size: usize,
    /// Id of this map
    pub id: ShMemId,
}

impl ShMemDescription {
    /// Create a description from a `id_str` and a `size`.
    #[must_use]
    pub fn from_string_and_size(id_str: &str, size: usize) -> Self {
        Self {
            size,
            id: ShMemId::from_string(id_str),
        }
    }

    /// Read a [`ShMemDescription`] previously stored in environment variables under `env_name`.
    #[cfg(feature = "std")]
    pub fn from_env(env_name: &str) -> Result<Self, Error> {
        let map_shm_str = env::var(env_name)?;
        let id = ShMemId::try_from_str(&map_shm_str)?;
        let size = env::var(format!("{env_name}{ENV_SIZE_SUFFIX}"))?.parse::<usize>()?;
        Ok(Self { size, id })
    }

    /// Write this description to environment variables under `env_name`.
    ///
    /// # Safety
    /// Writes to env variables and may only be done single-threaded.
    #[cfg(feature = "std")]
    pub unsafe fn write_to_env(&self, env_name: &str) {
        let map_size_env = format!("{env_name}{ENV_SIZE_SUFFIX}");
        // # Safety
        // Caller guarantees single-threaded environment access.
        unsafe {
            env::set_var(env_name, self.id.to_string());
            env::set_var(map_size_env, format!("{}", self.size));
        }
    }

    /// Remove the environment variables written by [`Self::write_to_env`] for `env_name`.
    ///
    /// # Safety
    /// Modifies env variables and may only be done single-threaded.
    #[cfg(feature = "std")]
    pub unsafe fn remove_from_env(env_name: &str) {
        let map_size_env = format!("{env_name}{ENV_SIZE_SUFFIX}");
        // # Safety
        // Caller guarantees single-threaded environment access.
        unsafe {
            env::remove_var(env_name);
            env::remove_var(map_size_env);
        }
    }
}

/// The id describing shared memory for the current provider
///
/// An id associated with a given shared memory mapping ([`ShMem`]), which can be used to
/// establish shared-mappings between processes.
/// Id is a file descriptor if you use `MmapShMem` or `AshmemShMem`.
/// That means you have to use shmem server to access to the shmem segment from other processes in these cases.
/// On the other hand, id is a unique identifier if you use `CommonUnixShMem` or `Win32ShMem`.
/// In these two cases, you can use shmat(id) or `OpenFileMappingA`(id) to gain access to the shmem
#[derive(Debug, Copy, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
pub struct ShMemId {
    id: [u8; Self::LEN],
}

impl ShMemId {
    /// Length in bytes of the NUL-terminated backing buffer of a [`ShMemId`].
    pub const LEN: usize = 20;

    /// Create a new id from a fixed-size string/bytes array
    /// It should contain a valid cstring.
    #[must_use]
    pub fn from_array(array: &[u8; Self::LEN]) -> Self {
        Self { id: *array }
    }

    /// Try to create a new id from a bytes string.
    /// The slice must have a length of at least [`Self::LEN`] bytes and contain a valid cstring.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, Error> {
        Ok(Self::from_array(&slice[0..Self::LEN].try_into()?))
    }

    /// Try to create a NUL-terminated [`ShMemId`] from `val`, failing if it does not fit with a
    /// trailing NUL byte or contains an interior NUL byte.
    pub fn try_from_str(val: &str) -> Result<Self, Error> {
        let bytes = val.as_bytes();
        if bytes.len() >= Self::LEN {
            return Err(Error::illegal_argument(
                "ShMemId string exceeds maximum NUL-terminated length",
            ));
        }
        if bytes.contains(&0) {
            return Err(Error::illegal_argument(
                "ShMemId string contains an interior NUL byte",
            ));
        }
        let mut id = [0_u8; Self::LEN];
        id[..bytes.len()].copy_from_slice(bytes);
        Ok(Self { id })
    }

    /// Create a new id from an int
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn from_int(val: i32) -> Self {
        Self::from_string(&val.to_string())
    }

    /// Create a new id from a string
    #[must_use]
    pub fn from_string(val: &str) -> Self {
        let mut slice: [u8; Self::LEN] = [0; Self::LEN];
        for (i, val) in val.as_bytes().iter().enumerate() {
            slice[i] = *val;
        }
        Self { id: slice }
    }

    /// Returns `true` if this `ShMemId` has an empty backing slice.
    /// If this is the case something went wrong, and this `ShMemId` may not be read from.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.id[0] == 0
    }

    /// Get the id as a fixed-length slice
    #[must_use]
    pub const fn as_array(&self) -> &[u8; Self::LEN] {
        &self.id
    }

    /// Returns the first null-byte in or the end of the buffer
    #[must_use]
    pub fn null_pos(&self) -> usize {
        self.id.iter().position(|&c| c == 0).unwrap()
    }

    /// Returns a `str` representation of this [`ShMemId`]
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.id[..self.null_pos()]).unwrap()
    }
}

impl Deref for ShMemId {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.id
    }
}

#[cfg(feature = "alloc")]
impl From<ShMemId> for i32 {
    fn from(id: ShMemId) -> i32 {
        id.as_str().parse().unwrap()
    }
}

#[cfg(all(unix, feature = "std", not(target_os = "haiku")))]
pub(crate) fn parse_shmem_id_i32(id: ShMemId) -> Result<i32, Error> {
    core::ffi::CStr::from_bytes_until_nul(&id.id)
        .ok()
        .and_then(|c| c.to_str().ok())
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| Error::illegal_argument(format!("Invalid ShMemId {id:?}")))
}

/// Duplicate a borrowed file descriptor with `FD_CLOEXEC` so each fd-backed [`ShMem`]
/// handle owns an independent descriptor and cannot double-close a caller's fd on drop.
#[cfg(all(unix, feature = "std", not(target_os = "haiku")))]
pub(crate) fn dup_fd_cloexec(fd: i32) -> Result<i32, Error> {
    if fd < 0 {
        return Err(Error::illegal_argument(format!("Invalid negative fd {fd}")));
    }
    // # Safety
    // `F_DUPFD_CLOEXEC` only inspects the descriptor number `fd` and returns `-1` if invalid.
    let duped = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duped == -1 {
        return Err(Error::last_os_error(format!(
            "Failed to duplicate shmem fd {fd}"
        )));
    }
    Ok(duped)
}

#[cfg(feature = "alloc")]
impl Display for ShMemId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// A [`ShMem`] is an interface to shared maps.
///
/// They are the backbone of `llmp` for inter-process communication.
/// All you need for scaling on a new target is to implement this interface, as well as the respective [`ShMemProvider`].
///
/// # Safety
/// Implementors of [`ShMem`] **must** ensure that the start address of the underlying memory buffer
/// (`self.as_ptr()`) is aligned to at least 8 bytes (preferably page-aligned).
///
/// Higher-level messaging layers like LLMP place C-repr headers containing 64-bit atomic types
/// (`LlmpPage`, `LlmpMsg`) directly at the start of the shared memory page. Unaligned buffers
/// will lead to Undefined Behavior and hardware alignment faults on architectures like ARM.
/// Moving `Self` or calling [`ShMem::id`] must not change `as_ptr()`/`len()` or invalidate
/// pointers derived from `as_mut_ptr()` / [`ShMem::as_raw_mut_ptr`].
///
/// The default implementations of [`ShMem::map_size`], [`ShMem::as_raw_ptr`], and
/// [`ShMem::as_raw_mut_ptr`] delegate to [`Deref`]/[`DerefMut`] for backwards compatibility,
/// which creates a slice reference over the whole mapping and can invalidate previously
/// derived raw pointers or alias concurrent writes. Custom implementations should override
/// all three to return their stored length and pointer directly whenever callers may hold
/// raw pointers or share the mapping concurrently (all in-tree implementations do).
pub unsafe trait ShMem: Sized + Debug + DerefMut<Target = [u8]> {
    /// Get the id of this shared memory mapping
    fn id(&self) -> ShMemId;

    /// Get the size of this shared memory mapping in bytes without dereferencing it.
    ///
    /// The default calls `self.len()` through [`Deref`] for backwards compatibility;
    /// implementors should override this to return their stored size directly so calling
    /// [`Self::description`], `write_to_env`, or [`ShMemProvider::clone_ref`] does not
    /// create a shared `&[u8]` over a live mapping.
    fn map_size(&self) -> usize {
        self.len()
    }

    /// Get a raw const pointer to the start of the mapping without forming a `&[u8]` slice.
    ///
    /// The default calls `self.as_ptr()` through [`Deref`] for backwards compatibility;
    /// implementors should override this to return their stored pointer directly when the
    /// mapping may be accessed concurrently or via previously derived mutable pointers.
    fn as_raw_ptr(&self) -> *const u8 {
        self.as_ptr()
    }

    /// Get a raw mutable pointer to the start of the mapping without forming a `&mut [u8]` slice.
    ///
    /// The default calls `self.as_mut_ptr()` through [`DerefMut`] for backwards compatibility;
    /// implementors should override this to return their stored pointer directly when the
    /// mapping may be accessed concurrently by another thread or process.
    fn as_raw_mut_ptr(&mut self) -> *mut u8 {
        self.as_mut_ptr()
    }

    /// Returns `true` when this handle created the underlying segment and no other mapping or
    /// handle currently references it.
    ///
    /// # Synchronization Contract (for `unsafe impl ShMem`)
    ///
    /// Returning `true` must:
    /// 1. Synchronize-with (`Acquire`) all prior detaches/drops of other handles to the segment,
    ///    so the caller may safely reuse and write the backing memory without racing with prior
    ///    readers.
    /// 2. Participate in a single total order (e.g., a shared mutex/kernel lock, or `SeqCst`
    ///    fences) with concurrent [`ShMemProvider::shmem_from_id_and_size`] attaches, so a
    ///    `Release` atomic store performed before `is_sole_mapping()` is visible to any attach
    ///    ordered after it.
    ///
    /// Defaults to `false`. Implemented for Linux System V `unix_shmem::UnixShMem` via
    /// `shmctl(IPC_STAT)` (`shm_nattch == 1`), where Linux serializes `shmctl`, `shmat`, and
    /// `shmdt` under the segment's `shm_perm.lock`.
    #[inline]
    fn is_sole_mapping(&self) -> bool {
        false
    }

    /// Makes this process responsible for removing the shared memory from the OS, for example after
    /// a restart. Does nothing for providers that do not track an owner.
    #[inline]
    fn take_ownership(&mut self) {}

    /// Leaves removing the shared memory from the OS to another process, so dropping this only
    /// detaches from it. Does nothing for providers that do not track an owner.
    #[inline]
    fn release_ownership(&mut self) {}

    /// Removes the shared memory from the OS if this process owns it, but keeps it mapped. The
    /// memory is freed once all processes detached. Does nothing for providers that do not support
    /// this.
    #[inline]
    fn unlink_backing(&mut self) {}

    /// Convert to a ptr of a given type, checking the size and alignment.
    /// If the map is too small or unaligned for `T`, returns `None`
    fn as_ptr_of<T: Sized>(&self) -> Option<*const T> {
        if self.map_size() < size_of::<T>() {
            return None;
        }
        let ptr = self.as_raw_ptr().cast::<T>();
        ptr.is_aligned().then_some(ptr)
    }

    /// Convert to a mut ptr of a given type, checking the size and alignment.
    /// If the map is too small or unaligned for `T`, returns `None`
    fn as_mut_ptr_of<T: Sized>(&mut self) -> Option<*mut T> {
        if self.map_size() < size_of::<T>() {
            return None;
        }
        let ptr = self.as_raw_mut_ptr().cast::<T>();
        ptr.is_aligned().then_some(ptr)
    }

    /// Get the description of the shared memory mapping
    fn description(&self) -> ShMemDescription {
        ShMemDescription {
            size: self.map_size(),
            id: self.id(),
        }
    }

    /// Write this map's config to env
    ///
    /// # Safety
    /// Writes to env variables and may only be done single-threaded.
    #[cfg(feature = "std")]
    unsafe fn write_to_env(&self, env_name: &str) -> Result<(), Error> {
        // # Safety
        // Caller guarantees single-threaded environment access.
        unsafe { self.description().write_to_env(env_name) };
        Ok(())
    }
}

/// A [`ShMemProvider`] provides access to shared maps.
///
/// They are the backbone of `llmp` for inter-process communication.
/// All you need for scaling on a new target is to implement this interface, as well as the respective [`ShMem`].
///
/// # Alignment Guarantee
/// Implementations of [`ShMemProvider`] must produce [`ShMem`] maps whose base pointers are aligned
/// to at least 8 bytes.
pub trait ShMemProvider: Clone + Default + Debug {
    /// The actual shared map handed out by this [`ShMemProvider`].
    type ShMem: ShMem;

    /// Create a new instance of the provider
    fn new() -> Result<Self, Error>;

    /// Create a new shared memory mapping
    fn new_shmem(&mut self, map_size: usize) -> Result<Self::ShMem, Error>;

    /// Get a mapping given its id and size
    fn shmem_from_id_and_size(&mut self, id: ShMemId, size: usize) -> Result<Self::ShMem, Error>;

    /// Create a new shared memory mapping to hold an object of the given type, and initializes it with the given value.
    fn new_on_shmem<T: Sized + 'static>(&mut self, value: T) -> Result<Self::ShMem, Error> {
        let mut shmem = self.uninit_on_shmem::<T>()?;
        let ptr = shmem.as_mut_ptr_of::<T>().ok_or_else(|| {
            Error::illegal_state(
                "Shared memory mapping is too small or insufficiently aligned for T",
            )
        })?;
        // # Safety
        // `as_mut_ptr_of::<T>` verified `shmem.len() >= size_of::<T>()` and `ptr.is_aligned()`,
        // and `shmem` uniquely owns this newly allocated mapping.
        unsafe { ptr.write_volatile(value) };
        Ok(shmem)
    }

    /// Create a new shared memory mapping to hold an object of the given type, and initializes it with the given value.
    fn uninit_on_shmem<T: Sized + 'static>(&mut self) -> Result<Self::ShMem, Error> {
        self.new_shmem(size_of::<T>())
    }

    /// Get a mapping given a description
    fn shmem_from_description(
        &mut self,
        description: ShMemDescription,
    ) -> Result<Self::ShMem, Error> {
        self.shmem_from_id_and_size(description.id, description.size)
    }

    /// Create a new sharedmap reference from an existing `id` and `map_size`
    fn clone_ref(&mut self, mapping: &Self::ShMem) -> Result<Self::ShMem, Error> {
        self.shmem_from_id_and_size(mapping.id(), mapping.map_size())
    }

    /// Reads an existing map config from env vars, then maps it
    #[cfg(feature = "std")]
    fn existing_from_env(&mut self, env_name: &str) -> Result<Self::ShMem, Error> {
        self.shmem_from_description(ShMemDescription::from_env(env_name)?)
    }

    /// This method should be called before a fork or a thread creation event, allowing the [`ShMemProvider`] to
    /// get ready for a potential reset of thread specific info, and for potential reconnects.
    /// Make sure to call [`Self::post_fork()`] after threading!
    fn pre_fork(&mut self) -> Result<(), Error> {
        // do nothing
        Ok(())
    }

    /// This method should be called after a fork or after cloning/a thread creation event, allowing the [`ShMemProvider`] to
    /// reset thread specific info, and potentially reconnect.
    /// Make sure to call [`Self::pre_fork()`] before threading!
    fn post_fork(&mut self, _is_child: bool) -> Result<(), Error> {
        // do nothing
        Ok(())
    }

    /// Release the resources associated with the given [`ShMem`]
    fn release_shmem(&mut self, _shmem: &mut Self::ShMem) {
        // do nothing
    }
}

/// An [`ShMemProvider`] that does not provide any [`ShMem`].
///
/// This is mainly for testing and type magic.
/// The resulting [`NopShMem`] is backed by a simple byte buffer to do some simple non-shared things with.
/// Calling [`NopShMemProvider::shmem_from_id_and_size`] will return new maps for the same id every time.
///
/// # Note
/// If you just want a simple shared memory implementation, use [`StdShMemProvider`] instead.
#[cfg(feature = "alloc")]
#[derive(Debug, Copy, Clone, Default)]
pub struct NopShMemProvider;

#[cfg(feature = "alloc")]
impl ShMemProvider for NopShMemProvider {
    type ShMem = NopShMem;

    fn new() -> Result<Self, Error> {
        Ok(Self)
    }

    fn new_shmem(&mut self, map_size: usize) -> Result<Self::ShMem, Error> {
        self.shmem_from_id_and_size(ShMemId::default(), map_size)
    }

    fn shmem_from_id_and_size(
        &mut self,
        id: ShMemId,
        map_size: usize,
    ) -> Result<Self::ShMem, Error> {
        let word_count = map_size.div_ceil(size_of::<ShMemAlignedWord>());
        // Allocate via `new_zeroed_slice` so the allocator can use `calloc` / zeroed OS pages
        // instead of eagerly filling each `ShMemAlignedWord` (which does not hit `vec!`'s zero
        // specialization).
        // # Safety
        // `ShMemAlignedWord` is `#[repr(C, align(8))]` wrapping a single `u64`, so all-zero bytes
        // are a valid initialized value with no padding.
        let buf = unsafe {
            alloc::boxed::Box::<[ShMemAlignedWord]>::new_zeroed_slice(word_count).assume_init()
        }
        .into_vec();
        Ok(NopShMem { id, buf, map_size })
    }
}

/// An [`ShMem`] that does not have any mem nor share anything.
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, Default)]
pub struct NopShMem {
    id: ShMemId,
    buf: Vec<ShMemAlignedWord>,
    map_size: usize,
}

// # Safety
// `NopShMem` allocates a `Vec<ShMemAlignedWord>` buffer aligned to `SHMEM_ALIGN` (including on
// 32-bit targets where `align_of::<u64>() == 4`), fulfilling the `ShMem` alignment guarantee.
#[cfg(feature = "alloc")]
unsafe impl ShMem for NopShMem {
    fn id(&self) -> ShMemId {
        self.id
    }

    fn map_size(&self) -> usize {
        self.map_size
    }

    fn as_raw_ptr(&self) -> *const u8 {
        self.buf.as_ptr().cast::<u8>()
    }

    fn as_raw_mut_ptr(&mut self) -> *mut u8 {
        self.buf.as_mut_ptr().cast::<u8>()
    }
}

#[cfg(feature = "alloc")]
impl DerefMut for NopShMem {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // # Safety
        // `self.buf` holds `self.map_size.div_ceil(8)` initialized `u64`s (or 0 when
        // `map_size == 0`), so the byte pointer is non-null, aligned, and valid for `map_size`.
        unsafe {
            core::slice::from_raw_parts_mut(self.buf.as_mut_ptr().cast::<u8>(), self.map_size)
        }
    }
}

#[cfg(feature = "alloc")]
impl Deref for NopShMem {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        // # Safety
        // `self.buf` holds `self.map_size.div_ceil(8)` initialized `u64`s (or 0 when
        // `map_size == 0`), so the byte pointer is non-null, aligned, and valid for `map_size`.
        unsafe { core::slice::from_raw_parts(self.buf.as_ptr().cast::<u8>(), self.map_size) }
    }
}

/// A Handle Counted shared map,
/// that can use internal mutability.
/// Useful if the `ShMemProvider` needs to keep local state.
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, Default)]
pub struct RcShMem<SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    internal: SHM,
    provider: Rc<RefCell<SP>>,
}

// # Safety
// `RcShMem` delegates memory access to the underlying `SHM: ShMem` instance, which guarantees 8-byte alignment.
#[cfg(feature = "alloc")]
unsafe impl<SP> ShMem for RcShMem<SP::ShMem, SP>
where
    SP: ShMemProvider,
{
    fn id(&self) -> ShMemId {
        self.internal.id()
    }

    fn map_size(&self) -> usize {
        SP::ShMem::map_size(&self.internal)
    }

    fn as_raw_ptr(&self) -> *const u8 {
        SP::ShMem::as_raw_ptr(&self.internal)
    }

    fn as_raw_mut_ptr(&mut self) -> *mut u8 {
        SP::ShMem::as_raw_mut_ptr(&mut self.internal)
    }

    #[inline]
    fn is_sole_mapping(&self) -> bool {
        SP::ShMem::is_sole_mapping(&self.internal)
    }

    #[inline]
    fn take_ownership(&mut self) {
        SP::ShMem::take_ownership(&mut self.internal);
    }

    #[inline]
    fn release_ownership(&mut self) {
        SP::ShMem::release_ownership(&mut self.internal);
    }

    #[inline]
    fn unlink_backing(&mut self) {
        SP::ShMem::unlink_backing(&mut self.internal);
    }
}

#[cfg(feature = "alloc")]
impl<SHM, SP> Deref for RcShMem<SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.internal
    }
}

#[cfg(feature = "alloc")]
impl<SHM, SP> DerefMut for RcShMem<SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.internal
    }
}

#[cfg(feature = "alloc")]
impl<SHM, SP> Drop for RcShMem<SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    fn drop(&mut self) {
        self.provider.borrow_mut().release_shmem(&mut self.internal);
    }
}

#[cfg(all(unix, feature = "std", not(target_os = "haiku")))]
#[derive(Debug, Default)]
struct RcShMemForkSync {
    depth: usize,
    child_parent_pipe: Option<Pipe>,
    parent_child_pipe: Option<Pipe>,
}

/// A Handle Counted `ShMemProvider`,
/// that can use internal mutability.
/// Useful if the `ShMemProvider` needs to keep local state.
#[derive(Debug, Clone)]
#[cfg(all(unix, feature = "std", not(target_os = "haiku")))]
pub struct RcShMemProvider<SP> {
    /// The wrapped [`ShMemProvider`].
    internal: Rc<RefCell<SP>>,
    /// Shared fork synchronization state across clones of the same [`RcShMemProvider`].
    fork_sync: Rc<RefCell<RcShMemForkSync>>,
}

#[cfg(all(unix, feature = "std", not(target_os = "haiku")))]
impl<SP> ShMemProvider for RcShMemProvider<SP>
where
    SP: ShMemProvider + Debug,
{
    type ShMem = RcShMem<SP::ShMem, SP>;

    fn new() -> Result<Self, Error> {
        Ok(Self {
            internal: Rc::new(RefCell::new(SP::new()?)),
            fork_sync: Rc::new(RefCell::new(RcShMemForkSync::default())),
        })
    }

    fn new_shmem(&mut self, map_size: usize) -> Result<Self::ShMem, Error> {
        Ok(Self::ShMem {
            internal: self.internal.borrow_mut().new_shmem(map_size)?,
            provider: self.internal.clone(),
        })
    }

    fn shmem_from_id_and_size(&mut self, id: ShMemId, size: usize) -> Result<Self::ShMem, Error> {
        Ok(Self::ShMem {
            internal: self
                .internal
                .borrow_mut()
                .shmem_from_id_and_size(id, size)?,
            provider: self.internal.clone(),
        })
    }

    fn release_shmem(&mut self, map: &mut Self::ShMem) {
        self.internal.borrow_mut().release_shmem(&mut map.internal);
    }

    fn clone_ref(&mut self, mapping: &Self::ShMem) -> Result<Self::ShMem, Error> {
        Ok(Self::ShMem {
            internal: self.internal.borrow_mut().clone_ref(&mapping.internal)?,
            provider: self.internal.clone(),
        })
    }

    /// This method should be called before a fork or a thread creation event, allowing the [`ShMemProvider`] to
    /// get ready for a potential reset of thread specific info, and for potential reconnects.
    fn pre_fork(&mut self) -> Result<(), Error> {
        let mut sync = self.fork_sync.borrow_mut();
        if sync.depth == 0 {
            let child_parent = Pipe::new()?;
            let parent_child = Pipe::new()?;
            self.internal.borrow_mut().pre_fork()?;
            sync.child_parent_pipe = Some(child_parent);
            sync.parent_child_pipe = Some(parent_child);
        }
        sync.depth += 1;
        Ok(())
    }

    /// After fork, make sure everything gets set up correctly internally.
    fn post_fork(&mut self, is_child: bool) -> Result<(), Error> {
        let (mut parent_child_pipe, mut child_parent_pipe) = {
            let mut sync = self.fork_sync.borrow_mut();
            if sync.depth == 0 {
                return Err(Error::illegal_state(
                    "Unexpected `post_fork()` without matching `pre_fork()` in RcShMemProvider"
                        .to_string(),
                ));
            }
            sync.depth -= 1;
            if sync.parent_child_pipe.is_none() && sync.child_parent_pipe.is_none() {
                // A sibling clone already synchronized the shared provider for this fork.
                return Ok(());
            }
            (sync.parent_child_pipe.take(), sync.child_parent_pipe.take())
        };
        if is_child {
            if let Some(pipe) = parent_child_pipe.as_mut() {
                pipe.close_write_end();
            }
            if let Some(pipe) = child_parent_pipe.as_mut() {
                pipe.close_read_end();
            }
            Self::pipe_await(&mut parent_child_pipe)?;
        } else if let Some(pipe) = child_parent_pipe.as_mut() {
            // Keep the read end of `parent_child_pipe` open: if `fork()` failed, there is no other
            // reader, and `pipe_set` would raise `SIGPIPE`. `pipe_await` then returns an error.
            pipe.close_write_end();
        }
        self.internal.borrow_mut().post_fork(is_child)?;
        if is_child {
            Self::pipe_set(&mut child_parent_pipe)?;
        } else {
            Self::pipe_set(&mut parent_child_pipe)?;
            Self::pipe_await(&mut child_parent_pipe)?;
        }
        Ok(())
    }
}

#[cfg(all(unix, feature = "std", not(target_os = "haiku")))]
impl<SP> RcShMemProvider<SP> {
    /// "set" the "latch"
    /// (we abuse `pipes` as `semaphores`, as they don't need an additional shared mem region.)
    fn pipe_set(pipe: &mut Option<Pipe>) -> Result<(), Error> {
        match pipe {
            Some(pipe) => {
                let ok = [0_u8; 4];
                pipe.write_all(&ok)?;
                Ok(())
            }
            None => Err(Error::illegal_state(
                "Unexpected `None` Pipe in RcShMemProvider! Missing pre_fork()?".to_string(),
            )),
        }
    }

    /// "await" the "latch"
    fn pipe_await(pipe: &mut Option<Pipe>) -> Result<(), Error> {
        match pipe {
            Some(pipe) => {
                let ok = [0_u8; 4];
                let mut ret = ok;
                pipe.read_exact(&mut ret)?;
                if ret == ok {
                    Ok(())
                } else {
                    Err(Error::unknown(format!(
                        "Wrong result read from pipe! Expected 0, got {ret:?}"
                    )))
                }
            }
            None => Err(Error::illegal_state(
                "Unexpected `None` Pipe in RcShMemProvider! Missing pre_fork()?".to_string(),
            )),
        }
    }
}

#[cfg(all(unix, feature = "std", not(target_os = "haiku")))]
impl<SP> Default for RcShMemProvider<SP>
where
    SP: ShMemProvider,
{
    fn default() -> Self {
        Self::new().unwrap()
    }
}

#[cfg(all(unix, feature = "std", not(target_os = "haiku")))]
impl<SP> RcShMemProvider<ServedShMemProvider<SP>> {
    /// Forward to `ServedShMemProvider::on_restart`
    pub fn on_restart(&mut self) {
        self.internal.borrow_mut().on_restart();
    }
}

/// A Unix sharedmem implementation.
///
/// On Android, this is partially reused to wrap `AshmemShMem`,
/// Although for an [`ServedShMemProvider`] using a unix domain socket
/// Is needed on top.
#[cfg(all(unix, feature = "std", not(target_os = "haiku")))]
pub mod unix_shmem {
    /// Mmap [`ShMem`] for Unix
    #[cfg(not(target_os = "android"))]
    pub use default::{MAX_MMAP_FILENAME_LEN, MAX_MMAP_NAME_BYTES, MmapShMem, MmapShMemProvider};

    #[cfg(doc)]
    use crate::ShMem;

    /// Shared memory provider for Android, allocating and forwarding maps over unix domain sockets.
    #[cfg(target_os = "android")]
    pub type UnixShMemProvider = ashmem::AshmemShMemProvider;
    /// Shared memory for Android
    #[cfg(target_os = "android")]
    pub type UnixShMem = ashmem::AshmemShMem;
    /// Shared memory Provider for Unix
    #[cfg(not(target_os = "android"))]
    pub type UnixShMemProvider = default::CommonUnixShMemProvider;
    /// Shared memory for Unix
    #[cfg(not(target_os = "android"))]
    pub type UnixShMem = default::CommonUnixShMem;

    #[cfg(all(unix, feature = "std", not(target_os = "android")))]
    mod default {
        use core::{
            ops::{Deref, DerefMut},
            ptr, slice,
        };
        use std::{io, path::Path, process};

        use fast_rands::{Rand, StdRand};
        use libafl_core::Error;
        use libc::{
            c_int, c_uchar, close, fcntl, ftruncate, mmap, munmap, shm_open, shm_unlink, shmat,
            shmctl, shmdt, shmget,
        };

        #[cfg(doc)]
        use crate::ShMemDescription;
        use crate::{ShMem, ShMemId, ShMemProvider, parse_shmem_id_i32};

        /// The max number of bytes used when generating names for [`MmapShMem`]s
        /// (including the leading `'/'` and trailing NUL byte).
        pub const MAX_MMAP_FILENAME_LEN: usize = ShMemId::LEN;

        /// Maximum caller-supplied name bytes stored in an [`MmapShMem`] path, reserving space
        /// for the leading `'/'` and trailing NUL byte.
        pub const MAX_MMAP_NAME_BYTES: usize = MAX_MMAP_FILENAME_LEN - b"/\0".len();

        /// Mmap-based sharedmap impl for unix using [`shm_open`] and [`mmap`].
        /// Default on `MacOS` and `iOS`, where we need a central point to unmap
        /// shared mem segments for dubious Mach kernel reasons.
        ///
        /// Calling [`ShMem::take_ownership`] on a reopened fd-addressed handle (`use_fd_as_id =
        /// true`) is a no-op because only the creating handle retains the POSIX shared-memory name
        /// needed to unlink it. On filename-addressed handles (`use_fd_as_id = false`),
        /// `take_ownership` does not enable unlinking on [`Drop`]; the segment is unlinked by
        /// [`MmapShMemProvider::release_shmem`] (including via [`crate::RcShMem`]'s `Drop`) or
        /// [`ShMem::unlink_backing`].
        #[derive(Debug)]
        pub struct MmapShMem {
            /// The path of this shared memory segment.
            /// None in case we didn't [`shm_open`] this ourselves, or once unlinked.
            filename_path: Option<[u8; MAX_MMAP_FILENAME_LEN]>,
            /// PID of the creating process so forked children do not unlink the parent's name.
            owner_pid: u32,
            /// Whether [`Drop`] unlinks `filename_path` (true for fd-addressed segments).
            unlink_on_drop: bool,
            /// The size of this map
            map_size: usize,
            /// The map ptr
            map: *mut u8,
            /// The shmem id, containing the file descriptor or filename, to send over the wire
            id: ShMemId,
            /// The file descriptor of the shmem
            shm_fd: c_int,
        }

        unsafe impl Send for MmapShMem {}

        impl MmapShMem {
            /// Create a new [`MmapShMem`]
            ///
            /// At most [`MAX_MMAP_FILENAME_LEN`] - 2 bytes from filename will be used.
            ///
            /// When `use_fd_as_id` is `true`, the segment is unlinked automatically when the
            /// creating process drops it. When `use_fd_as_id` is `false`, [`Drop`] leaves the
            /// name linked so restarting peers can still reopen it; call
            /// [`ShMemProvider::release_shmem`] to unlink it explicitly.
            pub fn new(
                map_size: usize,
                path: impl AsRef<Path>,
                use_fd_as_id: bool,
            ) -> Result<Self, Error> {
                let filename_bytes = if use_fd_as_id {
                    let raw = path.as_ref().as_os_str().as_encoded_bytes();
                    &raw[..usize::min(raw.len(), MAX_MMAP_NAME_BYTES)]
                } else {
                    // Validate UTF-8 before `shm_open` (avoiding leaks on error) and truncate
                    // on a char boundary so valid multi-byte names are not split.
                    let name = path.as_ref().to_str().ok_or_else(|| {
                        Error::illegal_argument("MmapShMem filename is not valid UTF-8")
                    })?;
                    let end = name.floor_char_boundary(MAX_MMAP_NAME_BYTES);
                    &name.as_bytes()[..end]
                };

                let mut filename_path: [u8; MAX_MMAP_FILENAME_LEN] = [0_u8; MAX_MMAP_FILENAME_LEN];
                filename_path[0] = b'/';
                filename_path[1..=filename_bytes.len()].copy_from_slice(filename_bytes);

                log::info!(
                    "{} Creating shmem {} {:?}",
                    map_size,
                    process::id(),
                    filename_path
                );

                let trunc_len: libc::off_t = map_size.try_into()?;
                // # Safety
                // `filename_path` is NUL-terminated (`max_copy <= MAX_MMAP_FILENAME_LEN - 2` in a
                // zeroed buffer), and `shm_fd`, `ftruncate`, and `mmap` results are checked.
                unsafe {
                    /* create the shared memory segment as if it was a file */
                    let shm_fd = shm_open(
                        filename_path.as_ptr() as *const _,
                        libc::O_CREAT | libc::O_RDWR | libc::O_EXCL,
                        0o600,
                    );

                    if shm_fd == -1 {
                        return Err(Error::last_os_error(format!(
                            "Failed to shm_open map with id {filename_path:?}",
                        )));
                    }

                    /* configure the size of the shared memory segment */
                    if ftruncate(shm_fd, trunc_len) != 0 {
                        let err = Error::last_os_error(format!(
                            "setup_shm(): ftruncate() failed for map with id {filename_path:?}",
                        ));
                        close(shm_fd);
                        shm_unlink(filename_path.as_ptr() as *const _);
                        return Err(err);
                    }

                    /* map the shared memory segment to the address space of the process */
                    let map = mmap(
                        ptr::null_mut(),
                        map_size,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_SHARED,
                        shm_fd,
                        0,
                    );
                    if map.is_null() || ptr::addr_eq(map, libc::MAP_FAILED) {
                        let err = Error::last_os_error(format!(
                            "mmap() failed for map with id {filename_path:?}",
                        ));
                        close(shm_fd);
                        shm_unlink(filename_path.as_ptr() as *const _);
                        return Err(err);
                    }

                    let id = if use_fd_as_id {
                        ShMemId::from_string(&format!("{shm_fd}"))
                    } else {
                        ShMemId::from_array(&filename_path)
                    };

                    Ok(Self {
                        filename_path: Some(filename_path),
                        owner_pid: process::id(),
                        unlink_on_drop: use_fd_as_id,
                        map: map as *mut u8,
                        map_size,
                        shm_fd,
                        id,
                    })
                }
            }

            #[allow(clippy::unnecessary_wraps)] // cfg dependent
            pub(crate) fn shmem_from_id_and_size(
                id: ShMemId,
                map_size: usize,
                use_fd_as_id: bool,
            ) -> Result<Self, Error> {
                // # Safety
                // No user-provided potentially unsafe parameters.
                // FFI Calls.
                unsafe {
                    let shm_fd = if use_fd_as_id {
                        crate::dup_fd_cloexec(parse_shmem_id_i32(id)?)?
                    } else {
                        let c_filename =
                            core::ffi::CStr::from_bytes_until_nul(&id.id).map_err(|_| {
                                Error::illegal_argument("ShMemId filename is not NUL-terminated")
                            })?;
                        let fd = shm_open(c_filename.as_ptr(), libc::O_RDWR, 0o600);
                        if fd == -1 {
                            return Err(Error::last_os_error(format!(
                                "Failed to shm_open map with id {id:?}"
                            )));
                        }
                        fd
                    };
                    let close_opened = || {
                        if close(shm_fd) != 0 {
                            log::warn!(
                                "Failed to close MmapShMem fd {shm_fd}: {}",
                                io::Error::last_os_error()
                            );
                        }
                    };
                    let mut stat = core::mem::MaybeUninit::<libc::stat>::zeroed();
                    if libc::fstat(shm_fd, stat.as_mut_ptr()) != 0 {
                        let err = Error::last_os_error(format!(
                            "fstat() failed for map with fd {shm_fd}"
                        ));
                        close_opened();
                        return Err(err);
                    }
                    let actual_size = u64::try_from(stat.assume_init_ref().st_size).unwrap_or(0);
                    if actual_size < map_size as u64 {
                        close_opened();
                        return Err(Error::illegal_argument(format!(
                            "Requested map_size ({map_size}) exceeds shm size ({actual_size})"
                        )));
                    }
                    let map = mmap(
                        ptr::null_mut(),
                        map_size,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_SHARED,
                        shm_fd,
                        0,
                    );
                    if map.is_null() || ptr::addr_eq(map, libc::MAP_FAILED) {
                        let err =
                            Error::last_os_error(format!("mmap() failed for map with fd {shm_fd}"));
                        close_opened();
                        return Err(err);
                    }
                    let owned_id = if use_fd_as_id {
                        ShMemId::from_int(shm_fd)
                    } else {
                        id
                    };
                    Ok(Self {
                        filename_path: (!use_fd_as_id).then(|| *id.as_array()),
                        owner_pid: 0,
                        unlink_on_drop: false,
                        map: map.cast::<u8>(),
                        map_size,
                        shm_fd,
                        id: owned_id,
                    })
                }
            }

            fn close_fd(&mut self) {
                if self.shm_fd != -1 {
                    let fd = self.shm_fd;
                    self.shm_fd = -1;
                    // # Safety
                    // `fd` is an owned descriptor opened or adopted by `MmapShMem`, and
                    // resetting `self.shm_fd` to `-1` prevents a double-close.
                    if unsafe { close(fd) } != 0 {
                        log::warn!(
                            "Failed to close MmapShMem fd {fd}: {}",
                            io::Error::last_os_error()
                        );
                    }
                }
            }

            fn unlink_if_owner(&mut self) {
                if process::id() == self.owner_pid
                    && let Some(filename_path) = self.filename_path.take()
                {
                    // # Safety
                    // `filename_path` is always NUL-terminated by `MmapShMem::new`.
                    if unsafe { shm_unlink(filename_path.as_ptr().cast()) } != 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::NotFound {
                            log::debug!("MmapShMem {filename_path:?} was already unlinked");
                        } else {
                            log::warn!("Failed to shm_unlink MmapShMem {filename_path:?}: {err}");
                        }
                    }
                }
            }

            /// Get `filename_path`
            #[must_use]
            pub fn filename_path(&self) -> &Option<[u8; MAX_MMAP_FILENAME_LEN]> {
                &self.filename_path
            }

            /// Makes a shared memory mapping available in other processes.
            ///
            /// Only available on UNIX systems at the moment.
            ///
            /// You likely want to pass the [`ShMemDescription`] of the returned [`ShMem`]
            /// and reopen the shared memory in the child process using [`ShMemProvider::shmem_from_description`].
            ///
            /// # Errors
            ///
            /// This function will return an error if the appropriate flags could not be extracted or set.
            #[cfg(any(unix, doc))]
            pub fn persist(self) -> Result<Self, Error> {
                let fd = self.shm_fd;

                // # Safety
                // No user-provided potentially unsafe parameters.
                // FFI Calls.
                unsafe {
                    let flags = fcntl(fd, libc::F_GETFD);

                    if flags == -1 {
                        return Err(Error::os_error(
                            io::Error::last_os_error(),
                            "Failed to retrieve FD flags",
                        ));
                    }

                    if fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) == -1 {
                        return Err(Error::os_error(
                            io::Error::last_os_error(),
                            "Failed to set FD flags",
                        ));
                    }
                }
                Ok(self)
            }
        }

        // # Safety
        // `MmapShMem` is backed by OS `mmap`, which returns page-aligned memory addresses (at least `SHMEM_ALIGN` bytes).
        unsafe impl ShMem for MmapShMem {
            fn id(&self) -> ShMemId {
                self.id
            }

            fn map_size(&self) -> usize {
                self.map_size
            }

            fn as_raw_ptr(&self) -> *const u8 {
                self.map.cast_const()
            }

            fn as_raw_mut_ptr(&mut self) -> *mut u8 {
                self.map
            }

            /// Marks this process as the owner of the segment.
            ///
            /// This is a no-op on reopened fd-addressed handles (`use_fd_as_id = true`), where
            /// only the creator holds the name to unlink. For filename-addressed handles,
            /// unlinking still happens in [`MmapShMemProvider::release_shmem`] or
            /// [`ShMem::unlink_backing`], not in [`Drop`].
            #[inline]
            fn take_ownership(&mut self) {
                // With file descriptors as id, only the creator knows the name to unlink.
                self.owner_pid = process::id();
            }

            #[inline]
            fn release_ownership(&mut self) {
                self.owner_pid = 0;
            }

            #[inline]
            fn unlink_backing(&mut self) {
                self.unlink_if_owner();
            }
        }

        impl Deref for MmapShMem {
            type Target = [u8];

            fn deref(&self) -> &[u8] {
                // # Safety
                // No user-provided potentially unsafe parameters.
                unsafe { slice::from_raw_parts(self.map, self.map_size) }
            }
        }

        impl DerefMut for MmapShMem {
            fn deref_mut(&mut self) -> &mut [u8] {
                // # Safety
                // No user-provided potentially unsafe parameters.
                unsafe { slice::from_raw_parts_mut(self.map, self.map_size) }
            }
        }

        impl Drop for MmapShMem {
            fn drop(&mut self) {
                if !self.map.is_null() {
                    // # Safety
                    // `self.map` was returned by `mmap` with length `self.map_size` and is
                    // unmapped once; resetting it to null prevents repeated unmapping.
                    if unsafe { munmap(self.map.cast(), self.map_size) } != 0 {
                        log::warn!(
                            "Failed to munmap MmapShMem (size {}): {}",
                            self.map_size,
                            io::Error::last_os_error()
                        );
                    }
                    self.map = ptr::null_mut();
                }
                self.close_fd();
                if self.unlink_on_drop {
                    self.unlink_if_owner();
                }
            }
        }

        /// A [`ShMemProvider`] which uses [`shm_open`] and [`mmap`] to provide shared memory mappings.
        #[cfg(unix)]
        #[derive(Debug, Clone)]
        pub struct MmapShMemProvider {
            /// True if should use the FD as an id (good when sending FD over a socket, otherwise use the filename)
            use_fd_as_id: bool,
        }

        impl MmapShMemProvider {
            /// Create a [`MmapShMem`] with the specified size and id.
            ///
            /// At most [`MAX_MMAP_FILENAME_LEN`] - 2 bytes from id will be used.
            #[cfg(any(unix, doc))]
            pub fn new_shmem_with_id(
                &mut self,
                map_size: usize,
                id_path: impl AsRef<Path>,
            ) -> Result<MmapShMem, Error> {
                MmapShMem::new(map_size, id_path, self.use_fd_as_id)
            }

            /// Create a new [`MmapShMemProvider`] where filename is used as the shmem id.
            #[must_use]
            pub fn with_filename_as_id() -> Self {
                Self {
                    use_fd_as_id: false,
                }
            }
        }

        unsafe impl Send for MmapShMemProvider {}

        #[cfg(unix)]
        impl Default for MmapShMemProvider {
            fn default() -> Self {
                Self::new().unwrap()
            }
        }

        /// Implement [`ShMemProvider`] for [`MmapShMemProvider`].
        #[cfg(unix)]
        impl ShMemProvider for MmapShMemProvider {
            type ShMem = MmapShMem;

            fn new() -> Result<Self, Error> {
                // Apple uses it for served shmem provider, which uses fd
                // Others will just use filename
                let use_fd_as_id = cfg!(target_vendor = "apple");
                Ok(Self { use_fd_as_id })
            }

            fn new_shmem(&mut self, map_size: usize) -> Result<Self::ShMem, Error> {
                const MAX_SHM_OPEN_ATTEMPTS: usize = 8;
                let mut rand = StdRand::with_seed(fast_rands::random_seed());
                let pid = process::id();
                let mut attempt = 0;
                loop {
                    attempt += 1;
                    let id = rand.next() as u32;
                    let full_file_name = format!("la_{pid:x}_{id:x}");
                    match MmapShMem::new(map_size, full_file_name, self.use_fd_as_id) {
                        Err(Error::OsError(io_err, _, _))
                            if io_err.kind() == io::ErrorKind::AlreadyExists
                                && attempt < MAX_SHM_OPEN_ATTEMPTS => {}
                        res => return res,
                    }
                }
            }

            fn shmem_from_id_and_size(
                &mut self,
                id: ShMemId,
                size: usize,
            ) -> Result<Self::ShMem, Error> {
                MmapShMem::shmem_from_id_and_size(id, size, self.use_fd_as_id)
            }

            fn release_shmem(&mut self, shmem: &mut Self::ShMem) {
                shmem.close_fd();
                shmem.unlink_if_owner();
            }
        }

        /// The default shared memory implementation for Unix using System V IPC (`shmctl`, `shmget`, `shmat`).
        ///
        /// # Ownership & Drop Behavior
        ///
        /// - **Linux**: The kernel tracks attachment reference counts (`shm_nattch`). Calling `shmctl(IPC_RMID)`
        ///   marks the segment for destruction, and the kernel automatically frees the memory once the last
        ///   attached process detaches (`shmdt`, `shm_nattch == 0`). Unlike strict POSIX, Linux still permits
        ///   new `shmat` calls on an `IPC_RMID`-marked segment while `shm_nattch > 0`.
        /// - **macOS / Darwin**: Drops the segment prematurely upon `shmctl(IPC_RMID)` instead of waiting for all
        ///   attached processes to detach.
        ///
        /// The `owner` flag ensures that only the creating process (`owner: true`) issues `IPC_RMID` on [`Drop`],
        /// while attached clients (`owner: false`) only detach (`shmdt`), avoiding premature destruction on macOS.
        ///
        /// Note that due to these kernel differences, System V IPC will still not work reliably for general `LibAFL`
        /// use on macOS; [`crate::ServedShMemProvider`] (or [`crate::StdShMemProvider`]) should be used instead.
        #[derive(Debug)]
        pub struct CommonUnixShMem {
            id: ShMemId,
            shmid: c_int,
            map: *mut u8,
            map_size: usize,
            /// PID of the creating process so forked children do not `IPC_RMID` the parent's segment.
            owner_pid: Option<u32>,
        }

        unsafe impl Send for CommonUnixShMem {}

        impl CommonUnixShMem {
            /// Create a new shared memory mapping, using shmget/shmat
            pub fn new(map_size: usize) -> Result<Self, Error> {
                #[cfg(any(target_os = "solaris", target_os = "illumos"))]
                const SHM_R: c_int = 0o400;
                #[cfg(not(any(target_os = "solaris", target_os = "illumos")))]
                const SHM_R: c_int = libc::SHM_R;
                #[cfg(any(target_os = "solaris", target_os = "illumos"))]
                const SHM_W: c_int = 0o200;
                #[cfg(not(any(target_os = "solaris", target_os = "illumos")))]
                const SHM_W: c_int = libc::SHM_W;

                unsafe {
                    let os_id = shmget(
                        libc::IPC_PRIVATE,
                        map_size,
                        libc::IPC_CREAT | libc::IPC_EXCL | SHM_R | SHM_W,
                    );

                    if os_id < 0_i32 {
                        return Err(Error::unknown(format!(
                            "Failed to allocate a shared mapping of size {map_size} - check OS limits (i.e shmall, shmmax)"
                        )));
                    }

                    let map = shmat(os_id, ptr::null(), 0) as *mut c_uchar;

                    if ptr::addr_eq(map, ptr::null_mut::<c_uchar>().wrapping_sub(1))
                        || map.is_null()
                    {
                        let err = Error::last_os_error("Failed to map the shared mapping");
                        shmctl(os_id, libc::IPC_RMID, ptr::null_mut());
                        return Err(err);
                    }

                    Ok(Self {
                        id: ShMemId::from_int(os_id),
                        shmid: os_id,
                        map,
                        map_size,
                        owner_pid: Some(process::id()),
                    })
                }
            }

            /// Get a [`CommonUnixShMem`] of the existing shared memory mapping identified by id
            pub fn shmem_from_id_and_size(id: ShMemId, map_size: usize) -> Result<Self, Error> {
                // # Safety
                // Attach with `shmat` first (checked against null and `-1`) so `shm_nattch >= 1`
                // pins the segment and prevents a TOCTOU `shmid` reuse race before `shmctl(IPC_STAT)`
                // initializes `ds` and verifies `shm_segsz >= map_size`. On error we detach `map`.
                unsafe {
                    let id_int = parse_shmem_id_i32(id)?;
                    let map = shmat(id_int, ptr::null(), 0) as *mut c_uchar;

                    if map.is_null()
                        || ptr::addr_eq(map, ptr::null_mut::<c_uchar>().wrapping_sub(1))
                    {
                        return Err(Error::last_os_error(format!(
                            "Failed to map the shared mapping with id {id_int}"
                        )));
                    }

                    let detach = || {
                        if shmdt(map.cast()) != 0 {
                            log::warn!(
                                "Failed to detach SysV shm segment {id_int}: {}",
                                io::Error::last_os_error()
                            );
                        }
                    };

                    let mut ds = core::mem::MaybeUninit::<libc::shmid_ds>::zeroed();
                    if shmctl(id_int, libc::IPC_STAT, ds.as_mut_ptr()) != 0 {
                        let err = Error::last_os_error(format!(
                            "Failed to stat shared memory segment with id {id_int}"
                        ));
                        detach();
                        return Err(err);
                    }
                    #[cfg(target_os = "openbsd")]
                    let actual_size = usize::try_from(ds.assume_init_ref().shm_segsz).unwrap_or(0);
                    #[cfg(not(target_os = "openbsd"))]
                    let actual_size: usize = ds.assume_init_ref().shm_segsz;
                    if actual_size < map_size {
                        detach();
                        return Err(Error::illegal_argument(format!(
                            "Requested map_size ({map_size}) exceeds actual SysV shm segment size ({actual_size}) for id {id_int}"
                        )));
                    }

                    Ok(Self {
                        id,
                        shmid: id_int,
                        map,
                        map_size,
                        owner_pid: None,
                    })
                }
            }

            /// Returns `true` if this instance is the owner/creator of the underlying shared memory segment
            /// in the current process.
            #[must_use]
            #[inline]
            pub fn is_owner(&self) -> bool {
                self.owner_pid == Some(process::id())
            }
        }

        // # Safety
        // `CommonUnixShMem` is backed by OS `shmat`/`mmap`, which returns page-aligned memory addresses (at least `SHMEM_ALIGN` bytes).
        #[cfg(unix)]
        unsafe impl ShMem for CommonUnixShMem {
            fn id(&self) -> ShMemId {
                self.id
            }

            fn map_size(&self) -> usize {
                self.map_size
            }

            fn as_raw_ptr(&self) -> *const u8 {
                self.map.cast_const()
            }

            fn as_raw_mut_ptr(&mut self) -> *mut u8 {
                self.map
            }

            #[inline]
            fn is_sole_mapping(&self) -> bool {
                #[cfg(target_os = "linux")]
                {
                    if !self.is_owner() || self.map.is_null() {
                        return false;
                    }
                    let mut ds = core::mem::MaybeUninit::<libc::shmid_ds>::zeroed();
                    // # Safety
                    // `ds` is valid writable storage for `libc::shmid_ds`; `shm_nattch` is read
                    // only when `shmctl(IPC_STAT)` succeeds.
                    unsafe {
                        shmctl(self.shmid, libc::IPC_STAT, ds.as_mut_ptr()) == 0
                            && ds.assume_init_ref().shm_nattch == 1
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    false
                }
            }

            #[inline]
            fn take_ownership(&mut self) {
                self.owner_pid = Some(process::id());
            }

            #[inline]
            fn release_ownership(&mut self) {
                self.owner_pid = None;
            }

            #[inline]
            fn unlink_backing(&mut self) {
                if !self.is_owner() {
                    return;
                }
                // # Safety
                // `self.shmid` is owned by this process; `shmctl(IPC_RMID)` marks the segment for
                // removal once all peers detach.
                if unsafe { shmctl(self.shmid, libc::IPC_RMID, ptr::null_mut()) } == 0 {
                    self.owner_pid = None;
                } else {
                    log::warn!(
                        "Failed to IPC_RMID SysV shm segment {}: {}",
                        self.shmid,
                        io::Error::last_os_error()
                    );
                }
            }
        }

        impl Deref for CommonUnixShMem {
            type Target = [u8];

            fn deref(&self) -> &[u8] {
                unsafe { slice::from_raw_parts(self.map, self.map_size) }
            }
        }

        impl DerefMut for CommonUnixShMem {
            fn deref_mut(&mut self) -> &mut [u8] {
                unsafe { slice::from_raw_parts_mut(self.map, self.map_size) }
            }
        }

        /// [`Drop`] implementation for [`CommonUnixShMem`], which detaches the memory and cleans up the mapping if owner.
        #[cfg(unix)]
        impl Drop for CommonUnixShMem {
            fn drop(&mut self) {
                // # Safety
                // `self.shmid` and `self.map` were returned by `shmget`/`shmat` for this handle;
                // only the creating process issues `IPC_RMID`.
                unsafe {
                    if self.is_owner() && shmctl(self.shmid, libc::IPC_RMID, ptr::null_mut()) != 0 {
                        log::warn!(
                            "Failed to IPC_RMID SysV shm segment {}: {}",
                            self.shmid,
                            io::Error::last_os_error()
                        );
                    }

                    if shmdt(self.map.cast()) != 0 {
                        log::warn!(
                            "Failed to detach SysV shm segment {}: {}",
                            self.shmid,
                            io::Error::last_os_error()
                        );
                    }
                }
            }
        }

        /// A [`ShMemProvider`] which uses `shmget`/`shmat`/`shmctl` to provide shared memory mappings.
        #[cfg(unix)]
        #[derive(Debug, Clone)]
        pub struct CommonUnixShMemProvider {}

        unsafe impl Send for CommonUnixShMemProvider {}

        #[cfg(unix)]
        impl Default for CommonUnixShMemProvider {
            fn default() -> Self {
                Self::new().unwrap()
            }
        }

        /// Implement [`ShMemProvider`] for [`CommonUnixShMemProvider`].
        #[cfg(unix)]
        impl ShMemProvider for CommonUnixShMemProvider {
            type ShMem = CommonUnixShMem;

            fn new() -> Result<Self, Error> {
                Ok(Self {})
            }
            fn new_shmem(&mut self, map_size: usize) -> Result<Self::ShMem, Error> {
                CommonUnixShMem::new(map_size)
            }

            fn shmem_from_id_and_size(
                &mut self,
                id: ShMemId,
                size: usize,
            ) -> Result<Self::ShMem, Error> {
                CommonUnixShMem::shmem_from_id_and_size(id, size)
            }
        }
    }

    /// Module containing `ashmem` shared memory support, commonly used on Android.
    #[cfg(all(any(target_os = "linux", target_os = "android"), feature = "std"))]
    pub mod ashmem {
        use alloc::{ffi::CString, string::ToString};
        use core::{
            ops::{Deref, DerefMut},
            ptr, slice,
        };

        use libc::{
            MAP_SHARED, O_RDWR, PROT_READ, PROT_WRITE, c_uint, c_ulong, c_void, close, ioctl, mmap,
            munmap, open,
        };

        use crate::{Error, ShMem, ShMemId, ShMemProvider};

        /// An ashmem based impl for linux/android
        #[derive(Debug)]
        pub struct AshmemShMem {
            id: ShMemId,
            map: *mut u8,
            map_size: usize,
            /// PID of the creating process (`0` for attached non-owner handles), so neither
            /// non-owners nor forked children unpin a region still used by the creator.
            owner_pid: u32,
        }

        unsafe impl Send for AshmemShMem {}

        #[allow(non_camel_case_types)] // expect somehow breaks here
        #[derive(Copy, Clone)]
        #[repr(C)]
        struct ashmem_pin {
            pub offset: c_uint,
            pub len: c_uint,
        }

        const ASHMEM_GET_SIZE: c_ulong = 0x00007704;
        const ASHMEM_UNPIN: c_ulong = 0x40087708;
        //const ASHMEM_SET_NAME: c_long = 0x41007701;
        const ASHMEM_SET_SIZE: c_ulong = 0x40087703;

        impl AshmemShMem {
            /// Create a new shared memory mapping, using shmget/shmat
            pub fn new(map_size: usize) -> Result<Self, Error> {
                unsafe {
                    let path_str = match std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
                    {
                        Ok(boot_id) => {
                            let candidate = format!("/dev/ashmem{}", boot_id.trim());
                            if std::path::Path::new(&candidate).exists() {
                                candidate
                            } else {
                                "/dev/ashmem".to_string()
                            }
                        }
                        Err(err) => {
                            log::debug!("No boot id, using the unversioned ashmem device: {err}");
                            "/dev/ashmem".to_string()
                        }
                    };
                    let device_path = CString::new(path_str).map_err(|err| {
                        Error::illegal_argument(format!(
                            "Invalid ashmem device path (contains NUL): {err}"
                        ))
                    })?;

                    let fd = open(device_path.as_ptr(), O_RDWR);
                    if fd == -1 {
                        return Err(Error::last_os_error(format!(
                            "Failed to open the ashmem device at {device_path:?}"
                        )));
                    }

                    //if ioctl(fd, ASHMEM_SET_NAME, name) != 0 {
                    //close(fd);
                    //return Err(Error::unknown("Failed to set the ashmem mapping's name".to_string()));
                    //};

                    #[allow(trivial_numeric_casts)]
                    if ioctl(fd, ASHMEM_SET_SIZE as _, map_size) != 0 {
                        let err = Error::last_os_error(
                            "Failed to set the ashmem mapping's size".to_string(),
                        );
                        close(fd);
                        return Err(err);
                    }

                    let map = mmap(
                        ptr::null_mut(),
                        map_size,
                        PROT_READ | PROT_WRITE,
                        MAP_SHARED,
                        fd,
                        0,
                    );
                    if ptr::addr_eq(map, usize::MAX as *mut c_void) {
                        close(fd);
                        return Err(Error::unknown(
                            "Failed to map the ashmem mapping".to_string(),
                        ));
                    }

                    Ok(Self {
                        id: ShMemId::from_string(&format!("{fd}")),
                        map: map as *mut u8,
                        map_size,
                        owner_pid: std::process::id(),
                    })
                }
            }

            /// Get a [`crate::unix_shmem::UnixShMem`] of the existing [`ShMem`] mapping identified by id.
            pub fn shmem_from_id_and_size(id: ShMemId, map_size: usize) -> Result<Self, Error> {
                let fd = crate::dup_fd_cloexec(crate::parse_shmem_id_i32(id)?)?;
                // # Safety
                // `fd` is an owned duplicate; `ASHMEM_GET_SIZE` takes no pointer arg and verifies
                // the region holds at least `map_size` bytes before `mmap` maps `fd` and checks
                // against null/`MAP_FAILED`. On error, `fd` is closed once.
                unsafe {
                    let close_fd = || {
                        if close(fd) != 0 {
                            log::warn!(
                                "Failed to close AshmemShMem fd {fd}: {}",
                                std::io::Error::last_os_error()
                            );
                        }
                    };
                    #[allow(trivial_numeric_casts)]
                    let actual_size = ioctl(fd, ASHMEM_GET_SIZE as _);
                    #[expect(clippy::cast_sign_loss)]
                    if actual_size < 0 || (actual_size as usize) < map_size {
                        close_fd();
                        return Err(Error::unknown(
                            "The mapping's size differs from the requested size".to_string(),
                        ));
                    }

                    let map = mmap(
                        ptr::null_mut(),
                        map_size,
                        PROT_READ | PROT_WRITE,
                        MAP_SHARED,
                        fd,
                        0,
                    );
                    if map.is_null() || ptr::addr_eq(map, libc::MAP_FAILED) {
                        let err =
                            Error::last_os_error("Failed to map the ashmem mapping".to_string());
                        close_fd();
                        return Err(err);
                    }

                    Ok(Self {
                        id: ShMemId::from_int(fd),
                        map: map as *mut u8,
                        map_size,
                        owner_pid: 0,
                    })
                }
            }
        }

        // # Safety
        // `AshmemShMem` is backed by Android ashmem `mmap`, which returns page-aligned memory addresses (at least `SHMEM_ALIGN` bytes).
        unsafe impl ShMem for AshmemShMem {
            fn id(&self) -> ShMemId {
                self.id
            }

            fn map_size(&self) -> usize {
                self.map_size
            }

            fn as_raw_ptr(&self) -> *const u8 {
                self.map.cast_const()
            }

            fn as_raw_mut_ptr(&mut self) -> *mut u8 {
                self.map
            }

            #[inline]
            fn take_ownership(&mut self) {
                self.owner_pid = std::process::id();
            }

            #[inline]
            fn release_ownership(&mut self) {
                self.owner_pid = 0;
            }
        }

        impl Deref for AshmemShMem {
            type Target = [u8];

            fn deref(&self) -> &[u8] {
                unsafe { slice::from_raw_parts(self.map, self.map_size) }
            }
        }

        impl DerefMut for AshmemShMem {
            fn deref_mut(&mut self) -> &mut [u8] {
                unsafe { slice::from_raw_parts_mut(self.map, self.map_size) }
            }
        }

        /// [`Drop`] implementation for [`AshmemShMem`], which cleans up the mapping.
        impl Drop for AshmemShMem {
            #[allow(trivial_numeric_casts)]
            fn drop(&mut self) {
                if !self.map.is_null() {
                    // # Safety
                    // `self.map` was returned by `mmap` with length `self.map_size` and is
                    // unmapped once; resetting it to null prevents repeated unmapping.
                    if unsafe { munmap(self.map.cast(), self.map_size) } != 0 {
                        log::warn!(
                            "Failed to munmap AshmemShMem (size {}): {}",
                            self.map_size,
                            std::io::Error::last_os_error()
                        );
                    }
                    self.map = ptr::null_mut();
                }
                match crate::parse_shmem_id_i32(self.id) {
                    Ok(fd) => {
                        // # Safety
                        // `ap` is a valid `#[repr(C)]` `ashmem_pin` for `ASHMEM_UNPIN` (`len: 0`
                        // unpins through `PAGE_ALIGN(size)`, avoiding `EINVAL` on non-page-aligned
                        // sizes), and `Drop` closes the owned `fd` once. Only the creating process
                        // unpins so non-owners and forked children cannot purge live peer pages.
                        unsafe {
                            if self.owner_pid != 0 && std::process::id() == self.owner_pid {
                                let ap = ashmem_pin { offset: 0, len: 0 };
                                if ioctl(fd, ASHMEM_UNPIN as _, &ap) < 0 {
                                    log::warn!(
                                        "Failed to unpin AshmemShMem fd {fd}: {}",
                                        std::io::Error::last_os_error()
                                    );
                                }
                            }
                            if close(fd) != 0 {
                                log::warn!(
                                    "Failed to close AshmemShMem fd {fd}: {}",
                                    std::io::Error::last_os_error()
                                );
                            }
                        }
                    }
                    Err(err) => {
                        log::warn!("Failed to parse AshmemShMem fd on drop: {err}");
                    }
                }
            }
        }

        /// A [`ShMemProvider`] which uses ashmem to provide shared memory mappings.
        #[derive(Debug, Clone)]
        pub struct AshmemShMemProvider {}

        unsafe impl Send for AshmemShMemProvider {}

        impl Default for AshmemShMemProvider {
            fn default() -> Self {
                Self::new().unwrap()
            }
        }

        /// Implement [`ShMemProvider`] for [`AshmemShMemProvider`], for the Android `ShMem`.
        impl ShMemProvider for AshmemShMemProvider {
            type ShMem = AshmemShMem;

            fn new() -> Result<Self, Error> {
                Ok(Self {})
            }

            fn new_shmem(&mut self, map_size: usize) -> Result<Self::ShMem, Error> {
                let mapping = AshmemShMem::new(map_size)?;
                Ok(mapping)
            }

            fn shmem_from_id_and_size(
                &mut self,
                id: ShMemId,
                size: usize,
            ) -> Result<Self::ShMem, Error> {
                AshmemShMem::shmem_from_id_and_size(id, size)
            }
        }
    }

    /// Module containing `memfd` shared memory support, usable on Linux and Android.
    #[cfg(all(
        unix,
        feature = "std",
        any(target_os = "linux", target_os = "android", target_os = "freebsd")
    ))]
    pub mod memfd {
        use alloc::{ffi::CString, string::ToString};
        use core::{
            ops::{Deref, DerefMut},
            ptr, slice,
        };
        use std::{fs::File, os::fd::IntoRawFd};

        use libc::{MAP_SHARED, PROT_READ, PROT_WRITE, close, fstat, ftruncate, mmap, munmap};
        use nix::sys::memfd::{MFdFlags, memfd_create};

        use crate::{Error, ShMem, ShMemId, ShMemProvider};

        /// An memfd based impl for linux/android
        #[cfg(unix)]
        #[derive(Debug)]
        pub struct MemfdShMem {
            id: ShMemId,
            map: *mut u8,
            map_size: usize,
        }

        // # Safety
        // `MemfdShMem` owns a process-wide `MAP_SHARED` `mmap` pointer and memfd descriptor with no
        // thread-local state, so transferring ownership across threads is sound.
        unsafe impl Send for MemfdShMem {}

        impl MemfdShMem {
            /// Create a new shared memory mapping, using shmget/shmat
            pub fn new(map_size: usize) -> Result<Self, Error> {
                let trunc_len: libc::off_t = map_size.try_into()?;
                // # Safety
                // `fd` is a newly created `memfd` resized to `trunc_len` (`map_size`) via
                // `ftruncate`, and `mmap` is checked against null/`MAP_FAILED` (closing `fd` on err).
                unsafe {
                    let c_str = CString::new("LibAFL").unwrap();
                    let Ok(fd) = memfd_create(c_str.as_c_str(), MFdFlags::empty()) else {
                        return Err(Error::last_os_error("Failed to create memfd".to_string()));
                    };
                    let fd = fd.into_raw_fd();

                    if ftruncate(fd, trunc_len) == -1 {
                        let err = Error::last_os_error(format!(
                            "Failed to ftruncate memfd to {map_size}"
                        ));
                        close(fd);
                        return Err(err);
                    }
                    let map = mmap(
                        ptr::null_mut(),
                        map_size,
                        PROT_READ | PROT_WRITE,
                        MAP_SHARED,
                        fd,
                        0,
                    );
                    if map.is_null() || ptr::addr_eq(map, libc::MAP_FAILED) {
                        let err =
                            Error::last_os_error("Failed to map the memfd mapping".to_string());
                        close(fd);
                        return Err(err);
                    }
                    Ok(Self {
                        id: ShMemId::from_int(fd),
                        map: map as *mut u8,
                        map_size,
                    })
                }
            }

            fn shmem_from_id_and_size(id: ShMemId, map_size: usize) -> Result<Self, Error> {
                let fd = crate::dup_fd_cloexec(crate::parse_shmem_id_i32(id)?)?;
                // # Safety
                // `fd` is an owned duplicate; `libc::stat` is valid when zeroed, `fstat` populates
                // `&raw mut stat` to verify `st_size >= map_size`, and `mmap`'s pointer is checked
                // against `MAP_FAILED`. On error, `fd` is closed once.
                unsafe {
                    let close_fd = || {
                        if close(fd) != 0 {
                            log::warn!(
                                "Failed to close MemfdShMem fd {fd}: {}",
                                std::io::Error::last_os_error()
                            );
                        }
                    };
                    let mut stat = core::mem::zeroed();
                    if fstat(fd, &raw mut stat) == -1 {
                        let err =
                            Error::last_os_error("Failed to stat the memfd mapping".to_string());
                        close_fd();
                        return Err(err);
                    }
                    if !u64::try_from(stat.st_size).is_ok_and(|sz| sz >= map_size as u64) {
                        close_fd();
                        return Err(Error::illegal_argument(
                            "The mapping's size is smaller than the requested size".to_string(),
                        ));
                    }
                    let map = mmap(
                        ptr::null_mut(),
                        map_size,
                        PROT_READ | PROT_WRITE,
                        MAP_SHARED,
                        fd,
                        0,
                    );
                    if ptr::addr_eq(map, libc::MAP_FAILED) {
                        let err =
                            Error::last_os_error(format!("mmap() failed for map with fd {fd:?}"));
                        close_fd();
                        return Err(err);
                    }
                    Ok(Self {
                        id: ShMemId::from_int(fd),
                        map: map as *mut u8,
                        map_size,
                    })
                }
            }
        }

        // # Safety
        // `MemfdShMem` is backed by Linux memfd `mmap`, which returns page-aligned memory addresses (at least `SHMEM_ALIGN` bytes).
        #[cfg(unix)]
        unsafe impl ShMem for MemfdShMem {
            fn id(&self) -> ShMemId {
                self.id
            }

            fn map_size(&self) -> usize {
                self.map_size
            }

            fn as_raw_ptr(&self) -> *const u8 {
                self.map.cast_const()
            }

            fn as_raw_mut_ptr(&mut self) -> *mut u8 {
                self.map
            }
        }

        impl Deref for MemfdShMem {
            type Target = [u8];

            fn deref(&self) -> &[u8] {
                unsafe { slice::from_raw_parts(self.map, self.map_size) }
            }
        }

        impl DerefMut for MemfdShMem {
            fn deref_mut(&mut self) -> &mut [u8] {
                unsafe { slice::from_raw_parts_mut(self.map, self.map_size) }
            }
        }

        /// [`Drop`] implementation for [`MemfdShMem`], which cleans up the mapping.
        #[cfg(unix)]
        impl Drop for MemfdShMem {
            fn drop(&mut self) {
                let fd = i32::from(self.id);

                unsafe {
                    munmap(self.map as *mut _, self.map_size);
                    close(fd);
                }
            }
        }

        /// A [`ShMemProvider`] which uses memfd to provide shared memory mappings.
        #[cfg(unix)]
        #[derive(Debug, Clone)]
        pub struct MemfdShMemProvider {}

        unsafe impl Send for MemfdShMemProvider {}

        #[cfg(unix)]
        impl Default for MemfdShMemProvider {
            fn default() -> Self {
                Self::new().unwrap()
            }
        }

        /// Dedicated Implementation to yield a [`std::fs::File`]
        #[cfg(unix)]
        impl MemfdShMemProvider {
            /// Unlike [`MemfdShMemProvider::new`], this returns a file instead, without any mmap and truncate.
            /// By default, the file size is capped by the tmpfs installed by the operating system, which is big
            /// enough to hold all output and avoid spurious read/write errors from children. However, you are free
            /// to set the size via [`std::fs::File::set_len`]
            pub fn new_file() -> Result<File, Error> {
                Ok(File::from(memfd_create(c"libafl_file", MFdFlags::empty())?))
            }
        }

        /// Implement [`ShMemProvider`] for [`MemfdShMemProvider`]
        #[cfg(unix)]
        impl ShMemProvider for MemfdShMemProvider {
            type ShMem = MemfdShMem;

            fn new() -> Result<Self, Error> {
                Ok(Self {})
            }

            fn new_shmem(&mut self, map_size: usize) -> Result<Self::ShMem, Error> {
                let mapping = MemfdShMem::new(map_size)?;
                Ok(mapping)
            }

            fn shmem_from_id_and_size(
                &mut self,
                id: ShMemId,
                size: usize,
            ) -> Result<Self::ShMem, Error> {
                MemfdShMem::shmem_from_id_and_size(id, size)
            }
        }
    }
}

/// Format a zero-allocation, 20-byte NUL-terminated ASCII Win32 mapping name (`"libafl_<12 hex>\0"`).
#[cfg(any(all(feature = "std", windows), test))]
fn format_win32_shmem_id(raw: u64) -> ShMemId {
    const PREFIX: &[u8; 7] = b"libafl_";
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; ShMemId::LEN];
    buf[..7].copy_from_slice(PREFIX);
    let mut v = raw;
    for slot in &mut buf[7..19] {
        *slot = HEX[(v & 0xf) as usize];
        v >>= 4;
    }
    // `buf[19]` remains 0 (NUL terminator).
    ShMemId::from_array(&buf)
}

/// The `win32` implementation for shared memory.
#[cfg(all(feature = "std", windows))]
pub mod win32_shmem {
    use alloc::string::String;
    use core::{
        ffi::c_void,
        fmt::{self, Debug, Formatter},
        ops::{Deref, DerefMut},
        slice,
    };

    use fast_rands::{Rand, StdRand};
    use windows::{
        Win32::{
            Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE},
            System::Memory::{
                CreateFileMappingA, FILE_MAP_ALL_ACCESS, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile,
                OpenFileMappingA, PAGE_READWRITE, UnmapViewOfFile,
            },
        },
        core::PCSTR,
    };

    use crate::{Error, ShMem, ShMemId, ShMemProvider};

    const INVALID_HANDLE_VALUE: *mut c_void = -1isize as *mut c_void;

    /// The default [`ShMem`] impl for Windows using `CreateFileMappingA` & `MapViewOfFile`.
    pub struct Win32ShMem {
        id: ShMemId,
        handle: HANDLE,
        map: *mut u8,
        map_size: usize,
    }

    unsafe impl Send for Win32ShMem {}

    impl Debug for Win32ShMem {
        fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
            f.debug_struct("Win32ShMem")
                .field("id", &self.id)
                .field("handle", &self.handle.0)
                .field("map", &self.map)
                .field("map_size", &self.map_size)
                .finish()
        }
    }

    impl Win32ShMem {
        unsafe fn map_handle(id: ShMemId, handle: HANDLE, map_size: usize) -> Result<Self, Error> {
            // # Safety
            // Caller passes an owned valid mapping `handle`; if `MapViewOfFile` returns null,
            // `handle` is closed before returning an error.
            unsafe {
                let map =
                    MapViewOfFile(handle, FILE_MAP_ALL_ACCESS, 0, 0, map_size).Value as *mut u8;
                if map.is_null() {
                    if let Err(err) = CloseHandle(handle) {
                        log::warn!("Failed to close file mapping handle: {err}");
                    }
                    let name = id.id.split(|&b| b == 0).next().unwrap_or(&id.id);
                    return Err(Error::unknown(format!(
                        "Cannot map shared memory {}",
                        String::from_utf8_lossy(name)
                    )));
                }
                Ok(Self {
                    id,
                    handle,
                    map,
                    map_size,
                })
            }
        }

        fn new_shmem(map_size: usize) -> Result<Self, Error> {
            const MAX_SHM_CREATE_ATTEMPTS: usize = 8;
            let mut rand = StdRand::with_seed(fast_rands::random_seed());
            let size_u64 = map_size as u64;
            for _ in 0..MAX_SHM_CREATE_ATTEMPTS {
                let id = super::format_win32_shmem_id(rand.next());
                // # Safety
                // `id.id` is always an exact 20-byte NUL-terminated ASCII string for `PCSTR`.
                // `CreateFileMappingA` returns an existing handle with `ERROR_ALREADY_EXISTS`
                // on name collision; closing it and retrying guarantees exclusive creation.
                let handle = unsafe {
                    CreateFileMappingA(
                        HANDLE(INVALID_HANDLE_VALUE),
                        None,
                        PAGE_READWRITE,
                        (size_u64 >> 32) as u32,
                        size_u64 as u32,
                        PCSTR(id.id.as_ptr()),
                    )?
                };
                if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
                    if let Err(err) = unsafe { CloseHandle(handle) } {
                        log::warn!("Failed to close colliding file mapping handle: {err}");
                    }
                    continue;
                }
                return unsafe { Self::map_handle(id, handle, map_size) };
            }
            Err(Error::illegal_state(
                "Failed to allocate unique Win32 shared memory name after retries",
            ))
        }

        fn shmem_from_id_and_size(id: ShMemId, map_size: usize) -> Result<Self, Error> {
            // # Safety
            // `c_name` is validated NUL-terminated via `CStr::from_bytes_until_nul` for `PCSTR`,
            // and `OpenFileMappingA`/`MapViewOfFile` are checked (closing `handle` on null view).
            let handle = unsafe {
                let c_name = core::ffi::CStr::from_bytes_until_nul(&id.id)
                    .map_err(|_| Error::illegal_argument("ShMemId name is not NUL-terminated"))?;
                // Unlike MapViewOfFile this one needs u32
                OpenFileMappingA(
                    FILE_MAP_ALL_ACCESS.0,
                    false,
                    PCSTR(c_name.as_ptr().cast::<u8>()),
                )?
            };
            unsafe { Self::map_handle(id, handle, map_size) }
        }
    }

    // # Safety
    // `Win32ShMem` is backed by Windows `MapViewOfFile`, which returns page-aligned memory addresses (at least `SHMEM_ALIGN` bytes).
    unsafe impl ShMem for Win32ShMem {
        fn id(&self) -> ShMemId {
            self.id
        }

        fn map_size(&self) -> usize {
            self.map_size
        }

        fn as_raw_ptr(&self) -> *const u8 {
            self.map.cast_const()
        }

        fn as_raw_mut_ptr(&mut self) -> *mut u8 {
            self.map
        }
    }

    impl Deref for Win32ShMem {
        type Target = [u8];
        fn deref(&self) -> &[u8] {
            unsafe { slice::from_raw_parts(self.map, self.map_size) }
        }
    }
    impl DerefMut for Win32ShMem {
        fn deref_mut(&mut self) -> &mut [u8] {
            unsafe { slice::from_raw_parts_mut(self.map, self.map_size) }
        }
    }

    /// Deinit sharedmaps on [`Drop`]
    impl Drop for Win32ShMem {
        fn drop(&mut self) {
            unsafe {
                let res = UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: self.map as *mut c_void,
                });
                if let Err(err) = res {
                    // ignore result: nothing we can do if this goes wrong..
                    log::warn!("Failed to unmap memory at {:?}: {err}", self.map);
                }
                let res = CloseHandle(self.handle);
                if let Err(err) = res {
                    // ignore result: nothing we can do if this goes wrong..
                    log::warn!("Failed to close mem handle {:?}: {err}", self.handle);
                }
            }
        }
    }

    /// A [`ShMemProvider`] which uses `win32` functions to provide shared memory mappings.
    #[derive(Debug, Clone)]
    pub struct Win32ShMemProvider {}

    impl Default for Win32ShMemProvider {
        fn default() -> Self {
            Self::new().unwrap()
        }
    }

    /// Implement [`ShMemProvider`] for [`Win32ShMemProvider`]
    impl ShMemProvider for Win32ShMemProvider {
        type ShMem = Win32ShMem;

        fn new() -> Result<Self, Error> {
            Ok(Self {})
        }
        fn new_shmem(&mut self, map_size: usize) -> Result<Self::ShMem, Error> {
            Win32ShMem::new_shmem(map_size)
        }

        fn shmem_from_id_and_size(
            &mut self,
            id: ShMemId,
            size: usize,
        ) -> Result<Self::ShMem, Error> {
            Win32ShMem::shmem_from_id_and_size(id, size)
        }
    }
}

/// A `ShMemService` dummy, that does nothing on start.
/// Drop in for targets that don't need a server for ref counting and page creation.
#[derive(Debug)]
pub struct DummyShMemService;

impl DummyShMemService {
    /// Create a new [`DummyShMemService`] that does nothing.
    /// Useful only to have the same API for [`StdShMemService`] on Operating Systems that don't need it.
    #[inline]
    pub fn start() -> Result<Self, Error> {
        Ok(Self {})
    }
}

/// A cursor around [`ShMem`] that immitates [`std::io::Cursor`]. Notably, this implements [`Write`] for [`ShMem`] in std environments.
#[cfg(feature = "std")]
#[derive(Debug)]
pub struct ShMemCursor<SHM> {
    inner: SHM,
    pos: usize,
}

#[cfg(all(feature = "std", not(target_os = "haiku")))]
impl<SHM> ShMemCursor<SHM> {
    /// Create a new [`ShMemCursor`] around [`ShMem`]
    pub fn new(shmem: SHM) -> Self {
        Self {
            inner: shmem,
            pos: 0,
        }
    }

    /// Slice from the current location on this map to the end, mutable
    fn empty_slice_mut(&mut self) -> &mut [u8]
    where
        SHM: DerefMut<Target = [u8]>,
    {
        &mut self.inner[self.pos..]
    }
}

#[cfg(all(feature = "std", not(target_os = "haiku")))]
impl<SHM> Write for ShMemCursor<SHM>
where
    SHM: DerefMut<Target = [u8]>,
{
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.empty_slice_mut().write(buf) {
            Ok(w) => {
                self.pos += w;
                Ok(w)
            }
            Err(e) => Err(e),
        }
    }

    #[allow(clippy::std_instead_of_core)] // core::io::IoSlice is unstable (core_io)
    fn write_vectored(&mut self, bufs: &[std::io::IoSlice<'_>]) -> std::io::Result<usize> {
        match self.empty_slice_mut().write_vectored(bufs) {
            Ok(w) => {
                self.pos += w;
                Ok(w)
            }
            Err(e) => Err(e),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }

    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        match self.empty_slice_mut().write_all(buf) {
            Ok(w) => {
                self.pos += buf.len();
                Ok(w)
            }
            Err(e) => Err(e),
        }
    }
}

#[cfg(feature = "std")]
impl<SHM> std::io::Seek for ShMemCursor<SHM>
where
    SHM: DerefMut<Target = [u8]>,
{
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        let effective_new_pos = match pos {
            std::io::SeekFrom::Start(s) => s,
            std::io::SeekFrom::End(offset) => {
                let map_len = self.inner.len();
                let signed_pos = i64::try_from(map_len).unwrap();
                let effective = signed_pos.checked_add(offset).unwrap();
                assert!(effective >= 0);
                effective.try_into().unwrap()
            }
            std::io::SeekFrom::Current(offset) => {
                let current_pos = self.pos;
                i64::try_from(current_pos).unwrap();
                let signed_pos = i64::try_from(current_pos).unwrap();
                let effective = signed_pos.checked_add(offset).unwrap();
                assert!(effective >= 0);
                effective.try_into().unwrap()
            }
        };
        usize::try_from(effective_new_pos).unwrap();
        self.pos = effective_new_pos as usize;
        Ok(effective_new_pos)
    }
}

#[cfg(all(feature = "std", not(target_os = "haiku")))]
#[cfg(test)]
mod tests {
    use libafl_core::Error;
    use serial_test::serial;

    use crate::{ShMemProvider, StdShMemProvider};

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore)]
    fn test_shmem_service() -> Result<(), Error> {
        let mut provider = StdShMemProvider::new()?;
        let mut map = provider.new_shmem(1024)?;
        map[0] = 1;
        assert_eq!(1, map[0]);
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    #[cfg_attr(miri, ignore)]
    fn test_persist_shmem() -> Result<(), Error> {
        use alloc::string::ToString;
        use core::ffi::CStr;
        use std::{
            env,
            process::{Command, Stdio},
        };

        use crate::{MmapShMemProvider, ShMem as _, ShMemId};

        // relies on the fact that the ID in a ShMemDescription is always a string for MmapShMem
        match env::var("SHMEM_SIZE") {
            Ok(size) => {
                let mut provider = MmapShMemProvider::new()?;
                let id = ShMemId::from_string(&env::var("SHMEM_ID").unwrap());
                let size = size.parse().unwrap();
                let mut shmem = provider.shmem_from_id_and_size(id, size)?;
                shmem[0] = 1;
            }
            Err(env::VarError::NotPresent) => {
                let mut provider = MmapShMemProvider::new()?;
                let mut shmem = provider.new_shmem(1)?.persist()?;
                shmem.fill(0);
                let description = shmem.description();

                // call the test binary again
                // with certain env variables set to prevent infinite loops
                // and with an added arg to only run this test
                //
                // a command is necessary to create the required distance between the two processes
                // with threads/fork it works without the additional steps to persist the ShMem regardless
                let status = Command::new(env::current_exe().unwrap())
                    .env(
                        "SHMEM_ID",
                        CStr::from_bytes_until_nul(description.id.as_array())
                            .unwrap()
                            .to_str()
                            .unwrap(),
                    )
                    .env("SHMEM_SIZE", description.size.to_string())
                    .arg("tests::test_persist_shmem")
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .unwrap();

                assert!(status.success());
                assert_eq!(shmem[0], 1);
                provider.release_shmem(&mut shmem);
            }
            Err(e) => panic!("{e}"),
        }

        Ok(())
    }

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore)]
    fn test_shmem_release() -> Result<(), Error> {
        let mut provider = StdShMemProvider::new()?;
        let mut shmem = provider.new_shmem(1024)?;
        provider.release_shmem(&mut shmem);
        drop(shmem);
        Ok(())
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    #[cfg(all(unix, not(target_os = "android")))]
    fn test_mmap_shmem_release() -> Result<(), Error> {
        use crate::{MmapShMem, MmapShMemProvider, ShMem, ShMemId};

        let mut provider = MmapShMemProvider::new()?;
        let mut shmem = provider.new_shmem(1024)?;
        assert!(
            provider
                .shmem_from_id_and_size(shmem.id(), 1 << 20)
                .is_err()
        );
        provider.release_shmem(&mut shmem);
        drop(shmem);

        // fd-mode attach must duplicate the fd so dropping the clone never closes the owner's fd.
        let mut fd_owner = MmapShMem::new(4096, format!("la_dp_{:x}", std::process::id()), true)?;
        fd_owner[0] = 0x5A;
        let fd_clone = MmapShMem::shmem_from_id_and_size(fd_owner.id(), 4096, true)?;
        assert_ne!(fd_clone.id(), fd_owner.id());
        assert_eq!(fd_clone[0], 0x5A);
        drop(fd_clone);
        let owner_fd: i32 = fd_owner.id().into();
        // # Safety
        // `F_GETFD` only queries whether `owner_fd` is still open.
        assert_ne!(unsafe { libc::fcntl(owner_fd, libc::F_GETFD) }, -1);
        drop(fd_owner);

        assert!(MmapShMem::shmem_from_id_and_size(ShMemId::from_string("-1"), 4096, true).is_err());
        let non_nul = ShMemId { id: [b'9'; 20] };
        assert!(MmapShMem::shmem_from_id_and_size(non_nul, 4096, true).is_err());
        assert!(MmapShMem::shmem_from_id_and_size(non_nul, 4096, false).is_err());
        Ok(())
    }

    #[test]
    #[serial]
    #[cfg(all(unix, feature = "std", not(target_os = "haiku")))]
    #[cfg_attr(miri, ignore)]
    fn test_rc_shmem_release() -> Result<(), Error> {
        use crate::{RcShMemProvider, ShMem as _};

        let mut provider = RcShMemProvider::<StdShMemProvider>::new()?;
        let shmem = provider.new_shmem(1024)?;
        let id = shmem.id();
        assert_eq!(shmem.len(), 1024);
        drop(shmem);
        assert!(provider.shmem_from_id_and_size(id, 1024).is_err());
        Ok(())
    }

    #[test]
    #[cfg(all(
        unix,
        feature = "std",
        not(any(target_os = "android", target_os = "haiku"))
    ))]
    #[cfg_attr(miri, ignore)]
    fn test_common_unix_shmem_owner() -> Result<(), Error> {
        use crate::{ShMem, ShMemId, ShMemProvider, UnixShMemProvider};

        let mut provider = UnixShMemProvider::new()?;
        let owner_shmem = provider.new_shmem(1024)?;
        assert!(owner_shmem.is_owner());
        assert!(
            provider
                .shmem_from_id_and_size(owner_shmem.id(), 1 << 20)
                .is_err()
        );
        assert!(
            provider
                .shmem_from_id_and_size(
                    ShMemId {
                        id: [b'9'; ShMemId::LEN]
                    },
                    1024
                )
                .is_err()
        );

        let attached_shmem = provider.shmem_from_id_and_size(owner_shmem.id(), 1024)?;
        assert!(!attached_shmem.is_owner());

        // Dropping attached non-owner must not destroy the segment
        drop(attached_shmem);
        let reattached = provider.shmem_from_id_and_size(owner_shmem.id(), 1024)?;
        assert_eq!(reattached.len(), 1024);
        drop(reattached);
        assert_eq!(owner_shmem.len(), 1024);

        drop(owner_shmem);
        Ok(())
    }

    #[test]
    fn test_nop_shmem_size_and_alignment() -> Result<(), Error> {
        use crate::NopShMemProvider;

        #[repr(align(64))]
        struct OverAlignedZst;

        let mut provider = NopShMemProvider::new()?;
        assert!(provider.new_on_shmem(OverAlignedZst).is_err());
        assert_eq!(provider.new_shmem(13)?.len(), 13);
        assert!(provider.new_shmem(0)?.is_empty());
        Ok(())
    }

    #[test]
    #[serial]
    #[cfg(all(feature = "std", any(target_os = "linux", target_vendor = "apple")))]
    #[cfg_attr(miri, ignore)]
    fn test_served_shmem_double_release() -> Result<(), Error> {
        #[cfg(target_vendor = "apple")]
        use crate::MmapShMemProvider as InnerProvider;
        #[cfg(target_os = "linux")]
        use crate::unix_shmem::memfd::MemfdShMemProvider as InnerProvider;
        use crate::{ServedShMemProvider, ShMem as _};

        let mut provider = ServedShMemProvider::<InnerProvider>::new()?;
        let mut shmem = provider.new_shmem(1024)?;
        shmem[0] = 42;
        assert_eq!(shmem[0], 42);
        let id_before = shmem.id();
        provider.release_shmem(&mut shmem);
        assert!(shmem.is_empty());
        assert_eq!(shmem.map_size(), 0);
        assert_eq!(shmem.id(), id_before);
        provider.release_shmem(&mut shmem);
        Ok(())
    }
}

#[cfg(test)]
mod win32_id_tests {
    use core::ffi::CStr;

    use fast_rands::{Rand, StdRand};

    use crate::format_win32_shmem_id;

    #[test]
    fn test_format_win32_shmem_id() {
        let id = format_win32_shmem_id(0x1234_5678_9abc_def0);
        let bytes = id.as_array();
        assert_eq!(bytes, b"libafl_0fedcba98765\0");
        let cstr = CStr::from_bytes_until_nul(bytes).unwrap();
        assert_eq!(cstr.to_bytes().len(), 19);

        let mut rand = StdRand::with_seed(0xdead_beef_cafe_babe);
        let first = format_win32_shmem_id(rand.next());
        let second = format_win32_shmem_id(rand.next());
        assert_ne!(first, second);
    }
}
