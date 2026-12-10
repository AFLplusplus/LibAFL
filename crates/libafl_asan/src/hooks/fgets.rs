use core::ffi::{CStr, c_char, c_int, c_void};

use libc::FILE;
use log::trace;

use crate::{
    GuestAddr, asan_load, asan_panic, asan_store, asan_swap, asan_sym,
    symbols::{AtomicGuestAddr, Function, FunctionPointer},
};

#[derive(Debug)]
struct FunctionFgets;

impl Function for FunctionFgets {
    type Func = unsafe extern "C" fn(buf: *mut c_char, n: c_int, stream: *mut FILE) -> *mut c_char;
    const NAME: &'static CStr = c"fgets";
}

static FGETS_ADDR: AtomicGuestAddr = AtomicGuestAddr::new();

/// # Safety
/// When `n > 0`, `buf` (if non-null) must be valid for writes of at least `n` bytes, `stream`
/// (if non-null) must point to a valid open `FILE` object, and the ASan runtime and underlying
/// libc `fgets` symbol must be initialized. When `n <= 0`, returns null without reading or
/// writing either pointer (matching POSIX.1-2024, glibc, musl, and compiler-rt ASan).
#[cfg_attr(not(feature = "test"), unsafe(no_mangle))]
#[cfg_attr(feature = "test", unsafe(export_name = "patch_fgets"))]
pub unsafe extern "C" fn fgets(buf: *mut c_char, n: c_int, stream: *mut FILE) -> *mut c_char {
    // # Safety
    // Non-positive `n` returns null immediately without touching `buf` or `stream`. For `n > 0`,
    // null `buf` or `stream` triggers `asan_panic` with static NUL-terminated messages;
    // `asan_store` and `asan_load` validate the `n`-byte buffer and `FILE` pointer, and
    // `FunctionFgets::as_ptr` reconstructs the resolved libc `fgets` symbol for the FFI call.
    unsafe {
        trace!("fgets - buf: {buf:p}, n: {n:#x}, stream: {stream:p}");

        if n <= 0 {
            return core::ptr::null_mut();
        }

        if buf.is_null() {
            asan_panic(c"fgets - buf is null".as_ptr() as *const c_char);
        }

        if stream.is_null() {
            asan_panic(c"fgets - stream is null".as_ptr() as *const c_char);
        }

        asan_store(buf as *const c_void, n as usize);
        // `libc::FILE` is an opaque ZST on some platforms (`size_of::<FILE>() == 0`), so probe at
        // least 1 byte to catch null/poisoned/freed stream pointers.
        asan_load(stream as *const c_void, size_of::<FILE>().max(1));
        let addr = FGETS_ADDR.get_or_insert_with(|| {
            asan_sym(FunctionFgets::NAME.as_ptr() as *const c_char) as GuestAddr
        });
        let fn_fgets = FunctionFgets::as_ptr(addr).unwrap();
        asan_swap(false);
        let ret = fn_fgets(buf, n, stream);
        asan_swap(true);
        ret
    }
}
