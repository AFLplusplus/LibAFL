use core::ffi::{CStr, c_char, c_long};

#[cfg(not(target_os = "macos"))]
use libc::SYS_write;
use libc::{c_int, c_void};
use log::trace;

use crate::{
    GuestAddr, asan_load, asan_panic, asan_swap, asan_sym, size_t, ssize_t,
    symbols::{AtomicGuestAddr, Function, FunctionPointer},
};

#[cfg(target_os = "macos")]
#[expect(non_upper_case_globals)]
const SYS_write: libc::c_long = 0x2000004;

#[derive(Debug)]
struct FunctionSyscall;

impl Function for FunctionSyscall {
    type Func = unsafe extern "C" fn(num: c_long, ...) -> c_long;
    const NAME: &'static CStr = c"syscall";
}

static SYSCALL_ADDR: AtomicGuestAddr = AtomicGuestAddr::new();

/// # Safety
/// If `count > 0` and `buf` is non-null, `buf` must point to initialized readable memory of at
/// least `count` bytes, and the ASan runtime and libc `syscall` symbol must be initialized.
#[unsafe(export_name = "patch_write")]
pub unsafe extern "C" fn write(fd: c_int, buf: *const c_void, count: size_t) -> ssize_t {
    // # Safety
    // When `count != 0`, null `buf` aborts via `asan_panic` and `asan_load` validates the
    // `count`-byte source range; `FunctionSyscall::as_ptr` reconstructs the resolved libc
    // `syscall` entry point to invoke `SYS_write` with the validated arguments.
    unsafe {
        trace!("write - fd: {fd:#x}, buf: {buf:p}, count: {count:#x}");

        if count != 0 {
            if buf.is_null() {
                asan_panic(c"write - buf is null".as_ptr() as *const c_char);
            }
            asan_load(buf, count);
        }
        let addr = SYSCALL_ADDR.get_or_insert_with(|| {
            asan_sym(FunctionSyscall::NAME.as_ptr() as *const c_char) as GuestAddr
        });
        let fn_syscall = FunctionSyscall::as_ptr(addr).unwrap();
        asan_swap(false);
        let ret = fn_syscall(SYS_write, fd, buf, count);
        asan_swap(true);
        ret as ssize_t
    }
}
