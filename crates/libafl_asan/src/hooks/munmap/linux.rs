use core::ffi::{c_int, c_void};

use log::trace;
use rustix::mm::munmap as rmunmap;

use crate::{asan_untrack, hooks::size_t};

/// # Safety
/// `[addr, addr + len)` must not overlap any live memory still referenced by Rust or the ASan
/// runtime (i.e., it must be a region safe to unmap under POSIX `munmap`), and the ASan
/// runtime must be initialized.
#[cfg_attr(not(feature = "libc"), unsafe(export_name = "patch_munmap"))]
pub unsafe extern "C" fn munmap(addr: *mut c_void, len: size_t) -> c_int {
    // # Safety
    // The caller guarantees `[addr, addr + len)` is safe to unmap via `rmunmap`, and on success
    // `asan_untrack` removes the unmapped base address from ASan allocation tracking.
    unsafe {
        trace!("munmap - addr: {:p}, len: {:#x}", addr, len);

        if rmunmap(addr, len).is_ok() {
            asan_untrack(addr);
            0
        } else {
            -1
        }
    }
}
