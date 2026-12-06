use core::ffi::{c_char, c_int};

use log::trace;

use crate::{asan_panic, hooks::wcsncmp::wcsncmp, wchar_t};

/// # Safety
/// See man pages
#[unsafe(export_name = "patch_wcscmp")]
pub unsafe extern "C" fn wcscmp(cs: *const wchar_t, ct: *const wchar_t) -> c_int {
    unsafe {
        trace!("wcscmp - cs: {cs:p}, ct: {ct:p}");

        if cs.is_null() {
            asan_panic(c"wcscmp - cs is null".as_ptr() as *const c_char);
        }

        if ct.is_null() {
            asan_panic(c"wcscmp - ct is null".as_ptr() as *const c_char);
        }

        if !cs.is_aligned() || !ct.is_aligned() {
            asan_panic(c"wcscmp - unaligned pointer".as_ptr() as *const c_char);
        }

        wcsncmp(cs, ct, usize::MAX)
    }
}
