use core::ffi::{c_char, c_int};

use log::trace;

use crate::{asan_panic, hooks::strncmp::strncmp};

/// # Safety
/// See man pages
#[unsafe(export_name = "patch_strcmp")]
pub unsafe extern "C" fn strcmp(cs: *const c_char, ct: *const c_char) -> c_int {
    unsafe {
        trace!("strcmp - cs: {cs:p}, ct: {ct:p}");

        if cs.is_null() {
            asan_panic(c"strcmp - cs is null".as_ptr() as *const c_char);
        }

        if ct.is_null() {
            asan_panic(c"strcmp - ct is null".as_ptr() as *const c_char);
        }

        strncmp(cs, ct, usize::MAX)
    }
}
