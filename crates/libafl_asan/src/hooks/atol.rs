use core::ffi::{c_char, c_long};

use log::trace;

use super::atoi::parse_c_int;

/// # Safety
/// If `s` is non-null, it must point to a valid NUL-terminated C string (or readable bytes up
/// through the first non-digit character after optional whitespace and sign) under an
/// initialized ASan runtime.
#[unsafe(export_name = "patch_atol")]
pub unsafe extern "C" fn atol(s: *const c_char) -> c_long {
    // # Safety
    // Forwards `s` under `atol`'s caller precondition with `c_long::MAX` bounds and static NUL-
    // terminated `CStr` panic messages to `parse_c_int`.
    unsafe {
        trace!("atol - s: {s:p}");
        parse_c_int(
            s,
            c_long::MAX as u64,
            c"atol - s is null",
            c"atol - overflow",
        ) as c_long
    }
}
