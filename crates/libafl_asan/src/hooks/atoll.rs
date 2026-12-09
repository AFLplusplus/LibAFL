use core::ffi::{c_char, c_longlong};

use log::trace;

use super::atoi::parse_c_int;

/// # Safety
/// If `s` is non-null, it must point to a valid NUL-terminated C string (or readable bytes up
/// through the first non-digit character after optional whitespace and sign) under an
/// initialized ASan runtime.
#[unsafe(export_name = "patch_atoll")]
pub unsafe extern "C" fn atoll(s: *const c_char) -> c_longlong {
    // # Safety
    // Forwards `s` under `atoll`'s caller precondition with `c_longlong::MAX` bounds and static
    // NUL-terminated `CStr` panic messages to `parse_c_int`.
    unsafe {
        trace!("atoll - s: {s:p}");
        parse_c_int(
            s,
            c_longlong::MAX as u64,
            c"atoll - s is null",
            c"atoll - overflow",
        ) as c_longlong
    }
}
