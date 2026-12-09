use core::{
    ffi::{c_char, c_void},
    ptr::{copy, write_bytes},
};

use log::trace;

use crate::{asan_load, asan_panic, asan_store, size_t};

/// # Safety
/// When `dsize > 0` and `dst`/`src` are non-null, `src` must be readable up to its first NUL
/// byte or `dsize` bytes (whichever comes first), `dst` must be writable for `dsize` bytes
/// without overlapping `src`, and the ASan runtime must be initialized.
#[unsafe(export_name = "patch_stpncpy")]
pub unsafe extern "C" fn stpncpy(
    dst: *mut c_char,
    src: *const c_char,
    dsize: size_t,
) -> *mut c_char {
    // # Safety
    // For `dsize > 0`, null `dst` or `src` aborts via `asan_panic`. Under the caller's contract,
    // `src.add(len)` reads at most `dsize` bytes up to the first NUL, `asan_load`/`asan_store`
    // verify the read and `dsize`-byte write ranges, and `copy`/`write_bytes` stay within `dst`.
    unsafe {
        trace!("stpncpy - dst: {dst:p}, src: {src:p}, dsize: {dsize:#x}");

        if dsize == 0 {
            return dst;
        }

        if dst.is_null() {
            asan_panic(c"stpncpy - dst is null".as_ptr() as *const c_char);
        }

        if src.is_null() {
            asan_panic(c"stpncpy - src is null".as_ptr() as *const c_char);
        }

        let mut len = 0;
        while len < dsize && *src.add(len) != 0 {
            len += 1;
        }
        asan_load(
            src as *const c_void,
            if len < dsize { len + 1 } else { len },
        );
        asan_store(dst as *const c_void, dsize);

        copy(src, dst, len);
        write_bytes(dst.add(len), 0, dsize - len);
        dst.add(len)
    }
}
