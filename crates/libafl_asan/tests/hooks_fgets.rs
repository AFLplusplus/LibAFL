#[cfg(test)]
#[cfg(all(feature = "hooks", feature = "libc"))]
mod tests {
    use core::{
        ffi::{c_char, c_int},
        ptr::null_mut,
    };

    use libafl_asan::{expect_panic, hooks::fgets::fgets};
    use libc::FILE;

    #[test]
    fn test_read_null_stream() {
        let mut buf = [0u8; 10];
        expect_panic();

        unsafe {
            fgets(
                buf.as_mut_ptr() as *mut c_char,
                buf.len() as c_int,
                null_mut(),
            )
        };
        unreachable!();
    }

    #[test]
    fn test_read_null_buff() {
        let stream = 0xdeadface as *mut FILE;
        expect_panic();

        // # Safety
        // `fgets` checks `buf.is_null()` and triggers `asan_panic` (caught by `expect_panic()`)
        // before reading `stream` or invoking libc `fgets`.
        unsafe { fgets(null_mut(), 10, stream) };
        unreachable!();
    }

    #[test]
    fn test_fgets_non_positive_len() {
        let mut buf = [0u8; 10];
        let stream = 0xdeadface as *mut FILE;
        // # Safety
        // `fgets` returns null immediately when `n <= 0` after the non-null `stream` check without
        // dereferencing `buf` or `stream`.
        assert!(unsafe { fgets(buf.as_mut_ptr() as *mut c_char, 0, stream) }.is_null());
        // # Safety
        // `fgets` returns null immediately for negative `n` without dereferencing `buf` or
        // `stream`.
        assert!(unsafe { fgets(buf.as_mut_ptr() as *mut c_char, -5, stream) }.is_null());
        // # Safety
        // `fgets` returns null immediately when `n == 0` before checking or dereferencing `buf` or
        // `stream`.
        assert!(unsafe { fgets(null_mut(), 0, stream) }.is_null());
        // # Safety
        // `fgets` returns null immediately for negative `n` before checking or dereferencing `buf`
        // or `stream`.
        assert!(unsafe { fgets(null_mut(), -5, stream) }.is_null());
    }
}
