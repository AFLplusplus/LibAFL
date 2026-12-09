#[cfg(test)]
#[cfg(feature = "hooks")]
mod tests {
    use core::{ffi::c_char, ptr::null};

    use libafl_asan::{expect_panic, hooks::strnlen::strnlen};

    #[test]
    fn test_strnlen_zero_length() {
        let ret = unsafe { strnlen(null() as *const c_char, 0) };
        assert_eq!(ret, 0);
    }

    #[test]
    fn test_strnlen_cs_null() {
        expect_panic();
        unsafe { strnlen(null() as *const c_char, 10) };
        unreachable!();
    }

    #[test]
    fn test_strnlen_cs_empty() {
        let data = c"";
        let ret = unsafe { strnlen(data.as_ptr() as *const c_char, 10) };
        assert_eq!(ret, 0);
    }

    #[test]
    fn test_strnlen_full() {
        let data = c"abcdefghij";
        // # Safety
        // `data` is a valid NUL-terminated C string literal readable for `data.count_bytes()`
        // bytes.
        let ret = unsafe { strnlen(data.as_ptr() as *const c_char, data.count_bytes()) };
        assert_eq!(ret, 10);
    }

    #[test]
    fn test_strnlen_bounded() {
        use libafl_asan::{asan_alloc, asan_dealloc};

        // # Safety
        // `c"abcdefghij"` is a valid 10-byte C string literal, so reading at most 5 bytes is
        // in-bounds.
        assert_eq!(unsafe { strnlen(c"abcdefghij".as_ptr(), 5) }, 5);
        // # Safety
        // `asan_alloc(4, 8)` allocates 4 bytes initialized to `"abcd"`, so `strnlen(..., 4)` reads
        // at most those 4 bytes before `asan_dealloc` frees `exact`.
        unsafe {
            let exact = asan_alloc(4, 8) as *mut u8;
            core::slice::from_raw_parts_mut(exact, 4).copy_from_slice(b"abcd");
            assert_eq!(strnlen(exact as *const c_char, 4), 4);
            asan_dealloc(exact.cast());
        }
    }

    #[test]
    fn test_strnlen_partial() {
        let data = c"abcdefghij";
        let ret = unsafe { strnlen(data.as_ptr() as *const c_char, 5) };
        assert_eq!(ret, 5);
    }
}
