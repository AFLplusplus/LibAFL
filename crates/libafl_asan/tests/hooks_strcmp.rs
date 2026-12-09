#[cfg(test)]
#[cfg(feature = "hooks")]
mod tests {
    use core::{ffi::c_char, ptr::null};

    use libafl_asan::{expect_panic, hooks::strcmp::strcmp};

    #[test]
    fn test_strcmp_bounds() {
        use libafl_asan::{asan_alloc, asan_dealloc};

        // # Safety
        // `hi` and `lo` are NUL-terminated 2-byte arrays, and `short` is a 1-byte `asan_alloc`
        // buffer set to `b'z'` where `strcmp(c"abcdef", short)` stops on the index-0 mismatch
        // before `asan_dealloc` frees `short`.
        unsafe {
            let hi = [0x80u8, 0];
            let lo = [0x7fu8, 0];
            assert!(strcmp(hi.as_ptr().cast(), lo.as_ptr().cast()) > 0);
            let short = asan_alloc(1, 8) as *mut u8;
            *short = b'z';
            assert!(strcmp(c"abcdef".as_ptr(), short.cast()) < 0);
            asan_dealloc(short.cast());
        }
    }

    #[test]
    fn test_strcmp_null_s1() {
        expect_panic();
        let data = [0u8; 10];
        unsafe { strcmp(null(), data.as_ptr() as *const c_char) };
        unreachable!();
    }

    #[test]
    fn test_strcmp_null_s2() {
        expect_panic();
        let data = [0u8; 10];
        unsafe { strcmp(data.as_ptr() as *const c_char, null()) };
        unreachable!();
    }

    #[test]
    fn test_strcmp_eq() {
        let mut data = [1u8; 10];
        data[9] = 0;
        // # Safety
        // `data` is a 10-byte stack array NUL-terminated at index 9, so both pointers reference a
        // valid C string.
        let ret = unsafe {
            strcmp(
                data.as_ptr() as *const c_char,
                data.as_ptr() as *const c_char,
            )
        };
        assert_eq!(ret, 0);
    }

    #[test]
    fn test_strcmp_zero_length_both() {
        let data = [0u8; 10];
        let ret = unsafe {
            strcmp(
                data.as_ptr() as *const c_char,
                data.as_ptr() as *const c_char,
            )
        };
        assert_eq!(ret, 0);
    }

    #[test]
    fn test_strcmp_zero_length_s1() {
        let data1 = [0u8; 10];
        let data2 = [1u8; 10];
        let ret = unsafe {
            strcmp(
                data1.as_ptr() as *const c_char,
                data2.as_ptr() as *const c_char,
            )
        };
        assert!(ret < 0);
    }

    #[test]
    fn test_strcmp_zero_length_s2() {
        let data1 = [1u8; 10];
        let data2 = [0u8; 10];
        let ret = unsafe {
            strcmp(
                data1.as_ptr() as *const c_char,
                data2.as_ptr() as *const c_char,
            )
        };
        assert!(ret > 0);
    }

    #[test]
    fn test_strcmp_eq_string() {
        let data1 = c"abcdefghij";
        let data2 = c"abcdefghij";
        let ret = unsafe {
            strcmp(
                data1.as_ptr() as *const c_char,
                data2.as_ptr() as *const c_char,
            )
        };
        assert_eq!(ret, 0);
    }

    #[test]
    fn test_strcmp_s1_shorter() {
        let data1 = c"abcdefghi";
        let data2 = c"abcdefghij";
        let ret = unsafe {
            strcmp(
                data1.as_ptr() as *const c_char,
                data2.as_ptr() as *const c_char,
            )
        };
        assert!(ret < 0);
    }

    #[test]
    fn test_strcmp_s1_longer() {
        let data1 = c"abcdefghij";
        let data2 = c"abcdefghi";
        let ret = unsafe {
            strcmp(
                data1.as_ptr() as *const c_char,
                data2.as_ptr() as *const c_char,
            )
        };
        assert!(ret > 0);
    }

    #[test]
    fn test_strcmp_s1_less_than() {
        let data1 = c"abcdefghii";
        let data2 = c"abcdefghij";
        let ret = unsafe {
            strcmp(
                data1.as_ptr() as *const c_char,
                data2.as_ptr() as *const c_char,
            )
        };
        assert!(ret < 0);
    }

    #[test]
    fn test_strcmp_s1_greater_than() {
        let data1 = c"abcdefghik";
        let data2 = c"abcdefghij";
        let ret = unsafe {
            strcmp(
                data1.as_ptr() as *const c_char,
                data2.as_ptr() as *const c_char,
            )
        };
        assert!(ret > 0);
    }

    #[test]
    fn test_strcmp_case_not_ignored() {
        let data1 = c"abcdefghijklmnopqrstuvwxyz";
        let data2 = c"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let ret = unsafe {
            strcmp(
                data1.as_ptr() as *const c_char,
                data2.as_ptr() as *const c_char,
            )
        };
        assert!(ret > 0);
    }
}
