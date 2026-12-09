#[cfg(test)]
#[cfg(feature = "hooks")]
mod tests {
    use core::{ffi::c_char, ptr::null};

    use libafl_asan::{expect_panic, hooks::strcasecmp::strcasecmp};

    #[test]
    fn test_strcasecmp_bounds() {
        use libafl_asan::{asan_alloc, asan_dealloc};

        // # Safety
        // `c"_"`, `c"A"`, `hi`, and `lo` are valid NUL-terminated strings; `short` is a 1-byte
        // `asan_alloc` buffer set to `b'z'` where `strcasecmp(c"abcdef", short)` stops on the
        // index-0 mismatch before `asan_dealloc` frees `short`.
        unsafe {
            assert!(strcasecmp(c"_".as_ptr(), c"A".as_ptr()) < 0);
            let hi = [0x80u8, 0];
            let lo = [0x7fu8, 0];
            assert!(strcasecmp(hi.as_ptr().cast(), lo.as_ptr().cast()) > 0);
            let short = asan_alloc(1, 8) as *mut u8;
            *short = b'z';
            assert!(strcasecmp(c"abcdef".as_ptr(), short.cast()) < 0);
            asan_dealloc(short.cast());
        }
    }

    #[test]
    fn test_strcasecmp_null_s1() {
        expect_panic();
        let data = [0u8; 10];
        unsafe { strcasecmp(null(), data.as_ptr() as *const c_char) };
        unreachable!();
    }

    #[test]
    fn test_strcasecmp_null_s2() {
        expect_panic();
        let data = [0u8; 10];
        unsafe { strcasecmp(data.as_ptr() as *const c_char, null()) };
        unreachable!();
    }

    #[test]
    fn test_strcasecmp_eq() {
        let mut data = [1u8; 10];
        data[9] = 0;
        // # Safety
        // `data` is a 10-byte stack array NUL-terminated at index 9, so both pointers reference a
        // valid C string.
        let ret = unsafe {
            strcasecmp(
                data.as_ptr() as *const c_char,
                data.as_ptr() as *const c_char,
            )
        };
        assert_eq!(ret, 0);
    }

    #[test]
    fn test_strcasecmp_zero_length_both() {
        let data = [0u8; 10];
        let ret = unsafe {
            strcasecmp(
                data.as_ptr() as *const c_char,
                data.as_ptr() as *const c_char,
            )
        };
        assert_eq!(ret, 0);
    }

    #[test]
    fn test_strcasecmp_zero_length_s1() {
        let data1 = [0u8; 10];
        let data2 = [1u8; 10];
        let ret = unsafe {
            strcasecmp(
                data1.as_ptr() as *const c_char,
                data2.as_ptr() as *const c_char,
            )
        };
        assert!(ret < 0);
    }

    #[test]
    fn test_strcasecmp_zero_length_s2() {
        let data1 = [1u8; 10];
        let data2 = [0u8; 10];
        let ret = unsafe {
            strcasecmp(
                data1.as_ptr() as *const c_char,
                data2.as_ptr() as *const c_char,
            )
        };
        assert!(ret > 0);
    }

    #[test]
    fn test_strcasecmp_eq_string() {
        let data1 = c"abcdefghij";
        let data2 = c"abcdefghij";
        let ret = unsafe {
            strcasecmp(
                data1.as_ptr() as *const c_char,
                data2.as_ptr() as *const c_char,
            )
        };
        assert_eq!(ret, 0);
    }

    #[test]
    fn test_strcasecmp_s1_shorter() {
        let data1 = c"abcdefghi";
        let data2 = c"abcdefghij";
        let ret = unsafe {
            strcasecmp(
                data1.as_ptr() as *const c_char,
                data2.as_ptr() as *const c_char,
            )
        };
        assert!(ret < 0);
    }

    #[test]
    fn test_strcasecmp_s1_longer() {
        let data1 = c"abcdefghij";
        let data2 = c"abcdefghi";
        let ret = unsafe {
            strcasecmp(
                data1.as_ptr() as *const c_char,
                data2.as_ptr() as *const c_char,
            )
        };
        assert!(ret > 0);
    }

    #[test]
    fn test_strcasecmp_s1_less_than() {
        let data1 = c"abcdefghii";
        let data2 = c"abcdefghij";
        let ret = unsafe {
            strcasecmp(
                data1.as_ptr() as *const c_char,
                data2.as_ptr() as *const c_char,
            )
        };
        assert!(ret < 0);
    }

    #[test]
    fn test_strcasecmp_s1_greater_than() {
        let data1 = c"abcdefghik";
        let data2 = c"abcdefghij";
        let ret = unsafe {
            strcasecmp(
                data1.as_ptr() as *const c_char,
                data2.as_ptr() as *const c_char,
            )
        };
        assert!(ret > 0);
    }

    #[test]
    fn test_strcasecmp_case_ignored() {
        let data1 = c"abcdefghijklmnopqrstuvwxyz";
        let data2 = c"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let ret = unsafe {
            strcasecmp(
                data1.as_ptr() as *const c_char,
                data2.as_ptr() as *const c_char,
            )
        };
        assert_eq!(ret, 0);
    }
}
