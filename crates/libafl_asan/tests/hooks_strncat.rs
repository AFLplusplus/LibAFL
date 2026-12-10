#[cfg(test)]
#[cfg(feature = "hooks")]
mod tests {
    use core::{
        ffi::c_char,
        ptr::{null, null_mut},
    };

    use libafl_asan::{expect_panic, hooks::strncat::strncat};

    #[test]
    fn test_strncat_bounds() {
        use libafl_asan::{asan_alloc, asan_dealloc};

        // # Safety
        // `asan_alloc` allocates disjoint 6-byte `s` (`"ab\0zzz"`) and 3-byte `ct` (`"cde"`)
        // buffers, so `strncat(..., 3)` appends 3 bytes plus NUL within `s`'s 6-byte capacity
        // before `asan_dealloc` frees both buffers.
        unsafe {
            let s = asan_alloc(6, 8) as *mut u8;
            core::slice::from_raw_parts_mut(s, 6).copy_from_slice(b"ab\0zzz");
            let ct = asan_alloc(3, 8) as *mut u8;
            core::slice::from_raw_parts_mut(ct, 3).copy_from_slice(b"cde");
            assert_eq!(
                strncat(s as *mut c_char, ct as *const c_char, 3),
                s as *mut c_char
            );
            assert_eq!(core::slice::from_raw_parts(s, 6), b"abcde\0");
            asan_dealloc(ct.cast());
            asan_dealloc(s.cast());
        }
    }

    #[test]
    fn test_strncat_zero_length() {
        let mut dst = *b"ab\0";
        let src = c"cd";
        // # Safety
        // `dst` is a valid mutable NUL-terminated buffer and `src` is a disjoint valid C string;
        // when `n == 0`, `strncat` validates `dst` without reading `ct` (matching glibc and ASan).
        unsafe {
            let dst_ptr = dst.as_mut_ptr().cast::<c_char>();
            assert_eq!(strncat(dst_ptr, src.as_ptr(), 0), dst_ptr);
            assert_eq!(&dst, b"ab\0");
            let dst_ptr = dst.as_mut_ptr().cast::<c_char>();
            assert_eq!(strncat(dst_ptr, null(), 0), dst_ptr);
            assert_eq!(&dst, b"ab\0");
        }
    }

    #[test]
    fn test_strncat_null_s_zero_length() {
        expect_panic();
        // # Safety
        // `strncat` always validates `s` even when `n == 0` and triggers `asan_panic` (caught by
        // `expect_panic()`).
        unsafe { strncat(null_mut(), c"a".as_ptr(), 0) };
        unreachable!();
    }

    #[test]
    fn test_strncat_null_s() {
        expect_panic();
        let data = [0u8; 10];
        unsafe { strncat(null_mut(), data.as_ptr() as *const c_char, data.len()) };
        unreachable!();
    }

    #[test]
    fn test_strncat_null_s2() {
        expect_panic();
        let mut data = [0u8; 10];
        unsafe { strncat(data.as_mut_ptr() as *mut c_char, null(), 10) };
        unreachable!();
    }

    #[test]
    fn test_strncat_zero_length_both() {
        let mut dst = [0u8; 10];
        let src = [0u8; 10];
        let ret = unsafe {
            strncat(
                dst.as_mut_ptr() as *mut c_char,
                src.as_ptr() as *const c_char,
                src.len(),
            )
        };
        assert_eq!(ret, dst.as_mut_ptr() as *mut c_char);
    }

    #[test]
    fn test_strncat_appends() {
        let mut vec = "abcde\0zzzzzzzzzzzzzzz".as_bytes().to_vec();
        let s = vec.as_mut_slice();
        let ct = c"fghij";
        let ret = unsafe {
            strncat(
                s.as_ptr() as *mut c_char,
                ct.as_ptr() as *const c_char,
                ct.count_bytes(),
            )
        };
        assert_eq!(ret, s.as_ptr() as *mut c_char);
        let expected = c"abcdefghij";
        expected
            .to_bytes()
            .iter()
            .zip(s.iter())
            .for_each(|(x, y)| assert_eq!(*x, *y));
    }

    #[test]
    fn test_strncat_appends_partial() {
        let mut vec = "abcde\0zzzzzzzzzzzzzzz".as_bytes().to_vec();
        let s = vec.as_mut_slice();
        let ct = c"fghij";
        let ret = unsafe { strncat(s.as_ptr() as *mut c_char, ct.as_ptr() as *const c_char, 3) };
        assert_eq!(ret, s.as_ptr() as *mut c_char);
        let expected = c"abcdefgh";
        expected
            .to_bytes()
            .iter()
            .zip(s.iter())
            .for_each(|(x, y)| assert_eq!(*x, *y));
    }
}
