#[cfg(test)]
#[cfg(feature = "hooks")]
mod tests {
    use core::{
        ffi::c_char,
        ptr::{null, null_mut},
        slice::from_raw_parts,
    };

    use libafl_asan::{expect_panic, hooks::strncpy::strncpy};

    #[test]
    fn test_strncpy_bounds() {
        use libafl_asan::{asan_alloc, asan_dealloc};

        // # Safety
        // `asan_alloc` allocates disjoint 3-byte `src` (`"abc"`) and 5-byte `dst` (`"zzzzz"`)
        // buffers; `strncpy` writes at most 3 and 5 bytes respectively into `dst` (with valid
        // NUL-terminated `c"xy"`), and both allocations are freed once via `asan_dealloc`.
        unsafe {
            let src = asan_alloc(3, 8) as *mut u8;
            let dst = asan_alloc(5, 8) as *mut u8;
            core::slice::from_raw_parts_mut(src, 3).copy_from_slice(b"abc");
            core::slice::from_raw_parts_mut(dst, 5).copy_from_slice(b"zzzzz");
            assert_eq!(
                strncpy(dst as *mut c_char, src as *const c_char, 3),
                dst as *mut c_char
            );
            assert_eq!(from_raw_parts(dst, 5), b"abczz");
            assert_eq!(
                strncpy(dst as *mut c_char, c"xy".as_ptr(), 5),
                dst as *mut c_char
            );
            assert_eq!(from_raw_parts(dst, 5), b"xy\0\0\0");
            asan_dealloc(dst.cast());
            asan_dealloc(src.cast());
        }
    }

    #[test]
    fn test_strncpy_zero_length() {
        // # Safety
        // `strncpy` returns `dst` immediately without dereferencing `dst` or `src` when `n == 0`.
        let ret = unsafe { strncpy(null_mut(), null(), 0) };
        assert_eq!(ret, null_mut());
    }

    #[test]
    fn test_strncpy_null_dest() {
        expect_panic();
        let data = [0u8; 10];
        unsafe { strncpy(null_mut(), data.as_ptr() as *const c_char, data.len()) };
        unreachable!();
    }

    #[test]
    fn test_strncpy_null_src() {
        expect_panic();
        let mut data = [0u8; 10];
        unsafe { strncpy(data.as_mut_ptr() as *mut c_char, null(), data.len()) };
        unreachable!();
    }

    #[test]
    fn test_strncpy_full() {
        let mut vec = "abcde\0zzzzzzzzzzzzzzz".as_bytes().to_vec();
        let dest = vec.as_mut_slice();
        let src = c"fghij";
        let ret = unsafe {
            strncpy(
                dest.as_ptr() as *mut c_char,
                src.as_ptr() as *const c_char,
                5,
            )
        };
        assert_eq!(ret, dest.as_ptr() as *mut c_char);
        let expected = "fghij\0zzzzzzzzzzzzzzz";
        expected
            .as_bytes()
            .iter()
            .zip(unsafe { from_raw_parts(dest.as_ptr(), dest.len()) })
            .for_each(|(x, y)| assert_eq!(*x, *y));
    }

    #[test]
    fn test_strncpy_partial() {
        let mut vec = "abcde\0zzzzzzzzzzzzzzz".as_bytes().to_vec();
        let dest = vec.as_mut_slice();
        let src = c"fghij";
        let ret = unsafe {
            strncpy(
                dest.as_ptr() as *mut c_char,
                src.as_ptr() as *const c_char,
                3,
            )
        };
        assert_eq!(ret, dest.as_ptr() as *mut c_char);
        let expected = "fghde\0zzzzzzzzzzzzzzz";
        expected
            .as_bytes()
            .iter()
            .zip(unsafe { from_raw_parts(dest.as_ptr(), dest.len()) })
            .for_each(|(x, y)| assert_eq!(*x, *y));
    }
}
