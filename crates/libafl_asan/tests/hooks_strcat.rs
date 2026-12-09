#[cfg(test)]
#[cfg(feature = "hooks")]
mod tests {
    use core::{
        ffi::c_char,
        ptr::{null, null_mut},
    };

    use libafl_asan::{expect_panic, hooks::strcat::strcat};

    #[test]
    fn test_strcat_bounds() {
        use libafl_asan::{asan_alloc, asan_dealloc};

        // # Safety
        // `asan_alloc` allocates disjoint 6-byte `s` (`"ab\0zzz"`) and 4-byte `ct` (`"cde\0"`)
        // buffers, so `strcat` writes within `s`'s 6-byte capacity before `asan_dealloc` frees
        // both buffers.
        unsafe {
            let s = asan_alloc(6, 8) as *mut u8;
            core::slice::from_raw_parts_mut(s, 6).copy_from_slice(b"ab\0zzz");
            let ct = asan_alloc(4, 8) as *mut u8;
            core::slice::from_raw_parts_mut(ct, 4).copy_from_slice(b"cde\0");
            assert_eq!(
                strcat(s as *mut c_char, ct as *const c_char),
                s as *mut c_char
            );
            assert_eq!(core::slice::from_raw_parts(s, 6), b"abcde\0");
            asan_dealloc(ct.cast());
            asan_dealloc(s.cast());
        }
    }

    #[test]
    fn test_strcat_poisoned_dest() {
        use libafl_asan::{asan_alloc, asan_dealloc, asan_unpoison};

        expect_panic();
        // # Safety
        // `asan_alloc(16, 8)` maps 16 bytes kept mapped in quarantine by `asan_dealloc`;
        // unpoisoning `[s + 8, s + 16)` leaves `[s, s + 8)` poisoned in ASan shadow memory so
        // `strcat` triggers the expected ASan panic caught by `expect_panic()`.
        unsafe {
            let s = asan_alloc(16, 8) as *mut u8;
            core::slice::from_raw_parts_mut(s, 16).copy_from_slice(b"aaaaaaaa\0zzzzzzz");
            asan_dealloc(s.cast());
            asan_unpoison(s.add(8).cast(), 8);
            strcat(s as *mut c_char, c"bc".as_ptr());
        }
        unreachable!();
    }

    #[test]
    fn test_strcat_null_s() {
        expect_panic();
        let data = [0u8; 10];
        unsafe { strcat(null_mut(), data.as_ptr() as *const c_char) };
        unreachable!();
    }

    #[test]
    fn test_strcat_null_s2() {
        expect_panic();
        let mut data = [0u8; 10];
        unsafe { strcat(data.as_mut_ptr() as *mut c_char, null()) };
        unreachable!();
    }

    #[test]
    fn test_strcat_zero_length_both() {
        let mut dst = [0u8; 10];
        let src = [0u8; 10];
        // # Safety
        // `dst` and `src` are disjoint NUL-filled 10-byte stack buffers (`strlen == 0`), so
        // `strcat` reads only the leading NUL bytes and writes the single terminating NUL byte
        // in-bounds at `dst[0]`.
        let ret = unsafe {
            strcat(
                dst.as_mut_ptr() as *mut c_char,
                src.as_ptr() as *const c_char,
            )
        };
        assert_eq!(ret, dst.as_mut_ptr() as *mut c_char);
    }

    #[test]
    fn test_strcat_appends() {
        let mut vec = "abcde\0zzzzzzzzzzzzzzz".as_bytes().to_vec();
        let s = vec.as_mut_slice();
        let ct = c"fghij";
        let ret = unsafe { strcat(s.as_ptr() as *mut c_char, ct.as_ptr() as *const c_char) };
        assert_eq!(ret, s.as_ptr() as *mut c_char);
        let expected = c"abcdefghij";
        expected
            .to_bytes()
            .iter()
            .zip(s.iter())
            .for_each(|(x, y)| assert_eq!(*x, *y));
    }
}
