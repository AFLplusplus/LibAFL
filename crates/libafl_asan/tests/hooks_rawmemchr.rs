#[cfg(test)]
#[cfg(feature = "hooks")]
mod tests {
    use core::{
        ffi::{c_int, c_void},
        ptr::null_mut,
    };

    use libafl_asan::{expect_panic, hooks::rawmemchr::rawmemchr};

    #[test]
    fn test_rawmemchr_bounds() {
        use libafl_asan::{asan_alloc, asan_dealloc};

        // # Safety
        // `asan_alloc(4, 8)` returns a 4-byte writable buffer initialized with `b"abcx"`, ensuring
        // `rawmemchr` finds `b'x'` in-bounds at `buf.add(3)` before `asan_dealloc` frees `buf`.
        unsafe {
            let buf = asan_alloc(4, 8) as *mut u8;
            core::slice::from_raw_parts_mut(buf, 4).copy_from_slice(b"abcx");
            assert_eq!(
                rawmemchr(buf.cast(), b'x' as c_int),
                buf.add(3) as *mut c_void
            );
            asan_dealloc(buf.cast());
        }
    }

    #[test]
    fn test_rawmemchr_poisoned_match() {
        use libafl_asan::{asan_alloc, asan_dealloc};

        expect_panic();
        // # Safety
        // `asan_alloc(1, 8)` maps a 1-byte buffer set to `b'x'`; `asan_dealloc` poisons its shadow
        // memory in quarantine while keeping the byte mapped so `rawmemchr` stops at offset 0 and
        // triggers the expected ASan use-after-free panic caught by `expect_panic()`.
        unsafe {
            let buf = asan_alloc(1, 8) as *mut u8;
            *buf = b'x';
            asan_dealloc(buf.cast());
            rawmemchr(buf.cast(), b'x' as c_int);
        }
        unreachable!();
    }

    #[test]
    fn test_rawmemchr_null_buffer() {
        expect_panic();
        unsafe { rawmemchr(null_mut(), 0) };
        unreachable!()
    }

    #[test]
    fn test_rawmemchr_find_first() {
        let data = "abcdefghij".as_bytes();
        let c = 'a' as c_int;
        let ret = unsafe { rawmemchr(data.as_ptr() as *const c_void, c) };
        assert_eq!(ret, data.as_ptr() as *mut c_void);
    }

    #[test]
    fn test_rawmemchr_find_last() {
        let data = "abcdefghij".as_bytes();
        let c = 'j' as c_int;
        let ret = unsafe { rawmemchr(data.as_ptr() as *const c_void, c) };
        assert_eq!(ret, unsafe {
            data.as_ptr().add(data.len() - 1) as *mut c_void
        });
    }

    #[test]
    fn test_rawmemchr_find_mid() {
        let data = "abcdefghij".as_bytes();
        let c = 'e' as c_int;
        let ret = unsafe { rawmemchr(data.as_ptr() as *const c_void, c) };
        assert_eq!(ret, unsafe { data.as_ptr().add(4) as *mut c_void });
    }

    #[test]
    fn test_rawmemchr_find_repeated() {
        let data = "ababababab".as_bytes();
        let c = 'b' as c_int;
        let ret = unsafe { rawmemchr(data.as_ptr() as *const c_void, c) };
        assert_eq!(ret, unsafe { data.as_ptr().add(1) as *mut c_void });
    }
}
