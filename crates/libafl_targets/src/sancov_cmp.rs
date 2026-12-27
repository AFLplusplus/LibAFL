//! Sanitizer Coverage comparison functions

#[cfg(feature = "sancov_cmplog")]
use core::{
    cmp,
    ffi::{c_char, c_int, c_void},
};

#[cfg(feature = "sancov_cmplog")]
use crate::{CMPLOG_MAP_W, CMPLOG_RTN_LEN};

unsafe extern "C" {

    /// Trace an 8 bit `cmp`
    pub fn __sanitizer_cov_trace_cmp1(v0: u8, v1: u8);
    /// Trace a 16 bit `cmp`
    pub fn __sanitizer_cov_trace_cmp2(v0: u16, v1: u16);
    /// Trace a 32 bit `cmp`
    pub fn __sanitizer_cov_trace_cmp4(v0: u32, v1: u32);
    /// Trace a 64 bit `cmp`
    pub fn __sanitizer_cov_trace_cmp8(v0: u64, v1: u64);

    /// Trace an 8 bit constant `cmp`
    pub fn __sanitizer_cov_trace_const_cmp1(v0: u8, v1: u8);
    /// Trace a 16 bit constant `cmp`
    pub fn __sanitizer_cov_trace_const_cmp2(v0: u16, v1: u16);
    /// Trace a 32 bit constant `cmp`
    pub fn __sanitizer_cov_trace_const_cmp4(v0: u32, v1: u32);
    /// Trace a 64 bit constant `cmp`
    pub fn __sanitizer_cov_trace_const_cmp8(v0: u64, v1: u64);

    /// Trace a switch statement
    pub fn __sanitizer_cov_trace_switch(val: u64, cases: *const u64);
}

#[cfg(feature = "sancov_cmplog")]
#[inline]
fn cmplog_key(called_pc: *const c_void) -> usize {
    let k = called_pc.addr();
    ((k >> 4) ^ (k << 8)) & (CMPLOG_MAP_W - 1)
}

#[cfg(feature = "sancov_cmplog")]
#[inline]
unsafe fn log_strn(
    called_pc: *const c_void,
    s1: *const c_char,
    s2: *const c_char,
    n: usize,
    result: c_int,
) {
    if unsafe { crate::CMPLOG_ENABLED != 0 } && result != 0 {
        unsafe {
            crate::cmps::__libafl_targets_cmplog_routines_strn(
                cmplog_key(called_pc),
                s1.cast::<u8>(),
                s2.cast::<u8>(),
                cmp::min(n, CMPLOG_RTN_LEN),
            );
        }
    }
}

/// overriding `__sanitizer_weak_hook_memcmp`
/// # Safety
/// this function has raw pointer access
#[cfg(feature = "sancov_cmplog")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __sanitizer_weak_hook_memcmp(
    called_pc: *const c_void,
    s1: *const c_void,
    s2: *const c_void,
    n: usize,
    result: c_int,
) {
    if unsafe { crate::CMPLOG_ENABLED != 0 } && result != 0 {
        unsafe {
            crate::__libafl_targets_cmplog_routines_len(
                cmplog_key(called_pc),
                s1.cast::<u8>(),
                s2.cast::<u8>(),
                cmp::min(n, CMPLOG_RTN_LEN),
            );
        }
    }
}

/// overriding `__sanitizer_weak_hook_strncmp`
/// # Safety
/// this function has raw pointer access
#[cfg(feature = "sancov_cmplog")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __sanitizer_weak_hook_strncmp(
    called_pc: *const c_void,
    s1: *const c_char,
    s2: *const c_char,
    n: usize,
    result: c_int,
) {
    unsafe {
        log_strn(called_pc, s1, s2, n, result);
    }
}

/// overriding `__sanitizer_weak_hook_strncasecmp`
/// # Safety
/// this function has raw pointer access
#[cfg(feature = "sancov_cmplog")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __sanitizer_weak_hook_strncasecmp(
    called_pc: *const c_void,
    s1: *const c_char,
    s2: *const c_char,
    n: usize,
    result: c_int,
) {
    unsafe {
        log_strn(called_pc, s1, s2, n, result);
    }
}

/// overriding `__sanitizer_weak_hook_strcmp`
/// # Safety
/// this function has raw pointer access
#[cfg(feature = "sancov_cmplog")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __sanitizer_weak_hook_strcmp(
    called_pc: *const c_void,
    s1: *const c_char,
    s2: *const c_char,
    result: c_int,
) {
    unsafe {
        log_strn(called_pc, s1, s2, CMPLOG_RTN_LEN, result);
    }
}

/// overriding `__sanitizer_weak_hook_strcasecmp`
/// # Safety
/// this function has raw pointer access
#[cfg(feature = "sancov_cmplog")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __sanitizer_weak_hook_strcasecmp(
    called_pc: *const c_void,
    s1: *const c_char,
    s2: *const c_char,
    result: c_int,
) {
    unsafe {
        log_strn(called_pc, s1, s2, CMPLOG_RTN_LEN, result);
    }
}

#[cfg(all(test, unix, feature = "sancov_cmplog", not(miri)))]
mod tests {
    use core::{ffi::c_void, ptr};

    use libafl::observers::{CmpMap, CmpValues};
    use libafl_bolts::ToSlice;

    use super::{
        __sanitizer_weak_hook_memcmp, __sanitizer_weak_hook_strcasecmp,
        __sanitizer_weak_hook_strcmp, __sanitizer_weak_hook_strncasecmp,
        __sanitizer_weak_hook_strncmp, cmplog_key,
    };
    use crate::{CMPLOG_ENABLED, cmps::CMPLOG_MAP_PTR};

    #[test]
    fn test_sancov_cmp_magic_logging() {
        unsafe {
            let map = CMPLOG_MAP_PTR;
            (*map).reset().unwrap();
            let s1 = c"XXXXXXXX";
            let s2 = c"YYYYYYYY";

            CMPLOG_ENABLED = 0;
            let pc_disabled = 0x2468usize as *const c_void;
            __sanitizer_weak_hook_strcmp(pc_disabled, s1.as_ptr(), s2.as_ptr(), -1);
            __sanitizer_weak_hook_memcmp(
                pc_disabled,
                s1.as_ptr().cast(),
                s2.as_ptr().cast(),
                8,
                -1,
            );
            assert_eq!((*map).executions_for(cmplog_key(pc_disabled)), 0);
            // Pass null `cases` to prove the early return runs before reading `cases[0]`;
            // `cmplog_instructions_checked` also checks `libafl_cmplog_enabled`, so a valid array
            // would not catch a removed guard.
            #[cfg(not(feature = "sancov_value_profile"))]
            super::__sanitizer_cov_trace_switch(0x1234, ptr::null());

            CMPLOG_ENABLED = 1;

            let pc_guard = 0x1234usize as *const c_void;
            __sanitizer_weak_hook_strncmp(pc_guard, s1.as_ptr(), s2.as_ptr(), 8, -1);
            __sanitizer_weak_hook_strcmp(pc_guard, s1.as_ptr(), s2.as_ptr(), -1);
            __sanitizer_weak_hook_strncasecmp(pc_guard, s1.as_ptr(), s2.as_ptr(), 8, -1);
            __sanitizer_weak_hook_strcasecmp(pc_guard, s1.as_ptr(), s2.as_ptr(), -1);
            __sanitizer_weak_hook_memcmp(pc_guard, s1.as_ptr().cast(), s2.as_ptr().cast(), 8, -1);

            let pc_magic = 0x5678usize as *const c_void;
            __sanitizer_weak_hook_strcmp(
                pc_magic,
                b"AAAAAAAA\0JUNK_PAST_NUL_111111111".as_ptr().cast(),
                b"DEADBEEF\0JUNK_PAST_NUL_222222222".as_ptr().cast(),
                -1,
            );

            // A short non-NUL-terminated buffer right before a PROT_NONE guard page must not fault
            // when `strncmp` passes a bound larger than the readable buffer.
            let page_size = usize::try_from(libc::sysconf(libc::_SC_PAGESIZE)).unwrap();
            let mapping = libc::mmap(
                ptr::null_mut(),
                page_size * 2,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            );
            assert_ne!(mapping, libc::MAP_FAILED);
            assert_eq!(
                libc::mprotect(mapping.add(page_size), page_size, libc::PROT_NONE),
                0
            );
            let short = b"ABCD";
            let short_ptr = mapping.cast::<u8>().add(page_size - short.len());
            ptr::copy_nonoverlapping(short.as_ptr(), short_ptr, short.len());
            let pc_short = 0x9abc_usize as *const c_void;
            __sanitizer_weak_hook_strncmp(pc_short, short_ptr.cast(), c"WXYZ1234".as_ptr(), 16, -1);
            assert_eq!(libc::munmap(mapping, page_size * 2), 0);

            CMPLOG_ENABLED = 0;

            let idx = cmplog_key(pc_magic);
            assert_eq!((*map).executions_for(idx), 1);
            let Some(CmpValues::Bytes((v0, v1))) = (*map).values_of(idx, 0) else {
                panic!("expected routine bytes");
            };
            assert_eq!(&v0.to_slice()[..8], b"AAAAAAAA");
            assert!(v0.to_slice()[8..].iter().all(|&b| b == 0));
            assert_eq!(&v1.to_slice()[..8], b"DEADBEEF");
            assert!(v1.to_slice()[8..].iter().all(|&b| b == 0));

            let short_idx = cmplog_key(pc_short);
            assert_eq!((*map).executions_for(short_idx), 1);
            let Some(CmpValues::Bytes((sv0, sv1))) = (*map).values_of(short_idx, 0) else {
                panic!("expected short routine bytes");
            };
            assert_eq!(&sv0.to_slice()[..short.len()], short);
            assert!(sv0.to_slice()[short.len()..].iter().all(|&b| b == 0));
            assert_eq!(&sv1.to_slice()[..8], b"WXYZ1234");
            assert!(sv1.to_slice()[8..].iter().all(|&b| b == 0));

            (*map).reset().unwrap();
        }
    }
}
