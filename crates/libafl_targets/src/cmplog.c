// From AFL++'s afl-compiler-rt.c

#define CMPLOG_MODULE
#include "common.h"
#include "cmplog.h"
#include <string.h>

#if defined(_WIN32)

  #include <windows.h>

void *__libafl_asan_region_is_poisoned(void *beg, size_t size) {
  (void)beg;
  (void)size;
  return NULL;
}

  #if defined(__clang__) || defined(__MINGW32__)
void *__asan_region_is_poisoned(void *beg, size_t size) {
  (void)beg;
  (void)size;
  return NULL;
}
  #else
    #pragma comment( \
        linker,      \
        "/alternatename:__asan_region_is_poisoned=__libafl_asan_region_is_poisoned")
  #endif

#elif defined(__APPLE__) && defined(__MACH__)

  #include <mach/mach.h>

__attribute__((weak)) void *__asan_region_is_poisoned(const void *beg,
                                                      size_t      size) {
  (void)beg;
  (void)size;
  return NULL;
}

static inline int apple_vm_range_readable(uintptr_t addr, size_t len) {
  uint8_t scratch[64];
  while (len > 0) {
    size_t chunk = MIN(len, sizeof(scratch));
    if (UINTPTR_MAX - addr < chunk) { return 0; }
    vm_size_t out_size = 0;
    if (vm_read_overwrite(mach_task_self(), (vm_address_t)addr,
                          (vm_size_t)chunk, (vm_address_t)scratch,
                          &out_size) != KERN_SUCCESS ||
        out_size != (vm_size_t)chunk) {
      return 0;
    }
    addr += chunk;
    len -= chunk;
  }
  return 1;
}

#elif defined(__unix__)

  #include <unistd.h>
  #include <sys/syscall.h>
  #include <fcntl.h>

static int dummy_fd[2] = {2, 2};
static int dymmy_initialized = 0;

__attribute__((weak)) void *__asan_region_is_poisoned(const void *beg,
                                                      size_t      size) {
  (void)beg;
  (void)size;
  return NULL;
}

#endif

CmpLogMap *libafl_cmplog_map_ptr = &libafl_cmplog_map;
#ifdef CMPLOG_EXTENDED
CmpLogMapExtended *libafl_cmplog_map_extended_ptr = &libafl_cmplog_map_extended;
#endif

// POSIX shenanigan to see if an area is mapped.
// If it is mapped as X-only, we have a problem, so maybe we should add a check
// to avoid to call it on .text addresses
static inline long area_is_valid(const void *ptr, size_t len) {
  if (!ptr || len == 0) { return 0; }

  const uint8_t *poisoned =
      (const uint8_t *)__asan_region_is_poisoned((void *)ptr, len);
  if (poisoned) {
    if (poisoned <= (const uint8_t *)ptr) { return 0; }
    len = (size_t)(poisoned - (const uint8_t *)ptr);
  }

#if defined(_WIN32)
  return (long)len;
#elif defined(__APPLE__) && defined(__MACH__)
  size_t    ps = vm_page_size ? (size_t)vm_page_size : 4096;
  uintptr_t addr = (uintptr_t)ptr;
  size_t    page_rem = ps - (addr & (ps - 1));
  size_t    first = MIN(len, page_rem);
  if (!apple_vm_range_readable(addr, first)) { return 0; }
  size_t valid = first;
  if (len > first && UINTPTR_MAX - addr >= first) {
    size_t rest = len - first;
    if (apple_vm_range_readable(addr + first, rest)) { valid += rest; }
  }
  return (long)valid;
#elif defined(__unix__)
  static size_t page_size = 0;
  if (unlikely(!page_size)) {
    long ps = sysconf(_SC_PAGE_SIZE);
    page_size = ps > 0 ? (size_t)ps : 4096;
  }
  if (unlikely(!dymmy_initialized)) {
    if ((dummy_fd[1] = open("/dev/urandom", O_WRONLY | O_CLOEXEC)) < 0) {
      if (pipe(dummy_fd) < 0) {
        dummy_fd[1] = -1;
      } else {
        fcntl(dummy_fd[0], F_SETFD, FD_CLOEXEC);
        fcntl(dummy_fd[1], F_SETFD, FD_CLOEXEC);
        fcntl(dummy_fd[0], F_SETFL, O_NONBLOCK);
        fcntl(dummy_fd[1], F_SETFL, O_NONBLOCK);
      }
    }
    dymmy_initialized = 1;
  }
  if (unlikely(dummy_fd[1] < 0)) { return 0; }

  uintptr_t addr = (uintptr_t)ptr;
  size_t    page_rem = page_size - (addr & (page_size - 1));
  size_t    first = MIN(len, page_rem);
  long      valid = write(dummy_fd[1], ptr, first);
  if (valid <= 0 || (size_t)valid > first) { return 0; }
  if ((size_t)valid == first && len > first && UINTPTR_MAX - addr >= first) {
    size_t rest = len - first;
    long   next = write(dummy_fd[1], (const uint8_t *)ptr + first, rest);
    if (next > 0 && (size_t)next <= rest) { valid += next; }
  }
  if (unlikely(dummy_fd[0] != 2)) {
    uint8_t drain[CMPLOG_RTN_LEN];
    while (read(dummy_fd[0], drain, sizeof(drain)) > 0) {}
  }
  return valid;
#else
  return (long)len;
#endif
}

// Very generic cmplog instructions callback
void __libafl_targets_cmplog_instructions(uintptr_t k, uint8_t size,
                                          uint64_t arg1, uint64_t arg2) {
  k &= CMPLOG_MAP_W - 1;
  cmplog_instructions_checked(k, size, arg1, arg2, 0);
}

// Very generic afl++ style cmplog instructions callback
void __libafl_targets_cmplog_instructions_extended(uintptr_t k, uint8_t size,
  uint64_t arg1, uint64_t arg2) {
  k &= CMPLOG_MAP_W - 1;
  cmplog_instructions_checked_extended(k, size, arg1, arg2, 0);
}

// Very generic cmplog routines callback
void __libafl_targets_cmplog_routines(uintptr_t k, const uint8_t *ptr1,
                                      const uint8_t *ptr2) {
  if (!libafl_cmplog_enabled) { return; }

  int l1, l2;
  if ((l1 = area_is_valid(ptr1, CMPLOG_RTN_LEN)) <= 0 ||
      (l2 = area_is_valid(ptr2, CMPLOG_RTN_LEN)) <= 0) {
    return;
  }
  int len = MIN(l1, l2);

  k &= CMPLOG_MAP_W - 1;
  cmplog_routines_checked(k, ptr1, ptr2, len);
}

// cmplog routines but with len specified
void __libafl_targets_cmplog_routines_len(uintptr_t k, const uint8_t *ptr1,
                                          const uint8_t *ptr2, size_t len) {
  if (!libafl_cmplog_enabled || len == 0) { return; }
  if (len > CMPLOG_RTN_LEN) { len = CMPLOG_RTN_LEN; }

  long l1 = area_is_valid(ptr1, len);
  long l2 = area_is_valid(ptr2, len);
  if (l1 <= 0 || l2 <= 0) { return; }

  k &= CMPLOG_MAP_W - 1;
  cmplog_routines_checked(k, ptr1, ptr2, (size_t)MIN(l1, l2));
}

void __libafl_targets_cmplog_routines_strn(uintptr_t k, const uint8_t *ptr1,
                                           const uint8_t *ptr2, size_t len) {
  if (!libafl_cmplog_enabled || len == 0) { return; }
  if (len > CMPLOG_RTN_LEN) { len = CMPLOG_RTN_LEN; }

  long l1 = area_is_valid(ptr1, len);
  long l2 = area_is_valid(ptr2, len);
  if (l1 <= 0 || l2 <= 0) { return; }

  size_t n1 = strnlen((const char *)ptr1, (size_t)l1);
  size_t n2 = strnlen((const char *)ptr2, (size_t)l2);
  size_t copy1 = n1 < (size_t)l1 ? n1 + 1 : (size_t)l1;
  size_t copy2 = n2 < (size_t)l2 ? n2 + 1 : (size_t)l2;

  k &= CMPLOG_MAP_W - 1;
  cmplog_routines_checked_2(k, ptr1, copy1, ptr2, copy2);
}

void __libafl_targets_cmplog_routines_extended(uintptr_t k, const uint8_t *ptr1,
                                               const uint8_t *ptr2) {
  if (!libafl_cmplog_enabled) { return; }

  int l1, l2;
  if ((l1 = area_is_valid(ptr1, CMPLOG_RTN_LEN)) <= 0 ||
      (l2 = area_is_valid(ptr2, CMPLOG_RTN_LEN)) <= 0) {
    return;
  }
  int len = MIN(l1, l2);

  k &= CMPLOG_MAP_W - 1;
  cmplog_routines_checked_extended(k, ptr1, ptr2, len);
}

void __libafl_targets_cmplog_routines_extended_len(uintptr_t k, const uint8_t *ptr1,
                                                   const uint8_t *ptr2, size_t len) {
  if (!libafl_cmplog_enabled || len == 0) { return; }
  if (len > CMPLOG_RTN_LEN) { len = CMPLOG_RTN_LEN; }

  long l1 = area_is_valid(ptr1, len);
  long l2 = area_is_valid(ptr2, len);
  if (l1 <= 0 || l2 <= 0) { return; }

  k &= CMPLOG_MAP_W - 1;
  cmplog_routines_checked_extended(k, ptr1, ptr2, (size_t)MIN(l1, l2));
}

/*
  CMPLOG Callback for instructions
*/
#include <sys/types.h>
void __cmplog_ins_hook1_extended(uint8_t arg1, uint8_t arg2, uint8_t attr) {
  uintptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;

  cmplog_instructions_checked_extended(k, 1, arg1, arg2, attr);
}
void __cmplog_ins_hook1(uint8_t arg1, uint8_t arg2) {
  uintptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;

  cmplog_instructions_checked(k, 1, arg1, arg2, 0);
}

void __cmplog_ins_hook2_extended(uint16_t arg1, uint16_t arg2, uint8_t attr) {
  uintptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;

  cmplog_instructions_checked_extended(k, 2, arg1, arg2, attr);
}
void __cmplog_ins_hook2(uint16_t arg1, uint16_t arg2) {
  uintptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;

  cmplog_instructions_checked(k, 2, arg1, arg2, 0);
}

void __cmplog_ins_hook4_extended(uint32_t arg1, uint32_t arg2, uint8_t attr) {
  uintptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;

  cmplog_instructions_checked_extended(k, 4, arg1, arg2, attr);
}
void __cmplog_ins_hook4(uint32_t arg1, uint32_t arg2) {
  uintptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;

  cmplog_instructions_checked(k, 4, arg1, arg2, 0);
}

void __cmplog_ins_hook8_extended(uint64_t arg1, uint64_t arg2, uint8_t attr) {
  uintptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;

  cmplog_instructions_checked_extended(k, 8, arg1, arg2, attr);
}
void __cmplog_ins_hook8(uint64_t arg1, uint64_t arg2) {
  uintptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;

  cmplog_instructions_checked(k, 8, arg1, arg2, 0);
}

#if !defined(_WIN32) && defined(__SIZEOF_INT128__)
void __cmplog_ins_hook16_extended(uint128_t arg1, uint128_t arg2,
                                  uint8_t attr) {
  uintptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;

  cmplog_instructions_checked_extended(k, 16, arg1, arg2, attr);
}
void __cmplog_ins_hook16(uint128_t arg1, uint128_t arg2) {
  uintptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;

  cmplog_instructions_checked(k, 16, arg1, arg2, 0);
}

void __cmplog_ins_hookN_extended(uint128_t arg1, uint128_t arg2, uint8_t attr,
                                 uint8_t size) {
  uintptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;

  cmplog_instructions_checked_extended(k, size, arg1, arg2, attr);
}
void __cmplog_ins_hookN(uint128_t arg1, uint128_t arg2, uint8_t size) {
  uintptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;

  cmplog_instructions_checked(k, size, arg1, arg2, 0);
}
#endif
/*
  CMPLOG Callback for routines
*/

void __cmplog_rtn_hook(const uint8_t *ptr1, const uint8_t *ptr2) {
  if (!libafl_cmplog_enabled) { return; }

  int l1, l2;
  if ((l1 = area_is_valid(ptr1, CMPLOG_RTN_LEN)) <= 0 ||
      (l2 = area_is_valid(ptr2, CMPLOG_RTN_LEN)) <= 0) {
    return;
  }
  int len = MIN(l1, l2);

  uintptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;

  cmplog_routines_checked(k, ptr1, ptr2, len);
}

void __cmplog_rtn_hook_extended(const uint8_t *ptr1, const uint8_t *ptr2) {
  if (!libafl_cmplog_enabled) { return; }

  int l1, l2;
  if ((l1 = area_is_valid(ptr1, CMPLOG_RTN_LEN)) <= 0 ||
      (l2 = area_is_valid(ptr2, CMPLOG_RTN_LEN)) <= 0) {
    return;
  }
  int len = MIN(l1, l2);

  uintptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;

  cmplog_routines_checked_extended(k, ptr1, ptr2, len);
}

void __cmplog_rtn_hook_n(const uint8_t *ptr1, const uint8_t *ptr2,
                         uint64_t len) {
  // this code is from AFL++
  // but i don't know why afl++ just ignores the len argument
  (void)(len);
  __cmplog_rtn_hook(ptr1, ptr2);
}
void __cmplog_rtn_hook_n_extended(const uint8_t *ptr1, const uint8_t *ptr2,
                                  uint64_t len) {
  (void)(len);
  __cmplog_rtn_hook_extended(ptr1, ptr2);
}
/* hook for string functions, eg. strcmp, strcasecmp etc. */
void __cmplog_rtn_hook_str(const uint8_t *ptr1, uint8_t *ptr2) {
  if (!libafl_cmplog_enabled) { return; }
  if (unlikely(!ptr1 || !ptr2)) return;

  // these strnlen could indeed fail. but if it fails here it will sigsegv in
  // the following hooked function call anyways
  int len1 = strnlen(ptr1, 30) + 1;
  int len2 = strnlen(ptr2, 30) + 1;
  int l = MAX(len1, len2);

  l = MIN(l, area_is_valid(ptr1, l + 1));  // can we really access it? check
  l = MIN(l, area_is_valid(ptr2, l + 1));  // can we really access it? check

  if (l < 2) return;

  intptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;

  cmplog_routines_checked(k, ptr1, ptr2, l);
}
/* hook for string functions, eg. strcmp, strcasecmp etc. */
void __cmplog_rtn_hook_str_extended(const uint8_t *ptr1, uint8_t *ptr2) {
  if (!libafl_cmplog_enabled) { return; }
  if (unlikely(!ptr1 || !ptr2)) return;

  // these strnlen could indeed fail. but if it fails here it will sigsegv in
  // the following hooked function call anyways
  int len1 = strnlen(ptr1, 30) + 1;
  int len2 = strnlen(ptr2, 30) + 1;
  int l = MAX(len1, len2);

  l = MIN(l, area_is_valid(ptr1, l + 1));  // can we really access it? check
  l = MIN(l, area_is_valid(ptr2, l + 1));  // can we really access it? check

  if (l < 2) return;

  intptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;

  cmplog_routines_checked_extended(k, ptr1, ptr2, l);
}

/* hook for string with length functions, eg. strncmp, strncasecmp etc.
   Note that we ignore the len parameter and take longer strings if present. */
void __cmplog_rtn_hook_strn(uint8_t *ptr1, uint8_t *ptr2, uint64_t len) {
  if (!libafl_cmplog_enabled) { return; }
  if (unlikely(!ptr1 || !ptr2)) return;

  int len0 = MIN(len, 31);  // cap by 31
  // these strnlen could indeed fail. but if it fails here it will sigsegv in
  // the following hooked function call anyways
  int len1 = strnlen(ptr1, len0);
  int len2 = strnlen(ptr2, len0);
  int l = MAX(len1, len2);

  l = MIN(l, area_is_valid(ptr1, l + 1));  // can we really access it? check
  l = MIN(l, area_is_valid(ptr2, l + 1));  // can we really access it? check

  if (l < 2) return;

  intptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;

  cmplog_routines_checked(k, ptr1, ptr2, l);
}
/* hook for string with length functions, eg. strncmp, strncasecmp etc.
   Note that we ignore the len parameter and take longer strings if present. */
void __cmplog_rtn_hook_strn_extended(uint8_t *ptr1, uint8_t *ptr2,
                                     uint64_t len) {
  if (!libafl_cmplog_enabled) { return; }
  if (unlikely(!ptr1 || !ptr2)) return;

  int len0 = MIN(len, 31);  // cap by 31
  // these strnlen could indeed fail. but if it fails here it will sigsegv in
  // the following hooked function call anyways
  int len1 = strnlen(ptr1, len0);
  int len2 = strnlen(ptr2, len0);
  int l = MAX(len1, len2);

  l = MIN(l, area_is_valid(ptr1, l + 1));  // can we really access it? check
  l = MIN(l, area_is_valid(ptr2, l + 1));  // can we really access it? check

  if (l < 2) return;

  intptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;

  cmplog_routines_checked_extended(k, ptr1, ptr2, l);
}

// gcc libstdc++
// _ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7compareEPKc
static inline const uint8_t *get_gcc_stdstring(const uint8_t *string) {
  uint32_t *len = (uint32_t *)(string + 8);

  if (*len < 16) {  // in structure
    return (string + 16);
  } else {  // in memory
    uint8_t **ptr = (uint8_t **)string;
    return (*ptr);
  }
}

// llvm libc++ _ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocator
//             IcEEE7compareEmmPKcm
static inline const uint8_t *get_llvm_stdstring(const uint8_t *string) {
  // length is in: if ((string[0] & 1) == 0) {uint8_t len = (string[0] >> 1);}
  // or: if (string[0] & 1) {uint32_t *len = (uint32_t *) (string + 8);}

  if (string[0] & 1) {  // in memory
    uint8_t **ptr = (uint8_t **)(string + 16);
    return (*ptr);
  } else {  // in structure
    return (string + 1);
  }
}

void __cmplog_rtn_gcc_stdstring_cstring(const uint8_t *stdstring,
                                        const uint8_t *cstring) {
  if (!libafl_cmplog_enabled) { return; }
  // This gcc string structure has 32 bytes of content at max
  // That's what 32 means!
  if (area_is_valid(stdstring, 32) <= 0) { return; }

  int l1 = area_is_valid(cstring, CMPLOG_RTN_LEN);
  if (l1 <= 0) { return; }

  const uint8_t *string_ptr = get_gcc_stdstring(stdstring);
  int            l2 = area_is_valid(string_ptr, CMPLOG_RTN_LEN);
  if (l2 <= 0) { return; }

  int len = MIN(31, MIN(l1, l2));

  uintptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;
  cmplog_routines_checked(k, string_ptr, cstring, len);
}
void __cmplog_rtn_gcc_stdstring_cstring_extended(const uint8_t *stdstring,
                                                 const uint8_t *cstring) {
  if (!libafl_cmplog_enabled) { return; }
  // This gcc string structure has 32 bytes of content at max
  // That's what 32 means!
  if (area_is_valid(stdstring, 32) <= 0) { return; }

  int l1 = area_is_valid(cstring, CMPLOG_RTN_LEN);
  if (l1 <= 0) { return; }

  const uint8_t *string_ptr = get_gcc_stdstring(stdstring);
  int            l2 = area_is_valid(string_ptr, CMPLOG_RTN_LEN);
  if (l2 <= 0) { return; }

  int len = MIN(31, MIN(l1, l2));

  uintptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;
  cmplog_routines_checked_extended(k, string_ptr, cstring, len);
}

void __cmplog_rtn_gcc_stdstring_stdstring(const uint8_t *stdstring1,
                                          const uint8_t *stdstring2) {
  if (!libafl_cmplog_enabled) { return; }

  if (area_is_valid(stdstring1, 32) <= 0) { return; };
  if (area_is_valid(stdstring2, 32) <= 0) { return; };

  const uint8_t *string_ptr1 = get_gcc_stdstring(stdstring1);
  int            l1 = area_is_valid(string_ptr1, CMPLOG_RTN_LEN);
  if (l1 <= 0) { return; }

  const uint8_t *string_ptr2 = get_gcc_stdstring(stdstring2);
  int            l2 = area_is_valid(string_ptr2, CMPLOG_RTN_LEN);
  if (l2 <= 0) { return; }

  int len = MIN(31, MIN(l1, l2));

  uintptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;
  cmplog_routines_checked(k, string_ptr1, string_ptr2, len);
}
void __cmplog_rtn_gcc_stdstring_stdstring_extended(const uint8_t *stdstring1,
                                                   const uint8_t *stdstring2) {
  if (!libafl_cmplog_enabled) { return; }

  if (area_is_valid(stdstring1, 32) <= 0) { return; };
  if (area_is_valid(stdstring2, 32) <= 0) { return; };

  const uint8_t *string_ptr1 = get_gcc_stdstring(stdstring1);
  int            l1 = area_is_valid(string_ptr1, CMPLOG_RTN_LEN);
  if (l1 <= 0) { return; }

  const uint8_t *string_ptr2 = get_gcc_stdstring(stdstring2);
  int            l2 = area_is_valid(string_ptr2, CMPLOG_RTN_LEN);
  if (l2 <= 0) { return; }

  int len = MIN(31, MIN(l1, l2));

  uintptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;
  cmplog_routines_checked_extended(k, string_ptr1, string_ptr2, len);
}

void __cmplog_rtn_llvm_stdstring_cstring(const uint8_t *stdstring,
                                         const uint8_t *cstring) {
  if (!libafl_cmplog_enabled) { return; }

  if (area_is_valid(stdstring, 32) <= 0) { return; }

  int l1 = area_is_valid(cstring, CMPLOG_RTN_LEN);
  if (l1 <= 0) { return; }

  const uint8_t *string_ptr = get_llvm_stdstring(stdstring);
  int            l2 = area_is_valid(string_ptr, CMPLOG_RTN_LEN);
  if (l2 <= 0) { return; }

  int len = MIN(31, MIN(l1, l2));

  uintptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;
  cmplog_routines_checked(k, string_ptr, cstring, len);
}
void __cmplog_rtn_llvm_stdstring_cstring_extended(const uint8_t *stdstring,
                                                  const uint8_t *cstring) {
  if (!libafl_cmplog_enabled) { return; }

  if (area_is_valid(stdstring, 32) <= 0) { return; }

  int l1 = area_is_valid(cstring, CMPLOG_RTN_LEN);
  if (l1 <= 0) { return; }

  const uint8_t *string_ptr = get_llvm_stdstring(stdstring);
  int            l2 = area_is_valid(string_ptr, CMPLOG_RTN_LEN);
  if (l2 <= 0) { return; }

  int len = MIN(31, MIN(l1, l2));

  uintptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;
  cmplog_routines_checked_extended(k, string_ptr, cstring, len);
}

void __cmplog_rtn_llvm_stdstring_stdstring(const uint8_t *stdstring1,
                                           const uint8_t *stdstring2) {
  if (!libafl_cmplog_enabled) { return; }

  if (area_is_valid(stdstring1, 32) <= 0) { return; };
  if (area_is_valid(stdstring2, 32) <= 0) { return; };

  const uint8_t *string_ptr1 = get_gcc_stdstring(stdstring1);
  int l1 = area_is_valid(get_gcc_stdstring(stdstring1), CMPLOG_RTN_LEN);
  if (l1 <= 0) { return; }

  const uint8_t *string_ptr2 = get_gcc_stdstring(stdstring2);
  int l2 = area_is_valid(get_gcc_stdstring(stdstring2), CMPLOG_RTN_LEN);
  if (l2 <= 0) { return; }

  int len = MIN(31, MIN(l1, l2));

  uintptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;
  cmplog_routines_checked(k, string_ptr1, string_ptr2, len);
}
void __cmplog_rtn_llvm_stdstring_stdstring_extended(const uint8_t *stdstring1,
                                                    const uint8_t *stdstring2) {
  if (!libafl_cmplog_enabled) { return; }

  if (area_is_valid(stdstring1, 32) <= 0) { return; };
  if (area_is_valid(stdstring2, 32) <= 0) { return; };

  const uint8_t *string_ptr1 = get_gcc_stdstring(stdstring1);
  int l1 = area_is_valid(get_gcc_stdstring(stdstring1), CMPLOG_RTN_LEN);
  if (l1 <= 0) { return; }

  const uint8_t *string_ptr2 = get_gcc_stdstring(stdstring2);
  int l2 = area_is_valid(get_gcc_stdstring(stdstring2), CMPLOG_RTN_LEN);
  if (l2 <= 0) { return; }

  int len = MIN(31, MIN(l1, l2));

  uintptr_t k = RETADDR;
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;
  cmplog_routines_checked_extended(k, string_ptr1, string_ptr2, len);
}