// From AFL++'s afl-compiler-rt.c

#define CMPLOG_MODULE
#include "common.h"
#include "cmplog.h"
#include <string.h>
#include <sys/types.h>

#if defined(_WIN32)

  #include <windows.h>

  #if defined(_MSC_VER)
void *__libafl_asan_region_is_poisoned(const void *beg, size_t size) {
  (void)beg;
  (void)size;
  return NULL;
}
void *__asan_region_is_poisoned(const void *beg, size_t size);
    #pragma comment(linker, "/alternatename:" WIN_SYM_PREFIX            \
                            "__asan_region_is_poisoned=" WIN_SYM_PREFIX \
                            "__libafl_asan_region_is_poisoned")
  #else
extern void *__asan_region_is_poisoned(const void *beg, size_t size)
    __attribute__((weak));
  #endif

#elif defined(__unix__) || (defined(__APPLE__) && defined(__MACH__))

  #include <errno.h>
  #include <fcntl.h>
  #include <sys/socket.h>
  #include <sys/stat.h>
  #include <sys/syscall.h>
  #include <sys/uio.h>
  #include <unistd.h>

  #if defined(__APPLE__) && defined(__MACH__)
    #include <dlfcn.h>
typedef void *(*asan_poisoned_fn)(const void *, size_t);
static inline asan_poisoned_fn get_asan_poisoned_fn(void) {
  // 0 = unresolved, 1 = absent, otherwise function address.
  // Resolved via dlsym so downstream Mach-O cdylibs do not need -Wl,-U flags.
  static uintptr_t cached = 0;
  uintptr_t        raw = __atomic_load_n(&cached, __ATOMIC_RELAXED);
  if (unlikely(raw == 0)) {
    int   saved_errno = errno;
    void *sym = dlsym(RTLD_DEFAULT, "__asan_region_is_poisoned");
    errno = saved_errno;
    raw = sym ? (uintptr_t)sym : (uintptr_t)1;
    __atomic_store_n(&cached, raw, __ATOMIC_RELAXED);
  }
  if (raw == 1) { return NULL; }
  asan_poisoned_fn fn = NULL;
  MEMCPY(&fn, &raw, sizeof(fn));
  return fn;
}
  #else
extern void *__asan_region_is_poisoned(const void *beg, size_t size)
    __attribute__((weak));
  #endif

  #if defined(MSG_NOSIGNAL) && !defined(__APPLE__)
    #define LIBAFL_CMPLOG_USE_SOCKETPAIR 1
  #endif

// Target fd floor to keep probe fds above typical low-fd close loops.
  #define LIBAFL_CMPLOG_MIN_PROBE_FD 190

// 0 = uninitialized, 1 = initializing, 2 = initialized
static int    dummy_fd_state = 0;
static int    dummy_fd[2] = {-1, -1};
static dev_t  dummy_dev[2] = {0, 0};
static ino_t  dummy_ino[2] = {0, 0};
static size_t cached_page_size = 0;
  #ifdef LIBAFL_CMPLOG_USE_SOCKETPAIR
static int dummy_is_socket = 0;
  #endif

static int set_nonblock_and_cloexec(int fd) {
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags < 0) { return -1; }
  if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) { return -1; }
  int fd_flags = fcntl(fd, F_GETFD, 0);
  if (fd_flags >= 0) { (void)fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC); }
  return 0;
}

static int move_fd_high(int fd) {
  #ifdef F_DUPFD_CLOEXEC
  int hi = fcntl(fd, F_DUPFD_CLOEXEC, LIBAFL_CMPLOG_MIN_PROBE_FD);
  if (hi >= 0) {
    close(fd);
    return hi;
  }
  #endif
  return fd;
}

static int dummy_fd_matches_identity(int idx) {
  int fd = __atomic_load_n(&dummy_fd[idx], __ATOMIC_RELAXED);
  if (fd < 0) { return 0; }
  struct stat st;
  if (fstat(fd, &st) != 0) { return 0; }
  return st.st_dev == dummy_dev[idx] && st.st_ino == dummy_ino[idx];
}

static void open_dummy_fd(void) {
  int expected = 0;
  // Never spin if another thread/fork/signal owns initialization; return and
  // let callers skip logging until initialization publishes state == 2.
  if (!__atomic_compare_exchange_n(&dummy_fd_state, &expected, 1, false,
                                   __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
    return;
  }

  int saved_errno = errno;
  int fds[2] = {-1, -1};

  #ifdef LIBAFL_CMPLOG_USE_SOCKETPAIR
  // AF_UNIX socketpair + MSG_NOSIGNAL faults cleanly on unmapped memory without
  // touching Linux's global /dev/urandom entropy lock or raising SIGPIPE if the
  // peer fd is closed by the target.
  int sock_type = SOCK_STREAM;
    #ifdef SOCK_NONBLOCK
  sock_type |= SOCK_NONBLOCK;
    #endif
    #ifdef SOCK_CLOEXEC
  sock_type |= SOCK_CLOEXEC;
    #endif
  if (socketpair(AF_UNIX, sock_type, 0, fds) == 0) {
    fds[0] = move_fd_high(fds[0]);
    fds[1] = move_fd_high(fds[1]);
    if (set_nonblock_and_cloexec(fds[0]) != 0 ||
        set_nonblock_and_cloexec(fds[1]) != 0) {
      close(fds[0]);
      close(fds[1]);
      fds[0] = fds[1] = -1;
    } else {
      dummy_is_socket = 1;
    }
  }
  #else
  if (pipe(fds) == 0) {
    fds[0] = move_fd_high(fds[0]);
    fds[1] = move_fd_high(fds[1]);
    if (set_nonblock_and_cloexec(fds[0]) != 0 ||
        set_nonblock_and_cloexec(fds[1]) != 0) {
      close(fds[0]);
      close(fds[1]);
      fds[0] = fds[1] = -1;
    }
    #if defined(__APPLE__) && defined(F_SETNOSIGPIPE)
    if (fds[1] >= 0) { (void)fcntl(fds[1], F_SETNOSIGPIPE, 1); }
    #endif
  }
  #endif

  #ifdef __linux__
  if (fds[1] < 0) {
    int urandom_fd = open("/dev/urandom", O_WRONLY | O_CLOEXEC);
    if (urandom_fd >= 0) { fds[1] = move_fd_high(urandom_fd); }
  }
  #endif

  for (int i = 0; i < 2; ++i) {
    if (fds[i] >= 0) {
      struct stat st;
      if (fstat(fds[i], &st) == 0) {
        dummy_dev[i] = st.st_dev;
        dummy_ino[i] = st.st_ino;
      }
      __atomic_store_n(&dummy_fd[i], fds[i], __ATOMIC_RELAXED);
    }
  }

  errno = saved_errno;
  __atomic_store_n(&dummy_fd_state, 2, __ATOMIC_RELEASE);
}

static void drain_dummy_fd(void) {
  if (!dummy_fd_matches_identity(0)) { return; }
  int rfd = __atomic_load_n(&dummy_fd[0], __ATOMIC_RELAXED);
  if (rfd < 0) { return; }
  // Stack buffer so concurrent drains never share mutable state.
  uint8_t buf[4096];
  for (;;) {
    ssize_t r = read(rfd, buf, sizeof(buf));
    if (r > 0) { continue; }
    if (r < 0 && errno == EINTR) { continue; }
    break;
  }
}

static inline int ensure_dummy_fd(void) {
  if (unlikely(__atomic_load_n(&dummy_fd_state, __ATOMIC_ACQUIRE) != 2)) {
    open_dummy_fd();
    if (__atomic_load_n(&dummy_fd_state, __ATOMIC_ACQUIRE) != 2) { return 0; }
  }
  return __atomic_load_n(&dummy_fd[1], __ATOMIC_RELAXED) >= 0;
}

static long raw_probe_iov_once(int wfd, struct iovec *iov, int iovcnt) {
  for (;;) {
    long r;
  #ifdef LIBAFL_CMPLOG_USE_SOCKETPAIR
    if (likely(dummy_is_socket)) {
      struct msghdr msg;
      MEMSET(&msg, 0, sizeof(msg));
      msg.msg_iov = iov;
      msg.msg_iovlen = iovcnt;
    #if defined(__linux__) && defined(SYS_sendmsg)
      r = (long)syscall(SYS_sendmsg, wfd, &msg, MSG_NOSIGNAL);
    #else
      r = (long)sendmsg(wfd, &msg, MSG_NOSIGNAL);
    #endif
    } else {
    #if defined(__linux__) && defined(SYS_writev)
      r = (long)syscall(SYS_writev, wfd, iov, iovcnt);
    #else
      r = (long)writev(wfd, iov, iovcnt);
    #endif
    }
  #elif defined(__linux__) && defined(SYS_writev)
    r = (long)syscall(SYS_writev, wfd, iov, iovcnt);
  #else
    r = (long)writev(wfd, iov, iovcnt);
  #endif
    if (unlikely(r < 0 && errno == EINTR)) { continue; }
    return r;
  }
}

static long probe_write_iov(struct iovec *iov, int iovcnt) {
  int wfd = __atomic_load_n(&dummy_fd[1], __ATOMIC_RELAXED);
  if (unlikely(wfd < 0)) { return -1; }
  long r = raw_probe_iov_once(wfd, iov, iovcnt);
  if (unlikely(r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))) {
    drain_dummy_fd();
    r = raw_probe_iov_once(wfd, iov, iovcnt);
  }
  if (unlikely(r < 0)) {
    int err = errno;
    if (err == EBADF || err == EPIPE) {
      // Target closed or replaced a probe fd; disarm rather than writing into
      // a future unrelated fd that reuses this slot.
      if (!dummy_fd_matches_identity(1) ||
          (err == EPIPE && !dummy_fd_matches_identity(0))) {
        __atomic_store_n(&dummy_fd[1], -1, __ATOMIC_RELAXED);
      }
    }
  }
  return r;
}

static long probe_write(const void *buf, size_t n) {
  struct iovec iov;
  iov.iov_base = (void *)buf;
  iov.iov_len = n;
  return probe_write_iov(&iov, 1);
}

// Number of bytes from ptr to the end of its page, clamped to len.
static inline size_t page_prefix(const void *ptr, size_t len) {
  size_t ps = __atomic_load_n(&cached_page_size, __ATOMIC_RELAXED);
  if (unlikely(ps == 0)) {
    long sys_ps = sysconf(_SC_PAGE_SIZE);
    if (unlikely(sys_ps <= 0)) { return 0; }
    ps = (size_t)sys_ps;
    __atomic_store_n(&cached_page_size, ps, __ATOMIC_RELAXED);
  }
  size_t offset = (uintptr_t)ptr & (ps - 1u);
  return MIN(len, ps - offset);
}

#endif

CmpLogMap *libafl_cmplog_map_ptr = &libafl_cmplog_map;
#ifdef CMPLOG_EXTENDED
CmpLogMapExtended *libafl_cmplog_map_extended_ptr = &libafl_cmplog_map_extended;
#endif

static inline uintptr_t cmplog_hash_retaddr(uintptr_t k) {
  k = (k >> 4) ^ (k << 8);
  return k & (CMPLOG_MAP_W - 1);
}

// Clamp `len` to the unpoisoned prefix when ASan is linked.
static inline size_t asan_unpoisoned_prefix(const void *ptr, size_t len) {
  if (!ptr || len == 0) { return 0; }
#if defined(_MSC_VER)
  const uint8_t *poisoned =
      (const uint8_t *)__asan_region_is_poisoned(ptr, len);
#elif defined(__APPLE__) && defined(__MACH__)
  asan_poisoned_fn fn = get_asan_poisoned_fn();
  const uint8_t   *poisoned = fn ? (const uint8_t *)fn(ptr, len) : NULL;
#else
  const uint8_t *poisoned =
      __asan_region_is_poisoned
          ? (const uint8_t *)__asan_region_is_poisoned(ptr, len)
          : NULL;
#endif
  if (unlikely(poisoned != NULL)) {
    const uint8_t *base = (const uint8_t *)ptr;
    if (poisoned <= base) { return 0; }
    size_t prefix = (size_t)(poisoned - base);
    return prefix < len ? prefix : len;
  }
  return len;
}

// Probe how many leading bytes of an already ASan-clamped [ptr, ptr + len)
// region are mapped and readable without faulting. Preserves errno.
static inline size_t area_is_valid_clamped(const void *ptr, size_t len) {
#if defined(_WIN32)
  MEMORY_BASIC_INFORMATION mbi;
  if (VirtualQuery(ptr, &mbi, sizeof(mbi)) == 0) { return 0; }
  if (mbi.State != MEM_COMMIT) { return 0; }
  if ((mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) { return 0; }
  uintptr_t base = (uintptr_t)mbi.BaseAddress;
  uintptr_t addr = (uintptr_t)ptr;
  if (addr < base || addr - base >= mbi.RegionSize) { return 0; }
  size_t avail = mbi.RegionSize - (addr - base);
  return MIN(len, avail);
#elif defined(__unix__) || (defined(__APPLE__) && defined(__MACH__))
  if (unlikely(!ensure_dummy_fd())) { return 0; }

  int    saved_errno = errno;
  size_t first = page_prefix(ptr, len);
  long   r = first ? probe_write(ptr, first) : -1;
  if (r == (long)first && first < len) {
    uintptr_t next_addr = (uintptr_t)ptr + first;
    if (next_addr > (uintptr_t)ptr) {
      const void *next_ptr = (const void *)next_addr;
      size_t      second = page_prefix(next_ptr, len - first);
      if (second > 0) {
        long r2 = probe_write(next_ptr, second);
        if (r2 > 0) { r += r2; }
      }
    }
  }
  errno = saved_errno;

  if (r <= 0 || (size_t)r > len) { return 0; }
  return (size_t)r;
#else
  (void)ptr;
  (void)len;
  return 0;
#endif
}

static inline size_t area_is_valid(const void *ptr, size_t len) {
  len = asan_unpoisoned_prefix(ptr, len);
  if (unlikely(len == 0)) { return 0; }
  return area_is_valid_clamped(ptr, len);
}

// Probe two operands together; uses a single 2-iovec syscall when neither
// operand crosses a page boundary (the common case).
static inline int area_pair_valid(const void *ptr1, const void *ptr2,
                                  size_t cap, size_t *out1, size_t *out2) {
  size_t c1 = asan_unpoisoned_prefix(ptr1, cap);
  size_t c2 = asan_unpoisoned_prefix(ptr2, cap);
  if (unlikely(c1 == 0 || c2 == 0)) { return 0; }
#if defined(__unix__) || (defined(__APPLE__) && defined(__MACH__))
  if (unlikely(!ensure_dummy_fd())) { return 0; }
  if (likely(page_prefix(ptr1, c1) == c1 && page_prefix(ptr2, c2) == c2)) {
    int          saved_errno = errno;
    struct iovec iov[2];
    iov[0].iov_base = (void *)ptr1;
    iov[0].iov_len = c1;
    iov[1].iov_base = (void *)ptr2;
    iov[1].iov_len = c2;
    long r = probe_write_iov(iov, 2);
    errno = saved_errno;
    if (likely(r == (long)(c1 + c2))) {
      *out1 = c1;
      *out2 = c2;
      return 1;
    }
  }
#endif
  size_t l1 = area_is_valid_clamped(ptr1, c1);
  if (l1 == 0) { return 0; }
  size_t l2 = area_is_valid_clamped(ptr2, c2);
  if (l2 == 0) { return 0; }
  *out1 = l1;
  *out2 = l2;
  return 1;
}

static inline size_t clamp_cstr_len(const uint8_t *ptr, size_t valid) {
  size_t n = strnlen((const char *)ptr, valid);
  return n < valid ? n + 1u : valid;
}

static inline void cmplog_rtn_len_common(uintptr_t k, const uint8_t *ptr1,
                                         const uint8_t *ptr2, size_t len,
                                         int extended) {
  if (!libafl_cmplog_enabled ||
      unlikely(!ptr1 || !ptr2 || ptr1 == ptr2 || len == 0)) {
    return;
  }
  size_t cap = len > CMPLOG_RTN_LEN ? CMPLOG_RTN_LEN : len;
  size_t l1 = 0;
  size_t l2 = 0;
  if (!area_pair_valid(ptr1, ptr2, cap, &l1, &l2)) { return; }
  size_t valid = MIN(l1, l2);
  if (extended) {
    cmplog_routines_checked_extended_pair(k, ptr1, valid, ptr2, valid, 0);
  } else {
    cmplog_routines_checked(k, ptr1, ptr2, valid);
  }
}

static inline void cmplog_rtn_common(uintptr_t k, const uint8_t *ptr1,
                                     const uint8_t *ptr2, int extended) {
  cmplog_rtn_len_common(k, ptr1, ptr2, CMPLOG_RTN_LEN, extended);
}

static inline void cmplog_rtn_str_common(uintptr_t k, const uint8_t *ptr1,
                                         const uint8_t *ptr2, size_t cap,
                                         int extended) {
  if (!libafl_cmplog_enabled ||
      unlikely(!ptr1 || !ptr2 || ptr1 == ptr2 || cap == 0)) {
    return;
  }
  if (cap > CMPLOG_RTN_LEN) { cap = CMPLOG_RTN_LEN; }
  size_t v1 = 0;
  size_t v2 = 0;
  if (!area_pair_valid(ptr1, ptr2, cap, &v1, &v2)) { return; }
  size_t l1 = clamp_cstr_len(ptr1, v1);
  size_t l2 = clamp_cstr_len(ptr2, v2);
  if (l1 < 2 && l2 < 2) { return; }
  if (extended) {
    cmplog_routines_checked_extended_pair(k, ptr1, l1, ptr2, l2, 1);
  } else {
    cmplog_routines_checked_pair(k, ptr1, l1, ptr2, l2);
  }
}

// Generic cmplog callbacks exposed to Rust and external instrumentation.
void __libafl_targets_cmplog_instructions(uintptr_t k, uint8_t size,
                                          uint64_t arg1, uint64_t arg2) {
  cmplog_instructions_checked(k, size, arg1, arg2, 0);
}

void __libafl_targets_cmplog_instructions_extended(uintptr_t k, uint8_t size,
                                                   uint64_t arg1,
                                                   uint64_t arg2) {
  cmplog_instructions_checked_extended(k, size, arg1, arg2, 0);
}

void __libafl_targets_cmplog_routines(uintptr_t k, const uint8_t *ptr1,
                                      const uint8_t *ptr2) {
  cmplog_rtn_common(k, ptr1, ptr2, 0);
}

void __libafl_targets_cmplog_routines_len(uintptr_t k, const uint8_t *ptr1,
                                          const uint8_t *ptr2, size_t len) {
  cmplog_rtn_len_common(k, ptr1, ptr2, len, 0);
}

void __libafl_targets_cmplog_routines_strn(uintptr_t k, const uint8_t *ptr1,
                                           const uint8_t *ptr2, size_t len) {
  cmplog_rtn_str_common(k, ptr1, ptr2, len, 0);
}

void __libafl_targets_cmplog_routines_extended(uintptr_t k, const uint8_t *ptr1,
                                               const uint8_t *ptr2) {
  cmplog_rtn_common(k, ptr1, ptr2, 1);
}

void __libafl_targets_cmplog_routines_extended_len(uintptr_t      k,
                                                   const uint8_t *ptr1,
                                                   const uint8_t *ptr2,
                                                   size_t         len) {
  cmplog_rtn_len_common(k, ptr1, ptr2, len, 1);
}

/*
  CMPLOG callbacks for instructions
*/
void __cmplog_ins_hook1_extended(uint8_t arg1, uint8_t arg2, uint8_t attr) {
  cmplog_instructions_checked_extended(cmplog_hash_retaddr(RETADDR), 1, arg1,
                                       arg2, attr);
}
void __cmplog_ins_hook1(uint8_t arg1, uint8_t arg2) {
  cmplog_instructions_checked(cmplog_hash_retaddr(RETADDR), 1, arg1, arg2, 0);
}

void __cmplog_ins_hook2_extended(uint16_t arg1, uint16_t arg2, uint8_t attr) {
  cmplog_instructions_checked_extended(cmplog_hash_retaddr(RETADDR), 2, arg1,
                                       arg2, attr);
}
void __cmplog_ins_hook2(uint16_t arg1, uint16_t arg2) {
  cmplog_instructions_checked(cmplog_hash_retaddr(RETADDR), 2, arg1, arg2, 0);
}

void __cmplog_ins_hook4_extended(uint32_t arg1, uint32_t arg2, uint8_t attr) {
  cmplog_instructions_checked_extended(cmplog_hash_retaddr(RETADDR), 4, arg1,
                                       arg2, attr);
}
void __cmplog_ins_hook4(uint32_t arg1, uint32_t arg2) {
  cmplog_instructions_checked(cmplog_hash_retaddr(RETADDR), 4, arg1, arg2, 0);
}

void __cmplog_ins_hook8_extended(uint64_t arg1, uint64_t arg2, uint8_t attr) {
  cmplog_instructions_checked_extended(cmplog_hash_retaddr(RETADDR), 8, arg1,
                                       arg2, attr);
}
void __cmplog_ins_hook8(uint64_t arg1, uint64_t arg2) {
  cmplog_instructions_checked(cmplog_hash_retaddr(RETADDR), 8, arg1, arg2, 0);
}

#if !defined(_WIN32) && defined(__SIZEOF_INT128__)
void __cmplog_ins_hook16_extended(uint128_t arg1, uint128_t arg2,
                                  uint8_t attr) {
  cmplog_instructions_checked_extended_parts(
      cmplog_hash_retaddr(RETADDR), 16, (uint64_t)arg1, (uint64_t)(arg1 >> 64),
      (uint64_t)arg2, (uint64_t)(arg2 >> 64), attr);
}
void __cmplog_ins_hook16(uint128_t arg1, uint128_t arg2) {
  cmplog_instructions_checked(cmplog_hash_retaddr(RETADDR), 16, (uint64_t)arg1,
                              (uint64_t)arg2, 0);
}

void __cmplog_ins_hookN_extended(uint128_t arg1, uint128_t arg2, uint8_t attr,
                                 uint8_t size) {
  cmplog_instructions_checked_extended_parts(
      cmplog_hash_retaddr(RETADDR), size, (uint64_t)arg1,
      (uint64_t)(arg1 >> 64), (uint64_t)arg2, (uint64_t)(arg2 >> 64), attr);
}
void __cmplog_ins_hookN(uint128_t arg1, uint128_t arg2, uint8_t size) {
  cmplog_instructions_checked(cmplog_hash_retaddr(RETADDR), size,
                              (uint64_t)arg1, (uint64_t)arg2, 0);
}
#endif

/*
  CMPLOG callbacks for routines
*/
void __cmplog_rtn_hook(const uint8_t *ptr1, const uint8_t *ptr2) {
  cmplog_rtn_common(cmplog_hash_retaddr(RETADDR), ptr1, ptr2, 0);
}

void __cmplog_rtn_hook_extended(const uint8_t *ptr1, const uint8_t *ptr2) {
  cmplog_rtn_common(cmplog_hash_retaddr(RETADDR), ptr1, ptr2, 1);
}

void __cmplog_rtn_hook_n(const uint8_t *ptr1, const uint8_t *ptr2,
                         uint64_t len) {
  if (len == 0) { return; }
  size_t cap = len > CMPLOG_RTN_LEN ? CMPLOG_RTN_LEN : (size_t)len;
  cmplog_rtn_len_common(cmplog_hash_retaddr(RETADDR), ptr1, ptr2, cap, 0);
}

void __cmplog_rtn_hook_n_extended(const uint8_t *ptr1, const uint8_t *ptr2,
                                  uint64_t len) {
  if (len == 0) { return; }
  size_t cap = len > CMPLOG_RTN_LEN ? CMPLOG_RTN_LEN : (size_t)len;
  cmplog_rtn_len_common(cmplog_hash_retaddr(RETADDR), ptr1, ptr2, cap, 1);
}

void __cmplog_rtn_hook_str(const uint8_t *ptr1, uint8_t *ptr2) {
  cmplog_rtn_str_common(cmplog_hash_retaddr(RETADDR), ptr1, ptr2,
                        CMPLOG_RTN_LEN, 0);
}

void __cmplog_rtn_hook_str_extended(const uint8_t *ptr1, uint8_t *ptr2) {
  cmplog_rtn_str_common(cmplog_hash_retaddr(RETADDR), ptr1, ptr2,
                        CMPLOG_RTN_LEN, 1);
}

void __cmplog_rtn_hook_strn(uint8_t *ptr1, uint8_t *ptr2, uint64_t len) {
  if (len == 0) { return; }
  size_t cap = len > CMPLOG_RTN_LEN ? CMPLOG_RTN_LEN : (size_t)len;
  cmplog_rtn_str_common(cmplog_hash_retaddr(RETADDR), ptr1, ptr2, cap, 0);
}

void __cmplog_rtn_hook_strn_extended(uint8_t *ptr1, uint8_t *ptr2,
                                     uint64_t len) {
  if (len == 0) { return; }
  size_t cap = len > CMPLOG_RTN_LEN ? CMPLOG_RTN_LEN : (size_t)len;
  cmplog_rtn_str_common(cmplog_hash_retaddr(RETADDR), ptr1, ptr2, cap, 1);
}

typedef struct LibcxxLongString {
  size_t         cap;
  size_t         size;
  const uint8_t *data;
} LibcxxLongString;

#define CMPLOG_LIBSTDCXX_HDR_SIZE (2u * sizeof(void *))
#define CMPLOG_LIBCXX_HDR_SIZE sizeof(LibcxxLongString)

// libstdc++ CXX11 std::string: `_M_dataplus._M_p` at offset 0 always points to
// the active character buffer in both SSO and heap-backed modes.
static inline const uint8_t *get_gcc_stdstring(const uint8_t *string) {
  const uint8_t *ptr;
  MEMCPY(&ptr, string, sizeof(ptr));
  return ptr;
}

// libc++ default ABI v1 std::string layout (little-endian: bit 0 of byte 0 is
// long flag; big-endian: bit 7 of byte 0 is long flag; long mode stores
// {cap, size, data}). Does not cover alternate ABI v2 layout.
static inline const uint8_t *get_llvm_stdstring(const uint8_t *string) {
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
  int is_long = (string[0] & 0x80u) != 0;
#else
  int is_long = (string[0] & 1u) != 0;
#endif
  if (is_long) {
    LibcxxLongString long_str;
    MEMCPY(&long_str, string, sizeof(long_str));
    return long_str.data;
  }
  return string + 1;
}

typedef const uint8_t *(*stdstring_data_fn)(const uint8_t *);

static inline void cmplog_stdstring_cstring(
    uintptr_t k, const uint8_t *stdstring, const uint8_t *cstring,
    size_t hdr_size, stdstring_data_fn get_data, int extended) {
  if (!libafl_cmplog_enabled || unlikely(!stdstring || !cstring)) { return; }
  if (area_is_valid(stdstring, hdr_size) < hdr_size) { return; }
  const uint8_t *str_ptr = get_data(stdstring);
  cmplog_rtn_str_common(k, str_ptr, cstring, CMPLOG_RTN_LEN, extended);
}

static inline void cmplog_stdstring_stdstring(
    uintptr_t k, const uint8_t *stdstring1, const uint8_t *stdstring2,
    size_t hdr_size, stdstring_data_fn get_data, int extended) {
  if (!libafl_cmplog_enabled ||
      unlikely(!stdstring1 || !stdstring2 || stdstring1 == stdstring2)) {
    return;
  }
  size_t h1 = 0;
  size_t h2 = 0;
  if (!area_pair_valid(stdstring1, stdstring2, hdr_size, &h1, &h2) ||
      h1 < hdr_size || h2 < hdr_size) {
    return;
  }
  const uint8_t *str_ptr1 = get_data(stdstring1);
  const uint8_t *str_ptr2 = get_data(stdstring2);
  cmplog_rtn_str_common(k, str_ptr1, str_ptr2, CMPLOG_RTN_LEN, extended);
}

void __cmplog_rtn_gcc_stdstring_cstring(const uint8_t *stdstring,
                                        const uint8_t *cstring) {
  cmplog_stdstring_cstring(cmplog_hash_retaddr(RETADDR), stdstring, cstring,
                           CMPLOG_LIBSTDCXX_HDR_SIZE, get_gcc_stdstring, 0);
}
void __cmplog_rtn_gcc_stdstring_cstring_extended(const uint8_t *stdstring,
                                                 const uint8_t *cstring) {
  cmplog_stdstring_cstring(cmplog_hash_retaddr(RETADDR), stdstring, cstring,
                           CMPLOG_LIBSTDCXX_HDR_SIZE, get_gcc_stdstring, 1);
}

void __cmplog_rtn_gcc_stdstring_stdstring(const uint8_t *stdstring1,
                                          const uint8_t *stdstring2) {
  cmplog_stdstring_stdstring(cmplog_hash_retaddr(RETADDR), stdstring1,
                             stdstring2, CMPLOG_LIBSTDCXX_HDR_SIZE,
                             get_gcc_stdstring, 0);
}
void __cmplog_rtn_gcc_stdstring_stdstring_extended(const uint8_t *stdstring1,
                                                   const uint8_t *stdstring2) {
  cmplog_stdstring_stdstring(cmplog_hash_retaddr(RETADDR), stdstring1,
                             stdstring2, CMPLOG_LIBSTDCXX_HDR_SIZE,
                             get_gcc_stdstring, 1);
}

void __cmplog_rtn_llvm_stdstring_cstring(const uint8_t *stdstring,
                                         const uint8_t *cstring) {
  cmplog_stdstring_cstring(cmplog_hash_retaddr(RETADDR), stdstring, cstring,
                           CMPLOG_LIBCXX_HDR_SIZE, get_llvm_stdstring, 0);
}
void __cmplog_rtn_llvm_stdstring_cstring_extended(const uint8_t *stdstring,
                                                  const uint8_t *cstring) {
  cmplog_stdstring_cstring(cmplog_hash_retaddr(RETADDR), stdstring, cstring,
                           CMPLOG_LIBCXX_HDR_SIZE, get_llvm_stdstring, 1);
}

void __cmplog_rtn_llvm_stdstring_stdstring(const uint8_t *stdstring1,
                                           const uint8_t *stdstring2) {
  cmplog_stdstring_stdstring(cmplog_hash_retaddr(RETADDR), stdstring1,
                             stdstring2, CMPLOG_LIBCXX_HDR_SIZE,
                             get_llvm_stdstring, 0);
}
void __cmplog_rtn_llvm_stdstring_stdstring_extended(const uint8_t *stdstring1,
                                                    const uint8_t *stdstring2) {
  cmplog_stdstring_stdstring(cmplog_hash_retaddr(RETADDR), stdstring1,
                             stdstring2, CMPLOG_LIBCXX_HDR_SIZE,
                             get_llvm_stdstring, 1);
}
