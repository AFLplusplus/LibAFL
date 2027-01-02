//! The struct `TimerStruct` will absorb all the difference in timeout implementation in various system.
#[cfg(windows)]
use alloc::boxed::Box;
#[cfg(target_os = "linux")]
use core::ffi::c_void;
#[cfg(target_os = "linux")]
use core::marker::PhantomData;
#[cfg(all(target_os = "linux", not(miri)))]
use core::ptr::null_mut;
#[cfg(all(target_os = "linux", not(miri)))]
use core::sync::atomic::AtomicPtr;
#[cfg(target_os = "linux")]
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering, compiler_fence};
use core::time::Duration;
#[cfg(windows)]
use core::{
    ffi::c_void,
    ptr::{self, null_mut, write_volatile},
    sync::atomic::{Ordering, compiler_fence},
};
#[cfg(target_os = "linux")]
use std::sync::{Mutex, PoisonError};

#[cfg(windows)]
use windows::Win32::{
    Foundation::FILETIME,
    System::Threading::{
        CRITICAL_SECTION, CloseThreadpoolTimer, CreateThreadpoolTimer, DeleteCriticalSection,
        EnterCriticalSection, InitializeCriticalSection, LeaveCriticalSection,
        PTP_CALLBACK_INSTANCE, PTP_TIMER, SetThreadpoolTimer, TP_CALLBACK_ENVIRON_V3,
        WaitForThreadpoolTimerCallbacks,
    },
};

#[cfg(windows)]
use crate::executors::hooks::inprocess::GLOBAL_STATE;
pub use crate::executors::hooks::inprocess::TimeoutMode;

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) const ITIMER_REAL: core::ffi::c_int = 0;

#[cfg(all(unix, not(target_os = "linux")))]
const NANOS_PER_MICRO: u32 = 1_000;

#[cfg(all(target_os = "linux", not(miri)))]
const NANOS_PER_SEC: u64 = 1_000_000_000;

#[cfg(all(target_os = "linux", not(miri)))]
const ZERO_TIMESPEC: libc::timespec = libc::timespec {
    tv_sec: 0,
    tv_nsec: 0,
};

#[cfg(all(target_os = "linux", not(miri)))]
static DISARMED_ITIMERSPEC: libc::itimerspec = libc::itimerspec {
    it_interval: ZERO_TIMESPEC,
    it_value: ZERO_TIMESPEC,
};

#[cfg(windows)]
const HECTONANOS_PER_MILLI: i64 = 10_000;

#[repr(C)]
#[cfg(all(unix, not(target_os = "linux")))]
#[derive(Copy, Clone)]
pub(crate) struct Timeval {
    pub tv_sec: i64,
    pub tv_usec: i64,
}

#[cfg(all(unix, not(target_os = "linux")))]
impl core::fmt::Debug for Timeval {
    #[expect(clippy::cast_sign_loss)]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "Timeval {{ tv_sec: {:?}, tv_usec: {:?} (tv: {:?}) }}",
            self.tv_sec,
            self.tv_usec,
            Duration::new(self.tv_sec as _, (self.tv_usec as u32) * NANOS_PER_MICRO)
        )
    }
}

#[repr(C)]
#[cfg(all(unix, not(target_os = "linux")))]
#[derive(Debug, Copy, Clone)]
pub(crate) struct Itimerval {
    pub it_interval: Timeval,
    pub it_value: Timeval,
}

#[cfg(all(unix, not(target_os = "linux")))]
impl Itimerval {
    /// A timer that fires once after `timeout`.
    pub(crate) fn once(timeout: Duration) -> Self {
        let tv_sec = i64::try_from(timeout.as_secs()).unwrap_or(i64::MAX);
        let mut tv_usec = i64::from(timeout.subsec_micros());
        if !timeout.is_zero() && tv_sec == 0 && tv_usec == 0 {
            tv_usec = 1;
        }
        Self {
            it_interval: Timeval {
                tv_sec: 0,
                tv_usec: 0,
            },
            it_value: Timeval { tv_sec, tv_usec },
        }
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
unsafe extern "C" {
    pub(crate) fn setitimer(
        which: libc::c_int,
        new_value: *mut Itimerval,
        old_value: *mut Itimerval,
    ) -> libc::c_int;
}

#[cfg(target_os = "linux")]
#[inline]
fn timespec_from_duration(duration: Duration) -> libc::timespec {
    libc::timespec {
        tv_sec: duration.as_secs().try_into().unwrap_or(libc::time_t::MAX),
        tv_nsec: u64::from(duration.subsec_nanos()).try_into().unwrap_or(0),
    }
}

#[cfg(all(target_os = "linux", not(miri)))]
#[inline]
fn mono_now_ns() -> u64 {
    let mut ts = ZERO_TIMESPEC;
    // SAFETY: `ts` is a valid writable `libc::timespec`; `CLOCK_MONOTONIC` is always available on
    // Linux, uses the vDSO, and is async-signal-safe.
    let res = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut ts) };
    debug_assert_eq!(res, 0);
    let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
    let nsec = u64::try_from(ts.tv_nsec).unwrap_or(0);
    secs.saturating_mul(NANOS_PER_SEC).saturating_add(nsec)
}

#[cfg(all(target_os = "linux", miri))]
#[inline]
fn mono_now_ns() -> u64 {
    0
}

#[cfg(all(target_os = "linux", not(miri)))]
fn create_monotonic_timer(sival_ptr: *mut c_void) -> libc::timer_t {
    // SAFETY: `libc::sigevent` is a plain C struct containing private padding bytes; zero-init
    // followed by explicit field assignment leaves no uninitialized fields.
    let mut sev: libc::sigevent = unsafe { core::mem::zeroed() };
    sev.sigev_notify = libc::SIGEV_SIGNAL;
    sev.sigev_signo = libc::SIGALRM;
    sev.sigev_value = libc::sigval { sival_ptr };
    let mut timerid: libc::timer_t = null_mut();
    // SAFETY: `sev` is a valid initialized `libc::sigevent` and `timerid` is a valid out-pointer.
    let res = unsafe { libc::timer_create(libc::CLOCK_MONOTONIC, &raw mut sev, &raw mut timerid) };
    assert_eq!(
        res,
        0,
        "timer_create(CLOCK_MONOTONIC) failed: {}",
        std::io::Error::last_os_error()
    );
    timerid
}

#[cfg(all(target_os = "linux", not(miri)))]
#[inline]
unsafe fn disarm_linux_timer(timerid: libc::timer_t) {
    // SAFETY: Caller guarantees `timerid` is live; `timer_settime` is async-signal-safe.
    unsafe {
        libc::timer_settime(timerid, 0, &raw const DISARMED_ITIMERSPEC, null_mut());
    }
}

#[cfg(target_os = "linux")]
const HANDLER_CLOSED: u32 = 1 << 31;

/// Process-wide static `.bss` state shared between [`TimerStruct`] and the `SIGALRM` handler in
/// Linux [`TimeoutMode::Amortized`] mode (never freed, so late signals or cross-thread calls
/// cannot UAF; `timer_t` create/delete is serialized by `AMORTIZED_ACTIVE_COUNT` and
/// `handler_state`).
#[cfg(target_os = "linux")]
struct AmortizedTimerState {
    active_deadline_ns: AtomicU64,
    armed_deadline_ns: AtomicU64,
    /// Bit 31 is `HANDLER_CLOSED`; bits 0..=30 count active kernel-timer users/handlers.
    handler_state: AtomicU32,
    #[cfg(not(miri))]
    timerid: AtomicPtr<c_void>,
}

#[cfg(target_os = "linux")]
static AMORTIZED_STATE: AmortizedTimerState = AmortizedTimerState {
    active_deadline_ns: AtomicU64::new(0),
    armed_deadline_ns: AtomicU64::new(0),
    handler_state: AtomicU32::new(HANDLER_CLOSED),
    #[cfg(not(miri))]
    timerid: AtomicPtr::new(null_mut()),
};

#[cfg(target_os = "linux")]
static AMORTIZED_ACTIVE_COUNT: Mutex<usize> = Mutex::new(0);

#[cfg(target_os = "linux")]
#[inline]
fn amortized_sigval_ptr() -> *mut c_void {
    (&raw const AMORTIZED_STATE).cast::<c_void>().cast_mut()
}

#[cfg(target_os = "linux")]
struct TimerUseGuard<'a>(&'a AmortizedTimerState);

#[cfg(target_os = "linux")]
impl Drop for TimerUseGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.handler_state.fetch_sub(1, Ordering::Release);
    }
}

#[cfg(target_os = "linux")]
impl AmortizedTimerState {
    #[inline]
    fn try_enter_timer_use(&self) -> Option<TimerUseGuard<'_>> {
        let mut cur = self.handler_state.load(Ordering::Relaxed);
        loop {
            if (cur & HANDLER_CLOSED) != 0 {
                return None;
            }
            let next = cur.checked_add(1)?;
            if (next & HANDLER_CLOSED) != 0 {
                return None;
            }
            match self.handler_state.compare_exchange_weak(
                cur,
                next,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(TimerUseGuard(self)),
                Err(actual) => cur = actual,
            }
        }
    }

    fn arm_abstime_guarded(&self, deadline_ns: u64) {
        self.armed_deadline_ns.store(deadline_ns, Ordering::Release);
        compiler_fence(Ordering::SeqCst);
        #[cfg(not(miri))]
        {
            // Linux `timer_create` assigns IDs starting at 0 (`null_mut()`), so liveness is
            // tracked by `HANDLER_CLOSED` rather than a null sentinel.
            let tid = self.timerid.load(Ordering::Acquire);
            let spec = libc::itimerspec {
                it_interval: ZERO_TIMESPEC,
                it_value: timespec_from_duration(Duration::from_nanos(deadline_ns)),
            };
            // SAFETY: Caller holds a `TimerUseGuard`, keeping `tid` live across `timer_settime`.
            unsafe {
                libc::timer_settime(tid, libc::TIMER_ABSTIME, &raw const spec, null_mut());
            }
        }
    }

    #[inline]
    fn disarm_if_armed(&self) {
        if self.armed_deadline_ns.load(Ordering::Relaxed) != 0 {
            self.disarm_cold();
        }
    }

    #[cold]
    #[inline(never)]
    fn disarm_cold(&self) {
        self.active_deadline_ns.store(0, Ordering::Release);
        self.armed_deadline_ns.store(0, Ordering::Release);
        compiler_fence(Ordering::SeqCst);
        #[cfg(not(miri))]
        if let Some(_guard) = self.try_enter_timer_use() {
            let tid = self.timerid.load(Ordering::Acquire);
            // SAFETY: `_guard` prevents `timer_delete` until `_guard` drops.
            unsafe {
                disarm_linux_timer(tid);
            }
        }
    }

    /// Async-signal-safe `SIGALRM` filter: returns `true` if absorbed (teardown, outside target,
    /// or re-armed to the current execution's deadline), `false` on a genuine timeout.
    fn handle_alarm(&self) -> bool {
        let Some(_guard) = self.try_enter_timer_use() else {
            return true;
        };
        let deadline = self.active_deadline_ns.load(Ordering::Acquire);
        if deadline == 0 {
            self.armed_deadline_ns.store(0, Ordering::Release);
            return true;
        }
        let now = mono_now_ns();
        if now < deadline {
            self.arm_abstime_guarded(deadline);
            true
        } else {
            self.armed_deadline_ns.store(0, Ordering::Release);
            self.active_deadline_ns.store(0, Ordering::Release);
            false
        }
    }
}

#[cfg(target_os = "linux")]
fn acquire_amortized_timer() {
    let mut active = AMORTIZED_ACTIVE_COUNT
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if *active == 0 {
        #[cfg(not(miri))]
        AMORTIZED_STATE.timerid.store(
            create_monotonic_timer(amortized_sigval_ptr()),
            Ordering::Release,
        );
        AMORTIZED_STATE
            .active_deadline_ns
            .store(0, Ordering::Release);
        AMORTIZED_STATE
            .armed_deadline_ns
            .store(0, Ordering::Release);
        AMORTIZED_STATE.handler_state.store(0, Ordering::Release);
    }
    *active += 1;
}

#[cfg(target_os = "linux")]
fn release_amortized_timer() {
    let mut active = AMORTIZED_ACTIVE_COUNT
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    *active -= 1;
    if *active == 0 {
        AMORTIZED_STATE
            .active_deadline_ns
            .store(0, Ordering::Release);
        AMORTIZED_STATE
            .armed_deadline_ns
            .store(0, Ordering::Release);
        compiler_fence(Ordering::SeqCst);
        AMORTIZED_STATE
            .handler_state
            .fetch_or(HANDLER_CLOSED, Ordering::AcqRel);
        while (AMORTIZED_STATE.handler_state.load(Ordering::Acquire) & !HANDLER_CLOSED) != 0 {
            core::hint::spin_loop();
            std::thread::yield_now();
        }
        #[cfg(not(miri))]
        // SAFETY: `HANDLER_CLOSED` is set and all active users/handlers have exited.
        unsafe {
            let tid = AMORTIZED_STATE.timerid.load(Ordering::Acquire);
            disarm_linux_timer(tid);
            libc::timer_delete(tid);
        }
    }
}

/// Handles a POSIX timer `SIGALRM` when Linux amortized mode is active.
///
/// Returns `true` if the signal originated from `AMORTIZED_STATE`'s timer and was absorbed
/// (tearing down, outside target execution, or re-armed to the active execution's exact deadline),
/// or `false` if timeout handling should proceed.
///
/// # Safety
/// Must only be called from a `SIGALRM` handler with a kernel-populated `info`.
#[cfg(target_os = "linux")]
pub(crate) unsafe fn handle_amortized_alarm(info: &libc::siginfo_t) -> bool {
    if info.si_code != libc::SI_TIMER {
        return false;
    }
    // SAFETY: `si_code == SI_TIMER` guarantees the kernel populated `si_value` for this signal.
    let sival_ptr = unsafe { info.si_value().sival_ptr };
    if sival_ptr != amortized_sigval_ptr() {
        return false;
    }
    AMORTIZED_STATE.handle_alarm()
}

#[cfg(target_os = "linux")]
enum LinuxTimer {
    Disabled,
    PerExec {
        #[cfg(not(miri))]
        timerid: libc::timer_t,
        #[cfg(not(miri))]
        itimerspec: libc::itimerspec,
    },
    Amortized {
        timeout_ns: u64,
        active: bool,
    },
}

/// The struct holding all platform-specific internals of the execution timer.
#[expect(missing_debug_implementations)]
pub struct TimerStruct {
    // timeout time (windows)
    #[cfg(windows)]
    milli_sec: i64,
    #[cfg(windows)]
    ptp_timer: PTP_TIMER,
    #[cfg(windows)]
    critical: Box<CRITICAL_SECTION>,
    #[cfg(all(unix, not(target_os = "linux")))]
    enabled: bool,
    #[cfg(all(unix, not(target_os = "linux")))]
    itimerval: Itimerval,
    #[cfg(target_os = "linux")]
    linux: LinuxTimer,
    #[cfg(target_os = "linux")]
    _not_send_sync: PhantomData<*mut ()>,
}

#[cfg(windows)]
#[expect(non_camel_case_types)]
type PTP_TIMER_CALLBACK = unsafe extern "system" fn(
    param0: PTP_CALLBACK_INSTANCE,
    param1: *mut c_void,
    param2: PTP_TIMER,
);

#[cfg(windows)]
fn duration_to_windows_ms(exec_tmout: Duration) -> i64 {
    if exec_tmout.is_zero() {
        0
    } else {
        exec_tmout.as_millis().clamp(1, i64::MAX as u128) as i64
    }
}

impl TimerStruct {
    /// Timeout value in milli seconds
    #[cfg(windows)]
    #[must_use]
    pub fn milli_sec(&self) -> i64 {
        self.milli_sec
    }

    #[cfg(windows)]
    /// Timeout value in milli seconds (mut ref)
    pub fn milli_sec_mut(&mut self) -> &mut i64 {
        &mut self.milli_sec
    }

    /// The timer object for windows
    #[cfg(windows)]
    #[must_use]
    pub fn ptp_timer(&self) -> &PTP_TIMER {
        &self.ptp_timer
    }

    #[cfg(windows)]
    /// The timer object for windows
    pub fn ptp_timer_mut(&mut self) -> &mut PTP_TIMER {
        &mut self.ptp_timer
    }

    /// The critical section, we need to use critical section to access the globals
    #[cfg(windows)]
    #[must_use]
    pub fn critical(&self) -> &CRITICAL_SECTION {
        &self.critical
    }

    #[cfg(windows)]
    /// The critical section (mut ref), we need to use critical section to access the globals
    pub fn critical_mut(&mut self) -> &mut CRITICAL_SECTION {
        &mut self.critical
    }

    /// Create a `TimerStruct` with the specified timeout
    #[cfg(all(unix, not(target_os = "linux")))]
    #[must_use]
    pub fn new(exec_tmout: Duration) -> Self {
        Self::with_mode(exec_tmout, TimeoutMode::PerExec)
    }

    /// Create a `TimerStruct` with the specified timeout and [`TimeoutMode`].
    #[cfg(all(unix, not(target_os = "linux")))]
    #[must_use]
    pub fn with_mode(exec_tmout: Duration, _mode: TimeoutMode) -> Self {
        Self {
            enabled: !exec_tmout.is_zero(),
            itimerval: Itimerval::once(exec_tmout),
        }
    }

    /// Constructor
    /// # Safety
    /// This function calls transmute to setup the timeout handler for windows
    #[cfg(windows)]
    #[must_use]
    pub unsafe fn new(exec_tmout: Duration, timeout_handler: *const c_void) -> Self {
        let milli_sec = duration_to_windows_ms(exec_tmout);

        let timeout_handler: PTP_TIMER_CALLBACK = unsafe { core::mem::transmute(timeout_handler) };
        let ptp_timer = unsafe {
            CreateThreadpoolTimer(
                Some(timeout_handler),
                Some(&raw mut GLOBAL_STATE as *mut c_void),
                Some(&TP_CALLBACK_ENVIRON_V3::default()),
            )
        }
        .expect("CreateThreadpoolTimer failed!");

        let mut critical = Box::<CRITICAL_SECTION>::default();
        unsafe {
            InitializeCriticalSection(&raw mut *critical);
        }
        Self {
            milli_sec,
            ptp_timer,
            critical,
        }
    }

    /// Create a `TimerStruct` with the specified timeout.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn new(exec_tmout: Duration) -> Self {
        Self::with_mode(exec_tmout, TimeoutMode::PerExec)
    }

    /// Create a `TimerStruct` using [`TimeoutMode::Amortized`] on Linux.
    ///
    /// Keeps a single `CLOCK_MONOTONIC` timer armed with `TIMER_ABSTIME` and updates an atomic
    /// deadline per execution (zero syscalls on fast runs) while still firing timeouts at the
    /// exact configured `exec_tmout`.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn batch_mode(exec_tmout: Duration) -> Self {
        Self::with_mode(exec_tmout, TimeoutMode::Amortized)
    }

    /// Create a `TimerStruct` with the specified timeout and [`TimeoutMode`].
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn with_mode(exec_tmout: Duration, mode: TimeoutMode) -> Self {
        if exec_tmout.is_zero() {
            return Self {
                linux: LinuxTimer::Disabled,
                _not_send_sync: PhantomData,
            };
        }
        let linux = match mode {
            TimeoutMode::PerExec => LinuxTimer::PerExec {
                #[cfg(not(miri))]
                timerid: create_monotonic_timer(null_mut()),
                #[cfg(not(miri))]
                itimerspec: libc::itimerspec {
                    it_interval: ZERO_TIMESPEC,
                    it_value: timespec_from_duration(exec_tmout),
                },
            },
            TimeoutMode::Amortized => {
                let timeout_ns = u64::try_from(exec_tmout.as_nanos()).unwrap_or(u64::MAX);
                acquire_amortized_timer();
                LinuxTimer::Amortized {
                    timeout_ns,
                    active: false,
                }
            }
        };
        Self {
            linux,
            _not_send_sync: PhantomData,
        }
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    /// Set up timer
    pub fn set_timer(&mut self) {
        if !self.enabled {
            return;
        }
        // # Safety
        // Safe because the variables are all alive at this time and don't contain pointers.
        unsafe {
            setitimer(ITIMER_REAL, &raw mut self.itimerval, core::ptr::null_mut());
        }
    }

    #[cfg(windows)]
    #[expect(clippy::cast_sign_loss)]
    /// Set timer
    pub fn set_timer(&mut self) {
        unsafe {
            let data = &raw mut GLOBAL_STATE;

            write_volatile(&raw mut (*data).ptp_timer, Some(*self.ptp_timer()));
            write_volatile(
                &raw mut (*data).critical,
                &raw mut (*self.critical_mut()) as *mut c_void,
            );

            // enter critical section then set timer
            compiler_fence(Ordering::SeqCst);
            EnterCriticalSection(self.critical_mut());
            compiler_fence(Ordering::SeqCst);
            (*data).in_target = 1;
            compiler_fence(Ordering::SeqCst);
            LeaveCriticalSection(self.critical_mut());
            compiler_fence(Ordering::SeqCst);

            if self.milli_sec <= 0 {
                return;
            }
            let tm: i64 = self
                .milli_sec()
                .saturating_mul(HECTONANOS_PER_MILLI)
                .saturating_neg();
            let ft = FILETIME {
                dwLowDateTime: (tm & 0xffff_ffff) as u32,
                dwHighDateTime: (tm >> 32) as u32,
            };

            SetThreadpoolTimer(*self.ptp_timer(), Some(&raw const ft), 0, None);
        }
    }

    /// Set up timer
    #[cfg(target_os = "linux")]
    #[inline]
    pub fn set_timer(&mut self) {
        match &mut self.linux {
            LinuxTimer::Disabled => {
                AMORTIZED_STATE.disarm_if_armed();
            }
            LinuxTimer::PerExec {
                #[cfg(not(miri))]
                timerid,
                #[cfg(not(miri))]
                itimerspec,
            } => {
                AMORTIZED_STATE.disarm_if_armed();
                #[cfg(not(miri))]
                // SAFETY: `timerid` is live until `Drop` and `itimerspec` is a valid initialized
                // `libc::itimerspec`.
                unsafe {
                    libc::timer_settime(*timerid, 0, itimerspec, null_mut());
                }
            }
            LinuxTimer::Amortized { timeout_ns, active } => {
                *active = true;
                let now = mono_now_ns();
                let deadline = now.saturating_add(*timeout_ns).max(1);
                AMORTIZED_STATE
                    .active_deadline_ns
                    .store(deadline, Ordering::Release);
                compiler_fence(Ordering::SeqCst);
                let armed = AMORTIZED_STATE.armed_deadline_ns.load(Ordering::Acquire);
                if (armed == 0 || deadline < armed || now >= armed)
                    && let Some(_guard) = AMORTIZED_STATE.try_enter_timer_use()
                {
                    AMORTIZED_STATE.arm_abstime_guarded(deadline);
                }
            }
        }
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    /// Disable the timer
    pub fn unset_timer(&mut self) {
        if !self.enabled {
            return;
        }
        // # Safety
        // No user-provided values.
        unsafe {
            let mut itimerval_zero: Itimerval = core::mem::zeroed();
            setitimer(ITIMER_REAL, &raw mut itimerval_zero, core::ptr::null_mut());
        }
    }

    /// Disable the timer
    #[cfg(target_os = "linux")]
    #[inline]
    pub fn unset_timer(&mut self) {
        match &mut self.linux {
            LinuxTimer::Disabled => {}
            LinuxTimer::PerExec {
                #[cfg(not(miri))]
                timerid,
                ..
            } => {
                #[cfg(not(miri))]
                // SAFETY: `timerid` is live until `Drop`.
                unsafe {
                    disarm_linux_timer(*timerid);
                }
            }
            LinuxTimer::Amortized { active, .. } => {
                *active = false;
                compiler_fence(Ordering::SeqCst);
                AMORTIZED_STATE
                    .active_deadline_ns
                    .store(0, Ordering::Release);
            }
        }
    }

    #[cfg(windows)]
    /// Disable the timer
    pub fn unset_timer(&mut self) {
        // # Safety
        // The value accesses are guarded by a critical section.
        unsafe {
            let data = &raw mut GLOBAL_STATE;

            compiler_fence(Ordering::SeqCst);
            EnterCriticalSection(self.critical_mut());
            compiler_fence(Ordering::SeqCst);
            // Timeout handler will do nothing after we clear in_target value.
            (*data).in_target = 0;
            compiler_fence(Ordering::SeqCst);
            LeaveCriticalSection(self.critical_mut());
            compiler_fence(Ordering::SeqCst);

            if self.milli_sec > 0 {
                SetThreadpoolTimer(*self.ptp_timer(), None, 0, None);
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for TimerStruct {
    fn drop(&mut self) {
        match &self.linux {
            LinuxTimer::Disabled => {}
            LinuxTimer::PerExec {
                #[cfg(not(miri))]
                timerid,
                ..
            } => {
                #[cfg(not(miri))]
                // SAFETY: `timerid` was created by `create_monotonic_timer` and is deleted once.
                unsafe {
                    disarm_linux_timer(*timerid);
                    libc::timer_delete(*timerid);
                }
            }
            LinuxTimer::Amortized { active, .. } => {
                if *active {
                    AMORTIZED_STATE
                        .active_deadline_ns
                        .store(0, Ordering::Release);
                }
                release_amortized_timer();
            }
        }
    }
}

#[cfg(windows)]
impl Drop for TimerStruct {
    fn drop(&mut self) {
        // SAFETY: Cancel any pending callback and wait for in-flight callbacks to complete before
        // clearing `GLOBAL_STATE`, closing the threadpool timer, and deleting the critical section.
        unsafe {
            SetThreadpoolTimer(self.ptp_timer, None, 0, None);
            WaitForThreadpoolTimerCallbacks(self.ptp_timer, true);
            let data = &raw mut GLOBAL_STATE;
            let critical_ptr = ptr::from_mut(&mut *self.critical).cast::<c_void>();
            if (*data).ptp_timer == Some(self.ptp_timer) {
                write_volatile(&raw mut (*data).ptp_timer, None);
                write_volatile(&raw mut (*data).critical, null_mut());
            } else if (*data).critical == critical_ptr {
                write_volatile(&raw mut (*data).critical, null_mut());
            }
            CloseThreadpoolTimer(self.ptp_timer);
            DeleteCriticalSection(&raw mut *self.critical);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use core::{sync::atomic::Ordering, time::Duration};
    use std::sync::{Mutex, MutexGuard, PoisonError};

    use super::{
        AMORTIZED_ACTIVE_COUNT, AMORTIZED_STATE, HANDLER_CLOSED, LinuxTimer, TimeoutMode,
        TimerStruct, timespec_from_duration,
    };

    static TIMER_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn lock_timer_tests() -> MutexGuard<'static, ()> {
        TIMER_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(not(miri))]
    fn run_forked_child(child_fn: impl FnOnce()) -> libc::c_int {
        let mut status: libc::c_int = 0;
        // SAFETY: Caller holds `TIMER_TEST_LOCK`; child exits via `_exit` or timeout handler.
        unsafe {
            let pid = libc::fork();
            assert!(pid >= 0);
            if pid == 0 {
                child_fn();
                libc::_exit(0);
            }
            while libc::waitpid(pid, &raw mut status, 0) != pid {
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EINTR)
                );
            }
        }
        status
    }

    #[test]
    fn sub_millisecond_and_zero_timeouts() {
        const HALF_MILLI_NS: libc::c_long = 500_000;
        let _guard = lock_timer_tests();
        let ts = timespec_from_duration(Duration::from_micros(500));
        assert_eq!(ts.tv_sec, 0);
        assert_eq!(ts.tv_nsec, HALF_MILLI_NS);
        for mode in [TimeoutMode::PerExec, TimeoutMode::Amortized] {
            let mut timer = TimerStruct::with_mode(Duration::ZERO, mode);
            assert!(matches!(timer.linux, LinuxTimer::Disabled));
            timer.set_timer();
            timer.unset_timer();
        }
    }

    #[cfg(not(miri))]
    #[test]
    fn amortized_timeout_end_to_end() {
        use core::{cell::Cell, hint::spin_loop};
        use std::time::Instant;

        use libafl_bolts::{rands::XkcdRand, tuples::tuple_list};

        use crate::{
            StdFuzzer,
            corpus::InMemoryCorpus,
            events::NopEventManager,
            executors::{Executor, ExitKind, InProcessExecutor},
            feedbacks::TimeoutFeedback,
            inputs::NopInput,
            schedulers::RandScheduler,
            state::{NopState, StdState},
        };

        const TIMEOUT_EXIT: libc::c_int = 55;
        const TIMEOUT: Duration = Duration::from_millis(50);
        const SHORT_TIMEOUT: Duration = Duration::from_millis(20);
        const LONG_TIMEOUT: Duration = Duration::from_secs(5);
        const SHORT_SPIN: Duration = Duration::from_millis(4);
        const FAST_BURST: Duration = Duration::from_millis(140);
        const IDLE_GAP: Duration = Duration::from_millis(90);
        const PER_EXEC_SPIN: Duration = Duration::from_millis(70);
        const MAX_REARM_ELAPSED: Duration = Duration::from_secs(2);

        #[derive(Copy, Clone)]
        enum Case {
            FastBurstThenHang,
            IdleGapThenHang,
            ForcedSignal(libc::c_int),
            ShorterTimeoutRearms,
            SwitchToPerExec,
        }

        fn spin_for(dur: Duration) {
            let start = Instant::now();
            while start.elapsed() < dur {
                spin_loop();
            }
        }

        fn run_with_exec(
            timeout: Duration,
            mode: TimeoutMode,
            mut harness: impl FnMut(&NopInput) -> ExitKind,
            driver: impl FnOnce(&mut dyn FnMut()),
        ) {
            let mut feedback = tuple_list!();
            let mut objective = TimeoutFeedback::new();
            let mut state = StdState::new(
                XkcdRand::new(),
                InMemoryCorpus::<NopInput>::new(),
                InMemoryCorpus::new(),
                &mut feedback,
                &mut objective,
            )
            .unwrap();
            let sche: RandScheduler<NopState<NopInput>> = RandScheduler::new();
            let mut fuzzer = StdFuzzer::new(sche, feedback, objective);
            let mut mgr = NopEventManager::new();
            let input = NopInput {};
            let mut exec = InProcessExecutor::builder()
                .timeout(timeout)
                .timeout_mode(mode)
                .harness(&mut harness)
                .observers(tuple_list!())
                .fuzzer(&mut fuzzer)
                .state(&mut state)
                .event_mgr(&mut mgr)
                .build()
                .unwrap();
            let mut run_once = || {
                exec.run_target(&mut fuzzer, &mut state, &mut mgr, &input)
                    .unwrap();
            };
            driver(&mut run_once);
        }

        let _guard = lock_timer_tests();

        for case in [
            Case::FastBurstThenHang,
            Case::IdleGapThenHang,
            Case::ForcedSignal(libc::SIGUSR2),
            Case::ForcedSignal(libc::SIGALRM),
            Case::ShorterTimeoutRearms,
            Case::SwitchToPerExec,
        ] {
            let started = Instant::now();
            let status = run_forked_child(|| {
                let hang = |_: &NopInput| -> ExitKind {
                    loop {
                        spin_loop();
                    }
                };
                match case {
                    Case::FastBurstThenHang | Case::IdleGapThenHang => {
                        let should_hang = Cell::new(false);
                        run_with_exec(
                            TIMEOUT,
                            TimeoutMode::Amortized,
                            |_| {
                                if should_hang.get() {
                                    hang(&NopInput {})
                                } else {
                                    if matches!(case, Case::FastBurstThenHang) {
                                        spin_for(SHORT_SPIN);
                                    }
                                    ExitKind::Ok
                                }
                            },
                            |run_once| {
                                if matches!(case, Case::FastBurstThenHang) {
                                    let start = Instant::now();
                                    while start.elapsed() < FAST_BURST {
                                        run_once();
                                    }
                                } else {
                                    run_once();
                                    spin_for(IDLE_GAP);
                                }
                                should_hang.set(true);
                                run_once();
                            },
                        );
                    }
                    Case::ForcedSignal(sig) => {
                        run_with_exec(
                            LONG_TIMEOUT,
                            TimeoutMode::Amortized,
                            |_| {
                                // SAFETY: Raises a forced timeout signal inside the forked child.
                                unsafe { libc::raise(sig) };
                                ExitKind::Ok
                            },
                            |run_once| run_once(),
                        );
                    }
                    Case::ShorterTimeoutRearms => {
                        let mut armed =
                            TimerStruct::with_mode(LONG_TIMEOUT, TimeoutMode::Amortized);
                        armed.set_timer();
                        armed.unset_timer();
                        run_with_exec(SHORT_TIMEOUT, TimeoutMode::Amortized, hang, |r| r());
                    }
                    Case::SwitchToPerExec => {
                        let mut armed =
                            TimerStruct::with_mode(SHORT_TIMEOUT, TimeoutMode::Amortized);
                        armed.set_timer();
                        armed.unset_timer();
                        run_with_exec(
                            LONG_TIMEOUT,
                            TimeoutMode::PerExec,
                            |_| {
                                spin_for(PER_EXEC_SPIN);
                                ExitKind::Ok
                            },
                            |r| r(),
                        );
                        run_with_exec(TIMEOUT, TimeoutMode::PerExec, hang, |r| r());
                    }
                }
            });
            assert!(libc::WIFEXITED(status), "status={status}");
            assert_eq!(libc::WEXITSTATUS(status), TIMEOUT_EXIT);
            if matches!(case, Case::ShorterTimeoutRearms) {
                assert!(started.elapsed() < MAX_REARM_ELAPSED);
            }
        }
    }

    #[cfg(not(miri))]
    #[test]
    fn unrelated_posix_si_timer_is_not_absorbed() {
        use core::{ffi::c_void, ptr::null_mut};

        use super::{ZERO_TIMESPEC, create_monotonic_timer, handle_amortized_alarm};

        const UNRELATED_TAG: usize = 0x1234_5678;

        let _guard = lock_timer_tests();

        let status = run_forked_child(|| {
            let mut amortized =
                TimerStruct::with_mode(Duration::from_secs(5), TimeoutMode::Amortized);
            amortized.set_timer();

            // SAFETY: Single-threaded forked child manipulating its own signal mask and timer.
            unsafe {
                let mut set: libc::sigset_t = core::mem::zeroed();
                assert_eq!(libc::sigemptyset(&raw mut set), 0);
                assert_eq!(libc::sigaddset(&raw mut set, libc::SIGALRM), 0);
                assert_eq!(
                    libc::sigprocmask(libc::SIG_BLOCK, &raw const set, null_mut()),
                    0
                );

                let other_tag = UNRELATED_TAG as *mut c_void;
                let other_tid = create_monotonic_timer(other_tag);
                let spec = libc::itimerspec {
                    it_interval: ZERO_TIMESPEC,
                    it_value: timespec_from_duration(Duration::from_millis(1)),
                };
                assert_eq!(
                    libc::timer_settime(other_tid, 0, &raw const spec, null_mut()),
                    0
                );

                let mut info: libc::siginfo_t = core::mem::zeroed();
                assert_eq!(
                    libc::sigwaitinfo(&raw const set, &raw mut info),
                    libc::SIGALRM
                );
                assert_eq!(info.si_code, libc::SI_TIMER);
                assert_eq!(info.si_value().sival_ptr, other_tag);
                assert!(!handle_amortized_alarm(&info));
                libc::timer_delete(other_tid);
            }
            amortized.unset_timer();
        });
        assert!(libc::WIFEXITED(status), "status={status}");
        assert_eq!(libc::WEXITSTATUS(status), 0);
    }

    #[test]
    fn multithreaded_create_use_drop_stress() {
        const THREADS: usize = 4;

        let _guard = lock_timer_tests();
        let iters = if cfg!(miri) { 8 } else { 200 };

        let handles: alloc::vec::Vec<_> = (0..THREADS)
            .map(|tid| {
                std::thread::spawn(move || {
                    for iter in 0..iters {
                        let mode = if (tid + iter).is_multiple_of(3) {
                            TimeoutMode::PerExec
                        } else {
                            TimeoutMode::Amortized
                        };
                        let dur = if (tid + iter) % 5 == 0 {
                            Duration::ZERO
                        } else if iter % 2 == 0 {
                            Duration::from_secs(10)
                        } else {
                            Duration::from_secs(2)
                        };
                        let mut timer = TimerStruct::with_mode(dur, mode);
                        timer.set_timer();
                        if iter % 4 != 0 {
                            timer.unset_timer();
                        }
                    }
                })
            })
            .collect();

        for handle in handles {
            handle.join().unwrap();
        }

        assert_eq!(*AMORTIZED_ACTIVE_COUNT.lock().unwrap(), 0);
        assert_ne!(
            AMORTIZED_STATE.handler_state.load(Ordering::Acquire) & HANDLER_CLOSED,
            0
        );
        assert_eq!(AMORTIZED_STATE.armed_deadline_ns.load(Ordering::Acquire), 0);
    }
}
