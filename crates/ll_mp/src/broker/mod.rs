//! LLMP broker, multi-broker runner, and shutdown signal handling.

#[cfg(feature = "std")]
mod net;

#[cfg(feature = "std")]
use alloc::{boxed::Box, sync::Arc};
use alloc::{vec, vec::Vec};
#[cfg(not(feature = "std"))]
use core::cmp::max;
#[cfg(feature = "std")]
use core::fmt::Debug;
#[cfg(any(all(unix, feature = "alloc", not(miri)), all(windows, feature = "std")))]
use core::ptr;
#[cfg(any(unix, all(windows, feature = "std")))]
use core::sync::atomic::AtomicBool;
use core::{
    mem::{offset_of, size_of},
    num::NonZeroUsize,
    slice,
    sync::atomic::Ordering,
    time::Duration,
};
#[cfg(feature = "std")]
use core::{net::SocketAddr, sync::atomic::AtomicU32};
#[cfg(feature = "std")]
use std::{thread, time::Instant};

#[cfg(all(unix, feature = "alloc", not(miri)))]
use exceptional::unix_signals::setup_signal_handler;
#[cfg(all(unix, feature = "alloc"))]
use exceptional::unix_signals::{Signal, SignalHandler, siginfo_t, ucontext_t};
#[cfg(all(windows, feature = "std"))]
use exceptional::windows_exceptions::{CtrlHandler, setup_ctrl_handler};
use libafl_core::{ClientId, Error, format};
use shmem_providers::{ShMem, ShMemDescription, ShMemId, ShMemProvider};

use crate::{
    AtomicMsgId, BrokerControlTag, ExpectedPage, Flags, LLMP_CFG_INITIAL_MAP_SIZE,
    LLMP_TAG_EXITING, LlmpHookContext, LlmpHookTuple, LlmpMsg, LlmpMsgHookResult,
    LlmpPayloadSharedMapInfo, LlmpReceiver, LlmpSender, LlmpSharedMap, MsgIdInt, PageRetention,
    PublishMode, ReceiverMode, Tag, hooks::HookMsg, llmp_msg_buf_mut_ptr,
};
#[cfg(feature = "std")]
use crate::{
    RetentionState,
    transport::{ListenerTracker, ShutdownOutcome},
};

/// Fairness cap: maximum messages drained from a single client per [`LlmpBroker::broker_once`]
/// pass.
pub(crate) const MAX_MSGS_PER_CLIENT_TURN: usize = 256;

/// Maximum outer capacity retained by [`LlmpBroker::new_msgs_buf`] after clearing or draining.
pub(crate) const NEW_MSGS_BUF_MAX_RETAINED: usize = 64;

/// The llmp broker registers a signal handler for cleanups on `SIGINT`.
#[cfg(any(unix, all(windows, feature = "std")))]
static LLMP_SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);

const NEW_CLIENT_INFO_PAD: usize =
    (align_of::<usize>() - (size_of::<u32>() % align_of::<usize>())) % align_of::<usize>();

/// Message payload when a client got added
/// This is an internal message!
#[derive(Debug, Copy, Clone)]
#[repr(C)]
pub(crate) struct LlmpNewClientInfo {
    /// The client's initial shared map info
    pub map_info: LlmpPayloadSharedMapInfo,
    /// The [`ClientId`] atomically reserved for this client
    pub client_id: u32,
    /// Explicit zero padding so `write_unaligned` never writes uninit bytes.
    _pad: [u8; NEW_CLIENT_INFO_PAD],
}

impl LlmpNewClientInfo {
    #[inline]
    #[must_use]
    pub(crate) const fn new(map_info: LlmpPayloadSharedMapInfo, client_id: u32) -> Self {
        Self {
            map_info,
            client_id,
            _pad: [0; NEW_CLIENT_INFO_PAD],
        }
    }
}

const _: () = assert!(
    size_of::<LlmpNewClientInfo>()
        == size_of::<LlmpPayloadSharedMapInfo>() + size_of::<u32>() + NEW_CLIENT_INFO_PAD
);

/// Message payload when a client got removed
/// This is an internal message!
#[derive(Debug, Copy, Clone)]
#[repr(C, align(8))]
struct LlmpClientExitInfo {
    /// The restarter process id of the client
    pub client_id: u32,
    /// Explicit zero padding so `write_unaligned` never writes uninit bytes.
    pub _pad: [u8; 4],
}

const _: () = assert!(size_of::<LlmpClientExitInfo>() == size_of::<u32>() + 4);

#[cold]
#[inline(never)]
fn err_reserved_hook_tag(tag: Tag) -> Error {
    Error::illegal_argument(format!("Hook returned reserved LLMP tag ({tag:?})"))
}

/// Atomically reserve the next [`ClientId`].
#[cfg(feature = "std")]
#[inline]
pub(crate) fn reserve_client_id(next_client_id: &AtomicU32) -> ClientId {
    let mut cur = next_client_id.load(Ordering::Relaxed);
    loop {
        match next_client_id.compare_exchange_weak(
            cur,
            next_client_id_value(cur),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return ClientId(cur),
            Err(actual) => cur = actual,
        }
    }
}

/// Reserve the next [`ClientId`].
#[cfg(not(feature = "std"))]
#[inline]
pub(crate) fn reserve_client_id(next_client_id: &mut u32) -> ClientId {
    let id = *next_client_id;
    *next_client_id = next_client_id_value(id);
    ClientId(id)
}

#[inline]
fn next_client_id_value(cur: u32) -> u32 {
    cur.checked_add(1).expect("More than u32::MAX clients!")
}

/// Compact hot polling entry kept in parallel with `llmp_clients` so idle scans avoid striding
/// across full [`LlmpReceiver`] structs.
#[derive(Debug, Copy, Clone)]
struct ClientPollSlot {
    cur_msg_id: *const AtomicMsgId,
    last_msg_id: MsgIdInt,
}

#[cfg(any(target_pointer_width = "32", target_pointer_width = "64"))]
const _: () =
    assert!(size_of::<ClientPollSlot>() == size_of::<*const AtomicMsgId>() + size_of::<MsgIdInt>());

impl ClientPollSlot {
    #[inline]
    fn from_receiver<SHM, SP>(rx: &LlmpReceiver<SHM, SP>) -> Self {
        Self {
            cur_msg_id: rx.current_msg_id_ptr,
            last_msg_id: rx.last_msg_id.0,
        }
    }
}

/// RAII guard refreshing a client's [`ClientPollSlot`] whenever the per-client burst block exits
/// (normal return, `Err`, `break` before invoking the internal-tag handler, or panic
/// unwind), so `cur_msg_id` can never dangle after an EOP unmaps the previous page.
struct PollSlotGuard<'a, SHM, SP> {
    client: &'a mut LlmpReceiver<SHM, SP>,
    slot: &'a mut ClientPollSlot,
}

impl<SHM, SP> Drop for PollSlotGuard<'_, SHM, SP> {
    #[inline]
    fn drop(&mut self) {
        *self.slot = ClientPollSlot::from_receiver(self.client);
    }
}

/// Ensures deferred broadcast writes in `broker_once_active` are published on normal exit, `Err`,
/// and panic unwind.
struct FlushOnDrop<'a, HT, SHM, SP>(&'a mut LlmpBroker<HT, SHM, SP>);

impl<HT, SHM, SP> Drop for FlushOnDrop<'_, HT, SHM, SP> {
    #[inline]
    fn drop(&mut self) {
        self.0.inner.llmp_out.flush();
    }
}

/// Clears a reusable `Vec` on scope exit (normal return, `Err`, or panic unwind) and caps its
/// retained outer capacity at `NEW_MSGS_BUF_MAX_RETAINED`.
struct ClearOnDrop<'a, T>(&'a mut Vec<T>);

impl<'a, T> ClearOnDrop<'a, T> {
    #[inline]
    fn new(buf: &'a mut Vec<T>) -> Self {
        debug_assert!(buf.is_empty());
        Self(buf)
    }
}

#[cold]
#[inline(never)]
fn shrink_new_msgs_buf<T>(buf: &mut Vec<T>) {
    buf.shrink_to(NEW_MSGS_BUF_MAX_RETAINED);
}

impl<T> Drop for ClearOnDrop<'_, T> {
    #[inline]
    fn drop(&mut self) {
        if !self.0.is_empty() {
            self.0.clear();
        }
        if self.0.capacity() > NEW_MSGS_BUF_MAX_RETAINED {
            shrink_new_msgs_buf(self.0);
        }
    }
}

#[cold]
#[inline(never)]
fn flush_hook_emitted_msgs<SHM, SP>(
    llmp_out: &mut LlmpSender<SHM, SP>,
    new_msgs_buf: &mut Vec<HookMsg>,
    publish: PublishMode,
) -> Result<(), Error>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    // `Drain::drop` clears any remaining queued messages if `forward_buf_inner` returns `Err`.
    for msg in new_msgs_buf.drain(..) {
        llmp_out.forward_buf_inner(
            msg.sender,
            msg.broker,
            msg.tag,
            msg.flags,
            &msg.payload,
            publish,
        )?;
    }
    Ok(())
}

/// Scan `slots` starting at `start` to find the first client whose `current_msg_id > last_msg_id`
/// using a `Relaxed` load (matching `LlmpReceiver`'s fast-path check; `recv_checked` performs the
/// `Acquire` synchronization before reading message contents).
///
/// # Safety
/// Every slot's `cur_msg_id` must point to a live, valid [`AtomicMsgId`] on the page currently
/// owned by the corresponding receiver in `llmp_clients`.
#[inline]
unsafe fn find_first_active_slot(slots: &[ClientPollSlot], start: usize) -> Option<usize> {
    slots
        .get(start..)?
        .iter()
        .position(|s| {
            // # Safety
            // The caller guarantees every slot's `cur_msg_id` points to a live `AtomicMsgId`.
            unsafe { (*s.cur_msg_id).load(Ordering::Relaxed) > s.last_msg_id }
        })
        .map(|off| start + off)
}

/// Hot idle-poll fields packed into the start of [`LlmpBrokerInner`] so idle
/// [`LlmpBroker::broker_once`] scans stay within the first 64-byte cache line.
#[derive(Debug)]
#[repr(C)]
struct BrokerHotPoll {
    /// Compact hot-poll metadata kept strictly parallel to `llmp_clients`.
    poll_slots: Vec<ClientPollSlot>,
    /// Clients that should be removed soon.
    clients_to_remove: Vec<ClientId>,
    /// Cached flag so idle `broker_once` skips touching `llmp_out` for non-unlink retention.
    #[cfg(feature = "std")]
    has_unlink_retention: bool,
}

/// The inner state of [`LlmpBroker`]
#[derive(Debug)]
#[repr(C)]
pub struct LlmpBrokerInner<SHM, SP> {
    /// Hot idle-poll state pinned at offset 0 for single-cache-line idle polls.
    hot: BrokerHotPoll,
    /// Broadcast map from broker to all clients
    pub(crate) llmp_out: LlmpSender<SHM, SP>,
    /// Registered client receivers, kept strictly sorted (not gapless) by [`ClientId`] and
    /// strictly parallel to `hot.poll_slots`. Always increment `num_clients_seen` when inserting.
    llmp_clients: Vec<LlmpReceiver<SHM, SP>>,
    /// The own listeners we spawned via `launch_listener` or `crate_attach_to_tcp`.
    /// Listeners will be ignored for `exit_cleanly_after` and they are never considered to have timed out.
    pub(crate) listeners: Vec<ClientId>,
    /// The total amount of clients we had, historically, including those that disconnected, and our listeners.
    pub(crate) num_clients_seen: usize,
    /// The amount of total clients that should have connected and (and disconnected)
    /// after which the broker loop should quit gracefully.
    pub exit_cleanly_after: Option<NonZeroUsize>,
    /// Monotonic counter used to atomically reserve unique [`ClientId`]s across the broker and background listener threads.
    #[cfg(feature = "std")]
    next_client_id: Arc<AtomicU32>,
    /// Coordinates clean shutdown of spawned listener and B2B proxy threads on [`Drop`].
    #[cfg(feature = "std")]
    pub(crate) listener_tracker: Arc<ListenerTracker>,
    /// Local loopback addresses poked on [`Drop`] to unblock `TcpListener::accept`.
    #[cfg(feature = "std")]
    listener_wake_addrs: Vec<SocketAddr>,
    /// Internally spawned listener thread handles joined on [`Drop`].
    #[cfg(feature = "std")]
    pub(crate) listener_threads: Vec<thread::JoinHandle<()>>,
    /// PID that created this broker, so forked children skip shutting down the parent's threads.
    #[cfg(feature = "std")]
    owner_pid: u32,
    /// Monotonic counter used to assign unique [`ClientId`]s in `no_std` builds.
    #[cfg(not(feature = "std"))]
    next_client_id: u32,
    /// The `ShMemProvider` to use
    pub(crate) shmem_provider: SP,
}

const _: () = assert!(offset_of!(LlmpBrokerInner<(), ()>, hot) == 0);
#[cfg(any(target_pointer_width = "32", target_pointer_width = "64"))]
const _: () = assert!(size_of::<BrokerHotPoll>() <= crate::page::MIN_CACHE_LINE_SIZE);
#[cfg(all(
    feature = "std",
    any(target_pointer_width = "32", target_pointer_width = "64")
))]
const _: () = assert!(
    offset_of!(LlmpBrokerInner<(), ()>, hot) + offset_of!(BrokerHotPoll, has_unlink_retention)
        < crate::page::MIN_CACHE_LINE_SIZE
);

impl<SHM, SP> Drop for LlmpBrokerInner<SHM, SP> {
    fn drop(&mut self) {
        #[cfg(feature = "std")]
        {
            const LLMP_LISTENER_WAKE_TIMEOUT: Duration = Duration::from_millis(50);
            const LLMP_LISTENER_SHUTDOWN_WAIT: Duration = Duration::from_secs(2);

            // A forked child does not inherit the parent's background threads; avoid poking or
            // shutting down the parent's sockets or stalling on the inherited active count.
            if std::process::id() != self.owner_pid {
                return;
            }
            let wake_addrs = core::mem::take(&mut self.listener_wake_addrs);
            let outcome = self.listener_tracker.shutdown_and_wait(
                &wake_addrs,
                LLMP_LISTENER_WAKE_TIMEOUT,
                LLMP_LISTENER_SHUTDOWN_WAIT,
            );
            let handles = core::mem::take(&mut self.listener_threads);
            match outcome {
                ShutdownOutcome::AllStopped => {
                    for handle in handles {
                        if let Err(err) = handle.join() {
                            log::warn!("LLMP listener thread panicked during shutdown: {err:?}");
                        }
                    }
                }
                ShutdownOutcome::TimedOut => {
                    log::warn!(
                        "LLMP background thread did not exit within {LLMP_LISTENER_SHUTDOWN_WAIT:?}; detaching"
                    );
                }
            }
        }
    }
}

/// The broker (node 0)
#[derive(Debug)]
pub struct LlmpBroker<HT, SHM, SP> {
    /// The broker
    pub(crate) inner: LlmpBrokerInner<SHM, SP>,
    /// Llmp hooks
    hooks: HT,
    /// Reusable buffer for messages emitted by hooks
    new_msgs_buf: Vec<HookMsg>,
}

/// The trait for brokers.
pub trait Broker {
    /// Getter to `is_shutting_down`
    fn is_shutting_down(&self) -> bool;

    /// The hooks run for `on_timeout`
    fn on_timeout(&mut self) -> Result<(), Error>;

    /// The main thing the `broker` does
    fn broker_once(&mut self) -> Result<bool, Error>;

    /// Getter to `exit_after`
    fn exit_after(&self) -> Option<NonZeroUsize>;

    /// Setter for `exit_after`
    fn set_exit_after(&mut self, n_clients: NonZeroUsize);

    /// Getter to `has_clients`
    fn has_clients(&self) -> bool;

    /// Send the buffer out
    fn send_buf(&mut self, tag: Tag, buf: &[u8]) -> Result<(), Error>;

    /// Getter to `num_clients_seen`
    fn num_clients_seen(&self) -> usize;

    /// Getter to `nb_listeners`
    fn nb_listeners(&self) -> usize;

    /// Tell all clients to exit, after the broker handled its last message.
    fn shut_down(&mut self) {
        self.send_buf(LLMP_TAG_EXITING, &[])
            .expect("Error when shutting down broker: Could not send LLMP_TAG_EXITING msg.");
    }
}

/// The number of clients that connected so far, without the listeners.
fn num_attached<B: Broker + ?Sized>(broker: &B) -> usize {
    broker
        .num_clients_seen()
        .saturating_sub(broker.nb_listeners())
}

/// If all clients the broker was waiting for connected, and none is left.
fn should_exit<B: Broker + ?Sized>(broker: &B) -> bool {
    !broker.has_clients()
        && broker
            .exit_after()
            .is_some_and(|count| num_attached(broker) >= count.get())
}

impl<HT, SHM, SP> Broker for LlmpBroker<HT, SHM, SP>
where
    HT: LlmpHookTuple,
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    fn is_shutting_down(&self) -> bool {
        self.inner.is_shutting_down()
    }

    fn on_timeout(&mut self) -> Result<(), Error> {
        self.hooks.on_timeout_all()
    }

    fn broker_once(&mut self) -> Result<bool, Error> {
        self.broker_once()
    }

    fn exit_after(&self) -> Option<NonZeroUsize> {
        self.inner.exit_cleanly_after
    }
    fn set_exit_after(&mut self, n_clients: NonZeroUsize) {
        self.inner.set_exit_cleanly_after(n_clients);
    }

    fn has_clients(&self) -> bool {
        self.inner.has_clients()
    }

    fn send_buf(&mut self, tag: Tag, buf: &[u8]) -> Result<(), Error> {
        self.inner.llmp_out.send_buf(tag, buf)
    }

    fn num_clients_seen(&self) -> usize {
        self.inner.num_clients_seen
    }

    fn nb_listeners(&self) -> usize {
        self.inner.listeners.len()
    }

    fn shut_down(&mut self) {
        self.inner
            .llmp_out
            .send_buf(LLMP_TAG_EXITING, &[])
            .expect("Error when shutting down broker: Could not send LLMP_TAG_EXITING msg.");
        // Clients that got a signal exit without removing their pages, so dropping the broker does.
        for client in &mut self.inner.llmp_clients {
            client.current_recv_shmem.shmem.take_ownership();
        }
    }
}

/// A set of brokers.
/// Limitation: the hooks must be the same.
#[cfg(feature = "std")]
#[derive(Default)]
pub struct Brokers {
    /// Registered brokers paired with whether each broker is primary (`true`) or auxiliary (`false`).
    llmp_brokers: Vec<(Box<dyn Broker>, bool)>,
}

#[cfg(feature = "std")]
impl Debug for Brokers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        Debug::fmt("Brokers", f)?;
        Ok(())
    }
}

/// A signal handler for the [`LlmpBroker`].
/// On unix, it handles signals
/// On Windows - control signals (e.g., CTRL+C)
#[cfg(any(unix, all(windows, feature = "std")))]
#[derive(Debug, Copy, Clone, Default)]
pub struct LlmpShutdownSignalHandler;

#[cfg(all(unix, feature = "alloc"))]
impl SignalHandler for LlmpShutdownSignalHandler {
    unsafe fn handle(
        &mut self,
        _signal: Signal,
        _info: &mut siginfo_t,
        _context: Option<&mut ucontext_t>,
    ) {
        LLMP_SHUTTING_DOWN.store(true, Ordering::Relaxed);
    }

    fn signals(&self) -> Vec<Signal> {
        vec![Signal::SigTerm, Signal::SigInterrupt, Signal::SigQuit]
    }
}

#[cfg(all(windows, feature = "std"))]
impl CtrlHandler for LlmpShutdownSignalHandler {
    fn handle(&mut self, ctrl_type: u32) -> bool {
        log::info!("LLMP: Received shutdown signal, ctrl_type {ctrl_type:?}");
        LLMP_SHUTTING_DOWN.store(true, Ordering::Relaxed);
        true
    }
}

#[cfg(feature = "std")]
impl<SHM, SP> LlmpBrokerInner<SHM, SP> {
    /// Local addresses of TCP listeners launched on this broker (with wildcard bind addresses normalized to loopback).
    ///
    /// Useful when binding an ephemeral port (`0`) to discover the OS-assigned port.
    #[must_use = "returns the broker's bound listener addresses"]
    pub fn listener_addrs(&self) -> &[SocketAddr] {
        &self.listener_wake_addrs
    }
}

#[cfg(feature = "std")]
impl<HT, SHM, SP> LlmpBroker<HT, SHM, SP> {
    /// Local addresses of TCP listeners launched on this broker (with wildcard bind addresses normalized to loopback).
    ///
    /// Useful when binding an ephemeral port (`0`) to discover the OS-assigned port.
    #[must_use = "returns the broker's bound listener addresses"]
    pub fn listener_addrs(&self) -> &[SocketAddr] {
        self.inner.listener_addrs()
    }
}

impl<SHM, SP> LlmpBroker<(), SHM, SP> {
    /// Add hooks to a hookless [`LlmpBroker`].
    /// We do not support replacing hooks for now.
    pub fn add_hooks<HT>(self, hooks: HT) -> LlmpBroker<HT, SHM, SP>
    where
        HT: LlmpHookTuple,
    {
        LlmpBroker {
            inner: self.inner,
            hooks,
            new_msgs_buf: self.new_msgs_buf,
        }
    }
}

#[cfg(any(all(unix, feature = "alloc", not(miri)), all(windows, feature = "std")))]
fn setup_shutdown_handlers() {
    // # Safety
    // `LlmpShutdownSignalHandler` is a ZST, so a dangling aligned non-null pointer is valid for
    // zero-sized handler references registered with the OS signal/control handlers.
    let handler_ptr = ptr::NonNull::<LlmpShutdownSignalHandler>::dangling().as_ptr();
    #[cfg(all(unix, not(miri)))]
    if let Err(e) = unsafe { setup_signal_handler(handler_ptr) } {
        // We can live without a proper ctrl+c signal handler - Ignore.
        log::info!("Failed to setup signal handlers: {e}");
    } else {
        log::info!("Successfully setup signal handlers");
    }

    #[cfg(all(windows, feature = "std"))]
    if let Err(e) = unsafe { setup_ctrl_handler(handler_ptr) } {
        // We can live without a proper ctrl+c signal handler - Ignore.
        log::info!("Failed to setup control handlers: {e}");
    } else {
        log::info!(
            "{}: Broker successfully setup control handlers",
            std::process::id()
        );
    }
}

#[cfg(feature = "std")]
impl Brokers {
    /// The constructor
    #[must_use]
    pub fn new() -> Self {
        Self {
            llmp_brokers: Vec::new(),
        }
    }

    /// Add a primary broker.
    pub fn add(&mut self, broker: Box<dyn Broker>) {
        self.llmp_brokers.push((broker, true));
    }

    /// Add an auxiliary broker that stops once all primary brokers have exited.
    pub fn add_auxiliary(&mut self, broker: Box<dyn Broker>) {
        self.llmp_brokers.push((broker, false));
    }

    /// Loops until the last client quits the last broker,
    /// forwarding and handling all incoming messages from clients for each broker.
    /// Will call `on_timeout` roughly after `timeout`
    /// Panics on error.
    /// 5 millis of sleep can't hurt to keep busywait not at 100%
    #[cfg(feature = "std")]
    pub fn loop_with_timeouts(&mut self, timeout: Duration, sleep_time: Option<Duration>) {
        self.loop_with_timeouts_until(timeout, sleep_time, |_| false);
    }

    /// Like [`Self::loop_with_timeouts`], but also stops once `should_stop` returns `true`.
    ///
    /// It is called when there are no new messages, with the number of clients that connected so
    /// far to a
    /// primary broker. Messages that were sent before it returned `true` are still handled.
    #[cfg(feature = "std")]
    pub fn loop_with_timeouts_until(
        &mut self,
        timeout: Duration,
        sleep_time: Option<Duration>,
        mut should_stop: impl FnMut(usize) -> bool,
    ) {
        #[cfg(any(all(unix, not(miri)), windows))]
        setup_shutdown_handlers();

        let has_primary = self.llmp_brokers.iter().any(|(_, primary)| *primary);
        let mut last_activity = Instant::now();
        let mut stopping = false;

        loop {
            let mut did_work = false;
            let timed_out = last_activity.elapsed() >= timeout;
            if timed_out {
                last_activity = Instant::now();
            }
            self.llmp_brokers.retain_mut(|(broker, _)| {
                if broker.is_shutting_down() {
                    broker.shut_down();
                    return false;
                }

                if timed_out {
                    broker
                        .on_timeout()
                        .expect("An error occurred in broker timeout. Exiting.");
                }

                if broker
                    .broker_once()
                    .expect("An error occurred when brokering. Exiting.")
                {
                    did_work = true;
                    last_activity = Instant::now();
                }

                if should_exit(broker.as_ref()) {
                    broker.shut_down();
                    return false;
                }
                true
            });

            if self.llmp_brokers.is_empty()
                || (has_primary && !self.llmp_brokers.iter().any(|(_, primary)| *primary))
            {
                break;
            }

            if did_work {
                continue;
            }
            if stopping {
                break;
            }
            let primaries = self.llmp_brokers.iter().filter(|(_, primary)| *primary);
            let attached = primaries
                .map(|(broker, _)| num_attached(broker.as_ref()))
                .max();
            stopping = should_stop(attached.unwrap_or(0));
            if !stopping && let Some(time) = sleep_time {
                thread::sleep(time);
            }
        }
        for (broker, _) in &mut self.llmp_brokers {
            broker.shut_down();
        }
    }
}

impl<HT, SHM, SP> LlmpBroker<HT, SHM, SP>
where
    HT: LlmpHookTuple,
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    /// Create and initialize a new [`LlmpBroker`], associated with some hooks.
    pub fn new(shmem_provider: SP, hooks: HT) -> Result<Self, Error> {
        Self::with_page_retention(shmem_provider, hooks, PageRetention::KeepForever)
    }

    /// Create and initialize a new [`LlmpBroker`] with an explicit [`PageRetention`] policy.
    pub fn with_page_retention(
        shmem_provider: SP,
        hooks: HT,
        retention: PageRetention,
    ) -> Result<Self, Error> {
        Self::with_initial_map_size(shmem_provider, hooks, retention, LLMP_CFG_INITIAL_MAP_SIZE)
    }

    /// Create and initialize a new [`LlmpBroker`] with an explicit initial broadcast map size.
    pub(crate) fn with_initial_map_size(
        shmem_provider: SP,
        hooks: HT,
        retention: PageRetention,
        initial_map_size: usize,
    ) -> Result<Self, Error> {
        Ok(LlmpBroker {
            inner: LlmpBrokerInner::with_initial_map_size(
                shmem_provider,
                retention,
                initial_map_size,
            )?,
            hooks,
            new_msgs_buf: Vec::new(),
        })
    }

    /// Create a new [`LlmpBroker`] attaching to a TCP port
    #[cfg(feature = "std")]
    pub fn create_attach_to_tcp(shmem_provider: SP, hooks: HT, port: u16) -> Result<Self, Error> {
        log::info!("LlmpBroker: creating on port {port}");
        let inner = LlmpBrokerInner::create_attach_to_tcp(shmem_provider, port)?;
        log::info!("LlmpBroker: created inner on port {port}");
        Ok(LlmpBroker {
            inner,
            hooks,
            new_msgs_buf: Vec::new(),
        })
    }

    /// Create a new [`LlmpBroker`] attaching to a TCP port with an explicit [`PageRetention`] policy.
    #[cfg(feature = "std")]
    pub fn with_page_retention_attach_to_tcp(
        shmem_provider: SP,
        hooks: HT,
        port: u16,
        retention: PageRetention,
    ) -> Result<Self, Error> {
        Ok(LlmpBroker {
            inner: LlmpBrokerInner::with_page_retention_attach_to_tcp(
                shmem_provider,
                port,
                retention,
            )?,
            hooks,
            new_msgs_buf: Vec::new(),
        })
    }

    /// Create a new [`LlmpBroker`] attached to an OS-assigned ephemeral TCP port, returning the
    /// broker and the assigned port.
    #[cfg(feature = "std")]
    pub fn create_attach_to_ephemeral_tcp(
        shmem_provider: SP,
        hooks: HT,
    ) -> Result<(Self, u16), Error> {
        Self::with_page_retention_attach_to_ephemeral_tcp(
            shmem_provider,
            hooks,
            PageRetention::KeepForever,
        )
    }

    /// Create a new [`LlmpBroker`] attached to an OS-assigned ephemeral TCP port with an explicit
    /// [`PageRetention`] policy, returning the broker and the assigned port.
    #[cfg(feature = "std")]
    pub fn with_page_retention_attach_to_ephemeral_tcp(
        shmem_provider: SP,
        hooks: HT,
        retention: PageRetention,
    ) -> Result<(Self, u16), Error> {
        retention.validate_for_tcp_broker()?;
        let mut broker = Self::with_page_retention(shmem_provider, hooks, retention)?;
        let (port, listener_thread) = broker.inner_mut().launch_ephemeral_tcp_listener()?;
        broker.inner_mut().listener_threads.push(listener_thread);
        Ok((broker, port))
    }

    /// Get the inner state of the broker
    pub fn inner(&self) -> &LlmpBrokerInner<SHM, SP> {
        &self.inner
    }

    /// Get the inner mutable state of the broker
    pub fn inner_mut(&mut self) -> &mut LlmpBrokerInner<SHM, SP> {
        &mut self.inner
    }

    /// Returns the number of queued messages remaining in `new_msgs_buf` for cleanup tests.
    #[cfg(all(test, unix, feature = "std", not(target_os = "haiku")))]
    pub(crate) fn new_msgs_buf_len_for_test(&self) -> usize {
        self.new_msgs_buf.len()
    }

    /// Returns the outer capacity of `new_msgs_buf` for retention-cap tests.
    #[cfg(all(test, unix, feature = "std", not(target_os = "haiku")))]
    pub(crate) fn new_msgs_buf_capacity_for_test(&self) -> usize {
        self.new_msgs_buf.capacity()
    }

    /// Loops unitl the last client quit,
    /// forwarding and handling all incoming messages from clients.
    /// 5 millis of sleep can't hurt to keep busywait not at 100%
    /// On std, if you need to run code even if no update got sent, use `Self::loop_with_timeout` (needs the `std` feature).
    pub fn loop_forever(&mut self, sleep_time: Option<Duration>) {
        #[cfg(any(all(unix, feature = "alloc", not(miri)), all(windows, feature = "std")))]
        setup_shutdown_handlers();

        while !self.inner.is_shutting_down() {
            let did_work = self
                .broker_once()
                .expect("An error occurred when brokering. Exiting.");

            if should_exit(self) {
                break;
            }

            #[cfg(feature = "std")]
            if !did_work && let Some(time) = sleep_time {
                thread::sleep(time);
            }

            #[cfg(not(feature = "std"))]
            {
                let _ = did_work;
                if let Some(time) = sleep_time {
                    panic!("Cannot sleep on no_std platform (requested {time:?})");
                }
            }
        }
        self.shut_down();
    }

    /// Loops until the last client quits,
    /// forwarding and handling all incoming messages from clients.
    /// Will call `on_timeout` roughly after `timeout`
    /// Panics on error.
    /// 5 millis of sleep can't hurt to keep busywait not at 100%
    #[cfg(feature = "std")]
    pub fn loop_with_timeouts(&mut self, timeout: Duration, sleep_time: Option<Duration>) {
        self.loop_with_timeouts_until(timeout, sleep_time, |_| false);
    }

    /// Like [`Self::loop_with_timeouts`], but also stops once `should_stop` returns `true`.
    ///
    /// It is called when there are no new messages, with the number of clients that connected so
    /// far. Messages that were sent before it returned `true` are still handled.
    #[cfg(feature = "std")]
    pub fn loop_with_timeouts_until(
        &mut self,
        timeout: Duration,
        sleep_time: Option<Duration>,
        mut should_stop: impl FnMut(usize) -> bool,
    ) {
        #[cfg(any(all(unix, not(miri)), windows))]
        setup_shutdown_handlers();

        let mut last_activity = Instant::now();
        let mut stopping = false;

        while !self.inner.is_shutting_down() {
            if last_activity.elapsed() >= timeout {
                self.hooks
                    .on_timeout_all()
                    .expect("An error occurred in broker timeout. Exiting.");
                last_activity = Instant::now();
            }

            let did_work = self
                .broker_once()
                .expect("An error occurred when brokering. Exiting.");
            if did_work {
                last_activity = Instant::now();
            }

            if should_exit(self) || (stopping && !did_work) {
                break;
            }
            if did_work {
                continue;
            }
            stopping = should_stop(num_attached(self));
            if !stopping && let Some(time) = sleep_time {
                thread::sleep(time);
            }
        }
        self.shut_down();
    }

    #[inline]
    fn finish_broker_turn(&mut self) {
        if !self.inner.hot.clients_to_remove.is_empty() {
            self.remove_queued_clients();
        }
        #[cfg(feature = "std")]
        if self.inner.hot.has_unlink_retention {
            let evicted = self.inner.llmp_out.prune_expired_pages();
            if evicted > 0 {
                log::debug!("LLMP broker unlinked {evicted} expired broadcast page(s)");
            }
        }
    }

    /// The broker walks all pages and looks for changes, then broadcasts them on
    /// its own shared page, once.
    ///
    /// Idle clients are skipped via a compact poll-slot scan without touching full
    /// [`LlmpReceiver`] structs. Hooks borrow payloads directly from the client's page, and
    /// forwards share a batched `Ordering::Release` publish on the broadcast page (flushed on page
    /// rollover, on return, on error, and on unwind).
    ///
    /// For fairness, each client is capped at 256 messages per call; call `broker_once` again
    /// while it returns `Ok(true)` to drain deeper backlogs.
    #[inline]
    pub fn broker_once(&mut self) -> Result<bool, Error> {
        debug_assert_eq!(
            self.inner.llmp_clients.len(),
            self.inner.hot.poll_slots.len()
        );
        // # Safety
        // `poll_slots` is kept strictly in sync with `llmp_clients` on insert, remove, and via
        // `PollSlotGuard` on every exit of the `recv_checked` burst block.
        if let Some(first_active) = unsafe { find_first_active_slot(&self.inner.hot.poll_slots, 0) }
        {
            return self.broker_once_active(first_active);
        }
        self.finish_broker_turn();
        Ok(false)
    }

    #[inline(never)]
    fn broker_once_active(&mut self, first_active: usize) -> Result<bool, Error> {
        let mut new_messages = false;
        let guard = FlushOnDrop(self);
        let mut i = first_active;
        loop {
            let client_id = guard.0.inner.llmp_clients[i].id;
            // # Safety
            // `i < llmp_clients.len()` and `llmp_clients[i].id == client_id`; `PollSlotGuard`
            // inside `handle_client_msgs` refreshes `poll_slots` on every exit path.
            let res = unsafe { guard.0.handle_client_msgs(i, client_id, &mut new_messages) };
            let next_i = if guard
                .0
                .inner
                .llmp_clients
                .get(i)
                .is_some_and(|c| c.id == client_id)
            {
                i + 1
            } else {
                // Re-sync if a control message inserted or removed a client before `i`.
                guard
                    .0
                    .inner
                    .llmp_clients
                    .partition_point(|c| c.id <= client_id)
            };
            match res {
                Ok(()) => {}
                Err(Error::ShuttingDown) => {
                    guard.0.inner.hot.clients_to_remove.push(client_id);
                }
                Err(err) => return Err(err),
            }
            i = next_i;

            debug_assert_eq!(
                guard.0.inner.llmp_clients.len(),
                guard.0.inner.hot.poll_slots.len()
            );
            // # Safety
            // `PollSlotGuard` already refreshed the active slot before `handle_client_msgs`
            // returned, and client insertion maintains the same invariant.
            let Some(next_active) =
                (unsafe { find_first_active_slot(&guard.0.inner.hot.poll_slots, i) })
            else {
                break;
            };
            i = next_active;
        }

        // Flush any batched forwards with a single Release barrier before removing clients or
        // pruning expired broadcast pages.
        drop(guard);
        self.finish_broker_turn();
        Ok(new_messages)
    }

    #[cold]
    #[inline(never)]
    fn remove_queued_clients(&mut self) {
        self.inner.hot.clients_to_remove.sort_unstable();
        self.inner.hot.clients_to_remove.dedup();
        log::trace!("Removing {:#?}", self.inner.hot.clients_to_remove);
        for idx in (0..self.inner.llmp_clients.len()).rev() {
            let client_id = self.inner.llmp_clients[idx].id;
            if self
                .inner
                .hot
                .clients_to_remove
                .binary_search(&client_id)
                .is_ok()
            {
                log::info!("Client {client_id:#?} wants to exit. Removing.");
                self.inner.llmp_clients.remove(idx);
                self.inner.hot.poll_slots.remove(idx);
            }
        }
        self.inner.hot.clients_to_remove.clear();
    }

    /// Handle internal LLMP broker control messages.
    #[cold]
    #[inline(never)]
    unsafe fn handle_internal_tag(
        &mut self,
        client_id: ClientId,
        msg: *mut LlmpMsg,
        ctrl: BrokerControlTag,
        checked_len: usize,
    ) -> Result<(), Error> {
        unsafe {
            match ctrl {
                BrokerControlTag::SlowReceiverPanic => Err(Error::unknown(format!(
                    "The broker was too slow to handle messages of client {client_id:?} in time, so it quit. Either the client sent messages too fast, or we (the broker) got stuck!"
                ))),
                BrokerControlTag::ClientExit => {
                    if checked_len < size_of::<LlmpClientExitInfo>() {
                        log::info!(
                            "Ignoring broken CLIENT_EXIT msg due to incorrect size. Expected {} but got {checked_len}",
                            size_of::<LlmpClientExitInfo>(),
                        );
                        #[cfg(not(feature = "std"))]
                        return Err(Error::unknown(format!(
                            "Broken CLIENT_EXIT msg with incorrect size received. Expected {} but got {checked_len}",
                            size_of::<LlmpClientExitInfo>(),
                        )));
                        #[cfg(feature = "std")]
                        return Ok(());
                    }
                    let exitinfo = llmp_msg_buf_mut_ptr(msg)
                        .cast::<LlmpClientExitInfo>()
                        .read_unaligned();
                    let exit_id = ClientId(exitinfo.client_id);
                    log::info!(
                        "Client exit message received!, we are removing clients whose client_group_id is {exit_id:#?}"
                    );
                    self.inner.hot.clients_to_remove.push(exit_id);
                    Ok(())
                }
                BrokerControlTag::NewShmClient => {
                    /* This client informs us about yet another new client
                    add it to the list! Also, no need to forward this msg. */
                    #[cfg(feature = "std")]
                    if !self.inner.listeners.contains(&client_id) {
                        log::info!("Ignoring CLIENT_ADDED msg from non-listener {client_id:?}");
                        return Ok(());
                    }
                    if checked_len < size_of::<LlmpNewClientInfo>() {
                        log::info!(
                            "Ignoring broken CLIENT_ADDED msg due to incorrect size. Expected {} but got {checked_len}",
                            size_of::<LlmpNewClientInfo>(),
                        );
                        #[cfg(not(feature = "std"))]
                        return Err(Error::unknown(format!(
                            "Broken CLIENT_ADDED msg with incorrect size received. Expected {} but got {checked_len}",
                            size_of::<LlmpNewClientInfo>(),
                        )));
                        #[cfg(feature = "std")]
                        return Ok(());
                    }
                    let info = llmp_msg_buf_mut_ptr(msg)
                        .cast::<LlmpNewClientInfo>()
                        .read_unaligned();
                    let reserved_id = ClientId(info.client_id);
                    let duplicate = self
                        .inner
                        .llmp_clients
                        .binary_search_by_key(&reserved_id, |c| c.id)
                        .is_ok();
                    #[cfg(feature = "std")]
                    let unreserved =
                        reserved_id.0 >= self.inner.next_client_id.load(Ordering::Relaxed);
                    #[cfg(not(feature = "std"))]
                    let unreserved = false;
                    if duplicate || unreserved {
                        log::info!(
                            "Ignoring invalid CLIENT_ADDED msg for {reserved_id:?} (duplicate={duplicate}, unreserved={unreserved})"
                        );
                        #[cfg(not(feature = "std"))]
                        return Err(Error::unknown(format!(
                            "Duplicate CLIENT_ADDED msg for {reserved_id:?}"
                        )));
                        #[cfg(feature = "std")]
                        return Ok(());
                    }
                    self.inner.map_and_register_client(&info)
                }
            }
        }
    }

    #[inline]
    fn resync_client_pos(&self, pos: usize, client_id: ClientId) -> Option<usize> {
        if self
            .inner
            .llmp_clients
            .get(pos)
            .is_some_and(|c| c.id == client_id)
        {
            Some(pos)
        } else {
            self.inner
                .llmp_clients
                .binary_search_by_key(&client_id, |c| c.id)
                .ok()
        }
    }

    /// Per-client drain loop (capped at [`MAX_MSGS_PER_CLIENT_TURN`]): hooks borrow payloads
    /// directly from the client's page, and forwards use batched deferred publish
    /// (`PublishMode::Deferred`).
    #[inline]
    unsafe fn handle_client_msgs(
        &mut self,
        mut pos: usize,
        client_id: ClientId,
        new_messages: &mut bool,
    ) -> Result<(), Error> {
        unsafe {
            let mut count = 0_usize;
            while count < MAX_MSGS_PER_CLIENT_TURN {
                let mut internal = None;
                let mut new_clients = Vec::new();

                {
                    // Hoist disjoint borrows outside the inner burst loop so `client` and
                    // `llmp_out` stay in registers with zero per-message Vec bounds checks.
                    // `slot_guard` refreshes `poll_slots[pos]` on normal exit, `Err`, `break`
                    // (before `handle_internal_tag`), and unwind.
                    let slot_guard = PollSlotGuard {
                        client: &mut self.inner.llmp_clients[pos],
                        slot: &mut self.inner.hot.poll_slots[pos],
                    };
                    let llmp_out = &mut self.inner.llmp_out;
                    let hooks = &mut self.hooks;
                    let new_msgs_buf = &mut self.new_msgs_buf;

                    while count < MAX_MSGS_PER_CLIENT_TURN {
                        let Some((msg, tag, checked_len)) = slot_guard.client.recv_checked()?
                        else {
                            return Ok(());
                        };
                        *new_messages = true;
                        count += 1;

                        if let Some(ctrl) = tag.as_broker_control() {
                            internal = Some((msg, ctrl, checked_len));
                            break;
                        }

                        let orig_sender = (*msg).sender;
                        let orig_broker = (*msg).broker;
                        let orig_flags = (*msg).flags;
                        let payload = slice::from_raw_parts(llmp_msg_buf_mut_ptr(msg), checked_len);

                        if HT::HAS_HOOKS {
                            let mut local_tag = tag;
                            let mut local_flags = orig_flags;
                            let new_msgs = ClearOnDrop::new(new_msgs_buf);
                            let mut ctx = LlmpHookContext {
                                sender: orig_sender,
                                broker: orig_broker,
                                new_msgs: &mut *new_msgs.0,
                                new_clients: &mut new_clients,
                                exit_cleanly_after: &mut self.inner.exit_cleanly_after,
                                #[cfg(feature = "std")]
                                next_client_id: &self.inner.next_client_id,
                                #[cfg(not(feature = "std"))]
                                next_client_id: &mut self.inner.next_client_id,
                            };
                            let hook_result = hooks.on_new_message_all(
                                &mut ctx,
                                client_id,
                                &mut local_tag,
                                &mut local_flags,
                                payload,
                            )?;
                            if let LlmpMsgHookResult::ForwardToClients = hook_result {
                                if local_tag != tag && local_tag.is_reserved_internal() {
                                    return Err(err_reserved_hook_tag(local_tag));
                                }
                                llmp_out.forward_buf_inner(
                                    orig_sender,
                                    orig_broker,
                                    local_tag,
                                    local_flags,
                                    payload,
                                    PublishMode::Deferred,
                                )?;
                            }
                            if !new_msgs.0.is_empty() {
                                flush_hook_emitted_msgs(
                                    llmp_out,
                                    new_msgs.0,
                                    PublishMode::Deferred,
                                )?;
                            }
                            if !new_clients.is_empty() {
                                // `client` borrows `llmp_clients`, so register them below.
                                break;
                            }
                        } else {
                            llmp_out.forward_buf_inner(
                                orig_sender,
                                orig_broker,
                                tag,
                                orig_flags,
                                payload,
                                PublishMode::Deferred,
                            )?;
                        }
                    }
                }

                if let Some((msg, ctrl, checked_len)) = internal {
                    self.handle_internal_tag(client_id, msg, ctrl, checked_len)?;
                } else if new_clients.is_empty() {
                    return Ok(());
                }
                for info in &new_clients {
                    self.inner.map_and_register_client(info)?;
                }
                if count < MAX_MSGS_PER_CLIENT_TURN {
                    let Some(new_pos) = self.resync_client_pos(pos, client_id) else {
                        return Ok(());
                    };
                    pos = new_pos;
                }
            }
            Ok(())
        }
    }
}

/// The broker forwards all messages to its own bus-like broadcast map.
/// It may intercept messages passing through.
impl<SHM, SP> LlmpBrokerInner<SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    /// Create and initialize a new [`LlmpBrokerInner`], associated with some hooks.
    pub fn new(shmem_provider: SP) -> Result<Self, Error> {
        Self::with_page_retention(shmem_provider, PageRetention::KeepForever)
    }

    /// Create and initialize a new [`LlmpBrokerInner`] with an explicit [`PageRetention`] policy.
    pub fn with_page_retention(
        shmem_provider: SP,
        retention: PageRetention,
    ) -> Result<Self, Error> {
        Self::with_initial_map_size(shmem_provider, retention, LLMP_CFG_INITIAL_MAP_SIZE)
    }

    /// Create and initialize a new [`LlmpBrokerInner`] with an explicit initial broadcast map size.
    pub(crate) fn with_initial_map_size(
        shmem_provider: SP,
        retention: PageRetention,
        initial_map_size: usize,
    ) -> Result<Self, Error> {
        let llmp_out = LlmpSender::with_initial_map_size(
            shmem_provider.clone(),
            ClientId(0),
            retention,
            initial_map_size,
        )?;
        #[cfg(feature = "std")]
        let has_unlink_retention = matches!(llmp_out.retention, RetentionState::UnlinkAfter(_));
        Ok(LlmpBrokerInner {
            hot: BrokerHotPoll {
                poll_slots: vec![],
                clients_to_remove: Vec::new(),
                #[cfg(feature = "std")]
                has_unlink_retention,
            },
            llmp_out,
            llmp_clients: vec![],
            listeners: vec![],
            exit_cleanly_after: None,
            num_clients_seen: 0,
            #[cfg(feature = "std")]
            next_client_id: Arc::new(AtomicU32::new(0)),
            #[cfg(not(feature = "std"))]
            next_client_id: 0,
            #[cfg(feature = "std")]
            owner_pid: std::process::id(),
            #[cfg(feature = "std")]
            listener_tracker: Arc::default(),
            #[cfg(feature = "std")]
            listener_wake_addrs: Vec::new(),
            #[cfg(feature = "std")]
            listener_threads: Vec::new(),
            shmem_provider,
        })
    }

    /// Description of the broadcast entry-point shared map for new receivers (the anchor page
    /// under `PageRetention::UnlinkAfter`, or the oldest retained data page otherwise).
    #[must_use]
    pub fn initial_shmem_description(&self) -> ShMemDescription {
        self.llmp_out.initial_shmem_description()
    }

    /// Unlink and drop sealed broadcast pages eligible for eviction under
    /// [`PageRetention::UnlinkAfter`], returning the number of evicted pages.
    #[cfg(feature = "std")]
    #[inline]
    pub fn prune_expired_pages(&mut self) -> usize {
        self.llmp_out.prune_expired_pages()
    }

    #[inline]
    fn reserve_next_client_id(&mut self) -> ClientId {
        #[cfg(feature = "std")]
        {
            reserve_client_id(&self.next_client_id)
        }
        #[cfg(not(feature = "std"))]
        {
            reserve_client_id(&mut self.next_client_id)
        }
    }

    /// Gets the [`ClientId`] the next client attaching to this broker will get if no concurrent
    /// listener thread reserves it first.
    /// Calling `peek_next_client_id` multiple times (without adding or reserving a client) will yield the same value.
    #[must_use]
    #[inline]
    pub fn peek_next_client_id(&self) -> ClientId {
        #[cfg(feature = "std")]
        let next = self.next_client_id.load(Ordering::Relaxed);
        #[cfg(not(feature = "std"))]
        let next = self.next_client_id;
        ClientId(next)
    }

    /// Set this broker to exit after at least `n_clients` clients attached and all client exited.
    /// Will ignore the own listener thread, if `create_attach_to_tcp`
    ///
    /// So, if the `n_client` value is `2`, the broker will not exit after client 1 connected and disconnected,
    /// but it will quit after client 2 connected and disconnected.
    pub fn set_exit_cleanly_after(&mut self, n_clients: NonZeroUsize) {
        self.exit_cleanly_after = Some(n_clients);
    }

    fn add_client_with_id(&mut self, client_receiver: LlmpReceiver<SHM, SP>) {
        let id = client_receiver.id;
        let pos = self.llmp_clients.partition_point(|c| c.id < id);
        debug_assert!(
            self.llmp_clients.get(pos).is_none_or(|c| c.id != id),
            "Duplicate ClientId {id:?} inserted into llmp_clients"
        );
        let slot = ClientPollSlot::from_receiver(&client_receiver);
        self.hot.poll_slots.insert(pos, slot);
        self.llmp_clients.insert(pos, client_receiver);
        self.num_clients_seen += 1;
        #[cfg(not(feature = "std"))]
        if let Some(after) = id.0.checked_add(1) {
            self.next_client_id = max(self.next_client_id, after);
        }
    }

    /// Add a client to this broker.
    /// Will set an appropriate [`ClientId`] before inserting the client into the internal vec.
    /// Will increase `num_clients_seen`.
    /// The backing values of `llmp_clients` [`ClientId`]s will always be sorted (but not gapless)
    /// returns the [`ClientId`] of the new client.
    pub fn add_client(&mut self, mut client_receiver: LlmpReceiver<SHM, SP>) -> ClientId {
        let id = self.reserve_next_client_id();
        client_receiver.id = id;
        self.add_client_with_id(client_receiver);
        id
    }

    fn register_client_with_id(
        &mut self,
        id: ClientId,
        mut client_page: LlmpSharedMap<SHM>,
        client_provider: SP,
    ) {
        // Tell the client it may unmap its initial allocated shmem page now.
        // Since we now have a handle to it, it won't be umapped too early (only after we also unmap it)
        client_page.mark_safe_to_unmap();

        self.add_client_with_id(LlmpReceiver::from_parts(
            id,
            client_provider,
            client_page,
            ReceiverMode::refcounted_joined(),
        ));
    }

    /// Map, validate, and register the page of a client that already has an id.
    ///
    /// Invalid maps are logged and ignored under `std`, and are an error otherwise.
    #[cold]
    #[cfg_attr(feature = "std", expect(clippy::unnecessary_wraps))]
    fn map_and_register_client(&mut self, info: &LlmpNewClientInfo) -> Result<(), Error> {
        let mut client_provider = self.shmem_provider.clone();
        let shmem_id = ShMemId::from_array(&info.map_info.shm_str);
        let page = client_provider
            .shmem_from_id_and_size(shmem_id, info.map_info.map_size)
            .and_then(|shmem| {
                LlmpSharedMap::try_existing_matching(shmem, ExpectedPage::Unanchored)
                    .map_err(|rejected| rejected.release_into(&mut client_provider))
            });
        match page {
            Ok(page) => {
                self.register_client_with_id(ClientId(info.client_id), page, client_provider);
            }
            Err(err) => {
                log::warn!(
                    "Ignoring new client {} with invalid map: {err:?}",
                    info.client_id
                );
                #[cfg(not(feature = "std"))]
                return Err(err);
            }
        }
        Ok(())
    }

    /// Registers a new client for the given sharedmap str and size.
    /// Returns the [`ClientId`] of the newly registered client.
    pub fn register_client(&mut self, client_page: LlmpSharedMap<SHM>) -> ClientId {
        let id = self.reserve_next_client_id();
        let client_provider = self.shmem_provider.clone();
        self.register_client_with_id(id, client_page, client_provider);
        id
    }

    /// Internal function, returns true when shuttdown is requested by a `SIGINT` signal
    #[inline]
    #[cfg(any(unix, all(windows, feature = "std")))]
    #[expect(clippy::unused_self)]
    fn is_shutting_down(&self) -> bool {
        LLMP_SHUTTING_DOWN.load(Ordering::Relaxed)
    }

    /// Always returns true on platforms, where no shutdown signal handlers are supported
    #[inline]
    #[cfg(not(any(unix, all(windows, feature = "std"))))]
    #[expect(clippy::unused_self)]
    fn is_shutting_down(&self) -> bool {
        false
    }

    /// Returns if any clients are currently connected.
    /// Ignores listener threads that belong to the broker,
    /// talking to other brokers via TCP, and accepting new clients over this port.
    #[inline]
    pub(crate) fn has_clients(&self) -> bool {
        self.llmp_clients.len() > self.listeners.len()
    }

    /// Read-only view of registered client receivers for tests.
    #[cfg(all(test, unix, feature = "std", not(target_os = "haiku")))]
    pub(crate) fn clients_for_test(&self) -> &[LlmpReceiver<SHM, SP>] {
        &self.llmp_clients
    }

    /// Returns the cached `cur_msg_id` pointer stored in `poll_slots[idx]` for invariant tests.
    #[cfg(all(test, unix, feature = "std", not(target_os = "haiku")))]
    pub(crate) fn poll_slot_ptr_for_test(&self, idx: usize) -> *const AtomicMsgId {
        self.hot.poll_slots[idx].cur_msg_id
    }

    /// Broadcasts the given buf to all clients
    pub fn send_buf(&mut self, tag: Tag, buf: &[u8]) -> Result<(), Error> {
        self.llmp_out.send_buf(tag, buf)
    }

    /// Sends a `buf` with the given `flags`.
    pub fn send_buf_with_flags(&mut self, tag: Tag, flags: Flags, buf: &[u8]) -> Result<(), Error> {
        self.llmp_out.send_buf_with_flags(tag, flags, buf)
    }
}
