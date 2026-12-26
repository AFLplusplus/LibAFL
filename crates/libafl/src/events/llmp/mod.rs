//! LLMP-backed event manager for scalable multi-processed fuzzing

#[cfg(feature = "llmp_compression")]
use alloc::vec::Vec;
use core::{fmt::Debug, marker::PhantomData, time::Duration};

use libafl_bolts::{
    ClientId,
    llmp::{LlmpClient, LlmpClientDescription, LlmpSender, Tag},
    shmem::{NopShMem, NopShMemProvider, ShMem, ShMemProvider},
};
#[cfg(feature = "llmp_compression")]
use libafl_bolts::{
    compress::GzipCompressor,
    llmp::{LLMP_FLAG_COMPRESSED, LLMP_FLAG_INITIALIZED},
};
use serde::{Serialize, de::DeserializeOwned};

use crate::{
    Error, HasMetadata,
    events::{
        AwaitRestartSafe, Event, EventConfig, EventFirer, EventManagerHooksTuple, EventRestarter,
        EventWithStats, ProgressReporter, SendExiting,
    },
    fuzzer::EvaluatorObservers,
    inputs::{Input, InputConverter, NopInput},
    monitors::NopMonitor,
    state::{
        HasCurrentStageId, HasCurrentTestcase, HasExecutions, HasImported, HasLastReportTime,
        HasSolutions, MaybeHasClientPerfMonitor, NopState, Stoppable,
    },
};

/// The llmp restarting manager
#[cfg(feature = "std")]
pub mod restarting;
#[cfg(feature = "std")]
pub use restarting::*;

/// Forward this to the client
pub(crate) const _LLMP_TAG_EVENT_TO_CLIENT: Tag = Tag(0x2C11E471);
/// Only handle this in the broker
pub(crate) const LLMP_TAG_EVENT_TO_BROKER: Tag = Tag(0x2B80438);
/// Handle in both
pub(crate) const LLMP_TAG_EVENT_TO_BOTH: Tag = Tag(0x2B0741);
pub(crate) const _LLMP_TAG_RESTART: Tag = Tag(0x8357A87);
pub(crate) const _LLMP_TAG_NO_RESTART: Tag = Tag(0x57A7EE71);

/// The minimum buffer size at which to compress LLMP IPC messages.
#[cfg(feature = "llmp_compression")]
pub const COMPRESS_THRESHOLD: usize = 1024;

/// Maximum capacity retained by the reusable compression scratch buffer after a send.
#[cfg(feature = "llmp_compression")]
const EVENT_BUFFER_MAX_RETAINED: usize = 16 * 1024 * 1024;

/// Prepare a reusable scratch buffer to hold at least `needed` initialized bytes without
/// overshooting `max_retained` via exponential doubling (or 2× over-allocating for oversized
/// requests).
#[cfg(feature = "llmp_compression")]
fn prepare_scratch_buffer(buf: &mut Vec<u8>, needed: usize, max_retained: usize) {
    // Matches `Vec<u8>`'s minimum non-zero amortized capacity so `resize` cannot overshoot a
    // tiny `max_retained`.
    const MIN_NON_ZERO_CAP: usize = 8;

    if needed > buf.capacity() {
        if needed > max_retained {
            buf.reserve_exact(needed - buf.len());
        } else if buf.capacity().saturating_mul(2).max(MIN_NON_ZERO_CAP) > max_retained {
            buf.reserve_exact(max_retained - buf.len());
        }
    }
    if buf.len() < needed {
        buf.resize(needed, 0);
    }
}

/// Release a reusable scratch buffer if its allocated capacity exceeds `max_retained`.
#[cfg(feature = "llmp_compression")]
#[inline]
fn release_oversized_scratch_buffer(buf: &mut Vec<u8>, max_retained: usize) {
    if buf.capacity() > max_retained {
        *buf = Vec::new();
    }
}

/// RAII guard ensuring an oversized scratch buffer is released on normal return, `Err`, and unwind.
#[cfg(feature = "llmp_compression")]
struct ReleaseOversizedOnDrop<'a>(&'a mut Vec<u8>);

#[cfg(feature = "llmp_compression")]
impl Drop for ReleaseOversizedOnDrop<'_> {
    #[inline]
    fn drop(&mut self) {
        release_oversized_scratch_buffer(self.0, EVENT_BUFFER_MAX_RETAINED);
    }
}

/// Serialize and send an [`EventWithStats`] on `sender` under `tag`.
///
/// Without `llmp_compression`, delegates directly to [`LlmpSender::send_serialized`] (single-pass
/// zero-copy serialization into the active page's spare capacity, falling back to exact-size
/// reservation after page rollover).
///
/// With `llmp_compression`, optimistically serializes directly into the active page's spare
/// capacity in a single pass. If the encoded length meets or exceeds `compressor.threshold()`,
/// compresses in place and emits [`LLMP_FLAG_COMPRESSED`] only when the compressed output is
/// strictly smaller than the serialized bytes. When the event does not fit the active page's
/// remaining spare capacity, falls back to measuring its exact length and either compressing via
/// the bounded `event_buffer` scratch buffer (retained up to [`EVENT_BUFFER_MAX_RETAINED`]
/// capacity) or rolling over with an exact-size reservation below the threshold.
#[inline]
pub(crate) fn send_event_with_stats<I, SHM, SP>(
    sender: &mut LlmpSender<SHM, SP>,
    tag: Tag,
    event: &EventWithStats<I>,
    #[cfg(feature = "llmp_compression")] compressor: &GzipCompressor,
    #[cfg(feature = "llmp_compression")] event_buffer: &mut Vec<u8>,
) -> Result<(), Error>
where
    I: Serialize,
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    #[cfg(not(feature = "llmp_compression"))]
    {
        sender.send_serialized(tag, event).map(|_| ())
    }
    #[cfg(feature = "llmp_compression")]
    {
        if let Some(mut grant) = sender.try_reserve_spare() {
            match postcard::to_slice(event, &mut grant) {
                Ok(written) => {
                    let written_len = written.len();
                    if written_len >= compressor.threshold() {
                        let compressed = compressor.compress(&grant[..written_len]);
                        if compressed.len() < written_len {
                            grant[..compressed.len()].copy_from_slice(&compressed);
                            grant.truncate(compressed.len());
                            return grant.commit_with_flags(
                                tag,
                                LLMP_FLAG_INITIALIZED | LLMP_FLAG_COMPRESSED,
                            );
                        }
                    }
                    grant.truncate(written_len);
                    return grant.commit(tag);
                }
                Err(postcard::Error::SerializeBufferFull) => drop(grant),
                Err(e) => return Err(Error::from(e)),
            }
        }

        send_event_with_stats_cold(sender, tag, event, compressor, event_buffer)
    }
}

/// Overflow fallback of [`send_event_with_stats`] when the active page's remaining spare capacity
/// cannot hold the serialized event.
#[cfg(feature = "llmp_compression")]
#[cold]
#[inline(never)]
fn send_event_with_stats_cold<I, SHM, SP>(
    sender: &mut LlmpSender<SHM, SP>,
    tag: Tag,
    event: &EventWithStats<I>,
    compressor: &GzipCompressor,
    event_buffer: &mut Vec<u8>,
) -> Result<(), Error>
where
    I: Serialize,
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    let len = postcard::serialize_with_flavor(event, postcard::ser_flavors::Size::default())?;
    if len >= compressor.threshold() {
        // The event does not fit in the active page: compress from the scratch buffer so
        // compressible events do not force a page rollover sized for the uncompressed payload.
        // `event_buffer.len()` tracks its initialized high-water mark so only newly grown bytes
        // are zero-filled.
        let buf = ReleaseOversizedOnDrop(event_buffer);
        prepare_scratch_buffer(buf.0, len, EVENT_BUFFER_MAX_RETAINED);
        let serialized = postcard::to_slice(event, &mut buf.0[..len])?;
        let compressed = compressor.compress(serialized);
        return if compressed.len() < serialized.len() {
            sender.send_buf_with_flags(
                tag,
                LLMP_FLAG_INITIALIZED | LLMP_FLAG_COMPRESSED,
                &compressed,
            )
        } else {
            sender.send_buf(tag, serialized)
        };
    }

    let mut grant = sender.reserve(len)?;
    let written_len = postcard::to_slice(event, &mut grant)?.len();
    grant.truncate(written_len);
    grant.commit(tag)
}

/// A manager-like llmp client that converts between input types
pub struct LlmpEventConverter<I, IC, ICB, S, SHM, SP> {
    throttle: Option<Duration>,
    llmp: LlmpClient<SHM, SP>,
    last_sent: Duration,
    #[cfg(feature = "llmp_compression")]
    compressor: GzipCompressor,
    #[cfg(feature = "llmp_compression")]
    event_buffer: Vec<u8>,
    converter: Option<IC>,
    converter_back: Option<ICB>,
    phantom: PhantomData<(I, S)>,
}

impl LlmpEventConverter<NopInput, (), (), NopState<NopInput>, NopShMem, NopShMemProvider> {
    /// Create a builder for [`LlmpEventConverter`]
    #[must_use]
    pub fn builder() -> LlmpEventConverterBuilder {
        LlmpEventConverterBuilder::new()
    }
}

/// Build `LlmpEventConverter`
#[derive(Debug, Clone, Default)]
pub struct LlmpEventConverterBuilder {
    throttle: Option<Duration>,
}

impl LlmpEventConverterBuilder {
    #[must_use]
    /// Constructor
    pub fn new() -> Self {
        Self { throttle: None }
    }

    #[must_use]
    /// Sets the `throttle`
    pub fn throttle(self, throttle: Duration) -> Self {
        Self {
            throttle: Some(throttle),
        }
    }

    /// Create a event converter from a raw llmp client
    pub fn build_from_client<I, IC, ICB, S, SHM, SP>(
        self,
        llmp: LlmpClient<SHM, SP>,
        converter: Option<IC>,
        converter_back: Option<ICB>,
    ) -> Result<LlmpEventConverter<I, IC, ICB, S, SHM, SP>, Error> {
        Ok(LlmpEventConverter {
            throttle: self.throttle,
            last_sent: Duration::from_secs(0),
            llmp,
            #[cfg(feature = "llmp_compression")]
            compressor: GzipCompressor::with_threshold(COMPRESS_THRESHOLD),
            #[cfg(feature = "llmp_compression")]
            event_buffer: Vec::new(),
            converter,
            converter_back,
            phantom: PhantomData,
        })
    }

    /// Create a client from port and the input converters
    #[cfg(feature = "std")]
    pub fn build_on_port<I, IC, ICB, S, SHM, SP>(
        self,
        shmem_provider: SP,
        port: u16,
        converter: Option<IC>,
        converter_back: Option<ICB>,
    ) -> Result<LlmpEventConverter<I, IC, ICB, S, SHM, SP>, Error>
    where
        I: Input,
        S: HasExecutions + HasMetadata + HasImported + HasSolutions<I> + HasCurrentTestcase<I>,
        SHM: ShMem,
        SP: ShMemProvider<ShMem = SHM>,
    {
        let llmp = LlmpClient::create_attach_to_tcp(shmem_provider, port)?;
        Ok(LlmpEventConverter {
            throttle: self.throttle,
            last_sent: Duration::from_secs(0),
            llmp,
            #[cfg(feature = "llmp_compression")]
            compressor: GzipCompressor::with_threshold(COMPRESS_THRESHOLD),
            #[cfg(feature = "llmp_compression")]
            event_buffer: Vec::new(),
            converter,
            converter_back,
            phantom: PhantomData,
        })
    }

    /// If a client respawns, it may reuse the existing connection, previously stored by [`LlmpClient::to_env()`].
    #[cfg(feature = "std")]
    pub fn build_existing_client_from_env<I, IC, ICB, S, SHM, SP>(
        self,
        shmem_provider: SP,
        env_name: &str,
        converter: Option<IC>,
        converter_back: Option<ICB>,
    ) -> Result<LlmpEventConverter<I, IC, ICB, S, SHM, SP>, Error>
    where
        I: Input,
        S: HasExecutions + HasMetadata + HasImported + HasSolutions<I> + HasCurrentTestcase<I>,
        SHM: ShMem,
        SP: ShMemProvider<ShMem = SHM>,
    {
        let llmp = LlmpClient::on_existing_from_env(shmem_provider, env_name)?;
        Ok(LlmpEventConverter {
            throttle: self.throttle,
            last_sent: Duration::from_secs(0),
            llmp,
            #[cfg(feature = "llmp_compression")]
            compressor: GzipCompressor::with_threshold(COMPRESS_THRESHOLD),
            #[cfg(feature = "llmp_compression")]
            event_buffer: Vec::new(),
            converter,
            converter_back,
            phantom: PhantomData,
        })
    }
}

impl<I, IC, ICB, S, SHM, SP> Debug for LlmpEventConverter<I, IC, ICB, S, SHM, SP>
where
    IC: Debug,
    ICB: Debug,
    SHM: Debug,
    SP: Debug,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut debug_struct = f.debug_struct("LlmpEventConverter");
        let debug = debug_struct.field("llmp", &self.llmp);
        //.field("custom_buf_handlers", &self.custom_buf_handlers)
        #[cfg(feature = "llmp_compression")]
        let debug = debug.field("compressor", &self.compressor);
        debug
            .field("converter", &self.converter)
            .field("converter_back", &self.converter_back)
            .field("phantom", &self.phantom)
            .finish_non_exhaustive()
    }
}

impl<I, IC, ICB, S, SHM, SP> LlmpEventConverter<I, IC, ICB, S, SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    // TODO other new_* routines

    /// Check if it can convert the input
    pub fn can_convert(&self) -> bool {
        self.converter.is_some()
    }

    /// Check if it can convert the input back
    pub fn can_convert_back(&self) -> bool {
        self.converter_back.is_some()
    }

    /// Describe the client event mgr's llmp parts in a restorable fashion
    pub fn describe(&self) -> Result<LlmpClientDescription, Error> {
        self.llmp.describe()
    }

    /// Write the config for a client `EventManager` to env vars, a new client can reattach using [`LlmpEventConverterBuilder::build_existing_client_from_env()`].
    ///
    /// # Safety
    /// Writes to env variables and may only be done single-threaded.
    #[cfg(feature = "std")]
    pub unsafe fn to_env(&self, env_name: &str) {
        unsafe {
            self.llmp.to_env(env_name).unwrap();
        }
    }
}

/// LLMP event manager for scalable multi-processed fuzzing
#[derive(Debug)]
pub struct LlmpEventManager<EMH, I, S, SHM, SP> {
    pub(crate) throttle: Option<Duration>,
    /// We sent last message at `last_sent`
    last_sent: Duration,
    hooks: EMH,
    /// The LLMP client for inter process communication
    pub llmp: LlmpClient<SHM, SP>,
    #[cfg(feature = "llmp_compression")]
    compressor: GzipCompressor,
    /// The configuration defines this specific fuzzer.
    /// A node will not re-use the observer values sent over LLMP
    /// from nodes with other configurations.
    configuration: EventConfig,
    #[cfg(feature = "llmp_compression")]
    event_buffer: Vec<u8>,
    #[cfg(feature = "std")]
    last_oom_rx_cursor: Option<(libafl_bolts::shmem::ShMemId, libafl_bolts::llmp::MessageId)>,
    phantom: PhantomData<(I, S)>,
}

impl<EMH, I, S, SHM, SP> LlmpEventManager<EMH, I, S, SHM, SP>
where
    I: Input,
    EMH: EventManagerHooksTuple<I, S>,
    S: HasExecutions + HasMetadata + HasImported + HasSolutions<I> + HasCurrentTestcase<I>,
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    /// Create a new [`LlmpEventManager`]
    pub fn new(
        llmp: LlmpClient<SHM, SP>,
        hooks: EMH,
        configuration: EventConfig,
    ) -> Result<Self, Error> {
        Ok(Self {
            throttle: None,
            last_sent: Duration::from_secs(0),
            hooks,
            llmp,
            #[cfg(feature = "llmp_compression")]
            compressor: GzipCompressor::with_threshold(COMPRESS_THRESHOLD),
            configuration,
            #[cfg(feature = "llmp_compression")]
            event_buffer: Vec::new(),
            #[cfg(feature = "std")]
            last_oom_rx_cursor: None,
            phantom: PhantomData,
        })
    }

    /// Describe the client event mgr's llmp parts in a restorable fashion
    pub fn describe(&self) -> Result<LlmpClientDescription, Error> {
        self.llmp.describe()
    }

    /// Write the config for a client `EventManager` to env vars, a new
    /// client can reattach using [`LlmpEventManagerBuilder::build_existing_client_from_env()`].
    ///
    /// # Safety
    /// This will write to process env. Should only be called from a single thread at a time.
    #[cfg(feature = "std")]
    pub unsafe fn to_env(&self, env_name: &str) {
        unsafe {
            self.llmp.to_env(env_name).unwrap();
        }
    }
}

impl<EMH, I, S, SHM, SP> ProgressReporter<S> for LlmpEventManager<EMH, I, S, SHM, SP>
where
    I: Serialize,
    S: HasExecutions + HasLastReportTime + HasMetadata + Serialize + MaybeHasClientPerfMonitor,
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    fn maybe_report_progress(
        &mut self,
        state: &mut S,
        monitor_timeout: Duration,
    ) -> Result<(), Error> {
        crate::events::std_maybe_report_progress(self, state, monitor_timeout)
    }

    fn report_progress(&mut self, state: &mut S) -> Result<(), Error> {
        crate::events::std_report_progress(self, state)
    }
}

impl<EMH, I, S, SHM, SP> EventFirer<I, S> for LlmpEventManager<EMH, I, S, SHM, SP>
where
    I: Serialize,
    S: Serialize,
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    fn fire(&mut self, _state: &mut S, event: EventWithStats<I>) -> Result<(), Error> {
        send_event_with_stats(
            self.llmp.sender_mut(),
            LLMP_TAG_EVENT_TO_BOTH,
            &event,
            #[cfg(feature = "llmp_compression")]
            &self.compressor,
            #[cfg(feature = "llmp_compression")]
            &mut self.event_buffer,
        )?;
        self.last_sent = libafl_bolts::current_time();
        Ok(())
    }

    fn configuration(&self) -> EventConfig {
        self.configuration
    }

    fn should_send(&self) -> bool {
        if let Some(throttle) = self.throttle {
            libafl_bolts::current_time()
                .checked_sub(self.last_sent)
                .unwrap_or(throttle)
                >= throttle
        } else {
            true
        }
    }
}

#[cfg(feature = "std")]
impl<EMH, I, S, SHM, SP> crate::events::Restorable for LlmpEventManager<EMH, I, S, SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    type RestartState = LlmpClientDescription;

    fn restart_state(&mut self) -> Result<Self::RestartState, Error> {
        self.llmp.describe()
    }

    fn oom_restart_state(&mut self) -> Result<Option<Self::RestartState>, Error> {
        // Wait until the broker has mapped the current sender page so an abrupt SIGKILL cannot
        // cause a served shared-memory provider (e.g. macOS) to reclaim the page before reattach.
        self.llmp.await_safe_to_unmap_blocking();
        self.last_oom_rx_cursor = Some(self.llmp.receiver().recv_cursor());
        Ok(Some(self.llmp.snapshot_description()?))
    }

    fn oom_restart_state_on_receive(&mut self) -> Result<Option<Self::RestartState>, Error> {
        let cursor = self.llmp.receiver().recv_cursor();
        if self.last_oom_rx_cursor == Some(cursor) {
            return Ok(None);
        }
        self.llmp.await_safe_to_unmap_blocking();
        self.last_oom_rx_cursor = Some(cursor);
        Ok(Some(self.llmp.snapshot_description()?))
    }
}

impl<EMH, I, S, SHM, SP> AwaitRestartSafe for LlmpEventManager<EMH, I, S, SHM, SP>
where
    SHM: ShMem,
{
    /// The llmp client needs to wait until a broker mapped all pages, before shutting down.
    /// Otherwise, the OS may already have removed the shared maps,
    #[inline]
    fn await_restart_safe(&mut self) {
        self.llmp.await_safe_to_unmap_blocking();
    }
}

impl<EMH, I, S, SHM, SP> SendExiting for LlmpEventManager<EMH, I, S, SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    fn send_exiting(&mut self) -> Result<(), Error> {
        self.llmp.sender_mut().send_exiting()
    }

    fn on_shutdown(&mut self) -> Result<(), Error> {
        self.send_exiting()
    }
}

impl<EMH, I, S, SHM, SP> EventRestarter<S> for LlmpEventManager<EMH, I, S, SHM, SP>
where
    S: HasCurrentStageId,
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    fn on_restart(&mut self, state: &mut S) -> Result<(), Error> {
        state.on_restart()?;
        Ok(())
    }
}

impl<EMH, I, S, SHM, SP> crate::events::EventReceiver<I, S> for LlmpEventManager<EMH, I, S, SHM, SP>
where
    EMH: EventManagerHooksTuple<I, S>,
    I: DeserializeOwned + Input,
    S: HasImported + HasCurrentTestcase<I> + HasSolutions<I> + Stoppable + Serialize,
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    fn try_receive(&mut self, state: &mut S) -> Result<Option<(EventWithStats<I>, bool)>, Error> {
        // TODO: Get around local event copy by moving handle_in_client
        let self_id = self.llmp.sender().id();
        while let Some((client_id, tag, flags, msg)) = self.llmp.recv_buf_with_flags()? {
            assert_ne!(
                tag, LLMP_TAG_EVENT_TO_BROKER,
                "EVENT_TO_BROKER parcel should not have arrived in the client!"
            );

            if client_id == self_id {
                continue;
            }

            #[cfg(not(feature = "llmp_compression"))]
            let event_bytes = msg;
            #[cfg(feature = "llmp_compression")]
            let compressed;
            #[cfg(feature = "llmp_compression")]
            let event_bytes = if flags & LLMP_FLAG_COMPRESSED == LLMP_FLAG_COMPRESSED {
                compressed = self.compressor.decompress(msg)?;
                &compressed
            } else {
                msg
            };

            let event: EventWithStats<I> = postcard::from_bytes(event_bytes)?;
            log::debug!(
                "Received event in normal llmp {}",
                event.event().name_detailed()
            );

            // If the message comes from another machine, do not
            // consider other events than new testcase.
            if !event.event().is_new_testcase()
                && (flags & libafl_bolts::llmp::LLMP_FLAG_FROM_MM
                    == libafl_bolts::llmp::LLMP_FLAG_FROM_MM)
            {
                continue;
            }

            log::trace!(
                "Got event in client: {} from {client_id:?}",
                event.event().name()
            );
            if !self.hooks.pre_receive_all(state, client_id, &event)? {
                continue;
            }

            let has_observers = match event.event() {
                Event::NewTestcase { observers_buf, .. } => observers_buf.is_some(),
                _ => false,
            };

            return Ok(Some((event, has_observers)));
        }
        Ok(None)
    }

    fn on_interesting(&mut self, _state: &mut S, _event: EventWithStats<I>) -> Result<(), Error> {
        Ok(())
    }
}

impl<EMH, I, S, SHM, SP> crate::events::HasEventManagerId for LlmpEventManager<EMH, I, S, SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    fn mgr_id(&self) -> crate::events::EventManagerId {
        crate::events::EventManagerId(self.llmp.sender().id().0 as usize)
    }
}

impl LlmpEventManager<(), (), (), (), ()> {
    /// Create a builder for [`LlmpEventManager`].
    #[must_use]
    pub fn builder() -> LlmpEventManagerBuilder {
        LlmpEventManagerBuilder::new()
    }
}

/// Builder for [`LlmpEventManager`].
///
/// Use [`Self::build_from_client`] (or the `std` connection helpers) to construct a manager
/// directly, or under `std` pass the configured builder to [`crate::events::Launcher::launch`]
/// (optionally calling [`Self::restarting`] for crash and timeout recovery).
#[derive(Debug)]
pub struct LlmpEventManagerBuilder<EMH = (), MT = NopMonitor, SP = ()> {
    pub(crate) throttle: Option<Duration>,
    pub(crate) hooks: EMH,
    pub(crate) shmem_provider: SP,
    pub(crate) configuration: EventConfig,
    pub(crate) monitor: Option<MT>,
    #[cfg(feature = "std")]
    pub(crate) broker: LlmpBrokerOptions,
}

impl Default for LlmpEventManagerBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl LlmpEventManagerBuilder {
    /// Create a new [`LlmpEventManagerBuilder`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            throttle: None,
            hooks: (),
            shmem_provider: (),
            configuration: EventConfig::AlwaysUnique,
            monitor: None,
            #[cfg(feature = "std")]
            broker: LlmpBrokerOptions::default(),
        }
    }
}

impl<EMH, MT, SP> LlmpEventManagerBuilder<EMH, MT, SP> {
    /// Attach event manager hooks to each built client.
    #[must_use]
    pub fn hooks<NewEMH>(self, hooks: NewEMH) -> LlmpEventManagerBuilder<NewEMH, MT, SP> {
        LlmpEventManagerBuilder {
            throttle: self.throttle,
            hooks,
            shmem_provider: self.shmem_provider,
            configuration: self.configuration,
            monitor: self.monitor,
            #[cfg(feature = "std")]
            broker: self.broker,
        }
    }

    /// Set the shared-memory provider used by LLMP pages and clients.
    #[must_use]
    pub fn shmem_provider<NewSP>(
        self,
        shmem_provider: NewSP,
    ) -> LlmpEventManagerBuilder<EMH, MT, NewSP> {
        LlmpEventManagerBuilder {
            throttle: self.throttle,
            hooks: self.hooks,
            shmem_provider,
            configuration: self.configuration,
            monitor: self.monitor,
            #[cfg(feature = "std")]
            broker: self.broker,
        }
    }

    /// Set the monitor used when this builder spawns a broker.
    #[must_use]
    pub fn monitor<NewMT>(self, monitor: NewMT) -> LlmpEventManagerBuilder<EMH, NewMT, SP> {
        LlmpEventManagerBuilder {
            throttle: self.throttle,
            hooks: self.hooks,
            shmem_provider: self.shmem_provider,
            configuration: self.configuration,
            monitor: Some(monitor),
            #[cfg(feature = "std")]
            broker: self.broker,
        }
    }

    /// Set the fuzzer configuration tag used to match compatible nodes.
    #[must_use]
    pub const fn configuration(mut self, configuration: EventConfig) -> Self {
        self.configuration = configuration;
        self
    }

    /// Change the minimum interval between outgoing events.
    #[must_use]
    pub const fn throttle(mut self, throttle: Duration) -> Self {
        self.throttle = Some(throttle);
        self
    }

    fn finish_client<CSP, I, S, SHM>(
        llmp: LlmpClient<SHM, CSP>,
        hooks: EMH,
        configuration: EventConfig,
        throttle: Option<Duration>,
    ) -> Result<LlmpEventManager<EMH, I, S, SHM, CSP>, Error>
    where
        I: Input,
        EMH: EventManagerHooksTuple<I, S>,
        S: HasExecutions + HasMetadata + HasImported + HasSolutions<I> + HasCurrentTestcase<I>,
        SHM: ShMem,
        CSP: ShMemProvider<ShMem = SHM>,
    {
        let mut mgr = LlmpEventManager::new(llmp, hooks, configuration)?;
        mgr.throttle = throttle;
        Ok(mgr)
    }

    /// Create a manager from a raw LLMP client using this builder's hooks, configuration, and
    /// throttle.
    pub fn build_from_client<CSP, I, S, SHM>(
        self,
        llmp: LlmpClient<SHM, CSP>,
    ) -> Result<LlmpEventManager<EMH, I, S, SHM, CSP>, Error>
    where
        I: Input,
        EMH: EventManagerHooksTuple<I, S>,
        S: HasExecutions + HasMetadata + HasImported + HasSolutions<I> + HasCurrentTestcase<I>,
        SHM: ShMem,
        CSP: ShMemProvider<ShMem = SHM>,
    {
        Self::finish_client(llmp, self.hooks, self.configuration, self.throttle)
    }
}

impl<EMH, MT, SP> LlmpEventManagerBuilder<EMH, MT, SP>
where
    SP: ShMemProvider,
{
    /// Create an LLMP event manager connected to `self.broker_port` using `self.shmem_provider`.
    /// It expects a broker to exist on that port.
    #[cfg(feature = "std")]
    pub fn build_on_port<I, S>(self) -> Result<LlmpEventManager<EMH, I, S, SP::ShMem, SP>, Error>
    where
        I: Input,
        EMH: EventManagerHooksTuple<I, S>,
        S: HasExecutions + HasMetadata + HasImported + HasSolutions<I> + HasCurrentTestcase<I>,
    {
        let llmp = LlmpClient::create_attach_to_tcp(self.shmem_provider, self.broker.broker_port)?;
        Self::finish_client(llmp, self.hooks, self.configuration, self.throttle)
    }

    /// Reattach to an existing LLMP client previously stored by [`LlmpClient::to_env()`] using
    /// `self.shmem_provider`.
    #[cfg(feature = "std")]
    pub fn build_existing_client_from_env<I, S>(
        self,
        env_name: &str,
    ) -> Result<LlmpEventManager<EMH, I, S, SP::ShMem, SP>, Error>
    where
        I: Input,
        EMH: EventManagerHooksTuple<I, S>,
        S: HasExecutions + HasMetadata + HasImported + HasSolutions<I> + HasCurrentTestcase<I>,
    {
        let llmp = LlmpClient::on_existing_from_env(self.shmem_provider, env_name)?;
        Self::finish_client(llmp, self.hooks, self.configuration, self.throttle)
    }

    /// Reattach to an existing LLMP client from `description` using `self.shmem_provider`.
    pub fn build_existing_client_from_description<I, S>(
        self,
        description: &LlmpClientDescription,
    ) -> Result<LlmpEventManager<EMH, I, S, SP::ShMem, SP>, Error>
    where
        I: Input,
        EMH: EventManagerHooksTuple<I, S>,
        S: HasExecutions + HasMetadata + HasImported + HasSolutions<I> + HasCurrentTestcase<I>,
    {
        let llmp = LlmpClient::existing_client_from_description(self.shmem_provider, description)?;
        Self::finish_client(llmp, self.hooks, self.configuration, self.throttle)
    }
}

impl<I, IC, ICB, S, SHM, SP> LlmpEventConverter<I, IC, ICB, S, SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    // Handle arriving events in the client
    fn handle_in_client<DI, E, EM, Z>(
        &mut self,
        fuzzer: &mut Z,
        executor: &mut E,
        state: &mut S,
        manager: &mut EM,
        client_id: ClientId,
        event: Event<DI>,
    ) -> Result<(), Error>
    where
        ICB: InputConverter<S, From = DI, To = I>,
        Z: EvaluatorObservers<E, EM, I, S>,
    {
        match event {
            Event::NewTestcase {
                input, forward_id, ..
            } => {
                log::debug!(
                    "Received new Testcase to convert from {client_id:?} (forward {forward_id:?}, forward {forward_id:?})"
                );

                let Some(converter) = self.converter_back.as_mut() else {
                    return Ok(());
                };

                let converted_input = converter.convert(state, input)?;
                let res = fuzzer.evaluate_input_with_observers(
                    state,
                    executor,
                    manager,
                    &converted_input,
                    false,
                )?;

                if let Some(item) = res.1 {
                    log::info!("Added received Testcase as item #{item}");
                }
                Ok(())
            }
            Event::Objective {
                input: Some(unwrapped_input),
                ..
            } => {
                log::debug!("Received new Objective");

                let Some(converter) = self.converter_back.as_mut() else {
                    return Ok(());
                };

                let converted_input = converter.convert(state, unwrapped_input)?;
                let res = fuzzer.evaluate_input_with_observers(
                    state,
                    executor,
                    manager,
                    &converted_input,
                    false,
                )?;

                if let Some(item) = res.1 {
                    log::info!("Added received Objective as item #{item}");
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Handle arriving events in the client
    pub fn process<DI, E, EM, Z>(
        &mut self,
        fuzzer: &mut Z,
        state: &mut S,
        executor: &mut E,
        manager: &mut EM,
    ) -> Result<usize, Error>
    where
        ICB: InputConverter<S, From = DI, To = I>,
        DI: DeserializeOwned + Input,
        S: HasCurrentTestcase<I> + HasSolutions<I>,
        Z: EvaluatorObservers<E, EM, I, S>,
    {
        // TODO: Get around local event copy by moving handle_in_client
        let self_id = self.llmp.sender().id();
        let mut count = 0;
        while let Some((client_id, tag, _flags, msg)) = self.llmp.recv_buf_with_flags()? {
            assert_ne!(
                tag, LLMP_TAG_EVENT_TO_BROKER,
                "EVENT_TO_BROKER parcel should not have arrived in the client!"
            );

            if client_id == self_id {
                continue;
            }
            #[cfg(not(feature = "llmp_compression"))]
            let event_bytes = msg;
            #[cfg(feature = "llmp_compression")]
            let compressed;
            #[cfg(feature = "llmp_compression")]
            let event_bytes = if _flags & LLMP_FLAG_COMPRESSED == LLMP_FLAG_COMPRESSED {
                compressed = self.compressor.decompress(msg)?;
                &compressed
            } else {
                msg
            };

            let event: Event<DI> = postcard::from_bytes(event_bytes)?;
            log::debug!("Processor received message {}", event.name_detailed());
            self.handle_in_client(fuzzer, executor, state, manager, client_id, event)?;
            count += 1;
        }
        Ok(count)
    }
}

impl<I, IC, ICB, S, SHM, SP> EventFirer<I, S> for LlmpEventConverter<I, IC, ICB, S, SHM, SP>
where
    IC: InputConverter<S, From = I>,
    IC::To: Serialize,
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    fn should_send(&self) -> bool {
        if let Some(throttle) = self.throttle {
            libafl_bolts::current_time()
                .checked_sub(self.last_sent)
                .unwrap_or(throttle)
                >= throttle
        } else {
            true
        }
    }

    fn fire(&mut self, state: &mut S, event: EventWithStats<I>) -> Result<(), Error> {
        if self.converter.is_none() {
            return Ok(());
        }

        // Filter out non-interesting events and convert `NewTestcase`
        let converted_event = EventWithStats::new(
            match event.event {
                Event::NewTestcase {
                    input,
                    client_config,
                    exit_kind,
                    corpus_size,
                    observers_buf,
                    forward_id,
                    #[cfg(all(unix, feature = "std", feature = "multi_machine"))]
                    node_id,
                } => Event::NewTestcase {
                    input: self.converter.as_mut().unwrap().convert(state, input)?,
                    client_config,
                    exit_kind,
                    corpus_size,
                    observers_buf,
                    forward_id,
                    #[cfg(all(unix, feature = "std", feature = "multi_machine"))]
                    node_id,
                },
                _ => {
                    return Ok(());
                }
            },
            event.stats,
        );

        send_event_with_stats(
            self.llmp.sender_mut(),
            LLMP_TAG_EVENT_TO_BOTH,
            &converted_event,
            #[cfg(feature = "llmp_compression")]
            &self.compressor,
            #[cfg(feature = "llmp_compression")]
            &mut self.event_buffer,
        )?;
        self.last_sent = libafl_bolts::current_time();
        Ok(())
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use alloc::boxed::Box;

    use libafl_bolts::llmp::{LlmpHook, LlmpHookTuple};

    #[cfg(unix)]
    use crate::events::broker_hooks::CentralizedLlmpHook;
    #[cfg(all(unix, feature = "multi_machine"))]
    use crate::events::broker_hooks::{
        TcpMultiMachineLlmpReceiverHook, TcpMultiMachineLlmpSenderHook,
    };
    use crate::{events::broker_hooks::StdLlmpEventHook, inputs::BytesInput, monitors::NopMonitor};

    #[test]
    fn broker_hooks_implement_llmp_hook() {
        fn assert_hook<H: LlmpHook + 'static>() {
            fn assert_tuple<HT: LlmpHookTuple>() {}
            assert_tuple::<(H, ())>();
            assert_tuple::<(Box<dyn LlmpHook>, ())>();
            let _: fn(H) -> Box<dyn LlmpHook> = |h| Box::new(h);
        }

        assert_hook::<StdLlmpEventHook<BytesInput, NopMonitor>>();
        #[cfg(unix)]
        assert_hook::<CentralizedLlmpHook<BytesInput>>();
        #[cfg(all(unix, feature = "multi_machine"))]
        {
            assert_hook::<TcpMultiMachineLlmpSenderHook<core::net::SocketAddr, BytesInput>>();
            assert_hook::<TcpMultiMachineLlmpReceiverHook<core::net::SocketAddr, BytesInput>>();
        }
    }

    #[cfg(any(windows, all(unix, not(target_os = "haiku"))))]
    #[test]
    #[serial_test::serial]
    #[cfg_attr(miri, ignore)]
    fn llmp_event_manager_fire_zero_copy_and_compression() {
        use alloc::{string::String, vec::Vec};
        use core::{marker::PhantomData, time::Duration};

        use libafl_bolts::{
            ClientId,
            llmp::{Flags, LlmpClient, LlmpReceiver, LlmpSharedMap},
            rands::{Rand, StdRand},
            shmem::{ShMem, ShMemProvider, StdShMemProvider},
        };
        use tuple_list::tuple_list;

        use super::*;
        use crate::{
            corpus::InMemoryCorpus,
            events::{Event, EventFirer, ExecStats, LogSeverity},
            executors::ExitKind,
            state::StdState,
        };

        const MAP_SIZE: usize = 64 * 1024;

        fn random_bytes(len: usize, seed: u64) -> Vec<u8> {
            let mut rand = StdRand::with_seed(seed);
            (0..len).map(|_| rand.next() as u8).collect()
        }

        fn decode_event(
            flags: Flags,
            buf: &[u8],
            #[cfg(feature = "llmp_compression")] compressor: &GzipCompressor,
        ) -> Event<BytesInput> {
            #[cfg(feature = "llmp_compression")]
            let decompressed;
            #[cfg(feature = "llmp_compression")]
            let bytes = if flags & LLMP_FLAG_COMPRESSED == LLMP_FLAG_COMPRESSED {
                decompressed = compressor.decompress(buf).unwrap();
                decompressed.as_slice()
            } else {
                buf
            };
            #[cfg(not(feature = "llmp_compression"))]
            let bytes = {
                let _ = flags;
                buf
            };
            let decoded: EventWithStats<BytesInput> = postcard::from_bytes(bytes).unwrap();
            decoded.into_parts().0
        }

        fn make_stats() -> ExecStats {
            ExecStats::new(Duration::ZERO, 0)
        }

        // Build a 64 KiB-backed `LlmpClient` directly via `on_existing_shmem` (avoiding a 256 MiB
        // initial allocation when `llmp_small_maps` is disabled).
        let mut sp = StdShMemProvider::new().unwrap();
        let broker_shm = sp.new_shmem(MAP_SIZE).unwrap();
        let broker_desc = broker_shm.description();
        {
            let mut init =
                LlmpSharedMap::new(ClientId(0), sp.shmem_from_description(broker_desc).unwrap());
            init.mark_safe_to_unmap();
        }
        let out_shm = sp.new_shmem(MAP_SIZE).unwrap();
        let out_desc = out_shm.description();
        drop(LlmpSharedMap::new(
            ClientId(1),
            sp.shmem_from_description(out_desc).unwrap(),
        ));
        let client =
            LlmpClient::on_existing_shmem(sp.clone(), out_shm, None, broker_shm, None).unwrap();
        assert_eq!(client.sender().initial_shmem_description().size, MAP_SIZE);

        let rx_shm = sp
            .shmem_from_description(client.sender().initial_shmem_description())
            .unwrap();
        let mut rx = LlmpReceiver::on_existing_shmem(sp, rx_shm, None).unwrap();
        let initial_page_id = rx.recv_cursor().0;

        #[cfg(feature = "llmp_compression")]
        let decompressor = GzipCompressor::with_threshold(COMPRESS_THRESHOLD);

        let mut mgr =
            LlmpEventManager::new(client, tuple_list!(), EventConfig::AlwaysUnique).unwrap();
        let mut state: StdState<
            InMemoryCorpus<BytesInput>,
            BytesInput,
            StdRand,
            InMemoryCorpus<BytesInput>,
        > = StdState::new(
            StdRand::with_seed(1),
            InMemoryCorpus::new(),
            InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap();

        let assert_log = |ev: Event<BytesInput>, expected: &str| match ev {
            Event::Log { message, .. } => assert_eq!(message, expected),
            other => panic!("expected Event::Log, got {other:?}"),
        };

        // 1. Small event (below COMPRESS_THRESHOLD).
        mgr.fire(
            &mut state,
            EventWithStats::new(
                Event::Log {
                    severity_level: LogSeverity::Info,
                    message: String::from("hi"),
                    phantom: PhantomData,
                },
                make_stats(),
            ),
        )
        .unwrap();
        let (_, tag, flags, buf) = rx.recv_buf_with_flags().unwrap().unwrap();
        assert_eq!(tag, LLMP_TAG_EVENT_TO_BOTH);
        #[cfg(feature = "llmp_compression")]
        assert_eq!(flags & LLMP_FLAG_COMPRESSED, Flags(0));
        assert_log(
            decode_event(
                flags,
                buf,
                #[cfg(feature = "llmp_compression")]
                &decompressor,
            ),
            "hi",
        );

        // 2. Highly compressible event (> 1024 bytes, fits in 64 KiB spare).
        let comp_msg = "a".repeat(4096);
        mgr.fire(
            &mut state,
            EventWithStats::new(
                Event::Log {
                    severity_level: LogSeverity::Info,
                    message: comp_msg.clone(),
                    phantom: PhantomData,
                },
                make_stats(),
            ),
        )
        .unwrap();
        let (_, tag, flags, buf) = rx.recv_buf_with_flags().unwrap().unwrap();
        assert_eq!(tag, LLMP_TAG_EVENT_TO_BOTH);
        #[cfg(feature = "llmp_compression")]
        {
            assert_eq!(flags & LLMP_FLAG_COMPRESSED, LLMP_FLAG_COMPRESSED);
            assert!(buf.len() < 4096);
        }
        assert_log(
            decode_event(
                flags,
                buf,
                #[cfg(feature = "llmp_compression")]
                &decompressor,
            ),
            &comp_msg,
        );

        // 3. Incompressible payload (> 1024 bytes, fits in spare) stays uncompressed in place.
        let pseudo_random = random_bytes(2048, 0x9e37_79b9_7f4a_7c15);
        mgr.fire(
            &mut state,
            EventWithStats::new(
                Event::NewTestcase {
                    input: BytesInput::new(pseudo_random.clone()),
                    client_config: EventConfig::AlwaysUnique,
                    exit_kind: ExitKind::Ok,
                    corpus_size: 1,
                    observers_buf: None,
                    forward_id: None,
                    #[cfg(all(unix, feature = "std", feature = "multi_machine"))]
                    node_id: None,
                },
                make_stats(),
            ),
        )
        .unwrap();
        let (_, tag, flags, buf) = rx.recv_buf_with_flags().unwrap().unwrap();
        assert_eq!(tag, LLMP_TAG_EVENT_TO_BOTH);
        #[cfg(feature = "llmp_compression")]
        {
            assert_eq!(flags & LLMP_FLAG_COMPRESSED, Flags(0));
            assert_eq!(
                mgr.event_buffer.capacity(),
                0,
                "in-place sends must keep event_buffer lazily unallocated"
            );
        }
        match decode_event(
            flags,
            buf,
            #[cfg(feature = "llmp_compression")]
            &decompressor,
        ) {
            Event::NewTestcase { input, .. } => assert_eq!(input, BytesInput::new(pseudo_random)),
            other => panic!("expected Event::NewTestcase, got {other:?}"),
        }

        // 4. Compressible > 64 KiB event: does not fit the 64 KiB page, so it is compressed from
        //    `event_buffer` under `llmp_compression` (and fits compressed on the same page), or
        //    rolls over to a new page without it.
        let big_comp = "b".repeat(80 * 1024);
        mgr.fire(
            &mut state,
            EventWithStats::new(
                Event::Log {
                    severity_level: LogSeverity::Info,
                    message: big_comp.clone(),
                    phantom: PhantomData,
                },
                make_stats(),
            ),
        )
        .unwrap();
        let (_, tag, flags, buf) = rx.recv_buf_with_flags().unwrap().unwrap();
        assert_eq!(tag, LLMP_TAG_EVENT_TO_BOTH);
        #[cfg(feature = "llmp_compression")]
        {
            assert_eq!(flags & LLMP_FLAG_COMPRESSED, LLMP_FLAG_COMPRESSED);
            assert!(buf.len() < 80 * 1024);
            assert!(
                mgr.event_buffer.len() > 80 * 1024,
                "expected scratch buffer to retain the exact encoded length"
            );
            assert!(
                mgr.event_buffer.capacity() < 2 * 80 * 1024,
                "expected exact sizing to avoid a doubling reallocation"
            );
        }
        assert_log(
            decode_event(
                flags,
                buf,
                #[cfg(feature = "llmp_compression")]
                &decompressor,
            ),
            &big_comp,
        );
        #[cfg(feature = "llmp_compression")]
        assert_eq!(rx.recv_cursor().0, initial_page_id);
        #[cfg(not(feature = "llmp_compression"))]
        assert_ne!(rx.recv_cursor().0, initial_page_id);

        // 5. Incompressible > 64 KiB `BytesInput` (`observers_buf: None`): goes through
        //    `event_buffer` and forces actual EOP rollover past the 64 KiB page.
        let big_incomp = random_bytes(80 * 1024, 0xd1b5_4a32_d192_ed03);
        mgr.fire(
            &mut state,
            EventWithStats::new(
                Event::NewTestcase {
                    input: BytesInput::new(big_incomp.clone()),
                    client_config: EventConfig::AlwaysUnique,
                    exit_kind: ExitKind::Ok,
                    corpus_size: 2,
                    observers_buf: None,
                    forward_id: None,
                    #[cfg(all(unix, feature = "std", feature = "multi_machine"))]
                    node_id: None,
                },
                make_stats(),
            ),
        )
        .unwrap();
        let (_, tag, flags, buf) = rx.recv_buf_with_flags().unwrap().unwrap();
        assert_eq!(tag, LLMP_TAG_EVENT_TO_BOTH);
        #[cfg(feature = "llmp_compression")]
        {
            assert_eq!(flags & LLMP_FLAG_COMPRESSED, Flags(0));
            assert!(mgr.event_buffer.len() > 80 * 1024);
        }
        match decode_event(
            flags,
            buf,
            #[cfg(feature = "llmp_compression")]
            &decompressor,
        ) {
            Event::NewTestcase { input, .. } => assert_eq!(input, BytesInput::new(big_incomp)),
            other => panic!("expected Event::NewTestcase, got {other:?}"),
        }
        assert_ne!(
            rx.recv_cursor().0,
            initial_page_id,
            "expected EOP rollover for > 64 KiB incompressible event"
        );

        // 6. Compressible 1.5 MiB `observers_buf` that does not fit the active page: compressed from
        //    `event_buffer`, which retains its length for the next send.
        #[cfg(feature = "llmp_compression")]
        {
            let huge_obs = alloc::vec![0x42_u8; 1536 * 1024];
            mgr.fire(
                &mut state,
                EventWithStats::new(
                    Event::NewTestcase {
                        input: BytesInput::new(alloc::vec![1, 2, 3]),
                        client_config: EventConfig::AlwaysUnique,
                        exit_kind: ExitKind::Ok,
                        corpus_size: 3,
                        observers_buf: Some(huge_obs.clone()),
                        forward_id: None,
                        #[cfg(all(unix, feature = "std", feature = "multi_machine"))]
                        node_id: None,
                    },
                    make_stats(),
                ),
            )
            .unwrap();
            let (_, tag, flags, buf) = rx.recv_buf_with_flags().unwrap().unwrap();
            assert_eq!(tag, LLMP_TAG_EVENT_TO_BOTH);
            assert_eq!(flags & LLMP_FLAG_COMPRESSED, LLMP_FLAG_COMPRESSED);
            assert!(mgr.event_buffer.len() > 1536 * 1024);
            assert!(mgr.event_buffer.capacity() <= EVENT_BUFFER_MAX_RETAINED);
            match decode_event(flags, buf, &decompressor) {
                Event::NewTestcase {
                    input,
                    observers_buf,
                    ..
                } => {
                    assert_eq!(input, BytesInput::new(alloc::vec![1, 2, 3]));
                    assert_eq!(observers_buf.as_deref(), Some(huge_obs.as_slice()));
                }
                other => panic!("expected Event::NewTestcase, got {other:?}"),
            }

            // 7. On a page larger than 1.5 MiB (mimicking `not(llmp_small_maps)`), a 1.5 MiB
            //    compressible event is serialized and compressed in place without touching
            //    `event_buffer`.
            let mut sp = rx.shmem_provider().clone();
            let big_shm = sp.new_shmem(2 * 1024 * 1024).unwrap();
            let big_desc = big_shm.description();
            drop(LlmpSharedMap::new(
                ClientId(2),
                sp.shmem_from_description(big_desc).unwrap(),
            ));
            let mut big_sender = LlmpSender::on_existing_shmem(sp.clone(), big_shm, None).unwrap();
            let mut big_rx = LlmpReceiver::on_existing_shmem(
                sp.clone(),
                sp.shmem_from_description(big_desc).unwrap(),
                None,
            )
            .unwrap();
            let mut big_buf = Vec::new();
            let big_event = EventWithStats::new(
                Event::NewTestcase {
                    input: BytesInput::new(alloc::vec![1, 2, 3]),
                    client_config: EventConfig::AlwaysUnique,
                    exit_kind: ExitKind::Ok,
                    corpus_size: 4,
                    observers_buf: Some(huge_obs.clone()),
                    forward_id: None,
                    #[cfg(all(unix, feature = "std", feature = "multi_machine"))]
                    node_id: None,
                },
                make_stats(),
            );
            send_event_with_stats(
                &mut big_sender,
                LLMP_TAG_EVENT_TO_BOTH,
                &big_event,
                &decompressor,
                &mut big_buf,
            )
            .unwrap();
            assert_eq!(big_buf.capacity(), 0);
            let (_, tag, flags, buf) = big_rx.recv_buf_with_flags().unwrap().unwrap();
            assert_eq!(tag, LLMP_TAG_EVENT_TO_BOTH);
            assert_eq!(flags & LLMP_FLAG_COMPRESSED, LLMP_FLAG_COMPRESSED);
            match decode_event(flags, buf, &decompressor) {
                Event::NewTestcase { observers_buf, .. } => {
                    assert_eq!(observers_buf.as_deref(), Some(huge_obs.as_slice()));
                }
                other => panic!("expected Event::NewTestcase, got {other:?}"),
            }
        }
    }

    #[cfg(feature = "llmp_compression")]
    #[test]
    fn scratch_buffer_growth_bounded_and_oversized_released() {
        use alloc::vec::Vec;

        use super::{prepare_scratch_buffer, release_oversized_scratch_buffer};

        const MAX_RETAINED: usize = 4096;
        const SMALL_REUSE_NEEDED: usize = 512;
        const HUGE_EXTRA: usize = 1024;
        const TINY_MAX_RETAINED: usize = 4;
        const TINY_NEEDED: usize = 3;
        const GROWTH_STEPS: [usize; 6] = [1000, 1001, 2001, 3500, 4001, MAX_RETAINED];

        // Multi-step growth up to `MAX_RETAINED` must never overshoot via 2x doubling and must
        // remain retained after send.
        let mut buf = Vec::new();
        for needed in GROWTH_STEPS {
            prepare_scratch_buffer(&mut buf, needed, MAX_RETAINED);
            assert!(buf.len() >= needed);
            assert!(
                buf.capacity() <= MAX_RETAINED,
                "needed={needed} overshot max_retained={MAX_RETAINED} with cap={}",
                buf.capacity()
            );
            release_oversized_scratch_buffer(&mut buf, MAX_RETAINED);
            assert!(buf.capacity() >= needed && buf.capacity() <= MAX_RETAINED);
        }

        // Smaller subsequent request preserves the initialized high-water mark and capacity.
        let retained_len = buf.len();
        let retained_cap = buf.capacity();
        prepare_scratch_buffer(&mut buf, SMALL_REUSE_NEEDED, MAX_RETAINED);
        assert_eq!(buf.len(), retained_len);
        assert_eq!(buf.capacity(), retained_cap);
        release_oversized_scratch_buffer(&mut buf, MAX_RETAINED);
        assert_eq!(buf.capacity(), retained_cap);

        // Oversized request allocates exact capacity (no 2x overshoot) and is released afterward.
        let oversized = MAX_RETAINED + 1;
        prepare_scratch_buffer(&mut buf, oversized, MAX_RETAINED);
        assert_eq!(buf.len(), oversized);
        assert_eq!(buf.capacity(), oversized);
        release_oversized_scratch_buffer(&mut buf, MAX_RETAINED);
        assert_eq!(buf.len(), 0);
        assert_eq!(buf.capacity(), 0);

        // Immediate oversized request from empty also allocates exact capacity and releases.
        let huge = MAX_RETAINED + HUGE_EXTRA;
        prepare_scratch_buffer(&mut buf, huge, MAX_RETAINED);
        assert_eq!(buf.len(), huge);
        assert_eq!(buf.capacity(), huge);
        release_oversized_scratch_buffer(&mut buf, MAX_RETAINED);
        assert_eq!(buf.len(), 0);
        assert_eq!(buf.capacity(), 0);

        // Tiny `max_retained` below `Vec<u8>`'s minimum amortized capacity does not overshoot.
        let mut tiny = Vec::new();
        prepare_scratch_buffer(&mut tiny, TINY_NEEDED, TINY_MAX_RETAINED);
        assert_eq!(tiny.len(), TINY_NEEDED);
        assert!(tiny.capacity() <= TINY_MAX_RETAINED);
        release_oversized_scratch_buffer(&mut tiny, TINY_MAX_RETAINED);
        assert!(tiny.capacity() >= TINY_NEEDED && tiny.capacity() <= TINY_MAX_RETAINED);
    }

    #[cfg(any(windows, all(unix, not(target_os = "haiku"))))]
    #[test]
    #[serial_test::serial]
    #[cfg_attr(miri, ignore)]
    fn send_event_with_stats_single_serialize_fast_path() {
        use alloc::vec::Vec;
        use core::{cell::Cell, time::Duration};

        use libafl_bolts::{
            ClientId,
            llmp::{LlmpReceiver, LlmpSender, LlmpSharedMap},
            rands::{Rand, StdRand},
            shmem::{ShMem, ShMemProvider, StdShMemProvider},
        };
        use serde::{Serialize, Serializer};

        use super::*;
        use crate::{events::ExecStats, executors::ExitKind};

        const MAP_SIZE: usize = 64 * 1024;
        const SMALL_LEN: usize = 32;
        const COMPRESSIBLE_LEN: usize = 4096;
        const INCOMPRESSIBLE_LEN: usize = 2048;
        const ROLLOVER_SLACK: usize = 128;
        const ROLLOVER_SMALL_LEN: usize = 256;
        const RAND_SEED: u64 = 0x9e37_79b9_7f4a_7c15;

        struct CountingInput {
            inner: BytesInput,
            calls: Cell<usize>,
            fail: bool,
        }

        impl CountingInput {
            fn new(bytes: Vec<u8>) -> Self {
                Self {
                    inner: BytesInput::new(bytes),
                    calls: Cell::new(0),
                    fail: false,
                }
            }

            fn failing() -> Self {
                Self {
                    inner: BytesInput::new(Vec::new()),
                    calls: Cell::new(0),
                    fail: true,
                }
            }
        }

        impl Serialize for CountingInput {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                self.calls.set(self.calls.get() + 1);
                if self.fail {
                    return Err(serde::ser::Error::custom("injected serialize error"));
                }
                self.inner.serialize(serializer)
            }
        }

        fn make_event(input: CountingInput) -> EventWithStats<CountingInput> {
            EventWithStats::new(
                Event::NewTestcase {
                    input,
                    client_config: EventConfig::AlwaysUnique,
                    exit_kind: ExitKind::Ok,
                    corpus_size: 1,
                    observers_buf: None,
                    forward_id: None,
                    #[cfg(all(unix, feature = "std", feature = "multi_machine"))]
                    node_id: None,
                },
                ExecStats::new(Duration::ZERO, 0),
            )
        }

        fn serialize_calls(ev: &EventWithStats<CountingInput>) -> usize {
            match ev.event() {
                Event::NewTestcase { input, .. } => input.calls.get(),
                _ => unreachable!(),
            }
        }

        let mut sp = StdShMemProvider::new().unwrap();
        let out_shm = sp.new_shmem(MAP_SIZE).unwrap();
        let out_desc = out_shm.description();
        drop(LlmpSharedMap::new(
            ClientId(1),
            sp.shmem_from_description(out_desc).unwrap(),
        ));
        let mut sender = LlmpSender::on_existing_shmem(sp.clone(), out_shm, None).unwrap();
        let rx_shm = sp
            .shmem_from_description(sender.initial_shmem_description())
            .unwrap();
        let mut rx = LlmpReceiver::on_existing_shmem(sp, rx_shm, None).unwrap();
        let initial_page_id = rx.recv_cursor().0;

        #[cfg(feature = "llmp_compression")]
        let compressor = GzipCompressor::with_threshold(COMPRESS_THRESHOLD);
        #[cfg(feature = "llmp_compression")]
        let mut event_buffer = Vec::new();

        // 1. Small event (< COMPRESS_THRESHOLD): single serialize call in place.
        let small_bytes = alloc::vec![0x11_u8; SMALL_LEN];
        let small_ev = make_event(CountingInput::new(small_bytes.clone()));
        send_event_with_stats(
            &mut sender,
            LLMP_TAG_EVENT_TO_BOTH,
            &small_ev,
            #[cfg(feature = "llmp_compression")]
            &compressor,
            #[cfg(feature = "llmp_compression")]
            &mut event_buffer,
        )
        .unwrap();
        assert_eq!(serialize_calls(&small_ev), 1);
        let (_, tag, flags, buf) = rx.recv_buf_with_flags().unwrap().unwrap();
        assert_eq!(tag, LLMP_TAG_EVENT_TO_BOTH);
        #[cfg(feature = "llmp_compression")]
        {
            assert_eq!(flags & LLMP_FLAG_COMPRESSED, libafl_bolts::llmp::Flags(0));
            assert_eq!(event_buffer.capacity(), 0);
        }
        #[cfg(not(feature = "llmp_compression"))]
        let _ = flags;
        let decoded: EventWithStats<BytesInput> = postcard::from_bytes(buf).unwrap();
        assert!(matches!(
            decoded.event(),
            Event::NewTestcase { input, .. } if *input == BytesInput::new(small_bytes)
        ));

        // 2. Large compressible event (>= COMPRESS_THRESHOLD, fits in page): single serialize call.
        let comp_bytes = alloc::vec![b'a'; COMPRESSIBLE_LEN];
        let comp_ev = make_event(CountingInput::new(comp_bytes.clone()));
        send_event_with_stats(
            &mut sender,
            LLMP_TAG_EVENT_TO_BOTH,
            &comp_ev,
            #[cfg(feature = "llmp_compression")]
            &compressor,
            #[cfg(feature = "llmp_compression")]
            &mut event_buffer,
        )
        .unwrap();
        assert_eq!(serialize_calls(&comp_ev), 1);
        let (_, tag, flags, buf) = rx.recv_buf_with_flags().unwrap().unwrap();
        assert_eq!(tag, LLMP_TAG_EVENT_TO_BOTH);
        #[cfg(feature = "llmp_compression")]
        let comp_raw = {
            assert_eq!(flags & LLMP_FLAG_COMPRESSED, LLMP_FLAG_COMPRESSED);
            assert!(buf.len() < COMPRESSIBLE_LEN);
            assert_eq!(event_buffer.capacity(), 0);
            compressor.decompress(buf).unwrap()
        };
        #[cfg(feature = "llmp_compression")]
        let comp_slice = comp_raw.as_slice();
        #[cfg(not(feature = "llmp_compression"))]
        let comp_slice = {
            let _ = flags;
            buf
        };
        let decoded: EventWithStats<BytesInput> = postcard::from_bytes(comp_slice).unwrap();
        assert!(matches!(
            decoded.event(),
            Event::NewTestcase { input, .. } if *input == BytesInput::new(comp_bytes)
        ));

        // 3. Large incompressible event (>= COMPRESS_THRESHOLD, fits in page): single serialize
        //    call and committed uncompressed in place.
        let mut rand = StdRand::with_seed(RAND_SEED);
        let incomp_bytes: Vec<u8> = (0..INCOMPRESSIBLE_LEN).map(|_| rand.next() as u8).collect();
        let incomp_ev = make_event(CountingInput::new(incomp_bytes.clone()));
        send_event_with_stats(
            &mut sender,
            LLMP_TAG_EVENT_TO_BOTH,
            &incomp_ev,
            #[cfg(feature = "llmp_compression")]
            &compressor,
            #[cfg(feature = "llmp_compression")]
            &mut event_buffer,
        )
        .unwrap();
        assert_eq!(serialize_calls(&incomp_ev), 1);
        let (_, tag, flags, buf) = rx.recv_buf_with_flags().unwrap().unwrap();
        assert_eq!(tag, LLMP_TAG_EVENT_TO_BOTH);
        #[cfg(feature = "llmp_compression")]
        {
            assert_eq!(flags & LLMP_FLAG_COMPRESSED, libafl_bolts::llmp::Flags(0));
            assert_eq!(event_buffer.capacity(), 0);
        }
        #[cfg(not(feature = "llmp_compression"))]
        let _ = flags;
        let decoded: EventWithStats<BytesInput> = postcard::from_bytes(buf).unwrap();
        assert!(matches!(
            decoded.event(),
            Event::NewTestcase { input, .. } if *input == BytesInput::new(incomp_bytes)
        ));

        // 4. Non-buffer-full serialization error fails immediately without falling back.
        let fail_ev = make_event(CountingInput::failing());
        let err = send_event_with_stats(
            &mut sender,
            LLMP_TAG_EVENT_TO_BOTH,
            &fail_ev,
            #[cfg(feature = "llmp_compression")]
            &compressor,
            #[cfg(feature = "llmp_compression")]
            &mut event_buffer,
        );
        assert!(err.is_err());
        assert_eq!(serialize_calls(&fail_ev), 1);
        assert!(rx.recv_buf_with_flags().unwrap().is_none());

        // 5. Small event that overflows the active page's remaining spare rolls over via exact
        //    reservation without allocating `event_buffer`.
        let spare = sender.try_reserve_spare().unwrap().len();
        let filler_len = spare.saturating_sub(ROLLOVER_SLACK);
        sender
            .send_buf(LLMP_TAG_EVENT_TO_BOTH, &alloc::vec![0_u8; filler_len])
            .unwrap();
        let _ = rx.recv_buf_with_flags().unwrap().unwrap();
        let rollover_bytes = alloc::vec![0x5A_u8; ROLLOVER_SMALL_LEN];
        let rollover_ev = make_event(CountingInput::new(rollover_bytes.clone()));
        send_event_with_stats(
            &mut sender,
            LLMP_TAG_EVENT_TO_BOTH,
            &rollover_ev,
            #[cfg(feature = "llmp_compression")]
            &compressor,
            #[cfg(feature = "llmp_compression")]
            &mut event_buffer,
        )
        .unwrap();
        #[cfg(feature = "llmp_compression")]
        assert_eq!(event_buffer.capacity(), 0);
        let (_, tag, _, buf) = rx.recv_buf_with_flags().unwrap().unwrap();
        assert_eq!(tag, LLMP_TAG_EVENT_TO_BOTH);
        let decoded: EventWithStats<BytesInput> = postcard::from_bytes(buf).unwrap();
        assert_ne!(rx.recv_cursor().0, initial_page_id);
        assert!(matches!(
            decoded.event(),
            Event::NewTestcase { input, .. } if *input == BytesInput::new(rollover_bytes)
        ));
    }
}
