//! A very simple event manager, that just supports log outputs, but no multiprocessing

use alloc::vec::Vec;
use core::{fmt::Debug, marker::PhantomData, time::Duration};

#[cfg(feature = "std")]
use hashbrown::HashMap;
use libafl_bolts::ClientId;
#[cfg(feature = "std")]
use libafl_bolts::shmem::{ShMemProvider, StdShMemProvider};
#[cfg(feature = "std")]
use serde::{Deserialize, Serialize};

use super::{AwaitRestartSafe, EventWithStats, ProgressReporter, std_on_restart};
use crate::{
    Error, HasMetadata,
    events::{
        BrokerEventResult, Event, EventFirer, EventManagerId, EventReceiver, EventRestarter,
        HasEventManagerId, SendExiting, std_maybe_report_progress, std_report_progress,
    },
    monitors::{Monitor, stats::ClientStatsManager},
    state::{
        HasCurrentStageId, HasExecutions, HasLastReportTime, MaybeHasClientPerfMonitor, Stoppable,
    },
};
#[cfg(feature = "std")]
use crate::{
    events::{
        RestartableEventManager, RestartingMgr, Restorable,
        launcher::{ClientDescription, LaunchableEventManager, SpawnMode},
    },
    monitors::{SimplePrintingMonitor, stats::ClientStats},
};

/// A simple, single-threaded event manager that just logs
pub struct SimpleEventManager<I, MT, S> {
    /// The monitor
    monitor: MT,
    /// The events that happened since the last `handle_in_broker`
    events: Vec<EventWithStats<I>>,
    phantom: PhantomData<S>,
    client_stats_manager: ClientStatsManager,
}

impl<I, MT, S> Debug for SimpleEventManager<I, MT, S>
where
    MT: Debug,
    I: Debug,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SimpleEventManager")
            //.field("custom_buf_handlers", self.custom_buf_handlers)
            .field("monitor", &self.monitor)
            .field("events", &self.events)
            .finish_non_exhaustive()
    }
}

impl<I, MT, S> EventFirer<I, S> for SimpleEventManager<I, MT, S>
where
    I: Debug,
    MT: Monitor,
    S: Stoppable,
{
    fn should_send(&self) -> bool {
        true
    }

    fn fire(&mut self, _state: &mut S, event: EventWithStats<I>) -> Result<(), Error> {
        match Self::handle_in_broker(&mut self.monitor, &mut self.client_stats_manager, &event)? {
            BrokerEventResult::Forward => self.events.push(event),
            BrokerEventResult::Handled => (),
        }
        Ok(())
    }
}

impl<I, MT, S> SendExiting for SimpleEventManager<I, MT, S> {
    fn send_exiting(&mut self) -> Result<(), Error> {
        Ok(())
    }

    fn on_shutdown(&mut self) -> Result<(), Error> {
        self.send_exiting()
    }
}

impl<I, MT, S> AwaitRestartSafe for SimpleEventManager<I, MT, S> {
    fn await_restart_safe(&mut self) {}
}

impl<I, MT, S> EventRestarter<S> for SimpleEventManager<I, MT, S>
where
    S: HasCurrentStageId,
{
    fn on_restart(&mut self, state: &mut S) -> Result<(), Error> {
        std_on_restart(self, state)
    }
}

impl<I, MT, S> EventReceiver<I, S> for SimpleEventManager<I, MT, S>
where
    I: Debug,
    MT: Monitor,
    S: Stoppable,
{
    fn try_receive(&mut self, state: &mut S) -> Result<Option<(EventWithStats<I>, bool)>, Error> {
        while let Some(event) = self.events.pop() {
            match event.event() {
                Event::Stop => {
                    state.request_stop();
                }
                _ => {
                    return Err(Error::unknown(format!(
                        "Received illegal message that message should not have arrived: {event:?}."
                    )));
                }
            }
        }
        Ok(None)
    }
    fn on_interesting(
        &mut self,
        _state: &mut S,
        _event_vec: EventWithStats<I>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl<I, MT, S> ProgressReporter<S> for SimpleEventManager<I, MT, S>
where
    I: Debug,
    MT: Monitor,
    S: HasMetadata + HasExecutions + HasLastReportTime + Stoppable + MaybeHasClientPerfMonitor,
{
    fn maybe_report_progress(
        &mut self,
        state: &mut S,
        monitor_timeout: Duration,
    ) -> Result<(), Error> {
        std_maybe_report_progress(self, state, monitor_timeout)
    }

    fn report_progress(&mut self, state: &mut S) -> Result<(), Error> {
        std_report_progress(self, state)
    }
}

impl<I, MT, S> HasEventManagerId for SimpleEventManager<I, MT, S> {
    fn mgr_id(&self) -> EventManagerId {
        EventManagerId(0)
    }
}

#[cfg(feature = "std")]
impl<I, S> SimpleEventManager<I, SimplePrintingMonitor, S>
where
    I: Debug,
    S: Stoppable,
{
    /// Creates a [`SimpleEventManager`] that just prints to `stdout`.
    #[must_use]
    pub fn printing() -> Self {
        Self::new(SimplePrintingMonitor::new())
    }
}

impl<I, MT, S> SimpleEventManager<I, MT, S>
where
    I: Debug,
    MT: Monitor,
    S: Stoppable,
{
    /// Creates a new [`SimpleEventManager`].
    pub fn new(monitor: MT) -> Self {
        Self {
            monitor,
            events: vec![],
            client_stats_manager: ClientStatsManager::default(),
            phantom: PhantomData,
        }
    }

    /// Handle arriving events in the broker
    fn handle_in_broker(
        monitor: &mut MT,
        client_stats_manager: &mut ClientStatsManager,
        event: &EventWithStats<I>,
    ) -> Result<BrokerEventResult, Error> {
        handle_event_in_broker(
            monitor,
            client_stats_manager,
            ClientId(0),
            event,
            BrokerEventResult::Handled,
        )
    }
}

/// Shared broker-side event stats update and monitor dispatch used by [`SimpleEventManager`],
/// [`crate::events::broker_hooks::StdLlmpEventHook`], and `TcpEventBroker`.
pub(crate) fn handle_event_in_broker<I, MT: Monitor>(
    monitor: &mut MT,
    client_stats_manager: &mut ClientStatsManager,
    client_id: ClientId,
    event: &EventWithStats<I>,
    new_testcase_result: BrokerEventResult,
) -> Result<BrokerEventResult, Error> {
    let stats = event.stats();
    let inner = event.event();

    match inner {
        Event::NewTestcase {
            corpus_size,
            forward_id,
            ..
        } => {
            let target_id = if matches!(new_testcase_result, BrokerEventResult::Forward) {
                forward_id.unwrap_or(client_id)
            } else {
                client_id
            };
            if target_id == client_id {
                client_stats_manager.update_or_insert_client_stats(client_id, |client_stat| {
                    client_stat.update_executions(stats.executions, stats.time);
                    client_stat.update_corpus_size(*corpus_size as u64);
                });
            } else {
                // `stats.executions` belongs to the originating client (`target_id`) at send time
                // and may arrive out of order relative to `target_id`'s direct heartbeats/stats,
                // so skip `update_executions` to avoid corrupting `client_id` or tripping the
                // restart-sum fallback on `target_id`.
                client_stats_manager.update_or_insert_client_stats(target_id, |client_stat| {
                    client_stat.update_corpus_size(*corpus_size as u64);
                });
            }
            monitor.display(client_stats_manager, inner.name(), target_id)?;
            Ok(new_testcase_result)
        }
        Event::Heartbeat => {
            client_stats_manager.update_or_insert_client_stats(client_id, |client_stat| {
                client_stat.update_executions(stats.executions, stats.time);
            });
            monitor.display(client_stats_manager, inner.name(), client_id)?;
            Ok(BrokerEventResult::Handled)
        }
        Event::UpdateUserStats { name, value, .. } => {
            client_stats_manager.update_or_insert_client_stats(client_id, |client_stat| {
                client_stat.update_executions(stats.executions, stats.time);
                client_stat.update_user_stats(name.clone(), value.clone());
            });
            client_stats_manager.aggregate(name);
            monitor.display(client_stats_manager, inner.name(), client_id)?;
            Ok(BrokerEventResult::Handled)
        }
        Event::UpdateUserStatsMap {
            stats: user_stats, ..
        } => {
            client_stats_manager.update_or_insert_client_stats(client_id, |client_stat| {
                client_stat.update_executions(stats.executions, stats.time);
                for (name, value) in user_stats {
                    client_stat.update_user_stats(name.clone(), value.clone());
                }
            });
            for name in user_stats.keys() {
                client_stats_manager.aggregate(name);
            }
            monitor.display(client_stats_manager, inner.name(), client_id)?;
            Ok(BrokerEventResult::Handled)
        }
        #[cfg(feature = "introspection")]
        Event::UpdatePerfMonitor {
            introspection_stats,
            ..
        } => {
            client_stats_manager.update_or_insert_client_stats(client_id, |client_stat| {
                client_stat.update_executions(stats.executions, stats.time);
                client_stat.update_introspection_stats(introspection_stats);
            });
            monitor.display(client_stats_manager, inner.name(), client_id)?;
            Ok(BrokerEventResult::Handled)
        }
        Event::Objective { objective_size, .. } => {
            client_stats_manager.update_or_insert_client_stats(client_id, |client_stat| {
                client_stat.update_executions(stats.executions, stats.time);
                client_stat.update_objective_size(*objective_size as u64);
            });
            monitor.display(client_stats_manager, inner.name(), client_id)?;
            Ok(BrokerEventResult::Handled)
        }
        Event::Log {
            severity_level,
            message,
            ..
        } => {
            client_stats_manager.update_or_insert_client_stats(client_id, |client_stat| {
                client_stat.update_executions(stats.executions, stats.time);
            });
            let (_, _) = (message, severity_level);
            log::log!((*severity_level).into(), "{message}");
            Ok(BrokerEventResult::Handled)
        }
        Event::Stop => {
            client_stats_manager.update_or_insert_client_stats(client_id, |client_stat| {
                client_stat.update_executions(stats.executions, stats.time);
            });
            Ok(BrokerEventResult::Forward)
        }
    }
}

/// Type alias for a [`SimpleEventManager`] wrapped in [`crate::events::RestartingEventManager`].
///
/// Construct and launch it via `SimpleEventManager::new(monitor).restarting()?.launch()` (or
/// `.restarting_with(shmem_provider)` for a custom provider). It works both with and without `fork`
/// support, starting a new process each time the child crashes or times out.
#[cfg(feature = "std")]
pub type SimpleRestartingEventManager<I, MT, S, SP> =
    crate::events::RestartingEventManager<SimpleEventManager<I, MT, S>, SP>;

/// Saved monitor statistics needed to keep [`SimpleEventManager`] timings continuous across restarts.
#[cfg(feature = "std")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimpleRestartState {
    start_time: Duration,
    client_stats: HashMap<ClientId, ClientStats>,
}

#[cfg(feature = "std")]
impl<I, MT, S> Restorable for SimpleEventManager<I, MT, S> {
    type RestartState = SimpleRestartState;

    fn restart_state(&mut self) -> Result<Self::RestartState, Error> {
        Ok(SimpleRestartState {
            start_time: self.client_stats_manager.start_time(),
            client_stats: self.client_stats_manager.client_stats().clone(),
        })
    }

    fn initial_oom_restart_state(&mut self) -> Result<Option<Self::RestartState>, Error> {
        self.restart_state().map(Some)
    }
}

#[cfg(feature = "std")]
impl<I, MT, S> SimpleEventManager<I, MT, S> {
    /// Wrap this event manager in a [`RestartingMgr`] backed by a fresh [`StdShMemProvider`].
    pub fn restarting(self) -> Result<RestartingMgr<Self, StdShMemProvider>, Error> {
        Ok(self.restarting_with(StdShMemProvider::new()?))
    }

    /// Wrap this event manager in a [`RestartingMgr`] using `shmem_provider` for state snapshots.
    #[must_use]
    pub fn restarting_with<SP>(self, shmem_provider: SP) -> RestartingMgr<Self, SP> {
        RestartingMgr::builder()
            .inner(self)
            .shmem_provider(shmem_provider)
            .build()
    }
}

#[cfg(feature = "std")]
impl<I, MT, S> LaunchableEventManager<I, S> for SimpleEventManager<I, MT, S> {
    type Manager = Self;

    fn build_client(
        self,
        _client: &ClientDescription,
        _spawn_mode: SpawnMode,
    ) -> Result<(Option<S>, Self::Manager), Error> {
        Ok((None, self))
    }
}

#[cfg(feature = "std")]
impl<I, MT, S> RestartableEventManager<I, S> for SimpleEventManager<I, MT, S> {
    fn build_restarting_client(
        mut self,
        restart_state: Option<SimpleRestartState>,
    ) -> Result<Self::Manager, Error> {
        if let Some(saved) = restart_state {
            self.client_stats_manager.set_start_time(saved.start_time);
            self.client_stats_manager
                .update_all_client_stats(saved.client_stats);
        }
        Ok(self)
    }
}
