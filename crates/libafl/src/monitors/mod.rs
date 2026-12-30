//! Keep stats, and display them to the user. Usually used in a broker, or main node, of some sort.

pub mod multi;
use libafl_bolts::Error;
pub use multi::MultiMonitor;
pub mod stats;

pub mod logics;
pub use logics::{IfElseMonitor, IfMonitor, OptionalMonitor, WhileMonitor};

#[cfg(feature = "std")]
pub mod disk;
#[cfg(feature = "std")]
pub use disk::{OnDiskJsonMonitor, OnDiskTomlMonitor};

#[cfg(feature = "std")]
pub mod disk_aggregate;
#[cfg(feature = "std")]
pub use disk_aggregate::OnDiskJsonAggregateMonitor;

#[cfg(all(feature = "tui_monitor", feature = "std"))]
pub mod tui;
#[cfg(all(feature = "tui_monitor", feature = "std"))]
pub use tui::TuiMonitor;

#[cfg(feature = "prometheus_monitor")]
pub mod prometheus;

#[cfg(feature = "statsd_monitor")]
pub mod statsd;

use alloc::{borrow::Cow, string::String, vec::Vec};
#[cfg(feature = "std")]
use core::str::FromStr;
use core::{
    fmt,
    fmt::{Debug, Write},
    time::Duration,
};
#[cfg(feature = "std")]
use std::sync::OnceLock;

use hashbrown::HashMap;
use libafl_bolts::ClientId;
#[cfg(feature = "prometheus_monitor")]
pub use prometheus::PrometheusMonitor;
#[cfg(feature = "statsd_monitor")]
pub use statsd::StatsdMonitor;

/// Returns if we're cooking.
#[cfg(feature = "std")]
#[must_use]
pub(crate) fn pizza_is_served() -> bool {
    static PIZZA_IS_SERVED: OnceLock<bool> = OnceLock::new();
    *PIZZA_IS_SERVED.get_or_init(|| {
        match std::env::var("AFL_PIZZA_MODE")
            .map(|s| i64::from_str(&s).expect("AFL_PIZZA_MODE must be set to a signed integer!"))
        {
            Ok(v) if v < 1 => false,
            Ok(_) => true,
            Err(_) => {
                #[cfg(unix)]
                // SAFETY: `time` and `localtime_r` are standard POSIX libc functions with valid pointers.
                unsafe {
                    let mut t = 0;
                    libc::time(&raw mut t);
                    let mut tm = core::mem::zeroed();
                    let res = libc::localtime_r(&raw const t, &raw mut tm);
                    !res.is_null() && tm.tm_mon == 3 && tm.tm_mday == 1
                }
                #[cfg(windows)]
                // SAFETY: `GetLocalTime` is a standard Win32 API.
                unsafe {
                    let lt = windows::Win32::System::SystemInformation::GetLocalTime();
                    lt.wMonth == 4 && lt.wDay == 1
                }
                #[cfg(not(any(unix, windows)))]
                false
            }
        }
    })
}

#[cfg(not(feature = "std"))]
/// Returns `true` if it is currently pizza mode.
#[must_use]
pub fn pizza_is_served() -> bool {
    false
}

use crate::monitors::stats::ClientStatsManager;

/// The monitor trait keeps track of all the client's monitor, and offers methods to display them.
pub trait Monitor {
    /// Show the monitor to the user
    fn display(
        &mut self,
        client_stats_manager: &mut ClientStatsManager,
        event_msg: &str,
        sender_id: ClientId,
    ) -> Result<(), Error>;
}

/// Monitor that print exactly nothing.
/// Not good for debugging, very good for speed.
#[derive(Debug, Copy, Clone)]
pub struct NopMonitor {}

impl Monitor for NopMonitor {
    #[inline]
    fn display(
        &mut self,
        _client_stats_manager: &mut ClientStatsManager,
        _event_msg: &str,
        _sender_id: ClientId,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl NopMonitor {
    /// Create new [`NopMonitor`]
    #[must_use]
    pub fn new() -> Self {
        Self {}
    }
}

impl Default for NopMonitor {
    fn default() -> Self {
        Self::new()
    }
}

/// Tracking monitor during fuzzing that just prints to `stdout`.
#[cfg(feature = "std")]
#[derive(Debug, Clone, Default)]
pub struct SimplePrintingMonitor {}

#[cfg(feature = "std")]
impl SimplePrintingMonitor {
    /// Create a new [`SimplePrintingMonitor`]
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

pub(crate) fn write_sorted_stats<V: fmt::Display>(
    out: &mut String,
    stats: &HashMap<Cow<'static, str>, V>,
) {
    if stats.is_empty() {
        return;
    }
    let mut entries: Vec<(&str, &V)> = stats.iter().map(|(k, v)| (k.as_ref(), v)).collect();
    entries.sort_unstable_by_key(|(k, _)| *k);
    for (key, val) in entries {
        write!(out, ", {key}: {val}").unwrap();
    }
}

fn display_simple<F: FnMut(&str)>(
    client_stats_manager: &mut ClientStatsManager,
    event_msg: &str,
    sender_id: ClientId,
    mut print_fn: F,
) -> Result<(), Error> {
    client_stats_manager.client_stats_insert(sender_id)?;
    let global_stats = client_stats_manager.global_stats();
    let (run, customers, corpus, objectives, executions, speed) = if pizza_is_served() {
        (
            "time to bake",
            "customers",
            "pizzas",
            "deliveries",
            "doughs",
            "p/s",
        )
    } else {
        (
            "run time",
            "clients",
            "corpus",
            "objectives",
            "executions",
            "exec/sec",
        )
    };
    let mut fmt = format!(
        "[{} #{}] {}: {}, {}: {}, {}: {}, {}: {}, {}: {}, {}: {}",
        event_msg,
        sender_id.0,
        run,
        global_stats.run_time_pretty,
        customers,
        global_stats.client_stats_count,
        corpus,
        global_stats.corpus_size,
        objectives,
        global_stats.objective_size,
        executions,
        global_stats.total_execs,
        speed,
        global_stats.execs_per_sec_pretty
    );

    let client = client_stats_manager.client_stats_for(sender_id)?;
    write_sorted_stats(&mut fmt, client.user_stats());
    print_fn(&fmt);

    // Only print perf monitor on PerfMonitor events once data has been recorded.
    #[cfg(feature = "introspection")]
    if event_msg.contains("PerfMonitor") && client.introspection_stats.elapsed_cycles() > 0 {
        let fmt = format!("Client {:03}:\n{}", sender_id.0, client.introspection_stats);
        print_fn(&fmt);
    }
    Ok(())
}

#[cfg(feature = "std")]
impl Monitor for SimplePrintingMonitor {
    fn display(
        &mut self,
        client_stats_manager: &mut ClientStatsManager,
        event_msg: &str,
        sender_id: ClientId,
    ) -> Result<(), Error> {
        display_simple(client_stats_manager, event_msg, sender_id, |s| {
            println!("{s}");
        })
    }
}

/// Tracking monitor during fuzzing.
#[derive(Clone)]
pub struct SimpleMonitor<F>
where
    F: FnMut(&str),
{
    print_fn: F,
}

impl<F> Debug for SimpleMonitor<F>
where
    F: FnMut(&str),
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimpleMonitor").finish_non_exhaustive()
    }
}

impl<F> Monitor for SimpleMonitor<F>
where
    F: FnMut(&str),
{
    fn display(
        &mut self,
        client_stats_manager: &mut ClientStatsManager,
        event_msg: &str,
        sender_id: ClientId,
    ) -> Result<(), Error> {
        display_simple(
            client_stats_manager,
            event_msg,
            sender_id,
            &mut self.print_fn,
        )
    }
}

impl<F> SimpleMonitor<F>
where
    F: FnMut(&str),
{
    /// Creates the monitor, using the `current_time` as `start_time`.
    pub fn new(print_fn: F) -> Self {
        Self { print_fn }
    }

    /// Creates the monitor with a given `start_time`.
    #[deprecated(
        since = "0.16.0",
        note = "Please use new to create. start_time is useless here."
    )]
    pub fn with_time(print_fn: F, _start_time: Duration) -> Self {
        Self::new(print_fn)
    }
}

/// Start the timer
#[macro_export]
macro_rules! start_timer {
    ($state:expr) => {{
        // Start the timer
        #[cfg(feature = "introspection")]
        $state.introspection_stats_mut().start_timer();
    }};
}

/// Mark the elapsed time for the given feature
#[macro_export]
macro_rules! mark_feature_time {
    ($state:expr, $feature:expr) => {{
        // Mark the elapsed time for the given feature
        #[cfg(feature = "introspection")]
        $state.introspection_stats_mut().mark_feature_time($feature);
    }};
}

/// Mark the elapsed time for the given feature
#[macro_export]
macro_rules! mark_feedback_time {
    ($state:expr) => {{
        // Mark the elapsed time for the given feature
        #[cfg(feature = "introspection")]
        $state.introspection_stats_mut().mark_feedback_time();
    }};
}

impl<A: Monitor, B: Monitor> Monitor for (A, B) {
    fn display(
        &mut self,
        client_stats_manager: &mut ClientStatsManager,
        event_msg: &str,
        sender_id: ClientId,
    ) -> Result<(), Error> {
        self.0.display(client_stats_manager, event_msg, sender_id)?;
        self.1.display(client_stats_manager, event_msg, sender_id)
    }
}

impl<A: Monitor> Monitor for (A, ()) {
    fn display(
        &mut self,
        client_stats_manager: &mut ClientStatsManager,
        event_msg: &str,
        sender_id: ClientId,
    ) -> Result<(), Error> {
        self.0.display(client_stats_manager, event_msg, sender_id)
    }
}

#[cfg(test)]
mod test {
    use alloc::{borrow::Cow, string::String, vec::Vec};
    use core::{cell::RefCell, time::Duration};

    use libafl_bolts::ClientId;
    use tuple_list::tuple_list;

    #[cfg(feature = "introspection")]
    use super::stats::{ClientPerfStats, PerfFeature};
    use super::{
        Monitor, MultiMonitor, NopMonitor, SimpleMonitor,
        stats::{
            AggregatorOps, ClientStatsManager, TAG_AFL_STATS_PENDING_FAVORED, TAG_MAP, TimedStats,
            UserStats, UserStatsValue,
        },
    };

    #[test]
    fn test_monitor_tuple_list() {
        let mut client_stats = ClientStatsManager::new();
        let mut mgr_list = tuple_list!(
            SimpleMonitor::new(|_msg| {
                #[cfg(feature = "std")]
                println!("{_msg}");
            }),
            SimpleMonitor::new(|_msg| {
                #[cfg(feature = "std")]
                println!("{_msg}");
            }),
            NopMonitor::default(),
            NopMonitor::default(),
        );
        let _ = mgr_list.display(&mut client_stats, "test", ClientId(0));
    }

    #[test]
    #[cfg(feature = "std")]
    fn test_pizza_mode() {
        let _ = super::pizza_is_served();
    }

    #[test]
    fn test_simple_and_multi_monitor_insert_sort_and_align() {
        let mut mgr = ClientStatsManager::new();
        let lines = RefCell::new(Vec::<String>::new());
        let mut simple = SimpleMonitor::new(|s| lines.borrow_mut().push(String::from(s)));

        // Fresh unseen client must be inserted before global_stats (clients: 1, no trailing comma)
        simple.display(&mut mgr, "Testcase", ClientId(2)).unwrap();
        assert_eq!(lines.borrow().len(), 1);
        assert!(lines.borrow()[0].contains("clients: 1"));
        assert!(!lines.borrow()[0].ends_with(", "));

        #[cfg(feature = "std")]
        {
            let mut printing = super::SimplePrintingMonitor::new();
            printing.display(&mut mgr, "Testcase", ClientId(9)).unwrap();
        }

        mgr.update_or_insert_client_stats(ClientId(2), |c| {
            c.update_user_stats(
                Cow::Borrowed("z_stat"),
                UserStats::new(UserStatsValue::Number(1), AggregatorOps::Sum),
            );
            c.update_user_stats(
                Cow::Borrowed("a_stat"),
                UserStats::new(UserStatsValue::Number(2), AggregatorOps::Sum),
            );
        });
        mgr.aggregate(&Cow::Borrowed("z_stat"));
        mgr.aggregate(&Cow::Borrowed("a_stat"));

        lines.borrow_mut().clear();
        simple.display(&mut mgr, "UserStats", ClientId(2)).unwrap();
        let simple_line = &lines.borrow()[0];
        assert!(
            simple_line.find("a_stat: 2").unwrap() < simple_line.find("z_stat: 1").unwrap(),
            "user stats should be sorted: {simple_line}"
        );

        let multi_lines = RefCell::new(Vec::<String>::new());
        let mut multi = MultiMonitor::new(|s| multi_lines.borrow_mut().push(String::from(s)));
        multi.add_pineapple();
        for event in ["Testcase", "Client Heartbeat"] {
            multi_lines.borrow_mut().clear();
            multi.display(&mut mgr, event, ClientId(2)).unwrap();
            let out = multi_lines.borrow();
            assert_eq!(out.len(), 2);
            assert_eq!(
                out[0].find("(GLOBAL)"),
                out[1].find("(CLIENT)"),
                "CLIENT should align under GLOBAL for {event:?}:\n{}\n{}",
                out[0],
                out[1]
            );
            assert!(out[0].find("a_stat: 2").unwrap() < out[0].find("z_stat: 1").unwrap());
            assert!(out[1].find("a_stat: 2").unwrap() < out[1].find("z_stat: 1").unwrap());
        }
    }

    #[test]
    #[cfg(feature = "introspection")]
    fn test_introspection_only_prints_sender_on_perf_monitor() {
        let mut mgr = ClientStatsManager::new();
        for id in [ClientId(0), ClientId(1)] {
            let mut perf = ClientPerfStats::new();
            perf.set_start_time(100);
            perf.set_current_time(1_100);
            perf.update_scheduler(200);
            perf.update_feedback("zeta", 300);
            perf.update_feedback("alpha", 100);
            mgr.update_or_insert_client_stats(id, |c| {
                c.update_introspection_stats(&perf);
            });
        }
        // Client 2 has zero elapsed cycles — must not print NaN block
        mgr.client_stats_insert(ClientId(2)).unwrap();

        let multi_lines = RefCell::new(Vec::<String>::new());
        let mut multi = MultiMonitor::new(|s| multi_lines.borrow_mut().push(String::from(s)));
        multi.add_pineapple();

        multi.display(&mut mgr, "Testcase", ClientId(0)).unwrap();
        assert_eq!(
            multi_lines.borrow().len(),
            2,
            "non-PerfMonitor events must not dump introspection blocks"
        );

        multi_lines.borrow_mut().clear();
        multi.display(&mut mgr, "PerfMonitor", ClientId(0)).unwrap();
        {
            let lines = multi_lines.borrow();
            assert_eq!(lines.len(), 3);
            let perf_out = &lines[2];
            assert!(perf_out.contains("Client 000:"));
            assert!(!perf_out.contains("Client 001:"));
            assert!(
                perf_out.find("alpha").unwrap() < perf_out.find("zeta").unwrap(),
                "feedbacks in ClientPerfStats Display should be sorted"
            );
        }

        multi_lines.borrow_mut().clear();
        multi.display(&mut mgr, "PerfMonitor", ClientId(2)).unwrap();
        assert_eq!(
            multi_lines.borrow().len(),
            2,
            "zero-cycle PerfMonitor must not print NaN block"
        );

        let simple_lines = RefCell::new(Vec::<String>::new());
        let mut simple = SimpleMonitor::new(|s| simple_lines.borrow_mut().push(String::from(s)));
        simple.display(&mut mgr, "Testcase", ClientId(0)).unwrap();
        assert_eq!(simple_lines.borrow().len(), 1);
        simple_lines.borrow_mut().clear();
        simple
            .display(&mut mgr, "PerfMonitor", ClientId(0))
            .unwrap();
        assert_eq!(simple_lines.borrow().len(), 2);
        assert!(simple_lines.borrow()[1].contains("Client 000:"));
        simple_lines.borrow_mut().clear();
        simple
            .display(&mut mgr, "PerfMonitor", ClientId(2))
            .unwrap();
        assert_eq!(simple_lines.borrow().len(), 1);
    }

    #[test]
    #[cfg(feature = "introspection")]
    fn test_perf_stats_saturation_and_update_stages() {
        let mut perf = ClientPerfStats::new();
        perf.set_start_time(500);
        perf.set_current_time(100);
        assert_eq!(perf.elapsed_cycles(), 0);

        let mut incoming = ClientPerfStats::new();
        incoming.set_start_time(0);
        incoming.set_current_time(1000);
        incoming.update_feature(PerfFeature::Mutate, 250);
        perf.set_start_time(0);
        perf.update(&incoming);
        assert_eq!(perf.used_stages().count(), 1);
    }

    #[test]
    #[cfg(feature = "afl_exec_sec")]
    fn test_afl_exec_sec_window_and_idempotent_reads() {
        let mut mgr = ClientStatsManager::new();
        mgr.client_stats_insert(ClientId(0)).unwrap();
        let start = mgr.client_stats_for(ClientId(0)).unwrap().start_time();

        // First report after 15s (e.g. default monitor_timeout): immediate accurate rate, no 15x spike
        let t15 = start + Duration::from_secs(15);
        mgr.update_client_stats_for(ClientId(0), |c| {
            c.update_executions(1_500_000, t15);
        })
        .unwrap();
        let c0 = mgr.client_stats_for(ClientId(0)).unwrap();
        assert!((c0.execs_per_sec_cached(t15) - 100_000.0).abs() < 1.0);

        // Repeated reads between client reports (e.g. triggered by other clients) must not
        // decay or zero out the EWMA
        let t17 = start + Duration::from_secs(17);
        for _ in 0..50 {
            let rate = mgr
                .update_client_stats_for(ClientId(0), |c| c.execs_per_sec(t17))
                .unwrap();
            assert!((rate - 100_000.0).abs() < 1.0);
        }

        // Backwards timestamp must not corrupt window state
        let t14 = start + Duration::from_secs(14);
        mgr.update_client_stats_for(ClientId(0), |c| {
            c.update_executions(1_500_000, t14);
        })
        .unwrap();
        let c0 = mgr.client_stats_for(ClientId(0)).unwrap();
        assert!((c0.execs_per_sec_cached(t17) - 100_000.0).abs() < 1.0);

        // Stalling for a full >=5s window with unchanged executions drops rate to 0
        let t21 = start + Duration::from_secs(21);
        mgr.update_client_stats_for(ClientId(0), |c| {
            c.update_executions(1_500_000, t21);
        })
        .unwrap();
        assert!(
            mgr.client_stats_for(ClientId(0))
                .unwrap()
                .execs_per_sec_cached(t21)
                .abs()
                < f64::EPSILON
        );
    }

    #[test]
    fn test_ratio_aggregation_three_clients_and_edges_coverage() {
        let mut mgr = ClientStatsManager::new();
        for (id, hit) in [(0, 100_u64), (1, 500), (2, 300)] {
            mgr.update_or_insert_client_stats(ClientId(id), |c| {
                c.update_user_stats(
                    Cow::Borrowed("edges"),
                    UserStats::with_tag(
                        UserStatsValue::Ratio(hit, 65_536),
                        AggregatorOps::Max,
                        TAG_MAP,
                    ),
                );
                c.update_user_stats(
                    Cow::Borrowed("min_edges"),
                    UserStats::new(UserStatsValue::Ratio(hit, 65_536), AggregatorOps::Min),
                );
                c.update_user_stats(
                    Cow::Borrowed("pend_fav"),
                    UserStats::with_tag(
                        UserStatsValue::Number(10),
                        AggregatorOps::Sum,
                        TAG_AFL_STATS_PENDING_FAVORED,
                    ),
                );
            });
        }
        mgr.aggregate(&Cow::Borrowed("edges"));
        mgr.aggregate(&Cow::Borrowed("min_edges"));

        assert_eq!(
            mgr.aggregated()
                .get("edges")
                .and_then(UserStatsValue::as_ratio),
            Some((500, 65_536))
        );
        assert_eq!(
            mgr.aggregated()
                .get("min_edges")
                .and_then(UserStatsValue::as_ratio),
            Some((100, 65_536))
        );
        let cov = mgr.edges_coverage().unwrap();
        assert_eq!((cov.edges_hit, cov.edges_total), (500, 65_536));
        assert_eq!(mgr.item_geometry().unwrap().pend_fav, 30);

        // Zero denominators must return None instead of NaN/Inf
        assert!(UserStatsValue::Ratio(5, 0).stats_div(1).is_none());
        assert!(UserStatsValue::Number(5).stats_div(0).is_none());
        assert!(
            UserStatsValue::Ratio(5, 0)
                .stats_add(&UserStatsValue::Ratio(1, 10))
                .is_none()
        );
        assert!(
            UserStatsValue::Ratio(5, 0)
                .stats_max(&UserStatsValue::Ratio(1, 10))
                .is_none()
        );
    }

    #[test]
    fn test_timed_stats_ignores_non_finite_and_backwards_time() {
        let mut timed = TimedStats::new(Duration::from_secs(60));
        timed.add(Duration::from_secs(10), f64::NAN);
        timed.add(Duration::from_secs(10), f64::INFINITY);
        assert!(timed.series.is_empty());

        timed.add(Duration::from_secs(10), 1.0);
        timed.add(Duration::from_secs(20), 2.0);
        // Earlier timestamp must not wipe existing points
        timed.add(Duration::from_secs(5), 3.0);
        assert_eq!(timed.series.len(), 3);
    }
}
