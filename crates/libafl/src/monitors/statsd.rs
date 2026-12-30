//! StatsD monitor.
//!
//! This roughly corresponds to the [AFL++'s rpc_statsd](https://github.com/AFLplusplus/AFLplusplus/blob/stable/docs/rpc_statsd.md),
//! so you could view such documentation for detailed information.
//!
//! StatsD monitor is useful when you have multiple fuzzing instances, and this monitor
//! could help visualizing the aggregated fuzzing statistics with serveral third-party
//! statsd-related tools.

// Use this since clippy thinks we should use `StatsD` instead of StatsD.
#![allow(clippy::doc_markdown)]

use alloc::{
    borrow::Cow,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use std::net::UdpSocket;

use cadence::{BufferedUdpMetricSink, Gauged, QueuingMetricSink, StatsdClient};
use libafl_bolts::{ClientId, Error, current_time};

use super::{
    Monitor,
    stats::{ClientStatsManager, EdgeCoverage, manager::GlobalStats, user_stats::TAG_CORE_ID},
};

const METRIC_PREFIX: &str = "fuzzing";

struct MetricNames {
    execs_done: &'static str,
    execs_per_sec: &'static str,
    corpus_count: &'static str,
    corpus_found: &'static str,
    corpus_imported: &'static str,
    stability: &'static str,
    pending_favs: &'static str,
    pending_total: &'static str,
    saved_solutions: &'static str,
    edges_found: &'static str,
    map_density: &'static str,
}

const GLOBAL_METRICS: MetricNames = MetricNames {
    execs_done: "execs_done",
    execs_per_sec: "execs_per_sec",
    corpus_count: "corpus_count",
    corpus_found: "corpus_found",
    corpus_imported: "corpus_imported",
    stability: "stability",
    pending_favs: "pending_favs",
    pending_total: "pending_total",
    saved_solutions: "saved_solutions",
    edges_found: "edges_found",
    map_density: "map_density",
};

const CLIENT_METRICS: MetricNames = MetricNames {
    execs_done: "client.execs_done",
    execs_per_sec: "client.execs_per_sec",
    corpus_count: "client.corpus_count",
    corpus_found: "client.corpus_found",
    corpus_imported: "client.corpus_imported",
    stability: "client.stability",
    pending_favs: "client.pending_favs",
    pending_total: "client.pending_total",
    saved_solutions: "client.saved_solutions",
    edges_found: "client.edges_found",
    map_density: "client.map_density",
};

/// Flavor of StatsD tag
#[derive(Debug, Clone)]
pub enum StatsdMonitorTagFlavor {
    /// [Datadog](https://docs.datadoghq.com/developers/dogstatsd/) style tag
    DogStatsd {
        /// Identifier to distinguish this fuzzing instance with others.
        tag_identifier: Cow<'static, str>,
        /// Other custom tags (key, value) pairs.
        ///
        /// Key should not be one of "afl_version", "banner", "instance", "job"
        /// and "type", which are reserved for internal usage.
        custom_tags: Vec<(Cow<'static, str>, Cow<'static, str>)>,
    },
    /// No tag
    None,
}

impl Default for StatsdMonitorTagFlavor {
    fn default() -> Self {
        Self::DogStatsd {
            tag_identifier: "default".into(),
            custom_tags: vec![],
        }
    }
}

/// StatsD monitor
#[derive(Debug)]
pub struct StatsdMonitor {
    target_host: String,
    target_port: u16,
    tag_flavor: StatsdMonitorTagFlavor,
    statsd_client: Option<Arc<StatsdClient>>,
    enable_per_client_stats: bool,
}

impl StatsdMonitor {
    /// Create a new StatsD monitor, which sends metrics to server
    /// specified by `target_host` and `target_port` via UDP.
    ///
    /// If that server is down, this monitor will just do nothing and will
    /// not crash or throw, so use this freely. :)
    #[must_use]
    pub fn new(target_host: String, target_port: u16, tag_flavor: StatsdMonitorTagFlavor) -> Self {
        Self {
            target_host,
            target_port,
            tag_flavor,
            statsd_client: None,
            enable_per_client_stats: false,
        }
    }

    /// Set if we want to report per-client metrics (default: false)
    #[must_use]
    pub fn with_per_client_stats(mut self, enable_per_client_stats: bool) -> Self {
        self.enable_per_client_stats = enable_per_client_stats;
        self
    }

    // Call this method if self.statsd_client is None.
    fn setup_statsd_client(&mut self) {
        // This code follows https://docs.rs/cadence/latest/cadence/#queuing-asynchronous-metric-sink,
        // which is the preferred way to use Cadence in production.
        //
        // For anyone maintaining this module, please carefully read that section.

        let socket = match UdpSocket::bind("0.0.0.0:0") {
            Ok(socket) => socket,
            Err(err) => {
                log::warn!("Statsd monitor failed to bind UDP socket: {err:?}");
                return;
            }
        };
        if let Err(err) = socket.set_nonblocking(true) {
            log::warn!("Statsd monitor failed to set nonblocking mode: {err:?}");
            return;
        }

        let Ok(udp_sink) =
            BufferedUdpMetricSink::from((self.target_host.as_str(), self.target_port), socket)
        else {
            log::warn!(
                "Statsd monitor failed to connect target host {}:{}",
                self.target_host,
                self.target_port
            );
            return;
        };
        let queuing_sink = QueuingMetricSink::builder()
            .with_error_handler(|e| {
                log::warn!("Statsd monitor failed to send to target host: {e:?}");
            })
            .build(udp_sink);
        let mut client_builder = StatsdClient::builder(METRIC_PREFIX, queuing_sink);
        if let StatsdMonitorTagFlavor::DogStatsd {
            tag_identifier,
            custom_tags,
        } = &self.tag_flavor
        {
            client_builder = client_builder
                .with_tag("banner", tag_identifier.as_ref())
                .with_tag("afl_version", env!("CARGO_PKG_VERSION"));
            for (tag_key, tag_value) in custom_tags {
                client_builder = client_builder.with_tag(tag_key.as_ref(), tag_value.as_ref());
            }
        }
        let client = client_builder.build();
        self.statsd_client = Some(Arc::new(client));
    }

    #[expect(clippy::cast_precision_loss)]
    #[expect(clippy::too_many_arguments)]
    fn send_metrics(
        client: &StatsdClient,
        names: &MetricNames,
        total_execs: u64,
        execs_per_sec: f64,
        corpus_size: u64,
        own_finds: u64,
        imported: u64,
        stability: Option<f64>,
        pend_fav: u64,
        pending: u64,
        objective_size: u64,
        edges_coverage: Option<&EdgeCoverage>,
        extra_tags: &[(&str, &str)],
    ) -> Option<()> {
        let send_gauge = |metric: &str, val: f64| -> Option<()> {
            let mut gauge = client.gauge_with_tags(metric, val);
            for (k, v) in extra_tags {
                gauge = gauge.with_tag(k, v);
            }
            if let Err(err) = gauge.try_send() {
                log::warn!("Statsd monitor failed to enqueue metric {metric}: {err:?}");
                return None;
            }
            Some(())
        };

        send_gauge(names.execs_done, total_execs as f64)?;
        send_gauge(names.execs_per_sec, execs_per_sec)?;
        send_gauge(names.corpus_count, corpus_size as f64)?;
        send_gauge(names.corpus_found, own_finds as f64)?;
        send_gauge(names.corpus_imported, imported as f64)?;
        if let Some(stability) = stability {
            send_gauge(names.stability, stability)?;
        }
        send_gauge(names.pending_favs, pend_fav as f64)?;
        send_gauge(names.pending_total, pending as f64)?;
        send_gauge(names.saved_solutions, objective_size as f64)?;
        if let Some(coverage) = edges_coverage {
            send_gauge(names.edges_found, coverage.edges_hit as f64)?;
            let density = if coverage.edges_total == 0 {
                0.0
            } else {
                (coverage.edges_hit as f64) / (coverage.edges_total as f64)
            };
            send_gauge(names.map_density, density)?;
        }
        Some(())
    }

    fn try_display(&mut self, client_stats_manager: &mut ClientStatsManager) -> Option<()> {
        if self.statsd_client.is_none() {
            self.setup_statsd_client();
        }

        let Some(statsd_client) = &mut self.statsd_client else {
            // The client still cannot be built. Then we do nothing.
            return Some(());
        };

        // Report Global Stats
        let GlobalStats {
            total_execs,
            execs_per_sec,
            corpus_size,
            objective_size,
            ..
        } = client_stats_manager.global_stats();
        let total_execs = *total_execs;
        let execs_per_sec = *execs_per_sec;
        let corpus_size = *corpus_size;
        let objective_size = *objective_size;
        let (pending, pend_fav, own_finds, imported, stability) =
            if let Some(item_geometry) = client_stats_manager.item_geometry() {
                (
                    item_geometry.pending,
                    item_geometry.pend_fav,
                    item_geometry.own_finds,
                    item_geometry.imported,
                    item_geometry.stability,
                )
            } else {
                (0, 0, 0, 0, None)
            };
        let edges_coverage = client_stats_manager.edges_coverage();

        Self::send_metrics(
            statsd_client,
            &GLOBAL_METRICS,
            total_execs,
            execs_per_sec,
            corpus_size,
            own_finds,
            imported,
            stability,
            pend_fav,
            pending,
            objective_size,
            edges_coverage.as_ref(),
            &[],
        )?;

        // Report Per-Client Stats if enabled
        if self.enable_per_client_stats {
            let now = current_time();
            for (client_id, client) in client_stats_manager
                .client_stats()
                .iter()
                .filter(|(_, c)| c.enabled())
            {
                let core_id_str = client
                    .user_stats_by_tag(TAG_CORE_ID)
                    .next()
                    .map_or_else(|| "unknown".to_string(), |s| s.value().to_string());

                let client_id_str = client_id.0.to_string();

                let tags = [
                    ("client_id", client_id_str.as_str()),
                    ("core_id", core_id_str.as_str()),
                ];

                let execs = client.executions();
                let client_execs_per_sec = client.execs_per_sec_cached(now);
                let client_edges_coverage = client.edges_coverage();

                let corpus_size = client.corpus_size();
                let objective_size = client.objective_size();
                let (pend_fav, pending, own_finds, imported, stability) =
                    if let Some(item_geometry) = client.item_geometry() {
                        (
                            item_geometry.pend_fav,
                            item_geometry.pending,
                            item_geometry.own_finds,
                            item_geometry.imported,
                            item_geometry.stability,
                        )
                    } else {
                        (0, 0, 0, 0, None)
                    };

                Self::send_metrics(
                    statsd_client,
                    &CLIENT_METRICS,
                    execs,
                    client_execs_per_sec,
                    corpus_size,
                    own_finds,
                    imported,
                    stability,
                    pend_fav,
                    pending,
                    objective_size,
                    client_edges_coverage.as_ref(),
                    &tags,
                )?;
            }
        }

        Some(())
    }
}

impl Monitor for StatsdMonitor {
    fn display(
        &mut self,
        client_stats_manager: &mut ClientStatsManager,
        _event_msg: &str,
        _sender_id: ClientId,
    ) -> Result<(), Error> {
        if self.try_display(client_stats_manager).is_none() {
            // The client failed to send metrics, which means the server is down
            // or something else happened. We then de-initialize the client, and
            // when the `display` is called next time, it will be re-initialized
            // and try to connect the server then.
            self.statsd_client = None;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use alloc::{borrow::Cow, string::String};
    use core::time::Duration;
    use std::net::UdpSocket;

    use libafl_bolts::ClientId;

    use super::{StatsdMonitor, StatsdMonitorTagFlavor};
    use crate::monitors::{
        Monitor,
        stats::{AggregatorOps, ClientStatsManager, TAG_MAP, UserStats, UserStatsValue},
    };

    #[test]
    fn test_statsd_per_client_edges_not_global() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        server
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();

        let mut mgr = ClientStatsManager::new();
        mgr.update_or_insert_client_stats(ClientId(0), |c| {
            c.update_user_stats(
                Cow::Borrowed("edges"),
                UserStats::with_tag(UserStatsValue::Ratio(10, 100), AggregatorOps::None, TAG_MAP),
            );
        });
        mgr.update_or_insert_client_stats(ClientId(1), |c| {
            c.update_user_stats(
                Cow::Borrowed("edges"),
                UserStats::with_tag(UserStatsValue::Ratio(80, 100), AggregatorOps::None, TAG_MAP),
            );
        });

        let mut mon = StatsdMonitor::new(
            String::from("127.0.0.1"),
            port,
            StatsdMonitorTagFlavor::None,
        )
        .with_per_client_stats(true);
        mon.display(&mut mgr, "Test", ClientId(0)).unwrap();
        // Drop flushes the cadence QueuingMetricSink + BufferedUdpMetricSink
        drop(mon);

        let mut received = String::new();
        let mut buf = [0u8; 4096];
        while let Ok(n) = server.recv(&mut buf) {
            received.push_str(&String::from_utf8_lossy(&buf[..n]));
        }

        assert!(
            received.contains("fuzzing.edges_found:80|g"),
            "missing global edges_found=80 in:\n{received}"
        );
        assert!(
            received.contains("fuzzing.client.edges_found:10|g"),
            "client 0 must report its own edges_found=10, not global 80:\n{received}"
        );
        assert!(
            received.contains("fuzzing.client.edges_found:80|g"),
            "client 1 must report its own edges_found=80:\n{received}"
        );
    }
}
