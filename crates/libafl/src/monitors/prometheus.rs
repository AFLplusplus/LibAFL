//! The [`PrometheusMonitor`] exposes fuzzer progress as a prometheus endpoint.
//!
//! ## Overview
//!
//! The client (i.e., the fuzzer) sets up an HTTP endpoint (/metrics).
//! The endpoint contains metrics such as execution rate.
//!
//! A prometheus server (can use a precompiled binary or docker) then scrapes
//! the endpoint at regular intervals (configurable via prometheus.yml file).
//!
//! ## How to use it
//!
//! Create a [`PrometheusMonitor`] and plug it into any fuzzer similar to other monitors.
//! Pair it with a [`MultiMonitor`](crate::monitors::MultiMonitor) for console output.
//! In your fuzzer:
//!
//! ```rust
//! // First, include:
//! use libafl::monitors::{MultiMonitor, PrometheusMonitor};
//!
//! // Then, create the monitor:
//! let listener = "127.0.0.1:8080"; // point prometheus to scrape here in your prometheus.yml
//! let mon = (
//!     PrometheusMonitor::new(listener),
//!     MultiMonitor::new(|s| log::info!("{s}")),
//! );
//!
//! // and finally, like with any other monitor, pass it into the event manager like so:
//! // let mgr = SimpleEventManager::new(mon);
//! ```
//!
//! When using docker, you may need to point `prometheus.yml` to the `docker0` interface or `host.docker.internal`

use alloc::{
    borrow::Cow,
    string::{String, ToString},
    sync::Arc,
};
use core::{fmt::Debug, net::SocketAddr, sync::atomic::AtomicU64, time::Duration};
use std::{net::ToSocketAddrs, sync::OnceLock};

// using axum for the HTTP server library (fast, async, modular)
use axum::{
    Router, extract::State as AxumState, http::header, response::IntoResponse, routing::get,
};
use libafl_bolts::{ClientId, Error, current_time};
// using the official rust client library for Prometheus: https://github.com/prometheus/client_rust
use prometheus_client::{
    encoding::{EncodeLabelSet, text::encode},
    metrics::{family::Family, gauge::Gauge},
    registry::Registry,
};
use tokio::net::TcpListener;

use crate::monitors::{
    Monitor,
    stats::{manager::ClientStatsManager, user_stats::UserStatsValue},
};

/// Prometheus metrics for global and each client.
#[derive(Debug, Clone, Default)]
pub struct PrometheusStats {
    corpus_count: Family<ClientLabels, Gauge>,
    objective_count: Family<ClientLabels, Gauge>,
    executions: Family<ClientLabels, Gauge>,
    exec_rate: Family<ClientLabels, Gauge<f64, AtomicU64>>,
    runtime: Family<ClientLabels, Gauge>,
    clients_count: Family<ClientLabels, Gauge>,
    custom_stat: Family<CustomStatLabels, Gauge<f64, AtomicU64>>,
}

impl PrometheusStats {
    fn init_global(&self) {
        let global = ClientLabels {
            client: Cow::from("global"),
        };
        self.corpus_count.get_or_create(&global).set(0);
        self.objective_count.get_or_create(&global).set(0);
        self.executions.get_or_create(&global).set(0);
        self.exec_rate.get_or_create(&global).set(0.0);
        self.runtime.get_or_create(&global).set(0);
        self.clients_count.get_or_create(&global).set(0);
    }
    fn record_custom_stats<'a>(
        &self,
        client_label: &ClientLabels,
        stats: impl Iterator<Item = (&'a Cow<'static, str>, &'a UserStatsValue)>,
    ) {
        let client = &client_label.client;
        for (key, val) in stats {
            #[expect(clippy::cast_precision_loss)]
            let value: f64 = match val {
                UserStatsValue::Number(n) => *n as f64,
                UserStatsValue::Float(f) => *f,
                UserStatsValue::String(_s) => 0.0,
                UserStatsValue::Ratio(a, b) => {
                    if key == "edges" {
                        self.custom_stat
                            .get_or_create(&CustomStatLabels {
                                client: client.clone(),
                                stat: Cow::Borrowed("edges_total"),
                            })
                            .set(*b as f64);
                        self.custom_stat
                            .get_or_create(&CustomStatLabels {
                                client: client.clone(),
                                stat: Cow::Borrowed("edges_hit"),
                            })
                            .set(*a as f64);
                    }
                    if *b == 0 {
                        0.0
                    } else {
                        (*a as f64 / *b as f64) * 100.0
                    }
                }
                UserStatsValue::Percent(p) => *p * 100.0,
            };
            self.custom_stat
                .get_or_create(&CustomStatLabels {
                    client: client.clone(),
                    stat: key.clone(),
                })
                .set(value);
        }
    }
}

/// Tracking monitor during fuzzing.
#[derive(Clone, Debug)]
pub struct PrometheusMonitor {
    stats: PrometheusStats,                          // unified prometheus metrics
    listener: SocketAddr,                            // server address
    runtime: Arc<OnceLock<tokio::runtime::Runtime>>, // background tokio runtime
}

fn saturating_i64(val: u64) -> i64 {
    i64::try_from(val).unwrap_or(i64::MAX)
}

impl Monitor for PrometheusMonitor {
    fn display(
        &mut self,
        client_stats_manager: &mut ClientStatsManager,
        event_msg: &str,
        sender_id: ClientId,
    ) -> Result<(), Error> {
        let _ = event_msg; // logging is handled by a paired monitor (e.g., MultiMonitor)

        let _ = self.runtime.get_or_init(|| {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .thread_name("libafl-prometheus")
                .enable_all()
                .build()
                .expect("Failed to start Prometheus tokio runtime");
            let listener = self.listener;
            let stats = self.stats.clone();
            runtime.spawn(async move {
                if let Err(err) = serve_metrics(listener, stats).await {
                    log::error!("{err:?}");
                }
            });
            runtime
        });

        client_stats_manager.client_stats_insert(sender_id)?;
        let global_stats = client_stats_manager.global_stats();
        let global = ClientLabels {
            client: Cow::Borrowed("global"),
        };

        // Global (aggregated) metrics
        self.stats
            .corpus_count
            .get_or_create(&global)
            .set(saturating_i64(global_stats.corpus_size));
        self.stats
            .objective_count
            .get_or_create(&global)
            .set(saturating_i64(global_stats.objective_size));
        self.stats
            .executions
            .get_or_create(&global)
            .set(saturating_i64(global_stats.total_execs));
        self.stats
            .exec_rate
            .get_or_create(&global)
            .set(global_stats.execs_per_sec);
        self.stats
            .runtime
            .get_or_create(&global)
            .set(saturating_i64(global_stats.run_time.as_secs()));

        let total_clients = i64::try_from(global_stats.client_stats_count).unwrap_or(i64::MAX);
        self.stats
            .clients_count
            .get_or_create(&global)
            .set(total_clients);

        self.stats
            .record_custom_stats(&global, client_stats_manager.aggregated().iter());

        // Client-specific metrics (read in place without cloning ClientStats)
        let client_label = ClientLabels {
            client: Cow::Owned(sender_id.0.to_string()),
        };
        let now = current_time();
        let client = client_stats_manager.client_stats_for(sender_id)?;
        self.stats
            .corpus_count
            .get_or_create(&client_label)
            .set(saturating_i64(client.corpus_size()));
        self.stats
            .objective_count
            .get_or_create(&client_label)
            .set(saturating_i64(client.objective_size()));
        self.stats
            .executions
            .get_or_create(&client_label)
            .set(saturating_i64(client.executions()));
        self.stats
            .exec_rate
            .get_or_create(&client_label)
            .set(client.execs_per_sec_cached(now));
        let client_run_time = now.saturating_sub(client.start_time()).as_secs();
        self.stats
            .runtime
            .get_or_create(&client_label)
            .set(saturating_i64(client_run_time));
        self.stats
            .clients_count
            .get_or_create(&client_label)
            .set(total_clients);
        self.stats.record_custom_stats(
            &client_label,
            client.user_stats().iter().map(|(k, v)| (k, v.value())),
        );
        Ok(())
    }
}

impl PrometheusMonitor {
    /// Create a new [`PrometheusMonitor`].
    /// The `listener` is the address to bind the metrics HTTP endpoint to.
    /// Pair with a [`MultiMonitor`](crate::monitors::MultiMonitor) for console output.
    pub fn new<T>(listener: T) -> Self
    where
        T: ToSocketAddrs,
    {
        let addr = listener
            .to_socket_addrs()
            .expect("Failed to resolve socket address")
            .next()
            .expect("No socket addresses resolved");
        let stats = PrometheusStats::default();
        stats.init_global();

        Self {
            stats,
            listener: addr,
            runtime: Arc::new(OnceLock::new()),
        }
    }

    /// Creates the monitor with a given `start_time`.
    #[deprecated(
        since = "0.16.0",
        note = "Please use new to create. start_time is useless here."
    )]
    pub fn with_time<T>(listener: T, _start_time: Duration) -> Self
    where
        T: ToSocketAddrs,
    {
        Self::new(listener)
    }
}

pub(crate) async fn serve_metrics(
    listener: SocketAddr,
    stats: PrometheusStats,
) -> Result<(), std::io::Error> {
    let mut registry = Registry::default();

    registry.register(
        "corpus_count",
        "Number of test cases in the corpus",
        stats.corpus_count,
    );
    registry.register(
        "objective_count",
        "Number of times the objective has been achieved (e.g., crashes)",
        stats.objective_count,
    );
    registry.register(
        "executions_total",
        "Total number of executions",
        stats.executions,
    );
    registry.register(
        "execution_rate",
        "Rate of executions per second",
        stats.exec_rate,
    );
    registry.register(
        "runtime_seconds",
        "How long the fuzzer has been running for (seconds)",
        stats.runtime,
    );
    registry.register(
        "clients_count",
        "How many clients have been spawned for the fuzzing job",
        stats.clients_count,
    );
    registry.register(
        "custom_stat",
        "A metric to contain custom stats returned by feedbacks, filterable by label",
        stats.custom_stat,
    );

    let state = State {
        registry: Arc::new(registry),
    };

    let app = Router::new()
        .route("/", get(get_root))
        .route("/metrics", get(get_metrics))
        .with_state(state);

    let listener = TcpListener::bind(&listener).await?;
    axum::serve(listener, app).await?;

    Ok(())
}

/// Labels for standard per-client metrics (corpus, executions, etc.).
#[derive(Clone, Hash, PartialEq, Eq, EncodeLabelSet, Debug)]
pub struct ClientLabels {
    /// The `sender_id` helps to differentiate between clients when multiple are spawned.
    client: Cow<'static, str>,
}

/// Labels for custom user-defined stats, adding a `stat` dimension for filtering.
#[derive(Clone, Hash, PartialEq, Eq, EncodeLabelSet, Debug)]
pub struct CustomStatLabels {
    /// The `sender_id` helps to differentiate between clients when multiple are spawned.
    client: Cow<'static, str>,
    /// The name of the custom stat (e.g. `edges`, `edges_hit`, `edges_total`).
    stat: Cow<'static, str>,
}

/// The state for this monitor.
#[derive(Clone)]
struct State {
    registry: Arc<Registry>,
}

async fn get_root() -> &'static str {
    "LibAFL Prometheus Monitor"
}

async fn get_metrics(AxumState(state): AxumState<State>) -> impl IntoResponse {
    let mut encoded = String::new();
    if let Err(err) = encode(&mut encoded, &state.registry) {
        log::error!("Failed to encode Prometheus metrics: {err}");
    }
    (
        [(
            header::CONTENT_TYPE,
            "application/openmetrics-text; version=1.0.0; charset=utf-8",
        )],
        encoded,
    )
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use core::time::Duration;
    use std::{
        io::{Read, Write},
        net::TcpStream,
        thread::sleep,
    };

    use libafl_bolts::ClientId;

    use crate::monitors::{Monitor, PrometheusMonitor, stats::ClientStatsManager};

    #[test]
    fn test_prometheus_monitor() {
        let mut client_stats = ClientStatsManager::new();
        let mut mon = PrometheusMonitor::new("127.0.0.1:18081");
        mon.display(&mut client_stats, "test", ClientId(0)).unwrap();

        let mut stream = None;
        for _ in 0..50 {
            if let Ok(s) = TcpStream::connect("127.0.0.1:18081") {
                stream = Some(s);
                break;
            }
            sleep(Duration::from_millis(20));
        }
        let mut stream = stream.expect("Failed to connect to prometheus monitor");
        stream
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();

        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();

        assert!(response.contains("executions_total"));
        assert!(response.contains("execution_rate"));
        assert!(response.contains("clients_count{client=\"global\"} 1"));
    }
}
