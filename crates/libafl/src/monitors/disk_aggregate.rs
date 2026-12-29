//! Monitors that log aggregated stats to disk.

use alloc::{borrow::Cow, string::ToString};
use core::{
    fmt::{Debug, Formatter},
    time::Duration,
};
use std::{
    fs::OpenOptions,
    io::{BufWriter, Write},
    path::PathBuf,
};

use hashbrown::HashMap;
use libafl_bolts::{ClientId, Error, current_time};
use serde::Serialize;

use crate::monitors::{
    Monitor,
    stats::{ClientStatsManager, UserStatsValue},
};

#[derive(Serialize)]
struct JsonAggregateRecord<'a> {
    run_time: u64,
    clients: usize,
    corpus: u64,
    objectives: u64,
    executions: u64,
    exec_sec: f64,
    #[serde(flatten)]
    aggregated: &'a HashMap<Cow<'static, str>, UserStatsValue>,
}

/// A monitor that logs aggregated stats to a JSON file.
#[derive(Clone)]
pub struct OnDiskJsonAggregateMonitor {
    json_path: PathBuf,
    last_update: Option<Duration>,
    update_interval: Duration,
}

impl Debug for OnDiskJsonAggregateMonitor {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OnDiskJsonAggregateMonitor")
            .field("last_update", &self.last_update)
            .field("update_interval", &self.update_interval)
            .field("json_path", &self.json_path)
            .finish_non_exhaustive()
    }
}

impl Monitor for OnDiskJsonAggregateMonitor {
    fn display(
        &mut self,
        client_stats_manager: &mut ClientStatsManager,
        _event_msg: &str,
        _sender_id: ClientId,
    ) -> Result<(), Error> {
        // Write JSON stats if update interval has elapsed
        let cur_time = current_time();
        if self
            .last_update
            .is_none_or(|last| cur_time.saturating_sub(last) >= self.update_interval)
        {
            let file = OpenOptions::new()
                .append(true)
                .create(true)
                .open(&self.json_path)?;

            let (run_time, clients, corpus, objectives, executions, exec_sec) = {
                let global_stats = client_stats_manager.global_stats();
                (
                    global_stats.run_time.as_secs(),
                    global_stats.client_stats_count,
                    global_stats.corpus_size,
                    global_stats.objective_size,
                    global_stats.total_execs,
                    global_stats.execs_per_sec,
                )
            };

            let record = JsonAggregateRecord {
                run_time,
                clients,
                corpus,
                objectives,
                executions,
                exec_sec,
                aggregated: client_stats_manager.aggregated(),
            };

            let mut writer = BufWriter::new(file);
            serde_json::to_writer(&mut writer, &record)
                .map_err(|err| Error::serialize(err.to_string()))?;
            writeln!(writer)?;
            writer.flush()?;
            self.last_update = Some(cur_time);
        }
        Ok(())
    }
}

impl OnDiskJsonAggregateMonitor {
    /// Creates a new [`OnDiskJsonAggregateMonitor`]
    pub fn new<P>(json_path: P) -> Self
    where
        P: Into<PathBuf>,
    {
        Self::with_interval(json_path, Duration::from_secs(10))
    }

    /// Creates a new [`OnDiskJsonAggregateMonitor`] with custom update interval
    pub fn with_interval<P>(json_path: P, update_interval: Duration) -> Self
    where
        P: Into<PathBuf>,
    {
        Self {
            json_path: json_path.into(),
            last_update: None,
            update_interval,
        }
    }
}
