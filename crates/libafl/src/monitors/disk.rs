//! Monitors that log to disk using different formats like `JSON` and `TOML`.

use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use core::{fmt::Write as _, time::Duration};
use std::{
    fs::{self, OpenOptions},
    io::{BufWriter, Write as _},
    path::PathBuf,
};

use hashbrown::HashMap;
use libafl_bolts::{ClientId, Error, current_time};
use serde::Serialize;

use crate::monitors::{
    Monitor,
    stats::{ClientStats, ClientStatsManager},
};

/// Wrap a monitor and log the current state of the monitor into a Toml file.
#[derive(Debug, Clone)]
pub struct OnDiskTomlMonitor {
    filename: PathBuf,
    last_update: Option<Duration>,
    update_interval: Duration,
}

fn format_toml_key(key: &str) -> Result<String, Error> {
    let sanitized: String = key
        .chars()
        .map(|c| if c.is_whitespace() { '_' } else { c })
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    if sanitized.is_empty() {
        serde_json::to_string(key).map_err(|err| Error::serialize(err.to_string()))
    } else {
        Ok(sanitized)
    }
}

impl Monitor for OnDiskTomlMonitor {
    fn display(
        &mut self,
        client_stats_manager: &mut ClientStatsManager,
        _event_msg: &str,
        _sender_id: ClientId,
    ) -> Result<(), Error> {
        let cur_time = current_time();

        if self
            .last_update
            .is_none_or(|last| cur_time.saturating_sub(last) >= self.update_interval)
        {
            let global_stats = client_stats_manager.global_stats();
            let run_time_escaped = serde_json::to_string(&global_stats.run_time_pretty)
                .map_err(|err| Error::serialize(err.to_string()))?;

            let mut buf = String::with_capacity(256);
            write!(
                buf,
                "# This Toml is generated using the OnDiskMonitor component of LibAFL

[global]
run_time = {run_time_escaped}
clients = {}
corpus = {}
objectives = {}
executions = {}
exec_sec = {}
",
                global_stats.client_stats_count,
                global_stats.corpus_size,
                global_stats.objective_size,
                global_stats.total_execs,
                global_stats.execs_per_sec
            )
            .unwrap();

            for &client_id in client_stats_manager.client_ids_sorted() {
                let client = client_stats_manager.client_stats_for(client_id)?;
                let exec_sec = client.execs_per_sec_cached(cur_time);

                write!(
                    buf,
                    "
[client_{}]
corpus = {}
objectives = {}
executions = {}
exec_sec = {}
",
                    client_id.0,
                    client.corpus_size(),
                    client.objective_size(),
                    client.executions(),
                    exec_sec
                )
                .unwrap();

                let mut user_stats: Vec<(&str, _)> = client
                    .user_stats()
                    .iter()
                    .map(|(k, v)| (k.as_ref(), v))
                    .collect();
                user_stats.sort_unstable_by_key(|(k, _)| *k);

                for (key, val) in user_stats {
                    let k = format_toml_key(key)?;
                    let escaped = serde_json::to_string(&val.to_string())
                        .map_err(|err| Error::serialize(err.to_string()))?;
                    writeln!(buf, "{k} = {escaped}").unwrap();
                }
            }

            fs::write(&self.filename, buf)?;
            self.last_update = Some(cur_time);
        }
        Ok(())
    }
}

impl OnDiskTomlMonitor {
    /// Create new [`OnDiskTomlMonitor`]
    #[must_use]
    pub fn new<P>(filename: P) -> Self
    where
        P: Into<PathBuf>,
    {
        Self::with_update_interval(filename, Duration::from_mins(1))
    }

    /// Create new [`OnDiskTomlMonitor`] with custom update interval
    #[must_use]
    pub fn with_update_interval<P>(filename: P, update_interval: Duration) -> Self
    where
        P: Into<PathBuf>,
    {
        Self {
            filename: filename.into(),
            last_update: None,
            update_interval,
        }
    }
}

impl OnDiskTomlMonitor {
    /// Create new [`OnDiskTomlMonitor`] without a base
    #[must_use]
    #[deprecated(since = "0.16.0", note = "Use new directly")]
    pub fn nop<P>(filename: P) -> Self
    where
        P: Into<PathBuf>,
    {
        Self::new(filename)
    }
}

#[derive(Serialize)]
struct JsonStatsRecord<'a> {
    run_time: Duration,
    clients: usize,
    corpus: u64,
    objectives: u64,
    executions: u64,
    exec_sec: f64,
    client_stats: &'a HashMap<ClientId, ClientStats>,
}

#[derive(Debug, Clone)]
/// Continuously appends the current statistics to a Json lines file.
pub struct OnDiskJsonMonitor<F>
where
    F: FnMut(&mut ClientStatsManager) -> bool,
{
    path: PathBuf,
    /// A function that has the current runtime as argument and decides, whether a record should be logged
    log_record: F,
}

impl<F> OnDiskJsonMonitor<F>
where
    F: FnMut(&mut ClientStatsManager) -> bool,
{
    /// Create a new [`OnDiskJsonMonitor`]
    pub fn new<P>(filename: P, log_record: F) -> Self
    where
        P: Into<PathBuf>,
    {
        let path = filename.into();

        Self { path, log_record }
    }
}

impl<F> Monitor for OnDiskJsonMonitor<F>
where
    F: FnMut(&mut ClientStatsManager) -> bool,
{
    fn display(
        &mut self,
        client_stats_manager: &mut ClientStatsManager,
        _event_msg: &str,
        _sender_id: ClientId,
    ) -> Result<(), Error> {
        if (self.log_record)(client_stats_manager) {
            let file = OpenOptions::new()
                .append(true)
                .create(true)
                .open(&self.path)?;

            let (run_time, clients, corpus, objectives, executions, exec_sec) = {
                let global_stats = client_stats_manager.global_stats();
                (
                    global_stats.run_time,
                    global_stats.client_stats_count,
                    global_stats.corpus_size,
                    global_stats.objective_size,
                    global_stats.total_execs,
                    global_stats.execs_per_sec,
                )
            };
            let record = JsonStatsRecord {
                run_time,
                clients,
                corpus,
                objectives,
                executions,
                exec_sec,
                client_stats: client_stats_manager.client_stats(),
            };
            let mut writer = BufWriter::new(file);
            serde_json::to_writer(&mut writer, &record)
                .map_err(|err| Error::serialize(err.to_string()))?;
            writeln!(writer)?;
            writer.flush()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use alloc::borrow::Cow;
    use core::time::Duration;
    use std::{env, fs, path::PathBuf};

    use libafl_bolts::ClientId;

    use super::{OnDiskJsonMonitor, OnDiskTomlMonitor};
    use crate::monitors::{
        Monitor, OnDiskJsonAggregateMonitor,
        stats::{AggregatorOps, ClientStatsManager, UserStats, UserStatsValue},
    };

    struct TempDir(PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            if let Err(err) = fs::remove_dir_all(&self.0) {
                log::warn!("Failed to clean up {}: {err}", self.0.display());
            }
        }
    }

    #[derive(serde::Deserialize)]
    struct ParsedJsonLine {
        clients: usize,
    }

    #[derive(serde::Deserialize)]
    struct ParsedAggLine {
        clients: usize,
        #[serde(rename = "///")]
        slash_stat: UserStatsValue,
    }

    #[test]
    fn test_on_disk_monitors_format_and_error_propagation() {
        let dir = env::temp_dir().join(format!(
            "libafl_disk_mon_test_{}_{}",
            std::process::id(),
            libafl_bolts::current_time().as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let _guard = TempDir(dir.clone());

        let mut mgr = ClientStatsManager::new();
        mgr.update_or_insert_client_stats(ClientId(0), |c| {
            c.update_user_stats(
                Cow::Borrowed("path stat"),
                UserStats::new(
                    UserStatsValue::String(Cow::Borrowed("C:\\dir\\\"quoted\"\nline2")),
                    AggregatorOps::None,
                ),
            );
            c.update_user_stats(
                Cow::Borrowed("///"),
                UserStats::new(UserStatsValue::Number(7), AggregatorOps::Sum),
            );
        });
        mgr.aggregate(&Cow::Borrowed("///"));

        // OnDiskTomlMonitor escapes values and falls back to quoted keys for punctuation-only names
        let toml_path = dir.join("stats.toml");
        let mut toml_mon = OnDiskTomlMonitor::with_update_interval(&toml_path, Duration::ZERO);
        toml_mon.display(&mut mgr, "Test", ClientId(0)).unwrap();
        let toml_text = fs::read_to_string(&toml_path).unwrap();
        assert!(toml_text.contains("path_stat = \"C:\\\\dir\\\\\\\"quoted\\\"\\nline2\""));
        assert!(toml_text.contains("\"///\" = \"7\""));

        // OnDiskJsonMonitor emits valid JSONL
        let json_path = dir.join("stats.jsonl");
        let mut json_mon = OnDiskJsonMonitor::new(&json_path, |_| true);
        json_mon.display(&mut mgr, "Test", ClientId(0)).unwrap();
        let json_line = fs::read_to_string(&json_path).unwrap();
        let parsed: ParsedJsonLine = serde_json::from_str(json_line.trim()).unwrap();
        assert_eq!(parsed.clients, 1);

        // OnDiskJsonAggregateMonitor flattens aggregated stats into valid JSONL
        let agg_path = dir.join("agg.jsonl");
        let mut agg_mon = OnDiskJsonAggregateMonitor::with_interval(&agg_path, Duration::ZERO);
        agg_mon.display(&mut mgr, "Test", ClientId(0)).unwrap();
        let agg_line = fs::read_to_string(&agg_path).unwrap();
        let parsed: ParsedAggLine = serde_json::from_str(agg_line.trim()).unwrap();
        assert_eq!(parsed.clients, 1);
        assert_eq!(parsed.slash_stat.as_u64(), Some(7));

        // Missing parent directory returns Err instead of panicking
        let missing = dir.join("nonexistent_dir").join("out");
        assert!(
            OnDiskTomlMonitor::with_update_interval(&missing, Duration::ZERO)
                .display(&mut mgr, "Test", ClientId(0))
                .is_err()
        );
        assert!(
            OnDiskJsonMonitor::new(&missing, |_| true)
                .display(&mut mgr, "Test", ClientId(0))
                .is_err()
        );
        assert!(
            OnDiskJsonAggregateMonitor::with_interval(&missing, Duration::ZERO)
                .display(&mut mgr, "Test", ClientId(0))
                .is_err()
        );
    }
}
