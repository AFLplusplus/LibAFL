//! Client statistics manager

use alloc::{borrow::Cow, string::String, vec::Vec};
use core::time::Duration;

use hashbrown::HashMap;
use libafl_bolts::{ClientId, Error, current_time, format_duration};

use super::{
    ClientStats, EdgeCoverage, ItemGeometry, ProcessTiming,
    user_stats::{
        TAG_AFL_STATS_IMPORTED, TAG_AFL_STATS_OWN_FINDS, TAG_AFL_STATS_PENDING,
        TAG_AFL_STATS_PENDING_FAV, TAG_AFL_STATS_PENDING_FAVORED, TAG_CALIBRATE_STABILITY,
        UserStatsValue,
    },
};

/// Manager of all client's statistics
#[derive(Debug)]
pub struct ClientStatsManager {
    sorted_client_ids: Vec<ClientId>,
    client_stats: HashMap<ClientId, ClientStats>,
    /// Aggregated user stats value.
    ///
    /// This map is updated by event manager, and is read by monitors to display user-defined stats.
    pub(super) cached_aggregated_user_stats: HashMap<Cow<'static, str>, UserStatsValue>,
    /// Cached global stats.
    ///
    /// This will be erased to `None` every time a client is updated with crucial stats.
    cached_global_stats: Option<GlobalStats>,
    start_time: Duration,
}

impl ClientStatsManager {
    /// Create a new client stats manager
    #[must_use]
    pub fn new() -> Self {
        Self {
            sorted_client_ids: Vec::new(),
            client_stats: HashMap::new(),
            cached_aggregated_user_stats: HashMap::new(),
            cached_global_stats: None,
            start_time: current_time(),
        }
    }

    /// Get all client stats
    #[must_use]
    pub fn client_stats(&self) -> &HashMap<ClientId, ClientStats> {
        &self.client_stats
    }

    /// Get sorted client ids
    #[must_use]
    pub fn client_ids_sorted(&self) -> &[ClientId] {
        &self.sorted_client_ids
    }

    /// Get client with `client_id`
    pub fn get(&self, client_id: ClientId) -> Result<&ClientStats, Error> {
        self.client_stats
            .get(&client_id)
            .ok_or_else(|| Error::key_not_found(format!("Client id {client_id:#?} not found")))
    }

    /// The client monitor for a specific id, creating new if it doesn't exist
    pub fn client_stats_insert(&mut self, client_id: ClientId) -> Result<(), Error> {
        self.update_or_insert_client_stats(client_id, |_| ());
        Ok(())
    }

    /// Ensure `client_id` exists and is enabled, then apply `update` in a single map lookup.
    pub(crate) fn update_or_insert_client_stats<T, F: FnOnce(&mut ClientStats) -> T>(
        &mut self,
        client_id: ClientId,
        update: F,
    ) -> T {
        let mut inserted = false;
        let stat = self.client_stats.entry(client_id).or_insert_with(|| {
            inserted = true;
            let timestamp = current_time();
            ClientStats {
                enabled: true,
                last_window_time: timestamp,
                start_time: timestamp,
                ..ClientStats::default()
            }
        });
        if inserted {
            self.cached_global_stats = None;
            if self
                .sorted_client_ids
                .last()
                .is_none_or(|last| *last < client_id)
            {
                self.sorted_client_ids.push(client_id);
            } else if let Err(idx) = self.sorted_client_ids.binary_search(&client_id) {
                self.sorted_client_ids.insert(idx, client_id);
            }
        }
        stat.clear_stats_status();
        if !stat.enabled {
            let timestamp = current_time();
            stat.start_time = timestamp;
            stat.last_window_time = timestamp;
            stat.enabled = true;
            stat.stats_status.basic_stats_updated = true;
        }
        let res = update(stat);
        if stat.stats_status.basic_stats_updated {
            self.cached_global_stats = None;
        }
        res
    }

    /// Update sepecific client stats.
    ///
    /// This will potentially clear the global stats cache.
    pub fn update_client_stats_for<T, F: FnOnce(&mut ClientStats) -> T>(
        &mut self,
        client_id: ClientId,
        update: F,
    ) -> Result<T, Error> {
        if let Some(stat) = self.client_stats.get_mut(&client_id) {
            stat.clear_stats_status();
            let res = update(stat);
            if stat.stats_status.basic_stats_updated {
                self.cached_global_stats = None;
            }
            Ok(res)
        } else {
            Err(Error::key_not_found(format!(
                "Client id {client_id:#?} not found!"
            )))
        }
    }

    /// Update all client stats. This will clear all previous client stats, and fill in the new client stats.
    ///
    /// This will clear global stats cache.
    pub fn update_all_client_stats(&mut self, new_client_stats: HashMap<ClientId, ClientStats>) {
        self.client_stats = new_client_stats;
        self.sorted_client_ids = self.client_stats.keys().copied().collect();
        self.sorted_client_ids.sort_unstable();
        self.cached_global_stats = None;
    }

    /// Get immutable reference to client stats
    pub fn client_stats_for(&self, client_id: ClientId) -> Result<&ClientStats, Error> {
        self.client_stats
            .get(&client_id)
            .ok_or_else(|| Error::key_not_found(format!("Client id {client_id:#?} not found")))
    }

    /// Aggregate user-defined stats
    #[allow(clippy::ptr_arg)]
    pub fn aggregate(&mut self, name: &Cow<'static, str>) {
        super::user_stats::aggregate_user_stats(self, name);
    }

    /// Get aggregated user-defined stats
    #[must_use]
    pub fn aggregated(&self) -> &HashMap<Cow<'static, str>, UserStatsValue> {
        &self.cached_aggregated_user_stats
    }
    /// Time this fuzzing run stated
    #[must_use]
    pub fn start_time(&self) -> Duration {
        self.start_time
    }

    /// Time this fuzzing run stated
    pub fn set_start_time(&mut self, time: Duration) {
        self.start_time = time;
    }

    /// Get global stats.
    ///
    /// This global stats will be cached until the underlined client stats are modified.
    pub fn global_stats(&mut self) -> &GlobalStats {
        let global_stats = self.cached_global_stats.get_or_insert_with(|| {
            let mut stats = GlobalStats::default();
            for client in self.client_stats.values() {
                if client.enabled {
                    stats.client_stats_count += 1;
                }
                stats.corpus_size += client.corpus_size;
                stats.objective_size += client.objective_size;
                stats.total_execs += client.executions;
            }
            stats
        });

        // Time-related data are always re-computed, since it is related with current time.
        let cur_time = current_time();
        global_stats.run_time = cur_time.saturating_sub(self.start_time);
        global_stats.run_time_pretty = format_duration(&global_stats.run_time);
        global_stats.execs_per_sec = self.client_stats.values().fold(0.0, |acc, client| {
            acc + client.execs_per_sec_cached(cur_time)
        });
        global_stats.execs_per_sec_pretty = super::prettify_float(global_stats.execs_per_sec);

        global_stats
    }

    /// Get process timing. `execs_per_sec_pretty` could be retrieved from `GlobalStats`.
    #[must_use]
    pub fn process_timing(&self, execs_per_sec_pretty: String, total_execs: u64) -> ProcessTiming {
        let mut total_process_timing = ProcessTiming::new();
        total_process_timing.exec_speed = execs_per_sec_pretty;
        total_process_timing.total_execs = total_execs;
        if !self.client_stats().is_empty() {
            let mut new_path_time = Duration::default();
            let mut new_objectives_time = Duration::default();
            for (_, stat) in self
                .client_stats()
                .iter()
                .filter(|(_, client)| client.enabled())
            {
                new_path_time = stat.last_corpus_time().max(new_path_time);
                new_objectives_time = stat.last_objective_time().max(new_objectives_time);
            }
            if new_path_time > self.start_time() {
                total_process_timing.last_new_entry = current_time().saturating_sub(new_path_time);
            }
            if new_objectives_time > self.start_time() {
                total_process_timing.last_saved_solution =
                    current_time().saturating_sub(new_objectives_time);
            }
        }
        total_process_timing
    }

    /// Get max edges coverage of all clients
    #[must_use]
    pub fn edges_coverage(&self) -> Option<EdgeCoverage> {
        self.client_stats()
            .values()
            .filter(|client| client.enabled())
            .filter_map(ClientStats::edges_coverage)
            .max_by(|a, b| match (a.edges_total == 0, b.edges_total == 0) {
                (true, true) => a.edges_hit.cmp(&b.edges_hit),
                (true, false) => core::cmp::Ordering::Less,
                (false, true) => core::cmp::Ordering::Greater,
                (false, false) => (u128::from(a.edges_hit) * u128::from(b.edges_total))
                    .cmp(&(u128::from(b.edges_hit) * u128::from(a.edges_total)))
                    .then_with(|| a.edges_hit.cmp(&b.edges_hit)),
            })
    }

    /// Get item geometry
    #[expect(clippy::cast_precision_loss)]
    #[must_use]
    pub fn item_geometry(&self) -> Option<ItemGeometry> {
        let mut total_item_geometry = ItemGeometry::new();
        if self.client_stats.is_empty() {
            // If we have no clients, we have no stats
            return None;
        }
        let mut ratio_a: u64 = 0;
        let mut ratio_b: u64 = 0;
        let mut has_stats = false;

        for client in self.client_stats().values().filter(|c| c.enabled()) {
            let mut saw_stability = false;
            for stat in client.user_stats.values() {
                match stat.tag() {
                    Some(TAG_AFL_STATS_PENDING) => {
                        total_item_geometry.pending += stat.value().as_u64().unwrap_or_default();
                        has_stats = true;
                    }
                    Some(TAG_AFL_STATS_PENDING_FAV | TAG_AFL_STATS_PENDING_FAVORED) => {
                        total_item_geometry.pend_fav += stat.value().as_u64().unwrap_or_default();
                        has_stats = true;
                    }
                    Some(TAG_AFL_STATS_OWN_FINDS) => {
                        total_item_geometry.own_finds += stat.value().as_u64().unwrap_or_default();
                        has_stats = true;
                    }
                    Some(TAG_AFL_STATS_IMPORTED) => {
                        total_item_geometry.imported += stat.value().as_u64().unwrap_or_default();
                        has_stats = true;
                    }
                    Some(TAG_CALIBRATE_STABILITY) if !saw_stability => {
                        saw_stability = true;
                        if let UserStatsValue::Ratio(a, b) = stat.value()
                            && *b != 0
                        {
                            ratio_a += a;
                            ratio_b += b;
                            has_stats = true;
                        }
                    }
                    _ => {}
                }
            }
        }

        if !has_stats {
            return None;
        }

        total_item_geometry.stability = if ratio_b == 0 {
            None
        } else {
            Some((ratio_a as f64) / (ratio_b as f64))
        };

        Some(total_item_geometry)
    }
}

impl Default for ClientStatsManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Global statistics which aggregates client stats.
#[derive(Debug, Default)]
pub struct GlobalStats {
    /// Run time since started
    pub run_time: Duration,
    /// Run time since started
    pub run_time_pretty: String,
    /// Count the number of enabled client stats
    pub client_stats_count: usize,
    /// Amount of elements in the corpus (combined for all children)
    pub corpus_size: u64,
    /// Amount of elements in the objectives (combined for all children)
    pub objective_size: u64,
    /// Total executions
    pub total_execs: u64,
    /// Executions per second
    pub execs_per_sec: f64,
    /// Executions per second
    pub execs_per_sec_pretty: String,
}
