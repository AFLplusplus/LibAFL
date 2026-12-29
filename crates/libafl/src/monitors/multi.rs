//! The [`MultiMonitor`] displays both cumulative and per-client stats.

use alloc::string::String;
use core::fmt::{Debug, Formatter, Write};

use libafl_bolts::{ClientId, Error, current_time};

use crate::monitors::{
    Monitor,
    stats::{ClientStatsManager, prettify_float},
    write_sorted_stats,
};

/// Tracking monitor during fuzzing and display both per-client and cumulative info.
#[derive(Clone)]
pub struct MultiMonitor<F>
where
    F: FnMut(&str),
{
    print_fn: F,
    pizza_mode: bool,
}

impl<F> Debug for MultiMonitor<F>
where
    F: FnMut(&str),
{
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MultiMonitor").finish_non_exhaustive()
    }
}

impl<F> Monitor for MultiMonitor<F>
where
    F: FnMut(&str),
{
    fn display(
        &mut self,
        client_stats_manager: &mut ClientStatsManager,
        event_msg: &str,
        sender_id: ClientId,
    ) -> Result<(), Error> {
        client_stats_manager.client_stats_insert(sender_id)?;
        let global_stats = client_stats_manager.global_stats();

        let sender_digits = sender_id.0.checked_ilog10().unwrap_or(0) as usize + 1;
        let pad = 13usize.saturating_sub(event_msg.len() + 1 + sender_digits);

        let mut global_fmt = String::with_capacity(160);
        write!(global_fmt, "[{event_msg}{:pad$} #{}]  ", "", sender_id.0).unwrap();
        let prefix_len = global_fmt.len();
        if self.pizza_mode {
            write!(
                global_fmt,
                "(GLOBAL) time to bake: {}, customers: {}, pizzas: {}, deliveries: {}, doughs: {}, p/s: {}, Pineapple pizzas: 0",
                global_stats.run_time_pretty,
                global_stats.client_stats_count,
                global_stats.corpus_size,
                global_stats.objective_size,
                global_stats.total_execs,
                global_stats.execs_per_sec_pretty
            )
            .unwrap();
        } else {
            write!(
                global_fmt,
                "(GLOBAL) run time: {}, clients: {}, corpus: {}, objectives: {}, executions: {}, exec/sec: {}",
                global_stats.run_time_pretty,
                global_stats.client_stats_count,
                global_stats.corpus_size,
                global_stats.objective_size,
                global_stats.total_execs,
                global_stats.execs_per_sec_pretty
            )
            .unwrap();
        }
        write_sorted_stats(&mut global_fmt, client_stats_manager.aggregated());
        (self.print_fn)(&global_fmt);

        let cur_time = current_time();
        let client = client_stats_manager.client_stats_for(sender_id)?;
        let exec_sec_val = prettify_float(client.execs_per_sec_cached(cur_time));

        let mut fmt = String::with_capacity(128);
        if self.pizza_mode {
            write!(
                fmt,
                "{:prefix_len$}(CUSTOMER) pizzas: {}, deliveries: {}, doughs: {}, p/s: {}",
                "",
                client.corpus_size(),
                client.objective_size(),
                client.executions(),
                exec_sec_val
            )
            .unwrap();
        } else {
            write!(
                fmt,
                "{:prefix_len$}(CLIENT) corpus: {}, objectives: {}, executions: {}, exec/sec: {}",
                "",
                client.corpus_size(),
                client.objective_size(),
                client.executions(),
                exec_sec_val
            )
            .unwrap();
        }
        write_sorted_stats(&mut fmt, client.user_stats());
        (self.print_fn)(&fmt);

        // Only print the sender's perf monitor on PerfMonitor events once data is recorded.
        #[cfg(feature = "introspection")]
        if event_msg.contains("PerfMonitor") && client.introspection_stats.elapsed_cycles() > 0 {
            let (client_header, cycles_label) = if self.pizza_mode {
                ("Customer", "pizzas baked")
            } else {
                ("Client", "cycles")
            };
            let perf_fmt = format!(
                "{client_header} {:03}:\n{}\n  {cycles_label}: {}",
                sender_id.0,
                client.introspection_stats,
                client.executions()
            );
            (self.print_fn)(&perf_fmt);
        }
        Ok(())
    }
}

impl<F> MultiMonitor<F>
where
    F: FnMut(&str),
{
    /// Creates the monitor, using the `current_time` as `start_time`.
    pub fn new(print_fn: F) -> Self {
        Self {
            print_fn,
            pizza_mode: crate::monitors::pizza_is_served(),
        }
    }

    /// Adds pineapple.
    pub fn add_pineapple(&mut self) {
        self.pizza_mode = false;
    }
}
