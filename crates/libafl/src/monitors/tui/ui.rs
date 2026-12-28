use alloc::{
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::{
    hash::{Hash, Hasher},
    time::Duration,
};
use std::sync::RwLock;

use libafl_bolts::{current_time, format_big_number};
use ratatui::{
    Frame,
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Borders, Paragraph, Tabs},
};

#[cfg(feature = "introspection")]
use super::widgets::draw_scrolled_stats;
use super::{
    layout::{split_client, split_main, split_title, split_top},
    widgets::{
        MultiTimeChartOptions, TimeChartOptions, calculate_tab_window, draw_item_geometry_text,
        draw_key_value_block, draw_logs, draw_main_block, draw_multi_time_chart,
        draw_process_timing_text, draw_time_chart, draw_user_stats,
    },
};
#[cfg(feature = "introspection")]
use crate::monitors::stats::{ClientPerfStats, PerfFeature};
use crate::monitors::{
    stats::{
        ProcessTiming, TimedStat,
        user_stats::{
            TAG_AFL_STATS_CYCLES_DONE, TAG_AFL_STATS_CYCLES_WO_FINDS, TAG_AFL_STATS_IMPORTED,
            TAG_AFL_STATS_OWN_FINDS, TAG_AFL_STATS_PENDING, TAG_AFL_STATS_PENDING_FAV,
            TAG_AFL_STATS_PENDING_FAVORED, UserStatsTag, UserStatsValue,
        },
    },
    tui::{ItemGeometry, TuiContext},
};

/// The UI for the TUI monitor
#[derive(Default, Debug)]
#[allow(clippy::struct_excessive_bools)]
pub struct TuiUi {
    title: String,
    version: String,
    enhanced_graphics: bool,
    show_logs: bool,
    client_idx: usize,
    clients: Vec<usize>,
    charts_tab_idx: usize,
    graph_data: Vec<(f64, f64)>,
    multi_graph_data: Vec<Vec<(f64, f64)>>,
    is_narrow: bool,
    logs_wrap: bool,
    /// Cached tabs for lock-free navigation
    tabs: Vec<String>,

    /// If the UI should quit
    pub should_quit: bool,
    /// If the UI should refresh
    pub(crate) should_refresh: bool,
    user_stats_scroll: usize,
    pub(crate) user_stats_page_size: usize,

    #[cfg(feature = "introspection")]
    perf_stats_scroll: usize,
    #[cfg(feature = "introspection")]
    pub(crate) perf_stats_page_size: usize,

    show_geometry: bool,
    item_geometry_scroll: usize,
    pub(crate) item_geometry_page_size: usize,

    pizza_mode: bool,
}

#[derive(Debug)]
struct GenericStats {
    labels: Vec<(Span<'static>, String)>,
}

#[derive(Debug)]
struct PreparedFrameData {
    pizza_mode: bool,
    // Overall
    generic_stats: GenericStats,
    total_timing: Option<(ProcessTiming, Duration)>,
    total_geometry: Option<ItemGeometry>,

    // Client
    client_idx: usize,
    client_generic_stats: GenericStats,
    client_timing: Option<(ProcessTiming, Duration)>,
    client_geometry: Option<ItemGeometry>,
    client_user_stats: Vec<(Span<'static>, String)>,

    // Logs
    logs: Vec<String>,

    // Charts
    tabs: Vec<String>,
    active_chart: Option<ChartKind>,

    #[cfg(feature = "introspection")]
    client_perf_stats: Vec<(Span<'static>, String)>,
}

#[derive(Debug)]
enum ChartKind {
    Single {
        name: String,
        series: Vec<TimedStat>,
        window: Duration,
        run_time: Duration,
        style: Style,
    },
    Multi {
        name: String,
        series: Vec<(String, Vec<TimedStat>, Duration, Style)>,
        run_time: Duration,
    },
}

fn hash_style(key: impl Hash) -> Style {
    const COLORS: [Color; 4] = [Color::Green, Color::Blue, Color::Magenta, Color::Cyan];
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut hasher);
    Style::default().fg(COLORS[hasher.finish() as usize % COLORS.len()])
}

fn page_last_offset(total: usize, page_size: usize) -> usize {
    if page_size == 0 {
        return 0;
    }
    let remainder = total % page_size;
    if remainder == 0 {
        total.saturating_sub(page_size)
    } else {
        total - remainder
    }
}

/// Advance or rewind a paginated scroll offset, returning `true` when it wraps around.
fn scroll_pane(scroll: &mut usize, page_size: usize, total: usize, forward: bool) -> bool {
    if total == 0 {
        return false;
    }
    if forward {
        let next = *scroll + page_size;
        if next >= total {
            *scroll = 0;
            return true;
        }
        *scroll = next;
    } else if *scroll == 0 {
        *scroll = page_last_offset(total, page_size);
        return true;
    } else {
        *scroll = scroll.saturating_sub(page_size);
    }
    false
}

#[cfg(feature = "introspection")]
#[expect(clippy::cast_precision_loss)]
fn count_perf_stats(stats: &ClientPerfStats) -> usize {
    let mut total = 2;
    let elapsed = stats.elapsed_cycles() as f64;
    if elapsed != 0.0 {
        for (_, features) in stats.used_stages() {
            total += features
                .iter()
                .filter(|&&feature| feature as f64 / elapsed > 0.0)
                .count();
        }
        total += stats
            .feedbacks()
            .values()
            .filter(|&&val| val as f64 / elapsed > 0.0)
            .count();
    }
    total
}

fn scale_windows(ctx: &mut TuiContext, double: bool) {
    let scale = |w: Duration| if double { w * 2 } else { w / 2 };
    let w = scale(ctx.corpus_size_timed.window);
    ctx.corpus_size_timed.update_window(w);
    ctx.objective_size_timed.update_window(w);
    ctx.execs_per_sec_timed.update_window(w);
    for timer in ctx.custom_timed.values_mut() {
        let w = scale(timer.window);
        timer.update_window(w);
    }
}

fn active_chart_color(chart: Option<&ChartKind>) -> Color {
    if let Some(ChartKind::Single { style, .. }) = chart {
        style.fg.unwrap_or(Color::LightYellow)
    } else {
        Color::LightYellow
    }
}

fn render_tab_bar(
    f: &mut Frame,
    area: Rect,
    block_title: &str,
    hint: &str,
    tabs: &[String],
    selected_idx: usize,
    highlight_color: Color,
) {
    let available_width = area.width.saturating_sub(4) as usize;
    let (start, end, selected) = calculate_tab_window(tabs, available_width, selected_idx);
    let visible_titles: Vec<Span> = tabs[start..end]
        .iter()
        .map(|s| Span::from(s.as_str()))
        .collect();
    let tabs_widget = Tabs::new(visible_titles)
        .block(draw_main_block(
            block_title,
            Borders::TOP | Borders::LEFT | Borders::RIGHT,
            Some(Line::from(Span::styled(
                hint,
                Style::default()
                    .fg(Color::LightCyan)
                    .add_modifier(Modifier::BOLD),
            ))),
            None,
        ))
        .select(selected)
        .highlight_style(Style::default().fg(highlight_color));
    f.render_widget(tabs_widget, area);
}

fn next_larger(sorted: &[usize], value: usize) -> Option<usize> {
    sorted.iter().position(|x| *x > value).map(|i| sorted[i])
}

fn next_smaller(sorted: &[usize], value: usize) -> Option<usize> {
    sorted.iter().rposition(|x| *x < value).map(|i| sorted[i])
}

impl TuiUi {
    /// Create a new [`TuiUi`] with the given title and enhanced graphics flag
    #[must_use]
    pub fn new(title: String, enhanced_graphics: bool) -> Self {
        Self::with_version(title, String::from("default"), enhanced_graphics)
    }

    /// create a new [`TuiUi`] with a given `version` string.
    #[must_use]
    pub fn with_version(mut title: String, version: String, enhanced_graphics: bool) -> Self {
        let pizza_mode = crate::monitors::pizza_is_served();
        if pizza_mode {
            title = "Mozzarbella Pizzeria management system".into();
        }
        Self {
            title,
            version,
            enhanced_graphics,
            show_logs: true,
            tabs: vec!["Overview".to_string()],
            user_stats_page_size: 10,
            #[cfg(feature = "introspection")]
            perf_stats_page_size: 10,
            item_geometry_page_size: 10,
            pizza_mode,
            ..Self::default()
        }
    }

    fn label<'a>(&self, normal: &'a str, pizza: &'a str) -> &'a str {
        if self.pizza_mode { pizza } else { normal }
    }

    /// Adds pineapple.
    pub fn add_pineapple(&mut self) {
        self.pizza_mode = false;
    }

    fn get_tabs(&self, ctx: &TuiContext) -> Vec<String> {
        let mut tabs = vec![self.label("Overview", "Baking overview").to_string()];
        if self.pizza_mode {
            for graph in &ctx.graphs {
                tabs.push(match graph.as_str() {
                    "corpus" => "pizzas".to_string(),
                    "objectives" => "deliveries".to_string(),
                    "exec/sec" => "p/s".to_string(),
                    "User Stats" => "Kitchen Stats".to_string(),
                    _ => graph.clone(),
                });
            }
        } else {
            tabs.extend(ctx.graphs.clone());
        }
        tabs
    }

    /// Some stats are already displayed in other contexts. We can filter those.
    fn is_redundant_userstat(tag: Option<UserStatsTag>) -> bool {
        matches!(
            tag,
            Some(
                TAG_AFL_STATS_CYCLES_DONE
                    | TAG_AFL_STATS_CYCLES_WO_FINDS
                    | TAG_AFL_STATS_IMPORTED
                    | TAG_AFL_STATS_OWN_FINDS
                    | TAG_AFL_STATS_PENDING
                    | TAG_AFL_STATS_PENDING_FAV
                    | TAG_AFL_STATS_PENDING_FAVORED
            )
        )
    }

    fn update_clients_list(&mut self, ctx: &TuiContext) {
        if ctx.clients_num != self.clients.len() {
            let mut all: Vec<usize> = ctx.clients.keys().copied().collect();
            all.sort_unstable();
            if !all.is_empty() && !all.contains(&self.client_idx) {
                self.client_idx = all[0];
            }
            self.clients = all;
        }
    }

    fn prepare_overall_stats(&self, ctx: &TuiContext) -> GenericStats {
        let mut labels = vec![
            (
                Span::raw(self.label("clients", "customers")),
                format!("{}", ctx.clients.len()),
            ),
            (
                Span::raw(self.label("total execs", "doughs")),
                format_big_number(ctx.total_execs),
            ),
            (
                Span::raw(self.label("solutions", "deliveries")),
                format_big_number(ctx.total_solutions),
            ),
            (
                Span::raw(self.label("corpus count", "pizzas on the menu")),
                format_big_number(ctx.total_corpus_count),
            ),
        ];

        if self.pizza_mode {
            labels.push((Span::raw("Pineapple pizzas"), "0".to_string()));
        }

        GenericStats { labels }
    }

    fn prepare_total_timing(
        ctx: &TuiContext,
        run_time: Duration,
    ) -> Option<(ProcessTiming, Duration)> {
        if ctx.total_process_timing.exec_speed == "0/sec" {
            ctx.clients
                .get(&0)
                .filter(|c| c.process_timing.exec_speed != "0/sec")
                .map(|c| (c.process_timing.clone(), run_time))
        } else {
            Some((ctx.total_process_timing.clone(), run_time))
        }
    }

    #[allow(clippy::cast_precision_loss, clippy::type_complexity)]
    fn prepare_client_data(
        &self,
        ctx: &TuiContext,
    ) -> (
        GenericStats,
        Option<(ProcessTiming, Duration)>,
        Option<ItemGeometry>,
        Vec<(Span<'static>, String)>,
    ) {
        let Some(client) = ctx.clients.get(&self.client_idx) else {
            return (GenericStats { labels: vec![] }, None, None, vec![]);
        };
        let timing = (client.process_timing.exec_speed != "0/sec").then(|| {
            (
                client.process_timing.clone(),
                current_time().saturating_sub(client.process_timing.client_start_time),
            )
        });

        let generic = GenericStats {
            labels: vec![
                (
                    Span::raw(self.label("corpus count", "pizzas")),
                    format_big_number(client.client_stats.corpus_size()),
                ),
                (
                    Span::raw(self.label("total execs", "doughs")),
                    format_big_number(client.client_stats.executions()),
                ),
                (
                    Span::raw(self.label("cycles done", "ovens heated")),
                    client
                        .cycles_done()
                        .map_or(String::new(), |c| c.to_string()),
                ),
                (
                    Span::raw(self.label("solutions", "deliveries")),
                    format_big_number(client.client_stats.objective_size()),
                ),
                (
                    Span::raw(self.label("current testcase", "current order")),
                    client
                        .client_stats
                        .user_stats()
                        .get("current_testcase_idx")
                        .and_then(|s| s.value().as_u64())
                        .map_or_else(|| "-".to_string(), |v| v.to_string()),
                ),
            ],
        };

        // Format user stats
        let mut entries: Vec<_> = client
            .client_stats
            .user_stats()
            .iter()
            .filter(|(_, val)| !Self::is_redundant_userstat(val.tag()))
            .collect();
        entries.sort_by_key(|(k, _)| *k);
        let user_stats_vec = entries
            .into_iter()
            .map(|(k, val)| {
                let val_str = match val.value() {
                    UserStatsValue::Number(n) => format_big_number(*n),
                    UserStatsValue::Float(f) => format!("{f:.2}"),
                    UserStatsValue::String(s) => s.to_string(),
                    UserStatsValue::Ratio(a, b) => {
                        if *b == 0 {
                            "0/0".into()
                        } else {
                            let percentage = (*a as f64 / *b as f64) * 100.0;
                            format!("{a}/{b} ({percentage:.2}%)")
                        }
                    }
                    UserStatsValue::Percent(p) => format!("{:.2}%", p * 100.0),
                };

                let style = match val.tag() {
                    Some(tag) => hash_style(tag),
                    None => hash_style(k),
                };

                // Map keys if pizza mode is active
                let key_str = if self.pizza_mode {
                    match k.as_ref() {
                        "cycles done" => "seasons done",
                        "unique crashes" => "at table",
                        "unique hangs" => "number of Peroni",
                        "map density" => "Baking progress",
                        "edges" => "toppings",
                        "stability" => "dough consistency",
                        "havoc_inc" => "spice level",
                        "havoc_mod" => "topping variety",
                        "imported" => "takeouts",
                        "favored" => "chef's choice",
                        "pending" => "waiting orders",
                        _ => k.as_ref(),
                    }
                } else {
                    k.as_ref()
                };

                (Span::styled(key_str.to_string(), style), val_str)
            })
            .collect();

        (
            generic,
            timing,
            client.item_geometry.clone(),
            user_stats_vec,
        )
    }

    #[cfg(feature = "introspection")]
    #[allow(clippy::cast_precision_loss)]
    fn prepare_client_perf_stats(&self, ctx: &TuiContext) -> Vec<(Span<'static>, String)> {
        let Some(client) = ctx.clients.get(&self.client_idx) else {
            return vec![];
        };
        let stats = &client.client_stats.introspection_stats;
        let elapsed = stats.elapsed_cycles() as f64;
        let pct = |cycles: u64| {
            if elapsed == 0.0 {
                0.0
            } else {
                (cycles as f64 / elapsed) * 100.0
            }
        };
        let mut vec = vec![
            (
                Span::raw(self.label("scheduler", "pizza chef")),
                format!("{:.2}%", pct(stats.scheduler_cycles())),
            ),
            (
                Span::raw(self.label("manager", "delivery boy")),
                format!("{:.2}%", pct(stats.manager_cycles())),
            ),
        ];

        if elapsed != 0.0 {
            let stage_pfx = self.label("stage", "topping");
            for (stage_index, features) in stats.used_stages() {
                for (feature_index, &feature) in features.iter().enumerate() {
                    let feature_pct = pct(feature);
                    if feature_pct > 0.0 {
                        let feature_name: PerfFeature = feature_index.into();
                        vec.push((
                            Span::raw(format!("{stage_pfx} {stage_index}: {feature_name:?}")),
                            format!("{feature_pct:.2}%"),
                        ));
                    }
                }
            }

            let fb_pfx = self.label("feedback", "taste test");
            for (name, &val) in stats.feedbacks() {
                let feedback_pct = pct(val);
                if feedback_pct > 0.0 {
                    vec.push((
                        Span::raw(format!("{fb_pfx}: {name}")),
                        format!("{feedback_pct:.2}%"),
                    ));
                }
            }
        }
        vec
    }

    fn prepare_charts(
        &mut self,
        ctx: &TuiContext,
        run_time: Duration,
    ) -> (Vec<String>, Option<ChartKind>) {
        let tabs = self.get_tabs(ctx);
        if self.charts_tab_idx >= tabs.len() {
            self.charts_tab_idx = 0;
        }

        let mut active_chart = None;
        if tabs.len() > 1 {
            let chart_idx = if self.charts_tab_idx == 0 {
                1
            } else {
                self.charts_tab_idx
            };

            if chart_idx < tabs.len() {
                let key = &tabs[chart_idx];

                let highlight = Style::default()
                    .fg(Color::LightYellow)
                    .add_modifier(Modifier::BOLD);
                let make_single =
                    |name: String, timed: &crate::monitors::stats::TimedStats, style| {
                        ChartKind::Single {
                            name,
                            series: timed.series.clone().into(),
                            window: timed.window,
                            run_time,
                            style,
                        }
                    };
                active_chart = match key.as_str() {
                    "Overview" | "Baking overview" => None,
                    "User Stats" | "Kitchen Stats" => {
                        let mut series: Vec<_> = ctx
                            .custom_timed
                            .iter()
                            .map(|(k, stats)| {
                                (
                                    k.clone(),
                                    stats.series.clone().into(),
                                    stats.window,
                                    hash_style(k),
                                )
                            })
                            .collect();
                        series.sort_by(|a, b| a.0.cmp(&b.0));
                        Some(ChartKind::Multi {
                            name: key.clone(),
                            series,
                            run_time,
                        })
                    }
                    "corpus" | "pizzas" => {
                        Some(make_single(key.clone(), &ctx.corpus_size_timed, highlight))
                    }
                    "objectives" | "deliveries" => Some(make_single(
                        key.clone(),
                        &ctx.objective_size_timed,
                        highlight,
                    )),
                    "exec/sec" | "p/s" => Some(make_single(
                        key.clone(),
                        &ctx.execs_per_sec_timed,
                        highlight,
                    )),
                    custom => ctx.custom_timed.get(custom).map(|stats| {
                        let style = match ctx.tags.get(custom) {
                            Some(tag) => hash_style(tag),
                            None => hash_style(custom),
                        };
                        make_single(custom.to_string(), stats, style)
                    }),
                };
            }
        }
        (tabs, active_chart)
    }

    /// Prepare the data for the next frame
    #[allow(clippy::cast_precision_loss)]
    fn prepare_data(&mut self, ctx: &TuiContext) -> PreparedFrameData {
        self.update_clients_list(ctx);

        let run_time = current_time().saturating_sub(ctx.start_time);

        // 1. Overall Stats
        let generic_stats = self.prepare_overall_stats(ctx);

        let total_timing = Self::prepare_total_timing(ctx, run_time);

        let total_geometry = ctx.total_item_geometry.clone();

        // 2. Client Stats
        let (client_generic_stats, client_timing, client_geometry, client_user_stats) =
            self.prepare_client_data(ctx);

        #[cfg(feature = "introspection")]
        let client_perf_stats = self.prepare_client_perf_stats(ctx);

        // 3. Logs
        let logs: Vec<String> = ctx.client_logs.iter().cloned().collect();

        // 4. Charts
        let (tabs, active_chart) = self.prepare_charts(ctx, run_time);

        PreparedFrameData {
            pizza_mode: self.pizza_mode,
            generic_stats,
            total_timing,
            total_geometry,
            client_idx: self.client_idx,
            client_generic_stats,
            client_timing,
            client_geometry,
            client_user_stats,
            logs,
            tabs,
            active_chart,
            #[cfg(feature = "introspection")]
            client_perf_stats,
        }
    }

    /// Handle a key event
    pub fn on_key(&mut self, c: char, app: &Arc<RwLock<TuiContext>>) {
        match c {
            'q' => self.should_quit = true,
            'r' => self.should_refresh = true,
            'g' if !self.tabs.is_empty() => {
                self.charts_tab_idx = (self.charts_tab_idx + 1) % self.tabs.len();
                // In wide mode, index 0 (Overview) and index 1 (First Chart) show the same thing on the right pane.
                // So we skip 0 to prevent "double press" feeling.
                if !self.is_narrow && self.charts_tab_idx == 0 && self.tabs.len() > 1 {
                    self.charts_tab_idx = 1;
                }
            }
            'G' if !self.tabs.is_empty() => {
                self.charts_tab_idx = (self.charts_tab_idx + self.tabs.len() - 1) % self.tabs.len();
                // In wide mode, skip 0 when going backwards too
                if !self.is_narrow && self.charts_tab_idx == 0 && self.tabs.len() > 1 {
                    self.charts_tab_idx = self.tabs.len() - 1;
                }
            }
            't' => {
                self.show_logs = !self.show_logs;
            }
            'w' => {
                self.logs_wrap = !self.logs_wrap;
            }
            '+' | '-' => scale_windows(&mut app.write().unwrap(), c == '+'),
            'u' | 'U' => {
                let ctx = app.read().unwrap();
                if let Some(client) = ctx.clients.get(&self.client_idx) {
                    scroll_pane(
                        &mut self.user_stats_scroll,
                        self.user_stats_page_size,
                        client.client_stats.user_stats().len(),
                        c == 'u',
                    );
                }
            }
            #[cfg(feature = "introspection")]
            'i' | 'I' => {
                const GEO_TOTAL: usize = 5;
                let ctx = app.read().unwrap();
                if let Some(client) = ctx.clients.get(&self.client_idx) {
                    let forward = c == 'i';
                    let has_geometry = client.item_geometry.is_some();
                    let total = count_perf_stats(&client.client_stats.introspection_stats);

                    if self.show_geometry {
                        if scroll_pane(
                            &mut self.item_geometry_scroll,
                            self.item_geometry_page_size,
                            GEO_TOTAL,
                            forward,
                        ) && total > 0
                        {
                            self.show_geometry = false;
                            self.perf_stats_scroll = if forward {
                                0
                            } else {
                                page_last_offset(total, self.perf_stats_page_size)
                            };
                        }
                    } else if scroll_pane(
                        &mut self.perf_stats_scroll,
                        self.perf_stats_page_size,
                        total,
                        forward,
                    ) && has_geometry
                    {
                        self.show_geometry = true;
                        self.item_geometry_scroll = if forward {
                            0
                        } else {
                            page_last_offset(GEO_TOTAL, self.item_geometry_page_size)
                        };
                    }
                }
            }
            '0'..='9' => {
                if let Some(i) = c.to_digit(10) {
                    let i = i as usize;
                    if i < self.tabs.len() {
                        self.charts_tab_idx = i;
                    }
                }
            }
            _ => {}
        }
    }

    const NARROW_WIDTH_THRESHOLD: u16 = 75;
    const SHORT_HEIGHT_THRESHOLD: u16 = 28;

    /// Move to the next client
    pub fn on_right(&mut self) {
        if let Some(idx) = next_larger(&self.clients, self.client_idx) {
            self.client_idx = idx; // next_larger returns explicit client ID in revised version
        } else if !self.clients.is_empty() {
            self.client_idx = self.clients[0];
        }
    }

    /// Move to the previous client
    pub fn on_left(&mut self) {
        if let Some(idx) = next_smaller(&self.clients, self.client_idx) {
            self.client_idx = idx; // next_smaller returns explicit client ID
        } else if !self.clients.is_empty() {
            self.client_idx = *self.clients.last().unwrap();
        }
    }

    /// Draw the current TUI context
    pub fn draw(&mut self, f: &mut Frame, app: &Arc<RwLock<TuiContext>>) {
        let ctx = app.read().unwrap();
        let prepared = self.prepare_data(&ctx);
        drop(ctx);
        self.tabs.clone_from(&prepared.tabs);

        #[cfg(feature = "introspection")]
        let introspection = true;
        #[cfg(not(feature = "introspection"))]
        let introspection = false;

        let has_charts = prepared.tabs.len() > 1;

        let area = f.area();
        let new_is_narrow = area.width < Self::NARROW_WIDTH_THRESHOLD;
        if new_is_narrow && !self.is_narrow {
            self.show_logs = false;
            self.charts_tab_idx = 0;
        } else if !new_is_narrow && self.charts_tab_idx == 0 && self.tabs.len() > 1 {
            self.charts_tab_idx = 1;
        }
        self.is_narrow = new_is_narrow;

        let is_short = area.height < Self::SHORT_HEIGHT_THRESHOLD;
        let replace_client_with_logs = (self.is_narrow || is_short) && self.show_logs;

        if replace_client_with_logs {
            let body = split_main(area, true, introspection, has_charts);
            let top_body = body[0];
            let logs_area = Rect::new(
                area.x,
                top_body.bottom(),
                area.width,
                area.height.saturating_sub(top_body.height),
            );

            self.draw_overall_ui(f, top_body, has_charts, &prepared);
            draw_logs(
                f,
                logs_area,
                &prepared.logs,
                self.logs_wrap,
                prepared.pizza_mode,
            );
        } else {
            let body = split_main(area, self.show_logs, introspection, has_charts);
            let top_body = body[0];
            let mid_body = body[1];

            self.draw_overall_ui(f, top_body, has_charts, &prepared);
            self.draw_client_ui(f, mid_body, self.show_logs, &prepared);

            if self.show_logs && body.len() > 2 {
                draw_logs(
                    f,
                    body[2],
                    &prepared.logs,
                    self.logs_wrap,
                    prepared.pizza_mode,
                );
            }
        }
    }

    fn draw_overall_ui(
        &mut self,
        f: &mut Frame,
        area: Rect,
        has_charts: bool,
        data: &PreparedFrameData,
    ) {
        let overall_layout = area;
        let (tab_area, content_area) = split_title(overall_layout);

        if self.is_narrow {
            let highlight = if self.charts_tab_idx > 0 {
                active_chart_color(data.active_chart.as_ref())
            } else {
                Color::LightYellow
            };
            render_tab_bar(
                f,
                tab_area,
                &self.title,
                " G/g ",
                &data.tabs,
                self.charts_tab_idx,
                highlight,
            );

            if self.charts_tab_idx == 0 {
                Self::draw_stats_column(f, content_area, data, true);
            } else {
                self.draw_chart(f, content_area, data);
            }
        } else {
            let (left_col, right_col) = if has_charts {
                split_top(overall_layout)
            } else {
                (overall_layout, Rect::default())
            };

            let (left_title, left_stats) = split_title(left_col);
            let status_bar = format!("{} ({})", self.title, self.version);
            let p = Paragraph::new(Line::from(Span::styled(
                status_bar,
                Style::default()
                    .fg(Color::LightMagenta)
                    .add_modifier(Modifier::BOLD),
            )))
            .block(draw_main_block(&self.title, Borders::ALL, None, None))
            .alignment(Alignment::Center);
            f.render_widget(p, left_title);

            Self::draw_stats_column(f, left_stats, data, false);

            if data.tabs.len() <= 1 {
                return;
            }

            let hint = format!(
                " {}/{} (switch g/G) ",
                self.charts_tab_idx.max(1),
                data.tabs.len().saturating_sub(1)
            );
            let (right_title, right_chart) = split_title(right_col);
            render_tab_bar(
                f,
                right_title,
                "charts",
                &hint,
                &data.tabs[1..],
                self.charts_tab_idx.saturating_sub(1),
                active_chart_color(data.active_chart.as_ref()),
            );
            self.draw_chart(f, right_chart, data);
        }
    }

    fn draw_stats_column(f: &mut Frame, area: Rect, data: &PreparedFrameData, is_narrow: bool) {
        let has_timing = data.total_timing.is_some();
        let mut constraints = vec![Constraint::Length(4)];
        if has_timing {
            constraints.push(Constraint::Length(6));
        }
        constraints.push(Constraint::Min(0));

        let chunks = Layout::default()
            .direction(ratatui::layout::Direction::Vertical)
            .constraints(constraints)
            .split(area);

        let title = if is_narrow {
            ""
        } else if data.pizza_mode {
            "Baking overview"
        } else {
            "Overview"
        };
        draw_key_value_block(
            f,
            chunks[0],
            title,
            data.generic_stats.labels.clone(),
            &[
                Constraint::Length(10),
                Constraint::Min(5),
                Constraint::Length(14),
                Constraint::Min(5),
            ],
        );

        let mut next_idx = 1;
        if let Some((timing, run_time)) = &data.total_timing {
            let title = if data.pizza_mode {
                "Baking status"
            } else {
                "General"
            };
            draw_process_timing_text(
                f,
                chunks[next_idx],
                title,
                timing,
                *run_time,
                data.pizza_mode,
            );
            next_idx += 1;
        }

        if let (Some(geometry), Some(chunk)) = (&data.total_geometry, chunks.get(next_idx)) {
            draw_item_geometry_text(f, *chunk, geometry, "", 0, false, data.pizza_mode);
        }
    }

    fn draw_chart(&mut self, f: &mut Frame, area: Rect, data: &PreparedFrameData) {
        if let Some(chart) = &data.active_chart {
            match chart {
                ChartKind::Single {
                    name,
                    series,
                    window,
                    run_time,
                    style,
                } => {
                    draw_time_chart(
                        f,
                        area,
                        TimeChartOptions {
                            title: "",
                            y_name: name,
                            stats: series,
                            window: *window,
                            graph_data: &mut self.graph_data,
                            enhanced_graphics: self.enhanced_graphics,
                            current_time: *run_time,
                            preset_y_range: None,
                            style: *style,
                        },
                    );
                }
                ChartKind::Multi {
                    name,
                    series,
                    run_time,
                } => {
                    let series_refs: Vec<(&str, &[TimedStat], Duration, Style)> = series
                        .iter()
                        .map(|(n, s, w, st)| (n.as_str(), s.as_slice(), *w, *st))
                        .collect();
                    if self.multi_graph_data.len() < series.len() {
                        self.multi_graph_data.resize(series.len(), vec![]);
                    }
                    draw_multi_time_chart(
                        f,
                        area,
                        MultiTimeChartOptions {
                            title: name,
                            y_name: "value",
                            series: series_refs,
                            graph_data: &mut self.multi_graph_data,
                            enhanced_graphics: self.enhanced_graphics,
                            current_time: *run_time,
                            preset_y_range: None,
                            title_style: None,
                        },
                    );
                }
            }
        }
    }

    fn draw_client_ui(
        &mut self,
        f: &mut Frame,
        area: Rect,
        show_logs: bool,
        data: &PreparedFrameData,
    ) {
        let client_pfx = self.label("client", "customer");
        let switch_hint = if self.clients.len() > 1 {
            " (←/→ arrows to switch)"
        } else {
            ""
        };
        let title = format!("{client_pfx} #{}{switch_hint}", data.client_idx);

        let top_right_hint = if show_logs {
            None
        } else {
            Some(Line::from(Span::styled(
                "`t` for logs, `q` to quit",
                Style::default()
                    .fg(Color::LightMagenta)
                    .add_modifier(Modifier::BOLD),
            )))
        };

        let block = draw_main_block(&title, Borders::ALL, top_right_hint, None);

        let client_area = block.inner(area);
        f.render_widget(block, area);

        // Split client area
        let (left, right) = split_client(client_area);

        // Left: Generic + User Stats
        // Limit height for generic to matching General (6)
        let left_chunks = Layout::default()
            .direction(ratatui::layout::Direction::Vertical)
            .constraints([Constraint::Length(6), Constraint::Min(0)])
            .split(left);

        let title = if self.pizza_mode { "Stats" } else { "Overview" };
        draw_key_value_block(
            f,
            left_chunks[0],
            title,
            data.client_generic_stats.labels.clone(),
            &[Constraint::Length(20), Constraint::Min(5)],
        );

        self.user_stats_page_size = draw_user_stats(
            f,
            left_chunks[1],
            self.client_idx,
            &data.client_user_stats,
            self.user_stats_scroll,
        );

        // Right: Timing + Geometry/Perf Stats
        let mut right_constraints = vec![];
        if data.client_timing.is_some() {
            right_constraints.push(Constraint::Length(6));
        }
        right_constraints.push(Constraint::Min(0));

        let right_chunks = Layout::default()
            .direction(ratatui::layout::Direction::Vertical)
            .constraints(right_constraints)
            .split(right);

        let mut next_idx = 0;
        if let Some((timing, run_time)) = &data.client_timing {
            draw_process_timing_text(
                f,
                right_chunks[next_idx],
                self.label("General", "Baking status"),
                timing,
                *run_time,
                self.pizza_mode,
            );
            next_idx += 1;
        }

        if let Some(chunk) = right_chunks.get(next_idx) {
            #[cfg(feature = "introspection")]
            let has_perf_stats = !data.client_perf_stats.is_empty();
            #[cfg(not(feature = "introspection"))]
            let has_perf_stats = false;

            let has_geometry = data.client_geometry.is_some();
            let show_geo = has_geometry && (self.show_geometry || !has_perf_stats);

            if show_geo {
                if let Some(geometry) = &data.client_geometry {
                    let hint = if has_perf_stats { " (i/I)" } else { "" };
                    self.item_geometry_page_size = draw_item_geometry_text(
                        f,
                        *chunk,
                        geometry,
                        hint,
                        self.item_geometry_scroll,
                        has_perf_stats,
                        self.pizza_mode,
                    );
                }
            } else {
                #[cfg(feature = "introspection")]
                if has_perf_stats {
                    self.perf_stats_page_size = draw_scrolled_stats(
                        f,
                        *chunk,
                        self.label("Client Perf Stats", "chef's performance"),
                        &data.client_perf_stats,
                        self.perf_stats_scroll,
                        " (i/I)",
                        true,
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use ratatui::{Terminal, backend::TestBackend};

    use super::*;
    use crate::monitors::tui::TuiContext;

    #[test]
    fn test_ui_render_lock_pattern() {
        let mut tui_ui = TuiUi::new("Test".into(), false);
        // Start time 0
        let ctx = Arc::new(RwLock::new(TuiContext::new(Duration::from_secs(0))));

        // Just verify it doesn't deadlock or panic
        let backend = TestBackend::new(80, 40);
        let mut terminal = Terminal::new(backend).unwrap();

        // Render once
        terminal.draw(|f| tui_ui.draw(f, &ctx)).unwrap();
    }

    #[test]
    fn test_logs_visibility() {
        let mut tui_ui = TuiUi::new("Test".into(), true); // show logs
        let mut ctx_struct = TuiContext::new(Duration::from_secs(0));
        ctx_struct.client_logs.push_back("Test log".into());
        let ctx = Arc::new(RwLock::new(ctx_struct));

        let backend = TestBackend::new(80, 40);
        let mut terminal = Terminal::new(backend).unwrap();

        terminal.draw(|f| tui_ui.draw(f, &ctx)).unwrap();

        let buffer = terminal.backend().buffer();
        let content = format!("{buffer:?}");
        assert!(content.contains("Test log"), "Logs should be visible");
    }
}
