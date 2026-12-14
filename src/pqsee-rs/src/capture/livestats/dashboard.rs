//! The TCP/IP stack stays centered as the client and server columns resize.
//! Refreshes sample the live counters. Key presses and resizes only redraw them.
use super::*;
use crate::extended::CatalogCounts;
use std::collections::BTreeMap;
use std::sync::mpsc::Receiver;
use tui::Key;

const FRAME_ROWS: usize = LAYERS.len() + 1; // headings and bottom edge

const HISTORY: usize = 120;
// 40 event columns, 27 catalog columns, 10 for Observed IDs and two gutters.
const CATALOG_WIDTH: usize = 27;
const OBSERVED_WIDTH: usize = 10;
const RIGHT_WIDTH: usize = CATALOG_WIDTH + 1 + OBSERVED_WIDTH;
const PANEL_MIN: usize = 40 + 1 + RIGHT_WIDTH;

fn border(g: &Glyphs, width: usize) -> String {
    format!(
        "{}{}{}",
        g.bottom.0,
        g.horizontal.to_string().repeat(width - 2),
        g.bottom.1
    )
}

fn separator(g: &Glyphs, width: usize) -> String {
    format!("{}{}{}", g.middle.0, g.rule.repeat(width - 2), g.middle.1)
}

fn heading(g: &Glyphs, width: usize, title: &str, paired: bool) -> Line {
    let (open, close) = if paired { g.top } else { g.middle };
    Line::of(Style::Info, format!("{open}{} ", g.horizontal))
        .add(Style::Title, title)
        .add(
            Style::Info,
            format!(" {}{close}", g.horizontal.to_string().repeat(width - 5 - title.len())),
        )
}

struct Sample {
    elapsed: u64,
    records: u64,
    pqc_records: u64,
    packet_rate: u64,
    client_offers: (u64, u64),
    application_kex: (u64, u64),
    events: VecDeque<PqcEvent>,
    traffic: Traffic,
    rate: String,
    measures: Vec<(u8, Observation)>,
    wire: VecDeque<Event>,
    catalog: BTreeMap<&'static str, CatalogCounts>,
    catalog_size: usize,
    unique: usize,
}

impl Sample {
    fn read(stats: &LiveStats) -> Self {
        let traffic = *lock(&stats.traffic);
        let mut counts = lock(&stats.counts);
        let now = stats.seconds();
        LiveStats::update_rates(&mut counts, &traffic, now);
        let (unique, pqc_records) = counts.tally.pqc_totals();
        let mut measures = Vec::new();
        for (layer, _, rows) in LAYERS {
            for row in rows.iter().copied().filter(|&r| stats.has(r)) {
                // Do not repeat key exchanges in a separate session total.
                if !matches!(row, Row::Sessions)
                    && let Some(obs) = stats.observation(row, &counts)
                {
                    measures.push((layer, obs));
                }
            }
        }
        Self {
            elapsed: now as u64,
            records: counts.records,
            pqc_records,
            packet_rate: counts.packet_rate.round() as u64,
            client_offers: counts.tally.client_offers(),
            application_kex: stats
                .gauge(APPLICATION, &counts)
                .map_or((0, 0), |(_, part, total)| (part, total)),
            events: counts.pqc_events.clone(),
            traffic,
            rate: rate_text(counts.bit_rate),
            measures,
            wire: counts.wire.clone(),
            catalog: counts.tally.pqc_distribution(),
            catalog_size: counts.tally.pqc_catalog_entries(),
            unique,
        }
    }
}

struct Dashboard {
    sample: Sample,
    source: String,
    replay: bool,
    chart: bool,
    history: VecDeque<f64>,
    paused: bool,
    help: bool,
    detail: bool,
    hex: bool,
    layer: Option<u8>,
    measure: usize,
    offset: usize,
    refresh: f64,
    notice: Option<String>,
}

impl Dashboard {
    fn new(stats: &LiveStats) -> Self {
        Self {
            sample: Sample::read(stats),
            source: printable(&stats.setup.interface),
            replay: stats.setup.replay.is_some(),
            chart: true,
            history: VecDeque::with_capacity(HISTORY),
            paused: false,
            help: false,
            detail: false,
            hex: false,
            layer: None,
            measure: 0,
            offset: 0,
            refresh: stats.setup.refresh.clamp(0.1, 3600.0),
            notice: None,
        }
    }

    fn select(&mut self, layer: u8) {
        self.layer = Some(layer);
        self.measure = 0;
        self.offset = 0;
    }

    fn measures(&self, n: u8) -> impl Iterator<Item = &Observation> {
        self.sample
            .measures
            .iter()
            .filter_map(move |(layer, m)| (*layer == n).then_some(m))
    }

    fn key(&mut self, key: Key) {
        self.notice = None;
        let current = self.layer.unwrap_or(APPLICATION);
        match key {
            Key::Pause => self.paused = !self.paused,
            Key::Help => self.help = !self.help,
            Key::ToggleChart => self.chart = !self.chart,
            Key::ToggleWire => self.hex = !self.hex,
            Key::Faster | Key::Slower => {
                let factor = if key == Key::Faster { 0.5 } else { 2.0 };
                self.refresh = (self.refresh * factor).clamp(0.1, 3600.);
                self.notice = Some(format!("Refresh {}s", self.refresh));
            }
            Key::Layer(n) => self.select(n),
            Key::PreviousLayer => self.select(current % APPLICATION + 1),
            Key::NextLayer => self.select(if current == 1 { APPLICATION } else { current - 1 }),
            Key::Layers => {
                self.layer = None;
                self.detail = false;
                self.hex = false;
                self.help = false;
                self.measure = 0;
                self.offset = 0;
            }
            Key::ScrollUp | Key::ScrollDown => {
                if self.layer.is_none() {
                    self.select(current);
                    return;
                }
                let count = self.measures(current).count();
                if count > 0 {
                    let step = if key == Key::ScrollUp { count - 1 } else { 1 };
                    self.measure = (self.measure + step) % count;
                    self.offset = 0;
                }
            }
            Key::ToggleDetail => {
                self.layer = Some(current);
                self.detail = !self.detail;
                self.offset = 0;
            }
            Key::PageUp | Key::PageDown => {
                self.layer = Some(current);
                self.detail = true;
                let count = self.measures(current).nth(self.measure).map_or(0, |m| m.names.len());
                self.offset = if key == Key::PageUp {
                    self.offset.saturating_sub(1)
                } else {
                    (self.offset + 1).min(count.saturating_sub(1))
                };
            }
            Key::Snapshot | Key::Quit => {} // handled by the input loop
        }
    }

    fn detail_line(&self, layer: u8, (open, close): (char, char)) -> Line {
        let c = &self.sample.traffic.counters;
        let (style, text) = if let Some(m) = self.measures(layer).nth(self.measure) {
            match m.names.get(self.offset.min(m.names.len().saturating_sub(1))) {
                Some((name, count, tag)) => {
                    let (style, label) = tag.text();
                    let name = fit(name, CENTER - 4 - label.len() - 8);
                    (style, format!("{label} {name} {:>6}", share(*count, m.used.1)))
                }
                None => (Style::Dim, "No observations yet".into()),
            }
        } else {
            let value = match layer {
                TRANSPORT => format!("{} QUIC connections", compact(self.sample.traffic.quic_connections)),
                2 => format!("{} IP packets", compact(c.ipv4 + c.ipv6)),
                _ => format!("{} frames   {}", compact(c.packets), bytes_text(c.bytes)),
            };
            (Style::Plain, value)
        };
        Line::of(Style::Info, format!("{open} "))
            .add(style, fit(&text, CENTER - 4))
            .add(Style::Info, format!(" {close}"))
    }

    fn wire_line(event: &Event, g: &Glyphs) -> Line {
        let field = match event.source {
            Source::TlsKeyShare { quic: true } => "QUIC",
            Source::TlsKeyShare { quic: false } => "TLS",
            Source::SshKexInit => "SSH",
            Source::CertSignature => "X.509",
            Source::DnsSignature => "RRSIG",
        };
        let name = event
            .name
            .split_once(" (")
            .map_or(event.name.as_str(), |(short, _)| short);
        let hex = event
            .bytes
            .iter()
            .take(4)
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        Line::of(Style::Info, format!("{} ", g.vertical))
            .add(Style::Dim, format!("{field:<5} "))
            .add(event.tag.text().0, fit(name, 17))
            .add(Style::Info, format!(" {hex:<11} {}", g.vertical))
    }

    // Six kinds on tall screens, two families in the compact view.
    fn catalog_rows(&self, lines: &mut Vec<Line>, room: usize, g: &Glyphs, paired: bool) {
        if room < 4 {
            return;
        }
        let v = g.vertical;
        let table_width = if paired {
            CATALOG_WIDTH
        } else {
            CENTER - OBSERVED_WIDTH - 1
        };
        let label_width = table_width - 15;
        let room = if paired {
            lines.push(
                heading(g, CATALOG_WIDTH, "PQC CATALOG", true)
                    .add(Style::Info, format!(" {}", g.top.0))
                    .add(Style::Title, "Observed")
                    .add(Style::Info, g.top.1.to_string()),
            );
            lines.push(
                Line::of(Style::Info, format!("{v} "))
                    .add(Style::Bold, format!("{:<label_width$} IDs  Share ", "Type"))
                    .add(Style::Info, format!("{v} {v}"))
                    .add(Style::Bold, "    IDs ")
                    .add(Style::Info, v.to_string()),
            );
            room - 1
        } else {
            lines.push(
                Line::of(Style::Info, format!("{} ", g.middle.0))
                    .add(Style::Bold, format!("{:<label_width$} IDs  Share ", "PQC CATALOG"))
                    .add(Style::Info, format!("{} {}", g.middle.1, g.top.0))
                    .add(Style::Title, "Observed")
                    .add(Style::Info, g.top.1.to_string()),
            );
            room
        };
        let room = room - 1;
        let observed_rule = if paired {
            separator(g, OBSERVED_WIDTH)
        } else {
            format!("{}{} IDs {}", g.middle.0, g.rule.repeat(3), g.middle.1)
        };
        lines.push(Line::of(
            Style::Info,
            format!("{} {observed_rule}", separator(g, table_width)),
        ));
        let mut row = |label: &str, counts: CatalogCounts| {
            let percent = share(counts.total as u64, self.sample.catalog_size as u64);
            let active = if counts.used == 0 { Style::Dim } else { Style::Good };
            lines.push(
                Line::of(Style::Info, format!("{v} "))
                    .add(
                        Style::Plain,
                        format!("{label:<label_width$} {:>3} {percent:>6} ", counts.total),
                    )
                    .add(Style::Info, format!("{v} {v}"))
                    .add(active, format!("{:>7} ", counts.used))
                    .add(Style::Info, v.to_string()),
            );
        };
        if room > self.sample.catalog.len() {
            for (kind, label) in components::TYPES {
                if let Some(&counts) = self.sample.catalog.get(kind) {
                    row(label, counts);
                }
            }
        } else {
            let mut total = CatalogCounts::default();
            for (suffix, label) in [("kem", "All KEMs"), ("signature", "All sigs.")] {
                let mut counts = CatalogCounts::default();
                for (kind, part) in &self.sample.catalog {
                    if kind.ends_with(suffix) {
                        counts.total += part.total;
                        counts.used += part.used;
                    }
                }
                total.total += counts.total;
                total.used += counts.used;
                row(label, counts);
            }
            if paired && room >= 4 {
                row("Total", total);
            }
        }
    }

    fn bottom(&self, g: &Glyphs) -> Line {
        let prefix = if self.paused { "FROZEN  " } else { "" };
        let total = format!(
            "{prefix}{}/{} unique PQC IDs used",
            self.sample.unique, self.sample.catalog_size
        );
        let status = if self.help {
            "1-4 layer  d info  s save  q quit"
        } else {
            self.notice.as_deref().unwrap_or(&total)
        };
        let edge = Line::of(Style::Info, g.bottom.0.to_string()).add(Style::Title, format!(" {status} "));
        let rule = g.horizontal.to_string().repeat(CENTER - edge.len() - 1);
        edge.add(Style::Info, format!("{rule}{}", g.bottom.1))
    }

    fn refresh_sample(&mut self, stats: &LiveStats) {
        self.sample = Sample::read(stats);
        if self.sample.records != 0 {
            if self.history.len() == HISTORY {
                self.history.pop_front();
            }
            self.history
                .push_back(self.sample.pqc_records as f64 / self.sample.records as f64);
        }
    }

    fn header(&self, width: usize, g: &Glyphs) -> Line {
        let s = &self.sample;
        let mode = if self.paused {
            "FROZEN"
        } else if self.replay {
            "REPLAY"
        } else {
            "LIVE"
        };
        let percent = share(s.pqc_records, s.records);
        let elapsed = clock(s.elapsed);
        let packets = s.traffic.counters.packets;
        let status = if self.paused { Style::Warn } else { Style::Info };
        for level in (0..=3).rev() {
            let number = if level >= 2 { grouped } else { compact };
            let mut line = Line::default();
            if level >= 1 {
                line = line.add(Style::Title, "PQSee ");
                if level >= 2 {
                    line = line.add(Style::Dim, format!("{} ", env!("CARGO_PKG_VERSION")));
                }
            }
            line = line.add(status, mode);
            if level == 3 || (level == 2 && !self.replay) {
                line = line.add(Style::Plain, format!(" {}", self.source));
            }
            line = line.add(Style::Bold, format!(" {elapsed}")).add(Style::Dim, g.dot).add(
                Style::Plain,
                format!("{} {}", number(packets), if level == 0 { "pkts" } else { "packets" }),
            );
            line = line.add(Style::Dim, g.dot);
            if level > 0 {
                line = line.add(
                    Style::Plain,
                    format!("PQC records {}/{} ", number(s.pqc_records), number(s.records)),
                );
            } else {
                line = line.add(Style::Plain, "PQC ");
            }
            line = line.add(Style::Pqc, &percent);
            if line.len() <= width {
                return line;
            }
        }
        Line::of(status, format!("{mode}  PQC {percent}"))
    }

    // Plot one cumulative share per refresh. Blank columns precede the first
    // observation, so the plot never invents a zero before the capture starts.
    fn chart_lines(&self, width: usize, height: usize) -> Vec<Line> {
        let cols = width.saturating_sub(7).clamp(1, HISTORY);
        let mut grid = vec![vec![' '; cols]; height];
        let mut previous: Option<usize> = None;
        let len = cols.min(self.history.len());
        let visible = self.history.iter().skip(self.history.len() - len);
        for (i, &fraction) in visible.enumerate() {
            let x = cols - len + i;
            let distance = 1.0 - fraction;
            let y = (distance * (height - 1) as f64).round() as usize;
            if let Some(prev) = previous {
                if prev.abs_diff(y) > 1 {
                    for row in &mut grid[prev.min(y) + 1..prev.max(y)] {
                        row[x] = '|';
                    }
                }
                grid[y][x] = if prev > y {
                    '/'
                } else if prev < y {
                    '\\'
                } else {
                    '-'
                };
            } else {
                grid[y][x] = '*';
            }
            if x == cols - 1 {
                grid[y][x] = '*';
            }
            previous = Some(y);
        }
        grid.into_iter()
            .enumerate()
            .map(|(y, row)| {
                let tick = if y == 0 || y == height - 1 || y == height / 2 {
                    format!("{}%", 100 - 100 * y / (height - 1))
                } else {
                    String::new()
                };
                let mut line = Line::of(Style::Dim, format!("{tick:>4} | "));
                if self.history.is_empty() && y == height / 2 {
                    return line.add(Style::Dim, fit("Waiting for protocol records", cols));
                }
                // Group adjacent points so long traces need only a few ANSI escapes.
                let mut start = 0;
                while start < cols {
                    let plotted = row[start] != ' ';
                    let mut end = start + 1;
                    while end < cols && (row[end] != ' ') == plotted {
                        end += 1;
                    }
                    let text: String = (start..end)
                        .map(|x| {
                            if plotted {
                                row[x]
                            } else if x % 8 == 0 {
                                '.'
                            } else {
                                ' '
                            }
                        })
                        .collect();
                    line = line.add(if plotted { Style::Pqc } else { Style::Dim }, text);
                    start = end;
                }
                line
            })
            .collect()
    }

    fn event_rows(&self, lines: &mut Vec<Line>, height: usize, width: usize, g: &Glyphs) {
        if height == 0 {
            return;
        }
        let v = g.vertical;
        // Reserve the trailing margin for the last character on compact screens.
        let inner = width - 3;
        let count = height - usize::from(height >= 4) - 2 * usize::from(height >= 3);
        // Keep room for X25519+ML-KEM-768 on compact screens whenever the types allow it.
        let mut events = self.sample.events.iter().take(count).rev();
        let type_width = events
            .clone()
            .map(|event| components::lookup(event.name).0.len())
            .max()
            .unwrap_or(0)
            .max(width.saturating_sub(30).clamp(10, 12));
        let name_width = inner - 10 - type_width;
        if height >= 4 {
            lines.push(heading(g, width, "PQC EVENTS", width != CENTER));
        }
        if height >= 3 {
            lines.push(
                Line::of(Style::Info, format!("{v} "))
                    .add(
                        Style::Bold,
                        format!("Time     {:<type_width$} {:<name_width$}", "Type", "Algorithm"),
                    )
                    .add(Style::Info, v.to_string()),
            );
            lines.push(Line::of(Style::Info, separator(g, width)));
        }
        let zone = jiff::tz::TimeZone::system();
        // Show the most recent window in arrival order, appending at the bottom.
        for i in 0..count {
            let mut line = Line::of(Style::Info, format!("{v} "));
            if let Some(event) = events.next() {
                let time = event
                    .time
                    .map(|ts| ts.to_zoned(zone.clone()).strftime("%H:%M:%S").to_string())
                    .unwrap_or_else(|| "--:--:--".into());
                let (kind, (classical, pqc)) = components::lookup(event.name);
                line = line
                    .add(Style::Dim, format!("{time} "))
                    .add(Style::Bold, format!("{kind:<type_width$} "));
                let prefix = if classical == "-" {
                    String::new()
                } else if classical.len() + pqc.len() + 3 <= name_width {
                    format!("{classical} + ")
                } else {
                    format!("{classical}+")
                };
                let room = name_width.saturating_sub(prefix.len());
                let name = if pqc.len() > room {
                    format!("{}~", fit(pqc, room.saturating_sub(1)))
                } else {
                    fit(pqc, room)
                };
                line = line
                    .add(Style::Plain, prefix)
                    .add(if events.len() == 0 { Style::Pqc } else { Style::Good }, name);
            } else {
                let placeholder = if i == 0 { "Waiting for PQC use" } else { "" };
                line = line.add(Style::Dim, fit(placeholder, inner));
            }
            lines.push(line.add(Style::Info, v.to_string()));
        }
    }

    fn panels(&self, height: usize, width: usize, g: &Glyphs) -> Vec<Line> {
        let mut log = Vec::new();
        let mut catalog = Vec::new();
        let log_width = width - RIGHT_WIDTH - 1;
        self.event_rows(&mut log, height - 1, log_width, g);
        self.catalog_rows(&mut catalog, height - 1, g, true);
        log.push(Line::of(Style::Info, border(g, log_width)));
        catalog.push(Line::of(
            Style::Info,
            format!("{} {}", border(g, CATALOG_WIDTH), border(g, OBSERVED_WIDTH)),
        ));
        debug_assert_eq!(log.len(), catalog.len());
        log.into_iter()
            .zip(catalog)
            .map(|(mut left, right)| {
                left = left.add(Style::Plain, " ");
                left.0.extend(right.0);
                left
            })
            .collect()
    }

    fn controls(&self, width: usize) -> Line {
        let total = format!("{}/{} PQC IDs", self.sample.unique, self.sample.catalog_size);
        let status = self.notice.as_deref().unwrap_or(&total);
        let pause = if self.paused { "p resume" } else { "p pause" };
        let keys = if self.notice.is_some() {
            format!("{pause}  h hex  c chart  ? help  q quit")
        } else if self.help {
            "1-4 layer  j/k row  ,/. algo  +/- refresh  Tab reset  ? back".into()
        } else {
            format!("{pause}  h hex  c chart  d info  s save  ? help  q quit")
        };
        let gap = width.saturating_sub(keys.len() + status.len());
        Line::of(Style::Plain, keys)
            .add(Style::Plain, " ".repeat(gap))
            .add(Style::Title, status)
    }

    fn client_summary(&self, width: usize) -> Line {
        let (offers, total) = self.sample.client_offers;
        if total == 0 {
            return Line::default();
        }
        let count = grouped(offers);
        Line::of(
            if offers > 0 { Style::Good } else { Style::Plain },
            if count.len() <= width { count } else { compact(offers) },
        )
    }

    // Keep both bars aligned with the per-measure percentage column.
    // An empty sample retains the track and has no numeric percentage.
    fn layer_bar(&self, n: u8, name: &str, selected: bool, g: &Glyphs) -> Line {
        let quic = self.measures(TRANSPORT).next();
        let (part, total) = if n == APPLICATION {
            self.sample.application_kex
        } else {
            quic.map_or((0, 0), |m| m.used)
        };
        let (open, close) = if n == APPLICATION { g.top } else { g.middle };
        let mut line = Line::of(Style::Info, format!("{open} "))
            .add(if selected { Style::Title } else { Style::Bold }, format!("{name:<12}"));
        let filled = if total == 0 {
            0
        } else {
            ((part as f64 / total as f64) * BAR_WIDTH as f64).round() as usize
        };
        line = line
            .add(Style::Good, g.full.to_string().repeat(filled))
            .add(Style::Dim, g.empty.to_string().repeat(BAR_WIDTH - filled));
        if n == APPLICATION {
            line = line.add(Style::Bold, format!("{:>6}{:>11}", "PQC %", "Used/All"));
        } else if quic.is_some() {
            let count = format!("{}/{}", compact(part), compact(total));
            line = line.add(
                if part > 0 { Style::Good } else { Style::Plain },
                format!("{:>6}", share(part, total)),
            );
            if count.len() <= 5 {
                line = line.add(Style::Dim, " QUIC").add(Style::Plain, format!("{count:>6}"));
            } else {
                line = line.add(Style::Plain, format!("{count:>11}"));
            }
        } else {
            line = line.add(Style::Dim, g.horizontal.to_string().repeat(17));
        }
        line.add(Style::Info, format!(" {close}"))
    }

    // Names are sorted by frequency. Keep one count aligned under the header;
    // the detail view can page through every observed algorithm.
    fn server_summary(m: &Observation, width: usize) -> Line {
        if m.used.1 == 0 {
            return Line::default();
        }
        if let Some((name, n, _)) = m.names.iter().find(|(_, _, tag)| *tag == Tag::Pqc) {
            let count = if name.len() + n.to_string().len() < width {
                n.to_string()
            } else {
                compact(*n)
            };
            let room = width - count.len() - 1;
            let name = if name.len() > room {
                format!("{}~", fit(name, room - 1))
            } else {
                fit(name, room)
            };
            Line::of(Style::Pqc, name).add(Style::Plain, format!(" {count}"))
        } else if m.names.iter().any(|(_, _, tag)| *tag == Tag::Unlisted) || m.used.0 > 0 {
            Line::of(Style::Warn, "Unlisted")
        } else {
            Line::of(Style::Dim, format!("{:<w$}0", "No PQC", w = width - 1))
        }
    }

    fn stack(&self, rows: usize, g: &Glyphs, event_height: usize, side: usize, paired: bool) -> Vec<Line> {
        let mut lines = Vec::new();
        let mut room = rows.saturating_sub(FRAME_ROWS + event_height);
        // QUIC is the single Transport measure and fits on its heading.
        let mut extra = room.saturating_sub(self.measures(APPLICATION).count());
        let mut columns = Vec::new();
        for (n, name, _) in LAYERS {
            if lines.len() >= rows {
                break;
            }
            let selected = self.layer == Some(n);
            if n == APPLICATION && side >= 8 {
                let server = if side >= 16 {
                    format!("{:<w$}Count", "SERVER PQC", w = side - 5)
                } else if side >= 12 {
                    format!("{:<w$}Count", "Server", w = side - 5)
                } else {
                    format!("{:<w$}#", "Server", w = side - 1)
                };
                columns.push((lines.len(), Line::of(Style::Title, server)));
            }
            let detail = selected && self.detail && extra > 0;
            let close_stack = paired && n == 1;
            if n <= 2 {
                let (open, close) = if close_stack && !detail { g.bottom } else { g.middle };
                let traffic = &self.sample.traffic;
                let data = if n == 2 {
                    format!("{} pkt/s", compact(self.sample.packet_rate))
                } else {
                    let name = if traffic.counters.packets == 0 {
                        "Idle"
                    } else {
                        link_name(traffic.linktype)
                    };
                    format!("{name}  {}", self.sample.rate)
                };
                let span = CENTER - 7 - name.len();
                let rule = g.horizontal.to_string().repeat(span.saturating_sub(data.len()));
                lines.push(
                    Line::of(Style::Info, format!("{open}{} ", g.horizontal))
                        .add(if selected { Style::Title } else { Style::Bold }, name)
                        .add(Style::Info, format!(" {rule} "))
                        .add(Style::Plain, fit(&data, span.min(data.len())))
                        .add(Style::Info, format!(" {close}")),
                );
            } else {
                if n == TRANSPORT
                    && side >= 8
                    && let Some(quic) = self.measures(TRANSPORT).next()
                {
                    columns.push((lines.len(), Self::server_summary(quic, side)));
                }
                lines.push(self.layer_bar(n, name, selected, g));
            }
            for (index, m) in self.measures(n).filter(|_| n == APPLICATION).enumerate() {
                if room == 0 {
                    break;
                }
                if side >= 8 {
                    columns.push((lines.len(), Self::server_summary(m, side)));
                }
                let (part, total) = m.used;
                lines.push(measure_line(
                    m.title,
                    &share(part, total),
                    &format!("{}/{}", compact(part), compact(total)),
                    if part > 0 { Style::Good } else { Style::Plain },
                    selected && self.measure == index,
                    g,
                ));
                room -= 1;
            }
            if detail {
                let edges = if close_stack {
                    g.bottom
                } else {
                    (g.vertical, g.vertical)
                };
                lines.push(self.detail_line(n, edges));
                extra -= 1;
            }
            if self.hex {
                for event in self.sample.wire.iter().filter(|e| e.source.layer() == n).take(extra) {
                    lines.push(Self::wire_line(event, g));
                    extra -= 1;
                }
            }
        }
        if !paired && rows >= FRAME_ROWS {
            self.event_rows(&mut lines, event_height, CENTER, g);
            let remaining = rows - lines.len() - 1;
            self.catalog_rows(&mut lines, remaining, g, false);
            lines.push(self.bottom(g));
        }
        // Leave a row above the client summary without moving the layers or server counts.
        let client_top = usize::from(columns.len() >= 3);
        for (i, server) in columns {
            let client = if i == client_top {
                let title = match side - 1 {
                    17.. => "CLIENT PQC OFFERS",
                    10.. => "CLIENT PQC",
                    _ => "CLIENT",
                };
                Line::of(Style::Title, title)
            } else if i == client_top + 1 {
                self.client_summary(side - 1)
            } else {
                Line::default()
            };
            let mut line = Line::of(Style::Plain, " ".repeat((side - 1).saturating_sub(client.len())));
            line.0.extend(client.0);
            line = line.add(Style::Plain, "  ");
            line.0.append(&mut lines[i].0);
            if server.len() > 0 {
                line = line.add(Style::Plain, " ");
                line.0.extend(server.0);
            }
            lines[i] = line;
        }
        lines
    }

    fn frame(&self, width: usize, rows: usize, g: &Glyphs) -> Vec<Line> {
        let base = FRAME_ROWS + self.measures(APPLICATION).count();
        let header = usize::from(rows > LAYERS.len());
        let body = rows - header;
        let requested = usize::from(self.detail) + if self.hex { self.sample.wire.len() } else { 0 };
        let spare = body.saturating_sub(base + requested);
        // At 80x24 the extended view fits one header, three chart rows,
        // twelve layer rows, seven table rows and one line of controls.
        // Paired tables reuse the stack's bottom status row for controls.
        let paired = width >= PANEL_MIN && spare >= 6;
        let chart = if !self.chart || spare < 3 || (width >= PANEL_MIN && spare < 9) {
            0
        } else if spare >= 13 {
            // Ten rows for the full tables and an odd chart height.
            ((spare - 11) | 1).min(9)
        } else if spare >= 12 {
            5
        } else {
            3
        };
        let free = spare - chart;
        let (panels, events) = if paired {
            (if free >= 10 { 10 } else { free.min(7) }, 0)
        } else {
            let catalog = if free >= 9 {
                8
            } else if free >= 6 {
                4
            } else {
                0
            };
            (0, (free - catalog).min(MAX_EVENTS + 3))
        };
        // The last column is reserved to avoid automatic wrapping.
        let x = width.saturating_sub(CENTER).div_ceil(2);
        let side = width.saturating_sub(CENTER + x + 1).min(42);
        let stack_rows = body - chart - if paired { free } else { 0 };
        let stack = self.stack(stack_rows, g, events, side, paired);
        let mut frame = Vec::with_capacity(rows);
        if header != 0 {
            let line = self.header(width, g);
            let mut centered = Line::of(Style::Plain, " ".repeat(width.saturating_sub(line.len()).div_ceil(2)));
            centered.0.extend(line.0);
            frame.push(centered);
        }
        if chart != 0 {
            let chart_width = width.min(112);
            for line in self.chart_lines(chart_width, chart) {
                let mut centered = Line::of(Style::Plain, " ".repeat((width - chart_width).div_ceil(2)));
                centered.0.extend(line.0);
                frame.push(centered);
            }
        }
        // Keep the layers directly below the chart. Leave spare rows at the bottom.
        for line in stack {
            let pad = if line.len() > CENTER { x - side - 1 } else { x };
            let mut centered = Line::of(Style::Plain, " ".repeat(pad));
            centered.0.extend(line.0);
            frame.push(centered);
        }
        if panels > 0 {
            let panel_width = width.min(101);
            for line in self.panels(panels, panel_width, g) {
                let mut centered = Line::of(Style::Plain, " ".repeat((width - panel_width).div_ceil(2)));
                centered.0.extend(line.0);
                frame.push(centered);
            }
            let mut footer = Line::of(Style::Plain, " ".repeat((width - panel_width).div_ceil(2)));
            footer.0.extend(self.controls(panel_width).0);
            frame.push(footer);
        }
        frame.resize_with(rows, Line::default);
        frame
    }
}
fn draw(frame: &[Line], width: usize, color: bool) {
    // A final newline would scroll the stack one row above the center.
    let mut out = String::from("\x1b[H");
    for (i, line) in frame.iter().enumerate() {
        if i != 0 {
            out.push_str("\r\n");
        }
        out.push_str("\x1b[2K");
        out.push_str(&line.render(width, color));
    }
    let mut stderr = std::io::stderr().lock();
    let _ = stderr.write_all(out.as_bytes());
    let _ = stderr.flush();
}

pub(super) fn run(stats: &LiveStats, stopped: &AtomicBool, keys: Receiver<Key>) {
    let mut view = Dashboard::new(stats);
    let g = if utf8() { &UTF8 } else { &ASCII };
    let mut size = None;
    let mut deadline = Instant::now();
    while !stopped.load(Ordering::Relaxed) {
        let mut dirty = false;
        let mut snapshot = false;
        while let Ok(key) = keys.try_recv() {
            if key == Key::Quit {
                super::super::live::request_stop();
                return;
            }
            if key == Key::Snapshot {
                snapshot = true;
            }
            view.key(key);
            if matches!(key, Key::Pause | Key::Faster | Key::Slower) {
                deadline = Instant::now();
            }
            dirty = true;
        }
        let current = terminal_size().unwrap_or((DEFAULT_WIDTH + 1, 32));
        if dirty || size != Some(current) || (!view.paused && Instant::now() >= deadline) {
            if !view.paused && Instant::now() >= deadline {
                view.refresh_sample(stats);
                if !dirty {
                    view.notice = None;
                }
                deadline = Instant::now() + Duration::from_secs_f64(view.refresh);
            }
            let (width, rows) = (current.0.saturating_sub(1), current.1);
            let mut frame = view.frame(width, rows, g);
            if snapshot {
                let mut text = String::new();
                for line in &frame {
                    text.push_str(line.render(width, false).trim_end());
                    text.push('\n');
                }
                view.notice = Some(
                    match std::fs::write("pqsee-live-snapshot.txt", text) {
                        Ok(()) => "Saved pqsee-live-snapshot.txt",
                        Err(_) => "Could not save snapshot",
                    }
                    .into(),
                );
                frame = view.frame(width, rows, g);
            }
            let screen = lock(&SCREEN);
            if !screen.alt {
                return;
            }
            draw(&frame, width, screen.color);
            size = Some(current);
        }
        thread::sleep(Duration::from_millis(40));
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{counters, fill, stats};
    use super::*;

    fn visible_stack(view: &Dashboard, rows: usize) -> Vec<String> {
        view.stack(rows, &UTF8, 0, 0, false)
            .into_iter()
            .map(|line| {
                assert_eq!(line.len(), CENTER);
                line.render(CENTER, false)
            })
            .collect()
    }

    fn screen(view: &Dashboard, columns: usize, rows: usize) -> Vec<String> {
        let width = columns - 1;
        let frame = view.frame(width, rows, &UTF8);
        assert_eq!(frame.len(), rows);
        frame
            .into_iter()
            .map(|line| {
                assert!(line.len() <= width, "{}", line.render(200, false));
                line.render(width, false)
            })
            .collect()
    }

    #[test]
    fn extended_dashboard_fits_one_80_by_24_terminal() {
        let mut stats = stats(true);
        Arc::get_mut(&mut stats).unwrap().setup.tui = true;
        fill(&stats);
        let mut view = Dashboard::new(&stats);
        view.refresh_sample(&stats);
        let lines = screen(&view, 80, 24);
        assert!(
            lines[0].contains("4,200 packets") && lines[0].contains("PQC records 6/10 60.0%"),
            "{}",
            lines[0]
        );
        assert!(lines[1..4].iter().any(|line| line.ends_with('*')));
        assert!(
            lines[4][..20].trim().is_empty()
                && lines[5].contains("CLIENT PQC OFFERS")
                && lines[4].ends_with("SERVER PQC    Count")
        );
        assert_eq!(lines[6][..20].trim(), "1");
        assert!(lines[5].ends_with("X25519MLKEM768    1"));
        for line in &lines[4..16] {
            assert!(matches!(line.chars().nth(20), Some('┏' | '┣' | '┃' | '┗')), "{line}");
            assert!(matches!(line.chars().nth(58), Some('┓' | '┫' | '┃' | '┛')), "{line}");
        }
        assert!(lines[16].contains("PQC EVENTS") && lines[16].contains("PQC CATALOG"));
        assert!(lines[16].ends_with("┓ ┏Observed┓") && lines[17].ends_with("┃    IDs ┃"));
        assert!(lines[17].contains("Time     Type       Algorithm"));
        assert!(lines[17].contains("Type         IDs  Share"));
        assert_eq!(
            lines[18],
            format!(
                "{} {} {}",
                separator(&UTF8, 40),
                separator(&UTF8, 27),
                separator(&UTF8, 10)
            )
        );
        assert!(!lines.join("\n").contains("newest first"));
        for (line, prefix) in
            lines[19..22]
                .iter()
                .zip(["Signature  MLDSA44", "Signature  ML-DSA-65", "Signature  MLDSA44"])
        {
            assert!(line.contains(prefix), "{line}");
        }
        assert!(lines[19].contains("All KEMs") && lines[20].contains("All sigs."));
        assert!(lines[21].contains("Total        307 100.0%"));
        assert!(lines[18..].iter().all(|line| line.chars().count() == 79));
        assert_eq!(
            lines[22],
            format!("{} {} {}", border(&UTF8, 40), border(&UTF8, 27), border(&UTF8, 10))
        );
        assert!(lines[23].starts_with("p pause") && lines[23].contains("q quit"));
        assert!(lines[23].ends_with("/307 PQC IDs"));
        view.key(Key::ToggleChart);
        let expanded = screen(&view, 80, 24);
        assert!(expanded[1].contains("APPLICATION") && expanded[21].contains("Stateful sig"));
        assert!(
            view.frame(79, 24, &ASCII)
                .iter()
                .all(|l| l.render(79, false).is_ascii())
        );
        view.key(Key::ToggleChart);
        assert_eq!(screen(&view, 80, 24), lines);
        assert_eq!(view.history.len(), 1);
    }

    #[test]
    fn server_count_is_right_aligned_and_separate_from_total_pqc_use() {
        let stats = stats(true);
        let mut view = Dashboard::new(&stats);
        view.sample.client_offers = (129, 139);
        for (i, n) in [114, 22, 5].into_iter().enumerate() {
            let m = &mut view.sample.measures[i].1;
            m.used = (n + 1, 139);
            m.names = vec![("X25519MLKEM768".into(), n, Tag::Pqc), ("Another".into(), 1, Tag::Pqc)];
        }
        for cols in [80, 121] {
            let lines = screen(&view, cols, 24);
            assert!(lines[4].ends_with("Count"));
            assert_eq!(lines[6][..(cols - CENTER) / 2].trim(), "129");
            assert!(lines[5].contains("115/139"));
            for (line, count) in lines[5..8].iter().zip(["114", "22", "5"]) {
                assert_eq!(line.chars().count(), lines[4].chars().count());
                assert!(line.ends_with(count) && line.contains("X25519MLKEM768"));
            }
        }
    }

    #[test]
    fn event_time_uses_record_timestamp_and_local_24_hour_clock() {
        let mut stats = stats(true);
        Arc::get_mut(&mut stats).unwrap().setup.tui = true;
        let zone = jiff::tz::TimeZone::system();
        let time = jiff::civil::date(2026, 12, 13).at(23, 7, 4, 0).to_zoned(zone).unwrap();
        stats.record(
            Kind::Ssl,
            &format!(
                r#"{{"ts":{}.25,"curve":"SecP384r1MLKEM1024"}}"#,
                time.timestamp().as_second()
            ),
        );
        stats.record(
            Kind::X509,
            &format!(
                r#"{{"ts":{},"certificate.sig_alg":"ML-DSA-65"}}"#,
                time.timestamp().as_second() + 1
            ),
        );
        let view = Dashboard::new(&stats);
        let lines = screen(&view, 80, 24);
        assert!(lines[20].starts_with("┃ 23:07:05 Signature  ML-DSA-65"));
        assert!(
            lines[19].starts_with("┃ 23:07:04 Hybrid KEM P-384+ML-KEM-1024"),
            "{}",
            lines[19]
        );
        assert!(lines[19].ends_with("┃ ┃      1 ┃"));
    }

    #[test]
    fn combined_offers_count_each_client_record_once_and_ignore_servers() {
        let stats = stats(true);
        stats.record(
            Kind::Ssl,
            r#"{"client_curves":[4588,29],"client_key_share_groups":[4588],"sigalgs":[5],"hashalgs":[9]}"#,
        );
        stats.record(
            Kind::Ssl,
            r#"{"client_curves":[29],"sigalgs":[5],"hashalgs":[9],"pqsee.transport":"quic"}"#,
        );
        stats.record(Kind::Ssh, r#"{"pqsee.client_kex_algorithms":["curve25519-sha256"],"pqsee.server_kex_algorithms":["mlkem768x25519-sha256"]}"#);
        stats.record(
            Kind::Ssh,
            r#"{"pqsee.server_kex_algorithms":["mlkem768x25519-sha256"]}"#,
        );
        stats.record(
            Kind::Ssh,
            r#"{"pqsee.client_kex_algorithms":["mlkem768x25519-sha256"]}"#,
        );
        stats.record(Kind::Ssl, r#"{"curve":"X25519MLKEM768"}"#);
        let mut view = Dashboard::new(&stats);
        assert_eq!(view.sample.client_offers, (3, 4));
        assert_eq!(view.sample.pqc_records, 1);
        view.history = [0.74, 0.75, 0.76].into();
        let lines = screen(&view, 80, 24);
        assert!(lines[1].starts_with("100%") && lines[2].starts_with(" 50%") && lines[3].starts_with("  0%"));
        assert_eq!(lines[6][..20].trim(), "3");
        assert!(lines[7..16].iter().all(|line| line.starts_with(&" ".repeat(20))));
    }

    #[test]
    fn chart_and_log_count_usage_and_ignore_offers() {
        let mut stats = stats(true);
        Arc::get_mut(&mut stats).unwrap().setup.tui = true;
        let mut view = Dashboard::new(&stats);
        view.refresh_sample(&stats);
        assert!(view.history.is_empty());
        assert!(screen(&view, 80, 24)[2].contains("Waiting for protocol records"));
        stats.record(Kind::Ssl, r#"{"client_curves":[4588],"curve":"x25519"}"#);
        view.refresh_sample(&stats);
        assert_eq!(view.history[0], 0.);
        assert!(view.sample.events.is_empty());
        stats.record(
            Kind::X509,
            r#"{"certificate.key_alg":"ML-DSA-65","certificate.sig_alg":"ML-DSA-65"}"#,
        );
        view.refresh_sample(&stats);
        assert_eq!(view.history[1], 0.5);
        assert_eq!(view.sample.events.len(), 1);
        assert!(screen(&view, 80, 24)[0].contains("1/2 50.0%"));
        for _ in 0..HISTORY {
            stats.record(Kind::Ssl, r#"{"curve":"X25519MLKEM768","pqsee.transport":"quic"}"#);
            view.refresh_sample(&stats);
        }
        assert_eq!(view.history.len(), HISTORY);
        assert!(view.history[0] > 0.5);
        assert_eq!(view.sample.events.len(), MAX_EVENTS);
        assert!(screen(&view, 80, 24)[20].contains("Hybrid KEM X25519+ML-KEM-768"));
        view.history = [0., 1., 0., 0., 0.5].into();
        let lines = screen(&view, 80, 24);
        assert!(lines[1].starts_with("100%") && lines[1].contains('/'));
        assert!(lines[2].ends_with('*') && lines[2].contains("||"));
        assert!(lines[3].starts_with("  0%") && lines[3].contains("\\-"));
    }

    #[test]
    fn layers_follow_the_chart_or_header_without_blank_rows() {
        for extended in [false, true] {
            let stats = stats(extended);
            fill(&stats);
            let mut view = Dashboard::new(&stats);
            for (cols, rows) in [(80, 24), (121, 34), (160, 60)] {
                let lines = screen(&view, cols, rows);
                let bottom = lines
                    .iter()
                    .position(|line| line.trim_start().starts_with("0% |"))
                    .unwrap();
                assert!(lines[bottom + 1].contains("APPLICATION"));
                view.key(Key::ToggleChart);
                assert!(screen(&view, cols, rows)[1].contains("APPLICATION"));
                view.key(Key::ToggleChart);
            }
        }
    }

    #[test]
    fn resizing_does_not_duplicate_the_catalog_or_wrap_side_columns() {
        let stats = stats(true);
        fill(&stats);
        let mut view = Dashboard::new(&stats);
        view.sample.measures[0].1.used = (u64::MAX - 1, u64::MAX);
        view.sample.client_offers = (u64::MAX - 1, u64::MAX);
        view.sample.measures[0].1.names = vec![("very-long-algorithm-name-to-truncate".to_owned(), 10000, Tag::Pqc)];
        for cols in [40, 57, 60, 63, 64, 78, 79, 80, 81, 82, 121, 180] {
            for rows in [4, 15, 20, 23, 24, 25, 26, 27, 28, 30, 32, 34, 40, 60] {
                let lines = screen(&view, cols, rows);
                let text = lines.join("\n");
                assert!(text.matches("PQC CATALOG").count() <= 1 && text.matches("PQC EVENTS").count() <= 1);
                for (_, name, _) in LAYERS {
                    let heading = name;
                    let line = lines.iter().find(|s| s.contains(heading)).unwrap();
                    assert_eq!(
                        line.chars().position(|c| matches!(c, '┏' | '┣' | '┗')),
                        Some((cols - CENTER) / 2),
                        "{line}"
                    );
                }
                if cols >= 80 && rows >= 24 {
                    assert!(text.contains("PQC CATALOG") && text.contains("PQC EVENTS"));
                }
            }
        }
    }

    #[test]
    fn catalog_stays_inside_the_centered_stack() {
        let mut stats = stats(true);
        Arc::get_mut(&mut stats).unwrap().system = Some(crate::capture::SystemInfo::collect(Some("test0")));
        fill(&stats);
        let view = Dashboard::new(&stats);
        for rows in [24, 34, 17] {
            let lines = visible_stack(&view, rows);
            assert_eq!(lines.len(), if rows >= 24 { 21 } else { 17 });
            for (line, expected) in lines.iter().zip([
                "APPLICATION",
                "TLS key exchange",
                "TLS 1.2 signature",
                "X.509 signature",
                "X.509 public key",
                "SSH key exchange",
                "SSH host key",
                "DNSSEC RRSIG",
                "DNSSEC DNSKEY",
                "TRANSPORT",
                "INTERNET",
                "LINK",
            ]) {
                assert!(line.contains(expected), "{line}");
            }
            let text = lines.join("\n");
            for bad in [
                "session keys",
                "offer",
                "ACTIVITY",
                "WIRE",
                "0x0800",
                "PQSee",
                ">",
                "+",
                "q quit",
            ] {
                assert!(!text.contains(bad), "{text}");
            }
        }
    }

    #[test]
    fn catalog_shares_use_pqc_entries_only_and_collapse_by_family() {
        let stats = stats(true);
        let view = Dashboard::new(&stats);
        let lines = visible_stack(&view, 24);
        assert!(lines[12].contains("PQC CATALOG   IDs  Share ┫ ┏Observed"));
        assert_eq!(view.sample.catalog.len(), 6);
        assert_eq!(view.sample.catalog_size, 307);
        for (line, (name, total, share)) in lines[14..20].iter().zip([
            ("KEM", 44, "14.3%"),
            ("Hybrid KEM", 67, "21.8%"),
            ("Signature", 132, "43.0%"),
            ("Hybrid sig.", 21, "6.8%"),
            ("Composite", 37, "12.1%"),
            ("Stateful sig", 6, "2.0%"),
        ]) {
            assert_eq!(*line, format!("┃ {name:<13} {total:>3} {share:>6} ┃ ┃      0 ┃"));
        }
        assert!(lines[20].contains("0/307 unique PQC IDs used"));
        let compact = visible_stack(&view, 20);
        assert!(compact[14].contains("111  36.2%") && compact[15].contains("196  63.8%"));
        let short = visible_stack(&view, 13);
        assert!(short[12].contains("0/307 unique PQC IDs used"));
    }

    #[test]
    fn catalog_deduplicates_the_same_identifier_across_layers() {
        let stats = stats(true);
        let group = |client, quic, code| {
            stats.wire(Wire {
                source: Source::TlsKeyShare { quic },
                client,
                algorithm: Named::TlsGroup(code),
                name: "group",
                bytes: &[],
            })
        };
        group(true, false, 0x11ec);
        group(false, true, 29);
        stats.record(Kind::Ssl, r#"{"client_curves":[4588],"curve":"unknown-65535"}"#);
        assert_eq!(Sample::read(&stats).unique, 0);

        group(false, true, 0x11ec);
        group(false, true, 0x11ec);
        stats.record(Kind::Ssl, r#"{"curve":"X25519MLKEM768","pqsee.transport":"quic"}"#);
        let sample = Sample::read(&stats);
        assert_eq!(sample.unique, 1);
        assert_eq!(sample.catalog["hybrid-kem"].used, 1);

        group(false, false, 0x11ec);
        stats.record(Kind::Ssl, r#"{"curve":"X25519MLKEM768","pqsee.transport":"tcp"}"#);
        stats.record(
            Kind::X509,
            r#"{"certificate.key_alg":"ML-DSA-65","certificate.sig_alg":"ML-DSA-65"}"#,
        );
        let mut view = Dashboard::new(&stats);
        let lines = visible_stack(&view, 24);
        assert!(lines[15].ends_with("┃ ┃      1 ┃"));
        assert!(lines[16].ends_with("┃ ┃      1 ┃"));
        assert!(lines[20].contains("2/307 unique PQC IDs used"));
        view.key(Key::Pause);
        group(false, false, 0x0201);
        let compact = visible_stack(&view, 20);
        assert!(compact[14].ends_with("┃ ┃      1 ┃"));
        assert!(compact[16].contains("FROZEN  2/307"));
        assert_eq!(Sample::read(&stats).unique, 3);
    }

    #[test]
    fn shares_use_the_capture_totals_and_the_correct_protocol() {
        let stats = stats(true);
        fill(&stats);
        let lines = visible_stack(&Dashboard::new(&stats), 24);
        assert!(lines[0].contains("████░░ PQC %   Used/All") && !lines[0].contains("66.7%"));
        assert!(lines[9].contains("░░░░░░  0.0% QUIC"));
        assert!(lines[1].contains("50.0%        1/2"));
        assert!(lines[10].contains("pkt/s"));
        assert!(lines[11].contains("kbit/s"));
    }

    #[test]
    fn bars_show_server_use_and_keep_empty_tracks_for_missing_data() {
        let stats = stats(true);
        let empty = visible_stack(&Dashboard::new(&stats), 24);
        assert!(empty[0].contains("APPLICATION ░░░░░░"));
        assert!(empty[9].contains("TRANSPORT   ░░░░░░     -"));
        for (client, code) in [(true, 29), (false, 0x11ec), (false, 29)] {
            stats.wire(Wire {
                source: Source::TlsKeyShare { quic: true },
                client,
                algorithm: Named::TlsGroup(code),
                name: "group",
                bytes: &[],
            });
        }
        let view = Dashboard::new(&stats);
        let filled = visible_stack(&view, 24);
        assert!(filled[9].contains("TRANSPORT   ███░░░ 50.0% QUIC   1/2"));
        assert!(
            view.frame(79, 24, &ASCII)
                .iter()
                .any(|line| line.render(79, false).contains("###... 50.0%"))
        );
    }

    #[test]
    fn all_layers_survive_short_windows_and_optional_details() {
        for extended in [false, true] {
            let stats = stats(extended);
            fill(&stats);
            let mut view = Dashboard::new(&stats);
            for key in [
                Key::ToggleWire,
                Key::ToggleDetail,
                Key::Layer(1),
                Key::Help,
                Key::Pause,
                Key::Layers,
            ] {
                view.key(key);
                for rows in 4..=40 {
                    let screen = screen(&view, 80, rows).join("\n");
                    for (n, name, _) in LAYERS {
                        assert!(screen.contains(name), "{screen}");
                        assert!(!screen.contains(&format!("{n} {name}")), "{screen}");
                    }
                    for hidden in ["TCP", "UDP", "IPv4", "IPv6", "App Trans"] {
                        assert!(!screen.contains(hidden), "{screen}");
                    }
                    if rows >= 17 {
                        assert!(screen.contains("SSH host key") && screen.contains("Ethernet"));
                        assert_eq!(screen.contains("DNSSEC DNSKEY"), extended);
                    }
                }
            }
        }
    }

    #[test]
    fn wire_hex_stays_inside_the_matching_layer() {
        let stats = stats(true);
        fill(&stats);
        let mut view = Dashboard::new(&stats);
        let original = visible_stack(&view, 24);
        view.key(Key::ToggleWire);
        let screen = visible_stack(&view, 24).join("\n");
        let (app, rest) = screen.split_once("TRANSPORT").unwrap();
        assert!(app.contains("11 ec 04 60") && app.contains("30 0a 06 08"));
        assert!(rest.contains("00 1d 00 20"));
        assert!(!screen.contains("01 02 03 04"));
        view.key(Key::ToggleWire);
        assert_eq!(visible_stack(&view, 24), original);
    }

    #[test]
    fn empty_rows_and_ascii_output() {
        let stats = stats(true);
        let view = Dashboard::new(&stats);
        let text = visible_stack(&view, 24).join("\n");
        assert!(text.contains("0/0") && text.contains("Idle") && !text.contains("0.0%"));
        assert!(
            view.stack(24, &ASCII, 0, 0, false)
                .iter()
                .all(|l| l.len() == CENTER && l.render(CENTER, false).is_ascii())
        );
    }

    #[test]
    fn navigation_skips_the_session_rollup_and_resets() {
        let stats = stats(true);
        fill(&stats);
        let mut view = Dashboard::new(&stats);
        let original = visible_stack(&view, 34);
        view.key(Key::Layer(4));
        for _ in 0..4 {
            view.key(Key::ScrollDown);
        }
        assert!(visible_stack(&view, 34)[5].contains(">SSH key exchange"));
        view.key(Key::PreviousLayer);
        assert_eq!(view.layer, Some(1));
        view.key(Key::NextLayer);
        assert_eq!(view.layer, Some(4));
        view.key(Key::Layers);
        assert_eq!(visible_stack(&view, 34), original);
    }

    #[test]
    fn optional_algorithm_detail_scrolls_inside_the_border() {
        let stats = stats(false);
        for n in 0..24 {
            stats.record(Kind::Ssl, &format!(r#"{{"curve":"group-{n:02}"}}"#));
        }
        let mut view = Dashboard::new(&stats);
        for _ in 0..50 {
            view.key(Key::PageDown);
        }
        let text = visible_stack(&view, 24).join("\n");
        assert!(text.contains("group-23") && !text.contains("DNSSEC DNSKEY") && !text.contains("QUIC key exchange"));
        view.key(Key::PageUp);
        assert!(visible_stack(&view, 24).join("\n").contains("group-22"));
    }

    #[test]
    fn frozen_view_can_be_inspected() {
        let stats = stats(true);
        fill(&stats);
        let mut view = Dashboard::new(&stats);
        view.key(Key::Pause);
        stats.record(Kind::Ssl, r#"{"curve":"x25519"}"#);
        view.key(Key::ToggleDetail);
        let frozen = visible_stack(&view, 24).join("\n");
        assert!(frozen.contains("FROZEN") && frozen.contains("50.0%        1/2"));
        view.key(Key::Pause);
        view.sample = Sample::read(&stats);
        assert!(visible_stack(&view, 24).join("\n").contains("33.3%        1/3"));
    }

    #[test]
    fn unlisted_groups_are_not_classical() {
        let stats = stats(true);
        stats.record(Kind::Ssl, r#"{"curve":"unknown-65535"}"#);
        let mut view = Dashboard::new(&stats);
        view.key(Key::ToggleDetail);
        let text = visible_stack(&view, 24).join("\n");
        assert!(text.contains("[unlisted]") && !text.contains("[classical]"));
    }

    #[test]
    fn large_counts_fit_the_stack() {
        let stats = stats(true);
        stats.progress(&counters(2_000_000, 1_400_000, 600_000, 2_000_000, 0), 1, 2, 1);
        let mut view = Dashboard::new(&stats);
        view.sample.measures[0].1.used = (u64::MAX - 1, u64::MAX);
        visible_stack(&view, 24);
    }
}
