//! The evidence report of a traced path (architecture doc §8.9, §21.11
//! H4): one file for an ISP ticket with the hop table, the destination and
//! hop timelines, the diagnosis, the AS path, the route changes and the
//! alerts of a time window. HTML (self-contained, graphs as inline SVG)
//! or PDF (from [`rl_render::pdf`]), by `ctl report evidence` and
//! `GET /api/v1/reports/evidence/{target}`.
//!
//! With `anonymise`, private, CGNAT and link-local hops become "private
//! hop N" everywhere, names included, so the report can leave the
//! company.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use rl_core::addr::{AddrClass, classify};
use rl_path::diagnose::Diagnosis;
use rl_path::enrich::{AsnDb, as_path, as_path_text};
use rl_path::report::{HopRow, PathReport, Source};
use rl_path::version::{Change, PathVersion, diff, load_versions};
use rl_render::pdf::{Flow, Font, Rgb};
use rl_render::{Graph, Round};
use rl_store::{Event, EventKind, Reader, Resolution, StoreError};

/// Most events listed (the newest).
const MAX_EVENTS: usize = 300;
/// Most route changes listed (the newest).
const MAX_VERSIONS: usize = 50;
const GRAPH_WIDTH: u32 = 760;
const GRAPH_HEIGHT: u32 = 240;

/// Which trace and window.
#[derive(Debug, Clone)]
pub struct Spec {
    pub target: String,
    pub vantage: String,
    pub family: String,
    /// The target's host as configured.
    pub host: String,
    pub from_ms: i64,
    pub to_ms: i64,
    pub anonymise: bool,
    /// The trace's raw sweeps, its hop series (TTL 1 first) and the
    /// target's own ping series of the same vantage and family, if any.
    pub raw_series: u64,
    pub hop_series: Vec<u64>,
    pub dest_series: Option<u64>,
}

/// A path version seen in the window.
#[derive(Debug, Clone)]
pub struct VersionRow {
    pub version: u32,
    pub first_ms: i64,
    pub last_ms: i64,
    pub path: String,
    /// What changed from the version before it; empty for the first.
    pub change: String,
    pub as_path: Option<String>,
}

/// A rendered timeline.
#[derive(Debug, Clone)]
pub struct Timeline {
    pub title: String,
    pub svg: String,
}

/// Everything the report shows.
#[derive(Debug, Clone)]
pub struct Evidence {
    pub spec: Spec,
    pub generated_ms: i64,
    pub report: PathReport,
    pub diagnosis: Option<Diagnosis>,
    pub versions: Vec<VersionRow>,
    pub events: Vec<Event>,
    pub timelines: Vec<Timeline>,
    /// What each anonymised address is shown as.
    pub hidden: HashMap<IpAddr, String>,
}

fn hide(class: AddrClass) -> bool {
    matches!(
        class,
        AddrClass::Private | AddrClass::Cgnat | AddrClass::LinkLocal
    )
}

/// Every address in `s` that `swap` gives a replacement for, swapped.
/// An address is a run of hex digits, dots and colons that parses as one
/// (a trailing dot or colon is prose, not address).
fn replace_addrs(s: &str, swap: impl Fn(IpAddr) -> Option<String>) -> String {
    let addr_char = |c: char| c.is_ascii_hexdigit() || c == '.' || c == ':';
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find(addr_char) {
        out.push_str(&rest[..i]);
        let run = &rest[i..];
        let len = run.find(|c: char| !addr_char(c)).unwrap_or(run.len());
        let token = &run[..len];
        let core = token.trim_end_matches(['.', ':']);
        match core.parse::<IpAddr>().ok().and_then(&swap) {
            Some(to) => {
                out.push_str(&to);
                out.push_str(&token[core.len()..]);
            }
            None => out.push_str(token),
        }
        rest = &run[len..];
    }
    out.push_str(rest);
    out
}

/// Give `addr`, seen at `ttl`, a "private hop" label unless it has one.
fn label_hidden(hidden: &mut HashMap<IpAddr, String>, ttl: usize, addr: IpAddr) {
    if hidden.contains_key(&addr) {
        return;
    }
    let plain = format!("private hop {ttl}");
    let taken = |l: &str| hidden.values().any(|v| v == l);
    let label = if taken(&plain) {
        (2..)
            .map(|k| format!("private hop {ttl}.{k}"))
            .find(|l| !taken(l))
            .unwrap_or(plain)
    } else {
        plain
    };
    hidden.insert(addr, label);
}

impl Evidence {
    /// An address as the report shows it.
    fn addr(&self, a: IpAddr) -> String {
        self.hidden
            .get(&a)
            .cloned()
            .unwrap_or_else(|| a.to_string())
    }

    /// Text with every hidden address replaced, and any other private,
    /// CGNAT or link-local address too.
    fn scrub(&self, s: &str) -> String {
        if !self.spec.anonymise {
            return s.to_string();
        }
        replace_addrs(s, |a| {
            self.hidden
                .get(&a)
                .cloned()
                .or_else(|| hide(classify(a)).then(|| "private address".to_string()))
        })
    }

    fn title(&self) -> String {
        format!("Path evidence: {}", self.spec.target)
    }

    fn window(&self) -> String {
        format!(
            "{} to {}",
            rl_core::silence::format_time(self.spec.from_ms).trim_end_matches(" UTC"),
            rl_core::silence::format_time(self.spec.to_ms)
        )
    }

    fn host(&self) -> String {
        match self.spec.host.parse::<IpAddr>() {
            Ok(a) if self.spec.anonymise && hide(classify(a)) => "private destination".into(),
            _ => self.spec.host.clone(),
        }
    }

    fn counted(&self) -> String {
        match self.report.source {
            Source::Sweeps => format!("{} sweeps", self.report.sweeps),
            Source::HopSeries => format!(
                "{} hop rounds (older than the kept sweeps: no responders)",
                self.report.rounds
            ),
        }
    }

    fn current_as_path(&self) -> Option<&str> {
        self.versions.last().and_then(|v| v.as_path.as_deref())
    }
}

/// Render one series' smoke graph over the window.
fn timeline(
    reader: &Reader,
    id: u64,
    title: String,
    from_ms: i64,
    to_ms: i64,
) -> Result<Option<Timeline>, StoreError> {
    let g = reader.read_graph(id, from_ms, to_ms)?;
    if g.rounds.is_empty() {
        return Ok(None);
    }
    let view: Vec<Round<'_>> = g
        .rounds
        .iter()
        .map(|r| Round {
            ts_ms: r.ts_ms,
            sent: r.sent,
            rtts_us: &r.rtts_us,
        })
        .collect();
    let step_ms = match g.resolution {
        Resolution::Rollup(tier) => Some(tier.width_ms()),
        Resolution::Buckets(width) => Some(width),
        Resolution::Raw => reader.step_ms(id).and_then(|s| i64::try_from(s).ok()),
    };
    let svg = rl_render::render(
        &view,
        &Graph {
            title: &title,
            from_ms,
            to_ms,
            step_ms,
            width: GRAPH_WIDTH,
            height: GRAPH_HEIGHT,
            totals: Some((g.sent, g.received)),
        },
    );
    Ok(Some(Timeline { title, svg }))
}

/// Gather the report. `report` is the hop table of the window, already
/// enriched (names, AS numbers) as far as the caller can.
pub fn build(
    reader: &Reader,
    dir: &Path,
    spec: Spec,
    report: PathReport,
    asn: Option<&AsnDb>,
    now_ms: i64,
) -> Result<Evidence, StoreError> {
    let max_ttl = u8::try_from(spec.hop_series.len()).unwrap_or(u8::MAX);
    let diagnosis = crate::paths::diagnosis_of(&report, max_ttl);

    // Anonymise before anything is rendered: hop graphs have no addresses,
    // but their titles do.
    let mut hidden = HashMap::new();
    if spec.anonymise {
        for h in &report.hops {
            for r in h.responders.iter().filter(|r| hide(r.class)) {
                label_hidden(&mut hidden, usize::from(h.ttl), r.addr);
            }
        }
    }

    let mut timelines = Vec::new();
    let subject = format!("{} ({}, from {})", spec.target, spec.family, spec.vantage);
    let dest = spec.dest_series.or_else(|| {
        let last = report.hops.last()?;
        spec.hop_series.get(usize::from(last.ttl) - 1).copied()
    });
    if let Some(id) = dest {
        if let Some(t) = timeline(reader, id, subject.clone(), spec.from_ms, spec.to_ms)? {
            timelines.push(t);
        }
    }
    // The first bad hop's timeline, and the hop before it to compare.
    if let Some(bad) = diagnosis.as_ref().and_then(|d| d.first_bad_hop) {
        let last_ttl = report.hops.last().map_or(0, |h| h.ttl);
        for ttl in [bad.saturating_sub(1), bad] {
            if ttl == 0 || (ttl == last_ttl && spec.dest_series.is_none()) {
                continue;
            }
            let Some(&id) = spec.hop_series.get(usize::from(ttl) - 1) else {
                continue;
            };
            let who = report
                .hops
                .iter()
                .find(|h| h.ttl == ttl)
                .and_then(|h| h.responders.first())
                .map(|r| {
                    hidden
                        .get(&r.addr)
                        .cloned()
                        .unwrap_or_else(|| r.addr.to_string())
                })
                .unwrap_or_else(|| "???".into());
            let title = format!("hop {ttl}: {who}");
            if let Some(t) = timeline(reader, id, title, spec.from_ms, spec.to_ms)? {
                timelines.push(t);
            }
        }
    }

    // Path versions seen in the window, with what changed.
    let all: Vec<PathVersion> = load_versions(dir, spec.raw_series).unwrap_or_default();
    if spec.anonymise {
        let seen = all
            .iter()
            .filter(|v| v.last_ms >= spec.from_ms && v.first_ms <= spec.to_ms);
        for v in seen {
            for (i, hop) in v.hops.iter().enumerate() {
                for &a in hop.iter().filter(|&&a| hide(classify(a))) {
                    label_hidden(&mut hidden, i + 1, a);
                }
            }
        }
    }
    let mut versions = Vec::new();
    for (i, v) in all.iter().enumerate() {
        if v.last_ms < spec.from_ms || v.first_ms > spec.to_ms {
            continue;
        }
        let change = match i.checked_sub(1).and_then(|p| all.get(p)) {
            Some(prev) => Change {
                before: prev.clone(),
                after: v.clone(),
                diff: diff(prev, v),
            }
            .diff_text(),
            None => String::new(),
        };
        versions.push(VersionRow {
            version: v.version,
            first_ms: v.first_ms,
            last_ms: v.last_ms,
            path: v.summary().replace(' ', " → "),
            change,
            as_path: asn.map(|db| as_path_text(&as_path(db, &v.hops))),
        });
    }
    if versions.len() > MAX_VERSIONS {
        versions.drain(..versions.len() - MAX_VERSIONS);
    }

    // Alerts, route changes and traces of this target from this vantage.
    let mut events: Vec<Event> = rl_store::read_events(dir, spec.from_ms, spec.to_ms)?
        .into_iter()
        .filter(|e| {
            let mine = e.vantage == spec.vantage || e.vantages.contains(&spec.vantage);
            let about = e.target.as_deref() == Some(spec.target.as_str())
                && e.family.as_deref().is_none_or(|f| f == spec.family)
                || (e.kind == EventKind::SharedHop || e.kind == EventKind::SharedHopCleared)
                    && e.targets.contains(&spec.target);
            mine && about
        })
        .collect();
    if events.len() > MAX_EVENTS {
        events.drain(..events.len() - MAX_EVENTS);
    }

    let mut ev = Evidence {
        spec,
        generated_ms: now_ms,
        report,
        diagnosis,
        versions,
        events,
        timelines,
        hidden,
    };
    if ev.spec.anonymise {
        for r in ev
            .report
            .hops
            .iter_mut()
            .flat_map(|h| h.responders.iter_mut())
        {
            if hide(r.class) {
                r.rdns = None;
            }
        }
        let scrub = |ev: &Evidence, s: &str| ev.scrub(s);
        let versions: Vec<VersionRow> = ev
            .versions
            .iter()
            .map(|v| VersionRow {
                path: scrub(&ev, &v.path),
                change: scrub(&ev, &v.change),
                ..v.clone()
            })
            .collect();
        let events: Vec<Event> = ev
            .events
            .iter()
            .map(|e| {
                let mut e = e.clone();
                e.message = scrub(&ev, &e.message);
                e.from = e.from.as_deref().map(|s| scrub(&ev, s));
                e.to = e.to.as_deref().map(|s| scrub(&ev, s));
                e
            })
            .collect();
        ev.versions = versions;
        ev.events = events;
    }
    Ok(ev)
}

// ---------- shared formatting ----------

fn ms(us: Option<u64>) -> String {
    us.map_or_else(|| "–".into(), |us| format!("{:.1}", us as f64 / 1000.0))
}

fn msf(us: Option<f64>) -> String {
    us.map_or_else(|| "–".into(), |us| format!("{:.1}", us / 1000.0))
}

fn loss(h: &HopRow) -> String {
    if h.sent == 0 {
        "–".into()
    } else {
        format!("{:.1} %", h.loss_pct)
    }
}

/// Who answered at a hop: each responder (with its name), its share when
/// load-balanced.
fn responders(ev: &Evidence, h: &HopRow) -> Vec<String> {
    if h.responders.is_empty() {
        return vec![if h.sent > 0 && h.received == 0 {
            "no answer".into()
        } else {
            "–".into()
        }];
    }
    let many = h.responders.len() > 1;
    h.responders
        .iter()
        .map(|r| {
            let mut s = ev.addr(r.addr);
            if let Some(n) = &r.rdns {
                s = format!("{n} ({s})");
            }
            if many {
                let _ = write!(s, " {:.0} %", r.share_pct);
            }
            s
        })
        .collect()
}

fn asn(h: &HopRow) -> String {
    h.responders
        .first()
        .and_then(|r| {
            let a = r.asn?;
            Some(match &r.org {
                Some(o) => format!("AS{a} {o}"),
                None => format!("AS{a}"),
            })
        })
        .unwrap_or_else(|| {
            h.responders
                .first()
                .filter(|r| !r.class.is_public())
                .map_or_else(String::new, |r| r.class.as_str().to_string())
        })
}

fn label(ev: &Evidence, ttl: u8) -> String {
    ev.diagnosis
        .as_ref()
        .and_then(|d| d.hops.iter().find(|h| h.ttl == ttl))
        .map_or_else(String::new, |h| h.label.as_str().to_string())
}

fn reason(ev: &Evidence, ttl: u8) -> String {
    ev.diagnosis
        .as_ref()
        .and_then(|d| d.hops.iter().find(|h| h.ttl == ttl))
        .map_or_else(String::new, |h| h.reason.clone())
}

fn summary(ev: &Evidence) -> String {
    ev.diagnosis.as_ref().map_or_else(
        || "Too few probes in this window for a diagnosis.".to_string(),
        |d| d.summary.clone(),
    )
}

fn when(ms: i64) -> String {
    rl_core::silence::format_time(ms)
}

// ---------- HTML ----------

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

const STYLE: &str = "\
body{font:14px/1.45 system-ui,-apple-system,'Segoe UI',sans-serif;color:#1d1f23;background:#fff;margin:0}\
main{max-width:980px;margin:0 auto;padding:24px 16px}\
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 8px}\
.muted{color:#646a73}.diag{border-left:4px solid #1a9641;background:#f6f7f9;padding:8px 12px;margin:16px 0}\
.diag.bad{border-left-color:#d7191c}\
table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;padding:4px 6px;border-bottom:1px solid #e2e4e8;vertical-align:top}\
th{font-weight:600}td.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}\
.origin,.congestion{color:#d7191c;font-weight:600}.rate_limited{color:#2b6cd4}.downstream{color:#e67e22}\
.scroll{overflow-x:auto}figure{margin:12px 0}figure svg{max-width:100%;height:auto}\
@media print{main{max-width:none}h2{break-after:avoid}figure,tr{break-inside:avoid}}";

/// The report as one self-contained HTML page (no external requests).
pub fn html(ev: &Evidence) -> String {
    let mut o = String::new();
    let title = ev.title();
    let _ = write!(
        o,
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n<main>\n<h1>{}</h1>\n",
        esc(&title),
        esc(&title)
    );
    let _ = writeln!(
        o,
        "<p class=\"muted\">{} ({}) · from vantage {} · {} · {} · generated {}{}</p>",
        esc(&ev.host()),
        esc(&ev.spec.family),
        esc(&ev.spec.vantage),
        esc(&ev.window()),
        esc(&ev.counted()),
        esc(&when(ev.generated_ms)),
        if ev.spec.anonymise {
            " · private addresses anonymised"
        } else {
            ""
        }
    );
    let bad = ev
        .diagnosis
        .as_ref()
        .is_some_and(|d| d.first_bad_hop.is_some());
    let _ = writeln!(
        o,
        "<div class=\"diag{}\"><b>Diagnosis:</b> {}</div>",
        if bad { " bad" } else { "" },
        esc(&summary(ev))
    );
    if let Some(p) = ev.current_as_path() {
        let _ = writeln!(o, "<p><b>AS path:</b> {}</p>", esc(p));
    }

    o.push_str("<h2>Hops</h2>\n<div class=\"scroll\"><table>\n<thead><tr><th>Hop</th><th>Host</th><th>AS</th>\
                <th>Loss</th><th>Sent</th><th>Min</th><th>Median</th><th>Avg</th><th>Max</th><th>Jitter</th>\
                <th>Diagnosis</th></tr></thead>\n<tbody>\n");
    for h in &ev.report.hops {
        let l = label(ev, h.ttl);
        let _ = writeln!(
            o,
            "<tr><td class=\"n\">{}{}</td><td>{}</td><td>{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td>\
             <td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td>\
             <td class=\"n\">{}</td><td class=\"{}\" title=\"{}\">{}</td></tr>",
            h.ttl,
            if h.is_dest { " ◎" } else { "" },
            responders(ev, h)
                .iter()
                .map(|s| esc(s))
                .collect::<Vec<_>>()
                .join("<br>"),
            esc(&asn(h)),
            loss(h),
            h.sent,
            ms(h.min_us),
            ms(h.median_us),
            msf(h.avg_us),
            ms(h.max_us),
            msf(h.jitter_us),
            esc(&l),
            esc(&reason(ev, h.ttl)),
            esc(&l.replace('_', "-"))
        );
    }
    o.push_str("</tbody></table></div>\n<p class=\"muted\">Times in ms. ◎ the destination.</p>\n");
    let reasons: Vec<String> = ev
        .diagnosis
        .iter()
        .flat_map(|d| d.hops.iter())
        .filter(|h| !h.reason.is_empty() && h.label != rl_path::diagnose::Label::Silent)
        .map(|h| {
            format!(
                "<li>Hop {}: {} ({})</li>",
                h.ttl,
                esc(&h.reason),
                esc(h.label.as_str())
            )
        })
        .collect();
    if !reasons.is_empty() {
        let _ = writeln!(o, "<h2>Reasoning</h2>\n<ul>\n{}\n</ul>", reasons.join("\n"));
    }

    if !ev.timelines.is_empty() {
        o.push_str("<h2>Timelines</h2>\n");
        for t in &ev.timelines {
            let _ = writeln!(
                o,
                "<figure aria-label=\"{}\">{}</figure>",
                esc(&t.title),
                t.svg
            );
        }
    }

    o.push_str("<h2>Route changes</h2>\n");
    if ev.versions.len() <= 1 {
        let _ = writeln!(
            o,
            "<p>None in this window{}.</p>",
            ev.versions
                .first()
                .map(|v| format!(": path version {} throughout", v.version))
                .unwrap_or_default()
        );
    }
    if !ev.versions.is_empty() {
        o.push_str("<table>\n<thead><tr><th>Version</th><th>Seen</th><th>Path</th><th>Changed</th><th>AS path</th></tr></thead>\n<tbody>\n");
        for v in &ev.versions {
            let _ = writeln!(
                o,
                "<tr><td class=\"n\">{}</td><td>{} – {}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                v.version,
                esc(&when(v.first_ms)),
                esc(&when(v.last_ms)),
                esc(&v.path),
                esc(&v.change),
                esc(v.as_path.as_deref().unwrap_or("–"))
            );
        }
        o.push_str("</tbody></table>\n");
    }

    o.push_str("<h2>Events</h2>\n");
    if ev.events.is_empty() {
        o.push_str("<p>No alerts, route changes or traces of this target in this window.</p>\n");
    } else {
        o.push_str(
            "<table>\n<thead><tr><th>Time</th><th>Event</th><th>What</th></tr></thead>\n<tbody>\n",
        );
        for e in &ev.events {
            let _ = writeln!(
                o,
                "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(&when(e.t)),
                esc(e.kind.as_str()),
                esc(&e.message)
            );
        }
        o.push_str("</tbody></table>\n");
    }
    let _ = writeln!(
        o,
        "<p class=\"muted\">Routelith evidence report. The diagnosis is a hint read from the numbers above; \
         a router that rate-limits replies to itself can show loss that is not on the path.</p>\n</main>\n</body>\n</html>"
    );
    o
}

// ---------- PDF ----------

/// The report as a PDF.
pub fn pdf(ev: &Evidence) -> Result<Vec<u8>, String> {
    let mut f = Flow::new(format!("Routelith · {} · {}", ev.title(), ev.window()));
    f.text(&ev.title(), 18.0, Font::Bold, Rgb::BLACK);
    f.gap(2.0);
    f.text(
        &format!(
            "{} ({}) from vantage {} · {} · {} · generated {}{}",
            ev.host(),
            ev.spec.family,
            ev.spec.vantage,
            ev.window(),
            ev.counted(),
            when(ev.generated_ms),
            if ev.spec.anonymise {
                " · private addresses anonymised"
            } else {
                ""
            }
        ),
        9.0,
        Font::Regular,
        Rgb::GREY,
    );
    f.gap(8.0);
    f.text("Diagnosis", 11.0, Font::Bold, Rgb::BLACK);
    f.text(&summary(ev), 10.0, Font::Regular, Rgb::BLACK);
    if let Some(p) = ev.current_as_path() {
        f.gap(4.0);
        f.text(&format!("AS path: {p}"), 10.0, Font::Regular, Rgb::BLACK);
    }

    f.heading("Hops");
    let rows: Vec<Vec<String>> = ev
        .report
        .hops
        .iter()
        .map(|h| {
            vec![
                format!("{}{}", h.ttl, if h.is_dest { " *" } else { "" }),
                responders(ev, h).join(", "),
                asn(h),
                loss(h),
                h.sent.to_string(),
                ms(h.median_us),
                msf(h.avg_us),
                ms(h.max_us),
                msf(h.jitter_us),
                label(ev, h.ttl).replace('_', "-"),
            ]
        })
        .collect();
    f.table(
        &[24.0, 150.0, 88.0, 40.0, 30.0, 38.0, 38.0, 38.0, 32.0, 67.0],
        &[
            "Hop",
            "Host",
            "AS",
            "Loss",
            "Sent",
            "Median",
            "Avg",
            "Max",
            "Jitter",
            "Diagnosis",
        ],
        &rows,
        7.5,
    );
    f.text(
        "Times in ms. * the destination.",
        7.5,
        Font::Regular,
        Rgb::GREY,
    );
    if let Some(d) = &ev.diagnosis {
        let reasons: Vec<String> = d
            .hops
            .iter()
            .filter(|h| !h.reason.is_empty() && h.label != rl_path::diagnose::Label::Silent)
            .map(|h| format!("Hop {}: {} ({})", h.ttl, h.reason, h.label.as_str()))
            .collect();
        if !reasons.is_empty() {
            f.heading("Reasoning");
            for r in reasons {
                f.text(&format!("• {r}"), 9.0, Font::Regular, Rgb::BLACK);
            }
        }
    }

    if !ev.timelines.is_empty() {
        f.heading("Timelines");
        for t in &ev.timelines {
            f.image(&t.svg)?;
        }
    }

    f.heading("Route changes");
    if ev.versions.len() <= 1 {
        f.text(
            &format!(
                "None in this window{}.",
                ev.versions
                    .first()
                    .map(|v| format!(": path version {} throughout", v.version))
                    .unwrap_or_default()
            ),
            9.0,
            Font::Regular,
            Rgb::BLACK,
        );
    }
    if !ev.versions.is_empty() {
        let rows: Vec<Vec<String>> = ev
            .versions
            .iter()
            .map(|v| {
                vec![
                    v.version.to_string(),
                    format!("{} – {}", when(v.first_ms), when(v.last_ms)),
                    v.path.clone(),
                    v.change.clone(),
                    v.as_path.clone().unwrap_or_else(|| "–".into()),
                ]
            })
            .collect();
        f.table(
            &[34.0, 110.0, 150.0, 141.0, 80.0],
            &["Version", "Seen", "Path", "Changed", "AS path"],
            &rows,
            7.5,
        );
    }

    f.heading("Events");
    if ev.events.is_empty() {
        f.text(
            "No alerts, route changes or traces of this target in this window.",
            9.0,
            Font::Regular,
            Rgb::BLACK,
        );
    } else {
        let rows: Vec<Vec<String>> = ev
            .events
            .iter()
            .map(|e| vec![when(e.t), e.kind.as_str().to_string(), e.message.clone()])
            .collect();
        f.table(&[95.0, 75.0, 345.0], &["Time", "Event", "What"], &rows, 7.5);
    }
    f.gap(8.0);
    f.text(
        "The diagnosis is a hint read from the numbers above; a router that rate-limits replies \
         to itself can show loss that is not on the path.",
        8.0,
        Font::Regular,
        Rgb::GREY,
    );
    Ok(f.finish(&ev.title(), ev.generated_ms))
}

/// A file name for the report: `routelith-evidence-<target>-<from>.<ext>`.
pub fn file_name(ev: &Evidence, ext: &str) -> String {
    let safe: String = ev
        .spec
        .target
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let t = rl_core::silence::format_time(ev.spec.from_ms)
        .trim_end_matches(" UTC")
        .replace([' ', ':'], "")
        .replace('-', "");
    format!("routelith-evidence-{safe}-{t}.{ext}")
}

/// What an address is enriched with in a CLI run: AS numbers from
/// `asn_db`, no names (those need the server's lookups).
pub fn enrich_from_db(report: &mut PathReport, db: &AsnDb) {
    let info: HashMap<IpAddr, rl_path::enrich::HopInfo> = report
        .addrs()
        .into_iter()
        .map(|a| {
            let class = classify(a);
            let asn = db.lookup(a).filter(|_| class.is_public());
            (
                a,
                rl_path::enrich::HopInfo {
                    rdns: None,
                    asn: asn.map(|i| i.asn),
                    org: asn.map(|i| Arc::clone(&i.org)),
                    country: asn.map(|i| Arc::clone(&i.country)),
                    class,
                },
            )
        })
        .collect();
    report.enrich(&info);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_replaced_only_where_they_stand_alone() {
        let swap = |a: IpAddr| match a.to_string().as_str() {
            "10.0.0.1" => Some("P1".to_string()),
            "fd00::1" => Some("X".to_string()),
            _ => None,
        };
        assert_eq!(
            replace_addrs("hop 1: 10.0.0.1 -> 10.0.0.10; 10.0.0.1|8.8.8.8", swap),
            "hop 1: P1 -> 10.0.0.10; P1|8.8.8.8"
        );
        assert_eq!(
            replace_addrs("fd00::1a or fd00::1.", swap),
            "fd00::1a or X."
        );
        assert_eq!(
            replace_addrs("AS13335 at 12:30:00", swap),
            "AS13335 at 12:30:00"
        );
    }

    #[test]
    fn labels_stay_apart_per_hop() {
        let mut h = HashMap::new();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        label_hidden(&mut h, 1, ip("192.168.1.1"));
        label_hidden(&mut h, 1, ip("192.168.1.2"));
        label_hidden(&mut h, 1, ip("192.168.1.1"));
        label_hidden(&mut h, 2, ip("10.0.0.1"));
        assert_eq!(h[&ip("192.168.1.1")], "private hop 1");
        assert_eq!(h[&ip("192.168.1.2")], "private hop 1.2");
        assert_eq!(h[&ip("10.0.0.1")], "private hop 2");
    }
}

// ---------- HTTP ----------

/// The window when none is given.
const DEFAULT_WINDOW_MS: i64 = 60 * 60_000;

#[derive(Debug, serde::Deserialize)]
pub(crate) struct EvidenceQuery {
    vantage: Option<String>,
    family: Option<String>,
    from: Option<i64>,
    to: Option<i64>,
    /// `3h`, `30h` or `10d`, ending at `to`.
    range: Option<String>,
    /// `html` (default) or `pdf`.
    format: Option<String>,
    /// `1` or `true` hides private, CGNAT and link-local hops.
    anonymise: Option<String>,
}

/// The target's own ping series of the trace's vantage: the same family
/// first, else any.
pub(crate) fn dest_series(series: &[crate::SeriesInfo], t: &crate::TraceInfo) -> Option<u64> {
    let mine = |s: &&crate::SeriesInfo| s.key.target == t.target && s.key.vantage == t.vantage;
    series
        .iter()
        .filter(mine)
        .find(|s| s.key.family == t.family)
        .or_else(|| series.iter().find(mine))
        .map(|s| s.id)
}

/// `GET /api/v1/reports/evidence/{target}?format=html|pdf`: the evidence
/// report of a trace over a window (default the last hour).
pub(crate) async fn handler(
    axum::extract::State(s): axum::extract::State<Arc<crate::AppState>>,
    target: Result<axum::extract::Path<String>, axum::extract::rejection::PathRejection>,
    q: Result<axum::extract::Query<EvidenceQuery>, axum::extract::rejection::QueryRejection>,
) -> axum::response::Response {
    use axum::http::{StatusCode, header};
    use axum::response::IntoResponse;
    let (axum::extract::Path(target), axum::extract::Query(q)) = match (target, q) {
        (Ok(t), Ok(q)) => (t, q),
        (Err(e), _) => return crate::error(StatusCode::NOT_FOUND, e.body_text()),
        (_, Err(e)) => return crate::error(StatusCode::BAD_REQUEST, e.body_text()),
    };
    let pdf_wanted = match q.format.as_deref() {
        None | Some("html") => false,
        Some("pdf") => true,
        Some(_) => return crate::error(StatusCode::BAD_REQUEST, "format: html or pdf"),
    };
    let anonymise = match q.anonymise.as_deref() {
        None | Some("0" | "false") => false,
        Some("" | "1" | "true") => true,
        Some(_) => return crate::error(StatusCode::BAD_REQUEST, "anonymise: true or false"),
    };
    let trace = match crate::paths::find(&s, &target, q.vantage.as_deref(), q.family.as_deref()) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let from = match (q.from, &q.range) {
        (None, None) => Some(q.to.unwrap_or_else(crate::api::now_ms) - DEFAULT_WINDOW_MS),
        (f, _) => f,
    };
    let (from, to) = match crate::api::RangeQuery::new(from, q.to, q.range.clone()).resolve() {
        Ok(r) => r,
        Err(r) => return r,
    };
    if from >= to {
        return crate::error(StatusCode::BAD_REQUEST, "from must be before to");
    }
    let spec = Spec {
        target: trace.target.clone(),
        vantage: trace.vantage.clone(),
        family: trace.family.clone(),
        host: trace.host.clone(),
        from_ms: from,
        to_ms: to,
        anonymise,
        raw_series: trace.raw_series,
        hop_series: trace.hops.iter().map(|h| h.id).collect(),
        dest_series: dest_series(&s.series, &trace),
    };
    let reader = Arc::clone(&s.reader);
    let dir = s.data_dir.clone();
    let (raw, hops) = (spec.raw_series, spec.hop_series.clone());
    let read = tokio::task::spawn_blocking(move || {
        rl_path::report::read(&reader, &dir, raw, &hops, from, to)
    })
    .await;
    let mut report = match read {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return crate::error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        Err(e) => return crate::error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let mut asn = None;
    if let Some(en) = &s.enricher {
        let info = en.hops(&report.addrs(), crate::paths::RDNS_WAIT).await;
        report.enrich(&info);
        asn = en.asn.as_ref().and_then(rl_path::enrich::AsnSource::get);
    }
    let state = Arc::clone(&s);
    let now = crate::api::now_ms();
    let built = tokio::task::spawn_blocking(move || {
        let ev = build(
            &state.reader,
            &state.data_dir,
            spec,
            report,
            asn.as_deref(),
            now,
        )
        .map_err(|e| e.to_string())?;
        if pdf_wanted {
            pdf(&ev).map(|b| (file_name(&ev, "pdf"), Ok(b)))
        } else {
            Ok((file_name(&ev, "html"), Err(html(&ev))))
        }
    })
    .await;
    match built {
        Ok(Ok((name, Ok(pdf)))) => (
            [
                (header::CONTENT_TYPE, "application/pdf".to_string()),
                (
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{name}\""),
                ),
                (header::CACHE_CONTROL, "no-store".to_string()),
            ],
            pdf,
        )
            .into_response(),
        Ok(Ok((name, Err(html)))) => (
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
                (
                    header::CONTENT_SECURITY_POLICY,
                    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; \
                     frame-ancestors 'none'"
                        .to_string(),
                ),
                (
                    header::CONTENT_DISPOSITION,
                    format!("inline; filename=\"{name}\""),
                ),
                (header::CACHE_CONTROL, "no-store".to_string()),
            ],
            html,
        )
            .into_response(),
        Ok(Err(e)) => crate::error(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(e) => crate::error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
