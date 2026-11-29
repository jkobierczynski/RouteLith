//! Alerts in the server (architecture doc §12, §21.5 F1–F4): the rule
//! engine, fed by the store thread with every stored round, and the event
//! log it writes raised and cleared alerts, address changes and server
//! start and stop to.
//!
//! At start-up the alerts the last run left raised are read back from the
//! event log, and pattern rules get the newest stored rounds as history,
//! so a restart neither raises an alert twice nor forgets one. An alert
//! whose rule no longer applies to its series is cleared then.
//!
//! Baselines (F5) are computed from the hourly tier when the server starts
//! and again with each series' first round of a new hour. An alert raised
//! under a silence, or while the target's parent has an alert (F6), is
//! marked so in the event log, as is its clear: outputs leave both unsent.
//! Silences come from the configuration and from the UI; one that comes
//! into force while an alert is raised marks that alert from then on, so
//! its clear is not sent.
//!
//! Every event is also handed to the outputs (F7: syslog, JSON lines),
//! which queue it and send it from their own threads.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rl_alert::{Engine, RoundValues, Transition, active_from_events};
use rl_core::alert::RuleKind;
use rl_core::config::Config;
use rl_store::{EVENT_DAYS, Event, EventKind, EventLog, Reader, SeriesKey, StoredRound, Tier};
use rl_web::silences::Silences;
use rl_web::{AlertBoard, RuleInfo};

const DAY_MS: i64 = 86_400_000;
const HOUR_MS: i64 = 3_600_000;
/// How long the outputs may take to deliver what is queued at stop.
const OUTPUT_GRACE: Duration = Duration::from_secs(5);
/// How long after a start correlated alerts wait for the agents.
const SETTLE_MS: i64 = 3 * 60_000;

/// Why a raised alert is not sent: (silence, parent target).
type Quiet = (Option<String>, Option<String>);

/// One series as the alerts see it.
#[derive(Debug, Clone)]
pub(crate) struct SeriesAlerts {
    pub(crate) id: u64,
    pub(crate) key: SeriesKey,
    pub(crate) step_ms: u64,
    /// Names of the rules that apply.
    pub(crate) rules: Vec<String>,
}

#[derive(Debug)]
pub(crate) struct Alerting {
    engine: Engine,
    log: EventLog,
    pub(crate) board: Arc<AlertBoard>,
    keys: HashMap<u64, SeriesKey>,
    vantage: String,
    /// The address each series measured last, to notice changes.
    last_ip: HashMap<u64, IpAddr>,
    /// Events that could not be written.
    pub(crate) write_errors: u64,
    last_error: Option<String>,
    data_dir: PathBuf,
    /// Opened on the first baseline refresh.
    reader: Option<Reader>,
    /// Start of the hour each series' baselines were last computed for.
    baseline_hour: HashMap<u64, i64>,
    /// Configured and added at run time, shared with the UI.
    silences: Arc<Silences>,
    /// Group and parent of each target.
    targets: HashMap<String, (String, Option<String>)>,
    /// Silence and parent of each raised alert, by series and rule.
    quiet: HashMap<(u64, String), Quiet>,
    pub(crate) outputs: rl_out::Outputs,
    /// The agents' connections, for correlated rules (§21.7 G13): a
    /// disconnected agent's vantage does not count.
    agents: Option<Arc<rl_fed::status::Board>>,
    /// On-alert traces and pinned captures (§21.9 P12).
    captures: Option<Arc<crate::capture::Captures>>,
    /// Each trace's path status and its raw series by (vantage, target,
    /// family), for the diagnosis in raised alerts (§21.11 H3).
    paths: Option<(Arc<rl_web::PathBoard>, TraceKeys)>,
    /// Now, Unix milliseconds (replaced in tests).
    clock: fn() -> i64,
}

/// Each trace's raw series by (vantage, target, family).
pub(crate) type TraceKeys = HashMap<(String, String, String), u64>;

/// Build the engine and restore the last run's state.
pub(crate) fn start(
    cfg: &Config,
    series: &[SeriesAlerts],
    silences: Arc<Silences>,
    agents: Option<Arc<rl_fed::status::Board>>,
    now_ms: i64,
) -> Result<Alerting, String> {
    let data_dir = &cfg.server.data_dir;
    let mut engine = Engine::new(
        cfg.alerts.clone(),
        series.iter().map(|s| (s.id, s.rules.clone())),
    );
    engine.set_groups(series.iter().map(|s| {
        (
            s.id,
            (s.key.target.clone(), s.key.family.clone()),
            s.key.vantage.clone(),
        )
    }));
    // Agents reconnect within a minute or two of a restart: until then a
    // correlated alert is not cleared for want of their rounds.
    engine.settle_until(now_ms + SETTLE_MS);
    for (rule, series_id, n) in engine.unreachable_groups() {
        let what = series
            .iter()
            .find(|s| s.id == series_id)
            .map(|s| subject(Some(&s.key.target), Some(&s.key.family)))
            .unwrap_or_default();
        eprintln!(
            "routelith server: warning: {what}alert {rule:?} needs more vantages than the {n} that measure it, so it is never raised"
        );
    }
    let rules = cfg
        .alerts
        .iter()
        .map(|r| RuleInfo {
            name: r.name.clone(),
            kind: r.kind_name().to_string(),
            summary: r.summary(),
            series: series
                .iter()
                .filter(|s| s.rules.contains(&r.name))
                .map(|s| s.id)
                .collect(),
        })
        .collect();
    let log = EventLog::open(data_dir, EVENT_DAYS)
        .map_err(|e| format!("cannot open the event log: {e}"))?;
    let outputs = rl_out::Outputs::start(
        &cfg.outputs,
        cfg.targets
            .iter()
            .map(|t| (t.id.clone(), t.group.clone()))
            .collect(),
        Some(crate::render::email_graph(data_dir.clone())),
    )?;
    let past = rl_store::read_events(data_dir, now_ms - (EVENT_DAYS + 1) * DAY_MS, i64::MAX)
        .map_err(|e| format!("cannot read the event log: {e}"))?;
    let mut a = Alerting {
        engine: Engine::new(Vec::new(), []),
        log,
        board: Arc::new(AlertBoard::new(rules).with_shared_silences(silences.clone())),
        keys: series.iter().map(|s| (s.id, s.key.clone())).collect(),
        vantage: cfg.server.vantage.clone(),
        last_ip: HashMap::new(),
        write_errors: 0,
        last_error: None,
        data_dir: data_dir.clone(),
        reader: None,
        baseline_hour: HashMap::new(),
        silences,
        targets: cfg
            .targets
            .iter()
            .map(|t| (t.id.clone(), (t.group.clone(), t.parent.clone())))
            .collect(),
        quiet: HashMap::new(),
        clock: wall_clock_ms,
        outputs,
        agents,
        captures: None,
        paths: None,
    };

    // Alerts left raised: keep them, or clear those whose rule is gone.
    let mut stale = Vec::new();
    for active in active_from_events(&past) {
        if engine.restore_with(
            active.series,
            &active.rule,
            active.since_ms,
            active.value,
            active.vantages.clone(),
        ) {
            a.quiet.insert(
                (active.series, active.rule.clone()),
                (active.silenced_by.clone(), active.suppressed_by.clone()),
            );
        } else {
            stale.push(active);
        }
    }
    for s in stale {
        // The raise names the target even if the series is gone now.
        let raised = past.iter().rev().find(|e| {
            e.kind == EventKind::AlertRaised
                && e.series == Some(s.series)
                && e.rule.as_deref() == Some(s.rule.as_str())
        });
        let mut e = Event::new(
            now_ms,
            EventKind::AlertCleared,
            &cfg.server.vantage,
            String::new(),
        );
        e.series = Some(s.series);
        e.rule = Some(s.rule.clone());
        e.since = Some(s.since_ms);
        e.target = raised.and_then(|r| r.target.clone());
        e.family = raised.and_then(|r| r.family.clone());
        e.silenced_by = s.silenced_by.clone();
        e.suppressed_by = s.suppressed_by.clone();
        e.message = format!(
            "{}{} cleared: the rule no longer applies (configuration changed)",
            subject(e.target.as_deref(), e.family.as_deref()),
            s.rule
        );
        a.record(e);
    }

    warm(&mut engine, data_dir, series, now_ms);
    a.engine = engine;
    for s in series {
        a.refresh_baselines(s.id, now_ms);
    }
    a.mark_silenced(now_ms);
    let active = a.active();
    let e = Event::new(
        now_ms,
        EventKind::ServerStarted,
        &cfg.server.vantage,
        format!(
            "server started: {} series, {} alert rule{}, {} alert{} still raised",
            series.len(),
            cfg.alerts.len(),
            if cfg.alerts.len() == 1 { "" } else { "s" },
            active.len(),
            if active.len() == 1 { "" } else { "s" },
        ),
    );
    a.record(e);
    a.board.set_active(active);
    Ok(a)
}

/// `" (silenced by x)"`, `" (suppressed: parent y has an alert)"`, or both.
fn quiet_note(q: &Quiet) -> String {
    let mut s = String::new();
    if let Some(name) = &q.0 {
        s += &format!(" (silenced by {name})");
    }
    if let Some(parent) = &q.1 {
        s += &format!(" (suppressed: parent {parent} has an alert)");
    }
    s
}

/// Give pattern rules the newest stored rounds as history.
fn warm(engine: &mut Engine, data_dir: &Path, series: &[SeriesAlerts], now_ms: i64) {
    let window = |s: &SeriesAlerts| {
        engine
            .rules()
            .iter()
            .filter(|r| s.rules.contains(&r.name))
            .filter_map(|r| match &r.kind {
                RuleKind::Pattern(p) => Some(p.window()),
                RuleKind::Threshold(_) | RuleKind::PathChange(_) => None,
            })
            .max()
    };
    let wanted: Vec<(&SeriesAlerts, usize)> = series
        .iter()
        .filter_map(|s| Some((s, window(s)?)))
        .collect();
    if wanted.is_empty() {
        return;
    }
    let reader = match Reader::open(data_dir) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("routelith server: warning: alert history not loaded: {e}");
            return;
        }
    };
    for (s, n) in wanted {
        let span = i64::try_from(s.step_ms.saturating_mul(n as u64 + 2)).unwrap_or(i64::MAX);
        match reader.read(s.id, now_ms.saturating_sub(span), now_ms) {
            Ok(rounds) => {
                for r in &rounds[rounds.len().saturating_sub(n)..] {
                    engine.warm(s.id, &values(r));
                }
            }
            Err(e) => {
                eprintln!(
                    "routelith server: warning: alert history of {} not loaded: {e}",
                    s.key
                );
            }
        }
    }
}

/// An hourly point as a round: its quantiles as the replies, with its
/// real sent and received counts (not the graph's scaled ones), so the
/// loss is exact.
fn hour_values(p: &rl_store::RollupPoint) -> RoundValues {
    let mut v = RoundValues::from_sorted(p.ts_ms, p.sent, &p.quantiles_us);
    v.received = p.received.min(p.sent);
    v
}

fn wall_clock_ms() -> i64 {
    rl_fed::now_ms()
}

fn values(r: &StoredRound) -> RoundValues {
    RoundValues::from_sorted(r.ts_ms, u32::from(r.sent), &r.rtts_us)
}

/// Whether a series' vantage counts for correlated rules: the server's
/// own does, an agent's while it is connected or only briefly away.
fn counts(
    keys: &HashMap<u64, SeriesKey>,
    own: &str,
    agents: Option<&rl_fed::status::Board>,
    series: u64,
) -> bool {
    match (keys.get(&series), agents) {
        (Some(k), Some(board)) if k.vantage != own => board.counts(&k.vantage),
        _ => true,
    }
}

/// `target (family): ` for messages.
fn subject(target: Option<&str>, family: Option<&str>) -> String {
    match (target, family) {
        (Some(t), Some(f)) => format!("{t} ({f}): "),
        (Some(t), None) => format!("{t}: "),
        _ => String::new(),
    }
}

impl Alerting {
    /// Evaluate a round the store has just written.
    pub(crate) fn round(&mut self, series: u64, r: &StoredRound) {
        self.refresh_baselines(series, r.ts_ms);
        let (keys, own, agents) = (&self.keys, &self.vantage, &self.agents);
        let counts = |id: u64| counts(keys, own, agents.as_deref(), id);
        let transitions = self.engine.observe_with(series, &values(r), &counts);
        if !transitions.is_empty() {
            self.apply(transitions);
        } else if self.mark_silenced(r.ts_ms) {
            self.board.set_active(self.active());
        }
        if let Some(ip) = r.resolved {
            if let Some(old) = self.last_ip.insert(series, ip) {
                if old != ip {
                    let mut e = self.series_event(series, r.ts_ms, EventKind::IpChanged);
                    e.from = Some(old.to_string());
                    e.to = Some(ip.to_string());
                    e.message = format!(
                        "{}address changed from {old} to {ip}",
                        subject(e.target.as_deref(), e.family.as_deref())
                    );
                    self.record(e);
                }
            }
        }
    }

    /// Hand raises and clears to `c` from now on, starting with the
    /// alerts still raised from the last run.
    pub(crate) fn set_captures(&mut self, c: Arc<crate::capture::Captures>) {
        let raised: Vec<crate::capture::AlertNote> = self
            .engine
            .active()
            .iter()
            .filter_map(|a| {
                let k = self.keys.get(&a.series)?;
                Some(crate::capture::AlertNote {
                    raised: true,
                    series: a.series,
                    rule: a.rule.clone(),
                    vantages: if a.vantages.is_empty() {
                        vec![k.vantage.clone()]
                    } else {
                        a.vantages.clone()
                    },
                    target: k.target.clone(),
                    family: k.family.clone(),
                    // Still raised now: not late.
                    t_ms: (self.clock)(),
                    since_ms: a.since_ms,
                })
            })
            .collect();
        for e in c.restore(&raised, (self.clock)()) {
            self.record(e);
        }
        self.captures = Some(c);
    }

    /// Add the path diagnosis to alerts raised on traced targets.
    pub(crate) fn set_paths(&mut self, board: Arc<rl_web::PathBoard>, traces: TraceKeys) {
        self.paths = Some((board, traces));
    }

    /// The diagnosis banner of the trace behind `e`, if it names a bad or
    /// rate-limited hop.
    fn path_note(&self, e: &Event) -> Option<String> {
        let (board, traces) = self.paths.as_ref()?;
        let key = (e.vantage.clone(), e.target.clone()?, e.family.clone()?);
        let d = board.get(*traces.get(&key)?)?.diagnosis?;
        let limited = d
            .hops
            .iter()
            .any(|h| h.label == rl_path::diagnose::Label::RateLimited);
        (d.first_bad_hop.is_some() || limited).then(|| format!("; path: {}", d.summary))
    }

    /// Tell the captures about a raise or clear.
    fn capture(&mut self, t: &Transition) {
        let Some(c) = self.captures.clone() else {
            return;
        };
        let Some(k) = self.keys.get(&t.series) else {
            return;
        };
        let note = crate::capture::AlertNote {
            raised: t.raised,
            series: t.series,
            rule: t.rule.clone(),
            vantages: if t.vantages.is_empty() {
                vec![k.vantage.clone()]
            } else {
                t.vantages.clone()
            },
            target: k.target.clone(),
            family: k.family.clone(),
            t_ms: t.ts_ms,
            since_ms: t.since_ms,
        };
        for e in c.alert(&note, (self.clock)()) {
            self.record(e);
        }
    }

    /// Log and send raises and clears, and show the alerts raised now.
    fn apply(&mut self, transitions: Vec<Transition>) {
        for t in transitions {
            self.capture(&t);
            self.board.count(t.raised);
            let key = (t.series, t.rule.clone());
            let quiet = if t.raised {
                let q = self.quiet_for(&t);
                self.quiet.insert(key, q.clone());
                q
            } else {
                self.quiet.remove(&key).unwrap_or_default()
            };
            let e = self.alert_event(&t, &quiet);
            self.record(e);
        }
        self.board.set_active(self.active());
    }

    /// A route or AS path change of a trace: its target's path change
    /// rules (on the series of the same vantage and family) raise.
    fn path_change(&mut self, e: &Event) {
        let as_path = match e.kind {
            EventKind::RouteChanged => false,
            EventKind::AsPathChanged => true,
            _ => return,
        };
        let series: Vec<u64> = self
            .keys
            .iter()
            .filter(|(_, k)| {
                k.vantage == e.vantage
                    && Some(&k.target) == e.target.as_ref()
                    && Some(&k.family) == e.family.as_ref()
            })
            .map(|(&id, _)| id)
            .collect();
        // What changed, without the target's name (the alert adds it).
        let what = e
            .message
            .split_once(": ")
            .map_or(e.message.as_str(), |(_, rest)| rest)
            .to_string();
        let version = e.value.unwrap_or_default();
        let mut transitions = Vec::new();
        for id in series {
            transitions.extend(self.engine.path_change(id, as_path, e.t, version, &what));
        }
        if !transitions.is_empty() {
            self.apply(transitions);
        }
    }

    /// Active alerts with why each is not sent.
    fn active(&self) -> Vec<rl_alert::ActiveAlert> {
        let mut out = self.engine.active();
        for a in &mut out {
            if let Some((silence, parent)) = self.quiet.get(&(a.series, a.rule.clone())) {
                a.silenced_by.clone_from(silence);
                a.suppressed_by.clone_from(parent);
            }
        }
        out
    }

    /// The silence an alert is raised under, and the parent target that
    /// has an alert raised now.
    fn quiet_for(&self, t: &Transition) -> Quiet {
        let Some(key) = self.keys.get(&t.series) else {
            return (None, None);
        };
        let Some((_, parent)) = self.targets.get(&key.target) else {
            return (None, None);
        };
        let silence = self.silence_for(t.series, &t.rule, t.ts_ms);
        let parent = parent.as_ref().filter(|p| {
            self.engine.active().iter().any(|a| {
                a.series != t.series && self.keys.get(&a.series).is_some_and(|k| &k.target == *p)
            })
        });
        (silence, parent.cloned())
    }

    /// The silence in force at `t_ms` that covers `rule` on `series`.
    fn silence_for(&self, series: u64, rule: &str, t_ms: i64) -> Option<String> {
        let key = self.keys.get(&series)?;
        let (group, _) = self.targets.get(&key.target)?;
        self.silences
            .all()
            .into_iter()
            .find(|s| s.applies(&key.target, group, rule) && s.active_at(t_ms))
            .map(|s| s.name)
    }

    /// Mark raised alerts that a silence now in force covers, so their
    /// clear is not sent: one added from the UI, or a configured one that
    /// began after the raise. Whether any changed.
    fn mark_silenced(&mut self, now_ms: i64) -> bool {
        let unmarked: Vec<(u64, String)> = self
            .quiet
            .iter()
            .filter(|(_, q)| q.0.is_none())
            .map(|(k, _)| k.clone())
            .collect();
        let mut changed = false;
        for (series, rule) in unmarked {
            if let Some(name) = self.silence_for(series, &rule, now_ms) {
                eprintln!(
                    "routelith server: {}{rule} is silenced by {name} from now on",
                    self.keys
                        .get(&series)
                        .map(|k| subject(Some(&k.target), Some(&k.family)))
                        .unwrap_or_default()
                );
                if let Some(q) = self.quiet.get_mut(&(series, rule)) {
                    q.0 = Some(name);
                }
                changed = true;
            }
        }
        changed
    }

    /// Recompute the baselines of `series` once per hour, from its hourly
    /// points of the last 28 days. A read that fails leaves them unknown.
    fn refresh_baselines(&mut self, series: u64, now_ms: i64) {
        let used = self.engine.baselines_used(series);
        let Some(days) = used.iter().map(|(_, b)| b.days).max() else {
            return;
        };
        let hour = now_ms - now_ms.rem_euclid(HOUR_MS);
        if self.baseline_hour.get(&series).is_some_and(|&h| h >= hour) {
            return;
        }
        self.baseline_hour.insert(series, hour);
        if self.reader.is_none() {
            match Reader::open(&self.data_dir) {
                Ok(r) => self.reader = Some(r),
                Err(e) => {
                    eprintln!("routelith server: warning: baselines not computed: {e}");
                }
            }
        }
        let from = hour - i64::from(days) * 24 * HOUR_MS;
        let points = match &self.reader {
            Some(r) => r.read_tier(series, Tier::R1h, from, hour - 1),
            None => Ok(Vec::new()),
        };
        let hourly: Vec<RoundValues> = match points {
            Ok(p) => p.iter().map(hour_values).collect(),
            Err(e) => {
                eprintln!(
                    "routelith server: warning: baselines of series {series} not computed: {e}"
                );
                Vec::new()
            }
        };
        self.engine.set_hourly(series, &hourly, now_ms);
    }

    /// The store stopped cleanly: log it, and give the outputs a few
    /// seconds to deliver what they hold.
    pub(crate) fn stopped(&mut self, now_ms: i64) {
        let active = self.engine.active().len();
        let e = Event::new(
            now_ms,
            EventKind::ServerStopped,
            &self.vantage,
            format!(
                "server stopped with {active} alert{} raised",
                if active == 1 { "" } else { "s" }
            ),
        );
        self.record(e);
        self.close_outputs();
    }

    /// Give the outputs a few seconds to deliver what they hold, and end
    /// them: the process exiting would cut a delivery off midway.
    pub(crate) fn close_outputs(&mut self) {
        std::mem::replace(&mut self.outputs, rl_out::Outputs::none()).close(OUTPUT_GRACE);
    }

    fn series_event(&self, series: u64, t: i64, kind: EventKind) -> Event {
        let mut e = Event::new(t, kind, &self.vantage, String::new());
        e.series = Some(series);
        if let Some(k) = self.keys.get(&series) {
            // An agent's series: the event is about its vantage.
            e.vantage.clone_from(&k.vantage);
            e.target = Some(k.target.clone());
            e.family = Some(k.family.clone());
        }
        e
    }

    fn alert_event(&self, t: &Transition, quiet: &Quiet) -> Event {
        let kind = if t.raised {
            EventKind::AlertRaised
        } else {
            EventKind::AlertCleared
        };
        let mut e = self.series_event(t.series, t.ts_ms, kind);
        e.rule = Some(t.rule.clone());
        e.value = t.value.map(|v| (v * 1000.0).round() / 1000.0);
        e.since = Some(t.since_ms);
        e.silenced_by.clone_from(&quiet.0);
        e.suppressed_by.clone_from(&quiet.1);
        if !t.vantages.is_empty() || self.engine.correlated(&t.rule) {
            // About the target, seen from several vantages.
            e.vantage.clone_from(&self.vantage);
            e.vantages.clone_from(&t.vantages);
        }
        let path = if t.raised {
            self.path_note(&e).unwrap_or_default()
        } else {
            String::new()
        };
        e.message = format!(
            "{}{}{path}{}",
            subject(e.target.as_deref(), e.family.as_deref()),
            t.message,
            quiet_note(quiet)
        );
        e
    }

    /// An event from elsewhere (an agent's, or a trace's new path),
    /// logged and sent like any; a path change raises its alert rules.
    pub(crate) fn event(&mut self, e: Event) {
        let path = matches!(e.kind, EventKind::RouteChanged | EventKind::AsPathChanged);
        let copy = path.then(|| e.clone());
        self.record(e);
        if let Some(e) = copy {
            self.path_change(&e);
        }
    }

    /// Write an event, say it on stderr and queue it for the outputs. A
    /// write that fails is counted and reported, but does not stop the
    /// store.
    fn record(&mut self, mut e: Event) {
        if e.series.is_some() && (self.clock)().saturating_sub(e.t) > rl_store::events::LATE_MS {
            e.late = true;
            e.message = format!("late: {}", e.message);
        }
        eprintln!("routelith server: event: {}", e.message);
        self.outputs.send(&e);
        if let Err(err) = self.log.append(&e) {
            self.write_errors += 1;
            let msg = err.to_string();
            if self.last_error.as_deref() != Some(msg.as_str()) {
                eprintln!("routelith server: cannot write the event log: {msg}");
                self.last_error = Some(msg);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With the configured silences only.
    fn start(cfg: &Config, series: &[SeriesAlerts], now_ms: i64) -> Result<Alerting, String> {
        super::start(
            cfg,
            series,
            Arc::new(Silences::configured(cfg.silences.clone())),
            None,
            now_ms,
        )
    }

    const T0: i64 = 1_800_000_000_000;
    const STEP: i64 = 60_000;

    fn config(dir: &Path, rules: &str) -> Config {
        let src = format!(
            "[server]\ndata_dir = {:?}\n{rules}\n[[group]]\nname = \"g\"\n[[group.target]]\nname = \"a\"\nhost = \"192.0.2.1\"\n",
            dir.display().to_string()
        );
        let p = rl_core::config::parse(&src);
        p.config.unwrap_or_else(|| panic!("{:?}", p.diagnostics))
    }

    const SLOW: &str = "[defaults]\nalerts = [\"slow\"]\n[[alert]]\nname = \"slow\"\nmetric = \"median\"\ncondition = \"> 20ms\"\n";

    fn series(rules: &[&str]) -> Vec<SeriesAlerts> {
        vec![SeriesAlerts {
            id: 1,
            key: SeriesKey::new("local", "a", "v4"),
            step_ms: 60_000,
            rules: rules.iter().map(|s| s.to_string()).collect(),
        }]
    }

    fn round(i: i64, ms: u32, ip: &str) -> StoredRound {
        StoredRound {
            ts_ms: T0 + i * STEP,
            sent: 4,
            rtts_us: vec![ms * 1000; 4],
            errors: rl_store::ErrorCounts::default(),
            resolved: Some(ip.parse().unwrap()),
            timing: None,
            flags: 0,
        }
    }

    fn kinds(dir: &Path) -> Vec<(EventKind, Option<String>)> {
        rl_store::read_events(dir, 0, i64::MAX)
            .unwrap()
            .into_iter()
            .map(|e| (e.kind, e.rule))
            .collect()
    }

    #[test]
    fn a_raised_alert_on_a_traced_target_carries_the_diagnosis() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path(), SLOW);
        let mut a = start(&cfg, &series(&["slow"]), T0).unwrap();
        a.clock = || T0 + 2 * STEP;
        let board = Arc::new(rl_web::PathBoard::default());
        board.set(
            9,
            rl_web::PathStatus {
                diagnosis: Some(rl_path::diagnose::Diagnosis {
                    hops: Vec::new(),
                    first_bad_hop: Some(3),
                    first_bad_asn: None,
                    first_bad_org: None,
                    reached: true,
                    summary: "First bad hop: hop 3 (loss): loss 9.0 % from hop 3.".into(),
                }),
                ..rl_web::PathStatus::default()
            },
        );
        let traces = HashMap::from([(("local".into(), "a".into(), "v4".into()), 9)]);
        a.set_paths(board, traces);
        a.round(1, &round(0, 50, "192.0.2.1"));
        a.round(1, &round(1, 5, "192.0.2.1"));
        let events = rl_store::read_events(dir.path(), 0, i64::MAX).unwrap();
        let raised = events
            .iter()
            .find(|e| e.kind == EventKind::AlertRaised)
            .expect("raised");
        assert!(
            raised
                .message
                .contains("; path: First bad hop: hop 3 (loss): loss 9.0 % from hop 3."),
            "{}",
            raised.message
        );
        let cleared = events
            .iter()
            .find(|e| e.kind == EventKind::AlertCleared)
            .expect("cleared");
        assert!(!cleared.message.contains("path:"), "{}", cleared.message);
    }

    #[test]
    fn a_route_change_raises_its_rule_until_the_route_holds() {
        let dir = tempfile::tempdir().unwrap();
        let rules = "[defaults]\nalerts = [\"route\"]\n[[alert]]\nname = \"route\"\n\
                     type = \"route_changed\"\nhold = \"2m\"\n";
        let cfg = config(dir.path(), rules);
        let mut a = start(&cfg, &series(&["route"]), T0).unwrap();
        a.clock = || T0 + 2 * STEP;
        a.round(1, &round(0, 5, "192.0.2.1"));
        let mut e = Event::new(
            T0 + 30_000,
            EventKind::RouteChanged,
            "local",
            "a (v4): route changed to path version 2: hop 3: 192.0.2.3 -> 192.0.2.103",
        );
        e.target = Some("a".into());
        e.family = Some("v4".into());
        e.series = Some(9);
        e.value = Some(2.0);
        a.event(e.clone());
        // Another trace's change, and an AS path change, raise nothing more.
        let mut other = e.clone();
        other.target = Some("b".into());
        a.event(other);
        let mut asp = e.clone();
        asp.kind = EventKind::AsPathChanged;
        a.event(asp);
        assert_eq!(a.board.active().len(), 1);
        for i in 1..4 {
            a.round(1, &round(i, 5, "192.0.2.1"));
        }
        let k = kinds(dir.path());
        let alerts: Vec<&(EventKind, Option<String>)> = k
            .iter()
            .filter(|(k, _)| matches!(k, EventKind::AlertRaised | EventKind::AlertCleared))
            .collect();
        assert_eq!(
            alerts,
            vec![
                &(EventKind::AlertRaised, Some("route".to_string())),
                &(EventKind::AlertCleared, Some("route".to_string())),
            ]
        );
        let log = rl_store::read_events(dir.path(), 0, i64::MAX).unwrap();
        let raised = log
            .iter()
            .find(|e| e.kind == EventKind::AlertRaised)
            .unwrap();
        assert!(
            raised
                .message
                .contains("route raised: route changed to path version 2: hop 3"),
            "{}",
            raised.message
        );
        assert_eq!(raised.series, Some(1));
        let cleared = log
            .iter()
            .find(|e| e.kind == EventKind::AlertCleared)
            .unwrap();
        // Raised at 0:30, held 2 minutes: the round at 3:00 clears it.
        assert_eq!(cleared.t, T0 + 3 * STEP);
    }

    #[test]
    fn alerts_survive_a_restart_without_a_second_raise() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = config(tmp.path(), SLOW);
        let mut a = start(&cfg, &series(&["slow"]), T0).unwrap();
        a.round(1, &round(1, 30, "192.0.2.1"));
        assert_eq!(a.board.active().len(), 1);
        // Killed: no stop event. The next run picks the alert up.
        drop(a);
        let mut a = start(&cfg, &series(&["slow"]), T0 + 2 * STEP).unwrap();
        assert_eq!(a.board.active().len(), 1);
        a.round(1, &round(3, 40, "192.0.2.1"));
        a.round(1, &round(4, 10, "192.0.2.9"));
        a.stopped(T0 + 5 * STEP);
        assert!(a.board.active().is_empty());
        assert_eq!(
            kinds(tmp.path()),
            [
                (EventKind::ServerStarted, None),
                (EventKind::AlertRaised, Some("slow".into())),
                (EventKind::ServerStarted, None),
                (EventKind::AlertCleared, Some("slow".into())),
                (EventKind::IpChanged, None),
                (EventKind::ServerStopped, None),
            ]
        );
        let events = rl_store::read_events(tmp.path(), 0, i64::MAX).unwrap();
        assert_eq!(events[1].message, "a (v4): slow raised: median 30ms > 20ms");
        assert_eq!(events[3].since, Some(T0 + STEP));
        assert_eq!(
            (events[4].from.as_deref(), events[4].to.as_deref()),
            (Some("192.0.2.1"), Some("192.0.2.9"))
        );
    }

    #[test]
    fn a_correlated_alert_counts_connected_vantages_only() {
        let tmp = tempfile::tempdir().unwrap();
        let rule = "[[alert]]\nname = \"down\"\nmetric = \"loss\"\ncondition = \">= 100%\"\nmin_vantages = 2\n";
        let cfg = config(tmp.path(), rule);
        let list: Vec<SeriesAlerts> = [(1, "local"), (2, "genk"), (3, "gent")]
            .into_iter()
            .map(|(id, v)| SeriesAlerts {
                id,
                key: SeriesKey::new(v, "a", "v4"),
                step_ms: 60_000,
                rules: vec!["down".into()],
            })
            .collect();
        let board = Arc::new(rl_fed::status::Board::default());
        let addr = "192.0.2.7:1".parse().unwrap();
        board.connected("genk", 1, addr, "1", "linux", &[], T0);
        // gent never connects: its replayed rounds do not count.
        let mut a = super::start(
            &cfg,
            &list,
            Arc::new(Silences::configured(Vec::new())),
            Some(board.clone()),
            T0,
        )
        .unwrap();
        let mut dead = round(1, 5, "192.0.2.1");
        dead.rtts_us.clear();
        a.round(3, &dead);
        a.round(2, &dead);
        assert!(a.board.active().is_empty());
        a.round(1, &dead);
        let active = a.board.active();
        assert_eq!(active.len(), 1);
        assert_eq!(
            (active[0].series, &active[0].vantages[..]),
            (1, &["local".to_string(), "genk".to_string()][..])
        );
        // A restart brings it back with its vantages, under the series
        // that reports it, and does not raise it again.
        drop(a);
        let mut a = super::start(
            &cfg,
            &list,
            Arc::new(Silences::configured(Vec::new())),
            Some(board.clone()),
            T0 + 2 * STEP,
        )
        .unwrap();
        assert_eq!(a.board.active(), active);
        dead.ts_ms = T0 + 2 * STEP;
        a.round(2, &dead);
        a.round(1, &dead);
        // genk goes away after the settling time: one left, cleared.
        board.disconnected("genk", 1, T0 + 6 * STEP);
        // A short drop still counts; an outage, once reported, does not.
        dead.ts_ms = T0 + 6 * STEP;
        a.round(1, &dead);
        assert_eq!(a.board.active().len(), 1);
        assert_eq!(board.still_down("genk", 1), rl_fed::status::Change::Down);
        dead.ts_ms = T0 + 7 * STEP;
        a.round(1, &dead);
        assert!(a.board.active().is_empty());
        let events = rl_store::read_events(tmp.path(), 0, i64::MAX).unwrap();
        let alerts: Vec<(&str, &[String], &str)> = events
            .iter()
            .filter(|e| e.rule.is_some())
            .map(|e| (e.vantage.as_str(), &e.vantages[..], e.message.as_str()))
            .collect();
        assert_eq!(
            alerts,
            [
                (
                    "local",
                    &["local".to_string(), "genk".to_string()][..],
                    "a (v4): down raised: 2 of 3 vantages match (local, genk)"
                ),
                (
                    "local",
                    &["local".to_string()][..],
                    "a (v4): down cleared: 1 of 3 vantages match, fewer than 2"
                ),
            ]
        );
    }

    #[test]
    fn replayed_rounds_give_late_events_for_the_agents_vantage() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = config(tmp.path(), SLOW);
        let mut list = series(&["slow"]);
        list[0].key = SeriesKey::new("plant-genk", "a", "v4");
        let mut a = start(&cfg, &list, T0).unwrap();
        fn half_an_hour_in() -> i64 {
            T0 + 30 * STEP
        }
        a.clock = half_an_hour_in;
        a.round(1, &round(1, 30, "192.0.2.1")); // 29 minutes old: late
        a.round(1, &round(25, 10, "192.0.2.1")); // 5 minutes old: not late
        let events = rl_store::read_events(tmp.path(), 0, i64::MAX).unwrap();
        let alerts: Vec<(&str, bool, &str)> = events
            .iter()
            .filter(|e| e.rule.is_some())
            .map(|e| (e.vantage.as_str(), e.late, e.message.as_str()))
            .collect();
        assert_eq!(
            alerts,
            [
                (
                    "plant-genk",
                    true,
                    "late: a (v4): slow raised: median 30ms > 20ms"
                ),
                ("plant-genk", false, "a (v4): slow cleared: median 10ms"),
            ]
        );
    }

    #[test]
    fn events_reach_the_outputs_except_silenced_ones() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out.jsonl");
        let rules = format!(
            "{SLOW}[[alert]]\nname = \"fast\"\nmetric = \"median\"\ncondition = \"< 15ms\"\n\
             [[silence]]\nname = \"m\"\nalerts = [\"fast\"]\n\
             start = \"2020-01-01T00:00:00Z\"\nend = \"2099-01-01T00:00:00Z\"\n\
             [[output]]\nname = \"file\"\ntype = \"jsonl\"\npath = {:?}\n",
            out.display().to_string()
        );
        let mut cfg = config(tmp.path(), &rules);
        cfg.targets[0].alerts.push("fast".into());
        let mut a = start(&cfg, &series(&["slow", "fast"]), T0).unwrap();
        a.round(1, &round(1, 30, "192.0.2.1")); // slow raised
        a.round(1, &round(2, 10, "192.0.2.1")); // slow cleared, fast raised (silenced)
        a.stopped(T0 + 3 * STEP);
        let sent: Vec<(EventKind, Option<String>)> = std::fs::read_to_string(&out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str::<Event>(l).unwrap())
            .map(|e| (e.kind, e.rule))
            .collect();
        assert_eq!(
            sent,
            [
                (EventKind::ServerStarted, None),
                (EventKind::AlertRaised, Some("slow".into())),
                (EventKind::AlertCleared, Some("slow".into())),
                (EventKind::ServerStopped, None),
            ]
        );
        // The event log has the silenced raise too.
        assert!(kinds(tmp.path()).contains(&(EventKind::AlertRaised, Some("fast".into()))));
    }

    #[test]
    fn a_removed_rule_clears_its_alert_at_start_up() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = config(tmp.path(), SLOW);
        let mut a = start(&cfg, &series(&["slow"]), T0).unwrap();
        a.round(1, &round(1, 30, "192.0.2.1"));
        drop(a);
        let cfg = config(tmp.path(), "");
        let a = start(&cfg, &series(&[]), T0 + 2 * STEP).unwrap();
        assert!(a.board.active().is_empty());
        let events = rl_store::read_events(tmp.path(), 0, i64::MAX).unwrap();
        let cleared = &events[2];
        assert_eq!(cleared.kind, EventKind::AlertCleared);
        assert_eq!(cleared.target.as_deref(), Some("a"));
        assert_eq!(
            cleared.message,
            "a (v4): slow cleared: the rule no longer applies (configuration changed)"
        );
        assert_eq!(events[3].kind, EventKind::ServerStarted);
    }

    const TWO: &str = "[server]\ndata_dir = DIR\n[defaults]\nalerts = [\"slow\"]\n\
        [[alert]]\nname = \"slow\"\nmetric = \"median\"\ncondition = \"> 20ms\"\n\
        [[silence]]\nname = \"works\"\ntargets = [\"a\"]\nstart = \"2027-01-15T08:00:00Z\"\n\
        end = \"2027-01-15T09:00:00Z\"\n\
        [[group]]\nname = \"g\"\n[[group.target]]\nname = \"a\"\nhost = \"192.0.2.1\"\n\
        [[group.target]]\nname = \"b\"\nhost = \"192.0.2.2\"\nparent = \"a\"\n";

    fn two(dir: &Path) -> (Config, Vec<SeriesAlerts>) {
        let src = TWO.replace("DIR", &format!("{:?}", dir.display().to_string()));
        let p = rl_core::config::parse(&src);
        let cfg = p.config.unwrap_or_else(|| panic!("{:?}", p.diagnostics));
        let s = |id, t: &str| SeriesAlerts {
            id,
            key: SeriesKey::new("local", t, "v4"),
            step_ms: 60_000,
            rules: vec!["slow".into()],
        };
        (cfg, vec![s(1, "a"), s(2, "b")])
    }

    #[test]
    fn a_silence_added_while_raised_keeps_the_clear_unsent() {
        use rl_core::silence::{Silence, When};
        use rl_web::silences::Added;
        let tmp = tempfile::tempdir().unwrap();
        let cfg = config(tmp.path(), SLOW);
        let silences = Arc::new(Silences::load(Vec::new(), tmp.path(), T0).unwrap());
        let mut a = super::start(&cfg, &series(&["slow"]), silences.clone(), None, T0).unwrap();
        a.round(1, &round(1, 30, "192.0.2.1"));
        assert_eq!(a.board.active()[0].silenced_by, None);

        let window = When::Once {
            start_ms: T0 + 2 * STEP,
            end_ms: T0 + 60 * STEP,
        };
        let added = Added {
            silence: Silence {
                name: "ui-1".into(),
                targets: vec!["a".into()],
                groups: Vec::new(),
                alerts: vec!["slow".into()],
                when: window,
                line: 0,
            },
            by: Some("ann".into()),
            comment: "ISP works".into(),
            created_ms: T0 + STEP,
            ended_by: None,
        };
        silences.add(added, T0 + STEP).unwrap();
        // Still slow, inside the window: the raised alert is marked.
        a.round(1, &round(2, 30, "192.0.2.1"));
        assert_eq!(a.board.active()[0].silenced_by.as_deref(), Some("ui-1"));
        // A restart while the silence is in force keeps the mark.
        drop(a);
        let mut a = super::start(
            &cfg,
            &series(&["slow"]),
            silences.clone(),
            None,
            T0 + 3 * STEP,
        )
        .unwrap();
        assert_eq!(a.board.active()[0].silenced_by.as_deref(), Some("ui-1"));
        a.round(1, &round(4, 10, "192.0.2.1"));
        let events = rl_store::read_events(tmp.path(), 0, i64::MAX).unwrap();
        let cleared = events
            .iter()
            .find(|e| e.kind == EventKind::AlertCleared)
            .unwrap();
        assert_eq!(cleared.silenced_by.as_deref(), Some("ui-1"));
    }

    #[test]
    fn silences_and_parents_mark_alerts_not_to_send() {
        let tmp = tempfile::tempdir().unwrap();
        let (cfg, series) = two(tmp.path());
        // 2027-01-15T08:00:00Z, inside the silence.
        let t0 = T0;
        let at = |i: i64, ms: u32| StoredRound {
            ts_ms: t0 + i * STEP,
            ..round(0, ms, "192.0.2.1")
        };
        let mut a = start(&cfg, &series, t0).unwrap();
        a.round(1, &at(1, 30));
        // b fails while its parent a has an alert.
        a.round(2, &at(1, 30));
        let active = a.board.active();
        assert_eq!(active[0].silenced_by.as_deref(), Some("works"));
        assert_eq!(active[1].suppressed_by.as_deref(), Some("a"));
        assert_eq!(active[1].silenced_by, None, "the silence names a only");
        // A restart keeps the marks.
        drop(a);
        let mut a = start(&cfg, &series, t0 + 2 * STEP).unwrap();
        assert_eq!(a.board.active()[1].suppressed_by.as_deref(), Some("a"));
        // a clears; b raised again later is sent. The clears carry the marks.
        a.round(1, &at(3, 10));
        a.round(2, &at(3, 10));
        a.round(2, &at(4, 30));
        let events = rl_store::read_events(tmp.path(), 0, i64::MAX).unwrap();
        let alerts: Vec<_> = events
            .iter()
            .filter(|e| e.rule.is_some())
            .map(|e| {
                (
                    e.kind,
                    e.target.as_deref().unwrap(),
                    e.silenced_by.as_deref(),
                    e.suppressed_by.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            alerts,
            [
                (EventKind::AlertRaised, "a", Some("works"), None),
                (EventKind::AlertRaised, "b", None, Some("a")),
                (EventKind::AlertCleared, "a", Some("works"), None),
                (EventKind::AlertCleared, "b", None, Some("a")),
                (EventKind::AlertRaised, "b", None, None),
            ]
        );
        assert_eq!(
            events[1].message,
            "a (v4): slow raised: median 30ms > 20ms (silenced by works)"
        );
        assert_eq!(
            events[2].message,
            "b (v4): slow raised: median 30ms > 20ms (suppressed: parent a has an alert)"
        );
    }

    #[test]
    fn hourly_loss_uses_the_real_counts() {
        let p = rl_store::RollupPoint {
            ts_ms: T0,
            rounds: 60,
            sent: 1200,
            received: 1141,
            quantiles_us: (1..=rl_store::QUANTILES as u32).map(|i| i * 1000).collect(),
            down: Some(0),
        };
        let v = hour_values(&p);
        let loss = v.metric(rl_core::alert::Metric::Loss).unwrap();
        assert!((loss - 100.0 * 59.0 / 1200.0).abs() < 1e-9, "{loss}");
        assert_eq!(v.min_us, Some(1000));
    }

    #[test]
    fn baselines_come_from_the_hourly_tier() {
        use rl_store::{Writer, WriterOptions};
        let tmp = tempfile::tempdir().unwrap();
        let rule = "[defaults]\nalerts = [\"above\"]\n[[alert]]\nname = \"above\"\n\
            metric = \"median\"\ncondition = \"> baseline_p50_1d * 2\"\n";
        let cfg = config(tmp.path(), rule);
        // 26 hours of 10 ms rounds every 10 minutes before T0.
        let start_ms = T0 - 26 * HOUR_MS;
        let (mut w, _) = Writer::open(tmp.path(), WriterOptions::default(), start_ms).unwrap();
        let key = SeriesKey::new("local", "a", "v4");
        let id = w.register(std::slice::from_ref(&key)).unwrap()[0];
        for i in 0..26 * 6 {
            let mut r = round(0, 10, "192.0.2.1");
            r.ts_ms = start_ms + i * 600_000;
            w.append(id, r).unwrap();
        }
        w.close().unwrap();
        let series = vec![SeriesAlerts {
            id,
            key,
            step_ms: 60_000,
            rules: vec!["above".into()],
        }];
        let mut a = start(&cfg, &series, T0).unwrap();
        a.round(id, &round(1, 15, "192.0.2.1"));
        assert!(a.board.active().is_empty());
        a.round(id, &round(2, 25, "192.0.2.1"));
        let events = rl_store::read_events(tmp.path(), 0, i64::MAX).unwrap();
        assert_eq!(
            events.last().unwrap().message,
            "a (v4): above raised: median 25ms > baseline_p50_1d * 2 (= 20ms)"
        );
        // Without enough history the rule cannot raise.
        let tmp = tempfile::tempdir().unwrap();
        let cfg = config(tmp.path(), rule);
        let mut a = start(&cfg, &series, T0).unwrap();
        a.round(id, &round(1, 500, "192.0.2.1"));
        assert!(a.board.active().is_empty());
    }
}
