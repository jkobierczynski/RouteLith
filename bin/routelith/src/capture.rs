//! On-alert traces and pinned captures (architecture doc §21.9 P11, P12).
//!
//! A target with `trace = "on_alert"` is traced while one of its alerts is
//! raised and `trace_hold` after it clears; "Trace now" runs the same trace
//! by hand for ten minutes. Each such trace counts against
//! `max_trace_targets` and `max_pps` while it runs; one that would go over
//! is skipped with an event.
//!
//! Every alert raised on a traced target (on_alert or continuous) pins the
//! sweeps of its span, from one trace step before the raise to
//! `trace_hold` after the clear: once the span has ended they are copied
//! from the raw tier (kept 7 days) to `data_dir/pinned/<id>/`, kept 400
//! days as evidence for an ISP ticket. `pin.json` there is written at the
//! raise, so a restart picks the pin up again.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rl_store::{Event, EventKind};
use rl_web::captures::{PinInfo, TRACE_NOW_MS, TraceRun};
use tokio::sync::watch;

/// How long pins are kept.
pub(crate) const PIN_DAYS: i64 = 400;
const DAY_MS: i64 = 86_400_000;
/// How long after a span ends its sweeps are copied: late sweeps finish
/// and the raw tier syncs (once a second) first.
const PIN_SETTLE_MS: i64 = 30_000;
/// How often [`Captures::tick`] runs.
pub(crate) const TICK: Duration = Duration::from_secs(1);
/// How long an agent runs an on_alert trace it was told to run, unless
/// told again: an agent that loses the server stops within this.
const LEASE_MS: u32 = 5 * 60_000;
/// How often a running agent trace is told again.
const RENEW_MS: i64 = 60_000;

/// One trace, as captures see it.
#[derive(Clone)]
pub(crate) struct Entry {
    pub(crate) raw_series: u64,
    pub(crate) vantage: String,
    pub(crate) target: String,
    pub(crate) family: String,
    /// For this server's own on_alert traces: the trace to run.
    pub(crate) job: Option<rl_sched::TraceJob>,
    /// An agent's on_alert trace: the agent (`vantage`) runs it when told.
    pub(crate) remote: bool,
    pub(crate) step_ms: i64,
    pub(crate) hold_ms: i64,
    /// Probes per second at most while it runs.
    pub(crate) pps: f64,
}

/// The budget on_alert traces share (§21.9 P11).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Budget {
    pub(crate) max_traces: u32,
    /// This vantage's continuous traces.
    pub(crate) continuous: u32,
    pub(crate) max_pps: f64,
    /// What the targets and continuous traces need on average.
    pub(crate) base_pps: f64,
}

/// Where traces send their results, and where events go.
pub(crate) struct Senders {
    pub(crate) open: rl_sched::OpenTracer,
    pub(crate) sink: rl_sched::Sink,
    pub(crate) sweeps: rl_sched::SweepSink,
    /// For events from outside the store thread.
    pub(crate) event: Arc<dyn Fn(Event) -> bool + Send + Sync>,
    /// Tells an agent to run one of its on_alert traces for so many ms
    /// (0 stops it); false if the agent is not connected.
    pub(crate) agent_run: Option<AgentRun>,
}

/// See [`Senders::agent_run`].
pub(crate) type AgentRun = Arc<dyn Fn(&str, u64, u32) -> bool + Send + Sync>;

/// A raise or clear on a series.
#[derive(Debug, Clone)]
pub(crate) struct AlertNote {
    pub(crate) raised: bool,
    pub(crate) series: u64,
    pub(crate) rule: String,
    /// The vantages that saw it.
    pub(crate) vantages: Vec<String>,
    pub(crate) target: String,
    pub(crate) family: String,
    /// The round that raised or cleared it.
    pub(crate) t_ms: i64,
    /// When the alert was raised (its `since`): names its pin.
    pub(crate) since_ms: i64,
}

struct Run {
    /// This server's own trace: how to stop it, and its task. `None` for
    /// an agent's, which runs on a lease renewed every [`RENEW_MS`].
    local: Option<(watch::Sender<bool>, tokio::task::JoinHandle<()>)>,
    /// When an agent's lease was last renewed.
    leased_at: i64,
    since_ms: i64,
    /// Raised alerts that keep it running: (series, rule).
    alerts: BTreeSet<(u64, String)>,
    /// When the last alert's hold ends.
    hold_until: i64,
    /// When a "Trace now" ends.
    manual_until: i64,
}

#[derive(Default)]
struct State {
    runs: HashMap<u64, Run>,
    pins: HashMap<String, PinInfo>,
    /// Pins whose copy is under way.
    copying: BTreeSet<String>,
    expired_at: i64,
}

pub(crate) struct Captures {
    dir: PathBuf,
    entries: Vec<Entry>,
    budget: Budget,
    rt: tokio::runtime::Handle,
    senders: Mutex<Option<Senders>>,
    state: Mutex<State>,
}

impl std::fmt::Debug for Captures {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Captures")
            .field("traces", &self.entries.len())
            .finish_non_exhaustive()
    }
}

/// `target (family): `.
fn subject(e: &Entry) -> String {
    format!("{} ({}): ", e.target, e.family)
}

/// A pin's id: when the alert was raised, the trace, the rule; letters,
/// digits, '-', '_' and '.' only.
fn pin_id(t_ms: i64, raw: u64, what: &str) -> String {
    let what: String = what
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{t_ms}-{raw}-{what}")
}

fn minutes(ms: i64) -> String {
    let m = (ms.max(0) + 30_000) / 60_000;
    if m == 1 {
        "1 minute".to_string()
    } else {
        format!("{m} minutes")
    }
}

/// Write `pin.json` (atomically).
fn write_pin(dir: &Path, pin: &PinInfo) -> std::io::Result<()> {
    let d = dir.join("pinned").join(&pin.id);
    std::fs::create_dir_all(&d)?;
    let tmp = d.join("pin.json.tmp");
    let body = serde_json::to_vec_pretty(pin).map_err(std::io::Error::other)?;
    std::fs::write(&tmp, body)?;
    std::fs::rename(&tmp, d.join("pin.json"))
}

/// Every `pin.json` under `data_dir/pinned/`.
fn load_pins(dir: &Path) -> HashMap<String, PinInfo> {
    let mut out = HashMap::new();
    let Ok(entries) = std::fs::read_dir(dir.join("pinned")) else {
        return out;
    };
    for entry in entries.flatten() {
        let p = entry.path().join("pin.json");
        match std::fs::read(&p).map(|b| serde_json::from_slice::<PinInfo>(&b)) {
            Ok(Ok(pin)) => {
                out.insert(pin.id.clone(), pin);
            }
            Ok(Err(e)) => eprintln!("routelith server: warning: {}: {e}", p.display()),
            Err(_) => {}
        }
    }
    out
}

impl Captures {
    pub(crate) fn new(dir: &Path, entries: Vec<Entry>, budget: Budget) -> Self {
        Self {
            dir: dir.to_path_buf(),
            entries,
            budget,
            rt: tokio::runtime::Handle::current(),
            senders: Mutex::new(None),
            state: Mutex::new(State {
                pins: load_pins(dir),
                ..State::default()
            }),
        }
    }

    /// Where traces send their results; until then none start.
    pub(crate) fn connect(&self, s: Senders) {
        *self.senders.lock().unwrap_or_else(PoisonError::into_inner) = Some(s);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn event(e: &Entry, t: i64, kind: EventKind, rule: Option<&str>, message: String) -> Event {
        let mut ev = Event::new(t, kind, &e.vantage, message);
        ev.target = Some(e.target.clone());
        ev.family = Some(e.family.clone());
        ev.rule = rule.map(str::to_string);
        ev
    }

    /// Why one more on_alert trace cannot start now, if so.
    fn over_budget(&self, st: &State, e: &Entry) -> Option<String> {
        if e.remote {
            // The agent counted it against its own budget already.
            return None;
        }
        let local = st.runs.values().filter(|r| r.local.is_some()).count();
        let running = u32::try_from(local).unwrap_or(u32::MAX);
        if self.budget.continuous + running >= self.budget.max_traces {
            return Some(format!(
                "over max_trace_targets = {}",
                self.budget.max_traces
            ));
        }
        let pps: f64 = st
            .runs
            .keys()
            .filter_map(|raw| self.entries.iter().find(|x| x.raw_series == *raw))
            .filter(|x| !x.remote)
            .map(|x| x.pps)
            .sum();
        let need = self.budget.base_pps + pps + e.pps;
        if need > self.budget.max_pps {
            return Some(format!(
                "it would need {need:.1} packets/s, above max_pps = {}",
                self.budget.max_pps
            ));
        }
        None
    }

    /// Whether captures start this entry's trace: this server's own
    /// on_alert trace, or an agent's.
    fn runnable(e: &Entry) -> bool {
        e.job.is_some() || e.remote
    }

    /// Tell an agent to run (or with 0 stop) an on_alert trace; false if
    /// it is not connected.
    fn tell(&self, e: &Entry, for_ms: u32) -> bool {
        let senders = self.senders.lock().unwrap_or_else(PoisonError::into_inner);
        senders
            .as_ref()
            .and_then(|s| s.agent_run.as_ref())
            .is_some_and(|run| run(&e.vantage, e.raw_series, for_ms))
    }

    /// Start an on_alert trace; `None` if it cannot (no senders yet). An
    /// agent's runs even while the agent is away: it is told when the
    /// lease is renewed.
    fn start(&self, e: &Entry, now: i64) -> Option<Run> {
        let local = match e.job.clone() {
            Some(job) => {
                let senders = self.senders.lock().unwrap_or_else(PoisonError::into_inner);
                let s = senders.as_ref()?;
                let (stop, stop_rx) = watch::channel(false);
                let task = self.rt.spawn(rl_sched::run_trace(
                    job,
                    s.open.clone(),
                    s.sink.clone(),
                    s.sweeps.clone(),
                    stop_rx,
                ));
                Some((stop, task))
            }
            None if e.remote => {
                if self
                    .senders
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .as_ref()
                    .is_none_or(|s| s.agent_run.is_none())
                {
                    return None;
                }
                self.tell(e, LEASE_MS);
                None
            }
            None => return None,
        };
        Some(Run {
            local,
            leased_at: now,
            since_ms: now,
            alerts: BTreeSet::new(),
            hold_until: 0,
            manual_until: 0,
        })
    }

    /// An alert was raised or cleared (from the store thread): pin its
    /// span, and start or keep running its target's on_alert traces. The
    /// events to log.
    pub(crate) fn alert(&self, a: &AlertNote, now: i64) -> Vec<Event> {
        let mut out = Vec::new();
        let late = now.saturating_sub(a.t_ms) > rl_store::events::LATE_MS;
        let key = (a.series, a.rule.clone());
        let mut st = self.lock();
        for e in self.entries.iter().filter(|e| {
            e.target == a.target && e.family == a.family && a.vantages.contains(&e.vantage)
        }) {
            let id = pin_id(a.since_ms, e.raw_series, &a.rule);
            if a.raised {
                if let std::collections::hash_map::Entry::Vacant(slot) = st.pins.entry(id.clone()) {
                    let pin = PinInfo {
                        id: id.clone(),
                        vantage: e.vantage.clone(),
                        target: e.target.clone(),
                        family: e.family.clone(),
                        raw_series: e.raw_series,
                        rule: Some(a.rule.clone()),
                        series: Some(a.series),
                        by: None,
                        from_ms: a.since_ms - e.step_ms,
                        to_ms: None,
                        sweeps: None,
                    };
                    if let Err(err) = write_pin(&self.dir, &pin) {
                        eprintln!("routelith server: warning: cannot pin {id}: {err}");
                    }
                    slot.insert(pin);
                }
                if !Self::runnable(e) || late {
                    continue;
                }
                if let Some(run) = st.runs.get_mut(&e.raw_series) {
                    run.alerts.insert(key.clone());
                    continue;
                }
                if let Some(why) = self.over_budget(&st, e) {
                    out.push(Self::event(
                        e,
                        now,
                        EventKind::TraceSkipped,
                        Some(&a.rule),
                        format!("{}trace for {} not started: {why}", subject(e), a.rule),
                    ));
                    continue;
                }
                if let Some(mut run) = self.start(e, now) {
                    run.alerts.insert(key.clone());
                    st.runs.insert(e.raw_series, run);
                    out.push(Self::event(
                        e,
                        now,
                        EventKind::TraceStarted,
                        Some(&a.rule),
                        format!("{}trace started for {}", subject(e), a.rule),
                    ));
                }
            } else {
                // The pin of this alert: raised on this series with this
                // rule, still open.
                let open: Vec<String> = st
                    .pins
                    .values()
                    .filter(|p| {
                        p.raw_series == e.raw_series
                            && p.series == Some(a.series)
                            && p.rule.as_deref() == Some(a.rule.as_str())
                            && p.to_ms.is_none()
                    })
                    .map(|p| p.id.clone())
                    .collect();
                for id in open {
                    if let Some(p) = st.pins.get_mut(&id) {
                        p.to_ms = Some(a.t_ms + e.hold_ms);
                        if let Err(err) = write_pin(&self.dir, p) {
                            eprintln!("routelith server: warning: cannot pin {id}: {err}");
                        }
                    }
                }
                if let Some(run) = st.runs.get_mut(&e.raw_series) {
                    if run.alerts.remove(&key) {
                        run.hold_until = run.hold_until.max(a.t_ms.max(now) + e.hold_ms);
                    }
                }
            }
        }
        out
    }

    /// After start-up: alerts still raised from the last run start their
    /// traces again and keep their pins open; other open pins (their alert
    /// cleared while the server was down) end now.
    pub(crate) fn restore(&self, raised: &[AlertNote], now: i64) -> Vec<Event> {
        let mut out = Vec::new();
        for a in raised {
            out.extend(self.alert(a, now));
        }
        let mut st = self.lock();
        let ids: Vec<String> = st
            .pins
            .values()
            .filter(|p| p.to_ms.is_none())
            .filter(|p| {
                !raised.iter().any(|a| {
                    p.series == Some(a.series)
                        && p.rule.as_deref() == Some(a.rule.as_str())
                        && p.id == pin_id(a.since_ms, p.raw_series, &a.rule)
                })
            })
            .map(|p| p.id.clone())
            .collect();
        for id in ids {
            if let Some(p) = st.pins.get_mut(&id) {
                p.to_ms = Some(now);
                if let Err(err) = write_pin(&self.dir, p) {
                    eprintln!("routelith server: warning: cannot pin {id}: {err}");
                }
            }
        }
        out
    }

    /// "Trace now": run an on_alert trace for ten minutes more.
    fn trace_now_at(&self, raw: u64, by: Option<&str>, now: i64) -> Result<i64, String> {
        let e = self
            .entries
            .iter()
            .find(|e| e.raw_series == raw)
            .ok_or("no such trace")?;
        if !Self::runnable(e) {
            return Err(format!(
                "{} ({}) from {} is not traced on alert",
                e.target, e.family, e.vantage
            ));
        }
        if e.remote && !self.tell(e, LEASE_MS) {
            return Err(format!(
                "agent {} is not connected, so it cannot trace now",
                e.vantage
            ));
        }
        let until = now + TRACE_NOW_MS;
        let mut st = self.lock();
        let mut events = Vec::new();
        if let Some(run) = st.runs.get_mut(&raw) {
            run.manual_until = run.manual_until.max(until);
        } else {
            if let Some(why) = self.over_budget(&st, e) {
                return Err(format!("the trace cannot start now: {why}"));
            }
            let mut run = self
                .start(e, now)
                .ok_or("the server is not ready to trace yet")?;
            run.manual_until = until;
            st.runs.insert(raw, run);
            events.push(Self::event(
                e,
                now,
                EventKind::TraceStarted,
                None,
                format!(
                    "{}trace started by hand{} for 10 minutes",
                    subject(e),
                    by.map(|b| format!(" by {b}")).unwrap_or_default()
                ),
            ));
        }
        // One pin per press; a press while one is open extends it.
        let open = st
            .pins
            .values_mut()
            .find(|p| p.raw_series == raw && p.rule.is_none() && p.sweeps.is_none());
        let pin = match open {
            Some(p) => {
                p.to_ms = Some(until);
                p.clone()
            }
            None => {
                let p = PinInfo {
                    id: pin_id(now, raw, "trace-now"),
                    vantage: e.vantage.clone(),
                    target: e.target.clone(),
                    family: e.family.clone(),
                    raw_series: raw,
                    rule: None,
                    series: None,
                    by: by.map(str::to_string),
                    from_ms: now,
                    to_ms: Some(until),
                    sweeps: None,
                };
                st.pins.insert(p.id.clone(), p.clone());
                p
            }
        };
        if let Err(err) = write_pin(&self.dir, &pin) {
            eprintln!("routelith server: warning: cannot pin {}: {err}", pin.id);
        }
        drop(st);
        self.emit(events);
        Ok(until)
    }

    /// The raised alerts on traced targets: their pins still open.
    pub(crate) fn open_alerts(&self) -> Vec<crate::sharedhop::Affected> {
        let st = self.lock();
        st.pins
            .values()
            .filter(|p| p.to_ms.is_none())
            .filter_map(|p| {
                let rule = p.rule.clone()?;
                let e = self.entries.iter().find(|e| e.raw_series == p.raw_series)?;
                Some(crate::sharedhop::Affected {
                    raw_series: p.raw_series,
                    vantage: p.vantage.clone(),
                    target: p.target.clone(),
                    family: p.family.clone(),
                    rule,
                    since_ms: p.from_ms + e.step_ms,
                    step_ms: e.step_ms,
                })
            })
            .collect()
    }

    fn emit(&self, events: Vec<Event>) {
        let senders = self.senders.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(s) = senders.as_ref() {
            for e in events {
                if !(s.event)(e.clone()) {
                    eprintln!(
                        "routelith server: event: {} (not logged: queue full)",
                        e.message
                    );
                }
            }
        }
    }

    /// Stop traces that are done, copy the sweeps of pins whose span has
    /// ended, and delete pins older than [`PIN_DAYS`].
    pub(crate) async fn tick(&self, now: i64) {
        let mut events = Vec::new();
        let mut copies = Vec::new();
        {
            let mut st = self.lock();
            let done: Vec<u64> = st
                .runs
                .iter()
                .filter(|(_, r)| {
                    r.alerts.is_empty() && now >= r.hold_until && now >= r.manual_until
                })
                .map(|(&raw, _)| raw)
                .collect();
            for raw in done {
                let Some(run) = st.runs.remove(&raw) else {
                    continue;
                };
                let entry = self.entries.iter().find(|e| e.raw_series == raw);
                match (&run.local, entry) {
                    (Some((stop, _)), _) => {
                        let _ = stop.send(true);
                    }
                    (None, Some(e)) => {
                        self.tell(e, 0);
                    }
                    (None, None) => {}
                }
                if let Some(e) = entry {
                    let mut ev = Self::event(
                        e,
                        now,
                        EventKind::TraceStopped,
                        None,
                        format!(
                            "{}trace stopped after {}",
                            subject(e),
                            minutes(now - run.since_ms)
                        ),
                    );
                    ev.since = Some(run.since_ms);
                    events.push(ev);
                }
            }
            let renew: Vec<&Entry> = st
                .runs
                .iter_mut()
                .filter(|(_, r)| r.local.is_none() && now - r.leased_at >= RENEW_MS)
                .filter_map(|(raw, r)| {
                    r.leased_at = now;
                    self.entries.iter().find(|e| e.raw_series == *raw)
                })
                .collect();
            for e in renew {
                self.tell(e, LEASE_MS);
            }
            let due: Vec<PinInfo> = st
                .pins
                .values()
                .filter(|p| p.sweeps.is_none())
                .filter(|p| p.to_ms.is_some_and(|to| now >= to + PIN_SETTLE_MS))
                .filter(|p| !st.copying.contains(&p.id))
                .cloned()
                .collect();
            for p in due {
                st.copying.insert(p.id.clone());
                copies.push(p);
            }
            if now - st.expired_at >= 3_600_000 {
                st.expired_at = now;
                let old: Vec<String> = st
                    .pins
                    .values()
                    .filter(|p| p.to_ms.unwrap_or(p.from_ms) < now - PIN_DAYS * DAY_MS)
                    .map(|p| p.id.clone())
                    .collect();
                for id in old {
                    st.pins.remove(&id);
                    let d = self.dir.join("pinned").join(&id);
                    if let Err(e) = std::fs::remove_dir_all(&d) {
                        eprintln!("routelith server: warning: {}: {e}", d.display());
                    }
                }
            }
        }
        self.emit(events);
        for mut p in copies {
            let dir = self.dir.clone();
            let pin = p.clone();
            let r = tokio::task::spawn_blocking(move || {
                let to = pin.to_ms.unwrap_or(pin.from_ms) + 1;
                let dest = dir.join("pinned").join(&pin.id);
                rl_store::pin_trace(&dir, pin.raw_series, pin.from_ms, to, &dest)
            })
            .await;
            let mut st = self.lock();
            st.copying.remove(&p.id);
            match r {
                Ok(Ok(n)) => {
                    p.sweeps = Some(n as u64);
                    // An alert raised again meanwhile reopened nothing: ids
                    // are per raise. A "Trace now" pressed again may have
                    // extended it; then copy again later.
                    let extended = st.pins.get(&p.id).is_some_and(|cur| cur.to_ms != p.to_ms);
                    if extended {
                        continue;
                    }
                    if let Err(e) = write_pin(&self.dir, &p) {
                        eprintln!("routelith server: warning: cannot pin {}: {e}", p.id);
                    }
                    st.pins.insert(p.id.clone(), p);
                }
                Ok(Err(e)) => {
                    eprintln!(
                        "routelith server: warning: cannot copy the sweeps of pin {}: {e}",
                        p.id
                    );
                }
                Err(e) => eprintln!("routelith server: warning: pin {}: {e}", p.id),
            }
        }
    }

    /// Stop every trace and let go of the senders, so the store can end.
    pub(crate) async fn shutdown(&self) {
        let runs: Vec<(u64, Run)> = self.lock().runs.drain().collect();
        for (raw, r) in &runs {
            match &r.local {
                Some((stop, _)) => {
                    let _ = stop.send(true);
                }
                None => {
                    if let Some(e) = self.entries.iter().find(|e| e.raw_series == *raw) {
                        self.tell(e, 0);
                    }
                }
            }
        }
        for (_, r) in runs {
            if let Some((_, task)) = r.local {
                let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
            }
        }
        self.senders
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
    }
}

impl rl_web::captures::Captures for Captures {
    fn runs(&self) -> HashMap<u64, TraceRun> {
        let st = self.lock();
        st.runs
            .iter()
            .map(|(&raw, r)| {
                let mut reasons: Vec<String> =
                    r.alerts.iter().map(|(_, rule)| rule.clone()).collect();
                reasons.dedup();
                let manual = r.manual_until > rl_fed::now_ms();
                if manual {
                    reasons.push("trace now".to_string());
                }
                let until = r
                    .alerts
                    .is_empty()
                    .then_some(r.hold_until.max(r.manual_until));
                (
                    raw,
                    TraceRun {
                        since_ms: r.since_ms,
                        until_ms: until,
                        reasons,
                    },
                )
            })
            .collect()
    }

    fn trace_now(&self, raw_series: u64, by: Option<&str>) -> Result<i64, String> {
        self.trace_now_at(raw_series, by, rl_fed::now_ms())
    }

    fn pins(&self) -> Vec<PinInfo> {
        let mut v: Vec<PinInfo> = self.lock().pins.values().cloned().collect();
        v.sort_by(|a, b| b.from_ms.cmp(&a.from_ms).then_with(|| a.id.cmp(&b.id)));
        v
    }

    fn pin_dir(&self, id: &str) -> PathBuf {
        self.dir.join("pinned").join(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rl_web::captures::Captures as _;

    const T0: i64 = 1_800_000_000_000;
    const MIN: i64 = 60_000;

    fn cfg(mode: rl_core::config::TraceMode) -> rl_core::config::TraceConfig {
        rl_core::config::TraceConfig {
            mode,
            interval: Duration::from_millis(2500),
            max_ttl: 3,
            step: Duration::from_secs(60),
            hold: Duration::from_secs(600),
        }
    }

    /// Raw series 10 traces `web` from `home`; on_alert ones get a job
    /// whose tracer never opens.
    fn entry(raw: u64, mode: rl_core::config::TraceMode) -> Entry {
        let on_alert = mode == rl_core::config::TraceMode::OnAlert;
        Entry {
            raw_series: raw,
            vantage: "home".into(),
            target: "web".into(),
            family: "v4".into(),
            job: on_alert.then(|| rl_sched::TraceJob {
                hop_series: vec![raw + 1, raw + 2, raw + 3],
                raw_series: raw,
                vantage: "home".into(),
                target: "web".into(),
                host: "192.0.2.1".into(),
                family: rl_core::config::Family::V4,
                v6_usable: false,
                cfg: cfg(mode),
            }),
            remote: false,
            step_ms: MIN,
            hold_ms: 10 * MIN,
            pps: 1.2,
        }
    }

    fn budget(max_traces: u32) -> Budget {
        Budget {
            max_traces,
            continuous: 0,
            max_pps: 1000.0,
            base_pps: 0.0,
        }
    }

    /// Captures with senders that count events.
    fn captures(dir: &Path, entries: Vec<Entry>, b: Budget) -> (Captures, Arc<Mutex<Vec<Event>>>) {
        let c = Captures::new(dir, entries, b);
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev = events.clone();
        c.connect(Senders {
            open: Arc::new(|_| Err("no tracer in tests".to_string())),
            sink: Arc::new(|_| true),
            sweeps: Arc::new(|_, _| true),
            event: Arc::new(move |e| {
                ev.lock().unwrap().push(e);
                true
            }),
            agent_run: None,
        });
        (c, events)
    }

    fn note(raised: bool, t_ms: i64, since_ms: i64) -> AlertNote {
        AlertNote {
            raised,
            series: 1,
            rule: "slow".into(),
            vantages: vec!["home".into()],
            target: "web".into(),
            family: "v4".into(),
            t_ms,
            since_ms,
        }
    }

    fn sweep(ts_ms: i64) -> rl_store::TraceRecord {
        rl_store::TraceRecord {
            ts_ms,
            timing: None,
            hops: vec![rl_store::TraceHop::Reply {
                from: "192.0.2.1".parse().unwrap(),
                rtt_us: 1000,
            }],
        }
    }

    #[tokio::test]
    async fn an_alert_pins_its_span_and_the_copy_outlives_the_raw_tier() {
        let d = tempfile::tempdir().unwrap();
        let mut log = rl_store::TraceLog::open(d.path(), 7).unwrap();
        for i in 0..40 {
            log.append(10, &sweep(T0 - 5 * MIN + i * MIN), T0).unwrap();
        }
        log.sync().unwrap();
        let (c, _) = captures(
            d.path(),
            vec![entry(10, rl_core::config::TraceMode::Continuous)],
            budget(50),
        );
        // A continuous trace: pinned, but nothing to start.
        assert!(c.alert(&note(true, T0, T0), T0).is_empty());
        let id = pin_id(T0, 10, "slow");
        let pin = c.pins().into_iter().find(|p| p.id == id).unwrap();
        assert_eq!((pin.from_ms, pin.to_ms, pin.sweeps), (T0 - MIN, None, None));
        assert!(d.path().join("pinned").join(&id).join("pin.json").exists());
        c.alert(&note(false, T0 + 5 * MIN, T0), T0 + 5 * MIN);
        let to = T0 + 15 * MIN;
        assert_eq!(c.pins()[0].to_ms, Some(to));
        // Not before the span has settled.
        c.tick(to).await;
        assert_eq!(c.pins()[0].sweeps, None);
        c.tick(to + PIN_SETTLE_MS).await;
        // T0 - 1 min to T0 + 15 min, both ends included.
        assert_eq!(c.pins()[0].sweeps, Some(17));
        let copied = rl_store::read_trace(&c.pin_dir(&id), 10, 0, i64::MAX / 2).unwrap();
        assert_eq!(copied.len(), 17);
        // A restart reads it back.
        let (again, _) = captures(
            d.path(),
            vec![entry(10, rl_core::config::TraceMode::Continuous)],
            budget(50),
        );
        assert_eq!(again.pins(), c.pins());
        // 400 days on, it goes.
        again.tick(to + PIN_DAYS * DAY_MS + DAY_MS).await;
        assert!(again.pins().is_empty());
        assert!(!c.pin_dir(&id).exists());
    }

    #[tokio::test]
    async fn an_on_alert_trace_runs_while_raised_and_for_the_hold() {
        let d = tempfile::tempdir().unwrap();
        let (c, events) = captures(
            d.path(),
            vec![entry(10, rl_core::config::TraceMode::OnAlert)],
            budget(50),
        );
        let now = rl_fed::now_ms();
        let ev = c.alert(&note(true, now, now - 3 * MIN), now);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].kind, EventKind::TraceStarted);
        assert_eq!(ev[0].message, "web (v4): trace started for slow");
        let run = c.runs().remove(&10).unwrap();
        assert_eq!(
            (run.until_ms, run.reasons),
            (None, vec!["slow".to_string()])
        );
        // Cleared: runs on for the hold, then stops.
        c.alert(&note(false, now + MIN, now - 3 * MIN), now + MIN);
        assert_eq!(c.runs()[&10].until_ms, Some(now + 11 * MIN));
        c.tick(now + 2 * MIN).await;
        assert!(c.runs().contains_key(&10));
        c.tick(now + 11 * MIN).await;
        assert!(c.runs().is_empty());
        let ev = events.lock().unwrap().clone();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].kind, EventKind::TraceStopped);
        assert_eq!(ev[0].message, "web (v4): trace stopped after 11 minutes");
        assert_eq!(ev[0].since, Some(now));
    }

    #[tokio::test]
    async fn an_agents_on_alert_trace_runs_on_a_renewed_lease() {
        let d = tempfile::tempdir().unwrap();
        let mut e = entry(10, rl_core::config::TraceMode::OnAlert);
        e.job = None;
        e.remote = true;
        let mut b = budget(1);
        // The server's own budget is full; the agent's is its own.
        b.continuous = 1;
        let c = Captures::new(d.path(), vec![e], b);
        let told: Arc<Mutex<Vec<(String, u64, u32)>>> = Arc::default();
        let connected = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (t, up) = (told.clone(), connected.clone());
        c.connect(Senders {
            open: Arc::new(|_| Err("no tracer in tests".to_string())),
            sink: Arc::new(|_| true),
            sweeps: Arc::new(|_, _| true),
            event: Arc::new(|_| true),
            agent_run: Some(Arc::new(move |agent, raw, ms| {
                t.lock().unwrap().push((agent.to_string(), raw, ms));
                up.load(std::sync::atomic::Ordering::Relaxed)
            })),
        });
        let now = rl_fed::now_ms();
        // Away: Trace now says so; an alert starts it anyway, for when the
        // agent is back.
        assert!(
            c.trace_now_at(10, None, now)
                .unwrap_err()
                .contains("not connected")
        );
        let ev = c.alert(&note(true, now, now), now);
        assert_eq!(ev[0].kind, EventKind::TraceStarted);
        connected.store(true, std::sync::atomic::Ordering::Relaxed);
        told.lock().unwrap().clear();
        c.tick(now + 30_000).await;
        assert!(told.lock().unwrap().is_empty());
        c.tick(now + RENEW_MS).await;
        assert_eq!(
            told.lock().unwrap().as_slice(),
            &[("home".to_string(), 10, LEASE_MS)]
        );
        // Cleared and held: the agent is told to stop.
        c.alert(&note(false, now + MIN, now), now + MIN);
        c.tick(now + 11 * MIN).await;
        assert!(c.runs().is_empty());
        assert_eq!(
            told.lock().unwrap().last(),
            Some(&("home".to_string(), 10, 0))
        );
        // Trace now while connected.
        assert!(c.trace_now_at(10, Some("jan"), now + 12 * MIN).is_ok());
        assert_eq!(c.runs()[&10].reasons, vec!["trace now".to_string()]);
    }

    #[tokio::test]
    async fn a_late_alert_pins_but_does_not_start_a_trace() {
        let d = tempfile::tempdir().unwrap();
        let (c, _) = captures(
            d.path(),
            vec![entry(10, rl_core::config::TraceMode::OnAlert)],
            budget(50),
        );
        let now = rl_fed::now_ms();
        assert!(
            c.alert(&note(true, now - 30 * MIN, now - 30 * MIN), now)
                .is_empty()
        );
        assert!(c.runs().is_empty());
        assert_eq!(c.pins().len(), 1);
    }

    #[tokio::test]
    async fn over_the_budget_a_trace_is_skipped_with_an_event() {
        let d = tempfile::tempdir().unwrap();
        let mut b = budget(1);
        b.continuous = 1;
        let (c, _) = captures(
            d.path(),
            vec![entry(10, rl_core::config::TraceMode::OnAlert)],
            b,
        );
        let now = rl_fed::now_ms();
        let ev = c.alert(&note(true, now, now), now);
        assert_eq!(ev[0].kind, EventKind::TraceSkipped);
        assert_eq!(
            ev[0].message,
            "web (v4): trace for slow not started: over max_trace_targets = 1"
        );
        assert!(c.runs().is_empty());
        let mut b = budget(50);
        b.max_pps = 100.0;
        b.base_pps = 99.5;
        let (c, _) = captures(
            d.path(),
            vec![entry(10, rl_core::config::TraceMode::OnAlert)],
            b,
        );
        let ev = c.alert(&note(true, now, now + 1), now);
        assert!(
            ev[0].message.contains("above max_pps = 100"),
            "{}",
            ev[0].message
        );
        assert!(c.trace_now(10, None).unwrap_err().contains("max_pps"));
    }

    #[tokio::test]
    async fn trace_now_runs_ten_minutes_and_pins_them() {
        let d = tempfile::tempdir().unwrap();
        let (c, events) = captures(
            d.path(),
            vec![
                entry(10, rl_core::config::TraceMode::OnAlert),
                entry(20, rl_core::config::TraceMode::Continuous),
            ],
            budget(50),
        );
        let now = rl_fed::now_ms();
        let until = c.trace_now_at(10, Some("jan"), now).unwrap();
        assert_eq!(until, now + TRACE_NOW_MS);
        assert_eq!(c.runs()[&10].reasons, vec!["trace now".to_string()]);
        assert_eq!(
            events.lock().unwrap()[0].message,
            "web (v4): trace started by hand by jan for 10 minutes"
        );
        // Pressed again: one pin, ten minutes from then.
        assert_eq!(
            c.trace_now_at(10, Some("jan"), now + MIN).unwrap(),
            until + MIN
        );
        let pins = c.pins();
        assert_eq!(pins.len(), 1);
        assert_eq!((pins[0].from_ms, pins[0].to_ms), (now, Some(until + MIN)));
        assert_eq!(pins[0].by.as_deref(), Some("jan"));
        c.tick(until).await;
        assert!(c.runs().contains_key(&10));
        c.tick(until + MIN).await;
        assert!(c.runs().is_empty());
        // A continuous trace runs anyway.
        assert!(c.trace_now_at(20, None, now).is_err());
    }

    #[tokio::test]
    async fn a_restart_keeps_raised_alerts_traced_and_ends_the_other_pins() {
        let d = tempfile::tempdir().unwrap();
        let now = rl_fed::now_ms();
        {
            let (c, _) = captures(
                d.path(),
                vec![entry(10, rl_core::config::TraceMode::OnAlert)],
                budget(50),
            );
            c.alert(&note(true, now - 2 * MIN, now - 2 * MIN), now - 2 * MIN);
            let mut other = note(true, now - MIN, now - MIN);
            other.rule = "lossy".into();
            c.alert(&other, now - MIN);
            c.shutdown().await;
        }
        let (c, _) = captures(
            d.path(),
            vec![entry(10, rl_core::config::TraceMode::OnAlert)],
            budget(50),
        );
        // Only "slow" is still raised.
        let ev = c.restore(&[note(true, now, now - 2 * MIN)], now);
        assert_eq!(ev[0].kind, EventKind::TraceStarted);
        assert!(c.runs().contains_key(&10));
        let pins = c.pins();
        assert_eq!(pins.len(), 2);
        let slow = pins
            .iter()
            .find(|p| p.rule.as_deref() == Some("slow"))
            .unwrap();
        let lossy = pins
            .iter()
            .find(|p| p.rule.as_deref() == Some("lossy"))
            .unwrap();
        assert_eq!(slow.to_ms, None);
        assert_eq!(lossy.to_ms, Some(now));
        c.shutdown().await;
    }
}
