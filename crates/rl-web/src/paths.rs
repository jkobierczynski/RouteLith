//! `/api/v1/paths`: traced targets and their hop tables (architecture doc
//! §21.9 P14), with names, AS numbers and address classes (P9).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Json;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};

use crate::api::RangeQuery;
use crate::metrics::MetricsWriter;
use crate::{AppState, TraceInfo, error};
use rl_path::diagnose::{Diagnosis, HopInput, Limits, diagnose};
use rl_path::report::{PathReport, Source};
use rl_path::version::{HopHealth, PathVersion};

/// Window of the hop table unless `from` or `range` is given.
const DEFAULT_WINDOW_MS: i64 = 10 * 60_000;
/// How long a request waits for reverse DNS names it has not seen before;
/// names still out are left empty (and are there on the next request).
pub(crate) const RDNS_WAIT: Duration = Duration::from_millis(1500);

#[derive(Serialize)]
struct TraceJson<'a> {
    target: &'a str,
    vantage: &'a str,
    family: &'a str,
    group: &'a str,
    host: &'a str,
    mode: &'a str,
    interval_ms: u64,
    step_s: u64,
    max_ttl: u8,
    hold_s: u64,
    raw_series: u64,
    /// TTL 1 first.
    hop_series: Vec<u64>,
    /// An on_alert trace running now (§21.9 P12).
    #[serde(skip_serializing_if = "Option::is_none")]
    running: Option<crate::captures::TraceRun>,
}

fn trace_json<'a>(
    t: &'a TraceInfo,
    runs: &HashMap<u64, crate::captures::TraceRun>,
) -> TraceJson<'a> {
    TraceJson {
        target: &t.target,
        vantage: &t.vantage,
        family: &t.family,
        group: &t.group,
        host: &t.host,
        mode: &t.mode,
        interval_ms: t.interval_ms,
        step_s: t.step_ms / 1000,
        max_ttl: t.max_ttl,
        hold_s: t.hold_ms / 1000,
        raw_series: t.raw_series,
        hop_series: t.hops.iter().map(|h| h.id).collect(),
        running: runs.get(&t.raw_series).cloned(),
    }
}

fn runs(s: &AppState) -> HashMap<u64, crate::captures::TraceRun> {
    s.captures.as_ref().map(|c| c.runs()).unwrap_or_default()
}

/// `GET /api/v1/paths`: every trace.
pub(crate) async fn list(State(s): State<Arc<AppState>>) -> Response {
    let runs = runs(&s);
    let list: Vec<TraceJson<'_>> = s.traces.iter().map(|t| trace_json(t, &runs)).collect();
    Json(serde_json::json!({ "paths": list })).into_response()
}

#[derive(Debug, Deserialize)]
pub(crate) struct PathQuery {
    vantage: Option<String>,
    /// `v4` or `v6` (default: the only one, else v4).
    family: Option<String>,
    from: Option<i64>,
    to: Option<i64>,
    /// `3h`, `30h` or `10d`, ending at `to`.
    range: Option<String>,
}

/// The trace of `target` from `vantage` (default this server's) and
/// `family` (default the only one, else v4).
#[allow(clippy::result_large_err)] // the error is the response itself
pub(crate) fn find(
    s: &AppState,
    target: &str,
    vantage: Option<&str>,
    family: Option<&str>,
) -> Result<TraceInfo, Response> {
    let vantage = vantage.unwrap_or(&s.vantage);
    let mine: Vec<&TraceInfo> = s
        .traces
        .iter()
        .filter(|t| t.target == target && t.vantage == vantage)
        .collect();
    let trace = match (family, mine.as_slice()) {
        (Some(f), _) => mine.iter().find(|t| t.family == f).copied(),
        (None, [only]) => Some(*only),
        (None, _) => mine.iter().find(|t| t.family == "v4").copied(),
    };
    trace.cloned().ok_or_else(|| {
        error(
            StatusCode::NOT_FOUND,
            format!("no trace of {target:?} from vantage {vantage:?}"),
        )
    })
}

/// `GET /api/v1/paths/{target}`: the hop table over a window (default the
/// last ten minutes).
pub(crate) async fn path(
    State(s): State<Arc<AppState>>,
    target: Result<Path<String>, PathRejection>,
    q: Result<Query<PathQuery>, QueryRejection>,
) -> Response {
    let (Path(target), Query(q)) = match (target, q) {
        (Ok(t), Ok(q)) => (t, q),
        (Err(e), _) => return error(StatusCode::NOT_FOUND, e.body_text()),
        (_, Err(e)) => return error(StatusCode::BAD_REQUEST, e.body_text()),
    };
    let trace = match find(&s, &target, q.vantage.as_deref(), q.family.as_deref()) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let from = match (q.from, &q.range) {
        (None, None) => Some(q.to.unwrap_or_else(crate::api::now_ms) - DEFAULT_WINDOW_MS),
        (f, _) => f,
    };
    let (from, to) = match RangeQuery::new(from, q.to, q.range.clone()).resolve() {
        Ok(r) => r,
        Err(r) => return r,
    };
    let reader = Arc::clone(&s.reader);
    let dir = s.data_dir.clone();
    let hop_ids: Vec<u64> = trace.hops.iter().map(|h| h.id).collect();
    let raw = trace.raw_series;
    let read = tokio::task::spawn_blocking(move || {
        rl_path::report::read(&reader, &dir, raw, &hop_ids, from, to)
    })
    .await;
    let mut report = match read {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Some(en) = &s.enricher {
        let info = en.hops(&report.addrs(), RDNS_WAIT).await;
        report.enrich(&info);
    }
    let diagnosis = diagnosis_of(&report, trace.max_ttl);
    Json(serde_json::json!({
        "trace": trace_json(&trace, &runs(&s)),
        "from": report.from_ms,
        "to": report.to_ms,
        "source": report.source,
        "sweeps": report.sweeps,
        "rounds": report.rounds,
        "hops": report.hops,
        "diagnosis": diagnosis,
    }))
    .into_response()
}

/// The hop diagnosis of a report (§21.11 H2). Hop series do not say where
/// the path ended: their last row is the destination when the path is
/// shorter than `max_ttl`.
pub(crate) fn diagnosis_of(report: &PathReport, max_ttl: u8) -> Option<Diagnosis> {
    let mut rows: Vec<HopInput> = report.hops.iter().map(HopInput::from).collect();
    if report.source == Source::HopSeries && rows.len() < usize::from(max_ttl) {
        if let Some(last) = rows.last_mut() {
            last.is_dest = true;
        }
    }
    diagnose(&rows, &Limits::default())
}

/// A trace's current path and recent hop health, by raw series id.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PathStatus {
    pub current: Option<PathVersion>,
    /// New versions since the server started.
    pub changes: u64,
    /// Lowest TTL from which loss reaches the destination; 0 for none.
    pub first_loss_hop: u8,
    pub hops: Vec<HopHealth>,
    /// AS numbers of the current path, in order.
    pub as_path: Vec<u32>,
    /// The hop diagnosis of the last ten minutes, when there were enough
    /// sweeps (§21.11 H3).
    pub diagnosis: Option<Diagnosis>,
}

/// What the server knows of each trace's path now.
#[derive(Debug, Default)]
pub struct PathBoard(Mutex<HashMap<u64, PathStatus>>);

impl PathBoard {
    pub fn set(&self, raw_series: u64, status: PathStatus) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(raw_series, status);
    }

    pub fn get(&self, raw_series: u64) -> Option<PathStatus> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&raw_series)
            .cloned()
    }
}

#[derive(Serialize)]
struct VersionJson<'a> {
    #[serde(flatten)]
    version: &'a PathVersion,
    /// AS numbers in order, given `asn_db`.
    #[serde(skip_serializing_if = "Option::is_none")]
    as_path: Option<Vec<u32>>,
    current: bool,
}

/// `GET /api/v1/paths/{target}/versions`: every stored path version,
/// oldest first (§21.9 P8), each with its AS path given `asn_db`.
pub(crate) async fn versions(
    State(s): State<Arc<AppState>>,
    target: Result<Path<String>, PathRejection>,
    q: Result<Query<PathQuery>, QueryRejection>,
) -> Response {
    let (Path(target), Query(q)) = match (target, q) {
        (Ok(t), Ok(q)) => (t, q),
        (Err(e), _) => return error(StatusCode::NOT_FOUND, e.body_text()),
        (_, Err(e)) => return error(StatusCode::BAD_REQUEST, e.body_text()),
    };
    let trace = match find(&s, &target, q.vantage.as_deref(), q.family.as_deref()) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let dir = s.data_dir.clone();
    let raw = trace.raw_series;
    let read =
        tokio::task::spawn_blocking(move || rl_path::version::load_versions(&dir, raw)).await;
    let mut list = match read {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    // The file is written once a minute; the board has the newest sweep.
    let status = s.paths.get(raw);
    if let Some(cur) = status.as_ref().and_then(|st| st.current.as_ref()) {
        match list.last_mut() {
            Some(last) if last.version == cur.version => *last = cur.clone(),
            Some(last) if last.version > cur.version => {}
            _ => list.push(cur.clone()),
        }
    }
    let db = s
        .enricher
        .as_ref()
        .and_then(|e| e.asn.as_ref())
        .and_then(rl_path::enrich::AsnSource::get);
    let current = status.and_then(|st| st.current.map(|c| c.version));
    let json: Vec<VersionJson<'_>> = list
        .iter()
        .map(|v| VersionJson {
            version: v,
            as_path: db.as_ref().map(|db| rl_path::enrich::as_path(db, &v.hops)),
            current: Some(v.version) == current,
        })
        .collect();
    Json(serde_json::json!({
        "trace": trace_json(&trace, &runs(&s)),
        "versions": json,
    }))
    .into_response()
}

/// `routelith_path_*` (§21.9 P16): per trace its hop count, route changes
/// and first lossy hop; per hop loss and median RTT with `prometheus_hops`.
pub(crate) fn metrics(s: &AppState, m: &mut MetricsWriter) {
    let rows: Vec<(&TraceInfo, PathStatus)> = s
        .traces
        .iter()
        .filter_map(|t| s.paths.get(t.raw_series).map(|st| (t, st)))
        .collect();
    let labels = |t: &'_ TraceInfo| {
        [
            ("vantage", t.vantage.clone()),
            ("target", t.target.clone()),
            ("family", t.family.clone()),
            ("group", t.group.clone()),
        ]
    };
    let emit = |m: &mut MetricsWriter, name: &str, t: &TraceInfo, ttl: Option<&str>, v: f64| {
        let l = labels(t);
        let mut refs: Vec<(&str, &str)> = l.iter().map(|(k, v)| (*k, v.as_str())).collect();
        if let Some(ttl) = ttl {
            refs.push(("ttl", ttl));
        }
        m.sample(name, &refs, v);
    };
    if rows.is_empty() {
        return;
    }
    m.family(
        "routelith_path_hops",
        "gauge",
        "Hops of the current path of a trace, the destination included.",
    );
    for (t, st) in &rows {
        if let Some(c) = &st.current {
            #[allow(clippy::cast_precision_loss)]
            emit(m, "routelith_path_hops", t, None, c.hops.len() as f64);
        }
    }
    m.family(
        "routelith_path_changes_total",
        "counter",
        "New path versions of a trace since the server started.",
    );
    for (t, st) in &rows {
        #[allow(clippy::cast_precision_loss)]
        emit(
            m,
            "routelith_path_changes_total",
            t,
            None,
            st.changes as f64,
        );
    }
    m.family(
        "routelith_path_first_loss_hop",
        "gauge",
        "Lowest TTL from which loss reaches the destination over the last 20 sweeps; 0 for none.",
    );
    for (t, st) in &rows {
        emit(
            m,
            "routelith_path_first_loss_hop",
            t,
            None,
            f64::from(st.first_loss_hop),
        );
    }
    m.family(
        "routelith_path_first_bad_hop",
        "gauge",
        "First bad hop of the hop diagnosis over the last ten minutes (§8.5); 0 for none.",
    );
    for (t, st) in &rows {
        let hop = st
            .diagnosis
            .as_ref()
            .and_then(|d| d.first_bad_hop)
            .unwrap_or(0);
        emit(m, "routelith_path_first_bad_hop", t, None, f64::from(hop));
    }
    let with_asn: Vec<_> = rows
        .iter()
        .filter_map(|(t, st)| {
            let d = st.diagnosis.as_ref()?;
            Some((*t, d.first_bad_asn?, d.first_bad_org.clone()))
        })
        .collect();
    if !with_asn.is_empty() {
        m.family(
            "routelith_path_first_bad_asn_info",
            "gauge",
            "AS of the first bad hop, as labels; always 1.",
        );
        for (t, asn, org) in with_asn {
            let l = labels(t);
            let asn = asn.to_string();
            let org = org.as_deref().unwrap_or("").to_string();
            let mut refs: Vec<(&str, &str)> = l.iter().map(|(k, v)| (*k, v.as_str())).collect();
            refs.push(("asn", &asn));
            refs.push(("org", &org));
            m.sample("routelith_path_first_bad_asn_info", &refs, 1.0);
        }
    }
    if !s.prometheus_hops {
        return;
    }
    m.family(
        "routelith_path_hop_loss_ratio",
        "gauge",
        "Fraction of a hop's probes without an answer over the last 20 sweeps.",
    );
    for (t, st) in &rows {
        for h in &st.hops {
            let ttl = h.ttl.to_string();
            emit(
                m,
                "routelith_path_hop_loss_ratio",
                t,
                Some(&ttl),
                h.loss_ratio,
            );
        }
    }
    m.family(
        "routelith_path_hop_rtt_seconds",
        "gauge",
        "Median round-trip time of a hop over the last 20 sweeps.",
    );
    for (t, st) in &rows {
        for h in &st.hops {
            if let Some(us) = h.median_us {
                let ttl = h.ttl.to_string();
                emit(
                    m,
                    "routelith_path_hop_rtt_seconds",
                    t,
                    Some(&ttl),
                    f64::from(us) / 1e6,
                );
            }
        }
    }
}
