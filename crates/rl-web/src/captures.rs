//! On-alert traces and pinned captures (architecture doc §21.9 P12): which
//! traces run now and why, "Trace now", and the sweeps of an alert's span
//! kept for 400 days as evidence for an ISP ticket.
//!
//! The server owns the traces; the API reaches them through [`Captures`].

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use axum::Extension;
use axum::Json;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};

use crate::auth::Caller;
use crate::users::Role;
use crate::{AppState, error};

/// How long "Trace now" traces for.
pub const TRACE_NOW_MS: i64 = 10 * 60_000;

/// An on_alert trace that runs now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TraceRun {
    pub since_ms: i64,
    /// When it stops if nothing changes; `None` while an alert that
    /// started it is still raised.
    pub until_ms: Option<i64>,
    /// Why it runs: the alert rules, and "trace now".
    pub reasons: Vec<String>,
}

/// A pinned capture: the sweeps of one trace over an alert's span (or a
/// "Trace now"), kept under `data_dir/pinned/<id>/` with this as
/// `pin.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinInfo {
    pub id: String,
    pub vantage: String,
    pub target: String,
    pub family: String,
    /// The trace's raw series; the sweeps are its trace tier under the
    /// pin's folder.
    pub raw_series: u64,
    /// The alert rule, or `None` for "Trace now".
    #[serde(default)]
    pub rule: Option<String>,
    /// The series the alert was raised on.
    #[serde(default)]
    pub series: Option<u64>,
    /// Who asked for a "Trace now".
    #[serde(default)]
    pub by: Option<String>,
    pub from_ms: i64,
    /// `None` while the alert is raised.
    #[serde(default)]
    pub to_ms: Option<i64>,
    /// Sweeps copied; `None` until the span has ended and been copied.
    #[serde(default)]
    pub sweeps: Option<u64>,
}

/// What the API asks of the server's traces.
pub trait Captures: Send + Sync {
    /// The on_alert traces running now, by raw series.
    fn runs(&self) -> HashMap<u64, TraceRun>;
    /// Start (or extend) an on_alert trace for [`TRACE_NOW_MS`]; when it
    /// will stop, or why it cannot.
    fn trace_now(&self, raw_series: u64, by: Option<&str>) -> Result<i64, String>;
    /// Every pinned capture, newest first.
    fn pins(&self) -> Vec<PinInfo>;
    /// Where a pin's sweeps are.
    fn pin_dir(&self, id: &str) -> PathBuf;
}

#[derive(Debug, Deserialize)]
pub(crate) struct TraceNowQuery {
    vantage: Option<String>,
    family: Option<String>,
}

/// `POST /api/v1/paths/{target}/trace-now`: trace an on_alert target for
/// ten minutes. Operators and admins, logged in.
pub(crate) async fn trace_now(
    State(s): State<Arc<AppState>>,
    Extension(caller): Extension<Caller>,
    target: Result<Path<String>, PathRejection>,
    q: Result<Query<TraceNowQuery>, QueryRejection>,
) -> Response {
    let (Path(target), Query(q)) = match (target, q) {
        (Ok(t), Ok(q)) => (t, q),
        (Err(e), _) => return error(StatusCode::NOT_FOUND, e.body_text()),
        (_, Err(e)) => return error(StatusCode::BAD_REQUEST, e.body_text()),
    };
    if caller.name.is_none() || caller.role < Role::Operator {
        return error(
            StatusCode::FORBIDDEN,
            "only a logged-in operator or admin can start a trace",
        );
    }
    let trace = match crate::paths::find(&s, &target, q.vantage.as_deref(), q.family.as_deref()) {
        Ok(t) => t,
        Err(r) => return r,
    };
    if trace.mode != "on_alert" {
        return error(
            StatusCode::CONFLICT,
            format!(
                "{target} is traced all the time (trace = \"{}\")",
                trace.mode
            ),
        );
    }
    let Some(c) = &s.captures else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "this server runs no traces",
        );
    };
    match c.trace_now(trace.raw_series, caller.name.as_deref()) {
        Ok(until) => Json(serde_json::json!({
            "raw_series": trace.raw_series,
            "until": until,
        }))
        .into_response(),
        Err(e) => error(StatusCode::CONFLICT, e),
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct PinsQuery {
    target: Option<String>,
    vantage: Option<String>,
    family: Option<String>,
}

/// `GET /api/v1/pinned`: pinned captures, newest first, optionally of one
/// target (and vantage, family).
pub(crate) async fn list(
    State(s): State<Arc<AppState>>,
    q: Result<Query<PinsQuery>, QueryRejection>,
) -> Response {
    let Ok(Query(q)) = q else {
        return error(StatusCode::BAD_REQUEST, "target, vantage and family only");
    };
    let pins: Vec<PinInfo> = s
        .captures
        .as_ref()
        .map(|c| c.pins())
        .unwrap_or_default()
        .into_iter()
        .filter(|p| q.target.as_ref().is_none_or(|t| &p.target == t))
        .filter(|p| q.vantage.as_ref().is_none_or(|v| &p.vantage == v))
        .filter(|p| q.family.as_ref().is_none_or(|f| &p.family == f))
        .collect();
    Json(serde_json::json!({ "pinned": pins })).into_response()
}

#[allow(clippy::result_large_err)] // the error is the response itself
fn find_pin(s: &AppState, id: &str) -> Result<(PinInfo, PathBuf), Response> {
    let c = s
        .captures
        .as_ref()
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "no pinned captures"))?;
    let pin = c
        .pins()
        .into_iter()
        .find(|p| p.id == id)
        .ok_or_else(|| error(StatusCode::NOT_FOUND, format!("no pinned capture {id:?}")))?;
    Ok((pin, c.pin_dir(id)))
}

/// The sweeps of a pin: copied ones once its span ended, else (still
/// running) the trace tier's so far.
#[allow(clippy::result_large_err)] // the error is the response itself
async fn sweeps_of(
    s: &AppState,
    pin: &PinInfo,
    dir: PathBuf,
) -> Result<Vec<rl_store::TraceRecord>, Response> {
    let (raw, from) = (pin.raw_series, pin.from_ms);
    let (dir, to) = match (pin.sweeps, pin.to_ms) {
        (Some(_), _) => (dir, i64::MAX / 2),
        (None, to) => (
            s.data_dir.clone(),
            to.unwrap_or_else(crate::api::now_ms) + 1,
        ),
    };
    let r = tokio::task::spawn_blocking(move || rl_store::read_trace(&dir, raw, from, to)).await;
    match r {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
        Err(e) => Err(error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
    }
}

/// `GET /api/v1/pinned/{id}`: a pin and its hop table over the whole span.
pub(crate) async fn pin(
    State(s): State<Arc<AppState>>,
    id: Result<Path<String>, PathRejection>,
) -> Response {
    let Ok(Path(id)) = id else {
        return error(StatusCode::NOT_FOUND, "no such pin");
    };
    let (pin, dir) = match find_pin(&s, &id) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let records = match sweeps_of(&s, &pin, dir).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    let mut report = rl_path::report::PathReport {
        from_ms: pin.from_ms,
        to_ms: pin.to_ms.unwrap_or_else(crate::api::now_ms),
        source: rl_path::report::Source::Sweeps,
        sweeps: records.len() as u64,
        rounds: 0,
        hops: rl_path::report::from_sweeps(&records, &[]),
    };
    if let Some(en) = &s.enricher {
        let info = en.hops(&report.addrs(), crate::paths::RDNS_WAIT).await;
        report.enrich(&info);
    }
    Json(serde_json::json!({
        "pin": pin,
        "sweeps": report.sweeps,
        "hops": report.hops,
    }))
    .into_response()
}

fn hop_json(h: &rl_store::TraceHop) -> serde_json::Value {
    use rl_store::TraceHop as H;
    match h {
        H::Lost => serde_json::json!({ "kind": "lost" }),
        H::SendFailed => serde_json::json!({ "kind": "send_failed" }),
        H::TimeExceeded { from, rtt_us } => {
            serde_json::json!({ "kind": "time_exceeded", "from": from, "rtt_us": rtt_us })
        }
        H::Reply { from, rtt_us } => {
            serde_json::json!({ "kind": "reply", "from": from, "rtt_us": rtt_us })
        }
        H::Unreachable { from, code, rtt_us } => serde_json::json!({
            "kind": "unreachable", "from": from, "code": code, "rtt_us": rtt_us,
        }),
    }
}

/// `GET /api/v1/pinned/{id}/sweeps`: every sweep of a pin as a JSON file
/// to attach to a ticket.
pub(crate) async fn sweeps(
    State(s): State<Arc<AppState>>,
    id: Result<Path<String>, PathRejection>,
) -> Response {
    let Ok(Path(id)) = id else {
        return error(StatusCode::NOT_FOUND, "no such pin");
    };
    let (pin, dir) = match find_pin(&s, &id) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let records = match sweeps_of(&s, &pin, dir).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    let sweeps: Vec<serde_json::Value> = records
        .iter()
        .map(|r| {
            serde_json::json!({
                "ts": r.ts_ms,
                "hops": r.hops.iter().map(hop_json).collect::<Vec<_>>(),
            })
        })
        .collect();
    let body = serde_json::json!({ "pin": pin, "sweeps": sweeps });
    let name = format!("routelith-pin-{}.json", pin.id);
    (
        [(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{name}\""),
        )],
        Json(body),
    )
        .into_response()
}
