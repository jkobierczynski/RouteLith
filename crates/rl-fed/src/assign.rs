//! What the server asks an agent to measure (§21.7 G5) and the rounds that
//! come back (G7); also the paths it traces and their sweeps (§21.9 P10).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use rl_core::config::{Family, ProbeConfig, Schedule, TraceConfig};
use rl_store::{ErrorCounts, StoredRound, TraceHop, TraceRecord};
use serde::{Deserialize, Serialize};

use crate::FedError;
use crate::pb;

/// One series' settings, carried as JSON in [`pb::Assignment::spec_json`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spec {
    pub host: String,
    /// Never `Both`: a `both` target is two assignments.
    pub family: Family,
    pub schedule: Schedule,
    pub probe: ProbeConfig,
}

/// Build an assignment.
pub fn assignment(series_id: u64, target: &str, spec: &Spec) -> pb::Assignment {
    pb::Assignment {
        series_id,
        target: target.to_string(),
        family: spec.family.as_str().to_string(),
        // Serialising plain structs and enums cannot fail.
        spec_json: serde_json::to_vec(spec).unwrap_or_default(),
    }
}

/// Read an assignment's settings.
pub fn spec(a: &pb::Assignment) -> Result<Spec, FedError> {
    let s: Spec = serde_json::from_slice(&a.spec_json).map_err(|e| {
        FedError::Invalid(format!(
            "series {} ({}): settings this agent does not understand ({e}); \
             is the agent older than the server?",
            a.series_id, a.target
        ))
    })?;
    if s.family == Family::Both {
        return Err(FedError::Invalid(format!(
            "series {} ({}): family both is not one series",
            a.series_id, a.target
        )));
    }
    Ok(s)
}

/// A trace's settings, carried as JSON in [`pb::TraceAssignment::spec_json`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceSpec {
    pub host: String,
    /// Never `Both`: a `both` target is two traces.
    pub family: Family,
    pub trace: TraceConfig,
}

/// Build a trace assignment: `hop_series[i]` is TTL `i + 1`.
pub fn trace_assignment(
    raw_series: u64,
    hop_series: &[u64],
    target: &str,
    spec: &TraceSpec,
) -> pb::TraceAssignment {
    pb::TraceAssignment {
        raw_series,
        target: target.to_string(),
        family: spec.family.as_str().to_string(),
        hop_series: hop_series.to_vec(),
        spec_json: serde_json::to_vec(spec).unwrap_or_default(),
    }
}

/// Read a trace assignment's settings.
pub fn trace_spec(a: &pb::TraceAssignment) -> Result<TraceSpec, FedError> {
    let s: TraceSpec = serde_json::from_slice(&a.spec_json).map_err(|e| {
        FedError::Invalid(format!(
            "trace {} ({}): settings this agent does not understand ({e}); \
             is the agent older than the server?",
            a.raw_series, a.target
        ))
    })?;
    if s.family == Family::Both {
        return Err(FedError::Invalid(format!(
            "trace {} ({}): family both is not one trace",
            a.raw_series, a.target
        )));
    }
    if a.hop_series.len() != usize::from(s.trace.max_ttl) {
        return Err(FedError::Invalid(format!(
            "trace {} ({}): {} hop series for a max TTL of {}",
            a.raw_series,
            a.target,
            a.hop_series.len(),
            s.trace.max_ttl
        )));
    }
    Ok(s)
}

/// A snapshot whose version is a digest of its assignments, so it changes
/// exactly when they do.
pub fn snapshot(assignments: Vec<pb::Assignment>) -> pb::ConfigSnapshot {
    snapshot_with(assignments, Vec::new())
}

/// A snapshot with traces too; without any, the version is the same as
/// [`snapshot`]'s.
pub fn snapshot_with(
    mut assignments: Vec<pb::Assignment>,
    mut traces: Vec<pb::TraceAssignment>,
) -> pb::ConfigSnapshot {
    use prost::Message;
    assignments.sort_by_key(|a| a.series_id);
    traces.sort_by_key(|t| t.raw_series);
    let mut bytes = Vec::new();
    for a in &assignments {
        a.encode_length_delimited(&mut bytes).unwrap_or_default();
    }
    for t in &traces {
        t.encode_length_delimited(&mut bytes).unwrap_or_default();
    }
    pb::ConfigSnapshot {
        version: crate::hex(&crate::sha256(&bytes)[..8]),
        assignments,
        traces,
    }
}

/// One ordered pair of a mesh (§9.4): `agent` measures `peer`'s
/// reflector. The spec's host and UDP port are filled in from the
/// [`crate::mesh::Book`] whenever a snapshot is made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshPair {
    pub series_id: u64,
    pub agent: String,
    pub peer: String,
    /// The series' target name, `mesh:<mesh>/<peer>`.
    pub target: String,
    pub spec: Spec,
}

/// Every agent's snapshot: fixed while the server runs, except for mesh
/// pairs, which follow where their peers are.
#[derive(Debug, Clone, Default)]
pub struct Assignments {
    by_agent: HashMap<String, (pb::ConfigSnapshot, HashSet<u64>)>,
    /// Mesh pairs by the agent that measures them.
    mesh: HashMap<String, Vec<MeshPair>>,
    book: Arc<crate::mesh::Book>,
}

impl Assignments {
    pub fn insert(&mut self, agent: &str, assignments: Vec<pb::Assignment>) {
        self.insert_with_traces(agent, assignments, Vec::new());
    }

    /// An agent's series and traces. Its rounds may name any of the
    /// series, a trace's raw series (sweeps) and its hop series.
    pub fn insert_with_traces(
        &mut self,
        agent: &str,
        assignments: Vec<pb::Assignment>,
        traces: Vec<pb::TraceAssignment>,
    ) {
        let ids =
            assignments
                .iter()
                .map(|a| a.series_id)
                .chain(traces.iter().flat_map(|t| {
                    std::iter::once(t.raw_series).chain(t.hop_series.iter().copied())
                }))
                .collect();
        self.by_agent
            .insert(agent.to_string(), (snapshot_with(assignments, traces), ids));
    }

    /// Mesh pairs (§9.4). Their series belong to the agent that measures
    /// them from now on, whether or not the peer can be measured yet.
    pub fn add_mesh(&mut self, pairs: Vec<MeshPair>) {
        for p in pairs {
            self.by_agent
                .entry(p.agent.clone())
                .or_insert_with(|| (snapshot(Vec::new()), HashSet::new()))
                .1
                .insert(p.series_id);
            self.mesh.entry(p.agent.clone()).or_default().push(p);
        }
    }

    /// Where mesh peers are.
    pub fn book(&self) -> &Arc<crate::mesh::Book> {
        &self.book
    }

    /// Whether `agent` measures a mesh peer.
    pub fn has_mesh(&self, agent: &str) -> bool {
        self.mesh.contains_key(agent)
    }

    /// The agent's snapshot, its mesh pairs as the [`crate::mesh::Book`]
    /// places their peers now, and the pairs it cannot measure yet with
    /// why. An agent with nothing to do gets an empty snapshot.
    pub fn snapshot_meshed(&self, agent: &str) -> (pb::ConfigSnapshot, Vec<(u64, String)>) {
        let fixed = self
            .by_agent
            .get(agent)
            .map_or_else(|| snapshot(Vec::new()), |(s, _)| s.clone());
        let Some(pairs) = self.mesh.get(agent) else {
            return (fixed, Vec::new());
        };
        let mut assignments = fixed.assignments;
        let mut refused = Vec::new();
        for p in pairs {
            match self.book.place(&p.peer, p.spec.family) {
                Ok(place) => {
                    let mut spec = p.spec.clone();
                    spec.host = place.host;
                    if let ProbeConfig::Udp(u) = &mut spec.probe {
                        u.port = place.port;
                    }
                    assignments.push(assignment(p.series_id, &p.target, &spec));
                }
                Err(why) => refused.push((p.series_id, why)),
            }
        }
        (snapshot_with(assignments, fixed.traces), refused)
    }

    /// The agent's snapshot; an empty one for an agent with nothing to do.
    pub fn snapshot(&self, agent: &str) -> pb::ConfigSnapshot {
        self.snapshot_meshed(agent).0
    }

    /// The agent's snapshot without what it says it cannot measure, and
    /// those series with why. An agent that names no capabilities (an
    /// older one) gets everything.
    pub fn snapshot_for(
        &self,
        agent: &str,
        capabilities: &[String],
    ) -> (pb::ConfigSnapshot, Vec<(u64, String)>) {
        let (full, mut refused) = self.snapshot_meshed(agent);
        // Traces need an agent that says it runs them.
        let traces = full
            .traces
            .into_iter()
            .filter(
                |t| match trace_spec(t).map(|s| missing_trace(&s, capabilities)) {
                    Ok(Some(why)) => {
                        refused.push((t.raw_series, why));
                        false
                    }
                    _ => true,
                },
            )
            .collect();
        if capabilities.is_empty() {
            return (snapshot_with(full.assignments, traces), refused);
        }
        let kept = full
            .assignments
            .into_iter()
            .filter(|a| match spec(a).map(|s| missing(&s, capabilities)) {
                Ok(Some(why)) => {
                    refused.push((a.series_id, why));
                    false
                }
                // A spec the agent cannot read is its to refuse.
                _ => true,
            })
            .collect();
        (snapshot_with(kept, traces), refused)
    }

    /// Whether `series` is one of the agent's.
    pub fn owns(&self, agent: &str, series: u64) -> bool {
        self.by_agent
            .get(agent)
            .is_some_and(|(_, ids)| ids.contains(&series))
    }

    pub fn agents(&self) -> impl Iterator<Item = &str> {
        self.by_agent.keys().map(String::as_str)
    }
}

/// What an agent can measure, as it reports in Hello.
pub const CAPABILITIES: [&str; 9] = [
    "icmp4",
    "icmp6",
    "tcp",
    "dns",
    "http",
    "udp",
    "udp-unreachable",
    "trace",
    "trace_on_alert",
];

/// Why an agent with `capabilities` cannot run the trace `spec`, if it
/// cannot.
pub fn missing_trace(spec: &TraceSpec, capabilities: &[String]) -> Option<String> {
    let has = |c: &str| capabilities.iter().any(|x| x == c);
    if !has("trace") {
        return Some("the agent does not run traces (it is older than the server)".to_string());
    }
    // An older agent would trace it all the time.
    if spec.trace.mode == rl_core::config::TraceMode::OnAlert && !has("trace_on_alert") {
        return Some(
            "the agent does not run on_alert traces (it is older than the server)".to_string(),
        );
    }
    let icmp = match spec.family {
        Family::V4 => has("icmp4"),
        Family::V6 => has("icmp6"),
        _ => has("icmp4") || has("icmp6"),
    };
    (!icmp).then(|| "the agent cannot send ICMP for this family (no permission)".to_string())
}

/// A sweep of the trace whose raw series is `raw_series`, as sent on the
/// wire (the spool gives it its seq).
pub fn sweep_to_wire(raw_series: u64, r: &TraceRecord) -> pb::Round {
    use pb::trace_hop::Kind;
    let addr = |a: Option<std::net::IpAddr>| match a {
        None => Vec::new(),
        Some(std::net::IpAddr::V4(a)) => a.octets().to_vec(),
        Some(std::net::IpAddr::V6(a)) => a.octets().to_vec(),
    };
    let hops = r
        .hops
        .iter()
        .map(|h| {
            let (kind, from, rtt_us, code) = match *h {
                TraceHop::Lost => (Kind::Lost, None, 0, 0),
                TraceHop::SendFailed => (Kind::SendFailed, None, 0, 0),
                TraceHop::TimeExceeded { from, rtt_us } => {
                    (Kind::TimeExceeded, Some(from), rtt_us, 0)
                }
                TraceHop::Reply { from, rtt_us } => (Kind::Reply, Some(from), rtt_us, 0),
                TraceHop::Unreachable { from, code, rtt_us } => {
                    (Kind::Unreachable, from, rtt_us, u32::from(code))
                }
            };
            pb::TraceHop {
                kind: kind as i32,
                from: addr(from),
                rtt_us,
                code,
            }
        })
        .collect();
    pb::Round {
        series_id: raw_series,
        ts_ms: r.ts_ms,
        timing: r.timing.map_or(0, |t| u32::from(t.code())),
        sweep: Some(pb::TraceSweep { hops }),
        ..pb::Round::default()
    }
}

/// A sweep from the wire (a round with `sweep` set), as the raw trace
/// tier keeps it.
pub fn sweep_from_wire(r: &pb::Round) -> Result<TraceRecord, String> {
    use pb::trace_hop::Kind;
    let Some(sweep) = &r.sweep else {
        return Err("not a sweep".to_string());
    };
    let addr = |b: &[u8]| -> Result<Option<std::net::IpAddr>, String> {
        match b.len() {
            0 => Ok(None),
            4 => Ok(Some(std::net::IpAddr::from(
                <[u8; 4]>::try_from(b).map_err(|_| "address")?,
            ))),
            16 => Ok(Some(std::net::IpAddr::from(
                <[u8; 16]>::try_from(b).map_err(|_| "address")?,
            ))),
            n => Err(format!("an address of {n} bytes")),
        }
    };
    if sweep.hops.len() > usize::from(u8::MAX) {
        return Err(format!("{} hops", sweep.hops.len()));
    }
    let mut hops = Vec::with_capacity(sweep.hops.len());
    for (i, h) in sweep.hops.iter().enumerate() {
        let from = addr(&h.from)?;
        let need =
            |a: Option<std::net::IpAddr>| a.ok_or_else(|| format!("hop {}: no address", i + 1));
        hops.push(match Kind::try_from(h.kind) {
            Ok(Kind::Lost) => TraceHop::Lost,
            Ok(Kind::SendFailed) => TraceHop::SendFailed,
            Ok(Kind::TimeExceeded) => TraceHop::TimeExceeded {
                from: need(from)?,
                rtt_us: h.rtt_us,
            },
            Ok(Kind::Reply) => TraceHop::Reply {
                from: need(from)?,
                rtt_us: h.rtt_us,
            },
            Ok(Kind::Unreachable) => TraceHop::Unreachable {
                from,
                code: u8::try_from(h.code)
                    .map_err(|_| format!("hop {}: code {}", i + 1, h.code))?,
                rtt_us: h.rtt_us,
            },
            Err(_) => return Err(format!("hop {}: kind {}", i + 1, h.kind)),
        });
    }
    let timing = match r.timing {
        0 => None,
        t => {
            let code = u8::try_from(t).map_err(|_| format!("timing {t}"))?;
            Some(rl_core::TimingBackend::from_code(code).ok_or_else(|| format!("timing {t}"))?)
        }
    };
    Ok(TraceRecord {
        ts_ms: r.ts_ms,
        timing,
        hops,
    })
}

/// Why an agent with `capabilities` cannot measure `spec`, if it cannot.
pub fn missing(spec: &Spec, capabilities: &[String]) -> Option<String> {
    let has = |c: &str| capabilities.iter().any(|x| x == c);
    let ok = match &spec.probe {
        ProbeConfig::Icmp { .. } => match spec.family {
            Family::V4 => has("icmp4"),
            Family::V6 => has("icmp6"),
            _ => has("icmp4") || has("icmp6"),
        },
        ProbeConfig::Tcp { .. } => has("tcp"),
        ProbeConfig::Dns(_) => has("dns"),
        ProbeConfig::Http(_) => has("http"),
        ProbeConfig::Udp(u) if u.mode == rl_core::config::UdpMode::Unreachable => {
            has("udp-unreachable")
        }
        ProbeConfig::Udp(_) => has("udp"),
    };
    if ok {
        return None;
    }
    Some(match &spec.probe {
        ProbeConfig::Icmp { .. } => {
            "the agent cannot send ICMP for this family (no permission)".to_string()
        }
        ProbeConfig::Udp(u) if u.mode == rl_core::config::UdpMode::Unreachable => {
            "the agent does not support udp unreachable probes (Linux only)".to_string()
        }
        p => format!("the agent does not support {} probes", p.name()),
    })
}

/// A stored round as sent on the wire.
pub fn to_wire(
    seq: u64,
    series_id: u64,
    r: &StoredRound,
    http: Option<pb::HttpSummary>,
) -> pb::Round {
    pb::Round {
        seq,
        series_id,
        ts_ms: r.ts_ms,
        sent: u32::from(r.sent),
        rtts_us: r.rtts_us.clone(),
        unreachable: u32::from(r.errors.unreachable),
        time_exceeded: u32::from(r.errors.time_exceeded),
        send_failed: u32::from(r.errors.send_failed),
        other_errors: u32::from(r.errors.other),
        resolved: match r.resolved {
            None => Vec::new(),
            Some(std::net::IpAddr::V4(a)) => a.octets().to_vec(),
            Some(std::net::IpAddr::V6(a)) => a.octets().to_vec(),
        },
        timing: r.timing.map_or(0, |t| u32::from(t.code())),
        flags: u32::from(r.flags),
        http,
        sweep: None,
        udp: None,
    }
}

/// A UDP reflector round's one-way delays and DSCP, for the wire.
pub fn udp_to_wire(u: &rl_core::UdpRound) -> pb::UdpSummary {
    pb::UdpSummary {
        fwd_us: u.fwd_us.clone(),
        rev_us: u.rev_us.clone(),
        synced: u.synced,
        dscp_sent: u32::from(u.dscp_sent),
        dscp_seen: u.dscp_seen.map(u32::from),
    }
}

/// The one-way delays and DSCP from the wire. DSCPs above 63 are refused.
pub fn udp_from_wire(u: &pb::UdpSummary) -> Result<rl_core::UdpRound, String> {
    let dscp = |v: u32| {
        u8::try_from(v)
            .ok()
            .filter(|&d| d < 64)
            .ok_or_else(|| format!("DSCP {v} is out of range"))
    };
    Ok(rl_core::UdpRound {
        fwd_us: u.fwd_us.clone(),
        rev_us: u.rev_us.clone(),
        synced: u.synced,
        dscp_sent: dscp(u.dscp_sent)?,
        dscp_seen: u.dscp_seen.map(dscp).transpose()?,
    })
}

/// A round from the wire, as the store keeps it. Out-of-range numbers are
/// refused here; the store checks the rest (ascending RTTs and so on).
pub fn from_wire(r: &pb::Round) -> Result<StoredRound, String> {
    let u16_of =
        |v: u32, what: &str| u16::try_from(v).map_err(|_| format!("{what} {v} is too large"));
    let resolved = match r.resolved.len() {
        0 => None,
        4 => {
            let b: [u8; 4] = r.resolved[..].try_into().map_err(|_| "address")?;
            Some(std::net::IpAddr::from(b))
        }
        16 => {
            let b: [u8; 16] = r.resolved[..].try_into().map_err(|_| "address")?;
            Some(std::net::IpAddr::from(b))
        }
        n => return Err(format!("an address of {n} bytes")),
    };
    let timing = match r.timing {
        0 => None,
        t => {
            let code = u8::try_from(t).map_err(|_| format!("timing {t}"))?;
            Some(rl_core::TimingBackend::from_code(code).ok_or_else(|| format!("timing {t}"))?)
        }
    };
    Ok(StoredRound {
        ts_ms: r.ts_ms,
        sent: u16_of(r.sent, "sent")?,
        rtts_us: r.rtts_us.clone(),
        errors: ErrorCounts {
            unreachable: u16_of(r.unreachable, "unreachable")?,
            time_exceeded: u16_of(r.time_exceeded, "time_exceeded")?,
            send_failed: u16_of(r.send_failed, "send_failed")?,
            other: u16_of(r.other_errors, "other_errors")?,
        },
        resolved,
        timing,
        flags: u8::try_from(r.flags).map_err(|_| format!("flags {}", r.flags))?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn spec() -> Spec {
        Spec {
            host: "192.0.2.1".into(),
            family: Family::V4,
            schedule: Schedule {
                step: Duration::from_secs(300),
                pings: 20,
                spread: Duration::from_secs(20),
                timeout: Duration::from_secs(2),
            },
            probe: ProbeConfig::Icmp { payload_size: 56 },
        }
    }

    #[test]
    fn a_spec_survives_the_trip() {
        let a = assignment(7, "gw", &spec());
        assert_eq!(a.family, "v4");
        assert_eq!(super::spec(&a).unwrap(), spec());
    }

    #[test]
    fn the_version_follows_the_assignments() {
        let a = assignment(1, "a", &spec());
        let b = assignment(2, "b", &spec());
        let v1 = snapshot(vec![a.clone(), b.clone()]).version;
        assert_eq!(snapshot(vec![b.clone(), a.clone()]).version, v1);
        assert_ne!(snapshot(vec![a]).version, v1);
        assert_ne!(snapshot(Vec::new()).version, v1);
    }

    #[test]
    fn assignments_know_their_series() {
        let mut m = Assignments::default();
        m.insert("genk", vec![assignment(3, "a", &spec())]);
        assert!(m.owns("genk", 3));
        assert!(!m.owns("genk", 4));
        assert!(!m.owns("gent", 3));
        assert!(m.snapshot("gent").assignments.is_empty());
    }

    #[test]
    fn agents_get_only_what_they_can_measure() {
        let mut m = Assignments::default();
        let mut tcp = spec();
        tcp.probe = ProbeConfig::Tcp {
            port: 443,
            mode: rl_core::config::TcpMode::Connect,
        };
        let mut v6 = spec();
        v6.family = Family::V6;
        m.insert(
            "genk",
            vec![
                assignment(1, "gw", &spec()),
                assignment(2, "web", &tcp),
                assignment(3, "gw6", &v6),
            ],
        );
        let caps = |c: &[&str]| c.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let (snap, refused) = m.snapshot_for("genk", &caps(&["icmp4", "tcp"]));
        let ids: Vec<u64> = snap.assignments.iter().map(|a| a.series_id).collect();
        assert_eq!(ids, [1, 2]);
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0].0, 3);
        let (snap, refused) = m.snapshot_for("genk", &caps(&["icmp6"]));
        assert_eq!(snap.assignments.len(), 1);
        assert_eq!(refused.len(), 2);
        // An older agent names nothing and gets everything.
        let (snap, refused) = m.snapshot_for("genk", &[]);
        assert_eq!((snap.assignments.len(), refused.len()), (3, 0));
    }

    fn trace() -> TraceSpec {
        TraceSpec {
            host: "192.0.2.9".into(),
            family: Family::V4,
            trace: TraceConfig {
                mode: rl_core::config::TraceMode::Continuous,
                interval: Duration::from_millis(2500),
                max_ttl: 3,
                step: Duration::from_secs(60),
                hold: Duration::from_secs(600),
            },
        }
    }

    #[test]
    fn a_trace_survives_the_trip_and_changes_the_version() {
        let t = trace_assignment(10, &[11, 12, 13], "gw", &trace());
        assert_eq!(trace_spec(&t).unwrap(), trace());
        // Hop series must match the max TTL.
        let mut short = t.clone();
        short.hop_series.pop();
        assert!(trace_spec(&short).is_err());
        let a = assignment(1, "a", &spec());
        let plain = snapshot(vec![a.clone()]);
        assert_eq!(
            snapshot_with(vec![a.clone()], Vec::new()).version,
            plain.version
        );
        assert_ne!(snapshot_with(vec![a], vec![t]).version, plain.version);
    }

    #[test]
    fn on_alert_traces_need_an_agent_that_runs_them() {
        let caps = |c: &[&str]| c.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        let mut t = trace();
        assert_eq!(missing_trace(&t, &caps(&["icmp4", "trace"])), None);
        t.trace.mode = rl_core::config::TraceMode::OnAlert;
        assert!(
            missing_trace(&t, &caps(&["icmp4", "trace"]))
                .unwrap()
                .contains("on_alert")
        );
        assert_eq!(
            missing_trace(&t, &caps(&["icmp4", "trace", "trace_on_alert"])),
            None
        );
    }

    #[test]
    fn sweeps_survive_the_wire() {
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        let r = TraceRecord {
            ts_ms: 1_800_000_000_000,
            timing: Some(rl_core::TimingBackend::from_code(1).unwrap()),
            hops: vec![
                TraceHop::TimeExceeded {
                    from: ip("192.0.2.1"),
                    rtt_us: 900,
                },
                TraceHop::Lost,
                TraceHop::SendFailed,
                TraceHop::Unreachable {
                    from: None,
                    code: 13,
                    rtt_us: 4000,
                },
                TraceHop::Reply {
                    from: ip("2001:db8::9"),
                    rtt_us: 5000,
                },
            ],
        };
        let w = sweep_to_wire(10, &r);
        assert_eq!(w.series_id, 10);
        assert!(w.sweep.is_some());
        assert_eq!(sweep_from_wire(&w).unwrap(), r);
        // A round is not a sweep, and a router needs an address.
        assert!(sweep_from_wire(&pb::Round::default()).is_err());
        let mut bad = w;
        bad.sweep.as_mut().unwrap().hops[0].from.clear();
        assert!(sweep_from_wire(&bad).unwrap_err().contains("hop 1"));
    }

    #[test]
    fn rounds_survive_the_wire() {
        let r = StoredRound {
            ts_ms: 1_700_000_000_000,
            sent: 3,
            rtts_us: vec![10, 20],
            errors: ErrorCounts {
                unreachable: 1,
                ..ErrorCounts::default()
            },
            resolved: Some("2001:db8::1".parse().unwrap()),
            timing: Some(rl_core::TimingBackend::from_code(1).unwrap()),
            flags: 1,
        };
        let w = to_wire(5, 9, &r, None);
        assert_eq!((w.seq, w.series_id), (5, 9));
        assert_eq!(from_wire(&w).unwrap(), r);
        let mut bad = w.clone();
        bad.sent = 70_000;
        assert!(from_wire(&bad).is_err());
        let mut bad = w;
        bad.resolved = vec![1, 2, 3];
        assert!(from_wire(&bad).is_err());
    }

    #[test]
    fn one_way_delays_survive_the_wire() {
        let u = rl_core::UdpRound {
            fwd_us: vec![1200, -30],
            rev_us: vec![900, 2100],
            synced: true,
            dscp_sent: 46,
            dscp_seen: Some(0),
        };
        let mut w = to_wire(
            1,
            2,
            &StoredRound {
                ts_ms: 0,
                sent: 2,
                rtts_us: vec![1, 2],
                errors: ErrorCounts::default(),
                resolved: None,
                timing: None,
                flags: 0,
            },
            None,
        );
        w.udp = Some(udp_to_wire(&u));
        let back =
            <pb::Round as prost::Message>::decode(prost::Message::encode_to_vec(&w).as_slice())
                .unwrap();
        assert_eq!(udp_from_wire(back.udp.as_ref().unwrap()).unwrap(), u);
        let mut bad = udp_to_wire(&u);
        bad.dscp_seen = Some(64);
        assert!(udp_from_wire(&bad).is_err());
    }
}
