//! Shared-hop correlation (architecture doc §21.9 P13): when two or more
//! traced targets of one vantage alert at once and the problem starts at
//! a hop their paths share, one `shared_hop` event names that hop, its
//! rDNS and ASN, and the targets behind it. The target alerts still fire.
//!
//! Every [`EVAL`] the raised alerts on traced targets (from the pins) are
//! read with the sweeps of their span. For each target the problem is
//! located: the earliest hop from which every hop to the destination shows
//! it, where a hop shows it with loss at or above the rule's loss limit
//! (when the destination has that much) or a median rise of at least half
//! the destination's (against the half hour before the alert). Hops that
//! never answer are passed over, so a router that does not reply, or rate
//! limits its replies, before the problem does not hide it. Then the
//! address behind the most of those targets wins, the earliest one on a
//! tie, while it covers two targets or more.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rl_core::alert::{AlertRule, Metric, Op, PatternItem, PatternType, RuleKind};
use rl_path::enrich::Enricher;
use rl_path::report::HopRow;
use rl_store::{Event, EventKind};

/// How often shared hops are looked for.
pub(crate) const EVAL: Duration = Duration::from_secs(15);
/// The sweeps a target's problem is read from: its alert's span, at most
/// this far back.
const RECENT_MS: i64 = 5 * 60_000;
/// What a median rise is measured against: this long before the alert.
const BASE_MS: i64 = 30 * 60_000;
/// Fewer sweeps than this say too little.
const MIN_SWEEPS: u64 = 10;
/// A smaller rise at the destination is noise.
const MIN_RISE_MS: f64 = 1.0;
/// The loss limit for rules that are not about loss.
const DEFAULT_LOSS_PCT: f64 = 5.0;
/// Evaluations in a row without its hop before a shared hop clears (one
/// that loses its alerts clears at once).
const CLEAR_MISSES: u32 = 2;
/// How long rDNS may take for the message.
const RDNS_WAIT: Duration = Duration::from_millis(1500);

/// A raised alert on a traced target.
#[derive(Debug, Clone)]
pub(crate) struct Affected {
    pub(crate) raw_series: u64,
    pub(crate) vantage: String,
    pub(crate) target: String,
    pub(crate) family: String,
    pub(crate) rule: String,
    pub(crate) since_ms: i64,
    pub(crate) step_ms: i64,
}

/// When a hop's loss shows the problem.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct LossLimit {
    pub(crate) op: Op,
    pub(crate) pct: f64,
}

impl LossLimit {
    fn holds(self, loss: f64) -> bool {
        self.op.holds(loss, self.pct)
    }

    /// A rule's loss limit: its first fixed `>` or `>=` on loss, else
    /// [`DEFAULT_LOSS_PCT`].
    pub(crate) fn of(rule: &AlertRule) -> Self {
        let cmps: Vec<rl_core::alert::Comparison> = match &rule.kind {
            RuleKind::Threshold(t) if t.metric == Metric::Loss => t.condition.clone(),
            RuleKind::Pattern(p) if p.kind == PatternType::Loss => p
                .items
                .iter()
                .filter_map(|i| match i {
                    PatternItem::Compare(c) => Some(*c),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };
        cmps.into_iter()
            .find(|c| c.baseline.is_none() && matches!(c.op, Op::Gt | Op::Ge))
            .map_or(
                Self {
                    op: Op::Ge,
                    pct: DEFAULT_LOSS_PCT,
                },
                |c| Self {
                    op: c.op,
                    pct: c.limit,
                },
            )
    }
}

/// One target's problem, located.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Located {
    pub(crate) target: String,
    pub(crate) family: String,
    /// The hops from the first that shows the problem to the
    /// destination: (ttl, responders, loss %, median rise in ms).
    pub(crate) hops: Vec<(u8, Vec<IpAddr>, f64, Option<f64>)>,
    pub(crate) dest_loss: f64,
    pub(crate) dest_rise: Option<f64>,
}

/// Where a target's problem starts; `None` if its destination shows none
/// (or did not answer at all).
pub(crate) fn locate(
    target: &str,
    family: &str,
    recent: &[HopRow],
    base: &[HopRow],
    limit: LossLimit,
) -> Option<Located> {
    let dest = recent.iter().rev().find(|h| h.is_dest)?;
    let ms = |us: Option<u64>| us.map(|v| v as f64 / 1000.0);
    let rise = |h: &HopRow| {
        let b = base.iter().find(|b| b.ttl == h.ttl)?;
        Some(ms(h.median_us)? - ms(b.median_us)?)
    };
    let dest_rise = rise(dest);
    let lossy = limit.holds(dest.loss_pct);
    let slow = dest_rise.is_some_and(|r| r >= MIN_RISE_MS);
    if !lossy && !slow {
        return None;
    }
    let shows = |h: &HopRow| {
        (lossy && limit.holds(h.loss_pct))
            || (slow && rise(h).zip(dest_rise).is_some_and(|(r, d)| r >= d / 2.0))
    };
    // Back from the destination while the hops show it.
    let mut hops = Vec::new();
    for h in recent.iter().filter(|h| h.ttl <= dest.ttl).rev() {
        if h.responders.is_empty() {
            continue;
        }
        if !shows(h) {
            break;
        }
        hops.push((
            h.ttl,
            h.responders.iter().map(|r| r.addr).collect(),
            h.loss_pct,
            rise(h),
        ));
    }
    hops.reverse();
    Some(Located {
        target: target.to_string(),
        family: family.to_string(),
        hops,
        dest_loss: dest.loss_pct,
        dest_rise,
    })
}

/// A hop behind which two or more targets have their problem.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Finding {
    pub(crate) addr: IpAddr,
    /// Each target with its row of that hop and its destination's numbers.
    pub(crate) targets: Vec<(Located, usize)>,
}

/// The shared hops of one vantage's located problems: the address behind
/// the most targets (the earliest on a tie), then again with the rest.
pub(crate) fn shared(mut located: Vec<Located>) -> Vec<Finding> {
    let mut out = Vec::new();
    loop {
        // Address -> (targets, sum of their TTLs).
        let mut behind: BTreeMap<IpAddr, (Vec<(usize, usize)>, u32)> = BTreeMap::new();
        for (i, l) in located.iter().enumerate() {
            let mut seen = BTreeSet::new();
            for (row, (ttl, addrs, _, _)) in l.hops.iter().enumerate() {
                for a in addrs {
                    if seen.insert(*a) {
                        let e = behind.entry(*a).or_default();
                        e.0.push((i, row));
                        e.1 += u32::from(*ttl);
                    }
                }
            }
        }
        let best = behind
            .into_iter()
            .filter(|(_, (t, _))| t.len() >= 2)
            .min_by(|a, b| {
                b.1.0
                    .len()
                    .cmp(&a.1.0.len())
                    .then(a.1.1.cmp(&b.1.1))
                    .then(a.0.cmp(&b.0))
            });
        let Some((addr, (targets, _))) = best else {
            return out;
        };
        let picked: BTreeSet<usize> = targets.iter().map(|&(i, _)| i).collect();
        let mut finding = Finding {
            addr,
            targets: targets
                .iter()
                .map(|&(i, row)| (located[i].clone(), row))
                .collect(),
        };
        finding.targets.sort_by(|a, b| {
            a.0.target
                .cmp(&b.0.target)
                .then(a.0.family.cmp(&b.0.family))
        });
        out.push(finding);
        let mut i = 0;
        located.retain(|_| {
            i += 1;
            !picked.contains(&(i - 1))
        });
    }
}

fn pct(v: f64) -> String {
    format!("{v:.1}%")
}

fn rise_text(r: f64) -> String {
    format!("median {}{r:.1} ms", if r >= 0.0 { "+" } else { "" })
}

/// `sa (hop 3: loss 30.2%, destination 29.8%)`.
fn numbers(l: &Located, row: usize) -> String {
    let (ttl, _, loss, rise) = &l.hops[row];
    let mut hop = vec![format!("loss {}", pct(*loss))];
    let mut dest = vec![pct(l.dest_loss)];
    if let (Some(r), Some(d)) = (rise, l.dest_rise) {
        if d >= MIN_RISE_MS {
            hop.push(rise_text(*r));
            dest.push(rise_text(d));
        }
    }
    format!(
        "{} (hop {ttl}: {}; destination {})",
        l.target,
        hop.join(", "),
        dest.join(", ")
    )
}

struct Raised {
    since_ms: i64,
    targets: Vec<String>,
    family: String,
    misses: u32,
}

pub(crate) struct SharedHops {
    dir: PathBuf,
    limits: HashMap<String, LossLimit>,
    enricher: Option<Arc<Enricher>>,
    raised: Mutex<HashMap<(String, IpAddr), Raised>>,
}

impl SharedHops {
    pub(crate) fn new(dir: PathBuf, rules: &[AlertRule], enricher: Option<Arc<Enricher>>) -> Self {
        Self {
            dir,
            limits: rules
                .iter()
                .map(|r| (r.name.clone(), LossLimit::of(r)))
                .collect(),
            enricher,
            raised: Mutex::new(HashMap::new()),
        }
    }

    /// A target's problem from its stored sweeps.
    async fn locate_one(&self, a: Vec<Affected>, now: i64) -> Option<Located> {
        let first = a.first()?.clone();
        let since = a.iter().map(|x| x.since_ms).min()?;
        // The tightest loss limit of its rules.
        let limit = a
            .iter()
            .map(|x| {
                self.limits.get(&x.rule).copied().unwrap_or(LossLimit {
                    op: Op::Ge,
                    pct: DEFAULT_LOSS_PCT,
                })
            })
            .min_by(|x, y| x.pct.total_cmp(&y.pct))?;
        let dir = self.dir.clone();
        let raw = first.raw_series;
        let from = (since - first.step_ms).max(now - RECENT_MS);
        let base_from = since - BASE_MS;
        let base_to = since - first.step_ms;
        let read = tokio::task::spawn_blocking(move || {
            let recent = rl_store::read_trace(&dir, raw, from, now + 1)?;
            let base = rl_store::read_trace(&dir, raw, base_from, base_to)?;
            Ok::<_, rl_store::StoreError>((recent, base))
        })
        .await;
        let (recent, base) = match read {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                eprintln!(
                    "routelith server: warning: shared hops: the sweeps of {} ({}): {e}",
                    first.target, first.family
                );
                return None;
            }
            Err(_) => return None,
        };
        if (recent.len() as u64) < MIN_SWEEPS {
            return None;
        }
        let recent = rl_path::report::from_sweeps(&recent, &[]);
        let base = if (base.len() as u64) < MIN_SWEEPS {
            Vec::new()
        } else {
            rl_path::report::from_sweeps(&base, &[])
        };
        locate(&first.target, &first.family, &recent, &base, limit)
    }

    /// Look for shared hops among the raised alerts; the events to log.
    pub(crate) async fn eval(&self, affected: Vec<Affected>, now: i64) -> Vec<Event> {
        // By vantage, then trace.
        let mut by: BTreeMap<String, BTreeMap<u64, Vec<Affected>>> = BTreeMap::new();
        for a in affected {
            by.entry(a.vantage.clone())
                .or_default()
                .entry(a.raw_series)
                .or_default()
                .push(a);
        }
        let mut found: Vec<(String, Finding)> = Vec::new();
        let mut alerting: HashMap<String, BTreeSet<String>> = HashMap::new();
        for (vantage, traces) in by {
            let targets: BTreeSet<String> = traces
                .values()
                .filter_map(|a| a.first().map(|x| x.target.clone()))
                .collect();
            alerting.insert(vantage.clone(), targets.clone());
            if targets.len() < 2 {
                continue;
            }
            let mut located = Vec::new();
            for (_, a) in traces {
                if let Some(l) = self.locate_one(a, now).await {
                    located.push(l);
                }
            }
            found.extend(shared(located).into_iter().map(|f| (vantage.clone(), f)));
        }
        let info = match &self.enricher {
            Some(en) if !found.is_empty() => {
                let addrs: Vec<IpAddr> = found.iter().map(|(_, f)| f.addr).collect();
                en.hops(&addrs, RDNS_WAIT).await
            }
            _ => HashMap::new(),
        };
        let name = |addr: IpAddr| {
            let Some(i) = info.get(&addr) else {
                return addr.to_string();
            };
            let mut extra = Vec::new();
            if let Some(r) = &i.rdns {
                extra.push(r.clone());
            }
            if let Some(asn) = i.asn {
                extra.push(match &i.org {
                    Some(org) => format!("AS{asn} {org}"),
                    None => format!("AS{asn}"),
                });
            }
            if extra.is_empty() {
                addr.to_string()
            } else {
                format!("{addr} ({})", extra.join(", "))
            }
        };
        let mut out = Vec::new();
        let mut raised = self.raised.lock().unwrap_or_else(PoisonError::into_inner);
        let mut current = BTreeSet::new();
        for (vantage, f) in found {
            let key = (vantage.clone(), f.addr);
            current.insert(key.clone());
            let targets: Vec<String> = f.targets.iter().map(|(l, _)| l.target.clone()).collect();
            if let Some(r) = raised.get_mut(&key) {
                r.misses = 0;
                r.targets = targets;
                continue;
            }
            let family = f.targets[0].0.family.clone();
            let detail: Vec<String> = f.targets.iter().map(|(l, row)| numbers(l, *row)).collect();
            let mut ev = Event::new(
                now,
                EventKind::SharedHop,
                &vantage,
                format!(
                    "shared hop {} for {} targets: {}",
                    name(f.addr),
                    targets.len(),
                    detail.join("; ")
                ),
            );
            ev.family = Some(family.clone());
            ev.to = Some(f.addr.to_string());
            ev.targets.clone_from(&targets);
            #[allow(clippy::cast_precision_loss)]
            {
                ev.value = Some(targets.len() as f64);
            }
            out.push(ev);
            raised.insert(
                key,
                Raised {
                    since_ms: now,
                    targets,
                    family,
                    misses: 0,
                },
            );
        }
        let gone: Vec<(String, IpAddr)> = raised
            .iter_mut()
            .filter(|(k, _)| !current.contains(*k))
            .filter_map(|(k, r)| {
                r.misses += 1;
                let still = alerting
                    .get(&k.0)
                    .map_or(0, |t| r.targets.iter().filter(|x| t.contains(*x)).count());
                (still < 2 || r.misses >= CLEAR_MISSES).then(|| k.clone())
            })
            .collect();
        for key in gone {
            let Some(r) = raised.remove(&key) else {
                continue;
            };
            let mut ev = Event::new(
                now,
                EventKind::SharedHopCleared,
                &key.0,
                format!("shared hop {} cleared ({})", key.1, r.targets.join(", ")),
            );
            ev.family = Some(r.family);
            ev.to = Some(key.1.to_string());
            ev.targets = r.targets;
            ev.since = Some(r.since_ms);
            out.push(ev);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rl_core::addr::AddrClass;
    use rl_path::report::ResponderRow;

    fn row(ttl: u8, addr: &str, loss: f64, median_ms: f64, dest: bool) -> HopRow {
        HopRow {
            ttl,
            series: None,
            sent: 100,
            received: 100,
            loss_pct: loss,
            is_dest: dest,
            min_us: None,
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            median_us: Some((median_ms * 1000.0) as u64),
            p10_us: None,
            p90_us: None,
            avg_us: None,
            max_us: None,
            last_us: None,
            jitter_us: None,
            responders: if addr.is_empty() {
                Vec::new()
            } else {
                vec![ResponderRow {
                    addr: addr.parse().unwrap(),
                    replies: 1,
                    share_pct: 100.0,
                    class: AddrClass::Public,
                    rdns: None,
                    asn: None,
                    org: None,
                    country: None,
                }]
            },
        }
    }

    const LIMIT: LossLimit = LossLimit {
        op: Op::Gt,
        pct: 5.0,
    };

    /// Hops 1–4 then the destination; `loss[i]` at hop i + 1.
    fn path(dest: &str, loss: [f64; 5], hop3: &str) -> Vec<HopRow> {
        vec![
            row(1, "192.0.2.1", loss[0], 1.0, false),
            row(2, "192.0.2.2", loss[1], 2.0, false),
            row(3, hop3, loss[2], 3.0, false),
            row(4, "192.0.2.4", loss[3], 4.0, false),
            row(5, dest, loss[4], 5.0, true),
        ]
    }

    #[test]
    fn a_problem_starts_where_every_later_hop_shows_it() {
        // Hop 2 rate limits its replies: it shows loss, hop 3 does not.
        let p = path("198.51.100.11", [0.0, 40.0, 0.0, 30.0, 30.0], "192.0.2.3");
        let l = locate("sa", "v4", &p, &[], LIMIT).unwrap();
        assert_eq!(l.hops.iter().map(|h| h.0).collect::<Vec<_>>(), vec![4, 5]);
        // A hop that never answers is passed over.
        let p = path("198.51.100.11", [0.0, 0.0, 100.0, 30.0, 30.0], "");
        let l = locate("sa", "v4", &p, &[], LIMIT).unwrap();
        assert_eq!(l.hops.iter().map(|h| h.0).collect::<Vec<_>>(), vec![4, 5]);
        // No loss at the destination, no rise known: no problem.
        let p = path("198.51.100.11", [0.0, 0.0, 30.0, 0.0, 0.0], "192.0.2.3");
        assert!(locate("sa", "v4", &p, &[], LIMIT).is_none());
    }

    #[test]
    fn a_median_rise_counts_from_half_the_destinations() {
        let base = path("198.51.100.11", [0.0; 5], "192.0.2.3");
        let mut p = base.clone();
        // +20 ms from hop 3 on; hop 2 +4 ms (less than half).
        for (h, add) in p.iter_mut().zip([0.0, 4.0, 18.0, 20.0, 20.0]) {
            h.median_us = Some(h.median_us.unwrap() + (add * 1000.0) as u64);
        }
        let l = locate("sa", "v4", &p, &base, LIMIT).unwrap();
        assert_eq!(
            l.hops.iter().map(|h| h.0).collect::<Vec<_>>(),
            vec![3, 4, 5]
        );
        assert_eq!(l.dest_rise, Some(20.0));
        assert!(
            numbers(&l, 0).contains("median +18.0 ms"),
            "{}",
            numbers(&l, 0)
        );
    }

    #[test]
    fn two_targets_behind_one_lossy_hop_make_one_finding() {
        let a = locate(
            "sa",
            "v4",
            &path("198.51.100.11", [0.0, 0.0, 30.0, 30.0, 30.0], "192.0.2.3"),
            &[],
            LIMIT,
        )
        .unwrap();
        let b = locate(
            "sb",
            "v4",
            &path("198.51.100.12", [0.0, 0.0, 31.0, 29.0, 28.0], "192.0.2.3"),
            &[],
            LIMIT,
        )
        .unwrap();
        // Loss at its own destination only.
        let c = locate(
            "sc",
            "v4",
            &path("198.51.100.13", [0.0, 0.0, 30.0, 0.0, 30.0], "192.0.2.3"),
            &[],
            LIMIT,
        )
        .unwrap();
        let f = shared(vec![c.clone(), b, a]);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].addr, "192.0.2.3".parse::<IpAddr>().unwrap());
        let names: Vec<&str> = f[0]
            .targets
            .iter()
            .map(|(l, _)| l.target.as_str())
            .collect();
        assert_eq!(names, vec!["sa", "sb"]);
        assert_eq!(
            numbers(&f[0].targets[1].0, f[0].targets[1].1),
            "sb (hop 3: loss 31.0%; destination 28.0%)"
        );
        // Alone, sc's problem is its own.
        assert!(shared(vec![c]).is_empty());
    }

    #[test]
    fn loss_limits_come_from_loss_rules() {
        let cfg = rl_core::config::parse(
            r#"
[server]
data_dir = "/tmp/x"

[[alert]]
name = "lossy"
metric = "loss"
condition = ">= 12%"

[[alert]]
name = "burst"
type = "loss"
pattern = [">20%", "*2*", ">20%"]

[[alert]]
name = "slow"
metric = "median"
condition = "> 50ms"

[[group]]
name = "g"
  [[group.target]]
  name = "t"
  host = "192.0.2.1"
"#,
        )
        .config
        .unwrap();
        let limits: Vec<LossLimit> = cfg.alerts.iter().map(LossLimit::of).collect();
        assert_eq!(
            limits,
            vec![
                LossLimit {
                    op: Op::Ge,
                    pct: 12.0
                },
                LossLimit {
                    op: Op::Gt,
                    pct: 20.0
                },
                LossLimit {
                    op: Op::Ge,
                    pct: DEFAULT_LOSS_PCT
                },
            ]
        );
    }

    #[tokio::test]
    async fn a_shared_hop_is_raised_once_and_cleared_when_its_alerts_go() {
        let d = tempfile::tempdir().unwrap();
        let now = 1_800_000_000_000;
        let mut log = rl_store::TraceLog::open(d.path(), 7).unwrap();
        let hop = |addr: &str, lost: bool, reply: bool| {
            if lost {
                rl_store::TraceHop::Lost
            } else if reply {
                rl_store::TraceHop::Reply {
                    from: addr.parse().unwrap(),
                    rtt_us: 3000,
                }
            } else {
                rl_store::TraceHop::TimeExceeded {
                    from: addr.parse().unwrap(),
                    rtt_us: 1000,
                }
            }
        };
        for i in 0..40 {
            let lost = i % 3 == 0;
            for (raw, dest) in [(10, "198.51.100.11"), (20, "198.51.100.12")] {
                let rec = rl_store::TraceRecord {
                    ts_ms: now - 60_000 + i * 1000,
                    timing: None,
                    hops: vec![
                        hop("192.0.2.1", false, false),
                        hop("192.0.2.3", lost, false),
                        hop(dest, lost, true),
                    ],
                };
                log.append(raw, &rec, now).unwrap();
            }
        }
        log.sync().unwrap();
        let s = SharedHops::new(d.path().to_path_buf(), &[], None);
        let affected = |raw: u64, target: &str| Affected {
            raw_series: raw,
            vantage: "home".into(),
            target: target.into(),
            family: "v4".into(),
            rule: "lossy".into(),
            since_ms: now - 60_000,
            step_ms: 10_000,
        };
        let both = vec![affected(10, "sa"), affected(20, "sb")];
        let ev = s.eval(both.clone(), now).await;
        assert_eq!(ev.len(), 1, "{ev:?}");
        assert_eq!(ev[0].kind, EventKind::SharedHop);
        assert_eq!(ev[0].to.as_deref(), Some("192.0.2.3"));
        assert_eq!(ev[0].targets, vec!["sa".to_string(), "sb".to_string()]);
        assert!(
            ev[0]
                .message
                .starts_with("shared hop 192.0.2.3 for 2 targets: sa (hop 2: loss 35.0%"),
            "{}",
            ev[0].message
        );
        // Again: still raised, nothing new.
        assert!(s.eval(both, now + 15_000).await.is_empty());
        // One alert left: cleared at once.
        let ev = s.eval(vec![affected(10, "sa")], now + 30_000).await;
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].kind, EventKind::SharedHopCleared);
        assert_eq!(ev[0].since, Some(now));
    }
}
