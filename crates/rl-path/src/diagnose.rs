//! Automatic hop diagnosis (architecture doc §8.5, §21.11 H2): reads a hop
//! table the way an experienced PingPlotter user does and labels each hop,
//! with the reasoning in words. It is a hint, never a replacement for the
//! numbers (R5).
//!
//! The rules, over one focus window:
//!
//! - A hop that never answers is `silent` and left out of everything else.
//! - Loss of at least [`Limits::loss_pct`] at hop n, beyond what an earlier
//!   origin already explains, is an `origin` when every later answering hop
//!   (the destination included) loses at least half as much; otherwise the
//!   router only drops replies to itself: `rate_limited`. Later hops that
//!   carry an origin's loss are `downstream`.
//! - A median rise of at least [`Limits::step_us`] and
//!   [`Limits::step_ratio`] over the last trusted hop is a step when every
//!   later answering hop keeps at least half of it: `congestion` when the
//!   hop's spread (p90 − p10) rises by [`Limits::spread_us`] and half the
//!   step too, and the destination keeps half that rise, else `distance`.
//!   Hops that only drop replies to themselves still count here. A rise that does not persist is the router
//!   answering slowly itself: `rate_limited`.
//!
//! The first bad hop is the first `origin`, else the first `congestion`.

use std::fmt::Write as _;
use std::sync::Arc;

use serde::Serialize;

use crate::HopStats;
use crate::report::HopRow;

/// Thresholds of the rules.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Limits {
    /// Loss that counts, percent.
    pub loss_pct: f64,
    /// Smallest median rise that is a step, microseconds.
    pub step_us: u64,
    /// Smallest median rise as a share of the median before it.
    pub step_ratio: f64,
    /// Smallest spread rise that makes a step congestion, microseconds
    /// (an access link's few ms of jitter is no congestion).
    pub spread_us: u64,
    /// Fewest probes at the last hop for any diagnosis.
    pub min_probes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            loss_pct: 2.0,
            step_us: 5_000,
            step_ratio: 0.25,
            spread_us: 10_000,
            min_probes: 10,
        }
    }
}

/// One TTL as the rules see it. Times are microseconds.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HopInput {
    pub ttl: u8,
    pub sent: u64,
    pub received: u64,
    pub is_dest: bool,
    pub median_us: Option<u64>,
    pub p10_us: Option<u64>,
    pub p90_us: Option<u64>,
    /// AS of the hop's main responder, when known.
    pub asn: Option<u32>,
    pub org: Option<Arc<str>>,
}

impl HopInput {
    fn loss_pct(&self) -> f64 {
        if self.sent == 0 {
            0.0
        } else {
            100.0 * self.sent.saturating_sub(self.received) as f64 / self.sent as f64
        }
    }

    fn spread_us(&self) -> u64 {
        match (self.p10_us, self.p90_us) {
            (Some(lo), Some(hi)) => hi.saturating_sub(lo),
            _ => 0,
        }
    }
}

impl From<&HopRow> for HopInput {
    fn from(h: &HopRow) -> Self {
        let main = h.responders.first();
        Self {
            ttl: h.ttl,
            sent: h.sent,
            received: h.received,
            is_dest: h.is_dest,
            median_us: h.median_us,
            p10_us: h.p10_us,
            p90_us: h.p90_us,
            asn: main.and_then(|r| r.asn),
            org: main.and_then(|r| r.org.clone()),
        }
    }
}

impl From<&HopStats> for HopInput {
    fn from(h: &HopStats) -> Self {
        Self {
            ttl: h.ttl,
            sent: h.sent,
            received: h.received,
            is_dest: h.is_dest,
            median_us: h.median_us,
            p10_us: h.p10_us,
            p90_us: h.p90_us,
            asn: None,
            org: None,
        }
    }
}

/// What a hop is judged to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Label {
    Ok,
    /// Never answers (no Time Exceeded sent).
    Silent,
    /// Loss or latency of the router's own replies that later hops do not
    /// show: control-plane policing, not a forwarding problem.
    RateLimited,
    /// Loss starts here and persists to the destination.
    Origin,
    /// Carries the loss of an earlier origin.
    Downstream,
    /// A constant latency step that persists: distance.
    Distance,
    /// A variable latency step that persists: congestion.
    Congestion,
}

impl Label {
    /// Short text for tables.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Silent => "silent",
            Self::RateLimited => "rate-limited",
            Self::Origin => "origin",
            Self::Downstream => "downstream",
            Self::Distance => "distance",
            Self::Congestion => "congestion",
        }
    }
}

/// One hop's label and why.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HopVerdict {
    pub ttl: u8,
    pub label: Label,
    /// Empty for `ok` hops without anything to say.
    pub reason: String,
}

/// The diagnosis of a hop table.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Diagnosis {
    /// One per row, TTL 1 first.
    pub hops: Vec<HopVerdict>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_bad_hop: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_bad_asn: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_bad_org: Option<Arc<str>>,
    /// Whether the destination answered in the window.
    pub reached: bool,
    /// The banner line.
    pub summary: String,
}

impl Diagnosis {
    /// The label of `ttl`, if it has a row.
    pub fn label(&self, ttl: u8) -> Option<Label> {
        self.hops.iter().find(|h| h.ttl == ttl).map(|h| h.label)
    }
}

fn ms(us: u64) -> String {
    format!("{:.1} ms", us as f64 / 1000.0)
}

fn pct(p: f64) -> String {
    if p >= 10.0 || p == 0.0 {
        format!("{p:.0} %")
    } else {
        format!("{p:.1} %")
    }
}

/// "hops 6–9", "hop 6" or "the destination" for the later answering hops.
fn span(later: &[&HopInput]) -> String {
    match later {
        [] => "no later hop".into(),
        [one] if one.is_dest => "the destination".into(),
        [one] => format!("hop {}", one.ttl),
        [first, .., last] => format!("hops {}–{}", first.ttl, last.ttl),
    }
}

fn as_text(asn: Option<u32>, org: Option<&str>) -> String {
    match (asn, org) {
        (Some(a), Some(o)) => format!(", AS{a} {o}"),
        (Some(a), None) => format!(", AS{a}"),
        _ => String::new(),
    }
}

/// Diagnose a hop table (TTL 1 first, ending at the destination if it was
/// reached). `None` when the last hop has fewer than
/// [`Limits::min_probes`] probes.
pub fn diagnose(rows: &[HopInput], limits: &Limits) -> Option<Diagnosis> {
    let last = rows.last()?;
    if last.sent < limits.min_probes {
        return None;
    }
    let reached = rows.iter().any(|h| h.is_dest && h.received > 0);
    let mut labels: Vec<(Label, String)> = rows
        .iter()
        .map(|h| {
            if h.received == 0 && h.sent > 0 && !h.is_dest {
                (Label::Silent, "never answers; left out".to_string())
            } else {
                (Label::Ok, String::new())
            }
        })
        .collect();
    // Indexes of the hops that answered, and the destination even when it
    // did not (its loss is what the user sees).
    let answering: Vec<usize> = (0..rows.len())
        .filter(|&i| labels[i].0 != Label::Silent && rows[i].sent > 0)
        .collect();

    // Loss.
    let mut carried = 0.0_f64;
    let mut carried_from: Option<u8> = None;
    for (k, &i) in answering.iter().enumerate() {
        let h = &rows[i];
        let loss = h.loss_pct();
        let excess = loss - carried;
        let later: Vec<&HopInput> = answering[k + 1..].iter().map(|&j| &rows[j]).collect();
        if excess >= limits.loss_pct {
            let floor = carried + excess / 2.0;
            let persists = later.iter().all(|l| l.loss_pct() >= floor);
            if persists {
                let mut why = format!("loss {} from hop {}", pct(loss), h.ttl);
                if later.is_empty() {
                    if h.is_dest {
                        why.push_str(" (the destination itself)");
                    } else {
                        why.push_str(" (no later hop answers)");
                    }
                } else {
                    let _ = write!(why, " persists to {}", span(&later));
                }
                labels[i] = (Label::Origin, why);
                carried = loss;
                carried_from = Some(h.ttl);
            } else {
                let least = later
                    .iter()
                    .map(|l| l.loss_pct())
                    .fold(f64::INFINITY, f64::min);
                labels[i] = (
                    Label::RateLimited,
                    format!(
                        "loss {}, {} {} → replies to the router itself are dropped",
                        pct(loss),
                        span(&later),
                        if later.len() == 1 {
                            pct(least)
                        } else {
                            format!("from {}", pct(least))
                        }
                    ),
                );
            }
        } else if carried > 0.0 && loss >= limits.loss_pct {
            if let Some(from) = carried_from {
                labels[i] = (
                    Label::Downstream,
                    format!("loss {} carried from hop {from}", pct(loss)),
                );
            }
        }
    }

    // Latency steps. A hop that drops replies to itself still times the
    // ones it sends, so it counts here too; only a hop whose own replies
    // are slow (found below) is left out of the baseline.
    let mut base_us = 0_u64;
    let mut base_spread = 0_u64;
    let mut base_ttl = 0_u8;
    let dest_spread = answering.last().map_or(0, |&i| rows[i].spread_us());
    for (k, &i) in answering.iter().enumerate() {
        let h = &rows[i];
        let Some(med) = h.median_us else { continue };
        let rise = med.saturating_sub(base_us);
        let need = limits
            .step_us
            .max((base_us as f64 * limits.step_ratio).ceil() as u64);
        let later: Vec<&HopInput> = answering[k + 1..]
            .iter()
            .map(|&j| &rows[j])
            .filter(|l| l.median_us.is_some())
            .collect();
        let spread = h.spread_us();
        if rise >= need {
            let floor = base_us + rise / 2;
            let persists = later.iter().all(|l| l.median_us.unwrap_or(0) >= floor);
            let from = if base_ttl == 0 {
                "the vantage".to_string()
            } else {
                format!("hop {base_ttl}")
            };
            if persists {
                // Variable when the spread rises here and the destination
                // keeps at least half of that rise.
                let spread_rise = spread.saturating_sub(base_spread);
                let congested = spread_rise >= limits.spread_us.max(rise / 2)
                    && dest_spread >= base_spread + spread_rise / 2;
                let (label, kind) = if congested {
                    (Label::Congestion, "variable")
                } else {
                    (Label::Distance, "constant")
                };
                let mut why = format!(
                    "median +{} over {from}, p90−p10 {} ({kind})",
                    ms(rise),
                    ms(spread)
                );
                if !later.is_empty() {
                    let _ = write!(why, ", persists to {}", span(&later));
                }
                match labels[i].0 {
                    Label::Ok => labels[i] = (label, why),
                    // Loss outranks latency; keep both reasons.
                    _ => {
                        let r = &mut labels[i].1;
                        let _ = write!(r, "; {why}");
                    }
                }
            } else {
                let back = later
                    .iter()
                    .filter_map(|l| l.median_us)
                    .min()
                    .unwrap_or(base_us);
                let why = format!(
                    "median +{} over {from}, but {} only {} → the router answers slowly itself",
                    ms(rise),
                    span(&later),
                    ms(back)
                );
                match labels[i].0 {
                    Label::Ok => labels[i] = (Label::RateLimited, why),
                    _ => {
                        let r = &mut labels[i].1;
                        let _ = write!(r, "; {why}");
                    }
                }
                continue;
            }
        }
        base_spread = spread;
        base_us = med;
        base_ttl = h.ttl;
    }

    let first_bad = labels
        .iter()
        .position(|(l, _)| *l == Label::Origin)
        .or_else(|| labels.iter().position(|(l, _)| *l == Label::Congestion));
    let hops: Vec<HopVerdict> = rows
        .iter()
        .zip(labels)
        .map(|(h, (label, reason))| HopVerdict {
            ttl: h.ttl,
            label,
            reason,
        })
        .collect();
    let summary = summary(rows, &hops, first_bad, reached);
    Some(Diagnosis {
        first_bad_hop: first_bad.map(|i| rows[i].ttl),
        first_bad_asn: first_bad.and_then(|i| rows[i].asn),
        first_bad_org: first_bad.and_then(|i| rows[i].org.clone()),
        hops,
        reached,
        summary,
    })
}

fn summary(
    rows: &[HopInput],
    hops: &[HopVerdict],
    first_bad: Option<usize>,
    reached: bool,
) -> String {
    let mut s = match first_bad {
        Some(i) => {
            let h = &rows[i];
            let what = if hops[i].label == Label::Origin {
                "loss"
            } else {
                "congestion"
            };
            let at = if h.is_dest {
                "the destination".to_string()
            } else {
                format!("hop {}", h.ttl)
            };
            format!(
                "First bad hop: {at}{} ({what}): {}.",
                as_text(h.asn, h.org.as_deref()),
                hops[i].reason
            )
        }
        None => match rows.iter().rev().find(|h| h.is_dest) {
            Some(d) if reached => format!(
                "No problem found: loss {} and median {} at the destination.",
                pct(d.loss_pct()),
                d.median_us.map_or_else(|| "-".into(), ms)
            ),
            _ => "No problem found on the hops that answer.".to_string(),
        },
    };
    if !reached {
        let last = rows
            .iter()
            .rev()
            .find(|h| h.received > 0)
            .map_or(0, |h| h.ttl);
        let _ = write!(
            s,
            " The destination did not answer; the last answer came from hop {last}."
        );
    }
    let limited: Vec<u8> = hops
        .iter()
        .filter(|h| h.label == Label::RateLimited)
        .map(|h| h.ttl)
        .collect();
    match limited.as_slice() {
        [] => {}
        [one] => {
            let _ = write!(s, " Hop {one} is rate-limited (not a forwarding problem).");
        }
        many => {
            let _ = write!(
                s,
                " Hops {} are rate-limited (not a forwarding problem).",
                ttl_list(many)
            );
        }
    }
    s
}

/// "1–4 and 6" for TTLs 1, 2, 3, 4, 6 (sorted).
fn ttl_list(ttls: &[u8]) -> String {
    let mut runs: Vec<String> = Vec::new();
    let mut i = 0;
    while i < ttls.len() {
        let mut j = i;
        while j + 1 < ttls.len() && ttls[j + 1] == ttls[j] + 1 {
            j += 1;
        }
        runs.push(match j - i {
            0 => ttls[i].to_string(),
            1 => format!("{}, {}", ttls[i], ttls[j]),
            _ => format!("{}–{}", ttls[i], ttls[j]),
        });
        i = j + 1;
    }
    match runs.as_slice() {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A hop with `loss` percent of 100 probes lost and `med` ms median,
    /// spread `spread` ms.
    fn hop(ttl: u8, loss: u64, med: f64, spread: f64) -> HopInput {
        let med_us = (med * 1000.0) as u64;
        let half = (spread * 500.0) as u64;
        HopInput {
            ttl,
            sent: 100,
            received: 100 - loss,
            is_dest: false,
            median_us: (loss < 100).then_some(med_us),
            p10_us: (loss < 100).then_some(med_us.saturating_sub(half)),
            p90_us: (loss < 100).then_some(med_us + half),
            asn: None,
            org: None,
        }
    }

    fn dest(mut h: HopInput) -> HopInput {
        h.is_dest = true;
        h
    }

    fn labels(d: &Diagnosis) -> Vec<Label> {
        d.hops.iter().map(|h| h.label).collect()
    }

    fn run(rows: &[HopInput]) -> Diagnosis {
        diagnose(rows, &Limits::default()).expect("enough probes")
    }

    #[test]
    fn a_clean_path_has_no_bad_hop() {
        let d = run(&[
            hop(1, 0, 1.0, 0.2),
            hop(2, 0, 3.0, 0.5),
            dest(hop(3, 0, 4.0, 0.5)),
        ]);
        assert_eq!(labels(&d), vec![Label::Ok; 3]);
        assert_eq!(d.first_bad_hop, None);
        assert!(d.reached);
        assert_eq!(
            d.summary,
            "No problem found: loss 0 % and median 4.0 ms at the destination."
        );
    }

    #[test]
    fn loss_at_one_hop_only_is_rate_limiting() {
        let d = run(&[
            hop(1, 0, 1.0, 0.2),
            hop(2, 0, 2.0, 0.2),
            hop(3, 0, 3.0, 0.2),
            hop(4, 0, 3.5, 0.2),
            hop(5, 12, 4.0, 0.2),
            hop(6, 0, 4.2, 0.2),
            hop(7, 0, 4.5, 0.2),
            dest(hop(8, 0, 5.0, 0.2)),
        ]);
        assert_eq!(d.hops[4].label, Label::RateLimited);
        assert_eq!(
            d.hops[4].reason,
            "loss 12 %, hops 6–8 from 0 % → replies to the router itself are dropped"
        );
        assert_eq!(d.first_bad_hop, None);
        assert!(
            d.summary
                .ends_with("Hop 5 is rate-limited (not a forwarding problem).")
        );
    }

    #[test]
    fn loss_that_persists_names_its_origin() {
        let mut rows = vec![
            hop(1, 0, 1.0, 0.2),
            hop(2, 0, 2.0, 0.2),
            hop(3, 9, 3.0, 0.2),
            hop(4, 10, 3.2, 0.2),
            dest(hop(5, 8, 3.5, 0.2)),
        ];
        rows[2].asn = Some(64501);
        rows[2].org = Some("EXAMPLE-NET".into());
        let d = run(&rows);
        assert_eq!(
            labels(&d),
            vec![
                Label::Ok,
                Label::Ok,
                Label::Origin,
                Label::Downstream,
                Label::Downstream
            ]
        );
        assert_eq!(d.first_bad_hop, Some(3));
        assert_eq!(d.first_bad_asn, Some(64501));
        assert_eq!(
            d.summary,
            "First bad hop: hop 3, AS64501 EXAMPLE-NET (loss): loss 9.0 % from hop 3 persists to hops 4–5."
        );
        assert_eq!(d.hops[4].reason, "loss 8.0 % carried from hop 3");
    }

    #[test]
    fn a_rate_limited_hop_before_the_origin_is_told_apart() {
        let d = run(&[
            hop(1, 0, 1.0, 0.2),
            hop(2, 30, 2.0, 0.2),
            hop(3, 0, 3.0, 0.2),
            hop(4, 6, 3.2, 0.2),
            dest(hop(5, 5, 3.5, 0.2)),
        ]);
        assert_eq!(d.hops[1].label, Label::RateLimited);
        assert_eq!(d.hops[3].label, Label::Origin);
        assert_eq!(d.first_bad_hop, Some(4));
    }

    #[test]
    fn more_loss_further_on_is_a_second_origin() {
        let d = run(&[
            hop(1, 0, 1.0, 0.2),
            hop(2, 5, 2.0, 0.2),
            hop(3, 5, 3.0, 0.2),
            hop(4, 20, 3.2, 0.2),
            dest(hop(5, 21, 3.5, 0.2)),
        ]);
        assert_eq!(
            labels(&d),
            vec![
                Label::Ok,
                Label::Origin,
                Label::Downstream,
                Label::Origin,
                Label::Downstream
            ]
        );
        assert_eq!(d.first_bad_hop, Some(2));
    }

    #[test]
    fn loss_only_at_the_destination_is_the_destination() {
        let d = run(&[hop(1, 0, 1.0, 0.2), dest(hop(2, 10, 2.0, 0.2))]);
        assert_eq!(d.hops[1].label, Label::Origin);
        assert!(d.summary.starts_with(
            "First bad hop: the destination (loss): loss 10 % from hop 2 (the destination itself)."
        ));
    }

    #[test]
    fn a_constant_step_is_distance_and_a_variable_one_congestion() {
        let d = run(&[
            hop(1, 0, 1.0, 0.3),
            hop(2, 0, 2.0, 0.3),
            hop(3, 0, 25.0, 0.4),
            hop(4, 0, 26.0, 0.4),
            hop(5, 0, 60.0, 20.0),
            dest(hop(6, 0, 61.0, 20.0)),
        ]);
        assert_eq!(
            labels(&d),
            vec![
                Label::Ok,
                Label::Ok,
                Label::Distance,
                Label::Ok,
                Label::Congestion,
                Label::Ok
            ]
        );
        assert_eq!(
            d.hops[2].reason,
            "median +23.0 ms over hop 2, p90−p10 0.4 ms (constant), persists to hops 4–6"
        );
        assert_eq!(
            d.first_bad_hop,
            Some(5),
            "distance is not bad, congestion is"
        );
        assert!(d.summary.starts_with("First bad hop: hop 5 (congestion)"));
    }

    #[test]
    fn a_slow_reply_that_does_not_persist_is_rate_limiting() {
        let d = run(&[
            hop(1, 0, 1.0, 0.2),
            hop(2, 0, 40.0, 30.0),
            hop(3, 0, 3.0, 0.2),
            dest(hop(4, 0, 4.0, 0.2)),
        ]);
        assert_eq!(d.hops[1].label, Label::RateLimited);
        assert_eq!(
            d.hops[1].reason,
            "median +39.0 ms over hop 1, but hops 3–4 only 3.0 ms → the router answers slowly itself"
        );
        assert_eq!(d.hops[2].label, Label::Ok);
        assert_eq!(d.first_bad_hop, None);
    }

    /// Jurgen's Windows trace to 1.1.1.1 (2026-11-29): home and ISP routers
    /// drop replies to themselves, the cable access adds 14 ms with a few
    /// ms of jitter, and a Cloudflare router answers with more spread than
    /// the destination shows. Nothing is wrong.
    #[test]
    fn a_home_line_with_rate_limited_routers_has_no_bad_hop() {
        let h = |ttl, recv: u64, med: f64, spread: f64| {
            let mut x = hop(ttl, 0, med, spread);
            x.sent = 60;
            x.received = recv;
            x
        };
        let rows = [
            h(1, 35, 2.54, 1.5),
            h(2, 35, 3.89, 1.2),
            h(3, 35, 17.51, 9.0),
            h(4, 42, 19.21, 7.0),
            HopInput {
                ttl: 5,
                sent: 60,
                ..HopInput::default()
            },
            h(6, 34, 23.35, 25.0),
            h(7, 60, 22.98, 17.6),
            dest(h(8, 60, 18.85, 6.0)),
        ];
        let d = run(&rows);
        assert_eq!(
            labels(&d),
            vec![
                Label::RateLimited,
                Label::RateLimited,
                Label::RateLimited,
                Label::RateLimited,
                Label::Silent,
                Label::RateLimited,
                Label::Ok,
                Label::Ok
            ]
        );
        assert_eq!(d.first_bad_hop, None);
        assert!(
            d.hops[2].reason.contains("median +13.6 ms over hop 2"),
            "{}",
            d.hops[2].reason
        );
        assert_eq!(
            d.summary,
            "No problem found: loss 0 % and median 18.9 ms at the destination. \
             Hops 1–4 and 6 are rate-limited (not a forwarding problem)."
        );
    }

    #[test]
    fn rate_limited_hop_lists_read_as_ranges() {
        assert_eq!(ttl_list(&[1, 2, 3, 4, 6]), "1–4 and 6");
        assert_eq!(ttl_list(&[2, 3]), "2, 3");
        assert_eq!(ttl_list(&[1, 5, 9]), "1, 5 and 9");
    }

    #[test]
    fn silent_hops_are_left_out() {
        let d = run(&[
            hop(1, 0, 1.0, 0.2),
            hop(2, 100, 0.0, 0.0),
            hop(3, 4, 3.0, 0.2),
            dest(hop(4, 4, 4.0, 0.2)),
        ]);
        assert_eq!(
            labels(&d),
            vec![Label::Ok, Label::Silent, Label::Origin, Label::Downstream]
        );
    }

    #[test]
    fn an_unreached_destination_says_where_answers_stop() {
        let d = run(&[
            hop(1, 0, 1.0, 0.2),
            hop(2, 0, 2.0, 0.2),
            hop(3, 100, 0.0, 0.0),
        ]);
        assert!(!d.reached);
        assert_eq!(
            d.summary,
            "No problem found on the hops that answer. The destination did not answer; the last answer came from hop 2."
        );
    }

    #[test]
    fn too_few_probes_give_no_diagnosis() {
        let mut h = dest(hop(1, 0, 1.0, 0.2));
        h.sent = 9;
        h.received = 9;
        assert_eq!(diagnose(&[h], &Limits::default()), None);
        assert_eq!(diagnose(&[], &Limits::default()), None);
    }

    #[test]
    fn the_loss_limit_is_a_setting() {
        let rows = [hop(1, 0, 1.0, 0.2), dest(hop(2, 3, 2.0, 0.2))];
        assert_eq!(run(&rows).first_bad_hop, Some(2));
        let strict = Limits {
            loss_pct: 5.0,
            ..Limits::default()
        };
        assert_eq!(diagnose(&rows, &strict).unwrap().first_bad_hop, None);
    }
}
