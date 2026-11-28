use proptest::prelude::*;
use rl_core::alert::{self, AlertRule, Metric, PatternType, RuleKind, Threshold};

use super::*;

const STEP: i64 = 60_000;

fn threshold(
    name: &str,
    metric: Metric,
    cond: &str,
    for_rounds: u32,
    clear: Option<&str>,
) -> AlertRule {
    let (clear, clear_rounds) = match clear {
        Some(c) => {
            let (c, n) = alert::parse_clear(c, metric).unwrap();
            (Some(c), n.unwrap_or(for_rounds))
        }
        None => (None, for_rounds),
    };
    AlertRule {
        name: name.into(),
        kind: RuleKind::Threshold(Threshold {
            metric,
            condition: alert::parse_condition(cond, metric).unwrap(),
            for_rounds,
            clear,
            clear_rounds,
        }),
        min_vantages: 1,
        line: 1,
    }
}

fn pattern(name: &str, kind: PatternType, items: &[&str]) -> AlertRule {
    let items: Vec<String> = items.iter().map(|s| s.to_string()).collect();
    AlertRule {
        name: name.into(),
        kind: RuleKind::Pattern(alert::parse_pattern(&items, kind).unwrap()),
        min_vantages: 1,
        line: 1,
    }
}

/// A round of 20 samples at `i` steps, all answered in `ms`, `lost` lost.
fn round(i: i64, ms: u32, lost: u32) -> RoundValues {
    let rtts = vec![ms * 1000; (20 - lost) as usize];
    RoundValues::from_sorted(i * STEP, 20, &rtts)
}

fn engine(rule: AlertRule) -> Engine {
    let name = rule.name.clone();
    Engine::new(vec![rule], [(7, vec![name])])
}

/// Feed rounds; return (index, raised) of each transition.
fn run(e: &mut Engine, rounds: &[RoundValues]) -> Vec<(usize, bool)> {
    let mut out = Vec::new();
    for (i, r) in rounds.iter().enumerate() {
        for t in e.observe(7, r) {
            out.push((i, t.raised));
        }
    }
    out
}

#[test]
fn round_values_follow_smokeping() {
    let r = RoundValues::from_sorted(0, 5, &[1000, 2000, 3000, 4000]);
    assert_eq!(r.median_us, Some(2500));
    assert_eq!(r.p90_us, Some(4000));
    assert_eq!(r.metric(Metric::Loss), Some(20.0));
    assert_eq!(r.metric(Metric::Median), Some(2.5));
    // 20 % loss sinks the MOS; a clean round scores well.
    assert!(r.metric(Metric::Mos).unwrap() < 3.0);
    assert!(round(0, 5, 0).metric(Metric::Mos).unwrap() > 4.0);
    let dead = RoundValues::from_sorted(0, 5, &[]);
    assert_eq!(dead.metric(Metric::Median), None);
    assert_eq!(dead.metric(Metric::Mos), None);
    assert_eq!(dead.metric(Metric::Loss), Some(100.0));
    assert_eq!(
        RoundValues::from_sorted(0, 0, &[]).metric(Metric::Loss),
        None
    );
}

#[test]
fn a_threshold_needs_its_streak_and_clears_with_hysteresis() {
    let mut e = engine(threshold(
        "slow",
        Metric::Median,
        "> 20ms",
        3,
        Some("< 15ms for 2 rounds"),
    ));
    let ms = [10, 30, 30, 10, 30, 30, 30, 18, 12, 18, 12, 12, 30];
    let rounds: Vec<_> = ms
        .iter()
        .enumerate()
        .map(|(i, &m)| round(i as i64, m, 0))
        .collect();
    // Raised at the third 30 in a row (index 6), not 18 ms (still > 15),
    // cleared after two rounds below 15 in a row (index 11).
    assert_eq!(run(&mut e, &rounds), [(6, true), (11, false)]);
}

#[test]
fn raise_and_clear_carry_the_start_of_the_degradation() {
    let mut e = engine(threshold("slow", Metric::Median, "> 20ms", 2, None));
    let mut all = Vec::new();
    for (i, ms) in [10, 30, 40, 10, 10].into_iter().enumerate() {
        all.extend(e.observe(7, &round(i as i64, ms, 0)));
    }
    assert_eq!(all.len(), 2);
    assert_eq!((all[0].ts_ms, all[0].since_ms), (2 * STEP, STEP));
    assert_eq!(all[0].value, Some(40.0));
    assert_eq!(
        all[0].message,
        "slow raised: median 40ms > 20ms for 2 rounds"
    );
    assert_eq!((all[1].ts_ms, all[1].since_ms), (4 * STEP, STEP));
    assert_eq!(all[1].message, "slow cleared: median 10ms");
    assert!(e.active().is_empty());
}

#[test]
fn a_round_without_a_value_breaks_both_streaks() {
    let mut e = engine(threshold("slow", Metric::Median, "> 20ms", 2, None));
    let rounds = [
        round(0, 30, 0),
        round(1, 0, 20), // all lost: no median
        round(2, 30, 0),
        round(3, 30, 0), // raised
        round(4, 10, 0),
        round(5, 0, 20),
        round(6, 10, 0),
        round(7, 10, 0), // cleared
    ];
    assert_eq!(run(&mut e, &rounds), [(3, true), (7, false)]);
}

#[test]
fn loss_and_mos_thresholds() {
    let mut e = engine(threshold("lossy", Metric::Loss, ">= 10%", 1, None));
    let rounds = [round(0, 5, 1), round(1, 5, 2), round(2, 5, 0)];
    assert_eq!(run(&mut e, &rounds), [(1, true), (2, false)]);

    let mut e = engine(threshold("voice", Metric::Mos, "< 3.6", 1, None));
    let rounds = [round(0, 5, 0), round(1, 5, 12), round(2, 5, 0)];
    assert_eq!(run(&mut e, &rounds), [(1, true), (2, false)]);
}

#[test]
fn patterns_raise_while_they_match() {
    let mut e = engine(pattern("burst", PatternType::Loss, &[">0%", "*3*", ">0%"]));
    let lost = [0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 1];
    let rounds: Vec<_> = lost
        .iter()
        .enumerate()
        .map(|(i, &l)| round(i as i64, 5, l))
        .collect();
    // 1 _ _ 1 matches at index 4; one clean round later (index 5) the
    // newest round no longer has loss, so the pattern stops matching.
    assert_eq!(run(&mut e, &rounds), [(4, true), (5, false), (11, true)]);
}

#[test]
fn warm_history_counts_but_does_not_raise() {
    let mut e = engine(pattern("burst", PatternType::Loss, &[">0%", ">0%"]));
    e.warm(7, &round(0, 5, 1));
    assert!(e.active().is_empty());
    let t = e.observe(7, &round(1, 5, 1));
    assert_eq!(t.len(), 1);
    assert!(t[0].raised);
    assert_eq!(t[0].message, "burst raised: loss pattern matched (loss 5%)");
}

#[test]
fn restored_alerts_clear_normally_and_are_not_raised_twice() {
    let mut e = engine(threshold("slow", Metric::Median, "> 20ms", 1, None));
    assert!(e.restore(7, "slow", 5, Some(31.0)));
    assert!(!e.restore(7, "other", 5, None));
    assert!(!e.restore(8, "slow", 5, None));
    assert_eq!(
        e.active(),
        [ActiveAlert {
            series: 7,
            rule: "slow".into(),
            since_ms: 5,
            value: Some(31.0),
            silenced_by: None,
            suppressed_by: None,
            vantages: Vec::new(),
        }]
    );
    // Still slow: no second raise.
    assert!(e.observe(7, &round(1, 40, 0)).is_empty());
    let t = e.observe(7, &round(2, 10, 0));
    assert_eq!((t[0].raised, t[0].since_ms), (false, 5));
}

#[test]
fn rules_apply_only_to_their_series() {
    let rules = vec![
        threshold("a", Metric::Median, "> 1ms", 1, None),
        threshold("b", Metric::Loss, "> 0%", 1, None),
    ];
    let mut e = Engine::new(
        rules,
        [
            (1, vec!["a".into()]),
            (2, vec!["a".into(), "b".into(), "gone".into()]),
        ],
    );
    assert!(e.applies(1, "a") && !e.applies(1, "b") && e.applies(2, "b"));
    assert!(e.observe(3, &round(0, 5, 1)).is_empty());
    let t = e.observe(2, &round(0, 5, 1));
    assert_eq!(
        t.iter().map(|t| t.rule.as_str()).collect::<Vec<_>>(),
        ["a", "b"]
    );
    assert_eq!(e.observe(1, &round(0, 5, 1)).len(), 1);
    assert_eq!(e.active().len(), 3);
}

#[test]
fn the_event_log_says_what_is_still_raised() {
    let ev = |t: i64, kind, series: u64, rule: &str| {
        let mut e = Event::new(t, kind, "local", "");
        e.series = Some(series);
        e.rule = Some(rule.into());
        e.since = Some(t - 1);
        e
    };
    let events = [
        ev(10, EventKind::AlertRaised, 1, "a"),
        ev(11, EventKind::AlertRaised, 2, "a"),
        ev(12, EventKind::AlertCleared, 1, "a"),
        Event::new(13, EventKind::ServerStopped, "local", ""),
        ev(14, EventKind::AlertRaised, 1, "b"),
    ];
    let active = active_from_events(&events);
    let got: Vec<_> = active
        .iter()
        .map(|a| (a.series, a.rule.as_str(), a.since_ms))
        .collect();
    assert_eq!(got, [(1, "b", 13), (2, "a", 10)]);
}

proptest! {
    /// Raises and clears alternate; a raise comes only after `for` rounds
    /// in a row met the condition, a clear only after `clear` rounds in a
    /// row had a value that did not.
    #[test]
    fn threshold_hysteresis_holds(
        values in proptest::collection::vec(proptest::option::of(0u32..40), 1..200),
        for_rounds in 1u32..5,
    ) {
        let mut e = engine(threshold("t", Metric::Median, "> 20ms", for_rounds, None));
        let met = |v: Option<u32>| v.is_some_and(|ms| ms > 20);
        let n = for_rounds as usize;
        let mut active = false;
        for (i, v) in values.iter().enumerate() {
            let r = match v {
                Some(ms) => round(i as i64, *ms, 0),
                None => round(i as i64, 0, 20),
            };
            for t in e.observe(7, &r) {
                prop_assert_ne!(t.raised, active, "transitions alternate");
                prop_assert!(i + 1 >= n);
                let window = &values[i + 1 - n..=i];
                if t.raised {
                    prop_assert!(window.iter().all(|&v| met(v)));
                } else {
                    prop_assert!(window.iter().all(|&v| v.is_some() && !met(v)));
                }
                active = t.raised;
            }
        }
        prop_assert_eq!(active, !e.active().is_empty());
    }
}

/// One hourly value per hour before `now`, newest last, each a round of
/// 20 replies in the given ms.
fn hours(now: i64, ms: &[u32]) -> Vec<RoundValues> {
    let hour = now - now.rem_euclid(HOUR_MS);
    let n = ms.len() as i64;
    ms.iter()
        .enumerate()
        .map(|(i, &m)| {
            RoundValues::from_sorted(hour - (n - i as i64) * HOUR_MS, 20, &[m * 1000; 20])
        })
        .collect()
}

#[test]
fn baselines_need_a_day_of_hours_and_follow_the_window() {
    let rule = threshold(
        "above-normal",
        Metric::Median,
        "> baseline_p50_7d * 2",
        1,
        None,
    );
    let b = Baseline {
        stat: BaselineStat::P50,
        days: 7,
    };
    let mut e = engine(rule);
    assert_eq!(e.baselines_used(7), [(Metric::Median, b)]);
    assert!(e.baselines_used(8).is_empty());
    let now = 1_000 * HOUR_MS + 1_234;
    // 23 hours: not known, so 100 ms raises nothing.
    e.set_hourly(7, &hours(now, &[10; 23]), now);
    assert_eq!(e.baseline(7, Metric::Median, b), None);
    assert!(run(&mut e, &[round(now / STEP, 100, 0)]).is_empty());
    // A day: known. The hour in progress and hours older than the window
    // do not count.
    let mut h = hours(now, &[1000; 24 * 7 + 5]);
    for r in h.iter_mut().rev().take(24) {
        *r = RoundValues::from_sorted(r.ts_ms, 20, &[10_000; 20]);
    }
    h.push(RoundValues::from_sorted(now, 20, &[1; 20]));
    e.set_hourly(7, &h, now);
    // 24 hours of 10 ms and 144 of 1000 ms within the week.
    assert_eq!(e.baseline(7, Metric::Median, b), Some(1000.0));
    e.set_hourly(7, &hours(now, &[10; 24]), now);
    assert_eq!(e.baseline(7, Metric::Median, b), Some(10.0));
    let t = e.observe(7, &round(now / STEP, 25, 0));
    assert_eq!(t.len(), 1);
    assert_eq!(
        t[0].message,
        "above-normal raised: median 25ms > baseline_p50_7d * 2 (= 20ms)"
    );
    // While the baseline is unknown the alert neither clears by default…
    e.set_hourly(7, &[], now);
    assert!(run(&mut e, &[round(now / STEP + 1, 5, 0)]).is_empty());
    // …and clears once it is known again.
    e.set_hourly(7, &hours(now, &[10; 24]), now);
    assert_eq!(run(&mut e, &[round(now / STEP + 2, 5, 0)]), [(0, false)]);
}

#[test]
fn baseline_statistics() {
    let v = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0];
    assert_eq!(stat(&v, BaselineStat::Min), 1.0);
    assert_eq!(stat(&v, BaselineStat::Max), 10.0);
    assert_eq!(stat(&v, BaselineStat::P50), 5.5);
    assert_eq!(stat(&v[..9], BaselineStat::P50), 5.0);
    assert_eq!(stat(&v, BaselineStat::P90), 9.0);
    // Loss baselines: percent per hour.
    let rule = threshold("lossy", Metric::Loss, ">= baseline_max_1d + 5%", 1, None);
    let mut e = engine(rule);
    let now = 500 * HOUR_MS;
    let h: Vec<RoundValues> = (1..=18)
        .map(|i| RoundValues::from_sorted(now - i * HOUR_MS, 20, &[1000; 19]))
        .collect();
    e.set_hourly(7, &h, now);
    let b = Baseline {
        stat: BaselineStat::Max,
        days: 1,
    };
    assert_eq!(e.baseline(7, Metric::Loss, b), Some(5.0));
    assert!(run(&mut e, &[round(now / STEP, 1, 1)]).is_empty());
    assert_eq!(run(&mut e, &[round(now / STEP + 1, 1, 2)]), [(0, true)]);
}

/// Series 1, 2 and 3 measure one target from home, a and b; 9 measures
/// another target from home. "down" needs 2 vantages.
fn correlated() -> Engine {
    let mut rule = threshold("down", Metric::Loss, ">= 100%", 1, None);
    rule.min_vantages = 2;
    let mut e = Engine::new(
        vec![rule],
        [1, 2, 3, 9].map(|s| (s, vec!["down".to_string()])),
    );
    e.set_groups([
        (1, "web", "home".to_string()),
        (2, "web", "a".to_string()),
        (3, "web", "b".to_string()),
        (9, "dns", "home".to_string()),
    ]);
    e
}

fn dead(i: i64) -> RoundValues {
    round(i, 5, 20)
}

#[test]
fn a_correlated_alert_needs_enough_vantages_at_once() {
    let mut e = correlated();
    // One vantage down: nothing raised.
    assert!(e.observe(2, &dead(1)).is_empty());
    assert!(e.observe(1, &round(1, 5, 0)).is_empty());
    assert!(e.active().is_empty());
    // A second one: raised once, under the lowest series, naming both.
    let t = e.observe(3, &dead(1));
    assert_eq!(t.len(), 1);
    assert!(t[0].raised);
    assert_eq!(t[0].series, 1);
    assert_eq!(t[0].vantages, ["a", "b"]);
    assert_eq!(t[0].message, "down raised: 2 of 3 vantages match (a, b)");
    assert_eq!(t[0].since_ms, STEP);
    // A third adds nothing; the other target is not involved.
    assert!(e.observe(1, &dead(2)).is_empty());
    assert!(e.observe(9, &dead(2)).is_empty());
    let a = e.active();
    assert_eq!(a.len(), 1);
    assert_eq!(
        (a[0].series, a[0].vantages.clone()),
        (1, vec!["a".to_string(), "b".to_string()])
    );
    // Down to two: still raised. Down to one: cleared.
    assert!(e.observe(2, &round(2, 5, 0)).is_empty());
    let t = e.observe(3, &round(2, 5, 0));
    assert_eq!(t.len(), 1);
    assert!(!t[0].raised);
    assert_eq!(t[0].since_ms, STEP);
    assert_eq!(t[0].vantages, ["home"]);
    assert_eq!(
        t[0].message,
        "down cleared: 1 of 3 vantages match, fewer than 2"
    );
    assert!(e.active().is_empty());
}

#[test]
fn a_disconnected_vantage_does_not_count() {
    let mut e = correlated();
    let not_b = |s: u64| s != 3;
    assert!(e.observe_with(2, &dead(1), &not_b).is_empty());
    // b's round is stored (a replay, say), but its agent is gone.
    assert!(e.observe_with(3, &dead(1), &not_b).is_empty());
    let t = e.observe_with(1, &dead(1), &not_b);
    assert_eq!(t[0].vantages, ["home", "a"]);
    // a's agent goes away: below two.
    let t = e.observe_with(1, &dead(2), &|s| s == 1);
    assert!(!t[0].raised);
}

#[test]
fn a_restored_correlated_alert_waits_for_its_vantages() {
    let mut e = correlated();
    e.settle_until(10 * STEP);
    // Restored only under the series that reports it.
    assert!(!e.restore_with(2, "down", STEP, Some(100.0), vec!["a".into(), "b".into()]));
    assert!(e.restore_with(1, "down", STEP, Some(100.0), vec!["a".into(), "b".into()]));
    assert_eq!(e.active()[0].vantages, ["a", "b"]);
    // Home is fine, a and b have not reported yet: held while settling.
    assert!(e.observe(1, &round(2, 5, 0)).is_empty());
    // a is still down: no second raise.
    assert!(e.observe(2, &dead(2)).is_empty());
    // b reports, recovered: one left, cleared.
    let t = e.observe(3, &round(2, 5, 0));
    assert_eq!(t.len(), 1);
    assert!(!t[0].raised);
    assert_eq!(t[0].since_ms, STEP);
    // After the settling time, agents that did not come back do not count.
    let mut e = correlated();
    e.settle_until(2 * STEP);
    assert!(e.restore_with(1, "down", STEP, None, vec!["a".into(), "b".into()]));
    let home = |s: u64| s == 1;
    assert!(e.observe_with(1, &round(1, 5, 0), &home).is_empty());
    let t = e.observe_with(1, &round(3, 5, 0), &home);
    assert!(!t[0].raised, "{t:?}");
}

#[test]
fn too_few_vantages_are_reported() {
    let e = correlated();
    assert_eq!(e.unreachable_groups(), [("down".to_string(), 9, 1)]);
}

#[test]
fn a_path_change_raises_and_clears_after_its_hold() {
    let rule = |name: &str, as_path| AlertRule {
        name: name.into(),
        kind: RuleKind::PathChange(alert::PathChange {
            as_path,
            hold_ms: 3 * STEP,
        }),
        min_vantages: 1,
        line: 1,
    };
    let mut e = Engine::new(
        vec![rule("route", false), rule("asp", true)],
        [(7, vec!["route".to_string(), "asp".to_string()])],
    );
    // Rounds alone raise nothing.
    assert!(run(&mut e, &[round(0, 5, 20), round(1, 5, 0)]).is_empty());
    let t = e.path_change(7, false, 2 * STEP, 2.0, "hop 3: a -> b");
    assert_eq!(t.len(), 1);
    assert!(t[0].raised);
    assert_eq!(t[0].rule, "route");
    assert_eq!(t[0].value, Some(2.0));
    assert_eq!(t[0].message, "route raised: hop 3: a -> b");
    // Another change while raised holds it longer, without a second raise.
    assert!(e.path_change(7, false, 4 * STEP, 3.0, "x").is_empty());
    let mut cleared = Vec::new();
    for i in 5..9 {
        cleared.extend(e.observe(7, &round(i, 5, 0)).into_iter().map(|t| (i, t)));
    }
    assert_eq!(cleared.len(), 1);
    let (at, t) = &cleared[0];
    assert_eq!(*at, 7);
    assert!(!t.raised);
    assert_eq!(t.since_ms, 2 * STEP);
    assert_eq!(t.message, "route cleared: the route held for 3m");
    // Restored after a restart, it clears its hold after the raise.
    let mut e2 = Engine::new(vec![rule("asp", true)], [(7, vec!["asp".to_string()])]);
    assert!(e2.restore_with(7, "asp", 10 * STEP, Some(4.0), Vec::new()));
    assert!(e2.observe(7, &round(12, 5, 0)).is_empty());
    assert_eq!(e2.observe(7, &round(13, 5, 0)).len(), 1);
    assert!(e.active().is_empty());
}
