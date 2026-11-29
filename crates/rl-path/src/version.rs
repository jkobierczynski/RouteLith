//! Path versions (architecture doc §21.9 P8): which routers a trace goes
//! through, and when that changes.
//!
//! A sweep's fingerprint is its responder at each TTL, up to the end of the
//! path; a TTL that did not answer is a wildcard. A sweep that fits the
//! current version (every answer is one of that TTL's responders) keeps it.
//! [`CONFIRM_SWEEPS`] sweeps in a row that do not fit, and fit each other,
//! make a new version, unless every new responder was already seen at its
//! TTL in the last [`ECMP_WINDOW`] sweeps before them: then it is load
//! balancing (ECMP) and joins the current version's set at that TTL. So
//! responders alternating at one TTL and a single lost reply are never
//! route changes. A new version is still learning its ECMP sets for its
//! first [`ECMP_WINDOW`] sweeps: a sweep of the same length that does not
//! fit then joins it, so a run of the other load-balanced router right
//! after a change (or at the start) is not a second change.
//!
//! Versions are kept per trace in `data_dir/paths/<series id>.jsonl`, one
//! JSON object per line, oldest first.

use std::collections::VecDeque;
use std::fs;
use std::io::{self, BufRead, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use rl_store::{TraceHop, TraceRecord};
use serde::{Deserialize, Serialize};

/// Sweeps whose responders at one TTL count as one ECMP set.
pub const ECMP_WINDOW: usize = 20;
/// Sweeps in a row that must agree on a different path.
pub const CONFIRM_SWEEPS: usize = 3;
/// Versions kept per trace; older ones are dropped.
pub const KEEP_VERSIONS: usize = 1000;

/// One path a trace took.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathVersion {
    /// 1 for the first path seen, counting up.
    pub version: u32,
    /// First and last sweep that took it, Unix milliseconds.
    pub first_ms: i64,
    pub last_ms: i64,
    /// `hops[ttl - 1]`: who answered at that TTL, sorted (several with
    /// ECMP, none if it never answered).
    pub hops: Vec<Vec<IpAddr>>,
    /// Whether the destination (or an Unreachable) ends it.
    pub complete: bool,
}

impl PathVersion {
    /// The path on one line: each TTL's responders joined with `|`, `*`
    /// for a silent one.
    pub fn summary(&self) -> String {
        self.hops
            .iter()
            .map(|h| hop_text(h))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

fn hop_text(h: &[IpAddr]) -> String {
    if h.is_empty() {
        "*".to_string()
    } else {
        h.iter()
            .map(IpAddr::to_string)
            .collect::<Vec<_>>()
            .join("|")
    }
}

/// A TTL whose responders changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HopDiff {
    pub ttl: u8,
    pub before: Vec<IpAddr>,
    pub after: Vec<IpAddr>,
}

/// A new path version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub before: PathVersion,
    pub after: PathVersion,
    /// TTLs that answered in both and differ, and TTLs only one has.
    pub diff: Vec<HopDiff>,
}

impl Change {
    /// The diff for people: `hop 3: 192.0.2.3 -> 192.0.2.103; hop 6: - -> 198.51.100.10`.
    pub fn diff_text(&self) -> String {
        self.diff
            .iter()
            .map(|d| {
                let side = |h: &[IpAddr]| {
                    if h.is_empty() {
                        "-".to_string()
                    } else {
                        hop_text(h)
                    }
                };
                format!("hop {}: {} -> {}", d.ttl, side(&d.before), side(&d.after))
            })
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// The TTLs where `a` and `b` differ. A TTL silent in one of them is a
/// wildcard; a TTL past one's end differs.
pub fn diff(a: &PathVersion, b: &PathVersion) -> Vec<HopDiff> {
    let n = a.hops.len().max(b.hops.len());
    (0..n)
        .filter_map(|i| {
            let x = a.hops.get(i);
            let y = b.hops.get(i);
            let differs = match (x, y) {
                (Some(x), Some(y)) => !x.is_empty() && !y.is_empty() && x != y,
                (Some(h), None) | (None, Some(h)) => !h.is_empty(),
                (None, None) => false,
            };
            differs.then(|| HopDiff {
                ttl: u8::try_from(i + 1).unwrap_or(u8::MAX),
                before: x.cloned().unwrap_or_default(),
                after: y.cloned().unwrap_or_default(),
            })
        })
        .collect()
}

/// What one sweep showed.
#[derive(Debug, Clone, PartialEq)]
struct Seen {
    ts_ms: i64,
    /// Responder per TTL up to the end of the path.
    hops: Vec<Option<IpAddr>>,
    /// RTT per TTL, microseconds.
    rtts: Vec<Option<u32>>,
    /// Ended by the destination or an Unreachable.
    complete: bool,
}

impl Seen {
    fn of(r: &TraceRecord) -> Self {
        let end = r
            .hops
            .iter()
            .position(|h| matches!(h, TraceHop::Reply { .. } | TraceHop::Unreachable { .. }));
        let hops = &r.hops[..end.map_or(r.hops.len(), |e| e + 1)];
        Self {
            ts_ms: r.ts_ms,
            hops: hops.iter().map(TraceHop::responder).collect(),
            rtts: hops.iter().map(TraceHop::rtt_us).collect(),
            complete: end.is_some(),
        }
    }

    /// Up to the last TTL that answered (all of it when complete).
    fn answered_len(&self) -> usize {
        if self.complete {
            self.hops.len()
        } else {
            self.hops
                .iter()
                .rposition(Option::is_some)
                .map_or(0, |i| i + 1)
        }
    }
}

/// Whether complete `v` and `s` end at the same responder and differ in
/// length only by TTLs that never answered: a probe lost just before the
/// destination lets the destination's reply come at a later TTL, which is
/// not a different route.
fn silent_gap(v: &PathVersion, s: &Seen) -> bool {
    let (lv, ls) = (v.hops.len(), s.hops.len());
    if !(v.complete && s.complete) || lv == ls || lv == 0 || ls == 0 {
        return false;
    }
    let Some(Some(end)) = s.hops.last() else {
        return false;
    };
    if !v.hops[lv - 1].contains(end) {
        return false;
    }
    if ls > lv {
        s.hops[lv - 1..ls - 1].iter().all(Option::is_none)
    } else {
        v.hops[ls - 1..lv - 1].iter().all(Vec::is_empty)
    }
}

/// Line up `v` and `s` when [`silent_gap`] holds: the shorter one wins,
/// dropping only TTLs that never answered.
fn align(v: &mut PathVersion, s: &mut Seen) {
    if !silent_gap(v, s) {
        return;
    }
    let ls = s.hops.len();
    if ls < v.hops.len() {
        let end = v.hops.pop().unwrap_or_default();
        v.hops.truncate(ls - 1);
        v.hops.push(end);
    } else {
        let keep = v.hops.len() - 1;
        let end = (s.hops[ls - 1], s.rtts[ls - 1]);
        s.hops.truncate(keep);
        s.rtts.truncate(keep);
        s.hops.push(end.0);
        s.rtts.push(end.1);
    }
}

/// Whether `s` fits `v`: each answer is one of its TTL's responders (or
/// that TTL never answered), and a complete path keeps its length.
fn fits(v: &PathVersion, s: &Seen) -> bool {
    if v.complete && s.complete && v.hops.len() != s.hops.len() {
        return false;
    }
    s.hops[..s.answered_len()]
        .iter()
        .enumerate()
        .all(|(i, a)| match (a, v.hops.get(i)) {
            (None, _) => true,
            (Some(_), None) => !v.complete,
            (Some(a), Some(set)) => set.is_empty() || set.contains(a),
        })
}

/// Whether `s` fits the candidate `cand`, counting an answer from one of
/// `cur`'s routers at its TTL as fitting (load balancing that went on).
fn agrees(cand: &PathVersion, s: &Seen, cur: &PathVersion) -> bool {
    if cand.complete && s.complete && cand.hops.len() != s.hops.len() {
        return false;
    }
    s.hops[..s.answered_len()]
        .iter()
        .enumerate()
        .all(|(i, a)| match (a, cand.hops.get(i)) {
            (None, _) => true,
            (Some(_), None) => !cand.complete,
            (Some(a), Some(set)) => {
                set.is_empty() || set.contains(a) || cur.hops.get(i).is_some_and(|o| o.contains(a))
            }
        })
}

/// Fold `s` into `v`: silent TTLs get their responder, an incomplete path
/// grows, and a complete sweep ends it.
fn merge(v: &mut PathVersion, s: &Seen) {
    let n = s.answered_len();
    if v.hops.len() < n {
        v.hops.resize_with(n, Vec::new);
    }
    for (i, a) in s.hops[..n].iter().enumerate() {
        if let Some(a) = a {
            let set = &mut v.hops[i];
            if !set.contains(a) {
                set.push(*a);
                set.sort_unstable();
            }
        }
    }
    if s.complete {
        v.complete = true;
        v.hops.truncate(s.hops.len());
    }
    v.last_ms = v.last_ms.max(s.ts_ms);
}

/// Whether `s` ends where `v` does (or either is incomplete).
fn same_length(v: &PathVersion, s: &Seen) -> bool {
    !(v.complete && s.complete) || v.hops.len() == s.hops.len()
}

/// Add `s`'s responders to `v`'s sets at their TTLs (ECMP).
fn add_responders(v: &mut PathVersion, s: &Seen) {
    for (i, a) in s.hops.iter().enumerate() {
        if let (Some(a), Some(set)) = (a, v.hops.get_mut(i)) {
            if !set.contains(a) {
                set.push(*a);
                set.sort_unstable();
            }
        }
    }
    v.last_ms = v.last_ms.max(s.ts_ms);
}

fn version_of(number: u32, s: &Seen) -> PathVersion {
    let mut v = PathVersion {
        version: number,
        first_ms: s.ts_ms,
        last_ms: s.ts_ms,
        hops: Vec::new(),
        complete: false,
    };
    merge(&mut v, s);
    v
}

/// Loss and median RTT of one TTL over the recent sweeps.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HopHealth {
    pub ttl: u8,
    pub sent: u32,
    pub loss_ratio: f64,
    pub median_us: Option<u32>,
}

/// The path versions of one trace, fed one sweep at a time.
#[derive(Debug, Clone, Default)]
pub struct Tracker {
    /// Oldest first; the last is the current path.
    versions: Vec<PathVersion>,
    /// The newest sweeps, fitting or not.
    window: VecDeque<Seen>,
    /// Sweeps in a row that did not fit the current version.
    pending: Vec<Seen>,
    changes: u64,
    /// Sweeps the current version still learns its ECMP sets from.
    learning: usize,
    /// Start of the first sweep of the current run that did not fit.
    episode_start: i64,
}

impl Tracker {
    /// Carry on from stored versions (oldest first).
    pub fn new(mut versions: Vec<PathVersion>) -> Self {
        versions.sort_by_key(|v| v.version);
        Self {
            versions,
            ..Self::default()
        }
    }

    pub fn current(&self) -> Option<&PathVersion> {
        self.versions.last()
    }

    pub fn versions(&self) -> &[PathVersion] {
        &self.versions
    }

    /// New versions since this tracker was made.
    pub fn changes(&self) -> u64 {
        self.changes
    }

    /// Take one sweep; `Some` when it confirms a new path version.
    pub fn observe(&mut self, r: &TraceRecord) -> Option<Change> {
        let mut s = Seen::of(r);
        if let Some(cur) = self.versions.last_mut() {
            align(cur, &mut s);
        }
        if self.window.len() == ECMP_WINDOW {
            self.window.pop_front();
        }
        self.window.push_back(s.clone());
        if s.answered_len() == 0 {
            // Nothing answered: a wildcard at every TTL.
            return None;
        }
        let Some(cur) = self.versions.last_mut() else {
            self.versions.push(version_of(1, &s));
            self.learning = ECMP_WINDOW;
            return None;
        };
        if self.learning > 0 {
            self.learning -= 1;
            if !fits(cur, &s) && same_length(cur, &s) {
                add_responders(cur, &s);
                self.pending.clear();
                return None;
            }
        }
        if fits(cur, &s) {
            merge(cur, &s);
            // Sweeps finish out of order (a lost probe waits for its
            // timeout): one that started before the run of non-fitting
            // sweeps does not break it.
            if self.pending.is_empty() || s.ts_ms > self.episode_start {
                self.pending.clear();
            }
            return None;
        }
        if self.pending.is_empty() {
            self.episode_start = s.ts_ms;
        }
        self.pending.push(s);
        if self.pending.len() < CONFIRM_SWEEPS {
            return None;
        }
        // The pending sweeps must agree on one path; where they differ
        // over the current version's load-balanced routers, they agree.
        let mut cand = version_of(cur.version + 1, &self.pending[0]);
        for p in &self.pending[1..] {
            let mut p = p.clone();
            align(&mut cand, &mut p);
            if !agrees(&cand, &p, cur) {
                self.pending.remove(0);
                return None;
            }
            merge(&mut cand, &p);
        }
        // A hop that kept to the current routers keeps its whole set.
        for (i, set) in cand.hops.iter_mut().enumerate() {
            if let Some(old) = cur.hops.get(i) {
                if !set.is_empty() && set.iter().all(|a| old.contains(a)) {
                    set.clone_from(old);
                }
            }
        }
        let pending = std::mem::take(&mut self.pending);
        // Responders seen before this run of non-fitting sweeps began.
        let start = self.episode_start;
        let earlier: Vec<&Seen> = self.window.iter().filter(|s| s.ts_ms < start).collect();
        let changed = diff(cur, &cand);
        let same_shape = cur.complete == cand.complete && cur.hops.len() == cand.hops.len();
        let all_seen_before = changed.iter().all(|d| {
            let i = usize::from(d.ttl) - 1;
            d.after
                .iter()
                .filter(|a| !d.before.contains(a))
                .all(|a| earlier.iter().any(|s| s.hops.get(i) == Some(&Some(*a))))
        });
        if same_shape && all_seen_before {
            // Load balancing over responders seen before: one ECMP set.
            for p in &pending {
                add_responders(cur, p);
            }
            return None;
        }
        let before = cur.clone();
        let diff = diff(&before, &cand);
        self.versions.push(cand.clone());
        if self.versions.len() > KEEP_VERSIONS {
            let extra = self.versions.len() - KEEP_VERSIONS;
            self.versions.drain(..extra);
        }
        self.changes += 1;
        self.learning = ECMP_WINDOW;
        Some(Change {
            before,
            after: cand,
            diff,
        })
    }

    /// Loss and median RTT per TTL of the current path over the newest
    /// sweeps.
    pub fn hop_health(&self) -> Vec<HopHealth> {
        let Some(cur) = self.current() else {
            return Vec::new();
        };
        (0..cur.hops.len())
            .map(|i| {
                let probed: Vec<&Seen> = self.window.iter().filter(|s| s.hops.len() > i).collect();
                let sent = u32::try_from(probed.len()).unwrap_or(u32::MAX);
                let mut rtts: Vec<u32> = probed.iter().filter_map(|s| s.rtts[i]).collect();
                rtts.sort_unstable();
                let lost = probed.len() - rtts.len();
                HopHealth {
                    ttl: u8::try_from(i + 1).unwrap_or(u8::MAX),
                    sent,
                    loss_ratio: if sent == 0 {
                        0.0
                    } else {
                        lost as f64 / f64::from(sent)
                    },
                    median_us: rtts.get(rtts.len() / 2).copied(),
                }
            })
            .collect()
    }

    /// The lowest TTL from which loss persists to the destination over the
    /// newest sweeps; 0 when the destination loses nothing (or the path is
    /// not complete).
    pub fn first_loss_hop(&self) -> u8 {
        let Some(cur) = self.current().filter(|v| v.complete) else {
            return 0;
        };
        let health = self.hop_health();
        let lossy = |i: usize| health.get(i).is_some_and(|h| h.loss_ratio > 0.0);
        let last = cur.hops.len().saturating_sub(1);
        if !lossy(last) {
            return 0;
        }
        let mut first = last;
        while first > 0 && lossy(first - 1) {
            first -= 1;
        }
        u8::try_from(first + 1).unwrap_or(u8::MAX)
    }
}

/// Where a trace's versions are kept.
pub fn versions_file(data_dir: &Path, series: u64) -> PathBuf {
    data_dir.join("paths").join(format!("{series}.jsonl"))
}

/// The stored versions of a trace, oldest first; none if it has no file.
/// Lines that do not parse (a torn write) are skipped.
pub fn load_versions(data_dir: &Path, series: u64) -> io::Result<Vec<PathVersion>> {
    let file = match fs::File::open(versions_file(data_dir, series)) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    for line in io::BufReader::new(file).lines() {
        if let Ok(v) = serde_json::from_str::<PathVersion>(&line?) {
            out.push(v);
        }
    }
    out.sort_by_key(|v| v.version);
    Ok(out)
}

/// Replace a trace's stored versions (a new file renamed over the old).
pub fn save_versions(data_dir: &Path, series: u64, versions: &[PathVersion]) -> io::Result<()> {
    let path = versions_file(data_dir, series);
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("jsonl.tmp");
    let mut f = io::BufWriter::new(fs::File::create(&tmp)?);
    for v in versions {
        serde_json::to_writer(&mut f, v)?;
        f.write_all(b"\n")?;
    }
    f.into_inner()
        .map_err(io::IntoInnerError::into_error)?
        .sync_all()?;
    fs::rename(&tmp, &path)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn ip(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, n))
    }

    const DEST: u8 = 200;

    /// A sweep through `routers` (0 = no answer) to the destination.
    fn sweep(i: i64, routers: &[u8]) -> TraceRecord {
        let mut hops: Vec<TraceHop> = routers
            .iter()
            .map(|&r| {
                if r == 0 {
                    TraceHop::Lost
                } else {
                    TraceHop::TimeExceeded {
                        from: ip(r),
                        rtt_us: 1000,
                    }
                }
            })
            .collect();
        hops.push(TraceHop::Reply {
            from: ip(DEST),
            rtt_us: 5000,
        });
        TraceRecord {
            ts_ms: i * 2500,
            timing: None,
            hops,
        }
    }

    fn feed(t: &mut Tracker, from: i64, n: i64, routers: &[u8]) -> Vec<Change> {
        (from..from + n)
            .filter_map(|i| t.observe(&sweep(i, routers)))
            .collect()
    }

    #[test]
    fn a_new_route_is_a_version_after_three_sweeps() {
        let mut t = Tracker::new(Vec::new());
        assert!(feed(&mut t, 0, 25, &[1, 2, 3]).is_empty());
        assert_eq!(t.current().unwrap().version, 1);
        // Two sweeps on the new route are not enough.
        assert!(feed(&mut t, 25, 2, &[1, 12, 13]).is_empty());
        let c = feed(&mut t, 27, 1, &[1, 12, 13]);
        assert_eq!(c.len(), 1);
        let c = &c[0];
        assert_eq!(c.before.version, 1);
        assert_eq!(c.after.version, 2);
        assert_eq!(c.after.first_ms, 25 * 2500);
        assert_eq!(c.before.last_ms, 24 * 2500);
        assert_eq!(
            c.diff_text(),
            "hop 2: 192.0.2.2 -> 192.0.2.12; hop 3: 192.0.2.3 -> 192.0.2.13"
        );
        assert_eq!(t.changes(), 1);
        assert_eq!(
            t.current().unwrap().summary(),
            "192.0.2.1 192.0.2.12 192.0.2.13 192.0.2.200"
        );
    }

    #[test]
    fn ecmp_and_lost_replies_are_not_route_changes() {
        let mut t = Tracker::new(Vec::new());
        // While the first version learns, a run of the other router joins
        // it.
        let mut changes = feed(&mut t, 0, 5, &[1, 2, 3]);
        changes.extend(feed(&mut t, 5, 3, &[1, 22, 3]));
        feed(&mut t, 8, 20, &[1, 2, 3]);
        assert_eq!(t.current().unwrap().hops[1], vec![ip(2), ip(22)]);
        // After it, hop 3 alternates between two routers, with a lost
        // reply now and then, and a run of three on the second one.
        for (i, r3) in [33, 3, 33, 0, 3, 33, 33, 33, 3, 33].into_iter().enumerate() {
            changes.extend(t.observe(&sweep(28 + i as i64, &[1, 2, r3])));
        }
        assert!(changes.is_empty(), "{changes:?}");
        assert_eq!(t.current().unwrap().hops[2], vec![ip(3), ip(33)]);
        assert_eq!(t.current().unwrap().version, 1);
        // A whole sweep lost changes nothing either.
        let lost = TraceRecord {
            ts_ms: 100_000,
            timing: None,
            hops: vec![TraceHop::Lost; 4],
        };
        assert_eq!(t.observe(&lost), None);
    }

    #[test]
    fn a_route_change_after_a_load_balanced_hop_is_seen() {
        // Hop 2 alternates between two routers (as the lab's ECMP hop);
        // then hops 3 and 4 switch.
        let mut t = Tracker::new(Vec::new());
        for i in 0..30 {
            let r2 = if i % 2 == 0 { 2 } else { 102 };
            assert!(t.observe(&sweep(i, &[1, r2, 3, 4])).is_none());
        }
        let mut changes = Vec::new();
        for i in 30..36 {
            let r2 = if i % 2 == 0 { 2 } else { 102 };
            changes.extend(t.observe(&sweep(i, &[1, r2, 53, 54])));
        }
        assert_eq!(changes.len(), 1, "{changes:?}");
        let c = &changes[0];
        assert_eq!(
            c.diff_text(),
            "hop 3: 192.0.2.3 -> 192.0.2.53; hop 4: 192.0.2.4 -> 192.0.2.54"
        );
        assert_eq!(c.after.hops[1], vec![ip(2), ip(102)]);
        assert_eq!(c.after.first_ms, 30 * 2500);
    }

    #[test]
    fn sweeps_that_finish_late_do_not_hide_a_change() {
        let mut t = Tracker::new(Vec::new());
        feed(&mut t, 0, 25, &[1, 2, 3]);
        // The route switches at sweep 25; sweeps 23 and 24 lost a probe
        // and finish after the first new ones.
        let mut changes = Vec::new();
        for i in [25, 23, 26, 24, 27] {
            let routers: &[u8] = if i >= 25 { &[1, 12, 13] } else { &[1, 2, 3] };
            changes.extend(t.observe(&sweep(i, routers)));
        }
        assert_eq!(changes.len(), 1, "{changes:?}");
        assert_eq!(changes[0].after.first_ms, 25 * 2500);
    }

    #[test]
    fn a_longer_path_is_a_change_and_flapping_needs_agreement() {
        let mut t = Tracker::new(Vec::new());
        // A longer path counts even while the version is learning.
        feed(&mut t, 0, 5, &[1, 2]);
        // Three non-fitting sweeps that disagree with each other: no
        // version until three in a row agree.
        assert!(t.observe(&sweep(5, &[1, 7, 8])).is_none());
        assert!(t.observe(&sweep(6, &[1, 9, 8])).is_none());
        assert!(t.observe(&sweep(7, &[1, 9, 8])).is_none());
        let c = t.observe(&sweep(8, &[1, 9, 8])).unwrap();
        assert_eq!(c.after.hops.len(), 4);
        assert_eq!(c.diff.len(), 3, "{c:?}");
    }

    #[test]
    fn a_destination_one_ttl_late_is_not_a_route_change() {
        let mut t = Tracker::new(Vec::new());
        feed(&mut t, 0, 25, &[1, 2, 3]);
        // Heavy loss: the TTL-4 probe (the destination) is lost, so the
        // destination answers at TTL 5. Silent TTLs alone do not make a
        // longer path.
        let changes: Vec<Change> = (25..40)
            .filter_map(|i| {
                let routers: &[u8] = match i % 4 {
                    0 => &[1, 0, 3, 0],
                    1 => &[0, 2, 3, 0],
                    2 => &[1, 2, 0, 0],
                    _ => &[1, 0, 3],
                };
                t.observe(&sweep(i, routers))
            })
            .collect();
        assert!(changes.is_empty(), "{changes:?}");
        let cur = t.current().unwrap();
        assert_eq!(cur.version, 1);
        assert_eq!(cur.hops.len(), 4);
    }

    #[test]
    fn a_first_version_with_a_late_destination_shrinks_instead_of_changing() {
        let mut t = Tracker::new(Vec::new());
        // The first sweep lost the destination's TTL-3 probe, so the
        // version starts one TTL too long.
        assert!(t.observe(&sweep(0, &[1, 2, 0])).is_none());
        assert_eq!(t.current().unwrap().hops.len(), 4);
        assert!(feed(&mut t, 1, 30, &[1, 2]).is_empty());
        let cur = t.current().unwrap();
        assert_eq!(cur.version, 1);
        assert_eq!(cur.hops, vec![vec![ip(1)], vec![ip(2)], vec![ip(DEST)]]);
    }

    #[test]
    fn a_longer_path_with_a_silent_router_is_still_a_change_once_it_answers() {
        let mut t = Tracker::new(Vec::new());
        feed(&mut t, 0, 25, &[1, 2]);
        // A new router at TTL 3 that answers is a longer route.
        let c = feed(&mut t, 25, 3, &[1, 2, 9]);
        assert_eq!(c.len(), 1, "{c:?}");
        assert_eq!(c[0].after.hops.len(), 4);
    }

    #[test]
    fn first_loss_hop_is_where_loss_reaches_the_destination() {
        let mut t = Tracker::new(Vec::new());
        // Hop 1 rate-limits now and then (loss that does not go on);
        // from hop 3 on, one sweep in four is lost.
        for i in 0..20 {
            let mut r = sweep(i, &[1, 2, 3, 4]);
            if i % 5 == 0 {
                r.hops[0] = TraceHop::Lost;
            }
            if i % 4 == 0 {
                for h in &mut r.hops[2..] {
                    *h = TraceHop::Lost;
                }
            }
            t.observe(&r);
        }
        assert_eq!(t.first_loss_hop(), 3);
        let h = t.hop_health();
        assert_eq!(h[1].loss_ratio, 0.0);
        assert_eq!(h[4].loss_ratio, 0.25);
        assert_eq!(h[4].median_us, Some(5000));
        feed(&mut t, 20, 20, &[1, 2, 3, 4]);
        assert_eq!(t.first_loss_hop(), 0);
    }

    #[test]
    fn versions_are_stored_and_carried_on() {
        let dir = tempfile::tempdir().unwrap();
        let mut t = Tracker::new(Vec::new());
        feed(&mut t, 0, 25, &[1, 2]);
        feed(&mut t, 25, 3, &[1, 3]);
        assert_eq!(t.versions().len(), 2);
        save_versions(dir.path(), 7, t.versions()).unwrap();
        // A torn last line is skipped.
        let f = versions_file(dir.path(), 7);
        let mut text = fs::read_to_string(&f).unwrap();
        text.push_str("{\"version\":3,\"fir");
        fs::write(&f, text).unwrap();
        let back = load_versions(dir.path(), 7).unwrap();
        assert_eq!(back, t.versions());
        assert_eq!(load_versions(dir.path(), 8).unwrap(), Vec::new());
        // After a restart the next change is version 3.
        let mut t = Tracker::new(back);
        let c = feed(&mut t, 28, 3, &[1, 2]);
        assert_eq!(c[0].after.version, 3);
    }
}
