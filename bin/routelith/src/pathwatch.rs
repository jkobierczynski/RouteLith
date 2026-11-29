//! Path versions in the server (architecture doc §21.9 P8): each trace's
//! sweeps go through a [`Tracker`]; a new version is a `route_changed`
//! event, and with `asn_db` a new AS path is an `as_path_changed` one. The
//! versions are saved to `data_dir/paths/` when they change and once a
//! minute, and the current path goes to the web side's [`PathBoard`],
//! with the hop diagnosis of the last ten minutes (§21.11 H3), redone every
//! [`DIAGNOSE_EVERY_MS`].

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rl_path::diagnose::{Diagnosis, HopInput, Limits, diagnose};
use rl_path::enrich::{AsnDb, Enricher, as_path, as_path_text};
use rl_path::version::{Tracker, load_versions, save_versions};
use rl_store::{Event, EventKind, TraceRecord};
use rl_web::{PathBoard, PathStatus};

/// How often changed versions (their last-seen time) are written.
const SAVE_EVERY: Duration = Duration::from_secs(60);
/// The window of the diagnosis, as the path API's default.
const DIAGNOSE_WINDOW_MS: i64 = 10 * 60_000;
/// How often the diagnosis is redone (by sweep time).
const DIAGNOSE_EVERY_MS: i64 = 15_000;

/// A trace whose path is watched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Watch {
    /// The raw sweeps' series.
    pub raw_series: u64,
    pub vantage: String,
    pub target: String,
    pub family: String,
}

struct Watched {
    watch: Watch,
    tracker: Tracker,
    /// Versions changed since they were saved.
    dirty: bool,
    /// The sweeps of the last [`DIAGNOSE_WINDOW_MS`], oldest first.
    recent: VecDeque<TraceRecord>,
    diagnosis: Option<Diagnosis>,
    next_diagnosis_ms: i64,
}

pub(crate) struct PathWatch {
    data_dir: PathBuf,
    traces: HashMap<u64, Watched>,
    enricher: Option<Arc<Enricher>>,
    board: Arc<PathBoard>,
    next_save: Instant,
    last_error: Option<String>,
}

impl PathWatch {
    /// Load each trace's stored versions; a file that cannot be read is
    /// reported and the trace starts afresh.
    pub(crate) fn new(
        data_dir: PathBuf,
        watches: Vec<Watch>,
        enricher: Option<Arc<Enricher>>,
        board: Arc<PathBoard>,
    ) -> Self {
        let mut traces = HashMap::new();
        for w in watches {
            let versions = load_versions(&data_dir, w.raw_series).unwrap_or_else(|e| {
                eprintln!(
                    "routelith server: warning: path versions of {} ({}): {e}; starting afresh",
                    w.target, w.family
                );
                Vec::new()
            });
            traces.insert(
                w.raw_series,
                Watched {
                    watch: w,
                    tracker: Tracker::new(versions),
                    dirty: false,
                    recent: VecDeque::new(),
                    diagnosis: None,
                    next_diagnosis_ms: i64::MIN,
                },
            );
        }
        Self {
            data_dir,
            traces,
            enricher,
            board,
            next_save: Instant::now() + SAVE_EVERY,
            last_error: None,
        }
    }

    /// The AS path of some hops, if `asn_db` is loaded.
    fn as_path_of(&self, hops: &[Vec<std::net::IpAddr>]) -> Option<Vec<u32>> {
        let db = self.enricher.as_ref()?.asn.as_ref()?.get()?;
        Some(as_path(&db, hops))
    }

    /// Take one sweep of `raw_series`; the events it causes.
    pub(crate) fn sweep(&mut self, raw_series: u64, rec: &TraceRecord) -> Vec<Event> {
        let Some(w) = self.traces.get_mut(&raw_series) else {
            return Vec::new();
        };
        let change = w.tracker.observe(rec);
        w.dirty = true;
        w.recent.push_back(rec.clone());
        while w
            .recent
            .front()
            .is_some_and(|r| r.ts_ms < rec.ts_ms - DIAGNOSE_WINDOW_MS)
        {
            w.recent.pop_front();
        }
        // Until there is a first diagnosis, try on every sweep.
        if rec.ts_ms >= w.next_diagnosis_ms || w.diagnosis.is_none() {
            w.next_diagnosis_ms = rec.ts_ms + DIAGNOSE_EVERY_MS;
            let db = self
                .enricher
                .as_ref()
                .and_then(|e| e.asn.as_ref())
                .and_then(rl_path::enrich::AsnSource::get);
            w.diagnosis = diagnosis_of(w.recent.make_contiguous(), db.as_deref());
        }
        let status = PathStatus {
            current: w.tracker.current().cloned(),
            changes: w.tracker.changes(),
            first_loss_hop: w.tracker.first_loss_hop(),
            hops: w.tracker.hop_health(),
            as_path: Vec::new(),
            diagnosis: w.diagnosis.clone(),
        };
        let watch = w.watch.clone();
        let mut events = Vec::new();
        let as_now = status
            .current
            .as_ref()
            .and_then(|c| self.as_path_of(&c.hops));
        if let Some(c) = change {
            self.save(raw_series);
            let subject = format!("{} ({})", watch.target, watch.family);
            let mut e = Event::new(
                c.after.first_ms,
                EventKind::RouteChanged,
                &watch.vantage,
                format!(
                    "{subject}: route changed to path version {}: {}",
                    c.after.version,
                    c.diff_text()
                ),
            );
            e.target = Some(watch.target.clone());
            e.family = Some(watch.family.clone());
            e.series = Some(raw_series);
            e.value = Some(f64::from(c.after.version));
            e.from = Some(c.before.summary());
            e.to = Some(c.after.summary());
            events.push(e);
            if let (Some(before), Some(after)) = (self.as_path_of(&c.before.hops), &as_now) {
                if !before.is_empty() && !after.is_empty() && &before != after {
                    let (from, to) = (as_path_text(&before), as_path_text(after));
                    let mut e = Event::new(
                        c.after.first_ms,
                        EventKind::AsPathChanged,
                        &watch.vantage,
                        format!("{subject}: AS path changed from {from} to {to}"),
                    );
                    e.target = Some(watch.target);
                    e.family = Some(watch.family);
                    e.series = Some(raw_series);
                    e.value = Some(f64::from(c.after.version));
                    e.from = Some(from);
                    e.to = Some(to);
                    events.push(e);
                }
            }
        }
        self.board.set(
            raw_series,
            PathStatus {
                as_path: as_now.unwrap_or_default(),
                ..status
            },
        );
        events
    }

    fn save(&mut self, raw_series: u64) {
        let Some(w) = self.traces.get_mut(&raw_series) else {
            return;
        };
        match save_versions(&self.data_dir, raw_series, w.tracker.versions()) {
            Ok(()) => {
                w.dirty = false;
                self.last_error = None;
            }
            Err(e) => {
                let msg = format!("cannot save the path versions of {}: {e}", w.watch.target);
                if self.last_error.as_deref() != Some(msg.as_str()) {
                    eprintln!("routelith server: {msg}");
                    self.last_error = Some(msg);
                }
            }
        }
    }

    /// Save what changed, once a minute.
    pub(crate) fn maintain(&mut self) {
        if Instant::now() < self.next_save {
            return;
        }
        self.next_save = Instant::now() + SAVE_EVERY;
        self.save_dirty();
    }

    /// Save everything that changed (at shutdown).
    pub(crate) fn save_dirty(&mut self) {
        let dirty: Vec<u64> = self
            .traces
            .iter()
            .filter(|(_, w)| w.dirty)
            .map(|(&id, _)| id)
            .collect();
        for id in dirty {
            self.save(id);
        }
    }
}

/// The diagnosis of some sweeps, each hop's AS from `db`.
fn diagnosis_of(records: &[TraceRecord], db: Option<&AsnDb>) -> Option<Diagnosis> {
    let rows = rl_path::report::from_sweeps(records, &[]);
    let inputs: Vec<HopInput> = rows
        .iter()
        .map(|r| {
            let mut h = HopInput::from(r);
            let main = r.responders.first().filter(|x| x.class.is_public());
            if let (Some(db), Some(main)) = (db, main) {
                if let Some(info) = db.lookup(main.addr) {
                    h.asn = Some(info.asn);
                    h.org = Some(std::sync::Arc::clone(&info.org));
                }
            }
            h
        })
        .collect();
    diagnose(&inputs, &Limits::default())
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use rl_path::enrich::{AsnSource, Rdns};
    use rl_store::TraceHop;

    use super::*;

    fn rec(i: i64, routers: &[IpAddr]) -> TraceRecord {
        let mut hops: Vec<TraceHop> = routers
            .iter()
            .map(|&from| TraceHop::TimeExceeded { from, rtt_us: 900 })
            .collect();
        hops.push(TraceHop::Reply {
            from: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            rtt_us: 5000,
        });
        TraceRecord {
            ts_ms: 1_800_000_000_000 + i * 2500,
            timing: None,
            hops,
        }
    }

    #[test]
    fn a_new_route_gives_both_events_and_is_saved() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("asn.tsv");
        std::fs::write(
            &file,
            "1.0.0.0\t1.255.255.255\t13335\tUS\tCLOUDFLARENET\n\
             8.0.0.0\t8.255.255.255\t15169\tUS\tGOOGLE\n\
             9.0.0.0\t9.255.255.255\t19281\tUS\tQUAD9\n",
        )
        .unwrap();
        let asn = AsnSource::new(file);
        asn.refresh().unwrap();
        let enricher = Arc::new(Enricher {
            rdns: Rdns::new(Arc::new(|_| None)),
            asn: Some(asn),
        });
        let board = Arc::new(PathBoard::default());
        let w = Watch {
            raw_series: 5,
            vantage: "home".into(),
            target: "web".into(),
            family: "v4".into(),
        };
        let mut pw = PathWatch::new(
            dir.path().to_path_buf(),
            vec![w.clone()],
            Some(enricher.clone()),
            board.clone(),
        );
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let old = [ip("192.168.1.1"), ip("8.8.8.8")];
        let new = [ip("192.168.1.1"), ip("9.9.9.9")];
        let mut events = Vec::new();
        // Past the first version's 20 learning sweeps.
        for i in 0..25 {
            events.extend(pw.sweep(5, &rec(i, &old)));
        }
        assert!(events.is_empty());
        assert_eq!(board.get(5).unwrap().as_path, vec![15169, 13335]);
        for i in 25..28 {
            events.extend(pw.sweep(5, &rec(i, &new)));
        }
        let kinds: Vec<EventKind> = events.iter().map(|e| e.kind).collect();
        assert_eq!(
            kinds,
            vec![EventKind::RouteChanged, EventKind::AsPathChanged]
        );
        let r = &events[0];
        assert_eq!(r.target.as_deref(), Some("web"));
        assert_eq!(r.value, Some(2.0));
        assert_eq!(r.from.as_deref(), Some("192.168.1.1 8.8.8.8 1.1.1.1"));
        assert_eq!(r.to.as_deref(), Some("192.168.1.1 9.9.9.9 1.1.1.1"));
        assert!(
            r.message.contains("hop 2: 8.8.8.8 -> 9.9.9.9"),
            "{}",
            r.message
        );
        assert_eq!(events[1].from.as_deref(), Some("AS15169 AS13335"));
        assert_eq!(events[1].to.as_deref(), Some("AS19281 AS13335"));
        let st = board.get(5).unwrap();
        assert_eq!(st.changes, 1);
        assert_eq!(st.current.unwrap().version, 2);
        // Saved at the change: a restart carries on from version 2.
        let back = load_versions(dir.path(), 5).unwrap();
        assert_eq!(back.len(), 2);
        let mut pw = PathWatch::new(dir.path().to_path_buf(), vec![w], None, board);
        for i in 28..31 {
            // Without asn_db there is no AS path event.
            let ev = pw.sweep(5, &rec(i, &old));
            assert!(ev.iter().all(|e| e.kind == EventKind::RouteChanged));
        }
        pw.save_dirty();
        assert_eq!(load_versions(dir.path(), 5).unwrap().len(), 3);
    }

    #[test]
    fn the_board_gets_the_diagnosis_of_the_last_ten_minutes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("asn.tsv");
        std::fs::write(&file, "1.0.0.0\t1.255.255.255\t13335\tUS\tCLOUDFLARENET\n").unwrap();
        let asn = AsnSource::new(file);
        asn.refresh().unwrap();
        let enricher = Arc::new(Enricher {
            rdns: Rdns::new(Arc::new(|_| None)),
            asn: Some(asn),
        });
        let board = Arc::new(PathBoard::default());
        let w = Watch {
            raw_series: 7,
            vantage: "home".into(),
            target: "one".into(),
            family: "v4".into(),
        };
        let mut pw = PathWatch::new(
            dir.path().to_path_buf(),
            vec![w],
            Some(enricher),
            board.clone(),
        );
        let gw = [IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))];
        // Every fifth destination reply is lost: 20 % from hop 2 on.
        for i in 0..40 {
            let mut r = rec(i, &gw);
            if i % 5 == 0 {
                r.hops[1] = TraceHop::Lost;
            }
            pw.sweep(7, &r);
        }
        let d = board.get(7).unwrap().diagnosis.expect("a diagnosis");
        assert_eq!(d.first_bad_hop, Some(2));
        assert_eq!(d.first_bad_asn, Some(13335));
        // Ten minutes of clean sweeps later the loss has left the window.
        for i in 40..(40 + 240 + 8) {
            pw.sweep(7, &rec(i, &gw));
        }
        let d = board.get(7).unwrap().diagnosis.unwrap();
        assert_eq!(d.first_bad_hop, None, "{}", d.summary);
    }
}
