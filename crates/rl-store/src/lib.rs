//! smokestore: WAL, day segments, codecs and rollups.
//!
//! Every round is kept at full resolution in one segment file per series
//! and UTC day, with a WAL for crash safety and the series index in
//! `meta.redb` (architecture doc §6, decision D6). When a day is sealed its
//! rounds are consolidated into hourly and daily rollup points that keep
//! the distribution (§6.4), and retention deletes whole files per tier.
//!
//! ```no_run
//! # use rl_store::*;
//! # fn demo(dir: &std::path::Path, round: StoredRound, now_ms: i64) -> Result<(), StoreError> {
//! let (mut w, _recovery) = Writer::open(dir, WriterOptions::default(), now_ms)?;
//! let [id] = w.register(&[SeriesKey::new("local", "gateway", "v4")])?[..] else { unreachable!() };
//! match w.append(id, round)? {
//!     Appended::Stored => {}
//!     // Not newer than the series' last round (a duplicate or a late one).
//!     Appended::Late => eprintln!("round dropped as late"),
//! }
//! w.sync()?; // about once a second
//! w.close()?;
//!
//! let r = Reader::open(dir)?;
//! let rounds = r.read(id, 0, now_ms)?;
//! # Ok(()) }
//! ```
#![forbid(unsafe_code)]

mod codec;
pub mod events;
pub mod health;
mod index;
pub mod layout;
mod reader;
mod rollup;
mod round;
mod segment;
pub mod trace;
mod varint;
mod wal;
mod writer;

use std::path::PathBuf;

pub use events::{EVENT_DAYS, Event, EventKind, EventLog, read_events};
pub use health::{HealthLog, HealthSample, NicDelta, read_health};
pub use index::SeriesKey;
pub use reader::{GraphRounds, Reader, Resolution, VerifyReport};
pub use rollup::{GRAPH_SAMPLES, QUANTILES, RollupPoint, Tier, quantiles};
pub use round::{ErrorCounts, FLAG_CLOCK_STEP, FLAG_UNSYNCED, StoredRound};
pub use trace::{
    RTT_UNIT_US, TraceAppended, TraceHop, TraceLog, TraceRecord, TraceStats, pin_trace, read_trace,
    trace_dir,
};
pub use writer::{
    Appended, ImportReport, ImportedHistory, Recovery, Writer, WriterOptions, WriterStats,
};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("series index: {0}")]
    Index(String),
    #[error("{}: {reason}", path.display())]
    Corrupt { path: PathBuf, reason: String },
    #[error("invalid round: {0}")]
    InvalidRound(&'static str),
    #[error("series key {0:?} contains the control character U+001F")]
    InvalidKey(String),
    #[error("invalid writer options: {0}")]
    InvalidOptions(&'static str),
    #[error("{} is already open by another writer", .0.display())]
    Locked(PathBuf),
    /// An earlier write failed; reopen the directory to recover.
    #[error("store stopped after an earlier error ({0}); restart to recover")]
    Stopped(String),
    /// Rollup or retention changed `.0` while it was being read, so the
    /// read may be incomplete. Reading again sees the new state, which may
    /// hold less history than before.
    #[error("{} changed during the read", .0.display())]
    Expired(PathBuf),
    /// [`Writer::import`] into a series that already holds data.
    #[error("series {0} already holds data; history is imported only into an empty series")]
    NotEmpty(u64),
}
