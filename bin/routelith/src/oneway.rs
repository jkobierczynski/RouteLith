//! One-way delays and the DSCP check of UDP reflector targets
//! (architecture doc §21.11 H6).
//!
//! A reflector target's round carries the forward and return delay of
//! each answered sample. They are stored as two child series,
//! `<target>#fwd` and `<target>#rev`, flagged unsynced unless both clocks
//! said they were synchronised. A Routelith reflector also says which DSCP
//! the test packets arrived with; when it is not the one sent, a
//! `dscp_remarked` event is raised, and `dscp_restored` when it is again.

use rl_core::UdpRound;
use rl_core::config::dscp_name;
use rl_store::{ErrorCounts, Event, EventKind, FLAG_UNSYNCED, StoredRound};

/// The suffixes of the two child series.
pub(crate) const FWD: &str = "#fwd";
pub(crate) const REV: &str = "#rev";

/// One reflector target's child series and DSCP state.
#[derive(Debug, Clone)]
pub(crate) struct OneWay {
    pub fwd: u64,
    pub rev: u64,
    pub vantage: String,
    pub target: String,
    pub family: String,
    /// The DSCP seen while it differs from the one sent, and since when.
    remarked: Option<(u8, i64)>,
}

impl OneWay {
    pub(crate) fn new(fwd: u64, rev: u64, vantage: &str, target: &str, family: &str) -> Self {
        OneWay {
            fwd,
            rev,
            vantage: vantage.to_string(),
            target: target.to_string(),
            family: family.to_string(),
            remarked: None,
        }
    }

    /// The child rounds of a round started at `ts_ms`: forward, then
    /// return. `None` when no sample was answered, which leaves a gap.
    pub(crate) fn rounds(ts_ms: i64, u: &UdpRound) -> Option<(StoredRound, StoredRound)> {
        let flags = if u.synced { 0 } else { FLAG_UNSYNCED };
        let round = |v: &[i64]| {
            // Clocks out of step can make a delay negative: it counts as 0.
            let mut rtts_us: Vec<u32> = v
                .iter()
                .map(|&d| u32::try_from(d.max(0)).unwrap_or(u32::MAX))
                .collect();
            rtts_us.sort_unstable();
            let sent = u16::try_from(rtts_us.len()).ok()?;
            (sent > 0).then_some(StoredRound {
                ts_ms,
                sent,
                rtts_us,
                errors: ErrorCounts::default(),
                resolved: None,
                timing: None,
                flags,
            })
        };
        Some((round(&u.fwd_us)?, round(&u.rev_us)?))
    }

    /// The DSCP check of a round of `series` started at `ts_ms`: an event
    /// when the DSCP seen starts or stops differing from the one sent.
    pub(crate) fn dscp(&mut self, series: u64, ts_ms: i64, u: &UdpRound) -> Option<Event> {
        let seen = u.dscp_seen?;
        let subject = format!("{} ({})", self.target, self.family);
        let mut e = if seen == u.dscp_sent {
            let (_, since) = self.remarked.take()?;
            let mut e = Event::new(
                ts_ms,
                EventKind::DscpRestored,
                &self.vantage,
                format!(
                    "{subject}: DSCP {} arrives unchanged again",
                    dscp_name(seen)
                ),
            );
            e.since = Some(since);
            e
        } else {
            if self.remarked.is_some_and(|(s, _)| s == seen) {
                return None;
            }
            self.remarked = Some((seen, ts_ms));
            let mut e = Event::new(
                ts_ms,
                EventKind::DscpRemarked,
                &self.vantage,
                format!(
                    "{subject}: DSCP {} sent, arrived as {}",
                    dscp_name(u.dscp_sent),
                    dscp_name(seen)
                ),
            );
            e.from = Some(dscp_name(u.dscp_sent));
            e.to = Some(dscp_name(seen));
            e
        };
        e.target = Some(self.target.clone());
        e.family = Some(self.family.clone());
        e.series = Some(series);
        Some(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn udp(fwd: &[i64], seen: Option<u8>, synced: bool) -> UdpRound {
        UdpRound {
            fwd_us: fwd.to_vec(),
            rev_us: fwd.iter().map(|v| v + 100).collect(),
            synced,
            dscp_sent: 46,
            dscp_seen: seen,
        }
    }

    #[test]
    fn child_rounds_are_sorted_and_flagged() {
        let (f, r) = OneWay::rounds(1000, &udp(&[300, -20, 100], None, false)).unwrap();
        assert_eq!(f.rtts_us, [0, 100, 300]);
        assert_eq!(r.rtts_us, [80, 200, 400]);
        assert_eq!((f.sent, f.flags), (3, FLAG_UNSYNCED));
        assert!(f.rtts_us.is_sorted());
        let (f, _) = OneWay::rounds(1000, &udp(&[5], None, true)).unwrap();
        assert_eq!(f.flags, 0);
        assert!(OneWay::rounds(1000, &udp(&[], None, true)).is_none());
    }

    #[test]
    fn a_rewritten_dscp_raises_once_and_clears() {
        let mut o = OneWay::new(2, 3, "here", "web", "v4");
        assert!(o.dscp(1, 10, &udp(&[1], Some(46), true)).is_none());
        assert!(o.dscp(1, 20, &udp(&[1], None, true)).is_none());
        let e = o.dscp(1, 30, &udp(&[1], Some(0), true)).unwrap();
        assert_eq!(e.kind, EventKind::DscpRemarked);
        assert_eq!(e.message, "web (v4): DSCP ef (46) sent, arrived as be (0)");
        assert_eq!(
            (e.from.as_deref(), e.to.as_deref()),
            (Some("ef (46)"), Some("be (0)"))
        );
        assert!(o.dscp(1, 40, &udp(&[1], Some(0), true)).is_none());
        // Rewritten to something else: said again.
        let e = o.dscp(1, 50, &udp(&[1], Some(10), true)).unwrap();
        assert_eq!(e.to.as_deref(), Some("af11 (10)"));
        let e = o.dscp(1, 60, &udp(&[1], Some(46), true)).unwrap();
        assert_eq!((e.kind, e.since), (EventKind::DscpRestored, Some(50)));
        assert!(o.dscp(1, 70, &udp(&[1], Some(46), true)).is_none());
    }
}
