//! Running the TWAMP-Light reflector (architecture doc §21.11 H5) on the
//! server or an agent, and saying when it is over its rate.

use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use clap::Args;

use rl_core::config::ReflectorConfig;
use rl_probe::reflector::ReflectorStats;
use rl_store::{Event, EventKind};
use tokio::net::UdpSocket;
use tokio::sync::watch;

/// How often the drops over the rate are looked at.
const CHECK_EVERY: Duration = Duration::from_secs(60);

/// Whether the reflector is dropping test packets over its rate: raised
/// on a minute with drops, cleared on a minute without.
#[derive(Debug, Default)]
pub(crate) struct Overload {
    last: u64,
    /// When the drops started, while they go on.
    since: Option<i64>,
}

impl Overload {
    /// Look at the drops so far (`rate_limited`) at `now_ms`.
    pub(crate) fn check(&mut self, rate_limited: u64, now_ms: i64, vantage: &str) -> Option<Event> {
        let new = rate_limited.saturating_sub(self.last);
        self.last = rate_limited;
        match (new, self.since) {
            (0, Some(since)) => {
                self.since = None;
                let mut e = Event::new(
                    now_ms,
                    EventKind::ReflectorOk,
                    vantage,
                    "reflector: a minute without test packets over its rate",
                );
                e.since = Some(since);
                Some(e)
            }
            (n, None) if n > 0 => {
                self.since = Some(now_ms);
                let mut e = Event::new(
                    now_ms,
                    EventKind::ReflectorOverloaded,
                    vantage,
                    format!(
                        "reflector: {n} test packet(s) over max_pps or per_source_pps \
                         in the last minute were not answered"
                    ),
                );
                #[allow(clippy::cast_precision_loss)]
                {
                    e.value = Some(n as f64);
                }
                Some(e)
            }
            _ => None,
        }
    }
}

/// Run the reflector on `sockets` until `stop`, and hand `event` the
/// overload events. Returns the reflector's task and its watcher's.
pub(crate) fn spawn(
    sockets: Vec<UdpSocket>,
    cfg: ReflectorConfig,
    stats: Arc<ReflectorStats>,
    stop: watch::Receiver<bool>,
    vantage: String,
    event: impl Fn(Event) + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    for s in &sockets {
        if let Ok(a) = s.local_addr() {
            eprintln!("routelith: TWAMP-Light reflector on {a}");
        }
    }
    let watcher = {
        let stats = stats.clone();
        let mut stop = stop.clone();
        tokio::spawn(async move {
            let mut o = Overload::default();
            let mut t = tokio::time::interval(CHECK_EVERY);
            t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            t.tick().await;
            loop {
                tokio::select! {
                    _ = t.tick() => {}
                    _ = stop.wait_for(|s| *s) => return,
                }
                let dropped = stats.rate_limited.load(Ordering::Relaxed);
                if let Some(e) = o.check(dropped, crate::server::now_ms(), &vantage) {
                    event(e);
                }
            }
        })
    };
    tokio::spawn(async move {
        rl_probe::reflector::run(sockets, cfg, stats, stop).await;
        watcher.abort();
    })
}

/// `routelith reflect`.
#[derive(Debug, Args)]
pub(crate) struct ReflectArgs {
    /// Address to answer on, as in `[reflector] listen` (repeat for more;
    /// a bare address takes port 862). Without it: 0.0.0.0:862, and [::]:862
    /// where the host has IPv6.
    #[arg(short, long = "listen")]
    listen: Vec<String>,
    /// Most test packets answered per second, from everyone.
    #[arg(long)]
    max_pps: Option<u32>,
    /// Most answered per second for one source address.
    #[arg(long)]
    per_source_pps: Option<u32>,
    /// Answer only sources in this prefix, e.g. 192.0.2.0/24 (repeat for
    /// more); without it everyone is answered.
    #[arg(long = "allow")]
    allow: Vec<String>,
}

pub(crate) async fn run(args: ReflectArgs) -> ExitCode {
    let signal = match crate::server::shutdown_signal() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("routelith reflect: cannot listen for shutdown signals: {e}");
            return ExitCode::from(2);
        }
    };
    let default = args.listen.is_empty();
    let listen = if default {
        vec!["0.0.0.0:862".to_string(), "[::]:862".to_string()]
    } else {
        args.listen
    };
    let mut cfg = match ReflectorConfig::from_parts(
        &listen,
        args.max_pps.map(i64::from),
        args.per_source_pps.map(i64::from),
        &args.allow,
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("routelith reflect: {e}");
            return ExitCode::from(2);
        }
    };
    if default && rl_probe::reflector::bind(&cfg).is_err() {
        // A host without IPv6: the IPv4 address alone.
        cfg.listen.retain(std::net::SocketAddr::is_ipv4);
    }
    let sockets = match rl_probe::reflector::bind(&cfg) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("routelith reflect: {e}");
            return ExitCode::from(2);
        }
    };
    let stats = Arc::new(ReflectorStats::default());
    let (stop_tx, stop) = watch::channel(false);
    let task = spawn(sockets, cfg, stats.clone(), stop, String::new(), |e| {
        eprintln!("routelith {}", e.message)
    });
    signal.await;
    let _ = stop_tx.send(true);
    let _ = task.await;
    let n = |c: &std::sync::atomic::AtomicU64| c.load(Ordering::Relaxed);
    eprintln!(
        "routelith reflect: answered {}, over the rate {}, not allowed {}, malformed {}",
        n(&stats.answered),
        n(&stats.rate_limited),
        n(&stats.denied),
        n(&stats.malformed)
    );
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drops_raise_once_and_a_quiet_minute_clears() {
        let mut o = Overload::default();
        assert!(o.check(0, 1, "here").is_none());
        let e = o.check(30, 2, "here").unwrap();
        assert_eq!(
            (e.kind, e.value),
            (EventKind::ReflectorOverloaded, Some(30.0))
        );
        assert!(o.check(45, 3, "here").is_none(), "still over");
        let e = o.check(45, 4, "here").unwrap();
        assert_eq!((e.kind, e.since), (EventKind::ReflectorOk, Some(2)));
        assert!(o.check(45, 5, "here").is_none());
    }
}
