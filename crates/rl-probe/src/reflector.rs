//! The TWAMP-Light reflector (architecture doc §21.11 H5): answers test
//! packets on `[reflector] listen` so other Routelith instances, and
//! routers that speak TWAMP-Light, can measure against this host.
//!
//! It is careful not to become an amplifier or a flood source: it answers
//! only test packets long enough to hold the 41-byte reply, never with more
//! bytes than it received, only sources in `allow` (when set), and at most
//! `max_pps` in all and `per_source_pps` per source address. On Linux it
//! reads each test packet's TOS and TTL and writes the DSCP into the reply
//! (§21.11 H6); elsewhere the reply says it does not know.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use rl_core::config::ReflectorConfig;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::twamp::{self, NtpTime};

/// What the reflector did with what it got, for `/metrics`.
#[derive(Debug, Default)]
pub struct ReflectorStats {
    pub answered: AtomicU64,
    /// Over `max_pps` or `per_source_pps`.
    pub rate_limited: AtomicU64,
    /// From a source outside `allow`.
    pub denied: AtomicU64,
    /// Too short to answer, or not a test packet.
    pub malformed: AtomicU64,
}

/// A token bucket refilled at `rate` per second, holding at most `rate`.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn new(rate: u32, now: Instant) -> Bucket {
        Bucket {
            tokens: f64::from(rate),
            last: now,
        }
    }

    fn take(&mut self, rate: u32, now: Instant) -> bool {
        let rate = f64::from(rate);
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * rate).min(rate);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// The rate limits of one reflector, shared by its sockets.
#[derive(Debug)]
struct Limits {
    max_pps: u32,
    per_source_pps: u32,
    all: Bucket,
    sources: HashMap<IpAddr, Bucket>,
    pruned: Instant,
}

impl Limits {
    fn new(cfg: &ReflectorConfig, now: Instant) -> Limits {
        Limits {
            max_pps: cfg.max_pps,
            per_source_pps: cfg.per_source_pps,
            all: Bucket::new(cfg.max_pps, now),
            sources: HashMap::new(),
            pruned: now,
        }
    }

    fn allow(&mut self, src: IpAddr, now: Instant) -> bool {
        // Forget sources idle long enough to have a full bucket again.
        if now.saturating_duration_since(self.pruned).as_secs() >= 10 {
            self.sources
                .retain(|_, b| now.saturating_duration_since(b.last).as_secs() < 2);
            self.pruned = now;
        }
        let per = self.per_source_pps;
        let source = self
            .sources
            .entry(src)
            .or_insert_with(|| Bucket::new(per, now));
        // Check the source first, so one flooding source does not use up
        // everyone's share.
        source.take(per, now) && self.all.take(self.max_pps, now)
    }
}

/// Bind every `listen` address. Errors name the address.
pub fn bind(cfg: &ReflectorConfig) -> io::Result<Vec<UdpSocket>> {
    cfg.listen
        .iter()
        .map(|&a| {
            open(a).map_err(|e| {
                io::Error::new(e.kind(), format!("reflector cannot listen on {a}: {e}"))
            })
        })
        .collect()
}

fn open(addr: SocketAddr) -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let s = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        // So "0.0.0.0:862" and "[::]:862" can both be listed.
        s.set_only_v6(true)?;
    }
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    #[cfg(target_os = "linux")]
    {
        // Without the TOS the reply only lacks the DSCP check.
        let _ = rl_sys::linux::enable_recv_tos(&s, addr.is_ipv6());
    }
    UdpSocket::from_std(s.into())
}

/// Answer test packets on `sockets` (from [`bind`]) until `stop` turns
/// true or is dropped.
pub async fn run(
    sockets: Vec<UdpSocket>,
    cfg: ReflectorConfig,
    stats: Arc<ReflectorStats>,
    mut stop: watch::Receiver<bool>,
) {
    let limits = Arc::new(std::sync::Mutex::new(Limits::new(&cfg, Instant::now())));
    let cfg = Arc::new(cfg);
    let seq = Arc::new(AtomicU64::new(0));
    let mut tasks = JoinSet::new();
    for sock in sockets {
        let (cfg, stats, limits, seq) = (cfg.clone(), stats.clone(), limits.clone(), seq.clone());
        tasks.spawn(async move { serve(sock, &cfg, &stats, &limits, &seq).await });
    }
    loop {
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break;
                }
            }
            done = tasks.join_next() => {
                if done.is_none() {
                    return;
                }
            }
        }
    }
    tasks.abort_all();
}

/// One received datagram.
struct Got {
    len: usize,
    from: SocketAddr,
    tos: Option<u8>,
    ttl: Option<u8>,
}

async fn recv(sock: &UdpSocket, buf: &mut [u8]) -> io::Result<Got> {
    #[cfg(target_os = "linux")]
    {
        let r = sock
            .async_io(tokio::io::Interest::READABLE, || {
                rl_sys::linux::recv_tos(sock, buf)
            })
            .await?;
        Ok(Got {
            len: r.len,
            from: r.from,
            tos: r.tos,
            ttl: r.ttl,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let (len, from) = sock.recv_from(buf).await?;
        Ok(Got {
            len,
            from,
            tos: None,
            ttl: None,
        })
    }
}

async fn serve(
    sock: UdpSocket,
    cfg: &ReflectorConfig,
    stats: &ReflectorStats,
    limits: &std::sync::Mutex<Limits>,
    seq: &AtomicU64,
) {
    let mut buf = vec![0u8; 65_536];
    loop {
        let got = match recv(&sock, &mut buf).await {
            Ok(g) => g,
            // An ICMP error about an earlier reply, or a transient
            // failure: keep serving.
            Err(_) => continue,
        };
        let t2 = NtpTime::now();
        let src = rl_core::addr::canonical(got.from.ip());
        if !cfg.allows(src) {
            stats.denied.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let test = &buf[..got.len];
        if twamp::parse_sender(test).is_none() || test.len() < twamp::REFLECTED_HEADER {
            stats.malformed.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let ok = limits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .allow(src, std::time::Instant::now());
        if !ok {
            stats.rate_limited.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let n = u32::try_from(seq.fetch_add(1, Ordering::Relaxed) & 0xffff_ffff).unwrap_or(0);
        let synced = crate::udp::clock_synced();
        let Some(reply) =
            twamp::reflected_packet(test, n, t2, NtpTime::now(), synced, got.ttl, got.tos)
        else {
            stats.malformed.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        if sock.send_to(&reply, got.from).await.is_ok() {
            stats.answered.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn cfg(allow: &[&str]) -> ReflectorConfig {
        let allow: Vec<String> = allow.iter().map(|s| (*s).to_string()).collect();
        ReflectorConfig::from_parts(&["127.0.0.1:0".into()], Some(1000), Some(5), &allow).unwrap()
    }

    #[test]
    fn one_source_is_held_to_its_share() {
        let t = Instant::now();
        let mut l = Limits::new(&cfg(&[]), t);
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();
        let ok = (0..20).filter(|_| l.allow(a, t)).count();
        assert_eq!(ok, 5, "a burst of the per-source rate");
        assert!(l.allow(b, t), "another source still gets in");
        assert!(
            l.allow(a, t + Duration::from_millis(250)),
            "refilled after a while"
        );
    }

    #[tokio::test]
    async fn test_packets_are_answered_and_others_are_not() {
        let c = cfg(&[]);
        let socks = bind(&c).unwrap();
        let addr = socks[0].local_addr().unwrap();
        let stats = Arc::new(ReflectorStats::default());
        let (stop_tx, stop) = watch::channel(false);
        let task = tokio::spawn(run(socks, c, stats.clone(), stop));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(addr).await.unwrap();
        // Too short to answer: dropped.
        client
            .send(&twamp::sender_packet(1, NtpTime::now(), false, 20))
            .await
            .unwrap();
        let t1 = NtpTime::now();
        client
            .send(&twamp::sender_packet(2, t1, false, 64))
            .await
            .unwrap();
        let mut buf = [0u8; 256];
        let n = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 64);
        let r = twamp::parse_reflected(&buf[..n]).unwrap();
        assert_eq!((r.sender_seq, r.sender_timestamp), (2, t1));
        assert!(r.sent >= r.received);
        #[cfg(target_os = "linux")]
        assert_eq!(r.tos_seen, Some(0), "the TOS it arrived with");
        assert_eq!(stats.answered.load(Ordering::Relaxed), 1);
        assert_eq!(stats.malformed.load(Ordering::Relaxed), 1);
        stop_tx.send(true).unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn sources_outside_allow_get_nothing() {
        let c = cfg(&["192.0.2.0/24"]);
        let socks = bind(&c).unwrap();
        let addr = socks[0].local_addr().unwrap();
        let stats = Arc::new(ReflectorStats::default());
        let (_stop_tx, stop) = watch::channel(false);
        tokio::spawn(run(socks, c, stats.clone(), stop));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(&twamp::sender_packet(1, NtpTime::now(), false, 64), addr)
            .await
            .unwrap();
        let mut buf = [0u8; 256];
        let r = tokio::time::timeout(Duration::from_millis(300), client.recv(&mut buf)).await;
        assert!(r.is_err(), "no answer");
        assert_eq!(stats.denied.load(Ordering::Relaxed), 1);
    }
}
