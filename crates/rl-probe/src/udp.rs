//! UDP probe (architecture doc §4.4, §21.11 H5, H6).
//!
//! Each sample sends one datagram from a fresh socket, so replies never
//! need matching across samples:
//!
//! - `reflector`: a TWAMP-Light test packet. The RTT leaves out the
//!   reflector's hold time ((T4 − T1) − (T3 − T2)), and the round also
//!   keeps the forward (T2 − T1) and return (T4 − T3) delays and whether
//!   both clocks said they were synchronised. A Routelith reflector also
//!   says which DSCP arrived.
//! - `echo`: an RFC 862 echo service must send the same bytes back.
//! - `unreachable`: a closed port; the time until the ICMP port
//!   unreachable comes back (Linux reports it to a connected socket).
//!
//! An ICMP port unreachable in the other modes is kept as
//! [`SampleError::Refused`]: the host is there, the service is not.

use std::collections::HashMap;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rl_core::config::{UdpConfig, UdpMode};
use rl_core::{
    ProbeMeta, ResolvedTarget, RoundPlan, RoundResult, Sample, SampleError, TimingBackend,
    TimingSource, UdpRound,
};
use tokio::net::UdpSocket;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout_at};

use crate::twamp::{self, NtpTime};
use crate::{BoxFuture, Probe, ProbeError, ProbeKind, RateLimiter};

/// UDP probe. Stateless: every sample is its own socket.
#[derive(Debug)]
pub struct UdpProbe {
    config: UdpConfig,
    limiter: Option<Arc<RateLimiter>>,
}

/// What one reflector sample learned besides its RTT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OneWay {
    fwd_ns: i64,
    rev_ns: i64,
    synced: bool,
    tos_seen: Option<u8>,
}

/// Whether this host's clock is synchronised to a time source. Only Linux
/// says; elsewhere one-way delays are kept as unsynchronised.
pub fn clock_synced() -> bool {
    #[cfg(target_os = "linux")]
    {
        rl_sys::linux::clock_synced()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

impl UdpProbe {
    pub fn new(config: UdpConfig) -> Result<Self, ProbeError> {
        if config.mode == UdpMode::Unreachable && !cfg!(target_os = "linux") {
            return Err(ProbeError::Unsupported);
        }
        Ok(Self {
            config,
            limiter: None,
        })
    }

    /// Share a packets-per-second ceiling with other probes.
    pub fn with_rate_limiter(mut self, limiter: Arc<RateLimiter>) -> Self {
        self.limiter = Some(limiter);
        self
    }

    pub fn config(&self) -> UdpConfig {
        self.config
    }

    async fn round(&self, target: &ResolvedTarget, plan: RoundPlan) -> RoundResult {
        let dest = SocketAddr::new(target.addr, self.config.port);
        let t0 = Instant::now();
        let synced = clock_synced();
        let mut tasks = JoinSet::new();
        for i in 0..plan.count {
            let at = t0 + plan.sample_offset(i);
            let limiter = self.limiter.clone();
            let cfg = self.config;
            let timeout = plan.timeout;
            tasks.spawn(async move {
                sleep_until(at).await;
                if let Some(l) = limiter {
                    l.acquire().await;
                }
                (i, sample(dest, cfg, timeout, u32::from(i), synced).await)
            });
        }
        let mut samples = vec![Sample::Lost; usize::from(plan.count)];
        let mut ways: Vec<Option<OneWay>> = vec![None; usize::from(plan.count)];
        while let Some(joined) = tasks.join_next().await {
            if let Ok((i, (s, w))) = joined {
                samples[usize::from(i)] = s;
                ways[usize::from(i)] = w;
            }
        }
        let udp =
            (self.config.mode == UdpMode::Reflector).then(|| one_way(&ways, self.config.dscp));
        RoundResult {
            start: plan.round_start,
            samples,
            meta: ProbeMeta {
                resolved: target.addr,
                timing: TimingSource::new(TimingBackend::Monotonic),
                payload_size: self.config.payload_size,
            },
            http: None,
            udp,
        }
    }
}

impl Probe for UdpProbe {
    fn kind(&self) -> ProbeKind {
        ProbeKind::Udp
    }

    fn run_round<'a>(
        &'a self,
        target: &'a ResolvedTarget,
        plan: RoundPlan,
    ) -> BoxFuture<'a, Result<RoundResult, ProbeError>> {
        Box::pin(async move { Ok(self.round(target, plan).await) })
    }
}

/// The round's one-way delays, clock state and the DSCP seen most.
fn one_way(ways: &[Option<OneWay>], dscp_sent: u8) -> UdpRound {
    let got: Vec<&OneWay> = ways.iter().flatten().collect();
    let mut seen: HashMap<u8, usize> = HashMap::new();
    for w in &got {
        if let Some(t) = w.tos_seen {
            *seen.entry(t >> 2).or_default() += 1;
        }
    }
    // Windows ignores IP_TOS without its QoS API, so what a reflector saw
    // says nothing about the network: no DSCP check from there.
    if !SETS_DSCP {
        seen.clear();
    }
    UdpRound {
        fwd_us: got.iter().map(|w| w.fwd_ns / 1000).collect(),
        rev_us: got.iter().map(|w| w.rev_ns / 1000).collect(),
        synced: !got.is_empty() && got.iter().all(|w| w.synced),
        dscp_sent,
        // Most often seen; the lower DSCP on a tie, so it is repeatable.
        dscp_seen: seen
            .into_iter()
            .max_by_key(|&(d, n)| (n, std::cmp::Reverse(d)))
            .map(|(d, _)| d),
    }
}

/// Whether this platform marks packets with the DSCP asked for. Windows
/// accepts IP_TOS but sends 0 unless the QoS2 API is used.
pub const SETS_DSCP: bool = cfg!(unix);

/// A socket of `dest`'s family, connected to it, sending with `dscp`.
async fn open(dest: SocketAddr, dscp: u8) -> io::Result<UdpSocket> {
    let local: SocketAddr = match dest.ip() {
        IpAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        IpAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let sock = UdpSocket::bind(local).await?;
    if SETS_DSCP && dscp != 0 {
        set_dscp(&sock, dest.is_ipv6(), dscp)?;
    }
    sock.connect(dest).await?;
    Ok(sock)
}

/// Send with `dscp` (the TOS or traffic class byte is `dscp << 2`).
pub fn set_dscp(sock: &UdpSocket, v6: bool, dscp: u8) -> io::Result<()> {
    let tos = u32::from(dscp) << 2;
    let s = socket2::SockRef::from(sock);
    if v6 {
        #[cfg(unix)]
        {
            s.set_tclass_v6(tos)
        }
        #[cfg(not(unix))]
        {
            let _ = s;
            Err(io::Error::new(
                ErrorKind::Unsupported,
                "setting the IPv6 traffic class is not supported on this platform",
            ))
        }
    } else {
        s.set_tos_v4(tos)
    }
}

fn us(d: Duration) -> u32 {
    u32::try_from(d.as_micros()).unwrap_or(u32::MAX)
}

/// The port answered with an ICMP port unreachable (Linux: refused;
/// Windows: reset).
fn refused(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset
    )
}

/// One sample.
async fn sample(
    dest: SocketAddr,
    cfg: UdpConfig,
    timeout: Duration,
    seq: u32,
    synced: bool,
) -> (Sample, Option<OneWay>) {
    let sock = match open(dest, cfg.dscp).await {
        Ok(s) => s,
        Err(e) => return (Sample::Error(SampleError::SendFailed(e.to_string())), None),
    };
    let len = usize::from(cfg.payload_size);
    let t1_wall = SystemTime::now();
    let t1_ntp = NtpTime::from_system(t1_wall);
    let packet = match cfg.mode {
        UdpMode::Reflector => twamp::sender_packet(seq, t1_ntp, synced, len),
        // A sequence number and the send time make the payload unique.
        UdpMode::Echo | UdpMode::Unreachable => {
            let mut p = vec![0u8; len.max(1)];
            let mut id = [0u8; 12];
            id[..4].copy_from_slice(&seq.to_be_bytes());
            id[4..].copy_from_slice(&t1_ntp.0.to_be_bytes());
            let n = p.len().min(id.len());
            p[..n].copy_from_slice(&id[..n]);
            p
        }
    };
    let t1 = Instant::now();
    if let Err(e) = sock.send(&packet).await {
        return (Sample::Error(SampleError::SendFailed(e.to_string())), None);
    }
    let deadline = t1 + timeout;
    let mut buf = vec![0u8; len.max(twamp::REFLECTED_HEADER) + 64];
    loop {
        let got = match timeout_at(deadline, sock.recv(&mut buf)).await {
            Err(_) => return (Sample::Lost, None),
            Ok(r) => r,
        };
        let t4 = Instant::now();
        let rtt = t4.duration_since(t1);
        let n = match got {
            Ok(n) => n,
            Err(e) if refused(&e) => {
                return if cfg.mode == UdpMode::Unreachable {
                    (Sample::Ok { rtt_us: us(rtt) }, None)
                } else {
                    (
                        Sample::Error(SampleError::Refused { rtt_us: us(rtt) }),
                        None,
                    )
                };
            }
            Err(e) => return (Sample::Error(SampleError::Other(e.to_string())), None),
        };
        let reply = &buf[..n];
        match cfg.mode {
            // Anything back from a closed port means it is open after all;
            // it still answered, so it counts.
            UdpMode::Unreachable => return (Sample::Ok { rtt_us: us(rtt) }, None),
            UdpMode::Echo => {
                if reply == packet.as_slice() {
                    return (Sample::Ok { rtt_us: us(rtt) }, None);
                }
            }
            UdpMode::Reflector => {
                let Some(r) = twamp::parse_reflected(reply) else {
                    continue;
                };
                if r.sender_seq != seq || r.sender_timestamp != t1_ntp {
                    continue;
                }
                // The reflector's hold time, by its own clock.
                let hold = r.sent.nanos_since(r.received).max(0);
                let rtt_ns = i64::try_from(rtt.as_nanos()).unwrap_or(i64::MAX);
                let net = Duration::from_nanos(u64::try_from((rtt_ns - hold).max(0)).unwrap_or(0));
                let t4_ntp = NtpTime::from_system(t1_wall + rtt);
                let way = OneWay {
                    fwd_ns: r.received.nanos_since(t1_ntp),
                    rev_ns: t4_ntp.nanos_since(r.sent),
                    synced: synced && twamp::is_synced(r.error_estimate),
                    tos_seen: r.tos_seen,
                };
                return (Sample::Ok { rtt_us: us(net) }, Some(way));
            }
        }
        // Not ours (a stray or a stale reply): keep waiting.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn way(fwd: i64, synced: bool, tos: Option<u8>) -> Option<OneWay> {
        Some(OneWay {
            fwd_ns: fwd * 1000,
            rev_ns: 2000,
            synced,
            tos_seen: tos,
        })
    }

    #[test]
    fn a_round_keeps_one_way_delays_and_the_dscp_seen_most() {
        let u = one_way(
            &[
                way(5, true, Some(0xb8)),
                None,
                way(-3, true, Some(0)),
                way(7, true, Some(0xb8)),
            ],
            46,
        );
        assert_eq!(u.fwd_us, [5, -3, 7]);
        assert_eq!(u.rev_us, [2, 2, 2]);
        assert!(u.synced);
        let seen = if SETS_DSCP { Some(46) } else { None };
        assert_eq!((u.dscp_sent, u.dscp_seen), (46, seen));
        // One unsynchronised answer makes the round unsynchronised.
        let u = one_way(&[way(1, true, None), way(1, false, None)], 0);
        assert!(!u.synced);
        assert_eq!(u.dscp_seen, None);
        let u = one_way(&[None, None], 0);
        assert!(!u.synced && u.fwd_us.is_empty());
    }

    fn plan(count: u16) -> RoundPlan {
        RoundPlan {
            count,
            spread: Duration::from_millis(30),
            timeout: Duration::from_millis(800),
            round_start: SystemTime::now(),
        }
    }

    fn local(port: u16) -> (ResolvedTarget, u16) {
        (
            ResolvedTarget {
                name: "127.0.0.1".into(),
                addr: "127.0.0.1".parse().unwrap(),
            },
            port,
        )
    }

    #[tokio::test]
    async fn a_reflector_round_measures_rtt_one_way_delay_and_dscp() {
        use rl_core::config::ReflectorConfig;
        let cfg = ReflectorConfig::from_parts(&["127.0.0.1:0".into()], None, None, &[]).unwrap();
        let socks = crate::reflector::bind(&cfg).unwrap();
        let port = socks[0].local_addr().unwrap().port();
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);
        tokio::spawn(crate::reflector::run(socks, cfg, Arc::default(), stop));
        let (target, port) = local(port);
        let probe = UdpProbe::new(UdpConfig {
            port,
            mode: UdpMode::Reflector,
            dscp: 46,
            payload_size: 64,
        })
        .unwrap();
        let r = probe.run_round(&target, plan(4)).await.unwrap();
        assert!(
            r.samples.iter().all(|s| matches!(s, Sample::Ok { .. })),
            "{:?}",
            r.samples
        );
        let u = r.udp.unwrap();
        assert_eq!(u.fwd_us.len(), 4);
        // One host, one clock: each way is short and not negative by more
        // than rounding.
        assert!(
            u.fwd_us
                .iter()
                .chain(&u.rev_us)
                .all(|&d| (-1..100_000).contains(&d)),
            "{u:?}"
        );
        assert_eq!(u.dscp_sent, 46);
        #[cfg(target_os = "linux")]
        assert_eq!(u.dscp_seen, Some(46), "loopback keeps the DSCP");
    }

    #[tokio::test]
    async fn echo_wants_the_same_bytes_back() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut n_seen = 0u32;
            while let Ok((n, from)) = echo.recv_from(&mut buf).await {
                n_seen += 1;
                // Every other answer is wrong, so it does not count.
                if n_seen % 2 == 0 {
                    buf[0] ^= 0xff;
                }
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });
        let (target, port) = local(port);
        let probe = UdpProbe::new(UdpConfig {
            port,
            mode: UdpMode::Echo,
            dscp: 0,
            payload_size: 32,
        })
        .unwrap();
        let r = probe.run_round(&target, plan(4)).await.unwrap();
        let ok = r
            .samples
            .iter()
            .filter(|s| matches!(s, Sample::Ok { .. }))
            .count();
        assert_eq!(ok, 2, "{:?}", r.samples);
        assert!(r.udp.is_none());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_closed_port_answers_with_port_unreachable() {
        // A port that was just free.
        let port = UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let (target, port) = local(port);
        let probe = UdpProbe::new(UdpConfig {
            port,
            mode: UdpMode::Unreachable,
            dscp: 0,
            payload_size: 8,
        })
        .unwrap();
        let r = probe.run_round(&target, plan(2)).await.unwrap();
        assert!(
            r.samples.iter().all(|s| matches!(s, Sample::Ok { .. })),
            "{:?}",
            r.samples
        );
        // The same port in reflector mode: reachable host, closed port.
        let probe = UdpProbe::new(UdpConfig {
            port,
            mode: UdpMode::Reflector,
            dscp: 0,
            payload_size: 48,
        })
        .unwrap();
        let r = probe.run_round(&target, plan(1)).await.unwrap();
        assert!(
            matches!(r.samples[0], Sample::Error(SampleError::Refused { .. })),
            "{:?}",
            r.samples
        );
    }
}
