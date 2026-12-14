//! Trace jobs (architecture doc §21.9 P4–P6): sweeps every
//! `trace_interval`, and every `trace_step` one round per TTL for the hop
//! series.
//!
//! Steps are aligned like a target's rounds (`k × step + offset`). Each
//! step's sweeps run in a task of their own, so the last sweep of a step
//! can still wait for its answers while the next step starts; the
//! [`Session`] that decides how far each sweep probes is shared by all.

use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use rl_core::config::{Family, TRACE_TIMEOUT, TraceConfig};
use rl_core::{ProbeMeta, RoundResult, Sample, SampleError, TimingSource};
use rl_path::{Outcome as Hop, Session, Sweep, SweepPlan, Tracer};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::{Completed, MAX_SLEEP, Outcome, RESOLVE_TIMEOUT, Sink, next_slot, phase_offset};
use crate::{Want, resolve, system_time, wall_us};

/// One traced target and family.
#[derive(Debug, Clone)]
pub struct TraceJob {
    /// Hop series ids: `hop_series[i]` is TTL `i + 1`, one per TTL up to
    /// `cfg.max_ttl`.
    pub hop_series: Vec<u64>,
    /// Series id the raw sweeps are kept under.
    pub raw_series: u64,
    pub vantage: String,
    pub target: String,
    pub host: String,
    /// `V4`, `V6` or `PreferV6`.
    pub family: Family,
    /// For `PreferV6`: whether IPv6 may be used.
    pub v6_usable: bool,
    pub cfg: TraceConfig,
}

impl TraceJob {
    /// Offset of this trace's steps; differs from the target's own rounds.
    pub fn offset(&self) -> Duration {
        phase_offset(
            &[&self.vantage, &self.target, self.family.as_str(), "trace"],
            self.cfg.step,
        )
    }

    fn label(&self) -> String {
        format!("{}/{} trace", self.target, self.family.as_str())
    }
}

/// Where each finished sweep goes, with the job's raw series id. Returns
/// `false` if it was dropped.
pub type SweepSink = Arc<dyn Fn(u64, Sweep) -> bool + Send + Sync>;

/// Opens a tracer for an address (normally [`rl_path::open`]).
pub type OpenTracer = Arc<dyn Fn(IpAddr) -> Result<Arc<dyn Tracer>, String> + Send + Sync>;

/// The rounds of one step: per TTL that any sweep probed up to where its
/// path ended, a round whose samples are that TTL's answers in sweep
/// order. A router's Time Exceeded and the destination's reply both count
/// as replies; probes past the end of the path (the destination answers
/// those too) are left out.
pub fn hop_rounds(start: SystemTime, dest: IpAddr, sweeps: &[Sweep]) -> Vec<(u8, RoundResult)> {
    let path = |s: &Sweep| s.dest_ttl().map_or(s.hops.len(), usize::from);
    let deepest = sweeps.iter().map(path).max().unwrap_or(0);
    // A fallback in any sweep marks the step's rounds.
    let timing = sweeps
        .iter()
        .map(|s| s.timing)
        .find(|t| Some(*t) != sweeps.first().map(|s| s.timing))
        .or_else(|| sweeps.first().map(|s| s.timing));
    let Some(timing) = timing else {
        return Vec::new();
    };
    (1..=deepest)
        .filter_map(|ttl| {
            let samples: Vec<Sample> = sweeps
                .iter()
                .filter(|s| path(s) >= ttl)
                .filter_map(|s| s.hops.get(ttl - 1))
                .map(sample)
                .collect();
            let ttl = u8::try_from(ttl).ok()?;
            Some((
                ttl,
                RoundResult {
                    start,
                    samples,
                    meta: ProbeMeta {
                        resolved: dest,
                        timing: TimingSource::new(timing),
                        payload_size: u16::try_from(rl_path::PAYLOAD_SIZE).unwrap_or(u16::MAX),
                    },
                    http: None,
                    udp: None,
                },
            ))
        })
        .collect()
}

fn sample(hop: &Hop) -> Sample {
    let us = |d: Duration| u32::try_from(d.as_micros()).unwrap_or(u32::MAX);
    match hop {
        Hop::TimeExceeded { rtt, .. } | Hop::Reply { rtt, .. } => Sample::Ok { rtt_us: us(*rtt) },
        Hop::Unreachable { code, .. } => Sample::Error(SampleError::Unreachable { code: *code }),
        Hop::Lost => Sample::Lost,
        Hop::SendFailed(e) => Sample::Error(SampleError::SendFailed(e.clone())),
    }
}

/// Run one step's sweeps: they start `interval` apart (further apart
/// when the trace budget is exceeded) within the step's `n × interval`,
/// so a stretched step runs fewer of them. The time of the next sweep
/// carries over to the next step; a step that would get none still runs
/// one, at its start.
async fn run_step(
    tracer: Arc<dyn Tracer>,
    session: Arc<Mutex<Session>>,
    n: u32,
    want: &Want,
    on_sweep: impl Fn(Sweep) + Send + Sync + 'static,
) -> Vec<Sweep> {
    let plan = session
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .plan();
    let on_sweep = Arc::new(on_sweep);
    let t0 = Instant::now();
    let end = t0 + plan.interval * n;
    let per_s = plan.interval.as_secs_f64().max(1e-3);
    let mut tasks = Vec::with_capacity(n as usize);
    if n == 0 {
        return Vec::new();
    }
    let mut at = match want.next_sweep() {
        Some(due) if due > t0 && due < end => due,
        _ => t0,
    };
    loop {
        tokio::time::sleep_until(at).await;
        let count = session
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .next_count();
        want.set(f64::from(count) / per_s);
        let (tracer, session, on_sweep) = (
            Arc::clone(&tracer),
            Arc::clone(&session),
            Arc::clone(&on_sweep),
        );
        tasks.push(tokio::spawn(async move {
            let sweep = rl_path::run_sweep(tracer, count, plan).await;
            session
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .record(&sweep);
            on_sweep(sweep.clone());
            sweep
        }));
        at += plan.interval.mul_f64(want.budget().factor());
        if at >= end {
            want.set_next_sweep(at);
            break;
        }
    }
    let mut out = Vec::with_capacity(tasks.len());
    for t in tasks {
        if let Ok(s) = t.await {
            out.push(s);
        }
    }
    out
}

/// Run one trace until `shutdown` turns true.
pub async fn run_trace(
    job: TraceJob,
    open: OpenTracer,
    sink: Sink,
    sweeps: SweepSink,
    mut shutdown: watch::Receiver<bool>,
) {
    let step = job.cfg.step;
    let step_us = i64::try_from(step.as_micros()).unwrap_or(i64::MAX);
    let offset = job.offset();
    let n = job.cfg.sweeps_per_step();
    let session = Arc::new(Mutex::new(Session::new(SweepPlan {
        interval: job.cfg.interval,
        max_ttl: job.cfg.max_ttl,
        timeout: TRACE_TIMEOUT,
    })));
    let family = if job.family == Family::PreferV6 && !job.v6_usable {
        Family::V4
    } else {
        job.family
    };
    let mut tracer: Option<Arc<dyn Tracer>> = None;
    let mut last_error: Option<String> = None;
    let mut steps = JoinSet::new();
    let want = Arc::new(crate::trace_budget().join());
    let mut slot = next_slot(wall_us(), step, offset);
    // An on_alert trace starts now (§21.9 P12), with the rest of the
    // current step: fewer sweeps, under the step's own start.
    let mut first: Option<u32> = None;
    if job.cfg.mode == rl_core::config::TraceMode::OnAlert {
        let interval_us = i64::try_from(job.cfg.interval.as_micros())
            .unwrap_or(i64::MAX)
            .max(1);
        let left = (slot - wall_us()).max(0);
        let k = u32::try_from((left + interval_us - 1) / interval_us).unwrap_or(n);
        if k > 0 && slot - step_us > 0 {
            first = Some(k.min(n));
            slot -= step_us;
        }
    }
    loop {
        loop {
            if *shutdown.borrow() {
                return;
            }
            // Reap finished steps so the set stays small.
            while steps.try_join_next().is_some() {}
            let left = slot - wall_us();
            if left <= 0 {
                break;
            }
            let nap = Duration::from_micros(left.unsigned_abs()).min(MAX_SLEEP);
            tokio::select! {
                () = tokio::time::sleep(nap) => {}
                _ = shutdown.wait_for(|&stop| stop) => return,
            }
        }
        let now = wall_us();
        if now - slot > step_us {
            slot = next_slot(now, step, offset);
            first = None;
            continue;
        }
        let this_n = first.take().unwrap_or(n);
        let start = system_time(slot);
        slot += step_us;

        let addr = tokio::select! {
            r = tokio::time::timeout(RESOLVE_TIMEOUT.min(step), resolve(&job.host, family)) => {
                r.unwrap_or_else(|_| Err("lookup timed out".into()))
            }
            _ = shutdown.wait_for(|&stop| stop) => return,
        };
        let opened = addr
            .map_err(|e| format!("cannot resolve {}: {e}", job.host))
            .and_then(|addr| match &tracer {
                Some(t) if t.dest() == addr => Ok(Arc::clone(t)),
                _ => open(addr).map_err(|e| format!("cannot trace {addr}: {e}")),
            });
        let t = match opened {
            Ok(t) => t,
            Err(e) => {
                if last_error.as_deref() != Some(&e) {
                    eprintln!("routelith server: {}: {e}", job.label());
                    last_error = Some(e);
                }
                continue;
            }
        };
        if last_error.take().is_some() {
            eprintln!("routelith server: {}: tracing again", job.label());
        }
        if tracer.as_ref().is_some_and(|old| old.dest() != t.dest()) {
            // A new address is a new path: learn its length again.
            let plan = session
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .plan();
            *session.lock().unwrap_or_else(PoisonError::into_inner) = Session::new(plan);
        }
        tracer = Some(Arc::clone(&t));
        let (session, sink, sweeps, job, want) = (
            Arc::clone(&session),
            Arc::clone(&sink),
            Arc::clone(&sweeps),
            job.clone(),
            Arc::clone(&want),
        );
        steps.spawn(async move {
            let raw = job.raw_series;
            let dest = t.dest();
            let done = run_step(t, session, this_n, &want, move |s| {
                let _ = sweeps(raw, s);
            })
            .await;
            for (ttl, round) in hop_rounds(start, dest, &done) {
                if let Some(&series) = job.hop_series.get(usize::from(ttl) - 1) {
                    let _ = sink(Completed {
                        series,
                        outcome: Outcome::Measured(round),
                        flags: 0,
                    });
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use rl_core::TimingBackend;
    use rl_path::{BoxFuture, ProbeResult};

    use super::*;

    const MS: Duration = Duration::from_millis(1);

    fn ip(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, n))
    }

    fn sweep(hops: Vec<Hop>) -> Sweep {
        Sweep {
            start: SystemTime::UNIX_EPOCH,
            hops,
            timing: TimingBackend::LinuxKernelTimestamp,
        }
    }

    #[test]
    fn one_round_per_probed_ttl() {
        let te = |n| Hop::TimeExceeded {
            from: ip(n),
            rtt: MS * u32::from(n),
        };
        let reply = Hop::Reply {
            from: ip(100),
            rtt: MS * 3,
        };
        let sweeps = vec![
            sweep(vec![te(1), te(2), reply.clone(), reply.clone()]),
            sweep(vec![te(1), Hop::Lost, reply.clone()]),
            sweep(vec![
                Hop::SendFailed("x".into()),
                te(2),
                Hop::Unreachable {
                    from: Some(ip(3)),
                    code: 1,
                    rtt: MS,
                },
            ]),
        ];
        let rounds = hop_rounds(SystemTime::UNIX_EPOCH, ip(100), &sweeps);
        // The second reply of the first sweep is past the destination.
        assert_eq!(rounds.len(), 3);
        let samples = |i: usize| rounds[i].1.samples.clone();
        assert_eq!(rounds[0].0, 1);
        assert_eq!(
            samples(0),
            vec![
                Sample::Ok { rtt_us: 1000 },
                Sample::Ok { rtt_us: 1000 },
                Sample::Error(SampleError::SendFailed("x".into()))
            ]
        );
        assert_eq!(samples(1)[1], Sample::Lost);
        assert_eq!(
            samples(2)[2],
            Sample::Error(SampleError::Unreachable { code: 1 })
        );
        assert_eq!(rounds[0].1.meta.resolved, ip(100));
    }

    #[test]
    fn no_sweeps_no_rounds() {
        assert!(hop_rounds(SystemTime::UNIX_EPOCH, ip(1), &[]).is_empty());
    }

    /// A 3-hop path.
    #[derive(Debug)]
    struct Fake;

    impl Tracer for Fake {
        fn dest(&self) -> IpAddr {
            ip(100)
        }
        fn timing(&self) -> TimingBackend {
            TimingBackend::LinuxKernelTimestamp
        }
        fn probe(&self, ttl: u8, _timeout: Duration) -> BoxFuture<'_, ProbeResult> {
            Box::pin(async move {
                ProbeResult {
                    outcome: if ttl < 3 {
                        Hop::TimeExceeded {
                            from: ip(ttl),
                            rtt: MS,
                        }
                    } else {
                        Hop::Reply {
                            from: ip(100),
                            rtt: MS,
                        }
                    },
                    timing: TimingBackend::LinuxKernelTimestamp,
                }
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_step_runs_its_sweeps_and_learns_the_distance() {
        let session = Arc::new(Mutex::new(Session::new(SweepPlan {
            interval: Duration::from_millis(2500),
            max_ttl: 10,
            timeout: TRACE_TIMEOUT,
        })));
        let seen = Arc::new(Mutex::new(0));
        let counter = Arc::clone(&seen);
        let t0 = Instant::now();
        let budget = crate::TraceBudget::new(1000);
        let want = budget.join();
        let sweeps = run_step(Arc::new(Fake), Arc::clone(&session), 4, &want, move |_| {
            *counter.lock().unwrap() += 1;
        })
        .await;
        assert_eq!(*seen.lock().unwrap(), 4);
        assert_eq!(sweeps.len(), 4);
        // The first sweep probes to max_ttl; later ones stop at the destination.
        assert_eq!(sweeps[0].hops.len(), 10);
        assert!(sweeps[1..].iter().all(|s| s.hops.len() == 3));
        // Three intervals, then the last sweep's probes.
        assert!(t0.elapsed() >= Duration::from_millis(7500));
        assert!(t0.elapsed() < Duration::from_millis(10_000));
        let rounds = hop_rounds(SystemTime::UNIX_EPOCH, ip(100), &sweeps);
        assert_eq!(rounds.len(), 3, "nothing past the destination");
        assert!(rounds.iter().all(|(_, r)| r.samples.len() == 4));
    }

    #[tokio::test(start_paused = true)]
    async fn over_the_budget_a_step_runs_fewer_sweeps_further_apart() {
        let session = Arc::new(Mutex::new(Session::new(SweepPlan {
            interval: Duration::from_millis(2500),
            max_ttl: 10,
            timeout: TRACE_TIMEOUT,
        })));
        let budget = crate::TraceBudget::new(2);
        let want = budget.join();
        // Another trace already wants 6 probes/s; with this one's 4 (10
        // TTLs every 2.5 s) the cap of 2 stretches sweeps 5 times.
        let other = budget.join();
        other.set(6.0);
        let sweeps = run_step(Arc::new(Fake), Arc::clone(&session), 8, &want, |_| {}).await;
        // The next sweep, at 12.5 s, knows the destination is 3 TTLs away
        // (1.2 probes/s, a factor of 3.6): the next would be at 21.5 s,
        // past the step's 20 s.
        assert_eq!(sweeps.len(), 2, "{}", sweeps.len());
        drop((other, want));
        // Within the cap again, a trace starting now runs every sweep.
        let fresh = budget.join();
        let sweeps = run_step(Arc::new(Fake), Arc::clone(&session), 8, &fresh, |_| {}).await;
        assert_eq!(sweeps.len(), 8);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stretched_interval_carries_over_into_the_next_step() {
        // Three TTLs every 2.5 s (1.2 probes/s) next to 14.8 probes/s of
        // other traces, against a cap of 10: sweeps run 4 s apart. Steps
        // of 5 s (two intervals) then hold sweeps at 0 and 4 s, 8 s, and
        // 12 s; restarting each step at its start would give six.
        let session = Arc::new(Mutex::new(Session::new(SweepPlan {
            interval: Duration::from_millis(2500),
            max_ttl: 3,
            timeout: TRACE_TIMEOUT,
        })));
        let budget = crate::TraceBudget::new(10);
        let other = budget.join();
        other.set(14.8);
        let want = Arc::new(budget.join());
        let t0 = Instant::now();
        let mut steps = Vec::new();
        for k in 0..3u32 {
            tokio::time::sleep_until(t0 + Duration::from_secs(5) * k).await;
            let (session, want) = (Arc::clone(&session), Arc::clone(&want));
            steps.push(tokio::spawn(async move {
                run_step(Arc::new(Fake), session, 2, &want, |_| {})
                    .await
                    .len()
            }));
        }
        let mut counts = Vec::new();
        for s in steps {
            counts.push(s.await.unwrap());
        }
        assert_eq!(counts, vec![2, 1, 1]);
    }
}
