//! The trace probe budget (architecture doc §21.9 P11): a cap on trace
//! probes per second for the whole process. Every trace reports the rate
//! its sweeps want (probes per sweep over its interval); when the total is
//! above the cap, every trace's sweeps run that much further apart. A
//! probe has a fixed cost (on Windows about 1.75 ms of kernel time
//! through the ICMP API), and the first routers on the path answer only a
//! few Time Exceeded a second, so the cap bounds both CPU and the load a
//! large configuration puts on them.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

/// Default cap on Windows, where each probe costs ~1.75 ms of CPU: about
/// 5 % of one core.
pub const DEFAULT_TRACE_MAX_PPS_WINDOWS: u32 = 25;
/// Default cap elsewhere (Linux: about 2 % of one core).
pub const DEFAULT_TRACE_MAX_PPS: u32 = 100;

/// This platform's default cap.
pub const fn default_trace_max_pps() -> u32 {
    if cfg!(windows) {
        DEFAULT_TRACE_MAX_PPS_WINDOWS
    } else {
        DEFAULT_TRACE_MAX_PPS
    }
}

/// Trace probe rates wanted against a cap.
#[derive(Debug)]
pub struct TraceBudget {
    cap: AtomicU32,
    next: AtomicU64,
    wants: Mutex<HashMap<u64, f64>>,
    /// The factor last logged, as f64 bits; 1.0 when within the cap.
    logged: AtomicU64,
}

impl TraceBudget {
    pub fn new(cap: u32) -> Arc<Self> {
        Arc::new(Self {
            cap: AtomicU32::new(cap.max(1)),
            next: AtomicU64::new(0),
            wants: Mutex::new(HashMap::new()),
            logged: AtomicU64::new(1.0f64.to_bits()),
        })
    }

    pub fn set_cap(&self, cap: u32) {
        self.cap.store(cap.max(1), Ordering::Relaxed);
    }

    pub fn cap(&self) -> u32 {
        self.cap.load(Ordering::Relaxed)
    }

    /// A handle for one trace; dropping it takes the trace's rate out.
    pub fn join(self: &Arc<Self>) -> Want {
        Want {
            budget: Arc::clone(self),
            key: self.next.fetch_add(1, Ordering::Relaxed),
            next_sweep: Mutex::new(None),
        }
    }

    /// Probes per second all traces want together.
    pub fn wanted(&self) -> f64 {
        self.wants
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .sum()
    }

    /// How much further apart sweeps run: 1 within the cap, else the
    /// wanted rate over the cap.
    pub fn factor(&self) -> f64 {
        let wanted = self.wanted();
        let cap = f64::from(self.cap());
        let f = (wanted / cap).max(1.0);
        // Log going over, a factor that moved by a quarter since, and
        // coming back within the cap.
        let last = f64::from_bits(self.logged.load(Ordering::Relaxed));
        let log = if last > 1.0 {
            f <= 1.0 || f / last > 1.25 || f / last < 0.8
        } else {
            f > 1.1
        };
        if log && self.logged.swap(f.to_bits(), Ordering::Relaxed) == last.to_bits() {
            if f > 1.0 {
                eprintln!(
                    "routelith: traces want {wanted:.0} probes/s, above trace_max_pps = {cap}; \
                     sweeps run {f:.1} times their trace_interval apart"
                );
            } else {
                eprintln!("routelith: traces are within trace_max_pps = {cap} again");
            }
        }
        f
    }
}

/// One trace's share of a [`TraceBudget`].
#[derive(Debug)]
pub struct Want {
    budget: Arc<TraceBudget>,
    key: u64,
    /// When this trace's next sweep is due, carried from one step to the
    /// next so a stretched interval is not cut short at each step.
    next_sweep: Mutex<Option<tokio::time::Instant>>,
}

impl Want {
    /// Report the rate this trace's sweeps want, in probes per second.
    pub fn set(&self, pps: f64) {
        self.budget
            .wants
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(self.key, pps);
    }

    pub fn budget(&self) -> &TraceBudget {
        &self.budget
    }

    pub(crate) fn next_sweep(&self) -> Option<tokio::time::Instant> {
        *self
            .next_sweep
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn set_next_sweep(&self, at: tokio::time::Instant) {
        *self
            .next_sweep
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(at);
    }
}

impl Drop for Want {
    fn drop(&mut self) {
        self.budget
            .wants
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
    }
}

static GLOBAL: LazyLock<Arc<TraceBudget>> =
    LazyLock::new(|| TraceBudget::new(default_trace_max_pps()));

/// The process's budget, which [`crate::run_trace`] uses.
pub fn trace_budget() -> &'static Arc<TraceBudget> {
    &GLOBAL
}

/// Set the process's cap (`trace_max_pps`).
pub fn set_trace_max_pps(cap: u32) {
    GLOBAL.set_cap(cap);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sweeps_stretch_only_above_the_cap() {
        let b = TraceBudget::new(100);
        let a = b.join();
        let c = b.join();
        a.set(30.0);
        c.set(50.0);
        assert!((b.factor() - 1.0).abs() < 1e-9);
        c.set(170.0);
        assert!((b.factor() - 2.0).abs() < 1e-9);
        drop(c);
        assert!((b.factor() - 1.0).abs() < 1e-9);
        assert!((b.wanted() - 30.0).abs() < 1e-9);
    }
}
