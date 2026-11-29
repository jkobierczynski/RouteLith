//! The live table of `routelith trace` (architecture doc §21.9 P15), drawn
//! with crossterm: p pauses, r resets, n names or addresses, q quits.

use std::io::Write as _;
use std::net::IpAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::{cursor, queue, terminal};
use rl_path::enrich::Rdns;
use rl_path::{HopStats, Session, SweepPlan, TraceStats, Tracer};

use super::{TraceArgs, diag_label, diagnosis_of, exit_code, ms, msf, render};

/// The columns after the host: loss, sent, received, six times and the
/// diagnosis label.
const NUMBERS: usize = 1 + 6 + 1 + 5 + 1 + 5 + 6 * 9 + 2 + DIAG;
/// The longest label, "rate-limited".
const DIAG: usize = 12;
/// The hop number and the gap before the host.
const LEAD: usize = 5;
const MIN_HOST: usize = 15;

/// What the user can change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Key {
    Pause,
    Reset,
    Names,
    Quit,
}

/// The key for a key press, if it does something.
pub(super) fn key(code: KeyCode, mods: KeyModifiers) -> Option<Key> {
    match code {
        KeyCode::Char('c') if mods.contains(KeyModifiers::CONTROL) => Some(Key::Quit),
        KeyCode::Char('p' | 'P' | ' ') => Some(Key::Pause),
        KeyCode::Char('r' | 'R') => Some(Key::Reset),
        KeyCode::Char('n' | 'N') => Some(Key::Names),
        KeyCode::Char('q' | 'Q') | KeyCode::Esc => Some(Key::Quit),
        _ => None,
    }
}

/// Everything a frame shows.
pub(super) struct View<'a> {
    pub(super) host: &'a str,
    pub(super) dest: IpAddr,
    pub(super) sweeps: u64,
    pub(super) interval: Duration,
    pub(super) timing: &'a str,
    pub(super) paused: bool,
    /// Names when known (else addresses), or addresses only.
    pub(super) names: bool,
    pub(super) hops: &'a [HopStats],
}

fn fit(s: &str, width: usize) -> String {
    s.chars().take(width).collect()
}

/// The screen's lines, at most `height` of `width` characters.
pub(super) fn frame(
    v: &View<'_>,
    name: &dyn Fn(IpAddr) -> Option<String>,
    width: usize,
    height: usize,
) -> Vec<String> {
    let host_w = width.saturating_sub(LEAD + NUMBERS).max(MIN_HOST);
    let label = |addr: IpAddr| match (v.names, name(addr)) {
        (true, Some(n)) => format!("{n} ({addr})"),
        _ => addr.to_string(),
    };
    let diagnosis = diagnosis_of(v.hops);
    let mut lines = vec![
        format!(
            "routelith trace to {} ({}){}",
            v.host,
            v.dest,
            if v.paused { "  [paused]" } else { "" }
        ),
        format!(
            "{} sweeps every {}, timing: {}",
            v.sweeps,
            rl_core::duration::format(v.interval),
            v.timing
        ),
        format!(
            "Keys: p {}  r reset  n {}  q quit",
            if v.paused { "resume" } else { "pause" },
            if v.names { "addresses" } else { "names" }
        ),
        diagnosis
            .as_ref()
            .map_or_else(String::new, |d| format!("Diagnosis: {}", d.summary)),
        format!(
            "{:>3}  {:<host_w$} {:>6} {:>5} {:>5} {:>8} {:>8} {:>8} {:>8} {:>8} {:>8}  Diag",
            "Hop", "Host", "Loss%", "Sent", "Recv", "Last", "Min", "Avg", "Median", "Max", "StDev"
        ),
    ];
    for h in v.hops {
        let host = h
            .responders
            .first()
            .map_or_else(|| "???".to_string(), |r| label(r.addr));
        lines.push(format!(
            "{:>3}  {:<host_w$} {:>6.1} {:>5} {:>5} {:>8} {:>8} {:>8} {:>8} {:>8} {:>8}  {}",
            h.ttl,
            fit(&host, host_w),
            h.loss_pct(),
            h.sent,
            h.received,
            ms(h.last_us),
            ms(h.min_us),
            msf(h.mean_us),
            ms(h.median_us),
            ms(h.max_us),
            msf(h.stddev_us),
            diag_label(diagnosis.as_ref(), h.ttl),
        ));
        if h.responders.len() > 1 {
            for r in &h.responders {
                #[allow(clippy::cast_precision_loss)]
                let share = 100.0 * r.replies as f64 / h.received.max(1) as f64;
                let sub = fit(&format!("  {}", label(r.addr)), host_w);
                lines.push(format!(
                    "{:>3}  {sub:<host_w$} {share:>5.1}% of replies",
                    ""
                ));
            }
        }
    }
    lines.truncate(height);
    lines.iter().map(|l| fit(l, width)).collect()
}

/// Raw mode and the alternate screen while it lives.
struct Screen;

impl Screen {
    fn enter() -> std::io::Result<Self> {
        terminal::enable_raw_mode()?;
        let s = Screen;
        crossterm::execute!(
            std::io::stdout(),
            terminal::EnterAlternateScreen,
            cursor::Hide
        )?;
        Ok(s)
    }

    fn draw(&self, lines: &[String]) -> std::io::Result<()> {
        let mut out = std::io::stdout().lock();
        for (i, l) in lines.iter().enumerate() {
            let row = u16::try_from(i).unwrap_or(u16::MAX);
            queue!(
                out,
                cursor::MoveTo(0, row),
                crossterm::style::Print(l),
                terminal::Clear(terminal::ClearType::UntilNewLine)
            )?;
        }
        let row = u16::try_from(lines.len()).unwrap_or(u16::MAX);
        queue!(
            out,
            cursor::MoveTo(0, row),
            terminal::Clear(terminal::ClearType::FromCursorDown)
        )?;
        out.flush()
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        let _ = crossterm::execute!(
            std::io::stdout(),
            cursor::Show,
            terminal::LeaveAlternateScreen
        );
        let _ = terminal::disable_raw_mode();
    }
}

enum Input {
    Key(Key),
    Resize,
}

/// Read keys on a thread of its own until `stop`.
fn read_keys(tx: tokio::sync::mpsc::UnboundedSender<Input>, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::Relaxed) {
        match event::poll(Duration::from_millis(100)) {
            Ok(true) => {}
            Ok(false) => continue,
            Err(_) => return,
        }
        let input = match event::read() {
            Ok(Event::Key(k)) if k.kind != KeyEventKind::Release => {
                key(k.code, k.modifiers).map(Input::Key)
            }
            Ok(Event::Resize(..)) => Some(Input::Resize),
            Ok(_) => None,
            Err(_) => return,
        };
        if let Some(i) = input {
            if tx.send(i).is_err() {
                return;
            }
        }
    }
}

/// Run the live table until q (or `--count` sweeps), then print the
/// report of what it saw.
pub(super) async fn run(args: &TraceArgs, tracer: Arc<dyn Tracer>, dest: IpAddr) -> ExitCode {
    let plan = SweepPlan {
        interval: args.interval,
        max_ttl: args.max_ttl,
        timeout: args.timeout,
    };
    let screen = match Screen::enter() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("routelith trace: cannot use the terminal: {e}");
            return ExitCode::from(2);
        }
    };
    let rdns = Rdns::new(Arc::new(rl_path::enrich::system_lookup));
    let name = |addr: IpAddr| rdns.get(addr).flatten();
    let mut session = Session::new(plan);
    let mut stats = TraceStats::new();
    // Over every sweep, for the exit code: a reset clears only the view.
    let (mut reached, mut send_failed) = (false, false);
    let mut timing = tracer.timing();
    let (mut paused, mut names) = (false, true);
    let (sweep_tx, mut sweeps) = tokio::sync::mpsc::unbounded_channel();
    let (key_tx, mut keys) = tokio::sync::mpsc::unbounded_channel();
    let stop = Arc::new(AtomicBool::new(false));
    let reader = {
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || read_keys(key_tx, stop))
    };
    let mut tick = tokio::time::interval(args.interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut redraw = tokio::time::interval(Duration::from_secs(1));
    let mut started = 0u32;
    let mut done = 0u32;
    let mut error = None;
    loop {
        if args.count.is_some_and(|c| done >= c) {
            break;
        }
        let hops = stats.hops();
        let (w, h) = terminal::size().unwrap_or((80, 24));
        let view = View {
            host: &args.host,
            dest,
            sweeps: stats.sweeps(),
            interval: args.interval,
            timing: timing.describe(),
            paused,
            names,
            hops: &hops,
        };
        if let Err(e) = screen.draw(&frame(&view, &name, usize::from(w), usize::from(h))) {
            error = Some(e);
            break;
        }
        tokio::select! {
            _ = tick.tick(), if !paused && args.count.is_none_or(|c| started < c) => {
                started += 1;
                let (tracer, tx, n) = (Arc::clone(&tracer), sweep_tx.clone(), session.next_count());
                tokio::spawn(async move {
                    let _ = tx.send(rl_path::run_sweep(tracer, n, plan).await);
                });
            }
            Some(sweep) = sweeps.recv() => {
                done += 1;
                session.record(&sweep);
                stats.add(&sweep);
                let hops = stats.hops();
                reached |= hops.last().is_some_and(|h| h.replies() > 0);
                send_failed |= stats.send_failed() > 0;
                if sweep.timing != tracer.timing() {
                    timing = sweep.timing;
                }
            }
            Some(input) = keys.recv() => match input {
                Input::Key(Key::Quit) => break,
                Input::Key(Key::Pause) => paused = !paused,
                Input::Key(Key::Reset) => stats = TraceStats::new(),
                Input::Key(Key::Names) => names = !names,
                Input::Resize => {}
            },
            _ = redraw.tick() => {}
        }
    }
    stop.store(true, Ordering::Relaxed);
    drop(screen);
    let _ = reader.join();
    if let Some(e) = error {
        eprintln!("routelith trace: cannot draw: {e}");
        return ExitCode::from(2);
    }
    print!(
        "{}",
        render(
            &args.host,
            dest,
            stats.sweeps(),
            args.interval,
            timing.describe(),
            &stats.hops()
        )
    );
    exit_code(reached, send_failed)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use rl_path::Responder;

    use super::*;

    fn hops() -> Vec<HopStats> {
        let ip = |n| IpAddr::V4(Ipv4Addr::new(192, 0, 2, n));
        vec![
            HopStats {
                ttl: 1,
                sent: 4,
                received: 4,
                responders: vec![Responder {
                    addr: ip(1),
                    replies: 4,
                }],
                last_us: Some(1100),
                min_us: Some(1000),
                max_us: Some(1500),
                mean_us: Some(1200.0),
                median_us: Some(1150),
                stddev_us: Some(100.0),
                ..HopStats::default()
            },
            HopStats {
                ttl: 2,
                sent: 4,
                received: 4,
                responders: vec![
                    Responder {
                        addr: ip(2),
                        replies: 3,
                    },
                    Responder {
                        addr: ip(102),
                        replies: 1,
                    },
                ],
                is_dest: true,
                ..HopStats::default()
            },
        ]
    }

    fn view(hops: &[HopStats], names: bool, paused: bool) -> View<'_> {
        View {
            host: "example",
            dest: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            sweeps: 4,
            interval: Duration::from_secs(1),
            timing: "kernel timestamps (ping socket)",
            paused,
            names,
            hops,
        }
    }

    fn named(addr: IpAddr) -> Option<String> {
        (addr == IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))).then(|| "gw.example".to_string())
    }

    #[test]
    fn the_frame_shows_names_ecmp_and_the_keys() {
        let h = hops();
        let f = frame(&view(&h, true, false), &named, 114, 50);
        assert_eq!(
            f,
            vec![
                "routelith trace to example (192.0.2.2)",
                "4 sweeps every 1s, timing: kernel timestamps (ping socket)",
                "Keys: p pause  r reset  n addresses  q quit",
                "",
                "Hop  Host                    Loss%  Sent  Recv     Last      Min      Avg   Median      Max    StDev  Diag",
                "  1  gw.example (192.0.2.1)    0.0     4     4     1.10     1.00     1.20     1.15     1.50     0.10  -",
                "  2  192.0.2.2                 0.0     4     4        -        -        -        -        -        -  -",
                "       192.0.2.2             75.0% of replies",
                "       192.0.2.102           25.0% of replies",
            ]
        );
        // Addresses only, paused.
        let f = frame(&view(&h, false, true), &named, 114, 50);
        assert_eq!(f[0], "routelith trace to example (192.0.2.2)  [paused]");
        assert_eq!(f[2], "Keys: p resume  r reset  n names  q quit");
        assert!(f[5].starts_with("  1  192.0.2.1 "), "{}", f[5]);
    }

    #[test]
    fn the_frame_fits_a_small_terminal() {
        let h = hops();
        let f = frame(&view(&h, true, false), &named, 40, 6);
        assert_eq!(f.len(), 6);
        assert!(f.iter().all(|l| l.chars().count() <= 40));
    }

    #[test]
    fn keys() {
        let k = |c| key(KeyCode::Char(c), KeyModifiers::NONE);
        assert_eq!(k('p'), Some(Key::Pause));
        assert_eq!(k('r'), Some(Key::Reset));
        assert_eq!(k('n'), Some(Key::Names));
        assert_eq!(k('q'), Some(Key::Quit));
        assert_eq!(k('x'), None);
        assert_eq!(
            key(KeyCode::Char('c'), KeyModifiers::CONTROL),
            Some(Key::Quit)
        );
    }
}
