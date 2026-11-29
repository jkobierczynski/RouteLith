//! `routelith ctl report evidence`: the evidence report of a traced path
//! over a window (architecture doc §21.11 H4) as self-contained HTML or
//! PDF, read from the store; the server may run.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, ValueEnum};
use rl_core::config;
use rl_store::Reader;
use rl_web::evidence::{self, Spec};

use crate::check::parse_duration;
use crate::pathreport::{enrich, locate};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Format {
    Html,
    Pdf,
}

#[derive(Debug, Args)]
pub(crate) struct EvidenceArgs {
    /// Configuration file, for the data directory and vantage.
    #[arg(short, long)]
    config: PathBuf,
    /// Target id as configured.
    #[arg(long)]
    target: String,
    /// Series of a `both` target: v4 or v6 (default: the only one, else v4).
    #[arg(long)]
    family: Option<String>,
    /// Vantage that traced it, such as an agent's name (default: the
    /// config's).
    #[arg(long)]
    vantage: Option<String>,
    /// Start of the window, as 2026-11-29T14:00:00Z or
    /// 2026-11-29T15:00+01:00.
    #[arg(long, conflicts_with = "last")]
    from: Option<String>,
    /// End of the window (default: now).
    #[arg(long)]
    to: Option<String>,
    /// Window ending at `--to`, instead of `--from`.
    #[arg(long, default_value = "1h", value_parser = parse_duration)]
    last: Duration,
    /// Hide private, CGNAT and link-local hops ("private hop 3"), names
    /// included, so the report can leave the company.
    #[arg(long)]
    anonymise: bool,
    #[arg(long, value_enum, default_value = "html")]
    format: Format,
    /// Write here instead of standard output (HTML) or a file named after
    /// the target and window in the current folder (PDF).
    #[arg(short, long)]
    output: Option<PathBuf>,
}

/// Exit codes: 0 written, 1 no such trace or bad window, 2 cannot read or
/// write.
pub(crate) fn run(args: &EvidenceArgs) -> ExitCode {
    match report(args, now_ms()) {
        Ok(Some(msg)) => {
            eprintln!("{msg}");
            ExitCode::SUCCESS
        }
        Ok(None) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("routelith ctl report evidence: {msg}");
            ExitCode::from(code)
        }
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn report(args: &EvidenceArgs, now: i64) -> Result<Option<String>, (u8, String)> {
    let src = std::fs::read_to_string(&args.config)
        .map_err(|e| (2, format!("{}: {e}", args.config.display())))?;
    let cfg = config::parse(&src).config.ok_or_else(|| {
        (
            2,
            format!(
                "{} is invalid; check it with `routelith ctl verify`",
                args.config.display()
            ),
        )
    })?;
    let time = |s: &str, what: &str| {
        rl_core::silence::parse_time(s).map_err(|e| (1, format!("--{what}: {e}")))
    };
    let to_ms = match &args.to {
        Some(t) => time(t, "to")?,
        None => now,
    };
    let from_ms = match &args.from {
        Some(f) => time(f, "from")?,
        None => to_ms - i64::try_from(args.last.as_millis()).unwrap_or(i64::MAX),
    };
    if from_ms >= to_ms {
        return Err((1, "the window must start before it ends".into()));
    }
    let dir = &cfg.server.data_dir;
    let reader = Reader::open(dir).map_err(|e| (2, format!("{}: {e}", dir.display())))?;
    let vantage = args.vantage.as_ref().unwrap_or(&cfg.server.vantage);
    let found = locate(&reader, &args.target, vantage, args.family.as_deref())?;
    let mut path = rl_path::report::read(
        &reader,
        dir,
        found.raw_series,
        &found.hop_series,
        from_ms,
        to_ms,
    )
    .map_err(|e| (2, format!("reading the trace: {e}")))?;
    let db = enrich(&mut path, &cfg, "routelith ctl report evidence");
    let series = reader.series();
    let mine = |k: &&rl_store::SeriesKey| k.target == args.target && &k.vantage == vantage;
    let dest_series = series
        .iter()
        .filter(|(k, _)| mine(&k))
        .find(|(k, _)| k.family == found.family)
        .or_else(|| series.iter().find(|(k, _)| mine(&k)))
        .map(|(_, id)| *id);
    let host = cfg
        .targets
        .iter()
        .find(|t| t.id == args.target)
        .map_or_else(|| args.target.clone(), |t| t.host.clone());
    let spec = Spec {
        target: args.target.clone(),
        vantage: vantage.clone(),
        family: found.family,
        host,
        from_ms,
        to_ms,
        anonymise: args.anonymise,
        raw_series: found.raw_series,
        hop_series: found.hop_series,
        dest_series,
    };
    let ev = evidence::build(&reader, dir, spec, path, db.as_ref(), now)
        .map_err(|e| (2, format!("reading the store: {e}")))?;
    let (body, ext) = match args.format {
        Format::Html => (evidence::html(&ev).into_bytes(), "html"),
        Format::Pdf => (evidence::pdf(&ev).map_err(|e| (2, e))?, "pdf"),
    };
    let out = match (&args.output, args.format) {
        (Some(p), _) => p.clone(),
        (None, Format::Pdf) => PathBuf::from(evidence::file_name(&ev, ext)),
        (None, Format::Html) => {
            use std::io::Write as _;
            std::io::stdout()
                .write_all(&body)
                .map_err(|e| (2, format!("standard output: {e}")))?;
            return Ok(None);
        }
    };
    std::fs::write(&out, body).map_err(|e| (2, format!("{}: {e}", out.display())))?;
    Ok(Some(format!(
        "wrote the evidence report of {} to {}",
        args.target,
        out.display()
    )))
}
