//! `routelith ctl verify`: validate a configuration file without starting
//! anything (architecture doc §13.1).

use std::collections::HashMap;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Args;
use rl_core::config::{self, Config, Family, ProbeConfig, Severity, TargetConfig};
use tokio::sync::Semaphore;

const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Args)]
pub(crate) struct VerifyArgs {
    /// Path to the TOML configuration file.
    config: PathBuf,
    /// Skip the DNS lookup of every host name.
    #[arg(long)]
    no_resolve: bool,
}

/// Exit codes: 0 valid (warnings allowed), 1 invalid, 2 file unreadable.
pub(crate) async fn run(args: VerifyArgs) -> ExitCode {
    let file = args.config.display();
    let bytes = match std::fs::read(&args.config) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("routelith ctl verify: {file}: {e}");
            return ExitCode::from(2);
        }
    };
    let src = match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "{file}: error: not valid UTF-8 (byte {}); TOML files must be UTF-8",
                e.utf8_error().valid_up_to()
            );
            eprintln!("{file}: invalid (1 error)");
            return ExitCode::from(1);
        }
    };
    let parsed = config::parse(&src);
    for d in &parsed.diagnostics {
        eprintln!("{file}:{d}");
    }
    let Some(cfg) = parsed.config else {
        let n = parsed.errors().count();
        eprintln!(
            "{file}: invalid ({n} error{})",
            if n == 1 { "" } else { "s" }
        );
        return ExitCode::from(1);
    };

    let mut warnings = parsed
        .diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Warning)
        .count();
    let resolved = if args.no_resolve {
        HashMap::new()
    } else {
        let (resolved, n) = check_hosts(&cfg, &args.config).await;
        warnings += n;
        resolved
    };
    warnings += check_privileges(&cfg, &resolved, &args.config);
    warnings += check_asn_db(&cfg, &args.config);
    println!("{}", summary(&cfg, warnings));
    ExitCode::SUCCESS
}

fn summary(cfg: &Config, warnings: usize) -> String {
    let series: u32 = cfg.targets.iter().map(|t| t.family.series()).sum();
    let pps: f64 = cfg
        .targets
        .iter()
        .map(|t| {
            let trace = t
                .trace
                .filter(|c| c.mode == config::TraceMode::Continuous)
                .map_or(0.0, |c| c.probes_per_day() as f64 / 86_400.0);
            (t.schedule.pps() + trace) * f64::from(t.family.series())
        })
        // Not sum(): an empty f64 sum is -0.0, printed "-0.0".
        .fold(0.0, |a, b| a + b);
    let traced = cfg
        .targets
        .iter()
        .filter(|t| {
            t.trace
                .is_some_and(|c| c.mode == config::TraceMode::Continuous)
        })
        .count();
    let on_alert = cfg
        .targets
        .iter()
        .filter(|t| {
            t.trace
                .is_some_and(|c| c.mode == config::TraceMode::OnAlert)
        })
        .count();
    format!(
        "OK: {} target{}{}, {series} series, {}{pps:.1} of {} packets/s on average, vantage {:?}{}",
        cfg.targets.len(),
        if cfg.targets.len() == 1 { "" } else { "s" },
        match (traced, on_alert) {
            (0, 0) => String::new(),
            (n, 0) => format!(" ({n} traced)"),
            (0, m) => format!(" ({m} traced on alert)"),
            (n, m) => format!(" ({n} traced, {m} on alert)"),
        },
        match cfg.alerts.len() {
            0 => String::new(),
            1 => "1 alert rule, ".to_string(),
            n => format!("{n} alert rules, "),
        } + &match cfg.outputs.len() {
            0 => String::new(),
            1 => "1 output, ".to_string(),
            n => format!("{n} outputs, "),
        },
        cfg.server.max_pps,
        cfg.server.vantage,
        agents_note(cfg)
            + &mesh_note(cfg)
            + &match warnings {
                0 => String::new(),
                1 => ", 1 warning".to_string(),
                n => format!(", {n} warnings"),
            }
    )
}

/// Targets measured by agents, by vantage name (`*`: every agent).
/// The meshes (§9.4) and their pairs; `"*"` counts as unknown.
fn mesh_note(cfg: &Config) -> String {
    cfg.meshes
        .iter()
        .map(|m| {
            if m.vantages.iter().any(|v| v == config::ALL_VANTAGES) {
                format!("; mesh {} (every enrolled agent)", m.name)
            } else {
                let n = m.vantages.len();
                format!(
                    "; mesh {} ({n} agents, {} pairs)",
                    m.name,
                    n * n.saturating_sub(1)
                )
            }
        })
        .collect()
}

fn agents_note(cfg: &Config) -> String {
    if cfg.agent_targets.is_empty() {
        return String::new();
    }
    let mut names: Vec<&str> = cfg
        .agent_targets
        .iter()
        .flat_map(|t| t.vantages.iter().map(String::as_str))
        .filter(|v| *v != cfg.server.vantage)
        .collect();
    names.sort_unstable();
    names.dedup();
    format!(
        "; {} target{} for agents ({})",
        cfg.agent_targets.len(),
        if cfg.agent_targets.len() == 1 {
            ""
        } else {
            "s"
        },
        names.join(", ")
    )
}

/// Address families a target will use: `(v4, v6)`.
///
/// `prefer-v6` uses IPv6 when its host has an IPv6 address, else IPv4, so it
/// needs the family its addresses select; `None` when that is unknown (not
/// resolved).
fn families_used(t: &TargetConfig, addrs: Option<&[IpAddr]>) -> Option<(bool, bool)> {
    match t.family {
        Family::V4 => Some((true, false)),
        Family::V6 => Some((false, true)),
        Family::Both => Some((true, true)),
        Family::PreferV6 => {
            let literal = t.host.parse::<IpAddr>().ok();
            let addrs = match (&literal, addrs) {
                (Some(a), _) => std::slice::from_ref(a),
                (None, Some(a)) => a,
                (None, None) => return None,
            };
            let v6 = addrs.iter().any(IpAddr::is_ipv6);
            let v4 = !v6 && addrs.iter().any(IpAddr::is_ipv4);
            Some((v4, v6))
        }
    }
}

/// Warn when this user may not open the ICMP sockets the targets need.
fn check_privileges(cfg: &Config, resolved: &HashMap<usize, Vec<IpAddr>>, path: &Path) -> usize {
    // For each family: needed for certain, or only by prefer-v6 targets
    // whose addresses are unknown.
    let (mut need, mut maybe) = ([false; 2], [false; 2]);
    for (i, t) in cfg.targets.iter().enumerate() {
        // Only ICMP needs a privileged socket; a trace is ICMP whatever
        // the target's probe.
        if !matches!(t.probe, ProbeConfig::Icmp { .. }) && t.trace.is_none() {
            continue;
        }
        match families_used(t, resolved.get(&i).map(Vec::as_slice)) {
            Some((v4, v6)) => {
                need[0] |= v4;
                need[1] |= v6;
            }
            None => maybe = [true; 2],
        }
    }
    let mut warnings = 0;
    for (i, v6) in [false, true].into_iter().enumerate() {
        if !need[i] && !maybe[i] {
            continue;
        }
        if let Err(e) = rl_probe::check_permission(v6) {
            let n = if v6 { 6 } else { 4 };
            if need[i] {
                eprintln!(
                    "{}: warning: this user cannot send ICMPv{n}: {e}",
                    path.display()
                );
            } else {
                eprintln!(
                    "{}: warning: this user cannot send ICMPv{n}, which prefer-v6 targets \
                     use when their host has {} address: {e}",
                    path.display(),
                    if v6 { "an IPv6" } else { "only an IPv4" }
                );
            }
            warnings += 1;
        }
    }
    warnings
}

/// Lookups running at once; the rest wait without using their timeout.
const RESOLVE_PARALLEL: usize = 16;
/// All lookups together; any still unfinished are reported as unchecked.
const RESOLVE_ALL: Duration = Duration::from_secs(30);

/// Whether `asn_db` loads; the server runs without it (hops get no AS
/// numbers), so a problem is a warning.
fn check_asn_db(cfg: &Config, path: &std::path::Path) -> usize {
    let Some(file) = &cfg.server.asn_db else {
        return 0;
    };
    match rl_path::enrich::AsnDb::load(file) {
        Ok(db) if db.is_empty() => {
            eprintln!(
                "{}: warning: asn_db {} holds no address ranges",
                path.display(),
                file.display()
            );
            1
        }
        Ok(_) => 0,
        Err(e) => {
            eprintln!(
                "{}: warning: asn_db {}: {e}; trace hops will have no AS numbers",
                path.display(),
                file.display()
            );
            1
        }
    }
}

/// Resolve every host name, warning for each that does not resolve to an
/// address of its family. Returns the addresses of each lookup that
/// succeeded, by index in `cfg.targets`, and the number of warnings.
async fn check_hosts(cfg: &Config, path: &Path) -> (HashMap<usize, Vec<IpAddr>>, usize) {
    // The batch deadline is fixed before any lookup is submitted.
    let deadline = tokio::time::Instant::now() + RESOLVE_ALL;
    let permits = Arc::new(Semaphore::new(RESOLVE_PARALLEL));
    let mut tasks = tokio::task::JoinSet::new();
    let mut pending: HashMap<usize, (usize, String)> = HashMap::new();
    let mut task_target: HashMap<tokio::task::Id, usize> = HashMap::new();
    for (i, t) in cfg.targets.iter().enumerate() {
        if t.host.parse::<IpAddr>().is_ok() {
            continue;
        }
        let (host, family) = (t.host.clone(), t.family);
        pending.insert(i, (t.line, host.clone()));
        let permits = permits.clone();
        let handle = tasks.spawn(async move {
            // The deadline starts once the lookup may run, and a timed-out
            // lookup keeps its permit until the system resolver returns.
            let permit = permits.acquire_owned().await.ok();
            let blocking = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                (host.as_str(), 0).to_socket_addrs()
            });
            let result = match tokio::time::timeout(RESOLVE_TIMEOUT, blocking).await {
                Err(_) => Err("lookup timed out".to_string()),
                Ok(Err(e)) => Err(format!("lookup failed: {e}")),
                Ok(Ok(Err(e))) => Err(e.to_string()),
                Ok(Ok(Ok(it))) => Ok(it.map(|a| a.ip()).collect::<Vec<IpAddr>>()),
            };
            (i, family, result)
        });
        task_target.insert(handle.id(), i);
    }

    // (line, host, checked, detail): `checked` is false when no lookup
    // result is known, which is not evidence that the host does not resolve.
    let mut problems: Vec<(usize, String, bool, String)> = Vec::new();
    let mut resolved = HashMap::new();
    loop {
        // Expiry takes priority over a result that is ready at the same time,
        // so nothing that finished after the deadline is counted.
        let joined = tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => break,
            joined = tasks.join_next_with_id() => match joined {
                Some(joined) => joined,
                None => break,
            },
        };
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        let (i, family, result) = match joined {
            Ok((_, r)) => r,
            Err(e) => {
                // The lookup task itself failed (for example, no thread
                // could be started for it): report that, not a timeout.
                if let Some((line, host)) = task_target.get(&e.id()).and_then(|i| pending.remove(i))
                {
                    problems.push((line, host, false, format!("the lookup task failed: {e}")));
                }
                continue;
            }
        };
        let Some((line, host)) = pending.remove(&i) else {
            continue;
        };
        match result {
            Err(e) => problems.push((line, host, true, e)),
            Ok(addrs) => {
                if let Some(p) = missing_family(family, &addrs) {
                    problems.push((line, host, true, p));
                }
                // Only a lookup that found addresses tells which family a
                // prefer-v6 target will use.
                if !addrs.is_empty() {
                    resolved.insert(i, addrs);
                }
            }
        }
    }
    tasks.abort_all();
    for (line, host) in pending.into_values() {
        problems.push((
            line,
            host,
            false,
            format!(
                "lookups did not finish within {}",
                rl_core::duration::format(RESOLVE_ALL)
            ),
        ));
    }
    problems.sort();
    for (line, host, checked, problem) in &problems {
        let what = if *checked {
            "does not resolve"
        } else {
            "was not checked"
        };
        eprintln!(
            "{}:{line}: warning: host {host:?} {what}: {problem}",
            path.display()
        );
    }
    (resolved, problems.len())
}

/// What is missing from `addrs` for `family`, if anything.
fn missing_family(family: Family, addrs: &[IpAddr]) -> Option<String> {
    let v4 = addrs.iter().any(IpAddr::is_ipv4);
    let v6 = addrs.iter().any(IpAddr::is_ipv6);
    match family {
        Family::V4 if !v4 => Some("no IPv4 address".into()),
        Family::V6 if !v6 => Some("no IPv6 address".into()),
        Family::Both if !v4 && !v6 => Some("no IPv4 or IPv6 address".into()),
        Family::Both if !(v4 && v6) => Some(format!(
            "family \"both\" needs IPv4 and IPv6 addresses, found only IPv{}",
            if v4 { 4 } else { 6 }
        )),
        Family::PreferV6 if !(v4 || v6) => Some("no address".into()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_or_empty_asn_db_is_a_warning() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("ip2asn-combined.tsv");
        let cfg = |p: &std::path::Path| {
            config::parse(&format!(
                "[server]\ndata_dir = \"/x\"\nasn_db = {:?}\n",
                p.display().to_string()
            ))
            .config
            .unwrap()
        };
        let c = cfg(&file);
        assert_eq!(check_asn_db(&c, dir.path()), 1);
        std::fs::write(&file, "").unwrap();
        assert_eq!(check_asn_db(&c, dir.path()), 1);
        std::fs::write(&file, "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET\n").unwrap();
        assert_eq!(check_asn_db(&c, dir.path()), 0);
    }

    #[test]
    fn family_coverage() {
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(missing_family(Family::V4, &[v4]), None);
        assert!(missing_family(Family::V6, &[v4]).is_some());
        assert!(missing_family(Family::Both, &[v6]).is_some());
        assert_eq!(missing_family(Family::Both, &[v4, v6]), None);
        assert_eq!(missing_family(Family::PreferV6, &[v4]), None);
        assert_eq!(
            missing_family(Family::Both, &[]).as_deref(),
            Some("no IPv4 or IPv6 address")
        );
    }

    #[test]
    fn prefer_v6_needs_the_family_its_addresses_select() {
        let src = "[server]\ndata_dir = \"/x\"\n[[group]]\nname = \"G\"\n\
                   [[group.target]]\nname = \"a\"\nhost = \"h\"\nfamily = \"prefer-v6\"\n";
        let cfg = config::parse(src).config.unwrap();
        let t = &cfg.targets[0];
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(families_used(t, None), None);
        assert_eq!(families_used(t, Some(&[v4])), Some((true, false)));
        assert_eq!(families_used(t, Some(&[v4, v6])), Some((false, true)));
    }

    #[test]
    fn summary_counts_series_and_rate() {
        let src = "[server]\ndata_dir = \"/x\"\n[[group]]\nname = \"G\"\n\
                   [[group.target]]\nname = \"a\"\nhost = \"h\"\nfamily = \"both\"\n";
        let cfg = config::parse(src).config.unwrap();
        assert_eq!(
            summary(&cfg, 1),
            "OK: 1 target, 2 series, 0.1 of 1000 packets/s on average, vantage \"local\", 1 warning"
        );
    }
}
