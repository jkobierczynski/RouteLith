//! The agent's configuration file (§21.7 G1). It never lists targets:
//! those come from the server.
//!
//! ```toml
//! server   = "monitor.example.be:4443"
//! data_dir = "/var/lib/routelith-agent"
//! max_pps  = 1000   # optional
//! trace_max_pps = 25 # optional; 25 on Windows, 100 elsewhere
//! spool_max_mb   = 512   # optional bounds on the spool (§21.7 G8)
//! spool_max_days = 30
//!
//! [reflector]             # optional: a TWAMP-Light reflector (§21.11 H5)
//! listen = ["0.0.0.0:862", "[::]:862"]
//! max_pps = 1000          # optional
//! per_source_pps = 100    # optional
//! allow = ["192.0.2.0/24"] # optional; empty answers everyone
//! advertise = "203.0.113.5:862" # optional: where mesh peers (§9.4) reach
//!                               # it, if not where it connects from
//! ```

use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::FedError;
use crate::client::ServerAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentConfig {
    pub server: ServerAddr,
    /// Identity (key, certificate, pinned CA) and the spool.
    pub data_dir: PathBuf,
    /// Packets-per-second ceiling for everything this agent measures.
    pub max_pps: u32,
    /// Cap on trace probes per second (§21.9 P11); `None` for the
    /// platform's default.
    pub trace_max_pps: Option<u32>,
    /// Bounds on the spool of rounds not yet stored by the server.
    pub spool: crate::spool::Limits,
    /// What this agent agrees to measure (§21.7 G6); empty allows all.
    pub allow: crate::allow::AllowList,
    /// A TWAMP-Light reflector others measure against (§21.11 H5).
    pub reflector: Option<rl_core::config::ReflectorConfig>,
    /// Where mesh peers reach that reflector (§9.4): `host`, `host:port`
    /// or `[v6]:port`. `None` for the address the server sees it connect
    /// from, at the reflector's own port.
    pub advertise: Option<String>,
}

/// Default `max_pps`, as for the server.
pub const DEFAULT_MAX_PPS: u32 = 1_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    server: String,
    data_dir: String,
    max_pps: Option<i64>,
    trace_max_pps: Option<i64>,
    spool_max_mb: Option<i64>,
    spool_max_days: Option<i64>,
    #[serde(default)]
    allow: Vec<String>,
    reflector: Option<RawReflector>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReflector {
    listen: OneOrMany,
    max_pps: Option<i64>,
    per_source_pps: Option<i64>,
    #[serde(default)]
    allow: Vec<String>,
    advertise: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl AgentConfig {
    pub fn parse(src: &str) -> Result<AgentConfig, FedError> {
        let raw: Raw = toml::from_str(src).map_err(|e| FedError::Invalid(e.to_string()))?;
        if raw.data_dir.trim().is_empty() || raw.data_dir.contains('\0') {
            return Err(FedError::Invalid("data_dir must be a folder path".into()));
        }
        let max_pps = match raw.max_pps {
            None => DEFAULT_MAX_PPS,
            Some(n) => u32::try_from(n).ok().filter(|n| *n >= 1).ok_or_else(|| {
                FedError::Invalid("max_pps must be a whole number of 1 or more".into())
            })?,
        };
        let trace_max_pps = match raw.trace_max_pps {
            None => None,
            Some(n) => Some(
                u32::try_from(n)
                    .ok()
                    .filter(|n| (1..=100_000).contains(n))
                    .ok_or_else(|| {
                        FedError::Invalid(
                            "trace_max_pps must be a whole number from 1 to 100000".into(),
                        )
                    })?,
            ),
        };
        let mut spool = crate::spool::Limits::default();
        if let Some(mb) = raw.spool_max_mb {
            let mb = u64::try_from(mb)
                .ok()
                .filter(|mb| (1..=1 << 20).contains(mb))
                .ok_or_else(|| FedError::Invalid("spool_max_mb must be 1 to 1048576".into()))?;
            spool.max_bytes = mb * 1024 * 1024;
        }
        if let Some(days) = raw.spool_max_days {
            if !(1..=3650).contains(&days) {
                return Err(FedError::Invalid("spool_max_days must be 1 to 3650".into()));
            }
            spool.max_age_ms = days * 86_400_000;
        }
        let mut advertise = None;
        let reflector = match raw.reflector {
            None => None,
            Some(r) => {
                if let Some(a) = &r.advertise {
                    crate::mesh::parse_advertise(a)
                        .map_err(|e| FedError::Invalid(format!("[reflector]: {e}")))?;
                    advertise = Some(a.trim().to_string());
                }
                let listen = match r.listen {
                    OneOrMany::One(a) => vec![a],
                    OneOrMany::Many(v) => v,
                };
                Some(
                    rl_core::config::ReflectorConfig::from_parts(
                        &listen,
                        r.max_pps,
                        r.per_source_pps,
                        &r.allow,
                    )
                    .map_err(|e| FedError::Invalid(format!("[reflector]: {e}")))?,
                )
            }
        };
        Ok(AgentConfig {
            server: ServerAddr::parse(&raw.server)?,
            data_dir: PathBuf::from(raw.data_dir),
            max_pps,
            trace_max_pps,
            spool,
            allow: crate::allow::AllowList::parse(&raw.allow)?,
            reflector,
            advertise,
        })
    }

    pub fn load(path: &Path) -> Result<AgentConfig, FedError> {
        let src = std::fs::read_to_string(path)
            .map_err(FedError::io(format!("cannot read {}", path.display())))?;
        AgentConfig::parse(&src).map_err(|e| FedError::Invalid(format!("{}: {e}", path.display())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_minimal_agent_config() {
        let c =
            AgentConfig::parse("server = \"mon.example.be\"\ndata_dir = \"/var/lib/a\"\n").unwrap();
        assert_eq!(c.server.port, crate::DEFAULT_PORT);
        assert_eq!(c.data_dir, PathBuf::from("/var/lib/a"));
    }

    #[test]
    fn an_allow_list() {
        let c = AgentConfig::parse(
            "server = \"x\"\ndata_dir = \"d\"\nallow = [\"10.0.0.0/8\", \"tcp:443\"]\n",
        )
        .unwrap();
        assert!(!c.allow.is_empty());
        assert!(
            AgentConfig::parse("server = \"x\"\ndata_dir = \"d\"\nallow = [\"10.0.0.0/40\"]\n")
                .is_err()
        );
    }

    #[test]
    fn a_reflector() {
        let c = AgentConfig::parse(
            "server = \"x\"\ndata_dir = \"d\"\n[reflector]\nlisten = \"0.0.0.0\"\nmax_pps = 50\n",
        )
        .unwrap();
        let r = c.reflector.unwrap();
        assert_eq!(r.listen, ["0.0.0.0:862".parse().unwrap()]);
        assert_eq!((r.max_pps, r.per_source_pps), (50, 50));
        let c = AgentConfig::parse(
            "server = \"x\"\ndata_dir = \"d\"\n[reflector]\nlisten = [\"[::]:8620\", \"0.0.0.0:8620\"]\nallow = [\"10.0.0.0/8\"]\n",
        )
        .unwrap();
        assert_eq!(c.reflector.unwrap().listen.len(), 2);
        assert_eq!(c.advertise, None);
        let c = AgentConfig::parse(
            "server = \"x\"\ndata_dir = \"d\"\n[reflector]\nlisten = \"0.0.0.0\"\nadvertise = \"site.example.org:8620\"\n",
        )
        .unwrap();
        assert_eq!(c.advertise.as_deref(), Some("site.example.org:8620"));
        for bad in [
            "[reflector]\n",
            "[reflector]\nlisten = \"nowhere\"\n",
            "[reflector]\nlisten = \"0.0.0.0\"\nmax_pps = 0\n",
            "[reflector]\nlisten = \"0.0.0.0\"\nallow = [\"10.0.0.0/33\"]\n",
            "[reflector]\nlisten = \"0.0.0.0\"\nport = 1\n",
            "[reflector]\nlisten = \"0.0.0.0\"\nadvertise = \"x:0\"\n",
        ] {
            let src = format!("server = \"x\"\ndata_dir = \"d\"\n{bad}");
            assert!(AgentConfig::parse(&src).is_err(), "{bad}");
        }
    }

    #[test]
    fn mistakes_are_reported() {
        assert!(AgentConfig::parse("server = \"x\"\n").is_err());
        assert!(AgentConfig::parse("server = \"x\"\ndata_dir = \"d\"\ntargets = 1\n").is_err());
        assert!(AgentConfig::parse("server = \"x:0\"\ndata_dir = \"d\"\n").is_err());
        assert!(AgentConfig::parse("server = \"x\"\ndata_dir = \"\"\n").is_err());
        assert!(AgentConfig::parse("server = \"x\"\ndata_dir = \"d\"\nmax_pps = 0\n").is_err());
        let c = AgentConfig::parse("server = \"x\"\ndata_dir = \"d\"\nmax_pps = 50\n").unwrap();
        assert_eq!(c.max_pps, 50);
        assert_eq!(c.trace_max_pps, None);
        let c =
            AgentConfig::parse("server = \"x\"\ndata_dir = \"d\"\ntrace_max_pps = 40\n").unwrap();
        assert_eq!(c.trace_max_pps, Some(40));
        assert!(
            AgentConfig::parse("server = \"x\"\ndata_dir = \"d\"\ntrace_max_pps = 0\n").is_err()
        );
        assert!(
            AgentConfig::parse("server = \"x\"\ndata_dir = \"d\"\nspool_max_mb = 0\n").is_err()
        );
        assert!(
            AgentConfig::parse("server = \"x\"\ndata_dir = \"d\"\nspool_max_days = 0\n").is_err()
        );
        let c = AgentConfig::parse(
            "server = \"x\"\ndata_dir = \"d\"\nspool_max_mb = 8\nspool_max_days = 2\n",
        )
        .unwrap();
        assert_eq!(c.spool.max_bytes, 8 << 20);
        assert_eq!(c.spool.max_age_ms, 2 * 86_400_000);
    }
}
