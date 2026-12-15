//! Agent-to-agent meshes (architecture doc §9.4, §21.11): every ordered
//! pair of agents in a mesh measures the other's TWAMP-Light reflector.
//!
//! A pair's series is fixed when the server starts; where the peer is
//! comes from the peer itself. The [`Book`] keeps what each agent said in
//! its Hello (its reflector's port and `advertise`) and the address the
//! server sees it connect from, and [`crate::assign::Assignments`] fills
//! the pair in from it whenever a snapshot is made.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};

use rl_core::config::Family;

use crate::pb;

/// Most agents in one mesh: 50 agents are 2,450 ordered pairs.
pub const MAX_MESH_AGENTS: usize = 50;

/// The series name of the pair that measures `peer` in mesh `mesh`.
pub fn target_name(mesh: &str, peer: &str) -> String {
    format!("mesh:{mesh}/{peer}")
}

/// The mesh and peer of a series name made by [`target_name`].
pub fn parse_target(target: &str) -> Option<(&str, &str)> {
    let rest = target.strip_prefix("mesh:")?;
    let (mesh, peer) = rest.split_once('/')?;
    (!mesh.is_empty() && !peer.is_empty()).then_some((mesh, peer))
}

/// `reflector.advertise`: a host name or address, with an optional port
/// (`host:port`, `[v6]:port`). A bare IPv6 address takes no port.
pub fn parse_advertise(s: &str) -> Result<(String, Option<u16>), String> {
    let t = s.trim();
    let bad = || {
        format!(
            "advertise {s:?}: give a host name or address, optionally with a port, \
             such as \"203.0.113.5\", \"site.example.org:8620\" or \"[2001:db8::5]:862\""
        )
    };
    if t.is_empty() {
        return Err(bad());
    }
    if let Ok(ip) = t.parse::<IpAddr>() {
        return Ok((ip.to_string(), None));
    }
    if let Some(rest) = t.strip_prefix('[') {
        let (ip, after) = rest.split_once(']').ok_or_else(bad)?;
        let ip: std::net::Ipv6Addr = ip.parse().map_err(|_| bad())?;
        let port = match after {
            "" => None,
            p => Some(port_of(p.strip_prefix(':').ok_or_else(bad)?).ok_or_else(bad)?),
        };
        return Ok((ip.to_string(), port));
    }
    let (host, port) = match t.rsplit_once(':') {
        Some((h, p)) => (h, Some(port_of(p).ok_or_else(bad)?)),
        None => (t, None),
    };
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return Ok((ip.to_string(), port));
    }
    if !valid_host_name(host) {
        return Err(bad());
    }
    Ok((host.to_ascii_lowercase(), port))
}

fn port_of(p: &str) -> Option<u16> {
    p.parse::<u16>().ok().filter(|&p| p > 0)
}

fn valid_host_name(h: &str) -> bool {
    let h = h.strip_suffix('.').unwrap_or(h);
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Where a peer's reflector is, as a pair measures it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// Host name or address literal.
    pub host: String,
    pub port: u16,
    /// From the peer's `advertise` rather than the address it connects
    /// from.
    pub advertised: bool,
}

impl std::fmt::Display for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)?;
        } else {
            write!(f, "{}:{}", self.host, self.port)?;
        }
        f.write_str(if self.advertised {
            " (advertised)"
        } else {
            " (where it connects from)"
        })
    }
}

/// A parsed `advertise`: host, and port if given.
type Advertised = (String, Option<u16>);

#[derive(Debug, Clone, Default)]
struct Peer {
    /// What its last Hello said: the reflector's port and `advertise`.
    /// `None` when it runs no reflector.
    reflector: Option<(u16, Option<Advertised>)>,
    /// Where it last connected from.
    seen: Option<IpAddr>,
    /// Its `advertise` could not be read.
    bad_advertise: Option<String>,
    revoked: bool,
}

/// What the server knows about where each agent's reflector is. Kept in
/// memory: an agent's address is known again once it reconnects after a
/// server restart.
#[derive(Debug, Default)]
pub struct Book {
    peers: Mutex<HashMap<String, Peer>>,
}

/// A peer's place before and after a change, as people read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Moved {
    pub from: String,
    pub to: String,
}

impl Book {
    fn with<T>(&self, f: impl FnOnce(&mut HashMap<String, Peer>) -> T) -> T {
        f(&mut self.peers.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// An agent connected from `seen` and said `reflector` in its Hello.
    /// Returns the change of its place, if it moved.
    pub fn connected(
        &self,
        name: &str,
        seen: IpAddr,
        reflector: Option<&pb::ReflectorInfo>,
    ) -> Option<Moved> {
        self.with(|peers| {
            let before = describe(peers.get(name));
            let p = peers.entry(name.to_string()).or_default();
            p.seen = Some(seen.to_canonical());
            p.revoked = false;
            p.bad_advertise = None;
            p.reflector = reflector.and_then(|r| {
                let port = u16::try_from(r.port).ok().filter(|&p| p > 0)?;
                let adv = match r.advertise.trim() {
                    "" => None,
                    a => match parse_advertise(a) {
                        Ok(x) => Some(x),
                        Err(e) => {
                            p.bad_advertise = Some(e);
                            None
                        }
                    },
                };
                Some((port, adv))
            });
            let after = describe(Some(p));
            (before != after).then_some(Moved {
                from: before,
                to: after,
            })
        })
    }

    /// The agent was revoked: pairs to it end. Whether that is news.
    pub fn revoked(&self, name: &str) -> bool {
        self.with(|peers| {
            let p = peers.entry(name.to_string()).or_default();
            !std::mem::replace(&mut p.revoked, true)
        })
    }

    /// Where `name`'s reflector is for a pair of `family`, or why it
    /// cannot be measured now.
    pub fn place(&self, name: &str, family: Family) -> Result<Place, String> {
        self.with(|peers| place_of(name, peers.get(name), family))
    }
}

fn place_of(name: &str, p: Option<&Peer>, family: Family) -> Result<Place, String> {
    let Some(p) = p else {
        return Err(format!(
            "{name} has not connected since the server started, so where it is is not known yet"
        ));
    };
    if p.revoked {
        return Err(format!("{name} is revoked"));
    }
    if let Some(e) = &p.bad_advertise {
        return Err(format!("{name}'s reflector: {e}"));
    }
    let Some((port, adv)) = &p.reflector else {
        return Err(format!(
            "{name} runs no reflector (add [reflector] to its agent.toml)"
        ));
    };
    let (host, port, advertised) = match adv {
        Some((h, pt)) => (h.clone(), pt.unwrap_or(*port), true),
        None => match p.seen {
            Some(ip) => (ip.to_string(), *port, false),
            None => return Err(format!("{name}'s address is not known")),
        },
    };
    if let Ok(ip) = host.parse::<IpAddr>() {
        let fits = match family {
            Family::V4 => ip.is_ipv4(),
            Family::V6 => ip.is_ipv6(),
            _ => true,
        };
        if !fits {
            return Err(format!(
                "{name} is at {host}, not an {} address; set reflector.advertise on {name}",
                if family == Family::V6 { "IPv6" } else { "IPv4" }
            ));
        }
    }
    Ok(Place {
        host,
        port,
        advertised,
    })
}

/// A peer's place for people, or why it has none; v4 and v6 alike.
fn describe(p: Option<&Peer>) -> String {
    match p {
        None => "unknown".to_string(),
        Some(p) => match place_of("the agent", Some(p), Family::PreferV6) {
            Ok(place) => place.to_string(),
            Err(why) => why,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(port: u32, adv: &str) -> pb::ReflectorInfo {
        pb::ReflectorInfo {
            port,
            advertise: adv.to_string(),
        }
    }

    #[test]
    fn advertise_takes_a_host_and_maybe_a_port() {
        let ok = |s: &str| parse_advertise(s).unwrap();
        assert_eq!(ok("203.0.113.5"), ("203.0.113.5".into(), None));
        assert_eq!(ok("203.0.113.5:8620"), ("203.0.113.5".into(), Some(8620)));
        assert_eq!(ok("2001:db8::5"), ("2001:db8::5".into(), None));
        assert_eq!(ok("[2001:db8::5]:862"), ("2001:db8::5".into(), Some(862)));
        assert_eq!(ok("[2001:db8::5]"), ("2001:db8::5".into(), None));
        assert_eq!(ok("Site.Example.org"), ("site.example.org".into(), None));
        assert_eq!(ok("gw-1.example:9"), ("gw-1.example".into(), Some(9)));
        for bad in [
            "",
            "host:0",
            "host:70000",
            "[2001:db8::5]862",
            "[nope]:1",
            "-bad.example",
            "a b",
            "udp://x",
        ] {
            assert!(parse_advertise(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn target_names_round_trip() {
        let t = target_name("wan", "genk");
        assert_eq!(t, "mesh:wan/genk");
        assert_eq!(parse_target(&t), Some(("wan", "genk")));
        assert_eq!(parse_target("gw"), None);
        assert_eq!(parse_target("mesh:/x"), None);
    }

    #[test]
    fn a_peer_is_where_it_advertises_or_connects_from() {
        let book = Book::default();
        let v4: IpAddr = "198.51.100.7".parse().unwrap();
        assert!(
            book.place("genk", Family::V4)
                .unwrap_err()
                .contains("not connected")
        );
        // No reflector: nothing to measure.
        assert!(book.connected("genk", v4, None).is_some());
        assert!(
            book.place("genk", Family::V4)
                .unwrap_err()
                .contains("no reflector")
        );
        let moved = book.connected("genk", v4, Some(&info(862, ""))).unwrap();
        assert_eq!(moved.to, "198.51.100.7:862 (where it connects from)");
        assert_eq!(
            book.place("genk", Family::V4).unwrap(),
            Place {
                host: "198.51.100.7".into(),
                port: 862,
                advertised: false
            }
        );
        // The same again is no news.
        assert_eq!(book.connected("genk", v4, Some(&info(862, ""))), None);
        // An IPv4 address does not serve a v6 mesh.
        assert!(book.place("genk", Family::V6).unwrap_err().contains("IPv6"));
        // An advertised place wins, its port too.
        let moved = book
            .connected("genk", v4, Some(&info(862, "[2001:db8::5]:8620")))
            .unwrap();
        assert_eq!(moved.to, "[2001:db8::5]:8620 (advertised)");
        assert_eq!(book.place("genk", Family::V6).unwrap().port, 8620);
        // A v4-mapped address counts as IPv4.
        let mapped: IpAddr = "::ffff:198.51.100.8".parse().unwrap();
        book.connected("gent", mapped, Some(&info(9000, "")));
        assert_eq!(book.place("gent", Family::V4).unwrap().host, "198.51.100.8");
        // Revoked: no pairs until it enrolls and connects again.
        assert!(book.revoked("gent"));
        assert!(!book.revoked("gent"));
        assert!(
            book.place("gent", Family::V4)
                .unwrap_err()
                .contains("revoked")
        );
        book.connected("gent", mapped, Some(&info(9000, "")));
        assert!(book.place("gent", Family::V4).is_ok());
        // A bad advertise says why.
        book.connected("hasselt", v4, Some(&info(862, "not a host!")));
        assert!(
            book.place("hasselt", Family::V4)
                .unwrap_err()
                .contains("advertise")
        );
    }
}
