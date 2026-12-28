//! Agent meshes (§9.4) over real TLS on loopback, with simulated agents:
//! every ordered pair is assigned once both agents are known, an agent
//! that connects later joins every peer's snapshot, and a revoked one
//! leaves them, each within one new snapshot.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use rl_core::config::{Family, ProbeConfig, Schedule, UdpConfig, UdpMode};
use rl_fed::assign::{Assignments, MeshPair, Spec};
use rl_fed::client::{self, Identity, Intro, ServerAddr, Session};
use rl_fed::pb::{self, server_message};
use rl_fed::registry::{Registry, TOKEN_TTL_MS};
use rl_fed::server::{self, AgentEvent, AgentListener, ServerOptions};
use rl_fed::token::Token;

const AGENTS: usize = 5;

fn name(i: usize) -> String {
    format!("site-{i}")
}

/// Pair i → j's series.
fn series(i: usize, j: usize) -> u64 {
    (100 + i * 10 + j) as u64
}

fn reflector_port(i: usize) -> u16 {
    8620 + i as u16
}

fn pairs() -> Vec<MeshPair> {
    let spec = Spec {
        host: "placeholder".into(),
        family: Family::V4,
        schedule: Schedule {
            step: Duration::from_secs(60),
            pings: 10,
            spread: Duration::from_secs(10),
            timeout: Duration::from_secs(2),
        },
        probe: ProbeConfig::Udp(UdpConfig {
            port: 862,
            mode: UdpMode::Reflector,
            dscp: 46,
            payload_size: 56,
        }),
    };
    let mut out = Vec::new();
    for i in 0..AGENTS {
        for j in (0..AGENTS).filter(|&j| j != i) {
            out.push(MeshPair {
                series_id: series(i, j),
                agent: name(i),
                peer: name(j),
                target: rl_fed::mesh::target_name("wan", &name(j)),
                spec: spec.clone(),
            });
        }
    }
    out
}

struct Lab {
    server_dir: tempfile::TempDir,
    listener: AgentListener,
    addr: ServerAddr,
    agent_dirs: Vec<tempfile::TempDir>,
}

impl Lab {
    async fn new() -> Lab {
        let server_dir = tempfile::tempdir().unwrap();
        let mut opts = ServerOptions::new(
            "127.0.0.1:0".parse().unwrap(),
            server_dir.path().to_path_buf(),
            "9.9.9",
            "home",
        );
        opts.recheck = Duration::from_millis(100);
        opts.mesh_settle = Duration::from_millis(100);
        let mut a = Assignments::default();
        a.add_mesh(pairs());
        opts.assignments = Arc::new(a);
        let listener = server::bind(opts).await.unwrap();
        let addr = ServerAddr {
            host: "127.0.0.1".into(),
            port: listener.local_addr.port(),
        };
        let mut lab = Lab {
            server_dir,
            listener,
            addr,
            agent_dirs: Vec::new(),
        };
        for i in 0..AGENTS {
            let d = tempfile::tempdir().unwrap();
            let secret = Registry::new(lab.server_dir.path())
                .add_token(&name(i), TOKEN_TTL_MS, rl_fed::now_ms())
                .unwrap();
            let token = Token {
                secret,
                ca_sha256: lab.listener.ca_sha256,
            };
            client::enroll(&lab.addr, &token, d.path(), "1")
                .await
                .unwrap();
            lab.agent_dirs.push(d);
        }
        lab
    }

    /// Connect agent `i`, saying where its reflector listens.
    async fn connect(&self, i: usize) -> Session {
        let id = Identity::load(self.agent_dirs[i].path()).unwrap();
        let intro = Intro {
            capabilities: vec!["udp".into()],
            reflector: Some(pb::ReflectorInfo {
                port: u32::from(reflector_port(i)),
                advertise: String::new(),
            }),
            ..Intro::default()
        };
        client::connect(&self.addr, &id, "1", intro).await.unwrap()
    }
}

/// The mesh pairs of a snapshot: peer index → port, all at 127.0.0.1.
fn peers_of(snap: &pb::ConfigSnapshot, i: usize) -> BTreeMap<usize, u16> {
    snap.assignments
        .iter()
        .map(|a| {
            let spec = rl_fed::assign::spec(a).unwrap();
            let j = (0..AGENTS)
                .find(|&j| a.series_id == series(i, j))
                .expect("a series of this agent");
            assert_eq!(a.target, format!("mesh:wan/{}", name(j)));
            assert_eq!(spec.host, "127.0.0.1");
            let ProbeConfig::Udp(u) = spec.probe else {
                panic!("{:?}", spec.probe)
            };
            assert_eq!(u.dscp, 46);
            (j, u.port)
        })
        .collect()
}

fn expected(i: usize, connected: &[usize]) -> BTreeMap<usize, u16> {
    connected
        .iter()
        .filter(|&&j| j != i)
        .map(|&j| (j, reflector_port(j)))
        .collect()
}

/// Read snapshots until one has exactly the pairs `want`; how many
/// snapshots that took.
async fn until_pairs(s: &mut Session, i: usize, want: &BTreeMap<usize, u16>) -> usize {
    let mut seen = Vec::new();
    let r = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let msg = s.inbound.message().await.unwrap().unwrap();
            if let Some(server_message::Msg::Config(snap)) = msg.msg {
                let got = peers_of(&snap, i);
                seen.push(got.clone());
                if &got == want {
                    return seen.len();
                }
            }
        }
    })
    .await;
    r.unwrap_or_else(|_| panic!("{}: wanted {want:?}, got {seen:?}", name(i)))
}

#[tokio::test]
async fn mesh_pairs_follow_the_agents() {
    let mut lab = Lab::new().await;
    let first: Vec<usize> = (0..AGENTS - 1).collect();
    let mut sessions = Vec::new();
    for &i in &first {
        sessions.push(lab.connect(i).await);
    }
    // Once they are all in, each measures every other one that is: the
    // last one's peers are all known from its first snapshot.
    for (k, s) in sessions.iter_mut().enumerate() {
        until_pairs(s, k, &expected(k, &first)).await;
    }

    // The last agent connects: it gets every peer at once, and each of the
    // others gets it in one new snapshot.
    let last = AGENTS - 1;
    let all: Vec<usize> = (0..AGENTS).collect();
    let mut late = lab.connect(last).await;
    assert_eq!(until_pairs(&mut late, last, &expected(last, &all)).await, 1);
    for (k, s) in sessions.iter_mut().enumerate() {
        assert_eq!(until_pairs(s, k, &expected(k, &all)).await, 1);
    }
    // Every ordered pair: n × (n − 1).
    let total: usize = all.iter().map(|&i| expected(i, &all).len()).sum();
    assert_eq!(total, AGENTS * (AGENTS - 1));

    // Revoked in the web UI: the others drop it in one new snapshot.
    Registry::new(lab.server_dir.path())
        .revoke(&name(last), rl_fed::now_ms())
        .unwrap();
    lab.listener.control.revoked(&name(last));
    for (k, s) in sessions.iter_mut().enumerate() {
        assert_eq!(until_pairs(s, k, &expected(k, &first)).await, 1);
    }
    // The events say where each agent is measured, and when one leaves.
    let mut moved = Vec::new();
    while let Ok(Some(e)) =
        tokio::time::timeout(Duration::from_millis(500), lab.listener.events.recv()).await
    {
        if let AgentEvent::MeshMoved { name, to, .. } = e {
            moved.push((name, to));
        }
    }
    for i in 0..AGENTS {
        assert!(
            moved
                .iter()
                .any(|(n, to)| n == &name(i) && to.starts_with("127.0.0.1:")),
            "{moved:?}"
        );
    }
    assert!(
        moved
            .iter()
            .any(|(n, to)| n == &name(last) && to.contains("revoked")),
        "{moved:?}"
    );
}

#[tokio::test]
async fn a_peer_without_a_reflector_is_refused_with_why() {
    let lab = Lab::new().await;
    let mut a = lab.connect(0).await;
    let id = Identity::load(lab.agent_dirs[1].path()).unwrap();
    // Agent 1 runs no reflector.
    let _b = client::connect(&lab.addr, &id, "1", Intro::default())
        .await
        .unwrap();
    // Agent 0 measures nobody, and the board says why for each pair.
    until_pairs(&mut a, 0, &BTreeMap::new()).await;
    let why = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let refused = lab
                .listener
                .board
                .get(&name(0))
                .map(|s| s.refused)
                .unwrap_or_default();
            if let Some((_, why)) = refused.iter().find(|(id, _)| *id == series(0, 1)) {
                if why.contains("no reflector") {
                    return refused;
                }
            }
            // The board learns refusals from the agent's Applied.
            let _ = a
                .outbound
                .send(pb::AgentMessage {
                    msg: Some(pb::agent_message::Msg::Applied(pb::ConfigApplied {
                        version: rl_fed::assign::snapshot(Vec::new()).version,
                        refused: Vec::new(),
                    })),
                })
                .await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("refusals on the board");
    assert!(
        why.iter()
            .any(|(id, w)| *id == series(0, 2) && w.contains("has not connected")),
        "{why:?}"
    );
}
