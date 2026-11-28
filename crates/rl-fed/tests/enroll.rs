//! Enrollment and the agent stream over real TLS on loopback (§21.8
//! enrollment criteria).

use std::time::Duration;

use rl_fed::client::{self, Identity, Intro, ServerAddr};
use rl_fed::registry::{Registry, TOKEN_TTL_MS};
use rl_fed::server::{self, AgentEvent, AgentListener, ServerOptions};
use rl_fed::token::Token;

struct Lab {
    server_dir: tempfile::TempDir,
    listener: AgentListener,
    addr: ServerAddr,
}

async fn lab() -> Lab {
    lab_with(|_| {}).await
}

async fn lab_with(f: impl FnOnce(&mut ServerOptions)) -> Lab {
    let server_dir = tempfile::tempdir().unwrap();
    let mut opts = ServerOptions::new(
        "127.0.0.1:0".parse().unwrap(),
        server_dir.path().to_path_buf(),
        "9.9.9",
        "home",
    );
    opts.recheck = Duration::from_millis(100);
    f(&mut opts);
    let listener = server::bind(opts).await.unwrap();
    let addr = ServerAddr {
        host: "127.0.0.1".into(),
        port: listener.local_addr.port(),
    };
    Lab {
        server_dir,
        listener,
        addr,
    }
}

impl Lab {
    fn registry(&self) -> Registry {
        Registry::new(self.server_dir.path())
    }

    fn token(&self, name: &str) -> Token {
        let secret = self
            .registry()
            .add_token(name, TOKEN_TTL_MS, rl_fed::now_ms())
            .unwrap();
        Token {
            secret,
            ca_sha256: self.listener.ca_sha256,
        }
    }

    async fn next_event(&mut self) -> AgentEvent {
        tokio::time::timeout(Duration::from_secs(5), self.listener.events.recv())
            .await
            .expect("an event in time")
            .expect("events open")
    }
}

/// Read past the server's messages to the end of the stream.
async fn stream_end(s: &mut client::Session) -> Result<(), tonic::Status> {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match s.inbound.message().await {
                Ok(Some(_)) => {}
                Ok(None) => return Ok(()),
                Err(e) => return Err(e),
            }
        }
    })
    .await
    .expect("stream ends in time")
}

#[tokio::test]
async fn an_agent_enrolls_once_and_connects() {
    let mut lab = lab().await;
    let agent_dir = tempfile::tempdir().unwrap();
    let token = lab.token("plant-genk");
    let name = client::enroll(&lab.addr, &token, agent_dir.path(), "1.0.0")
        .await
        .unwrap();
    assert_eq!(name, "plant-genk");
    assert!(
        matches!(lab.next_event().await, AgentEvent::Enrolled { name, .. } if name == "plant-genk")
    );

    // The token is used up.
    let other = tempfile::tempdir().unwrap();
    let err = client::enroll(&lab.addr, &token, other.path(), "1.0.0")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("already used"), "{err}");

    let id = Identity::load(agent_dir.path()).unwrap();
    let s = client::connect(&lab.addr, &id, "1.0.0", Intro::default())
        .await
        .unwrap();
    assert_eq!(s.name, "plant-genk");
    assert_eq!(s.server_version, "9.9.9");
    loop {
        if let AgentEvent::Connected { name, version, .. } = lab.next_event().await {
            assert_eq!(name, "plant-genk");
            assert_eq!(version, "1.0.0");
            break;
        }
    }
}

#[tokio::test]
async fn a_token_for_another_ca_does_not_trust_the_server() {
    let lab = lab().await;
    let mut token = lab.token("a");
    token.ca_sha256[0] ^= 1;
    let d = tempfile::tempdir().unwrap();
    let err = client::enroll(&lab.addr, &token, d.path(), "1")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("does not match"), "{err}");
    // The token was not spent on the wrong server's behalf.
    assert_eq!(
        lab.registry()
            .pending_tokens(rl_fed::now_ms())
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn an_expired_token_is_refused() {
    let lab = lab().await;
    let secret = lab.registry().add_token("a", 1, 0).unwrap();
    let token = Token {
        secret,
        ca_sha256: lab.listener.ca_sha256,
    };
    let d = tempfile::tempdir().unwrap();
    assert!(
        client::enroll(&lab.addr, &token, d.path(), "1")
            .await
            .is_err()
    );
}

#[tokio::test]
async fn the_servers_own_vantage_name_is_refused() {
    let lab = lab().await;
    let token = lab.token("home");
    let d = tempfile::tempdir().unwrap();
    let err = client::enroll(&lab.addr, &token, d.path(), "1")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("own vantage"), "{err}");
}

#[tokio::test]
async fn revoking_ends_the_stream_and_refuses_reconnects() {
    let mut lab = lab().await;
    let d = tempfile::tempdir().unwrap();
    client::enroll(&lab.addr, &lab.token("a"), d.path(), "1")
        .await
        .unwrap();
    let id = Identity::load(d.path()).unwrap();
    let mut s = client::connect(&lab.addr, &id, "1", Intro::default())
        .await
        .unwrap();
    assert!(lab.registry().revoke("a", rl_fed::now_ms()).unwrap());
    let status = stream_end(&mut s).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    let err = client::connect(&lab.addr, &id, "1", Intro::default())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("revoked"), "{err}");
    loop {
        if let AgentEvent::Disconnected { name, reason, .. } = lab.next_event().await {
            assert_eq!(name, "a");
            assert!(reason.contains("revoked"), "{reason}");
            break;
        }
    }
}

#[tokio::test]
async fn enrolling_again_retires_the_old_certificate() {
    let lab = lab().await;
    let old = tempfile::tempdir().unwrap();
    let new = tempfile::tempdir().unwrap();
    client::enroll(&lab.addr, &lab.token("a"), old.path(), "1")
        .await
        .unwrap();
    let old_id = Identity::load(old.path()).unwrap();
    let mut s = client::connect(&lab.addr, &old_id, "1", Intro::default())
        .await
        .unwrap();
    client::enroll(&lab.addr, &lab.token("a"), new.path(), "1")
        .await
        .unwrap();
    let _ = stream_end(&mut s).await;
    assert!(
        client::connect(&lab.addr, &old_id, "1", Intro::default())
            .await
            .is_err()
    );
    let new_id = Identity::load(new.path()).unwrap();
    client::connect(&lab.addr, &new_id, "1", Intro::default())
        .await
        .unwrap();
}

#[tokio::test]
async fn a_second_connection_replaces_the_first() {
    let lab = lab().await;
    let d = tempfile::tempdir().unwrap();
    client::enroll(&lab.addr, &lab.token("a"), d.path(), "1")
        .await
        .unwrap();
    let id = Identity::load(d.path()).unwrap();
    let mut first = client::connect(&lab.addr, &id, "1", Intro::default())
        .await
        .unwrap();
    let _second = client::connect(&lab.addr, &id, "1", Intro::default())
        .await
        .unwrap();
    let end = stream_end(&mut first).await;
    assert_eq!(end.unwrap_err().code(), tonic::Code::Aborted);
}

#[tokio::test]
async fn a_certificate_from_another_server_is_refused() {
    let lab_a = lab().await;
    let lab_b = lab().await;
    let d = tempfile::tempdir().unwrap();
    client::enroll(&lab_a.addr, &lab_a.token("a"), d.path(), "1")
        .await
        .unwrap();
    let id = Identity::load(d.path()).unwrap();
    // The agent does not trust server B's CA, and B does not know the agent.
    assert!(
        client::connect(&lab_b.addr, &id, "1", Intro::default())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn an_unenrolled_agent_has_no_identity() {
    let d = tempfile::tempdir().unwrap();
    let err = Identity::load(d.path()).unwrap_err();
    assert!(err.to_string().contains("not enrolled"), "{err}");
}

fn spec() -> rl_fed::assign::Spec {
    rl_fed::assign::Spec {
        host: "192.0.2.1".into(),
        family: rl_core::config::Family::V4,
        schedule: rl_core::config::Schedule {
            step: Duration::from_secs(60),
            pings: 5,
            spread: Duration::from_secs(5),
            timeout: Duration::from_secs(1),
        },
        probe: rl_core::config::ProbeConfig::Tcp {
            port: 443,
            mode: rl_core::config::TcpMode::Connect,
        },
    }
}

fn round(seq: u64, series_id: u64) -> rl_fed::pb::Round {
    rl_fed::pb::Round {
        seq,
        series_id,
        ts_ms: 1_800_000_000_000,
        sent: 5,
        rtts_us: vec![100, 200],
        ..Default::default()
    }
}

#[tokio::test]
async fn an_agent_gets_its_assignments_and_its_rounds_are_acknowledged() {
    use rl_fed::pb::{agent_message, server_message};
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    let mut lab = lab_with(|o| {
        let mut a = rl_fed::assign::Assignments::default();
        a.insert("genk", vec![rl_fed::assign::assignment(5, "web", &spec())]);
        o.assignments = std::sync::Arc::new(a);
        o.rounds = Some(tx);
    })
    .await;
    let d = tempfile::tempdir().unwrap();
    client::enroll(&lab.addr, &lab.token("genk"), d.path(), "1")
        .await
        .unwrap();
    let id = Identity::load(d.path()).unwrap();
    let mut s = client::connect(&lab.addr, &id, "1", Intro::default())
        .await
        .unwrap();

    let msg = s.inbound.message().await.unwrap().unwrap();
    let Some(server_message::Msg::Config(snap)) = msg.msg else {
        panic!("{msg:?}")
    };
    assert_eq!(snap.assignments.len(), 1);
    assert_eq!(rl_fed::assign::spec(&snap.assignments[0]).unwrap(), spec());
    s.outbound
        .send(rl_fed::pb::AgentMessage {
            msg: Some(agent_message::Msg::Applied(rl_fed::pb::ConfigApplied {
                version: snap.version.clone(),
                refused: Vec::new(),
            })),
        })
        .await
        .unwrap();

    // One round of its own series, one of a series it does not have.
    s.outbound
        .send(rl_fed::pb::AgentMessage {
            msg: Some(agent_message::Msg::Results(rl_fed::pb::ResultBatch {
                rounds: vec![round(1, 5), round(2, 6)],
            })),
        })
        .await
        .unwrap();
    let batch = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(batch.agent, "genk");
    assert_eq!(batch.rounds.len(), 1);
    assert_eq!(batch.rounds[0].series_id, 5);
    batch.done.send(Ok(())).unwrap();
    let msg = tokio::time::timeout(Duration::from_secs(5), s.inbound.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        msg.msg,
        Some(server_message::Msg::Ack(rl_fed::pb::Ack { up_to_seq: 2 }))
    );
    let mut saw = (false, false);
    while saw != (true, true) {
        match lab.next_event().await {
            AgentEvent::Configured { series, .. } => {
                assert_eq!(series, 1);
                saw.0 = true;
            }
            AgentEvent::Dropped { rounds, .. } => {
                assert_eq!(rounds, 1);
                saw.1 = true;
            }
            _ => {}
        }
    }
}

fn trace_spec() -> rl_fed::assign::TraceSpec {
    rl_fed::assign::TraceSpec {
        host: "192.0.2.9".into(),
        family: rl_core::config::Family::V4,
        trace: rl_core::config::TraceConfig {
            mode: rl_core::config::TraceMode::Continuous,
            interval: Duration::from_millis(2500),
            max_ttl: 3,
            step: Duration::from_secs(60),
            hold: Duration::from_secs(600),
        },
    }
}

#[tokio::test]
async fn an_agent_gets_its_traces_and_its_sweeps_are_acknowledged() {
    use rl_fed::pb::{agent_message, server_message};
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    let mut lab = lab_with(|o| {
        let mut a = rl_fed::assign::Assignments::default();
        a.insert_with_traces(
            "edge",
            Vec::new(),
            vec![rl_fed::assign::trace_assignment(
                10,
                &[11, 12, 13],
                "gw",
                &trace_spec(),
            )],
        );
        o.assignments = std::sync::Arc::new(a);
        o.rounds = Some(tx);
    })
    .await;
    let d = tempfile::tempdir().unwrap();
    client::enroll(&lab.addr, &lab.token("edge"), d.path(), "1")
        .await
        .unwrap();
    let id = Identity::load(d.path()).unwrap();
    let intro = Intro {
        capabilities: vec!["icmp4".into(), "trace".into()],
        ..Intro::default()
    };
    let mut s = client::connect(&lab.addr, &id, "1", intro).await.unwrap();

    let msg = s.inbound.message().await.unwrap().unwrap();
    let Some(server_message::Msg::Config(snap)) = msg.msg else {
        panic!("{msg:?}")
    };
    assert!(snap.assignments.is_empty());
    assert_eq!(snap.traces.len(), 1);
    assert_eq!(snap.traces[0].hop_series, vec![11, 12, 13]);
    assert_eq!(
        rl_fed::assign::trace_spec(&snap.traces[0]).unwrap(),
        trace_spec()
    );
    s.outbound
        .send(rl_fed::pb::AgentMessage {
            msg: Some(agent_message::Msg::Applied(rl_fed::pb::ConfigApplied {
                version: snap.version.clone(),
                refused: Vec::new(),
            })),
        })
        .await
        .unwrap();

    // A sweep of the trace, then a round of its first hop series.
    let record = rl_store::trace::TraceRecord {
        ts_ms: 1_800_000_000_000,
        timing: None,
        hops: vec![
            rl_store::trace::TraceHop::TimeExceeded {
                from: "198.51.100.1".parse().unwrap(),
                rtt_us: 900,
            },
            rl_store::trace::TraceHop::Lost,
            rl_store::trace::TraceHop::Reply {
                from: "192.0.2.9".parse().unwrap(),
                rtt_us: 5000,
            },
        ],
    };
    let mut sweep = rl_fed::assign::sweep_to_wire(10, &record);
    sweep.seq = 1;
    s.outbound
        .send(rl_fed::pb::AgentMessage {
            msg: Some(agent_message::Msg::Results(rl_fed::pb::ResultBatch {
                rounds: vec![sweep, round(2, 11)],
            })),
        })
        .await
        .unwrap();
    let batch = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(batch.agent, "edge");
    assert_eq!(batch.rounds.len(), 2);
    assert_eq!(
        rl_fed::assign::sweep_from_wire(&batch.rounds[0]).unwrap(),
        record
    );
    assert_eq!(batch.rounds[1].series_id, 11);
    batch.done.send(Ok(())).unwrap();
    let msg = tokio::time::timeout(Duration::from_secs(5), s.inbound.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        msg.msg,
        Some(server_message::Msg::Ack(rl_fed::pb::Ack { up_to_seq: 2 }))
    );
    loop {
        if let AgentEvent::Configured { series, traces, .. } = lab.next_event().await {
            assert_eq!((series, traces), (0, 1));
            break;
        }
    }
}

#[tokio::test]
async fn an_agent_that_does_not_trace_gets_no_traces() {
    use rl_fed::pb::server_message;
    let lab = lab_with(|o| {
        let mut a = rl_fed::assign::Assignments::default();
        a.insert_with_traces(
            "old",
            vec![rl_fed::assign::assignment(5, "web", &spec())],
            vec![rl_fed::assign::trace_assignment(
                10,
                &[11, 12, 13],
                "gw",
                &trace_spec(),
            )],
        );
        o.assignments = std::sync::Arc::new(a);
    })
    .await;
    let d = tempfile::tempdir().unwrap();
    client::enroll(&lab.addr, &lab.token("old"), d.path(), "1")
        .await
        .unwrap();
    let id = Identity::load(d.path()).unwrap();
    let intro = Intro {
        capabilities: vec!["icmp4".into(), "tcp".into()],
        ..Intro::default()
    };
    let mut s = client::connect(&lab.addr, &id, "1", intro).await.unwrap();
    let msg = s.inbound.message().await.unwrap().unwrap();
    let Some(server_message::Msg::Config(snap)) = msg.msg else {
        panic!("{msg:?}")
    };
    assert_eq!(snap.assignments.len(), 1);
    assert!(snap.traces.is_empty());
}

#[tokio::test]
async fn an_agent_with_nothing_assigned_gets_an_empty_snapshot() {
    let lab = lab().await;
    let d = tempfile::tempdir().unwrap();
    client::enroll(&lab.addr, &lab.token("idle"), d.path(), "1")
        .await
        .unwrap();
    let id = Identity::load(d.path()).unwrap();
    let mut s = client::connect(&lab.addr, &id, "1", Intro::default())
        .await
        .unwrap();
    let msg = s.inbound.message().await.unwrap().unwrap();
    let Some(rl_fed::pb::server_message::Msg::Config(snap)) = msg.msg else {
        panic!("{msg:?}")
    };
    assert!(snap.assignments.is_empty());
}

/// Send rounds with these seqs (series 5) and wait for the Ack.
async fn send_rounds(s: &mut client::Session, seqs: std::ops::RangeInclusive<u64>) -> u64 {
    use rl_fed::pb::{agent_message, server_message};
    s.outbound
        .send(rl_fed::pb::AgentMessage {
            msg: Some(agent_message::Msg::Results(rl_fed::pb::ResultBatch {
                rounds: seqs.map(|q| round(q, 5)).collect(),
            })),
        })
        .await
        .unwrap();
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(5), s.inbound.message())
            .await
            .expect("an Ack in time")
            .unwrap()
            .unwrap();
        if let Some(server_message::Msg::Ack(a)) = msg.msg {
            return a.up_to_seq;
        }
    }
}

#[tokio::test]
async fn replayed_rounds_are_acknowledged_but_stored_once() {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<server::AgentRounds>(4);
    let lab = lab_with(|o| {
        let mut a = rl_fed::assign::Assignments::default();
        a.insert("genk", vec![rl_fed::assign::assignment(5, "web", &spec())]);
        o.assignments = std::sync::Arc::new(a);
        o.rounds = Some(tx);
    })
    .await;
    let stored = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u64>::new()));
    let s2 = stored.clone();
    tokio::spawn(async move {
        while let Some(b) = rx.recv().await {
            s2.lock().unwrap().extend(b.rounds.iter().map(|r| r.seq));
            let _ = b.done.send(Ok(()));
        }
    });
    let d = tempfile::tempdir().unwrap();
    client::enroll(&lab.addr, &lab.token("genk"), d.path(), "1")
        .await
        .unwrap();
    let id = Identity::load(d.path()).unwrap();
    let spool = |spool_id| Intro {
        spool_id,
        ..Intro::default()
    };

    let mut s = client::connect(&lab.addr, &id, "1", spool(42))
        .await
        .unwrap();
    assert_eq!(s.stored_seq, 0);
    assert_eq!(send_rounds(&mut s, 1..=3).await, 3);
    // The Ack for 3 was lost: the agent sends 2 to 5.
    assert_eq!(send_rounds(&mut s, 2..=5).await, 5);
    assert_eq!(*stored.lock().unwrap(), [1, 2, 3, 4, 5]);

    // After a reconnect the server says how far it got.
    drop(s);
    let mut s = client::connect(&lab.addr, &id, "1", spool(42))
        .await
        .unwrap();
    assert_eq!(s.stored_seq, 5);
    assert_eq!(send_rounds(&mut s, 1..=5).await, 5);
    assert_eq!(stored.lock().unwrap().len(), 5, "nothing stored twice");

    // A new spool (data_dir wiped) starts over at 1.
    drop(s);
    let mut s = client::connect(&lab.addr, &id, "1", spool(43))
        .await
        .unwrap();
    assert_eq!(s.stored_seq, 0);
    assert_eq!(send_rounds(&mut s, 1..=2).await, 2);
    assert_eq!(*stored.lock().unwrap(), [1, 2, 3, 4, 5, 1, 2]);
    let marks = std::fs::read_to_string(lab.server_dir.path().join("agents.json")).unwrap();
    assert!(marks.contains("\"000000000000002b\""), "{marks}");
}

/// Wait for an event that `f` picks, skipping others.
async fn event_where(lab: &mut Lab, f: impl Fn(&AgentEvent) -> bool) -> AgentEvent {
    loop {
        let e = lab.next_event().await;
        if f(&e) {
            return e;
        }
    }
}

#[tokio::test]
async fn status_clock_and_outages_are_tracked() {
    use rl_fed::pb::{agent_message, server_message};
    let mut lab = lab_with(|o| {
        o.clock_every = Duration::from_millis(50);
        o.down_after = Duration::from_millis(200);
    })
    .await;
    let d = tempfile::tempdir().unwrap();
    client::enroll(&lab.addr, &lab.token("genk"), d.path(), "1")
        .await
        .unwrap();
    let id = Identity::load(d.path()).unwrap();
    let intro = Intro {
        spool_id: 7,
        capabilities: vec!["tcp".into()],
        ..Intro::default()
    };
    let mut s = client::connect(&lab.addr, &id, "1", intro.clone())
        .await
        .unwrap();
    assert!(matches!(
        event_where(&mut lab, |e| matches!(e, AgentEvent::Up { .. })).await,
        AgentEvent::Up { .. }
    ));

    // Answer a clock probe as an agent 500 ms ahead.
    let probe = loop {
        let m = s.inbound.message().await.unwrap().unwrap();
        if let Some(server_message::Msg::Clock(p)) = m.msg {
            break p;
        }
    };
    let ahead = rl_fed::now_us() + 500_000;
    s.outbound
        .send(rl_fed::pb::AgentMessage {
            msg: Some(agent_message::Msg::Clock(rl_fed::pb::ClockReply {
                t1_us: probe.t1_us,
                t2_us: ahead,
                t3_us: ahead,
            })),
        })
        .await
        .unwrap();
    s.outbound
        .send(rl_fed::pb::AgentMessage {
            msg: Some(agent_message::Msg::Status(rl_fed::pb::AgentStatus {
                spool_bytes: 4096,
                spool_backlog: 3,
            })),
        })
        .await
        .unwrap();
    let e = event_where(&mut lab, |e| matches!(e, AgentEvent::ClockSkewed { .. })).await;
    let AgentEvent::ClockSkewed { offset_ms, .. } = e else {
        unreachable!()
    };
    assert!((400.0..600.0).contains(&offset_ms), "{offset_ms}");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let st = lab.listener.board.get("genk").unwrap();
    assert!(st.connected && st.clock_skewed);
    assert_eq!(st.capabilities, ["tcp"]);
    assert_eq!((st.spool_bytes, st.spool_backlog), (Some(4096), Some(3)));

    // Gone briefly: no event. Gone for longer: one.
    drop(s);
    let s = client::connect(&lab.addr, &id, "1", intro.clone())
        .await
        .unwrap();
    drop(s);
    let e = event_where(&mut lab, |e| {
        matches!(e, AgentEvent::Up { .. } | AgentEvent::Down { .. })
    })
    .await;
    assert!(matches!(e, AgentEvent::Down { .. }), "{e:?}");
    assert!(!lab.listener.board.get("genk").unwrap().connected);
    let _s = client::connect(&lab.addr, &id, "1", intro).await.unwrap();
    event_where(&mut lab, |e| matches!(e, AgentEvent::Up { .. })).await;
}

#[tokio::test]
async fn gaps_in_seqs_are_reported_as_lost_rounds() {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<server::AgentRounds>(4);
    let mut lab = lab_with(|o| {
        let mut a = rl_fed::assign::Assignments::default();
        a.insert("genk", vec![rl_fed::assign::assignment(5, "web", &spec())]);
        o.assignments = std::sync::Arc::new(a);
        o.rounds = Some(tx);
    })
    .await;
    tokio::spawn(async move {
        while let Some(b) = rx.recv().await {
            let _ = b.done.send(Ok(()));
        }
    });
    let d = tempfile::tempdir().unwrap();
    client::enroll(&lab.addr, &lab.token("genk"), d.path(), "1")
        .await
        .unwrap();
    let id = Identity::load(d.path()).unwrap();
    let mut s = client::connect(&lab.addr, &id, "1", Intro::default())
        .await
        .unwrap();
    assert_eq!(send_rounds(&mut s, 1..=2).await, 2);
    assert_eq!(send_rounds(&mut s, 10..=11).await, 11);
    let e = event_where(&mut lab, |e| matches!(e, AgentEvent::RoundsLost { .. })).await;
    assert_eq!(
        e,
        AgentEvent::RoundsLost {
            name: "genk".into(),
            rounds: 7
        }
    );
    assert_eq!(lab.listener.board.get("genk").unwrap().rounds_lost, 7);
}

#[tokio::test]
async fn a_revoked_agent_is_an_event_once() {
    let mut lab = lab().await;
    let d = tempfile::tempdir().unwrap();
    client::enroll(&lab.addr, &lab.token("genk"), d.path(), "1")
        .await
        .unwrap();
    let id = Identity::load(d.path()).unwrap();
    let _s = client::connect(&lab.addr, &id, "1", Intro::default())
        .await
        .unwrap();
    lab.registry().revoke("genk", rl_fed::now_ms()).unwrap();
    event_where(&mut lab, |e| matches!(e, AgentEvent::Revoked { .. })).await;
    assert!(
        client::connect(&lab.addr, &id, "1", Intro::default())
            .await
            .is_err()
    );
    // Refused again: no second event, and no "disconnected" either.
    tokio::time::sleep(Duration::from_millis(300)).await;
    while let Ok(e) = lab.listener.events.try_recv() {
        assert!(
            !matches!(e, AgentEvent::Revoked { .. } | AgentEvent::Down { .. }),
            "{e:?}"
        );
    }
}

#[tokio::test]
async fn the_server_tells_a_connected_agent_to_run_an_on_alert_trace() {
    use rl_fed::pb::server_message;
    let lab = lab().await;
    let d = tempfile::tempdir().unwrap();
    client::enroll(&lab.addr, &lab.token("edge"), d.path(), "1")
        .await
        .unwrap();
    let id = Identity::load(d.path()).unwrap();
    assert!(!lab.listener.control.trace_run("edge", 10, 300_000));
    let mut s = client::connect(&lab.addr, &id, "1", Intro::default())
        .await
        .unwrap();
    let msg = s.inbound.message().await.unwrap().unwrap();
    assert!(
        matches!(msg.msg, Some(server_message::Msg::Config(_))),
        "{msg:?}"
    );
    assert!(lab.listener.control.trace_run("edge", 10, 300_000));
    assert!(!lab.listener.control.trace_run("other", 10, 300_000));
    let msg = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let m = s.inbound.message().await.unwrap().unwrap();
            if let Some(server_message::Msg::TraceRun(r)) = m.msg {
                return r;
            }
        }
    })
    .await
    .expect("the TraceRun in time");
    assert_eq!((msg.raw_series, msg.for_ms), (10, 300_000));
}
