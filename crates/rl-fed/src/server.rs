//! The server side of the agent link: `listen_agents` (§21.7 G2–G4).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::Connected;
use tonic::{Request, Response, Status, Streaming};

use crate::assign::Assignments;
use crate::ca::Ca;
use crate::pb::agent_server::{Agent, AgentServer};
use crate::pb::{self, AgentMessage, EnrollRequest, EnrollResponse, ServerMessage};
use crate::registry::{AgentRecord, Registry};
use crate::seen::Seen;
use crate::status::{Board, Change};
use crate::{FedError, tls};

/// How the agent listener is set up.
#[derive(Debug, Clone)]
pub struct ServerOptions {
    pub listen: SocketAddr,
    pub data_dir: PathBuf,
    /// This server's version, sent to agents.
    pub version: String,
    /// The server's own vantage name: no agent may use it.
    pub own_vantage: String,
    /// How often a connected agent's record is checked for revocation.
    pub recheck: Duration,
    /// How long a new stream may take to say Hello.
    pub hello_timeout: Duration,
    /// What each agent measures.
    pub assignments: Arc<Assignments>,
    /// Where rounds from agents go; `None` drops them (tests).
    pub rounds: Option<mpsc::Sender<AgentRounds>>,
    /// Where agents' health snapshots go; `None` drops them.
    pub health: Option<mpsc::Sender<AgentHealth>>,
    /// How often each agent's clock is sampled (§21.7 G10).
    pub clock_every: Duration,
    /// How long an agent may be gone before that is an event (G11).
    pub down_after: Duration,
    /// How long mesh changes settle before agents get new snapshots
    /// (§9.4), so that agents reconnecting together after a server restart
    /// cause one new snapshot each, not one per peer.
    pub mesh_settle: Duration,
}

/// An agent's health snapshot (rl_store::HealthSample as JSON).
#[derive(Debug)]
pub struct AgentHealth {
    pub agent: String,
    pub sample_json: Vec<u8>,
}

/// Rounds from one agent, for the store. Answer on `done` once they are
/// stored and synced to disk (`Ok`), or with why not; the agent gets an
/// Ack only for `Ok`.
#[derive(Debug)]
pub struct AgentRounds {
    pub agent: String,
    /// Rounds of the agent's own series only.
    pub rounds: Vec<pb::Round>,
    pub done: tokio::sync::oneshot::Sender<Result<(), String>>,
}

impl ServerOptions {
    pub fn new(listen: SocketAddr, data_dir: PathBuf, version: &str, own_vantage: &str) -> Self {
        ServerOptions {
            listen,
            data_dir,
            version: version.to_string(),
            own_vantage: own_vantage.to_string(),
            recheck: Duration::from_secs(10),
            hello_timeout: Duration::from_secs(30),
            assignments: Arc::new(Assignments::default()),
            rounds: None,
            health: None,
            clock_every: Duration::from_secs(30),
            down_after: Duration::from_secs(60),
            mesh_settle: Duration::from_secs(2),
        }
    }
}

/// Things worth a line in the server's log. Those [`AgentEvent::is_event`]
/// says also go to the event log and outputs (§21.7 G11).
#[derive(Debug, Clone, PartialEq)]
pub enum AgentEvent {
    Enrolled {
        name: String,
        addr: SocketAddr,
        version: String,
    },
    Connected {
        name: String,
        addr: SocketAddr,
        version: String,
        os: String,
    },
    Disconnected {
        name: String,
        addr: SocketAddr,
        reason: String,
    },
    /// An agent or would-be agent was turned away.
    Refused { addr: SocketAddr, reason: String },
    /// An agent took its configuration.
    Configured {
        name: String,
        series: usize,
        /// Paths it traces (§21.9 P10).
        traces: usize,
        /// Series (and traces, by raw series) it will not measure, with why.
        refused: Vec<(u64, String)>,
    },
    /// Rounds an agent sent that could not be taken (counted per batch).
    Dropped {
        name: String,
        rounds: usize,
        reason: String,
    },
    /// Connected for the first time since the server started, or again
    /// after an outage that was reported.
    Up { name: String, addr: SocketAddr },
    /// Gone for longer than `down_after`, since `since_ms`.
    Down { name: String, since_ms: i64 },
    /// Turned away or dropped because it was revoked.
    Revoked { name: String },
    /// Its clock is off by more than 100 ms (agent minus server).
    ClockSkewed { name: String, offset_ms: f64 },
    /// Back within 100 ms.
    ClockOk { name: String, offset_ms: f64 },
    /// Rounds it measured that never arrived: its spool dropped them.
    RoundsLost { name: String, rounds: u64 },
    /// Where mesh peers measure its reflector changed (§9.4): it moved,
    /// started or stopped running a reflector, or was revoked.
    MeshMoved {
        name: String,
        from: String,
        to: String,
    },
}

impl AgentEvent {
    /// Whether this goes to the event log, not only the server's log.
    pub fn is_event(&self) -> bool {
        matches!(
            self,
            AgentEvent::Enrolled { .. }
                | AgentEvent::Up { .. }
                | AgentEvent::Down { .. }
                | AgentEvent::Revoked { .. }
                | AgentEvent::ClockSkewed { .. }
                | AgentEvent::ClockOk { .. }
                | AgentEvent::RoundsLost { .. }
                | AgentEvent::MeshMoved { .. }
        )
    }

    /// The agent it is about, if known.
    pub fn agent(&self) -> Option<&str> {
        match self {
            AgentEvent::Refused { .. } => None,
            AgentEvent::Enrolled { name, .. }
            | AgentEvent::Connected { name, .. }
            | AgentEvent::Disconnected { name, .. }
            | AgentEvent::Configured { name, .. }
            | AgentEvent::Dropped { name, .. }
            | AgentEvent::Up { name, .. }
            | AgentEvent::Down { name, .. }
            | AgentEvent::Revoked { name }
            | AgentEvent::ClockSkewed { name, .. }
            | AgentEvent::ClockOk { name, .. }
            | AgentEvent::RoundsLost { name, .. }
            | AgentEvent::MeshMoved { name, .. } => Some(name),
        }
    }
}

impl std::fmt::Display for AgentEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AgentEvent::Enrolled {
                name,
                addr,
                version,
            } => write!(f, "agent {name} enrolled from {addr} (version {version})"),
            AgentEvent::Connected {
                name,
                addr,
                version,
                os,
            } => write!(
                f,
                "agent {name} connected from {addr} (version {version}, {os})"
            ),
            AgentEvent::Disconnected { name, addr, reason } => {
                write!(f, "agent {name} at {addr} disconnected: {reason}")
            }
            AgentEvent::Refused { addr, reason } => write!(f, "refused {addr}: {reason}"),
            AgentEvent::Configured {
                name,
                series,
                traces,
                refused,
            } => {
                write!(f, "agent {name} measures {series} series")?;
                match traces {
                    0 => {}
                    1 => write!(f, " and traces 1 path")?,
                    n => write!(f, " and traces {n} paths")?,
                }
                for (id, why) in refused {
                    write!(f, "; refused series {id}: {why}")?;
                }
                Ok(())
            }
            AgentEvent::Dropped {
                name,
                rounds,
                reason,
            } => write!(f, "agent {name}: dropped {rounds} round(s): {reason}"),
            AgentEvent::Up { name, addr } => write!(f, "agent {name} is connected (from {addr})"),
            AgentEvent::Down { name, .. } => write!(f, "agent {name} is disconnected"),
            AgentEvent::Revoked { name } => write!(f, "agent {name} is revoked"),
            AgentEvent::ClockSkewed { name, offset_ms } => write!(
                f,
                "agent {name}: clock is off by {offset_ms:+.0} ms (more than 100 ms)"
            ),
            AgentEvent::ClockOk { name, offset_ms } => {
                write!(
                    f,
                    "agent {name}: clock is back within 100 ms ({offset_ms:+.0} ms)"
                )
            }
            AgentEvent::RoundsLost { name, rounds } => write!(
                f,
                "agent {name}: {rounds} round(s) were lost (its spool was full or they were too old)"
            ),
            AgentEvent::MeshMoved { name, to, .. } => {
                write!(f, "agent {name}: mesh peers now measure it at {to}")
            }
        }
    }
}

/// A running agent listener.
#[derive(Debug)]
pub struct AgentListener {
    pub local_addr: SocketAddr,
    /// SHA-256 of the CA certificate (what tokens carry).
    pub ca_sha256: [u8; 32],
    pub events: mpsc::Receiver<AgentEvent>,
    /// Each agent's state now.
    pub board: Arc<Board>,
    /// Problems found at start-up that did not stop it, for the log.
    pub notes: Vec<String>,
    /// Messages to connected agents.
    pub control: AgentControl,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl AgentListener {
    /// Take the event receiver (for a task that logs them); later calls
    /// get a closed one.
    pub fn take_events(&mut self) -> mpsc::Receiver<AgentEvent> {
        std::mem::replace(&mut self.events, mpsc::channel(1).1)
    }

    /// Stop listening and drop every agent stream.
    pub fn shutdown(self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl Drop for AgentListener {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// Bind `listen_agents` and start serving. Binding happens before this
/// returns, so a port in use stops start-up. Creates the CA on first use.
pub async fn bind(opts: ServerOptions) -> Result<AgentListener, FedError> {
    let data_dir = opts.data_dir.clone();
    let ca = tokio::task::spawn_blocking(move || Ca::load_or_create(&data_dir))
        .await
        .map_err(|e| FedError::Invalid(format!("CA task failed: {e}")))??;
    let (chain, key) = ca.server_identity()?;
    let config = tls::server_config(ca.cert_der(), chain, key)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind(opts.listen)
        .await
        .map_err(FedError::io(format!(
            "cannot listen on {} (listen_agents)",
            opts.listen
        )))?;
    let local_addr = listener
        .local_addr()
        .map_err(FedError::io("listen_agents address"))?;
    let (events_tx, events) = mpsc::channel(256);
    let (conn_tx, conn_rx) = mpsc::channel::<Result<TlsConn, std::io::Error>>(64);

    let accept_events = events_tx.clone();
    let accept = tokio::spawn(async move {
        let last_tls_note = Arc::new(AtomicI64::new(i64::MIN));
        loop {
            let (tcp, addr) = match listener.accept().await {
                Ok(c) => c,
                Err(_) => {
                    // Out of file descriptors and the like: try again soon.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let _ = tcp.set_nodelay(true);
            let acceptor = acceptor.clone();
            let conn_tx = conn_tx.clone();
            let events = accept_events.clone();
            let last = last_tls_note.clone();
            tokio::spawn(async move {
                match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await {
                    Ok(Ok(tls)) => {
                        let cert_sha256 = tls
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|c| c.first())
                            .map(|c| crate::sha256(c));
                        let _ = conn_tx
                            .send(Ok(TlsConn {
                                inner: tls,
                                info: PeerInfo { addr, cert_sha256 },
                            }))
                            .await;
                    }
                    other => {
                        // Port scanners fail here too: note at most one
                        // failed handshake every 10 s.
                        let now = crate::now_ms();
                        let prev = last.load(Ordering::Relaxed);
                        if now.saturating_sub(prev) >= 10_000
                            && last
                                .compare_exchange(prev, now, Ordering::Relaxed, Ordering::Relaxed)
                                .is_ok()
                        {
                            let reason = match other {
                                Ok(Err(e)) => format!("TLS handshake failed: {e}"),
                                _ => "TLS handshake timed out".to_string(),
                            };
                            let _ = events.try_send(AgentEvent::Refused { addr, reason });
                        }
                    }
                }
            });
        }
    });

    let (seen, seen_note) = Seen::load(&opts.data_dir);
    let board = Arc::new(Board::default());
    let mesh_changed = Arc::new(tokio::sync::Notify::new());
    let assignments = opts.assignments.clone();
    let settle = opts.mesh_settle;
    let control_events = events_tx.clone();
    let svc = Svc {
        board: board.clone(),
        registry: Registry::new(&opts.data_dir),
        seen: Arc::new(seen),
        ca: Arc::new(ca),
        events: events_tx,
        opts: Arc::new(opts),
        active: Arc::new(Mutex::new(HashMap::new())),
        next_id: Arc::new(AtomicU64::new(1)),
        mesh_changed: mesh_changed.clone(),
    };
    let ca_sha256 = svc.ca.fingerprint();
    let control = AgentControl {
        active: svc.active.clone(),
        assignments: assignments.clone(),
        events: control_events,
        mesh_changed: mesh_changed.clone(),
    };
    let refresher = tokio::spawn(mesh_refresher(
        svc.active.clone(),
        assignments,
        mesh_changed,
        settle,
    ));
    let serve = tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .http2_keepalive_interval(Some(Duration::from_secs(30)))
            .http2_keepalive_timeout(Some(Duration::from_secs(20)))
            .add_service(AgentServer::new(svc))
            .serve_with_incoming(ReceiverStream::new(conn_rx))
            .await;
    });
    Ok(AgentListener {
        local_addr,
        ca_sha256,
        events,
        board,
        notes: seen_note.into_iter().collect(),
        control,
        tasks: vec![accept, serve, refresher],
    })
}

/// Who is on the other end of a connection.
#[derive(Debug, Clone)]
pub struct PeerInfo {
    pub addr: SocketAddr,
    /// SHA-256 of the client certificate, if one was shown.
    pub cert_sha256: Option<[u8; 32]>,
}

struct TlsConn {
    inner: tokio_rustls::server::TlsStream<TcpStream>,
    info: PeerInfo,
}

impl Connected for TlsConn {
    type ConnectInfo = PeerInfo;
    fn connect_info(&self) -> PeerInfo {
        self.info.clone()
    }
}

impl AsyncRead for TlsConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TlsConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Where a stream's server messages go.
type Outbound = mpsc::Sender<Result<ServerMessage, Status>>;

/// One open agent stream.
struct Stream {
    id: u64,
    /// Ends it.
    stop: watch::Sender<bool>,
    out: Outbound,
    /// What the agent said it can measure.
    capabilities: Vec<String>,
    /// The snapshot it was sent last.
    sent: Arc<Mutex<Sent>>,
}

/// What a stream's last snapshot held, to make sense of its Applied.
#[derive(Debug, Default)]
struct Sent {
    version: String,
    assigned: usize,
    traced: usize,
    /// Refusals name a trace by its raw series (§21.9 P10).
    trace_ids: std::collections::HashSet<u64>,
    /// What the server left out, with why.
    refused: Vec<(u64, String)>,
}

impl Sent {
    fn of(snapshot: &pb::ConfigSnapshot, refused: Vec<(u64, String)>) -> Sent {
        Sent {
            version: snapshot.version.clone(),
            assigned: snapshot.assignments.len(),
            traced: snapshot.traces.len(),
            trace_ids: snapshot.traces.iter().map(|t| t.raw_series).collect(),
            refused,
        }
    }
}

/// Streams by agent name.
type Active = Arc<Mutex<HashMap<String, Stream>>>;

/// Sends connected agents messages outside the snapshot.
#[derive(Clone)]
pub struct AgentControl {
    active: Active,
    assignments: Arc<Assignments>,
    events: mpsc::Sender<AgentEvent>,
    mesh_changed: Arc<tokio::sync::Notify>,
}

impl std::fmt::Debug for AgentControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentControl").finish_non_exhaustive()
    }
}

impl AgentControl {
    /// Tell `agent` to run its on_alert trace `raw_series` for `for_ms`
    /// from now, or to stop it (0) (§21.9 P12). Whether it was queued: not
    /// if the agent is not connected or its stream is full.
    pub fn trace_run(&self, agent: &str, raw_series: u64, for_ms: u32) -> bool {
        let out = self
            .active
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(agent)
            .map(|st| st.out.clone());
        out.is_some_and(|out| {
            out.try_send(Ok(ServerMessage {
                msg: Some(pb::server_message::Msg::TraceRun(pb::TraceRun {
                    raw_series,
                    for_ms,
                })),
            }))
            .is_ok()
        })
    }

    /// `agent` was revoked (in the web UI): its mesh peers stop measuring
    /// it now, not only once its stream notices (§9.4).
    pub fn revoked(&self, agent: &str) {
        mesh_revoked(&self.assignments, &self.events, &self.mesh_changed, agent);
    }
}

/// Mark `agent` revoked in the mesh book; if that is news, say so and
/// have its peers' snapshots made again.
fn mesh_revoked(
    assignments: &Assignments,
    events: &mpsc::Sender<AgentEvent>,
    changed: &tokio::sync::Notify,
    agent: &str,
) {
    if assignments.book().revoked(agent) {
        let _ = events.try_send(AgentEvent::MeshMoved {
            name: agent.to_string(),
            from: String::new(),
            to: "nowhere (revoked)".to_string(),
        });
        changed.notify_one();
    }
}

/// Send each connected agent with mesh pairs a new snapshot when where its
/// peers are changed, once changes have settled for `settle`.
async fn mesh_refresher(
    active: Active,
    assignments: Arc<Assignments>,
    changed: Arc<tokio::sync::Notify>,
    settle: Duration,
) {
    loop {
        changed.notified().await;
        // Let a burst of reconnects settle into one snapshot each.
        loop {
            tokio::select! {
                () = changed.notified() => {}
                () = tokio::time::sleep(settle) => break,
            }
        }
        type Meshed = (String, Vec<String>, Outbound, Arc<Mutex<Sent>>);
        let streams: Vec<Meshed> = active
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|(name, _)| assignments.has_mesh(name))
            .map(|(name, st)| {
                (
                    name.clone(),
                    st.capabilities.clone(),
                    st.out.clone(),
                    st.sent.clone(),
                )
            })
            .collect();
        for (name, caps, out, sent) in streams {
            let (snapshot, refused) = assignments.snapshot_for(&name, &caps);
            {
                let mut s = sent.lock().unwrap_or_else(|p| p.into_inner());
                if s.version == snapshot.version && s.refused == refused {
                    continue;
                }
                *s = Sent::of(&snapshot, refused);
            }
            // A full stream is a stuck agent: it gets the snapshot when it
            // connects again.
            let _ = out.try_send(Ok(ServerMessage {
                msg: Some(pb::server_message::Msg::Config(snapshot)),
            }));
        }
    }
}

struct Svc {
    registry: Registry,
    seen: Arc<Seen>,
    board: Arc<Board>,
    ca: Arc<Ca>,
    events: mpsc::Sender<AgentEvent>,
    opts: Arc<ServerOptions>,
    active: Active,
    next_id: Arc<AtomicU64>,
    mesh_changed: Arc<tokio::sync::Notify>,
}

fn peer<T>(req: &Request<T>) -> Result<PeerInfo, Status> {
    req.extensions()
        .get::<PeerInfo>()
        .cloned()
        .ok_or_else(|| Status::internal("connection details missing"))
}

fn internal(e: impl std::fmt::Display) -> Status {
    Status::internal(e.to_string())
}

#[tonic::async_trait]
impl Agent for Svc {
    async fn enroll(
        &self,
        request: Request<EnrollRequest>,
    ) -> Result<Response<EnrollResponse>, Status> {
        let info = peer(&request)?;
        let req = request.into_inner();
        let registry = self.registry.clone();
        let ca = self.ca.clone();
        let own = self.opts.own_vantage.clone();
        let version = req.version.clone();
        let result = tokio::task::spawn_blocking(move || -> Result<(String, Vec<u8>), FedError> {
            let now = crate::now_ms();
            let name = registry.claim_token(&req.secret, now)?;
            if name == own {
                return Err(FedError::Refused(format!(
                    "{name:?} is the server's own vantage name"
                )));
            }
            let cert = ca.sign_agent(&req.csr_der, &name)?;
            registry.save(&AgentRecord {
                name: name.clone(),
                cert_sha256: crate::hex(&crate::sha256(&cert)),
                enrolled_ms: now,
                cert_expires_ms: now + crate::ca::LEAF_DAYS as i64 * 86_400_000,
                version: req.version,
                revoked_ms: None,
            })?;
            Ok((name, cert.to_vec()))
        })
        .await
        .map_err(internal)?;
        match result {
            Ok((name, cert_der)) => {
                let _ = self.events.try_send(AgentEvent::Enrolled {
                    name: name.clone(),
                    addr: info.addr,
                    version,
                });
                // A stream still open with the old certificate ends now.
                self.kick(&name);
                Ok(Response::new(EnrollResponse {
                    name,
                    cert_der,
                    ca_der: self.ca.cert_der().to_vec(),
                }))
            }
            Err(e) => {
                let _ = self.events.try_send(AgentEvent::Refused {
                    addr: info.addr,
                    reason: format!("enrollment: {e}"),
                });
                Err(match e {
                    FedError::Refused(m) => Status::permission_denied(m),
                    FedError::Invalid(m) => Status::invalid_argument(m),
                    e @ FedError::Io(..) => internal(e),
                })
            }
        }
    }

    type ConnectStream = ReceiverStream<Result<ServerMessage, Status>>;

    async fn connect(
        &self,
        request: Request<Streaming<AgentMessage>>,
    ) -> Result<Response<Self::ConnectStream>, Status> {
        let info = peer(&request)?;
        let refuse = |status: Status| {
            let _ = self.events.try_send(AgentEvent::Refused {
                addr: info.addr,
                reason: status.message().to_string(),
            });
            Err(status)
        };
        let Some(fp) = info.cert_sha256 else {
            return refuse(Status::unauthenticated(
                "no agent certificate: run `routelith agent enroll` first",
            ));
        };
        let registry = self.registry.clone();
        let rec = tokio::task::spawn_blocking(move || registry.find_by_cert(&fp))
            .await
            .map_err(internal)?
            .map_err(internal)?;
        let rec = match rec {
            None => {
                return refuse(Status::permission_denied(
                    "this agent certificate is not known to the server \
                     (replaced by a newer enrollment?): enroll again with a new token",
                ));
            }
            Some(r) if r.revoked_ms.is_some() => {
                if self.board.revoked(&r.name) == Change::Revoked {
                    let _ = self.events.try_send(AgentEvent::Revoked {
                        name: r.name.clone(),
                    });
                }
                mesh_revoked(
                    &self.opts.assignments,
                    &self.events,
                    &self.mesh_changed,
                    &r.name,
                );
                return refuse(Status::permission_denied(format!(
                    "agent {} is revoked: enroll again with a new token",
                    r.name
                )));
            }
            Some(r) => r,
        };
        let mut inbound = request.into_inner();
        let hello = match tokio::time::timeout(self.opts.hello_timeout, inbound.message()).await {
            Ok(Ok(Some(AgentMessage {
                msg: Some(pb::agent_message::Msg::Hello(h)),
            }))) => h,
            Ok(Err(s)) => return Err(s),
            Ok(Ok(_)) => {
                return refuse(Status::invalid_argument("the first message must be Hello"));
            }
            Err(_) => return refuse(Status::deadline_exceeded("no Hello in time")),
        };

        let (out, out_rx) = mpsc::channel(16);
        let spool = hello.spool_id;
        let welcome = ServerMessage {
            msg: Some(pb::server_message::Msg::Welcome(pb::Welcome {
                name: rec.name.clone(),
                server_version: self.opts.version.clone(),
                stored_seq: self.seen.stored(&rec.name, spool),
            })),
        };
        out.send(Ok(welcome)).await.map_err(internal)?;
        // Where mesh peers find this agent's reflector (§9.4).
        let moved = self.opts.assignments.book().connected(
            &rec.name,
            info.addr.ip(),
            hello.reflector.as_ref(),
        );
        let (snapshot, server_refused) = self
            .opts
            .assignments
            .snapshot_for(&rec.name, &hello.capabilities);
        let sent = Arc::new(Mutex::new(Sent::of(&snapshot, server_refused)));
        out.send(Ok(ServerMessage {
            msg: Some(pb::server_message::Msg::Config(snapshot)),
        }))
        .await
        .map_err(internal)?;

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (stop_tx, mut stop_rx) = watch::channel(false);
        if let Some(older) = self
            .active
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(
                rec.name.clone(),
                Stream {
                    id,
                    stop: stop_tx,
                    out: out.clone(),
                    capabilities: hello.capabilities.clone(),
                    sent: sent.clone(),
                },
            )
        {
            let _ = older.stop.send(true);
        }
        if let Some(m) = moved {
            let _ = self.events.try_send(AgentEvent::MeshMoved {
                name: rec.name.clone(),
                from: m.from,
                to: m.to,
            });
            self.mesh_changed.notify_one();
        }
        let change = self.board.connected(
            &rec.name,
            id,
            info.addr,
            &hello.version,
            &hello.os,
            &hello.capabilities,
            crate::now_ms(),
        );
        let _ = self.events.try_send(AgentEvent::Connected {
            name: rec.name.clone(),
            addr: info.addr,
            version: hello.version,
            os: hello.os,
        });
        if change == Change::Up {
            let _ = self.events.try_send(AgentEvent::Up {
                name: rec.name.clone(),
                addr: info.addr,
            });
        }

        let events = self.events.clone();
        let active = self.active.clone();
        let registry = self.registry.clone();
        let recheck = self.opts.recheck;
        let opts = self.opts.clone();
        let seen = self.seen.clone();
        let board = self.board.clone();
        let mesh_changed = self.mesh_changed.clone();
        tokio::spawn(async move {
            let name = rec.name.clone();
            let mut tick = tokio::time::interval(recheck);
            tick.tick().await;
            let mut clock = tokio::time::interval(opts.clock_every);
            clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let reason = loop {
                tokio::select! {
                    m = inbound.message() => {
                    if let Ok(Some(_)) = &m {
                        board.seen(&name, crate::now_ms());
                    }
                    match m {
                        Ok(Some(AgentMessage { msg: Some(pb::agent_message::Msg::Results(b)) })) => {
                            match take_rounds(&opts, (&seen, &board), (&name, spool), b.rounds, &events).await {
                                Ok(Some(up_to_seq)) => {
                                    let ack = ServerMessage {
                                        msg: Some(pb::server_message::Msg::Ack(pb::Ack { up_to_seq })),
                                    };
                                    if out.send(Ok(ack)).await.is_err() {
                                        break "the stream closed".to_string();
                                    }
                                }
                                Ok(None) => {}
                                Err(why) => {
                                    let _ = out.send(Err(Status::unavailable(why.clone()))).await;
                                    break why;
                                }
                            }
                        }
                        Ok(Some(AgentMessage { msg: Some(pb::agent_message::Msg::Applied(a)) })) => {
                            let (series, traces, mut refused) = {
                                let s = sent.lock().unwrap_or_else(|p| p.into_inner());
                                // An Applied for an older snapshot: its newer one follows.
                                if s.version != a.version {
                                    continue;
                                }
                                let traces_refused = a.refused.iter().filter(|r| s.trace_ids.contains(&r.series_id)).count();
                                (
                                    s.assigned.saturating_sub(a.refused.len() - traces_refused),
                                    s.traced.saturating_sub(traces_refused),
                                    s.refused.clone(),
                                )
                            };
                            refused.extend(a.refused.into_iter().map(|r| (r.series_id, r.reason)));
                            board.refused(&name, refused.clone());
                            let _ = events.try_send(AgentEvent::Configured {
                                name: name.clone(),
                                series,
                                traces,
                                refused,
                            });
                        }
                        Ok(Some(AgentMessage { msg: Some(pb::agent_message::Msg::Clock(c)) })) => {
                            let t4 = crate::now_us();
                            let (change, offset_ms) = board.clock(&name, [c.t1_us, c.t2_us, c.t3_us, t4]);
                            let e = match change {
                                Change::ClockSkewed => Some(AgentEvent::ClockSkewed { name: name.clone(), offset_ms }),
                                Change::ClockOk => Some(AgentEvent::ClockOk { name: name.clone(), offset_ms }),
                                _ => None,
                            };
                            if let Some(e) = e {
                                let _ = events.try_send(e);
                            }
                        }
                        Ok(Some(AgentMessage { msg: Some(pb::agent_message::Msg::Status(st)) })) => {
                            board.spool(&name, st.spool_bytes, st.spool_backlog);
                        }
                        Ok(Some(AgentMessage { msg: Some(pb::agent_message::Msg::Health(h)) })) => {
                            if let Some(tx) = &opts.health {
                                let _ = tx.try_send(AgentHealth { agent: name.clone(), sample_json: h.sample_json });
                            }
                        }
                        // Unknown messages from newer agents are ignored.
                        Ok(Some(_)) => {}
                        Ok(None) => break "the agent closed the stream".to_string(),
                        Err(s) => break format!("stream error: {}", s.message()),
                    }},
                    _ = clock.tick() => {
                        let probe = ServerMessage {
                            msg: Some(pb::server_message::Msg::Clock(pb::ClockProbe { t1_us: crate::now_us() })),
                        };
                        if out.send(Ok(probe)).await.is_err() {
                            break "the stream closed".to_string();
                        }
                    }
                    _ = stop_rx.changed() => {
                        let _ = out.send(Err(Status::aborted(
                            "replaced by a newer connection from the same agent",
                        ))).await;
                        break "replaced by a newer connection".to_string();
                    }
                    _ = out.closed() => break "the stream closed".to_string(),
                    _ = tick.tick() => {
                        let r = registry.clone();
                        let n = name.clone();
                        let now = tokio::task::spawn_blocking(move || r.get(&n)).await;
                        let (still_ok, revoked) = match now {
                            Ok(Ok(Some(cur))) => (
                                cur.revoked_ms.is_none() && cur.cert_sha256 == rec.cert_sha256,
                                cur.revoked_ms.is_some(),
                            ),
                            Ok(Ok(None)) => (false, false),
                            // A read error is not a revocation.
                            _ => (true, false),
                        };
                        if revoked && board.revoked(&name) == Change::Revoked {
                            let _ = events.try_send(AgentEvent::Revoked { name: name.clone() });
                        }
                        if revoked {
                            mesh_revoked(&opts.assignments, &events, &mesh_changed, &name);
                        }
                        if !still_ok {
                            let _ = out.send(Err(Status::permission_denied(format!(
                                "agent {name} was revoked or enrolled again"
                            )))).await;
                            break "revoked or enrolled again".to_string();
                        }
                    }
                }
            };
            {
                let mut a = active.lock().unwrap_or_else(|p| p.into_inner());
                if a.get(&name).is_some_and(|st| st.id == id) {
                    a.remove(&name);
                }
            }
            board.disconnected(&name, id, crate::now_ms());
            let _ = events.try_send(AgentEvent::Disconnected {
                name: name.clone(),
                addr: info.addr,
                reason,
            });
            // An outage is an event only once it lasts (§21.7 G11).
            let since_ms = crate::now_ms();
            tokio::time::sleep(opts.down_after).await;
            if board.still_down(&name, id) == Change::Down {
                let _ = events.try_send(AgentEvent::Down { name, since_ms });
            }
        });
        Ok(Response::new(ReceiverStream::new(out_rx)))
    }
}

/// Hand a batch to the store. Returns the seq to acknowledge, `None` when
/// there is nothing to acknowledge, or why the stream must end.
///
/// Rounds at or below the agent's high-water mark are replays and are
/// only acknowledged again; so is a round whose seq does not go up.
async fn take_rounds(
    opts: &ServerOptions,
    (seen, board): (&Arc<Seen>, &Board),
    (name, spool): (&str, u64),
    rounds: Vec<pb::Round>,
    events: &mpsc::Sender<AgentEvent>,
) -> Result<Option<u64>, String> {
    let Some(up_to) = rounds.iter().map(|r| r.seq).max() else {
        return Ok(None);
    };
    let lock = seen.lock(name);
    let _held = lock.lock().await;
    let mut high = seen.stored(name, spool);
    if up_to <= high {
        return Ok(Some(up_to));
    }
    let mut fresh = Vec::with_capacity(rounds.len());
    // Seqs skipped were dropped by the agent's spool before they could be
    // sent (or lost with its state).
    let mut lost = 0u64;
    let mut timing = std::collections::BTreeSet::new();
    for r in rounds {
        if r.seq > high {
            lost += r.seq - high - 1;
            high = r.seq;
            timing.insert(u8::try_from(r.timing).unwrap_or(0));
            fresh.push(r);
        }
    }
    board.rounds(name, timing, lost);
    if lost > 0 {
        let _ = events.try_send(AgentEvent::RoundsLost {
            name: name.to_string(),
            rounds: lost,
        });
    }
    let total = fresh.len();
    let own: Vec<pb::Round> = fresh
        .into_iter()
        .filter(|r| opts.assignments.owns(name, r.series_id))
        .collect();
    if own.len() < total {
        let _ = events.try_send(AgentEvent::Dropped {
            name: name.to_string(),
            rounds: total - own.len(),
            reason: "series not assigned to this agent".into(),
        });
    }
    if let (Some(tx), false) = (&opts.rounds, own.is_empty()) {
        let (done, wait) = tokio::sync::oneshot::channel();
        tx.send(AgentRounds {
            agent: name.to_string(),
            rounds: own,
            done,
        })
        .await
        .map_err(|_| "the server is shutting down".to_string())?;
        match wait.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err("the server is shutting down".to_string()),
        }
    }
    let seen = seen.clone();
    let agent = name.to_string();
    tokio::task::spawn_blocking(move || seen.record(&agent, spool, up_to))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("cannot record what was stored: {e}"))?;
    Ok(Some(up_to))
}

impl Svc {
    fn kick(&self, name: &str) {
        if let Some(st) = self
            .active
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(name)
        {
            let _ = st.stop.send(true);
        }
    }
}
