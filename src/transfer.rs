//! Networking: one iroh [`Endpoint`] + [`Router`] multiplexing two protocols.
//!
//! - [`CONTROL_ALPN`] (`/hermes/auth-manifest/1`): length-prefixed (`u32` BE)
//!   postcard frames carrying the SPAKE2 handshake. On success the peer's endpoint
//!   id is granted access to that share's BLAKE3 hashes and receives the manifest.
//! - [`iroh_blobs::ALPN`]: serves verified chunks from a disk-backed
//!   [`FsStore`], intercepting every connection and request so only authorized
//!   peers can fetch hashes of shares they authenticated for.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_lite::StreamExt;
use iroh::endpoint::{presets, Connection, RecvStream, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, TransportAddr};
use iroh_blobs::api::blobs::{AddPathOptions, ImportMode};
use iroh_blobs::api::remote::GetProgressItem;
use iroh_blobs::provider::events::{
    AbortReason, ConnectMode, EventMask, EventSender, ProviderMessage, RequestMode,
};
use iroh_blobs::store::fs::FsStore;
use iroh_blobs::{BlobFormat, BlobsProtocol, Hash};
use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::auth::{
    host_pake_respond, new_share_id, now_unix, share_id_hex, AuthRequest, AuthResponse,
    ReceiverPake, RejectReason, ShareId, ShareSession, ShareTicket, PROTOCOL_VERSION,
};
use crate::config;
use crate::manifest::{self, ManifestEntry, ProjectManifest};
use crate::{AppError, Result};

/// ALPN of the authentication + manifest protocol.
pub const CONTROL_ALPN: &[u8] = b"/hermes/auth-manifest/1";

/// Upper bound for a single control frame (large projects have big manifests).
const MAX_FRAME_LEN: u32 = 64 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const ONLINE_TIMEOUT: Duration = Duration::from_secs(10);
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);

// ---------------------------------------------------------------------------
// Progress
// ---------------------------------------------------------------------------

/// Phase of a transfer, shown in the UI.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum TransferStatus {
    #[default]
    Idle,
    /// Sender: scanning and hashing the folder.
    Preparing,
    Connecting,
    Authenticating,
    /// Receiver: comparing local files against the manifest.
    Checking,
    Downloading,
    Done,
    Failed(String),
}

impl std::fmt::Display for TransferStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TransferStatus::Idle => f.write_str("Idle"),
            TransferStatus::Preparing => f.write_str("Preparing files…"),
            TransferStatus::Connecting => f.write_str("Connecting to host…"),
            TransferStatus::Authenticating => f.write_str("Verifying password…"),
            TransferStatus::Checking => f.write_str("Checking existing files…"),
            TransferStatus::Downloading => f.write_str("Downloading…"),
            TransferStatus::Done => f.write_str("Done"),
            TransferStatus::Failed(e) => write!(f, "Failed: {e}"),
        }
    }
}

/// Snapshot of transfer progress streamed to the UI.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TransferProgress {
    pub files_done: u64,
    pub files_total: u64,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub current_file: String,
    pub speed_bps: f64,
    pub status: TransferStatus,
}

impl TransferProgress {
    pub fn fraction(&self) -> f32 {
        if self.bytes_total > 0 {
            (self.bytes_done as f64 / self.bytes_total as f64) as f32
        } else if self.files_total > 0 {
            self.files_done as f32 / self.files_total as f32
        } else {
            0.0
        }
    }
}

/// Exponentially smoothed throughput estimate.
struct SpeedMeter {
    last_t: Instant,
    last_bytes: u64,
    bps: f64,
}

impl SpeedMeter {
    fn new(bytes: u64) -> Self {
        Self { last_t: Instant::now(), last_bytes: bytes, bps: 0.0 }
    }

    fn update(&mut self, bytes: u64) -> f64 {
        let dt = self.last_t.elapsed().as_secs_f64();
        if dt >= 0.25 {
            let inst = bytes.saturating_sub(self.last_bytes) as f64 / dt;
            self.bps = if self.bps == 0.0 { inst } else { 0.7 * self.bps + 0.3 * inst };
            self.last_t = Instant::now();
            self.last_bytes = bytes;
        }
        self.bps
    }
}

/// Rate-limited progress reporter.
struct Reporter<F: FnMut(TransferProgress)> {
    p: TransferProgress,
    sink: F,
    last_emit: Option<Instant>,
}

impl<F: FnMut(TransferProgress)> Reporter<F> {
    fn new(sink: F) -> Self {
        Self { p: TransferProgress::default(), sink, last_emit: None }
    }

    fn emit(&mut self) {
        self.last_emit = Some(Instant::now());
        (self.sink)(self.p.clone());
    }

    fn maybe_emit(&mut self) {
        if self.last_emit.is_none_or(|t| t.elapsed() >= PROGRESS_INTERVAL) {
            self.emit();
        }
    }

    fn status(&mut self, s: TransferStatus) {
        self.p.status = s;
        self.emit();
    }
}

// ---------------------------------------------------------------------------
// Endpoint helpers & framing
// ---------------------------------------------------------------------------

/// How endpoints reach each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NetMode {
    /// n0 defaults: relays, NAT hole-punching and DNS/pkarr address lookup.
    #[default]
    Internet,
    /// Loopback only, no relays or address lookup (tests and offline use).
    LocalOnly,
}

async fn bind_endpoint(net: NetMode) -> Result<Endpoint> {
    let ep = match net {
        NetMode::Internet => Endpoint::builder(presets::N0).bind().await,
        NetMode::LocalOnly => Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .bind_addr(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .map_err(|e| AppError::Transfer(format!("invalid bind address: {e}")))?
            .bind()
            .await,
    };
    ep.map_err(|e| AppError::Transfer(format!("could not start network endpoint: {e}")))
}

async fn endpoint_addr(ep: &Endpoint, net: NetMode) -> EndpointAddr {
    match net {
        NetMode::Internet => {
            // Wait for a relay connection so the ticket works across NATs; if we are
            // offline still return what we have (LAN addresses).
            let _ = tokio::time::timeout(ONLINE_TIMEOUT, ep.online()).await;
            ep.addr()
        }
        NetMode::LocalOnly => {
            EndpointAddr::from_parts(ep.id(), ep.bound_sockets().into_iter().map(TransportAddr::Ip))
        }
    }
}

fn proto_err(e: impl std::fmt::Display) -> AppError {
    AppError::Protocol(e.to_string())
}

async fn write_frame<T: Serialize>(send: &mut SendStream, msg: &T) -> Result<()> {
    let body = postcard::to_stdvec(msg).map_err(proto_err)?;
    let len = u32::try_from(body.len()).ok().filter(|l| *l <= MAX_FRAME_LEN).ok_or_else(|| proto_err("frame too large"))?;
    send.write_all(&len.to_be_bytes()).await.map_err(proto_err)?;
    send.write_all(&body).await.map_err(proto_err)?;
    Ok(())
}

async fn read_frame<T: DeserializeOwned>(recv: &mut RecvStream) -> Result<T> {
    let mut len = [0u8; 4];
    recv.read_exact(&mut len).await.map_err(proto_err)?;
    let len = u32::from_be_bytes(len);
    if len > MAX_FRAME_LEN {
        return Err(proto_err(format!("frame of {len} bytes exceeds limit")));
    }
    let mut buf = vec![0u8; len as usize];
    recv.read_exact(&mut buf).await.map_err(proto_err)?;
    postcard::from_bytes(&buf).map_err(proto_err)
}

fn store_err(e: impl std::fmt::Display) -> AppError {
    AppError::Store(e.to_string())
}

// ---------------------------------------------------------------------------
// Host
// ---------------------------------------------------------------------------

struct ShareEntry {
    session: ShareSession,
    hashes: HashSet<Hash>,
    peers: HashSet<EndpointId>,
}

impl ShareEntry {
    /// Blob access for already-authorized peers survives a lockout (which only
    /// stops further guessing) but not expiry or revocation.
    fn serves(&self, peer: &EndpointId, now: u64) -> bool {
        !self.session.is_revoked() && !self.session.is_expired(now) && self.peers.contains(peer)
    }
}

#[derive(Default)]
struct HostState {
    shares: HashMap<ShareId, ShareEntry>,
}

type SharedState = Arc<Mutex<HostState>>;

impl HostState {
    fn peer_has_access(&self, peer: &EndpointId, now: u64) -> bool {
        self.shares.values().any(|s| s.serves(peer, now))
    }

    fn peer_may_fetch(&self, peer: &EndpointId, hash: &Hash, now: u64) -> bool {
        self.shares.values().any(|s| s.serves(peer, now) && s.hashes.contains(hash))
    }
}

/// Public, copyable view of a share's state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareStatus {
    pub share_id: ShareId,
    pub expires_at_unix: u64,
    pub revoked: bool,
    pub locked: bool,
    pub failed_attempts: u32,
    pub authorized_peers: usize,
    pub files: usize,
    pub bytes: u64,
}

/// Configuration of a [`Host`].
#[derive(Debug, Clone)]
pub struct HostConfig {
    /// Directory of the disk-backed blob store.
    pub store_dir: PathBuf,
    pub net: NetMode,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self { store_dir: config::send_store_dir(&config::store_base_dir()), net: NetMode::Internet }
    }
}

/// The sending side: an endpoint serving one or more password-protected shares.
#[derive(Clone)]
pub struct Host {
    router: Router,
    store: FsStore,
    state: SharedState,
    net: NetMode,
}

impl std::fmt::Debug for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Host").field("id", &self.router.endpoint().id()).finish()
    }
}

impl Host {
    pub async fn start(cfg: HostConfig) -> Result<Self> {
        std::fs::create_dir_all(&cfg.store_dir)?;
        let store = FsStore::load(&cfg.store_dir).await.map_err(store_err)?;
        let endpoint = bind_endpoint(cfg.net).await?;
        let state: SharedState = Arc::default();

        let events = blob_access_guard(state.clone());
        let blobs = BlobsProtocol::new(&store, Some(events));
        let control = ControlProtocol { state: state.clone(), host_id: endpoint.id() };
        let router = Router::builder(endpoint)
            .accept(CONTROL_ALPN, control)
            .accept(iroh_blobs::ALPN, blobs)
            .spawn();
        Ok(Self { router, store, state, net: cfg.net })
    }

    pub fn endpoint_id(&self) -> EndpointId {
        self.router.endpoint().id()
    }

    /// Scan `folder`, import it into the blob store and open a new share.
    ///
    /// Files are imported by reference where possible, so huge EXR/audio files are
    /// hashed but not copied.
    pub async fn create_share(
        &self,
        folder: &Path,
        password: &str,
        ttl: Duration,
        mut progress: impl FnMut(TransferProgress),
    ) -> Result<ShareTicket> {
        if crate::auth::normalize_password(password).is_empty() {
            return Err(AppError::Protocol("password must not be empty".into()));
        }
        let mut rep = Reporter::new(&mut progress);
        rep.status(TransferStatus::Preparing);
        let folder = folder.to_path_buf();
        let files = tokio::task::spawn_blocking({
            let folder = folder.clone();
            move || manifest::scan_folder(&folder)
        })
        .await
        .map_err(|e| AppError::Transfer(e.to_string()))??;

        rep.p.files_total = files.len() as u64;
        rep.p.bytes_total = files.iter().map(|f| f.size).sum();
        let mut speed = SpeedMeter::new(0);
        let mut entries = Vec::with_capacity(files.len());
        let mut hashes = HashSet::new();
        for f in files {
            rep.p.current_file = f.rel_path.clone();
            rep.maybe_emit();
            let tag = self
                .store
                .add_path_with_opts(AddPathOptions {
                    path: f.abs_path.clone(),
                    format: BlobFormat::Raw,
                    mode: ImportMode::TryReference,
                })
                .await
                .map_err(store_err)?;
            hashes.insert(tag.hash);
            entries.push(ManifestEntry { rel_path: f.rel_path, size: f.size, hash: *tag.hash.as_bytes() });
            rep.p.files_done += 1;
            rep.p.bytes_done += f.size;
            rep.p.speed_bps = speed.update(rep.p.bytes_done);
        }
        let manifest = ProjectManifest { root_name: manifest::root_name(&folder), entries };
        let label = manifest.root_name.clone();

        let now = now_unix();
        let share_id = new_share_id();
        let session = ShareSession::new(share_id, password, now, ttl, manifest, folder);
        let expires = session.expires_at_unix;
        self.state
            .lock()
            .unwrap()
            .shares
            .insert(share_id, ShareEntry { session, hashes, peers: HashSet::new() });

        let addr = endpoint_addr(self.router.endpoint(), self.net).await;
        rep.p.current_file.clear();
        rep.status(TransferStatus::Done);
        Ok(ShareTicket::new(share_id, addr, expires, label))
    }

    /// Revoke a share: new handshakes and blob requests are refused immediately.
    pub fn revoke(&self, share_id: &ShareId) -> bool {
        match self.state.lock().unwrap().shares.get_mut(share_id) {
            Some(s) => {
                s.session.revoke();
                true
            }
            None => false,
        }
    }

    /// Forget a share entirely.
    pub fn remove_share(&self, share_id: &ShareId) {
        self.state.lock().unwrap().shares.remove(share_id);
    }

    pub fn share_status(&self, share_id: &ShareId) -> Option<ShareStatus> {
        let st = self.state.lock().unwrap();
        st.shares.get(share_id).map(|s| ShareStatus {
            share_id: *share_id,
            expires_at_unix: s.session.expires_at_unix,
            revoked: s.session.is_revoked(),
            locked: s.session.is_locked(),
            failed_attempts: s.session.failed_attempts(),
            authorized_peers: s.peers.len(),
            files: s.session.manifest.entries.len(),
            bytes: s.session.manifest.total_bytes(),
        })
    }

    pub async fn shutdown(&self) {
        let _ = self.router.shutdown().await;
        let _ = self.store.shutdown().await;
    }
}

/// Builds the iroh-blobs event sender that enforces the per-session allowlist.
fn blob_access_guard(state: SharedState) -> EventSender {
    let mask = EventMask {
        connected: ConnectMode::Intercept,
        get: RequestMode::Intercept,
        // get_many / push / observe could bypass per-hash checks: refuse them.
        get_many: RequestMode::Disabled,
        push: RequestMode::Disabled,
        ..EventMask::DEFAULT
    };
    let (tx, mut rx) = EventSender::channel(64, mask);
    tokio::spawn(async move {
        let mut conns: HashMap<u64, EndpointId> = HashMap::new();
        while let Some(msg) = rx.recv().await {
            match msg {
                ProviderMessage::ClientConnected(msg) => {
                    let res = match msg.endpoint_id {
                        Some(peer) if state.lock().unwrap().peer_has_access(&peer, now_unix()) => {
                            conns.insert(msg.connection_id, peer);
                            Ok(())
                        }
                        _ => Err(AbortReason::Permission),
                    };
                    msg.tx.send(res).await.ok();
                }
                ProviderMessage::ConnectionClosed(msg) => {
                    conns.remove(&msg.connection_id);
                }
                ProviderMessage::GetRequestReceived(msg) => {
                    let allowed = msg.request.ranges.is_blob()
                        && conns.get(&msg.connection_id).is_some_and(|peer| {
                            state.lock().unwrap().peer_may_fetch(peer, &msg.request.hash, now_unix())
                        });
                    let res = if allowed { Ok(()) } else { Err(AbortReason::Permission) };
                    msg.tx.send(res).await.ok();
                }
                _ => {}
            }
        }
    });
    tx
}

#[derive(Clone)]
struct ControlProtocol {
    state: SharedState,
    host_id: EndpointId,
}

impl std::fmt::Debug for ControlProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlProtocol").field("host_id", &self.host_id).finish()
    }
}

impl ProtocolHandler for ControlProtocol {
    async fn accept(&self, conn: Connection) -> std::result::Result<(), AcceptError> {
        let peer = conn.remote_id();
        let (mut send, mut recv) = conn.accept_bi().await?;
        if let Err(e) = self.handshake(peer, &mut send, &mut recv).await {
            tracing::info!("control handshake with {} ended: {e}", peer.fmt_short());
        }
        send.finish().ok();
        // Give the peer a moment to read the final frame before dropping.
        let _ = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await;
        Ok(())
    }
}

impl ControlProtocol {
    async fn reject(send: &mut SendStream, err: AppError) -> Result<()> {
        write_frame(send, &AuthResponse::Rejected(RejectReason::from_error(&err))).await?;
        Err(err)
    }

    async fn handshake(&self, peer: EndpointId, send: &mut SendStream, recv: &mut RecvStream) -> Result<()> {
        let hello: AuthRequest = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_frame(recv))
            .await
            .map_err(|_| proto_err("timed out waiting for hello"))??;
        let AuthRequest::Hello { protocol_version, share_id, pake_msg } = hello else {
            return Self::reject(send, proto_err("expected hello")).await;
        };
        if protocol_version != PROTOCOL_VERSION {
            return Self::reject(send, proto_err(format!("unsupported protocol version {protocol_version}"))).await;
        }

        // Reserve an attempt (counts against the lockout until proven correct).
        let password = {
            let mut st = self.state.lock().unwrap();
            let entry = st.shares.get_mut(&share_id);
            match entry {
                None => Err(AppError::UnknownShare),
                Some(e) => e.session.begin_attempt(now_unix()).map(|_| e.session.password().to_string()),
            }
        };
        let password = match password {
            Ok(p) => p,
            Err(e) => return Self::reject(send, e).await,
        };

        let (host_msg, key) = match host_pake_respond(&password, share_id, &peer, &self.host_id, &pake_msg) {
            Ok(v) => v,
            Err(e) => return Self::reject(send, e).await,
        };
        drop(password);
        write_frame(send, &AuthResponse::Challenge { pake_msg: host_msg }).await?;

        let confirm: AuthRequest = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_frame(recv))
            .await
            .map_err(|_| proto_err("timed out waiting for confirmation"))??;
        let AuthRequest::Confirm { mac } = confirm else {
            return Self::reject(send, proto_err("expected confirmation")).await;
        };

        let outcome = {
            let mut st = self.state.lock().unwrap();
            match st.shares.get_mut(&share_id) {
                None => Err(AppError::UnknownShare),
                Some(e) if !key.verify_receiver(&mac) => Err(e.session.attempt_failed()),
                Some(e) => {
                    e.session.attempt_succeeded();
                    // Re-check: the share may have been revoked/expired meanwhile.
                    let now = now_unix();
                    if e.session.is_revoked() {
                        Err(AppError::Revoked)
                    } else if e.session.is_expired(now) {
                        Err(AppError::Expired)
                    } else {
                        e.peers.insert(peer);
                        Ok(e.session.manifest.clone())
                    }
                }
            }
        };
        match outcome {
            Ok(manifest) => {
                tracing::info!("peer {} authorized for share {}", peer.fmt_short(), share_id_hex(&share_id));
                write_frame(send, &AuthResponse::Granted { host_mac: key.host_confirmation(), manifest }).await
            }
            Err(e) => Self::reject(send, e).await,
        }
    }
}

// ---------------------------------------------------------------------------
// Receiver
// ---------------------------------------------------------------------------

/// Inputs of a receive/sync operation.
#[derive(Debug, Clone)]
pub struct ReceiveOptions {
    pub ticket: String,
    pub password: String,
    pub dest_dir: PathBuf,
    /// Base directory for the resumable receive store (see [`config::store_base_dir`]).
    pub store_base: PathBuf,
    pub net: NetMode,
}

/// Outcome of a successful sync.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncSummary {
    pub files_total: u64,
    pub files_downloaded: u64,
    pub files_skipped: u64,
    pub bytes_downloaded: u64,
}

/// Connect to the host named in the ticket, authenticate, and sync the project
/// into `dest_dir`, skipping files that are already up to date.
pub async fn receive(opts: ReceiveOptions, mut progress: impl FnMut(TransferProgress)) -> Result<SyncSummary> {
    let mut rep = Reporter::new(&mut progress);
    let result = receive_inner(&opts, &mut rep).await;
    match &result {
        Ok(_) => rep.status(TransferStatus::Done),
        Err(e) => rep.status(TransferStatus::Failed(e.to_string())),
    }
    result
}

async fn receive_inner<F: FnMut(TransferProgress)>(opts: &ReceiveOptions, rep: &mut Reporter<F>) -> Result<SyncSummary> {
    let ticket = ShareTicket::decode(&opts.ticket)?;
    ticket.check_not_expired(now_unix())?;
    std::fs::create_dir_all(&opts.dest_dir)?;
    let dest = opts.dest_dir.canonicalize()?;

    rep.status(TransferStatus::Connecting);
    let endpoint = bind_endpoint(opts.net).await?;
    let result = sync_with_host(&endpoint, &ticket, opts, &dest, rep).await;
    endpoint.close().await;
    result
}

async fn connect(endpoint: &Endpoint, addr: &EndpointAddr, alpn: &[u8]) -> Result<Connection> {
    match tokio::time::timeout(CONNECT_TIMEOUT, endpoint.connect(addr.clone(), alpn)).await {
        Ok(Ok(c)) => Ok(c),
        Ok(Err(e)) => Err(AppError::HostOffline(e.to_string())),
        Err(_) => Err(AppError::HostOffline("connection timed out".into())),
    }
}

/// Run the SPAKE2 handshake and return the manifest.
async fn authenticate(endpoint: &Endpoint, conn: &Connection, ticket: &ShareTicket, password: &str) -> Result<ProjectManifest> {
    let offline = |e: AppError| match e {
        AppError::Protocol(m) if conn.close_reason().is_some() => AppError::HostOffline(m),
        other => other,
    };
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| AppError::HostOffline(e.to_string()))?;
    let (pake, msg) = ReceiverPake::start(password, ticket.share_id, &endpoint.id(), &ticket.host.id);
    write_frame(&mut send, &AuthRequest::Hello { protocol_version: PROTOCOL_VERSION, share_id: ticket.share_id, pake_msg: msg })
        .await
        .map_err(offline)?;
    let host_msg = match read_frame(&mut recv).await.map_err(offline)? {
        AuthResponse::Challenge { pake_msg } => pake_msg,
        AuthResponse::Rejected(r) => return Err(r.into()),
        AuthResponse::Granted { .. } => return Err(proto_err("unexpected grant before confirmation")),
    };
    let key = pake.finish(&host_msg)?;
    write_frame(&mut send, &AuthRequest::Confirm { mac: key.receiver_confirmation() }).await.map_err(offline)?;
    let resp = read_frame(&mut recv).await.map_err(offline)?;
    send.finish().ok();
    match resp {
        AuthResponse::Granted { host_mac, manifest } => {
            if !key.verify_host(&host_mac) {
                return Err(AppError::HostNotAuthenticated);
            }
            Ok(manifest)
        }
        AuthResponse::Rejected(r) => Err(r.into()),
        AuthResponse::Challenge { .. } => Err(proto_err("unexpected second challenge")),
    }
}

/// Validate every manifest path up-front; nothing is written if any is unsafe.
fn plan_targets(dest: &Path, manifest: &ProjectManifest) -> Result<Vec<PathBuf>> {
    let mut seen = HashSet::new();
    manifest
        .entries
        .iter()
        .map(|e| {
            if !seen.insert(e.rel_path.as_str()) {
                return Err(AppError::PathTraversal(format!("{:?}: duplicate entry", e.rel_path)));
            }
            manifest::safe_dest_path(dest, &e.rel_path)
        })
        .collect()
}

async fn sync_with_host<F: FnMut(TransferProgress)>(
    endpoint: &Endpoint,
    ticket: &ShareTicket,
    opts: &ReceiveOptions,
    dest: &Path,
    rep: &mut Reporter<F>,
) -> Result<SyncSummary> {
    let control = connect(endpoint, &ticket.host, CONTROL_ALPN).await?;
    rep.status(TransferStatus::Authenticating);
    let manifest = authenticate(endpoint, &control, ticket, &opts.password).await?;
    control.close(0u32.into(), b"done");

    let targets = plan_targets(dest, &manifest)?;

    // Incremental check: skip files that already match size + BLAKE3.
    rep.p.files_total = manifest.entries.len() as u64;
    rep.p.bytes_total = manifest.total_bytes();
    rep.status(TransferStatus::Checking);
    let mut todo = Vec::new();
    let mut summary = SyncSummary { files_total: rep.p.files_total, ..Default::default() };
    for (entry, target) in manifest.entries.iter().zip(&targets) {
        rep.p.current_file = entry.rel_path.clone();
        rep.maybe_emit();
        let (t, size, hash) = (target.clone(), entry.size, entry.hash);
        let up_to_date = tokio::task::spawn_blocking(move || manifest::local_file_matches(&t, size, &hash))
            .await
            .unwrap_or(false);
        if up_to_date {
            summary.files_skipped += 1;
            rep.p.files_done += 1;
            rep.p.bytes_done += entry.size;
        } else {
            todo.push((entry, target));
        }
    }
    if todo.is_empty() {
        return Ok(summary);
    }

    // Download into a disk-backed, resumable per-share store.
    let store_dir = config::recv_store_dir(&opts.store_base, &share_id_hex(&ticket.share_id));
    std::fs::create_dir_all(&store_dir)?;
    let store = FsStore::load(&store_dir).await.map_err(store_err)?;
    let res = download_all(endpoint, ticket, &store, &todo, &mut summary, rep).await;
    let _ = store.shutdown().await;
    drop(store);
    if res.is_ok() {
        // Everything is exported; drop the cached copy. Failed syncs keep it to resume.
        let _ = std::fs::remove_dir_all(&store_dir);
    }
    res.map(|_| summary)
}

async fn download_all<F: FnMut(TransferProgress)>(
    endpoint: &Endpoint,
    ticket: &ShareTicket,
    store: &FsStore,
    todo: &[(&ManifestEntry, &PathBuf)],
    summary: &mut SyncSummary,
    rep: &mut Reporter<F>,
) -> Result<()> {
    let conn = connect(endpoint, &ticket.host, iroh_blobs::ALPN).await?;
    rep.status(TransferStatus::Downloading);
    let mut speed = SpeedMeter::new(rep.p.bytes_done);
    let lost = |conn: &Connection, msg: String| {
        if conn.close_reason().is_some() {
            AppError::HostOffline(format!("connection lost during transfer ({msg})"))
        } else {
            AppError::Transfer(msg)
        }
    };

    for (entry, target) in todo {
        rep.p.current_file = entry.rel_path.clone();
        rep.emit();
        let hash = Hash::from_bytes(entry.hash);
        let base = rep.p.bytes_done;

        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let partial = partial_path(target);
        let _ = std::fs::remove_file(&partial);

        if entry.size == 0 {
            if entry.hash != *blake3::hash(b"").as_bytes() {
                return Err(AppError::Integrity { path: entry.rel_path.clone() });
            }
            std::fs::write(&partial, b"")?;
        } else {
            // Account for bytes already present from an interrupted earlier run.
            let already = store.remote().local(hash).await.map(|l| l.local_bytes()).unwrap_or(0);
            rep.p.bytes_done = base + already.min(entry.size);
            let mut stream = store.remote().fetch(conn.clone(), hash).stream();
            while let Some(item) = stream.next().await {
                match item {
                    GetProgressItem::Progress(n) => {
                        rep.p.bytes_done = (base + already + n).min(base + entry.size);
                        rep.p.speed_bps = speed.update(rep.p.bytes_done);
                        rep.maybe_emit();
                    }
                    GetProgressItem::Done(_) => break,
                    GetProgressItem::Error(e) => return Err(lost(&conn, e.to_string())),
                }
            }
            if !store.has(hash).await.map_err(store_err)? {
                return Err(lost(&conn, format!("{} did not complete", entry.rel_path)));
            }
            store.blobs().export(hash, &partial).finish().await.map_err(store_err)?;
        }

        // Defence in depth: verify the exported bytes before making them visible.
        let (p, size, h) = (partial.clone(), entry.size, entry.hash);
        let ok = tokio::task::spawn_blocking(move || manifest::local_file_matches(&p, size, &h))
            .await
            .unwrap_or(false);
        if !ok {
            let _ = std::fs::remove_file(&partial);
            return Err(AppError::Integrity { path: entry.rel_path.clone() });
        }
        std::fs::rename(&partial, target)?;

        summary.files_downloaded += 1;
        summary.bytes_downloaded += entry.size;
        rep.p.files_done += 1;
        rep.p.bytes_done = base + entry.size;
        rep.p.speed_bps = speed.update(rep.p.bytes_done);
        rep.maybe_emit();
    }
    conn.close(0u32.into(), b"done");
    Ok(())
}

fn partial_path(target: &Path) -> PathBuf {
    let mut name = target.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(config::PARTIAL_SUFFIX);
    target.with_file_name(name)
}
