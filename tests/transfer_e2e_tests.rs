//! End-to-end tests between two local iroh endpoints (loopback, no relays).

use std::fs;
use std::path::Path;
use std::time::Duration;

use hermes::auth::ShareTicket;
use hermes::config::MAX_FAILED_ATTEMPTS;
use hermes::transfer::{receive, Host, HostConfig, NetMode, ReceiveOptions, SyncSummary, TransferStatus};
use hermes::AppError;
use tempfile::TempDir;

const PW: &str = "TEST-PASS-WORD-0001";

fn write(root: &Path, rel: &str, data: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

fn make_project() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    let r = dir.path();
    write(r, "shot.usda", b"#usda 1.0\n(\n subLayers = [@./layers/anim.usdc@]\n)\n");
    write(r, "layers/anim.usdc", &[1u8; 4096]);
    let big: Vec<u8> = (0..3_000_000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
    write(r, "textures/wood.1001.exr", &big);
    write(r, "textures/wood.1002.exr", &big[..1_000_000]);
    write(r, "audio/take 1.wav", b"RIFF....WAVE");
    write(r, "empty.flac", b"");
    write(r, ".DS_Store", b"junk");
    write(r, "houdini/shot.hip.lc", b"lock");
    dir
}

struct Fixture {
    host: Host,
    project: TempDir,
    _host_store: TempDir,
    recv_store: TempDir,
}

async fn fixture() -> Fixture {
    let host_store = tempfile::tempdir().unwrap();
    let host = Host::start(HostConfig { store_dir: host_store.path().to_path_buf(), net: NetMode::LocalOnly })
        .await
        .unwrap();
    Fixture { host, project: make_project(), _host_store: host_store, recv_store: tempfile::tempdir().unwrap() }
}

impl Fixture {
    async fn share(&self, ttl: Duration) -> ShareTicket {
        self.host.create_share(self.project.path(), PW, ttl, |_| {}).await.unwrap()
    }

    async fn recv(&self, ticket: &str, pw: &str, dest: &Path) -> Result<SyncSummary, AppError> {
        let opts = ReceiveOptions {
            ticket: ticket.to_string(),
            password: pw.to_string(),
            dest_dir: dest.to_path_buf(),
            store_base: self.recv_store.path().to_path_buf(),
            net: NetMode::LocalOnly,
        };
        receive(opts, |_| {}).await
    }
}

fn assert_same(src: &Path, dst: &Path, rel: &str) {
    assert_eq!(fs::read(src.join(rel)).unwrap(), fs::read(dst.join(rel)).unwrap(), "{rel} differs");
}

#[tokio::test(flavor = "multi_thread")]
async fn full_sync_then_incremental_skip() {
    let fx = fixture().await;
    let ticket = fx.share(Duration::from_secs(3600)).await.encode();
    let dest = tempfile::tempdir().unwrap();

    let mut statuses = Vec::new();
    let opts = ReceiveOptions {
        ticket: ticket.clone(),
        password: PW.into(),
        dest_dir: dest.path().into(),
        store_base: fx.recv_store.path().into(),
        net: NetMode::LocalOnly,
    };
    let mut last = None;
    let s = receive(opts, |p| {
        if statuses.last() != Some(&p.status) {
            statuses.push(p.status.clone());
        }
        last = Some(p);
    })
    .await
    .unwrap();
    assert_eq!(s.files_total, 6);
    assert_eq!(s.files_downloaded, 6);
    assert_eq!(s.files_skipped, 0);
    let last = last.unwrap();
    assert_eq!(last.status, TransferStatus::Done);
    assert_eq!(last.files_done, 6);
    assert_eq!(last.bytes_done, last.bytes_total);
    assert!(statuses.contains(&TransferStatus::Authenticating));
    assert!(statuses.contains(&TransferStatus::Downloading));

    for rel in ["shot.usda", "layers/anim.usdc", "textures/wood.1001.exr", "textures/wood.1002.exr", "audio/take 1.wav", "empty.flac"] {
        assert_same(fx.project.path(), dest.path(), rel);
    }
    assert!(!dest.path().join(".DS_Store").exists());
    assert!(!dest.path().join("houdini").exists());
    // Resumable store is cleaned up after a successful sync.
    assert!(fs::read_dir(fx.recv_store.path().join("recv-store")).map(|d| d.count() == 0).unwrap_or(true));

    // Second run: everything is up to date.
    let s = fx.recv(&ticket, PW, dest.path()).await.unwrap();
    assert_eq!((s.files_skipped, s.files_downloaded), (6, 0));

    // Locally modified / deleted files are re-fetched, the rest skipped.
    fs::write(dest.path().join("shot.usda"), b"#usda 1.0\n# local edit\n").unwrap();
    fs::remove_file(dest.path().join("textures/wood.1002.exr")).unwrap();
    let s = fx.recv(&ticket, PW, dest.path()).await.unwrap();
    assert_eq!((s.files_skipped, s.files_downloaded), (4, 2));
    assert_same(fx.project.path(), dest.path(), "shot.usda");
    assert_same(fx.project.path(), dest.path(), "textures/wood.1002.exr");

    let st = fx.host.share_status(&ShareTicket::decode(&ticket).unwrap().share_id).unwrap();
    assert_eq!(st.failed_attempts, 0);
    assert_eq!(st.authorized_peers, 3); // each receive uses a fresh endpoint id
    fx.host.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_password_then_lockout() {
    let fx = fixture().await;
    let ticket = fx.share(Duration::from_secs(3600)).await.encode();
    let dest = tempfile::tempdir().unwrap();

    for i in 1..MAX_FAILED_ATTEMPTS {
        match fx.recv(&ticket, "nope", dest.path()).await {
            Err(AppError::WrongPassword { remaining }) => assert_eq!(remaining, MAX_FAILED_ATTEMPTS - i),
            other => panic!("attempt {i}: {other:?}"),
        }
    }
    assert!(matches!(fx.recv(&ticket, "nope", dest.path()).await, Err(AppError::LockedOut)));
    // Correct password no longer helps.
    assert!(matches!(fx.recv(&ticket, PW, dest.path()).await, Err(AppError::LockedOut)));
    assert_eq!(fs::read_dir(dest.path()).unwrap().count(), 0, "nothing may be written");
    fx.host.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn expired_ticket_rejected_locally_and_by_host() {
    let fx = fixture().await;
    let dest = tempfile::tempdir().unwrap();

    // Zero TTL: the receiver refuses before even connecting.
    let t = fx.share(Duration::ZERO).await;
    assert!(matches!(fx.recv(&t.encode(), PW, dest.path()).await, Err(AppError::Expired)));

    // A tampered expiry in the ticket doesn't help: the host enforces its own clock.
    let mut t = fx.share(Duration::from_secs(1)).await;
    tokio::time::sleep(Duration::from_millis(2100)).await;
    t.expires_at_unix += 3600;
    assert!(matches!(fx.recv(&t.encode(), PW, dest.path()).await, Err(AppError::Expired)));
    fx.host.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn revoked_share_is_refused() {
    let fx = fixture().await;
    let t = fx.share(Duration::from_secs(3600)).await;
    let dest = tempfile::tempdir().unwrap();
    assert!(fx.host.revoke(&t.share_id));
    assert!(matches!(fx.recv(&t.encode(), PW, dest.path()).await, Err(AppError::Revoked)));
    fx.host.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_share_and_invalid_ticket() {
    let fx = fixture().await;
    let mut t = fx.share(Duration::from_secs(3600)).await;
    t.share_id = [9u8; 16];
    let dest = tempfile::tempdir().unwrap();
    assert!(matches!(fx.recv(&t.encode(), PW, dest.path()).await, Err(AppError::UnknownShare)));
    assert!(matches!(fx.recv("hermesticket://garbage", PW, dest.path()).await, Err(AppError::InvalidTicket(_))));
    fx.host.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unauthenticated_peers_cannot_fetch_blobs() {
    use iroh::endpoint::presets;
    use iroh::{Endpoint, RelayMode};

    let fx = fixture().await;
    let t = fx.share(Duration::from_secs(3600)).await;
    let hash = *blake3::hash(&fs::read(fx.project.path().join("shot.usda")).unwrap()).as_bytes();

    let ep = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
        .unwrap()
        .bind()
        .await
        .unwrap();
    let store = iroh_blobs::store::mem::MemStore::new();
    let res = async {
        let conn = ep.connect(t.host.clone(), iroh_blobs::ALPN).await?;
        store.remote().fetch(conn, iroh_blobs::Hash::from_bytes(hash)).await?;
        anyhow::Ok(())
    }
    .await;
    assert!(res.is_err(), "an unauthenticated peer fetched a blob");
    assert!(!store.has(iroh_blobs::Hash::from_bytes(hash)).await.unwrap());
    ep.close().await;
    fx.host.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn offline_host_is_reported() {
    let fx = fixture().await;
    let t = fx.share(Duration::from_secs(3600)).await.encode();
    fx.host.shutdown().await;
    let dest = tempfile::tempdir().unwrap();
    let res = tokio::time::timeout(Duration::from_secs(60), fx.recv(&t, PW, dest.path())).await.unwrap();
    assert!(matches!(res, Err(AppError::HostOffline(_))), "{res:?}");
}
