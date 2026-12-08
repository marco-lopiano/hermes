//! Share tickets, host-side share sessions and the SPAKE2 password handshake.
//!
//! Security model:
//! - The ticket (`hermesticket://…`) carries only the share id, the host endpoint
//!   address and the expiry timestamp. **It never contains the password.**
//! - The password is verified with SPAKE2 (a PAKE): neither side ever sends the
//!   password or a hash of it, and an eavesdropper (or a fake host) cannot run an
//!   offline dictionary attack against it.
//! - The SPAKE2 identities are bound to the share id and to both peers' iroh
//!   endpoint ids (which QUIC/TLS already authenticates), so a handshake cannot be
//!   replayed against another share or relayed through a third peer.
//! - Both sides then prove possession of the derived key with HMAC-SHA256
//!   confirmation tags (mutual authentication).
//! - The host enforces expiry, manual revocation and a lockout after
//!   [`MAX_FAILED_ATTEMPTS`](crate::config::MAX_FAILED_ATTEMPTS) failed attempts.

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use iroh::{EndpointAddr, EndpointId};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use spake2::{Ed25519Group, Identity, Password, Spake2};

use crate::config::MAX_FAILED_ATTEMPTS;
use crate::manifest::ProjectManifest;
use crate::{AppError, Result};

/// URI scheme prefix of share tickets.
pub const TICKET_PREFIX: &str = "hermesticket://";
/// Current ticket format version.
pub const TICKET_VERSION: u8 = 1;
/// Current control-protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

/// Random identifier of a share.
pub type ShareId = [u8; 16];

/// Current wall-clock time as unix seconds.
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Lower-case hex of a share id.
pub fn share_id_hex(id: &ShareId) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parse the output of [`share_id_hex`].
pub fn parse_share_id_hex(s: &str) -> Option<ShareId> {
    if s.len() != 32 || !s.is_ascii() {
        return None;
    }
    let mut id = [0u8; 16];
    for (i, b) in id.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(id)
}

/// Generate a fresh random share id.
pub fn new_share_id() -> ShareId {
    rand::rngs::OsRng.gen()
}

/// Generate a human-friendly random password: `XXXX-XXXX-XXXX-XXXX` (80 bits).
///
/// Uses an unambiguous alphabet (no `0/O`, `1/I`).
pub fn generate_password() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut rng = rand::rngs::OsRng;
    (0..4)
        .map(|_| {
            (0..4)
                .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("-")
}

/// Normalize user-typed passwords (surrounding whitespace is ignored).
pub fn normalize_password(pw: &str) -> &str {
    pw.trim()
}

// ---------------------------------------------------------------------------
// Ticket
// ---------------------------------------------------------------------------

/// Everything a receiver needs to find and authenticate against a share —
/// except the password, which is exchanged out of band.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareTicket {
    pub version: u8,
    pub share_id: ShareId,
    /// Host endpoint id plus relay URL / direct addresses for dialing.
    pub host: EndpointAddr,
    pub expires_at_unix: u64,
    /// Display name of the shared folder.
    pub label: String,
}

impl ShareTicket {
    pub fn new(share_id: ShareId, host: EndpointAddr, expires_at_unix: u64, label: impl Into<String>) -> Self {
        Self { version: TICKET_VERSION, share_id, host, expires_at_unix, label: label.into() }
    }

    /// Encode as `hermesticket://<base64url(postcard)>`.
    pub fn encode(&self) -> String {
        let bytes = postcard::to_stdvec(self).expect("ticket serialization cannot fail");
        format!("{TICKET_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes))
    }

    /// Parse a ticket string, tolerating surrounding whitespace.
    pub fn decode(s: &str) -> Result<Self> {
        let s = s.trim();
        let body = s
            .get(..TICKET_PREFIX.len())
            .filter(|p| p.eq_ignore_ascii_case(TICKET_PREFIX))
            .map(|_| &s[TICKET_PREFIX.len()..])
            .ok_or_else(|| AppError::InvalidTicket(format!("it must start with {TICKET_PREFIX}")))?;
        // Strip whitespace/newlines that chat apps like to insert.
        let body: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        let body = body.trim_end_matches('=');
        if body.is_empty() {
            return Err(AppError::InvalidTicket("the link is empty".into()));
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| AppError::InvalidTicket("the link is corrupted (bad base64)".into()))?;
        let ticket: ShareTicket = postcard::from_bytes(&bytes)
            .map_err(|_| AppError::InvalidTicket("the link is corrupted or incomplete".into()))?;
        if ticket.version != TICKET_VERSION {
            return Err(AppError::InvalidTicket(format!(
                "unsupported link version {} (this app understands {TICKET_VERSION})",
                ticket.version
            )));
        }
        Ok(ticket)
    }

    /// Fail with [`AppError::Expired`] if `now >= expires_at_unix`.
    pub fn check_not_expired(&self, now: u64) -> Result<()> {
        if now >= self.expires_at_unix {
            Err(AppError::Expired)
        } else {
            Ok(())
        }
    }
}

impl std::fmt::Display for ShareTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.encode())
    }
}

impl std::str::FromStr for ShareTicket {
    type Err = AppError;
    fn from_str(s: &str) -> Result<Self> {
        Self::decode(s)
    }
}

// ---------------------------------------------------------------------------
// Host-side session
// ---------------------------------------------------------------------------

/// Host-side state of one share.
#[derive(Debug, Clone)]
pub struct ShareSession {
    pub share_id: ShareId,
    password: String,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    revoked: bool,
    /// Failed (or still in-flight) attempts. In-flight attempts are counted
    /// up-front so concurrent guessing cannot exceed the limit.
    attempts_against_limit: u32,
    pub manifest: ProjectManifest,
    pub root: PathBuf,
}

impl ShareSession {
    pub fn new(
        share_id: ShareId,
        password: impl Into<String>,
        now: u64,
        ttl: Duration,
        manifest: ProjectManifest,
        root: PathBuf,
    ) -> Self {
        Self {
            share_id,
            password: normalize_password(&password.into()).to_string(),
            created_at_unix: now,
            expires_at_unix: now.saturating_add(ttl.as_secs()),
            revoked: false,
            attempts_against_limit: 0,
            manifest,
            root,
        }
    }

    pub fn password(&self) -> &str {
        &self.password
    }

    pub fn revoke(&mut self) {
        self.revoked = true;
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked
    }

    pub fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at_unix
    }

    pub fn is_locked(&self) -> bool {
        self.attempts_against_limit >= MAX_FAILED_ATTEMPTS
    }

    pub fn failed_attempts(&self) -> u32 {
        self.attempts_against_limit
    }

    pub fn remaining_attempts(&self) -> u32 {
        MAX_FAILED_ATTEMPTS.saturating_sub(self.attempts_against_limit)
    }

    /// Seconds until expiry (0 if expired).
    pub fn remaining_secs(&self, now: u64) -> u64 {
        self.expires_at_unix.saturating_sub(now)
    }

    /// Whether the share may currently be accessed (ignores the password).
    pub fn check_access(&self, now: u64) -> Result<()> {
        if self.revoked {
            Err(AppError::Revoked)
        } else if self.is_expired(now) {
            Err(AppError::Expired)
        } else if self.is_locked() {
            Err(AppError::LockedOut)
        } else {
            Ok(())
        }
    }

    /// Start a password attempt: checks access and reserves one attempt.
    pub fn begin_attempt(&mut self, now: u64) -> Result<()> {
        self.check_access(now)?;
        self.attempts_against_limit += 1;
        Ok(())
    }

    /// The attempt started with [`begin_attempt`](Self::begin_attempt) succeeded.
    pub fn attempt_succeeded(&mut self) {
        self.attempts_against_limit = self.attempts_against_limit.saturating_sub(1);
    }

    /// The attempt failed (wrong password or aborted). Returns the error to report.
    pub fn attempt_failed(&self) -> AppError {
        if self.is_locked() {
            AppError::LockedOut
        } else {
            AppError::WrongPassword { remaining: self.remaining_attempts() }
        }
    }

    /// Validate a full attempt in one step with a plaintext password. Mostly
    /// useful for tests and local checks; the network path uses SPAKE2.
    pub fn try_password(&mut self, candidate: &str, now: u64) -> Result<()> {
        self.begin_attempt(now)?;
        if constant_time_eq(normalize_password(candidate).as_bytes(), self.password.as_bytes()) {
            self.attempt_succeeded();
            Ok(())
        } else {
            Err(self.attempt_failed())
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut mac = Hmac::<Sha256>::new_from_slice(b"hermes/ct-eq").expect("hmac key");
    mac.update(a);
    let tag = mac.finalize().into_bytes();
    let mut mac = Hmac::<Sha256>::new_from_slice(b"hermes/ct-eq").expect("hmac key");
    mac.update(b);
    mac.verify(&tag).is_ok()
}

// ---------------------------------------------------------------------------
// Control protocol messages
// ---------------------------------------------------------------------------

/// Receiver → host frames on the `/hermes/auth-manifest/1` ALPN.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AuthRequest {
    /// First message: which share, and the receiver's SPAKE2 message.
    Hello { protocol_version: u16, share_id: ShareId, pake_msg: Vec<u8> },
    /// Key confirmation from the receiver.
    Confirm { mac: [u8; 32] },
}

/// Host → receiver frames.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AuthResponse {
    /// The host's SPAKE2 message.
    Challenge { pake_msg: Vec<u8> },
    /// Password verified; host key confirmation plus the manifest.
    Granted { host_mac: [u8; 32], manifest: ProjectManifest },
    Rejected(RejectReason),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RejectReason {
    UnknownShare,
    Expired,
    Revoked,
    WrongPassword { remaining: u32 },
    LockedOut,
    Protocol(String),
}

impl From<RejectReason> for AppError {
    fn from(r: RejectReason) -> Self {
        match r {
            RejectReason::UnknownShare => AppError::UnknownShare,
            RejectReason::Expired => AppError::Expired,
            RejectReason::Revoked => AppError::Revoked,
            RejectReason::WrongPassword { remaining } => AppError::WrongPassword { remaining },
            RejectReason::LockedOut => AppError::LockedOut,
            RejectReason::Protocol(m) => AppError::Protocol(m),
        }
    }
}

impl RejectReason {
    /// Map an access error to what is sent over the wire.
    pub fn from_error(e: &AppError) -> Self {
        match e {
            AppError::Expired => RejectReason::Expired,
            AppError::Revoked => RejectReason::Revoked,
            AppError::LockedOut => RejectReason::LockedOut,
            AppError::WrongPassword { remaining } => RejectReason::WrongPassword { remaining: *remaining },
            AppError::UnknownShare => RejectReason::UnknownShare,
            other => RejectReason::Protocol(other.to_string()),
        }
    }
}

// ---------------------------------------------------------------------------
// SPAKE2
// ---------------------------------------------------------------------------

fn identities(share_id: &ShareId, receiver: &EndpointId, host: &EndpointId) -> (Identity, Identity) {
    let mut a = b"hermes/v1/receiver/".to_vec();
    a.extend_from_slice(share_id);
    a.extend_from_slice(receiver.as_bytes());
    let mut b = b"hermes/v1/host/".to_vec();
    b.extend_from_slice(share_id);
    b.extend_from_slice(host.as_bytes());
    (Identity::new(&a), Identity::new(&b))
}

/// Shared key established by SPAKE2, used only to derive confirmation tags.
pub struct SessionKey {
    key: Vec<u8>,
    share_id: ShareId,
}

impl SessionKey {
    fn tag(&self, role: &[u8]) -> Hmac<Sha256> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key).expect("hmac accepts any key length");
        mac.update(b"hermes/v1/confirm/");
        mac.update(role);
        mac.update(&self.share_id);
        mac
    }

    pub fn receiver_confirmation(&self) -> [u8; 32] {
        self.tag(b"receiver").finalize().into_bytes().into()
    }

    pub fn host_confirmation(&self) -> [u8; 32] {
        self.tag(b"host").finalize().into_bytes().into()
    }

    pub fn verify_receiver(&self, mac: &[u8; 32]) -> bool {
        self.tag(b"receiver").verify_slice(mac).is_ok()
    }

    pub fn verify_host(&self, mac: &[u8; 32]) -> bool {
        self.tag(b"host").verify_slice(mac).is_ok()
    }
}

/// Receiver side of the handshake.
pub struct ReceiverPake {
    state: Spake2<Ed25519Group>,
    share_id: ShareId,
}

impl ReceiverPake {
    /// Returns the state and the message to send in [`AuthRequest::Hello`].
    pub fn start(password: &str, share_id: ShareId, receiver: &EndpointId, host: &EndpointId) -> (Self, Vec<u8>) {
        let (a, b) = identities(&share_id, receiver, host);
        let pw = Password::new(normalize_password(password).as_bytes());
        let (state, msg) = Spake2::<Ed25519Group>::start_a(&pw, &a, &b);
        (Self { state, share_id }, msg)
    }

    pub fn finish(self, host_msg: &[u8]) -> Result<SessionKey> {
        let key = self
            .state
            .finish(host_msg)
            .map_err(|e| AppError::Protocol(format!("invalid PAKE message from host: {e:?}")))?;
        Ok(SessionKey { key, share_id: self.share_id })
    }
}

/// Host side of the handshake: consumes the receiver message, returns the reply
/// message and the derived key.
pub fn host_pake_respond(
    password: &str,
    share_id: ShareId,
    receiver: &EndpointId,
    host: &EndpointId,
    receiver_msg: &[u8],
) -> Result<(Vec<u8>, SessionKey)> {
    let (a, b) = identities(&share_id, receiver, host);
    let pw = Password::new(normalize_password(password).as_bytes());
    let (state, msg) = Spake2::<Ed25519Group>::start_b(&pw, &a, &b);
    let key = state
        .finish(receiver_msg)
        .map_err(|e| AppError::Protocol(format!("invalid PAKE message from receiver: {e:?}")))?;
    Ok((msg, SessionKey { key, share_id }))
}
