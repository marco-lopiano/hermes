//! Hermes — minimal peer-to-peer file exchange for OpenUSD CG projects.
//!
//! The library is split into:
//! - [`config`]: TTL presets, CG-aware ignore rules, on-disk store locations.
//! - [`manifest`]: folder scanning, BLAKE3 hashing and relative-path safety.
//! - [`auth`]: share tickets, host-side share sessions and the SPAKE2 handshake.
//! - [`history`]: persistent sent/received history (no passwords).
//! - [`transfer`]: the iroh endpoint/router, control protocol and blob sync.
//! - [`ui`]: the egui desktop front-end.

pub mod auth;
pub mod config;
pub mod history;
pub mod manifest;
pub mod transfer;
pub mod ui;

use std::path::PathBuf;

/// Unified, human-readable application error.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("Invalid share link: {0}")]
    InvalidTicket(String),

    #[error("This share link has expired. Ask the sender for a new link.")]
    Expired,

    #[error("This share link was revoked by the sender.")]
    Revoked,

    #[error("Wrong password ({remaining} attempt(s) left before the link is locked).")]
    WrongPassword { remaining: u32 },

    #[error("Too many failed password attempts — this share link is locked. Ask the sender for a new link.")]
    LockedOut,

    #[error("The host does not know this share (it may have been stopped or the app restarted).")]
    UnknownShare,

    #[error("Unsafe path rejected (possible path traversal): {0}")]
    PathTraversal(String),

    #[error("Cannot reach the host — it may be offline or the app was closed: {0}")]
    HostOffline(String),

    #[error("Host authentication failed: the peer could not prove it knows the password.")]
    HostNotAuthenticated,

    #[error("Protocol error: {0}")]
    Protocol(String),

    #[error("Transfer failed: {0}")]
    Transfer(String),

    #[error("Integrity check failed for {path}: content does not match the expected BLAKE3 hash.")]
    Integrity { path: String },

    #[error("Folder not found or unreadable: {0}")]
    BadFolder(PathBuf),

    #[error("Blob store error: {0}")]
    Store(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T, E = AppError> = std::result::Result<T, E>;

pub use auth::{ShareSession, ShareTicket};
pub use manifest::{validate_rel_path, ManifestEntry, ProjectManifest};
pub use transfer::{TransferProgress, TransferStatus};
