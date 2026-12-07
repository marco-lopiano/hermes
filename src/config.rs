//! Static configuration: share lifetimes, CG ignore filters and store locations.

use std::path::{Path, PathBuf};
use std::time::Duration;

/// Maximum number of failed password attempts before a share is locked.
pub const MAX_FAILED_ATTEMPTS: u32 = 5;

/// A selectable share lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TtlPreset {
    pub label: &'static str,
    pub duration: Duration,
}

/// Default TTL presets offered in the UI (1h, 6h, 24h).
pub const TTL_PRESETS: [TtlPreset; 3] = [
    TtlPreset { label: "1 hour", duration: Duration::from_secs(60 * 60) },
    TtlPreset { label: "6 hours", duration: Duration::from_secs(6 * 60 * 60) },
    TtlPreset { label: "24 hours", duration: Duration::from_secs(24 * 60 * 60) },
];

/// Index into [`TTL_PRESETS`] selected by default.
pub const DEFAULT_TTL_INDEX: usize = 1;

/// Directory names that are never shared (matched against any path component).
pub const IGNORED_DIRS: &[&str] = &[
    ".git",
    ".svn",
    ".hg",
    ".mayaSwatches",
    "__pycache__",
    ".Trashes",
    ".Spotlight-V100",
    ".fseventsd",
];

/// Exact file names that are never shared.
pub const IGNORED_FILES: &[&str] = &[".DS_Store", "Thumbs.db", "desktop.ini", "Desktop.ini"];

/// File-name suffixes that are never shared (lock, swap, backup and autosave files).
///
/// Note: suffix matching is case-insensitive.
pub const IGNORED_SUFFIXES: &[&str] = &[
    ".hip.lc",     // Houdini lock copy
    ".hiplc.lock", // Houdini lock
    ".blend1",     // Blender backup
    ".blend2",
    ".lock",
    ".lck",
    ".swp",
    ".swo",
    ".swx",
    ".tmp",
    ".hermes-partial", // our own in-flight downloads
];

/// File-name prefixes that are never shared (editor/office lock files).
pub const IGNORED_PREFIXES: &[&str] = &["~$", ".~lock.", "._"];

/// Returns true if a single file name should be ignored.
pub fn is_ignored_file_name(name: &str) -> bool {
    if IGNORED_FILES.contains(&name) {
        return true;
    }
    if IGNORED_PREFIXES.iter().any(|p| name.starts_with(p)) {
        return true;
    }
    // Vim/Emacs style backups: "foo~", "#foo#"
    if name.ends_with('~') || (name.starts_with('#') && name.ends_with('#') && name.len() > 1) {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    IGNORED_SUFFIXES.iter().any(|s| lower.ends_with(s))
}

/// Returns true if a directory name should be skipped entirely.
pub fn is_ignored_dir_name(name: &str) -> bool {
    IGNORED_DIRS.contains(&name)
}

/// Returns true if a `/`-separated relative path should be ignored.
pub fn is_ignored_rel_path(rel_path: &str) -> bool {
    let mut parts = rel_path.split('/').peekable();
    while let Some(part) = parts.next() {
        if parts.peek().is_some() {
            if is_ignored_dir_name(part) {
                return true;
            }
        } else {
            return is_ignored_file_name(part);
        }
    }
    false
}

/// Base directory for Hermes' disk-backed blob stores.
///
/// Uses the OS cache directory (e.g. `~/Library/Caches/hermes` on macOS) and falls
/// back to the temp dir, so multi-GB transfers never live in RAM.
pub fn store_base_dir() -> PathBuf {
    dirs::cache_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("hermes")
}

/// Blob store used when hosting shares.
pub fn send_store_dir(base: &Path) -> PathBuf {
    base.join("send-store")
}

/// Per-share blob store used while receiving. Kept between runs so interrupted
/// transfers resume; removed after a fully successful sync.
pub fn recv_store_dir(base: &Path, share_id_hex: &str) -> PathBuf {
    base.join("recv-store").join(share_id_hex)
}

/// Suffix appended to files while they are being written to the destination.
pub const PARTIAL_SUFFIX: &str = ".hermes-partial";
