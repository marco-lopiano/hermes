//! Folder scanning, BLAKE3 hashing and relative-path safety.
//!
//! Every shared file is identified by a `/`-separated path relative to the shared
//! root. The receiver recreates `<dest_dir>/<rel_path>` verbatim so USD relative
//! references (`@./textures/wood.<UDIM>.exr@`), sublayers and payloads keep working.

use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::config;
use crate::{AppError, Result};

/// One file in a shared project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    /// `/`-separated path relative to the shared root.
    pub rel_path: String,
    /// File size in bytes.
    pub size: u64,
    /// BLAKE3 hash of the file contents (identical to the iroh-blobs hash).
    pub hash: [u8; 32],
}

/// The list of files offered by a share.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProjectManifest {
    /// Name of the shared folder (informational only, never used as a path).
    pub root_name: String,
    pub entries: Vec<ManifestEntry>,
}

impl ProjectManifest {
    pub fn total_bytes(&self) -> u64 {
        self.entries.iter().map(|e| e.size).sum()
    }
}

/// A file discovered by [`scan_folder`], before hashing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedFile {
    pub abs_path: PathBuf,
    pub rel_path: String,
    pub size: u64,
}

/// Convert `path` (inside `root`) into a normalized `/`-separated relative path.
///
/// Fails if `path` is not inside `root` or contains non-UTF-8 components.
pub fn normalize_rel_path(root: &Path, path: &Path) -> Result<String> {
    let rel = path
        .strip_prefix(root)
        .map_err(|_| AppError::PathTraversal(format!("{} is outside {}", path.display(), root.display())))?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(os) => {
                let s = os.to_str().ok_or_else(|| {
                    AppError::PathTraversal(format!("non UTF-8 file name: {}", path.display()))
                })?;
                parts.push(s);
            }
            Component::CurDir => {}
            _ => {
                return Err(AppError::PathTraversal(format!(
                    "unexpected path component in {}",
                    path.display()
                )))
            }
        }
    }
    let joined = parts.join("/");
    validate_rel_path(&joined)?;
    Ok(joined)
}

/// Strictly validate a relative path received from a peer.
///
/// Rejects: empty paths, absolute paths (leading `/` or `\`), any backslash,
/// `..` / `.` / empty components, Windows drive or UNC prefixes and `:` anywhere
/// (alternate data streams), and NUL bytes. On success returns the platform path
/// to join onto the destination directory.
pub fn validate_rel_path(rel_path: &str) -> Result<PathBuf> {
    let bad = |why: &str| Err(AppError::PathTraversal(format!("{rel_path:?}: {why}")));

    if rel_path.is_empty() {
        return bad("empty path");
    }
    if rel_path.len() > 4096 {
        return bad("path too long");
    }
    if rel_path.starts_with('/') || rel_path.starts_with('\\') {
        return bad("absolute path");
    }
    if rel_path.contains('\\') {
        return bad("backslash is not allowed (paths must use '/')");
    }
    if rel_path.contains('\0') {
        return bad("NUL byte");
    }
    if rel_path.contains(':') {
        return bad("drive prefix or ':' is not allowed");
    }
    let mut out = PathBuf::new();
    for part in rel_path.split('/') {
        match part {
            "" => return bad("empty path component"),
            "." => return bad("'.' component"),
            ".." => return bad("'..' component escapes destination"),
            _ => {}
        }
        if part.chars().any(|c| c.is_control()) {
            return bad("control character in file name");
        }
        out.push(part);
    }
    // Defence in depth: the platform parser must agree it's a plain relative path.
    if out.is_absolute() || out.has_root() || !out.components().all(|c| matches!(c, Component::Normal(_))) {
        return bad("not a plain relative path");
    }
    Ok(out)
}

/// Validate `rel_path` and join it onto `dest_dir`, making sure the (existing part
/// of the) result cannot escape `dest_dir` via symlinked directories.
pub fn safe_dest_path(dest_dir: &Path, rel_path: &str) -> Result<PathBuf> {
    let rel = validate_rel_path(rel_path)?;
    let target = dest_dir.join(&rel);
    if !target.starts_with(dest_dir) {
        return Err(AppError::PathTraversal(rel_path.to_string()));
    }
    // Check the deepest existing ancestor after resolving symlinks.
    if let Ok(dest_canon) = dest_dir.canonicalize() {
        let mut probe = target.parent().map(Path::to_path_buf);
        while let Some(p) = probe {
            if p.exists() {
                let canon = p.canonicalize()?;
                if !canon.starts_with(&dest_canon) {
                    return Err(AppError::PathTraversal(format!(
                        "{rel_path:?}: resolves outside the destination via a symlink"
                    )));
                }
                break;
            }
            probe = p.parent().map(Path::to_path_buf);
        }
        if let Ok(meta) = std::fs::symlink_metadata(&target) {
            if meta.file_type().is_symlink() {
                return Err(AppError::PathTraversal(format!(
                    "{rel_path:?}: destination is a symlink"
                )));
            }
        }
    }
    Ok(target)
}

/// Recursively list shareable files under `root`, applying the CG ignore rules.
///
/// Results are sorted by relative path. Hashing is not performed here.
pub fn scan_folder(root: &Path) -> Result<Vec<ScannedFile>> {
    if !root.is_dir() {
        return Err(AppError::BadFolder(root.to_path_buf()));
    }
    let root = root.canonicalize()?;
    let mut files = Vec::new();
    let walker = WalkDir::new(&root)
        .follow_links(true)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            let name = e.file_name().to_string_lossy();
            if e.file_type().is_dir() {
                !config::is_ignored_dir_name(&name)
            } else {
                !config::is_ignored_file_name(&name)
            }
        });
    for entry in walker {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                tracing::warn!("skipping unreadable entry: {err}");
                continue;
            }
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let rel_path = match normalize_rel_path(&root, entry.path()) {
            Ok(r) => r,
            Err(err) => {
                tracing::warn!("skipping {}: {err}", entry.path().display());
                continue;
            }
        };
        let size = entry.metadata().map_err(|e| AppError::Io(e.into()))?.len();
        files.push(ScannedFile { abs_path: entry.path().to_path_buf(), rel_path, size });
    }
    files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(files)
}

/// BLAKE3 hash of a file, streamed (memory-mapped for large files).
pub fn hash_file(path: &Path) -> Result<[u8; 32]> {
    let mut hasher = blake3::Hasher::new();
    let len = std::fs::metadata(path)?.len();
    if len >= 16 * 1024 * 1024 {
        hasher.update_mmap_rayon(path)?;
    } else {
        let mut f = File::open(path)?;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Scan and hash a folder into a [`ProjectManifest`].
pub fn build_manifest(root: &Path) -> Result<ProjectManifest> {
    let files = scan_folder(root)?;
    let mut entries = Vec::with_capacity(files.len());
    for f in files {
        let hash = hash_file(&f.abs_path)?;
        entries.push(ManifestEntry { rel_path: f.rel_path, size: f.size, hash });
    }
    Ok(ProjectManifest { root_name: root_name(root), entries })
}

/// Display name of a folder.
pub fn root_name(root: &Path) -> String {
    root.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "project".to_string())
}

/// True if `path` exists as a regular file with exactly this size and BLAKE3 hash.
pub fn local_file_matches(path: &Path, size: u64, hash: &[u8; 32]) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_file() && m.len() == size => {}
        _ => return false,
    }
    matches!(hash_file(path), Ok(h) if &h == hash)
}
