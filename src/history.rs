//! Persistent history of sent shares and received syncs.
//!
//! Stored as JSON in the OS data directory (e.g. `~/Library/Application Support/hermes/history.json`).
//! **Passwords are never written to disk**: entries keep only the share link
//! (which contains no secret), names, paths and transfer statistics.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::Result;

/// Maximum entries kept per list; the oldest are dropped first.
pub const MAX_ENTRIES: usize = 200;
const FORMAT_VERSION: u32 = 1;

/// A share created on this machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentEntry {
    pub id: u64,
    /// Hex share id, used to match the entry with a share that is still live.
    pub share_id: String,
    pub label: String,
    pub folder: PathBuf,
    pub link: String,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    pub files: u64,
    pub bytes: u64,
}

/// How a receive ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReceiveOutcome {
    Completed { files_downloaded: u64, files_skipped: u64, bytes_downloaded: u64 },
    Failed { error: String },
}

/// A sync run on this machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceivedEntry {
    pub id: u64,
    pub label: String,
    /// Short form of the host's endpoint id.
    pub host: String,
    pub dest: PathBuf,
    pub link: String,
    pub finished_at_unix: u64,
    pub outcome: ReceiveOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct History {
    pub version: u32,
    /// Newest first.
    pub sent: Vec<SentEntry>,
    /// Newest first.
    pub received: Vec<ReceivedEntry>,
    next_id: u64,
}

impl Default for History {
    fn default() -> Self {
        Self { version: FORMAT_VERSION, sent: Vec::new(), received: Vec::new(), next_id: 1 }
    }
}

impl History {
    fn take_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }
}

/// Default location of the history file.
pub fn default_history_path() -> PathBuf {
    dirs::data_dir()
        .unwrap_or_else(crate::config::store_base_dir)
        .join("hermes")
        .join("history.json")
}

/// History bound to a file; every change is saved immediately.
#[derive(Debug)]
pub struct HistoryStore {
    path: PathBuf,
    data: History,
    /// Last load/save problem, for display in the UI.
    pub last_error: Option<String>,
}

impl HistoryStore {
    /// Load the history at `path`. A missing file gives an empty history; an
    /// unreadable one is moved aside to `history.json.bak` instead of being lost.
    pub fn open(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let mut last_error = None;
        let data = match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<History>(&bytes) {
                Ok(h) => h,
                Err(e) => {
                    let bak = path.with_extension("json.bak");
                    let _ = std::fs::rename(&path, &bak);
                    last_error = Some(format!("History file was unreadable ({e}); a backup was saved to {}", bak.display()));
                    History::default()
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => History::default(),
            Err(e) => {
                last_error = Some(format!("Could not read history: {e}"));
                History::default()
            }
        };
        Self { path, data, last_error }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn sent(&self) -> &[SentEntry] {
        &self.data.sent
    }

    pub fn received(&self) -> &[ReceivedEntry] {
        &self.data.received
    }

    /// Add a sent entry (its `id` is assigned here) and save.
    pub fn add_sent(&mut self, mut entry: SentEntry) -> u64 {
        entry.id = self.data.take_id();
        let id = entry.id;
        self.data.sent.insert(0, entry);
        self.data.sent.truncate(MAX_ENTRIES);
        self.persist();
        id
    }

    /// Add a received entry (its `id` is assigned here) and save.
    pub fn add_received(&mut self, mut entry: ReceivedEntry) -> u64 {
        entry.id = self.data.take_id();
        let id = entry.id;
        self.data.received.insert(0, entry);
        self.data.received.truncate(MAX_ENTRIES);
        self.persist();
        id
    }

    pub fn remove_sent(&mut self, id: u64) {
        self.data.sent.retain(|e| e.id != id);
        self.persist();
    }

    pub fn remove_received(&mut self, id: u64) {
        self.data.received.retain(|e| e.id != id);
        self.persist();
    }

    pub fn clear_sent(&mut self) {
        self.data.sent.clear();
        self.persist();
    }

    pub fn clear_received(&mut self) {
        self.data.received.clear();
        self.persist();
    }

    fn persist(&mut self) {
        self.last_error = self.save().err().map(|e| format!("Could not save history: {e}"));
    }

    /// Write atomically (temp file + rename) so a crash never leaves a half file.
    pub fn save(&self) -> Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let json = serde_json::to_vec_pretty(&self.data).map_err(std::io::Error::other)?;
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, json)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}
