//! "Send" tab: pick a folder, set a password and lifetime, create share links.
//! Created shares are listed in the history panel at the bottom.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Instant;

use eframe::egui;

use super::{
    centered_row, entry_card, error_banner, fmt_ago, fmt_bytes, fmt_duration, progress_block,
    reveal_in_file_manager, success_banner, Bridge, UiEvent,
};
use crate::auth::{generate_password, now_unix, parse_share_id_hex, share_id_hex, ShareTicket};
use crate::config::{DEFAULT_TTL_INDEX, MAX_FAILED_ATTEMPTS, TTL_PRESETS};
use crate::history::{HistoryStore, SentEntry};
use crate::transfer::{Host, ShareStatus, TransferProgress};

pub struct SendView {
    folder: Option<PathBuf>,
    password: String,
    show_password: bool,
    ttl_index: usize,
    preparing: bool,
    progress: TransferProgress,
    error: Option<String>,
    notice: Option<String>,
    copied: Option<(&'static str, Instant)>,
    /// The running host, once a share has been created.
    host: Option<Host>,
    /// Passwords of shares created in this session, by hex share id.
    /// Kept in memory only — never saved with the history.
    passwords: HashMap<String, String>,
    confirm_clear: bool,
}

impl Default for SendView {
    fn default() -> Self {
        Self {
            folder: None,
            password: generate_password(),
            show_password: true,
            ttl_index: DEFAULT_TTL_INDEX,
            preparing: false,
            progress: TransferProgress::default(),
            error: None,
            notice: None,
            copied: None,
            host: None,
            passwords: HashMap::new(),
            confirm_clear: false,
        }
    }
}

/// What a click in the history list asks for (applied after drawing).
enum Action {
    Copy(&'static str, String),
    Revoke(String),
    Delete(u64, String),
    ClearAll,
}

impl SendView {
    pub fn is_active(&self) -> bool {
        self.preparing || !self.passwords.is_empty()
    }

    pub fn on_progress(&mut self, p: TransferProgress) {
        self.progress = p;
    }

    pub fn on_ready(&mut self, host: Host, ticket: ShareTicket, folder: PathBuf, password: String, history: &mut HistoryStore) {
        self.preparing = false;
        let status = host.share_status(&ticket.share_id);
        let hex = share_id_hex(&ticket.share_id);
        history.add_sent(SentEntry {
            id: 0,
            share_id: hex.clone(),
            label: ticket.label.clone(),
            folder,
            link: ticket.encode(),
            created_at_unix: now_unix(),
            expires_at_unix: ticket.expires_at_unix,
            files: status.as_ref().map_or(0, |s| s.files as u64),
            bytes: status.as_ref().map_or(0, |s| s.bytes),
        });
        self.passwords.insert(hex, password);
        self.host = Some(host);
        // Fresh password for the next share.
        self.password = generate_password();
        self.notice = Some(format!("Share link for “{}” created. Copy it from the history below.", ticket.label));
    }

    pub fn on_failed(&mut self, e: String) {
        self.preparing = false;
        self.error = Some(e);
    }

    fn copy(&mut self, ctx: &egui::Context, what: &'static str, text: String) {
        ctx.copy_text(text);
        self.copied = Some((what, Instant::now()));
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, bridge: &Bridge) {
        if let Some(e) = &self.error {
            error_banner(ui, e);
            ui.add_space(6.0);
        } else if let Some(n) = &self.notice {
            success_banner(ui, n);
            ui.add_space(6.0);
        }
        self.setup_ui(ui, bridge);
        if let Some((what, t)) = self.copied {
            if t.elapsed().as_secs() < 3 {
                ui.label(egui::RichText::new(format!("{what} copied to clipboard")).weak());
            }
        }
    }

    fn setup_ui(&mut self, ui: &mut egui::Ui, bridge: &Bridge) {
        let enabled = !self.preparing;
        ui.add_enabled_ui(enabled, |ui| {
            ui.add_space(4.0);
            ui.strong("Project folder");
            centered_row(ui, |ui| {
                if ui.button("📁 Choose folder…").clicked() {
                    if let Some(dir) = rfd::FileDialog::new().set_title("Folder to share").pick_folder() {
                        self.folder = Some(dir);
                        self.error = None;
                    }
                }
                match &self.folder {
                    Some(f) => ui.label(egui::RichText::new(f.display().to_string()).monospace()),
                    None => ui.label(egui::RichText::new("no folder selected").weak()),
                };
            });
            ui.add_space(8.0);

            ui.strong("Password");
            centered_row(ui, |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.password)
                        .password(!self.show_password)
                        .desired_width(220.0)
                        .font(egui::TextStyle::Monospace),
                );
                ui.checkbox(&mut self.show_password, "show");
            });

            centered_row(ui, |ui| {
                if ui.button("🎲 Generate").clicked() {
                    self.password = generate_password();
                }
                if ui.button("📋 Copy").clicked() {
                    let pw = self.password.trim().to_string();
                    self.copy(ui.ctx(), "Password", pw);
                }
            });

            ui.add_space(8.0);

            ui.strong("Link expires after");
            centered_row(ui, |ui| {
                for (i, preset) in TTL_PRESETS.iter().enumerate() {
                    ui.radio_value(&mut self.ttl_index, i, preset.label);
                }
            });
            ui.add_space(12.0);

            let can_start = self.folder.is_some() && !self.password.trim().is_empty();
            if ui.add_enabled(can_start, egui::Button::new("🔗 Create share link")).clicked() {
                self.start(bridge);
            }
        });

        if self.preparing {
            ui.add_space(8.0);
            progress_block(ui, &self.progress);
        }
    }

    fn start(&mut self, bridge: &Bridge) {
        let Some(folder) = self.folder.clone() else { return };
        self.error = None;
        self.notice = None;
        self.preparing = true;
        self.progress = TransferProgress::default();
        let password = self.password.trim().to_string();
        let ttl = TTL_PRESETS[self.ttl_index].duration;
        let b = bridge.clone();
        bridge.spawn(async move {
            let res: crate::Result<(Host, ShareTicket)> = async {
                let host = b.host().await?;
                let pb = b.clone();
                let ticket = host
                    .create_share(&folder, &password, ttl, move |p| pb.send(UiEvent::SendProgress(p)))
                    .await?;
                Ok((host, ticket))
            }
            .await;
            match res {
                Ok((host, ticket)) => b.send(UiEvent::ShareReady { host, ticket, folder, password }),
                Err(e) => b.send(UiEvent::SendFailed(e.to_string())),
            }
        });
    }

    fn live_status(&self, share_id_hex: &str) -> Option<ShareStatus> {
        let host = self.host.as_ref()?;
        host.share_status(&parse_share_id_hex(share_id_hex)?)
    }

    /// Stop a share that is still being served (no-op otherwise).
    fn stop_share(&mut self, share_id_hex: &str, remove: bool) {
        if let (Some(host), Some(id)) = (&self.host, parse_share_id_hex(share_id_hex)) {
            host.revoke(&id);
            if remove {
                host.remove_share(&id);
            }
        }
        if remove {
            self.passwords.remove(share_id_hex);
        }
    }

    /// The history list shown in the bottom panel.
    pub fn history_ui(&mut self, ui: &mut egui::Ui, history: &mut HistoryStore) {
        let mut actions = Vec::new();
        let now = now_unix();

        centered_row(ui, |ui| {
            ui.strong(format!("Sent ({})", history.sent().len()));
            if !history.sent().is_empty() {
                if self.confirm_clear {
                    ui.label("Delete all entries and stop active shares?");
                    if ui.button("Yes, clear").clicked() {
                        actions.push(Action::ClearAll);
                    }
                    if ui.button("No").clicked() {
                        self.confirm_clear = false;
                    }
                } else if ui.small_button("Clear all").clicked() {
                    self.confirm_clear = true;
                }
            }
        });
        if history.sent().is_empty() {
            ui.label(egui::RichText::new("Share links you create appear here.").weak());
        }

        for entry in history.sent() {
            let status = self.live_status(&entry.share_id);
            let password = self.passwords.get(&entry.share_id);
            let serving = status.as_ref().is_some_and(|s| !s.revoked && now < s.expires_at_unix);

            let (state, color) = match &status {
                Some(s) if s.revoked => ("Revoked".to_string(), ui.visuals().error_fg_color),
                Some(s) if now >= s.expires_at_unix => ("Expired".to_string(), ui.visuals().weak_text_color()),
                Some(s) if s.locked => ("Locked (too many wrong passwords)".to_string(), ui.visuals().warn_fg_color),
                Some(s) => (format!("● Active · expires in {}", fmt_duration(s.expires_at_unix - now)), egui::Color32::from_rgb(70, 170, 100)),
                None if now >= entry.expires_at_unix => ("Expired".to_string(), ui.visuals().weak_text_color()),
                None => ("Ended (Hermes was closed)".to_string(), ui.visuals().weak_text_color()),
            };

            entry_card(ui, |ui| {
                centered_row(ui, |ui| {
                    ui.strong(&entry.label);
                    ui.label(egui::RichText::new(state).color(color));
                });
                ui.label(
                    egui::RichText::new(format!(
                        "{} files · {} · created {}",
                        entry.files,
                        fmt_bytes(entry.bytes),
                        fmt_ago(entry.created_at_unix, now)
                    ))
                    .weak()
                    .small(),
                );
                ui.label(egui::RichText::new(entry.folder.display().to_string()).monospace().small().weak());

                if serving {
                    let mut link = entry.link.clone();
                    ui.add(
                        egui::TextEdit::singleline(&mut link)
                            .desired_width(f32::INFINITY)
                            .font(egui::TextStyle::Monospace),
                    );
                    if let Some(s) = &status {
                        ui.label(
                            egui::RichText::new(format!(
                                "{} connected peer(s) · {} / {} failed attempts",
                                s.authorized_peers, s.failed_attempts, MAX_FAILED_ATTEMPTS
                            ))
                            .small(),
                        );
                    }
                }

                centered_row(ui, |ui| {
                    if serving {
                        if ui.button("📋 Copy link").clicked() {
                            actions.push(Action::Copy("Link", entry.link.clone()));
                        }
                        if let Some(pw) = password {
                            if ui.button("📋 Copy password").clicked() {
                                actions.push(Action::Copy("Password", pw.clone()));
                            }
                        }
                        if ui.button("⛔ Revoke").clicked() {
                            actions.push(Action::Revoke(entry.share_id.clone()));
                        }
                    }
                    if ui.button("📂 Show folder").clicked() {
                        reveal_in_file_manager(&entry.folder);
                    }
                    let del = ui.button("🗑 Delete");
                    let del = if serving { del.on_hover_text("Also stops this share") } else { del };
                    if del.clicked() {
                        actions.push(Action::Delete(entry.id, entry.share_id.clone()));
                    }
                });
            });
        }

        for action in actions {
            match action {
                Action::Copy(what, text) => self.copy(ui.ctx(), what, text),
                Action::Revoke(share) => self.stop_share(&share, false),
                Action::Delete(id, share) => {
                    self.stop_share(&share, true);
                    history.remove_sent(id);
                }
                Action::ClearAll => {
                    let shares: Vec<String> = history.sent().iter().map(|e| e.share_id.clone()).collect();
                    for s in shares {
                        self.stop_share(&s, true);
                    }
                    history.clear_sent();
                    self.confirm_clear = false;
                }
            }
        }
    }
}
