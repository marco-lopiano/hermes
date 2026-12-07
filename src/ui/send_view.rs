//! "Send" tab: pick a folder, set a password and lifetime, share the link.

use std::path::PathBuf;
use std::time::Instant;

use eframe::egui;

use super::{centered_row, error_banner, fmt_bytes, fmt_duration, progress_block, success_banner, Bridge, UiEvent};
use crate::auth::{generate_password, now_unix, ShareTicket};
use crate::config::{DEFAULT_TTL_INDEX, TTL_PRESETS};
use crate::transfer::{Host, TransferProgress};

struct ActiveShare {
    host: Host,
    ticket: ShareTicket,
    link: String,
}

pub struct SendView {
    folder: Option<PathBuf>,
    password: String,
    show_password: bool,
    ttl_index: usize,
    preparing: bool,
    progress: TransferProgress,
    active: Option<ActiveShare>,
    error: Option<String>,
    copied: Option<(&'static str, Instant)>,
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
            active: None,
            error: None,
            copied: None,
        }
    }
}

impl SendView {
    pub fn is_active(&self) -> bool {
        self.preparing || self.active.is_some()
    }

    pub fn on_progress(&mut self, p: TransferProgress) {
        self.progress = p;
    }

    pub fn on_ready(&mut self, host: Host, ticket: ShareTicket) {
        self.preparing = false;
        let link = ticket.encode();
        self.active = Some(ActiveShare { host, ticket, link });
    }

    pub fn on_failed(&mut self, e: String) {
        self.preparing = false;
        self.error = Some(e);
    }

    fn copy(&mut self, ui: &egui::Ui, what: &'static str, text: String) {
        ui.ctx().copy_text(text);
        self.copied = Some((what, Instant::now()));
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, bridge: &Bridge) {
        if let Some(e) = &self.error {
            error_banner(ui, e);
            ui.add_space(6.0);
        }
        if self.active.is_some() {
            self.active_ui(ui);
        } else {
            self.setup_ui(ui, bridge);
        }
        if let Some((what, t)) = self.copied {
            if t.elapsed().as_secs() < 3 {
                ui.label(egui::RichText::new(format!("{what} copied to clipboard")).weak());
            }
        }
    }

    fn setup_ui(&mut self, ui: &mut egui::Ui, bridge: &Bridge) {
        let enabled = !self.preparing;
        ui.add_enabled_ui(enabled, |ui| {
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
                    self.copy(ui, "Password", pw);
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
                Ok((host, ticket)) => b.send(UiEvent::ShareReady { host, ticket }),
                Err(e) => b.send(UiEvent::SendFailed(e.to_string())),
            }
        });
    }

    fn active_ui(&mut self, ui: &mut egui::Ui) {
        let Some(active) = &self.active else { return };
        let status = active.host.share_status(&active.ticket.share_id);
        let now = now_unix();

        let (revoked, expired, locked) = match &status {
            Some(s) => (s.revoked, now >= s.expires_at_unix, s.locked),
            None => (true, false, false),
        };
        if revoked {
            error_banner(ui, "This share was revoked. The link no longer works.");
        } else if expired {
            error_banner(ui, "This share has expired.");
        } else if locked {
            error_banner(ui, "Locked after too many wrong passwords. Peers already connected keep access; create a new share for anyone else.");
        } else {
            success_banner(ui, &format!("Sharing “{}” — keep Hermes open while your collaborator downloads.", active.ticket.label));
        }
        ui.add_space(8.0);

        ui.strong("Share link");
        let mut link = active.link.clone();
        ui.add(
            egui::TextEdit::multiline(&mut link)
                .desired_rows(3)
                .desired_width(f32::INFINITY)
                .font(egui::TextStyle::Monospace),
        );
        let link = active.link.clone();
        let pw = self.password.trim().to_string();
        centered_row(ui, |ui| {
            if ui.button("📋 Copy link").clicked() {
                self.copy(ui, "Link", link);
            }
            if ui.button("📋 Copy password").clicked() {
                self.copy(ui, "Password", pw);
            }
        });
        ui.label(
            egui::RichText::new("Send the password through a different channel than the link (e.g. link by email, password by chat).")
                .weak()
                .small(),
        );
        ui.add_space(8.0);

        let Some(active) = &self.active else { return };
        if let Some(s) = &status {
            centered_row(ui, |ui| egui::Grid::new("share_status").num_columns(2).spacing([12.0, 4.0]).show(ui, |ui| {
                ui.label("Files");
                ui.label(format!("{} ({})", s.files, fmt_bytes(s.bytes)));
                ui.end_row();
                ui.label("Expires in");
                ui.label(if expired { "expired".to_string() } else { fmt_duration(s.expires_at_unix - now) });
                ui.end_row();
                ui.label("Connected peers");
                ui.label(s.authorized_peers.to_string());
                ui.end_row();
                ui.label("Failed attempts");
                ui.label(format!("{} / {}", s.failed_attempts, crate::config::MAX_FAILED_ATTEMPTS));
                ui.end_row();
            }));
        }
        ui.add_space(12.0);

        let host = active.host.clone();
        let share_id = active.ticket.share_id;
        centered_row(ui, |ui| {
            if !revoked && ui.button("⛔ Revoke link").clicked() {
                host.revoke(&share_id);
            }
            if ui.button("➕ New share").clicked() {
                host.revoke(&share_id);
                host.remove_share(&share_id);
                self.active = None;
                self.password = generate_password();
                self.error = None;
            }
        });
    }
}
