//! "Receive" tab: paste a link, enter the password, choose a destination, sync.

use std::path::PathBuf;

use eframe::egui;

use super::{centered_row, error_banner, fmt_bytes, fmt_duration, progress_block, success_banner, Bridge, UiEvent};
use crate::auth::{now_unix, ShareTicket};
use crate::config;
use crate::transfer::{receive, NetMode, ReceiveOptions, SyncSummary, TransferProgress};

#[derive(Default)]
pub struct ReceiveView {
    ticket: String,
    password: String,
    dest: Option<PathBuf>,
    progress: TransferProgress,
    task: Option<tokio::task::JoinHandle<()>>,
    error: Option<String>,
    result: Option<SyncSummary>,
}

impl ReceiveView {
    pub fn is_busy(&self) -> bool {
        self.task.is_some()
    }

    pub fn on_progress(&mut self, p: TransferProgress) {
        if self.task.is_some() {
            self.progress = p;
        }
    }

    pub fn on_finished(&mut self, r: Result<SyncSummary, String>) {
        self.task = None;
        match r {
            Ok(s) => self.result = Some(s),
            Err(e) => self.error = Some(e),
        }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, bridge: &Bridge) {
        if let Some(e) = &self.error {
            error_banner(ui, e);
            ui.add_space(6.0);
        }
        if let Some(s) = &self.result {
            success_banner(
                ui,
                &format!(
                    "Sync complete: {} downloaded ({}), {} already up to date.",
                    s.files_downloaded,
                    fmt_bytes(s.bytes_downloaded),
                    s.files_skipped
                ),
            );
            ui.add_space(6.0);
        }

        let busy = self.is_busy();
        ui.add_enabled_ui(!busy, |ui| {
            ui.strong("Share link");
            ui.add(
                egui::TextEdit::multiline(&mut self.ticket)
                    .hint_text("hermesticket://…")
                    .desired_rows(3)
                    .desired_width(f32::INFINITY)
                    .font(egui::TextStyle::Monospace),
            );
            if !self.ticket.trim().is_empty() {
                match ShareTicket::decode(&self.ticket) {
                    Ok(t) => {
                        let left = t.expires_at_unix.saturating_sub(now_unix());
                        let text = if left == 0 {
                            format!("“{}” — expired", t.label)
                        } else {
                            format!("“{}” from {} — expires in {}", t.label, t.host.id.fmt_short(), fmt_duration(left))
                        };
                        ui.label(egui::RichText::new(text).weak());
                    }
                    Err(e) => {
                        ui.label(egui::RichText::new(e.to_string()).color(ui.visuals().warn_fg_color));
                    }
                }
            }
            ui.add_space(8.0);

            ui.strong("Password");
            ui.add(egui::TextEdit::singleline(&mut self.password).password(true).desired_width(220.0));
            ui.add_space(8.0);

            ui.strong("Destination folder");
            centered_row(ui, |ui| {
                if ui.button("📁 Choose folder…").clicked() {
                    if let Some(dir) = rfd::FileDialog::new().set_title("Download into").pick_folder() {
                        self.dest = Some(dir);
                    }
                }
                match &self.dest {
                    Some(d) => ui.label(egui::RichText::new(d.display().to_string()).monospace()),
                    None => ui.label(egui::RichText::new("no folder selected").weak()),
                };
            });
            ui.label(
                egui::RichText::new("Files are placed at <destination>/<path in project>. Unchanged files are skipped.")
                    .weak()
                    .small(),
            );
            ui.add_space(12.0);
        });

        if busy {
            progress_block(ui, &self.progress);
            ui.add_space(6.0);
            if ui.button("✖ Cancel").clicked() {
                if let Some(t) = self.task.take() {
                    t.abort();
                }
                self.error = Some("Cancelled. Downloaded data is kept and the next sync will resume.".into());
            }
        } else {
            let ready = !self.ticket.trim().is_empty() && !self.password.trim().is_empty() && self.dest.is_some();
            if ui.add_enabled(ready, egui::Button::new("⬇ Download / Sync")).clicked() {
                self.start(bridge);
            }
        }
    }

    fn start(&mut self, bridge: &Bridge) {
        let Some(dest) = self.dest.clone() else { return };
        self.error = None;
        self.result = None;
        self.progress = TransferProgress::default();
        let opts = ReceiveOptions {
            ticket: self.ticket.clone(),
            password: self.password.clone(),
            dest_dir: dest,
            store_base: config::store_base_dir(),
            net: NetMode::Internet,
        };
        let b = bridge.clone();
        self.task = Some(bridge.spawn(async move {
            let pb = b.clone();
            let res = receive(opts, move |p| pb.send(UiEvent::RecvProgress(p))).await;
            b.send(UiEvent::RecvFinished(res.map_err(|e| e.to_string())));
        }));
    }
}
