//! "Receive" tab: paste a link, enter the password, choose a destination, sync.
//! Finished syncs are listed in the history panel at the bottom.

use std::path::PathBuf;

use eframe::egui;

use super::{
    centered_row, entry_card, error_banner, fmt_ago, fmt_bytes, fmt_duration, progress_block,
    reveal_in_file_manager, success_banner, Bridge, UiEvent,
};
use crate::auth::{now_unix, ShareTicket};
use crate::config;
use crate::history::{HistoryStore, ReceiveOutcome, ReceivedEntry};
use crate::transfer::{receive, NetMode, ReceiveOptions, SyncSummary, TransferProgress};

/// What will be recorded in the history when the running sync ends.
struct Pending {
    label: String,
    host: String,
    link: String,
    dest: PathBuf,
}

#[derive(Default)]
pub struct ReceiveView {
    ticket: String,
    password: String,
    dest: Option<PathBuf>,
    progress: TransferProgress,
    task: Option<tokio::task::JoinHandle<()>>,
    pending: Option<Pending>,
    error: Option<String>,
    result: Option<SyncSummary>,
    confirm_clear: bool,
}

enum Action {
    SyncAgain(String, PathBuf),
    Delete(u64),
    ClearAll,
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

    pub fn on_finished(&mut self, r: Result<SyncSummary, String>, history: &mut HistoryStore) {
        if self.task.take().is_none() {
            return; // a cancelled run reporting late
        }
        let outcome = match &r {
            Ok(s) => ReceiveOutcome::Completed {
                files_downloaded: s.files_downloaded,
                files_skipped: s.files_skipped,
                bytes_downloaded: s.bytes_downloaded,
            },
            Err(e) => ReceiveOutcome::Failed { error: e.clone() },
        };
        self.record(outcome, history);
        match r {
            Ok(s) => self.result = Some(s),
            Err(e) => self.error = Some(e),
        }
    }

    fn record(&mut self, outcome: ReceiveOutcome, history: &mut HistoryStore) {
        if let Some(p) = self.pending.take() {
            history.add_received(ReceivedEntry {
                id: 0,
                label: p.label,
                host: p.host,
                dest: p.dest,
                link: p.link,
                finished_at_unix: now_unix(),
                outcome,
            });
        }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, bridge: &Bridge, history: &mut HistoryStore) {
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
                self.record(ReceiveOutcome::Failed { error: "Cancelled".into() }, history);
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
        // Only links that parse are worth recording; others fail immediately.
        self.pending = ShareTicket::decode(&self.ticket).ok().map(|t| Pending {
            label: t.label.clone(),
            host: t.host.id.fmt_short().to_string(),
            link: t.encode(),
            dest: dest.clone(),
        });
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

    /// The history list shown in the bottom panel.
    pub fn history_ui(&mut self, ui: &mut egui::Ui, history: &mut HistoryStore) {
        let mut actions = Vec::new();
        let now = now_unix();
        let busy = self.is_busy();

        centered_row(ui, |ui| {
            ui.strong(format!("Received ({})", history.received().len()));
            if !history.received().is_empty() {
                if self.confirm_clear {
                    ui.label("Delete all entries?");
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
        if history.received().is_empty() {
            ui.label(egui::RichText::new("Projects you download appear here. Deleting an entry never deletes files.").weak());
        }

        for entry in history.received() {
            entry_card(ui, |ui| {
                centered_row(ui, |ui| {
                    ui.strong(&entry.label);
                    match &entry.outcome {
                        ReceiveOutcome::Completed { .. } => {
                            ui.label(egui::RichText::new("✔ Completed").color(egui::Color32::from_rgb(70, 170, 100)))
                        }
                        ReceiveOutcome::Failed { .. } => {
                            ui.label(egui::RichText::new("✖ Failed").color(ui.visuals().error_fg_color))
                        }
                    };
                    ui.label(egui::RichText::new(fmt_ago(entry.finished_at_unix, now)).weak().small());
                });
                match &entry.outcome {
                    ReceiveOutcome::Completed { files_downloaded, files_skipped, bytes_downloaded } => {
                        ui.label(
                            egui::RichText::new(format!(
                                "{files_downloaded} downloaded ({}) · {files_skipped} up to date · from {}",
                                fmt_bytes(*bytes_downloaded),
                                entry.host
                            ))
                            .small(),
                        );
                    }
                    ReceiveOutcome::Failed { error } => {
                        ui.label(egui::RichText::new(error).small().color(ui.visuals().error_fg_color));
                    }
                }
                ui.label(egui::RichText::new(entry.dest.display().to_string()).monospace().small().weak());

                centered_row(ui, |ui| {
                    let again = ui
                        .add_enabled(!busy, egui::Button::new("↻ Sync again"))
                        .on_hover_text("Fill in the link and destination above; enter the password to start");
                    if again.clicked() {
                        actions.push(Action::SyncAgain(entry.link.clone(), entry.dest.clone()));
                    }
                    if ui.button("📂 Open folder").clicked() {
                        reveal_in_file_manager(&entry.dest);
                    }
                    if ui.button("🗑 Delete").on_hover_text("Removes the entry only; files stay on disk").clicked() {
                        actions.push(Action::Delete(entry.id));
                    }
                });
            });
        }

        for action in actions {
            match action {
                Action::SyncAgain(link, dest) => {
                    self.ticket = link;
                    self.dest = Some(dest);
                    self.password.clear();
                    self.error = None;
                    self.result = None;
                }
                Action::Delete(id) => history.remove_received(id),
                Action::ClearAll => {
                    history.clear_received();
                    self.confirm_clear = false;
                }
            }
        }
    }
}
