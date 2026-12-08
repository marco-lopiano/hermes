//! egui front-end. The UI thread never blocks on networking: work runs on the
//! tokio runtime and reports back through an [`UiEvent`] channel that is drained
//! once per frame.

mod receive_view;
mod send_view;

use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use eframe::egui;

use crate::auth::ShareTicket;
use crate::history::{default_history_path, HistoryStore};
use crate::transfer::{Host, HostConfig, SyncSummary, TransferProgress};

pub use receive_view::ReceiveView;
pub use send_view::SendView;

/// Lazily-started host shared between the UI and `main` (for clean shutdown).
pub type SharedHost = Arc<Mutex<Option<Host>>>;

/// Messages from background tasks to the UI.
#[derive(Debug)]
pub enum UiEvent {
    SendProgress(TransferProgress),
    ShareReady { host: Host, ticket: ShareTicket, folder: std::path::PathBuf, password: String },
    SendFailed(String),
    RecvProgress(TransferProgress),
    RecvFinished(Result<SyncSummary, String>),
}

/// Bridge between the egui thread and the tokio runtime.
#[derive(Clone)]
pub struct Bridge {
    pub rt: tokio::runtime::Handle,
    tx: mpsc::Sender<UiEvent>,
    ctx: egui::Context,
    pub host: SharedHost,
}

impl Bridge {
    pub fn send(&self, ev: UiEvent) {
        let _ = self.tx.send(ev);
        self.ctx.request_repaint();
    }

    pub fn spawn<F>(&self, fut: F) -> tokio::task::JoinHandle<()>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        self.rt.spawn(fut)
    }

    /// Return the running host, starting it on first use.
    pub async fn host(&self) -> crate::Result<Host> {
        if let Some(h) = self.host.lock().unwrap().clone() {
            return Ok(h);
        }
        let h = Host::start(HostConfig::default()).await?;
        let mut slot = self.host.lock().unwrap();
        Ok(slot.get_or_insert(h).clone())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Send,
    Receive,
}

pub struct HermesApp {
    bridge: Bridge,
    rx: mpsc::Receiver<UiEvent>,
    tab: Tab,
    send: SendView,
    receive: ReceiveView,
    history: HistoryStore,
}

impl HermesApp {
    pub fn new(cc: &eframe::CreationContext<'_>, rt: tokio::runtime::Handle, host: SharedHost) -> Self {
        let (tx, rx) = mpsc::channel();
        let bridge = Bridge { rt, tx, ctx: cc.egui_ctx.clone(), host };
        Self {
            bridge,
            rx,
            tab: Tab::Send,
            send: SendView::default(),
            receive: ReceiveView::default(),
            history: HistoryStore::open(default_history_path()),
        }
    }

    fn drain_events(&mut self) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                UiEvent::SendProgress(p) => self.send.on_progress(p),
                UiEvent::ShareReady { host, ticket, folder, password } => {
                    self.send.on_ready(host, ticket, folder, password, &mut self.history)
                }
                UiEvent::SendFailed(e) => self.send.on_failed(e),
                UiEvent::RecvProgress(p) => self.receive.on_progress(p),
                UiEvent::RecvFinished(r) => self.receive.on_finished(r, &mut self.history),
            }
        }
    }
}

impl eframe::App for HermesApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.drain_events();
        egui::Panel::bottom("history")
            .resizable(true)
            .default_size(240.0)
            .min_size(110.0)
            .show(ui, |ui| {
                ui.add_space(6.0);
                egui::ScrollArea::vertical().id_salt("history_scroll").auto_shrink([false, false]).show(ui, |ui| {
                    centered_column(ui, |ui| {
                        if let Some(e) = &self.history.last_error {
                            error_banner(ui, e);
                        }
                        match self.tab {
                            Tab::Send => self.send.history_ui(ui, &mut self.history),
                            Tab::Receive => self.receive.history_ui(ui, &mut self.history),
                        }
                    });
                });
            });
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().id_salt("main_scroll").auto_shrink([false, false]).show(ui, |ui| {
                centered_column(ui, |ui| {
                    ui.add_space(4.0);
                    centered_row(ui, |ui| {
                        ui.selectable_value(&mut self.tab, Tab::Send, "⬆  Send");
                        ui.selectable_value(&mut self.tab, Tab::Receive, "⬇  Receive");
                    });
                    ui.separator();
                    ui.add_space(4.0);
                    match self.tab {
                        Tab::Send => self.send.ui(ui, &self.bridge),
                        Tab::Receive => self.receive.ui(ui, &self.bridge, &mut self.history),
                    }
                    ui.add_space(4.0);
                });
            });
        });
        // Keep countdowns and progress fresh while something is going on.
        if self.send.is_active() || self.receive.is_busy() {
            ui.ctx().request_repaint_after(Duration::from_millis(250));
        }
    }
}

// ---------------------------------------------------------------------------
// Shared widgets & formatting
// ---------------------------------------------------------------------------

/// A bordered card for one history entry.
pub(crate) fn entry_card(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::group(ui.style()).corner_radius(6.0).inner_margin(8.0).show(ui, |ui| {
        ui.set_width(ui.available_width());
        add(ui);
    });
    ui.add_space(4.0);
}

/// "just now", "5 min ago", "3 h ago", "2 days ago".
pub fn fmt_ago(then_unix: u64, now_unix: u64) -> String {
    let d = now_unix.saturating_sub(then_unix);
    match d {
        0..=59 => "just now".into(),
        60..=3599 => format!("{} min ago", d / 60),
        3600..=86_399 => format!("{} h ago", d / 3600),
        86_400..=172_799 => "yesterday".into(),
        _ => format!("{} days ago", d / 86_400),
    }
}

/// Open a folder in Finder / Explorer / the default file manager.
pub(crate) fn reveal_in_file_manager(path: &std::path::Path) {
    let cmd = if cfg!(target_os = "macos") {
        "open"
    } else if cfg!(target_os = "windows") {
        "explorer"
    } else {
        "xdg-open"
    };
    if let Err(e) = std::process::Command::new(cmd).arg(path).spawn() {
        tracing::warn!("could not open {}: {e}", path.display());
    }
}

/// Maximum width of the content column.
const COLUMN_WIDTH: f32 = 560.0;

/// A column of at most [`COLUMN_WIDTH`], centered horizontally, whose widgets
/// are centered too.
fn centered_column<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let avail = ui.available_width();
    let width = avail.min(COLUMN_WIDTH);
    ui.horizontal(|ui| {
        ui.add_space(((avail - width) / 2.0).max(0.0));
        ui.allocate_ui_with_layout(
            egui::vec2(width, 0.0),
            egui::Layout::top_down(egui::Align::Center),
            |ui| {
                ui.set_width(width);
                add(ui)
            },
        )
        .inner
    })
    .inner
}

/// A horizontal row centered in the available width.
///
/// egui lays rows out left-to-right without knowing their final width, so the
/// width is measured and remembered; when it changes the frame is discarded and
/// redrawn, so there's no visible jump.
#[track_caller]
pub(crate) fn centered_row<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let loc = std::panic::Location::caller();
    let id = ui.scope_id().with(("centered_row", loc.file(), loc.line(), loc.column()));
    let avail = ui.available_width();
    let known: Option<f32> = ui.ctx().data(|d| d.get_temp(id));
    let indent = known.map_or(0.0, |w| ((avail - w) / 2.0).max(0.0));

    let res = ui.horizontal(|ui| {
        ui.add_space(indent);
        ui.horizontal(add)
    });
    let measured = res.inner.response.rect.width();
    if known.is_none_or(|w| (w - measured).abs() > 0.5) {
        ui.ctx().data_mut(|d| d.insert_temp(id, measured));
        ui.ctx().request_discard("centering row");
    }
    res.inner.inner
}

pub(crate) fn error_banner(ui: &mut egui::Ui, msg: &str) {
    banner(ui, egui::Color32::from_rgb(120, 30, 30), "⚠", msg);
}

pub(crate) fn success_banner(ui: &mut egui::Ui, msg: &str) {
    banner(ui, egui::Color32::from_rgb(30, 90, 50), "✔", msg);
}

fn banner(ui: &mut egui::Ui, fill: egui::Color32, icon: &str, msg: &str) {
    egui::Frame::new()
        .fill(fill)
        .corner_radius(6.0)
        .inner_margin(8.0)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(egui::RichText::new(format!("{icon}  {msg}")).color(egui::Color32::WHITE));
        });
}

pub(crate) fn progress_block(ui: &mut egui::Ui, p: &TransferProgress) {
    ui.label(p.status.to_string());
    ui.add(egui::ProgressBar::new(p.fraction()).show_percentage().animate(true));
    ui.label(format!(
        "{} / {} files  ·  {} / {}  ·  {}/s",
        p.files_done,
        p.files_total,
        fmt_bytes(p.bytes_done),
        fmt_bytes(p.bytes_total),
        fmt_bytes(p.speed_bps as u64)
    ));
    if !p.current_file.is_empty() {
        ui.label(egui::RichText::new(&p.current_file).monospace().weak());
    }
}

pub fn fmt_bytes(b: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{b} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

pub fn fmt_duration(secs: u64) -> String {
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    if h > 0 {
        format!("{h}h {m:02}m")
    } else if m > 0 {
        format!("{m}m {s:02}s")
    } else {
        format!("{s}s")
    }
}
