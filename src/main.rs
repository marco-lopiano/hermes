//! Hermes desktop app entry point: a tokio runtime for networking plus an
//! eframe/egui window on the main thread.

// Release builds on Windows are GUI apps: don't open a console window.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::{Arc, Mutex};

use eframe::egui;
use hermes::ui::{HermesApp, SharedHost};

fn main() -> eframe::Result {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn,hermes=info")),
        )
        .init();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("hermes-net")
        .build()
        .expect("failed to start tokio runtime");
    let host: SharedHost = Arc::new(Mutex::new(None));

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(concat!("Hermes ", env!("CARGO_PKG_VERSION")))
            .with_inner_size([600.0, 680.0])
            .with_min_inner_size([460.0, 480.0]),
        ..Default::default()
    };

    let handle = rt.handle().clone();
    let app_host = host.clone();
    let result = eframe::run_native(
        "Hermes",
        options,
        Box::new(move |cc| Ok(Box::new(HermesApp::new(cc, handle, app_host)))),
    );

    // Close connections gracefully and flush the blob store.
    let running = host.lock().unwrap().take();
    if let Some(h) = running {
        rt.block_on(async {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), h.shutdown()).await;
        });
    }
    result
}
