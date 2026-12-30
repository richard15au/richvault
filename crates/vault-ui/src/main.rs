#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ai_drawer;
mod app;
mod modals;
mod palette;
mod qr_import;
mod security_modal;
mod smart_paste;
mod theme;
mod win_security;
mod win_tray;

use std::path::PathBuf;
use std::sync::Arc;

use app::RichVaultApp;

fn default_vault_path() -> PathBuf {
    if let Some(custom) = std::env::args().skip_while(|a| a != "--vault").nth(1) {
        return PathBuf::from(custom);
    }

    #[cfg(windows)]
    if let Ok(appdata) = std::env::var("APPDATA") {
        return PathBuf::from(appdata).join("RichVault").join("vault.redb");
    }

    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("richvault")
            .join("vault.redb");
    }

    PathBuf::from("richvault.redb")
}

/// Loads the embedded 64x64 RGBA "RV" inside shield emblem for the window & taskbar.
fn build_app_icon() -> egui::IconData {
    egui::IconData {
        rgba: include_bytes!("../assets/richvault-64.rgba").to_vec(),
        width: 64,
        height: 64,
    }
}

fn main() -> eframe::Result<()> {
    // Apply OS-level Anti-DLL-Hijacking & Anti-Crash-Dump hardening before anything else.
    win_security::apply_process_hardening();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "richvault=info,vault_guard=info,vault_llm=info".into()),
        )
        .init();

    let vault_path = default_vault_path();
    tracing::info!(vault = %vault_path.display(), "starting RichVault");
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("RichVault")
            .with_icon(Arc::new(build_app_icon()))
            .with_inner_size([1140.0, 720.0])
            .with_min_inner_size([920.0, 560.0]),
        persist_window: false,
        ..Default::default()
    };

    eframe::run_native(
        "RichVault",
        options,
        Box::new(move |cc| Ok(Box::new(RichVaultApp::new(cc, vault_path)))),
    )
}
