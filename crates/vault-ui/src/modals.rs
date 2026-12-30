use std::path::{Path, PathBuf};

use egui::RichText;
use serde::{Deserialize, Serialize};
use vault_crypto::{generate_password, generate_totp, KdfParams};
use vault_store::{
    parse_accounts_csv, AccountEntry, AccountUpdate, BackupInfo, BackupManager, CsvSourceFormat,
    Environment, NewAccount, NewSecret, SecretEntry, SecretUpdate, SecretVersion, VaultStore,
};
use zeroize::Zeroize;

use crate::theme::{ACCENT_AMBER, ACCENT_BLUE, ACCENT_GREEN, ACCENT_RED, TEXT_MUTED};
use crate::win_tray::HotkeyConfig;

fn default_true() -> bool {
    true
}

fn default_face_mins() -> u64 {
    120
}

fn default_idle_mins() -> u64 {
    30
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncConfig {
    pub cloud_backup_dir: Option<PathBuf>,
    pub auto_sync_on_change: bool,
    #[serde(default)]
    pub hotkey: HotkeyConfig,
    /// When `false` and a PIN is enrolled, unlock uses RichVault PIN + DPAPI without prompting Windows Hello Face.
    #[serde(default = "default_true")]
    pub require_windows_hello_biometric: bool,
    /// Silent face presence check interval in minutes (0 = Disabled, default = 120m / 2h).
    #[serde(default = "default_face_mins")]
    pub face_check_mins: u64,
    /// Inactivity auto-lock timeout in minutes (0 = Never, default = 30m).
    #[serde(default = "default_idle_mins")]
    pub idle_lock_mins: u64,
    /// Auto-lock immediately on Windows session lock (Win+L).
    #[serde(default = "default_true")]
    pub lock_on_win_l: bool,
    /// Hide RichVault from screenshots / screen capture (OFF by default).
    #[serde(default)]
    pub screen_shield_enabled: bool,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            cloud_backup_dir: None,
            auto_sync_on_change: false,
            hotkey: HotkeyConfig::default(),
            require_windows_hello_biometric: true,
            face_check_mins: default_face_mins(),
            idle_lock_mins: default_idle_mins(),
            lock_on_win_l: true,
            screen_shield_enabled: false,
        }
    }
}

impl SyncConfig {
    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(path, json);
        }
    }
}

/// Attempts to locate a local Google Drive for Desktop mount on Windows (or macOS/Linux).
pub fn detect_google_drive_folder() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    #[cfg(windows)]
    {
        for drive in ["G:\\My Drive", "H:\\My Drive", "I:\\My Drive", "D:\\My Drive"] {
            candidates.push(PathBuf::from(drive));
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let p = PathBuf::from(profile);
            candidates.push(p.join("Google Drive"));
            candidates.push(p.join("My Drive"));
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(home) = std::env::var("HOME") {
            let p = PathBuf::from(home);
            candidates.push(p.join("Google Drive"));
            candidates.push(p.join("google-drive"));
        }
    }
    candidates
        .into_iter()
        .find(|p| p.exists())
        .map(|base| base.join("RichVault Backups"))
}

#[derive(Default)]
pub struct SecretEditorModal {
    pub open: bool,
    pub editing_id: Option<String>,
    pub project: String,
    pub environment: Option<Environment>,
    pub key: String,
    pub value: String,
    pub tags_csv: String,
    pub notes: String,
    pub change_note: String,
    pub reveal_value: bool,
}

impl SecretEditorModal {
    pub fn open_new(&mut self, default_project: String) {
        self.open = true;
        self.editing_id = None;
        self.project = if default_project.is_empty() {
            "default".into()
        } else {
            default_project
        };
        self.environment = Some(Environment::Development);
        self.key.clear();
        self.value.clear();
        self.tags_csv.clear();
        self.notes.clear();
        self.change_note.clear();
        self.reveal_value = false;
    }

    pub fn open_edit(&mut self, entry: &SecretEntry) {
        self.open = true;
        self.editing_id = Some(entry.id.clone());
        self.project = entry.project.clone();
        self.environment = Some(entry.environment.clone());
        self.key = entry.key.clone();
        self.value = entry.value.clone();
        self.tags_csv = entry.tags.join(", ");
        self.notes = entry.notes.clone();
        self.change_note.clear();
        self.reveal_value = false;
    }

    pub fn show(
        &mut self,
        ctx: &egui::Context,
        store: &VaultStore,
        status_toast: &mut Option<String>,
    ) -> bool {
        if !self.open {
            return false;
        }
        let mut saved = false;
        let mut keep_open = true;
        let title = if self.editing_id.is_some() {
            "Edit Secret"
        } else {
            "Add Secret"
        };

        egui::Window::new(title)
            .open(&mut keep_open)
            .default_width(440.0)
            .resizable(false)
            .show(ctx, |ui| {
                let env = self
                    .environment
                    .get_or_insert(Environment::Development);

                egui::Grid::new("secret_editor_grid")
                    .num_columns(2)
                    .spacing([12.0, 8.0])
                    .show(ui, |ui| {
                        ui.label("Project");
                        ui.add(egui::TextEdit::singleline(&mut self.project).desired_width(280.0));
                        ui.end_row();

                        ui.label("Environment");
                        egui::ComboBox::from_id_salt("editor_env_combo")
                            .selected_text(env.as_str())
                            .width(280.0)
                            .show_ui(ui, |ui| {
                                for candidate in Environment::standard_variants() {
                                    ui.selectable_value(env, candidate.clone(), candidate.as_str());
                                }
                            });
                        ui.end_row();

                        ui.label("Key");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.key)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(280.0)
                                .hint_text("DATABASE_URL"),
                        );
                        ui.end_row();

                        ui.label("Value");
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.value)
                                    .password(!self.reveal_value)
                                    .font(egui::TextStyle::Monospace)
                                    .desired_width(230.0),
                            );
                            if ui
                                .small_button(if self.reveal_value { "Hide" } else { "Show" })
                                .clicked()
                            {
                                self.reveal_value = !self.reveal_value;
                            }
                        });
                        ui.end_row();

                        ui.label("Tags");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.tags_csv)
                                .desired_width(280.0)
                                .hint_text("database, payments"),
                        );
                        ui.end_row();

                        ui.label("Notes");
                        ui.add(
                            egui::TextEdit::multiline(&mut self.notes)
                                .desired_rows(2)
                                .desired_width(280.0),
                        );
                        ui.end_row();

                        if self.editing_id.is_some() {
                            ui.label("Change Note");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.change_note)
                                    .desired_width(280.0)
                                    .hint_text("e.g. Q4 key rotation"),
                            );
                            ui.end_row();
                        }
                    });

                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    let can_save = !self.key.trim().is_empty() && !self.project.trim().is_empty();
                    if ui
                        .add_enabled(
                            can_save,
                            egui::Button::new(RichText::new("Save Secret").color(ACCENT_GREEN).strong()),
                        )
                        .clicked()
                    {
                        let tags: Vec<String> = self
                            .tags_csv
                            .split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                        let environment = self
                            .environment
                            .clone()
                            .unwrap_or(Environment::Development);

                        let res = if let Some(id) = &self.editing_id {
                            store.update_secret(
                                id,
                                SecretUpdate {
                                    project: self.project.trim().to_string(),
                                    environment,
                                    key: self.key.trim().to_string(),
                                    value: self.value.clone(),
                                    notes: self.notes.clone(),
                                    tags,
                                    change_note: self.change_note.clone(),
                                },
                            )
                        } else {
                            store.create_secret(NewSecret {
                                project: self.project.trim().to_string(),
                                environment,
                                key: self.key.trim().to_string(),
                                value: self.value.clone(),
                                notes: self.notes.clone(),
                                tags,
                            })
                        };

                        match res {
                            Ok(entry) => {
                                *status_toast = Some(format!(
                                    "Saved {} (v{})",
                                    entry.key, entry.version
                                ));
                                saved = true;
                            }
                            Err(err) => {
                                *status_toast = Some(format!("Save failed: {err}"));
                            }
                        }
                    }
                });
            });

        self.open = keep_open && !saved;
        saved
    }
}

#[derive(Default)]
pub struct HistoryModal {
    pub open: bool,
    pub entry_id: String,
    pub entry_key: String,
    pub versions: Vec<SecretVersion>,
    pub reveal_version: Option<u64>,
}

impl HistoryModal {
    pub fn open_for(&mut self, store: &VaultStore, entry: &SecretEntry) {
        self.entry_id = entry.id.clone();
        self.entry_key = entry.key.clone();
        self.versions = store.list_versions(&entry.id).unwrap_or_default();
        self.reveal_version = None;
        self.open = true;
    }

    pub fn show(
        &mut self,
        ctx: &egui::Context,
        store: &VaultStore,
        status_toast: &mut Option<String>,
    ) -> bool {
        if !self.open {
            return false;
        }
        let mut changed = false;
        let mut keep_open = true;

        egui::Window::new(format!("Version History — {}", self.entry_key))
            .open(&mut keep_open)
            .default_width(560.0)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .max_height(340.0)
                    .show(ui, |ui| {
                        for ver in &self.versions {
                            ui.group(|ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format!("v{}", ver.version))
                                            .strong()
                                            .color(ACCENT_BLUE),
                                    );
                                    ui.label(
                                        RichText::new(
                                            ver.saved_at.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
                                        )
                                        .size(11.5)
                                        .color(TEXT_MUTED),
                                    );
                                    ui.label(RichText::new(&ver.change_note).italics());
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui.small_button("Rollback").clicked() {
                                                match store
                                                    .rollback_to_version(&self.entry_id, ver.version)
                                                {
                                                    Ok(updated) => {
                                                        *status_toast = Some(format!(
                                                            "Rolled back {} to v{} (now v{})",
                                                            updated.key,
                                                            ver.version,
                                                            updated.version
                                                        ));
                                                        changed = true;
                                                    }
                                                    Err(err) => {
                                                        *status_toast =
                                                            Some(format!("Rollback failed: {err}"));
                                                    }
                                                }
                                            }
                                            let is_shown = self.reveal_version == Some(ver.version);
                                            if ui
                                                .small_button(if is_shown { "Hide" } else { "Show" })
                                                .clicked()
                                            {
                                                self.reveal_version =
                                                    if is_shown { None } else { Some(ver.version) };
                                            }
                                        },
                                    );
                                });
                                let display_val = if self.reveal_version == Some(ver.version) {
                                    ver.value.as_str()
                                } else {
                                    "••••••••••••••••••••"
                                };
                                ui.label(RichText::new(display_val).monospace().size(12.0));
                            });
                            ui.add_space(4.0);
                        }
                    });
            });

        if changed {
            self.versions = store.list_versions(&self.entry_id).unwrap_or_default();
        }
        self.open = keep_open;
        changed
    }
}

#[derive(Default)]
pub struct BackupsModal {
    pub open: bool,
    pub backups: Vec<BackupInfo>,
    pub cloud_backups: Vec<BackupInfo>,
    pub cloud_dir_input: String,
    pub import_path_input: String,
    pub import_pass1: String,
    pub import_pass2: String,
}

impl BackupsModal {
    pub fn open_and_refresh(&mut self, manager: &BackupManager, sync_cfg: &SyncConfig) {
        self.backups = manager.list_backups().unwrap_or_default();
        self.cloud_dir_input = sync_cfg
            .cloud_backup_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        self.refresh_cloud_list(sync_cfg);
        self.open = true;
    }

    fn refresh_cloud_list(&mut self, sync_cfg: &SyncConfig) {
        self.cloud_backups = sync_cfg
            .cloud_backup_dir
            .as_ref()
            .map(|dir| BackupManager::new(dir, 10).list_backups().unwrap_or_default())
            .unwrap_or_default();
    }

    pub fn show(
        &mut self,
        ctx: &egui::Context,
        store: &VaultStore,
        manager: &BackupManager,
        sync_cfg: &mut SyncConfig,
        sync_cfg_path: &Path,
        status_toast: &mut Option<String>,
    ) -> bool {
        if !self.open {
            return false;
        }
        let mut restored = false;
        let mut keep_open = true;

        egui::Window::new("Rolling Encrypted Backups & Google Drive Sync")
            .open(&mut keep_open)
            .default_width(620.0)
            .resizable(true)
            .show(ctx, |ui| {
                // 1. Google Drive / Cloud Folder Sync
                ui.label(
                    RichText::new("Google Drive Encrypted Sync (Zero-Knowledge .rvbak)")
                        .strong()
                        .color(ACCENT_BLUE),
                );
                ui.label(
                    RichText::new(
                        "Link your Google Drive for Desktop folder (e.g. G:\\My Drive\\RichVault Backups). Only XChaCha20-Poly1305 encrypted .rvbak files are written.",
                    )
                    .size(11.5)
                    .color(TEXT_MUTED),
                );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.cloud_dir_input)
                            .desired_width(360.0)
                            .hint_text(r"G:\My Drive\RichVault Backups"),
                    );
                    if ui.small_button("Auto-Detect").clicked() {
                        if let Some(detected) = detect_google_drive_folder() {
                            self.cloud_dir_input = detected.display().to_string();
                            *status_toast =
                                Some(format!("Detected Google Drive: {}", self.cloud_dir_input));
                        } else {
                            *status_toast = Some(
                                "Google Drive mount not auto-detected — paste your folder path manually."
                                    .into(),
                            );
                        }
                    }
                    if ui
                        .small_button(RichText::new("Link Folder").color(ACCENT_GREEN))
                        .clicked()
                    {
                        let trimmed = self.cloud_dir_input.trim().to_string();
                        if trimmed.is_empty() {
                            sync_cfg.cloud_backup_dir = None;
                            sync_cfg.save(sync_cfg_path);
                            self.cloud_backups.clear();
                            *status_toast = Some("Unlinked cloud backup folder".into());
                        } else {
                            sync_cfg.cloud_backup_dir = Some(PathBuf::from(&trimmed));
                            sync_cfg.save(sync_cfg_path);
                            self.refresh_cloud_list(sync_cfg);
                            *status_toast =
                                Some(format!("Linked cloud backup folder: {trimmed}"));
                        }
                    }
                });

                ui.horizontal(|ui| {
                    if ui
                        .checkbox(
                            &mut sync_cfg.auto_sync_on_change,
                            "Auto-sync encrypted backup to Google Drive on every change",
                        )
                        .changed()
                    {
                        sync_cfg.save(sync_cfg_path);
                    }
                    if let Some(cloud_dir) = &sync_cfg.cloud_backup_dir {
                        if ui
                            .button(RichText::new("Sync to Google Drive Now").color(ACCENT_GREEN))
                            .clicked()
                        {
                            let cloud_mgr = BackupManager::new(cloud_dir, 10);
                            match cloud_mgr.create_backup(store) {
                                Ok(info) => {
                                    *status_toast = Some(format!(
                                        "Synced encrypted backup {} to Google Drive!",
                                        info.file_name
                                    ));
                                    self.refresh_cloud_list(sync_cfg);
                                }
                                Err(err) => {
                                    *status_toast = Some(format!("Google Drive sync failed: {err}"));
                                }
                            }
                        }
                    }
                });

                if !self.cloud_backups.is_empty() {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!(
                            "Google Drive Snapshots ({})",
                            self.cloud_backups.len()
                        ))
                        .size(11.5)
                        .color(TEXT_MUTED),
                    );
                    egui::ScrollArea::vertical()
                        .id_salt("cloud_backups_scroll")
                        .max_height(100.0)
                        .show(ui, |ui| {
                            for b in &self.cloud_backups {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(&b.file_name).monospace().size(11.5));
                                    ui.label(
                                        RichText::new(format!("{} B", b.size_bytes))
                                            .size(11.0)
                                            .color(TEXT_MUTED),
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui.small_button("Restore").clicked() {
                                                match manager.restore_backup(store, &b.path) {
                                                    Ok(count) => {
                                                        *status_toast = Some(format!(
                                                            "Restored {count} items from Google Drive backup"
                                                        ));
                                                        restored = true;
                                                    }
                                                    Err(_) => {
                                                        self.import_path_input =
                                                            b.path.display().to_string();
                                                        *status_toast = Some(
                                                            "Backup is from another vault — enter its master password(s) below to import."
                                                                .into(),
                                                        );
                                                    }
                                                }
                                            }
                                        },
                                    );
                                });
                            }
                        });
                }

                ui.separator();

                // 2. Local Rolling Backups
                ui.horizontal(|ui| {
                    if ui.button("Create Local Backup Now").clicked() {
                        match manager.create_backup(store) {
                            Ok(info) => {
                                *status_toast = Some(format!(
                                    "Created local backup {} ({} bytes)",
                                    info.file_name, info.size_bytes
                                ));
                                self.backups = manager.list_backups().unwrap_or_default();
                            }
                            Err(err) => {
                                *status_toast = Some(format!("Backup failed: {err}"));
                            }
                        }
                    }
                    ui.label(
                        RichText::new("Retention: keeps latest 10 portable .rvbak snapshots")
                            .size(11.5)
                            .color(TEXT_MUTED),
                    );
                });

                if self.backups.is_empty() {
                    ui.label(RichText::new("No local backups created yet.").color(TEXT_MUTED));
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("local_backups_scroll")
                        .max_height(130.0)
                        .show(ui, |ui| {
                            for b in &self.backups {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(&b.file_name).monospace().size(12.0));
                                    ui.label(
                                        RichText::new(format!("{} B", b.size_bytes))
                                            .size(11.5)
                                            .color(TEXT_MUTED),
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui.small_button("Restore").clicked() {
                                                match manager.restore_backup(store, &b.path) {
                                                    Ok(count) => {
                                                        *status_toast = Some(format!(
                                                            "Restored {count} items from {}",
                                                            b.file_name
                                                        ));
                                                        restored = true;
                                                    }
                                                    Err(err) => {
                                                        *status_toast =
                                                            Some(format!("Restore failed: {err}"));
                                                    }
                                                }
                                            }
                                        },
                                    );
                                });
                            }
                        });
                }

                ui.separator();

                // 3. Portable Cross-PC Import (e.g. from Google Drive on a brand-new laptop)
                ui.label(
                    RichText::new("Import Portable .rvbak from Another PC / Google Drive")
                        .strong()
                        .color(ACCENT_AMBER),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.import_path_input)
                        .desired_width(f32::INFINITY)
                        .hint_text(r"Path to .rvbak file (e.g. G:\My Drive\RichVault Backups\richvault-backup-....rvbak)"),
                );
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.import_pass1)
                            .password(true)
                            .desired_width(190.0)
                            .hint_text("Backup Master Password #1"),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.import_pass2)
                            .password(true)
                            .desired_width(190.0)
                            .hint_text("Password #2 (if dual)"),
                    );
                    if ui
                        .button(RichText::new("Import .rvbak").color(ACCENT_GREEN))
                        .clicked()
                    {
                        let p = PathBuf::from(self.import_path_input.trim().trim_matches('"'));
                        let p2 = if self.import_pass2.is_empty() {
                            None
                        } else {
                            Some(self.import_pass2.as_bytes())
                        };
                        match BackupManager::restore_portable_with_passphrases(
                            store,
                            &p,
                            self.import_pass1.as_bytes(),
                            p2,
                        ) {
                            Ok(count) => {
                                *status_toast = Some(format!(
                                    "Imported {count} items from portable backup!"
                                ));
                                self.import_pass1.zeroize();
                                self.import_pass2.zeroize();
                                restored = true;
                            }
                            Err(err) => {
                                *status_toast = Some(format!("Import failed: {err}"));
                            }
                        }
                    }
                });
            });

        self.open = keep_open;
        restored
    }
}

#[derive(Default)]
pub struct AccountEditorModal {
    pub open: bool,
    pub editing_id: Option<String>,
    pub service: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub totp_secret: String,
    pub tags_csv: String,
    pub notes: String,
    pub reveal_password: bool,
}

impl AccountEditorModal {
    pub fn open_new(&mut self) {
        self.open = true;
        self.editing_id = None;
        self.service.clear();
        self.username.clear();
        self.password.clear();
        self.url.clear();
        self.totp_secret.clear();
        self.tags_csv.clear();
        self.notes.clear();
        self.reveal_password = false;
    }

    pub fn open_edit(&mut self, acct: &AccountEntry) {
        self.open = true;
        self.editing_id = Some(acct.id.clone());
        self.service = acct.service.clone();
        self.username = acct.username.clone();
        self.password = acct.password.clone();
        self.url = acct.url.clone();
        self.totp_secret = acct.totp_secret.clone();
        self.tags_csv = acct.tags.join(", ");
        self.notes = acct.notes.clone();
        self.reveal_password = false;
    }

    pub fn show(
        &mut self,
        ctx: &egui::Context,
        store: &VaultStore,
        status_toast: &mut Option<String>,
    ) -> bool {
        if !self.open {
            return false;
        }
        let mut saved = false;
        let mut keep_open = true;
        let title = if self.editing_id.is_some() {
            "Edit Account Login"
        } else {
            "Add Account Login"
        };

        egui::Window::new(title)
            .open(&mut keep_open)
            .default_width(470.0)
            .resizable(false)
            .show(ctx, |ui| {
                egui::Grid::new("account_editor_grid")
                    .num_columns(2)
                    .spacing([12.0, 8.0])
                    .show(ui, |ui| {
                        ui.label("Service / Site");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.service)
                                .desired_width(300.0)
                                .hint_text("GitHub, Gmail, AWS Console..."),
                        );
                        ui.end_row();

                        ui.label("Username / Email");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.username)
                                .desired_width(300.0)
                                .hint_text("you@example.com"),
                        );
                        ui.end_row();

                        ui.label("Password");
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.password)
                                    .password(!self.reveal_password)
                                    .font(egui::TextStyle::Monospace)
                                    .desired_width(185.0),
                            );
                            if ui
                                .small_button(if self.reveal_password { "Hide" } else { "Show" })
                                .clicked()
                            {
                                self.reveal_password = !self.reveal_password;
                            }
                            if ui
                                .small_button(RichText::new("Generate").color(ACCENT_BLUE))
                                .clicked()
                            {
                                self.password = generate_password(20, true);
                                self.reveal_password = true;
                            }
                        });
                        ui.end_row();

                        ui.label("Website URL");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.url)
                                .desired_width(300.0)
                                .hint_text("https://github.com/login"),
                        );
                        ui.end_row();

                        ui.label("2FA / TOTP Secret");
                        ui.vertical(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.totp_secret)
                                    .password(!self.reveal_password)
                                    .font(egui::TextStyle::Monospace)
                                    .desired_width(300.0)
                                    .hint_text("Base32 secret or otpauth://... URI (optional)"),
                            );
                            if !self.totp_secret.trim().is_empty() {
                                let now_secs = chrono::Utc::now().timestamp().max(0) as u64;
                                match generate_totp(&self.totp_secret, now_secs) {
                                    Ok((code, rem)) => {
                                        ui.label(
                                            RichText::new(format!(
                                                "Live 2FA code: {} {} ({rem}s)",
                                                &code[..3],
                                                &code[3..]
                                            ))
                                            .monospace()
                                            .size(11.5)
                                            .color(ACCENT_GREEN),
                                        );
                                    }
                                    Err(_) => {
                                        ui.label(
                                            RichText::new("Invalid Base32 / otpauth:// secret")
                                                .size(11.0)
                                                .color(ACCENT_RED),
                                        );
                                    }
                                }
                            }
                        });
                        ui.end_row();

                        ui.label("Tags");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.tags_csv)
                                .desired_width(300.0)
                                .hint_text("work, personal, banking"),
                        );
                        ui.end_row();

                        ui.label("Notes");
                        ui.add(
                            egui::TextEdit::multiline(&mut self.notes)
                                .desired_rows(2)
                                .desired_width(300.0)
                                .hint_text("Recovery codes, 2FA notes..."),
                        );
                        ui.end_row();
                    });

                ui.add_space(10.0);
                let can_save = !self.service.trim().is_empty() && !self.username.trim().is_empty();
                if ui
                    .add_enabled(
                        can_save,
                        egui::Button::new(
                            RichText::new("Save Account").color(ACCENT_GREEN).strong(),
                        ),
                    )
                    .clicked()
                {
                    let tags: Vec<String> = self
                        .tags_csv
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    let res = if let Some(id) = &self.editing_id {
                        store.update_account(
                            id,
                            AccountUpdate {
                                service: self.service.trim().to_string(),
                                username: self.username.trim().to_string(),
                                password: self.password.clone(),
                                url: self.url.trim().to_string(),
                                totp_secret: self.totp_secret.trim().to_string(),
                                notes: self.notes.clone(),
                                tags,
                            },
                        )
                    } else {
                        store.create_account(NewAccount {
                            service: self.service.trim().to_string(),
                            username: self.username.trim().to_string(),
                            password: self.password.clone(),
                            url: self.url.trim().to_string(),
                            totp_secret: self.totp_secret.trim().to_string(),
                            notes: self.notes.clone(),
                            tags,
                        })
                    };
                    match res {
                        Ok(acct) => {
                            *status_toast = Some(format!("Saved account {}", acct.service));
                            saved = true;
                        }
                        Err(err) => {
                            *status_toast = Some(format!("Save failed: {err}"));
                        }
                    }
                }
            });

        self.open = keep_open && !saved;
        saved
    }
}

#[derive(Default)]
pub struct DualPasswordModal {
    pub open: bool,
    pub pass1: String,
    pub pass1_confirm: String,
    pub pass2: String,
    pub pass2_confirm: String,
    pub error: Option<String>,
}

impl DualPasswordModal {
    pub fn open_fresh(&mut self) {
        self.clear_inputs();
        self.error = None;
        self.open = true;
    }

    fn clear_inputs(&mut self) {
        self.pass1.zeroize();
        self.pass1_confirm.zeroize();
        self.pass2.zeroize();
        self.pass2_confirm.zeroize();
    }

    /// Shows the modal to upgrade/rotate the vault to Dual Master Passwords.
    /// Returns `true` if the vault was re-encrypted successfully.
    pub fn show(
        &mut self,
        ctx: &egui::Context,
        store: &mut VaultStore,
        hello_key_path: &std::path::Path,
        status_toast: &mut Option<String>,
    ) -> bool {
        if !self.open {
            return false;
        }
        let mut upgraded = false;
        let mut keep_open = true;

        egui::Window::new("Dual Master Passwords (2-Key Argon2id)")
            .open(&mut keep_open)
            .default_width(430.0)
            .resizable(false)
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(
                        "Protect your vault with TWO independent master passwords. Both are required to unlock the app (derived with separate Argon2id salts and combined via BLAKE3).",
                    )
                    .size(12.0)
                    .color(TEXT_MUTED),
                );
                ui.add_space(10.0);

                egui::Grid::new("dual_pw_grid")
                    .num_columns(2)
                    .spacing([12.0, 8.0])
                    .show(ui, |ui| {
                        ui.label("Master Password #1");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.pass1)
                                .password(true)
                                .desired_width(240.0),
                        );
                        ui.end_row();

                        ui.label("Confirm Password #1");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.pass1_confirm)
                                .password(true)
                                .desired_width(240.0),
                        );
                        ui.end_row();

                        ui.label("Master Password #2");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.pass2)
                                .password(true)
                                .desired_width(240.0),
                        );
                        ui.end_row();

                        ui.label("Confirm Password #2");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.pass2_confirm)
                                .password(true)
                                .desired_width(240.0),
                        );
                        ui.end_row();
                    });

                if let Some(err) = &self.error {
                    ui.add_space(6.0);
                    ui.label(RichText::new(err).color(ACCENT_RED).size(12.0));
                }

                ui.add_space(10.0);
                if ui
                    .button(
                        RichText::new("Re-Encrypt Vault with 2 Master Passwords")
                            .color(ACCENT_GREEN)
                            .strong(),
                    )
                    .clicked()
                {
                    if self.pass1.is_empty() || self.pass2.is_empty() {
                        self.error = Some("Both master passwords are required.".into());
                    } else if self.pass1 != self.pass1_confirm {
                        self.error = Some("Master Password #1 confirmation does not match.".into());
                    } else if self.pass2 != self.pass2_confirm {
                        self.error = Some("Master Password #2 confirmation does not match.".into());
                    } else if self.pass1 == self.pass2 {
                        self.error = Some(
                            "Master Password #1 and #2 should be different for real 2-key security."
                                .into(),
                        );
                    } else {
                        match store.upgrade_to_dual_passphrase(
                            self.pass1.as_bytes(),
                            self.pass2.as_bytes(),
                            KdfParams::new_default(),
                            KdfParams::new_default(),
                        ) {
                            Ok(()) => {
                                // Re-seal Windows Hello key if it was enrolled.
                                if hello_key_path.exists() {
                                    let _ = store.enroll_hello_key(hello_key_path);
                                }
                                *status_toast = Some(
                                    "Vault re-encrypted with Dual Master Passwords!".into(),
                                );
                                self.clear_inputs();
                                self.error = None;
                                upgraded = true;
                            }
                            Err(err) => {
                                self.error = Some(format!("Re-encryption failed: {err}"));
                            }
                        }
                    }
                }
            });

        if !keep_open {
            self.clear_inputs();
        }
        self.open = keep_open && !upgraded;
        upgraded
    }
}

#[derive(Default)]
pub struct CsvImportModal {
    pub open: bool,
    pub file_path_input: String,
    pub csv_text: String,
    pub detected_format: Option<CsvSourceFormat>,
    pub preview_accounts: Vec<NewAccount>,
    pub skipped_rows: usize,
}

impl CsvImportModal {
    pub fn open_fresh(&mut self) {
        self.open = true;
    }

    fn reparse(&mut self) {
        let res = parse_accounts_csv(&self.csv_text);
        self.detected_format = Some(res.format);
        self.preview_accounts = res.accounts;
        self.skipped_rows = res.skipped_rows;
    }

    pub fn show(
        &mut self,
        ctx: &egui::Context,
        store: &VaultStore,
        status_toast: &mut Option<String>,
    ) -> bool {
        if !self.open {
            return false;
        }
        let mut imported = false;
        let mut keep_open = true;

        egui::Window::new("Import Accounts CSV (Chrome / Edge / Bitwarden / 1Password)")
            .open(&mut keep_open)
            .default_width(680.0)
            .resizable(true)
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(
                        "Load an exported passwords .csv file or paste CSV contents directly. All logins & 2FA/TOTP secrets are encrypted immediately into redb.",
                    )
                    .size(11.5)
                    .color(TEXT_MUTED),
                );
                ui.add_space(6.0);

                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.file_path_input)
                            .desired_width(430.0)
                            .hint_text(r"C:\Users\You\Downloads\Chrome Passwords.csv"),
                    );
                    if ui.button("Load CSV File").clicked() {
                        let p = self.file_path_input.trim().trim_matches('"');
                        match std::fs::read_to_string(p) {
                            Ok(content) => {
                                self.csv_text = content;
                                self.reparse();
                                *status_toast = Some(format!(
                                    "Loaded {} account(s) from CSV",
                                    self.preview_accounts.len()
                                ));
                            }
                            Err(err) => {
                                *status_toast = Some(format!("Failed to read CSV: {err}"));
                            }
                        }
                    }
                    if ui.small_button("Sample CSV").clicked() {
                        self.csv_text = "name,url,username,password,note\nGitHub,https://github.com,dev@example.com,gh_demo_pass_123,Main repo\nCloudflare,https://dash.cloudflare.com,ops@example.com,cf_demo_pass_456,DNS\n".into();
                        self.reparse();
                    }
                });

                ui.add_space(6.0);
                let resp = ui.add(
                    egui::TextEdit::multiline(&mut self.csv_text)
                        .font(egui::TextStyle::Monospace)
                        .desired_rows(5)
                        .desired_width(f32::INFINITY)
                        .hint_text("Or paste Chrome / Edge / Bitwarden / 1Password CSV rows here..."),
                );
                if resp.changed() {
                    self.reparse();
                }

                if let Some(fmt) = self.detected_format {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!(
                            "Detected: {} · {} account(s) ready · {} row(s) skipped",
                            fmt.label(),
                            self.preview_accounts.len(),
                            self.skipped_rows
                        ))
                        .size(11.5)
                        .color(ACCENT_BLUE),
                    );
                }

                if !self.preview_accounts.is_empty() {
                    ui.separator();
                    egui::ScrollArea::vertical()
                        .max_height(180.0)
                        .show(ui, |ui| {
                            egui::Grid::new("csv_preview_grid")
                                .num_columns(4)
                                .striped(true)
                                .spacing([12.0, 4.0])
                                .show(ui, |ui| {
                                    ui.label(RichText::new("Service").color(TEXT_MUTED).size(11.0));
                                    ui.label(RichText::new("Username").color(TEXT_MUTED).size(11.0));
                                    ui.label(RichText::new("2FA").color(TEXT_MUTED).size(11.0));
                                    ui.label(RichText::new("URL").color(TEXT_MUTED).size(11.0));
                                    ui.end_row();
                                    for a in self.preview_accounts.iter().take(50) {
                                        ui.label(RichText::new(&a.service).strong());
                                        ui.label(RichText::new(&a.username).monospace().size(11.5));
                                        ui.label(if a.totp_secret.is_empty() { "—" } else { "Yes" });
                                        ui.label(RichText::new(&a.url).size(11.0).color(TEXT_MUTED));
                                        ui.end_row();
                                    }
                                });
                        });
                }

                ui.separator();
                let count = self.preview_accounts.len();
                if ui
                    .add_enabled(
                        count > 0,
                        egui::Button::new(
                            RichText::new(format!("Import {count} Account(s) into Vault"))
                                .color(ACCENT_GREEN)
                                .strong(),
                        ),
                    )
                    .clicked()
                {
                    let mut saved = 0usize;
                    for acct in self.preview_accounts.drain(..) {
                        if store.create_account(acct).is_ok() {
                            saved += 1;
                        }
                    }
                    self.csv_text.clear();
                    self.file_path_input.clear();
                    self.detected_format = None;
                    *status_toast = Some(format!(
                        "Imported {saved} account(s) into encrypted vault! Remember to delete the plaintext CSV file."
                    ));
                    imported = true;
                }
            });

        self.open = keep_open && !imported;
        imported
    }
}

#[derive(Default)]
pub struct RecoveryKeyModal {
    pub open: bool,
    pub generated_key: Option<String>,
    pub has_existing: bool,
    pub verify_mp1: String,
    pub verify_mp2: String,
    pub error: Option<String>,
}

impl RecoveryKeyModal {
    pub fn open_fresh(&mut self, vault_path: &Path) {
        self.generated_key = None;
        self.verify_mp1.zeroize();
        self.verify_mp2.zeroize();
        self.error = None;
        self.has_existing = VaultStore::has_recovery_key(vault_path).unwrap_or(false);
        self.open = true;
    }

    pub fn show(
        &mut self,
        ctx: &egui::Context,
        store: &VaultStore,
        status_toast: &mut Option<String>,
    ) {
        if !self.open {
            return;
        }
        let mut keep_open = true;
        let is_dual = store.has_dual_passphrase();

        egui::Window::new("Emergency Recovery Key (Zero-Knowledge)")
            .open(&mut keep_open)
            .default_width(540.0)
            .resizable(false)
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(
                        "Generates a random 256-bit offline Recovery Key (like 1Password's Emergency Kit) that wraps your vault key locally. Requires your Master Password(s) to authorize.",
                    )
                    .size(11.5)
                    .color(TEXT_MUTED),
                );
                ui.add_space(8.0);

                if self.has_existing && self.generated_key.is_none() {
                    ui.label(
                        RichText::new(
                            "Status: An Emergency Recovery Key is already configured. Generating a new one will replace the old key.",
                        )
                        .size(11.5)
                        .color(ACCENT_GREEN),
                    );
                    ui.add_space(6.0);
                }

                if self.generated_key.is_none() {
                    egui::Grid::new("recovery_verify_grid")
                        .num_columns(2)
                        .spacing([12.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("Master Password #1");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.verify_mp1)
                                    .password(true)
                                    .desired_width(260.0),
                            );
                            ui.end_row();
                            if is_dual {
                                ui.label("Master Password #2");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.verify_mp2)
                                        .password(true)
                                        .desired_width(260.0),
                                );
                                ui.end_row();
                            }
                        });

                    if let Some(err) = &self.error {
                        ui.add_space(4.0);
                        ui.label(RichText::new(err).color(ACCENT_RED).size(11.5));
                    }

                    ui.add_space(8.0);
                    if ui
                        .button(
                            RichText::new(if self.has_existing {
                                "Verify & Regenerate Emergency Recovery Key"
                            } else {
                                "Verify & Generate Emergency Recovery Key"
                            })
                            .color(ACCENT_BLUE)
                            .strong(),
                        )
                        .clicked()
                    {
                        let p2 = if is_dual {
                            Some(self.verify_mp2.as_bytes())
                        } else {
                            None
                        };
                        match store.verify_master_passphrases(self.verify_mp1.as_bytes(), p2) {
                            Ok(()) => {
                                self.verify_mp1.zeroize();
                                self.verify_mp2.zeroize();
                                self.error = None;
                                match store.generate_recovery_key() {
                                    Ok(key) => {
                                        self.generated_key = Some(key);
                                        self.has_existing = true;
                                        *status_toast = Some(
                                            "Generated Emergency Recovery Key — write it down and store it safely!"
                                                .into(),
                                        );
                                    }
                                    Err(err) => {
                                        self.error =
                                            Some(format!("Failed to generate recovery key: {err}"));
                                    }
                                }
                            }
                            Err(_) => {
                                self.error = Some(
                                    "Master Password verification failed — both passwords are required."
                                        .into(),
                                );
                            }
                        }
                    }
                }

                if let Some(key) = &self.generated_key {
                    ui.add_space(10.0);
                    egui::Frame::group(ui.style())
                        .inner_margin(egui::Margin::same(10))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("SAVE THIS KEY OFFLINE — IT WILL NOT BE SHOWN AGAIN:")
                                    .size(11.0)
                                    .color(ACCENT_AMBER)
                                    .strong(),
                            );
                            ui.add_space(4.0);
                            let mut display = key.clone();
                            ui.add(
                                egui::TextEdit::multiline(&mut display)
                                    .font(egui::TextStyle::Monospace)
                                    .desired_rows(2)
                                    .desired_width(f32::INFINITY),
                            );
                            ui.add_space(6.0);
                            if ui.button("Copy Recovery Key").clicked() {
                                ctx.copy_text(key.clone());
                                *status_toast = Some("Copied Emergency Recovery Key".into());
                            }
                        });
                }
            });

        if !keep_open {
            self.verify_mp1.zeroize();
            self.verify_mp2.zeroize();
            if let Some(ref mut k) = self.generated_key {
                k.zeroize();
            }
            self.generated_key = None;
        }
        self.open = keep_open;
    }
}
