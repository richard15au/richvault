use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use chrono::Utc;
use egui::{Color32, RichText};
use vault_crypto::{generate_totp, KdfParams};
use vault_guard::{
    request_hello_async, BruteForceGuard, GuardError, GuardEvent, GuardPolicy, GuardState,
    HelloAvailability, HelloVerification, LockReason, VaultGuard,
};
use vault_store::{
    AccountEntry, AccountUpdate, BackupManager, Environment, ExportFormat, SecretEntry,
    SecretMetadata, VaultStore,
};
use zeroize::Zeroize;

use crate::ai_drawer::AiDrawerState;
use crate::modals::{
    AccountEditorModal, BackupsModal, CsvImportModal, DualPasswordModal, HistoryModal,
    RecoveryKeyModal, SecretEditorModal, SyncConfig,
};
use crate::palette::{CommandPaletteState, PaletteAction};
use crate::qr_import::QrImportModal;
use crate::security_modal::{SecurityModalAction, SecuritySettingsModal};
use crate::smart_paste::SmartPasteState;
use crate::theme::{
    apply_theme, env_badge_colors, pill_badge, ThemeMode, ThemePalette, ACCENT_AMBER, ACCENT_BLUE,
    ACCENT_GREEN, ACCENT_RED, TEXT_MUTED,
};
use crate::win_security::{
    clear_os_clipboard, copy_secret_private_clipboard, is_debugger_attached,
    set_screen_capture_protection,
};
use crate::win_tray::{
    center_main_window, is_autostart_enabled, restore_from_tray, start_system_tray, TrayCommand,
};
#[cfg(windows)]
use crate::win_tray::hide_to_tray;

const CLIPBOARD_CLEAR_SECS: u64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveView {
    Secrets,
    Accounts,
    Authenticator,
    Trash,
}

enum PendingConfirmAction {
    TrashSecret { id: String, key: String },
    TrashAccount { id: String, service: String },
    RemoveTotp(AccountEntry),
    PurgeSecret { id: String, key: String },
    PurgeAccount { id: String, service: String },
    EmptyTrash { count: usize },
}

pub struct RichVaultApp {
    vault_path: PathBuf,
    hello_key_path: PathBuf,
    sync_cfg_path: PathBuf,
    sync_cfg: SyncConfig,
    backup_manager: BackupManager,
    guard: VaultGuard,
    bruteforce: BruteForceGuard,
    hello_availability: HelloAvailability,
    pending_hello: Option<Receiver<Result<HelloVerification, GuardError>>>,
    store: Option<VaultStore>,
    theme_mode: ThemeMode,

    // Lock screen state
    passphrase_input: String,
    confirm_passphrase_input: String,
    second_passphrase_input: String,
    confirm_second_passphrase_input: String,
    hello_pin_input: String,
    recovery_mode: bool,
    recovery_key_input: String,
    vault_has_recovery: bool,
    create_with_dual_password: bool,
    vault_requires_dual: bool,
    auth_error: Option<String>,

    // Cached view state
    active_entries: Vec<SecretEntry>,
    trash_entries: Vec<SecretEntry>,
    active_accounts: Vec<AccountEntry>,
    trash_accounts: Vec<AccountEntry>,
    metadata_cache: Vec<SecretMetadata>,
    revealed_ids: HashSet<String>,

    // Filters & navigation
    view: ActiveView,
    selected_project: Option<String>,
    selected_env: Option<Environment>,
    search_query: String,
    status_toast: Option<String>,

    // Security UX state
    clipboard_clear_at: Option<Instant>,
    screen_shield_enabled: bool,
    screen_shield_applied: bool,
    initial_centered: bool,
    #[cfg_attr(not(windows), allow(dead_code))]
    autostart_enabled: bool,
    tray_rx: Receiver<TrayCommand>,

    // Modals & drawers
    editor_modal: SecretEditorModal,
    account_modal: AccountEditorModal,
    qr_import_modal: QrImportModal,
    csv_import_modal: CsvImportModal,
    dual_pw_modal: DualPasswordModal,
    security_modal: SecuritySettingsModal,
    recovery_modal: RecoveryKeyModal,
    history_modal: HistoryModal,
    backups_modal: BackupsModal,
    smart_paste: SmartPasteState,
    palette: CommandPaletteState,
    ai_drawer: AiDrawerState,
    pending_confirm: Option<PendingConfirmAction>,
}

impl RichVaultApp {
    pub fn new(cc: &eframe::CreationContext<'_>, vault_path: PathBuf) -> Self {
        let theme_mode = ThemeMode::Light;
        apply_theme(&cc.egui_ctx, theme_mode);
        let parent = vault_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."));
        let backup_dir = parent.join("backups");
        let hello_key_path = parent.join("hello.dpapi");
        let sync_cfg_path = parent.join("sync-config.json");
        let sync_cfg = SyncConfig::load(&sync_cfg_path);
        let bruteforce = BruteForceGuard::load(parent.join("lockout.json"));
        let mut guard = VaultGuard::with_defaults().expect("failed to initialize VaultGuard");
        guard.update_policy(GuardPolicy {
            face_recheck_interval: Duration::from_secs(sync_cfg.face_check_mins * 60),
            lock_on_session_lock: sync_cfg.lock_on_win_l,
            strict_camera_policy: false,
            idle_timeout: if sync_cfg.idle_lock_mins == 0 {
                None
            } else {
                Some(Duration::from_secs(sync_cfg.idle_lock_mins * 60))
            },
        });
        let hello_availability = guard.hello_availability();
        let vault_requires_dual = VaultStore::is_dual_passphrase(&vault_path).unwrap_or(false);
        let vault_has_recovery = VaultStore::has_recovery_key(&vault_path).unwrap_or(false);
        let tray_rx = start_system_tray(sync_cfg.hotkey.clone());
        let autostart_enabled = is_autostart_enabled();
        let screen_shield_enabled = sync_cfg.screen_shield_enabled;

        Self {
            vault_path,
            hello_key_path,
            sync_cfg_path,
            sync_cfg,
            backup_manager: BackupManager::new(backup_dir, 10),
            guard,
            bruteforce,
            hello_availability,
            pending_hello: None,
            store: None,
            theme_mode,
            passphrase_input: String::new(),
            confirm_passphrase_input: String::new(),
            second_passphrase_input: String::new(),
            confirm_second_passphrase_input: String::new(),
            hello_pin_input: String::new(),
            recovery_mode: false,
            recovery_key_input: String::new(),
            vault_has_recovery,
            create_with_dual_password: true,
            vault_requires_dual,
            auth_error: None,
            active_entries: Vec::new(),
            trash_entries: Vec::new(),
            active_accounts: Vec::new(),
            trash_accounts: Vec::new(),
            metadata_cache: Vec::new(),
            revealed_ids: HashSet::new(),
            view: ActiveView::Secrets,
            selected_project: None,
            selected_env: None,
            search_query: String::new(),
            status_toast: None,
            clipboard_clear_at: None,
            screen_shield_enabled,
            screen_shield_applied: false,
            initial_centered: false,
            autostart_enabled,
            tray_rx,
            editor_modal: SecretEditorModal::default(),
            account_modal: AccountEditorModal::default(),
            qr_import_modal: QrImportModal::default(),
            csv_import_modal: CsvImportModal::default(),
            dual_pw_modal: DualPasswordModal::default(),
            security_modal: SecuritySettingsModal::default(),
            recovery_modal: RecoveryKeyModal::default(),
            history_modal: HistoryModal::default(),
            backups_modal: BackupsModal::default(),
            smart_paste: SmartPasteState::default(),
            palette: CommandPaletteState::default(),
            ai_drawer: AiDrawerState::default(),
            pending_confirm: None,
        }
    }

    fn copy_secret_with_timer(&mut self, ctx: &egui::Context, text: String, toast: String) {
        if !copy_secret_private_clipboard(&text) {
            ctx.copy_text(text);
        }
        self.clipboard_clear_at = Some(Instant::now() + Duration::from_secs(CLIPBOARD_CLEAR_SECS));
        self.status_toast = Some(toast);
    }

    fn clear_clipboard_now(&mut self, ctx: &egui::Context) {
        ctx.copy_text(String::new());
        clear_os_clipboard();
        self.clipboard_clear_at = None;
    }

    fn zeroize_cached_secrets(&mut self) {
        for e in &mut self.active_entries {
            e.zeroize_secrets();
        }
        for e in &mut self.trash_entries {
            e.zeroize_secrets();
        }
        for a in &mut self.active_accounts {
            a.zeroize_secrets();
        }
        for a in &mut self.trash_accounts {
            a.zeroize_secrets();
        }
        self.editor_modal.value.zeroize();
        self.editor_modal.notes.zeroize();
        self.account_modal.password.zeroize();
        self.account_modal.totp_secret.zeroize();
        self.account_modal.notes.zeroize();
        self.active_entries.clear();
        self.trash_entries.clear();
        self.active_accounts.clear();
        self.trash_accounts.clear();
        self.metadata_cache.clear();
        self.revealed_ids.clear();
        self.passphrase_input.zeroize();
        self.confirm_passphrase_input.zeroize();
        self.second_passphrase_input.zeroize();
        self.confirm_second_passphrase_input.zeroize();
        self.hello_pin_input.zeroize();
        self.recovery_key_input.zeroize();
        self.security_modal.clear_sensitive();
    }

    fn lock_vault(&mut self, ctx: &egui::Context, reason: LockReason) {
        self.guard.lock(reason);
        self.clear_clipboard_now(ctx);
        self.store = None;
        self.vault_requires_dual =
            VaultStore::is_dual_passphrase(&self.vault_path).unwrap_or(false);
        self.vault_has_recovery =
            VaultStore::has_recovery_key(&self.vault_path).unwrap_or(false);
        self.zeroize_cached_secrets();
        self.ai_drawer.unload_on_lock();
        self.recovery_mode = false;
        self.pending_confirm = None;
    }

    fn maybe_auto_sync_cloud(&mut self) {
        if !self.sync_cfg.auto_sync_on_change {
            return;
        }
        if let (Some(store), Some(cloud_dir)) = (&self.store, &self.sync_cfg.cloud_backup_dir) {
            let cloud_mgr = BackupManager::new(cloud_dir, 10);
            if let Err(err) = cloud_mgr.create_backup(store) {
                tracing::warn!(?err, "auto-sync to Google Drive failed");
            }
        }
    }

    fn refresh_cache(&mut self) {
        if let Some(store) = &self.store {
            self.active_entries = store.list_active().unwrap_or_default();
            self.trash_entries = store.list_trash().unwrap_or_default();
            self.active_accounts = store.list_active_accounts().unwrap_or_default();
            self.trash_accounts = store.list_trash_accounts().unwrap_or_default();
            self.metadata_cache = store.list_metadata().unwrap_or_default();
            self.vault_requires_dual = store.has_dual_passphrase();
        }
    }

    fn is_hello_enrolled(&self) -> bool {
        self.hello_key_path.exists()
    }

    fn toggle_theme(&mut self, ctx: &egui::Context) {
        self.theme_mode.toggle();
        apply_theme(ctx, self.theme_mode);
    }

    fn show_lock_screen(&mut self, ctx: &egui::Context) {
        let vault_exists = VaultStore::exists(&self.vault_path);

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button(self.theme_mode.toggle_label()).clicked() {
                        self.toggle_theme(ctx);
                    }
                });
            });
            ui.vertical_centered(|ui| {
                let top_pad = ((ui.available_height() - 380.0) * 0.42).max(28.0);
                ui.add_space(top_pad);
                ui.label(RichText::new("RichVault").size(30.0).strong());
                ui.label(
                    RichText::new("Zero-Knowledge Local Secret Vault · Argon2id + XChaCha20-Poly1305")
                        .size(12.5)
                        .color(TEXT_MUTED),
                );
                ui.add_space(18.0);

                if let GuardState::Locked {
                    last_reason: Some(reason),
                } = self.guard.state()
                {
                    let msg = match reason {
                        LockReason::Manual => "Vault locked manually.",
                        LockReason::SessionLocked => "Auto-locked on OS workstation lock (Win+L).",
                        LockReason::FaceCheckFailed => {
                            "Auto-locked: 2h silent webcam face check did not detect you."
                        }
                        LockReason::IdleTimeout => "Auto-locked due to inactivity.",
                    };
                    pill_badge(
                        ui,
                        msg,
                        Color32::from_rgba_unmultiplied(245, 158, 11, 35),
                        ACCENT_AMBER,
                    );
                    ui.add_space(12.0);
                }

                egui::Frame::group(ui.style())
                    .inner_margin(egui::Margin::same(20))
                    .show(ui, |ui| {
                        ui.set_width(360.0);
                        ui.label(
                            RichText::new(if vault_exists {
                                if self.vault_requires_dual {
                                    "Unlock Vault (Dual Master Passwords)"
                                } else {
                                    "Unlock Vault"
                                }
                            } else {
                                "Initialize Encrypted Vault"
                            })
                            .size(16.0)
                            .strong(),
                        );
                        ui.add_space(8.0);

                        if !vault_exists {
                            ui.checkbox(
                                &mut self.create_with_dual_password,
                                "Use 2 Master Passwords (Extra Security)",
                            );
                            ui.add_space(6.0);
                        }

                        let need_second =
                            (vault_exists && self.vault_requires_dual) || (!vault_exists && self.create_with_dual_password);

                        let resp1 = ui.add(
                            egui::TextEdit::singleline(&mut self.passphrase_input)
                                .password(true)
                                .desired_width(340.0)
                                .hint_text(if need_second {
                                    "Master Password #1"
                                } else {
                                    "Master passphrase"
                                }),
                        );

                        if !vault_exists {
                            ui.add_space(6.0);
                            ui.add(
                                egui::TextEdit::singleline(&mut self.confirm_passphrase_input)
                                    .password(true)
                                    .desired_width(340.0)
                                    .hint_text(if need_second {
                                        "Confirm Master Password #1"
                                    } else {
                                        "Confirm master passphrase"
                                    }),
                            );
                        }

                        let mut resp_last = resp1;
                        if need_second {
                            ui.add_space(8.0);
                            resp_last = ui.add(
                                egui::TextEdit::singleline(&mut self.second_passphrase_input)
                                    .password(true)
                                    .desired_width(340.0)
                                    .hint_text("Master Password #2"),
                            );
                            if !vault_exists {
                                ui.add_space(6.0);
                                resp_last = ui.add(
                                    egui::TextEdit::singleline(
                                        &mut self.confirm_second_passphrase_input,
                                    )
                                    .password(true)
                                    .desired_width(340.0)
                                    .hint_text("Confirm Master Password #2"),
                                );
                            }
                        }

                        let lockout_rem = self.bruteforce.remaining_lockout_secs(Utc::now());
                        if let Some(secs) = lockout_rem {
                            ui.add_space(6.0);
                            pill_badge(
                                ui,
                                &format!(
                                    "Anti-Bruteforce Lockout: wait {secs}s ({} failed attempts)",
                                    self.bruteforce.failed_attempts()
                                ),
                                Color32::from_rgba_unmultiplied(239, 68, 68, 35),
                                ACCENT_RED,
                            );
                        }

                        if let Some(err) = &self.auth_error {
                            ui.add_space(6.0);
                            ui.label(RichText::new(err).color(ACCENT_RED).size(12.0));
                        }

                        ui.add_space(12.0);
                        let enter = lockout_rem.is_none()
                            && resp_last.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        let btn_label = if vault_exists {
                            if self.vault_requires_dual {
                                "Unlock with Both Passwords"
                            } else {
                                "Unlock with Passphrase"
                            }
                        } else {
                            "Initialize Encrypted Vault"
                        };

                        if ui
                            .add_enabled(
                                lockout_rem.is_none(),
                                egui::Button::new(RichText::new(btn_label).strong()),
                            )
                            .clicked()
                            || enter
                        {
                            self.try_passphrase_unlock(vault_exists);
                        }

                        if vault_exists {
                            ui.add_space(10.0);
                            match self.hello_availability {
                                HelloAvailability::Available => {
                                    if self.is_hello_enrolled() {
                                        let needs_pin =
                                            VaultStore::hello_key_requires_pin(&self.hello_key_path);
                                        let use_biometric =
                                            !needs_pin || self.sync_cfg.require_windows_hello_biometric;
                                        if needs_pin {
                                            let pin_resp = ui.add(
                                                egui::TextEdit::singleline(&mut self.hello_pin_input)
                                                    .password(true)
                                                    .desired_width(340.0)
                                                    .hint_text(if use_biometric {
                                                        "RichVault Hello PIN (required with Face)"
                                                    } else {
                                                        "RichVault PIN"
                                                    }),
                                            );
                                            if !use_biometric
                                                && lockout_rem.is_none()
                                                && !self.hello_pin_input.is_empty()
                                                && pin_resp.lost_focus()
                                                && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                            {
                                                self.try_pin_only_unlock();
                                            }
                                            ui.add_space(4.0);
                                        }
                                        let waiting = self.pending_hello.is_some();
                                        let label = if !use_biometric {
                                            "Unlock with RichVault PIN"
                                        } else if waiting {
                                            "Waiting for Windows Hello (Face / Biometrics)..."
                                        } else if needs_pin {
                                            "Unlock with Windows Hello (Face + PIN)"
                                        } else {
                                            "Unlock with Windows Hello (Face / PIN)"
                                        };
                                        let can_click = lockout_rem.is_none()
                                            && !waiting
                                            && (!needs_pin || !self.hello_pin_input.is_empty());
                                        if ui
                                            .add_enabled(
                                                can_click,
                                                egui::Button::new(
                                                    RichText::new(label)
                                                        .color(ACCENT_BLUE)
                                                        .strong(),
                                                ),
                                            )
                                            .clicked()
                                        {
                                            if use_biometric {
                                                self.start_hello_unlock();
                                            } else {
                                                self.try_pin_only_unlock();
                                            }
                                        }
                                    } else {
                                        ui.label(
                                            RichText::new("Windows Hello is ready — unlock with passwords once, then click 'Enable Windows Hello (PIN)' in the sidebar.")
                                                .size(11.0)
                                                .color(TEXT_MUTED),
                                        );
                                    }
                                }
                                HelloAvailability::NotConfigured => {
                                    ui.label(
                                        RichText::new("Windows Hello is not set up on this PC (configure Face/PIN in Windows Settings -> Accounts -> Sign-in options).")
                                            .size(11.0)
                                            .color(TEXT_MUTED),
                                    );
                                }
                                _ => {}
                            }

                            if self.vault_has_recovery {
                                ui.add_space(8.0);
                                let show_recovery = self.recovery_mode || lockout_rem.is_some();
                                if ui
                                    .small_button(if show_recovery {
                                        "Hide Emergency Recovery"
                                    } else {
                                        "Forgot passwords? Use Emergency Recovery Key"
                                    })
                                    .clicked()
                                {
                                    self.recovery_mode = !self.recovery_mode;
                                    self.auth_error = None;
                                }
                                if show_recovery {
                                    ui.add_space(4.0);
                                    if lockout_rem.is_some() {
                                        ui.label(
                                            RichText::new("Locked out? Enter your 256-bit Emergency Recovery Key to bypass the cooldown:")
                                                .size(11.0)
                                                .color(ACCENT_AMBER),
                                        );
                                        ui.add_space(2.0);
                                    }
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.recovery_key_input)
                                            .font(egui::TextStyle::Monospace)
                                            .desired_width(340.0)
                                            .hint_text("RVK-XXXXXXXX-XXXXXXXX-..."),
                                    );
                                    ui.add_space(4.0);
                                    if ui
                                        .add_enabled(
                                            !self.recovery_key_input.trim().is_empty(),
                                            egui::Button::new(
                                                RichText::new("Recover Vault with Recovery Key")
                                                    .color(ACCENT_AMBER)
                                                    .strong(),
                                            ),
                                        )
                                        .clicked()
                                    {
                                        match VaultStore::open_with_recovery_key(
                                            &self.vault_path,
                                            &self.recovery_key_input,
                                        ) {
                                            Ok(store) => {
                                                self.bruteforce.record_success();
                                                self.recovery_key_input.zeroize();
                                                self.recovery_mode = false;
                                                self.guard
                                                    .mark_unlocked_with_passphrase(Utc::now());
                                                self.store = Some(store);
                                                self.refresh_cache();
                                                self.status_toast = Some(
                                                    "Vault recovered & lockout cleared! You can rotate your Master Passwords in Security & Settings."
                                                        .into(),
                                                );
                                            }
                                            Err(err) => {
                                                self.auth_error =
                                                    Some(format!("Recovery failed: {err}"));
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        ui.add_space(10.0);
                        ui.label(
                            RichText::new(format!("Store: {}", self.vault_path.display()))
                                .monospace()
                                .size(10.5)
                                .color(TEXT_MUTED),
                        );
                    });
            });
        });
    }

    fn try_pin_only_unlock(&mut self) {
        self.auth_error = None;
        let res = VaultStore::open_with_hello_pin(
            &self.vault_path,
            &self.hello_key_path,
            self.hello_pin_input.as_bytes(),
        );
        self.hello_pin_input.zeroize();
        match res {
            Ok(store) => {
                self.bruteforce.record_success();
                self.guard.mark_unlocked_with_hello(Utc::now());
                self.store = Some(store);
                self.refresh_cache();
                self.status_toast = Some("Unlocked with RichVault PIN (DPAPI verified)".into());
            }
            Err(err) => {
                self.bruteforce.record_failure(Utc::now());
                self.auth_error = Some(format!("Incorrect RichVault PIN ({err})."));
            }
        }
    }

    fn start_hello_unlock(&mut self) {
        self.auth_error = None;
        self.pending_hello = Some(request_hello_async("Verify identity to unlock RichVault"));
    }

    fn poll_pending_hello(&mut self) {
        let Some(rx) = &self.pending_hello else {
            return;
        };
        match rx.try_recv() {
            Ok(Ok(HelloVerification::Verified)) => {
                self.pending_hello = None;
                let res = if VaultStore::hello_key_requires_pin(&self.hello_key_path) {
                    let r = VaultStore::open_with_hello_pin(
                        &self.vault_path,
                        &self.hello_key_path,
                        self.hello_pin_input.as_bytes(),
                    );
                    self.hello_pin_input.zeroize();
                    r
                } else {
                    VaultStore::open_with_hello_key(&self.vault_path, &self.hello_key_path)
                };
                match res {
                    Ok(store) => {
                        self.bruteforce.record_success();
                        self.guard.mark_unlocked_with_hello(Utc::now());
                        self.store = Some(store);
                        self.refresh_cache();
                        self.status_toast =
                            Some("Unlocked with Windows Hello (PIN + DPAPI verified)".into());
                    }
                    Err(err) => {
                        self.bruteforce.record_failure(Utc::now());
                        self.auth_error = Some(format!(
                            "Windows Hello verified, but PIN/key unseal failed ({err})."
                        ));
                    }
                }
            }
            Ok(Ok(HelloVerification::Canceled)) => {
                self.pending_hello = None;
                self.auth_error = Some("Windows Hello prompt was canceled.".into());
            }
            Ok(Ok(HelloVerification::Rejected)) => {
                self.pending_hello = None;
                self.auth_error = Some("Windows Hello verification was rejected.".into());
            }
            Ok(Err(err)) => {
                self.pending_hello = None;
                self.auth_error = Some(err.to_string());
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.pending_hello = None;
                self.auth_error = Some("Windows Hello worker stopped unexpectedly.".into());
            }
        }
    }

    fn try_passphrase_unlock(&mut self, vault_exists: bool) {
        self.auth_error = None;
        if self.passphrase_input.is_empty() {
            self.auth_error = Some("Master Password #1 cannot be empty.".into());
            return;
        }
        let need_second = (vault_exists && self.vault_requires_dual)
            || (!vault_exists && self.create_with_dual_password);

        if need_second && self.second_passphrase_input.is_empty() {
            self.auth_error = Some("Master Password #2 cannot be empty.".into());
            return;
        }
        if !vault_exists {
            if self.passphrase_input != self.confirm_passphrase_input {
                self.auth_error = Some("Master Password #1 confirmation does not match.".into());
                return;
            }
            if need_second {
                if self.second_passphrase_input != self.confirm_second_passphrase_input {
                    self.auth_error =
                        Some("Master Password #2 confirmation does not match.".into());
                    return;
                }
                if self.passphrase_input == self.second_passphrase_input {
                    self.auth_error =
                        Some("Master Password #1 and #2 must be different.".into());
                    return;
                }
            }
        }

        let res = if vault_exists {
            if self.vault_requires_dual {
                VaultStore::open_dual(
                    &self.vault_path,
                    self.passphrase_input.as_bytes(),
                    self.second_passphrase_input.as_bytes(),
                )
            } else {
                VaultStore::open(&self.vault_path, self.passphrase_input.as_bytes())
            }
        } else if self.create_with_dual_password {
            VaultStore::create_dual(
                &self.vault_path,
                self.passphrase_input.as_bytes(),
                self.second_passphrase_input.as_bytes(),
                KdfParams::new_default(),
                KdfParams::new_default(),
            )
        } else {
            VaultStore::create(
                &self.vault_path,
                self.passphrase_input.as_bytes(),
                KdfParams::new_default(),
            )
        };

        self.passphrase_input.zeroize();
        self.confirm_passphrase_input.zeroize();
        self.second_passphrase_input.zeroize();
        self.confirm_second_passphrase_input.zeroize();

        match res {
            Ok(store) => {
                self.bruteforce.record_success();
                self.guard.mark_unlocked_with_passphrase(Utc::now());
                self.store = Some(store);
                self.refresh_cache();
                self.status_toast = Some("Vault unlocked (memory locked)".into());
            }
            Err(err) => {
                if vault_exists {
                    self.bruteforce.record_failure(Utc::now());
                }
                self.auth_error = Some(err.to_string());
            }
        }
    }

    fn show_main_workspace(&mut self, ctx: &egui::Context) {
        let projects: BTreeSet<String> = self
            .active_entries
            .iter()
            .map(|e| e.project.clone())
            .collect();

        // Left navigation sidebar
        egui::SidePanel::left("vault_sidebar")
            .default_width(190.0)
            .resizable(false)
            .show(ctx, |ui| {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("RichVault").size(18.0).strong());
                    pill_badge(
                        ui,
                        "ACID",
                        Color32::from_rgba_unmultiplied(34, 197, 94, 30),
                        ACCENT_GREEN,
                    );
                });
                ui.separator();

                ui.label(RichText::new("NAVIGATION").size(10.5).color(TEXT_MUTED));
                if ui
                    .selectable_label(
                        self.view == ActiveView::Secrets,
                        format!("Env Secrets ({})", self.active_entries.len()),
                    )
                    .clicked()
                {
                    self.view = ActiveView::Secrets;
                }
                if ui
                    .selectable_label(
                        self.view == ActiveView::Accounts,
                        format!("Accounts / Logins ({})", self.active_accounts.len()),
                    )
                    .clicked()
                {
                    self.view = ActiveView::Accounts;
                }
                let totp_count = self
                    .active_accounts
                    .iter()
                    .filter(|a| !a.totp_secret.trim().is_empty())
                    .count();
                if ui
                    .selectable_label(
                        self.view == ActiveView::Authenticator,
                        format!("2FA Authenticator ({totp_count})"),
                    )
                    .clicked()
                {
                    self.view = ActiveView::Authenticator;
                }
                let trash_total = self.trash_entries.len() + self.trash_accounts.len();
                if ui
                    .selectable_label(
                        self.view == ActiveView::Trash,
                        format!("Trash ({trash_total})"),
                    )
                    .clicked()
                {
                    self.view = ActiveView::Trash;
                }

                ui.add_space(10.0);
                let proj_header = match &self.selected_project {
                    Some(p) => format!("PROJECTS ({}) · {p}", projects.len()),
                    None => format!("PROJECTS ({})", projects.len()),
                };
                egui::CollapsingHeader::new(
                    RichText::new(proj_header).size(11.0).color(TEXT_MUTED).strong(),
                )
                .id_salt("sidebar_projects_collapse")
                .default_open(false)
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("sidebar_projects_scroll")
                        .max_height(160.0)
                        .show(ui, |ui| {
                            if ui
                                .selectable_label(self.selected_project.is_none(), "All Projects")
                                .clicked()
                            {
                                self.selected_project = None;
                            }
                            for proj in &projects {
                                let selected =
                                    self.selected_project.as_deref() == Some(proj.as_str());
                                if ui.selectable_label(selected, proj).clicked() {
                                    self.selected_project = Some(proj.clone());
                                    self.view = ActiveView::Secrets;
                                }
                            }
                        });
                });

                ui.add_space(10.0);
                ui.label(RichText::new("ENVIRONMENTS").size(10.5).color(TEXT_MUTED));
                if ui
                    .selectable_label(self.selected_env.is_none(), "All Environments")
                    .clicked()
                {
                    self.selected_env = None;
                }
                for env in Environment::standard_variants() {
                    let selected = self.selected_env.as_ref() == Some(&env);
                    if ui.selectable_label(selected, env.as_str()).clicked() {
                        self.selected_env = Some(env);
                    }
                }

                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    ui.add_space(8.0);
                    if ui.button("Lock Vault Now").clicked() {
                        self.lock_vault(ctx, LockReason::Manual);
                        return;
                    }
                    #[cfg(windows)]
                    {
                        let hk = self.sync_cfg.hotkey.display_label();
                        if ui
                            .button(format!("Minimize to Tray ({hk})"))
                            .on_hover_text("Hide to Windows system tray; press your hotkey to toggle")
                            .clicked()
                        {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                            hide_to_tray();
                        }
                    }
                    if ui
                        .button(RichText::new("Security & Settings").color(ACCENT_BLUE))
                        .clicked()
                    {
                        self.security_modal.open_fresh();
                    }
                    if ui.button("Backups & Google Drive").clicked() {
                        self.backups_modal
                            .open_and_refresh(&self.backup_manager, &self.sync_cfg);
                    }
                    #[cfg(not(windows))]
                    if ui
                        .small_button("Simulate Win+L Lock")
                        .on_hover_text("Test OS session auto-lock on Linux dev builds")
                        .clicked()
                    {
                        self.guard.session_trigger().simulate_os_lock();
                    }

                    ui.separator();
                    let next_face = self
                        .guard
                        .time_until_next_face_check(Utc::now())
                        .map(|d| format!("{}m", d.as_secs() / 60))
                        .unwrap_or_else(|| "—".into());
                    ui.label(
                        RichText::new(format!("Guard: Win+L · Face {next_face} · Anti-BF/Debug"))
                            .size(10.0)
                            .color(TEXT_MUTED),
                    )
                    .on_hover_text(
                        "Active Shields:\n• Anti-Bruteforce (persistent exponential lockout)\n• Anti-Debug (auto-lock & wipe if debugger attaches)\n• Anti-DLL-Hijacking (System32-only DLL search)\n• Anti-Crash-Dump (WerFault RAM dumps disabled)\n• Anti-Clipboard-History (excluded from Win+V & Cloud Sync)\n• Anti-Screen-Capture (WDA_EXCLUDEFROMCAPTURE)",
                    );
                });
            });

        // Right collapsible AI Chat Drawer (metadata-only!)
        self.ai_drawer.show(ctx, &self.metadata_cache, self.theme_mode);

        // Main center panel: Vercel-style env table
        egui::CentralPanel::default().show(ctx, |ui| {
            // Top action bar
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.search_query)
                        .desired_width(240.0)
                        .hint_text("Filter keys, tags, projects..."),
                );

                if ui
                    .button(RichText::new("+ Add Secret").color(ACCENT_GREEN).strong())
                    .clicked()
                {
                    self.editor_modal
                        .open_new(self.selected_project.clone().unwrap_or_default());
                }
                if ui
                    .button(RichText::new("+ Add Account").color(ACCENT_GREEN))
                    .clicked()
                {
                    self.account_modal.open_new();
                }
                if ui
                    .button(RichText::new("+ Paste QR 2FA").color(ACCENT_BLUE))
                    .on_hover_text("Paste a QR screenshot (Win+Shift+S) or Google Authenticator export")
                    .clicked()
                {
                    self.qr_import_modal.open_fresh();
                }
                if ui.button("Import CSV").clicked() {
                    self.csv_import_modal.open_fresh();
                }
                if ui
                    .button(RichText::new("Smart Paste").color(ACCENT_BLUE))
                    .clicked()
                {
                    self.smart_paste
                        .open_for_project(self.selected_project.clone().unwrap_or_default());
                }
                ui.menu_button("Export v", |ui| {
                    for (label, fmt, desc) in [
                        ("Copy .env", ExportFormat::DotEnv, ".env"),
                        ("Copy PowerShell ($env:)", ExportFormat::PowerShell, "PowerShell"),
                        ("Copy Bash (export)", ExportFormat::BashExport, "Bash export"),
                        ("Copy Docker (-e)", ExportFormat::DockerFlags, "Docker -e"),
                    ] {
                        if ui.button(label).clicked() {
                            if let Some(store) = &self.store {
                                if let Ok(out) = store.export_formatted(
                                    self.selected_project.as_deref(),
                                    self.selected_env.as_ref(),
                                    fmt,
                                ) {
                                    self.copy_secret_with_timer(
                                        ctx,
                                        out,
                                        format!("Copied {desc} export (auto-clears in 30s)"),
                                    );
                                }
                            }
                            ui.close_menu();
                        }
                    }
                });
                if ui
                    .button(RichText::new("Ctrl+K").monospace().size(11.5))
                    .on_hover_text("Open Command Palette (Ctrl+K)")
                    .clicked()
                {
                    self.palette.open_fresh();
                }

                if let Some(deadline) = self.clipboard_clear_at {
                    let rem = deadline
                        .saturating_duration_since(Instant::now())
                        .as_secs();
                    pill_badge(
                        ui,
                        &format!("Clipboard clears in {rem}s"),
                        Color32::from_rgba_unmultiplied(245, 158, 11, 35),
                        ACCENT_AMBER,
                    );
                    if ui.small_button("Clear").clicked() {
                        self.clear_clipboard_now(ctx);
                        self.status_toast = Some("Clipboard wiped".into());
                    }
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let ai_label = if self.ai_drawer.open {
                        "Hide AI Drawer"
                    } else {
                        "AI Assistant"
                    };
                    if ui.button(ai_label).clicked() {
                        self.ai_drawer.open = !self.ai_drawer.open;
                    }
                    if ui.button(self.theme_mode.toggle_label()).clicked() {
                        self.toggle_theme(ctx);
                    }
                });
            });

            if let Some(toast) = &self.status_toast {
                ui.add_space(4.0);
                ui.label(RichText::new(toast).size(11.5).color(ACCENT_BLUE));
            }

            ui.separator();

            match self.view {
                ActiveView::Secrets => self.show_secrets_table(ctx, ui),
                ActiveView::Accounts => self.show_accounts_table(ctx, ui),
                ActiveView::Authenticator => self.show_authenticator_view(ctx, ui),
                ActiveView::Trash => self.show_trash_table(ui),
            }
        });

        // Modals
        let mut needs_refresh = false;
        if let Some(store) = &mut self.store {
            if self
                .editor_modal
                .show(ctx, store, &mut self.status_toast)
            {
                needs_refresh = true;
            }
            if self
                .account_modal
                .show(ctx, store, &mut self.status_toast)
            {
                needs_refresh = true;
            }
            if self
                .qr_import_modal
                .show(ctx, store, &mut self.status_toast)
            {
                needs_refresh = true;
                self.view = ActiveView::Authenticator;
            }
            if self
                .csv_import_modal
                .show(ctx, store, &mut self.status_toast)
            {
                needs_refresh = true;
            }
            if self.dual_pw_modal.show(
                ctx,
                store,
                &self.hello_key_path,
                &mut self.status_toast,
            ) {
                needs_refresh = true;
            }
            if let Some(sec_act) = self.security_modal.show(
                ctx,
                store,
                &mut self.guard,
                &self.hello_key_path,
                self.hello_availability,
                &mut self.sync_cfg,
                &self.sync_cfg_path,
                &mut self.screen_shield_enabled,
                &mut self.autostart_enabled,
                &mut self.status_toast,
            ) {
                match sec_act {
                    SecurityModalAction::OpenDualPasswordReset => {
                        self.dual_pw_modal.open_fresh();
                    }
                    SecurityModalAction::OpenRecoveryKey => {
                        self.recovery_modal.open_fresh(&self.vault_path);
                    }
                }
            }
            self.recovery_modal.show(ctx, store, &mut self.status_toast);
            if self
                .history_modal
                .show(ctx, store, &mut self.status_toast)
            {
                needs_refresh = true;
            }
            if self.backups_modal.show(
                ctx,
                store,
                &self.backup_manager,
                &mut self.sync_cfg,
                &self.sync_cfg_path,
                &mut self.status_toast,
            ) {
                needs_refresh = true;
            }
            if self.smart_paste.show(
                ctx,
                store,
                &self.active_entries,
                &mut self.status_toast,
            ) {
                needs_refresh = true;
            }
        }
        if needs_refresh {
            self.refresh_cache();
            self.maybe_auto_sync_cloud();
        }

        // Command Palette (Ctrl+K)
        if ctx.input(|i| i.modifiers.command && i.key_pressed(egui::Key::K)) {
            self.palette.open_fresh();
        }
        if let Some(PaletteAction::CopyText { text, toast }) =
            self.palette
                .show(ctx, &self.active_entries, &self.active_accounts)
        {
            self.copy_secret_with_timer(ctx, text, toast);
        }

        // Destructive action confirmation popup (2FA Remove / Trash Purge / Empty Trash)
        self.show_confirm_modal(ctx);
    }

    fn show_confirm_modal(&mut self, ctx: &egui::Context) {
        let Some(action) = self.pending_confirm.as_ref() else {
            return;
        };

        let (title, body, confirm_label) = match action {
            PendingConfirmAction::TrashSecret { key, .. } => (
                "Confirm Move to Trash",
                format!(
                    "Are you sure you want to move secret '{key}' to Trash?\n\nYou can still restore it from Trash later."
                ),
                "Yes, Move to Trash",
            ),
            PendingConfirmAction::TrashAccount { service, .. } => (
                "Confirm Move to Trash",
                format!(
                    "Are you sure you want to move account '{service}' to Trash?\n\nYou can still restore it from Trash later."
                ),
                "Yes, Move to Trash",
            ),
            PendingConfirmAction::RemoveTotp(acct) => {
                let msg = if acct.password.is_empty() {
                    format!(
                        "Are you sure you want to delete the 2FA code for '{}'?\n\nIt will be moved to Trash.",
                        acct.service
                    )
                } else {
                    format!(
                        "Are you sure you want to remove the 2FA code from '{}'?\n\nYour saved login password will be kept.",
                        acct.service
                    )
                };
                ("Confirm Remove 2FA", msg, "Yes, Delete")
            }
            PendingConfirmAction::PurgeSecret { key, .. } => (
                "Confirm Permanent Delete",
                format!(
                    "Are you sure you want to permanently delete secret '{key}'?\n\nThis cannot be undone."
                ),
                "Yes, Purge Permanently",
            ),
            PendingConfirmAction::PurgeAccount { service, .. } => (
                "Confirm Permanent Delete",
                format!(
                    "Are you sure you want to permanently delete '{service}'?\n\nThis cannot be undone."
                ),
                "Yes, Purge Permanently",
            ),
            PendingConfirmAction::EmptyTrash { count } => (
                "Confirm Empty Trash",
                format!(
                    "Are you sure you want to permanently delete all {count} item(s) in Trash?\n\nThis cannot be undone."
                ),
                "Yes, Empty Trash",
            ),
        };

        let mut confirmed = false;
        let mut cancelled = false;
        let mut open = true;

        egui::Window::new(title)
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .fixed_size([390.0, 120.0])
            .show(ctx, |ui| {
                ui.add_space(4.0);
                ui.label(body);
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .button(RichText::new(confirm_label).color(ACCENT_RED).strong())
                            .clicked()
                        {
                            confirmed = true;
                        }
                        if ui.button("Cancel").clicked() {
                            cancelled = true;
                        }
                    });
                });
            });

        if !open || cancelled {
            self.pending_confirm = None;
            return;
        }

        if confirmed {
            if let Some(act) = self.pending_confirm.take() {
                let mut mutated = false;
                if let Some(store) = &self.store {
                    match act {
                        PendingConfirmAction::TrashSecret { id, .. } => {
                            if store.soft_delete(&id).is_ok() {
                                self.status_toast =
                                    Some("Moved secret to Trash (soft-deleted)".into());
                                mutated = true;
                            }
                        }
                        PendingConfirmAction::TrashAccount { id, .. } => {
                            if store.soft_delete_account(&id).is_ok() {
                                self.status_toast =
                                    Some("Moved account to Trash (soft-deleted)".into());
                                mutated = true;
                            }
                        }
                        PendingConfirmAction::RemoveTotp(acct) => {
                            if acct.password.is_empty() {
                                let _ = store.soft_delete_account(&acct.id);
                                self.status_toast = Some(format!(
                                    "Removed 2FA '{}' (moved to Trash)",
                                    acct.service
                                ));
                            } else {
                                let _ = store.update_account(
                                    &acct.id,
                                    AccountUpdate {
                                        service: acct.service.clone(),
                                        username: acct.username,
                                        password: acct.password,
                                        url: acct.url,
                                        totp_secret: String::new(),
                                        notes: acct.notes,
                                        tags: acct.tags,
                                    },
                                );
                                self.status_toast = Some(format!(
                                    "Removed 2FA code from '{}' (login password kept)",
                                    acct.service
                                ));
                            }
                            mutated = true;
                        }
                        PendingConfirmAction::PurgeSecret { id, .. } => {
                            let _ = store.purge_entry(&id);
                            self.status_toast = Some("Permanently purged secret".into());
                            mutated = true;
                        }
                        PendingConfirmAction::PurgeAccount { id, .. } => {
                            let _ = store.purge_account(&id);
                            self.status_toast = Some("Permanently purged account".into());
                            mutated = true;
                        }
                        PendingConfirmAction::EmptyTrash { .. } => {
                            let mut purged = store.empty_trash().unwrap_or(0);
                            for acct in &self.trash_accounts {
                                if store.purge_account(&acct.id).is_ok() {
                                    purged += 1;
                                }
                            }
                            self.status_toast =
                                Some(format!("Permanently purged {purged} item(s)"));
                            mutated = true;
                        }
                    }
                }
                if mutated {
                    self.refresh_cache();
                    self.maybe_auto_sync_cloud();
                }
            }
        }
    }

    fn show_secrets_table(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let query = self.search_query.trim().to_ascii_lowercase();
        let filtered: Vec<SecretEntry> = self
            .active_entries
            .iter()
            .filter(|e| {
                self.selected_project
                    .as_deref()
                    .is_none_or(|p| e.project == p)
            })
            .filter(|e| {
                self.selected_env
                    .as_ref()
                    .is_none_or(|env| &e.environment == env)
            })
            .filter(|e| {
                query.is_empty()
                    || e.key.to_ascii_lowercase().contains(&query)
                    || e.project.to_ascii_lowercase().contains(&query)
                    || e.tags.iter().any(|t| t.to_ascii_lowercase().contains(&query))
            })
            .cloned()
            .collect();

        if filtered.is_empty() {
            ui.add_space(40.0);
            ui.vertical_centered(|ui| {
                ui.label(RichText::new("No environment variables yet.").size(15.0));
                ui.label(
                    RichText::new("Click '+ Add Secret' or 'Smart Paste' to import a .env or JSON file.")
                        .color(TEXT_MUTED),
                );
            });
            return;
        }

        let mut soft_delete_secret: Option<(String, String)> = None;

        egui::ScrollArea::both().show(ui, |ui| {
            egui::Grid::new("vercel_env_table")
                .num_columns(6)
                .striped(true)
                .spacing([8.0, 8.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("KEY").size(11.0).color(TEXT_MUTED).strong());
                    ui.label(RichText::new("VALUE").size(11.0).color(TEXT_MUTED).strong());
                    ui.label(RichText::new("ENV").size(11.0).color(TEXT_MUTED).strong());
                    ui.label(RichText::new("PROJECT / TAGS").size(11.0).color(TEXT_MUTED).strong());
                    ui.label(RichText::new("VER").size(11.0).color(TEXT_MUTED).strong());
                    ui.label(RichText::new("ACTIONS").size(11.0).color(TEXT_MUTED).strong());
                    ui.end_row();

                    for entry in &filtered {
                        ui.label(RichText::new(&entry.key).monospace().size(12.0).strong());

                        // Value cell with reveal & copy (compact so Actions never clip)
                        let revealed = self.revealed_ids.contains(&entry.id);
                        ui.horizontal(|ui| {
                            if revealed {
                                let preview = if entry.value.len() > 20 {
                                    format!("{}…", &entry.value[..20])
                                } else {
                                    entry.value.clone()
                                };
                                ui.label(RichText::new(preview).monospace().size(11.5))
                                    .on_hover_text(&entry.value);
                            } else {
                                ui.label(RichText::new("••••••••").monospace().size(12.0));
                            }
                            if ui
                                .small_button(if revealed { "Hide" } else { "Show" })
                                .clicked()
                            {
                                if revealed {
                                    self.revealed_ids.remove(&entry.id);
                                } else {
                                    self.revealed_ids.insert(entry.id.clone());
                                }
                            }
                            if ui.small_button("Copy").clicked() {
                                self.copy_secret_with_timer(
                                    ctx,
                                    entry.value.clone(),
                                    format!("Copied value of {} (clears in 30s)", entry.key),
                                );
                            }
                            if ui
                                .small_button("K=V")
                                .on_hover_text("Copy KEY=VALUE to clipboard")
                                .clicked()
                            {
                                self.copy_secret_with_timer(
                                    ctx,
                                    format!("{}={}", entry.key, entry.value),
                                    format!("Copied {}=<value> (clears in 30s)", entry.key),
                                );
                            }
                        });

                        let (bg, fg) = env_badge_colors(&entry.environment);
                        pill_badge(ui, entry.environment.as_str(), bg, fg);

                        let palette = ThemePalette::for_mode(self.theme_mode);
                        ui.horizontal(|ui| {
                            pill_badge(
                                ui,
                                &entry.project,
                                palette.badge_neutral_bg,
                                palette.text_muted,
                            );
                            for tag in &entry.tags {
                                pill_badge(
                                    ui,
                                    tag,
                                    Color32::from_rgba_unmultiplied(59, 130, 246, 25),
                                    ACCENT_BLUE,
                                );
                            }
                        });

                        ui.label(
                            RichText::new(format!(
                                "v{} · {}",
                                entry.version,
                                entry.updated_at.format("%m-%d")
                            ))
                            .size(11.0)
                            .color(TEXT_MUTED),
                        );

                        ui.horizontal(|ui| {
                            if ui.small_button("Edit").clicked() {
                                self.editor_modal.open_edit(entry);
                            }
                            if ui.small_button("History").clicked() {
                                if let Some(store) = &self.store {
                                    self.history_modal.open_for(store, entry);
                                }
                            }
                            if ui
                                .small_button(RichText::new("Trash").color(ACCENT_RED))
                                .clicked()
                            {
                                soft_delete_secret = Some((entry.id.clone(), entry.key.clone()));
                            }
                        });
                        ui.end_row();
                    }
                });
        });

        if let Some((id, key)) = soft_delete_secret {
            self.pending_confirm = Some(PendingConfirmAction::TrashSecret { id, key });
        }
    }

    fn show_accounts_table(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let query = self.search_query.trim().to_ascii_lowercase();
        let filtered: Vec<AccountEntry> = self
            .active_accounts
            .iter()
            .filter(|a| {
                query.is_empty()
                    || a.service.to_ascii_lowercase().contains(&query)
                    || a.username.to_ascii_lowercase().contains(&query)
                    || a.url.to_ascii_lowercase().contains(&query)
                    || a.tags.iter().any(|t| t.to_ascii_lowercase().contains(&query))
            })
            .cloned()
            .collect();

        if filtered.is_empty() {
            ui.add_space(40.0);
            ui.vertical_centered(|ui| {
                ui.label(RichText::new("No account logins saved yet.").size(15.0));
                ui.label(
                    RichText::new(
                        "Click '+ Add Account' to save website/app logins with the built-in Password Generator.",
                    )
                    .color(TEXT_MUTED),
                );
            });
            return;
        }

        let mut soft_delete_secret: Option<(String, String)> = None;

        let now_secs = Utc::now().timestamp().max(0) as u64;

        egui::ScrollArea::both().show(ui, |ui| {
            egui::Grid::new("accounts_table")
                .num_columns(6)
                .striped(true)
                .spacing([14.0, 10.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("SERVICE").size(11.0).color(TEXT_MUTED).strong());
                    ui.label(RichText::new("USERNAME / EMAIL").size(11.0).color(TEXT_MUTED).strong());
                    ui.label(RichText::new("PASSWORD").size(11.0).color(TEXT_MUTED).strong());
                    ui.label(RichText::new("2FA / TOTP").size(11.0).color(TEXT_MUTED).strong());
                    ui.label(RichText::new("URL / TAGS").size(11.0).color(TEXT_MUTED).strong());
                    ui.label(RichText::new("ACTIONS").size(11.0).color(TEXT_MUTED).strong());
                    ui.end_row();

                    for acct in &filtered {
                        ui.label(RichText::new(&acct.service).strong());

                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&acct.username).monospace());
                            if ui.small_button("Copy").clicked() {
                                self.copy_secret_with_timer(
                                    ctx,
                                    acct.username.clone(),
                                    format!("Copied username for {} (clears in 30s)", acct.service),
                                );
                            }
                        });

                        let revealed = self.revealed_ids.contains(&acct.id);
                        ui.horizontal(|ui| {
                            let shown = if revealed {
                                acct.password.as_str()
                            } else {
                                "••••••••••••••••"
                            };
                            ui.label(RichText::new(shown).monospace().size(12.0));
                            if ui
                                .small_button(if revealed { "Hide" } else { "Show" })
                                .clicked()
                            {
                                if revealed {
                                    self.revealed_ids.remove(&acct.id);
                                } else {
                                    self.revealed_ids.insert(acct.id.clone());
                                }
                            }
                            if ui.small_button("Copy").clicked() {
                                self.copy_secret_with_timer(
                                    ctx,
                                    acct.password.clone(),
                                    format!("Copied password for {} (clears in 30s)", acct.service),
                                );
                            }
                        });

                        // Live 2FA / TOTP column
                        ui.horizontal(|ui| {
                            if acct.totp_secret.trim().is_empty() {
                                ui.label(RichText::new("—").color(TEXT_MUTED));
                            } else if let Ok((code, rem)) = generate_totp(&acct.totp_secret, now_secs)
                            {
                                let code_color = if rem <= 5 { ACCENT_AMBER } else { ACCENT_GREEN };
                                ui.label(
                                    RichText::new(format!("{} {} ({rem}s)", &code[..3], &code[3..]))
                                        .monospace()
                                        .strong()
                                        .color(code_color),
                                );
                                if ui.small_button("Copy").clicked() {
                                    self.copy_secret_with_timer(
                                        ctx,
                                        code,
                                        format!("Copied 2FA code for {} (clears in 30s)", acct.service),
                                    );
                                }
                            } else {
                                ui.label(RichText::new("Invalid").color(ACCENT_RED).size(11.0));
                            }
                        });

                        ui.horizontal(|ui| {
                            if !acct.url.is_empty() {
                                ui.label(RichText::new(&acct.url).size(11.5).color(TEXT_MUTED));
                            }
                            for tag in &acct.tags {
                                pill_badge(
                                    ui,
                                    tag,
                                    Color32::from_rgba_unmultiplied(59, 130, 246, 25),
                                    ACCENT_BLUE,
                                );
                            }
                        });

                        ui.horizontal(|ui| {
                            if ui.small_button("Edit").clicked() {
                                self.account_modal.open_edit(acct);
                            }
                            if ui
                                .small_button(RichText::new("Trash").color(ACCENT_RED))
                                .clicked()
                            {
                                soft_delete_secret = Some((acct.id.clone(), acct.service.clone()));
                            }
                        });
                        ui.end_row();
                    }
                });
        });

        if let Some((id, service)) = soft_delete_secret {
            self.pending_confirm = Some(PendingConfirmAction::TrashAccount { id, service });
        }
    }

    fn show_authenticator_view(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let query = self.search_query.trim().to_ascii_lowercase();
        let totp_accounts: Vec<AccountEntry> = self
            .active_accounts
            .iter()
            .filter(|a| !a.totp_secret.trim().is_empty())
            .filter(|a| {
                query.is_empty()
                    || a.service.to_ascii_lowercase().contains(&query)
                    || a.username.to_ascii_lowercase().contains(&query)
            })
            .cloned()
            .collect();

        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Live 2FA Authenticator (RFC 6238 · 30s TOTP)")
                    .strong()
                    .size(14.0),
            );
            if ui
                .button(RichText::new("+ Paste QR Screenshot").color(ACCENT_BLUE).strong())
                .clicked()
            {
                self.qr_import_modal.open_fresh();
            }
        });
        ui.add_space(6.0);

        if totp_accounts.is_empty() {
            ui.add_space(36.0);
            ui.vertical_centered(|ui| {
                ui.label(RichText::new("No 2FA authenticator codes yet.").size(15.0));
                ui.label(
                    RichText::new(
                        "Snip any website 2FA QR code or Google Authenticator export QR (Win+Shift+S), then click '+ Paste QR Screenshot'.",
                    )
                    .color(TEXT_MUTED),
                );
            });
            return;
        }

        let now_secs = Utc::now().timestamp().max(0) as u64;
        let mut remove_totp_acct: Option<AccountEntry> = None;

        egui::ScrollArea::vertical().show(ui, |ui| {
            for acct in &totp_accounts {
                egui::Frame::group(ui.style())
                    .inner_margin(egui::Margin::same(12))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(RichText::new(&acct.service).size(15.0).strong());
                                if !acct.username.is_empty() {
                                    ui.label(
                                        RichText::new(&acct.username)
                                            .monospace()
                                            .size(11.5)
                                            .color(TEXT_MUTED),
                                    );
                                }
                            });

                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui
                                        .small_button(RichText::new("Remove").color(ACCENT_RED))
                                        .on_hover_text("Remove this 2FA code from Authenticator")
                                        .clicked()
                                    {
                                        remove_totp_acct = Some(acct.clone());
                                    }

                                    if let Ok((code, rem)) =
                                        generate_totp(&acct.totp_secret, now_secs)
                                    {
                                        if ui
                                            .button(RichText::new("Copy").color(ACCENT_GREEN).strong())
                                            .clicked()
                                        {
                                            self.copy_secret_with_timer(
                                                ctx,
                                                code.clone(),
                                                format!(
                                                    "Copied 2FA code for {} (clears in 30s)",
                                                    acct.service
                                                ),
                                            );
                                        }
                                        let code_color =
                                            if rem <= 5 { ACCENT_AMBER } else { ACCENT_BLUE };
                                        ui.add_space(6.0);
                                        ui.label(
                                            RichText::new(format!("{rem}s"))
                                                .monospace()
                                                .size(12.0)
                                                .color(if rem <= 5 {
                                                    ACCENT_AMBER
                                                } else {
                                                    TEXT_MUTED
                                                }),
                                        );
                                        ui.add(
                                            egui::ProgressBar::new(rem as f32 / 30.0)
                                                .desired_width(64.0),
                                        );
                                        ui.add_space(8.0);
                                        ui.label(
                                            RichText::new(format!("{} {}", &code[..3], &code[3..]))
                                                .monospace()
                                                .size(22.0)
                                                .strong()
                                                .color(code_color),
                                        );
                                    } else {
                                        ui.label(
                                            RichText::new("Invalid TOTP secret").color(ACCENT_RED),
                                        );
                                    }
                                },
                            );
                        });
                    });
                ui.add_space(6.0);
            }
        });

        if let Some(acct) = remove_totp_acct {
            self.pending_confirm = Some(PendingConfirmAction::RemoveTotp(acct));
        }
    }

    fn show_trash_table(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Soft-Deleted Trash — restore mistakes or purge permanently")
                    .color(TEXT_MUTED),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let trash_total = self.trash_entries.len() + self.trash_accounts.len();
                if ui
                    .add_enabled(
                        trash_total > 0,
                        egui::Button::new(RichText::new("Empty Trash").color(ACCENT_RED)),
                    )
                    .clicked()
                {
                    self.pending_confirm =
                        Some(PendingConfirmAction::EmptyTrash { count: trash_total });
                }
            });
        });
        ui.add_space(6.0);

        if self.trash_entries.is_empty() && self.trash_accounts.is_empty() {
            ui.label(RichText::new("Trash is empty.").color(TEXT_MUTED));
            return;
        }

        let mut restore_id: Option<String> = None;
        let mut purge_secret: Option<(String, String)> = None;
        let mut restore_acct_id: Option<String> = None;
        let mut purge_acct: Option<(String, String)> = None;

        egui::Grid::new("trash_table")
            .num_columns(4)
            .striped(true)
            .spacing([14.0, 8.0])
            .show(ui, |ui| {
                for entry in &self.trash_entries {
                    ui.label(RichText::new(&entry.key).monospace().strong());
                    ui.label(&entry.project);
                    let (bg, fg) = env_badge_colors(&entry.environment);
                    pill_badge(ui, entry.environment.as_str(), bg, fg);
                    ui.horizontal(|ui| {
                        if ui
                            .small_button(RichText::new("Restore").color(ACCENT_GREEN))
                            .clicked()
                        {
                            restore_id = Some(entry.id.clone());
                        }
                        if ui
                            .small_button(RichText::new("Purge").color(ACCENT_RED))
                            .clicked()
                        {
                            purge_secret = Some((entry.id.clone(), entry.key.clone()));
                        }
                    });
                    ui.end_row();
                }
                for acct in &self.trash_accounts {
                    ui.label(RichText::new(&acct.service).strong());
                    ui.label(&acct.username);
                    pill_badge(
                        ui,
                        "Account",
                        Color32::from_rgba_unmultiplied(59, 130, 246, 25),
                        ACCENT_BLUE,
                    );
                    ui.horizontal(|ui| {
                        if ui
                            .small_button(RichText::new("Restore").color(ACCENT_GREEN))
                            .clicked()
                        {
                            restore_acct_id = Some(acct.id.clone());
                        }
                        if ui
                            .small_button(RichText::new("Purge").color(ACCENT_RED))
                            .clicked()
                        {
                            purge_acct = Some((acct.id.clone(), acct.service.clone()));
                        }
                    });
                    ui.end_row();
                }
            });

        if let Some(id) = restore_id {
            if let Some(store) = &self.store {
                let _ = store.restore_from_trash(&id);
                self.status_toast = Some("Restored secret from Trash".into());
                self.refresh_cache();
            }
        }
        if let Some((id, key)) = purge_secret {
            self.pending_confirm = Some(PendingConfirmAction::PurgeSecret { id, key });
        }
        if let Some(id) = restore_acct_id {
            if let Some(store) = &self.store {
                let _ = store.restore_account_from_trash(&id);
                self.status_toast = Some("Restored account from Trash".into());
                self.refresh_cache();
            }
        }
        if let Some((id, service)) = purge_acct {
            self.pending_confirm = Some(PendingConfirmAction::PurgeAccount { id, service });
        }
    }
}

impl eframe::App for RichVaultApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Center the window at the sleek default floating size on first frame.
        if !self.initial_centered {
            self.initial_centered = true;
            center_main_window();
        }

        // Process Windows System Tray / Global Hotkey commands.
        while let Ok(cmd) = self.tray_rx.try_recv() {
            match cmd {
                TrayCommand::Toggle => {
                    // Win32 tray_wnd_proc already toggled SW_HIDE / SW_RESTORE; request repaint.
                    ctx.request_repaint();
                }
                TrayCommand::Show => {
                    restore_from_tray();
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                TrayCommand::Lock => {
                    self.lock_vault(ctx, LockReason::Manual);
                }
                TrayCommand::Quit => {
                    self.clear_clipboard_now(ctx);
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }

        // Anti-Debug: if a debugger attaches while unlocked, immediately lock & wipe RAM/clipboard!
        if self.store.is_some() && is_debugger_attached() {
            self.lock_vault(ctx, LockReason::Manual);
            self.auth_error = Some(
                "Security alert: debugger detected — vault locked & memory/clipboard wiped.".into(),
            );
        }

        // Apply Windows screen-capture protection once the native HWND is active.
        if !self.screen_shield_applied
            && self.screen_shield_enabled
            && set_screen_capture_protection(true)
        {
            self.screen_shield_applied = true;
        }

        // Auto-wipe clipboard when the 30s countdown expires.
        if let Some(deadline) = self.clipboard_clear_at {
            if Instant::now() >= deadline {
                self.clear_clipboard_now(ctx);
                self.status_toast = Some("Clipboard auto-cleared for security".into());
            }
        }

        // Track user activity to reset idle timer when interacting.
        if ctx.input(|i| i.pointer.any_click() || !i.events.is_empty()) {
            self.guard.touch_activity(Utc::now());
        }

        // Tick VaultGuard (Win+L session lock, idle timeout, 2h silent webcam check).
        for ev in self.guard.tick(Utc::now()) {
            if let GuardEvent::AutoLocked(reason) = ev {
                self.lock_vault(ctx, reason);
            }
        }

        // Poll any in-flight Windows Hello verification without blocking the UI thread.
        self.poll_pending_hello();

        // Tick LazyLlmEngine idle unload timer.
        self.ai_drawer.tick();

        if self.store.is_none() || !self.guard.is_unlocked() {
            self.show_lock_screen(ctx);
        } else {
            self.show_main_workspace(ctx);
        }

        // Repaint quickly while waiting for Windows Hello, otherwise once per second.
        let repaint_ms = if self.pending_hello.is_some() { 100 } else { 1000 };
        ctx.request_repaint_after(std::time::Duration::from_millis(repaint_ms));
    }
}

impl Drop for RichVaultApp {
    fn drop(&mut self) {
        self.zeroize_cached_secrets();
        clear_os_clipboard();
    }
}
