use std::path::Path;
use std::time::Duration;

use egui::RichText;
use vault_crypto::KdfParams;
use vault_guard::{GuardPolicy, HelloAvailability, VaultGuard};
use vault_store::VaultStore;
use zeroize::Zeroize;

use crate::modals::SyncConfig;
use crate::theme::{ACCENT_AMBER, ACCENT_BLUE, ACCENT_GREEN, ACCENT_RED, TEXT_MUTED};
use crate::win_security::set_screen_capture_protection;
#[cfg(windows)]
use crate::win_tray::set_autostart_enabled;
use crate::win_tray::{update_global_hotkey, HotkeyMod};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityModalAction {
    OpenDualPasswordReset,
    OpenRecoveryKey,
}

#[derive(Default)]
pub struct SecuritySettingsModal {
    pub open: bool,
    // PIN reset / disable-PIN inputs
    pub old_pin: String,
    pub new_pin: String,
    pub new_pin_confirm: String,
    // Disable Windows Hello / Both verification inputs (requires master password(s))
    pub verify_mp1: String,
    pub verify_mp2: String,
    pub feedback: Option<(String, bool)>, // (message, is_error)
}

impl SecuritySettingsModal {
    pub fn open_fresh(&mut self) {
        self.clear_sensitive();
        self.feedback = None;
        self.open = true;
    }

    pub fn clear_sensitive(&mut self) {
        self.old_pin.zeroize();
        self.new_pin.zeroize();
        self.new_pin_confirm.zeroize();
        self.verify_mp1.zeroize();
        self.verify_mp2.zeroize();
    }

    #[allow(clippy::too_many_arguments)]
    pub fn show(
        &mut self,
        ctx: &egui::Context,
        store: &VaultStore,
        guard: &mut VaultGuard,
        hello_key_path: &Path,
        hello_availability: HelloAvailability,
        sync_cfg: &mut SyncConfig,
        sync_cfg_path: &Path,
        screen_shield_enabled: &mut bool,
        autostart_enabled: &mut bool,
        status_toast: &mut Option<String>,
    ) -> Option<SecurityModalAction> {
        if !self.open {
            return None;
        }

        let mut action: Option<SecurityModalAction> = None;
        let mut keep_open = true;
        let hello_enrolled = hello_key_path.exists();
        let pin_enabled = hello_enrolled && VaultStore::hello_key_requires_pin(hello_key_path);
        let is_dual = store.has_dual_passphrase();

        egui::Window::new("Security & Settings")
            .open(&mut keep_open)
            .default_width(560.0)
            .resizable(true)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().max_height(560.0).show(ui, |ui| {
                    if let Some((msg, is_err)) = &self.feedback {
                        ui.label(
                            RichText::new(msg)
                                .color(if *is_err { ACCENT_RED } else { ACCENT_GREEN })
                                .strong(),
                        );
                        ui.add_space(6.0);
                    }

                    // 1. Hotkey & Window Controls
                    ui.label(
                        RichText::new("1. Global Hotkey & Window")
                            .strong()
                            .color(ACCENT_BLUE),
                    );
                    ui.horizontal(|ui| {
                        ui.label("Tray Toggle Hotkey:");
                        egui::ComboBox::from_id_salt("hotkey_mod_combo")
                            .selected_text(sync_cfg.hotkey.modifiers.label())
                            .width(100.0)
                            .show_ui(ui, |ui| {
                                for m in HotkeyMod::all() {
                                    ui.selectable_value(&mut sync_cfg.hotkey.modifiers, m, m.label());
                                }
                            });
                        ui.label("+");
                        egui::ComboBox::from_id_salt("hotkey_key_combo")
                            .selected_text(sync_cfg.hotkey.key.to_string())
                            .width(55.0)
                            .show_ui(ui, |ui| {
                                for ch in 'A'..='Z' {
                                    ui.selectable_value(
                                        &mut sync_cfg.hotkey.key,
                                        ch,
                                        ch.to_string(),
                                    );
                                }
                            });
                        if ui
                            .button(RichText::new("Apply Hotkey").color(ACCENT_GREEN))
                            .clicked()
                        {
                            sync_cfg.save(sync_cfg_path);
                            update_global_hotkey(&sync_cfg.hotkey);
                            let lbl = sync_cfg.hotkey.display_label();
                            self.feedback = Some((format!("Global hotkey updated to {lbl}"), false));
                            *status_toast = Some(format!("Global hotkey set to {lbl}"));
                        }
                    });

                    ui.horizontal(|ui| {
                        let shield_lbl = if *screen_shield_enabled {
                            "Screen Shield: ON (hidden from screenshots)"
                        } else {
                            "Screen Shield: OFF (visible in screenshots)"
                        };
                        if ui.checkbox(screen_shield_enabled, shield_lbl).changed() {
                            set_screen_capture_protection(*screen_shield_enabled);
                            sync_cfg.screen_shield_enabled = *screen_shield_enabled;
                            sync_cfg.save(sync_cfg_path);
                        }
                    });

                    // Guard Timers: Face Check Interval, Idle Auto-Lock, Win+L
                    let mut policy_changed = false;
                    ui.horizontal(|ui| {
                        ui.label("Face Check Interval:");
                        let face_label = match sync_cfg.face_check_mins {
                            0 => "Off",
                            30 => "30 min",
                            60 => "1 hour",
                            120 => "2 hours",
                            240 => "4 hours",
                            _ => "Custom",
                        };
                        egui::ComboBox::from_id_salt("face_check_combo")
                            .selected_text(face_label)
                            .width(95.0)
                            .show_ui(ui, |ui| {
                                for (mins, lbl) in [
                                    (0, "Off"),
                                    (30, "30 min"),
                                    (60, "1 hour"),
                                    (120, "2 hours"),
                                    (240, "4 hours"),
                                ] {
                                    if ui
                                        .selectable_value(&mut sync_cfg.face_check_mins, mins, lbl)
                                        .changed()
                                    {
                                        policy_changed = true;
                                    }
                                }
                            });

                        ui.label("Idle Auto-Lock:");
                        let idle_label = match sync_cfg.idle_lock_mins {
                            0 => "Never",
                            5 => "5 min",
                            15 => "15 min",
                            30 => "30 min",
                            60 => "1 hour",
                            _ => "Custom",
                        };
                        egui::ComboBox::from_id_salt("idle_lock_combo")
                            .selected_text(idle_label)
                            .width(85.0)
                            .show_ui(ui, |ui| {
                                for (mins, lbl) in [
                                    (5, "5 min"),
                                    (15, "15 min"),
                                    (30, "30 min"),
                                    (60, "1 hour"),
                                    (0, "Never"),
                                ] {
                                    if ui
                                        .selectable_value(&mut sync_cfg.idle_lock_mins, mins, lbl)
                                        .changed()
                                    {
                                        policy_changed = true;
                                    }
                                }
                            });
                    });

                    if ui
                        .checkbox(
                            &mut sync_cfg.lock_on_win_l,
                            "Auto-lock immediately on Windows Lock (Win+L)",
                        )
                        .changed()
                    {
                        policy_changed = true;
                    }

                    if policy_changed {
                        sync_cfg.save(sync_cfg_path);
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
                        self.feedback = Some(("Auto-lock & face check settings saved".into(), false));
                    }

                    #[cfg(windows)]
                    ui.horizontal(|ui| {
                        let mut auto = *autostart_enabled;
                        if ui
                            .checkbox(&mut auto, "Start with Windows (launches locked)")
                            .changed()
                        {
                            match set_autostart_enabled(auto) {
                                Ok(()) => {
                                    *autostart_enabled = auto;
                                    self.feedback = Some((
                                        if auto {
                                            "Enabled Start with Windows".into()
                                        } else {
                                            "Disabled Start with Windows".into()
                                        },
                                        false,
                                    ));
                                }
                                Err(err) => {
                                    self.feedback = Some((format!("Startup error: {err}"), true));
                                }
                            }
                        }
                    });
                    #[cfg(not(windows))]
                    let _ = autostart_enabled;

                    ui.separator();

                    // 2. Windows Hello & PIN Controls (Separated)
                    ui.label(
                        RichText::new("2. Windows Hello & RichVault PIN")
                            .strong()
                            .color(ACCENT_BLUE),
                    );
                    let status_str = if !hello_enrolled {
                        "Status: Quick Unlock Disabled (2 Master Passwords only)"
                    } else if pin_enabled && sync_cfg.require_windows_hello_biometric {
                        "Status: Windows Hello (Face) + RichVault PIN Active"
                    } else if pin_enabled {
                        "Status: RichVault PIN Only Active (Windows Hello Face OFF)"
                    } else {
                        "Status: Windows Hello (Face) Active · No PIN"
                    };
                    ui.label(RichText::new(status_str).size(11.5).color(TEXT_MUTED));
                    ui.add_space(6.0);

                    if hello_availability != HelloAvailability::Available {
                        ui.label(
                            RichText::new("Windows Hello is not available on this device.")
                                .color(TEXT_MUTED),
                        );
                    } else {
                        // A) Set / Reset PIN or Disable PIN Only (requires Old PIN if PIN is set)
                        ui.group(|ui| {
                            ui.label(
                                RichText::new(if pin_enabled {
                                    "Reset PIN or Disable PIN Only (requires current PIN)"
                                } else {
                                    "Enable PIN-Bound Windows Hello"
                                })
                                .strong()
                                .size(12.0),
                            );
                            egui::Grid::new("sec_pin_grid")
                                .num_columns(2)
                                .spacing([10.0, 6.0])
                                .show(ui, |ui| {
                                    if pin_enabled {
                                        ui.label("Current PIN");
                                        ui.add(
                                            egui::TextEdit::singleline(&mut self.old_pin)
                                                .password(true)
                                                .desired_width(200.0),
                                        );
                                        ui.end_row();
                                    }
                                    ui.label("New PIN (4+ chars)");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.new_pin)
                                            .password(true)
                                            .desired_width(200.0),
                                    );
                                    ui.end_row();
                                    ui.label("Confirm New PIN");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.new_pin_confirm)
                                            .password(true)
                                            .desired_width(200.0),
                                    );
                                    ui.end_row();
                                });
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                let btn_text = if pin_enabled {
                                    "Reset PIN"
                                } else {
                                    "Enable Hello + PIN"
                                };
                                if ui
                                    .button(RichText::new(btn_text).color(ACCENT_GREEN))
                                    .clicked()
                                {
                                    let old_ok = if pin_enabled {
                                        VaultStore::verify_hello_pin(
                                            hello_key_path,
                                            self.old_pin.as_bytes(),
                                        )
                                        .is_ok()
                                    } else {
                                        true
                                    };
                                    if !old_ok {
                                        self.feedback =
                                            Some(("Current PIN is incorrect.".into(), true));
                                    } else if self.new_pin.len() < 4 {
                                        self.feedback = Some((
                                            "New PIN must be at least 4 characters.".into(),
                                            true,
                                        ));
                                    } else if self.new_pin != self.new_pin_confirm {
                                        self.feedback = Some((
                                            "New PIN confirmation does not match.".into(),
                                            true,
                                        ));
                                    } else {
                                        match store.enroll_hello_key_with_pin(
                                            hello_key_path,
                                            self.new_pin.as_bytes(),
                                            KdfParams::new_default(),
                                        ) {
                                            Ok(()) => {
                                                self.clear_sensitive();
                                                self.feedback = Some((
                                                    "PIN updated successfully!".into(),
                                                    false,
                                                ));
                                                *status_toast = Some("RichVault PIN updated".into());
                                            }
                                            Err(err) => {
                                                self.feedback = Some((err.to_string(), true));
                                            }
                                        }
                                    }
                                }

                                if pin_enabled
                                    && sync_cfg.require_windows_hello_biometric
                                    && ui
                                        .button(
                                            RichText::new("Disable Hello Only (Keep PIN)")
                                                .color(ACCENT_BLUE),
                                        )
                                        .clicked()
                                {
                                    if VaultStore::verify_hello_pin(
                                        hello_key_path,
                                        self.old_pin.as_bytes(),
                                    )
                                    .is_err()
                                    {
                                        self.feedback = Some((
                                            "Enter your Current PIN to switch to PIN-only unlock."
                                                .into(),
                                            true,
                                        ));
                                    } else {
                                        sync_cfg.require_windows_hello_biometric = false;
                                        sync_cfg.save(sync_cfg_path);
                                        self.clear_sensitive();
                                        self.feedback = Some((
                                            "Windows Hello Face disabled — RichVault PIN unlock remains active."
                                                .into(),
                                            false,
                                        ));
                                        *status_toast = Some("Switched to PIN-only unlock".into());
                                    }
                                }

                                if pin_enabled
                                    && !sync_cfg.require_windows_hello_biometric
                                    && ui
                                        .button(
                                            RichText::new("Re-Enable Windows Hello (Face + PIN)")
                                                .color(ACCENT_BLUE),
                                        )
                                        .clicked()
                                {
                                    sync_cfg.require_windows_hello_biometric = true;
                                    sync_cfg.save(sync_cfg_path);
                                    self.feedback = Some((
                                        "Windows Hello Face re-enabled alongside PIN.".into(),
                                        false,
                                    ));
                                }

                                if pin_enabled
                                    && sync_cfg.require_windows_hello_biometric
                                    && ui
                                        .button(
                                            RichText::new("Disable PIN Only (Keep Hello)")
                                                .color(ACCENT_AMBER),
                                        )
                                        .clicked()
                                {
                                    if VaultStore::verify_hello_pin(
                                        hello_key_path,
                                        self.old_pin.as_bytes(),
                                    )
                                    .is_err()
                                    {
                                        self.feedback = Some((
                                            "Enter your Current PIN to disable PIN protection."
                                                .into(),
                                            true,
                                        ));
                                    } else {
                                        match store.enroll_hello_key(hello_key_path) {
                                            Ok(()) => {
                                                self.clear_sensitive();
                                                self.feedback = Some((
                                                    "PIN disabled — Windows Hello (Face) remains active."
                                                        .into(),
                                                    false,
                                                ));
                                                *status_toast = Some("PIN disabled".into());
                                            }
                                            Err(err) => {
                                                self.feedback = Some((err.to_string(), true));
                                            }
                                        }
                                    }
                                }
                            });
                        });

                        // B) Disable Windows Hello / Disable Both (requires Master Password #1 & #2)
                        if hello_enrolled {
                            ui.add_space(6.0);
                            ui.group(|ui| {
                                ui.label(
                                    RichText::new(if is_dual {
                                        "Disable Windows Hello & PIN (requires BOTH Master Passwords)"
                                    } else {
                                        "Disable Windows Hello & PIN (requires Master Password)"
                                    })
                                    .strong()
                                    .size(12.0),
                                );
                                egui::Grid::new("sec_disable_hello_grid")
                                    .num_columns(2)
                                    .spacing([10.0, 6.0])
                                    .show(ui, |ui| {
                                        ui.label("Master Password #1");
                                        ui.add(
                                            egui::TextEdit::singleline(&mut self.verify_mp1)
                                                .password(true)
                                                .desired_width(200.0),
                                        );
                                        ui.end_row();
                                        if is_dual {
                                            ui.label("Master Password #2");
                                            ui.add(
                                                egui::TextEdit::singleline(&mut self.verify_mp2)
                                                    .password(true)
                                                    .desired_width(200.0),
                                            );
                                            ui.end_row();
                                        }
                                    });
                                ui.add_space(4.0);
                                if ui
                                    .button(
                                        RichText::new("Disable Windows Hello (Disable Both)")
                                            .color(ACCENT_RED),
                                    )
                                    .clicked()
                                {
                                    let p2 = if is_dual {
                                        Some(self.verify_mp2.as_bytes())
                                    } else {
                                        None
                                    };
                                    match store.verify_master_passphrases(
                                        self.verify_mp1.as_bytes(),
                                        p2,
                                    ) {
                                        Ok(()) => {
                                            let _ = std::fs::remove_file(hello_key_path);
                                            self.clear_sensitive();
                                            self.feedback = Some((
                                                "Windows Hello & PIN disabled — Master Passwords required."
                                                    .into(),
                                                false,
                                            ));
                                            *status_toast = Some("Windows Hello disabled".into());
                                        }
                                        Err(_) => {
                                            self.feedback = Some((
                                                "Master Password verification failed.".into(),
                                                true,
                                            ));
                                        }
                                    }
                                }
                            });
                        }
                    }

                    ui.separator();

                    // 3. Master Passwords & Emergency Recovery
                    ui.label(
                        RichText::new("3. Master Passwords & Emergency Recovery")
                            .strong()
                            .color(ACCENT_BLUE),
                    );
                    ui.horizontal(|ui| {
                        if ui
                            .button(
                                RichText::new("Reset / Change 2 Master Passwords")
                                    .color(ACCENT_GREEN),
                            )
                            .clicked()
                        {
                            action = Some(SecurityModalAction::OpenDualPasswordReset);
                        }
                        if ui
                            .button(RichText::new("Emergency Recovery Key").color(ACCENT_AMBER))
                            .clicked()
                        {
                            action = Some(SecurityModalAction::OpenRecoveryKey);
                        }
                    });
                });
            });

        if !keep_open {
            self.clear_sensitive();
        }
        self.open = keep_open;
        action
    }
}
