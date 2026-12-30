//! Local in-memory QR code decoder (from Windows `Win+Shift+S` clipboard screenshot or image file)
//! for standard `otpauth://` and Google Authenticator `otpauth-migration://` export QR codes.

use std::path::Path;

use egui::RichText;
use vault_crypto::{generate_totp, parse_otpauth_uri};
use vault_store::{NewAccount, VaultStore};

use crate::theme::{ACCENT_AMBER, ACCENT_BLUE, ACCENT_GREEN, ACCENT_RED, TEXT_MUTED};

pub fn decode_qr_from_clipboard() -> Result<String, String> {
    let mut cb = arboard::Clipboard::new().map_err(|e| format!("Clipboard unavailable: {e}"))?;
    let img_data = cb
        .get_image()
        .map_err(|_| "No screenshot/image found on clipboard. Use Win+Shift+S to snip a QR code first!".to_string())?;

    let w = img_data.width as u32;
    let h = img_data.height as u32;
    let rgba = img_data.bytes.into_owned();
    let rgba_img = image::RgbaImage::from_raw(w, h, rgba)
        .ok_or_else(|| "Failed to decode clipboard RGBA image".to_string())?;
    let gray = image::DynamicImage::ImageRgba8(rgba_img).into_luma8();
    decode_qr_gray(&gray)
}

pub fn decode_qr_from_file(path: &Path) -> Result<String, String> {
    let dyn_img = image::open(path).map_err(|e| format!("Could not open image: {e}"))?;
    let gray = dyn_img.into_luma8();
    decode_qr_gray(&gray)
}

fn decode_qr_gray(gray: &image::GrayImage) -> Result<String, String> {
    let mut prepared = rqrr::PreparedImage::prepare(gray.clone());
    let grids = prepared.detect_grids();
    for grid in grids {
        if let Ok((_meta, content)) = grid.decode() {
            if !content.trim().is_empty() {
                return Ok(content);
            }
        }
    }
    Err("No readable QR code found in image. Make sure the full QR square has clear contrast.".into())
}

#[derive(Debug, Clone)]
pub struct QrPreviewRow {
    pub selected: bool,
    pub service: String,
    pub username: String,
    pub secret_base32: String,
}

#[derive(Default)]
pub struct QrImportModal {
    pub open: bool,
    pub file_path_input: String,
    pub uri_input: String,
    pub rows: Vec<QrPreviewRow>,
    pub feedback: Option<(String, bool)>,
}

impl QrImportModal {
    pub fn open_fresh(&mut self) {
        self.open = true;
        self.feedback = None;
    }

    fn parse_uri_into_rows(&mut self, uri: &str) {
        match parse_otpauth_uri(uri) {
            Ok(accounts) => {
                let count = accounts.len();
                self.rows = accounts
                    .into_iter()
                    .map(|a| QrPreviewRow {
                        selected: true,
                        service: a.issuer,
                        username: a.account_name,
                        secret_base32: a.secret_base32,
                    })
                    .collect();
                self.feedback = Some((
                    format!("Decoded {count} 2FA authenticator account(s) locally!"),
                    false,
                ));
            }
            Err(err) => {
                self.feedback = Some((format!("Not a valid 2FA QR/URI: {err}"), true));
            }
        }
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
        let mut added = false;
        let mut keep_open = true;
        let now_secs = chrono::Utc::now().timestamp().max(0) as u64;

        egui::Window::new("Add 2FA Authenticator — Paste QR Screenshot or Google Auth Export")
            .open(&mut keep_open)
            .default_width(640.0)
            .resizable(true)
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(
                        "Snip any website 2FA QR code or Google Authenticator Export QR (Win+Shift+S), then click Paste QR Screenshot. Decoded 100% locally in RAM.",
                    )
                    .size(11.5)
                    .color(TEXT_MUTED),
                );
                ui.add_space(8.0);

                ui.horizontal(|ui| {
                    if ui
                        .button(
                            RichText::new("Paste QR Screenshot from Clipboard (Win+Shift+S)")
                                .color(ACCENT_BLUE)
                                .strong(),
                        )
                        .clicked()
                    {
                        match decode_qr_from_clipboard() {
                            Ok(decoded) => {
                                self.uri_input = decoded.clone();
                                self.parse_uri_into_rows(&decoded);
                            }
                            Err(err) => {
                                self.feedback = Some((err, true));
                            }
                        }
                    }
                });

                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.file_path_input)
                            .desired_width(430.0)
                            .hint_text(r"Or paste path to QR image (.png / .jpg)..."),
                    );
                    if ui.button("Load QR Image").clicked() {
                        let p = self.file_path_input.trim().trim_matches('"');
                        match decode_qr_from_file(Path::new(p)) {
                            Ok(decoded) => {
                                self.uri_input = decoded.clone();
                                self.parse_uri_into_rows(&decoded);
                            }
                            Err(err) => {
                                self.feedback = Some((err, true));
                            }
                        }
                    }
                });

                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.uri_input)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(430.0)
                            .hint_text("Or paste otpauth://, otpauth-migration://, or Base32 key..."),
                    );
                    if ui.button("Parse Key/URI").clicked() {
                        let u = self.uri_input.clone();
                        self.parse_uri_into_rows(&u);
                    }
                });

                if let Some((msg, is_err)) = &self.feedback {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(msg)
                            .size(11.5)
                            .color(if *is_err { ACCENT_RED } else { ACCENT_GREEN }),
                    );
                }

                if !self.rows.is_empty() {
                    ui.separator();
                    ui.label(
                        RichText::new(format!("Decoded 2FA Accounts ({})", self.rows.len()))
                            .strong(),
                    );
                    egui::ScrollArea::vertical()
                        .max_height(220.0)
                        .show(ui, |ui| {
                            egui::Grid::new("qr_preview_grid")
                                .num_columns(4)
                                .striped(true)
                                .spacing([10.0, 6.0])
                                .show(ui, |ui| {
                                    ui.label(RichText::new("Use").color(TEXT_MUTED).size(11.0));
                                    ui.label(RichText::new("Service").color(TEXT_MUTED).size(11.0));
                                    ui.label(RichText::new("Account").color(TEXT_MUTED).size(11.0));
                                    ui.label(RichText::new("Live Code").color(TEXT_MUTED).size(11.0));
                                    ui.end_row();

                                    for row in &mut self.rows {
                                        ui.checkbox(&mut row.selected, "");
                                        ui.add(
                                            egui::TextEdit::singleline(&mut row.service)
                                                .desired_width(150.0),
                                        );
                                        ui.add(
                                            egui::TextEdit::singleline(&mut row.username)
                                                .desired_width(180.0),
                                        );
                                        if let Ok((code, rem)) =
                                            generate_totp(&row.secret_base32, now_secs)
                                        {
                                            let col = if rem <= 5 { ACCENT_AMBER } else { ACCENT_GREEN };
                                            ui.label(
                                                RichText::new(format!(
                                                    "{} {} ({rem}s)",
                                                    &code[..3],
                                                    &code[3..]
                                                ))
                                                .monospace()
                                                .strong()
                                                .color(col),
                                            );
                                        } else {
                                            ui.label(RichText::new("Invalid").color(ACCENT_RED));
                                        }
                                        ui.end_row();
                                    }
                                });
                        });

                    ui.separator();
                    let sel = self.rows.iter().filter(|r| r.selected).count();
                    if ui
                        .add_enabled(
                            sel > 0,
                            egui::Button::new(
                                RichText::new(format!("Add {sel} Code(s) to 2FA Authenticator"))
                                    .color(ACCENT_GREEN)
                                    .strong(),
                            ),
                        )
                        .clicked()
                    {
                        let mut saved = 0usize;
                        for row in &self.rows {
                            if !row.selected || row.secret_base32.is_empty() {
                                continue;
                            }
                            let service = if row.service.trim().is_empty() {
                                "2FA Account".to_string()
                            } else {
                                row.service.trim().to_string()
                            };
                            if store
                                .create_account(NewAccount {
                                    service,
                                    username: row.username.trim().to_string(),
                                    password: String::new(),
                                    url: String::new(),
                                    totp_secret: row.secret_base32.clone(),
                                    notes: "Added via QR 2FA".into(),
                                    tags: vec!["2fa".into()],
                                })
                                .is_ok()
                            {
                                saved += 1;
                            }
                        }
                        *status_toast = Some(format!(
                            "Added {saved} live 2FA code(s) to your Authenticator!"
                        ));
                        self.rows.clear();
                        self.uri_input.clear();
                        self.file_path_input.clear();
                        self.feedback = None;
                        added = true;
                    }
                }
            });

        self.open = keep_open && !added;
        added
    }
}
