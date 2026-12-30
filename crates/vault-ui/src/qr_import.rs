//! Local in-memory QR code decoder (from Windows `Win+Shift+S` clipboard screenshot,
//! Drag & Drop, native Windows file picker, or image file path) for standard `otpauth://`
//! and Google Authenticator `otpauth-migration://` export QR codes.

use std::path::{Path, PathBuf};

use egui::RichText;
use vault_crypto::{generate_totp, parse_otpauth_uri};
use vault_store::{NewAccount, VaultStore};

use crate::theme::{ACCENT_AMBER, ACCENT_BLUE, ACCENT_GREEN, ACCENT_RED, TEXT_MUTED};

pub fn decode_qr_from_clipboard() -> Result<String, String> {
    let mut cb = arboard::Clipboard::new().map_err(|e| format!("Clipboard unavailable: {e}"))?;
    let img_data = cb.get_image().map_err(|_| {
        "No screenshot/image found on clipboard. Press Win+Shift+S to snip a QR code, or use Browse / Drag & Drop.".to_string()
    })?;

    let w = img_data.width as u32;
    let h = img_data.height as u32;
    let rgba = img_data.bytes.into_owned();
    let rgba_img = image::RgbaImage::from_raw(w, h, rgba)
        .ok_or_else(|| "Failed to decode clipboard RGBA image".to_string())?;
    let gray = image::DynamicImage::ImageRgba8(rgba_img).into_luma8();
    decode_qr_gray_robust(&gray)
}

pub fn decode_qr_from_file(path: &Path) -> Result<String, String> {
    if path.as_os_str().is_empty() {
        return Err("Please select a QR image file first (Browse or Drag & Drop).".into());
    }
    let dyn_img = image::open(path)
        .map_err(|e| format!("Could not open image '{}': {e}", path.display()))?;
    let gray = dyn_img.into_luma8();
    decode_qr_gray_robust(&gray)
}

/// Tries multiple preprocessing passes (original, high-contrast, inverted, downscaled/upscaled)
/// so webcam photos of phone screens and dark-mode QR codes decode reliably.
fn decode_qr_gray_robust(gray: &image::GrayImage) -> Result<String, String> {
    if let Some(s) = try_rqrr(gray) {
        return Ok(s);
    }

    // Pass 2: contrast-normalized grayscale (helps webcam photos of bright phone screens)
    let stretched = contrast_stretch(gray);
    if let Some(s) = try_rqrr(&stretched) {
        return Ok(s);
    }

    // Pass 3: horizontally flipped (Windows front-facing Camera app mirrors webcam photos!)
    let flipped = image::imageops::flip_horizontal(&stretched);
    if let Some(s) = try_rqrr(&flipped) {
        return Ok(s);
    }

    // Pass 4: inverted (handles white-on-black dark-mode QR codes)
    let mut inverted = stretched.clone();
    for p in inverted.pixels_mut() {
        p.0[0] = 255 - p.0[0];
    }
    if let Some(s) = try_rqrr(&inverted) {
        return Ok(s);
    }

    // Pass 5: if very large webcam photo (>1200px), downscale both normal & un-mirrored to reduce moire noise
    let (w, h) = gray.dimensions();
    if w > 1200 || h > 1200 {
        let scale = 900.0 / (w.max(h) as f32);
        let nw = ((w as f32) * scale).round() as u32;
        let nh = ((h as f32) * scale).round() as u32;
        let resized = image::imageops::resize(
            &stretched,
            nw.max(64),
            nh.max(64),
            image::imageops::FilterType::Triangle,
        );
        if let Some(s) = try_rqrr(&resized) {
            return Ok(s);
        }
        let resized_flipped = image::imageops::flip_horizontal(&resized);
        if let Some(s) = try_rqrr(&resized_flipped) {
            return Ok(s);
        }
    }

    Err("No readable QR code found in image. Try cropping closer to the QR square with good focus/lighting.".into())
}

fn try_rqrr(gray: &image::GrayImage) -> Option<String> {
    let mut prepared = rqrr::PreparedImage::prepare(gray.clone());
    for grid in prepared.detect_grids() {
        if let Ok((_meta, content)) = grid.decode() {
            if !content.trim().is_empty() {
                return Some(content);
            }
        }
    }
    None
}

fn contrast_stretch(gray: &image::GrayImage) -> image::GrayImage {
    let mut min_v = 255u8;
    let mut max_v = 0u8;
    for p in gray.pixels() {
        min_v = min_v.min(p.0[0]);
        max_v = max_v.max(p.0[0]);
    }
    let range = (max_v.saturating_sub(min_v)).max(1) as f32;
    let mut out = gray.clone();
    for p in out.pixels_mut() {
        let norm = ((p.0[0].saturating_sub(min_v)) as f32 / range * 255.0).round() as u8;
        p.0[0] = norm;
    }
    out
}

/// Cleans pasted Windows file paths (strips quotes, whitespace, and invisible bidi marks).
fn clean_pasted_path(raw: &str) -> PathBuf {
    let cleaned: String = raw
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .chars()
        .filter(|&c| !matches!(c, '\u{202a}'..='\u{202e}' | '\u{feff}'))
        .collect();
    PathBuf::from(cleaned.trim())
}

/// Opens a native Windows File Open dialog filtered to image files.
#[cfg(windows)]
fn browse_qr_image_file() -> Option<PathBuf> {
    use std::ptr;
    use windows_sys::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };

    let mut file_buf = [0u16; 1024];
    let filter: Vec<u16> = "Image Files (*.png;*.jpg;*.jpeg;*.bmp;*.webp)\0*.png;*.jpg;*.jpeg;*.bmp;*.webp\0All Files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title: Vec<u16> = "Select 2FA QR Code Image\0".encode_utf16().collect();

    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = ptr::null_mut();
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrTitle = title.as_ptr();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    if ok != 0 {
        let len = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
        let path_str = String::from_utf16_lossy(&file_buf[..len]);
        if !path_str.is_empty() {
            return Some(PathBuf::from(path_str));
        }
    }
    None
}

#[cfg(not(windows))]
fn browse_qr_image_file() -> Option<PathBuf> {
    None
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

    fn load_from_path(&mut self, path: &Path) {
        self.file_path_input = path.display().to_string();
        match decode_qr_from_file(path) {
            Ok(decoded) => {
                self.uri_input = decoded.clone();
                self.parse_uri_into_rows(&decoded);
            }
            Err(err) => {
                self.feedback = Some((err, true));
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

        // Support native Drag & Drop of any QR image file straight onto the RichVault window!
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if let Some(first_path) = dropped.into_iter().find_map(|f| f.path) {
            self.load_from_path(&first_path);
        }

        let mut added = false;
        let mut keep_open = true;
        let now_secs = chrono::Utc::now().timestamp().max(0) as u64;

        egui::Window::new("Add 2FA Authenticator — Paste, Browse, or Drag & Drop QR")
            .open(&mut keep_open)
            .default_width(660.0)
            .resizable(true)
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(
                        "Snip a QR code (Win+Shift+S), click Browse to pick a photo, or Drag & Drop a QR image file directly onto this window. Decoded 100% locally in RAM.",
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

                    #[cfg(windows)]
                    if ui
                        .button(RichText::new("Browse QR Image...").color(ACCENT_GREEN).strong())
                        .clicked()
                    {
                        if let Some(chosen) = browse_qr_image_file() {
                            self.load_from_path(&chosen);
                        }
                    }
                    #[cfg(not(windows))]
                    let _ = browse_qr_image_file;
                });

                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.file_path_input)
                            .desired_width(430.0)
                            .hint_text(r"Or drag & drop a .png/.jpg here, or paste file path..."),
                    );
                    if ui.button("Load QR Image").clicked() {
                        let p = clean_pasted_path(&self.file_path_input);
                        self.load_from_path(&p);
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
