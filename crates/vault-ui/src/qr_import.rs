//! Local in-memory QR code decoder (from Windows `Win+Shift+S` clipboard screenshot,
//! Drag & Drop, native Windows file picker, or image file path) with interactive
//! click-and-drag cropping for webcam photos of phone screens.

use std::path::{Path, PathBuf};

use egui::{Color32, ColorImage, Pos2, Rect, RichText, Sense, Stroke, TextureHandle, TextureOptions, Vec2};
use vault_crypto::{generate_totp, parse_otpauth_uri};
use vault_store::{NewAccount, VaultStore};

use crate::theme::{ACCENT_AMBER, ACCENT_BLUE, ACCENT_GREEN, ACCENT_RED, TEXT_MUTED};

#[cfg(windows)]
fn read_win32_clipboard_png() -> Option<image::DynamicImage> {
    use std::ptr;
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, GetClipboardData, OpenClipboard, RegisterClipboardFormatW,
    };
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};

    let png_name: Vec<u16> = "PNG\0".encode_utf16().collect();
    unsafe {
        let png_fmt = RegisterClipboardFormatW(png_name.as_ptr());
        if png_fmt == 0 || OpenClipboard(ptr::null_mut()) == 0 {
            return None;
        }
        let mut result = None;
        let handle = GetClipboardData(png_fmt);
        if !handle.is_null() {
            let size = GlobalSize(handle);
            let ptr_data = GlobalLock(handle) as *const u8;
            if !ptr_data.is_null() && size > 8 {
                let bytes = std::slice::from_raw_parts(ptr_data, size);
                result = image::load_from_memory_with_format(bytes, image::ImageFormat::Png).ok();
            }
            if !ptr_data.is_null() {
                GlobalUnlock(handle);
            }
        }
        let _ = CloseClipboard();
        result
    }
}

fn load_image_from_clipboard() -> Result<image::DynamicImage, String> {
    // 1. On Windows 11, Snipping Tool (Win+Shift+S) places a native "PNG" format on the clipboard.
    #[cfg(windows)]
    if let Some(img) = read_win32_clipboard_png() {
        return Ok(img);
    }

    // 2. Fallback to arboard (CF_DIB / X11 / Wayland).
    let mut cb = arboard::Clipboard::new().map_err(|e| format!("Clipboard unavailable: {e}"))?;
    let img_data = cb.get_image().map_err(|_| {
        "No screenshot/image found on clipboard. Press Win+Shift+S to snip a QR code, or use Browse / Drag & Drop.".to_string()
    })?;

    let w = img_data.width as u32;
    let h = img_data.height as u32;
    let rgba = img_data.bytes.into_owned();
    let rgba_img = image::RgbaImage::from_raw(w, h, rgba)
        .ok_or_else(|| "Failed to decode clipboard RGBA image".to_string())?;
    Ok(image::DynamicImage::ImageRgba8(rgba_img))
}

fn load_image_from_file(path: &Path) -> Result<image::DynamicImage, String> {
    if path.as_os_str().is_empty() {
        return Err("Please select a QR image file first (Browse or Drag & Drop).".into());
    }
    image::open(path).map_err(|e| format!("Could not open image '{}': {e}", path.display()))
}

/// Tries multiple preprocessing passes (original, high-contrast, horizontally un-mirrored,
/// inverted, binarized, and resized) so webcam photos of phone screens decode reliably.
fn decode_qr_gray_robust(gray: &image::GrayImage) -> Result<String, String> {
    if let Some(s) = try_rqrr(gray) {
        return Ok(s);
    }

    let stretched = contrast_stretch(gray);
    if let Some(s) = try_rqrr(&stretched) {
        return Ok(s);
    }

    // Pass 3: horizontally flipped (Windows front-facing Camera app mirrors webcam photos)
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
    let inv_flipped = image::imageops::flip_horizontal(&inverted);
    if let Some(s) = try_rqrr(&inv_flipped) {
        return Ok(s);
    }

    // Pass 5: resize large webcam photos down or tiny crops up
    let (w, h) = gray.dimensions();
    let max_dim = w.max(h);
    if max_dim > 1200 {
        let scale = 900.0 / (max_dim as f32);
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
    } else if (32..320).contains(&max_dim) {
        let upscaled = image::imageops::resize(
            &stretched,
            w * 2,
            h * 2,
            image::imageops::FilterType::Triangle,
        );
        if let Some(s) = try_rqrr(&upscaled) {
            return Ok(s);
        }
        let upscaled_flipped = image::imageops::flip_horizontal(&upscaled);
        if let Some(s) = try_rqrr(&upscaled_flipped) {
            return Ok(s);
        }
    }

    Err("No readable QR code found yet — drag a crop box tightly around the QR square below and click 'Decode Cropped Area'.".into())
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

    // Interactive image preview & drag-to-crop state
    loaded_image: Option<image::DynamicImage>,
    preview_texture: Option<TextureHandle>,
    flip_preview: bool,
    /// Normalized crop rect in [0.0, 1.0] image coordinates: (x0, y0, x1, y1).
    crop_norm: Option<[f32; 4]>,
    drag_start_norm: Option<[f32; 2]>,
}

impl QrImportModal {
    pub fn open_fresh(&mut self) {
        self.open = true;
        self.feedback = None;
    }

    fn set_loaded_image(&mut self, ctx: &egui::Context, img: image::DynamicImage) {
        self.crop_norm = None;
        self.drag_start_norm = None;
        let gray = img.to_luma8();
        self.loaded_image = Some(img);
        self.rebuild_texture(ctx);

        match decode_qr_gray_robust(&gray) {
            Ok(decoded) => {
                self.uri_input = decoded.clone();
                self.parse_uri_into_rows(&decoded);
            }
            Err(err) => {
                self.feedback = Some((err, true));
            }
        }
    }

    fn rebuild_texture(&mut self, ctx: &egui::Context) {
        let Some(img) = &self.loaded_image else {
            self.preview_texture = None;
            return;
        };
        let preview = img.thumbnail(580, 320);
        let rgba = if self.flip_preview {
            image::imageops::flip_horizontal(&preview.to_rgba8())
        } else {
            preview.to_rgba8()
        };
        let size = [rgba.width() as usize, rgba.height() as usize];
        let color_img = ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
        self.preview_texture = Some(ctx.load_texture(
            "qr_crop_preview",
            color_img,
            TextureOptions::LINEAR,
        ));
    }

    fn decode_cropped_region(&mut self) {
        let Some(img) = &self.loaded_image else {
            return;
        };
        let base_gray = if self.flip_preview {
            image::imageops::flip_horizontal(&img.to_luma8())
        } else {
            img.to_luma8()
        };
        let (w, h) = base_gray.dimensions();
        let target = if let Some([x0, y0, x1, y1]) = self.crop_norm {
            let lx = (x0.min(x1).clamp(0.0, 1.0) * w as f32).floor() as u32;
            let ty = (y0.min(y1).clamp(0.0, 1.0) * h as f32).floor() as u32;
            let rx = (x0.max(x1).clamp(0.0, 1.0) * w as f32).ceil() as u32;
            let by = (y0.max(y1).clamp(0.0, 1.0) * h as f32).ceil() as u32;
            let cw = rx.saturating_sub(lx).max(16).min(w.saturating_sub(lx));
            let ch = by.saturating_sub(ty).max(16).min(h.saturating_sub(ty));
            image::imageops::crop_imm(&base_gray, lx, ty, cw, ch).to_image()
        } else {
            base_gray
        };

        match decode_qr_gray_robust(&target) {
            Ok(decoded) => {
                self.uri_input = decoded.clone();
                self.parse_uri_into_rows(&decoded);
            }
            Err(err) => {
                self.feedback = Some((err, true));
            }
        }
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

    fn load_from_path(&mut self, ctx: &egui::Context, path: &Path) {
        self.file_path_input = path.display().to_string();
        match load_image_from_file(path) {
            Ok(img) => self.set_loaded_image(ctx, img),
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

        // Support native Drag & Drop of any QR image file straight onto the RichVault window.
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if let Some(first_path) = dropped.into_iter().find_map(|f| f.path) {
            self.load_from_path(ctx, &first_path);
        }

        let mut added = false;
        let mut keep_open = true;
        let now_secs = chrono::Utc::now().timestamp().max(0) as u64;

        egui::Window::new("Add 2FA Authenticator — Paste, Browse, Crop, or Drag & Drop QR")
            .open(&mut keep_open)
            .default_width(680.0)
            .resizable(true)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().max_height(600.0).show(ui, |ui| {
                    ui.label(
                        RichText::new(
                            "Snip a QR code (Win+Shift+S), Browse a photo, or Drag & Drop an image. If it's a webcam photo, drag a box around the QR code below to crop & decode locally in RAM.",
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
                            match load_image_from_clipboard() {
                                Ok(img) => self.set_loaded_image(ctx, img),
                                Err(err) => self.feedback = Some((err, true)),
                            }
                        }

                        #[cfg(windows)]
                        if ui
                            .button(RichText::new("Browse QR Image...").color(ACCENT_GREEN).strong())
                            .clicked()
                        {
                            if let Some(chosen) = browse_qr_image_file() {
                                self.load_from_path(ctx, &chosen);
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
                            self.load_from_path(ctx, &p);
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

                    // Interactive Crop Canvas whenever an image is loaded
                    if let Some(tex) = self.preview_texture.clone() {
                        ui.separator();
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Drag a rectangle around the QR code to crop:")
                                    .strong()
                                    .size(12.0),
                            );
                            if ui
                                .checkbox(&mut self.flip_preview, "Flip Horizontal (Un-mirror)")
                                .changed()
                            {
                                self.rebuild_texture(ctx);
                            }
                            if ui
                                .button(RichText::new("Decode Cropped Area").color(ACCENT_GREEN).strong())
                                .clicked()
                            {
                                self.decode_cropped_region();
                            }
                            if self.crop_norm.is_some() && ui.small_button("Reset Crop").clicked() {
                                self.crop_norm = None;
                            }
                        });

                        ui.add_space(4.0);
                        let tex_size = tex.size_vec2();
                        let max_w = ui.available_width().min(580.0);
                        let scale = (max_w / tex_size.x).min(300.0 / tex_size.y).min(1.0);
                        let draw_size = Vec2::new(tex_size.x * scale, tex_size.y * scale);

                        let (rect, response) =
                            ui.allocate_exact_size(draw_size, Sense::click_and_drag());
                        ui.painter().image(
                            tex.id(),
                            rect,
                            Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                            Color32::WHITE,
                        );

                        if response.drag_started() {
                            if let Some(pos) = response.interact_pointer_pos() {
                                let nx = ((pos.x - rect.left()) / rect.width()).clamp(0.0, 1.0);
                                let ny = ((pos.y - rect.top()) / rect.height()).clamp(0.0, 1.0);
                                self.drag_start_norm = Some([nx, ny]);
                                self.crop_norm = Some([nx, ny, nx, ny]);
                            }
                        }
                        if response.dragged() {
                            if let (Some([sx, sy]), Some(pos)) =
                                (self.drag_start_norm, response.interact_pointer_pos())
                            {
                                let nx = ((pos.x - rect.left()) / rect.width()).clamp(0.0, 1.0);
                                let ny = ((pos.y - rect.top()) / rect.height()).clamp(0.0, 1.0);
                                self.crop_norm = Some([sx, sy, nx, ny]);
                            }
                        }
                        if response.drag_stopped() {
                            self.drag_start_norm = None;
                            self.decode_cropped_region();
                        }

                        if let Some([x0, y0, x1, y1]) = self.crop_norm {
                            let min_p = Pos2::new(
                                rect.left() + x0.min(x1) * rect.width(),
                                rect.top() + y0.min(y1) * rect.height(),
                            );
                            let max_p = Pos2::new(
                                rect.left() + x0.max(x1) * rect.width(),
                                rect.top() + y0.max(y1) * rect.height(),
                            );
                            let crop_rect = Rect::from_min_max(min_p, max_p);
                            ui.painter().rect_filled(
                                crop_rect,
                                0.0,
                                Color32::from_rgba_unmultiplied(59, 130, 246, 40),
                            );
                            ui.painter().rect_stroke(
                                crop_rect,
                                0.0,
                                Stroke::new(2.0_f32, ACCENT_BLUE),
                                egui::StrokeKind::Inside,
                            );
                        }
                    }

                    if !self.rows.is_empty() {
                        ui.separator();
                        ui.label(
                            RichText::new(format!("Decoded 2FA Accounts ({})", self.rows.len()))
                                .strong(),
                        );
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

                        ui.separator();
                        let sel = self.rows.iter().filter(|r| r.selected).count();
                        if ui
                            .add_enabled(
                                sel > 0,
                                egui::Button::new(
                                    RichText::new(format!(
                                        "Add {sel} Code(s) to 2FA Authenticator"
                                    ))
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
                            self.loaded_image = None;
                            self.preview_texture = None;
                            self.crop_norm = None;
                            self.feedback = None;
                            added = true;
                        }
                    }
                });
            });

        if !keep_open {
            self.loaded_image = None;
            self.preview_texture = None;
            self.crop_norm = None;
        }
        self.open = keep_open && !added;
        added
    }
}
