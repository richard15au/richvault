use egui::{Color32, CornerRadius, Stroke, Visuals};
use vault_store::Environment;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemeMode {
    Dark,
    #[default]
    Light,
}

impl ThemeMode {
    pub fn toggle(&mut self) {
        *self = match self {
            Self::Dark => Self::Light,
            Self::Light => Self::Dark,
        };
    }

    pub fn toggle_label(self) -> &'static str {
        match self {
            Self::Dark => "Light Mode",
            Self::Light => "Dark Mode",
        }
    }
}

pub const BG_CANVAS: Color32 = Color32::from_rgb(10, 10, 10);
pub const BG_SURFACE: Color32 = Color32::from_rgb(17, 17, 17);
pub const BG_ELEVATED: Color32 = Color32::from_rgb(26, 26, 26);
pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(42, 42, 42);
pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(237, 237, 237);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(142, 142, 147);
pub const ACCENT_BLUE: Color32 = Color32::from_rgb(59, 130, 246);
pub const ACCENT_GREEN: Color32 = Color32::from_rgb(34, 197, 94);
pub const ACCENT_AMBER: Color32 = Color32::from_rgb(245, 158, 11);
pub const ACCENT_RED: Color32 = Color32::from_rgb(239, 68, 68);

#[derive(Debug, Clone, Copy)]
pub struct ThemePalette {
    pub text_primary: Color32,
    pub text_muted: Color32,
    pub bubble_user_bg: Color32,
    pub bubble_assistant_bg: Color32,
    pub border_subtle: Color32,
    pub badge_neutral_bg: Color32,
}

impl ThemePalette {
    pub fn for_mode(mode: ThemeMode) -> Self {
        match mode {
            ThemeMode::Dark => Self {
                text_primary: TEXT_PRIMARY,
                text_muted: TEXT_MUTED,
                bubble_user_bg: Color32::from_rgb(28, 38, 56),
                bubble_assistant_bg: BG_ELEVATED,
                border_subtle: BORDER_SUBTLE,
                badge_neutral_bg: BG_ELEVATED,
            },
            ThemeMode::Light => Self {
                text_primary: Color32::from_rgb(17, 24, 39),
                text_muted: Color32::from_rgb(100, 116, 139),
                bubble_user_bg: Color32::from_rgb(219, 234, 254),
                bubble_assistant_bg: Color32::from_rgb(243, 244, 246),
                border_subtle: Color32::from_rgb(209, 213, 219),
                badge_neutral_bg: Color32::from_rgb(229, 231, 235),
            },
        }
    }
}

pub fn apply_theme(ctx: &egui::Context, mode: ThemeMode) {
    let visuals = match mode {
        ThemeMode::Dark => build_dark_visuals(),
        ThemeMode::Light => build_light_visuals(),
    };

    let egui_theme = match mode {
        ThemeMode::Dark => egui::Theme::Dark,
        ThemeMode::Light => egui::Theme::Light,
    };
    ctx.set_theme(egui_theme);
    ctx.set_visuals_of(egui::Theme::Dark, visuals.clone());
    ctx.set_visuals_of(egui::Theme::Light, visuals);
}

fn build_dark_visuals() -> Visuals {
    let mut visuals = Visuals::dark();
    visuals.window_fill = BG_SURFACE;
    visuals.panel_fill = BG_CANVAS;
    visuals.faint_bg_color = BG_SURFACE;
    visuals.extreme_bg_color = Color32::from_rgb(6, 6, 6);
    visuals.widgets.noninteractive.bg_fill = BG_SURFACE;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);

    visuals.widgets.inactive.bg_fill = BG_ELEVATED;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(6);

    visuals.widgets.hovered.bg_fill = Color32::from_rgb(38, 38, 38);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(82, 82, 82));
    visuals.widgets.hovered.corner_radius = CornerRadius::same(6);

    visuals.widgets.active.bg_fill = Color32::from_rgb(48, 48, 48);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT_BLUE);
    visuals.widgets.active.corner_radius = CornerRadius::same(6);

    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(59, 130, 246, 70);
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT_BLUE);
    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.window_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals
}

fn build_light_visuals() -> Visuals {
    let mut visuals = Visuals::light();
    let canvas = Color32::from_rgb(255, 255, 255);
    let surface = Color32::from_rgb(249, 250, 251);
    let elevated = Color32::from_rgb(243, 244, 246);
    let border = Color32::from_rgb(209, 213, 219);
    let text = Color32::from_rgb(17, 24, 39);

    visuals.window_fill = canvas;
    visuals.panel_fill = surface;
    visuals.faint_bg_color = elevated;
    visuals.extreme_bg_color = canvas;
    visuals.widgets.noninteractive.bg_fill = surface;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, text);

    visuals.widgets.inactive.bg_fill = elevated;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, text);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(6);

    visuals.widgets.hovered.bg_fill = Color32::from_rgb(229, 231, 235);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(156, 163, 175));
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, text);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(6);

    visuals.widgets.active.bg_fill = Color32::from_rgb(219, 234, 254);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT_BLUE);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, text);
    visuals.widgets.active.corner_radius = CornerRadius::same(6);

    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(59, 130, 246, 55);
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT_BLUE);
    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.window_stroke = Stroke::new(1.0_f32, border);
    visuals
}

pub fn env_badge_colors(env: &Environment) -> (Color32, Color32) {
    match env {
        Environment::Production => (
            Color32::from_rgba_unmultiplied(239, 68, 68, 35),
            Color32::from_rgb(220, 38, 38),
        ),
        Environment::Preview => (
            Color32::from_rgba_unmultiplied(245, 158, 11, 35),
            Color32::from_rgb(217, 119, 6),
        ),
        Environment::Development => (
            Color32::from_rgba_unmultiplied(34, 197, 94, 35),
            Color32::from_rgb(22, 163, 74),
        ),
        Environment::Custom(_) => (
            Color32::from_rgba_unmultiplied(59, 130, 246, 35),
            Color32::from_rgb(37, 99, 235),
        ),
    }
}

pub fn pill_badge(ui: &mut egui::Ui, label: &str, bg: Color32, fg: Color32) {
    egui::Frame::NONE
        .fill(bg)
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(label).size(11.5).color(fg).strong());
        });
}
