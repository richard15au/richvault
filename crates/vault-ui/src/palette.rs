use egui::{Color32, Key, RichText};
use vault_store::{AccountEntry, SecretEntry};

use crate::theme::{env_badge_colors, pill_badge, ACCENT_BLUE, ACCENT_GREEN, TEXT_MUTED};

pub enum PaletteAction {
    CopyText { text: String, toast: String },
}

#[derive(Default)]
pub struct CommandPaletteState {
    pub open: bool,
    pub query: String,
    pub selected_idx: usize,
    pub focus_input: bool,
}

impl CommandPaletteState {
    pub fn open_fresh(&mut self) {
        self.open = true;
        self.query.clear();
        self.selected_idx = 0;
        self.focus_input = true;
    }

    pub fn show(
        &mut self,
        ctx: &egui::Context,
        secrets: &[SecretEntry],
        accounts: &[AccountEntry],
    ) -> Option<PaletteAction> {
        if !self.open {
            return None;
        }

        if ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.open = false;
            return None;
        }

        let q = self.query.trim().to_ascii_lowercase();

        enum Item<'a> {
            Secret(&'a SecretEntry),
            Account(&'a AccountEntry),
        }

        let mut matches: Vec<Item<'_>> = Vec::new();
        for s in secrets {
            if q.is_empty()
                || s.key.to_ascii_lowercase().contains(&q)
                || s.project.to_ascii_lowercase().contains(&q)
                || s.tags.iter().any(|t| t.to_ascii_lowercase().contains(&q))
            {
                matches.push(Item::Secret(s));
            }
        }
        for a in accounts {
            if q.is_empty()
                || a.service.to_ascii_lowercase().contains(&q)
                || a.username.to_ascii_lowercase().contains(&q)
                || a.url.to_ascii_lowercase().contains(&q)
                || a.tags.iter().any(|t| t.to_ascii_lowercase().contains(&q))
            {
                matches.push(Item::Account(a));
            }
        }
        matches.truncate(20);

        if !matches.is_empty() {
            if ctx.input(|i| i.key_pressed(Key::ArrowDown)) {
                self.selected_idx = (self.selected_idx + 1) % matches.len();
            }
            if ctx.input(|i| i.key_pressed(Key::ArrowUp)) {
                self.selected_idx = (self.selected_idx + matches.len() - 1) % matches.len();
            }
            if self.selected_idx >= matches.len() {
                self.selected_idx = 0;
            }
        } else {
            self.selected_idx = 0;
        }

        let mut action: Option<PaletteAction> = None;
        let shift_held = ctx.input(|i| i.modifiers.shift);
        let enter_pressed = ctx.input(|i| i.key_pressed(Key::Enter));

        if enter_pressed && !matches.is_empty() {
            action = Some(match matches[self.selected_idx] {
                Item::Secret(s) => {
                    if shift_held {
                        PaletteAction::CopyText {
                            text: format!("{}={}", s.key, s.value),
                            toast: format!("Copied {}=<value> (clears in 30s)", s.key),
                        }
                    } else {
                        PaletteAction::CopyText {
                            text: s.value.clone(),
                            toast: format!("Copied value of {} (clears in 30s)", s.key),
                        }
                    }
                }
                Item::Account(a) => {
                    if shift_held {
                        PaletteAction::CopyText {
                            text: a.username.clone(),
                            toast: format!("Copied username for {} (clears in 30s)", a.service),
                        }
                    } else {
                        PaletteAction::CopyText {
                            text: a.password.clone(),
                            toast: format!("Copied password for {} (clears in 30s)", a.service),
                        }
                    }
                }
            });
            self.open = false;
            return action;
        }

        let mut keep_open = true;
        egui::Window::new("Command Palette (Ctrl+K)")
            .open(&mut keep_open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_TOP, [0.0, 90.0])
            .default_width(560.0)
            .show(ctx, |ui| {
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.query)
                        .desired_width(f32::INFINITY)
                        .hint_text("Type to search secrets & accounts... (Enter = Copy, Shift+Enter = Copy K=V / User)"),
                );
                if self.focus_input {
                    resp.request_focus();
                    self.focus_input = false;
                }

                ui.add_space(6.0);
                if matches.is_empty() {
                    ui.label(RichText::new("No matching secrets or accounts.").color(TEXT_MUTED));
                } else {
                    egui::ScrollArea::vertical()
                        .max_height(320.0)
                        .show(ui, |ui| {
                            for (idx, item) in matches.iter().enumerate() {
                                let selected = idx == self.selected_idx;
                                ui.horizontal(|ui| {
                                    match item {
                                        Item::Secret(s) => {
                                            let label = RichText::new(&s.key).monospace().strong();
                                            if ui.selectable_label(selected, label).clicked() {
                                                action = Some(PaletteAction::CopyText {
                                                    text: s.value.clone(),
                                                    toast: format!(
                                                        "Copied value of {} (clears in 30s)",
                                                        s.key
                                                    ),
                                                });
                                            }
                                            let (bg, fg) = env_badge_colors(&s.environment);
                                            pill_badge(ui, s.environment.as_str(), bg, fg);
                                            ui.label(
                                                RichText::new(&s.project)
                                                    .size(11.5)
                                                    .color(TEXT_MUTED),
                                            );
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    if ui.small_button("Copy K=V").clicked() {
                                                        action = Some(PaletteAction::CopyText {
                                                            text: format!("{}={}", s.key, s.value),
                                                            toast: format!(
                                                                "Copied {}=<value> (clears in 30s)",
                                                                s.key
                                                            ),
                                                        });
                                                    }
                                                    if ui
                                                        .small_button(
                                                            RichText::new("Copy")
                                                                .color(ACCENT_GREEN),
                                                        )
                                                        .clicked()
                                                    {
                                                        action = Some(PaletteAction::CopyText {
                                                            text: s.value.clone(),
                                                            toast: format!(
                                                                "Copied value of {} (clears in 30s)",
                                                                s.key
                                                            ),
                                                        });
                                                    }
                                                },
                                            );
                                        }
                                        Item::Account(a) => {
                                            let label = RichText::new(&a.service).strong();
                                            if ui.selectable_label(selected, label).clicked() {
                                                action = Some(PaletteAction::CopyText {
                                                    text: a.password.clone(),
                                                    toast: format!(
                                                        "Copied password for {} (clears in 30s)",
                                                        a.service
                                                    ),
                                                });
                                            }
                                            pill_badge(
                                                ui,
                                                "Account",
                                                Color32::from_rgba_unmultiplied(59, 130, 246, 25),
                                                ACCENT_BLUE,
                                            );
                                            ui.label(
                                                RichText::new(&a.username)
                                                    .monospace()
                                                    .size(11.5)
                                                    .color(TEXT_MUTED),
                                            );
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    if ui.small_button("Copy User").clicked() {
                                                        action = Some(PaletteAction::CopyText {
                                                            text: a.username.clone(),
                                                            toast: format!(
                                                                "Copied username for {} (clears in 30s)",
                                                                a.service
                                                            ),
                                                        });
                                                    }
                                                    if ui
                                                        .small_button(
                                                            RichText::new("Copy Pass")
                                                                .color(ACCENT_GREEN),
                                                        )
                                                        .clicked()
                                                    {
                                                        action = Some(PaletteAction::CopyText {
                                                            text: a.password.clone(),
                                                            toast: format!(
                                                                "Copied password for {} (clears in 30s)",
                                                                a.service
                                                            ),
                                                        });
                                                    }
                                                },
                                            );
                                        }
                                    }
                                });
                            }
                        });
                }

                ui.separator();
                ui.label(
                    RichText::new("↑↓ Navigate · Enter = Copy Secret · Shift+Enter = Copy K=V / Username · Esc = Close")
                        .size(10.5)
                        .color(TEXT_MUTED),
                );
            });

        if action.is_some() || !keep_open {
            self.open = false;
        }
        action
    }
}
