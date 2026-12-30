use chrono::Utc;
use egui::{Color32, CornerRadius, RichText};
use vault_llm::{ChatMessage, ChatRole, LazyLlmEngine, ModelStatus};
use vault_store::SecretMetadata;

use crate::theme::{pill_badge, ThemeMode, ThemePalette, ACCENT_BLUE, ACCENT_GREEN};

pub struct AiDrawerState {
    pub open: bool,
    pub input: String,
    pub messages: Vec<ChatMessage>,
    pub engine: LazyLlmEngine,
}

impl Default for AiDrawerState {
    fn default() -> Self {
        Self {
            open: false,
            input: String::new(),
            messages: vec![ChatMessage {
                role: ChatRole::Assistant,
                content: "Ready in strict metadata-only mode. Ask me to summarize the vault, audit hygiene, check Prod/Dev parity gaps, or search keys.".into(),
                tool_trace: None,
                timestamp: Utc::now(),
            }],
            engine: LazyLlmEngine::with_defaults(),
        }
    }
}

impl AiDrawerState {
    pub fn unload_on_lock(&mut self) {
        self.engine.unload_now();
    }

    pub fn tick(&mut self) {
        self.engine.tick_idle_unload(Utc::now());
    }

    pub fn show(&mut self, ctx: &egui::Context, metadata: &[SecretMetadata], mode: ThemeMode) {
        if !self.open {
            return;
        }
        let palette = ThemePalette::for_mode(mode);

        egui::SidePanel::right("ai_chat_drawer")
            .default_width(340.0)
            .min_width(280.0)
            .show(ctx, |ui| {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.heading("AI Vault Assistant");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("✕").clicked() {
                            self.open = false;
                        }
                    });
                });

                ui.add_space(4.0);
                pill_badge(
                    ui,
                    "Metadata-Only — Plaintext values never sent",
                    Color32::from_rgba_unmultiplied(34, 197, 94, 30),
                    ACCENT_GREEN,
                );

                ui.add_space(6.0);
                ui.horizontal(|ui| match self.engine.status() {
                    ModelStatus::Unloaded => {
                        pill_badge(
                            ui,
                            "Model: Unloaded (Lazy)",
                            palette.badge_neutral_bg,
                            palette.text_muted,
                        );
                    }
                    ModelStatus::Loaded { backend_name, .. } => {
                        pill_badge(
                            ui,
                            &format!("Loaded: {backend_name}"),
                            Color32::from_rgba_unmultiplied(59, 130, 246, 30),
                            ACCENT_BLUE,
                        );
                        if ui.small_button("Unload").clicked() {
                            self.engine.unload_now();
                        }
                    }
                });

                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    for (label, prompt) in [
                        ("Summary", "Summarize my vault"),
                        ("Audit Hygiene", "Run audit hygiene"),
                        ("Parity Gaps", "Check Prod/Dev parity gaps"),
                    ] {
                        if ui.small_button(label).clicked() {
                            self.send_prompt(prompt.to_string(), metadata);
                        }
                    }
                });

                ui.separator();

                // Message history
                let avail_height = (ui.available_height() - 48.0).max(120.0);
                egui::ScrollArea::vertical()
                    .max_height(avail_height)
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        for msg in &self.messages {
                            let is_user = msg.role == ChatRole::User;
                            let bg = if is_user {
                                palette.bubble_user_bg
                            } else {
                                palette.bubble_assistant_bg
                            };
                            egui::Frame::NONE
                                .fill(bg)
                                .stroke(egui::Stroke::new(1.0_f32, palette.border_subtle))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(egui::Margin::same(8))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.label(
                                        RichText::new(if is_user { "You" } else { "Assistant" })
                                            .size(11.0)
                                            .color(palette.text_muted)
                                            .strong(),
                                    );
                                    ui.label(
                                        RichText::new(&msg.content).color(palette.text_primary),
                                    );
                                    if let Some(trace) = &msg.tool_trace {
                                        ui.add_space(2.0);
                                        ui.label(
                                            RichText::new(trace)
                                                .monospace()
                                                .size(10.5)
                                                .color(ACCENT_BLUE),
                                        );
                                    }
                                });
                            ui.add_space(6.0);
                        }
                    });

                ui.separator();
                ui.horizontal(|ui| {
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.input)
                            .desired_width(ui.available_width() - 56.0)
                            .hint_text("Ask about keys, hygiene, parity..."),
                    );
                    let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if (ui.button("Send").clicked() || enter) && !self.input.trim().is_empty() {
                        let prompt = std::mem::take(&mut self.input);
                        self.send_prompt(prompt, metadata);
                    }
                });
            });
    }

    fn send_prompt(&mut self, prompt: String, metadata: &[SecretMetadata]) {
        let now = Utc::now();
        self.messages.push(ChatMessage {
            role: ChatRole::User,
            content: prompt.clone(),
            tool_trace: None,
            timestamp: now,
        });

        match self.engine.ask(&prompt, metadata, now) {
            Ok(reply) => self.messages.push(reply),
            Err(err) => self.messages.push(ChatMessage {
                role: ChatRole::Assistant,
                content: format!("Error: {err}"),
                tool_trace: None,
                timestamp: Utc::now(),
            }),
        }
    }
}
