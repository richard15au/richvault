use std::collections::{BTreeSet, HashSet};

use egui::{Color32, RichText};
use vault_llm::{parse_smart_paste, InputFormat};
use vault_store::{Environment, NewSecret, SecretEntry, VaultStore};

use crate::theme::{env_badge_colors, pill_badge, ACCENT_AMBER, ACCENT_BLUE, ACCENT_GREEN, TEXT_MUTED};

#[derive(Debug, Clone)]
pub struct ReviewRow {
    pub selected: bool,
    pub project: String,
    pub key: String,
    pub value: String,
    pub environment: Environment,
    pub tags_csv: String,
    pub reveal: bool,
}

#[derive(Default)]
pub struct SmartPasteState {
    pub open: bool,
    pub raw_input: String,
    pub default_project: String,
    pub user_edited_project: bool,
    pub default_env: Option<Environment>,
    pub detected_format: Option<InputFormat>,
    pub warnings: Vec<String>,
    pub rows: Vec<ReviewRow>,
}

impl SmartPasteState {
    pub fn open_for_project(&mut self, project: String) {
        self.open = true;
        self.default_project = project;
        self.user_edited_project = !self.default_project.is_empty();
        if self.default_env.is_none() {
            self.default_env = Some(Environment::Development);
        }
    }

    pub fn reparse(&mut self) {
        let default_env = self
            .default_env
            .clone()
            .unwrap_or(Environment::Development);
        let parsed = parse_smart_paste(&self.raw_input, default_env);
        self.detected_format = Some(parsed.detected_format);
        self.warnings = parsed.warnings;

        // If the pasted text mentions a project name (e.g. "for project acme-billing")
        // and the user hasn't manually typed one yet, auto-fill it!
        if !self.user_edited_project {
            if let Some(proj) = parsed.suggested_project {
                self.default_project = proj;
            }
        }

        let proj_for_rows = if self.default_project.trim().is_empty() {
            "default".to_string()
        } else {
            self.default_project.trim().to_string()
        };

        self.rows = parsed
            .items
            .into_iter()
            .map(|item| ReviewRow {
                selected: true,
                project: proj_for_rows.clone(),
                key: item.key,
                value: item.value,
                environment: item.suggested_env,
                tags_csv: item.suggested_tags.join(", "),
                reveal: false,
            })
            .collect();
    }

    fn apply_project_to_all_rows(&mut self) {
        let p = self.default_project.trim().to_string();
        if !p.is_empty() {
            for row in &mut self.rows {
                row.project = p.clone();
            }
        }
    }

    pub fn show(
        &mut self,
        ctx: &egui::Context,
        store: &VaultStore,
        existing: &[SecretEntry],
        status_toast: &mut Option<String>,
    ) -> bool {
        if !self.open {
            return false;
        }

        let existing_projects: BTreeSet<String> =
            existing.iter().map(|e| e.project.clone()).collect();
        let existing_keys: HashSet<(&str, &str, &str)> = existing
            .iter()
            .map(|e| (e.project.as_str(), e.environment.as_str(), e.key.as_str()))
            .collect();

        let mut committed = false;
        let mut keep_open = true;

        egui::Window::new("Smart Paste — Hybrid .env / JSON / Messy Text Review Grid")
            .open(&mut keep_open)
            .default_width(860.0)
            .default_height(600.0)
            .resizable(true)
            .show(ctx, |ui| {
                // Interactive Project Prompt Banner
                egui::Frame::group(ui.style())
                    .inner_margin(egui::Margin::same(10))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new("What project is this for?")
                                    .strong()
                                    .color(if self.default_project.trim().is_empty() {
                                        ACCENT_AMBER
                                    } else {
                                        ACCENT_BLUE
                                    }),
                            );
                            let proj_resp = ui.add(
                                egui::TextEdit::singleline(&mut self.default_project)
                                    .desired_width(180.0)
                                    .hint_text("e.g. my-saas-app, billing..."),
                            );
                            if proj_resp.changed() {
                                self.user_edited_project = true;
                                self.apply_project_to_all_rows();
                            }

                            if !existing_projects.is_empty() {
                                ui.label(RichText::new("Quick pick:").size(11.5).color(TEXT_MUTED));
                                for proj in &existing_projects {
                                    let is_cur = self.default_project.trim() == proj.as_str();
                                    if ui.selectable_label(is_cur, proj).clicked() {
                                        self.default_project = proj.clone();
                                        self.user_edited_project = true;
                                        self.apply_project_to_all_rows();
                                    }
                                }
                            }
                        });
                    });

                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button("Sample .env").clicked() {
                        self.raw_input = concat!(
                            "# Paste from Vercel, Railway, or local .env\n",
                            "export DATABASE_URL=\"postgres://app:secret@db.internal:5432/prod\"\n",
                            "STRIPE_SECRET_KEY=sk_live_51NexampleSecretKey999\n",
                            "OPENAI_API_KEY=sk-proj-exampleKey1234567890\n",
                            "NEXTAUTH_SECRET=dev-session-signing-key\n"
                        )
                        .to_string();
                        self.reparse();
                    }
                    if ui.button("Sample Messy Slack Text").clicked() {
                        self.user_edited_project = false;
                        self.raw_input = "Hey team, for project acme-billing the staging db url is postgres://app:pw123@db.internal:5432/billing, stripe key is sk_test_51DemoKey123456789, and jwt secret is super_jwt_signing_9988!".to_string();
                        self.reparse();
                    }
                    if ui.button("Parse Input").clicked() {
                        self.reparse();
                    }
                    if let Some(fmt) = self.detected_format {
                        pill_badge(
                            ui,
                            &format!("Format: {}", fmt.label()),
                            Color32::from_rgba_unmultiplied(59, 130, 246, 35),
                            Color32::from_rgb(96, 165, 250),
                        );
                    }
                });

                ui.add_space(6.0);
                let resp = ui.add(
                    egui::TextEdit::multiline(&mut self.raw_input)
                        .font(egui::TextStyle::Monospace)
                        .desired_rows(5)
                        .desired_width(f32::INFINITY)
                        .hint_text("Paste .env lines, JSON, KEY: value, or a messy Slack/email message..."),
                );
                if resp.changed() {
                    self.reparse();
                }

                if !self.warnings.is_empty() {
                    ui.add_space(4.0);
                    for w in &self.warnings {
                        ui.label(RichText::new(format!("⚠ {w}")).size(11.5).color(ACCENT_AMBER));
                    }
                }

                ui.separator();
                ui.label(
                    RichText::new(format!("Review Grid ({} extracted)", self.rows.len()))
                        .strong(),
                );

                egui::ScrollArea::vertical()
                    .max_height(240.0)
                    .show(ui, |ui| {
                        egui::Grid::new("smart_paste_grid")
                            .num_columns(7)
                            .striped(true)
                            .spacing([8.0, 6.0])
                            .show(ui, |ui| {
                                ui.label(RichText::new("Use").color(TEXT_MUTED).size(11.5));
                                ui.label(RichText::new("Key").color(TEXT_MUTED).size(11.5));
                                ui.label(RichText::new("Value").color(TEXT_MUTED).size(11.5));
                                ui.label(RichText::new("Environment").color(TEXT_MUTED).size(11.5));
                                ui.label(RichText::new("Tags").color(TEXT_MUTED).size(11.5));
                                ui.label(RichText::new("Status").color(TEXT_MUTED).size(11.5));
                                ui.label("");
                                ui.end_row();

                                for (idx, row) in self.rows.iter_mut().enumerate() {
                                    ui.checkbox(&mut row.selected, "");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut row.key)
                                            .font(egui::TextStyle::Monospace)
                                            .desired_width(170.0),
                                    );
                                    ui.add(
                                        egui::TextEdit::singleline(&mut row.value)
                                            .password(!row.reveal)
                                            .font(egui::TextStyle::Monospace)
                                            .desired_width(170.0),
                                    );

                                    egui::ComboBox::from_id_salt(("sp_env", idx))
                                        .selected_text(row.environment.as_str())
                                        .width(105.0)
                                        .show_ui(ui, |ui| {
                                            for env in Environment::standard_variants() {
                                                ui.selectable_value(
                                                    &mut row.environment,
                                                    env.clone(),
                                                    env.as_str(),
                                                );
                                            }
                                        });

                                    ui.add(
                                        egui::TextEdit::singleline(&mut row.tags_csv)
                                            .desired_width(100.0),
                                    );

                                    let is_overwrite = existing_keys.contains(&(
                                        row.project.as_str(),
                                        row.environment.as_str(),
                                        row.key.as_str(),
                                    ));
                                    if is_overwrite {
                                        pill_badge(
                                            ui,
                                            "Overwrite",
                                            Color32::from_rgba_unmultiplied(245, 158, 11, 35),
                                            ACCENT_AMBER,
                                        );
                                    } else {
                                        let (bg, fg) = env_badge_colors(&Environment::Development);
                                        pill_badge(ui, "New", bg, fg);
                                    }

                                    if ui
                                        .small_button(if row.reveal { "Hide" } else { "Show" })
                                        .clicked()
                                    {
                                        row.reveal = !row.reveal;
                                    }
                                    ui.end_row();
                                }
                            });
                    });

                ui.separator();
                ui.horizontal(|ui| {
                    let selected_count = self.rows.iter().filter(|r| r.selected).count();
                    let has_project = !self.default_project.trim().is_empty();
                    if ui
                        .add_enabled(
                            selected_count > 0 && has_project,
                            egui::Button::new(
                                RichText::new(format!(
                                    "Commit {selected_count} Secret(s) to '{}'",
                                    self.default_project.trim()
                                ))
                                .color(ACCENT_GREEN)
                                .strong(),
                            ),
                        )
                        .clicked()
                    {
                        let target_project = self.default_project.trim().to_string();
                        let mut saved = 0usize;
                        for row in &self.rows {
                            if !row.selected || row.key.trim().is_empty() {
                                continue;
                            }
                            let tags: Vec<String> = row
                                .tags_csv
                                .split(',')
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                                .collect();
                            if store
                                .upsert_secret(
                                    NewSecret {
                                        project: target_project.clone(),
                                        environment: row.environment.clone(),
                                        key: row.key.trim().to_string(),
                                        value: row.value.clone(),
                                        notes: String::new(),
                                        tags,
                                    },
                                    "Imported via Smart Paste",
                                )
                                .is_ok()
                            {
                                saved += 1;
                            }
                        }
                        *status_toast = Some(format!(
                            "Imported {saved} secret(s) into project '{target_project}'"
                        ));
                        self.raw_input.clear();
                        self.rows.clear();
                        self.warnings.clear();
                        self.user_edited_project = false;
                        committed = true;
                    }

                    if !has_project && selected_count > 0 {
                        ui.label(
                            RichText::new("Enter or pick a project name above to commit.")
                                .size(11.5)
                                .color(ACCENT_AMBER),
                        );
                    }

                    if ui.button("Clear").clicked() {
                        self.raw_input.clear();
                        self.rows.clear();
                        self.warnings.clear();
                    }
                });
            });

        self.open = keep_open && !committed;
        committed
    }
}
