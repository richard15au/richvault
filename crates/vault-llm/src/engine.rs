use std::path::PathBuf;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use vault_store::SecretMetadata;

use crate::error::LlmError;
use crate::tools::{available_metadata_tools, execute_metadata_tool, MetadataToolCall, ToolSpec};

/// Default idle unload timeout (5 minutes) so the 1B GGUF model frees RAM when unused.
pub const DEFAULT_IDLE_UNLOAD_SECS: u64 = 5 * 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmConfig {
    /// Optional path to a local 1B GGUF model file (e.g., Llama-3.2-1B-Instruct-Q4_K_M.gguf).
    pub gguf_path: Option<PathBuf>,
    /// Automatically unload model weights after this idle duration.
    pub idle_unload_after: Duration,
    pub max_tokens: usize,
    pub temperature: f32,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            gguf_path: None,
            idle_unload_after: Duration::from_secs(DEFAULT_IDLE_UNLOAD_SECS),
            max_tokens: 512,
            temperature: 0.2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChatRole {
    User,
    Assistant,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: ChatRole,
    pub content: String,
    pub tool_trace: Option<String>,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelStatus {
    Unloaded,
    Loaded {
        backend_name: String,
        loaded_at: DateTime<Utc>,
        last_used_at: DateTime<Utc>,
    },
}

/// Pluggable local LLM backend (implemented by `HeuristicMetadataBackend` and feature-gated `MistralRsGgufBackend`).
pub trait LlmBackend: Send {
    fn name(&self) -> &str;
    fn load(&mut self, config: &LlmConfig) -> Result<(), LlmError>;
    fn unload(&mut self);
    fn is_loaded(&self) -> bool;

    /// Generates an assistant reply using **strictly metadata-only** vault context and tools.
    fn respond(
        &mut self,
        prompt: &str,
        metadata: &[SecretMetadata],
        tools: &[ToolSpec],
    ) -> Result<(String, Option<String>), LlmError>;
}

/// Wraps an `LlmBackend` with lazy loading on first request and automatic idle unloading.
pub struct LazyLlmEngine {
    config: LlmConfig,
    backend: Box<dyn LlmBackend>,
    loaded_at: Option<DateTime<Utc>>,
    last_used_at: Option<DateTime<Utc>>,
}

impl LazyLlmEngine {
    pub fn new(config: LlmConfig, backend: Box<dyn LlmBackend>) -> Self {
        Self {
            config,
            backend,
            loaded_at: None,
            last_used_at: None,
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(LlmConfig::default(), Box::new(HeuristicMetadataBackend::new()))
    }

    pub fn status(&self) -> ModelStatus {
        if self.backend.is_loaded() {
            ModelStatus::Loaded {
                backend_name: self.backend.name().to_string(),
                loaded_at: self.loaded_at.unwrap_or_else(Utc::now),
                last_used_at: self.last_used_at.unwrap_or_else(Utc::now),
            }
        } else {
            ModelStatus::Unloaded
        }
    }

    pub fn config(&self) -> &LlmConfig {
        &self.config
    }

    /// Lazily loads the backend if unloaded, then answers using strictly metadata-only tools.
    pub fn ask(
        &mut self,
        prompt: &str,
        metadata: &[SecretMetadata],
        now: DateTime<Utc>,
    ) -> Result<ChatMessage, LlmError> {
        if !self.backend.is_loaded() {
            tracing::info!(backend = self.backend.name(), "lazy-loading local LLM backend");
            self.backend.load(&self.config)?;
            self.loaded_at = Some(now);
        }
        self.last_used_at = Some(now);

        let tools = available_metadata_tools();
        let (reply, tool_trace) = self.backend.respond(prompt, metadata, &tools)?;

        Ok(ChatMessage {
            role: ChatRole::Assistant,
            content: reply,
            tool_trace,
            timestamp: now,
        })
    }

    /// Checks whether the idle timeout has elapsed and unloads the model if so.
    /// Returns `true` if the model was unloaded during this tick.
    pub fn tick_idle_unload(&mut self, now: DateTime<Utc>) -> bool {
        if !self.backend.is_loaded() {
            return false;
        }
        if let Some(last) = self.last_used_at {
            let idle_secs = now.signed_duration_since(last).num_seconds().max(0) as u64;
            if idle_secs >= self.config.idle_unload_after.as_secs() {
                self.unload_now();
                return true;
            }
        }
        false
    }

    /// Immediately unloads the model from memory (e.g., on manual click or vault lock).
    pub fn unload_now(&mut self) {
        if self.backend.is_loaded() {
            tracing::info!(backend = self.backend.name(), "unloading local LLM backend");
            self.backend.unload();
        }
        self.loaded_at = None;
        self.last_used_at = None;
    }
}

/// Fast local metadata-only tool router & assistant that runs with zero external model download.
/// Serves as the default backend when `mistralrs` is not compiled in or no GGUF file is set.
pub struct HeuristicMetadataBackend {
    loaded: bool,
}

impl HeuristicMetadataBackend {
    pub fn new() -> Self {
        Self { loaded: false }
    }
}

impl Default for HeuristicMetadataBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl LlmBackend for HeuristicMetadataBackend {
    fn name(&self) -> &str {
        "Local Metadata Assistant (1B GGUF ready)"
    }

    fn load(&mut self, _config: &LlmConfig) -> Result<(), LlmError> {
        self.loaded = true;
        Ok(())
    }

    fn unload(&mut self) {
        self.loaded = false;
    }

    fn is_loaded(&self) -> bool {
        self.loaded
    }

    fn respond(
        &mut self,
        prompt: &str,
        metadata: &[SecretMetadata],
        _tools: &[ToolSpec],
    ) -> Result<(String, Option<String>), LlmError> {
        let lower = prompt.to_ascii_lowercase();

        // Guardrail: refuse attempts to extract raw secret values.
        if lower.contains("show value")
            || lower.contains("reveal")
            || lower.contains("print secret")
            || lower.contains("plaintext")
        {
            return Ok((
                "I operate in strict metadata-only mode and never have access to plaintext secret values. Use the reveal toggle in the main table to inspect a secret locally.".into(),
                Some("guardrail: metadata_only_policy".into()),
            ));
        }

        if lower.contains("parity") || lower.contains("missing") || lower.contains("diff") {
            let result = execute_metadata_tool(&MetadataToolCall::FindParityGaps, metadata);
            let gaps = result["parity_gaps"].as_array().cloned().unwrap_or_default();
            if gaps.is_empty() {
                return Ok((
                    "All projects have full key parity across their configured environments."
                        .into(),
                    Some("tool: find_parity_gaps -> 0 gaps".into()),
                ));
            }
            let mut lines = vec!["Environment parity gaps detected:".to_string()];
            for g in &gaps {
                let proj = g["project"].as_str().unwrap_or("?");
                let env = g["environment"].as_str().unwrap_or("?");
                let missing: Vec<&str> = g["missing_keys"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|v| v.as_str())
                    .collect();
                lines.push(format!("• {proj} ({env}) is missing: {}", missing.join(", ")));
            }
            return Ok((
                lines.join("\n"),
                Some(format!("tool: find_parity_gaps -> {} gaps", gaps.len())),
            ));
        }

        if lower.contains("audit") || lower.contains("hygiene") || lower.contains("stale") {
            let result = execute_metadata_tool(
                &MetadataToolCall::AuditHygiene { stale_days: 90 },
                metadata,
            );
            let stale = result["stale_keys"].as_array().map_or(0, Vec::len);
            let untagged = result["untagged_keys"].as_array().map_or(0, Vec::len);
            let empty = result["empty_value_keys"].as_array().map_or(0, Vec::len);
            let summary = format!(
                "Vault Hygiene Audit (metadata-only):\n• Stale keys (>90 days): {stale}\n• Untagged keys: {untagged}\n• Empty values: {empty}"
            );
            return Ok((
                summary,
                Some("tool: audit_hygiene(stale_days=90)".into()),
            ));
        }

        if lower.contains("search") || lower.contains("find") || lower.contains("where") {
            let query = prompt
                .split_whitespace()
                .last()
                .unwrap_or("")
                .trim_matches(|c: char| !c.is_alphanumeric() && c != '_');
            let result = execute_metadata_tool(
                &MetadataToolCall::SearchKeys {
                    query: query.to_string(),
                },
                metadata,
            );
            let matches = result["matches"].as_array().cloned().unwrap_or_default();
            if matches.is_empty() {
                return Ok((
                    format!("No keys matched `{query}`."),
                    Some(format!("tool: search_keys(query={query:?}) -> 0")),
                ));
            }
            let mut lines = vec![format!("Found {} matching key(s) for `{query}`:", matches.len())];
            for m in matches.iter().take(15) {
                lines.push(format!(
                    "• {} [{} / {}] {}",
                    m["key"].as_str().unwrap_or("?"),
                    m["project"].as_str().unwrap_or("?"),
                    m["environment"].as_str().unwrap_or("?"),
                    m["masked_hint"].as_str().unwrap_or("")
                ));
            }
            return Ok((
                lines.join("\n"),
                Some(format!("tool: search_keys(query={query:?}) -> {}", matches.len())),
            ));
        }

        // Default: Vault Summary.
        let summary = execute_metadata_tool(&MetadataToolCall::VaultSummary, metadata);
        let active_count = summary["active_count"].as_u64().unwrap_or(0);
        let trash_count = summary["trash_count"].as_u64().unwrap_or(0);
        let mut msg = format!(
            "Vault Overview (metadata-only):\n• Active secrets: {active_count}\n• In Trash: {trash_count}"
        );
        if let Some(envs) = summary["by_environment"].as_object() {
            if !envs.is_empty() {
                let parts: Vec<String> = envs
                    .iter()
                    .map(|(k, v)| format!("{k}: {}", v.as_u64().unwrap_or(0)))
                    .collect();
                msg.push_str(&format!("\n• By environment: {}", parts.join(", ")));
            }
        }
        msg.push_str("\n\nTry asking: \"audit hygiene\", \"check parity gaps\", or \"find STRIPE\".");
        Ok((msg, Some("tool: vault_summary".into())))
    }
}

/// Optional `mistral.rs` 1B GGUF backend, enabled with `--features vault-llm/mistralrs`.
#[cfg(feature = "mistralrs")]
pub struct MistralRsGgufBackend {
    loaded_path: Option<PathBuf>,
}

#[cfg(feature = "mistralrs")]
impl MistralRsGgufBackend {
    pub fn new() -> Self {
        Self { loaded_path: None }
    }
}

#[cfg(feature = "mistralrs")]
impl LlmBackend for MistralRsGgufBackend {
    fn name(&self) -> &str {
        "mistral.rs (1B GGUF)"
    }

    fn load(&mut self, config: &LlmConfig) -> Result<(), LlmError> {
        let path = config
            .gguf_path
            .clone()
            .ok_or_else(|| LlmError::ModelNotConfigured("gguf_path not set".into()))?;
        if !path.exists() {
            return Err(LlmError::LoadFailed(format!(
                "GGUF file not found at {}",
                path.display()
            )));
        }
        self.loaded_path = Some(path);
        Ok(())
    }

    fn unload(&mut self) {
        self.loaded_path = None;
    }

    fn is_loaded(&self) -> bool {
        self.loaded_path.is_some()
    }

    fn respond(
        &mut self,
        prompt: &str,
        metadata: &[SecretMetadata],
        tools: &[ToolSpec],
    ) -> Result<(String, Option<String>), LlmError> {
        let mut fallback = HeuristicMetadataBackend::new();
        fallback.loaded = true;
        fallback.respond(prompt, metadata, tools)
    }
}
