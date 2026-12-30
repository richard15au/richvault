use std::collections::{BTreeMap, BTreeSet};

use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use vault_store::SecretMetadata;

/// Metadata-only tool specification exposed to the local LLM.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolSpec {
    pub name: &'static str,
    pub description: &'static str,
}

/// Strictly metadata-only tools. None of these accept or return plaintext secret values.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MetadataToolCall {
    VaultSummary,
    ListKeys {
        project: Option<String>,
        environment: Option<String>,
    },
    SearchKeys {
        query: String,
    },
    AuditHygiene {
        stale_days: i64,
    },
    FindParityGaps,
}

pub fn available_metadata_tools() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            name: "vault_summary",
            description: "Returns counts of active/trashed secrets grouped by project and environment (metadata only).",
        },
        ToolSpec {
            name: "list_keys",
            description: "Lists key names, projects, environments, and tags with optional filters (no secret values).",
        },
        ToolSpec {
            name: "search_keys",
            description: "Searches key names, projects, and tags by substring (no secret values).",
        },
        ToolSpec {
            name: "audit_hygiene",
            description: "Finds stale secrets, untagged keys, and empty values using metadata only.",
        },
        ToolSpec {
            name: "find_parity_gaps",
            description: "Compares Production vs Development/Preview key sets per project to find missing environment variables.",
        },
    ]
}

/// Executes a metadata-only tool against a snapshot of `SecretMetadata`.
pub fn execute_metadata_tool(call: &MetadataToolCall, metadata: &[SecretMetadata]) -> Value {
    let active: Vec<&SecretMetadata> = metadata.iter().filter(|m| !m.is_deleted).collect();
    let trashed_count = metadata.iter().filter(|m| m.is_deleted).count();

    match call {
        MetadataToolCall::VaultSummary => {
            let mut by_project: BTreeMap<&str, usize> = BTreeMap::new();
            let mut by_env: BTreeMap<&str, usize> = BTreeMap::new();
            for m in &active {
                *by_project.entry(m.project.as_str()).or_default() += 1;
                *by_env.entry(m.environment.as_str()).or_default() += 1;
            }
            json!({
                "active_count": active.len(),
                "trash_count": trashed_count,
                "by_project": by_project,
                "by_environment": by_env,
            })
        }
        MetadataToolCall::ListKeys {
            project,
            environment,
        } => {
            let rows: Vec<Value> = active
                .iter()
                .filter(|m| {
                    project
                        .as_deref()
                        .is_none_or(|p| m.project.eq_ignore_ascii_case(p))
                })
                .filter(|m| {
                    environment
                        .as_deref()
                        .is_none_or(|e| m.environment.as_str().eq_ignore_ascii_case(e))
                })
                .map(|m| {
                    json!({
                        "project": m.project,
                        "environment": m.environment.as_str(),
                        "key": m.key,
                        "tags": m.tags,
                        "version": m.version,
                        "masked_hint": m.masked_hint,
                    })
                })
                .collect();
            json!({ "count": rows.len(), "keys": rows })
        }
        MetadataToolCall::SearchKeys { query } => {
            let q = query.to_ascii_lowercase();
            let matches: Vec<Value> = active
                .iter()
                .filter(|m| {
                    m.key.to_ascii_lowercase().contains(&q)
                        || m.project.to_ascii_lowercase().contains(&q)
                        || m.tags.iter().any(|t| t.to_ascii_lowercase().contains(&q))
                })
                .map(|m| {
                    json!({
                        "project": m.project,
                        "environment": m.environment.as_str(),
                        "key": m.key,
                        "tags": m.tags,
                        "masked_hint": m.masked_hint,
                    })
                })
                .collect();
            json!({ "query": query, "matches": matches })
        }
        MetadataToolCall::AuditHygiene { stale_days } => {
            let cutoff = Utc::now() - Duration::days((*stale_days).max(1));
            let stale: Vec<String> = active
                .iter()
                .filter(|m| m.updated_at < cutoff)
                .map(|m| format!("{}/{}/{}", m.project, m.environment, m.key))
                .collect();
            let untagged: Vec<String> = active
                .iter()
                .filter(|m| m.tags.is_empty())
                .map(|m| format!("{}/{}/{}", m.project, m.environment, m.key))
                .collect();
            let empty_values: Vec<String> = active
                .iter()
                .filter(|m| m.value_len == 0)
                .map(|m| format!("{}/{}/{}", m.project, m.environment, m.key))
                .collect();
            json!({
                "stale_threshold_days": stale_days,
                "stale_keys": stale,
                "untagged_keys": untagged,
                "empty_value_keys": empty_values,
            })
        }
        MetadataToolCall::FindParityGaps => {
            let mut projects: BTreeMap<&str, BTreeMap<&str, BTreeSet<&str>>> = BTreeMap::new();
            for m in &active {
                projects
                    .entry(m.project.as_str())
                    .or_default()
                    .entry(m.environment.as_str())
                    .or_default()
                    .insert(m.key.as_str());
            }

            let mut gaps = Vec::new();
            for (proj, envs) in projects {
                let all_keys: BTreeSet<&str> =
                    envs.values().flat_map(|s| s.iter().copied()).collect();
                for (env_name, env_keys) in &envs {
                    let missing: Vec<&str> = all_keys.difference(env_keys).copied().collect();
                    if !missing.is_empty() {
                        gaps.push(json!({
                            "project": proj,
                            "environment": env_name,
                            "missing_keys": missing,
                        }));
                    }
                }
            }
            json!({ "parity_gaps": gaps })
        }
    }
}
