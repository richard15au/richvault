use serde::{Deserialize, Serialize};
use serde_json::Value;
use vault_store::Environment;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InputFormat {
    DotEnv,
    JsonObject,
    JsonArray,
    LooseKeyValue,
    ProseExtracted,
    Unstructured,
}

impl InputFormat {
    pub fn label(&self) -> &'static str {
        match self {
            Self::DotEnv => ".env",
            Self::JsonObject => "JSON Object",
            Self::JsonArray => "JSON Array",
            Self::LooseKeyValue => "Key-Value",
            Self::ProseExtracted => "Messy Text (Smart Extracted)",
            Self::Unstructured => "Unstructured Text",
        }
    }
}

/// A candidate secret extracted by the Smart Paste parser for user review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedSecret {
    pub key: String,
    pub value: String,
    pub suggested_env: Environment,
    pub suggested_tags: Vec<String>,
    pub notes: String,
    /// Confidence in [0, 100].
    pub confidence: u8,
}

#[derive(Debug, Clone)]
pub struct ParseResult {
    pub detected_format: InputFormat,
    pub suggested_project: Option<String>,
    pub items: Vec<ParsedSecret>,
    pub warnings: Vec<String>,
    /// True when deterministic parsing found little/no structure and optional LLM extraction may help.
    pub needs_llm_assist: bool,
}

/// Hybrid deterministic parser for Smart Paste.
/// Handles JSON objects/arrays, `.env` files, loose `KEY: value` dumps, AND messy
/// Slack/email prose paragraphs before ever needing an external 1B GGUF model.
pub fn parse_smart_paste(raw: &str, default_env: Environment) -> ParseResult {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ParseResult {
            detected_format: InputFormat::Unstructured,
            suggested_project: None,
            items: Vec::new(),
            warnings: Vec::new(),
            needs_llm_assist: false,
        };
    }

    let suggested_project = infer_project_from_text(trimmed);

    // 1. Try JSON first if it starts with '{' or '['.
    if (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
    {
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            let mut res = parse_json_value(&val, default_env);
            if res.suggested_project.is_none() {
                res.suggested_project = suggested_project;
            }
            return res;
        }
    }

    // 2. Try `.env` / loose KV line-by-line parser.
    let mut items = Vec::new();
    let mut warnings = Vec::new();
    let mut seen_equals = 0usize;
    let mut seen_colon = 0usize;
    let mut non_empty_lines = 0usize;

    for (idx, raw_line) in trimmed.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        non_empty_lines += 1;

        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);

        if let Some((k, v)) = split_kv(line, '=') {
            if is_valid_env_key(k) {
                seen_equals += 1;
                let value = unquote_dotenv_value(v);
                items.push(build_parsed_secret(k, value, &default_env, 95));
                continue;
            }
        }

        if let Some((k, v)) = split_kv(line, ':') {
            // Avoid matching prose sentences like "hey for project X: the key is ..."
            let word_count = k.split_whitespace().count();
            let norm_key = normalize_key(k);
            if word_count <= 3 && !norm_key.is_empty() && !v.trim().starts_with("//") {
                seen_colon += 1;
                let value = unquote_dotenv_value(v);
                items.push(build_parsed_secret(&norm_key, value, &default_env, 80));
                continue;
            }
        }

        warnings.push(format!("Line {} could not be parsed deterministically", idx + 1));
    }

    // 3. If line-by-line found nothing (or very little), run the messy prose extractor!
    if items.is_empty() {
        let prose_items = extract_from_prose(trimmed, &default_env);
        if !prose_items.is_empty() {
            return ParseResult {
                detected_format: InputFormat::ProseExtracted,
                suggested_project,
                items: prose_items,
                warnings: Vec::new(),
                needs_llm_assist: false,
            };
        }
    }

    let detected_format = if items.is_empty() {
        InputFormat::Unstructured
    } else if seen_equals >= seen_colon {
        InputFormat::DotEnv
    } else {
        InputFormat::LooseKeyValue
    };

    let needs_llm_assist = items.is_empty() || (non_empty_lines > 0 && items.len() * 2 < non_empty_lines);

    ParseResult {
        detected_format,
        suggested_project,
        items,
        warnings,
        needs_llm_assist,
    }
}

fn parse_json_value(val: &Value, default_env: Environment) -> ParseResult {
    let mut items = Vec::new();
    let mut warnings = Vec::new();

    match val {
        Value::Object(map) => {
            flatten_json_object("", map, &default_env, &mut items, &mut warnings);
            ParseResult {
                detected_format: InputFormat::JsonObject,
                suggested_project: None,
                items,
                warnings,
                needs_llm_assist: false,
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                if let Some(obj) = item.as_object() {
                    let key = obj
                        .get("key")
                        .or_else(|| obj.get("name"))
                        .and_then(Value::as_str);
                    let value = obj
                        .get("value")
                        .or_else(|| obj.get("secret"))
                        .and_then(json_scalar_to_string);
                    if let (Some(k), Some(v)) = (key, value) {
                        let env = obj
                            .get("environment")
                            .or_else(|| obj.get("env"))
                            .and_then(Value::as_str)
                            .map(parse_env_label)
                            .unwrap_or_else(|| default_env.clone());
                        let mut parsed = build_parsed_secret(&normalize_key(k), v, &env, 98);
                        if let Some(notes) = obj.get("notes").and_then(Value::as_str) {
                            parsed.notes = notes.to_string();
                        }
                        items.push(parsed);
                    } else {
                        warnings.push(format!("Array element {idx} missing key/value fields"));
                    }
                }
            }
            ParseResult {
                detected_format: InputFormat::JsonArray,
                suggested_project: None,
                items,
                warnings,
                needs_llm_assist: false,
            }
        }
        _ => ParseResult {
            detected_format: InputFormat::Unstructured,
            suggested_project: None,
            items,
            warnings: vec!["Top-level JSON value must be an object or array".into()],
            needs_llm_assist: true,
        },
    }
}

fn flatten_json_object(
    prefix: &str,
    map: &serde_json::Map<String, Value>,
    default_env: &Environment,
    out: &mut Vec<ParsedSecret>,
    warnings: &mut Vec<String>,
) {
    for (k, v) in map {
        let full_key = if prefix.is_empty() {
            normalize_key(k)
        } else {
            format!("{prefix}_{}", normalize_key(k))
        };
        match v {
            Value::Object(nested) => {
                flatten_json_object(&full_key, nested, default_env, out, warnings);
            }
            Value::Array(_) => {
                out.push(build_parsed_secret(&full_key, v.to_string(), default_env, 85));
            }
            _ => {
                if let Some(s) = json_scalar_to_string(v) {
                    out.push(build_parsed_secret(&full_key, s, default_env, 98));
                } else {
                    warnings.push(format!("Skipped null value for key {full_key}"));
                }
            }
        }
    }
}

fn json_scalar_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Null => None,
        _ => Some(v.to_string()),
    }
}

fn split_kv(line: &str, sep: char) -> Option<(&str, &str)> {
    let (k, v) = line.split_once(sep)?;
    let k = k.trim();
    if k.is_empty() {
        return None;
    }
    Some((k, v.trim()))
}

fn is_valid_env_key(k: &str) -> bool {
    !k.is_empty()
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
        && k.chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
}

fn normalize_key(raw: &str) -> String {
    raw.trim()
        .trim_matches('"')
        .trim_matches('\'')
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect::<String>()
        .trim_matches('_')
        .to_string()
}

fn unquote_dotenv_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        return inner
            .replace("\\n", "\n")
            .replace("\\r", "\r")
            .replace("\\t", "\t")
            .replace("\\\"", "\"")
            .replace("\\\\", "\\");
    }
    if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        return trimmed[1..trimmed.len() - 1].to_string();
    }
    // Strip unquoted inline comment (` # ...`).
    if let Some((before, _)) = trimmed.split_once(" #") {
        return before.trim_end().to_string();
    }
    trimmed.to_string()
}

fn build_parsed_secret(
    key: &str,
    value: String,
    default_env: &Environment,
    confidence: u8,
) -> ParsedSecret {
    let upper = key.to_ascii_uppercase();
    let suggested_env = infer_environment(&upper, &value, default_env);
    let suggested_tags = infer_tags(&upper);
    ParsedSecret {
        key: upper,
        value,
        suggested_env,
        suggested_tags,
        notes: String::new(),
        confidence,
    }
}

fn infer_environment(key: &str, value: &str, fallback: &Environment) -> Environment {
    if key.contains("PROD") || value.starts_with("sk_live_") || value.starts_with("pk_live_") {
        Environment::Production
    } else if key.contains("STAGING") || key.contains("PREVIEW") {
        Environment::Preview
    } else if key.contains("DEV")
        || key.contains("LOCAL")
        || value.starts_with("sk_test_")
        || value.contains("localhost")
    {
        Environment::Development
    } else {
        fallback.clone()
    }
}

fn parse_env_label(label: &str) -> Environment {
    match label.trim().to_ascii_lowercase().as_str() {
        "prod" | "production" => Environment::Production,
        "preview" | "staging" => Environment::Preview,
        "dev" | "development" | "local" => Environment::Development,
        other => Environment::Custom(other.to_string()),
    }
}

fn infer_tags(key: &str) -> Vec<String> {
    let mut tags = Vec::new();
    let rules: &[(&[&str], &str)] = &[
        (&["DATABASE", "POSTGRES", "MYSQL", "MONGO", "DB_"], "database"),
        (&["REDIS", "UPSTASH", "CACHE"], "cache"),
        (&["STRIPE", "PAYPAL", "BILLING"], "payments"),
        (&["AWS_", "S3_", "GCP_", "AZURE_"], "cloud"),
        (&["OPENAI", "ANTHROPIC", "GEMINI", "HF_"], "ai"),
        (&["JWT", "AUTH", "OAUTH", "SESSION", "NEXTAUTH"], "auth"),
        (&["SMTP", "SENDGRID", "RESEND", "POSTMARK"], "email"),
    ];
    for (needles, tag) in rules {
        if needles.iter().any(|n| key.contains(n)) {
            tags.push((*tag).to_string());
        }
    }
    tags
}

/// Attempts to infer a project name if the pasted text mentions phrases like
/// `"project: acme"`, `"for project acme-api"`, or `"for the acme-web project"`.
fn infer_project_from_text(text: &str) -> Option<String> {
    let words: Vec<&str> = text.split_whitespace().collect();
    for (i, w) in words.iter().enumerate() {
        let lower = w
            .trim_matches(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
            .to_ascii_lowercase();
        if lower == "project" || lower == "app" || lower == "repo" {
            // Pattern: "project acme-api" or "project: acme-api"
            if let Some(next) = words.get(i + 1) {
                let candidate = clean_project_token(next);
                if is_plausible_project_name(&candidate) {
                    return Some(candidate);
                }
            }
            // Pattern: "for the acme-web project"
            if i >= 1 {
                let candidate = clean_project_token(words[i - 1]);
                if is_plausible_project_name(&candidate) {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

fn clean_project_token(raw: &str) -> String {
    raw.trim_matches(|c: char| !c.is_alphanumeric() && c != '-' && c != '_')
        .to_string()
}

fn is_plausible_project_name(s: &str) -> bool {
    if s.len() < 2 || s.len() > 40 {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    !matches!(
        lower.as_str(),
        "the" | "this" | "that" | "is" | "for" | "my" | "our" | "new" | "in" | "of" | "to" | "a"
    )
}

/// Extracts candidate secrets from messy Slack / email / chat prose using
/// known secret token signatures and natural-language `"<label> is <value>"` patterns.
fn extract_from_prose(text: &str, default_env: &Environment) -> Vec<ParsedSecret> {
    let mut out = Vec::new();
    let mut seen_values = std::collections::HashSet::new();

    // Detect an overall environment hint mentioned in the prose (e.g. "staging", "prod", "dev").
    let lower_text = text.to_ascii_lowercase();
    let prose_env = if lower_text.contains("production") || lower_text.contains(" prod ") {
        Environment::Production
    } else if lower_text.contains("staging") || lower_text.contains("preview") {
        Environment::Preview
    } else if lower_text.contains("local") || lower_text.contains("development") {
        Environment::Development
    } else {
        default_env.clone()
    };

    let tokens: Vec<&str> = text.split_whitespace().collect();

    // Pass 1: Known high-confidence secret/URI token prefixes anywhere in the text.
    for raw_tok in &tokens {
        let tok = raw_tok.trim_matches(|c: char| {
            matches!(c, '"' | '\'' | '`' | ',' | ';' | ')' | '(' | '.' | '!' | '?')
        });
        if tok.len() < 8 || seen_values.contains(tok) {
            continue;
        }
        if let Some(inferred_key) = key_from_known_token(tok) {
            seen_values.insert(tok.to_string());
            out.push(build_parsed_secret(inferred_key, tok.to_string(), &prose_env, 90));
        }
    }

    // Pass 2: Natural language "<label> (password|secret|key|token|url) is <value>"
    const TRIGGERS: &[&str] = &["password", "pass", "secret", "key", "token", "url", "dsn"];
    for i in 0..tokens.len() {
        let word = tokens[i]
            .trim_matches(|c: char| !c.is_alphanumeric() && c != '_')
            .to_ascii_lowercase();
        if !TRIGGERS.contains(&word.as_str()) {
            continue;
        }
        let Some(next) = tokens.get(i + 1) else {
            continue;
        };
        let next_clean = next
            .trim_matches(|c: char| !c.is_alphanumeric() && c != '=' && c != ':')
            .to_ascii_lowercase();
        let val_idx = if matches!(next_clean.as_str(), "is" | "=" | ":" | "->") {
            i + 2
        } else {
            continue;
        };
        let Some(raw_val) = tokens.get(val_idx) else {
            continue;
        };
        let val = raw_val.trim_matches(|c: char| {
            matches!(c, '"' | '\'' | '`' | ',' | ';' | ')' | '(' | '.' | '!' | '?')
        });
        if val.len() < 4 || seen_values.contains(val) {
            continue;
        }
        // Look back 1 word for a qualifier like "redis", "db", "stripe", "smtp", "jwt".
        let prefix = if i >= 1 {
            let prev = tokens[i - 1]
                .trim_matches(|c: char| !c.is_alphanumeric() && c != '_')
                .to_ascii_lowercase();
            if !matches!(
                prev.as_str(),
                "the" | "a" | "an" | "my" | "our" | "new" | "and" | "also" | "for" | "with"
            ) && prev.len() >= 2
            {
                Some(prev)
            } else {
                None
            }
        } else {
            None
        };

        let key = match prefix {
            Some(p) => format!("{}_{}", p.to_ascii_uppercase(), word.to_ascii_uppercase()),
            None => word.to_ascii_uppercase(),
        };
        seen_values.insert(val.to_string());
        out.push(build_parsed_secret(&key, val.to_string(), &prose_env, 78));
    }

    out
}

fn key_from_known_token(tok: &str) -> Option<&'static str> {
    if tok.starts_with("postgres://") || tok.starts_with("postgresql://") || tok.starts_with("mysql://") {
        Some("DATABASE_URL")
    } else if tok.starts_with("redis://") || tok.starts_with("rediss://") {
        Some("REDIS_URL")
    } else if tok.starts_with("sk_live_") || tok.starts_with("sk_test_") {
        Some("STRIPE_SECRET_KEY")
    } else if tok.starts_with("pk_live_") || tok.starts_with("pk_test_") {
        Some("STRIPE_PUBLISHABLE_KEY")
    } else if tok.starts_with("whsec_") {
        Some("STRIPE_WEBHOOK_SECRET")
    } else if tok.starts_with("sk-proj-") {
        Some("OPENAI_API_KEY")
    } else if tok.starts_with("sk-ant-") {
        Some("ANTHROPIC_API_KEY")
    } else if tok.starts_with("ghp_") || tok.starts_with("gho_") {
        Some("GITHUB_TOKEN")
    } else if tok.starts_with("AKIA") && tok.len() >= 16 {
        Some("AWS_ACCESS_KEY_ID")
    } else if tok.starts_with("re_") && tok.len() >= 16 {
        Some("RESEND_API_KEY")
    } else if tok.contains("ingest.sentry.io") {
        Some("SENTRY_DSN")
    } else {
        None
    }
}
