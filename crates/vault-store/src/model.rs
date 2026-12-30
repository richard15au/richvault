use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use vault_crypto::{EncryptedBlob, KdfParams, KeyCanary};
use zeroize::Zeroize;

pub const VAULT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Environment {
    Development,
    Preview,
    Production,
    Custom(String),
}

impl Environment {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Development => "Development",
            Self::Preview => "Preview",
            Self::Production => "Production",
            Self::Custom(s) => s.as_str(),
        }
    }

    pub fn standard_variants() -> [Environment; 3] {
        [
            Environment::Development,
            Environment::Preview,
            Environment::Production,
        ]
    }
}

impl fmt::Display for Environment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultHeader {
    pub schema_version: u32,
    pub kdf_params: KdfParams,
    /// When `Some`, the vault requires TWO independent master passphrases (dual-key Argon2id).
    #[serde(default)]
    pub secondary_kdf_params: Option<KdfParams>,
    /// Optional 256-bit Emergency Recovery Key wrapping the master key (100% zero-knowledge).
    #[serde(default)]
    pub recovery_wrapped_key: Option<EncryptedBlob>,
    pub canary: KeyCanary,
    pub created_at: DateTime<Utc>,
}

/// Full decrypted secret entry stored encrypted inside redb.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretEntry {
    pub id: String,
    pub project: String,
    pub environment: Environment,
    pub key: String,
    pub value: String,
    pub notes: String,
    pub tags: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub version: u64,
    /// When `Some`, the entry is in the soft-delete Trash.
    pub deleted_at: Option<DateTime<Utc>>,
}

impl SecretEntry {
    pub fn is_deleted(&self) -> bool {
        self.deleted_at.is_some()
    }

    /// Wipes sensitive secret material in memory before dropping.
    pub fn zeroize_secrets(&mut self) {
        self.value.zeroize();
        self.notes.zeroize();
    }

    /// Projects this entry into a metadata-only struct that NEVER exposes raw secret values.
    pub fn to_metadata(&self) -> SecretMetadata {
        SecretMetadata {
            id: self.id.clone(),
            project: self.project.clone(),
            environment: self.environment.clone(),
            key: self.key.clone(),
            tags: self.tags.clone(),
            has_notes: !self.notes.trim().is_empty(),
            value_len: self.value.len(),
            masked_hint: mask_secret_hint(&self.value),
            created_at: self.created_at,
            updated_at: self.updated_at,
            version: self.version,
            is_deleted: self.is_deleted(),
        }
    }
}

/// Immutable historical revision of a secret entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretVersion {
    pub entry_id: String,
    pub version: u64,
    pub project: String,
    pub environment: Environment,
    pub key: String,
    pub value: String,
    pub notes: String,
    pub tags: Vec<String>,
    pub saved_at: DateTime<Utc>,
    pub change_note: String,
}

/// Metadata-only projection safe to pass to local LLM tools.
/// Contains NO plaintext secret value.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretMetadata {
    pub id: String,
    pub project: String,
    pub environment: Environment,
    pub key: String,
    pub tags: Vec<String>,
    pub has_notes: bool,
    pub value_len: usize,
    pub masked_hint: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub version: u64,
    pub is_deleted: bool,
}

/// Input payload for creating a new secret.
#[derive(Debug, Clone)]
pub struct NewSecret {
    pub project: String,
    pub environment: Environment,
    pub key: String,
    pub value: String,
    pub notes: String,
    pub tags: Vec<String>,
}

/// Input payload for updating an existing secret.
#[derive(Debug, Clone)]
pub struct SecretUpdate {
    pub project: String,
    pub environment: Environment,
    pub key: String,
    pub value: String,
    pub notes: String,
    pub tags: Vec<String>,
    pub change_note: String,
}

/// Encrypted website / app account login stored in `redb`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountEntry {
    pub id: String,
    pub service: String,
    pub username: String,
    pub password: String,
    pub url: String,
    #[serde(default)]
    pub totp_secret: String,
    pub notes: String,
    pub tags: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

impl AccountEntry {
    pub fn is_deleted(&self) -> bool {
        self.deleted_at.is_some()
    }

    /// Wipes sensitive password, TOTP secret, and notes in memory before dropping.
    pub fn zeroize_secrets(&mut self) {
        self.password.zeroize();
        self.totp_secret.zeroize();
        self.notes.zeroize();
    }
}

#[derive(Debug, Clone)]
pub struct NewAccount {
    pub service: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub totp_secret: String,
    pub notes: String,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AccountUpdate {
    pub service: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub totp_secret: String,
    pub notes: String,
    pub tags: Vec<String>,
}

/// Returns a safe non-sensitive shape hint (e.g. `•••• (32 chars)` or `sk_•••• (48 chars)`).
/// Never reveals more than a non-secret prefix when obvious and long enough.
pub fn mask_secret_hint(value: &str) -> String {
    let len = value.len();
    if len == 0 {
        return "(empty)".to_string();
    }
    if len >= 16 {
        if let Some(prefix) = value.get(..3) {
            if prefix
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                return format!("{prefix}•••••••• ({len} chars)");
            }
        }
    }
    format!("•••••••• ({len} chars)")
}
