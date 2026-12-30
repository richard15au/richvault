use thiserror::Error;
use vault_crypto::CryptoError;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("database error: {0}")]
    Database(String),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("vault not initialized at path")]
    NotInitialized,

    #[error("secret entry not found: {0}")]
    NotFound(String),

    #[error("version {version} not found for entry {entry_id}")]
    VersionNotFound { entry_id: String, version: u64 },

    #[error("invalid backup file: {0}")]
    InvalidBackup(String),
}
