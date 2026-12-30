use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("key derivation failed: {0}")]
    KdfFailed(String),

    #[error("encryption failed")]
    EncryptionFailed,

    #[error("decryption failed: invalid key, corrupted ciphertext, or AAD mismatch")]
    DecryptionFailed,

    #[error("invalid encrypted blob format: {0}")]
    InvalidFormat(String),

    #[error("memory protection failed: {0}")]
    MemoryProtection(String),

    #[error("key verification failed: incorrect passphrase")]
    InvalidPassphrase,
}
