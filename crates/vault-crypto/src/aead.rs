use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::memory::ProtectedKey;

pub const NONCE_LEN: usize = 24;
const MAGIC_V1: [u8; 4] = *b"RV01";

/// Authenticated ciphertext produced by XChaCha20-Poly1305.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedBlob {
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl EncryptedBlob {
    /// Serializes into a compact binary envelope: `RV01 || 24-byte nonce || ciphertext`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + NONCE_LEN + self.ciphertext.len());
        out.extend_from_slice(&MAGIC_V1);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Parses a binary envelope produced by `to_bytes`.
    pub fn from_bytes(data: &[u8]) -> Result<Self, CryptoError> {
        if data.len() < 4 + NONCE_LEN + 16 {
            return Err(CryptoError::InvalidFormat("blob too short".into()));
        }
        if data[..4] != MAGIC_V1 {
            return Err(CryptoError::InvalidFormat("unknown magic header".into()));
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&data[4..4 + NONCE_LEN]);
        let ciphertext = data[4 + NONCE_LEN..].to_vec();
        Ok(Self { nonce, ciphertext })
    }
}

/// Encrypts `plaintext` with XChaCha20-Poly1305 using a fresh random 192-bit nonce
/// and binds `aad` (Associated Authenticated Data) to the Poly1305 tag.
pub fn encrypt(
    key: &ProtectedKey,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<EncryptedBlob, CryptoError> {
    let mut nonce = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce);

    let ciphertext = key.with_key(|raw_key| {
        let cipher = XChaCha20Poly1305::new(raw_key.into());
        let xnonce = XNonce::from_slice(&nonce);
        cipher
            .encrypt(
                xnonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::EncryptionFailed)
    })??;

    Ok(EncryptedBlob { nonce, ciphertext })
}

/// Decrypts an `EncryptedBlob` and returns the plaintext wrapped in `Zeroizing<Vec<u8>>`
/// so it is wiped from memory on drop.
pub fn decrypt(
    key: &ProtectedKey,
    blob: &EncryptedBlob,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let plaintext = key.with_key(|raw_key| {
        let cipher = XChaCha20Poly1305::new(raw_key.into());
        let xnonce = XNonce::from_slice(&blob.nonce);
        cipher
            .decrypt(
                xnonce,
                Payload {
                    msg: blob.ciphertext.as_slice(),
                    aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)
    })??;

    Ok(Zeroizing::new(plaintext))
}
