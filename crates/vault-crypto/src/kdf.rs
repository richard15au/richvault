use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::aead::{decrypt, encrypt, EncryptedBlob};
use crate::error::CryptoError;
use crate::memory::{ProtectedKey, KEY_LEN};

pub const SALT_LEN: usize = 32;
const CANARY_PLAINTEXT: &[u8] = b"richvault-key-canary-v1";
const CANARY_AAD: &[u8] = b"richvault:canary:v1";

/// Parameters for Argon2id master key derivation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory cost in KiB (default: 65536 = 64 MiB).
    pub memory_kib: u32,
    /// Time cost / iterations (default: 3).
    pub iterations: u32,
    /// Degree of parallelism (default: 4).
    pub parallelism: u32,
    /// Random 256-bit salt.
    pub salt: [u8; SALT_LEN],
}

impl KdfParams {
    /// Generates strong interactive defaults (64 MiB, 3 iterations, 4 lanes, fresh random salt).
    pub fn new_default() -> Self {
        let mut salt = [0u8; SALT_LEN];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        Self {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 4,
            salt,
        }
    }

    /// Lightweight parameters for unit tests only.
    pub fn fast_for_tests() -> Self {
        let mut salt = [0u8; SALT_LEN];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        Self {
            memory_kib: 8_192,
            iterations: 1,
            parallelism: 1,
            salt,
        }
    }
}

/// Derives a 256-bit `ProtectedKey` from a master passphrase using Argon2id.
pub fn derive_master_key(
    passphrase: &[u8],
    params: &KdfParams,
) -> Result<ProtectedKey, CryptoError> {
    let argon_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut output = [0u8; KEY_LEN];
    argon2
        .hash_password_into(passphrase, &params.salt, &mut output)
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;

    ProtectedKey::new(output)
}

/// Derives a 256-bit `ProtectedKey` from TWO independent master passphrases using
/// two separate Argon2id derivations combined with a domain-separated BLAKE3 KDF.
/// Compromising either passphrase alone reveals zero information about the master key.
pub fn derive_dual_master_key(
    passphrase_1: &[u8],
    params_1: &KdfParams,
    passphrase_2: &[u8],
    params_2: &KdfParams,
) -> Result<ProtectedKey, CryptoError> {
    let key_1 = derive_master_key(passphrase_1, params_1)?;
    let key_2 = derive_master_key(passphrase_2, params_2)?;

    let mut combined = [0u8; KEY_LEN * 2];
    key_1.with_key(|k1| combined[..KEY_LEN].copy_from_slice(k1))?;
    key_2.with_key(|k2| combined[KEY_LEN..].copy_from_slice(k2))?;

    let derived = blake3::derive_key("richvault v1 dual-master-key combiner", &combined);
    combined.zeroize();
    ProtectedKey::new(derived)
}

/// Generates a cryptographically strong random password of `length` characters
/// using `OsRng` with rejection sampling (no modulo bias).
pub fn generate_password(length: usize, include_symbols: bool) -> String {
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const DIGITS: &[u8] = b"23456789";
    const SYMBOLS: &[u8] = b"!@#$%^&*-_=+?";

    let mut alphabet = Vec::with_capacity(LOWER.len() + UPPER.len() + DIGITS.len() + SYMBOLS.len());
    alphabet.extend_from_slice(LOWER);
    alphabet.extend_from_slice(UPPER);
    alphabet.extend_from_slice(DIGITS);
    if include_symbols {
        alphabet.extend_from_slice(SYMBOLS);
    }

    let len = length.clamp(8, 128);
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 64];
    let max_valid = (256 / alphabet.len()) * alphabet.len();

    while out.len() < len {
        rand::rngs::OsRng.fill_bytes(&mut buf);
        for &b in &buf {
            if (b as usize) < max_valid {
                out.push(alphabet[(b as usize) % alphabet.len()] as char);
                if out.len() == len {
                    break;
                }
            }
        }
    }
    out
}

/// Formats a 32-byte key as a human-readable Emergency Recovery Key:
/// `RVK-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX` (64 hex chars in 8 groups of 8).
pub fn format_recovery_key(key: &ProtectedKey) -> Result<String, CryptoError> {
    let hex_str = key.with_key(|raw| {
        let mut s = String::with_capacity(64);
        for b in raw {
            s.push_str(&format!("{b:02X}"));
        }
        s
    })?;
    let groups: Vec<&str> = hex_str
        .as_bytes()
        .chunks(8)
        .map(|c| std::str::from_utf8(c).unwrap_or_default())
        .collect();
    Ok(format!("RVK-{}", groups.join("-")))
}

/// Parses an Emergency Recovery Key (`RVK-XXXX-...`) back into a 256-bit `ProtectedKey`.
pub fn parse_recovery_key(input: &str) -> Result<ProtectedKey, CryptoError> {
    let cleaned: String = input
        .trim()
        .strip_prefix("RVK-")
        .or_else(|| input.trim().strip_prefix("rvk-"))
        .unwrap_or(input.trim())
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();

    if cleaned.len() != KEY_LEN * 2 {
        return Err(CryptoError::InvalidFormat(
            "Recovery Key must be 64 hex characters (RVK-XXXXXXXX-...)".into(),
        ));
    }

    let mut raw = [0u8; KEY_LEN];
    for (i, chunk) in cleaned.as_bytes().chunks(2).enumerate() {
        let s = std::str::from_utf8(chunk)
            .map_err(|_| CryptoError::InvalidFormat("invalid UTF-8 in recovery key".into()))?;
        raw[i] = u8::from_str_radix(s, 16)
            .map_err(|_| CryptoError::InvalidFormat("invalid hex in recovery key".into()))?;
    }
    ProtectedKey::new(raw)
}

/// Derives a domain-separated 256-bit subkey from a master key using BLAKE3 KDF mode.
pub fn derive_subkey(master: &ProtectedKey, context: &str) -> Result<ProtectedKey, CryptoError> {
    let mut derived = [0u8; KEY_LEN];
    master.with_key(|k| {
        let sub = blake3::derive_key(context, k);
        derived.copy_from_slice(&sub);
    })?;
    ProtectedKey::new(derived)
}

/// Encrypted verification token stored in vault metadata to check passphrases
/// without ever storing the master key or a password hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyCanary {
    pub blob: EncryptedBlob,
}

impl KeyCanary {
    pub fn create(master: &ProtectedKey) -> Result<Self, CryptoError> {
        let canary_key = derive_subkey(master, "richvault v1 canary subkey")?;
        let blob = encrypt(&canary_key, CANARY_PLAINTEXT, CANARY_AAD)?;
        Ok(Self { blob })
    }

    pub fn verify(&self, master: &ProtectedKey) -> Result<(), CryptoError> {
        let canary_key = derive_subkey(master, "richvault v1 canary subkey")?;
        let plain = decrypt(&canary_key, &self.blob, CANARY_AAD)
            .map_err(|_| CryptoError::InvalidPassphrase)?;
        if plain.as_slice() == CANARY_PLAINTEXT {
            Ok(())
        } else {
            Err(CryptoError::InvalidPassphrase)
        }
    }
}
