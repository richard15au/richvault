pub mod aead;
pub mod dpapi;
pub mod error;
pub mod kdf;
pub mod memory;
pub mod totp;

pub use aead::{decrypt, encrypt, EncryptedBlob, NONCE_LEN};
pub use dpapi::{
    protect_for_current_user, protect_for_current_user_with_entropy, unprotect_for_current_user,
    unprotect_for_current_user_with_entropy,
};
pub use error::CryptoError;
pub use kdf::{
    derive_dual_master_key, derive_master_key, derive_subkey, format_recovery_key,
    generate_password, parse_recovery_key, KdfParams, KeyCanary, SALT_LEN,
};
pub use memory::{ProtectedKey, KEY_LEN};
pub use totp::{generate_totp, parse_otpauth_uri, ParsedOtpAccount};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip_and_binary_encoding() {
        let key = ProtectedKey::random().unwrap();
        let plaintext = b"DATABASE_URL=postgres://user:pass@localhost/db";
        let aad = b"entries:prod:1";

        let blob = encrypt(&key, plaintext, aad).unwrap();
        let wire = blob.to_bytes();
        let parsed = EncryptedBlob::from_bytes(&wire).unwrap();
        assert_eq!(blob, parsed);

        let recovered = decrypt(&key, &parsed, aad).unwrap();
        assert_eq!(recovered.as_slice(), plaintext);
    }

    #[test]
    fn decrypt_rejects_wrong_key_and_tampered_aad() {
        let key1 = ProtectedKey::random().unwrap();
        let key2 = ProtectedKey::random().unwrap();
        let blob = encrypt(&key1, b"top-secret", b"aad-1").unwrap();

        assert!(matches!(
            decrypt(&key2, &blob, b"aad-1"),
            Err(CryptoError::DecryptionFailed)
        ));
        assert!(matches!(
            decrypt(&key1, &blob, b"aad-2"),
            Err(CryptoError::DecryptionFailed)
        ));
    }

    #[test]
    fn argon2id_kdf_and_canary_verification() {
        let params = KdfParams::fast_for_tests();
        let master1 = derive_master_key(b"correct horse battery staple", &params).unwrap();
        let master2 = derive_master_key(b"correct horse battery staple", &params).unwrap();
        let wrong = derive_master_key(b"wrong passphrase", &params).unwrap();

        let canary = KeyCanary::create(&master1).unwrap();
        canary.verify(&master2).unwrap();
        assert!(matches!(
            canary.verify(&wrong),
            Err(CryptoError::InvalidPassphrase)
        ));
    }

    #[test]
    fn subkey_derivation_is_domain_separated() {
        let master = ProtectedKey::random().unwrap();
        let store_key = derive_subkey(&master, "richvault:store").unwrap();
        let backup_key = derive_subkey(&master, "richvault:backup").unwrap();

        let blob = encrypt(&store_key, b"payload", b"").unwrap();
        assert!(decrypt(&backup_key, &blob, b"").is_err());
        assert_eq!(
            decrypt(&store_key, &blob, b"").unwrap().as_slice(),
            b"payload"
        );
    }

    #[test]
    fn debug_redacts_key_material() {
        let key = ProtectedKey::random().unwrap();
        let dbg = format!("{key:?}");
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn totp_matches_rfc6238_vector_and_otpauth_uri() {
        // RFC 6238 SHA-1 test secret "12345678901234567890" -> Base32: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
        let (code, rem) = generate_totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59).unwrap();
        assert_eq!(code, "287082");
        assert_eq!(rem, 1);

        let uri = "otpauth://totp/GitHub:dev?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub";
        let (code2, _) = generate_totp(uri, 59).unwrap();
        assert_eq!(code2, "287082");

        let parsed = parse_otpauth_uri(uri).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].issuer, "GitHub");
        assert_eq!(parsed[0].account_name, "dev");
        assert_eq!(parsed[0].secret_base32, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    }
}
