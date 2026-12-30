pub mod backup;
pub mod csv_import;
pub mod error;
pub mod model;
pub mod store;

pub use backup::{BackupInfo, BackupManager, PortableBackupHeader};
pub use csv_import::{parse_accounts_csv, CsvImportResult, CsvSourceFormat};
pub use error::StoreError;
pub use model::{
    mask_secret_hint, AccountEntry, AccountUpdate, Environment, NewAccount, NewSecret,
    SecretEntry, SecretMetadata, SecretUpdate, SecretVersion, VaultHeader, VAULT_SCHEMA_VERSION,
};
pub use store::{ExportFormat, VaultStore};

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use vault_crypto::KdfParams;

    #[test]
    fn crud_acid_persistence_and_wrong_passphrase_rejection() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.redb");

        {
            let store =
                VaultStore::create(&db_path, b"master-pass", KdfParams::fast_for_tests()).unwrap();
            let created = store
                .create_secret(NewSecret {
                    project: "web-app".into(),
                    environment: Environment::Production,
                    key: "STRIPE_SECRET_KEY".into(),
                    value: "sk_live_supersecret123456".into(),
                    notes: "Billing".into(),
                    tags: vec!["stripe".into(), "payments".into()],
                })
                .unwrap();
            assert_eq!(created.version, 1);
        }

        // Wrong passphrase must fail.
        assert!(VaultStore::open(&db_path, b"wrong-pass").is_err());

        // Reopen with right passphrase and verify persistence.
        let store = VaultStore::open(&db_path, b"master-pass").unwrap();
        let active = store.list_active().unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].key, "STRIPE_SECRET_KEY");
        assert_eq!(active[0].value, "sk_live_supersecret123456");

        // Metadata projection must never contain plaintext value.
        let meta = store.list_metadata().unwrap();
        let meta_json = serde_json::to_string(&meta).unwrap();
        assert!(!meta_json.contains("supersecret123456"));
    }

    #[test]
    fn soft_delete_trash_restore_and_purge() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.redb");
        let store = VaultStore::create(&db_path, b"pw", KdfParams::fast_for_tests()).unwrap();

        let entry = store
            .create_secret(NewSecret {
                project: "api".into(),
                environment: Environment::Development,
                key: "DATABASE_URL".into(),
                value: "postgres://localhost/dev".into(),
                notes: String::new(),
                tags: vec![],
            })
            .unwrap();

        store.soft_delete(&entry.id).unwrap();
        assert!(store.list_active().unwrap().is_empty());
        assert_eq!(store.list_trash().unwrap().len(), 1);

        store.restore_from_trash(&entry.id).unwrap();
        assert_eq!(store.list_active().unwrap().len(), 1);
        assert!(store.list_trash().unwrap().is_empty());

        store.soft_delete(&entry.id).unwrap();
        let purged = store.empty_trash().unwrap();
        assert_eq!(purged, 1);
        assert!(store.list_trash().unwrap().is_empty());
        assert!(store.get_secret(&entry.id).is_err());
    }

    #[test]
    fn version_history_and_rollback() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.redb");
        let store = VaultStore::create(&db_path, b"pw", KdfParams::fast_for_tests()).unwrap();

        let entry = store
            .create_secret(NewSecret {
                project: "api".into(),
                environment: Environment::Production,
                key: "JWT_SECRET".into(),
                value: "v1-secret".into(),
                notes: String::new(),
                tags: vec!["auth".into()],
            })
            .unwrap();

        store
            .update_secret(
                &entry.id,
                SecretUpdate {
                    project: "api".into(),
                    environment: Environment::Production,
                    key: "JWT_SECRET".into(),
                    value: "v2-rotated".into(),
                    notes: "Rotated Q4".into(),
                    tags: vec!["auth".into()],
                    change_note: "Quarterly rotation".into(),
                },
            )
            .unwrap();

        let versions = store.list_versions(&entry.id).unwrap();
        assert_eq!(versions.len(), 2);
        assert_eq!(versions[0].version, 2);
        assert_eq!(versions[1].version, 1);

        let rolled = store.rollback_to_version(&entry.id, 1).unwrap();
        assert_eq!(rolled.version, 3);
        assert_eq!(rolled.value, "v1-secret");
        assert_eq!(store.list_versions(&entry.id).unwrap().len(), 3);
    }

    #[test]
    fn rolling_encrypted_backups_prune_and_restore() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.redb");
        let backup_dir = dir.path().join("backups");
        let store = VaultStore::create(&db_path, b"pw", KdfParams::fast_for_tests()).unwrap();

        let entry = store
            .create_secret(NewSecret {
                project: "core".into(),
                environment: Environment::Production,
                key: "OPENAI_API_KEY".into(),
                value: "sk-proj-secret999".into(),
                notes: String::new(),
                tags: vec!["ai".into()],
            })
            .unwrap();

        let manager = BackupManager::new(&backup_dir, 2);
        let b1 = manager.create_backup(&store).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let _b2 = manager.create_backup(&store).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let b3 = manager.create_backup(&store).unwrap();

        // Retention limit = 2, so oldest backup was pruned.
        let list = manager.list_backups().unwrap();
        assert_eq!(list.len(), 2);
        assert!(!b1.path.exists());

        // Delete the secret and restore from latest backup.
        store.purge_entry(&entry.id).unwrap();
        assert!(store.list_active().unwrap().is_empty());

        let restored_count = manager.restore_backup(&store, &b3.path).unwrap();
        assert_eq!(restored_count, 1);
        let active = store.list_active().unwrap();
        assert_eq!(active[0].value, "sk-proj-secret999");
    }

    #[test]
    fn dual_master_password_and_account_logins_crud() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("dual.redb");

        {
            let mut store =
                VaultStore::create(&db_path, b"first-pass", KdfParams::fast_for_tests()).unwrap();
            assert!(!store.has_dual_passphrase());
            store
                .create_account(NewAccount {
                    service: "GitHub".into(),
                    username: "richard@example.com".into(),
                    password: "super-strong-gh-pass".into(),
                    url: "https://github.com".into(),
                    totp_secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into(),
                    notes: "2FA enabled".into(),
                    tags: vec!["dev".into()],
                })
                .unwrap();

            // Upgrade existing vault to 2 independent master passwords atomically.
            store
                .upgrade_to_dual_passphrase(
                    b"master-one",
                    b"master-two",
                    KdfParams::fast_for_tests(),
                    KdfParams::fast_for_tests(),
                )
                .unwrap();
            assert!(store.has_dual_passphrase());
        }

        assert!(VaultStore::is_dual_passphrase(&db_path).unwrap());
        // Single password or wrong second password must fail.
        assert!(VaultStore::open(&db_path, b"master-one").is_err());
        assert!(VaultStore::open_dual(&db_path, b"master-one", b"wrong-two").is_err());

        // Both correct master passwords unlock and decrypt accounts intact.
        let store = VaultStore::open_dual(&db_path, b"master-one", b"master-two").unwrap();
        let accts = store.list_active_accounts().unwrap();
        assert_eq!(accts.len(), 1);
        assert_eq!(accts[0].service, "GitHub");
        assert_eq!(accts[0].password, "super-strong-gh-pass");

        // Portable backup created on PC A can be restored onto a brand-new vault on PC B
        // using only the backup file + the two master passwords!
        let gdrive_dir = dir.path().join("google-drive-sync");
        let bmgr = BackupManager::new(&gdrive_dir, 5);
        let backup = bmgr.create_backup(&store).unwrap();
        let header = BackupManager::inspect_portable_backup(&backup.path).unwrap();
        assert!(header.requires_dual_passphrase);

        let new_pc_db = dir.path().join("new-laptop.redb");
        let new_store =
            VaultStore::create(&new_pc_db, b"fresh-laptop-pw", KdfParams::fast_for_tests())
                .unwrap();
        let imported = BackupManager::restore_portable_with_passphrases(
            &new_store,
            &backup.path,
            b"master-one",
            Some(b"master-two"),
        )
        .unwrap();
        assert_eq!(imported, 1);
        assert_eq!(new_store.list_active_accounts().unwrap()[0].service, "GitHub");
    }

    #[test]
    fn imports_chrome_and_bitwarden_csv_with_totp() {
        let chrome_csv = "name,url,username,password,note\nGitHub,https://github.com,dev@example.com,\"p@ss,word\",Main account\n";
        let res = parse_accounts_csv(chrome_csv);
        assert_eq!(res.format, CsvSourceFormat::ChromeOrEdge);
        assert_eq!(res.accounts.len(), 1);
        assert_eq!(res.accounts[0].password, "p@ss,word");

        let bw_csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nWork,,login,AWS,Root,,,https://aws.amazon.com,admin@co.io,aws_pw,JBSWY3DPEHPK3PXP\n,,note,MyNote,text,,,,,,\n";
        let bw = parse_accounts_csv(bw_csv);
        assert_eq!(bw.format, CsvSourceFormat::Bitwarden);
        assert_eq!(bw.accounts.len(), 1);
        assert_eq!(bw.skipped_rows, 1);
        assert_eq!(bw.accounts[0].totp_secret, "JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn forensic_raw_disk_zero_plaintext_leak_and_tamper_detection() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("forensic.redb");
        let backup_dir = dir.path().join("backups");

        let needles = [
            "SUPER_SECRET_STRIPE_KEY",
            "sk_live_FORENSIC_CANARY_999888",
            "richard.forensic@example.com",
            "ACCOUNT_PASS_CANARY_777",
            "JBSWY3DPEHPK3PXP",
            "master-alpha-secret",
            "master-beta-secret",
        ];

        let backup_path = {
            let store = VaultStore::create_dual(
                &db_path,
                b"master-alpha-secret",
                b"master-beta-secret",
                KdfParams::fast_for_tests(),
                KdfParams::fast_for_tests(),
            )
            .unwrap();

            store
                .create_secret(NewSecret {
                    project: "forensic-proj".into(),
                    environment: Environment::Production,
                    key: "SUPER_SECRET_STRIPE_KEY".into(),
                    value: "sk_live_FORENSIC_CANARY_999888".into(),
                    notes: "Sensitive billing key".into(),
                    tags: vec!["payments".into()],
                })
                .unwrap();

            store
                .create_account(NewAccount {
                    service: "ForensicBank".into(),
                    username: "richard.forensic@example.com".into(),
                    password: "ACCOUNT_PASS_CANARY_777".into(),
                    url: "https://bank.example.com".into(),
                    totp_secret: "JBSWY3DPEHPK3PXP".into(),
                    notes: "2FA enabled".into(),
                    tags: vec!["banking".into()],
                })
                .unwrap();

            BackupManager::new(&backup_dir, 5)
                .create_backup(&store)
                .unwrap()
                .path
        };

        // 1. Scan raw bytes of both vault.redb and .rvbak on disk: ZERO plaintext leaks allowed.
        let raw_db = std::fs::read(&db_path).unwrap();
        let raw_bak = std::fs::read(&backup_path).unwrap();
        for needle in needles {
            assert!(
                !raw_db.windows(needle.len()).any(|w| w == needle.as_bytes()),
                "LEAK DETECTED in raw vault.redb: {needle}"
            );
            assert!(
                !raw_bak.windows(needle.len()).any(|w| w == needle.as_bytes()),
                "LEAK DETECTED in raw .rvbak: {needle}"
            );
        }

        // 2. Flip 1 byte in the .rvbak ciphertext -> Poly1305 AEAD must reject tampering!
        let mut tampered = raw_bak.clone();
        let pos = tampered.len() - 10;
        tampered[pos] ^= 0x01;
        let tampered_path = dir.path().join("tampered.rvbak");
        std::fs::write(&tampered_path, &tampered).unwrap();

        let store =
            VaultStore::open_dual(&db_path, b"master-alpha-secret", b"master-beta-secret").unwrap();
        let bmgr = BackupManager::new(&backup_dir, 5);
        assert!(bmgr.restore_backup(&store, &tampered_path).is_err());

        // 3. PIN-bound Windows Hello key rejects wrong PIN and unlocks with right PIN.
        let hello_file = dir.path().join("hello.dpapi");
        store
            .enroll_hello_key_with_pin(&hello_file, b"849201", KdfParams::fast_for_tests())
            .unwrap();
        drop(store);
        assert!(VaultStore::hello_key_requires_pin(&hello_file));
        assert!(VaultStore::open_with_hello_pin(&db_path, &hello_file, b"000000").is_err());
        let unlocked_pin =
            VaultStore::open_with_hello_pin(&db_path, &hello_file, b"849201").unwrap();
        assert_eq!(unlocked_pin.list_active().unwrap().len(), 1);

        // 4. Emergency Recovery Key recovers vault even without master passwords.
        let rvk = unlocked_pin.generate_recovery_key().unwrap();
        drop(unlocked_pin);
        assert!(rvk.starts_with("RVK-"));
        assert!(VaultStore::has_recovery_key(&db_path).unwrap());
        assert!(VaultStore::open_with_recovery_key(&db_path, "RVK-00000000-00000000-00000000-00000000-00000000-00000000-00000000-00000000").is_err());
        let recovered = VaultStore::open_with_recovery_key(&db_path, &rvk).unwrap();
        assert_eq!(recovered.list_active_accounts().unwrap()[0].service, "ForensicBank");
    }
}
