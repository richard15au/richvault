use std::path::{Path, PathBuf};

use chrono::Utc;
use redb::{Database, ReadableTable, TableDefinition};
use uuid::Uuid;
use vault_crypto::{
    decrypt, derive_dual_master_key, derive_master_key, derive_subkey, encrypt,
    format_recovery_key, parse_recovery_key, protect_for_current_user,
    protect_for_current_user_with_entropy, unprotect_for_current_user,
    unprotect_for_current_user_with_entropy, EncryptedBlob, KdfParams, KeyCanary, ProtectedKey,
    KEY_LEN,
};

use crate::error::StoreError;
use crate::model::{
    AccountEntry, AccountUpdate, Environment, NewAccount, NewSecret, SecretEntry, SecretMetadata,
    SecretUpdate, SecretVersion, VaultHeader, VAULT_SCHEMA_VERSION,
};

const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const ENTRIES_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("entries");
const VERSIONS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("versions");
const ACCOUNTS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("accounts");

const HEADER_KEY: &str = "vault_header";
const STORE_KEY_CONTEXT: &str = "richvault v1 redb store key";
const BACKUP_KEY_CONTEXT: &str = "richvault v1 rolling backup key";
const RECOVERY_KEY_CONTEXT: &str = "richvault v1 recovery wrap key";
const RECOVERY_AAD: &[u8] = b"richvault:recovery-key:v1";
const HELLO_PIN_MAGIC: &[u8; 4] = b"RVHL";
const HELLO_PIN_AAD: &[u8] = b"richvault:hello-pin:v1";

#[derive(serde::Serialize, serde::Deserialize)]
struct HelloPinEnvelope {
    pin_kdf: KdfParams,
    dpapi_blob: Vec<u8>,
}

pub(crate) type VaultSnapshot = (Vec<SecretEntry>, Vec<SecretVersion>, Vec<AccountEntry>);

/// ACID encrypted secret store backed by `redb`.
pub struct VaultStore {
    path: PathBuf,
    db: Database,
    dual_passphrase: bool,
    master_key: ProtectedKey,
    store_key: ProtectedKey,
    backup_key: ProtectedKey,
}

impl VaultStore {
    /// Checks whether a vault database file exists on disk.
    pub fn exists(path: impl AsRef<Path>) -> bool {
        path.as_ref().exists()
    }

    /// Inspects an existing vault's unencrypted header to check whether it uses Dual Master Passwords.
    pub fn is_dual_passphrase(path: impl AsRef<Path>) -> Result<bool, StoreError> {
        let path = path.as_ref();
        if !path.exists() {
            return Err(StoreError::NotInitialized);
        }
        let db = Database::open(path).map_err(|e| StoreError::Database(e.to_string()))?;
        let header = Self::read_header(&db)?;
        Ok(header.secondary_kdf_params.is_some())
    }

    pub fn has_dual_passphrase(&self) -> bool {
        self.dual_passphrase
    }

    /// Creates a brand new encrypted vault at `path` with a single master passphrase.
    pub fn create(
        path: impl AsRef<Path>,
        passphrase: &[u8],
        kdf_params: KdfParams,
    ) -> Result<Self, StoreError> {
        let master_key = derive_master_key(passphrase, &kdf_params)?;
        Self::create_with_header(path, master_key, kdf_params, None)
    }

    /// Creates a brand new encrypted vault protected by TWO independent master passphrases.
    pub fn create_dual(
        path: impl AsRef<Path>,
        passphrase_1: &[u8],
        passphrase_2: &[u8],
        kdf_params_1: KdfParams,
        kdf_params_2: KdfParams,
    ) -> Result<Self, StoreError> {
        let master_key =
            derive_dual_master_key(passphrase_1, &kdf_params_1, passphrase_2, &kdf_params_2)?;
        Self::create_with_header(path, master_key, kdf_params_1, Some(kdf_params_2))
    }

    fn create_with_header(
        path: impl AsRef<Path>,
        master_key: ProtectedKey,
        kdf_params: KdfParams,
        secondary_kdf_params: Option<KdfParams>,
    ) -> Result<Self, StoreError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let canary = KeyCanary::create(&master_key)?;
        let store_key = derive_subkey(&master_key, STORE_KEY_CONTEXT)?;
        let backup_key = derive_subkey(&master_key, BACKUP_KEY_CONTEXT)?;
        let dual_passphrase = secondary_kdf_params.is_some();

        let db = Database::create(&path).map_err(|e| StoreError::Database(e.to_string()))?;

        let header = VaultHeader {
            schema_version: VAULT_SCHEMA_VERSION,
            kdf_params,
            secondary_kdf_params,
            recovery_wrapped_key: None,
            canary,
            created_at: Utc::now(),
        };
        let header_bytes = serde_json::to_vec(&header)?;

        let write_txn = db
            .begin_write()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        {
            let mut meta = write_txn
                .open_table(META_TABLE)
                .map_err(|e| StoreError::Database(e.to_string()))?;
            meta.insert(HEADER_KEY, header_bytes.as_slice())
                .map_err(|e| StoreError::Database(e.to_string()))?;

            // Initialize tables so reads always succeed on an empty vault.
            let _ = write_txn
                .open_table(ENTRIES_TABLE)
                .map_err(|e| StoreError::Database(e.to_string()))?;
            let _ = write_txn
                .open_table(VERSIONS_TABLE)
                .map_err(|e| StoreError::Database(e.to_string()))?;
            let _ = write_txn
                .open_table(ACCOUNTS_TABLE)
                .map_err(|e| StoreError::Database(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| StoreError::Database(e.to_string()))?;

        Ok(Self {
            path,
            db,
            dual_passphrase,
            master_key,
            store_key,
            backup_key,
        })
    }

    fn read_header(db: &Database) -> Result<VaultHeader, StoreError> {
        let read_txn = db
            .begin_read()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        let meta = read_txn
            .open_table(META_TABLE)
            .map_err(|e| StoreError::Database(e.to_string()))?;
        let header_val = meta
            .get(HEADER_KEY)
            .map_err(|e| StoreError::Database(e.to_string()))?
            .ok_or(StoreError::NotInitialized)?;
        Ok(serde_json::from_slice(header_val.value())?)
    }

    /// Opens an existing single-passphrase vault and verifies the passphrase against the canary.
    pub fn open(path: impl AsRef<Path>, passphrase: &[u8]) -> Result<Self, StoreError> {
        let path = path.as_ref().to_path_buf();
        if !path.exists() {
            return Err(StoreError::NotInitialized);
        }

        let db = Database::open(&path).map_err(|e| StoreError::Database(e.to_string()))?;
        let header = Self::read_header(&db)?;
        if header.secondary_kdf_params.is_some() {
            return Err(StoreError::Crypto(
                vault_crypto::CryptoError::InvalidPassphrase,
            ));
        }

        let master_key = derive_master_key(passphrase, &header.kdf_params)?;
        Self::finish_open(path, db, header, master_key)
    }

    /// Opens an existing Dual Master Password vault using both independent passphrases.
    pub fn open_dual(
        path: impl AsRef<Path>,
        passphrase_1: &[u8],
        passphrase_2: &[u8],
    ) -> Result<Self, StoreError> {
        let path = path.as_ref().to_path_buf();
        if !path.exists() {
            return Err(StoreError::NotInitialized);
        }

        let db = Database::open(&path).map_err(|e| StoreError::Database(e.to_string()))?;
        let header = Self::read_header(&db)?;
        let Some(ref kdf2) = header.secondary_kdf_params else {
            return Err(StoreError::Crypto(
                vault_crypto::CryptoError::InvalidPassphrase,
            ));
        };

        let master_key =
            derive_dual_master_key(passphrase_1, &header.kdf_params, passphrase_2, kdf2)?;
        Self::finish_open(path, db, header, master_key)
    }

    /// Opens an existing vault using a pre-derived `ProtectedKey` (e.g. unsealed via Windows Hello + DPAPI).
    pub fn open_with_master_key(
        path: impl AsRef<Path>,
        master_key: ProtectedKey,
    ) -> Result<Self, StoreError> {
        let path = path.as_ref().to_path_buf();
        if !path.exists() {
            return Err(StoreError::NotInitialized);
        }

        let db = Database::open(&path).map_err(|e| StoreError::Database(e.to_string()))?;
        let header = Self::read_header(&db)?;
        Self::finish_open(path, db, header, master_key)
    }

    fn finish_open(
        path: PathBuf,
        db: Database,
        header: VaultHeader,
        master_key: ProtectedKey,
    ) -> Result<Self, StoreError> {
        header.canary.verify(&master_key)?;
        let store_key = derive_subkey(&master_key, STORE_KEY_CONTEXT)?;
        let backup_key = derive_subkey(&master_key, BACKUP_KEY_CONTEXT)?;
        let dual_passphrase = header.secondary_kdf_params.is_some();
        Ok(Self {
            path,
            db,
            dual_passphrase,
            master_key,
            store_key,
            backup_key,
        })
    }

    /// Atomically upgrades (or rotates) this vault to Dual Master Passwords by re-encrypting
    /// all secrets, versions, accounts, and header in a single ACID transaction.
    pub fn upgrade_to_dual_passphrase(
        &mut self,
        passphrase_1: &[u8],
        passphrase_2: &[u8],
        kdf_params_1: KdfParams,
        kdf_params_2: KdfParams,
    ) -> Result<(), StoreError> {
        let (entries_all, versions_all, accounts_all) = self.export_all_snapshot()?;

        let new_master =
            derive_dual_master_key(passphrase_1, &kdf_params_1, passphrase_2, &kdf_params_2)?;
        let new_canary = KeyCanary::create(&new_master)?;
        let new_store_key = derive_subkey(&new_master, STORE_KEY_CONTEXT)?;
        let new_backup_key = derive_subkey(&new_master, BACKUP_KEY_CONTEXT)?;

        let new_header = VaultHeader {
            schema_version: VAULT_SCHEMA_VERSION,
            kdf_params: kdf_params_1,
            secondary_kdf_params: Some(kdf_params_2),
            recovery_wrapped_key: None,
            canary: new_canary,
            created_at: Utc::now(),
        };
        let header_bytes = serde_json::to_vec(&new_header)?;

        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        {
            let mut meta = write_txn
                .open_table(META_TABLE)
                .map_err(|e| StoreError::Database(e.to_string()))?;
            meta.insert(HEADER_KEY, header_bytes.as_slice())
                .map_err(|e| StoreError::Database(e.to_string()))?;

            let mut entries_tbl = write_txn
                .open_table(ENTRIES_TABLE)
                .map_err(|e| StoreError::Database(e.to_string()))?;
            for entry in &entries_all {
                let json = serde_json::to_vec(entry)?;
                let aad = format!("entries:{}", entry.id);
                let blob = encrypt(&new_store_key, &json, aad.as_bytes())?.to_bytes();
                entries_tbl
                    .insert(entry.id.as_str(), blob.as_slice())
                    .map_err(|e| StoreError::Database(e.to_string()))?;
            }

            let mut versions_tbl = write_txn
                .open_table(VERSIONS_TABLE)
                .map_err(|e| StoreError::Database(e.to_string()))?;
            for ver in &versions_all {
                let vk = version_storage_key(&ver.entry_id, ver.version);
                let json = serde_json::to_vec(ver)?;
                let aad = format!("versions:{vk}");
                let blob = encrypt(&new_store_key, &json, aad.as_bytes())?.to_bytes();
                versions_tbl
                    .insert(vk.as_str(), blob.as_slice())
                    .map_err(|e| StoreError::Database(e.to_string()))?;
            }

            let mut accounts_tbl = write_txn
                .open_table(ACCOUNTS_TABLE)
                .map_err(|e| StoreError::Database(e.to_string()))?;
            for acct in &accounts_all {
                let json = serde_json::to_vec(acct)?;
                let aad = format!("accounts:{}", acct.id);
                let blob = encrypt(&new_store_key, &json, aad.as_bytes())?.to_bytes();
                accounts_tbl
                    .insert(acct.id.as_str(), blob.as_slice())
                    .map_err(|e| StoreError::Database(e.to_string()))?;
            }
        }
        write_txn
            .commit()
            .map_err(|e| StoreError::Database(e.to_string()))?;

        self.master_key = new_master;
        self.store_key = new_store_key;
        self.backup_key = new_backup_key;
        self.dual_passphrase = true;
        Ok(())
    }

    /// Verifies the vault's current master passphrase(s) without reopening the database.
    pub fn verify_master_passphrases(
        &self,
        passphrase_1: &[u8],
        passphrase_2: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        let header = Self::read_header(&self.db)?;
        let candidate = match (&header.secondary_kdf_params, passphrase_2) {
            (Some(kdf2), Some(p2)) => {
                derive_dual_master_key(passphrase_1, &header.kdf_params, p2, kdf2)?
            }
            (Some(_), None) => {
                return Err(StoreError::Crypto(
                    vault_crypto::CryptoError::InvalidPassphrase,
                ));
            }
            (None, _) => derive_master_key(passphrase_1, &header.kdf_params)?,
        };
        header.canary.verify(&candidate)?;
        Ok(())
    }

    /// Verifies a RichVault Hello PIN against `key_file` without reopening the database.
    pub fn verify_hello_pin(key_file: impl AsRef<Path>, pin: &[u8]) -> Result<(), StoreError> {
        let raw_file = std::fs::read(key_file)?;
        if raw_file.len() < 4 || &raw_file[..4] != HELLO_PIN_MAGIC {
            return Err(StoreError::InvalidBackup(
                "Hello key file does not have a PIN configured".into(),
            ));
        }
        let env: HelloPinEnvelope = serde_json::from_slice(&raw_file[4..])?;
        let pin_key = derive_master_key(pin, &env.pin_kdf)?;
        let inner_bytes = pin_key
            .with_key(|pk| unprotect_for_current_user_with_entropy(&env.dpapi_blob, Some(pk)))??;
        let inner_blob = EncryptedBlob::from_bytes(&inner_bytes)?;
        let _plain = decrypt(&pin_key, &inner_blob, HELLO_PIN_AAD)?;
        Ok(())
    }

    /// Checks if a saved `hello.dpapi` file uses PIN-bound DPAPI encryption (`RVHL` v2).
    pub fn hello_key_requires_pin(key_file: impl AsRef<Path>) -> bool {
        std::fs::read(key_file)
            .map(|b| b.len() >= 4 && &b[..4] == HELLO_PIN_MAGIC)
            .unwrap_or(false)
    }

    /// Seals the master key with BOTH a user PIN (Argon2id + XChaCha20-Poly1305) AND Windows DPAPI
    /// entropy (`CryptProtectData`), so malware running under the same Windows user still cannot
    /// unseal `hello.dpapi` without the PIN.
    pub fn enroll_hello_key_with_pin(
        &self,
        key_file: impl AsRef<Path>,
        pin: &[u8],
        pin_kdf: KdfParams,
    ) -> Result<(), StoreError> {
        let pin_key = derive_master_key(pin, &pin_kdf)?;
        let inner_cipher = self
            .master_key
            .with_key(|raw| encrypt(&pin_key, raw, HELLO_PIN_AAD))??
            .to_bytes();

        let dpapi_blob = pin_key
            .with_key(|pk| protect_for_current_user_with_entropy(&inner_cipher, Some(pk)))??;

        let env = HelloPinEnvelope {
            pin_kdf,
            dpapi_blob,
        };
        let mut out = Vec::from(HELLO_PIN_MAGIC.as_slice());
        out.extend_from_slice(&serde_json::to_vec(&env)?);

        if let Some(parent) = key_file.as_ref().parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(key_file, out)?;
        Ok(())
    }

    /// Unseals a PIN-bound Windows Hello key file (`RVHL`) after Windows Hello verifies the user.
    pub fn open_with_hello_pin(
        vault_path: impl AsRef<Path>,
        key_file: impl AsRef<Path>,
        pin: &[u8],
    ) -> Result<Self, StoreError> {
        let raw_file = std::fs::read(key_file)?;
        if raw_file.len() < 4 || &raw_file[..4] != HELLO_PIN_MAGIC {
            return Err(StoreError::InvalidBackup(
                "Hello key file is legacy format — re-enable Windows Hello with a PIN".into(),
            ));
        }
        let env: HelloPinEnvelope = serde_json::from_slice(&raw_file[4..])?;
        let pin_key = derive_master_key(pin, &env.pin_kdf)?;
        let inner_bytes = pin_key
            .with_key(|pk| unprotect_for_current_user_with_entropy(&env.dpapi_blob, Some(pk)))??;
        let inner_blob = EncryptedBlob::from_bytes(&inner_bytes)?;
        let plain_master = decrypt(&pin_key, &inner_blob, HELLO_PIN_AAD)?;
        if plain_master.len() != KEY_LEN {
            return Err(StoreError::InvalidBackup("invalid master key length".into()));
        }
        let mut raw = [0u8; KEY_LEN];
        raw.copy_from_slice(&plain_master);
        let master_key = ProtectedKey::new(raw)?;
        Self::open_with_master_key(vault_path, master_key)
    }

    /// Checks whether an Emergency Recovery Key has been configured for this vault.
    pub fn has_recovery_key(path: impl AsRef<Path>) -> Result<bool, StoreError> {
        let path = path.as_ref();
        if !path.exists() {
            return Err(StoreError::NotInitialized);
        }
        let db = Database::open(path).map_err(|e| StoreError::Database(e.to_string()))?;
        Ok(Self::read_header(&db)?.recovery_wrapped_key.is_some())
    }

    /// Generates a new 256-bit Emergency Recovery Key (`RVK-XXXX-...`), wraps the current
    /// master key with it inside the vault header, and returns the printable key string.
    pub fn generate_recovery_key(&self) -> Result<String, StoreError> {
        let recovery_key = ProtectedKey::random()?;
        let wrap_key = derive_subkey(&recovery_key, RECOVERY_KEY_CONTEXT)?;
        let wrapped = self
            .master_key
            .with_key(|raw| encrypt(&wrap_key, raw, RECOVERY_AAD))??;

        let mut header = Self::read_header(&self.db)?;
        header.recovery_wrapped_key = Some(wrapped);
        let header_bytes = serde_json::to_vec(&header)?;

        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        {
            let mut meta = write_txn
                .open_table(META_TABLE)
                .map_err(|e| StoreError::Database(e.to_string()))?;
            meta.insert(HEADER_KEY, header_bytes.as_slice())
                .map_err(|e| StoreError::Database(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| StoreError::Database(e.to_string()))?;

        Ok(format_recovery_key(&recovery_key)?)
    }

    /// Unlocks a vault using its printable Emergency Recovery Key (`RVK-XXXX-...`).
    pub fn open_with_recovery_key(
        vault_path: impl AsRef<Path>,
        recovery_key_str: &str,
    ) -> Result<Self, StoreError> {
        let path = vault_path.as_ref().to_path_buf();
        if !path.exists() {
            return Err(StoreError::NotInitialized);
        }
        let db = Database::open(&path).map_err(|e| StoreError::Database(e.to_string()))?;
        let header = Self::read_header(&db)?;
        let wrapped = header.recovery_wrapped_key.as_ref().ok_or_else(|| {
            StoreError::InvalidBackup("no Emergency Recovery Key configured for this vault".into())
        })?;

        let recovery_key = parse_recovery_key(recovery_key_str)?;
        let wrap_key = derive_subkey(&recovery_key, RECOVERY_KEY_CONTEXT)?;
        let plain_master = decrypt(&wrap_key, wrapped, RECOVERY_AAD)?;
        if plain_master.len() != KEY_LEN {
            return Err(StoreError::InvalidBackup("invalid wrapped key".into()));
        }
        let mut raw = [0u8; KEY_LEN];
        raw.copy_from_slice(&plain_master);
        let master_key = ProtectedKey::new(raw)?;
        Self::finish_open(path, db, header, master_key)
    }

    /// Seals the master key with Windows DPAPI (`CryptProtectData`) so Windows Hello can unlock the vault.
    pub fn enroll_hello_key(&self, key_file: impl AsRef<Path>) -> Result<(), StoreError> {
        let sealed = self
            .master_key
            .with_key(|raw| protect_for_current_user(raw))??;
        if let Some(parent) = key_file.as_ref().parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(key_file, sealed)?;
        Ok(())
    }

    /// Unseals a DPAPI-protected master key and opens the vault (call only after Windows Hello succeeds).
    pub fn open_with_hello_key(
        vault_path: impl AsRef<Path>,
        key_file: impl AsRef<Path>,
    ) -> Result<Self, StoreError> {
        let sealed = std::fs::read(key_file)?;
        let plain = unprotect_for_current_user(&sealed)?;
        if plain.len() != KEY_LEN {
            return Err(StoreError::InvalidBackup("invalid Hello key blob length".into()));
        }
        let mut raw = [0u8; KEY_LEN];
        raw.copy_from_slice(&plain);
        let master_key = ProtectedKey::new(raw)?;
        Self::open_with_master_key(vault_path, master_key)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn backup_key(&self) -> &ProtectedKey {
        &self.backup_key
    }

    pub(crate) fn header(&self) -> Result<VaultHeader, StoreError> {
        Self::read_header(&self.db)
    }

    pub(crate) fn backup_key_context() -> &'static str {
        BACKUP_KEY_CONTEXT
    }

    /// Creates a new secret entry and records version 1 in history within a single ACID transaction.
    pub fn create_secret(&self, input: NewSecret) -> Result<SecretEntry, StoreError> {
        let now = Utc::now();
        let entry = SecretEntry {
            id: Uuid::new_v4().to_string(),
            project: input.project,
            environment: input.environment,
            key: input.key,
            value: input.value,
            notes: input.notes,
            tags: input.tags,
            created_at: now,
            updated_at: now,
            version: 1,
            deleted_at: None,
        };

        let version = SecretVersion {
            entry_id: entry.id.clone(),
            version: 1,
            project: entry.project.clone(),
            environment: entry.environment.clone(),
            key: entry.key.clone(),
            value: entry.value.clone(),
            notes: entry.notes.clone(),
            tags: entry.tags.clone(),
            saved_at: now,
            change_note: "Created".into(),
        };

        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        {
            let mut entries = write_txn
                .open_table(ENTRIES_TABLE)
                .map_err(|e| StoreError::Database(e.to_string()))?;
            let mut versions = write_txn
                .open_table(VERSIONS_TABLE)
                .map_err(|e| StoreError::Database(e.to_string()))?;

            let entry_blob = self.encrypt_entry(&entry)?;
            entries
                .insert(entry.id.as_str(), entry_blob.as_slice())
                .map_err(|e| StoreError::Database(e.to_string()))?;

            let ver_key = version_storage_key(&entry.id, version.version);
            let ver_blob = self.encrypt_version(&ver_key, &version)?;
            versions
                .insert(ver_key.as_str(), ver_blob.as_slice())
                .map_err(|e| StoreError::Database(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| StoreError::Database(e.to_string()))?;

        Ok(entry)
    }

    /// Creates or updates a secret matching `(project, environment, key)`.
    /// Ideal for Smart Paste batch commits.
    pub fn upsert_secret(
        &self,
        input: NewSecret,
        change_note: &str,
    ) -> Result<SecretEntry, StoreError> {
        let existing = self.list_active()?.into_iter().find(|e| {
            e.project == input.project && e.environment == input.environment && e.key == input.key
        });

        match existing {
            Some(found) => self.update_secret(
                &found.id,
                SecretUpdate {
                    project: input.project,
                    environment: input.environment,
                    key: input.key,
                    value: input.value,
                    notes: if input.notes.is_empty() {
                        found.notes
                    } else {
                        input.notes
                    },
                    tags: if input.tags.is_empty() {
                        found.tags
                    } else {
                        input.tags
                    },
                    change_note: change_note.to_string(),
                },
            ),
            None => self.create_secret(input),
        }
    }

    /// Updates an existing secret and appends a new immutable revision to version history.
    pub fn update_secret(&self, id: &str, update: SecretUpdate) -> Result<SecretEntry, StoreError> {
        let mut entry = self.get_secret(id)?;
        let now = Utc::now();

        entry.project = update.project;
        entry.environment = update.environment;
        entry.key = update.key;
        entry.value = update.value;
        entry.notes = update.notes;
        entry.tags = update.tags;
        entry.updated_at = now;
        entry.version += 1;

        let version = SecretVersion {
            entry_id: entry.id.clone(),
            version: entry.version,
            project: entry.project.clone(),
            environment: entry.environment.clone(),
            key: entry.key.clone(),
            value: entry.value.clone(),
            notes: entry.notes.clone(),
            tags: entry.tags.clone(),
            saved_at: now,
            change_note: if update.change_note.is_empty() {
                "Updated".into()
            } else {
                update.change_note
            },
        };

        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        {
            let mut entries = write_txn
                .open_table(ENTRIES_TABLE)
                .map_err(|e| StoreError::Database(e.to_string()))?;
            let mut versions = write_txn
                .open_table(VERSIONS_TABLE)
                .map_err(|e| StoreError::Database(e.to_string()))?;

            let entry_blob = self.encrypt_entry(&entry)?;
            entries
                .insert(entry.id.as_str(), entry_blob.as_slice())
                .map_err(|e| StoreError::Database(e.to_string()))?;

            let ver_key = version_storage_key(&entry.id, version.version);
            let ver_blob = self.encrypt_version(&ver_key, &version)?;
            versions
                .insert(ver_key.as_str(), ver_blob.as_slice())
                .map_err(|e| StoreError::Database(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| StoreError::Database(e.to_string()))?;

        Ok(entry)
    }

    pub fn get_secret(&self, id: &str) -> Result<SecretEntry, StoreError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        let entries = read_txn
            .open_table(ENTRIES_TABLE)
            .map_err(|e| StoreError::Database(e.to_string()))?;
        let val = entries
            .get(id)
            .map_err(|e| StoreError::Database(e.to_string()))?
            .ok_or_else(|| StoreError::NotFound(id.to_string()))?;
        self.decrypt_entry(id, val.value())
    }

    /// Lists all non-deleted secrets, sorted by project, key, and environment.
    pub fn list_active(&self) -> Result<Vec<SecretEntry>, StoreError> {
        let mut out: Vec<SecretEntry> = self
            .list_all_raw()?
            .into_iter()
            .filter(|e| !e.is_deleted())
            .collect();
        out.sort_by(|a, b| {
            (&a.project, &a.key, a.environment.as_str()).cmp(&(
                &b.project,
                &b.key,
                b.environment.as_str(),
            ))
        });
        Ok(out)
    }

    /// Lists all soft-deleted secrets currently in the Trash.
    pub fn list_trash(&self) -> Result<Vec<SecretEntry>, StoreError> {
        let mut out: Vec<SecretEntry> = self
            .list_all_raw()?
            .into_iter()
            .filter(|e| e.is_deleted())
            .collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.deleted_at));
        Ok(out)
    }

    /// Returns metadata-only projections for all entries (safe for LLM tools).
    pub fn list_metadata(&self) -> Result<Vec<SecretMetadata>, StoreError> {
        Ok(self
            .list_all_raw()?
            .iter()
            .map(SecretEntry::to_metadata)
            .collect())
    }

    /// Soft-deletes an entry by moving it to the Trash (`deleted_at = Some(now)`).
    pub fn soft_delete(&self, id: &str) -> Result<SecretEntry, StoreError> {
        let mut entry = self.get_secret(id)?;
        entry.deleted_at = Some(Utc::now());
        self.save_entry_only(&entry)?;
        Ok(entry)
    }

    /// Restores a soft-deleted entry from Trash back to active status.
    pub fn restore_from_trash(&self, id: &str) -> Result<SecretEntry, StoreError> {
        let mut entry = self.get_secret(id)?;
        entry.deleted_at = None;
        entry.updated_at = Utc::now();
        self.save_entry_only(&entry)?;
        Ok(entry)
    }

    /// Permanently removes a single entry and all of its version history.
    pub fn purge_entry(&self, id: &str) -> Result<(), StoreError> {
        let version_keys = self.collect_version_keys_for(id)?;

        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        {
            let mut entries = write_txn
                .open_table(ENTRIES_TABLE)
                .map_err(|e| StoreError::Database(e.to_string()))?;
            let mut versions = write_txn
                .open_table(VERSIONS_TABLE)
                .map_err(|e| StoreError::Database(e.to_string()))?;

            entries
                .remove(id)
                .map_err(|e| StoreError::Database(e.to_string()))?;
            for vk in &version_keys {
                versions
                    .remove(vk.as_str())
                    .map_err(|e| StoreError::Database(e.to_string()))?;
            }
        }
        write_txn
            .commit()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        Ok(())
    }

    /// Permanently removes all entries currently in the Trash.
    pub fn empty_trash(&self) -> Result<usize, StoreError> {
        let trashed = self.list_trash()?;
        let count = trashed.len();
        for entry in trashed {
            self.purge_entry(&entry.id)?;
        }
        Ok(count)
    }

    /// Lists all historical versions of an entry in descending version order (newest first).
    pub fn list_versions(&self, entry_id: &str) -> Result<Vec<SecretVersion>, StoreError> {
        let prefix = format!("{entry_id}:");
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        let versions = read_txn
            .open_table(VERSIONS_TABLE)
            .map_err(|e| StoreError::Database(e.to_string()))?;

        let mut out = Vec::new();
        for item in versions
            .iter()
            .map_err(|e| StoreError::Database(e.to_string()))?
        {
            let (k, v) = item.map_err(|e| StoreError::Database(e.to_string()))?;
            let key_str = k.value();
            if key_str.starts_with(&prefix) {
                out.push(self.decrypt_version(key_str, v.value())?);
            }
        }
        out.sort_by_key(|a| std::cmp::Reverse(a.version));
        Ok(out)
    }

    /// Rolls an entry back to a previous version number, recording the rollback as a new version.
    pub fn rollback_to_version(
        &self,
        entry_id: &str,
        target_version: u64,
    ) -> Result<SecretEntry, StoreError> {
        let ver_key = version_storage_key(entry_id, target_version);
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        let versions = read_txn
            .open_table(VERSIONS_TABLE)
            .map_err(|e| StoreError::Database(e.to_string()))?;
        let val = versions
            .get(ver_key.as_str())
            .map_err(|e| StoreError::Database(e.to_string()))?
            .ok_or_else(|| StoreError::VersionNotFound {
                entry_id: entry_id.to_string(),
                version: target_version,
            })?;
        let target = self.decrypt_version(&ver_key, val.value())?;
        drop(versions);
        drop(read_txn);

        self.update_secret(
            entry_id,
            SecretUpdate {
                project: target.project,
                environment: target.environment,
                key: target.key,
                value: target.value,
                notes: target.notes,
                tags: target.tags,
                change_note: format!("Rolled back to v{target_version}"),
            },
        )
    }

    // --- Account Passwords / Logins CRUD ---

    pub fn create_account(&self, input: NewAccount) -> Result<AccountEntry, StoreError> {
        let now = Utc::now();
        let acct = AccountEntry {
            id: Uuid::new_v4().to_string(),
            service: input.service,
            username: input.username,
            password: input.password,
            url: input.url,
            totp_secret: input.totp_secret,
            notes: input.notes,
            tags: input.tags,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        self.save_account(&acct)?;
        Ok(acct)
    }

    pub fn update_account(&self, id: &str, update: AccountUpdate) -> Result<AccountEntry, StoreError> {
        let mut acct = self.get_account(id)?;
        acct.service = update.service;
        acct.username = update.username;
        acct.password = update.password;
        acct.url = update.url;
        acct.totp_secret = update.totp_secret;
        acct.notes = update.notes;
        acct.tags = update.tags;
        acct.updated_at = Utc::now();
        self.save_account(&acct)?;
        Ok(acct)
    }

    pub fn get_account(&self, id: &str) -> Result<AccountEntry, StoreError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        let accounts = read_txn
            .open_table(ACCOUNTS_TABLE)
            .map_err(|_| StoreError::NotFound(id.to_string()))?;
        let val = accounts
            .get(id)
            .map_err(|e| StoreError::Database(e.to_string()))?
            .ok_or_else(|| StoreError::NotFound(id.to_string()))?;
        self.decrypt_account(id, val.value())
    }

    pub fn list_active_accounts(&self) -> Result<Vec<AccountEntry>, StoreError> {
        let mut out: Vec<AccountEntry> = self
            .list_all_accounts_raw()?
            .into_iter()
            .filter(|a| !a.is_deleted())
            .collect();
        out.sort_by(|a, b| {
            (&a.service.to_ascii_lowercase(), &a.username)
                .cmp(&(&b.service.to_ascii_lowercase(), &b.username))
        });
        Ok(out)
    }

    pub fn list_trash_accounts(&self) -> Result<Vec<AccountEntry>, StoreError> {
        let mut out: Vec<AccountEntry> = self
            .list_all_accounts_raw()?
            .into_iter()
            .filter(|a| a.is_deleted())
            .collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.deleted_at));
        Ok(out)
    }

    pub fn soft_delete_account(&self, id: &str) -> Result<AccountEntry, StoreError> {
        let mut acct = self.get_account(id)?;
        acct.deleted_at = Some(Utc::now());
        self.save_account(&acct)?;
        Ok(acct)
    }

    pub fn restore_account_from_trash(&self, id: &str) -> Result<AccountEntry, StoreError> {
        let mut acct = self.get_account(id)?;
        acct.deleted_at = None;
        acct.updated_at = Utc::now();
        self.save_account(&acct)?;
        Ok(acct)
    }

    pub fn purge_account(&self, id: &str) -> Result<(), StoreError> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        {
            let mut accounts = write_txn
                .open_table(ACCOUNTS_TABLE)
                .map_err(|e| StoreError::Database(e.to_string()))?;
            accounts
                .remove(id)
                .map_err(|e| StoreError::Database(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        Ok(())
    }

    fn save_account(&self, acct: &AccountEntry) -> Result<(), StoreError> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        {
            let mut accounts = write_txn
                .open_table(ACCOUNTS_TABLE)
                .map_err(|e| StoreError::Database(e.to_string()))?;
            let blob = self.encrypt_account(acct)?;
            accounts
                .insert(acct.id.as_str(), blob.as_slice())
                .map_err(|e| StoreError::Database(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        Ok(())
    }

    fn list_all_accounts_raw(&self) -> Result<Vec<AccountEntry>, StoreError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        let Ok(accounts) = read_txn.open_table(ACCOUNTS_TABLE) else {
            // Backwards-compatible with older vaults created before the accounts table existed.
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for item in accounts
            .iter()
            .map_err(|e| StoreError::Database(e.to_string()))?
        {
            let (k, v) = item.map_err(|e| StoreError::Database(e.to_string()))?;
            out.push(self.decrypt_account(k.value(), v.value())?);
        }
        Ok(out)
    }

    fn encrypt_account(&self, acct: &AccountEntry) -> Result<Vec<u8>, StoreError> {
        let json = serde_json::to_vec(acct)?;
        let aad = format!("accounts:{}", acct.id);
        let blob = encrypt(&self.store_key, &json, aad.as_bytes())?;
        Ok(blob.to_bytes())
    }

    fn decrypt_account(&self, id: &str, raw: &[u8]) -> Result<AccountEntry, StoreError> {
        let blob = EncryptedBlob::from_bytes(raw)?;
        let aad = format!("accounts:{id}");
        let plain = decrypt(&self.store_key, &blob, aad.as_bytes())?;
        Ok(serde_json::from_slice(&plain)?)
    }

    /// Exports all entries, versions, and accounts for encrypted backup snapshots.
    pub(crate) fn export_all_snapshot(&self) -> Result<VaultSnapshot, StoreError> {
        let entries = self.list_all_raw()?;
        let accounts = self.list_all_accounts_raw()?;
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        let versions_tbl = read_txn
            .open_table(VERSIONS_TABLE)
            .map_err(|e| StoreError::Database(e.to_string()))?;

        let mut versions = Vec::new();
        for item in versions_tbl
            .iter()
            .map_err(|e| StoreError::Database(e.to_string()))?
        {
            let (k, v) = item.map_err(|e| StoreError::Database(e.to_string()))?;
            versions.push(self.decrypt_version(k.value(), v.value())?);
        }
        Ok((entries, versions, accounts))
    }

    /// Replaces the store contents atomically from a decrypted backup snapshot.
    pub(crate) fn import_snapshot_atomic(
        &self,
        entries_in: &[SecretEntry],
        versions_in: &[SecretVersion],
        accounts_in: &[AccountEntry],
    ) -> Result<(), StoreError> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        {
            // Clear existing entries, versions, and accounts cleanly.
            let existing_entry_keys: Vec<String> = {
                let tbl = write_txn
                    .open_table(ENTRIES_TABLE)
                    .map_err(|e| StoreError::Database(e.to_string()))?;
                tbl.iter()
                    .map_err(|e| StoreError::Database(e.to_string()))?
                    .filter_map(|r| r.ok().map(|(k, _)| k.value().to_string()))
                    .collect()
            };
            let existing_ver_keys: Vec<String> = {
                let tbl = write_txn
                    .open_table(VERSIONS_TABLE)
                    .map_err(|e| StoreError::Database(e.to_string()))?;
                tbl.iter()
                    .map_err(|e| StoreError::Database(e.to_string()))?
                    .filter_map(|r| r.ok().map(|(k, _)| k.value().to_string()))
                    .collect()
            };
            let existing_acct_keys: Vec<String> = {
                let tbl = write_txn
                    .open_table(ACCOUNTS_TABLE)
                    .map_err(|e| StoreError::Database(e.to_string()))?;
                tbl.iter()
                    .map_err(|e| StoreError::Database(e.to_string()))?
                    .filter_map(|r| r.ok().map(|(k, _)| k.value().to_string()))
                    .collect()
            };

            let mut entries = write_txn
                .open_table(ENTRIES_TABLE)
                .map_err(|e| StoreError::Database(e.to_string()))?;
            for k in &existing_entry_keys {
                entries
                    .remove(k.as_str())
                    .map_err(|e| StoreError::Database(e.to_string()))?;
            }
            for entry in entries_in {
                let blob = self.encrypt_entry(entry)?;
                entries
                    .insert(entry.id.as_str(), blob.as_slice())
                    .map_err(|e| StoreError::Database(e.to_string()))?;
            }

            let mut versions = write_txn
                .open_table(VERSIONS_TABLE)
                .map_err(|e| StoreError::Database(e.to_string()))?;
            for k in &existing_ver_keys {
                versions
                    .remove(k.as_str())
                    .map_err(|e| StoreError::Database(e.to_string()))?;
            }
            for ver in versions_in {
                let vk = version_storage_key(&ver.entry_id, ver.version);
                let blob = self.encrypt_version(&vk, ver)?;
                versions
                    .insert(vk.as_str(), blob.as_slice())
                    .map_err(|e| StoreError::Database(e.to_string()))?;
            }

            let mut accounts = write_txn
                .open_table(ACCOUNTS_TABLE)
                .map_err(|e| StoreError::Database(e.to_string()))?;
            for k in &existing_acct_keys {
                accounts
                    .remove(k.as_str())
                    .map_err(|e| StoreError::Database(e.to_string()))?;
            }
            for acct in accounts_in {
                let blob = self.encrypt_account(acct)?;
                accounts
                    .insert(acct.id.as_str(), blob.as_slice())
                    .map_err(|e| StoreError::Database(e.to_string()))?;
            }
        }
        write_txn
            .commit()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        Ok(())
    }

    /// Exports active secrets for a project/environment in `.env` format.
    pub fn export_dotenv(
        &self,
        project_filter: Option<&str>,
        env_filter: Option<&Environment>,
    ) -> Result<String, StoreError> {
        self.export_formatted(project_filter, env_filter, ExportFormat::DotEnv)
    }

    /// Exports active secrets in `.env`, Bash `export`, PowerShell `$env:`, or Docker `-e` format.
    pub fn export_formatted(
        &self,
        project_filter: Option<&str>,
        env_filter: Option<&Environment>,
        format: ExportFormat,
    ) -> Result<String, StoreError> {
        let mut lines = Vec::new();
        for entry in self.list_active()? {
            if let Some(p) = project_filter {
                if entry.project != p {
                    continue;
                }
            }
            if let Some(env) = env_filter {
                if &entry.environment != env {
                    continue;
                }
            }
            let dq = format!(
                "\"{}\"",
                entry
                    .value
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('\n', "\\n")
            );
            let line = match format {
                ExportFormat::DotEnv => {
                    if entry.value.contains([' ', '#', '"', '\'', '\n', '=']) {
                        format!("{}={}", entry.key, dq)
                    } else {
                        format!("{}={}", entry.key, entry.value)
                    }
                }
                ExportFormat::BashExport => format!("export {}={}", entry.key, dq),
                ExportFormat::PowerShell => {
                    let ps_val = entry.value.replace('"', "`\"");
                    format!("$env:{}=\"{}\"", entry.key, ps_val)
                }
                ExportFormat::DockerFlags => format!("-e {}={}", entry.key, dq),
            };
            lines.push(line);
        }
        let sep = if matches!(format, ExportFormat::DockerFlags) {
            " \\\n"
        } else {
            "\n"
        };
        Ok(lines.join(sep))
    }

    fn list_all_raw(&self) -> Result<Vec<SecretEntry>, StoreError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        let entries = read_txn
            .open_table(ENTRIES_TABLE)
            .map_err(|e| StoreError::Database(e.to_string()))?;

        let mut out = Vec::new();
        for item in entries
            .iter()
            .map_err(|e| StoreError::Database(e.to_string()))?
        {
            let (k, v) = item.map_err(|e| StoreError::Database(e.to_string()))?;
            out.push(self.decrypt_entry(k.value(), v.value())?);
        }
        Ok(out)
    }

    fn save_entry_only(&self, entry: &SecretEntry) -> Result<(), StoreError> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        {
            let mut entries = write_txn
                .open_table(ENTRIES_TABLE)
                .map_err(|e| StoreError::Database(e.to_string()))?;
            let blob = self.encrypt_entry(entry)?;
            entries
                .insert(entry.id.as_str(), blob.as_slice())
                .map_err(|e| StoreError::Database(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        Ok(())
    }

    fn collect_version_keys_for(&self, entry_id: &str) -> Result<Vec<String>, StoreError> {
        let prefix = format!("{entry_id}:");
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        let versions = read_txn
            .open_table(VERSIONS_TABLE)
            .map_err(|e| StoreError::Database(e.to_string()))?;
        let mut keys = Vec::new();
        for item in versions
            .iter()
            .map_err(|e| StoreError::Database(e.to_string()))?
        {
            let (k, _) = item.map_err(|e| StoreError::Database(e.to_string()))?;
            if k.value().starts_with(&prefix) {
                keys.push(k.value().to_string());
            }
        }
        Ok(keys)
    }

    fn encrypt_entry(&self, entry: &SecretEntry) -> Result<Vec<u8>, StoreError> {
        let json = serde_json::to_vec(entry)?;
        let aad = format!("entries:{}", entry.id);
        let blob = encrypt(&self.store_key, &json, aad.as_bytes())?;
        Ok(blob.to_bytes())
    }

    fn decrypt_entry(&self, id: &str, raw: &[u8]) -> Result<SecretEntry, StoreError> {
        let blob = EncryptedBlob::from_bytes(raw)?;
        let aad = format!("entries:{id}");
        let plain = decrypt(&self.store_key, &blob, aad.as_bytes())?;
        Ok(serde_json::from_slice(&plain)?)
    }

    fn encrypt_version(&self, ver_key: &str, ver: &SecretVersion) -> Result<Vec<u8>, StoreError> {
        let json = serde_json::to_vec(ver)?;
        let aad = format!("versions:{ver_key}");
        let blob = encrypt(&self.store_key, &json, aad.as_bytes())?;
        Ok(blob.to_bytes())
    }

    fn decrypt_version(&self, ver_key: &str, raw: &[u8]) -> Result<SecretVersion, StoreError> {
        let blob = EncryptedBlob::from_bytes(raw)?;
        let aad = format!("versions:{ver_key}");
        let plain = decrypt(&self.store_key, &blob, aad.as_bytes())?;
        Ok(serde_json::from_slice(&plain)?)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    DotEnv,
    BashExport,
    PowerShell,
    DockerFlags,
}

fn version_storage_key(entry_id: &str, version: u64) -> String {
    format!("{entry_id}:{version:08}")
}
