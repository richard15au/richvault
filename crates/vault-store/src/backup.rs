use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use vault_crypto::{
    decrypt, derive_dual_master_key, derive_master_key, derive_subkey, encrypt, EncryptedBlob,
    KdfParams,
};

use crate::error::StoreError;
use crate::model::{AccountEntry, SecretEntry, SecretVersion, VAULT_SCHEMA_VERSION};
use crate::store::VaultStore;

const BACKUP_AAD: &[u8] = b"richvault:rolling-backup:v1";
const PORTABLE_MAGIC: &[u8; 4] = b"RVBK";
const BACKUP_EXT: &str = "rvbak";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupPayload {
    schema_version: u32,
    created_at: DateTime<Utc>,
    entries: Vec<SecretEntry>,
    versions: Vec<SecretVersion>,
    #[serde(default)]
    accounts: Vec<AccountEntry>,
}

/// Self-contained portable backup envelope (safe to upload to Google Drive / OneDrive).
/// Public KDF parameters (salts + costs) allow decryption on any brand-new PC using only
/// the master password(s), while all vault data stays XChaCha20-Poly1305 encrypted.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PortableBackupEnvelope {
    schema_version: u32,
    created_at: DateTime<Utc>,
    kdf_params: KdfParams,
    #[serde(default)]
    secondary_kdf_params: Option<KdfParams>,
    blob: EncryptedBlob,
}

#[derive(Debug, Clone)]
pub struct BackupInfo {
    pub path: PathBuf,
    pub file_name: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct PortableBackupHeader {
    pub created_at: DateTime<Utc>,
    pub requires_dual_passphrase: bool,
}

/// Manages rolling, self-contained XChaCha20-Poly1305 encrypted backups with retention pruning.
pub struct BackupManager {
    backup_dir: PathBuf,
    max_backups: usize,
}

impl BackupManager {
    pub fn new(backup_dir: impl AsRef<Path>, max_backups: usize) -> Self {
        Self {
            backup_dir: backup_dir.as_ref().to_path_buf(),
            max_backups: max_backups.max(1),
        }
    }

    pub fn backup_dir(&self) -> &Path {
        &self.backup_dir
    }

    /// Creates a new portable encrypted backup snapshot and prunes older backups beyond `max_backups`.
    pub fn create_backup(&self, store: &VaultStore) -> Result<BackupInfo, StoreError> {
        std::fs::create_dir_all(&self.backup_dir)?;

        let (entries, versions, accounts) = store.export_all_snapshot()?;
        let header = store.header()?;
        let now = Utc::now();
        let payload = BackupPayload {
            schema_version: VAULT_SCHEMA_VERSION,
            created_at: now,
            entries,
            versions,
            accounts,
        };
        let plain = serde_json::to_vec(&payload)?;
        let blob = encrypt(store.backup_key(), &plain, BACKUP_AAD)?;

        let envelope = PortableBackupEnvelope {
            schema_version: VAULT_SCHEMA_VERSION,
            created_at: now,
            kdf_params: header.kdf_params,
            secondary_kdf_params: header.secondary_kdf_params,
            blob,
        };
        let mut bytes = Vec::from(PORTABLE_MAGIC.as_slice());
        bytes.extend_from_slice(&serde_json::to_vec(&envelope)?);

        let file_name = format!(
            "richvault-backup-{}.{}",
            now.format("%Y%m%d-%H%M%S-%3f"),
            BACKUP_EXT
        );
        let path = self.backup_dir.join(&file_name);
        std::fs::write(&path, &bytes)?;

        self.prune_old_backups()?;

        Ok(BackupInfo {
            path,
            file_name,
            size_bytes: bytes.len() as u64,
        })
    }

    /// Inspects a portable `.rvbak` file to check whether it needs 1 or 2 master passwords.
    pub fn inspect_portable_backup(
        backup_path: impl AsRef<Path>,
    ) -> Result<PortableBackupHeader, StoreError> {
        let raw = std::fs::read(backup_path)?;
        if raw.len() < 4 || &raw[..4] != PORTABLE_MAGIC {
            return Err(StoreError::InvalidBackup(
                "not a portable RVBK backup file".into(),
            ));
        }
        let env: PortableBackupEnvelope = serde_json::from_slice(&raw[4..])
            .map_err(|e| StoreError::InvalidBackup(e.to_string()))?;
        Ok(PortableBackupHeader {
            created_at: env.created_at,
            requires_dual_passphrase: env.secondary_kdf_params.is_some(),
        })
    }

    /// Lists existing encrypted backups sorted newest-first.
    pub fn list_backups(&self) -> Result<Vec<BackupInfo>, StoreError> {
        if !self.backup_dir.exists() {
            return Ok(Vec::new());
        }
        let mut backups = Vec::new();
        for entry in std::fs::read_dir(&self.backup_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some(BACKUP_EXT) {
                let meta = entry.metadata()?;
                let file_name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default()
                    .to_string();
                backups.push(BackupInfo {
                    path,
                    file_name,
                    size_bytes: meta.len(),
                });
            }
        }
        backups.sort_by(|a, b| b.file_name.cmp(&a.file_name));
        Ok(backups)
    }

    /// Decrypts and restores a backup snapshot into `store` atomically using `store`'s current key.
    /// Supports both new portable `RVBK` backups and legacy `RV01` backups from the same vault.
    pub fn restore_backup(
        &self,
        store: &VaultStore,
        backup_path: impl AsRef<Path>,
    ) -> Result<usize, StoreError> {
        let raw = std::fs::read(backup_path)?;
        let blob = if raw.len() >= 4 && &raw[..4] == PORTABLE_MAGIC {
            let env: PortableBackupEnvelope = serde_json::from_slice(&raw[4..])
                .map_err(|e| StoreError::InvalidBackup(e.to_string()))?;
            env.blob
        } else {
            EncryptedBlob::from_bytes(&raw)?
        };
        let plain = decrypt(store.backup_key(), &blob, BACKUP_AAD)?;
        let payload: BackupPayload = serde_json::from_slice(&plain)
            .map_err(|e| StoreError::InvalidBackup(e.to_string()))?;

        store.import_snapshot_atomic(&payload.entries, &payload.versions, &payload.accounts)?;
        Ok(payload.entries.len() + payload.accounts.len())
    }

    /// Restores a portable `.rvbak` backup created on ANY machine (e.g. synced from Google Drive)
    /// by deriving its original backup key from the backup's public KDF header + master password(s).
    pub fn restore_portable_with_passphrases(
        store: &VaultStore,
        backup_path: impl AsRef<Path>,
        passphrase_1: &[u8],
        passphrase_2: Option<&[u8]>,
    ) -> Result<usize, StoreError> {
        let raw = std::fs::read(backup_path)?;
        if raw.len() < 4 || &raw[..4] != PORTABLE_MAGIC {
            return Err(StoreError::InvalidBackup(
                "backup file is not in portable RVBK format".into(),
            ));
        }
        let env: PortableBackupEnvelope = serde_json::from_slice(&raw[4..])
            .map_err(|e| StoreError::InvalidBackup(e.to_string()))?;

        let master = match (&env.secondary_kdf_params, passphrase_2) {
            (Some(kdf2), Some(p2)) => {
                derive_dual_master_key(passphrase_1, &env.kdf_params, p2, kdf2)?
            }
            (Some(_), None) => {
                return Err(StoreError::Crypto(
                    vault_crypto::CryptoError::InvalidPassphrase,
                ));
            }
            (None, _) => derive_master_key(passphrase_1, &env.kdf_params)?,
        };
        let backup_key = derive_subkey(&master, VaultStore::backup_key_context())?;
        let plain = decrypt(&backup_key, &env.blob, BACKUP_AAD)?;
        let payload: BackupPayload = serde_json::from_slice(&plain)
            .map_err(|e| StoreError::InvalidBackup(e.to_string()))?;

        store.import_snapshot_atomic(&payload.entries, &payload.versions, &payload.accounts)?;
        Ok(payload.entries.len() + payload.accounts.len())
    }

    fn prune_old_backups(&self) -> Result<(), StoreError> {
        let backups = self.list_backups()?;
        for old in backups.into_iter().skip(self.max_backups) {
            let _ = std::fs::remove_file(old.path);
        }
        Ok(())
    }
}
