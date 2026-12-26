//! Opening a vault: read + verify `vault.cryptomator`, load the masterkey, write the best-effort
//! backups Java writes on every unlock, and check the content root (`CryptoFileSystems.create`,
//! `MasterkeyFileLoadingStrategy.loadKey`).
use crate::backup::attempt_backup;
use crate::constants::{DATA_DIR_NAME, ROOT_DIR_ID, VAULTCONFIG_FILENAME, VAULT_VERSION};
use crate::crypto::cryptor::Cryptor;
use crate::crypto::masterkey::Masterkey;
use crate::error::{CoreError, Result};
use crate::masterkey_file::MasterkeyFileAccess;
use crate::storage::Storage;
use crate::vault_config::{UnverifiedVaultConfig, VaultConfig};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

pub struct OpenedVault {
    /// Where the vault's files are; everything that works on the opened vault goes through it.
    pub storage: Storage,
    pub path: PathBuf,
    pub config: VaultConfig,
    pub masterkey: Masterkey,
    pub cryptor: Cryptor,
}

impl std::fmt::Debug for OpenedVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenedVault")
            .field("path", &self.path)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

pub fn read_vault_config(storage: &Storage, vault_path: &Path) -> Result<UnverifiedVaultConfig> {
    let token = storage.read_to_string(vault_path.join(VAULTCONFIG_FILENAME))?;
    UnverifiedVaultConfig::decode(token.trim())
}

/// `<vault>/d/<hash[..2]>/<hash[2..]>` for the root directory id `""`.
pub fn root_content_dir(vault_path: &Path, cryptor: &Cryptor) -> PathBuf {
    let hash = cryptor.file_name_cryptor().hash_directory_id(ROOT_DIR_ID);
    vault_path
        .join(DATA_DIR_NAME)
        .join(&hash[..2])
        .join(&hash[2..])
}

/// Password-based unlock. Rejects Hub vaults before touching any key material.
pub fn open_vault(
    storage: &Storage,
    vault_path: &Path,
    access: &MasterkeyFileAccess,
    passphrase: &str,
) -> Result<OpenedVault> {
    let unverified = read_vault_config(storage, vault_path)?;
    let masterkey_file_name = unverified.key_id()?.require_masterkey_file()?.to_string();
    let masterkey_path = vault_path.join(&masterkey_file_name);
    let masterkey = access.load(storage, &masterkey_path, passphrase)?;
    // Java backs the masterkey file up after every successful load (best effort, read-only vaults tolerated).
    let _ = attempt_backup(storage, &masterkey_path);
    open_with_key(storage, vault_path, unverified, masterkey)
}

/// Unlock with an already known masterkey (recovery key flows, tests).
pub fn open_vault_with_key(
    storage: &Storage,
    vault_path: &Path,
    masterkey: Masterkey,
) -> Result<OpenedVault> {
    let unverified = read_vault_config(storage, vault_path)?;
    open_with_key(storage, vault_path, unverified, masterkey)
}

fn open_with_key(
    storage: &Storage,
    vault_path: &Path,
    unverified: UnverifiedVaultConfig,
    masterkey: Masterkey,
) -> Result<OpenedVault> {
    let config = unverified.verify(masterkey.raw(), VAULT_VERSION)?;
    let _ = attempt_backup(storage, &vault_path.join(VAULTCONFIG_FILENAME));
    let cryptor = Cryptor::new(config.cipher_combo, &masterkey);
    let root = root_content_dir(vault_path, &cryptor);
    // Listed, not just looked at: a storage can know a directory that it cannot read, and failing
    // here beats a drive that shows nothing.
    for dir in [&vault_path.join(DATA_DIR_NAME), &root] {
        storage.read_dir(dir).map_err(|e| match e.kind() {
            ErrorKind::NotFound | ErrorKind::NotADirectory => {
                CoreError::ContentRootMissing(root.clone())
            }
            _ => CoreError::Io(e),
        })?;
    }
    Ok(OpenedVault {
        storage: storage.clone(),
        path: vault_path.to_path_buf(),
        config,
        masterkey,
        cryptor,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::MASTERKEY_FILENAME;
    use crate::storage::testing::{virtual_root, TestStorage};
    use std::fs;
    use std::path::PathBuf;

    const PASSPHRASE: &str = "test-password-123";

    /// Copies a committed fixture into a temp dir (opening writes .bkup files; fixtures must stay pristine).
    fn copy_fixture(name: &str) -> tempfile::TempDir {
        let src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name);
        let dir = tempfile::tempdir().unwrap();
        copy_recursively(&src, dir.path());
        dir
    }

    fn copy_recursively(src: &Path, dst: &Path) {
        for entry in fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let target = dst.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                fs::create_dir(&target).unwrap();
                copy_recursively(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), &target).unwrap();
            }
        }
    }

    fn backups(dir: &Path, prefix: &str) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(prefix) && n.ends_with(".bkup"))
            .collect();
        names.sort();
        names
    }

    /// Removes the `.bkup` files the fixtures ship. Without this, `attempt_backup` finds a
    /// byte-identical backup (`VerifiedExisting`), writes nothing, and every backup assertion
    /// would pass even if the implementation never backed anything up.
    fn remove_shipped_backups(dir: &Path, prefix: &str) {
        for name in backups(dir, prefix) {
            fs::remove_file(dir.join(name)).unwrap();
        }
        assert!(backups(dir, prefix).is_empty());
    }

    #[test]
    fn opens_fixture_and_writes_both_backups() {
        for name in ["siv_gcm_basic", "siv_ctrmac_basic"] {
            let dir = copy_fixture(name);
            remove_shipped_backups(dir.path(), "vault.cryptomator");
            remove_shipped_backups(dir.path(), MASTERKEY_FILENAME);
            let access = MasterkeyFileAccess::new(Vec::new());
            let opened = open_vault(&Storage::local(), dir.path(), &access, PASSPHRASE).unwrap();
            assert_eq!(opened.path, dir.path());
            assert_eq!(opened.config.vault_version, 8);
            assert_eq!(opened.cryptor.cipher_combo(), opened.config.cipher_combo);
            assert!(root_content_dir(dir.path(), &opened.cryptor).is_dir());
            assert_eq!(
                backups(dir.path(), "vault.cryptomator").len(),
                1,
                "{name}: config backup"
            );
            assert_eq!(
                backups(dir.path(), MASTERKEY_FILENAME).len(),
                1,
                "{name}: masterkey backup"
            );
            // opening again does not create a second backup of unchanged files
            open_vault(&Storage::local(), dir.path(), &access, PASSPHRASE).unwrap();
            assert_eq!(backups(dir.path(), "vault.cryptomator").len(), 1);
        }
    }

    #[test]
    fn wrong_passphrase_is_invalid_passphrase_and_writes_no_backup() {
        let dir = copy_fixture("siv_gcm_basic");
        // Drop the backup the fixture ships, so "no backup" is an assertion about this unlock.
        remove_shipped_backups(dir.path(), "vault.cryptomator");
        remove_shipped_backups(dir.path(), MASTERKEY_FILENAME);
        let access = MasterkeyFileAccess::new(Vec::new());
        assert!(matches!(
            open_vault(&Storage::local(), dir.path(), &access, "nope"),
            Err(CoreError::InvalidPassphrase)
        ));
        assert!(backups(dir.path(), "vault.cryptomator").is_empty());
        assert!(backups(dir.path(), MASTERKEY_FILENAME).is_empty());
    }

    #[test]
    fn hub_vault_is_rejected_before_asking_for_a_key() {
        let dir = copy_fixture("siv_gcm_basic");
        let token = crate::VaultConfig {
            id: "x".into(),
            vault_version: 8,
            cipher_combo: crate::CipherCombo::SivGcm,
            shortening_threshold: 220,
        }
        .to_token("hub+https://hub.example.com/api/vaults/1", &[0u8; 64]);
        fs::write(dir.path().join(VAULTCONFIG_FILENAME), token).unwrap();
        let access = MasterkeyFileAccess::new(Vec::new());
        assert!(matches!(
            open_vault(&Storage::local(), dir.path(), &access, PASSPHRASE),
            Err(CoreError::HubVaultUnsupported(_))
        ));
    }

    #[test]
    fn open_vault_rejects_traversal_in_key_id() {
        let dir = copy_fixture("siv_gcm_basic");
        // `kid` is read before the config signature is verified, so a hostile config must not be
        // able to steer the masterkey load (and its backup) outside the vault directory.
        let token = crate::VaultConfig {
            id: "x".into(),
            vault_version: 8,
            cipher_combo: crate::CipherCombo::SivGcm,
            shortening_threshold: 220,
        }
        .to_token("masterkeyfile:../outside", &[0u8; 64]);
        fs::write(dir.path().join(VAULTCONFIG_FILENAME), token).unwrap();
        let access = MasterkeyFileAccess::new(Vec::new());
        assert!(matches!(
            open_vault(&Storage::local(), dir.path(), &access, PASSPHRASE),
            Err(CoreError::UnsupportedKeyId(_))
        ));
        assert!(backups(dir.path(), "outside").is_empty());
    }

    #[test]
    fn missing_content_root_is_reported() {
        let dir = copy_fixture("siv_gcm_basic");
        fs::remove_dir_all(dir.path().join("d")).unwrap();
        let access = MasterkeyFileAccess::new(Vec::new());
        assert!(matches!(
            open_vault(&Storage::local(), dir.path(), &access, PASSPHRASE),
            Err(CoreError::ContentRootMissing(_))
        ));
    }

    #[test]
    fn a_vault_whose_folders_cannot_be_listed_is_not_opened() {
        let dir = copy_fixture("siv_gcm_basic");
        let access = MasterkeyFileAccess::new(Vec::new());
        let backend = TestStorage::new(dir.path());
        let faults = backend.faults.clone();
        let storage = Storage::new(backend);
        let open = || open_vault(&storage, &virtual_root(), &access, PASSPHRASE);
        let root = root_content_dir(&virtual_root(), &open().unwrap().cryptor);
        for unlistable in [virtual_root().join(DATA_DIR_NAME), root] {
            *faults.unlistable.lock().unwrap() = Some(unlistable);
            assert!(matches!(open(), Err(CoreError::Io(_))));
        }
    }

    #[test]
    fn content_root_that_is_a_file_is_reported_missing() {
        let dir = copy_fixture("siv_gcm_basic");
        let access = MasterkeyFileAccess::new(Vec::new());
        let key = access
            .load(
                &Storage::local(),
                &dir.path().join(MASTERKEY_FILENAME),
                PASSPHRASE,
            )
            .unwrap();
        let cryptor = Cryptor::new(crate::CipherCombo::SivGcm, &key);
        let root = root_content_dir(dir.path(), &cryptor);
        fs::remove_dir_all(&root).unwrap();
        fs::write(&root, b"").unwrap();
        assert!(matches!(
            open_vault(&Storage::local(), dir.path(), &access, PASSPHRASE),
            Err(CoreError::ContentRootMissing(_))
        ));
    }

    #[test]
    fn open_with_key_verifies_signature() {
        let dir = copy_fixture("siv_gcm_basic");
        let access = MasterkeyFileAccess::new(Vec::new());
        let key = access
            .load(
                &Storage::local(),
                &dir.path().join(MASTERKEY_FILENAME),
                PASSPHRASE,
            )
            .unwrap();
        assert!(open_vault_with_key(&Storage::local(), dir.path(), key).is_ok());
        assert!(matches!(
            open_vault_with_key(
                &Storage::local(),
                dir.path(),
                Masterkey::from_raw([1u8; 64])
            ),
            Err(CoreError::VaultKeyInvalid)
        ));
    }

    #[test]
    fn read_vault_config_reports_missing_file_as_io() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            read_vault_config(&Storage::local(), dir.path()),
            Err(CoreError::Io(_))
        ));
    }
}
