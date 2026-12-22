//! Password change (`ui/changepassword/ChangePasswordController.finish`). Unlike Java, which moves the
//! old file away before writing the new one, this keeps the original until the replacement is renamed
//! into place: backup copy → new file as `.tmp` → atomic rename.
use crate::backup::{attempt_backup, BackupOutcome};
use crate::crypto::rng::Rng;
use crate::error::Result;
use crate::masterkey_file::{replace_masterkey_file, MasterkeyFileAccess};
use crate::storage::Storage;
use crate::vault::open::read_vault_config;
use std::path::Path;

/// Returns the outcome of the backup attempt: callers must check its
/// [`crate::backup::BackupStatus`] before telling the user that the old masterkey file was kept.
pub fn change_password(
    storage: &Storage,
    vault_path: &Path,
    access: &MasterkeyFileAccess,
    old_passphrase: &str,
    new_passphrase: &str,
    rng: &mut dyn Rng,
) -> Result<BackupOutcome> {
    let file_name = read_vault_config(storage, vault_path)?
        .key_id()?
        .require_masterkey_file()?
        .to_string();
    let masterkey_path = vault_path.join(&file_name);
    let old_bytes = storage.read(&masterkey_path)?;
    let new_bytes = access.change_passphrase(&old_bytes, old_passphrase, new_passphrase, rng)?;
    let backup = attempt_backup(storage, &masterkey_path)?;
    replace_masterkey_file(storage, &masterkey_path, &new_bytes)?;
    Ok(backup)
}
