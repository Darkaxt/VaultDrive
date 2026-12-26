//! Shared helpers for `CryptoFs` unit tests, split by behaviour (#47).
use super::*;
use crate::crypto::rng::DetRng;
use crate::fs::testutil;
use crate::{open_vault_with_key, CipherCombo};

mod interference;
mod moves_and_copies;
mod names_and_folders;
mod open_handles;
mod stage4;
mod storage_faults;

pub(crate) fn test_fs(threshold: u32, read_only: bool) -> (tempfile::TempDir, CryptoFs) {
    let (dir, _, _) = testutil::new_vault(threshold);
    let opened = open_vault_with_key(&Storage::local(), dir.path(), testutil::masterkey()).unwrap();
    let options = CryptoFsOptions {
        read_only,
        ..Default::default()
    };
    let fs = CryptoFs::with_rng(
        opened,
        options,
        Box::new(DetRng::default()),
        Arc::new(|| Box::new(DetRng::default())),
    );
    assert_eq!(fs.config().cipher_combo, CipherCombo::SivGcm);
    (dir, fs)
}

pub(crate) fn path(p: &str) -> CleartextPath {
    CleartextPath::parse(p)
}

/// A second `CryptoFs` on the same vault directory, for reading back what a dropped one wrote.
pub(crate) fn reopen(vault: &Path) -> CryptoFs {
    let opened = open_vault_with_key(&Storage::local(), vault, testutil::masterkey()).unwrap();
    CryptoFs::with_rng(
        opened,
        CryptoFsOptions::default(),
        Box::new(DetRng::default()),
        Arc::new(|| Box::new(DetRng::default())),
    )
}

/// Puts another ciphertext file under the name of `p`, like a sync client does.
pub(crate) fn replace_on_disk(fs: &CryptoFs, p: &CleartextPath, cleartext: &[u8]) {
    let target = fs.ciphertext_path(p).unwrap();
    let incoming = target.with_file_name("incoming.tmp");
    let bytes = crate::encrypt_all(fs.cryptor_ref(), &mut OsRng, cleartext).unwrap();
    std::fs::write(&incoming, bytes).unwrap();
    std::fs::rename(&incoming, &target).unwrap();
}

/// A file system on a storage that can be told to misbehave.
pub(crate) fn faulty_fs(
    options: CryptoFsOptions,
) -> (
    tempfile::TempDir,
    CryptoFs,
    Arc<crate::storage::testing::Faults>,
) {
    use crate::storage::testing::{virtual_root, TestStorage};
    let (dir, _, _) = testutil::new_vault(220);
    let backend = TestStorage::new(dir.path());
    let faults = backend.faults.clone();
    let opened = open_vault_with_key(
        &Storage::new(backend),
        &virtual_root(),
        testutil::masterkey(),
    )
    .unwrap();
    (dir, CryptoFs::open(opened, options), faults)
}
