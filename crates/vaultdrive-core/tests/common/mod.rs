#![allow(dead_code)]
//! Shared helpers for integration tests: fixture copies and fast unlocks via the known raw masterkey.
use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use tempfile::TempDir;
use vaultdrive_core::fs::{CleartextPath, CryptoFs};
use vaultdrive_core::storage::Storage;
use vaultdrive_core::{open_vault_with_key, Masterkey, OpenedVault};

pub const PASSPHRASE: &str = "test-password-123";

pub fn fixtures_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures")
}

pub fn copy_recursively(src: &Path, dst: &Path) {
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let target = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            std::fs::create_dir(&target).unwrap();
            copy_recursively(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// Fixtures are read-only; every test works on a copy.
pub fn copy_fixture(name: &str) -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    copy_recursively(&fixtures_root().join(name), dir.path());
    dir
}

/// Like [`copy_fixture`], but the copy keeps the fixture's own name inside the temp dir and the path
/// is handed back. Tests that repair, migrate or restore a vault need a path that looks like a real
/// vault directory (and a sibling-free parent) instead of the bare temp root.
pub fn fixture_copy_at(name: &str) -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join(name);
    std::fs::create_dir(&vault).unwrap();
    copy_recursively(&fixtures_root().join(name), &vault);
    (dir, vault)
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FixtureMeta {
    pub cipher_combo: String,
    pub shortening_threshold: u32,
    pub passphrase: String,
    pub masterkey_hex: String,
}

pub fn fixture_meta(vault: &Path) -> FixtureMeta {
    serde_json::from_slice(&std::fs::read(vault.join("fixture.json")).unwrap()).unwrap()
}

/// Unlocks a fixture copy with its raw masterkey (no scrypt), so tests stay fast.
pub fn open_fixture(name: &str) -> (TempDir, OpenedVault) {
    let dir = copy_fixture(name);
    let meta = fixture_meta(dir.path());
    let raw = HEXLOWER.decode(meta.masterkey_hex.as_bytes()).unwrap();
    let mut key = [0u8; 64];
    key.copy_from_slice(&raw);
    let opened =
        open_vault_with_key(&Storage::local(), dir.path(), Masterkey::from_raw(key)).unwrap();
    (dir, opened)
}

/// One node of `expected.json`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Deserialize, serde::Serialize)]
pub struct ExpectedEntry {
    pub path: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

pub fn expected_entries(vault: &Path) -> Vec<ExpectedEntry> {
    let mut entries: Vec<ExpectedEntry> =
        serde_json::from_slice(&std::fs::read(vault.join("expected.json")).unwrap()).unwrap();
    entries.sort();
    entries
}

/// The clean format-8 fixtures. Fixtures whose `fixture.json` carries a `kind` of `broken` or
/// `legacy` are deliberately damaged or of an older vault format and are not part of this list.
pub const FIXTURE_NAMES: [&str; 9] = [
    "android_3_2_0",
    "long_names",
    "nested",
    "siv_ctrmac_basic",
    "siv_gcm_basic",
    "sizes",
    "symlinks",
    "threshold_36",
    "unicode",
];

/// The whole cleartext tree below `dir`, as `expected.json` lists it.
pub fn walk(fs: &CryptoFs, dir: &CleartextPath, out: &mut Vec<ExpectedEntry>) {
    for entry in fs.read_dir(dir).unwrap() {
        let path = dir.join(&entry.cleartext_name).unwrap();
        let attrs = fs.symlink_metadata(&path).unwrap();
        if attrs.is_symlink() {
            out.push(ExpectedEntry {
                path: path.to_string(),
                kind: "symlink".into(),
                size: None,
                sha256: None,
                target: Some(fs.read_link(&path).unwrap()),
            });
        } else if attrs.is_dir() {
            out.push(ExpectedEntry {
                path: path.to_string(),
                kind: "dir".into(),
                size: None,
                sha256: None,
                target: None,
            });
            walk(fs, &path, out);
        } else {
            let data = fs.read_file(&path).unwrap();
            assert_eq!(attrs.size, data.len() as u64, "{path}: metadata size");
            out.push(ExpectedEntry {
                path: path.to_string(),
                kind: "file".into(),
                size: Some(data.len() as u64),
                sha256: Some(HEXLOWER.encode(&Sha256::digest(&data))),
                target: None,
            });
        }
    }
}
