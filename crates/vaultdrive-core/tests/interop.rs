//! The two directions of the compatibility gate. Both tests need something from outside, so they are
//! ignored unless asked for:
//!
//! * `write_vaults_for_cryptofs` runs a workload on fresh vaults below `target/interop/`; afterwards
//!   the Java side (`Gen accept`, see tools/fixture-gen) opens them with the real cryptofs, compares
//!   every file and runs Cryptomator's health checks.
//! * `reads_a_foreign_vault` opens a vault made by another client: `foreign/vault` below the same
//!   directory with an `expected.json` next to it, and the fixtures' passphrase.
mod common;

use common::{walk, ExpectedEntry, PASSPHRASE};
use std::path::{Path, PathBuf};
use vaultdrive_core::fs::{CleartextPath, CryptoFs, CryptoFsOptions, OpenOptions};
use vaultdrive_core::storage::Storage;
use vaultdrive_core::{
    create_vault, open_vault, CipherCombo, CreateVaultOptions, MasterkeyFileAccess, OsRng,
};

fn interop_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/interop")
}

fn path(p: &str) -> CleartextPath {
    CleartextPath::parse(p)
}

fn open(vault: &Path) -> CryptoFs {
    let access = MasterkeyFileAccess::new(Vec::new());
    let opened = open_vault(&Storage::local(), vault, &access, PASSPHRASE).unwrap();
    CryptoFs::open(opened, CryptoFsOptions::default())
}

fn tree(fs: &CryptoFs) -> Vec<ExpectedEntry> {
    let mut entries = Vec::new();
    walk(fs, &CleartextPath::root(), &mut entries);
    entries.sort();
    entries
}

fn pattern(len: usize, seed: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 31 + seed) % 251) as u8).collect()
}

/// Everything the file system can do to a vault, with contents this function knows.
fn workload(fs: &CryptoFs) {
    let long = |c: char| path(&format!("/{}.txt", c.to_string().repeat(200)));

    // sizes around the chunk boundaries, one write each
    fs.create_dir(&path("/sizes")).unwrap();
    for size in [0, 1, 32767, 32768, 32769, 65536, 300_000] {
        fs.write_file(
            &path(&format!("/sizes/{size}")),
            &pattern(size, size),
            false,
        )
        .unwrap();
    }

    // one file changed in place over several sessions, checked against a plain buffer
    let edited = path("/edited.bin");
    let mut model = pattern(200_000, 1);
    fs.write_file(&edited, &model, false).unwrap();
    for (offset, len) in [(0, 10), (32_760, 20), (100_000, 70_000), (199_990, 40_000)] {
        let data = pattern(len, offset);
        let handle = fs.open_file(&edited, OpenOptions::read_write()).unwrap();
        handle.write_all_at(&data, offset as u64).unwrap();
        handle.close().unwrap();
        model.resize(model.len().max(offset + len), 0);
        model[offset..offset + len].copy_from_slice(&data);
    }
    let handle = fs.open_file(&edited, OpenOptions::read_write()).unwrap();
    handle.truncate(70_001).unwrap();
    model.truncate(70_001);
    handle.write_all_at(b"behind a gap", 150_000).unwrap();
    model.resize(150_000, 0);
    model.extend_from_slice(b"behind a gap");
    handle.close().unwrap();
    assert_eq!(fs.read_file(&edited).unwrap(), model);

    // names: shortened, non-ASCII, decomposed
    fs.write_file(&long('a'), b"long", false).unwrap();
    fs.create_dir(&path(&format!("/{}", "d".repeat(200))))
        .unwrap();
    fs.write_file(
        &path(&format!("/{}/inner", "d".repeat(200))),
        b"inner",
        false,
    )
    .unwrap();
    fs.write_file(&path("/Gr\u{fc}\u{df}e \u{1f680}.txt"), b"nfc", false)
        .unwrap();
    fs.write_file(&path("/cafe\u{301}.txt"), b"nfd", false)
        .unwrap();

    // moves and copies between short and long names, over existing files, of whole directories
    for name in ["/m1", "/m2", "/m3", "/gone"] {
        fs.write_file(&path(name), name.as_bytes(), false).unwrap();
    }
    fs.rename(&path("/m1"), &long('m'), false).unwrap();
    fs.rename(&path("/m2"), &path("/m3"), true).unwrap();
    fs.copy(&long('m'), &path("/copied"), false).unwrap();
    fs.copy(&path("/copied"), &long('n'), false).unwrap();
    fs.rename(&long('n'), &path("/back"), false).unwrap();
    fs.rename(&path("/m3"), &long('a'), true).unwrap();
    fs.create_dir_all(&path("/tree/one/two")).unwrap();
    fs.write_file(&path("/tree/one/two/leaf"), b"leaf", false)
        .unwrap();
    fs.rename(
        &path("/tree"),
        &path(&format!("/{}", "t".repeat(200))),
        false,
    )
    .unwrap();
    fs.delete(&path("/gone")).unwrap();
    fs.create_dir_all(&path("/removed/below")).unwrap();
    fs.delete_recursive(&path("/removed")).unwrap();

    // symlinks, one moved
    fs.create_symlink(&path("/link"), "edited.bin").unwrap();
    fs.create_symlink(&path("/dangling"), "nowhere").unwrap();
    fs.rename(&path("/dangling"), &long('l'), false).unwrap();

    assert_eq!(fs.read_dir(&CleartextPath::root()).unwrap().len(), 12);
    // a conflict copy as Google Drive names it, renamed by the listing
    fs.write_file(&path("/conflict.txt"), b"mine", false)
        .unwrap();
    let canonical = fs.ciphertext_path(&path("/conflict.txt")).unwrap();
    if canonical.ends_with("contents.c9r") {
        return; // shortened; this case is about plain files
    }
    fs.write_file(&path("/other"), b"theirs", false).unwrap();
    let stem = canonical.file_stem().unwrap().to_str().unwrap();
    std::fs::rename(
        fs.ciphertext_path(&path("/other")).unwrap(),
        canonical.with_file_name(format!("{stem} (1).c9r")),
    )
    .unwrap();
    assert_eq!(fs.read_dir(&CleartextPath::root()).unwrap().len(), 14);
    assert_eq!(fs.read_file(&path("/conflict (1).txt")).unwrap(), b"theirs");
    assert_eq!(fs.read_file(&path("/conflict.txt")).unwrap(), b"mine");
}

#[test]
#[ignore = "writes target/interop for the Java side"]
fn write_vaults_for_cryptofs() {
    let root = interop_dir().join("written");
    if root.exists() {
        std::fs::remove_dir_all(&root).unwrap();
    }
    for (name, cipher_combo, shortening_threshold) in [
        ("defaults", CipherCombo::SivGcm, 220),
        ("siv_ctrmac", CipherCombo::SivCtrMac, 220),
        ("threshold_36", CipherCombo::SivGcm, 36),
    ] {
        let vault = root.join(name).join("vault");
        std::fs::create_dir_all(root.join(name)).unwrap();
        let access = MasterkeyFileAccess::new(Vec::new());
        create_vault(
            &Storage::local(),
            &vault,
            PASSPHRASE,
            &CreateVaultOptions {
                cipher_combo,
                shortening_threshold,
                write_readme_files: false,
            },
            &access,
            &mut OsRng,
        )
        .unwrap();
        let fs = open(&vault);
        workload(&fs);
        fs.close().unwrap();
        // what a second session sees, nothing cached
        let expected = tree(&open(&vault));
        std::fs::write(
            root.join(name).join("expected.json"),
            serde_json::to_vec_pretty(&expected).unwrap(),
        )
        .unwrap();
    }
}

#[test]
#[ignore = "needs a vault made by another client in target/interop/foreign"]
fn reads_a_foreign_vault() {
    let foreign = interop_dir().join("foreign");
    let mut expected: Vec<ExpectedEntry> =
        serde_json::from_slice(&std::fs::read(foreign.join("expected.json")).unwrap()).unwrap();
    expected.sort();
    assert!(!expected.is_empty());
    assert_eq!(tree(&open(&foreign.join("vault"))), expected);
}
