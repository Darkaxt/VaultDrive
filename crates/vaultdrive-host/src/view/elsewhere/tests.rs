//! A listing that is being made while something else changes.
use super::super::*;
use super::Different;
use crate::lock;
use vaultdrive_core::fs::CryptoFsOptions;

#[path = "../../../../vaultdrive-core/tests/common/mod.rs"]
mod common;

fn open_fs(vault: &std::path::Path) -> CryptoFs {
    use vaultdrive_core::{open_vault_with_key, Masterkey, Storage};
    let hex = common::fixture_meta(vault).masterkey_hex;
    let raw = data_encoding::HEXLOWER.decode(hex.as_bytes()).unwrap();
    let key = Masterkey::from_slice(&raw).unwrap();
    let opened = open_vault_with_key(&Storage::local(), vault, key).unwrap();
    CryptoFs::open(opened, CryptoFsOptions::default())
}

fn count(view: &VaultView, node: &Node) -> usize {
    view.list(node).unwrap().items.len()
}

#[test]
fn a_listing_that_is_being_made_is_not_lost_when_another_folder_goes() {
    let vault = common::copy_fixture("nested");
    let other = open_fs(vault.path());
    let shared = CleartextPath::parse("/shared");
    other.create_dir(&shared).unwrap();
    let view = VaultView::new(open_fs(vault.path()), Duration::from_secs(3600));
    let path: Vec<u16> = "\\shared".encode_utf16().collect();
    let Found::Node(node) = view.find(&path).unwrap() else {
        panic!("missing");
    };
    assert_eq!(count(&view, &node), 0);
    let content = other.mapper().ciphertext_dir(&shared).unwrap().path;
    let slot = lock(&view.listings).get(&content).unwrap().clone();
    let gone = "\\elsewhere".encode_utf16().collect();
    let different = || Different {
        any: true,
        gone: vec![std::clone::Clone::clone(&gone)],
        arrived: Vec::new(),
    };
    {
        let _being_made = lock(&slot);
        view.follow(different());
    }
    assert!(lock(&view.listings).contains_key(&content));
    let file = CleartextPath::parse("/shared/new.txt");
    other.write_file(&file, b"new", false).unwrap();
    // told although nobody asks, and looked at again although it is not old
    view.refresh(&content).unwrap();
    assert_eq!(view.take_changes().len(), 1);
    {
        let _being_made = lock(&slot);
        view.follow(different());
    }
    let file = CleartextPath::parse("/shared/newer.txt");
    other.write_file(&file, b"new", false).unwrap();
    assert_eq!(count(&view, &node), 2);
}
