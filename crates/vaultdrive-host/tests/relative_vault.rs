//! The vault is given by a path relative to the working directory, which belongs to the whole process:
//! hence a program of its own.
#![cfg(windows)]
#[path = "../../vaultdrive-core/tests/common/mod.rs"]
mod common;

use std::collections::HashSet;
use std::path::Path;
use std::time::{Duration, Instant};
use vaultdrive_core::fs::{CryptoFs, CryptoFsOptions};
use vaultdrive_core::{open_vault_with_key, Masterkey, Storage};
use vaultdrive_host::view::{Found, OpenNode, VaultView};

fn view(vault: &Path, meta: &common::FixtureMeta) -> VaultView {
    let raw = data_encoding::HEXLOWER.decode(meta.masterkey_hex.as_bytes());
    let key = Masterkey::from_slice(&raw.unwrap()).unwrap();
    let vault = open_vault_with_key(&Storage::local(), vault, key).unwrap();
    let fs = CryptoFs::open(vault, CryptoFsOptions::default());
    VaultView::new(fs, Duration::from_secs(3600))
}

fn create(view: &VaultView) -> OpenNode {
    let path: Vec<u16> = "\\new.txt".encode_utf16().collect();
    let open = view.create_file(&path, true).unwrap();
    view.hold_new(&open);
    open
}

#[test]
fn a_vault_with_a_relative_path_tells_and_hears() {
    let dir = common::copy_fixture("nested");
    let meta = common::fixture_meta(dir.path());
    std::env::set_current_dir(dir.path().parent().unwrap()).unwrap();
    let name = Path::new(dir.path().file_name().unwrap());
    let (here, there) = (view(name, &meta), view(dir.path(), &meta));
    for (from, to) in [(&here, &there), (&there, &here)] {
        let Found::Node(root) = to.find(&[u16::from(b'\\')]).unwrap() else {
            panic!("no root");
        };
        to.list(&root).unwrap();
        to.take_changes();
        let open = create(from);
        from.write(&open, b"new", 0, false, false).unwrap();
        from.flush(&open).unwrap();
        let later = Duration::from_secs(if std::ptr::eq(from, &here) { 6 } else { 60 });
        from.send_beacon(Instant::now() + later).unwrap();
        for dir in to.look_at_beacons(&HashSet::new(), true).unwrap().affected {
            to.refresh(&dir).unwrap();
        }
        let path = open.node().item.unwrap().ciphertext_path().to_path_buf();
        assert!(to.is_in_use_elsewhere(&path));
        assert!(to.is_in_use_elsewhere(&std::path::absolute(&path).unwrap()));
        from.cleanup(&open).unwrap();
        from.send_beacon(Instant::now() + later * 2).unwrap();
        for dir in to.look_at_beacons(&HashSet::new(), true).unwrap().affected {
            to.refresh(&dir).unwrap();
        }
        assert!(to.has_changes());
        from.can_delete(&open).unwrap();
        from.delete(&open).unwrap();
        from.send_beacon(Instant::now() + later * 4).unwrap();
        for dir in to.look_at_beacons(&HashSet::new(), true).unwrap().affected {
            to.refresh(&dir).unwrap();
        }
    }
    std::env::set_current_dir(std::env::temp_dir()).unwrap(); // or the folder cannot be removed
}
