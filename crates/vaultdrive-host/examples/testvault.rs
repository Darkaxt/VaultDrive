//! Makes a vault for `tools/mount-e2e.py`: `testvault NEW_VAULT PASSWORD SOURCE_FOLDER`.
//!
//! The vault gets a copy of the source folder and the folder `odd` with names no Windows program
//! can store. The contents of each file in there is its name.
use std::error::Error;
use std::path::Path;
use vaultdrive_core::fs::{CryptoFs, CryptoFsOptions};
use vaultdrive_core::{
    create_vault, open_vault, CleartextPath, CreateVaultOptions, MasterkeyFileAccess, OsRng,
    Storage,
};

const DECOMPOSED: &str = "re\u{301}sume\u{301}.txt";

fn main() -> Result<(), Box<dyn Error>> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let clean = args
        .iter()
        .position(|a| a == "--clean")
        .map(|i| args.remove(i))
        .is_some();
    let [vault, password, source] = args.as_slice() else {
        return Err("expected: [--clean] NEW_VAULT PASSWORD SOURCE_FOLDER".into());
    };
    let (storage, access) = (Storage::local(), MasterkeyFileAccess::new(Vec::new()));
    let mut options = CreateVaultOptions::default();
    if clean {
        options.write_readme_files = false;
    }
    let vault = Path::new(vault);
    create_vault(&storage, vault, password, &options, &access, &mut OsRng)?;
    let fs = CryptoFs::open(
        open_vault(&storage, vault, &access, password)?,
        CryptoFsOptions::default(),
    );
    copy(&fs, Path::new(source), &CleartextPath::root())?;
    if !clean {
        add_odd_names(&fs)?;
    }
    fs.close()?;
    Ok(())
}

fn copy(fs: &CryptoFs, from: &Path, to: &CleartextPath) -> Result<(), Box<dyn Error>> {
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let name = entry.file_name().into_string().map_err(|_| "bad name")?;
        let target = to.join(&name)?;
        if entry.file_type()?.is_dir() {
            fs.create_dir(&target)?;
            copy(fs, &entry.path(), &target)?;
        } else {
            let mut file = std::fs::File::open(entry.path())?;
            fs.write_from_reader(&target, &mut file, false)?;
            fs.set_times(&target, Some(entry.metadata()?.modified()?), None)?;
        }
    }
    Ok(())
}

fn add_odd_names(fs: &CryptoFs) -> Result<(), Box<dyn Error>> {
    let odd = CleartextPath::parse("/odd");
    fs.create_dir(&odd)?;
    for name in [
        "a:b.txt",
        "CON",
        "end.",
        "Twin.txt",
        "twin.txt",
        "plain.txt",
    ] {
        fs.write_file(&odd.join(name)?, name.as_bytes(), false)?;
    }
    // The core composes names like cryptofs does; the Android app does not.
    let stand_in = odd.join("stand-in")?;
    fs.write_file(&stand_in, DECOMPOSED.as_bytes(), false)?;
    let node = fs.ciphertext_path(&stand_in)?;
    let dir = fs.mapper().ciphertext_dir(&odd)?;
    let name = fs.mapper().ciphertext_file_name(&dir.dir_id, DECOMPOSED);
    std::fs::rename(node, dir.path.join(name))?;
    fs.create_symlink(&odd.join("link to twin.txt")?, "twin.txt")?;
    Ok(())
}
