//! Beacons: how the devices that have a vault open tell each other what they do. Each writes one small
//! file, `beacons/<id>.lock` beside `d`, and reads those of the others. As nobody else writes to it, a
//! sync client has nothing to resolve there. It is encrypted like a file of the vault.
//!
//! Comparable to the in-use files of cryptofs 2.13 (`org.cryptomator.cryptofs.inuse`), which need an
//! account and only say that a file is open. Cryptomator does not look at what is beside `d`.
use super::CryptoFs;
use crate::constants::{BEACON_DIR_NAME, BEACON_FILE_SUFFIX};
use crate::crypto::stream::{DecryptingReader, EncryptingWriter};
use crate::fs::invalid_data;
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

const VERSION: u32 = 1;
/// More than any device writes.
const MAX_SIZE: usize = 4 * 1024 * 1024;

/// What one device says. Paths are those of the ciphertext, relative to `d` and with `/`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Beacon {
    /// Set when it is written.
    #[serde(default)]
    pub version: u32,
    /// Another one each time a vault is unlocked.
    pub id: String,
    /// Grows each time this is written.
    pub beat: u64,
    /// Milliseconds since 1970, by the clock of the device.
    pub written: u64,
    /// The vault was locked there.
    pub ended: bool,
    /// Changes with lower numbers may be missing from `changes`.
    pub since: u64,
    /// What was changed, each with its number: a node, or a content directory for anything in it, or
    /// an empty path for anything at all.
    pub changes: Vec<(u64, String)>,
    /// Nodes that are open for writing.
    pub open: Vec<String>,
}

/// A beacon as it is found, without looking into it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeaconFile {
    pub id: String,
    pub len: u64,
    pub modified: Option<SystemTime>,
}

/// The name of a new beacon. Says nothing about the device.
pub fn new_beacon_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

fn is_beacon_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl CryptoFs {
    fn beacon_dir(&self) -> PathBuf {
        self.vault_path.join(BEACON_DIR_NAME)
    }

    fn beacon_path(&self, id: &str) -> io::Result<PathBuf> {
        if !is_beacon_id(id) {
            return Err(crate::fs::invalid_input("not the id of a beacon"));
        }
        Ok(self.beacon_dir().join(format!("{id}{BEACON_FILE_SUFFIX}")))
    }

    /// The beacons that are there. Copies a sync client made under other names are none.
    pub fn beacons(&self) -> io::Result<Vec<BeaconFile>> {
        let entries = match self.storage.read_dir(self.beacon_dir()) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let beacon = |entry: crate::storage::DirEntry| {
            let name = entry.file_name();
            let id = Path::new(&name)
                .to_str()?
                .strip_suffix(BEACON_FILE_SUFFIX)?;
            let metadata = entry.metadata();
            (metadata.is_file() && is_beacon_id(id)).then(|| BeaconFile {
                id: id.to_string(),
                len: metadata.len,
                modified: metadata.modified,
            })
        };
        Ok(entries.into_iter().filter_map(beacon).collect())
    }

    /// Fails if it is damaged, has not arrived completely, or is of another vault, beacon or version.
    pub fn read_beacon(&self, id: &str) -> io::Result<Beacon> {
        let sealed = self.storage.read_up_to(self.beacon_path(id)?, MAX_SIZE)?;
        let mut text = Vec::new();
        DecryptingReader::new(sealed.as_slice(), &self.cryptor).read_to_end(&mut text)?;
        let beacon: Beacon =
            serde_json::from_slice(&text).map_err(|_| invalid_data("not a beacon"))?;
        if beacon.version != VERSION || beacon.id != id {
            return Err(invalid_data("another beacon"));
        }
        Ok(beacon)
    }

    /// Writes over the one that is there: it stays the same file for a sync client, and who reads half
    /// of it notices.
    pub fn write_beacon(&self, beacon: &Beacon) -> io::Result<()> {
        self.assert_writable()?;
        let path = self.beacon_path(&beacon.id)?;
        let beacon = Beacon {
            version: VERSION,
            ..beacon.clone()
        };
        let sealed = {
            let mut rng = crate::fs::lock(&self.rng);
            let mut writer = EncryptingWriter::new(Vec::new(), &self.cryptor, &mut **rng);
            writer.write_all(&serde_json::to_vec(&beacon)?)?;
            writer.finish()?
        };
        match self.storage.write(&path, &sealed) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.storage.create_dir_all(self.beacon_dir())?;
                self.storage.write(&path, &sealed)
            }
            result => result,
        }
    }

    pub fn remove_beacon(&self, id: &str) -> io::Result<()> {
        self.assert_writable()?;
        self.storage.remove_file(self.beacon_path(id)?)
    }
}
