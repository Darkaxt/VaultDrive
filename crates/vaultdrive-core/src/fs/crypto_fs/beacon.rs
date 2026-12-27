//! Beacons: how the devices that have a vault open tell each other what they do. Each writes one small
//! file, `beacons/<id>.lock` beside `d`, and reads those of the others. As nobody else writes to it, a
//! sync client has nothing to resolve there. It is encrypted like a file of the vault.
//!
//! Comparable to the in-use files of cryptofs 2.13 (`org.cryptomator.cryptofs.inuse`), which need an
//! account and only say that a file is open. Cryptomator does not look at what is beside `d`.
use super::changes::is_node_name;
use super::CryptoFs;
use crate::constants::{BEACON_DIR_NAME, BEACON_FILE_SUFFIX};
use crate::crypto::stream::{DecryptingReader, EncryptingWriter};
use crate::fs::invalid_data;
use crate::storage::Mark;
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

const VERSION: u32 = 1;
/// More than any device writes.
const MAX_SIZE: usize = 4 * 1024 * 1024;

/// Something that was changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub number: u64,
    /// A node, or a content directory for anything in it, or empty for anything at all.
    pub place: String,
    /// How to see that the contents of the node have arrived.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mark: Option<Mark>,
}

/// What one device says. Paths are those of the ciphertext, relative to `d` and with `/`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Beacon {
    /// Set when it is written.
    #[serde(default)]
    pub version: u32,
    /// Another one each time a vault is unlocked.
    pub id: String,
    /// Grows each time this is written, from 1.
    pub beat: u64,
    /// Milliseconds since 1970, by the clock of the device.
    pub written: u64,
    /// The vault was locked there.
    pub ended: bool,
    /// Changes with lower numbers may be missing from `changes`.
    pub since: u64,
    /// The number of the last change there was, from 1.
    pub last: u64,
    /// By number.
    pub changes: Vec<Change>,
    /// Nodes that are open for writing, or content directories with such nodes, or an empty path for
    /// anything at all.
    pub open: Vec<String>,
}

impl Beacon {
    /// Whether no device would write that. Nothing of it may be believed then. A number may be missing
    /// if the same place was changed again, but never the last one, unless all are too old.
    fn is_inconsistent(&self) -> bool {
        let numbers = || self.changes.iter().map(|c| c.number);
        let is_newest_there = match self.changes.last() {
            Some(newest) => newest.number == self.last,
            None => self.last == 0 || self.since == self.last.saturating_add(1),
        };
        self.beat == 0
            || !is_newest_there
            || self.since > self.last.saturating_add(1)
            || numbers().any(|n| n == 0 || n < self.since)
            || numbers().zip(numbers().skip(1)).any(|(a, b)| a >= b)
            || !self.changes.iter().all(|c| is_place(&c.place))
            || !self.open.iter().all(|place| is_place(place))
    }
}

/// Whether it can be the path of a node or a content directory, or is empty.
fn is_place(place: &str) -> bool {
    let is_name =
        |part: &&str| !matches!(*part, "" | "." | "..") && !part.contains([':', '\\', '\0']);
    let parts: Vec<_> = place.split('/').collect();
    match parts[..] {
        [""] => true,
        [_, _] => parts.iter().all(is_name),
        [_, _, node] => parts.iter().all(is_name) && is_node_name(node),
        _ => false,
    }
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
        if beacon.version != VERSION || beacon.id != id || beacon.is_inconsistent() {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn beacon(since: u64, last: u64, numbers: &[u64]) -> Beacon {
        let change = |number: &u64| Change {
            number: *number,
            place: String::new(),
            mark: None,
        };
        Beacon {
            beat: 1,
            since,
            last,
            changes: numbers.iter().map(change).collect(),
            ..Beacon::default()
        }
    }

    #[test]
    fn numbers_that_cannot_be_are_noticed() {
        for good in [
            beacon(0, 0, &[]),
            beacon(0, 3, &[1, 3]),
            beacon(4, 3, &[]),
            beacon(3, 3, &[3]),
            beacon(u64::MAX, u64::MAX, &[u64::MAX]),
        ] {
            assert!(!good.is_inconsistent(), "{good:?}");
        }
        let never = Beacon {
            beat: 0,
            ..beacon(0, 0, &[])
        };
        for bad in [
            never,
            beacon(5, 3, &[]),
            beacon(0, 3, &[]),
            beacon(0, 2, &[1]),
            beacon(0, 1, &[2]),
            beacon(2, 3, &[1, 3]),
            beacon(0, 3, &[0, 3]),
            beacon(0, 3, &[3, 3]),
            beacon(0, 1, &[3, 1]),
        ] {
            assert!(bad.is_inconsistent(), "{bad:?}");
        }
    }

    #[test]
    fn places_that_cannot_be_are_noticed() {
        let node = format!("AA/BB/{}.c9r", "x".repeat(24));
        for good in ["", "AA/BB", &node] {
            assert!(is_place(good), "{good}");
        }
        let above = format!("AA/../{}.c9r", "x".repeat(24));
        for bad in [
            "AA", "/", "AA/", "../..", "AA/BB/C", "C:/b", "a\\b/c", &above, "a/b/c/d",
        ] {
            assert!(!is_place(bad), "{bad}");
        }
    }
}
