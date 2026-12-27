//! What was changed through this file system, by node, and whether what somebody else says he changed
//! has arrived.
use super::nodes::entry_file_path;
use super::CryptoFs;
use crate::constants::{
    CONTENTS_FILE_NAME, CRYPTOMATOR_FILE_SUFFIX, DATA_DIR_NAME, DEFLATED_FILE_SUFFIX,
};
use crate::fs::dir_stream::matches_encrypted_content_pattern;
use crate::storage::{read_fully_at, Contents, Mark, OpenFlags};
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

/// See [`CryptoFs::take_own_changes`].
#[derive(Debug, Default)]
pub struct OwnChanges {
    /// There were too many to remember.
    pub everything: bool,
    pub nodes: HashMap<PathBuf, Contents>,
}

/// Whether an entry of a content directory is one of the vault, and not a temporary file or a backup.
pub fn is_node_name(name: &str) -> bool {
    matches_encrypted_content_pattern(name)
        && (name.ends_with(CRYPTOMATOR_FILE_SUFFIX) || name.ends_with(DEFLATED_FILE_SUFFIX))
}

impl CryptoFs {
    /// The nodes that were changed on the storage since this was last asked, whoever wanted it and
    /// whatever was reported about it.
    pub fn take_own_changes(&self) -> OwnChanges {
        let changes = self.recorder.take();
        let data = self.vault_path.join(DATA_DIR_NAME);
        let mut nodes: HashMap<PathBuf, Contents> = HashMap::new();
        for (path, contents) in changes.paths {
            let Ok(relative) = path.strip_prefix(&data) else {
                continue;
            };
            let parts: Vec<_> = relative.iter().take(4).collect();
            let [first, second, node, rest @ ..] = &parts[..] else {
                continue;
            };
            if !node.to_str().is_some_and(is_node_name) {
                continue;
            }
            // Only the file with the contents has a mark that is looked for.
            let is_contents = rest.first().is_none_or(|file| *file == CONTENTS_FILE_NAME);
            let contents = match contents {
                Contents::Marked(_) if !is_contents => Contents::Unmarked,
                contents => contents,
            };
            let node = data.join(first).join(second).join(node);
            let known = nodes.entry(node).or_insert(contents);
            *known = contents.max(*known);
        }
        OwnChanges {
            everything: changes.everything,
            nodes,
        }
    }

    /// Whether the file of `node` has these bytes. Reads no more than them.
    pub fn has_mark(&self, node: &Path, mark: &Mark) -> io::Result<bool> {
        let file = self.storage.open(entry_file_path(node), OpenFlags::READ)?;
        let mut bytes = [0; 16];
        let read = read_fully_at(&*file, &mut bytes, mark.offset)?;
        Ok(read == bytes.len() && bytes == mark.bytes)
    }
}
