//! Reading source files with care, and zips: written as a stream, so nothing is ever staged
//! elsewhere, and read back entry by entry.
use crate::hash::{hash_reader, HashingWriter};
use crate::tree::Tree;
use crate::walk::{is_online_only, Entry, Kind};
use crate::win::{local_time, unix_seconds};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use zip::write::{ExtendedFileOptions, FileOptions};
use zip::{CompressionMethod, DateTime, ExtraField, ZipArchive, ZipWriter};

#[derive(Debug)]
pub enum CopyError {
    /// This entry of the source is the problem.
    Source {
        path: String,
        reason: String,
    },
    Target(io::Error),
}

impl From<zip::result::ZipError> for CopyError {
    fn from(e: zip::result::ZipError) -> Self {
        Self::Target(e.into())
    }
}

/// Copies one source file to `out` and returns its hash. Fails if the file is not, or does not stay,
/// as the plan describes it.
pub fn read_source(
    root: &mut Tree,
    entry: &Entry,
    out: &mut impl Write,
    buf: &mut [u8],
    progress: &mut dyn FnMut(u64),
) -> Result<String, CopyError> {
    let problem = |reason: String| CopyError::Source {
        path: entry.path.clone(),
        reason,
    };
    let unreadable = |e: io::Error| problem(format!("cannot be read: {e}"));
    let path = root.path(&entry.path).map_err(unreadable)?;
    let now = std::fs::symlink_metadata(&path).map_err(unreadable)?;
    if !now.is_file() {
        return Err(problem("is not a file any more; scan again".into()));
    }
    if is_online_only(&now) {
        return Err(problem(
            "is not on this computer any more, only online".into(),
        ));
    }
    let mut file = File::open(&path).map_err(unreadable)?;
    let unchanged = |file: &File| -> Result<(), CopyError> {
        let meta = file.metadata().map_err(unreadable)?;
        // Some drives store no time for empty files: listed they are from 1970, opened from now. There
        // is nothing in them that could have changed.
        let same_time = entry.size == 0 || meta.last_write_time() == entry.modified;
        if meta.len() == entry.size && same_time {
            Ok(())
        } else {
            Err(problem("changed since the scan; scan again".into()))
        }
    };
    unchanged(&file)?;
    let mut out = HashingWriter::new(out);
    loop {
        let n = match file.read(buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(unreadable(e)),
        };
        out.write_all(&buf[..n]).map_err(CopyError::Target)?;
        progress(n as u64);
    }
    unchanged(&file)?;
    let (_, hash, len) = out.finish();
    if len != entry.size {
        return Err(problem(format!(
            "has {len} bytes instead of {}",
            entry.size
        )));
    }
    Ok(hash)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    /// As in the zip: with `/`, and one at the end for folders.
    pub name: String,
    pub size: u64,
    pub modified: u64,
    /// Empty for folders.
    pub sha256: String,
}

impl Member {
    pub fn is_dir(&self) -> bool {
        self.name.ends_with('/')
    }
}

/// From this size on a file gets the 64-bit fields; well below 4 GiB, since compressing can add bytes.
const LARGE_FILE: u64 = 0xF000_0000;

fn options(entry: &Entry) -> Result<FileOptions<'static, ExtendedFileOptions>, CopyError> {
    let mut options = FileOptions::<ExtendedFileOptions>::default()
        .compression_method(CompressionMethod::Deflated)
        .large_file(entry.size >= LARGE_FILE)
        .last_modified_time(DateTime::default());
    if let Some(t) = local_time(entry.modified) {
        // years before 1980 do not fit this field; the ones below have the real time
        if let Ok(time) = DateTime::from_date_and_time(
            t.wYear,
            t.wMonth as u8,
            t.wDay as u8,
            t.wHour as u8,
            t.wMinute as u8,
            t.wSecond as u8,
        ) {
            options = options.last_modified_time(time);
        }
    }
    // NTFS times: exact, understood by 7-Zip and WinRAR
    let mut ntfs = vec![0, 0, 0, 0, 1, 0, 24, 0];
    for _ in 0..3 {
        ntfs.extend(entry.modified.to_le_bytes());
    }
    options.add_extra_data(0x000a, ntfs, false)?;
    if let Some(seconds) = unix_seconds(entry.modified) {
        let mut unix = vec![1];
        unix.extend(seconds.to_le_bytes());
        options.add_extra_data(0x5455, unix, false)?;
    }
    Ok(options)
}

/// Writes the zip of a project. `members` are its folder and everything in it that is not left out.
pub fn write_zip<W: Write>(
    root: &mut Tree,
    project: &str,
    members: &[&Entry],
    out: W,
    buf: &mut [u8],
    progress: &mut dyn FnMut(u64),
) -> Result<(W, Vec<Member>), CopyError> {
    let above = project.len() - crate::walk::name_of(project).len();
    let mut zip = ZipWriter::new_stream(out);
    let mut written = Vec::with_capacity(members.len());
    for entry in members {
        let mut name = entry.path[above..].replace('\\', "/");
        let sha256 = if entry.kind == Kind::Dir {
            name.push('/');
            zip.add_directory(name.as_str(), options(entry)?)?;
            String::new()
        } else {
            zip.start_file(name.as_str(), options(entry)?)?;
            read_source(root, entry, &mut zip, buf, progress)?
        };
        written.push(Member {
            name,
            size: entry.size,
            modified: entry.modified,
            sha256,
        });
    }
    Ok((zip.finish()?.into_inner(), written))
}

pub struct ZipCheck {
    pub problems: Vec<String>,
    /// The members that could be read, with the hash of what was read.
    pub read: Vec<(usize, String)>,
}

/// Compares a zip with what was put into it. `wanted` limits the reading to some members; without it
/// all are read.
pub fn check_zip(
    path: &Path,
    expected: &[Member],
    wanted: Option<&[usize]>,
    buf: &mut [u8],
    progress: &mut dyn FnMut(u64),
) -> io::Result<ZipCheck> {
    let mut archive = ZipArchive::new(BufReader::new(File::open(path)?))?;
    let mut problems = Vec::new();
    let mut read = Vec::new();
    if archive.len() != expected.len() {
        problems.push(format!(
            "has {} entries instead of {}",
            archive.len(),
            expected.len()
        ));
    }
    let positions: HashMap<String, usize> = (0..archive.len())
        .filter_map(|i| archive.name_for_index(i).map(|n| (n.to_string(), i)))
        .collect();
    let all: Vec<usize>;
    let wanted = match wanted {
        Some(some) => some,
        None => {
            all = (0..expected.len()).collect();
            &all
        }
    };
    for index in wanted {
        let member = &expected[*index];
        let Some(position) = positions.get(&member.name) else {
            problems.push(format!("{} is missing", member.name));
            continue;
        };
        let mut file = match archive.by_index(*position) {
            Ok(file) => file,
            Err(e) => {
                problems.push(format!("{}: {e}", member.name));
                continue;
            }
        };
        let modified = file.extra_data_fields().find_map(|f| match f {
            ExtraField::Ntfs(times) => Some(times.mtime()),
            _ => None,
        });
        if modified != Some(member.modified) {
            problems.push(format!("{} has another time", member.name));
        }
        if member.is_dir() {
            continue;
        }
        match hash_reader(&mut file, buf, &mut *progress) {
            Ok((hash, len)) => {
                if (&hash, len) != (&member.sha256, member.size) {
                    problems.push(format!("{} has other contents", member.name));
                }
                read.push((*index, hash));
            }
            Err(e) => problems.push(format!("{}: {e}", member.name)),
        }
    }
    Ok(ZipCheck { problems, read })
}
