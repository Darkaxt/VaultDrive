//! `decisions.txt`: what the owner decided about single folders. One decision per line, the word and
//! the path below the source; lines that start with `#` are comments.
use crate::error::{Error, Result};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Not decided yet.
    Open,
    /// Copy it although it looks like a build folder.
    Keep,
    /// Leave it out.
    Exclude,
    /// Make this folder one zip.
    Zip,
    /// Copy file by file although it looks like a project.
    Plain,
}

impl Decision {
    const WORDS: [(&'static str, Self); 5] = [
        ("?", Self::Open),
        ("keep", Self::Keep),
        ("exclude", Self::Exclude),
        ("zip", Self::Zip),
        ("plain", Self::Plain),
    ];
}

pub const HEADER: &str = "\
# Decisions about the migration. Change `?` to one of these words, then run `scan` again:
#   keep     copy the folder although it looks like a build folder
#   exclude  leave the file or folder out
#   zip      make the folder one zip
#   plain    copy the folder file by file although it looks like a project
";

#[derive(Debug, Default)]
pub struct Decisions {
    /// By the lower-case path.
    by_path: BTreeMap<String, (String, Decision)>,
}

impl Decisions {
    pub fn parse(text: &str) -> Result<Self> {
        let mut by_path = BTreeMap::new();
        for (number, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let problem =
                |what: &str| Error::new(format!("decisions, line {}: {what}", number + 1));
            let (word, path) = line
                .split_once(char::is_whitespace)
                .ok_or_else(|| problem("a word and a path are needed"))?;
            let decision = Decision::WORDS
                .iter()
                .find(|(w, _)| w.eq_ignore_ascii_case(word))
                .ok_or_else(|| problem(&format!("unknown word `{word}`")))?
                .1;
            let path = path.trim().replace('/', r"\");
            let path = path.trim_matches('\\').to_owned();
            if by_path
                .insert(path.to_lowercase(), (path, decision))
                .is_some()
            {
                return Err(problem("there is a decision about this path already"));
            }
        }
        Ok(Self { by_path })
    }

    pub fn get(&self, path: &str) -> Option<Decision> {
        if self.by_path.is_empty() {
            return None;
        }
        self.by_path.get(&path.to_lowercase()).map(|(_, d)| *d)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, Decision)> {
        self.by_path.values().map(|(p, d)| (p.as_str(), *d))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_words_and_paths_with_spaces() {
        let d = Decisions::parse("\u{feff}# note\r\nKEEP  Code\\a b\\bin\r\n? x/y/\n\n").unwrap();
        assert_eq!(d.get(r"code\A B\bin"), Some(Decision::Keep));
        assert_eq!(d.get(r"x\y"), Some(Decision::Open));
        assert_eq!(d.get("x"), None);
        for wrong in ["keep", "maybe x", "keep x\nexclude X"] {
            assert!(Decisions::parse(wrong).is_err(), "{wrong}");
        }
    }
}
