//! `decisions.txt`: what the owner decided about single folders. One decision per line, the word and
//! the path below the source; lines that start with `#` are comments.
use crate::error::{Error, Result};
use crate::walk::fold;
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Not decided yet.
    Open,
    /// Copy it although it looks like a build folder.
    Keep,
    /// Leave it out, unless git turns out to track something in it.
    Exclude,
    /// Leave it out with everything git tracks in it.
    ExcludeAll,
    /// Make this folder one zip.
    Zip,
    /// Copy file by file although it looks like a project.
    Plain,
}

impl Decision {
    const WORDS: [(&'static str, Self); 6] = [
        ("?", Self::Open),
        ("keep", Self::Keep),
        ("exclude", Self::Exclude),
        ("exclude-all", Self::ExcludeAll),
        ("zip", Self::Zip),
        ("plain", Self::Plain),
    ];

    pub fn leaves_out(self) -> bool {
        matches!(self, Self::Exclude | Self::ExcludeAll)
    }
}

pub const HEADER: &str = "\
# Decisions about the migration. Change `?` to one of these words, then run `scan` again:
#   keep         copy the folder although it looks like a build folder
#   exclude      leave the file or folder out
#   exclude-all  leave it out even if git tracks files in it or it contains a repository
#   zip          make the folder one zip
#   plain        copy the folder file by file although it looks like a project
# A path that begins or ends with a space needs quotes: keep \"folder \\file \"
";

/// A path as it is written in a decision.
pub fn quoted(path: &str) -> String {
    if path.trim() == path {
        path.to_owned()
    } else {
        format!("\"{path}\"")
    }
}

#[derive(Debug, Default)]
pub struct Decisions {
    lines: Vec<(String, Decision)>,
}

impl Decisions {
    pub fn parse(text: &str) -> Result<Self> {
        let mut lines: Vec<(String, Decision)> = Vec::new();
        for (number, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
            let line = line.trim_start();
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
            let path = path.trim_start();
            // no name in Windows has quotes in it
            let path =
                match path.strip_prefix('"') {
                    Some(rest) => rest
                        .trim_end()
                        .strip_suffix('"')
                        .ok_or_else(|| problem("the closing quote is missing"))?,
                    None if path.trim_end() != path => return Err(problem(
                        "ends with a space; delete it, or put the path in quotes if it belongs \
                         to the name",
                    )),
                    None => path,
                };
            let path = path.replace('/', r"\").trim_matches('\\').to_owned();
            if path.is_empty() {
                return Err(problem("a word and a path are needed"));
            }
            if lines.iter().any(|(p, _)| *p == path) {
                return Err(problem("there is a decision about this path already"));
            }
            lines.push((path, decision));
        }
        Ok(Self { lines })
    }

    pub fn mentions(&self, path: &str) -> bool {
        self.lines.iter().any(|(p, _)| fold(p) == fold(path))
    }

    /// Finds the entry each decision is about. Upper and lower case may differ, but not if that
    /// leaves a choice.
    pub fn resolve<'a>(&self, paths: impl Iterator<Item = &'a str>) -> Result<Resolved> {
        let mut out = Resolved::default();
        if self.lines.is_empty() {
            return Ok(out);
        }
        let mut wanted: HashMap<String, Vec<&str>> = HashMap::new();
        for (path, _) in &self.lines {
            wanted.entry(fold(path)).or_default();
        }
        for path in paths {
            if let Some(found) = wanted.get_mut(&fold(path)) {
                found.push(path);
            }
        }
        for (path, decision) in &self.lines {
            let found = &wanted[&fold(path)];
            let entry = match found.as_slice() {
                [] => {
                    out.missing.push((path.clone(), *decision));
                    continue;
                }
                some if some.contains(&path.as_str()) => path.as_str(),
                [one] => one,
                _ => {
                    return Err(Error::new(format!(
                        "decisions: `{path}` can mean {}; write it exactly",
                        found.join(" or ")
                    )))
                }
            };
            if out.by_path.insert(entry.to_owned(), *decision).is_some() {
                return Err(Error::new(format!(
                    "decisions: there are two about `{entry}`"
                )));
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Default)]
pub struct Resolved {
    by_path: HashMap<String, Decision>,
    /// About something the source does not have.
    pub missing: Vec<(String, Decision)>,
}

impl Resolved {
    pub fn get(&self, path: &str) -> Option<Decision> {
        self.by_path.get(path).copied()
    }

    /// All decisions, also those about something the source does not have.
    pub fn all(&self) -> impl Iterator<Item = (&str, Decision)> {
        let there = self.by_path.iter().map(|(p, d)| (p.as_str(), *d));
        there.chain(self.missing.iter().map(|(p, d)| (p.as_str(), *d)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_words_and_finds_the_paths() {
        let text =
            "\u{feff}# note\r\nKEEP  Code\\a b\\bin\r\n? x/y/\n\nexclude \"end \"\nzip gone\n";
        let paths = [r"code\A B\bin", r"x\y", "end", "end "];
        let d = Decisions::parse(text).unwrap();
        let d = d.resolve(paths.into_iter()).unwrap();
        assert_eq!(d.get(r"code\A B\bin"), Some(Decision::Keep));
        assert_eq!(d.get(r"x\y"), Some(Decision::Open));
        assert_eq!(d.get("end "), Some(Decision::Exclude));
        assert_eq!(d.get("end"), None);
        assert_eq!(d.missing, [("gone".to_owned(), Decision::Zip)]);
        for wrong in [
            "keep",
            "maybe x",
            "keep x\nexclude x",
            "exclude x ",
            "keep \"x",
        ] {
            assert!(Decisions::parse(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn a_decision_is_never_about_two_things() {
        let resolve = |text: &str, paths: &[&str]| {
            let decisions = Decisions::parse(text).unwrap();
            decisions.resolve(paths.iter().copied())
        };
        assert!(resolve("exclude photos", &["Photos", "PHOTOS"]).is_err());
        let exact = resolve("exclude photos", &["Photos", "photos"]).unwrap();
        assert_eq!(exact.get("Photos"), None);
        assert_eq!(exact.get("photos"), Some(Decision::Exclude));
        assert!(resolve("keep x\nexclude X", &["x"]).is_err());
    }
}
