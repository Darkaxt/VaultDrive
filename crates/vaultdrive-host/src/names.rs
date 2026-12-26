//! What the entries of a directory are called on Windows, and which entry a name means.
//!
//! A vault can hold names a Windows drive cannot: `a:b`, `CON`, a trailing dot, or two names that
//! only differ in case. Those entries get an alias made from the name and its hash. Nothing is
//! renamed in the vault, and the alias of an entry is the same every time.
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use unicode_normalization::UnicodeNormalization;

/// The longest name of a file or directory on Windows, in UTF-16 units.
pub const MAX_NAME_UNITS: usize = 255;
/// A longer "extension" is part of the name.
const MAX_EXTENSION_UNITS: usize = 16;

/// Two names mean the same entry if these are equal. Upper case is what the Windows kernel takes for
/// it, because it compares the names a second time.
pub type Folded = Vec<u16>;

pub fn fold(name: &str) -> Folded {
    name.nfc()
        .collect::<String>()
        .encode_utf16()
        .map(upcase)
        .collect()
}

/// [`fold`] for a name from the system. `None` if it is no valid Unicode: a vault has no such names.
pub fn fold_wide(name: &[u16]) -> Option<Folded> {
    String::from_utf16(name).ok().map(|n| fold(&n))
}

/// Whether two names or paths differ in nothing but case. Unlike [`fold`] this keeps composed and
/// decomposed characters apart, as the kernel does.
pub fn same_but_for_case(a: &[u16], b: &[u16]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| upcase(*a) == upcase(*b))
}

#[cfg(windows)]
use crate::sys::upcase;

#[cfg(not(windows))]
fn upcase(unit: u16) -> u16 {
    let Some(c) = char::from_u32(unit.into()) else {
        return unit;
    };
    let mut upper = c.to_uppercase();
    match (upper.next(), upper.next()) {
        (Some(u), None) => u16::try_from(u32::from(u)).unwrap_or(unit),
        _ => unit,
    }
}

/// Whether Windows can have a file of this name.
pub fn is_representable(name: &str) -> bool {
    !name.is_empty()
        && name.encode_utf16().count() <= MAX_NAME_UNITS
        && !name.ends_with(['.', ' '])
        && !name.chars().any(is_forbidden)
        && !is_device(name)
}

fn is_forbidden(c: char) -> bool {
    c < ' ' || r#"<>:"/\|?*"#.contains(c)
}

/// `CON`, `NUL`, `COM1` and so on, also with something behind a dot.
fn is_device(name: &str) -> bool {
    let base = name.split('.').next().unwrap_or("").trim_end();
    let base = base.to_ascii_uppercase();
    match base.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" => true,
        _ => ["COM", "LPT"].iter().any(|port| {
            base.strip_prefix(port).is_some_and(|n| {
                let mut n = n.chars();
                matches!(
                    (n.next(), n.next()),
                    (Some('0'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'), None)
                )
            })
        }),
    }
}

/// `a:b.txt` → `a_b [3f2a9c].txt`, with `digits` digits of the hash of the exact name, and a number
/// unless it is 0.
fn alias(name: &str, digits: usize, number: usize) -> String {
    let hash: String = Sha256::digest(name.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mark = match number {
        0 => format!(" [{}]", &hash[..digits]),
        n => format!(" [{}-{n}]", &hash[..digits]),
    };
    let mut clean: String = name
        .chars()
        .map(|c| if is_forbidden(c) { '_' } else { c })
        .collect();
    clean.truncate(clean.trim_end_matches(['.', ' ']).len());
    if clean.is_empty() || is_device(&clean) {
        clean.insert(0, '_');
    }
    let (stem, extension) = match clean.rfind('.') {
        Some(dot) if dot > 0 && clean[dot..].encode_utf16().count() <= MAX_EXTENSION_UNITS => {
            clean.split_at(dot)
        }
        _ => (clean.as_str(), ""),
    };
    let mut room = MAX_NAME_UNITS - mark.len() - extension.encode_utf16().count();
    let stem: String = stem
        .chars()
        .take_while(|c| {
            let fits = c.len_utf16() <= room;
            room -= if fits { c.len_utf16() } else { room };
            fits
        })
        .collect();
    format!("{stem}{mark}{extension}")
}

/// The name an entry has on the drive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownName {
    pub name: String,
    /// The stored name is another one, so nothing may be written under this one.
    pub aliased: bool,
}

/// The names of one directory. Entry `i` is the `i`-th of the names it was made from.
#[derive(Debug, Clone, Default)]
pub struct NameIndex {
    shown: Vec<ShownName>,
    by_name: HashMap<Folded, usize>,
}

impl NameIndex {
    /// Of several names that are one to Windows, the first in `stored` keeps its name; pass them
    /// sorted, so that it is always the same one.
    pub fn new<'a>(stored: impl IntoIterator<Item = &'a str>) -> Self {
        let stored: Vec<&str> = stored.into_iter().collect();
        let mut by_name = HashMap::with_capacity(stored.len());
        let mut shown: Vec<Option<ShownName>> = Vec::with_capacity(stored.len());
        for (i, name) in stored.iter().enumerate() {
            let free = is_representable(name) && {
                let folded = fold(name);
                let free = !by_name.contains_key(&folded);
                if free {
                    by_name.insert(folded, i);
                }
                free
            };
            shown.push(free.then(|| ShownName {
                name: name.to_string(),
                aliased: false,
            }));
        }
        // After all real names, so that an alias never takes one.
        for (i, name) in stored.iter().enumerate() {
            if shown[i].is_some() {
                continue;
            }
            // Taken: a real name looks like this alias, or the same name is there twice.
            let alias = (6..=64)
                .step_by(2)
                .map(|digits| (digits, 0))
                .chain((1..).map(|number| (64, number)))
                .map(|(digits, number)| alias(name, digits, number))
                .find(|a| !by_name.contains_key(&fold(a)))
                .expect("one of any number of names is free");
            by_name.insert(fold(&alias), i);
            shown[i] = Some(ShownName {
                name: alias,
                aliased: true,
            });
        }
        Self {
            shown: shown.into_iter().flatten().collect(),
            by_name,
        }
    }

    pub fn shown(&self) -> &[ShownName] {
        &self.shown
    }

    pub fn find(&self, name: &Folded) -> Option<usize> {
        self.by_name.get(name).copied()
    }

    /// Inserts a representable, non-colliding name in place (Point 12). Returns `None` if a
    /// case/NFC twin already exists.
    pub fn insert_unaliased(&mut self, name: &str) -> Option<usize> {
        if !is_representable(name) {
            return None;
        }
        let folded = fold(name);
        if self.by_name.contains_key(&folded) {
            return None;
        }
        let idx = self.shown.len();
        self.by_name.insert(folded, idx);
        self.shown.push(ShownName {
            name: name.to_string(),
            aliased: false,
        });
        Some(idx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(stored: &[&str]) -> Vec<String> {
        let index = NameIndex::new(stored.iter().copied());
        let shown: Vec<String> = index.shown().iter().map(|s| s.name.clone()).collect();
        for (i, name) in shown.iter().enumerate() {
            assert!(is_representable(name), "{name:?}");
            assert_eq!(index.find(&fold(name)), Some(i), "{name:?}");
        }
        shown
    }

    #[test]
    fn an_alias_is_free_even_if_all_shorter_ones_are_real_names() {
        let taken = (6..=64)
            .step_by(2)
            .map(|digits| alias("a:b.txt", digits, 0));
        let mut stored: Vec<String> = taken.collect();
        stored.push("a:b.txt".into());
        stored.push("a:b.txt".into());
        let stored: Vec<&str> = stored.iter().map(String::as_str).collect();
        names(&stored);
    }

    #[test]
    fn ordinary_names_stay_and_are_found_in_any_case_and_composition() {
        let stored = [
            "Report.PDF",
            "caf\u{e9}",
            "re\u{301}sume\u{301}.txt",
            "\u{65e5}\u{672c}",
            ".git",
            "a b",
            "COM10",
            "console.log",
        ];
        assert_eq!(names(&stored), stored);
        let index = NameIndex::new(stored);
        for (name, i) in [
            ("report.pdf", 0),
            ("CAFE\u{301}", 1),
            ("R\u{c9}SUM\u{c9}.TXT", 2),
            (".GIT", 4),
        ] {
            assert_eq!(index.find(&fold(name)), Some(i), "{name}");
        }
        assert_eq!(index.find(&fold("missing")), None);
    }

    #[test]
    fn names_windows_cannot_have_get_an_alias() {
        for bad in [
            "a:b.txt",
            "what?",
            "CON",
            "nul.txt",
            "NUL.tar.gz",
            "com1",
            "LPT\u{b2}",
            "dot.",
            "space ",
            "...",
            ".",
            "..",
            "tab\t",
            "a/b",
            "a\\b",
            "???",
        ] {
            assert!(!is_representable(bad), "{bad:?}");
            let shown = names(&[bad]);
            assert!(shown[0].contains(" ["), "{shown:?}");
            assert_eq!(shown, names(&[bad]), "the same every time");
            assert!(NameIndex::new([bad]).shown()[0].aliased);
        }
        assert!(names(&["a:b.txt"])[0].starts_with("a_b ["));
        assert!(names(&["a:b.txt"])[0].ends_with("].txt"));
        assert_ne!(names(&["a:b"]), names(&["a?b"]));
    }

    #[test]
    fn long_names_are_cut_and_keep_their_extension() {
        for c in ["x", "\u{e9}", "\u{1f680}"] {
            let long = format!("{}.jpg", c.repeat(300));
            let shown = names(&[&long]);
            assert!(shown[0].ends_with("].jpg"));
            assert!(shown[0].encode_utf16().count() > MAX_NAME_UNITS - 2);
        }
        let no_extension = format!("a.{}", "x".repeat(300));
        assert_eq!(names(&[&no_extension])[0].len(), MAX_NAME_UNITS);
    }

    #[test]
    fn twins_are_all_shown_and_the_first_keeps_its_name() {
        let shown = names(&["Twin.txt", "twin.txt", "TWIN.txt"]);
        assert_eq!(shown[0], "Twin.txt");
        assert!(shown[1].starts_with("twin [") && shown[2].starts_with("TWIN ["));
        let shown = names(&["caf\u{e9}", "cafe\u{301}"]);
        assert_eq!(shown[0], "caf\u{e9}");
        assert!(shown[1].contains(" ["));
    }

    #[test]
    fn an_alias_never_takes_a_real_name() {
        let taken = names(&["a:b"]).remove(0);
        let shown = names(&["a:b", &taken]);
        assert_eq!(shown[1], taken);
        assert_ne!(shown[0], taken);
    }

    #[test]
    fn case_is_what_the_kernel_takes_for_it() {
        let wide = |s: &str| s.encode_utf16().collect::<Vec<_>>();
        assert!(same_but_for_case(
            &wide("\\Caf\u{e9}"),
            &wide("\\CAF\u{c9}")
        ));
        assert!(!same_but_for_case(&wide("caf\u{e9}"), &wide("cafe\u{301}")));
        assert_ne!(fold("stra\u{df}e"), fold("STRASSE"));
        assert!(fold_wide(&[0xd800]).is_none());
    }
}
