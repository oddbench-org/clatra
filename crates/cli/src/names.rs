//! Names of the storage on a local disk. Any member can choose a name, so a
//! name must not leave the target directory, hide among others, or change the
//! terminal.

use std::collections::BTreeMap;

use unicode_normalization::UnicodeNormalization;

/// Most file systems take names of up to 255 bytes, Windows 255 UTF-16 units,
/// which is never more.
const MAX_BYTES: usize = 255;

/// Characters that change how the text around them looks: they can make a name
/// read as another one, such as `cod.exe` as `exe.doc`.
pub fn is_deceptive(c: char) -> bool {
    c.is_control()
        || matches!(c,
            // Direction marks, embeddings, overrides, isolates and what came before them.
            '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{206f}'
            // Line and paragraph separators, the byte order mark, and spaces
            // and joiners that cannot be seen.
            | '\u{2028}' | '\u{2029}' | '\u{feff}' | '\u{200b}' | '\u{2060}'..='\u{2064}' | '\u{180e}'
            | '\u{ad}' | '\u{34f}'
            // Letters of Korean that stand for none, and tags, which can hold a whole text.
            | '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}' | '\u{e0000}'..='\u{e007f}')
}

/// Printable form: control characters, which could move the cursor or change
/// the terminal, and characters that change the direction of the text are
/// shown as escapes.
pub fn escape(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if is_deceptive(c) {
            out.push_str(&format!("\\u{{{:x}}}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// Why a name cannot be used on the local disk. `windows` adds the rules of
/// Windows; elsewhere they apply only if asked for.
pub fn why_not(name: &str, windows: bool) -> Option<&'static str> {
    // The storage already refuses empty names, ".", "..", "/" and NUL.
    if name.chars().any(char::is_control) {
        return Some("has a control character");
    }
    if name.chars().any(is_deceptive) {
        return Some("has a character that changes how the name reads");
    }
    if name.len() > MAX_BYTES {
        return Some("is longer than most disks allow");
    }
    if name.contains('\\') {
        return Some("has a backslash, a separator on Windows");
    }
    if windows {
        if name.contains(['<', '>', ':', '"', '|', '?', '*']) {
            return Some("has a character Windows does not allow");
        }
        if name.ends_with(['.', ' ']) {
            return Some("ends with a dot or a space, which Windows drops");
        }
        if is_reserved(name) {
            return Some("is a device name on Windows");
        }
    }
    None
}

fn is_reserved(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ');
    let stem = stem.to_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    let mut chars = stem.chars();
    let prefix: String = chars.by_ref().take(3).collect();
    let rest: String = chars.collect();
    let is_digit = matches!(
        rest.as_str(),
        "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9"
    ) || matches!(rest.as_str(), "¹" | "²" | "³");
    matches!(prefix.as_str(), "COM" | "LPT") && is_digit
}

/// A name that passes [`why_not`].
fn fix(name: &str, windows: bool) -> String {
    let bad = |c: char| {
        is_deceptive(c)
            || c == '\\'
            || (windows && ['<', '>', ':', '"', '|', '?', '*'].contains(&c))
    };
    // Cut first: a cut can end in what Windows does not take.
    let mut fixed: String = shorten(name, MAX_BYTES)
        .chars()
        .map(|c| if bad(c) { '_' } else { c })
        .collect();
    if windows {
        while fixed.ends_with(['.', ' ']) {
            fixed.pop();
            fixed.push('_');
        }
        if is_reserved(&fixed) {
            fixed.insert(0, '_');
        }
    }
    fixed
}

/// A name of at most `limit` bytes, keeping a short extension. A cut one
/// leaves room for a number too.
fn shorten(name: &str, limit: usize) -> String {
    if name.len() <= limit {
        return name.to_owned();
    }
    let room = limit.saturating_sub(16);
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e)
        .filter(|e| e.len() <= 16);
    let mut end = room - ext.map_or(0, |e| e.len() + 1);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    match ext {
        Some(ext) => format!("{}.{ext}", &name[..end]),
        None => name[..end].to_owned(),
    }
}

/// Names that a case-insensitive disk, or one that changes the Unicode form,
/// sees as the same. Upper case first, then lower: so the long s and s, or the
/// Kelvin sign and k, come out the same, as case folding has them. Seeing more
/// names as the same than a disk does only refuses or renames one more.
fn fold(name: &str) -> String {
    let nfc: String = name.nfc().collect();
    nfc.to_uppercase().to_lowercase().nfc().collect()
}

/// A name and why it cannot be used.
pub type Refused = (String, String);

/// Local names in order, and the names changed: from, to.
pub type Local = (Vec<String>, Vec<(String, String)>);

/// Local names for the entries of one directory, in the same order. Two names
/// that differ only in case or form are refused too, on every platform: the
/// target may be case-insensitive even where the system is not. With `rename`
/// names are changed instead and the changes are listed.
pub fn local_names(names: &[&str], windows: bool, rename: bool) -> Result<Local, Vec<Refused>> {
    let mut problems = Vec::new();
    let mut renamed = Vec::new();
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    let mut out = Vec::new();
    for name in names {
        let mut local = (*name).to_owned();
        if let Some(why) = why_not(name, windows) {
            if !rename {
                problems.push(((*name).to_owned(), why.to_owned()));
                continue;
            }
            local = fix(name, windows);
        }
        if let Some(other) = seen.get(&fold(&local)) {
            if !rename {
                let why = format!(
                    "is the same as '{}' where case does not matter",
                    escape(other)
                );
                problems.push(((*name).to_owned(), why));
                continue;
            }
            local = (2..)
                .map(|n| numbered(&local, n))
                .find(|candidate| !seen.contains_key(&fold(candidate)))
                .expect("some number is free");
        }
        if local != *name {
            renamed.push(((*name).to_owned(), local.clone()));
        }
        seen.insert(fold(&local), (*name).to_owned());
        out.push(local);
    }
    if problems.is_empty() {
        Ok((out, renamed))
    } else {
        Err(problems)
    }
}

/// `name (n).ext`
fn numbered(name: &str, n: u32) -> String {
    // Room for the number.
    let name = &shorten(name, MAX_BYTES - 12);
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => format!("{stem} ({n}).{ext}"),
        _ => format!("{name} ({n})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_that_leave_the_directory_or_change_the_terminal_are_refused() {
        for name in ["..\\..\\x", "a\\b", "bell\u{7}", "esc\u{1b}[2J"] {
            assert!(why_not(name, false).is_some(), "{name:?}");
        }
        assert_eq!(why_not("plain name.txt", false), None);
        assert_eq!(why_not("a:b", false), None);
    }

    #[test]
    fn windows_rules_apply_where_asked_for() {
        for name in [
            "CON",
            "con.txt",
            "Com1",
            "LPT¹.log",
            "CONIN$",
            "nul .x",
            "a:b",
            "x?",
            "end.",
            "end ",
        ] {
            assert!(why_not(name, true).is_some(), "{name:?}");
            assert_eq!(why_not(&fix(name, true), true), None, "{name:?}");
        }
        for name in ["CONSOLE", "COM10", "com", "LPT0", "a.b"] {
            assert_eq!(why_not(name, true), None, "{name:?}");
        }
    }

    #[test]
    fn names_the_same_without_case_are_refused_or_numbered() {
        let names = ["Report.txt", "report.TXT", "other"];
        let problems = local_names(&names, false, false).unwrap_err();
        assert_eq!(problems.len(), 1);
        assert_eq!(problems[0].0, "report.TXT");
        let (local, renamed) = local_names(&names, false, true).unwrap();
        assert_eq!(local, ["Report.txt", "report (2).TXT", "other"]);
        assert_eq!(renamed.len(), 1);
    }

    #[test]
    fn a_fixed_name_does_not_take_one_that_exists() {
        let (local, _) = local_names(&["a?", "a_"], true, true).unwrap();
        assert_eq!(local, ["a_", "a_ (2)"]);
    }

    #[test]
    fn long_names_are_refused_or_cut_keeping_the_extension() {
        let long = format!("{}.txt", "ж".repeat(200));
        assert!(why_not(&long, false).is_some());
        let cut = fix(&long, false);
        assert!(
            cut.len() <= MAX_BYTES - 16 && cut.ends_with(".txt"),
            "{cut}"
        );
        // Numbered after folding, still within the limit.
        let (a, b) = ("A".repeat(MAX_BYTES), "a".repeat(MAX_BYTES));
        let (local, _) = local_names(&[&a, &b], false, true).unwrap();
        assert!(local.iter().all(|n| n.len() <= MAX_BYTES), "{local:?}");
        // A cut that ends in a space is fixed for Windows.
        let spaced = format!("{}{}", "x".repeat(MAX_BYTES - 17), " ".repeat(40));
        assert_eq!(why_not(&fix(&spaced, true), true), None);
        assert_eq!(why_not(&cut, false), None);
    }

    #[test]
    fn names_the_same_after_case_folding_are_found() {
        let problems = local_names(&["s", "\u{17f}", "\u{212a}", "k"], false, false).unwrap_err();
        assert_eq!(problems.len(), 2);
    }

    #[test]
    fn control_characters_are_shown_escaped() {
        assert_eq!(escape("a\u{1b}[2Jb\n"), "a\\u{1b}[2Jb\\u{a}");
    }

    #[test]
    fn names_that_read_as_others_are_escaped_and_refused() {
        let name = "cod\u{202e}cod.exe";
        assert_eq!(escape(name), "cod\\u{202e}cod.exe");
        assert!(why_not(name, false).is_some());
        assert_eq!(fix(name, false), "cod_cod.exe");
        for c in [
            '\u{200f}',
            '\u{2066}',
            '\u{2029}',
            '\u{feff}',
            '\u{ad}',
            '\u{34f}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{2063}',
            '\u{206e}',
            '\u{e0041}',
        ] {
            assert!(why_not(&format!("a{c}b"), false).is_some(), "{c:?}");
        }
        // Joiners make emoji and some scripts, and change no direction.
        assert_eq!(why_not("a\u{200d}b", false), None);
    }
}
