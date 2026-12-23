//! Local development tasks. Usage: `cargo xtask check-docs <directory>`.

use std::{env, fs, path::Path, process::ExitCode};

/// Lists the documents in the same directory and the second-level headings
/// each of them must contain:
///
/// ```text
/// # comment
/// format.md vectors/v1
/// ## Names
/// ```
///
/// Text after the name of a document has to occur in each of its sections.
const LIST: &str = "required-sections.txt";

struct Document<'a> {
    file: &'a str,
    cites: &'a str,
    headings: Vec<&'a str>,
}

fn parse_list(text: &str) -> Result<Vec<Document<'_>>, String> {
    let mut documents: Vec<Document<'_>> = Vec::new();
    let lines = text.lines().map(str::trim);
    for line in lines.filter(|l| !l.is_empty() && !l.starts_with("# ")) {
        if line.starts_with("## ") {
            let document = documents.last_mut();
            let document = document.ok_or_else(|| format!("{LIST}: `{line}` has no document"))?;
            document.headings.push(line);
        } else {
            let (file, cites) = line.split_once(' ').unwrap_or((line, ""));
            documents.push(Document {
                file,
                cites: cites.trim(),
                headings: Vec::new(),
            });
        }
    }
    // Otherwise a damaged list would make every document complete.
    if documents.is_empty() || documents.iter().any(|d| d.headings.is_empty()) {
        return Err(format!("{LIST}: a document without sections"));
    }
    Ok(documents)
}

/// Returns one line per problem; an empty list means the documents are complete.
fn check_docs(dir: &Path) -> Vec<String> {
    let read = |file: &str| {
        fs::read_to_string(dir.join(file)).map_err(|e| format!("{file}: cannot read: {e}"))
    };
    let list = match read(LIST) {
        Ok(list) => list,
        Err(problem) => return vec![problem],
    };
    let documents = match parse_list(&list) {
        Ok(documents) => documents,
        Err(problem) => return vec![problem],
    };
    let mut problems = Vec::new();
    for Document {
        file,
        cites,
        headings,
    } in documents
    {
        let text = match read(file) {
            Ok(text) => text,
            Err(problem) => {
                problems.push(problem);
                continue;
            }
        };
        for heading in headings {
            match section(&text, heading) {
                None => problems.push(format!("{file}: missing section `{heading}`")),
                Some(body) if !body.contains(cites) => {
                    problems.push(format!("{file}: section `{heading}` lacks `{cites}`"));
                }
                Some(_) => {}
            }
        }
    }
    problems
}

/// Text between `heading` and the next second-level heading.
fn section(text: &str, heading: &str) -> Option<String> {
    let mut lines = text.lines().skip_while(|line| line.trim_end() != heading);
    lines.next()?;
    Some(lines.take_while(|l| !l.starts_with("## ")).collect())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["check-docs", dir] => {
            let problems = check_docs(Path::new(dir));
            for problem in &problems {
                eprintln!("{problem}");
            }
            if problems.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        _ => {
            eprintln!("usage: cargo xtask check-docs <directory>");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{path::PathBuf, process};

    const REQUIRED: &str = "# Comment\n\na.md\n## One\n## Two\n\nb.md vectors/v1\n## Three\n";
    const A: &str = "# Title\n\n## One\n\ntext\n\n## Two\n";
    const B: &str = "## Three\n\nSee `vectors/v1/keys.json`.\n\n## Other\n";

    /// Temporary directory removed when the test ends.
    struct TempDir(PathBuf);

    impl TempDir {
        /// With complete documents.
        fn new(name: &str) -> Self {
            let dir = env::temp_dir().join(format!("clatra-xtask-{}-{name}", process::id()));
            fs::create_dir_all(&dir).unwrap();
            let dir = TempDir(dir);
            dir.write(LIST, REQUIRED);
            dir.write("a.md", A);
            dir.write("b.md", B);
            dir
        }

        fn write(&self, file: &str, text: &str) {
            fs::write(self.0.join(file), text).unwrap();
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// The feature lifts the barrier against a release, see `clatra-core`.
    #[test]
    fn no_manifest_turns_the_unfinished_format_on() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut manifests = vec!["Cargo.toml".to_string()];
        for member in fs::read_dir(root.join("crates")).unwrap() {
            let name = member.unwrap().file_name().into_string().unwrap();
            let manifest = format!("crates/{name}/Cargo.toml");
            // Not so for what a file manager leaves there.
            if root.join(&manifest).is_file() {
                manifests.push(manifest);
            }
        }
        let mut mentions = Vec::new();
        for manifest in manifests {
            let text = fs::read_to_string(root.join(&manifest)).unwrap();
            let lines = text.lines().map(str::trim);
            for line in lines.filter(|l| !l.starts_with('#') && l.contains("unfinished-format")) {
                mentions.push(format!("{manifest}: {line}"));
            }
        }
        // Only the line that declares it.
        assert_eq!(mentions, ["crates/core/Cargo.toml: unfinished-format = []"]);
    }

    /// `aes-siv` uses `aes` for names and does not turn on the wiping of its
    /// keys, so the crates of the format do. The lock file shows it.
    #[test]
    fn the_cipher_for_names_wipes_its_keys() {
        let lock = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.lock");
        let lock = fs::read_to_string(lock).unwrap();
        let has = |package: &str, line: &str| package.lines().any(|l| l.trim() == line);
        let packages = || lock.split("[[package]]");
        let siv = packages().find(|p| has(p, r#"name = "aes-siv""#)).unwrap();
        // With several versions of `aes`, `aes-siv` says which one it uses.
        let wipes: Vec<_> = packages()
            .filter(|p| has(p, r#"name = "aes""#))
            .filter(|p| {
                let version = p.lines().find_map(|l| l.strip_prefix("version = "));
                let named = format!("\"aes {}\",", version.unwrap().trim_matches('"'));
                has(siv, r#""aes","#) || has(siv, &named)
            })
            .map(|p| has(p, r#""zeroize","#))
            .collect();
        assert_eq!(wipes, [true], "the `aes` of `aes-siv` has no `zeroize`");
    }

    #[test]
    fn complete_documents_pass() {
        let dir = TempDir::new("complete");
        assert_eq!(check_docs(&dir.0), Vec::<String>::new());
    }

    #[test]
    fn missing_section_is_reported() {
        let dir = TempDir::new("section");
        dir.write("a.md", &A.replace("## One", "### One"));
        assert_eq!(check_docs(&dir.0), ["a.md: missing section `## One`"]);
    }

    #[test]
    fn section_without_the_required_text_is_reported() {
        let dir = TempDir::new("cites");
        // The text is there, but in the next section.
        dir.write("b.md", "## Three\n\n## Other\n\nvectors/v1\n");
        let expected = ["b.md: section `## Three` lacks `vectors/v1`"];
        assert_eq!(check_docs(&dir.0), expected);
    }

    #[test]
    fn missing_file_is_reported() {
        for file in ["b.md", LIST] {
            let dir = TempDir::new(&format!("missing-{file}"));
            fs::remove_file(dir.0.join(file)).unwrap();
            let problems = check_docs(&dir.0);
            assert_eq!(problems.len(), 1);
            assert!(problems[0].starts_with(&format!("{file}: cannot read")));
        }
    }

    #[test]
    fn useless_list_is_reported() {
        let dir = TempDir::new("list");
        for list in [
            "",
            "# Comment\n",
            "a.md\n",
            "## One\n",
            "a.md\nb.md\n## Three\n",
        ] {
            dir.write(LIST, list);
            assert_eq!(check_docs(&dir.0).len(), 1, "{list:?}");
        }
    }
}
