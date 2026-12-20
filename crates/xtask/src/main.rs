//! Local development tasks. Usage: `cargo xtask check-docs <directory>`.

use std::{env, fs, path::Path, process::ExitCode};

/// Documents and the second-level headings each of them must contain.
const REQUIRED: &[(&str, &[&str])] = &[(
    "threat-model.md",
    &[
        "## Участники",
        "## Гарантии",
        "## Не-гарантии",
        "## Доверенное состояние устройства",
    ],
)];

/// Returns one line per problem; an empty list means the documents are complete.
fn check_docs(dir: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    for (file, headings) in REQUIRED {
        let text = match fs::read_to_string(dir.join(file)) {
            Ok(text) => text,
            Err(e) => {
                problems.push(format!("{file}: cannot read: {e}"));
                continue;
            }
        };
        for heading in *headings {
            if !text.lines().any(|line| line.trim_end() == *heading) {
                problems.push(format!("{file}: missing section `{heading}`"));
            }
        }
    }
    problems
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

    const THREAT_MODEL: &str = "# Модель угроз\n\n## Участники\n\n## Гарантии\n\n\
        ## Не-гарантии\n\n## Доверенное состояние устройства\n";

    /// Temporary directory removed when the test ends.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let dir = env::temp_dir().join(format!("clatra-xtask-{}-{name}", process::id()));
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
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

    #[test]
    fn threat_model_sections() {
        let dir = TempDir::new("threat-model");
        dir.write("threat-model.md", THREAT_MODEL);
        assert_eq!(check_docs(&dir.0), Vec::<String>::new());

        for heading in [
            "## Участники",
            "## Гарантии",
            "## Не-гарантии",
            "## Доверенное состояние устройства",
        ] {
            dir.write(
                "threat-model.md",
                &THREAT_MODEL.replace(&format!("{heading}\n"), "\n"),
            );
            assert_eq!(
                check_docs(&dir.0),
                [format!("threat-model.md: missing section `{heading}`")]
            );
        }
    }

    #[test]
    fn missing_document_is_reported() {
        let dir = TempDir::new("missing");
        let problems = check_docs(&dir.0);
        assert!(problems[0].starts_with("threat-model.md: cannot read"));
    }
}
