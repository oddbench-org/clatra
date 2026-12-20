//! Local development tasks. Usage: `cargo xtask check-docs <directory>`.

use std::{env, fs, path::Path, process::ExitCode};

struct Document {
    file: &'static str,
    headings: &'static [&'static str],
    /// Every section must point to the test vectors that illustrate it.
    cites_vectors: bool,
}

/// Documents and the second-level headings each of them must contain.
const REQUIRED: &[Document] = &[
    Document {
        file: "threat-model.md",
        headings: &[
            "## Участники",
            "## Гарантии",
            "## Не-гарантии",
            "## Доверенное состояние устройства",
        ],
        cites_vectors: false,
    },
    Document {
        file: "format-v1.md",
        headings: &[
            "## Обозначения",
            "## Наборы алгоритмов",
            "## Иерархия ключей",
            "## Конфигурация",
            "## Слоты",
            "## Имена",
            "## Заголовок файла",
            "## Блоки",
            "## Подписи",
            "## Эпохи",
            "## Локальное состояние устройства",
            "## Тестовые векторы",
        ],
        cites_vectors: true,
    },
];

/// Returns one line per problem; an empty list means the documents are complete.
fn check_docs(dir: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    for doc in REQUIRED {
        let file = doc.file;
        let text = match fs::read_to_string(dir.join(file)) {
            Ok(text) => text,
            Err(e) => {
                problems.push(format!("{file}: cannot read: {e}"));
                continue;
            }
        };
        for heading in doc.headings {
            match section(&text, heading) {
                None => problems.push(format!("{file}: missing section `{heading}`")),
                Some(body) if doc.cites_vectors && !body.contains("vectors/v1") => {
                    problems.push(format!("{file}: section `{heading}` names no vector file"));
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

    const THREAT_MODEL: &str = "# Модель угроз\n\n## Участники\n\n## Гарантии\n\n\
        ## Не-гарантии\n\n## Доверенное состояние устройства\n";

    const FORMAT_SECTIONS: [&str; 12] = [
        "Обозначения",
        "Наборы алгоритмов",
        "Иерархия ключей",
        "Конфигурация",
        "Слоты",
        "Имена",
        "Заголовок файла",
        "Блоки",
        "Подписи",
        "Эпохи",
        "Локальное состояние устройства",
        "Тестовые векторы",
    ];

    fn format_spec() -> String {
        FORMAT_SECTIONS
            .map(|s| format!("## {s}\n\nСм. `vectors/v1/keys.json`.\n\n"))
            .concat()
    }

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
        dir.write("format-v1.md", &format_spec());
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
    fn format_sections() {
        let dir = TempDir::new("format");
        dir.write("threat-model.md", THREAT_MODEL);
        for s in FORMAT_SECTIONS {
            let heading = format!("## {s}");
            dir.write("format-v1.md", &format_spec().replace(&heading, "text"));
            assert_eq!(
                check_docs(&dir.0),
                [format!("format-v1.md: missing section `{heading}`")]
            );
            let section = format!("{heading}\n\nСм. `vectors/v1/keys.json`.");
            dir.write("format-v1.md", &format_spec().replace(&section, &heading));
            assert_eq!(
                check_docs(&dir.0),
                [format!(
                    "format-v1.md: section `{heading}` names no vector file"
                )]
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
