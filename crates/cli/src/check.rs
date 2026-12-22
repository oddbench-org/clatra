//! Looking over the whole storage, and tidying it up as far as the human
//! agrees.

use std::io::{self, IsTerminal, Write};

use clatra_vfs::{Finding, Fix, Kind, Report};

use crate::{
    failure::Failure,
    names::{escape, is_deceptive},
    secret,
    session::Open,
};

pub fn check(storage: &mut Open, json: bool, data: bool) -> Result<(), Failure> {
    let report = storage.check(data)?;
    let mut out = io::stdout().lock();
    if json {
        writeln!(out, "{}", to_json(&report))?;
    } else {
        let (cased, others): (Vec<_>, Vec<_>) = report
            .findings
            .iter()
            .partition(|finding| finding.kind.is_about_case());
        for finding in others {
            writeln!(out, "{}", line(finding))?;
        }
        // Apart from the rest: nothing is missing here, and most of it
        // `repair` puts right without a question.
        if !cased.is_empty() {
            writeln!(out, "Names that differ from the right ones only in case:")?;
        }
        for finding in cased {
            writeln!(out, "{}", line(finding))?;
        }
    }
    out.flush()?;
    verdict(report.findings.iter().map(|f| f.kind), report.is_complete)
}

/// `interactive` unless the password comes from a file: then nobody is
/// asked, as everywhere.
pub fn repair(storage: &mut Open, yes: &[String], interactive: bool) -> Result<(), Failure> {
    let agreed = kinds(yes)?;
    let mut report = storage.check(false)?;
    // Names first, and from the outside in: what is in a folder under a name
    // in another case is seen only when the folder has its own again.
    let mut failed = Vec::new();
    for _ in 0..MOST_ROUNDS {
        let mut is_renamed = false;
        for finding in report.findings.iter().filter(|f| f.fix() == Fix::Safe) {
            if failed.contains(&finding.disk_path) {
                continue;
            }
            match storage.repair(finding) {
                Ok(()) => {
                    println!("repaired  {}", line(finding));
                    is_renamed = true;
                }
                Err(e) => {
                    eprintln!("! {}: {e}", place(finding));
                    failed.push(finding.disk_path.clone());
                }
            }
        }
        if !is_renamed {
            break;
        }
        report = storage.check(false)?;
    }
    let mut left = Vec::new();
    for finding in &report.findings {
        let text = line(finding);
        // A name that could not be given back was told above.
        if finding.fix() != Fix::Consent {
            println!("left      {text}");
            left.push(finding.kind);
            continue;
        }
        let is_asked = interactive && !agreed.contains(&finding.kind);
        if !agreed.contains(&finding.kind) && !(is_asked && ask(&text, finding.kind)?) {
            let name = finding.kind.name();
            println!(
                "skipped   {text} (to delete it, agree at a terminal or give --yes {name}){}",
                warning(finding.kind)
            );
            left.push(finding.kind);
            continue;
        }
        match storage.repair(finding) {
            Ok(()) if finding.kind == Kind::Alarm => {
                println!("repaired  {text} (deleted the version that was in the folder)");
            }
            Ok(()) => println!("repaired  {text}"),
            Err(e) => {
                eprintln!("! {}: {e}", place(finding));
                left.push(finding.kind);
            }
        }
    }
    verdict(left.into_iter(), report.is_complete)
}

/// The storage folder, a folder for the first characters of an id, the folder
/// of a directory and an entry in it can each be in another case, and one
/// more look shows that nothing is left.
const MOST_ROUNDS: usize = 5;

/// The kinds given on the command line. No word stands for all of them: what
/// may be deleted while syncing is over differs from kind to kind.
fn kinds(names: &[String]) -> Result<Vec<Kind>, Failure> {
    let parse = |name: &String| {
        let kind = Kind::ALL.into_iter().find(|kind| kind.name() == name);
        kind.ok_or_else(|| {
            let all: Vec<_> = Kind::ALL.iter().map(|kind| kind.name()).collect();
            Failure::new(format!(
                "'{}' is no kind of finding; they are: {}",
                escape(name),
                all.join(", ")
            ))
        })
    };
    names.iter().map(parse).collect()
}

/// What deleting means where it is not plain from the finding.
fn warning(kind: Kind) -> &'static str {
    match kind {
        Kind::Alarm => {
            "\n          Deleting removes the version that is in the folder, for every device; \
             the one this device saw is not there to come back. First see `clatra alarm show \
             PATH`: `clatra alarm accept PATH` keeps it instead."
        }
        Kind::FormerMember => {
            "\n          Deleting rejects what the former member wrote, for every device. If it \
             is what you expect there, keep it instead with `clatra sign-again --confirm PATH`."
        }
        _ => "",
    }
}

/// Asks only a human who is also the one typing the command: a script with a
/// terminal somewhere behind it must not hang on a question.
fn ask(text: &str, kind: Kind) -> Result<bool, Failure> {
    if !io::stdin().is_terminal() {
        return Ok(false);
    }
    let answer = secret::ask(&format!("{text}{}\nDelete it? [y/N]", warning(kind)))?;
    Ok(answer.is_some_and(|answer| ["y", "yes"].contains(&&*answer.to_ascii_lowercase())))
}

/// The exit code says the worst of what is there, or is left. A report that
/// is not complete is never a clean one: the human is told, also beside the
/// output for a script.
fn verdict(kinds: impl Iterator<Item = Kind>, is_complete: bool) -> Result<(), Failure> {
    if !is_complete {
        eprintln!(
            "warning: not everything could be read, so what looks unused or unreachable may \
             only be late, and more may be wrong than is shown. Check again when syncing is over."
        );
    }
    let kinds: Vec<_> = kinds.filter(|kind| !kind.is_note()).collect();
    let alarms = kinds.iter().filter(|kind| **kind == Kind::Alarm).count();
    match (kinds.len(), alarms) {
        (0, _) if is_complete => Ok(()),
        (0, _) => Err(Failure::new("the check is not complete")),
        (n, 0) => Err(Failure::new(format!("{n} findings"))),
        (n, alarms) => Err(Failure::alarm(format!(
            "{n} findings; {alarms} contradict what this device has seen"
        ))),
    }
}

/// Names can be chosen by any member, and file names by whoever can write to
/// the folder.
fn place(finding: &Finding) -> String {
    escape(finding.path.as_deref().unwrap_or(&finding.disk_path))
}

fn line(finding: &Finding) -> String {
    let doubt = match finding.is_certain {
        true => "",
        false => " (not sure: not everything could be read)",
    };
    format!(
        "{:<15} {}: {}{doubt}",
        finding.kind.name(),
        place(finding),
        escape(&finding.detail)
    )
}

fn to_json(report: &Report) -> String {
    let findings: Vec<_> = report.findings.iter().map(finding_json).collect();
    format!(
        "{{\"complete\":{},\"findings\":[{}]}}",
        report.is_complete,
        findings.join(",")
    )
}

fn finding_json(finding: &Finding) -> String {
    let path = match &finding.path {
        Some(path) => quote(path),
        None => "null".into(),
    };
    let repair = match finding.fix() {
        Fix::None => "none",
        Fix::Safe => "auto",
        Fix::Consent => "consent",
    };
    format!(
        "{{\"kind\":\"{}\",\"path\":{path},\"disk_path\":{},\"detail\":{},\"certain\":{},\
         \"repair\":\"{repair}\"}}",
        finding.kind.name(),
        quote(&finding.disk_path),
        quote(&finding.detail),
        finding.is_certain
    )
}

/// A string of JSON.
pub fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            // As in the text output: nothing that changes how a terminal or
            // a reader shows what follows. Characters past the first plane
            // take two escapes.
            c if c.is_control() || is_deceptive(c) => {
                let mut units = [0; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_escapes_what_changes_how_text_reads() {
        assert_eq!(
            quote("a\u{202e}b\u{9b}c\u{7f}"),
            "\"a\\u202eb\\u009bc\\u007f\""
        );
    }

    #[test]
    fn strings_of_json_are_escaped() {
        assert_eq!(quote("a\"b\\c\n\u{1}é"), "\"a\\\"b\\\\c\\u000a\\u0001é\"");
    }

    #[test]
    fn exit_code_is_that_of_the_worst_finding() {
        let of = |kinds: &[Kind], is_complete| {
            verdict(kinds.iter().copied(), is_complete).map_err(|f| f.code())
        };
        let code = |kinds: &[Kind]| of(kinds, true);
        assert_eq!(code(&[]), Ok(()));
        assert_eq!(of(&[], false), Err(1));
        assert_eq!(of(&[Kind::NotHere], false), Err(1));
        assert_eq!(of(&[Kind::Alarm], false), Err(4));
        assert_eq!(
            code(&[Kind::NotHere, Kind::NewerConfig, Kind::Unreadable]),
            Ok(())
        );
        // Somebody waiting for an answer is nothing wrong.
        assert_eq!(code(&[Kind::PendingRequest]), Ok(()));
        assert_eq!(code(&[Kind::AnsweredRequest]), Err(1));
        assert_eq!(code(&[Kind::NotHere, Kind::Foreign]), Err(1));
        assert_eq!(code(&[Kind::Foreign, Kind::Alarm]), Err(4));
    }

    #[test]
    fn only_known_kinds_are_taken() {
        let given = ["tmp".to_string(), "orphan-blocks".to_string()];
        assert_eq!(kinds(&given).unwrap(), [Kind::Tmp, Kind::OrphanBlocks]);
        assert!(kinds(&["all".to_string()]).is_err());
    }
}
