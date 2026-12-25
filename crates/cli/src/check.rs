//! Looking over the whole storage, giving names their case back, and leaving
//! alone what the human has looked at.

use std::io::{self, Write};

use clatra_vfs::{Finding, Fix, Kind, Report, Wait};
use data_encoding::HEXLOWER;

use crate::{
    failure::{ALARM, Failure, NOT_FOUND, USAGE},
    names::{escape, is_deceptive},
    secret::Consent,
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
        // Apart from the rest: most of it `repair` puts right without a
        // question, and with it what is told as missing above.
        if !cased.is_empty() {
            writeln!(out, "Names that differ from the right ones only in case:")?;
        }
        for finding in cased {
            writeln!(out, "{}", line(finding))?;
        }
    }
    out.flush()?;
    verdict(storage, &report.findings, report.is_complete)
}

/// With `folders` a person says that no directory is still on its way. `agreed` is what
/// `--yes` was given, which is not taken any more.
pub fn repair(storage: &mut Open, folders: bool, agreed: &[String]) -> Result<(), Failure> {
    if !agreed.is_empty() {
        let mut failure = Failure::new(
            "`repair` deletes nothing any more, so there is nothing to agree to, and nothing was \
             done. What is only left over does no harm. An alarm or a file of a former member \
             that you have looked at is left alone with `clatra ignore ID`; `clatra check` \
             prints the id",
        );
        failure.set_code(USAGE);
        return Err(failure);
    }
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
    let mut made = Ok(());
    if folders {
        let mut is_made = false;
        for finding in report.findings.iter().filter(|f| f.fix() == Fix::Folder) {
            made = storage.make_folder(finding);
            // What keeps one from being made keeps all.
            if made.is_err() {
                break;
            }
            println!("made      {}", line(finding));
            is_made = true;
        }
        if is_made {
            report = storage.check(false)?;
        }
    }
    // A name that could not be given back was told above.
    for finding in &report.findings {
        println!("left      {}", line(finding));
    }
    let verdict = verdict(storage, &report.findings, report.is_complete);
    match (made, verdict) {
        (Err(e), Err(alarm)) if alarm.code() == ALARM => {
            eprintln!("! {}", Failure::from(e));
            Err(alarm)
        }
        (Err(e), _) => Err(e.into()),
        (Ok(()), verdict) => verdict,
    }
}

/// Has this device tell something as ignored from now on, by the ids that
/// `check` prints.
pub fn ignore(storage: &mut Open, ids: &[String], consent: Consent) -> Result<(), Failure> {
    let chosen = choose(storage, ids, false)?;
    for finding in &chosen {
        eprintln!("{}", line(finding));
    }
    eprintln!(
        "This device will leave exactly this alone, until what it knows, or something newer, is \
         there again. Nothing is deleted, and what was refused is not used. That goes for you: \
         whoever else signs in here is told as before, and so are other devices. If the version \
         that this device knows is not there, `check` goes on telling that by itself. `clatra \
         ignore --undo ID` takes it back."
    );
    consent.ask("Type yes to ignore it:", "nothing was ignored")?;
    for finding in &chosen {
        storage.ignore(finding)?;
    }
    Ok(())
}

/// Takes [`ignore`] back.
pub fn stop_ignoring(storage: &mut Open, ids: &[String]) -> Result<(), Failure> {
    for finding in choose(storage, ids, true)? {
        storage.stop_ignoring(&finding)?;
        eprintln!("not ignored any more: {}", place(&finding));
    }
    Ok(())
}

/// What `check` finds under each of the ids, among what is ignored or among
/// the rest.
fn choose(storage: &mut Open, ids: &[String], is_ignored: bool) -> Result<Vec<Finding>, Failure> {
    let mut findings = storage.check(false)?.findings;
    findings.retain(|finding| (finding.kind == Kind::Ignored) == is_ignored);
    let mut chosen = Vec::new();
    for id in ids {
        let is_it = |f: &&Finding| id_of(f).is_some_and(|i| i.eq_ignore_ascii_case(id.trim()));
        let before = chosen.len();
        chosen.extend(findings.iter().filter(is_it).cloned());
        if chosen.len() == before {
            let mut failure = Failure::new(match is_ignored {
                true => {
                    "nothing was changed: nothing with this id is ignored now. `clatra check` \
                     prints the ids"
                }
                false => {
                    "nothing was ignored: nothing with this id is there now, or it is ignored \
                     already, which `--undo` takes back. `clatra check` prints the ids"
                }
            });
            failure.set_code(NOT_FOUND);
            return Err(failure.about(id));
        }
    }
    Ok(chosen)
}

/// The storage folder, a folder for the first characters of an id, the folder
/// of a directory and an entry in it can each be in another case, and one
/// more look shows that nothing is left.
const MOST_ROUNDS: usize = 5;

/// The exit code says the worst of what is there, or is left. A report that
/// is not complete is never a clean one: the human is told, also beside the
/// output for a script.
fn verdict(storage: &Open, findings: &[Finding], is_complete: bool) -> Result<(), Failure> {
    let has_no_folder = findings.iter().any(|f| f.fix() == Fix::Folder);
    let found: Vec<_> = findings.iter().filter(|f| !f.is_note).collect();
    let alarms = found.iter().filter(|f| f.kind == Kind::Alarm).count();
    // One that was accepted here before has no id, so `ignore`
    // cannot take it.
    let is_open = |f: &&&Finding| f.kind == Kind::FormerMember && f.id().is_some();
    let former = found.iter().filter(is_open).count();
    let waits = storage.waits_for_changes();
    if !is_complete {
        eprintln!(
            "warning: not everything could be read, so what looks unused or unreachable may \
             only be late, and more may be wrong than is shown. Check again when syncing is over."
        );
    }
    if alarms > 0 {
        eprintln!(
            "An alarm is about a version that is there and is not used. `clatra alarm show PATH` \
             says what is known about it, and `clatra alarm accept` takes it. If you do not want \
             it, `clatra ignore ID` has this device leave it alone."
        );
    }
    if former > 0 {
        eprintln!(
            "What a former member has signed is not used. If you do not expect it there, \
             `clatra ignore ID` has this device leave it alone."
        );
    }
    if matches!(waits, Some(Wait::Missing(_))) {
        eprintln!(
            "As long as a change to who has access is missing, or cannot be read, this device \
             does not write. `clatra decide list` says what is known about it, and `clatra decide \
             yes ID` goes on without it."
        );
    }
    if has_no_folder {
        eprintln!(
            "A directory without its folder is empty or still arriving. If syncing is over, \
             `clatra repair --folders` makes the folder."
        );
    }
    match (found.len(), alarms) {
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
    let id = id_of(finding).map_or(String::new(), |id| format!("; id {id}"));
    format!(
        "{:<15} {}: {}{doubt}{id}",
        finding.kind.name(),
        place(finding),
        escape(&finding.detail)
    )
}

/// The same as `alarm show` prints.
fn id_of(finding: &Finding) -> Option<String> {
    finding.id().map(|id| HEXLOWER.encode(&id))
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
        Fix::Folder => "folders",
    };
    let id = id_of(finding).map_or("null".into(), |id| quote(&id));
    format!(
        "{{\"kind\":\"{}\",\"path\":{path},\"disk_path\":{},\"detail\":{},\"certain\":{},\
         \"note\":{},\"repair\":\"{repair}\",\"id\":{id}}}",
        finding.kind.name(),
        quote(&finding.disk_path),
        quote(&finding.detail),
        finding.is_certain,
        finding.is_note
    )
}

/// A string of JSON.
fn quote(text: &str) -> String {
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
}
