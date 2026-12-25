//! What waits for the person: a question about what is missing, and what former Admins
//! have left without effect.

use std::io::{self, Write};

use clap::Subcommand;
use clatra_core::{
    fingerprint::fingerprint_groups,
    people::{Id, Unheard},
};
use clatra_vfs::{Error, Fingerprint, Question, Trace, Wait, Waiting, What};
use data_encoding::HEXLOWER;

use crate::{
    access_text::{missing_text, question_id, role_word, unheard_text},
    failure::{Failure, NOT_FOUND},
    session::{Open, Opening, Person, parse_print},
};

#[derive(Subcommand)]
pub enum Command {
    /// Shows what waits for your decision, with the id that `decide yes` takes. It
    /// also shows what former Admins have removed without effect; a command that
    /// writes waits until you have seen that.
    List {
        #[command(flatten)]
        open: Opening,
        /// One object for scripts instead of lines for humans.
        #[arg(long)]
        json: bool,
    },
    /// Goes on without what is missing: this device writes again, also if somebody was
    /// removed by what never arrived. You are not asked about it again, but whoever else
    /// uses this device is. It always takes the password or the recovery key, also if this
    /// device remembers your keys.
    Yes {
        #[command(flatten)]
        open: Opening,
        /// As `decide list` prints it. If something else is missing by now or
        /// somebody else is concerned, it is another one.
        #[arg(value_name = "ID", required = true)]
        ids: Vec<String>,
    },
    /// Goes on waiting, which changes nothing: this device writes again once what is
    /// missing has arrived, or once you decide otherwise.
    No {
        #[command(flatten)]
        open: Opening,
        /// As `decide list` prints it.
        #[arg(value_name = "ID", required = true)]
        ids: Vec<String>,
    },
    /// Shows you nothing more of what a former Admin has removed without effect. If the
    /// owner makes them an Admin again and ends that too, it is shown again. It always
    /// takes the password or the recovery key, also if this device remembers your keys.
    Hide {
        #[command(flatten)]
        open: Opening,
        /// Of the former Admin: the fifteen words, or the eight groups in quotes.
        #[arg(value_name = "FINGERPRINT")]
        admin: String,
        /// Show it again.
        #[arg(long)]
        undo: bool,
    },
}

/// What was shown is seen, also by a script: it has asked for it.
pub fn list(storage: &mut Open, json: bool) -> Result<(), Failure> {
    let questions = storage.open_questions();
    let unseen = storage.unseen_removals();
    let hidden = storage.hidden();
    let removals: &[Unheard] = match unseen.as_ref().map(|waiting| &waiting.why) {
        Some(Wait::Unseen(removals)) => removals,
        _ => &[],
    };
    let mut out = io::stdout().lock();
    if json {
        let questions = questions.iter().map(question_json);
        let of = |waiting: &Waiting| {
            let removals = removals.iter().map(|one| removal_json(waiting, one));
            list_json(removals)
        };
        writeln!(
            out,
            "{{\"questions\":{},\"removals_without_effect\":{},\"hidden\":{}}}",
            list_json(questions),
            unseen.as_ref().map_or("[]".into(), of),
            list_json(hidden.iter().map(print_json))
        )?;
    } else {
        for Question { id, about } in &questions {
            let Wait::Missing(missing) = &about.why else {
                continue;
            };
            let id = question_id(id);
            writeln!(out, "{id}  {}", missing_text(about, missing))?;
            writeln!(out, "To go on without it: clatra decide yes {id}")?;
        }
        for one in removals {
            let about = unseen.as_ref().expect("they are from it");
            writeln!(out, "{}", unheard_text(about, one))?;
        }
        for admin in &hidden {
            let admin = fingerprint_groups(admin);
            writeln!(
                out,
                "Nothing is shown of what {admin} has removed without effect: `clatra decide \
                 hide --undo` shows it again."
            )?;
        }
        if questions.is_empty() && removals.is_empty() {
            writeln!(out, "Nothing waits for you.")?;
        }
    }
    out.flush()?;
    if !removals.is_empty() {
        storage.saw_removals(removals)?;
    }
    Ok(())
}

/// Either all of these are questions now, or nothing is decided.
pub fn answer(storage: &mut Open, ids: &[String], yes: bool) -> Result<(), Failure> {
    let ids = ids.iter().map(|text| (text, parse_question(text)));
    let ids: Vec<(&String, [u8; 16])> = ids
        .map(|(text, id)| id.map(|id| (text, id)).ok_or_else(|| unknown(text)))
        .collect::<Result<_, _>>()?;
    let about = |text: &str, e: Error| match e {
        Error::NotFound => unknown(text),
        e => e.into(),
    };
    // The longest of them has all the others. After an answer to a shorter one the rest
    // would be another question.
    let mut longest = None;
    for (text, id) in &ids {
        let count = storage.answer(id, false).map_err(|e| about(text, e))?;
        longest = longest.max(Some((count, *text, id)));
    }
    if !yes {
        eprintln!("This device waits. It writes again once what is missing has arrived.");
        return Ok(());
    }
    if let Some((_, text, id)) = longest {
        storage.answer(id, true).map_err(|e| about(text, e))?;
    }
    eprintln!("This device goes on without it when you use it.");
    if !storage.open_questions().is_empty() {
        eprintln!("Something else is missing too: `clatra decide list` shows it.");
    }
    Ok(())
}

/// `person` reads what is said, if somebody does.
pub fn hide(
    storage: &mut Open,
    admin: &str,
    undo: bool,
    person: Option<impl Person>,
) -> Result<(), Failure> {
    let print = parse_print(admin)?;
    let mut done = storage.hide(&print, !undo);
    if let (Err(Error::Waits(waiting)), Some(mut person)) = (&done, person)
        && let Wait::Unseen(unseen) = &waiting.why
    {
        unseen
            .iter()
            .for_each(|one| person.reads(unheard_text(waiting, one)));
        storage.saw_removals(unseen)?;
        done = storage.hide(&print, true);
    }
    let admin = fingerprint_groups(&print);
    match (done, undo) {
        (Ok(()), false) => {
            eprintln!("Nothing more is shown of what {admin} has removed without effect.");
            Ok(())
        }
        (Ok(()), true) => {
            eprintln!("What {admin} has removed without effect is shown again.");
            Ok(())
        }
        (Err(Error::NotFound), false) => Err(not_found(format!(
            "nothing was changed: {admin} was never an Admin here whose time has ended, as far as \
             this device knows"
        ))),
        (Err(Error::NotFound), true) => Err(not_found(format!(
            "nothing was changed: what {admin} has removed without effect is not hidden"
        ))),
        (Err(e), _) => Err(e.into()),
    }
}

fn parse_question(text: &str) -> Option<[u8; 16]> {
    let id = HEXLOWER.decode(text.trim().to_ascii_lowercase().as_bytes());
    id.ok()?.try_into().ok()
}

fn unknown(text: &str) -> Failure {
    let why = "nothing was decided: there is no question with this id, or not any more. Something \
               can have arrived, or there is more to know about it. `clatra decide list` shows \
               what is asked now";
    not_found(why.into()).about(text)
}

fn not_found(why: String) -> Failure {
    let mut failure = Failure::new(why);
    failure.set_code(NOT_FOUND);
    failure
}

fn list_json(all: impl Iterator<Item = String>) -> String {
    format!("[{}]", all.collect::<Vec<_>>().join(","))
}

/// Nothing in it needs escaping.
fn print_json(print: &Fingerprint) -> String {
    format!("\"{}\"", fingerprint_groups(print))
}

fn name_json(waiting: &Waiting, who: &Id) -> String {
    waiting.name(who).map_or("null".into(), print_json)
}

fn question_json(question: &Question) -> String {
    let about = &question.about;
    let Wait::Missing(missing) = &about.why else {
        return "null".into();
    };
    let missing = missing.iter().map(|one| {
        let (change, is_one) = match &one.what {
            What::Change(change) => (change, true),
            What::AllNamedBy(change) => (change, false),
        };
        let mut known_to: Vec<String> = Vec::new();
        let mut newer_by = "null".into();
        for trace in &one.traces {
            match trace {
                Trace::Change(by) | Trace::File { by, .. } | Trace::Files { by } => {
                    known_to.push(name_json(about, by));
                }
                Trace::Newer { newer, .. } => newer_by = name_json(about, &newer.signer),
                Trace::Unread { .. } | Trace::Lost => {}
            }
        }
        known_to.sort();
        known_to.dedup();
        format!(
            "{{\"{}\":\"{}\",\"since_ms\":{},\"known_to\":{},\"newer_version_by\":{newer_by}}}",
            if is_one { "change" } else { "all_named_by" },
            HEXLOWER.encode(change),
            one.since_ms
                .map_or("null".into(), |since| since.to_string()),
            list_json(known_to.into_iter())
        )
    });
    format!(
        "{{\"id\":\"{}\",\"kind\":\"change-missing\",\"missing\":{},\"without_key\":{}}}",
        question_id(&question.id),
        list_json(missing),
        list_json(about.left_out.iter().map(print_json))
    )
}

fn removal_json(waiting: &Waiting, one: &Unheard) -> String {
    format!(
        "{{\"admin\":{},\"member\":{},\"wanted\":\"{}\",\"now\":\"{}\",\"names_missing\":{}}}",
        name_json(waiting, &one.admin),
        name_json(waiting, &one.who),
        role_word(one.wanted),
        role_word(one.now),
        one.names_missing
    )
}
