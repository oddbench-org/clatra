//! An entry that contradicts what this device has seen: looking at it, and
//! taking it after all.

use std::io;

use clap::Subcommand;
use clatra_core::{
    entry::EntryMeta,
    memory::{Acceptance, Cause},
};
use clatra_vfs::Item;
use clatra_vfs::{Dir, Problem, Refused, Why};
use data_encoding::HEXLOWER;

use crate::{
    access_text,
    commands::{copy_out, parent, why_text},
    failure::{Failure, NOT_FOUND},
    names::escape,
    secret::Consent,
    session::{Open, Opening},
};

#[derive(Subcommand)]
pub enum Command {
    /// Shows what is known about the version that is there: who signed it,
    /// its number against the one this device saw, its time and size.
    Show {
        #[command(flatten)]
        open: Opening,
        /// Path inside the storage, as `ls` and `check` print it.
        path: String,
    },
    /// Writes the content of the version that is there to the standard
    /// output, to look at before deciding.
    Cat {
        #[command(flatten)]
        open: Opening,
        path: String,
    },
    /// Takes the version that is there as the right one. Nothing is
    /// deleted. Do it only if you know where that version comes from.
    Accept {
        #[command(flatten)]
        open: Opening,
        path: String,
        /// The id of the version that `alarm show` and `alarm cat` printed:
        /// what is accepted is what was looked at, and nothing that was
        /// put there since.
        #[arg(long, value_name = "ID")]
        id: Option<String>,
        /// Do not ask.
        #[arg(long)]
        yes: bool,
        /// With --yes, also take what is a possible rollback: a version
        /// older than the one this device saw, one it saw deleted or moved
        /// away, or another file than the one it knows under the name.
        #[arg(long, requires = "yes")]
        rollback: bool,
    },
}

/// The entry behind an alarm at a path.
fn find(storage: &mut Open, path: &str) -> Result<(Dir, Problem, Refused), Failure> {
    let (dir, name) = parent(storage, path)?;
    let mut listing = storage.list(&dir)?;
    // By the name, or by the name on the disk if it could not be read.
    let is_it = |p: &Problem| p.name.as_deref() == Some(&*name) || p.disk_name == name;
    let Some(at) = listing.problems.iter().position(is_it) else {
        let mut failure = Failure::new(match listing.items.iter().any(|i| i.name == name) {
            true => "nothing is wrong with it: it opens as it is",
            false => "there is no such entry",
        });
        failure.set_code(NOT_FOUND);
        return Err(failure.about(path));
    };
    let problem = listing.problems.swap_remove(at);
    if !matches!(problem.why, Why::Alarm(_)) {
        let why = why_text(&problem.why);
        return Err(Failure::new(format!("not an alarm: {why}")).about(path));
    }
    let refused = storage.refused(&dir, &problem)?;
    Ok((dir, problem, refused))
}

/// Names the version that is there: half of the hash of its header file,
/// which signs the content. Too long for anybody to make a second version
/// with the same one.
fn id_of(item: &Item) -> String {
    HEXLOWER.encode(&item.hash()[..16])
}

/// What can be said about it, without judging more than is known.
fn describe(storage: &Open, path: &str, refused: &Refused) {
    let item = &refused.item;
    let by = access_text::name(storage, item.signer());
    let you = match *item.signer() == storage.own_id() {
        true => " (your own keys, on this or another device)",
        false => "",
    };
    eprintln!("{}", escape(path));
    eprintln!("  id         {}", id_of(&refused.item));
    eprintln!("  signed by  {by}{you}");
    let at_place = match refused.version_at_place {
        0 => "this device has seen nothing under this name".to_owned(),
        seen => format!("the highest this device has seen under this name is {seen}"),
    };
    eprintln!("  version    {} is there; {at_place}", item.version());
    let (EntryMeta::File { mtime_ms, .. }
    | EntryMeta::Directory { mtime_ms, .. }
    | EntryMeta::Symlink { mtime_ms, .. }) = item.meta;
    // Before 1970 nothing sensible can be said about it.
    let at = u64::try_from(mtime_ms).map_or("unknown".into(), time);
    eprintln!("  time       {at}, by the clock of whoever wrote it");
    match &item.meta {
        EntryMeta::File { size, .. } => eprintln!("  size       {size} bytes"),
        EntryMeta::Directory { .. } => eprintln!("  kind       a directory"),
        EntryMeta::Symlink { target, .. } => eprintln!("  link to    {}", escape(target)),
    }
    // Not only the first rule that is broken decides: all are told.
    for cause in &refused.causes {
        eprintln!("{}", meaning(*cause));
    }
}

/// Each cause in its own words: what looks like two devices writing at once
/// must not be said of an old file put back.
fn meaning(cause: Cause) -> String {
    match cause {
        Cause::SameVersion => "It is the file this device knows, with the same version number \
             and another content. Most often that is an ordinary conflict: the file was \
             changed on two devices before they synced, and the folder kept one of the two. \
             It can also be somebody who can write to the folder putting back another version \
             that a member once signed under this number. The version this device saw is no \
             longer in the folder, unless your sync client kept it as a conflict copy."
            .into(),
        Cause::OtherFile { at_place } => format!(
            "POSSIBLE ROLLBACK. It is another file than the one this device knows under this \
             name, and its version is not above {at_place}, the highest seen here. A file \
             that was under this name before the current one, put back by a sync client or \
             by somebody who can write to the folder, looks exactly like this. It is an \
             ordinary conflict only if another device made a new file under this name \
             without having seen the current one. The file this device knows is no longer \
             in the folder. Accept it only if you know which device wrote it, and when."
        ),
        Cause::Older { seen } => format!(
            "ROLLBACK. It is version {seen} that this device saw of this file, and what is \
             there is older. That is what an old copy put back looks like: by a sync client \
             that restored it, or by somebody who can write to the folder and wants an old \
             state back. It is also what an ordinary lost update looks like: one device \
             saved twice, another saved once from the version before, and the folder kept \
             that one. From the files the two cannot be told apart. The newer version is no \
             longer in the folder."
        ),
        Cause::Gone { seen } => format!(
            "ROLLBACK. This device saw this file deleted or replaced at version {seen}, and \
             what is there is no newer: something that was removed is back."
        ),
        Cause::Leftover | Cause::Reused => "POSSIBLE ROLLBACK. It is an older entry of a file \
             that was seen elsewhere since, and the newer one is gone: the file is back at an \
             old place with its old content."
            .into(),
        Cause::FarAhead { latest } => format!(
            "Its version is further above {latest}, the highest known, than any program of \
             the storage goes in one step. Taking it would use up the versions of the file. \
             It cannot be accepted."
        ),
        Cause::DirectoryTaken => "It is a directory whose content already belongs to another \
             entry this device knows: taking it would give one directory two places. It \
             cannot be accepted."
            .into(),
    }
}

pub fn show(storage: &mut Open, path: &str) -> Result<(), Failure> {
    let (_, _, refused) = find(storage, path)?;
    describe(storage, path, &refused);
    let id = id_of(&refused.item);
    let leave = format!(
        "If you do not want it: `clatra ignore {id}` has this device leave this version alone, \
         without an alarm and without using it."
    );
    match refused.acceptance != Acceptance::Never {
        true => eprintln!(
            "To read it: `clatra alarm cat PATH`. To use it from now on: `clatra alarm accept \
             PATH --id {id}`, which deletes nothing. {leave}"
        ),
        false => eprintln!("Ask the member who signed it. {leave}"),
    }
    Ok(())
}

pub fn cat(storage: &mut Open, path: &str) -> Result<(), Failure> {
    let (_, _, refused) = find(storage, path)?;
    eprintln!("  id         {}", id_of(&refused.item));
    copy_out(storage, &refused.item, &mut io::stdout().lock())
}

pub fn accept(
    storage: &mut Open,
    path: &str,
    id: Option<&str>,
    consent: Consent,
    rollback: bool,
) -> Result<(), Failure> {
    let (dir, problem, refused) = find(storage, path)?;
    let there = id_of(&refused.item);
    let Some(id) = id else {
        return Err(Failure::new(
            "nothing was accepted: give the id of the version you looked at with --id, as \
             `clatra alarm show` prints it",
        )
        .about(path));
    };
    if !id.trim().eq_ignore_ascii_case(&there) {
        return Err(Failure::alarm(
            "nothing was accepted: what is there now is another version than the one with \
             this id. Look at it again with `clatra alarm show`",
        )
        .about(path));
    }
    describe(storage, path, &refused);
    eprintln!(
        "Accepting makes this device use the version that is there, as the other devices \
         that have it do. Nothing is deleted. If it is not what you expect there, do not \
         accept it."
    );
    // A possible rollback is not taken on a --yes that a script gives to
    // everything: a human types it, or the script says that it means it.
    let consent = match (refused.acceptance, rollback) {
        (Acceptance::Never, _) => {
            return Err(Failure::alarm("nothing was accepted: this cannot be").about(path));
        }
        (Acceptance::Ordinary, _) | (Acceptance::PossibleRollback, true) => consent,
        (Acceptance::PossibleRollback, false) if consent.yes && !consent.interactive => {
            return Err(Failure::alarm(
                "nothing was accepted: it is a possible rollback. Repeat with --rollback \
                 besides --yes if this is what you want",
            )
            .about(path));
        }
        (Acceptance::PossibleRollback, false) => Consent {
            yes: false,
            ..consent
        },
    };
    consent.ask("Type yes to accept it:", "nothing was accepted")?;
    // What was agreed to is what was shown; the library refuses if the
    // entry takes more by now.
    storage.accept(&dir, &problem, refused.acceptance)?;
    eprintln!("Accepted: {} opens as any other entry now.", escape(path));
    Ok(())
}

/// A time, in UTC to the minute.
pub fn time(ms: u64) -> String {
    let minutes = ms / 60_000;
    let (days, minute_of_day) = (minutes / 1440, minutes % 1440);
    // Days since 1970 to a date of the calendar, by the era of 400 years
    // that begins on a first of March.
    let shifted = days + 719_468;
    let (era, day_of_era) = (shifted / 146_097, shifted % 146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        minute_of_day / 60,
        minute_of_day % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_is_a_date_of_the_calendar() {
        assert_eq!(time(0), "1970-01-01 00:00 UTC");
        assert_eq!(time(951_782_399_000), "2000-02-28 23:59 UTC");
        assert_eq!(time(951_782_400_000), "2000-02-29 00:00 UTC");
        assert_eq!(time(1_798_023_845_000), "2026-12-23 11:04 UTC");
        // Whatever somebody writes into a header.
        assert!(time(u64::MAX).ends_with("UTC"));
    }
}
