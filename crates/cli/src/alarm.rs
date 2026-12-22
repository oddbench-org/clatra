//! An entry that contradicts what this device has seen: looking at it, and
//! taking it after all.

use std::io;

use clap::Subcommand;
use clatra_core::{entry::EntryMeta, memory::Alarm};
use clatra_vfs::{Dir, Problem, Refused, Why};

use crate::{
    commands::{copy_out, parent, why_text},
    failure::{Failure, NOT_FOUND},
    join::time,
    names::escape,
    secret::Consent,
    session::{Open, Opening, member},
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
        /// Do not ask.
        #[arg(long)]
        yes: bool,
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

/// What can be said about it, without judging more than is known.
fn describe(storage: &Open, path: &str, refused: &Refused) {
    let item = &refused.item;
    let by = member(storage.config(), item.signer());
    let you = match *item.signer() == storage.own_id() {
        true => " (your own keys, on this or another device)",
        false => "",
    };
    eprintln!("{}", escape(path));
    eprintln!("  signed by  {by}{you}");
    let seen = match refused.seen_version {
        Some(seen) => format!("this device saw version {seen} last"),
        None => "this device has not seen this file, but something newer under its name".into(),
    };
    eprintln!("  version    {} is there; {seen}", item.version());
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
    eprintln!("{}", meaning(refused.alarm));
}

fn meaning(alarm: Alarm) -> &'static str {
    match alarm {
        Alarm::Conflict => {
            "It has the same number as the version this device saw, and is another one. Most \
             often that is an ordinary conflict: the file was changed on two devices before \
             they synced, and the folder kept one of the two. It can also be somebody who can \
             write to the folder putting something in its place; what was signed by a member \
             stays signed by a member either way. The version this device saw is no longer in \
             the folder, unless your sync client kept it as a conflict copy."
        }
        Alarm::Rollback => {
            "It is older than what this device has seen. That is what an old copy put back \
             looks like: by a sync client that restored it, by a device that was offline for \
             long, or by somebody who can write to the folder and wants an old state back. \
             The newer version is no longer in the folder."
        }
        Alarm::Leftover | Alarm::Reused => {
            "It is an older entry of a file that was seen elsewhere since, and the newer one \
             is gone."
        }
    }
}

pub fn show(storage: &mut Open, path: &str) -> Result<(), Failure> {
    let (_, _, refused) = find(storage, path)?;
    describe(storage, path, &refused);
    eprintln!(
        "To read it: `clatra alarm cat PATH`. To use it from now on: `clatra alarm accept \
         PATH`, which deletes nothing. To delete it instead, for every device: `clatra repair`."
    );
    Ok(())
}

pub fn cat(storage: &mut Open, path: &str) -> Result<(), Failure> {
    let (_, _, refused) = find(storage, path)?;
    copy_out(storage, &refused.item, &mut io::stdout().lock())
}

pub fn accept(storage: &mut Open, path: &str, consent: Consent) -> Result<(), Failure> {
    let (dir, problem, refused) = find(storage, path)?;
    describe(storage, path, &refused);
    eprintln!(
        "Accepting makes this device use the version that is there, as the other devices \
         that have it do. Nothing is deleted. If it is not what you expect there, do not \
         accept it."
    );
    consent.ask("Type yes to accept it:", "nothing was accepted")?;
    storage.accept(&dir, &problem)?;
    eprintln!("Accepted: {} opens as any other entry now.", escape(path));
    Ok(())
}
