//! What `repair` has deleted in the folder of a storage, and this device
//! still has.

use std::{
    io::{self, Write},
    path::Path,
};

use clap::Subcommand;
use clatra_vfs::{Error, KeptFile};

use crate::{
    failure::{Failure, NOT_FOUND},
    fork::megabytes,
    join::time,
    names::escape,
    secret::Consent,
    session::{Open, Opening},
};

#[derive(Subcommand)]
pub enum Command {
    /// Lists it: the id, when it was deleted, how much it is and where it
    /// was.
    List {
        #[command(flatten)]
        open: Opening,
    },
    /// Puts it back to where it was, for every device. Nothing is ever
    /// overwritten. It is not trusted for having been here: it is judged
    /// like any file that a sync client brings, so what was refused before
    /// is refused again. It also stays kept.
    Restore {
        #[command(flatten)]
        open: Opening,
        /// Ids, as `kept list`, `repair` and `check` print them.
        #[arg(required = true, value_name = "ID")]
        ids: Vec<String>,
    },
    /// Deletes it for good: everything, or only what is named. Nothing else
    /// ever does.
    Empty {
        #[command(flatten)]
        open: Opening,
        #[arg(value_name = "ID")]
        ids: Vec<String>,
        /// Do not ask.
        #[arg(long)]
        yes: bool,
    },
}

pub fn list(storage: &Open, state: &Path) -> Result<(), Failure> {
    let kept = storage.kept_files()?;
    let mut out = io::stdout().lock();
    for file in &kept {
        let (when, path) = match &file.path {
            Some(path) => (time(file.kept_ms), escape(path)),
            None => ("?".into(), "damaged: it cannot be put back".into()),
        };
        let part = match file.offset {
            0 => String::new(),
            offset => format!(" (its end, from byte {offset} on)"),
        };
        writeln!(
            out,
            "{}  {when:<20}  {:>12}  {path}{part}",
            file.id, file.len
        )?;
    }
    out.flush()?;
    match kept.is_empty() {
        true => eprintln!("Nothing is kept."),
        false => eprintln!("{}", how_much(storage, state, &kept)),
    }
    Ok(())
}

pub fn restore(storage: &mut Open, ids: &[String]) -> Result<(), Failure> {
    for id in ids {
        let file = storage.put_back(id).map_err(|e| failure(e, id))?;
        let path = file.path.as_deref().unwrap_or_default();
        println!("restored  {}", escape(path));
    }
    eprintln!("See `clatra check` for what it is now. It also stays kept: `clatra kept empty`.");
    Ok(())
}

pub fn empty(
    storage: &Open,
    state: &Path,
    ids: &[String],
    consent: Consent,
) -> Result<(), Failure> {
    let mut kept = storage.kept_files()?;
    if let Some(id) = ids
        .iter()
        .find(|id| kept.iter().all(|file| file.id != **id))
    {
        return Err(failure(Error::NotFound, id));
    }
    kept.retain(|file| ids.is_empty() || ids.contains(&file.id));
    if kept.is_empty() {
        eprintln!("Nothing is kept.");
        return Ok(());
    }
    eprintln!("{}", how_much(storage, state, &kept));
    let question = "It may be the only copy there is. Type yes to delete it for good:";
    consent.ask(question, "nothing was deleted")?;
    for file in &kept {
        storage.forget_kept(&file.id)?;
    }
    eprintln!("Deleted.");
    Ok(())
}

pub fn how_much(storage: &Open, state: &Path, kept: &[KeptFile]) -> String {
    let files = match kept.len() {
        1 => "1 file".to_string(),
        n => format!("{n} files"),
    };
    let bytes = kept.iter().map(|file| file.len).sum();
    let folder = state.join(storage.kept_folder());
    format!(
        "Kept on this device: {files}, {}, in {}",
        megabytes(bytes),
        folder.display()
    )
}

fn failure(e: Error, id: &str) -> Failure {
    let is_unknown = matches!(e, Error::NotFound);
    let mut failure = match is_unknown {
        true => Failure::new("nothing is kept under this id: see `clatra kept list`"),
        false => Failure::from(e),
    };
    if is_unknown {
        failure.set_code(NOT_FOUND);
    }
    failure.about(id)
}
