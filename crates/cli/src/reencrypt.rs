//! What is still under the keys of an earlier epoch after a member was
//! revoked, and encrypting it again.

use std::collections::BTreeMap;

use clatra_core::{entry::EntryMeta, types::FormatError};
use clatra_vfs::{Dir, Error, Item, OldEntries, UNFINISHED};
use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    commands::{CHUNK, parent},
    failure::Failure,
    names::escape,
    session::Open,
};

/// Where something is: the paths of the directories that were read, by
/// their ids, as [`OldEntries::paths`] gives them.
struct Paths(BTreeMap<[u8; 16], String>);

impl Paths {
    fn typed(&self, dir: &Dir, name: &str) -> String {
        let parent = self.0.get(dir.id()).map(String::as_str);
        format!("{}{name}", parent.unwrap_or("?/"))
    }

    fn shown(&self, dir: &Dir, name: &str) -> String {
        escape(&self.typed(dir, name))
    }

    /// Whether it is one of the paths given, or below one. All if none is
    /// given.
    fn is_chosen(&self, dir: &Dir, name: &str, chosen: &[String]) -> bool {
        let path = self.typed(dir, name);
        let is_at = |given: &String| {
            let given = given.trim_matches('/');
            let below = path.strip_prefix(given);
            given.is_empty() || below.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        chosen.is_empty() || chosen.iter().any(is_at)
    }
}

/// What cannot be looked into, if anything.
fn unread_text(unread: usize) -> Option<String> {
    (unread > 0).then(|| {
        format!(
            "{} could not be looked into: directories that do not open, or entries that wait \
             for a decision or for syncing. See `clatra check`.",
            count(unread, "entry", "entries")
        )
    })
}

fn count(n: usize, one: &str, many: &str) -> String {
    match n {
        1 => format!("1 {one}"),
        n => format!("{n} {many}"),
    }
}

/// A file up to this size is written anew in one step, through the journal
/// of this device. A larger one would need that much room there.
const PART: u64 = 64 << 20;

fn megabytes(bytes: u64) -> String {
    match bytes {
        0..1_048_576 => format!("{} KiB", bytes.div_ceil(1024)),
        _ => format!("{} MiB", bytes.div_ceil(1_048_576)),
    }
}

/// What a command says about entries under the keys of earlier epochs, if
/// there are any.
pub fn past_text(old: &OldEntries) -> Option<String> {
    (!old.past.is_empty()).then(|| {
        format!(
            "{} ({}) under keys of earlier epochs, which former members know: `clatra reencrypt`",
            count(old.past.len(), "entry is", "entries are"),
            megabytes(old.bytes)
        )
    })
}

/// After somebody was removed: what they can still read if they get at the
/// folder.
pub fn tell_past(storage: &mut Open) -> Result<(), Failure> {
    let old = storage.old_entries()?;
    if let Some(past) = past_text(&old) {
        eprintln!(
            "{past}. Whoever was removed could read these as a member and may have kept them; \
             re-encrypting helps if they did not and can still get at the folder."
        );
    }
    if let Some(unread) = unread_text(old.unread) {
        eprintln!("{unread}");
    }
    Ok(())
}

pub fn reencrypt(storage: &mut Open, path: Option<&str>) -> Result<(), Failure> {
    // Said once, not of every entry.
    if storage.is_split() {
        return Err(Error::Unsettled.into());
    }
    let chosen: Vec<String> = path.map(str::to_owned).into_iter().collect();
    // A mistyped path must not look like nothing to do.
    if let Some(path) = path
        && !path.trim_matches('/').is_empty()
    {
        let (dir, name) = parent(storage, path)?;
        storage.get(&dir, &name)?;
    }
    let mut old = storage.old_entries()?;
    let paths = Paths(std::mem::take(&mut old.paths));
    let is_chosen = |(dir, item): &&(Dir, Item)| paths.is_chosen(dir, &item.name, &chosen);
    let todo: Vec<_> = old.past.iter().filter(is_chosen).collect();
    let size = |item: &Item| match item.meta {
        EntryMeta::File { size, .. } => size,
        _ => 0,
    };
    let total: u64 = todo.iter().map(|(_, item)| size(item)).sum();
    if todo.is_empty() {
        eprintln!("Nothing here is under keys of an earlier epoch.");
    } else {
        eprintln!(
            "{} to encrypt again, {}. It can be interrupted and repeated: what is done is not \
             done twice.",
            count(todo.len(), "entry", "entries"),
            megabytes(total)
        );
    }
    let (mut done, mut bytes, mut failed) = (0usize, 0u64, 0usize);
    for (number, (dir, item)) in todo.iter().enumerate() {
        let shown = paths.shown(dir, &item.name);
        // An upload that was interrupted is not worth keeping twice.
        if item.name.starts_with(UNFINISHED) {
            eprintln!("! {shown}: an interrupted upload, left as it is; rm removes it");
            continue;
        }
        eprintln!(
            "[{}/{}] {shown}  ({} of {} done)",
            number + 1,
            todo.len(),
            megabytes(bytes),
            megabytes(total)
        );
        let result = match size(item) > PART {
            true => in_parts(storage, dir, item),
            false => storage.reencrypt(dir, item, u64::MAX).map(|_| ()),
        };
        match result {
            Ok(()) => {
                done += 1;
                bytes += size(item);
            }
            Err(Error::Storage(clatra_storage::Error::Changed)) => {
                failed += 1;
                eprintln!(
                    "! {shown}: changed meanwhile, on this or another device; left for the next run"
                );
            }
            Err(e) => {
                failed += 1;
                eprintln!("! {shown}: {e}");
            }
        }
    }
    if done > 0 {
        eprintln!(
            "Encrypted {} again under the keys of epoch {}.",
            count(done, "entry", "entries"),
            storage.config().epoch
        );
    }
    if let Some(unread) = unread_text(old.unread) {
        eprintln!("{unread}");
    }
    match failed {
        0 => Ok(()),
        failed => Err(Failure::new(format!(
            "{} not encrypted again; run it once more",
            count(failed, "entry was", "entries were")
        ))),
    }
}

/// Copies a large file under the current keys to a hidden name, part by
/// part, after removing what an interrupted run has left there, and puts it in the place of the old one only when it is whole: as
/// `put` stores one. An interruption leaves the old file as it was.
fn in_parts(storage: &mut Open, dir: &Dir, item: &Item) -> Result<(), Error> {
    let EntryMeta::File { size, mtime_ms } = item.meta else {
        return Err(Error::NotAFile);
    };
    // The same name every time, so that a run finds what an interrupted one
    // has left, and an upload of `put` is never taken for it.
    let of = Sha256::digest(item.disk_name().as_bytes());
    let hidden = format!("{UNFINISHED}again-{}", HEXLOWER.encode(&of[..8]));
    if let Ok(left) = storage.get(dir, &hidden) {
        storage.remove(dir, &left)?;
    }
    let copied = copy(storage, dir, item, &hidden, size, mtime_ms);
    let replaced = copied.and_then(|new| {
        // Not over something that another device has written meanwhile.
        let now = storage.get(dir, &item.name)?;
        if now.version() != item.version() || now.disk_name() != item.disk_name() {
            return Err(clatra_storage::Error::Changed.into());
        }
        storage.rename(dir, &new, dir, &item.name, mtime_ms)
    });
    if replaced.is_err()
        && let Ok(left) = storage.get(dir, &hidden)
    {
        let _ = storage.remove(dir, &left);
    }
    replaced.map(|_| ())
}

fn copy(
    storage: &mut Open,
    dir: &Dir,
    item: &Item,
    hidden: &str,
    size: u64,
    mtime_ms: i64,
) -> Result<Item, Error> {
    let content = storage.open_file(item)?;
    let mut edit = storage.create_file(dir, hidden)?;
    // Its header first, empty: whatever is stored before the next one then
    // belongs to a file that has a name, and goes when that is removed.
    storage.commit(&mut edit, mtime_ms, u64::MAX)?;
    let mut offset = 0;
    loop {
        let end = size.min(offset + PART);
        while offset < end {
            let len = usize::try_from(end - offset).map_or(CHUNK, |left| left.min(CHUNK));
            let chunk = Zeroizing::new(storage.read(&content, offset, len)?);
            if chunk.is_empty() {
                return Err(Error::Format(FormatError::Truncated));
            }
            storage.write(&mut edit, offset, &chunk)?;
            offset += chunk.len() as u64;
        }
        let new = storage.commit(&mut edit, mtime_ms, u64::MAX)?;
        if offset >= size {
            return Ok(new);
        }
        eprintln!("    {} of {}", megabytes(offset), megabytes(size));
    }
}
