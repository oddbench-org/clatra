//! Commands on single entries.

use std::{
    fs,
    io::{self, Read, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use clatra_core::{entry::EntryMeta, fingerprint::fingerprint_groups, people::Role, types::Secret};
use clatra_storage::layout;
pub use clatra_vfs::UNFINISHED;
use clatra_vfs::{Dir, Error, Item, Problem, Wait, Waiting, Why};
use data_encoding::HEXLOWER;
use zeroize::Zeroizing;

use crate::{
    access,
    access_text::{self, role_word},
    failure::{Failure, WAS_AWAY},
    names::escape,
    reencrypt,
    secret::Consent,
    session::Open,
};

/// Read and written at a time.
pub const CHUNK: usize = 1 << 20;

/// `full` also counts what is under keys of people who are no members any more. The
/// whole tree is read for that: nothing else knows it.
pub fn status(storage: &mut Open, full: bool, json: bool) -> Result<(), Failure> {
    let mut question = None;
    // Why nothing can be written now: a word for scripts, and a text.
    let waits = match storage.prepare_to_write() {
        Ok(()) => None,
        Err(Error::Waits(waiting)) => {
            let text = access_text::waiting_text_here(storage, &waiting);
            question = waiting.question;
            Some((wait_word(&waiting), text))
        }
        Err(Error::WasAway) => Some(("config-missing", format!("{WAS_AWAY}."))),
        Err(e) => return Err(e.into()),
    };
    let old = full.then(|| storage.old_entries()).transpose()?;
    let id = HEXLOWER.encode(storage.id());
    let people = access::people(storage);
    let owner = people.iter().find(|person| person.role() == Role::Owner);
    let owner = owner.map(|owner| fingerprint_groups(&owner.fingerprint()));
    let members = people.iter().filter(|person| !person.is_lost()).count();
    let me = storage.own_id();
    let role = role_word(storage.role_of(&me));
    let me = access_text::name(storage, &me);
    if json {
        let without = storage.who_cannot_read_new_files();
        let without = without
            .iter()
            .map(|who| format!("\"{}\"", fingerprint_groups(who)));
        let without: Vec<String> = without.collect();
        // Nothing here needs escaping.
        let text = |text: Option<&str>| text.map_or("null".into(), |text| format!("\"{text}\""));
        let old = old.map_or("null".into(), |old| {
            format!(
                "{{\"entries\":{},\"bytes\":{},\"unread\":{}}}",
                old.past.len(),
                old.bytes,
                old.unread
            )
        });
        println!(
            "{{\"storage\":\"{id}\",\"owner\":{},\"you\":\"{me}\",\"role\":\"{role}\",\
             \"members\":{},\"waits\":{},\"question\":{},\"without_key\":[{}],\
             \"open_to_former_members\":{old}}}",
            text(owner.as_deref()),
            members,
            text(waits.as_ref().map(|(word, _)| *word)),
            text(question.map(|id| access_text::question_id(&id)).as_deref()),
            without.join(","),
        );
        return Ok(());
    }
    println!("storage  {id}");
    println!("owner    {}", owner.as_deref().unwrap_or("unknown here"));
    println!("you      {me}  ({role})");
    println!("members  {members}");
    if let Some((_, why)) = waits {
        println!("writing  {why}");
    } else if let Some(text) = access_text::without_key_text(storage) {
        println!("writing  {text}");
    }
    let Some(old) = old else {
        return Ok(());
    };
    if let Some(past) = reencrypt::past_text(&old) {
        println!("old keys {past}");
    }
    if old.unread > 0 {
        println!(
            "unread   {} could not be looked into: clatra check",
            old.unread
        );
    }
    if old.past.is_empty() && old.unread == 0 {
        println!("old keys nothing is under a key that a former member has");
    }
    Ok(())
}

/// For scripts: why nothing can be written now.
fn wait_word(waiting: &Waiting) -> &'static str {
    match waiting.why {
        Wait::NotComplete => "not-complete",
        Wait::NotSaved => "not-saved",
        Wait::NotRead => "not-read",
        Wait::Newer(_) => "newer-version",
        Wait::Missing(_) => "change-missing",
        Wait::NotAWriter(_) => "may-not-write",
        Wait::Unseen(_) => "removal-without-effect",
        Wait::NotStored => "change-not-in-folder",
        Wait::NoRoot { .. } => "new-key-needed",
    }
}

pub fn ls(storage: &mut Open, path: &str, null: bool) -> Result<(), Failure> {
    let dir = storage.find_dir(path)?;
    let listing = storage.list(&dir)?;
    let mut out = io::stdout().lock();
    for item in &listing.items {
        if null {
            out.write_all(item.name.as_bytes())?;
            out.write_all(b"\0")?;
            continue;
        }
        if item.name.starts_with(UNFINISHED) {
            eprintln!(
                "! {}: an interrupted upload; rm removes it",
                escape(&item.name)
            );
            continue;
        }
        let name = escape(&item.name);
        match &item.meta {
            EntryMeta::File { size, .. } => writeln!(out, "{size:>12}  {name}")?,
            EntryMeta::Directory { .. } => writeln!(out, "{:>12}  {name}/", "")?,
            EntryMeta::Symlink { target, .. } => {
                writeln!(out, "{:>12}  {name} -> {}", "", escape(target))?;
            }
        }
    }
    for problem in &listing.problems {
        let name = match problem.name.as_deref().unwrap_or(&problem.disk_name) {
            // The directory that is listed.
            "" if path.is_empty() => "/",
            "" => path,
            name => name,
        };
        eprintln!("! {}: {}", escape(name), problem_text(problem));
    }
    match listing.problems.iter().filter(|p| is_alarm(p)).count() {
        0 => Ok(()),
        n => Err(Failure::alarm(format!(
            "{n} entries contradict what this device has seen; the others are listed. `clatra \
             alarm show PATH` says what is known about one"
        ))),
    }
}

/// Whether it is for the exit code: not if the human has decided about it.
pub fn is_alarm(problem: &Problem) -> bool {
    matches!(problem.why, Why::Alarm(_)) && !problem.is_ignored
}

pub fn problem_text(problem: &Problem) -> String {
    match problem.is_ignored {
        true => "ignored, as you have chosen; it is not used".into(),
        false => why_text(&problem.why),
    }
}

pub fn why_text(why: &Why) -> String {
    match why {
        Why::Alarm(alarm) => format!(
            "ALARM, {}; it is not used. Look at it with `clatra alarm show`",
            Error::Alarm(*alarm)
        ),
        Why::Invalid(e) => format!("damaged or forged ({e:?})"),
        Why::NewerConfig => {
            "written by somebody, or with a key, that is not known here yet: a change to who has \
             access has not arrived"
                .into()
        }
        Why::NoKey { by } => Error::NoKey { by: *by }.to_string(),
        Why::FormerMember { is_known: true } => {
            "signed by a former member, or by somebody who may not write any more; this device \
             had accepted it before. It is not used, and this version of the program cannot take \
             it over"
                .into()
        }
        Why::FormerMember { is_known: false } => {
            "signed by a former member, or by somebody who may not write here, and not seen here \
             before. It is not used, and `ignore` leaves it alone"
                .into()
        }
        Why::Io(e) => format!("cannot be read: {e}"),
        Why::Foreign => {
            "not under the name of an entry: a copy made by a sync client, or no file of the \
             storage. `clatra check` says which"
                .into()
        }
        Why::NotHere => {
            "the directory itself is not here yet. If syncing is over, it is empty, and `clatra \
             repair --folders` makes its folder"
                .into()
        }
    }
}

/// The directory a path is in, and its last name. For what is there: a name
/// can be given as it was printed.
pub fn parent(storage: &mut Open, path: &str) -> Result<(Dir, String), Failure> {
    parent_of(storage, path, true)
}

/// As [`parent`], for a name that is made: it is taken as it is given, and
/// never for an entry that is only printed like it.
fn parent_of_new(storage: &mut Open, path: &str) -> Result<(Dir, String), Failure> {
    // Without the first one no other is found.
    check_here(storage, &storage.root())?;
    let (dir, name) = parent_of(storage, path, false)?;
    check_here(storage, &dir)?;
    Ok((dir, name))
}

/// Before something is put into a directory. The system would only say that some file
/// is not there.
pub fn check_here(storage: &Open, dir: &Dir) -> Result<(), Failure> {
    match storage.is_here(dir)? {
        true => Ok(()),
        false => Err(Failure::waits(format!(
            "{} has not arrived yet, the folder of this directory in the storage. Nothing can be \
             put into the directory before. Wait until syncing is over. If it does not come \
             then, the directory is empty, and `clatra repair --folders` makes its folder",
            layout::directory_path(dir.id())
        ))),
    }
}

fn parent_of(storage: &mut Open, path: &str, is_there: bool) -> Result<(Dir, String), Failure> {
    let path = path.trim_matches('/');
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    if name.is_empty() {
        return Err(Failure::new("give a path inside the storage"));
    }
    let dir = match dir.contains("\\u{") {
        true => find_dir_as_shown(storage, dir)?,
        false => storage.find_dir(dir)?,
    };
    // A name with characters that are shown as escapes can be given as it
    // was printed.
    if is_there && name.contains("\\u{") {
        let listing = storage.list(&dir)?;
        let items = listing.items.iter().map(|item| item.name.as_str());
        let problems = listing.problems.iter().filter_map(|p| p.name.as_deref());
        if let Some(real) = only_shown_as(items.chain(problems), name)? {
            return Ok((dir, real.to_owned()));
        }
    }
    Ok((dir, name.to_owned()))
}

/// The one name that is printed as `shown`. A member can give one entry the
/// name that another is printed as, so two of them are not chosen between.
fn only_shown_as<'a>(
    names: impl Iterator<Item = &'a str>,
    shown: &str,
) -> Result<Option<&'a str>, Failure> {
    let mut found: Vec<_> = names.filter(|real| escape(real) == shown).collect();
    found.dedup();
    match found.as_slice() {
        [] => Ok(None),
        [real] => Ok(Some(real)),
        _ => Err(Failure::new(format!(
            "{} entries are printed as {shown}, and the path does not say which one is meant",
            found.len()
        ))),
    }
}

/// As [`Storage::find_dir`], with names as [`escape`] prints them.
fn find_dir_as_shown(storage: &mut Open, path: &str) -> Result<Dir, Failure> {
    let mut dir = storage.root();
    for name in path.split('/').filter(|name| !name.is_empty()) {
        let items = match name.contains("\\u{") {
            true => storage.list(&dir)?.items,
            false => Vec::new(),
        };
        let real = only_shown_as(items.iter().map(|item| item.name.as_str()), name)?;
        let item = storage.get(&dir, real.unwrap_or(name))?;
        dir = storage.enter(&dir, &item)?;
    }
    Ok(dir)
}

pub fn cat(storage: &mut Open, path: &str) -> Result<(), Failure> {
    let (dir, name) = parent(storage, path)?;
    let item = storage.get(&dir, &name)?;
    copy_out(storage, &item, &mut io::stdout().lock())
}

/// The content of a file of the storage.
pub fn copy_out(storage: &Open, item: &Item, to: &mut impl Write) -> Result<(), Failure> {
    let content = storage.open_file(item)?;
    let mut offset = 0;
    while offset < content.size() {
        let chunk = Zeroizing::new(storage.read(&content, offset, CHUNK)?);
        if chunk.is_empty() {
            return Err(Failure::new("the file ended early"));
        }
        to.write_all(&chunk)?;
        offset += chunk.len() as u64;
    }
    Ok(to.flush()?)
}

pub fn put(storage: &mut Open, path: &str, file: Option<&Path>) -> Result<(), Failure> {
    let (dir, name) = parent_of_new(storage, path)?;
    not_reserved(&name)?;
    match file {
        Some(file) => {
            let (mut opened, mtime) = open_regular(file, true)?;
            put_file(storage, &dir, &name, &mut opened, mtime)
        }
        None => put_file(storage, &dir, &name, &mut io::stdin().lock(), now()),
    }
}

/// Opens a local file, refusing anything else: a pipe or a device could block
/// for ever. Links are followed only if `follow`: in a tree one could lead
/// anywhere, and could have been put in place since it was looked at. Returns
/// its time too.
pub fn open_regular(path: &Path, follow: bool) -> Result<(fs::File, i64), Failure> {
    let seen = match follow {
        true => fs::metadata(path)?,
        false => fs::symlink_metadata(path)?,
    };
    let file = match seen.is_file() {
        true => fs::File::open(path)?,
        false => return Err(Failure::new("not a regular file")),
    };
    let opened = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (opened.dev(), opened.ino()) != (seen.dev(), seen.ino()) {
            return Err(Failure::new("changed while it was opened"));
        }
    }
    if !opened.is_file() {
        return Err(Failure::new("not a regular file"));
    }
    let mtime = opened.modified().map(ms_of).unwrap_or_else(|_| now());
    Ok((file, mtime))
}

/// A file is stored in parts of this size, so that memory does not grow with
/// it.
const PART: usize = 64 << 20;

/// Stores `from` as file `name`, in place of one that is there. Up to [`PART`]
/// in one step. A larger file goes to a hidden name part by part, and takes the
/// place of the old one only when it is whole.
pub fn put_file(
    storage: &mut Open,
    dir: &Dir,
    name: &str,
    from: &mut impl Read,
    mtime_ms: i64,
) -> Result<(), Failure> {
    let existing = match storage.get(dir, name) {
        Ok(item) if matches!(item.meta, EntryMeta::File { .. }) => Some(item),
        Ok(_) => return Err(Error::NotAFile.into()),
        Err(Error::NotFound) => None,
        Err(e) => return Err(e.into()),
    };
    let mut part = Zeroizing::new(Vec::new());
    if fill(from, &mut part)? {
        let mut edit = match &existing {
            Some(item) => storage.edit_file(dir, item)?,
            None => storage.create_file(dir, name)?,
        };
        storage.write(&mut edit, 0, &part)?;
        storage.resize(&mut edit, part.len() as u64)?;
        // The space is not known without a system call per platform; a full
        // disk fails the write, and the previous version stays.
        storage.commit(&mut edit, mtime_ms, u64::MAX)?;
        return Ok(());
    }
    let hidden = format!(
        "{UNFINISHED}{}",
        HEXLOWER.encode(Secret::<8>::random().expose())
    );
    let item = match put_in_parts(storage, dir, &hidden, from, part, mtime_ms) {
        Ok(item) => item,
        Err(e) => {
            if let Ok(item) = storage.get(dir, &hidden) {
                let _ = storage.remove(dir, &item);
            }
            return Err(e);
        }
    };
    // In one step: the old file is replaced, never gone first.
    if let Err(e) = storage.rename(dir, &item, dir, name, mtime_ms) {
        let _ = storage.remove(dir, &item);
        return Err(e.into());
    }
    Ok(())
}

fn put_in_parts(
    storage: &mut Open,
    dir: &Dir,
    name: &str,
    from: &mut impl Read,
    mut part: Zeroizing<Vec<u8>>,
    mtime_ms: i64,
) -> Result<Item, Failure> {
    let mut edit = storage.create_file(dir, name)?;
    // Its header first, empty: whatever is stored before the next one then
    // belongs to a file that has a name, which `check` finds as an
    // interrupted upload and `rm` removes with its blocks.
    storage.commit(&mut edit, mtime_ms, u64::MAX)?;
    let mut offset = 0u64;
    loop {
        storage.write(&mut edit, offset, &part)?;
        offset += part.len() as u64;
        let ended = fill(from, &mut part)?;
        if ended && part.is_empty() {
            return Ok(storage.commit(&mut edit, mtime_ms, u64::MAX)?);
        }
        storage.commit(&mut edit, mtime_ms, u64::MAX)?;
    }
}

/// Reads up to [`PART`] bytes into `into`, in place of what was there.
/// Returns whether the input ended: a full part says nothing yet.
fn fill(from: &mut impl Read, into: &mut Zeroizing<Vec<u8>>) -> Result<bool, Failure> {
    into.clear();
    into.resize(PART, 0);
    let mut len = 0;
    let ended = loop {
        if len == PART {
            break false;
        }
        match from.read(&mut into[len..]) {
            Ok(0) => break true,
            Ok(read) => len += read,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    };
    into.truncate(len);
    Ok(ended)
}

/// Names that begin like the hidden ones of uploads in parts are kept for
/// them: `export` leaves such an entry out.
pub fn not_reserved(name: &str) -> Result<(), Failure> {
    match name.starts_with(UNFINISHED) {
        true => Err(Failure::new(format!(
            "names that begin with {UNFINISHED} are kept for uploads that are under way"
        ))
        .about(name)),
        false => Ok(()),
    }
}

pub fn mkdir(storage: &mut Open, path: &str) -> Result<(), Failure> {
    let (dir, name) = parent_of_new(storage, path)?;
    not_reserved(&name)?;
    storage.create_dir(&dir, &name, now())?;
    Ok(())
}

pub fn rm(storage: &mut Open, path: &str) -> Result<(), Failure> {
    let (dir, name) = parent(storage, path)?;
    let item = storage.get(&dir, &name)?;
    storage.remove(&dir, &item)?;
    Ok(())
}

pub fn mv(storage: &mut Open, from: &str, to: &str, consent: Consent) -> Result<(), Failure> {
    let (from_dir, name) = parent(storage, from)?;
    let item = storage.get(&from_dir, &name)?;
    let (to_dir, to_name) = match storage.find_dir(to) {
        Ok(dir) => {
            check_here(storage, &dir)?;
            (dir, name)
        }
        Err(Error::NotFound | Error::NotADirectory) => parent_of_new(storage, to)?,
        Err(e) => return Err(e.into()),
    };
    not_reserved(&to_name)?;
    // A file at the new place is replaced, and nothing brings it back.
    match storage.get(&to_dir, &to_name) {
        Ok(there) if there.disk_name() == item.disk_name() && to_dir.id() == from_dir.id() => {}
        Ok(there) if !matches!(there.meta, EntryMeta::Directory { .. }) => {
            eprintln!(
                "{} is there already, and would be replaced: its content is gone then.",
                escape(&to_name)
            );
            consent.ask("Type yes to replace it:", "nothing was moved")?;
        }
        _ => {}
    }
    storage.rename(&from_dir, &item, &to_dir, &to_name, now())?;
    Ok(())
}

pub fn now() -> i64 {
    ms_of(SystemTime::now())
}

pub fn ms_of(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(after) => i64::try_from(after.as_millis()).unwrap_or(i64::MAX),
        Err(before) => -i64::try_from(before.duration().as_millis()).unwrap_or(i64::MAX),
    }
}

/// `None` for a time this system cannot represent.
pub fn system_time(ms: i64) -> Option<SystemTime> {
    let duration = std::time::Duration::from_millis(ms.unsigned_abs());
    if ms >= 0 {
        UNIX_EPOCH.checked_add(duration)
    } else {
        UNIX_EPOCH.checked_sub(duration)
    }
}
