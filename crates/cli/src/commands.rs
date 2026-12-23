//! Commands on single entries.

use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use clap::Args;
use clatra_core::{
    entry::EntryMeta,
    fingerprint::{FINGERPRINT_LEN, fingerprint_groups},
    slots::{Argon2Params, fingerprint, seal_password_slot, seal_recovery_slot},
    types::Secret,
};
use clatra_storage::disk::RealDisk;
pub use clatra_vfs::UNFINISHED;
use clatra_vfs::{Competing, Dir, Error, Item, Problem, Storage, Why};
use data_encoding::HEXLOWER;
use zeroize::Zeroizing;

use crate::{
    failure::Failure,
    names::escape,
    place, reencrypt,
    secret::{self, Consent, Source},
    session::{Open, report},
};

/// Read and written at a time.
pub const CHUNK: usize = 1 << 20;

#[derive(Args)]
pub struct Create {
    /// The folder for the storage; made if it is missing.
    #[arg(short = 's', long, value_name = "DIR")]
    storage: PathBuf,
    #[command(flatten)]
    source: Source,
    /// Pads files, so that their sizes tell less.
    #[arg(long)]
    padding: bool,
    /// Memory for each try of the password, in MiB: more slows down guessing.
    #[arg(long, value_name = "MIB", default_value_t = 256)]
    argon_memory: u32,
    /// Passes over that memory.
    #[arg(long, value_name = "N", default_value_t = 3)]
    argon_passes: u32,
    /// Make a recovery key too. At a terminal this is the default.
    #[arg(long, conflicts_with = "no_recovery_key")]
    recovery_key: bool,
    /// Make no recovery key: a forgotten password then loses everything. This
    /// version of the program cannot make, replace or remove one later.
    #[arg(long)]
    no_recovery_key: bool,
}

pub fn create(state: &Path, args: &Create) -> Result<(), Failure> {
    place::prepare(state, &args.storage)?;
    let interactive = args.source.is_interactive();
    let with_recovery = match (args.recovery_key, args.no_recovery_key) {
        (true, _) => true,
        (_, true) => false,
        _ if interactive => true,
        _ => {
            return Err(Failure::new(
                "without a terminal, choose --recovery-key or --no-recovery-key",
            ));
        }
    };
    let params = Argon2Params {
        m_kib: args.argon_memory.saturating_mul(1024),
        t: args.argon_passes,
        p: 1,
        salt: *Secret::<16>::random().expose(),
    };
    params.validate().map_err(|e| {
        Failure::new(format!(
            "{e:?}: memory is {} to {} MiB, passes {} to {}",
            Argon2Params::MIN_M_KIB / 1024,
            Argon2Params::MAX_M_KIB / 1024,
            Argon2Params::MIN_T,
            Argon2Params::MAX_T
        ))
    })?;
    let password = args.source.password("New password", true)?;
    let recovery = with_recovery.then(Secret::<32>::random);
    if let Some(key) = &recovery
        && interactive
    {
        show_recovery(key)?;
    }
    fs::create_dir_all(&args.storage)?;
    let disk = RealDisk::new(&args.storage);
    let local = RealDisk::new(state);
    let mut storage = Storage::create(disk, local, args.padding, |me| {
        let mut slots = vec![seal_password_slot(&password, None, params, me)?];
        if let Some(key) = &recovery {
            slots.push(seal_recovery_slot(key, me));
        }
        Ok(slots)
    })?;
    place::bind(state, &args.storage, &storage.config().vault_id)?;
    report(&mut storage);
    let id = HEXLOWER.encode(&storage.config().vault_id);
    eprintln!("Made storage {id} in {}.", args.storage.display());
    // Only now: the key of a storage that was not made is of no use.
    if let Some(key) = &recovery
        && !interactive
    {
        print_recovery(
            key,
            "the storage is made, but its recovery key could not be written. \
             Delete the folder and make the storage again",
        )?;
    }
    Ok(())
}

/// Gives a recovery key to the script that asked for it, on the standard
/// output, after what it is for has succeeded. `lost` says what to do if it
/// could not be written anywhere.
fn print_recovery(key: &Secret<32>, lost: &str) -> Result<(), Failure> {
    let text = secret::format_recovery(key);
    if writeln!(io::stdout(), "{}", *text)
        .and_then(|()| io::stdout().flush())
        .is_err()
    {
        // The key is in use, so it must not be lost; but the error output
        // is often a log. Only the terminal itself, if there is one.
        let shown = Zeroizing::new(format!("The output failed. Recovery key:\n{}\n", *text));
        if !secret::tell(&shown)? {
            return Err(Failure::new(lost));
        }
    }
    Ok(())
}

/// At a terminal the key goes only there, and the human types a part of it
/// back. Without one it is the output, for the script that asked for it.
fn show_recovery(key: &Secret<32>) -> Result<(), Failure> {
    let text = secret::format_recovery(key);
    let last = text.rsplit(' ').next().expect("groups").to_owned();
    loop {
        let shown = Zeroizing::new(format!(
            "\nRecovery key, the only way in if the password is forgotten:\n\n  {}\n\n\
             Write it down and keep it apart from this device. It is not shown again.\n\
             Type its last group to go on:",
            *text
        ));
        match secret::ask(&shown)? {
            Some(typed) if typed.eq_ignore_ascii_case(&last) => break,
            Some(_) => eprintln!("That is not the last group."),
            None => return Err(Failure::new("no terminal to show the recovery key")),
        }
    }
    // Off the screen and its history, as far as the terminal allows.
    secret::tell("\x1b[3J\x1b[2J\x1b[H")?;
    Ok(())
}

pub fn status(storage: &mut Open, full: bool) -> Result<(), Failure> {
    let config = storage.config();
    println!("storage  {}", HEXLOWER.encode(&config.vault_id));
    println!("version  {}, key epoch {}", config.seq, config.epoch);
    println!("members  {}", config.members.len());
    let me = storage.own_id();
    for member in &config.members {
        let print = fingerprint(&member.kem_public, &member.verifying_key);
        match member.id() == me {
            true => println!("  {print}  (you)"),
            false => println!("  {print}"),
        }
    }
    if storage.is_split() {
        println!("access   {}", Error::Unsettled);
        for version in storage.competing()? {
            println!("{}", competing_line(&version));
        }
    }
    // The whole tree is read for the rest: nothing else knows what is old.
    if !full {
        return Ok(());
    }
    let old = storage.old_entries()?;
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
        println!("old keys nothing is under keys of an earlier epoch");
    }
    Ok(())
}

/// Indented below the one it follows.
fn competing_line(version: &Competing) -> String {
    let members = |prints: &[[u8; FINGERPRINT_LEN]]| {
        let prints: Vec<_> = prints.iter().map(fingerprint_groups).collect();
        match prints.is_empty() {
            true => "nobody".into(),
            false => prints.join(" and "),
        }
    };
    let in_use = match version.is_in_use {
        true => " (in use on this device)",
        false => "",
    };
    format!(
        "  {:indent$}{}  signed by {}; adds {}, removes {}{in_use}",
        "",
        version.path,
        fingerprint_groups(&version.signer),
        members(&version.added),
        members(&version.removed),
        indent = 2 * version.depth,
    )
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
        let name = problem
            .name
            .as_deref()
            .unwrap_or(problem.disk_name.as_str());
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
        Why::Invalid(e) => format!("damaged, forged or not by a member ({e:?})"),
        Why::NewerConfig => "written with a configuration that has not arrived yet".into(),
        Why::Unsettled => {
            "written under a version of the access that is not used here; see `clatra status`"
                .into()
        }
        Why::FormerMember { is_known: true } => {
            "signed by a former member before the revocation; it is not used, and this version \
             of the program cannot take it over"
                .into()
        }
        Why::FormerMember { is_known: false } => {
            "signed by a former member, and not seen here before the revocation; it is not used, \
             and `ignore` leaves it alone"
                .into()
        }
        Why::Io(e) => format!("cannot be read: {e}"),
        Why::Foreign => {
            "not under the name of an entry: a copy made by a sync client, or no file of the \
             storage. `clatra check` says which"
                .into()
        }
        Why::NotHere => "the directory itself is not here yet".into(),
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
    parent_of(storage, path, false)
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
        Ok(dir) => (dir, name),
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
