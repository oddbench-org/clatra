//! Commands on single entries.

use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use clap::{Args, ValueEnum};
use clatra_core::{
    entry::EntryMeta,
    slots::{Argon2Params, fingerprint, seal_password_slot, seal_recovery_slot},
    types::{Secret, Suite},
};
use clatra_storage::disk::RealDisk;
use clatra_vfs::{Dir, Error, Item, Storage, Why};
use data_encoding::HEXLOWER;
use zeroize::Zeroizing;

use crate::{
    failure::Failure,
    names::escape,
    secret::{self, Source},
    session::{Open, check_apart, report},
};

/// Read and written at a time.
pub const CHUNK: usize = 1 << 20;

#[derive(Clone, Copy, ValueEnum)]
pub enum Cipher {
    /// AES-256-GCM, fast with hardware support.
    Aes,
    /// XChaCha20-Poly1305, fast without it.
    Xchacha,
}

#[derive(Args)]
pub struct Create {
    /// The folder for the storage; made if it is missing.
    #[arg(short = 's', long, value_name = "DIR")]
    storage: PathBuf,
    #[command(flatten)]
    source: Source,
    #[arg(long, value_enum, default_value = "aes")]
    cipher: Cipher,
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
    /// Make no recovery key: a forgotten password then loses everything.
    #[arg(long)]
    no_recovery_key: bool,
}

pub fn create(state: &Path, args: &Create) -> Result<(), Failure> {
    check_apart(state, &args.storage)?;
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
    if let Some(key) = &recovery {
        show_recovery(key, interactive)?;
    }
    let suite = match args.cipher {
        Cipher::Aes => Suite::Aes256Gcm,
        Cipher::Xchacha => Suite::XChaCha20Poly1305,
    };
    fs::create_dir_all(&args.storage)?;
    let disk = RealDisk::new(&args.storage);
    let local = RealDisk::new(state);
    let mut storage = Storage::create(disk, local, suite, args.padding, |me| {
        let mut slots = vec![seal_password_slot(suite, &password, None, params, me)?];
        if let Some(key) = &recovery {
            slots.push(seal_recovery_slot(suite, key, me));
        }
        Ok(slots)
    })?;
    report(&mut storage);
    let id = HEXLOWER.encode(&storage.config().vault_id);
    eprintln!("Made storage {id} in {}.", args.storage.display());
    Ok(())
}

/// At a terminal the key goes only there, and the human types a part of it
/// back. Otherwise it is the output, for the script that asked for it.
fn show_recovery(key: &Secret<32>, interactive: bool) -> Result<(), Failure> {
    let text = secret::format_recovery(key);
    if !interactive {
        println!("{}", *text);
        return Ok(());
    }
    let last = text.rsplit(' ').next().expect("groups").to_owned();
    loop {
        let shown = format!(
            "\nRecovery key, the only way in if the password is forgotten:\n\n  {}\n\n\
             Write it down and keep it apart from this device. It is not shown again.\n\
             Type its last group to go on:",
            *text
        );
        match secret::ask(&shown)? {
            Some(typed) if typed.eq_ignore_ascii_case(&last) => break,
            Some(_) => eprintln!("That is not the last group."),
            None => return Err(Failure::new("no terminal to show the recovery key")),
        }
    }
    // Off the screen, as far as the terminal allows.
    eprint!("\x1b[2J\x1b[H");
    Ok(())
}

pub fn status(storage: &mut Open) -> Result<(), Failure> {
    let config = storage.config();
    println!("storage  {}", HEXLOWER.encode(&config.vault_id));
    println!("version  {}, key epoch {}", config.seq, config.epoch);
    println!("members  {}", config.members.len());
    for member in &config.members {
        println!(
            "  {}",
            fingerprint(&member.kem_public, &member.verifying_key)
        );
    }
    Ok(())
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
        eprintln!("! {}: {}", escape(name), why_text(&problem.why));
    }
    Ok(())
}

pub fn why_text(why: &Why) -> String {
    match why {
        Why::Alarm(alarm) => format!("ALARM, {}", Error::Alarm(*alarm)),
        Why::Invalid(e) => format!("damaged, forged or not by a member ({e:?})"),
        Why::NewerConfig => "written with a configuration that has not arrived yet".into(),
        Why::FormerMember { is_known: true } => {
            "signed by a former member before the revocation; sign it again".into()
        }
        Why::FormerMember { is_known: false } => {
            "signed by a former member; a human has to look at it".into()
        }
        Why::OtherBranch => "written in a branch of the configuration that was left".into(),
        Why::Io(e) => format!("cannot be read: {e}"),
        Why::Foreign => "not a file of the storage, perhaps a copy made by a sync client".into(),
        Why::NotHere => "the directory itself is not here yet".into(),
    }
}

/// The directory a path is in, and its last name.
pub fn parent(storage: &mut Open, path: &str) -> Result<(Dir, String), Failure> {
    let path = path.trim_matches('/');
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    if name.is_empty() {
        return Err(Failure::new("give a path inside the storage"));
    }
    Ok((storage.find_dir(dir)?, name.to_owned()))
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
    let (dir, name) = parent(storage, path)?;
    match file {
        Some(file) => {
            let mtime = fs::metadata(file)?
                .modified()
                .map(ms_of)
                .unwrap_or_else(|_| now());
            put_file(storage, &dir, &name, &mut fs::File::open(file)?, mtime)
        }
        None => put_file(storage, &dir, &name, &mut io::stdin().lock(), now()),
    }
}

/// Stores `from` as file `name`, in place of one that is there.
pub fn put_file(
    storage: &mut Open,
    dir: &Dir,
    name: &str,
    from: &mut impl Read,
    mtime_ms: i64,
) -> Result<(), Failure> {
    let mut edit = match storage.get(dir, name) {
        Ok(item) if matches!(item.meta, EntryMeta::File { .. }) => storage.edit_file(dir, &item)?,
        Ok(_) => return Err(Error::NotAFile.into()),
        Err(Error::NotFound) => storage.create_file(dir, name)?,
        Err(e) => return Err(e.into()),
    };
    let mut buffer = Zeroizing::new(vec![0; CHUNK]);
    let mut offset = 0u64;
    loop {
        let read = match from.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        storage.write(&mut edit, offset, &buffer[..read])?;
        offset += read as u64;
    }
    storage.resize(&mut edit, offset)?;
    // The space is not known without a system call per platform; a full disk
    // fails the write, and the previous version stays.
    storage.commit(&mut edit, mtime_ms, u64::MAX)?;
    Ok(())
}

pub fn mkdir(storage: &mut Open, path: &str) -> Result<(), Failure> {
    let (dir, name) = parent(storage, path)?;
    storage.create_dir(&dir, &name, now())?;
    Ok(())
}

pub fn rm(storage: &mut Open, path: &str) -> Result<(), Failure> {
    let (dir, name) = parent(storage, path)?;
    let item = storage.get(&dir, &name)?;
    storage.remove(&dir, &item)?;
    Ok(())
}

pub fn mv(storage: &mut Open, from: &str, to: &str) -> Result<(), Failure> {
    let (from_dir, name) = parent(storage, from)?;
    let item = storage.get(&from_dir, &name)?;
    let (to_dir, to_name) = match storage.find_dir(to) {
        Ok(dir) => (dir, name),
        Err(Error::NotFound | Error::NotADirectory) => parent(storage, to)?,
        Err(e) => return Err(e.into()),
    };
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

pub fn system_time(ms: i64) -> SystemTime {
    let duration = std::time::Duration::from_millis(ms.unsigned_abs());
    if ms >= 0 {
        UNIX_EPOCH + duration
    } else {
        UNIX_EPOCH - duration
    }
}
