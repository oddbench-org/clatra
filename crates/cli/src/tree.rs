//! Whole directory trees into and out of the storage.

use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{Read, Seek},
    path::{Path, PathBuf},
};

use clap::Args;
use clatra_core::entry::EntryMeta;
use clatra_vfs::{Dir, Error, Group, Item, MOST_GROUPED};
use zeroize::Zeroizing;

use crate::{
    commands::{
        UNFINISHED, copy_out, is_alarm, ms_of, not_reserved, now, open_regular, problem_text,
        put_file, system_time,
    },
    failure::ALARM,
    failure::Failure,
    names::{escape, local_names},
    session::{Open, Opening},
};

#[derive(Args)]
pub struct Import {
    #[command(flatten)]
    pub open: Opening,
    /// Local directory.
    from: PathBuf,
    /// Directory of the storage to copy into; the root if left out.
    #[arg(default_value = "")]
    to: String,
}

#[derive(Args)]
pub struct Export {
    #[command(flatten)]
    pub open: Opening,
    /// Directory of the storage.
    from: String,
    /// A local directory that does not exist yet.
    to: PathBuf,
    /// Change names this disk cannot take, and list the changes. Without it
    /// nothing is exported then.
    #[arg(long)]
    rename: bool,
    /// Also keep the rules of Windows, for a copy that has to work there.
    #[arg(long)]
    portable: bool,
    /// Make links of the storage local symbolic links; otherwise they are left
    /// out.
    #[arg(long)]
    links: bool,
}

pub fn import(storage: &mut Open, args: &Import) -> Result<(), Failure> {
    // Once, not for each thing there is to copy.
    if storage.is_split() {
        return Err(Error::Unsettled.into());
    }
    let dir = storage.find_dir(&args.to)?;
    // Saved once at the end, before anything is reported as done.
    storage.hold_saves();
    let mut import = Importing {
        can_group: storage.can_group()?,
        storage,
        group: Group::default(),
        failed: BTreeSet::new(),
    };
    let imported = import.dir(&args.from, &dir);
    import.store_group();
    let failed = import.failed.len();
    storage.save()?;
    imported?;
    match failed {
        0 => Ok(()),
        n => Err(Failure::new(format!("{n} entries were not imported"))),
    }
}

const DIRECTORY_FAILED: &str = "its directory was not imported";

struct Importing<'a> {
    storage: &'a mut Open,
    can_group: bool,
    /// New files and directories that are not stored yet, by where they come
    /// from. Everything that is stored by itself comes after them.
    group: Group<PathBuf>,
    /// Told already. What is in such a directory is not looked at.
    failed: BTreeSet<PathBuf>,
}

impl Importing<'_> {
    fn dir(&mut self, from: &Path, dir: &Dir) -> Result<(), Failure> {
        let mut entries: Vec<_> = fs::read_dir(from)?.collect::<Result<_, _>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            // It was in a group, and only now is it known that it is not
            // stored.
            if self.failed.contains(from) {
                break;
            }
            let path = entry.path();
            let result = match entry.file_name().into_string() {
                Ok(name) => self.one(&path, dir, &name),
                Err(_) => Err(Failure::new("the name is not Unicode")),
            };
            if let Err(e) = result {
                self.fail(path, &e);
            }
        }
        Ok(())
    }

    fn fail(&mut self, path: PathBuf, why: &dyn std::fmt::Display) {
        eprintln!("! {}: {why}", shown(&path));
        self.failed.insert(path);
    }

    fn one(&mut self, path: &Path, dir: &Dir, name: &str) -> Result<(), Failure> {
        not_reserved(name)?;
        // Links are not followed: they could lead anywhere.
        let meta = fs::symlink_metadata(path)?;
        let mtime = meta.modified().ok().map(ms_of);
        let mtime = mtime.unwrap_or_else(now);
        if meta.is_dir() {
            let inner = self.make_dir(path, dir, name, mtime)?;
            return self.dir(path, &inner);
        }
        if meta.is_file() {
            let (mut file, mtime) = open_regular(path, false)?;
            if self.group_file(path, dir, name, &mut file, mtime)? {
                return Ok(());
            }
            return put_file(self.storage, dir, name, &mut file, mtime);
        }
        Err(Failure::new("not a file or a directory; left out"))
    }

    fn make_dir(&mut self, path: &Path, dir: &Dir, name: &str, mtime: i64) -> Result<Dir, Failure> {
        if self.can_group {
            let (group, path) = (&mut self.group, path.to_path_buf());
            if let Some(inner) = self.storage.add_dir(group, dir, name, mtime, path)? {
                self.store_full_group();
                return Ok(inner);
            }
        }
        let mut item = self.storage.get(dir, name);
        if self.can_group && matches!(item, Err(Error::NotFound)) {
            // It is in the group, or only the trace of a move is there.
            self.store_group_before(path)?;
            item = self.storage.get(dir, name);
        }
        let item = match item {
            Err(Error::NotFound) => self.storage.create_dir(dir, name, mtime)?,
            item => item?,
        };
        Ok(self.storage.enter(dir, &item)?)
    }

    /// `false` if the file has to be stored by itself: it is large, or not
    /// new, or groups are not possible here. The group is stored then.
    fn group_file(
        &mut self,
        path: &Path,
        dir: &Dir,
        name: &str,
        file: &mut File,
        mtime: i64,
    ) -> Result<bool, Failure> {
        if !self.can_group {
            return Ok(false);
        }
        let len = file.metadata()?.len();
        if len <= MOST_GROUPED {
            // One byte more tells a file that grows from one that ends there.
            let room = usize::try_from(len).expect("a few MiB") + 1;
            let mut content = Zeroizing::new(Vec::with_capacity(room));
            file.take(room as u64).read_to_end(&mut content)?;
            let (group, path) = (&mut self.group, path.to_path_buf());
            if content.len() < room
                && (self.storage).add_file(group, dir, name, &content, mtime, path)?
            {
                self.store_full_group();
                return Ok(true);
            }
            file.rewind()?;
        }
        self.store_group_before(path)?;
        Ok(false)
    }

    /// Before an entry is stored by itself. The directory it goes to can be
    /// in the group.
    fn store_group_before(&mut self, path: &Path) -> Result<(), Failure> {
        self.store_group();
        match path.parent().is_some_and(|dir| self.failed.contains(dir)) {
            true => Err(Failure::new(DIRECTORY_FAILED)),
            false => Ok(()),
        }
    }

    fn store_full_group(&mut self) {
        if self.group.is_full() {
            self.store_group();
        }
    }

    fn store_group(&mut self) {
        let group = std::mem::take(&mut self.group);
        for failed in self.storage.store_group(group) {
            for path in failed.entries {
                self.fail(path, &failed.error);
            }
        }
    }
}

/// What to make locally, in order: a directory before what is in it.
enum Step {
    Dir(PathBuf, i64),
    File(PathBuf, Box<Item>),
    Link(PathBuf, String),
}

pub fn export(storage: &mut Open, args: &Export) -> Result<(), Failure> {
    if fs::symlink_metadata(&args.to).is_ok() {
        return Err(Failure::new(format!(
            "{} exists; export into a new directory",
            shown(&args.to)
        )));
    }
    let dir = storage.find_dir(&args.from)?;
    let mut plan = Plan {
        steps: Vec::new(),
        refused: Vec::new(),
        unread: 0,
        alarms: 0,
        windows: cfg!(windows) || args.portable,
        rename: args.rename,
        links: args.links,
    };
    plan.walk(storage, &dir, PathBuf::new())?;
    if !plan.refused.is_empty() {
        for (path, why) in &plan.refused {
            eprintln!("! {}: {why}", shown(path));
        }
        return Err(Failure::new(format!(
            "{} names cannot be used here; nothing was exported. --rename changes them",
            plan.refused.len()
        )));
    }
    fs::create_dir(&args.to)?;
    let mut failed_dirs: Vec<PathBuf> = Vec::new();
    // Only directories made here: in place of one that failed there can be a
    // link, also one made by this export where case does not matter.
    let mut made = std::collections::BTreeSet::new();
    for step in &plan.steps {
        let (Step::Dir(path, _) | Step::File(path, _) | Step::Link(path, _)) = step;
        if failed_dirs.iter().any(|d| path.starts_with(d)) {
            plan.unread += 1;
            continue;
        }
        let at = |path: &Path| args.to.join(path);
        let result = match step {
            Step::Dir(path, _) => match fs::create_dir(at(path)) {
                Ok(()) => {
                    made.insert(path.clone());
                    Ok(())
                }
                Err(e) => Err(e.into()),
            },
            Step::File(path, item) => export_file(storage, item, &at(path)),
            Step::Link(path, target) => make_link(target, &at(path)),
        };
        if let Err(e) = result {
            eprintln!("! {}: {e}", shown(path));
            match e.code() {
                ALARM => plan.alarms += 1,
                _ => plan.unread += 1,
            }
            // What is in a directory that could not be made is left out too.
            if let Step::Dir(path, _) = step {
                failed_dirs.push(path.clone());
            }
        }
    }
    // Times of directories last: making what is in them changes them.
    for step in plan.steps.iter().rev() {
        if let Step::Dir(path, mtime) = step
            && made.contains(path)
            && fs::symlink_metadata(args.to.join(path)).is_ok_and(|m| m.is_dir())
            && let Ok(dir) = File::open(args.to.join(path))
            && let Some(time) = system_time(*mtime)
        {
            let _ = dir.set_modified(time);
        }
    }
    let left = plan.unread + plan.alarms;
    let message = format!("{left} entries could not be read and were left out");
    match (plan.alarms, plan.unread) {
        (0, 0) => Ok(()),
        (0, _) => Err(Failure::new(message)),
        _ => Err(Failure::alarm(message)),
    }
}

/// A file that cannot be read whole is not left behind in part, as if it were
/// the file.
fn export_file(storage: &Open, item: &Item, target: &Path) -> Result<(), Failure> {
    // Never into something that is there already, such as a link.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target)?;
    if let Err(e) = copy_out(storage, item, &mut file) {
        drop(file);
        let _ = fs::remove_file(target);
        return Err(e);
    }
    if let EntryMeta::File { mtime_ms, .. } = item.meta
        && let Some(time) = system_time(mtime_ms)
    {
        // A time this system cannot keep is not worth losing the file.
        let _ = file.set_modified(time);
    }
    Ok(())
}

fn shown(path: &Path) -> String {
    escape(&path.to_string_lossy())
}

struct Plan {
    steps: Vec<Step>,
    refused: Vec<(PathBuf, String)>,
    unread: u32,
    alarms: u32,
    windows: bool,
    rename: bool,
    links: bool,
}

impl Plan {
    fn walk(&mut self, storage: &mut Open, dir: &Dir, at: PathBuf) -> Result<(), Failure> {
        let listing = storage.list(dir)?;
        for problem in &listing.problems {
            let name = problem
                .name
                .as_deref()
                .unwrap_or(problem.disk_name.as_str());
            eprintln!("! {}: {}", shown(&at.join(name)), problem_text(problem));
            match is_alarm(problem) {
                true => self.alarms += 1,
                false => self.unread += 1,
            }
        }
        let mut items = listing.items;
        items.retain(|item| {
            let unfinished = item.name.starts_with(UNFINISHED);
            if unfinished {
                eprintln!(
                    "{}: an interrupted upload, left out",
                    shown(&at.join(&item.name))
                );
            }
            !unfinished
        });
        let names: Vec<&str> = items.iter().map(|i| i.name.as_str()).collect();
        let local = match local_names(&names, self.windows, self.rename) {
            Ok((local, renamed)) => {
                for (from, to) in renamed {
                    eprintln!("{} -> {}", shown(&at.join(from)), escape(&to));
                }
                local
            }
            Err(problems) => {
                for (name, why) in problems {
                    self.refused.push((at.join(name), why));
                }
                // Further down too, so that all of them are listed at once.
                names.iter().map(|n| (*n).to_owned()).collect()
            }
        };
        for (item, name) in items.iter().zip(local) {
            let path = at.join(name);
            match &item.meta {
                EntryMeta::Directory { mtime_ms, .. } => {
                    self.steps.push(Step::Dir(path.clone(), *mtime_ms));
                    let inner = storage.enter(dir, item)?;
                    self.walk(storage, &inner, path)?;
                }
                EntryMeta::File { .. } => self.steps.push(Step::File(path, Box::new(item.clone()))),
                EntryMeta::Symlink { target, .. } if self.links => {
                    if target.starts_with(['/', '\\'])
                        || target.split(['/', '\\']).any(|p| p == "..")
                    {
                        eprintln!(
                            "warning: {} leads outside the copy: {}",
                            shown(&path),
                            escape(target)
                        );
                    }
                    self.steps.push(Step::Link(path, target.clone()));
                }
                EntryMeta::Symlink { .. } => {
                    eprintln!("{}: a link, left out (see --links)", shown(&path));
                }
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
fn make_link(target: &str, at: &Path) -> Result<(), Failure> {
    Ok(std::os::unix::fs::symlink(target, at)?)
}

#[cfg(not(unix))]
fn make_link(_: &str, at: &Path) -> Result<(), Failure> {
    eprintln!("{}: links are not made on this system, left out", shown(at));
    Ok(())
}
