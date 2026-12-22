//! Whole directory trees into and out of the storage.

use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
};

use clap::Args;
use clatra_core::entry::EntryMeta;
use clatra_vfs::{Dir, Error, Item, Why};

use crate::{
    commands::{
        UNFINISHED, copy_out, ms_of, not_reserved, now, open_regular, put_file, system_time,
        why_text,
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
    let dir = storage.find_dir(&args.to)?;
    let mut failed = 0;
    // Saved once at the end, before anything is reported as done.
    storage.hold_saves();
    let imported = import_dir(storage, &args.from, &dir, &mut failed);
    storage.save()?;
    imported?;
    match failed {
        0 => Ok(()),
        n => Err(Failure::new(format!("{n} entries were not imported"))),
    }
}

fn import_dir(storage: &mut Open, from: &Path, dir: &Dir, failed: &mut u32) -> Result<(), Failure> {
    let mut entries: Vec<_> = fs::read_dir(from)?.collect::<Result<_, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let Ok(name) = entry.file_name().into_string() else {
            eprintln!("! {}: the name is not Unicode", shown(&path));
            *failed += 1;
            continue;
        };
        let result = import_one(storage, &path, dir, &name, failed);
        if let Err(e) = result {
            eprintln!("! {}: {e}", shown(&path));
            *failed += 1;
        }
    }
    Ok(())
}

fn import_one(
    storage: &mut Open,
    path: &Path,
    dir: &Dir,
    name: &str,
    failed: &mut u32,
) -> Result<(), Failure> {
    not_reserved(name)?;
    // Links are not followed: they could lead anywhere.
    let meta = fs::symlink_metadata(path)?;
    let mtime = meta.modified().ok().map(ms_of);
    let mtime = mtime.unwrap_or_else(now);
    if meta.is_dir() {
        let item = match storage.get(dir, name) {
            Ok(item) => item,
            Err(Error::NotFound) => storage.create_dir(dir, name, mtime)?,
            Err(e) => return Err(e.into()),
        };
        let inner = storage.enter(dir, &item)?;
        return import_dir(storage, path, &inner, failed);
    }
    if meta.is_file() {
        let (mut file, mtime) = open_regular(path, false)?;
        return put_file(storage, dir, name, &mut file, mtime);
    }
    Err(Failure::new("not a file or a directory; left out"))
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
            eprintln!("! {}: {}", shown(&at.join(name)), why_text(&problem.why));
            match problem.why {
                Why::Alarm(_) => self.alarms += 1,
                _ => self.unread += 1,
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
