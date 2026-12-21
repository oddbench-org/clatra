//! Whole directory trees into and out of the storage.

use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
};

use clap::Args;
use clatra_core::entry::EntryMeta;
use clatra_vfs::{Dir, Error, Item};

use crate::{
    commands::{copy_out, ms_of, now, put_file, system_time, why_text},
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
    import_dir(storage, &args.from, &dir, &mut failed)?;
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
            eprintln!("! {}: the name is not Unicode", path.display());
            *failed += 1;
            continue;
        };
        let result = import_one(storage, &path, dir, &name, failed);
        if let Err(e) = result {
            eprintln!("! {}: {e}", path.display());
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
        return put_file(storage, dir, name, &mut File::open(path)?, mtime);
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
            args.to.display()
        )));
    }
    let dir = storage.find_dir(&args.from)?;
    let mut plan = Plan {
        steps: Vec::new(),
        refused: Vec::new(),
        unread: 0,
        windows: cfg!(windows) || args.portable,
        rename: args.rename,
        links: args.links,
    };
    plan.walk(storage, &dir, PathBuf::new())?;
    if !plan.refused.is_empty() {
        for (path, why) in &plan.refused {
            eprintln!("! {}: {why}", escape(&path.to_string_lossy()));
        }
        return Err(Failure::new(format!(
            "{} names cannot be used here; nothing was exported. --rename changes them",
            plan.refused.len()
        )));
    }
    fs::create_dir(&args.to)?;
    for step in &plan.steps {
        match step {
            Step::Dir(path, _) => fs::create_dir(args.to.join(path))?,
            Step::File(path, item) => {
                // Never into something that is there already, such as a link.
                let target = args.to.join(path);
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&target)?;
                copy_out(storage, item, &mut file)?;
                if let EntryMeta::File { mtime_ms, .. } = item.meta {
                    file.set_modified(system_time(mtime_ms))?;
                }
            }
            Step::Link(path, target) => make_link(target, &args.to.join(path))?,
        }
    }
    // Times of directories last: making what is in them changes them.
    for step in plan.steps.iter().rev() {
        if let Step::Dir(path, mtime) = step
            && let Ok(dir) = File::open(args.to.join(path))
        {
            let _ = dir.set_modified(system_time(*mtime));
        }
    }
    match plan.unread {
        0 => Ok(()),
        n => Err(Failure::new(format!(
            "{n} entries could not be read and were left out"
        ))),
    }
}

struct Plan {
    steps: Vec<Step>,
    refused: Vec<(PathBuf, String)>,
    unread: u32,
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
            eprintln!(
                "! {}: {}",
                escape(&at.join(name).to_string_lossy()),
                why_text(&problem.why)
            );
            self.unread += 1;
        }
        let names: Vec<&str> = listing.items.iter().map(|i| i.name.as_str()).collect();
        let local = match local_names(&names, self.windows, self.rename) {
            Ok((local, renamed)) => {
                for (from, to) in renamed {
                    eprintln!(
                        "{} -> {}",
                        escape(&at.join(from).to_string_lossy()),
                        escape(&to)
                    );
                }
                local
            }
            Err(problems) => {
                for (name, why) in problems {
                    self.refused.push((at.join(name), why));
                }
                return Ok(());
            }
        };
        for (item, name) in listing.items.iter().zip(local) {
            let path = at.join(name);
            match &item.meta {
                EntryMeta::Directory { mtime_ms, .. } => {
                    self.steps.push(Step::Dir(path.clone(), *mtime_ms));
                    let inner = storage.enter(dir, item)?;
                    self.walk(storage, &inner, path)?;
                }
                EntryMeta::File { .. } => self.steps.push(Step::File(path, Box::new(item.clone()))),
                EntryMeta::Symlink { target, .. } if self.links => {
                    self.steps.push(Step::Link(path, target.clone()));
                }
                EntryMeta::Symlink { .. } => {
                    eprintln!(
                        "{}: a link, left out (see --links)",
                        escape(&path.to_string_lossy())
                    );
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
    eprintln!(
        "{}: links are not made on this system, left out",
        at.display()
    );
    Ok(())
}
