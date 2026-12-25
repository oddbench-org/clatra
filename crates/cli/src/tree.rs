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
        CHUNK, UNFINISHED, check_here, copy_out, is_alarm, ms_of, not_reserved, now, open_regular,
        problem_text, put_file, system_time,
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
    check_here(storage, &storage.root())?;
    let dir = storage.find_dir(&args.to)?;
    check_here(storage, &dir)?;
    let mut import = Importing::new(storage)?;
    let imported = import.dir(&args.from, &dir);
    import.finish(imported)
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
    /// So many of them only have to be encrypted again. That is told once.
    sealed_before: usize,
    /// Nothing more can be written.
    stopped: Option<Failure>,
}

impl Importing<'_> {
    fn new(storage: &mut Open) -> Result<Importing<'_>, Failure> {
        // Saved once at the end, before anything is reported as done.
        storage.hold_saves();
        Ok(Importing {
            can_group: storage.can_group()?,
            storage,
            group: Group::default(),
            failed: BTreeSet::new(),
            sealed_before: 0,
            stopped: None,
        })
    }

    /// Stores what is left, and says what is missing.
    fn finish(mut self, imported: Result<(), Failure>) -> Result<(), Failure> {
        self.store_group();
        self.storage.save()?;
        imported?;
        if let Some(why) = self.stopped {
            return Err(why.after_a_part("the import"));
        }
        let (n, sealed) = (self.failed.len(), self.sealed_before);
        match (n, sealed) {
            (0, _) => Ok(()),
            (_, 0) => Err(Failure::new(format!("{n} entries were not imported"))),
            _ if n == sealed => Err(Failure::new(format!(
                "{n} entries were not imported: who has access has changed meanwhile, and they \
                 were encrypted for those who had it before. Run the same command again, and what \
                 is missing is stored"
            ))),
            _ => Err(Failure::new(format!(
                "{n} entries were not imported. {sealed} of them were encrypted for those who had \
                 access before it changed meanwhile: run the same command again, and these are \
                 stored. What stopped the others is said above"
            ))),
        }
    }

    fn dir(&mut self, from: &Path, dir: &Dir) -> Result<(), Failure> {
        let mut entries: Vec<_> = fs::read_dir(from)?.collect::<Result<_, _>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            // It was in a group, and only now is it known that it is not
            // stored.
            if self.failed.contains(from) || self.stopped.is_some() {
                break;
            }
            let path = entry.path();
            let result = match entry.file_name().into_string() {
                Ok(name) => self.one(&path, dir, &name),
                Err(_) => Err(Failure::new("the name is not Unicode")),
            };
            match result {
                Ok(()) => {}
                Err(e) if e.ends_writing() => self.stopped = Some(e),
                Err(e) => self.fail(path, &e),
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
            if self.group_file(path, dir, name, &mut file, mtime)?
                || is_there(self.storage, dir, name, &mut file, mtime)?
            {
                return Ok(());
            }
            if self.can_group {
                self.store_group_before(path)?;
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
        let inner = self.storage.enter(dir, &item)?;
        check_here(self.storage, &inner)?;
        Ok(inner)
    }

    /// `false` if the file has to be stored by itself: it is large, or not
    /// new, or groups are not possible here.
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
            let is_sealed_before = matches!(failed.error, Error::AccessChanged);
            let error = Failure::from(failed.error);
            if is_sealed_before {
                self.sealed_before += failed.entries.len();
            }
            // One reason for all of them is said once, at the end.
            if is_sealed_before || error.ends_writing() {
                self.failed.extend(failed.entries);
            } else {
                for path in failed.entries {
                    self.fail(path, &error);
                }
            }
            if error.ends_writing() {
                self.stopped = Some(error);
            }
        }
    }
}

/// Whether this very file is in the storage already, as after an import that was
/// interrupted. If it cannot be read there, it is not, and is stored again.
fn is_there(
    storage: &mut Open,
    dir: &Dir,
    name: &str,
    file: &mut File,
    mtime: i64,
) -> Result<bool, Failure> {
    let Ok(item) = storage.get(dir, name) else {
        return Ok(false);
    };
    let len = file.metadata()?.len();
    let is_alike = matches!(item.meta, EntryMeta::File { size, mtime_ms }
        if (size, mtime_ms) == (len, mtime));
    let is_same = is_alike && is_content(storage, &item, file)?;
    file.rewind()?;
    Ok(is_same)
}

fn is_content(storage: &Open, item: &Item, file: &mut File) -> Result<bool, Failure> {
    let Ok(content) = storage.open_file(item) else {
        return Ok(false);
    };
    let mut ours = Zeroizing::new(vec![0; CHUNK]);
    let mut offset = 0;
    while offset < content.size() {
        let Ok(theirs) = storage.read(&content, offset, CHUNK).map(Zeroizing::new) else {
            return Ok(false);
        };
        let ours = &mut ours[..theirs.len()];
        // Also if the file has become shorter just now.
        if theirs.is_empty() || file.read_exact(ours).is_err() || *ours != theirs[..] {
            return Ok(false);
        }
        offset += theirs.len() as u64;
    }
    Ok(true)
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use clap::Parser;
    use clatra_core::people::Role;

    use super::*;
    use crate::common::{Owner, Place, files_in, open, storage_in};

    #[derive(Parser)]
    struct Line {
        #[command(flatten)]
        import: Import,
    }

    /// Somebody is removed while files wait in a group. They are not stored, for the
    /// one who was removed could read them. The same command again stores them, and
    /// nothing else.
    #[test]
    fn second_import_stores_what_the_first_one_could_not_and_nothing_twice() {
        let place = Place::new();
        let owner = place.owner();
        let carol = owner.add(&place.path("carol"), "carol's", Role::Editor);
        let tree = place.path("tree");
        fs::create_dir_all(tree.join("d/inner")).unwrap();
        fs::write(tree.join("a"), "first").unwrap();
        fs::write(tree.join("b"), vec![7; MOST_GROUPED as usize + 1]).unwrap();
        fs::write(tree.join("d/inner/c"), "last").unwrap();
        fs::write(tree.join("d/e"), "").unwrap();
        let id = storage_in(&place.path("state"));
        let open = || {
            open(
                &place.path("storage"),
                &place.path("state"),
                &id,
                "correct horse",
            )
        };

        let mut storage = open();
        let root = storage.root();
        let mut import = Importing::new(&mut storage).unwrap();
        import.dir(&tree, &root).unwrap();
        let can_group = import.can_group;
        // On another device of theirs, as this one is in use.
        let elsewhere = Owner {
            state: place.path("elsewhere"),
            ..place.owner()
        };
        elsewhere.first_opening();
        elsewhere.remove(&carol);
        let refused = import.finish(Ok(()));
        let names = |storage: &mut Open, dir: &str| {
            let dir = storage.find_dir(dir).unwrap();
            let items = storage.list(&dir).unwrap().items.into_iter();
            items.map(|item| item.name).collect::<Vec<_>>()
        };
        if can_group {
            let why = refused.unwrap_err().to_string();
            assert!(why.starts_with("4 entries were not imported"), "{why}");
            assert!(why.contains("what is missing is stored"), "{why}");
            // The large one went by itself, after those before it.
            assert_eq!(names(&mut storage, ""), ["a", "b"]);
        }
        drop(storage);

        let line = ["import", "--storage", ".", tree.to_str().unwrap()];
        let args = Line::try_parse_from(line).unwrap().import;
        let stored = || {
            let files = files_in(&place.path("storage")).into_iter();
            files.collect::<BTreeMap<_, _>>()
        };
        let before = stored();
        import_again(&mut open(), &args);
        let after = stored();
        assert!(before.iter().all(|(file, bytes)| after[file] == *bytes));
        let new = after.keys().filter(|file| !before.contains_key(*file));
        // Four headers, and content where there is any.
        assert_eq!(new.count(), if can_group { 5 } else { 0 });
        let mut storage = open();
        assert_eq!(names(&mut storage, ""), ["a", "b", "d"]);
        assert_eq!(names(&mut storage, "d"), ["e", "inner"]);
        assert_eq!(names(&mut storage, "d/inner"), ["c"]);
        import_again(&mut storage, &args);
        assert!(stored() == after);

        // Another content is stored, also if only that is another.
        let time = fs::metadata(tree.join("a")).unwrap().modified().unwrap();
        fs::write(tree.join("a"), "FIRST").unwrap();
        let changed = File::options().write(true).open(tree.join("a")).unwrap();
        changed.set_modified(time).unwrap();
        import_again(&mut storage, &args);
        let item = storage.get(&root, "a").unwrap();
        let content = storage.open_file(&item).unwrap();
        assert_eq!(storage.read(&content, 0, 9).unwrap(), b"FIRST");
        let changed = stored();
        let same = after
            .iter()
            .filter(|(file, bytes)| changed[*file] == **bytes);
        assert_eq!(
            (same.count(), changed.len()),
            (after.len() - 2, after.len())
        );
    }

    /// What the same command can bring to an end, and what will stop it again.
    #[test]
    fn import_promises_only_what_the_next_one_can_store() {
        let place = Place::new();
        let owner = place.owner();
        let carol = owner.add(&place.path("carol"), "carol's", Role::Editor);
        let tree = place.path("tree");
        fs::create_dir(&tree).unwrap();
        for name in ["a", "b", ".clatra-part-c"] {
            fs::write(tree.join(name), name).unwrap();
        }
        let id = storage_in(&place.path("state"));
        let state = place.path("state");
        let mut storage = open(&place.path("storage"), &state, &id, "correct horse");
        let root = storage.root();
        let mut import = Importing::new(&mut storage).unwrap();
        if !import.can_group {
            return;
        }
        import.dir(&tree, &root).unwrap();
        let elsewhere = Owner {
            state: place.path("elsewhere"),
            ..place.owner()
        };
        elsewhere.first_opening();
        elsewhere.remove(&carol);
        let why = import.finish(Ok(())).unwrap_err().to_string();
        assert!(
            why.starts_with("3 entries were not imported. 2 of them"),
            "{why}"
        );
        assert!(why.contains("again, and these are stored"), "{why}");
        assert!(!why.contains("what is missing is stored"), "{why}");
        let args = ["import", "--storage", ".", tree.to_str().unwrap()];
        let args = Line::try_parse_from(args).unwrap().import;
        let why = super::import(&mut storage, &args).unwrap_err().to_string();
        assert_eq!(why, "1 entries were not imported");
        let items = storage.list(&root).unwrap().items.into_iter();
        assert_eq!(items.map(|item| item.name).collect::<Vec<_>>(), ["a", "b"]);
    }

    /// Bob may write no more once a part of his import is stored. It stops there, with
    /// one reason and not with one for each file. Only what can end by itself is worth
    /// another try.
    #[test]
    fn import_stops_when_nothing_more_can_be_written() {
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Now {
            Viewer,
            Nobody,
            Missing,
        }
        let cases = [Now::Viewer, Now::Nobody, Now::Missing];
        for (now, is_large) in cases
            .into_iter()
            .flat_map(|now| [(now, false), (now, true)])
        {
            let place = Place::new();
            let owner = place.owner();
            let state = place.path("bob");
            let bob = owner.add(&state, "bob's", Role::Editor);
            let [first, rest] = ["first", "rest"].map(|name| place.path(name));
            for dir in [&first, &rest] {
                fs::create_dir(dir).unwrap();
            }
            fs::write(first.join("a"), "stored").unwrap();
            let len = if is_large {
                MOST_GROUPED as usize + 1
            } else {
                1
            };
            fs::write(rest.join("b"), vec![7; len]).unwrap();
            fs::write(rest.join("c"), "small").unwrap();

            let id = storage_in(&state);
            let mut storage = open(&place.path("storage"), &state, &id, "bob's");
            let root = storage.root();
            let mut import = Importing::new(&mut storage).unwrap();
            import.dir(&first, &root).unwrap();
            import.store_group();
            let config = place.path("storage/config");
            match now {
                Now::Viewer => owner.set_role(&bob, Role::Viewer),
                Now::Nobody => owner.remove(&bob),
                // Only the second one arrives.
                Now::Missing => {
                    let before = files_in(&config);
                    owner.add(&place.path("carol"), "carol's", Role::Editor);
                    let mut late = files_in(&config);
                    late.retain(|file, _| !before.contains_key(file));
                    owner.add(&place.path("dan"), "dan's", Role::Editor);
                    late.keys().for_each(|file| fs::remove_file(file).unwrap());
                }
            }
            import.dir(&rest, &root).unwrap();
            assert!(import.failed.is_empty(), "{:?}", import.failed);
            let stopped = import.finish(Ok(())).unwrap_err().to_string();
            assert!(stopped.starts_with("the import stopped"), "{stopped}");
            let why = match now {
                Now::Viewer => "You may read this storage",
                Now::Nobody => "You are no longer a member",
                Now::Missing => "has not arrived",
            };
            assert!(stopped.contains(why), "{stopped}");
            let is_worth_it = stopped.contains("Run the same command again later");
            assert_eq!(is_worth_it, now == Now::Missing, "{stopped}");
        }
    }

    fn import_again(storage: &mut Open, args: &Import) {
        import(storage, args).unwrap();
    }
}
