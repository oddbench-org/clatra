//! Disks for tests.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, ErrorKind},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use crate::disk::{Disk, Lock, NodeKind, components, is_failed_read, too_large};

/// A fault in the program must not fill the memory.
const MAX_LEN: usize = 64 << 20;

/// What happens at the chosen operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// This and every later operation fails until [`TestDisk::restart`].
    PowerLoss,
    /// Only this operation fails, as when the disk is full. A failed
    /// [`Disk::sync`] loses the data written before it, as on Linux: flushing
    /// again reports success although the data never reaches the disk. That
    /// goes for every file of the device: the system may have handed any of
    /// it to the drive by itself.
    Once,
    /// This operation works, but just before it a flush of something else on
    /// the device fails, and only [`Disk::failed_flushes`] tells.
    Elsewhere,
    /// As [`Fault::Once`], but every later change fails too until
    /// [`TestDisk::resume`], as on a disk that may only be read. Reading works.
    ReadOnly,
}

/// A disk in memory. After a power loss only flushed data is sure to be there;
/// of the rest any part can be, in any order. That goes for what was pushed
/// too, until something is flushed.
#[derive(Debug)]
pub struct TestDisk(Mutex<State>);

#[derive(Debug)]
struct State {
    /// The first node is the root.
    nodes: Vec<Node>,
    /// Operations left until the fault.
    fault: Option<(usize, Fault)>,
    /// Reads left until one fails.
    read_fault: Option<usize>,
    /// Shared by the disks of one device, as is the next one.
    is_off: Arc<AtomicBool>,
    failed_flushes: Arc<AtomicUsize>,
    /// How many of these this disk has suffered from.
    seen_failures: usize,
    failed_reads: usize,
    /// Held as long as the [`Lock`] with the other end exists.
    locks: BTreeMap<String, Weak<()>>,
    /// Names that differ only in the case of ASCII letters are the same, as
    /// on the usual disks of macOS and Windows. A name keeps the case it was
    /// given.
    ignores_case: bool,
    /// Flushes asked for, also those that failed.
    syncs: usize,
    can_push: bool,
    /// Appears just before the next [`Disk::rename_new`] to this path.
    late: Option<(String, Vec<u8>)>,
    /// Added to this file just before the next [`Disk::read`] of it.
    growth: Option<(String, Vec<u8>)>,
    /// See [`TestDisk::set_readable`].
    unreadable: BTreeSet<String>,
    irreplaceable: BTreeSet<String>,
    /// See [`TestDisk::bytes_read`].
    bytes_read: usize,
}

type Names = BTreeMap<String, usize>;

#[derive(Debug)]
enum Node {
    File {
        live: Vec<u8>,
        flushed: Vec<u8>,
        pending: Vec<Change>,
        /// How many of the pending changes the drive has, but not for sure.
        pushed: usize,
    },
    Dir {
        live: Names,
        flushed: Names,
        /// Each item is atomic.
        pending: Vec<Vec<(String, Option<usize>)>>,
        pushed: usize,
    },
}

#[derive(Clone, Debug)]
enum Change {
    Write(usize, Vec<u8>),
    SetLen(usize),
}

impl Change {
    fn apply(&self, content: &mut Vec<u8>) {
        match self {
            Change::Write(offset, bytes) => {
                let end = offset + bytes.len();
                if content.len() < end {
                    content.resize(end, 0);
                }
                content[*offset..end].copy_from_slice(bytes);
            }
            Change::SetLen(len) => content.resize(*len, 0),
        }
    }
}

fn apply_names(names: &mut Names, change: &[(String, Option<usize>)]) {
    for (name, node) in change {
        match node {
            Some(node) => names.insert(name.clone(), *node),
            None => names.remove(name),
        };
    }
}

impl Default for TestDisk {
    fn default() -> TestDisk {
        TestDisk::new()
    }
}

impl TestDisk {
    pub fn new() -> TestDisk {
        TestDisk(Mutex::new(State {
            nodes: vec![Node::dir()],
            fault: None,
            read_fault: None,
            is_off: Arc::default(),
            failed_flushes: Arc::default(),
            seen_failures: 0,
            failed_reads: 0,
            locks: BTreeMap::new(),
            ignores_case: false,
            syncs: 0,
            can_push: false,
            late: None,
            growth: None,
            unreadable: BTreeSet::new(),
            irreplaceable: BTreeSet::new(),
            bytes_read: 0,
        }))
    }

    /// A disk where [`Disk::push`] is less than a flush. A flush of anything
    /// makes sure of what was pushed before, and of nothing else.
    pub fn with_push() -> TestDisk {
        let disk = TestDisk::new();
        disk.state().can_push = true;
        disk
    }

    /// Another disk of the same device: a power loss stops both. A flush that
    /// fails takes with it what was pushed to either of them. One that
    /// succeeds makes sure of nothing in the other: that could as well lie on
    /// a device of its own.
    pub fn beside(&self) -> TestDisk {
        let (disk, ours) = (TestDisk::new(), self.state());
        let mut state = disk.state();
        state.can_push = ours.can_push;
        state.is_off = Arc::clone(&ours.is_off);
        state.failed_flushes = Arc::clone(&ours.failed_flushes);
        state.seen_failures = ours.seen_failures;
        drop(state);
        disk
    }

    /// A sync client brings this file in the last moment before
    /// [`Disk::rename_new`] gives something its name.
    pub fn arrives_late(&self, path: &str, content: &[u8]) {
        self.state().late = Some((path.into(), content.to_vec()));
    }

    /// A sync client adds to this file in the last moment before the next
    /// [`Disk::read`] of it.
    pub fn grows_late(&self, path: &str, content: &[u8]) {
        self.state().growth = Some((path.into(), content.to_vec()));
    }

    /// A disk that takes names in another case for the same name. A rename
    /// over another file keeps the name that one had.
    pub fn ignoring_case() -> TestDisk {
        let disk = TestDisk::new();
        disk.state().ignores_case = true;
        disk
    }

    /// Lets `count` changing operations succeed and breaks the next one.
    pub fn fail_after(&self, count: usize, fault: Fault) {
        self.state().fault = Some((count, fault));
    }

    /// How many flushes of files and directories were asked for.
    pub fn syncs(&self) -> usize {
        self.state().syncs
    }

    /// Lets `count` reads succeed and fails the next one.
    pub fn fail_read_after(&self, count: usize) {
        self.state().read_fault = Some(count);
    }

    /// Whether the content of this file can be read, or the names in this
    /// directory. The name and the length of a file are there in any case, as
    /// for one that a sync client has not downloaded.
    pub fn set_readable(&self, path: &str, is_readable: bool) {
        let unreadable = &mut self.state().unreadable;
        match is_readable {
            true => unreadable.remove(path),
            false => unreadable.insert(path.into()),
        };
    }

    /// Whether another file can be renamed onto this name. On Windows it cannot
    /// as long as a program has the file there open.
    pub fn set_replaceable(&self, path: &str, is_replaceable: bool) {
        let irreplaceable = &mut self.state().irreplaceable;
        match is_replaceable {
            true => irreplaceable.remove(path),
            false => irreplaceable.insert(path.into()),
        };
    }

    /// How much content of files was given out so far.
    pub fn bytes_read(&self) -> usize {
        self.state().bytes_read
    }

    /// Flushes everything.
    pub fn settle(&self) {
        for node in &mut self.state().nodes {
            node.flush();
        }
    }

    /// Starts again with everything that was written, as after a crash of the
    /// program alone. Returns whether a fault was still waiting.
    pub fn resume(&self) -> bool {
        let mut state = self.state();
        state.is_off.store(false, Ordering::Relaxed);
        state.fault.take().is_some() | state.read_fault.take().is_some()
    }

    /// Cuts the power if it is still on and starts again. `seed` decides how
    /// much of the data that was not flushed is left.
    pub fn restart(&self, seed: u64) {
        let mut random = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut state = self.state();
        (state.fault, state.read_fault) = (None, None);
        state.is_off.store(false, Ordering::Relaxed);
        state.locks.clear();
        for node in &mut state.nodes {
            node.lose(&mut random);
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        let mut state = self.0.lock().expect("no test panics while holding it");
        let failures = state.failed_flushes.load(Ordering::Relaxed);
        if failures != state.seen_failures {
            state.seen_failures = failures;
            state.nodes.iter_mut().for_each(Node::drop_writes);
        }
        state
    }

    fn powered(&self) -> io::Result<MutexGuard<'_, State>> {
        let state = self.state();
        if state.is_off() {
            return Err(io::Error::other("power is off"));
        }
        Ok(state)
    }

    /// Takes the state for a reading operation.
    fn reading(&self) -> io::Result<MutexGuard<'_, State>> {
        let mut state = self.powered()?;
        if let Some(left) = state.read_fault {
            state.read_fault = left.checked_sub(1);
            state.broken(left == 0)?;
        }
        Ok(state)
    }

    fn counted<T>(&self, read: io::Result<T>) -> io::Result<T> {
        if read.as_ref().is_err_and(is_failed_read) {
            self.state().failed_reads += 1;
        }
        read
    }

    /// The content of a file, or a part of it that `choose` takes.
    fn content_of(
        &self,
        path: &str,
        choose: impl FnOnce(&[u8]) -> io::Result<&[u8]>,
    ) -> io::Result<Vec<u8>> {
        self.counted((|| {
            let mut state = self.reading()?;
            if state.unreadable.contains(path) {
                return Err(io::Error::other("not downloaded"));
            }
            let content = choose(state.content(state.find(path)?)?)?.to_vec();
            state.bytes_read += content.len();
            Ok(content)
        })())
    }

    /// Takes the state for a changing operation; the flag tells that it has to
    /// be broken.
    fn changing(&self) -> io::Result<(MutexGuard<'_, State>, bool)> {
        let mut state = self.powered()?;
        let Some((left, fault)) = state.fault else {
            return Ok((state, false));
        };
        if left > 0 {
            state.fault = Some((left - 1, fault));
            return Ok((state, false));
        }
        state.fault = (fault == Fault::ReadOnly).then_some((0, fault));
        if fault == Fault::Elsewhere {
            state.failed_flushes.fetch_add(1, Ordering::Relaxed);
            drop(state);
            return Ok((self.powered()?, false));
        }
        if fault == Fault::PowerLoss {
            state.is_off.store(true, Ordering::Relaxed);
        }
        Ok((state, true))
    }

    /// Changes names in one or two directories. If broken by a power loss, the
    /// change may still have reached the disk; otherwise nothing happens.
    fn rename_nodes(
        &self,
        plan: impl Fn(&State) -> io::Result<Vec<(usize, Vec<(String, Option<usize>)>)>>,
    ) -> io::Result<()> {
        let (mut state, is_broken) = self.changing()?;
        let changes = plan(&state)?;
        if !is_broken || state.is_off() {
            for (dir, change) in changes {
                state.change_names(dir, change);
            }
        }
        state.broken(is_broken)
    }

    fn change_file(&self, path: &str, change: Change) -> io::Result<()> {
        let (mut state, is_broken) = self.changing()?;
        let index = state.file(path)?;
        let len = match &change {
            Change::Write(at, bytes) => at.saturating_add(bytes.len()),
            Change::SetLen(len) => *len,
        };
        if len > MAX_LEN {
            return Err(too_large());
        }
        let change = match change {
            Change::Write(at, bytes) if is_broken => {
                Change::Write(at, bytes[..bytes.len() / 2].to_vec())
            }
            change => change,
        };
        state.nodes[index].change(change);
        state.broken(is_broken)
    }

    fn flush(&self, path: &str, find: fn(&State, &str) -> io::Result<usize>) -> io::Result<()> {
        self.state().syncs += 1;
        let (mut state, is_broken) = self.changing()?;
        let index = find(&state, path)?;
        if is_broken {
            state.failed_flushes.fetch_add(1, Ordering::Relaxed);
        } else {
            state.nodes.iter_mut().for_each(Node::flush_pushed);
            state.nodes[index].flush();
        }
        state.broken(is_broken)
    }

    fn hand_over(&self, path: &str, find: fn(&State, &str) -> io::Result<usize>) -> io::Result<()> {
        if !self.state().can_push {
            return self.flush(path, find);
        }
        let (mut state, is_broken) = self.changing()?;
        let index = find(&state, path)?;
        match is_broken {
            true => state.nodes[index].drop_writes(),
            false => state.nodes[index].push(),
        }
        state.broken(is_broken)
    }

    /// Everything that was written or named so far, as another program sees
    /// it that looks at every file: its path and content.
    pub fn files(&self) -> Vec<(String, Vec<u8>)> {
        let state = self.state();
        let (mut found, mut dirs) = (Vec::new(), vec![(String::new(), 0)]);
        while let Some((path, index)) = dirs.pop() {
            for (name, index) in state.names(index).into_iter().flatten() {
                let path = format!("{path}{name}");
                match &state.nodes[*index] {
                    Node::File { live, .. } => found.push((path, live.clone())),
                    Node::Dir { .. } => dirs.push((path + "/", *index)),
                }
            }
        }
        found.sort();
        found
    }
}

impl State {
    fn broken(&self, is_broken: bool) -> io::Result<()> {
        match self.fault {
            _ if !is_broken => Ok(()),
            Some((_, Fault::ReadOnly)) => Err(ErrorKind::ReadOnlyFilesystem.into()),
            _ => Err(io::Error::other("injected fault")),
        }
    }

    fn is_off(&self) -> bool {
        self.is_off.load(Ordering::Relaxed)
    }

    fn find(&self, path: &str) -> io::Result<usize> {
        let mut index = 0;
        for part in components(path)? {
            let names = self.names(index)?;
            let next = names.get(&self.key(index, part));
            index = *next.ok_or(ErrorKind::NotFound)?;
        }
        Ok(index)
    }

    /// The name under which the directory holds `name`, which can differ in
    /// case; `name` itself if it holds none.
    fn key(&self, dir: usize, name: &str) -> String {
        let names = self.names(dir).ok().filter(|_| self.ignores_case);
        let mut same = names.into_iter().flat_map(|names| names.keys());
        let found = same.find(|key| key.eq_ignore_ascii_case(name));
        found.map_or_else(|| name.to_string(), String::clone)
    }

    fn names(&self, index: usize) -> io::Result<&Names> {
        match &self.nodes[index] {
            Node::Dir { live, .. } => Ok(live),
            Node::File { .. } => Err(ErrorKind::NotADirectory.into()),
        }
    }

    fn file(&self, path: &str) -> io::Result<usize> {
        let index = self.find(path)?;
        self.content(index).map(|_| index)
    }

    fn directory(&self, path: &str) -> io::Result<usize> {
        let index = self.find(path)?;
        self.names(index).map(|_| index)
    }

    fn content(&self, index: usize) -> io::Result<&Vec<u8>> {
        match &self.nodes[index] {
            Node::File { live, .. } => Ok(live),
            Node::Dir { .. } => Err(ErrorKind::InvalidInput.into()),
        }
    }

    /// The directory a path lies in, and the last name.
    fn place(&self, path: &str) -> io::Result<(usize, String)> {
        components(path)?;
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        Ok((self.directory(dir)?, name.to_string()))
    }

    fn add(&mut self, path: &str, node: Node) -> io::Result<()> {
        let (dir, name) = self.place(path)?;
        if self.names(dir)?.contains_key(&self.key(dir, &name)) {
            return Err(ErrorKind::AlreadyExists.into());
        }
        self.nodes.push(node);
        let index = self.nodes.len() - 1;
        self.change_names(dir, vec![(name, Some(index))]);
        Ok(())
    }

    fn change_names(&mut self, dir: usize, change: Vec<(String, Option<usize>)>) {
        if let Node::Dir { live, pending, .. } = &mut self.nodes[dir] {
            apply_names(live, &change);
            pending.push(change);
        }
    }
}

impl Node {
    fn dir() -> Node {
        Node::Dir {
            live: Names::new(),
            flushed: Names::new(),
            pending: Vec::new(),
            pushed: 0,
        }
    }

    fn file() -> Node {
        Node::File {
            live: Vec::new(),
            flushed: Vec::new(),
            pending: Vec::new(),
            pushed: 0,
        }
    }

    fn change(&mut self, change: Change) {
        if let Node::File { live, pending, .. } = self {
            change.apply(live);
            pending.push(change);
        }
    }

    fn push(&mut self) {
        match self {
            Node::File {
                pending, pushed, ..
            } => *pushed = pending.len(),
            Node::Dir {
                pending, pushed, ..
            } => *pushed = pending.len(),
        }
    }

    fn flush(&mut self) {
        self.push();
        self.flush_pushed();
    }

    fn flush_pushed(&mut self) {
        match self {
            Node::File {
                flushed,
                pending,
                pushed,
                ..
            } => {
                // Not a copy of `live`: a failed flush may have lost changes.
                for change in pending.drain(..*pushed) {
                    change.apply(flushed);
                }
                *pushed = 0;
            }
            Node::Dir {
                flushed,
                pending,
                pushed,
                ..
            } => {
                for change in pending.drain(..*pushed) {
                    apply_names(flushed, &change);
                }
                *pushed = 0;
            }
        }
    }

    /// After a failed flush: written data is lost although it can still be
    /// read, as on Linux. Names have to be pushed again.
    fn drop_writes(&mut self) {
        match self {
            Node::File {
                pending, pushed, ..
            } => {
                pending.retain(|change| matches!(change, Change::SetLen(_)));
                *pushed = 0;
            }
            Node::Dir { pushed, .. } => *pushed = 0,
        }
    }

    fn lose(&mut self, random: &mut Random) {
        match self {
            Node::File {
                live,
                flushed,
                pending,
                pushed,
            } => {
                *pushed = 0;
                for change in pending.drain(..) {
                    match change {
                        _ if random.below(2) == 0 => {}
                        Change::Write(at, bytes) => {
                            // Parts reach the disk in any order, and the file
                            // can be longer before its new part is written.
                            let part = 1 + random.below(bytes.len().max(1));
                            for (i, bytes) in bytes.chunks(part).enumerate() {
                                let at = at + i * part;
                                if random.below(2) == 0 {
                                    Change::Write(at, bytes.to_vec()).apply(flushed);
                                } else if random.below(2) == 0 {
                                    let len = flushed.len().max(at + bytes.len());
                                    flushed.resize(len, 0);
                                }
                            }
                        }
                        change => change.apply(flushed),
                    }
                }
                live.clone_from(flushed);
            }
            Node::Dir {
                live,
                flushed,
                pending,
                pushed,
            } => {
                *pushed = 0;
                let kept = random.below(pending.len() + 1);
                for change in pending.drain(..).take(kept) {
                    apply_names(flushed, &change);
                }
                live.clone_from(flushed);
            }
        }
    }
}

impl Disk for TestDisk {
    fn lock(&self, path: &str) -> io::Result<Lock> {
        let is_there = self.state().find(path).is_ok();
        if !is_there {
            self.create(path, b"")?;
        }
        let mut state = self.powered()?;
        let is_held = |l: &Weak<()>| l.strong_count() > 0;
        if state.locks.get(path).is_some_and(is_held) {
            return Err(ErrorKind::WouldBlock.into());
        }
        let held = Arc::new(());
        state.locks.insert(path.into(), Arc::downgrade(&held));
        Ok(Lock::new(held))
    }

    fn read(&self, path: &str, limit: u64) -> io::Result<Vec<u8>> {
        let growth = self.state().growth.take_if(|(at, _)| at == path);
        if let Some((path, content)) = growth {
            self.write_at(&path, self.len(&path)?, &content)?;
        }
        self.content_of(path, |content| match content.len() as u64 > limit {
            true => Err(too_large()),
            false => Ok(content),
        })
    }

    fn read_at(&self, path: &str, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        self.content_of(path, |content| {
            let rest = usize::try_from(offset).ok().and_then(|o| content.get(o..));
            let found = rest.and_then(|r| r.get(..len));
            Ok(found.ok_or(ErrorKind::UnexpectedEof)?)
        })
    }

    fn len(&self, path: &str) -> io::Result<u64> {
        self.counted((|| {
            let state = self.reading()?;
            Ok(state.content(state.find(path)?)?.len() as u64)
        })())
    }

    fn list(&self, dir: &str) -> io::Result<Vec<(String, NodeKind)>> {
        self.counted((|| {
            let state = self.reading()?;
            if state.unreadable.contains(dir) {
                return Err(io::Error::other("not given"));
            }
            let names = state.names(state.find(dir)?)?;
            let kind = |index: &usize| match state.nodes[*index] {
                Node::File { .. } => NodeKind::File,
                Node::Dir { .. } => NodeKind::Directory,
            };
            Ok(names.iter().map(|(n, i)| (n.clone(), kind(i))).collect())
        })())
    }

    fn create_dir(&self, path: &str) -> io::Result<()> {
        let (mut state, is_broken) = self.changing()?;
        if !is_broken || state.is_off() {
            state.add(path, Node::dir())?;
        }
        state.broken(is_broken)
    }

    fn create(&self, path: &str, content: &[u8]) -> io::Result<()> {
        let (mut state, is_broken) = self.changing()?;
        state.add(path, Node::file())?;
        let len = if is_broken {
            content.len() / 2
        } else {
            content.len()
        };
        let index = state.find(path)?;
        state.nodes[index].change(Change::Write(0, content[..len].to_vec()));
        state.broken(is_broken)
    }

    fn write_at(&self, path: &str, offset: u64, bytes: &[u8]) -> io::Result<()> {
        let offset = usize::try_from(offset).map_err(|_| too_large())?;
        self.change_file(path, Change::Write(offset, bytes.to_vec()))
    }

    fn set_len(&self, path: &str, len: u64) -> io::Result<()> {
        let len = usize::try_from(len).map_err(|_| too_large())?;
        self.change_file(path, Change::SetLen(len))
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.rename_nodes(|state| {
            let node = state.find(from)?;
            if state.irreplaceable.contains(to) {
                return Err(ErrorKind::PermissionDenied.into());
            }
            // Not the node itself under its name in another case.
            if state
                .find(to)
                .is_ok_and(|to| to != node && state.names(to).is_ok())
            {
                return Err(ErrorKind::IsADirectory.into());
            }
            let ((old_dir, old), (new_dir, new)) = (state.place(from)?, state.place(to)?);
            let old = state.key(old_dir, &old);
            // What is replaced can have its name in another case.
            let replaced = state.key(new_dir, &new);
            // It keeps that name, as on APFS. A file renamed to its own name
            // gets the case asked for.
            let is_other = state.find(to).is_ok_and(|to| to != node);
            let name = if is_other { replaced.clone() } else { new };
            let mut put = vec![(replaced, None), (name, Some(node))];
            if old_dir == new_dir {
                put.insert(0, (old, None));
                return Ok(vec![(old_dir, put)]);
            }
            Ok(vec![(new_dir, put), (old_dir, vec![(old, None)])])
        })
    }

    fn rename_new(&self, from: &str, to: &str) -> io::Result<()> {
        let late = self.state().late.take_if(|(path, _)| path == to);
        if let Some((path, content)) = late {
            self.create(&path, &content)?;
        }
        self.rename_nodes(|state| {
            let node = state.find(from)?;
            if state.find(to).is_ok() {
                return Err(ErrorKind::AlreadyExists.into());
            }
            let ((old_dir, old), (new_dir, new)) = (state.place(from)?, state.place(to)?);
            let gone = (state.key(old_dir, &old), None);
            if old_dir == new_dir {
                return Ok(vec![(old_dir, vec![gone, (new, Some(node))])]);
            }
            Ok(vec![
                (new_dir, vec![(new, Some(node))]),
                (old_dir, vec![gone]),
            ])
        })
    }

    fn remove_file(&self, path: &str) -> io::Result<()> {
        self.rename_nodes(|state| {
            state.file(path)?;
            let (dir, name) = state.place(path)?;
            Ok(vec![(dir, vec![(state.key(dir, &name), None)])])
        })
    }

    fn remove_dir(&self, path: &str) -> io::Result<()> {
        self.rename_nodes(|state| {
            if !state.names(state.find(path)?)?.is_empty() {
                return Err(ErrorKind::DirectoryNotEmpty.into());
            }
            let (dir, name) = state.place(path)?;
            Ok(vec![(dir, vec![(state.key(dir, &name), None)])])
        })
    }

    fn sync(&self, path: &str) -> io::Result<()> {
        self.flush(path, State::file)
    }

    fn sync_dir(&self, path: &str) -> io::Result<()> {
        self.flush(path, State::directory)
    }

    fn push(&self, path: &str) -> io::Result<()> {
        self.hand_over(path, State::file)
    }

    fn push_dir(&self, path: &str) -> io::Result<()> {
        self.hand_over(path, State::directory)
    }

    fn can_push(&self) -> io::Result<bool> {
        Ok(self.state().can_push)
    }

    fn failed_flushes(&self) -> usize {
        self.state().seen_failures
    }

    fn failed_reads(&self) -> usize {
        self.state().failed_reads
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is left of files that were flushed, pushed and only written, over
    /// many power losses: how often each was whole.
    fn left(act: impl Fn(&TestDisk)) -> [usize; 3] {
        let mut whole = [0; 3];
        for seed in 0..64 {
            let disk = TestDisk::with_push();
            for name in ["flushed", "pushed", "written"] {
                disk.create(name, b"1234").unwrap();
            }
            disk.sync_dir("").unwrap();
            disk.sync("flushed").unwrap();
            disk.push("pushed").unwrap();
            act(&disk);
            disk.restart(seed);
            for (name, whole) in ["flushed", "pushed", "written"].iter().zip(&mut whole) {
                *whole += usize::from(disk.read(name, 9).unwrap() == b"1234");
            }
        }
        whole
    }

    #[test]
    fn pushed_data_is_safe_only_after_a_flush_of_anything() {
        let [flushed, pushed, written] = left(|_| {});
        assert_eq!(flushed, 64);
        assert!(pushed < 64 && written < 64, "{pushed} {written}");
        for flush in [
            (|disk| disk.sync("flushed").unwrap()) as fn(&TestDisk),
            |disk| disk.sync_dir("").unwrap(),
        ] {
            let [flushed, pushed, written] = left(flush);
            assert_eq!((flushed, pushed), (64, 64));
            assert!(written < 64, "only what was pushed: {written}");
        }
        // A flush that failed says nothing, and the next one does not know.
        let [_, pushed, _] = left(|disk| {
            disk.fail_after(0, Fault::Once);
            disk.sync("flushed").unwrap_err();
            disk.sync("flushed").unwrap();
        });
        assert_eq!(pushed, 0);
    }

    #[test]
    fn flush_beside_can_only_do_harm() {
        let [flushed, pushed, _] = left(|disk| disk.beside().sync_dir("").unwrap());
        assert!(flushed == 64 && pushed < 64, "{pushed}");
        let left_after = left(|disk| {
            let other = disk.beside();
            other.fail_after(0, Fault::Once);
            other.sync_dir("").unwrap_err();
            disk.sync("pushed").unwrap();
            disk.sync("written").unwrap();
        });
        assert_eq!(left_after, [64, 0, 0]);
        let left_after = left(|disk| {
            let other = disk.beside();
            let before = disk.failed_flushes();
            other.fail_after(0, Fault::Elsewhere);
            other.sync_dir("").unwrap();
            assert_eq!(disk.failed_flushes(), before + 1);
            disk.sync("written").unwrap();
        });
        assert_eq!(left_after, [64, 0, 0]);
        // What is pushed after that is safe with the next flush.
        let [_, pushed, _] = left(|disk| {
            let other = disk.beside();
            other.fail_after(0, Fault::Once);
            other.sync_dir("").unwrap_err();
            disk.write_at("pushed", 0, b"1234").unwrap();
            disk.push("pushed").unwrap();
            disk.sync("flushed").unwrap();
        });
        assert_eq!(pushed, 64);
    }

    #[test]
    fn where_case_is_ignored_a_replaced_file_keeps_its_name() {
        let disk = TestDisk::ignoring_case();
        let names = |dir: &str| -> Vec<String> {
            let found = disk.list(dir).unwrap();
            found.into_iter().map(|(name, _)| name).collect()
        };
        disk.create_dir("d").unwrap();
        disk.create_dir("e").unwrap();
        // From beside it and from another folder.
        for from in ["d/new", "e/new"] {
            disk.create("d/ABC", b"old").unwrap();
            disk.create(from, b"new").unwrap();
            disk.rename(from, "d/abc").unwrap();
            assert_eq!(names("d"), ["ABC"]);
            assert_eq!(disk.read("d/abc", 9).unwrap(), b"new");
            disk.remove_file("d/ABC").unwrap();
        }
        // A file that is renamed to its own name gets the case asked for.
        disk.create("d/ABC", b"one").unwrap();
        disk.rename("d/ABC", "d/abc").unwrap();
        assert_eq!(names("d"), ["abc"]);
        assert_eq!(disk.read("d/abc", 9).unwrap(), b"one");
    }

    #[test]
    fn pushed_names_are_safe_only_after_a_flush_of_anything() {
        let is_there = |is_flushed: bool, seed| {
            let disk = TestDisk::with_push();
            disk.create("other", b"").unwrap();
            disk.create_dir("d").unwrap();
            disk.sync_dir("").unwrap();
            disk.create("d/f", b"").unwrap();
            disk.push_dir("d").unwrap();
            disk.create("d/late", b"").unwrap();
            if is_flushed {
                disk.sync("other").unwrap();
            }
            disk.restart(seed);
            (disk.len("d/f").is_ok(), disk.len("d/late").is_ok())
        };
        assert!((0..64).any(|seed| !is_there(false, seed).0));
        assert!((0..64).all(|seed| is_there(true, seed).0));
        assert!((0..64).any(|seed| !is_there(true, seed).1));
    }
}

/// Enough to choose what a crash leaves, the same for the same seed.
struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 16) % limit as u64) as usize
    }
}

/// A directory of the operating system, removed at the end of the test.
#[derive(Debug)]
pub struct TempDir(PathBuf);

impl Default for TempDir {
    fn default() -> TempDir {
        TempDir::new()
    }
}

impl TempDir {
    pub fn new() -> TempDir {
        let mut random = [0; 8];
        getrandom::fill(&mut random).expect("the system has randomness");
        let name = format!("clatra-test-{:016x}", u64::from_le_bytes(random));
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).expect("the temporary directory is writable");
        TempDir(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
