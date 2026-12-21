//! Disks for tests.

use std::{
    collections::BTreeMap,
    fs,
    io::{self, ErrorKind},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, Weak},
};

use crate::disk::{Disk, Lock, NodeKind, components, too_large};

/// A fault in the program must not fill the memory.
const MAX_LEN: usize = 64 << 20;

/// What happens at the chosen operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// This and every later operation fails until [`TestDisk::restart`].
    PowerLoss,
    /// Only this operation fails, as when the disk is full. A failed
    /// [`Disk::sync`] loses the data written before it, as on Linux: flushing
    /// again reports success although the data never reaches the disk.
    Once,
    /// As [`Fault::Once`], but every later change fails too until
    /// [`TestDisk::resume`]. Reading works.
    ReadOnly,
}

/// A disk in memory. After a power loss only flushed data is sure to be there;
/// of the rest any part can be, in any order.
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
    is_off: bool,
    /// Held as long as the [`Lock`] with the other end exists.
    locks: BTreeMap<String, Weak<()>>,
    /// Names that differ only in the case of ASCII letters are the same, as
    /// on the usual disks of macOS and Windows. A name keeps the case it was
    /// given.
    ignores_case: bool,
    /// Flushes asked for, also those that failed.
    syncs: usize,
}

type Names = BTreeMap<String, usize>;

#[derive(Debug)]
enum Node {
    File {
        live: Vec<u8>,
        flushed: Vec<u8>,
        pending: Vec<Change>,
    },
    Dir {
        live: Names,
        flushed: Names,
        /// Each item is atomic.
        pending: Vec<Vec<(String, Option<usize>)>>,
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
            is_off: false,
            locks: BTreeMap::new(),
            ignores_case: false,
            syncs: 0,
        }))
    }

    /// A disk that takes names in another case for the same name.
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
        state.is_off = false;
        state.fault.take().is_some() | state.read_fault.take().is_some()
    }

    /// Cuts the power if it is still on and starts again. `seed` decides how
    /// much of the data that was not flushed is left.
    pub fn restart(&self, seed: u64) {
        let mut random = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut state = self.state();
        (state.fault, state.read_fault, state.is_off) = (None, None, false);
        state.locks.clear();
        for node in &mut state.nodes {
            node.lose(&mut random);
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().expect("no test panics while holding it")
    }

    fn powered(&self) -> io::Result<MutexGuard<'_, State>> {
        let state = self.state();
        if state.is_off {
            return Err(io::Error::other("power is off"));
        }
        Ok(state)
    }

    /// Takes the state for a reading operation.
    fn reading(&self) -> io::Result<MutexGuard<'_, State>> {
        let mut state = self.powered()?;
        if let Some(left) = state.read_fault {
            state.read_fault = left.checked_sub(1);
            broken(left == 0)?;
        }
        Ok(state)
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
        state.is_off = fault == Fault::PowerLoss;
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
        if !is_broken || state.is_off {
            for (dir, change) in changes {
                state.change_names(dir, change);
            }
        }
        broken(is_broken)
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
        broken(is_broken)
    }

    fn flush(&self, path: &str, find: fn(&State, &str) -> io::Result<usize>) -> io::Result<()> {
        self.state().syncs += 1;
        let (mut state, is_broken) = self.changing()?;
        let index = find(&state, path)?;
        if !is_broken {
            state.nodes[index].flush();
        } else if let Node::File { pending, .. } = &mut state.nodes[index] {
            pending.retain(|change| matches!(change, Change::SetLen(_)));
        }
        broken(is_broken)
    }
}

fn broken(is_broken: bool) -> io::Result<()> {
    if is_broken {
        return Err(io::Error::other("injected fault"));
    }
    Ok(())
}

impl State {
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
        }
    }

    fn file() -> Node {
        Node::File {
            live: Vec::new(),
            flushed: Vec::new(),
            pending: Vec::new(),
        }
    }

    fn change(&mut self, change: Change) {
        if let Node::File { live, pending, .. } = self {
            change.apply(live);
            pending.push(change);
        }
    }

    fn flush(&mut self) {
        match self {
            Node::File {
                flushed, pending, ..
            } => {
                // Not a copy of `live`: a failed flush may have lost changes.
                for change in pending.drain(..) {
                    change.apply(flushed);
                }
            }
            Node::Dir {
                live,
                flushed,
                pending,
            } => {
                flushed.clone_from(live);
                pending.clear();
            }
        }
    }

    fn lose(&mut self, random: &mut Random) {
        match self {
            Node::File {
                live,
                flushed,
                pending,
            } => {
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
            } => {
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
        let state = self.reading()?;
        let content = state.content(state.find(path)?)?;
        if content.len() as u64 > limit {
            return Err(too_large());
        }
        Ok(content.clone())
    }

    fn read_at(&self, path: &str, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        let state = self.reading()?;
        let content = state.content(state.find(path)?)?;
        let rest = usize::try_from(offset).ok().and_then(|o| content.get(o..));
        let found = rest.and_then(|r| r.get(..len));
        Ok(found.ok_or(ErrorKind::UnexpectedEof)?.to_vec())
    }

    fn len(&self, path: &str) -> io::Result<u64> {
        let state = self.reading()?;
        Ok(state.content(state.find(path)?)?.len() as u64)
    }

    fn list(&self, dir: &str) -> io::Result<Vec<(String, NodeKind)>> {
        let state = self.reading()?;
        let names = state.names(state.find(dir)?)?;
        let kind = |index: &usize| match state.nodes[*index] {
            Node::File { .. } => NodeKind::File,
            Node::Dir { .. } => NodeKind::Directory,
        };
        Ok(names.iter().map(|(n, i)| (n.clone(), kind(i))).collect())
    }

    fn create_dir(&self, path: &str) -> io::Result<()> {
        let (mut state, is_broken) = self.changing()?;
        if !is_broken || state.is_off {
            state.add(path, Node::dir())?;
        }
        broken(is_broken)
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
        broken(is_broken)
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
            let mut put = vec![(replaced, None), (new, Some(node))];
            if old_dir == new_dir {
                put.insert(0, (old, None));
                return Ok(vec![(old_dir, put)]);
            }
            Ok(vec![(new_dir, put), (old_dir, vec![(old, None)])])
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
