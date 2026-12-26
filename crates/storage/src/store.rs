//! Reading and changing the files of a storage.

use std::io::{self, ErrorKind};

use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};

use crate::{
    disk::{Disk, NodeKind, none_failed_since, too_large},
    layout::{self, AccessFile, AccessKind, BLOCKS, CONFIGS, ConfigName, DIRECTORIES, REQUESTS},
};

/// A request is read before anything in it is checked, and anybody who can
/// write to the folder can leave one. This much takes one that carries the
/// ways to sign in.
pub const MAX_REQUEST_LEN: u64 = 32 << 10;
/// A change of who belongs to the storage, see [`AccessKind::Change`].
pub const MAX_CHANGE_LEN: u64 = 64 << 20;
/// A file with the ways to sign in, see [`AccessKind::Ways`].
pub const MAX_WAYS_LEN: u64 = 64 << 10;

/// Header of the largest file: 34 bytes for each block of 1 TiB, and the rest.
pub const MAX_ENTRY_LEN: u64 = (34 << 24) + (64 << 10);

/// Of a file that has not got its name yet.
pub(crate) const TEMP_EXT: &str = ".tmp";

/// Content of a directory on the disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listing<T> {
    pub items: Vec<T>,
    /// Paths that do not belong to the format, such as copies made by sync
    /// clients and temporary files left by a crash. They are never used, only
    /// reported. What sync clients and systems keep in every folder they look
    /// after, see [`layout::is_of_a_sync_client`], is left out.
    ///
    /// Do not delete them without asking. Where the file system ignores case,
    /// somebody may have changed only the case of a name: the file is then
    /// listed here, although it still opens under its true name.
    pub other: Vec<String>,
}

/// Blocks of one file. All but the last take `sealed_len` bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockFile {
    pub file_id: [u8; 16],
    pub sealed_len: u32,
}

impl BlockFile {
    fn path(&self) -> String {
        layout::blocks_path(&self.file_id)
    }

    fn offset(&self, index: u64) -> io::Result<u64> {
        let offset = index.checked_mul(self.sealed_len.into());
        offset.ok_or_else(|| ErrorKind::InvalidInput.into())
    }
}

/// When the names of what is made are flushed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Names {
    Now,
    /// By the caller, for many at once: those in every folder on the way.
    Later,
}

/// A storage in the layout of format version 1.
#[derive(Clone, Debug)]
pub struct Store<D> {
    disk: D,
}

impl<D: Disk> Store<D> {
    pub fn new(disk: D) -> Store<D> {
        Store { disk }
    }

    pub fn disk(&self) -> &D {
        &self.disk
    }

    // Files of a storage made by an earlier test version.

    /// Those in `config/`. `NotFound` if there is no `config/`.
    pub fn configs(&self) -> io::Result<Listing<ConfigName>> {
        self.listing(CONFIGS, NodeKind::File, ConfigName::parse)
    }

    /// Only for tests: the program writes no such file.
    #[cfg(any(test, feature = "testing"))]
    pub fn put_config(&self, name: &ConfigName, bytes: &[u8]) -> io::Result<()> {
        self.make_dirs(CONFIGS)?;
        self.replace(CONFIGS, &name.path(), bytes)
    }

    // Changes and ways to sign in. Nothing here deletes a file, or puts other
    // content in the place of one that fits its name.

    /// The changes and files with ways in `config/`, by their names; nothing
    /// says yet that the content fits. `NotFound` if there is no `config/`.
    pub fn access_files(&self) -> io::Result<Listing<AccessFile>> {
        self.listing(CONFIGS, NodeKind::File, AccessFile::parse)
    }

    /// Whether there is any change under its own name. If the folder cannot be read,
    /// that says nothing, and there can be some.
    pub fn has_changes(&self) -> bool {
        match self.access_files() {
            Ok(found) => found.items.iter().any(|f| f.kind == AccessKind::Change),
            Err(e) => e.kind() != ErrorKind::NotFound,
        }
    }

    pub fn access_file_len(&self, file: &AccessFile) -> io::Result<u64> {
        self.disk.len(&file.path())
    }

    /// The first `len` bytes, or all if the file is shorter. `UnexpectedEof`
    /// if it shrinks between the question for its length and the reading.
    pub fn start_of(&self, file: &AccessFile, len: usize) -> io::Result<Vec<u8>> {
        self.start_at(&file.path(), len)
    }

    /// The same of a file found under another name, see
    /// [`layout::misnamed_access_file`].
    pub fn start_at(&self, path: &str, len: usize) -> io::Result<Vec<u8>> {
        let there = self.disk.len(path)?;
        let len = usize::try_from(there).map_or(len, |there| there.min(len));
        self.disk.read_at(path, 0, len)
    }

    /// The whole file behind `room_in_front` zero bytes. `FileTooLarge` if it
    /// is longer than a file of its kind can be; no more than that is read.
    ///
    /// The content is not compared with the name: the caller must hash what
    /// is behind the room.
    pub fn read_access_file(&self, file: &AccessFile, room_in_front: usize) -> io::Result<Vec<u8>> {
        self.read_access_at(&file.path(), file.kind, room_in_front)
    }

    /// The same of a file of this kind found under another name, see
    /// [`layout::misnamed_access_file`].
    pub fn read_access_at(
        &self,
        path: &str,
        kind: AccessKind,
        room_in_front: usize,
    ) -> io::Result<Vec<u8>> {
        read_access(&self.disk, path, kind, room_in_front)
    }

    /// Stores a change or a file with ways: afterwards it is in `config/`,
    /// whole and flushed. `InvalidInput` if the bytes do not have the hash in
    /// the name, `FileTooLarge` if there are too many of them.
    ///
    /// A file that is there under the name is replaced, by the same bytes if
    /// it was good. So a damaged or half-synced one is repaired, and a good
    /// one cannot be lost. Where case is ignored and the name there is in
    /// another one, it can stay so, see [`Store::restore_name`].
    ///
    /// A folder or a link under the name is an error and is left alone. The
    /// caller must go on with the other files then.
    pub fn put_access_file(&self, file: &AccessFile, bytes: &[u8]) -> io::Result<()> {
        check_access(file, bytes)?;
        self.make_dirs(CONFIGS)?;
        self.replace(CONFIGS, &file.path(), bytes)
    }

    // Requests to be invited.

    /// The stems of the names of requests, see [`layout::request_path`].
    /// Nothing says yet that the files are what their names say.
    pub fn requests(&self) -> io::Result<Listing<String>> {
        match self.listing(REQUESTS, NodeKind::File, layout::parse_request) {
            // Nobody has asked yet.
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Listing {
                items: Vec::new(),
                other: Vec::new(),
            }),
            found => found,
        }
    }

    /// `FileTooLarge` for more than [`MAX_REQUEST_LEN`] bytes, of which no
    /// more than that are read.
    pub fn read_request(&self, stem: &str) -> io::Result<Vec<u8>> {
        self.disk.read(&request_path(stem)?, MAX_REQUEST_LEN)
    }

    /// Leaves a request, in place of one under the same name. Whoever does
    /// this cannot open the storage yet, and may be the first to ask.
    pub fn put_request(&self, stem: &str, bytes: &[u8]) -> io::Result<()> {
        let path = request_path(stem)?;
        if bytes.len() as u64 > MAX_REQUEST_LEN {
            return Err(ErrorKind::FileTooLarge.into());
        }
        self.make_dirs(REQUESTS)?;
        self.replace(REQUESTS, &path, bytes)
    }

    /// Nothing happens if it is gone already.
    pub fn remove_request(&self, stem: &str) -> io::Result<()> {
        self.remove(&request_path(stem)?)
    }

    // Directories and entries.

    /// Makes the folder for the entries of a directory. Do this before its
    /// header is stored.
    pub fn create_directory(&self, dir_id: &[u8; 16]) -> io::Result<()> {
        self.create_directory_with(dir_id, Names::Now)
    }

    pub(crate) fn create_directory_with(&self, dir_id: &[u8; 16], names: Names) -> io::Result<()> {
        self.make_dirs_with(&layout::directory_path(dir_id), names)
    }

    /// Removes the folder of a directory whose header is gone. Fails if there
    /// is anything left in it.
    pub fn remove_directory(&self, dir_id: &[u8; 16]) -> io::Result<()> {
        let path = layout::directory_path(dir_id);
        ignore_missing(self.disk.remove_dir(&path))?;
        self.sync_parent(&path)
    }

    /// All folders of directories, also those without a header.
    pub fn directories(&self) -> io::Result<Listing<[u8; 16]>> {
        self.ids(DIRECTORIES, NodeKind::Directory, layout::parse_id)
    }

    /// Names of the entries in a directory, as they are on the disk.
    pub fn entries(&self, dir_id: &[u8; 16]) -> io::Result<Listing<String>> {
        let path = layout::directory_path(dir_id);
        self.listing(&path, NodeKind::File, |file| {
            layout::parse_entry(file).map(str::to_string)
        })
    }

    pub fn read_entry(&self, dir_id: &[u8; 16], name: &str) -> io::Result<Vec<u8>> {
        self.disk.read(&entry_path(dir_id, name)?, MAX_ENTRY_LEN)
    }

    /// Stores a header file: afterwards the disk holds either the old or the
    /// new one, whole. The directory has to exist.
    ///
    /// After an error the new one can be in place without being flushed.
    /// Reading it back does not show that, so to be sure store it again.
    pub fn put_entry(&self, dir_id: &[u8; 16], name: &str, bytes: &[u8]) -> io::Result<()> {
        let path = entry_path(dir_id, name)?;
        self.replace(&layout::directory_path(dir_id), &path, bytes)
    }

    pub fn remove_entry(&self, dir_id: &[u8; 16], name: &str) -> io::Result<()> {
        self.remove(&entry_path(dir_id, name)?)
    }

    // Blocks.

    /// Files with blocks, also those without a header.
    pub fn block_files(&self) -> io::Result<Listing<[u8; 16]>> {
        self.ids(BLOCKS, NodeKind::File, layout::parse_blocks)
    }

    /// Makes an empty file for blocks unless there is one.
    pub fn create_blocks(&self, file: &BlockFile) -> io::Result<()> {
        self.create_blocks_with(file, Names::Now)
    }

    pub(crate) fn create_blocks_with(&self, file: &BlockFile, names: Names) -> io::Result<()> {
        let path = file.path();
        self.make_dirs_with(parent(&path), names)?;
        ignore(self.disk.create(&path, b""), ErrorKind::AlreadyExists)?;
        ignore_missing(self.flush_dir(parent(&path), names))
    }

    /// Length of the stored blocks in bytes.
    pub fn blocks_len(&self, file: &BlockFile) -> io::Result<u64> {
        self.disk.len(&file.path())
    }

    /// `len` is the length of this sealed block: the last one can be shorter.
    pub fn read_block(&self, file: &BlockFile, index: u64, len: usize) -> io::Result<Vec<u8>> {
        self.disk.read_at(&file.path(), file.offset(index)?, len)
    }

    /// Call [`Store::sync_blocks`] after the last one.
    pub fn write_block(&self, file: &BlockFile, index: u64, sealed: &[u8]) -> io::Result<()> {
        if sealed.len() > file.sealed_len as usize {
            return Err(ErrorKind::InvalidInput.into());
        }
        self.disk
            .write_at(&file.path(), file.offset(index)?, sealed)
    }

    /// After an error write all blocks since the last success again: the system
    /// may have dropped them, and flushing once more would not report it.
    pub fn sync_blocks(&self, file: &BlockFile) -> io::Result<()> {
        self.disk.sync(&file.path())
    }

    pub(crate) fn push_blocks(&self, file: &BlockFile) -> io::Result<()> {
        self.disk.push(&file.path())
    }

    /// Makes sure of everything that was pushed.
    pub(crate) fn sync_pushed(&self) -> io::Result<()> {
        self.disk.sync_dir("")
    }

    /// Cuts everything after the first `len` bytes; never makes a file longer.
    pub fn cut_blocks(&self, file: &BlockFile, len: u64) -> io::Result<()> {
        let path = file.path();
        if self.disk.len(&path)? > len {
            self.disk.set_len(&path, len)?;
        }
        // Also if it is short already: an earlier cut may not be flushed.
        self.disk.sync(&path)
    }

    /// Do this only after the header is gone.
    pub fn remove_blocks(&self, file: &BlockFile) -> io::Result<()> {
        self.remove(&file.path())
    }

    // What does not belong to the format.

    /// Names in the storage folder itself that the format does not use.
    pub fn top(&self) -> io::Result<Vec<String>> {
        let ours = [CONFIGS, DIRECTORIES, BLOCKS, REQUESTS];
        let is_ours = |name: &str| ours.contains(&name).then_some(());
        let found = self.listing("", NodeKind::Directory, is_ours)?;
        // The listing puts the folder before each name, here the empty one.
        let names = found.other.iter().map(|path| path[1..].to_string());
        Ok(names.collect())
    }

    /// Gives a file or a folder of the format its name back. `found` differs
    /// from `right` only in case, or is what an interrupted call has left,
    /// see [`layout::renaming_path`]; anything else is `InvalidInput`.
    ///
    /// The way leads through that other name, flushed at each step: a rename
    /// that changes only case can be nothing at all to a file system or a
    /// sync client. Nothing is ever replaced: `AlreadyExists` if there is
    /// something else under the right name or under the name on the way, in
    /// whatever case. Where case is ignored, a rename onto a name replaces
    /// what has it in another case.
    ///
    /// Something can still arrive under the right name meanwhile: see
    /// [`Disk::rename_new`].
    pub fn restore_name(&self, found: &str, right: &str) -> io::Result<()> {
        let dir = parent(right);
        let aside = layout::renaming_path(right);
        let is_on_the_way = found == aside;
        let is_same = is_on_the_way || layout::differ_only_in_case(found, right);
        if parent(found) != dir || !layout::fits(right) || !is_same {
            return Err(io::Error::new(ErrorKind::InvalidInput, "not the same name"));
        }
        // The names as they are: where case is ignored, asking for one name
        // finds the other.
        let nodes = self.disk.list(dir)?;
        if !nodes.iter().any(|(name, _)| name == last(found)) {
            return Err(ErrorKind::NotFound.into());
        }
        if in_the_way(&nodes, found, right).is_some() {
            return Err(ErrorKind::AlreadyExists.into());
        }
        if !is_on_the_way {
            self.disk.rename(found, &aside)?;
            self.disk.sync_dir(dir)?;
        }
        self.disk.rename_new(&aside, right)?;
        self.disk.sync_dir(dir)
    }

    /// What keeps `found` from getting the name `right`, see
    /// [`Store::restore_name`]: the name of another file or folder there
    /// that a file system could take for the right one or for the one on the
    /// way.
    pub fn in_the_way(&self, found: &str, right: &str) -> io::Result<Option<String>> {
        let nodes = self.disk.list(parent(right))?;
        Ok(in_the_way(&nodes, found, right))
    }

    // Helpers.

    fn replace(&self, dir: &str, path: &str, bytes: &[u8]) -> io::Result<()> {
        replace(&self.disk, D::create, dir, path, bytes)
    }

    /// Succeeds if the file is already gone, so that an interrupted deletion
    /// can be repeated.
    fn remove(&self, path: &str) -> io::Result<()> {
        ignore_missing(self.disk.remove_file(path))?;
        self.sync_parent(path)
    }

    fn sync_parent(&self, path: &str) -> io::Result<()> {
        ignore_missing(self.disk.sync_dir(parent(path)))
    }

    /// Flushes also the directories that exist: whoever made them may have
    /// been interrupted before that.
    fn make_dirs(&self, path: &str) -> io::Result<()> {
        self.make_dirs_with(path, Names::Now)
    }

    fn make_dirs_with(&self, path: &str, names: Names) -> io::Result<()> {
        let ends = path.match_indices('/').map(|(i, _)| i);
        for end in ends.chain([path.len()]) {
            let dir = &path[..end];
            ignore(self.disk.create_dir(dir), ErrorKind::AlreadyExists)?;
            self.flush_dir(parent(dir), names)?;
        }
        Ok(())
    }

    fn flush_dir(&self, dir: &str, names: Names) -> io::Result<()> {
        match names {
            Names::Now => self.disk.sync_dir(dir),
            Names::Later => Ok(()),
        }
    }

    fn listing<T: Ord>(
        &self,
        dir: &str,
        wanted: NodeKind,
        parse: impl Fn(&str) -> Option<T>,
    ) -> io::Result<Listing<T>> {
        listing(&self.disk, dir, wanted, parse)
    }

    /// Ids split into two levels of directories.
    fn ids(
        &self,
        base: &str,
        wanted: NodeKind,
        parse: impl Fn(&str, &str) -> Option<[u8; 16]>,
    ) -> io::Result<Listing<[u8; 16]>> {
        let first = match self.listing(base, NodeKind::Directory, first_level) {
            // Nothing has been stored yet.
            Err(e) if e.kind() == ErrorKind::NotFound => Listing {
                items: Vec::new(),
                other: Vec::new(),
            },
            result => result?,
        };
        let (mut items, mut other) = (Vec::new(), first.other);
        for first in first.items {
            let found = self.listing(&format!("{base}/{first}"), wanted, |n| parse(&first, n))?;
            items.extend(found.items);
            other.extend(found.other);
        }
        Ok(Listing { items, other })
    }
}

/// Atomic replacement: write aside with `create`, flush, rename, flush the name.
pub(crate) fn replace<D: Disk>(
    disk: &D,
    create: fn(&D, &str, &[u8]) -> io::Result<()>,
    dir: &str,
    path: &str,
    bytes: &[u8],
) -> io::Result<()> {
    let mut random = [0; 8];
    getrandom::fill(&mut random).map_err(io::Error::other)?;
    // Short, because the name of an entry can be as long as is allowed.
    let aside = format!("{dir}/{}{TEMP_EXT}", HEXLOWER.encode(&random));
    let failed_before = disk.failed_flushes();
    let written = create(disk, &aside, bytes)
        .and_then(|()| disk.sync(&aside))
        .and_then(|()| none_failed_since(disk, failed_before))
        .and_then(|()| disk.rename(&aside, path));
    if let Err(e) = written {
        // Only tidying: the first error matters.
        let _ = disk.remove_file(&aside);
        return Err(e);
    }
    disk.sync_dir(dir)
}

/// The files in `dir` that `parse` knows, and the paths of the rest.
pub(crate) fn listing<T: Ord>(
    disk: &impl Disk,
    dir: &str,
    wanted: NodeKind,
    parse: impl Fn(&str) -> Option<T>,
) -> io::Result<Listing<T>> {
    let (mut items, mut other) = (Vec::new(), Vec::new());
    for (name, kind) in disk.list(dir)? {
        match parse(&name).filter(|_| kind == wanted) {
            Some(item) => items.push(item),
            // Sync clients and systems put theirs anywhere.
            None if layout::is_of_a_sync_client(&name) => {}
            None => other.push(format!("{dir}/{name}")),
        }
    }
    items.sort();
    other.sort();
    Ok(Listing { items, other })
}

/// Reads the file of a change or of ways, see [`Store::read_access_file`].
pub(crate) fn read_access(
    disk: &impl Disk,
    path: &str,
    kind: AccessKind,
    room: usize,
) -> io::Result<Vec<u8>> {
    let limit = max_len(kind);
    // Nothing is reserved for a file that is too long already.
    if disk.len(path)? > limit {
        return Err(too_large());
    }
    disk.read_with_room(path, room, limit)
}

/// Whether `bytes` may be written under the name of `file`. Whatever is there
/// is replaced, so the name has to be theirs: else a good file could be lost,
/// for example to a buffer that was changed while it was checked.
pub(crate) fn check_access(file: &AccessFile, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() as u64 > max_len(file.kind) {
        return Err(too_large());
    }
    if Sha256::digest(bytes)[..] != file.hash {
        let text = "the content does not have the hash in the name";
        return Err(io::Error::new(ErrorKind::InvalidInput, text));
    }
    Ok(())
}

fn max_len(kind: AccessKind) -> u64 {
    match kind {
        AccessKind::Change => MAX_CHANGE_LEN,
        AccessKind::Ways => MAX_WAYS_LEN,
    }
}

/// The folder for all ids that start with these two characters.
fn first_level(name: &str) -> Option<String> {
    let is_hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    (name.len() == 2 && name.bytes().all(is_hex)).then(|| name.to_string())
}

fn request_path(stem: &str) -> io::Result<String> {
    let path = layout::request_path(stem);
    match layout::fits(&path) {
        true => Ok(path),
        false => Err(io::Error::new(ErrorKind::InvalidInput, "invalid name")),
    }
}

fn entry_path(dir_id: &[u8; 16], name: &str) -> io::Result<String> {
    if !layout::is_name(name) {
        return Err(io::Error::new(ErrorKind::InvalidInput, "invalid name"));
    }
    Ok(layout::entry_path(dir_id, name))
}

fn in_the_way(nodes: &[(String, NodeKind)], found: &str, right: &str) -> Option<String> {
    let aside = layout::renaming_path(right);
    let names = nodes.iter().map(|(name, _)| name);
    let mut others = names.filter(|name| *name != last(found));
    let is_taken = |name: &&String| {
        layout::are_one_name(name, last(right)) || layout::are_one_name(name, last(&aside))
    };
    others.find(is_taken).cloned()
}

fn last(path: &str) -> &str {
    path.rsplit_once('/').map_or(path, |(_, name)| name)
}

fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

fn ignore(result: io::Result<()>, kind: ErrorKind) -> io::Result<()> {
    match result {
        Err(e) if e.kind() == kind => Ok(()),
        result => result,
    }
}

fn ignore_missing(result: io::Result<()>) -> io::Result<()> {
    ignore(result, ErrorKind::NotFound)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        disk::RealDisk,
        testing::{Fault, TempDir, TestDisk},
    };
    use data_encoding::BASE64URL_NOPAD;

    const DIR: [u8; 16] = [1; 16];
    const FILE: BlockFile = BlockFile {
        file_id: [2; 16],
        sealed_len: 10,
    };

    fn name() -> String {
        BASE64URL_NOPAD.encode(&[7; 20])
    }

    /// Runs `act` with a power loss at each of its operations in turn, several
    /// times each, and passes what is left on the disk to `check` together with
    /// whether `act` had succeeded.
    ///
    /// Also stops only the program, or fails only one operation, repeats `act`
    /// and cuts the power after that.
    pub(crate) fn crash_everywhere(
        prepare: impl Fn(&Store<TestDisk>),
        act: impl Fn(&Store<TestDisk>) -> io::Result<()>,
        check: impl Fn(&Store<TestDisk>, bool),
    ) {
        for step in 0..200 {
            let mut done = false;
            for seed in 0..40 {
                let store = Store::new(TestDisk::new());
                prepare(&store);
                store.disk.settle();
                store.disk.fail_after(step, Fault::PowerLoss);
                done = act(&store).is_ok();
                store.disk.restart(seed);
                check(&store, done);

                for fault in [Fault::PowerLoss, Fault::Once] {
                    let store = Store::new(TestDisk::new());
                    prepare(&store);
                    store.disk.settle();
                    store.disk.fail_after(step, fault);
                    let _ = act(&store);
                    store.disk.resume();
                    act(&store).unwrap();
                    store.disk.restart(seed);
                    check(&store, true);
                }
            }
            if done {
                assert!(step > 0);
                return;
            }
        }
    }

    /// Ways to sign in alone do not say that the storage is here. A folder that does not
    /// open says nothing.
    #[test]
    fn there_are_changes_or_there_can_be_some() {
        let store = Store::new(TestDisk::new());
        assert!(!store.has_changes());
        store.disk.create_dir(CONFIGS).unwrap();
        assert!(!store.has_changes());
        let hash = [5; 32];
        let [ways, change] =
            [AccessKind::Ways, AccessKind::Change].map(|kind| AccessFile { kind, hash });
        store.disk.create(&ways.path(), b"ways").unwrap();
        assert!(!store.has_changes());
        store.disk.set_readable(CONFIGS, false);
        assert!(store.has_changes());
        store.disk.set_readable(CONFIGS, true);
        store.disk.create(&change.path(), b"a change").unwrap();
        assert!(store.has_changes());
    }

    /// The sync client has not flushed the folder, so the store has to, even
    /// if it has flushed one of that name before.
    #[test]
    fn a_folder_made_again_by_a_sync_client_is_flushed() {
        let folder = parent(&FILE.path()).to_owned();
        let mut file_id = [3; 16];
        file_id[0] = FILE.file_id[0];
        let other = BlockFile { file_id, ..FILE };
        assert_eq!(parent(&other.path()), folder);
        for seed in 0..32 {
            let store = Store::new(TestDisk::new());
            store.create_blocks(&FILE).unwrap();
            store.disk.remove_file(&FILE.path()).unwrap();
            store.disk.remove_dir(&folder).unwrap();
            store.disk.settle();
            store.disk.create_dir(&folder).unwrap();
            store.create_blocks(&other).unwrap();
            store.disk.restart(seed);
            assert_eq!(store.blocks_len(&other).unwrap(), 0, "seed {seed}");
        }
    }

    #[test]
    fn a_folder_removed_meanwhile_is_made_and_flushed_again() {
        let store = Store::new(TestDisk::new());
        store.create_directory(&DIR).unwrap();
        store.remove_directory(&DIR).unwrap();
        store.disk.settle();
        store.create_directory(&DIR).unwrap();
        store.disk.restart(1);
        assert_eq!(store.directories().unwrap().items, [DIR]);
    }

    #[test]
    fn crash_leaves_the_old_or_the_new_header() {
        let prepare = |s: &Store<TestDisk>| {
            s.create_directory(&DIR).unwrap();
            s.put_entry(&DIR, &name(), b"old header").unwrap();
        };
        let act = |s: &Store<TestDisk>| s.put_entry(&DIR, &name(), b"new");
        crash_everywhere(prepare, act, |s, done| {
            let read = s.read_entry(&DIR, &name()).unwrap();
            assert!(read == b"new" || (!done && read == b"old header"));
            assert_eq!(s.entries(&DIR).unwrap().items, [name()]);
        });
    }

    #[test]
    fn stored_things_survive_a_power_loss() {
        let change = access(AccessKind::Change, b"change");
        let act = |s: &Store<TestDisk>| {
            s.put_access_file(&change, b"change")?;
            s.create_directory(&DIR)?;
            s.put_entry(&DIR, &name(), b"header")?;
            s.create_blocks(&FILE)?;
            s.write_block(&FILE, 0, b"0123456789")?;
            s.write_block(&FILE, 1, b"abc")?;
            s.sync_blocks(&FILE)
        };
        crash_everywhere(
            |_| {},
            act,
            |s, done| {
                if !done {
                    // Repeating an interrupted action completes it.
                    act(s).unwrap();
                    s.disk.restart(1);
                }
                assert_eq!(s.read_access_file(&change, 0).unwrap(), b"change");
                assert_eq!(s.read_entry(&DIR, &name()).unwrap(), b"header");
                assert_eq!(s.read_block(&FILE, 0, 10).unwrap(), b"0123456789");
                assert_eq!(s.read_block(&FILE, 1, 3).unwrap(), b"abc");
                assert_eq!(s.access_files().unwrap().items, [change]);
                assert_eq!(s.directories().unwrap().items, [DIR]);
                assert_eq!(s.block_files().unwrap().items, [FILE.file_id]);
            },
        );
    }

    #[test]
    fn removed_things_do_not_come_back() {
        let prepare = |s: &Store<TestDisk>| {
            s.create_directory(&DIR).unwrap();
            s.put_entry(&DIR, &name(), b"header").unwrap();
            s.create_blocks(&FILE).unwrap();
        };
        let act = |s: &Store<TestDisk>| {
            s.remove_entry(&DIR, &name())?;
            s.remove_directory(&DIR)?;
            s.remove_blocks(&FILE)
        };
        crash_everywhere(prepare, act, |s, done| {
            if !done {
                act(s).unwrap();
                s.disk.restart(1);
            }
            assert_eq!(s.directories().unwrap().items, [[0; 16]; 0]);
            assert_eq!(s.block_files().unwrap().items, [[0; 16]; 0]);
        });
    }

    #[test]
    fn cut_survives_and_never_extends() {
        let prepare = |s: &Store<TestDisk>| {
            s.create_blocks(&FILE).unwrap();
            s.write_block(&FILE, 0, b"0123456789").unwrap();
            s.write_block(&FILE, 1, b"abc").unwrap();
        };
        let act = |s: &Store<TestDisk>| s.cut_blocks(&FILE, 10);
        crash_everywhere(prepare, act, |s, done| {
            assert_eq!(s.read_block(&FILE, 0, 10).unwrap(), b"0123456789");
            let len = s.blocks_len(&FILE).unwrap();
            assert!(len == 10 || (!done && len == 13));
        });
        let store = Store::new(TestDisk::new());
        prepare(&store);
        store.cut_blocks(&FILE, 100).unwrap();
        assert_eq!(store.blocks_len(&FILE).unwrap(), 13);
    }

    #[test]
    fn full_disk_keeps_the_old_header_and_leaves_no_garbage() {
        for step in 0..200 {
            let store = Store::new(TestDisk::new());
            store.create_directory(&DIR).unwrap();
            store.put_entry(&DIR, &name(), b"old").unwrap();
            store.disk.fail_after(step, Fault::Once);
            let result = store.put_entry(&DIR, &name(), b"new");
            let read = store.read_entry(&DIR, &name()).unwrap();
            assert_eq!(store.entries(&DIR).unwrap().other, [""; 0]);
            if result.is_ok() {
                assert_eq!((read, step), (b"new".to_vec(), 4));
                return;
            }
            // Only the last flush fails after the new one is in place.
            assert_eq!(read == b"new", step == 3);
        }
    }

    #[test]
    fn foreign_files_are_listed_apart() {
        let store = Store::new(TestDisk::new());
        store.create_directory(&DIR).unwrap();
        store.put_entry(&DIR, &name(), b"1").unwrap();
        store.create_blocks(&FILE).unwrap();
        let dir = layout::directory_path(&DIR);
        let copy = format!("{dir}/{} (1).clh", name());
        // A directory under the name of an entry.
        let fake = format!("{dir}/{}.clh", BASE64URL_NOPAD.encode(&[8; 20]));
        store.disk.create(&copy, b"").unwrap();
        store.disk.create_dir(&fake).unwrap();
        store.disk.create("b/notes.txt", b"").unwrap();
        store.disk.create_dir("b/XY").unwrap();
        let found = store.entries(&DIR).unwrap();
        assert_eq!(found.items, [name()]);
        let mut other = [copy, fake];
        other.sort();
        assert_eq!(found.other, other);
        let blocks = store.block_files().unwrap();
        assert_eq!(blocks.items, [FILE.file_id]);
        assert_eq!(blocks.other, ["b/XY", "b/notes.txt"]);
    }

    #[test]
    fn top_lists_what_is_not_of_the_format() {
        let store = Store::new(TestDisk::new());
        store
            .put_config(&ConfigName::new(1, &[3; 32]), b"c")
            .unwrap();
        store.create_directory(&DIR).unwrap();
        store.create_blocks(&FILE).unwrap();
        assert_eq!(store.top().unwrap(), [""; 0]);
        store.disk.create("notes.txt", b"").unwrap();
        store.disk.create_dir("D").unwrap();
        store.disk.create_dir(".stfolder").unwrap();
        store.disk.create(".DS_Store", b"").unwrap();
        assert_eq!(store.top().unwrap(), ["D", "notes.txt"]);
    }

    #[test]
    fn requests_are_left_listed_and_removed() {
        let store = Store::new(TestDisk::new());
        assert_eq!(store.requests().unwrap().items, [""; 0]);
        let (stem, other) = ("ab".repeat(16), "0f".repeat(16));
        store.put_request(&stem, b"first").unwrap();
        store.put_request(&stem, b"second").unwrap();
        store
            .put_request(&other, &[7; MAX_REQUEST_LEN as usize])
            .unwrap();
        assert_eq!(
            store.requests().unwrap().items,
            [other.clone(), stem.clone()]
        );
        assert_eq!(store.read_request(&stem).unwrap(), b"second");
        assert_eq!(store.top().unwrap(), [""; 0]);

        // Longer than a request can be: not written, and not read.
        let long = [7; MAX_REQUEST_LEN as usize + 1];
        let refused = store.put_request(&stem, &long).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::FileTooLarge);
        store
            .disk
            .remove_file(&layout::request_path(&other))
            .unwrap();
        store
            .disk
            .create(&layout::request_path(&other), &long)
            .unwrap();
        let refused = store.read_request(&other).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::FileTooLarge);

        for name in ["../config/x", "AB", &stem.to_uppercase(), &stem[..30], ""] {
            let results = [
                store.read_request(name).map(drop),
                store.put_request(name, b"x"),
                store.remove_request(name),
            ];
            for result in results {
                assert_eq!(
                    result.unwrap_err().kind(),
                    ErrorKind::InvalidInput,
                    "{name}"
                );
            }
        }

        // What is no request by its name is listed apart, and only that is
        // removed as foreign.
        let junk = [
            format!("request/{}.CLQ", stem),
            "request/notes.txt".to_string(),
            format!("request/{stem}.clq (1)"),
        ];
        for path in &junk {
            store.disk.create(path, b"x").unwrap();
        }
        let mut expected = junk.to_vec();
        expected.sort();
        assert_eq!(store.requests().unwrap().other, expected);

        store.remove_request(&stem).unwrap();
        store.remove_request(&stem).unwrap();
        assert_eq!(store.requests().unwrap().items, [other]);
    }

    #[test]
    fn request_is_the_old_or_the_new_after_a_crash() {
        let stem = "ab".repeat(16);
        let prepare = |s: &Store<TestDisk>| s.put_request(&stem, b"old").unwrap();
        let act = |s: &Store<TestDisk>| s.put_request(&stem, b"new");
        crash_everywhere(prepare, act, |s, done| {
            let found = s.read_request(&stem).unwrap();
            assert!(found == b"new" || (found == b"old" && !done));
            assert_eq!(s.requests().unwrap().items, [&*stem]);
        });
        // The first request of all: the folder is made with it.
        crash_everywhere(
            |_| {},
            act,
            |s, done| {
                let found = s.read_request(&stem);
                assert!(found.is_ok_and(|b| b == b"new") || !done);
            },
        );
    }

    #[test]
    fn names_in_another_case_are_not_removed_as_foreign() {
        let store = Store::new(TestDisk::new());
        store.create_directory(&DIR).unwrap();
        store.create_blocks(&FILE).unwrap();
        let hex = "AB".repeat(15);
        let dir = layout::directory_path(&DIR);
        let entry = format!("{dir}/{}.CLH", name());
        let paths = [
            "B".to_string(),
            "d/AB".to_string(),
            format!("d/01/{hex}"),
            format!("b/02/{hex}.CLB"),
            format!("b/02/{hex}.clb"),
            entry,
        ];
        store.disk.create_dir("config").unwrap();
        for path in &paths {
            match path.contains('.') {
                true => store.disk.create(path, b"x").unwrap(),
                false => store.disk.create_dir(path).unwrap(),
            }
        }
        let mut other = store.top().unwrap();
        other.extend(store.directories().unwrap().other);
        other.extend(store.block_files().unwrap().other);
        other.extend(store.entries(&DIR).unwrap().other);
        other.sort();
        let mut expected = paths.to_vec();
        expected.sort();
        assert_eq!(other, expected);
    }

    /// A file of each kind and a folder, under names in another case.
    fn in_another_case() -> Vec<(String, String)> {
        let entry = layout::entry_path(&[0xab; 16], &name());
        let (folder, file) = entry.rsplit_once('/').unwrap();
        let rights = [
            ConfigName::new(3, &[0xef; 32]).path(),
            layout::blocks_path(&[0xcd; 16]),
            folder.to_string(),
            "d/ab".to_string(),
        ];
        let upper = |path: &String| {
            let (dir, name) = path.rsplit_once('/').unwrap();
            (format!("{dir}/{}", name.to_uppercase()), path.clone())
        };
        let mut all: Vec<_> = rights.iter().map(upper).collect();
        let lower = file.to_ascii_lowercase();
        assert_ne!(lower, file);
        all.insert(0, (format!("{folder}/{lower}"), entry));
        all
    }

    fn put_in_another_case(store: &Store<TestDisk>) {
        store
            .put_config(&ConfigName::new(3, &[0xef; 32]), b"config")
            .unwrap();
        store.create_directory(&[0xab; 16]).unwrap();
        store.put_entry(&[0xab; 16], &name(), b"header").unwrap();
        let blocks = BlockFile {
            file_id: [0xcd; 16],
            sealed_len: 10,
        };
        store.create_blocks(&blocks).unwrap();
        for (found, right) in in_another_case() {
            store.disk.rename(&right, &found).unwrap();
        }
    }

    #[test]
    fn names_get_their_case_back() {
        for disk in [TestDisk::new(), TestDisk::ignoring_case()] {
            let store = Store::new(disk);
            put_in_another_case(&store);
            assert!(store.directories().unwrap().items.is_empty());
            // From the outside in: a folder first, then what is in it.
            for (found, right) in in_another_case().iter().rev() {
                store.restore_name(found, right).unwrap();
            }
            assert_eq!(store.directories().unwrap().items, [[0xab; 16]]);
            assert_eq!(store.entries(&[0xab; 16]).unwrap().items, [name()]);
            assert_eq!(store.read_entry(&[0xab; 16], &name()).unwrap(), b"header");
            assert_eq!(store.block_files().unwrap().items, [[0xcd; 16]]);
            assert_eq!(store.configs().unwrap().items.len(), 1);
            let others = [store.configs().unwrap().other, store.top().unwrap()];
            assert_eq!(others.concat(), [""; 0]);
        }
    }

    #[test]
    fn restore_name_survives_a_crash_at_every_step() {
        let (found, right) = in_another_case().remove(0);
        let aside = layout::renaming_path(&right);
        let prepare = |s: &Store<TestDisk>| {
            s.create_directory(&[0xab; 16]).unwrap();
            s.put_entry(&[0xab; 16], &name(), b"header").unwrap();
            s.disk.rename(&right, &found).unwrap();
        };
        // As a check and a repair would go on: by what is there.
        let act = |s: &Store<TestDisk>| {
            let from = match s.disk.len(&found) {
                Ok(_) => &found,
                Err(_) => &aside,
            };
            match s.disk.len(&right) {
                Ok(_) => Ok(()),
                Err(_) => s.restore_name(from, &right),
            }
        };
        crash_everywhere(prepare, act, |s, _| {
            let under = |path: &String| s.disk.read(path, 100).is_ok_and(|b| b == b"header");
            let places = [&found, &aside, &right].map(under);
            assert_eq!(places.iter().filter(|is_there| **is_there).count(), 1);
            // A step that was not flushed can be lost; then the next repair
            // takes it again.
            if !places[2] {
                act(s).unwrap();
                assert!(under(&right));
            }
            let listed = s.entries(&[0xab; 16]).unwrap();
            assert_eq!((listed.items, listed.other), (vec![name()], vec![]));
        });
    }

    #[test]
    fn restore_name_never_replaces() {
        let store = Store::new(TestDisk::new());
        let (found, right) = in_another_case().remove(0);
        store.create_directory(&[0xab; 16]).unwrap();
        store.put_entry(&[0xab; 16], &name(), b"header").unwrap();
        store.disk.rename(&right, &found).unwrap();
        let aside = layout::renaming_path(&right);
        let exists = |r: io::Result<()>| r.unwrap_err().kind() == ErrorKind::AlreadyExists;
        // Something is on the way already.
        store.disk.create(&aside, b"other").unwrap();
        assert!(exists(store.restore_name(&found, &right)));
        store.disk.remove_file(&aside).unwrap();
        // This disk tells the cases apart, so both names can be there.
        store.disk.create(&right, b"right").unwrap();
        assert!(exists(store.restore_name(&found, &right)));
        store.disk.create(&aside, b"other").unwrap();
        assert!(exists(store.restore_name(&aside, &right)));
        assert_eq!(store.disk.read(&found, 100).unwrap(), b"header");
        assert_eq!(store.disk.read(&right, 100).unwrap(), b"right");
        assert_eq!(store.disk.read(&aside, 100).unwrap(), b"other");
    }

    #[test]
    fn restore_name_never_replaces_a_name_in_another_case() {
        // Here a rename onto a name replaces what has it in another case.
        let store = Store::new(TestDisk::ignoring_case());
        let blocks = BlockFile {
            file_id: [0xcd; 16],
            sealed_len: 10,
        };
        store.create_blocks(&blocks).unwrap();
        let right = layout::blocks_path(&[0xcd; 16]);
        let aside = layout::renaming_path(&right);
        let upper = |path: &str| {
            let (dir, name) = path.rsplit_once('/').unwrap();
            format!("{dir}/{}", name.to_uppercase())
        };
        let exists = |r: io::Result<()>| r.unwrap_err().kind() == ErrorKind::AlreadyExists;
        // On the way, and the right name came back in another case.
        store.disk.rename(&right, &aside).unwrap();
        store.disk.create(&upper(&right), b"newer").unwrap();
        assert_eq!(
            store.in_the_way(&aside, &right).unwrap(),
            Some(last(&upper(&right)).into())
        );
        assert!(exists(store.restore_name(&aside, &right)));
        assert_eq!(store.disk.read(&upper(&right), 10).unwrap(), b"newer");
        assert_eq!(store.disk.list(parent(&right)).unwrap().len(), 2);
        // In another case, and something has the name on the way in another.
        store.disk.remove_file(&aside).unwrap();
        store.disk.create(&upper(&aside), b"other").unwrap();
        assert!(exists(store.restore_name(&upper(&right), &right)));
        assert_eq!(store.disk.read(&upper(&aside), 10).unwrap(), b"other");
        assert_eq!(store.disk.read(&upper(&right), 10).unwrap(), b"newer");
        // Alone it goes.
        store.disk.remove_file(&upper(&aside)).unwrap();
        assert_eq!(store.in_the_way(&upper(&right), &right).unwrap(), None);
        store.restore_name(&upper(&right), &right).unwrap();
        assert_eq!(store.block_files().unwrap().items, [[0xcd; 16]]);
    }

    /// After the look that [`Store::restore_name`] takes.
    #[test]
    fn restore_name_never_replaces_what_has_just_arrived() {
        let store = Store::new(TestDisk::new());
        let (found, right) = in_another_case().remove(0);
        store.create_directory(&[0xab; 16]).unwrap();
        store.disk.create(&found, b"old").unwrap();
        store.disk.arrives_late(&right, b"newer");
        let refused = store.restore_name(&found, &right).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::AlreadyExists);
        assert_eq!(store.disk.read(&right, 100).unwrap(), b"newer");
        let aside = layout::renaming_path(&right);
        assert_eq!(store.disk.read(&aside, 100).unwrap(), b"old");
    }

    #[test]
    fn restore_name_refuses_unrelated_names() {
        let store = Store::new(TestDisk::new());
        let (found, right) = in_another_case().remove(0);
        store.create_directory(&[0xab; 16]).unwrap();
        store.put_entry(&[0xab; 16], &name(), b"header").unwrap();
        store.disk.rename(&right, &found).unwrap();
        let other = layout::entry_path(&[0xab; 16], &BASE64URL_NOPAD.encode(&[9; 20]));
        let elsewhere = found.replace("d/ab", "d/ac");
        let copy = right.replace(".clh", " (1).clh");
        let pairs = [
            (&found, &other),
            (&right, &right),
            (&elsewhere, &right),
            (&found, &copy),
            (&found, &found.to_uppercase()),
            (&"../x".to_string(), &"../X".to_string()),
        ];
        for (found, right) in pairs {
            let refused = store.restore_name(found, right).unwrap_err();
            assert_eq!(refused.kind(), ErrorKind::InvalidInput, "{found} {right}");
        }
        let (folder, file) = found.rsplit_once('/').unwrap();
        let absent = format!("{folder}/{}", file.to_uppercase());
        let missing = store.restore_name(&absent, &right);
        assert_eq!(missing.unwrap_err().kind(), ErrorKind::NotFound);
        store
            .disk
            .rename(&found, &layout::renaming_path(&right))
            .unwrap();
        let aside = layout::renaming_path(&right);
        assert_eq!(store.entries(&[0xab; 16]).unwrap().other, [&*aside]);
    }

    #[test]
    fn longest_name_passes_through_the_renaming_on_the_real_disk() {
        let dir = TempDir::new();
        let store = Store::new(RealDisk::new(dir.path()));
        let name = BASE64URL_NOPAD.encode(&[0x1b; 105]);
        let lower = name.to_ascii_lowercase();
        assert_eq!((name.len(), name == lower), (140, false));
        store.create_directory(&DIR).unwrap();
        store.put_entry(&DIR, &name, b"header").unwrap();
        let right = layout::entry_path(&DIR, &name);
        let found = layout::entry_path(&DIR, &lower);
        store.disk.rename(&right, &found).unwrap();
        assert_eq!(store.entries(&DIR).unwrap().items, [lower]);
        store.restore_name(&found, &right).unwrap();
        assert_eq!(store.entries(&DIR).unwrap().items, [&*name]);
        assert_eq!(store.read_entry(&DIR, &name).unwrap(), b"header");
        // The second step alone, as after a crash.
        let aside = layout::renaming_path(&right);
        store.disk.rename(&right, &aside).unwrap();
        assert_eq!(store.entries(&DIR).unwrap().other, [&*aside]);
        store.restore_name(&aside, &right).unwrap();
        assert_eq!(store.entries(&DIR).unwrap().items, [name]);
    }

    const BOTH: [AccessKind; 2] = [AccessKind::Change, AccessKind::Ways];

    /// A file in `config/` under the name that its content gives it.
    fn access(kind: AccessKind, bytes: &[u8]) -> AccessFile {
        AccessFile {
            kind,
            hash: Sha256::digest(bytes).into(),
        }
    }

    #[test]
    fn access_files_are_listed_apart_from_everything_else() {
        let store = Store::new(TestDisk::new());
        assert_eq!(
            store.access_files().unwrap_err().kind(),
            ErrorKind::NotFound
        );
        let change = access(AccessKind::Change, b"change");
        let ways = access(AccessKind::Ways, b"ways");
        store.put_access_file(&ways, b"ways").unwrap();
        store.put_access_file(&change, b"change").unwrap();
        let old = ConfigName::new(3, &[3; 32]);
        store.put_config(&old, b"old").unwrap();
        let hex = HEXLOWER.encode(&change.hash);
        let mut other = vec![
            old.path(),
            format!("config/{hex} (1).clc"),
            format!("config/{hex}.sync-conflict-20261220-101010-ABCDEFG.clw"),
            format!("config/{}.clc", hex.to_uppercase()),
            format!("config/{hex}.clw.clr"),
            "config/0123456789abcdef.tmp".to_string(),
        ];
        for path in &other[1..] {
            store.disk.create(path, b"x").unwrap();
        }
        // A folder under the name of a file, and a file of a system.
        let folder = access(AccessKind::Ways, b"folder").path();
        store.disk.create_dir(&folder).unwrap();
        store.disk.create("config/.DS_Store", b"").unwrap();
        other.push(folder);
        other.sort();
        let found = store.access_files().unwrap();
        assert_eq!(found.items, [change, ways]);
        assert_eq!(found.other, other);
        // The old listing has its own files only, as before.
        assert_eq!(store.configs().unwrap().items, [old]);
    }

    /// As the specification states them.
    #[test]
    fn limits_of_the_new_files() {
        assert_eq!(MAX_CHANGE_LEN, 67_108_864);
        assert_eq!(MAX_WAYS_LEN, 65_536);
        assert_eq!(MAX_REQUEST_LEN, 32_768);
    }

    #[test]
    fn folder_under_the_name_of_an_access_file_is_left_alone() {
        let dir = TempDir::new();
        let real = RealDisk::new(dir.path());
        let test = TestDisk::new();
        for disk in [&real as &dyn Disk, &test] {
            let store = Store::new(disk);
            for kind in BOTH {
                let file = access(kind, b"content");
                store
                    .put_access_file(&access(kind, b"other"), b"other")
                    .unwrap();
                disk.create_dir(&file.path()).unwrap();
                let inside = format!("{}/inside", file.path());
                disk.create(&inside, b"x").unwrap();
                store.put_access_file(&file, b"content").unwrap_err();
                assert_eq!(disk.read(&inside, 9).unwrap(), b"x");
                let listed = store.access_files().unwrap();
                assert!(listed.other.iter().all(|path| !path.ends_with(".tmp")));
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn link_under_the_name_of_an_access_file_is_left_alone() {
        use std::{fs, os::unix::fs::symlink};
        let (outside, dir) = (TempDir::new(), TempDir::new());
        let target = outside.path().join("f");
        fs::write(&target, b"of somebody else").unwrap();
        let store = Store::new(RealDisk::new(dir.path()));
        store
            .put_access_file(&access(AccessKind::Ways, b"other"), b"other")
            .unwrap();
        let file = access(AccessKind::Change, b"content");
        let link = dir.path().join(file.path());
        symlink(&target, &link).unwrap();
        store.put_access_file(&file, b"content").unwrap_err();
        assert_eq!(fs::read_link(&link).unwrap(), target);
        assert_eq!(fs::read(&target).unwrap(), b"of somebody else");
        let listed = store.access_files().unwrap();
        assert_eq!(listed.other, [file.path()]);
    }

    #[test]
    fn access_files_are_read_whole_behind_the_room_asked_for() {
        let store = Store::new(TestDisk::new());
        let bytes: Vec<u8> = (0..200).collect();
        for kind in BOTH {
            let file = access(kind, &bytes);
            store.put_access_file(&file, &bytes).unwrap();
            assert_eq!(store.access_file_len(&file).unwrap(), 200);
            assert_eq!(store.read_access_file(&file, 0).unwrap(), bytes);
            let read = store.read_access_file(&file, 21).unwrap();
            assert_eq!(read, [&[0; 21][..], &bytes].concat());
            assert_eq!(store.start_of(&file, 64).unwrap(), bytes[..64]);
            // A file that is shorter gives all it has.
            assert_eq!(store.start_of(&file, 1000).unwrap(), bytes);
            assert_eq!(store.start_of(&file, usize::MAX).unwrap(), bytes);
        }
        let absent = access(AccessKind::Change, b"absent");
        let results = [
            store.access_file_len(&absent).map(drop),
            store.start_of(&absent, 64).map(drop),
            store.read_access_file(&absent, 0).map(drop),
        ];
        for result in results {
            assert_eq!(result.unwrap_err().kind(), ErrorKind::NotFound);
        }
    }

    #[test]
    fn ways_over_the_limit_are_not_read_or_written() {
        let store = Store::new(TestDisk::new());
        let fits = vec![7; MAX_WAYS_LEN as usize];
        let file = access(AccessKind::Ways, &fits);
        store.put_access_file(&file, &fits).unwrap();
        assert_eq!(
            store.read_access_file(&file, 21).unwrap().len(),
            fits.len() + 21
        );

        let long = vec![7; fits.len() + 1];
        let file = access(AccessKind::Ways, &long);
        let refused = store.put_access_file(&file, &long).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::FileTooLarge);
        assert_eq!(store.access_files().unwrap().other, [""; 0]);
        store.disk.create(&file.path(), &long).unwrap();
        let refused = store.read_access_file(&file, 0).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::FileTooLarge);
        // Its length and its start can still be had.
        assert_eq!(store.access_file_len(&file).unwrap(), MAX_WAYS_LEN + 1);
        assert_eq!(store.start_of(&file, 64).unwrap(), [7; 64]);
    }

    /// A file without content on the disk, so that 64 MiB cost little.
    #[test]
    fn change_over_the_limit_is_not_read_or_written() {
        let dir = TempDir::new();
        let store = Store::new(RealDisk::new(dir.path()));
        let file = access(AccessKind::Change, b"");
        store.put_access_file(&file, b"").unwrap();
        store.disk.set_len(&file.path(), MAX_CHANGE_LEN).unwrap();
        let read = store.read_access_file(&file, 21).unwrap();
        assert_eq!(read.len() as u64, MAX_CHANGE_LEN + 21);
        store
            .disk
            .set_len(&file.path(), MAX_CHANGE_LEN + 1)
            .unwrap();
        let refused = store.read_access_file(&file, 21).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::FileTooLarge);

        let long = vec![0; MAX_CHANGE_LEN as usize + 1];
        let other = access(AccessKind::Change, b"other");
        let refused = store.put_access_file(&other, &long).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::FileTooLarge);
        assert_eq!(store.access_files().unwrap().items, [file]);
    }

    #[test]
    fn access_file_that_grows_before_it_is_read_is_refused() {
        let store = Store::new(TestDisk::new());
        let fits = vec![7; MAX_WAYS_LEN as usize];
        let file = access(AccessKind::Ways, &fits);
        store.put_access_file(&file, &fits).unwrap();
        // After its length was asked for.
        store.disk.grows_late(&file.path(), b"x");
        let refused = store.read_access_file(&file, 0).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::FileTooLarge);
        assert_eq!(store.access_file_len(&file).unwrap(), MAX_WAYS_LEN + 1);
    }

    #[test]
    fn access_file_that_cannot_be_read_is_an_error() {
        let store = Store::new(TestDisk::new());
        let file = access(AccessKind::Change, b"change");
        store.put_access_file(&file, b"change").unwrap();
        type Read = fn(&Store<TestDisk>, &AccessFile) -> io::Result<()>;
        let read: [Read; 4] = [
            |s, _| s.access_files().map(drop),
            |s, f| s.access_file_len(f).map(drop),
            |s, f| s.start_of(f, 4).map(drop),
            |s, f| s.read_access_file(f, 0).map(drop),
        ];
        for read in read {
            store.disk.fail_read_after(0);
            read(&store, &file).unwrap_err();
            read(&store, &file).unwrap();
        }
    }

    #[test]
    fn bytes_that_do_not_fit_the_name_are_not_written() {
        let store = Store::new(TestDisk::new());
        for kind in BOTH {
            let file = access(kind, b"good");
            store.put_access_file(&file, b"good").unwrap();
            for wrong in [&b"goo"[..], b"gooe", b"good and more", b""] {
                let refused = store.put_access_file(&file, wrong).unwrap_err();
                assert_eq!(refused.kind(), ErrorKind::InvalidInput);
                assert_eq!(store.read_access_file(&file, 0).unwrap(), b"good");
            }
        }
    }

    #[test]
    fn crash_leaves_no_file_or_the_whole_one_and_never_loses_a_good_one() {
        let new: &[u8] = b"the whole content of the file";
        for kind in BOTH {
            let file = access(kind, new);
            // Nothing there; a part of it, as a sync client can leave; all.
            for before in [None, Some(&new[..5]), Some(new)] {
                let prepare = |s: &Store<TestDisk>| {
                    s.put_access_file(&access(kind, b"other"), b"other")
                        .unwrap();
                    if let Some(bytes) = before {
                        s.disk.create(&file.path(), bytes).unwrap();
                    }
                };
                let act = |s: &Store<TestDisk>| s.put_access_file(&file, new);
                crash_everywhere(prepare, act, |s, done| {
                    match s.read_access_file(&file, 0) {
                        Ok(read) if read == new => {}
                        Ok(read) => assert!(!done && Some(&*read) == before, "{read:?}"),
                        Err(e) => {
                            assert_eq!(e.kind(), ErrorKind::NotFound);
                            assert!(!done && before.is_none());
                        }
                    }
                    let other = access(kind, b"other");
                    assert_eq!(s.read_access_file(&other, 0).unwrap(), b"other");
                });
            }
        }
        // The first file of all: the folder is made with it.
        let file = access(AccessKind::Ways, new);
        let act = |s: &Store<TestDisk>| s.put_access_file(&file, new);
        crash_everywhere(
            |_| {},
            act,
            |s, done| {
                let read = s.read_access_file(&file, 0);
                assert!(read.is_ok_and(|b| b == new) || !done);
            },
        );
    }

    #[test]
    fn full_disk_keeps_a_good_access_file_and_leaves_no_garbage() {
        let file = access(AccessKind::Change, b"good");
        for before in [false, true] {
            let mut done = false;
            for step in 0..20 {
                let store = Store::new(TestDisk::new());
                store.disk.create_dir("config").unwrap();
                if before {
                    store.put_access_file(&file, b"good").unwrap();
                }
                store.disk.fail_after(step, Fault::Once);
                done = store.put_access_file(&file, b"good").is_ok();
                if before {
                    assert_eq!(store.read_access_file(&file, 0).unwrap(), b"good");
                }
                assert_eq!(store.access_files().unwrap().other, [""; 0]);
                if done {
                    break;
                }
            }
            assert!(done);
        }
    }

    #[test]
    fn access_files_get_their_case_back() {
        for disk in [TestDisk::new(), TestDisk::ignoring_case()] {
            let store = Store::new(disk);
            // The same content, so that only the kind tells the names apart.
            let files = BOTH.map(|kind| access(kind, b"same"));
            for file in files {
                store.put_access_file(&file, b"same").unwrap();
                let right = file.path();
                let (dir, name) = right.rsplit_once('/').unwrap();
                let found = format!("{dir}/{}", name.to_uppercase());
                store.disk.rename(&right, &found).unwrap();
                assert_eq!(store.access_files().unwrap().other, [&*found]);
                store.restore_name(&found, &right).unwrap();
            }
            let listed = store.access_files().unwrap();
            assert_eq!((listed.items, listed.other), (files.to_vec(), vec![]));
        }
    }

    #[test]
    fn renaming_of_access_files_survives_a_crash_at_every_step() {
        for kind in BOTH {
            let file = access(kind, b"content");
            let right = file.path();
            let (dir, name) = right.rsplit_once('/').unwrap();
            let found = format!("{dir}/{}", name.to_uppercase());
            let aside = layout::renaming_path(&right);
            let prepare = |s: &Store<TestDisk>| {
                s.put_access_file(&file, b"content").unwrap();
                s.disk.rename(&right, &found).unwrap();
            };
            // By what is there, and where the name on the way leads.
            let act = |s: &Store<TestDisk>| match s.disk.len(&right) {
                Ok(_) => Ok(()),
                Err(_) => {
                    let from = match s.disk.len(&found) {
                        Ok(_) => &found,
                        Err(_) => &aside,
                    };
                    let to = layout::renamed_path(&aside).expect("it leads back");
                    s.restore_name(from, &to)
                }
            };
            crash_everywhere(prepare, act, |s, _| {
                act(s).unwrap();
                assert_eq!(s.read_access_file(&file, 0).unwrap(), b"content");
                assert_eq!(s.access_files().unwrap().items, [file]);
            });
        }
    }

    /// As on APFS, the name stays in the other case, so the file is still not
    /// one of the listed: only [`Store::restore_name`] gives it its name.
    #[test]
    fn put_over_a_name_in_another_case_leaves_the_name_as_it_is() {
        let store = Store::new(TestDisk::ignoring_case());
        let file = access(AccessKind::Change, b"change");
        store.put_access_file(&file, b"change").unwrap();
        let right = file.path();
        let (dir, name) = right.rsplit_once('/').unwrap();
        let found = format!("{dir}/{}", name.to_uppercase());
        store.disk.rename(&right, &found).unwrap();
        store.disk.write_at(&right, 0, b"part").unwrap();
        store.put_access_file(&file, b"change").unwrap();
        assert_eq!(store.read_access_file(&file, 0).unwrap(), b"change");
        let listed = store.access_files().unwrap();
        assert_eq!((listed.items, listed.other), (vec![], vec![found.clone()]));
        store.restore_name(&found, &right).unwrap();
        assert_eq!(store.access_files().unwrap().items, [file]);
    }

    #[test]
    fn right_name_of_the_wrong_kind_is_foreign() {
        let store = Store::new(TestDisk::new());
        store.create_directory(&DIR).unwrap();
        let entry = layout::entry_path(&DIR, &name());
        store.disk.create("d/ab", b"junk").unwrap();
        store.disk.create_dir(&entry).unwrap();
        assert_eq!(store.directories().unwrap().other, ["d/ab"]);
        assert_eq!(
            store.entries(&DIR).unwrap().other,
            std::slice::from_ref(&entry)
        );
    }

    #[test]
    fn files_of_sync_clients_are_not_listed() {
        let store = Store::new(TestDisk::new());
        store.create_directory(&DIR).unwrap();
        store.create_blocks(&FILE).unwrap();
        let dir = layout::directory_path(&DIR);
        let junk = ["d/.DS_Store".to_string(), format!("{dir}/desktop.ini")];
        let arriving = format!("{dir}/.syncthing.{}.clh.tmp", name());
        for path in junk.iter().chain([&arriving]) {
            store.disk.create(path, b"x").unwrap();
        }
        assert_eq!(store.directories().unwrap().other, [""; 0]);
        // It may become an entry, so it is told.
        assert_eq!(store.entries(&DIR).unwrap().other, [arriving]);
    }

    #[test]
    fn invalid_arguments_are_refused() {
        let store = Store::new(TestDisk::new());
        store.create_directory(&DIR).unwrap();
        store.create_blocks(&FILE).unwrap();
        let invalid = |r: io::Result<()>| r.unwrap_err().kind() == ErrorKind::InvalidInput;
        assert!(invalid(store.put_entry(&DIR, "../../x", b"")));
        assert!(invalid(store.put_entry(&DIR, "notes", b"")));
        assert!(invalid(store.remove_entry(&DIR, "../../x")));
        assert!(invalid(store.read_entry(&DIR, "../../x").map(|_| ())));
        assert!(invalid(store.write_block(&FILE, 0, &[0; 11])));
        assert!(invalid(store.write_block(&FILE, u64::MAX, b"")));
    }

    #[test]
    fn longest_name_fits_on_the_real_disk() {
        let dir = TempDir::new();
        let store = Store::new(RealDisk::new(dir.path()));
        let name = BASE64URL_NOPAD.encode(&[7; 105]);
        assert_eq!(name.len(), 140);
        store.create_directory(&DIR).unwrap();
        for content in [b"1", b"2"] {
            store.put_entry(&DIR, &name, content).unwrap();
            assert_eq!(store.read_entry(&DIR, &name).unwrap(), content);
        }
        let expected = Listing {
            items: vec![name],
            other: vec![],
        };
        assert_eq!(store.entries(&DIR).unwrap(), expected);
    }
}
