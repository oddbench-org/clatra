//! Reading and changing the files of a storage.

use std::io::{self, ErrorKind};

use data_encoding::HEXLOWER;

use crate::{
    disk::{Disk, NodeKind, none_failed_since},
    layout::{self, BLOCKS, CONFIGS, ConfigName, DIRECTORIES, REQUESTS},
};

/// Configurations are read before anything is verified, so a limit keeps a
/// planted file from filling the memory.
pub const MAX_CONFIG_LEN: u64 = 16 << 20;
/// A request is read before anything in it is checked, and anybody who can
/// write to the folder can leave one.
pub const MAX_REQUEST_LEN: u64 = 8192;

/// Header of the largest file: 34 bytes for each block of 1 TiB, and the rest.
pub const MAX_ENTRY_LEN: u64 = (34 << 24) + (64 << 10);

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

    // Configurations.

    pub fn configs(&self) -> io::Result<Listing<ConfigName>> {
        self.listing(CONFIGS, NodeKind::File, ConfigName::parse)
    }

    pub fn read_config(&self, name: &ConfigName) -> io::Result<Vec<u8>> {
        self.disk.read(&name.path(), MAX_CONFIG_LEN)
    }

    /// Stores a configuration. Versions are never changed, but a damaged or
    /// half-synced file under the same name is replaced.
    pub fn put_config(&self, name: &ConfigName, bytes: &[u8]) -> io::Result<()> {
        self.make_dirs(CONFIGS)?;
        self.replace(CONFIGS, &name.path(), bytes)
    }

    pub fn remove_config(&self, name: &ConfigName) -> io::Result<()> {
        self.remove(&name.path())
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

    /// Deletes a file or an empty folder that the listings report as `other`,
    /// after a human has decided so. `InvalidInput` for anything that is, or
    /// has become, a file of the format, also one whose name differs from the
    /// format only in case, and for a file that may still be arriving: none of
    /// that is ever deleted this way. Neither is one on its way to its own
    /// name, see [`Store::restore_name`].
    pub fn remove_other(&self, path: &str) -> io::Result<()> {
        let dir = parent(path);
        let name = path.rsplit_once('/').map_or(path, |(_, name)| name);
        let is_listed = self.others_in(dir)?.iter().any(|other| other == path);
        let is_kept = layout::is_ours_in_another_case(path)
            || layout::is_in_transit(name)
            || layout::is_renaming(name);
        if !is_listed || is_kept {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "not a foreign file",
            ));
        }
        let name = path.rsplit_once('/').map_or(path, |(_, name)| name);
        let nodes = self.disk.list(dir)?;
        match nodes.iter().find(|(node, _)| node == name) {
            Some((_, NodeKind::Directory)) => self.disk.remove_dir(path)?,
            Some(_) => self.disk.remove_file(path)?,
            None => return Err(ErrorKind::NotFound.into()),
        }
        self.sync_parent(path)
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
    /// Between looking and renaming a sync client can put a file under the
    /// right name; file systems do not let the two be one action.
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
        self.disk.rename(&aside, right)?;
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

    /// What the listing of the folder `dir` reports as `other`.
    fn others_in(&self, dir: &str) -> io::Result<Vec<String>> {
        let parts: Vec<_> = dir.split('/').collect();
        Ok(match parts[..] {
            [""] => self.top()?,
            [CONFIGS] => self.configs()?.other,
            [REQUESTS] => self.requests()?.other,
            [DIRECTORIES | BLOCKS] => {
                let found = self.listing(dir, NodeKind::Directory, first_level)?;
                found.other
            }
            [DIRECTORIES, first] if first_level(first).is_some() => {
                let parse = |name: &str| layout::parse_id(first, name);
                self.listing(dir, NodeKind::Directory, parse)?.other
            }
            [BLOCKS, first] if first_level(first).is_some() => {
                let parse = |name: &str| layout::parse_blocks(first, name);
                self.listing(dir, NodeKind::File, parse)?.other
            }
            [DIRECTORIES, first, rest] => match layout::parse_id(first, rest) {
                Some(dir_id) => self.entries(&dir_id)?.other,
                None => return Err(ErrorKind::InvalidInput.into()),
            },
            _ => return Err(ErrorKind::InvalidInput.into()),
        })
    }

    // Helpers.

    /// Atomic replacement: write aside, flush, rename, flush the name.
    fn replace(&self, dir: &str, path: &str, bytes: &[u8]) -> io::Result<()> {
        let mut random = [0; 8];
        getrandom::fill(&mut random).map_err(io::Error::other)?;
        // Short, because the name of an entry can be as long as is allowed.
        let aside = format!("{dir}/{}.tmp", HEXLOWER.encode(&random));
        let failed_before = self.disk.failed_flushes();
        let written = self
            .disk
            .create(&aside, bytes)
            .and_then(|()| self.disk.sync(&aside))
            .and_then(|()| none_failed_since(&self.disk, failed_before))
            .and_then(|()| self.disk.rename(&aside, path));
        if let Err(e) = written {
            // Only tidying: the first error matters.
            let _ = self.disk.remove_file(&aside);
            return Err(e);
        }
        self.disk.sync_dir(dir)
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
        let (mut items, mut other) = (Vec::new(), Vec::new());
        for (name, kind) in self.disk.list(dir)? {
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
mod tests {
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
    fn crash_everywhere(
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
        let config = ConfigName::new(3, &[3; 32]);
        let act = |s: &Store<TestDisk>| {
            s.put_config(&config, b"config")?;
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
                assert_eq!(s.read_config(&config).unwrap(), b"config");
                assert_eq!(s.read_entry(&DIR, &name()).unwrap(), b"header");
                assert_eq!(s.read_block(&FILE, 0, 10).unwrap(), b"0123456789");
                assert_eq!(s.read_block(&FILE, 1, 3).unwrap(), b"abc");
                assert_eq!(s.configs().unwrap().items, [config]);
                assert_eq!(s.directories().unwrap().items, [DIR]);
                assert_eq!(s.block_files().unwrap().items, [FILE.file_id]);
            },
        );
    }

    #[test]
    fn removed_things_do_not_come_back() {
        let config = ConfigName::new(3, &[3; 32]);
        let prepare = |s: &Store<TestDisk>| {
            s.put_config(&config, b"config").unwrap();
            s.create_directory(&DIR).unwrap();
            s.put_entry(&DIR, &name(), b"header").unwrap();
            s.create_blocks(&FILE).unwrap();
        };
        let act = |s: &Store<TestDisk>| {
            s.remove_config(&config)?;
            s.remove_entry(&DIR, &name())?;
            s.remove_directory(&DIR)?;
            s.remove_blocks(&FILE)
        };
        crash_everywhere(prepare, act, |s, done| {
            if !done {
                act(s).unwrap();
                s.disk.restart(1);
            }
            assert_eq!(s.configs().unwrap().items, []);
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
        // What a sync client needs is never deleted as foreign.
        for path in [".stfolder", ".DS_Store"] {
            let refused = store.remove_other(path).unwrap_err();
            assert_eq!(refused.kind(), ErrorKind::InvalidInput);
        }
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
        let refused = store.remove_other(&junk[0]).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::InvalidInput);
        let refused = store
            .remove_other(&layout::request_path(&stem))
            .unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::InvalidInput);
        store.remove_other(&junk[1]).unwrap();
        store.remove_other(&junk[2]).unwrap();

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
        for path in &paths {
            let refused = store.remove_other(path).unwrap_err();
            assert_eq!(refused.kind(), ErrorKind::InvalidInput, "{path}");
        }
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
        // What is on the way is not deleted as a foreign file.
        store
            .disk
            .rename(&found, &layout::renaming_path(&right))
            .unwrap();
        let aside = layout::renaming_path(&right);
        assert_eq!(store.entries(&[0xab; 16]).unwrap().other, [&*aside]);
        let refused = store.remove_other(&aside).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn longest_name_passes_through_the_renaming_on_the_real_disk() {
        let dir = TempDir::new();
        let store = Store::new(RealDisk::new(dir.path()));
        let name = BASE64URL_NOPAD.encode(&[0x1b; 187]);
        let lower = name.to_ascii_lowercase();
        assert_eq!((name.len(), name == lower), (250, false));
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
        store.remove_other("d/ab").unwrap();
        store.remove_other(&entry).unwrap();
        assert_eq!(store.directories().unwrap().other, [""; 0]);
    }

    #[test]
    fn files_of_sync_clients_are_neither_listed_nor_removed() {
        let store = Store::new(TestDisk::new());
        store.create_directory(&DIR).unwrap();
        store.create_blocks(&FILE).unwrap();
        let dir = layout::directory_path(&DIR);
        let junk = ["d/.DS_Store".to_string(), format!("{dir}/desktop.ini")];
        let arriving = format!("{dir}/.syncthing.{}.clh.tmp", name());
        for path in junk.iter().chain([&arriving]) {
            store.disk.create(path, b"x").unwrap();
            let refused = store.remove_other(path).unwrap_err();
            assert_eq!(refused.kind(), ErrorKind::InvalidInput, "{path}");
        }
        assert_eq!(store.directories().unwrap().other, [""; 0]);
        // It may become an entry, so it is told.
        assert_eq!(store.entries(&DIR).unwrap().other, [arriving]);
    }

    #[test]
    fn only_foreign_files_are_removed_as_such() {
        let store = Store::new(TestDisk::new());
        let config = ConfigName::new(1, &[3; 32]);
        store.put_config(&config, b"c").unwrap();
        store.create_directory(&DIR).unwrap();
        store.put_entry(&DIR, &name(), b"1").unwrap();
        store.create_blocks(&FILE).unwrap();
        let dir = layout::directory_path(&DIR);
        let entry = layout::entry_path(&DIR, &name());
        let blocks = layout::blocks_path(&FILE.file_id);
        let (blocks_dir, _) = blocks.rsplit_once('/').unwrap();
        let ours = [
            "config",
            "d",
            "b",
            "d/01",
            blocks_dir,
            &dir,
            &entry,
            &blocks,
            &config.path(),
            "",
            "d/01/x/y/z",
            "../x",
            "d/../x",
            "/x",
            "/etc/x",
            "d/01/../../x",
        ];
        for path in ours {
            let result = store.remove_other(path);
            assert_eq!(
                result.unwrap_err().kind(),
                ErrorKind::InvalidInput,
                "{path}"
            );
        }
        assert_eq!(store.read_entry(&DIR, &name()).unwrap(), b"1");
        assert_eq!(store.block_files().unwrap().items, [FILE.file_id]);

        let copy = format!("{dir}/{} (1).clh", name());
        let aside = format!("{dir}/0123456789abcdef.tmp");
        let foreign = [
            "notes.txt",
            "config/1-copy.clc",
            "d/XY",
            "d/01/junk",
            "b/02/junk",
            &copy,
            &aside,
        ];
        for path in foreign {
            match path {
                "d/XY" => store.disk.create_dir(path).unwrap(),
                _ => store.disk.create(path, b"x").unwrap(),
            }
            store.remove_other(path).unwrap();
        }
        assert_eq!(store.top().unwrap(), [""; 0]);
        assert_eq!(store.configs().unwrap().other, [""; 0]);
        assert_eq!(store.directories().unwrap().other, [""; 0]);
        assert_eq!(store.block_files().unwrap().other, [""; 0]);
        assert_eq!(store.entries(&DIR).unwrap().other, [""; 0]);
        let gone = store.remove_other("notes.txt").unwrap_err();
        assert_eq!(gone.kind(), ErrorKind::InvalidInput);
        // Only an empty folder.
        store.disk.create_dir("d/XY").unwrap();
        store.disk.create("d/XY/x", b"").unwrap();
        assert!(store.remove_other("d/XY").is_err());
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
        let name = BASE64URL_NOPAD.encode(&[7; 187]);
        assert_eq!(name.len(), 250);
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
