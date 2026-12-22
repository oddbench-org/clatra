//! New entries that are stored together, with four flushes for all of them.
//!
//! By itself a new file takes seven, and on some systems each waits until the
//! drive has emptied its cache. For a group:
//!
//! 1. Blocks are written and pushed, see [`Disk::push`], and folders are made.
//!    The signed headers stay in memory.
//! 2. This device writes down that their versions are used. *First flush.*
//! 3. The headers are written under temporary names and pushed, and so is
//!    every folder with something new in it. *Second flush*, of the storage:
//!    all but the names is safe now.
//! 4. The list below says that names are given from now on. *Third flush*, on
//!    this device again.
//! 5. The names are given, never in place of anything. *Fourth flush*, of the
//!    storage. Only now an entry is stored.
//!
//! A sync client can take a header away the moment it is written, so nothing
//! signed is written before its version is used up for sure.
//!
//! What is made for a group is noted first in a list on this device, next to
//! the journals. After a crash nobody could tell it otherwise from the files
//! of another device that are still arriving: see [`Changes::recover_groups`].

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, ErrorKind},
};

use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};

use crate::{
    change::{Changes, Claim, Place},
    disk::{Disk, NodeKind},
    journal::{DRAFT_EXT, Error},
    layout,
    store::{BlockFile, MAX_ENTRY_LEN, Names},
};

const MAGIC: &[u8; 16] = b"clatra-group-01\n";
const LIST_EXT: &str = ".clg";
/// A list of thousands of entries; nobody writes that many.
const MAX_LIST_LEN: u64 = 16 << 20;
/// The kind of a record, before its body.
const MADE: u8 = 1;
const NAMING: u8 = 2;
const CHECKSUM: usize = 32;

/// New entries on their way into the storage. None of them is there before
/// [`Changes::store_group`]. If a group is dropped instead, what was written
/// for it is removed by the next [`Changes::recover_groups`], as after a
/// crash.
#[derive(Debug, Default)]
#[must_use]
pub struct Group {
    /// Made with the first entry.
    list: Option<List>,
    members: Vec<Member>,
}

impl Group {
    pub fn len(&self) -> usize {
        self.members.len()
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// Whether the group has a new directory with this folder.
    pub fn has_directory(&self, dir_id: &[u8; 16]) -> bool {
        let folder = Content::Folder(*dir_id);
        self.members.iter().any(|m| m.made.content == folder)
    }
}

/// What became of the entries of interrupted groups.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Settled {
    /// They are stored now.
    pub named: usize,
    /// They are not, and what there was of them is removed.
    pub removed: usize,
}

#[derive(Debug)]
struct Member {
    /// In the list, where those that could not be made have a number too.
    index: u32,
    made: Made,
    entry: Vec<u8>,
    blocks_len: u64,
    _claim: Claim,
}

impl Member {
    /// The place with this header in it.
    fn stored(&self) -> Place<'_> {
        Place {
            current: Some(Sha256::digest(&self.entry).into()),
            ..self.made.free_place()
        }
    }

    /// Where something was made for it.
    fn changed_dirs(&self) -> Vec<String> {
        let mut dirs = vec![self.made.dir()];
        if self.blocks_len > 0 {
            dirs.extend(self.made.content.parents());
        }
        if self.made.folder().is_some() {
            dirs.extend(self.made.content.parents());
            // Nothing new may be in it, but it has to be there.
            dirs.push(self.made.content.path());
        }
        dirs
    }

    fn naming(&self) -> Naming {
        Naming {
            index: self.index,
            hash: Sha256::digest(&self.entry).into(),
            blocks_len: self.blocks_len,
        }
    }
}

/// What an entry has in the storage before it has a name. The ids and the
/// temporary name are random, so whatever is there was made by this device.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Made {
    content: Content,
    dir_id: [u8; 16],
    name: String,
    aside: [u8; 8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Content {
    Blocks([u8; 16]),
    /// Of a new directory, with its entries.
    Folder([u8; 16]),
}

impl Content {
    fn path(&self) -> String {
        match self {
            Content::Blocks(id) => layout::blocks_path(id),
            Content::Folder(id) => layout::directory_path(id),
        }
    }

    /// Every folder on the way to it, the root of the storage too: each may
    /// have been made for it.
    fn parents(&self) -> Vec<String> {
        let path = self.path();
        let ends = path.match_indices('/').map(|(i, _)| i);
        [0].into_iter()
            .chain(ends)
            .map(|end| path[..end].into())
            .collect()
    }
}

impl Made {
    fn new(place: &Place<'_>, content: Content) -> io::Result<Made> {
        let mut aside = [0; 8];
        getrandom::fill(&mut aside).map_err(io::Error::other)?;
        Ok(Made {
            content,
            dir_id: place.dir_id,
            name: place.name.to_string(),
            aside,
        })
    }

    fn free_place(&self) -> Place<'_> {
        let (Content::Blocks(id) | Content::Folder(id)) = self.content;
        Place {
            dir_id: self.dir_id,
            name: &self.name,
            current: None,
            file_id: id,
        }
    }

    fn blocks(&self) -> Option<BlockFile> {
        match self.content {
            // Only for its path and length.
            Content::Blocks(file_id) => Some(BlockFile {
                file_id,
                sealed_len: 0,
            }),
            Content::Folder(_) => None,
        }
    }

    fn folder(&self) -> Option<[u8; 16]> {
        match self.content {
            Content::Blocks(_) => None,
            Content::Folder(id) => Some(id),
        }
    }

    fn dir(&self) -> String {
        layout::directory_path(&self.dir_id)
    }

    /// As [`crate::Store`] names what it writes on the way to replacing a
    /// file.
    fn aside(&self) -> String {
        format!("{}/{}.tmp", self.dir(), HEXLOWER.encode(&self.aside))
    }

    fn path(&self) -> String {
        layout::entry_path(&self.dir_id, &self.name)
    }

    /// Always as long as with the longest name, so that the record after a
    /// torn one is still found.
    fn write(&self) -> [u8; MADE_LEN] {
        let (kind, id) = match &self.content {
            Content::Blocks(id) => (0, id),
            Content::Folder(id) => (1, id),
        };
        let name = self.name.as_bytes();
        let parts: [&[u8]; 6] = [
            &[kind],
            id,
            &self.dir_id,
            &self.aside,
            &[name.len() as u8],
            name,
        ];
        let mut bytes = parts.concat();
        bytes.resize(MADE_LEN, 0);
        bytes.try_into().expect("the name is of an entry")
    }

    fn read(bytes: &[u8; MADE_LEN]) -> Option<Made> {
        let (kind, rest) = bytes.split_first()?;
        let (id, rest) = rest.split_first_chunk()?;
        let (dir_id, rest) = rest.split_first_chunk()?;
        let (aside, rest) = rest.split_first_chunk()?;
        let (len, name) = rest.split_first()?;
        let name = str::from_utf8(name.get(..usize::from(*len))?).ok()?;
        Some(Made {
            content: match kind {
                0 => Content::Blocks(*id),
                1 => Content::Folder(*id),
                _ => return None,
            },
            dir_id: *dir_id,
            name: layout::is_name(name).then(|| name.to_string())?,
            aside: *aside,
        })
    }
}

const MADE_LEN: usize = 1 + 16 + 16 + 8 + 1 + layout::MAX_NAME_LEN;
const MADE_RECORD_LEN: usize = 1 + MADE_LEN + CHECKSUM;

/// An entry that is given its name: its number in the list, the hash of its
/// header and the length of its blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Naming {
    index: u32,
    hash: [u8; 32],
    blocks_len: u64,
}

const NAMING_LEN: usize = 4 + 32 + 8;

impl Naming {
    fn write(&self) -> Vec<u8> {
        let numbers = (self.index.to_be_bytes(), self.blocks_len.to_be_bytes());
        [&numbers.0[..], &self.hash, &numbers.1].concat()
    }

    fn read(bytes: &[u8; NAMING_LEN]) -> Naming {
        let (index, rest) = bytes.split_first_chunk().expect("4 of 44 bytes");
        let (hash, rest) = rest.split_first_chunk().expect("32 of 40 bytes");
        Naming {
            index: u32::from_be_bytes(*index),
            hash: *hash,
            blocks_len: u64::from_be_bytes(rest.try_into().expect("8 bytes are left")),
        }
    }
}

/// The file with what was made for a group, while it is written. Every record
/// ends with the hash of all that is before it.
#[derive(Debug)]
struct List {
    path: String,
    len: u64,
    hash: Sha256,
    count: u32,
}

/// The same as it is found after a crash.
#[derive(Debug, Default, PartialEq, Eq)]
struct Found {
    made: Vec<Made>,
    /// `None` if no name was given yet.
    naming: Option<Vec<Naming>>,
    /// There is a record about names that cannot be read. Most likely it was
    /// being written, and no name was given; but that is not sure.
    is_damaged: bool,
}

impl Found {
    fn read(bytes: &[u8]) -> Found {
        let mut found = Found::default();
        let Some(mut rest) = bytes.strip_prefix(MAGIC) else {
            return found;
        };
        let mut hash = Sha256::new_with_prefix(MAGIC);
        while let [kind, body @ ..] = rest {
            let len = match (*kind, body.first_chunk()) {
                (MADE, _) => MADE_LEN,
                (NAMING, Some(count)) => {
                    let count = u32::from_be_bytes(*count) as usize;
                    count.saturating_mul(NAMING_LEN).saturating_add(4)
                }
                _ => usize::MAX,
            };
            let whole = body.split_at_checked(len);
            let whole = whole.and_then(|(body, rest)| Some((body, rest.split_first_chunk()?)));
            let Some((body, (sum, after))) = whole else {
                break;
            };
            hash.update(&rest[..1 + len]);
            let is_whole = *sum == <[u8; CHECKSUM]>::from(hash.clone().finalize());
            if !is_whole || !found.add(*kind, body) {
                break;
            }
            hash.update(sum);
            rest = after;
        }
        // The records before the one about names are flushed before it is
        // written. So if one of them is torn, no name was given, unless there
        // is something else after it. What was not written is zeros.
        let is_torn = |record: &[u8]| record[0] == MADE || record.iter().all(|b| *b == 0);
        found.is_damaged = !rest.chunks(MADE_RECORD_LEN).all(is_torn);
        found
    }

    fn add(&mut self, kind: u8, body: &[u8]) -> bool {
        if self.naming.is_some() {
            return false;
        }
        if kind == MADE {
            let made = body.first_chunk().and_then(Made::read);
            let is_valid = made.is_some();
            self.made.extend(made);
            return is_valid;
        }
        let (naming, _) = body[4..].as_chunks();
        let naming: Vec<_> = naming.iter().map(Naming::read).collect();
        let is_valid = naming.iter().all(|n| (n.index as usize) < self.made.len());
        self.naming = is_valid.then_some(naming);
        is_valid
    }
}

fn directory_not_stored() -> io::Error {
    io::Error::other("its directory could not be stored")
}

fn ignore_missing(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

impl<D: Disk, L: Disk> Changes<D, L> {
    /// Whether storing in groups is safe and saves anything: both the storage
    /// and the local data have to be where one flush makes sure of everything
    /// pushed before. They can lie on two volumes.
    pub fn can_group(&self) -> io::Result<bool> {
        Ok(self.store.disk().can_push()? && self.journal.disk.can_push()?)
    }

    /// Writes the blocks of a new file for a group. `make` passes them in
    /// order and returns the header, which stays in memory. After an error
    /// nothing of the file is left, and the rest of the group is as before.
    ///
    /// `Changed` if there is anything at the place: what replaces an entry
    /// is never stored in a group.
    pub fn add_file<E: From<Error>>(
        &self,
        group: &mut Group,
        place: &Place<'_>,
        sealed_len: u32,
        make: impl FnOnce(&mut dyn FnMut(u64, &[u8]) -> Result<(), Error>) -> Result<Vec<u8>, E>,
    ) -> Result<(), E> {
        let blocks = BlockFile {
            file_id: place.file_id,
            sealed_len,
        };
        let mut member = self.start(group, place, Content::Blocks(place.file_id))?;
        let mut len = 0;
        let mut write = |index: u64, sealed: &[u8]| {
            // One after another, without a hole.
            if index.checked_mul(sealed_len.into()) != Some(len) {
                return Err(Error::Io(ErrorKind::InvalidInput.into()));
            }
            if index == 0 {
                self.store.create_blocks_with(&blocks, Names::Later)?;
            }
            self.store.write_block(&blocks, index, sealed)?;
            len += sealed.len() as u64;
            Ok(())
        };
        let made = make(&mut write).and_then(|entry| {
            if len > 0 {
                self.store.push_blocks(&blocks).map_err(Error::Io)?;
            }
            Ok(entry)
        });
        match made {
            Ok(entry) => (member.entry, member.blocks_len) = (entry, len),
            Err(e) => {
                // If this fails too, the list still names it.
                let _ = self.unmake(&member.made);
                return Err(e);
            }
        }
        group.members.push(member);
        Ok(())
    }

    /// Makes the folder of a new directory for a group. Entries in it can be
    /// added after it, to this group or to a later one.
    pub fn add_directory(
        &self,
        group: &mut Group,
        place: &Place<'_>,
        dir_id: &[u8; 16],
        entry: Vec<u8>,
    ) -> Result<(), Error> {
        let mut member = self.start(group, place, Content::Folder(*dir_id))?;
        if let Err(e) = self.store.create_directory_with(dir_id, Names::Later) {
            let _ = self.unmake(&member.made);
            return Err(e.into());
        }
        member.entry = entry;
        group.members.push(member);
        Ok(())
    }

    /// Notes down what is going to be made.
    fn start(
        &self,
        group: &mut Group,
        place: &Place<'_>,
        content: Content,
    ) -> Result<Member, Error> {
        if place.current.is_some() {
            return Err(Error::Changed);
        }
        let claim = self.claim(&[place], None)?;
        self.check(place)?;
        let made = Made::new(place, content)?;
        if let Some(blocks) = made.blocks()
            && self.stored_len(&blocks)? > 0
        {
            return Err(Error::ExtraBlocks);
        }
        let list = match &mut group.list {
            Some(list) => list,
            // Not before there is a claim, which keeps `recover_groups` away:
            // it would take the list for that of a group that was given up.
            none => none.insert(self.new_list()?),
        };
        self.note(list, MADE, &made.write())?;
        list.count += 1;
        Ok(Member {
            index: list.count - 1,
            made,
            entry: Vec::new(),
            blocks_len: 0,
            _claim: claim,
        })
    }

    fn new_list(&self) -> io::Result<List> {
        let path = self.journal.random_path(LIST_EXT)?;
        self.journal.disk.create(&path, MAGIC)?;
        Ok(List {
            path,
            len: MAGIC.len() as u64,
            hash: Sha256::new_with_prefix(MAGIC),
            count: 0,
        })
    }

    fn note(&self, list: &mut List, kind: u8, body: &[u8]) -> io::Result<()> {
        let mut record = [&[kind], body].concat();
        let mut hash = list.hash.clone();
        hash.update(&record);
        let sum = hash.clone().finalize();
        hash.update(sum);
        record.extend(sum);
        let disk = &self.journal.disk;
        if let Err(e) = disk.write_at(&list.path, list.len, &record) {
            // The next record can be shorter than what is left of this one.
            let _ = disk.set_len(&list.path, list.len);
            return Err(e);
        }
        list.len += record.len() as u64;
        list.hash = hash;
        Ok(())
    }

    /// Stores the entries of a group, in the order in which they were added,
    /// and returns what became of each. After `Unclear` an entry may be there
    /// or not; after any other error nothing of it is.
    ///
    /// `reserve` has to write down on the disk of the local data that the
    /// versions of the entries are used, and flush it. If that or anything
    /// before the names fails, no entry is stored and everything is removed.
    ///
    /// An entry whose place was taken meanwhile fails with `Changed`, and so
    /// do those in a directory that fails; the others are stored.
    pub fn store_group<E: From<Error>>(
        &self,
        group: Group,
        reserve: impl FnOnce() -> Result<(), E>,
    ) -> Result<Vec<Result<(), Error>>, E> {
        let Some(mut list) = group.list else {
            return Ok(Vec::new());
        };
        let members = group.members;
        let mut results = match self.prepare(&mut list, &members, reserve) {
            Ok(results) => results,
            Err(e) => {
                self.clean_up(&list, members.iter().map(|m| &m.made));
                return Err(e);
            }
        };
        self.give_names(&members, &mut results);
        let is_unclear = |result: &Result<_, _>| matches!(result, Err(Error::Unclear(_)));
        let without_name = |(member, result): (_, &Result<_, _>)| {
            let member: &Member = member;
            (result.is_err() && !is_unclear(result)).then_some(&member.made)
        };
        let failed = members.iter().zip(&results).filter_map(without_name);
        if results.iter().any(is_unclear) {
            // The list stays for `recover_groups`.
            failed.rev().for_each(|made| drop(self.unmake(made)));
        } else {
            self.clean_up(&list, failed);
        }
        Ok(results)
    }

    /// Everything up to the names. An error of one entry is in the result.
    fn prepare<E: From<Error>>(
        &self,
        list: &mut List,
        members: &[Member],
        reserve: impl FnOnce() -> Result<(), E>,
    ) -> Result<Vec<Result<(), Error>>, E> {
        let (disk, local) = (self.store.disk(), &self.journal.disk);
        // The flush of the versions makes sure of the list too.
        local.push(&list.path).map_err(Error::Io)?;
        local.push_dir(&self.journal.dir).map_err(Error::Io)?;
        reserve()?;
        let write = |member: &Member| {
            let aside = member.made.aside();
            disk.create(&aside, &member.entry)?;
            disk.push(&aside)
        };
        let mut results: Vec<_> = members.iter().map(write).collect();
        // Each folder once, after all that is new in it. One that is gone
        // stops only what belongs there.
        let mut pushed = BTreeMap::new();
        for (member, result) in members.iter().zip(&mut results) {
            for dir in member.changed_dirs() {
                let push = |dir: &String| disk.push_dir(dir).map_err(|e| e.kind());
                let is_pushed = *pushed.entry(dir).or_insert_with_key(push);
                if let (Ok(()), Err(kind)) = (&result, is_pushed) {
                    *result = Err(kind.into());
                }
            }
        }
        let named = members.iter().zip(&results).filter(|(_, r)| r.is_ok());
        let naming: Vec<_> = named.map(|(m, _)| m.naming().write()).collect();
        let count = naming.len() as u32;
        let naming = [&count.to_be_bytes(), &naming.concat()[..]].concat();
        let mut name = || {
            self.store.sync_pushed()?;
            self.note(list, NAMING, &naming)?;
            local.sync(&list.path)
        };
        name().map_err(Error::Io)?;
        Ok(results.into_iter().map(|r| r.map_err(Error::Io)).collect())
    }

    fn give_names(&self, members: &[Member], results: &mut [Result<(), Error>]) {
        // Folders of directories that are not stored.
        let mut lost = BTreeSet::new();
        for (member, result) in members.iter().zip(&mut *results) {
            if result.is_ok() {
                *result = match lost.contains(&member.made.dir_id) {
                    true => Err(directory_not_stored().into()),
                    false => self.give_name(member),
                };
            }
            if result.is_err() {
                lost.extend(member.made.folder());
            }
        }
        let named = members.iter().zip(&*results).filter(|(_, r)| r.is_ok());
        let flush = || {
            for dir in dirs_of(named.map(|(m, _)| &m.made)) {
                self.store.disk().push_dir(&dir)?;
            }
            self.store.sync_pushed()
        };
        let Err(e) = flush() else {
            return;
        };
        // Flushing again would not tell what was lost, so each header is
        // stored once more, by itself.
        for (member, result) in members.iter().zip(results) {
            let is_safe = || {
                let made = &member.made;
                !lost.contains(&made.dir_id)
                    && self.check(&member.stored()).is_ok()
                    && (self.store)
                        .put_entry(&made.dir_id, &made.name, &member.entry)
                        .is_ok()
            };
            if result.is_ok() && !is_safe() {
                *result = Err(Error::Unclear(io::Error::new(e.kind(), e.to_string())));
                lost.extend(member.made.folder());
            }
        }
    }

    fn give_name(&self, member: &Member) -> Result<(), Error> {
        let made = &member.made;
        self.check(&made.free_place())?;
        // Something can still have arrived since: it is not replaced.
        let named = self.store.disk().rename_new(&made.aside(), &made.path());
        let Err(e) = named else {
            return Ok(());
        };
        match self.current(&made.dir_id, &made.name) {
            Ok(None) => Err(Error::Io(e)),
            Ok(current) if current == member.stored().current => Ok(()),
            Ok(_) => Err(Error::Changed),
            Err(_) => Err(Error::Unclear(e)),
        }
    }

    /// Removes what was made for entries that never had a name, and then the
    /// list. If something cannot be removed now, the list stays, and the
    /// next [`Changes::recover_groups`] tries again.
    fn clean_up<'a>(&self, list: &List, made: impl DoubleEndedIterator<Item = &'a Made>) {
        let mut is_clean = true;
        let mut is_empty = true;
        // What is in a new directory before its folder.
        for made in made.rev() {
            is_clean &= self.unmake(made).is_ok();
            is_empty = false;
        }
        if is_empty || (is_clean && self.store.sync_pushed().is_ok()) {
            // It does no harm if it comes back after a power loss: the names
            // in it have been given, or what it names is gone.
            let _ = self.journal.disk.remove_file(&list.path);
        }
    }

    /// Only for an entry that never had a name. Returns whether anything was
    /// there. A folder with files of others in it stays; a check of the
    /// storage finds it.
    fn unmake(&self, made: &Made) -> io::Result<bool> {
        let disk = self.store.disk();
        let content = match &made.content {
            Content::Blocks(_) => disk.remove_file(&made.content.path()),
            Content::Folder(_) => disk.remove_dir(&made.content.path()),
        };
        let mut was_there = false;
        // The temporary file last: it shows that there never was a name.
        for removed in [content, disk.remove_file(&made.aside())] {
            match removed {
                Ok(()) => was_there = true,
                Err(e) if e.kind() == ErrorKind::DirectoryNotEmpty => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        // Also if nothing was there: it may have been removed just before the
        // program stopped.
        for dir in made.content.parents().into_iter().chain([made.dir()]) {
            ignore_missing(disk.push_dir(&dir))?;
        }
        Ok(was_there)
    }

    /// Settles the groups that were interrupted. Do it before anything else
    /// is changed. If it fails, nothing is lost: call it again, for example
    /// when the storage is connected. `Busy` while anything is being changed.
    ///
    /// Nobody was told that the entries are stored, but another device can
    /// have seen a part of them.
    ///
    /// Before the list says that names are given, no other device has seen
    /// more than blocks without a header and temporary files. All that is
    /// removed: it is known to be of this device, and nothing refers to it.
    /// After that the entries that still have their temporary name get their
    /// own one, if it is free. They are not removed: after a power loss the
    /// names can be lost here and still have reached other devices.
    pub fn recover_groups(&self) -> Result<Settled, Error> {
        let _claim = self.claim_all()?;
        let local = &self.journal.disk;
        let mut settled = Settled::default();
        for (name, kind) in local.list(&self.journal.dir)? {
            if kind != NodeKind::File || !name.ends_with(LIST_EXT) {
                continue;
            }
            // An error if the whole storage is gone, for example because the
            // drive is not connected.
            self.store.configs()?;
            let path = format!("{}/{name}", self.journal.dir);
            let bytes = local.read(&path, MAX_LIST_LEN)?;
            let found = Found::read(&bytes);
            if found.naming.is_some() {
                // If flushing this has failed just before the program stopped,
                // it can be read and will still never reach the disk, whatever
                // the next flush says. Forgotten after names were given, it
                // would have their content removed. So it is written again.
                let draft = self.journal.random_path(DRAFT_EXT)?;
                local.create(&draft, &bytes)?;
                local.sync(&draft)?;
                local.rename(&draft, &path)?;
                self.journal.flush_names()?;
            }
            self.name_the_rest(&found, &mut settled)?;
            // What cannot be removed now does no harm; the list stays.
            let removed = self.remove_the_rest(&found, &mut settled);
            // Not before all of it is safe, also what was done just before
            // the program stopped.
            if removed.is_ok() && self.store.sync_pushed().is_ok() {
                let _ = local.remove_file(&path);
            }
        }
        Ok(settled)
    }

    fn name_the_rest(&self, found: &Found, settled: &mut Settled) -> Result<(), Error> {
        let disk = self.store.disk();
        // Folders of directories that are not stored.
        let mut lost = BTreeSet::new();
        for naming in found.naming.iter().flatten() {
            let made = &found.made[naming.index as usize];
            let (aside, path) = (made.aside(), made.path());
            let entry = match disk.read(&aside, MAX_ENTRY_LEN) {
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    // It has its name; or the group could not be stored and
                    // was being removed.
                    if self.current(&made.dir_id, &made.name)? != Some(naming.hash) {
                        lost.extend(made.folder());
                    }
                    ignore_missing(disk.push_dir(&made.dir()))?;
                    continue;
                }
                entry => entry?,
            };
            let has_content = match &made.content {
                Content::Folder(id) => match disk.list(&layout::directory_path(id)) {
                    Err(e) if e.kind() == ErrorKind::NotFound => false,
                    folder => folder.map(|_| true)?,
                },
                Content::Blocks(_) => {
                    let blocks = made.blocks().expect("a file");
                    self.stored_len(&blocks)? == naming.blocks_len
                }
            };
            let fits = has_content
                && *Sha256::digest(entry) == naming.hash
                && !lost.contains(&made.dir_id)
                && self.current(&made.dir_id, &made.name)?.is_none();
            let renamed = match fits {
                true => disk.rename_new(&aside, &path),
                false => Err(ErrorKind::AlreadyExists.into()),
            };
            match renamed {
                Ok(()) => settled.named += 1,
                // The blocks stay: what is at the place now can be a later
                // version of this very file. If not, a check finds them.
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    disk.remove_file(&aside)?;
                    settled.removed += 1;
                    lost.extend(made.folder());
                }
                Err(e) => return Err(e.into()),
            }
            disk.push_dir(&made.dir())?;
        }
        Ok(())
    }

    fn remove_the_rest(&self, found: &Found, settled: &mut Settled) -> Result<(), Error> {
        let named = found.naming.iter().flatten().map(|n| n.index as usize);
        let named: BTreeSet<_> = named.collect();
        for (index, made) in found.made.iter().enumerate().rev() {
            if named.contains(&index) {
                continue;
            }
            // Its content is in use if it was given a name after all.
            let is_unused = !found.is_damaged
                || (self.store.disk().len(&made.aside()).is_ok()
                    && self.current(&made.dir_id, &made.name)?.is_none());
            if is_unused && self.unmake(made)? {
                settled.removed += 1;
            }
        }
        Ok(())
    }
}

fn dirs_of<'a>(made: impl Iterator<Item = &'a Made>) -> BTreeSet<String> {
    made.map(Made::dir).collect()
}

#[cfg(test)]
mod tests {
    use data_encoding::BASE64URL_NOPAD;

    use super::*;
    use crate::{
        Store,
        layout::ConfigName,
        testing::{Fault, TestDisk},
    };

    const DIR: [u8; 16] = [1; 16];
    const NEW_DIR: [u8; 16] = [2; 16];
    const JOURNAL: &str = "journal";
    /// Where the test writes down that the versions are used.
    const USED: &str = "used";
    /// More operations than a group or its recovery takes.
    const LIMIT: usize = 400;
    /// How often each power loss is tried with other losses.
    const SEEDS: u64 = 12;

    type Test<'a> = Changes<&'a TestDisk, &'a TestDisk>;

    /// A member of the group used here.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Entry {
        n: u8,
        dir_id: [u8; 16],
        blocks: &'static [&'static [u8]],
    }

    const A: Entry = Entry {
        n: 10,
        dir_id: DIR,
        blocks: &[b"aaaa", b"bb"],
    };
    const EMPTY: Entry = Entry {
        n: 11,
        dir_id: DIR,
        blocks: &[],
    };
    /// The new directory.
    const D: Entry = Entry {
        n: 12,
        dir_id: DIR,
        blocks: &[],
    };
    const INNER: Entry = Entry {
        n: 13,
        dir_id: NEW_DIR,
        blocks: &[b"cccc"],
    };
    const LAST: Entry = Entry {
        n: 14,
        dir_id: DIR,
        blocks: &[b"dddd"],
    };
    const ALL: [Entry; 5] = [A, EMPTY, D, INNER, LAST];

    impl Entry {
        fn name(&self) -> String {
            BASE64URL_NOPAD.encode(&[self.n; 20])
        }

        fn header(&self) -> Vec<u8> {
            format!("signed header {}", self.n).into_bytes()
        }

        fn path(&self) -> String {
            layout::entry_path(&self.dir_id, &self.name())
        }

        fn add(&self, c: &Test<'_>, group: &mut Group) -> Result<(), Error> {
            let name = self.name();
            let place = Place {
                dir_id: self.dir_id,
                name: &name,
                current: None,
                file_id: [self.n; 16],
            };
            if *self == D {
                return c.add_directory(group, &place, &NEW_DIR, self.header());
            }
            c.add_file(group, &place, 4, |write| {
                for (i, block) in self.blocks.iter().enumerate() {
                    write(i as u64, block)?;
                }
                Ok::<_, Error>(self.header())
            })
        }

        fn is_stored(&self, disk: &TestDisk) -> bool {
            disk.read(&self.path(), 99)
                .is_ok_and(|h| h == self.header())
        }

        /// Everything the header needs.
        fn is_whole(&self, disk: &TestDisk) -> bool {
            let blocks = disk
                .read(&layout::blocks_path(&[self.n; 16]), 99)
                .unwrap_or_default();
            let folder = layout::directory_path(&NEW_DIR);
            blocks == self.blocks.concat() && (*self != D || disk.list(&folder).is_ok())
        }
    }

    /// The disk of the storage and that of the local data.
    struct World {
        disk: TestDisk,
        local: TestDisk,
        /// Of another device, still arriving: a temporary file and blocks.
        foreign: [(String, Vec<u8>); 2],
    }

    impl World {
        fn new() -> World {
            let disk = TestDisk::with_push();
            let local = disk.beside();
            local.create_dir(JOURNAL).unwrap();
            let store = Store::new(&disk);
            let config = ConfigName::new(0, &[0; 32]);
            store.put_config(&config, b"config").unwrap();
            store.create_directory(&DIR).unwrap();
            let blocks = BlockFile {
                file_id: [99; 16],
                sealed_len: 4,
            };
            store.create_blocks(&blocks).unwrap();
            store.write_block(&blocks, 0, b"ffff").unwrap();
            let aside = format!("{}/00112233445566ff.tmp", layout::directory_path(&DIR));
            disk.create(&aside, b"foreign").unwrap();
            disk.settle();
            local.settle();
            let foreign = [
                (aside, b"foreign".to_vec()),
                (layout::blocks_path(&[99; 16]), b"ffff".to_vec()),
            ];
            World {
                disk,
                local,
                foreign,
            }
        }

        fn changes(&self) -> Test<'_> {
            Changes::new(Store::new(&self.disk), &self.local, JOURNAL)
        }

        fn reserve(&self) -> Result<(), Error> {
            self.local.create(USED, b"used")?;
            self.local.sync(USED)?;
            Ok(self.local.sync_dir("")?)
        }

        /// Stores `entries` and returns those that are reported as stored.
        fn store(&self, entries: &[Entry]) -> Vec<Entry> {
            let c = self.changes();
            let mut group = Group::default();
            let mut added = Vec::new();
            for entry in entries {
                if entry.add(&c, &mut group).is_ok() {
                    added.push(*entry);
                }
            }
            let results = c.store_group(group, || self.reserve()).unwrap_or_default();
            let stored = added.into_iter().zip(results);
            stored.filter_map(|(e, r)| r.is_ok().then_some(e)).collect()
        }

        fn list_count(&self) -> usize {
            let names = self.local.list(JOURNAL).unwrap();
            names.iter().filter(|(n, _)| n.ends_with(LIST_EXT)).count()
        }

        /// Whether a sync client could have seen a header of this device.
        fn has_shown(&self) -> bool {
            let files = self.disk.files();
            files.iter().any(|(_, content)| {
                let is_part = |e: &Entry| !content.is_empty() && e.header().starts_with(content);
                ALL.iter().any(is_part)
            })
        }

        /// What has to be true at any time after a recovery. `is_clean` if
        /// nothing but the entries can be left.
        fn check(&self, reported: &[Entry], is_clean: bool, at: &str) {
            let files = self.disk.files();
            for foreign in &self.foreign {
                assert!(files.contains(foreign), "{at}: foreign file is gone");
            }
            for e in ALL {
                let is_stored = e.is_stored(&self.disk);
                assert!(
                    is_stored || !reported.contains(&e),
                    "{at}: {e:?} was reported and is gone"
                );
                assert!(
                    !is_stored || e.is_whole(&self.disk),
                    "{at}: {e:?} has a header and not its content"
                );
                let has_blocks = self.disk.len(&layout::blocks_path(&[e.n; 16])).is_ok();
                assert!(
                    is_stored || !is_clean || !has_blocks,
                    "{at}: blocks of {e:?} are left"
                );
            }
            assert!(
                D.is_stored(&self.disk) || !INNER.is_stored(&self.disk),
                "{at}: nothing leads to an entry"
            );
            let folder = layout::directory_path(&NEW_DIR);
            assert!(
                D.is_stored(&self.disk) || !is_clean || self.disk.list(&folder).is_err(),
                "{at}: a folder is left"
            );
            let is_aside = |(path, _): &&(String, Vec<u8>)| path.ends_with(".tmp");
            assert_eq!(files.iter().filter(is_aside).count(), 1, "{at}: {files:?}");
            assert_eq!(self.list_count(), 0, "{at}: the list is left");
        }
    }

    /// Breaks each step of `act` on one of the disks in turn and calls `then`
    /// with the result. Returns how many steps there were.
    fn break_everywhere<T>(
        fault: Fault,
        on_local: bool,
        mut act: impl FnMut(&World) -> T,
        mut then: impl FnMut(&World, T, usize),
    ) -> usize {
        for step in 0..LIMIT {
            let world = World::new();
            let broken = match on_local {
                true => &world.local,
                false => &world.disk,
            };
            broken.fail_after(step, fault);
            let result = act(&world);
            // Looks whether the fault is still waiting, and removes it.
            if fault != Fault::PowerLoss && broken.resume() && fault == Fault::Once {
                return step;
            }
            if fault == Fault::PowerLoss && broken.len("no file").unwrap_err().kind() == NOT_FOUND {
                return step;
            }
            then(&world, result, step);
        }
        LIMIT
    }

    const NOT_FOUND: ErrorKind = ErrorKind::NotFound;

    #[test]
    fn stores_everything_with_four_flushes() {
        let world = World::new();
        let before = (world.disk.syncs(), world.local.syncs());
        assert!(world.changes().can_group().unwrap());
        assert_eq!(world.store(&ALL), ALL);
        world.check(&ALL, true, "stored");
        // The test itself needs one more for the name of its file.
        let flushes = (
            world.disk.syncs() - before.0,
            world.local.syncs() - before.1,
        );
        assert_eq!(flushes, (2, 3));
        for seed in 0..SEEDS {
            world.disk.restart(seed);
            world.local.restart(seed);
            assert!(ALL.iter().all(|e| e.is_stored(&world.disk)));
        }
        world.changes().recover_groups().unwrap();
        world.check(&ALL, true, "started again");
    }

    #[test]
    fn needs_two_disks_that_can_push() {
        let (push, plain) = (TestDisk::with_push(), TestDisk::new());
        let can = |disk, local| Changes::new(Store::new(disk), local, JOURNAL).can_group();
        assert!(can(&push, &push).unwrap());
        assert!(!can(&push, &plain).unwrap());
        assert!(!can(&plain, &push).unwrap());
    }

    #[test]
    fn power_loss_at_every_step() {
        for on_local in [false, true] {
            for seed in 0..SEEDS {
                let act = |world: &World| world.store(&ALL);
                let steps =
                    break_everywhere(Fault::PowerLoss, on_local, act, |world, reported, step| {
                        let at = format!("local {on_local}, seed {seed}, step {step}");
                        let was_shown = world.has_shown();
                        world.disk.restart(seed);
                        world.local.restart(seed + 100);
                        let used = world.local.read(USED, 9).unwrap_or_default();
                        assert!(!was_shown || used == b"used", "{at}: shown, not reserved");
                        world.changes().recover_groups().unwrap();
                        // The list may not have reached the disk before the
                        // first flush.
                        world.check(&reported, was_shown, &at);
                        let again = world.changes().recover_groups().unwrap();
                        assert_eq!(again, Settled::default(), "{at}");
                        // What the recovery did is on the disk too.
                        world.disk.restart(seed + 200);
                        world.local.restart(seed + 300);
                        world.changes().recover_groups().unwrap();
                        world.check(&reported, was_shown, &at);
                    });
                assert!((8..LIMIT).contains(&steps), "{steps}");
            }
        }
    }

    #[test]
    fn stopped_program_at_every_step() {
        for on_local in [false, true] {
            let mut both = (0, 0);
            for step in 0..LIMIT {
                let world = World::new();
                // Nothing can be changed any more, on either disk.
                let broken = match on_local {
                    true => &world.local,
                    false => &world.disk,
                };
                broken.fail_after(step, Fault::PowerLoss);
                let reported = world.store(&ALL);
                let is_over = broken.len("no file").unwrap_err().kind() == NOT_FOUND;
                world.disk.resume();
                world.local.resume();
                let at = format!("local {on_local}, step {step}");
                if world.has_shown() {
                    let used = world.local.read(USED, 9).unwrap_or_default();
                    assert_eq!(used, b"used", "{at}: shown, not reserved");
                }
                let settled = world.changes().recover_groups().unwrap();
                world.check(&reported, true, &at);
                both.0 += settled.named;
                both.1 += settled.removed;
                if is_over {
                    assert!(step > 8 && reported == ALL, "{at}");
                    break;
                }
            }
            assert!(both.0 > 0 && both.1 > 0, "{both:?}");
        }
    }

    #[test]
    fn failure_of_any_step_is_told_and_leaves_nothing() {
        for on_local in [false, true] {
            let act = |world: &World| world.store(&ALL);
            break_everywhere(Fault::Once, on_local, act, |world, reported, step| {
                let at = format!("local {on_local}, step {step}");
                for e in ALL {
                    let is_stored = e.is_stored(&world.disk);
                    assert_eq!(is_stored, reported.contains(&e), "{at}: {e:?}");
                }
                // What was reported also survives a power loss right after.
                for seed in 0..SEEDS {
                    world.disk.restart(seed);
                    world.local.restart(seed);
                    world.changes().recover_groups().unwrap();
                    world.check(&reported, true, &at);
                }
            });
        }
    }

    /// Stops the program at a step of the group, on one of the disks, and
    /// then the recovery at each of its steps. `false` if the group was over.
    fn interrupt_recovery(step: usize, on_local: bool, fault: Fault) -> bool {
        let is_on = |disk: &TestDisk| disk.len("no file").unwrap_err().kind() == NOT_FOUND;
        for inner_local in [false, true] {
            for inner in 0..LIMIT {
                let world = World::new();
                let pick = |is_local| match is_local {
                    true => &world.local,
                    false => &world.disk,
                };
                pick(on_local).fail_after(step, Fault::PowerLoss);
                let reported = world.store(&ALL);
                if is_on(&world.disk) {
                    return false;
                }
                world.disk.resume();
                world.local.resume();
                let broken = pick(inner_local);
                broken.fail_after(inner, fault);
                let _ = world.changes().recover_groups();
                let is_through = match fault {
                    Fault::PowerLoss => is_on(broken),
                    _ => broken.resume(),
                };
                if fault == Fault::PowerLoss {
                    world.disk.restart((step * 31 + inner) as u64);
                    world.local.restart((step * 17 + inner) as u64);
                }
                let at = format!(
                    "step {step}, local {on_local}, {fault:?} at {inner}, local {inner_local}"
                );
                world.changes().recover_groups().unwrap();
                world.check(&reported, false, &at);
                if is_through {
                    break;
                }
            }
        }
        true
    }

    #[test]
    fn recovery_can_be_interrupted_at_every_step() {
        for fault in [Fault::PowerLoss, Fault::Once] {
            for on_local in [false, true] {
                let steps =
                    (0..LIMIT).take_while(|step| interrupt_recovery(*step, on_local, fault));
                assert!((8..LIMIT).contains(&steps.count()));
            }
        }
    }

    /// A group that stopped just before the names, and its list.
    fn before_names(world: &World) -> List {
        let c = world.changes();
        let mut group = Group::default();
        for e in ALL {
            e.add(&c, &mut group).unwrap();
        }
        let mut list = group.list.take().unwrap();
        c.prepare(&mut list, &group.members, || world.reserve())
            .unwrap();
        list
    }

    #[test]
    fn recovery_replaces_nothing_and_names_nothing_without_its_content() {
        let foreign = b"header of another device";
        for is_late in [false, true] {
            for taken in ALL {
                let world = World::new();
                before_names(&world);
                if is_late {
                    world.disk.arrives_late(&taken.path(), foreign);
                } else {
                    world.disk.create(&taken.path(), foreign).unwrap();
                }
                let settled = world.changes().recover_groups().unwrap();
                let lost = if taken == D { 2 } else { 1 };
                assert_eq!((settled.named, settled.removed), (5 - lost, lost));
                let at = format!("{taken:?}, late {is_late}");
                assert_eq!(world.disk.read(&taken.path(), 99).unwrap(), foreign, "{at}");
                let stored = ALL.into_iter().filter(|e| e.is_stored(&world.disk));
                assert_eq!(stored.count(), 5 - lost, "{at}");
                world.check(&[], false, &at);
            }
        }
        // Its removal had begun.
        let world = World::new();
        before_names(&world);
        let blocks = |e: &Entry| layout::blocks_path(&[e.n; 16]);
        world.disk.remove_file(&blocks(&A)).unwrap();
        world.disk.remove_file(&blocks(&INNER)).unwrap();
        let folder = layout::directory_path(&NEW_DIR);
        for (name, _) in world.disk.list(&folder).unwrap() {
            world.disk.remove_file(&format!("{folder}/{name}")).unwrap();
        }
        world.disk.remove_dir(&folder).unwrap();
        let settled = world.changes().recover_groups().unwrap();
        assert_eq!((settled.named, settled.removed), (2, 2));
        assert!(EMPTY.is_stored(&world.disk) && LAST.is_stored(&world.disk));
        world.check(&[EMPTY, LAST], true, "half removed");
    }

    #[test]
    fn taken_place_is_left_alone_and_the_others_are_stored() {
        let foreign = b"header of another device";
        for is_late in [false, true] {
            for taken in ALL {
                let world = World::new();
                let c = world.changes();
                let mut group = Group::default();
                for e in ALL {
                    e.add(&c, &mut group).unwrap();
                }
                if is_late {
                    world.disk.arrives_late(&taken.path(), foreign);
                } else {
                    world.disk.create(&taken.path(), foreign).unwrap();
                }
                let results = c.store_group(group, || world.reserve()).unwrap();
                let at = format!("{taken:?}, late {is_late}");
                assert_eq!(world.disk.read(&taken.path(), 99).unwrap(), foreign, "{at}");
                let mut stored = Vec::new();
                for (e, result) in ALL.iter().zip(&results) {
                    let is_inside = taken == D && *e == INNER;
                    match result {
                        Ok(()) => stored.push(*e),
                        Err(Error::Changed) => assert_eq!(*e, taken, "{at}"),
                        Err(Error::Io(_)) => assert!(is_inside, "{at}: {e:?}"),
                        Err(e) => panic!("{at}: {e}"),
                    }
                }
                assert_eq!(stored.len(), if taken == D { 3 } else { 4 }, "{at}");
                if taken == INNER {
                    // The entry of the other device is in the new folder.
                    assert!(D.is_stored(&world.disk));
                }
                world.check(&stored, true, &at);
            }
        }
    }

    #[test]
    fn bad_file_does_not_stop_the_others() {
        let world = World::new();
        let c = world.changes();
        let mut group = Group::default();
        A.add(&c, &mut group).unwrap();
        let name = EMPTY.name();
        let place = Place {
            dir_id: DIR,
            name: &name,
            current: None,
            file_id: [EMPTY.n; 16],
        };
        let failed = c.add_file(&mut group, &place, 4, |write| {
            write(0, b"half")?;
            Err::<Vec<u8>, _>(Error::Io(io::Error::other("cannot be read")))
        });
        assert!(matches!(failed, Err(Error::Io(_))));
        assert!(
            world
                .disk
                .len(&layout::blocks_path(&[EMPTY.n; 16]))
                .is_err()
        );
        // Neither can one with a hole be added, nor one at a place in use.
        let hole = c.add_file(&mut group, &place, 4, |write| {
            write(1, b"hole")?;
            Ok::<_, Error>(Vec::new())
        });
        assert!(matches!(hole, Err(Error::Io(_))));
        assert!(matches!(A.add(&c, &mut group), Err(Error::Busy)));
        LAST.add(&c, &mut group).unwrap();
        assert_eq!(group.len(), 2);
        let results = c.store_group(group, || world.reserve()).unwrap();
        assert!(results.len() == 2 && results.iter().all(Result::is_ok));
        world.check(&[A, LAST], true, "stored");
        assert!(matches!(
            A.add(&c, &mut Group::default()),
            Err(Error::Changed)
        ));
    }

    /// A sync client has removed the folder of a file, or of its blocks.
    #[test]
    fn missing_folder_stops_only_what_belongs_there() {
        let world = World::new();
        let c = world.changes();
        let mut group = Group::default();
        for e in ALL {
            e.add(&c, &mut group).unwrap();
        }
        for path in [
            layout::blocks_path(&[LAST.n; 16]),
            layout::blocks_path(&[INNER.n; 16]),
        ] {
            world.disk.remove_file(&path).unwrap();
            let (folder, _) = path.rsplit_once('/').unwrap();
            world.disk.remove_dir(folder).unwrap();
        }
        let folder = layout::directory_path(&NEW_DIR);
        world.disk.remove_dir(&folder).unwrap();
        let results = c.store_group(group, || world.reserve()).unwrap();
        let is_stored: Vec<_> = results.iter().map(Result::is_ok).collect();
        assert_eq!(is_stored, [true, true, false, false, false]);
        assert!(A.is_whole(&world.disk) && A.is_stored(&world.disk));
        assert!(EMPTY.is_stored(&world.disk));
        world.check(&[A, EMPTY], true, "stored");
        assert!([D, INNER, LAST].iter().all(|e| !e.is_stored(&world.disk)));
    }

    #[test]
    fn failed_reservation_stores_nothing() {
        let world = World::new();
        let c = world.changes();
        let mut group = Group::default();
        for e in ALL {
            e.add(&c, &mut group).unwrap();
        }
        assert!(group.has_directory(&NEW_DIR) && !group.has_directory(&DIR));
        let failed = c.store_group(group, || {
            assert!(!world.has_shown(), "nothing is signed for others yet");
            Err(Error::Io(io::Error::other("full")))
        });
        assert!(matches!(failed, Err(Error::Io(_))));
        assert!(!world.has_shown());
        world.check(&[], true, "not reserved");
    }

    #[test]
    fn dropped_group_is_removed_later_and_a_live_one_is_not() {
        let world = World::new();
        let c = world.changes();
        let mut group = Group::default();
        for e in ALL {
            e.add(&c, &mut group).unwrap();
        }
        assert!(matches!(c.recover_groups(), Err(Error::Busy)));
        drop(group);
        let settled = c.recover_groups().unwrap();
        // Nothing was made yet for the empty file.
        assert_eq!((settled.named, settled.removed), (0, 4));
        world.check(&[], true, "dropped");
    }

    #[test]
    fn list_stays_while_the_storage_is_away() {
        let world = World::new();
        let c = world.changes();
        let mut group = Group::default();
        A.add(&c, &mut group).unwrap();
        drop(group);
        let empty = TestDisk::with_push();
        let away = Changes::new(Store::new(&empty), &world.local, JOURNAL);
        away.recover_groups().unwrap_err();
        assert_eq!(world.list_count(), 1);
        c.recover_groups().unwrap();
        world.check(&[], true, "back again");
    }

    #[test]
    fn content_with_a_name_is_never_removed() {
        // The program stopped after the names, and then the list was damaged
        // in every possible place.
        let world = World::new();
        let c = world.changes();
        let mut group = Group::default();
        for e in [A, D, INNER] {
            e.add(&c, &mut group).unwrap();
        }
        let mut list = group.list.take().unwrap();
        c.prepare(&mut list, &group.members, || world.reserve())
            .unwrap();
        let mut results = vec![Ok(()), Ok(()), Ok(())];
        c.give_names(&group.members, &mut results);
        assert!(results.iter().all(Result::is_ok));
        drop(group);
        // Somebody has moved the file meanwhile, so its place is free.
        let moved = Entry { n: 50, ..A };
        world.disk.rename(&A.path(), &moved.path()).unwrap();
        let bytes = world.local.read(&list.path, MAX_LIST_LEN).unwrap();
        for at in 0..bytes.len() {
            for damaged in [bytes[at] ^ 1, 0] {
                let mut bytes = bytes.clone();
                bytes[at] = damaged;
                let _ = world.local.remove_file(&list.path);
                world.local.create(&list.path, &bytes).unwrap();
                c.recover_groups().unwrap();
                assert!(A.is_whole(&world.disk), "byte {at}");
                assert!(D.is_whole(&world.disk) && D.is_stored(&world.disk));
                assert!(INNER.is_whole(&world.disk) && INNER.is_stored(&world.disk));
            }
        }
    }

    #[test]
    fn list_is_read_as_far_as_it_was_written() {
        let world = World::new();
        let c = world.changes();
        let mut group = Group::default();
        for e in ALL {
            e.add(&c, &mut group).unwrap();
        }
        let mut list = group.list.take().unwrap();
        let naming: Vec<_> = group.members.iter().map(Member::naming).collect();
        let body: Vec<u8> = naming.iter().flat_map(Naming::write).collect();
        let body = [&(naming.len() as u32).to_be_bytes(), &body[..]].concat();
        let made_len = list.len as usize;
        c.note(&mut list, NAMING, &body).unwrap();
        let bytes = world.local.read(&list.path, MAX_LIST_LEN).unwrap();
        let made: Vec<_> = group.members.iter().map(|m| m.made.clone()).collect();
        assert_eq!(
            Found::read(&bytes),
            Found {
                made: made.clone(),
                naming: Some(naming),
                is_damaged: false
            }
        );
        for len in 0..bytes.len() {
            let found = Found::read(&bytes[..len]);
            let count = len.saturating_sub(MAGIC.len()) / MADE_RECORD_LEN;
            assert_eq!(found.made, made[..count.min(made.len())], "{len}");
            assert_eq!(found.naming, None, "{len}");
            assert_eq!(found.is_damaged, len > made_len, "{len}");
        }
        // A record that did not reach the disk, before others that did.
        let mut torn = bytes[..made_len].to_vec();
        torn[MAGIC.len() + MADE_RECORD_LEN..][..MADE_RECORD_LEN].fill(0);
        let found = Found::read(&torn);
        assert_eq!((found.made.len(), found.is_damaged), (1, false));
    }
}
