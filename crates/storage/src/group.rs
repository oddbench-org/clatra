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
//! 4. A list of what is given a name next. *Third flush*, on this device.
//! 5. The names are given, never in place of anything. *Fourth flush*, of the
//!    storage. Only now an entry is stored.
//!
//! A sync client can take a header away the moment it is written, so nothing
//! signed is written before its version is used up for sure.
//!
//! The list is for a power loss in the last step: names can be lost here that
//! have reached other devices. [`Changes::recover_groups`] gives them again.
//! It deletes nothing in the storage. A list can be old, for example from a
//! backup made during an import, and what it names in use since.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    io::{self, ErrorKind},
};

use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};

use crate::{
    change::{Changes, Claim, Place},
    disk::{Disk, NodeKind, none_failed_since},
    journal::Error,
    layout,
    store::{BlockFile, MAX_ENTRY_LEN, Names},
};

const MAGIC: &[u8; 16] = b"clatra-group-01\n";
pub(crate) const LIST_EXT: &str = ".clg";
/// A list of thousands of entries; nobody writes that many.
const MAX_LIST_LEN: u64 = 16 << 20;

/// New entries on their way into the storage. None of them is there before
/// [`Changes::store_group`]. What was written for a group that is dropped
/// stays without a name; a check of the storage finds it.
#[derive(Debug, Default)]
#[must_use]
pub struct Group {
    members: Vec<Member>,
    /// [`Disk::failed_flushes`] before anything of it was pushed.
    failed_before: usize,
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
        self.members.iter().any(|m| m.item.content == folder)
    }

    fn add(&mut self, place: &Place<'_>, content: Content, header: Vec<u8>, claim: Claim) {
        let item = Item {
            content,
            dir_id: place.dir_id,
            name: place.name.to_string(),
            hash: Sha256::digest(&header).into(),
        };
        self.members.push(Member {
            item,
            header,
            _claim: claim,
        });
    }
}

#[derive(Debug)]
struct Member {
    item: Item,
    header: Vec<u8>,
    _claim: Claim,
}

/// What is known of a new entry without its header.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Item {
    content: Content,
    dir_id: [u8; 16],
    name: String,
    /// Of the header.
    hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Content {
    /// The id and the length of all blocks; an empty file has none.
    Blocks([u8; 16], u64),
    /// Of a new directory, with its entries.
    Folder([u8; 16]),
}

impl Item {
    fn place(&self, current: Option<[u8; 32]>) -> Place<'_> {
        let (Content::Blocks(id, _) | Content::Folder(id)) = self.content;
        Place {
            dir_id: self.dir_id,
            name: &self.name,
            current,
            file_id: id,
        }
    }

    fn dir(&self) -> String {
        layout::directory_path(&self.dir_id)
    }

    /// As [`crate::Store`] names what it writes on the way to replacing a
    /// file. No two headers have the same hash.
    fn aside(&self) -> String {
        format!("{}/{}.tmp", self.dir(), HEXLOWER.encode(&self.hash[..8]))
    }

    /// Every folder where something was made for it, the root of the storage
    /// too.
    fn changed_dirs(&self) -> Vec<String> {
        let mut dirs = vec![self.dir()];
        let path = match &self.content {
            Content::Blocks(_, 0) => return dirs,
            Content::Blocks(id, _) => layout::blocks_path(id),
            Content::Folder(id) => layout::directory_path(id),
        };
        let ends = path.match_indices('/').map(|(i, _)| i);
        dirs.extend([0].into_iter().chain(ends).map(|end| path[..end].into()));
        dirs
    }
}

/// Only for the path and the length.
fn blocks(file_id: [u8; 16]) -> BlockFile {
    BlockFile {
        file_id,
        sealed_len: 0,
    }
}

fn encode_list<'a>(items: impl Iterator<Item = &'a Item>) -> Vec<u8> {
    let mut bytes = MAGIC.to_vec();
    for item in items {
        let (kind, id, len) = match item.content {
            Content::Blocks(id, len) => (0, id, len),
            Content::Folder(id) => (1, id, 0),
        };
        bytes.push(kind);
        bytes.extend([id, item.dir_id].concat());
        bytes.extend(item.hash);
        bytes.extend(len.to_be_bytes());
        // The name of an entry is not longer than 140 bytes.
        bytes.push(item.name.len() as u8);
        bytes.extend(item.name.as_bytes());
    }
    let sum = Sha256::digest(&bytes);
    bytes.extend(sum);
    bytes
}

/// `None` if it is damaged or was not written to its end.
fn decode_list(bytes: &[u8]) -> Option<Vec<Item>> {
    let (body, sum) = bytes.split_last_chunk::<32>()?;
    if *sum != *Sha256::digest(body) {
        return None;
    }
    let mut rest = body.strip_prefix(MAGIC)?;
    let mut items = Vec::new();
    while let Some((kind, after)) = rest.split_first() {
        let (id, after) = after.split_first_chunk()?;
        let (dir_id, after) = after.split_first_chunk()?;
        let (hash, after) = after.split_first_chunk()?;
        let (len, after) = after.split_first_chunk()?;
        let (name_len, after) = after.split_first()?;
        let (name, after) = after.split_at_checked((*name_len).into())?;
        let name = str::from_utf8(name).ok()?;
        items.push(Item {
            content: match kind {
                0 => Content::Blocks(*id, u64::from_be_bytes(*len)),
                1 => Content::Folder(*id),
                _ => return None,
            },
            dir_id: *dir_id,
            name: layout::is_name(name).then(|| name.to_string())?,
            hash: *hash,
        });
        rest = after;
    }
    Some(items)
}

/// Does `act` for those that have not failed. What is in a directory that
/// fails does so too: nothing would lead to it.
fn for_ready(
    items: &[&Item],
    results: &mut [Result<bool, Error>],
    mut act: impl FnMut(&Item) -> Result<bool, Error>,
) {
    let mut lost = BTreeSet::new();
    for (item, result) in items.iter().zip(results) {
        if result.is_ok() {
            *result = match lost.contains(&item.dir_id) {
                true => Err(io::Error::other("its directory could not be stored").into()),
                false => act(item),
            };
        }
        if let (Err(_), Content::Folder(id)) = (&result, item.content) {
            lost.insert(id);
        }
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
        let claim = self.claim_free(group, place)?;
        if self.stored_len(&blocks).map_err(Error::Io)? > 0 {
            return Err(Error::ExtraBlocks.into());
        }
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
        let made = make(&mut write).and_then(|header| {
            if len > 0 {
                self.store.push_blocks(&blocks).map_err(Error::Io)?;
            }
            Ok(header)
        });
        let content = Content::Blocks(place.file_id, len);
        if made.is_err() {
            self.remove_content(&content);
        }
        group.add(place, content, made?, claim);
        Ok(())
    }

    /// Makes the folder of a new directory for a group. Entries in it can be
    /// added after it, to this group or to a later one.
    pub fn add_directory(
        &self,
        group: &mut Group,
        place: &Place<'_>,
        dir_id: &[u8; 16],
        header: Vec<u8>,
    ) -> Result<(), Error> {
        let claim = self.claim_free(group, place)?;
        // The folder is the last thing it makes.
        self.store.create_directory_with(dir_id, Names::Later)?;
        group.add(place, Content::Folder(*dir_id), header, claim);
        Ok(())
    }

    fn claim_free(&self, group: &mut Group, place: &Place<'_>) -> Result<Claim, Error> {
        if group.is_empty() {
            group.failed_before = self.store.disk().failed_flushes();
        }
        if place.current.is_some() {
            return Err(Error::Changed);
        }
        let claim = self.claim(&[place], None)?;
        self.check(place)?;
        Ok(claim)
    }

    /// Stores the entries of a group, in the order in which they were added,
    /// and returns what became of each. After `Unclear` an entry may be there
    /// or not; after any other error it is not.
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
        if group.is_empty() {
            return Ok(Vec::new());
        }
        let members = &group.members;
        let stored = reserve().and_then(|()| {
            let (mut results, list) = self.prepare(&group)?;
            let items: Vec<_> = members.iter().map(|m| &m.item).collect();
            if let Err(e) = self.give_names(&items, &mut results, &|_| true) {
                self.store_again(members, &mut results, &e);
            }
            // It does no harm if this fails or comes back after a power loss.
            let _ = self.journal.disk.remove_file(&list);
            Ok(results)
        });
        // What is in a new directory before its folder.
        for (i, member) in members.iter().enumerate().rev() {
            match stored.as_ref().map(|results| &results[i]) {
                // Others can have it by now, under this name or another.
                Ok(Ok(_) | Err(Error::Unclear(_))) => {}
                Ok(Err(_)) | Err(_) => self.unmake(&member.item),
            }
        }
        Ok(stored?.into_iter().map(|r| r.map(drop)).collect())
    }

    /// Everything between the versions and the names. An error of one entry
    /// is in its result; the other thing returned is the path of the list.
    fn prepare(&self, group: &Group) -> Result<(Vec<Result<bool, Error>>, String), Error> {
        let (members, disk) = (&group.members, self.store.disk());
        let write = |member: &Member| {
            let aside = member.item.aside();
            disk.create(&aside, &member.header)?;
            disk.push(&aside)?;
            Ok(false)
        };
        let mut results: Vec<_> = members.iter().map(write).collect();
        // Each folder once, after all that is new in it. One that is gone
        // stops only what belongs there.
        let mut pushed = BTreeMap::new();
        for (member, result) in members.iter().zip(&mut results) {
            for dir in member.item.changed_dirs() {
                let push = |dir: &String| disk.push_dir(dir).map_err(|e| e.kind());
                let is_pushed = *pushed.entry(dir).or_insert_with_key(push);
                if let (Ok(_), Err(kind)) = (&result, is_pushed) {
                    *result = Err(Error::Io(kind.into()));
                }
            }
        }
        self.sync_pushed(group.failed_before)?;
        let items: Vec<_> = members.iter().map(|m| &m.item).collect();
        for_ready(&items, &mut results, |_| Ok(false));
        // Not earlier: what is in the list is taken for whole and flushed.
        let ready = items.iter().zip(&results).filter(|(_, r)| r.is_ok());
        let list = self.write_list(&encode_list(ready.map(|(item, _)| *item)))?;
        Ok((results, list))
    }

    fn write_list(&self, bytes: &[u8]) -> io::Result<String> {
        let local = &self.journal.disk;
        let path = self.journal.random_path(LIST_EXT)?;
        let written = local
            .create(&path, bytes)
            .and_then(|()| local.push_dir(&self.journal.dir))
            .and_then(|()| local.sync(&path));
        if written.is_err() {
            let _ = local.remove_file(&path);
        }
        written.map(|()| path)
    }

    /// Gives their names to those that have not failed, and flushes them. The
    /// results tell whether it was done now and not before. For `counts` see
    /// [`Changes::recover_groups`].
    fn give_names(
        &self,
        items: &[&Item],
        results: &mut [Result<bool, Error>],
        counts: &impl Fn(&[u8]) -> bool,
    ) -> io::Result<()> {
        let failed_before = self.store.disk().failed_flushes();
        for_ready(items, results, |item| self.give_name(item, counts));
        let named = items.iter().zip(results).filter(|(_, r)| r.is_ok());
        for dir in BTreeSet::from_iter(named.map(|(item, _)| item.dir())) {
            self.store.disk().push_dir(&dir)?;
        }
        self.sync_pushed(failed_before)
    }

    /// Makes sure of everything that was pushed to the storage since
    /// [`Disk::failed_flushes`] was `failed_before`. If it is more now, some
    /// of that can be lost although this flush succeeds.
    fn sync_pushed(&self, failed_before: usize) -> io::Result<()> {
        self.store.sync_pushed()?;
        none_failed_since(self.store.disk(), failed_before)
    }

    fn give_name(&self, item: &Item, counts: &impl Fn(&[u8]) -> bool) -> Result<bool, Error> {
        let disk = self.store.disk();
        self.check_content(item)?;
        if !self.has_name(item)? {
            let aside = item.aside();
            let header = disk.read(&aside, MAX_ENTRY_LEN)?;
            if *Sha256::digest(&header) != item.hash || !counts(&header) {
                return Err(Error::Changed);
            }
            let path = layout::entry_path(&item.dir_id, &item.name);
            // Something can still have arrived since: it is not replaced.
            let Err(e) = disk.rename_new(&aside, &path) else {
                return Ok(true);
            };
            match self.has_name(item) {
                Ok(true) => {}
                Ok(false) => return Err(Error::Io(e)),
                Err(Error::Changed) => return Err(Error::Changed),
                Err(_) => return Err(Error::Unclear(e)),
            }
        }
        // A sync client has brought it, and it may not be flushed.
        let path = layout::entry_path(&item.dir_id, &item.name);
        disk.push(&path).map_err(Error::Unclear)?;
        Ok(false)
    }

    /// Whether the header is at its place; `Changed` if something else is.
    fn has_name(&self, item: &Item) -> Result<bool, Error> {
        match self.current(&item.dir_id, &item.name) {
            Ok(None) => Ok(false),
            Ok(Some(hash)) if hash == item.hash => Ok(true),
            Ok(Some(_)) => Err(Error::Changed),
            // A folder, a link, or a file that is no header.
            Err(e) if matches!(e.kind(), ErrorKind::InvalidInput | ErrorKind::FileTooLarge) => {
                Err(Error::Changed)
            }
            Err(e) => Err(e.into()),
        }
    }

    fn check_content(&self, item: &Item) -> Result<(), Error> {
        match item.content {
            Content::Blocks(id, len) => match self.stored_len(&blocks(id))?.cmp(&len) {
                Ordering::Less => Err(Error::BlocksMissing),
                Ordering::Equal => Ok(()),
                Ordering::Greater => Err(Error::ExtraBlocks),
            },
            Content::Folder(id) => {
                self.store.disk().list(&layout::directory_path(&id))?;
                Ok(())
            }
        }
    }

    /// After the last flush has failed. Flushing again would not tell what was
    /// lost, so each header is stored once more, by itself.
    fn store_again(
        &self,
        members: &[Member],
        results: &mut [Result<bool, Error>],
        why: &io::Error,
    ) {
        let mut lost = BTreeSet::new();
        for (Member { item, header, .. }, result) in members.iter().zip(results) {
            let place = item.place(Some(item.hash));
            let is_safe = || !lost.contains(&item.dir_id) && self.replace(&place, header).is_ok();
            if result.is_ok() && !is_safe() {
                *result = Err(Error::Unclear(io::Error::new(why.kind(), why.to_string())));
                if let Content::Folder(id) = item.content {
                    lost.insert(id);
                }
            }
        }
    }

    /// Removes what this run has made for an entry that is surely not stored.
    /// A folder with files of others in it stays.
    fn unmake(&self, item: &Item) {
        // This first: then nobody can give it the name after the look.
        let _ = self.store.disk().remove_file(&item.aside());
        if matches!(self.has_name(item), Ok(false) | Err(Error::Changed)) {
            self.remove_content(&item.content);
        }
    }

    /// Without a flush: one that fails can take with it what was pushed for
    /// the rest of the group, and the next one would not tell.
    fn remove_content(&self, content: &Content) {
        let disk = self.store.disk();
        let _ = match content {
            Content::Blocks(id, _) => disk.remove_file(&layout::blocks_path(id)),
            Content::Folder(id) => disk.remove_dir(&layout::directory_path(id)),
        };
    }

    /// Gives the names that an interrupted group had yet to give, or that a
    /// power loss has taken back. Do it before anything else is changed. `Busy`
    /// while anything is being changed.
    ///
    /// `done` gets the entries of each list that have their names, before the
    /// list is removed. If the last flush fails, it gets those that were given
    /// one now, and then the error is returned.
    ///
    /// `counts` is asked about each header that has no name yet, as in
    /// [`Changes::recover`].
    ///
    /// Nobody was told that these entries are stored. So each gets one try,
    /// and if its place is taken, its content is not whole, it cannot be read
    /// or does not count, its temporary file stays for a check of the storage. After an
    /// error, also if it is unclear whether one has its name, the list stays:
    /// call it again, for example when the storage is connected.
    pub fn recover_groups<E: From<Error>>(
        &self,
        counts: impl Fn(&[u8]) -> bool,
        mut done: impl FnMut(Vec<Named>) -> Result<(), E>,
    ) -> Result<(), E> {
        let _claim = self.claim_all()?;
        let local = &self.journal.disk;
        for (file, kind) in local.list(&self.journal.dir).map_err(Error::Io)? {
            if kind != NodeKind::File || !file.ends_with(LIST_EXT) {
                continue;
            }
            let found = format!("{}/{file}", self.journal.dir);
            let (named, given) = self.name_again(&found, &counts)?;
            if given.is_ok() || !named.is_empty() {
                done(named)?;
            }
            given.map_err(Error::Io)?;
            let _ = local.remove_file(&found);
        }
        Ok(())
    }

    /// Gives the names of one list. The entries that have theirs, and whether
    /// that is flushed; if not, only those that were given one now.
    fn name_again(
        &self,
        list: &str,
        counts: &impl Fn(&[u8]) -> bool,
    ) -> Result<(Vec<Named>, io::Result<()>), Error> {
        // An error if the whole storage is gone, for example because the
        // drive is not connected.
        self.store.access_files()?;
        let local = &self.journal.disk;
        let bytes = local.read(list, MAX_LIST_LEN)?;
        // One that was not written to its end was not used either.
        let items = decode_list(&bytes).unwrap_or_default();
        // The program can have stopped before it was flushed, or because
        // that failed, and then another flush would not tell.
        let again = self.write_list(&bytes)?;
        let mut results: Vec<_> = items.iter().map(|_| Ok(false)).collect();
        let given = self.give_names(&items.iter().collect::<Vec<_>>(), &mut results, counts);
        let _ = local.remove_file(&again);
        let mut unclear = None;
        let mut named = Vec::new();
        for (item, result) in items.into_iter().zip(results) {
            let (is_new, is_flushed) = match result {
                Ok(is_new) => (is_new, given.is_ok()),
                // It can have its name, so it is told, and tried again.
                Err(Error::Unclear(e)) => {
                    unclear = Some(e);
                    (true, false)
                }
                Err(_) => continue,
            };
            if is_new || is_flushed {
                named.push(Named {
                    dir_id: item.dir_id,
                    name: item.name,
                    is_new,
                    is_flushed,
                });
            }
        }
        let given = given.and_then(|()| unclear.map_or(Ok(()), Err));
        Ok((named, given))
    }
}

/// An entry of an interrupted group that has its name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Named {
    pub dir_id: [u8; 16],
    pub name: String,
    /// It was given now, and not before.
    pub is_new: bool,
    /// Otherwise a power loss can still take the name away.
    pub is_flushed: bool,
}

#[cfg(test)]
impl<D: Disk, L: Disk> Changes<D, L> {
    /// [`Changes::recover_groups`], returning how many names were given now.
    pub(crate) fn count_recovered(&self) -> Result<usize, Error> {
        let mut count = 0;
        let counts = |_: &[u8]| true;
        self.recover_groups(counts, |named| {
            count += named.iter().filter(|one| one.is_new).count();
            Ok::<_, Error>(())
        })?;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use data_encoding::BASE64URL_NOPAD;

    use super::*;
    use crate::{
        Store,
        disk::Lock,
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

    const FOREIGN: &[u8] = b"header of another device";
    const NOT_FOUND: ErrorKind = ErrorKind::NotFound;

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

        fn add<D: Disk>(&self, c: &Changes<D, &TestDisk>, group: &mut Group) -> Result<(), Error> {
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

        fn blocks_path(&self) -> String {
            layout::blocks_path(&[self.n; 16])
        }

        /// Its temporary file.
        fn aside(&self) -> String {
            let hash = Sha256::digest(self.header());
            let dir = layout::directory_path(&self.dir_id);
            format!("{dir}/{}.tmp", HEXLOWER.encode(&hash[..8]))
        }

        fn is_stored(&self, disk: &TestDisk) -> bool {
            disk.read(&self.path(), 99)
                .is_ok_and(|h| h == self.header())
        }

        /// Everything the header needs.
        fn is_whole(&self, disk: &TestDisk) -> bool {
            let blocks = disk.read(&self.blocks_path(), 99).unwrap_or_default();
            let folder = layout::directory_path(&NEW_DIR);
            blocks == self.blocks.concat() && (*self != D || disk.list(&folder).is_ok())
        }
    }

    fn store_all<D: Disk>(
        c: &Changes<D, &TestDisk>,
        reserve: impl FnOnce() -> Result<(), Error>,
    ) -> Vec<Entry> {
        let mut group = Group::default();
        let added = ALL.map(|e| (e, e.add(c, &mut group).is_ok()));
        let results = c.store_group(group, reserve).unwrap_or_default();
        let added = added.into_iter().filter(|(_, is_added)| *is_added);
        let stored = added.zip(results).filter(|(_, r)| r.is_ok());
        stored.map(|((e, _), _)| e).collect()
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

        /// Stores all and returns those that are reported as stored.
        fn store(&self) -> Vec<Entry> {
            store_all(&self.changes(), || self.reserve())
        }

        /// A group that stopped just before the names.
        fn stop_before_names(&self) -> String {
            let c = self.changes();
            let mut group = Group::default();
            for e in ALL {
                e.add(&c, &mut group).unwrap();
            }
            self.reserve().unwrap();
            c.prepare(&group).unwrap().1
        }

        /// Whatever the list says, no content goes away.
        fn recover(&self) -> Result<usize, Error> {
            let look = || {
                let files = self.disk.files().into_iter();
                let mut contents: Vec<_> = files.map(|(_, content)| content).collect();
                contents.sort();
                let folder = self.disk.list(&layout::directory_path(&NEW_DIR));
                (contents, folder.is_ok())
            };
            let before = look();
            let named = self.changes().count_recovered();
            assert_eq!(look(), before, "the recovery has changed more than names");
            named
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
                let has_blocks = self.disk.len(&e.blocks_path()).is_ok();
                assert!(
                    is_stored || !is_clean || !has_blocks,
                    "{at}: blocks of {e:?} are left"
                );
            }
            let has_dir = D.is_stored(&self.disk);
            assert!(
                has_dir || !INNER.is_stored(&self.disk),
                "{at}: nothing leads to an entry"
            );
            let folder = layout::directory_path(&NEW_DIR);
            assert!(
                has_dir || !is_clean || self.disk.list(&folder).is_err(),
                "{at}: a folder is left"
            );
            let is_aside = |(path, _): &&(String, Vec<u8>)| path.ends_with(".tmp");
            let asides = files.iter().filter(is_aside).count();
            assert!(asides == 1 || !is_clean, "{at}: {files:?}");
            assert_eq!(self.list_count(), 0, "{at}: the list is left");
        }

        fn is_any_stored(&self) -> bool {
            ALL.iter().any(|e| e.is_stored(&self.disk))
        }

        fn is_all_stored(&self) -> bool {
            ALL.iter().all(|e| e.is_stored(&self.disk))
        }

        fn pick(&self, is_local: bool) -> &TestDisk {
            match is_local {
                true => &self.local,
                false => &self.disk,
            }
        }
    }

    fn has_power(disk: &TestDisk) -> bool {
        disk.len("no file").unwrap_err().kind() == NOT_FOUND
    }

    #[test]
    fn stores_everything_with_four_flushes() {
        let world = World::new();
        let before = (world.disk.syncs(), world.local.syncs());
        assert!(world.changes().can_group().unwrap());
        assert_eq!(world.store(), ALL);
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
            assert!(world.is_all_stored());
        }
        assert_eq!(world.recover().unwrap(), 0);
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

    /// Stops at every step of a group, by a power loss or only the program,
    /// and recovers.
    fn stop_everywhere(is_local: bool, seed: Option<u64>) {
        let mut named = 0;
        for step in 0..LIMIT {
            let world = World::new();
            world.pick(is_local).fail_after(step, Fault::PowerLoss);
            let reported = world.store();
            if has_power(&world.disk) {
                assert!(step > 6 && reported == ALL, "{step}");
                assert!(named > 0 || is_local, "never anything to recover");
                return;
            }
            let at = format!("local {is_local}, seed {seed:?}, step {step}");
            let (was_shown, was_named) = (world.has_shown(), world.is_any_stored());
            match seed {
                Some(seed) => {
                    world.disk.restart(seed);
                    world.local.restart(seed + 100);
                }
                None => {
                    world.disk.resume();
                    world.local.resume();
                }
            }
            let used = world.local.read(USED, 9).unwrap_or_default();
            assert!(!was_shown || used == b"used", "{at}: shown, not reserved");
            named += world.recover().unwrap();
            world.check(&reported, false, &at);
            // Another device can have seen those with names, so all of them
            // have theirs in the end.
            assert!(!was_named || world.is_all_stored(), "{at}");
            assert_eq!(world.recover().unwrap(), 0, "{at}");
            // What the recovery did is on the disk too.
            if let Some(seed) = seed {
                let is_stored = world.is_all_stored();
                world.disk.restart(seed + 200);
                world.local.restart(seed + 300);
                world.recover().unwrap();
                world.check(&reported, false, &at);
                assert_eq!(world.is_all_stored(), is_stored, "{at}");
            }
        }
        panic!("it never ends");
    }

    #[test]
    fn power_loss_at_every_step() {
        for seed in 0..SEEDS {
            stop_everywhere(false, Some(seed));
            stop_everywhere(true, Some(seed));
        }
    }

    #[test]
    fn stopped_program_at_every_step() {
        stop_everywhere(false, None);
        stop_everywhere(true, None);
    }

    #[test]
    fn failure_of_any_step_is_told_and_leaves_nothing() {
        for is_local in [false, true] {
            for step in 0..LIMIT {
                let world = World::new();
                world.pick(is_local).fail_after(step, Fault::Once);
                let reported = world.store();
                if world.pick(is_local).resume() {
                    break;
                }
                let at = format!("local {is_local}, step {step}");
                for e in ALL {
                    let is_stored = e.is_stored(&world.disk);
                    assert_eq!(is_stored, reported.contains(&e), "{at}: {e:?}");
                }
                world.recover().unwrap();
                world.check(&reported, true, &at);
                // What was reported also survives a power loss right after.
                for seed in 0..SEEDS {
                    world.disk.restart(seed);
                    world.local.restart(seed);
                    world.recover().unwrap();
                    world.check(&reported, false, &at);
                }
            }
        }
    }

    /// Stops the program at a step of the group, on one of the disks, and
    /// then the recovery at each of its steps. `false` if the group was over.
    fn interrupt_recovery(step: usize, on_local: bool, fault: Fault) -> bool {
        for inner_local in [false, true] {
            for inner in 0..LIMIT {
                let world = World::new();
                world.pick(on_local).fail_after(step, Fault::PowerLoss);
                let reported = world.store();
                if has_power(&world.disk) {
                    return false;
                }
                let was_named = world.is_any_stored();
                world.disk.resume();
                world.local.resume();
                let broken = world.pick(inner_local);
                broken.fail_after(inner, fault);
                let first = world.changes().count_recovered();
                let is_through = match fault {
                    Fault::PowerLoss => has_power(broken),
                    _ => broken.resume(),
                };
                if fault == Fault::PowerLoss {
                    world.disk.restart((step * 31 + inner) as u64);
                    world.local.restart((step * 17 + inner) as u64);
                }
                let at = format!(
                    "step {step}, local {on_local}, {fault:?} at {inner}, local {inner_local}"
                );
                // What it has told is true.
                let stored = ALL.iter().filter(|e| e.is_stored(&world.disk)).count();
                assert!(first.is_err() || first.unwrap() <= stored, "{at}");
                world.recover().unwrap();
                world.check(&reported, false, &at);
                if is_through {
                    assert!(!was_named || world.is_all_stored(), "{at}");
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
                assert!((7..LIMIT).contains(&steps.count()));
            }
        }
    }

    /// The local data comes back from a backup made during an import, which
    /// went on and was reported as done.
    #[test]
    fn old_list_changes_nothing() {
        type Act = fn(&TestDisk);
        let since: [Act; 5] = [
            |_| {},
            |disk| disk.rename(&A.path(), &format!("{}2", A.path())).unwrap(),
            |disk| {
                disk.remove_file(&A.path()).unwrap();
                disk.create(&A.path(), FOREIGN).unwrap();
            },
            |disk| {
                disk.remove_file(&A.path()).unwrap();
                disk.remove_file(&A.blocks_path()).unwrap();
            },
            // An empty file has no blocks that could be missed.
            |disk| disk.remove_file(&EMPTY.path()).unwrap(),
        ];
        for act in since {
            let world = World::new();
            let list = world.stop_before_names();
            let backup = world.local.read(&list, MAX_LIST_LEN).unwrap();
            assert_eq!(world.recover().unwrap(), ALL.len());
            assert!(world.is_all_stored());
            act(&world.disk);
            let before = world.disk.files();
            for len in 0..=backup.len() {
                world.local.create(&list, &backup[..len]).unwrap();
                assert_eq!(world.recover().unwrap(), 0);
                assert_eq!(world.disk.files(), before);
                assert_eq!(world.list_count(), 0);
            }
        }
    }

    #[test]
    fn list_is_read_whole_or_not_at_all() {
        let items = ALL.map(|e| Item {
            content: match e {
                D => Content::Folder(NEW_DIR),
                e => Content::Blocks([e.n; 16], e.blocks.concat().len() as u64),
            },
            dir_id: e.dir_id,
            name: e.name(),
            hash: Sha256::digest(e.header()).into(),
        });
        let bytes = encode_list(items.iter());
        assert_eq!(decode_list(&bytes).unwrap(), items);
        for at in 0..bytes.len() {
            assert_eq!(decode_list(&bytes[..at]), None, "cut at {at}");
            let mut damaged = bytes.clone();
            damaged[at] ^= 1;
            assert_eq!(decode_list(&damaged), None, "damaged at {at}");
        }
    }

    /// What could not be flushed can still be read, and a recovery would take
    /// it for whole.
    #[test]
    fn only_what_is_flushed_is_in_the_list() {
        let mut partly = 0;
        for step in 0..LIMIT {
            let world = World::new();
            let c = world.changes();
            let mut group = Group::default();
            for e in ALL {
                e.add(&c, &mut group).unwrap();
            }
            world.disk.fail_after(step, Fault::Once);
            let prepared = c.prepare(&group);
            if world.disk.resume() {
                assert!(partly > 0);
                return;
            }
            let Ok((results, list)) = prepared else {
                continue;
            };
            let listed = decode_list(&world.local.read(&list, MAX_LIST_LEN).unwrap()).unwrap();
            let ready = group
                .members
                .iter()
                .zip(&results)
                .filter(|(_, r)| r.is_ok());
            let ready: Vec<_> = ready.map(|(m, _)| m.item.clone()).collect();
            assert!(ready.len() < ALL.len(), "step {step}");
            assert_eq!(listed, ready, "step {step}");
            partly += 1;
        }
        panic!("it never ends");
    }

    /// Something is at a place, from before or in the last moment.
    fn take(world: &World, e: Entry, content: &[u8], is_late: bool) {
        match is_late {
            true => world.disk.arrives_late(&e.path(), content),
            false => world.disk.create(&e.path(), content).unwrap(),
        }
    }

    #[test]
    fn taken_place_is_left_alone_and_the_others_are_stored() {
        for (is_late, taken) in [false, true].into_iter().flat_map(|l| ALL.map(|e| (l, e))) {
            let at = format!("{taken:?}, late {is_late}");
            let is_lost = |e: Entry| e == taken || (taken == D && e == INNER);
            let expected: Vec<_> = ALL.into_iter().filter(|e| !is_lost(*e)).collect();

            let world = World::new();
            let c = world.changes();
            let mut group = Group::default();
            for e in ALL {
                e.add(&c, &mut group).unwrap();
            }
            take(&world, taken, FOREIGN, is_late);
            let results = c.store_group(group, || world.reserve()).unwrap();
            for (e, result) in ALL.into_iter().zip(&results) {
                match result {
                    Ok(()) => assert!(!is_lost(e), "{at}: {e:?}"),
                    Err(Error::Changed) => assert_eq!(e, taken, "{at}"),
                    Err(_) => assert!(e == INNER && taken == D, "{at}: {e:?}"),
                }
            }
            assert_eq!(world.disk.read(&taken.path(), 99).unwrap(), FOREIGN);
            world.check(&expected, true, &at);

            let world = World::new();
            world.stop_before_names();
            take(&world, taken, FOREIGN, is_late);
            let named = world.changes().count_recovered().unwrap();
            assert_eq!(named, expected.len(), "{at}");
            assert_eq!(world.disk.read(&taken.path(), 99).unwrap(), FOREIGN);
            world.check(&expected, false, &at);
            // It stays for a check of the storage.
            assert_eq!(world.disk.read(&taken.aside(), 99).unwrap(), taken.header());
        }
    }

    #[test]
    fn odd_thing_at_a_place_stops_only_that_entry() {
        let put = |disk: &TestDisk, is_folder| match is_folder {
            true => disk.create_dir(&A.path()).unwrap(),
            false => {
                let large = vec![1; MAX_ENTRY_LEN as usize + 1];
                disk.create(&A.path(), &large).unwrap();
            }
        };
        let others = [EMPTY, D, INNER, LAST];
        for is_folder in [true, false] {
            let world = World::new();
            world.stop_before_names();
            put(&world.disk, is_folder);
            assert_eq!(world.recover().unwrap(), 4);
            world.check(&others, false, "recovered");

            let world = World::new();
            let c = world.changes();
            let mut group = Group::default();
            for e in ALL {
                e.add(&c, &mut group).unwrap();
            }
            put(&world.disk, is_folder);
            let results = c.store_group(group, || world.reserve()).unwrap();
            assert!(matches!(results[0], Err(Error::Changed)));
            assert!(results[1..].iter().all(Result::is_ok));
            world.check(&others, true, "stored");
        }
    }

    /// A sync client had taken a header away before the power went, and now
    /// brings it back. It is not flushed.
    #[test]
    fn own_header_that_is_brought_back_is_stored() {
        for (is_late, e) in [false, true].into_iter().flat_map(|l| ALL.map(|e| (l, e))) {
            for seed in 0..SEEDS {
                let world = World::new();
                world.stop_before_names();
                take(&world, e, &e.header(), is_late);
                assert_eq!(world.changes().count_recovered().unwrap(), 4);
                world.disk.restart(seed);
                world.check(&ALL, false, &format!("{e:?}, late {is_late}, seed {seed}"));
            }
        }
    }

    #[test]
    fn header_without_its_content_gets_no_name() {
        type Act = fn(&TestDisk);
        let acts: [(Act, &[Entry]); 5] = [
            (
                |disk| disk.remove_file(&LAST.blocks_path()).unwrap(),
                &[LAST],
            ),
            (
                |disk| disk.set_len(&LAST.blocks_path(), 3).unwrap(),
                &[LAST],
            ),
            (
                |disk| disk.set_len(&LAST.blocks_path(), 5).unwrap(),
                &[LAST],
            ),
            (|disk| disk.write_at(&A.aside(), 0, b"S").unwrap(), &[A]),
            (
                |disk| {
                    let folder = layout::directory_path(&NEW_DIR);
                    let _ = disk.remove_file(&INNER.aside());
                    disk.remove_dir(&folder).unwrap();
                },
                &[D, INNER],
            ),
        ];
        for (i, (act, lost)) in acts.into_iter().enumerate() {
            let world = World::new();
            world.stop_before_names();
            act(&world.disk);
            assert_eq!(world.recover().unwrap(), ALL.len() - lost.len());
            assert!(lost.iter().all(|e| !e.is_stored(&world.disk)));
            // The same before the names of a group that goes on.
            if i == 3 {
                continue;
            }
            let world = World::new();
            let c = world.changes();
            let mut group = Group::default();
            for e in ALL {
                e.add(&c, &mut group).unwrap();
            }
            act(&world.disk);
            let results = c.store_group(group, || world.reserve()).unwrap();
            for (e, result) in ALL.iter().zip(results) {
                assert_eq!(result.is_err(), lost.contains(e), "{i}: {e:?}");
                assert_eq!(e.is_stored(&world.disk), !lost.contains(e));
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
        assert!(world.disk.len(&EMPTY.blocks_path()).is_err());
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
        let again = A.add(&c, &mut Group::default());
        assert!(matches!(again, Err(Error::Changed)));
    }

    #[test]
    fn missing_folder_stops_only_what_belongs_there() {
        let world = World::new();
        let c = world.changes();
        let mut group = Group::default();
        for e in ALL {
            e.add(&c, &mut group).unwrap();
        }
        let path = LAST.blocks_path();
        world.disk.remove_file(&path).unwrap();
        let (folder, _) = path.rsplit_once('/').unwrap();
        world.disk.remove_dir(folder).unwrap();
        let results = c.store_group(group, || world.reserve()).unwrap();
        let is_stored: Vec<_> = results.iter().map(Result::is_ok).collect();
        assert_eq!(is_stored, [true, true, true, true, false]);
        world.check(&[A, EMPTY, D, INNER], true, "stored");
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

    /// Every try of a recovery fails, and the lists do not become more.
    #[test]
    fn failed_recovery_leaves_one_list() {
        for is_local in [false, true] {
            let mut failures = 0;
            for step in 0..LIMIT {
                let world = World::new();
                world.stop_before_names();
                for _ in 0..3 {
                    world.pick(is_local).fail_after(step, Fault::Once);
                    if world.changes().count_recovered().is_err() {
                        failures += 1;
                        assert_eq!(world.list_count(), 1, "local {is_local}, step {step}");
                    }
                    if world.pick(is_local).resume() {
                        break;
                    }
                }
                assert!(world.list_count() <= 1, "local {is_local}, step {step}");
                world.recover().unwrap();
                assert_eq!(world.list_count(), 0);
            }
            assert!(failures > 1);
        }
    }

    #[test]
    fn list_waits_for_the_storage_and_for_live_groups() {
        let world = World::new();
        world.stop_before_names();
        let empty = TestDisk::with_push();
        let away = Changes::new(Store::new(&empty), &world.local, JOURNAL);
        away.count_recovered().unwrap_err();
        assert_eq!(world.list_count(), 1);
        let c = world.changes();
        let mut group = Group::default();
        let other = Entry { n: 60, ..A };
        other.add(&c, &mut group).unwrap();
        assert!(matches!(c.count_recovered(), Err(Error::Busy)));
        drop(group);
        assert_eq!(c.count_recovered().unwrap(), ALL.len());
        world.check(&ALL, false, "back again");
    }

    type Meddle<'a> = Box<dyn FnMut(&TestDisk) + 'a>;

    /// Does something to the disk just before one of its operations.
    struct Meddler<'a> {
        disk: &'a TestDisk,
        left: Cell<Option<usize>>,
        act: RefCell<Meddle<'a>>,
    }

    impl Meddler<'_> {
        fn step(&self) -> &TestDisk {
            match self.left.get() {
                Some(0) => {
                    self.left.set(None);
                    (self.act.borrow_mut())(self.disk);
                }
                left => self.left.set(left.map(|n| n - 1)),
            }
            self.disk
        }
    }

    impl Disk for Meddler<'_> {
        fn read(&self, path: &str, limit: u64) -> io::Result<Vec<u8>> {
            self.step().read(path, limit)
        }
        fn read_at(&self, path: &str, offset: u64, len: usize) -> io::Result<Vec<u8>> {
            self.step().read_at(path, offset, len)
        }
        fn len(&self, path: &str) -> io::Result<u64> {
            self.step().len(path)
        }
        fn list(&self, dir: &str) -> io::Result<Vec<(String, NodeKind)>> {
            self.step().list(dir)
        }
        fn create_dir(&self, path: &str) -> io::Result<()> {
            self.step().create_dir(path)
        }
        fn create(&self, path: &str, content: &[u8]) -> io::Result<()> {
            self.step().create(path, content)
        }
        fn write_at(&self, path: &str, offset: u64, bytes: &[u8]) -> io::Result<()> {
            self.step().write_at(path, offset, bytes)
        }
        fn set_len(&self, path: &str, len: u64) -> io::Result<()> {
            self.step().set_len(path, len)
        }
        fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            self.step().rename(from, to)
        }
        fn rename_new(&self, from: &str, to: &str) -> io::Result<()> {
            self.step().rename_new(from, to)
        }
        fn remove_file(&self, path: &str) -> io::Result<()> {
            self.step().remove_file(path)
        }
        fn remove_dir(&self, path: &str) -> io::Result<()> {
            self.step().remove_dir(path)
        }
        fn sync(&self, path: &str) -> io::Result<()> {
            self.step().sync(path)
        }
        fn sync_dir(&self, path: &str) -> io::Result<()> {
            self.step().sync_dir(path)
        }
        fn push(&self, path: &str) -> io::Result<()> {
            self.step().push(path)
        }
        fn push_dir(&self, path: &str) -> io::Result<()> {
            self.step().push_dir(path)
        }
        fn can_push(&self) -> io::Result<bool> {
            self.disk.can_push()
        }
        fn failed_flushes(&self) -> usize {
            self.disk.failed_flushes()
        }
        fn failed_reads(&self) -> usize {
            self.disk.failed_reads()
        }
        fn lock(&self, path: &str) -> io::Result<Lock> {
            self.disk.lock(path)
        }
    }

    /// Something else on the drive is flushed in between, that fails, and
    /// nobody tells the group.
    #[test]
    fn hidden_failure_of_another_flush_makes_no_false_report() {
        for step in 0..LIMIT {
            let world = World::new();
            let meddler = Meddler {
                disk: &world.disk,
                left: Cell::new(Some(step)),
                act: RefCell::new(Box::new(|_| {
                    world.local.fail_after(0, Fault::Once);
                    world.local.sync_dir("").unwrap_err();
                })),
            };
            let c = Changes::new(Store::new(&meddler), &world.local, JOURNAL);
            let reported = store_all(&c, || world.reserve());
            let is_over = meddler.left.get().is_some();
            for seed in 0..SEEDS {
                world.disk.restart(seed);
                world.local.restart(seed);
                world.recover().unwrap();
                world.check(&reported, false, &format!("step {step}, seed {seed}"));
            }
            if is_over {
                assert!(step > 30 && reported == ALL);
                return;
            }
        }
        panic!("it never ends");
    }

    #[test]
    fn failure_before_a_group_is_none_of_its_business() {
        let world = World::new();
        world.local.fail_after(0, Fault::Once);
        world.local.sync_dir("").unwrap_err();
        world.disk.fail_after(0, Fault::Once);
        world.disk.sync_dir("").unwrap_err();
        assert_eq!(world.store(), ALL);
        world.check(&ALL, true, "stored");
    }

    /// A header has its name for a moment before the last flush, and that can
    /// fail. By then another device can have moved the entry.
    #[test]
    fn content_of_a_header_that_others_have_is_not_removed() {
        let e = A;
        for is_moved in [true, false] {
            let moved = format!("{}-moved", e.path());
            let mut acted = 0;
            for first in 0..60 {
                for second in 0..LIMIT {
                    let world = World::new();
                    world.disk.fail_after(first, Fault::Once);
                    let has_acted = Cell::new(false);
                    let meddler = Meddler {
                        disk: &world.disk,
                        left: Cell::new(Some(second)),
                        act: RefCell::new(Box::new(|disk| {
                            // The fault is for the program and not for others.
                            let is_waiting = disk.resume();
                            has_acted.set(match is_moved {
                                true => disk.rename(&e.path(), &moved).is_ok(),
                                false => disk.rename_new(&e.aside(), &e.path()).is_ok(),
                            });
                            if is_waiting {
                                disk.fail_after(0, Fault::Once);
                            }
                        })),
                    };
                    let c = Changes::new(Store::new(&meddler), &world.local, JOURNAL);
                    store_all(&c, || world.reserve());
                    if meddler.left.get().is_some() {
                        break;
                    }
                    acted += usize::from(has_acted.get());
                    let is_there = world.disk.len(&moved).is_ok() || e.is_stored(&world.disk);
                    assert!(
                        !is_there || e.is_whole(&world.disk),
                        "{e:?}, {first}, {second}"
                    );
                }
            }
            assert!(acted > 0);
        }
    }

    /// For example the last flush, and then storing a header again by itself.
    #[test]
    fn two_failures_do_not_make_a_false_report() {
        let mut partly = 0;
        for first in 0..LIMIT {
            for second in first..LIMIT {
                let world = World::new();
                world.disk.fail_after(first, Fault::Once);
                let has_acted = Cell::new(false);
                let meddler = Meddler {
                    disk: &world.disk,
                    left: Cell::new(Some(second)),
                    act: RefCell::new(Box::new(|disk| {
                        // Not while the first is still to come.
                        has_acted.set(!disk.resume());
                        disk.fail_after(0, Fault::Once);
                    })),
                };
                let c = Changes::new(Store::new(&meddler), &world.local, JOURNAL);
                let reported = store_all(&c, || world.reserve());
                let is_over = meddler.left.get().is_some();
                world.disk.restart((first * 31 + second) as u64);
                world.local.restart(second as u64);
                world.recover().unwrap();
                let at = format!("steps {first} and {second}");
                world.check(&reported, false, &at);
                assert!(!reported.contains(&INNER) || reported.contains(&D), "{at}");
                partly += usize::from(has_acted.get() && !reported.is_empty());
                if is_over {
                    break;
                }
            }
            let world = World::new();
            world.disk.fail_after(first, Fault::Once);
            let _ = world.store();
            if world.disk.resume() {
                assert!(partly > 0);
                return;
            }
        }
        panic!("it never ends");
    }

    /// A sync client meddles once, at every step of a group and of a recovery.
    #[test]
    fn sync_client_that_meddles_loses_nothing() {
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Act {
            Put,
            Replace,
            TakeTemporary,
            RenameTemporary,
            BringOurs,
            Delete,
        }
        // Returns whether it could. At most steps nothing is there yet.
        let meddle = |disk: &TestDisk, act: Act, e: Entry| {
            let is_shown = ALL.iter().any(|e| disk.len(&e.aside()).is_ok());
            let done = match act {
                Act::Put => disk.create(&e.path(), FOREIGN),
                Act::Replace => {
                    let _ = disk.remove_file(&e.path());
                    disk.create(&e.path(), FOREIGN)
                }
                Act::TakeTemporary => disk.remove_file(&e.aside()),
                Act::RenameTemporary => disk.rename(&e.aside(), &format!("{} (2)", e.aside())),
                Act::BringOurs if is_shown => disk.create(&e.path(), &e.header()),
                Act::BringOurs => Ok(()),
                Act::Delete => disk.remove_file(&e.path()),
            };
            done.is_ok()
        };
        let acts = [
            Act::Put,
            Act::Replace,
            Act::TakeTemporary,
            Act::RenameTemporary,
            Act::BringOurs,
            Act::Delete,
        ];
        let cases = acts.into_iter().flat_map(|act| ALL.map(|e| (act, e)));
        for ((act, target), is_recovery) in cases.flat_map(|c| [(c, false), (c, true)]) {
            for step in 0..LIMIT {
                let world = World::new();
                let at = format!("{act:?} {target:?}, recovery {is_recovery}, step {step}");
                if is_recovery {
                    world.stop_before_names();
                }
                let has_acted = Cell::new(false);
                let meddler = Meddler {
                    disk: &world.disk,
                    left: Cell::new(Some(step)),
                    act: RefCell::new(Box::new(|disk| has_acted.set(meddle(disk, act, target)))),
                };
                let c = Changes::new(Store::new(&meddler), &world.local, JOURNAL);
                let mut reported = Vec::new();
                if is_recovery {
                    c.count_recovered().unwrap();
                } else {
                    reported = store_all(&c, || world.reserve());
                }
                let is_over = meddler.left.get().is_some();
                if act == Act::Replace && has_acted.get() {
                    // It can only be gone with its folder.
                    let now = world.disk.read(&target.path(), 99);
                    assert_eq!(now.unwrap(), FOREIGN, "{at}");
                }
                // What was deleted or replaced after it was stored is gone.
                if matches!(act, Act::Delete | Act::Replace) {
                    reported.retain(|e| *e != target && (target != D || *e != INNER));
                }
                for e in ALL {
                    let is_stored = e.is_stored(&world.disk);
                    assert!(is_stored || !reported.contains(&e), "{at}: {e:?} is gone");
                    assert!(!is_stored || e.is_whole(&world.disk), "{at}: {e:?}");
                }
                for foreign in &world.foreign {
                    assert!(world.disk.files().contains(foreign), "{at}");
                }
                if is_over {
                    break;
                }
            }
        }
    }
}
