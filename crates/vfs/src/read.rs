//! Directories and the content of files.

use std::io::{self, ErrorKind};

use clatra_core::{
    access::Access,
    blocks::BLOCK_SIZE,
    entry::{
        EntryFile, EntryKind, EntryMeta, check_directory, open_entry, open_entry_of_former_member,
    },
    file::File,
    memory::{Acceptance, Alarm, Cause},
    names::{encrypt_existing_name, shorten},
    people::Id,
    types::FormatError,
};
use clatra_storage::{BlockFile, Store, disk::Disk};
use sha2::{Digest, Sha256};

use crate::{
    Error, Fingerprint, Notice, Place, Storage, access::name_in, state::Ignorable,
    write::sealed_len,
};

/// A directory and the way to it.
#[derive(Clone, Debug)]
pub struct Dir {
    /// Ids from the root to this directory.
    pub(crate) ids: Vec<[u8; 16]>,
    /// Who has signed the entries on the way, each with the hash of its header.
    pub(crate) signed: Vec<(Id, [u8; 32])>,
}

impl PartialEq for Dir {
    fn eq(&self, other: &Dir) -> bool {
        self.ids == other.ids
    }
}

impl Eq for Dir {}

impl Dir {
    /// Of which only this is known.
    pub(crate) fn of(ids: Vec<[u8; 16]>) -> Dir {
        let signed = Vec::new();
        Dir { ids, signed }
    }

    /// Of the directory itself. The same one is never found at two paths.
    pub fn id(&self) -> &[u8; 16] {
        self.ids.last().expect("at least the root")
    }
}

/// A verified entry.
#[derive(Clone, Debug)]
pub struct Item {
    pub name: String,
    pub meta: EntryMeta,
    /// The name was seen with a newer entry that is gone now. Usually another
    /// device did not know about it; it can also be an old file put back. Set
    /// only the first time, see [`Notice::Reused`].
    pub is_reused: bool,
    pub(crate) disk_name: String,
    pub(crate) entry: EntryFile,
    /// Of the header file.
    pub(crate) hash: [u8; 32],
}

impl Item {
    /// Name of the header file without extension.
    pub fn disk_name(&self) -> &str {
        &self.disk_name
    }

    /// The full encrypted name it was found under, which it keeps. It is not
    /// made again from `name`.
    pub(crate) fn enc_name(&self) -> &str {
        self.entry.full_name(&self.disk_name)
    }

    pub fn version(&self) -> u64 {
        self.entry.header.version
    }

    /// The id of the member who signed it.
    pub fn signer(&self) -> &[u8; 32] {
        &self.entry.header.signer
    }

    /// The hash of the header file as it is in the storage. The header
    /// signs the content, so this names one version of the entry.
    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }
}

/// An entry that is not used because of [`Why::Alarm`], for a human to look
/// at before [`Storage::accept`].
#[derive(Debug)]
pub struct Refused {
    /// As it is in the storage. Its content can be read like any other.
    pub item: Item,
    /// Every rule it breaks; the first is why it is refused. Say each as it
    /// is: the causes differ in what accepting means.
    pub causes: Vec<Cause>,
    /// The highest version this device has seen under this name, 0 if none.
    pub version_at_place: u64,
    /// What accepting it takes: the strictest of what the causes need.
    /// [`Storage::accept`] refuses `Never`; the consent for a possible
    /// rollback is for the application to get.
    pub acceptance: Acceptance,
}

/// Something in a directory that is not shown as an entry.
#[derive(Debug)]
pub struct Problem {
    /// Name without extension, or the path of a foreign file.
    pub disk_name: String,
    /// If it could be decrypted.
    pub name: Option<String>,
    pub why: Why,
    /// Of the header file, if it could be read.
    pub(crate) hash: Option<[u8; 32]>,
    /// A human has decided to ignore exactly this version, see
    /// [`Storage::ignore`]. It is refused as before.
    pub is_ignored: bool,
}

#[derive(Debug)]
pub enum Why {
    /// `Rollback` or `Conflict`; or `Leftover` if the newer entry of the file
    /// is not where it was seen.
    Alarm(Alarm),
    /// Damaged or forged.
    Invalid(FormatError),
    /// See [`Error::NewerConfig`].
    NewerConfig,
    /// See [`Error::NoKey`].
    NoKey {
        by: Option<Fingerprint>,
    },
    /// See [`Error::FormerMember`]. `is_known` if this device had accepted exactly
    /// this entry before. That says when it was here, and not that it was made
    /// before its signer lost the right: this device can have heard of that late.
    /// See [`Storage::sign_again`].
    FormerMember {
        is_known: bool,
    },
    Io(std::io::Error),
    /// Not a file of the format, for example a copy made by a sync client.
    Foreign,
    /// The directory itself is not here yet.
    NotHere,
}

#[derive(Debug, Default)]
pub struct Listing {
    /// Sorted by name.
    pub items: Vec<Item>,
    pub problems: Vec<Problem>,
}

/// A file opened for reading.
pub struct Content {
    pub(crate) file: File,
    pub(crate) blocks: BlockFile,
    pub(crate) plain_len: u64,
}

impl Content {
    pub fn size(&self) -> u64 {
        self.file.size()
    }
}

/// Reads sealed blocks of a content stream of `plain_len` bytes.
pub(crate) fn fetch<D: Disk>(
    store: &Store<D>,
    blocks: BlockFile,
    plain_len: u64,
) -> impl Fn(u64) -> Result<Vec<u8>, Error> {
    let overhead = blocks.sealed_len as usize - BLOCK_SIZE;
    move |index| {
        let rest = plain_len - index * BLOCK_SIZE as u64;
        let len = rest.min(BLOCK_SIZE as u64) as usize + overhead;
        let block = store.read_block(&blocks, index, len);
        block.map_err(|e| match e.kind() {
            ErrorKind::NotFound | ErrorKind::UnexpectedEof => Error::BlocksMissing,
            _ => Error::Io(e),
        })
    }
}

/// A stored block that does not fit is the only cause of this error here.
pub(crate) fn mismatch(e: Error) -> Error {
    match e {
        Error::Format(FormatError::AuthFailed) => Error::BlockMismatch,
        e => e,
    }
}

/// The name of the header file, without extension, for a full encrypted name.
pub(crate) fn on_disk(enc_name: &str) -> String {
    shorten(enc_name).unwrap_or_else(|| enc_name.into())
}

/// For an entry that was asked for by its name.
pub(crate) fn unusable(e: Error) -> Error {
    match e {
        Error::Format(e) => Error::Unusable(e),
        e => e,
    }
}

/// An entry that was read and checked, but not yet compared with the memory.
pub(crate) type Found = (EntryFile, String, EntryMeta, [u8; 32]);

impl<D: Disk, L: Disk> Storage<D, L> {
    pub fn root(&self) -> Dir {
        Dir::of(vec![*self.id()])
    }

    /// Whether the folder of a directory is here. It can arrive after what leads to
    /// it, and before that nothing can be stored in it.
    pub fn is_here(&self, dir: &Dir) -> Result<bool, Error> {
        match self.changes.store().entries(dir.id()) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            found => Ok(found.map(|_| true)?),
        }
    }

    /// Reads a directory and remembers what was seen.
    pub fn list(&mut self, dir: &Dir) -> Result<Listing, Error> {
        let mut listing = Listing::default();
        let found = match self.changes.store().entries(dir.id()) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                listing.problems.push(Problem {
                    disk_name: String::new(),
                    name: None,
                    why: Why::NotHere,
                    hash: None,
                    is_ignored: false,
                });
                return Ok(listing);
            }
            found => found?,
        };
        self.see_all_in(dir.id(), &found);
        listing
            .problems
            .extend(found.other.into_iter().map(|path| Problem {
                disk_name: path,
                name: None,
                why: Why::Foreign,
                hash: None,
                is_ignored: false,
            }));
        for disk_name in found.items {
            let mut hash = None;
            let (name, why) = match self.find(dir, &disk_name) {
                Ok(Some(found)) => {
                    let name = found.1.clone();
                    hash = Some(found.3);
                    match self.admit(dir, &disk_name, found) {
                        Ok(item) => {
                            listing.items.push(item);
                            continue;
                        }
                        Err(Error::Alarm(Alarm::Leftover)) => {
                            let Some(alarm) = self.judge_leftover(dir, &disk_name)? else {
                                continue;
                            };
                            (Some(name), Why::Alarm(alarm))
                        }
                        Err(Error::Alarm(alarm)) => (Some(name), Why::Alarm(alarm)),
                        Err(Error::Format(e)) => (Some(name), Why::Invalid(e)),
                        Err(e) => return Err(e),
                    }
                }
                // Deleted meanwhile.
                Ok(None) => continue,
                Err(Error::NewerConfig) => (None, Why::NewerConfig),
                Err(Error::NoKey { by }) => (None, Why::NoKey { by }),
                Err(Error::FormerMember) => {
                    let store = self.changes.store();
                    // It was there a moment ago.
                    let Ok(bytes) = store.read_entry(dir.id(), &disk_name) else {
                        continue;
                    };
                    let its_hash = Sha256::digest(&bytes).into();
                    hash = Some(its_hash);
                    let is_known = EntryFile::decode(&bytes).is_ok_and(|entry| {
                        let memory = self.state.memory();
                        memory.is_current(&entry.header.file_id, &its_hash)
                    });
                    // Its root can be one that is not here.
                    let found = self.open_former(dir, &disk_name, &bytes).ok();
                    let name = found.map(|(_, name, ..)| name);
                    (name, Why::FormerMember { is_known })
                }
                Err(Error::Format(e)) => (None, Why::Invalid(e)),
                Err(Error::Io(e)) => (None, Why::Io(e)),
                Err(e) => return Err(e),
            };
            if hash.is_none() {
                // So that it can be ignored.
                let bytes = self.changes.store().read_entry(dir.id(), &disk_name);
                hash = bytes.ok().map(|bytes| Sha256::digest(bytes).into());
            }
            listing.problems.push(Problem {
                disk_name,
                name,
                why,
                hash,
                is_ignored: false,
            });
        }
        // After everything has been seen that is in order here.
        for problem in &mut listing.problems {
            let ignorable = self.ignorable(dir, problem);
            problem.is_ignored = ignorable.is_some_and(|i| self.state.is_ignored(&i));
        }
        // A newer entry of the same file can come later in the list.
        let memory = self.state.memory();
        listing.items.retain(|item| {
            let h = &item.entry.header;
            memory.place_of(&h.file_id) == Some((h.parent_dir_id, h.enc_name_hash))
        });
        listing.items.sort_by(|a, b| a.name.cmp(&b.name));
        self.state.save()?;
        Ok(listing)
    }

    /// What a human can decide to ignore instead of taking it.
    pub(crate) fn ignorable(&self, dir: &Dir, problem: &Problem) -> Option<Ignorable> {
        let hash = problem.hash?;
        let (reason, entry) = match problem.why {
            Why::Alarm(Alarm::Leftover) => {
                let bytes = self
                    .changes
                    .store()
                    .read_entry(dir.id(), &problem.disk_name);
                ("alarm", Some(EntryFile::decode(&bytes.ok()?).ok()?))
            }
            Why::Alarm(_) => ("alarm", None),
            Why::Invalid(_) => ("invalid", None),
            Why::FormerMember { is_known: false } => ("former member", None),
            _ => return None,
        };
        let file_id = entry.as_ref().map(|entry| &entry.header.file_id);
        Some(Ignorable::refused(
            dir.id(),
            &problem.disk_name,
            file_id,
            hash,
            reason,
        ))
    }

    /// One entry of a directory.
    pub fn get(&mut self, dir: &Dir, name: &str) -> Result<Item, Error> {
        let enc_name = encrypt_existing_name(self.people.name_key(), dir.id(), name)?;
        let disk_name = &on_disk(&enc_name);
        self.see(dir.id(), disk_name);
        let found = self.find(dir, disk_name).map_err(unusable)?;
        let found = found.ok_or(Error::NotFound)?;
        let item = match self.admit(dir, disk_name, found) {
            // The file is now somewhere else.
            Err(Error::Alarm(Alarm::Leftover)) => {
                Err(match self.judge_leftover(dir, disk_name)? {
                    Some(alarm) => Error::Alarm(alarm),
                    None => Error::NotFound,
                })
            }
            result => result,
        };
        self.state.save()?;
        item
    }

    pub fn enter(&self, dir: &Dir, item: &Item) -> Result<Dir, Error> {
        let EntryMeta::Directory { dir_id, .. } = &item.meta else {
            return Err(Error::NotADirectory);
        };
        if item.entry.header.parent_dir_id != *dir.id() {
            return Err(Error::NotFound);
        }
        check_directory(dir_id, &dir.ids)?;
        let mut inner = dir.clone();
        inner.ids.push(*dir_id);
        let h = &item.entry.header;
        inner.signed.push((h.signer, h.hash()));
        Ok(inner)
    }

    /// Follows directories from the root; `/` separates them.
    pub fn find_dir(&mut self, path: &str) -> Result<Dir, Error> {
        let mut dir = self.root();
        for name in path.split('/').filter(|name| !name.is_empty()) {
            let item = self.get(&dir, name)?;
            dir = self.enter(&dir, &item)?;
        }
        Ok(dir)
    }

    pub fn open_file(&self, item: &Item) -> Result<Content, Error> {
        let h = &item.entry.header;
        if h.kind != EntryKind::File {
            return Err(Error::NotAFile);
        }
        Ok(Content {
            file: File::open(&self.people, &item.entry)?,
            blocks: BlockFile {
                file_id: h.file_id,
                sealed_len: sealed_len(),
            },
            plain_len: h.plain_len,
        })
    }

    /// Up to `len` bytes, fewer at the end of the file.
    pub fn read(&self, content: &Content, offset: u64, len: usize) -> Result<Vec<u8>, Error> {
        let fetch = fetch(self.changes.store(), content.blocks, content.plain_len);
        content.file.read(offset, len, fetch).map_err(mismatch)
    }

    /// What is behind a [`Why::Alarm`]: the entry that is there, signed by a
    /// member, and what this device knows of the file. Nothing is remembered.
    /// `Changed` if it is no longer the one that was shown, `NotFound` if
    /// nothing is wrong with it any more.
    pub fn refused(&self, dir: &Dir, problem: &Problem) -> Result<Refused, Error> {
        let found = self.find(dir, &problem.disk_name)?.ok_or(Error::NotFound)?;
        if problem.hash != Some(found.3) {
            return Err(clatra_storage::Error::Changed.into());
        }
        let (entry, name, meta, hash) = found;
        let memory = self.state.memory();
        let causes = memory.causes(&entry, &meta);
        // Only a trace of a move, if the newer entry is there.
        if causes.first() == Some(&Cause::Leftover)
            && self.judge_leftover(dir, &problem.disk_name)?.is_none()
        {
            return Err(Error::NotFound);
        }
        if causes.is_empty() {
            return Err(Error::NotFound);
        }
        let acceptance = memory.acceptance(&entry, &meta);
        let header = &entry.header;
        let version_at_place = memory.version_at(&header.parent_dir_id, &header.enc_name_hash);
        Ok(Refused {
            item: Item {
                name,
                meta,
                is_reused: false,
                disk_name: problem.disk_name.clone(),
                entry,
                hash,
            },
            causes,
            version_at_place,
            acceptance,
        })
    }

    /// Uses an entry that was refused with [`Why::Alarm`], after a human has
    /// decided so on what [`Storage::refused`] says. `Changed` if it is no
    /// longer the one that was shown: the hash of the header file is compared,
    /// and the header signs the content. The alarm again if
    /// [`Refused::bar`] says that it cannot be taken.
    ///
    /// `agreed` is what the human agreed to. `ConsentNeeded` if the entry
    /// takes more, see [`Refused::acceptance`]: a possible rollback is not
    /// taken on a consent that was given for a conflict.
    ///
    /// It holds for everybody who uses this device. The others are told of a possible
    /// rollback when they sign in, see [`Notice::Accepted`].
    pub fn accept(
        &mut self,
        dir: &Dir,
        problem: &Problem,
        agreed: Acceptance,
    ) -> Result<(), Error> {
        let found = self.find(dir, &problem.disk_name)?.ok_or(Error::NotFound)?;
        if problem.hash != Some(found.3) {
            return Err(clatra_storage::Error::Changed.into());
        }
        if let Err(bar) = self.state.memory().can_accept(&found.0, &found.2) {
            return Err(Error::Alarm(bar.alarm()));
        }
        let takes = self.state.memory().acceptance(&found.0, &found.2);
        if takes > agreed {
            return Err(Error::ConsentNeeded);
        }
        if !self.does_count(&found.0) {
            return Err(Error::FormerMember);
        }
        self.state.accept(&found.0, &found.2);
        if takes >= Acceptance::PossibleRollback {
            self.state.notes.accepts(&Place {
                dir_id: *dir.id(),
                name: problem.disk_name.clone(),
            });
        }
        // In one record: nobody has to hear of it if it was not accepted.
        Ok(self.state.save()?)
    }

    /// Reads and verifies an entry; `None` if there is none.
    pub(crate) fn find(&self, dir: &Dir, disk_name: &str) -> Result<Option<Found>, Error> {
        let bytes = match self.changes.store().read_entry(dir.id(), disk_name) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            bytes => bytes?,
        };
        let (entry, name, meta) = match open_entry(&self.people, dir.id(), disk_name, &bytes) {
            Ok(opened) => opened,
            Err(FormatError::DoesNotCount) => {
                return self.judge_former(dir, disk_name, &bytes).map(Some);
            }
            Err(FormatError::UnknownRoot) => return Err(self.without_root(&bytes)),
            Err(e) => return Err(e.into()),
        };
        if let EntryMeta::Directory { dir_id, .. } = &meta {
            check_directory(dir_id, &dir.ids)?;
        }
        Ok(Some((entry, name, meta, Sha256::digest(bytes).into())))
    }

    /// What to say of an entry whose root this device does not have.
    fn without_root(&self, bytes: &[u8]) -> Error {
        let book = self.people.book();
        let entry = EntryFile::decode(bytes).ok();
        let change = entry.and_then(|entry| book.changes().get(&entry.header.root));
        match change {
            None => Error::NewerConfig,
            Some(_) if !self.people.has_read_roots() => Error::Io(io::Error::other(
                "the key for it is in a file that could not be read just now",
            )),
            Some(change) => Error::NoKey {
                by: name_in(book, &change.signer),
            },
        }
    }

    /// Whether this is an entry by somebody whose entries are used.
    pub(crate) fn does_count(&self, entry: &EntryFile) -> bool {
        let h = &entry.header;
        self.people.counts(&h.signer, &h.hash())
    }

    /// What to say of an entry whose signature is right and does not count.
    fn judge_former(&self, dir: &Dir, disk_name: &str, bytes: &[u8]) -> Result<Found, Error> {
        let found = match self.open_former(dir, disk_name, bytes) {
            // It says enough that nobody uses it.
            Err(FormatError::UnknownRoot) => return Err(Error::FormerMember),
            found => found?,
        };
        // What is older than the entry in effect is no different from any
        // other: a trace of a move or an alarm.
        match self.state.memory().check(&found.0, &found.2) {
            Err(Alarm::Leftover | Alarm::Rollback | Alarm::Conflict) => Ok(found),
            Ok(()) | Err(Alarm::Reused) => Err(Error::FormerMember),
        }
    }

    /// An entry signed by somebody who may not write files, or not any more.
    pub(crate) fn open_former(
        &self,
        dir: &Dir,
        disk_name: &str,
        bytes: &[u8],
    ) -> Result<Found, FormatError> {
        let (entry, name, meta) =
            open_entry_of_former_member(&self.people, dir.id(), disk_name, bytes)?;
        if let EntryMeta::Directory { dir_id, .. } = &meta {
            check_directory(dir_id, &dir.ids)?;
        }
        Ok((entry, name, meta, Sha256::digest(bytes).into()))
    }

    /// Reads an entry without remembering it.
    #[cfg(test)]
    pub(crate) fn find_item(&self, dir: &Dir, name: &str) -> Item {
        let (_, disk_name) = self.disk_name(dir, name).unwrap();
        let (entry, name, meta, hash) = self.find(dir, &disk_name).unwrap().unwrap();
        Item {
            name,
            meta,
            is_reused: false,
            disk_name,
            entry,
            hash,
        }
    }

    /// Compares an entry with the memory.
    pub(crate) fn admit(
        &mut self,
        dir: &Dir,
        disk_name: &str,
        found: Found,
    ) -> Result<Item, Error> {
        let (entry, name, meta, hash) = found;
        let is_reused = match self.state.observe(&entry, &meta) {
            Err(Alarm::Reused) => {
                self.state.accept(&entry, &meta);
                self.notices.push(Notice::Reused {
                    dir: dir.clone(),
                    name: name.clone(),
                });
                true
            }
            result => {
                result.map_err(Error::Alarm)?;
                false
            }
        };
        Ok(Item {
            name,
            meta,
            is_reused,
            disk_name: disk_name.into(),
            entry,
            hash,
        })
    }

    /// Looks for the newer entry of a file that was moved. `None` if it is
    /// there: then the old one is only a trace of the move.
    pub(crate) fn judge_leftover(
        &self,
        dir: &Dir,
        disk_name: &str,
    ) -> Result<Option<Alarm>, Error> {
        let Some((old, ..)) = self.find(dir, disk_name)? else {
            return Ok(None);
        };
        let Some((dir_id, _)) = self.state.memory().place_of(&old.header.file_id) else {
            return Ok(Some(Alarm::Rollback));
        };
        let store = self.changes.store();
        let names = match store.entries(&dir_id) {
            // Or somebody has put a file there.
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                Vec::new()
            }
            names => names?.items,
        };
        for name in names {
            let Ok(bytes) = store.read_entry(&dir_id, &name) else {
                continue;
            };
            let newer = match open_entry(&self.people, &dir_id, &name, &bytes) {
                Ok((entry, ..)) => Some(entry),
                // Somebody whose files count has signed it. It is told where it is.
                Err(FormatError::UnknownRoot) => {
                    let entry = EntryFile::decode(&bytes).ok();
                    entry.filter(|entry| entry.check_place(&dir_id, &name).is_ok())
                }
                Err(_) => None,
            };
            if newer.is_some_and(|newer| {
                newer.header.file_id == old.header.file_id
                    && newer.header.version > old.header.version
            }) {
                return Ok(None);
            }
            // It may wait to be signed again after a revocation.
            let hash = Sha256::digest(&bytes).into();
            if self.state.memory().is_current(&old.header.file_id, &hash)
                && EntryFile::decode(&bytes).is_ok_and(|e| e.check_place(&dir_id, &name).is_ok())
            {
                return Ok(None);
            }
        }
        Ok(Some(Alarm::Leftover))
    }
}

#[cfg(test)]
mod tests {
    use clatra_core::{header::sign_header, names::encrypt_name, people::Role};
    use clatra_storage::testing::TestDisk;

    use super::*;
    use crate::{
        Key,
        testing::{
            Person, World, open_on, owner_of, put_dir, put_dir_at, put_dir_entry, put_dir_with_id,
            put_file,
        },
    };

    fn names(listing: &Listing) -> Vec<&str> {
        listing.items.iter().map(|i| &i.name[..]).collect()
    }

    fn alarms(listing: &Listing) -> Vec<Alarm> {
        let alarm = |p: &Problem| match p.why {
            Why::Alarm(alarm) => alarm,
            ref why => panic!("{why:?}"),
        };
        listing.problems.iter().map(alarm).collect()
    }

    /// The cause of the only alarm in the root, and whether it was accepted.
    fn judged(s: &mut crate::testing::Test<'_>) -> (Cause, u64, Result<(), Error>) {
        let root = s.root();
        let listing = s.list(&root).unwrap();
        assert_eq!(alarms(&listing), [Alarm::Conflict]);
        let problem = &listing.problems[0];
        let refused = s.refused(&root, problem).unwrap();
        // With no more than the ordinary consent.
        let accepted = s.accept(&root, problem, Acceptance::Ordinary);
        (refused.causes[0], refused.version_at_place, accepted)
    }

    #[test]
    fn causes_of_a_conflict_are_told_apart() {
        // The file this device knows, with the version it saw and another
        // content: two writers at once.
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        put_dir_at(&s, &root, "a", [1; 16], 3);
        s.list(&root).unwrap();
        // Sealed again, so the header differs.
        put_dir_at(&s, &root, "a", [1; 16], 3);
        let (cause, at_place, accepted) = judged(&mut s);
        assert_eq!((cause, at_place), (Cause::SameVersion, 3));
        accepted.unwrap();
        assert_eq!(names(&s.list(&root).unwrap()), ["a"]);

        // Another file under the name, no newer than what was seen there: it
        // can be the one from before, put back.
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        put_dir_at(&s, &root, "a", [1; 16], 5);
        s.list(&root).unwrap();
        put_dir_at(&s, &root, "a", [2; 16], 4);
        let (cause, at_place, accepted) = judged(&mut s);
        assert_eq!((cause, at_place), (Cause::OtherFile { at_place: 5 }, 5));
        // Not on a consent that was given for a conflict: the library
        // holds this, whatever the application asks.
        assert!(matches!(accepted, Err(Error::ConsentNeeded)));
        let listing = s.list(&root).unwrap();
        assert_eq!(alarms(&listing), [Alarm::Conflict]);
        s.accept(&root, &listing.problems[0], Acceptance::PossibleRollback)
            .unwrap();
        assert!(alarms(&s.list(&root).unwrap()).is_empty());

        // A version nobody gets to by writing.
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        put_dir_at(&s, &root, "a", [1; 16], 5);
        s.list(&root).unwrap();
        put_dir_at(&s, &root, "a", [1; 16], (1 << 32) + 6);
        let (cause, at_place, accepted) = judged(&mut s);
        assert_eq!((cause, at_place), (Cause::FarAhead { latest: 5 }, 5));
        assert!(matches!(accepted, Err(Error::Alarm(Alarm::Conflict))));
        assert_eq!(alarms(&s.list(&root).unwrap()), [Alarm::Conflict]);

        // A second entry for a directory that has one.
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        put_dir_at(&s, &root, "a", [1; 16], 1);
        s.list(&root).unwrap();
        put_dir_with_id(&s, &root, "z", [1; 16]);
        let (cause, at_place, accepted) = judged(&mut s);
        assert_eq!((cause, at_place), (Cause::DirectoryTaken, 0));
        assert!(matches!(accepted, Err(Error::Alarm(Alarm::Conflict))));
        assert_eq!(names(&s.list(&root).unwrap()), ["a"]);
    }

    /// The check names the first rule that is broken. Whether an entry may
    /// be taken does not depend on which one that is.
    #[test]
    fn entry_for_a_directory_of_another_is_not_accepted_whatever_is_shown() {
        for (version, shown) in [(3, Cause::SameVersion), (2, Cause::Older { seen: 3 })] {
            let world = World::new();
            let mut s = world.create();
            let root = s.root();
            put_dir_at(&s, &root, "a", [1; 16], 3);
            put_dir_at(&s, &root, "b", [2; 16], 1);
            s.list(&root).unwrap();
            // The entry `a`, now for the directory behind `b`.
            put_dir_entry(&s, &root, "a", [1; 16], [2; 16], version);
            let listing = s.list(&root).unwrap();
            let problem = &listing.problems[0];
            let refused = s.refused(&root, problem).unwrap();
            assert_eq!(refused.causes[0], shown);
            assert!(refused.causes.contains(&Cause::DirectoryTaken));
            assert_eq!(refused.acceptance, Acceptance::Never);
            let before = s.state.memory().clone();
            let accepted = s.accept(
                &root,
                problem,
                clatra_core::memory::Acceptance::PossibleRollback,
            );
            assert!(matches!(accepted, Err(Error::Alarm(Alarm::Conflict))));
            assert_eq!(*s.state.memory(), before);
            assert_eq!(names(&s.list(&root).unwrap()), ["b"]);
        }
    }

    #[test]
    fn tree_is_listed_and_read() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let long = "n".repeat(200);
        put_file(&s, &root, &long, b"long", 0);
        put_file(&s, &root, "b", b"", 0);
        let docs = put_dir(&s, &root, "docs", 1);
        let content: Vec<u8> = (0..BLOCK_SIZE * 2 + 5).map(|i| (i % 251) as u8).collect();
        put_file(&s, &docs, "a", &content, 0);

        let listing = s.list(&root).unwrap();
        assert_eq!(names(&listing), ["b", "docs", &long]);
        assert!(listing.problems.is_empty());
        assert_eq!(s.enter(&root, &listing.items[1]).unwrap(), docs);
        assert_eq!(s.find_dir("/docs/").unwrap(), docs);
        assert!(matches!(s.find_dir("b"), Err(Error::NotADirectory)));
        assert!(matches!(s.find_dir("docs/x"), Err(Error::NotFound)));
        assert!(matches!(
            s.enter(&docs, &listing.items[1]),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            s.open_file(&listing.items[1]),
            Err(Error::NotAFile)
        ));

        let item = s.get(&docs, "a").unwrap();
        let file = s.open_file(&item).unwrap();
        assert_eq!(file.size(), content.len() as u64);
        assert_eq!(s.read(&file, 0, usize::MAX).unwrap(), content);
        let at = BLOCK_SIZE * 2 - 3;
        assert_eq!(s.read(&file, at as u64, 6).unwrap(), content[at..at + 6]);
        assert_eq!(s.read(&file, content.len() as u64, 9).unwrap(), b"");
        let item = s.get(&root, "b").unwrap();
        assert_eq!(s.read(&s.open_file(&item).unwrap(), 0, 9).unwrap(), b"");
    }

    #[test]
    fn missing_and_foreign_blocks_are_told_apart() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let content = vec![7; BLOCK_SIZE * 2];
        put_file(&s, &root, "a", &content, 0);
        let item = s.get(&root, "a").unwrap();
        let file = s.open_file(&item).unwrap();
        let store = s.changes.store();
        store
            .cut_blocks(&file.blocks, u64::from(file.blocks.sealed_len) + 9)
            .unwrap();
        assert!(matches!(
            s.read(&file, 0, usize::MAX),
            Err(Error::BlocksMissing)
        ));
        assert_eq!(s.read(&file, 0, 5).unwrap(), [7; 5]);
        store.write_block(&file.blocks, 0, &[1; 40]).unwrap();
        assert!(matches!(s.read(&file, 0, 5), Err(Error::BlockMismatch)));
        store.remove_blocks(&file.blocks).unwrap();
        assert!(matches!(s.read(&file, 0, 5), Err(Error::BlocksMissing)));
    }

    #[test]
    fn what_is_not_an_entry_is_reported() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        put_file(&s, &root, "good", b"1", 0);
        let docs = put_dir(&s, &root, "docs", 1);
        let good = s.get(&root, "good").unwrap();
        let store = s.changes.store();
        // At another place, a damaged one, a copy, and a loop.
        store
            .put_entry(docs.id(), good.disk_name(), &good.entry.encode())
            .unwrap();
        let other = s.disk_name(&docs, "other").unwrap().1;
        store.put_entry(docs.id(), &other, b"damage").unwrap();
        let folder = clatra_storage::layout::directory_path(docs.id());
        world
            .disk
            .create(&format!("{folder}/copy (1).clh"), b"")
            .unwrap();
        put_dir_with_id(&s, &docs, "loop", *root.id());
        put_dir_with_id(&s, &docs, "self", *docs.id());

        let listing = s.list(&docs).unwrap();
        assert!(listing.items.is_empty());
        let invalid = |p: &&Problem| matches!(p.why, Why::Invalid(_));
        assert_eq!(listing.problems.iter().filter(invalid).count(), 4);
        let is_foreign = |p: &Problem| matches!(p.why, Why::Foreign);
        assert!(is_foreign(&listing.problems[0]) && listing.problems.len() == 5);
        assert!(matches!(s.get(&docs, "other"), Err(Error::Unusable(_))));
        assert_eq!(names(&s.list(&root).unwrap()), ["docs", "good"]);

        // The header came before the folder.
        s.changes.store().remove_directory(&[9; 16]).unwrap();
        let early = Dir::of(vec![*root.id(), [9; 16]]);
        let listing = s.list(&early).unwrap();
        assert!(matches!(listing.problems[0].why, Why::NotHere));
    }

    #[test]
    fn entry_under_a_root_to_come_is_not_called_damaged() {
        let (world, local) = (World::new(), TestDisk::new());
        let mut a = world.create();
        let root = a.root();
        let mut s = world.second(&local);
        let before = world.access_files();
        a.revoke(&[]).unwrap();
        put_file(&a, &root, "a", b"", 0);
        let new = world.hold_back(&before);
        let listing = s.list(&root).unwrap();
        assert!(matches!(listing.problems[0].why, Why::NewerConfig));
        assert!(matches!(s.get(&root, "a"), Err(Error::NewerConfig)));

        // Anybody can write down the name of a change, or of a member.
        let name = &listing.problems[0].disk_name;
        let store = s.changes.store();
        let bytes = store.read_entry(root.id(), name).unwrap();
        let mut forged = EntryFile::decode(&bytes).unwrap();
        forged.header.root = [2; 32];
        store.put_entry(root.id(), name, &forged.encode()).unwrap();
        assert!(matches!(
            s.get(&root, "a"),
            Err(Error::Unusable(FormatError::BadSignature))
        ));
        // Nobody can tell this from the entry of a member who is not known yet.
        forged.header.signer = [1; 32];
        let store = s.changes.store();
        store.put_entry(root.id(), name, &forged.encode()).unwrap();
        assert!(matches!(s.get(&root, "a"), Err(Error::NewerConfig)));

        store_again(&s, &root, name, &bytes);
        world.bring(&new);
        s.refresh().unwrap();
        assert_eq!(names(&s.list(&root).unwrap()), ["a"]);
    }

    /// A sync client can have given it another name.
    #[test]
    fn entry_under_a_root_to_come_waits_wherever_it_lies() {
        let (world, local) = (World::new(), TestDisk::new());
        let mut a = world.create();
        let root = a.root();
        let mut s = world.second(&local);
        let before = world.access_files();
        a.revoke(&[]).unwrap();
        let bytes = put_file(&a, &root, "a", b"", 0).encode();
        world.hold_back(&before);
        let (_, name) = s.disk_name(&root, "b").unwrap();
        let store = s.changes.store();
        store.put_entry(root.id(), &name, &bytes).unwrap();
        let problems = s.list(&root).unwrap().problems;
        assert_eq!(problems.len(), 2);
        for problem in problems {
            assert!(matches!(problem.why, Why::NewerConfig), "{problem:?}");
        }
    }

    /// What a move has left is no alarm as long as the newer entry is there, also if
    /// its root has not arrived. But it has to be in its place: anybody can make a
    /// copy of it.
    #[test]
    fn entry_under_a_root_to_come_explains_what_a_move_has_left() {
        let (world, local) = (World::new(), TestDisk::new());
        let mut a = world.create();
        let root = a.root();
        put_file(&a, &root, "a", b"text", 0);
        let old = a.get(&root, "a").unwrap();
        a.rename(&root, &old, &root, "b", 1).unwrap();
        let mut s = world.second(&local);
        s.list(&root).unwrap();
        let before = world.access_files();
        a.revoke(&[]).unwrap();
        let item = a.get(&root, "b").unwrap();
        let mut edit = a.edit_file(&root, &item).unwrap();
        a.write(&mut edit, 0, b"more").unwrap();
        a.commit(&mut edit, 5, u64::MAX).unwrap();
        world.hold_back(&before);

        store_again(&s, &root, old.disk_name(), &old.entry.encode());
        let left = |listing: Listing| {
            let problems = listing.problems.into_iter();
            let is_left = |p: &Problem| matches!(p.why, Why::Alarm(Alarm::Leftover));
            (listing.items.len(), problems.filter(is_left).count())
        };
        assert_eq!(left(s.list(&root).unwrap()), (0, 0));
        let store = s.changes.store();
        let bytes = store.read_entry(root.id(), item.disk_name()).unwrap();
        store.remove_entry(root.id(), item.disk_name()).unwrap();
        let (_, elsewhere) = s.disk_name(&root, "elsewhere").unwrap();
        store_again(&s, &root, &elsewhere, &bytes);
        assert_eq!(left(s.list(&root).unwrap()), (0, 1));
    }

    fn store_again(s: &crate::testing::Test<'_>, dir: &Dir, name: &str, bytes: &[u8]) {
        s.changes.store().put_entry(dir.id(), name, bytes).unwrap();
    }

    /// The root comes before the name: nobody knows yet what else is new there.
    #[test]
    fn unreadable_name_under_a_root_to_come_is_not_called_damaged() {
        let world = World::new();
        let s = world.create();
        let root = s.root();
        let mut entry = put_file(&s, &root, "a", b"", 0);
        let known = entry.header.root;
        // Encrypted for another directory, so it does not decrypt in this one.
        let name = encrypt_name(s.people.name_key(), &[9; 16], "a").unwrap();
        let mut put = |change| {
            let h = &mut entry.header;
            h.root = change;
            h.enc_name_hash = Sha256::digest(&name).into();
            entry.signature = sign_header(h, s.id(), &s.may_write().unwrap());
            store_again(&s, &root, &name, &entry.encode());
            s.find(&root, &name).err()
        };
        assert!(matches!(put([9; 32]), Some(Error::NewerConfig)));
        let known = put(known);
        assert!(
            matches!(known, Some(Error::Format(FormatError::AuthFailed))),
            "{known:?}"
        );
    }

    /// Nothing by a former member is waited for, whatever root it names.
    #[test]
    fn former_member_under_a_root_to_come_is_a_former_member() {
        let (world, carol) = (World::new(), Person::new());
        let mut s = world.create();
        let root = s.root();
        let c = carol.join(&world, &mut s);
        let mut entry = put_file(&c, &root, "a", b"", 0);
        s.revoke(&[carol.id()]).unwrap();
        let (_, name) = s.disk_name(&root, "a").unwrap();
        entry.header.root = [9; 32];
        // Whether the signature is right comes first.
        store_again(&s, &root, &name, &entry.encode());
        let result = s.find(&root, &name).err();
        let expected = matches!(result, Some(Error::Format(FormatError::BadSignature)));
        assert!(expected, "{result:?}");
        entry.signature = sign_header(&entry.header, s.id(), &c.people.writer_anyway());
        store_again(&s, &root, &name, &entry.encode());
        assert!(matches!(s.find(&root, &name), Err(Error::FormerMember)));
        // Its name cannot be read either, and it is told all the same.
        let listing = s.list(&root).unwrap();
        assert!(matches!(
            listing.problems[..],
            [Problem {
                name: None,
                hash: Some(_),
                why: Why::FormerMember { is_known: false },
                ..
            }]
        ));
    }

    /// The change of an Admin who is none any more does not count. If somebody has
    /// written under its root, everybody keeps it for that, and opens it with the
    /// header. That goes for a listing, for one entry, and for a place to write at.
    #[test]
    fn header_opens_the_root_that_only_it_keeps() {
        let looks: [fn(&mut crate::testing::Test<'_>, &Dir) -> bool; 3] = [
            |s, dir| names(&s.list(dir).unwrap()) == ["a"],
            |s, dir| s.get(dir, "a").is_ok(),
            |s, dir| matches!(s.create_file(dir, "a"), Err(Error::Exists)),
        ];
        for look in looks {
            let (world, bob, local) = (World::new(), Person::new(), TestDisk::new());
            let mut a = world.create();
            let root = a.root();
            let owner = crate::testing::owners_key();
            let by_owner = crate::By::Owner(owner.secret());
            let mut b = bob.join(&world, &mut a);
            a.set_role(by_owner, &[bob.id()], Role::Admin).unwrap();
            let before = world.access_files();
            b.refresh().unwrap();
            // At the same moment the Owner ends his office and he makes a new root.
            b.revoke(&[]).unwrap();
            let his = b.root_in_use();
            let of_b = world.hold_back(&before);
            a.set_role(by_owner, &[bob.id()], Role::Editor).unwrap();
            world.bring(&of_b);
            // It is the only file here.
            put_file(&b, &root, "a", b"", 0);
            let mut c = world.second(&local);
            assert!(c.people.root(&his).is_none());
            assert!(look(&mut c, &root));
            assert!(c.people.root(&his).is_some());
        }
    }

    #[test]
    fn rollback_is_noticed_after_a_restart() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        put_file(&s, &root, "a", b"old", 0);
        let old = s.get(&root, "a").unwrap();
        let new = put_file(&s, &root, "a", b"new", 4);
        assert_eq!(s.list(&root).unwrap().items[0].version(), 5);
        drop(s);

        let mut s = world.open();
        let store = s.changes.store();
        store
            .put_entry(root.id(), old.disk_name(), &old.entry.encode())
            .unwrap();
        assert!(matches!(
            s.get(&root, "a"),
            Err(Error::Alarm(Alarm::Rollback))
        ));
        let listing = s.list(&root).unwrap();
        assert_eq!(
            (listing.items.len(), alarms(&listing)),
            (0, vec![Alarm::Rollback])
        );
        assert_eq!(listing.problems[0].name.as_deref(), Some("a"));
        // A human decides about what was shown, not about what came since.
        let problem = &listing.problems[0];
        s.changes
            .store()
            .put_entry(root.id(), old.disk_name(), &new.encode())
            .unwrap();
        let changed = s.accept(
            &root,
            problem,
            clatra_core::memory::Acceptance::PossibleRollback,
        );
        assert!(matches!(
            changed,
            Err(Error::Storage(clatra_storage::Error::Changed))
        ));
        s.changes
            .store()
            .put_entry(root.id(), old.disk_name(), &old.entry.encode())
            .unwrap();
        s.accept(
            &root,
            problem,
            clatra_core::memory::Acceptance::PossibleRollback,
        )
        .unwrap();
        drop(s);
        let mut s = world.open();
        assert_eq!(s.list(&root).unwrap().items[0].version(), 1);
    }

    /// What is told of entries that others have accepted here.
    fn accepted_told(world: &World, key: &Key<'_>) -> Vec<(Option<Fingerprint>, Option<String>)> {
        let notices = open_on(world, &world.local, key).unwrap().take_notices();
        let told = notices.into_iter().filter_map(|notice| match notice {
            Notice::Accepted { by, path } => Some((by, path)),
            _ => None,
        });
        told.collect()
    }

    /// Nobody else at this device would find out that an old file is used.
    #[test]
    fn accepted_rollback_is_told_once_to_everybody_else_at_the_device() {
        let (world, bob, carol, dave) = (World::new(), Person::new(), Person::new(), Person::new());
        let mut s = world.create();
        for one in [&bob, &carol, &dave] {
            one.add(&mut s).unwrap();
        }
        let root = s.root();
        let docs = put_dir(&s, &root, "docs", 1);
        put_file(&s, &docs, "a", b"old", 0);
        let old = s.get(&docs, "a").unwrap();
        put_file(&s, &docs, "a", b"new", 4);
        put_dir_at(&s, &root, "b", [1; 16], 3);
        s.list(&docs).unwrap();
        s.list(&root).unwrap();
        drop(s);
        let me = world.identity();
        let [mine, bobs, carols, daves] =
            [&me, &bob.identity, &carol.identity, &dave.identity].map(Key::Identity);
        for key in [&bobs, &carols, &mine] {
            assert_eq!(accepted_told(&world, key), []);
        }

        let mut s = open_on(&world, &world.local, &bobs).unwrap();
        // Two have written at once. That is no rollback.
        put_dir_at(&s, &root, "b", [1; 16], 3);
        let problem = s.list(&root).unwrap().problems.remove(0);
        s.accept(&root, &problem, Acceptance::PossibleRollback)
            .unwrap();
        let store = s.changes.store();
        let bytes = old.entry.encode();
        store.put_entry(docs.id(), old.disk_name(), &bytes).unwrap();
        let problem = s.list(&docs).unwrap().problems.remove(0);
        let refused = s.accept(&docs, &problem, Acceptance::Ordinary);
        assert!(matches!(refused, Err(Error::ConsentNeeded)), "{refused:?}");
        s.accept(&docs, &problem, Acceptance::PossibleRollback)
            .unwrap();
        drop(s);

        let told = [(Some(bob.fingerprint()), Some("docs/a".into()))];
        for key in [&mine, &carols] {
            assert_eq!(accepted_told(&world, key), told);
            assert_eq!(accepted_told(&world, key), []);
        }
        // Who has done it knows it, and whoever comes for the first time has seen
        // nothing here that is older now.
        for key in [&bobs, &daves] {
            assert_eq!(accepted_told(&world, key), []);
        }
    }

    /// The Owner is named too, and something is told also if the entry is gone.
    #[test]
    fn accepted_rollback_is_told_whoever_accepted_it_and_whatever_became_of_it() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        put_file(&s, &root, "a", b"old", 0);
        let old = s.get(&root, "a").unwrap();
        put_file(&s, &root, "a", b"new", 4);
        s.list(&root).unwrap();
        let me = world.identity();
        let owner = owner_of(&s);
        drop(s);
        let mut s = open_on(&world, &world.local, &Key::Identity(&owner)).unwrap();
        let store = s.changes.store();
        let bytes = old.entry.encode();
        store.put_entry(root.id(), old.disk_name(), &bytes).unwrap();
        let problem = s.list(&root).unwrap().problems.remove(0);
        s.accept(&root, &problem, Acceptance::PossibleRollback)
            .unwrap();
        drop(s);
        let store = Store::new(&world.disk);
        store.remove_entry(root.id(), old.disk_name()).unwrap();
        let told = [(Some(world.owners_fingerprint()), None)];
        assert_eq!(accepted_told(&world, &Key::Identity(&me)), told);
    }

    #[test]
    fn trace_of_a_move_is_hidden_unless_the_file_is_gone() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let docs = put_dir(&s, &root, "docs", 1);
        let id = [3; 16];
        put_dir_at(&s, &root, "old", id, 1);
        s.list(&root).unwrap();
        // Moved to another directory; the old header is still there.
        put_dir_at(&s, &docs, "new", id, 2);
        assert_eq!(names(&s.list(&docs).unwrap()), ["new"]);
        let listing = s.list(&root).unwrap();
        assert_eq!(names(&listing), ["docs"]);
        assert!(listing.problems.is_empty());
        assert!(matches!(s.get(&root, "old"), Err(Error::NotFound)));

        let name = s.disk_name(&docs, "new").unwrap().1;
        s.changes.store().remove_entry(docs.id(), &name).unwrap();
        let listing = s.list(&root).unwrap();
        assert_eq!(alarms(&listing), [Alarm::Leftover]);
        let folder = clatra_storage::layout::directory_path(docs.id());
        let empty = s.list(&docs).unwrap();
        assert!(empty.items.is_empty() && empty.problems.is_empty());
        world.disk.remove_dir(&folder).unwrap();
        world.disk.create(&folder, b"").unwrap();
        assert_eq!(alarms(&s.list(&root).unwrap()), [Alarm::Leftover]);
        world.disk.remove_file(&folder).unwrap();
        world.disk.create_dir(&folder).unwrap();
        // Another file there, or one that is not newer, is not the one.
        put_dir_at(&s, &docs, "new", [4; 16], 3);
        assert_eq!(alarms(&s.list(&root).unwrap()), [Alarm::Leftover]);
        put_dir_at(&s, &docs, "new", id, 1);
        assert_eq!(alarms(&s.list(&root).unwrap()), [Alarm::Leftover]);
        let alone = s.get(&root, "old");
        assert!(matches!(alone, Err(Error::Alarm(Alarm::Leftover))));
    }

    #[test]
    fn newer_entry_in_the_same_directory_wins_in_any_order() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        for n in 0..8u8 {
            put_dir_at(&s, &root, &format!("old{n}"), [n + 1; 16], 1);
            put_dir_at(&s, &root, &format!("new{n}"), [n + 1; 16], 2);
        }
        let listing = s.list(&root).unwrap();
        assert!(listing.problems.is_empty());
        assert_eq!(listing.items.len(), 8);
        assert!(listing.items.iter().all(|i| i.name.starts_with("new")));
    }

    #[test]
    fn name_used_before_is_shown_with_a_mark() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let old = put_file(&s, &root, "lock", b"1", 5);
        s.list(&root).unwrap();
        s.state.removed(&old.header.file_id);
        put_file(&s, &root, "lock", b"2", 0);
        assert!(s.list(&root).unwrap().items[0].is_reused);
        assert!(!s.list(&root).unwrap().items[0].is_reused);
        // Also if nobody looks at the item itself.
        s.take_notices();
        s.state
            .removed(&s.find_item(&root, "lock").entry.header.file_id.clone());
        let old = put_dir(&s, &root, "lock", 1);
        assert_eq!(s.find_dir("lock").unwrap(), old);
        let notices = s.take_notices();
        assert!(
            matches!(&notices[..], [Notice::Reused { dir, name }] if *dir == root && name == "lock"),
            "{notices:?}"
        );
    }
}
