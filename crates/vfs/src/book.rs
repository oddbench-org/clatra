//! Who has access, as this device knows it: everything that is read from
//! `config/`, the copies outside the synced folder, and what the device waits
//! for.
//!
//! Anybody who can write to the folder can put files there, change them and
//! take them away, and a sync client brings them in any order, in part or
//! twice. So a file is used only after [`clatra_core::people`] has checked it,
//! only what every device keeps gets into the copies, and what is in them is
//! put back where it is missing. Nothing here deletes a file in the folder.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, ErrorKind},
    mem,
    ops::Bound::{Excluded, Unbounded},
    sync::Arc,
};

use clatra_core::{
    identity::Identity,
    people::{
        Change, ChangeFile, Checked, Facts, FileRef, Headers, Id, KeyRing, Known,
        Newer as LaterVersions, NewerChange, PublicKeys, Role, Roots, Start, Unheard, View,
        WayKind, WayOf, WaysFile, Wish, is_owner, open_roots, open_roots_of_all, ways_in_use,
    },
    types::{FormatError, Secret},
};
use clatra_storage::{
    Copies, Listing, Store,
    disk::{Disk, NodeKind, is_failed_read},
    layout::{self, AccessFile, AccessKind},
};
use sha2::{Digest, Sha256};

use crate::{
    Doubts, Error,
    notes::{MOST_ONE_BY_ONE, Notes, Place, What},
};

/// How much is read again at one look of files that were looked at before and
/// are of no use: something else can stand in them by now. Each has its turn,
/// but somebody can leave thousands, and a look comes before every write.
const AGAIN: usize = if cfg!(test) { 400 << 10 } else { 4 << 20 };
/// To open a file takes as long as to read so much.
const OPENING: usize = 4 << 10;

/// Of so many files in the folder the length is compared again at each look, in
/// turn.
const LENGTHS: usize = 64;
/// So much of the files in the folder is compared whole at each look, in turn.
/// Damage that leaves the length as it was does no harm to this device, but it
/// hides a change from everybody who has no copy.
const WHOLE: u64 = 256 << 10;

/// More files with ways to sign in are not read for one person. No program
/// deletes any, so there are as many as they have changed their password, but
/// all are in memory.
const MOST_WAYS_FILES: usize = if cfg!(test) { 20 } else { 1000 };

/// Where a [`Book`] is read from and what it is kept in.
pub(crate) struct Shelf<'a, D, L> {
    pub store: &'a Store<D>,
    pub copies: &'a Copies<L>,
    /// The caller saves them after every call, also after one that has failed.
    pub notes: &'a mut Notes,
    /// Only to be shown: nothing depends on the clock of the device.
    pub now_ms: i64,
}

/// Who has access, from all files that are here, and the headers that were
/// read so far.
pub(crate) struct Book {
    storage_id: [u8; 16],
    ring: KeyRing,
    /// How many changes that made somebody an Admin were ever added to `ring`.
    raised: BTreeMap<Id, usize>,
    /// How many changes were ever added to `ring`.
    additions: usize,
    /// All that are here.
    changes: BTreeMap<Id, Change>,
    /// These were checked before, and what made their signer an Admin is not
    /// here.
    waiting: BTreeMap<Id, Change>,
    /// Those of a later version that are there now, whoever has signed them.
    newer: BTreeMap<Id, NewerChange>,
    /// Of members only.
    ways: Vec<WaysFile>,
    /// Of whoever was a member, see [`Book::all_ways`].
    former_ways: Vec<WaysFile>,
    /// `None` until the first change is here.
    view: Option<View>,
    files: BTreeMap<Place, FileRef>,
    /// The headers that could not be read since the folder was last looked at.
    /// `None` if nobody has tried to read all.
    unread: Option<BTreeSet<Place>>,
    /// The person goes on without what is in `unread`.
    goes_on_without_unread: bool,
    /// Where each file was found at the last look.
    sources: BTreeMap<AccessFile, Vec<Source>>,
    unused: BTreeMap<AccessFile, (Vec<Source>, Unused)>,
    copied: BTreeMap<AccessFile, Copied>,
    /// What was read again last, see [`AGAIN`]. What is missing has a turn of
    /// its own.
    again: BTreeMap<(AccessKind, bool), AccessFile>,
    /// Of which file the length was compared last, see [`LENGTHS`].
    compared: Option<AccessFile>,
    /// The same for the whole content, see [`WHOLE`].
    compared_whole: Option<AccessFile>,
    bytes_read: usize,
    /// What was kept when the caller was last told, and what has to be told now.
    kept: BTreeSet<Id>,
    looked: Looked,
    /// Everything that is kept is in the copies.
    is_saved: bool,
    bad_copies: BTreeSet<AccessFile>,
    /// Paths and copies that the person was told about.
    told: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Source {
    Copy,
    /// This path in the folder, mostly the one that the file should have.
    Folder(String),
    /// A sync client has put this in its place and has not downloaded it.
    NotDownloaded(String),
}

/// A file of which this device has a copy, whole and flushed.
struct Copied {
    len: u64,
    /// It is in the folder under its own name, in the same length.
    is_in_place: bool,
    /// But with another content, as was found when it was read last.
    is_damaged: bool,
    /// Where it was found when it could not get its own name back, though it is
    /// whole. As long as this is the same nothing is tried again.
    stuck: Vec<Source>,
}

impl Copied {
    /// Whether it is in place is asked at the next look.
    fn new(content: &[u8]) -> Copied {
        Copied {
            len: content.len() as u64,
            is_in_place: false,
            is_damaged: false,
            stuck: Vec::new(),
        }
    }
}

/// What came of putting back a file.
enum Outcome {
    /// By now it was there.
    WasThere,
    Done,
    /// It is there under a name in another case, and this other file has the
    /// name that it needs on the way to its own.
    Stuck {
        path: String,
    },
}

/// Files in the folder of which this device has copies.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Compared {
    /// The content does not fit the name.
    pub damaged: Vec<AccessFile>,
    /// The system does not give what is in them.
    pub unread: Vec<AccessFile>,
}

/// Why a file in the folder is not used.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Unused {
    /// The content does not fit the name: it is damaged or still arriving.
    Partial,
    /// A change by somebody who cannot have a say, or of another storage, as
    /// its first bytes say. More of it was not read.
    NoSay(Vec<Start>),
    /// A change by somebody whom the changes that are here and that it knows
    /// have not made an Admin.
    NotYet { by: Id, seen: (bool, usize) },
    /// Ways to sign in of somebody of whom no change that is here has the keys.
    NoKeys { additions: usize },
    /// Ways to sign in of somebody who is no member.
    NotAMember(Id),
    /// Ways to sign in of somebody who has too many such files.
    TooMany,
    /// The system does not give what is in it. If there is another one, it
    /// starts so, as in `NoSay`.
    Unread { path: String, starts: Vec<Start> },
    /// It is whole, and no other file can make it valid.
    Never(FormatError),
}

/// What a look has found that was not so before.
#[derive(Debug, Default)]
#[cfg_attr(not(test), must_use)]
pub(crate) struct Looked {
    /// The changes of which there is a copy now.
    pub arrived: Vec<Id>,
    /// Other changes are kept than before. So the roots have to be opened
    /// anew, see [`Book::open_roots`].
    pub are_others_kept: bool,
    pub news: Vec<News>,
}

/// Something about the files that a person should know. Each is told once as
/// long as the storage is open.
#[derive(Debug)]
pub enum News {
    /// So many files were missing in the folder, or damaged.
    PutBack(usize),
    /// So many files are missing in the folder, and this device may not write
    /// there, or the disk is full.
    NotPutBack { files: usize, error: io::Error },
    /// This has the name of a file that is missing, for example a folder or a
    /// link, or keeps one from getting its name back. Only a person can take it
    /// away.
    InTheWay { path: String },
    /// The system does not give what is in this file. If it is a change, it
    /// counts as missing.
    Unread { path: String },
    /// The copy on this device is damaged.
    BadCopy(AccessFile),
    /// No copy could be made of what was found, and it can still be lost. So
    /// this device only reads. This is told each time.
    NotSaved(io::Error),
}

/// Why this device may not write.
#[derive(Debug, PartialEq)]
pub enum Wait {
    /// There is no first change, so nobody has access. It is still on its way,
    /// or somebody was interrupted while making the storage.
    NotComplete,
    /// The last look has failed, or the notes are not saved. What was found can
    /// still be lost, and nothing may be written that depends on it.
    NotSaved,
    /// These say that a later version of the program is needed. A change by
    /// the Owner that takes mark 1 from their signer can still be made.
    Newer(Vec<NewerChange>),
    /// A person has to decide whether to go on without these, see
    /// [`Notes::go_on_without`]. If one is a removal, the person removed can
    /// read what is written.
    Missing(Vec<Missing>),
    /// This person has only this role.
    NotAWriter(Role),
    /// A former Admin had removed these people or made them less, and that has
    /// no effect. They read what is written, so the person has to see it once,
    /// see [`crate::people::People::saw_removals`].
    Unseen(Vec<Unheard>),
    /// A change by this device, or the one whose root would be used, is not in
    /// the folder. A file under its root would name what nobody else has.
    NotStored,
    /// A file with the root to write under was read before and cannot be read now,
    /// neither the copy nor the one in the folder. The next look tries again.
    NotRead,
    /// There is no root that all members have and nobody else. One of these can
    /// make it. If nobody is an Admin, the Owner has to, with the recovery key.
    NoRoot {
        admins: Vec<Id>,
        /// Everybody else writes under the root of a change by this person, who gave
        /// this device none that works: their program is faulty, they mean it, or
        /// they knew a change that this device goes on without. No device makes a
        /// new root for that by itself, so the member has to ask for it.
        closed_by: Option<Id>,
    },
}

/// A change that is not here, or several.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Missing {
    pub what: What,
    pub since_ms: Option<i64>,
    /// The person goes on without it.
    pub is_answered: bool,
    pub traces: Vec<Trace>,
}

/// Everything that a new change is worked out from, as the book has it at one
/// time. Another look, or a change of one's own, needs a new one.
pub(crate) struct Basis<'a> {
    book: &'a Book,
    files: Vec<FileRef>,
    /// Of a later version and there, whoever has signed them.
    newer: Vec<NewerChange>,
    newer_and_gone: Vec<NewerChange>,
    were_all_read: bool,
}

/// How this device knows that a change is missing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Trace {
    /// This change names it.
    Change(Id),
    /// The file at this place names it.
    File { at: Place, by: Id },
    /// Files by this person name it, and nobody knows any more which.
    Files { by: Id },
    /// It is of a later version. If it is there, it is by an Admin and can be a
    /// removal.
    Newer { newer: NewerChange, is_there: bool },
    /// It is there, and the system does not give what is in it.
    Unread { path: String },
    /// This device had it. The copy is gone or damaged, or the one of a change
    /// without which it is not here.
    Lost,
}

/// What files are read from.
struct Reader<'a, D, L> {
    store: &'a Store<D>,
    copies: Option<&'a Copies<L>>,
}

impl Book {
    fn new(storage_id: &[u8; 16]) -> Book {
        Book {
            storage_id: *storage_id,
            ring: KeyRing::default(),
            raised: BTreeMap::new(),
            additions: 0,
            changes: BTreeMap::new(),
            waiting: BTreeMap::new(),
            newer: BTreeMap::new(),
            ways: Vec::new(),
            former_ways: Vec::new(),
            view: None,
            files: BTreeMap::new(),
            unread: None,
            goes_on_without_unread: false,
            sources: BTreeMap::new(),
            unused: BTreeMap::new(),
            copied: BTreeMap::new(),
            again: BTreeMap::new(),
            compared: None,
            compared_whole: None,
            bytes_read: 0,
            kept: BTreeSet::new(),
            looked: Looked::default(),
            is_saved: false,
            bad_copies: BTreeSet::new(),
            told: BTreeSet::new(),
        }
    }

    /// Reads the copies, and of the folder what is not among them. The lock of
    /// the state has to be held.
    ///
    /// `NoStorage` if there is nothing of a storage in the folder: it is not
    /// synced yet, or the drive is not there. If nothing can be saved, for
    /// example because the disk is full, it opens for reading.
    pub fn open<D: Disk, L: Disk>(
        shelf: &mut Shelf<'_, D, L>,
        storage_id: &[u8; 16],
    ) -> Result<(Book, Looked), Error> {
        shelf.copies.remove_leftovers()?;
        let mut book = Book::new(storage_id);
        for (change, signer, naming) in shelf.notes.naming() {
            for (at, hash) in &naming.files {
                let file = FileRef {
                    hash: *hash,
                    signer: *signer,
                    root: *change,
                };
                book.files.insert(at.clone(), file);
            }
        }
        let looked = book.refresh(shelf)?;
        Ok((book, looked))
    }

    /// What is in the folder about this storage, without a state and without
    /// writing anything anywhere. For a device that does not know it yet.
    pub fn look_only<D: Disk>(store: &Store<D>, storage_id: &[u8; 16]) -> Result<Book, Error> {
        let mut book = Book::new(storage_id);
        let from: Reader<D, D> = Reader {
            store,
            copies: None,
        };
        book.sources = sources(&from)?;
        book.read_changes(&from, 0);
        book.view = book.view_of_all();
        book.read_ways(&from);
        Ok(book)
    }

    /// Looks at the names in the folder, and reads what is new. To be called
    /// before every write.
    ///
    /// After an error, and after [`News::NotSaved`], [`Book::waits_for`] keeps
    /// the device from writing until another look succeeds.
    pub fn refresh<D: Disk, L: Disk>(
        &mut self,
        shelf: &mut Shelf<'_, D, L>,
    ) -> Result<Looked, Error> {
        self.is_saved = false;
        self.unread = None;
        let from = shelf.reader();
        self.sources = sources(&from)?;
        self.leave_out_what_is_gone();
        let known = self.changes.len();
        self.trust_copies(shelf);
        self.look_again(&from, shelf.notes, AccessKind::Change);
        self.read_changes(&from, known);
        self.recognise_newer(shelf.notes);
        let are_changes_saved = self.keep_changes(shelf);
        self.look_again(&from, shelf.notes, AccessKind::Ways);
        self.read_ways(&from);
        let are_saved = are_changes_saved.and(self.keep_ways(shelf));
        self.compare_places(shelf.store);
        let in_turn = self.next_to_compare();
        let _ = self.compare(shelf.store, &in_turn);
        self.note(shelf);
        self.tell_unread();
        Ok(self.take_looked(are_saved))
    }

    /// What the caller has not been told yet. What is not saved can be read all
    /// the same.
    fn take_looked(&mut self, are_saved: io::Result<()>) -> Looked {
        self.is_saved = are_saved.is_ok();
        if let Err(e) = are_saved {
            self.looked.news.push(News::NotSaved(e));
        }
        let kept = self.view.iter().flat_map(View::kept).copied().collect();
        let mut looked = mem::take(&mut self.looked);
        looked.are_others_kept = self.kept != kept;
        self.kept = kept;
        looked
    }

    // What is known.

    /// `None` until the first change is here.
    pub fn view(&self) -> Option<&View> {
        self.view.as_ref()
    }

    pub fn changes(&self) -> &BTreeMap<Id, Change> {
        &self.changes
    }

    /// Of everybody about whom a change that is here says something.
    pub fn keys_of(&self, who: &Id) -> Option<&PublicKeys> {
        self.shared_keys_of(who).map(|keys| &**keys)
    }

    /// The same, to be named in a new change.
    pub fn shared_keys_of(&self, who: &Id) -> Option<&Arc<PublicKeys>> {
        self.ring.get(who)
    }

    /// Whether the folder has this change under its own name, as far as the last
    /// look and what was put back since tell.
    pub fn is_in_folder(&self, change: &Id) -> bool {
        let copied = self.copied.get(&change_file(change));
        copied.is_some_and(|copied| copied.is_in_place && !copied.is_damaged)
    }

    /// Those of members, also the ones that others replace.
    pub fn ways(&self) -> &[WaysFile] {
        &self.ways
    }

    /// The same, and those of whoever is nobody any more, as far as they were in the folder.
    /// Those open nothing, but others can know the passwords in them. Of all former members
    /// together as many are read as of one member.
    pub fn all_ways(&self) -> impl Iterator<Item = &WaysFile> {
        self.ways.iter().chain(&self.former_ways)
    }

    /// Whether there are ways of this person, who can be nobody any more, that would open
    /// them as a member: earlier ways stay known when their file is gone.
    pub fn has_ways(&self, who: &Id) -> bool {
        let mut theirs = self.all_ways().filter(|file| file.member == *who);
        theirs.any(|file| self.sources.contains_key(&ways_file(&file.hash)))
    }

    /// The changes of a later version that are there. Those by people who have no
    /// say about versions stop nothing, but a check should name them.
    pub fn newer(&self) -> impl Iterator<Item = &NewerChange> {
        self.newer.values()
    }

    /// The headers that were seen and are still there, as far as is known.
    #[cfg(test)]
    pub fn files(&self) -> impl Iterator<Item = (&Place, &FileRef)> {
        self.files.iter()
    }

    /// The files of `config/` that are of no use, and why.
    pub fn unused(&self) -> impl Iterator<Item = (&AccessFile, &Unused)> {
        self.unused.iter().map(|(file, (_, why))| (file, why))
    }

    /// The files of which this device has a copy, and the folder nothing, under no
    /// name.
    pub fn gone(&self) -> Vec<AccessFile> {
        let mut gone = self.absent();
        gone.retain(|file| {
            let mut sources = self.sources.get(file).into_iter().flatten();
            sources.all(|source| matches!(source, Source::Copy))
        });
        gone
    }

    /// Something is known to be on its way, or cannot be read, that can make a
    /// member of somebody or be their way to sign in. Anybody can leave something
    /// that looks like it.
    pub fn is_in_part(&self) -> bool {
        let is_waiting = |(_, why): (_, &Unused)| match why {
            Unused::Partial | Unused::NotYet { .. } => true,
            Unused::NoKeys { .. } | Unused::Unread { .. } => true,
            // The change that makes its signer an Admin can be missing.
            Unused::NoSay(starts) => starts.iter().any(|one| one.storage_id == self.storage_id),
            Unused::NotAMember(_) | Unused::TooMany | Unused::Never(_) => false,
        };
        let names_missing = |view: &View| view.changes_naming_missing().next().is_some();
        self.unused().any(is_waiting)
            || self.view.as_ref().is_some_and(names_missing)
            || self.is_somebody_without_ways()
    }

    /// Why others than `me` can have or have had ways to sign in with which nothing can be
    /// compared; without what it costs to try those that are here.
    ///
    /// These are no reasons, or there would always be one:
    ///
    /// - Ways of somebody of whom no change here has the keys. An interrupted change
    ///   leaves them.
    /// - A change by somebody who has no say. Any Editor can leave one.
    /// - A missing change that the person has decided to go on without.
    pub fn doubts(&self, notes: &Notes, me: Option<&Id>) -> Doubts {
        let hashes: BTreeSet<&Id> = self.all_ways().map(|file| &file.hash).collect();
        let is_in_doubt = |(file, why): &(&AccessFile, &Unused)| match why {
            Unused::Partial => true,
            Unused::NotAMember(_) => !hashes.contains(&file.hash),
            // About a change that cannot be read the person is asked as about others.
            Unused::Unread { .. }
            // Whoever knows a shared password can leave so many that the one in use is
            // not read.
            | Unused::TooMany
            | Unused::Never(FormatError::UnknownVersion(_)) => file.kind == AccessKind::Ways,
            _ => false,
        };
        let unused = self.unused().filter(is_in_doubt).map(|(file, _)| *file);
        let mut files: BTreeSet<AccessFile> = unused.collect();
        let is_unknown = |way: WayOf<'_>| way.kind() == WayKind::Unknown;
        for file in self.all_ways().filter(|file| Some(&file.member) != me) {
            if file.ways().any(is_unknown) {
                files.insert(ways_file(&file.hash));
            }
            let replaced = file.replaces.iter().map(ways_file);
            files.extend(replaced.filter(|file| !self.sources.contains_key(file)));
        }

        // Also of whom only the removal is here.
        let said = self.changes.values().flat_map(|change| &change.people);
        let mut people: BTreeSet<Id> = said.map(|about| about.who).collect();
        // The Owner can have none for good, and no password in any case.
        people.retain(|who| Some(who) != me && !is_owner(who, &self.storage_id));
        for file in self.all_ways() {
            people.remove(&file.member);
        }
        for (_, why) in self.unused() {
            if let Unused::NotAMember(who) = why {
                people.remove(who);
            }
        }
        let missing = self.missing(notes).into_iter();
        let missing = missing.filter(|missing| !missing.is_answered);
        Doubts {
            files,
            people,
            changes: missing.map(|missing| missing.what).collect(),
            ..Doubts::default()
        }
    }

    fn is_somebody_without_ways(&self) -> bool {
        // The Owner can have none for good.
        let has_none = |(who, role): (Id, Role)| {
            role < Role::Owner && !self.ways.iter().any(|file| file.member == who)
        };
        let mut members = self.view.iter().flat_map(|view| view.members());
        members.any(has_none)
    }

    /// Opens the roots that these identities can get.
    pub fn open_roots<D: Disk, L: Disk>(
        &self,
        store: &Store<D>,
        copies: &Copies<L>,
        me: &[&Identity],
    ) -> Roots {
        let Some(view) = &self.view else {
            return Roots::default();
        };
        let read = |change: &Id| self.file_of(store, copies, change);
        open_roots(view, &self.changes, me, read)
    }

    /// The same, for a person who wants to know of every fault in them.
    pub fn roots_of_all<D: Disk, L: Disk>(
        &self,
        store: &Store<D>,
        copies: &Copies<L>,
        me: &[&Identity],
    ) -> Roots {
        let read = |change: &Id| self.file_of(store, copies, change);
        let view = self.view.iter();
        let mut roots = view.map(|view| open_roots_of_all(view, &self.changes, me, read));
        roots.next().unwrap_or_default()
    }

    /// Whether a later version by this person means that this device only reads.
    pub fn announces(&self, who: &Id) -> bool {
        let mut view = self.view.iter();
        view.any(|view| announces(view, &self.storage_id, who))
    }

    /// What a new change is worked out from. Whoever makes one asks
    /// [`Book::waits_for`] before: that a change is missing because this device
    /// has lost it, or cannot read it, is not in here.
    pub fn basis(&self, notes: &Notes) -> Basis<'_> {
        let is_here = |change: &Id| self.view.as_ref().is_some_and(|view| view.is_here(change));
        let naming = notes.naming().filter(|(change, ..)| !is_here(change));
        let gone = naming.flat_map(|(change, signer, naming)| {
            let files = naming.files.iter();
            files.map(|(_, hash)| FileRef {
                hash: *hash,
                signer: *signer,
                root: *change,
            })
        });
        Basis {
            book: self,
            // Also those that are gone or replaced and name what is missing.
            files: self.files.values().copied().chain(gone).collect(),
            newer: self.newer.values().cloned().collect(),
            newer_and_gone: self.newer_and_gone(notes).cloned().collect(),
            were_all_read: self.is_saved
                && self
                    .unread
                    .as_ref()
                    .is_some_and(|unread| unread.is_empty() || self.goes_on_without_unread),
        }
    }

    /// The file of a change with room in front of it, if it is what its name
    /// says.
    fn file_of<D: Disk, L: Disk>(
        &self,
        store: &Store<D>,
        copies: &Copies<L>,
        change: &Id,
    ) -> Option<Vec<u8>> {
        let from = Reader {
            store,
            copies: Some(copies),
        };
        let file = change_file(change);
        let sources = self.sources.get(&file).into_iter().flatten();
        // One that has just been copied is not among them yet.
        let mut sources = [&Source::Copy].into_iter().chain(sources);
        let room = ChangeFile::ROOM_IN_FRONT;
        sources.find_map(|source| from.whole(source, &file, room).ok())
    }

    // Reading.

    fn leave_out_what_is_gone(&mut self) {
        let is_there =
            |kind, hash: &Id| self.sources.contains_key(&AccessFile { kind, hash: *hash });
        self.unused
            .retain(|file, _| self.sources.contains_key(file));
        self.newer
            .retain(|hash, _| is_there(AccessKind::Change, hash));
        self.ways
            .retain(|file| is_there(AccessKind::Ways, &file.hash));
        self.waiting
            .retain(|hash, _| is_there(AccessKind::Change, hash));
        self.copied.retain(|file, _| {
            let sources = self.sources.get(file);
            sources.is_some_and(|sources| sources.contains(&Source::Copy))
        });
        // What is not kept can disappear at any time.
        let before = self.changes.len();
        self.changes
            .retain(|hash, _| is_there(AccessKind::Change, hash));
        if self.changes.len() < before {
            self.make_ring_anew();
        }
    }

    /// Takes in the copies that this device has made. Nobody else can write
    /// there, so their signatures are not checked again.
    fn trust_copies<D, L: Disk>(&mut self, shelf: &Shelf<'_, D, L>) {
        let new = self.sources.iter().filter(|(file, sources)| {
            file.kind == AccessKind::Change
                && sources.contains(&Source::Copy)
                && !self.is_known(file)
                // One that does not fit is not read at every look.
                && !self.unused.contains_key(file)
                // Otherwise the state was started anew, and what was there
                // before is checked like a file by anybody.
                && shelf.notes.has_copy(file)
        });
        let new: Vec<AccessFile> = new.map(|(file, _)| *file).collect();
        for file in new {
            let buffer = shelf.copies.read(&file, ChangeFile::ROOM_IN_FRONT);
            let whole = buffer.map(|buffer| ChangeFile::read(buffer, &file.hash, &self.storage_id));
            // One that does not fit is told when it is looked at like a file.
            let Ok(Ok(whole)) = whole else {
                continue;
            };
            // One of a later version goes the way of all others.
            if let Ok(change) = whole.trust_own_copy(&self.ring) {
                self.copied.insert(file, Copied::new(whole.bytes()));
                self.waiting.insert(file.hash, change);
            }
        }
    }

    fn is_known(&self, file: &AccessFile) -> bool {
        let hash = &file.hash;
        match file.kind {
            AccessKind::Change => {
                self.changes.contains_key(hash)
                    || self.waiting.contains_key(hash)
                    || self.newer.contains_key(hash)
            }
            AccessKind::Ways => self.ways.iter().any(|file| file.hash == *hash),
        }
    }

    /// Those that were not looked at where they are now.
    fn new_files(&self, kind: AccessKind) -> Vec<AccessFile> {
        let new = self.sources.iter().filter(|(file, sources)| {
            let looked_at = self.unused.get(file).map(|(sources, _)| sources);
            file.kind == kind && !self.is_known(file) && looked_at != Some(sources)
        });
        new.map(|(file, _)| *file).collect()
    }

    /// Reads all changes that are new. One that is here can make another one
    /// so, in any order, and this goes on until nothing more follows. `known`
    /// is how many were here before something was added.
    fn read_changes<D: Disk, L: Disk>(&mut self, from: &Reader<'_, D, L>, mut known: usize) {
        self.add_waiting();
        let mut to_read = self.new_files(AccessKind::Change);
        loop {
            for file in to_read {
                self.look_at(from, &file);
            }
            self.add_waiting();
            if self.changes.len() == known {
                return;
            }
            known = self.changes.len();
            let can_be_here = self.unused.iter().filter(|(_, (_, why))| match why {
                Unused::NoSay(starts) | Unused::Unread { starts, .. } => {
                    let mut starts = starts.iter();
                    starts.any(|start| self.ring.can_use(start, &self.storage_id))
                }
                Unused::NotYet { by, seen } => self.seen_of(by) != *seen,
                _ => false,
            });
            to_read = can_be_here.map(|(file, _)| *file).collect();
        }
    }

    /// Of a change of a later version that was read once, the name says enough.
    /// So it is there also if its file cannot be read or is not downloaded, but
    /// not if something else is in its place.
    fn recognise_newer(&mut self, notes: &Notes) {
        for newer in notes.newer() {
            match self.unused.get(&change_file(&newer.hash)) {
                Some((_, Unused::Unread { .. })) => {
                    self.newer.insert(newer.hash, newer.clone());
                }
                Some(_) => drop(self.newer.remove(&newer.hash)),
                None => {}
            }
        }
    }

    /// Whether the keys of a signer are here, and by how many changes they were
    /// made an Admin. As long as nothing of it is different, a change by them
    /// that was not here still is not, and it can have 64 MiB.
    fn seen_of(&self, signer: &Id) -> (bool, usize) {
        let raised = self.raised.get(signer).copied().unwrap_or_default();
        (self.ring.get(signer).is_some(), raised)
    }

    fn add_waiting(&mut self) {
        loop {
            let before = self.changes.len();
            for (hash, change) in mem::take(&mut self.waiting) {
                if let Some(change) = self.add(change) {
                    self.waiting.insert(hash, change);
                }
            }
            if self.changes.len() == before {
                return;
            }
        }
    }

    /// Takes a change in if it is here in the sense of the format, and gives it
    /// back otherwise.
    fn add(&mut self, change: Change) -> Option<Change> {
        let signer = &change.signer;
        // The ring takes whatever says that it is by the Owner. That has to be
        // proven by an entry, also for a copy of this device.
        let has_keys = self.ring.get(signer).is_some()
            || change.people.iter().any(|about| about.who == *signer);
        if !has_keys || !self.ring.add(&change) {
            return Some(change);
        }
        for about in &change.people {
            if about.role == Role::Admin {
                *self.raised.entry(about.who).or_default() += 1;
            }
        }
        self.additions += 1;
        self.changes.insert(change.hash, change);
        None
    }

    /// After a change was taken away: its keys go with it.
    fn make_ring_anew(&mut self) {
        self.ring = KeyRing::default();
        self.waiting.append(&mut self.changes);
        self.add_waiting();
    }

    fn view_of_all(&self) -> Option<View> {
        let changes = self.changes.values().map(Facts::from);
        View::new(&self.storage_id, changes, self.files.values())
    }

    /// Looks once more at some files that were of no use: by now they can have
    /// arrived. First at changes that are missing, so that nobody can hide one
    /// of them behind thousands of others.
    fn look_again<D: Disk, L: Disk>(
        &mut self,
        from: &Reader<'_, D, L>,
        notes: &Notes,
        kind: AccessKind,
    ) {
        let unsure = self.unused.iter().filter(|(file, (_, why))| {
            let is_unsure = matches!(
                why,
                Unused::Partial | Unused::NoSay(_) | Unused::Unread { .. }
            );
            file.kind == kind && is_unsure
        });
        let unsure: Vec<AccessFile> = unsure.map(|(file, _)| *file).collect();
        let (named, others) = match kind {
            AccessKind::Change if !unsure.is_empty() => self.part_by_names(unsure, notes),
            _ => (Vec::new(), unsure),
        };
        for (is_named, mut files) in [(true, named), (false, others)] {
            let turn = (kind, is_named);
            if let Some(last) = self.again.get(&turn) {
                let next = files.partition_point(|file| file <= last);
                files.rotate_left(next);
            }
            let until = self.bytes_read + AGAIN;
            for file in files {
                if self.bytes_read >= until {
                    break;
                }
                self.look_at(from, &file);
                self.again.insert(turn, file);
            }
        }
    }

    /// Those that something names which counts, or that were here before, and
    /// the others.
    fn part_by_names(
        &self,
        files: Vec<AccessFile>,
        notes: &Notes,
    ) -> (Vec<AccessFile>, Vec<AccessFile>) {
        let mut one_by_one = BTreeSet::new();
        let mut by = Vec::new();
        for missing in self.missing(notes) {
            let is_unread = |trace: &Trace| matches!(trace, Trace::Unread { .. });
            match missing.what {
                _ if missing.traces.iter().all(is_unread) => {}
                What::Change(change) => drop(one_by_one.insert(change)),
                What::AllNamedBy(change) => by.extend(self.changes.get(&change)),
            }
        }
        files.into_iter().partition(|file| {
            one_by_one.contains(&file.hash) || by.iter().any(|by| by.knows(&file.hash))
        })
    }

    /// Reads a file wherever it was found, and takes it in or remembers why
    /// not.
    fn look_at<D: Disk, L: Disk>(&mut self, from: &Reader<'_, D, L>, file: &AccessFile) {
        let sources = self.sources.get(file).cloned().unwrap_or_default();
        let mut starts = Vec::new();
        let mut unread = None;
        let mut why = None;
        for source in &sources {
            self.bytes_read += OPENING;
            let result = match (file.kind, source) {
                (AccessKind::Change, Source::Folder(path)) => {
                    let start = from.store.start_at(path, Start::LEN);
                    match start.map(|bytes| Start::read(&bytes)) {
                        Ok(Ok(start)) if self.ring.can_use(&start, &self.storage_id) => {
                            self.read_change(from, source, file)
                        }
                        Ok(Ok(start)) => {
                            starts.push(start);
                            continue;
                        }
                        Ok(Err(_)) => Ok(Some(Unused::Partial)),
                        Err(e) => Err(e),
                    }
                }
                (AccessKind::Change, _) => self.read_change(from, source, file),
                (AccessKind::Ways, _) => self.read_ways_file(from, source, file),
            };
            match result {
                // The same content is the same everywhere.
                Ok(None) => {
                    self.unused.remove(file);
                    return;
                }
                Ok(Some(Unused::Partial)) => {
                    if *source == Source::Copy {
                        self.bad_copies.insert(*file);
                    }
                }
                Ok(Some(reason)) => {
                    why = Some(reason);
                    break;
                }
                Err(e) => match source {
                    Source::Copy => {
                        self.bad_copies.insert(*file);
                    }
                    Source::Folder(path) | Source::NotDownloaded(path) if is_failed_read(&e) => {
                        unread = Some(path.clone());
                    }
                    _ => {}
                },
            }
        }
        let why = why.unwrap_or(match unread {
            Some(path) => Unused::Unread { path, starts },
            None if starts.is_empty() => Unused::Partial,
            None => Unused::NoSay(starts),
        });
        self.unused.insert(*file, (sources, why));
    }

    /// `None` if the change is here now, or is one of a later version.
    fn read_change<D: Disk, L: Disk>(
        &mut self,
        from: &Reader<'_, D, L>,
        source: &Source,
        file: &AccessFile,
    ) -> io::Result<Option<Unused>> {
        let buffer = from.read(source, file, ChangeFile::ROOM_IN_FRONT)?;
        self.bytes_read += buffer.len();
        let mut whole = match ChangeFile::read(buffer, &file.hash, &self.storage_id) {
            Ok(whole) => whole,
            Err(e @ FormatError::AuthFailed) => return Ok(Some(Unused::Never(e))),
            Err(_) => return Ok(Some(Unused::Partial)),
        };
        let by = whole.start().signer;
        let seen = self.seen_of(&by);
        let not_yet = Ok(Some(Unused::NotYet { by, seen }));
        match whole.check(&self.ring) {
            Ok(Checked::Change(change)) => {
                if self.add(change).is_some() {
                    return not_yet;
                }
            }
            Ok(Checked::Newer(newer)) => {
                self.newer.insert(file.hash, newer);
                return Ok(None);
            }
            Err(FormatError::UnknownSigner) => return not_yet,
            Err(e) => return Ok(Some(Unused::Never(e))),
        }
        if *source == Source::Copy {
            self.copied.insert(*file, Copied::new(whole.bytes()));
        }
        Ok(None)
    }

    /// Reads all files with ways to sign in that are new, or that are of
    /// somebody who may have become a member.
    fn read_ways<D: Disk, L: Disk>(&mut self, from: &Reader<'_, D, L>) {
        let view = self.view.as_ref();
        let is_member = |who: &Id| view.is_some_and(|view| view.role(who) > Role::Nobody);
        self.ways.retain(|file| is_member(&file.member));
        self.former_ways.retain(|file| !is_member(&file.member));
        let mut to_read = self.new_files(AccessKind::Ways);
        let can_be_used = self.unused.iter().filter(|(_, (_, why))| match why {
            Unused::NoKeys { additions } => *additions != self.additions,
            Unused::NotAMember(who) => is_member(who),
            _ => false,
        });
        to_read.extend(can_be_used.map(|(file, _)| *file));
        for file in to_read {
            self.look_at(from, &file);
        }
    }

    /// `None` if the ways in it are those of a member.
    fn read_ways_file<D: Disk, L: Disk>(
        &mut self,
        from: &Reader<'_, D, L>,
        source: &Source,
        file: &AccessFile,
    ) -> io::Result<Option<Unused>> {
        let bytes = from.read(source, file, 0)?;
        self.bytes_read += bytes.len();
        let ways = match WaysFile::read(&bytes, &file.hash, &self.storage_id, &self.ring) {
            Ok(ways) => ways,
            Err(FormatError::Malformed | FormatError::TooLarge) => {
                return Ok(Some(Unused::Partial));
            }
            Err(FormatError::UnknownSigner) => {
                let additions = self.additions;
                return Ok(Some(Unused::NoKeys { additions }));
            }
            Err(e) => return Ok(Some(Unused::Never(e))),
        };
        let member = ways.member;
        let role = self.view.as_ref().map(|view| view.role(&member));
        if role.is_none_or(|role| role == Role::Nobody) {
            let is_new = self.former_ways.iter().all(|one| one.hash != ways.hash);
            if is_new && self.former_ways.len() < MOST_WAYS_FILES {
                self.former_ways.push(ways);
            }
            return Ok(Some(Unused::NotAMember(member)));
        }
        let theirs = self.ways.iter().filter(|file| file.member == member);
        if theirs.count() >= MOST_WAYS_FILES && *source != Source::Copy {
            return Ok(Some(Unused::TooMany));
        }
        self.ways.push(ways);
        if *source == Source::Copy {
            self.copied.insert(*file, Copied::new(&bytes));
        }
        Ok(None)
    }

    /// The ways in a file that this device has made.
    pub fn ways_in(&self, file: &AccessFile, bytes: &[u8]) -> Option<WaysFile> {
        WaysFile::read(bytes, &file.hash, &self.storage_id, &self.ring).ok()
    }

    // Copies.

    /// Works out what all changes say, and makes copies of those that are kept
    /// now. When it succeeds, each copy is flushed.
    fn keep_changes<D: Disk, L: Disk>(&mut self, shelf: &mut Shelf<'_, D, L>) -> io::Result<()> {
        loop {
            self.view = self.view_of_all();
            // Before anything that can fail: what is gone when a copy of it is
            // made at last was here once, and is missing.
            self.note_seen(shelf);
            let kept = self.view.iter().flat_map(View::kept);
            let due = kept.map(change_file);
            let due: Vec<_> = due
                .filter(|file| !self.is_copied(file, shelf.notes))
                .collect();
            let mut are_there = true;
            let mut failed = Ok(());
            for file in due {
                match self.copy(shelf, &file) {
                    Ok(true) => self.looked.arrived.push(file.hash),
                    Ok(false) => {
                        self.changes.remove(&file.hash);
                        are_there = false;
                    }
                    Err(e) => {
                        failed = Err(e);
                        break;
                    }
                }
            }
            if are_there {
                return failed;
            }
            self.make_ring_anew();
        }
    }

    /// Whether there is a copy that will be there after a power loss too. If the
    /// notes do not say so, whoever made it can have been interrupted before it
    /// was flushed, and it is made again.
    fn is_copied(&self, file: &AccessFile, notes: &Notes) -> bool {
        self.copied.contains_key(file) && notes.has_copy(file)
    }

    /// Makes copies of the ways to sign in that members use, and then removes
    /// those that others have replaced. One that this device still makes stays:
    /// without a copy it would count as never made.
    fn keep_ways<D: Disk, L: Disk>(&mut self, shelf: &mut Shelf<'_, D, L>) -> io::Result<()> {
        let in_use = loop {
            let in_use = self.ways_in_use();
            let mut due = in_use
                .iter()
                .filter(|file| !self.is_copied(file, shelf.notes));
            let Some(file) = due.next().copied() else {
                break in_use;
            };
            if !self.copy(shelf, &file)? {
                self.ways.retain(|ways| ways.hash != file.hash);
            }
        };
        for ways in &self.ways {
            let file = ways_file(&ways.hash);
            let is_made = !shelf.notes.making().any(|one| *one == file);
            if self.copied.contains_key(&file) && !in_use.contains(&file) && is_made {
                shelf.copies.remove_ways(&ways.hash)?;
                self.copied.remove(&file);
                shelf.notes.copy_is_gone(&file);
            }
        }
        Ok(())
    }

    fn ways_in_use(&self) -> BTreeSet<AccessFile> {
        let members: BTreeSet<&Id> = self.ways.iter().map(|file| &file.member).collect();
        let in_use = members
            .into_iter()
            .flat_map(|who| ways_in_use(&self.ways, who));
        in_use.map(|file| ways_file(&file.hash)).collect()
    }

    /// Whether there is a copy of this file now. Not if it is gone from the
    /// folder since it was checked, or is another one.
    fn copy<D: Disk, L: Disk>(
        &mut self,
        shelf: &mut Shelf<'_, D, L>,
        file: &AccessFile,
    ) -> io::Result<bool> {
        let from = shelf.reader();
        let sources = self.sources.get(file).cloned().unwrap_or_default();
        let mut why = Unused::Partial;
        for source in &sources {
            match from.whole(source, file, 0) {
                Ok(bytes) => {
                    // One that was there before can have had a mark.
                    shelf.notes.copy_is_gone(file);
                    shelf.copies.put(file, &bytes)?;
                    self.copied.insert(*file, Copied::new(&bytes));
                    self.bad_copies.remove(file);
                    shelf.notes.copy_is_made(file);
                    return Ok(true);
                }
                Err(e) => match source {
                    Source::Folder(path) | Source::NotDownloaded(path) if is_failed_read(&e) => {
                        let (path, starts) = (path.clone(), Vec::new());
                        why = Unused::Unread { path, starts };
                    }
                    _ => {}
                },
            }
        }
        self.unused.insert(*file, (sources, why));
        Ok(false)
    }

    // Putting back.

    /// Of which files the folder has none under the right name, or one of
    /// another length. At each look the length is asked for where it is not
    /// known to be right, and of [`LENGTHS`] others.
    fn compare_places<D: Disk>(&mut self, store: &Store<D>) {
        let first = self.compared.map_or(Unbounded, Excluded);
        let next = self.copied.range((first, Unbounded));
        let in_turn = next.chain(&self.copied).map(|(file, _)| *file);
        let in_turn: Vec<AccessFile> = in_turn.take(LENGTHS.min(self.copied.len())).collect();
        self.compared = in_turn.last().copied();
        for file in &in_turn {
            let copied = self.copied.get_mut(file).expect("it is one of them");
            copied.is_in_place = false;
        }
        for (file, copied) in &mut self.copied {
            let sources = self.sources.get(file).map_or(&[][..], Vec::as_slice);
            let is_stuck = !copied.stuck.is_empty() && copied.stuck == sources;
            let has_its_name = is_stuck || sources.contains(&Source::Folder(file.path()));
            let has_its_length = || {
                let len = store.access_file_len(file);
                len.is_ok_and(|len| len == copied.len)
            };
            copied.is_in_place = has_its_name && (copied.is_in_place || has_its_length());
        }
    }

    /// Which files are compared whole at this look. Most programs look once and
    /// end, so the first look starts anywhere. A file that is larger than all
    /// that can be read now has its turn only now and then.
    fn next_to_compare(&mut self) -> Vec<AccessFile> {
        let in_place = self.copied.iter().filter(|(_, copied)| copied.is_in_place);
        let mut files: Vec<_> = in_place.map(|(file, copied)| (*file, copied.len)).collect();
        if files.is_empty() {
            return Vec::new();
        }
        let next = match &self.compared_whole {
            Some(last) => files.partition_point(|(file, _)| file <= last),
            None => usize::try_from(random_below(files.len() as u64)).expect("it is an index"),
        };
        files.rotate_left(next);
        let mut due = Vec::new();
        let mut left = WHOLE;
        for (file, len) in files {
            let costs = len.max(OPENING as u64);
            if costs <= left || random_below(costs) < left {
                due.push(file);
            }
            self.compared_whole = Some(file);
            left = left.saturating_sub(costs);
            if left == 0 {
                break;
            }
        }
        due
    }

    /// Compares every file in the folder that is among the copies with the hash
    /// in its name. [`Book::put_back`] replaces the damaged ones.
    ///
    /// This reads all of them, so only a person who asks for it should wait for
    /// it. A look compares only some, see [`WHOLE`].
    pub fn compare_whole<D: Disk>(&mut self, store: &Store<D>) -> Compared {
        let in_place = self.copied.iter().filter(|(_, copied)| copied.is_in_place);
        let in_place: Vec<AccessFile> = in_place.map(|(file, _)| *file).collect();
        let unread = self.compare(store, &in_place);
        let copied = self.copied.iter();
        let damaged = copied.filter(|(_, copied)| copied.is_in_place && copied.is_damaged);
        Compared {
            damaged: damaged.map(|(file, _)| *file).collect(),
            unread,
        }
    }

    /// Gives back the ones that the system does not give.
    fn compare<D: Disk>(&mut self, store: &Store<D>, files: &[AccessFile]) -> Vec<AccessFile> {
        let from: Reader<D, D> = Reader {
            store,
            copies: None,
        };
        let mut unread = Vec::new();
        for file in files {
            let read = from.whole(&Source::Folder(file.path()), file, 0);
            let copied = self.copied.get_mut(file).expect("it is one of them");
            copied.is_damaged = read.as_ref().is_err_and(|e| !is_failed_read(e));
            if read.is_err() && !copied.is_damaged {
                unread.push(*file);
            }
        }
        unread
    }

    /// The files that every device keeps and that are not in the folder as they
    /// should be.
    fn absent(&self) -> Vec<AccessFile> {
        let in_use = self.ways_in_use();
        let absent = self.copied.iter().filter(|(file, copied)| {
            let is_wanted = file.kind == AccessKind::Change || in_use.contains(file);
            is_wanted && (!copied.is_in_place || copied.is_damaged)
        });
        absent.map(|(file, _)| *file).collect()
    }

    /// Puts back into the folder what is missing there or damaged, and gives
    /// names their case back. To be called after every look, also while this
    /// device may write nothing else, but not by somebody who only checks the
    /// storage.
    ///
    /// A file that cannot be put back does not stop the others. One that a sync
    /// client says is not downloaded is put back too: anybody can leave a file
    /// that says so, and a second one with the same content does no harm.
    pub fn put_back<D: Disk, L: Disk>(
        &mut self,
        store: &Store<D>,
        copies: &Copies<L>,
    ) -> Vec<News> {
        let mut news = Vec::new();
        let mut absent = self.absent();
        // A new recovery key opens the Owner last, see `People::set_ways`. So
        // these files wait until all other ways are in place.
        let ways = self.ways.iter();
        let owners = ways.filter(|file| is_owner(&file.member, &self.storage_id));
        let owners: BTreeSet<Id> = owners.map(|file| file.hash).collect();
        let is_owners =
            |file: &AccessFile| file.kind == AccessKind::Ways && owners.contains(&file.hash);
        absent.sort_by_key(is_owners);
        let mut are_ways_absent = false;
        // Something can be in the place of the whole folder as well.
        if !absent.is_empty() && store.access_files().is_err_and(|e| is_in_the_way(&e)) {
            let path = layout::CONFIGS.to_string();
            if self.told.insert(path.clone()) {
                news.push(News::InTheWay { path });
            }
            return news;
        }
        let mut count = 0;
        let mut failed: Option<(usize, io::Error)> = None;
        for (done, file) in absent.iter().enumerate() {
            if are_ways_absent && is_owners(file) {
                failed.iter_mut().for_each(|(files, _)| *files += 1);
                continue;
            }
            let outcome = self.put_back_one(store, copies, file);
            are_ways_absent |= outcome.is_err() && file.kind == AccessKind::Ways;
            match outcome {
                Ok(outcome) => {
                    let copied = self.copied.get_mut(file).expect("it is absent");
                    copied.is_in_place = true;
                    copied.is_damaged = false;
                    count += usize::from(matches!(outcome, Outcome::Done));
                    if let Outcome::Stuck { path } = outcome {
                        copied.stuck = self.sources.get(file).cloned().unwrap_or_default();
                        if self.told.insert(path.clone()) {
                            news.push(News::InTheWay { path });
                        }
                    }
                }
                Err(e) if is_in_the_way(&e) => {
                    let path = file.path();
                    if self.told.insert(path.clone()) {
                        news.push(News::InTheWay { path });
                    }
                }
                Err(e) if is_for_all(&e) => {
                    let files = failed.map_or(0, |(files, _)| files) + absent.len() - done;
                    failed = Some((files, e));
                    break;
                }
                Err(e) => failed.get_or_insert((0, e)).0 += 1,
            }
        }
        if let Some((files, error)) = failed
            && self.told.insert(format!("{:?}", error.kind()))
        {
            news.push(News::NotPutBack { files, error });
        }
        if count > 0 {
            news.push(News::PutBack(count));
        }
        news
    }

    fn put_back_one<D: Disk, L: Disk>(
        &self,
        store: &Store<D>,
        copies: &Copies<L>,
        file: &AccessFile,
    ) -> io::Result<Outcome> {
        let from = Reader {
            store,
            copies: Some(copies),
        };
        let right = file.path();
        let mut has_its_name = false;
        // A folder would refuse the file only after all of it was written.
        match store.access_file_len(file) {
            Err(e) if is_in_the_way(&e) => return Err(e),
            _ => {}
        }
        let mut others = Vec::new();
        for source in self.sources.get(file).into_iter().flatten() {
            match source {
                Source::Folder(path) if *path != right => others.push(path),
                Source::Folder(_) => has_its_name = true,
                _ => {}
            }
        }
        // Where case is ignored, this finds it under any of its names.
        let fits = |path: &str| {
            let source = Source::Folder(path.to_string());
            from.whole(&source, file, 0).is_ok()
        };
        let was_there = fits(&right);
        let mut is_there = was_there;
        let mut outcome = match was_there {
            true => Outcome::WasThere,
            false => Outcome::Done,
        };
        if !is_there
            && let Some(found) = others.iter().find(|path| fits(path))
            && store.restore_name(found, &right).is_ok()
        {
            is_there = true;
        }
        if !is_there {
            let bytes = from.whole(&Source::Copy, file, 0)?;
            store.put_access_file(file, &bytes)?;
        }
        // What was replaced can have kept its name in another case.
        for found in others {
            match store.restore_name(found, &right) {
                Ok(()) => {
                    outcome = Outcome::Done;
                    has_its_name = true;
                }
                // It is a second file, and both stay, or it has its name now.
                Err(e) if is_in_the_way(&e) || e.kind() == ErrorKind::NotFound => {
                    if was_there
                        && !has_its_name
                        && *found != layout::renaming_path(&right)
                        && let Some(name) = store.in_the_way(found, &right)?
                    {
                        let path = format!("{}/{name}", layout::CONFIGS);
                        // Since the look it can have arrived under its own name.
                        if path != right {
                            outcome = Outcome::Stuck { path };
                        }
                        break;
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(outcome)
    }

    // What is remembered.

    /// The changes that are kept, and those of a later version by whoever has a
    /// say. If one of them is gone later, it is missing.
    fn note_seen<D, L>(&self, shelf: &mut Shelf<'_, D, L>) {
        let Some(view) = &self.view else {
            return;
        };
        for change in view.kept() {
            shelf.notes.arrive(change, shelf.now_ms);
        }
        for newer in self.newer.values() {
            if announces(view, &self.storage_id, &newer.signer) {
                shelf.notes.ask_again(&newer.hash);
            } else if view.role(&newer.signer) != Role::Admin {
                continue;
            }
            shelf.notes.saw_newer(newer);
        }
    }

    /// Brings the notes in line with what is here.
    fn note<D, L>(&mut self, shelf: &mut Shelf<'_, D, L>) {
        let Some(view) = &self.view else {
            return;
        };
        let notes = &mut *shelf.notes;
        note_files(&self.files, view, notes);
        // A later change can name the same two million as one that the person
        // has decided about.
        for (by, names) in view.changes_naming_missing() {
            let all = What::AllNamedBy(*by);
            if notes.goes_on_without(&all) || notes.missing_since(&all).is_some() {
                continue;
            }
            let mut count = 0;
            let mut names = names.inspect(|_| count += 1);
            let are_answered = names.all(|change| self.is_answered(notes, change));
            if are_answered && count > MOST_ONE_BY_ONE {
                notes.go_on_without(all);
            }
        }
        let missing = self.missing(notes);
        let missing = missing.iter().map(|missing| missing.what).collect();
        notes.set_missing(&missing, shelf.now_ms);
    }

    fn tell_unread(&mut self) {
        for (_, why) in self.unused.values() {
            if let Unused::Unread { path, .. } = why
                && self.told.insert(path.clone())
            {
                self.looked.news.push(News::Unread { path: path.clone() });
            }
        }
        for file in &self.bad_copies {
            if self.told.insert(format!("{file:?}")) {
                self.looked.news.push(News::BadCopy(*file));
            }
        }
    }

    // Headers.

    /// The headers that were read at these places, with signatures that are
    /// right, or `None` if there is no such header any more. To be called with
    /// every header before its root is asked for: it can make a change kept,
    /// and then its root can be opened.
    ///
    /// Those with a name that a sync client has given to a second version belong
    /// to them too, here and in [`Book::saw_all`]: what they name can be missing,
    /// and a change that takes a role away has to list them.
    ///
    /// All of one directory together take less time than each by itself.
    pub fn saw<D: Disk, L: Disk>(
        &mut self,
        shelf: &mut Shelf<'_, D, L>,
        seen: impl IntoIterator<Item = (Place, Option<FileRef>)>,
    ) -> Looked {
        let mut is_other = false;
        for (at, file) in seen {
            let before = match file {
                Some(file) => self.files.insert(at.clone(), file),
                None => self.files.remove(&at),
            };
            let Some(view) = self.view.as_mut().filter(|_| before != file) else {
                continue;
            };
            // Nothing can be taken out of a view. What named a change that
            // counts has made no difference to it.
            is_other |= before.is_some_and(|before| {
                !view.counts(&before.root) && view.accepts(&before.signer, &before.hash)
            });
            if let Some(file) = file.filter(|file| names_missing(file, view)) {
                shelf.notes.file_names_missing(&at, &file);
                let what = What::Change(file.root);
                shelf.notes.is_missing(what, shelf.now_ms);
            }
            is_other |= file.is_some_and(|file| view.add_file(&file));
        }
        match is_other {
            true => self.judge_anew(shelf),
            false => Looked::default(),
        }
    }

    /// Every header in the storage, after all of them were asked for, and where
    /// there is one that cannot be read, is not downloaded or is cut short. If
    /// the names in a directory cannot be read, its place has an empty name. What
    /// was seen there before stays, and everything else that is not among `files`
    /// is gone.
    ///
    /// Only after this a change can be made that lists files, and no longer than
    /// until the next look. If something is in `unread`, it also takes
    /// [`Book::go_on_without_unread`].
    pub fn saw_all<D: Disk, L: Disk>(
        &mut self,
        shelf: &mut Shelf<'_, D, L>,
        files: impl IntoIterator<Item = (Place, FileRef)>,
        unread: BTreeSet<Place>,
    ) -> Looked {
        let before = mem::replace(&mut self.files, files.into_iter().collect());
        for (at, file) in before {
            let directory = Place {
                name: String::new(),
                ..at
            };
            if unread.contains(&directory) || unread.contains(&at) {
                self.files.entry(at).or_insert(file);
            }
        }
        if let Some(view) = &self.view {
            note_files(&self.files, view, shelf.notes);
        }
        let looked = self.judge_anew(shelf);
        let is_all = unread.is_empty();
        self.unread = self.is_saved.then_some(unread);
        self.goes_on_without_unread = false;
        // As long as a change is missing it is not certain whose files count, and
        // whoever has decided to go on without it has decided that for nobody else.
        let mut missing = self.missing(shelf.notes).into_iter();
        if let Some(view) = &self.view
            && is_all
            && missing.all(|missing| shelf.notes.everybody_goes_on_without(&missing.what))
        {
            forget_what_does_not_count(view, shelf.notes);
        }
        looked
    }

    /// The headers that could not be read the last time that all were asked for.
    /// `None` if that was before the last look, or if it was not saved.
    pub fn unread(&self) -> Option<&BTreeSet<Place>> {
        self.unread.as_ref()
    }

    /// The person was told that these headers cannot be read, and makes a change
    /// without them. If it lowers or removes whoever has signed them, they count
    /// no more. It holds until the next look, and not if there are others.
    pub fn go_on_without_unread(&mut self, told: &BTreeSet<Place>) {
        let unread = self.unread.as_ref();
        self.goes_on_without_unread = unread.is_some_and(|unread| unread.is_subset(told));
    }

    /// The header that was seen at this place the last time.
    pub fn seen_at(&self, at: &Place) -> Option<&FileRef> {
        self.files.get(at)
    }

    /// The names under which a header was seen in this directory, whatever a sync
    /// client has called it. Those that are not there any more have to be told to
    /// [`Book::saw`].
    pub fn seen_in(&self, dir_id: &[u8; 16]) -> impl Iterator<Item = &str> {
        let first = Place {
            dir_id: *dir_id,
            name: String::new(),
        };
        let from_there = self.files.range(first..).map(|(at, _)| at);
        let there = from_there.take_while(move |at| at.dir_id == *dir_id);
        there.map(|at| &*at.name)
    }

    /// After other headers were seen. A copy is made of what is kept by them.
    fn judge_anew<D: Disk, L: Disk>(&mut self, shelf: &mut Shelf<'_, D, L>) -> Looked {
        let was_saved = self.is_saved;
        let are_saved = self.keep_changes(shelf);
        self.note(shelf);
        let looked = self.take_looked(are_saved);
        self.is_saved &= was_saved;
        looked
    }

    // Waiting.

    /// What keeps this device from writing, `NotSaved` also as long as the
    /// caller has not saved the notes. Whether its person may write at all, and
    /// has a root for it, the caller has to look at after that.
    pub fn waits_for(&self, notes: &Notes) -> Option<Wait> {
        if !self.is_saved || notes.changes().is_some() {
            return Some(Wait::NotSaved);
        }
        match &self.view {
            Some(view) => self.waits_with(view, notes),
            None => Some(Wait::NotComplete),
        }
    }

    /// The same for the view with a change that is to be made: a removal can go
    /// on without what nothing names any more after it, and the files of
    /// somebody who gets the right to write back can name something.
    ///
    /// Whoever announces a later version only by getting mark 1 from it is not
    /// among this, see [`clatra_core::people::Effects::announce`].
    pub fn waits_after(&self, view: &View, notes: &Notes) -> Option<Wait> {
        if !self.is_saved || notes.changes().is_some() {
            return Some(Wait::NotSaved);
        }
        // As the first look with that change will note it.
        let mut notes = notes.clone();
        note_files(&self.files, view, &mut notes);
        self.waits_with(view, &notes)
    }

    fn waits_with(&self, view: &View, notes: &Notes) -> Option<Wait> {
        let now = self.view.iter().flat_map(|now| self.announced(now));
        let now: BTreeSet<&Id> = now.map(|newer| &newer.hash).collect();
        let announced = self.announced(view);
        let announced = announced.filter(|newer| now.contains(&newer.hash));
        let announced: Vec<NewerChange> = announced.cloned().collect();
        if !announced.is_empty() {
            return Some(Wait::Newer(announced));
        }
        let mut missing = self.missing_in(view, notes);
        missing.retain(|missing| !missing.is_answered);
        (!missing.is_empty()).then_some(Wait::Missing(missing))
    }

    /// All changes that are missing, also those that the person goes on without
    /// if a change names them.
    pub fn missing(&self, notes: &Notes) -> Vec<Missing> {
        let view = self.view.iter();
        view.flat_map(|view| self.missing_in(view, notes)).collect()
    }

    fn missing_in(&self, view: &View, notes: &Notes) -> Vec<Missing> {
        let mut found: BTreeMap<What, Missing> = BTreeMap::new();
        let mut add = |what: What, is_answered: bool, trace: Trace| {
            let missing = found.entry(what).or_insert_with(|| Missing {
                what,
                since_ms: notes.missing_since(&what),
                is_answered,
                traces: Vec::new(),
            });
            missing.is_answered &= is_answered;
            missing.traces.push(trace);
        };
        for (by, names) in view.changes_naming_missing() {
            let trace = Trace::Change(*by);
            let all = What::AllNamedBy(*by);
            if notes.goes_on_without(&all) {
                add(all, true, trace);
                continue;
            }
            let names: Vec<&Id> = names.take(MOST_ONE_BY_ONE + 1).collect();
            if names.len() > MOST_ONE_BY_ONE {
                add(all, false, trace);
                continue;
            }
            for change in names {
                let is_answered = self.is_answered(notes, change);
                add(What::Change(*change), is_answered, trace.clone());
            }
        }
        for (change, signer, naming) in notes.naming() {
            if view.is_here(change) {
                continue;
            }
            let is_answered = self.is_answered(notes, change);
            let files = naming.files.iter();
            let counting = files.filter(|(_, hash)| view.accepts(signer, hash));
            for (at, _) in counting {
                let trace = Trace::File {
                    at: at.clone(),
                    by: *signer,
                };
                add(What::Change(*change), is_answered, trace);
            }
            if naming.and_more && view.accepts_some(signer) {
                let trace = Trace::Files { by: *signer };
                add(What::Change(*change), is_answered, trace);
            }
        }
        for newer in self.newer_and_gone(notes).chain(self.newer.values()) {
            let is_there = self.newer.contains_key(&newer.hash);
            let is_announced = announces(view, &self.storage_id, &newer.signer);
            let is_named = match is_announced {
                // As long as it is there, it is more than missing.
                true => !is_there,
                false => view.role(&newer.signer) == Role::Admin,
            };
            if is_named && !view.is_here(&newer.hash) {
                let is_answered = self.is_answered(notes, &newer.hash);
                let trace = Trace::Newer {
                    newer: newer.clone(),
                    is_there,
                };
                add(What::Change(newer.hash), is_answered, trace);
            }
        }
        for (file, why) in self.unused() {
            if let (AccessKind::Change, Unused::Unread { path, .. }) = (file.kind, why) {
                let is_answered = self.is_answered(notes, &file.hash);
                let trace = Trace::Unread { path: path.clone() };
                add(What::Change(file.hash), is_answered, trace);
            }
        }
        for (change, _) in notes.arrived() {
            if !self.changes.contains_key(change) && !self.newer.contains_key(change) {
                let what = What::Change(*change);
                // Only the person can have meant this one: it was here when
                // they decided about what others name.
                add(what, notes.goes_on_without(&what), Trace::Lost);
            }
        }
        found.into_values().collect()
    }

    /// The person has decided to go on without this change, or without all that
    /// a change names which names this one too. The second says nothing about one
    /// of a later version: the answer about that ends when it is there again.
    fn is_answered(&self, notes: &Notes, change: &Id) -> bool {
        let is_newer = || self.newer.contains_key(change) || notes.has_seen_newer(change);
        notes.goes_on_without(&What::Change(*change))
            || !is_newer()
                && notes.without_all_named_by().any(|by| {
                    let by = self.changes.get(by);
                    by.is_some_and(|by| by.knows(change))
                })
    }

    /// A wish for a new change with nothing in it yet but what the person goes
    /// on without. What a missing change names itself is not in it: that is
    /// asked about when it arrives.
    ///
    /// If the signer of an announcement that is there stays an Admin after the
    /// change that takes mark 1 from them, the person is asked about it before
    /// that change. The next look with that change leaves the answer as it is.
    pub fn wish(&self, notes: &Notes) -> Wish {
        let mut wish = Wish::default();
        let missing = self.missing(notes).into_iter();
        let answered = missing.filter(|missing| missing.is_answered);
        let answered = answered.map(|missing| missing.what);
        for what in answered.chain(notes.without().copied()) {
            match what {
                What::Change(change) => wish.goes_on_without.insert(change),
                What::AllNamedBy(by) => wish.goes_on_without_all_named_by.insert(by),
            };
        }
        wish
    }

    /// Those of a later version that were there once, by somebody who had a say.
    fn newer_and_gone<'a>(&self, notes: &'a Notes) -> impl Iterator<Item = &'a NewerChange> {
        let seen = notes.newer();
        seen.filter(|newer| !self.newer.contains_key(&newer.hash))
    }

    /// Those that are there and say that a later version is needed.
    fn announced(&self, view: &View) -> impl Iterator<Item = &NewerChange> {
        let there = self.newer.values();
        there.filter(|newer| announces(view, &self.storage_id, &newer.signer))
    }

    /// The members who have not got the root of one of these changes, which know
    /// something that is missing: it can have removed them.
    ///
    /// For a person who is asked. It looks at all changes several times for each.
    pub fn left_out<'a>(&self, by: impl IntoIterator<Item = &'a Id>) -> BTreeSet<Id> {
        let Some(view) = &self.view else {
            return BTreeSet::new();
        };
        let mut left_out = BTreeSet::new();
        for by in by {
            let holders = view.holders(by);
            let members = view.members().map(|(who, _)| who);
            left_out.extend(members.filter(|who| !holders.contains(who)));
        }
        left_out
    }

    /// The changes by which the Owner has ended an office of this person as an
    /// Admin, or can have: none if they never were one.
    pub fn ends_of_office(&self, who: &Id) -> Vec<Id> {
        let changes = self.changes.values();
        let by_owner = changes.filter(|change| is_owner(&change.signer, &self.storage_id));
        let said = by_owner.flat_map(|change| {
            let about = change.people.iter().filter(|about| about.who == *who);
            about.map(|about| (change.hash, about.role))
        });
        let (raised, lowered): (Vec<_>, Vec<_>) = said.partition(|(_, role)| *role >= Role::Admin);
        match raised.is_empty() {
            true => Vec::new(),
            false => lowered.into_iter().map(|(change, _)| change).collect(),
        }
    }
}

impl Basis<'_> {
    /// `None` until the first change is here. `me` as in [`Book::open_roots`].
    pub fn known<D: Disk, L: Disk>(
        &self,
        store: &Store<D>,
        copies: &Copies<L>,
        me: &[&Identity],
    ) -> Option<Known<'_>> {
        let files = match self.were_all_read {
            true => Headers::All(&self.files),
            false => Headers::NotAll(&self.files),
        };
        let read = |change: &Id| self.book.file_of(store, copies, change);
        let newer = LaterVersions {
            there: &self.newer,
            gone: &self.newer_and_gone,
        };
        Known::new(&self.book.changes, files, newer, me, read)
    }
}

/// Whether this file counts and is under a change that is not here.
fn names_missing(file: &FileRef, view: &View) -> bool {
    !view.is_here(&file.root) && view.accepts(&file.signer, &file.hash)
}

fn note_files(files: &BTreeMap<Place, FileRef>, view: &View, notes: &mut Notes) {
    for (at, file) in files {
        if names_missing(file, view) {
            notes.file_names_missing(at, file);
        }
    }
}

/// Not exact for large numbers, and nothing depends on that.
fn random_below(limit: u64) -> u64 {
    u64::from_be_bytes(*Secret::random().expose()) % limit
}

/// The files of somebody who was removed name nothing any more, unless they are
/// in the list. Otherwise the names that they have invented would stay for good.
fn forget_what_does_not_count(view: &View, notes: &mut Notes) {
    let over = notes.naming().filter(|(_, signer, naming)| {
        let mut files = naming.files.iter();
        let counts = naming.and_more && view.accepts_some(signer);
        !counts && !files.any(|(_, hash)| view.accepts(signer, hash))
    });
    let over: Vec<(Id, Id)> = over.map(|(change, signer, _)| (*change, *signer)).collect();
    for (change, signer) in over {
        notes.names_no_more(&change, &signer);
    }
}

/// Whether a later version by this person means that this program may not write.
/// Their role does not matter, so an Admin cannot end it by a removal.
fn announces(view: &View, storage_id: &[u8; 16], who: &Id) -> bool {
    is_owner(who, storage_id) || view.marked().any(|marked| marked == *who)
}

pub(crate) fn change_file(hash: &Id) -> AccessFile {
    AccessFile {
        kind: AccessKind::Change,
        hash: *hash,
    }
}

pub(crate) fn ways_file(hash: &Id) -> AccessFile {
    AccessFile {
        kind: AccessKind::Ways,
        hash: *hash,
    }
}

impl<'a, D, L> Shelf<'a, D, L> {
    fn reader(&self) -> Reader<'a, D, L> {
        Reader {
            store: self.store,
            copies: Some(self.copies),
        }
    }
}

impl<D: Disk, L: Disk> Reader<'_, D, L> {
    fn read(&self, source: &Source, file: &AccessFile, room: usize) -> io::Result<Vec<u8>> {
        match (source, self.copies) {
            (Source::Copy, Some(copies)) => copies.read(file, room),
            (Source::Copy, None) => Err(ErrorKind::NotFound.into()),
            (Source::Folder(path), _) => self.store.read_access_at(path, file.kind, room),
            (Source::NotDownloaded(_), _) => Err(io::Error::other("not downloaded")),
        }
    }

    /// The same, and `InvalidData` if it is not the file that the name says.
    fn whole(&self, source: &Source, file: &AccessFile, room: usize) -> io::Result<Vec<u8>> {
        let bytes = self.read(source, file, room)?;
        match Sha256::digest(&bytes[room..])[..] == file.hash {
            true => Ok(bytes),
            false => Err(ErrorKind::InvalidData.into()),
        }
    }
}

/// Where each file is, those with names in another case too. The copies come
/// first, then the right name.
fn sources<D: Disk, L: Disk>(
    from: &Reader<'_, D, L>,
) -> Result<BTreeMap<AccessFile, Vec<Source>>, Error> {
    let mut sources: BTreeMap<AccessFile, Vec<Source>> = BTreeMap::new();
    let mut add = |file, source| sources.entry(file).or_default().push(source);
    if let Some(copies) = from.copies {
        for file in copies.files()?.items {
            add(file, Source::Copy);
        }
    }
    let found = in_folder(from.store)?;
    for file in found.items {
        add(file, Source::Folder(file.path()));
    }
    for path in found.other {
        if let Some(file) = layout::misnamed_access_file(&path) {
            add(file, Source::Folder(path));
        } else if let Some(file) = layout::not_downloaded_access_file(&path) {
            add(file, Source::NotDownloaded(path));
        }
    }
    Ok(sources)
}

/// What there is of any storage in a folder. Nothing of it is proven.
#[derive(Debug, Default)]
pub struct Traces {
    /// There are changes that say they are for these storages.
    pub storages: BTreeSet<[u8; 16]>,
    /// There are ways to sign in for these, and no change: the rest is still
    /// arriving, or making the storage was interrupted.
    pub parts: BTreeSet<[u8; 16]>,
    /// All directories. The first one of a storage has the same id, and without
    /// the storage nobody can tell it from the others.
    pub directories: BTreeSet<[u8; 16]>,
    /// There are changes, whatever they say and also if they cannot be read.
    pub has_changes: bool,
    /// The files with ways, also those that cannot be read.
    pub ways: BTreeSet<AccessFile>,
    /// The system does not give something, or it is not downloaded yet. So there
    /// can be other storages.
    pub has_unread: bool,
    /// There are files of a storage made by an earlier test version.
    pub has_old: bool,
}

impl Traces {
    /// Whether there is only a storage that this program cannot open any more. To a
    /// device with a copy of a change of the storage that belongs here it says
    /// nothing, nor beside anything of the present form: anybody can leave a file
    /// with such a name.
    pub fn is_only_old(&self) -> bool {
        self.has_old && !self.has_changes && self.ways.is_empty()
    }

    pub fn read<D: Disk>(store: &Store<D>) -> Result<Traces, Error> {
        let from: Reader<D, D> = Reader {
            store,
            copies: None,
        };
        let mut traces = Traces::default();
        for (file, sources) in sources(&from)? {
            let len = match file.kind {
                AccessKind::Change => Start::LEN,
                AccessKind::Ways => WaysFile::START_LEN,
            };
            let read = sources.iter().map(|source| match source {
                Source::Folder(path) => store.start_at(path, len),
                _ => Err(io::Error::other("not downloaded")),
            });
            let read: Vec<io::Result<Vec<u8>>> = read.collect();
            traces.has_unread |= read
                .iter()
                .all(|read| read.as_ref().is_err_and(is_failed_read));
            let mut starts = read.into_iter().flatten();
            match file.kind {
                AccessKind::Change => {
                    traces.has_changes = true;
                    let starts = starts.filter_map(|bytes| Start::read(&bytes).ok());
                    traces.storages.extend(starts.map(|one| one.storage_id));
                }
                AccessKind::Ways => {
                    let storage = starts.find_map(|bytes| WaysFile::storage_in(&bytes));
                    traces.parts.extend(storage);
                    traces.ways.insert(file);
                }
            }
        }
        match store.directories() {
            Ok(found) => traces.directories.extend(found.items),
            Err(_) => traces.has_unread = true,
        }
        match store.configs() {
            Ok(found) => traces.has_old = !found.items.is_empty(),
            Err(e) => traces.has_unread |= is_failed_read(&e),
        }
        traces.parts = &traces.parts - &traces.storages;
        Ok(traces)
    }
}

/// Whose storages are in a folder, by the changes of their Owners. Other files are
/// not read, so also many storages of strangers take little time. The id of a
/// storage is a part of its Owner's, so nobody else can sign for them.
pub(crate) fn owners<D: Disk>(
    store: &Store<D>,
) -> Result<BTreeMap<[u8; 16], Arc<PublicKeys>>, Error> {
    let from: Reader<D, D> = Reader {
        store,
        copies: None,
    };
    let mut owners = BTreeMap::new();
    for (file, sources) in sources(&from)? {
        for source in &sources {
            let (AccessKind::Change, Source::Folder(path)) = (file.kind, source) else {
                continue;
            };
            let start = store.start_at(path, Start::LEN).ok();
            let Some(start) = start.and_then(|bytes| Start::read(&bytes).ok()) else {
                continue;
            };
            let id = start.storage_id;
            if !is_owner(&start.signer, &id) || owners.contains_key(&id) {
                continue;
            }
            let buffer = from.read(source, &file, ChangeFile::ROOM_IN_FRONT);
            let whole = buffer.map(|buffer| ChangeFile::read(buffer, &file.hash, &id));
            // Only the first change has the keys of the Owner.
            if let Ok(Ok(mut whole)) = whole
                && let Ok(Checked::Change(change)) = whole.check(&KeyRing::default())
                && let Some(keys) = change.keys.iter().find(|keys| *keys.id() == start.signer)
            {
                owners.insert(id, Arc::clone(keys));
            }
        }
    }
    Ok(owners)
}

fn in_folder<D: Disk>(store: &Store<D>) -> Result<Listing<AccessFile>, Error> {
    let nothing = Listing {
        items: Vec::new(),
        other: Vec::new(),
    };
    match store.access_files() {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            // An empty folder is one that is not synced yet, or the place of a
            // drive that is not there. To write into it would do harm.
            let top = match store.disk().list("") {
                Err(e) if e.kind() == ErrorKind::NotFound => return Err(Error::NoStorage),
                top => top?,
            };
            let is_ours = |(name, kind): &(String, NodeKind)| {
                *kind == NodeKind::Directory && layout::fits(name)
            };
            match top.iter().any(is_ours) {
                true => Ok(nothing),
                false => Err(Error::NoStorage),
            }
        }
        // Somebody has put something else there. The copies are enough.
        Err(e) if is_in_the_way(&e) => Ok(nothing),
        found => Ok(found?),
    }
}

/// Whether there is something in the place of a file that is none.
pub(crate) fn is_in_the_way(e: &io::Error) -> bool {
    use ErrorKind::{AlreadyExists, InvalidInput, IsADirectory, NotADirectory};
    matches!(
        e.kind(),
        AlreadyExists | InvalidInput | IsADirectory | NotADirectory
    )
}

/// Whether what has failed for one file will fail for all. Not if it is
/// forbidden: that can be so for one that another program has open.
fn is_for_all(e: &io::Error) -> bool {
    use ErrorKind::{QuotaExceeded, ReadOnlyFilesystem, StorageFull};
    matches!(e.kind(), QuotaExceeded | ReadOnlyFilesystem | StorageFull)
}

#[cfg(test)]
mod tests;
