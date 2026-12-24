//! Everything that can be done about who has access: making a storage, signing
//! in, changing who is a member and how they sign in, and making the new roots
//! that are due.
//!
//! What a change gives cannot be taken back. So nothing is signed that a person
//! has not been shown: an operation that has more to say than it was told about
//! does nothing and gives that back, see [`ToTell`], and it is called again with
//! what was shown. In the same way nobody gets the identity that signs files as
//! long as this device has to wait for something, see [`People::may_write`].
//!
//! A new file is noted first, then a copy of it is made on this device, and only
//! then it goes into the folder, each step flushed. So after a power loss nothing
//! has happened or everything, and [`People::settle`] finishes it and says which.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    io::{self, ErrorKind},
    mem,
    sync::Arc,
};

use clatra_core::{
    access::{Access, RootKeys},
    fingerprint::FINGERPRINT_LEN,
    header::VerifyingKey,
    identity::{Argon2Cost, Argon2Params, Identity},
    keys::name_key_of,
    people::{
        Change, Draft, Effects, FileRef, Id, Locked, Made, NewEntry, NewFile, NewWay, PublicKeys,
        RecoveryKey, Refusal, Role, Roots, Unheard, View, WayKey, WayKind, WayOf, WaysFile, Wish,
        first_change, is_owner, replace_ways, ways_in_use,
    },
    types::Secret,
};
use clatra_storage::{Copies, Store, disk::Disk, layout::AccessFile};
use sha2::{Digest, Sha256};

use crate::{
    Error, Key,
    book::{self, Book, Looked, Missing, Shelf, Traces, Unused, Wait, change_file, ways_file},
    notes::{Notes, Place, What},
};

/// Of so many storages in one folder ways are tried if nobody says which one is
/// meant. Anybody can leave files that look like one.
const MOST_STORAGES: usize = 16;

/// The state of the storage on this device, for as long as its lock is held.
pub(crate) trait Keeper {
    fn notes(&mut self) -> &mut Notes;

    /// Saves what is new, and flushes it.
    fn save(&mut self) -> io::Result<()>;
}

/// What every operation works with.
pub(crate) struct Desk<'a, D> {
    pub store: &'a Store<D>,
    pub state: &'a mut dyn Keeper,
    /// Only to be shown.
    pub now_ms: i64,
}

/// Who has access to an open storage, and the keys of the one who has opened it.
pub(crate) struct People<L> {
    storage_id: [u8; 16],
    copies: Copies<L>,
    book: Book,
    /// Nobody outside gets it but by [`People::may_write`].
    me: Arc<Identity>,
    roots: Roots,
    name_key: Secret<64>,
    padding: bool,
    news: Vec<News>,
    /// The changes with a closed root that the person was told about.
    told_locked: BTreeSet<Id>,
}

/// Whose word a change is.
#[derive(Clone, Copy)]
pub(crate) enum By<'a> {
    /// Of whoever has opened the storage.
    Me,
    /// The Owner's, whose keys this opens. They are in memory only as long as
    /// one operation takes.
    Owner(&'a Secret<32>),
}

/// What a person wants to change. With nothing in it, it is a new root for all.
#[derive(Clone, Default)]
pub(crate) struct Plan {
    /// As in [`Wish::people`].
    pub people: Vec<NewEntry>,
    /// As in [`Wish::take_back`].
    pub take_back: BTreeSet<Id>,
    /// As in [`Wish::hand_on`].
    pub hand_on: BTreeSet<Id>,
    /// The files with the ways in which those who are added sign in.
    pub ways: Vec<NewFile>,
}

/// What a person has to see before a change is signed. As long as nothing is in
/// it, there is nothing to say but what they wanted themselves.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct ToTell {
    pub effects: Effects,
    /// These people name changes that are missing, or have announced a later
    /// version, and nothing that they say about that counts after this change.
    /// The person goes on without what they name, also if it arrives only now.
    pub ends: BTreeSet<Id>,
    /// These are missing only after this change, and it is the answer to go on
    /// without them.
    pub missing: BTreeSet<What>,
    /// The headers that cannot be read. If they are by somebody who may write no
    /// more, they are refused from then on.
    pub unread: BTreeSet<Place>,
    /// Who is an Admin and will be none, or was one, and what they have done as
    /// far as it is here. Whatever else they have done loses its effect. When it
    /// arrived here the notes say.
    pub lowers: BTreeMap<Id, BTreeSet<Id>>,
}

/// Every header in the storage, as [`Book::saw_all`] takes them.
#[derive(Default)]
pub(crate) struct AllHeaders {
    pub files: Vec<(Place, FileRef)>,
    pub unread: BTreeSet<Place>,
}

/// Why nothing was made. Then nothing has happened.
#[derive(Debug)]
pub(crate) enum NotMade {
    Waits(Wait),
    /// The person has not seen all of this. If they agree, the same operation
    /// with this is what they have agreed to.
    NotTold(Box<ToTell>),
    Refused(Refusal),
    /// One recovery key opens the Owner and their everyday identity. So for this
    /// person it takes [`NewWays::OfTheOwner`].
    OneKeyForBoth,
    /// These everyday identities of the Owner do not open with the recovery key
    /// that opens the Owner, and would keep another one. Whoever has their key or
    /// password signs in with that and does the same again. Whoever has not can
    /// still make a change by the Owner that gives mark 1 to a new identity.
    ClosedTo(Vec<Id>),
    /// Only a recovery key opens the Owner. A password is for the everyday
    /// identity, which has to open the storage for that.
    NotForTheOwner,
    Failed(Error),
}

/// Which files were made, each by the hash in its name.
///
/// Of a file that is in neither list the disk does not say whether it was made.
/// Then something is wrong, and [`People::settle`] tells it with
/// [`News::Finished`] later, also after a restart.
#[derive(Debug, Default)]
#[must_use = "a part can have failed"]
pub(crate) struct Stored {
    /// They hold from now on.
    pub made: Vec<AccessFile>,
    pub not_made: Vec<AccessFile>,
    /// What went wrong all the same. Then a file that was made can be missing in
    /// the folder until [`People::settle`] succeeds, and nothing is written under
    /// its root before.
    pub trouble: Option<Error>,
    /// After [`NewWays::OfTheOwner`]: who had mark 1 once and has a recovery key
    /// that is neither the one that was given nor the new one. The person has to
    /// be told, for it can be an older one of theirs that was given away. If they
    /// sign in with that one and do the same again, it is replaced too.
    pub older_key: Vec<Id>,
}

/// Something that a person should know. What has happened is told once, and what
/// has failed each time.
#[derive(Debug)]
pub(crate) enum News {
    Book(book::News),
    /// Copies of these changes were made. Those that this device has made are not
    /// among them.
    Arrived(Vec<Id>),
    /// Somebody has made a change that gives this person not all roots that it
    /// should.
    Locked(Locked),
    /// This device was interrupted while it made this file, or could not put it
    /// into the folder before. Now it is there, or it was never made. If it was
    /// made and the disk has lost it since, [`Wait::Missing`] says so too. This is
    /// told once more if the notes cannot be saved after it.
    Finished {
        file: AccessFile,
        is_made: bool,
    },
    /// This device has made a new root for all, because one was due.
    NewRoot(Id),
    /// One is due and could not be made. Reading goes on. If the disk does not
    /// say whether it was, [`News::Finished`] tells it later.
    NoNewRoot(NotMade),
}

/// How a person signs in from now on. Their other ways stay.
#[derive(Clone, Copy)]
pub(crate) enum NewWays<'a> {
    /// In place of every password.
    Password {
        text: &'a str,
        key_file: Option<&'a [u8]>,
        cost: Argon2Cost,
        old: NobodyElseKnowsIt,
    },
    /// In place of every recovery key. Not for the Owner's person.
    Recovery(&'a RecoveryKey),
    /// The same for the Owner and all their other identities, whoever of them has
    /// opened the storage. `now` is the one that opens the Owner.
    OfTheOwner {
        now: &'a Secret<32>,
        new: &'a RecoveryKey,
    },
    /// No recovery key any more. Not for the Owner's person either.
    NoRecovery,
}

/// The person was asked about the old password and says so. Otherwise a new one
/// is no help: whoever keeps the old file with ways still gets in with the old
/// password, and only new keys end that.
#[derive(Clone, Copy)]
pub(crate) struct NobodyElseKnowsIt;

/// A storage that is to be made.
pub(crate) struct Founding<'a> {
    /// It opens the Owner and the everyday identity. `None` if the person has
    /// refused it. Then nobody can ever be made an Admin.
    pub recovery_key: Option<&'a RecoveryKey>,
    /// How the everyday identity signs in besides that.
    pub ways: &'a [NewWay<'a>],
    /// Of the everyday identity.
    pub role: Role,
    pub padding: bool,
    /// The files that [`Error::OnlyWays`] has named, once the person has said
    /// that they belong to no storage which is still arriving.
    pub in_spite_of: &'a BTreeSet<AccessFile>,
}

/// A storage that was made.
pub(crate) struct Founded<S> {
    pub storage_id: [u8; 16],
    /// The everyday identity.
    pub me: Identity,
    pub state: S,
    /// The first change is not in the folder yet: [`People::settle`] puts it
    /// there.
    pub trouble: Option<Error>,
}

/// A storage that opens with a key on a device that does not know it.
pub(crate) struct Offer {
    pub storage_id: [u8; 16],
    /// To be shown: whoever knows a shared password can leave a storage of their
    /// own.
    pub owner: [u8; FINGERPRINT_LEN],
    pub me: Identity,
    pub role: Role,
}

/// Who signs a file, and the root for it. There is one only while this device may
/// write, and nothing else gives out the identity.
pub(crate) struct Writer<'a> {
    me: &'a Identity,
    root: &'a RootKeys,
}

impl Writer<'_> {
    pub fn signer(&self) -> &Identity {
        self.me
    }

    pub fn root(&self) -> &RootKeys {
        self.root
    }
}

/// Makes a storage in an empty folder. `state` makes the state on this device
/// from these notes, and only after that there is a storage.
///
/// - `StorageExists`: there is something of one here, perhaps only a part.
/// - `OnlyWays`: ways to sign in are here, see [`Founding::in_spite_of`].
///
/// After an error there is no storage, though files with ways to sign in can be
/// left, which open nothing. If the power fails after the state was saved, the
/// next [`People::settle`] finishes it.
pub(crate) fn create<D: Disk, L: Disk, S: Keeper>(
    store: &Store<D>,
    local: L,
    founding: &Founding<'_>,
    state: impl FnOnce(&[u8; 16], Notes) -> Result<S, Error>,
) -> Result<Founded<S>, Error> {
    let traces = match Traces::read(store) {
        Err(Error::NoStorage) => Traces::default(),
        traces => traces?,
    };
    let is_old = store.configs().is_ok_and(|found| !found.items.is_empty());
    if traces.has_changes || is_old {
        return Err(Error::StorageExists);
    }
    let ways: BTreeSet<AccessFile> = traces.ways.into_keys().collect();
    if !ways.is_subset(founding.in_spite_of) {
        return Err(Error::OnlyWays(ways));
    }

    let [owner, me] = [(); 2].map(|()| Identity::generate());
    let daily = NewEntry {
        keys: Arc::new(PublicKeys::of(&me)),
        role: founding.role,
        files: None,
        mark: true,
    };
    let made = first_change(&owner, vec![daily], founding.padding)?;
    let storage_id = made.change.storage_id;
    let first_ways = |who: &Identity, ways: &[NewWay]| {
        let file = replace_ways(who, &storage_id, &[], |_| false, ways)?;
        Ok::<_, Error>((ways_file(&file.hash), file.bytes))
    };
    let recovery = founding.recovery_key.map(NewWay::Recovery);
    let mut files = Vec::new();
    if let Some(recovery) = recovery {
        files.push(first_ways(&owner, &[recovery])?);
    }
    let ways: Vec<NewWay> = founding.ways.iter().copied().chain(recovery).collect();
    files.push(first_ways(&me, &ways)?);
    drop(owner);

    store.create_directory(&storage_id)?;
    for (file, bytes) in &files {
        store.put_access_file(file, bytes)?;
    }
    let first = change_file(&made.change.hash);
    files.push((first, made.file.bytes().to_vec()));
    let copies = Copies::new(local, &storage_id);
    let mut notes = Notes::default();
    notes.makes(&first);
    for (file, bytes) in &files {
        copies.put(file, bytes)?;
        notes.copy_is_made(file);
    }
    let mut state = state(&storage_id, notes)?;
    let mut desk = Desk {
        store,
        state: &mut state,
        now_ms: 0,
    };
    let trouble = finish(&mut desk, &copies).trouble;
    Ok(Founded {
        storage_id,
        me,
        state,
        trouble,
    })
}

/// The storages in this folder that open with this key. Nothing is written.
///
/// With `storage` only that one is looked at, and with `member` only the ways of
/// this person are tried: with many members each password takes about a second.
///
/// `NotComplete` if nothing opens and a part of a storage is here.
pub(crate) fn offers<D: Disk>(
    store: &Store<D>,
    key: &Key<'_>,
    storage: Option<&[u8; 16]>,
    member: Option<&[u8; FINGERPRINT_LEN]>,
) -> Result<Vec<Offer>, Error> {
    let traces = Traces::read(store)?;
    let is_meant = |id: &[u8; 16]| storage.is_none_or(|storage| storage == id);
    let storages: Vec<_> = traces.storages.into_iter().filter(is_meant).collect();
    if storages.len() > MOST_STORAGES {
        return Err(Error::TooManySlots);
    }
    let mut started = traces.ways.values().flatten().filter(|id| is_meant(id));
    let mut failed = match started.any(|id| !storages.contains(id)) {
        true => Error::NotComplete,
        false => Error::NoStorage,
    };
    let weight = |e: &Error| match e {
        Error::NoStorage => 0,
        Error::WrongKey => 1,
        Error::NotComplete => 2,
        Error::Revoked => 3,
        _ => 4,
    };
    let mut offers = Vec::new();
    let mut spent = 0;
    for storage_id in storages {
        let book = Book::look_only(store, &storage_id)?;
        let offer = sign_in(&book, key, member, &mut spent).and_then(|(me, role)| {
            let owner = book.view().into_iter().flat_map(View::members);
            let mut owner = owner.filter(|(_, role)| *role == Role::Owner);
            let owner = owner.next().and_then(|(owner, _)| book.keys_of(&owner));
            Ok(Offer {
                storage_id,
                owner: owner.ok_or(Error::NotComplete)?.fingerprint(),
                me,
                role,
            })
        });
        match offer {
            Ok(offer) => offers.push(offer),
            Err(e) if weight(&e) > weight(&failed) => failed = e,
            Err(_) => {}
        }
    }
    match offers.is_empty() {
        true => Err(failed),
        false => Ok(offers),
    }
}

/// Whose key it is, and their role. If it opens several, the everyday identity
/// comes first and the Owner last, whose keys are needed for few things.
///
/// `Revoked` if they are nobody any more, `NotComplete` if nothing opens and
/// there are ways of somebody of whom no change is here yet. `spent` adds up what
/// the passwords have cost, over several storages.
fn sign_in(
    book: &Book,
    key: &Key<'_>,
    member: Option<&[u8; FINGERPRINT_LEN]>,
    spent: &mut u64,
) -> Result<(Identity, Role), Error> {
    let view = book.view().ok_or(Error::NotComplete)?;
    let with_role = |me: Identity| match view.role(&me.id()) {
        Role::Nobody => Err(Error::Revoked),
        role => Ok((me, role)),
    };
    let way_key = match key {
        Key::Identity(me) => return with_role(Identity::from_seed(&me.seed())),
        Key::Password {
            password, keyfile, ..
        } => WayKey::Password {
            text: password,
            key_file: *keyfile,
        },
        Key::Recovery(key) => WayKey::Recovery(key),
        Key::Keyfile(file) => WayKey::KeyFile(file),
    };
    let is_meant = |keys: &PublicKeys| member.is_none_or(|member| keys.fingerprint() == *member);
    let known = book.changes().values().flat_map(|change| &change.keys);
    let mut meant = known.filter(|keys| is_meant(keys)).peekable();
    if meant.peek().is_some() && meant.all(|keys| view.role(keys.id()) == Role::Nobody) {
        return Err(Error::Revoked);
    }

    let mut attempts = Vec::new();
    for (who, role) in view.members() {
        if !book.keys_of(&who).is_some_and(is_meant) {
            continue;
        }
        let has_mark = view.marked().any(|marked| marked == who);
        let turn = (role == Role::Owner, !has_mark, Reverse(role));
        let ways = ways_in_use(book.ways(), &who).into_iter();
        for way in ways.flat_map(WaysFile::ways) {
            let (cost, m_kib) = match (way.kind(), key) {
                (WayKind::Password(cost), Key::Password { .. }) => {
                    (u64::from(cost.m_kib) * u64::from(cost.t), cost.m_kib)
                }
                (WayKind::Recovery, Key::Recovery(_)) | (WayKind::KeyFile, Key::Keyfile(_)) => {
                    (0, 0)
                }
                _ => continue,
            };
            attempts.push((cost, turn, m_kib, way));
        }
    }
    // Cheap ones first, so that a few expensive ones do not use up the limit.
    attempts.sort_by_key(|(cost, turn, ..)| (*cost, *turn));
    let mut needed_kib = None;
    for (cost, _, m_kib, way) in attempts {
        let mut max_kib = 0;
        if let Key::Password {
            max_memory_kib,
            max_attempts,
            ..
        } = key
        {
            max_kib = *max_memory_kib;
            if m_kib > max_kib {
                needed_kib = needed_kib.max(Some(m_kib));
                continue;
            }
            *spent += cost;
            let one = u64::from(Argon2Params::MIN_T) * u64::from(max_kib);
            if *spent > one.saturating_mul((*max_attempts).into()) {
                return Err(Error::TooManySlots);
            }
        }
        if let Ok(me) = way.open(&way_key, max_kib) {
            return with_role(me);
        }
    }
    let is_unknown = |(_, why): (_, &Unused)| matches!(why, Unused::NoKeys { .. });
    Err(match needed_kib {
        Some(needed_kib) => Error::TooMuchMemory { needed_kib },
        None if book.unused().any(is_unknown) => Error::NotComplete,
        None => Error::WrongKey,
    })
}

/// Reads with the book, and saves the notes whatever comes of it. If they cannot
/// be saved, [`Book::waits_for`] sees that something in them is new.
fn reading<D, L, T>(
    desk: &mut Desk<'_, D>,
    copies: &Copies<L>,
    news: &mut Vec<News>,
    act: impl FnOnce(&mut Shelf<'_, D, L>) -> T,
) -> T {
    let result = act(&mut Shelf {
        store: desk.store,
        copies,
        notes: desk.state.notes(),
        now_ms: desk.now_ms,
    });
    if let Err(e) = desk.state.save() {
        news.push(News::Book(book::News::NotSaved(e)));
    }
    result
}

/// The content of a file that this device has begun to make, `None` if it was
/// never made.
fn read_made<D: Disk, L: Disk>(
    store: &Store<D>,
    copies: &Copies<L>,
    file: &AccessFile,
) -> io::Result<Option<Vec<u8>>> {
    let copy = copies.read(file, 0);
    let is_whole = |bytes: &Vec<u8>| Sha256::digest(bytes)[..] == file.hash;
    let copy = copy.map(|bytes| Some(bytes).filter(is_whole));
    let found = match copy {
        Ok(Some(copy)) => return Ok(Some(copy)),
        _ => store.read_access_file(file, 0),
    };
    let found = found.map(|bytes| Some(bytes).filter(is_whole));
    let is_gone = |e: &io::Error| e.kind() == ErrorKind::NotFound;
    match (found, copy) {
        (Ok(Some(found)), _) => Ok(Some(found)),
        (Err(e), _) | (_, Err(e)) if !is_gone(&e) => Err(e),
        _ => Ok(None),
    }
}

/// Brings every file that this device has begun to make to its end. It holds as
/// soon as there is a copy of it, or if it got into the folder, and without
/// either it was never made.
fn finish<D: Disk, L: Disk>(desk: &mut Desk<'_, D>, copies: &Copies<L>) -> Stored {
    let mut stored = Stored::default();
    let making: Vec<AccessFile> = desk.state.notes().making().copied().collect();
    for file in making {
        let bytes = match read_made(desk.store, copies, &file) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                desk.state.notes().makes_no_more(&file);
                stored.not_made.push(file);
                continue;
            }
            Err(e) => {
                stored.trouble.get_or_insert(e.into());
                continue;
            }
        };
        // One that is there can have failed to be flushed.
        if !desk.state.notes().has_copy(&file) {
            if let Err(e) = copies.put(&file, &bytes) {
                stored.trouble.get_or_insert(e.into());
                continue;
            }
            desk.state.notes().copy_is_made(&file);
        }
        stored.made.push(file);
        match desk.store.put_access_file(&file, &bytes) {
            Ok(()) => desk.state.notes().makes_no_more(&file),
            Err(e) => drop(stored.trouble.get_or_insert(e.into())),
        }
    }
    if let Err(e) = desk.state.save() {
        stored.trouble.get_or_insert(e.into());
    }
    stored
}

impl<L: Disk> People<L> {
    /// Opens the storage on a device that has a state for it. With `member` only
    /// the ways of this person are tried.
    ///
    /// Nothing is written into the folder: whoever does not only want to look
    /// calls [`People::settle`] next.
    pub fn open<D: Disk>(
        desk: &mut Desk<'_, D>,
        local: L,
        storage_id: &[u8; 16],
        key: &Key<'_>,
        member: Option<&[u8; FINGERPRINT_LEN]>,
    ) -> Result<People<L>, Error> {
        let copies = Copies::new(local, storage_id);
        let mut news = Vec::new();
        let opened = reading(desk, &copies, &mut news, |shelf| {
            Book::open(shelf, storage_id)
        });
        let (book, looked) = opened?;
        let (me, _) = sign_in(&book, key, member, &mut 0)?;
        let roots = book.open_roots(desk.store, &copies, &[&me]);
        let mut people = People {
            storage_id: *storage_id,
            copies,
            name_key: name_key(&book, &roots).ok_or(Error::NamesClosed)?,
            book,
            me: Arc::new(me),
            roots,
            padding: false,
            news,
            told_locked: BTreeSet::new(),
        };
        people.take(desk.store, looked);
        Ok(people)
    }

    pub fn book(&self) -> &Book {
        &self.book
    }

    pub fn me(&self) -> Id {
        self.me.id()
    }

    /// What was found since the last call.
    pub fn take_news(&mut self) -> Vec<News> {
        mem::take(&mut self.news)
    }

    /// The keys of whoever has opened the storage, to be remembered on this
    /// device. Not those of the Owner: they are only used when they are needed.
    pub fn seed_to_remember(&self) -> Option<Secret<96>> {
        (!is_owner(&self.me.id(), &self.storage_id)).then(|| self.me.seed())
    }

    // Reading.

    /// Reads what is new in the folder, and writes nothing there. To be called
    /// before [`People::may_write`] is asked, once for a group of files.
    ///
    /// `Revoked` if whoever has opened the storage is nobody any more.
    pub fn look<D: Disk>(&mut self, desk: &mut Desk<'_, D>) -> Result<(), Error> {
        self.refresh(desk)?;
        match self.role_of(&self.me) {
            Role::Nobody => Err(Error::Revoked),
            _ => Ok(()),
        }
    }

    /// Does what a program does without being asked: it finishes what was
    /// interrupted, puts back what is missing in the folder, and makes a new root
    /// for all if one is due and this is an Admin. To be called after every look
    /// but by somebody who only checks the storage.
    pub fn settle<D: Disk>(&mut self, desk: &mut Desk<'_, D>) {
        // What has gone wrong is told when the file is put back.
        drop(self.finish(desk, &[]));
        let news = self.book.put_back(desk.store, &self.copies);
        self.news.extend(news.into_iter().map(News::Book));
        let me = Arc::clone(&self.me);
        self.renew(desk, &me);
    }

    /// See [`Book::saw`].
    pub fn saw<D: Disk>(
        &mut self,
        desk: &mut Desk<'_, D>,
        seen: impl IntoIterator<Item = (Place, Option<FileRef>)>,
    ) {
        let looked = reading(desk, &self.copies, &mut self.news, |shelf| {
            self.book.saw(shelf, seen)
        });
        self.take(desk.store, looked);
    }

    /// See [`Book::saw_all`].
    pub fn saw_all<D: Disk>(&mut self, desk: &mut Desk<'_, D>, all: AllHeaders) {
        let looked = reading(desk, &self.copies, &mut self.news, |shelf| {
            self.book.saw_all(shelf, all.files, all.unread)
        });
        self.take(desk.store, looked);
    }

    fn refresh<D: Disk>(&mut self, desk: &mut Desk<'_, D>) -> Result<(), Error> {
        let looked = reading(desk, &self.copies, &mut self.news, |shelf| {
            self.book.refresh(shelf)
        });
        self.take(desk.store, looked?);
        Ok(())
    }

    /// Opens the roots again if other changes are kept than before, or if a file
    /// could not be read the last time.
    fn take<D: Disk>(&mut self, store: &Store<D>, looked: Looked) {
        self.news.extend(looked.news.into_iter().map(News::Book));
        if !looked.arrived.is_empty() {
            self.news.push(News::Arrived(looked.arrived));
        }
        if looked.are_others_kept || !self.roots.unread().is_empty() {
            self.roots = self.book.open_roots(store, &self.copies, &[&self.me]);
        }
        if let Some(name_key) = name_key(&self.book, &self.roots) {
            self.name_key = name_key;
        }
        let mut padding = self.book.changes().values().filter_map(|one| one.padding);
        self.padding = padding.any(|padding| padding);
        for locked in self.roots.locked() {
            if self.told_locked.insert(locked.change) {
                self.news.push(News::Locked(locked.clone()));
            }
        }
    }

    fn role_of(&self, who: &Identity) -> Role {
        let view = self.book.view();
        view.map_or(Role::Nobody, |view| view.role(&who.id()))
    }

    // Writing files.

    /// Who signs a file now, and under which root. Everything that writes a
    /// header needs this, after a [`People::look`] and a [`People::settle`].
    pub fn may_write(&self, notes: &Notes) -> Result<Writer<'_>, Wait> {
        // First, since what is missing can have made a writer of this person.
        if let Some(wait) = self.book.waits_for(notes) {
            return Err(wait);
        }
        let view = self.book.view().ok_or(Wait::NotComplete)?;
        let role = view.role(&self.me.id());
        if role < Role::Editor {
            return Err(Wait::NotAWriter(role));
        }
        let unheard = view.unheard().iter();
        let removals = unheard.filter(|one| one.wanted < one.now);
        let unseen = removals.filter(|one| !notes.has_seen_unheard(&one.admin));
        let unseen: Vec<Unheard> = unseen.cloned().collect();
        if !unseen.is_empty() {
            return Err(Wait::Unseen(unseen));
        }
        let root = view.root_to_write(|change| self.roots.is_open(change));
        let Some(root) = root.and_then(|change| self.roots.keys(&change)) else {
            let who_is = |role| {
                let members = view.members().filter(move |(_, theirs)| *theirs == role);
                members.map(|(who, _)| who).collect::<Vec<Id>>()
            };
            let admins = who_is(Role::Admin);
            let can_make = match admins.is_empty() {
                true => who_is(Role::Owner),
                false => admins,
            };
            return Err(Wait::NoRoot { can_make });
        };
        if notes.making().next().is_some() || !self.book.is_in_folder(&root.change) {
            return Err(Wait::NotStored);
        }
        Ok(Writer { me: &self.me, root })
    }

    // Answers.

    /// The person was asked about these, which [`Wait::Missing`] has named, and
    /// goes on without them.
    pub fn go_on_without<D: Disk>(
        &mut self,
        desk: &mut Desk<'_, D>,
        asked: &[Missing],
    ) -> Result<(), Error> {
        for missing in asked {
            desk.state.notes().go_on_without(missing.what);
        }
        Ok(desk.state.save()?)
    }

    /// The person has seen these, which [`Wait::Unseen`] has named.
    pub fn saw_removals<D: Disk>(
        &mut self,
        desk: &mut Desk<'_, D>,
        shown: &[Unheard],
    ) -> Result<(), Error> {
        for unheard in shown {
            desk.state.notes().saw_unheard(&unheard.admin);
        }
        Ok(desk.state.save()?)
    }

    // Changing who has access.

    /// Makes one change, and a new root for all after it if one is due. `told` is
    /// what the person has seen of it and agreed to, at first nothing.
    ///
    /// `all_headers` reads every header in the storage. It is asked only if the
    /// change depends on whose files are here.
    pub fn change<D: Disk>(
        &mut self,
        desk: &mut Desk<'_, D>,
        by: By<'_>,
        plan: &Plan,
        told: &ToTell,
        all_headers: impl FnOnce(&People<L>) -> Result<AllHeaders, Error>,
    ) -> Result<Stored, NotMade> {
        self.refresh(desk)?;
        let by = self.identity(by)?;
        let made = match self.sign(desk, &by, plan, told) {
            Err(NotMade::Refused(Refusal::HeadersNotRead)) => {
                let all = all_headers(self)?;
                self.saw_all(desk, all);
                self.sign(desk, &by, plan, told)
            }
            made => made,
        }?;
        // Whoever is added can sign in as soon as the change is there. Ways of
        // somebody who is no member do nothing.
        for ways in &plan.ways {
            let file = ways_file(&ways.hash);
            desk.store.put_access_file(&file, &ways.bytes)?;
        }
        let file = change_file(&made.change.hash);
        let mut stored = self.store(desk, &[(file, made.file.bytes())])?;
        self.after(desk, &by, &mut stored);
        Ok(stored)
    }

    /// Replaces ways to sign in.
    ///
    /// With [`NewWays::OfTheOwner`] a file is made for each identity that belongs
    /// to the Owner's person, and the Owner's is the last. So after an
    /// interruption the old key still opens the Owner, and the same again with it
    /// finds everybody whom it opens. Until all are made the person has to keep
    /// both keys: nothing but the old one opens the Owner.
    pub fn set_ways<D: Disk>(
        &mut self,
        desk: &mut Desk<'_, D>,
        ways: NewWays<'_>,
    ) -> Result<Stored, NotMade> {
        self.refresh(desk)?;
        if let Some(wait) = self.book.waits_for(desk.state.notes()) {
            return Err(wait.into());
        }
        let me = Arc::clone(&self.me);
        let mut older_key = Vec::new();
        let whose = match ways {
            NewWays::OfTheOwner { now, new } => {
                self.owners_identities(now, new.secret(), &mut older_key)?
            }
            NewWays::Password { .. } if is_owner(&self.me.id(), &self.storage_id) => {
                return Err(NotMade::NotForTheOwner);
            }
            NewWays::Recovery(_) | NewWays::NoRecovery if self.is_the_owners() => {
                return Err(NotMade::OneKeyForBoth);
            }
            _ => vec![Arc::clone(&me)],
        };
        let new = match ways {
            NewWays::Password {
                text,
                key_file,
                cost,
                old: NobodyElseKnowsIt,
            } => Some(NewWay::Password {
                text,
                key_file,
                cost,
            }),
            NewWays::Recovery(new) | NewWays::OfTheOwner { new, .. } => Some(NewWay::Recovery(new)),
            NewWays::NoRecovery => None,
        };
        let is_password = matches!(ways, NewWays::Password { .. });
        let is_replaced = |way: &WayOf<'_>| match way.kind() {
            WayKind::Password(_) => is_password,
            WayKind::Recovery => !is_password,
            _ => false,
        };
        let mut files = Vec::new();
        for who in &whose {
            let ways = self.book.ways();
            let file = replace_ways(who, &self.storage_id, ways, is_replaced, new.as_slice());
            files.push(file.map_err(Error::Format)?);
        }
        let files = files.iter();
        let files: Vec<_> = files
            .map(|file| (ways_file(&file.hash), &*file.bytes))
            .collect();
        let mut stored = self.store(desk, &files)?;
        stored.older_key = older_key;
        self.after(desk, whose.last().unwrap_or(&me), &mut stored);
        Ok(stored)
    }

    /// Every identity of the Owner's person that has another recovery key than
    /// `new`, with the Owner as the last one; nobody if all was done before: whoever `now` opens, whether
    /// they have mark 1 or not, and everybody with mark 1. So afterwards `now`
    /// opens nobody.
    ///
    /// There can be nobody with mark 1, or several, if the Owner has made changes
    /// on two devices at the same time. If one of them is closed to both keys and
    /// has not opened the storage, nothing is done. Somebody else who is closed
    /// can be another person with a key of their own. Only if they had mark 1
    /// once they are put into `older_key`.
    fn owners_identities(
        &self,
        now: &Secret<32>,
        new: &Secret<32>,
        older_key: &mut Vec<Id>,
    ) -> Result<Vec<Arc<Identity>>, NotMade> {
        let owner = self.identity(By::Owner(now))?;
        let view = self.book.view().ok_or(Wait::NotComplete)?;
        let marked: BTreeSet<Id> = view.marked().collect();
        let said = self.book.changes().values().flat_map(|one| &one.people);
        let once: BTreeSet<Id> = said.filter(|one| one.mark).map(|one| one.who).collect();
        // Whether they have a recovery key, and whether it is the new one alone.
        let keys_of = |who: &Id| {
            let ways = ways_in_use(self.book.ways(), who).into_iter();
            let ways = ways.flat_map(WaysFile::ways);
            let mut ways = ways
                .filter(|way| way.kind() == WayKind::Recovery)
                .peekable();
            let has_one = ways.peek().is_some();
            let is_new = ways.all(|way| way.open(&WayKey::Recovery(new), 0).is_ok());
            (has_one, has_one && is_new)
        };
        let (mut whose, mut closed) = (Vec::new(), Vec::new());
        for (who, _) in view.members().filter(|(_, role)| *role < Role::Owner) {
            let (has_one, is_done) = keys_of(&who);
            if is_done {
                continue;
            }
            let has_mark = marked.contains(&who);
            let had_mark = has_one && once.contains(&who);
            let identity = match who == self.me.id() && (has_mark || had_mark) {
                true => Some(Arc::clone(&self.me)),
                false => {
                    let opened = self.opened(&who, now).or_else(|| self.opened(&who, new));
                    opened.map(Arc::new)
                }
            };
            match identity {
                Some(identity) => whose.push(identity),
                None if has_mark => closed.push(who),
                None if had_mark => older_key.push(who),
                None => {}
            }
        }
        if !closed.is_empty() {
            return Err(NotMade::ClosedTo(closed));
        }
        let (_, is_done) = keys_of(&owner.id());
        if !is_done {
            whose.push(owner);
        }
        Ok(whose)
    }

    /// Whether the person who has opened the storage is the Owner.
    fn is_the_owners(&self) -> bool {
        let me = self.me.id();
        let mut marked = self.book.view().into_iter().flat_map(View::marked);
        is_owner(&me, &self.storage_id) || marked.any(|one| one == me)
    }

    fn identity(&self, by: By<'_>) -> Result<Arc<Identity>, Error> {
        let By::Owner(key) = by else {
            return Ok(Arc::clone(&self.me));
        };
        let members = self.book.view().into_iter().flat_map(View::members);
        let mut owner = members.filter(|(_, role)| *role == Role::Owner);
        let owner = owner.next().and_then(|(owner, _)| self.opened(&owner, key));
        Ok(Arc::new(owner.ok_or(Error::WrongKey)?))
    }

    /// The keys of this member, if this recovery key opens them.
    fn opened(&self, who: &Id, key: &Secret<32>) -> Option<Identity> {
        let ways = ways_in_use(self.book.ways(), who).into_iter();
        let mut ways = ways.flat_map(WaysFile::ways);
        ways.find_map(|way| way.open(&WayKey::Recovery(key), 0).ok())
    }

    /// The change that this plan needs, if the person has been told all of it.
    /// The only place where one is signed after the first.
    fn sign<D: Disk>(
        &mut self,
        desk: &mut Desk<'_, D>,
        by: &Identity,
        plan: &Plan,
        told: &ToTell,
    ) -> Result<Made, NotMade> {
        let notes = desk.state.notes();
        let waits = self.book.waits_for(notes);
        if let Some(wait @ (Wait::NotComplete | Wait::NotSaved)) = waits {
            return Err(wait.into());
        }
        let mut to_tell = ToTell {
            unread: self.book.unread().cloned().unwrap_or_default(),
            lowers: self.lowers(by, plan),
            ..ToTell::default()
        };
        // It is a part of what is told.
        self.book.go_on_without_unread(&to_tell.unread);
        let basis = self.book.basis(notes);
        let known = basis.known(desk.store, &self.copies, &[&self.me, by]);
        let known = known.ok_or(Wait::NotComplete)?;
        let mut wish = Wish {
            people: plan.people.clone(),
            take_back: plan.take_back.clone(),
            hand_on: plan.hand_on.clone(),
            ..self.book.wish(notes)
        };
        // While somebody announces a version no answer helps, but if they stay an
        // Admin without mark 1, it is missing after the change. That is told
        // below.
        let mut missing = self.book.missing(notes);
        missing.retain(|missing| !missing.is_answered);
        let marked: BTreeSet<Id> = known.view().marked().collect();
        let announced = self.book.newer().filter(|one| marked.contains(&one.signer));
        wish.goes_on_without.extend(announced.map(|one| one.hash));
        let draft = match Draft::new(&known, by, wish.clone()) {
            Err(
                Refusal::SomethingMissing { named_by } | Refusal::NewerVersion { by: named_by },
            ) => {
                to_tell.ends = named_by;
                wish.and_what_it_ends = true;
                match (Draft::new(&known, by, wish), waits) {
                    // It is open after the change too. What comes only with it can
                    // be told once that is answered.
                    (Err(Refusal::SomethingMissing { .. }), _) if !missing.is_empty() => {
                        return Err(Wait::Missing(missing).into());
                    }
                    (Err(Refusal::NewerVersion { .. }), Some(wait)) => return Err(wait.into()),
                    (draft, _) => draft,
                }
            }
            draft => draft,
        }?;
        match self.book.waits_after(draft.view(), notes) {
            None => {}
            Some(Wait::Missing(after)) => {
                let now: BTreeSet<What> = missing.iter().map(|missing| missing.what).collect();
                if after.iter().any(|missing| now.contains(&missing.what)) {
                    return Err(Wait::Missing(after).into());
                }
                to_tell.missing = after.iter().map(|missing| missing.what).collect();
            }
            Some(wait) => return Err(wait.into()),
        }
        to_tell.effects = draft.effects().clone();
        if !to_tell.is_among(told) {
            return Err(NotMade::NotTold(Box::new(to_tell)));
        }
        for what in &to_tell.missing {
            desk.state.notes().go_on_without(*what);
        }
        desk.state.save().map_err(Error::Io)?;
        Ok(draft.sign(&told.effects)?)
    }

    /// See [`ToTell::lowers`].
    fn lowers(&self, by: &Identity, plan: &Plan) -> BTreeMap<Id, BTreeSet<Id>> {
        if !is_owner(&by.id(), &self.storage_id) {
            return BTreeMap::new();
        }
        let lowered = plan.people.iter().filter(|one| one.role < Role::Admin);
        let lowered = lowered.filter_map(|one| {
            let who = *one.keys.id();
            let changes = self.book.changes().values();
            let theirs = changes.filter(|change| change.signer == who);
            let theirs: BTreeSet<Id> = theirs.map(|change| change.hash).collect();
            let is_admin = self.book.view()?.role(&who) == Role::Admin;
            (is_admin || !theirs.is_empty()).then_some((who, &theirs - &plan.take_back))
        });
        lowered.collect()
    }

    /// Makes these files, in this order. After an error there is none.
    fn store<D: Disk>(
        &mut self,
        desk: &mut Desk<'_, D>,
        files: &[(AccessFile, &[u8])],
    ) -> Result<Stored, NotMade> {
        for (file, _) in files {
            desk.state.notes().makes(file);
        }
        if let Err(e) = desk.state.save() {
            for (file, _) in files {
                desk.state.notes().makes_no_more(file);
            }
            return Err(e.into());
        }
        let mut made = Ok(());
        for (file, bytes) in files {
            made = made.and_then(|()| self.copies.put(file, bytes));
            if made.is_ok() {
                desk.state.notes().copy_is_made(file);
            }
        }
        let files: Vec<AccessFile> = files.iter().map(|(file, _)| *file).collect();
        let mut stored = self.finish(desk, &files);
        if let Err(e) = made {
            if stored.not_made == files {
                return Err(e.into());
            }
            stored.trouble = Some(e.into());
        }
        Ok(stored)
    }

    /// What has become of `files`. Others that were left from before are news,
    /// once they are in the folder.
    fn finish<D: Disk>(&mut self, desk: &mut Desk<'_, D>, files: &[AccessFile]) -> Stored {
        let mut stored = finish(desk, &self.copies);
        let making: BTreeSet<&AccessFile> = desk.state.notes().making().collect();
        for (all, is_made) in [(&mut stored.made, true), (&mut stored.not_made, false)] {
            let others = all.extract_if(.., |file| !files.contains(file));
            let others = others.filter(|file| !making.contains(file));
            self.news
                .extend(others.map(|file| News::Finished { file, is_made }));
        }
        stored
    }

    /// Whatever goes wrong from here on, the files are made.
    fn after<D: Disk>(&mut self, desk: &mut Desk<'_, D>, by: &Identity, stored: &mut Stored) {
        match self.refresh(desk) {
            Ok(()) => self.renew(desk, by),
            Err(e) => drop(stored.trouble.get_or_insert(e)),
        }
    }

    /// Makes a new root for all if one is due and this person can make it (R4).
    /// One is enough, whoever else makes another at the same time.
    fn renew<D: Disk>(&mut self, desk: &mut Desk<'_, D>, by: &Identity) {
        if self.role_of(by) < Role::Admin || self.book.waits_for(desk.state.notes()).is_some() {
            return;
        }
        let roots = &[&*self.me, by];
        let roots = self.book.open_roots(desk.store, &self.copies, roots);
        let is_open = |change: &Id| roots.is_open(change);
        let view = self.book.view().expect("otherwise nobody has a role");
        if !view.needs_new_root(is_open) {
            return;
        }
        let made = self.sign(desk, by, &Plan::default(), &ToTell::default());
        let stored = made.and_then(|made| {
            let file = change_file(&made.change.hash);
            self.store(desk, &[(file, made.file.bytes())])
        });
        let news = match stored {
            Err(e) => News::NoNewRoot(e),
            Ok(stored) => match stored.made.first() {
                Some(file) => News::NewRoot(file.hash),
                None => {
                    let e = stored.trouble.expect("a file is in neither list");
                    News::NoNewRoot(e.into())
                }
            },
        };
        self.news.push(news);
        // If this fails, the next look does too.
        let _ = self.refresh(desk);
    }
}

/// From the root of the first change. Every device takes the same one.
fn name_key(book: &Book, roots: &Roots) -> Option<Secret<64>> {
    let mut changes = book.changes().values();
    let first: &Change = changes.find(|change| change.padding.is_some())?;
    let root = roots.root(&first.hash)?;
    Some(name_key_of(root, &first.storage_id))
}

impl<L> Access for People<L> {
    fn storage_id(&self) -> &[u8; 16] {
        &self.storage_id
    }

    fn padding(&self) -> bool {
        self.padding
    }

    fn name_key(&self) -> &Secret<64> {
        &self.name_key
    }

    fn keys_of(&self, signer: &Id) -> Option<&VerifyingKey> {
        self.book.keys_of(signer).map(PublicKeys::signing)
    }

    fn counts(&self, signer: &Id, header: &Id) -> bool {
        let view = self.book.view();
        view.is_some_and(|view| view.accepts(signer, header))
    }

    fn root(&self, change: &Id) -> Option<&RootKeys> {
        self.roots.keys(change)
    }
}

impl ToTell {
    /// Whether the person has seen all of this in `told`.
    fn is_among(&self, told: &ToTell) -> bool {
        let mut lowers = self.lowers.iter();
        self.effects.are_among(&told.effects)
            && self.ends.is_subset(&told.ends)
            && self.missing.is_subset(&told.missing)
            && self.unread.is_subset(&told.unread)
            && lowers.all(|(who, theirs)| {
                let told = told.lowers.get(who);
                told.is_some_and(|told| theirs.is_subset(told))
            })
    }
}

impl From<Wait> for NotMade {
    fn from(wait: Wait) -> NotMade {
        NotMade::Waits(wait)
    }
}

impl From<Refusal> for NotMade {
    fn from(refusal: Refusal) -> NotMade {
        NotMade::Refused(refusal)
    }
}

impl From<Error> for NotMade {
    fn from(e: Error) -> NotMade {
        NotMade::Failed(e)
    }
}

impl From<io::Error> for NotMade {
    fn from(e: io::Error) -> NotMade {
        NotMade::Failed(e.into())
    }
}

#[cfg(test)]
mod tests;
