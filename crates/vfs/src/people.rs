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
    sync::Arc,
};

use clatra_core::{
    access::{Access, RootKeys, Writer},
    fingerprint::FINGERPRINT_LEN,
    header::VerifyingKey,
    identity::{Argon2Cost, Argon2Params, Identity},
    keys::name_key_of,
    people::{
        Change, Draft, Effects, FileRef, Id, KeyRing, Locked, Made, NewEntry, NewWay, PublicKeys,
        RecoveryKey, Refusal, Request, Role, Roots, Unheard, View, WayKey, WayKind, WayOf,
        WaysFile, Wish, first_change, is_owner, replace_ways, ways_in_use,
    },
    types::{FormatError, Secret},
};
use clatra_storage::{
    Copies, Store,
    disk::Disk,
    layout::{AccessFile, AccessKind},
};
use sha2::{Digest, Sha256};

use crate::{
    Effort, Error, Key,
    book::{
        self, Book, Compared, Looked, Missing, Shelf, Traces, Unused, Wait, change_file, ways_file,
    },
    notes::{Accepted, Notes, Place, What},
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
    /// Gets everything that a person should know as soon as it is known, also from
    /// an operation that fails. So nobody has to think of asking for it.
    pub tell: &'a mut dyn FnMut(News),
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
    /// The changes with a closed root that the person was told about.
    told_locked: BTreeSet<Id>,
    /// No change is in `config/`, and something was interrupted. So the storage can still
    /// be on its way. Until there is one, that waits, nothing is put back and no change
    /// goes there: afterwards nobody could tell any more that the rest may be missing
    /// too.
    pub is_away: bool,
}

/// Whose word a change is.
#[derive(Clone, Copy)]
pub enum By<'a> {
    /// Of whoever has opened the storage.
    Me,
    /// The Owner's, whose keys this opens. They are in memory only as long as
    /// one operation takes.
    Owner(&'a Secret<32>),
}

/// What a person wants to change. With nothing in it, it is a new root for all.
#[derive(Clone, Default)]
pub struct Plan {
    /// As in [`Wish::people`].
    pub people: Vec<NewEntry>,
    /// As in [`Wish::take_back`].
    pub take_back: BTreeSet<Id>,
    /// As in [`Wish::hand_on`].
    pub hand_on: BTreeSet<Id>,
    /// Of those in `people` who are nobody yet and get a role: what they have asked
    /// with, see [`NotMade::NotNew`]. Their ways to sign in are stored with the change,
    /// so nothing is left to do for them.
    pub requests: Vec<Request>,
}

/// What a person has to see before a change is signed. As long as nothing is in
/// it, there is nothing to say but what they wanted themselves.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ToTell {
    pub effects: Effects,
    /// These people name changes that are missing, or have announced a later
    /// version, and nothing that they say about that counts after this change.
    /// The person goes on without what they name, also if it arrives only now.
    pub ends: BTreeSet<Id>,
    /// These are missing only after this change, and it is the answer to go on
    /// without them.
    pub missing: BTreeSet<What>,
    /// The headers that cannot be read. One of them can name a change that is
    /// missing, and if they are by somebody who may write no more, they are
    /// refused from then on. A name with a `/` at the end is the path of a folder in
    /// the storage which is none of it, and can have headers in it.
    pub unread: BTreeSet<Place>,
    /// Who is an Admin and will be none, or was one, and what they have done as
    /// far as it is here. Whatever else they have done loses its effect. When it
    /// arrived here the notes say.
    pub lowers: BTreeMap<Id, BTreeSet<Id>>,
    /// These are added, and nobody can tell whether they were members before: this
    /// device has never seen their keys, but a change is missing. Whoever was removed
    /// can ask again under another name.
    pub unknown: BTreeSet<Id>,
}

/// Every header in the storage, as [`Book::saw_all`] takes them.
#[derive(Default)]
pub(crate) struct AllHeaders {
    pub files: Vec<(Place, FileRef)>,
    pub unread: BTreeSet<Place>,
}

/// Why nothing was made. Then nothing has happened.
#[derive(Debug)]
pub enum NotMade {
    Waits(Wait),
    /// The person has not seen all of this. If they agree, the same operation
    /// with this is what they have agreed to.
    NotTold(Box<ToTell>),
    Refused(Refusal),
    /// One of [`Plan::requests`] is not by anybody whom the plan adds. They have this
    /// role already, perhaps because somebody else has just added them, or the plan
    /// gives them none. Whoever has a role sets their ways themselves, and nobody
    /// else puts any in, see also [`crate::Storage::bring_ways`].
    NotNew(Role),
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
    /// The Owner's person has an everyday identity of their own already, which is an
    /// Admin: one of these. It adds people without the recovery key.
    NotTheFirst(Vec<Id>),
    Failed(Error),
}

/// Which files were made, each by the hash in its name.
#[derive(Debug, Default)]
#[must_use = "a part can have failed"]
pub struct Stored {
    /// They hold from now on, see also `has_no_effect`.
    pub made: Vec<AccessFile>,
    pub not_made: Vec<AccessFile>,
    /// The disk does not say whether these were made. Then something is wrong,
    /// and [`People::settle`] tells it with [`News::Finished`] later, also after a
    /// restart.
    pub unclear: Vec<AccessFile>,
    /// The change was made and says nothing: another one has arrived in the
    /// meantime that ended the office of whoever signed it.
    pub has_no_effect: bool,
    /// What went wrong all the same. Then a file that was made can be missing in
    /// the folder until [`People::settle`] succeeds, and nothing is written under
    /// its root before.
    pub trouble: Option<Error>,
    /// After [`NewWays::OfTheOwner`]: who has mark 1 or had it once, and can have
    /// a recovery key that is neither the one that was given nor the new one. The
    /// person has to be told, for it can be an older one of theirs that was given
    /// away. If they sign in with that one and do the same again, it is replaced
    /// too.
    ///
    /// Also who has mark 1 and no role, because an Admin has taken it from them:
    /// of nobody ways are read, and if the role comes back, the old key does too.
    pub older_key: Vec<Id>,
    /// After new ways: these files with ways cannot be read now. One of them can
    /// have what was to be replaced, and then it goes on opening the same person.
    /// They have to do the same again once these can be read, the Owner's person
    /// with the new key in place of the old one.
    pub unread_ways: Vec<AccessFile>,
    /// After a new password: why it is not known whether it opens somebody else here
    /// too, see [`Error::CanOpenSomebody`]. The person has to be told. It is made all the
    /// same, or anybody could keep others from changing theirs, with a password of their
    /// own that takes too much to try.
    pub can_open_others: Option<Error>,
}

/// Something that a person should know. What has happened is told once, and what
/// has failed each time.
#[derive(Debug)]
pub enum News {
    Book(book::News),
    /// These changes have arrived here and count, in the order in which they were made.
    /// Each member who signs in at this device is told once, and whoever has made one
    /// here not at all.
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
    /// This device has made this file with ways to sign in, could not put it into
    /// the folder, and has made another one since that replaces it. So what it had
    /// opens nobody any more, and it is not put there. It can be there all the same:
    /// if only its flush has failed, or if it was put back since. This can be told
    /// once more like [`News::Finished`].
    Replaced(AccessFile),
    /// This device has made a new root for all, because one was due. It is without
    /// effect if this person was no Admin any more, as the next look says.
    NewRoot(Id),
    /// One is due and could not be made. Reading goes on. If the disk does not
    /// say whether it was, [`News::Finished`] tells it later.
    NoNewRoot(NotMade),
}

/// How a person signs in from now on. Their other ways stay.
#[derive(Clone, Copy)]
pub enum NewWays<'a> {
    /// In place of every password.
    Password {
        text: &'a str,
        key_file: Option<&'a [u8]>,
        cost: Argon2Cost,
        old: NobodyElseKnowsIt,
        /// To find out whether it is the password of somebody else here.
        effort: Effort,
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
pub struct NobodyElseKnowsIt;

/// A storage that is to be made.
pub struct Founding<'a> {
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
    pub me: Opened,
    pub state: S,
    /// The first change is not in the folder yet: [`People::settle`] puts it
    /// there, or says again what is wrong.
    #[cfg_attr(not(test), expect(dead_code, reason = "that is told by settling"))]
    pub trouble: Option<Error>,
}

/// The keys of somebody whom a password or another key has opened, or who was just
/// made. They open the storage, and that is all: who signs files is given out by
/// [`People::may_write`] alone.
pub struct Opened(Identity);

impl Opened {
    pub fn key(&self) -> Key<'_> {
        Key::Identity(&self.0)
    }

    pub fn id(&self) -> Id {
        self.0.id()
    }

    /// To be shown.
    pub fn fingerprint(&self) -> [u8; FINGERPRINT_LEN] {
        PublicKeys::of(&self.0).fingerprint()
    }
}

/// Somebody who can sign in to a storage in this folder with a key.
pub struct Offer {
    pub storage_id: [u8; 16],
    /// To be shown: whoever knows a shared password can leave a storage of their
    /// own.
    pub owner: [u8; FINGERPRINT_LEN],
    pub me: Opened,
    pub role: Role,
}

/// What a key opens in a folder on a device that knows none of its storages.
pub struct Offers {
    /// If there are several, a person chooses, also between two in one storage.
    pub open: Vec<Offer>,
    /// The storages in which it opens nobody, each with the reason. They have to
    /// be shown too: the one that opens can be a stranger's, and theirs not have
    /// arrived yet. One that is in `open` as well can have others whom it opens.
    pub closed: Vec<([u8; 16], Error)>,
    /// Something cannot be read, so there can be others.
    pub can_be_more: bool,
}

/// Makes a storage in an empty folder. `state` makes the state on this device
/// from these notes.
///
/// There is a storage as soon as this device has a copy of the first change, and
/// it is made after the state. If the power fails after that, the next
/// [`People::settle`] finishes it. A state without the copy opens nothing.
///
/// - `StorageExists`: there is something of one here, perhaps only a part, or
///   only files that were stored in one. `OldStorage` if it is one of an earlier
///   test version.
/// - `OnlyWays`: ways to sign in are here, see [`Founding::in_spite_of`].
/// - `Unfinished`: the disk does not say whether there is one now, or this device
///   has begun one here before. Then no other is made, or both could be finished.
///
/// After any other error there is no storage, though files with ways to sign in
/// can be left, which open nothing.
pub(crate) fn create<D: Disk, L: Disk, S: Keeper>(
    store: &Store<D>,
    local: L,
    founding: &Founding<'_>,
    state: impl FnOnce(&[u8; 16], Notes) -> Result<S, Error>,
) -> Result<Founded<S>, Error> {
    is_free(store, &local, founding.in_spite_of)?;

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
    let copies = Copies::new(local, &storage_id);
    let mut notes = Notes::default();
    for (file, bytes) in &files {
        copies.put(file, bytes)?;
        notes.copy_is_made(file);
    }
    let first = change_file(&made.change.hash);
    notes.makes(&first);
    let mut state = state(&storage_id, notes)?;
    let mut desk = Desk {
        store,
        state: &mut state,
        now_ms: 0,
        // What there is to say is what comes back.
        tell: &mut |_| {},
    };
    let copy = copies.put(&first, made.file.bytes());
    if copy.is_ok() {
        desk.state.notes().copy_is_made(&first);
    }
    let stored = finish(&mut desk, &copies, vec![first]);
    if stored.not_made.contains(&first) {
        let e = copy.err().unwrap_or(ErrorKind::NotFound.into());
        return Err(e.into());
    }
    if !stored.made.contains(&first) {
        return Err(Error::Unfinished(storage_id));
    }
    Ok(Founded {
        storage_id,
        me: Opened(me),
        state,
        trouble: stored.trouble,
    })
}

/// Whether a storage can be made here; if not, the errors are those of [`create`].
/// So a person is asked to keep a recovery key only for one that can.
pub(crate) fn is_free<D: Disk, L: Disk>(
    store: &Store<D>,
    local: &L,
    in_spite_of: &BTreeSet<AccessFile>,
) -> Result<(), Error> {
    let traces = match Traces::read(store) {
        Err(Error::NoStorage) => Traces::default(),
        traces => traces?,
    };
    if traces.has_changes {
        return Err(Error::StorageExists);
    }
    let mut known = None;
    for storage_id in traces.parts.union(&traces.directories) {
        if has_a_change(&Copies::new(local, storage_id))? {
            known = Some(*storage_id);
            break;
        }
    }
    if known.is_none() && traces.is_only_old() {
        return Err(Error::OldStorage);
    }
    if (known.is_none() && traces.has_old) || has_files(store)? {
        return Err(Error::StorageExists);
    }
    if let Some(storage_id) = known {
        return Err(Error::Unfinished(storage_id));
    }
    match traces.ways.is_subset(in_spite_of) {
        true => Ok(()),
        false => Err(Error::OnlyWays(traces.ways)),
    }
}

/// Whether anything encrypted is here. Empty directories can be left where making
/// a storage was interrupted.
fn has_files<D: Disk>(store: &Store<D>) -> Result<bool, Error> {
    for directory in store.directories()?.items {
        if !store.entries(&directory)?.items.is_empty() {
            return Ok(true);
        }
    }
    Ok(!store.block_files()?.items.is_empty())
}

/// Whether this device has a whole copy of any change. Whoever opens the storage
/// with it puts it into the folder.
pub(crate) fn has_a_change<L: Disk>(copies: &Copies<L>) -> io::Result<bool> {
    for file in copies.files()?.items {
        let is_whole = |bytes: Vec<u8>| Sha256::digest(bytes)[..] == file.hash;
        if file.kind == AccessKind::Change && is_whole(copies.read(&file, 0)?) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whom this key opens in the storages of this folder. Nothing is written.
///
/// With `storage` only that one is looked at, and with `member` only the ways of
/// this person are tried: with many members each password takes about a second.
/// An identity needs `storage`: everybody can see the public keys of the members,
/// and make a storage in which they are one.
///
/// `NoStorage` or `NotComplete` if there is none that could be named. Of
/// directories alone nobody can say which storage they belong to.
pub(crate) fn offers<D: Disk>(
    store: &Store<D>,
    key: &Key<'_>,
    storage: Option<&[u8; 16]>,
    member: Option<&[u8; FINGERPRINT_LEN]>,
) -> Result<Offers, Error> {
    if storage.is_none() && matches!(key, Key::Identity(_)) {
        return Err(Error::WrongKey);
    }
    let traces = Traces::read(store)?;
    let is_meant = |id: &[u8; 16]| storage.is_none_or(|storage| storage == id);
    let storages: Vec<_> = traces.storages.into_iter().filter(is_meant).collect();
    if storages.len() > MOST_STORAGES {
        return Err(Error::TooManyStorages);
    }
    let parts = traces.parts.into_iter().filter(is_meant);
    let mut offers = Offers {
        open: Vec::new(),
        closed: parts.map(|id| (id, Error::NotComplete)).collect(),
        can_be_more: traces.has_unread,
    };
    if storages.is_empty() && offers.closed.is_empty() {
        let has_directories = traces.directories.iter().any(is_meant);
        return Err(match offers.can_be_more || has_directories {
            true => Error::NotComplete,
            false => Error::NoStorage,
        });
    }
    // Otherwise the passwords in a storage of a stranger could use up all of it.
    let share = storages.len() as u32;
    for storage_id in storages {
        let found = Book::look_only(store, &storage_id).and_then(|book| {
            let whose = member.map_or(Whose::Everybody, Whose::Only);
            let found = sign_in(&book, key, whose, share)?;
            let owner = book.view().and_then(owner_in);
            let owner = owner.and_then(|owner| book.keys_of(&owner));
            Ok((owner.ok_or(Error::NotComplete)?.fingerprint(), found))
        });
        let failed = match found {
            Err(e) => Some(e),
            Ok((owner, found)) => {
                let open = found.members.into_iter();
                offers.open.extend(open.map(|(me, role)| Offer {
                    storage_id,
                    owner,
                    me: Opened(me),
                    role,
                }));
                found.others
            }
        };
        offers.closed.extend(failed.map(|e| (storage_id, e)));
    }
    Ok(offers)
}

pub(crate) fn owner_in(view: &View) -> Option<Id> {
    let mut owner = view.members().filter(|(_, role)| *role == Role::Owner);
    owner.next().map(|(owner, _)| owner)
}

/// Whom a key has opened in one storage.
struct Found {
    /// At least one. The everyday identity comes first and the Owner last, whose
    /// keys are needed for few things.
    members: Vec<(Identity, Role)>,
    /// Why the key can open others too.
    others: Option<Error>,
}

impl Found {
    /// Nobody signs in as somebody else without knowing it.
    fn only_one(mut self) -> Result<Identity, Error> {
        if self.members.len() > 1 || self.others.is_some() {
            let members = self.members.iter();
            let members = members.map(|(me, role)| (PublicKeys::of(me).fingerprint(), *role));
            return Err(Error::WhichMember {
                members: members.collect(),
                others: self.others.map(Box::new),
            });
        }
        Ok(self.members.swap_remove(0).0)
    }
}

/// Whose ways are tried, by the fingerprint.
#[derive(Clone, Copy)]
enum Whose<'a> {
    Everybody,
    Only(&'a [u8; FINGERPRINT_LEN]),
    AllBut(&'a [u8; FINGERPRINT_LEN]),
}

/// Who signs in on a device that remembers `known`. If the key opens them, nobody
/// is asked, whatever is missing and whoever else has the same key.
///
/// If not, it opens somebody who was not here before. That is always a question:
/// the one who was here can have been removed by whoever put this key on their
/// own identity.
fn sign_in_again(
    book: &Book,
    key: &Key<'_>,
    known: &[u8; FINGERPRINT_LEN],
) -> Result<Found, Error> {
    let why = match sign_in(book, key, Whose::Only(known), 1) {
        Err(why) => why,
        found => return found,
    };
    match sign_in(book, key, Whose::AllBut(known), 1) {
        // That it does not open them says the least.
        Ok(found) => Ok(Found {
            others: match why {
                Error::WrongKey => found.others.or(Some(why)),
                _ => Some(why),
            },
            members: found.members,
        }),
        Err(e) if matches!(why, Error::WrongKey) => Err(e),
        Err(_) => Err(why),
    }
}

/// Whom the new ways of somebody open that are not made yet.
#[derive(Debug)]
pub(crate) enum Opens {
    Nobody,
    Somebody,
    /// It could not be found out, for this reason. Whoever asks has to decide what that
    /// means: a password that was not tried can be the same.
    NotCertain(Error),
}

/// Whether one of these new ways opens a member already, without `but`. Which missing
/// changes the person has decided to go on without, `notes` say.
pub(crate) fn whom_they_open(
    book: &Book,
    notes: &Notes,
    ways: &[NewWay<'_>],
    but: Option<&[u8; FINGERPRINT_LEN]>,
    effort: Effort,
) -> Opens {
    let whose = but.map_or(Whose::Everybody, Whose::AllBut);
    let mut not_certain = None;
    for way in ways {
        let key = match *way {
            NewWay::Password { text, key_file, .. } => Key::Password {
                password: text,
                keyfile: key_file,
                max_memory_kib: effort.max_memory_kib,
                max_attempts: effort.max_attempts,
            },
            NewWay::KeyFile(file) => Key::Keyfile(file),
            NewWay::Recovery(key) => Key::Recovery(key.secret()),
        };
        match sign_in(book, &key, whose, 1) {
            Ok(_) => return Opens::Somebody,
            Err(Error::WrongKey | Error::NotComplete) if !book.can_lack_ways(notes) => {}
            Err(Error::WrongKey) => {
                not_certain.get_or_insert(Error::NotComplete);
            }
            Err(why) => {
                not_certain.get_or_insert(why);
            }
        }
    }
    not_certain.map_or(Opens::Nobody, Opens::NotCertain)
}

/// Whose key it is. A recovery key belongs to one person, who signs in as the
/// first of those whom it opens. With another key all are given: whoever knows one
/// that is shared can put it on their own identity. They can also hold back the
/// file of whoever else it opens, so then it matters what is missing.
///
/// `Revoked` if they are nobody any more, `NotComplete` if nothing opens and
/// something is known to be on its way, see [`Book::is_in_part`]. Of what the key
/// allows its passwords to cost, this one of `share` storages has its part.
fn sign_in(book: &Book, key: &Key<'_>, whose: Whose<'_>, share: u32) -> Result<Found, Error> {
    let view = book.view().ok_or(Error::NotComplete)?;
    let nothing_opens = || match book.is_in_part() {
        true => Error::NotComplete,
        false => Error::WrongKey,
    };
    let way_key = match key {
        Key::Identity(me) => {
            return match view.role(&me.id()) {
                Role::Nobody if book.keys_of(&me.id()).is_none() => Err(nothing_opens()),
                Role::Nobody => Err(Error::Revoked),
                role => Ok(Found {
                    members: vec![(Identity::from_seed(&me.seed()), role)],
                    others: None,
                }),
            };
        }
        Key::Password {
            password, keyfile, ..
        } => WayKey::Password {
            text: password,
            key_file: *keyfile,
        },
        Key::Recovery(key) => WayKey::Recovery(key),
        Key::Keyfile(file) => WayKey::KeyFile(file),
    };
    let is_meant = |keys: &PublicKeys| match whose {
        Whose::Everybody => true,
        Whose::Only(member) => keys.fingerprint() == *member,
        Whose::AllBut(member) => keys.fingerprint() != *member,
    };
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
    let (max_kib, max_attempts) = match key {
        Key::Password {
            max_memory_kib,
            max_attempts,
            ..
        } => (*max_memory_kib, max_attempts.div_ceil(share)),
        _ => (0, 0),
    };
    let one = u64::from(Argon2Params::MIN_T) * u64::from(max_kib);
    let limit = one.saturating_mul(max_attempts.into());
    let mut spent = 0;
    let mut opened: Vec<(_, Identity)> = Vec::new();
    // With the memory that it needs if that is too much.
    let mut not_tried: Vec<(Id, Option<u32>)> = Vec::new();
    for (cost, turn, m_kib, way) in attempts {
        let who = way.file().member;
        if opened.iter().any(|(_, me)| me.id() == who) {
            continue;
        }
        if m_kib > max_kib {
            not_tried.push((who, Some(m_kib)));
            continue;
        }
        spent += cost;
        if spent > limit {
            not_tried.push((who, None));
        } else if let Ok(me) = way.open(&way_key, max_kib) {
            opened.push((turn, me));
        }
    }
    not_tried.retain(|(who, _)| !opened.iter().any(|(_, me)| me.id() == *who));
    let needed_kib = not_tried.iter().filter_map(|(_, needed)| *needed).max();
    let not_tried = match not_tried.iter().any(|(_, needed)| needed.is_none()) {
        true => Some(Error::TooManyPasswords),
        false => needed_kib.map(|needed_kib| Error::TooMuchMemory { needed_kib }),
    };
    if opened.is_empty() {
        return Err(not_tried.unwrap_or_else(nothing_opens));
    }
    opened.sort_by_key(|(turn, _)| *turn);
    let is_of_one = matches!(key, Key::Recovery(_));
    if is_of_one {
        opened.truncate(1);
    }
    // It can have been the key of somebody whom the one it opens now has removed.
    // Whether it was cannot be found out: anybody can delete the file with their
    // ways, but not the change. With `AllBut` it is asked in any case.
    let is_nobody = |keys: &PublicKeys| view.role(keys.id()) == Role::Nobody;
    let has_former = || {
        let mut known = book.changes().values().flat_map(|change| &change.keys);
        matches!(whose, Whose::Everybody) && known.any(|keys| is_nobody(keys))
    };
    let doubt = match matches!(whose, Whose::Only(_)) || is_of_one {
        true => None,
        false if book.is_in_part() => Some(Error::NotComplete),
        false => has_former().then_some(Error::Revoked),
    };
    let members = opened.into_iter().map(|(_, me)| {
        let role = view.role(&me.id());
        (me, role)
    });
    Ok(Found {
        members: members.collect(),
        others: not_tried.or(doubt),
    })
}

/// Reads with the book, and saves the notes whatever comes of it. If they cannot
/// be saved, [`Book::waits_for`] sees that something in them is new.
fn reading<D, L, T>(
    desk: &mut Desk<'_, D>,
    copies: &Copies<L>,
    act: impl FnOnce(&mut Shelf<'_, D, L>) -> T,
) -> T {
    let result = act(&mut Shelf {
        store: desk.store,
        copies,
        notes: desk.state.notes(),
        now_ms: desk.now_ms,
    });
    if let Err(e) = desk.state.save() {
        (desk.tell)(News::Book(book::News::NotSaved(e)));
    }
    result
}

/// Notes something and saves it. If that fails it is told, unless it was told already
/// that the notes cannot be saved.
fn note<D>(desk: &mut Desk<'_, D>, act: impl FnOnce(&mut Notes)) {
    let notes = desk.state.notes();
    let was_saved = notes.changes().is_none();
    act(notes);
    if let Err(e) = desk.state.save()
        && was_saved
    {
        (desk.tell)(News::Book(book::News::NotSaved(e)));
    }
}

/// What others have accepted at this device, for whoever has signed in and is told of it
/// now.
pub(crate) fn hear_of_accepted<D>(desk: &mut Desk<'_, D>) -> BTreeSet<Accepted> {
    let mut accepted = BTreeSet::new();
    note(desk, |notes| accepted = notes.hears_of_accepted());
    accepted
}

/// Tells what the book has found, and gives [`Looked::are_others_kept`]. What has arrived
/// is told by [`People::tell_arrived`].
fn tell<D>(desk: &mut Desk<'_, D>, looked: Looked) -> bool {
    let news = looked.news.into_iter().map(News::Book);
    news.for_each(&mut *desk.tell);
    looked.are_others_kept
}

/// Those of these changes that count, in the order in which they were made.
fn in_order(book: &Book, changes: &BTreeSet<Id>) -> Vec<Id> {
    let view = book.view().into_iter();
    // Each comes before those that it names.
    let kept = view.flat_map(|view| view.kept().filter(|change| view.counts(change)));
    let mut found: Vec<Id> = kept.filter(|one| changes.contains(*one)).copied().collect();
    found.reverse();
    found
}

/// Brings these files that this device has begun to make to their end. One holds
/// as soon as there is a copy of it, and without one it was never made. If the
/// copy is gone and the folder has the file, the look before this has made
/// another.
///
/// After something has failed, later ones of the same kind do not go into the
/// folder yet: a change can name the one before it, and the Owner's ways have to
/// be the last ones there, see [`People::set_ways`]. A removal does not wait for a
/// new password.
fn finish<D: Disk, L: Disk>(
    desk: &mut Desk<'_, D>,
    copies: &Copies<L>,
    making: Vec<AccessFile>,
) -> Stored {
    let mut stored = Stored::default();
    let mut failed = BTreeSet::new();
    for file in making {
        let result = match finish_copy(desk, copies, &file) {
            Ok(None) => {
                stored.not_made.push(file);
                continue;
            }
            Ok(Some(_)) if failed.contains(&file.kind) => {
                stored.made.push(file);
                continue;
            }
            Ok(Some(bytes)) => {
                stored.made.push(file);
                desk.store.put_access_file(&file, &bytes)
            }
            Err(e) => {
                stored.unclear.push(file);
                Err(e)
            }
        };
        match result {
            Ok(()) => desk.state.notes().makes_no_more(&file),
            Err(e) => {
                failed.insert(file.kind);
                stored.trouble.get_or_insert(e.into());
            }
        }
    }
    if let Err(e) = desk.state.save() {
        stored.trouble.get_or_insert(e.into());
    }
    stored
}

/// The copy of a file that this device makes, flushed; `None` if there is none.
fn finish_copy<D, L: Disk>(
    desk: &mut Desk<'_, D>,
    copies: &Copies<L>,
    file: &AccessFile,
) -> io::Result<Option<Vec<u8>>> {
    let copy = match copies.read(file, 0) {
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
        copy => copy.ok(),
    };
    let copy = copy.filter(|bytes| Sha256::digest(bytes)[..] == file.hash);
    let notes = desk.state.notes();
    match &copy {
        None => notes.makes_no_more(file),
        // One that is there can have failed to be flushed.
        Some(bytes) if !notes.has_copy(file) => {
            copies.put(file, bytes)?;
            notes.copy_is_made(file);
        }
        Some(_) => {}
    }
    Ok(copy)
}

impl<L: Disk> People<L> {
    /// Opens the storage on a device that has a state for it. With `member` only
    /// the ways of this person are tried, which is quicker, and there is nothing
    /// to ask. Without, `WhichMember` can come out, also with only one if ways of
    /// others can be missing. This device remembers who has signed in and does not
    /// ask the next time; but not the Owner, who does so for a few things only.
    ///
    /// Nothing is written into the folder: whoever does not only want to look
    /// calls [`People::settle`] next.
    ///
    /// `is_new` if this device had nothing of the storage before: then no change is news.
    pub fn open<D: Disk>(
        desk: &mut Desk<'_, D>,
        local: L,
        storage_id: &[u8; 16],
        key: &Key<'_>,
        member: Option<&[u8; FINGERPRINT_LEN]>,
        is_new: bool,
    ) -> Result<People<L>, Error> {
        let copies = Copies::new(local, storage_id);
        let opened = reading(desk, &copies, |shelf| Book::open(shelf, storage_id));
        let (book, mut looked) = opened?;
        let arrived = std::mem::take(&mut looked.arrived);
        let arrived: BTreeSet<Id> = arrived.into_iter().filter(|_| !is_new).collect();
        tell(desk, looked);
        let news = in_order(&book, &arrived);
        let people = People::sign_in(desk, copies, book, storage_id, key, member);
        match &people {
            Ok(people) => people.signs_in(desk, &arrived),
            // Whoever was removed sees it here, and nobody else has been told by that.
            Err(_) if !news.is_empty() => (desk.tell)(News::Arrived(news)),
            Err(_) => {}
        }
        people
    }

    fn sign_in<D: Disk>(
        desk: &mut Desk<'_, D>,
        copies: Copies<L>,
        book: Book,
        storage_id: &[u8; 16],
        key: &Key<'_>,
        member: Option<&[u8; FINGERPRINT_LEN]>,
    ) -> Result<People<L>, Error> {
        let known = desk.state.notes().member().copied();
        let found = match (member, key, &known) {
            (Some(member), ..) => sign_in(&book, key, Whose::Only(member), 1),
            (None, Key::Password { .. } | Key::Keyfile(_), Some(known)) => {
                sign_in_again(&book, key, known)
            }
            // These belong to one person.
            _ => sign_in(&book, key, Whose::Everybody, 1),
        };
        let me = found?.only_one()?;
        let roots = book.open_roots(desk.store, &copies, &[&me]);
        let mut people = People {
            storage_id: *storage_id,
            copies,
            name_key: name_key(&book, &roots).ok_or(Error::NamesClosed)?,
            book,
            me: Arc::new(me),
            roots,
            padding: false,
            told_locked: BTreeSet::new(),
            is_away: false,
        };
        people.take(desk, false);
        Ok(people)
    }

    /// `arrived` has come with this opening. Whoever was here before is told of it like of
    /// everything that has come since they were. Somebody who was not is told of that
    /// alone: the rest was here before them.
    fn signs_in<D>(&self, desk: &mut Desk<'_, D>, arrived: &BTreeSet<Id>) {
        let me = PublicKeys::of(&self.me).fingerprint();
        let me = (!is_owner(&self.me(), &self.storage_id)).then_some(&me);
        note(desk, |notes| {
            let was_here = notes.has_signed_in(me);
            match me {
                None => notes.owner_signs_in(),
                Some(me) => notes.signs_in(me),
            }
            if !was_here {
                arrived.iter().for_each(|change| notes.has_to_hear(change));
            }
        });
        self.tell_arrived(desk);
    }

    /// Tells whoever has signed in of the changes that count and of which they have not
    /// heard yet. One that does not count can do so later, when what is missing arrives,
    /// and is told then.
    fn tell_arrived<D>(&self, desk: &mut Desk<'_, D>) {
        let news = in_order(&self.book, desk.state.notes().untold());
        if !news.is_empty() {
            note(desk, |notes| news.iter().for_each(|one| notes.hears(one)));
            (desk.tell)(News::Arrived(news));
        }
    }

    /// The same person goes on with another identity, which this device remembers from
    /// now on.
    pub fn go_on_as<D: Disk>(&mut self, desk: &mut Desk<'_, D>, me: &Identity) {
        self.me = Arc::new(Identity::from_seed(&me.seed()));
        self.take(desk, true);
        self.signs_in(desk, &BTreeSet::new());
    }

    pub fn book(&self) -> &Book {
        &self.book
    }

    pub fn me(&self) -> Id {
        self.me.id()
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
    /// `Revoked` if whoever has opened the storage is nobody any more,
    /// `NotComplete` if the first change is lost.
    pub fn look<D: Disk>(&mut self, desk: &mut Desk<'_, D>) -> Result<(), Error> {
        self.refresh(desk)?;
        let view = self.book.view().ok_or(Error::NotComplete)?;
        match view.role(&self.me.id()) {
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
        news.into_iter().map(News::Book).for_each(&mut *desk.tell);
        let me = Arc::clone(&self.me);
        self.renew(desk, &me);
    }

    /// See [`Book::compare_whole`].
    pub fn compare_whole<D: Disk>(&mut self, store: &Store<D>) -> Compared {
        self.book.compare_whole(store)
    }

    /// What does not open of all that is there for this member, also what they have
    /// got from other changes. It reads all these files, for a check.
    pub fn locked<D: Disk>(&self, store: &Store<D>) -> Vec<Locked> {
        let roots = self.book.roots_of_all(store, &self.copies, &[&self.me]);
        roots.locked().to_vec()
    }

    /// See [`Book::saw`].
    pub fn saw<D: Disk>(
        &mut self,
        desk: &mut Desk<'_, D>,
        seen: impl IntoIterator<Item = (Place, Option<FileRef>)>,
    ) {
        let looked = reading(desk, &self.copies, |shelf| self.book.saw(shelf, seen));
        self.found(desk, looked);
    }

    /// See [`Book::saw_all`].
    pub fn saw_all<D: Disk>(&mut self, desk: &mut Desk<'_, D>, all: AllHeaders) {
        let looked = reading(desk, &self.copies, |shelf| {
            self.book.saw_all(shelf, all.files, all.unread)
        });
        self.found(desk, looked);
    }

    fn refresh<D: Disk>(&mut self, desk: &mut Desk<'_, D>) -> Result<(), Error> {
        let looked = reading(desk, &self.copies, |shelf| self.book.refresh(shelf));
        self.found(desk, looked?);
        Ok(())
    }

    fn found<D: Disk>(&mut self, desk: &mut Desk<'_, D>, looked: Looked) {
        let are_others_kept = tell(desk, looked);
        self.take(desk, are_others_kept);
        self.tell_arrived(desk);
    }

    /// Opens the roots again if other changes are kept than before, or if a file
    /// could not be read the last time.
    fn take<D: Disk>(&mut self, desk: &mut Desk<'_, D>, are_others_kept: bool) {
        if are_others_kept || !self.roots.unread().is_empty() {
            self.roots = self.book.open_roots(desk.store, &self.copies, &[&self.me]);
        }
        if let Some(name_key) = name_key(&self.book, &self.roots) {
            self.name_key = name_key;
        }
        let mut padding = self.book.changes().values().filter_map(|one| one.padding);
        self.padding = padding.any(|padding| padding);
        for locked in self.roots.locked() {
            if self.told_locked.insert(locked.change) {
                (desk.tell)(News::Locked(locked.clone()));
            }
        }
    }

    fn role_of(&self, who: &Identity) -> Role {
        let view = self.book.view();
        view.map_or(Role::Nobody, |view| view.role(&who.id()))
    }

    // Writing files.

    /// Who signs a file now, and under which root. Everything that writes a
    /// header needs this, after a [`People::look`] and a [`People::settle`]. An
    /// open storage gives out the identity in no other way.
    #[expect(clippy::disallowed_methods)]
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
        self.has_seen_removals(notes)?;
        let root = view.root_to_write(|change| self.roots.is_open(change));
        let Some(root) = root.and_then(|change| self.roots.keys(&change)) else {
            if !self.has_read_roots() {
                return Err(Wait::NotRead);
            }
            let admins = view.members().filter(|(_, role)| *role == Role::Admin);
            let admins = admins.map(|(who, _)| who).collect();
            let closed_by = self.closed().map(|change| change.signer);
            return Err(Wait::NoRoot { admins, closed_by });
        };
        let mut making = notes.making();
        let is_making_a_change = making.any(|file| file.kind == AccessKind::Change);
        if is_making_a_change || !self.book.is_in_folder(&root.change) {
            return Err(Wait::NotStored);
        }
        Ok(Writer::new(&self.me, root))
    }

    /// Whether every file was read that can have a root for this device. If not, that
    /// it lacks one says nothing about whoever has made the change. The next look tries
    /// again.
    pub fn has_read_roots(&self) -> bool {
        self.roots.unread().is_empty()
    }

    /// The change under whose root everybody else writes, if this device has not got
    /// that one, see [`Wait::NoRoot`].
    pub fn closed(&self) -> Option<&Change> {
        let view = self.book.view()?;
        let is_open = |change: &Id| self.roots.is_open(change);
        let can_write = view.root_to_write(is_open).is_some();
        if can_write || !self.has_read_roots() || view.needs_new_root(|_| true) {
            return None;
        }
        self.book.changes().get(&view.root_to_write(|_| true)?)
    }

    /// The members who have not got the root that this device writes under now. It is
    /// so after the person has decided to go on without a change that its maker
    /// knew, which can have removed them. An Admin makes a new root for all with any
    /// change to who has access, and no device does it by itself.
    pub fn without_root_in_use(&self, notes: &Notes) -> BTreeSet<Id> {
        let writer = self.may_write(notes);
        let in_use = writer.map(|writer| writer.root().change);
        in_use.map_or(BTreeSet::new(), |change| self.book.left_out([&change]))
    }

    /// Writes under the root that this device takes for the one in use, also when
    /// [`People::may_write`] refuses.
    #[cfg(test)]
    #[expect(clippy::disallowed_methods)]
    pub fn writer_anyway(&self) -> Writer<'_> {
        let is_open = |change: &Id| self.roots.is_open(change);
        let root = self
            .book
            .view()
            .and_then(|view| view.root_to_write(is_open));
        let root = root.or_else(|| self.roots.changes().next().copied());
        let root = root.and_then(|change| self.roots.keys(&change));
        Writer::new(&self.me, root.expect("one is open"))
    }

    /// As when other changes are kept than before.
    #[cfg(test)]
    pub fn open_roots_again<D: Disk>(&mut self, desk: &mut Desk<'_, D>) {
        self.take(desk, true);
    }

    /// Whether the person has seen every removal that has no effect, and of those that
    /// can still have one also that.
    pub fn has_seen_removals(&self, notes: &Notes) -> Result<(), Wait> {
        let unheard = self.book.view().into_iter().flat_map(View::unheard);
        let removals = unheard.filter(|one| one.wanted < one.now);
        let has_seen = |one: &&Unheard| {
            notes.has_seen_unheard(&one.admin, &one.who, &one.ended_by)
                && (!one.names_missing || notes.has_seen_open(&one.admin, &one.who, &one.ended_by))
        };
        let unseen = removals.filter(|one| !has_seen(one));
        let unseen: Vec<Unheard> = unseen.cloned().collect();
        match unseen.is_empty() {
            true => Ok(()),
            false => Err(Wait::Unseen(unseen)),
        }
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
            let notes = desk.state.notes();
            notes.saw_unheard(&unheard.admin, &unheard.who, &unheard.ended_by);
            if unheard.names_missing {
                notes.saw_open(&unheard.admin, &unheard.who, &unheard.ended_by);
            }
        }
        Ok(desk.state.save()?)
    }

    /// The person wants to hear nothing any more of what this former Admin had
    /// removed without effect, or wants it again. It holds for every office of
    /// theirs that has ended up to now.
    ///
    /// `NotFound` if they never were an Admin whose office has ended, as far as
    /// this device knows, or if nothing was hidden.
    pub fn hide<D: Disk>(
        &mut self,
        desk: &mut Desk<'_, D>,
        admin: &Id,
        is_hidden: bool,
    ) -> Result<(), Error> {
        let notes = desk.state.notes();
        if is_hidden {
            let ended_by = self.book.ends_of_office(admin);
            if ended_by.is_empty() {
                return Err(Error::NotFound);
            }
            notes.hide(admin, &ended_by);
        } else {
            if !notes.hidden().any(|hidden| hidden == admin) {
                return Err(Error::NotFound);
            }
            notes.hide_no_more(admin);
        }
        Ok(desk.state.save()?)
    }

    // Changing who has access.

    /// Makes one change, and a new root for all after it if one is due. `told` is
    /// what the person has seen of it and agreed to, at first nothing.
    ///
    /// Before that the person has to have seen the removals without effect, see
    /// [`Wait::Unseen`]: this change can be the answer to them.
    ///
    /// `all_headers` reads every header in the storage, for each of them can name
    /// a change that is missing.
    pub fn change<D: Disk>(
        &mut self,
        desk: &mut Desk<'_, D>,
        by: By<'_>,
        plan: &Plan,
        told: &ToTell,
        all_headers: impl FnOnce(&People<L>) -> Result<AllHeaders, Error>,
    ) -> Result<Stored, NotMade> {
        if self.is_away {
            return Err(Error::WasAway.into());
        }
        self.refresh(desk)?;
        self.has_seen_removals(desk.state.notes())?;
        // A wrong key is refused before everything is read. That can take long, so the
        // Owner's keys are not kept meanwhile.
        self.identity(by)?;
        let all = all_headers(self)?;
        self.saw_all(desk, all);
        self.are_of_new_ones(plan)?;
        let by = self.identity(by)?;
        let made = self.sign(desk, &by, plan, Some(told))?;
        // Whoever is added can sign in as soon as the change is there. Ways of
        // somebody who is no member do nothing.
        for ways in plan.requests.iter().filter_map(|one| one.ways.as_ref()) {
            let file = ways_file(&ways.hash);
            desk.store.put_access_file(&file, &ways.bytes)?;
        }
        let file = change_file(&made.change.hash);
        let mut stored = self.store(desk, &[(file, made.file.bytes())])?;
        self.after(desk, &by, &mut stored);
        let has_none = |view: &View| view.is_here(&file.hash) && !view.counts(&file.hash);
        stored.has_no_effect = self.book.view().is_some_and(has_none);
        Ok(stored)
    }

    /// See [`NotMade::NotNew`].
    fn are_of_new_ones(&self, plan: &Plan) -> Result<(), NotMade> {
        let view = self.book.view().ok_or(Wait::NotComplete)?;
        for request in &plan.requests {
            let who = request.keys.id();
            let role = view.role(who);
            let is_added = |new: &NewEntry| new.keys.id() == who && new.role > Role::Nobody;
            if role > Role::Nobody || !plan.people.iter().any(is_added) {
                return Err(NotMade::NotNew(role));
            }
            // Of nobody else ways can be read with this.
            let added = plan.people.iter().filter(|new| is_added(new));
            let ring = KeyRing::of_new(added);
            // It was checked when it was read, but anybody can have changed it since.
            if request.storage_id != self.storage_id {
                return Err(Error::Format(FormatError::AuthFailed).into());
            }
            if let Some(ways) = &request.ways {
                let read = WaysFile::read(&ways.bytes, &ways.hash, &self.storage_id, &ring);
                if read.is_err() {
                    return Err(Error::Format(FormatError::Malformed).into());
                }
            }
        }
        Ok(())
    }

    /// Replaces ways to sign in. The old file stays in the folder, so whoever has
    /// it and what opened it still gets the identity.
    ///
    /// With [`NewWays::OfTheOwner`] a file is made for each identity that belongs
    /// to the Owner's person, and the Owner's is the last, in the copies as well as
    /// in the folder. So after an interruption the old key still opens the Owner,
    /// and the same again with it finds everybody whom it opens. The person has to
    /// keep both keys until all are made and the folder has synced: until then
    /// other devices know only the old one.
    ///
    /// `OpensSomebody` for a password that somebody else has here. Nobody could tell who
    /// signs in with it, and whoever knows it as theirs would open this person too. See
    /// also [`Stored::can_open_others`].
    pub fn set_ways<D: Disk>(
        &mut self,
        desk: &mut Desk<'_, D>,
        ways: NewWays<'_>,
    ) -> Result<Stored, NotMade> {
        self.refresh(desk)?;
        if let Some(wait) = self.book.waits_for(desk.state.notes()) {
            return Err(wait.into());
        }
        // Of nobody no ways are read, so nothing would be replaced.
        if self.role_of(&self.me) == Role::Nobody {
            return Err(Error::Revoked.into());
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
                ..
            } => Some(NewWay::Password {
                text,
                key_file,
                cost,
            }),
            NewWays::Recovery(new) | NewWays::OfTheOwner { new, .. } => Some(NewWay::Recovery(new)),
            NewWays::NoRecovery => None,
        };
        let is_password = matches!(ways, NewWays::Password { .. });
        let mut can_open_others = None;
        if let NewWays::Password { effort, .. } = ways {
            let mine = PublicKeys::of(&me).fingerprint();
            let notes = desk.state.notes();
            match whom_they_open(&self.book, notes, new.as_slice(), Some(&mine), effort) {
                Opens::Nobody => {}
                Opens::Somebody => return Err(Error::OpensSomebody.into()),
                Opens::NotCertain(why) => can_open_others = Some(why),
            }
        }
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
        let unread = |(file, why): (&AccessFile, &Unused)| {
            let is_unread = matches!(why, Unused::Unread { .. } | Unused::Partial);
            (is_unread && file.kind == AccessKind::Ways).then_some(*file)
        };
        let unread_ways = self.book.unused().filter_map(unread).collect();
        let mut stored = self.store(desk, &files)?;
        stored.older_key = older_key;
        stored.unread_ways = unread_ways;
        stored.can_open_others = can_open_others;
        self.after(desk, whose.last().unwrap_or(&me), &mut stored);
        Ok(stored)
    }

    /// Every identity of the Owner's person that has another recovery key than
    /// `new`, with the Owner as the last one; nobody if all was done before. These
    /// are everybody whom `now` opens, whether they have mark 1 or not, and
    /// everybody with mark 1. So afterwards `now` opens no member by the ways in
    /// use, as far as they are here and can be read.
    ///
    /// There can be nobody with mark 1, or several, if the Owner has made changes
    /// on two devices at the same time. If one of them is closed to `now` and has
    /// not opened the storage, nothing is done. Somebody else who is closed can be
    /// another person with a key of their own. Only if they had mark 1 once they
    /// are put into `older_key`, also if none of their ways are here, and whoever
    /// has it without a role.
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
            let files = ways_in_use(self.book.ways(), who);
            let ways = files.iter().flat_map(|file| file.ways());
            let mut ways = ways
                .filter(|way| way.kind() == WayKind::Recovery)
                .peekable();
            // Nobody knows it as long as their ways are not here.
            let has_one = ways.peek().is_some() || files.is_empty();
            let is_new = ways.all(|way| way.open(&WayKey::Recovery(new), 0).is_ok());
            (has_one, has_one && !files.is_empty() && is_new)
        };
        let (mut whose, mut closed) = (Vec::new(), Vec::new());
        older_key.extend(marked.iter().filter(|who| view.role(who) == Role::Nobody));
        for (who, _) in view.members().filter(|(_, role)| *role < Role::Owner) {
            let (has_one, is_done) = keys_of(&who);
            if is_done {
                continue;
            }
            let has_mark = marked.contains(&who);
            let had_mark = has_one && once.contains(&who);
            let identity = match who == self.me.id() && (has_mark || had_mark) {
                true => Some(Arc::clone(&self.me)),
                false => self.opened(&who, now).map(Arc::new),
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

    /// Whether this recovery key opens the Owner; the error says why not.
    pub fn is_the_owners_key<D: Disk>(
        &mut self,
        desk: &mut Desk<'_, D>,
        key: &Secret<32>,
    ) -> Result<(), Error> {
        self.refresh(desk)?;
        self.identity(By::Owner(key)).map(drop)
    }

    /// What this person or the Owner looks at before their keys are gone: whether a new
    /// root for all is due, which nobody else may be able to make.
    pub fn renew_by<D: Disk>(&mut self, desk: &mut Desk<'_, D>, by: By<'_>) {
        // If this fails, the next look does too, and tells it.
        if self.refresh(desk).is_ok()
            && let Ok(by) = self.identity(by)
        {
            self.renew(desk, &by);
        }
    }

    /// The Owner's keys are in memory for as long as what this gives, and nothing that
    /// outlives one operation keeps it.
    fn identity(&self, by: By<'_>) -> Result<Arc<Identity>, Error> {
        let By::Owner(key) = by else {
            return Ok(Arc::clone(&self.me));
        };
        let owner = self.book.view().and_then(owner_in);
        let owner = owner.ok_or(Error::NotComplete)?;
        let ways = ways_in_use(self.book.ways(), &owner).into_iter();
        let mut ways = ways.flat_map(WaysFile::ways);
        if !ways.any(|way| way.kind() == WayKind::Recovery) {
            return Err(Error::OwnerHasNoWays);
        }
        let owner = Arc::new(self.opened(&owner, key).ok_or(Error::WrongKey)?);
        #[cfg(test)]
        opened_owners::note(&owner);
        Ok(owner)
    }

    /// The keys of this member, if this recovery key opens them.
    fn opened(&self, who: &Id, key: &Secret<32>) -> Option<Identity> {
        let ways = ways_in_use(self.book.ways(), who).into_iter();
        let mut ways = ways.flat_map(WaysFile::ways);
        ways.find_map(|way| way.open(&WayKey::Recovery(key), 0).ok())
    }

    /// The change that this plan needs, if the person has been told all of it.
    /// The only place where one is signed after the first.
    ///
    /// `told` is `None` for a new root that is due. Nobody is asked about it, and
    /// it does not depend on the headers that cannot be read.
    fn sign<D: Disk>(
        &mut self,
        desk: &mut Desk<'_, D>,
        by: &Identity,
        plan: &Plan,
        told: Option<&ToTell>,
    ) -> Result<Made, NotMade> {
        let notes = desk.state.notes();
        let waits = self.book.waits_for(notes);
        if let Some(wait @ (Wait::NotComplete | Wait::NotSaved)) = waits {
            return Err(wait.into());
        }
        let unread = self.book.unread().filter(|_| told.is_some());
        let mut to_tell = ToTell {
            unread: unread.cloned().unwrap_or_default(),
            lowers: self.lowers(by, plan),
            unknown: self.unknown(notes, plan),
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
        let nothing = ToTell::default();
        let told = told.unwrap_or(&nothing);
        if !to_tell.is_among(told) {
            return Err(NotMade::NotTold(Box::new(to_tell)));
        }
        let made = draft.sign(&told.effects)?;
        // Saved before there is a copy of the change.
        for what in to_tell.missing {
            desk.state.notes().go_on_without(what);
        }
        Ok(made)
    }

    /// See [`ToTell::unknown`]. An identity with mark 1 was made just now.
    fn unknown(&self, notes: &Notes, plan: &Plan) -> BTreeSet<Id> {
        let added = plan.people.iter();
        let added = added.filter(|one| one.role > Role::Nobody && !one.mark);
        let ids = added.map(|one| *one.keys.id());
        let mut unknown: BTreeSet<Id> =
            ids.filter(|who| self.book.keys_of(who).is_none()).collect();
        if !unknown.is_empty() && self.book.missing(notes).is_empty() {
            unknown.clear();
        }
        unknown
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
            let notes = desk.state.notes();
            notes.makes(file);
            // Nobody has to tell them what they do themselves.
            if file.kind == AccessKind::Change {
                notes.hears(&file.hash);
            }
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
        // A copy can be gone again although nothing has failed.
        if made.is_ok() && !stored.not_made.is_empty() {
            made = Err(ErrorKind::NotFound.into());
        }
        if let Err(e) = made {
            if stored.not_made.len() == files.len() {
                return Err(e.into());
            }
            stored.trouble = Some(e.into());
        }
        Ok(stored)
    }

    /// What has become of `files`. Others that were left from before are news,
    /// once they are in the folder.
    fn finish<D: Disk>(&mut self, desk: &mut Desk<'_, D>, files: &[AccessFile]) -> Stored {
        let mut making = self.still_making(desk);
        making.retain(|file| !self.is_away || file.kind == AccessKind::Ways);
        let mut stored = finish(desk, &self.copies, making);
        stored.unclear.retain(|file| files.contains(file));
        let making: BTreeSet<&AccessFile> = desk.state.notes().making().collect();
        for (all, is_made) in [(&mut stored.made, true), (&mut stored.not_made, false)] {
            let others = all.extract_if(.., |file| !files.contains(file));
            let others = others.filter(|file| !making.contains(file));
            let news = others.map(|file| News::Finished { file, is_made });
            news.for_each(&mut *desk.tell);
        }
        stored
    }

    /// What this device has begun to make, in the order in which it was begun, but
    /// the Owner's ways last.
    ///
    /// Without the ways that a later file replaces, see [`News::Replaced`]. That
    /// one has a flushed copy, and it names all that the earlier one names. If
    /// there are too many to name them all, the earlier one is needed too:
    /// otherwise a password from before both could go on opening this person on
    /// other devices.
    fn still_making<D: Disk>(&self, desk: &mut Desk<'_, D>) -> Vec<AccessFile> {
        let mut making: Vec<AccessFile> = desk.state.notes().making().copied().collect();
        let mut ways: BTreeMap<AccessFile, WaysFile> = BTreeMap::new();
        for file in making.iter().filter(|file| file.kind == AccessKind::Ways) {
            // Whatever goes wrong is told when the file is finished.
            if let Ok(Some(bytes)) = finish_copy(desk, &self.copies, file) {
                let read = self.book.ways_in(file, &bytes);
                ways.extend(read.map(|read| (*file, read)));
            }
        }
        let is_replaced = |file: &AccessFile| {
            let old = ways.get(file);
            old.is_some_and(|old| {
                ways.values().any(|new| {
                    let mut all = old.replaces.iter().chain([&old.hash]);
                    all.all(|hash| new.replaces.contains(hash))
                })
            })
        };
        for file in making.extract_if(.., |file| is_replaced(file)) {
            desk.state.notes().makes_no_more(&file);
            (desk.tell)(News::Replaced(file));
        }
        let is_owners = |ways: &WaysFile| is_owner(&ways.member, &self.storage_id);
        making.sort_by_key(|file| ways.get(file).is_some_and(is_owners));
        making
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
        let waits = self.is_away || self.book.waits_for(desk.state.notes()).is_some();
        if waits || self.role_of(by) < Role::Admin {
            return;
        }
        let roots = &[&*self.me, by];
        let roots = self.book.open_roots(desk.store, &self.copies, roots);
        let is_open = |change: &Id| roots.is_open(change);
        let view = self.book.view().expect("otherwise nobody has a role");
        if !view.needs_new_root(is_open) {
            return;
        }
        let made = self.sign(desk, by, &Plan::default(), None);
        let stored = made.and_then(|made| {
            let file = change_file(&made.change.hash);
            self.store(desk, &[(file, made.file.bytes())])
        });
        let news = match stored {
            Err(e) => News::NoNewRoot(e),
            Ok(stored) => match (stored.made.first(), stored.trouble) {
                (Some(file), _) => News::NewRoot(file.hash),
                (None, e) => {
                    let e = e.unwrap_or(Error::Io(ErrorKind::NotFound.into()));
                    News::NoNewRoot(e.into())
                }
            },
        };
        (desk.tell)(news);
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
            && self.unknown.is_subset(&told.unknown)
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

/// Whether the Owner's keys are still in memory, for tests.
#[cfg(test)]
pub(crate) mod opened_owners {
    use std::{
        cell::RefCell,
        sync::{Arc, Weak},
    };

    use clatra_core::identity::Identity;

    thread_local! {
        static OPENED: RefCell<Vec<Weak<Identity>>> = const { RefCell::new(Vec::new()) };
    }

    pub fn note(owner: &Arc<Identity>) {
        OPENED.with_borrow_mut(|opened| opened.push(Arc::downgrade(owner)));
    }

    /// How often they were opened since the last call, and how many of those are still
    /// there.
    pub fn count() -> (usize, usize) {
        let opened = OPENED.take();
        let still = opened.iter().filter(|one| one.strong_count() > 0);
        (opened.len(), still.count())
    }
}

#[cfg(test)]
mod tests;
