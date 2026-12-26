//! Requests to be invited.
//!
//! Somebody who is to become a member makes an identity on their own device,
//! with the ways in which they will sign in, and leaves its public keys in the
//! storage folder. Anybody who can write to the folder can do the same, and the
//! provider sees every request: its keys, its name and its time. So a request
//! proves nothing about who asks. Whoever answers it learns that by comparing the
//! fingerprint over another channel, and then adds exactly the keys that were
//! compared, see [`Storage::add`].

use std::{
    collections::{BTreeMap, BTreeSet},
    io::ErrorKind,
    sync::Arc,
};

use clatra_core::{
    identity::Identity,
    people::{Id, KeyRing, NewFile, NewWay, Request, Role, WayKind, WaysFile, replace_ways},
    types::FormatError,
};
use clatra_storage::{
    Store,
    disk::Disk,
    layout::{AccessFile, AccessKind},
};

use crate::{
    Doubts, Effort, Error, Storage,
    access::{Fingerprint, now_ms},
    book::{self, Book, Traces, Unused, ways_file},
    members::entry,
    notes::Notes,
    ways::compare,
};

/// Somebody can leave any number of requests, and nobody looks at more.
pub const MOST_SHOWN: usize = 64;

/// How many files [`Storage::requests`] reads at most. Somebody can leave any
/// number of files that only look like requests.
pub const MOST_READ: usize = 4 * MOST_SHOWN;

/// What a new request says of whoever wants to be added.
pub struct Asker<'a> {
    /// At most [`clatra_core::people::MAX_REQUEST_NAME_LEN`] bytes. The provider
    /// sees it, and nothing vouches for it.
    pub name: Option<&'a str>,
    /// How they will sign in, at least one.
    pub ways: &'a [NewWay<'a>],
    /// To find out whether one of the ways opens somebody in the storage already.
    pub effort: Effort,
}

/// A request that was made.
///
/// Its identity was made for it and is in no other one. The fingerprint that is
/// compared says nothing about the ways to sign in, and anybody who can write to the
/// folder can put an earlier request back. If that were by the same identity, its
/// password would open whoever is added, also one that was given up because somebody
/// knows it.
///
/// Nothing secret has to be kept on the device: once they are added, their ways open
/// the storage. What it needs is the id, to find the request again.
#[derive(Debug)]
pub struct Asked {
    pub request: Request,
    /// The content of its file, for [`leave_again`].
    pub bytes: Vec<u8>,
    /// One of the ways opened somebody here before, whose it is not any more. It can be
    /// their own from when they were a member. But others can know it, and whoever asks for
    /// that reason has to hear it: tell it to the person, who can take another one and ask
    /// again.
    pub opened_before: bool,
    /// Why it is not known whether one of the ways opens somebody here, or did before.
    /// Tell that too. The request is made all the same: any member can have a password
    /// that takes too much to try, and anybody can leave a file that looks like a part of
    /// the storage, and so keep others from asking.
    pub doubts: Doubts,
}

/// What a request is to this storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asks {
    /// Its keys are new here.
    Pending,
    /// Its keys belong to a member by now.
    Answered,
    /// Its keys belonged to a member whose access was taken away. Whoever
    /// can write to the folder can put such a request back, so it is not to
    /// be shown as a new one.
    FormerMember,
    /// Its keys may have belonged to a member before: this device has not
    /// seen them, but a change to who has access is missing, so nobody can tell.
    /// To be treated as a former member.
    Unknown,
}

/// A request that is in order.
#[derive(Clone, Debug, PartialEq)]
pub struct Asking {
    /// The name and the time in it are not verified. Show the name as such, with
    /// control characters escaped.
    pub request: Request,
    pub asks: Asks,
    /// How they would sign in. If there is none, whoever is new could not open the
    /// storage: then it takes another request.
    pub ways: Vec<WayKind>,
}

/// Why [`Storage::bring_ways`] has brought none.
#[derive(Debug)]
pub enum NotBrought {
    /// The request is not by a member. Whoever is added gets the ways from their request
    /// with that, see [`Storage::add`]. The Owner gets none in this way either.
    NotAMember,
    /// There are some. A request can be an old one, with a password that they have
    /// replaced since, so only they themselves change them.
    HasWays,
    /// The request has none.
    NoneInRequest,
    /// These files with ways cannot be read yet, and can be theirs.
    Unread(Vec<AccessFile>),
    Failed(Error),
}

impl From<Error> for NotBrought {
    fn from(e: Error) -> NotBrought {
        NotBrought::Failed(e)
    }
}

/// See [`Storage::requests`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Requests {
    pub shown: Vec<Asking>,
    /// So many files with the name of a request were not looked at. Somebody can
    /// leave many to bury a real one: say that there are more, and find the awaited
    /// one with [`Storage::request_with`].
    pub hidden: usize,
    /// So many files have the name that the request of a member would have. They
    /// were answered, and take no place among those shown: there can be more
    /// members than places.
    pub answered: usize,
    /// So many of those that were looked at could not be read. Perhaps they are not
    /// downloaded yet.
    pub unread: usize,
}

/// The storage of this Owner in the folder. Whoever asks has the fingerprint from
/// the one who invites them, over a channel other than the folder.
fn storage_of<D: Disk>(store: &Store<D>, owner: &Fingerprint) -> Result<[u8; 16], Error> {
    let owners = book::owners(store)?.into_iter();
    let owners = owners.map(|(id, keys)| (id, keys.fingerprint()));
    let owners: BTreeMap<[u8; 16], Fingerprint> = owners.collect();
    if let Some((id, _)) = owners.iter().find(|(_, found)| *found == owner) {
        return Ok(*id);
    }
    if !owners.is_empty() {
        let owners = owners.into_values().collect();
        return Err(Error::AnotherOwner { owners });
    }
    Err(match Traces::read(store)?.is_only_old() {
        true => Error::OldStorage,
        false => Error::NotComplete,
    })
}

/// A request to be invited to the storage of `owner`, as the bytes of a file: for
/// somebody who can only read the folder and hands it over in another way.
/// Nothing is written.
///
/// Nothing is made either, neither the ways nor the request, if the storage here
/// is not that of `owner`:
///
/// - `AnotherOwner`: there are only storages of others.
/// - `NoStorage`, `NotComplete`: there is none, or not enough of it yet.
///
/// `OpensSomebody` if one of the ways does so already, see also
/// [`Asked::opened_before`] and [`Asked::doubts`]. `Format(Malformed)` for a name that is empty or too
/// long, and the other errors of [`replace_ways`].
pub fn request_to_bytes<D: Disk>(
    disk: D,
    asker: &Asker<'_>,
    owner: &Fingerprint,
) -> Result<Asked, Error> {
    make_request(&Store::new(disk), &Identity::generate(), asker, owner)
}

/// The same, and leaves it in the folder. After an error nobody has the keys any more,
/// so whoever does not want to ask anew after a power loss calls [`request_to_bytes`],
/// keeps what it gives, and then calls [`leave_again`].
///
/// Show its fingerprint to the person, who sends it to the one who invites them
/// over a channel other than the folder. An earlier one of theirs stays there, with
/// another fingerprint: see [`withdraw_request`].
pub fn leave_request<D: Disk>(
    disk: D,
    asker: &Asker<'_>,
    owner: &Fingerprint,
) -> Result<Asked, Error> {
    let store = Store::new(disk);
    let asked = make_request(&store, &Identity::generate(), asker, owner)?;
    store.put_request(&asked.request.stem(), &asked.bytes)?;
    Ok(asked)
}

/// Leaves a request once more that was made before, exactly as it was: it did not get
/// into the folder, or somebody has taken it out. `bytes` are [`Asked::bytes`]. The
/// errors are those of [`request_to_bytes`] and of [`Request::read`].
pub fn leave_again<D: Disk>(disk: D, bytes: &[u8], owner: &Fingerprint) -> Result<Request, Error> {
    let store = Store::new(disk);
    let id = storage_of(&store, owner)?;
    let request = Request::read_unnamed(bytes, &id).map_err(Error::Format)?;
    store.put_request(&request.stem(), bytes)?;
    Ok(request)
}

/// Only a test gives an identity that is in another request too.
pub(crate) fn make_request<D: Disk>(
    store: &Store<D>,
    identity: &Identity,
    asker: &Asker<'_>,
    owner: &Fingerprint,
) -> Result<Asked, Error> {
    let id = storage_of(store, owner)?;
    let book = Book::look_only(store, &id)?;
    let found = compare(&book, &Notes::default(), asker.ways, None, asker.effort)?;
    if found.opens_others {
        return Err(Error::OpensSomebody);
    }
    let ways = replace_ways(identity, &id, &[], |_| false, asker.ways)?;
    let now = u64::try_from(now_ms()).unwrap_or(0);
    let made = Request::make(identity, &id, now, asker.name, Some(&ways.bytes));
    let (bytes, request) = made?;
    Ok(Asked {
        request,
        bytes,
        opened_before: found.opened_others,
        doubts: found.doubts,
    })
}

/// The request of whoever has this id, if it is in the folder and one to the
/// storage of `owner`.
pub fn own_request<D: Disk>(
    disk: D,
    who: &Id,
    owner: &Fingerprint,
) -> Result<Option<Request>, Error> {
    let store = Store::new(disk);
    read(&store, &storage_of(&store, owner)?, &Request::stem_of(who))
}

/// Takes the request of whoever has this id back. Nothing happens if there is
/// none.
pub fn withdraw_request<D: Disk>(disk: D, who: &Id) -> Result<(), Error> {
    Ok(Store::new(disk).remove_request(&Request::stem_of(who))?)
}

/// The request in the file `stem`, if it is one to this storage.
fn read<D: Disk>(
    store: &Store<D>,
    storage_id: &[u8; 16],
    stem: &str,
) -> Result<Option<Request>, Error> {
    match store.read_request(stem) {
        Ok(bytes) => Ok(Request::read(&bytes, storage_id, stem).ok()),
        // Gone meanwhile, or a planted giant.
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::FileTooLarge) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

impl<D: Disk, L: Disk> Storage<D, L> {
    pub(crate) fn asks(&self, member_id: &Id) -> Asks {
        let book = self.people.book();
        // Also by changes that do not count, and by copies of what somebody has
        // taken out of the folder.
        let is_known = book.keys_of(member_id).is_some();
        match self.role_of(member_id) {
            Role::Nobody if is_known => Asks::FormerMember,
            Role::Nobody if !book.missing(&self.state.notes).is_empty() => Asks::Unknown,
            Role::Nobody => Asks::Pending,
            _ => Asks::Answered,
        }
    }

    fn asking(&self, request: Request) -> Asking {
        // It was read just now, so there is nothing wrong with them.
        let ways = ways_in(&request, self.id()).ok().flatten();
        let ways = ways.iter().flat_map(WaysFile::ways);
        Asking {
            asks: self.asks(request.keys.id()),
            ways: ways.map(|way| way.kind()).collect(),
            request,
        }
    }

    /// Who asks to be invited: the first [`MOST_SHOWN`] requests by the names of
    /// their files. Files that are no requests are skipped, and `check` reports
    /// them; but no more than [`MOST_READ`] files are read, whatever they are.
    pub fn requests(&self) -> Result<Requests, Error> {
        let members = self.people.book().view().into_iter();
        let members = members.flat_map(|view| view.members());
        let members: BTreeSet<String> = members.map(|(who, _)| Request::stem_of(&who)).collect();
        let mut stems = self.changes.store().requests()?.items;
        let all = stems.len();
        stems.retain(|stem| !members.contains(stem));
        let mut found = Requests {
            answered: all - stems.len(),
            ..Requests::default()
        };
        let mut stems = stems.iter();
        for stem in stems.by_ref().take(MOST_READ) {
            match read(self.changes.store(), self.id(), stem) {
                Ok(request) => found.shown.extend(request.map(|one| self.asking(one))),
                Err(_) => found.unread += 1,
            }
            if found.shown.len() == MOST_SHOWN {
                break;
            }
        }
        found.hidden = stems.count();
        Ok(found)
    }

    /// The request with this fingerprint, wherever it is among the others: the one
    /// that a person awaits, who has got the fingerprint over another channel. It
    /// can read every request, which takes a while if somebody has left very many.
    ///
    /// An error if there is none and a file could not be read: it can be that one.
    pub fn request_with(&self, fingerprint: &Fingerprint) -> Result<Option<Asking>, Error> {
        let mut unread = None;
        for stem in self.changes.store().requests()?.items {
            match read(self.changes.store(), self.id(), &stem) {
                Ok(Some(request)) if request.fingerprint() == *fingerprint => {
                    return Ok(Some(self.asking(request)));
                }
                Ok(_) => {}
                Err(e) => drop(unread.get_or_insert(e)),
            }
        }
        unread.map_or(Ok(None), Err)
    }

    /// The request in a file that came another way than through the folder. It says
    /// as little about who asks as one that lies there.
    ///
    /// `Format(AuthFailed)` if it is to another storage, `Format(UnknownVersion)` if
    /// a newer program has made it, and the other errors of [`Request::read`].
    pub fn request_from_bytes(&self, bytes: &[u8]) -> Result<Asking, Error> {
        let request = Request::read_unnamed(bytes, self.id());
        Ok(self.asking(request.map_err(Error::Format)?))
    }

    /// Deletes the request of whoever has this id: one that is refused, or that was
    /// answered. Nothing happens if it is gone.
    pub fn discard_request(&mut self, who: &Id) -> Result<(), Error> {
        self.finish_changes()?;
        let store = self.changes.store();
        Ok(store.remove_request(&Request::stem_of(who))?)
    }

    /// Puts the ways from this request into the folder if its keys belong to a member of
    /// whom there are no others, as when theirs were lost on their way. For a request that
    /// came another way than through the folder: from those that lie there every device
    /// does it by itself.
    pub fn bring_ways(&mut self, request: &Request) -> Result<(), NotBrought> {
        self.finish_changes()?;
        self.needs_ways(request.keys.id())?;
        self.put_ways(request)
    }

    /// The same for all members, from the requests in the folder. What fails is tried
    /// again with the next look.
    pub(crate) fn put_ways_from_requests(&mut self) {
        let view = self.people.book().view().into_iter();
        let members = view.flat_map(|view| view.members()).map(|(who, _)| who);
        // Usually there is nobody, and this comes with every look.
        let without = members.filter(|who| self.needs_ways(who).is_ok());
        for who in without.collect::<Vec<Id>>() {
            let stem = Request::stem_of(&who);
            let request = read(self.changes.store(), self.id(), &stem);
            if let Ok(Some(request)) = request
                && *request.keys.id() == who
            {
                drop(self.put_ways(&request));
            }
        }
    }

    /// Whether this is a member whose ways are lost: without them they cannot sign in. For
    /// whoever has some nothing is ever taken from a request. It can be an old one, with a
    /// password that they have replaced since. An error too if this device may not write.
    fn needs_ways(&self, who: &Id) -> Result<(), NotBrought> {
        // The Owner can have none for good, and nobody adds them.
        if matches!(self.role_of(who), Role::Nobody | Role::Owner) {
            return Err(NotBrought::NotAMember);
        }
        let book = self.people.book();
        if book.ways().iter().any(|file| file.member == *who) {
            return Err(NotBrought::HasWays);
        }
        // They can be anybody's.
        let unread = book.unused().filter(|(file, why)| {
            let is_unread = matches!(why, Unused::Unread { .. } | Unused::Partial);
            is_unread && file.kind == AccessKind::Ways
        });
        let unread: Vec<AccessFile> = unread.map(|(file, _)| *file).collect();
        if !unread.is_empty() {
            return Err(NotBrought::Unread(unread));
        }
        self.may_write()?;
        Ok(())
    }

    fn put_ways(&mut self, request: &Request) -> Result<(), NotBrought> {
        ways_in(request, self.id()).map_err(Error::Format)?;
        let ways = request.ways.as_ref().ok_or(NotBrought::NoneInRequest)?;
        let store = self.changes.store();
        let is_put = store.put_access_file(&ways_file(&ways.hash), &ways.bytes);
        is_put.map_err(Error::from)?;
        Ok(self.look()?)
    }
}

/// The ways in a request to this storage. They were checked when it was read, but anybody
/// can have changed it since.
pub(crate) fn ways_in(
    request: &Request,
    storage_id: &[u8; 16],
) -> Result<Option<WaysFile>, FormatError> {
    if request.storage_id != *storage_id {
        return Err(FormatError::AuthFailed);
    }
    // Of nobody else ways can be read with this.
    let ring = KeyRing::of_new([&entry(Arc::clone(&request.keys), Role::Viewer)]);
    let read = |file: &NewFile| WaysFile::read(&file.bytes, &file.hash, storage_id, &ring);
    let ways = request.ways.as_ref().map(read);
    ways.transpose().map_err(|_| FormatError::Malformed)
}

#[cfg(test)]
mod tests {
    use clatra_core::identity::Argon2Cost;
    use clatra_storage::{
        layout,
        testing::{Fault, TestDisk},
    };

    use super::*;
    use crate::{
        Fix, Key, Kind,
        testing::{
            COST, DEAR, EFFORT, Person, Test, World, agreeing, all_made, first_opening, open_on,
            password,
        },
    };

    /// A request as a program that can ask would leave it.
    fn leave(world: &World, person: &Person, name: Option<&str>) -> Request {
        let request = Request::make(&person.identity, &world.id(), 1, name, None);
        let (bytes, request) = request.unwrap();
        let store = Store::new(&world.disk);
        store.put_request(&request.stem(), &bytes).unwrap();
        request
    }

    fn asks_of(found: &Requests) -> Vec<Asks> {
        found.shown.iter().map(|asking| asking.asks).collect()
    }

    #[test]
    fn request_is_left_and_shown() {
        let (world, bob) = (World::new(), Person::new());
        let refused = bob.try_ask(&world, &[1; 20], None);
        assert!(matches!(refused, Err(Error::NoStorage)), "{refused:?}");
        let a = world.create();
        assert_eq!(a.requests().unwrap(), Requests::default());

        let owner = world.owners_fingerprint();
        let left = ask(&world, Some("Robert"), &[7; 32]).unwrap().request;
        assert_eq!(left.storage_id, world.id());
        let own = own_request(&world.disk, left.keys.id(), &owner).unwrap();
        assert_eq!(own, Some(left.clone()));
        // It gives no access.
        assert!(matches!(
            first_opening(&world, &bob.local, &Key::Keyfile(&[7; 32])),
            Err(Error::WrongKey)
        ));

        let found = a.requests().unwrap();
        let asking = Asking {
            request: left.clone(),
            asks: Asks::Pending,
            ways: vec![WayKind::KeyFile],
        };
        let expected = Requests {
            shown: vec![asking.clone()],
            ..Requests::default()
        };
        assert_eq!(found, expected);
        assert_eq!(
            a.request_with(&left.fingerprint()).unwrap(),
            Some(asking.clone())
        );
        assert_eq!(a.request_with(&[0; 20]).unwrap(), None);
    }

    /// Leaves a request with this key file.
    fn ask(world: &World, name: Option<&str>, file: &[u8; 32]) -> Result<Asked, Error> {
        let asker = Asker {
            name,
            ways: &[NewWay::KeyFile(file)],
            effort: EFFORT,
        };
        leave_request(&world.disk, &asker, &world.owners_fingerprint())
    }

    /// Whoever can write to the folder puts an earlier request back, with a password that
    /// somebody else knows by now. The fingerprint of the later one does not fit it, and
    /// its ways open nobody.
    #[test]
    fn earlier_request_opens_nobody_who_asks_again() {
        let (known, own) = ([61; 32], [62; 32]);
        for puts_only_ways in [false, true] {
            let world = World::new();
            let mut a = world.create();
            let [first, second] = [known, own].map(|file| ask(&world, None, &file).unwrap());
            assert_ne!(first.request.fingerprint(), second.request.fingerprint());
            let [first_path, second_path] =
                [&first, &second].map(|one| layout::request_path(&one.request.stem()));
            if !puts_only_ways {
                // Also in place of the later one.
                world.disk.remove_file(&second_path).unwrap();
                world.disk.create(&second_path, &first.bytes).unwrap();
            }
            world.disk.remove_file(&first_path).unwrap();
            world.disk.create(&first_path, &first.bytes).unwrap();
            let print = second.request.fingerprint();
            let found = a.request_with(&print).unwrap();
            assert_eq!(found.is_some(), puts_only_ways);
            // The person still has what they have made.
            let owner = world.owners_fingerprint();
            let left = leave_again(&world.disk, &second.bytes, &owner).unwrap();
            assert_eq!(left, second.request);
            let shown = a.request_with(&print).unwrap().unwrap().request;
            assert_eq!(shown, second.request);
            all_made(agreeing(|told| a.add(&shown, Role::Editor, None, told)).unwrap());
            let ways = first.request.ways.unwrap();
            let path = ways_file(&ways.hash).path();
            world.disk.create(&path, &ways.bytes).unwrap();
            let opens = |file: &[u8; 32]| {
                let local = TestDisk::new();
                first_opening(&world, &local, &Key::Keyfile(file)).is_ok()
            };
            assert_eq!([known, own].map(|file| opens(&file)), [false, true]);
        }
    }

    #[test]
    fn only_a_request_to_this_owner_is_left_again() {
        let (world, other) = (World::new(), World::new());
        let (a, _o) = (world.create(), other.create());
        let made = ask(&world, None, &[7; 32]).unwrap();
        withdraw_request(&world.disk, made.request.keys.id()).unwrap();
        let before = world.disk.files();
        let again = |owner, bytes: &[u8]| {
            leave_again(&world.disk, bytes, &owner).map_err(|e| match e {
                Error::Format(e) => Some(e),
                Error::AnotherOwner { .. } => None,
                e => panic!("{e:?}"),
            })
        };
        let owner = world.owners_fingerprint();
        let elsewhere = ask(&other, None, &[7; 32]).unwrap();
        for (owner, bytes, why) in [
            (other.owners_fingerprint(), &made.bytes[..], None),
            (owner, &elsewhere.bytes, Some(FormatError::AuthFailed)),
            (owner, &made.bytes[1..], Some(FormatError::Malformed)),
        ] {
            assert_eq!(again(owner, bytes), Err(why));
        }
        assert_eq!(world.disk.files(), before);
        assert_eq!(again(owner, &made.bytes), Ok(made.request.clone()));
        assert_eq!(a.requests().unwrap().shown[0].request, made.request);
        let own = own_request(&world.disk, made.request.keys.id(), &owner);
        assert_eq!(own.unwrap(), Some(made.request));
    }

    /// Somebody can put a storage of their own into the folder, or in the place of the
    /// right one. The keys and the ways would be for them.
    #[test]
    fn nothing_is_made_for_another_owner() {
        let (world, bob) = (World::new(), Person::new());
        let _a = world.create();
        let before = world.disk.files();
        let wrong = Person::new().fingerprint();
        let refused = bob.try_ask(&world, &wrong, Some("Bob"));
        let owners = vec![world.owners_fingerprint()];
        assert!(
            matches!(&refused, Err(Error::AnotherOwner { owners: found }) if *found == owners),
            "{refused:?}"
        );
        assert!(matches!(
            own_request(&world.disk, &bob.id(), &wrong),
            Err(Error::AnotherOwner { .. })
        ));
        // The same if somebody is told a member who is not the Owner.
        assert!(bob.try_ask(&world, &world.fingerprint(), None).is_err());
        assert_eq!(world.disk.files(), before);
    }

    #[test]
    fn request_that_would_be_skipped_is_not_left() {
        let world = World::new();
        let a = world.create();
        let before = world.disk.files();
        let owner = world.owners_fingerprint();
        for name in ["", &"a".repeat(65)] {
            let refused = ask(&world, Some(name), &[7; 32]);
            assert!(
                matches!(refused, Err(Error::Format(FormatError::Malformed))),
                "{refused:?}"
            );
        }
        // Without a way to sign in nobody could.
        let asker = Asker {
            name: None,
            ways: &[],
            effort: EFFORT,
        };
        let refused = leave_request(&world.disk, &asker, &owner);
        assert!(
            matches!(refused, Err(Error::Format(FormatError::NoWayLeft))),
            "{refused:?}"
        );
        assert_eq!(world.disk.files(), before);
        assert_eq!(a.requests().unwrap(), Requests::default());
    }

    #[test]
    fn nobody_takes_what_opens_somebody_else() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        // This is the key file with which Bob signs in.
        bob.add(&mut a).unwrap();
        let before = world.disk.files();
        let refused = ask(&world, None, &[7; 32]);
        assert!(matches!(refused, Err(Error::OpensSomebody)), "{refused:?}");
        assert_eq!(world.disk.files(), before);
        ask(&world, None, &[8; 32]).unwrap();
    }

    /// Any member can have a password that takes long, and anybody can leave a file that
    /// is never whole. That may keep nobody from asking.
    #[test]
    fn whoever_asks_is_told_what_is_not_certain() {
        let world = World::new();
        let slow = Argon2Cost {
            t: 2 * DEAR.t,
            ..DEAR
        };
        drop(world.create_with_password("shared", slow));
        let ask = |text, max_memory_kib, max_attempts| {
            let asker = Asker {
                name: None,
                ways: &[password(text, COST)],
                effort: Effort {
                    max_memory_kib,
                    max_attempts,
                },
            };
            let owner = world.owners_fingerprint();
            let made = request_to_bytes(&world.disk, &asker, &owner)?;
            let left = leave_request(&world.disk, &asker, &owner)?;
            assert_eq!(made.doubts, left.doubts);
            let who = *left.request.keys.id();
            assert_eq!(own_request(&world.disk, &who, &owner)?, Some(left.request));
            withdraw_request(&world.disk, &who)?;
            Ok(left.doubts)
        };
        let needed = Effort {
            max_memory_kib: DEAR.m_kib,
            max_attempts: 2,
        };
        for (max_memory_kib, max_attempts) in [(COST.m_kib, 2), (DEAR.m_kib, 1)] {
            let doubts = ask("shared", max_memory_kib, max_attempts).unwrap();
            assert_eq!(doubts.not_tried.len(), 1);
            let expected = Doubts {
                passwords: Some(needed),
                not_tried: doubts.not_tried.clone(),
                ..Doubts::default()
            };
            assert_eq!(doubts, expected);
        }
        let refused = ask("shared", DEAR.m_kib, 2);
        assert!(matches!(refused, Err(Error::OpensSomebody)), "{refused:?}");
        assert!(ask("own", DEAR.m_kib, 2).unwrap().is_empty());

        let half = ways_file(&[9; 32]);
        let bytes = b"half of something";
        world.disk.create(&half.path(), bytes).unwrap();
        let doubts = ask("own", DEAR.m_kib, 2).unwrap();
        let expected = Doubts {
            files: [half].into(),
            ..Doubts::default()
        };
        assert_eq!(doubts, expected);
        // What is certain all the same.
        let refused = ask("shared", DEAR.m_kib, 2);
        assert!(matches!(refused, Err(Error::OpensSomebody)), "{refused:?}");
    }

    #[test]
    fn request_is_withdrawn_or_discarded() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        withdraw_request(&world.disk, &bob.id()).unwrap();
        bob.ask(&world);
        carol.ask(&world);
        assert_eq!(a.requests().unwrap().shown.len(), 2);
        withdraw_request(&world.disk, &bob.id()).unwrap();
        let owner = world.owners_fingerprint();
        let own = own_request(&world.disk, &bob.id(), &owner);
        assert_eq!(own.unwrap(), None);
        for _ in 0..2 {
            a.discard_request(&carol.id()).unwrap();
        }
        assert_eq!(a.requests().unwrap(), Requests::default());
        assert_eq!(a.members().len(), 2);
    }

    #[test]
    fn request_is_for_one_storage() {
        let (world, other, bob) = (World::new(), World::new(), Person::new());
        let (a, _o) = (world.create(), other.create());
        let left = bob.ask(&other);
        // Copied into another storage it is no request there.
        let path = layout::request_path(&left.stem());
        let bytes = other.disk.read(&path, 1 << 20).unwrap();
        world.disk.create_dir("request").unwrap();
        world.disk.create(&path, &bytes).unwrap();
        assert_eq!(a.requests().unwrap(), Requests::default());
        assert_eq!(a.request_with(&bob.fingerprint()).unwrap(), None);
        let owner = world.owners_fingerprint();
        let own = own_request(&world.disk, &bob.id(), &owner);
        assert_eq!(own.unwrap(), None);
        let refused = a.request_from_bytes(&bytes);
        assert!(
            matches!(refused, Err(Error::Format(FormatError::AuthFailed))),
            "{refused:?}"
        );
        // Where two storages are mixed, the Owner says which one is asked.
        world.bring(&other.access_files());
        for (world_of, owner) in [(&world, owner), (&other, other.owners_fingerprint())] {
            let left = bob.try_ask(&world, &owner, None).unwrap();
            assert_eq!(left.storage_id, world_of.id());
        }
    }

    #[test]
    fn real_request_is_found_behind_many_others() {
        let world = World::new();
        let a = world.create();
        let people: Vec<Person> = (0..70).map(|_| Person::new()).collect();
        for person in &people {
            leave(&world, person, None);
        }
        // The one that is awaited comes last by its name.
        let real = people.iter().max_by_key(|person| person.id()).unwrap();
        // Files that are no requests take no place among those shown.
        let junk = layout::request_path(&"00".repeat(16));
        world.disk.create(&junk, b"junk").unwrap();

        let found = a.requests().unwrap();
        assert_eq!((found.shown.len(), found.hidden), (MOST_SHOWN, 6));
        assert!(asks_of(&found).iter().all(|asks| *asks == Asks::Pending));
        let print = real.fingerprint();
        let shown = found.shown.iter();
        let shown: Vec<&Request> = shown.map(|asking| &asking.request).collect();
        assert!(shown.iter().all(|one| one.fingerprint() != print));
        assert!(shown.is_sorted_by_key(|one| one.stem()));

        let asking = a.request_with(&print).unwrap().unwrap();
        assert_eq!(asking.asks, Asks::Pending);
        assert_eq!(asking.request.keys.id(), &real.id());
    }

    /// Of a storage with many members the folder has many that were answered.
    #[test]
    fn answered_requests_take_no_place() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        for person in [&bob, &carol] {
            leave(&world, person, None);
        }
        bob.add(&mut a).unwrap();
        let found = a.requests().unwrap();
        assert_eq!((found.answered, found.hidden), (1, 0));
        assert_eq!(found.shown.len(), 1);
        assert_eq!(found.shown[0].request.keys.id(), &carol.id());
        // Whoever asks for it is told.
        let asking = a.request_with(&bob.fingerprint()).unwrap().unwrap();
        assert_eq!(asking.asks, Asks::Answered);
    }

    #[test]
    fn listing_requests_has_a_bound() {
        let world = World::new();
        let a = world.create();
        let store = a.changes.store();
        for i in 0..3000u32 {
            let stem = format!("{i:032x}");
            store.put_request(&stem, &[7; 8192]).unwrap();
        }
        // The listing, and then no more than that many files: the next one would fail.
        world.disk.fail_read_after(1 + MOST_READ);
        let found = a.requests().unwrap();
        assert!(world.disk.resume());
        assert_eq!((found.shown.len(), found.unread), (0, 0));
        assert_eq!(found.hidden, 3000 - MOST_READ);
    }

    /// It can be the awaited one.
    #[test]
    fn request_that_cannot_be_read_is_not_kept_quiet() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let a = world.create();
        for person in [&bob, &carol] {
            leave(&world, person, None);
        }
        world.disk.fail_read_after(1);
        let found = a.requests().unwrap();
        world.disk.resume();
        assert_eq!((found.shown.len(), found.unread), (1, 1));
        let last = [&bob, &carol].into_iter().max_by_key(|one| one.id());
        world.disk.fail_read_after(1);
        // Whichever it was that could not be read, the other one is found.
        let found = a.request_with(&last.unwrap().fingerprint()).unwrap();
        world.disk.resume();
        assert!(found.is_some());
        world.disk.fail_read_after(1);
        let found = a.request_with(&[0; 20]);
        world.disk.resume();
        assert!(matches!(found, Err(Error::Io(_))), "{found:?}");
    }

    #[test]
    fn request_goes_another_way_where_the_folder_may_only_be_read() {
        let world = World::new();
        let mut a = world.create();
        let owner = world.owners_fingerprint();
        let before = world.disk.files();
        world.disk.fail_after(0, Fault::ReadOnly);
        assert!(ask(&world, None, &[7; 32]).is_err());
        let asker = Asker {
            name: Some("Bob"),
            ways: &[NewWay::KeyFile(&[7; 32])],
            effort: EFFORT,
        };
        let made = request_to_bytes(&world.disk, &asker, &owner);
        world.disk.resume();
        let Asked { request, bytes, .. } = made.unwrap();
        assert_eq!(world.disk.files(), before);

        let asking = a.request_from_bytes(&bytes).unwrap();
        assert_eq!(asking.request, request);
        assert_eq!(asking.asks, Asks::Pending);
        assert!(a.request_from_bytes(&bytes[1..]).is_err());
        all_made(agreeing(|told| a.add(&request, Role::Viewer, None, told)).unwrap());
        let asking = a.request_from_bytes(&bytes).unwrap();
        assert_eq!(asking.asks, Asks::Answered);
        let local = TestDisk::new();
        first_opening(&world, &local, &Key::Keyfile(&[7; 32])).unwrap();
    }

    /// Whoever has kept what was made leaves the same again, and there is one request.
    #[test]
    fn asking_can_be_interrupted_at_every_step() {
        for seed in 0..3 {
            for n in 0.. {
                let world = World::new();
                let a = world.create();
                let owner = world.owners_fingerprint();
                let asker = Asker {
                    name: None,
                    ways: &[NewWay::KeyFile(&[7; 32])],
                    effort: EFFORT,
                };
                let made = request_to_bytes(&world.disk, &asker, &owner).unwrap();
                world.disk.settle();
                let access = world.access_files();
                world.disk.fail_after(n, Fault::PowerLoss);
                let left = leave_again(&world.disk, &made.bytes, &owner);
                let is_over = world.disk.resume();
                world.disk.restart(seed + 3 * n as u64);
                let at = format!("step {n}, seed {seed}");
                let shown = |a: &Test<'_>| -> Vec<Request> {
                    let shown = a.requests().unwrap().shown.into_iter();
                    shown.map(|asking| asking.request).collect()
                };
                let only = std::slice::from_ref(&made.request);
                assert!(left.is_err() || shown(&a) == only, "{at}");
                // Whatever is there of it changes nothing about who has access.
                assert_eq!(world.access_files(), access, "{at}");
                leave_again(&world.disk, &made.bytes, &owner).unwrap();
                assert_eq!(shown(&a), only, "{at}");
                // Nor does it keep anybody from asking anew.
                ask(&world, None, &[7; 32]).unwrap();
                assert_eq!(shown(&a).len(), 2, "{at}");
                if is_over {
                    left.unwrap();
                    break;
                }
            }
        }
    }

    /// The ways of Bob in the folder, by whoever has made them.
    fn ways_of(s: &Test<'_>, who: &Person) -> Vec<Id> {
        let files = s.people.book().ways().iter();
        let files = files.filter(|file| file.member == who.id());
        files.map(|file| file.hash).collect()
    }

    /// Takes the ways of this person out of the folder, and opens the storage on a
    /// device that never had them.
    fn without_ways<'a>(world: &'a World, local: &'a TestDisk, ways: &[Id]) -> Test<'a> {
        for hash in ways {
            world.disk.remove_file(&ways_file(hash).path()).unwrap();
        }
        world.second(local)
    }

    #[test]
    fn lost_ways_come_from_the_request() {
        let (world, bob, local) = (World::new(), Person::new(), TestDisk::new());
        let mut a = world.create();
        bob.add(&mut a).unwrap();
        let ways = ways_of(&a, &bob);
        drop(a);
        let mut s = without_ways(&world, &local, &ways);
        s.refresh().unwrap();
        assert_eq!(ways_of(&s, &bob), [[0; 32]; 0]);
        assert!(bob.open(&world).is_err());

        let left = bob.ask(&world);
        // Somebody who only looks puts nothing there.
        drop(s);
        let key = Key::Identity(&world.identity());
        let id = world.id();
        let looks = Storage::open_to_look(&world.disk, &local, &id, &key, None, &mut Vec::new());
        assert_eq!(ways_of(&looks.unwrap(), &bob), [[0; 32]; 0]);
        let s = open_on(&world, &local, &key).unwrap();
        assert_eq!(ways_of(&s, &bob), [left.ways.unwrap().hash]);
        bob.open(&world).unwrap();
    }

    /// An old request can have a password that somebody else knows by now.
    #[test]
    fn whoever_has_ways_gets_none_from_a_request() {
        let (world, bob, local) = (World::new(), Person::new(), TestDisk::new());
        let mut a = world.create();
        bob.add(&mut a).unwrap();
        let ways = ways_of(&a, &bob);
        bob.ask(&world);
        a.refresh().unwrap();
        assert_eq!(ways_of(&a, &bob), ways);
        assert!(matches!(bob.open(&world), Err(Error::WrongKey)));

        // The same as long as nobody can tell whose ways cannot be read.
        drop(a);
        let path = ways_file(&ways[0]).path();
        let bytes = world.disk.read(&path, 1 << 20).unwrap();
        world.disk.remove_file(&path).unwrap();
        world.disk.create(&path, &bytes[..100]).unwrap();
        let mut s = world.second(&local);
        s.refresh().unwrap();
        assert_eq!(ways_of(&s, &bob), [[0; 32]; 0]);
        world.disk.remove_file(&path).unwrap();
        world.disk.create(&path, &bytes).unwrap();
        s.refresh().unwrap();
        assert_eq!(ways_of(&s, &bob), ways);
    }

    /// Or anybody could keep a member out with one file.
    #[test]
    fn change_that_cannot_be_read_keeps_no_ways_back() {
        let (world, bob, local) = (World::new(), Person::new(), TestDisk::new());
        let mut a = world.create();
        bob.add(&mut a).unwrap();
        let ways = ways_of(&a, &bob);
        drop(a);
        let half = book::change_file(&[9; 32]).path();
        world.disk.create(&half, b"half of a change").unwrap();
        let mut s = without_ways(&world, &local, &ways);
        let left = bob.ask(&world);
        s.refresh().unwrap();
        assert_eq!(ways_of(&s, &bob), [left.ways.unwrap().hash]);
    }

    #[test]
    fn ways_come_only_from_who_may_write_and_only_for_their_own_person() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let local = TestDisk::new();
        let mut a = world.create();
        bob.add(&mut a).unwrap();
        let ways = ways_of(&a, &bob);
        drop(carol.join_as(Role::Viewer, &world, &mut a));
        drop(a);
        drop(without_ways(&world, &local, &ways));
        // Under the name of his request is one by somebody else.
        let eve = Person::new();
        let theirs = eve.ask(&world);
        let stem = Request::stem_of(&bob.id());
        let theirs = layout::request_path(&theirs.stem());
        let bytes = world.disk.read(&theirs, 1 << 20).unwrap();
        Store::new(&world.disk).put_request(&stem, &bytes).unwrap();
        let mut s = open_on(&world, &local, &Key::Identity(&world.identity())).unwrap();
        s.refresh().unwrap();
        assert_eq!(ways_of(&s, &bob), [[0; 32]; 0]);
        drop(s);

        bob.ask(&world);
        let before = world.access_files();
        let key = Key::Identity(&carol.identity);
        let mut c = open_on(&world, &local, &key).unwrap();
        c.refresh().unwrap();
        drop(c);
        assert_eq!(world.access_files(), before);
        let s = open_on(&world, &local, &Key::Identity(&world.identity())).unwrap();
        assert_eq!(ways_of(&s, &bob).len(), 1);
    }

    #[test]
    fn replayed_request_of_a_revoked_member_does_not_look_new() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        drop(bob.join(&world, &mut a));
        a.revoke(&[bob.id()]).unwrap();
        assert!(a.check(false).unwrap().findings.is_empty());

        // Whoever can write to the folder puts his old request back.
        leave(&world, &bob, Some("Bob"));
        assert_eq!(a.asks(&bob.id()), Asks::FormerMember);
        let report = a.check(false).unwrap();
        assert_eq!(report.findings.len(), 1, "{report:?}");
        let finding = &report.findings[0];
        assert_eq!(
            (finding.kind, finding.fix()),
            (Kind::PendingRequest, Fix::None)
        );
        assert!(finding.detail.contains("a former member asks again"));

        // Another device of the same person knows it as well.
        drop(a);
        assert_eq!(world.open().asks(&bob.id()), Asks::FormerMember);
    }

    #[test]
    fn check_tells_requests_from_what_only_has_their_name() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        let pending = leave(&world, &carol, Some("Carol"));
        let answered = leave(&world, &bob, None);
        bob.add(&mut a).unwrap();
        let junk = layout::request_path(&"0a".repeat(16));
        let long = layout::request_path(&"0b".repeat(16));
        // A real request, but of another storage.
        let dave = Person::new();
        let strange = Request::make(&dave.identity, &[9; 16], 1, None, None);
        let (bytes, strange) = strange.unwrap();
        let store = a.changes.store();
        store.put_request(&strange.stem(), &bytes).unwrap();
        let strange = layout::request_path(&strange.stem());
        let note = "request/notes.txt";
        world.disk.create(&junk, b"junk").unwrap();
        let too_long = [0; clatra_core::people::MAX_REQUEST_LEN + 1];
        world.disk.create(&long, &too_long).unwrap();
        world.disk.create(note, b"x").unwrap();

        let report = a.check(false).unwrap();
        assert!(report.is_complete);
        let found = |path: &str| {
            let finding = report.findings.iter().find(|f| f.disk_path == path);
            let finding = finding.unwrap_or_else(|| panic!("{path}: {report:?}"));
            assert!(finding.is_note, "{finding:?}");
            (finding.kind, finding.fix())
        };
        assert_eq!(report.findings.len(), 6, "{report:?}");
        let path = |r: &Request| layout::request_path(&r.stem());
        // It waits for a member: nothing is wrong, and nothing is repaired.
        assert_eq!(found(&path(&pending)), (Kind::PendingRequest, Fix::None));
        assert_eq!(found(&path(&answered)), (Kind::AnsweredRequest, Fix::None));
        for path in [&strange, &long, &junk, note] {
            assert_eq!(found(path), (Kind::Foreign, Fix::None), "{path}");
        }
        let finding = report.findings.iter().find(|f| f.disk_path == long);
        assert!(finding.unwrap().detail.contains("longer than one can be"));
        let before = world.disk.list("request").unwrap();
        for finding in &report.findings {
            assert!(a.repair(finding).is_err());
        }
        assert_eq!(world.disk.list("request").unwrap(), before);
    }

    #[test]
    fn request_of_a_newer_format_is_not_foreign() {
        let world = World::new();
        let mut a = world.create();
        let stem = "ab".repeat(16);
        // Version 2 of the request, of a newer client.
        a.changes
            .store()
            .put_request(&stem, &[8 << 4 | 8, 2, 0, 0, 0, 0, 0, 0, 0])
            .unwrap();
        // And one of this version of which only the start has arrived.
        let bob = Person::new();
        let whole = Request::make(&bob.identity, &world.id(), 1, None, None);
        let (bytes, whole) = whole.unwrap();
        let store = a.changes.store();
        store.put_request(&whole.stem(), &bytes[..4000]).unwrap();
        let report = a.check(false).unwrap();
        let mut found: Vec<_> = report.findings.iter().map(|f| (f.kind, f.fix())).collect();
        found.sort_by_key(|(kind, _)| kind.name());
        let expected = [(Kind::Foreign, Fix::None), (Kind::NewerRequest, Fix::None)];
        assert_eq!(found, expected, "{report:?}");
        assert!(report.findings.iter().all(|f| f.is_note));
        for finding in &report.findings {
            assert!(a.repair(finding).is_err());
        }
        assert_eq!(a.changes.store().requests().unwrap().items.len(), 2);
    }

    #[test]
    fn request_in_another_case_gets_its_name_back() {
        let (world, bob) = (World::ignoring_case(), Person::new());
        let mut a = world.create();
        let left = leave(&world, &bob, None);
        let right = layout::request_path(&left.stem());
        let upper = format!("request/{}.CLQ", left.stem().to_uppercase());
        world.disk.rename(&right, &upper).unwrap();
        // Junk under such a name is not proven to be a request.
        let junk = format!("request/{}.CLQ", "0A".repeat(16));
        world.disk.create(&junk, b"junk").unwrap();

        let report = a.check(false).unwrap();
        let fixes: Vec<_> = report
            .findings
            .iter()
            .map(|f| (&*f.disk_path, f.kind, f.fix()))
            .collect();
        // In the order of their names, and the stem of a request is random.
        let mut expected = [
            (&*junk, Kind::WrongCase, Fix::None),
            (&*upper, Kind::WrongCase, Fix::Safe),
        ];
        expected.sort_by_key(|(path, ..)| *path);
        assert_eq!(fixes, expected);
        for finding in &report.findings {
            let _ = a.repair(finding);
        }
        let report = a.check(false).unwrap();
        let kinds: Vec<_> = report.findings.iter().map(|f| f.kind).collect();
        assert!(kinds.contains(&Kind::PendingRequest), "{report:?}");
        assert!(world.disk.read(&junk, 10).is_ok());
    }

    #[test]
    fn former_member_is_known_when_history_is_withheld() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let local = TestDisk::new();
        let mut a = world.create();
        drop(world.second(&local));
        let before = world.access_files();
        bob.add(&mut a).unwrap();
        a.revoke(&[bob.id()]).unwrap();
        // The provider withholds the two changes about Bob, and puts his old
        // request back.
        world.hold_back(&before);
        a.revoke(&[]).unwrap();
        drop(a);
        leave(&world, &bob, Some("Robert"));
        leave(&world, &carol, None);

        // Whom this device has never seen it cannot tell from a former member,
        // and says so.
        let key = world.identity();
        let mut other = open_on(&world, &local, &Key::Identity(&key)).unwrap();
        for person in [&bob, &carol] {
            assert_eq!(other.asks(&person.id()), Asks::Unknown);
        }
        let details = |s: &mut Test<'_>| -> Vec<String> {
            let findings = s.check(false).unwrap().findings.into_iter();
            let asking = findings.filter(|f| f.kind == Kind::PendingRequest);
            asking.map(|f| f.detail).collect()
        };
        let there = details(&mut other);
        // The one that made them has seen him, and nothing is missing for it. It puts
        // back what is missing for the others.
        let mut a = world.open();
        assert_eq!(a.asks(&bob.id()), Asks::FormerMember);
        assert_eq!(a.asks(&carol.id()), Asks::Pending);
        let here = details(&mut a);
        assert_eq!((here.len(), there.len()), (2, 2));
        assert!(
            here.iter()
                .any(|d| d.contains("a former member asks again"))
        );
        assert!(there.iter().all(|d| d.contains("may be a former member")));
    }
}
