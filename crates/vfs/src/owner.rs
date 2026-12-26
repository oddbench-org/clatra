//! What only the Owner can do. Nothing but the recovery key opens the Owner, and
//! their person signs in and writes files with another identity, the everyday one.

use std::{collections::BTreeSet, sync::Arc};

use clatra_core::{
    identity::Identity,
    people::{Id, NewEntry, NewWay, RecoveryKey, Request, Role, replace_ways},
    types::Secret,
};
use clatra_storage::disk::Disk;

use crate::{
    Doubts, Effort, Error, Fingerprint, Storage,
    access::now_ms,
    book::{Book, Wait},
    members::entry,
    notes::Notes,
    people::{By, NotMade, Plan, Stored, ToTell},
    ways::compare,
};

/// The open storage in the hands of the Owner, see [`Storage::as_owner`].
pub struct Owner<'a, D, L> {
    storage: &'a mut Storage<D, L>,
    /// Their identity is opened by each operation and is gone when it ends.
    key: &'a Secret<32>,
}

/// An identity that is to become the everyday one of the Owner's person. Its keys are
/// only here until a change names it. Not `Debug`: it is secret.
pub struct NewDaily {
    identity: Identity,
    /// As anybody would ask to be added.
    request: Request,
    /// The files with ways that its own were compared with, and what the person has
    /// agreed to about the rest. `None` if nobody else can know its own.
    compared: Option<(BTreeSet<Id>, Doubts)>,
}

impl NewDaily {
    /// To be shown: it is by whom others are invited from now on.
    pub fn fingerprint(&self) -> Fingerprint {
        self.request.fingerprint()
    }

    /// Whether nothing is here that its ways were not compared with.
    fn is_compared(&self, book: &Book, notes: &Notes) -> bool {
        self.compared.as_ref().is_none_or(|(files, agreed)| {
            book.all_ways().all(|file| files.contains(&file.hash))
                && book.doubts(notes, None).are_among(agreed)
        })
    }
}

/// What becomes of the identity that the Owner's person has used until now, and of the
/// password that others can know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedPassword {
    /// Whoever knows it goes on reading and writing, and has no say about people.
    GoesOn,
    /// Nobody can use it any more. The files that were written with it stay valid.
    Ends,
}

impl<D: Disk, L: Disk> Storage<D, L> {
    /// Has `act` do what takes the Owner. `key` is the recovery key.
    ///
    /// Their identity is in memory only while something is signed: never longer than
    /// `act` takes, also if that fails or panics. It is never given out, and this device
    /// does not remember it. Whatever `act` gives back, afterwards a new root for all is
    /// made if one is due: without an Admin nobody else can.
    ///
    /// `WrongKey` or `OwnerHasNoWays` if it does not open the Owner, before `act` is
    /// called.
    pub fn as_owner<T>(
        &mut self,
        key: &Secret<32>,
        act: impl FnOnce(&mut Owner<'_, D, L>) -> T,
    ) -> Result<T, Error> {
        self.with_people(|people, desk| people.is_the_owners_key(desk, key))?;
        let result = act(&mut Owner { storage: self, key });
        self.see_if_away();
        self.with_people(|people, desk| people.renew_by(desk, By::Owner(key)));
        Ok(result)
    }
}

impl<D: Disk, L: Disk> Owner<'_, D, L> {
    /// The same as [`Storage::add`], also with the role of an Admin, or in place of one.
    pub fn add(
        &mut self,
        request: &Request,
        role: Role,
        replaces: Option<&Id>,
        told: &ToTell,
    ) -> Result<Stored, NotMade> {
        let by = By::Owner(self.key);
        self.storage.add_by(by, request, role, replaces, told)
    }

    /// Makes an identity for [`Owner::invite_first`]. It takes as long as opening with a
    /// password does, so it is made once, before the person is asked anything more.
    ///
    /// `ways` are those that only this person has. The recovery key that opens the Owner
    /// opens it too. Whoever knows the shared password would be an Admin if it were one of
    /// them. So:
    ///
    /// - `OpensSomebody` and `OpenedSomebody` for that password, and for every other one
    ///   that somebody has here or had before.
    /// - `CanOpenSomebody` if that cannot be found out with `effort`. If only passwords
    ///   were not tried, take more, or tell the person that others may know theirs. As for
    ///   the rest, name the files, and say that anybody who can write to the folder can
    ///   have left them, but that they can also be a new shared password on its way. If the
    ///   person knows that nobody else can have the one they have chosen and agrees to go
    ///   on, the same with what was named as `agreed` makes the identity.
    ///
    /// And the errors of [`replace_ways`].
    pub fn new_daily(
        &mut self,
        ways: &[NewWay<'_>],
        effort: Effort,
        agreed: &Doubts,
    ) -> Result<NewDaily, Error> {
        // Another device can have changed the shared password.
        self.storage.look()?;
        let (id, book) = (self.storage.id(), self.storage.people.book());
        let found = compare(book, &self.storage.state.notes, ways, None, effort)?;
        if found.opens_others {
            return Err(Error::OpensSomebody);
        }
        if found.opened_others {
            return Err(Error::OpenedSomebody);
        }
        if !found.doubts.are_among(agreed) {
            return Err(Error::CanOpenSomebody(Box::new(found.doubts)));
        }
        let key = Secret::from_bytes(*self.key.expose());
        let recovery = RecoveryKey::in_use(key, book.ways()).ok_or(Error::WrongKey)?;
        let can_be_known = ways.iter().any(|way| !matches!(way, NewWay::Recovery(_)));
        let compared = can_be_known.then(|| {
            let files = book.all_ways().map(|file| file.hash);
            (files.collect(), found.doubts)
        });
        let mut all = ways.to_vec();
        all.push(NewWay::Recovery(&recovery));
        let identity = Identity::generate();
        let ways = replace_ways(&identity, id, &[], |_| false, &all)?;
        let now = u64::try_from(now_ms()).unwrap_or(0);
        let (_, request) = Request::make(&identity, id, now, None, Some(&ways.bytes))?;
        Ok(NewDaily {
            identity,
            request,
            compared,
        })
    }

    /// The first invitation. Until then one password is shared by everybody, and there is
    /// no Admin. In one change the Owner's person gets an everyday identity of their own,
    /// `daily`, which is an Admin, and whoever has left `request` is added with `role`.
    /// The identity with the shared password is not the Owner's any more.
    ///
    /// If it is made, this device goes on as `daily`, and remembers them.
    ///
    /// `NotTheFirst` if they have an identity of their own already. If another device
    /// does the same and neither knows of the other, there are two afterwards, and both
    /// are shown as the Owner's.
    ///
    /// `NotCompared` if ways have arrived since `daily` was made.
    ///
    /// `request` and `told` as in [`Storage::add`].
    pub fn invite_first(
        &mut self,
        daily: &NewDaily,
        request: &Request,
        role: Role,
        shared: SharedPassword,
        told: &ToTell,
    ) -> Result<Stored, NotMade> {
        let storage = &mut *self.storage;
        storage.look()?;
        let book = storage.people.book();
        let view = book.view().ok_or(Wait::NotComplete)?;
        let mut plan = Plan {
            people: vec![
                NewEntry {
                    mark: true,
                    ..entry(Arc::clone(&daily.request.keys), Role::Admin)
                },
                entry(Arc::clone(&request.keys), role),
            ],
            requests: vec![daily.request.clone(), request.clone()],
            ..Plan::default()
        };
        for who in view.marked() {
            let keys = book.shared_keys_of(&who).ok_or(Wait::NotComplete)?;
            let role = match shared {
                SharedPassword::GoesOn => view.role(&who),
                SharedPassword::Ends => Role::Nobody,
            };
            plan.people.push(entry(Arc::clone(keys), role));
        }
        // Each may arrive as long as the person decides, or all headers are read again.
        let is_right = |book: &Book, notes: &Notes| {
            let view = book.view().ok_or(Wait::NotComplete)?;
            let is_admin = |who: &Id| view.role(who) >= Role::Admin;
            let own: Vec<Id> = view.marked().filter(is_admin).collect();
            if !own.is_empty() {
                return Err(NotMade::NotTheFirst(own));
            }
            match daily.is_compared(book, notes) {
                true => Ok(()),
                false => Err(NotMade::NotCompared),
            }
        };
        let stored = storage.change_if(By::Owner(self.key), &plan, told, is_right)?;
        if storage.role_of(daily.request.keys.id()) > Role::Nobody {
            storage.with_people(|people, desk| people.go_on_as(desk, &daily.identity));
        }
        Ok(stored)
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, panic::AssertUnwindSafe};

    use clatra_core::{
        header::sign_header,
        identity::Argon2Cost,
        people::{PublicKeys, Refusal, any_change, any_ways},
    };
    use clatra_storage::{
        layout::{self, AccessFile},
        testing::{Fault, TestDisk},
    };

    use super::*;
    use crate::{
        Asker, Key, NewWays, News, NobodyElseKnowsIt, Notice, Wait, What,
        book::ways_file,
        leave_request,
        people::opened_owners,
        testing::{
            COST, DEAR, EFFORT, Person, SHARED, Test, World, agreeing, all_made, first_opening,
            open_on, owner_of, owners_key, password, put_file,
        },
    };

    fn write(s: &mut Test<'_>, name: &str) -> Result<(), Error> {
        let root = s.root();
        let mut edit = s.create_file(&root, name)?;
        s.write(&mut edit, 0, name.as_bytes())?;
        s.commit(&mut edit, 1, u64::MAX).map(drop)
    }

    /// The names of all files that count, if there is nothing else.
    fn names(s: &mut Test<'_>) -> Vec<String> {
        let listing = s.list(&s.root()).unwrap();
        assert!(listing.problems.is_empty(), "{:?}", listing.problems);
        listing.items.into_iter().map(|item| item.name).collect()
    }

    fn roles(s: &Test<'_>) -> Vec<(Role, bool)> {
        let members = s.members().into_iter();
        members.map(|one| (one.role, one.is_owners)).collect()
    }

    /// The first invitation by a person who agrees to everything, with a key file of
    /// their own.
    fn invite<'a>(
        s: &mut Test<'a>,
        own: &[u8; 32],
        request: &Request,
        shared: SharedPassword,
    ) -> Result<(Stored, ToTell), NotMade> {
        s.as_owner(owners_key().secret(), |owner| {
            let daily = owner.new_daily(&[NewWay::KeyFile(own)], EFFORT, &NOTHING)?;
            agreeing(|told| owner.invite_first(&daily, request, Role::Editor, shared, told))
        })?
    }

    const OWN: [u8; 32] = [21; 32];

    /// What a person has agreed to who was asked nothing.
    const NOTHING: Doubts = Doubts {
        files: BTreeSet::new(),
        people: BTreeSet::new(),
        changes: BTreeSet::new(),
        passwords: None,
        old_passwords: None,
        not_tried: BTreeSet::new(),
    };

    #[test]
    fn first_invitation_gives_the_owner_an_identity_of_their_own() {
        for shared in [SharedPassword::GoesOn, SharedPassword::Ends] {
            let (world, bob, carol) = (World::new(), Person::new(), Person::new());
            let local = TestDisk::new();
            let mut a = world.create_shared();
            let old = a.own_id();
            write(&mut a, "old").unwrap();
            let mut other = first_opening(&world, &local, &Key::Keyfile(&SHARED)).unwrap();
            assert_eq!(other.own_id(), old);
            // Nobody here can add anybody.
            let request = bob.ask(&world);
            let refused = a.add(&request, Role::Editor, None, &ToTell::default());
            assert!(
                matches!(
                    refused,
                    Err(NotMade::Refused(Refusal::NotAllowed { needs: Role::Admin }))
                ),
                "{refused:?}"
            );

            all_made(invite(&mut a, &OWN, &request, shared).unwrap());
            let me = a.own_id();
            assert_ne!(me, old);
            let mut expected = vec![
                (Role::Owner, false),
                (Role::Admin, true),
                (Role::Editor, false),
            ];
            if shared == SharedPassword::GoesOn {
                expected.push((Role::Editor, false));
            }
            assert_eq!(roles(&a), expected);
            // Nothing is left to do for whoever was invited.
            let mut b = bob.open(&world).unwrap();
            assert_eq!(names(&mut b), ["old"]);
            write(&mut b, "by bob").unwrap();
            // Whoever knows the password.
            let written = other.refresh().and_then(|()| write(&mut other, "shared"));
            let mut files = vec!["by bob", "old"];
            match shared {
                SharedPassword::GoesOn => {
                    written.unwrap();
                    files.push("shared");
                    assert_eq!(other.role_of(&old), Role::Editor);
                }
                SharedPassword::Ends => {
                    assert!(matches!(written, Err(Error::Revoked)), "{written:?}");
                    drop(other);
                    let local = TestDisk::new();
                    let opened = first_opening(&world, &local, &Key::Keyfile(&SHARED));
                    assert!(opened.is_err());
                }
            }
            // This device goes on as the new one, who needs no recovery key.
            assert_eq!(names(&mut a), files);
            let theirs = carol.ask(&world);
            all_made(agreeing(|told| a.add(&theirs, Role::Viewer, None, told)).unwrap());
            write(&mut a, "new").unwrap();
            drop(a);
            for key in [Key::Keyfile(&OWN), Key::Recovery(owners_key().secret())] {
                let s = world.try_open_with(&key).unwrap();
                assert_eq!(s.own_id(), me);
                let s = first_opening(&world, &TestDisk::new(), &key).map(|s| s.own_id());
                assert_eq!(s.unwrap(), me);
            }
            files.insert(1, "new");
            let mut c = carol.open(&world).unwrap();
            assert_eq!(names(&mut c), files);
        }
    }

    /// Whoever knows the shared password would be an Admin otherwise.
    #[test]
    fn shared_password_is_not_somebodys_own() {
        let world = World::new();
        let mut a = world.create_shared();
        let refused = a.as_owner(owners_key().secret(), |owner| {
            let new = owner.new_daily(&[NewWay::KeyFile(&SHARED)], EFFORT, &NOTHING);
            new.map(drop)
        });
        assert!(
            matches!(refused, Ok(Err(Error::OpensSomebody))),
            "{refused:?}"
        );
    }

    /// Makes an identity with this password at the least cost.
    fn daily(s: &mut Test<'_>, text: &str, effort: Effort) -> Result<(), Error> {
        s.as_owner(owners_key().secret(), |owner| {
            owner
                .new_daily(&[password(text, COST)], effort, &NOTHING)
                .map(drop)
        })?
    }

    /// Why it was not certain.
    #[track_caller]
    fn doubt(refused: Result<(), Error>) -> Doubts {
        match refused {
            Err(Error::CanOpenSomebody(doubts)) => *doubts,
            other => panic!("{other:?}"),
        }
    }

    /// Nothing but the passwords in use, which take so much, was not tried.
    fn only_passwords(max_memory_kib: u32, max_attempts: u32) -> Doubts {
        let needed = Effort {
            max_memory_kib,
            max_attempts,
        };
        Doubts {
            passwords: Some(needed),
            ..NOTHING
        }
    }

    /// Without which files those are in.
    fn without_files(doubts: Doubts) -> Doubts {
        Doubts {
            not_tried: BTreeSet::new(),
            ..doubts
        }
    }

    /// Nothing but this change is missing.
    fn only_change(change: Id) -> Doubts {
        Doubts {
            changes: [What::Change(change)].into(),
            ..NOTHING
        }
    }

    /// Nothing but these files could not be read.
    fn only_files(files: impl IntoIterator<Item = AccessFile>) -> Doubts {
        Doubts {
            files: files.into_iter().collect(),
            ..NOTHING
        }
    }

    /// The new one can be cheaper than the one that it is compared with.
    #[test]
    fn shared_password_that_takes_more_memory_is_found_or_named() {
        let world = World::new();
        let mut a = world.create_with_password("shared", DEAR);
        for text in ["shared", "own"] {
            let why = doubt(daily(&mut a, text, EFFORT));
            assert_eq!(without_files(why), only_passwords(DEAR.m_kib, 1));
        }
        // With as much as that says it is known.
        let enough = Effort {
            max_memory_kib: DEAR.m_kib,
            ..EFFORT
        };
        let refused = daily(&mut a, "shared", enough);
        assert!(matches!(refused, Err(Error::OpensSomebody)), "{refused:?}");
        daily(&mut a, "own", enough).unwrap();
    }

    #[test]
    fn shared_password_that_was_not_tried_is_no_other_one() {
        let world = World::new();
        let slow = Argon2Cost {
            t: 2 * COST.t,
            ..COST
        };
        let mut a = world.create_with_password("shared", slow);
        let tries = |max_attempts| Effort {
            max_attempts,
            ..EFFORT
        };
        let why = doubt(daily(&mut a, "shared", tries(1)));
        assert_eq!(without_files(why), only_passwords(COST.m_kib, 2));
        let refused = daily(&mut a, "shared", tries(2));
        assert!(matches!(refused, Err(Error::OpensSomebody)), "{refused:?}");
        daily(&mut a, "own", tries(2)).unwrap();
    }

    /// Others know it all the same, and that can be why it was replaced.
    #[test]
    fn shared_password_from_before_is_no_other_one_either() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create_with_password("first", COST);
        let new = |text| NewWays::Password {
            text,
            key_file: None,
            cost: COST,
            old: NobodyElseKnowsIt,
            effort: EFFORT,
        };
        assert_eq!(a.set_ways(new("second")).unwrap().made.len(), 1);
        let refused = daily(&mut a, "first", EFFORT);
        assert!(matches!(refused, Err(Error::OpenedSomebody)), "{refused:?}");
        let refused = daily(&mut a, "second", EFFORT);
        assert!(matches!(refused, Err(Error::OpensSomebody)), "{refused:?}");
        let ask = |text| {
            let asker = Asker {
                name: None,
                ways: &[password(text, COST)],
                effort: EFFORT,
            };
            leave_request(&world.disk, &asker, &world.owners_fingerprint())
        };
        assert!(matches!(ask("second"), Err(Error::OpensSomebody)));
        let request = bob.ask(&world);
        let made = a.as_owner(owners_key().secret(), |owner| {
            let daily = owner.new_daily(&[password("own", COST)], EFFORT, &NOTHING)?;
            let shared = SharedPassword::Ends;
            agreeing(|told| owner.invite_first(&daily, &request, Role::Editor, shared, told))
        });
        all_made(made.unwrap().unwrap());
        // Not for the Admin whom they are now. Whoever comes later is told: they can have
        // been the one who had it.
        for known in ["first", "second"] {
            let refused = a.set_ways(new(known));
            assert!(
                matches!(refused, Err(NotMade::Failed(Error::OpenedSomebody))),
                "{refused:?}"
            );
            let asked = ask(known).unwrap();
            assert!(asked.opened_before && asked.doubts.is_empty());
        }
        assert!(!ask("another").unwrap().opened_before);
        // One's own from before is known to nobody else.
        assert_eq!(a.set_ways(new("next")).unwrap().made.len(), 1);
        for (text, was_own) in [("own", true), ("last", false)] {
            let stored = a.set_ways(new(text)).unwrap();
            assert!(stored.doubts.is_empty(), "{stored:?}");
            assert_eq!(stored.was_own, was_own);
            assert_eq!(stored.own_not_tried, None);
        }
        // Or it is said that nobody knows.
        let needed = Some(Effort {
            max_memory_kib: DEAR.m_kib,
            max_attempts: 1,
        });
        let world = World::new();
        let mut a = world.create_with_password("first", DEAR);
        assert_eq!(a.set_ways(new("second")).unwrap().own_not_tried, needed);
        let stored = a.set_ways(new("first")).unwrap();
        assert_eq!((stored.was_own, stored.own_not_tried), (false, needed));
    }

    /// Anybody can leave a file that is never whole. The person decides whether to go on,
    /// about just this one.
    #[test]
    fn person_goes_on_in_spite_of_what_they_were_shown() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create_with_password("shared", DEAR);
        let halves = [8, 9].map(|n| ways_file(&[n; 32]));
        world.disk.create(&halves[0].path(), b"half").unwrap();
        let new = |s: &mut Test<'_>, text: &str, agreed: &Doubts| {
            s.as_owner(owners_key().secret(), |owner| {
                let made = owner.new_daily(&[password(text, COST)], EFFORT, agreed);
                made.map(drop)
            })?
        };
        let first = doubt(new(&mut a, "own", &NOTHING));
        let expected = Doubts {
            files: [halves[0]].into(),
            ..only_passwords(DEAR.m_kib, 1)
        };
        assert_eq!(first.not_tried.len(), 1);
        assert_eq!(without_files(first.clone()), expected);
        // One without the other was not all.
        for part in [only_files([halves[0]]), only_passwords(DEAR.m_kib, 1)] {
            assert_eq!(doubt(new(&mut a, "own", &part)), first);
        }
        new(&mut a, "own", &first).unwrap();
        world.disk.create(&halves[1].path(), b"half").unwrap();
        let second = doubt(new(&mut a, "own", &first));
        assert_eq!(second.files, halves.into());
        let request = bob.ask(&world);
        let made = a.as_owner(owners_key().secret(), |owner| {
            let daily = owner.new_daily(&[password("own", COST)], EFFORT, &second)?;
            let shared = SharedPassword::GoesOn;
            agreeing(|told| owner.invite_first(&daily, &request, Role::Editor, shared, told))
        });
        all_made(made.unwrap().unwrap());
        // No consent makes the shared one their own if that is certain.
        let world = World::new();
        let mut a = world.create_with_password("shared", COST);
        world.disk.create(&halves[0].path(), b"half").unwrap();
        let refused = new(&mut a, "shared", &second);
        assert!(matches!(refused, Err(Error::OpensSomebody)), "{refused:?}");
    }

    /// What it takes to try all can be the same as before.
    #[test]
    fn nobody_agrees_to_a_password_that_has_come_since() {
        let world = World::new();
        let slow = Argon2Cost {
            m_kib: 2 * COST.m_kib,
            t: COST.t + 1,
            p: 1,
        };
        let mut a = world.create_with_password("shared", slow);
        let new = |s: &mut Test<'_>, agreed: &Doubts| {
            s.as_owner(owners_key().secret(), |owner| {
                let made = owner.new_daily(&[password("own", COST)], EFFORT, agreed);
                made.map(drop)
            })?
        };
        let first = doubt(new(&mut a, &NOTHING));
        // Another device, which has not seen the first, makes it the same.
        let (me, id) = (world.identity(), world.id());
        let late = any_ways(&me, &id, &[], &password("own", DEAR));
        let path = ways_file(&late.hash).path();
        world.disk.create(&path, &late.bytes).unwrap();
        let second = doubt(new(&mut a, &first));
        assert_eq!(without_files(second.clone()), without_files(first));
        assert_eq!(second.not_tried.len(), 2);
        new(&mut a, &second).unwrap();
    }

    /// Whoever knows it can hold the file back in which it is.
    #[test]
    fn shared_password_whose_file_is_not_here_is_no_other_one() {
        let world = World::new();
        let a = world.create_with_password("shared", COST);
        let me = a.own_id();
        let files = a.people.book().ways().iter();
        let of_mine = files.filter(|file| file.member == me);
        let paths: Vec<String> = of_mine.map(|file| ways_file(&file.hash).path()).collect();
        let held_back = world.disk.files().into_iter();
        let held_back: Vec<_> = held_back.filter(|(path, _)| paths.contains(path)).collect();
        assert_eq!(held_back.len(), 1);
        let (path, bytes) = &held_back[0];
        world.disk.remove_file(path).unwrap();
        let local = TestDisk::new();
        // The recovery key opens the Owner without it.
        let key = owners_key();
        let mut other = first_opening(&world, &local, &Key::Recovery(key.secret())).unwrap();
        let refused = other.as_owner(key.secret(), |owner| {
            let mut new = || {
                owner
                    .new_daily(&[password("shared", COST)], EFFORT, &NOTHING)
                    .map(drop)
            };
            let expected = Doubts {
                people: [me].into(),
                ..NOTHING
            };
            assert_eq!(doubt(new()), expected);
            // It arrives while the person is asked for another one.
            world.disk.create(path, bytes).unwrap();
            new()
        });
        assert!(
            matches!(refused, Ok(Err(Error::OpensSomebody))),
            "{refused:?}"
        );
        daily(&mut other, "own", EFFORT).unwrap();
    }

    /// Or an Editor could keep the Owner from ever having an identity of their own.
    #[test]
    fn change_by_somebody_without_a_say_does_not_make_a_password_doubtful() {
        let (world, eve) = (World::new(), Person::new());
        let mut a = world.create_shared();
        let everybody = [&world.identity(), &eve.identity];
        let known: Vec<Id> = a.people.book().changes().keys().copied().collect();
        let adds = vec![entry(PublicKeys::of(&eve.identity).into(), Role::Editor)];
        let (bytes, _) = any_change(&world.identity(), &world.id(), adds, &known, &everybody);
        world.leave(&bytes);
        daily(&mut a, "own", EFFORT).unwrap();
        // Half of a file can be the way of anybody.
        let half = ways_file(&[9; 32]).path();
        world.disk.create(&half, b"half of something").unwrap();
        // So can one that is not downloaded.
        for is_readable in [true, false] {
            world.disk.set_readable(&half, is_readable);
            let why = doubt(daily(&mut a, "own", EFFORT));
            assert_eq!(why, only_files([ways_file(&[9; 32])]));
        }
    }

    /// Only a file says that it is missing.
    #[test]
    fn change_that_a_file_names_makes_a_password_doubtful() {
        let world = World::new();
        let mut a = world.create_shared();
        let root = a.root();
        let mut file = put_file(&a, &root, "a", b"text", 0);
        file.header.root = [9; 32];
        file.signature = sign_header(&file.header, a.id(), &a.people.writer_anyway());
        let path = layout::entry_path(root.id(), "other");
        world.disk.create(&path, &file.encode()).unwrap();
        daily(&mut a, "own", EFFORT).unwrap();
        a.read_all_headers().unwrap();
        assert_eq!(doubt(daily(&mut a, "own", EFFORT)), only_change([9; 32]));
    }

    #[test]
    fn there_is_only_one_first_invitation() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let local = TestDisk::new();
        let mut a = world.create_shared();
        let mut other = first_opening(&world, &local, &Key::Keyfile(&SHARED)).unwrap();
        let (bobs, carols) = (bob.ask(&world), carol.ask(&world));
        all_made(invite(&mut a, &OWN, &bobs, SharedPassword::GoesOn).unwrap());
        let files = world.access_files();
        for s in [&mut a, &mut other] {
            let refused = invite(s, &[22; 32], &carols, SharedPassword::GoesOn);
            let Err(NotMade::NotTheFirst(own)) = refused else {
                panic!("{refused:?}");
            };
            assert_eq!(own.len(), 1);
            assert!(
                s.members()
                    .iter()
                    .any(|one| one.is_owners && one.id == own[0])
            );
        }
        assert_eq!(world.access_files(), files);
    }

    /// The person compares fingerprints on the telephone in between, and that takes long.
    #[test]
    fn shared_password_that_arrives_after_the_identity_was_made_is_no_other_one() {
        // A half of it, all of it, and all of it after the person has agreed to go on
        // when only a half was there.
        for (first, then) in [(None, Some(100)), (None, None), (Some(100), None)] {
            let (world, bob) = (World::new(), Person::new());
            let mut a = world.create_shared();
            // On another device it was changed to the same one.
            let (me, id) = (world.identity(), world.id());
            let new = [NewWay::KeyFile(&OWN)];
            let ways = replace_ways(&me, &id, a.people.book().ways(), |_| true, &new).unwrap();
            let file = ways_file(&ways.hash);
            let agreed = first.map_or(NOTHING, |_| only_files([file]));
            let leave = |len: Option<usize>| {
                let len = len.unwrap_or(ways.bytes.len());
                world.disk.create(&file.path(), &ways.bytes[..len]).unwrap();
            };
            let request = bob.ask(&world);
            if first.is_some() {
                leave(first);
            }
            let before = world.access_files();
            let result = a.as_owner(owners_key().secret(), |owner| {
                let daily = owner.new_daily(&new, EFFORT, &agreed).unwrap();
                if first.is_some() {
                    world.disk.remove_file(&file.path()).unwrap();
                }
                leave(then);
                let (role, shared) = (Role::Editor, SharedPassword::GoesOn);
                let made =
                    agreeing(|told| owner.invite_first(&daily, &request, role, shared, told));
                assert!(matches!(made, Err(NotMade::NotCompared)), "{made:?}");
                // What is due once more says why.
                owner.new_daily(&new, EFFORT, &agreed).map(drop)
            });
            // Nothing was made.
            let count = before.len() + usize::from(first.is_none());
            assert_eq!(world.access_files().len(), count);
            let refused = result.unwrap();
            if then.is_some() {
                assert_eq!(doubt(refused), only_files([file]));
            } else {
                assert!(matches!(refused, Err(Error::OpensSomebody)), "{refused:?}");
                let made = invite(&mut a, &[22; 32], &request, SharedPassword::GoesOn);
                all_made(made.unwrap());
            }
        }
    }

    /// Nobody else can have its ways.
    #[test]
    fn identity_that_only_the_recovery_key_opens_needs_no_second_look() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = world.create_shared();
        let half = ways_file(&[9; 32]).path();
        world.disk.create(&half, b"half").unwrap();
        let request = bob.ask(&world);
        let made = a.as_owner(owners_key().secret(), |owner| {
            let daily = owner.new_daily(&[], EFFORT, &NOTHING)?;
            let ways = any_ways(&carol.identity, &world.id(), &[], &NewWay::KeyFile(&OWN));
            let path = ways_file(&ways.hash).path();
            world.disk.create(&path, &ways.bytes[..100]).unwrap();
            let (role, shared) = (Role::Editor, SharedPassword::GoesOn);
            agreeing(|told| owner.invite_first(&daily, &request, role, shared, told))
        });
        all_made(made.unwrap().unwrap());
    }

    /// That of another device arrives while the person decides about this one.
    #[test]
    fn first_invitation_that_arrives_meanwhile_is_the_first() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let local = TestDisk::new();
        let mut a = world.create_shared();
        let mut other = first_opening(&world, &local, &Key::Keyfile(&SHARED)).unwrap();
        let (bobs, carols) = (bob.ask(&world), carol.ask(&world));
        let before = world.access_files();
        all_made(invite(&mut a, &OWN, &bobs, SharedPassword::GoesOn).unwrap());
        let theirs = world.hold_back(&before);
        let refused = other.as_owner(owners_key().secret(), |owner| {
            let daily = owner.new_daily(&[NewWay::KeyFile(&[22; 32])], EFFORT, &NOTHING)?;
            world.bring(&theirs);
            let (role, shared) = (Role::Editor, SharedPassword::GoesOn);
            agreeing(|told| owner.invite_first(&daily, &carols, role, shared, told))
        });
        assert!(
            matches!(refused, Ok(Err(NotMade::NotTheFirst(_)))),
            "{refused:?}"
        );
    }

    /// About a change that cannot be read the person is asked. Once they have answered it
    /// is no reason to refuse a password any more, or one file would be enough for that.
    #[test]
    fn unreadable_change_makes_a_password_doubtful_until_there_is_an_answer() {
        let world = World::new();
        let mut a = world.create_shared();
        let path = crate::book::change_file(&[9; 32]).path();
        world.disk.create(&path, b"something").unwrap();
        world.disk.set_readable(&path, false);
        assert_eq!(doubt(daily(&mut a, "own", EFFORT)), only_change([9; 32]));
        let question = a.open_questions().remove(0);
        a.answer(&question.id, true).unwrap();
        daily(&mut a, "own", EFFORT).unwrap();
    }

    /// The person has it on paper, and this device may not have looked since.
    #[test]
    fn recovery_key_that_another_device_has_made_opens_the_owner() {
        let world = World::new();
        let mut a = world.create_shared();
        let local = TestDisk::new();
        let mut other = first_opening(&world, &local, &Key::Keyfile(&SHARED)).unwrap();
        let (now, new) = (owners_key(), RecoveryKey::fixed([2; 32]));
        let ways = crate::NewWays::OfTheOwner {
            now: now.secret(),
            new: &new,
        };
        assert!(!other.set_ways(ways).unwrap().made.is_empty());
        let refused = a.as_owner(now.secret(), |_| ());
        assert!(matches!(refused, Err(Error::WrongKey)), "{refused:?}");
        a.as_owner(new.secret(), |_| ()).unwrap();
    }

    /// Whom this device has never seen can be a former member as long as something is
    /// missing. The identity that is made here cannot.
    #[test]
    fn only_whoever_is_invited_may_have_been_a_member() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create_shared();
        let local = TestDisk::new();
        let mut other = first_opening(&world, &local, &Key::Keyfile(&SHARED)).unwrap();
        let request = bob.ask(&world);
        let before = world.access_files();
        let root = |s: &mut Test<'_>| {
            let made = s.as_owner(owners_key().secret(), |owner| {
                let by = By::Owner(owner.key);
                agreeing(|told| owner.storage.change(by, &Plan::default(), told))
            });
            all_made(made.unwrap().unwrap());
        };
        root(&mut a);
        world.hold_back(&before);
        root(&mut a);
        // As long as nobody has decided about it, it can say something about a password.
        let why = doubt(daily(&mut other, "own", EFFORT));
        assert_eq!((why.changes.len(), why.files.len()), (1, 0));
        let question = other.open_questions().remove(0);
        other.answer(&question.id, true).unwrap();
        let made = invite(&mut other, &OWN, &request, SharedPassword::GoesOn);
        assert_eq!(all_made(made.unwrap()).unknown, [bob.id()].into());
    }

    /// If the disk does not say whether the change was made, this device stays with whom
    /// it knows.
    #[test]
    fn device_goes_on_only_as_somebody_who_is_a_member() {
        // The copy cannot be written, and then not be looked for either.
        let is_unclear = |writes, reads| {
            let (world, bob) = (World::new(), Person::new());
            let mut a = world.create_shared();
            let old = a.own_id();
            let request = bob.ask(&world);
            let before = world.local.failed_reads();
            world.local.fail_after(writes, Fault::ReadOnly);
            world.local.fail_read_after(reads);
            let made = invite(&mut a, &OWN, &request, SharedPassword::Ends);
            world.local.resume();
            let has_failed = world.local.failed_reads() > before;
            let is_unclear = made.is_ok_and(|(stored, _)| stored.made.is_empty());
            if is_unclear {
                a.refresh().unwrap();
                assert_eq!(a.own_id(), old);
                assert_eq!(a.role_of(&old), Role::Editor);
                write(&mut a, "x").unwrap();
            }
            has_failed.then_some(is_unclear)
        };
        let mut all = (0..9).flat_map(|n| (0..).map_while(move |m| is_unclear(n, m)));
        assert!(all.any(|is_unclear| is_unclear));
    }

    #[test]
    fn two_devices_make_the_first_invitation_at_once() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let local = TestDisk::new();
        let mut a = world.create_shared();
        let mut b = first_opening(&world, &local, &Key::Keyfile(&SHARED)).unwrap();
        let (bobs, carols) = (bob.ask(&world), carol.ask(&world));
        let before = world.access_files();
        all_made(invite(&mut a, &OWN, &bobs, SharedPassword::GoesOn).unwrap());
        let first = world.hold_back(&before);
        all_made(invite(&mut b, &[22; 32], &carols, SharedPassword::Ends).unwrap());
        world.bring(&first);
        for s in [&mut a, &mut b] {
            s.refresh().unwrap();
            // Both are shown, until a person ends one.
            let of_the_owner = s.members().into_iter().filter(|one| one.is_owners);
            let admins = of_the_owner.map(|one| one.role).collect::<Vec<_>>();
            assert_eq!(admins, [Role::Admin; 2]);
        }
        write(&mut a, "a").unwrap();
        write(&mut b, "b").unwrap();
        let ids = [a.own_id(), b.own_id()];
        assert_ne!(ids[0], ids[1]);
        for person in [&bob, &carol] {
            let mut s = person.open(&world).unwrap();
            assert_eq!(names(&mut s), ["a", "b"]);
            write(&mut s, "x").unwrap();
            let item = s.get(&s.root(), "x").unwrap();
            s.remove(&s.root(), &item).unwrap();
        }
        // The Owner can still do everything else.
        let dave = Person::new();
        let request = dave.ask(&world);
        let added = a.as_owner(owners_key().secret(), |owner| {
            agreeing(|told| owner.add(&request, Role::Admin, None, told))
        });
        all_made(added.unwrap().unwrap());
        assert_eq!(a.role_of(&dave.id()), Role::Admin);
    }

    #[test]
    fn another_key_is_not_the_owners() {
        let world = World::new();
        let mut a = world.create_shared();
        let before = world.disk.files();
        let was_called = Cell::new(false);
        for key in [[9; 32], *Secret::<32>::random().expose()] {
            let key = Secret::from_bytes(key);
            let refused = a.as_owner(&key, |_| was_called.set(true));
            assert!(matches!(refused, Err(Error::WrongKey)), "{refused:?}");
        }
        assert!(!was_called.get());
        assert_eq!(world.disk.files(), before);
        assert_eq!(opened_owners::count(), (0, 0));
    }

    /// The bytes that open the Owner are nowhere on the disks, and nobody holds their
    /// identity once the operation is over, however that ended.
    #[test]
    fn keys_of_the_owner_are_gone_whatever_happens() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = world.create_shared();
        let owner = owner_of(&a);
        let key = owners_key();
        let is_kept_nowhere = |s: &Test<'_>| {
            let (opened, still_there) = opened_owners::count();
            assert!(opened > 0);
            assert_eq!(still_there, 0);
            assert_ne!(s.own_id(), owner.id());
            assert_ne!(s.own_identity().unwrap().id(), owner.id());
            let seed = owner.seed();
            for part in seed.expose().chunks(32) {
                for (path, bytes) in [world.disk.files(), world.local.files()].concat() {
                    assert!(!bytes.windows(32).any(|one| one == part), "{path}");
                }
            }
        };
        let requests = [&bob, &carol].map(|person| person.ask(&world));
        opened_owners::count();

        a.as_owner(key.secret(), |_| ()).unwrap();
        is_kept_nowhere(&a);
        // Nothing can be stored.
        let result = a.as_owner(key.secret(), |owner| {
            world.disk.fail_after(0, Fault::ReadOnly);
            let result = agreeing(|told| owner.add(&requests[0], Role::Editor, None, told));
            world.disk.resume();
            result
        });
        assert!(result.unwrap().is_err());
        is_kept_nowhere(&a);
        let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
            a.as_owner(key.secret(), |owner| {
                all_made(
                    agreeing(|told| owner.add(&requests[0], Role::Editor, None, told)).unwrap(),
                );
                panic!("in the middle");
            })
        }));
        assert!(result.is_err());
        is_kept_nowhere(&a);
        assert_eq!(a.role_of(&bob.id()), Role::Editor);
        all_made(invite(&mut a, &OWN, &requests[1], SharedPassword::Ends).unwrap());
        is_kept_nowhere(&a);
        // Neither is it remembered who that was.
        drop(a);
        let a = world.try_open_with(&Key::Keyfile(&OWN)).unwrap();
        assert_ne!(a.own_id(), owner.id());
        assert_eq!(opened_owners::count(), (0, 0));
    }

    /// A large storage has many.
    #[test]
    fn owners_keys_are_not_in_memory_while_all_headers_are_read() {
        let world = World::new();
        let mut a = world.create_shared();
        assert_eq!(opened_owners::count(), (0, 0));
        let key = owners_key();
        let (seen, plan) = (Cell::new(None), Plan::default());
        let change = |s: &mut Test<'_>, key: &RecoveryKey, told: &ToTell| {
            s.with_people(|people, desk| {
                people.change(desk, By::Owner(key.secret()), &plan, told, |_, _| {
                    seen.set(Some(opened_owners::count()));
                    Ok(Default::default())
                })
            })
        };
        // Nor are they read for a wrong key.
        let wrong = change(&mut a, &RecoveryKey::fixed([9; 32]), &ToTell::default());
        assert!(wrong.is_err() && seen.take().is_none(), "{wrong:?}");
        all_made(agreeing(|told| change(&mut a, &key, told)).unwrap());
        let (_, still_there) = seen.get().unwrap();
        assert_eq!(still_there, 0);
        assert_eq!(opened_owners::count().1, 0);
    }

    /// What was done before stays, and the same can be done again.
    #[test]
    fn act_that_fails_half_way() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = world.create_shared();
        let key = owners_key();
        let requests = [&bob, &carol].map(|person| person.ask(&world));
        let failed = a.as_owner(key.secret(), |owner| {
            all_made(agreeing(|told| {
                owner.add(&requests[0], Role::Editor, None, told)
            })?);
            world.disk.fail_after(0, Fault::ReadOnly);
            agreeing(|told| owner.add(&requests[1], Role::Editor, None, told))
        });
        world.disk.resume();
        assert!(matches!(failed, Ok(Err(NotMade::Failed(_)))), "{failed:?}");
        let has = |s: &Test<'_>| [&bob, &carol].map(|one| s.role_of(&one.id()));
        assert_eq!(has(&a), [Role::Editor, Role::Nobody]);
        bob.open(&world).unwrap();
        write(&mut a, "x").unwrap();
        let done = a.as_owner(key.secret(), |owner| {
            agreeing(|told| owner.add(&requests[1], Role::Editor, None, told))
        });
        all_made(done.unwrap().unwrap());
        assert_eq!(has(&a), [Role::Editor; 2]);
        carol.open(&world).unwrap();
    }

    /// Without an Admin nobody else can make it, and nobody could write.
    #[test]
    fn root_that_is_due_is_made_before_the_keys_are_gone() {
        for fails in [false, true] {
            let (world, bob, carol) = (World::new(), Person::new(), Person::new());
            let local = TestDisk::new();
            let mut a = world.create_shared();
            let key = owners_key();
            for person in [&bob, &carol] {
                let request = person.ask(&world);
                let added = a.as_owner(key.secret(), |owner| {
                    agreeing(|told| owner.add(&request, Role::Editor, None, told))
                });
                all_made(added.unwrap().unwrap());
            }
            let mut other = first_opening(&world, &local, &Key::Keyfile(&SHARED)).unwrap();
            let before = world.access_files();
            let by = By::Owner(key.secret());
            a.set_role(by, &[bob.id()], Role::Nobody).unwrap();
            let first = world.hold_back(&before);
            other.set_role(by, &[carol.id()], Role::Nobody).unwrap();
            world.bring(&first);
            let waits = a.prepare_to_write();
            assert!(
                matches!(&waits, Err(Error::Waits(waiting))
                    if matches!(waiting.why, Wait::NoRoot { .. })),
                "{waits:?}"
            );
            a.take_notices();
            let result = a.as_owner(key.secret(), |_| match fails {
                true => Err(NotMade::NotForTheOwner),
                false => Ok(()),
            });
            assert_eq!(result.unwrap().is_err(), fails);
            let is_new_root = |one: &Notice| matches!(one, Notice::Access(News::NewRoot(_)));
            assert!(a.take_notices().iter().any(is_new_root));
            for s in [&mut a, &mut other] {
                s.prepare_to_write().unwrap();
            }
        }
    }

    /// A part of the file is written over in its place already, so nobody could read it if
    /// the rest did not follow.
    #[test]
    fn write_that_was_interrupted_is_finished_before_the_shared_password_ends() {
        let content = |n: u32| (0..200_000).map(move |i| (i % n) as u8);
        let (old, new): (Vec<u8>, Vec<u8>) = (content(251).collect(), content(241).collect());
        let store = |s: &mut Test<'_>, content: &[u8]| -> Result<(), Error> {
            let root = s.root();
            let item = s.get(&root, "a")?;
            let mut edit = s.edit_file(&root, &item)?;
            s.write(&mut edit, 0, content)?;
            s.commit(&mut edit, 5, u64::MAX).map(drop)
        };
        let mut finished = 0;
        for step in 0.. {
            let (world, bob) = (World::new(), Person::new());
            let mut a = world.create_shared();
            write(&mut a, "a").unwrap();
            store(&mut a, &old).unwrap();
            let request = bob.ask(&world);
            world.disk.fail_after(step, Fault::ReadOnly);
            let result = store(&mut a, &new);
            world.disk.resume();
            if result.is_ok() {
                break;
            }
            let was_unfinished = a.changes.is_unfinished().unwrap();
            all_made(invite(&mut a, &OWN, &request, SharedPassword::Ends).unwrap());
            a.prepare_to_write().unwrap();
            let item = a.get(&a.root(), "a").unwrap();
            let file = a.open_file(&item).unwrap();
            let read = a.read(&file, 0, 1 << 20).unwrap();
            let expected = if was_unfinished { &new } else { &old };
            assert!(read == *expected, "step {step}");
            assert!(a.kept().unwrap().is_empty(), "step {step}");
            finished += u32::from(was_unfinished);
        }
        assert!(finished > 0);
    }

    /// If it cannot be finished, that is no news for afterwards: a part of the file can be
    /// written over already.
    #[test]
    fn write_that_cannot_be_finished_is_told_before_the_shared_password_ends() {
        let content = [1u8; 200_000];
        let store = |s: &mut Test<'_>, content: &[u8]| -> Result<(), Error> {
            let root = s.root();
            let item = s.get(&root, "a")?;
            let mut edit = s.edit_file(&root, &item)?;
            s.write(&mut edit, 0, content)?;
            s.commit(&mut edit, 5, u64::MAX).map(drop)
        };
        for (is_missing, shared) in [
            (true, SharedPassword::Ends),
            (false, SharedPassword::Ends),
            (false, SharedPassword::GoesOn),
        ] {
            let (world, bob) = (World::new(), Person::new());
            let mut a = world.create_shared();
            let root = a.root();
            write(&mut a, "a").unwrap();
            let request = bob.ask(&world);
            world.disk.fail_after(1, Fault::ReadOnly);
            store(&mut a, &content).unwrap_err();
            world.disk.resume();
            assert!(a.changes.is_unfinished().unwrap());
            let name = a.disk_name(&root, "a").unwrap().1;
            let place = crate::Place {
                dir_id: *root.id(),
                name: name.clone(),
            };
            let path = layout::entry_path(root.id(), &name);
            if is_missing {
                // Nobody knows whether this person may write.
                let mut file = put_file(&a, &root, "b", b"text", 0);
                file.header.root = [9; 32];
                file.signature = sign_header(&file.header, a.id(), &a.people.writer_anyway());
                let other = layout::entry_path(root.id(), "other");
                world.disk.create(&other, &file.encode()).unwrap();
                a.read_all_headers().unwrap();
            } else {
                world.disk.set_replaceable(&path, false);
            }
            let made = a.as_owner(owners_key().secret(), |owner| {
                let daily = owner.new_daily(&[], EFFORT, &NOTHING)?;
                agreeing(|told| owner.invite_first(&daily, &request, Role::Editor, shared, told))
            });
            let told = all_made(made.unwrap().unwrap());
            let expected = match shared {
                SharedPassword::Ends => [place].into(),
                SharedPassword::GoesOn => [].into(),
            };
            assert_eq!(told.unfinished, expected);
        }
    }

    /// Nothing was done or everything, and then the first invitation can be made, or was.
    #[test]
    fn first_invitation_can_be_interrupted_at_every_step() {
        let mut outcomes = [0; 2];
        for (is_local, seed) in [(false, 0), (false, 1), (true, 0), (true, 1)] {
            for n in 0.. {
                let at = format!("step {n}, local {is_local}, seed {seed}");
                let (world, bob) = (World::new(), Person::new());
                let mut a = world.create_shared();
                let old = a.own_id();
                write(&mut a, "old").unwrap();
                let request = bob.ask(&world);
                world.disk.settle();
                world.local.settle();
                let disk = if is_local { &world.local } else { &world.disk };
                disk.fail_after(n, Fault::PowerLoss);
                let result = invite(&mut a, &OWN, &request, SharedPassword::Ends);
                drop(a);
                let is_over = disk.resume();
                world.disk.restart(seed + 2 * n as u64);
                world.local.restart(seed + 2 * n as u64 + 1);

                let key = owners_key();
                let mut a = world.try_open_with(&Key::Recovery(key.secret())).unwrap();
                let is_made = a.own_id() != old;
                outcomes[usize::from(is_made)] += 1;
                assert_eq!(a.role_of(&bob.id()) == Role::Editor, is_made, "{at}");
                assert_eq!(a.role_of(&old) == Role::Nobody, is_made, "{at}");
                assert_eq!(bob.open(&world).is_ok(), is_made, "{at}");
                let marked = a.members().into_iter().filter(|one| one.is_owners).count();
                assert_eq!(marked, 1, "{at}");
                match &result {
                    Ok((stored, _)) => assert!(is_made || stored.made.is_empty(), "{at}"),
                    Err(_) => assert!(!is_made, "{at}: {result:?}"),
                }
                if !is_made {
                    // Also with the same: what is left of the first time is nobody's.
                    let again = invite(&mut a, &OWN, &request, SharedPassword::Ends);
                    all_made(again.unwrap());
                    bob.open(&world).unwrap();
                }
                write(&mut a, "new").unwrap();
                assert_eq!(names(&mut a), ["new", "old"], "{at}");
                if is_over {
                    all_made(result.unwrap());
                    break;
                }
            }
        }
        assert!(outcomes.iter().all(|count| *count > 0), "{outcomes:?}");
    }

    #[test]
    fn everyday_identity_that_is_an_admin_needs_no_first_invitation() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let request = bob.ask(&world);
        let refused = invite(&mut a, &OWN, &request, SharedPassword::GoesOn);
        assert!(
            matches!(refused, Err(NotMade::NotTheFirst(_))),
            "{refused:?}"
        );
        let key = Key::Identity(&world.identity());
        drop(a);
        open_on(&world, &world.local, &key).unwrap();
    }
}
