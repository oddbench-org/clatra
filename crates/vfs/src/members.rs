//! Who can open the storage, and who may write in it.
//!
//! A change that a person makes gives [`NotMade::NotTold`] until it is made again
//! with all that they were shown. Everybody has to receive it: until then a device
//! goes on writing for somebody who was removed too.

use std::sync::Arc;

use clatra_core::{
    access::Access,
    change::sign_again,
    entry::EntryFile,
    identity::Identity,
    memory::Alarm,
    people::{
        Id, NewEntry, PublicKeys, Request, Role, Unheard, View, WayKind, WaysFile, ways_in_use,
    },
    types::FormatError,
};
use clatra_storage::{Place, disk::Disk};

use crate::{
    Dir, Error, Problem, Storage,
    access::{Fingerprint, name_in},
    book::Book,
    headers::all_headers,
    notes::Notes,
    people::{AllHeaders, By, NewWays, NotMade, Plan, Stored, ToTell},
    read::Found,
};

/// Somebody who can open the storage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub id: Id,
    pub fingerprint: Fingerprint,
    pub role: Role,
    /// With this identity the Owner's person signs files. There can be more than
    /// one after changes on two devices at the same time.
    pub is_owners: bool,
    /// Whoever has opened the storage here.
    pub is_me: bool,
    /// How they sign in, as far as it has arrived.
    pub ways: Vec<WayKind>,
}

impl<D: Disk, L: Disk> Storage<D, L> {
    /// Everybody with a role, the highest first.
    pub fn members(&self) -> Vec<Member> {
        let book = self.people.book();
        let Some(view) = book.view() else {
            return Vec::new();
        };
        let me = self.people.me();
        let marked: Vec<Id> = view.marked().collect();
        let members = view.members().filter_map(|(id, role)| {
            let ways = ways_in_use(book.ways(), &id).into_iter();
            Some(Member {
                id,
                fingerprint: name_in(book, &id)?,
                role,
                is_owners: marked.contains(&id),
                is_me: id == me,
                ways: ways
                    .flat_map(WaysFile::ways)
                    .map(|way| way.kind())
                    .collect(),
            })
        });
        let mut members: Vec<Member> = members.collect();
        members.sort_by_key(|member| (std::cmp::Reverse(member.role), !member.is_owners));
        members
    }

    /// Of anybody who is or was a member, as far as this device knows.
    pub fn fingerprint_of(&self, id: &Id) -> Option<Fingerprint> {
        name_in(self.people.book(), id)
    }

    pub fn role_of(&self, id: &Id) -> Role {
        let view = self.people.book().view();
        view.map_or(Role::Nobody, |view: &View| view.role(id))
    }

    /// Whoever has opened the storage.
    pub fn own_id(&self) -> Id {
        self.people.me()
    }

    /// The keys of this person, which open the storage without a password.
    /// Only to keep them where the platform keeps secrets, if the person asks for
    /// that. `None` for the Owner: only the recovery key opens that.
    pub fn own_identity(&self) -> Option<Identity> {
        let seed = self.people.seed_to_remember()?;
        Some(Identity::from_seed(&seed))
    }

    /// Changes who is a member and with which role, and makes a new root if one is
    /// due after it. With nothing in `plan` it is a new root for all. `told` is what
    /// the person has seen of it and agreed to, at first nothing.
    ///
    /// `Failed(WasAway)` as long as something that was interrupted waits for the storage
    /// to arrive: this change would look like the beginning of it.
    pub fn change(&mut self, by: By<'_>, plan: &Plan, told: &ToTell) -> Result<Stored, NotMade> {
        self.change_if(by, plan, told, |_, _| Ok(()))
    }

    /// The same, but only if `is_right` has nothing against what the change is made from.
    /// Whatever a look before it says can be another state.
    pub(crate) fn change_if(
        &mut self,
        by: By<'_>,
        plan: &Plan,
        told: &ToTell,
        is_right: impl FnOnce(&Book, &Notes) -> Result<(), NotMade>,
    ) -> Result<Stored, NotMade> {
        self.finish_before_change();
        let unfinished = self.changes.unfinished().map_err(Error::from)?;
        let unfinished = unfinished.into_iter().filter_map(|one| {
            let by = EntryFile::decode(&one.entry).ok()?.header.signer;
            let (dir_id, name) = (one.dir_id, one.name);
            Some((crate::Place { dir_id, name }, by))
        });
        let unfinished = unfinished.collect();
        self.with_people(|people, desk| {
            let store = desk.store;
            people.change(desk, by, plan, told, |people, notes| {
                is_right(people.book(), notes)?;
                Ok(AllHeaders {
                    unfinished,
                    ..all_headers(store, people)?
                })
            })
        })
    }

    /// Makes a member of whoever has left this request, or handed it over. They can read
    /// everything from then on, also what was written before.
    ///
    /// `request` is the one whose fingerprint was compared. It is not read again: what
    /// lies under its name by now can be another one. With `replaces` somebody else who
    /// is this person too goes in the same change, for whom others may know the
    /// password.
    ///
    /// `told` as in [`Storage::change`]. It has whoever comes back, with the files that
    /// count again, see [`Storage::files_that_return`], and whoever may do so. Show it as
    /// a question of its own: the request can be an old one that somebody has put back.
    /// It also has whoever could not sign in then, see [`ToTell::without_ways`].
    ///
    /// - `NotNew`: they are a member already.
    /// - `ReplacesNobody`: whoever was to be replaced is a member no more.
    /// - `Failed(NotFound)`: nobody here has ever been the one to be replaced.
    pub fn add(
        &mut self,
        request: &Request,
        role: Role,
        replaces: Option<&Id>,
        told: &ToTell,
    ) -> Result<Stored, NotMade> {
        self.add_by(By::Me, request, role, replaces, told)
    }

    pub(crate) fn add_by(
        &mut self,
        by: By<'_>,
        request: &Request,
        role: Role,
        replaces: Option<&Id>,
        told: &ToTell,
    ) -> Result<Stored, NotMade> {
        let mut plan = Plan {
            people: vec![entry(Arc::clone(&request.keys), role)],
            requests: vec![request.clone()],
            ..Plan::default()
        };
        if let Some(old) = replaces {
            let keys = self.people.book().shared_keys_of(old);
            let keys = keys.ok_or(Error::NotFound)?;
            plan.people.push(entry(Arc::clone(keys), Role::Nobody));
        }
        self.change_if(by, &plan, told, |book, _| {
            let is_nobody = |who: &Id| book.view().is_some_and(|v| v.role(who) == Role::Nobody);
            // Whoever is a member already is told that instead: it may be done.
            match replaces.is_some_and(is_nobody) && is_nobody(request.keys.id()) {
                true => Err(NotMade::ReplacesNobody),
                false => Ok(()),
            }
        })
    }

    /// Changes how this person signs in. Their other ways stay.
    ///
    /// The old way is not shut out: whoever has the file with it, from the folder
    /// or from a copy of it, still gets the keys.
    pub fn set_ways(&mut self, ways: NewWays<'_>) -> Result<Stored, NotMade> {
        self.see_if_away();
        self.with_people(|people, desk| people.set_ways(desk, ways))
    }

    /// The person has seen these, which [`crate::Wait::Unseen`] has named.
    pub fn saw_removals(&mut self, shown: &[Unheard]) -> Result<(), Error> {
        self.with_people(|people, desk| people.saw_removals(desk, shown))
    }

    /// Signs an entry anew that does not count, see [`crate::Why::FormerMember`],
    /// after a human has looked at it: whoever has signed it can still make entries
    /// that look as if they were from before.
    ///
    /// `Changed` if it is no longer the entry that was shown.
    pub fn sign_again(&mut self, dir: &Dir, problem: &Problem) -> Result<(), Error> {
        self.finish_changes()?;
        let store = self.changes.store();
        let bytes = store.read_entry(dir.id(), &problem.disk_name)?;
        let found: Found = self.open_former(dir, &problem.disk_name, &bytes)?;
        let (entry, _, meta, hash) = found;
        if problem.hash != Some(hash) {
            return Err(clatra_storage::Error::Changed.into());
        }
        let h = &entry.header;
        let file_id = h.file_id;
        // Whoever never had the root has only put their name on the header of
        // somebody else, and with a new signature it would take that one's place.
        let view = self.people.book().view();
        if !view.is_some_and(|view| view.holders(&h.root).contains(&h.signer)) {
            return Err(Error::Unusable(FormatError::AuthFailed));
        }
        // An old entry can be put back here as anywhere else.
        match self.state.memory().check(&entry, &meta) {
            Ok(()) | Err(Alarm::Reused) => {}
            Err(alarm) => return Err(Error::Alarm(alarm)),
        }
        let signer = self.people.keys_of(&h.signer);
        let signer = signer.ok_or(FormatError::UnknownSigner)?;
        let target = self.target_at(&file_id, dir, entry.full_name(&problem.disk_name), 0)?;
        let entry = sign_again(&target, &entry, signer)?;
        self.state.reserve(&entry)?;
        let place = Place {
            dir_id: *dir.id(),
            name: &problem.disk_name,
            current: Some(hash),
            file_id,
        };
        self.changes.put(&place, &entry.encode())?;
        self.remember(&entry, &meta)
    }
}

/// Somebody with this role, without mark 1. If they may not write any more, all their
/// files stay valid that count now.
pub(crate) fn entry(keys: Arc<PublicKeys>, role: Role) -> NewEntry {
    NewEntry {
        keys,
        role,
        files: None,
        mark: false,
    }
}

#[cfg(test)]
mod tests {
    use clatra_core::{
        identity::{Argon2Cost, Argon2Params},
        people::{MAX_MEMBERS, NewWay, Refusal, replace_ways},
    };
    use clatra_storage::{
        layout,
        testing::{Fault, TestDisk},
    };

    use super::*;
    use crate::{
        Group, Key, NobodyElseKnowsIt, NotBrought, Notice, Wait, Why,
        book::ways_file,
        testing::{
            EFFORT, Person, Test, World, agreeing, all_made, first_opening, open_on, owner_of,
            owners_key, put_file,
        },
    };

    fn write(s: &mut Test<'_>, dir: &Dir, name: &str, content: &[u8]) {
        let mut edit = match s.get(dir, name) {
            Ok(item) => s.edit_file(dir, &item).unwrap(),
            Err(_) => s.create_file(dir, name).unwrap(),
        };
        s.write(&mut edit, 0, content).unwrap();
        s.commit(&mut edit, 1, u64::MAX).unwrap();
    }

    fn read(s: &mut Test<'_>, dir: &Dir, name: &str) -> Result<Vec<u8>, Error> {
        let item = s.get(dir, name)?;
        let content = s.open_file(&item)?;
        s.read(&content, 0, 100)
    }

    fn is_known(s: &mut Test<'_>, dir: &Dir) -> Vec<bool> {
        let problems = s.list(dir).unwrap().problems.into_iter();
        let known = problems.map(|p| match p.why {
            Why::FormerMember { is_known } => is_known,
            why => panic!("{why:?}"),
        });
        known.collect()
    }

    #[test]
    fn removed_member_still_reads_what_came_before() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        let mut c = carol.join(&world, &mut a);
        write(&mut c, &root, "by carol", b"!");
        a.revoke(&[carol.id()]).unwrap();
        b.refresh().unwrap();
        // They arrive together with the removal.
        for _ in 0..2 {
            a.revoke(&[]).unwrap();
        }
        write(&mut a, &root, "f", b"text");
        a.revoke(&[bob.id()]).unwrap();
        assert!(matches!(b.refresh(), Err(Error::Revoked)));
        assert_eq!(read(&mut b, &root, "f").unwrap(), b"text");
        // Who was removed earlier is still known.
        assert_eq!(is_known(&mut b, &root), [false]);
    }

    /// Whoever removed Bob had not seen the directory that he had made, and somebody
    /// is at work in it when that arrives.
    #[test]
    fn nothing_is_stored_where_nobody_finds_it() {
        for way in [
            "file", "edit", "group", "dir", "link", "move in", "move out", "remove",
        ] {
            let (world, local, bob) = (World::new(), TestDisk::new(), Person::new());
            let mut a = world.create();
            let root = a.root();
            let mut b = bob.join(&world, &mut a);
            let before = world.access_files();
            world.second(&local).revoke(&[bob.id()]).unwrap();
            let removal = world.hold_back(&before);
            b.create_dir(&root, "by bob", 1).unwrap();
            let dir = a.find_dir("by bob").unwrap();
            write(&mut a, &dir, "in it", b"text");
            write(&mut a, &root, "outside", b"text");
            let (inner, outer) = (
                a.get(&dir, "in it").unwrap(),
                a.get(&root, "outside").unwrap(),
            );
            let mut new = a.create_file(&dir, "new").unwrap();
            world.bring(&removal);
            let add = |a: &mut Test<'_>| {
                a.refresh()?;
                a.add_file(&mut Group::default(), &dir, "new", b"text", 1, ())
            };
            let result = match way {
                "file" => a.commit(&mut new, 1, u64::MAX).map(drop),
                "edit" => {
                    let mut edit = a.edit_file(&dir, &inner).unwrap();
                    a.commit(&mut edit, 1, u64::MAX).map(drop)
                }
                "group" => add(&mut a).map(drop),
                "dir" => a.create_dir(&dir, "new", 1).map(drop),
                "link" => a.create_link(&dir, "new", "target", 1).map(drop),
                "move in" => a.rename(&root, &outer, &dir, "new", 1).map(drop),
                "move out" => a.rename(&dir, &inner, &root, "new", 1).map(drop),
                _ => a.remove(&dir, &inner),
            };
            assert!(
                matches!(result, Err(Error::FormerMember)),
                "{way}: {result:?}"
            );
            assert_eq!(read(&mut a, &root, "outside").unwrap(), b"text", "{way}");

            // Once somebody has taken the directory over, everything is as before.
            let problem = a.list(&root).unwrap().problems.remove(0);
            a.sign_again(&root, &problem).unwrap();
            write(&mut a, &dir, "new", b"text");
            let dir = a.find_dir("by bob").unwrap();
            assert_eq!(read(&mut a, &dir, "in it").unwrap(), b"text", "{way}");
            assert_eq!(read(&mut a, &dir, "new").unwrap(), b"text", "{way}");
        }
    }

    #[test]
    fn member_reads_and_writes_until_removed() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        write(&mut a, &root, "old", b"old");
        let mut b = bob.join(&world, &mut a);
        assert_eq!(read(&mut b, &root, "old").unwrap(), b"old");
        write(&mut b, &root, "from b", b"b");
        assert_eq!(read(&mut a, &root, "from b").unwrap(), b"b");
        let again = bob.add(&mut a);
        assert!(matches!(again, Err(NotMade::NotNew(_))), "{again:?}");

        a.revoke(&[bob.id()]).unwrap();
        let roles = |s: &Test<'_>| -> Vec<_> { s.members().iter().map(|m| m.role).collect() };
        assert_eq!(roles(&a), [Role::Owner, Role::Admin]);
        write(&mut a, &root, "new", b"secret");
        assert!(matches!(b.get(&root, "new"), Err(Error::NewerConfig)));
        assert!(matches!(b.refresh(), Err(Error::Revoked)));
    }

    /// By a person who agrees to everything. Gives what they were told.
    fn add(
        s: &mut Test<'_>,
        request: &Request,
        role: Role,
        replaces: Option<&Id>,
    ) -> Result<ToTell, NotMade> {
        agreeing(|told| s.add(request, role, replaces, told)).map(all_made)
    }

    #[test]
    fn whoever_has_asked_is_added_and_has_nothing_left_to_do() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        write(&mut a, &root, "old", b"old");
        let request = bob.ask(&world);
        // There is nothing to say but what was wanted.
        let stored = a.add(&request, Role::Editor, None, &ToTell::default());
        let told = all_made((stored.unwrap(), ToTell::default()));
        assert!(a.files_that_return(&told).unwrap().is_empty());
        let mut b = bob.open(&world).unwrap();
        assert_eq!(read(&mut b, &root, "old").unwrap(), b"old");
        write(&mut b, &root, "by bob", b"new");
        assert_eq!(read(&mut a, &root, "by bob").unwrap(), b"new");

        // He is no Admin, and only the Owner makes one.
        let request = carol.ask(&world);
        for (s, role, needs) in [
            (&mut b, Role::Viewer, Role::Admin),
            (&mut a, Role::Admin, Role::Owner),
        ] {
            let refused = add(s, &request, role, None);
            let expected = Refusal::NotAllowed { needs };
            assert!(
                matches!(&refused, Err(NotMade::Refused(why)) if *why == expected),
                "{refused:?}"
            );
        }
        for role in [Role::Nobody, Role::Owner] {
            assert!(add(&mut a, &request, role, None).is_err());
        }
        assert_eq!(a.role_of(&carol.id()), Role::Nobody);
    }

    /// The provider sees every request, and what it leaves under the same name between
    /// showing and adding is somebody else.
    #[test]
    fn request_exchanged_after_it_was_shown_is_not_added() {
        let (world, bob, eve) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        let left = bob.ask(&world);
        let shown = a.request_with(&bob.fingerprint()).unwrap().unwrap().request;
        assert_eq!(shown, left);
        let theirs = eve.ask(&world);
        let paths = [&left, &theirs].map(|one| layout::request_path(&one.stem()));
        let bytes = world.disk.read(&paths[1], 1 << 20).unwrap();
        for path in &paths {
            world.disk.remove_file(path).unwrap();
        }
        world.disk.create(&paths[0], &bytes).unwrap();
        assert_eq!(a.requests().unwrap().shown, []);
        add(&mut a, &shown, Role::Editor, None).unwrap();
        assert_eq!(a.role_of(&eve.id()), Role::Nobody);
        assert!(eve.open(&world).is_err());
        bob.open(&world).unwrap();
    }

    /// Nobody else can put their own way to sign in into it, and it is for one storage.
    #[test]
    fn request_that_was_changed_adds_nobody() {
        let (world, other) = (World::new(), World::new());
        let (bob, eve) = (Person::new(), Person::new());
        let mut a = world.create();
        drop(other.create());
        let request = bob.ask(&world);
        let theirs = eve.ask(&world);
        let before = world.access_files();
        let mut with_other_ways = request.clone();
        with_other_ways.ways = theirs.ways.clone();
        let mut with_other_keys = theirs.clone();
        with_other_keys.keys = request.keys.clone();
        let mut with_other_name = request.clone();
        with_other_name.ways.as_mut().unwrap().hash = [1; 32];
        let elsewhere = bob.ask(&other);
        let mut renamed = elsewhere.clone();
        renamed.storage_id = world.id();
        let mut without_ways = elsewhere.clone();
        without_ways.ways = None;
        for request in [
            with_other_ways,
            with_other_keys,
            with_other_name,
            elsewhere,
            renamed,
            without_ways,
        ] {
            let refused = add(&mut a, &request, Role::Editor, None);
            assert!(
                matches!(refused, Err(NotMade::Failed(Error::Format(_)))),
                "{refused:?}"
            );
            assert_eq!(world.access_files(), before);
        }
    }

    /// Whoever adds them would wonder why they cannot open the storage.
    #[test]
    fn whoever_could_not_sign_in_is_named_before_they_are_added() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        let without = |person: &Person| {
            let made = Request::make(&person.identity, &world.id(), 1, None, None);
            made.unwrap()
        };
        let (bytes, request) = without(&bob);
        let asking = a.request_from_bytes(&bytes).unwrap();
        assert_eq!((asking.ways, &asking.request), (vec![], &request));
        let before = world.access_files();
        let refused = a.add(&request, Role::Editor, None, &ToTell::default());
        let Err(NotMade::NotTold(told)) = refused else {
            panic!("{refused:?}");
        };
        assert_eq!(told.without_ways, [bob.id()].into());
        assert_eq!(world.access_files(), before);
        // Carol is somebody else.
        let other = a.add(&without(&carol).1, Role::Editor, None, &told);
        assert!(matches!(other, Err(NotMade::NotTold(_))), "{other:?}");
        all_made((a.add(&request, Role::Editor, None, &told).unwrap(), *told));
        assert_eq!(a.role_of(&bob.id()), Role::Editor);

        // Whoever comes back has some from before, and theirs open the storage again.
        let carols = carol.ask(&world);
        let told = add(&mut a, &carols, Role::Editor, None).unwrap();
        assert_eq!(told.without_ways, [].into());
        a.revoke(&[carol.id()]).unwrap();
        let told = add(&mut a, &without(&carol).1, Role::Editor, None).unwrap();
        assert_eq!(told.without_ways, [].into());
        carol.open(&world).unwrap();
    }

    /// This device has seen the file with their ways and has no copy of it.
    #[test]
    fn whoever_comes_back_needs_ways_that_are_still_there() {
        let (world, bob, local) = (World::new(), Person::new(), TestDisk::new());
        let mut a = world.create();
        let request = bob.ask(&world);
        add(&mut a, &request, Role::Editor, None).unwrap();
        crate::withdraw_request(&world.disk, &bob.id()).unwrap();
        a.revoke(&[bob.id()]).unwrap();
        drop(a);
        let mut a = world.second(&local);
        let ways = ways_file(&request.ways.as_ref().unwrap().hash);
        world.disk.remove_file(&ways.path()).unwrap();
        let mut without = request;
        without.ways = None;
        let told = add(&mut a, &without, Role::Editor, None).unwrap();
        assert_eq!(told.without_ways, [bob.id()].into());
    }

    #[test]
    fn whoever_is_a_member_already_is_not_added_again() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let first = bob.ask(&world);
        // He has asked again meanwhile, with another way to sign in.
        let ways = [NewWay::KeyFile(&[8; 32])];
        let ways = replace_ways(&bob.identity, &world.id(), &[], |_| false, &ways).unwrap();
        let again = Request::make(&bob.identity, &world.id(), 2, None, Some(&ways.bytes));
        let again = again.unwrap().1;
        add(&mut a, &first, Role::Viewer, None).unwrap();
        let before = world.access_files();
        for role in [Role::Viewer, Role::Editor, Role::Nobody] {
            let refused = add(&mut a, &again, role, None);
            assert!(
                matches!(refused, Err(NotMade::NotNew(Role::Viewer))),
                "{refused:?}"
            );
            assert!(matches!(a.bring_ways(&again), Err(NotBrought::HasWays)));
        }
        assert_eq!(world.access_files(), before);
        bob.open(&world).unwrap();

        // The first ones were lost, and the request came another way than through the
        // folder.
        drop(a);
        let path = ways_file(&first.ways.as_ref().unwrap().hash).path();
        world.disk.remove_file(&path).unwrap();
        crate::withdraw_request(&world.disk, &bob.id()).unwrap();
        let (local, bobs) = (TestDisk::new(), TestDisk::new());
        let mut other = world.second(&local);
        let stranger = other.bring_ways(&Person::new().ask(&world));
        assert!(
            matches!(stranger, Err(NotBrought::NotAMember)),
            "{stranger:?}"
        );
        let owners = Request::make(&owner_of(&other), &world.id(), 1, None, None);
        let owners = other.bring_ways(&owners.unwrap().1);
        assert!(matches!(owners, Err(NotBrought::NotAMember)), "{owners:?}");
        let mut without = first.clone();
        without.ways = None;
        let none = other.bring_ways(&without);
        assert!(matches!(none, Err(NotBrought::NoneInRequest)), "{none:?}");
        // It is checked again, whoever has read it.
        let mut changed = first.clone();
        changed.ways = Person::new().ask(&world).ways;
        let before = world.access_files();
        let refused = other.bring_ways(&changed);
        assert!(
            matches!(refused, Err(NotBrought::Failed(Error::Format(_)))),
            "{refused:?}"
        );
        assert_eq!(world.access_files(), before);
        // A file that has not arrived can be theirs.
        let half = ways_file(&[9; 32]);
        world.disk.create(&half.path(), b"half").unwrap();
        for is_readable in [true, false] {
            world.disk.set_readable(&half.path(), is_readable);
            let unread = other.bring_ways(&first);
            assert!(
                matches!(&unread, Err(NotBrought::Unread(files)) if *files == [half]),
                "{unread:?}"
            );
        }
        world.disk.remove_file(&half.path()).unwrap();
        other.bring_ways(&first).unwrap();
        assert!(matches!(other.bring_ways(&first), Err(NotBrought::HasWays)));
        first_opening(&world, &bobs, &Key::Keyfile(&bob.id())).unwrap();
    }

    #[test]
    fn former_member_who_asks_again_is_told_with_the_files_that_return() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let request = bob.ask(&world);
        add(&mut a, &request, Role::Editor, None).unwrap();
        let mut b = bob.open(&world).unwrap();
        b.create_dir(&root, "d", 7).unwrap();
        let d = b.find_dir("d").unwrap();
        write(&mut b, &d, "seen", b"1");
        write(&mut a, &root, "by me", b"");
        a.find_dir("d").unwrap();
        read(&mut a, &d, "seen").unwrap();
        a.revoke(&[bob.id()]).unwrap();
        // It can have been made after that.
        put_file(&b, &root, "late", b"2", 0);
        // Copies that a sync client has made stand for the same file, wherever they are
        // among the others.
        let late_name = a.disk_name(&root, "late").unwrap().1;
        let late = layout::entry_path(root.id(), &late_name);
        let bytes = world.disk.read(&late, 1 << 20).unwrap();
        for end in [" (1).clh", ".sync-conflict-1.clh"] {
            let copy = late.replace(".clh", end);
            world.disk.create(&copy, &bytes).unwrap();
        }
        // In another directory it has no name, whether that is read before or after.
        for dir_id in [[0; 16], [0xff; 16]] {
            a.changes.store().create_directory(&dir_id).unwrap();
            let copy = layout::entry_path(&dir_id, &late_name);
            world.disk.create(&copy, &bytes).unwrap();
        }
        let headers = a.read_all_headers().unwrap();
        let counts = [&bob.id(), &a.own_id()].map(|who| headers.by[who].len());
        assert_eq!((counts, headers.unreadable), ([3, 1], 0));

        assert_eq!(
            a.request_with(&bob.fingerprint()).unwrap().unwrap().asks,
            crate::Asks::FormerMember
        );
        let asked = a.add(&request, Role::Editor, None, &ToTell::default());
        let Err(NotMade::NotTold(told)) = asked else {
            panic!("{asked:?}");
        };
        let effect = &told.effects.people[&bob.id()];
        assert_eq!((effect.before, effect.after), (Role::Nobody, Role::Editor));
        let mut returning = headers.by[&bob.id()].clone();
        returning.sort_unstable();
        assert!(effect.come_in.iter().eq(&returning));
        let files = a.files_that_return(&told).unwrap();
        let shown = files.iter().map(|late| {
            assert_eq!(late.signer, bob.id());
            let (dir, name) = (late.dir.as_deref(), late.name.as_deref());
            (dir.unwrap(), name.unwrap(), late.is_known, late.mtime_ms)
        });
        let expected = [
            ("", "d", true, Some(7)),
            ("", "late", false, Some(1)),
            ("d/", "seen", true, Some(1)),
        ];
        assert_eq!(shown.collect::<Vec<_>>(), expected);

        // One more is not what the person has agreed to.
        put_file(&b, &root, "later", b"3", 0);
        let asked = a.add(&request, Role::Editor, None, &told);
        let Err(NotMade::NotTold(more)) = asked else {
            panic!("{asked:?}");
        };
        assert_eq!(a.files_that_return(&more).unwrap().len(), 4);
        // One less is.
        let late = a.disk_name(&root, "later").unwrap().1;
        let late = layout::entry_path(root.id(), &late);
        world.disk.remove_file(&late).unwrap();
        assert_eq!(a.files_that_return(&more).unwrap().len(), 3);
        let stored = a.add(&request, Role::Editor, None, &more).unwrap();
        all_made((stored, *more));
        assert_eq!(read(&mut a, &root, "late").unwrap(), b"2");
        assert_eq!(read(&mut a, &d, "seen").unwrap(), b"1");
        b.refresh().unwrap();
        write(&mut b, &root, "again", b"");
    }

    /// Otherwise something could arrive between the look and the change.
    #[test]
    fn what_a_change_is_made_from_is_what_was_checked() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let request = bob.ask(&world);
        let ways = request.ways.as_ref().unwrap();
        add(&mut a, &request, Role::Editor, None).unwrap();
        let path = ways_file(&[9; 32]).path();
        world.disk.create(&path, &ways.bytes).unwrap();
        let before = world.access_files();
        let mut doubts = Default::default();
        let refused = a.change_if(
            By::Me,
            &Plan::default(),
            &ToTell::default(),
            |book, notes| {
                doubts = book.doubts(notes, None);
                Err(NotMade::NotCompared)
            },
        );
        assert!(matches!(refused, Err(NotMade::NotCompared)), "{refused:?}");
        assert_eq!(doubts.files, [ways_file(&[9; 32])].into());
        assert_eq!(world.access_files(), before);
    }

    /// Whom this device has never seen can be a former member as long as a change is
    /// missing, also after the person has decided to go on without it.
    #[test]
    fn whoever_may_have_been_a_member_is_told_as_such() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let local = TestDisk::new();
        let mut a = world.create();
        let mut other = world.second(&local);
        let request = bob.ask(&world);
        let before = world.access_files();
        add(&mut a, &request, Role::Editor, None).unwrap();
        a.revoke(&[bob.id()]).unwrap();
        world.hold_back(&before);
        a.revoke(&[]).unwrap();
        drop(a);

        let waits = add(&mut other, &request, Role::Editor, None);
        assert!(
            matches!(waits, Err(NotMade::Waits(Wait::Missing(_)))),
            "{waits:?}"
        );
        let question = other.open_questions().remove(0);
        other.answer(&question.id, true).unwrap();
        let shown = other.request_with(&bob.fingerprint()).unwrap().unwrap();
        assert_eq!(shown.asks, crate::Asks::Unknown);
        let asked = other.add(&request, Role::Editor, None, &ToTell::default());
        let Err(NotMade::NotTold(told)) = asked else {
            panic!("{asked:?}");
        };
        assert_eq!(told.unknown, [bob.id()].into());
        // It says nothing about somebody else.
        let carols = carol.ask(&world);
        let asked = other.add(&carols, Role::Editor, None, &told);
        assert!(matches!(asked, Err(NotMade::NotTold(_))), "{asked:?}");
        let stored = other.add(&request, Role::Editor, None, &told).unwrap();
        all_made((stored, *told));
        bob.open(&world).unwrap();
        // Of him there is nothing to say any more.
        let told = agreeing(|told| {
            let gone = entry(Arc::new(PublicKeys::of(&bob.identity)), Role::Viewer);
            let people = vec![gone];
            other.change(
                By::Me,
                &Plan {
                    people,
                    ..Plan::default()
                },
                told,
            )
        });
        assert_eq!(all_made(told.unwrap()).unknown, [].into());
    }

    /// Somebody else can know the password: new keys take the place of the old ones, and
    /// everything that was written stays.
    #[test]
    fn new_identity_takes_the_place_of_another() {
        let (world, old, new) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let request = old.ask(&world);
        add(&mut a, &request, Role::Editor, None).unwrap();
        let mut before = old.open(&world).unwrap();
        write(&mut before, &root, "x", b"1");
        let request = new.ask(&world);
        let unknown = add(&mut a, &request, Role::Editor, Some(&[9; 32]));
        assert!(
            matches!(unknown, Err(NotMade::Failed(Error::NotFound))),
            "{unknown:?}"
        );
        // Nobody replaces themselves, the Owner or who is the Owner's.
        let owner = owner_of(&a).id();
        let me = a.own_id();
        for wrong in [new.id(), owner, me] {
            assert!(add(&mut a, &request, Role::Editor, Some(&wrong)).is_err());
        }
        let count = world.access_files().len();
        let told = add(&mut a, &request, Role::Editor, Some(&old.id())).unwrap();
        // One change, and the ways.
        assert_eq!(world.access_files().len(), count + 2);
        assert_eq!(told, ToTell::default());
        let roles = [&old, &new].map(|one| a.role_of(&one.id()));
        assert_eq!(roles, [Role::Nobody, Role::Editor]);
        assert!(matches!(before.refresh(), Err(Error::Revoked)));
        let mut after = new.open(&world).unwrap();
        for s in [&mut after, &mut a] {
            assert_eq!(read(s, &root, "x").unwrap(), b"1");
        }
        write(&mut after, &root, "x", b"2");
        // The same once more, by somebody who does not know that it is done.
        let again = add(&mut a, &request, Role::Editor, Some(&old.id()));
        assert!(
            matches!(again, Err(NotMade::NotNew(Role::Editor))),
            "{again:?}"
        );
    }

    /// Or the person would think that this change has taken the access from somebody.
    #[test]
    fn whoever_is_nobody_already_is_not_replaced() {
        let (world, local) = (World::new(), TestDisk::new());
        let (old, new) = (Person::new(), Person::new());
        let mut a = world.create();
        old.add(&mut a).unwrap();
        let request = new.ask(&world);
        let mut other = world.second(&local);
        // The other device has not looked since.
        a.revoke(&[old.id()]).unwrap();
        assert_eq!(other.role_of(&old.id()), Role::Editor);
        let before = world.access_files();
        for s in [&mut other, &mut a] {
            let refused = add(s, &request, Role::Editor, Some(&old.id()));
            assert!(
                matches!(refused, Err(NotMade::ReplacesNobody)),
                "{refused:?}"
            );
            assert_eq!(world.access_files(), before);
        }
        add(&mut other, &request, Role::Editor, None).unwrap();
        assert_eq!(other.role_of(&new.id()), Role::Editor);
    }

    /// Two Admins can add somebody at the same time. Reading and writing go on then, and
    /// also somebody else can take the place of a member.
    #[test]
    fn one_member_too_many_stops_only_adding() {
        let (world, local) = (World::new(), TestDisk::new());
        let mut a = world.create();
        let mut other = world.second(&local);
        let root = a.root();
        let many: Vec<Person> = (0..MAX_MEMBERS - 3).map(|_| Person::new()).collect();
        let people = many.iter().map(|one| PublicKeys::of(&one.identity));
        let plan = Plan {
            people: people
                .map(|keys| entry(keys.into(), Role::Viewer))
                .collect(),
            ..Plan::default()
        };
        assert!(a.agree(By::Me, &plan).unwrap().trouble.is_none());
        other.refresh().unwrap();
        assert_eq!(other.members().len(), MAX_MEMBERS - 1);

        let [bob, carol, dave] = [(); 3].map(|()| Person::new());
        let [bobs, carols, daves] = [&bob, &carol, &dave].map(|one| one.ask(&world));
        let before = world.access_files();
        add(&mut a, &bobs, Role::Editor, None).unwrap();
        let first = world.hold_back(&before);
        add(&mut other, &carols, Role::Editor, None).unwrap();
        world.bring(&first);
        for s in [&mut a, &mut other] {
            s.refresh().unwrap();
            assert_eq!(s.members().len(), MAX_MEMBERS + 1);
            let refused = add(s, &daves, Role::Viewer, None);
            let too_many = Refusal::TooManyMembers {
                members: MAX_MEMBERS + 2,
            };
            assert!(
                matches!(&refused, Err(NotMade::Refused(why)) if *why == too_many),
                "{refused:?}"
            );
        }
        for (person, name) in [(&bob, "b"), (&carol, "c")] {
            let mut s = person.open(&world).unwrap();
            write(&mut s, &root, name, b"text");
            assert_eq!(read(&mut a, &root, name).unwrap(), b"text");
        }
        add(&mut a, &daves, Role::Editor, Some(&bob.id())).unwrap();
        assert_eq!(a.members().len(), MAX_MEMBERS + 1);
        dave.open(&world).unwrap();
    }

    /// Whatever is interrupted, whoever is added has their ways as soon as they are a
    /// member, and otherwise the same is done again.
    #[test]
    fn adding_can_be_interrupted_at_every_step() {
        let mut outcomes = [0; 2];
        for (is_local, seed) in [(false, 0), (false, 1), (true, 0), (true, 1)] {
            for n in 0.. {
                let at = format!("step {n}, local {is_local}, seed {seed}");
                let (world, old, bob) = (World::new(), Person::new(), Person::new());
                let mut a = world.create();
                let first = old.ask(&world);
                add(&mut a, &first, Role::Editor, None).unwrap();
                let request = bob.ask(&world);
                world.disk.settle();
                world.local.settle();
                let disk = if is_local { &world.local } else { &world.disk };
                disk.fail_after(n, Fault::PowerLoss);
                let result = agreeing(|told| a.add(&request, Role::Editor, Some(&old.id()), told));
                drop(a);
                let is_over = disk.resume();
                world.disk.restart(seed + 2 * n as u64);
                world.local.restart(seed + 2 * n as u64 + 1);

                let mut a = world.open();
                let roles = [&old, &bob].map(|one| a.role_of(&one.id()));
                let is_made = roles == [Role::Nobody, Role::Editor];
                assert!(is_made || roles == [Role::Editor, Role::Nobody], "{at}");
                outcomes[usize::from(is_made)] += 1;
                match &result {
                    Ok((stored, _)) => assert!(is_made || stored.made.is_empty(), "{at}"),
                    Err(_) => assert!(!is_made, "{at}"),
                }
                if !is_made {
                    assert!(bob.open(&world).is_err(), "{at}");
                    old.open(&world).unwrap();
                    add(&mut a, &request, Role::Editor, Some(&old.id())).unwrap();
                }
                let mut b = bob.open(&world).unwrap();
                let root = b.root();
                write(&mut b, &root, "x", b"1");
                assert_eq!(read(&mut a, &root, "x").unwrap(), b"1", "{at}");
                if is_over {
                    all_made(result.unwrap());
                    break;
                }
            }
        }
        assert!(outcomes.iter().all(|count| *count > 0), "{outcomes:?}");
    }

    #[test]
    fn headers_that_cannot_be_read_are_counted() {
        let world = World::new();
        let mut a = world.create();
        let root = a.root();
        write(&mut a, &root, "x", b"1");
        write(&mut a, &root, "y", b"1");
        // One that is damaged, and a copy that a sync client has made.
        let [x, y] = ["x", "y"].map(|name| {
            let name = a.disk_name(&root, name).unwrap().1;
            layout::entry_path(root.id(), &name)
        });
        let bytes = world.disk.read(&y, 1 << 20).unwrap();
        let copy = y.replace(".clh", " (1).clh");
        world.disk.create(&copy, &bytes).unwrap();
        world.disk.remove_file(&x).unwrap();
        world.disk.create(&x, b"junk").unwrap();
        let headers = a.read_all_headers().unwrap();
        assert_eq!(headers.by[&a.own_id()].len(), 1);
        assert_eq!((headers.by.len(), headers.unreadable), (1, 1));
        // The same is told before a change.
        let made = a.change(By::Me, &Plan::default(), &ToTell::default());
        assert!(
            matches!(&made, Err(NotMade::NotTold(told)) if told.unread.len() == 1),
            "{made:?}"
        );
    }

    #[test]
    fn members_are_listed_with_their_roles_and_ways() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let b = bob.join_as(Role::Viewer, &world, &mut a);
        let members = b.members();
        let shown = members
            .iter()
            .map(|m| (m.role, m.is_owners, m.is_me, &m.ways[..]));
        let expected = [
            (Role::Owner, false, false, &[WayKind::Recovery][..]),
            (Role::Admin, true, false, &[WayKind::Recovery]),
            (Role::Viewer, false, true, &[WayKind::KeyFile]),
        ];
        assert_eq!(shown.collect::<Vec<_>>(), expected);
        assert_eq!(b.fingerprint_of(&bob.id()), Some(members[2].fingerprint));
        assert_eq!(b.fingerprint_of(&[9; 32]), None);
    }

    #[test]
    fn known_entries_are_signed_again_and_others_wait_for_a_human() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        let item = b.create_dir(&root, "d", 7).unwrap();
        let d = b.enter(&root, &item).unwrap();
        write(&mut b, &d, "known", b"1");
        b.create_link(&d, "link", "x", 8).unwrap();
        write(&mut b, &d, "unseen", b"2");
        let before = a.get(&root, "d").unwrap();
        a.get(&d, "known").unwrap();
        let link = a.get(&d, "link").unwrap();

        a.revoke(&[bob.id()]).unwrap();
        assert_eq!(is_known(&mut a, &root), [true]);
        assert!(matches!(a.get(&root, "d"), Err(Error::FormerMember)));
        // It is not overwritten either.
        assert!(matches!(
            a.create_file(&root, "d").err(),
            Some(Error::FormerMember)
        ));
        let result = a.sign_known_again().unwrap();
        assert_eq!(result.count, 3);
        let after = a.get(&root, "d").unwrap();
        assert_eq!(
            (after.meta.clone(), after.version()),
            (before.meta.clone(), 2)
        );
        assert_eq!(a.get(&d, "link").unwrap().meta, link.meta);
        assert_eq!(read(&mut a, &d, "known").unwrap(), b"1");

        let [(dir, problem)] = &result.left[..] else {
            panic!("{:?}", result.left)
        };
        assert_eq!((dir, problem.name.as_deref()), (&d, Some("unseen")));
        assert!(matches!(a.get(&d, "unseen"), Err(Error::FormerMember)));
        a.sign_again(dir, problem).unwrap();
        assert_eq!(read(&mut a, &d, "unseen").unwrap(), b"2");
        // It is not signed a second time.
        assert!(a.sign_again(dir, problem).is_err());
        let again = a.sign_known_again().unwrap();
        assert!(again.count == 0 && again.left.is_empty());
        // The first new content gets a new key.
        write(&mut a, &d, "known", b"3");
        assert_eq!(
            a.get(&d, "known").unwrap().entry.header.root,
            a.root_in_use()
        );
    }

    #[test]
    fn former_member_cannot_slip_in_a_forgery() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        write(&mut b, &root, "x", b"first");
        let first = b.get(&root, "x").unwrap();
        write(&mut b, &root, "x", b"second");
        a.get(&root, "x").unwrap();
        a.revoke(&[bob.id()]).unwrap();

        // Made after the removal, under the root from before.
        put_file(&b, &root, "forged", b"!", 0);
        let mut known = is_known(&mut a, &root);
        known.sort_unstable();
        assert_eq!(known, [false, true]);
        // An older entry is not even signed if a human agrees.
        let store = a.changes.store();
        let bytes = first.entry.encode();
        store
            .put_entry(root.id(), first.disk_name(), &bytes)
            .unwrap();
        let problems = a.list(&root).unwrap().problems;
        let old = problems.iter().find(|p| p.name.as_deref() == Some("x"));
        let old = old.unwrap();
        assert!(matches!(old.why, Why::Alarm(Alarm::Rollback)));
        assert!(matches!(
            a.accept(
                &root,
                old,
                clatra_core::memory::Acceptance::PossibleRollback
            ),
            Err(Error::FormerMember)
        ));
        assert!(matches!(
            a.sign_again(&root, old),
            Err(Error::Alarm(Alarm::Rollback))
        ));
        // Something else was put there since it was shown.
        let forged = problems
            .iter()
            .find(|p| p.name.as_deref() == Some("forged"));
        put_file(&b, &root, "forged", b"?", 1);
        assert!(matches!(
            a.sign_again(&root, forged.unwrap()),
            Err(Error::Storage(clatra_storage::Error::Changed))
        ));
        // Of a stranger nobody can say that they were a member.
        let item = a.find_former(&root, "forged");
        let mut stranger = item.clone();
        stranger.header.signer = [9; 32];
        let store = a.changes.store();
        let name = a.disk_name(&root, "forged").unwrap().1;
        store
            .put_entry(root.id(), &name, &stranger.encode())
            .unwrap();
        assert!(matches!(a.get(&root, "forged"), Err(Error::NewerConfig)));
    }

    impl Test<'_> {
        fn find_former(&self, dir: &Dir, name: &str) -> EntryFile {
            let disk_name = self.disk_name(dir, name).unwrap().1;
            let bytes = self.changes.store().read_entry(dir.id(), &disk_name);
            EntryFile::decode(&bytes.unwrap()).unwrap()
        }
    }

    #[test]
    fn trace_of_a_file_waiting_for_a_signature_is_no_alarm() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        write(&mut a, &root, "x", b"1");
        let old = b.get(&root, "x").unwrap();
        b.rename(&root, &old, &root, "y", 1).unwrap();
        a.get(&root, "y").unwrap();
        let store = a.changes.store();
        let bytes = old.entry.encode();
        store.put_entry(root.id(), old.disk_name(), &bytes).unwrap();
        a.revoke(&[bob.id()]).unwrap();
        assert_eq!(is_known(&mut a, &root), [true]);
        a.sign_known_again().unwrap();
        assert_eq!(read(&mut a, &root, "y").unwrap(), b"1");
    }

    const COST: Argon2Cost = Argon2Cost {
        m_kib: Argon2Params::MIN_M_KIB,
        t: Argon2Params::MIN_T,
        p: 1,
    };

    fn password<'a>(password: &'a str) -> Key<'a> {
        Key::Password {
            password,
            keyfile: None,
            max_memory_kib: COST.m_kib,
            max_attempts: crate::USUAL_ATTEMPTS,
        }
    }

    fn set_password(s: &mut Test<'_>, text: &str) {
        let ways = NewWays::Password {
            text,
            key_file: None,
            cost: COST,
            old: NobodyElseKnowsIt,
            effort: EFFORT,
        };
        let stored = s.set_ways(ways).unwrap();
        assert!(stored.trouble.is_none() && stored.unread_ways.is_empty());
    }

    #[test]
    fn password_is_replaced() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        write(&mut s, &root, "x", b"1");
        let me = s.own_id();
        set_password(&mut s, "one");
        assert_eq!(s.own_id(), me);
        drop(s);
        let open = |key| world.try_open_with(&key);
        let mut s = open(password("one")).unwrap();
        set_password(&mut s, "two");
        drop(s);
        assert!(matches!(open(password("one")).err(), Some(Error::WrongKey)));
        let mut s = open(password("two")).unwrap();
        assert_eq!(
            (s.own_id(), read(&mut s, &root, "x").unwrap()),
            (me, b"1".into())
        );
        drop(s);
        // The recovery key stays, and signs in as the same person.
        let s = open(Key::Recovery(owners_key().secret())).unwrap();
        assert_eq!(s.own_id(), me);
    }

    /// The device remembers a time in which this person was no member yet.
    #[test]
    fn other_device_opens_for_a_member_added_since() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let local = TestDisk::new();
        drop(world.second(&local));
        bob.add(&mut a).unwrap();
        let opened = open_on(&world, &local, &Key::Identity(&bob.identity));
        let notices = opened.unwrap().take_notices();
        assert!(
            matches!(&notices[..], [Notice::Members { people, .. }]
                if people[..] == [(bob.fingerprint(), Role::Editor)]),
            "{notices:?}"
        );
    }

    #[test]
    fn other_device_opens_with_the_new_password() {
        let world = World::new();
        let mut a = world.create();
        set_password(&mut a, "one");
        let local = TestDisk::new();
        drop(world.second(&local));
        set_password(&mut a, "two");
        let opened = open_on(&world, &local, &password("two"));
        assert!(opened.is_ok(), "{:?}", opened.err());
    }

    #[test]
    fn trace_signed_by_a_former_member_is_still_a_trace() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        write(&mut b, &root, "x", b"1");
        let old = b.get(&root, "x").unwrap();
        a.get(&root, "x").unwrap();
        b.rename(&root, &old, &root, "y", 1).unwrap();
        a.get(&root, "y").unwrap();
        // The old header is left, as after an interrupted move.
        let store = a.changes.store();
        let bytes = old.entry.encode();
        store.put_entry(root.id(), old.disk_name(), &bytes).unwrap();
        assert!(a.list(&root).unwrap().problems.is_empty());
        a.create_file(&root, "x").unwrap();

        a.revoke(&[bob.id()]).unwrap();
        let result = a.sign_known_again().unwrap();
        assert_eq!(result.count, 1);
        let left = &result.left;
        let stuck = left.iter().map(|(d, p)| a.sign_again(d, p).err());
        let stuck: Vec<_> = stuck.collect();
        let free = a.create_file(&root, "x").err();
        assert!(
            left.is_empty() && free.is_none(),
            "{left:?} {stuck:?} {free:?}"
        );
    }

    #[test]
    fn forgery_under_the_new_root_is_not_signed() {
        use clatra_core::{access::Writer, header::sign_header};
        use sha2::{Digest, Sha256};
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        drop(bob.join(&world, &mut a));
        a.revoke(&[bob.id()]).unwrap();
        write(&mut a, &root, "new", b"secret");
        let item = a.get(&root, "new").unwrap();
        assert_eq!(item.entry.header.root, a.root_in_use());

        // Bob does not have the new root. He copies what he sees.
        let (enc_name, disk_name) = a.disk_name(&root, "moved by bob").unwrap();
        let mut header = item.entry.header.clone();
        header.signer = bob.id();
        header.version += 1;
        header.enc_name_hash = Sha256::digest(&enc_name).into();
        #[expect(clippy::disallowed_methods)]
        let writer = Writer::new(&bob.identity, a.may_write().unwrap().root());
        let forged = EntryFile {
            signature: sign_header(&header, a.id(), &writer),
            header,
            long_name: None,
            leaves: item.entry.leaves.clone(),
        };
        let store = a.changes.store();
        store
            .put_entry(root.id(), &disk_name, &forged.encode())
            .unwrap();
        let problems = a.list(&root).unwrap().problems;
        // It is shown, and a person who agrees to it is refused all the same:
        // signed again it would take the place of the file it was copied from.
        let [forged] = &problems[..] else {
            panic!("{problems:?}")
        };
        assert!(matches!(forged.why, Why::FormerMember { is_known: false }));
        let refused = a.sign_again(&root, forged);
        assert!(
            matches!(refused, Err(Error::Unusable(FormatError::AuthFailed))),
            "{refused:?}"
        );
        assert!(read(&mut a, &root, "moved by bob").is_err());
        assert_eq!(read(&mut a, &root, "new").unwrap(), b"secret");
    }

    /// That says when the entry was here, and not when it was made.
    #[test]
    fn every_device_knows_what_it_has_used_before() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        let local = TestDisk::new();
        let mut other = world.second(&local);
        write(&mut b, &root, "x", b"1");
        a.get(&root, "x").unwrap();
        a.revoke(&[bob.id()]).unwrap();
        other.take_notices();
        other.refresh().unwrap();
        let notices = other.take_notices();
        let me = world.fingerprint();
        assert!(
            matches!(&notices[..], [Notice::Members { by, people }]
                if *by == me && people[..] == [(bob.fingerprint(), Role::Nobody)]),
            "{notices:?}"
        );
        assert!(a.take_notices().is_empty());
        assert_eq!(is_known(&mut other, &root), [false]);
        assert_eq!(is_known(&mut a, &root), [true]);
        drop(a);
        assert_eq!(is_known(&mut world.open(), &root), [true]);
    }
}
