//! Who can open the storage, and who may write in it.
//!
//! A change that a person makes gives [`NotMade::NotTold`] until it is made again
//! with all that they were shown. Everybody has to receive it: until then a device
//! goes on writing for somebody who was removed too.

use clatra_core::{
    access::Access,
    change::sign_again,
    identity::Identity,
    memory::Alarm,
    people::{Id, Role, Unheard, View, WayKind, WaysFile, ways_in_use},
    types::FormatError,
};
use clatra_storage::{Place, disk::Disk};

use crate::{
    Dir, Error, Problem, Storage,
    access::{Fingerprint, name_in},
    book::Missing,
    headers::all_headers,
    people::{By, NewWays, NotMade, Plan, Stored, ToTell},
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
    pub fn change(&mut self, by: By<'_>, plan: &Plan, told: &ToTell) -> Result<Stored, NotMade> {
        self.with_people(|people, desk| {
            let store = desk.store;
            let headers = |people: &_| all_headers(store, people);
            people.change(desk, by, plan, told, headers)
        })
    }

    /// Changes how this person signs in. Their other ways stay.
    ///
    /// The old way is not shut out: whoever has the file with it, from the folder
    /// or from a copy of it, still gets the keys.
    pub fn set_ways(&mut self, ways: NewWays<'_>) -> Result<Stored, NotMade> {
        self.with_people(|people, desk| people.set_ways(desk, ways))
    }

    /// The person was asked about these, which [`crate::Wait::Missing`] has named,
    /// and goes on without them.
    pub fn go_on_without(&mut self, asked: &[Missing]) -> Result<(), Error> {
        self.with_people(|people, desk| people.go_on_without(desk, asked))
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

#[cfg(test)]
mod tests {
    use clatra_core::{
        entry::EntryFile,
        identity::{Argon2Cost, Argon2Params},
    };
    use clatra_storage::testing::TestDisk;

    use super::*;
    use crate::{
        Group, Key, NobodyElseKnowsIt, Notice, Why,
        testing::{Person, Test, World, open_on, owners_key, put_file},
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
