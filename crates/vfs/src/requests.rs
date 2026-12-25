//! Requests to be invited.
//!
//! Somebody who is to become a member makes an identity on their own device
//! and leaves its public keys in the storage folder. Anybody who can write to
//! the folder can do the same, and the provider sees every request: its keys,
//! its name and its time. So a request proves nothing about who asks. This
//! version of the program neither leaves nor answers one; `check` tells what
//! is there.

use clatra_core::people::{Id, Role};
use clatra_storage::disk::Disk;

use crate::Storage;

/// What a request is to this storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Asks {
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
}

#[cfg(test)]
mod tests {
    use clatra_core::people::Request;
    use clatra_storage::{Store, layout, testing::TestDisk};

    use super::*;
    use crate::{
        Fix, Key, Kind,
        testing::{Person, Test, World, open_on},
    };

    /// A request as a program that can ask would leave it.
    fn leave(world: &World, person: &Person, name: Option<&str>) -> Request {
        let request = Request::make(&person.identity, &world.id(), 1, name, None);
        let (bytes, request) = request.unwrap();
        let store = Store::new(&world.disk);
        store.put_request(&request.stem(), &bytes).unwrap();
        request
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
