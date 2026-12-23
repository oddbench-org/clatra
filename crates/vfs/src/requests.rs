//! Requests to be invited.
//!
//! Somebody who is to become a member makes an identity on their own device
//! and leaves its public keys in the storage folder. Anybody who can write to
//! the folder can do the same, and the provider sees every request: its keys,
//! its name and its time. So a request proves nothing about who asks. This
//! version of the program neither leaves nor answers one; `check` tells what
//! is there.

use clatra_core::slots::{Identity, Slot};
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
    /// seen them, but not every version of the configuration is in the
    /// folder, so nobody can tell. To be treated as a former member.
    Unknown,
}

impl<D: Disk, L: Disk> Storage<D, L> {
    pub(crate) fn asks(&self, member_id: &[u8; 32]) -> Asks {
        let is_member = self.config.members.iter().any(|m| m.id() == *member_id);
        // By what the folder shows, and by what this device has seen: old
        // versions of the configuration can be taken out of the folder.
        let was_member = self.former.contains_key(member_id) || self.state.has_member(member_id);
        match (is_member, was_member) {
            (true, _) => Asks::Answered,
            (false, true) => Asks::FormerMember,
            (false, false) if !self.is_history_whole => Asks::Unknown,
            (false, false) => Asks::Pending,
        }
    }

    /// The ways in which this person opens the storage now. To change one of
    /// them and keep the others, use [`Storage::change_slots`].
    pub fn own_slots(&self) -> &[Slot] {
        let id = self.me.identity.id();
        let me = self.config.members.iter().find(|m| m.id() == id);
        me.map_or(&[], |me| &me.slots)
    }

    /// The keys of this person, which open the storage without a password.
    /// Only to keep them where the platform keeps secrets, if the person
    /// asks for that.
    pub fn own_identity(&self) -> Identity {
        Identity::from_seed(&self.me.identity.seed())
    }

    /// The member id of this person.
    pub fn own_id(&self) -> [u8; 32] {
        self.me.identity.id()
    }
}

#[cfg(test)]
mod tests {
    use clatra_core::{Secret, request::Request, slots::seal_recovery_slot};
    use clatra_storage::{Store, layout};

    use super::*;
    use crate::{
        Fix, Kind,
        testing::{Person, World},
    };

    /// A request as a program that can ask would leave it.
    fn leave(world: &World, person: &Person, name: Option<&str>) -> Request {
        let request = Request::new(world.id(), &person.identity, 1, name).unwrap();
        let store = Store::new(&world.disk);
        store
            .put_request(&request.stem(), &request.encode())
            .unwrap();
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
        let strange = Request::new([9; 16], &dave.identity, 1, None).unwrap();
        let store = a.changes.store();
        store
            .put_request(&strange.stem(), &strange.encode())
            .unwrap();
        let strange = layout::request_path(&strange.stem());
        let note = "request/notes.txt";
        world.disk.create(&junk, b"junk").unwrap();
        world.disk.create(&long, &[0; 8193]).unwrap();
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
        a.changes.store().put_request(&stem, &[0x81, 0x02]).unwrap();
        // And one of this version of which only the start has arrived.
        let bob = Person::new();
        let whole = Request::new(world.id(), &bob.identity, 1, None).unwrap();
        let store = a.changes.store();
        store
            .put_request(&whole.stem(), &whole.encode()[..4000])
            .unwrap();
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
        let mut a = world.create();
        bob.add(&mut a).unwrap();
        let with_bob = layout::ConfigName::new(a.config().seq, &a.config().hash());
        a.revoke(&[bob.id()]).unwrap();
        // Two more changes, so that the device is well past it.
        a.replace_slots(|me| Ok(vec![seal_recovery_slot(&Secret::random(), me)]))
            .unwrap();
        assert_eq!(a.asks(&bob.id()), Asks::FormerMember);
        drop(a);
        // The provider withholds the version in which Bob was a member, and
        // puts his old request back.
        world.disk.remove_file(&with_bob.path()).unwrap();
        leave(&world, &bob, Some("Robert"));
        let mut a = world.open();
        // This device has seen him.
        assert_eq!(a.asks(&bob.id()), Asks::FormerMember);

        // Of somebody it has not seen it cannot tell, with a gap in the
        // history, and says so.
        leave(&world, &carol, None);
        assert_eq!(a.asks(&carol.id()), Asks::Unknown);
        let report = a.check(false).unwrap();
        let notes = report
            .findings
            .iter()
            .filter(|f| f.kind == Kind::PendingRequest);
        let details: Vec<_> = notes.map(|f| &*f.detail).collect();
        assert_eq!(details.len(), 2, "{report:?}");
        assert!(details.iter().any(|d| d.contains("may be a former member")));
        assert!(
            details
                .iter()
                .any(|d| d.contains("a former member asks again"))
        );
    }
}
