//! Access changed on two devices at the same time: reading goes on, nothing
//! that writes goes through, and nothing in the storage changes. No program
//! of this version chooses between the two.

use clatra_core::{
    config::{Config, add_member, replace_slots, rotate},
    slots::{Identity, Slot, SlotPayload, seal_recipient_slot},
    types::Secret,
};
use clatra_storage::{disk::Disk, layout, testing::TestDisk};

use crate::{
    Dir, Error, Group, Item, Key, Kind, Storage, Why, leave_request,
    testing::{Person, Test, World, put_config},
};

const MESSAGE: &str = "Access was changed on two devices at the same time. This version of the \
                       program cannot sort that out.";

fn write(s: &mut Test<'_>, dir: &Dir, name: &str, content: &[u8]) -> Item {
    let mut edit = match s.get(dir, name) {
        Ok(item) => s.edit_file(dir, &item).unwrap(),
        Err(_) => s.create_file(dir, name).unwrap(),
    };
    s.write(&mut edit, 0, content).unwrap();
    s.commit(&mut edit, 5, u64::MAX).unwrap()
}

fn read(s: &mut Test<'_>, dir: &Dir, name: &str) -> Vec<u8> {
    let item = s.get(dir, name).unwrap();
    let content = s.open_file(&item).unwrap();
    s.read(&content, 0, 100).unwrap()
}

fn recipient(me: &SlotPayload) -> Vec<Slot> {
    vec![seal_recipient_slot(&me.identity.kem.public_key(), &me.root)]
}

/// Two successors of the configuration of `s`, as two devices make them that
/// have not seen each other: both add somebody, or both start an epoch.
fn two_successors(s: &Test<'_>, new_epochs: bool) -> [Config; 2] {
    [(), ()].map(|()| match new_epochs {
        true => rotate(&s.config, &s.me, &[]).unwrap().0,
        false => {
            let someone = Identity::generate();
            let key = someone.signing.verifying_key();
            let kem = someone.kem.public_key();
            let member = clatra_core::config::Member::recipient(key, kem, &s.me.root);
            add_member(&s.config, &s.me, member).unwrap()
        }
    })
}

fn is_unsettled<T>(result: Result<T, Error>) -> bool {
    matches!(result, Err(Error::Unsettled))
}

#[test]
fn the_message_says_what_happened() {
    assert_eq!(Error::Unsettled.to_string(), MESSAGE);
}

#[test]
fn every_writing_method_is_refused_and_nothing_in_the_storage_changes() {
    for new_epochs in [false, true] {
        let (world, bob, carol, dave) = (
            World::with_push(),
            Person::new(),
            Person::new(),
            Person::new(),
        );
        let mut a = world.create();
        let root = a.root();
        drop(bob.join(&world, &mut a));
        let mut c = carol.join(&world, &mut a);
        for name in ["f", "misnamed"] {
            write(&mut a, &root, name, b"first");
        }
        a.create_dir(&root, "d", 1).unwrap();
        a.create_link(&root, "l", "f", 2).unwrap();
        write(&mut c, &root, "by carol", b"!");
        a.list(&root).unwrap();
        a.revoke(&[carol.id()]).unwrap();
        // Of the new epoch: nothing is left to encrypt again for these.
        write(&mut a, &root, "new", b"new");
        a.create_dir(&root, "empty", 1).unwrap();
        leave_request(&world.disk, &dave.identity, None, 1, None).unwrap();
        let requests = a.requests().unwrap().shown;
        let fingerprint = requests[0].request.fingerprint();

        // Everything that is prepared before the other change arrives.
        let header = layout::entry_path(root.id(), a.get(&root, "misnamed").unwrap().disk_name());
        let elsewhere = header.replace(".clh", ".CLH");
        world.disk.rename(&header, &elsewhere).unwrap();
        let report = a.check(false).unwrap();
        let misnamed = report.findings.iter().find(|f| f.kind == Kind::WrongCase);
        let misnamed = misnamed.expect("a name in another case").clone();
        let listing = a.list(&root).unwrap();
        let by_carol = listing
            .problems
            .iter()
            .find(|p| matches!(p.why, Why::FormerMember { .. }))
            .expect("signed by a former member");
        let [f, d, l, new, empty] =
            ["f", "d", "l", "new", "empty"].map(|name| a.get(&root, name).unwrap());
        let mut edit = a.edit_file(&root, &new).unwrap();
        a.write(&mut edit, 0, b"changed").unwrap();
        let mut group = Group::default();
        assert!(
            a.add_file(&mut group, &root, "grouped", b"g", 1, ())
                .unwrap()
        );

        for config in two_successors(&a, new_epochs) {
            put_config(&world, &config);
        }
        a.refresh().unwrap();
        let before = world.disk.files();
        let folders = a.changes.store().directories().unwrap().items.len();

        assert!(is_unsettled(a.create_file(&root, "x").map(drop)));
        assert!(is_unsettled(a.commit(&mut edit, 9, u64::MAX)));
        assert!(is_unsettled(a.create_dir(&root, "x", 9)));
        assert!(is_unsettled(a.create_link(&root, "x", "f", 9)));
        assert!(is_unsettled(a.rename(&root, &f, &root, "x", 9)));
        assert!(is_unsettled(a.remove(&root, &new)));
        assert!(is_unsettled(a.remove(&root, &empty)));
        for item in [&f, &d, &l] {
            assert!(is_unsettled(a.reencrypt(&root, item, u64::MAX)));
        }
        assert!(is_unsettled(a.sign_again(&root, by_carol)));
        assert!(is_unsettled(a.repair(&misnamed)));
        let mut more = Group::default();
        assert!(is_unsettled(a.add_file(&mut more, &root, "y", b"", 1, ())));
        assert!(is_unsettled(a.add_dir(&mut more, &root, "y", 1, ())));
        let not_stored = a.store_group(group);
        assert!(matches!(not_stored[..], [ref n] if matches!(n.error, Error::Unsettled)));
        let new_member = Person::new();
        assert!(is_unsettled(new_member.add(&mut a)));
        assert!(is_unsettled(a.revoke(&[bob.id()])));
        assert!(is_unsettled(a.replace_slots(|me| Ok(recipient(me)))));
        assert!(is_unsettled(a.replace_identity(|me| Ok(recipient(me)))));
        assert!(is_unsettled(a.approve(&dave.id(), &fingerprint)));
        assert!(is_unsettled(a.approve_with_care(&dave.id(), &fingerprint)));
        assert!(is_unsettled(a.discard_request(&dave.id())));
        let signer = a.who_added(&a.own_id()).unwrap().unwrap();
        assert!(is_unsettled(
            a.finish_joining(&signer, |me| Ok(recipient(me)))
        ));
        assert!(world.disk.files() == before, "epochs: {new_epochs}");
        let left = a.changes.store().directories().unwrap().items.len();
        assert_eq!(left, folders);

        // Reading goes on, on this run and on the next.
        assert_eq!(read(&mut a, &root, "f"), b"first");
        assert_eq!(read(&mut a, &root, "new"), b"new");
        a.check(true).unwrap();
        drop(a);
        let mut a = world.open();
        assert_eq!(read(&mut a, &root, "f"), b"first");
        assert!(is_unsettled(a.create_file(&root, "x").map(drop)));
        assert!(world.disk.files() == before, "epochs: {new_epochs}");
    }
}

/// The device has taken one of the two before the other arrived. It does not
/// go over to it, and it does not write on as if there were none.
#[test]
fn the_other_successor_arriving_later_changes_nothing_and_stops_writing() {
    for new_epochs in [false, true] {
        for first in [0, 1] {
            let world = World::new();
            let mut a = world.create();
            let root = a.root();
            write(&mut a, &root, "f", b"first");
            let both = two_successors(&a, new_epochs);
            put_config(&world, &both[first]);
            a.refresh().unwrap();
            assert_eq!(a.config().hash(), both[first].hash());
            write(&mut a, &root, "f", b"later");
            put_config(&world, &both[1 - first]);
            a.refresh().unwrap();
            let before = world.disk.files();
            assert_eq!(a.config().hash(), both[first].hash());
            assert!(is_unsettled(a.create_dir(&root, "d", 1)));
            assert_eq!(read(&mut a, &root, "f"), b"later");
            drop(a);
            let mut a = world.open();
            assert_eq!(a.config().hash(), both[first].hash());
            assert!(is_unsettled(a.create_dir(&root, "d", 1)));
            assert!(world.disk.files() == before);
        }
    }
}

/// Further versions made on the own side do not make the other one go away.
#[test]
fn going_on_from_one_side_does_not_settle_it() {
    let (world, bob) = (World::new(), Person::new());
    let mut a = world.create();
    let root = a.root();
    drop(bob.join(&world, &mut a));
    let [mine, other] = two_successors(&a, false);
    put_config(&world, &mine);
    a.refresh().unwrap();
    let (next, _) = rotate(&mine, &a.me, &[bob.id()]).unwrap();
    put_config(&world, &next);
    a.refresh().unwrap();
    assert_eq!(a.config().hash(), next.hash());
    put_config(&world, &other);
    a.refresh().unwrap();
    assert_eq!(a.config().hash(), next.hash());
    assert!(is_unsettled(a.create_dir(&root, "d", 1)));
}

/// A removed member can sign successors of the versions they were in. Who has
/// the removal does not listen to them, also not if a current member seems to
/// have gone on from there.
#[test]
fn removed_member_cannot_unsettle_who_has_the_removal() {
    let (world, bob, carol) = (World::new(), Person::new(), Person::new());
    let mut a = world.create();
    let root = a.root();
    let mut b = bob.join(&world, &mut a);
    let c = carol.join(&world, &mut a);
    b.refresh().unwrap();
    let with_carol = a.config().clone();
    a.revoke(&[carol.id()]).unwrap();
    b.refresh().unwrap();
    write(&mut a, &root, "f", b"after");

    let alice = a.me.identity.id();
    let (by_carol, new_root) = rotate(&with_carol, &c.me, &[alice]).unwrap();
    let bob_there = SlotPayload {
        root: Secret::from_bytes(*new_root.expose()),
        identity: Identity::from_seed(&b.me.identity.seed()),
    };
    let on_top = replace_slots(&by_carol, &bob_there, recipient(&bob_there)).unwrap();
    put_config(&world, &by_carol);
    put_config(&world, &on_top);
    for s in [&mut a, &mut b] {
        s.take_notices();
        s.refresh().unwrap();
        assert_eq!(s.config().members.len(), 2);
        assert_eq!(s.config().epoch, 1);
        assert!(s.take_notices().is_empty());
    }
    write(&mut a, &root, "f", b"goes on");
    assert_eq!(read(&mut b, &root, "f"), b"goes on");
    // Her version is named, and is no finding.
    let report = a.check(false).unwrap();
    let named: Vec<_> = report.findings.iter().filter(|f| f.is_note).collect();
    let planted = layout::ConfigName::new(by_carol.seq, &by_carol.hash()).path();
    assert!(
        matches!(named[..], [f] if f.kind == Kind::FormerConfig && f.disk_path == planted),
        "{report:#?}"
    );
    assert!(a.competing().unwrap().is_empty());
}

/// The limit of that: a device that has not got the removal cannot tell
/// the version of the removed member from that of a member, and is stopped.
/// It says so, and takes neither.
#[test]
fn removed_member_stops_who_has_not_got_the_removal() {
    let (world, carol) = (World::new(), Person::new());
    let mut a = world.create();
    let root = a.root();
    let c = carol.join(&world, &mut a);
    let local = TestDisk::new();
    let key = world.identity();
    let key = Key::Identity(&key);
    let mut offers = Storage::<_, &TestDisk>::offers(&world.disk, &key, None).unwrap();
    let mut other = Storage::accept_offer(&world.disk, &local, offers.remove(0)).unwrap();
    let with_carol = a.config().clone();
    write(&mut a, &root, "f", b"before");
    a.revoke(&[carol.id()]).unwrap();
    let alice = a.me.identity.id();
    let (by_carol, _) = rotate(&with_carol, &c.me, &[alice]).unwrap();
    put_config(&world, &by_carol);

    other.refresh().unwrap();
    assert_eq!(other.config().hash(), with_carol.hash());
    assert_eq!(read(&mut other, &root, "f"), b"before");
    assert!(is_unsettled(other.create_dir(&root, "d", 1)));
    // The device that removed her is not touched.
    a.refresh().unwrap();
    a.create_dir(&root, "d", 1).unwrap();
}

/// An interrupted change waits, and is finished when one of the two is gone.
#[test]
fn interrupted_change_waits_until_the_two_are_sorted_out() {
    use clatra_storage::{Outcome, Place, Signed, Via, testing::Fault};
    use sha2::{Digest, Sha256};

    use crate::{Notice, testing::put_file};

    let world = World::new();
    let s = world.create();
    let root = s.root();
    let entry = put_file(&s, &root, "a", b"text", 0);
    let item = s.find_item(&root, "a");
    let bytes = entry.encode();
    let place = Place {
        dir_id: *root.id(),
        name: item.disk_name(),
        current: Some(Sha256::digest(&bytes).into()),
        file_id: entry.header.file_id,
    };
    let signed = Signed {
        sealed_len: crate::write::sealed_len(),
        len: 24 + 4 + 16,
    };
    let update = s.changes.update(place, signed, Via::Journal).unwrap();
    world.disk.fail_after(0, Fault::PowerLoss);
    let pending = update.finish(&bytes, signed.len);
    assert!(matches!(pending, Err(clatra_storage::Error::Pending(_))));
    world.disk.resume();
    let [one, other] = two_successors(&s, false);
    drop(s);
    put_config(&world, &one);
    put_config(&world, &other);

    let before = world.disk.files();
    let mut s = world.open();
    assert!(s.take_notices().is_empty());
    assert!(is_unsettled(s.create_dir(&root, "d", 1)));
    let report = s.check(false).unwrap();
    assert!(report.findings.iter().any(|f| f.kind == Kind::Unfinished));
    assert!(world.disk.files() == before);
    drop(s);

    let name = layout::ConfigName::new(other.seq, &other.hash());
    world.disk.remove_file(&name.path()).unwrap();
    let mut s = world.open();
    let notices = s.take_notices();
    assert!(
        matches!(
            notices[..],
            [
                Notice::Recovered {
                    outcome: Outcome::Applied { .. },
                    ..
                },
                ..
            ]
        ),
        "{notices:?}"
    );
    s.create_dir(&root, "d", 1).unwrap();
}
