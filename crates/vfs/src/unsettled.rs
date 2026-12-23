//! Access changed on two devices at the same time: reading goes on, nothing
//! that writes goes through, and nothing in the storage changes. No program
//! of this version chooses between the two.

use std::{collections::BTreeSet, fs, path::Path};

use clatra_core::{
    config::{Config, add_member, replace_slots, rotate},
    memory::Acceptance,
    slots::{Identity, Slot, SlotPayload, seal_recipient_slot},
    types::Secret,
};
use clatra_storage::{disk::Disk, layout, testing::TestDisk};

use crate::{
    Dir, Error, Group, Item, Key, Kind, Problem, Storage, Why,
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

/// The names of all public methods of [`Storage`], from the source. No other
/// public function may take a `&mut Storage<`: it would be missing here.
///
/// Not seen are methods of traits, functions that are `async` or `const`,
/// those that get at a storage in another way, and files in folders below
/// `src`.
fn public_methods() -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for file in fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("src")).unwrap() {
        let path = file.unwrap().path();
        // It has methods for tests only.
        if path.is_dir() || path.ends_with("testing.rs") {
            continue;
        }
        let text = fs::read_to_string(path).unwrap();
        for block in text.split("\nimpl").skip(1) {
            let (header, rest) = block.split_once('{').unwrap();
            if !header.contains("Storage<") {
                continue;
            }
            let body = rest.split("\n}").next().unwrap();
            for method in body.split("\n    pub fn ").skip(1) {
                let end = method.find(['(', '<']).unwrap();
                found.insert(method[..end].to_string());
            }
        }
        for function in text.split("pub fn ").skip(1) {
            let signature = function.split('{').next().unwrap();
            assert!(!signature.contains("&mut Storage<"), "{signature}");
        }
    }
    found
}

/// The one test for all that writes. Every public method is called here, also
/// those that only read or change what this device remembers: a new one has to
/// be added. Only `create` is not, which makes a storage where there is none.
///
/// Each is called in one state, or in a few: a write that needs another one
/// is not noticed.
#[test]
fn every_writing_method_is_refused_and_nothing_in_the_storage_changes() {
    for new_epochs in [false, true] {
        let (world, bob, carol) = (World::with_push(), Person::new(), Person::new());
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
        // An entry from before is put back, for a human to decide about.
        let store = clatra_storage::Store::new(&world.disk);
        let old = write(&mut a, &root, "back", b"old");
        let bytes = store.read_entry(root.id(), old.disk_name()).unwrap();
        write(&mut a, &root, "back", b"later");
        store.put_entry(root.id(), old.disk_name(), &bytes).unwrap();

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
        let folders = || store.directories().unwrap().items.len();
        let folders_before = folders();
        let mut tried = BTreeSet::from(["create".to_string()]);
        let mut unchanged = |name: &str| {
            let is_same = world.disk.files() == before && folders() == folders_before;
            assert!(is_same, "{name}, epochs: {new_epochs}");
            tried.insert(name.into());
        };

        a.refresh().unwrap();
        unchanged("refresh");
        assert!(a.is_split() && !a.is_behind());
        unchanged("is_split");
        unchanged("is_behind");
        assert_eq!(a.competing().unwrap().len(), 2);
        unchanged("competing");
        a.config();
        unchanged("config");
        a.take_notices();
        unchanged("take_notices");
        a.own_slots();
        unchanged("own_slots");
        a.own_identity();
        unchanged("own_identity");
        a.own_id();
        unchanged("own_id");
        a.root();
        unchanged("root");
        let listing = a.list(&root).unwrap();
        unchanged("list");
        a.get(&root, "f").unwrap();
        unchanged("get");
        a.enter(&root, &d).unwrap();
        unchanged("enter");
        a.find_dir("d").unwrap();
        unchanged("find_dir");
        let content = a.open_file(&f).unwrap();
        unchanged("open_file");
        a.read(&content, 0, 100).unwrap();
        unchanged("read");
        let is_alarm = |p: &&Problem| matches!(p.why, Why::Alarm(_));
        let back = listing.problems.iter().find(is_alarm).expect("put back");
        a.refused(&root, back).unwrap();
        unchanged("refused");
        a.accept(&root, back, Acceptance::PossibleRollback).unwrap();
        unchanged("accept");
        a.old_entries().unwrap();
        unchanged("old_entries");
        a.can_group().unwrap();
        unchanged("can_group");
        a.kept().unwrap();
        unchanged("kept");
        a.hold_saves();
        unchanged("hold_saves");
        a.save().unwrap();
        unchanged("save");
        let mut other_edit = a.edit_file(&root, &new).unwrap();
        unchanged("edit_file");
        a.write(&mut other_edit, 0, &[1; 100_000]).unwrap();
        unchanged("write");
        a.resize(&mut other_edit, 70_000).unwrap();
        unchanged("resize");
        let report = a.check(true).unwrap();
        unchanged("check");
        let ignored = report.findings.iter().find(|f| a.ignore(f).is_ok());
        assert!(ignored.is_some(), "{report:#?}");
        unchanged("ignore");
        let report = a.check(false).unwrap();
        let ignored = report.findings.iter().find(|f| f.kind == Kind::Ignored);
        a.stop_ignoring(ignored.unwrap()).unwrap();
        unchanged("stop_ignoring");
        // On another device of the same person.
        let (local, key) = (TestDisk::new(), world.identity());
        let (key, id) = (Key::Identity(&key), world.id());
        let mut offers = Storage::<_, &TestDisk>::offers(&world.disk, &key, None).unwrap();
        unchanged("offers");
        drop(Storage::accept_offer(&world.disk, &local, offers.remove(0)).unwrap());
        unchanged("accept_offer");
        drop(Storage::open(&world.disk, &local, &id, &key).unwrap());
        unchanged("open");
        drop(Storage::open_to_look(&world.disk, &local, &id, &key).unwrap());
        unchanged("open_to_look");

        let mut refused = |name: &str, error: Option<Error>| {
            let is_refused = matches!(error, Some(Error::Unsettled));
            assert!(is_refused, "{name}, epochs: {new_epochs}: {error:?}");
            unchanged(name);
        };
        refused("create_file", a.create_file(&root, "x").err());
        refused("commit", a.commit(&mut edit, 9, u64::MAX).err());
        refused("create_dir", a.create_dir(&root, "x", 9).err());
        refused("create_link", a.create_link(&root, "x", "f", 9).err());
        refused("rename", a.rename(&root, &f, &root, "x", 9).err());
        for item in [&new, &empty] {
            refused("remove", a.remove(&root, item).err());
        }
        for item in [&f, &d, &l] {
            refused("reencrypt", a.reencrypt(&root, item, u64::MAX).err());
        }
        refused("sign_again", a.sign_again(&root, by_carol).err());
        refused("repair", a.repair(&misnamed).err());
        let mut more = Group::default();
        let added = a.add_file(&mut more, &root, "y", b"", 1, ());
        refused("add_file", added.err());
        refused("add_dir", a.add_dir(&mut more, &root, "y", 1, ()).err());
        let mut not_stored = a.store_group(group);
        assert_eq!(not_stored.len(), 1);
        refused("store_group", not_stored.pop().map(|n| n.error));
        refused("add_member", Person::new().add(&mut a).err());
        refused("revoke", a.revoke(&[bob.id()]).err());
        let changed = a.replace_slots(|me| Ok(recipient(me)));
        refused("replace_slots", changed.err());
        let changed = a.change_slots(|me, _| Ok(recipient(me)));
        refused("change_slots", changed.err());
        assert_eq!(tried, public_methods());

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
