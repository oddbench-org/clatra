//! Tests of what somebody is told whom an Admin has given no key, and of who is told
//! that somebody else has none.

use clatra_core::{
    entry::EntryFile,
    fingerprint::fingerprint_groups,
    people::{Id, NewEntry, PublicKeys, Role, any_change, change_closed_to},
};
use clatra_storage::{disk::Disk, layout};
use data_encoding::HEXLOWER;

use crate::{
    By, Dir, Error, Item, Kind, Wait, Why,
    book::change_file,
    check::MOST_LETTERS,
    testing::{Person, Test, World, owner_of, owners_key},
};

fn save(s: &mut Test<'_>, dir: &Dir, name: &str) -> Item {
    let edit = s.create_file(dir, name);
    let mut edit = edit.unwrap();
    s.write(&mut edit, 0, b"content").unwrap();
    s.commit(&mut edit, 5, u64::MAX).unwrap()
}

fn known(s: &Test<'_>) -> Vec<Id> {
    s.people.book().changes().keys().copied().collect()
}

/// What she signs under it is not on its way: no other device will bring the key by
/// itself.
#[test]
fn entry_under_a_key_that_was_not_given_says_who_can_give_it() {
    let (world, bob, carol, dan) = (World::new(), Person::new(), Person::new(), Person::new());
    let mut a = world.create();
    let root = a.root();
    dan.add(&mut a).unwrap();
    let mut b = bob.join(&world, &mut a);
    let mut c = carol.join(&world, &mut a);
    let owner = owners_key();
    a.set_role(By::Owner(owner.secret()), &[carol.id()], Role::Admin)
        .unwrap();
    // Somebody is removed, so that the key before it is of no use any more.
    let gone = NewEntry {
        keys: PublicKeys::of(&dan.identity).into(),
        role: Role::Nobody,
        files: Some([].into_iter().collect()),
        mark: false,
    };
    let me = world.identity();
    let others = [&owner_of(&a), &me, &carol.identity];
    let (bytes, closed) = change_closed_to(
        &bob.identity,
        &carol.identity,
        &world.id(),
        vec![gone],
        &known(&a),
        &[],
        &others,
    );
    world.leave(&bytes);
    c.refresh().unwrap();
    // What it is called on the disk is random. One with too many letters is not looked
    // for in another case, and `a` as the first one is no other name than `A`.
    let elsewhere = |disk_name: &str| format!("A{}", &disk_name[1..]);
    let is_fit = |name: &String| {
        let (_, disk_name) = c.disk_name(&root, name).unwrap();
        let elsewhere = elsewhere(&disk_name);
        let letters = elsewhere.bytes().filter(u8::is_ascii_alphabetic);
        letters.count() <= MOST_LETTERS as usize && !elsewhere.eq_ignore_ascii_case(&disk_name)
    };
    let name = (0..100).map(|n| n.to_string()).find(is_fit).unwrap();
    let item = save(&mut c, &root, &name);
    assert_eq!(item.entry.header.root, closed.hash);

    b.refresh().unwrap();
    let by_carol = Some(carol.fingerprint());
    let listing = b.list(&root).unwrap();
    assert!(listing.items.is_empty());
    let why = &listing.problems[0].why;
    assert!(
        matches!(why, Why::NoKey { by } if *by == by_carol),
        "{why:?}"
    );
    let got = b.get(&root, &name).unwrap_err();
    assert!(
        matches!(&got, Error::NoKey { by } if *by == by_carol),
        "{got:?}"
    );
    // The check has not seen what it is, so it is not over.
    let report = b.check(false).unwrap();
    let path = layout::entry_path(root.id(), item.disk_name());
    let found = report.findings.iter().find(|one| one.disk_path == path);
    let found = found.unwrap();
    assert_eq!((found.kind, found.is_note), (Kind::NewerConfig, true));
    assert_eq!(found.detail, got.to_string());
    assert!(!report.is_complete);
    // The change with a key that does not open is told once.
    let locked = report.findings.iter();
    let locked = locked.filter(|one| one.kind == Kind::RootLocked);
    assert_eq!(locked.count(), 1);
    // A change that nobody here has can still arrive.
    let mut entry = EntryFile::decode(&world.disk.read(&path, 1 << 20).unwrap()).unwrap();
    entry.header.root = [9; 32];
    world.disk.remove_file(&path).unwrap();
    world.disk.create(&path, &entry.encode()).unwrap();
    let why = &b.list(&root).unwrap().problems[0].why;
    assert!(!matches!(why, Why::NoKey { .. }), "{why:?}");
    world.disk.remove_file(&path).unwrap();
    world.disk.create(&path, &item.entry.encode()).unwrap();

    // One that says itself that it does not belong here gets no better with a key.
    let elsewhere = layout::entry_path(root.id(), &elsewhere(item.disk_name()));
    world.disk.create(&elsewhere, &item.entry.encode()).unwrap();
    let report = b.check(false).unwrap();
    let mut found = report.findings.iter();
    let found = found.find(|one| one.disk_path == elsewhere).unwrap();
    assert_eq!(found.kind, Kind::Invalid);
    world.disk.remove_file(&elsewhere).unwrap();

    // The member cannot write either, and has to ask for it.
    let Err(Error::Waits(waiting)) = b.prepare_to_write() else {
        panic!("there is no key for it");
    };
    let Wait::NoRoot { admins, closed_by } = &waiting.why else {
        panic!("{waiting:?}");
    };
    assert_eq!((admins.len(), *closed_by), (2, Some(carol.id())));
    assert_eq!(waiting.name(&carol.id()), by_carol.as_ref());
    a.refresh().unwrap();
    assert_eq!(a.root_in_use(), closed.hash);
    // Any change by another Admin.
    a.revoke(&[]).unwrap();
    assert!(b.prepare_to_write().is_ok());
    assert_eq!(b.list(&root).unwrap().items.len(), 1);
}

/// The change that never arrived can be about this very member. If somebody was removed
/// too, the key before is of no use, and nobody makes a new one by itself.
#[test]
fn whoever_is_left_out_is_told_whom_to_ask() {
    let (world, bob, carol, dan) = (World::new(), Person::new(), Person::new(), Person::new());
    let mut a = world.create();
    dan.add(&mut a).unwrap();
    let mut b = bob.join(&world, &mut a);
    carol.add(&mut a).unwrap();
    let owner = owners_key();
    a.set_role(By::Owner(owner.secret()), &[carol.id()], Role::Admin)
        .unwrap();
    let gone = NewEntry {
        keys: PublicKeys::of(&dan.identity).into(),
        role: Role::Nobody,
        files: Some([].into_iter().collect()),
        mark: false,
    };
    let names = [&known(&a)[..], &[[7; 32]]].concat();
    let me = world.identity();
    let to = [&owner_of(&a), &me, &carol.identity];
    let (bytes, _) = any_change(&carol.identity, &world.id(), vec![gone], &names, &to);
    world.leave(&bytes);
    for s in [&mut a, &mut b] {
        s.refresh().unwrap();
        let question = s.open_questions().remove(0);
        assert_eq!(question.about.left_out, [bob.fingerprint()]);
        s.answer(&question.id, true).unwrap();
    }
    let Err(Error::Waits(waiting)) = b.prepare_to_write() else {
        panic!("there is no key for it");
    };
    let Wait::NoRoot { closed_by, .. } = &waiting.why else {
        panic!("{waiting:?}");
    };
    assert_eq!(*closed_by, Some(carol.id()));
    a.prepare_to_write().unwrap();
    assert!(b.prepare_to_write().is_err());
    a.revoke(&[]).unwrap();
    b.prepare_to_write().unwrap();
}

/// `check` is what somebody runs to learn whether all is well.
#[test]
fn whoever_got_no_key_at_all_is_told_by_check() {
    let (world, bob, carol, dan) = (World::new(), Person::new(), Person::new(), Person::new());
    let mut a = world.create();
    dan.add(&mut a).unwrap();
    let erin = Person::new();
    let viewer = erin.join_as(Role::Viewer, &world, &mut a);
    let editor = bob.join(&world, &mut a);
    carol.add(&mut a).unwrap();
    let owner = owners_key();
    a.set_role(By::Owner(owner.secret()), &[carol.id()], Role::Admin)
        .unwrap();
    let gone = NewEntry {
        keys: PublicKeys::of(&dan.identity).into(),
        role: Role::Nobody,
        files: Some([].into_iter().collect()),
        mark: false,
    };
    let names = [&known(&a)[..], &[[7; 32]]].concat();
    let me = world.identity();
    let to = [&owner_of(&a), &me, &carol.identity];
    let (bytes, change) = any_change(&carol.identity, &world.id(), vec![gone], &names, &to);
    let path = world.leave(&bytes);
    let path = change_file(&path).path();
    assert_eq!(path, change_file(&change.hash).path());
    let found = |s: &mut Test<'_>| {
        let report = s.check(false).unwrap();
        assert!(report.is_complete);
        let findings = report.findings.into_iter();
        let mut findings = findings.filter(|one| one.kind == Kind::RootLocked);
        let found = findings.next().map(|one| {
            assert_eq!(one.disk_path, path);
            (one.is_note, one.detail)
        });
        assert!(findings.next().is_none());
        found
    };
    let members = [editor, viewer].map(|mut s| {
        s.refresh().unwrap();
        // It can be that they are no member any more, and that is said already.
        assert_eq!(found(&mut s), None);
        let question = s.open_questions().remove(0);
        s.answer(&question.id, true).unwrap();
        assert!(s.prepare_to_write().is_err());
        let (is_note, detail) = found(&mut s).expect("nothing says so");
        assert!(!is_note);
        for said in [
            &*fingerprint_groups(&carol.fingerprint()),
            "none for you",
            "Another Admin",
        ] {
            assert!(detail.contains(said), "{detail}");
        }
        s
    });
    // Whoever has it is told nothing, and nobody is any more once they have got it.
    a.refresh().unwrap();
    let question = a.open_questions().remove(0);
    a.answer(&question.id, true).unwrap();
    assert_eq!(found(&mut a), None);
    a.revoke(&[]).unwrap();
    for mut s in members {
        s.refresh().unwrap();
        assert_eq!(found(&mut s), None);
    }
}

/// That a disk does not give a file says nothing about whoever has made the change.
#[test]
fn nobody_is_named_because_a_file_could_not_be_read() {
    let (world, bob, dan) = (World::new(), Person::new(), Person::new());
    let mut a = world.create();
    let root = a.root();
    dan.add(&mut a).unwrap();
    let mut b = bob.join(&world, &mut a);
    // So that the key before it is of no use any more.
    a.revoke(&[dan.id()]).unwrap();
    save(&mut a, &root, "f");
    b.refresh().unwrap();
    b.get(&root, "f").unwrap();

    let file = change_file(&a.root_in_use()).path();
    let copy = format!("{}/{file}", HEXLOWER.encode(&world.id()));
    assert!(bob.local.files().iter().any(|(path, _)| *path == copy));
    let set_readable = |is_readable| {
        world.disk.set_readable(&file, is_readable);
        bob.local.set_readable(&copy, is_readable);
    };
    let open_again = |b: &mut Test<'_>| b.with_people(|people, desk| people.open_roots_again(desk));
    set_readable(false);
    open_again(&mut b);
    assert!(b.people.closed().is_none());
    let waits = b.may_write().map(drop);
    assert!(
        matches!(&waits, Err(Error::Waits(waiting)) if waiting.why == Wait::NotRead),
        "{waits:?}"
    );
    let why = &b.list(&root).unwrap().problems[0].why;
    assert!(matches!(why, Why::Io(_)), "{why:?}");
    let got = b.get(&root, "f").unwrap_err();
    assert!(matches!(got, Error::Io(_)), "{got:?}");
    // One of them is enough.
    bob.local.set_readable(&copy, true);
    open_again(&mut b);
    assert!(b.may_write().is_ok());
    set_readable(false);
    open_again(&mut b);
    set_readable(true);
    b.prepare_to_write().unwrap();
    b.get(&root, "f").unwrap();

    // Of one that has not arrived it is known why its key is not here.
    a.revoke(&[]).unwrap();
    save(&mut a, &root, "later");
    let later = change_file(&a.root_in_use()).path();
    world.disk.remove_file(&later).unwrap();
    set_readable(false);
    open_again(&mut b);
    let got = b.get(&root, "later").unwrap_err();
    assert!(matches!(got, Error::NewerConfig), "{got:?}");
}

/// Whoever comes in with the same change lacks the keys before it, which everybody can
/// see. So any Admin's device makes a new one for all, and nobody has to be asked.
#[test]
fn nobody_is_asked_for_a_key_that_is_on_its_way() {
    let (world, bob, carol, dan) = (World::new(), Person::new(), Person::new(), Person::new());
    let mut a = world.create();
    dan.add(&mut a).unwrap();
    let mut b = bob.join(&world, &mut a);
    carol.add(&mut a).unwrap();
    let owner = owners_key();
    a.set_role(By::Owner(owner.secret()), &[carol.id()], Role::Admin)
        .unwrap();
    let eve = Person::new();
    let of = |person: &Person, role, files| NewEntry {
        keys: PublicKeys::of(&person.identity).into(),
        role,
        files,
        mark: false,
    };
    let people = vec![
        of(&dan, Role::Nobody, Some([].into_iter().collect())),
        of(&eve, Role::Editor, None),
    ];
    let me = world.identity();
    let others = [&owner_of(&a), &me, &carol.identity, &eve.identity];
    let (known, id) = (known(&a), world.id());
    let (closed_to, by) = (&bob.identity, &carol.identity);
    let (bytes, _) = change_closed_to(closed_to, by, &id, people, &known, &[], &others);
    world.leave(&bytes);
    let Err(Error::Waits(waiting)) = b.prepare_to_write() else {
        panic!("there is no key for it");
    };
    let is_on_its_way = matches!(
        &waiting.why,
        Wait::NoRoot {
            closed_by: None,
            ..
        }
    );
    assert!(is_on_its_way, "{waiting:?}");
    a.refresh().unwrap();
    b.prepare_to_write().unwrap();
}

/// An Admin has removed somebody, and what they knew of has never arrived.
#[test]
fn who_cannot_open_what_is_written_now_is_told() {
    let (world, bob, carol, dan) = (World::new(), Person::new(), Person::new(), Person::new());
    let mut a = world.create();
    let mut b = bob.join(&world, &mut a);
    carol.add(&mut a).unwrap();
    dan.add(&mut a).unwrap();
    let owner = owners_key();
    a.set_role(By::Owner(owner.secret()), &[carol.id()], Role::Admin)
        .unwrap();
    b.refresh().unwrap();
    assert_eq!(b.who_cannot_read_new_files(), [[0; 20]; 0]);
    let names = [&known(&a)[..], &[[7; 32]]].concat();
    let me = world.identity();
    let to = [&owner_of(&a), &me, &bob.identity, &carol.identity];
    let (bytes, _) = any_change(&carol.identity, &world.id(), vec![], &names, &to);
    world.leave(&bytes);
    b.refresh().unwrap();
    // Nothing is written now.
    assert_eq!(b.who_cannot_read_new_files(), [[0; 20]; 0]);
    let question = b.open_questions().remove(0);
    assert_eq!(question.about.left_out, [dan.fingerprint()]);
    b.answer(&question.id, true).unwrap();
    assert_eq!(b.who_cannot_read_new_files(), [dan.fingerprint()]);
    let root = b.root();
    let item = save(&mut b, &root, "f");
    assert_eq!(item.entry.header.signer, bob.id());

    // It stays so until an Admin makes any change: the one that is missing can have
    // removed this member, so no device brings them in by itself.
    a.refresh().unwrap();
    let question = a.open_questions().remove(0);
    a.answer(&question.id, true).unwrap();
    a.refresh().unwrap();
    assert_eq!(a.who_cannot_read_new_files(), [dan.fingerprint()]);
    a.revoke(&[]).unwrap();
    assert_eq!(a.who_cannot_read_new_files(), [[0; 20]; 0]);
    b.refresh().unwrap();
    assert_eq!(b.who_cannot_read_new_files(), [[0; 20]; 0]);
}
