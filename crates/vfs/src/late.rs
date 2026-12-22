//! Tests of `check` and `repair` while a sync client is still at work: what
//! is not here yet, and what it has put aside, must never be deleted.

use std::{cell::Cell, io};

use clatra_core::entry::EntryFile;
use clatra_storage::{
    disk::{Disk, Lock, NodeKind},
    layout,
    testing::{Fault, TestDisk},
};

use crate::{
    Dir, Error, Finding, Fix, Item, Key, Kind, Report, Storage, UNFINISHED,
    testing::{Person, Test, World},
    waiting::{MOST_AT_ONCE_MS, PERIOD_MS, now_ms},
};

const DAY_MS: u64 = PERIOD_MS / 30;

fn save(s: &mut Test<'_>, dir: &Dir, name: &str, content: &[u8]) -> Item {
    let mut edit = match s.get(dir, name) {
        Ok(item) => s.edit_file(dir, &item).unwrap(),
        Err(_) => s.create_file(dir, name).unwrap(),
    };
    s.write(&mut edit, 0, content).unwrap();
    s.commit(&mut edit, 5, u64::MAX).unwrap()
}

fn load(s: &mut Test<'_>, dir: &Dir, name: &str) -> Result<Vec<u8>, Error> {
    let item = s.get(dir, name)?;
    let content = s.open_file(&item)?;
    s.read(&content, 0, 1 << 20)
}

fn mkdir(s: &mut Test<'_>, dir: &Dir, name: &str) -> Dir {
    let item = s.create_dir(dir, name, 3).unwrap();
    s.enter(dir, &item).unwrap()
}

fn second<'a>(world: &'a World, local: &'a TestDisk) -> Test<'a> {
    let key = world.identity();
    let offers = Storage::<_, &TestDisk>::offers(&world.disk, &Key::Identity(&key), None);
    Storage::accept_offer(&world.disk, local, offers.unwrap().remove(0)).unwrap()
}

fn header_path(dir: &Dir, item: &Item) -> String {
    layout::entry_path(dir.id(), item.disk_name())
}

fn blocks_path(item: &Item) -> String {
    layout::blocks_path(&item.entry.header.file_id)
}

fn read(world: &World, path: &str) -> Vec<u8> {
    world.disk.read(path, 1 << 30).unwrap()
}

/// Puts a file there as a sync client does, over what is there.
fn bring(world: &World, path: &str, bytes: &[u8]) {
    let _ = world.disk.remove_file(path);
    world.disk.create(path, bytes).unwrap();
}

/// As most sync clients name the one of two versions that did not win.
fn conflicted(path: &str) -> String {
    let (stem, ext) = path.rsplit_once('.').unwrap();
    format!("{stem} (conflicted copy).{ext}")
}

/// Agrees to everything that is offered; nothing may be lost by that.
fn agree_to_all(s: &mut Test<'_>, report: &Report) {
    for finding in &report.findings {
        if finding.fix() == Fix::Consent {
            let _ = s.repair(finding);
        }
    }
}

fn at<'a>(report: &'a Report, path: &str) -> &'a Finding {
    let found = report.findings.iter().find(|f| f.disk_path == path);
    found.unwrap_or_else(|| panic!("nothing about {path}: {report:#?}"))
}

/// What is found when it has looked the same for as long as it takes.
fn check_after_waiting(s: &mut Test<'_>) -> Report {
    let start = now_ms();
    s.check_at(false, start).unwrap();
    s.check_at(false, start + MOST_AT_ONCE_MS).unwrap();
    s.check_at(false, start + PERIOD_MS).unwrap()
}

/// Blocks that no header names and that `b` has never seen one for.
fn orphan(world: &World, a: &mut Test<'_>, name: &str) -> String {
    let root = a.root();
    let file = save(a, &root, name, b"data");
    world.disk.remove_file(&header_path(&root, &file)).unwrap();
    blocks_path(&file)
}

// The blocks of a file come first.

#[test]
fn blocks_that_come_before_their_header_are_kept() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let local = TestDisk::new();
    let mut b = second(&world, &local);
    let file = save(&mut a, &root, "thesis", b"years of work");
    let path = header_path(&root, &file);
    let header = read(&world, &path);
    world.disk.remove_file(&path).unwrap();

    let report = b.check(false).unwrap();
    assert_eq!(at(&report, &blocks_path(&file)).fix(), Fix::None);
    agree_to_all(&mut b, &report);
    bring(&world, &path, &header);
    assert_eq!(load(&mut b, &root, "thesis").unwrap(), b"years of work");
}

#[test]
fn blocks_of_a_known_file_are_kept_when_its_header_is_withheld() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let file = save(&mut a, &root, "contract", b"signed");
    let path = header_path(&root, &file);
    let header = read(&world, &path);
    world.disk.remove_file(&path).unwrap();

    let report = a.check(false).unwrap();
    assert_eq!(at(&report, &blocks_path(&file)).fix(), Fix::None);
    agree_to_all(&mut a, &report);
    bring(&world, &path, &header);
    assert_eq!(load(&mut a, &root, "contract").unwrap(), b"signed");
}

/// The same mistake with the end of a file: what follows the signed blocks
/// is the newer version that another device has appended to.
#[test]
fn blocks_of_a_newer_version_are_not_cut_off() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let local = TestDisk::new();
    let mut b = second(&world, &local);
    let old = save(&mut a, &root, "log", &[1; 65_536]);
    let path = header_path(&root, &old);
    let old_header = read(&world, &path);
    b.list(&root).unwrap();
    save(&mut a, &root, "log", &[1; 200_000]);
    let new_header = read(&world, &path);
    // Only the blocks have come so far.
    bring(&world, &path, &old_header);

    let report = b.check(false).unwrap();
    assert_eq!(at(&report, &blocks_path(&old)).kind, Kind::ExtraBlocks);
    agree_to_all(&mut b, &report);
    bring(&world, &path, &new_header);
    assert_eq!(load(&mut b, &root, "log").unwrap(), [1; 200_000]);
}

/// And with a large file that another device is storing in parts right now:
/// it keeps its id when it gets its name, so its blocks would go with it.
#[test]
fn upload_of_another_device_is_kept() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let local = TestDisk::new();
    let mut b = second(&world, &local);
    let part = format!("{UNFINISHED}0011223344556677");
    let half = save(&mut a, &root, &part, b"a large file");

    let report = b.check(false).unwrap();
    agree_to_all(&mut b, &report);
    a.rename(&root, &half, &root, "film", 6).unwrap();
    assert_eq!(load(&mut a, &root, "film").unwrap(), b"a large file");
}

/// And with a new directory: the folder comes before the header.
#[test]
fn folder_that_comes_before_its_directory_is_kept() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let local = TestDisk::new();
    let mut b = second(&world, &local);
    let dir = mkdir(&mut a, &root, "trip");
    let item = a.get(&root, "trip").unwrap();
    let path = header_path(&root, &item);
    let header = read(&world, &path);
    world.disk.remove_file(&path).unwrap();

    let report = b.check(false).unwrap();
    at(&report, &layout::directory_path(dir.id()));
    agree_to_all(&mut b, &report);
    bring(&world, &path, &header);
    save(&mut a, &dir, "day 1", b"rain");
}

/// The configuration that made somebody a member can come after their files.
#[test]
fn files_of_a_member_who_is_not_known_yet_are_kept() {
    let (world, bob) = (World::new(), Person::new());
    let mut a = world.create();
    let root = a.root();
    let local = TestDisk::new();
    let mut c = second(&world, &local);
    let before = a.changes.store().configs().unwrap().items;
    let mut b = bob.join(&world, &mut a);
    let file = save(&mut b, &root, "from bob", b"hello");
    let after = a.changes.store().configs().unwrap().items;
    let new = after.iter().find(|name| !before.contains(name)).unwrap();
    let config = read(&world, &new.path());
    world.disk.remove_file(&new.path()).unwrap();

    let report = c.check(false).unwrap();
    assert_eq!(at(&report, &header_path(&root, &file)).fix(), Fix::None);
    agree_to_all(&mut c, &report);
    bring(&world, &new.path(), &config);
    c.refresh().unwrap();
    assert_eq!(load(&mut c, &root, "from bob").unwrap(), b"hello");
}

// What a sync client puts aside.

/// Two versions of `report`, the second as conflict copies beside the first.
/// Returns the file and the paths of the copies: header, blocks.
fn conflict<'a>(world: &'a World, local: &'a TestDisk) -> (Test<'a>, Test<'a>, Item, [String; 2]) {
    let mut a = world.create();
    let root = a.root();
    let mut b = second(world, local);
    let first = save(&mut a, &root, "report", b"first version");
    b.list(&root).unwrap();
    let paths = [header_path(&root, &first), blocks_path(&first)];
    let base = paths.each_ref().map(|path| read(world, path));
    save(&mut b, &root, "report", b"version of B.");
    let of_b = paths.each_ref().map(|path| read(world, path));
    for (path, bytes) in paths.iter().zip(&base) {
        bring(world, path, bytes);
    }
    let ours = save(&mut a, &root, "report", b"version of A.");
    let copies = paths.each_ref().map(|path| conflicted(path));
    for (path, bytes) in copies.iter().zip(&of_b) {
        bring(world, path, bytes);
    }
    (a, b, ours, copies)
}

#[test]
fn both_halves_of_the_other_version_are_kept() {
    let world = World::new();
    let local = TestDisk::new();
    let (mut a, _b, _, copies) = conflict(&world, &local);
    let before = copies.each_ref().map(|path| read(&world, path));
    let report = a.check(false).unwrap();
    for path in &copies {
        let found = at(&report, path);
        assert_ne!(found.kind, Kind::Foreign, "{found:?}");
        assert_eq!(found.fix(), Fix::None, "{found:?}");
        assert!(!found.detail.contains("not a file of the storage"));
    }
    agree_to_all(&mut a, &report);
    assert_eq!(copies.each_ref().map(|path| read(&world, path)), before);
}

/// The header of one device won and the blocks of the other: each version
/// has one half under its own name and one aside.
#[test]
fn halves_of_two_versions_are_kept() {
    let world = World::new();
    let local = TestDisk::new();
    let (mut a, _b, ours, copies) = conflict(&world, &local);
    let path = blocks_path(&ours);
    let (of_a, of_b) = (read(&world, &path), read(&world, &copies[1]));
    bring(&world, &path, &of_b);
    bring(&world, &copies[1], &of_a);
    let report = a.check(false).unwrap();
    for path in &copies {
        assert_ne!(at(&report, path).kind, Kind::Foreign);
        assert_eq!(at(&report, path).fix(), Fix::None);
    }
    agree_to_all(&mut a, &report);
    bring(&world, &path, &read(&world, &copies[1]));
    let root = a.root();
    assert_eq!(load(&mut a, &root, "report").unwrap(), b"version of A.");
}

/// A copy can come in parts too, and then it says nothing about itself.
#[test]
fn copy_that_has_come_only_in_part_is_kept() {
    let world = World::new();
    let local = TestDisk::new();
    let (mut a, _b, _, copies) = conflict(&world, &local);
    let whole = read(&world, &copies[0]);
    bring(&world, &copies[0], &whole[..whole.len() / 2]);
    let report = a.check(false).unwrap();
    assert_eq!(at(&report, &copies[0]).fix(), Fix::None);
    agree_to_all(&mut a, &report);
    assert!(world.disk.len(&copies[0]).is_ok());
}

/// Without a version of the configuration nobody gets past it.
#[test]
fn only_copy_of_a_configuration_is_kept() {
    let world = World::new();
    let mut a = world.create();
    Person::new().add(&mut a).unwrap();
    let names = a.changes.store().configs().unwrap().items;
    let path = names.iter().find(|name| name.seq == 0).unwrap().path();
    let copy = conflicted(&path);
    world.disk.rename(&path, &copy).unwrap();
    let report = a.check(false).unwrap();
    assert_eq!(at(&report, &copy).fix(), Fix::None);
    agree_to_all(&mut a, &report);
    assert!(world.disk.len(&copy).is_ok());
}

// What is gone.

#[test]
fn file_that_is_gone_is_told() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let file = save(&mut a, &root, "contract", b"signed");
    save(&mut a, &root, "other", b"x");
    world.disk.remove_file(&header_path(&root, &file)).unwrap();
    world.disk.remove_file(&blocks_path(&file)).unwrap();
    let report = a.check(false).unwrap();
    assert_eq!(report.findings.len(), 1, "{report:#?}");
    assert_eq!(report.findings[0].fix(), Fix::None);
}

#[test]
fn file_deleted_here_is_not_missed() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let file = save(&mut a, &root, "draft", b"x");
    a.remove(&root, &file).unwrap();
    let moved = save(&mut a, &root, "moved", b"y");
    a.rename(&root, &moved, &root, "to", 6).unwrap();
    let report = a.check(false).unwrap();
    assert!(report.findings.is_empty(), "{report:#?}");
}

/// Deleted on another device in the ordinary way: nothing to be alarmed by,
/// and a directory with all that was in it is told once.
#[test]
fn deletion_on_another_device_is_a_note() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let dir = mkdir(&mut a, &root, "old");
    let inner = save(&mut a, &dir, "in it", b"x");
    let file = save(&mut a, &root, &"long ".repeat(40), b"y");
    save(&mut a, &root, "kept", b"z");
    let local = TestDisk::new();
    let mut b = second(&world, &local);
    b.list(&root).unwrap();
    let seen = b.find_dir("old").unwrap();
    b.list(&seen).unwrap();
    a.remove(&root, &file).unwrap();
    a.remove(&dir, &inner).unwrap();
    let item = a.get(&root, "old").unwrap();
    a.remove(&root, &item).unwrap();

    let report = b.check(false).unwrap();
    assert!(report.is_complete);
    let [gone] = &report.findings[..] else {
        panic!("{report:#?}");
    };
    assert_eq!((gone.kind, gone.fix()), (Kind::Missing, Fix::None));
    assert!(gone.kind.is_note() && gone.is_certain);
    let text = &gone.detail;
    assert!(text.contains(": 1 file or link and 1 directory."), "{text}");
    // The device that has deleted them does not miss them.
    assert!(a.check(false).unwrap().findings.is_empty());
}

/// While something is not here, what looks missing may be behind it.
#[test]
fn missing_is_not_certain_while_syncing_goes_on() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let file = save(&mut a, &root, "f", b"x");
    world.disk.remove_file(&header_path(&root, &file)).unwrap();
    world.disk.create("b/.syncthing.x.tmp", b"x").unwrap();
    let report = a.check(false).unwrap();
    assert!(!at(&report, &blocks_path(&file)).is_certain);
}

/// The place is not empty, and what stands there is told as what it is.
#[test]
fn file_under_a_refused_header_is_not_missing_too() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    for name in ["f", &"long ".repeat(40)] {
        let file = save(&mut a, &root, name, b"");
        bring(&world, &header_path(&root, &file), b"junk");
    }
    let report = a.check(false).unwrap();
    let kinds: Vec<_> = report.findings.iter().map(|f| f.kind).collect();
    assert_eq!(kinds, [Kind::Invalid, Kind::Invalid], "{report:#?}");
}

// Time.

#[test]
fn unknown_blocks_are_offered_after_a_month() {
    let world = World::new();
    let mut a = world.create();
    let local = TestDisk::new();
    let mut b = second(&world, &local);
    let path = orphan(&world, &mut a, "f");
    let start = now_ms();
    for (day, left) in [(0, 30), (1, 29), (15, 15), (29, 1)] {
        let report = b.check_at(false, start + day * DAY_MS).unwrap();
        let found = at(&report, &path);
        assert_eq!(found.kind, Kind::OrphanBlocks);
        assert_eq!((found.days_left, found.fix()), (Some(left), Fix::None));
        assert!(found.may_be_late() && found.is_certain && report.is_complete);
        assert!(b.repair(found).is_err());
    }
    // Also in another run of the program.
    drop(b);
    let key = world.identity();
    let key = Key::Identity(&key);
    let mut b = Storage::<_, &TestDisk>::open(&world.disk, &local, &world.id(), &key).unwrap();
    let report = b.check_at(false, start + 30 * DAY_MS).unwrap();
    let found = at(&report, &path);
    assert_eq!((found.days_left, found.fix()), (None, Fix::Consent));
    // Still, when a human is asked.
    assert!(found.may_be_late());
    b.repair(found).unwrap();
    assert!(b.check(false).unwrap().findings.is_empty());
}

#[test]
fn blocks_that_grow_are_waited_for_anew() {
    let world = World::new();
    let mut a = world.create();
    let local = TestDisk::new();
    let mut b = second(&world, &local);
    let path = orphan(&world, &mut a, "f");
    let report = check_after_waiting(&mut b);
    let bytes = read(&world, &path);
    bring(&world, &path, &[&bytes[..], b"more"].concat());
    assert!(b.repair(at(&report, &path)).is_err());
    let report = b.check_at(false, now_ms() + PERIOD_MS + DAY_MS).unwrap();
    assert_eq!(at(&report, &path).days_left, Some(30));
}

/// What this device has deleted can have been changed on another one at the
/// same time, so its blocks are waited for as well, and then offered.
#[test]
fn blocks_of_a_file_deleted_here_are_offered_after_a_month() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let file = save(&mut a, &root, "f", b"data");
    let blocks = read(&world, &blocks_path(&file));
    a.remove(&root, &file).unwrap();
    bring(&world, &blocks_path(&file), &blocks);
    let report = a.check(false).unwrap();
    let found = at(&report, &blocks_path(&file));
    assert_eq!(
        (found.kind, found.days_left),
        (Kind::OrphanBlocks, Some(30))
    );
    let report = check_after_waiting(&mut a);
    a.repair(at(&report, &blocks_path(&file))).unwrap();
}

/// A file whose name another one has taken can have been moved, and the
/// header at its new place can be late. No listing has seen the change yet.
#[test]
fn blocks_of_a_replaced_file_are_offered_after_a_month() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let old = save(&mut a, &root, "f", b"old");
    let blocks = read(&world, &blocks_path(&old));
    let local = TestDisk::new();
    let mut b = second(&world, &local);
    b.list(&root).unwrap();
    a.remove(&root, &old).unwrap();
    save(&mut a, &root, "f", b"new");
    bring(&world, &blocks_path(&old), &blocks);
    let report = b.check(false).unwrap();
    assert_eq!(at(&report, &blocks_path(&old)).days_left, Some(30));
    let report = check_after_waiting(&mut b);
    b.repair(at(&report, &blocks_path(&old))).unwrap();
    assert_eq!(load(&mut b, &root, "f").unwrap(), b"new");
}

/// An upload that goes on is never as it was at the look before.
#[test]
fn upload_that_goes_on_is_waited_for_anew() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let local = TestDisk::new();
    let mut b = second(&world, &local);
    let part = format!("{UNFINISHED}0011223344556677");
    let half = save(&mut a, &root, &part, &[1; 65_536]);
    let path = header_path(&root, &half);
    let report = check_after_waiting(&mut b);
    assert_eq!(at(&report, &path).fix(), Fix::Consent);
    // The next blocks are here, their header is not.
    let bytes = read(&world, &blocks_path(&half));
    bring(&world, &blocks_path(&half), &[&bytes[..], b"more"].concat());
    assert!(b.repair(at(&report, &path)).is_err());
    let report = b.check_at(false, now_ms() + PERIOD_MS + DAY_MS).unwrap();
    assert_eq!(at(&report, &path).days_left, Some(30));
}

/// If what is signed is not there, the end is not left over from it either.
#[test]
fn end_of_another_version_is_never_cut_off() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let old = save(&mut a, &root, "log", &[1; 65_536]);
    let path = header_path(&root, &old);
    let header = read(&world, &path);
    save(&mut a, &root, "log", &[2; 200_000]);
    let blocks = read(&world, &blocks_path(&old));
    bring(&world, &path, &header);
    let local = TestDisk::new();
    let mut b = second(&world, &local);
    let report = check_after_waiting(&mut b);
    let tail = at(&report, &blocks_path(&old));
    assert_eq!(tail.fix(), Fix::Consent);
    assert!(b.repair(tail).is_err());
    let report = b.check(true).unwrap();
    let tails = report
        .findings
        .iter()
        .filter(|f| f.kind == Kind::ExtraBlocks);
    assert!(
        tails
            .into_iter()
            .all(|f| f.fix() == Fix::None && !f.may_be_late())
    );
    assert_eq!(read(&world, &blocks_path(&old)), blocks);
}

/// The folder of a directory this device knows is never offered.
#[test]
fn folder_of_a_known_directory_is_missing_its_entry() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let dir = mkdir(&mut a, &root, "trip");
    let item = a.get(&root, "trip").unwrap();
    world.disk.remove_file(&header_path(&root, &item)).unwrap();
    let report = check_after_waiting(&mut a);
    let [found] = &report.findings[..] else {
        panic!("{report:#?}");
    };
    assert_eq!(found.disk_path, layout::directory_path(dir.id()));
    assert_eq!((found.kind, found.fix()), (Kind::HeaderMissing, Fix::None));
}

#[test]
fn check_writes_only_what_it_waits_for() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    save(&mut a, &root, "f", b"data");
    let local = TestDisk::new();
    let mut b = second(&world, &local);
    let dir = crate::state::State::<&TestDisk>::dir(root.id());
    let names = || {
        let names = local.list(&dir).unwrap().into_iter().map(|(name, _)| name);
        let mut names: Vec<_> = names.filter(|name| name != "lock").collect();
        names.sort();
        names
    };
    let state = format!("{dir}/state.log");
    let before = (names(), local.read(&state, 1 << 20).unwrap());
    b.check(true).unwrap();
    assert_eq!((names(), local.read(&state, 1 << 20).unwrap()), before);
    let path = orphan(&world, &mut a, "g");
    let shared = world.disk.list("b").unwrap();
    b.check(true).unwrap();
    assert!(names().contains(&"waiting.log".to_string()));
    assert_eq!(local.read(&state, 1 << 20).unwrap(), before.1);
    assert_eq!(world.disk.list("b").unwrap(), shared);

    // The disk is full: the check says what it has found all the same.
    local.fail_after(0, Fault::Once);
    let report = b.check_at(false, now_ms() + DAY_MS).unwrap();
    local.resume();
    let found = at(&report, &path);
    assert!(found.detail.contains("could not be written down"));
    assert_eq!(found.fix(), Fix::None);
}

// More of what a sync client puts aside.

#[test]
fn copies_say_what_they_are() {
    let world = World::new();
    let local = TestDisk::new();
    let (mut a, _b, ours, copies) = conflict(&world, &local);
    let report = a.check(false).unwrap();
    let header = at(&report, &copies[0]);
    assert_eq!(header.kind, Kind::ConflictCopy);
    assert_eq!(header.path.as_deref(), Some("report"));
    let text = &header.detail;
    assert!(text.starts_with("another version of this entry"), "{text}");
    assert!(text.contains(&format!("its content is in {}", copies[1])));
    let text = &at(&report, &copies[1]).detail;
    assert_eq!(
        *text,
        format!("the content of the version in {}", copies[0])
    );

    // Each half of ours is under the other name.
    let path = blocks_path(&ours);
    let (of_a, of_b) = (read(&world, &path), read(&world, &copies[1]));
    bring(&world, &path, &of_b);
    bring(&world, &copies[1], &of_a);
    let report = a.check(false).unwrap();
    let text = &at(&report, &copies[0]).detail;
    assert!(
        text.ends_with(&format!("its content is in {path}")),
        "{text}"
    );
    let text = &at(&report, &copies[1]).detail;
    assert!(text.starts_with("the content that the entry"), "{text}");

    // Without its header, which is late or lost.
    bring(&world, &path, &of_a);
    bring(&world, &copies[1], &of_b);
    world.disk.remove_file(&copies[0]).unwrap();
    let report = check_after_waiting(&mut a);
    let blocks = at(&report, &copies[1]);
    assert_eq!((blocks.kind, blocks.fix()), (Kind::ConflictCopy, Fix::None));
    assert!(blocks.detail.contains("whose header is not here"));
}

/// The names that other sync clients give.
#[test]
fn copies_are_known_whatever_is_added_to_the_name() {
    let world = World::new();
    let local = TestDisk::new();
    let (mut a, _b, _, copies) = conflict(&world, &local);
    for (add, end) in [
        (".sync-conflict-20261222-101112-ABCDEFG", ""),
        ("-DESKTOP-7", ""),
        (" (1)", ""),
        (" 2", ""),
        ("_conflict-20261222", ""),
        ("", ".orig"),
    ] {
        let renamed = copies.each_ref().map(|path| {
            let (stem, ext) = path.rsplit_once('.').unwrap();
            let stem = stem.replace(" (conflicted copy)", add);
            format!("{stem}.{ext}{end}")
        });
        for (from, to) in copies.iter().zip(&renamed) {
            world.disk.rename(from, to).unwrap();
        }
        let report = a.check(false).unwrap();
        for path in &renamed {
            assert_eq!(at(&report, path).kind, Kind::ConflictCopy, "{path}");
        }
        assert_eq!(at(&report, &renamed[0]).path.as_deref(), Some("report"));
        for (from, to) in copies.iter().zip(&renamed) {
            world.disk.rename(to, from).unwrap();
        }
    }
}

/// Of what is there twice, one can go, but not at once: what is in place now
/// may be about to be replaced.
#[test]
fn exact_copies_are_offered_after_a_month() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let file = save(&mut a, &root, "f", &[7; 70_000]);
    let config = a.changes.store().configs().unwrap().items[0].path();
    let paths = [header_path(&root, &file), blocks_path(&file), config];
    let copies = paths.each_ref().map(|path| conflicted(path));
    for (path, copy) in paths.iter().zip(&copies) {
        bring(&world, copy, &read(&world, path));
    }
    let report = a.check(false).unwrap();
    assert!(report.findings.iter().all(|f| f.days_left == Some(30)));
    let report = check_after_waiting(&mut a);
    for (path, copy) in paths.iter().zip(&copies) {
        let found = at(&report, copy);
        assert_eq!(
            (found.kind, found.fix()),
            (Kind::ConflictCopy, Fix::Consent)
        );
        assert!(found.detail.contains(&format!("the same as {path}")));
    }
    // The last one of the two is never taken.
    let blocks = read(&world, &paths[1]);
    world.disk.remove_file(&paths[1]).unwrap();
    assert!(a.repair(at(&report, &copies[1])).is_err());
    bring(&world, &paths[1], &blocks);
    agree_to_all(&mut a, &report);
    assert!(a.check(true).unwrap().findings.is_empty());
}

/// Written aside by this program and never put in place: with an append it
/// is all that says what the new blocks are.
#[test]
fn interrupted_write_is_kept_if_only_it_fits_the_blocks() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let old = save(&mut a, &root, "log", &[1; 65_536]);
    let path = header_path(&root, &old);
    let first = read(&world, &path);
    save(&mut a, &root, "log", &[1; 200_000]);
    let second = read(&world, &path);
    let (folder, _) = path.rsplit_once('/').unwrap();
    let tmp = format!("{folder}/0123456789abcdef.tmp");
    bring(&world, &path, &first);
    bring(&world, &tmp, &second);
    let local = TestDisk::new();
    let mut b = self::second(&world, &local);
    let report = check_after_waiting(&mut b);
    let found = at(&report, &tmp);
    assert_eq!((found.kind, found.fix()), (Kind::Tmp, Fix::None));
    assert!(found.detail.contains("its content is in"));

    // What a later write has gone past is only in the way.
    bring(&world, &path, &second);
    bring(&world, &tmp, &first);
    let report = check_after_waiting(&mut b);
    let found = at(&report, &tmp);
    assert_eq!((found.kind, found.fix()), (Kind::Tmp, Fix::Consent));
    b.repair(found).unwrap();
    assert!(b.check(true).unwrap().findings.is_empty());
}

/// The same directory made on two devices: the one that did not win still
/// has all its files.
#[test]
fn directory_put_aside_is_told_with_its_folder() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let local = TestDisk::new();
    let mut b = second(&world, &local);
    let of_b = mkdir(&mut b, &root, "trip");
    let item = b.get(&root, "trip").unwrap();
    let path = header_path(&root, &item);
    let header = read(&world, &path);
    world.disk.remove_file(&path).unwrap();
    mkdir(&mut a, &root, "trip");
    bring(&world, &conflicted(&path), &header);
    for is_empty in [true, false] {
        if !is_empty {
            save(&mut b, &of_b, "day 1", b"rain");
        }
        let report = check_after_waiting(&mut a);
        let found = at(&report, &conflicted(&path));
        assert_eq!(found.kind, Kind::ConflictCopy);
        assert_eq!(found.path.as_deref(), Some("trip"));
        let folder = layout::directory_path(of_b.id());
        assert!(found.detail.contains(&folder), "{}", found.detail);
        assert!(report.findings.iter().all(|f| f.fix() == Fix::None));
    }
}

/// What a member wrote before the access was taken away is a version too.
#[test]
fn copy_signed_by_a_former_member_is_kept() {
    let (world, bob) = (World::new(), Person::new());
    let mut a = world.create();
    let root = a.root();
    let mut b = bob.join(&world, &mut a);
    let file = save(&mut b, &root, "report", b"by bob");
    let path = header_path(&root, &file);
    let of_b = read(&world, &path);
    a.list(&root).unwrap();
    save(&mut a, &root, "report", b"by the owner");
    bring(&world, &conflicted(&path), &of_b);
    a.revoke(&[bob.id()]).unwrap();
    let report = check_after_waiting(&mut a);
    let found = at(&report, &conflicted(&path));
    assert_eq!((found.kind, found.fix()), (Kind::ConflictCopy, Fix::None));
    assert_eq!(found.path.as_deref(), Some("report"));
}

// What an independent review has found.

/// Two versions made at once: their paths, and header and blocks of each.
/// The version of `b` is in place afterwards.
fn two_versions(
    world: &World,
    a: &mut Test<'_>,
    b: &mut Test<'_>,
) -> ([String; 2], [Vec<u8>; 2], [Vec<u8>; 2]) {
    let root = a.root();
    let first = save(a, &root, "report", b"first version");
    b.list(&root).unwrap();
    let paths = [header_path(&root, &first), blocks_path(&first)];
    let base = paths.each_ref().map(|path| read(world, path));
    save(a, &root, "report", b"version of A.");
    let of_a = paths.each_ref().map(|path| read(world, path));
    for (path, bytes) in paths.iter().zip(&base) {
        bring(world, path, bytes);
    }
    save(b, &root, "report", b"version of B.");
    let of_b = paths.each_ref().map(|path| read(world, path));
    (paths, of_a, of_b)
}

/// The copies of the version that did not win come first. Until the winner
/// is here they are the same as what is in place, and then the only ones.
#[test]
fn exact_copy_is_kept_while_the_winner_is_on_its_way() {
    for header_comes_first in [false, true] {
        let world = World::new();
        let mut a = world.create();
        let (lb, lc) = (TestDisk::new(), TestDisk::new());
        let mut b = second(&world, &lb);
        let (paths, of_a, of_b) = two_versions(&world, &mut a, &mut b);
        let mut c = second(&world, &lc);
        c.list(&c.root()).unwrap();
        let copies = paths.each_ref().map(|path| conflicted(path));
        for (path, bytes) in copies.iter().zip(&of_b) {
            bring(&world, path, bytes);
        }
        if header_comes_first {
            bring(&world, &paths[0], &of_a[0]);
        }
        let report = c.check(false).unwrap();
        agree_to_all(&mut c, &report);
        for (path, bytes) in paths.iter().zip(&of_a) {
            bring(&world, path, bytes);
        }
        for (path, bytes) in copies.iter().zip(&of_b) {
            assert!(read(&world, path) == *bytes, "{path}");
        }
    }
}

fn append(s: &mut Test<'_>, dir: &Dir, name: &str, at: u64, content: &[u8]) -> Item {
    let item = s.get(dir, name).unwrap();
    let mut edit = s.edit_file(dir, &item).unwrap();
    s.write(&mut edit, at, content).unwrap();
    s.commit(&mut edit, 6, u64::MAX).unwrap()
}

/// A header beside the entry says whose the end is, or one that an
/// interrupted write has left.
#[test]
fn end_that_another_header_signs_is_never_cut_off() {
    for name in ["conflicted", "0123456789abcdef.tmp"] {
        let world = World::new();
        let mut a = world.create();
        let root = a.root();
        let old = save(&mut a, &root, "log", &[1; 65_536]);
        let path = header_path(&root, &old);
        let first = read(&world, &path);
        append(&mut a, &root, "log", 65_536, &[1; 134_464]);
        let newer = read(&world, &path);
        let (folder, _) = path.rsplit_once('/').unwrap();
        let aside = match name {
            "conflicted" => conflicted(&path),
            name => format!("{folder}/{name}"),
        };
        bring(&world, &path, &first);
        let blocks = read(&world, &blocks_path(&old));
        let local = TestDisk::new();
        let mut b = second(&world, &local);
        // It can also come after the look.
        let before = check_after_waiting(&mut b);
        let tail = at(&before, &blocks_path(&old));
        assert_eq!(tail.fix(), Fix::Consent);
        bring(&world, &aside, &newer);
        assert!(b.repair(tail).is_err());

        let report = check_after_waiting(&mut b);
        let tail = at(&report, &blocks_path(&old));
        assert_eq!((tail.kind, tail.fix()), (Kind::ExtraBlocks, Fix::None));
        assert!(tail.detail.contains(&aside), "{}", tail.detail);
        agree_to_all(&mut b, &report);
        assert!(read(&world, &blocks_path(&old)) == blocks);
    }
}

/// What stands for a file that the sync client has not downloaded, in every
/// place and for however long.
#[test]
fn placeholders_are_on_their_way_for_good() {
    for form in ["icloud", "nextcloud", "owncloud", "cloud", "rsls"] {
        let world = World::new();
        let mut a = world.create();
        let root = a.root();
        let file = save(&mut a, &root, "thesis", b"years of work");
        let config = a.changes.store().configs().unwrap().items[0].path();
        Person::new().add(&mut a).unwrap();
        world.disk.create_dir("request").unwrap();
        let request = layout::request_path(&"ab".repeat(16));
        world.disk.create(&request, b"x").unwrap();
        let mut stand_ins = Vec::new();
        for path in [
            header_path(&root, &file),
            config,
            blocks_path(&file),
            request,
        ] {
            let (folder, name) = path.rsplit_once('/').unwrap();
            let name = match form {
                "icloud" => format!(".{name}.icloud"),
                form => format!("{name}.{form}"),
            };
            world.disk.remove_file(&path).unwrap();
            let path = format!("{folder}/{name}");
            world.disk.create(&path, b"not downloaded").unwrap();
            stand_ins.push(path);
        }
        let report = check_after_waiting(&mut a);
        assert!(!report.is_complete);
        for path in &stand_ins {
            let found = at(&report, path);
            assert_eq!((found.kind, found.fix()), (Kind::InTransit, Fix::None));
            assert!(found.detail.contains("not downloaded"));
        }
        agree_to_all(&mut a, &report);
        for path in &stand_ins {
            assert_eq!(read(&world, path), b"not downloaded");
        }
    }
}

/// A folder that a sync client has doubled holds a part of the files, and is
/// not looked into: nothing is certain while it is there.
#[test]
fn nothing_is_certain_beside_a_doubled_folder() {
    let of = |folder: String| (folder.clone(), format!("{folder} 2"));
    for level in ["the folder of a directory", "first letters", "top"] {
        let world = World::new();
        let mut a = world.create();
        let root = a.root();
        let dir = mkdir(&mut a, &root, "trip");
        save(&mut a, &dir, "day 1", b"rain");
        let file = save(&mut a, &dir, "day 2", b"sun");
        let path = header_path(&dir, &file);
        let folder = layout::directory_path(dir.id());
        let (from, to) = match level {
            "top" => of("d".into()),
            "first letters" => of(folder.rsplit_once('/').unwrap().0.into()),
            _ => of(folder),
        };
        let moved = path.replacen(&from, &to, 1);
        for (end, _) in moved.match_indices('/') {
            let _ = world.disk.create_dir(&moved[..end]);
        }
        world.disk.rename(&path, &moved).unwrap();
        let local = TestDisk::new();
        let mut b = second(&world, &local);
        let report = check_after_waiting(&mut b);
        let found = at(&report, &to);
        assert_eq!((found.kind, found.fix()), (Kind::ConflictCopy, Fix::None));
        assert!(!report.is_complete, "{level}");
        assert!(report.findings.iter().all(|f| f.kind != Kind::Foreign));
        assert_eq!(at(&report, &blocks_path(&file)).fix(), Fix::None);
        agree_to_all(&mut b, &report);
        world.disk.rename(&moved, &path).unwrap();
        assert_eq!(load(&mut a, &dir, "day 2").unwrap(), b"sun");
    }
}

/// It can also be doubled between the look and the consent.
#[test]
fn blocks_are_kept_when_a_folder_is_doubled_after_the_look() {
    let world = World::new();
    let mut a = world.create();
    let local = TestDisk::new();
    let mut b = second(&world, &local);
    let path = orphan(&world, &mut a, "f");
    let report = check_after_waiting(&mut b);
    world.disk.create_dir("d 2").unwrap();
    world.disk.create_dir("d 2/ab").unwrap();
    assert!(b.repair(at(&report, &path)).is_err());
    world.disk.len(&path).unwrap();
}

/// Bob's program has not followed the revocation, or he does not care.
#[test]
fn copy_signed_after_a_revocation_is_not_called_that_of_a_member() {
    let (world, bob) = (World::new(), Person::new());
    let mut a = world.create();
    let root = a.root();
    save(&mut a, &root, "report", b"by the owner");
    let mut b = bob.join(&world, &mut a);
    let item = b.get(&root, "report").unwrap();
    let paths = [header_path(&root, &item), blocks_path(&item)];
    a.revoke(&[bob.id()]).unwrap();
    let good = paths.each_ref().map(|path| read(&world, path));
    save(&mut b, &root, "report", b"forged by bob");
    for (path, good) in paths.iter().zip(&good) {
        let bad = read(&world, path);
        bring(&world, path, good);
        bring(&world, &conflicted(path), &bad);
    }
    let report = a.check(false).unwrap();
    let found = at(&report, &conflicted(&paths[0]));
    assert_eq!(found.kind, Kind::ConflictCopy);
    let text = &found.detail;
    assert!(text.contains("a former member has signed"), "{text}");
    assert!(!text.contains(" a member has signed"), "{text}");
}

/// Somebody takes a file away and leaves a header that names it, under any
/// name. Nobody has signed it, so the file is as missing as without it.
#[test]
fn unsigned_header_does_not_hide_what_is_missing() {
    for (name, has_blocks) in [("note.clh", false), ("note.clh", true), ("A", false)] {
        let world = World::new();
        let mut a = world.create();
        let root = a.root();
        let file = save(&mut a, &root, "contract", b"signed");
        save(&mut a, &root, "other", b"x");
        let path = header_path(&root, &file);
        let mut entry = EntryFile::decode(&read(&world, &path)).unwrap();
        entry.signature[0] ^= 1;
        world.disk.remove_file(&path).unwrap();
        if !has_blocks {
            world.disk.remove_file(&blocks_path(&file)).unwrap();
        }
        let (folder, _) = path.rsplit_once('/').unwrap();
        let forged = match name {
            "A" => layout::entry_path(root.id(), &"A".repeat(40)),
            name => format!("{folder}/{name}"),
        };
        bring(&world, &forged, &entry.encode());
        let report = check_after_waiting(&mut a);
        let kind = match has_blocks {
            true => Kind::HeaderMissing,
            false => Kind::Missing,
        };
        let found = report.findings.iter().find(|f| f.kind == kind);
        let found = found.unwrap_or_else(|| panic!("{name}: {report:#?}"));
        if has_blocks {
            assert!(found.detail.contains(&forged), "{}", found.detail);
        }
        // To agree to what is offered does not silence it either.
        agree_to_all(&mut a, &report);
        let report = a.check(false).unwrap();
        assert!(report.findings.iter().any(|f| f.kind == kind), "{name}");
    }
}

/// The current version is gone, and an older one lies aside: that is not what
/// two devices leave that write at once.
#[test]
fn old_version_put_aside_is_told_as_one() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let file = save(&mut a, &root, "contract", b"signed 1");
    let paths = [header_path(&root, &file), blocks_path(&file)];
    let old = paths.each_ref().map(|path| read(&world, path));
    save(&mut a, &root, "contract", b"signed 2");
    world.disk.remove_file(&paths[0]).unwrap();
    bring(&world, &paths[1], &old[1]);
    bring(&world, &conflicted(&paths[0]), &old[0]);
    let report = a.check(false).unwrap();
    let text = &at(&report, &conflicted(&paths[0])).detail;
    assert!(text.starts_with("an old version of an entry"), "{text}");
    assert!(text.contains("this device has seen version 2"), "{text}");
    let missing = at(&report, &paths[1]);
    assert_eq!(missing.kind, Kind::HeaderMissing);
    assert!(missing.detail.contains(&conflicted(&paths[0])));
}

/// The other way out of a conflict: what was in the folder is deleted, and
/// its blocks are left over. Nothing is missing by that.
#[test]
fn nothing_is_missing_after_a_version_was_rejected() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let local = TestDisk::new();
    let mut b = second(&world, &local);
    let (paths, of_a, of_b) = two_versions(&world, &mut a, &mut b);
    for (path, bytes) in paths.iter().zip(&of_a) {
        bring(&world, path, bytes);
    }
    let report = b.check(false).unwrap();
    b.repair(at(&report, &paths[0])).unwrap();
    let report = check_after_waiting(&mut b);
    let [left] = &report.findings[..] else {
        panic!("{report:#?}");
    };
    assert_eq!((left.kind, left.fix()), (Kind::OrphanBlocks, Fix::Consent));
    b.repair(left).unwrap();
    assert!(b.check(false).unwrap().findings.is_empty());
    // The version this device knows comes back without an alarm.
    for (path, bytes) in paths.iter().zip(&of_b) {
        bring(&world, path, bytes);
    }
    assert_eq!(load(&mut b, &root, "report").unwrap(), b"version of B.");
    assert!(b.check(true).unwrap().findings.is_empty());
    // And if it is changed and then withheld, that is told as usual.
    save(&mut b, &root, "report", b"a newer one");
    world.disk.remove_file(&paths[0]).unwrap();
    let report = b.check(false).unwrap();
    assert_eq!(at(&report, &paths[1]).kind, Kind::HeaderMissing);
}

/// What was rejected is over once the version this device knows is in place
/// again, whoever saw it there: if it is taken away then, that is told.
#[test]
fn rejection_ends_when_the_known_version_is_back() {
    for what in ["list", "get", "check"] {
        for has_blocks in [true, false] {
            let world = World::new();
            let mut a = world.create();
            let root = a.root();
            let local = TestDisk::new();
            let mut b = second(&world, &local);
            let (paths, of_a, of_b) = two_versions(&world, &mut a, &mut b);
            let key = world.identity();
            // It can happen more than once.
            for round in 0..3 {
                for (path, bytes) in paths.iter().zip(&of_a) {
                    bring(&world, path, bytes);
                }
                let report = b.check(false).unwrap();
                b.repair(at(&report, &paths[0])).unwrap();
                let report = b.check(false).unwrap();
                let kinds: Vec<_> = report.findings.iter().map(|f| f.kind).collect();
                assert_eq!(kinds, [Kind::OrphanBlocks], "{what}, round {round}");
                for (path, bytes) in paths.iter().zip(&of_b) {
                    bring(&world, path, bytes);
                }
                match what {
                    "list" => drop(b.list(&root).unwrap()),
                    "get" => drop(b.get(&root, "report").unwrap()),
                    _ => assert!(b.check(false).unwrap().findings.is_empty()),
                }
                // Another run of the program.
                drop(b);
                let key = Key::Identity(&key);
                b = Storage::<_, &TestDisk>::open(&world.disk, &local, &world.id(), &key).unwrap();
                world.disk.remove_file(&paths[0]).unwrap();
                if !has_blocks {
                    world.disk.remove_file(&paths[1]).unwrap();
                }
                let kind = match has_blocks {
                    true => Kind::HeaderMissing,
                    false => Kind::Missing,
                };
                let report = check_after_waiting(&mut b);
                let kinds: Vec<_> = report.findings.iter().map(|f| f.kind).collect();
                assert_eq!(kinds, [kind], "{what}, round {round}");
            }
        }
    }
}

/// Another device has stored the whole file and given it its name; the
/// deletion of the old name is still on its way.
#[test]
fn upload_that_has_got_its_name_keeps_its_content() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let local = TestDisk::new();
    let mut b = second(&world, &local);
    let part = format!("{UNFINISHED}0011223344556677");
    let half = save(&mut a, &root, &part, b"a large file");
    let path = header_path(&root, &half);
    let old = read(&world, &path);
    let before = check_after_waiting(&mut b);
    assert_eq!(at(&before, &path).fix(), Fix::Consent);
    a.rename(&root, &half, &root, "film", 6).unwrap();
    bring(&world, &path, &old);
    assert!(b.repair(at(&before, &path)).is_err());
    let report = check_after_waiting(&mut b);
    agree_to_all(&mut b, &report);
    assert_eq!(load(&mut a, &root, "film").unwrap(), b"a large file");
}

/// Renames, moves, replacements and deletions on another device: only what
/// was deleted there is told, and as a note.
#[test]
fn daily_work_elsewhere_is_at_most_a_note() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let local = TestDisk::new();
    let mut b = second(&world, &local);
    let from = mkdir(&mut a, &root, "from");
    let to = mkdir(&mut a, &root, "to");
    let long = "long ".repeat(40);
    for name in ["f", "g", "h", &long] {
        save(&mut a, &root, name, b"x");
    }
    save(&mut a, &from, "inner", b"y");
    for (dir, name, to, new_name) in [
        (&root, "f", &root, "f2"),
        (&root, &*long, &to, &*long),
        (&from, "inner", &to, "inner"),
        (&root, "from", &to, "from"),
    ] {
        let item = b.get(dir, name).unwrap();
        b.rename(dir, &item, to, new_name, 9).unwrap();
    }
    assert!(a.check(false).unwrap().findings.is_empty());
    let item = b.get(&root, "g").unwrap();
    b.rename(&root, &item, &root, "h", 9).unwrap();
    let item = b.get(&root, "h").unwrap();
    b.remove(&root, &item).unwrap();
    save(&mut b, &root, "h", b"new one");
    for is_listed in [false, true] {
        if is_listed {
            a.list(&root).unwrap();
        }
        let report = a.check(false).unwrap();
        let kinds: Vec<_> = report.findings.iter().map(|f| f.kind).collect();
        assert_eq!(kinds, [Kind::Missing], "{report:#?}");
    }
}

/// Every header and all blocks are written anew: to this device and to
/// another one nothing is missing.
#[test]
fn nothing_is_missing_after_a_revocation() {
    let (world, bob) = (World::new(), Person::new());
    let mut a = world.create();
    let root = a.root();
    let local = TestDisk::new();
    let mut c = second(&world, &local);
    let mut b = bob.join(&world, &mut a);
    save(&mut a, &root, "mine", b"1");
    save(&mut b, &root, "of bob", b"2");
    a.list(&root).unwrap();
    c.refresh().unwrap();
    c.list(&root).unwrap();
    a.revoke(&[bob.id()]).unwrap();
    a.sign_known_again().unwrap();
    for item in a.list(&root).unwrap().items {
        a.reencrypt(&root, &item, u64::MAX).unwrap();
    }
    c.refresh().unwrap();
    for s in [&mut a, &mut c] {
        let report = s.check(true).unwrap();
        assert!(report.findings.is_empty(), "{report:#?}");
    }
}

/// What was written in the other branch is told as that.
#[test]
fn nothing_is_missing_in_a_fork() {
    let (world, bob, carol) = (World::new(), Person::new(), Person::new());
    let mut a = world.create();
    let root = a.root();
    carol.add(&mut a).unwrap();
    let mut b = bob.join(&world, &mut a);
    save(&mut a, &root, "before", b"0");
    b.list(&root).unwrap();
    // Two versions of the configuration at once.
    let configs = || {
        let paths = files(&world).into_iter();
        let configs = paths.filter(|(path, _)| path.starts_with("config/"));
        configs.collect::<std::collections::BTreeMap<_, _>>()
    };
    let base = configs();
    // If both only added somebody, the hashes would decide which one wins.
    // Nobody but a human decides about a removal.
    a.revoke(&[carol.id()]).unwrap();
    let mut of_a = configs();
    of_a.retain(|path, _| !base.contains_key(path));
    for path in of_a.keys() {
        world.disk.remove_file(path).unwrap();
    }
    Person::new().add(&mut b).unwrap();
    save(&mut b, &root, "by bob", b"1");
    for (path, bytes) in &of_a {
        bring(&world, path, bytes);
    }
    save(&mut a, &root, "by the owner", b"2");
    let _ = a.refresh();
    let _ = b.refresh();
    let fork = b.fork().unwrap();
    let other = (0..fork.branches.len()).find(|i| Some(*i) != fork.own);
    let check = |s: &mut Test<'_>| {
        let report = check_after_waiting(s);
        let is_missing = |f: &&Finding| [Kind::Missing, Kind::HeaderMissing].contains(&f.kind);
        assert!(
            !report.findings.iter().any(|f| is_missing(&f)),
            "{report:#?}"
        );
        assert!(report.findings.iter().all(|f| f.fix() == Fix::None));
    };
    check(&mut a);
    check(&mut b);
    b.choose_branch(other.unwrap()).unwrap();
    check(&mut b);
}

/// Where names in another case are one, a file can look like a copy of
/// itself: a letter that is no ASCII is folded to one that is.
#[test]
fn file_is_not_its_own_copy() {
    let world = World::ignoring_case();
    let mut a = world.create();
    let root = a.root();
    let mut names = (0..).map(|n| format!("{n} {}", "long ".repeat(40)));
    let (path, other) = loop {
        let file = save(&mut a, &root, &names.next().unwrap(), b"");
        let path = header_path(&root, &file);
        let (folder, name) = path.rsplit_once('/').unwrap();
        if name.contains('k') {
            let name = name.replacen('k', "\u{212a}", 1);
            break (path.clone(), format!("{folder}/{name}"));
        }
    };
    let bytes = read(&world, &path);
    world.disk.remove_file(&path).unwrap();
    world.disk.create(&other, &bytes).unwrap();
    let report = check_after_waiting(&mut a);
    agree_to_all(&mut a, &report);
    assert_eq!(read(&world, &other), bytes);
}

// What a repair has deleted is kept.

/// A disk on which a sync client puts `bytes` at `path` just before one of
/// the times that anything is read or listed.
struct Busy<'a> {
    disk: &'a TestDisk,
    path: String,
    bytes: Vec<u8>,
    left: Cell<Option<usize>>,
}

impl Busy<'_> {
    fn tick(&self) {
        let left = self.left.take();
        if left == Some(0) {
            let _ = self.disk.remove_file(&self.path);
            self.disk.create(&self.path, &self.bytes).unwrap();
        }
        self.left.set(left.and_then(|left| left.checked_sub(1)));
    }
}

impl Disk for Busy<'_> {
    fn read(&self, path: &str, limit: u64) -> io::Result<Vec<u8>> {
        self.tick();
        self.disk.read(path, limit)
    }

    fn read_at(&self, path: &str, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        self.tick();
        self.disk.read_at(path, offset, len)
    }

    fn list(&self, dir: &str) -> io::Result<Vec<(String, NodeKind)>> {
        self.tick();
        self.disk.list(dir)
    }

    fn len(&self, path: &str) -> io::Result<u64> {
        self.disk.len(path)
    }

    fn create_dir(&self, path: &str) -> io::Result<()> {
        self.disk.create_dir(path)
    }

    fn create(&self, path: &str, content: &[u8]) -> io::Result<()> {
        self.disk.create(path, content)
    }

    fn write_at(&self, path: &str, offset: u64, bytes: &[u8]) -> io::Result<()> {
        self.disk.write_at(path, offset, bytes)
    }

    fn set_len(&self, path: &str, len: u64) -> io::Result<()> {
        self.disk.set_len(path, len)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.disk.rename(from, to)
    }

    fn remove_file(&self, path: &str) -> io::Result<()> {
        self.disk.remove_file(path)
    }

    fn remove_dir(&self, path: &str) -> io::Result<()> {
        self.disk.remove_dir(path)
    }

    fn sync(&self, path: &str) -> io::Result<()> {
        self.disk.sync(path)
    }

    fn sync_dir(&self, path: &str) -> io::Result<()> {
        self.disk.sync_dir(path)
    }

    fn lock(&self, path: &str) -> io::Result<Lock> {
        self.disk.lock(path)
    }
}

/// More of the content arrives while the repair is at work: it is never
/// deleted without being kept.
#[test]
fn what_arrives_during_a_repair_is_not_lost() {
    let kinds = [
        Kind::UploadPart,
        Kind::ExtraBlocks,
        Kind::OrphanBlocks,
        Kind::ConflictCopy,
    ];
    for kind in kinds {
        for step in 0.. {
            let world = World::new();
            let mut a = world.create();
            let root = a.root();
            let name = match kind {
                Kind::UploadPart => format!("{UNFINISHED}00"),
                _ => "log".into(),
            };
            let file = save(&mut a, &root, &name, &[1; 65_536]);
            let mut path = blocks_path(&file);
            let header = read(&world, &header_path(&root, &file));
            match kind {
                Kind::ExtraBlocks => {
                    append(&mut a, &root, &name, 65_536, &[2; 70_000]);
                    bring(&world, &header_path(&root, &file), &header);
                }
                Kind::OrphanBlocks => {
                    let path = header_path(&root, &file);
                    world.disk.remove_file(&path).unwrap();
                }
                Kind::ConflictCopy => {
                    let bytes = read(&world, &path);
                    path = conflicted(&path);
                    bring(&world, &path, &bytes);
                }
                _ => {}
            }
            let longer = [&read(&world, &path)[..], &[3; 100]].concat();
            let busy = Busy {
                disk: &world.disk,
                path: path.clone(),
                bytes: longer.clone(),
                left: Cell::new(None),
            };
            let local = TestDisk::new();
            let key = world.identity();
            let key = Key::Identity(&key);
            let offers = Storage::<_, &TestDisk>::offers(&world.disk, &key, None);
            let offer = offers.unwrap().remove(0);
            let mut b = Storage::accept_offer(&busy, &local, offer).unwrap();
            let start = now_ms();
            for time in [start, start + MOST_AT_ONCE_MS] {
                b.check_at(false, time).unwrap();
            }
            let report = b.check_at(false, start + PERIOD_MS).unwrap();
            let finding = report.findings.iter().find(|f| f.kind == kind).unwrap();
            assert_eq!(finding.fix(), Fix::Consent, "{finding:?}");
            busy.left.set(Some(step));
            let result = b.repair(finding);
            if busy.left.take().is_some() {
                result.unwrap();
                assert!(step > 5);
                break;
            }
            let is_there = || world.disk.read(&path, 1 << 30).ok().as_ref() == Some(&longer);
            if let Ok(kept) = &result {
                // It came before anything was copied.
                assert!(!is_there(), "{kind:?}, step {step}");
                for kept in kept {
                    b.put_back(&kept.id).unwrap();
                }
            }
            assert!(is_there(), "{kind:?}, step {step}: {result:?}");
        }
    }
}

/// A storage with something of every kind that a repair deletes, and a device
/// that is offered all of it.
fn litter<'a>(world: &'a World, local: &'a TestDisk, bob: &'a Person) -> (Test<'a>, Report) {
    let mut a = world.create();
    let root = a.root();
    let mut b = bob.join(world, &mut a);
    save(&mut b, &root, "unseen", b"by a former member");
    a.revoke(&[bob.id()]).unwrap();
    let rolled = save(&mut a, &root, "rolled back", b"1");
    let old = read(world, &header_path(&root, &rolled));
    let log = save(&mut a, &root, "log", &[1; 65_536]);
    let first = read(world, &header_path(&root, &log));
    append(&mut a, &root, "log", 65_536, &[1; 70_000]);
    bring(world, &header_path(&root, &log), &first);
    save(&mut a, &root, &format!("{UNFINISHED}00"), b"a large file");
    orphan(world, &mut a, "orphan");
    let again = save(&mut a, &root, "again", b"again 1");
    let aside = read(world, &header_path(&root, &again));
    save(&mut a, &root, "again", b"again 2");
    let file = save(&mut a, &root, "twice", b"twice");
    let forged = save(&mut a, &root, "forged", b"");

    let mut c = second(world, local);
    // It knows that all of them are files.
    c.list(&root).unwrap();
    save(&mut c, &root, "rolled back", b"2");
    // Planted, and named so that nobody takes it for an entry.
    let mut entry = EntryFile::decode(&read(world, &header_path(&root, &forged))).unwrap();
    entry.signature[0] ^= 1;
    let planted = format!("{}/planted.clh", layout::directory_path(root.id()));
    bring(world, &planted, &entry.encode());
    bring(world, &header_path(&root, &rolled), &old);
    for path in [header_path(&root, &file), blocks_path(&file)] {
        bring(world, &conflicted(&path), &read(world, &path));
    }
    let folder = layout::directory_path(root.id());
    let stem = "ab".repeat(16);
    world.disk.create_dir("request").unwrap();
    for (path, content) in [
        ("notes.txt".to_string(), &b"notes"[..]),
        (format!("{folder}/0123456789abcdef.tmp"), &aside),
        ("config/half.clc".to_string(), b"half a configuration"),
        ("request/half (1).clq".to_string(), b"half a request"),
        (layout::request_path(&stem), &[7; 9000]),
    ] {
        world.disk.create(&path, content).unwrap();
    }
    world.disk.settle();
    let report = check_after_waiting(&mut c);
    (c, report)
}

/// All files of the storage, by path.
fn files(world: &World) -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut found = std::collections::BTreeMap::new();
    let mut folders = vec![String::new()];
    while let Some(folder) = folders.pop() {
        for (name, kind) in world.disk.list(&folder).unwrap() {
            let path = match &*folder {
                "" => name,
                folder => format!("{folder}/{name}"),
            };
            match kind {
                clatra_storage::disk::NodeKind::Directory => folders.push(path),
                _ => drop(found.insert(path.clone(), read(world, &path))),
            }
        }
    }
    found
}

#[test]
fn everything_a_repair_deletes_can_be_put_back() {
    let (world, bob, local) = (World::new(), Person::new(), TestDisk::new());
    let (mut c, report) = litter(&world, &local, &bob);
    let before = files(&world);
    let offered = report.findings.iter().filter(|f| f.fix() == Fix::Consent);
    let mut kinds = std::collections::BTreeSet::new();
    let mut kept = Vec::new();
    let mut only_copied = Vec::new();
    for finding in offered {
        kinds.insert(finding.kind);
        let mut now = c.repair(finding).unwrap();
        assert!(!now.is_empty(), "{finding:?}");
        if matches!(finding.kind, Kind::Alarm | Kind::FormerMember) && now.len() == 2 {
            only_copied.extend(now[0].path.clone());
        }
        kept.append(&mut now);
    }
    // The content of the entry by the former member. That of the older
    // version was replaced long ago.
    assert_eq!(only_copied.len(), 1);
    let expected = [
        Kind::Tmp,
        Kind::Foreign,
        Kind::ConflictCopy,
        Kind::Alarm,
        Kind::FormerMember,
        Kind::OrphanBlocks,
        Kind::ExtraBlocks,
        Kind::UploadPart,
    ];
    assert!(kinds.iter().eq(&expected), "{kinds:?}");
    let left = files(&world);
    assert!(left.len() < before.len());
    assert_eq!(c.kept_files().unwrap().len(), kept.len());
    for kept in &kept {
        let path = kept.path.as_ref().unwrap();
        let is_there = left.get(path) == before.get(path);
        assert_eq!(is_there, only_copied.contains(path), "{path}");
        assert_eq!(c.put_back(&kept.id).unwrap(), *kept);
    }
    assert!(files(&world) == before);
    // Kept until a human says otherwise.
    assert_eq!(c.kept_files().unwrap().len(), kept.len());
    for kept in &kept {
        c.forget_kept(&kept.id).unwrap();
        assert!(matches!(c.put_back(&kept.id), Err(Error::NotFound)));
    }
    assert_eq!(c.kept_files().unwrap(), []);
}

/// The place for it is full or cannot be written: nothing is deleted, and
/// nothing half is left there.
#[test]
fn nothing_is_deleted_that_could_not_be_kept() {
    for step in 0..100 {
        let (world, bob, local) = (World::new(), Person::new(), TestDisk::new());
        let (mut c, report) = litter(&world, &local, &bob);
        let mut has_failed = false;
        for finding in report.findings.iter().filter(|f| f.fix() == Fix::Consent) {
            let before = files(&world);
            let fault = [Fault::Once, Fault::ReadOnly][step % 2];
            local.fail_after(step / 2, fault);
            let result = c.repair(finding);
            has_failed |= !local.resume() || result.is_err();
            let kept = c.kept_files().unwrap();
            if files(&world) == before {
                assert!(result.is_err(), "{step}: {finding:?}");
                // If it can be cleared, it is.
                assert!(kept.is_empty() || fault == Fault::ReadOnly, "{step}");
            } else {
                assert!(!kept.is_empty(), "{step}: {finding:?}");
            }
            // For the next finding the place is as empty as for this one.
            for kept in c.kept_files().unwrap() {
                c.forget_kept(&kept.id).unwrap();
            }
        }
        if !has_failed {
            assert!(step > 5);
            return;
        }
    }
    panic!("it never works");
}

/// The power fails at any step of the storage or of this device: every byte
/// is in one place or the other.
#[test]
fn power_loss_during_a_repair_loses_nothing() {
    for is_local in [true, false] {
        for step in 0..100 {
            let mut is_done = true;
            for seed in 0..6 {
                let (world, bob, local) = (World::new(), Person::new(), TestDisk::new());
                let (mut c, report) = litter(&world, &local, &bob);
                local.settle();
                let kinds = [Kind::UploadPart, Kind::OrphanBlocks, Kind::ExtraBlocks];
                let kind = kinds[(seed % 3) as usize];
                let finding = report.findings.iter().find(|f| f.kind == kind).unwrap();
                let before = files(&world);
                match is_local {
                    true => local.fail_after(step, Fault::PowerLoss),
                    false => world.disk.fail_after(step, Fault::PowerLoss),
                }
                let _ = c.repair(finding);
                drop(c);
                is_done &= match is_local {
                    true => local.resume(),
                    false => world.disk.resume(),
                };
                local.restart(seed);
                world.disk.restart(seed);
                let key = world.identity();
                let key = Key::Identity(&key);
                let mut c =
                    Storage::<_, &TestDisk>::open(&world.disk, &local, &world.id(), &key).unwrap();
                for kept in c.kept_files().unwrap() {
                    c.put_back(&kept.id).unwrap();
                }
                assert!(
                    files(&world) == before,
                    "{kind:?}, {is_local}, step {step}, seed {seed}"
                );
            }
            if is_done {
                assert!(step > 1);
                break;
            }
            assert!(step < 99, "it never works");
        }
    }
}

/// The storage cannot be read at some moment: what is deleted all the same
/// was kept before.
#[test]
fn read_error_during_a_repair_loses_nothing() {
    for kind in [Kind::UploadPart, Kind::ExtraBlocks, Kind::OrphanBlocks] {
        for step in 0.. {
            let (world, bob, local) = (World::new(), Person::new(), TestDisk::new());
            let (mut c, report) = litter(&world, &local, &bob);
            let finding = report.findings.iter().find(|f| f.kind == kind).unwrap();
            let before = files(&world);
            world.disk.fail_read_after(step);
            let _ = c.repair(finding);
            let is_done = world.disk.resume();
            for kept in c.kept_files().unwrap() {
                c.put_back(&kept.id).unwrap();
            }
            assert!(files(&world) == before, "{kind:?}, step {step}");
            if is_done {
                assert!(step > 5);
                break;
            }
        }
    }
}

/// The header comes after all, months later: the check says where the
/// content is, and it can be put back.
#[test]
fn kept_blocks_are_named_when_their_header_comes() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let local = TestDisk::new();
    let mut b = second(&world, &local);
    let file = save(&mut a, &root, "thesis", b"years of work");
    let path = header_path(&root, &file);
    let header = read(&world, &path);
    world.disk.remove_file(&path).unwrap();
    let report = check_after_waiting(&mut b);
    let kept = b.repair(at(&report, &blocks_path(&file))).unwrap();
    assert!(b.check(false).unwrap().findings.is_empty());
    for path in [&path, &conflicted(&path)] {
        bring(&world, path, &header);
        let report = b.check(false).unwrap();
        let told = report
            .findings
            .iter()
            .find(|f| f.detail.contains(&kept[0].id));
        assert!(told.is_some(), "{report:#?}");
        world.disk.remove_file(path).unwrap();
    }
    bring(&world, &path, &header);
    b.put_back(&kept[0].id).unwrap();
    assert_eq!(load(&mut b, &root, "thesis").unwrap(), b"years of work");
    assert!(b.check(true).unwrap().findings.is_empty());
}

/// The same with the end of a file.
#[test]
fn kept_end_is_named_when_its_header_comes() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let local = TestDisk::new();
    let mut b = second(&world, &local);
    let old = save(&mut a, &root, "log", &[1; 65_536]);
    let path = header_path(&root, &old);
    let first = read(&world, &path);
    append(&mut a, &root, "log", 65_536, &[2; 70_000]);
    let newer = read(&world, &path);
    bring(&world, &path, &first);
    let report = check_after_waiting(&mut b);
    let kept = b.repair(at(&report, &blocks_path(&old))).unwrap();
    assert!(kept[0].offset > 0);
    bring(&world, &path, &newer);
    let report = b.check(false).unwrap();
    let found = at(&report, &blocks_path(&old));
    assert_eq!(found.kind, Kind::BlocksMissing);
    assert!(found.detail.contains(&kept[0].id), "{}", found.detail);
    b.put_back(&kept[0].id).unwrap();
    assert_eq!(load(&mut b, &root, "log").unwrap().len(), 135_536);
}

/// The version that this device knows takes the place of a rejected one, its
/// content too. So the content of the rejected one is kept with its header.
#[test]
fn rejected_version_is_kept_with_its_content() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let local = TestDisk::new();
    let mut b = second(&world, &local);
    let (paths, of_a, of_b) = two_versions(&world, &mut a, &mut b);
    for (path, bytes) in paths.iter().zip(&of_a) {
        bring(&world, path, bytes);
    }
    let report = b.check(false).unwrap();
    let kept = b.repair(at(&report, &paths[0])).unwrap();
    let kept_paths: Vec<_> = kept
        .iter()
        .map(|kept| kept.path.as_ref().unwrap())
        .collect();
    assert_eq!(kept_paths, [&paths[1], &paths[0]]);
    // It stays in the storage, where another entry can need it.
    assert_eq!(read(&world, &paths[1]), of_a[1]);
    for (path, bytes) in paths.iter().zip(&of_b) {
        bring(&world, path, bytes);
    }
    for kept in &kept {
        assert!(b.put_back(&kept.id).is_err());
    }
    let item = b.get(&root, "report").unwrap();
    b.remove(&root, &item).unwrap();
    for kept in &kept {
        b.put_back(&kept.id).unwrap();
    }
    for (path, bytes) in paths.iter().zip(&of_a) {
        assert_eq!(read(&world, path), *bytes);
    }
}

/// Data of a change that could not be made is the only copy too.
#[test]
fn change_that_could_not_be_made_is_kept_too() {
    let world = World::new();
    let mut a = world.create();
    let state = crate::state::State::<&TestDisk>::dir(a.root().id());
    let journal = format!("{state}/journal/00.lost");
    world.local.create(&journal, b"a change").unwrap();
    let report = a.check(false).unwrap();
    let kept = a.repair(at(&report, &journal)).unwrap();
    assert_eq!(a.kept_files().unwrap(), kept);
    assert_eq!(kept.len(), 1);
    assert!(a.check(false).unwrap().findings.is_empty());
    let before = files(&world);
    a.put_back(&kept[0].id).unwrap();
    assert_eq!(world.local.read(&journal, 99).unwrap(), b"a change");
    assert!(files(&world) == before, "it was never in the storage");
    let report = a.check(false).unwrap();
    assert_eq!(at(&report, &journal).kind, Kind::Kept);
}

/// Putting back is no way around the checks: what was refused is refused.
#[test]
fn nothing_is_trusted_for_having_been_kept() {
    let (world, bob, local) = (World::new(), Person::new(), TestDisk::new());
    let (mut c, report) = litter(&world, &local, &bob);
    let root = c.root();
    let planted = report.findings.iter();
    let planted = planted.filter(|f| f.disk_path.ends_with("/planted.clh"));
    for finding in planted {
        let kept = c.repair(finding).unwrap();
        c.put_back(&kept[0].id).unwrap();
        let again = check_after_waiting(&mut c);
        let again = at(&again, &finding.disk_path);
        assert_eq!(
            (again.kind, &again.detail),
            (Kind::Foreign, &finding.detail)
        );
        assert_eq!(load(&mut c, &root, "forged").unwrap(), b"");
    }
    for kind in [Kind::FormerMember, Kind::Alarm] {
        let finding = report.findings.iter().find(|f| f.kind == kind).unwrap();
        let kept = c.repair(finding).unwrap();
        let header = kept.last().unwrap();
        assert_eq!(header.path.as_ref(), Some(&finding.disk_path));
        let listed = |c: &mut Test<'_>| {
            let listing = c.list(&root).unwrap();
            let names = listing.problems.iter().map(|p| p.disk_name.clone());
            let refused: Vec<_> = names.collect();
            let is_it = |name: &String| finding.disk_path.ends_with(&format!("/{name}.clh"));
            assert!(!listing.items.iter().any(|i| is_it(&i.disk_name)));
            refused.iter().any(is_it)
        };
        assert!(!listed(&mut c));
        c.put_back(&header.id).unwrap();
        assert!(listed(&mut c), "{kind:?}");
        let again = c.check(false).unwrap();
        assert_eq!(at(&again, &finding.disk_path).kind, kind);
    }
}
