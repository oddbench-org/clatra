//! Tests of `check` and `repair` while a sync client is still at work: what
//! is not here yet, and what it has put aside, must never be deleted.

use clatra_storage::{disk::Disk, layout, testing::TestDisk};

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
    assert!(gone.is_note() && gone.is_certain);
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
        assert!(found.is_note() && found.is_certain && report.is_complete);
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
    assert!(!found.is_note());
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
            .all(|f| f.fix() == Fix::None && !f.is_note())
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
    assert_eq!((found.kind, found.fix()), (Kind::Missing, Fix::None));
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
    local.fail_after(0, clatra_storage::testing::Fault::Once);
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
    assert!(!header.is_note());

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

/// Of what is there twice, one can go at once.
#[test]
fn exact_copies_are_offered_at_once() {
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
    let report = b.check(false).unwrap();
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
