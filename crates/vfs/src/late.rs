//! Tests of what `check` says while a sync client is still at work: what is
//! not here yet, what it has put aside, and what a human has decided to
//! ignore. Nothing of it is ever deleted.

use std::collections::BTreeMap;

use clatra_core::{entry::EntryFile, memory::Acceptance, people::Role};
use clatra_storage::{
    disk::{Disk, NodeKind},
    layout,
    testing::{Fault, TestDisk},
};

use crate::{
    By, Dir, Error, Finding, Fix, Group, Item, Key, Kind, Report, Storage, UNFINISHED, Why,
    check::NOT_IN_PLACE,
    state::State,
    testing::{Person, Test, World, open_on, owner_of, owners_key},
};

fn save(s: &mut Test<'_>, dir: &Dir, name: &str, content: &[u8]) -> Item {
    let mut edit = match s.get(dir, name) {
        Ok(item) => s.edit_file(dir, &item).unwrap(),
        Err(_) => s.create_file(dir, name).unwrap(),
    };
    s.write(&mut edit, 0, content).unwrap();
    s.commit(&mut edit, 5, u64::MAX).unwrap()
}

fn append(s: &mut Test<'_>, dir: &Dir, name: &str, at: u64, content: &[u8]) -> Item {
    let item = s.get(dir, name).unwrap();
    let mut edit = s.edit_file(dir, &item).unwrap();
    s.write(&mut edit, at, content).unwrap();
    s.commit(&mut edit, 6, u64::MAX).unwrap()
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
    world.second(local)
}

/// Another run of the program.
fn reopen<'a>(world: &'a World, local: &'a TestDisk) -> Test<'a> {
    open_on(world, local, &Key::Identity(&world.identity())).unwrap()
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

/// All files of the storage, by path.
fn files(world: &World) -> BTreeMap<String, Vec<u8>> {
    let mut found = BTreeMap::new();
    let mut folders = vec![String::new()];
    while let Some(folder) = folders.pop() {
        for (name, kind) in world.disk.list(&folder).unwrap() {
            let path = match &*folder {
                "" => name,
                folder => format!("{folder}/{name}"),
            };
            match kind {
                NodeKind::Directory => folders.push(path),
                _ => drop(found.insert(path.clone(), read(world, &path))),
            }
        }
    }
    found
}

/// Checks, and has everything repaired that can be. No file may go by that,
/// or change.
fn look(world: &World, s: &mut Test<'_>) -> Report {
    let before = files(world);
    let report = s.check(false).unwrap();
    for finding in &report.findings {
        assert_eq!(s.repair(finding).is_ok(), finding.fix() == Fix::Safe);
    }
    assert!(files(world) == before, "{report:#?}");
    report
}

fn at<'a>(report: &'a Report, path: &str) -> &'a Finding {
    let found = report.findings.iter().find(|f| f.disk_path == path);
    found.unwrap_or_else(|| panic!("nothing about {path}: {report:#?}"))
}

fn kinds(report: &Report) -> Vec<Kind> {
    report.findings.iter().map(|f| f.kind).collect()
}

/// Blocks that no header names and that `b` has never seen one for.
fn orphan(world: &World, a: &mut Test<'_>, name: &str) -> String {
    let root = a.root();
    let file = save(a, &root, name, b"data");
    world.disk.remove_file(&header_path(&root, &file)).unwrap();
    blocks_path(&file)
}

/// A storage with something of every kind that was once deleted by a repair.
fn litter<'a>(world: &'a World, local: &'a TestDisk, bob: &'a Person) -> Test<'a> {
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
    let path = header_path(&root, &file);
    bring(world, &conflicted(&path), &read(world, &path));
    let folder = layout::directory_path(root.id());
    let stem = "ab".repeat(16);
    world.disk.create_dir("request").unwrap();
    for (path, content) in [
        ("notes.txt".to_string(), &b"notes"[..]),
        (format!("{folder}/0123456789abcdef.tmp"), &aside),
        ("config/notes".to_string(), b"about the configuration"),
        ("request/half (1).clq".to_string(), b"half a request"),
        (layout::request_path(&stem), &[7; 9000]),
    ] {
        world.disk.create(&path, content).unwrap();
    }
    world.disk.settle();
    c
}

#[test]
fn nothing_is_deleted_whatever_is_found() {
    let (world, bob, local) = (World::new(), Person::new(), TestDisk::new());
    let mut c = litter(&world, &local, &bob);
    c.changes.store().create_directory(&[7; 16]).unwrap();
    let report = look(&world, &mut c);
    let (notes, others): (Vec<_>, Vec<_>) = report.findings.iter().partition(|f| f.is_note);
    let mut told: Vec<_> = notes.iter().map(|f| f.kind).collect();
    told.sort();
    told.dedup();
    let left_over = [
        Kind::Tmp,
        Kind::Foreign,
        // The same as what is there.
        Kind::ConflictCopy,
        Kind::LeftoverFolder,
        Kind::OrphanBlocks,
        Kind::ExtraBlocks,
        Kind::UploadPart,
    ];
    assert_eq!(told, left_over);
    let mut told: Vec<_> = others.iter().map(|f| f.kind).collect();
    told.sort();
    assert_eq!(told, [Kind::Alarm, Kind::FormerMember]);
    // What a human has looked at is no error for ever, and is still there.
    let before = files(&world);
    for finding in others {
        assert!(finding.id().is_some());
        c.ignore(finding).unwrap();
    }
    // The version that this device knows is not there, which is another thing
    // to agree to.
    let report = look(&world, &mut c);
    let (_, others): (Vec<_>, Vec<_>) = report.findings.iter().partition(|f| f.is_note);
    assert_eq!(others.len(), 1, "{report:#?}");
    assert_eq!(others[0].kind, Kind::HeaderMissing);
    c.ignore(others[0]).unwrap();
    let report = look(&world, &mut c);
    assert!(report.findings.iter().all(|f| f.is_note), "{report:#?}");
    let told = report.findings.iter().filter(|f| f.kind == Kind::Ignored);
    assert_eq!(told.count(), 3);
    assert!(files(&world) == before);
}

// What comes first.

/// The blocks of a file, the end of a newer version, a part of a large file,
/// the folder of a directory: each can be here before what explains it.
#[test]
fn what_comes_before_its_header_is_a_note() {
    let (world, local) = (World::new(), TestDisk::new());
    let mut a = world.create();
    let root = a.root();
    let mut b = second(&world, &local);
    let log = save(&mut a, &root, "log", &[1; 65_536]);
    let path = header_path(&root, &log);
    let old = read(&world, &path);
    b.list(&root).unwrap();
    append(&mut a, &root, "log", 65_536, &[1; 134_464]);
    let newer = read(&world, &path);
    bring(&world, &path, &old);
    let thesis = save(&mut a, &root, "thesis", b"years of work");
    let dir = mkdir(&mut a, &root, "trip");
    let trip = a.get(&root, "trip").unwrap();
    let late = [&thesis, &trip].map(|item| header_path(&root, item));
    let headers = late.each_ref().map(|path| read(&world, path));
    for path in &late {
        world.disk.remove_file(path).unwrap();
    }
    let part = save(&mut a, &root, &format!("{UNFINISHED}00"), b"a large file");

    let report = look(&world, &mut b);
    assert!(report.is_complete);
    assert!(report.findings.iter().all(|f| f.is_note), "{report:#?}");
    for (path, kind) in [
        (blocks_path(&thesis), Kind::OrphanBlocks),
        (blocks_path(&log), Kind::ExtraBlocks),
        (header_path(&root, &part), Kind::UploadPart),
        (layout::directory_path(dir.id()), Kind::LeftoverFolder),
    ] {
        assert_eq!(at(&report, &path).kind, kind);
    }

    bring(&world, &path, &newer);
    for (path, bytes) in late.iter().zip(&headers) {
        bring(&world, path, bytes);
    }
    a.rename(&root, &part, &root, "film", 6).unwrap();
    assert!(b.check(true).unwrap().findings.is_empty());
    assert_eq!(load(&mut b, &root, "log").unwrap(), [1; 200_000]);
    assert_eq!(load(&mut b, &root, "thesis").unwrap(), b"years of work");
    assert_eq!(load(&mut b, &root, "film").unwrap(), b"a large file");
}

/// The change that made somebody a member can come after their files. To
/// ignore one does not keep it from being used then.
#[test]
fn ignored_file_of_an_editor_who_is_not_known_as_one_yet_is_used_later() {
    let (world, bob) = (World::new(), Person::new());
    let mut a = world.create();
    let root = a.root();
    let local = TestDisk::new();
    let mut c = second(&world, &local);
    // Known as somebody who may only read. That he is an Editor by now has not
    // arrived.
    let mut b = bob.join_as(Role::Viewer, &world, &mut a);
    c.refresh().unwrap();
    let before = world.access_files();
    a.set_role(By::Me, &[bob.id()], Role::Editor).unwrap();
    let file = save(&mut b, &root, "from bob", b"hello");
    let new = world.hold_back(&before);

    let report = look(&world, &mut c);
    c.ignore(at(&report, &header_path(&root, &file))).unwrap();
    assert_eq!(kinds(&look(&world, &mut c)), [Kind::Ignored]);
    world.bring(&new);
    c.refresh().unwrap();
    assert_eq!(load(&mut c, &root, "from bob").unwrap(), b"hello");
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
        let config = world.access_files().into_keys().next().unwrap();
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
        let report = look(&world, &mut a);
        assert!(!report.is_complete);
        for path in &stand_ins {
            let found = at(&report, path);
            assert_eq!(found.kind, Kind::InTransit);
            assert!(found.detail.contains("not downloaded"));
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
        let report = look(&world, &mut b);
        let found = at(&report, &to);
        assert_eq!(found.kind, Kind::ConflictCopy);
        assert!(!report.is_complete, "{level}");
        assert!(report.findings.iter().all(|f| f.kind != Kind::Foreign));
        assert!(!at(&report, &blocks_path(&file)).is_certain);
        world.disk.rename(&moved, &path).unwrap();
        assert_eq!(load(&mut a, &dir, "day 2").unwrap(), b"sun");
    }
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
fn copies_say_what_they_are() {
    let world = World::new();
    let local = TestDisk::new();
    let (mut a, _b, ours, copies) = conflict(&world, &local);
    let report = look(&world, &mut a);
    let header = at(&report, &copies[0]);
    assert_eq!((header.kind, header.is_note), (Kind::ConflictCopy, false));
    assert_eq!(header.path.as_deref(), Some("report"));
    let text = &header.detail;
    assert!(text.starts_with("another version of this entry"), "{text}");
    assert!(text.contains(&format!("its content is in {}", blocks_path(&ours))));
    let blocks = at(&report, &copies[1]);
    assert_eq!((blocks.kind, blocks.is_note), (Kind::ConflictCopy, false));

    // A copy can come in parts too, and then it says nothing about itself.
    let whole = read(&world, &copies[0]);
    bring(&world, &copies[0], &whole[..whole.len() / 2]);
    let report = look(&world, &mut a);
    assert_eq!(at(&report, &copies[0]).kind, Kind::Foreign);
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

/// Nothing is lost with a copy of a header that is there. Contents and files of
/// `config/` are not compared, so a human has to look at their copies.
#[test]
fn copy_of_a_header_in_place_is_a_note() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let file = save(&mut a, &root, "f", &[7; 70_000]);
    let config = world.access_files().into_keys().next().unwrap();
    let paths = [header_path(&root, &file), blocks_path(&file), config];
    for path in &paths {
        bring(&world, &conflicted(path), &read(&world, path));
    }
    let report = look(&world, &mut a);
    assert_eq!(kinds(&report), [Kind::ConflictCopy; 3]);
    for (n, path) in paths.iter().enumerate() {
        assert_eq!(at(&report, &conflicted(path)).is_note, n == 0);
    }
    let header = &at(&report, &conflicted(&paths[0])).detail;
    assert!(header.contains(&format!("the same as {}", paths[0])));
}

/// Without them a new device does not know who has access, or cannot be opened.
#[test]
fn only_copies_of_what_says_who_has_access_are_told() {
    let world = World::new();
    let mut a = world.create();
    Person::new().add(&mut a).unwrap();
    let copies: Vec<_> = world.access_files().into_keys().collect();
    let of_ways = copies.iter().filter(|path| path.ends_with(".clw")).count();
    assert_eq!((copies.len(), of_ways), (5, 3));
    for path in &copies {
        world.disk.rename(path, &conflicted(path)).unwrap();
    }
    let report = look(&world, &mut a);
    for path in &copies {
        let found = at(&report, &conflicted(path));
        assert_eq!((found.kind, found.is_note), (Kind::ConflictCopy, false));
    }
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
        let report = look(&world, &mut a);
        let found = at(&report, &conflicted(&path));
        assert_eq!(found.kind, Kind::ConflictCopy);
        assert_eq!(found.path.as_deref(), Some("trip"));
        let folder = layout::directory_path(of_b.id());
        assert!(found.detail.contains(&folder), "{}", found.detail);
    }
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
    // It has not reached his program yet, or he sees to that.
    let before = world.access_files();
    a.revoke(&[bob.id()]).unwrap();
    let removal = world.hold_back(&before);
    let good = paths.each_ref().map(|path| read(&world, path));
    save(&mut b, &root, "report", b"forged by bob");
    world.bring(&removal);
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
    let report = look(&world, &mut a);
    let text = &at(&report, &conflicted(&paths[0])).detail;
    assert!(text.starts_with("an old version of an entry"), "{text}");
    assert!(text.contains("this device has seen version 2"), "{text}");
    let missing = at(&report, &paths[1]);
    assert_eq!(missing.kind, Kind::HeaderMissing);
    assert!(missing.detail.contains(&conflicted(&paths[0])));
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
    let report = look(&world, &mut a);
    let is_same = |f: &Finding| f.detail.contains("the same as");
    assert!(!report.findings.iter().any(is_same), "{report:#?}");
}

// What is gone.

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
    assert_eq!(gone.kind, Kind::Missing);
    assert!(gone.is_note && gone.is_certain);
    let text = &gone.detail;
    assert!(text.contains(": 1 file or link and 1 directory."), "{text}");
    // The device that has deleted them does not miss them.
    assert!(a.check(false).unwrap().findings.is_empty());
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
    let report = look(&world, &mut a);
    assert!(report.findings.is_empty(), "{report:#?}");

    // Moving another file over it deletes it too; the sync client brings its
    // content back.
    let old = a.get(&root, "to").unwrap();
    let content = read(&world, &blocks_path(&old));
    let new = save(&mut a, &root, "new", b"z");
    a.rename(&root, &new, &root, "to", 7).unwrap();
    bring(&world, &blocks_path(&old), &content);
    let report = look(&world, &mut a);
    assert_eq!(kinds(&report), [Kind::OrphanBlocks], "{report:#?}");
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
    let report = look(&world, &mut a);
    let found = at(&report, &blocks_path(&file));
    assert_eq!((found.kind, found.is_certain), (Kind::HeaderMissing, false));
}

/// The place is not empty, and what stands there is told as what it is.
#[test]
fn file_under_a_refused_header_is_missing_too() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    for name in ["f", &"long ".repeat(40)] {
        let file = save(&mut a, &root, name, b"");
        bring(&world, &header_path(&root, &file), b"junk");
    }
    let report = look(&world, &mut a);
    assert_eq!(
        kinds(&report),
        [Kind::Invalid, Kind::Invalid, Kind::Missing],
        "{report:#?}"
    );
    assert!(report.findings[2].detail.contains("2 files or links"));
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
    let report = look(&world, &mut a);
    let [found] = &report.findings[..] else {
        panic!("{report:#?}");
    };
    assert_eq!(found.disk_path, layout::directory_path(dir.id()));
    assert_eq!((found.kind, found.is_note), (Kind::HeaderMissing, false));
}

/// Nobody can tell whether it is empty or still arriving, so only a person can say
/// that nothing comes any more.
#[test]
fn directory_without_a_folder_gets_one_if_a_person_agrees() {
    let (world, bob) = (World::new(), Person::new());
    let mut a = world.create();
    let root = a.root();
    let dir = mkdir(&mut a, &root, "empty");
    let mut b = bob.join_as(Role::Viewer, &world, &mut a);
    let folder = layout::directory_path(dir.id());
    world.disk.remove_dir(&folder).unwrap();
    let report = look(&world, &mut a);
    assert_eq!(kinds(&report), [Kind::NotHere]);
    let found = report.findings[0].clone();
    assert_eq!((found.fix(), found.is_note), (Fix::Folder, true));
    assert!(!report.is_complete);
    assert!(!a.is_here(&dir).unwrap());

    let refused = b.make_folder(&found);
    assert!(matches!(refused, Err(Error::Waits(_))), "{refused:?}");
    assert!(world.disk.list(&folder).is_err());
    a.make_folder(&found).unwrap();
    assert!(a.is_here(&dir).unwrap());
    assert!(is_clean(&look(&world, &mut a)));
    let file = save(&mut a, &dir, "f", b"x");
    // It is there by now, which is what was wished for.
    a.make_folder(&found).unwrap();
    assert_eq!(load(&mut a, &dir, "f").unwrap(), b"x");
    // Nothing else has one.
    world.disk.remove_file(&blocks_path(&file)).unwrap();
    let report = look(&world, &mut a);
    let found = &report.findings[0];
    assert_eq!(found.fix(), Fix::None);
    assert!(matches!(a.make_folder(found), Err(Error::Io(_))));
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
        let report = look(&world, &mut a);
        let kind = match has_blocks {
            true => Kind::HeaderMissing,
            false => Kind::Missing,
        };
        let found = report.findings.iter().find(|f| f.kind == kind);
        let found = found.unwrap_or_else(|| panic!("{name}: {report:#?}"));
        if has_blocks {
            assert!(found.detail.contains(&forged), "{}", found.detail);
        }
    }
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
        assert_eq!(kinds(&report), [Kind::Missing], "{report:#?}");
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

/// Two Admins, of whom one removes somebody while the other adds somebody. Nothing
/// of what they write meanwhile is told as gone, by either of them.
#[test]
fn nothing_is_missing_after_two_changes_at_once() {
    let (world, bob, carol) = (World::new(), Person::new(), Person::new());
    let mut a = world.create();
    let root = a.root();
    carol.add(&mut a).unwrap();
    let mut b = bob.join(&world, &mut a);
    let owner = owners_key();
    let by_owner = By::Owner(owner.secret());
    a.set_role(by_owner, &[bob.id()], Role::Admin).unwrap();
    save(&mut a, &root, "before", b"0");
    b.refresh().unwrap();
    b.list(&root).unwrap();

    let base = world.access_files();
    a.revoke(&[carol.id()]).unwrap();
    let item = save(&mut a, &root, "by a", b"1");
    // Nothing of it has arrived while Bob writes.
    let of_a = world.hold_back(&base);
    let path = header_path(&root, &item);
    let header = read(&world, &path);
    world.disk.remove_file(&path).unwrap();
    Person::new().add(&mut b).unwrap();
    save(&mut b, &root, "by bob", b"2");
    world.bring(&of_a);
    bring(&world, &path, &header);
    for s in [&mut a, &mut b] {
        let report = look(&world, s);
        assert!(
            report.is_complete && report.findings.is_empty(),
            "{report:#?}"
        );
    }
    // Neither root is known to everybody who is left, so there is a new one.
    for s in [&mut a, &mut b] {
        s.refresh().unwrap();
        assert_eq!(load(s, &root, "by a").unwrap(), b"1");
        assert_eq!(load(s, &root, "by bob").unwrap(), b"2");
    }
    assert_eq!(a.root_in_use(), b.root_in_use());
}

/// `check` is no way to accept what nobody has looked at, so to a device that
/// runs nothing else every file is unknown.
#[test]
fn check_alone_remembers_nothing() {
    let (world, local) = (World::new(), TestDisk::new());
    let mut a = world.create();
    let root = a.root();
    let mut b = second(&world, &local);
    let state = format!("{}/state.log", State::<&TestDisk>::dir(root.id()));
    let before = local.read(&state, 1 << 20).unwrap();
    let file = save(&mut a, &root, "contract", b"signed");
    assert!(b.check(true).unwrap().findings.is_empty());
    assert_eq!(local.read(&state, 1 << 20).unwrap(), before);

    let path = header_path(&root, &file);
    let header = read(&world, &path);
    world.disk.remove_file(&path).unwrap();
    let report = look(&world, &mut b);
    assert_eq!(kinds(&report), [Kind::OrphanBlocks]);
    assert!(report.findings[0].is_note && report.findings[0].id().is_none());
    bring(&world, &path, &header);
    b.list(&root).unwrap();
    world.disk.remove_file(&path).unwrap();
    let report = look(&world, &mut b);
    assert_eq!(kinds(&report), [Kind::HeaderMissing]);
    assert!(!report.findings[0].is_note);
}

/// All that a check says is a note, and it has seen everything: exit code 0.
fn is_clean(report: &Report) -> bool {
    report.is_complete && report.findings.iter().all(|f| f.is_note)
}

/// Whoever deletes a file takes its header first. One that is there under a
/// name of its own making was not deleted, whatever else is gone.
#[test]
fn header_under_the_name_of_a_temporary_file_is_missed_in_its_place() {
    for (what, name) in [
        ("file", "0123456789abcdef.tmp"),
        ("empty file", "0123456789abcdef.tmp"),
        ("link", "0123456789abcdef.tmp"),
        ("directory", "0123456789abcdef.tmp"),
        ("empty directory", "0123456789abcdef.tmp"),
        ("file", "0123456789abcdef.clr"),
    ] {
        let (world, local) = (World::new(), TestDisk::new());
        let mut a = world.create();
        let root = a.root();
        let item = match what {
            "file" => save(&mut a, &root, "x", b"signed"),
            "empty file" => save(&mut a, &root, "x", b""),
            "link" => a.create_link(&root, "x", "y", 4).unwrap(),
            _ => {
                let dir = mkdir(&mut a, &root, "x");
                if what == "directory" {
                    save(&mut a, &dir, "inside", b"1");
                }
                a.get(&root, "x").unwrap()
            }
        };
        let path = header_path(&root, &item);
        let aside = format!("{}/{name}", path.rsplit_once('/').unwrap().0);
        // Left by an interrupted write, with the entry in place.
        bring(&world, &aside, &read(&world, &path));
        assert!(is_clean(&look(&world, &mut a)), "{what}");
        world.disk.remove_file(&path).unwrap();
        let mut new = second(&world, &local);
        for with_content in [true, false] {
            if !with_content && what == "file" {
                world.disk.remove_file(&blocks_path(&item)).unwrap();
            }
            let report = look(&world, &mut a);
            assert!(!is_clean(&report), "{what}: {report:#?}");
            // To a device that never saw it, it can be a file on its way.
            let report = look(&world, &mut new);
            let is_dir = what.ends_with("directory");
            assert!(is_dir || is_clean(&report), "{report:#?}");
        }
    }
}

/// A device that has not got the last change to who has access, and somebody who
/// uses that to put one file in the place of another.
#[test]
fn what_waits_for_a_change_leaves_the_check_incomplete() {
    // Whether the search for the right name comes to an end depends on how many
    // letters are in the name on the disk.
    for _ in 0..8 {
        let (world, bob, local) = (World::new(), Person::new(), TestDisk::new());
        let mut a = world.create();
        let root = a.root();
        bob.add(&mut a).unwrap();
        let mut c = second(&world, &local);
        let one = save(&mut a, &root, "one", b"1");
        let two = save(&mut a, &root, "two", b"2");
        let three = save(&mut a, &root, "three", b"3");
        c.list(&root).unwrap();
        let before = world.access_files();
        a.revoke(&[bob.id()]).unwrap();
        save(&mut a, &root, "one", b"1 new");
        a.remove(&root, &three).unwrap();
        let other = save(&mut a, &root, "three", b"another file");
        world.hold_back(&before);
        // By itself that is a note, but not all was seen.
        let report = look(&world, &mut c);
        assert!(!report.is_complete);
        let found = at(&report, &header_path(&root, &one));
        assert_eq!((found.kind, found.is_note), (Kind::NewerConfig, true));
        let found = at(&report, &header_path(&root, &other));
        assert_eq!(found.kind, Kind::NewerConfig);
        // Whatever that is, the file that was there is told, with its content
        // gone too.
        assert!(kinds(&report).contains(&Kind::Missing), "{report:#?}");

        let newer = read(&world, &header_path(&root, &one));
        bring(&world, &header_path(&root, &two), &newer);
        let report = look(&world, &mut c);
        let found = at(&report, &header_path(&root, &two));
        assert!(!found.is_note, "{found:?}");
        assert!([Kind::Invalid, Kind::Misnamed].contains(&found.kind));
        assert_eq!(at(&report, &blocks_path(&two)).kind, Kind::HeaderMissing);
    }
}

/// `check` is to look, so a change that was interrupted waits. The rest of it
/// could cut off what another device has added since.
#[test]
fn opening_to_look_finishes_no_change() {
    let mut were_waiting = 0;
    for step in 0..60 {
        let (world, local) = (World::new(), TestDisk::new());
        let mut a = world.create();
        let root = a.root();
        let file = save(&mut a, &root, "log", &[1; 100_000]);
        let path = header_path(&root, &file);
        let old = read(&world, &path);
        let old_blocks = read(&world, &blocks_path(&file));
        let mut b = second(&world, &local);
        let item = b.get(&root, "log").unwrap();
        let mut edit = b.edit_file(&root, &item).unwrap();
        b.write(&mut edit, 0, &[2; 10]).unwrap();
        world.disk.fail_after(step, Fault::ReadOnly);
        let result = b.commit(&mut edit, 6, u64::MAX);
        world.disk.resume();
        drop(edit);
        drop(b);
        if result.is_ok() {
            break;
        }
        bring(&world, &path, &old);
        bring(&world, &blocks_path(&file), &old_blocks);
        append(&mut a, &root, "log", 100_000, &[3; 200_000]);
        // The header of the longer version is still on its way.
        bring(&world, &path, &old);
        let before = files(&world);
        let key = world.identity();
        let key = Key::Identity(&key);
        let told = &mut Vec::new();
        let mut b: Test<'_> =
            Storage::open_to_look(&world.disk, &local, &world.id(), &key, None, told).unwrap();
        let report = look(&world, &mut b);
        assert!(files(&world) == before);
        let waits = report.findings.iter().any(|f| f.kind == Kind::Unfinished);
        assert_eq!(waits, !report.is_complete);
        were_waiting += u32::from(waits);
        drop(b);
        // Any other opening finishes it.
        assert!(is_clean(&reopen(&world, &local).check(false).unwrap()) || !waits);
    }
    assert!(were_waiting > 0);
}

// What a human has decided to ignore.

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

/// The false version is an alarm again once the known one was in place,
/// whoever saw it there.
#[test]
fn ignoring_ends_when_the_known_version_is_back() {
    for what in ["list", "get", "check"] {
        let (world, local) = (World::new(), TestDisk::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = second(&world, &local);
        let (paths, of_a, of_b) = two_versions(&world, &mut a, &mut b);
        // It can happen more than once.
        for round in 0..3 {
            for (path, bytes) in paths.iter().zip(&of_a) {
                bring(&world, path, bytes);
            }
            let report = look(&world, &mut b);
            assert_eq!(kinds(&report), [Kind::Alarm], "{what}, round {round}");
            b.ignore(at(&report, &paths[0])).unwrap();
            // That its own version is not there is told by itself then.
            let report = look(&world, &mut b);
            let expected = [Kind::Ignored, Kind::HeaderMissing];
            assert_eq!(kinds(&report), expected, "{what}, round {round}");
            b.ignore(&report.findings[1]).unwrap();
            for _ in 0..2 {
                let report = look(&world, &mut b);
                let expected = [Kind::Ignored, Kind::Ignored];
                assert_eq!(kinds(&report), expected, "{what}, round {round}");
                assert!(is_clean(&report));
                drop(b);
                b = reopen(&world, &local);
            }
            let listing = b.list(&root).unwrap();
            assert!(listing.items.is_empty() && listing.problems[0].is_ignored);

            for (path, bytes) in paths.iter().zip(&of_b) {
                bring(&world, path, bytes);
            }
            match what {
                "list" => drop(b.list(&root).unwrap()),
                "get" => drop(b.get(&root, "report").unwrap()),
                _ => assert!(b.check(false).unwrap().findings.is_empty()),
            }
            drop(b);
            b = reopen(&world, &local);
        }
    }
}

/// It is bound to one version at one place. The names on the disk of long
/// ones are hashes of them.
#[test]
fn another_false_version_is_an_alarm() {
    for name in ["f", &"long ".repeat(40)] {
        let (world, local) = (World::new(), TestDisk::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = second(&world, &local);
        let mut versions = Vec::new();
        for content in [b"1", b"2", b"3", b"4"] {
            let file = save(&mut a, &root, name, content);
            versions.push([header_path(&root, &file), blocks_path(&file)].map(|path| {
                let bytes = read(&world, &path);
                (path, bytes)
            }));
        }
        let put = |n: usize| {
            for (path, bytes) in &versions[n] {
                bring(&world, path, bytes);
            }
        };
        put(2);
        b.list(&root).unwrap();
        put(0);
        let report = b.check(false).unwrap();
        b.ignore(&report.findings[0]).unwrap();
        put(1);
        let report = b.check(false).unwrap();
        assert_eq!(kinds(&report), [Kind::Alarm]);
        // Both can be ignored, each by itself.
        b.ignore(&report.findings[0]).unwrap();
        for n in [0, 1] {
            put(n);
            let report = b.check(false).unwrap();
            assert_eq!(kinds(&report), [Kind::Ignored, Kind::HeaderMissing]);
            assert!(matches!(b.get(&root, name), Err(Error::Alarm(_))));
        }
        // A newer version than the known one ends it too, for both.
        put(3);
        assert!(b.check(true).unwrap().findings.is_empty());
        for n in [0, 1, 2] {
            put(n);
            let report = b.check(false).unwrap();
            // The check has not made the newer one known.
            match n {
                2 => assert!(report.findings.is_empty()),
                _ => assert_eq!(kinds(&report), [Kind::Alarm]),
            }
        }
    }
}

/// Whatever is ignored, it is used no more than before; and a human can
/// still take it after all.
#[test]
fn ignored_version_is_not_trusted() {
    let (world, local) = (World::new(), TestDisk::new());
    let mut a = world.create();
    let root = a.root();
    let mut b = second(&world, &local);
    let (paths, of_a, of_b) = two_versions(&world, &mut a, &mut b);
    for (path, bytes) in paths.iter().zip(&of_a) {
        bring(&world, path, bytes);
    }
    let report = b.check(false).unwrap();
    b.ignore(at(&report, &paths[0])).unwrap();
    assert!(matches!(
        load(&mut b, &root, "report"),
        Err(Error::Alarm(_))
    ));
    assert!(b.create_file(&root, "report").is_err());
    let problem = b.list(&root).unwrap().problems.remove(0);
    assert!(matches!(problem.why, Why::Alarm(_)) && problem.is_ignored);
    b.accept(&root, &problem, Acceptance::Ordinary).unwrap();
    assert_eq!(load(&mut b, &root, "report").unwrap(), b"version of A.");
    assert!(b.check(true).unwrap().findings.is_empty());
    for (path, bytes) in paths.iter().zip(&of_b) {
        bring(&world, path, bytes);
    }
    assert_eq!(kinds(&b.check(false).unwrap()), [Kind::Alarm]);
}

/// Whoever has put an old version back can use the device of somebody else, with
/// their own password.
#[test]
fn nobody_ignores_anything_for_somebody_else_who_uses_the_device() {
    let (world, bob) = (World::new(), Person::new());
    let mut a = world.create();
    bob.add_as(Role::Viewer, &mut a).unwrap();
    let (root, the_owner) = (a.root(), owner_of(&a));
    let path = header_path(&root, &save(&mut a, &root, "f", b"old"));
    let old = read(&world, &path);
    save(&mut a, &root, "f", b"new");
    let new = read(&world, &path);
    drop(a);

    let me = world.identity();
    let everybody = [&me, &bob.identity, &the_owner];
    let at_the_device = |who| open_on(&world, &world.local, &Key::Identity(who)).unwrap();
    // Of the file itself. That the known one is not in its place is told by itself.
    let told = |who| {
        let report = at_the_device(who).check(false).unwrap();
        kinds(&report).into_iter().next()
    };
    for who in everybody {
        bring(&world, &path, &old);
        for one in everybody {
            assert_eq!(told(one), Some(Kind::Alarm));
        }
        let mut s = at_the_device(who);
        let report = s.check(false).unwrap();
        s.ignore(&report.findings[0]).unwrap();
        drop(s);
        for one in everybody {
            let is_it = one.id() == who.id();
            let expected = if is_it { Kind::Ignored } else { Kind::Alarm };
            assert_eq!(told(one), Some(expected));
        }
        // What this device knows is there again.
        bring(&world, &path, &new);
        assert_eq!(told(&me), None);
    }
}

/// A file was moved and its entry at the new place is gone: that one coming
/// back ends it, though it is somewhere else.
#[test]
fn ignoring_ends_when_the_file_is_back_where_it_was_moved_to() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let dir = mkdir(&mut a, &root, "archive");
    let file = save(&mut a, &root, "f", b"data");
    let from = header_path(&root, &file);
    let old = read(&world, &from);
    let moved = a.rename(&root, &file, &dir, "f", 6).unwrap();
    let to = header_path(&dir, &moved);
    let new = read(&world, &to);
    for _ in 0..2 {
        bring(&world, &from, &old);
        world.disk.remove_file(&to).unwrap();
        let report = a.check(false).unwrap();
        let expected = [Kind::Alarm, Kind::HeaderMissing];
        assert_eq!(kinds(&report), expected, "{report:#?}");
        a.ignore(&report.findings[0]).unwrap();
        let report = a.check(false).unwrap();
        assert_eq!(kinds(&report), [Kind::Ignored, Kind::HeaderMissing]);
        a.ignore(&report.findings[1]).unwrap();
        assert!(is_clean(&a.check(false).unwrap()));
        bring(&world, &to, &new);
        assert!(a.check(false).unwrap().findings.is_empty());
    }
}

/// Two devices have moved a file at once, and both entries are there: the
/// known one is in place all the time, and the other one can still be
/// ignored for good.
#[test]
fn ignored_version_beside_the_known_one_stays_ignored() {
    let (world, local) = (World::new(), TestDisk::new());
    let mut a = world.create();
    let root = a.root();
    let file = save(&mut a, &root, "f", b"data");
    let mut b = second(&world, &local);
    let of_b = b.get(&root, "f").unwrap();
    let path = header_path(&root, &file);
    let first = read(&world, &path);
    a.rename(&root, &file, &root, "of a", 6).unwrap();
    bring(&world, &path, &first);
    b.rename(&root, &of_b, &root, "of b", 6).unwrap();
    let report = a.check(false).unwrap();
    assert_eq!(kinds(&report), [Kind::Alarm], "{report:#?}");
    a.ignore(&report.findings[0]).unwrap();
    for _ in 0..2 {
        a.list(&root).unwrap();
        assert_eq!(kinds(&a.check(false).unwrap()), [Kind::Ignored]);
    }
}

/// Junk under the name of an entry, which could be a directory for all that
/// can be read of it. Once a human has looked, the check is complete.
#[test]
fn ignored_junk_does_not_keep_the_check_incomplete() {
    for name in ["f", &"long ".repeat(40)] {
        let world = World::new();
        let mut a = world.create();
        let root = a.root();
        let file = save(&mut a, &root, name, b"data");
        let path = header_path(&root, &file);
        let good = read(&world, &path);
        bring(&world, &path, b"junk");
        for _ in 0..2 {
            let report = a.check(false).unwrap();
            assert_eq!(kinds(&report), [Kind::Invalid, Kind::HeaderMissing]);
            assert!(!report.is_complete);
            a.ignore(&report.findings[0]).unwrap();
            let report = a.check(false).unwrap();
            assert_eq!(kinds(&report), [Kind::Ignored, Kind::HeaderMissing]);
            assert!(report.is_complete);
            // Other junk is not the same.
            bring(&world, &path, b"other junk");
            let report = a.check(false).unwrap();
            assert_eq!(kinds(&report), [Kind::Invalid, Kind::HeaderMissing]);
            bring(&world, &path, &good);
            assert!(a.check(false).unwrap().findings.is_empty());
            bring(&world, &path, b"junk");
        }
    }
}

/// To ignore what is in the place of a file is not to agree that the file is
/// gone. It is said before, and told by itself afterwards.
#[test]
fn ignored_junk_does_not_hide_the_file_in_whose_place_it_is() {
    for what in ["junk", "moved", "former member"] {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        let other = mkdir(&mut a, &root, "other");
        let file = save(&mut a, &root, "contract", b"signed");
        let good = read(&world, &header_path(&root, &file));
        let own = header_path(&root, &file);
        let path = match what {
            "junk" => {
                bring(&world, &own, b"junk");
                own.clone()
            }
            "moved" => {
                world.disk.remove_file(&own).unwrap();
                let path = header_path(&other, &file);
                bring(&world, &path, &good);
                path
            }
            _ => {
                save(&mut b, &root, "contract", b"forged");
                a.revoke(&[bob.id()]).unwrap();
                own.clone()
            }
        };
        let report = look(&world, &mut a);
        let found = at(&report, &path);
        assert!(found.detail.contains(NOT_IN_PLACE), "{found:?}");
        a.ignore(found).unwrap();

        let report = look(&world, &mut a);
        let found = at(&report, &path);
        assert_eq!(found.kind, Kind::Ignored);
        assert!(found.detail.contains(NOT_IN_PLACE), "{found:?}");
        let gone = at(&report, &blocks_path(&file));
        assert_eq!((gone.kind, gone.is_note), (Kind::HeaderMissing, false));
        // That is another decision.
        a.ignore(gone).unwrap();
        let report = look(&world, &mut a);
        assert!(is_clean(&report));
        a.stop_ignoring(at(&report, &blocks_path(&file))).unwrap();

        // Now the content goes too.
        world.disk.remove_file(&blocks_path(&file)).unwrap();
        let report = look(&world, &mut a);
        let is_told = |f: &Finding| matches!(f.kind, Kind::Missing | Kind::HeaderMissing);
        assert!(report.findings.iter().any(is_told), "{what}: {report:#?}");
        // Its header is there, so nobody has deleted it.
        assert_eq!(is_clean(&report), what == "junk", "{what}: {report:#?}");
    }
}

/// Two devices give a file different names at once, and somebody takes one of
/// the two away. To ignore the other one is not to agree to that.
#[test]
fn ignored_conflict_under_another_name_does_not_hide_the_file() {
    let (world, local) = (World::new(), TestDisk::new());
    let mut a = world.create();
    let root = a.root();
    let file = save(&mut a, &root, "f", b"data");
    let mut b = second(&world, &local);
    let of_b = b.get(&root, "f").unwrap();
    let path = header_path(&root, &file);
    let first = read(&world, &path);
    let of_a = a.rename(&root, &file, &root, "of a", 6).unwrap();
    bring(&world, &path, &first);
    b.rename(&root, &of_b, &root, "of b", 6).unwrap();
    world.disk.remove_file(&header_path(&root, &of_a)).unwrap();
    let report = look(&world, &mut a);
    assert_eq!(kinds(&report), [Kind::Alarm, Kind::HeaderMissing]);
    a.ignore(&report.findings[0]).unwrap();
    let report = look(&world, &mut a);
    assert_eq!(kinds(&report), [Kind::Ignored, Kind::HeaderMissing]);
    assert!(!is_clean(&report));
}

/// The entry itself lies beside, and is only a note there, since the same is
/// under the right name: but that one is refused.
#[test]
fn copy_of_an_ignored_entry_does_not_hide_the_file() {
    let (world, bob) = (World::new(), Person::new());
    let mut a = world.create();
    let root = a.root();
    let mut b = bob.join(&world, &mut a);
    let file = save(&mut a, &root, "contract", b"signed");
    save(&mut b, &root, "contract", b"forged");
    a.revoke(&[bob.id()]).unwrap();
    let path = header_path(&root, &file);
    let copy = path.replace(".clh", " (copy).clh");
    bring(&world, &copy, &read(&world, &path));
    let report = look(&world, &mut a);
    at(&report, &blocks_path(&file));
    a.ignore(at(&report, &path)).unwrap();
    let report = look(&world, &mut a);
    assert_eq!(at(&report, &path).kind, Kind::Ignored);
    assert_eq!(at(&report, &copy).kind, Kind::ConflictCopy);
    assert_eq!(at(&report, &blocks_path(&file)).kind, Kind::HeaderMissing);
    assert!(!is_clean(&report));
}

/// What this device knows, and headers that can stand in its place or beside
/// it, each signed by somebody who is or was a member.
struct Known {
    item: Item,
    /// The folder of a directory.
    folder: Option<Dir>,
    good: Vec<u8>,
    /// For its own place.
    in_place: Vec<(&'static str, Vec<u8>)>,
    /// With the path where each belongs.
    elsewhere: Vec<(&'static str, String, Vec<u8>)>,
}

/// `what` under the name "x", as `a` has seen it last.
fn known<'a>(
    world: &'a World,
    a: &mut Test<'a>,
    people: &'a [Person; 2],
    local: &'a TestDisk,
    what: &str,
) -> Known {
    let root = a.root();
    let mut b = people[0].join(world, a);
    let mut c = people[1].join(world, a);
    let mut d = second(world, local);
    let mut folder = None;
    match what {
        "file" => drop(save(a, &root, "x", b"data")),
        "empty file" => drop(save(a, &root, "x", b"")),
        "link" => drop(a.create_link(&root, "x", "y", 4).unwrap()),
        _ => {
            let dir = mkdir(a, &root, "x");
            if what == "directory" {
                save(a, &dir, "inside", b"1");
            }
            folder = Some(dir);
        }
    }
    let first = a.get(&root, "x").unwrap();
    let path = header_path(&root, &first);
    let old = read(world, &path);
    let there = a.rename(&root, &first, &root, "z", 6).unwrap();
    let from = header_path(&root, &there);
    let between = read(world, &from);
    let renamed = |s: &mut Test<'_>, name: &str, mtime: i64| {
        bring(world, &from, &between);
        // Somebody was added since.
        s.refresh().unwrap();
        let item = s.get(&root, "z").unwrap();
        let item = s.rename(&root, &item, &root, name, mtime).unwrap();
        let path = header_path(&root, &item);
        let bytes = read(world, &path);
        world.disk.remove_file(&path).unwrap();
        (path, bytes)
    };
    // At once with what `a` does below, so with the same version. A device of
    // the same member would write the same.
    let (_, conflict) = renamed(&mut c, "x", 7);
    let (other_path, other) = renamed(&mut d, "y", 7);
    let (_, of_bob) = renamed(&mut b, "x", 7);
    bring(world, &from, &between);
    let item = a.rename(&root, &there, &root, "x", 8).unwrap();
    assert_eq!(header_path(&root, &item), path);
    a.revoke(&[people[0].id()]).unwrap();
    let item = a.get(&root, "x").unwrap();
    let good = read(world, &path);
    let mut forged = EntryFile::decode(&good).unwrap();
    forged.signature[0] ^= 1;
    assert!(conflict != good && of_bob != good);
    let neighbour = a.get(&root, "neighbour").unwrap();
    Known {
        in_place: vec![
            ("nothing", Vec::new()),
            ("junk", b"junk".to_vec()),
            ("a part of it", good[..good.len() / 2].to_vec()),
            ("a forgery", forged.encode()),
            ("an old version", old),
            ("a conflicting version", conflict),
            ("one of a former member", of_bob),
            (
                "another entry",
                read(world, &header_path(&root, &neighbour)),
            ),
        ],
        elsewhere: vec![("conflict under another name", other_path, other)],
        item,
        folder,
        good,
    }
}

/// The rule behind all of the above: a file or directory is there if its entry
/// is accepted in its place. Whatever stands there instead or lies beside, and
/// whatever a human has decided to ignore, it is told that it is gone.
#[test]
fn whatever_is_in_its_place_or_beside_it_what_is_gone_is_told() {
    let mut count = 0;
    for what in ["file", "empty file", "link", "directory", "empty directory"] {
        let (world, local) = (World::new(), TestDisk::new());
        let people = [Person::new(), Person::new()];
        let mut a = world.create();
        let root = a.root();
        let archive = mkdir(&mut a, &root, "archive");
        save(&mut a, &root, "neighbour", b"another");
        let known = known(&world, &mut a, &people, &local, what);
        assert!(is_clean(&look(&world, &mut a)));
        let path = header_path(&root, &known.item);
        let (folder, stem) = path.rsplit_once('/').unwrap();
        let stem = stem.strip_suffix(".clh").unwrap();
        let good = &known.good;
        let mut beside = vec![("nothing", String::new(), good.clone())];
        for (what, name) in [
            ("a copy", format!("{stem} (copy).clh")),
            (
                "a copy with a name of the format",
                format!("{stem}-DESKTOP.clh"),
            ),
            ("a copy in front", format!("copy of {stem}.clh")),
            ("a temporary file", "0123456789abcdef.tmp".into()),
            ("half renamed", format!("{stem}.clr")),
            ("half renamed to nowhere", "notes.clr".into()),
            ("in another case", format!("{stem}.CLH")),
            ("under another name", "AAAAAAAAAAAAAAAAAAAAAAAA.clh".into()),
        ] {
            beside.push((what, format!("{folder}/{name}"), good.clone()));
        }
        let moved = layout::entry_path(archive.id(), stem);
        beside.push(("in another directory", moved, good.clone()));
        beside.push((
            "in a doubled folder",
            format!("{folder} 2/{stem}.clh"),
            good.clone(),
        ));
        beside.extend(known.elsewhere.iter().cloned());

        let blocks = (what == "file").then(|| blocks_path(&known.item));
        let content = blocks.as_ref().map(|path| read(&world, path));
        for (in_place, bytes) in &known.in_place {
            for (what_beside, beside, copy) in &beside {
                // The copy that is the same as what is refused.
                let copies = [copy, bytes];
                let copies = &copies[..1 + usize::from(what_beside.starts_with("a copy"))];
                for copy in copies {
                    for has_content in [true, false] {
                        if !has_content && blocks.is_none() {
                            continue;
                        }
                        let case = format!("{what}: {in_place}, {what_beside}, {has_content}");
                        world.disk.remove_file(&path).unwrap();
                        if *in_place != "nothing" {
                            bring(&world, &path, bytes);
                        }
                        let parent = beside.rsplit_once('/').map_or("", |(parent, _)| parent);
                        let is_new = !beside.is_empty() && world.disk.create_dir(parent).is_ok();
                        if !beside.is_empty() {
                            bring(&world, beside, copy);
                        }
                        if let (Some(blocks), false) = (&blocks, has_content) {
                            world.disk.remove_file(blocks).unwrap();
                        }

                        let is_gone = |f: &Finding| match f.kind {
                            Kind::Missing => f.path.as_deref() == Some("/"),
                            Kind::HeaderMissing => {
                                let of = known.folder.as_ref().map(|dir| dir.id());
                                let of = of.map(layout::directory_path);
                                let has =
                                    |path: &Option<String>| path.as_ref() == Some(&f.disk_path);
                                has(&of) || has(&blocks) || [&path, beside].contains(&&f.disk_path)
                            }
                            // It speaks of that very file.
                            Kind::Alarm => f.disk_path == path,
                            _ => false,
                        };
                        let report = a.check(false).unwrap();
                        let findings = &report.findings;
                        assert!(findings.iter().any(is_gone), "{case}: {report:#?}");
                        for finding in findings {
                            if finding.id().is_some() && finding.kind != Kind::HeaderMissing {
                                a.ignore(finding).unwrap();
                            }
                        }
                        let report = a.check(false).unwrap();
                        let findings = &report.findings;
                        assert!(findings.iter().any(is_gone), "{case}, ignored: {report:#?}");
                        assert!(!findings.iter().any(|f| f.kind == Kind::Alarm), "{case}");
                        // No deletion leaves these behind.
                        let is_hinted = has_content && (blocks.is_some() || known.folder.is_some());
                        assert!(!is_hinted || !is_clean(&report), "{case}: {report:#?}");
                        for finding in findings.iter().filter(|f| f.kind == Kind::Ignored) {
                            a.stop_ignoring(finding).unwrap();
                        }

                        if !beside.is_empty() {
                            world.disk.remove_file(beside).unwrap();
                        }
                        if is_new {
                            world.disk.remove_dir(parent).unwrap();
                        }
                        bring(&world, &path, good);
                        if let (Some(blocks), Some(content)) = (&blocks, &content) {
                            bring(&world, blocks, content);
                        }
                        let report = a.check(false).unwrap();
                        assert!(
                            is_clean(&report) && report.findings.is_empty(),
                            "{case}: {report:#?}"
                        );
                        count += 1;
                    }
                }
            }
        }
    }
    assert!(count > 500, "{count}");
}

/// An import is killed at each step of storing a directory with a file. Its
/// temporary header is all that is there of the directory then.
#[test]
fn killed_import_says_that_running_it_again_finishes_it() {
    let mut hints = 0;
    for step in 0..40 {
        let world = World::with_push();
        let read = |s: &mut Test<'_>| {
            let root = s.root();
            let mut group = Group::default();
            let dir = s.add_dir(&mut group, &root, "photos", 1, "dir").unwrap();
            let dir = dir.unwrap();
            s.add_file(&mut group, &dir, "one", b"1", 1, "one").unwrap();
            group
        };
        let mut a = world.create();
        let group = read(&mut a);
        world.disk.fail_after(step, Fault::PowerLoss);
        a.store_group(group);
        // As if only the program had ended: what was written stays.
        world.disk.settle();
        world.disk.restart(1);
        drop(a);
        let mut a = world.open();
        let root = a.root();
        let report = look(&world, &mut a);
        if a.get(&root, "photos").is_ok() {
            continue;
        }
        let is_hint = |f: &&Finding| f.detail.contains("run the same import again");
        let count = report.findings.iter().filter(is_hint).count();
        assert_eq!(count == 0, report.is_complete, "{step}: {report:#?}");
        hints += count;
        let group = read(&mut a);
        assert!(a.store_group(group).is_empty());
        assert!(is_clean(&look(&world, &mut a)), "{step}");
    }
    assert!(hints > 0);
}

/// Another device gives a file another name and makes a new one of the old
/// name, as programs do that rotate logs. The one with the new name is not
/// here, so nothing names the content.
#[test]
fn file_replaced_elsewhere_is_told_while_its_content_is_there() {
    let (world, of_a, of_b) = (World::new(), TestDisk::new(), TestDisk::new());
    let mut first = world.create();
    let root = first.root();
    let mut a = second(&world, &of_a);
    let file = save(&mut first, &root, "log", b"years of work");
    a.list(&root).unwrap();
    let mut b = second(&world, &of_b);
    let item = b.get(&root, "log").unwrap();
    let moved = b.rename(&root, &item, &root, "log.1", 9).unwrap();
    save(&mut b, &root, "log", b"new");
    assert!(look(&world, &mut a).findings.is_empty());

    let path = header_path(&root, &moved);
    let header = read(&world, &path);
    world.disk.remove_file(&path).unwrap();
    for is_listed in [false, true] {
        if is_listed {
            a.list(&root).unwrap();
            drop(a);
            a = reopen(&world, &of_a);
        }
        let report = look(&world, &mut a);
        assert_eq!(kinds(&report), [Kind::HeaderMissing], "{report:#?}");
        assert!(!is_clean(&report));
        a.ignore(at(&report, &blocks_path(&file))).unwrap();
        let report = look(&world, &mut a);
        assert_eq!(kinds(&report), [Kind::Ignored]);
        a.stop_ignoring(&report.findings[0]).unwrap();
    }
    // Without it this is what every file looks like that another device has
    // replaced or deleted.
    let content = read(&world, &blocks_path(&file));
    world.disk.remove_file(&blocks_path(&file)).unwrap();
    assert!(look(&world, &mut a).findings.is_empty());
    bring(&world, &blocks_path(&file), &content);
    assert_eq!(kinds(&look(&world, &mut a)), [Kind::HeaderMissing]);
    bring(&world, &path, &header);
    assert!(look(&world, &mut a).findings.is_empty());
    a.list(&root).unwrap();

    // This device has deleted it: the content is only left over then, also
    // with a new file of that name.
    let item = a.get(&root, "log.1").unwrap();
    a.remove(&root, &item).unwrap();
    save(&mut a, &root, "log.1", b"another");
    bring(&world, &blocks_path(&file), &content);
    assert_eq!(kinds(&look(&world, &mut a)), [Kind::OrphanBlocks]);
}

/// The same with a directory. What was in it is told with it, and by itself
/// when nothing is left that would tell the directory.
#[test]
fn directory_replaced_elsewhere_does_not_hide_what_was_in_it() {
    let (world, of_a, of_b) = (World::new(), TestDisk::new(), TestDisk::new());
    let mut first = world.create();
    let root = first.root();
    let dir = mkdir(&mut first, &root, "years");
    let mut files = Vec::new();
    for name in ["one", "two", "three"] {
        files.push((dir.clone(), save(&mut first, &dir, name, b"work")));
    }
    let inner = mkdir(&mut first, &dir, "inner");
    files.push((inner.clone(), save(&mut first, &inner, "four", b"work")));
    let mut a = second(&world, &of_a);
    for dir in [&root, &dir, &inner] {
        a.list(dir).unwrap();
    }
    let mut b = second(&world, &of_b);
    let item = b.get(&root, "years").unwrap();
    let moved = b.rename(&root, &item, &root, "old", 9).unwrap();
    mkdir(&mut b, &root, "years");
    assert!(look(&world, &mut a).findings.is_empty());

    world.disk.remove_file(&header_path(&root, &moved)).unwrap();
    let folder = layout::directory_path(dir.id());
    let report = look(&world, &mut a);
    let told = |report: &Report, path: &str| {
        let is_it = |f: &&Finding| f.disk_path == path && f.kind == Kind::HeaderMissing;
        report.findings.iter().filter(is_it).count()
    };
    assert_eq!(told(&report, &folder), 1, "{report:#?}");

    // Its headers and their content too, but not its folder.
    for (dir, file) in &files {
        world.disk.remove_file(&header_path(dir, file)).unwrap();
        world.disk.remove_file(&blocks_path(file)).unwrap();
    }
    let inner_folder = layout::directory_path(inner.id());
    for (name, _) in world.disk.list(&folder).unwrap() {
        world.disk.remove_file(&format!("{folder}/{name}")).unwrap();
    }
    world.disk.remove_dir(&inner_folder).unwrap();
    let report = look(&world, &mut a);
    assert_eq!(kinds(&report), [Kind::HeaderMissing], "{report:#?}");
    assert_eq!(told(&report, &folder), 1);

    // To ignore that is not to agree to the loss of what was in it.
    a.ignore(&report.findings[0]).unwrap();
    let report = look(&world, &mut a);
    assert_eq!(kinds(&report), [Kind::Missing, Kind::Ignored]);
    let text = &at(&report, &folder).detail;
    assert!(
        text.contains(": 3 files or links and 1 directory"),
        "{text}"
    );

    world.disk.remove_dir(&folder).unwrap();
    for is_listed in [false, true] {
        if is_listed {
            a.list(&root).unwrap();
            drop(a);
            a = reopen(&world, &of_a);
        }
        let report = look(&world, &mut a);
        assert_eq!(kinds(&report), [Kind::Missing], "{report:#?}");
        let text = &at(&report, &folder).detail;
        assert!(
            text.contains(": 3 files or links and 1 directory"),
            "{text}"
        );
    }
}

/// A directory is ignored as gone, and what is left of its content goes only
/// later.
#[test]
fn ignored_directory_does_not_hide_a_later_loss_below_it() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let dir = mkdir(&mut a, &root, "years");
    let file = save(&mut a, &dir, "f", b"x");
    let item = a.get(&root, "years").unwrap();
    world.disk.remove_file(&header_path(&root, &item)).unwrap();
    world.disk.remove_file(&header_path(&dir, &file)).unwrap();
    let folder = layout::directory_path(dir.id());
    let report = look(&world, &mut a);
    let [of_dir, of_file] = [&folder, &blocks_path(&file)].map(|path| at(&report, path));
    assert_eq!([of_dir, of_file].map(|f| f.kind), [Kind::HeaderMissing; 2]);
    a.ignore(of_dir).unwrap();
    world.disk.remove_file(&blocks_path(&file)).unwrap();
    let report = look(&world, &mut a);
    assert_eq!(
        kinds(&report),
        [Kind::Missing, Kind::Ignored],
        "{report:#?}"
    );
    assert!(report.findings.iter().all(|f| f.disk_path == folder));

    // Without its folder the directory is gone like anything that was deleted,
    // and says it for what was in it.
    world.disk.remove_dir(&folder).unwrap();
    let report = look(&world, &mut a);
    assert_eq!(kinds(&report), [Kind::Missing], "{report:#?}");
    assert_eq!(report.findings[0].path.as_deref(), Some("/"));
}

/// Two directories that this device has seen in each other: none of the two
/// can say it for the other.
#[test]
fn directories_in_each_other_do_not_hide_their_loss() {
    let (world, local) = (World::new(), TestDisk::new());
    let mut a = world.create();
    let root = a.root();
    let one = mkdir(&mut a, &root, "one");
    let two = mkdir(&mut a, &root, "two");
    let mut b = second(&world, &local);
    let of_a = a.get(&root, "one").unwrap();
    let of_b = b.get(&root, "two").unwrap();
    a.rename(&root, &of_a, &two, "one", 1).unwrap();
    b.rename(&root, &of_b, &one, "two", 1).unwrap();
    a.list(&one).unwrap();
    for dir in [&one, &two] {
        let folder = layout::directory_path(dir.id());
        for (name, _) in world.disk.list(&folder).unwrap() {
            world.disk.remove_file(&format!("{folder}/{name}")).unwrap();
        }
        world.disk.remove_dir(&folder).unwrap();
    }
    let report = look(&world, &mut a);
    assert_eq!(kinds(&report), [Kind::Missing; 2], "{report:#?}");
}

/// A former member's version stands in the place of a directory, with all
/// that is in it.
#[test]
fn ignored_entry_does_not_hide_a_directory() {
    let (world, bob) = (World::new(), Person::new());
    let mut a = world.create();
    let root = a.root();
    let mut b = bob.join(&world, &mut a);
    let dir = mkdir(&mut a, &root, "years of work");
    save(&mut a, &dir, "f", b"1");
    let item = b.get(&root, "years of work").unwrap();
    b.rename(&root, &item, &root, "years", 9).unwrap();
    a.revoke(&[bob.id()]).unwrap();
    let report = look(&world, &mut a);
    a.ignore(&report.findings[0]).unwrap();
    for report in [report, look(&world, &mut a)] {
        let entry = &report.findings[0];
        assert!([Kind::FormerMember, Kind::Ignored].contains(&entry.kind));
        let gone = at(&report, &layout::directory_path(dir.id()));
        assert_eq!((gone.kind, gone.is_note), (Kind::HeaderMissing, false));
    }
}

/// What somebody has signed who may not write can turn out to contradict what is
/// known, once it is here that they may. That is something else to decide.
#[test]
fn ignoring_ends_when_the_reason_is_another() {
    let (world, bob, local) = (World::new(), Person::new(), TestDisk::new());
    let mut a = world.create();
    let root = a.root();
    let mut c = second(&world, &local);
    let file = save(&mut a, &root, "f", b"0");
    let paths = [header_path(&root, &file), blocks_path(&file)];
    let base = paths.each_ref().map(|path| read(&world, path));
    let mut b = bob.join_as(Role::Viewer, &world, &mut a);
    c.refresh().unwrap();
    let before = world.access_files();
    a.set_role(By::Me, &[bob.id()], Role::Editor).unwrap();
    save(&mut b, &root, "f", b"of bob");
    let of_b = read(&world, &paths[0]);
    for (path, bytes) in paths.iter().zip(&base) {
        bring(&world, path, bytes);
    }
    let new = world.hold_back(&before);
    save(&mut c, &root, "f", b"mine!!");
    bring(&world, &paths[0], &of_b);
    let report = c.check(false).unwrap();
    assert_eq!(kinds(&report), [Kind::FormerMember, Kind::HeaderMissing]);
    c.ignore(&report.findings[0]).unwrap();
    world.bring(&new);
    c.refresh().unwrap();
    assert_eq!(kinds(&c.check(false).unwrap()), [Kind::Alarm]);
}

/// Whoever has changed their mind is told again.
#[test]
fn ignoring_can_be_taken_back() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let junk = save(&mut a, &root, "junk", b"1");
    let gone = save(&mut a, &root, "gone", b"2");
    bring(&world, &header_path(&root, &junk), b"junk");
    world.disk.remove_file(&header_path(&root, &gone)).unwrap();
    for _ in 0..2 {
        let report = a.check(false).unwrap();
        assert!(!is_clean(&report));
        for finding in &report.findings {
            assert!(a.stop_ignoring(finding).is_err());
            a.ignore(finding).unwrap();
        }
        let ids: Vec<_> = report.findings.iter().map(Finding::id).collect();
        let report = a.check(false).unwrap();
        let ignored = report.findings.iter().filter(|f| f.kind == Kind::Ignored);
        for finding in ignored {
            assert!(ids.contains(&finding.id()) && a.ignore(finding).is_err());
            a.stop_ignoring(finding).unwrap();
        }
    }
}

/// What a former member has written is ignored until a member has signed it.
#[test]
fn ignored_entry_of_a_former_member_can_be_signed_again() {
    let (world, bob) = (World::new(), Person::new());
    let mut a = world.create();
    let root = a.root();
    let mut b = bob.join(&world, &mut a);
    let file = save(&mut b, &root, "unseen", b"by bob");
    a.revoke(&[bob.id()]).unwrap();
    let path = header_path(&root, &file);
    let of_bob = read(&world, &path);
    let report = a.check(false).unwrap();
    assert_eq!(kinds(&report), [Kind::FormerMember]);
    a.ignore(&report.findings[0]).unwrap();
    assert_eq!(kinds(&a.check(false).unwrap()), [Kind::Ignored]);
    assert!(matches!(
        load(&mut a, &root, "unseen"),
        Err(Error::FormerMember)
    ));
    let problem = a.list(&root).unwrap().problems.remove(0);
    a.sign_again(&root, &problem).unwrap();
    assert_eq!(load(&mut a, &root, "unseen").unwrap(), b"by bob");
    bring(&world, &path, &of_bob);
    assert_eq!(kinds(&a.check(false).unwrap()), [Kind::Alarm]);
}

/// The deletion on another device was interrupted, and what is left of it
/// stays for ever.
#[test]
fn content_without_its_header_can_be_ignored_until_that_is_back() {
    let world = World::new();
    let mut a = world.create();
    let root = a.root();
    let file = save(&mut a, &root, "f", b"data");
    mkdir(&mut a, &root, "trip");
    let trip = a.get(&root, "trip").unwrap();
    let paths = [&file, &trip].map(|item| header_path(&root, item));
    let headers = paths.each_ref().map(|path| read(&world, path));
    for _ in 0..2 {
        for path in &paths {
            world.disk.remove_file(path).unwrap();
        }
        let report = look(&world, &mut a);
        assert_eq!(kinds(&report), [Kind::HeaderMissing; 2]);
        for finding in &report.findings {
            a.ignore(finding).unwrap();
        }
        let report = look(&world, &mut a);
        assert_eq!(kinds(&report), [Kind::Ignored; 2]);
        for (path, bytes) in paths.iter().zip(&headers) {
            bring(&world, path, bytes);
        }
        assert!(a.check(false).unwrap().findings.is_empty());
    }
}

/// Whoever is known says with their signature where an entry belongs. Of anybody
/// else nothing is known until the change arrives that adds them.
#[test]
fn entry_in_a_wrong_place_waits_only_if_nobody_knows_its_signer() {
    let (world, bob, local) = (World::new(), Person::new(), TestDisk::new());
    let mut a = world.create();
    let root = a.root();
    let dir = mkdir(&mut a, &root, "dir");
    let mut c = second(&world, &local);
    c.list(&root).unwrap();
    let before = world.access_files();
    let mut b = bob.join(&world, &mut a);
    let by_a = save(&mut a, &root, "by a", b"1");
    let by_bob = save(&mut b, &root, "by bob", b"2");
    world.hold_back(&before);
    let moved = [by_a, by_bob].map(|item| {
        let to = header_path(&dir, &item);
        bring(&world, &to, &read(&world, &header_path(&root, &item)));
        to
    });
    let report = look(&world, &mut c);
    let kinds = moved.map(|path| at(&report, &path).kind);
    assert_eq!(kinds, [Kind::Invalid, Kind::NewerConfig]);
}

/// The names of the files about who has access are the hashes of what is in them.
#[test]
fn file_about_access_that_does_not_fit_its_name_is_told() {
    let (world, bob) = (World::new(), Person::new());
    let mut a = world.create();
    // One that has a copy of the first files only, for each of all.
    let locals: [TestDisk; 5] = std::array::from_fn(|_| TestDisk::new());
    let devices = locals.each_ref().map(|local| second(&world, local));
    let before = world.access_files();
    bob.add(&mut a).unwrap();
    let all = world.access_files();
    assert_eq!((before.len(), all.len()), (3, 5));
    for ((path, good), mut c) in all.iter().zip(devices) {
        let is_known = before.contains_key(path);
        let mut bad = good.clone();
        *bad.last_mut().unwrap() ^= 1;
        bring(&world, path, &bad);
        let report = c.check(false).unwrap();
        let found = at(&report, path);
        assert_eq!(found.kind, Kind::Foreign);
        let of_the_copy = found.detail.contains("has a copy and puts it back");
        assert_eq!(of_the_copy, is_known, "{}", found.detail);
        assert!(is_known || found.detail.contains("it is not used"));
        world.disk.set_readable(path, false);
        let report = c.check(false).unwrap();
        assert_eq!(at(&report, path).kind, Kind::Unreadable, "{path}");
        world.disk.set_readable(path, true);
        bring(&world, path, good);

        // Under its name but for the case, which only the right content proves.
        let name = path.strip_prefix("config/").unwrap();
        let upper = format!("config/{}", name.to_uppercase());
        world.disk.remove_file(path).unwrap();
        for (bytes, fix) in [(&bad, Fix::None), (good, Fix::Safe)] {
            bring(&world, &upper, bytes);
            let report = c.check(false).unwrap();
            let found = at(&report, &upper);
            assert_eq!((found.kind, found.fix()), (Kind::WrongCase, fix));
        }
        world.disk.remove_file(&upper).unwrap();
        bring(&world, path, good);
        assert!(c.check(false).unwrap().findings.is_empty());
    }
}
