use std::{
    slice,
    sync::{Arc, OnceLock},
};

use clatra_core::{
    people::{
        Draft, HashList, Made as MadeChange, NewEntry, NewWay, PublicKeys, RecoveryKey, Refusal,
        Wish, any_change, next_version_change, replace_ways,
    },
    types::Secret,
};
use clatra_storage::{
    disk::RealDisk,
    testing::{Fault, TempDir, TestDisk},
};

use super::*;

mod histories;

// Who is who. Nothing names the last one.
const OWNER: u8 = 1;
const DAILY: u8 = 2;
const ADMIN: u8 = 3;
const EDITOR: u8 = 4;
const VIEWER: u8 = 5;
const OTHER: u8 = 6;
const STRANGER: u8 = 9;

fn who(n: u8) -> &'static Identity {
    static ALL: [OnceLock<Identity>; 10] = [const { OnceLock::new() }; 10];
    ALL[usize::from(n)].get_or_init(|| Identity::from_seed(&Secret::from_bytes([n; 96])))
}

fn storage_of(owner: u8) -> [u8; 16] {
    *who(owner).id().first_chunk().unwrap()
}

fn storage() -> [u8; 16] {
    storage_of(OWNER)
}

/// A file as somebody has made it.
#[derive(Clone)]
struct Made {
    file: AccessFile,
    bytes: Vec<u8>,
    change: Option<Change>,
}

impl Made {
    fn new(kind: AccessKind, bytes: Vec<u8>) -> Made {
        let hash = Sha256::digest(&bytes).into();
        Made {
            file: AccessFile { kind, hash },
            bytes,
            change: None,
        }
    }

    fn hash(&self) -> Id {
        self.file.hash
    }

    fn path(&self) -> String {
        self.file.path()
    }

    fn copy_path(&self) -> String {
        let storage = data_encoding::HEXLOWER.encode(&storage());
        format!("{storage}/{}", self.path())
    }
}

fn says(n: u8, role: Role) -> NewEntry {
    NewEntry {
        keys: Arc::new(PublicKeys::of(who(n))),
        role,
        files: (role < Role::Editor).then(HashList::default),
        mark: false,
    }
}

fn with_mark(n: u8, role: Role) -> NewEntry {
    NewEntry {
        mark: true,
        ..says(n, role)
    }
}

/// Four members get its root, whatever it says.
fn change_in(storage_id: [u8; 16], by: u8, people: Vec<NewEntry>, known: &[Id]) -> Made {
    let to = [OWNER, DAILY, ADMIN, EDITOR].map(who);
    let (bytes, change) = any_change(who(by), &storage_id, people, known, &to);
    Made {
        change: Some(change),
        ..Made::new(AccessKind::Change, bytes)
    }
}

fn change(by: u8, people: Vec<NewEntry>, known: &[Id]) -> Made {
    change_in(storage(), by, people, known)
}

fn first() -> Made {
    static FIRST: OnceLock<Made> = OnceLock::new();
    let make = || {
        let people = vec![
            says(OWNER, Role::Owner),
            with_mark(DAILY, Role::Admin),
            says(ADMIN, Role::Admin),
            says(EDITOR, Role::Editor),
            says(VIEWER, Role::Viewer),
        ];
        change(OWNER, people, &[])
    };
    FIRST.get_or_init(make).clone()
}

fn newer_by(n: u8, body: &[u8]) -> Made {
    let bytes = next_version_change(who(n), &storage(), body);
    Made::new(AccessKind::Change, bytes)
}

/// The first ways of somebody, or the next ones in place of all `before`.
fn ways_of(n: u8, before: &[&Made]) -> Made {
    let ring = KeyRing::of([who(n)]);
    let read = |made: &&Made| WaysFile::read(&made.bytes, &made.hash(), &storage(), &ring);
    let before: Vec<_> = before.iter().map(read).collect::<Result<_, _>>().unwrap();
    let key_file = [n; 32];
    let recovery_key = RecoveryKey::entered(Secret::from_bytes([n; 32]));
    let new = match n {
        OWNER => NewWay::Recovery(&recovery_key),
        _ => NewWay::KeyFile(&key_file),
    };
    let file = replace_ways(who(n), &storage(), &before, |_| true, &[new]).unwrap();
    Made::new(AccessKind::Ways, file.bytes)
}

fn place(n: u8) -> Place {
    Place {
        dir_id: [n / 16; 16],
        name: format!("{n}.clh"),
    }
}

/// The header of a file by `by` under the root of a change.
fn header(n: u8, by: u8, root: Id) -> FileRef {
    FileRef {
        hash: [n; 32],
        signer: who(by).id(),
        root,
    }
}

fn put(folder: &TestDisk, all: &[&Made]) {
    for made in all {
        let store = Store::new(folder);
        store.put_access_file(&made.file, &made.bytes).unwrap();
    }
}

/// Writes past all checks.
fn overwrite(disk: &TestDisk, path: &str, bytes: &[u8]) {
    let _ = disk.create_dir("config");
    let _ = disk.remove_file(path);
    disk.create(path, bytes).unwrap();
}

fn empty(folder: &TestDisk) {
    for (path, _) in folder.files() {
        folder.remove_file(&path).unwrap();
    }
}

fn length_of(all: &[&Made]) -> usize {
    all.iter().map(|made| made.bytes.len()).sum()
}

/// Whether these are in the folder, and nothing else.
fn has_just(folder: &TestDisk, all: &[&Made]) -> bool {
    let files = all.iter().map(|one| (one.path(), one.bytes.clone()));
    folder.files()
        == files
            .collect::<BTreeMap<_, _>>()
            .into_iter()
            .collect::<Vec<_>>()
}

/// A device with its state.
struct Device {
    local: TestDisk,
    notes: Notes,
    /// The notes as they were saved, one part after the other.
    saved: Vec<Vec<u8>>,
    book: Option<Book>,
    now_ms: i64,
}

impl Device {
    fn new() -> Device {
        Device {
            local: TestDisk::new(),
            notes: Notes::default(),
            saved: Vec::new(),
            book: None,
            now_ms: 0,
        }
    }

    /// One that has just opened the storage for the first time.
    fn with(folder: &TestDisk) -> Device {
        let mut device = Device::new();
        device.open(folder);
        device
    }

    fn act<D: Disk, R>(
        &mut self,
        folder: D,
        act: impl FnOnce(&mut Option<Book>, &mut Shelf<'_, D, &TestDisk>) -> R,
    ) -> R {
        let (store, copies) = (Store::new(folder), Copies::new(&self.local, &storage()));
        self.now_ms += 1;
        let mut shelf = Shelf {
            store: &store,
            copies: &copies,
            notes: &mut self.notes,
            now_ms: self.now_ms,
        };
        let result = act(&mut self.book, &mut shelf);
        self.save();
        result
    }

    fn save(&mut self) {
        self.saved.extend(self.notes.changes().map(<[u8]>::to_vec));
        self.notes.mark_saved();
    }

    fn try_open<D: Disk>(&mut self, folder: D) -> Result<Looked, Error> {
        self.act(folder, |book, shelf| {
            let (opened, looked) = Book::open(shelf, &storage())?;
            *book = Some(opened);
            Ok(looked)
        })
    }

    fn open<D: Disk>(&mut self, folder: D) -> Looked {
        self.try_open(folder).unwrap()
    }

    /// The program ends and is started again.
    fn restart(&mut self, folder: &TestDisk) -> Looked {
        self.notes = Notes::restore(self.saved.iter().map(Vec::as_slice)).unwrap();
        self.open(folder)
    }

    fn try_look(&mut self, folder: &TestDisk) -> Result<Looked, Error> {
        self.act(folder, |book, shelf| book.as_mut().unwrap().refresh(shelf))
    }

    fn look(&mut self, folder: &TestDisk) -> Looked {
        self.try_look(folder).unwrap()
    }

    fn put_back<D: Disk>(&mut self, folder: D) -> Vec<News> {
        self.act(folder, |book, shelf| {
            let book = book.as_mut().unwrap();
            book.put_back(shelf.store, shelf.copies)
        })
    }

    fn saw(&mut self, folder: &TestDisk, seen: &[(u8, Option<FileRef>)]) -> Looked {
        let seen: Vec<_> = seen.iter().map(|(n, file)| (place(*n), *file)).collect();
        self.act(folder, |book, shelf| {
            book.as_mut().unwrap().saw(shelf, seen)
        })
    }

    fn saw_all(&mut self, folder: &TestDisk, files: &[(u8, FileRef)]) -> Looked {
        self.saw_all_but(folder, files, &[])
    }

    fn saw_all_but(
        &mut self,
        folder: &TestDisk,
        files: &[(u8, FileRef)],
        unread: &[Place],
    ) -> Looked {
        let files: Vec<_> = files.iter().map(|(n, file)| (place(*n), *file)).collect();
        let unread = unread.iter().cloned().collect();
        self.act(folder, |book, shelf| {
            book.as_mut().unwrap().saw_all(shelf, files, unread)
        })
    }

    fn go_on_without_unread(&mut self, told: &[Place]) {
        let told = told.iter().cloned().collect();
        self.book.as_mut().unwrap().go_on_without_unread(&told);
    }

    fn roots(&mut self, folder: &TestDisk, n: u8) -> Roots {
        self.act(folder, |book, shelf| {
            let book = book.as_ref().unwrap();
            book.open_roots(shelf.store, shelf.copies, &[who(n)])
        })
    }

    fn book(&self) -> &Book {
        self.book.as_ref().unwrap()
    }

    fn view(&self) -> &View {
        self.book().view().unwrap()
    }

    fn role(&self, n: u8) -> Role {
        self.view().role(&who(n).id())
    }

    fn waits(&self) -> Option<Wait> {
        self.book().waits_for(&self.notes)
    }

    fn missing(&self) -> Vec<Missing> {
        self.book().missing(&self.notes)
    }

    /// What the person would be asked about.
    fn asks_about(&self) -> Vec<What> {
        match self.waits() {
            None => Vec::new(),
            Some(Wait::Missing(missing)) => missing.iter().map(|one| one.what).collect(),
            other => panic!("{other:?}"),
        }
    }

    /// The person decides to go on without all that they are asked about.
    fn go_on(&mut self) {
        for what in self.asks_about() {
            self.go_on_without(what);
        }
        assert_eq!(self.waits(), None);
    }

    fn go_on_without(&mut self, what: What) {
        self.notes.go_on_without(what);
        self.save();
    }

    /// Of which files there are copies. Each has to be whole.
    fn copies(&self) -> BTreeSet<AccessFile> {
        let copies = Copies::new(&self.local, &storage());
        let files = copies.files().unwrap().items;
        for file in &files {
            let bytes = copies.read(file, 0).unwrap();
            assert_eq!(Sha256::digest(bytes)[..], file.hash);
        }
        files.into_iter().collect()
    }

    /// Makes a change as a program does, with all the answers there are. The
    /// only place where the tests do.
    fn make(&mut self, folder: &TestDisk, by: u8, wish: Wish) -> Result<MadeChange, Refusal> {
        self.act(folder, |book, shelf| {
            let book = book.as_ref().unwrap();
            let basis = book.basis(shelf.notes);
            let known = basis.known(shelf.store, shelf.copies, &[who(by)]).unwrap();
            // Otherwise it also has what files have named that are gone.
            if shelf.notes.naming().next().is_none() {
                assert_eq!(known.view(), book.view().unwrap());
            }
            let answers = book.wish(shelf.notes);
            let wish = Wish {
                goes_on_without: &answers.goes_on_without | &wish.goes_on_without,
                goes_on_without_all_named_by: answers.goes_on_without_all_named_by,
                ..wish
            };
            let draft = Draft::new(&known, who(by), wish)?;
            let told = draft.effects().clone();
            draft.sign(&told)
        })
    }
}

fn is_saved(looked: &Looked) -> bool {
    let failed = |news: &News| matches!(news, News::NotSaved(_));
    !looked.news.iter().any(failed)
}

fn files_of(all: &[&Made]) -> BTreeSet<AccessFile> {
    all.iter().map(|made| made.file).collect()
}

fn change_of(made: &Made) -> What {
    What::Change(made.hash())
}

/// What all of these say, worked out at once.
fn at_once(all: &[&Made], files: &[FileRef]) -> View {
    let changes = all.iter().filter_map(|made| made.change.as_ref());
    View::new(&storage(), changes.map(Facts::from), files).unwrap()
}

/// Somebody was added, somebody removed, and two people have ways to sign in.
fn some_files() -> [Made; 5] {
    static SOME: OnceLock<[Made; 5]> = OnceLock::new();
    let make = || {
        let first = first();
        let second = change(ADMIN, vec![says(OTHER, Role::Editor)], &[first.hash()]);
        let known = [first.hash(), second.hash()];
        let removal = change(OWNER, vec![says(VIEWER, Role::Nobody)], &known);
        [
            first,
            second,
            removal,
            ways_of(DAILY, &[]),
            ways_of(OTHER, &[]),
        ]
    };
    SOME.get_or_init(make).clone()
}

fn folder_with(all: &[&Made]) -> TestDisk {
    let folder = TestDisk::new();
    put(&folder, all);
    folder
}

fn on_both_disks(test: impl Fn(TestDisk)) {
    test(TestDisk::new());
    test(TestDisk::ignoring_case());
}

// Reading and copies.

#[test]
fn lost_copies_are_made_again_and_leftovers_removed() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    let folder = folder_with(&all);
    let mut device = Device::with(&folder);
    for made in [all[2], all[4]] {
        device.local.remove_file(&made.copy_path()).unwrap();
    }
    let looked = device.look(&folder);
    assert_eq!(device.copies(), files_of(&all));
    assert!(!looked.are_others_kept);
    assert_eq!(device.waits(), None);

    let left = all[0].copy_path().replace(".clc", ".tmp");
    device.local.create(&left, b"half").unwrap();
    device.restart(&folder);
    assert!(device.local.len(&left).is_err());
    assert_eq!(device.copies(), files_of(&all));
}

#[test]
fn everything_is_copied_and_then_read_from_the_copies() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    let folder = folder_with(&all);
    let mut device = Device::new();
    let looked = device.open(&folder);
    let view = at_once(&all, &[]);
    assert_eq!(device.view(), &view);
    assert_eq!(device.waits(), None);
    assert_eq!(device.copies(), files_of(&all));
    let arrived: BTreeSet<Id> = looked.arrived.iter().copied().collect();
    assert_eq!(arrived, view.kept().copied().collect());
    assert!(looked.are_others_kept && looked.news.is_empty());
    assert!(device.put_back(&folder).is_empty());
    assert!(has_just(&folder, &all));

    // Nothing of the folder is needed any more. But to see whether it is
    // damaged each file is read once at a look, as long as there are few.
    let before = folder.bytes_read();
    let looked = device.restart(&folder);
    assert_eq!(folder.bytes_read(), before + length_of(&all));
    assert_eq!(device.view(), &view);
    assert!(looked.arrived.is_empty() && looked.are_others_kept);
    assert_eq!(device.book().ways().len(), 2);
    let looked = device.look(&folder);
    assert!(looked.arrived.is_empty() && !looked.are_others_kept);
    assert_eq!(folder.bytes_read(), before + 2 * length_of(&all));
    let syncs = folder.syncs();
    assert!(device.put_back(&folder).is_empty());
    assert_eq!(folder.syncs(), syncs);
}

#[test]
fn emptied_folder_is_filled_again_and_again() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    let folder = folder_with(&all);
    let mut device = Device::with(&folder);
    for round in 0..4 {
        empty(&folder);
        if round == 3 {
            // With the folder gone too, only the one of the entries says that
            // there is a storage at all.
            folder.remove_dir("config").unwrap();
            assert!(matches!(device.try_look(&folder), Err(Error::NoStorage)));
            assert!(matches!(device.try_open(&folder), Err(Error::NoStorage)));
            folder.create_dir("d").unwrap();
        }
        let looked = match round % 2 {
            0 => device.look(&folder),
            _ => device.restart(&folder),
        };
        assert!(looked.arrived.is_empty());
        assert_eq!(device.view(), &at_once(&all, &[]));
        assert_eq!(device.waits(), None);
        // Whoever only looks writes nothing there.
        assert!(folder.files().is_empty());
        let news = device.put_back(&folder);
        assert!(matches!(news[..], [News::PutBack(5)]), "{news:?}");
        assert!(has_just(&folder, &all));
    }
}

#[test]
fn cut_longer_and_damaged_files_are_replaced() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    on_both_disks(|folder| {
        put(&folder, &all);
        let mut device = Device::with(&folder);
        let (path, bytes) = (all[1].path(), &all[1].bytes);
        let longer = [bytes, &b"x"[..]].concat();
        for wrong in [&bytes[..bytes.len() / 2], &[], &longer] {
            overwrite(&folder, &path, wrong);
            // Its length is compared when the storage is opened.
            device.restart(&folder);
            assert_eq!(device.view(), &at_once(&all, &[]));
            let news = device.put_back(&folder);
            assert!(matches!(news[..], [News::PutBack(1)]), "{news:?}");
            assert!(has_just(&folder, &all));
        }

        let mut damaged = bytes.clone();
        damaged[bytes.len() / 2] ^= 1;
        overwrite(&folder, &path, &damaged);
        // To a new device it is as if it did not exist.
        let new = Device::with(&folder);
        assert_eq!(new.asks_about(), [change_of(all[1])]);
        assert!(!new.copies().contains(&all[1].file));
        // What the system does not give is not damaged.
        folder.set_readable(&all[2].path(), false);
        let compared = device.act(&folder, |book, shelf| {
            book.as_mut().unwrap().compare_whole(shelf.store)
        });
        assert_eq!(compared, [all[1].file]);
        device.look(&folder);
        folder.set_readable(&all[2].path(), true);
        let news = device.put_back(&folder);
        assert!(matches!(news[..], [News::PutBack(1)]), "{news:?}");
        assert!(has_just(&folder, &all));
    });
}

/// Without a new start. Only some lengths are compared at each look, but each
/// has its turn.
#[test]
fn files_cut_short_later_are_replaced_too() {
    let first = first();
    let known = [first.hash()];
    let mut all = vec![first];
    all.extend((0..LENGTHS + 6).map(|_| change(DAILY, vec![], &known)));
    let all: Vec<&Made> = all.iter().collect();
    let folder = folder_with(&all);
    let mut device = Device::with(&folder);
    device.look(&folder);
    for made in &all {
        overwrite(&folder, &made.path(), &made.bytes[..100]);
    }
    for _ in 0..2 {
        device.look(&folder);
        device.put_back(&folder);
    }
    assert!(has_just(&folder, &all));
    device.look(&folder);
    assert!(device.put_back(&folder).is_empty());
}

fn damage(folder: &TestDisk, made: &Made, at: usize) {
    let mut damaged = made.bytes.clone();
    damaged[at] ^= 1;
    overwrite(folder, &made.path(), &damaged);
}

/// Everybody who has no copy would not see such a change, and nobody would tell
/// them.
#[test]
fn damage_that_leaves_the_length_as_it_was_is_found_by_every_device_with_a_copy() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    let folder = folder_with(&all);
    let mut device = Device::with(&folder);
    for made in &all {
        for at in [0, made.bytes.len() / 2, made.bytes.len() - 1] {
            for restarts in [false, true] {
                damage(&folder, made, at);
                match restarts {
                    true => device.restart(&folder),
                    false => device.look(&folder),
                };
                let news = device.put_back(&folder);
                assert!(matches!(news[..], [News::PutBack(1)]), "{news:?}");
                assert!(has_just(&folder, &all));
                let before = folder.bytes_read();
                assert!(device.put_back(&folder).is_empty());
                assert_eq!(folder.bytes_read(), before);
            }
        }
    }
    // Whoever only checks the storage changes nothing.
    damage(&folder, all[0], 9);
    let syncs = folder.syncs();
    let book = Book::look_only(&Store::new(&folder), &storage()).unwrap();
    assert!(book.view().is_none());
    assert_eq!(folder.syncs(), syncs);
}

#[test]
fn every_file_has_its_turn_to_be_compared_whole() {
    let first = first();
    let known = [first.hash()];
    let mut all = vec![first];
    all.extend((0..80).map(|_| change(DAILY, vec![], &known)));
    let all: Vec<&Made> = all.iter().collect();
    let length = length_of(&all);
    let most = usize::try_from(WHOLE).unwrap();
    assert!(length > 2 * most, "{length}");
    let folder = folder_with(&all);
    let mut device = Device::with(&folder);
    all.iter().for_each(|made| damage(&folder, made, 1000));
    let looks = length / most + 1;
    for _ in 0..looks {
        let before = folder.bytes_read();
        device.look(&folder);
        let read = folder.bytes_read() - before;
        // The last one at a look has its turn only by chance.
        assert!(read > most / 2 && read < most + 20_000, "{read}");
    }
    // One that was found is not forgotten if nothing could be put back then.
    let news = device.put_back(&folder);
    let [News::PutBack(count)] = news[..] else {
        panic!("{news:?}");
    };
    assert!(count >= all.len() - looks, "{count}");

    // Most programs look once and end.
    all.iter().for_each(|made| damage(&folder, made, 1000));
    let starts = (0..200).find(|_| {
        device.restart(&folder);
        device.put_back(&folder);
        has_just(&folder, &all)
    });
    assert!(starts > Some(1), "{starts:?}");
}

/// It would take long before each write.
#[test]
fn large_file_is_compared_whole_only_now_and_then() {
    let first = first();
    let small = change(ADMIN, vec![], &[first.hash()]);
    let names = (0..12_000_u32).map(|n| Sha256::digest(n.to_be_bytes()).into());
    let names: Vec<Id> = names.chain([first.hash()]).collect();
    let large = change(ADMIN, vec![], &names);
    assert!(large.bytes.len() as u64 > WHOLE);
    let folder = folder_with(&[&first, &small, &large]);
    let mut device = Device::with(&folder);
    let read = (0..40).map(|_| {
        let before = folder.bytes_read();
        device.look(&folder);
        folder.bytes_read() - before
    });
    let count = read.filter(|read| *read >= large.bytes.len()).count();
    assert!((1..40).contains(&count), "{count}");
    for made in [&first, &small, &large] {
        damage(&folder, made, 1000);
    }
    let looks = (0..200).find(|_| {
        device.look(&folder);
        device.put_back(&folder);
        has_just(&folder, &[&first, &small, &large])
    });
    assert!(looks.is_some());
}

/// The names that a file can have instead of its own.
fn wrong_names(path: &str) -> [String; 2] {
    let upper = path.to_uppercase().replace("CONFIG/", "config/");
    [upper, layout::renaming_path(path)]
}

#[test]
fn misnamed_files_are_read_and_get_their_names_back() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    on_both_disks(|folder| {
        for made in [all[2], all[3]] {
            for wrong in wrong_names(&made.path()) {
                empty(&folder);
                put(&folder, &all);
                let known = Device::with(&folder);
                folder.rename(&made.path(), &wrong).unwrap();
                for mut device in [Device::with(&folder), known] {
                    device.look(&folder);
                    assert_eq!(device.view(), &at_once(&all, &[]), "{wrong}");
                    assert_eq!(device.copies(), files_of(&all));
                    let before = folder.bytes_read();
                    let news = device.put_back(&folder);
                    assert!(matches!(news[..], [News::PutBack(1)]), "{news:?}");
                    assert!(has_just(&folder, &all), "{wrong}");
                    // It was only renamed, after a look at what is in it.
                    let read = folder.bytes_read() - before;
                    assert!(read <= 2 * made.bytes.len());
                    device.look(&folder);
                    assert!(device.put_back(&folder).is_empty());
                    folder.rename(&made.path(), &wrong).unwrap();
                }
            }
        }
    });
}

/// Where case is ignored, the content is found under the right name and nobody
/// lacks it. Only a person can take the other file away.
#[test]
fn name_that_cannot_be_given_back_is_told_once_and_then_left_alone() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    let made = all[2];
    let [upper, aside] = wrong_names(&made.path());
    for beside in [&b""[..], &made.bytes] {
        let folder = TestDisk::ignoring_case();
        put(&folder, &all);
        let mut device = Device::with(&folder);
        folder.rename(&made.path(), &upper).unwrap();
        folder.create(&aside, beside).unwrap();
        for round in 0..3 {
            device.look(&folder);
            let (before, syncs) = (folder.bytes_read(), folder.syncs());
            let news = device.put_back(&folder);
            if round == 0 {
                let is_told = matches!(&news[..], [News::InTheWay { path }] if *path == aside);
                assert!(is_told, "{news:?}");
            } else {
                assert!(news.is_empty(), "{news:?}");
                assert_eq!(folder.bytes_read(), before);
            }
            assert_eq!(folder.syncs(), syncs);
        }
        // With one name more it is tried again, and nobody is told again.
        let name = made.path().replace("config/", "");
        let placeholder = format!("config/.{name}.icloud");
        folder.create(&placeholder, b"").unwrap();
        device.look(&folder);
        assert!(device.put_back(&folder).is_empty());
        folder.remove_file(&placeholder).unwrap();
        // What is damaged there is still found and replaced.
        for wrong in [&[&made.bytes[1..], b"x"].concat(), &made.bytes[1..]] {
            overwrite(&folder, &upper, wrong);
            device.restart(&folder);
            assert!(matches!(device.put_back(&folder)[..], [News::PutBack(1)]));
            assert_eq!(folder.read(&made.path(), 1 << 20).unwrap(), made.bytes);
        }
        device.look(&folder);
        let news = device.put_back(&folder);
        assert!(matches!(&news[..], [News::InTheWay { .. }]), "{news:?}");
        overwrite(&folder, &upper, &made.bytes[1..]);
        for _ in 0..3 {
            device.look(&folder);
            let news = device.put_back(&folder);
            assert!(
                !news
                    .iter()
                    .any(|news| matches!(news, News::InTheWay { .. }))
            );
        }
        assert_eq!(folder.read(&made.path(), 1 << 20).unwrap(), made.bytes);

        // As soon as that file is gone the name is given back.
        folder.remove_file(&aside).unwrap();
        device.look(&folder);
        let news = device.put_back(&folder);
        assert!(matches!(news[..], [News::PutBack(1)]), "{news:?}");
        assert!(has_just(&folder, &all));
    }
}

/// By the time that a damaged file is to be put back, another device has done it.
#[test]
fn file_that_is_there_again_beside_another_one_needs_nobody() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    for is_damaged in [true, false] {
        let folder = folder_with(&all);
        let mut device = Device::with(&folder);
        let [upper, _] = wrong_names(&all[1].path());
        folder.create(&upper, &all[1].bytes).unwrap();
        match is_damaged {
            true => damage(&folder, all[1], 9),
            false => folder.remove_file(&all[1].path()).unwrap(),
        }
        device.look(&folder);
        put(&folder, &all);
        let news = device.put_back(&folder);
        assert!(news.is_empty(), "{news:?}");
    }
}

#[test]
fn damaged_file_with_a_wrong_name_is_replaced_and_renamed() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    let right = all[2].path();
    let [upper, aside] = wrong_names(&right);
    on_both_disks(|folder| {
        for wrong in [&upper, &aside] {
            empty(&folder);
            put(&folder, &all);
            let mut device = Device::with(&folder);
            folder.rename(&right, wrong).unwrap();
            let is_same_name = *wrong == upper && folder.len(&right).is_ok();
            overwrite(&folder, wrong, b"cut");
            for _ in 0..3 {
                device.look(&folder);
                device.put_back(&folder);
            }
            assert_eq!(folder.read(&right, 1 << 20).unwrap(), all[2].bytes);
            // Nothing in the folder is ever deleted, so if both names can be
            // there, both stay.
            assert_eq!(has_just(&folder, &all), is_same_name, "{wrong}");
            let count = all.len() + usize::from(!is_same_name);
            assert_eq!(folder.files().len(), count);
            // And nothing is written at every look.
            let syncs = folder.syncs();
            device.look(&folder);
            assert!(device.put_back(&folder).is_empty());
            assert_eq!(folder.syncs(), syncs);
        }
    });
}

#[test]
fn second_storage_in_the_folder_is_left_alone() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    let folder = folder_with(&all);
    let theirs = vec![
        says(STRANGER, Role::Owner),
        with_mark(OTHER, Role::Admin),
        says(OWNER, Role::Editor),
    ];
    let other = change_in(storage_of(STRANGER), STRANGER, theirs, &[]);
    put(&folder, &[&other]);
    let mut device = Device::with(&folder);
    assert_eq!(device.view(), &at_once(&all, &[]));
    assert_eq!(device.waits(), None);
    assert_eq!(device.copies(), files_of(&all));
    folder.remove_file(&other.path()).unwrap();
    device.look(&folder);
    assert!(device.put_back(&folder).is_empty());

    // Asked for the other storage, it finds only that one.
    put(&folder, &[&other]);
    let book = Book::look_only(&Store::new(&folder), &storage_of(STRANGER)).unwrap();
    assert_eq!(book.view().unwrap().members().count(), 3);
    assert_eq!(book.changes().len(), 1);
}

#[test]
fn something_in_the_way_does_not_stop_the_rest() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    let folder = folder_with(&all);
    let mut device = Device::with(&folder);
    empty(&folder);
    folder.create_dir(&all[0].path()).unwrap();
    device.look(&folder);
    let news = device.put_back(&folder);
    let [News::InTheWay { path }, News::PutBack(4)] = &news[..] else {
        panic!("{news:?}");
    };
    assert_eq!(*path, all[0].path());
    assert!(has_just(&folder, &all[1..]));
    // The person is told once, and nothing is written for it.
    let syncs = folder.syncs();
    device.look(&folder);
    assert!(device.put_back(&folder).is_empty());
    assert_eq!(folder.syncs(), syncs);
    assert_eq!(device.waits(), None);
    // As soon as it is gone the file is put there.
    folder.remove_dir(&all[0].path()).unwrap();
    device.look(&folder);
    assert!(matches!(device.put_back(&folder)[..], [News::PutBack(1)]));
    assert!(has_just(&folder, &all));

    // The same for the whole folder.
    empty(&folder);
    folder.remove_dir("config").unwrap();
    folder.create("config", b"").unwrap();
    device.restart(&folder);
    assert_eq!(device.view(), &at_once(&all, &[]));
    let news = device.put_back(&folder);
    assert!(matches!(&news[..], [News::InTheWay { path }] if path == "config"));
    assert!(device.put_back(&folder).is_empty());
}

#[cfg(unix)]
#[test]
fn link_in_the_way_is_not_followed() {
    let all = some_files();
    let folder = folder_with(&all.iter().collect::<Vec<_>>());
    let mut device = Device::with(&folder);
    let dir = TempDir::new();
    let real = RealDisk::new(dir.path());
    std::fs::create_dir(dir.path().join("config")).unwrap();
    let target = dir.path().join("target");
    std::fs::write(&target, b"mine").unwrap();
    let link = dir.path().join(all[0].path());
    std::os::unix::fs::symlink(&target, &link).unwrap();

    device.open(&real);
    let news = device.put_back(&real);
    let [News::InTheWay { path }, News::PutBack(4)] = &news[..] else {
        panic!("{news:?}");
    };
    assert_eq!(*path, all[0].path());
    assert_eq!(std::fs::read(&target).unwrap(), b"mine");
    assert!(link.symlink_metadata().unwrap().is_symlink());
}

#[cfg(unix)]
#[test]
fn folder_that_may_only_be_read_still_opens() {
    use std::{
        fs::{Permissions, remove_file, set_permissions},
        os::unix::fs::PermissionsExt,
    };

    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    let dir = TempDir::new();
    let real = RealDisk::new(dir.path());
    let store = Store::new(&real);
    for made in &all {
        store.put_access_file(&made.file, &made.bytes).unwrap();
    }
    let mut device = Device::new();
    device.open(&real);
    for made in &all[..2] {
        remove_file(dir.path().join(made.path())).unwrap();
    }
    let config = dir.path().join("config");
    set_permissions(&config, Permissions::from_mode(0o555)).unwrap();
    device.open(&real);
    let news = device.put_back(&real);
    let again = device.put_back(&real);
    set_permissions(&config, Permissions::from_mode(0o755)).unwrap();
    assert_eq!(device.view(), &at_once(&all, &[]));
    assert_eq!(device.waits(), None);
    let [News::NotPutBack { files: 2, error }] = &news[..] else {
        panic!("{news:?}");
    };
    assert_eq!(error.kind(), ErrorKind::PermissionDenied);
    assert!(again.is_empty());
    assert!(matches!(device.put_back(&real)[..], [News::PutBack(2)]));
}

#[test]
fn disk_that_takes_nothing_is_told_once_and_one_failure_stops_nothing() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    let folder = folder_with(&all);
    let mut device = Device::with(&folder);
    empty(&folder);
    folder.fail_after(0, Fault::ReadOnly);
    device.look(&folder);
    let syncs = folder.syncs();
    let before = device.local.bytes_read();
    let news = device.put_back(&folder);
    // After the first one no other is tried.
    let read = device.local.bytes_read() - before;
    assert!(all.iter().any(|made| made.bytes.len() == read));
    let is_right = matches!(
        &news[..],
        [News::NotPutBack { files: 5, error }] if error.kind() == ErrorKind::ReadOnlyFilesystem
    );
    assert!(is_right, "{news:?}");
    device.look(&folder);
    assert!(device.put_back(&folder).is_empty());
    assert!(folder.syncs() - syncs <= 2);
    assert_eq!(device.view(), &at_once(&all, &[]));
    folder.resume();

    let mut failed = 0;
    for step in 0..30 {
        empty(&folder);
        device.restart(&folder);
        folder.fail_after(step, Fault::Once);
        let news = device.put_back(&folder);
        if matches!(
            news[..],
            [News::NotPutBack { files: 1, .. }, News::PutBack(4)]
        ) {
            failed += 1;
        } else {
            assert!(matches!(news[..], [News::PutBack(5)]), "{news:?}");
        }
        folder.resume();
        device.look(&folder);
        device.put_back(&folder);
        for made in &all {
            assert_eq!(folder.read(&made.path(), 1 << 20).unwrap(), made.bytes);
        }
    }
    assert!(failed > 10, "{failed}");
}

#[test]
fn file_that_may_not_be_replaced_does_not_stop_the_rest() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    for refused in &all {
        let folder = folder_with(&all);
        let mut device = Device::with(&folder);
        empty(&folder);
        folder.set_replaceable(&refused.path(), false);
        device.look(&folder);
        let news = device.put_back(&folder);
        let is_right = matches!(
            &news[..],
            [News::NotPutBack { files: 1, error }, News::PutBack(4)]
                if error.kind() == ErrorKind::PermissionDenied
        );
        assert!(is_right, "{news:?}");
        folder.set_replaceable(&refused.path(), true);
        device.look(&folder);
        assert!(matches!(device.put_back(&folder)[..], [News::PutBack(1)]));
        assert!(has_just(&folder, &all));
    }
}

#[test]
fn unreadable_change_is_missing_and_a_damaged_one_is_not() {
    let all = some_files();
    let folder = folder_with(&all.iter().collect::<Vec<_>>());
    let removal = &all[2];
    let path = removal.path();
    folder.set_readable(&path, false);
    let mut device = Device::new();
    let looked = device.open(&folder);
    assert!(matches!(&looked.news[..], [News::Unread { path: told }] if *told == path));
    assert_eq!(device.role(VIEWER), Role::Viewer);
    assert_eq!(device.asks_about(), [change_of(removal)]);
    let trace = Trace::Unread { path: path.clone() };
    assert_eq!(device.missing()[0].traces, [trace]);
    // Told once, and asked until there is an answer.
    assert!(device.look(&folder).news.is_empty());
    assert_eq!(device.missing()[0].since_ms, Some(1));
    device.go_on();
    device.restart(&folder);
    assert_eq!(device.waits(), None);

    folder.set_readable(&path, true);
    assert_eq!(device.look(&folder).arrived, [removal.hash()]);
    assert_eq!(device.role(VIEWER), Role::Nobody);
    assert_eq!(device.missing(), []);
    assert!(!device.notes.goes_on_without(&change_of(removal)));

    // With a copy it does not matter.
    folder.set_readable(&path, false);
    assert!(device.restart(&folder).news.is_empty());
    assert_eq!(device.waits(), None);
    // Anybody can leave one with a name that does not fit.
    let made = Made::new(AccessKind::Change, b"other".into());
    overwrite(&folder, &made.path(), b"damaged");
    device.look(&folder);
    assert_eq!(device.waits(), None);
    // Ways take nothing away from anybody.
    let ways = ways_of(ADMIN, &[]);
    put(&folder, &[&ways]);
    folder.set_readable(&ways.path(), false);
    assert!(matches!(
        device.look(&folder).news[..],
        [News::Unread { .. }]
    ));
    assert_eq!(device.waits(), None);
}

/// The person is told of a file that is there, and once.
#[test]
fn change_that_cannot_be_read_when_it_is_to_be_kept_is_told_by_the_name_that_it_has() {
    let first = first();
    let lowers = change(OWNER, vec![says(ADMIN, Role::Editor)], &[first.hash()]);
    let late = change(ADMIN, vec![says(VIEWER, Role::Nobody)], &[first.hash()]);
    let known = [&first, &lowers, &late].map(Made::hash);
    let names_it = change(OWNER, vec![], &known);
    let [upper, _] = wrong_names(&late.path());
    let placeholder = late.path().replace("config/", "config/.") + ".icloud";
    for left in [upper, placeholder] {
        let folder = folder_with(&[&first, &lowers, &late]);
        let mut device = Device::with(&folder);
        assert!(!device.copies().contains(&late.file));
        put(&folder, &[&names_it]);
        folder.rename(&late.path(), &left).unwrap();
        folder.set_readable(&left, false);
        let looked = device.look(&folder);
        assert!(matches!(&looked.news[..], [News::Unread { path }] if *path == left));
        assert!(device.look(&folder).news.is_empty());
        assert_eq!(device.asks_about(), [change_of(&late)]);
    }
}

#[test]
fn file_that_is_not_downloaded_is_missing_and_put_back() {
    let all = some_files();
    let folder = folder_with(&all.iter().collect::<Vec<_>>());
    let removal = &all[2];
    let mut known = Device::with(&folder);
    let name = removal.path().replace("config/", "");
    folder.remove_file(&removal.path()).unwrap();
    for placeholder in [
        format!("config/.{name}.icloud"),
        format!("config/{name}.nextcloud"),
    ] {
        overwrite(&folder, &placeholder, b"placeholder");
        let mut new = Device::with(&folder);
        assert_eq!(new.asks_about(), [change_of(removal)]);
        new.go_on();
        known.look(&folder);
        assert_eq!(known.waits(), None);
        // Anybody can have left a file with this name.
        assert!(matches!(known.put_back(&folder)[..], [News::PutBack(1)]));
        assert_eq!(new.look(&folder).arrived, [removal.hash()]);
        folder.remove_file(&placeholder).unwrap();
        folder.remove_file(&removal.path()).unwrap();
    }
}

/// The keys of its signer come at the same look, in any order of the hashes.
#[test]
fn placeholder_does_not_hide_the_whole_file_beside_it() {
    let first = first();
    let raised = change(OWNER, vec![says(OTHER, Role::Admin)], &[first.hash()]);
    for _ in 0..8 {
        let people = vec![says(VIEWER, Role::Nobody)];
        let theirs = change(OTHER, people, &[first.hash(), raised.hash()]);
        let folder = folder_with(&[&first, &raised, &theirs]);
        let name = theirs.path().replace("config/", "");
        let placeholder = format!("config/.{name}.icloud");
        overwrite(&folder, &placeholder, b"placeholder");
        let device = Device::with(&folder);
        assert_eq!(device.waits(), None);
        assert_eq!(device.role(VIEWER), Role::Nobody);
    }
}

/// Of two files with the same content the one with the right name is read first.
#[test]
fn file_that_cannot_be_read_does_not_hide_the_whole_one_with_another_name() {
    let first = first();
    let removal = change(OWNER, vec![says(VIEWER, Role::Nobody)], &[first.hash()]);
    let folder = folder_with(&[&first, &removal]);
    for name in wrong_names(&removal.path()) {
        folder.create(&name, &removal.bytes).unwrap();
        folder.set_readable(&removal.path(), false);
        let device = Device::with(&folder);
        assert_eq!(device.waits(), None);
        assert_eq!(device.role(VIEWER), Role::Nobody);
        folder.remove_file(&name).unwrap();
    }
}

#[test]
fn bad_copy_is_made_again_or_told() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    let folder = folder_with(&all);
    let mut device = Device::with(&folder);
    for made in [all[1], all[3]] {
        overwrite(&device.local, &made.copy_path(), b"damaged");
    }
    let looked = device.restart(&folder);
    assert_eq!(device.view(), &at_once(&all, &[]));
    assert_eq!(device.waits(), None);
    assert!(looked.news.is_empty() && device.put_back(&folder).is_empty());
    assert_eq!(device.copies().len(), 5);

    // One that the system does not give is no better.
    let mut other = Device::with(&folder);
    other.local.set_readable(&all[2].copy_path(), false);
    folder.remove_file(&all[2].path()).unwrap();
    let looked = other.restart(&folder);
    assert!(matches!(&looked.news[..], [News::BadCopy(file)] if *file == all[2].file));
    assert_eq!(other.asks_about(), [change_of(all[2])]);
    put(&folder, &[all[2]]);

    // Nowhere is one that is whole.
    let second = all[1];
    overwrite(&device.local, &second.copy_path(), b"damaged");
    folder.remove_file(&second.path()).unwrap();
    let looked = device.restart(&folder);
    assert!(matches!(&looked.news[..], [News::BadCopy(file)] if *file == second.file));
    assert_eq!(device.role(OTHER), Role::Nobody);
    let missing = device.missing();
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].what, change_of(second));
    let named = Trace::Change(all[2].hash());
    assert_eq!(missing[0].traces, [named, Trace::Lost]);
    // It is not read at every look, for it can be large.
    let before = device.local.bytes_read();
    device.look(&folder);
    assert!(device.local.bytes_read() - before <= b"damaged".len());
    // And it never gets into the folder.
    device.put_back(&folder);
    assert!(folder.len(&second.path()).is_err());

    put(&folder, &[second]);
    device.look(&folder);
    assert_eq!(device.waits(), None);
    assert_eq!(device.role(OTHER), Role::Editor);
}

/// That an earlier copy was flushed says nothing about the next one.
#[test]
fn copy_that_is_made_again_and_not_flushed_is_none() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    let folder = folder_with(&all);
    for step in 0..12 {
        for seed in 0..8 {
            let mut device = Device::with(&folder);
            device.local.remove_file(&all[2].copy_path()).unwrap();
            device.local.settle();
            device.local.fail_after(step, Fault::Once);
            let _ = device.try_look(&folder);
            device.local.resume();
            // The program starts again before the power goes.
            device.restart(&folder);
            assert_eq!(device.waits(), None);
            device.local.restart(seed);
            assert_eq!(device.copies(), files_of(&all), "{step}, {seed}");
        }
    }
}

/// Nothing names the last change. Only the memory of its arrival says that it
/// is gone.
#[test]
fn lost_copy_of_the_last_change_is_missing() {
    let all = some_files();
    let folder = folder_with(&all.iter().collect::<Vec<_>>());
    let removal = &all[2];
    let mut device = Device::with(&folder);
    for _ in 0..2 {
        assert_eq!(device.role(VIEWER), Role::Nobody);
        device.local.remove_file(&removal.copy_path()).unwrap();
        folder.remove_file(&removal.path()).unwrap();
        device.restart(&folder);
        assert_eq!(device.role(VIEWER), Role::Viewer);
        assert_eq!(device.asks_about(), [change_of(removal)]);
        assert_eq!(device.missing()[0].traces, [Trace::Lost]);
        // The answer holds until it is here again.
        device.go_on();
        device.restart(&folder);
        assert_eq!(device.waits(), None);
        put(&folder, &[removal]);
        device.look(&folder);
    }
}

#[test]
fn after_a_state_reset_the_copies_are_checked_like_files() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    let folder = folder_with(&all);
    let mut device = Device::with(&folder);
    // By somebody who could write to the state for a moment.
    let known = [all[0].hash()];
    let forged = change(STRANGER, vec![says(OTHER, Role::Nobody)], &known);
    let mut bytes = change(OWNER, vec![says(EDITOR, Role::Nobody)], &known).bytes;
    *bytes.last_mut().unwrap() ^= 1;
    let unsigned = Made::new(AccessKind::Change, bytes);
    let copies = Copies::new(&device.local, &storage());
    copies.put(&forged.file, &forged.bytes).unwrap();
    copies.put(&unsigned.file, &unsigned.bytes).unwrap();
    // The folder was turned back to a time before the removal.
    folder.remove_file(&all[2].path()).unwrap();

    device.notes = Notes::default();
    let looked = device.open(&folder);
    assert_eq!(device.view(), &at_once(&all, &[]));
    assert_eq!(looked.arrived.len(), 3);
    assert_eq!(device.waits(), None);
    assert!(matches!(device.put_back(&folder)[..], [News::PutBack(1)]));
    assert!(has_just(&folder, &all));
}

#[test]
fn only_a_storage_that_is_there_is_opened() {
    let mut device = Device::new();
    let folder = TestDisk::new();
    assert!(matches!(device.try_open(&folder), Err(Error::NoStorage)));
    let looked = Book::look_only(&Store::new(&folder), &storage());
    assert!(matches!(looked, Err(Error::NoStorage)));

    // Ways, and no change that says whose they are.
    let [first, second, _, ways, _] = some_files();
    put(&folder, &[&ways]);
    device.open(&folder);
    assert!(device.book().is_only_started() && device.book().view().is_none());
    assert_eq!(device.waits(), Some(Wait::NotComplete));
    assert!(device.copies().is_empty());
    assert!(device.put_back(&folder).is_empty());
    // A later change alone says nothing either.
    put(&folder, &[&second]);
    device.look(&folder);
    assert_eq!(device.waits(), Some(Wait::NotComplete));

    put(&folder, &[&first]);
    assert_eq!(device.look(&folder).arrived.len(), 2);
    put(&folder, &[&ways_of(STRANGER, &[])]);
    device.look(&folder);
    assert!(!device.book().is_only_started());
    assert_eq!(device.waits(), None);
    assert_eq!(device.copies(), files_of(&[&ways, &first, &second]));
}

#[test]
fn look_without_a_state_writes_nothing_and_allows_nothing() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    let folder = folder_with(&all);
    folder.remove_file(&all[1].path()).unwrap();
    let syncs = folder.syncs();
    folder.fail_after(0, Fault::ReadOnly);
    let book = Book::look_only(&Store::new(&folder), &storage()).unwrap();
    assert_eq!(folder.syncs(), syncs);
    assert_eq!(book.view(), Some(&at_once(&[all[0], all[2]], &[])));
    assert_eq!(book.ways().len(), 1);
    assert_eq!(book.waits_for(&Notes::default()), Some(Wait::NotSaved));
}

/// Without an entry nobody has proven to be the Owner, also not in a copy.
#[test]
fn without_the_first_change_nothing_is_here() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    let folder = folder_with(&all);
    let mut device = Device::with(&folder);
    device.local.remove_file(&all[0].copy_path()).unwrap();
    folder.remove_file(&all[0].path()).unwrap();
    device.restart(&folder);
    assert!(device.book().view().is_none());
    assert!(device.book().changes().is_empty());
    assert_eq!(device.waits(), Some(Wait::NotComplete));
    put(&folder, &[all[0]]);
    device.look(&folder);
    assert_eq!(device.view(), &at_once(&all, &[]));
}

// Files that are of no use.

/// A file as large as one likes, of which the first bytes name its signer.
fn with_start_by(n: u8, seed: u32, len: usize) -> Made {
    let mut bytes = newer_by(n, b"").bytes;
    bytes.truncate(Start::LEN);
    bytes.extend(seed.to_be_bytes());
    bytes.resize(len, 0);
    Made::new(AccessKind::Change, bytes)
}

#[test]
fn of_a_thousand_large_changes_by_a_stranger_only_the_first_bytes_are_read() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    let folder = folder_with(&all);
    let known = Device::with(&folder);
    // An Editor and a former Viewer may not make changes either.
    for n in 0..1000 {
        let by = [STRANGER, EDITOR, VIEWER][n as usize % 3];
        let made = with_start_by(by, n, 20_000);
        folder.create(&made.path(), &made.bytes).unwrap();
    }
    for mut device in [Device::new(), known] {
        let before = folder.bytes_read();
        device.open(&folder);
        let read = folder.bytes_read() - before;
        // To be checked, for the copy, and once too early.
        // And once more to see whether it is damaged.
        let own = |made: &&Made| 4 * made.bytes.len() + Start::LEN;
        let own: usize = all.iter().map(own).sum();
        assert!(read <= 1000 * Start::LEN + own, "{read}");
        assert_eq!(device.view(), &at_once(&all, &[]));
        assert_eq!(device.copies(), files_of(&all));
        assert_eq!(device.waits(), None);
        let before = folder.bytes_read();
        device.look(&folder);
        let read = folder.bytes_read() - before;
        assert!(read <= 1000 * Start::LEN + length_of(&all), "{read}");
    }
}

/// Whoever looks at the first bytes only once would never see a change by
/// somebody whom a later one makes an Admin.
#[test]
fn question_about_the_first_bytes_is_asked_again() {
    let first = first();
    let raised = change(OWNER, vec![says(OTHER, Role::Admin)], &[first.hash()]);
    let theirs = change(OTHER, vec![says(EDITOR, Role::Nobody)], &[raised.hash()]);
    let folder = folder_with(&[&first, &theirs]);
    let mut device = Device::with(&folder);
    assert_eq!(device.role(EDITOR), Role::Editor);
    let unused: Vec<_> = device.book().unused().collect();
    assert!(matches!(unused[..], [(_, Unused::NoSay(_))]));
    put(&folder, &[&raised]);
    device.look(&folder);
    assert_eq!(device.role(EDITOR), Role::Nobody);
    assert_eq!(device.book().unused().count(), 0);

    // By an Admin, but it does not know what has made them one. No more is
    // read until something new is known of them.
    let early = change(OTHER, vec![says(EDITOR, Role::Viewer)], &[first.hash()]);
    put(&folder, &[&early]);
    device.look(&folder);
    let before = folder.bytes_read();
    device.look(&folder);
    let compared = length_of(&[&first, &raised, &theirs]);
    assert_eq!(folder.bytes_read(), before + compared);
    assert_eq!(device.view(), &at_once(&[&first, &raised, &theirs], &[]));
}

#[test]
fn content_that_arrives_under_a_name_that_was_there_is_found() {
    let all = some_files();
    let folder = folder_with(&all.iter().collect::<Vec<_>>());
    let removal = &all[2];
    let stranger = with_start_by(STRANGER, 0, 1000).bytes;
    for wrong in [&removal.bytes[..100], &removal.bytes[..10], &[], &stranger] {
        overwrite(&folder, &removal.path(), wrong);
        let mut device = Device::with(&folder);
        assert_eq!(device.role(VIEWER), Role::Viewer);
        overwrite(&folder, &removal.path(), &removal.bytes);
        device.look(&folder);
        assert_eq!(device.role(VIEWER), Role::Nobody);
        assert_eq!(device.copies().len(), 5);
    }
    // Also behind more useless files than are read again at one look. With one
    // alone it could be chance.
    let known = [all[0].hash()];
    let late: Vec<Made> = (0..8).map(|_| change(ADMIN, vec![], &known)).collect();
    for made in &late {
        overwrite(&folder, &made.path(), b"cut");
    }
    for n in 0..500 {
        let made = with_start_by(STRANGER, n, 100);
        folder.create(&made.path(), &made.bytes).unwrap();
    }
    let mut device = Device::with(&folder);
    for made in &late {
        overwrite(&folder, &made.path(), &made.bytes);
    }
    let looks = (1..10).find(|_| {
        let before = folder.bytes_read();
        device.look(&folder);
        let read = folder.bytes_read() - before;
        assert!(read < 100_000 + WHOLE as usize, "{read}");
        late.iter().all(|made| device.view().is_here(&made.hash()))
    });
    // At once it would take long before each write.
    assert!(looks > Some(1), "{looks:?}");
}

/// Whoever is removed could leave thousands of files, so that the removal is
/// looked at again only after many looks.
#[test]
fn what_is_missing_is_read_again_before_other_useless_files() {
    let first = first();
    let removal = change(OWNER, vec![says(VIEWER, Role::Nobody)], &[first.hash()]);
    let names = [&invented(70)[..], &[first.hash(), removal.hash()]].concat();
    let naming = change(ADMIN, vec![], &names);
    let folder = folder_with(&[&first]);
    for n in 0..500 {
        let made = with_start_by(STRANGER, n, 100);
        folder.create(&made.path(), &made.bytes).unwrap();
    }
    // Each of these counts as missing by itself, but nothing names it.
    for n in 0..300_u32 {
        let made = with_start_by(STRANGER, 1000 + n, 100);
        let name = made.path().replace("config/", "");
        folder
            .create(&format!("config/.{name}.icloud"), b"")
            .unwrap();
    }
    overwrite(&folder, &removal.path(), &removal.bytes[..100]);
    let named_by_file = |device: &mut Device| {
        device.saw(&folder, &[(1, Some(header(1, EDITOR, removal.hash())))]);
    };
    let named_by_change = |device: &mut Device| {
        put(&folder, &[&naming]);
        device.look(&folder);
        let all = What::AllNamedBy(naming.hash());
        assert!(device.missing().iter().any(|missing| missing.what == all));
    };
    let ways: [&dyn Fn(&mut Device); 2] = [&named_by_file, &named_by_change];
    for (n, is_named) in ways.iter().enumerate() {
        overwrite(&folder, &removal.path(), &removal.bytes[..100]);
        let mut device = Device::with(&folder);
        is_named(&mut device);
        // The turn of the others is anywhere.
        (0..n + 1).for_each(|_| drop(device.look(&folder)));
        assert_eq!(device.role(VIEWER), Role::Viewer);
        overwrite(&folder, &removal.path(), &removal.bytes);
        device.look(&folder);
        assert_eq!(device.role(VIEWER), Role::Nobody);
    }

    // Also what was here and was lost.
    let mut device = Device::with(&folder);
    assert_eq!(device.role(VIEWER), Role::Nobody);
    device.local.remove_file(&removal.copy_path()).unwrap();
    overwrite(&folder, &removal.path(), &removal.bytes[..100]);
    device.look(&folder);
    assert_eq!(device.role(VIEWER), Role::Viewer);
    overwrite(&folder, &removal.path(), &removal.bytes);
    device.look(&folder);
    assert_eq!(device.role(VIEWER), Role::Nobody);
}

/// An Admin can name as many as they like.
#[test]
fn names_do_not_keep_other_files_from_their_turn() {
    let first = first();
    let useless: Vec<Made> = (0..300).map(|n| with_start_by(STRANGER, n, 100)).collect();
    let known = [first.hash()];
    let named: Vec<Made> = (0..8).map(|_| change(DAILY, vec![], &known)).collect();
    let names = useless.iter().chain(&named).chain([&first]);
    let naming = change(
        ADMIN,
        vec![],
        &names.map(|made| made.hash()).collect::<Vec<_>>(),
    );
    let folder = folder_with(&[&first, &naming]);
    for made in &useless {
        folder.create(&made.path(), &made.bytes).unwrap();
    }
    let not_named = with_start_by(VIEWER, 0, 100);
    folder.create(&not_named.path(), &not_named.bytes).unwrap();
    let late = change(OWNER, vec![says(VIEWER, Role::Nobody)], &known);
    let late: Vec<&Made> = named.iter().chain([&late]).collect();
    for made in &late {
        overwrite(&folder, &made.path(), b"cut");
    }
    let mut device = Device::with(&folder);
    device.look(&folder);
    for made in &late {
        overwrite(&folder, &made.path(), &made.bytes);
    }
    device.look(&folder);
    assert_eq!(device.role(VIEWER), Role::Nobody);
    // Nor do the others keep any that is named from its turn.
    (0..4).for_each(|_| drop(device.look(&folder)));
    assert!(late.iter().all(|made| device.view().is_here(&made.hash())));
}

#[test]
fn changes_of_a_former_admin_are_read_and_not_copied() {
    let first = first();
    let lowering = change(OWNER, vec![says(ADMIN, Role::Editor)], &[first.hash()]);
    let late = change(ADMIN, vec![says(OTHER, Role::Editor)], &[first.hash()]);
    let all = [&first, &lowering, &late];
    let folder = folder_with(&all);
    let mut device = Device::with(&folder);
    assert_eq!(device.view(), &at_once(&all, &[]));
    assert!(device.view().is_here(&late.hash()));
    assert_eq!(device.copies(), files_of(&all[..2]));
    // It can disappear at any time, and nobody asks for it.
    folder.remove_file(&late.path()).unwrap();
    device.look(&folder);
    assert!(device.put_back(&folder).is_empty());
    assert_eq!(device.view(), &at_once(&all[..2], &[]));
    assert_eq!(device.waits(), None);

    // One that was kept once stays among the copies.
    let folder = folder_with(&[&first, &late]);
    let mut device = Device::with(&folder);
    put(&folder, &[&lowering]);
    assert_eq!(device.look(&folder).arrived, [lowering.hash()]);
    assert_eq!(device.view(), &at_once(&all, &[]));
    assert_eq!(device.copies(), files_of(&all));
    folder.remove_file(&late.path()).unwrap();
    device.restart(&folder);
    assert!(matches!(device.put_back(&folder)[..], [News::PutBack(1)]));
    assert_eq!(device.view(), &at_once(&all, &[]));
}

#[test]
fn what_follows_from_a_change_that_is_gone_goes_too() {
    let first = first();
    let raised = change(OWNER, vec![says(OTHER, Role::Admin)], &[first.hash()]);
    let theirs = change(OTHER, vec![says(EDITOR, Role::Nobody)], &[raised.hash()]);
    let all = [&first, &raised, &theirs];
    let folder = folder_with(&all);
    let mut device = Device::with(&folder);
    for _ in 0..2 {
        assert_eq!(device.view(), &at_once(&all, &[]));
        assert_eq!(device.waits(), None);
        folder.remove_file(&raised.path()).unwrap();
        device.local.remove_file(&raised.copy_path()).unwrap();
        device.look(&folder);
        assert_eq!(device.view(), &at_once(&[&first], &[]));
        assert!(device.book().changes().keys().eq([&first.hash()]));
        // Going on without the first ends the removal too, so both are named.
        let mut both = [change_of(&raised), change_of(&theirs)];
        both.sort();
        assert_eq!(device.asks_about(), both);
        device.restart(&folder);
        assert_eq!(device.view(), &at_once(&[&first], &[]));
        assert_eq!(device.asks_about(), both);
        // The answers end when they are here again.
        device.go_on();
        put(&folder, &[&raised]);
        device.look(&folder);
    }
}

/// It does not know the change that made its signer an Admin, and it can have
/// 64 MiB. Nothing that arrives has to do with it.
#[test]
fn change_that_is_not_here_is_read_once() {
    let first = first();
    let raised = change(OWNER, vec![says(EDITOR, Role::Admin)], &[first.hash()]);
    let long = NewEntry {
        files: Some(
            (0..10_000_u32)
                .map(|n| Sha256::digest(n.to_be_bytes()).into())
                .collect(),
        ),
        ..says(VIEWER, Role::Nobody)
    };
    let theirs = change(EDITOR, vec![long], &[first.hash()]);
    let folder = folder_with(&[&first, &raised, &theirs]);
    let mut device = Device::with(&folder);
    assert_eq!(device.role(VIEWER), Role::Viewer);
    let before = folder.bytes_read();
    put(&folder, &[&change(DAILY, vec![], &[first.hash()])]);
    assert_eq!(device.look(&folder).arrived.len(), 1);
    assert!(folder.bytes_read() - before < theirs.bytes.len());
}

/// Anybody can leave such a file, so nobody is told or asked.
#[test]
fn file_over_the_limit_is_not_one_that_cannot_be_read() {
    let first = first();
    let folder = folder_with(&[&first]);
    let limits = [
        (AccessKind::Change, clatra_storage::MAX_CHANGE_LEN),
        (AccessKind::Ways, clatra_storage::MAX_WAYS_LEN),
    ];
    for (kind, limit) in limits {
        // Of a change more than the start is read, for it is by the Owner.
        let mut bytes = first.bytes[..Start::LEN].to_vec();
        bytes.resize(limit as usize + 1, 0);
        folder
            .create(&Made::new(kind, b"any".into()).path(), &bytes)
            .unwrap();
    }
    let mut device = Device::new();
    assert!(device.open(&folder).news.is_empty());
    assert_eq!(device.waits(), None);
}

/// Another change has made them an Admin before, and theirs does not know it.
#[test]
fn change_is_read_when_the_one_that_made_its_signer_an_admin_arrives() {
    let first = first();
    let raised = || change(OWNER, vec![says(EDITOR, Role::Admin)], &[first.hash()]);
    let (one, two) = (raised(), raised());
    let known = [first.hash(), two.hash()];
    let theirs = change(EDITOR, vec![says(VIEWER, Role::Nobody)], &known);
    let folder = folder_with(&[&first, &one, &theirs]);
    let mut device = Device::with(&folder);
    assert_eq!(device.role(VIEWER), Role::Viewer);
    put(&folder, &[&two]);
    device.look(&folder);
    assert_eq!(device.role(VIEWER), Role::Nobody);
}

/// The first one goes before there is a copy, and the second one comes: as many
/// as before, and not the same.
#[test]
fn another_change_that_makes_an_admin_is_noticed() {
    let first = first();
    let raised = |role| {
        let people = vec![says(EDITOR, Role::Admin), says(OTHER, role)];
        change(OWNER, people, &[first.hash()])
    };
    let (one, two) = (raised(Role::Viewer), raised(Role::Editor));
    let known = [first.hash(), two.hash()];
    let theirs = change(EDITOR, vec![says(VIEWER, Role::Nobody)], &known);
    let folder = folder_with(&[&first]);
    let mut device = Device::with(&folder);
    put(&folder, &[&one, &theirs]);
    device.local.fail_after(0, Fault::ReadOnly);
    assert!(!is_saved(&device.look(&folder)));
    device.local.resume();
    folder.remove_file(&one.path()).unwrap();
    put(&folder, &[&two]);
    device.look(&folder);
    assert_eq!(device.role(VIEWER), Role::Nobody);
}

// Waiting.

/// It is there, gone, and there again; the same after a restart.
#[test]
fn announcement_of_a_newer_version_stops_all_writing() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    for by in [OWNER, DAILY] {
        let folder = folder_with(&all);
        let made = newer_by(by, b"new");
        let newer = NewerChange {
            hash: made.hash(),
            version: 2,
            signer: who(by).id(),
        };
        let mut device = Device::with(&folder);
        for _ in 0..2 {
            put(&folder, &[&made]);
            for restarts in [false, true] {
                match restarts {
                    true => device.restart(&folder),
                    false => device.look(&folder),
                };
                assert_eq!(device.waits(), Some(Wait::Newer(vec![newer.clone()])));
                assert_eq!(device.missing(), []);
                assert_eq!(device.view(), &at_once(&all, &[]));
                assert_eq!(device.copies(), files_of(&all));
            }
            folder.remove_file(&made.path()).unwrap();
            for restarts in [false, true] {
                match restarts {
                    true => device.restart(&folder),
                    false => device.look(&folder),
                };
                assert_eq!(device.asks_about(), [What::Change(made.hash())]);
                let is_there = false;
                let newer = newer.clone();
                let traces = [Trace::Newer { newer, is_there }];
                assert_eq!(device.missing()[0].traces, traces);
            }
            assert!(device.put_back(&folder).is_empty());
            // The answer ends when it is there again.
            device.go_on();
            device.restart(&folder);
            assert_eq!(device.waits(), None);
        }
    }
}

/// What it says is known by its name. An answer would have to end at every look
/// as long as it is there.
#[test]
fn announcement_that_comes_back_unreadable_is_there_again() {
    let first = first();
    let made = newer_by(DAILY, b"new");
    let name = made.path().replace("config/", "");
    let placeholder = format!("config/.{name}.icloud");
    for is_placeholder in [false, true] {
        let folder = folder_with(&[&first, &made]);
        let mut device = Device::with(&folder);
        folder.remove_file(&made.path()).unwrap();
        device.look(&folder);
        device.go_on();
        match is_placeholder {
            true => overwrite(&folder, &placeholder, b""),
            false => {
                put(&folder, &[&made]);
                folder.set_readable(&made.path(), false);
            }
        }
        for restarts in [false, true, false] {
            match restarts {
                true => device.restart(&folder),
                false => device.look(&folder),
            };
            assert!(matches!(device.waits(), Some(Wait::Newer(_))));
        }
        // Another file in its place says nothing.
        folder.set_readable(&made.path(), true);
        let _ = folder.remove_file(&placeholder);
        overwrite(&folder, &made.path(), b"cut");
        device.look(&folder);
        assert_eq!(device.asks_about(), [change_of(&made)]);
        // Gone once more, it is asked about once more.
        empty(&folder);
        put(&folder, &[&first]);
        device.look(&folder);
        assert_eq!(device.asks_about(), [change_of(&made)]);
    }
    // To a device that has not read it, it is like every change that cannot be
    // read.
    let folder = folder_with(&[&first, &made]);
    folder.set_readable(&made.path(), false);
    let device = Device::with(&folder);
    assert_eq!(device.asks_about(), [change_of(&made)]);
}

#[test]
fn announcement_ends_when_its_signer_has_no_mark_any_more() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    let made = newer_by(DAILY, b"new");
    let known: Vec<Id> = all[..3].iter().map(|made| made.hash()).collect();
    let moves = |role| {
        let people = vec![with_mark(ADMIN, Role::Admin), says(DAILY, role)];
        change(OWNER, people, &known)
    };
    for is_there in [true, false] {
        let folder = folder_with(&[&all[..], &[&made]].concat());
        let mut device = Device::with(&folder);
        if !is_there {
            folder.remove_file(&made.path()).unwrap();
            device.look(&folder);
        }
        assert!(device.waits().is_some());
        // Before the change is made its view says what will be left.
        let (to_editor, to_admin) = (moves(Role::Editor), moves(Role::Admin));
        let after = at_once(&[&all[..], &[&to_editor]].concat(), &[]);
        assert_eq!(device.book().waits_after(&after, &device.notes), None);
        let after = at_once(&[&all[..], &[&to_admin]].concat(), &[]);
        let waits = device.book().waits_after(&after, &device.notes);
        assert!(matches!(waits, Some(Wait::Missing(_))));

        put(&folder, &[&to_editor]);
        device.look(&folder);
        assert_eq!(device.waits(), None);
        assert_eq!(device.missing(), []);
    }
    // An Editor who has the mark can announce one too.
    let people = vec![says(DAILY, Role::Admin), with_mark(EDITOR, Role::Editor)];
    let moved = change(OWNER, people, &known);
    let theirs = newer_by(EDITOR, b"new");
    let folder = folder_with(&[&all[..], &[&theirs]].concat());
    let mut device = Device::with(&folder);
    assert_eq!(device.waits(), None);
    put(&folder, &[&moved]);
    device.look(&folder);
    assert!(matches!(device.waits(), Some(Wait::Newer(_))));
}

#[test]
fn newer_version_by_an_admin_is_missing_and_by_others_a_note() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    let folder = folder_with(&all);
    let by_admin = newer_by(ADMIN, b"new");
    let mut device = Device::with(&folder);
    put(&folder, &[&by_admin]);
    for is_there in [true, false, true, false] {
        device.look(&folder);
        assert_eq!(device.asks_about(), [change_of(&by_admin)]);
        device.restart(&folder);
        assert_eq!(device.asks_about(), [change_of(&by_admin)]);
        let traces = &device.missing()[0].traces;
        assert!(matches!(traces[..], [Trace::Newer { is_there: found, .. }] if found == is_there));
        match is_there {
            true => folder.remove_file(&by_admin.path()).unwrap(),
            false => put(&folder, &[&by_admin]),
        }
    }
    // One answer is enough, whether it is there or not.
    device.go_on();
    for is_there in [true, false, true] {
        device.look(&folder);
        assert_eq!(device.waits(), None);
        match is_there {
            true => folder.remove_file(&by_admin.path()).unwrap(),
            false => put(&folder, &[&by_admin]),
        }
    }
    // It ends with the office of its signer, also on a device that has not
    // answered.
    let known: Vec<Id> = all[..3].iter().map(|made| made.hash()).collect();
    put(&folder, &[&by_admin]);
    let mut new = Device::with(&folder);
    assert_eq!(new.asks_about(), [change_of(&by_admin)]);
    put(
        &folder,
        &[&change(OWNER, vec![says(ADMIN, Role::Editor)], &known)],
    );
    new.look(&folder);
    assert_eq!(new.missing(), []);
    assert_eq!(new.waits(), None);
    // To whoever comes later it is a note, and nothing to remember.
    let new = Device::with(&folder);
    assert_eq!(new.waits(), None);
    assert_eq!(new.book().newer().count(), 1);
    assert_eq!(new.notes.newer().count(), 0);

    let folder = folder_with(&all);
    let by_others = [EDITOR, VIEWER, OTHER].map(|n| newer_by(n, b"new"));
    let by_stranger = newer_by(STRANGER, b"new");
    put(&folder, &by_others.each_ref());
    put(&folder, &[&by_stranger]);
    let mut device = Device::with(&folder);
    assert_eq!(device.waits(), None);
    // For them the first bytes are enough to be of no use.
    assert_eq!(device.book().newer().count(), 0);
    assert_eq!(device.book().unused().count(), 4);
    empty(&folder);
    device.look(&folder);
    assert_eq!(device.waits(), None);
    assert_eq!(device.notes.newer().count(), 0);
}

/// One change is withheld, and the header of a file names it.
fn with_a_file_that_names_a_missing_change(by: u8) -> (TestDisk, Device, Made) {
    let [first, second, removal, ..] = some_files();
    let folder = folder_with(&[&first, &second]);
    let mut device = Device::with(&folder);
    device.saw(&folder, &[(1, Some(header(1, by, removal.hash())))]);
    (folder, device, removal)
}

#[test]
fn missing_change_is_remembered_until_it_arrives() {
    let (folder, mut device, removal) = with_a_file_that_names_a_missing_change(EDITOR);
    let since_ms = device.now_ms;
    // At the next start no header has been read yet.
    for _ in 0..2 {
        assert_eq!(device.asks_about(), [change_of(&removal)]);
        let trace = Trace::File {
            at: place(1),
            by: who(EDITOR).id(),
        };
        let missing = &device.missing()[0];
        assert_eq!(missing.traces, [trace]);
        assert_eq!(missing.since_ms, Some(since_ms));
        device.look(&folder);
        device.restart(&folder);
    }
    put(&folder, &[&removal]);
    let looked = device.look(&folder);
    assert_eq!(looked.arrived, [removal.hash()]);
    assert_eq!(device.waits(), None);
    assert_eq!(device.missing(), []);
    let files = [header(1, EDITOR, removal.hash())];
    let [first, second, ..] = some_files();
    assert_eq!(
        device.view(),
        &at_once(&[&first, &second, &removal], &files)
    );
}

/// Whoever was removed can delete the file that says so, or write another one
/// in its place.
#[test]
fn missing_change_does_not_end_with_the_file_that_named_it() {
    let good = header(2, EDITOR, first().hash());
    type End = fn(&mut Device, &TestDisk, FileRef);
    let ends: [End; 4] = [
        |device, folder, good| drop(device.saw(folder, &[(1, Some(good))])),
        |device, folder, _| drop(device.saw(folder, &[(1, None)])),
        |device, folder, good| drop(device.saw_all(folder, &[(2, good)])),
        |device, folder, _| drop(device.saw_all(folder, &[])),
    ];
    for end in ends {
        for restarts in [false, true] {
            let (folder, mut device, removal) = with_a_file_that_names_a_missing_change(EDITOR);
            if restarts {
                device.restart(&folder);
            }
            assert!(device.waits().is_some());
            end(&mut device, &folder, good);
            assert_eq!(device.asks_about(), [change_of(&removal)]);
            device.look(&folder);
            device.restart(&folder);
            assert_eq!(device.asks_about(), [change_of(&removal)]);
            // An answer ends it.
            device.go_on();
            assert_eq!(device.missing(), []);
            device.restart(&folder);
            assert_eq!(device.waits(), None);
        }
    }
}

#[test]
fn missing_change_ends_when_its_signer_is_removed() {
    let (folder, mut device, removal) = with_a_file_that_names_a_missing_change(EDITOR);
    let [first, second, ..] = some_files();
    let known = [first.hash(), second.hash()];
    let removed = change(ADMIN, vec![says(EDITOR, Role::Nobody)], &known);
    put(&folder, &[&removed]);
    device.look(&folder);
    assert_eq!(device.waits(), None);
    device.restart(&folder);
    assert_eq!(device.waits(), None);
    // With the role the files count again.
    let known = [first.hash(), second.hash(), removed.hash()];
    put(
        &folder,
        &[&change(ADMIN, vec![says(EDITOR, Role::Editor)], &known)],
    );
    device.look(&folder);
    assert_eq!(device.asks_about(), [change_of(&removal)]);

    // What somebody has named who was removed does not stay for good. But as
    // long as something else is missing, they can be a member after all.
    let (folder, mut device, _) = with_a_file_that_names_a_missing_change(EDITOR);
    put(&folder, &[&removed]);
    device.saw(&folder, &[(2, Some(header(2, ADMIN, [0xee; 32])))]);
    device.look(&folder);
    device.saw_all(&folder, &[]);
    assert_eq!(device.asks_about(), [What::Change([0xee; 32])]);
    assert_eq!(device.notes.naming().count(), 2);
    device.go_on();
    device.saw_all_but(&folder, &[], &[place(3)]);
    assert_eq!(device.notes.naming().count(), 1);
    device.saw_all(&folder, &[]);
    assert_eq!(device.notes.naming().count(), 0);

    // Of others nothing is remembered.
    for by in [VIEWER, STRANGER] {
        let (folder, mut device, _) = with_a_file_that_names_a_missing_change(by);
        assert_eq!(device.waits(), None);
        device.look(&folder);
        assert_eq!(device.waits(), None);
        assert_eq!(device.notes.naming().count(), 0);
    }
}

/// An Editor has written eight files and was removed after that. The four that
/// stay are not those that are remembered.
#[test]
fn files_that_stay_are_waited_for_also_if_there_are_many() {
    let first = first();
    let missing = [0xee; 32];
    let files = [0, 1, 2, 3, 4, 5, 6, 7].map(|n| header(n, EDITOR, missing));
    let removed = NewEntry {
        files: Some(files[4..].iter().map(|file| file.hash).collect()),
        ..says(EDITOR, Role::Nobody)
    };
    let folder = folder_with(&[&first]);
    let mut device = Device::with(&folder);
    device.saw(&folder, &files.map(|file| (file.hash[0], Some(file))));
    put(&folder, &[&change(OWNER, vec![removed], &[first.hash()])]);
    device.restart(&folder);
    let others = [0, 1, 2, 3].map(|n| (n, Some(header(100 + n, ADMIN, first.hash()))));
    device.saw(&folder, &others);
    assert_eq!(device.asks_about(), [What::Change(missing)]);

    // They are not forgotten either while an answer about something else is
    // enough.
    let named = [&invented(70)[..], &[first.hash(), missing]].concat();
    let many = change(ADMIN, vec![], &named);
    put(&folder, &[&many]);
    device.look(&folder);
    device.go_on_without(What::AllNamedBy(many.hash()));
    assert_eq!(device.waits(), None);
    let stay: Vec<_> = files[4..]
        .iter()
        .map(|file| (file.hash[0], *file))
        .collect();
    device.saw_all(&folder, &stay);
    folder.remove_file(&many.path()).unwrap();
    device.local.remove_file(&many.copy_path()).unwrap();
    device.restart(&folder);
    assert!(device.asks_about().contains(&What::Change(missing)));
}

/// An Editor names an invented change ten thousand times.
#[test]
fn many_files_that_name_a_missing_change_are_one_question() {
    let [first, second, ..] = some_files();
    let folder = folder_with(&[&first, &second]);
    let mut device = Device::with(&folder);
    let invented = [0xee; 32];
    let seen = (0..10_000_u32).map(|n| {
        let mut hash = [0; 32];
        hash[..4].copy_from_slice(&n.to_be_bytes());
        let at = Place {
            dir_id: [1; 16],
            name: format!("{n}.clh"),
        };
        let signer = who(EDITOR).id();
        let root = invented;
        (at, Some(FileRef { hash, signer, root }))
    });
    let seen: Vec<_> = seen.collect();
    device.act(&folder, |book, shelf| {
        let _ = book.as_mut().unwrap().saw(shelf, seen);
    });
    assert_eq!(device.asks_about(), [What::Change(invented)]);
    assert!(device.notes.encode().len() < 2000);
    device.go_on();
    device.restart(&folder);
    assert_eq!(device.waits(), None);
    device.saw(&folder, &[(1, Some(header(1, EDITOR, invented)))]);
    assert_eq!(device.waits(), None);
    // Another one is another question.
    device.saw(&folder, &[(2, Some(header(2, EDITOR, [0xef; 32])))]);
    assert_eq!(device.asks_about(), [What::Change([0xef; 32])]);
    // All end with the removal of the Editor.
    let known = [first.hash(), second.hash()];
    put(
        &folder,
        &[&change(ADMIN, vec![says(EDITOR, Role::Nobody)], &known)],
    );
    device.look(&folder);
    assert_eq!(device.missing(), []);
}

/// Hashes of changes that do not exist.
fn invented(count: u8) -> Vec<Id> {
    (0..count).map(|n| [n ^ 0x55; 32]).collect()
}

#[test]
fn change_that_names_many_missing_ones_stands_for_them() {
    let first = first();
    let naming = |count, people: Vec<NewEntry>, more: &[Id]| {
        let known = [&invented(count)[..], &[first.hash()], more].concat();
        change(ADMIN, people, &known)
    };
    // Up to 64 are asked about one by one.
    let few = naming(64, vec![says(OTHER, Role::Editor)], &[]);
    let folder = folder_with(&[&first, &few]);
    let mut device = Device::with(&folder);
    assert_eq!(device.asks_about().len(), 64);
    device.go_on();
    let wish = device.book().wish(&device.notes);
    assert_eq!(wish.goes_on_without, invented(64).into_iter().collect());
    assert!(wish.goes_on_without_all_named_by.is_empty());
    // Who names the same once more asks nothing new.
    let again = naming(64, vec![says(OTHER, Role::Viewer)], &[few.hash()]);
    put(&folder, &[&again]);
    device.look(&folder);
    assert_eq!(device.waits(), None);
    let wish = device.book().wish(&device.notes);
    assert!(wish.goes_on_without_all_named_by.is_empty());

    let many = naming(65, vec![says(OTHER, Role::Editor)], &[]);
    let folder = folder_with(&[&first, &many]);
    let mut device = Device::with(&folder);
    let all = What::AllNamedBy(many.hash());
    assert_eq!(device.asks_about(), [all]);
    assert_eq!(device.missing()[0].traces, [Trace::Change(many.hash())]);
    device.go_on();
    assert!(device.notes.encode().len() < 500);
    let wish = device.book().wish(&device.notes);
    assert_eq!(wish.goes_on_without_all_named_by, [many.hash()].into());
    assert!(wish.goes_on_without.is_empty());
    device.restart(&folder);
    assert_eq!(device.waits(), None);
    // Nor a file that names one of them, nor a later change with all of them.
    device.saw(&folder, &[(1, Some(header(1, EDITOR, invented(65)[7])))]);
    assert_eq!(device.waits(), None);
    let again = naming(65, vec![says(OTHER, Role::Viewer)], &[many.hash()]);
    put(&folder, &[&again]);
    device.look(&folder);
    assert_eq!(device.waits(), None);
    let wish = device.book().wish(&device.notes);
    assert_eq!(
        wish.goes_on_without_all_named_by,
        [many.hash(), again.hash()].into()
    );
    // One more is asked about.
    let known = [many.hash(), again.hash()];
    let more = naming(66, vec![says(OTHER, Role::Editor)], &known);
    put(&folder, &[&more]);
    device.look(&folder);
    assert_eq!(device.asks_about(), [What::AllNamedBy(more.hash())]);
}

/// The answer says nothing about what a missing change names.
#[test]
fn answer_does_not_hold_for_what_the_missing_change_names() {
    let [first, second, removal, ..] = some_files();
    let folder = folder_with(&[&first]);
    let mut device = Device::with(&folder);
    device.saw(&folder, &[(1, Some(header(1, EDITOR, removal.hash())))]);
    device.go_on();
    put(&folder, &[&removal]);
    device.look(&folder);
    assert_eq!(device.asks_about(), [change_of(&second)]);
    assert_eq!(device.missing()[0].traces, [Trace::Change(removal.hash())]);
}

/// An answer about all that a change names is not one about an announcement
/// that comes back, nor about a change that this device has lost.
#[test]
fn some_answers_are_only_about_the_change_itself() {
    let first = first();
    let made = newer_by(OWNER, b"new");
    let lost = change(ADMIN, vec![says(OTHER, Role::Editor)], &[first.hash()]);
    let named = [&invented(70)[..], &[first.hash(), made.hash(), lost.hash()]].concat();
    let many = change(ADMIN, vec![says(VIEWER, Role::Nobody)], &named);
    // Of what this one names, the answer about the other one says enough.
    let few = change(ADMIN, vec![], &[first.hash(), lost.hash()]);
    let folder = folder_with(&[&first, &many, &few]);
    let mut device = Device::with(&folder);
    device.go_on();
    put(&folder, &[&made, &lost]);
    device.look(&folder);
    assert!(matches!(device.waits(), Some(Wait::Newer(_))));
    for made in [&made, &lost] {
        folder.remove_file(&made.path()).unwrap();
    }
    device.local.remove_file(&lost.copy_path()).unwrap();
    device.look(&folder);
    let asked: BTreeSet<What> = device.asks_about().into_iter().collect();
    assert_eq!(asked, [change_of(&made), change_of(&lost)].into());
}

fn is_refused_for(made: &Result<MadeChange, Refusal>, n: u8) -> bool {
    let named_by = [who(n).id()].into();
    let because = Refusal::SomethingMissing { named_by };
    made.as_ref().is_err_and(|refused| *refused == because)
}

#[test]
fn answers_are_what_a_new_change_needs() {
    let [first, second, removal, ..] = some_files();
    let folder = folder_with(&[&first, &removal]);
    let mut device = Device::with(&folder);
    device.saw_all(&folder, &[]);
    let wish = || Wish {
        people: vec![says(OTHER, Role::Viewer)],
        ..Wish::default()
    };
    assert_eq!(device.asks_about(), [change_of(&second)]);
    let refused = device.make(&folder, OWNER, wish());
    assert!(is_refused_for(&refused, OWNER));
    device.go_on();
    let made = device.make(&folder, OWNER, wish()).unwrap();
    assert_eq!(device.book().waits_after(&made.view, &device.notes), None);

    // The same for a change that stands for many.
    let known = [&invented(70)[..], &[first.hash()]].concat();
    let many = change(ADMIN, vec![says(VIEWER, Role::Nobody)], &known);
    let folder = folder_with(&[&first, &many]);
    let mut device = Device::with(&folder);
    device.saw_all(&folder, &[]);
    let refused = device.make(&folder, OWNER, wish());
    assert!(is_refused_for(&refused, ADMIN));
    // A removal of who names them ends it without an answer.
    let removal = Wish {
        people: vec![says(ADMIN, Role::Nobody)],
        and_what_it_ends: true,
        ..Wish::default()
    };
    let made = device.make(&folder, OWNER, removal).unwrap();
    assert!(device.waits().is_some());
    assert_eq!(device.book().waits_after(&made.view, &device.notes), None);
    device.go_on();
    assert!(device.make(&folder, OWNER, wish()).is_ok());
    // A file that names one of them is answered too.
    let file = header(1, EDITOR, invented(70)[7]);
    device.saw_all(&folder, &[(1, file)]);
    assert!(device.make(&folder, OWNER, wish()).is_ok());
}

/// A new root for all is what an old answer would allow at once.
#[test]
fn old_answer_about_an_announcement_that_is_there_is_never_handed_on() {
    let first = first();
    for by in [OWNER, DAILY] {
        let made = newer_by(by, b"new");
        let is_refused = |device: &mut Device, folder: &TestDisk| {
            assert!(matches!(device.waits(), Some(Wait::Newer(_))));
            let by = [who(by).id()].into();
            let refused = device.make(folder, OWNER, Wish::default());
            refused.is_err_and(|refused| refused == Refusal::NewerVersion { by })
        };
        let folder = folder_with(&[&first]);
        let mut device = Device::with(&folder);
        for restarts in [false, true] {
            put(&folder, &[&made]);
            device.look(&folder);
            assert!(is_refused(&mut device, &folder));
            // Gone, it is missing like every other change, and the answer holds.
            folder.remove_file(&made.path()).unwrap();
            device.look(&folder);
            let refused = device.make(&folder, OWNER, Wish::default());
            assert!(is_refused_for(&refused, by));
            device.go_on();
            assert!(device.make(&folder, OWNER, Wish::default()).is_ok());
            // It is there again.
            put(&folder, &[&made]);
            match restarts {
                true => device.restart(&folder),
                false => device.look(&folder),
            };
            assert!(is_refused(&mut device, &folder));
        }
        // An answer that came too late to be ended by a look.
        device.go_on_without(change_of(&made));
        assert!(is_refused(&mut device, &folder));

        // One about all that somebody names, and this among them.
        let named = [&invented(70)[..], &[first.hash(), made.hash()]].concat();
        let many = change(ADMIN, vec![says(VIEWER, Role::Nobody)], &named);
        let folder = folder_with(&[&first, &many]);
        let mut device = Device::with(&folder);
        device.go_on();
        assert!(device.make(&folder, OWNER, Wish::default()).is_ok());
        put(&folder, &[&made]);
        device.look(&folder);
        assert!(is_refused(&mut device, &folder));
        // Also if few are named, and each has its own answer.
        let few = change(ADMIN, vec![says(OTHER, Role::Editor)], &[made.hash()]);
        put(&folder, &[&few]);
        device.look(&folder);
        assert!(is_refused(&mut device, &folder));
    }
}

/// After a power loss nobody would know what it was that was found.
#[test]
fn nothing_may_be_written_before_the_notes_are_saved() {
    let (folder, mut device, removal) = with_a_file_that_names_a_missing_change(EDITOR);
    let view = device.view().clone();
    device.notes.go_on_without(change_of(&removal));
    assert_eq!(device.waits(), Some(Wait::NotSaved));
    let waits = |device: &Device| device.book().waits_after(&view, &device.notes);
    assert_eq!(waits(&device), Some(Wait::NotSaved));
    device.save();
    assert_eq!((device.waits(), waits(&device)), (None, None));
    let seen = Some(header(2, EDITOR, [0xee; 32]));
    device.saw(&folder, &[(2, seen)]);
    device.go_on();
    device.look(&folder);
    // One more finds nothing new and leaves nothing to be saved.
    device.act(&folder, |book, shelf| {
        let book = book.as_mut().unwrap();
        assert!(is_saved(&book.refresh(shelf).unwrap()));
        assert_eq!(book.waits_for(shelf.notes), None);
    });
}

/// The one thing that can still be done.
#[test]
fn change_that_takes_the_mark_from_who_announced_a_version_can_be_made() {
    let first = first();
    let made = newer_by(DAILY, b"new");
    // The person has gone on without all that somebody names, and this is
    // among it.
    let named = [&invented(70)[..], &[first.hash(), made.hash()]].concat();
    let many = change(ADMIN, vec![says(VIEWER, Role::Nobody)], &named);
    let folder = folder_with(&[&first, &many]);
    let mut device = Device::with(&folder);
    device.go_on();
    put(&folder, &[&made]);
    device.look(&folder);
    device.saw_all(&folder, &[]);
    let moves = |role| Wish {
        people: vec![with_mark(ADMIN, Role::Admin), says(DAILY, role)],
        and_what_it_ends: true,
        ..Wish::default()
    };
    let to_editor = device.make(&folder, OWNER, moves(Role::Editor));
    let view = to_editor.unwrap().view;
    assert_eq!(device.book().waits_after(&view, &device.notes), None);
    // By an Admin it can be a removal, and that takes an answer of its own.
    let refused = device.make(&folder, OWNER, moves(Role::Admin));
    assert!(is_refused_for(&refused, DAILY));
    device.go_on_without(change_of(&made));
    let to_admin = device.make(&folder, OWNER, moves(Role::Admin)).unwrap();
    let waits = device.book().waits_after(&to_admin.view, &device.notes);
    assert_eq!(waits, None);
    // The answer holds when the change is there, and nobody is asked again.
    let bytes = to_admin.file.bytes().to_vec();
    put(&folder, &[&Made::new(AccessKind::Change, bytes)]);
    device.look(&folder);
    assert_eq!(device.waits(), None);
}

#[test]
fn newer_version_by_an_admin_keeps_others_from_making_a_change() {
    let first = first();
    let by_admin = newer_by(ADMIN, b"new");
    let folder = folder_with(&[&first, &by_admin]);
    let mut device = Device::with(&folder);
    // There, and gone, also after a restart.
    for _ in 0..2 {
        let refused = device.make(&folder, OWNER, Wish::default());
        assert!(is_refused_for(&refused, ADMIN));
        let _ = folder.remove_file(&by_admin.path());
        device.restart(&folder);
    }
    device.go_on();
    for is_there in [false, true] {
        if is_there {
            put(&folder, &[&by_admin]);
        }
        device.restart(&folder);
        assert!(device.make(&folder, OWNER, Wish::default()).is_ok());
    }
    // By a former Admin it is a note. Whoever gives them the office back is
    // told before what follows, unless they have answered that already.
    let lowering = change(OWNER, vec![says(ADMIN, Role::Editor)], &[first.hash()]);
    put(&folder, &[&lowering]);
    let raises = |and_what_it_ends| Wish {
        people: vec![says(ADMIN, Role::Admin)],
        and_what_it_ends,
        ..Wish::default()
    };
    device.look(&folder);
    let mut new = Device::with(&folder);
    for (device, has_answered) in [(&mut device, true), (&mut new, false)] {
        device.saw_all(&folder, &[]);
        assert_eq!(device.missing(), []);
        let made = device.make(&folder, OWNER, raises(false)).unwrap();
        let waits = device.book().waits_after(&made.view, &device.notes);
        assert_eq!(waits.is_none(), has_answered);
        let made = device.make(&folder, OWNER, raises(true));
        assert_eq!(made.is_ok(), has_answered);
        assert_eq!(is_refused_for(&made, ADMIN), !has_answered);
    }
}

/// Whoever gets the right to write back can have signed a file that names a
/// removal which is not here. The person is told before the change is signed.
#[test]
fn what_headers_name_that_count_only_after_a_change_is_told_before_it() {
    let first = first();
    let missing = invented(1)[0];
    for is_taken_back in [false, true] {
        let maker = if is_taken_back { ADMIN } else { OWNER };
        let removal = change(maker, vec![says(EDITOR, Role::Nobody)], &[first.hash()]);
        let folder = folder_with(&[&first, &removal]);
        let mut device = Device::with(&folder);
        device.saw_all(&folder, &[(1, header(1, EDITOR, missing))]);
        assert_eq!(device.waits(), None);
        let wish = match is_taken_back {
            false => Wish {
                people: vec![says(EDITOR, Role::Editor)],
                ..Wish::default()
            },
            true => Wish {
                people: vec![says(ADMIN, Role::Nobody)],
                take_back: [removal.hash()].into(),
                ..Wish::default()
            },
        };
        let made = device.make(&folder, OWNER, wish).unwrap();
        let waits = device.book().waits_after(&made.view, &device.notes);
        let Some(Wait::Missing(told)) = waits else {
            panic!("{waits:?}");
        };
        let told: Vec<What> = told.iter().map(|missing| missing.what).collect();
        assert_eq!(told, [What::Change(missing)]);
        // The change is not made yet.
        assert_eq!(device.waits(), None);
    }
}

#[test]
fn change_takes_an_answer_about_what_a_file_has_named_that_is_gone() {
    let (folder, mut device, _) = with_a_file_that_names_a_missing_change(EDITOR);
    device.saw_all(&folder, &[]);
    let removal = || Wish {
        people: vec![says(EDITOR, Role::Nobody)],
        ..Wish::default()
    };
    let refused = device.make(&folder, OWNER, removal());
    assert!(is_refused_for(&refused, EDITOR));
    device.go_on();
    let made = device.make(&folder, OWNER, removal()).unwrap();
    // It is not taken for one that is there.
    let gone = header(1, EDITOR, [0; 32]).hash;
    assert!(!made.view.accepts(&who(EDITOR).id(), &gone));
}

#[test]
fn nobody_is_added_or_removed_before_all_headers_are_read() {
    let folder = folder_with(&[&first()]);
    let mut device = Device::with(&folder);
    let file = header(1, EDITOR, first().hash());
    device.saw(&folder, &[(1, Some(file))]);
    // Which files stay valid is worked out from the headers.
    let entry = NewEntry {
        files: None,
        ..says(EDITOR, Role::Nobody)
    };
    let removal = || Wish {
        people: vec![entry.clone()],
        ..Wish::default()
    };
    let is_refused_in = |device: &mut Device, folder: &TestDisk| {
        let made = device.make(folder, OWNER, removal());
        made.is_err_and(|refused| refused == Refusal::HeadersNotRead)
    };
    let is_refused = |device: &mut Device| is_refused_in(device, &folder);
    assert!(is_refused(&mut device));
    assert!(device.make(&folder, OWNER, Wish::default()).is_ok());
    device.saw_all(&folder, &[(1, file)]);
    let made = device.make(&folder, OWNER, removal()).unwrap();
    assert!(made.view.accepts(&who(EDITOR).id(), &file.hash));
    // Others can have arrived by the time of another look.
    device.look(&folder);
    assert!(is_refused(&mut device));

    // Nor if one of them cannot be read, until the person goes on without it. It
    // is taken for what it was.
    for unread in [
        place(1),
        Place {
            name: String::new(),
            ..place(1)
        },
    ] {
        let mut device = Device::with(&folder);
        device.saw(
            &folder,
            &[(1, Some(file)), (17, Some(header(17, EDITOR, file.root)))],
        );
        device.saw_all_but(&folder, &[], slice::from_ref(&unread));
        assert_eq!(
            device.book().files().collect::<Vec<_>>(),
            [(&place(1), &file)]
        );
        assert!(is_refused(&mut device));
        // They were told about others.
        for told in [&[][..], &[place(2)]] {
            device.go_on_without_unread(told);
            assert!(is_refused(&mut device));
        }
        let told = [place(2), unread.clone()];
        device.go_on_without_unread(&told);
        let made = device.make(&folder, OWNER, removal()).unwrap();
        assert!(made.view.accepts(&who(EDITOR).id(), &file.hash));
        // What was read anew counts more than what was there.
        let newer = header(3, EDITOR, file.root);
        device.saw_all_but(&folder, &[(1, newer)], slice::from_ref(&unread));
        assert_eq!(device.book().files().next(), Some((&place(1), &newer)));
        device.saw_all_but(&folder, &[(1, file)], slice::from_ref(&unread));
        // It is a decision about what there was then.
        device.saw_all_but(&folder, &[], &[unread]);
        assert!(is_refused(&mut device));
        device.go_on_without_unread(&told);
        assert!(device.make(&folder, OWNER, removal()).is_ok());
        device.look(&folder);
        device.go_on_without_unread(&told);
        assert!(is_refused(&mut device));
        assert_eq!(device.book().unread(), None);
    }

    // Nor if a header that is read after them makes a change kept, and there is
    // no copy of it.
    let lowering = change(OWNER, vec![says(ADMIN, Role::Editor)], &[first().hash()]);
    let late = change(ADMIN, vec![says(OTHER, Role::Editor)], &[first().hash()]);
    let other = folder_with(&[&first(), &lowering, &late]);
    let mut device = Device::with(&other);
    device.saw_all(&other, &[]);
    assert!(device.make(&other, OWNER, removal()).is_ok());
    device.local.fail_after(0, Fault::Once);
    let looked = device.saw(&other, &[(1, Some(header(1, EDITOR, late.hash())))]);
    assert!(!is_saved(&looked));
    assert!(is_refused_in(&mut device, &other));

    // Nor if what they say could not be saved.
    let raised = change(OWNER, vec![says(OTHER, Role::Editor)], &[first().hash()]);
    let mut device = Device::with(&folder);
    device.saw_all(&folder, &[]);
    put(&folder, &[&raised]);
    device.local.fail_after(0, Fault::ReadOnly);
    assert!(!is_saved(&device.look(&folder)));
    assert!(!is_saved(&device.saw_all(&folder, &[])));
    assert!(is_refused(&mut device));
}

/// What a program does with a change of its own.
#[test]
fn change_of_ones_own_is_like_every_other() {
    let folder = folder_with(&[&first()]);
    let mut device = Device::with(&folder);
    device.saw_all(&folder, &[]);
    let wish = Wish {
        people: vec![says(VIEWER, Role::Nobody)],
        ..Wish::default()
    };
    let made = device.make(&folder, OWNER, wish).unwrap();
    let bytes = made.file.bytes();
    let file = Made::new(AccessKind::Change, bytes.to_vec());
    device.act(&folder, |_, shelf| {
        shelf.copies.put(&file.file, bytes).unwrap();
        shelf.store.put_access_file(&file.file, bytes).unwrap();
    });
    let looked = device.look(&folder);
    assert_eq!(looked.arrived, [file.hash()]);
    assert!(looked.are_others_kept);
    assert_eq!(device.view(), &made.view);
    assert_eq!(device.waits(), None);
    device.act(&folder, |book, shelf| {
        let basis = book.as_ref().unwrap().basis(shelf.notes);
        let known = basis.known(shelf.store, shelf.copies, &[who(ADMIN)]);
        let known = known.unwrap();
        assert!(known.roots().is_open(&file.hash()));
        let is_open = |change: &Id| known.roots().is_open(change);
        assert!(!known.view().needs_new_root(is_open));
    });
}

#[test]
fn members_without_the_root_of_a_change_that_knows_a_missing_one_are_named() {
    let [first, second, removal, ..] = some_files();
    let folder = folder_with(&[&first, &removal]);
    let device = Device::with(&folder);
    // The roots go to four people, whoever is a member.
    let missing = device.missing();
    assert_eq!(missing[0].what, change_of(&second));
    assert_eq!(device.book().left_out(&missing[0]), BTreeSet::new());
    let added = change(ADMIN, vec![says(OTHER, Role::Viewer)], &[first.hash()]);
    put(&folder, &[&added]);
    let device = Device::with(&folder);
    let left_out = device.book().left_out(&device.missing()[0]);
    assert_eq!(left_out, [who(OTHER).id()].into());
}

// Ways to sign in.

#[test]
fn ways_are_copied_only_for_members_and_only_those_in_use() {
    let [first, second, removal, daily, other] = some_files();
    let viewer = ways_of(VIEWER, &[]);
    let stranger = ways_of(STRANGER, &[]);
    let owner = ways_of(OWNER, &[]);
    let next = ways_of(DAILY, &[&daily]);
    let mut damaged = ways_of(ADMIN, &[]).bytes;
    *damaged.last_mut().unwrap() ^= 1;
    let unsigned = Made::new(AccessKind::Ways, damaged);
    let folder = folder_with(&[
        &first, &daily, &other, &viewer, &stranger, &unsigned, &owner,
    ]);
    let mut device = Device::with(&folder);
    assert_eq!(
        device.copies(),
        files_of(&[&first, &daily, &viewer, &owner])
    );
    // One becomes a member, one gets other ways, one is removed.
    put(&folder, &[&second, &next]);
    device.look(&folder);
    let kept = files_of(&[&first, &second, &next, &other, &viewer, &owner]);
    assert_eq!(device.copies(), kept);
    assert!(!device.notes.has_copy(&daily.file));
    put(&folder, &[&removal]);
    device.look(&folder);
    let members: BTreeSet<Id> = device
        .book()
        .ways()
        .iter()
        .map(|file| file.member)
        .collect();
    assert_eq!(members, [OWNER, DAILY, OTHER].map(|n| who(n).id()).into());

    // Those that are replaced, or of nobody, do not come back.
    empty(&folder);
    device.look(&folder);
    device.put_back(&folder);
    assert!(folder.len(&viewer.path()).is_err() && folder.len(&daily.path()).is_err());
    empty(&folder);
    let looked = device.restart(&folder);
    assert!(looked.news.is_empty(), "{looked:?}");
    device.put_back(&folder);
    assert!(has_just(
        &folder,
        &[&first, &second, &removal, &next, &other, &owner]
    ));
    // A member again, they need their ways.
    let known = [&first, &second, &removal].map(|made| made.hash());
    let again = change(ADMIN, vec![says(VIEWER, Role::Viewer)], &known);
    put(&folder, &[&again]);
    device.look(&folder);
    assert!(matches!(device.put_back(&folder)[..], [News::PutBack(1)]));
    assert_eq!(folder.read(&viewer.path(), 1 << 16).unwrap(), viewer.bytes);
}

#[test]
fn old_ways_that_are_put_into_the_folder_again_are_not_used() {
    let [first, _, _, daily, _] = some_files();
    let next = ways_of(DAILY, &[&daily]);
    let folder = folder_with(&[&first, &daily, &next]);
    let mut device = Device::with(&folder);
    let in_use = |device: &Device| {
        let in_use = ways_in_use(device.book().ways(), &who(DAILY).id());
        in_use.iter().map(|file| file.hash).collect::<Vec<_>>()
    };
    assert_eq!(in_use(&device), [next.hash()]);
    folder.remove_file(&next.path()).unwrap();
    device.restart(&folder);
    assert_eq!(in_use(&device), [next.hash()]);
    assert_eq!(device.copies(), files_of(&[&first, &next]));
    device.put_back(&folder);
    assert!(has_just(&folder, &[&first, &daily, &next]));
}

#[test]
fn of_one_member_not_every_file_with_ways_is_read() {
    let first = first();
    let folder = folder_with(&[&first]);
    let key = |n: u8| [n; 32];
    let all: Vec<Made> = (0..30)
        .map(|n| {
            let new = [NewWay::KeyFile(&key(n))];
            let file = replace_ways(who(EDITOR), &storage(), &[], |_| true, &new).unwrap();
            Made::new(AccessKind::Ways, file.bytes)
        })
        .collect();
    put(&folder, &all.iter().collect::<Vec<_>>());
    let daily = ways_of(DAILY, &[]);
    put(&folder, &[&daily]);
    let device = Device::with(&folder);
    assert_eq!(device.book().ways().len(), MOST_WAYS_FILES + 1);
    assert!(device.copies().contains(&daily.file));
}

// Headers.

#[test]
fn header_can_make_a_change_kept_which_is_then_copied_and_opened() {
    let first = first();
    let lowering = change(OWNER, vec![says(ADMIN, Role::Editor)], &[first.hash()]);
    let late = change(ADMIN, vec![says(OTHER, Role::Editor)], &[first.hash()]);
    let all = [&first, &lowering, &late];
    let folder = folder_with(&all);
    let mut device = Device::with(&folder);
    assert!(!device.roots(&folder, DAILY).is_open(&late.hash()));

    // By somebody who has no say it makes no difference.
    let looked = device.saw(&folder, &[(1, Some(header(1, STRANGER, late.hash())))]);
    assert!(!looked.are_others_kept);
    let file = header(2, EDITOR, late.hash());
    let looked = device.saw(&folder, &[(2, Some(file))]);
    assert!(looked.are_others_kept);
    assert_eq!(looked.arrived, [late.hash()]);
    assert_eq!(device.copies(), files_of(&all));
    // It is where it should be.
    assert!(device.put_back(&folder).is_empty());
    assert!(device.roots(&folder, DAILY).is_open(&late.hash()));
    // From the copy too.
    folder.remove_file(&late.path()).unwrap();
    device.look(&folder);
    assert!(device.roots(&folder, DAILY).is_open(&late.hash()));
    assert!(matches!(device.put_back(&folder)[..], [News::PutBack(1)]));
    assert_eq!(device.view(), &at_once(&all, &[file]));

    // Replaced, it says nothing any more.
    let other = header(3, EDITOR, first.hash());
    let looked = device.saw(&folder, &[(2, Some(other))]);
    assert!(looked.are_others_kept);
    assert_eq!(device.view(), &at_once(&all, &[other]));
    assert!(!device.view().is_kept(&late.hash()));
    // But the copy stays.
    assert_eq!(device.copies(), files_of(&all));
    let looked = device.saw_all(&folder, &[(4, file)]);
    assert!(looked.are_others_kept);
    assert_eq!(device.view(), &at_once(&all, &[file]));
    let names: Vec<_> = device.book().seen_in(&place(4).dir_id).collect();
    assert_eq!(names, [&*place(4).name]);
}

#[test]
fn change_that_vanishes_before_it_is_copied_is_not_here() {
    let first = first();
    let lowering = change(OWNER, vec![says(ADMIN, Role::Editor)], &[first.hash()]);
    let late = change(ADMIN, vec![says(OTHER, Role::Editor)], &[first.hash()]);
    let folder = folder_with(&[&first, &lowering, &late]);
    for damaged in [None, Some(&b"damaged"[..])] {
        put(&folder, &[&late]);
        let mut device = Device::with(&folder);
        folder.remove_file(&late.path()).unwrap();
        if let Some(bytes) = damaged {
            overwrite(&folder, &late.path(), bytes);
        }
        let file = header(1, EDITOR, late.hash());
        let looked = device.saw(&folder, &[(1, Some(file))]);
        assert!(!looked.are_others_kept && looked.arrived.is_empty());
        assert_eq!(device.view(), &at_once(&[&first, &lowering], &[file]));
        assert_eq!(device.asks_about(), [change_of(&late)]);
        assert_eq!(device.copies(), files_of(&[&first, &lowering]));
        overwrite(&folder, &late.path(), &late.bytes);
        assert_eq!(device.look(&folder).arrived, [late.hash()]);
        assert_eq!(device.waits(), None);
    }
}

// Interruptions.

/// What was found is told and can be read, but nothing may be written until it
/// is saved.
#[test]
fn failed_look_allows_nothing_but_reading() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    let mut failed = 0;
    for step in 0..40 {
        let folder = folder_with(&[all[0], all[3]]);
        let mut device = Device::with(&folder);
        put(&folder, &all);
        device.local.fail_after(step, Fault::Once);
        let looked = device.look(&folder);
        device.local.resume();
        assert!(looked.are_others_kept);
        assert_eq!(device.view(), &at_once(&all, &[]));
        assert_eq!(device.book().ways().len(), 2);
        let mut arrived = looked.arrived.clone();
        if !is_saved(&looked) {
            failed += 1;
            assert_eq!(device.waits(), Some(Wait::NotSaved));
            // Headers that are read in the meantime do not end this.
            let files = [(1, header(1, EDITOR, all[0].hash()))];
            let looked = device.saw_all(&folder, &files);
            assert!(!looked.are_others_kept);
            arrived.extend(looked.arrived);
            assert_eq!(device.waits(), Some(Wait::NotSaved));
            arrived.extend(device.look(&folder).arrived);
        }
        assert_eq!(arrived.len(), 2);
        assert_eq!(device.waits(), None);
        assert_eq!(device.copies(), files_of(&all));
    }
    assert!((10..40).contains(&failed), "{failed}");
}

/// A header makes two changes kept. One has been damaged since it was read, and
/// of the other one no copy can be made.
#[test]
fn change_that_is_gone_is_not_used_if_the_copy_of_another_one_fails() {
    let first = first();
    let known = [first.hash()];
    let lowering = change(OWNER, vec![says(ADMIN, Role::Editor)], &known);
    let other = change(ADMIN, vec![says(OTHER, Role::Editor)], &known);
    // It is copied before the ones that it names.
    let names = [first.hash(), other.hash()];
    let gone = change(ADMIN, vec![says(7, Role::Editor)], &names);
    let folder = folder_with(&[&first, &lowering, &other, &gone]);
    let mut device = Device::with(&folder);
    damage(&folder, &gone, 1000);
    device.local.fail_after(0, Fault::ReadOnly);
    let seen = [&other, &gone].map(|made| header(1, EDITOR, made.hash()));
    let seen = [(1, Some(seen[0])), (2, Some(seen[1]))];
    assert!(!is_saved(&device.saw(&folder, &seen)));
    assert!(!device.view().is_here(&gone.hash()));
    assert_eq!(device.waits(), Some(Wait::NotSaved));
    device.local.resume();
    device.look(&folder);
    assert_eq!(device.asks_about(), [change_of(&gone)]);
}

/// The change of a former Admin counts for a moment, until the one that names
/// it cannot be read a second time to copy it. The copy stays, and nothing
/// follows from it.
#[test]
fn copy_of_what_was_kept_only_for_a_moment_does_no_harm() {
    let first = first();
    let known = [first.hash()];
    let lowering = change(OWNER, vec![says(ADMIN, Role::Editor)], &known);
    let late = change(ADMIN, vec![says(OTHER, Role::Editor)], &known);
    let names = [first.hash(), lowering.hash(), late.hash()];
    let gone = change(OWNER, vec![says(VIEWER, Role::Editor)], &names);
    let before = [&first, &lowering, &late];
    let mut cases = 0;
    for reads in 0..10 {
        let folder = folder_with(&before);
        let mut device = Device::with(&folder);
        assert_eq!(device.copies(), files_of(&before[..2]));
        put(&folder, &[&gone]);
        folder.fail_read_after(reads);
        let _ = device.try_look(&folder);
        folder.resume();
        if device.copies() == files_of(&before) {
            cases += 1;
            assert_eq!(device.view(), &at_once(&before, &[]));
            assert!(!device.view().is_kept(&late.hash()));
            assert_eq!(device.role(OTHER), Role::Nobody);
            assert_eq!(device.asks_about(), [change_of(&gone)]);
        }
        device.look(&folder);
        let all = [&first, &lowering, &late, &gone];
        assert_eq!(device.view(), &at_once(&all, &[]));
        assert_eq!(device.copies(), files_of(&all));
        assert_eq!(device.waits(), None);
    }
    assert!(cases > 0);
}

/// The change that makes somebody an Admin cannot be read a second time to copy
/// it. Then theirs is not here either.
#[test]
fn what_follows_from_a_change_that_cannot_be_copied_goes_too() {
    let first = first();
    let raises = change(OWNER, vec![says(OTHER, Role::Admin)], &[first.hash()]);
    let known = [first.hash(), raises.hash()];
    let theirs = change(OTHER, vec![says(VIEWER, Role::Nobody)], &known);
    let mut cases = 0;
    for reads in 0..20 {
        let folder = folder_with(&[&first]);
        let mut device = Device::with(&folder);
        put(&folder, &[&raises, &theirs]);
        folder.fail_read_after(reads);
        let _ = device.try_look(&folder);
        folder.resume();
        let is_here = |made: &Made| device.book().changes().contains_key(&made.hash());
        if !is_here(&raises) {
            let mut arrived = device.notes.arrived();
            cases += usize::from(arrived.any(|(change, _)| *change == raises.hash()));
            assert!(!is_here(&theirs), "{reads}");
            assert_eq!(device.role(VIEWER), Role::Viewer);
        }
        device.look(&folder);
        assert_eq!(device.waits(), None);
        assert_eq!(device.role(VIEWER), Role::Nobody);
    }
    assert!(cases > 0);
}

#[test]
fn storage_opens_for_reading_when_nothing_can_be_saved() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    let folder = folder_with(&all);
    let mut device = Device::new();
    device.local.fail_after(0, Fault::ReadOnly);
    for restarts in [false, true] {
        let looked = match restarts {
            true => device.restart(&folder),
            false => device.open(&folder),
        };
        let [News::NotSaved(e)] = &looked.news[..] else {
            panic!("{looked:?}");
        };
        assert_eq!(e.kind(), ErrorKind::ReadOnlyFilesystem);
        assert_eq!(device.view(), &at_once(&all, &[]));
        assert_eq!(device.book().ways().len(), 2);
        assert!(device.roots(&folder, EDITOR).is_open(&all[0].hash()));
        assert_eq!(device.waits(), Some(Wait::NotSaved));
        // Until it can be, this is told each time.
        assert!(!is_saved(&device.look(&folder)));
    }
    device.local.resume();
    assert!(is_saved(&device.look(&folder)));
    assert_eq!(device.waits(), None);
    assert_eq!(device.copies(), files_of(&all));
}

/// The disk of the device is full, and what was seen is gone before the next
/// look.
#[test]
fn what_a_failed_look_has_seen_is_not_forgotten() {
    let first = first();
    let removal = change(OWNER, vec![says(VIEWER, Role::Nobody)], &[first.hash()]);
    let newer = newer_by(ADMIN, b"new");
    for gone in [&removal, &newer] {
        let folder = folder_with(&[&first]);
        let mut device = Device::with(&folder);
        put(&folder, &[&removal, &newer]);
        device.local.fail_after(0, Fault::ReadOnly);
        assert!(!is_saved(&device.look(&folder)));
        let after = device.book().waits_after(device.view(), &device.notes);
        assert_eq!(after, Some(Wait::NotSaved));
        device.local.resume();
        folder.remove_file(&gone.path()).unwrap();
        for restarts in [false, true] {
            match restarts {
                true => device.restart(&folder),
                false => device.look(&folder),
            };
            assert!(device.asks_about().contains(&change_of(gone)));
        }
    }
}

/// The name of a copy is there, and it was not flushed: that has failed, or the
/// program was ended before. The next look has to know, for the power can go.
#[test]
fn copy_that_was_not_flushed_is_made_again() {
    let [first, _, removal, ..] = some_files();
    let second = change(ADMIN, vec![says(OTHER, Role::Editor)], &[first.hash()]);
    let ways = ways_of(DAILY, &[]);
    let new = [&second, &removal, &ways];
    for (fault, restarts, are_notes_saved) in [
        (Fault::Once, false, true),
        (Fault::Once, true, true),
        (Fault::PowerLoss, true, false),
    ] {
        let mut failed = 0;
        for step in 0..16 {
            for seed in 0..3 {
                let folder = folder_with(&[&first]);
                let mut device = Device::with(&folder);
                device.local.settle();
                let before = device.saved.clone();
                put(&folder, &new);
                device.local.fail_after(step, fault);
                failed += usize::from(!device.try_look(&folder).is_ok_and(|one| is_saved(&one)));
                device.local.resume();
                if !are_notes_saved {
                    device.saved = before;
                }
                match restarts {
                    true => device.restart(&folder),
                    false => device.look(&folder),
                };
                // It says that all is saved. Now the power goes.
                assert_ne!(device.waits(), Some(Wait::NotSaved));
                let copies = device.copies();
                device.local.restart(seed);
                assert_eq!(device.copies(), copies, "{fault:?} {step} {seed}");
                assert!(copies.is_superset(&files_of(&[&second, &ways])));
            }
        }
        assert!(failed > 30, "{failed}");
    }
}

/// The notes are saved after a failure too. What they said before must not be
/// gone from them before everything that can fail is done.
#[test]
fn failed_copy_makes_nobody_forget_what_a_file_names() {
    let first = first();
    let lowering = change(OWNER, vec![says(ADMIN, Role::Editor)], &[first.hash()]);
    let late = change(ADMIN, vec![says(OTHER, Role::Editor)], &[first.hash()]);
    let missing = [0xee; 32];
    // The second one makes a change kept, and the copy of it fails.
    let names_missing = header(1, EDITOR, missing);
    let names_late = header(2, EDITOR, late.hash());
    let mut failed = [0; 2];
    for step in 0..12 {
        for (reads_all, failed) in [true, false].into_iter().zip(&mut failed) {
            for fault in [Fault::Once, Fault::PowerLoss] {
                let folder = folder_with(&[&first, &lowering, &late]);
                let mut device = Device::with(&folder);
                device.saw(&folder, &[(1, Some(names_missing))]);
                device.local.settle();
                device.local.fail_after(step, fault);
                let looked = match reads_all {
                    true => device.saw_all(&folder, &[(1, names_missing), (2, names_late)]),
                    false => device.saw(&folder, &[(2, Some(names_late))]),
                };
                device.local.restart(1);
                device.local.resume();
                if is_saved(&looked) {
                    continue;
                }
                *failed += 1;
                assert_eq!(device.waits(), Some(Wait::NotSaved));
                // Until the next start the late one is gone from the folder.
                folder.remove_file(&late.path()).unwrap();
                device.restart(&folder);
                let has_copy = device.copies().contains(&late.file);
                let asked: BTreeSet<What> = device.asks_about().into_iter().collect();
                let mut wanted = BTreeSet::from([What::Change(missing)]);
                if !has_copy {
                    wanted.insert(change_of(&late));
                }
                assert_eq!(asked, wanted, "{reads_all} {step}");
            }
        }
    }
    assert!(failed.iter().all(|count| *count > 8), "{failed:?}");
}

/// Whatever is relied on has to be there after a power loss.
#[test]
fn copies_survive_a_crash_at_every_step() {
    let all = some_files();
    let next = ways_of(DAILY, &[&all[3]]);
    let mut all: Vec<&Made> = all.iter().collect();
    let before = [all[0], all[3]];
    all.push(&next);
    let kept = files_of(&[all[0], all[1], all[2], all[4], &next]);
    let mut crashes = 0;
    for step in 0.. {
        let mut is_through = true;
        for seed in 0..3 {
            let folder = folder_with(&before);
            let mut device = Device::with(&folder);
            device.local.settle();
            let saved = device.saved.clone();
            put(&folder, &all);
            device.local.fail_after(step, Fault::PowerLoss);
            let is_done = device.try_look(&folder).is_ok_and(|one| is_saved(&one));
            is_through &= is_done;
            crashes += usize::from(!is_done);
            device.local.restart(seed);
            device.local.resume();
            if is_done {
                assert_eq!(device.copies(), kept);
                // And the folder is not needed any more.
                empty(&folder);
            }
            // The notes may not have been saved in time.
            if !is_done {
                device.saved = saved;
            }
            let looked = device.restart(&folder);
            assert!(looked.news.is_empty(), "{looked:?}");
            assert_eq!(device.view(), &at_once(&all, &[]));
            assert_eq!(device.waits(), None);
            assert_eq!(device.copies(), kept);
            let local = device.local.files();
            assert!(local.iter().all(|(path, _)| !path.ends_with(".tmp")));
            device.put_back(&folder);
            for file in &kept {
                assert!(folder.len(&file.path()).is_ok());
            }
        }
        if is_through {
            break;
        }
    }
    assert!(crashes > 60, "{crashes}");
}

#[test]
fn putting_back_survives_a_crash_at_every_step() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    let [upper, _] = wrong_names(&all[4].path());
    on_both_disks(|like| {
        let ignores_case = {
            like.create("a", b"").unwrap();
            like.len("A").is_ok()
        };
        let mut crashes = 0;
        for step in 0.. {
            let mut is_through = true;
            for seed in 0..3 {
                let folder = match ignores_case {
                    true => TestDisk::ignoring_case(),
                    false => TestDisk::new(),
                };
                put(&folder, &all);
                let mut device = Device::with(&folder);
                // One is gone, one is cut short, one has another name.
                folder.remove_file(&all[0].path()).unwrap();
                overwrite(&folder, &all[1].path(), &all[1].bytes[..50]);
                folder.rename(&all[4].path(), &upper).unwrap();
                folder.settle();
                device.restart(&folder);
                folder.fail_after(step, Fault::PowerLoss);
                let news = device.put_back(&folder);
                let is_done = matches!(news[..], [News::PutBack(3)]);
                let is_told = |news: &News| matches!(news, News::NotPutBack { .. });
                assert!(is_done || news.iter().any(is_told), "{step} {news:?}");
                is_through &= is_done;
                crashes += usize::from(!is_done);
                folder.restart(seed);
                folder.resume();
                // What was in order is so still.
                for made in [all[2], all[3]] {
                    assert_eq!(folder.read(&made.path(), 1 << 20).unwrap(), made.bytes);
                }
                device.restart(&folder);
                let news = device.put_back(&folder);
                assert!(!is_done || news.is_empty(), "{news:?}");
                for made in &all {
                    let found = folder
                        .files()
                        .into_iter()
                        .find(|(path, _)| *path == made.path());
                    assert_eq!(found.unwrap().1, made.bytes, "{step} {seed}");
                }
            }
            if is_through {
                break;
            }
        }
        assert!(crashes > 30, "{crashes}");
    });
}

/// Another device can have been faster.
#[test]
fn what_has_arrived_since_the_look_is_not_written_again() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    let folder = folder_with(&all);
    let mut device = Device::with(&folder);
    empty(&folder);
    device.look(&folder);
    put(&folder, &all[1..]);
    let syncs = folder.syncs();
    let news = device.put_back(&folder);
    assert!(matches!(news[..], [News::PutBack(1)]), "{news:?}");
    let for_one = folder.syncs() - syncs;
    put(&folder, &[all[0]]);
    assert_eq!(folder.syncs() - syncs, 2 * for_one);
    assert!(has_just(&folder, &all));
}

// Several devices. For any order see `histories`.

#[test]
fn two_devices_bring_each_other_what_they_have() {
    let all = some_files();
    let all: Vec<&Made> = all.iter().collect();
    let folder = folder_with(&all[..2]);
    let mut one = Device::with(&folder);
    let mut two = Device::with(&folder);
    // Each sees a change that the other one does not.
    put(&folder, &[all[2]]);
    one.look(&folder);
    empty(&folder);
    put(&folder, &all[3..]);
    two.look(&folder);
    empty(&folder);
    assert_ne!(one.view(), two.view());
    for _ in 0..2 {
        for device in [&mut one, &mut two] {
            device.look(&folder);
            device.put_back(&folder);
        }
    }
    assert_eq!(one.view(), &at_once(&all, &[]));
    assert_eq!(one.view(), two.view());
    assert_eq!(one.copies(), files_of(&all));
    assert_eq!(two.copies(), files_of(&all));
    assert!(has_just(&folder, &all));
    // At rest nobody writes any more.
    let syncs = folder.syncs();
    for device in [&mut one, &mut two] {
        device.look(&folder);
        assert!(device.put_back(&folder).is_empty());
    }
    assert_eq!(folder.syncs(), syncs);
}

/// Not a test: how long the first look takes, and the later ones. With
/// `--release --features clatra-core/unfinished-format -- --ignored
/// --nocapture time_for`.
#[test]
#[ignore = "only measures"]
fn time_for_a_thousand_changes() {
    use std::{fs, time::Instant};

    let mut all = vec![first()];
    let mut known = vec![all[0].hash()];
    for n in 1..1000 {
        let role = [Role::Viewer, Role::Editor][n % 2];
        let made = change(ADMIN, vec![says(OTHER, role)], &known);
        known.push(made.hash());
        all.push(made);
    }
    let bytes: usize = all.iter().map(|made| made.bytes.len()).sum();
    println!("{} changes, {} KiB", all.len(), bytes >> 10);
    let (folder, local) = (TempDir::new(), TempDir::new());
    let config = folder.path().join("config");
    fs::create_dir(&config).unwrap();
    for made in &all {
        fs::write(folder.path().join(made.path()), &made.bytes).unwrap();
    }
    let store = Store::new(RealDisk::new(folder.path()));
    let copies = Copies::new(RealDisk::new(local.path()), &storage());
    let mut notes = Notes::default();
    let mut shelf = Shelf {
        store: &store,
        copies: &copies,
        notes: &mut notes,
        now_ms: 0,
    };
    let time = |what: &str, act: &mut dyn FnMut()| {
        let start = Instant::now();
        act();
        println!("{what}: {:?}", start.elapsed());
    };
    time("without a state", &mut || {
        assert!(Book::look_only(&store, &storage()).is_ok());
    });
    let mut book = None;
    for what in ["first opening", "from the copies", "from the copies"] {
        time(what, &mut || {
            book = Some(Book::open(&mut shelf, &storage()).unwrap().0);
        });
    }
    let mut book = book.unwrap();
    time("before a write", &mut || {
        assert!(book.refresh(&mut shelf).is_ok());
    });
    let files = (0..100_000_u32).map(|n| {
        let mut hash = [0; 32];
        hash[..4].copy_from_slice(&n.to_be_bytes());
        let at = Place {
            dir_id: [1; 16],
            name: format!("{n}.clh"),
        };
        let (signer, root) = (who(EDITOR).id(), known[n as usize % 1000]);
        (at, FileRef { hash, signer, root })
    });
    let files: Vec<_> = files.collect();
    time("100 000 headers", &mut || {
        assert!(is_saved(&book.saw_all(
            &mut shelf,
            files.clone(),
            BTreeSet::new()
        )));
    });
    time("before a write after that", &mut || {
        assert!(book.refresh(&mut shelf).is_ok());
    });
    shelf.notes.mark_saved();
    time("the question whether to wait", &mut || {
        assert_eq!(book.waits_for(shelf.notes), None);
    });
    time("what a new change is worked out from", &mut || {
        let basis = book.basis(shelf.notes);
        assert!(basis.known(&store, &copies, &[who(OWNER)]).is_some());
    });
    for n in 0..5000 {
        let made = with_start_by(STRANGER, n, 100_000);
        fs::write(folder.path().join(made.path()), &made.bytes).unwrap();
    }
    for what in ["with 5000 by a stranger", "before a write after that"] {
        time(what, &mut || {
            assert!(book.refresh(&mut shelf).is_ok());
        });
    }
    time("opening with them", &mut || {
        assert!(Book::open(&mut shelf, &storage()).is_ok());
    });
    fs::remove_dir_all(&config).unwrap();
    fs::create_dir(&config).unwrap();
    assert!(book.refresh(&mut shelf).is_ok());
    time("putting back all", &mut || {
        let news = book.put_back(&store, &copies);
        assert!(matches!(news[..], [News::PutBack(1000)]), "{news:?}");
    });
}
