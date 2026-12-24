//! Histories by chance: files come, are cut short, change places and go, the
//! disk of the device fails, the program starts again, and headers are read.
//! After each look the device has to know what a plain model says, which works
//! out everything anew from sets of hashes.

use super::*;

/// Numbers by chance, the same for each seed.
struct Random(u64);

impl Random {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % bound
    }
}

/// Changes by all kinds of people, and ways. Some name each other, some what
/// never comes.
fn many_files() -> Vec<Made> {
    let first = first();
    let ids = |all: &[&Made]| all.iter().map(|made| made.hash()).collect::<Vec<_>>();
    let raises = change(OWNER, vec![says(OTHER, Role::Admin)], &ids(&[&first]));
    let by_other = vec![says(VIEWER, Role::Nobody), says(7, Role::Editor)];
    let by_other = change(OTHER, by_other, &ids(&[&first, &raises]));
    let by_admin = change(ADMIN, vec![says(8, Role::Editor)], &ids(&[&first]));
    let known = ids(&[&first, &raises, &by_admin]);
    let lowers = change(OWNER, vec![says(ADMIN, Role::Editor)], &known);
    let late = change(ADMIN, vec![says(EDITOR, Role::Nobody)], &known[..1]);
    let known = ids(&[&first, &raises, &by_other, &by_admin, &lowers]);
    let new_root = change(DAILY, vec![], &known);
    let known = [&known[..], &[new_root.hash(), [0xaa; 32]]].concat();
    let names_invented = change(OTHER, vec![says(8, Role::Viewer)], &known);
    let too_early = change(OTHER, vec![says(DAILY, Role::Nobody)], &ids(&[&first]));
    let by_stranger = change(STRANGER, vec![says(DAILY, Role::Nobody)], &known);
    let people = vec![with_mark(OTHER, Role::Admin), says(STRANGER, Role::Owner)];
    let of_another = change_in(storage_of(STRANGER), STRANGER, people, &[]);
    let daily = ways_of(DAILY, &[]);
    let next = ways_of(DAILY, &[&daily]);
    let ways = [
        ways_of(7, &[]),
        ways_of(VIEWER, &[]),
        ways_of(STRANGER, &[]),
    ];
    let changes = [
        first,
        raises,
        by_other,
        by_admin,
        lowers,
        late,
        new_root,
        names_invented,
        too_early,
        by_stranger,
        of_another,
        daily,
        next,
    ];
    changes.into_iter().chain(ways).collect()
}

/// The slow way: which of these are here, in rounds from the start.
fn here<'a>(all: &[&'a Made]) -> Vec<&'a Made> {
    let mut ring = KeyRing::default();
    let mut here: Vec<&Made> = Vec::new();
    loop {
        let before = here.len();
        for made in all {
            let Some(change) = &made.change else {
                continue;
            };
            let is_ours = change.storage_id == storage();
            let has_keys = ring.get(&change.signer).is_some()
                || change.people.iter().any(|about| about.who == change.signer);
            let is_new = !here.iter().any(|one| one.file == made.file);
            if is_ours && has_keys && is_new && ring.add(change) {
                here.push(made);
            }
        }
        if here.len() == before {
            return here;
        }
    }
}

/// Whoever is removed or lowered keeps some of these files.
const HEADERS: u8 = 4;

/// Changes in which people by chance say something about each other, and know
/// only a part of what was there before.
fn random_files(random: &mut Random) -> Vec<Made> {
    use Role::{Admin, Editor, Nobody, Viewer};
    let mut all = vec![first()];
    while all.len() < 12 {
        let by = [OWNER, OWNER, DAILY, ADMIN, ADMIN, OTHER, EDITOR, STRANGER][random.below(8)];
        let known = all.iter().filter(|_| random.below(4) > 0);
        let mut known: Vec<Id> = known.map(|made| made.hash()).collect();
        known.extend((random.below(8) == 0).then_some([0xaa; 32]));
        if known.is_empty() {
            known.push(all[0].hash());
        }
        let mut people = Vec::new();
        if random.below(4) > 0 {
            let about = [ADMIN, EDITOR, EDITOR, VIEWER, OTHER][random.below(5)];
            let role = match (by, about) {
                (OWNER, ADMIN | OTHER) => [Nobody, Editor, Admin, Admin][random.below(4)],
                _ => [Nobody, Nobody, Viewer, Editor][random.below(4)],
            };
            let files = (0..HEADERS).filter(|_| random.below(2) == 0);
            people.push(NewEntry {
                files: (role < Editor).then(|| files.map(|n| [n; 32]).collect()),
                ..says(about, role)
            });
        }
        all.push(change(by, people, &known));
    }
    all
}

fn short<'a>(hashes: impl IntoIterator<Item = &'a Id>) -> Vec<String> {
    let hashes = hashes.into_iter();
    let short = hashes.map(|hash| format!("{:02x}{:02x}{:02x}", hash[0], hash[1], hash[2]));
    short.collect()
}

/// What is in the folder of one file, under any of its names.
#[derive(Default)]
struct There {
    has_name: bool,
    is_whole: bool,
    is_unread: bool,
}

fn placeholder(made: &Made) -> String {
    made.path().replace("config/", "config/.") + ".icloud"
}

/// Something happens to one file. What was there of it before is gone.
fn meddle(random: &mut Random, folder: &TestDisk, made: &Made) {
    let path = made.path();
    let [upper, aside] = wrong_names(&path);
    folder.set_readable(&path, true);
    for name in [&path, &upper, &aside, &placeholder(made)] {
        let _ = folder.remove_file(name);
    }
    let mut bytes = made.bytes.clone();
    let mut name = path.clone();
    let at = random.below(bytes.len());
    let what = random.below(16);
    println!("{:?}: {what}", short([&made.hash()]));
    match what {
        0..9 => {}
        9 => bytes.truncate(at),
        10 => bytes[at] ^= 1,
        11 => name = upper,
        12 => name = aside,
        13 => (name, bytes) = (placeholder(made), Vec::new()),
        14 => folder.set_readable(&path, false),
        _ => return,
    }
    folder.create(&name, &bytes).unwrap();
}

/// What a device has to know. Hashes of changes, if nothing else is said.
struct Model<'a> {
    all: &'a [Made],
    /// Those of a later version, and who has signed them.
    newer: &'a [(u8, Made)],
    saved: Saved,
    /// Of everything below nothing is left after a new start: what was here,
    /// as long as its name is there, and the headers.
    read: BTreeSet<Id>,
    files: BTreeMap<u8, FileRef>,
}

#[derive(Clone, Default)]
struct Saved {
    copies: BTreeSet<Id>,
    /// Those that were kept once.
    kept: BTreeSet<Id>,
    /// Those of a later version, seen when their signer had a say.
    newer: BTreeSet<Id>,
    /// Files that counted and named a change that was not here: that change, who
    /// has signed them, and where they were.
    naming: BTreeMap<(Id, Id, u8), FileRef>,
    answered: BTreeSet<Id>,
}

struct Expected {
    here: BTreeSet<Id>,
    view: View,
    announced: BTreeSet<Id>,
    missing: BTreeSet<Id>,
    /// The device may take these for missing: it was not told what is in them.
    unread: BTreeSet<Id>,
}

impl Model<'_> {
    fn there(&self, folder: &TestDisk) -> BTreeMap<Id, There> {
        let names = folder.list("config").unwrap();
        let has = |path: &str| {
            names
                .iter()
                .any(|(name, _)| format!("config/{name}") == *path)
        };
        let all = self
            .all
            .iter()
            .chain(self.newer.iter().map(|(_, made)| made));
        let there = all.map(|made| {
            let mut there = There::default();
            let [upper, aside] = wrong_names(&made.path());
            for path in [made.path(), upper, aside].iter().filter(|path| has(path)) {
                there.has_name = true;
                match folder.read(path, u64::MAX) {
                    Ok(bytes) => there.is_whole |= bytes == made.bytes,
                    Err(_) => there.is_unread = true,
                }
            }
            let is_placeholder = has(&placeholder(made));
            there.has_name |= is_placeholder;
            there.is_unread |= is_placeholder;
            there.is_unread &= !there.is_whole;
            (made.hash(), there)
        });
        there.collect()
    }

    /// `None` as long as the first change is not here.
    fn settle(&mut self, folder: &TestDisk) -> Option<Expected> {
        let there = self.there(folder);
        let copies = &self.saved.copies;
        let is_somewhere = |hash: &Id| there[hash].has_name || copies.contains(hash);
        self.read.retain(is_somewhere);
        let files: Vec<FileRef> = self.files.values().copied().collect();
        let (here, view) = loop {
            let saved = &self.saved;
            let is_there = |hash: &Id| there[hash].is_whole || saved.copies.contains(hash);
            let all = self.all.iter().filter(|made| made.change.is_some());
            let all = all.filter(|made| is_there(&made.hash()) || self.read.contains(&made.hash()));
            let here = here(&all.collect::<Vec<_>>());
            if !here.iter().any(|made| made.file == self.all[0].file) {
                return None;
            }
            let view = at_once(&here, &files);
            // No copy can be made of what is damaged by now.
            let gone: Vec<Id> = view
                .kept()
                .filter(|hash| !is_there(hash))
                .copied()
                .collect();
            if gone.is_empty() {
                break (
                    here.iter()
                        .map(|made| made.hash())
                        .collect::<BTreeSet<Id>>(),
                    view,
                );
            }
            self.read.retain(|hash| !gone.contains(hash));
        };
        let saved = &mut self.saved;
        saved.copies.extend(view.kept());
        saved.kept.extend(view.kept());
        saved.answered.retain(|hash| !view.is_kept(hash));

        let mut missing: BTreeSet<Id> = saved.kept.difference(&here).copied().collect();
        missing.extend(view.changes_naming_missing().flat_map(|(_, names)| names));
        let mut announced = BTreeSet::new();
        for (by, made) in self.newer {
            let (hash, there) = (made.hash(), &there[&made.hash()]);
            let who = who(*by).id();
            let announces = *by == OWNER || view.marked().any(|one| one == who);
            let has_say = announces || view.role(&who) == Role::Admin;
            if there.is_whole && *by != EDITOR {
                self.read.insert(hash);
            }
            let is_known = saved.newer.contains(&hash) && there.is_unread;
            let is_there = is_known || self.read.contains(&hash);
            if has_say && is_there {
                saved.newer.insert(hash);
            }
            if announces && is_there {
                announced.insert(hash);
                saved.answered.remove(&hash);
            } else if has_say && saved.newer.contains(&hash) {
                missing.insert(hash);
            }
        }
        for (n, file) in &self.files {
            let is_asked = !here.contains(&file.root) && !saved.answered.contains(&file.root);
            if is_asked && view.accepts(&file.signer, &file.hash) {
                saved.naming.insert((file.root, file.signer, *n), *file);
            }
        }
        saved
            .naming
            .retain(|(root, ..), _| !view.is_kept(root) && !saved.answered.contains(root));
        let naming = saved.naming.iter().filter(|((root, ..), file)| {
            !here.contains(root) && view.accepts(&file.signer, &file.hash)
        });
        missing.extend(naming.map(|((root, ..), _)| root));
        let unread = there.iter().filter(|(_, there)| there.is_unread);
        let unread = unread.map(|(hash, _)| *hash).collect();
        self.read.extend(here.iter().chain(&saved.copies));
        Some(Expected {
            here,
            view,
            announced,
            missing,
            unread,
        })
    }

    /// In the middle of a look something can count for a moment, until the
    /// device finds that something else is gone. It remembers that, and may.
    fn take_over_what_counted_for_a_moment(&mut self, device: &Device) {
        let copies = self.copies_of(device);
        for (hash, _) in device.notes.arrived() {
            if copies.contains(hash) {
                self.saved.copies.insert(*hash);
            }
            if self.saved.kept.insert(*hash) {
                self.saved.answered.remove(hash);
            }
        }
        let newer = device.notes.newer().map(|newer| newer.hash);
        self.saved.newer.extend(newer);
    }

    /// After a look, or after headers were read.
    fn check(&mut self, folder: &TestDisk, device: &Device) {
        self.take_over_what_counted_for_a_moment(device);
        let Some(expected) = self.settle(folder) else {
            assert_eq!(device.waits(), Some(Wait::NotComplete));
            return;
        };
        let (ours, theirs) = (device.view(), &expected.view);
        assert_eq!(short(device.book().changes().keys()), short(&expected.here));
        assert_eq!(short(ours.kept()), short(theirs.kept()));
        assert!(ours.members().eq(theirs.members()));
        assert!(ours.marked().eq(theirs.marked()));
        assert_eq!(short(&self.copies_of(device)), short(&self.saved.copies));

        let mut told = device.missing();
        let hash_of = |missing: &Missing| match missing.what {
            What::Change(hash) => hash,
            What::AllNamedBy(_) => panic!("nobody has named so many"),
        };
        let is_free = told.iter().all(|missing| missing.is_answered);
        let waits = device.waits();
        match &waits {
            Some(Wait::Newer(newer)) => {
                let newer = newer.iter().map(|newer| &newer.hash);
                assert_eq!(short(newer), short(&expected.announced));
            }
            _ => {
                assert_eq!(short(&expected.announced), [""; 0]);
                assert_eq!(waits.is_none(), is_free, "{waits:?}");
            }
        }
        // One of which only the name is there may be told or not.
        told.retain(|missing| {
            let hash = hash_of(missing);
            !expected.unread.contains(&hash) || expected.missing.contains(&hash)
        });
        let all: BTreeSet<Id> = told.iter().map(hash_of).collect();
        let odd = all.difference(&expected.missing);
        assert_eq!(short(odd), [""; 0], "asked about for no reason");
        told.retain(|missing| !missing.is_answered);
        let open: BTreeSet<Id> = told.iter().map(hash_of).collect();
        let wanted = expected.missing.difference(&self.saved.answered);
        assert_eq!(short(&open), short(wanted));
    }

    fn copies_of(&self, device: &Device) -> BTreeSet<Id> {
        let copies = device.copies().into_iter();
        let changes = copies.filter(|file| file.kind == AccessKind::Change);
        changes.map(|file| file.hash).collect()
    }

    /// Of what was not saved nothing is left.
    fn restart(&mut self) {
        self.read.clear();
        let naming = self.saved.naming.iter();
        self.files = naming.map(|((.., n), file)| (*n, *file)).collect();
    }

    fn answer(&mut self, device: &mut Device) {
        if let Some(Wait::Missing(_)) = device.waits() {
            let asked = device.asks_about().into_iter();
            self.saved
                .answered
                .extend(asked.filter_map(|what| match what {
                    What::Change(hash) => Some(hash),
                    What::AllNamedBy(_) => None,
                }));
            device.go_on();
        }
    }

    /// A look during which the disk of the device fails.
    fn look_with_a_fault(&mut self, random: &mut Random, folder: &TestDisk, device: &mut Device) {
        let faults = [
            Fault::Once,
            Fault::ReadOnly,
            Fault::PowerLoss,
            Fault::PowerLoss,
        ];
        let fault = faults[random.below(4)];
        let (log, before) = (device.saved.clone(), self.saved.clone());
        device.local.settle();
        device.local.fail_after(random.below(12), fault);
        let looked = device.try_look(folder);
        let is_done = looked.is_ok_and(|looked| is_saved(&looked));
        let is_off = !device.local.resume() && fault == Fault::PowerLoss;
        if is_done && !is_off {
            return self.check(folder, device);
        }
        assert_eq!(device.waits(), Some(Wait::NotSaved));
        if is_off {
            // The notes about it were not saved either.
            device.local.restart(random.0);
            (device.saved, self.saved) = (log, before);
            device.restart(folder);
            self.restart();
        }
        let copies = self.copies_of(device);
        assert!(copies.is_superset(&self.saved.copies));
        self.saved.copies = copies;
    }
}

fn history(seed: u64, all: &[Made], newer: &[(u8, Made)]) {
    // This is shown if something is not as it should be. The hashes are others
    // each time.
    println!("history {seed}");
    let mut random = Random(0x9e37_79b9_7f4a_7c15_u64.wrapping_mul(seed));
    let folder = match seed % 2 {
        0 => TestDisk::new(),
        _ => TestDisk::ignoring_case(),
    };
    put(&folder, &[&all[0]]);
    let mut device = Device::with(&folder);
    let (saved, read) = (Saved::default(), BTreeSet::new());
    let mut model = Model {
        all,
        newer,
        saved,
        read,
        files: BTreeMap::new(),
    };
    model.check(&folder, &device);
    let every: Vec<&Made> = all
        .iter()
        .chain(newer.iter().map(|(_, made)| made))
        .collect();
    for _ in 0..40 {
        for _ in 0..random.below(4) {
            let made = every[random.below(every.len())];
            meddle(&mut random, &folder, made);
        }
        if random.below(8) == 0 {
            let copies: Vec<AccessFile> = device.copies().into_iter().collect();
            let lost = copies.get(random.below(copies.len() + 1));
            if let Some(made) = every.iter().find(|made| Some(&made.file) == lost) {
                println!("the copy of {:?} is lost", short([&made.hash()]));
                device.local.remove_file(&made.copy_path()).unwrap();
                model.saved.copies.remove(&made.hash());
            }
        }
        let how = random.below(6);
        println!("look {how}");
        match how {
            0 => {
                device.restart(&folder);
                model.restart();
            }
            1 => model.look_with_a_fault(&mut random, &folder, &mut device),
            _ => {}
        }
        device.look(&folder);
        model.check(&folder, &device);

        let n = random.below(usize::from(HEADERS)) as u8;
        let what = random.below(8);
        println!("then {what}, {n}");
        match what {
            0..3 => {
                let by = [EDITOR, EDITOR, ADMIN, OTHER, STRANGER][random.below(5)];
                let root = [all[random.below(all.len())].hash(), [0xbb; 32]];
                let file = header(n, by, root[usize::from(random.below(4) == 0)]);
                let seen = (random.below(5) > 0).then_some(file);
                model.files.remove(&n);
                model.files.extend(seen.map(|file| (n, file)));
                device.saw(&folder, &[(n, seen)]);
                model.check(&folder, &device);
            }
            3 => {
                // One of those that were known cannot be read.
                model.files.retain(|one, _| *one == n);
                device.saw_all_but(&folder, &[], &[place(n)]);
                model.check(&folder, &device);
            }
            4 => model.answer(&mut device),
            5 | 6 => {
                device.put_back(&folder);
                let there = model.there(&folder);
                for hash in &model.saved.copies {
                    let path = change_file(hash).path();
                    // One that the system does not give is left as it is.
                    assert!(there[hash].is_whole || folder.read(&path, u64::MAX).is_err());
                    assert!(folder.len(&path).is_ok());
                }
            }
            _ => {}
        }
    }

    // In the end everything arrives, and nothing is left of all that.
    let newest: Vec<&Made> = all.iter().collect();
    empty(&folder);
    every
        .iter()
        .for_each(|made| folder.set_readable(&made.path(), true));
    put(&folder, &newest);
    device.look(&folder);
    model.check(&folder, &device);
    device.saw_all(&folder, &[]);
    device.put_back(&folder);
    let last = at_once(&here(&newest), &[]);
    assert_eq!(device.view(), &last);
    for made in &newest {
        assert_eq!(folder.read(&made.path(), u64::MAX).unwrap(), made.bytes);
    }
    // Whoever has no state finds the same.
    let book = Book::look_only(&Store::new(&folder), &storage()).unwrap();
    assert_eq!(book.view(), Some(&last));
    assert_eq!(Device::with(&folder).view(), &last);
}

#[test]
fn whatever_happens_the_device_knows_what_it_has_to() {
    let newer = [OWNER, DAILY, ADMIN, EDITOR].map(|by| (by, newer_by(by, b"new")));
    let fixed = many_files();
    for seed in 1..=24 {
        let random = &mut Random(seed);
        let made = (seed % 3 > 0).then(|| random_files(random));
        // The one by the Owner would hide what else there is to wait for.
        let newer = &newer[1 + seed as usize % 2..];
        history(seed, made.as_ref().unwrap_or(&fixed), newer);
    }
}
