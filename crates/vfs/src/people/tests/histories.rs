//! Random histories. Several people change who has access and write files, what
//! they do arrives elsewhere in part and in any order, some keep to no rule, and
//! the power goes. After every step a device has to think what follows from all
//! that has reached it, has to have told what it did, and in the end everybody
//! writes under one root.
//!
//! What follows is worked out anew with [`View::new`]. That this does what the
//! format says is tested in core, in `tests/rules`, with a version of its own.

use clatra_core::people::Facts;

use super::{several::Random, *};

#[derive(Clone, Copy, Default)]
struct Kind {
    /// An Admin and an Editor keep to no rule.
    is_hostile: bool,
    does_the_power_go: bool,
}

/// A device, and what its person has been asked.
struct One<'a> {
    me: &'static Identity,
    device: &'a Device,
    session: Option<Session<'a>>,
    /// Of [`History::headers`], those that have arrived.
    headers: BTreeSet<usize>,
    goes_on_without: BTreeSet<Id>,
    /// A former Admin, and whom they had removed or made less.
    seen: BTreeSet<(Id, Id, Id)>,
}

struct History<'a> {
    kind: Kind,
    random: Random,
    /// The first one has the Owner's recovery key.
    all: Vec<One<'a>>,
    /// Every change that was ever there, also one that nobody has now.
    changes: BTreeMap<Id, Change>,
    headers: Vec<(Place, FileRef)>,
    made: usize,
    interrupted: usize,
}

const ANYBODY: [u8; 4] = [ADMIN, EDITOR, VIEWER, OTHER];

impl<'a> History<'a> {
    fn new(kind: Kind, seed: u64, devices: &'a [Device]) -> History<'a> {
        let me = [&BASE.daily, &BASE.daily, who(ADMIN), who(EDITOR)];
        let all = me.into_iter().zip(devices).map(|(me, device)| One {
            me,
            device,
            session: None,
            headers: BTreeSet::new(),
            goes_on_without: BTreeSet::new(),
            seen: BTreeSet::new(),
        });
        History {
            kind,
            random: Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15)),
            all: all.collect(),
            changes: BTreeMap::new(),
            headers: Vec::new(),
            made: 0,
            interrupted: 0,
        }
    }

    fn happens(&mut self, percent: usize) -> bool {
        self.random.below(100) < percent
    }

    fn one_of<T: Copy>(&mut self, all: &[T]) -> T {
        all[self.random.below(all.len())]
    }

    fn session(&mut self, d: usize) -> &mut Session<'a> {
        self.all[d].session.as_mut().unwrap()
    }

    /// The changes that lie whole on this disk.
    fn changes_on(&mut self, disk: &TestDisk) -> BTreeSet<Id> {
        let mut files = disk.files();
        files.retain(|(path, bytes)| {
            let hash = HEXLOWER.encode(&Sha256::digest(bytes));
            path.ends_with(&format!("{hash}.clc"))
        });
        let mut hashes = BTreeSet::new();
        for file in files {
            let hash = Sha256::digest(&file.1).into();
            let change = || changes_in(&vec![file]).pop().unwrap().1;
            self.changes.entry(hash).or_insert_with(change);
            hashes.insert(hash);
        }
        hashes
    }

    /// In the folder of a device or among its copies.
    fn there(&mut self, d: usize) -> BTreeSet<Id> {
        let device = self.all[d].device;
        &self.changes_on(&device.folder) | &self.changes_on(&device.local)
    }

    fn view(&self, d: usize, changes: &BTreeSet<Id>) -> View {
        let changes = changes.iter().map(|hash| Facts::from(&self.changes[hash]));
        let headers = self.all[d].headers.iter().map(|n| &self.headers[*n].1);
        View::new(&BASE.storage_id, changes, headers).unwrap()
    }

    /// Every change that is missing, with those who name it.
    fn missing(&self, view: &View) -> BTreeMap<Id, BTreeSet<Id>> {
        let mut missing: BTreeMap<Id, BTreeSet<Id>> = BTreeMap::new();
        for (by, names) in view.changes_naming_missing() {
            for name in names {
                let by = self.changes[by].signer;
                missing.entry(*name).or_default().insert(by);
            }
        }
        for (file, name) in view.files_naming_missing() {
            let mut headers = self.headers.iter();
            let (_, header) = headers.find(|(_, header)| header.hash == *file).unwrap();
            missing.entry(*name).or_default().insert(header.signer);
        }
        missing
    }

    /// Whether this device thinks what follows from all that it has, and lets its
    /// person write only then.
    fn check(&mut self, d: usize) {
        let there = self.there(d);
        let view = self.view(d, &there);
        let mut open = self.missing(&view);
        open.retain(|name, _| !self.all[d].goes_on_without.contains(name));
        let one = &self.all[d];
        let session = one.session.as_ref().unwrap();
        assert!(*session.view() == view, "{d} thinks something else");
        let is_unseen = self.is_unseen(d, &view);
        let role = view.role(&one.me.id());
        let root = view.root_to_write(|change| session.people.roots.is_open(change));
        match session.root() {
            Ok(under) => {
                assert!(open.is_empty() && !is_unseen && role >= Role::Editor);
                assert_eq!(Some(under), root);
                let folder = one.device.folder.files().into_iter();
                let mut paths = folder.map(|(path, _)| path);
                assert!(paths.any(|path| path == change_file(&under).path()));
            }
            Err(Wait::Missing(missing)) => {
                let named: BTreeSet<What> = missing.iter().map(|one| one.what).collect();
                let open: BTreeSet<What> = open.into_keys().map(What::Change).collect();
                assert_eq!(named, open);
            }
            Err(Wait::NotAWriter(theirs)) => assert!(theirs == role && open.is_empty()),
            Err(Wait::Unseen(_)) => assert!(is_unseen && open.is_empty()),
            Err(Wait::NoRoot { .. }) => assert!(root.is_none() && open.is_empty()),
            Err(other) => panic!("{other:?}"),
        }
    }

    /// Whether a removal has no effect that the person has not seen.
    fn is_unseen(&self, d: usize, view: &View) -> bool {
        let seen = &self.all[d].seen;
        let mut removals = view.unheard().iter().filter(|one| one.wanted < one.now);
        removals.any(|one| {
            let mut ended_by = one.ended_by.iter();
            ended_by.any(|by| !seen.contains(&(one.admin, one.who, *by)))
        })
    }

    /// Opens the storage if it is not open, and reads what is new. `false` if this
    /// person has no access.
    fn look(&mut self, d: usize) -> bool {
        let (me, device) = (self.all[d].me, self.all[d].device);
        if self.all[d].session.is_none() {
            let opened = device.open_to_look(&BASE.storage_id, &Key::Identity(me));
            match opened {
                Ok(session) => self.all[d].session = Some(session),
                Err(e) => {
                    let there = self.there(d);
                    let role = self.view(d, &there).role(&me.id());
                    match e {
                        Error::Revoked => assert_eq!(role, Role::Nobody),
                        // Somebody hostile has added them again without old roots.
                        Error::NamesClosed if self.kind.is_hostile => {}
                        e => panic!("{e:?}"),
                    }
                    return false;
                }
            }
        }
        self.reads_headers(d);
        let looked = self.session(d).act(|people, desk| people.look(desk));
        self.check(d);
        if let Err(e) = looked {
            assert!(matches!(e, Error::Revoked), "{e:?}");
            self.all[d].session = None;
            return false;
        }
        true
    }

    fn reads_headers(&mut self, d: usize) {
        let headers = self.all[d].headers.iter();
        let headers: Vec<_> = headers.map(|n| self.headers[*n].clone()).collect();
        let session = self.session(d);
        session.headers = headers.clone();
        let seen = headers.into_iter().map(|(at, file)| (at, Some(file)));
        session.act(|people, desk| people.saw(desk, seen));
    }

    /// After a look: a new root is made if one is due, and only then.
    fn settle(&mut self, d: usize) {
        let there = self.there(d);
        let before = self.view(d, &there);
        let missing = self.missing(&before);
        let one = &self.all[d];
        let roots = &one.session.as_ref().unwrap().people.roots;
        let is_due = before.needs_new_root(|change| roots.is_open(change))
            && before.role(&one.me.id()) == Role::Admin
            && missing
                .keys()
                .all(|name| one.goes_on_without.contains(name));
        self.session(d).take_news();
        self.session(d).settle();
        let news = self.session(d).take_news();
        assert_eq!(new_roots(&news), usize::from(is_due), "{news:?}");
        self.check_new_roots(d, &news, &there);
        self.check(d);
    }

    fn check_new_roots(&mut self, d: usize, news: &[News], there: &BTreeSet<Id>) {
        for news in news {
            if let News::NewRoot(root) = news {
                self.check_made(d, root, there, &BTreeSet::new());
            }
        }
    }

    /// Whether the root of a change goes to the members alone, and whether it
    /// names all that is kept. `there` is what this device had before.
    fn check_made(
        &mut self,
        d: usize,
        hash: &Id,
        there: &BTreeSet<Id>,
        taken_back: &BTreeSet<Id>,
    ) -> View {
        let mut now = self.there(d);
        assert!(now.contains(hash) && !there.contains(hash));
        now.retain(|change| change == hash || there.contains(change));
        let (before, after) = (self.view(d, there), self.view(d, &now));
        let made = &self.changes[hash];
        let to: BTreeSet<Id> = made.to.iter().copied().chain([made.signer]).collect();
        let members: BTreeSet<Id> = after.members().map(|(who, _)| who).collect();
        assert_eq!(to, members);
        let names: BTreeSet<Id> = made
            .known
            .iter()
            .chain(made.older.iter())
            .copied()
            .collect();
        let kept: BTreeSet<Id> = before.kept().copied().collect();
        assert_eq!(names, &kept - taken_back);
        assert!(after.counts(hash));
        self.made += 1;
        after
    }

    /// Whether the person was told all that a change has done.
    fn check_told(&mut self, d: usize, plan: &Plan, told: &ToTell, before: &View, after: &View) {
        for who in self.everybody() {
            let theirs = self.all[d].headers.iter().map(|n| &self.headers[*n].1);
            let theirs = theirs.filter(|header| header.signer == who);
            let effect = told.effects.people.get(&who);
            for file in theirs {
                let [was, is] = [before, after].map(|view| view.accepts(&who, &file.hash));
                match (was, is) {
                    (false, true) => assert!(effect.unwrap().come_in.contains(&file.hash)),
                    (true, false) if before.is_here(&file.root) => {
                        assert!(!effect.unwrap().go.is_empty());
                    }
                    (true, false) => assert!(!effect.unwrap().go_with_missing.is_empty()),
                    _ => {}
                }
            }
            let [was, is] = [before, after].map(|view| view.role(&who));
            let mut wished = plan.people.iter();
            if was != is && !wished.any(|one| *one.keys.id() == who && one.role == is) {
                let effect = effect.expect("nobody has wished that");
                assert_eq!((effect.before, effect.after), (was, is));
            }
        }
        let (missing, still) = (self.missing(before), self.missing(after));
        let without = &mut self.all[d].goes_on_without;
        for (name, by) in &missing {
            if !without.contains(name) {
                assert!(!still.contains_key(name) && by.is_subset(&told.ends));
            }
        }
        for name in still.into_keys() {
            if !missing.contains_key(&name) && without.insert(name) {
                assert!(told.missing.contains(&What::Change(name)));
            }
        }
    }

    fn everybody(&self) -> Vec<Id> {
        BASE.everybody().iter().map(|one| one.id()).collect()
    }

    /// Something that this person could want.
    fn plan(&mut self, d: usize) -> (bool, Plan) {
        let by_owner = d == 0 && self.happens(50);
        let mut plan = Plan::default();
        for _ in 0..self.random.below(4) {
            let n = self.one_of(&ANYBODY);
            let roles = [Role::Nobody, Role::Viewer, Role::Editor, Role::Admin];
            let role = self.one_of(&roles[..3 + usize::from(by_owner)]);
            let id = who(n).id();
            if plan.people.iter().any(|one| *one.keys.id() == id) {
                continue;
            }
            plan.people.push(says(who(n), role));
            if by_owner && role < Role::Admin {
                let here = self.session(d).people.book().changes().values();
                let theirs = here.filter(|change| change.signer == id);
                let theirs: Vec<Id> = theirs.map(|change| change.hash).collect();
                let some = theirs.into_iter().filter(|_| self.happens(40));
                plan.take_back.extend(some);
            }
        }
        (by_owner, plan)
    }

    /// The person agrees to what they are told, and in the meantime something can
    /// arrive.
    fn change(&mut self, d: usize) {
        let (by_owner, plan) = self.plan(d);
        let owners = owners_key();
        let by = match by_owner {
            true => By::Owner(&owners),
            false => By::Me,
        };
        let mut told = ToTell::default();
        for _ in 0..6 {
            let there = self.there(d);
            let before = self.view(d, &there);
            let is_unseen = self.is_unseen(d, &before);
            let result = self.session(d).try_change(by, &plan, &told);
            let waits = matches!(&result, Err(NotMade::Waits(Wait::Unseen(_))));
            assert_eq!(waits, is_unseen, "{result:?}");
            match result {
                Ok(stored) => {
                    assert!(!stored.has_no_effect);
                    let hash = only_one(stored);
                    let after = self.check_made(d, &hash, &there, &plan.take_back);
                    self.check_told(d, &plan, &told, &before, &after);
                    let news = self.session(d).take_news();
                    let there = &there | &BTreeSet::from([hash]);
                    self.check_new_roots(d, &news, &there);
                    return self.check(d);
                }
                Err(NotMade::NotTold(more)) => told = *more,
                Err(NotMade::Waits(_) | NotMade::Refused(_)) => {
                    assert_eq!(self.there(d), there);
                    return self.check(d);
                }
                Err(other) => panic!("{other:?}"),
            }
            assert_eq!(self.there(d), there);
            if self.happens(30) {
                let from = self.random.below(self.all.len());
                self.arrives(from, d, 50);
                self.reads_headers(d);
            }
        }
    }

    /// The power goes during a change or what the program does by itself. Whatever
    /// is there afterwards was told, and whatever was told is there.
    fn is_interrupted(&mut self, d: usize) {
        let (by_owner, plan) = self.plan(d);
        let owners = owners_key();
        let by = match by_owner {
            true => By::Owner(&owners),
            false => By::Me,
        };
        let told = match self.session(d).try_change(by, &plan, &ToTell::default()) {
            Err(NotMade::NotTold(told)) => *told,
            _ => ToTell::default(),
        };
        self.session(d).take_news();
        let there = self.there(d);
        let device = self.all[d].device;
        let disk = self.one_of(&[&device.folder, &device.local]);
        disk.fail_after(self.random.below(16), Fault::PowerLoss);
        let session = self.session(d);
        let mut made = BTreeSet::new();
        if let Ok(stored) = session.try_change(by, &plan, &told) {
            made.extend(stored.made.iter().map(|file| file.hash));
        }
        session.settle();
        let mut news = session.take_news();
        self.all[d].session = None;
        disk.resume();
        device.restart(self.random.below(1000) as u64);

        let key = Key::Identity(self.all[d].me);
        match device.open_to_look(&BASE.storage_id, &key) {
            Ok(mut session) => {
                session.settle();
                news.extend(session.take_news());
                let without = session.state.notes.without();
                let without = without.filter_map(|what| match what {
                    What::Change(change) => Some(*change),
                    What::AllNamedBy(_) => None,
                });
                self.all[d].goes_on_without.extend(without);
                self.all[d].session = Some(session);
            }
            Err(e) => assert!(matches!(e, Error::Revoked), "{e:?}"),
        }
        for news in &news {
            match news {
                News::NewRoot(hash) => {
                    made.insert(*hash);
                }
                News::Finished { file, is_made } => {
                    assert!(*is_made || !made.contains(&file.hash));
                    made.extend(is_made.then_some(file.hash));
                }
                _ => {}
            }
        }
        assert_eq!(made, &self.there(d) - &there);
        assert!(self.changes_on(&device.folder).is_superset(&made));
        self.interrupted += 1;
    }

    fn write(&mut self, d: usize) {
        if let Ok(root) = self.session(d).root() {
            self.leaves(d, self.all[d].me, root);
        }
    }

    fn leaves(&mut self, d: usize, by: &Identity, root: Id) {
        let n = self.headers.len();
        self.headers
            .push((place(n as u8), header(n as u8, by, root)));
        self.all[d].headers.insert(n);
    }

    /// Of what one device has got, a part reaches another.
    fn arrives(&mut self, from: usize, to: usize, percent: usize) {
        let there: BTreeSet<String> = {
            let files = self.all[to].device.folder.files().into_iter();
            files.map(|(path, _)| path).collect()
        };
        let mut new = self.all[from].device.folder.files();
        new.retain(|(path, _)| !there.contains(path) && self.happens(percent));
        write_all(&self.all[to].device.folder, &new);
        for n in self.all[from].headers.clone() {
            if self.happens(percent) {
                self.all[to].headers.insert(n);
            }
        }
    }

    /// The person goes on without what is missing, and sees which removals have no
    /// effect.
    fn answers(&mut self, d: usize) {
        let one = &mut self.all[d];
        let session = one.session.as_mut().unwrap();
        match session.root() {
            Err(Wait::Missing(missing)) => {
                session.answer();
                one.goes_on_without
                    .extend(missing.iter().filter_map(|one| match one.what {
                        What::Change(change) => Some(change),
                        What::AllNamedBy(_) => None,
                    }));
            }
            Err(Wait::Unseen(unseen)) => {
                session.see_removals();
                for removal in &unseen {
                    let ended_by = removal.ended_by.iter();
                    let seen = ended_by.map(|by| (removal.admin, removal.who, *by));
                    one.seen.extend(seen);
                }
            }
            _ => {}
        }
    }

    /// What somebody leaves in a folder who keeps to no rule: a file or a change
    /// that names what will never come, or leaves out what they know.
    fn breaks_a_rule(&mut self, d: usize) {
        let there: Vec<Id> = self.there(d).into_iter().collect();
        let mut invented = UNKNOWN;
        invented[0] = self.random.below(256) as u8;
        if self.happens(40) {
            let root = match self.happens(50) {
                true => invented,
                false => self.one_of(&there),
            };
            let by = self.one_of(&[ADMIN, EDITOR, OTHER]);
            return self.leaves(d, who(by), root);
        }
        let first = BASE.first();
        let known = there
            .into_iter()
            .filter(|one| *one == first || self.happens(70));
        let mut known: Vec<Id> = known.collect();
        if self.happens(40) {
            known.push(invented);
        }
        let mut people = Vec::new();
        if self.happens(75) {
            let role = self.one_of(&[Role::Nobody, Role::Viewer, Role::Editor]);
            people.push(NewEntry {
                files: (role < Role::Editor).then(HashList::default),
                ..says(who(self.one_of(&ANYBODY)), role)
            });
        }
        let mut to = BASE.everybody();
        to.retain(|_| self.happens(80));
        let change = any_change(who(ADMIN), &BASE.storage_id, people, &known, &to);
        let folder = Store::new(&self.all[d].device.folder);
        folder
            .put_access_file(&change_file(&change.1.hash), &change.0)
            .unwrap();
    }

    fn step(&mut self) {
        let d = self.random.below(self.all.len());
        let what = self.random.below(12);
        match what {
            0..=2 => {
                let from = self.random.below(self.all.len());
                let percent = self.one_of(&[30, 60, 100]);
                self.arrives(from, d, percent);
            }
            3 => self.all[d].session = None,
            4 if self.kind.is_hostile => self.breaks_a_rule(d),
            _ if !self.look(d) => {}
            5 if self.kind.does_the_power_go => self.is_interrupted(d),
            _ => {
                self.settle(d);
                match what {
                    5 | 6 => self.write(d),
                    7 => self.answers(d),
                    8..=10 => {
                        self.answers(d);
                        self.change(d);
                    }
                    _ => {}
                }
            }
        }
    }

    /// Everything arrives everywhere, and everybody answers.
    fn comes_to_rest(&mut self) {
        let mut quiet = 0;
        for round in 0.. {
            assert!(round < 30, "it goes on without end");
            let count = self.changes.len();
            for (from, to) in (0..4).flat_map(|from| (0..4).map(move |to| (from, to))) {
                self.arrives(from, to, 100);
            }
            for d in 0..self.all.len() {
                if self.look(d) {
                    self.settle(d);
                    self.answers(d);
                    self.answers(d);
                    self.check(d);
                }
            }
            quiet = match self.changes.len() == count {
                true => quiet + 1,
                false => 0,
            };
            if quiet == 2 {
                break;
            }
        }
        let mut roots = BTreeSet::new();
        for session in self.all.iter().filter_map(|one| one.session.as_ref()) {
            match session.root() {
                Ok(root) => {
                    roots.insert(root);
                }
                Err(Wait::NotAWriter(_)) => {}
                // Somebody hostile can give a root to a part of the members.
                Err(Wait::NoRoot { .. }) if self.kind.is_hostile => {}
                Err(other) => panic!("{other:?}"),
            }
        }
        if !self.kind.is_hostile {
            // The one for every day is always an Admin here.
            let [root] = Vec::from_iter(roots)[..] else {
                panic!("everybody writes under the same root");
            };
            only_members_open(self.all[0].session.as_ref().unwrap(), &root);
        }
    }
}

fn histories(kind: Kind, seeds: u64) {
    let base = BASE.device();
    let (mut made, mut interrupted) = (0, 0);
    for seed in 1..=seeds {
        println!("seed {seed}");
        let devices = [(); 4].map(|()| Device::new_with(&base.folder));
        let mut history = History::new(kind, seed, &devices);
        for _ in 0..40 {
            history.step();
        }
        history.comes_to_rest();
        made += history.made;
        interrupted += history.interrupted;
    }
    println!("{made} changes, {interrupted} power losses");
    assert!(made > 0 && (interrupted > 0) == kind.does_the_power_go);
}

#[test]
fn whatever_happens_every_device_is_right_and_all_come_to_rest() {
    histories(Kind::default(), 15);
}

#[test]
fn the_same_among_people_who_keep_to_no_rule() {
    let kind = Kind {
        is_hostile: true,
        ..Kind::default()
    };
    histories(kind, 15);
}

#[test]
fn the_same_while_the_power_goes() {
    let kind = Kind {
        does_the_power_go: true,
        ..Kind::default()
    };
    histories(kind, 15);
}
