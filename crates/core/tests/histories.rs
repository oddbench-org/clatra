//! Honest people, by chance: devices that change who has access without knowing
//! of each other, files that arrive late, in any order or never, and people who
//! go on without something. Nobody breaks a rule here, and still nobody may be
//! locked out, and nobody who was removed may get a root by it.
//!
//! More of them than by default, in code that signs faster:
//!
//! ```text
//! PROPTEST_CASES=5000 cargo test --release --features unfinished-format \
//!     -p clatra-core --test histories
//! ```

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, LazyLock},
};

use clatra_core::{
    identity::Identity,
    people::{
        Change, ChangeFile, Draft, Facts, FileRef, Headers, Id, Known, Made, NewEntry, Newer,
        PublicKeys, Reason, Refusal, Role, Roots, View, Wish, first_change, open_roots,
    },
    types::Secret,
};
use proptest::{collection::vec, prelude::*};

use Role::{Admin, Editor, Nobody, Viewer};

/// Without a device of its own: its keys are used on that of `DAILY`.
const OWNER: usize = 0;
/// The Owner's identity for every day.
const DAILY: usize = 1;
/// Those who are never Admins begin here. The last ones do not belong to the
/// storage at first.
const OTHERS: usize = 4;
const PEOPLE: usize = 9;

struct Person {
    identity: Identity,
    keys: Arc<PublicKeys>,
    id: Id,
}

static PERSONS: LazyLock<Vec<Person>> = LazyLock::new(|| {
    let person = |number| {
        let identity = Identity::from_seed(&Secret::from_bytes([number as u8 + 1; 96]));
        Person {
            keys: Arc::new(PublicKeys::of(&identity)),
            id: identity.id(),
            identity,
        }
    };
    (0..PEOPLE).map(person).collect()
});

fn entry(who: usize, role: Role) -> NewEntry {
    NewEntry {
        keys: PERSONS[who].keys.clone(),
        role,
        files: None,
        mark: who == DAILY,
    }
}

#[derive(Clone, Debug)]
enum Step {
    /// Some of what this device does not have yet reaches it.
    Arrive {
        at: usize,
        which: u64,
    },
    Write {
        by: usize,
    },
    /// The person decides to go on without all that is missing now.
    GoOn {
        by: usize,
    },
    /// An Admin adds, removes or changes somebody.
    Say {
        by: usize,
        who: usize,
        role: Role,
    },
    /// The Owner makes an Admin or ends one, and can take back what they did.
    Decide {
        who: usize,
        role: Role,
        take_back: u64,
        /// Whoever would come back by that is named in the same change.
        keeps_out: bool,
    },
}

fn step() -> impl Strategy<Value = Step> {
    let at = || DAILY..PEOPLE;
    let role = || prop::sample::select(vec![Nobody, Nobody, Viewer, Editor, Editor]);
    prop_oneof![
        5 => (at(), any::<u64>()).prop_map(|(at, which)| Step::Arrive { at, which }),
        2 => at().prop_map(|by| Step::Write { by }),
        2 => at().prop_map(|by| Step::GoOn { by }),
        4 => (DAILY..OTHERS, OTHERS..PEOPLE, role())
            .prop_map(|(by, who, role)| Step::Say { by, who, role }),
        1 => (DAILY + 1..OTHERS, prop::sample::select(vec![Admin, Admin, Editor, Editor, Viewer, Nobody]),
              prop_oneof![Just(0), any::<u64>()], any::<bool>())
            .prop_map(|(who, role, take_back, keeps_out)| {
                Step::Decide { who, role, take_back, keeps_out }
            }),
    ]
}

/// A change that somebody has made, and what they knew.
struct Published {
    change: Change,
    /// With the room in front.
    bytes: Vec<u8>,
    /// All that had reached the device.
    had: BTreeSet<Id>,
    /// What all of that says together with this change.
    view: View,
}

struct Device {
    who: usize,
    changes: BTreeMap<Id, Change>,
    files: Vec<FileRef>,
    without: BTreeSet<Id>,
    view: View,
    roots: Roots,
}

struct World {
    changes: BTreeMap<Id, Published>,
    /// In the order in which they were made.
    order: Vec<Id>,
    files: Vec<FileRef>,
    devices: Vec<Device>,
    /// This change never leaves the device on which it was made.
    lost: Option<usize>,
    storage_id: [u8; 16],
}

impl World {
    fn new(lost: Option<usize>) -> World {
        let role = |who| match who {
            DAILY..OTHERS => Admin,
            6 => Viewer,
            _ => Editor,
        };
        let others = (DAILY..PEOPLE - 2)
            .map(|who| entry(who, role(who)))
            .collect();
        let made = first_change(&PERSONS[OWNER].identity, others, true).unwrap();
        let mut world = World {
            storage_id: made.change.storage_id,
            changes: BTreeMap::new(),
            order: Vec::new(),
            files: Vec::new(),
            devices: Vec::new(),
            lost: None,
        };
        let device = |who| Device {
            who,
            changes: BTreeMap::new(),
            files: Vec::new(),
            without: BTreeSet::new(),
            view: made.view.clone(),
            roots: Roots::default(),
        };
        world.devices = (DAILY..PEOPLE).map(device).collect();
        let first = world.publish(DAILY, made);
        for who in DAILY..PEOPLE {
            world.arrive(who, &[first], &[]);
        }
        world.lost = lost;
        world
    }

    fn device(&self, who: usize) -> &Device {
        &self.devices[who - DAILY]
    }

    fn publish(&mut self, by: usize, made: Made) -> Id {
        let hash = made.change.hash;
        let published = Published {
            bytes: [&[0; ChangeFile::ROOM_IN_FRONT], made.file.bytes()].concat(),
            had: self.device(by).changes.keys().copied().collect(),
            view: made.view,
            change: made.change,
        };
        self.changes.insert(hash, published);
        self.order.push(hash);
        hash
    }

    fn open(&self, view: &View, changes: &BTreeMap<Id, Change>, who: usize) -> Roots {
        let read = |change: &Id| Some(self.changes[change].bytes.clone());
        let roots = open_roots(view, changes, &[&PERSONS[who].identity], read);
        // Nobody makes anything that does not open.
        assert!(roots.locked().is_empty() && roots.unread().is_empty());
        roots
    }

    /// These reach a device, and everything that follows is looked at.
    fn arrive(&mut self, who: usize, changes: &[Id], files: &[FileRef]) {
        let known: Vec<Change> = changes
            .iter()
            .map(|one| self.changes[one].change.clone())
            .collect();
        let device = &mut self.devices[who - DAILY];
        device
            .changes
            .extend(known.into_iter().map(|change| (change.hash, change)));
        device.files.extend(files);
        let device = self.device(who);
        let facts = device.changes.values().map(Facts::from);
        let view = View::new(&self.storage_id, facts, &device.files).unwrap();
        let roots = self.open(&view, &device.changes, who);

        // What others think this member has, they have.
        let me = PERSONS[who].id;
        for change in view.kept().filter(|_| view.role(&me) > Nobody) {
            let has = view.holders(change).contains(&me);
            assert!(!has || roots.is_open(change), "{who} is locked out");
        }
        let device = &mut self.devices[who - DAILY];
        (device.view, device.roots) = (view, roots);
    }

    fn missing(&self, who: usize) -> BTreeSet<Id> {
        let view = &self.device(who).view;
        let by_changes = view
            .changes_naming_missing()
            .flat_map(|(_, names)| names.copied());
        let by_files = view.files_naming_missing().map(|(_, change)| *change);
        by_changes.chain(by_files).collect()
    }

    fn is_waiting(&self, who: usize) -> bool {
        !self.missing(who).is_subset(&self.device(who).without)
    }

    /// `None` if this person waits for something.
    fn draft<T>(
        &self,
        at: usize,
        by: usize,
        wish: Wish,
        take: impl FnOnce(Draft) -> Result<T, Refusal>,
    ) -> Option<T> {
        let device = self.device(at);
        let me = [at, by].map(|who| &PERSONS[who].identity);
        let read = |change: &Id| Some(self.changes[change].bytes.clone());
        let files = Headers::All(&device.files);
        let known = Known::new(&device.changes, files, Newer::default(), &me, read).unwrap();
        let wish = Wish {
            goes_on_without: device.without.clone(),
            ..wish
        };
        match Draft::new(&known, &PERSONS[by].identity, wish).and_then(take) {
            Ok(taken) => Some(taken),
            Err(Refusal::SomethingMissing { .. }) => None,
            Err(refusal) => panic!("{refusal:?}"),
        }
    }

    fn make(&mut self, at: usize, by: usize, wish: Wish) -> Option<Id> {
        let wanted = wish.people.iter().map(|one| (*one.keys.id(), one.role));
        let wanted: Vec<(Id, Role)> = wanted.collect();
        let made = self.draft(at, by, wish, |draft| {
            let told = draft.effects().clone();
            draft.sign(&told)
        })?;
        let is_so = |(who, role): &(Id, Role)| made.view.role(who) == *role;
        assert!(wanted.iter().all(is_so));
        let change = self.publish(at, made);
        self.arrive(at, &[change], &[]);
        Some(change)
    }

    fn needs_new_root(&self, who: usize) -> bool {
        let device = self.device(who);
        let is_open = |change: &Id| device.roots.is_open(change);
        let is_admin = device.view.role(&PERSONS[who].id) == Admin;
        is_admin && !self.is_waiting(who) && device.view.needs_new_root(is_open)
    }

    /// What a program of an Admin does by itself after everything else (R4).
    /// The new root for all is the last one.
    fn settle(&mut self, who: usize) {
        if self.needs_new_root(who) {
            self.make(who, who, Wish::default()).unwrap();
            assert!(!self.needs_new_root(who), "one after the other");
        }
    }

    /// What has not reached this device, apart from what is lost.
    fn on_the_way(&self, who: usize) -> (Vec<Id>, Vec<FileRef>) {
        let device = self.device(who);
        let lost = self.lost.and_then(|lost| self.order.get(lost));
        let changes = self.order.iter().filter(|one| Some(*one) != lost);
        let changes = changes.filter(|one| !device.changes.contains_key(*one));
        let files = self
            .files
            .iter()
            .filter(|file| !device.files.contains(file));
        (changes.copied().collect(), files.copied().collect())
    }

    fn take(&mut self, step: &Step) {
        match *step {
            Step::Arrive { at, which } => {
                let (mut changes, mut files) = self.on_the_way(at);
                let mut bits = (0..64).cycle().map(|bit| which >> bit & 1 == 1);
                changes.retain(|_| bits.next().unwrap());
                files.retain(|_| bits.next().unwrap());
                self.arrive(at, &changes, &files);
                self.settle(at);
            }
            Step::Write { by } => {
                let device = self.device(by);
                let id = PERSONS[by].id;
                let root = device
                    .view
                    .root_to_write(|change| device.roots.is_open(change));
                if let Some(root) = root
                    && device.view.role(&id) >= Editor
                    && !self.is_waiting(by)
                {
                    let file = FileRef {
                        hash: *Secret::random().expose(),
                        signer: id,
                        root,
                    };
                    self.files.push(file);
                    self.arrive(by, &[], &[file]);
                }
            }
            Step::GoOn { by } => {
                let missing = self.missing(by);
                self.devices[by - DAILY].without.extend(missing);
                self.settle(by);
            }
            Step::Say { by, who, role } => {
                let view = &self.device(by).view;
                let [me, they] = [by, who].map(|who| view.role(&PERSONS[who].id));
                if me == Admin && they != role {
                    let wish = Wish {
                        people: vec![entry(who, role)],
                        and_what_it_ends: who % 2 == 0,
                        ..Wish::default()
                    };
                    self.make(by, by, wish);
                    self.settle(by);
                }
            }
            Step::Decide {
                who,
                role,
                take_back,
                keeps_out,
            } => {
                let device = self.device(DAILY);
                let theirs = |change: &&Change| change.signer == PERSONS[who].id;
                let theirs = device.changes.values().filter(theirs).enumerate();
                let taken =
                    theirs.filter(|(at, _)| role < Admin && take_back >> (at % 64) & 1 == 1);
                let taken: BTreeSet<Id> = taken.map(|(_, change)| change.hash).collect();
                let wish = |others: &[usize]| Wish {
                    people: (others.iter().map(|who| entry(*who, Nobody)))
                        .chain([entry(who, role)])
                        .collect(),
                    take_back: taken.clone(),
                    ..Wish::default()
                };
                let coming_back = |draft: Draft| {
                    let others = draft.effects().people.iter().filter(|(_, effect)| {
                        effect.reason != Reason::Wished && effect.before == Nobody
                    });
                    let others = others.map(|(who, _)| who);
                    let number = |id: &Id| PERSONS.iter().position(|one| one.id == *id).unwrap();
                    Ok(others.map(number).collect::<Vec<usize>>())
                };
                let others = self.draft(DAILY, OWNER, wish(&[]), coming_back);
                let others = others.filter(|_| keeps_out).unwrap_or_default();

                let is_out = |world: &World, who: &usize| {
                    world.device(DAILY).view.role(&PERSONS[*who].id) == Nobody
                };
                let out = (0..PEOPLE).filter(|who| is_out(self, who));
                let out = out.map(|who| (who, self.everything_open_to(who).len()));
                let out: Vec<(usize, usize)> = out.collect();
                self.make(DAILY, OWNER, wish(&others));
                self.settle(DAILY);
                assert!(others.iter().all(|who| is_out(self, who)));
                for (who, open) in out.into_iter().filter(|(who, _)| is_out(self, who)) {
                    assert_eq!(self.everything_open_to(who).len(), open, "{who} got more");
                }
            }
        }
    }

    /// Everything arrives, and everybody goes on without what is lost. How many
    /// times new roots are made until nobody needs one any more.
    fn come_to_rest(&mut self) -> usize {
        for rounds in 0.. {
            assert!(rounds < 10, "it never ends");
            for who in DAILY..PEOPLE {
                let (changes, files) = self.on_the_way(who);
                self.arrive(who, &changes, &files);
                let missing = self.missing(who);
                self.devices[who - DAILY].without.extend(missing);
            }
            let needing: Vec<usize> = (DAILY..PEOPLE)
                .filter(|who| self.needs_new_root(*who))
                .collect();
            if needing.is_empty() {
                return rounds;
            }
            for who in needing {
                // None of them knows of the others.
                self.settle(who);
            }
        }
        unreachable!()
    }

    /// The changes whose roots somebody can open who has every file there ever
    /// was and keeps to no rule, and for each the changes that led to it.
    fn everything_open_to(&self, who: usize) -> BTreeMap<Id, BTreeSet<Id>> {
        let mut open: BTreeMap<Id, BTreeSet<Id>> = BTreeMap::new();
        for (start, published) in &self.changes {
            if !published.change.to.contains(&PERSONS[who].id) {
                continue;
            }
            let (mut reached, mut next) = (BTreeSet::new(), vec![*start]);
            while let Some(change) = next.pop() {
                if reached.insert(change) {
                    next.extend(self.changes[&change].change.older.iter());
                }
            }
            for change in reached {
                open.entry(change).or_default().insert(*start);
            }
        }
        open
    }

    /// A root goes to who is a member for its maker. Others get it only by
    /// somebody who has seen everything that its maker had seen. So if its maker
    /// had removed them, this one knows, and has decided otherwise, or the removal
    /// does not count.
    ///
    /// Whatever counts is named again, so whoever hands the root on later knows it
    /// too. What does not count need not be named, and so they may not have got it:
    /// whoever it removed is a member as before.
    fn check_who_can_open_what(&self) {
        for newer in self.changes.values() {
            let members = newer.view.members().map(|(who, _)| who);
            assert!(newer.change.to.iter().copied().eq(members));
            for older in newer.change.older.iter() {
                let older = &self.changes[older].change;
                for name in older.known.iter().chain(older.older.iter()) {
                    assert!(newer.had.contains(name), "handed on by who knew less");
                    let is_named = newer.change.knows(name);
                    assert!(is_named || !newer.view.counts(name), "not named again");
                }
            }
        }
    }

    fn check_rest(&self) {
        let lost = self.lost.and_then(|lost| self.order.get(lost));
        // Who made what is lost lives on with it, and everybody else without.
        let has_lost =
            |device: &&Device| lost.is_some_and(|lost| device.changes.contains_key(lost));
        let others: Vec<&Device> = self.devices.iter().filter(|one| !has_lost(one)).collect();
        let view = &others[0].view;
        let role = |device: &Device| view.role(&PERSONS[device.who].id);
        let root = |device: &Device| view.root_to_write(|change| device.roots.is_open(change));
        assert!(others.iter().all(|device| device.view == *view));

        let knew_more = |change: &Id| {
            let knows = |lost| change == lost || self.changes[change].change.knows(lost);
            lost.is_some_and(knows)
        };
        let admins = || others.iter().filter(|device| role(device) == Admin);
        if admins().next().is_none() {
            // Nobody can make a new root, and everybody waits.
            return;
        }
        let is_open_to_one = |change: &Id| others.iter().any(|one| one.roots.is_open(change));
        let best = view
            .root_to_write(is_open_to_one)
            .expect("an Admin has one");
        for device in others.iter().filter(|device| role(device) > Nobody) {
            // Its maker left this one out, and knew more. An Admin makes one
            // then, and an Editor waits.
            let is_left_out = knew_more(&best) && !device.roots.is_open(&best);
            assert!(is_left_out || root(device) == Some(best));
            assert!(role(device) < Admin || root(device).is_some());
            // Every member has every root that an Admin has.
            for admin in admins() {
                let mut kept = view.kept().filter(|change| admin.roots.is_open(change));
                assert!(kept.all(|change| knew_more(change) || device.roots.is_open(change)));
            }
        }
        // Nobody else has one in use, unless somebody who knew more gave it.
        let in_use: BTreeSet<Id> = others.iter().filter_map(|device| root(device)).collect();
        for who in (0..PEOPLE).filter(|who| view.role(&PERSONS[*who].id) == Nobody) {
            let open = self.everything_open_to(who);
            let mut by_way_of = in_use.iter().filter_map(|root| open.get(root)).flatten();
            assert!(by_way_of.all(knew_more));
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 60,
        max_shrink_iters: 200,
        ..ProptestConfig::default()
    })]

    #[test]
    fn honest_people_come_to_rest(
        steps in vec(step(), 1..40),
        // Not the first one, for without it there is no storage.
        lost in proptest::option::of(1..8_usize),
    ) {
        let mut world = World::new(lost);
        for step in &steps {
            world.take(step);
        }
        world.check_who_can_open_what();
        let rounds = world.come_to_rest();
        prop_assert!(rounds < 3, "{rounds}");
        world.check_who_can_open_what();
        world.check_rest();
    }
}

/// 3 is no Admin any more, does not know it yet, removes two people and writes
/// something. For whoever knows it the two are members as before, and get the root
/// of this file as well. Whoever hands it on after that need not have seen both
/// removals. An Admin can still remove the two, and that counts.
#[test]
fn removal_without_effect_keeps_no_root_from_anybody() {
    let mut world = World::new(None);
    world.take(&Step::Decide {
        who: 3,
        role: Editor,
        take_back: 0,
        keeps_out: false,
    });
    let removed = [4, 5];
    let remove = |by| {
        removed.map(|who| Step::Say {
            by,
            who,
            role: Nobody,
        })
    };
    remove(3).iter().for_each(|step| world.take(step));
    world.take(&Step::Write { by: 3 });
    let [_, lowering, first_removal, second_removal] = world.order[..] else {
        panic!("one change for each of them");
    };
    let file = world.files[0];
    assert_eq!(file.root, second_removal);

    // An Admin who has all of this makes a new root for all.
    world.arrive(2, &[lowering, first_removal, second_removal], &[file]);
    world.settle(2);
    let for_all = world.order[4];
    // The Owner has not got the first removal. Nothing that counts names it.
    world.arrive(DAILY, &[second_removal, for_all], &[file]);
    assert!(!world.is_waiting(DAILY));
    let wish = Wish {
        people: vec![entry(2, Admin)],
        ..Wish::default()
    };
    let last = world.make(DAILY, OWNER, wish).unwrap();
    let last = &world.changes[&last].change;
    assert_eq!(last.known[..], [second_removal]);
    assert!(last.older.contains(&for_all));
    for who in removed {
        assert!(last.to.contains(&PERSONS[who].id));
        // They had it before.
        assert!(world.everything_open_to(who)[&file.root].contains(&for_all));
    }
    assert_eq!(world.come_to_rest(), 0);
    world.check_who_can_open_what();
    world.check_rest();

    remove(2).iter().for_each(|step| world.take(step));
    world.come_to_rest();
    world.take(&Step::Write { by: 3 });
    let new = world.files[1].root;
    for who in removed {
        assert_eq!(world.device(3).view.role(&PERSONS[who].id), Nobody);
        assert!(!world.everything_open_to(who).contains_key(&new));
    }
    world.check_who_can_open_what();
    world.check_rest();
}

/// Only a person can hand on a root whose maker knew more, and none does so in
/// these histories. Here one does, and gives it to somebody who was removed.
#[test]
#[should_panic(expected = "handed on by who knew less")]
fn root_handed_on_without_the_removal_is_noticed() {
    let mut world = World::new(None);
    for (who, role) in [(4, Nobody), (7, Editor)] {
        world.take(&Step::Say { by: 2, who, role });
    }
    let names_removal = world.order[2];
    world.arrive(3, &[names_removal], &[]);
    world.take(&Step::GoOn { by: 3 });
    world.make(3, 3, Wish::default()).unwrap();
    world.check_who_can_open_what();
    assert!(!world.everything_open_to(4).contains_key(&names_removal));

    let wish = Wish {
        hand_on: BTreeSet::from([names_removal]),
        ..Wish::default()
    };
    world.make(3, 3, wish).unwrap();
    assert!(world.everything_open_to(4).contains_key(&names_removal));
    world.check_who_can_open_what();
}
