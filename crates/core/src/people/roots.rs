//! Getting the roots out of the changes that brought them.
//!
//! Who should have which root the rules can tell without a key, see
//! [`View::holders`]. What a device really gets it finds out here: whoever
//! makes a change can put anything into a wrapping, and nobody but the one it
//! is for can see that.

use std::collections::BTreeMap;

use super::{
    Change, ChangeFile, Id, OlderRoot, View,
    sets::{Bits, places},
};
use crate::{access::RootKeys, identity::Identity, types::Secret};

/// The roots that a device could get, and what did not open. Not `Debug`: they
/// are secret.
#[derive(Default)]
pub struct Roots {
    /// In boxes: what a map moves to another place it leaves behind unwiped.
    open: BTreeMap<Id, Box<Open>>,
    locked: Vec<Locked>,
    unread: Vec<Id>,
}

struct Open {
    root: Secret<32>,
    keys: RootKeys,
}

/// A kept change that should have given this device roots and did not. Nobody
/// else can see that, so a person has to be told who made it. If an Admin has
/// the roots, they can make a new one for all, which hands these on.
///
/// The device can have got them from other changes all the same, see
/// [`Roots::is_open`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Locked {
    pub change: Id,
    /// Who made it.
    pub by: Id,
    /// Those of `me` for whom its own root does not open, or is another one.
    pub closed_to: Vec<Id>,
    /// How many older roots in it are not the right ones: all, if they do not
    /// open. Only their number, for each of a thousand changes can hand on a
    /// thousand.
    pub wrong_older: usize,
}

/// Opens as many roots as this device can get, with the keys of everybody in
/// `me`: the member, and the Owner while their keys are at hand.
///
/// They are taken from kept changes only, since others can disappear. `changes`
/// are those that `view` is made from, or more.
///
/// `read` gives the file of a change with [`ChangeFile::ROOM_IN_FRONT`] bytes
/// in front of it, from the copies of this device or from the folder. It is
/// asked for as few as possible, mostly for one, and for the next one when the
/// last one is gone from memory. In a file that was read everything is looked
/// at, but a fault in one that nobody needs is not found.
pub fn open_roots(
    view: &View,
    changes: &BTreeMap<Id, Change>,
    me: &[&Identity],
    read: impl FnMut(&Id) -> Option<Vec<u8>>,
) -> Roots {
    open(view, changes, me, read, false)
}

/// The same, but it looks at every kept change that has a wrapping for one of
/// `me` or whose root another one has brought them, also if nobody needs it any
/// more: so [`Roots::locked`] has every fault that they can see, and no root less
/// is open. It reads all these files, for a person who asks for it.
pub fn open_roots_of_all(
    view: &View,
    changes: &BTreeMap<Id, Change>,
    me: &[&Identity],
    read: impl FnMut(&Id) -> Option<Vec<u8>>,
) -> Roots {
    open(view, changes, me, read, true)
}

fn open(
    view: &View,
    changes: &BTreeMap<Id, Change>,
    me: &[&Identity],
    mut read: impl FnMut(&Id) -> Option<Vec<u8>>,
    is_for_all: bool,
) -> Roots {
    let mut roots = Roots::default();
    let me: Vec<(Id, &Identity)> = me.iter().map(|one| (one.id(), *one)).collect();
    // As in the rules a change is its place in this list: to look up each hash
    // that each of a thousand changes names takes long.
    let here = changes.keys().filter(|change| view.is_here(change));
    let here: Vec<Id> = here.copied().collect();
    let mut handed_on = Bits::below(here.len());
    // The newest first. Only a newer change hands on a root, so when its own
    // change comes nothing but the wrapping can still bring it.
    for hash in view.kept() {
        let Ok(at) = here.binary_search(hash) else {
            roots.unread.push(*hash);
            continue;
        };
        let change = &changes[hash];
        let mine = me.iter().filter(|(id, _)| change.to.contains(id));
        let has_mine = mine.clone().count() > 0;
        let is_needed = if !handed_on.contains(at) {
            has_mine
        } else if is_for_all {
            // Its root is open, so what is wrong in it shows, also if every
            // older root has come from elsewhere.
            has_mine || !change.older.is_empty()
        } else {
            let mut older = places(&here, &change.older).into_iter();
            older.any(|older| !handed_on.contains(older as usize))
        };
        if !is_needed {
            continue;
        }
        let file = read(hash).map(|file| ChangeFile::read(file, hash, &change.storage_id));
        let Some(Ok(file)) = file else {
            roots.unread.push(*hash);
            continue;
        };
        let mut closed_to = Vec::new();
        for (id, me) in mine {
            match change.open_root(&file, me) {
                Ok(Some(root)) => roots.add(change, &root),
                _ => closed_to.push(*id),
            }
        }
        let place = |older: &Id| here.binary_search(older).ok();
        let check = |older: &Id| place(older).map(|_| changes[older].check);
        let own = roots.root(hash);
        let older = own.map(|root| change.open_older_roots(&file, root, check));
        let mut wrong_older = 0;
        match older {
            None => {}
            Some(Err(_)) => wrong_older = change.older.len(),
            Some(Ok(older)) => {
                for (older, root) in &older {
                    match root {
                        OlderRoot::Right(root) => {
                            roots.add(&changes[older], root);
                            handed_on.insert(place(older).expect("it was compared"));
                        }
                        OlderRoot::Wrong => wrong_older += 1,
                        OlderRoot::NotHere => {}
                    }
                }
            }
        }
        if !closed_to.is_empty() || wrong_older > 0 {
            roots.locked.push(Locked {
                change: *hash,
                by: change.signer,
                closed_to,
                wrong_older,
            });
        }
    }
    roots
}

impl Roots {
    /// The root is copied. Moved out of a list it would stay there unwiped.
    fn add(&mut self, change: &Change, root: &Secret<32>) {
        let open = || Open {
            root: Secret::from_bytes(*root.expose()),
            keys: RootKeys::of(root, &change.storage_id, change.hash),
        };
        let place = self.open.entry(change.hash);
        place.or_insert_with(|| Box::new(open()));
    }

    pub fn is_open(&self, change: &Id) -> bool {
        self.open.contains_key(change)
    }

    /// The root that this change brought.
    pub fn root(&self, change: &Id) -> Option<&Secret<32>> {
        self.open.get(change).map(|open| &open.root)
    }

    /// What files need of it.
    pub fn keys(&self, change: &Id) -> Option<&RootKeys> {
        self.open.get(change).map(|open| &open.keys)
    }

    /// The changes whose roots are open.
    pub fn changes(&self) -> impl Iterator<Item = &Id> {
        self.open.keys()
    }

    /// The newest first.
    pub fn locked(&self) -> &[Locked] {
        &self.locked
    }

    /// Kept changes whose files were needed and not given, or not as they were
    /// when they were checked. Nobody but this device is at fault.
    pub fn unread(&self) -> &[Id] {
        &self.unread
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeSet, thread};

    use serde_json::Value;

    use super::{
        super::{as_files::*, testing::*, *},
        *,
    };
    use crate::identity::{SealedRoot, seal_root};

    /// What of the changes really opens is what the vectors say, and to the
    /// root that the change was made with.
    #[test]
    fn roots_of_all_sets_open_as_the_vectors_say() {
        let sets = vectors(SETS);
        let faults = thread::scope(|scope| {
            let quarters = sets.chunks(sets.len().div_ceil(4));
            let threads: Vec<_> = (quarters)
                .map(|sets| scope.spawn(|| sets.iter().map(open_as_everybody).sum::<usize>()))
                .collect();
            let faults = threads.into_iter().map(|thread| thread.join().unwrap());
            faults.sum::<usize>()
        });
        assert!(faults > 500, "{faults}");
    }

    /// How many faults were told.
    fn open_as_everybody(v: &Value) -> usize {
        let (set, name) = (SetAsFiles::of(&v["inputs"]), &v["name"]);
        let people = v["expected"]["people"].as_array().unwrap();
        let Some(view) = set.view() else {
            let none = Value::Array(Vec::new());
            assert!(people.iter().all(|one| one["opens"] == none), "{name}");
            return 0;
        };
        let open_as = |expected: &Value| {
            let me = &set.people[&number(&expected["who"])];
            let mut read = Vec::new();
            let roots = open_roots(&view, &set.changes, &[me], |change| {
                read.push(*change);
                Some(set.bytes[change].clone())
            });
            let all = open_roots_of_all(&view, &set.changes, &[me], |change| {
                Some(set.bytes[change].clone())
            });
            let opens: Vec<u64> = numbers(&expected["opens"]).collect();
            assert_eq!(set.numbers_of(roots.changes()), opens, "{name} {expected}");
            for change in roots.changes() {
                let root = roots.root(change).unwrap();
                assert_eq!(root.expose(), set.roots[change].expose(), "{name}");
                assert_eq!(roots.keys(change).unwrap().change, *change);
            }

            assert!(roots.unread().is_empty());
            let read_once: BTreeSet<&Id> = read.iter().collect();
            assert_eq!(read_once.len(), read.len(), "{name}");
            assert!(read.iter().all(|change| view.is_kept(change)), "{name}");
            let me = me.id();
            for locked in roots.locked() {
                let change = &set.changes[&locked.change];
                assert_eq!(locked.by, change.signer, "{name}");
                let is_closed = set.broken_for.contains(&(change.hash, me));
                let closed_to = if is_closed { vec![me] } else { vec![] };
                assert_eq!(locked.closed_to, closed_to, "{name}");
                // Its root can have come from a newer change.
                let is_open = roots.is_open(&change.hash);
                let is_broken = is_open && set.sealed_broken.contains(&change.hash);
                let wrong_older = if is_broken { change.older.len() } else { 0 };
                assert_eq!(locked.wrong_older, wrong_older, "{name}");
            }
            // Who looks at all of them opens the same, and is told of every fault
            // in what opens or should.
            assert!(all.changes().eq(roots.changes()), "{name} {expected}");
            let faults = view.kept().filter_map(|hash| {
                let change = &set.changes[hash];
                let is_closed = set.broken_for.contains(&(*hash, me));
                let is_broken = all.is_open(hash) && set.sealed_broken.contains(hash);
                let one = Locked {
                    change: *hash,
                    by: change.signer,
                    closed_to: if is_closed { vec![me] } else { vec![] },
                    wrong_older: if is_broken { change.older.len() } else { 0 },
                };
                (is_closed || one.wrong_older > 0).then_some(one)
            });
            assert!(faults.eq(all.locked().iter().cloned()), "{name} {expected}");
            for one in roots.locked() {
                assert!(all.locked().contains(one), "{name} {expected}");
            }
            // Whatever is closed and has a wrapping for me is told.
            let closed = view.kept().filter(|one| !roots.is_open(one));
            for change in closed.filter(|one| set.changes[*one].to.contains(&me)) {
                let is_it = |one: &Locked| one.change == *change && one.closed_to == [me];
                assert!(roots.locked().iter().any(is_it), "{name}");
            }
            roots.locked().len()
        };
        people.iter().map(open_as).sum()
    }

    /// A storage of the Owner 1, the Admin 2 with mark 1, the Admins 3 and 4
    /// and the Editor 5. Everything else is made change by change.
    struct Storage {
        changes: BTreeMap<Id, Change>,
        bytes: BTreeMap<Id, Vec<u8>>,
        roots: BTreeMap<Id, Secret<32>>,
        files: Vec<FileRef>,
        made: Vec<Id>,
    }

    impl Storage {
        fn new() -> Storage {
            let mut storage = Storage {
                changes: BTreeMap::new(),
                bytes: BTreeMap::new(),
                roots: BTreeMap::new(),
                files: Vec::new(),
                made: Vec::new(),
            };
            let mut new = first(&identity(1), &identity(2));
            for (who, role) in [(3, Role::Admin), (4, Role::Admin), (5, Role::Editor)] {
                new.people.push(entry(&identity(who), role));
            }
            new.to = [1, 2, 3, 4, 5].map(|who| keys(&identity(who))).into();
            let made = new.sign(&identity(1)).unwrap();
            storage.take(made);
            storage
        }

        fn take(&mut self, (file, change, root): (ChangeFile, Change, Secret<32>)) -> Id {
            let hash = change.hash;
            self.bytes.insert(hash, with_room(&file));
            self.changes.insert(hash, change);
            self.roots.insert(hash, root);
            self.made.push(hash);
            hash
        }

        fn new_root(&self, known: &[Id], older: &[Id], to: &[u8]) -> NewChange<'_> {
            NewChange {
                known: known.iter().copied().collect(),
                older: older.iter().map(|one| (*one, &self.roots[one])).collect(),
                to: to.iter().map(|who| keys(&identity(*who))).collect(),
                ..nothing_new(storage_of(&identity(1)), &identity(1))
            }
        }

        fn add(&mut self, by: u8, known: &[Id], older: &[Id], to: &[u8]) -> Id {
            let made = self.new_root(known, older, to).sign(&identity(by)).unwrap();
            self.take(made)
        }

        /// The last change once more, but not as its maker should have made it.
        fn spoil(&mut self, by: u8, wraps: BTreeMap<Id, SealedRoot>, older_roots_open: bool) -> Id {
            let hash = self.made.pop().unwrap();
            self.changes.remove(&hash);
            let file = self.bytes.remove(&hash).unwrap();
            let file = ChangeFile::read(file, &hash, &storage_of(&identity(1))).unwrap();
            let file = file.with_faults(&identity(by), &wraps, older_roots_open);
            let change = file.trust_own_copy(&KeyRing::default()).unwrap();
            let root = self.roots.remove(&hash).unwrap();
            self.take((file, change, root))
        }

        fn view(&self) -> View {
            let changes = self.changes.values().map(Facts::from);
            View::new(&storage_of(&identity(1)), changes, &self.files).unwrap()
        }

        /// The roots, and the files that were read for them, both as numbers in
        /// the order in which the changes were made.
        fn open(&self, me: &[u8]) -> (Roots, Vec<usize>, Vec<usize>) {
            self.open_from(false, me)
        }

        /// With `all` by [`open_roots_of_all`].
        fn open_from(&self, all: bool, me: &[u8]) -> (Roots, Vec<usize>, Vec<usize>) {
            let me: Vec<Identity> = me.iter().map(|who| identity(*who)).collect();
            let me: Vec<&Identity> = me.iter().collect();
            let mut read = Vec::new();
            let view = self.view();
            let mut read_one = |change: &Id| {
                read.push(self.number(change));
                Some(self.bytes[change].clone())
            };
            let roots = match all {
                false => open_roots(&view, &self.changes, &me, &mut read_one),
                true => open_roots_of_all(&view, &self.changes, &me, &mut read_one),
            };
            for change in roots.changes() {
                let root = roots.root(change).unwrap();
                assert_eq!(root.expose(), self.roots[change].expose());
            }
            let mut open: Vec<usize> = roots.changes().map(|one| self.number(one)).collect();
            open.sort_unstable();
            (roots, open, read)
        }

        fn number(&self, change: &Id) -> usize {
            self.made.iter().position(|one| one == change).unwrap()
        }
    }

    const ALL: [u8; 5] = [1, 2, 3, 4, 5];

    #[test]
    fn newest_change_is_enough_if_it_hands_on_all_others() {
        let mut storage = Storage::new();
        for by in [2, 3, 4, 2, 3] {
            let older = storage.made.clone();
            storage.add(by, &[], &older, &ALL);
        }
        for me in ALL {
            let (roots, open, read) = storage.open(&[me]);
            assert_eq!((open, read), (vec![0, 1, 2, 3, 4, 5], vec![5]));
            assert!(roots.locked().is_empty() && roots.unread().is_empty());
        }
        // Without a wrapping there is nothing to read.
        let (_, open, read) = storage.open(&[6]);
        assert_eq!((open, read), (vec![], vec![]));
        // The last two do not know each other, and one does not hand on all.
        let all = storage.made.clone();
        storage.add(2, &[], &all, &ALL);
        storage.add(3, &all[..1], &all[1..], &ALL);
        let (_, open, read) = storage.open(&[5]);
        assert_eq!(open, [0, 1, 2, 3, 4, 5, 6, 7]);
        assert!(read == [6, 7] || read == [7, 6], "{read:?}");
    }

    #[test]
    fn what_does_not_open_is_told_and_the_rest_opens() {
        let open_but = |storage: &Storage, closed_to: &[Id], wrong_older| {
            let change = *storage.made.last().unwrap();
            let locked = Locked {
                change,
                by: storage.changes[&change].signer,
                closed_to: closed_to.into(),
                wrong_older,
            };
            let (roots, open, _) = storage.open(&[5]);
            assert_eq!(roots.locked(), [locked]);
            open
        };
        let me = [identity(5).id()];
        let wrap = |root: &Secret<32>| seal_root(&identity(5).kem.public_key(), root);

        // A wrapping that does not open, and one with another root.
        let mut broken = wrap(&Secret::random());
        broken.wrapped[50] ^= 1;
        for wrap in [broken, wrap(&Secret::random())] {
            let mut storage = Storage::new();
            let first = storage.made[0];
            storage.add(2, &[], &[first], &ALL);
            storage.add(3, &[], &[first, storage.made[1]], &ALL);
            storage.spoil(3, [(identity(5).id(), wrap)].into(), true);
            assert_eq!(open_but(&storage, &me, 0), [0, 1]);
            // Nobody else sees it, and one of them can help.
            let (roots, open, _) = storage.open(&[4]);
            assert_eq!((roots.locked(), &open[..]), (&[][..], &[0, 1, 2][..]));
            let all = storage.made.clone();
            storage.add(4, &[], &all, &ALL);
            let (roots, open, read) = storage.open(&[5]);
            assert_eq!((open, read), (vec![0, 1, 2, 3], vec![3]));
            assert!(roots.locked().is_empty());
            // Whoever asks for it is told all the same.
            let is_told = |me| {
                let roots = storage.open_from(true, &[me]).0;
                let told = roots.locked().iter().map(|one| {
                    let closed = one.closed_to == [identity(5).id()];
                    (storage.number(&one.change), closed, one.wrong_older)
                });
                told.collect::<Vec<_>>()
            };
            assert_eq!(is_told(5), [(2, true, 0)]);
            assert_eq!(is_told(4), []);
        }

        // Older roots that do not open. Each can still come from its own change.
        let mut storage = Storage::new();
        let first = storage.made[0];
        storage.add(2, &[first], &[], &[2, 3]);
        storage.add(3, &[], &[first, storage.made[1]], &ALL);
        storage.spoil(3, BTreeMap::new(), false);
        assert_eq!(open_but(&storage, &[], 2), [0, 2]);

        // Some of them are exchanged, first one that is needed, then one that
        // has a wrapping as well, then both.
        let other = Secret::random();
        for (exchanged, expected) in [
            (&[1][..], &[0, 2][..]),
            (&[0], &[0, 1, 2]),
            (&[0, 1], &[0, 2]),
        ] {
            let mut storage = Storage::new();
            let first = storage.made[0];
            storage.add(2, &[first], &[], &[2, 3]);
            let made = {
                let mut new = storage.new_root(&[], &storage.made, &ALL);
                for at in exchanged {
                    new.older.insert(storage.made[*at], &other);
                }
                new.sign(&identity(3)).unwrap()
            };
            storage.take(made);
            assert_eq!(open_but(&storage, &[], exchanged.len()), expected);
            // The next one hands on the right ones.
            let all = storage.made.clone();
            storage.add(4, &[], &all, &ALL);
            assert!(storage.open(&[5]).0.locked().is_empty());
            let (roots, _, read) = storage.open_from(true, &[5]);
            let told = roots.locked().iter();
            let told: Vec<_> = told.map(|one| (one.change, one.wrong_older)).collect();
            assert_eq!(told, [(all[2], exchanged.len())]);
            // The second one has no wrapping for them.
            assert_eq!(read, [3, 2, 0]);
        }
    }

    /// The root of a change can come from a newer one alone, and only the change
    /// itself has the older ones.
    #[test]
    fn who_looks_at_all_sees_what_has_no_wrapping_for_them() {
        for older_roots_open in [true, false] {
            let mut storage = Storage::new();
            let first = storage.made[0];
            // None of these has a wrapping for 5 but the last one, which hands on
            // the root of the third alone.
            let second = storage.add(2, &[first], &[], &[2, 3]);
            storage.add(3, &[first], &[second], &[2, 3]);
            let third = storage.spoil(3, BTreeMap::new(), older_roots_open);
            storage.add(4, &[first, second], &[third], &ALL);
            let expected = match older_roots_open {
                true => (vec![0, 1, 2, 3], vec![]),
                false => (vec![0, 2, 3], vec![(2, 1)]),
            };
            for all in [false, true] {
                let (roots, open, read) = storage.open_from(all, &[5]);
                let told = roots.locked().iter();
                let told = told.map(|one| (storage.number(&one.change), one.wrong_older));
                assert_eq!((open, told.collect()), expected, "{all}");
                assert_eq!(read, [3, 2, 0]);
            }

            // Now nobody needs the third, but its fault is still there.
            let made = storage.made.clone();
            storage.add(4, &[], &made, &ALL);
            assert_eq!(storage.open(&[5]).2, [4]);
            let (roots, open, read) = storage.open_from(true, &[5]);
            assert_eq!((open, read), (vec![0, 1, 2, 3, 4], vec![4, 3, 2, 0]));
            let told = roots.locked().iter().map(|one| storage.number(&one.change));
            assert!(told.eq(expected.1.iter().map(|(change, _)| *change)));
        }
    }

    /// Others can be gone tomorrow, and with them the root. A change whose
    /// maker is no Admin any more is one, until something that counts names it.
    #[test]
    fn roots_come_from_kept_changes_only() {
        let mut storage = Storage::new();
        let first = storage.made[0];
        // In office the Admin 3 makes a root that the lowering does not know.
        let hidden = storage.add(3, &[first], &[], &ALL);
        storage.add(3, &[], &[first, hidden], &ALL);
        let mut lowering = storage.new_root(&[], &[first], &ALL);
        lowering.people = vec![entry(&identity(3), Role::Editor)];
        let made = lowering.sign(&identity(1)).unwrap();
        storage.take(made);
        assert_eq!(storage.open(&[5]).1, [0, 3]);
        assert_eq!(storage.open(&[5]).2, [3]);

        // The last one is kept, and brings the root of one that is not.
        let last = storage.made[2];
        storage.files.push(FileRef {
            hash: [9; 32],
            signer: identity(5).id(),
            root: last,
        });
        assert!(!storage.view().is_kept(&hidden));
        assert_eq!(storage.open(&[5]).1, [0, 1, 2, 3]);
    }

    /// The change that a root is named by has to be there to compare it with.
    #[test]
    fn root_of_a_change_that_is_not_here_is_not_used() {
        let mut storage = Storage::new();
        let older = storage.made.clone();
        let missing = storage.add(2, &[], &older, &ALL);
        let (all, bytes) = (storage.made.clone(), storage.bytes[&missing].clone());
        storage.add(3, &[], &all, &ALL);
        let change = storage.changes.remove(&missing).unwrap();
        let (roots, open, read) = storage.open(&[5]);
        assert_eq!((open, read), (vec![0, 2], vec![2]));
        assert!(roots.locked().is_empty());
        // Nor is one that somebody has signed who is no Admin.
        let by_an_editor = storage
            .new_root(&all[..1], &[], &ALL)
            .sign(&identity(5))
            .unwrap();
        let stranger = storage.take(by_an_editor);
        storage.add(2, &[], &[all[0], stranger], &ALL);
        assert!(!storage.open(&[5]).0.is_open(&stranger));

        storage.changes.insert(missing, change);
        storage.bytes.insert(missing, bytes);
        assert_eq!(storage.open(&[5]).1, [0, 1, 2, 4]);
    }

    #[test]
    fn all_identities_of_a_person_are_tried() {
        let mut storage = Storage::new();
        let first = storage.made[0];
        storage.add(2, &[first], &[], &[1, 2]);
        storage.add(2, &[first], &[], &[2]);
        storage.add(3, &[first], &[], &[1, 3]);
        assert_eq!(storage.open(&[1]).1, [0, 1, 3]);
        assert_eq!(storage.open(&[2]).1, [0, 1, 2]);
        assert_eq!(storage.open(&[2, 1]).1, [0, 1, 2, 3]);
        assert!(storage.open(&[]).1.is_empty());

        // If the wrapping for one is wrong, that for the other still opens.
        let wrong = |who: u8| {
            let to = identity(who);
            (to.id(), seal_root(&to.kem.public_key(), &Secret::random()))
        };
        for (closed_to, expected) in [
            (&[1][..], &[0, 1, 2, 3, 4][..]),
            (&[2, 1], &[0, 1, 2, 3, 4]),
        ] {
            storage.add(3, &[first], &[], &[1, 2]);
            let wraps = closed_to.iter().map(|who| wrong(*who)).collect();
            let change = storage.spoil(3, wraps, true);
            let (roots, open, _) = storage.open(&[2, 1]);
            assert_eq!(open, expected);
            let locked = Locked {
                change,
                by: identity(3).id(),
                closed_to: closed_to.iter().map(|who| identity(*who).id()).collect(),
                wrong_older: 0,
            };
            assert!(roots.locked().contains(&locked));
        }
    }

    #[test]
    fn file_that_cannot_be_read_is_no_fault_of_its_maker() {
        let mut storage = Storage::new();
        let first = storage.made[0];
        let newest = storage.add(3, &[first], &[], &ALL);
        let whole = storage.bytes[&newest].clone();
        let mut damaged = whole.clone();
        *damaged.last_mut().unwrap() ^= 1;
        let another = storage.bytes[&first].clone();
        for given in [
            None,
            Some(damaged),
            Some(another),
            Some(whole[1..].to_vec()),
            Some(vec![]),
        ] {
            let me = identity(5);
            let roots = open_roots(&storage.view(), &storage.changes, &[&me], |change| {
                if *change == newest {
                    given.clone()
                } else {
                    Some(storage.bytes[change].clone())
                }
            });
            assert_eq!(roots.unread(), [newest]);
            assert!(roots.locked().is_empty());
            assert!(roots.changes().eq([&first]));
        }
        // A change that the caller did not hand in is none of another either.
        let mut changes = storage.changes.clone();
        changes.remove(&newest);
        let roots = open_roots(&storage.view(), &changes, &[&identity(5)], |change| {
            Some(storage.bytes[change].clone())
        });
        assert_eq!(roots.unread(), [newest]);
        assert!(roots.changes().eq([&first]));
    }
}
