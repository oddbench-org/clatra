//! What a password or another key opens of the ways to sign in, and whether a new one is
//! somebody's already.
//!
//! Whoever knows a password opens everybody who has it, and gets the keys of whoever had
//! it once out of a file that was replaced. So nobody takes one that others know, and
//! where that cannot be found out it is said what is in doubt, see [`Doubts`].

use std::{collections::BTreeSet, fmt};

use clatra_core::{
    identity::{Argon2Params, Identity},
    people::{Id, NewWay, WayKey, WayKind, WayOf, WaysFile, ways_in_use},
};
use clatra_storage::layout::AccessFile;

use crate::{
    Effort, Error,
    book::{Book, ways_file},
    notes::{Notes, What},
};

/// With what a new password or key file could not be compared, so that nobody knows
/// whether it opens somebody here, or did before.
///
/// Whoever can write to the folder can have left files that say so, to keep others from
/// going on, and they do that for good. But such a file can also be a password that was
/// changed just now and is on its way. If that one is the same as the new one, whoever
/// knows it opens whoever takes it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Doubts {
    /// These files are of no use here, and any of them can have ways to sign in: only a
    /// part has arrived, or they are not downloaded, or a newer program has made them, or
    /// there are more than are read. Or they are not here at all, and others name them as
    /// the ones they replace.
    pub files: BTreeSet<AccessFile>,
    /// Of these people, who are members or were, there are no ways here.
    pub people: BTreeSet<Id>,
    /// These changes to who has access are missing, and nobody has decided to go on
    /// without them. They can make members of others.
    pub changes: BTreeSet<What>,
    /// Some passwords that members use were not tried. With so much effort all of them
    /// are.
    pub passwords: Option<Effort>,
    /// The same of passwords that were replaced, or were those of former members.
    pub old_passwords: Option<Effort>,
    /// The files with those that were not tried. The effort alone would not show that
    /// another one has come.
    pub not_tried: BTreeSet<AccessFile>,
}

impl Doubts {
    pub fn is_empty(&self) -> bool {
        *self == Doubts::default()
    }

    /// Whether whoever has agreed to `agreed` was shown all of this.
    pub(crate) fn are_among(&self, agreed: &Doubts) -> bool {
        let is_as_much = |needed: Option<Effort>, agreed: Option<Effort>| match (needed, agreed) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(needed), Some(agreed)) => {
                needed.max_memory_kib <= agreed.max_memory_kib
                    && needed.max_attempts <= agreed.max_attempts
            }
        };
        self.files.is_subset(&agreed.files)
            && self.people.is_subset(&agreed.people)
            && self.changes.is_subset(&agreed.changes)
            && is_as_much(self.passwords, agreed.passwords)
            && is_as_much(self.old_passwords, agreed.old_passwords)
            && self.not_tried.is_subset(&agreed.not_tried)
    }
}

/// In general words, without how to go on.
impl fmt::Display for Doubts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts = Vec::new();
        if let Some(first) = self.files.first() {
            let (count, path) = (self.files.len(), first.path());
            parts.push(match count {
                1 => format!("the file {path} is missing or cannot be used here"),
                _ => format!("{count} files are missing or cannot be used here, such as {path}"),
            });
        }
        if !self.people.is_empty() {
            let count = self.people.len();
            parts.push(match count {
                1 => "the ways to sign in of one person are not here".into(),
                _ => format!("the ways to sign in of {count} people are not here"),
            });
        }
        if !self.changes.is_empty() {
            parts.push("a change to who has access has not arrived".into());
        }
        for (needed, whose) in [
            (self.passwords, "passwords"),
            (self.old_passwords, "earlier passwords"),
        ] {
            let Some(needed) = needed else { continue };
            let (mib, times) = (needed.max_memory_kib.div_ceil(1024), needed.max_attempts);
            parts.push(format!(
                "to try all {whose} takes {mib} MiB of memory, up to {times} times"
            ));
        }
        f.write_str(&parts.join("; "))
    }
}

/// What has come of trying ways.
pub(crate) struct Tried<T> {
    /// Whom the key has opened, each once.
    pub opened: Vec<(T, Identity)>,
    /// Why others were not tried whom it can open too.
    pub not_tried: Option<Error>,
    /// In which files their ways are.
    pub not_tried_in: BTreeSet<Id>,
    /// With so much all are, whatever was given now.
    pub needed: Effort,
}

/// Whom `key` opens with these ways, of whom each has a turn. `effort` is for passwords.
pub(crate) fn try_ways<'a, T: Copy + Ord>(
    key: &WayKey<'_>,
    effort: Effort,
    ways: impl IntoIterator<Item = (T, WayOf<'a>)>,
) -> Tried<T> {
    let attempts = ways.into_iter().filter_map(|(turn, way)| {
        let (cost, m_kib) = match (way.kind(), key) {
            (WayKind::Password(cost), WayKey::Password { .. }) => {
                (u64::from(cost.m_kib) * u64::from(cost.t), cost.m_kib)
            }
            (WayKind::Recovery, WayKey::Recovery(_)) | (WayKind::KeyFile, WayKey::KeyFile(_)) => {
                (0, 0)
            }
            _ => return None,
        };
        Some((cost, turn, m_kib, way))
    });
    let mut attempts: Vec<_> = attempts.collect();
    // Cheap ones first, so that a few expensive ones do not use up the limit.
    attempts.sort_by_key(|(cost, turn, ..)| (*cost, *turn));
    let one = |m_kib: u32| u64::from(Argon2Params::MIN_T) * u64::from(m_kib);
    let largest = attempts.iter().map(|(_, _, m_kib, _)| *m_kib).max();
    let largest = largest.unwrap_or_default();
    let all: u64 = attempts.iter().map(|(cost, ..)| cost).sum();
    let needed = Effort {
        max_memory_kib: largest,
        max_attempts: u32::try_from(all.div_ceil(one(largest).max(1))).unwrap_or(u32::MAX),
    };

    let limit = one(effort.max_memory_kib).saturating_mul(effort.max_attempts.into());
    let mut spent = 0;
    let mut opened: Vec<(T, Identity)> = Vec::new();
    // With the memory that it needs if that is too much.
    let mut not_tried: Vec<(&WaysFile, Option<u32>)> = Vec::new();
    for (cost, turn, m_kib, way) in attempts {
        let (file, who) = (way.file(), way.file().member);
        if opened.iter().any(|(_, me)| me.id() == who) {
            continue;
        }
        if m_kib > effort.max_memory_kib {
            not_tried.push((file, Some(m_kib)));
            continue;
        }
        spent += cost;
        if spent > limit {
            not_tried.push((file, None));
        } else if let Ok(me) = way.open(key, effort.max_memory_kib) {
            opened.push((turn, me));
        }
    }
    not_tried.retain(|(file, _)| !opened.iter().any(|(_, me)| me.id() == file.member));
    let not_tried_in = not_tried.iter().map(|(file, _)| file.hash).collect();
    let needed_kib = not_tried.iter().filter_map(|(_, needed)| *needed).max();
    let not_tried = match not_tried.iter().any(|(_, needed)| needed.is_none()) {
        true => Some(Error::TooManyPasswords),
        false => needed_kib.map(|needed_kib| Error::TooMuchMemory { needed_kib }),
    };
    Tried {
        opened,
        not_tried,
        not_tried_in,
        needed,
    }
}

/// Whose new ways are already that are not made yet.
#[derive(Debug, Default)]
pub(crate) struct Matches {
    /// One opens somebody else here. Then nothing more was looked at.
    pub opens_others: bool,
    /// One opened somebody else before, by a way that they have replaced or that they had
    /// as a member.
    pub opened_others: bool,
    /// One is a way of the same person, now or before.
    pub is_own: bool,
    /// Whether it is one was not found out: with so much effort all of theirs are tried.
    pub own_not_tried: Option<Effort>,
    /// About others.
    pub doubts: Doubts,
}

/// Compares new ways of `me` with all that are here. `None` if they are for a new
/// identity. Which missing changes the person has decided to go on without, `notes` say.
///
/// `NotComplete` without the first change.
pub(crate) fn compare(
    book: &Book,
    notes: &Notes,
    new: &[NewWay<'_>],
    me: Option<&Id>,
    effort: Effort,
) -> Result<Matches, Error> {
    let view = book.view().ok_or(Error::NotComplete)?;
    let members = view.members();
    let in_use = members.flat_map(|(who, _)| ways_in_use(book.ways(), &who));
    let files: [Vec<&WaysFile>; 2] = [in_use.collect(), book.all_ways().collect()];
    // A later file keeps the ways that it does not replace, so what is left of the second
    // are those that are in use no more.
    let mut seen = BTreeSet::new();
    let [(mine, theirs), (my_old, their_old)] = files.map(|files| {
        let ways = files.into_iter().flat_map(WaysFile::ways);
        let new = ways.filter(|way| seen.insert(way.content()));
        new.map(|way| ((), way))
            .partition::<Vec<_>, _>(|(_, way)| Some(&way.file().member) == me)
    });

    let mut found = Matches::default();
    let mut not_tried = BTreeSet::new();
    for way in new {
        let mut opens = |ways: &[((), WayOf<'_>)], in_doubt: Option<&mut Option<Effort>>| {
            let tried = try_ways(&way.key(), effort, ways.iter().copied());
            if let (Some(_), Some(in_doubt)) = (&tried.not_tried, in_doubt) {
                // It is the same for every password that is new.
                *in_doubt = Some(tried.needed);
                not_tried.extend(tried.not_tried_in.iter().map(ways_file));
            }
            !tried.opened.is_empty()
        };
        if opens(&theirs, Some(&mut found.doubts.passwords)) {
            return Ok(Matches {
                opens_others: true,
                ..Matches::default()
            });
        }
        found.opened_others |= opens(&their_old, Some(&mut found.doubts.old_passwords));
        for ways in [&mine, &my_old] {
            let tried = try_ways(&way.key(), effort, ways.iter().copied());
            found.is_own |= !tried.opened.is_empty();
            if tried.not_tried.is_some() {
                found.own_not_tried = Some(tried.needed);
            }
        }
        if found.is_own {
            found.own_not_tried = None;
        }
    }
    // A recovery key is made by the program, for one person.
    if new.iter().any(|way| !matches!(way, NewWay::Recovery(_))) {
        found.doubts = Doubts {
            passwords: found.doubts.passwords,
            old_passwords: found.doubts.old_passwords,
            not_tried,
            ..book.doubts(notes, me)
        };
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use clatra_core::{
        identity::Argon2Cost,
        people::{NewFile, RecoveryKey, Role, any_ways, unknown_ways},
    };
    use clatra_storage::{disk::Disk, testing::TestDisk};
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::{
        By, Key, NewWays, NobodyElseKnowsIt,
        testing::{
            COST, DEAR, EFFORT, Person, SHARED, Test, World, first_opening, owners_key, password,
        },
    };

    fn leave(world: &World, file: &NewFile) -> AccessFile {
        let at = ways_file(&file.hash);
        world.disk.create(&at.path(), &file.bytes).unwrap();
        at
    }

    /// Of a key file that nobody has, for somebody new.
    fn doubts(s: &mut Test<'_>) -> Doubts {
        s.refresh().unwrap();
        let new = [NewWay::KeyFile(&[99; 32])];
        let found = compare(s.people.book(), &s.state.notes, &new, None, EFFORT).unwrap();
        assert!(!found.opens_others && !found.opened_others && !found.is_own);
        found.doubts
    }

    fn only_files(files: impl IntoIterator<Item = AccessFile>) -> Doubts {
        Doubts {
            files: files.into_iter().collect(),
            ..Doubts::default()
        }
    }

    fn to_password(text: &str) -> NewWays<'_> {
        NewWays::Password {
            text,
            key_file: None,
            cost: COST,
            old: NobodyElseKnowsIt,
            effort: EFFORT,
        }
    }

    /// Whoever knows a shared password can put the file with it aside, or behind others.
    #[test]
    fn every_file_that_can_have_a_password_and_was_not_compared_is_named() {
        let world = World::new();
        let mut a = world.create_shared();
        let (me, id) = (world.identity(), world.id());
        assert!(doubts(&mut a).is_empty());

        // Of a later version is an array of six that begins with a 2.
        let bytes = [&[0x86, 2][..], &[0; 60]].concat();
        let hash = Sha256::digest(&bytes).into();
        let newer = leave(&world, &NewFile { hash, bytes });
        assert_eq!(doubts(&mut a), only_files([newer]));
        world.disk.remove_file(&newer.path()).unwrap();

        let unknown = leave(&world, &unknown_ways(&me, &id));
        assert_eq!(doubts(&mut a), only_files([unknown]));
        drop(a);
        // Nobody has a copy of it here.
        world.disk.remove_file(&unknown.path()).unwrap();
        let local = TestDisk::new();
        let mut a = world.second(&local);
        assert!(doubts(&mut a).is_empty());

        // One that somebody has taken away and that a later one names.
        let first = a.people.book().ways().iter();
        let first = first.filter(|file| file.member == me.id());
        let first: Vec<AccessFile> = first.map(|file| ways_file(&file.hash)).collect();
        assert_eq!(first.len(), 1);
        let _ = a.set_ways(to_password("second")).unwrap();
        assert!(doubts(&mut a).is_empty());
        world.disk.remove_file(&first[0].path()).unwrap();
        assert_eq!(doubts(&mut a), only_files(first));
        // One's own cannot be somebody else's.
        let new = [NewWay::KeyFile(&[99; 32])];
        let (book, notes) = (a.people.book(), &a.state.notes);
        let found = compare(book, notes, &new, Some(&me.id()), EFFORT).unwrap();
        assert!(found.doubts.is_empty(), "{found:?}");
    }

    /// Of one member only so many files are read, and of all who were one.
    #[test]
    fn password_behind_many_others_is_in_doubt() {
        for is_former in [false, true] {
            let (world, bob) = (World::new(), Person::new());
            let mut a = world.create();
            bob.add(&mut a).unwrap();
            if is_former {
                a.revoke(&[bob.id()]).unwrap();
            }
            let files: Vec<[u8; 32]> = (100..140).map(|n| [n; 32]).collect();
            let left = files.iter().map(|file| {
                let way = NewWay::KeyFile(file);
                leave(&world, &any_ways(&bob.identity, &world.id(), &[], &way))
            });
            let left: BTreeSet<AccessFile> = left.collect();
            a.refresh().unwrap();
            let read = a.people.book().all_ways();
            let read: BTreeSet<_> = read.map(|file| ways_file(&file.hash)).collect();
            let unread: BTreeSet<AccessFile> = &left - &read;
            assert!(!unread.is_empty() && unread.len() < left.len());
            assert_eq!(doubts(&mut a), only_files(unread.iter().copied()));
            // Each of them is found or in doubt.
            let mut found = 0;
            for file in &files {
                let new = [NewWay::KeyFile(file)];
                let (book, notes) = (a.people.book(), &a.state.notes);
                let same = compare(book, notes, &new, None, EFFORT).unwrap();
                let is_found = [same.opens_others, same.opened_others];
                if is_found.contains(&true) {
                    assert_eq!(is_found, [!is_former, is_former]);
                    found += 1;
                } else {
                    assert_eq!(same.doubts.files, unread);
                }
            }
            assert_eq!(found, left.len() - unread.len());
            // For another one there is no room, and their ways are in doubt, not whether
            // they had some.
            let carol = Person::new();
            carol.add(&mut a).unwrap();
            let files = a.people.book().ways().iter();
            let hers = files.filter(|file| file.member == carol.id());
            let hers = hers.map(|file| ways_file(&file.hash));
            let expected = match is_former {
                true => only_files(unread.iter().copied().chain(hers)),
                false => only_files(unread.iter().copied()),
            };
            a.revoke(&[carol.id()]).unwrap();
            assert_eq!(doubts(&mut a), expected);
        }
    }

    /// However often a file comes and goes, and whoever is a member in between.
    #[test]
    fn earlier_ways_are_known_once() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        bob.add(&mut a).unwrap();
        let count = |s: &mut Test<'_>| {
            s.refresh().unwrap();
            let theirs = s
                .people
                .book()
                .all_ways()
                .filter(|file| file.member == bob.id());
            theirs.count()
        };
        assert_eq!(count(&mut a), 1);
        let files = a.people.book().ways().iter();
        let mut theirs = files.filter(|file| file.member == bob.id());
        let path = ways_file(&theirs.next().unwrap().hash).path();
        let bytes = world.disk.read(&path, 1 << 20).unwrap();
        a.revoke(&[bob.id()]).unwrap();
        assert_eq!(count(&mut a), 1);
        for _ in 0..2 {
            // Whoever knows the password can take it away.
            world.disk.remove_file(&path).unwrap();
            assert_eq!(count(&mut a), 1);
            world.disk.create(&path, &bytes).unwrap();
            assert_eq!(count(&mut a), 1);
        }
        a.set_role(By::Me, &[bob.id()], Role::Viewer).unwrap();
        assert_eq!(count(&mut a), 1);
    }

    /// Of whoever was removed nobody needs the ways, so it does not show if they are gone.
    #[test]
    fn people_without_ways_are_named() {
        let (world, bob, local) = (World::new(), Person::new(), TestDisk::new());
        let mut a = world.create();
        bob.add(&mut a).unwrap();
        let files = a.people.book().ways().iter();
        let mut theirs = files.filter(|file| file.member == bob.id());
        let path = ways_file(&theirs.next().unwrap().hash).path();
        let bytes = world.disk.read(&path, 1 << 20).unwrap();
        let expected = Doubts {
            people: [bob.id()].into(),
            ..Doubts::default()
        };
        a.revoke(&[bob.id()]).unwrap();
        drop(a);
        for is_there in [true, false] {
            if !is_there {
                world.disk.remove_file(&path).unwrap();
            }
            let local = TestDisk::new();
            let mut s = world.second(&local);
            let nothing = Doubts::default();
            assert_eq!(
                doubts(&mut s),
                if is_there { nothing } else { expected.clone() }
            );
        }
        // The same for a member.
        world.disk.create(&path, &bytes).unwrap();
        let mut s = world.second(&local);
        s.set_role(By::Me, &[bob.id()], Role::Viewer).unwrap();
        assert!(doubts(&mut s).is_empty());
        drop(s);
        world.disk.remove_file(&path).unwrap();
        let local = TestDisk::new();
        let mut s = world.second(&local);
        assert_eq!(doubts(&mut s), expected);
        drop(s);

        // The Owner needs none and has no password, and one's own are in no doubt.
        for path in world.access_files().into_keys() {
            if path.ends_with(".clw") {
                world.disk.remove_file(&path).unwrap();
            }
        }
        let local = TestDisk::new();
        let mut s = world.second(&local);
        let me = s.own_id();
        assert_eq!(doubts(&mut s).people, [bob.id(), me].into());
        let stored = s.set_ways(to_password("own")).unwrap();
        assert_eq!(stored.doubts, expected);
    }

    /// The owner of a password that takes too much is told what it takes, by itself if it
    /// is in use no more. A way that a later file has kept is tried once.
    #[test]
    fn what_it_takes_to_try_all_is_said_for_now_and_before() {
        let world = World::new();
        let slow = Argon2Cost {
            t: 2 * DEAR.t,
            ..DEAR
        };
        let mut a = world.create_with_password("first", slow);
        // Each new recovery key makes a file that keeps the password.
        let mut now = owners_key();
        for n in 2..4 {
            let new = RecoveryKey::fixed([n; 32]);
            let ways = NewWays::OfTheOwner {
                now: now.secret(),
                new: &new,
            };
            assert_eq!(a.set_ways(ways).unwrap().made.len(), 2);
            now = new;
        }
        let try_with = |s: &Test<'_>, text, max_memory_kib, max_attempts| {
            let new = [password(text, COST)];
            let effort = Effort {
                max_memory_kib,
                max_attempts,
            };
            compare(s.people.book(), &s.state.notes, &new, None, effort).unwrap()
        };
        let needed = Some(Effort {
            max_memory_kib: DEAR.m_kib,
            max_attempts: 2,
        });
        for is_in_use in [true, false] {
            if !is_in_use {
                let _ = a.set_ways(to_password("second")).unwrap();
            }
            for (max_memory_kib, max_attempts) in [(COST.m_kib, 64), (DEAR.m_kib, 1)] {
                let found = try_with(&a, "first", max_memory_kib, max_attempts);
                assert!(!found.opens_others && !found.opened_others);
                let expected = match is_in_use {
                    true => (needed, None),
                    false => (None, needed),
                };
                let doubts = found.doubts;
                assert_eq!((doubts.passwords, doubts.old_passwords), expected);
                assert!(doubts.files.is_empty() && doubts.people.is_empty());
            }
            let found = try_with(&a, "first", DEAR.m_kib, 2);
            let is_found = (found.opens_others, found.opened_others);
            assert_eq!(is_found, (is_in_use, !is_in_use));
            assert!(try_with(&a, "own", DEAR.m_kib, 2).doubts.is_empty());
        }
    }

    /// Not what the most expensive one takes, but all of them together.
    #[test]
    fn what_is_said_to_be_needed_is_enough_for_several() {
        let world = World::new();
        let mut a = world.create_with_password("first", DEAR);
        for text in ["second", "third"] {
            let ways = NewWays::Password {
                text,
                key_file: None,
                cost: DEAR,
                old: NobodyElseKnowsIt,
                effort: EFFORT,
            };
            let _ = a.set_ways(ways).unwrap();
        }
        let try_with = |effort| {
            let new = [password("new", COST)];
            compare(a.people.book(), &a.state.notes, &new, None, effort).unwrap()
        };
        let too_little = Effort {
            max_memory_kib: COST.m_kib,
            ..EFFORT
        };
        let needed = try_with(too_little).doubts.old_passwords.unwrap();
        assert_eq!(
            (needed.max_memory_kib, needed.max_attempts),
            (DEAR.m_kib, 2)
        );
        assert_eq!(try_with(needed).doubts.old_passwords, None);
        let one_less = Effort {
            max_attempts: 1,
            ..needed
        };
        assert_eq!(try_with(one_less).doubts.old_passwords, Some(needed));
    }

    /// Nobody else can have a recovery key that was just made, whatever is missing.
    #[test]
    fn new_recovery_key_is_never_in_doubt() {
        let world = World::new();
        let mut a = world.create_shared();
        let half = ways_file(&[9; 32]);
        world.disk.create(&half.path(), b"half").unwrap();
        assert_eq!(doubts(&mut a), only_files([half]));
        let (book, notes) = (a.people.book(), &a.state.notes);
        let (new, owners) = (RecoveryKey::fixed([2; 32]), owners_key());
        for (key, is_somebodys) in [(&new, false), (&owners, true)] {
            let found = compare(book, notes, &[NewWay::Recovery(key)], None, EFFORT).unwrap();
            assert!(found.doubts.is_empty());
            assert_eq!(found.opens_others, is_somebodys);
        }
        drop(a);
        first_opening(&world, &TestDisk::new(), &Key::Keyfile(&SHARED)).unwrap();
    }

    #[test]
    fn consent_is_to_what_was_shown() {
        let effort = |max_memory_kib, max_attempts| {
            Some(Effort {
                max_memory_kib,
                max_attempts,
            })
        };
        let agreed = Doubts {
            files: [1, 2].map(|n| ways_file(&[n; 32])).into(),
            people: [[1; 32]].into(),
            changes: [What::Change([1; 32])].into(),
            passwords: effort(10, 5),
            old_passwords: effort(20, 5),
            not_tried: [ways_file(&[4; 32])].into(),
        };
        assert!(agreed.are_among(&agreed));
        assert!(Doubts::default().are_among(&agreed) && !agreed.is_empty());
        assert!(!agreed.are_among(&Doubts::default()));
        let less = Doubts {
            files: [ways_file(&[2; 32])].into(),
            passwords: effort(9, 5),
            ..Doubts::default()
        };
        assert!(less.are_among(&agreed));
        let more: [fn(&mut Doubts); 8] = [
            |one| one.not_tried.extend([ways_file(&[3; 32])]),
            |one| one.files.extend([ways_file(&[3; 32])]),
            |one| one.people.extend([[2; 32]]),
            |one| one.changes.extend([What::AllNamedBy([1; 32])]),
            |one| one.passwords.as_mut().unwrap().max_memory_kib += 1,
            |one| one.passwords.as_mut().unwrap().max_attempts += 1,
            |one| one.old_passwords.as_mut().unwrap().max_memory_kib += 1,
            |one| one.old_passwords.as_mut().unwrap().max_attempts += 1,
        ];
        for (n, add) in more.into_iter().enumerate() {
            let mut now = agreed.clone();
            add(&mut now);
            assert!(!now.are_among(&agreed), "{n}");
        }
        // Those in use are not those from before.
        let old = Doubts {
            old_passwords: effort(10, 5),
            ..Doubts::default()
        };
        assert!(old.are_among(&agreed) && !less.are_among(&old));
    }
}
