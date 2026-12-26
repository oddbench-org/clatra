//! What only a person can decide, and what they have answered.
//!
//! Anybody who can write to the folder can bring a question about, so there is one
//! for all that is missing, and an answer to it holds for good. It holds for the one
//! who has given it, as does what they have seen or hidden: whoever else signs in on
//! this device is asked too.
//!
//! Between the question and the answer everything can change, and nobody answers
//! what they have not seen. So the id of a question stands for all in it that
//! matters for the answer: which changes are missing, who knew them, who has made
//! one of a later version, and which members can have been removed by them. A yes to
//! it says nothing about anything else.
//!
//! Nobody can keep a person from answering by changing the id again and again:
//!
//! - More that is missing comes after what was missing before, and the id of the
//!   shorter list stays good. So it does not matter how much an Editor invents.
//! - That another file or change by somebody who is in the question names the same
//!   makes no difference. If somebody else does, it is another question, once for
//!   each member.
//! - Which members have not got a key only an Admin can change, with a change that
//!   everybody sees.
//! - What nothing in the question says is where a file is that cannot be read, and
//!   whether one of a later version is still there: whoever can write to the folder
//!   can change that. They can still leave a file that cannot be read and take it
//!   away once it was shown. At that moment nothing is missing any more, and they
//!   could delete the storage as well.

use std::collections::BTreeSet;

use clatra_core::people::Id;
use clatra_storage::disk::Disk;
use sha2::{Digest, Sha256};

use crate::{
    Error, Fingerprint, Storage, Trace, Wait, Waiting,
    access::name_in,
    book::{Book, Missing},
    notes::{Notes, What},
};

/// Something that a person has to decide.
#[derive(Debug, PartialEq)]
pub struct Question {
    /// See [`Waiting::question`].
    pub id: [u8; 16],
    pub about: Waiting,
}

/// What is missing and not answered, the oldest first.
fn open_missing(book: &Book, notes: &Notes) -> Vec<Missing> {
    let mut missing = book.missing(notes);
    missing.retain(|one| !one.is_answered);
    missing.sort_by_key(|one| place_in_question(one, notes));
    missing
}

fn place_in_question(one: &Missing, notes: &Notes) -> (u64, What) {
    (notes.place_in_missing(&one.what), one.what)
}

/// The id of the question about the first of these alone, about the first two, and
/// so on: the last one is that of all.
fn ids<'a>(
    book: &'a Book,
    missing: impl IntoIterator<Item = &'a Missing>,
) -> impl Iterator<Item = [u8; 16]> {
    let mut whats = Sha256::new();
    let mut looked_at = BTreeSet::new();
    let [mut knew, mut made_newer, mut left_out] = [(); 3].map(|()| BTreeSet::<Id>::new());
    missing.into_iter().map(move |one| {
        let (kind, change) = match one.what {
            What::Change(change) => (0, change),
            What::AllNamedBy(change) => (1, change),
        };
        whats.update([kind]);
        whats.update(change);
        for trace in &one.traces {
            match trace {
                Trace::Change(by) if looked_at.insert(*by) => {
                    knew.extend(book.changes().get(by).map(|by| by.signer));
                    left_out.extend(book.left_out([by]));
                }
                Trace::File { by, .. } | Trace::Files { by } => drop(knew.insert(*by)),
                Trace::Newer { newer, .. } => drop(made_newer.insert(newer.signer)),
                Trace::Change(_) | Trace::Unread { .. } | Trace::Lost => {}
            }
        }
        let mut hash = whats.clone();
        for people in [&knew, &made_newer, &left_out] {
            hash.update((people.len() as u64).to_be_bytes());
            people.iter().for_each(|who| hash.update(who));
        }
        let hash = hash.finalize();
        *hash.first_chunk().expect("it has 32 bytes")
    })
}

/// The id of the question that `shown` is about, from which its text is made as
/// well. `None` if what is open now is not just what is said there, for example
/// because it is from an earlier look: then a yes would be to something else.
pub(crate) fn question_about(shown: &[Missing], book: &Book, notes: &Notes) -> Option<[u8; 16]> {
    let open = open_missing(book, notes);
    let is_open: BTreeSet<What> = open.iter().map(|one| one.what).collect();
    let mut shown: Vec<&Missing> = shown.iter().collect();
    shown.retain(|one| is_open.contains(&one.what));
    shown.sort_by_key(|one| place_in_question(one, notes));
    let id = ids(book, shown).last();
    id.filter(|_| id == ids(book, &open).last())
}

impl<D: Disk, L: Disk> Storage<D, L> {
    /// What is to be decided, as the last look has found it. Of all that is missing
    /// there is one question, whether this person may write or not: the Owner can
    /// be the same person.
    pub fn open_questions(&self) -> Vec<Question> {
        let missing = open_missing(self.people.book(), &self.state.notes);
        let about = self.waiting(Wait::Missing(missing));
        let question = about.question.map(|id| Question { id, about });
        question.into_iter().collect()
    }

    /// [`Wait::Missing`] or [`Wait::Newer`], if a change that is not here can say
    /// something else about who has access than what this device shows. Also for
    /// somebody who may not write anyway.
    pub fn waits_for_changes(&self) -> Option<Wait> {
        let waits = self.people.book().waits_for(&self.state.notes);
        waits.filter(|why| matches!(why, Wait::Missing(_) | Wait::Newer(_)))
    }

    /// Answers a question, after another look. Yes is to go on without what it has
    /// named as missing; no is to wait, and then nothing changes. If more is missing
    /// by now, that is the next question.
    ///
    /// Returns to how much of what is missing it is the answer. Of two questions the
    /// longer one has all of the shorter one, so to answer both answer that one.
    ///
    /// `NotFound` if there is no such question any more: something has arrived, or
    /// what was said about it is different now, see the head of this module.
    pub fn answer(&mut self, id: &[u8; 16], yes: bool) -> Result<usize, Error> {
        self.look()?;
        let book = self.people.book();
        let mut asked = open_missing(book, &self.state.notes);
        let last = ids(book, &asked).position(|one| one == *id);
        asked.truncate(last.ok_or(Error::NotFound)? + 1);
        if yes {
            self.with_people(|people, desk| people.go_on_without(desk, &asked))?;
        }
        Ok(asked.len())
    }

    /// The removals without effect that the person has not seen, as
    /// [`Wait::Unseen`]. See [`Storage::saw_removals`].
    pub fn unseen_removals(&self) -> Option<Waiting> {
        let unseen = self.people.has_seen_removals(&self.state.notes);
        unseen.err().map(|why| self.waiting(why))
    }

    /// Tells nothing any more of what this former Admin had removed without effect,
    /// or tells it again. They can still sign such removals, one for each member and
    /// each time that the Owner has ended their office. If the Owner makes them an
    /// Admin again and ends that too, it is told again.
    ///
    /// `NotFound` if they never were an Admin whose office has ended, or if there
    /// is nothing to tell again. [`Wait::Unseen`] with those that the person has not
    /// seen yet: otherwise nobody would ever hear of them.
    pub fn hide(&mut self, admin: &Fingerprint, is_hidden: bool) -> Result<(), Error> {
        let book = self.people.book();
        let changes = book.changes().values();
        let mut known = changes.flat_map(|change| &change.keys);
        let admin = known.find(|keys| keys.fingerprint() == *admin);
        let admin = *admin.ok_or(Error::NotFound)?.id();
        if is_hidden
            && let Err(Wait::Unseen(mut unseen)) = self.people.has_seen_removals(&self.state.notes)
        {
            unseen.retain(|one| one.admin == admin);
            if !unseen.is_empty() {
                return Err(self.waits(Wait::Unseen(unseen)));
            }
        }
        self.with_people(|people, desk| people.hide(desk, &admin, is_hidden))
    }

    /// Of whom nothing is told, see [`Storage::hide`].
    pub fn hidden(&self) -> Vec<Fingerprint> {
        let mut hidden: Vec<&Id> = self.state.notes.hidden().collect();
        hidden.dedup();
        let book = self.people.book();
        let names = hidden.into_iter().filter_map(|who| name_in(book, who));
        names.collect()
    }
}

#[cfg(test)]
mod tests {
    use std::{thread, time::Duration};

    use clatra_core::{
        identity::Identity,
        people::{
            FileRef, NewEntry, NewerChange, PublicKeys, Role, any_change, next_version_change,
        },
    };
    use clatra_storage::{disk::Disk, testing::TestDisk};

    use super::*;
    use crate::{
        By, NotMade, Place, Plan, ToTell,
        book::change_file,
        testing::{Person, Test, World, members_told, open_on, owner_of, owners_key},
    };

    /// A storage with an Editor and a second Admin.
    fn storage_of<'a>(world: &'a World, bob: &'a Person, carol: &Person) -> [Test<'a>; 2] {
        let mut a = world.create();
        let b = bob.join(world, &mut a);
        carol.add(&mut a).unwrap();
        let owner = owners_key();
        a.set_role(By::Owner(owner.secret()), &[carol.id()], Role::Admin)
            .unwrap();
        [a, b]
    }

    /// A change by somebody who keeps to no rule. Only they and the first Admin get
    /// its key.
    fn leaves(world: &World, by: &Person, people: Vec<NewEntry>, known: &[Id]) -> Id {
        leaves_to(world, by, people, known, &[&world.identity(), &by.identity])
    }

    fn leaves_to(
        world: &World,
        by: &Person,
        people: Vec<NewEntry>,
        known: &[Id],
        to: &[&Identity],
    ) -> Id {
        let (bytes, change) = any_change(&by.identity, &world.id(), people, known, to);
        world.leave(&bytes);
        change.hash
    }

    fn known(s: &Test<'_>) -> Vec<Id> {
        s.people.book().changes().keys().copied().collect()
    }

    /// A change that nobody has.
    fn invented(n: u64) -> Id {
        let mut hash = [0x77; 32];
        hash[..8].copy_from_slice(&n.to_be_bytes());
        hash
    }

    /// As if so many files by this person were here, each under another of these.
    fn invents(s: &mut Test<'_>, by: &Person, names: impl Iterator<Item = u64>) {
        name_in_files(s, by, names.map(invented));
    }

    fn name_in_files(s: &mut Test<'_>, by: &Person, changes: impl Iterator<Item = Id>) {
        let named = changes.zip(0..).map(|(hash, n)| {
            let at = Place {
                dir_id: hash[..16].try_into().unwrap(),
                name: format!("{n}.clh"),
            };
            let file = FileRef {
                hash,
                signer: by.id(),
                root: hash,
            };
            (at, Some(file))
        });
        let named: Vec<_> = named.collect();
        // What comes later is seen at a later time.
        thread::sleep(Duration::from_millis(2));
        s.with_people(|people, desk| people.saw(desk, named));
    }

    /// Whoever uses the device of the first Admin now.
    fn at_the_device<'a>(world: &'a World, who: &Identity) -> Test<'a> {
        open_on(world, &world.local, &crate::Key::Identity(who)).unwrap()
    }

    fn only(s: &Test<'_>) -> Question {
        let mut questions = s.open_questions();
        assert_eq!(questions.len(), 1, "{questions:?}");
        questions.remove(0)
    }

    fn missing(question: &Question) -> Vec<What> {
        let Wait::Missing(missing) = &question.about.why else {
            panic!("{question:?}");
        };
        missing.iter().map(|one| one.what).collect()
    }

    /// The question that keeps this device from writing.
    fn refused(s: &mut Test<'_>) -> Option<[u8; 16]> {
        match s.prepare_to_write() {
            Ok(()) => None,
            Err(Error::Waits(waiting)) => Some(waiting.question.expect("one that can be answered")),
            Err(e) => panic!("{e:?}"),
        }
    }

    fn says(who: &Person, role: Role) -> NewEntry {
        NewEntry {
            keys: PublicKeys::of(&who.identity).into(),
            role,
            files: (role < Role::Editor).then(|| [].into_iter().collect()),
            mark: false,
        }
    }

    /// A stranger with a stolen password can add somebody, and whoever opens the
    /// storage first at a device has the only notice of it.
    #[test]
    fn who_has_come_in_is_told_to_everybody_who_signs_in() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let [a, _b] = storage_of(&world, &bob, &carol);
        let before = known(&a);
        drop(a);
        let (eve, me) = (Person::new(), world.identity());
        let all = [&me, &bob.identity, &carol.identity, &eve.identity];
        let adds = vec![says(&eve, Role::Editor)];
        leaves_to(&world, &carol, adds, &before, &all);
        for who in [&bob.identity, &me] {
            let mut told = Vec::new();
            let key = crate::Key::Identity(who);
            let (disk, local, id) = (&world.disk, &world.local, world.id());
            let s = Storage::open(disk, local, &id, &key, None, &mut told);
            told.extend(s.unwrap().take_notices());
            let is_it = |one: &crate::Notice| matches!(one, crate::Notice::Members { .. });
            assert_eq!(told.iter().filter(|one| is_it(one)).count(), 1);
        }
    }

    /// A change says nothing as long as the one is missing that gave its maker the
    /// office. Whoever can write to the folder decides when that arrives.
    #[test]
    fn change_that_counts_only_later_is_told_then() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        carol.add(&mut a).unwrap();
        let local = TestDisk::new();
        let mut other = world.second(&local);
        let before = world.access_files();
        let owner = owners_key();
        a.set_role(By::Owner(owner.secret()), &[carol.id()], Role::Admin)
            .unwrap();
        let office = world.hold_back(&before);
        world.bring(&office);
        let everybody = [&world.identity(), &carol.identity, &bob.identity];
        let adds = vec![says(&bob, Role::Editor)];
        leaves_to(&world, &carol, adds, &known(&a), &everybody);
        office
            .keys()
            .for_each(|path| world.disk.remove_file(path).unwrap());
        let mut told = || {
            other.refresh().unwrap();
            members_told(&other.take_notices())
        };
        assert!(told().is_empty());
        world.bring(&office);
        let first = (carol.fingerprint(), Role::Admin);
        assert_eq!(
            told(),
            [vec![first], vec![(bob.fingerprint(), Role::Editor)]]
        );
        assert!(told().is_empty());
    }

    #[test]
    fn one_question_is_asked_for_all_that_is_missing_and_never_again() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let [a, mut b] = storage_of(&world, &bob, &carol);
        b.refresh().unwrap();
        assert_eq!((b.open_questions(), refused(&mut b)), (vec![], None));
        let all = known(&a);
        let names = |invented: &[Id]| {
            let known = [&all[..], invented].concat();
            leaves(&world, &carol, vec![], &known)
        };
        let carols = names(&[[8; 32], [9; 32]]);
        invents(&mut b, &carol, 7..8);
        b.refresh().unwrap();
        let first = only(&b);
        assert_eq!(missing(&first).len(), 3);
        // The change that is missing can have removed him, but not those who got the
        // key of one that knows it.
        let is_left_out = |who| first.about.left_out.contains(&who);
        assert!(is_left_out(bob.fingerprint()));
        assert!(!is_left_out(carol.fingerprint()) && !is_left_out(world.fingerprint()));
        assert_eq!(first.about.name(&carols), Some(&carol.fingerprint()));
        assert_eq!(refused(&mut b), Some(first.id));

        // Neither another id nor a no changes anything, here or in the folder.
        let before = (world.disk.files(), b.state.notes.clone());
        assert!(matches!(b.answer(&[1; 16], true), Err(Error::NotFound)));
        b.answer(&first.id, false).unwrap();
        assert!((world.disk.files(), b.state.notes.clone()) == before);
        // It is the same one after a restart.
        drop(b);
        let open = || open_on(&world, &bob.local, &crate::Key::Identity(&bob.identity)).unwrap();
        let mut b = open();
        assert_eq!(only(&b), first);
        b.answer(&first.id, true).unwrap();
        assert_eq!((b.open_questions(), refused(&mut b)), (vec![], None));
        assert!(matches!(b.answer(&first.id, true), Err(Error::NotFound)));

        // Whoever names the same again asks nothing.
        names(&[carols, [8; 32]]);
        invents(&mut b, &bob, 7..8);
        assert_eq!(refused(&mut b), None);
        drop(b);
        let mut b = open();
        assert_eq!(refused(&mut b), None);
        // Another one is another question, about that one alone.
        names(&[[8; 32], [10; 32]]);
        let id = refused(&mut b);
        let second = only(&b);
        assert_eq!(id, Some(second.id));
        assert_ne!(second.id, first.id);
        assert_eq!(missing(&second), [What::Change([10; 32])]);
        // Nor is it the same whether somebody knew it or has made one of a later version:
        // where one list of people ends and the next one begins is in the id.
        let one = [10; 32];
        let id_of = |knew: &[&Person], made: &[&Person]| {
            let knew = knew.iter().map(|by| Trace::Files { by: by.id() });
            let made = made.iter().map(|by| Trace::Newer {
                newer: NewerChange {
                    hash: one,
                    version: 2,
                    signer: by.id(),
                },
                is_there: false,
            });
            let missing = Missing {
                what: What::Change(one),
                since_ms: None,
                is_answered: false,
                traces: knew.chain(made).collect(),
            };
            ids(b.people.book(), [&missing]).last().unwrap()
        };
        let mut both = [&bob, &carol];
        both.sort_by_key(|who| who.id());
        let [first, last] = both;
        let all = [
            id_of(&both, &[]),
            id_of(&[first], &[last]),
            id_of(&[], &both),
        ];
        assert_eq!(BTreeSet::from(all).len(), 3);
        // All that a change names is something else than the change itself.
        let Wait::Missing(mut all) = second.about.why else {
            unreachable!("it was one just now")
        };
        all[0].what = What::AllNamedBy([10; 32]);
        let other = ids(b.people.book(), &all).last();
        assert!(other.is_some_and(|other| other != second.id));
    }

    /// Whoever was removed by what is missing still has a password that opens, and can
    /// sit down at the device of somebody else.
    #[test]
    fn nobody_decides_for_somebody_else_who_uses_the_device() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let [mut a, _b] = storage_of(&world, &bob, &carol);
        // An Admin knew one of them. Of the other only a file says so.
        let all = [&known(&a)[..], &[[7; 32]]].concat();
        leaves(&world, &carol, vec![], &all);
        invents(&mut a, &carol, 1..2);
        a.refresh().unwrap();
        let asked = only(&a);
        assert_eq!(missing(&asked).len(), 2);
        assert!(asked.about.left_out.contains(&bob.fingerprint()));
        let the_owner = owner_of(&a);
        drop(a);

        let me = world.identity();
        let all = [&bob.identity, &the_owner, &me];
        for who in all {
            let mut s = at_the_device(&world, who);
            assert_eq!(only(&s), asked);
            assert_eq!(refused(&mut s), Some(asked.id));
            s.answer(&asked.id, true).unwrap();
            assert_eq!((s.open_questions(), refused(&mut s)), (vec![], None));
        }
        // Each of them once.
        for who in all {
            let mut s = at_the_device(&world, who);
            assert_eq!((s.open_questions(), refused(&mut s)), (vec![], None));
        }
    }

    /// The files of somebody who was removed count again if the removal has no effect
    /// after all. Until it is certain that it has, what they name is not forgotten,
    /// whatever somebody else decides or tries.
    #[test]
    fn nobody_ends_for_somebody_else_what_a_file_has_named() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let (dan, erin) = (Person::new(), Person::new());
        let [mut a, _b] = storage_of(&world, &bob, &carol);
        dan.add(&mut a).unwrap();
        erin.add(&mut a).unwrap();
        let owner = owners_key();
        a.set_role(By::Owner(owner.secret()), &[dan.id()], Role::Admin)
            .unwrap();
        let before = known(&a);
        invents(&mut a, &erin, 1..2);
        let (the_owner, me) = (owner_of(&a), world.identity());
        drop(a);
        // Carol was no Admin any more when she removed her, and only Dan knows that.
        let all = [&the_owner, &me, &bob.identity, &carol.identity];
        let lowers = vec![says(&carol, Role::Editor)];
        let (late, lowering) = any_change(&the_owner, &world.id(), lowers, &before, &all);
        let removes = vec![says(&erin, Role::Nobody)];
        leaves_to(&world, &carol, removes, &before, &all);
        let names = [&before[..], &[lowering.hash]].concat();
        leaves_to(&world, &dan, vec![], &names, &all);

        let mut b = at_the_device(&world, &bob.identity);
        let asked = only(&b);
        assert_eq!(missing(&asked), [What::Change(lowering.hash)]);
        b.answer(&asked.id, true).unwrap();
        // To read all headers for a change is something that anybody can bring about.
        assert!(matches!(b.revoke(&[]), Err(NotMade::Refused(_))));
        drop(b);
        world.leave(&late);
        let asked = only(&world.open());
        assert_eq!(missing(&asked), [What::Change(invented(1))]);
    }

    /// The same changes are missing, and what was said about them is not true any
    /// more. Then an answer is to something that nobody has seen.
    #[test]
    fn answer_is_only_to_what_was_shown() {
        let (world, bob, carol, dan) = (World::new(), Person::new(), Person::new(), Person::new());
        let [mut a, _b] = storage_of(&world, &bob, &carol);
        dan.add(&mut a).unwrap();
        let all = known(&a);
        let everybody = [
            &world.identity(),
            &bob.identity,
            &carol.identity,
            &dan.identity,
        ];
        let is_refused = |a: &mut Test<'_>, id: &[u8; 16]| {
            let before = (world.disk.files(), a.state.notes.clone());
            for yes in [true, false] {
                let answered = a.answer(id, yes);
                assert!(matches!(answered, Err(Error::NotFound)), "{answered:?}");
            }
            let asked = missing(&only(a)).len();
            a.refresh().unwrap();
            assert_eq!(missing(&only(a)).len(), asked);
            assert!((world.disk.files(), a.state.notes.clone()) == before || asked > 0);
        };

        // An Editor alone knew it. That he says so once more is nothing new.
        invents(&mut a, &bob, 0..2);
        let by_bob = only(&a);
        assert_eq!(by_bob.about.left_out, [[0; 20]; 0]);
        invents(&mut a, &bob, 100..100);
        a.with_people(|people, desk| {
            let file = FileRef {
                hash: [5; 32],
                signer: bob.id(),
                root: invented(0),
            };
            let at = Place {
                dir_id: [2; 16],
                name: "again.clh".into(),
            };
            people.saw(desk, [(at, Some(file))]);
        });
        assert_eq!(only(&a).id, by_bob.id);
        // Another Editor knew it as well, which can happen once for each.
        for _ in 0..2 {
            invents(&mut a, &dan, 1..2);
        }
        let by_both = only(&a);
        is_refused(&mut a, &by_bob.id);
        // An Admin knew it, and gave the key of what they made to everybody or not.
        let known = [&all[..], &[invented(0)]].concat();
        leaves_to(&world, &carol, vec![], &known, &everybody);
        a.refresh().unwrap();
        let by_carol = only(&a);
        is_refused(&mut a, &by_both.id);
        let is_left_out = |question: &Question, who: &Person| {
            question.about.left_out.contains(&who.fingerprint())
        };
        assert!(!is_left_out(&by_carol, &bob) && !is_left_out(&by_carol, &dan));
        leaves_to(&world, &carol, vec![], &known, &everybody[..3]);
        a.refresh().unwrap();
        let without_dan = only(&a);
        assert!(!is_left_out(&without_dan, &bob) && is_left_out(&without_dan, &dan));
        is_refused(&mut a, &by_carol.id);
        // The same once more, and by everybody who was named.
        leaves_to(&world, &carol, vec![], &known, &everybody[..3]);
        invents(&mut a, &dan, 0..1);
        a.refresh().unwrap();
        assert_eq!(only(&a).id, without_dan.id);
        assert_eq!(missing(&without_dan).len(), 2);
        // Another Admin knew it, who has left out nobody else.
        let first = Person {
            identity: world.identity(),
            ..Person::new()
        };
        leaves_to(&world, &first, vec![], &known, &everybody[..3]);
        a.refresh().unwrap();
        let by_first = only(&a);
        assert_eq!(missing(&by_first).len(), 2);
        is_refused(&mut a, &without_dan.id);
        a.answer(&by_first.id, true).unwrap();
        assert_eq!(refused(&mut a), None);
    }

    /// At first nobody can say of what a file names whether an Admin has made it.
    #[test]
    fn answer_is_also_to_who_made_a_later_version() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let [mut a, _b] = storage_of(&world, &bob, &carol);
        let bytes = next_version_change(&carol.identity, &world.id(), b"what it says");
        let hash: Id = Sha256::digest(&bytes).into();
        name_in_files(&mut a, &bob, [hash].into_iter());
        let before = only(&a);
        assert_eq!(world.leave(&bytes), hash);
        let answered = a.answer(&before.id, true);
        assert!(matches!(answered, Err(Error::NotFound)), "{answered:?}");
        let by_carol = only(&a);
        assert_eq!(missing(&by_carol), missing(&before));
        // Whoever can write to the folder can take it away, which changes nothing.
        world.disk.remove_file(&change_file(&hash).path()).unwrap();
        a.answer(&by_carol.id, true).unwrap();
        assert_eq!(refused(&mut a), None);
    }

    /// What is said and what is agreed to can be from two looks.
    #[test]
    fn nothing_can_be_answered_to_what_was_found_earlier() {
        let (world, bob, carol, dan) = (World::new(), Person::new(), Person::new(), Person::new());
        let [mut a, _b] = storage_of(&world, &bob, &carol);
        dan.add(&mut a).unwrap();
        let mut looks = Vec::new();
        let mut look = |a: &Test<'_>| {
            looks.push(open_missing(a.people.book(), &a.state.notes));
            // Only the last one can be answered.
            for (at, shown) in looks.iter().enumerate() {
                let about = a.waiting(Wait::Missing(shown.clone()));
                let id = (at + 1 == looks.len()).then(|| only(a).id);
                assert_eq!(about.question, id, "{at} of {}", looks.len());
            }
        };
        invents(&mut a, &bob, 0..1);
        look(&a);
        // The same is missing, and somebody else knew it.
        invents(&mut a, &dan, 0..1);
        look(&a);
        // And somebody has not got the key of a change that knows it.
        let known = [&known(&a)[..], &[invented(0)]].concat();
        leaves(&world, &carol, vec![], &known);
        a.refresh().unwrap();
        look(&a);
        invents(&mut a, &bob, 1..2);
        look(&a);
        // What is answered already is no part of the question.
        let all = looks.pop().unwrap();
        let id = only(&a).id;
        let first = ids(a.people.book(), &all).next().unwrap();
        a.answer(&first, true).unwrap();
        let about = a.waiting(Wait::Missing(all));
        assert_eq!(about.question, Some(only(&a).id));
        assert_ne!(about.question, Some(id));
    }

    /// Otherwise somebody who goes on inventing would keep a person from answering.
    #[test]
    fn answer_is_good_also_if_more_is_missing_by_now() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let [mut a, _b] = storage_of(&world, &bob, &carol);
        // The clock of this device was wrong at first.
        let much_later = 1 << 41;
        a.state
            .notes
            .is_missing(What::Change(invented(0)), much_later);
        invents(&mut a, &bob, 0..3);
        let mut shown = only(&a);
        for n in 1..5 {
            // In any order of the hashes, and by somebody else.
            invents(
                &mut a,
                if n % 2 == 0 { &bob } else { &carol },
                100 - n..101 - n,
            );
            let next = only(&a);
            assert_ne!(next.id, shown.id);
            a.answer(&shown.id, false).unwrap();
            assert_eq!(only(&a), next);
            a.answer(&shown.id, true).unwrap();
            // The new one was not seen, so it is the next question.
            shown = only(&a);
            assert_eq!(missing(&shown).len(), 1);
            assert_ne!(shown.id, next.id);
        }
    }

    /// Anybody can leave a file that looks like one on its way, and take it away.
    #[test]
    fn answer_to_what_is_not_missing_any_more_is_none() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let [mut a, _b] = storage_of(&world, &bob, &carol);
        let name = change_file(&[7; 32]).path().replace("config/", "config/.") + ".icloud";
        world.disk.create(&name, b"").unwrap();
        a.refresh().unwrap();
        let shown = only(&a);
        assert_eq!(missing(&shown), [What::Change([7; 32])]);
        world.disk.remove_file(&name).unwrap();
        assert!(matches!(a.answer(&shown.id, true), Err(Error::NotFound)));
        assert_eq!(refused(&mut a), None);
        // It holds only once it was given.
        world.disk.create(&name, b"").unwrap();
        assert!(refused(&mut a).is_some());
        // An Admin knew it: that is more than a file that anybody can leave.
        let shown = only(&a);
        leaves(
            &world,
            &carol,
            vec![],
            &[&known(&a)[..], &[[7; 32]]].concat(),
        );
        assert!(matches!(a.answer(&shown.id, true), Err(Error::NotFound)));
    }

    /// By the Owner or whoever signs for them every day it stops all writing, and no answer
    /// helps as long as it is there. By an Admin it can be a removal, and by anybody else
    /// it means nothing. Whoever can write to the folder can take each away and bring it
    /// back.
    #[test]
    fn later_version_is_asked_about_only_if_it_can_matter() {
        for by_owner in [true, false] {
            let (world, bob, carol) = (World::new(), Person::new(), Person::new());
            let [mut a, _b] = storage_of(&world, &bob, &carol);
            let newer = |by: &Identity| next_version_change(by, &world.id(), b"later");
            let path = |bytes: &[u8]| change_file(&Sha256::digest(bytes).into()).path();
            let announced = newer(&match by_owner {
                true => owner_of(&a),
                false => world.identity(),
            });
            world.leave(&announced);
            for _ in 0..2 {
                let result = a.prepare_to_write();
                let Err(Error::Waits(waiting)) = result else {
                    panic!("{result:?}");
                };
                assert!(matches!(waiting.why, Wait::Newer(_)), "{waiting:?}");
                assert_eq!((waiting.question, a.open_questions()), (None, vec![]));
                // Then it is missing, and can be decided about until it is back.
                world.disk.remove_file(&path(&announced)).unwrap();
                a.refresh().unwrap();
                let gone = only(&a);
                a.answer(&gone.id, true).unwrap();
                assert_eq!(refused(&mut a), None);
                world.leave(&announced);
            }
            // This device has not seen that it was back.
            world.disk.remove_file(&path(&announced)).unwrap();
            assert_eq!(refused(&mut a), None);

            world.leave(&newer(&bob.identity));
            assert_eq!(refused(&mut a), None);
            let by_carol = newer(&carol.identity);
            world.leave(&by_carol);
            let id = refused(&mut a).expect("a question");
            a.answer(&id, true).unwrap();
            for _ in 0..2 {
                assert_eq!(refused(&mut a), None);
                world.disk.remove_file(&path(&by_carol)).unwrap();
                assert_eq!(refused(&mut a), None);
                world.leave(&by_carol);
            }
        }
    }

    /// An Editor can name what does not exist, and an Admin ends that.
    #[test]
    fn however_much_an_editor_invents_it_is_one_question_until_they_are_removed() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let [mut a, _b] = storage_of(&world, &bob, &carol);
        invents(&mut a, &bob, 0..10_000);
        let first = only(&a);
        assert_eq!(missing(&first).len(), 10_000);
        // Who is left out nobody can say of a file.
        assert_eq!(first.about.left_out, [[0; 20]; 0]);
        a.answer(&first.id, true).unwrap();
        invents(&mut a, &bob, 0..10_000);
        assert_eq!((a.open_questions(), refused(&mut a)), (vec![], None));

        // More of it holds up neither the removal nor anything after it, and what
        // the removal ends is asked before it.
        invents(&mut a, &bob, 0..10_010);
        assert_eq!(missing(&only(&a)).len(), 10);
        let plan = Plan {
            people: vec![says(&bob, Role::Nobody)],
            ..Plan::default()
        };
        let before = world.access_files();
        let Err(NotMade::NotTold(told)) = a.change(By::Me, &plan, &ToTell::default()) else {
            panic!("it was not told what this ends");
        };
        assert_eq!(told.ends, [bob.id()].into());
        assert!(world.access_files() == before);
        let stored = a.change(By::Me, &plan, &told).unwrap();
        assert!(stored.trouble.is_none());
        assert_eq!((a.open_questions(), refused(&mut a)), (vec![], None));
        invents(&mut a, &bob, 20_000..20_010);
        assert_eq!((a.open_questions(), refused(&mut a)), (vec![], None));
    }

    /// Whoever has seen one that did not count has not seen that the next one can. But a
    /// former Admin cannot make them look again and again.
    #[test]
    fn removal_that_can_still_count_is_told_also_if_another_one_was_seen() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let [mut a, _b] = storage_of(&world, &bob, &carol);
        let before = known(&a);
        let owner = owners_key();
        let by = By::Owner(owner.secret());
        a.set_role(by, &[carol.id()], Role::Editor).unwrap();
        let sees = |a: &mut Test<'_>| {
            a.refresh().unwrap();
            let waiting = a.unseen_removals()?;
            let Wait::Unseen(unseen) = &waiting.why else {
                panic!("{waiting:?}");
            };
            assert_eq!(
                unseen.iter().map(|one| one.who).collect::<Vec<_>>(),
                [bob.id()]
            );
            assert!(a.prepare_to_write().is_err());
            a.saw_removals(unseen).unwrap();
            assert!(a.prepare_to_write().is_ok());
            Some(unseen[0].names_missing)
        };
        let removes = |known: &[Id]| leaves(&world, &carol, vec![says(&bob, Role::Nobody)], known);
        removes(&before);
        assert_eq!(sees(&mut a), Some(false));
        // The Owner can have made her an Admin again, which has not arrived.
        for n in 1..3 {
            removes(&[&known(&a)[..], &[invented(n)]].concat());
            assert_eq!(sees(&mut a), (n == 1).then_some(true));
        }
        drop(a);
        assert_eq!(sees(&mut world.open()), None);
    }

    /// Whoever was removed can have a reason why others should not hear of it.
    #[test]
    fn nobody_sees_or_hides_anything_for_somebody_else_who_uses_the_device() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let [mut a, _b] = storage_of(&world, &bob, &carol);
        let before = known(&a);
        let owner = owners_key();
        let by = By::Owner(owner.secret());
        a.set_role(by, &[carol.id()], Role::Editor).unwrap();
        leaves(&world, &carol, vec![says(&bob, Role::Nobody)], &before);
        let the_owner = owner_of(&a);
        drop(a);

        let (me, carols) = (world.identity(), carol.fingerprint());
        let sees = |s: &mut Test<'_>| {
            let waiting = s.unseen_removals().expect("it was not shown to them");
            assert!(s.prepare_to_write().is_err() && s.hidden().is_empty());
            let Wait::Unseen(unseen) = &waiting.why else {
                panic!("{waiting:?}");
            };
            s.saw_removals(unseen).unwrap();
            assert!(s.prepare_to_write().is_ok());
        };
        for who in [&bob.identity, &the_owner] {
            let mut s = at_the_device(&world, who);
            sees(&mut s);
            s.hide(&carols, true).unwrap();
        }
        sees(&mut at_the_device(&world, &me));
        // Each of them once.
        for (who, hidden) in [(&bob.identity, vec![carols]), (&me, vec![])] {
            let mut s = at_the_device(&world, who);
            assert!(s.unseen_removals().is_none() && s.prepare_to_write().is_ok());
            assert_eq!(s.hidden(), hidden);
        }
    }

    /// Their program can go on leaving removals that do not count.
    #[test]
    fn who_wants_to_hear_nothing_more_of_a_former_admin_does_not() {
        let (world, bob, carol, dan) = (World::new(), Person::new(), Person::new(), Person::new());
        let [mut a, _b] = storage_of(&world, &bob, &carol);
        dan.add(&mut a).unwrap();
        let owner = owners_key();
        let ends = |a: &mut Test<'_>| {
            let before = known(a);
            let by = By::Owner(owner.secret());
            a.set_role(by, &[carol.id()], Role::Editor).unwrap();
            before
        };
        let carols = carol.fingerprint();
        // Nobody else was an Admin whose office has ended.
        for who in [carols, bob.fingerprint(), world.fingerprint(), [5; 20]] {
            for is_hidden in [true, false] {
                let hidden = a.hide(&who, is_hidden);
                assert!(matches!(hidden, Err(Error::NotFound)), "{hidden:?}");
            }
        }
        let first = ends(&mut a);
        let unseen = |a: &mut Test<'_>| {
            a.refresh().unwrap();
            let unseen = a.unseen_removals();
            assert_eq!(a.may_write().is_ok(), unseen.is_none());
            unseen.map(|waiting| match waiting.why {
                Wait::Unseen(unseen) => unseen.iter().map(|one| one.who).collect::<Vec<_>>(),
                why => panic!("{why:?}"),
            })
        };
        assert_eq!(unseen(&mut a), None);
        leaves(&world, &carol, vec![says(&bob, Role::Nobody)], &first);
        assert_eq!(unseen(&mut a), Some(vec![bob.id()]));
        // Not before it was seen.
        let see = |a: &mut Test<'_>, count| {
            let hidden = a.hide(&carols, true);
            let Err(Error::Waits(waiting)) = hidden else {
                panic!("{hidden:?}");
            };
            let Wait::Unseen(unseen) = &waiting.why else {
                panic!("{waiting:?}");
            };
            assert_eq!(unseen.len(), count);
            assert!(a.hidden().is_empty() || count == 1);
            a.saw_removals(unseen).unwrap();
        };
        see(&mut a, 1);
        a.hide(&carols, true).unwrap();
        assert_eq!((unseen(&mut a), a.hidden()), (None, vec![carols]));
        leaves(&world, &carol, vec![says(&dan, Role::Nobody)], &first);
        assert_eq!(unseen(&mut a), None);
        drop(a);
        let mut a = world.open();
        assert_eq!(unseen(&mut a), None);

        // Until the person wants to hear it, or another office ends.
        a.hide(&carols, false).unwrap();
        assert_eq!(unseen(&mut a), Some(vec![dan.id()]));
        assert!(matches!(a.hide(&carols, false), Err(Error::NotFound)));
        see(&mut a, 1);
        a.hide(&carols, true).unwrap();
        let by = By::Owner(owner.secret());
        a.set_role(by, &[carol.id()], Role::Admin).unwrap();
        let second = ends(&mut a);
        assert_eq!(unseen(&mut a), None);
        leaves(&world, &carol, vec![says(&dan, Role::Nobody)], &second);
        assert_eq!(unseen(&mut a), Some(vec![dan.id()]));
        // This is about an office that the person did not know of when they hid the
        // first, so it has to be seen too.
        see(&mut a, 1);
        a.hide(&carols, true).unwrap();
        assert_eq!((unseen(&mut a), a.hidden()), (None, vec![carols]));

        // What another former Admin has left does not matter.
        a.hide(&carols, false).unwrap();
        let by = || By::Owner(owner.secret());
        a.set_role(by(), &[bob.id()], Role::Admin).unwrap();
        let known = known(&a);
        a.set_role(by(), &[bob.id()], Role::Editor).unwrap();
        leaves(&world, &bob, vec![says(&dan, Role::Nobody)], &known);
        assert_eq!(unseen(&mut a), Some(vec![dan.id()]));
        a.hide(&carols, true).unwrap();
        let of_bob = a.hide(&bob.fingerprint(), true);
        let Err(Error::Waits(waiting)) = of_bob else {
            panic!("{of_bob:?}");
        };
        let Wait::Unseen(of_bob) = waiting.why else {
            panic!("{waiting:?}");
        };
        a.saw_removals(&of_bob).unwrap();

        // Whoever was made less and never was an Admin has left nothing.
        a.set_role(By::Owner(owner.secret()), &[dan.id()], Role::Viewer)
            .unwrap();
        let hidden = a.hide(&dan.fingerprint(), true);
        assert!(matches!(hidden, Err(Error::NotFound)), "{hidden:?}");
    }
}
