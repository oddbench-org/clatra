//! Large sets and hostile ones. Before each write the rules are worked out
//! anew, so what a stranger or a former Admin leaves must not slow that down.
//!
//! In a small form each is compared with the slow version. How long the large
//! ones take is measured only when asked for, in release code:
//!
//! ```text
//! cargo test --release --features unfinished-format -p clatra-core \
//!     --test rules -- --ignored --nocapture
//! ```

use std::{collections::BTreeSet, time::Instant};

use clatra_core::people::{About, FileRef, HashList, Id, Role};

use super::{Given, OWNER, STORAGE, plain::compare, view};
use Role::{Admin, Editor, Nobody, Owner};

type Files = Vec<FileRef>;

/// A number spread over the whole id, so that nothing is in order by chance.
fn id(kind: u8, number: usize) -> Id {
    let mut id = [kind; 32];
    let spread = (number as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    id[..8].copy_from_slice(&spread.to_be_bytes());
    id[8..16].copy_from_slice(&(number as u64).to_be_bytes());
    id
}

fn somebody(number: usize) -> Id {
    if number == usize::from(OWNER) {
        return super::person(OWNER);
    }
    id(1, number)
}

fn change(number: usize) -> Id {
    id(2, number)
}

fn header(number: usize) -> Id {
    id(3, number)
}

fn missing(number: usize) -> Id {
    id(4, number)
}

fn about(who: usize, role: Role, files: impl IntoIterator<Item = usize>) -> About {
    About {
        who: somebody(who),
        role,
        files: (role < Editor).then(|| files.into_iter().map(header).collect()),
        mark: false,
    }
}

/// The number of a change is its place. All that it knows is in `older`.
struct Large {
    changes: Vec<Given>,
    everybody: HashList,
}

impl Large {
    /// The Owner, the Admins 1 to 9, and Editors.
    fn storage(people: usize) -> Large {
        let role = |who| match who {
            0 => Owner,
            1..10 => Admin,
            _ => Editor,
        };
        let mut large = Large {
            changes: Vec::new(),
            everybody: (0..people).map(somebody).collect(),
        };
        let people: Vec<About> = (0..people).map(|who| about(who, role(who), [])).collect();
        large.add(0, people, []);
        large
    }

    fn add(&mut self, by: usize, people: Vec<About>, knows: impl IntoIterator<Item = Id>) {
        self.changes.push(Given {
            hash: change(self.changes.len()),
            signer: somebody(by),
            people,
            known: HashList::default(),
            older: knows.into_iter().collect(),
            to: self.everybody.clone(),
        });
    }

    fn all(&self) -> Vec<Id> {
        self.changes.iter().map(|one| one.hash).collect()
    }
}

fn files(count: usize, signers: std::ops::Range<usize>, changes: usize) -> Files {
    let file = |number: usize| FileRef {
        hash: header(number),
        signer: somebody(signers.start + number * 7 % signers.len()),
        root: change(number * 13 % changes),
    };
    (0..count).map(file).collect()
}

/// Everybody knows everything, and mostly one person is added or removed.
fn ordinary(changes: usize, people: usize, headers: usize) -> (Large, Files) {
    let mut large = Large::storage(people);
    for number in 1..changes {
        let who = 10 + number * 7 % (people - 10);
        let role = if number % 3 == 0 { Nobody } else { Editor };
        let list = (0..headers.min(200)).map(|file| file * number % headers);
        let known = large.all();
        large.add(number % 10, vec![about(who, role, list)], known);
    }
    (large, files(headers, 0..people, changes))
}

/// Every change says something about everybody.
fn about_everybody(changes: usize, people: usize, headers: usize) -> (Large, Files) {
    let mut large = Large::storage(people);
    for number in 1..changes {
        let role = |who| {
            if (who + number) % 5 == 0 {
                Nobody
            } else {
                Editor
            }
        };
        let said = (10..people).map(|who| about(who, role(who), [])).collect();
        let known = large.all();
        large.add(number % 10, said, known);
    }
    (large, files(headers, 0..people, changes))
}

/// The same, and nobody knows of the others: everything is in force.
fn about_everybody_at_once(changes: usize, people: usize, headers: usize) -> (Large, Files) {
    let mut large = Large::storage(people);
    for number in 1..changes {
        let said = (10..people).map(|who| about(who, Nobody, [number, who]));
        large.add(1 + number % 9, said.collect(), [change(0)]);
    }
    (large, files(headers, 0..people, changes))
}

/// Devices that seldom exchange anything, and names of what is not here.
fn scattered(changes: usize, people: usize, headers: usize) -> (Large, Files) {
    let mut large = Large::storage(people);
    for number in 1..changes {
        let mut known: Vec<Id> = vec![change(0)];
        let has_arrived = |other: &usize| other % 10 == number % 10 || other + 300 < number;
        known.extend((1..number).filter(has_arrived).map(change));
        if number % 20 == 0 {
            known.push(missing(number));
        }
        let role = if number % 2 == 0 { Nobody } else { Editor };
        let who = 10 + number * 7 % (people - 10);
        large.add(number % 10, vec![about(who, role, [])], known);
    }
    (large, files(headers, 0..people, changes))
}

/// The Owner makes one person an Admin and takes it back, again and again, and
/// each time this person makes a change in between.
fn raised_and_lowered(changes: usize, people: usize, headers: usize) -> (Large, Files) {
    let mut large = Large::storage(people);
    for number in 1..changes {
        let known = large.all();
        match number % 3 {
            0 => large.add(0, vec![about(1, Admin, [])], known),
            1 => large.add(1, vec![about(10, Editor, [])], known),
            _ => large.add(0, vec![about(1, Editor, [])], known),
        }
    }
    (large, files(headers, 0..people, changes))
}

/// Many who made the same person an Admin at the same time know the same
/// lowerings, so no way to a lowering can be left out.
fn raised_many_times_at_once(changes: usize, people: usize, headers: usize) -> (Large, Files) {
    let mut large = Large::storage(people);
    let third = changes / 3;
    let lowerings: Vec<Id> = (1..third).map(change).collect();
    for _ in 1..third {
        large.add(0, vec![about(1, Editor, [])], [change(0)]);
    }
    for _ in third..2 * third {
        large.add(0, vec![about(1, Admin, [])], lowerings.iter().copied());
    }
    for _ in 2 * third..changes {
        large.add(
            1,
            vec![about(10, Editor, [])],
            (third..2 * third).map(change),
        );
    }
    (large, files(headers, 0..people, changes))
}

/// A former Admin leaves changes, each of which names only the one before and
/// the first one.
fn left_by_a_former_admin(changes: usize, people: usize, headers: usize) -> (Large, Files) {
    let mut large = Large::storage(people);
    large.add(0, vec![about(1, Nobody, [])], [change(0)]);
    large.everybody = [somebody(1)].into_iter().collect();
    for number in 2..changes {
        let said = vec![about(10 + number % (people - 10), Nobody, [])];
        large.add(1, said, [change(0), change(number - 1)]);
    }
    (large, files(headers, 0..people, 1))
}

/// They all are about the same person, and none knows of another.
fn left_about_one_person(changes: usize, people: usize, headers: usize) -> (Large, Files) {
    let (mut large, files) = left_by_a_former_admin(changes, people, headers);
    for (number, one) in large.changes.iter_mut().enumerate().skip(2) {
        one.people = vec![about(10, Nobody, [1, number])];
        one.older = [change(0)].into_iter().collect();
    }
    (large, files)
}

/// Changes one after the other as by the former Admin, but in office.
fn left_by_an_admin(changes: usize, people: usize, headers: usize) -> (Large, Files) {
    let (mut large, files) = left_by_a_former_admin(changes, people, headers);
    large.changes[1].people = vec![about(11, Nobody, [])];
    (large, files)
}

/// Every change names many that nobody has.
fn invented(changes: usize, people: usize, headers: usize) -> (Large, Files) {
    let mut large = Large::storage(people);
    for number in 1..changes {
        let known = large.all().into_iter();
        let invented = (0..20 * headers / changes).map(|other| missing(number + changes * other));
        large.add(1, Vec::new(), known.chain(invented));
    }
    let mut files = files(headers, 0..people, changes);
    for (number, file) in files.iter_mut().enumerate() {
        file.root = missing(number);
    }
    (large, files)
}

/// An Admin adds people by the thousand, and gives roots to others who are
/// none.
fn crowded(changes: usize, people: usize, headers: usize) -> (Large, Files) {
    let mut large = Large::storage(people);
    let crowd = (0..people * people / 4).map(|who| about(1000 + who, Editor, []));
    large.add(1, crowd.collect(), [change(0)]);
    large.everybody = (0..people * people / 2)
        .map(|who| somebody(1000 + who))
        .collect();
    for number in 2..changes {
        let known = large.all();
        large.add(1 + number % 9, Vec::new(), known);
        if number == 10 {
            large.everybody = (0..people).map(somebody).collect();
        }
    }
    (large, files(headers, 0..people, changes))
}

type History = fn(usize, usize, usize) -> (Large, Files);

const HISTORIES: [(&str, History); 11] = [
    ("ordinary", ordinary),
    ("scattered", scattered),
    ("about everybody", about_everybody),
    ("about everybody at once", about_everybody_at_once),
    ("raised and lowered", raised_and_lowered),
    ("raised many times at once", raised_many_times_at_once),
    ("left by a former Admin", left_by_a_former_admin),
    ("left about one person", left_about_one_person),
    ("left by an Admin", left_by_an_admin),
    ("invented", invented),
    ("crowded", crowded),
];

#[test]
fn histories_are_as_the_text_says() {
    for (name, history) in HISTORIES {
        println!("{name}");
        let (large, files) = history(40, 13, 60);
        let open: BTreeSet<Id> = (0..40).filter(|at| at % 9 > 0).map(change).collect();
        compare(&large.changes, &files, &open);
    }
}

/// The best of a few runs in milliseconds: what else runs on the machine makes
/// the others slower, but none faster.
fn best_time(large: &Large, files: &Files) -> f64 {
    let once = |_| {
        let start = Instant::now();
        let view = view(&large.changes, files).unwrap();
        let time = start.elapsed();
        assert!(view.role(&somebody(usize::from(OWNER))) == Owner && STORAGE[0] > 0);
        time.as_secs_f64() * 1000.0
    };
    (0..15).map(once).fold(f64::INFINITY, f64::min)
}

#[test]
#[ignore = "measures time, for release code only"]
fn thousand_changes_take_a_few_milliseconds() {
    for (name, history) in HISTORIES {
        let (large, files) = history(1000, 256, 100_000);
        let time = best_time(&large, &files);
        println!("{name}: {time:.1} ms");
        // One change, of 50 MiB, adds 16 000 people to the 256.
        let limit = if name == "crowded" { 200.0 } else { 50.0 };
        assert!(time < limit, "{name}: {time} ms");
    }
}

/// Sets that are far larger than any storage will have. The format has no limit
/// for the number of changes, so there is no longest time: what is measured is
/// how it grows. The files of each would take from 300 megabytes to gigabytes.
#[test]
#[ignore = "measures time, for release code only"]
fn hostile_sets_end() {
    let sizes: [(&str, History, usize, usize); 9] = [
        ("ordinary", ordinary, 5000, 256),
        ("scattered", scattered, 5000, 256),
        ("raised and lowered", raised_and_lowered, 5000, 256),
        (
            "raised many times at once",
            raised_many_times_at_once,
            5000,
            256,
        ),
        (
            "left by a former Admin",
            left_by_a_former_admin,
            100_000,
            256,
        ),
        ("left about one person", left_about_one_person, 100_000, 256),
        ("left by an Admin", left_by_an_admin, 100_000, 256),
        (
            "about everybody at once",
            about_everybody_at_once,
            3000,
            256,
        ),
        ("crowded", crowded, 1000, 400),
    ];
    for (name, history, changes, people) in sizes {
        let (large, files) = history(changes, people, 100_000);
        let time = best_time(&large, &files);
        println!("{changes} changes, {name}: {time:.0} ms");
    }
}
