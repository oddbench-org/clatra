//! Sets by chance: with changes that are missing, former Admins, and what no
//! program would ever make.

use std::collections::{BTreeMap, BTreeSet};

use clatra_core::people::{About, FileRef, Id, Role, View};
use proptest::{collection::vec, prelude::*, sample::Index};

use super::{
    Given, OWNER, PHANTOM, STORAGE, hash, header, person,
    plain::{compare, missing},
    view,
};
use Role::{Admin, Editor, Owner};

/// How one change of a random set is made. What does not fit is left out.
#[derive(Clone, Debug)]
struct Step {
    by: u8,
    people: BTreeMap<u8, (u8, u8)>,
    /// How many of the earlier changes it knows, in eighths, and which.
    knows: u8,
    which: u64,
    hands_on: u64,
    invents: u8,
    wrong_way: Option<Index>,
    to: u16,
    is_missing: bool,
}

fn step() -> impl Strategy<Value = Step> {
    let people = proptest::collection::btree_map(1..8u8, (0..8u8, any::<u8>()), 0..4);
    let wrong_way = prop_oneof![19 => Just(None), 1 => any::<Index>().prop_map(Some)];
    let is_missing = prop_oneof![9 => Just(false), 1 => Just(true)];
    let names = (0..=8u8, any::<u64>(), any::<u64>(), 0..12u8, wrong_way);
    (0..6u8, people, names, any::<u16>(), is_missing).prop_map(
        |(by, people, (knows, which, hands_on, invents, wrong_way), to, is_missing)| Step {
            by,
            people,
            knows,
            which,
            hands_on,
            invents,
            wrong_way,
            to,
            is_missing,
        },
    )
}

/// A few bits that depend on both.
fn mix(seed: u64, at: usize) -> u64 {
    let mixed = (seed ^ (at as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15))
        .wrapping_mul(0xff51_afd7_ed55_8ccd);
    mixed ^ mixed >> 32
}

fn build(steps: &[Step], with_circles: bool) -> Vec<Given> {
    let list = |bits: u8| (0..6).filter(|n| bits >> n & 1 == 1).map(header).collect();
    let mut changes = Vec::new();
    for (at, step) in steps.iter().enumerate() {
        // The first one has everybody, as it is in a real storage.
        let by = if at == 0 {
            OWNER
        } else {
            step.by.saturating_sub(1)
        };
        let mut people: Vec<About> = (step.people.iter())
            .map(|(who, (role, bits))| {
                let highest = if by == OWNER { 3 } else { 2 };
                let role = Role::try_from(u64::from((*role).min(highest))).unwrap();
                About {
                    who: person(*who),
                    role,
                    files: (role < Editor).then(|| list(*bits)),
                    mark: by == OWNER && role >= Editor && bits % 4 == 0,
                }
            })
            .collect();
        if at == 0 {
            let everybody = [
                (OWNER, Owner),
                (1, Admin),
                (2, Admin),
                (3, Admin),
                (4, Editor),
            ];
            let everybody = everybody.map(|(who, role)| About {
                who: person(who),
                role,
                files: None,
                mark: who == 1,
            });
            people.retain(|about| about.who > person(4) && !about.who.starts_with(&STORAGE));
            people.extend(everybody);
            people.sort_by_key(|about| about.who);
        }
        let mut names: BTreeSet<Id> = (0..at)
            .filter(|other| mix(step.which, *other) % 8 < u64::from(step.knows))
            .map(hash)
            .collect();
        if step.invents == 0 {
            names.insert(hash(1000 + at % 3));
        }
        if let Some(later) = step.wrong_way.filter(|_| with_circles) {
            names.insert(hash(later.index(steps.len())));
        }
        let hands_on = |name: &Id| !mix(step.hands_on, usize::from(name[0])).is_multiple_of(4);
        let (older, known): (Vec<Id>, Vec<Id>) = names.into_iter().partition(hands_on);
        let mut to: Vec<Id> = (0..8)
            .filter(|who| step.to >> who & 1 == 1)
            .map(person)
            .collect();
        if step.to >> 12 == 0 {
            to.push(PHANTOM);
        }
        // Mostly a program gives the root to nearly everybody.
        if step.to >> 14 > 0 {
            to.extend((0..7).map(person));
        }
        changes.push(Given {
            hash: hash(at),
            signer: person(by),
            people,
            known: known.into_iter().collect(),
            older: older.into_iter().collect(),
            to: to.into_iter().collect(),
        });
    }
    let mut steps = steps.iter();
    changes.retain(|_| !steps.next().unwrap().is_missing);
    changes
}

fn files(changes: usize) -> impl Strategy<Value = Vec<FileRef>> {
    let file = (0..12u8, 0..8u8, 0..changes + 1).prop_map(move |(number, signer, root)| FileRef {
        hash: header(number),
        signer: person(signer),
        root: hash(if root == changes { 1003 } else { root }),
    });
    vec(file, 0..8)
}

/// Changes, files, and which of the changes a device can open.
fn set(
    len: impl Into<proptest::collection::SizeRange>,
    with_circles: bool,
) -> impl Strategy<Value = (Vec<Given>, Vec<FileRef>, BTreeSet<Id>)> {
    (vec(step(), len), any::<u64>()).prop_flat_map(move |(steps, open)| {
        let changes = build(&steps, with_circles);
        let open = (0..steps.len()).filter(|at| !mix(open, *at).is_multiple_of(4));
        let open: BTreeSet<Id> = open.map(hash).collect();
        (Just(changes), files(steps.len()), Just(open))
    })
}

proptest! {
    #[test]
    fn small_sets_are_as_the_text_says((changes, files, open) in set(1..14, false)) {
        compare(&changes, &files, &open);
    }

    #[test]
    fn order_of_arrival_does_not_matter(
        (changes, files, _) in set(1..14, false),
        orders in vec(any::<u64>(), 20),
    ) {
        let expected = view(&changes, &files);
        for seed in orders {
            let mut changes: Vec<&Given> = changes.iter().collect();
            changes.sort_by_key(|one| mix(seed, usize::from(one.hash[0]) << 8 | usize::from(one.hash[1])));
            let mut files: Vec<(usize, &FileRef)> = files.iter().enumerate().collect();
            files.sort_by_key(|(at, _)| mix(seed, *at));
            let files = files.into_iter().map(|(_, file)| file);
            prop_assert_eq!(&view(changes, files), &expected);
        }
    }

    /// As a device sees them arrive: after each one the view is right, one that
    /// is not here yet has no effect, and files can be added to a view.
    #[test]
    fn one_by_one_is_the_same_as_all_at_once((changes, files, open) in set(1..10, false)) {
        for arrived in 0..=changes.len() {
            compare(&changes[..arrived], &files, &open);
        }
        let all = view(&changes, &files);
        let mut later = view(&changes, []);
        if let Some(view) = &mut later {
            for file in &files {
                let was_kept = view.is_kept(&file.root);
                prop_assert_eq!(view.add_file(file), view.is_kept(&file.root) && !was_kept);
            }
        }
        prop_assert_eq!(&later, &all);
        let is_here = |one: &&Given| all.as_ref().is_some_and(|view| view.is_here(&one.hash));
        let here = changes.iter().filter(is_here);
        let twice = here.clone().chain(here);
        prop_assert_eq!(&view(twice, &files), &all);
    }

    /// Who is an Admin can make a new root for all, whatever others have done
    /// before, and nobody has to make another one after it.
    #[test]
    fn new_root_for_all_is_the_last((changes, files, _) in set(1..14, false)) {
        let none = BTreeSet::new();
        if let Some(view) = view(&changes, &files) {
            let knowledge = view.knowledge(|_| true, &none, &none);
            for who in (0..8).map(person) {
                let changes = changes.iter().map(Given::facts);
                let after = View::after(&STORAGE, changes, &files, who, &[], &knowledge);
                prop_assert_eq!(after.is_ok(), view.role(&who) >= Admin);
                if let Ok((new, after)) = after {
                    prop_assert_eq!(after.root_to_write(|_| true), Some(new));
                    prop_assert!(!after.needs_new_root(|_| true));
                    prop_assert!(after.members().eq(view.members()));
                }
            }
        }
    }

    /// Real hashes cannot do that. What comes out is not said, only that
    /// something does.
    #[test]
    fn set_with_circles_ends((changes, files, open) in set(1..14, true)) {
        let none = BTreeSet::new();
        if let Some(view) = view(&changes, &files) {
            let can_open = |change: &Id| open.contains(change);
            view.root_to_write(can_open);
            view.needs_new_root(can_open);
            view.knowledge(can_open, &none, &none);
            missing(&view);
            for one in &changes {
                view.holders(&one.hash);
            }
            prop_assert_eq!(view.kept().filter(|one| !view.is_kept(one)).count(), 0);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(30))]

    /// Large enough that few and many names are held in different ways.
    #[test]
    fn large_sets_are_as_the_text_says((changes, files, open) in set(100..180, false)) {
        compare(&changes, &files, &open);
    }
}
