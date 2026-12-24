//! Sets of changes with what holds in them. `sets` has them without keys:
//! persons, changes and headers are numbers. `signed_sets` has some of them as
//! files, so that the way from bytes to the rules is covered too.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use super::{Recorder, access::Person, fixed, hex, vector};
use crate::{
    cbor,
    change_set::{
        ADMIN, Draft, EDITOR, Entry, NOBODY, OWNER, VIEWER, file_hash, make_change_with,
        read_change,
    },
    entry::{EntryFile, EntryKind, EntryMeta, seal_meta_with},
    header::{FileHeader, merkle_root, sign_header, wrap_file_key_with},
    keys::RootKeys,
    names::encrypt_name,
    rules::{About, Arrived, FileSaid, Id, Said, View, Wanted, make},
    types::Secret,
};

/// The file that is made here. The inputs of its cases `random-…` come from
/// nowhere else: they are taken over, and only what holds in them is new.
const SETS: &str = include_str!("../../../../vectors/next/sets.json");

const O: u64 = 1;
/// The Owner's identity for every day.
const D: u64 = 2;
/// Admins.
const B: u64 = 3;
const C: u64 = 4;
const H: u64 = 5;
/// Editors.
const A: u64 = 6;
const E: u64 = 7;
const M: u64 = 8;
/// A Viewer.
const W: u64 = 9;
/// Somebody who comes later.
const X: u64 = 10;
const N: u64 = 11;
/// In `signed_sets` an identifier that begins with `vault_id` and is not the
/// Owner's. It belongs to no keys.
const LIKE_THE_OWNER: u64 = 1001;

const EVERYBODY: [(u64, u8); 8] = [
    (D, ADMIN),
    (B, ADMIN),
    (C, ADMIN),
    (H, ADMIN),
    (A, EDITOR),
    (E, EDITOR),
    (M, EDITOR),
    (W, VIEWER),
];

/// A number as 32 bytes, the most significant first, so that "the smallest
/// hash" is the smallest number.
fn id(number: u64) -> Id {
    let mut id = [0; 32];
    id[24..].copy_from_slice(&number.to_be_bytes());
    id
}

fn number(id: &Id) -> u64 {
    let (_, number) = id.split_at(24);
    u64::from_be_bytes(number.try_into().expect("8 of 32 bytes"))
}

fn ids(numbers: impl IntoIterator<Item = u64>) -> BTreeSet<Id> {
    numbers.into_iter().map(id).collect()
}

/// A storage as one device sees it. Its changes have the numbers 1, 2, 3 in the
/// order in which they are made.
#[derive(Clone)]
struct Tale(Arrived);

impl Tale {
    /// The first change. D has mark 1.
    fn begin(others: &[(u64, u8)]) -> Tale {
        let mut tale = Tale(Arrived {
            owner: id(O),
            changes: Vec::new(),
            files: Vec::new(),
        });
        let everybody = others.iter().chain(&[(O, OWNER)]);
        let first = by_hand(1, O, everybody.clone().copied(), []);
        tale.0.changes.push(Said {
            to: everybody.map(|(who, _)| id(*who)).collect(),
            ..marked(first, D)
        });
        tale
    }

    fn change(&self, signer: u64, people: &[(u64, u8)]) -> Said {
        self.change_without(signer, people, &[])
    }

    /// What a program makes that keeps to the rules. It has the next number,
    /// but has not arrived yet.
    fn change_without(&self, signer: u64, people: &[(u64, u8)], taken_back: &[u64]) -> Said {
        let wanted = Wanted {
            hash: id(self.next()),
            signer: id(signer),
            people: people
                .iter()
                .map(|(p, role)| (id(*p), (*role, 0)))
                .collect(),
            taken_back: ids(taken_back.iter().copied()),
        };
        make(&self.0, &wanted)
    }

    fn next(&self) -> u64 {
        1 + (self.0.changes.iter())
            .map(|c| number(&c.hash))
            .max()
            .unwrap_or(0)
    }

    fn with(mut self, changes: impl IntoIterator<Item = Said>) -> Tale {
        self.0.changes.extend(changes);
        self
    }

    fn then(self, signer: u64, people: &[(u64, u8)]) -> Tale {
        let change = self.change(signer, people);
        self.with([change])
    }

    /// `count` more files by E under the root of the first change.
    fn with_files(mut self, count: u64) -> Tale {
        let before = self.0.files.len() as u64;
        (self.0.files).extend((before + 1..=before + count).map(|hash| FileSaid {
            hash: id(hash),
            signer: id(E),
            root: id(1),
        }));
        self
    }
}

/// A change by somebody who keeps to nothing. `known` is what it knows.
fn by_hand(
    hash: u64,
    signer: u64,
    people: impl IntoIterator<Item = (u64, u8)>,
    known: impl IntoIterator<Item = u64>,
) -> Said {
    let about = |role: u8| About {
        role,
        files: (role <= VIEWER).then(BTreeSet::new),
        mark: 0,
    };
    Said {
        hash: id(hash),
        signer: id(signer),
        people: (people.into_iter())
            .map(|(who, role)| (id(who), about(role)))
            .collect(),
        known: ids(known),
        older: BTreeSet::new(),
        to: ids([signer]),
        broken_for: BTreeSet::new(),
        sealed_opens: true,
    }
}

fn marked(mut change: Said, who: u64) -> Said {
    let about = change.people.get_mut(&id(who));
    about.expect("an entry for them").mark = 1;
    change
}

fn numbered(change: Said, hash: u64) -> Said {
    Said {
        hash: id(hash),
        ..change
    }
}

/// B removes M, the Owner knows it and lowers B: M stays out.
fn removal_that_the_lowering_knows(cast: &[(u64, u8)]) -> Tale {
    Tale::begin(cast)
        .then(B, &[(M, NOBODY)])
        .then(O, &[(B, EDITOR)])
}

/// B adds X and gives them all roots. The Owner lowers B without knowing it.
fn addition_that_the_lowering_does_not_know(cast: &[(u64, u8)]) -> Tale {
    let tale = Tale::begin(cast);
    let adding = tale.change(B, &[(X, EDITOR)]);
    let lowering = numbered(tale.change(O, &[(B, EDITOR)]), 3);
    tale.with([adding, lowering])
}

/// H removed E. The Owner takes that back by lowering H.
fn removal_taken_back(cast: &[(u64, u8)]) -> Tale {
    let tale = Tale::begin(cast).then(H, &[(E, NOBODY)]);
    let lowering = tale.change_without(O, &[(H, VIEWER)], &[2]);
    tale.with([lowering])
}

/// Two people are removed at the same moment, so each new root goes to one who
/// is gone.
fn two_removals_at_once(cast: &[(u64, u8)]) -> Tale {
    let tale = Tale::begin(cast);
    let one = tale.change(B, &[(M, NOBODY)]);
    let other = numbered(tale.change(O, &[(E, NOBODY)]), 3);
    tale.with([one, other])
}

/// E has signed `all` files and becomes a Viewer. C, on whose device only
/// `some` of them have arrived, removes E.
fn second_removal_with_fewer_files(cast: &[(u64, u8)], all: u64, some: usize) -> Tale {
    let tale = Tale::begin(cast).with_files(all).then(B, &[(E, VIEWER)]);
    let mut of_c = tale.clone();
    of_c.0.files.truncate(some);
    let removing = of_c.change(C, &[(E, NOBODY)]);
    tale.with([removing])
}

/// One password for everybody, so D is an Editor. Then N is invited and becomes
/// an Admin with mark 1, and at the end removes D.
fn one_shared_password() -> [Tale; 3] {
    let shared = Tale::begin(&[(D, EDITOR)]);
    let inviting = marked(shared.change(O, &[(D, EDITOR), (N, ADMIN)]), N);
    let invited = shared.clone().with([inviting]);
    let ended = invited.clone().then(N, &[(D, NOBODY)]);
    [shared, invited, ended]
}

/// H is no Admin any more and goes on all the same: each change removes E, adds
/// X and names a change that does not exist.
fn former_admin_goes_on(count: u64) -> Tale {
    let tale = Tale::begin(&EVERYBODY).then(O, &[(H, EDITOR)]);
    let invented = (0..count).map(|i| Said {
        to: ids([H, X]),
        ..by_hand(3 + i, H, [(E, NOBODY), (X, EDITOR)], [1, 2, 1001 + i])
    });
    tale.with(invented)
}

/// The twelve cases that show what the rules are for. The number of a case
/// stands in front of its name; some have more than one state.
fn named() -> Vec<(String, Tale)> {
    let not_known = {
        let tale = Tale::begin(&EVERYBODY);
        let removing = tale.change(B, &[(M, NOBODY)]);
        let lowering = numbered(tale.change(O, &[(B, EDITOR)]), 3);
        tale.with([removing, lowering])
    };
    let back_in_office = former_admin_goes_on(5).then(O, &[(H, ADMIN)]);
    let at_once = two_removals_at_once(&EVERYBODY);
    let kept_away = {
        let tale = Tale::begin(&EVERYBODY);
        let removing = tale.change(O, &[(M, NOBODY)]);
        let next = tale.clone().with([removing]).change(B, &[(X, VIEWER)]);
        tale.with([next])
    };
    let twice = second_removal_with_fewer_files(&EVERYBODY, 100, 40);
    let [shared, invited, ended] = one_shared_password();
    let cases = [
        (
            "1-removal-that-the-lowering-knows",
            removal_that_the_lowering_knows(&EVERYBODY),
        ),
        (
            "2-removal-that-the-lowering-does-not-know",
            not_known.clone(),
        ),
        (
            "2-and-another-admin-removes-them",
            not_known.then(C, &[(M, NOBODY)]),
        ),
        (
            "3-former-admin-makes-199-changes",
            former_admin_goes_on(199),
        ),
        ("4-former-admin-is-admin-again", back_in_office.clone()),
        (
            "4-and-removes-somebody",
            back_in_office.then(H, &[(E, NOBODY)]),
        ),
        (
            "5-addition-that-the-lowering-does-not-know",
            addition_that_the_lowering_does_not_know(&EVERYBODY),
        ),
        (
            "6-removal-taken-back-by-the-owner",
            removal_taken_back(&EVERYBODY),
        ),
        ("7-two-removals-at-the-same-moment", at_once.clone()),
        ("7-and-a-new-root-for-all", at_once.then(C, &[])),
        ("8-removal-that-is-kept-away", kept_away),
        ("9-second-removal-with-fewer-files", twice.clone()),
        ("10-file-signed-after-the-removal", twice.with_files(1)),
        ("11-one-shared-password", shared),
        ("11-first-invitation", invited),
        ("11-shared-password-has-ended", ended),
        // Bodies that break the conditions for marks are in `invalid`. This is
        // the good one beside them.
        (
            "12-exactly-one-has-mark-1",
            Tale::begin(&[(D, ADMIN), (A, EDITOR)]),
        ),
    ];
    let named = cases.map(|(name, tale)| (name.to_string(), tale));
    named.into()
}

/// What the random sets have never or less than five times.
fn extra() -> Vec<(String, Tale)> {
    // H is lowered, and is an Admin again only by way of others. What H signs
    // knows nothing but that last change.
    let by_way_of = |between: &[(u64, u8)]| {
        let mut tale = Tale::begin(&EVERYBODY).then(O, &[(H, NOBODY)]);
        for (who, role) in between.iter().chain(&[(H, ADMIN)]) {
            let hash = tale.next();
            let answer = by_hand(hash, O, [(*who, *role)], [hash - 1]);
            tale = tale.with([answer]);
        }
        let hash = tale.next();
        tale.with([by_hand(hash, H, [(E, NOBODY)], [hash - 1])])
    };
    let marks = |people: &[(u64, u8)], who: u64| {
        let tale = Tale::begin(&EVERYBODY);
        marked(tale.change(O, people), who)
    };
    let to_a = marks(&[(D, ADMIN), (A, EDITOR)], A);
    let to_c = numbered(marks(&[(D, ADMIN), (C, ADMIN)], C), 3);
    let to_d_again = numbered(marks(&[(D, EDITOR)], D), 3);
    let a_is_removed = numbered(Tale::begin(&EVERYBODY).change(O, &[(A, NOBODY)]), 3);
    let two_first = {
        let other = [(O, OWNER), (D, EDITOR), (X, EDITOR)];
        Said {
            to: ids([O, D, X]),
            ..marked(by_hand(2, O, other, []), D)
        }
    };
    // The change of the lowered H counts for nobody. M has a wrapping in it, and
    // C has named it, so M can open the root that all others write under.
    let handed_over = {
        let tale = removal_that_the_lowering_knows(&EVERYBODY);
        let lowering = tale.change(O, &[(H, EDITOR)]);
        let tale = tale.with([lowering]);
        let handing = Said {
            older: ids([1, 4]),
            to: ids([H, M]),
            ..by_hand(5, H, [], [])
        };
        let naming = by_hand(6, C, [], 1..=5);
        tale.with([handing, naming])
    };
    let cases = [
        (
            "admin-again-by-way-of-one-other-change",
            by_way_of(&[(H, VIEWER)]),
        ),
        (
            "admin-again-by-way-of-two-other-changes",
            by_way_of(&[(H, EDITOR), (H, ADMIN)]),
        ),
        (
            "change-between-is-about-somebody-else",
            by_way_of(&[(E, VIEWER)]),
        ),
        (
            "mark-1-goes-to-two-at-the-same-time",
            Tale::begin(&EVERYBODY).with([to_a.clone(), to_c]),
        ),
        (
            "mark-1-is-taken-and-confirmed-at-the-same-time",
            Tale::begin(&EVERYBODY).with([to_a.clone(), to_d_again]),
        ),
        (
            "mark-1-is-left-with-nobody",
            Tale::begin(&EVERYBODY).with([to_a, a_is_removed]),
        ),
        (
            "two-changes-with-an-entry-for-the-owner",
            Tale::begin(&EVERYBODY).with([two_first]),
        ),
        (
            "nothing-is-here-without-an-entry-for-the-owner",
            Tale(Arrived {
                changes: Tale::begin(&EVERYBODY).then(O, &[(X, ADMIN)]).0.changes[1..].to_vec(),
                files: vec![FileSaid {
                    hash: id(1),
                    signer: id(O),
                    root: id(2),
                }],
                ..Tale::begin(&[(D, ADMIN)]).0
            }),
        ),
        ("root-in-use-is-handed-to-somebody-removed", handed_over),
    ];
    let cases = cases.into_iter().chain(what_only_seems_known());
    let named = cases.map(|(name, tale)| (format!("extra-{name}"), tale));
    named.collect()
}

/// Each is told apart from a reading of the rules that is nearly right: that it
/// is enough to know something by way of any change at all, or that a mark ends
/// with the membership.
fn what_only_seems_known() -> [(&'static str, Tale); 4] {
    // `older` is all that a change knows, `to` who gets a wrapping.
    let change = |signer: u64, people: &[(u64, u8)], older: &[u64], to: &[u64]| Said {
        older: ids(older.iter().copied()),
        to: ids(to.iter().copied()),
        ..by_hand(0, signer, people.iter().copied(), [])
    };
    let tale = |others: &[(u64, u8)], changes: &[Said]| {
        let later = changes.iter().cloned().zip(2..);
        Tale::begin(others).with(later.map(|(change, hash)| numbered(change, hash)))
    };
    let (one_admin, two_admins) = (
        [(D, EDITOR), (B, ADMIN)],
        [(D, EDITOR), (B, ADMIN), (C, ADMIN)],
    );
    [
        (
            "way-to-the-lowering-goes-over-an-admin",
            tale(
                &two_admins,
                &[
                    change(O, &[(C, EDITOR)], &[1], &[O, D, B, C]),
                    change(B, &[(C, VIEWER)], &[1, 2], &[O, D, B, C]),
                    change(O, &[(C, ADMIN)], &[1, 3], &[O, D, B, C]),
                    change(C, &[(X, EDITOR)], &[1, 4], &[O, D, B, C, X]),
                ],
            ),
        ),
        (
            "new-office-is-known-only-by-way-of-another-change",
            tale(
                &one_admin,
                &[
                    change(O, &[(B, EDITOR)], &[1], &[O, D, B]),
                    change(O, &[(B, ADMIN)], &[1, 2], &[O, D, B]),
                    change(O, &[], &[1, 2, 3], &[O, D, B]),
                    change(B, &[(X, EDITOR)], &[1, 4], &[O, D, B, X]),
                ],
            ),
        ),
        (
            "lowering-is-known-only-by-way-of-another-change",
            tale(
                &two_admins,
                &[
                    change(O, &[(C, EDITOR)], &[1], &[O, D, B, C]),
                    change(B, &[], &[1, 2], &[O, D, B, C]),
                    change(B, &[], &[1], &[O, D, B, C]),
                    change(B, &[], &[1, 3, 4], &[O, D, B, C]),
                ],
            ),
        ),
        (
            "mark-1-stays-with-somebody-removed",
            tale(&one_admin, &[change(B, &[(D, NOBODY)], &[1], &[O, B])]),
        ),
    ]
}

/// Devices that have gone on although something is missing, and what becomes of
/// that where nothing is. Also what a root has to know since then.
fn gone_on() -> Vec<(String, Tale)> {
    // What C makes says that C knew the change before, which H never gets.
    let without = |missing: &[(u64, u8)], by: u64, then: (u64, u8)| {
        let start = Tale::begin(&EVERYBODY);
        let whole = start.clone().then(by, missing).then(C, &[then]);
        let of_h = start.with([whole.0.changes[2].clone()]);
        let by_h = of_h.change(H, &[(A, VIEWER)]);
        [of_h.clone(), of_h.with([by_h.clone()]), whole.with([by_h])]
    };
    let [lowered, lowered_and_on, lowered_for_all] =
        without(&[(M, NOBODY), (H, EDITOR)], O, (X, VIEWER));
    let [removal, removal_and_on, removal_for_all] = without(&[(M, NOBODY)], O, (X, VIEWER));
    let [addition, addition_and_on, addition_for_all] = without(&[(X, EDITOR)], B, (E, VIEWER));
    // A cannot open the root by C, so A stays under the first one. X has it only
    // by C, who knew more.
    let broken = {
        let mut tale = addition.clone();
        tale.0.changes[1].broken_for = ids([A]);
        tale
    };

    // H goes on without knowing of the lowering, and names what nobody else has.
    // C has got that, but not the lowering either.
    let start = Tale::begin(&EVERYBODY);
    let naming = |hash: u64| Said {
        older: ids([1]),
        to: ids([O, D, C, H]),
        ..by_hand(hash, H, [], [99])
    };
    let without_office = {
        let lowering = start.change(O, &[(H, EDITOR)]);
        let of_c = start.clone().with([naming(3)]);
        let by_c = of_c.change(C, &[]);
        start.clone().with([lowering, naming(3), by_c])
    };
    // Here the lowering knows it, so nobody misses what it names.
    let former = start.clone().with([naming(2)]).then(O, &[(H, EDITOR)]);

    // B removed M, which C knew and nobody else does. C is lowered before that
    // arrives, so nobody misses it any more.
    let lowered_who_named_it = {
        let whole = start.clone().then(B, &[(M, NOBODY)]).then(C, &[]);
        let of_o = start.clone().with([whole.0.changes[2].clone()]);
        of_o.then(O, &[(C, EDITOR)])
    };

    let twice = {
        let one = start.change(B, &[(M, NOBODY)]);
        let other = numbered(start.change(C, &[(M, NOBODY)]), 3);
        start.clone().with([one, other])
    };
    let everybody = [O, D, B, C, H, A, E, M, W];
    let by_c = |hash: u64, older: &[u64], to: &[u64]| Said {
        older: ids(older.iter().copied()),
        to: ids(to.iter().copied()),
        ..by_hand(hash, C, [], [])
    };
    let removed = start.clone().then(B, &[(M, NOBODY)]);
    let by_chance = {
        let others = everybody.map(|who| if who == M { O } else { who });
        (removed.clone()).with([by_c(3, &[1], &others), by_c(4, &[1, 3], &others)])
    };
    // The second one by C names what is not here and hands M the root in use,
    // without naming the removal.
    let handed_on = {
        let tale = removed.clone().then(C, &[]);
        let handing = Said {
            older: ids([1, 3]),
            to: ids(everybody),
            ..by_hand(4, C, [], [99])
        };
        tale.with([handing])
    };
    let back_again = (removed.then(H, &[(M, EDITOR)]))
        .with([by_c(4, &[1], &everybody), by_c(5, &[1, 3, 4], &everybody)]);
    let cases = [
        ("gone-on-without-a-removal-and-the-own-lowering", lowered),
        ("gone-on-without-both-and-made-a-change", lowered_and_on),
        (
            "gone-on-without-both-and-the-change-reaches-others",
            lowered_for_all,
        ),
        ("gone-on-without-a-removal", removal),
        (
            "gone-on-without-a-removal-and-made-a-change",
            removal_and_on,
        ),
        (
            "gone-on-without-a-removal-and-the-change-reaches-others",
            removal_for_all,
        ),
        ("gone-on-without-an-addition", addition),
        (
            "gone-on-without-an-addition-and-a-wrapping-is-broken",
            broken,
        ),
        (
            "gone-on-without-an-addition-and-made-a-change",
            addition_and_on,
        ),
        (
            "gone-on-without-an-addition-and-the-change-reaches-others",
            addition_for_all.clone(),
        ),
        (
            "gone-on-without-an-addition-and-a-new-root-for-all",
            addition_for_all.then(C, &[]),
        ),
        (
            "gone-on-change-without-office-names-what-is-not-here",
            without_office,
        ),
        ("gone-on-former-admin-named-what-nobody-misses", former),
        (
            "gone-on-without-a-removal-and-who-named-it-is-lowered",
            lowered_who_named_it,
        ),
        ("gone-on-who-knew-more-does-not-name-a-removal", handed_on),
        ("extra-two-remove-the-same-person-at-once", twice.clone()),
        (
            "extra-two-remove-the-same-person-and-a-new-root",
            twice.then(C, &[]),
        ),
        ("extra-root-in-use-does-not-know-a-removal", by_chance),
        (
            "extra-root-in-use-does-not-know-a-removal-taken-back",
            back_again,
        ),
    ];
    let named = cases.map(|(name, tale)| (name.to_string(), tale));
    named.into()
}

fn random() -> Vec<(String, Tale)> {
    let sets: Vec<Value> = serde_json::from_str(SETS).expect("the file of this module");
    let random = sets.iter().filter_map(|set| {
        let name = set["name"].as_str()?;
        let arrived = Tale(arrived(&set["inputs"]));
        name.starts_with("random-").then(|| (name.into(), arrived))
    });
    random.collect()
}

/// The inverse of [`inputs`].
fn arrived(inputs: &Value) -> Arrived {
    let one = |v: &Value| id(v.as_u64().expect("a number"));
    let list =
        |v: &Value| -> BTreeSet<Id> { v.as_array().into_iter().flatten().map(one).collect() };
    let items = |v: &Value| v.as_array().cloned().expect("a list");
    let about = |entry: &Value| About {
        role: entry["role"].as_u64().expect("a role") as u8,
        files: entry.get("files").map(list),
        mark: entry["mark"].as_u64().unwrap_or(0) as u8,
    };
    let change = |change: &Value| Said {
        hash: one(&change["hash"]),
        signer: one(&change["signer"]),
        people: (items(&change["people"]).iter())
            .map(|entry| (one(&entry["who"]), about(entry)))
            .collect(),
        known: list(&change["known"]),
        older: list(&change["older"]),
        to: list(&change["to"]),
        broken_for: list(&change["broken_for"]),
        sealed_opens: change["sealed_opens"].as_bool().unwrap_or(true),
    };
    let file = |file: &Value| FileSaid {
        hash: one(&file["hash"]),
        signer: one(&file["signer"]),
        root: one(&file["root"]),
    };
    Arrived {
        owner: one(&inputs["owner"]),
        changes: items(&inputs["changes"]).iter().map(change).collect(),
        files: items(&inputs["files"]).iter().map(file).collect(),
    }
}

/// For `sets.json`.
pub(super) fn all() -> Vec<Value> {
    let sets = (named().into_iter())
        .chain(extra())
        .chain(gone_on())
        .chain(unheard())
        .chain(listed())
        .chain(random());
    let case = |(name, Tale(arrived)): (String, Tale)| {
        let order = Order::of(&name, &arrived);
        let mut expected = holds(&name, &arrived, &order, &|id| number(id).into());
        if name.starts_with("gone-on-") {
            expected["next_changes"] = next_changes(&arrived);
        }
        if name.starts_with("listed-") {
            expected["next_files"] = next_files(&arrived);
            expected["next_files_without"] = next_files_without(&arrived);
        }
        expected["digest"] = hex(&digest(&name, &arrived, &order)).into();
        vector(name, inputs(&arrived, &order), expected)
    };
    sets.map(case).collect()
}

/// What `files` of the next change has for this person.
fn files_to_list(arrived: &Arrived, who: &Id, taken_back: &BTreeSet<Id>) -> Value {
    let wanted = Wanted {
        hash: id(u64::MAX),
        signer: arrived.owner,
        people: BTreeMap::from([(*who, (NOBODY, 0))]),
        taken_back: taken_back.clone(),
    };
    let files = make(arrived, &wanted).people[who].files.clone();
    numbers(&files.expect("a list with role 0"))
}

/// What the list of each person has if they get a role below 2 now. The Owner
/// cannot get one.
fn next_files(arrived: &Arrived) -> Value {
    let signers = arrived.files.iter().map(|file| file.signer);
    let people = (arrived.changes.iter()).flat_map(|change| change.people.keys().copied());
    let everybody: BTreeSet<Id> = signers.chain(people).collect();
    let others = everybody.iter().filter(|who| **who != arrived.owner);
    let next = others.map(|who| {
        let files = files_to_list(arrived, who, &BTreeSet::new());
        json!({ "who": number(who), "files": files })
    });
    next.collect()
}

/// The same if the change also takes back everything by one person, for those
/// about whom that says something.
fn next_files_without(arrived: &Arrived) -> Value {
    let counts = View::of(arrived).counts;
    let mut by_whom: BTreeMap<Id, (BTreeSet<Id>, BTreeSet<Id>)> = BTreeMap::new();
    let counting = arrived.changes.iter().filter(|c| counts.contains(&c.hash));
    for change in counting.filter(|c| c.signer != arrived.owner) {
        let (changes, people) = by_whom.entry(change.signer).or_default();
        changes.insert(change.hash);
        people.extend(change.people.keys());
    }
    let next = by_whom.iter().flat_map(|(by, (changes, people))| {
        people.iter().map(move |who| {
            let files = files_to_list(arrived, who, changes);
            json!({ "by": number(by), "who": number(who), "files": files })
        })
    });
    next.collect()
}

fn listing(mut change: Said, who: u64, files: &[u64]) -> Said {
    let about = change.people.get_mut(&id(who)).expect("an entry for them");
    about.files = Some(ids(files.iter().copied()));
    change
}

/// Whose files stay valid when they get a role below 2.
fn listed() -> Vec<(String, Tale)> {
    let start = Tale::begin(&EVERYBODY);
    let file = |hash: u64, signer: u64, root: u64| FileSaid {
        hash: id(hash),
        signer: id(signer),
        root: id(root),
    };

    // B gives the Admin H a role that has no effect, and lists a file that
    // nobody has seen. H is lowered and brings it out.
    let about_an_admin = {
        let mut tale = start.clone();
        tale.0.files = vec![file(1, H, 1), file(2, H, 1)];
        let change = listing(tale.change(B, &[(H, VIEWER)]), H, &[1, 99]);
        tale.with([change])
    };
    let mut brought_out = about_an_admin.clone().then(O, &[(H, VIEWER)]);
    brought_out.0.files.push(file(99, H, 1));

    // E's file 99 has not arrived yet when B, who has the list by C, removes E.
    let viewer = {
        let tale = start.clone().with_files(3);
        let change = listing(tale.change(C, &[(E, VIEWER)]), E, &[1, 2, 99]);
        tale.with([change])
    };
    let mut removed = viewer.clone().then(B, &[(E, NOBODY)]);
    removed.0.files.push(file(99, E, 1));

    let two_lists = {
        let tale = start.clone().with_files(3);
        let one = listing(tale.change(C, &[(E, VIEWER)]), E, &[1, 2, 98, 99]);
        let other = listing(tale.change(B, &[(E, NOBODY)]), E, &[2, 3, 99]);
        tale.with([one, numbered(other, 3)])
    };
    // A file that counts and names what is not here, by an Editor and by a
    // Viewer who has it in the list.
    let names_what_is_not_here = {
        let mut tale = start.clone().with_files(1);
        (tale.0.files).extend([file(2, E, 77), file(3, W, 1), file(4, W, 77), file(5, W, 1)]);
        let change = listing(tale.change(C, &[(W, VIEWER)]), W, &[3, 4]);
        tale.with([change])
    };

    // H removes E and makes M a Viewer. The second files of both do not count
    // any more. That of M names this change, which is still here when it is
    // taken back.
    let refused = {
        let mut tale = start.clone();
        tale.0.files = vec![file(1, E, 1), file(2, E, 1), file(3, M, 1)];
        let change = tale.change(H, &[(E, NOBODY), (M, VIEWER)]);
        let mut tale = tale.with([listing(change, E, &[1, 99])]);
        tale.0.files.push(file(4, M, 2));
        tale
    };
    // The Owner lowers H, takes that back, and removes E in the same change.
    let made_again = {
        let change = refused.change_without(O, &[(H, EDITOR), (E, NOBODY)], &[2]);
        refused.clone().with([change])
    };
    let added = {
        let mut tale = start.clone().then(H, &[(X, EDITOR)]);
        tale.0.files.push(file(1, X, 2));
        tale
    };
    let one_of_two = {
        let tale = start.clone().with_files(3);
        let by_c = listing(tale.change(C, &[(E, VIEWER)]), E, &[1, 2, 98]);
        let by_h = listing(tale.change(H, &[(E, NOBODY)]), E, &[1, 3, 99]);
        tale.with([by_c, numbered(by_h, 3)])
    };
    // H makes the Viewer E an Editor again, so all files count. Without that the
    // list by C is in force.
    let answer = {
        let tale = start.clone().with_files(2);
        let by_c = listing(tale.change(C, &[(E, VIEWER)]), E, &[1, 98]);
        tale.with([by_c]).then(H, &[(E, EDITOR)])
    };
    let cases = [
        ("by-an-admin-for-an-admin", about_an_admin),
        ("by-an-admin-for-an-admin-who-is-lowered", brought_out),
        ("viewer-with-a-file-that-is-not-here", viewer),
        ("viewer-is-removed-and-the-file-arrives", removed),
        ("two-lists-in-force", two_lists),
        ("file-names-what-is-not-here", names_what_is_not_here),
        ("removal-to-take-back", refused),
        ("removal-taken-back-and-made-again", made_again),
        ("addition-to-take-back", added),
        ("one-of-two-removals-to-take-back", one_of_two),
        ("answer-to-take-back", answer),
    ];
    let named = cases.map(|(name, tale)| (format!("listed-{name}"), tale));
    named.into()
}

/// What an Admin had decided and what the lowering does not know. Of B, or of H,
/// unless something else is said.
fn unheard() -> Vec<(String, Tale)> {
    let start = Tale::begin(&EVERYBODY);
    // The changes in `lost` are made one after the other, by a device that has
    // not heard of the lowering, which is made by one that has none of them.
    let then_lowered = |lost: &Tale, lowered: &[(u64, u8)]| {
        let lowering = numbered(start.change(O, lowered), lost.next());
        lost.clone().with([lowering])
    };
    let one = |people: &[(u64, u8)]| start.clone().then(B, people);
    let lower_b = [(B, EDITOR)];

    // The third file has arrived since then.
    let removal = {
        let tale = start.clone().with_files(2).then(B, &[(E, NOBODY)]);
        then_lowered(&tale, &lower_b).with_files(1)
    };
    // By C, E is a Viewer whose first file counts. B had not heard of that, and
    // had listed one more that is not here.
    let not_counting = {
        let tale = start.clone().with_files(3);
        let viewer = listing(tale.change(C, &[(E, VIEWER)]), E, &[1, 3]);
        let removing = listing(tale.change(B, &[(E, NOBODY)]), E, &[1, 2, 99]);
        let lowering = numbered(tale.change(O, &lower_b), 4);
        tale.with([viewer, numbered(removing, 3), lowering])
    };

    // The third file is by A, and 99 is not here.
    let only_the_list_decides = {
        let mut tale = start.clone().with_files(3);
        tale.0.files[2].signer = id(A);
        let removing = listing(tale.change(B, &[(E, NOBODY)]), E, &[1, 3, 99]);
        then_lowered(&tale.with([removing]), &lower_b)
    };
    let names_ghost = {
        let mut tale = start.clone().with_files(2);
        tale.0.files[1].root = id(77);
        let removing = listing(tale.change(B, &[(E, NOBODY)]), E, &[1, 2]);
        then_lowered(&tale.with([removing]), &lower_b)
    };
    // C and H made E a Viewer at the same time, and B knew neither.
    let of_a_viewer = {
        let tale = start.clone().with_files(4);
        let by_c = listing(tale.change(C, &[(E, VIEWER)]), E, &[1, 2, 99]);
        let by_h = listing(tale.change(H, &[(E, VIEWER)]), E, &[1, 3, 99]);
        let by_b = listing(tale.change(B, &[(E, NOBODY)]), E, &[1, 2, 3, 99]);
        let made = [by_c, numbered(by_h, 3), numbered(by_b, 4)];
        then_lowered(&tale.with(made), &lower_b)
    };
    // The list of C is in force no more, since C made E an Editor again.
    let was_a_viewer = {
        let tale = start.clone().with_files(2);
        let viewer = listing(tale.change(C, &[(E, VIEWER)]), E, &[1]);
        let tale = tale.with([viewer]).then(C, &[(E, EDITOR)]);
        let lowering = numbered(tale.change(O, &lower_b), 5);
        let removing = listing(tale.change(B, &[(E, NOBODY)]), E, &[1, 2]);
        tale.with([removing, lowering])
    };

    // C has let in one more file since the first list.
    let of_a_viewer_with_a_later_list = {
        let tale = start.clone().with_files(2);
        let viewer = listing(tale.change(C, &[(E, VIEWER)]), E, &[1]);
        let by_c = tale.clone().with([viewer]);
        let again = listing(by_c.change(C, &[(E, VIEWER)]), E, &[1, 2]);
        let removing = listing(tale.change(B, &[(E, NOBODY)]), E, &[1, 2]);
        then_lowered(&by_c.with([again, numbered(removing, 4)]), &lower_b)
    };

    // H's word answers that of B and does not know the one by C, so E stays a
    // Viewer. If all of B counted, E would be an Editor.
    let all_answered = {
        let by_c = by_hand(2, C, [(E, VIEWER)], [1]);
        let by_b = by_hand(3, B, [(E, EDITOR)], [1, 2]);
        let by_h = by_hand(4, H, [(E, EDITOR)], [1, 3]);
        let lowering = by_hand(5, O, lower_b, [1, 2]);
        start.clone().with([by_c, by_b, by_h, lowering])
    };
    let answered = {
        let tale = one(&[(M, NOBODY)]).then(C, &[(M, VIEWER)]);
        then_lowered(&tale, &lower_b)
    };
    // C has heard of one of two only.
    let one_answered = {
        let removing = start.change(B, &[(M, NOBODY)]);
        let viewer = numbered(start.change(B, &[(M, VIEWER)]), 3);
        let by_c = start.clone().with([removing.clone()]);
        let by_c = numbered(by_c.change(C, &[(M, EDITOR)]), 4);
        then_lowered(&start.clone().with([removing, viewer, by_c]), &lower_b)
    };

    let admin_now = {
        let tale = one(&[(M, NOBODY), (X, EDITOR), (W, EDITOR)]);
        then_lowered(&tale, &[(B, EDITOR), (M, ADMIN), (X, ADMIN)])
    };
    let once_more = then_lowered(&one(&[(M, NOBODY), (X, EDITOR)]), &lower_b);
    let admin_again = once_more.clone().then(O, &[(B, ADMIN)]);
    // E has written under the removal, so it is kept. B knows it when they are an
    // Admin again and decide anew.
    let answered_by_themselves = {
        let removing = start.change(B, &[(M, NOBODY)]);
        let lowering = numbered(start.change(O, &lower_b), 3);
        let raising = start.clone().with([lowering]).then(O, &[(B, ADMIN)]);
        let mut tale = raising.with([removing]).with_files(1);
        tale.0.files[0].root = id(2);
        tale.then(B, &[(M, EDITOR)])
    };

    // Two devices of B, neither of which has heard of the other.
    let at_once = |other: u8| {
        let tale = start.clone().with_files(4);
        let one = listing(tale.change(B, &[(E, NOBODY)]), E, &[1, 2]);
        let other = listing(tale.change(B, &[(E, other)]), E, &[2, 3]);
        then_lowered(&tale.with([one, numbered(other, 3)]), &lower_b)
    };

    let one_without_a_list = {
        let tale = start.clone().with_files(2);
        let removing = listing(tale.change(B, &[(E, NOBODY)]), E, &[1, 2]);
        let editor = numbered(tale.change(B, &[(E, EDITOR)]), 3);
        then_lowered(&tale.with([removing, editor]), &lower_b)
    };

    let there = one(&[(W, EDITOR), (E, VIEWER)]);
    let and_back = there.clone().then(B, &[(W, VIEWER), (E, EDITOR)]);

    let removed_then_viewer = one(&[(M, NOBODY)]).then(B, &[(M, VIEWER)]);
    let viewer_then_editor = one(&[(X, VIEWER)]).then(B, &[(X, EDITOR)]);

    let viewer_then_removed = {
        let tale = start.clone().with_files(3);
        let viewer = listing(tale.change(B, &[(E, VIEWER)]), E, &[1, 2, 3]);
        let tale = tale.with([viewer]);
        let removing = listing(tale.change(B, &[(E, NOBODY)]), E, &[1, 2]);
        tale.with([removing])
    };
    // C removes E, and H makes E a Viewer at the same time. B has heard of the
    // first one only and makes E an Editor. With all of that E would be a Viewer.
    let one_of_two_is_known = {
        let by_c = start.change(C, &[(E, NOBODY)]);
        let by_h = numbered(start.change(H, &[(E, VIEWER)]), 3);
        let of_b = start.clone().with([by_c.clone()]);
        let by_b = numbered(of_b.change(B, &[(E, EDITOR)]), 4);
        then_lowered(&start.clone().with([by_c, by_h, by_b]), &lower_b)
    };
    // Only a word that knows the lowering would have an effect.
    let gave_to_themselves = {
        let lowered = start.clone().then(O, &[(B, VIEWER)]);
        lowered.with([by_hand(3, B, [(B, EDITOR)], [1, 2])])
    };

    let by_two = {
        let of_b = start.change(B, &[(M, NOBODY)]);
        let of_h = numbered(start.change(H, &[(M, VIEWER), (X, EDITOR)]), 3);
        let tale = start.clone().with([of_b, of_h]);
        then_lowered(&tale, &[(B, EDITOR), (H, EDITOR)])
    };
    let cases = [
        ("removal", removal),
        ("removal-lists-what-does-not-count-now", not_counting),
        (
            "removal-lists-what-is-not-here-or-by-another",
            only_the_list_decides,
        ),
        (
            "removal-lists-a-file-that-names-what-is-not-here",
            names_ghost,
        ),
        ("removal-of-a-viewer-with-two-lists-in-force", of_a_viewer),
        (
            "removal-of-a-viewer-with-a-later-list",
            of_a_viewer_with_a_later_list,
        ),
        ("removal-of-an-editor-who-was-a-viewer", was_a_viewer),
        ("addition", then_lowered(&one(&[(X, EDITOR)]), &lower_b)),
        ("everything-is-answered-by-others", all_answered),
        ("last-word-is-answered-by-another", answered),
        ("one-of-two-last-words-is-answered", one_answered),
        ("about-somebody-who-is-an-admin-now", admin_now),
        ("by-an-admin-who-is-one-again", admin_again),
        (
            "last-word-is-answered-by-themselves",
            answered_by_themselves,
        ),
        ("two-last-words-at-once", at_once(NOBODY)),
        ("two-last-words-with-two-roles", at_once(VIEWER)),
        ("two-last-words-and-one-list", one_without_a_list),
        ("other-roles", then_lowered(&there, &lower_b)),
        ("other-roles-and-back", then_lowered(&and_back, &lower_b)),
        (
            "removal-and-then-another-role",
            then_lowered(&removed_then_viewer, &lower_b),
        ),
        (
            "addition-and-then-another-role",
            then_lowered(&viewer_then_editor, &lower_b),
        ),
        (
            "another-role-and-then-removal",
            then_lowered(&viewer_then_removed, &lower_b),
        ),
        ("last-word-knows-one-of-two-others", one_of_two_is_known),
        ("by-two-former-admins", by_two),
        ("what-they-gave-to-themselves", gave_to_themselves),
        (
            "what-they-took-from-themselves",
            then_lowered(&one(&[(B, NOBODY)]), &lower_b),
        ),
    ];
    let named = cases.map(|(name, tale)| (format!("unheard-{name}"), tale));
    named.into()
}

fn numbers<'a>(ids: impl IntoIterator<Item = &'a Id>) -> Value {
    ids.into_iter().map(number).collect()
}

/// R3: what the next change has in `known` and in `older`, by whoever may make
/// one.
fn next_changes(arrived: &Arrived) -> Value {
    let roles = View::of(arrived).roles;
    let admins = roles.iter().filter(|(_, role)| **role >= ADMIN);
    let next = admins.map(|(who, _)| {
        let wanted = Wanted {
            hash: id(u64::MAX),
            signer: *who,
            people: BTreeMap::new(),
            taken_back: BTreeSet::new(),
        };
        let made = make(arrived, &wanted);
        json!({ "who": number(who), "known": numbers(&made.known), "older": numbers(&made.older) })
    });
    next.collect()
}

/// What is the rule is left out: no mark, and that everything opens.
fn inputs(arrived: &Arrived, order: &Order) -> Value {
    let entry = |(who, about): (&Id, &About)| {
        let mut entry = json!({ "who": number(who), "role": about.role });
        if let Some(files) = &about.files {
            entry["files"] = numbers(files);
        }
        if about.mark == 1 {
            entry["mark"] = 1.into();
        }
        entry
    };
    let change = |said: &Said| {
        let mut change = json!({
            "hash": number(&said.hash),
            "signer": number(&said.signer),
            "people": said.people.iter().map(entry).collect::<Value>(),
            "known": numbers(&said.known),
            "older": numbers(&said.older),
            "to": numbers(&said.to),
        });
        if !said.broken_for.is_empty() {
            change["broken_for"] = numbers(&said.broken_for);
        }
        if !said.sealed_opens {
            change["sealed_opens"] = false.into();
        }
        change
    };
    let file = |file: &FileSaid| {
        let [hash, signer, root] = [&file.hash, &file.signer, &file.root].map(number);
        json!({ "hash": hash, "signer": signer, "root": root })
    };
    json!({
        "owner": number(&arrived.owner),
        "changes": arrived.changes.iter().map(change).collect::<Value>(),
        "files": arrived.files.iter().map(file).collect::<Value>(),
        "other_order": order.value(),
    })
}

/// Another order in which the same things arrive: positions in the lists.
struct Order {
    changes: Vec<usize>,
    files: Vec<usize>,
}

impl Order {
    fn of(name: &str, arrived: &Arrived) -> Order {
        let mix = |what: &str, count: usize| {
            let mut order: Vec<_> = (0..count).collect();
            order.sort_by_key(|i| fixed::<8>(&format!("order of {name}, {what} {i}")));
            if order.is_sorted() {
                order.reverse();
            }
            order
        };
        Order {
            changes: mix("change", arrived.changes.len()),
            files: mix("file", arrived.files.len()),
        }
    }

    fn value(&self) -> Value {
        json!({ "changes": self.changes, "files": self.files })
    }

    fn apply(&self, arrived: &Arrived) -> Arrived {
        Arrived {
            owner: arrived.owner,
            changes: (self.changes.iter())
                .map(|i| arrived.changes[*i].clone())
                .collect(),
            files: self
                .files
                .iter()
                .map(|i| arrived.files[*i].clone())
                .collect(),
        }
    }
}

/// Much of a set has no effect on what holds, so a slip in copying it would not
/// be noticed. This is the hash of all of it, as CBOR.
fn digest(name: &str, arrived: &Arrived, order: &Order) -> [u8; 32] {
    use ciborium::Value;
    let one = |id: &Id| Value::from(number(id));
    let list = |ids: &BTreeSet<Id>| Value::Array(ids.iter().map(one).collect());
    let places = |places: &[usize]| {
        let places = places.iter().map(|i| Value::from(*i as u64));
        Value::Array(places.collect())
    };
    let entry = |(who, about): (&Id, &About)| {
        Value::Array(vec![
            one(who),
            about.role.into(),
            about.files.as_ref().map_or(Value::Null, list),
            about.mark.into(),
        ])
    };
    let change = |said: &Said| {
        Value::Array(vec![
            one(&said.hash),
            one(&said.signer),
            Value::Array(said.people.iter().map(entry).collect()),
            list(&said.known),
            list(&said.older),
            list(&said.to),
            list(&said.broken_for),
            said.sealed_opens.into(),
        ])
    };
    let file = |f: &FileSaid| Value::Array([&f.hash, &f.signer, &f.root].map(one).into());
    file_hash(&cbor::encode(vec![
        name.into(),
        one(&arrived.owner),
        Value::Array(arrived.changes.iter().map(change).collect()),
        Value::Array(arrived.files.iter().map(file).collect()),
        places(&order.changes),
        places(&order.files),
    ]))
}

/// What holds, and the same in the other order. `show` writes an identifier or
/// a hash.
fn holds(name: &str, arrived: &Arrived, order: &Order, show: &dyn Fn(&Id) -> Value) -> Value {
    let view = View::of(arrived);
    assert_eq!(View::of(&order.apply(arrived)), view, "{name}");
    let list = |ids: &BTreeSet<Id>| ids.iter().map(show).collect::<Value>();
    let person = |(who, role): (&Id, &u8)| {
        let mut person = Map::new();
        person.insert("who".into(), show(who));
        person.insert("role".into(), (*role).into());
        person.insert("opens".into(), list(&view.opens[who]));
        // Whoever is no member writes nothing.
        if *role >= VIEWER {
            let root = view.root_to_write.get(who).map_or(Value::Null, show);
            person.insert("root_to_write".into(), root);
            let makes = view.makes_a_root.contains(who);
            person.insert("makes_a_root".into(), makes.into());
        }
        Value::Object(person)
    };
    let missing = view.missing.iter().map(|(change, by)| {
        json!({ "change": show(change), "changes": list(&by.changes), "files": list(&by.files) })
    });
    let holders = (view.holders.iter())
        .map(|(change, who)| json!({ "change": show(change), "who": list(who) }));
    let unheard = view.unheard.iter().map(|asked| {
        let mut out = json!({
            "by": show(&asked.by),
            "who": show(&asked.who),
            "role": asked.role,
            "now": asked.now,
            "changes": list(&asked.changes),
        });
        if let Some(files) = &asked.files {
            out["files"] = list(files);
        }
        out
    });
    json!({
        "here": list(&view.here),
        "counts": list(&view.counts),
        "files": list(&view.files),
        "kept": list(&view.kept),
        "missing": missing.collect::<Value>(),
        "people": view.roles.iter().map(person).collect::<Value>(),
        "marked": list(&view.marked),
        "holders": holders.collect::<Value>(),
        "unheard": unheard.collect::<Value>(),
    })
}

/// For `signed-sets.json`: only as many people and files as each case needs,
/// because a key takes 3 KB.
pub(super) fn signed() -> Vec<Value> {
    let few = |who: &[u64]| -> Vec<_> {
        let is_there = |(p, _): &(u64, u8)| who.contains(p);
        EVERYBODY.into_iter().filter(is_there).collect()
    };
    let [.., shared_password] = one_shared_password();
    let cases = [
        (
            "1-removal-that-the-lowering-knows",
            removal_that_the_lowering_knows(&few(&[D, B, M])),
        ),
        (
            "5-addition-that-the-lowering-does-not-know",
            addition_that_the_lowering_does_not_know(&few(&[D, B])),
        ),
        (
            "6-removal-taken-back-by-the-owner",
            removal_taken_back(&few(&[D, H, E])),
        ),
        (
            "7-and-a-new-root-for-all",
            two_removals_at_once(&few(&[D, B, C, E, M])).then(C, &[]),
        ),
        (
            "9-second-removal-with-fewer-files",
            second_removal_with_fewer_files(&few(&[D, B, C, E]), 5, 2).with_files(1),
        ),
        ("11-shared-password-has-ended", shared_password),
        (
            "wrapping-for-an-identifier-like-the-owner",
            handed_to_one_like_the_owner(&few(&[D, B, A])),
        ),
    ];
    cases.map(|(name, tale)| sign(name, &tale.0)).into()
}

/// B hands the root to an identifier that begins like the Owner's. It has no
/// entry, so there is nobody with it.
fn handed_to_one_like_the_owner(cast: &[(u64, u8)]) -> Tale {
    let tale = Tale::begin(cast);
    let mut handing = tale.change(B, &[]);
    handing.to.insert(id(LIKE_THE_OWNER));
    tale.with([handing])
}

fn person(number: u64) -> Person {
    Person::new(&match number {
        O => "owner".into(),
        D => "owner for every day".into(),
        _ => format!("person {number}"),
    })
}

/// The same set as files. Its changes have to be in the order in which they
/// were made.
fn sign(name: &str, set: &Arrived) -> Value {
    let changes = || set.changes.iter();
    let people: BTreeMap<Id, Person> = changes()
        .flat_map(|change| change.people.keys())
        .map(|who| (*who, person(number(who))))
        .collect();
    let vault_id: [u8; 16] = *people[&set.owner].id.first_chunk().expect("16 of 32");
    let keys: Vec<_> = people.values().map(|p| p.keys.clone()).collect();

    let wrapped_for = |who: &Id| {
        if *who == id(LIKE_THE_OWNER) {
            let mut like: Id = fixed("an identifier like the Owner's");
            like[..16].copy_from_slice(&vault_id);
            return (like, person(LIKE_THE_OWNER).keys.kem);
        }
        (people[who].id, people[who].keys.kem.clone())
    };

    // From the numbers to the hashes, and to the root of each change.
    let mut made: BTreeMap<Id, (Id, [u8; 32])> = BTreeMap::new();
    let mut headers: BTreeMap<Id, Id> = BTreeMap::new();
    let mut signed = Arrived {
        owner: people[&set.owner].id,
        changes: Vec::new(),
        files: Vec::new(),
    };
    let (mut change_files, mut entry_files) = (Vec::new(), Vec::new());
    for said in changes() {
        let mut rng = Recorder::new(&format!("signed set {name}, change {}", number(&said.hash)));
        let entry = |(who, about): (&Id, &About)| Entry {
            keys: people[who].keys.clone(),
            role: about.role,
            files: (about.files.as_ref())
                .map(|files| files.iter().map(|file| headers[file]).collect()),
            mark: about.mark,
        };
        let draft = Draft {
            vault_id,
            people: said.people.iter().map(entry).collect(),
            known: said.known.iter().map(|change| made[change].0).collect(),
            older: (said.older.iter())
                .map(|change| (made[change].0, Secret::from_bytes(made[change].1)))
                .collect(),
            to: said.to.iter().map(wrapped_for).collect(),
            padding: said.people.contains_key(&set.owner).then_some(false),
        };
        let signer = &people[&said.signer].identity;
        let (file, root) = make_change_with(draft, signer, &mut |b| rng.fill(b)).expect(name);
        let stem = hex(&file_hash(&file));
        let change = read_change(&file, &stem, &vault_id, &keys).expect(name);
        made.insert(said.hash, (change.hash, *root.expose()));
        signed.changes.push(Said::by(&change));
        change_files.push(json!({ "file_name": format!("{stem}.clc"), "change": hex(&file) }));

        for file in set.files.iter().filter(|file| file.root == said.hash) {
            let number = number(&file.hash);
            let signer = &people[&file.signer];
            let entry = empty_file(name, number, signer, &vault_id, &made[&file.root]);
            headers.insert(file.hash, entry.header.hash());
            signed.files.push(FileSaid {
                hash: entry.header.hash(),
                signer: signer.id,
                root: entry.header.root,
            });
            entry_files.push(hex(&entry.encode()));
        }
    }
    let order = Order::of(name, &signed);
    let mut expected = holds(name, &signed, &order, &|id| hex(id).into());
    let mut roots: Vec<_> = made.values().collect();
    roots.sort();
    expected["roots"] = (roots.iter())
        .map(|(change, root)| json!({ "change": hex(change), "root": hex(root) }))
        .collect();
    let identities: Value = people.values().map(|person| hex(&person.seed)).collect();
    let inputs = json!({
        "vault_id": hex(&vault_id),
        "identities": identities,
        "changes": change_files,
        "files": entry_files,
        "other_order": order.value(),
    });
    vector(name, inputs, expected)
}

/// The header file of a file without content, in the root directory.
fn empty_file(
    set: &str,
    number: u64,
    signer: &Person,
    vault_id: &[u8; 16],
    (change, root): &(Id, [u8; 32]),
) -> EntryFile {
    let mut rng = Recorder::new(&format!("signed set {set}, file {number}"));
    let keys = RootKeys::of(&Secret::from_bytes(*root), vault_id);
    let file_id = fixed(&format!("signed set {set}, id of file {number}"));
    let key = Secret::from_bytes(fixed(&format!("signed set {set}, key of file {number}")));
    let name = encrypt_name(&keys.name_key, vault_id, &format!("file {number}"));
    let meta = EntryMeta::File {
        size: 0,
        mtime_ms: 1_700_000_000_000,
    };
    let header = FileHeader {
        kind: EntryKind::File,
        root: *change,
        file_id,
        parent_dir_id: *vault_id,
        enc_name_hash: file_hash(name.expect("a good name").as_bytes()),
        version: 1,
        plain_len: 0,
        wrapped_file_key: wrap_file_key_with(&keys, &file_id, &key, &mut |b| rng.fill(b)),
        meta_enc: seal_meta_with(&key, &file_id, &meta, &mut |b| rng.fill(b)).expect("good data"),
        merkle_root: merkle_root(&[]),
        signer: signer.id,
    };
    EntryFile {
        signature: sign_header(&header, vault_id, &signer.identity.signing),
        header,
        long_name: None,
        leaves: Vec::new(),
    }
}
