//! The sets of changes in `vectors/next`: what holds in the named ones, written
//! down by hand from the text, and whether the vectors would notice a rule that
//! is missing.

use std::{collections::BTreeMap, collections::BTreeSet, fs, path::Path};

use clatra_format_ref::{
    change_set::{OlderRoot, PublicKeys, is_owner, read_change},
    entry::EntryFile,
    header::verify_header,
    rules::{About, Arrived, FileSaid, Id, Probe, Question, Said, Unheard, View, Wanted, make},
    slots::Identity,
    types::Secret,
};
use data_encoding::HEXLOWER;
use serde_json::Value;

const O: u64 = 1;
const D: u64 = 2;
const B: u64 = 3;
const C: u64 = 4;
const H: u64 = 5;
const A: u64 = 6;
const E: u64 = 7;
const M: u64 = 8;
const W: u64 = 9;
const X: u64 = 10;
const N: u64 = 11;

fn vectors(file: &str) -> Vec<Value> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/next");
    serde_json::from_slice(&fs::read(dir.join(file)).unwrap()).unwrap()
}

fn list(v: &Value) -> &Vec<Value> {
    v.as_array().unwrap()
}

fn id(v: &Value) -> Id {
    match v.as_str() {
        Some(hex) => HEXLOWER.decode(hex.as_bytes()).unwrap().try_into().unwrap(),
        None => number(v.as_u64().unwrap()),
    }
}

fn number(number: u64) -> Id {
    let mut id = [0; 32];
    id[24..].copy_from_slice(&number.to_be_bytes());
    id
}

fn ids(v: &Value) -> BTreeSet<Id> {
    list(v).iter().map(id).collect()
}

fn numbers(numbers: impl IntoIterator<Item = u64>) -> BTreeSet<Id> {
    numbers.into_iter().map(number).collect()
}

fn hex(v: &Value) -> Vec<u8> {
    HEXLOWER.decode(v.as_str().unwrap().as_bytes()).unwrap()
}

fn arrived(inputs: &Value) -> Arrived {
    let about = |entry: &Value| About {
        role: entry["role"].as_u64().unwrap() as u8,
        files: entry.get("files").map(ids),
        mark: entry
            .get("mark")
            .map_or(0, |mark| mark.as_u64().unwrap() as u8),
    };
    let change = |change: &Value| Said {
        hash: id(&change["hash"]),
        signer: id(&change["signer"]),
        people: (list(&change["people"]).iter())
            .map(|entry| (id(&entry["who"]), about(entry)))
            .collect(),
        known: ids(&change["known"]),
        older: ids(&change["older"]),
        to: ids(&change["to"]),
        broken_for: change.get("broken_for").map(ids).unwrap_or_default(),
        sealed_opens: change.get("sealed_opens").is_none(),
    };
    let file = |file: &Value| FileSaid {
        hash: id(&file["hash"]),
        signer: id(&file["signer"]),
        root: id(&file["root"]),
    };
    Arrived {
        owner: id(&inputs["owner"]),
        changes: list(&inputs["changes"]).iter().map(change).collect(),
        files: list(&inputs["files"]).iter().map(file).collect(),
    }
}

fn in_other_order(arrived: &Arrived, order: &Value) -> Arrived {
    let places = |v: &Value| -> Vec<usize> {
        let places: Vec<_> = (list(v).iter())
            .map(|i| i.as_u64().unwrap() as usize)
            .collect();
        let mut sorted = places.clone();
        sorted.sort();
        assert!(sorted.into_iter().eq(0..places.len()), "every place once");
        assert!(places.len() < 2 || !places.is_sorted(), "another order");
        places
    };
    let (changes, files) = (places(&order["changes"]), places(&order["files"]));
    assert_eq!(changes.len(), arrived.changes.len());
    assert_eq!(files.len(), arrived.files.len());
    Arrived {
        owner: arrived.owner,
        changes: (changes.iter())
            .map(|i| arrived.changes[*i].clone())
            .collect(),
        files: files.iter().map(|i| arrived.files[*i].clone()).collect(),
    }
}

/// R3: `known` and `older` of the next change by this person.
fn next_change(arrived: &Arrived, signer: Id) -> (BTreeSet<Id>, BTreeSet<Id>) {
    let wanted = Wanted {
        hash: number(u64::MAX),
        signer,
        people: BTreeMap::new(),
        taken_back: BTreeSet::new(),
    };
    let made = make(arrived, &wanted);
    (made.known, made.older)
}

/// The list that this person has if they get role 0 now, in a change that takes
/// back everything by somebody.
fn files_to_list(arrived: &Arrived, who: Id, without: Option<Id>) -> BTreeSet<Id> {
    let theirs = arrived.changes.iter().filter(|c| Some(c.signer) == without);
    let wanted = Wanted {
        hash: number(u64::MAX),
        signer: arrived.owner,
        people: BTreeMap::from([(who, (0, 0))]),
        taken_back: theirs.map(|change| change.hash).collect(),
    };
    make(arrived, &wanted).people[&who].files.clone().unwrap()
}

fn is_as_expected(view: &View, e: &Value, name: &Value) {
    assert_eq!(view.here, ids(&e["here"]), "{name}");
    assert_eq!(view.counts, ids(&e["counts"]), "{name}");
    assert_eq!(view.files, ids(&e["files"]), "{name}");
    assert_eq!(view.kept, ids(&e["kept"]), "{name}");
    assert_eq!(view.marked, ids(&e["marked"]), "{name}");
    let missing = list(&e["missing"]).iter();
    let missing = missing.map(|m| (id(&m["change"]), (ids(&m["changes"]), ids(&m["files"]))));
    let of_view = view.missing.clone().into_iter();
    let of_view = of_view.map(|(change, by)| (change, (by.changes, by.files)));
    assert!(of_view.eq(missing), "{name}");
    let holders = list(&e["holders"]).iter();
    let holders = holders.map(|h| (id(&h["change"]), ids(&h["who"])));
    assert!(view.holders.clone().into_iter().eq(holders), "{name}");
    let unheard = list(&e["unheard"]).iter().map(|asked| Unheard {
        by: id(&asked["by"]),
        who: id(&asked["who"]),
        role: asked["role"].as_u64().unwrap() as u8,
        now: asked["now"].as_u64().unwrap() as u8,
        changes: ids(&asked["changes"]),
        files: asked.get("files").map(ids),
    });
    assert!(view.unheard.iter().cloned().eq(unheard), "{name}");
    assert_eq!(view.roles.len(), list(&e["people"]).len(), "{name}");
    for person in list(&e["people"]) {
        let who = id(&person["who"]);
        let role = view.roles[&who];
        assert_eq!(person["role"], role, "{name}");
        assert_eq!(view.opens[&who], ids(&person["opens"]), "{name}");
        assert_eq!(person.get("root_to_write").is_some(), role > 0, "{name}");
        if role > 0 {
            let root = &person["root_to_write"];
            let root = (!root.is_null()).then(|| id(root));
            assert_eq!(view.root_to_write.get(&who).copied(), root, "{name}");
            let makes = view.makes_a_root.contains(&who);
            assert_eq!(person["makes_a_root"], makes, "{name}");
        }
    }
}

#[test]
fn sets_in_both_orders() {
    for v in vectors("sets.json") {
        let arrived = arrived(&v["inputs"]);
        is_as_expected(&View::of(&arrived), &v["expected"], &v["name"]);
        let other = in_other_order(&arrived, &v["inputs"]["other_order"]);
        is_as_expected(&View::of(&other), &v["expected"], &v["name"]);

        let gone_on = v["name"].as_str().unwrap().starts_with("gone-on-");
        let next = v["expected"].get("next_changes");
        assert_eq!(next.is_some(), gone_on, "{}", v["name"]);
        for next in next.map(list).into_iter().flatten() {
            let expected = (ids(&next["known"]), ids(&next["older"]));
            assert_eq!(next_change(&arrived, id(&next["who"])), expected);
            assert_eq!(next_change(&other, id(&next["who"])), expected);
        }

        let listed = v["name"].as_str().unwrap().starts_with("listed-");
        let next = v["expected"].get("next_files");
        assert_eq!(next.is_some(), listed, "{}", v["name"]);
        for next in next.map(list).into_iter().flatten() {
            let (who, expected) = (id(&next["who"]), ids(&next["files"]));
            assert_eq!(files_to_list(&arrived, who, None), expected);
            assert_eq!(files_to_list(&other, who, None), expected);
        }
        let without = v["expected"].get("next_files_without");
        assert_eq!(without.is_some(), listed, "{}", v["name"]);
        for next in without.map(list).into_iter().flatten() {
            let (who, by) = (id(&next["who"]), Some(id(&next["by"])));
            assert_eq!(files_to_list(&arrived, who, by), ids(&next["files"]));
            assert_eq!(files_to_list(&other, who, by), ids(&next["files"]));
        }
    }
}

/// The view of the case with this name.
struct Case(View);

impl Case {
    fn role(&self, who: u64) -> u8 {
        *self.0.roles.get(&number(who)).unwrap_or(&0)
    }

    fn roles(&self, people: &[u64]) -> Vec<u8> {
        people.iter().map(|who| self.role(*who)).collect()
    }

    /// The root that all members use.
    fn root(&self) -> Option<u64> {
        let members = self.0.roles.iter().filter(|(_, role)| **role > 0);
        let roots: BTreeSet<_> = members
            .map(|(who, _)| self.0.root_to_write.get(who).copied())
            .collect();
        assert_eq!(roots.len(), 1, "one for all");
        let root = roots.into_iter().next().unwrap()?;
        Some(u64::from_be_bytes(root[24..].try_into().unwrap()))
    }

    fn opens(&self, who: u64) -> BTreeSet<Id> {
        self.0.opens[&number(who)].clone()
    }
}

#[test]
fn named_sets_by_hand() {
    let sets: BTreeMap<String, View> = (vectors("sets.json").iter())
        .map(|v| {
            let name = v["name"].as_str().unwrap().to_string();
            (name, View::of(&arrived(&v["inputs"])))
        })
        .collect();
    let case = |name: &str| Case(sets[name].clone());
    let all = |to: u64| numbers(1..=to);

    let c = case("1-removal-that-the-lowering-knows");
    assert_eq!(
        c.roles(&[O, D, B, C, H, A, E, M, W]),
        [4, 3, 2, 3, 3, 2, 2, 0, 1]
    );
    assert_eq!((c.0.counts.clone(), c.root()), (all(3), Some(3)));

    // The price: M is back until somebody answers.
    let c = case("2-removal-that-the-lowering-does-not-know");
    assert_eq!(c.roles(&[B, M]), [2, 2]);
    assert_eq!(c.0.counts, numbers([1, 3]));
    let c = case("2-and-another-admin-removes-them");
    assert_eq!((c.role(M), c.root()), (0, Some(4)));
    assert!(!c.opens(M).contains(&number(4)));

    let c = case("3-former-admin-makes-199-changes");
    assert_eq!(c.0.here.len(), 201);
    assert_eq!((c.0.counts.clone(), c.0.kept.clone()), (all(2), all(2)));
    assert_eq!(c.roles(&[H, E, X]), [2, 2, 0]);
    assert_eq!(c.root(), Some(2));
    assert!(c.0.missing.is_empty() && c.0.makes_a_root.is_empty());

    // What was signed in between does not come back.
    let c = case("4-former-admin-is-admin-again");
    assert_eq!(c.roles(&[H, E, X]), [3, 2, 0]);
    assert_eq!(c.0.counts, numbers([1, 2, 8]));
    let c = case("4-and-removes-somebody");
    assert_eq!(c.roles(&[H, E, X]), [3, 0, 0]);
    assert_eq!(c.0.counts, numbers([1, 2, 8, 9]));

    let c = case("5-addition-that-the-lowering-does-not-know");
    assert_eq!(c.roles(&[B, X]), [2, 0]);
    assert_eq!((c.opens(X), c.root()), (numbers([]), Some(3)));

    let c = case("6-removal-taken-back-by-the-owner");
    assert_eq!(c.roles(&[E, H]), [2, 1]);
    assert_eq!(c.0.counts, numbers([1, 3]));

    let c = case("7-two-removals-at-the-same-moment");
    assert_eq!((c.roles(&[E, M]), c.root()), (vec![0, 0], None));
    assert_eq!(c.0.makes_a_root, numbers([O, D, B, C, H]));
    let c = case("7-and-a-new-root-for-all");
    assert_eq!(c.root(), Some(4));
    assert!(c.0.makes_a_root.is_empty());

    let c = case("8-removal-that-is-kept-away");
    assert_eq!(c.roles(&[M, X]), [2, 1]);
    assert_eq!(c.0.missing.len(), 1);
    assert_eq!(c.0.missing[&number(2)].changes, numbers([3]));

    let c = case("9-second-removal-with-fewer-files");
    assert_eq!((c.role(E), c.0.files.clone()), (0, all(100)));
    let c = case("10-file-signed-after-the-removal");
    assert_eq!((c.role(E), c.0.files.clone()), (0, all(100)));

    let c = case("11-one-shared-password");
    assert_eq!((c.role(D), c.root()), (2, Some(1)));
    assert_eq!(c.0.marked, numbers([D]));
    let c = case("11-first-invitation");
    assert_eq!((c.roles(&[D, N]), c.root()), (vec![2, 3], Some(2)));
    assert_eq!(c.0.marked, numbers([N]));
    let c = case("11-shared-password-has-ended");
    assert_eq!((c.roles(&[D, N]), c.root()), (vec![0, 3], Some(3)));
    assert_eq!((c.opens(O), c.opens(D)), (all(3), all(2)));

    let c = case("12-exactly-one-has-mark-1");
    assert_eq!(
        (c.roles(&[O, D, A]), c.0.marked.clone()),
        (vec![4, 3, 2], numbers([D]))
    );

    // The three that belong to 12 and are no changes at all.
    let invalid = vectors("invalid.json");
    for name in ["owner-without-mark-1", "owner-with-mark-1-twice", "mark-2"] {
        let name = format!("decode-change-{name}");
        let case = invalid.iter().find(|v| v["name"] == *name);
        assert_eq!(case.expect(&name)["expected"]["error"], "Malformed");
    }

    let c = case("extra-admin-again-by-way-of-one-other-change");
    assert_eq!((c.roles(&[H, E]), c.0.counts.clone()), (vec![3, 0], all(5)));
    let c = case("extra-admin-again-by-way-of-two-other-changes");
    assert_eq!((c.roles(&[H, E]), c.0.counts.clone()), (vec![3, 0], all(6)));
    // The Owner's last word does not answer the lowering, so both are in force.
    let c = case("extra-change-between-is-about-somebody-else");
    assert_eq!((c.roles(&[H, E]), c.0.counts.clone()), (vec![0, 1], all(4)));
    let marked = |name: &str| case(&format!("extra-mark-1-{name}")).0.marked;
    assert_eq!(marked("goes-to-two-at-the-same-time"), numbers([C, A]));
    assert_eq!(
        marked("is-taken-and-confirmed-at-the-same-time"),
        numbers([A])
    );
    assert_eq!(marked("is-left-with-nobody"), numbers([]));
    // The second one gives D less, so it is a lowering.
    let c = case("extra-two-changes-with-an-entry-for-the-owner");
    assert_eq!(c.roles(&[O, D, B, X]), [4, 2, 3, 2]);
    assert_eq!(c.0.marked, numbers([D]));
    let c = case("extra-nothing-is-here-without-an-entry-for-the-owner");
    assert!(c.0.here.is_empty() && c.0.files.is_empty() && c.0.missing.is_empty());
    assert_eq!(c.0.roles, BTreeMap::from([(number(O), 0)]));
    // R1 looks only at changes that count, so it does not see that M has it.
    let c = case("extra-root-in-use-is-handed-to-somebody-removed");
    assert_eq!((c.role(M), c.root()), (0, Some(4)));
    assert!(!c.0.counts.contains(&number(5)) && c.0.kept.contains(&number(5)));
    assert!(c.opens(M).contains(&number(4)));

    // The office of C names a change by B that knows the lowering, not a change
    // by the Owner.
    let c = case("extra-way-to-the-lowering-goes-over-an-admin");
    assert_eq!(c.roles(&[O, D, B, C, X]), [4, 2, 3, 2, 0]);
    assert_eq!((c.0.here.clone(), c.0.counts.clone()), (all(5), all(4)));
    assert_eq!((c.0.kept.clone(), c.root()), (all(4), Some(3)));
    // B knows a change that knows the new office, but not the office.
    let c = case("extra-new-office-is-known-only-by-way-of-another-change");
    assert_eq!(c.roles(&[O, D, B, X]), [4, 2, 3, 0]);
    assert_eq!((c.0.here.clone(), c.0.counts.clone()), (all(5), all(4)));
    assert_eq!((c.0.kept.clone(), c.root()), (all(4), Some(4)));
    // The last change knows most, but not the lowering.
    let c = case("extra-lowering-is-known-only-by-way-of-another-change");
    assert_eq!(c.roles(&[O, D, B, C]), [4, 2, 3, 2]);
    assert_eq!((c.0.counts.clone(), c.root()), (all(5), Some(3)));
    assert!(c.0.makes_a_root.is_empty());
    // Only the Owner's changes decide about the mark, and there is one.
    let c = case("extra-mark-1-stays-with-somebody-removed");
    assert_eq!(c.roles(&[O, D, B]), [4, 0, 3]);
    assert_eq!((c.0.marked.clone(), c.root()), (numbers([D]), Some(2)));
    assert_eq!(c.opens(D), numbers([1]));
}

/// "Roots of somebody who knew more", written down by hand from the text.
#[test]
fn sets_of_devices_that_have_gone_on() {
    let sets: BTreeMap<String, Arrived> = (vectors("sets.json").iter())
        .map(|v| (v["name"].as_str().unwrap().into(), arrived(&v["inputs"])))
        .collect();
    let case = |name: &str| Case(View::of(&sets[name]));
    let root_of = |case: &Case, who: u64| case.0.root_to_write.get(&number(who)).copied();
    let nobody_makes_one = |case: &Case| case.0.makes_a_root.is_empty();
    let next = |name: &str, who: u64| next_change(&sets[name], number(who));

    // H does not know that M is gone, or that H is no Admin. The root by C is
    // the one to write under, M lacks it, and H does not hand it on.
    for missing in ["a-removal-and-the-own-lowering", "a-removal"] {
        let name = format!("gone-on-without-{missing}");
        let c = case(&name);
        assert_eq!(c.roles(&[H, M]), [3, 2]);
        assert_eq!(c.0.knew_more, numbers([3]));
        assert_eq!(root_of(&c, H), Some(number(3)));
        assert_eq!(root_of(&c, M), Some(number(1)));
        assert!(nobody_makes_one(&c));
        assert_eq!(next(&name, H), (numbers([3]), numbers([1])));
    }
    // What H makes goes to M as well, and until C makes the next one H writes
    // under it. For the others nothing changes, whether it counts or not.
    for (missing, role, counts) in [
        ("both", 2, numbers(1..=3)),
        ("a-removal", 3, numbers(1..=4)),
    ] {
        let c = case(&format!("gone-on-without-{missing}-and-made-a-change"));
        assert_eq!((c.root(), nobody_makes_one(&c)), (Some(4), true));
        assert!(!c.opens(M).contains(&number(3)));
        let c = case(&format!(
            "gone-on-without-{missing}-and-the-change-reaches-others"
        ));
        assert_eq!(c.roles(&[H, M]), [role, 0]);
        assert_eq!((c.0.counts.clone(), c.root()), (counts, Some(3)));
        assert!(!c.opens(M).contains(&number(3)));
        assert!(nobody_makes_one(&c) && c.0.knew_more.is_empty());
    }

    // X, whom H does not know, has the root by C and out of it the first one.
    let c = case("gone-on-without-an-addition");
    assert_eq!((c.role(X), c.root()), (0, Some(3)));
    assert!(nobody_makes_one(&c));
    let c = case("gone-on-without-an-addition-and-a-wrapping-is-broken");
    assert!(c.0.holders[&number(1)].contains(&number(X)));
    assert_eq!(
        (root_of(&c, A), root_of(&c, E)),
        (Some(number(1)), Some(number(3)))
    );
    // X lacks what H made, so there is a new root as soon as X is known.
    let c = case("gone-on-without-an-addition-and-the-change-reaches-others");
    assert_eq!((c.role(X), c.root()), (2, Some(3)));
    assert_eq!(c.0.makes_a_root, numbers([O, D, B, C, H]));
    let c = case("gone-on-without-an-addition-and-a-new-root-for-all");
    assert_eq!((c.root(), nobody_makes_one(&c)), (Some(5), true));

    // Most members lack the root of H, which C named: no reason for a new one.
    let name = "gone-on-change-without-office-names-what-is-not-here";
    let c = case(name);
    assert_eq!(
        (c.0.counts.clone(), c.0.kept.clone()),
        (numbers([1, 2, 4]), numbers(1..=4))
    );
    assert!(c.0.missing.is_empty() && c.opens(C).contains(&number(3)));
    assert_eq!((c.root(), nobody_makes_one(&c)), (Some(2), true));
    assert_eq!(next(name, C), (numbers([3]), numbers([1, 2, 4])));
    // Nor is that of a former Admin whose change counts.
    let name = "gone-on-former-admin-named-what-nobody-misses";
    let c = case(name);
    assert!(c.0.missing.is_empty() && c.0.counts.contains(&number(2)));
    assert_eq!(c.0.knew_more, numbers([2]));
    assert_eq!((c.root(), nobody_makes_one(&c)), (Some(3), true));
    assert_eq!(next(name, C), (numbers([2]), numbers([1, 3])));
    // M is removed, as only C knew, who is no Admin any more. M gets the root
    // by the Owner, who does not know it, but not the one by C.
    let name = "gone-on-without-a-removal-and-who-named-it-is-lowered";
    let c = case(name);
    assert_eq!(c.roles(&[C, M]), [2, 2]);
    assert!(c.0.missing.is_empty() && c.0.counts.contains(&number(3)));
    assert_eq!((c.root(), nobody_makes_one(&c)), (Some(4), true));
    assert_eq!(c.opens(M), numbers([1, 4]));
    assert_eq!(next(name, O), (numbers([3]), numbers([1, 4])));

    // The root by 4 is no root to write under. What 4 hands on does not count
    // against the one by 3 all the same.
    let name = "gone-on-who-knew-more-does-not-name-a-removal";
    let c = case(name);
    assert_eq!((c.role(M), c.0.knew_more.clone()), (0, numbers([4])));
    assert!(c.0.holders[&number(3)].contains(&number(M)));
    assert_eq!((c.root(), nobody_makes_one(&c)), (Some(3), true));
    assert_eq!(next(name, C), (numbers([4]), numbers(1..=3)));

    // Each of the two roots is that of a removal, and does not know the other.
    let c = case("extra-two-remove-the-same-person-at-once");
    assert_eq!((c.role(M), c.root()), (0, None));
    assert_eq!(c.0.makes_a_root, numbers([O, D, B, C, H]));
    let c = case("extra-two-remove-the-same-person-and-a-new-root");
    assert_eq!((c.root(), nobody_makes_one(&c)), (Some(4), true));
    // The change of 4 knows more, and only members have its root.
    let c = case("extra-root-in-use-does-not-know-a-removal");
    assert_eq!((c.root(), nobody_makes_one(&c)), (Some(2), true));
    // Also a removal that is answered has to be known, and by the change itself.
    let c = case("extra-root-in-use-does-not-know-a-removal-taken-back");
    assert_eq!((c.role(M), c.root()), (2, Some(3)));
}

#[test]
fn sets_of_files_that_are_listed() {
    let sets = vectors("sets.json");
    let expected: &[(&str, u64, &[u64], &[u64])] = &[
        // 99 was listed by an Admin for another one, so nobody keeps it, and it
        // does not count when it is brought out after the lowering.
        ("by-an-admin-for-an-admin", H, &[1, 2], &[1, 2]),
        (
            "by-an-admin-for-an-admin-who-is-lowered",
            H,
            &[1, 2],
            &[1, 2],
        ),
        // For a Viewer it stays in the list, and counts when it arrives.
        (
            "viewer-with-a-file-that-is-not-here",
            E,
            &[1, 2, 99],
            &[1, 2],
        ),
        (
            "viewer-is-removed-and-the-file-arrives",
            E,
            &[1, 2, 99],
            &[1, 2, 99],
        ),
        ("two-lists-in-force", E, &[2, 99], &[2]),
        ("file-names-what-is-not-here", E, &[1], &[1, 2, 3, 4]),
        ("file-names-what-is-not-here", W, &[3, 4], &[1, 2, 3, 4]),
    ];
    for (name, who, listed, counting) in expected {
        let name = format!("listed-{name}");
        let set = sets.iter().find(|v| v["name"] == *name).expect(&name);
        let arrived = arrived(&set["inputs"]);
        let listed = numbers(listed.iter().copied());
        let of_now = files_to_list(&arrived, number(*who), None);
        assert_eq!(of_now, listed, "{name}");
        let counting = numbers(counting.iter().copied());
        assert_eq!(View::of(&arrived).files, counting, "{name}");
    }
}

/// The set, whose changes are taken back, about whom, the list now and the one
/// then.
type Without<'a> = (&'a str, u64, u64, &'a [u64], &'a [u64]);

#[test]
fn lists_without_what_is_taken_back() {
    let sets = vectors("sets.json");
    let expected: &[Without] = &[
        // E is an Editor then, so 2 stays and 99, which nobody has seen, does not.
        ("removal", H, E, &[1, 99], &[1, 2]),
        // The change that is taken back is still here, and 4 names it.
        ("removal", H, M, &[3], &[3, 4]),
        ("addition", H, X, &[1], &[]),
        ("one-of-two-removals", H, E, &[1], &[1, 2, 98]),
        ("one-of-two-removals", C, E, &[1], &[1, 3, 99]),
        ("answer", H, E, &[1, 2], &[1, 98]),
    ];
    for (name, by, who, now, then) in expected {
        let name = format!("listed-{name}-to-take-back");
        let set = sets.iter().find(|v| v["name"] == *name).expect(&name);
        let arrived = arrived(&set["inputs"]);
        let list = |without| files_to_list(&arrived, number(*who), without);
        assert_eq!(list(None), numbers(now.iter().copied()), "{name}");
        let without = list(Some(number(*by)));
        assert_eq!(without, numbers(then.iter().copied()), "{name}");
    }

    // Taken back and removed again in one change: E never gets a root by it, and
    // all files stay that were here.
    let name = "listed-removal-taken-back-and-made-again";
    let set = sets.iter().find(|v| v["name"] == name).expect(name);
    let arrived = arrived(&set["inputs"]);
    let last = arrived.changes.last().unwrap();
    assert_eq!(last.people[&number(E)].files, Some(numbers([1, 2])));
    assert!(!last.to.contains(&number(E)) && last.to.contains(&number(M)));
    assert_eq!(View::of(&arrived).files, numbers(1..=4));
}

/// Whose word, about whom, the role by it, the role now, the changes behind it,
/// and for a removal the files.
type Asked<'a> = (u64, u64, u8, u8, &'a [u64], Option<&'a [u64]>);

#[test]
fn sets_of_what_the_lowering_did_not_know() {
    let sets = vectors("sets.json");
    let asked = |name: &str| {
        let set = sets.iter().find(|v| v["name"] == name).expect(name);
        View::of(&arrived(&set["inputs"])).unheard
    };
    let none: &[u64] = &[];
    let expected: &[(&str, &[Asked])] = &[
        ("removal", &[(B, E, 0, 2, &[2], Some(&[1, 2]))]),
        // C's list has 1 and 3, that of B 1, 2 and 99.
        (
            "removal-lists-what-does-not-count-now",
            &[(B, E, 0, 1, &[3], Some(&[1]))],
        ),
        (
            "removal-lists-what-is-not-here-or-by-another",
            &[(B, E, 0, 2, &[2], Some(&[1]))],
        ),
        (
            "removal-lists-a-file-that-names-what-is-not-here",
            &[(B, E, 0, 2, &[2], Some(&[1]))],
        ),
        (
            "removal-of-a-viewer-with-two-lists-in-force",
            &[(B, E, 0, 1, &[4], Some(&[1, 99]))],
        ),
        (
            "removal-of-a-viewer-with-a-later-list",
            &[(B, E, 0, 1, &[4], Some(&[1, 2]))],
        ),
        (
            "removal-of-an-editor-who-was-a-viewer",
            &[(B, E, 0, 2, &[4], Some(&[1, 2]))],
        ),
        ("addition", &[(B, X, 2, 0, &[2], None)]),
        // E is a Viewer and would be an Editor if all of B counted, but it is H
        // who had the last word.
        ("everything-is-answered-by-others", &[]),
        ("last-word-is-answered-by-another", &[]),
        (
            "one-of-two-last-words-is-answered",
            &[(B, M, 1, 2, &[3], Some(none))],
        ),
        (
            "about-somebody-who-is-an-admin-now",
            &[(B, W, 2, 1, &[2], None)],
        ),
        (
            "by-an-admin-who-is-one-again",
            &[(B, M, 0, 2, &[2], Some(none)), (B, X, 2, 0, &[2], None)],
        ),
        ("last-word-is-answered-by-themselves", &[]),
        (
            "two-last-words-at-once",
            &[(B, E, 0, 2, &[2, 3], Some(&[2]))],
        ),
        (
            "two-last-words-with-two-roles",
            &[(B, E, 0, 2, &[2, 3], Some(&[2]))],
        ),
        (
            "two-last-words-and-one-list",
            &[(B, E, 0, 2, &[2, 3], Some(&[1, 2]))],
        ),
        (
            "other-roles",
            &[(B, E, 1, 2, &[2], Some(none)), (B, W, 2, 1, &[2], None)],
        ),
        ("other-roles-and-back", &[]),
        (
            "removal-and-then-another-role",
            &[(B, M, 1, 2, &[3], Some(none))],
        ),
        (
            "addition-and-then-another-role",
            &[(B, X, 2, 0, &[3], None)],
        ),
        (
            "another-role-and-then-removal",
            &[(B, E, 0, 2, &[3], Some(&[1, 2]))],
        ),
        // B's word was that E is an Editor, also if E would only be a Viewer.
        (
            "last-word-knows-one-of-two-others",
            &[(B, E, 2, 0, &[4], None)],
        ),
        (
            "by-two-former-admins",
            &[
                (B, M, 0, 2, &[2], Some(none)),
                (H, M, 1, 2, &[3], Some(none)),
                (H, X, 2, 0, &[3], None),
            ],
        ),
        ("what-they-gave-to-themselves", &[]),
        ("what-they-took-from-themselves", &[]),
    ];
    let of_the_group = |v: &&Value| v["name"].as_str().unwrap().starts_with("unheard-");
    assert_eq!(sets.iter().filter(of_the_group).count(), expected.len());
    for (name, expected) in expected {
        let expected = expected
            .iter()
            .map(|(by, who, role, now, changes, files)| Unheard {
                by: number(*by),
                who: number(*who),
                role: *role,
                now: *now,
                changes: numbers(changes.iter().copied()),
                files: files.map(|files| numbers(files.iter().copied())),
            });
        assert!(
            asked(&format!("unheard-{name}")).into_iter().eq(expected),
            "{name}"
        );
    }
}

/// Every branch of the rules is taken in at least five sets, and in each of
/// them the vectors notice a rule that is switched off.
#[test]
fn every_branch_is_taken_and_noticed() {
    let mut taken: BTreeMap<(Question, bool), (u32, u32)> = BTreeMap::new();
    let sets = vectors("sets.json");
    let is_random = |v: &&Value| v["name"].as_str().unwrap().starts_with("random-");
    assert_eq!(sets.iter().filter(is_random).count(), 328);
    for v in &sets {
        let arrived = arrived(&v["inputs"]);
        let probe = Probe::default();
        let view = View::with(&arrived, &probe);
        for (question, answer) in probe.taken() {
            let (count, noticed) = taken.entry((question, answer)).or_default();
            *count += 1;
            // Working everything out again is slow, and five times are enough.
            if *noticed < 5 {
                let mut wrong = View::with(&arrived, &Probe::always(question, !answer));
                // The vectors do not say who knew more, only what follows from it.
                wrong.knew_more = view.knew_more.clone();
                *noticed += u32::from(wrong != view);
            }
        }
    }
    let questions: BTreeSet<_> = taken.keys().map(|(question, _)| *question).collect();
    assert_eq!(questions.len(), Question::ALL.len());
    for question in Question::ALL {
        for answer in [true, false] {
            let (count, noticed) = taken.get(&(question, answer)).unwrap_or(&(0, 0));
            println!("{question:?} {answer}: {count}, noticed in {noticed} (counted up to 5)");
            assert!(*count >= 5, "{question:?} is {answer} only {count} times");
            assert!(
                *noticed > 0,
                "nothing notices that {question:?} is not {answer}"
            );
        }
    }
}

/// From the bytes: signatures, hashes, and the roots that each person really
/// opens.
#[test]
fn signed_sets_are_read() {
    let sets = vectors("signed-sets.json");
    assert_eq!(sets.len(), 7);
    for v in &sets {
        let (i, e, name) = (&v["inputs"], &v["expected"], &v["name"]);
        let vault_id: [u8; 16] = hex(&i["vault_id"]).try_into().unwrap();
        let people: Vec<_> = (list(&i["identities"]).iter())
            .map(|seed| Identity::from_seed(&Secret::from_bytes(hex(seed).try_into().unwrap())))
            .collect();
        // Nobody's keys are known before the change that gives them is read, so
        // the changes are tried until none is left.
        let mut here: Vec<PublicKeys> = Vec::new();
        let mut left: Vec<_> = list(&i["changes"]).iter().collect();
        let mut changes = BTreeMap::new();
        while !left.is_empty() {
            let before = left.len();
            left.retain(|file| {
                let stem = file["file_name"].as_str().unwrap();
                let stem = stem.strip_suffix(".clc").unwrap();
                match read_change(&hex(&file["change"]), stem, &vault_id, &here) {
                    Ok(change) => {
                        here.extend(change.body.people.iter().map(|entry| entry.keys.clone()));
                        changes.insert(change.hash, change);
                        false
                    }
                    Err(_) => true,
                }
            });
            assert!(left.len() < before, "{name}");
        }
        let in_file_order = list(&i["changes"]).iter().map(|file| {
            let stem = file["file_name"].as_str().unwrap();
            Said::by(&changes[&id(&stem.strip_suffix(".clc").unwrap().into())])
        });
        let file = |file: &Value| {
            let entry = EntryFile::decode(&hex(file)).unwrap();
            let header = &entry.header;
            let keys = here.iter().find(|keys| keys.id() == header.signer).unwrap();
            verify_header(header, &vault_id, &entry.signature, &keys.signing).unwrap();
            FileSaid {
                hash: header.hash(),
                signer: header.signer,
                root: header.root,
            }
        };
        let arrived = Arrived {
            owner: (people.iter().map(Identity::id))
                .find(|id| is_owner(id, &vault_id))
                .unwrap(),
            changes: in_file_order.collect(),
            files: list(&i["files"]).iter().map(file).collect(),
        };
        let view = View::of(&arrived);
        is_as_expected(&view, e, name);
        // An identifier is not that of the Owner because it begins like it.
        let mut like = view
            .roles
            .iter()
            .filter(|(who, _)| is_owner(who, &vault_id) && **who != arrived.owner);
        let is_there = *name == "wrapping-for-an-identifier-like-the-owner";
        assert_eq!(like.next().map(|(_, role)| *role), is_there.then_some(0));
        let other = in_other_order(&arrived, &i["other_order"]);
        assert_eq!(View::of(&other), view, "{name}");

        // What a device gets with the keys of its person is what `opens` says.
        let roots: BTreeMap<Id, Id> = (list(&e["roots"]).iter())
            .map(|r| (id(&r["change"]), id(&r["root"])))
            .collect();
        assert!(roots.keys().eq(&view.here), "{name}");
        for me in &people {
            let mut mine = BTreeMap::new();
            for hash in &view.kept {
                let change = &changes[hash];
                let Ok(root) = change.open_root(me) else {
                    continue;
                };
                let check_of = |older: &Id| Some(changes.get(older)?.body.root.check);
                let older = change.open_older_roots(&root, check_of).unwrap();
                for (hash, older) in change.body.root.older.iter().zip(older) {
                    let OlderRoot::Fits(root) = older else {
                        panic!("{name}: all roots fit");
                    };
                    mine.insert(*hash, *root.expose());
                }
                mine.insert(*hash, *root.expose());
            }
            assert!(mine.keys().eq(&view.opens[&me.id()]), "{name}");
            assert!(mine.iter().all(|(hash, root)| roots[hash] == *root));
        }
    }
}
