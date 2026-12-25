//! What a set of changes says, compared with a second version that is slow and
//! follows the text of the format sentence by sentence, and in sets made by
//! hand where the vectors have none.

mod large;
mod plain;
mod random;

use std::collections::BTreeSet;

use clatra_core::{
    FormatError,
    people::{About, Facts, FileRef, HashList, Id, Knowledge, Role, View},
};

use Role::{Admin, Editor, Nobody, Owner, Viewer};
use plain::{Asked, compare, missing};

const STORAGE: [u8; 16] = [200; 16];
const OWNER: u8 = 0;
// Those of the sets made by hand.
const DAILY: u8 = 1;
const B: u8 = 2;
const C: u8 = 3;
const W: u8 = 4;
const V: u8 = 5;
const X: u8 = 6;

fn person(number: u8) -> Id {
    let mut id = [number; 32];
    if number == OWNER {
        id[..16].copy_from_slice(&STORAGE);
    }
    id
}

/// Hashes are in another order than the changes were made in.
fn hash(number: usize) -> Id {
    let mut id = [0; 32];
    id[..8].copy_from_slice(
        &(number as u64)
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .to_be_bytes(),
    );
    id[8..16].copy_from_slice(&(number as u64).to_be_bytes());
    id
}

#[derive(Clone, Debug)]
struct Given {
    hash: Id,
    signer: Id,
    people: Vec<About>,
    known: HashList,
    older: HashList,
    to: HashList,
}

impl Given {
    fn facts(&self) -> Facts<'_> {
        Facts {
            hash: self.hash,
            signer: self.signer,
            people: &self.people,
            known: &self.known,
            older: &self.older,
            to: &self.to,
        }
    }

    fn knows(&self, change: &Given) -> bool {
        self.known.contains(&change.hash) || self.older.contains(&change.hash)
    }

    fn names(&self) -> impl Iterator<Item = &Id> {
        self.known.iter().chain(self.older.iter())
    }

    fn about(&self, who: &Id) -> Option<&About> {
        self.people.iter().find(|about| about.who == *who)
    }

    fn role_of(&self, who: &Id) -> Option<Role> {
        self.about(who).map(|about| about.role)
    }
}

fn view<'a>(
    changes: impl IntoIterator<Item = &'a Given>,
    files: impl IntoIterator<Item = &'a FileRef>,
) -> Option<View> {
    View::new(&STORAGE, changes.into_iter().map(Given::facts), files)
}

fn header(number: u8) -> Id {
    [number; 32]
}

/// Begins like the Owner, but nobody has its keys.
const PHANTOM: Id = [200; 32];

/// A set made by hand. Changes are named by their number in it.
#[derive(Clone, Default)]
struct Made(Vec<Given>);

impl Made {
    /// The Owner, their identity for every day, the Admins B and C, the Editor
    /// W and the Viewer V.
    fn storage() -> Made {
        let mut made = Made::default();
        let people = [
            (OWNER, Owner),
            (DAILY, Admin),
            (B, Admin),
            (C, Admin),
            (W, Editor),
            (V, Viewer),
        ];
        made.add(OWNER, &people, &[]);
        made
    }

    /// Its root goes to nobody but the maker, unless `to` says more.
    fn add(&mut self, by: u8, people: &[(u8, Role)], knows: &[usize]) -> usize {
        let people = people.iter().map(|(who, role)| About {
            who: person(*who),
            role: *role,
            files: (*role < Editor).then(HashList::default),
            mark: false,
        });
        self.0.push(Given {
            hash: hash(self.0.len()),
            signer: person(by),
            people: people.collect(),
            known: HashList::default(),
            older: knows.iter().map(|at| hash(*at)).collect(),
            to: [person(by)].into_iter().collect(),
        });
        self.0.len() - 1
    }

    fn to(&mut self, to: &[u8]) -> &mut Made {
        self.0.last_mut().unwrap().to = to.iter().map(|who| person(*who)).collect();
        self
    }

    fn files(&mut self, files: &[u8]) -> &mut Made {
        let files: HashList = files.iter().map(|number| header(*number)).collect();
        self.0.last_mut().unwrap().people[0].files = Some(files);
        self
    }

    fn view(&self) -> View {
        // What is said here holds in the slow version too.
        compare(&self.0, &[], &BTreeSet::new());
        view(&self.0, []).unwrap()
    }

    /// What of `admin` is unheard: about whom, what they wanted, and the role
    /// in force.
    fn unheard(&self) -> Vec<(u8, u8, Role, Role)> {
        let view = self.view();
        let unheard = view.unheard().iter();
        unheard
            .map(|one| (one.admin[0], one.who[0], one.wanted, one.now))
            .collect()
    }
}

fn roles<const N: usize>(view: &View, who: [u8; N]) -> [Role; N] {
    who.map(|who| view.role(&person(who)))
}

#[test]
fn nothing_is_here_without_an_entry_of_the_owner() {
    let mut set = Made::storage();
    set.add(OWNER, &[(X, Admin)], &[0]);
    set.add(X, &[(W, Viewer)], &[0, 1]);
    let without = &set.0[1..];
    // Changes of the Owner alone are not enough, however well their keys are
    // known from somewhere else.
    assert_eq!(view(without, []), None);
    assert_eq!(view(&[], []), None);
    let view = set.view();
    assert_eq!(roles(&view, [OWNER, X, W]), [Owner, Admin, Viewer]);
}

/// Only who creates a storage could have two ids that begin like it. Then both
/// are the Owner, and one brings the keys of the other.
#[test]
fn second_id_of_the_owner_is_the_owner_too() {
    let mut set = Made::storage();
    set.add(OWNER, &[(X, Owner)], &[0]);
    set.0.last_mut().unwrap().people[0].who = PHANTOM;
    set.add(X, &[(W, Viewer)], &[0]);
    set.0.last_mut().unwrap().signer = PHANTOM;
    let view = set.view();
    assert_eq!(view.role(&PHANTOM), Owner);
    assert_eq!(roles(&view, [OWNER, W]), [Owner, Viewer]);
    // Without its keys nobody can tell what it has signed.
    set.0.remove(1);
    assert!(!set.view().is_here(&hash(2)));
}

/// Whoever makes a change can write down any id as one who gets the root. If
/// one that begins like the Owner's were taken for a member, no root would ever
/// be good again, and every device of an Admin would make one after the other.
#[test]
fn who_only_looks_like_the_owner_is_nobody() {
    let everybody = [OWNER, DAILY, B, C, W, V];
    let mut set = Made::storage();
    set.to(&everybody);
    set.add(B, &[], &[0]);
    set.to(&everybody);
    let last = set.0.last_mut().unwrap();
    last.to = last.to.iter().copied().chain([PHANTOM]).collect();
    let view = set.view();
    assert_eq!(view.role(&PHANTOM), Nobody);
    assert_eq!(view.members().count(), 6);
    assert!(view.holders(&hash(1)).contains(&PHANTOM));
    assert_eq!(view.root_to_write(|_| true), None);

    set.add(C, &[], &[0, 1]);
    set.to(&everybody);
    let view = set.view();
    assert_eq!(view.root_to_write(|_| true), Some(hash(2)));
    assert!(!view.needs_new_root(|_| true));
}

/// Files under the root of the first change.
fn by_w<const N: usize>(numbers: [u8; N]) -> [FileRef; N] {
    numbers.map(|number| FileRef {
        hash: header(number),
        signer: person(W),
        root: hash(0),
    })
}

#[test]
fn removal_that_the_lowering_does_not_know_is_unheard() {
    let mut set = Made::storage();
    set.add(B, &[(W, Nobody)], &[0]);
    set.files(&[1, 2]);
    set.add(OWNER, &[(B, Editor)], &[0]);
    let view = set.view();
    assert_eq!(view.role(&person(W)), Editor);
    // Of an Editor only what is here can stay: B could have listed the file 2
    // before it was signed.
    let expected = Asked {
        admin: person(B),
        who: person(W),
        wanted: Nobody,
        now: Editor,
        changes: vec![hash(1)],
        ended_by: vec![hash(2)],
        files: Some([header(1)].into_iter().collect()),
    };
    assert_eq!(Asked::all_in(&view, &by_w([1, 3])), [expected]);

    // Yes: an ordinary change, which does not know that of B.
    let mut yes = set.clone();
    yes.add(C, &[(W, Nobody)], &[0, 2]);
    assert_eq!(yes.view().unheard(), []);
    // A new root for all is no answer about W.
    let mut no = set.clone();
    no.add(C, &[], &[0, 2]);
    assert_eq!(no.unheard(), [(B, W, Nobody, Editor)]);

    // B was made an Admin again, and this device does not know it yet.
    let mut again = set.clone();
    again.add(OWNER, &[(B, Admin)], &[0, 2]);
    again.add(B, &[(W, Nobody)], &[0, 2, 3]);
    let names_missing = |set: &Made| -> Vec<bool> {
        let view = set.view();
        view.unheard().iter().map(|one| one.names_missing).collect()
    };
    assert_eq!(names_missing(&again), []);
    let arrived = again.0.remove(3);
    assert_eq!(names_missing(&again), [true]);
    assert_eq!(names_missing(&set), [false]);
    again.0.push(arrived);
    assert_eq!(again.view().role(&person(W)), Nobody);

    // A lowering that knows it leaves nothing to ask.
    set.0.pop();
    set.add(OWNER, &[(B, Editor)], &[0, 1]);
    let view = set.view();
    assert_eq!(view.unheard(), []);
    assert_eq!(view.role(&person(W)), Nobody);
}

#[test]
fn addition_that_the_lowering_does_not_know_is_unheard() {
    let mut set = Made::storage();
    set.add(B, &[(W, Viewer), (X, Editor)], &[0]);
    set.add(OWNER, &[(B, Nobody)], &[0]);
    let unheard = set.unheard();
    assert_eq!(unheard, [(B, W, Viewer, Editor), (B, X, Editor, Nobody)]);
    assert_eq!(Asked::all_in(&set.view(), &[])[1].files, None);

    // Raised again, B is an Admin, but what was lost stays lost.
    set.add(OWNER, &[(B, Admin)], &[0, 2]);
    assert_eq!(roles(&set.view(), [B, W, X]), [Admin, Editor, Nobody]);
    assert_eq!(set.unheard(), unheard);
    // What B says now is heard, also about the same people.
    set.add(B, &[(X, Editor)], &[0, 2, 3]);
    assert_eq!(set.unheard(), [(B, W, Viewer, Editor)]);
}

#[test]
fn only_the_last_word_of_a_former_admin_is_unheard() {
    let mut set = Made::storage();
    set.add(B, &[(W, Nobody), (X, Editor)], &[0]);
    set.add(B, &[(W, Editor), (X, Nobody)], &[0, 1]);
    set.add(OWNER, &[(B, Editor)], &[0]);
    // W is an Editor and X is nobody, as B wanted it in the end.
    assert_eq!(set.unheard(), []);

    // Two words at the same time, on two devices: the lowest role.
    set.add(B, &[(W, Viewer)], &[0]);
    set.files(&[1, 2]);
    set.add(B, &[(W, Nobody)], &[0]);
    set.files(&[2, 3]);
    assert_eq!(set.unheard(), [(B, W, Nobody, Editor)]);
    let view = set.view();
    let unheard = &Asked::all_in(&view, &by_w([1, 2, 3]))[0];
    let last: BTreeSet<Id> = unheard.changes.iter().copied().collect();
    assert_eq!(last, [hash(2), hash(4), hash(5)].into());
    assert_eq!(unheard.files.as_deref(), Some(&[header(2)][..]));
}

/// Whoever has seen that a removal has no effect is told again when the same
/// Admin removes the same person in another office, but not of the old one when
/// the Owner lowers them once more. And the former Admin cannot bring it about.
#[test]
fn unheard_names_the_lowering_that_ended_the_office() {
    let is_ended_by = |set: &Made, expected: &[usize]| {
        let view = set.view();
        let [unheard] = view.unheard() else {
            panic!("B said something about W alone");
        };
        let ended_by: BTreeSet<Id> = unheard.ended_by.iter().copied().collect();
        ended_by == expected.iter().map(|at| hash(*at)).collect()
    };
    let mut set = Made::storage();
    set.add(B, &[(W, Nobody)], &[0]);
    let first = set.add(OWNER, &[(B, Editor)], &[0]);
    assert!(is_ended_by(&set, &[first]));
    let raising = set.add(OWNER, &[(B, Admin)], &[0, first]);
    let second = set.add(OWNER, &[(B, Editor)], &[0, first, raising]);
    assert!(is_ended_by(&set, &[first]));

    // All that B can still say is from one of the two offices.
    let mut late = set.clone();
    late.add(B, &[(W, Viewer)], &[0]);
    assert!(is_ended_by(&late, &[first]));
    for _ in 0..3 {
        late.add(B, &[(W, Nobody)], &[0, first, raising]);
        assert!(is_ended_by(&late, &[first, second]));
    }

    // One that knows the first only by way of others.
    let raising = set.add(OWNER, &[(B, Admin)], &[0, second]);
    set.add(OWNER, &[(B, Viewer)], &[0, raising]);
    assert!(is_ended_by(&set, &[first]));

    // Lowered on two devices of the Owner that did not know of each other.
    let other = set.add(OWNER, &[(B, Viewer)], &[0]);
    assert!(is_ended_by(&set, &[first, other]));
}

/// The word would have no effect either if the lowering knew it.
#[test]
fn nothing_is_unheard_that_would_change_nothing() {
    // An Admin has no say about another one, and about the Owner nobody has.
    let mut set = Made::storage();
    set.add(B, &[(C, Nobody)], &[0]);
    set.add(OWNER, &[(B, Editor)], &[0]);
    assert_eq!(set.unheard(), []);

    // An earlier lowering knew it, so C knows it, and decided otherwise.
    let mut set = Made::storage();
    set.add(B, &[(W, Nobody)], &[0]);
    set.add(OWNER, &[(B, Editor)], &[0, 1]);
    set.add(C, &[(W, Editor)], &[0, 1, 2]);
    set.add(OWNER, &[(B, Viewer)], &[0, 2]);
    let view = set.view();
    assert!(!view.counts(&hash(1)) && view.is_kept(&hash(1)));
    assert_eq!(view.unheard(), []);

    // C removed X while B gave them more: less is in effect in any case.
    let mut set = Made::storage();
    set.add(C, &[(X, Editor)], &[0]);
    set.add(C, &[(X, Nobody)], &[0, 1]);
    set.add(B, &[(X, Editor)], &[0, 1]);
    set.add(OWNER, &[(B, Editor)], &[0, 1, 2]);
    assert_eq!(set.unheard(), []);
    // But not if B knew the removal.
    set.add(B, &[(X, Editor)], &[0, 1, 2]);
    assert_eq!(set.unheard(), [(B, X, Editor, Nobody)]);
}

#[test]
fn two_former_admins_are_asked_about_separately() {
    let mut set = Made::storage();
    set.add(B, &[(W, Nobody)], &[0]);
    set.add(C, &[(W, Viewer), (X, Viewer)], &[0]);
    set.add(OWNER, &[(B, Editor), (C, Editor)], &[0]);
    let expected = [
        (B, W, Nobody, Editor),
        (C, W, Viewer, Editor),
        (C, X, Viewer, Nobody),
    ];
    assert_eq!(set.unheard(), expected);
}

#[test]
fn new_change_knows_what_is_kept_and_hands_on_what_is_open() {
    let mut set = Made::storage();
    let missing = 77;
    set.add(C, &[(X, Editor)], &[0, missing]);
    set.add(B, &[(W, Nobody)], &[0]);
    set.add(B, &[(V, Editor)], &[0, 2]);
    let view = set.view();
    let hashes = |numbers: &[usize]| numbers.iter().map(|at| hash(*at)).collect::<HashList>();
    let some = |numbers: &[usize]| numbers.iter().map(|at| hash(*at)).collect::<BTreeSet<Id>>();
    let knowledge = |open: &[usize], hand_on: &[usize], take_back: &[usize]| {
        let open = some(open);
        let knowledge = view.knowledge(
            |change| open.contains(change),
            &some(hand_on),
            &some(take_back),
        );
        (knowledge.known, knowledge.older)
    };
    // C knew more, so their root is not handed on, though it is open here.
    let all = [0, 1, 2, 3];
    assert_eq!(
        knowledge(&all, &[], &[]),
        (hashes(&[1]), hashes(&[0, 2, 3]))
    );
    assert_eq!(
        knowledge(&[0, 1], &[], &[]),
        (hashes(&[1, 2, 3]), hashes(&[0]))
    );
    // Unless a person wants it. Without the root there is nothing to hand on.
    assert_eq!(knowledge(&all, &[1], &[]), (hashes(&[]), hashes(&all)));
    assert_eq!(
        knowledge(&[0], &[1], &[]),
        (hashes(&[1, 2, 3]), hashes(&[0]))
    );
    // What the Owner takes back stands nowhere.
    assert_eq!(knowledge(&all, &[], &[2]), (hashes(&[1]), hashes(&[0, 3])));
}

/// The root of a new change goes to those who are members with it.
#[test]
fn change_to_be_made_shows_who_gets_its_root() {
    let mut set = Made::storage();
    set.add(B, &[(W, Nobody)], &[0]);
    set.add(B, &[(X, Editor)], &[0, 1]);
    let before = set.view();
    let after = |by: u8, people: &[(u8, Role)], take_back: &[usize]| {
        let take_back = take_back.iter().map(|at| hash(*at)).collect();
        let knowledge = before.knowledge(|_| true, &BTreeSet::new(), &take_back);
        let people: Vec<About> = (people.iter())
            .map(|(who, role)| About {
                who: person(*who),
                role: *role,
                files: (*role < Editor).then(HashList::default),
                mark: false,
            })
            .collect();
        let changes = set.0.iter().map(Given::facts);
        let made = View::after(&STORAGE, changes, [], person(by), &people, &knowledge);
        let (new, view) = made.unwrap();
        let members: Vec<u8> = view.members().map(|(who, _)| who[0]).collect();
        assert!(!before.is_here(&new) && view.counts(&new));
        assert_eq!(view.kept().next(), Some(&new));
        // The root is good for writing, and all have it.
        assert_eq!(view.root_to_write(|_| true), Some(new));
        assert!(!view.needs_new_root(|_| true));
        assert_eq!(
            view.holders(&new),
            view.members().map(|(who, _)| who).collect()
        );
        members
    };
    let owner = person(OWNER)[0];
    assert_eq!(after(C, &[], &[]), [DAILY, B, C, V, X, owner]);
    assert_eq!(
        after(C, &[(W, Viewer), (X, Nobody)], &[]),
        [DAILY, B, C, W, V, owner]
    );
    assert_eq!(after(OWNER, &[(B, Nobody)], &[]), [DAILY, C, V, X, owner]);
    // Without both changes of B, W is back and X was never there.
    assert_eq!(
        after(OWNER, &[(B, Nobody)], &[1, 2]),
        [DAILY, C, W, V, owner]
    );
}

/// Of a hash that is only named nobody can say what it will be. So a change
/// that is still to be made is not one that somebody had named already.
#[test]
fn change_to_be_made_is_named_by_nobody() {
    let mut set = Made::storage();
    set.add(B, &[], &[0, 77]);
    let before = set.view();
    let knowledge = before.knowledge(|_| true, &BTreeSet::new(), &BTreeSet::new());
    let changes = || set.0.iter().map(Given::facts);
    let file = FileRef {
        hash: header(1),
        signer: person(W),
        root: hash(78),
    };
    let people = [];
    let after =
        || View::after(&STORAGE, changes(), &[file], person(C), &people, &knowledge).unwrap();
    let (new, view) = after();
    // Nor can anybody foretell its hash and name it.
    assert_ne!(new, after().0);
    assert_eq!(
        missing(&view),
        [(hash(77), hash(1)), (hash(78), header(1))].into()
    );
}

/// What an answer about something missing covers: what nothing that counts
/// names any more after the change.
#[test]
fn change_to_be_made_ends_what_the_removed_person_names() {
    let set = Made::storage();
    let files = [70, 71].map(|root| FileRef {
        hash: header(root as u8),
        signer: person(if root == 70 { W } else { B }),
        root: hash(root),
    });
    let changes = || set.0.iter().map(Given::facts);
    let before = View::new(&STORAGE, changes(), &files).unwrap();
    assert_eq!(missing(&before).len(), 2);
    let list = before.files_that_stay(&person(W), &files);
    assert!(list.is_empty());
    let people = [About {
        who: person(W),
        role: Nobody,
        files: Some(list),
        mark: false,
    }];
    let knowledge = before.knowledge(|_| true, &BTreeSet::new(), &BTreeSet::new());
    let (_, after) =
        View::after(&STORAGE, changes(), &files, person(C), &people, &knowledge).unwrap();
    assert_eq!(missing(&after), [(hash(71), header(71))].into());
}

/// A second removal keeps what the first one kept, and does not bring back
/// what it had refused.
#[test]
fn list_for_somebody_removed_has_what_all_lists_have() {
    let mut set = Made::storage();
    let file = |number, root| FileRef {
        hash: header(number),
        signer: person(W),
        root: hash(root),
    };
    let files = [file(1, 0), file(2, 0), file(3, 77)];
    let stay = |set: &Made, files: &[FileRef]| {
        let list = set.view().files_that_stay(&person(W), files);
        list.iter().map(|file| file[0]).collect::<Vec<_>>()
    };
    assert_eq!(stay(&set, &files), [1, 2]);
    // Two at the same time. What only one of them lists does not count.
    set.add(B, &[(W, Nobody)], &[0]);
    set.files(&[1, 2, 4]);
    set.add(C, &[(W, Viewer)], &[0]);
    set.files(&[1, 3, 4]);
    // The file 4 has not arrived here.
    assert_eq!(stay(&set, &files), [1, 4]);
    let file_of_somebody_else = FileRef {
        signer: person(C),
        ..file(5, 0)
    };
    assert_eq!(stay(&set, &[file_of_somebody_else]), [1, 4]);
}

/// Otherwise a program would show what follows from a change that is refused.
#[test]
fn change_that_nobody_may_make_is_told() {
    let mut set = Made::storage();
    set.add(OWNER, &[(B, Editor)], &[0]);
    let before = set.view();
    let none = BTreeSet::new();
    let all = before.knowledge(|_| true, &none, &none);
    let about = |role, mark| About {
        who: person(X),
        role,
        files: None,
        mark,
    };
    let after = |by: Id, about: About, knowledge: &Knowledge| {
        let changes = set.0.iter().map(Given::facts);
        let after = View::after(&STORAGE, changes, [], by, &[about], knowledge);
        after.map(|(_, view)| view.role(&person(X)))
    };
    let editor = about(Editor, false);
    let refused = Err(FormatError::NotAMember);
    assert_eq!(after(person(C), editor.clone(), &all), Ok(Editor));
    // An Editor, a former Admin, somebody unknown.
    for who in [person(W), person(B), person(X), PHANTOM] {
        assert_eq!(after(who, editor.clone(), &all), refused);
    }
    // An Admin makes no Admins and gives no marks.
    for only_by_owner in [about(Admin, false), about(Editor, true)] {
        assert_eq!(after(person(C), only_by_owner.clone(), &all), refused);
        let by_owner = after(person(OWNER), only_by_owner.clone(), &all);
        assert_eq!(by_owner, Ok(only_by_owner.role));
    }
    // Nothing shows that C is an Admin, or that there is a storage.
    assert_eq!(
        after(person(C), editor.clone(), &Knowledge::default()),
        refused
    );
    let (owner, nothing) = (person(OWNER), Knowledge::default());
    let alone = View::after(&STORAGE, [], [], owner, &[editor], &nothing);
    assert_eq!(alone.err(), Some(FormatError::NotAMember));
}

/// The example shows why: B's word was answered by a change that counts, but
/// that does not know what B had answered. So W is a Viewer, and would be an
/// Editor if B's word counted, though B has taken nothing from them.
#[test]
fn word_that_a_change_that_counts_has_answered_is_not_unheard() {
    let mut set = Made::storage();
    set.add(C, &[(W, Viewer)], &[0]);
    set.add(B, &[(W, Editor)], &[0, 1]);
    set.add(DAILY, &[(W, Editor)], &[0, 2]);
    set.add(OWNER, &[(B, Editor)], &[0, 1]);
    assert_eq!(set.view().role(&person(W)), Viewer);
    assert_eq!(set.unheard(), []);
}

/// Who says yes to a removal takes over this list.
#[test]
fn unheard_list_has_only_files_that_count_now() {
    let mut set = Made::storage();
    set.add(C, &[(W, Viewer)], &[0]);
    set.files(&[1, 2]);
    set.add(B, &[(W, Nobody), (X, Viewer)], &[0, 1]);
    set.files(&[1, 9]);
    set.add(OWNER, &[(B, Nobody)], &[0, 1]);
    let view = set.view();
    assert!(!view.accepts(&person(W), &header(9)));
    // The files need not be here. X was nobody, so that is an addition.
    let unheard = Asked::all_in(&view, &by_w([9]));
    let files = unheard.iter().map(|one| one.files.as_deref());
    assert_eq!(files.collect::<Vec<_>>(), [Some(&[header(1)][..]), None]);
}

/// Two devices of B, neither of which knows what the other one has said.
#[test]
fn unheard_list_has_only_files_that_all_last_words_have() {
    let unheard = |said: [(Role, Option<&[u8]>); 2]| {
        let mut set = Made::storage();
        for (role, files) in said {
            set.add(B, &[(W, role)], &[0]);
            if let Some(files) = files {
                set.files(files);
            }
        }
        set.add(OWNER, &[(B, Nobody)], &[0]);
        let view = set.view();
        let all = Asked::all_in(&view, &by_w([1, 2, 3]));
        let [one] = &all[..] else { panic!() };
        assert_eq!((one.wanted, one.now), (said[0].0, Editor));
        assert_eq!(one.changes, [hash(2), hash(1)]);
        let files = one.files.as_ref().unwrap();
        files.iter().map(|file| file[0]).collect::<Vec<_>>()
    };
    let removed = (Nobody, Some(&[1, 2][..]));
    assert_eq!(unheard([removed, (Viewer, Some(&[2, 3]))]), [2]);
    // An Editor needs no list, so it takes nothing from the other one.
    assert_eq!(unheard([removed, (Editor, None)]), [1, 2]);
}

/// The lowering is about B too. Had it known what B said about B, it would have
/// answered it.
#[test]
fn what_somebody_said_about_themselves_is_not_unheard() {
    let mut set = Made::storage();
    set.add(OWNER, &[(B, Viewer)], &[0]);
    set.add(B, &[(B, Editor)], &[0, 1]);
    assert_eq!(set.unheard(), []);
    set.add(B, &[(B, Nobody)], &[0, 1, 2]);
    assert_eq!(set.unheard(), []);
}

#[test]
fn file_tells_whether_it_makes_a_change_kept() {
    let mut set = Made::storage();
    set.add(B, &[], &[0]);
    set.add(OWNER, &[(B, Editor)], &[0]);
    let mut view = set.view();
    let file = |signer, root| FileRef {
        hash: header(1),
        signer: person(signer),
        root: hash(root),
    };
    // A Viewer's file does not count, and one change was kept already.
    assert!(!view.add_file(&file(V, 1)) && !view.is_kept(&hash(1)));
    assert!(!view.add_file(&file(W, 0)));
    assert!(view.add_file(&file(W, 1)) && view.is_kept(&hash(1)));
    assert!(!view.add_file(&file(W, 1)));
    // One that is missing cannot be kept.
    assert!(!view.add_file(&file(W, 77)));
    assert_eq!(missing(&view), [(hash(77), header(1))].into());
}
