//! What all changes together say: who has which role, which changes and files
//! count, what is missing, and under which root to write.
//!
//! Nothing here reads a file or needs a key, and the order in which changes
//! arrive has no effect. All of it is worked out anew for every set: that is
//! done before each write, so a thousand changes must take a few milliseconds.
//! Whoever was once an Admin can leave as many as they like.
//!
//! Changes never name each other in a circle, for a hash cannot be in what it
//! is made from. With a set made by hand that has one, everything here ends,
//! but what comes out means nothing.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    mem,
};

use super::{
    About, Change, HashList, Id, Role, is_owner,
    sets::{Bits, Named, places},
};
use crate::types::{FormatError, Secret};

/// What the rules need to know of a change.
#[derive(Clone, Copy, Debug)]
pub struct Facts<'a> {
    pub hash: Id,
    pub signer: Id,
    pub people: &'a [About],
    pub known: &'a HashList,
    pub older: &'a HashList,
    pub to: &'a HashList,
}

impl<'a> From<&'a Change> for Facts<'a> {
    fn from(change: &'a Change) -> Facts<'a> {
        Facts {
            hash: change.hash,
            signer: change.signer,
            people: &change.people,
            known: &change.known,
            older: &change.older,
            to: &change.to,
        }
    }
}

/// What the rules need to know of the header of a file, a directory or a link.
/// Its signature has been checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileRef {
    pub hash: Id,
    pub signer: Id,
    /// The change whose root it is under.
    pub root: Id,
}

/// What a set of changes says, and the files that were read so far.
#[derive(Clone, Debug, PartialEq)]
pub struct View {
    /// All that are here, in ascending order of their hashes. Everywhere else
    /// the number of a change is its place in this list.
    changes: Vec<Judged>,
    /// Everybody about whom a change that is here says something.
    people: BTreeMap<Id, Person>,
    /// The numbers of the changes, each after all that it names.
    order: Vec<usize>,
    /// Whose roots are good to write under, the best one first.
    to_write: Vec<usize>,
    unheard: Vec<Unheard>,
    /// Files that count: the change that is not here, and the file.
    files_naming_missing: BTreeSet<(Id, Id)>,
}

#[derive(Clone, Debug, PartialEq)]
struct Judged {
    hash: Id,
    signer: Id,
    known: HashList,
    older: HashList,
    to: HashList,
    /// Those in `older` that are here.
    hands_on: Vec<u32>,
    counts: bool,
    is_kept: bool,
    /// It names a change that is not here, so its maker knew more than this
    /// device.
    knew_more: bool,
    /// What it names has to be here before anything is written.
    is_waited_for: bool,
    /// A member has not got its root, and should.
    some_lack_it: bool,
}

#[derive(Clone, Debug, PartialEq)]
struct Person {
    role: Role,
    has_mark: bool,
    /// The files that stay valid by all lists in force. `None` without a list.
    stay: Option<HashList>,
}

/// Something that an Admin has said and that has no effect, because a change
/// that ended their office does not know it. They can be an Admin again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unheard {
    /// Who has said it.
    pub admin: Id,
    /// About whom.
    pub who: Id,
    /// The role they gave. If it is less than `now`, they had taken something
    /// away, otherwise they had given it.
    pub wanted: Role,
    pub now: Role,
    /// The changes with their last word about this person: more than one if none
    /// of them knows the others. Then `wanted` is the lowest role in them.
    pub changes: Vec<Id>,
    /// The changes of the Owner that ended the office in which these were made.
    /// Of several only those that answer no other one of them, directly or by way
    /// of other changes of the Owner: so another lowering says nothing new.
    /// The former Admin cannot make more of them, as they can of `changes`: who
    /// remembers what a person has seen does it by these.
    pub ended_by: Vec<Id>,
    /// One of `changes` names a change that is not here. That can be the one that
    /// made this person an Admin again: once it arrives, what they said can count
    /// after all.
    pub names_missing: bool,
    /// If they had taken something away: what the lists in these changes have in
    /// common. See [`View::files_that_stay_by`] for what counts of that.
    let_stay: Option<HashList>,
}

/// What a change says that its maker knew.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Knowledge {
    pub known: HashList,
    /// The changes whose roots it hands on.
    pub older: HashList,
}

/// What one change says about one person.
#[derive(Clone, Copy)]
struct Said<'a> {
    change: usize,
    about: &'a About,
}

impl View {
    /// `None` as long as no change is here: the first one is still on its way,
    /// and nobody has a role.
    ///
    /// `changes` have passed the check of their files. Which of them are here
    /// is worked out from these alone, whatever keys the caller knows.
    pub fn new<'a, 'f>(
        storage_id: &[u8; 16],
        changes: impl IntoIterator<Item = Facts<'a>>,
        files: impl IntoIterator<Item = &'f FileRef>,
    ) -> Option<View> {
        View::without(&BTreeSet::new(), storage_id, changes, files)
    }

    /// As if the changes in `gone` did not count, though they are here. So it
    /// is once those who made them are lowered by a change that does not know
    /// them. None is by the Owner.
    pub(super) fn without<'a, 'f>(
        gone: &BTreeSet<Id>,
        storage_id: &[u8; 16],
        changes: impl IntoIterator<Item = Facts<'a>>,
        files: impl IntoIterator<Item = &'f FileRef>,
    ) -> Option<View> {
        let here = those_here(storage_id, changes)?;
        let links = Links::of(&here);
        let mut said: BTreeMap<Id, Vec<Said>> = BTreeMap::new();
        for (change, facts) in here.iter().enumerate() {
            for about in facts.people {
                let said = said.entry(about.who).or_default();
                said.push(Said { change, about });
            }
        }
        let mut offices = links.offices(&here, &said, storage_id);
        for (counts, facts) in offices.counts.iter_mut().zip(&here) {
            *counts &= !gone.contains(&facts.hash);
        }
        let counts = &offices.counts;

        let mut people = BTreeMap::new();
        let mut unheard = Vec::new();
        for (who, said) in &said {
            let counting = said.iter().filter(|said| counts[said.change]);
            let in_force = links.in_force(counting.copied().collect());
            // Rule 4. The Owner's word about Admins is above that of others.
            let role = if is_owner(who, storage_id) {
                Role::Owner
            } else if offices.admins.contains(who) {
                Role::Admin
            } else {
                lowest_role(&in_force)
            };
            let person = Person {
                role,
                has_mark: offices.marked.contains(who),
                stay: files_in_all_lists(&in_force),
            };
            if role < Role::Admin {
                unheard.extend(links.unheard(&here, &offices, *who, role, said));
            }
            people.insert(*who, person);
        }
        unheard.sort_by_key(|unheard| (unheard.admin, unheard.who));

        let mut named = Bits::below(here.len());
        for change in (0..here.len()).filter(|change| counts[*change]) {
            links.names[change].add_to(&mut named);
        }
        let members: Vec<Id> = (people.iter())
            .filter(|(_, person)| person.role > Role::Nobody)
            .map(|(who, _)| *who)
            .collect();
        let holders = links.holders(&here, counts, &members);
        let to_write = links.good_roots(&here, &offices, &holders);

        let mut hands_on = links.hands_on.into_iter();
        let changes = here.iter().enumerate().map(|(at, facts)| Judged {
            hash: facts.hash,
            signer: facts.signer,
            known: facts.known.clone(),
            older: facts.older.clone(),
            to: facts.to.clone(),
            hands_on: hands_on.next().expect("one for each change"),
            counts: counts[at],
            is_kept: counts[at] || named.contains(at),
            knew_more: links.knew_more[at],
            is_waited_for: links.knew_more[at]
                && counts[at]
                && !offices.former.contains(&facts.signer),
            some_lack_it: !links.knew_more[at] && !holders.all_members[at],
        });
        let mut view = View {
            changes: changes.collect(),
            people,
            order: links.order,
            to_write,
            unheard,
            files_naming_missing: BTreeSet::new(),
        };
        let mut to_look_up = Vec::new();
        for file in files {
            if view.role(&file.signer) < Role::Editor {
                to_look_up.push(file);
            } else {
                let _ = view.add_file(file);
            }
        }
        // A list can have two million hashes. In another order each look into
        // it takes several times longer.
        to_look_up.sort_unstable_by_key(|file| file.hash);
        for file in to_look_up {
            let _ = view.add_file(file);
        }
        Some(view)
    }

    /// The hash under which a change that `by` is about to make stands in the
    /// view, and the view with it. It has no hash yet, so this one is by
    /// chance. The change has a wrapping for each of [`View::members`], as its
    /// file must have one.
    ///
    /// Whoever makes a change has its root, so in what the view asks with
    /// `can_open` the answer for this hash is yes.
    ///
    /// `NotAMember`: `by` may not make it. They are neither the Owner nor an
    /// Admin, or not the Owner and `people` makes an Admin or gives a mark, or
    /// `knowledge` lacks the change that made them an Admin.
    pub fn after<'a, 'f>(
        storage_id: &[u8; 16],
        changes: impl IntoIterator<Item = Facts<'a>>,
        files: impl IntoIterator<Item = &'f FileRef>,
        by: Id,
        people: &[About],
        knowledge: &Knowledge,
    ) -> Result<(Id, View), FormatError> {
        let only_by_owner = |about: &About| about.role >= Role::Admin || about.mark;
        if !is_owner(&by, storage_id) && people.iter().any(only_by_owner) {
            return Err(FormatError::NotAMember);
        }
        // One that anybody can foretell could be named already.
        let hash = *Secret::random().expose();
        let nobody = HashList::default();
        let mut changes: Vec<Facts> = changes.into_iter().collect();
        let mut new = Facts {
            hash,
            signer: by,
            people,
            known: &knowledge.known,
            older: &knowledge.older,
            to: &nobody,
        };
        changes.push(new);
        // Who is a member depends neither on files nor on who has which root.
        let view = View::new(storage_id, changes.iter().copied(), []);
        let view = view.filter(|view| view.counts(&hash));
        let view = view.ok_or(FormatError::NotAMember)?;
        let to = view.members().map(|(who, _)| who).collect();
        new.to = &to;
        changes.pop();
        let view = View::new(storage_id, changes.into_iter().chain([new]), files);
        Ok((hash, view.expect("it was here before")))
    }

    /// Takes in a file that was read later. What a file says never changes who
    /// has which role.
    ///
    /// Whether a change is kept from now on that was not: then a copy of it is
    /// due, and it can bring roots.
    #[must_use = "a copy of a change that is kept now is due"]
    pub fn add_file(&mut self, file: &FileRef) -> bool {
        if !self.accepts(&file.signer, &file.hash) {
            return false;
        }
        if let Some(change) = self.number(&file.root) {
            return !mem::replace(&mut self.changes[change].is_kept, true);
        }
        self.files_naming_missing.insert((file.root, file.hash));
        false
    }

    fn number(&self, change: &Id) -> Option<usize> {
        let place = self.changes.binary_search_by(|one| one.hash.cmp(change));
        place.ok()
    }

    fn judged(&self, change: &Id) -> Option<&Judged> {
        self.number(change).map(|number| &self.changes[number])
    }

    pub fn role(&self, who: &Id) -> Role {
        self.people.get(who).map_or(Role::Nobody, |one| one.role)
    }

    /// The Owner and everybody who can at least read.
    pub fn members(&self) -> impl Iterator<Item = (Id, Role)> {
        let all = self.people.iter().map(|(who, person)| (*who, person.role));
        all.filter(|(_, role)| *role > Role::Nobody)
    }

    /// Everybody about whom a change that is here says something, also if it does
    /// not count.
    pub(super) fn everybody(&self) -> impl Iterator<Item = &Id> {
        self.people.keys()
    }

    pub(super) fn speaks_of(&self, who: &Id) -> bool {
        self.people.contains_key(who)
    }

    /// Who has mark 1. It is one, unless the Owner has made changes on two
    /// devices at the same time. Then it can be nobody or several.
    pub fn marked(&self) -> impl Iterator<Item = Id> {
        let marked = self.people.iter().filter(|(_, person)| person.has_mark);
        marked.map(|(who, _)| *who)
    }

    /// Whether it is here in the sense of the format, also if it does not
    /// count.
    pub fn is_here(&self, change: &Id) -> bool {
        self.number(change).is_some()
    }

    pub fn counts(&self, change: &Id) -> bool {
        self.judged(change).is_some_and(|change| change.counts)
    }

    /// Whether every device puts it back when it is gone. The roots of others
    /// are not used: they could disappear.
    pub fn is_kept(&self, change: &Id) -> bool {
        self.judged(change).is_some_and(|change| change.is_kept)
    }

    /// All that are kept, each before those that it names. So the first ones
    /// bring the roots of most others.
    pub fn kept(&self) -> impl Iterator<Item = &Id> {
        let changes = self.order.iter().rev().map(|at| &self.changes[*at]);
        changes.filter(|one| one.is_kept).map(|one| &one.hash)
    }

    /// Whether the file with this header counts.
    pub fn accepts(&self, signer: &Id, header: &Id) -> bool {
        self.people.get(signer).is_some_and(|person| {
            let stay = person.stay.as_ref();
            person.role >= Role::Editor || stay.is_some_and(|files| files.contains(header))
        })
    }

    /// Whether files by this person can count, all of them or those in a list.
    pub fn accepts_some(&self, signer: &Id) -> bool {
        self.people.get(signer).is_some_and(|person| {
            let stay = person.stay.as_ref();
            person.role >= Role::Editor || stay.is_some_and(|files| !files.is_empty())
        })
    }

    /// Who names changes that are not here, and which. As long as there is one
    /// here or in [`View::files_naming_missing`], the device writes nothing,
    /// unless its person has decided to go on without them.
    ///
    /// One change can name two million.
    pub fn changes_naming_missing(&self) -> impl Iterator<Item = (&Id, impl Iterator<Item = &Id>)> {
        let waited_for = self.changes.iter().filter(|one| one.is_waited_for);
        waited_for.map(|one| {
            let missing = self.not_here(&one.known).chain(self.not_here(&one.older));
            (&one.hash, missing)
        })
    }

    fn not_here<'a>(&'a self, names: &'a [Id]) -> impl Iterator<Item = &'a Id> {
        let mut here = self.changes.iter().map(|one| &one.hash).peekable();
        names.iter().filter(move |name| {
            while here.next_if(|hash| hash < name).is_some() {}
            here.peek() != Some(name)
        })
    }

    /// The headers of files that count and name a change that is not here, and
    /// this change.
    pub fn files_naming_missing(&self) -> impl Iterator<Item = (&Id, &Id)> {
        let files = self.files_naming_missing.iter();
        files.map(|(change, file)| (file, change))
    }

    /// Who has the root of a change that is here, as far as others can tell:
    /// who made it, for whom it has a wrapping, and who has the root of a
    /// change that counts and hands this one on.
    ///
    /// Every call walks through all changes, so it is for what is shown to a
    /// person, and not to be asked for each file.
    pub fn holders(&self, change: &Id) -> BTreeSet<Id> {
        let Some(change) = self.number(change) else {
            return BTreeSet::new();
        };
        let mut brings_it = vec![false; self.changes.len()];
        brings_it[change] = true;
        for at in &self.order {
            let one = &self.changes[*at];
            let mut older = one.hands_on.iter().map(|older| *older as usize);
            brings_it[*at] |= one.counts && older.any(|older| brings_it[older]);
        }
        let bringing = self.changes.iter().zip(brings_it).filter(|(_, yes)| *yes);
        bringing
            .flat_map(|(one, _)| one.to.iter().chain([&one.signer]))
            .copied()
            .collect()
    }

    /// The change under whose root to write (R1). `None` if a new one has to be
    /// made first. `can_open` tells whether this device has got the root of a
    /// change from one that is kept.
    ///
    /// If a change names one that is not here, its maker decided who gets its
    /// root. Then it can be that not all members are in [`View::holders`].
    pub fn root_to_write(&self, can_open: impl Fn(&Id) -> bool) -> Option<Id> {
        let mut hashes = self.to_write.iter().map(|at| self.changes[*at].hash);
        hashes.find(can_open)
    }

    /// Whether a new root for all is due (R4). Only an Admin and the Owner can
    /// make it, everybody else waits for them.
    ///
    /// It is made only if nothing is missing that the person has not decided
    /// to go on without (R2). After every change that was made, this has to be
    /// asked again of the view with it.
    pub fn needs_new_root(&self, can_open: impl Fn(&Id) -> bool) -> bool {
        let lacking = |one: &Judged| one.some_lack_it && one.is_kept && can_open(&one.hash);
        self.root_to_write(&can_open).is_none() || self.changes.iter().any(lacking)
    }

    /// What a change that is made now says that its maker knew (R3): all that
    /// are kept, and in `older` those whose roots it hands on.
    ///
    /// Two exceptions are for a person to decide. `hand_on` are changes that
    /// name one that will never come: their roots are not handed on by
    /// themselves, for the missing one can have removed somebody. `take_back`
    /// are changes by an Admin whom this change lowers: they lose their effect
    /// because it does not know them.
    ///
    /// Neither is checked. Of `hand_on` a change whose root is not open or that
    /// is not kept has no effect. But a change in `take_back` is left out
    /// whoever made it, and it is for the caller to see that the new change is
    /// by the Owner and lowers this Admin: otherwise what is left out keeps its
    /// effect, and the new change only denies that its maker knew it.
    pub fn knowledge(
        &self,
        can_open: impl Fn(&Id) -> bool,
        hand_on: &BTreeSet<Id>,
        take_back: &BTreeSet<Id>,
    ) -> Knowledge {
        let kept = self.changes.iter().filter(|one| one.is_kept);
        let (older, known): (Vec<&Judged>, Vec<&Judged>) = kept
            .filter(|one| !take_back.contains(&one.hash))
            .partition(|one| {
                (!one.knew_more || hand_on.contains(&one.hash)) && can_open(&one.hash)
            });
        let hashes = |changes: Vec<&Judged>| changes.iter().map(|one| one.hash).collect();
        Knowledge {
            known: hashes(known),
            older: hashes(older),
        }
    }

    /// The list for somebody who may not write any more: of the `files` that
    /// were read those by them that count now and whose change is here. If they
    /// are below Editor already also what all lists in force have in common,
    /// whether the file is here or not. An Admin about whom somebody has said
    /// something has such lists too, and could bring out files later that were
    /// only signed and listed before.
    ///
    /// Before that all headers have to be read: a file that is not among
    /// `files` counts no more once the list is signed.
    pub fn files_that_stay<'a>(
        &self,
        who: &Id,
        files: impl IntoIterator<Item = &'a FileRef>,
    ) -> HashList {
        let person = self.people.get(who).filter(|one| one.role < Role::Editor);
        let listed = person.and_then(|one| one.stay.as_ref());
        let read = files.into_iter().filter(|file| {
            file.signer == *who && self.accepts(who, &file.hash) && self.is_here(&file.root)
        });
        let listed = listed.into_iter().flat_map(|files| files.iter());
        read.map(|file| &file.hash).chain(listed).copied().collect()
    }

    /// The list of a change that confirms what somebody had taken away: a file
    /// that they did not list does not stay, and none comes in that would not
    /// stay without them. `None` if they had given something. As in
    /// [`View::files_that_stay`] all headers have to be read before.
    pub fn files_that_stay_by<'a>(
        &self,
        unheard: &Unheard,
        files: impl IntoIterator<Item = &'a FileRef>,
    ) -> Option<HashList> {
        let let_stay = unheard.let_stay.as_ref()?;
        let stay = self.files_that_stay(&unheard.who, files);
        Some(in_both(let_stay, &stay))
    }

    /// What has no effect because a lowering does not know it, and would have
    /// one otherwise. It is about every person at most once for each Admin.
    pub fn unheard(&self) -> &[Unheard] {
        &self.unheard
    }
}

impl Said<'_> {
    /// Said by the Owner about somebody whom they ever made an Admin, this is
    /// a lowering.
    fn is_below_admin(&self) -> bool {
        self.about.role < Role::Admin
    }
}

/// The lowest role that they give. Only the Owner's word alone makes an Admin.
fn lowest_role(said: &[Said]) -> Role {
    let roles = said.iter().map(|said| said.about.role.min(Role::Editor));
    roles.min().unwrap_or(Role::Nobody)
}

fn files_in_all_lists(said: &[Said]) -> Option<HashList> {
    let below = said.iter().filter(|said| said.about.role < Role::Editor);
    let lists = below.map(|said| said.about.files.clone().unwrap_or_default());
    lists.reduce(|some, others| in_both(&some, &others))
}

fn in_both(some: &HashList, others: &HashList) -> HashList {
    let places = places(some, others);
    // Mostly so, and a new list for each of many takes long.
    if places.len() == some.len() {
        return some.clone();
    }
    places.iter().map(|at| some[*at as usize]).collect()
}

/// Those that are here in the sense of the format, in ascending order of their
/// hashes: by the Owner, or by somebody whom a change of the Owner that this
/// one knows made an Admin, and with the keys of the signer in one of them.
fn those_here<'a>(
    storage_id: &[u8; 16],
    changes: impl IntoIterator<Item = Facts<'a>>,
) -> Option<Vec<Facts<'a>>> {
    let is_owner = |id: &Id| is_owner(id, storage_id);
    let mut changes: Vec<Facts> = changes.into_iter().collect();
    changes.sort_unstable_by_key(|change| change.hash);
    changes.dedup_by_key(|change| change.hash);

    // An entry for an Admin is in the change that made them one. An entry for
    // the Owner is only in changes by the Owner. More than one id can be the
    // Owner's in theory, and one can bring the keys of the other.
    let mut owners: BTreeSet<Id> = BTreeSet::new();
    loop {
        let before = owners.len();
        for change in changes.iter().filter(|change| is_owner(&change.signer)) {
            let ids = change.people.iter().map(|about| about.who);
            let ids: Vec<Id> = ids.filter(is_owner).collect();
            if owners.contains(&change.signer) || ids.contains(&change.signer) {
                owners.extend(ids);
            }
        }
        if owners.len() == before {
            break;
        }
    }
    let mut made_admin: BTreeMap<Id, Vec<Id>> = BTreeMap::new();
    for change in changes.iter().filter(|one| owners.contains(&one.signer)) {
        for about in change.people.iter().filter(|one| one.role == Role::Admin) {
            let hashes = made_admin.entry(about.who).or_default();
            hashes.push(change.hash);
        }
    }
    changes.retain(|change| {
        let raising = made_admin.get(&change.signer);
        owners.contains(&change.signer)
            || raising.is_some_and(|hashes| {
                !places(hashes, change.known).is_empty() || !places(hashes, change.older).is_empty()
            })
    });
    (!changes.is_empty()).then_some(changes)
}

/// Who names whom among the changes that are here.
struct Links {
    names: Vec<Named>,
    hands_on: Vec<Vec<u32>>,
    /// Which of them name one that is not here.
    knew_more: Vec<bool>,
    /// See [`View`].
    order: Vec<usize>,
    /// Where each is in `order`.
    place: Vec<usize>,
}

/// What follows from the Owner's word alone.
struct Offices {
    counts: Vec<bool>,
    /// For each change that was not made in office, see [`Unheard::ended_by`].
    ended_by: BTreeMap<usize, Vec<usize>>,
    /// The changes that end the office of an Admin.
    lowerings: Bits,
    admins: BTreeSet<Id>,
    /// Who was an Admin and is none now.
    former: BTreeSet<Id>,
    marked: BTreeSet<Id>,
}

/// Who has the root of each change.
struct Holders {
    all_members: Vec<bool>,
    /// Whether somebody who is no member has it, apart from what changes hand
    /// on whose makers knew more.
    others: Vec<bool>,
}

impl Links {
    fn of(here: &[Facts]) -> Links {
        let hashes: Vec<Id> = here.iter().map(|change| change.hash).collect();
        let mut links = Links {
            names: Vec::with_capacity(here.len()),
            hands_on: Vec::with_capacity(here.len()),
            knew_more: Vec::with_capacity(here.len()),
            order: Vec::with_capacity(here.len()),
            place: vec![0; here.len()],
        };
        for change in here {
            let known = places(&hashes, change.known);
            let older = places(&hashes, change.older);
            let named = known.len() + older.len();
            let all = change.known.len() + change.older.len();
            links.knew_more.push(named < all);
            let names = [&known[..], &older].concat();
            links.names.push(Named::new(names, here.len()));
            links.hands_on.push(older);
        }
        links.put_in_order();
        links
    }

    fn put_in_order(&mut self) {
        let mut seen = Bits::below(self.names.len());
        for start in 0..self.names.len() {
            // Not by recursion: there can be a hundred thousand in a row.
            let mut path = Vec::from_iter(seen.insert(start).then_some(start));
            while let Some(last) = path.last().copied() {
                if let Some(next) = self.names[last].first_not_in(&seen) {
                    seen.insert(next);
                    path.push(next);
                } else {
                    self.place[last] = self.order.len();
                    self.order.push(last);
                    path.pop();
                }
            }
        }
    }

    /// Of changes about one person those that no other one of them answers.
    fn in_force<'a>(&self, mut said: Vec<Said<'a>>) -> Vec<Said<'a>> {
        if said.len() < 2 {
            return said;
        }
        let mut answered = Bits::below(self.names.len());
        for said in &said {
            self.names[said.change].add_to(&mut answered);
        }
        said.retain(|said| !answered.contains(said.change));
        said
    }

    /// Rules 1 to 3.
    fn offices(
        &self,
        here: &[Facts],
        said: &BTreeMap<Id, Vec<Said>>,
        storage_id: &[u8; 16],
    ) -> Offices {
        let signers = here.iter().map(|change| &change.signer);
        let is_by_owner: Vec<bool> = signers.map(|who| is_owner(who, storage_id)).collect();
        let mut made: BTreeMap<Id, Vec<usize>> = BTreeMap::new();
        for (change, facts) in here.iter().enumerate() {
            made.entry(facts.signer).or_default().push(change);
        }
        let mut offices = Offices {
            counts: is_by_owner.clone(),
            ended_by: BTreeMap::new(),
            lowerings: Bits::below(here.len()),
            admins: BTreeSet::new(),
            former: BTreeSet::new(),
            marked: BTreeSet::new(),
        };
        for (who, said) in said {
            let by_owner = said.iter().filter(|said| is_by_owner[said.change]);
            let by_owner: Vec<Said> = by_owner.copied().collect();
            let in_force = self.in_force(by_owner.clone());
            let all_give = |right: fn(&About) -> bool| {
                !in_force.is_empty() && in_force.iter().all(|said| right(said.about))
            };
            if all_give(|about| about.mark) {
                offices.marked.insert(*who);
            }
            if by_owner.iter().all(Said::is_below_admin) {
                continue;
            }
            for said in by_owner.iter().filter(|said| said.is_below_admin()) {
                offices.lowerings.insert(said.change);
                offices.former.insert(*who);
            }
            if all_give(|about| about.role == Role::Admin) {
                offices.admins.insert(*who);
                offices.former.remove(who);
            }
            let made = made.remove(who).unwrap_or_default();
            for (change, ended_by) in self.ends_of_office(made, by_owner) {
                offices.counts[change] = ended_by.is_empty();
                if !ended_by.is_empty() {
                    offices.ended_by.insert(change, ended_by);
                }
            }
        }
        offices
    }

    /// What changes that do not count say about `who`, for each Admin who made
    /// them, if the role would be another one if theirs counted.
    fn unheard(
        &self,
        here: &[Facts],
        offices: &Offices,
        who: Id,
        now: Role,
        said: &[Said],
    ) -> Vec<Unheard> {
        let counts = &offices.counts;
        let (counting, others): (Vec<Said>, Vec<Said>) =
            said.iter().partition(|said| counts[said.change]);
        let mut by_admin: BTreeMap<Id, Vec<Said>> = BTreeMap::new();
        for said in others {
            let admin = here[said.change].signer;
            by_admin.entry(admin).or_default().push(said);
        }
        let mut unheard = Vec::new();
        for (admin, others) in by_admin {
            let mut last = self.in_force([&counting[..], &others].concat());
            if lowest_role(&last) == now {
                continue;
            }
            last.retain(|said| !counts[said.change]);
            let wanted = lowest_role(&last);
            // Somebody who knew all of it has decided since, or the Owner has
            // decided about this Admin.
            if last.is_empty() || admin == who {
                continue;
            }
            let let_stay = files_in_all_lists(&last).filter(|_| wanted < now);
            let ended_by = last
                .iter()
                .filter_map(|said| offices.ended_by.get(&said.change));
            let ended_by: BTreeSet<usize> = ended_by.flatten().copied().collect();
            unheard.push(Unheard {
                admin,
                who,
                wanted,
                now,
                changes: last.iter().map(|said| here[said.change].hash).collect(),
                ended_by: ended_by.iter().map(|change| here[*change].hash).collect(),
                names_missing: last.iter().any(|said| self.knew_more[said.change]),
                let_stay,
            });
        }
        unheard
    }

    /// For each of the changes `made` by one person what ended the office before
    /// it (rule 3): nothing if it counts. `by_owner` is what the Owner has said
    /// about them.
    fn ends_of_office(
        &self,
        made: Vec<usize>,
        mut by_owner: Vec<Said>,
    ) -> Vec<(usize, Vec<usize>)> {
        // Most people never made one, and the Owner can have said much about
        // each of them.
        if made.is_empty() {
            return Vec::new();
        }
        by_owner.sort_by_key(|said| self.place[said.change]);
        // Which of `by_owner` each of them answers, directly or by way of
        // others of them.
        let mut answers: Vec<Bits> = Vec::with_capacity(by_owner.len());
        for said in &by_owner {
            let names = &self.names[said.change];
            let mut answered = Bits::below(by_owner.len());
            for (at, other) in by_owner[..answers.len()].iter().enumerate().rev() {
                // Answering one means answering all that this one answers. So
                // mostly the last one is enough.
                if !answered.contains(at) && names.contains(other.change) {
                    answered.insert(at);
                    answered.add(&answers[at]);
                }
            }
            answers.push(answered);
        }
        let ended_by = |change: usize| {
            let mut answered = Bits::below(by_owner.len());
            for (said, answers) in by_owner.iter().zip(&answers) {
                if !said.is_below_admin() && self.names[change].contains(said.change) {
                    answered.add(answers);
                }
            }
            let mut ends = Bits::below(by_owner.len());
            let mut ended_by = Vec::new();
            for (at, said) in by_owner.iter().enumerate() {
                let is_end = said.is_below_admin()
                    && !answered.contains(at)
                    && !self.names[said.change].contains(change);
                if is_end && !answers[at].has_any_of(&ends) {
                    ends.insert(at);
                    ended_by.push(said.change);
                }
            }
            (change, ended_by)
        };
        made.into_iter().map(ended_by).collect()
    }

    fn holders(&self, here: &[Facts], counts: &[bool], members: &[Id]) -> Holders {
        // The newest first: then it is known who has a root before it hands on
        // others.
        let newest_first = || self.order.iter().rev().filter(|change| counts[**change]);
        let mut others = Vec::with_capacity(here.len());
        let mut to_members = Vec::with_capacity(here.len());
        for change in here {
            let mut to = places(members, change.to);
            let maker = members.binary_search(&change.signer);
            others.push(to.len() < change.to.len() || maker.is_err());
            to.extend(maker.ok().map(|maker| maker as u32));
            to.sort_unstable();
            to_members.push(to);
        }
        for change in newest_first().filter(|change| !self.knew_more[**change]) {
            for older in &self.hands_on[*change] {
                others[*older as usize] |= others[*change];
            }
        }

        // So many members at a time: an Admin can add a hundred thousand and
        // leave as many changes, and bits for all pairs of them would take more
        // than a gigabyte.
        const BLOCK: usize = 512;
        let mut all_members = vec![true; here.len()];
        let mut left: Vec<&[u32]> = to_members.iter().map(|to| &to[..]).collect();
        for first in (0..members.len()).step_by(BLOCK) {
            let mut with_it = vec![[0u64; BLOCK / 64]; here.len()];
            for (with_it, left) in with_it.iter_mut().zip(&mut left) {
                let end = left.partition_point(|member| (*member as usize) < first + BLOCK);
                for member in left.split_off(..end).expect("not behind the end") {
                    let bit = *member as usize - first;
                    with_it[bit / 64] |= 1 << (bit % 64);
                }
            }
            for change in newest_first() {
                let some = with_it[*change];
                for older in &self.hands_on[*change] {
                    let words = with_it[*older as usize].iter_mut();
                    words.zip(some).for_each(|(word, some)| *word |= some);
                }
            }
            let count = BLOCK.min(members.len() - first);
            for (all, with_it) in all_members.iter_mut().zip(with_it) {
                let some: u32 = with_it.iter().map(|word| word.count_ones()).sum();
                *all &= some as usize == count;
            }
        }
        Holders {
            all_members,
            others,
        }
    }

    /// The changes whose roots are good to write under for whoever can open
    /// them (R1), the best one first.
    fn good_roots(&self, here: &[Facts], offices: &Offices, holders: &Holders) -> Vec<usize> {
        let mut must_know = offices.lowerings.clone();
        for (change, facts) in here.iter().enumerate() {
            let removes = facts.people.iter().any(|about| about.role == Role::Nobody);
            if offices.counts[change] && removes {
                must_know.insert(change);
            }
        }
        let count = must_know.len();
        let is_good = |change: &usize| {
            let change = *change;
            let holders_fit =
                self.knew_more[change] || holders.all_members[change] && !holders.others[change];
            let known = self.names[change].count_in(&must_know);
            offices.counts[change]
                && holders_fit
                && known + usize::from(must_know.contains(change)) == count
        };
        let mut good: Vec<usize> = (0..here.len()).filter(is_good).collect();
        // Of equal ones the first stays first: it has the smallest hash.
        good.sort_by_key(|change| Reverse(self.names[*change].len()));
        good
    }
}
