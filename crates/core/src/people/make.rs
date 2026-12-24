//! Making a change of who has access.
//!
//! A reader cannot check whether a program keeps to these rules, but one that
//! breaks them gives files to somebody who was removed, or locks people out.
//! So whoever wants to change something says only what, and everything else
//! that the change has to say is worked out here from all that is known.
//!
//! Nothing is written to a disk. The change has to be there, in the copies of
//! this device and then in the folder, before anything is written under its
//! root.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::Arc,
};

use data_encoding::HEXLOWER;

use super::{
    About, Change, ChangeFile, Facts, FileRef, HashList, Id, Knowledge, MAX_CHANGE_LEN, NewChange,
    NewEntry, NewerChange, OlderRoot, PublicKeys, Role, Roots, View, is_owner, open_roots,
};
use crate::identity::Identity;

/// With the Owner. It binds only who adds somebody: two people can do that at
/// the same time, and then there are more.
pub const MAX_MEMBERS: usize = 256;

/// The headers of files that a device has read.
#[derive(Clone, Copy, Debug)]
pub enum Headers<'a> {
    /// All that there are, also of versions that were replaced. If some cannot
    /// be read, a person has been told how many and goes on without them: once
    /// their writer is removed they are refused.
    All(&'a [FileRef]),
    /// Enough for a new root for all, and for whatever leaves all files as valid
    /// as they are: an office, or mark 1.
    NotAll(&'a [FileRef]),
}

/// The changes of a later version that a device knows of, whoever signed them.
#[derive(Clone, Copy, Debug, Default)]
pub struct Newer<'a> {
    /// Their files are in the folder. An answer about one that announces the
    /// version ends with that, also for later, when it is gone again.
    pub there: &'a [NewerChange],
    /// This device has seen them there before, and they are gone.
    pub gone: &'a [NewerChange],
}

/// What a device knows when it makes a change, and all of it at the same time:
/// with roots that were opened before the last change arrived, the new one
/// would hand on less than this device has.
///
/// So one of these is good for one change: the second would not know the first.
pub struct Known<'a> {
    changes: &'a BTreeMap<Id, Change>,
    files: &'a [FileRef],
    has_all_files: bool,
    newer: Newer<'a>,
    me: Vec<Id>,
    view: View,
    roots: Roots,
}

impl<'a> Known<'a> {
    /// Works out what everything together says, and opens the roots. `None` as
    /// long as the first change is not here.
    ///
    /// `changes` are all that are here, `me` and `read` as in [`open_roots`].
    /// Whoever makes the change is one of `me`.
    ///
    /// `newer` are missing like a change that somebody names, as long as an
    /// Admin has signed them, the Owner or who has mark 1. One by the last two
    /// that is there announces the version, and no answer helps: all that can be
    /// done is a change by the Owner that takes mark 1 from who announced it.
    pub fn new(
        changes: &'a BTreeMap<Id, Change>,
        files: Headers<'a>,
        newer: Newer<'a>,
        me: &[&Identity],
        read: impl FnMut(&Id) -> Option<Vec<u8>>,
    ) -> Option<Known<'a>> {
        let (files, has_all_files) = match files {
            Headers::All(files) => (files, true),
            Headers::NotAll(files) => (files, false),
        };
        let storage_id = changes.values().next()?.storage_id;
        let facts = changes.values().map(Facts::from);
        let view = View::new(&storage_id, facts, files)?;
        let roots = open_roots(&view, changes, me, read);
        Some(Known {
            changes,
            files,
            has_all_files,
            newer,
            me: me.iter().map(|one| one.id()).collect(),
            view,
            roots,
        })
    }

    pub fn view(&self) -> &View {
        &self.view
    }

    pub fn roots(&self) -> &Roots {
        &self.roots
    }

    /// Who has announced a later version, and it still holds.
    fn who_announces(&self, view: &View) -> BTreeSet<Id> {
        let there = self.newer.there.iter();
        let by = there
            .filter(|newer| !view.is_here(&newer.hash))
            .map(|newer| newer.signer);
        let may = |who: &Id| view.role(who) == Role::Owner || view.marked().any(|one| one == *who);
        by.filter(may).collect()
    }

    /// Whoever has made or signed something that names a change which is not
    /// here, or has signed one of a later version, and nobody has decided to go
    /// on without it.
    fn who_names_missing(
        &self,
        view: &View,
        without: &BTreeSet<Id>,
        without_all_named_by: &BTreeSet<Id>,
    ) -> BTreeSet<Id> {
        let is_open = |missing: &Id| !without.contains(missing);
        let changes = view.changes_naming_missing();
        let changes = changes.filter_map(|(by, mut names)| {
            let signer = self.changes.get(by)?.signer;
            (!without_all_named_by.contains(by) && names.any(is_open)).then_some(signer)
        });
        let files = view.files_naming_missing();
        let files = files.filter(|(_, missing)| is_open(missing));
        let files: BTreeSet<&Id> = files.map(|(file, _)| file).collect();
        let files = self.files.iter().filter(|file| files.contains(&file.hash));
        let files = files.map(|file| file.signer);
        let newer = self.newer.there.iter().chain(self.newer.gone);
        let newer = newer.filter(|newer| {
            let has_mark = || view.marked().any(|who| who == newer.signer);
            let is_heeded = view.role(&newer.signer) >= Role::Admin || has_mark();
            // A later program reads it, and then it is like every other.
            is_heeded && !view.is_here(&newer.hash) && is_open(&newer.hash)
        });
        let newer = newer.map(|newer| newer.signer);
        changes.chain(files).chain(newer).collect()
    }
}

/// What a person wants. With nothing in it, it is a new root for all (R4).
#[derive(Default)]
pub struct Wish {
    /// Whose role, keys or mark become others. If `files` is left out for
    /// somebody who may not write from now on, all their files that count now
    /// stay valid, as far as they are known. If it is given, only those of them
    /// do that are in it, as in the answer to what somebody else has said, see
    /// [`View::files_that_stay_by`].
    ///
    /// It can also have files that only something in `take_back` refuses. They
    /// can have been signed after that, so a person has to see them before.
    pub people: Vec<NewEntry>,
    /// Changes by an Admin whom this change lowers, or lowers once more. They
    /// lose their effect, because it does not know them, and for the files of
    /// `people` they have none already.
    ///
    /// Whoever comes back by that and shall not has to be in `people`, see
    /// [`Draft::others`]. In the next change it is too late: as a member they
    /// have got every root that was handed on.
    pub take_back: BTreeSet<Id>,
    /// Changes that name one which will never come. Their roots are not handed
    /// on without this, for the missing one can have removed somebody. The
    /// person has to be told before who gets them, see [`Draft::view`].
    pub hand_on: BTreeSet<Id>,
    /// The missing changes that the person has decided to go on without. Of one
    /// that arrives later nobody knew what it names, so this says nothing about
    /// that.
    pub goes_on_without: BTreeSet<Id>,
    /// Changes that are here, if the person has decided to go on without all
    /// that they name: that can be two million.
    pub goes_on_without_all_named_by: BTreeSet<Id>,
    /// The person was told what is missing now and will not be named by
    /// anything any more after this change, and goes on without that as well.
    /// Whoever keeps naming invented changes could never be removed otherwise.
    pub and_what_it_ends: bool,
}

/// A change that can be made, for a person to look at before it is signed.
pub struct Draft<'a> {
    /// `None` for the first change.
    known: Option<&'a Known<'a>>,
    by: &'a Identity,
    new: NewChange<'a>,
    view: View,
}

/// A new change. It was read back, and its root opens.
pub struct Made {
    pub file: ChangeFile,
    pub change: Change,
    /// What all changes say together with this one.
    ///
    /// Another new root can be due now (R4): files of somebody who was raised
    /// can make a change kept whose root not everybody has. So the caller works
    /// out [`Known`] anew with this change, and asks its view
    /// [`View::needs_new_root`]. The new root for all that is made then is the
    /// last one.
    pub view: View,
}

/// Why a change is not made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Who wants it has a lesser role than it takes.
    NotAllowed { needs: Role },
    /// Nobody can become the Owner, and about the Owner nothing can be changed.
    TheOwner,
    /// It says two things about this person.
    Twice(Id),
    /// Not all headers were read, and other files count after this change than
    /// before.
    HeadersNotRead,
    /// Exactly one person has to have mark 1 after a change by the Owner, and
    /// they have to be able to write. These would have it.
    Mark(Vec<Id>),
    /// It adds somebody or brings them back, and then there would be so many.
    TooManyMembers { members: usize },
    /// These people have announced a later version. Until a newer program is
    /// there this one only reads, and no answer changes that. Only the Owner can
    /// end it, by a change after which they have not got mark 1 any more. It
    /// needs [`Wish::and_what_it_ends`], since what they say can be true.
    NewerVersion { by: BTreeSet<Id> },
    /// So many hashes have to go. Those of files are the only ones that can: who
    /// may write has to sign these files again.
    TooLarge { hashes_too_many: usize },
    /// These people name changes that are not here, or have signed one of a
    /// later version. One of them can be a removal, so a person has to decide
    /// whether to go on (R2).
    SomethingMissing { named_by: BTreeSet<Id> },
    /// The root of this change should be handed on, and is not open here.
    NotOpen(Id),
    /// The file of this change is needed for its roots and was not given, or
    /// not as it was when it was checked.
    Unread(Id),
    /// This change would keep its effect: the new one lowers somebody else.
    NotTakenBack(Id),
    /// What came out is not what was wanted. This program or the memory is at
    /// fault, and there is nothing to be stored.
    NotAsWanted,
}

/// The first change, which makes the storage of `owner`. One of `others` has
/// mark 1: the identity that the Owner uses every day.
///
/// The recovery key has to be handed over before, for nothing else opens the
/// keys of the Owner.
pub fn first_change(
    owner: &Identity,
    others: Vec<NewEntry>,
    padding: bool,
) -> Result<Made, Refusal> {
    let storage_id = *owner.id().first_chunk().expect("16 of 32 bytes");
    let mut people = others;
    check_people(&people, &storage_id)?;
    for one in &mut people {
        one.files = (one.role < Role::Editor).then(HashList::default);
    }
    people.push(NewEntry {
        keys: Arc::new(PublicKeys::of(owner)),
        role: Role::Owner,
        files: None,
        mark: false,
    });
    let new = NewChange {
        storage_id,
        people,
        known: HashList::default(),
        older: BTreeMap::new(),
        to: Vec::new(),
        padding: Some(padding),
    };
    Draft::work_out(None, owner, new)?.sign()
}

impl<'a> Draft<'a> {
    /// Works out the change that `by` has to make for `wish`.
    pub fn new(known: &'a Known<'a>, by: &'a Identity, wish: Wish) -> Result<Draft<'a>, Refusal> {
        let before = &known.view;
        let first = known.changes.values().next().expect("there is a view");
        let storage_id = first.storage_id;
        let Wish {
            mut people,
            take_back,
            hand_on,
            goes_on_without,
            goes_on_without_all_named_by,
            and_what_it_ends,
        } = wish;
        check_people(&people, &storage_id)?;
        let is_for_the_owner = !take_back.is_empty()
            || people.iter().any(|one| {
                let who = one.keys.id();
                let has_mark = before.marked().any(|marked| marked == *who);
                one.role == Role::Admin
                    || one.mark
                    || before.role(who) == Role::Admin
                    || has_mark && one.role < Role::Editor
            });
        let needs = if is_for_the_owner {
            Role::Owner
        } else {
            Role::Admin
        };
        if before.role(&by.id()) < needs {
            return Err(Refusal::NotAllowed { needs });
        }
        if !known.me.contains(&by.id()) {
            // It would hand on less than they have.
            return Err(Refusal::NotAsWanted);
        }
        // Who could not write gets back all files they ever left.
        let changes_files = |one: &NewEntry| {
            let now = before.role(one.keys.id());
            now < Role::Editor || one.role < now
        };
        let is_about_files = !take_back.is_empty() || people.iter().any(changes_files);
        if is_about_files && !known.has_all_files {
            return Err(Refusal::HeadersNotRead);
        }
        let missing = |view: &View| {
            let by = known.who_announces(view);
            if !by.is_empty() {
                return Err(Refusal::NewerVersion { by });
            }
            let named_by =
                known.who_names_missing(view, &goes_on_without, &goes_on_without_all_named_by);
            if named_by.is_empty() {
                return Ok(());
            }
            Err(Refusal::SomethingMissing { named_by })
        };
        if !and_what_it_ends {
            missing(before)?;
        }

        let lowers = |who: &Id| {
            let mut lowered = people.iter().filter(|one| one.role < Role::Admin);
            lowered.any(|one| one.keys.id() == who)
        };
        let keeps_effect = |change: &&Id| {
            let change = known.changes.get(*change);
            !change.is_some_and(|change| lowers(&change.signer))
        };
        if let Some(change) = take_back.iter().find(keeps_effect) {
            return Err(Refusal::NotTakenBack(*change));
        }
        if let Some(change) = known.roots.unread().first() {
            return Err(Refusal::Unread(*change));
        }
        let is_open = |change: &Id| known.roots.is_open(change);
        let Knowledge {
            known: only_known,
            older,
        } = before.knowledge(is_open, &hand_on, &take_back);
        if let Some(change) = hand_on.iter().find(|change| !older.contains(change)) {
            return Err(Refusal::NotOpen(*change));
        }
        // What came in by a change that is taken back does not stay, and what was
        // refused by it can.
        let without;
        let counting = if take_back.is_empty() {
            before
        } else {
            let changes = changes_in(Some(known)).map(Facts::from);
            let view = View::without(&take_back, &storage_id, changes, []);
            without = view.ok_or(Refusal::NotAsWanted)?;
            &without
        };
        for one in &mut people {
            let (who, files) = (one.keys.id(), one.files.take());
            if one.role < Role::Editor {
                let stay = counting.files_that_stay(who, known.files);
                let is_wanted = |file: &&Id| match &files {
                    Some(files) => files.contains(file),
                    // What was refused until now can have been signed after that.
                    None => before.accepts(who, file),
                };
                one.files = Some(stay.iter().filter(is_wanted).copied().collect());
            }
        }
        let root = |change: &Id| known.roots.root(change).expect("it is open");
        let older = older.iter().map(|change| (*change, root(change)));
        let new = NewChange {
            storage_id,
            people,
            known: only_known,
            older: older.collect(),
            to: Vec::new(),
            padding: None,
        };
        let draft = Draft::work_out(Some(known), by, new)?;
        if and_what_it_ends {
            missing(&draft.view)?;
        }
        Ok(draft)
    }

    /// Who gets the root of `new`, which has everything else already, and
    /// whether it keeps to the limits.
    fn work_out(
        known: Option<&'a Known<'a>>,
        by: &'a Identity,
        mut new: NewChange<'a>,
    ) -> Result<Draft<'a>, Refusal> {
        let knowledge = Knowledge {
            known: new.known.clone(),
            older: new.older.keys().copied().collect(),
        };
        let people: Vec<About> = new.people.iter().map(NewEntry::about).collect();
        let by_id = by.id();
        let after = View::after(
            &new.storage_id,
            changes_in(known).map(Facts::from),
            files_in(known),
            by_id,
            &people,
            &knowledge,
        );
        let (_, view) = after.map_err(|_| Refusal::NotAsWanted)?;

        let before = known.map(|known| &known.view);
        let marked: Vec<Id> = view.marked().collect();
        let had_mark = |who: &Id| before.is_some_and(|view| view.marked().any(|one| one == *who));
        // An Admin can have taken this from them while the Owner gave them the
        // mark.
        let can_write = |who: &Id| view.role(who) >= Role::Editor;
        // Two devices can have made two at the same time. Until a person ends
        // one of them, the Owner can do everything else.
        let is_right =
            marked.iter().any(can_write) && (marked.len() == 1 || marked.iter().all(had_mark));
        let is_asked = is_owner(&by_id, &new.storage_id) && !people.is_empty();
        if is_asked && !is_right {
            return Err(Refusal::Mark(marked));
        }
        let members = view.members().count();
        let there_were = before.map_or(0, |view| view.members().count());
        if members > MAX_MEMBERS.max(there_were) {
            return Err(Refusal::TooManyMembers { members });
        }

        let in_changes = changes_in(known).flat_map(|change| &change.keys);
        let keys = in_changes.chain(new.people.iter().map(|one| &one.keys));
        let keys: BTreeMap<&Id, &Arc<PublicKeys>> = keys.map(|keys| (keys.id(), keys)).collect();
        let to = view
            .members()
            .map(|(who, _)| keys.get(&who).map(|keys| Arc::clone(keys)));
        new.to = to.collect::<Option<_>>().ok_or(Refusal::NotAsWanted)?;
        let too_long = new.file_len().saturating_sub(MAX_CHANGE_LEN);
        if too_long > 0 {
            let hashes_too_many = too_long.div_ceil(size_of::<Id>());
            return Err(Refusal::TooLarge { hashes_too_many });
        }
        Ok(Draft {
            known,
            by,
            new,
            view,
        })
    }

    /// What all changes say together with this one, under a hash by chance. So
    /// a person can be shown who comes back, who goes, and who gets which root.
    pub fn view(&self) -> &View {
        &self.view
    }

    /// Whose role becomes another one although the change does not name them,
    /// with the role before and after. That is so if something is taken back: a
    /// person has to be told who comes back and who goes, and can then name
    /// them too.
    pub fn others(&self) -> impl Iterator<Item = (Id, Role, Role)> {
        let before = self.known.map(|known| &known.view);
        let all = before.into_iter().chain([&self.view]);
        let all: BTreeSet<Id> = all.flat_map(View::members).map(|(who, _)| who).collect();
        let is_named = |who: &Id| self.new.people.iter().any(|one| one.keys.id() == who);
        let others = all.into_iter().filter(move |who| !is_named(who));
        let roles = others.map(move |who| {
            let before = before.map_or(Role::Nobody, |view| view.role(&who));
            (who, before, self.view.role(&who))
        });
        roles.filter(|(_, before, after)| before != after)
    }

    pub fn sign(self) -> Result<Made, Refusal> {
        let (file, change, _) = self.new.sign(self.by).map_err(|_| Refusal::NotAsWanted)?;
        let view = read_back(self.known, &self.view, self.by, &file, &change);
        let view = view.ok_or(Refusal::NotAsWanted)?;
        Ok(Made { file, change, view })
    }
}

fn changes_in<'a>(known: Option<&'a Known>) -> impl Iterator<Item = &'a Change> {
    known.into_iter().flat_map(|known| known.changes.values())
}

fn files_in<'a>(known: Option<&'a Known>) -> impl Iterator<Item = &'a FileRef> {
    known.into_iter().flat_map(|known| known.files)
}

/// Everything that a person must not find out only when it is too late. `None`
/// if the change is not the one that was planned.
fn read_back(
    known: Option<&Known>,
    planned: &View,
    by: &Identity,
    file: &ChangeFile,
    change: &Change,
) -> Option<View> {
    let root = change.open_root(file, by).ok()??;
    let check = |older: &Id| known?.changes.get(older).map(|older| older.check);
    let older = change.open_older_roots(file, &root, check).ok()?;
    let all_fit = older
        .iter()
        .all(|(_, root)| matches!(root, OlderRoot::Right(_)));

    let facts = changes_in(known).chain([change]).map(Facts::from);
    let view = View::new(&change.storage_id, facts, files_in(known))?;
    let was_open = |one: &Id| known.is_some_and(|known| known.roots.is_open(one));
    let can_open = |one: &Id| *one == change.hash || was_open(one);
    let is_as_planned = view.members().eq(planned.members())
        && view.marked().eq(planned.marked())
        // It counts, exactly the members get its root, and it knows every
        // removal and every lowering.
        && view.root_to_write(can_open) == Some(change.hash);
    (all_fit && is_as_planned).then_some(view)
}

/// What is wrong whoever wants it.
fn check_people(people: &[NewEntry], storage_id: &[u8; 16]) -> Result<(), Refusal> {
    let mut seen = BTreeSet::new();
    for one in people {
        let who = *one.keys.id();
        if one.role == Role::Owner || is_owner(&who, storage_id) {
            return Err(Refusal::TheOwner);
        }
        if one.mark && one.role < Role::Editor {
            return Err(Refusal::Mark(vec![who]));
        }
        if !seen.insert(who) {
            return Err(Refusal::Twice(who));
        }
    }
    Ok(())
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::NotAllowed { needs: Role::Owner } => f.write_str("only the Owner can do this"),
            Refusal::NotAllowed { .. } => f.write_str("only the Owner or an Admin can do this"),
            Refusal::TheOwner => f.write_str("there is one Owner for good"),
            Refusal::Twice(who) => write!(f, "{} is named twice", HEXLOWER.encode(who)),
            Refusal::HeadersNotRead => f.write_str(
                "all files have to be looked at before somebody is added, gets or loses the right \
                 to write, or something is taken back",
            ),
            Refusal::Mark(who) => match who[..] {
                [] => f.write_str(
                    "somebody who may write has to be the Owner's identity for every day",
                ),
                [who] => write!(
                    f,
                    "{} is the Owner's identity for every day and has to be able to write",
                    HEXLOWER.encode(&who)
                ),
                _ => write!(
                    f,
                    "one person can be the Owner's identity for every day, not {}",
                    who.len()
                ),
            },
            Refusal::TooManyMembers { members } => write!(
                f,
                "there would be {members} members, and there can be {MAX_MEMBERS}"
            ),
            Refusal::TooLarge { hashes_too_many } => {
                write!(
                    f,
                    "{hashes_too_many} files too many to keep all of them valid"
                )
            }
            Refusal::NewerVersion { .. } => f.write_str(
                "a later version of this program has changed who has access, so this one can only \
                 read",
            ),
            Refusal::SomethingMissing { .. } => f.write_str(
                "a change of who has access is missing, or a later version has made it, and it \
                 can be a removal",
            ),
            Refusal::NotOpen(change) => write!(
                f,
                "the root of the change {} cannot be handed on, for it is not open here",
                HEXLOWER.encode(change)
            ),
            Refusal::Unread(change) => write!(
                f,
                "the file of the change {} cannot be read now; wait until it has arrived or was \
                 downloaded, and try again",
                HEXLOWER.encode(change)
            ),
            Refusal::NotTakenBack(change) => write!(
                f,
                "the change {} was made by somebody whom this one does not lower",
                HEXLOWER.encode(change)
            ),
            Refusal::NotAsWanted => f.write_str("the change is not as it was wanted"),
        }
    }
}

impl std::error::Error for Refusal {}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use serde_json::Value;

    use super::{
        super::{as_files::*, testing::*, *},
        *,
    };
    use crate::{
        identity::{kem_generate, seal_root},
        types::{Secret, fixed},
    };
    use Role::{Admin, Editor, Nobody, Owner, Viewer};

    const OWNER: u8 = 1;
    /// With mark 1.
    const DAILY: u8 = 2;
    const B: u8 = 3;
    const C: u8 = 4;
    const W: u8 = 5;
    const V: u8 = 6;
    /// Does not belong to the storage at first.
    const X: u8 = 7;

    /// What has arrived on one device. Another device is a clone of it.
    #[derive(Clone, Default)]
    struct Device {
        changes: BTreeMap<Id, Change>,
        bytes: BTreeMap<Id, Vec<u8>>,
        files: Vec<FileRef>,
        there: Vec<NewerChange>,
        gone: Vec<NewerChange>,
        lacks_headers: bool,
    }

    fn id(who: u8) -> Id {
        identity(who).id()
    }

    fn header(number: u8) -> Id {
        [number; 32]
    }

    /// Everything about the files of somebody is worked out.
    fn wanted(who: u8, role: Role) -> NewEntry {
        NewEntry {
            files: None,
            ..entry(&identity(who), role)
        }
    }

    fn marked(who: u8, role: Role) -> NewEntry {
        NewEntry {
            mark: true,
            ..wanted(who, role)
        }
    }

    fn people(people: impl IntoIterator<Item = NewEntry>) -> Wish {
        Wish {
            people: people.into_iter().collect(),
            ..Wish::default()
        }
    }

    fn set(role: Role, who: u8) -> Wish {
        people([wanted(who, role)])
    }

    impl Device {
        fn new() -> Device {
            let others = [(B, Admin), (C, Admin), (W, Editor), (V, Viewer)];
            let others = others.map(|(who, role)| wanted(who, role)).into_iter();
            let others = others.chain([marked(DAILY, Admin)]).collect();
            let mut device = Device::default();
            device.take(first_change(&identity(OWNER), others, false).unwrap());
            device
        }

        fn view(&self) -> View {
            let changes = self.changes.values().map(Facts::from);
            View::new(&storage_of(&identity(OWNER)), changes, &self.files).unwrap()
        }

        fn roots(&self, view: &View, me: &Identity) -> Roots {
            let read = |change: &Id| Some(self.bytes[change].clone());
            let roots = open_roots(view, &self.changes, &[me], read);
            assert!(roots.unread().is_empty());
            roots
        }

        fn draft<T>(
            &self,
            by: u8,
            wish: Wish,
            look: impl FnOnce(Draft) -> Result<T, Refusal>,
        ) -> Result<T, Refusal> {
            let by = identity(by);
            let files = match self.lacks_headers {
                true => Headers::NotAll(&self.files),
                false => Headers::All(&self.files),
            };
            let read = |change: &Id| Some(self.bytes[change].clone());
            let newer = Newer {
                there: &self.there,
                gone: &self.gone,
            };
            let known = Known::new(&self.changes, files, newer, &[&by], read);
            look(Draft::new(&known.unwrap(), &by, wish)?)
        }

        fn signed(&self, by: u8, wish: Wish) -> Made {
            self.draft(by, wish, |draft| draft.sign()).unwrap()
        }

        fn refusal(&self, by: u8, wish: Wish) -> Option<Refusal> {
            self.draft(by, wish, |_| Ok(())).err()
        }

        fn take(&mut self, made: Made) -> Id {
            let hash = made.change.hash;
            self.bytes.insert(hash, with_room(&made.file));
            self.changes.insert(hash, made.change);
            assert_eq!(self.view(), made.view);
            hash
        }

        /// To sign takes longer than all the rest.
        fn take_unsigned(&mut self, new: NewChange, by: u8) -> Id {
            let file = new.leave_unsigned(&identity(by)).0;
            let change = file.trust_own_copy(&KeyRing::default()).unwrap();
            let hash = change.hash;
            self.bytes.insert(hash, with_room(&file));
            self.changes.insert(hash, change);
            hash
        }

        fn make(&mut self, by: u8, wish: Wish) -> Id {
            let made = self.signed(by, wish);
            self.take(made)
        }

        fn get(&mut self, change: Id, from: &Device) {
            self.changes.insert(change, from.changes[&change].clone());
            self.bytes.insert(change, from.bytes[&change].clone());
        }

        fn write(&mut self, by: u8, file: u8, root: Id) {
            self.files.push(FileRef {
                hash: header(file),
                signer: id(by),
                root,
            });
        }

        fn write_many(&mut self, by: u8, files: usize) {
            let (signer, root) = (id(by), *self.changes.keys().next().unwrap());
            self.files.extend((0..files as u64).map(|n| {
                let mut hash = [0; 32];
                hash[..8].copy_from_slice(&n.to_be_bytes());
                FileRef { hash, signer, root }
            }));
        }

        fn needs_new_root(&self, me: u8) -> bool {
            let view = self.view();
            let roots = self.roots(&view, &identity(me));
            view.needs_new_root(|change| roots.is_open(change))
        }

        /// To somebody who has every file there is and keeps to no rule.
        fn everything_open_to(&self, who: &Id) -> BTreeSet<Id> {
            let theirs = self.changes.values().filter(|one| one.to.contains(who));
            let mut next: Vec<Id> = theirs.map(|change| change.hash).collect();
            let mut open = BTreeSet::new();
            while let Some(change) = next.pop() {
                if open.insert(change) {
                    next.extend(self.changes[&change].older.iter());
                }
            }
            open
        }

        /// The numbers of the files of `who` in the entry that `change` has.
        fn list(&self, change: Id, who: u8) -> Option<Vec<u8>> {
            let people = &self.changes[&change].people;
            let about = people.iter().find(|about| about.who == id(who)).unwrap();
            let files = about.files.as_ref()?;
            Some(files.iter().map(|file| file[0]).collect())
        }
    }

    fn hashes<const N: usize>(some: [Id; N]) -> BTreeSet<Id> {
        some.into()
    }

    fn roles<const N: usize>(view: &View, who: [u8; N]) -> [Role; N] {
        who.map(|who| view.role(&id(who)))
    }

    #[test]
    fn first_change_is_as_the_vectors_have_it() {
        let config = include_str!("../../../../vectors/next/config.json");
        let mut compared = 0;
        for v in vectors(config) {
            let (i, name) = (&v["inputs"], &v["name"]);
            let list = |field: &str| i[field].as_array().unwrap().clone();
            let owner = Identity::from_seed(&Secret::from_bytes(array(&i["signer_identity"])));
            let people = list("people");
            let others = people.iter().filter(|one| one["role"] != 4).map(|one| {
                let keys =
                    PublicKeys::decode(&hex(&one["verifying_key"]), &hex(&one["kem_public"]));
                NewEntry {
                    keys: Arc::new(keys.unwrap()),
                    role: number(&one["role"]).try_into().unwrap(),
                    files: None,
                    mark: one["mark"] == 1,
                }
            });
            let others: Vec<NewEntry> = others.collect();
            // Those where everybody who has an entry gets the root.
            let is_first = list("known").is_empty() && list("older").is_empty();
            if !is_first || i["padding"].is_null() || list("to").len() != others.len() + 1 {
                continue;
            }
            // Its hash is not known before, and one by chance stands for it.
            let randomness = [&[0; 32], &hex(&i["randomness"])[..]].concat();
            let padding = i["padding"] == true;
            let made = fixed::with(&randomness, || first_change(&owner, others, padding));
            let made = made.unwrap_or_else(|refusal| panic!("{name}: {refusal}"));
            assert!(made.file.bytes() == hex(&v["expected"]["change"]), "{name}");
            compared += 1;
        }
        assert!(compared > 1, "with padding and without");
    }

    #[test]
    fn first_change_makes_a_storage() {
        let first = |others| first_change(&identity(OWNER), others, true);
        let made = first(vec![marked(DAILY, Editor), wanted(V, Viewer)]).unwrap();
        assert_eq!(
            roles(&made.view, [OWNER, DAILY, V, W]),
            [Owner, Editor, Viewer, Nobody]
        );
        assert!(made.view.marked().eq([id(DAILY)]));
        assert_eq!(made.change.padding, Some(true));
        assert!(!made.view.needs_new_root(|_| true));

        let refused = |others| first(others).err();
        assert_eq!(refused(vec![]), Some(Refusal::Mark(vec![])));
        assert_eq!(
            refused(vec![wanted(DAILY, Editor)]),
            Some(Refusal::Mark(vec![]))
        );
        let Some(Refusal::Mark(both)) = refused(vec![marked(DAILY, Editor), marked(B, Admin)])
        else {
            panic!("only one can have it");
        };
        assert_eq!(both.len(), 2);
        assert_eq!(
            refused(vec![marked(V, Viewer)]),
            Some(Refusal::Mark(vec![id(V)]))
        );
        let daily = || marked(DAILY, Editor);
        assert_eq!(
            refused(vec![daily(), wanted(OWNER, Editor)]),
            Some(Refusal::TheOwner)
        );
        assert_eq!(
            refused(vec![daily(), wanted(W, Owner)]),
            Some(Refusal::TheOwner)
        );
        assert_eq!(
            refused(vec![daily(), daily()]),
            Some(Refusal::Twice(id(DAILY)))
        );
    }

    /// What the next change says that it knows, if its maker goes on without
    /// all that is missing.
    #[test]
    fn next_changes_are_as_the_vectors_say() {
        let mut made = 0;
        for v in vectors(SETS) {
            let Some(expected) = v["expected"].get("next_changes") else {
                continue;
            };
            let (set, name) = (SetAsFiles::of(&v["inputs"]), &v["name"]);
            let view = set.view().unwrap();
            let names = set
                .changes
                .values()
                .flat_map(|one| one.known.iter().chain(one.older.iter()));
            let named_by_files = set.files.iter().map(|file| &file.root);
            let missing = names
                .chain(named_by_files)
                .filter(|one| !set.changes.contains_key(*one));
            let missing: BTreeSet<Id> = missing.copied().collect();
            for expected in expected.as_array().unwrap() {
                let me = &set.people[&number(&expected["who"])];
                let read = |change: &Id| Some(set.bytes[change].clone());
                let files = Headers::NotAll(&set.files);
                let known = Known::new(&set.changes, files, Newer::default(), &[me], read);
                let known = known.unwrap();
                let wish = |goes_on_without| Wish {
                    goes_on_without,
                    ..Wish::default()
                };
                let is_waiting = view.changes_naming_missing().next().is_some();
                let refused = Draft::new(&known, me, wish(BTreeSet::new())).err();
                assert_eq!(refused.is_some(), is_waiting, "{name}: {refused:?}");
                let draft = Draft::new(&known, me, wish(missing.clone())).unwrap();
                let change = draft.sign().unwrap().change;
                let numbers_of = |list: &HashList| Value::from(set.numbers_of(list.iter()));
                assert_eq!(numbers_of(&change.known), expected["known"], "{name}");
                assert_eq!(numbers_of(&change.older), expected["older"], "{name}");
                made += 1;
            }
        }
        assert!(made > 50, "{made}");
    }

    /// What can stay for somebody who is removed by the same change that takes
    /// back everything by one Admin.
    #[test]
    fn next_lists_are_as_the_vectors_say() {
        for v in vectors(SETS) {
            let name = v["name"].as_str().unwrap();
            let Some(expected) = v["expected"].get("next_files_without") else {
                assert!(!name.starts_with("listed-"), "{name}");
                continue;
            };
            let set = SetAsFiles::of(&v["inputs"]);
            let owner = &set.people[&number(&v["inputs"]["owner"])];
            let read = |change: &Id| Some(set.bytes[change].clone());
            let files = Headers::All(&set.files);
            let known = Known::new(&set.changes, files, Newer::default(), &[owner], read);
            let known = known.unwrap();
            let said = set.changes.values().flat_map(|change| &change.people);
            let listed = said.filter_map(|about| about.files.as_ref());
            let all = set.files.iter().map(|file| file.hash);
            let all = all.chain(listed.flat_map(|files| files.iter().copied()));
            let all: HashList = all.collect();
            for expected in expected.as_array().unwrap() {
                let [by, who] = ["by", "who"].map(|one| &set.people[&number(&expected[one])]);
                let theirs = set.changes.values().filter(|one| one.signer == by.id());
                let gone = |who| NewEntry {
                    files: Some(all.clone()),
                    ..entry(who, Nobody)
                };
                let wish = Wish {
                    take_back: theirs.map(|change| change.hash).collect(),
                    goes_on_without: set.files.iter().map(|file| file.root).collect(),
                    ..people([gone(by), gone(who)])
                };
                let draft = Draft::new(&known, owner, wish).unwrap();
                let mut entries = draft.new.people.iter();
                let entry = entries.find(|one| *one.keys.id() == who.id()).unwrap();
                let files = entry.files.as_ref().unwrap().iter();
                let files = files.map(|file| u64::from_be_bytes(file[24..].try_into().unwrap()));
                assert_eq!(files.collect::<Value>(), expected["files"], "{name}");
            }
        }
    }

    #[test]
    fn everybody_may_do_what_their_role_says() {
        let mut device = Device::new();
        let editor_and_mark = people([wanted(DAILY, Admin), marked(W, Editor)]);
        let mut with_mark_on_an_editor = device.clone();
        with_mark_on_an_editor.make(OWNER, editor_and_mark);
        device.make(OWNER, set(Editor, B));
        // B was an Admin and is an Editor now.
        let needs = |needs| Some(Refusal::NotAllowed { needs });
        for by in [B, W, V, X] {
            assert_eq!(device.refusal(by, Wish::default()), needs(Admin));
            assert_eq!(device.refusal(by, set(Viewer, by)), needs(Admin));
        }
        for (role, who) in [(Admin, X), (Editor, DAILY), (Nobody, C), (Admin, C)] {
            assert_eq!(device.refusal(C, set(role, who)), needs(Owner), "{role:?}");
        }
        assert_eq!(device.refusal(C, people([marked(W, Editor)])), needs(Owner));
        for (role, who) in [
            (Editor, X),
            (Viewer, W),
            (Nobody, W),
            (Editor, V),
            (Nobody, B),
        ] {
            for by in [C, DAILY, OWNER] {
                let made = device.signed(by, set(role, who));
                assert_eq!(roles(&made.view, [who]), [role]);
                assert!(made.view.counts(&made.change.hash));
            }
        }
        for by in [C, OWNER] {
            let as_owner = people([wanted(OWNER, Editor)]);
            assert_eq!(device.refusal(by, as_owner), Some(Refusal::TheOwner));
            assert_eq!(device.refusal(by, set(Owner, W)), Some(Refusal::TheOwner));
            let twice = people([wanted(W, Editor), wanted(W, Viewer)]);
            assert_eq!(device.refusal(by, twice), Some(Refusal::Twice(id(W))));
        }

        // An Admin cannot take the right to write from who has the mark, for
        // only the Owner can give it to somebody else.
        let device = with_mark_on_an_editor;
        assert!(device.view().marked().eq([id(W)]));
        for role in [Viewer, Nobody] {
            assert_eq!(device.refusal(C, set(role, W)), needs(Owner));
        }
        assert_eq!(device.refusal(C, set(Editor, W)), None);

        // Nothing at all is here.
        let nothing = BTreeMap::new();
        let known = Known::new(&nothing, Headers::All(&[]), Newer::default(), &[], |_| None);
        assert!(known.is_none());
    }

    #[test]
    fn mark_goes_to_exactly_one() {
        let mut device = Device::new();
        let mark = |who: &[u8]| {
            let mut who: Vec<Id> = who.iter().map(|who| id(*who)).collect();
            who.sort_unstable();
            Some(Refusal::Mark(who))
        };
        // Taken from one without an heir, in every way.
        for role in [Nobody, Viewer, Editor, Admin] {
            assert_eq!(device.refusal(OWNER, set(role, DAILY)), mark(&[]));
        }
        assert_eq!(
            device.refusal(OWNER, people([marked(DAILY, Viewer)])),
            mark(&[DAILY])
        );
        // Given to a second one.
        assert_eq!(
            device.refusal(OWNER, people([marked(C, Admin)])),
            mark(&[DAILY, C])
        );
        // They keep it with another role, and it can go to somebody new.
        assert_eq!(device.refusal(OWNER, people([marked(DAILY, Editor)])), None);
        let heir = |who| people([wanted(DAILY, Nobody), marked(who, Admin)]);
        let other = {
            let mut other = device.clone();
            let change = other.make(OWNER, heir(X));
            assert!(other.view().marked().eq([id(X)]));
            (change, other)
        };

        // An Admin removes the heir at the same time, or makes them a Viewer.
        for role in [Nobody, Viewer] {
            let (mut device, mut at_c) = (device.clone(), device.clone());
            let taken = at_c.make(C, set(role, W));
            let to_w = people([wanted(DAILY, Nobody), marked(W, Editor)]);
            device.make(OWNER, to_w);
            device.get(taken, &at_c);
            assert!(device.view().marked().eq([id(W)]));
            assert_eq!(device.refusal(OWNER, set(Editor, V)), mark(&[W]));
            let second = people([marked(V, Editor)]);
            assert_eq!(device.refusal(OWNER, second), mark(&[V, W]));
            // Somebody else gets it, or W the role back. A new root is made all
            // the same.
            let anew = people([wanted(W, Nobody), marked(V, Editor)]);
            assert_eq!(device.refusal(OWNER, anew), None);
            assert_eq!(device.refusal(OWNER, people([marked(W, Editor)])), None);
            assert_eq!(device.refusal(OWNER, Wish::default()), None);
        }

        // On two devices at the same time: now two have it.
        device.make(OWNER, heir(W));
        device.get(other.0, &other.1);
        assert_eq!(device.view().marked().count(), 2);
        // That stops nothing else, but does not get worse either.
        assert_eq!(device.refusal(OWNER, set(Admin, V)), None);
        assert_eq!(
            device.refusal(OWNER, people([marked(V, Admin)])),
            mark(&[V, W, X])
        );
        assert_eq!(device.refusal(OWNER, Wish::default()), None);
        let mut one = device.clone();
        one.make(OWNER, people([wanted(X, Nobody), marked(W, Admin)]));
        assert!(one.view().marked().eq([id(W)]));

        // An Admin who does not know it removes one of two, or both.
        let mut two = Device::new();
        let [mut other, mut at_c] = [two.clone(), two.clone()];
        two.make(OWNER, people([wanted(DAILY, Nobody), marked(W, Editor)]));
        let to_v = other.make(OWNER, people([wanted(DAILY, Nobody), marked(V, Editor)]));
        two.get(to_v, &other);
        let removals = [W, V].map(|who| at_c.make(C, set(Nobody, who)));
        two.get(removals[0], &at_c);
        assert_eq!(two.refusal(OWNER, set(Editor, X)), None);
        two.get(removals[1], &at_c);
        assert_eq!(two.refusal(OWNER, set(Editor, X)), mark(&[W, V]));
        let anew = people([wanted(W, Nobody), wanted(V, Nobody), marked(X, Editor)]);
        assert_eq!(two.refusal(OWNER, anew), None);

        // Each device ends another one, and nobody has it.
        let ends = |ended| {
            let mut device = device.clone();
            let change = device.make(OWNER, set(Editor, ended));
            (change, device)
        };
        let (first, second) = (ends(W), ends(X));
        device.get(first.0, &first.1);
        device.get(second.0, &second.1);
        assert_eq!(device.view().marked().count(), 0);
        // An Admin goes on, and so does a new root. The next word of the Owner
        // about people has to give it to somebody.
        assert_eq!(device.refusal(C, set(Viewer, V)), None);
        assert_eq!(device.refusal(OWNER, Wish::default()), None);
        assert_eq!(device.refusal(OWNER, set(Editor, V)), mark(&[]));
        assert_eq!(device.refusal(OWNER, people([marked(V, Editor)])), None);
    }

    /// Many people, each with keys that take little time to make.
    fn crowd(count: usize) -> Vec<NewEntry> {
        let signing = identity(W).signing.verifying_key().encode();
        let one = |_| NewEntry {
            keys: Arc::new(PublicKeys::decode(&signing, &kem_generate().1.encode()).unwrap()),
            role: Viewer,
            files: None,
            mark: false,
        };
        (0..count).map(one).collect()
    }

    #[test]
    fn nobody_is_added_to_a_full_storage() {
        let full = |others: Vec<NewEntry>| first_change(&identity(OWNER), others, false);
        let mut others = crowd(MAX_MEMBERS - 4);
        others.extend([marked(DAILY, Admin), wanted(B, Admin)]);
        let [one, two] = [others[0].keys.clone(), others[1].keys.clone()];
        let mut device = Device::default();
        // With the Owner there is room for one more.
        device.take(full(others.clone()).unwrap());
        others.extend(crowd(2));
        let too_many = |members| Some(Refusal::TooManyMembers { members });
        assert_eq!(full(others).err(), too_many(257));

        let mut other = device.clone();
        device.make(B, set(Editor, W));
        assert_eq!(device.view().members().count(), MAX_MEMBERS);
        assert_eq!(device.refusal(B, set(Editor, X)), too_many(257));
        // Two people add somebody at the same time.
        let change = other.make(DAILY, set(Editor, X));
        device.get(change, &other);
        assert_eq!(device.view().members().count(), 257);
        assert_eq!(device.refusal(B, set(Editor, V)), too_many(258));
        // Everything else goes on: a new root, a role, less, and new keys.
        let gone = |keys: &Arc<PublicKeys>| NewEntry {
            keys: keys.clone(),
            ..wanted(V, Nobody)
        };
        assert_eq!(device.refusal(B, Wish::default()), None);
        assert_eq!(device.refusal(B, set(Viewer, X)), None);
        assert_eq!(device.refusal(B, people([gone(&one)])), None);
        assert_eq!(
            device.refusal(B, people([gone(&one), wanted(V, Viewer)])),
            None
        );
        assert_eq!(
            device.refusal(B, people([gone(&one), gone(&two), wanted(V, Viewer)])),
            None
        );
    }

    #[test]
    fn who_comes_back_counts_as_added() {
        let mut others = crowd(MAX_MEMBERS - 4);
        others.extend([marked(DAILY, Admin), wanted(B, Admin), wanted(W, Editor)]);
        let mut device = Device::default();
        device.take(first_change(&identity(OWNER), others, false).unwrap());
        let removal = device.make(B, set(Nobody, W));
        device.make(DAILY, set(Editor, X));
        assert_eq!(device.view().members().count(), MAX_MEMBERS);
        let back = |more: Option<NewEntry>, role| Wish {
            take_back: hashes([removal]),
            ..people([wanted(B, role)].into_iter().chain(more))
        };
        let too_many = Some(Refusal::TooManyMembers { members: 257 });
        assert_eq!(device.refusal(OWNER, back(None, Editor)), too_many);
        // Somebody else goes with the same change.
        assert_eq!(device.refusal(OWNER, back(None, Nobody)), None);
        assert_eq!(
            device.refusal(OWNER, back(Some(wanted(X, Nobody)), Editor)),
            None
        );
    }

    #[test]
    fn length_of_a_file_is_known_before() {
        let mut device = Device::new();
        let lens = |device: &Device, by, wish| {
            device.draft(by, wish, |draft| {
                let expected = draft.new.file_len();
                assert_eq!(draft.sign()?.file.bytes().len(), expected);
                Ok(())
            })
        };
        // With no older one to hand on.
        let owner = identity(OWNER);
        let first = nothing_new(storage_of(&owner), &owner);
        let expected = first.file_len();
        assert_eq!(first.sign(&owner).unwrap().0.bytes().len(), expected);
        lens(&device, B, Wish::default()).unwrap();
        for number in 0..30 {
            device.write(W, number, *device.changes.keys().next().unwrap());
            if number % 7 == 0 {
                device.make(B, Wish::default());
                lens(&device, C, set(Viewer, W)).unwrap();
            }
        }
        // Heads of every length, and more than 23 people.
        for (files, more) in [(0, 0), (7, 7), (8, 24), (2047, 8), (2048, 30)] {
            device.files.clear();
            device.write_many(W, files);
            let mut wish = people(crowd(more));
            wish.people.push(wanted(W, Nobody));
            lens(&device, B, wish).unwrap();
        }
    }

    #[test]
    fn change_over_the_limit_says_by_how_much() {
        let most = MAX_CHANGE_LEN / 32;
        let mut device = Device::new();
        device.write_many(W, most);
        let with = |files: usize| {
            let list = device.files[..files].iter().map(|file| file.hash);
            let one = NewEntry {
                files: Some(list.collect()),
                ..wanted(W, Nobody)
            };
            people([one])
        };
        let Some(Refusal::TooLarge { hashes_too_many }) = device.refusal(B, with(most)) else {
            panic!("it is over the limit");
        };
        let fit = most - hashes_too_many;
        let too_many = |hashes_too_many| Some(Refusal::TooLarge { hashes_too_many });
        assert_eq!(device.refusal(B, with(fit + 1)), too_many(1));
        assert_eq!(device.refusal(B, with(fit + 3)), too_many(3));
        let made = device.signed(B, with(fit));
        let len = made.file.bytes().len();
        assert!(len <= MAX_CHANGE_LEN && len + 32 > MAX_CHANGE_LEN, "{len}");
        assert!(made.view.accepts(&id(W), &device.files[0].hash));
    }

    #[test]
    fn nothing_is_made_while_something_is_missing() {
        let mut device = Device::new();
        let first = *device.changes.keys().next().unwrap();
        let start = device.clone();
        let mut other = device.clone();
        let removal = other.make(C, set(Nobody, V));
        let names_it = other.make(C, set(Editor, X));
        device.get(names_it, &other);
        let missing = |who: &[u8]| {
            let named_by = who.iter().map(|who| id(*who)).collect();
            Some(Refusal::SomethingMissing { named_by })
        };
        let without = |goes_on_without, what_it_ends, wish| Wish {
            goes_on_without,
            and_what_it_ends: what_it_ends,
            ..wish
        };
        let root = Wish::default;
        assert_eq!(device.refusal(B, root()), missing(&[C]));
        assert_eq!(
            device.refusal(B, without(hashes([first]), false, root())),
            missing(&[C])
        );
        let answered = without(hashes([removal]), false, root());
        assert_eq!(device.refusal(B, answered), None);
        // Or an answer for all that a change names.
        let all_named_by = |change| Wish {
            goes_on_without_all_named_by: hashes([change]),
            ..Wish::default()
        };
        assert_eq!(device.refusal(B, all_named_by(names_it)), None);
        // Neither stands for the other: what a missing one names nobody knows.
        assert_eq!(device.refusal(B, all_named_by(removal)), missing(&[C]));
        let of_names_it = without(hashes([names_it]), false, root());
        assert_eq!(device.refusal(B, of_names_it), missing(&[C]));

        // One of two is not enough.
        let mut names_two = start.clone();
        let another = names_two.make(DAILY, set(Viewer, W));
        names_two.get(removal, &other);
        let names_both = names_two.make(DAILY, Wish::default());
        let mut lacks_two = start.clone();
        lacks_two.get(names_both, &names_two);
        for (answered, refused) in [
            (hashes([removal]), missing(&[DAILY])),
            (hashes([another]), missing(&[DAILY])),
            (hashes([removal, another]), None),
        ] {
            let wish = without(answered, false, root());
            assert_eq!(lacks_two.refusal(B, wish), refused);
        }

        // The answer for one ends for what it names when it arrives.
        let mut late = start;
        late.make(C, Wish::default());
        let mut from_afar = other.clone();
        let last = from_afar.make(C, set(Viewer, X));
        late.get(last, &from_afar);
        let answered = || without(hashes([removal, names_it]), false, root());
        assert_eq!(late.refusal(B, answered()), None);
        let only_newer = || without(hashes([names_it]), false, root());
        assert_eq!(late.refusal(B, only_newer()), missing(&[C]));
        late.get(names_it, &from_afar);
        assert_eq!(late.refusal(B, only_newer()), missing(&[C]));
        assert_eq!(late.refusal(B, answered()), None);

        // Files name others, and one person has answered for one of them.
        let invented = [[88; 32], [89; 32]];
        device.write(W, 1, invented[0]);
        device.write(X, 2, invented[1]);
        let answered = || hashes([removal]);
        let after = |ends, wish| device.refusal(B, without(answered(), ends, wish));
        assert_eq!(after(false, root()), missing(&[W, X]));
        assert_eq!(after(true, root()), missing(&[W, X]));
        // Whom a removal does not end can go on naming, so both have to go.
        assert_eq!(after(true, set(Nobody, W)), missing(&[X]));
        let both = || people([wanted(W, Nobody), wanted(X, Viewer)]);
        assert_eq!(after(true, both()), None);
        // But only if the person goes on without that as well.
        assert_eq!(after(false, both()), missing(&[W, X]));
        // What a file that stays valid names is still missing.
        device.files.retain(|file| file.signer != id(X));
        let all = hashes([removal, invented[0]]);
        assert_eq!(device.refusal(B, without(all, false, set(Nobody, W))), None);

        // Once it is there nobody is asked.
        device.files.clear();
        device.get(removal, &other);
        assert_eq!(device.refusal(B, root()), None);
    }

    /// What a later version has made can be a removal.
    #[test]
    fn change_of_a_later_version_is_missing() {
        let start = Device::new();
        let newer = |who| NewerChange {
            hash: [77; 32],
            version: 2,
            signer: id(who),
        };
        let by = |who| {
            let mut device = start.clone();
            device.gone.push(newer(who));
            device
        };
        let missing = |who| {
            let named_by = hashes([id(who)]);
            Some(Refusal::SomethingMissing { named_by })
        };
        let answered = |wish| Wish {
            goes_on_without: hashes([[77; 32]]),
            ..wish
        };
        for who in [OWNER, DAILY, B] {
            assert_eq!(by(who).refusal(C, Wish::default()), missing(who));
            assert_eq!(by(who).refusal(C, answered(Wish::default())), None);
        }
        // Nobody else can stop anything by that.
        for who in [W, V, X] {
            assert_eq!(by(who).refusal(C, Wish::default()), None);
        }

        // As long as its file is there it announces the version, and an answer
        // from the time when it was gone does not help. By another Admin it is
        // like one that is gone.
        let there = |who| {
            let mut device = start.clone();
            device.there.push(newer(who));
            device
        };
        for who in [OWNER, DAILY] {
            let by = hashes([id(who)]);
            let refused = Some(Refusal::NewerVersion { by });
            for me in [OWNER, C] {
                assert_eq!(there(who).refusal(me, Wish::default()), refused);
                assert_eq!(there(who).refusal(me, answered(set(Nobody, W))), refused);
            }
            // The Owner can only take mark 1 from who announced it, and says
            // so.
            let heir = |role, and_what_it_ends| Wish {
                and_what_it_ends,
                ..people([wanted(DAILY, role), marked(W, Editor)])
            };
            assert_eq!(there(who).refusal(OWNER, heir(Editor, false)), refused);
            if who == OWNER {
                assert_eq!(there(who).refusal(OWNER, heir(Editor, true)), refused);
                continue;
            }
            assert_eq!(there(who).refusal(OWNER, heir(Editor, true)), None);
            // From an Admin it can be a removal, so it is asked about before.
            let stays = || heir(Admin, true);
            assert_eq!(there(who).refusal(OWNER, stays()), missing(who));
            assert_eq!(there(who).refusal(OWNER, answered(stays())), None);
        }
        assert_eq!(there(B).refusal(C, Wish::default()), missing(B));
        assert_eq!(there(B).refusal(C, answered(Wish::default())), None);
        assert_eq!(there(W).refusal(C, Wish::default()), None);
        // Only who announces it is named, not another Admin with one of theirs.
        let mut two = there(DAILY);
        two.there.push(NewerChange {
            hash: [78; 32],
            ..newer(B)
        });
        let refused = Refusal::NewerVersion {
            by: hashes([id(DAILY)]),
        };
        assert_eq!(two.refusal(C, Wish::default()), Some(refused));

        // It ends with the office or the mark, if the person says so.
        let ends = |wish| Wish {
            and_what_it_ends: true,
            ..wish
        };
        assert_eq!(by(B).refusal(OWNER, set(Editor, B)), missing(B));
        assert_eq!(by(B).refusal(OWNER, ends(set(Editor, B))), None);
        assert_eq!(by(B).refusal(OWNER, ends(set(Editor, C))), missing(B));
        // An Editor with the mark is heeded, also after a removal by an Admin
        // who did not know of it.
        let mut device = by(W);
        let mut at_c = start.clone();
        let removal = at_c.make(C, set(Nobody, W));
        let to_w = || people([wanted(DAILY, Admin), marked(W, Editor)]);
        assert_eq!(device.refusal(OWNER, ends(to_w())), missing(W));
        device.make(OWNER, answered(to_w()));
        assert_eq!(device.refusal(C, Wish::default()), missing(W));
        device.get(removal, &at_c);
        assert_eq!(device.view().role(&id(W)), Nobody);
        assert_eq!(device.refusal(C, Wish::default()), missing(W));
        let to_another = people([wanted(W, Editor), marked(DAILY, Admin)]);
        assert_eq!(device.refusal(OWNER, ends(to_another)), None);

        // A later program knows what it says.
        let mut device = start.clone();
        let change = device.make(OWNER, set(Viewer, W));
        let newer = NewerChange {
            hash: change,
            ..newer(OWNER)
        };
        device.there.push(newer.clone());
        device.gone.push(newer);
        assert_eq!(device.refusal(C, Wish::default()), None);
    }

    #[test]
    fn whoever_adds_or_takes_away_has_read_all_headers() {
        let mut device = Device::new();
        let by_c = device.make(C, set(Editor, V));
        device.make(OWNER, set(Editor, C));
        device.lacks_headers = true;
        let refused = Some(Refusal::HeadersNotRead);
        // C stays an Editor, but V is no longer one.
        let back = Wish {
            take_back: hashes([by_c]),
            ..set(Editor, C)
        };
        assert_eq!(device.refusal(OWNER, back), refused);
        let mut device = Device::new();
        device.lacks_headers = true;
        // V gets the right to write, and with it all files V ever left.
        for (role, who) in [
            (Nobody, W),
            (Viewer, W),
            (Editor, C),
            (Viewer, V),
            (Editor, V),
            (Admin, V),
            (Viewer, X),
            (Editor, X),
            (Nobody, X),
        ] {
            assert_eq!(device.refusal(OWNER, set(role, who)), refused, "{role:?}");
        }
        let one_of_two = people([wanted(V, Editor), wanted(W, Nobody)]);
        assert_eq!(device.refusal(OWNER, one_of_two), refused);
        // A new root, an office, and the mark take nothing from anybody.
        assert_eq!(device.refusal(B, Wish::default()), None);
        for (role, who) in [(Editor, W), (Admin, W), (Admin, C)] {
            assert_eq!(device.refusal(OWNER, set(role, who)), None);
        }
        let heir = people([wanted(DAILY, Admin), marked(W, Editor)]);
        assert_eq!(device.refusal(OWNER, heir), None);
    }

    /// Whoever went on without a removal must not hand the root in use to the
    /// person removed, and says so if a person wants it all the same.
    #[test]
    fn root_of_who_knew_more_is_handed_on_by_a_person_only() {
        let mut device = Device::new();
        let first = *device.changes.keys().next().unwrap();
        let mut other = device.clone();
        let removal = other.make(C, set(Nobody, V));
        let names_it = other.make(C, set(Editor, X));
        device.get(names_it, &other);
        let wish = |hand_on| Wish {
            goes_on_without: hashes([removal]),
            hand_on,
            ..Wish::default()
        };
        let made = device.signed(B, wish(hashes([])));
        assert!(made.change.older[..] == [first] && made.change.known[..] == [names_it]);
        let gets_it = |view: &View| view.holders(&names_it).contains(&id(V));
        assert!(!gets_it(&made.view));
        let made = device.draft(B, wish(hashes([names_it])), |draft| {
            // The person can be told before.
            assert!(gets_it(draft.view()));
            draft.sign()
        });
        let made = made.unwrap();
        assert!(made.change.older.len() == 2 && made.change.known.is_empty());
        device.take(made);
        let opened = device.roots(&device.view(), &identity(V));
        assert!(opened.is_open(&names_it));

        // What is not open here, or not even known, cannot be handed on.
        let mut without = device.clone();
        without
            .changes
            .retain(|change, _| [first, names_it].contains(change));
        without.make(OWNER, Wish { ..wish(hashes([])) });
        for change in [removal, [0; 32], [255; 32]] {
            // Not even before or after one that can be.
            for hand_on in [hashes([change]), hashes([names_it, change])] {
                let refused = without.refusal(B, wish(hand_on));
                assert_eq!(refused, Some(Refusal::NotOpen(change)));
            }
        }
    }

    /// Otherwise it would hand on less than this device has.
    #[test]
    fn who_makes_a_change_has_opened_the_roots() {
        let device = Device::new();
        let [me, by] = [identity(DAILY), identity(OWNER)];
        let read = |change: &Id| Some(device.bytes[change].clone());
        let made_by = |me: &[&Identity]| {
            let files = Headers::All(&device.files);
            let known = Known::new(&device.changes, files, Newer::default(), me, read);
            Draft::new(&known.unwrap(), &by, Wish::default()).err()
        };
        assert_eq!(made_by(&[&me]), Some(Refusal::NotAsWanted));
        assert_eq!(made_by(&[&me, &by]), None);
    }

    /// The same.
    #[test]
    fn nothing_is_made_while_a_file_cannot_be_read() {
        let device = Device::new();
        let first = *device.changes.keys().next().unwrap();
        let by = identity(B);
        let files = Headers::All(&device.files);
        let known = Known::new(&device.changes, files, Newer::default(), &[&by], |_| None);
        let known = known.unwrap();
        for hand_on in [hashes([]), hashes([first])] {
            let wish = Wish {
                hand_on,
                ..Wish::default()
            };
            let refused = Draft::new(&known, &by, wish).err();
            assert_eq!(refused, Some(Refusal::Unread(first)));
        }
    }

    #[test]
    fn what_a_former_admin_did_can_be_taken_back() {
        let mut device = Device::new();
        let removes_w = device.make(B, set(Nobody, W));
        let adds_x = device.make(B, set(Editor, X));
        let by_c = device.make(C, set(Editor, V));
        let who = [B, W, X, V];
        assert_eq!(roles(&device.view(), who), [Admin, Nobody, Editor, Editor]);
        let lower = |role, take_back| Wish {
            take_back,
            ..set(role, B)
        };
        let both = hashes([removes_w, adds_x]);
        let made = device.draft(OWNER, lower(Editor, both.clone()), |draft| {
            assert_eq!(roles(draft.view(), who), [Editor, Editor, Nobody, Editor]);
            draft.sign()
        });
        let made = made.unwrap();
        assert!(both.iter().all(|change| !made.change.knows(change)));
        assert!(made.change.knows(&by_c) && !made.view.counts(&adds_x));

        // Without that everything stays, and it can still be taken back later,
        // by lowering B once more.
        device.make(OWNER, lower(Editor, hashes([])));
        assert_eq!(roles(&device.view(), who), [Editor, Nobody, Editor, Editor]);
        assert_eq!(
            device.refusal(
                OWNER,
                Wish {
                    take_back: both.clone(),
                    ..Wish::default()
                }
            ),
            Some(Refusal::NotTakenBack(*both.first().unwrap()))
        );
        let needs = Role::Owner;
        let by_an_admin = device.refusal(C, lower(Viewer, both.clone()));
        assert_eq!(by_an_admin, Some(Refusal::NotAllowed { needs }));
        // Not what somebody else did, nor what is not here.
        for change in [by_c, [0; 32], [255; 32]] {
            for take_back in [hashes([change]), hashes([adds_x, removes_w, change])] {
                let refused = device.refusal(OWNER, lower(Viewer, take_back));
                assert_eq!(refused, Some(Refusal::NotTakenBack(change)));
            }
        }
        let still_an_admin = device.refusal(OWNER, lower(Admin, both.clone()));
        assert!(matches!(still_an_admin, Some(Refusal::NotTakenBack(_))));
        device.make(OWNER, lower(Editor, both));
        assert_eq!(roles(&device.view(), who), [Editor, Editor, Nobody, Editor]);
        // X keeps nothing that is made from now on.
        let last = device.make(C, Wish::default());
        assert!(!device.roots(&device.view(), &identity(X)).is_open(&last));
    }

    /// Otherwise what somebody wrote whom a former Admin brought in would stay
    /// valid for good, by the change that takes this back.
    #[test]
    fn list_is_the_one_without_what_is_taken_back() {
        let start = Device::new();
        let first = *start.changes.keys().next().unwrap();
        let after = |taken_back, who, role| Wish {
            take_back: hashes([taken_back]),
            ..people([wanted(B, Nobody), wanted(who, role)])
        };
        // With the files that stay of those that are here and one that is not.
        for (who, said, stay) in [(X, Editor, &[][..]), (V, Editor, &[]), (W, Nobody, &[1, 2])] {
            let mut device = start.clone();
            device.write(who, 1, first);
            let by_b = device.make(B, set(said, who));
            // Under its root too: it is still here.
            device.write(who, 2, by_b);
            let count = device.view();
            let count = |file: &u8| count.accepts(&id(who), &header(*file));
            let all: HashList = [1, 2, 3].map(header).into_iter().collect();
            for role in [Nobody, Viewer] {
                // W can have signed the second one because of the removal. So it
                // comes in only if somebody says so.
                let by_itself = stay.iter().copied().filter(count).collect();
                for (files, stay) in [(None, by_itself), (Some(all.clone()), stay.to_vec())] {
                    let mut device = device.clone();
                    let mut wish = after(by_b, who, role);
                    wish.people[1].files = files;
                    let gone = device.make(OWNER, wish);
                    assert_eq!(roles(&device.view(), [B, who]), [Nobody, role]);
                    assert_eq!(device.list(gone, who), Some(stay.clone()));
                    let again = NewEntry {
                        files: Some(all.clone()),
                        ..wanted(who, Nobody)
                    };
                    let again = device.make(OWNER, people([again]));
                    assert_eq!(device.list(again, who), Some(stay));
                }
            }
        }

        // All files of an Admin count, whatever another one said about them.
        let mut device = start;
        let about_c = NewChange {
            known: [first].into_iter().collect(),
            people: vec![entry(&identity(C), Viewer)],
            ..nothing_new(storage_of(&identity(OWNER)), &identity(B))
        };
        let about_c = device.take_unsigned(about_c, B);
        device.write(C, 3, first);
        let gone = device.make(OWNER, after(about_c, C, Nobody));
        assert_eq!(device.list(gone, C), Some(vec![3]));
    }

    /// In a change of its own the removal would come too late: a member gets
    /// every root that is handed on.
    #[test]
    fn who_stays_out_gets_no_root_when_their_removal_is_taken_back() {
        let mut device = Device::new();
        let by_b = device.make(B, people([wanted(W, Nobody), wanted(X, Editor)]));
        let later = device.make(C, Wish::default());
        let back = |more: Option<NewEntry>| Wish {
            take_back: hashes([by_b]),
            ..people([wanted(B, Nobody)].into_iter().chain(more))
        };
        let opens = |device: &Device| {
            let roots = device.roots(&device.view(), &identity(W));
            roots.is_open(&later)
        };
        let mut comes_back = device.clone();
        comes_back.make(OWNER, back(None));
        assert_eq!(roles(&comes_back.view(), [W, X]), [Editor, Nobody]);
        assert!(opens(&comes_back));

        // The person is told before who else it is about, until they name them.
        let others = |wish| {
            let others = device.draft(OWNER, wish, |draft| Ok(draft.others().collect()));
            let others: Vec<(Id, Role, Role)> = others.unwrap();
            BTreeSet::from_iter(others)
        };
        let w_and_x = [(id(W), Nobody, Editor), (id(X), Editor, Nobody)];
        assert_eq!(others(back(None)), w_and_x.into());
        assert_eq!(others(back(Some(wanted(W, Nobody)))), [w_and_x[1]].into());
        assert_eq!(others(set(Nobody, B)), [].into());

        let last = device.make(OWNER, back(Some(wanted(W, Nobody))));
        assert_eq!(roles(&device.view(), [W, X]), [Nobody, Nobody]);
        assert!(!device.changes[&last].to.contains(&id(W)) && !opens(&device));
    }

    /// An Admin can say something about themselves in each of their changes. The
    /// Owner can take them back all the same, whatever B is by then.
    #[test]
    fn what_somebody_said_about_themselves_can_be_taken_back() {
        let start = Device::new();
        let first = *start.changes.keys().next().unwrap();
        let about = |known: &[Id], people: Vec<NewEntry>| NewChange {
            known: known.iter().copied().collect(),
            people,
            ..nothing_new(storage_of(&identity(OWNER)), &identity(OWNER))
        };
        let listed = |who, role, files: &[u8]| NewEntry {
            files: Some(files.iter().map(|file| header(*file)).collect()),
            ..wanted(who, role)
        };
        let back = |change, role| Wish {
            take_back: hashes([change]),
            ..set(role, B)
        };

        let mut device = start.clone();
        let entries = vec![listed(B, Viewer, &[1]), listed(W, Nobody, &[])];
        let own = device.take_unsigned(about(&[first], entries), B);
        for role in [Editor, Viewer, Nobody] {
            // At once, or once B is something else.
            let mut later = device.clone();
            assert_eq!(later.refusal(OWNER, back(own, role)), None);
            later.make(OWNER, set(role, B));
            later.make(OWNER, back(own, Nobody));
            assert_eq!(roles(&later.view(), [B, W]), [Nobody, Editor]);
        }

        // B answered what C had said, and the Owner lowered B without knowing
        // that. With B's change it holds no more, and without it does.
        let mut all = start.clone();
        for file in 1..=3 {
            all.write(B, file, first);
        }
        let by_c = all.take_unsigned(about(&[first], vec![listed(B, Viewer, &[1, 2])]), C);
        let own = all.take_unsigned(about(&[first, by_c], vec![wanted(B, Editor)]), B);
        let mut device = start;
        device.files = all.files.clone();
        device.get(own, &all);
        let lowering = Wish {
            goes_on_without: hashes([by_c]),
            ..set(Viewer, B)
        };
        device.make(OWNER, lowering);
        device.get(by_c, &all);
        assert!(device.view().accepts(&id(B), &header(3)));
        let last = device.make(OWNER, back(own, Nobody));
        assert!(!device.view().counts(&own));
        assert_eq!(device.list(last, B), Some(vec![1, 2]));
    }

    /// Else an Admin could sign files in advance, have them listed, and bring
    /// them out after the lowering.
    #[test]
    fn admin_leaves_only_files_that_are_here() {
        for by in [B, C] {
            let mut device = Device::new();
            let first = *device.changes.keys().next().unwrap();
            device.write(B, 1, first);
            let listed: HashList = [1, 9].map(header).into_iter().collect();
            let about_b = NewChange {
                known: [first].into_iter().collect(),
                people: vec![NewEntry {
                    files: Some(listed.clone()),
                    ..wanted(B, Viewer)
                }],
                ..nothing_new(storage_of(&identity(OWNER)), &identity(by))
            };
            let about_b = device.take_unsigned(about_b, by);
            // Only the Owner ends the office, and nobody is asked about this.
            assert_eq!(device.view().role(&id(B)), Admin);
            assert!(device.view().unheard().is_empty());

            let gone = |files| NewEntry {
                files,
                ..wanted(B, Nobody)
            };
            let signer = (by != B).then(|| wanted(by, Editor));
            let taking_back = |files| Wish {
                take_back: hashes([about_b]),
                ..people([gone(files)].into_iter().chain(signer.clone()))
            };
            for files in [None, Some(listed.clone())] {
                for wish in [people([gone(files.clone())]), taking_back(files.clone())] {
                    let mut device = device.clone();
                    let gone = device.make(OWNER, wish);
                    assert_eq!(device.list(gone, B), Some(vec![1]));
                }
            }
            // As in two changes.
            let back = Wish {
                take_back: hashes([about_b]),
                ..set(Editor, by)
            };
            device.make(OWNER, back);
            let gone = device.make(OWNER, people([gone(None)]));
            assert_eq!(device.list(gone, B), Some(vec![1]));
        }
    }

    /// An Editor could do the same together with a former Admin, if a person
    /// agrees to a removal that did not count.
    #[test]
    fn answer_to_a_removal_brings_in_no_files() {
        let mut device = Device::new();
        let first = *device.changes.keys().next().unwrap();
        let mut at_b = device.clone();
        let removal = NewChange {
            known: [first].into_iter().collect(),
            people: vec![NewEntry {
                files: Some([1, 9].map(header).into_iter().collect()),
                ..wanted(W, Nobody)
            }],
            ..nothing_new(storage_of(&identity(OWNER)), &identity(B))
        };
        let removal = at_b.take_unsigned(removal, B);
        device.write(W, 1, first);
        device.make(OWNER, set(Editor, B));
        device.get(removal, &at_b);
        let view = device.view();
        let [unheard] = view.unheard() else {
            panic!("one removal did not count");
        };
        let here: HashList = [header(1)].into_iter().collect();
        let files = view.files_that_stay_by(unheard, &device.files);
        assert_eq!(files, Some(here.clone()));
        // Nor does the list itself.
        let all = device.changes[&removal].people[0].files.clone();
        assert_eq!(all.as_ref().map(|files| files.len()), Some(2));
        for files in [files, all] {
            let yes = NewEntry {
                files,
                ..wanted(W, Nobody)
            };
            let yes = device.signed(C, people([yes])).change;
            assert_eq!(yes.people[0].files, Some(here.clone()));
        }
    }

    /// One step in a storage where Admins say what they like about anybody.
    #[derive(Clone, Debug)]
    enum Step {
        /// The Owner gives B or C a role, and knows all that has arrived.
        Decide(u8, Role),
        Say(Word),
        /// Who, which file, and under the root of which change.
        Write(u8, u8, u64),
    }

    /// Said by B or C, honest or not.
    #[derive(Clone, Debug)]
    struct Word {
        by: u8,
        who: u8,
        role: Role,
        /// Some of the changes and some of the files, as bits.
        knows: u64,
        files: u16,
        /// It reaches the Owner only when all the others are made.
        is_late: bool,
    }

    fn steps() -> impl Strategy<Value = Vec<Step>> {
        let admin = || prop::sample::select(vec![B, C]);
        // Mostly about each other and about themselves.
        let who = || prop::sample::select(vec![B, B, B, C, C, C, W, X]);
        let role = prop::sample::select(vec![Nobody, Viewer, Editor]);
        let any_role = prop::sample::select(vec![Admin, Editor, Viewer, Nobody]);
        let is_late = prop::bool::weighted(0.4);
        let word = (admin(), who(), role, any::<u64>(), any::<u16>(), is_late);
        let word = word.prop_map(|(by, who, role, knows, files, is_late)| Word {
            by,
            who,
            role,
            knows,
            files,
            is_late,
        });
        // To what others have said about them, also if the Owner has not heard
        // that yet.
        let answer = word.clone().prop_map(|word| Word {
            who: word.by,
            knows: u64::MAX,
            is_late: false,
            ..word
        });
        let step = prop_oneof![
            3 => (admin(), any_role).prop_map(|(who, role)| Step::Decide(who, role)),
            4 => word.prop_map(Step::Say),
            2 => answer.prop_map(Step::Say),
            3 => (who(), 0..16_u8, any::<u64>())
                .prop_map(|(who, file, root)| Step::Write(who, file, root)),
        ];
        prop::collection::vec(step, 1..12)
    }

    fn after(device: &Device, wish: Wish) -> Result<Device, Refusal> {
        let mut after = device.clone();
        device.draft(OWNER, wish, |draft| {
            after.take_unsigned(draft.new, OWNER);
            Ok(())
        })?;
        Ok(after)
    }

    /// What everybody has in the end.
    fn after_steps(steps: &[Step]) -> Device {
        let mut arrived = Device::new();
        let mut all = arrived.clone();
        let first = *all.changes.keys().next().unwrap();
        let is_in = |bits: u64, at: usize| bits >> (at % 64) & 1 == 1;
        for step in steps {
            match step {
                Step::Decide(who, role) => {
                    let wish = Wish {
                        goes_on_without: all.changes.keys().copied().collect(),
                        ..set(*role, *who)
                    };
                    let decided =
                        arrived.draft(OWNER, wish, |draft| Ok(all.take_unsigned(draft.new, OWNER)));
                    arrived.get(decided.unwrap(), &all);
                }
                Step::Write(who, file, root) => {
                    let mut roots = all.changes.keys().cycle();
                    let root = roots.nth((root % 64) as usize).copied().unwrap();
                    if all.files.iter().all(|one| one.hash != header(*file)) {
                        arrived.write(*who, *file, root);
                        all.write(*who, *file, root);
                    }
                }
                Step::Say(word) => {
                    let known = all.changes.keys().enumerate();
                    let known = known.filter(|(at, _)| is_in(word.knows, *at));
                    // Without the one that made them an Admin it is nothing.
                    let known = known.map(|(_, change)| *change).chain([first]);
                    let files = (0..16).filter(|file| is_in(word.files.into(), (*file).into()));
                    let gets_it = |who: &u8| {
                        let is_about = *who == word.who;
                        if is_about {
                            word.role > Nobody
                        } else {
                            *who != X
                        }
                    };
                    let to = (OWNER..=X).filter(|who| *who == word.by || gets_it(who));
                    let new = NewChange {
                        to: to.map(|who| keys(&identity(who))).collect(),
                        known: known.collect(),
                        people: vec![NewEntry {
                            files: (word.role < Editor).then(|| files.map(header).collect()),
                            ..wanted(word.who, word.role)
                        }],
                        ..nothing_new(storage_of(&identity(OWNER)), &identity(word.by))
                    };
                    let change = all.take_unsigned(new, word.by);
                    if !word.is_late {
                        arrived.get(change, &all);
                    }
                }
            }
        }
        all
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 60, ..ProptestConfig::default() })]

        /// What is taken back, and who loses their rights with it.
        #[test]
        fn what_is_taken_back_was_never_said(
            steps in steps(),
            taken in any::<u64>(),
            roles in [0..4_u64, 0..4, 0..4, 0..4],
        ) {
            let device = after_steps(&steps);
            let by_admins = device.changes.values().filter(|one| one.signer != id(OWNER));
            let taken = by_admins.enumerate().filter(|(at, _)| taken >> (at % 64) & 1 == 1);
            let taken: Vec<&Change> = taken.map(|(_, change)| change).collect();
            let has_signed = |who: u8| taken.iter().any(|change| change.signer == id(who));
            // Whoever signed any of them has to be lowered, and of the others
            // some are.
            let roles = [B, C, W, X].into_iter().zip(roles);
            let roles = roles.map(|(who, role)| (who, Role::try_from(role).unwrap().min(Editor)));
            let roles = roles.filter(|(who, role)| has_signed(*who) || *role < Editor);
            let wish = people(roles.map(|(who, role)| wanted(who, role)));
            let taken: BTreeSet<Id> = taken.iter().map(|change| change.hash).collect();

            // As if nobody had ever said it, and what was written under its
            // root stood under another one.
            let mut never = device.clone();
            never.changes.retain(|change, _| !taken.contains(change));
            let first = never.view().kept().last().copied().unwrap();
            for file in never.files.iter_mut().filter(|file| taken.contains(&file.root)) {
                file.root = first;
            }
            let was = device.view();
            let people = || wish.people.clone();
            let gone = Wish { people: people(), goes_on_without: taken.clone(), ..Wish::default() };
            let never = after(&never, gone).unwrap().view();
            let back = Wish { people: people(), take_back: taken.clone(), ..Wish::default() };
            let mut later = after(&device, back).unwrap();
            for one in people() {
                let who = one.keys.id();
                for file in (0..16).map(header) {
                    let expected = never.accepts(who, &file) && was.accepts(who, &file);
                    let accepts = later.view().accepts(who, &file);
                    prop_assert!(one.role >= Editor || accepts == expected);
                }
            }
            let all = |mut one: NewEntry| {
                one.files = (one.role < Editor).then(|| (0..16).map(header).collect());
                one
            };
            let all = people().into_iter().map(all).collect();
            let back = Wish { people: all, take_back: taken, ..Wish::default() };
            let back = after(&device, back).unwrap().view();
            for who in [B, C, W, X] {
                prop_assert_eq!(back.role(&id(who)), never.role(&id(who)));
                for file in 0..16 {
                    let accepts = |view: &View| view.accepts(&id(who), &header(file));
                    prop_assert_eq!(accepts(&back), accepts(&never), "file {} by {}", file, who);
                }
            }

            // Whoever was out and stays out gets nothing by it, nor by the next
            // new root.
            later = after(&later, Wish::default()).unwrap();
            for who in [B, C, W, X].map(id) {
                if was.role(&who) == Nobody && back.role(&who) == Nobody {
                    prop_assert_eq!(later.everything_open_to(&who), device.everything_open_to(&who));
                }
            }
        }
    }

    #[test]
    fn files_stay_valid_as_far_as_they_count() {
        let mut device = Device::new();
        let first = *device.changes.keys().next().unwrap();
        for file in 1..=3 {
            device.write(W, file, first);
        }
        // Of somebody else, and one under a root that nobody here knows.
        device.write(C, 4, first);
        device.write(W, 5, [88; 32]);
        let gone = |files: Option<&[u8]>| {
            let files = files.map(|files| files.iter().map(|file| header(*file)).collect());
            Wish {
                and_what_it_ends: true,
                ..people([NewEntry {
                    files,
                    ..wanted(W, Nobody)
                }])
            }
        };
        let made = device.make(B, gone(None));
        assert_eq!(device.list(made, W), Some(vec![1, 2, 3]));
        assert!(device.view().accepts(&id(W), &header(3)));
        // A device that has read only one of them removes W once more.
        device.files.retain(|file| file.hash == header(1));
        let again = device.make(C, gone(None));
        assert_eq!(device.list(again, W), Some(vec![1, 2, 3]));
        // Fewer can stay, but none comes back by a list.
        let fewer = device.make(C, gone(Some(&[2, 3, 5, 6])));
        assert_eq!(device.list(fewer, W), Some(vec![2, 3]));
        let fewer = device.make(C, set(Viewer, W));
        assert_eq!(device.list(fewer, W), Some(vec![2, 3]));
        // Who may write has none, whatever is asked for.
        let raised = NewEntry {
            files: Some(HashList::default()),
            ..wanted(W, Editor)
        };
        let raised = device.make(C, people([raised]));
        assert_eq!(device.list(raised, W), None);
        let viewer = device.make(C, set(Viewer, X));
        assert_eq!(device.list(viewer, X), Some(vec![]));
    }

    /// The file of somebody who is raised makes a change kept that did not
    /// count, and not everybody has its root.
    #[test]
    fn one_more_root_can_be_due_after_a_change() {
        let mut device = Device::new();
        // The Owner's lowering of B does not know what B has done, so V is
        // still a member, and has not got this root.
        let mut other = device.clone();
        let by_b = other.make(B, people([wanted(X, Editor), wanted(V, Nobody)]));
        device.make(OWNER, set(Editor, B));
        device.make(C, set(Viewer, X));
        device.get(by_b, &other);
        device.write(X, 1, by_b);
        assert!(!device.view().is_kept(&by_b) && !device.needs_new_root(C));

        device.make(C, set(Editor, X));
        assert!(device.view().is_kept(&by_b) && device.needs_new_root(C));
        device.make(C, Wish::default());
        assert!(!device.needs_new_root(C));
        let roots = device.roots(&device.view(), &identity(V));
        assert!(roots.is_open(&by_b));
    }

    #[test]
    fn plan_that_does_not_come_true_is_noticed() {
        let device = Device::new();
        let other = device.signed(B, set(Nobody, W)).view;
        let refused = device.draft(B, Wish::default(), |mut draft| {
            draft.view = other;
            draft.sign()
        });
        assert_eq!(refused.err(), Some(Refusal::NotAsWanted));
    }

    #[test]
    fn refusals_say_what_a_person_can_do() {
        let says = |refusal: Refusal, words: &[&str]| {
            let text = refusal.to_string();
            assert!(words.iter().all(|one| text.contains(one)), "{text}");
        };
        let (one, other) = ("0101", "0202");
        says(
            Refusal::TooManyMembers { members: 257 },
            &["257", "can be 256"],
        );
        says(Refusal::Mark(vec![]), &["somebody who may write"]);
        says(Refusal::Mark(vec![[1; 32]]), &[one, "able to write"]);
        says(
            Refusal::Mark(vec![[1; 32], [2; 32]]),
            &["one person", "not 2"],
        );
        says(Refusal::Unread([2; 32]), &[other, "try again"]);
        says(Refusal::NotOpen([2; 32]), &[other, "handed on"]);
        let by = hashes([[1; 32]]);
        says(
            Refusal::NewerVersion { by },
            &["later version", "only read"],
        );
    }

    /// If this program or the memory fails, nothing is given out.
    #[test]
    fn change_that_is_not_as_planned_is_not_given_out() {
        let mut device = Device::new();
        let first = *device.changes.keys().next().unwrap();
        let removes_x = device.make(C, set(Nobody, X));
        // With what is put in the place of the file, if it is not the change.
        let read_back_after = |by, wish, spoil: &dyn Fn(&mut NewChange) -> Option<ChangeFile>| {
            let is_given_out = device.draft(by, wish, |draft| {
                let Draft {
                    known,
                    by,
                    mut new,
                    view,
                } = draft;
                let file = spoil(&mut new).unwrap_or_else(|| new.leave_unsigned(by).0);
                let change = file.trust_own_copy(&KeyRing::default()).unwrap();
                Ok(read_back(known, &view, by, &file, &change).is_some())
            });
            is_given_out.unwrap()
        };
        let is_given_out = |by, wish, spoil: &dyn Fn(&mut NewChange)| {
            read_back_after(by, wish, &|new| {
                spoil(new);
                None
            })
        };
        let removal = || set(Nobody, W);
        assert!(is_given_out(B, removal(), &|_| {}));
        // To somebody who is removed, or not to a member.
        assert!(!is_given_out(B, removal(), &|new| {
            new.to.push(keys(&identity(W)));
        }));
        for who in [V, B] {
            assert!(!is_given_out(B, removal(), &|new| {
                new.to.retain(|keys| *keys.id() != id(who));
            }));
        }
        // A new root for all that is not for all, or not for them only. The one
        // before is good then, but this is not what was wanted.
        assert!(is_given_out(B, Wish::default(), &|_| {}));
        assert!(!is_given_out(B, Wish::default(), &|new| {
            new.to.retain(|keys| *keys.id() != id(V));
        }));
        assert!(!is_given_out(B, Wish::default(), &|new| {
            new.to.push(keys(&identity(X)));
        }));
        // It denies a removal.
        assert!(!is_given_out(B, Wish::default(), &|new| {
            new.older.remove(&removes_x);
        }));
        // Another role, for one more person or for one less.
        assert!(!is_given_out(B, removal(), &|new| new.people.clear()));
        assert!(!is_given_out(B, set(Viewer, W), &|new| {
            new.people[0] = wanted(W, Editor);
        }));
        // The mark goes to somebody else.
        let heir = people([wanted(DAILY, Admin), marked(C, Admin)]);
        assert!(!is_given_out(OWNER, heir, &|new| {
            for one in &mut new.people {
                one.mark = !one.mark;
            }
        }));
        // An older root, or its own, is not the right one.
        let wrong = Secret::random();
        let by = identity(B);
        assert!(!read_back_after(B, removal(), &|new| {
            let mut same = again(new);
            same.older.insert(first, &wrong);
            Some(same.leave_unsigned(&by).0)
        }));
        assert!(!read_back_after(B, removal(), &|new| {
            let wrong = seal_root(&by.kem.public_key(), &wrong);
            let wraps = BTreeMap::from([(id(B), wrong)]);
            let file = again(new).leave_unsigned(&by).0;
            Some(file.with_faults(&by, &wraps, true))
        }));
    }

    fn again<'a>(new: &NewChange<'a>) -> NewChange<'a> {
        NewChange {
            storage_id: new.storage_id,
            people: new.people.clone(),
            known: new.known.clone(),
            older: new.older.clone(),
            to: new.to.clone(),
            padding: new.padding,
        }
    }
}
