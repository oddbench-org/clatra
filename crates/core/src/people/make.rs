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
    NewEntry, OlderRoot, PublicKeys, Role, Roots, View, is_owner,
};
use crate::identity::Identity;

/// With the Owner. It binds only who adds somebody: two people can do that at
/// the same time, and then there are more.
pub const MAX_MEMBERS: usize = 256;

/// What a device has when it makes a change.
#[derive(Clone, Copy)]
pub struct Known<'a> {
    /// All changes that are here.
    pub changes: &'a BTreeMap<Id, Change>,
    /// The headers that were read. Before a change that adds somebody or takes
    /// something away these have to be all: a file that is not among them is
    /// refused once its writer is removed.
    pub files: &'a [FileRef],
    /// What this device can open of `changes`.
    pub roots: &'a Roots,
}

/// What a person wants. With nothing in it, it is a new root for all (R4).
#[derive(Default)]
pub struct Wish {
    /// Whose role, keys or mark become others. If `files` is left out for
    /// somebody who may not write from now on, all their files that count now
    /// stay valid, as far as they are known. If it is given, only those do that
    /// are in it as well.
    pub people: Vec<NewEntry>,
    /// Changes by an Admin whom this change lowers, or has lowered before. They
    /// lose their effect, because it does not know them.
    pub take_back: BTreeSet<Id>,
    /// Changes that name one which will never come. Their roots are not handed
    /// on without this, for the missing one can have removed somebody. The
    /// person has to be told before who gets them, see [`Draft::view`].
    pub hand_on: BTreeSet<Id>,
    /// The missing changes that the person has decided to go on without. A
    /// change that names some can stand here for all that it names: it can be
    /// two million.
    pub goes_on_without: BTreeSet<Id>,
    /// The person has also decided to go on without whatever nothing names any
    /// more after this change. Whoever keeps naming invented changes could
    /// never be removed otherwise.
    pub and_what_it_ends: bool,
}

/// A change that can be made, for a person to look at before it is signed.
pub struct Draft<'a> {
    known: Known<'a>,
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
    /// can make a change kept whose root not everybody has. So the caller opens
    /// the roots anew with this view, and asks it [`View::needs_new_root`]. The
    /// new root for all that is made then is the last one.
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
    /// Exactly one person has to have mark 1 after a change by the Owner, and
    /// they have to be able to write. These would have it.
    Mark(Vec<Id>),
    /// It adds somebody, and then there would be so many.
    TooManyMembers { members: usize },
    /// So many hashes have to go. Those of files are the only ones that can: who
    /// may write has to sign these files again.
    TooLarge { hashes_too_many: usize },
    /// These people name changes that are not here. One of them can be a
    /// removal, so a person has to decide whether to go on (R2).
    SomethingMissing { named_by: BTreeSet<Id> },
    /// The root of this change should be handed on, and is not open here.
    NotOpen(Id),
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
    let (changes, roots) = (BTreeMap::new(), Roots::default());
    let known = Known {
        changes: &changes,
        files: &[],
        roots: &roots,
    };
    let new = NewChange {
        storage_id,
        people,
        known: HashList::default(),
        older: BTreeMap::new(),
        to: Vec::new(),
        padding: Some(padding),
    };
    Draft::work_out(known, None, owner, new)?.sign()
}

impl<'a> Draft<'a> {
    /// Works out the change that `by` has to make for `wish`.
    ///
    /// Whether a newer version of the format was announced, the caller has to
    /// know: then nothing is changed either.
    pub fn new(known: Known<'a>, by: &'a Identity, wish: Wish) -> Result<Draft<'a>, Refusal> {
        // Without the first change nobody has a role, not even the Owner.
        let nobody = Refusal::NotAllowed { needs: Role::Owner };
        let before = known.view_with(None).ok_or(nobody)?;
        let first = known.changes.values().next().expect("there is a view");
        let storage_id = first.storage_id;

        let Wish {
            mut people,
            take_back,
            hand_on,
            goes_on_without,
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
        let missing = |view: &View| {
            let named_by = known.who_names_missing(view, &goes_on_without);
            if named_by.is_empty() {
                return Ok(());
            }
            Err(Refusal::SomethingMissing { named_by })
        };
        if !and_what_it_ends {
            missing(&before)?;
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
        let is_open = |change: &Id| known.roots.is_open(change);
        let Knowledge {
            known: only_known,
            older,
        } = before.knowledge(is_open, &hand_on, &take_back);
        let mut not_handed_on = hand_on.iter().filter(|change| !older.contains(change));
        let unread = known.roots.unread().first();
        if let Some(change) = not_handed_on.next().or(unread) {
            return Err(Refusal::NotOpen(*change));
        }
        for one in &mut people {
            let files = one.files.take();
            if one.role < Role::Editor {
                let who = one.keys.id();
                one.files = Some(match files {
                    // None that does not count now comes back by a list.
                    Some(files) => (files.iter())
                        .filter(|file| before.accepts(who, file))
                        .copied()
                        .collect(),
                    None => before.files_that_stay(who, known.files),
                });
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
        let draft = Draft::work_out(known, Some(&before), by, new)?;
        if and_what_it_ends {
            missing(&draft.view)?;
        }
        Ok(draft)
    }

    /// Who gets the root of `new`, which has everything else already, and
    /// whether it keeps to the limits.
    fn work_out(
        known: Known<'a>,
        before: Option<&View>,
        by: &'a Identity,
        mut new: NewChange<'a>,
    ) -> Result<Draft<'a>, Refusal> {
        let knowledge = Knowledge {
            known: new.known.clone(),
            older: new.older.keys().copied().collect(),
        };
        let people: Vec<About> = new.people.iter().map(NewEntry::about).collect();
        let changes = known.changes.values().map(Facts::from);
        let by_id = by.id();
        let after = View::after(
            &new.storage_id,
            changes,
            known.files,
            by_id,
            &people,
            &knowledge,
        );
        let (_, view) = after.map_err(|_| Refusal::NotAsWanted)?;

        let marked: Vec<Id> = view.marked().collect();
        let had_mark = |who: &Id| before.is_some_and(|view| view.marked().any(|one| one == *who));
        // Two devices can have made two at the same time. Until a person ends
        // one of them, the Owner can do everything else.
        let is_no_worse = marked.len() > 1 && marked.iter().all(had_mark);
        let is_asked = is_owner(&by_id, &new.storage_id) && !people.is_empty();
        if is_asked && marked.len() != 1 && !is_no_worse {
            return Err(Refusal::Mark(marked));
        }
        let members = view.members().count();
        let there_were = before.map_or(0, |view| view.members().count());
        if members > MAX_MEMBERS.max(there_were) {
            return Err(Refusal::TooManyMembers { members });
        }

        let in_changes = known.changes.values().flat_map(|change| &change.keys);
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

    pub fn sign(self) -> Result<Made, Refusal> {
        let (file, change, _) = self.new.sign(self.by).map_err(|_| Refusal::NotAsWanted)?;
        let view = read_back(&self.known, &self.view, self.by, &file, &change);
        let view = view.ok_or(Refusal::NotAsWanted)?;
        Ok(Made { file, change, view })
    }
}

/// Everything that a person must not find out only when it is too late. `None`
/// if the change is not the one that was planned.
fn read_back(
    known: &Known,
    planned: &View,
    by: &Identity,
    file: &ChangeFile,
    change: &Change,
) -> Option<View> {
    let root = change.open_root(file, by).ok()??;
    let check = |older: &Id| known.changes.get(older).map(|older| older.check);
    let older = change.open_older_roots(file, &root, check).ok()?;
    let all_fit = older
        .iter()
        .all(|(_, root)| matches!(root, OlderRoot::Right(_)));

    let view = known.view_with(Some(change))?;
    let can_open = |one: &Id| *one == change.hash || known.roots.is_open(one);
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

impl Known<'_> {
    fn view_with(&self, new: Option<&Change>) -> Option<View> {
        let changes = self.changes.values().chain(new);
        let storage_id = changes.clone().next()?.storage_id;
        View::new(&storage_id, changes.map(Facts::from), self.files)
    }

    /// Whoever has made or signed something that names a change which is not
    /// here, and not in `without` either.
    fn who_names_missing(&self, view: &View, without: &BTreeSet<Id>) -> BTreeSet<Id> {
        let is_open = |missing: &Id| !without.contains(missing);
        let changes = view.changes_naming_missing();
        let changes = changes.filter_map(|(by, mut names)| {
            let signer = self.changes.get(by)?.signer;
            (is_open(by) && names.any(is_open)).then_some(signer)
        });
        let files = view.files_naming_missing();
        let files = files.filter(|(_, missing)| is_open(missing));
        let files: BTreeSet<&Id> = files.map(|(file, _)| file).collect();
        let files = self.files.iter().filter(|file| files.contains(&file.hash));
        changes.chain(files.map(|file| file.signer)).collect()
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::NotAllowed { needs: Role::Owner } => f.write_str("only the Owner can do this"),
            Refusal::NotAllowed { .. } => f.write_str("only the Owner or an Admin can do this"),
            Refusal::TheOwner => f.write_str("there is one Owner for good"),
            Refusal::Twice(who) => write!(f, "{} is named twice", HEXLOWER.encode(who)),
            Refusal::Mark(who) => write!(
                f,
                "one person who may write has to be the Owner's identity for every day, not {}",
                who.len()
            ),
            Refusal::TooManyMembers { members } => {
                write!(
                    f,
                    "{members} members are too many, {MAX_MEMBERS} can be added"
                )
            }
            Refusal::TooLarge { hashes_too_many } => {
                write!(
                    f,
                    "{hashes_too_many} files too many to keep all of them valid"
                )
            }
            Refusal::SomethingMissing { .. } => {
                f.write_str("a change of who has access is missing, and it can be a removal")
            }
            Refusal::NotOpen(change) => {
                write!(
                    f,
                    "the root of the change {} is not open",
                    HEXLOWER.encode(change)
                )
            }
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
            let roots = self.roots(&self.view(), &by);
            let known = Known {
                changes: &self.changes,
                files: &self.files,
                roots: &roots,
            };
            look(Draft::new(known, &by, wish)?)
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

        fn needs_new_root(&self, me: u8) -> bool {
            let view = self.view();
            let roots = self.roots(&view, &identity(me));
            view.needs_new_root(|change| roots.is_open(change))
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
                let roots = open_roots(&view, &set.changes, &[me], read);
                let known = Known {
                    changes: &set.changes,
                    files: &set.files,
                    roots: &roots,
                };
                let wish = |goes_on_without| Wish {
                    goes_on_without,
                    ..Wish::default()
                };
                let is_waiting = view.changes_naming_missing().next().is_some();
                let refused = Draft::new(known, me, wish(BTreeSet::new())).err();
                assert_eq!(refused.is_some(), is_waiting, "{name}: {refused:?}");
                let draft = Draft::new(known, me, wish(missing.clone())).unwrap();
                let change = draft.sign().unwrap().change;
                let numbers_of = |list: &HashList| Value::from(set.numbers_of(list.iter()));
                assert_eq!(numbers_of(&change.known), expected["known"], "{name}");
                assert_eq!(numbers_of(&change.older), expected["older"], "{name}");
                made += 1;
            }
        }
        assert!(made > 50, "{made}");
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
        let nothing = Device::default();
        let (roots, owner) = (Roots::default(), identity(OWNER));
        let known = Known {
            changes: &nothing.changes,
            files: &[],
            roots: &roots,
        };
        let refused = Draft::new(known, &owner, Wish::default()).err();
        assert_eq!(refused, needs(Owner));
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
        for files in [0, 7, 8, 2047, 2048] {
            let list = (0..files as u32).map(|n| {
                let mut hash = [0; 32];
                hash[..4].copy_from_slice(&n.to_be_bytes());
                hash
            });
            let mut wish = people(crowd(files % 30));
            wish.people.push(NewEntry {
                files: Some(list.collect()),
                ..wanted(W, Nobody)
            });
            lens(&device, B, wish).unwrap();
        }
    }

    #[test]
    fn change_over_the_limit_says_by_how_much() {
        let device = Device::new();
        let with = |files: usize| {
            let list = (0..files as u64).map(|n| {
                let mut hash = [0; 32];
                hash[..8].copy_from_slice(&n.to_be_bytes());
                hash
            });
            let one = NewEntry {
                files: Some(list.collect()),
                ..wanted(W, Nobody)
            };
            people([one])
        };
        let most = MAX_CHANGE_LEN / 32;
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
        assert!(made.view.accepts(&id(W), &[0; 32]));
    }

    #[test]
    fn nothing_is_made_while_something_is_missing() {
        let mut device = Device::new();
        let first = *device.changes.keys().next().unwrap();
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
        // Either the missing one or the one that names it is enough.
        for answered in [removal, names_it] {
            assert_eq!(
                device.refusal(B, without(hashes([answered]), false, root())),
                None
            );
        }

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
        for change in [removal, [99; 32]] {
            let refused = without.refusal(B, wish(hashes([change])));
            assert_eq!(refused, Some(Refusal::NotOpen(change)));
        }
    }

    /// Otherwise it would hand on less than this device has.
    #[test]
    fn nothing_is_made_while_a_file_cannot_be_read() {
        let device = Device::new();
        let first = *device.changes.keys().next().unwrap();
        let by = identity(B);
        let roots = open_roots(&device.view(), &device.changes, &[&by], |_| None);
        let known = Known {
            changes: &device.changes,
            files: &device.files,
            roots: &roots,
        };
        let refused = Draft::new(known, &by, Wish::default()).err();
        assert_eq!(refused, Some(Refusal::NotOpen(first)));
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
        for change in [by_c, [99; 32]] {
            let refused = device.refusal(OWNER, lower(Viewer, hashes([change])));
            assert_eq!(refused, Some(Refusal::NotTakenBack(change)));
        }
        let still_an_admin = device.refusal(OWNER, lower(Admin, both.clone()));
        assert!(matches!(still_an_admin, Some(Refusal::NotTakenBack(_))));
        device.make(OWNER, lower(Editor, both));
        assert_eq!(roles(&device.view(), who), [Editor, Editor, Nobody, Editor]);
        // X keeps nothing that is made from now on.
        let last = device.make(C, Wish::default());
        assert!(!device.roots(&device.view(), &identity(X)).is_open(&last));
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
                Ok(read_back(&known, &view, by, &file, &change).is_some())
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
