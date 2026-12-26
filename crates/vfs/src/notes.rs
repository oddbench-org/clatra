//! What a device remembers about who has access, besides its copies of the
//! files: what is missing and since when, which changes of a later version were
//! seen, when each change arrived, which files of its own it has begun to make,
//! and for everybody who signs in here what they have decided and seen.
//!
//! It is a list of events. What is new goes into the next record of the state,
//! and all that still matters into the first one. The caller saves it before
//! it shows anything to the person, and before it does what an answer allows.
//! Nothing of it is secret.

use std::collections::{BTreeMap, BTreeSet};

use clatra_core::{
    fingerprint::FINGERPRINT_LEN,
    people::{FileRef, Id, NewerChange},
};
use clatra_storage::layout::{AccessFile, AccessKind};

/// A change that names more missing ones than this stands for all of them. It
/// can name two million, and what it names never alters.
pub(crate) const MOST_ONE_BY_ONE: usize = 64;

/// Of the files by one person that name the same missing change so many are
/// remembered. There can be a hundred thousand.
const MOST_PLACES: usize = 4;

/// By the fingerprint.
pub(crate) type Member = [u8; FINGERPRINT_LEN];

/// What a person can decide to go on without.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum What {
    /// This change.
    Change(Id),
    /// All that this change names and that is not here, see
    /// [`MOST_ONE_BY_ONE`].
    AllNamedBy(Id),
}

/// Where an entry is: the directory, and the name of its header there.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Place {
    pub dir_id: [u8; 16],
    pub name: String,
}

/// The files by one person that name one missing change, also those that are
/// gone or were replaced: whoever is removed can do that to the only file that
/// says so.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Naming {
    /// Where they were seen, and the hash of the header there.
    pub files: BTreeSet<(Place, Id)>,
    /// There were more.
    pub and_more: bool,
}

/// Somebody has had an entry used here that can be an old one put back. That holds for
/// everybody at this device.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Accepted {
    /// `None` is the Owner.
    pub by: Option<Member>,
    pub at: Place,
}

/// What one person has decided here and what they have seen. It holds for nobody else:
/// whoever was removed by what is missing can still have a password that opens, and
/// could answer at any device that is left alone.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Decided {
    /// What they go on without.
    without: BTreeSet<What>,
    /// The removals without effect that they have seen: the former Admin, whom they
    /// had removed, and the change that had ended their office.
    unheard_seen: BTreeSet<[Id; 3]>,
    /// The same of those that named a change which was not here. They know that these
    /// can still count.
    open_seen: BTreeSet<[Id; 3]>,
    /// The former Admins of whose removals without effect they want to hear no more,
    /// each with a change that had ended their office.
    hidden: BTreeSet<[Id; 2]>,
    /// The changes that have arrived since they first signed in here, and of which they
    /// were not told yet.
    untold: BTreeSet<Id>,
    /// Those of which they know and that have not arrived: they are making them.
    known: BTreeSet<Id>,
    /// What others have accepted since then, and they were not told of it yet.
    accepted_by_others: BTreeSet<Accepted>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Notes {
    /// Every change that was ever kept here, and when it arrived.
    arrived: BTreeMap<Id, i64>,
    /// The copies that were flushed. A copy that is not among them is there,
    /// and can be gone after a power loss.
    copied: BTreeSet<AccessFile>,
    missing: BTreeMap<What, Since>,
    found_missing: u64,
    /// By the missing change and the one who signed the files.
    naming: BTreeMap<Id, BTreeMap<Id, Naming>>,
    newer: BTreeMap<Id, NewerChange>,
    /// Files of this device that may not be in the folder yet, in the order in
    /// which it has begun to make them.
    making: Vec<AccessFile>,
    /// Everybody who has ever signed in here is among them. `None` is the Owner.
    decided: BTreeMap<Option<Member>, Decided>,
    /// Whose decisions count now, and who makes new ones: whoever has signed in last.
    person: Option<Member>,
    /// The same without the Owner.
    member: Option<Member>,
    unsaved: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Since {
    /// Counts what was found to be missing, for the clock can be wrong.
    order: u64,
    ms: i64,
}

/// It cannot be read. As with the rest of the state, nothing of it may be used
/// then: what a person has not been asked would be taken for answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Damaged;

impl Notes {
    /// From all that was saved, in the same order.
    pub fn restore<'a>(saved: impl IntoIterator<Item = &'a [u8]>) -> Result<Notes, Damaged> {
        let mut notes = Notes::default();
        for part in saved {
            let mut fields = Fields(part);
            while !fields.0.is_empty() {
                // Also one of a later program: to skip it could mean to
                // overlook something.
                notes.apply(Event::read(&mut fields).ok_or(Damaged)?);
            }
        }
        Ok(notes)
    }

    /// All that matters, to be saved in place of everything before.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut write = |event: Event| event.write(&mut out);
        for (change, at_ms) in &self.arrived {
            write(Event::Arrived(*change, *at_ms));
        }
        for file in &self.copied {
            write(Event::Copied(*file));
        }
        let mut missing: Vec<_> = self.missing.iter().collect();
        missing.sort_by_key(|(_, since)| since.order);
        for (what, since) in missing {
            write(Event::Missing(*what, since.ms));
        }
        // Before what files name, or each answer would end that for whoever comes later.
        for (person, decided) in &self.decided {
            write(person.map_or(Event::OwnerSignedIn, Event::SignedIn));
            for what in &decided.without {
                write(Event::GoesOnWithout(*what));
            }
            for seen in &decided.unheard_seen {
                write(Event::SawUnheard(*seen));
            }
            for seen in &decided.open_seen {
                write(Event::SawOpen(*seen));
            }
            for hidden in &decided.hidden {
                write(Event::Hides(*hidden));
            }
            for change in &decided.untold {
                write(Event::HasToHear(*change));
            }
            for change in &decided.known {
                write(Event::Hears(*change));
            }
            for accepted in &decided.accepted_by_others {
                write(Event::HasToHearOfAccepted(accepted.clone()));
            }
        }
        for (root, by_signer) in &self.naming {
            for (signer, naming) in by_signer {
                for (at, hash) in &naming.files {
                    let file = FileRef {
                        hash: *hash,
                        signer: *signer,
                        root: *root,
                    };
                    write(Event::Names(at.clone(), file));
                }
                if naming.and_more {
                    write(Event::MoreName(*root, *signer));
                }
            }
        }
        for newer in self.newer.values() {
            write(Event::Newer(newer.clone()));
        }
        for file in &self.making {
            write(Event::Making(*file));
        }
        if let Some(member) = self.member {
            write(Event::SignedIn(member));
            if self.person.is_none() {
                write(Event::OwnerSignedIn);
            }
        }
        out
    }

    /// What is new since [`Notes::mark_saved`], to be added to what was saved.
    pub fn changes(&self) -> Option<&[u8]> {
        (!self.unsaved.is_empty()).then_some(&self.unsaved)
    }

    pub fn mark_saved(&mut self) {
        self.unsaved.clear();
    }

    fn record(&mut self, event: Event) {
        event.write(&mut self.unsaved);
        self.apply(event);
    }

    fn apply(&mut self, event: Event) {
        match event {
            Event::Arrived(change, at_ms) => {
                let is_first = !self.arrived.contains_key(&change);
                self.arrived.entry(change).or_insert(at_ms);
                if is_first {
                    for decided in self.decided.values_mut() {
                        if !decided.known.remove(&change) {
                            decided.untold.insert(change);
                        }
                    }
                }
                // If it is lost once more, that is something new to decide.
                self.missing.remove(&What::Change(change));
                self.nobody_goes_on_without(&change);
                self.newer.remove(&change);
                self.naming.remove(&change);
            }
            Event::Copied(file) => {
                self.copied.insert(file);
            }
            Event::NoCopy(file) => {
                self.copied.remove(&file);
            }
            Event::Missing(what, ms) => {
                let order = self.found_missing;
                self.missing.insert(what, Since { order, ms });
                self.found_missing += 1;
            }
            Event::NotMissing(what) => {
                self.missing.remove(&what);
            }
            Event::GoesOnWithout(what) => {
                self.mine_mut().without.insert(what);
                if let What::Change(change) = what
                    && self.everybody_goes_on_without(&what)
                {
                    self.naming.remove(&change);
                }
            }
            Event::AsksAgain(change) => self.nobody_goes_on_without(&change),
            Event::Names(at, file) => {
                let by_signer = self.naming.entry(file.root).or_default();
                let naming = by_signer.entry(file.signer).or_default();
                naming.files.insert((at, file.hash));
            }
            Event::MoreName(change, signer) => {
                let by_signer = self.naming.entry(change).or_default();
                by_signer.entry(signer).or_default().and_more = true;
            }
            Event::NamesNoMore(change, signer) => {
                if let Some(by_signer) = self.naming.get_mut(&change) {
                    by_signer.remove(&signer);
                    if by_signer.is_empty() {
                        self.naming.remove(&change);
                    }
                }
            }
            Event::Newer(newer) => {
                self.newer.insert(newer.hash, newer);
            }
            Event::Making(file) => {
                self.making.push(file);
            }
            Event::MakesNoMore(file) => {
                self.making.retain(|one| *one != file);
                // Without a copy it was never made, and can never arrive.
                if file.kind == AccessKind::Change && !self.copied.contains(&file) {
                    for decided in self.decided.values_mut() {
                        decided.known.remove(&file.hash);
                    }
                }
            }
            Event::SawUnheard(seen) => {
                self.mine_mut().unheard_seen.insert(seen);
            }
            Event::SawOpen(seen) => {
                self.mine_mut().open_seen.insert(seen);
            }
            Event::SignedIn(member) => {
                self.person = Some(member);
                self.member = Some(member);
                self.mine_mut();
            }
            Event::OwnerSignedIn => {
                self.person = None;
                self.mine_mut();
            }
            Event::Hides(hidden) => {
                self.mine_mut().hidden.insert(hidden);
            }
            Event::HidesNoMore(admin) => {
                self.mine_mut().hidden.retain(|[one, _]| *one != admin);
            }
            Event::HasToHear(change) => {
                self.mine_mut().untold.insert(change);
            }
            Event::Hears(change) => {
                let has_arrived = self.arrived.contains_key(&change);
                let mine = self.mine_mut();
                mine.untold.remove(&change);
                if !has_arrived {
                    mine.known.insert(change);
                }
            }
            Event::Accepts(at) => {
                let by = self.person;
                let accepted = Accepted { by, at };
                let others = self.decided.iter_mut().filter(|(who, _)| **who != by);
                for (_, decided) in others {
                    decided.accepted_by_others.insert(accepted.clone());
                }
            }
            Event::HasToHearOfAccepted(accepted) => {
                self.mine_mut().accepted_by_others.insert(accepted);
            }
            Event::HearsOfAccepted => self.mine_mut().accepted_by_others.clear(),
        }
    }

    // Who has decided it.

    fn mine(&self) -> &Decided {
        static NOTHING: Decided = Decided {
            without: BTreeSet::new(),
            unheard_seen: BTreeSet::new(),
            open_seen: BTreeSet::new(),
            hidden: BTreeSet::new(),
            untold: BTreeSet::new(),
            known: BTreeSet::new(),
            accepted_by_others: BTreeSet::new(),
        };
        self.decided.get(&self.person).unwrap_or(&NOTHING)
    }

    fn mine_mut(&mut self) -> &mut Decided {
        self.decided.entry(self.person).or_default()
    }

    fn nobody_goes_on_without(&mut self, change: &Id) {
        for decided in self.decided.values_mut() {
            decided.without.remove(&What::Change(*change));
        }
    }

    fn somebody_goes_on_without(&self, change: &Id) -> bool {
        let mut all = self.decided.values();
        all.any(|decided| decided.without.contains(&What::Change(*change)))
    }

    /// Whether all have decided it who have ever signed in here.
    pub fn everybody_goes_on_without(&self, what: &What) -> bool {
        let mut all = self.decided.values();
        !self.decided.is_empty() && all.all(|decided| decided.without.contains(what))
    }

    /// From now on it is this member who decides, and whom this device asks for the
    /// next time.
    pub fn signs_in(&mut self, member: &Member) {
        if self.person.as_ref() != Some(member) {
            self.record(Event::SignedIn(*member));
        }
    }

    /// From now on it is the Owner who decides. The next time this device asks for the
    /// same member as before.
    pub fn owner_signs_in(&mut self) {
        if self.person.is_some() || self.decided.is_empty() {
            self.record(Event::OwnerSignedIn);
        }
    }

    /// Who has signed in here as the last one, without the Owner.
    pub fn member(&self) -> Option<&Member> {
        self.member.as_ref()
    }

    /// Whoever decides now. `None` is the Owner.
    pub fn person(&self) -> Option<&Member> {
        self.person.as_ref()
    }

    /// Whether this person has ever signed in here. `None` is the Owner.
    pub fn has_signed_in(&self, person: Option<&Member>) -> bool {
        self.decided.contains_key(&person.copied())
    }

    // What everybody is told, each once.

    /// The changes of which the person was not told yet. That a change is in here says
    /// nothing about whether it counts.
    pub fn untold(&self) -> &BTreeSet<Id> {
        &self.mine().untold
    }

    /// The person has to be told of this change, though it arrived before they first
    /// signed in here.
    pub fn has_to_hear(&mut self, change: &Id) {
        if !self.untold().contains(change) {
            self.record(Event::HasToHear(*change));
        }
    }

    /// The person is told of this change now, or makes it.
    pub fn hears(&mut self, change: &Id) {
        let mine = self.mine();
        let is_known = match self.arrived.contains_key(change) {
            true => !mine.untold.contains(change),
            false => mine.known.contains(change),
        };
        if !is_known {
            self.record(Event::Hears(*change));
        }
    }

    /// The person has had the entry at this place used, which can be an old one put back.
    /// Everybody else who has ever signed in here has to be told.
    pub fn accepts(&mut self, at: &Place) {
        self.record(Event::Accepts(at.clone()));
    }

    /// What others have accepted, and the person was not told yet. They are told now.
    pub fn hears_of_accepted(&mut self) -> BTreeSet<Accepted> {
        let accepted = self.mine().accepted_by_others.clone();
        if !accepted.is_empty() {
            self.record(Event::HearsOfAccepted);
        }
        accepted
    }

    // Changes.

    /// This change is here and is kept. To be called before a copy of it is
    /// made: if that fails, and the change is gone after that, it is missing.
    pub fn arrive(&mut self, change: &Id, now_ms: i64) {
        let is_new = !self.arrived.contains_key(change)
            || self.missing.contains_key(&What::Change(*change))
            || self.somebody_goes_on_without(change)
            || self.newer.contains_key(change)
            || self.naming.contains_key(change);
        if is_new {
            self.record(Event::Arrived(*change, now_ms));
        }
    }

    pub fn arrived(&self) -> impl Iterator<Item = (&Id, i64)> {
        self.arrived.iter().map(|(change, at_ms)| (change, *at_ms))
    }

    /// There is a copy, and it was flushed.
    pub fn copy_is_made(&mut self, file: &AccessFile) {
        if !self.copied.contains(file) {
            self.record(Event::Copied(*file));
        }
    }

    pub fn copy_is_gone(&mut self, file: &AccessFile) {
        if self.copied.contains(file) {
            self.record(Event::NoCopy(*file));
        }
    }

    pub fn has_copy(&self, file: &AccessFile) -> bool {
        self.copied.contains(file)
    }

    /// This device begins to make this file. To be saved before the copy is
    /// made: after a power loss it says what the person was doing, and
    /// [`Notes::has_copy`] cannot tell a file of one's own from others.
    pub fn makes(&mut self, file: &AccessFile) {
        if !self.making.contains(file) {
            self.record(Event::Making(*file));
        }
    }

    /// It is in the folder and was flushed, or there is none.
    pub fn makes_no_more(&mut self, file: &AccessFile) {
        if self.making.contains(file) {
            self.record(Event::MakesNoMore(*file));
        }
    }

    /// Those that were begun first come first.
    pub fn making(&self) -> impl Iterator<Item = &AccessFile> {
        self.making.iter()
    }

    /// The person has seen that this former Admin had removed `who` without
    /// effect, because these changes had ended their office.
    pub fn saw_unheard(&mut self, admin: &Id, who: &Id, ended_by: &[Id]) {
        for by in ended_by {
            let seen = [*admin, *who, *by];
            if !self.mine().unheard_seen.contains(&seen) {
                self.record(Event::SawUnheard(seen));
            }
        }
    }

    /// Also if the former Admin has signed more of it since. What they did in
    /// another office has not been seen.
    pub fn has_seen_unheard(&self, admin: &Id, who: &Id, ended_by: &[Id]) -> bool {
        self.has_seen(|mine| &mine.unheard_seen, admin, who, ended_by)
    }

    /// The person has seen besides that such a removal named a change which was not
    /// here. That can have made them an Admin again, and then it counts once that
    /// arrives.
    pub fn saw_open(&mut self, admin: &Id, who: &Id, ended_by: &[Id]) {
        for by in ended_by {
            let seen = [*admin, *who, *by];
            if !self.mine().open_seen.contains(&seen) {
                self.record(Event::SawOpen(seen));
            }
        }
    }

    /// As [`Notes::has_seen_unheard`]. So whatever the former Admin signs, it is told
    /// twice at the most.
    pub fn has_seen_open(&self, admin: &Id, who: &Id, ended_by: &[Id]) -> bool {
        self.has_seen(|mine| &mine.open_seen, admin, who, ended_by)
    }

    fn has_seen(
        &self,
        seen: fn(&Decided) -> &BTreeSet<[Id; 3]>,
        admin: &Id,
        who: &Id,
        ended_by: &[Id],
    ) -> bool {
        let mine = self.mine();
        let mut ended_by = ended_by.iter();
        ended_by.all(|by| {
            seen(mine).contains(&[*admin, *who, *by]) || mine.hidden.contains(&[*admin, *by])
        })
    }

    /// The person wants to hear no more of what this former Admin had removed
    /// without effect, whomever, because these changes had ended their office.
    pub fn hide(&mut self, admin: &Id, ended_by: &[Id]) {
        for by in ended_by {
            let hidden = [*admin, *by];
            if !self.mine().hidden.contains(&hidden) {
                self.record(Event::Hides(hidden));
            }
        }
    }

    pub fn hide_no_more(&mut self, admin: &Id) {
        if self.hidden().any(|hidden| hidden == admin) {
            self.record(Event::HidesNoMore(*admin));
        }
    }

    /// Those of whom the person wants to hear no more, some more than once.
    pub fn hidden(&self) -> impl Iterator<Item = &Id> {
        self.mine().hidden.iter().map(|[admin, _]| admin)
    }

    // What is missing.

    /// These are missing now, and nothing else is.
    pub fn set_missing(&mut self, missing: &BTreeSet<What>, now_ms: i64) {
        let is_over = |what: &&What| !missing.contains(what);
        let over: Vec<What> = self.missing.keys().filter(is_over).copied().collect();
        for what in over {
            self.record(Event::NotMissing(what));
        }
        for what in missing {
            self.is_missing(*what, now_ms);
        }
    }

    pub fn is_missing(&mut self, what: What, now_ms: i64) {
        if !self.missing.contains_key(&what) {
            self.record(Event::Missing(what, now_ms));
        }
    }

    /// Since when, by the clock of this device.
    pub fn missing_since(&self, what: &What) -> Option<i64> {
        self.missing.get(what).map(|since| since.ms)
    }

    /// Whatever was found to be missing earlier comes before it, whatever the clock
    /// said.
    pub fn place_in_missing(&self, what: &What) -> u64 {
        self.missing.get(what).map_or(u64::MAX, |since| since.order)
    }

    /// The person has decided it, or it follows from what they have decided.
    pub fn go_on_without(&mut self, what: What) {
        if !self.goes_on_without(&what) {
            self.record(Event::GoesOnWithout(what));
        }
    }

    pub fn goes_on_without(&self, what: &What) -> bool {
        self.mine().without.contains(what)
    }

    pub fn without(&self) -> impl Iterator<Item = &What> {
        self.mine().without.iter()
    }

    /// The changes of which the person goes on without all that they name.
    pub fn without_all_named_by(&self) -> impl Iterator<Item = &Id> {
        let mine = &self.mine().without;
        let many = mine.range(What::AllNamedBy([0; 32])..);
        many.filter_map(|what| match what {
            What::AllNamedBy(by) => Some(by),
            What::Change(_) => None,
        })
    }

    /// The answer has ended, whoever has given one.
    pub fn ask_again(&mut self, change: &Id) {
        if self.somebody_goes_on_without(change) {
            self.record(Event::AsksAgain(*change));
        }
    }

    // Files that name a missing change. Few are read again at the next start,
    // so without this the device would forget what it waits for.

    /// The file with this header counts, and the change that it names is not
    /// here. If everybody goes on without that who has ever signed in here, nothing has
    /// to be remembered.
    pub fn file_names_missing(&mut self, at: &Place, file: &FileRef) {
        if self.everybody_goes_on_without(&What::Change(file.root)) {
            return;
        }
        let by_signer = self.naming.get(&file.root);
        let known = by_signer.and_then(|by_signer| by_signer.get(&file.signer));
        match known {
            Some(known) if known.files.contains(&(at.clone(), file.hash)) => {}
            Some(known) if known.files.len() >= MOST_PLACES => {
                if !known.and_more {
                    self.record(Event::MoreName(file.root, file.signer));
                }
            }
            _ => self.record(Event::Names(at.clone(), *file)),
        }
    }

    /// None of the files by this person that name this change counts any more.
    pub fn names_no_more(&mut self, change: &Id, signer: &Id) {
        let by_signer = self.naming.get(change);
        if by_signer.is_some_and(|by_signer| by_signer.contains_key(signer)) {
            self.record(Event::NamesNoMore(*change, *signer));
        }
    }

    /// The missing change, who has signed files that name it, and which.
    pub fn naming(&self) -> impl Iterator<Item = (&Id, &Id, &Naming)> {
        self.naming.iter().flat_map(|(change, by_signer)| {
            let by_signer = by_signer.iter();
            by_signer.map(move |(signer, naming)| (change, signer, naming))
        })
    }

    // Later versions.

    /// It is there, and its signer has a say.
    pub fn saw_newer(&mut self, newer: &NewerChange) {
        if !self.newer.contains_key(&newer.hash) {
            self.record(Event::Newer(newer.clone()));
        }
    }

    pub fn has_seen_newer(&self, change: &Id) -> bool {
        self.newer.contains_key(change)
    }

    /// All that were ever there, by whoever had a say then.
    pub fn newer(&self) -> impl Iterator<Item = &NewerChange> {
        self.newer.values()
    }
}

/// What is different from now on. The numbers stand in what was saved, so they
/// stay.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Event {
    Arrived(Id, i64),
    Copied(AccessFile),
    NoCopy(AccessFile),
    Missing(What, i64),
    NotMissing(What),
    GoesOnWithout(What),
    AsksAgain(Id),
    /// The file at this place names a change that is not here.
    Names(Place, FileRef),
    /// This change is named by more files of this person than are remembered.
    MoreName(Id, Id),
    NamesNoMore(Id, Id),
    Newer(NewerChange),
    Making(AccessFile),
    MakesNoMore(AccessFile),
    /// The former Admin, whom they had removed, and what had ended the office.
    SawUnheard([Id; 3]),
    /// What is decided and seen after this is so by this member.
    SignedIn(Member),
    /// The former Admin, and what had ended the office.
    Hides([Id; 2]),
    HidesNoMore(Id),
    /// As [`Event::SawUnheard`].
    SawOpen([Id; 3]),
    /// What is decided and seen after this is so by the Owner, as before the first
    /// [`Event::SignedIn`].
    OwnerSignedIn,
    /// The person was not told of this change yet. For whoever has signed in before it
    /// arrives, [`Event::Arrived`] says so too.
    HasToHear(Id),
    /// They are told of it, or make it.
    Hears(Id),
    /// The person has had the entry there used, which can be an old one put back.
    Accepts(Place),
    /// They were not told yet that somebody else has.
    HasToHearOfAccepted(Accepted),
    /// They are told of all of these.
    HearsOfAccepted,
}

impl Event {
    fn write(&self, out: &mut Vec<u8>) {
        let mut put = |parts: &[&[u8]]| parts.iter().for_each(|part| out.extend(*part));
        let what = |what: &What| match what {
            What::Change(change) => (0, *change),
            What::AllNamedBy(change) => (1, *change),
        };
        let kind = |file: &AccessFile| match file.kind {
            AccessKind::Change => 0,
            AccessKind::Ways => 1,
        };
        let len = |name: &str| u32::try_from(name.len()).expect("a name").to_be_bytes();
        match self {
            Event::Arrived(change, at_ms) => put(&[&[1], change, &at_ms.to_be_bytes()]),
            Event::Copied(file) => put(&[&[2, kind(file)], &file.hash]),
            Event::NoCopy(file) => put(&[&[3, kind(file)], &file.hash]),
            Event::Missing(missing, since_ms) => {
                let (kind, change) = what(missing);
                put(&[&[4, kind], &change, &since_ms.to_be_bytes()]);
            }
            Event::NotMissing(missing) => {
                let (kind, change) = what(missing);
                put(&[&[5, kind], &change]);
            }
            Event::GoesOnWithout(missing) => {
                let (kind, change) = what(missing);
                put(&[&[6, kind], &change]);
            }
            Event::AsksAgain(change) => put(&[&[7], change]),
            Event::Names(at, file) => {
                put(&[&[8], &at.dir_id, &len(&at.name), at.name.as_bytes()]);
                put(&[&file.hash, &file.signer, &file.root]);
            }
            Event::MoreName(change, signer) => put(&[&[9], change, signer]),
            Event::NamesNoMore(change, signer) => put(&[&[10], change, signer]),
            Event::Newer(newer) => {
                put(&[&[11], &newer.hash, &newer.version.to_be_bytes()]);
                put(&[&newer.signer]);
            }
            Event::Making(file) => put(&[&[12, kind(file)], &file.hash]),
            Event::MakesNoMore(file) => put(&[&[13, kind(file)], &file.hash]),
            Event::SawUnheard([admin, who, by]) => put(&[&[14], admin, who, by]),
            Event::SignedIn(member) => put(&[&[15], member]),
            Event::Hides([admin, by]) => put(&[&[16], admin, by]),
            Event::HidesNoMore(admin) => put(&[&[17], admin]),
            Event::SawOpen([admin, who, by]) => put(&[&[18], admin, who, by]),
            Event::OwnerSignedIn => put(&[&[19]]),
            Event::HasToHear(change) => put(&[&[20], change]),
            Event::Hears(change) => put(&[&[21], change]),
            Event::Accepts(at) => put(&[&[22], &at.dir_id, &len(&at.name), at.name.as_bytes()]),
            Event::HasToHearOfAccepted(Accepted { by, at }) => {
                match by {
                    None => put(&[&[23, 0]]),
                    Some(member) => put(&[&[23, 1], member]),
                }
                put(&[&at.dir_id, &len(&at.name), at.name.as_bytes()]);
            }
            Event::HearsOfAccepted => put(&[&[24]]),
        }
    }

    fn read(fields: &mut Fields) -> Option<Event> {
        let [number] = fields.take()?;
        Some(match number {
            1 => Event::Arrived(fields.take()?, i64::from_be_bytes(fields.take()?)),
            2 => Event::Copied(fields.file()?),
            3 => Event::NoCopy(fields.file()?),
            4 => Event::Missing(fields.what()?, i64::from_be_bytes(fields.take()?)),
            5 => Event::NotMissing(fields.what()?),
            6 => Event::GoesOnWithout(fields.what()?),
            7 => Event::AsksAgain(fields.take()?),
            8 => {
                let at = fields.place()?;
                let file = FileRef {
                    hash: fields.take()?,
                    signer: fields.take()?,
                    root: fields.take()?,
                };
                Event::Names(at, file)
            }
            9 => Event::MoreName(fields.take()?, fields.take()?),
            10 => Event::NamesNoMore(fields.take()?, fields.take()?),
            11 => Event::Newer(NewerChange {
                hash: fields.take()?,
                version: u16::from_be_bytes(fields.take()?),
                signer: fields.take()?,
            }),
            12 => Event::Making(fields.file()?),
            13 => Event::MakesNoMore(fields.file()?),
            14 => Event::SawUnheard([fields.take()?, fields.take()?, fields.take()?]),
            15 => Event::SignedIn(fields.take()?),
            16 => Event::Hides([fields.take()?, fields.take()?]),
            17 => Event::HidesNoMore(fields.take()?),
            18 => Event::SawOpen([fields.take()?, fields.take()?, fields.take()?]),
            19 => Event::OwnerSignedIn,
            20 => Event::HasToHear(fields.take()?),
            21 => Event::Hears(fields.take()?),
            22 => Event::Accepts(fields.place()?),
            23 => {
                let by = match fields.take()? {
                    [0] => None,
                    [1] => Some(fields.take()?),
                    _ => return None,
                };
                let at = fields.place()?;
                Event::HasToHearOfAccepted(Accepted { by, at })
            }
            24 => Event::HearsOfAccepted,
            _ => return None,
        })
    }
}

/// What is left to be read.
struct Fields<'a>(&'a [u8]);

impl Fields<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (first, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(*first)
    }

    fn file(&mut self) -> Option<AccessFile> {
        let kind = match self.take()? {
            [0] => AccessKind::Change,
            [1] => AccessKind::Ways,
            _ => return None,
        };
        let hash = self.take()?;
        Some(AccessFile { kind, hash })
    }

    fn what(&mut self) -> Option<What> {
        match self.take()? {
            [0] => self.take().map(What::Change),
            [1] => self.take().map(What::AllNamedBy),
            _ => None,
        }
    }

    fn place(&mut self) -> Option<Place> {
        let dir_id = self.take()?;
        let len = u32::from_be_bytes(self.take()?);
        let (name, rest) = self.0.split_at_checked(usize::try_from(len).ok()?)?;
        self.0 = rest;
        let name = str::from_utf8(name).ok()?.to_string();
        Some(Place { dir_id, name })
    }
}

#[cfg(test)]
mod tests {
    use clatra_storage::{
        Log,
        disk::Disk,
        testing::{Fault, TestDisk},
    };

    use super::*;

    fn id(n: u8) -> Id {
        [n; 32]
    }

    fn at(n: u8) -> Place {
        Place {
            dir_id: [1; 16],
            name: format!("{n}.clh"),
        }
    }

    fn file(hash: u8, signer: u8, root: u8) -> FileRef {
        FileRef {
            hash: id(hash),
            signer: id(signer),
            root: id(root),
        }
    }

    fn copy(n: u8) -> AccessFile {
        AccessFile {
            kind: [AccessKind::Change, AccessKind::Ways][usize::from(n) % 2],
            hash: id(n),
        }
    }

    fn newer(n: u8) -> NewerChange {
        NewerChange {
            hash: id(n),
            version: 2,
            signer: id(9),
        }
    }

    fn content(notes: &Notes) -> Notes {
        let mut notes = notes.clone();
        notes.mark_saved();
        // Of how often something was found to be missing only the order matters.
        let mut missing: Vec<&mut Since> = notes.missing.values_mut().collect();
        missing.sort_by_key(|since| since.order);
        for (at, since) in (0..).zip(missing) {
            since.order = at;
        }
        notes.found_missing = 0;
        notes
    }

    /// Each has something to say about everything before it.
    fn steps() -> Vec<fn(&mut Notes)> {
        vec![
            |notes| notes.arrive(&id(1), 100),
            |notes| {
                let missing = [What::Change(id(2)), What::AllNamedBy(id(1))];
                notes.set_missing(&missing.into(), 200);
            },
            |notes| (0..6).for_each(|n| notes.file_names_missing(&at(n), &file(n, 7, 2))),
            |notes| notes.file_names_missing(&at(9), &file(9, 7, 3)),
            |notes| notes.file_names_missing(&at(9), &file(9, 7, 5)),
            |notes| notes.file_names_missing(&at(9), &file(9, 8, 5)),
            |notes| notes.names_no_more(&id(5), &id(7)),
            |notes| notes.go_on_without(What::Change(id(2))),
            |notes| notes.go_on_without(What::AllNamedBy(id(1))),
            |notes| notes.saw_newer(&newer(4)),
            |notes| notes.ask_again(&id(2)),
            |notes| notes.set_missing(&[What::Change(id(3))].into(), 300),
            |notes| notes.arrive(&id(3), 400),
            |notes| notes.arrive(&id(4), 500),
            |notes| {
                [0, 1]
                    .map(copy)
                    .iter()
                    .for_each(|one| notes.copy_is_made(one))
            },
            |notes| notes.copy_is_gone(&copy(1)),
            |notes| notes.names_no_more(&id(5), &id(8)),
            |notes| [2, 3].map(copy).iter().for_each(|one| notes.makes(one)),
            |notes| notes.makes_no_more(&copy(2)),
            |notes| notes.saw_unheard(&id(7), &id(8), &[id(1), id(2)]),
            |notes| notes.signs_in(&[1; 20]),
            |notes| notes.go_on_without(What::Change(id(6))),
            |notes| notes.signs_in(&[2; 20]),
            |notes| notes.go_on_without(What::Change(id(6))),
            |notes| notes.go_on_without(What::AllNamedBy(id(6))),
            |notes| notes.hide(&id(7), &[id(1), id(2)]),
            |notes| notes.hide(&id(8), &[id(1)]),
            |notes| notes.hide_no_more(&id(7)),
            |notes| notes.saw_open(&id(7), &id(8), &[id(1), id(2)]),
            |notes| notes.owner_signs_in(),
            |notes| notes.file_names_missing(&at(9), &file(9, 7, 6)),
            |notes| notes.hide(&id(8), &[id(1)]),
            |notes| notes.signs_in(&[2; 20]),
            |notes| notes.owner_signs_in(),
            |notes| notes.hears(&id(20)),
            |notes| notes.hears(&id(21)),
            |notes| notes.arrive(&id(20), 600),
            |notes| notes.arrive(&id(22), 700),
            |notes| notes.hears(&id(22)),
            |notes| notes.has_to_hear(&id(1)),
            |notes| notes.accepts(&at(3)),
            |notes| notes.signs_in(&[1; 20]),
            |notes| notes.accepts(&at(4)),
            |notes| drop(notes.hears_of_accepted()),
            |notes| notes.hears(&id(20)),
            |notes| notes.owner_signs_in(),
        ]
    }

    #[test]
    fn restored_from_the_changes_or_from_the_whole_they_are_the_same() {
        let mut notes = Notes::default();
        let mut saved: Vec<Vec<u8>> = Vec::new();
        for step in steps() {
            let before = notes.clone();
            step(&mut notes);
            assert_ne!(content(&notes), content(&before));
            saved.push(notes.changes().expect("something is new").to_vec());
            notes.mark_saved();
            assert_eq!(notes.changes(), None);

            let restored = Notes::restore(saved.iter().map(Vec::as_slice)).unwrap();
            assert_eq!(content(&restored), content(&notes));
            assert_eq!(restored.changes(), None);
            let whole = Notes::restore([&*notes.encode()]).unwrap();
            assert_eq!(content(&whole), content(&notes));
        }
    }

    /// The clock can go back, and the hash says nothing about it.
    #[test]
    fn what_was_missing_first_stays_first() {
        let mut notes = Notes::default();
        let [first, second] = [9, 3].map(|n| What::Change(id(n)));
        notes.is_missing(first, 5);
        notes.is_missing(second, 1);
        let saved = notes.changes().unwrap().to_vec();
        for saved in [saved, notes.encode()] {
            let notes = Notes::restore([&*saved]).unwrap();
            let place = |what| notes.place_in_missing(&what);
            assert!(place(first) < place(second));
        }
    }

    /// A look comes before every write, so whatever is known already must not
    /// make the state longer.
    #[test]
    fn what_is_known_is_not_recorded_again() {
        let mut notes = Notes::default();
        let missing = [What::Change(id(2))].into();
        let look = |notes: &mut Notes, now_ms| {
            notes.arrive(&id(1), now_ms);
            notes.copy_is_made(&copy(1));
            notes.copy_is_gone(&copy(2));
            for n in 0..6 {
                notes.file_names_missing(&at(n), &file(n, 7, 2));
            }
            notes.names_no_more(&id(3), &id(7));
            notes.names_no_more(&id(2), &id(8));
            notes.ask_again(&id(2));
            notes.saw_newer(&newer(4));
            notes.set_missing(&missing, now_ms);
            notes.makes(&copy(3));
            notes.makes_no_more(&copy(2));
            notes.signs_in(&[1; 20]);
            notes.saw_unheard(&id(7), &id(8), &[id(1), id(2)]);
            notes.saw_open(&id(7), &id(8), &[id(1), id(2)]);
            notes.hide(&id(9), &[id(1), id(2)]);
            notes.hide_no_more(&id(8));
            notes.hears(&id(1));
            notes.hears(&id(5));
            notes.hears_of_accepted();
        };
        look(&mut notes, 1);
        notes.mark_saved();
        look(&mut notes, 2);
        assert_eq!(notes.changes(), None);
        assert_eq!(notes.missing_since(&What::Change(id(2))), Some(1));
        assert_eq!(notes.arrived().collect::<Vec<_>>(), [(&id(1), 1)]);
        assert_eq!(notes.making().collect::<Vec<_>>(), [&copy(3)]);
        let has_seen = |admin, who, ended_by: &[u8]| {
            let ended_by: Vec<Id> = ended_by.iter().map(|n| id(*n)).collect();
            notes.has_seen_unheard(&id(admin), &id(who), &ended_by)
        };
        assert!(has_seen(7, 8, &[1]) && has_seen(7, 8, &[1, 2]));
        assert!(!has_seen(7, 9, &[1]) && !has_seen(8, 8, &[1]));
        assert!(!has_seen(7, 8, &[3]) && !has_seen(7, 8, &[1, 3]));
        // Whomever they had removed, but not in another office.
        assert!(has_seen(9, 7, &[1, 2]) && has_seen(9, 8, &[2]));
        assert!(!has_seen(9, 8, &[3]) && !has_seen(9, 8, &[1, 3]));
        // To hear of one again changes nothing about another.
        notes.hide(&id(8), &[id(1)]);
        notes.hide_no_more(&id(9));
        let has_seen = |admin| notes.has_seen_unheard(&id(admin), &id(7), &[id(1)]);
        assert!(has_seen(8) && !has_seen(9));

        notes.go_on_without(What::Change(id(2)));
        notes.mark_saved();
        notes.go_on_without(What::Change(id(2)));
        assert_eq!(notes.changes(), None);
        // What files name is no question any more.
        assert_eq!(notes.naming().count(), 0);
        notes.file_names_missing(&at(1), &file(1, 7, 2));
        assert_eq!(notes.changes(), None);
    }

    /// Each of those who have ever signed in, once, whoever comes first.
    #[test]
    fn everybody_is_told_of_what_has_arrived_and_was_accepted() {
        let [alice, bob, carol] = [1, 2, 3].map(|n| [n; 20]);
        let mut notes = Notes::default();
        notes.arrive(&id(1), 1);
        notes.signs_in(&alice);
        notes.signs_in(&bob);
        notes.owner_signs_in();
        assert!([Some(&alice), Some(&bob), None].map(|who| notes.has_signed_in(who)) == [true; 3]);
        assert!(!notes.has_signed_in(Some(&carol)));
        notes.signs_in(&alice);
        // Alice makes the first, and the second comes from elsewhere.
        notes.hears(&id(2));
        notes.arrive(&id(2), 2);
        notes.arrive(&id(3), 3);
        notes.accepts(&at(1));
        let theirs = Accepted {
            by: Some(alice),
            at: at(1),
        };
        let all = |ids: &[u8]| ids.iter().map(|n| id(*n)).collect::<BTreeSet<Id>>();
        for mut notes in [Notes::restore([&*notes.encode()]).unwrap(), notes] {
            assert_eq!(*notes.untold(), all(&[3]));
            assert_eq!(notes.hears_of_accepted(), [].into());
            let others: [fn(&mut Notes); 2] =
                [|notes| notes.signs_in(&[2; 20]), Notes::owner_signs_in];
            for signs_in in others {
                let mut notes = notes.clone();
                signs_in(&mut notes);
                assert_eq!(*notes.untold(), all(&[2, 3]));
                notes.hears(&id(2));
                assert_eq!(notes.hears_of_accepted(), [theirs.clone()].into());
                // Lost and found again is nothing new to them.
                notes.arrive(&id(4), 4);
                notes.hears(&id(4));
                notes.set_missing(&[What::Change(id(4))].into(), 5);
                notes.arrive(&id(4), 6);
                let mut notes = Notes::restore([&*notes.encode()]).unwrap();
                assert_eq!(*notes.untold(), all(&[3]));
                assert_eq!(notes.hears_of_accepted(), [].into());
            }
            // Who was never here was told by nobody, and has another device.
            notes.signs_in(&carol);
            assert_eq!(*notes.untold(), all(&[]));
            assert_eq!(notes.hears_of_accepted(), [].into());
        }
    }

    /// Or every attempt would leave something for good, as long as the disk is full.
    #[test]
    fn nobody_knows_of_a_change_that_was_never_made() {
        let mut notes = Notes::default();
        notes.signs_in(&[1; 20]);
        let before = notes.clone();
        let change = |n| AccessFile {
            kind: AccessKind::Change,
            hash: id(n),
        };
        for n in 1..4 {
            notes.makes(&change(n));
            notes.hears(&id(n));
            notes.makes_no_more(&change(n));
        }
        assert!(notes.encode() == before.encode());
        // One that has a copy is in the folder now, and arrives.
        notes.makes(&change(4));
        notes.hears(&id(4));
        notes.copy_is_made(&change(4));
        notes.makes_no_more(&change(4));
        let mut notes = Notes::restore([&*notes.encode()]).unwrap();
        notes.arrive(&id(4), 1);
        assert!(notes.untold().is_empty());
    }

    /// Whoever was removed can sit down at the device of somebody else.
    #[test]
    fn nobody_decides_or_sees_anything_for_somebody_else() {
        let missing = What::Change(id(2));
        let all = What::AllNamedBy(id(3));
        let [alice, bob]: [fn(&mut Notes); 2] = [
            |notes| notes.signs_in(&[1; 20]),
            |notes| notes.signs_in(&[2; 20]),
        ];
        let owner: fn(&mut Notes) = |notes| notes.owner_signs_in();
        // What this person has said: that they go on, have seen both, and hide one.
        let says = |notes: &Notes| {
            let has_seen = notes.has_seen_unheard(&id(7), &id(8), &[id(1)]);
            let said = [
                notes.goes_on_without(&missing),
                notes.goes_on_without(&all),
                notes.without().count() == 2,
                notes.without_all_named_by().count() == 1,
                has_seen,
                notes.has_seen_open(&id(7), &id(8), &[id(1)]),
                notes.has_seen_unheard(&id(9), &id(8), &[id(1)]),
                notes.has_seen_open(&id(9), &id(8), &[id(1)]),
                notes.hidden().count() == 1,
            ];
            assert_eq!(said, [has_seen; 9]);
            has_seen
        };
        let everybody = [alice, bob, owner];
        for (who, signs_in) in everybody.iter().enumerate() {
            let mut notes = Notes::default();
            everybody.iter().for_each(|signs_in| signs_in(&mut notes));
            notes.file_names_missing(&at(1), &file(1, 7, 2));
            signs_in(&mut notes);
            notes.go_on_without(missing);
            notes.go_on_without(all);
            notes.saw_unheard(&id(7), &id(8), &[id(1)]);
            notes.saw_open(&id(7), &id(8), &[id(1)]);
            notes.hide(&id(9), &[id(1)]);
            let saved = Notes::restore([&*notes.encode()]).unwrap();
            assert!(says(&notes) && says(&saved));
            for mut notes in [notes, saved] {
                // The others are still asked, so it stays known what names it.
                assert_eq!(notes.naming().count(), 1);
                for (other, signs_in) in everybody.iter().enumerate() {
                    signs_in(&mut notes);
                    assert_eq!(says(&notes), other == who);
                    // Nor do they end it for the one who has said so.
                    notes.hide_no_more(&id(9));
                    if other == who {
                        notes.hide(&id(9), &[id(1)]);
                    }
                }
                // What is gone ends for all of them.
                let mut again = notes.clone();
                again.ask_again(&id(2));
                notes.arrive(&id(2), 5);
                for mut notes in [notes, again] {
                    signs_in(&mut notes);
                    assert!(!notes.goes_on_without(&missing));
                    assert!(notes.goes_on_without(&all));
                }
            }
        }
    }

    #[test]
    fn what_files_name_is_remembered_until_all_who_sign_in_have_answered() {
        let missing = What::Change(id(2));
        let mut notes = Notes::default();
        let names = |notes: &mut Notes, n| {
            notes.file_names_missing(&at(n), &file(n, 7, 2));
            let files = notes.naming().map(|(.., naming)| naming.files.len());
            files.sum::<usize>()
        };
        notes.owner_signs_in();
        assert_eq!(names(&mut notes, 1), 1);
        notes.signs_in(&[1; 20]);
        notes.go_on_without(missing);
        assert_eq!(names(&mut notes, 2), 2);
        notes.owner_signs_in();
        notes.go_on_without(missing);
        assert_eq!(names(&mut notes, 3), 0);
        // For whoever comes later it is as on a new device.
        notes.signs_in(&[2; 20]);
        assert_eq!(names(&mut notes, 4), 1);
    }

    /// The Owner signs in for a few things only, and not to stay.
    #[test]
    fn next_time_it_asks_for_the_last_one_who_was_not_the_owner() {
        let mut notes = Notes::default();
        notes.owner_signs_in();
        assert_eq!(notes.member(), None);
        notes.signs_in(&[1; 20]);
        notes.signs_in(&[2; 20]);
        notes.owner_signs_in();
        for notes in [Notes::restore([&*notes.encode()]).unwrap(), notes] {
            assert_eq!(notes.member(), Some(&[2; 20]));
        }
    }

    #[test]
    fn everything_about_a_change_ends_when_it_arrives() {
        let mut notes = Notes::default();
        notes.is_missing(What::Change(id(2)), 1);
        notes.file_names_missing(&at(1), &file(1, 7, 2));
        notes.saw_newer(&newer(2));
        // Of another one everything stays.
        notes.is_missing(What::Change(id(3)), 1);
        notes.go_on_without(What::AllNamedBy(id(3)));
        notes.file_names_missing(&at(3), &file(3, 7, 3));
        notes.saw_newer(&newer(3));

        notes.arrive(&id(2), 2);
        assert_eq!(notes.missing_since(&What::Change(id(2))), None);
        assert_eq!(notes.missing_since(&What::Change(id(3))), Some(1));
        let without: Vec<_> = notes.without().copied().collect();
        assert_eq!(without, [What::AllNamedBy(id(3))]);
        let naming: Vec<_> = notes.naming().map(|(change, ..)| *change).collect();
        assert_eq!(naming, [id(3)]);
        assert_eq!(notes.newer().collect::<Vec<_>>(), [&newer(3)]);
        // The file at its place names something else later.
        notes.file_names_missing(&at(1), &file(1, 7, 3));
        assert_eq!(notes.naming().next().unwrap().2.files.len(), 2);

        // It is lost, decided about, and here again.
        for _ in 0..2 {
            notes.is_missing(What::Change(id(2)), 3);
            notes.go_on_without(What::Change(id(2)));
            notes.arrive(&id(2), 4);
            assert!(!notes.goes_on_without(&What::Change(id(2))));
        }
        assert_eq!(notes.arrived().collect::<Vec<_>>(), [(&id(2), 2)]);

        // Each of these alone ends too when it arrives once more.
        let mut arrived = Notes::default();
        arrived.signs_in(&[2; 20]);
        arrived.signs_in(&[1; 20]);
        arrived.arrive(&id(2), 1);
        let ways: [fn(&mut Notes); 5] = [
            |notes| notes.is_missing(What::Change(id(2)), 1),
            |notes| notes.go_on_without(What::Change(id(2))),
            // Also what somebody else has decided.
            |notes| {
                notes.signs_in(&[2; 20]);
                notes.go_on_without(What::Change(id(2)));
                notes.signs_in(&[1; 20]);
            },
            |notes| notes.file_names_missing(&at(1), &file(1, 7, 2)),
            |notes| notes.saw_newer(&newer(2)),
        ];
        for way in ways {
            let mut notes = arrived.clone();
            way(&mut notes);
            assert_ne!(content(&notes), content(&arrived));
            notes.arrive(&id(2), 2);
            assert_eq!(content(&notes), content(&arrived));
        }
    }

    #[test]
    fn few_places_are_remembered_for_each_signer() {
        let mut notes = Notes::default();
        let of = |notes: &Notes, signer: u8| {
            let mut naming = notes.naming().filter(|(_, by, _)| **by == id(signer));
            let known = naming.next().map(|(_, _, naming)| naming.clone());
            known.unwrap_or_default()
        };
        for n in 0..100 {
            notes.file_names_missing(&at(n), &file(n, 7, 2));
        }
        notes.file_names_missing(&at(200), &file(200, 8, 2));
        assert_eq!(
            (of(&notes, 7).files.len(), of(&notes, 7).and_more),
            (4, true)
        );
        assert_eq!(
            (of(&notes, 8).files.len(), of(&notes, 8).and_more),
            (1, false)
        );
        assert!(notes.encode().len() < 1000);
    }

    /// Whoever was removed can write another file over the one that says so.
    #[test]
    fn another_file_at_a_place_does_not_end_what_the_first_one_named() {
        let mut notes = Notes::default();
        let naming = |notes: &Notes| -> Vec<(Id, Id, usize)> {
            let all = notes.naming();
            all.map(|(what, by, naming)| (*what, *by, naming.files.len()))
                .collect()
        };
        notes.file_names_missing(&at(1), &file(1, 7, 2));
        notes.file_names_missing(&at(1), &file(2, 8, 3));
        // One of two versions can be the one that counts.
        notes.file_names_missing(&at(1), &file(3, 8, 3));
        assert_eq!(naming(&notes), [(id(2), id(7), 1), (id(3), id(8), 2)]);
        notes.file_names_missing(&at(1), &file(4, 7, 3));
        notes.names_no_more(&id(3), &id(8));
        notes.names_no_more(&id(2), &id(7));
        assert_eq!(naming(&notes), [(id(3), id(7), 1)]);
    }

    #[test]
    fn damaged_notes_are_refused() {
        let mut notes = Notes::default();
        steps().iter().for_each(|step| step(&mut notes));
        let whole = notes.encode();
        // Cut between two events it is right in itself; the log sees to that.
        let ends: Vec<usize> = {
            let mut fields = Fields(&whole);
            let mut ends = vec![0];
            while Event::read(&mut fields).is_some() {
                ends.push(whole.len() - fields.0.len());
            }
            ends
        };
        assert_eq!(*ends.last().unwrap(), whole.len());
        for len in 0..whole.len() {
            let result = Notes::restore([&whole[..len]]);
            assert_eq!(result.is_ok(), ends.contains(&len), "{len}");
        }
        // Of a later program, a kind of missing, a name that is no text.
        let mut name = vec![8];
        name.extend([&[0; 16][..], &[0, 0, 0, 1, 0xff]].concat());
        let kind = |number| [&[number, 2], &[0; 32][..]].concat();
        for wrong in [
            vec![0],
            vec![16],
            vec![255],
            name,
            kind(2),
            kind(5),
            kind(12),
        ] {
            let result = Notes::restore([&*whole, &wrong]);
            assert_eq!(result.unwrap_err(), Damaged, "{wrong:?}");
        }
    }

    /// As the state is saved: what is new is added to the log, and from time to
    /// time everything is written anew.
    #[test]
    fn notes_survive_a_crash_at_every_step() {
        let steps = steps();
        let mut whole = Vec::new();
        let mut notes = Notes::default();
        whole.push(content(&notes));
        for step in &steps {
            step(&mut notes);
            whole.push(content(&notes));
        }
        let mut crashes = 0;
        for at in 0.. {
            let mut is_through = false;
            for seed in 0..5 {
                let disk = TestDisk::new();
                let mut notes = Notes::default();
                disk.create_dir("state").unwrap();
                disk.settle();
                let log = Log::create(&disk, "state", "notes", &notes.encode());
                let mut log = log.unwrap();
                disk.fail_after(at, Fault::PowerLoss);
                let mut done = 0;
                for step in &steps {
                    step(&mut notes);
                    let new = notes.changes().unwrap().to_vec();
                    if log.add(&new, || notes.encode()).is_err() {
                        break;
                    }
                    notes.mark_saved();
                    done += 1;
                }
                is_through = done == steps.len();
                drop(log);
                disk.restart(seed);
                let (_, records) = Log::open(&disk, "state", "notes").unwrap();
                let found = content(&Notes::restore(records.iter()).unwrap());
                // The step that was interrupted can be there or not.
                let can_be = &whole[done..whole.len().min(done + 2)];
                assert!(can_be.contains(&found), "{at} {seed}");
                crashes += usize::from(!is_through);
            }
            if is_through {
                break;
            }
        }
        assert!(crashes > steps.len());
    }

    /// The Owner's file with ways is made last, also after a restart.
    #[test]
    fn files_are_finished_in_the_order_in_which_they_were_begun() {
        let mut notes = Notes::default();
        for n in [5, 1, 3, 1] {
            notes.makes(&copy(n));
        }
        notes.makes_no_more(&copy(1));
        notes.makes(&copy(1));
        for saved in [notes.changes().unwrap(), &notes.encode()] {
            let restored = Notes::restore([saved]).unwrap();
            let order: Vec<&AccessFile> = restored.making().collect();
            assert_eq!(order, [5, 3, 1].map(copy).iter().collect::<Vec<_>>());
        }
    }
}
