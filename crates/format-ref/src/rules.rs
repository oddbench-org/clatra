//! Who has which role, worked out from a set of changes.
//!
//! Written from the specification, sentence by sentence, to check the core
//! against: "What counts", "Who has the root of a change", R1 to R4, and "What
//! the lowering did not know". Everything is a plain set that is searched from
//! one end to the other. That is slow and stays close to the text.
//!
//! There are no bytes and no keys here. A change comes in as what it says, and
//! whoever hands it over has checked its form and its signature.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
};

use crate::change_set::{ADMIN, Change, EDITOR, NOBODY, OWNER, VIEWER};

/// A person, a change or a header.
pub type Id = [u8; 32];

/// What a change says about one person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct About {
    pub role: u8,
    /// Hashes of the headers by this person that stay valid.
    pub files: Option<BTreeSet<Id>>,
    pub mark: u8,
}

/// What a change says, without keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Said {
    pub hash: Id,
    pub signer: Id,
    pub people: BTreeMap<Id, About>,
    pub known: BTreeSet<Id>,
    pub older: BTreeSet<Id>,
    /// Who has a wrapping in it.
    pub to: BTreeSet<Id>,
    /// Those of them whose wrapping does not open, or gives another root. Only
    /// they can see this.
    pub broken_for: BTreeSet<Id>,
    /// Whether `sealed` opens, for those who have the root.
    pub sealed_opens: bool,
}

impl Said {
    /// Without a secret nobody can tell what opens, so this says that all does.
    pub fn by(change: &Change) -> Said {
        let about = |entry: &crate::change_set::Entry| About {
            role: entry.role,
            files: (entry.files.as_ref()).map(|files| files.iter().copied().collect()),
            mark: entry.mark,
        };
        let body = &change.body;
        Said {
            hash: change.hash,
            signer: change.signer,
            people: (body.people.iter())
                .map(|entry| (entry.keys.id(), about(entry)))
                .collect(),
            known: body.known.iter().copied().collect(),
            older: body.root.older.iter().copied().collect(),
            to: body.root.wraps.iter().map(|wrap| wrap.id).collect(),
            broken_for: BTreeSet::new(),
            sealed_opens: true,
        }
    }

    /// A change knows the changes in `known` and those in `older`.
    fn knows(&self, change: &Id) -> bool {
        self.known.contains(change) || self.older.contains(change)
    }

    fn names(&self) -> impl Iterator<Item = &Id> {
        self.known.union(&self.older)
    }

    /// The role that it gives to this person, if it has an entry for them.
    fn gives(&self, who: &Id) -> Option<u8> {
        self.people.get(who).map(|about| about.role)
    }

    /// One change answers another one about a person if both have an entry for
    /// this person and it knows the other.
    fn answers(&self, other: &Said, who: &Id) -> bool {
        self.hash != other.hash
            && self.gives(who).is_some()
            && other.gives(who).is_some()
            && self.knows(&other.hash)
    }
}

/// What the rules need of the header of a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileSaid {
    pub hash: Id,
    pub signer: Id,
    pub root: Id,
}

/// The changes and files that have arrived, in any order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Arrived {
    pub owner: Id,
    pub changes: Vec<Said>,
    pub files: Vec<FileSaid>,
}

/// What the maker of a change wants.
#[derive(Clone, Debug)]
pub struct Wanted {
    pub hash: Id,
    pub signer: Id,
    /// The new role and the mark of each person. Nobody for a new root for all.
    pub people: BTreeMap<Id, (u8, u8)>,
    /// What the Owner takes back while lowering an Admin.
    pub taken_back: BTreeSet<Id>,
}

/// The change that a program makes which keeps to the rules (R3).
pub fn make(arrived: &Arrived, wanted: &Wanted) -> Said {
    let view = View::of(arrived);
    // "What the same change takes back does not count for this any more, though
    // it is still here."
    let probe = Probe::default();
    let mut without = Rules::new(arrived, &probe);
    (without.counting).retain(|change| !wanted.taken_back.contains(&change.hash));
    let people = wanted.people.iter().map(|(who, (role, mark))| {
        let files = (*role <= VIEWER).then(|| without.files_to_list(&arrived.files, who));
        let about = About {
            role: *role,
            files,
            mark: *mark,
        };
        (*who, about)
    });
    // "All kept changes that are here. In `older` are those whose roots its
    // maker can open", but not that of somebody who knew more.
    let knows: BTreeSet<_> = &view.kept - &wanted.taken_back;
    let nothing = BTreeSet::new();
    let mine = view.opens.get(&wanted.signer).unwrap_or(&nothing) - &view.knew_more;
    let mut change = Said {
        hash: wanted.hash,
        signer: wanted.signer,
        people: people.collect(),
        known: &knows - &mine,
        older: &knows & &mine,
        to: BTreeSet::new(),
        broken_for: BTreeSet::new(),
        sealed_opens: true,
    };
    // "Its own root goes to everybody who is a member with this change."
    let mut with_it = arrived.clone();
    with_it.changes.push(change.clone());
    let roles = View::of(&with_it).roles;
    change.to = (roles.into_iter())
        .filter(|(_, role)| *role >= VIEWER)
        .map(|(who, _)| who)
        .collect();
    change
}

/// Every question that the rules ask and that has two answers.
macro_rules! questions {
    ($($name:ident,)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub enum Question { $($name,)* }

        impl Question {
            pub const ALL: [Question; [$(Question::$name),*].len()] = [$(Question::$name),*];
        }
    };
}

questions! {
    // Step 4 of "Checks when reading".
    SignedByTheOwner,
    OwnerHasAnEntry,
    KnowsThatItsSignerIsAdmin,
    // "In force", and rules 2 and 3 of "What counts".
    AnsweredByAnother,
    OwnerSpokeAboutThem,
    OwnerSaysOnlyAdmin,
    GivesLessThanAdmin,
    AnotherGivesAdmin,
    LoweringKnowsTheChange,
    KnowsAnOfficeAfterwards,
    AnswersTheLoweringDirectly,
    AnswersTheLoweringByAnother,
    // Rule 4, and files.
    AdminIsTakenAsEditor,
    SomethingIsInForce,
    SignerIsEditor,
    GivesLessThanEditor,
    SomeListHolds,
    EveryListHasTheFile,
    // Kept, and R2.
    NamedByAChangeThatCounts,
    NamedByAFileThatCounts,
    NamesWhatIsNotHere,
    ByAFormerAdmin,
    FileNamesWhatIsNotHere,
    // Who has a root.
    MadeIt,
    HasAWrapping,
    NewerOneCounts,
    HasTheRootOfANewerOne,
    NewerOneIsByWhoKnewMore,
    // "Roots of somebody who knew more."
    KnowsWhatIsNotHere,
    // What a device can open.
    ItsWrappingOpens,
    OpenedOneIsKept,
    SealedOpens,
    // R1.
    RootIsOfAChangeThatCounts,
    CanOpenIt,
    IsByWhoKnewMore,
    AllMembersHaveIt,
    SomebodyElseHasIt,
    IsTheLowering,
    KnowsTheLowering,
    GivesRole0,
    IsTheRemoval,
    KnowsTheRemoval,
    KnowsMore,
    KnowsAsMany,
    HasTheSmallerHash,
    // R4.
    MayMakeARoot,
    ThereIsARootToWrite,
    RootIsOfAKeptChange,
    LackedOneIsByWhoKnewMore,
    AMemberLacksARoot,
    // Mark 1.
    OwnerAlwaysMarksThem,
    // "What goes into `files`."
    NamesWhatIsHere,
    InEveryListInForce,
    // "What the lowering did not know."
    IsAboutThemselves,
    AnsweredByTheSamePerson,
    AnsweredByOneThatCounts,
    IsAnAdminNow,
    RoleWouldBeTheSame,
    IsARemoval,
    InEveryListOfTheirs,
}

/// Remembers which answers were given, and can give a wrong one to a question,
/// so that a test can tell whether the vectors notice it.
#[derive(Debug, Default)]
pub struct Probe {
    wrong: Option<(Question, bool)>,
    given: RefCell<BTreeSet<(Question, bool)>>,
}

impl Probe {
    /// From now on `question` always has this `answer`.
    pub fn always(question: Question, answer: bool) -> Probe {
        Probe {
            wrong: Some((question, answer)),
            ..Probe::default()
        }
    }

    /// Every branch of the rules that was taken: a question with its answer.
    pub fn taken(self) -> BTreeSet<(Question, bool)> {
        self.given.into_inner()
    }

    fn ask(&self, question: Question, answer: bool) -> bool {
        self.given.borrow_mut().insert((question, answer));
        match self.wrong {
            Some((wrong, always)) if wrong == question => always,
            _ => answer,
        }
    }
}

/// Who names a change that is not here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NamedBy {
    pub changes: BTreeSet<Id>,
    pub files: BTreeSet<Id>,
}

/// What holds, calculated from everything that has arrived.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct View {
    /// The role of everybody who occurs in a change that is here or has signed a
    /// file. Whoever is not in it has role 0.
    pub roles: BTreeMap<Id, u8>,
    /// Who has mark 1.
    pub marked: BTreeSet<Id>,
    pub here: BTreeSet<Id>,
    /// The changes that count.
    pub counts: BTreeSet<Id>,
    /// The files that count.
    pub files: BTreeSet<Id>,
    pub kept: BTreeSet<Id>,
    /// What is missing in the sense of R2.
    pub missing: BTreeMap<Id, NamedBy>,
    /// Who has the root of each change that is here, as far as others can tell.
    pub holders: BTreeMap<Id, BTreeSet<Id>>,
    /// The changes that are here whose makers knew more than this device.
    pub knew_more: BTreeSet<Id>,
    /// The changes whose roots each person can open.
    pub opens: BTreeMap<Id, BTreeSet<Id>>,
    /// By R1, for each member who has one: the change whose root they use.
    pub root_to_write: BTreeMap<Id, Id>,
    /// Whose device has to make a new root for all, by R4. While something is
    /// missing this is what holds once the person has gone on.
    pub makes_a_root: BTreeSet<Id>,
    /// What people are asked about, by whose word it is and then by whom it is
    /// about.
    pub unheard: Vec<Unheard>,
}

/// What a former Admin, or one who is an Admin again, had decided about somebody
/// and what has no effect because a lowering does not know it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unheard {
    pub by: Id,
    pub who: Id,
    /// The role that this word gives them, and the one that they have now.
    pub role: u8,
    pub now: u8,
    /// The last word: more than one if none of them knows the others.
    pub changes: BTreeSet<Id>,
    /// Only for a removal, which is every lower role: the `files` of the change
    /// that confirms it. Of an Editor these are only headers that are here.
    pub files: Option<BTreeSet<Id>>,
}

impl View {
    pub fn of(arrived: &Arrived) -> View {
        View::with(arrived, &Probe::default())
    }

    pub fn with(arrived: &Arrived, probe: &Probe) -> View {
        Rules::new(arrived, probe).view(&arrived.files)
    }
}

struct Rules<'a> {
    owner: Id,
    probe: &'a Probe,
    here: Vec<&'a Said>,
    /// Those of the changes that are here which the Owner has signed.
    by_owner: Vec<&'a Said>,
    counting: Vec<&'a Said>,
}

impl<'a> Rules<'a> {
    fn new(arrived: &'a Arrived, probe: &'a Probe) -> Rules<'a> {
        let mut rules = Rules {
            owner: arrived.owner,
            probe,
            here: Vec::new(),
            by_owner: Vec::new(),
            counting: Vec::new(),
        };
        // "Repeated until no further change is here."
        while let Some(next) = (arrived.changes.iter())
            .find(|change| !rules.is_here(&change.hash) && rules.passes_step_4(change))
        {
            rules.here.push(next);
        }
        // The order in which they were found is one more order that must not
        // matter, but the one in which they arrived is easier to follow.
        rules.here = (arrived.changes.iter())
            .filter(|change| rules.is_here(&change.hash))
            .collect();
        let mut seen = BTreeSet::new();
        rules.here.retain(|change| seen.insert(change.hash));

        let here = rules.here.iter().copied();
        rules.by_owner = here.clone().filter(|c| c.signer == rules.owner).collect();
        rules.counting = here.filter(|change| rules.counts(change)).collect();
        rules
    }

    fn is_here(&self, change: &Id) -> bool {
        self.here.iter().any(|here| here.hash == *change)
    }

    /// The signer is the Owner, or the change knows a change of the Owner,
    /// itself here, that gives the signer role 3. The public keys are in an
    /// entry for the signer, in this change or in one that is here.
    fn passes_step_4(&self, change: &Said) -> bool {
        use Question::*;
        let signer = &change.signer;
        if self.probe.ask(SignedByTheOwner, *signer == self.owner) {
            let mut with_keys = self.here.iter().copied().chain([change]);
            let has_keys = with_keys.any(|change| change.gives(signer).is_some());
            return self.probe.ask(OwnerHasAnEntry, has_keys);
        }
        // The change that gives the role has an entry, and so the keys.
        let makes_admin = |c: &&Said| c.signer == self.owner && c.gives(signer) == Some(ADMIN);
        let mut offices = self.here.iter().copied().filter(makes_admin);
        let knows_one = offices.any(|office| change.knows(&office.hash));
        self.probe.ask(KnowsThatItsSignerIsAdmin, knows_one)
    }

    /// Within a set of changes, those about a person that no other one of the
    /// set answers are in force.
    fn in_force(&self, set: &[&'a Said], who: &Id) -> Vec<&'a Said> {
        let about = set.iter().filter(|change| change.gives(who).is_some());
        let not_answered = |change: &&&'a Said| {
            let answered = set.iter().any(|other| other.answers(change, who));
            !self.probe.ask(Question::AnsweredByAnother, answered)
        };
        about.filter(not_answered).copied().collect()
    }

    /// Rule 2: who has, among the changes of the Owner, at least one in force,
    /// and only such with role 3.
    fn is_admin(&self, who: &Id) -> bool {
        use Question::*;
        let words = self.in_force(&self.by_owner, who);
        let only_admin = words.iter().all(|word| word.gives(who) == Some(ADMIN));
        self.probe.ask(OwnerSpokeAboutThem, !words.is_empty())
            && self.probe.ask(OwnerSaysOnlyAdmin, only_admin)
    }

    /// Rule 2: the changes of the Owner that give a role below 3 to somebody to
    /// whom another change of the Owner gives role 3, whichever came first.
    fn lowerings_of(&self, who: &Id) -> Vec<&'a Said> {
        use Question::*;
        let is_lowering = |change: &&&'a Said| {
            let less = change.gives(who).is_some_and(|role| role < ADMIN);
            let mut others = self.by_owner.iter().filter(|o| o.hash != change.hash);
            let was_admin = others.any(|other| other.gives(who) == Some(ADMIN));
            self.probe.ask(GivesLessThanAdmin, less) && self.probe.ask(AnotherGivesAdmin, was_admin)
        };
        (self.by_owner.iter().filter(is_lowering).copied()).collect()
    }

    fn is_former_admin(&self, who: &Id) -> bool {
        !self.lowerings_of(who).is_empty() && !self.is_admin(who)
    }

    /// Rules 1 and 3.
    fn counts(&self, change: &Said) -> bool {
        use Question::*;
        change.signer == self.owner
            || self.lowerings_of(&change.signer).iter().all(|lowering| {
                (self.probe).ask(LoweringKnowsTheChange, lowering.knows(&change.hash))
                    || self.knows_an_office_after(change, lowering)
            })
    }

    /// This change knows a change of the Owner that gives the signer role 3 and
    /// answers the lowering, directly or by way of other changes of the Owner
    /// about the same person.
    fn knows_an_office_after(&self, change: &Said, lowering: &Said) -> bool {
        let who = &change.signer;
        let office = |c: &&&'a Said| c.gives(who) == Some(ADMIN) && change.knows(&c.hash);
        let mut offices = self.by_owner.iter().filter(office);
        let afterwards = offices.any(|office| self.comes_after(office, lowering, who));
        (self.probe).ask(Question::KnowsAnOfficeAfterwards, afterwards)
    }

    fn comes_after(&self, office: &Said, lowering: &Said, who: &Id) -> bool {
        use Question::*;
        if (self.probe).ask(AnswersTheLoweringDirectly, office.answers(lowering, who)) {
            return true;
        }
        // A set made by hand can go round in a circle, so nothing is looked at
        // twice.
        let answered_by = |from: &Said| -> Vec<&'a Said> {
            let all = self.by_owner.iter().copied();
            all.filter(|to| from.answers(to, who)).collect()
        };
        let mut others = answered_by(office);
        others.retain(|other| other.hash != lowering.hash);
        let mut looked_at = BTreeSet::new();
        let mut by_another = false;
        while let Some(other) = others.pop() {
            if looked_at.insert(other.hash) {
                by_another |= other.answers(lowering, who);
                others.extend(answered_by(other));
            }
        }
        self.probe.ask(AnswersTheLoweringByAnother, by_another)
    }

    /// Rules 2 and 4.
    fn role(&self, who: &Id) -> u8 {
        // Without a first change nothing is here, and not even the Owner has a
        // role.
        if self.here.is_empty() {
            return NOBODY;
        }
        if *who == self.owner {
            return OWNER;
        }
        if self.is_admin(who) {
            return ADMIN;
        }
        self.lowest_role(&self.counting, who)
    }

    /// Rule 4, if these were the changes that count.
    fn lowest_role(&self, counting: &[&'a Said], who: &Id) -> u8 {
        use Question::*;
        let words = self.in_force(counting, who);
        let given = words.iter().filter_map(|word| word.gives(who));
        let lowest = given
            .map(|role| {
                if self.probe.ask(AdminIsTakenAsEditor, role == ADMIN) {
                    EDITOR
                } else {
                    role
                }
            })
            .min();
        if self.probe.ask(SomethingIsInForce, lowest.is_some()) {
            lowest.unwrap_or(EDITOR)
        } else {
            NOBODY
        }
    }

    /// A file counts if its signer is at least an Editor now. Otherwise it
    /// counts only if there is a change in force, among those that count, that
    /// gives the signer a role below 2, and each of these has the file.
    fn file_counts(&self, file: &FileSaid) -> bool {
        use Question::*;
        let who = &file.signer;
        if self.probe.ask(SignerIsEditor, self.role(who) >= EDITOR) {
            return true;
        }
        let words = self.in_force(&self.counting, who);
        let less = |word: &&&'a Said| {
            let less = word.gives(who).is_some_and(|role| role < EDITOR);
            self.probe.ask(GivesLessThanEditor, less)
        };
        let lists: Vec<_> = (words.iter().filter(less))
            .filter_map(|word| word.people.get(who))
            .collect();
        let has_the_file = |about: &&About| {
            let list = about.files.as_ref();
            list.is_some_and(|list| list.contains(&file.hash))
        };
        let in_every_list = lists.iter().all(has_the_file);
        self.probe.ask(SomeListHolds, !lists.is_empty())
            && self.probe.ask(EveryListHasTheFile, in_every_list)
    }

    /// Who has the root of each change: who made it, who has a wrapping in it,
    /// and who has the root of a change that counts and has it in `older`. The
    /// `older` of the changes `left_out` are not looked at.
    fn holders(
        &self,
        people: &BTreeSet<Id>,
        left_out: Option<&BTreeSet<Id>>,
    ) -> BTreeMap<Id, BTreeSet<Id>> {
        use Question::*;
        let mut holders: BTreeMap<Id, BTreeSet<Id>> = BTreeMap::new();
        for change in &self.here {
            let direct = people.iter().filter(|who| {
                self.probe.ask(MadeIt, **who == change.signer)
                    || self.probe.ask(HasAWrapping, change.to.contains(*who))
            });
            holders.insert(change.hash, direct.copied().collect());
        }
        // Until nobody gets one more.
        loop {
            let before = holders.clone();
            for newer in &self.here {
                let counts = self.counting.iter().any(|c| c.hash == newer.hash);
                if newer.older.is_empty() || !self.probe.ask(NewerOneCounts, counts) {
                    continue;
                }
                if left_out.is_some_and(|left_out| {
                    let is_left_out = left_out.contains(&newer.hash);
                    self.probe.ask(NewerOneIsByWhoKnewMore, is_left_out)
                }) {
                    continue;
                }
                let with_it = |who: &&Id| {
                    let has_it = before[&newer.hash].contains(*who);
                    self.probe.ask(HasTheRootOfANewerOne, has_it)
                };
                for older in &newer.older {
                    if let Some(holders) = holders.get_mut(older) {
                        holders.extend(people.iter().filter(with_it));
                    }
                }
            }
            if holders == before {
                return holders;
            }
        }
    }

    /// "For reading a device uses every root that it can get from a kept change,
    /// not from others", and none whose change is not here. Whoever made a
    /// change needs a wrapping like everybody else.
    fn opens(&self, me: &Id, kept: &BTreeSet<Id>) -> BTreeSet<Id> {
        use Question::*;
        let with_wrapping = self.here.iter().filter(|change| {
            kept.contains(&change.hash)
                && change.to.contains(me)
                && (self.probe).ask(ItsWrappingOpens, !change.broken_for.contains(me))
        });
        let mut opens: BTreeSet<_> = with_wrapping.map(|change| change.hash).collect();
        loop {
            let before = opens.clone();
            for change in &self.here {
                if before.contains(&change.hash)
                    && !change.older.is_empty()
                    && (self.probe).ask(OpenedOneIsKept, kept.contains(&change.hash))
                    && self.probe.ask(SealedOpens, change.sealed_opens)
                {
                    opens.extend(change.older.iter().filter(|older| self.is_here(older)));
                }
            }
            if opens == before {
                return opens;
            }
        }
    }

    /// "What goes into `files`": every header by this person that is here, counts
    /// at this moment and names a change that is here. In addition, if this person
    /// is below Editor now, every hash that all changes in force with a list for
    /// them have in common. An Admin could have files listed that nobody has seen,
    /// and bring them out after the lowering.
    fn files_to_list(&self, files: &[FileSaid], who: &Id) -> BTreeSet<Id> {
        use Question::*;
        let headers = files.iter().filter(|file| {
            file.signer == *who
                && self.probe.ask(NamesWhatIsHere, self.is_here(&file.root))
                && self.file_counts(file)
        });
        let headers = headers.map(|file| file.hash);
        if self.role(who) >= EDITOR {
            return headers.collect();
        }
        let words = self.in_force(&self.counting, who);
        let lists: Vec<_> = (words.iter())
            .filter_map(|word| word.people[who].files.as_ref())
            .collect();
        let in_common = lists.iter().copied().flatten().filter(|file| {
            let in_all = lists.iter().all(|list| list.contains(*file));
            self.probe.ask(InEveryListInForce, in_all)
        });
        headers.chain(in_common.copied()).collect()
    }

    /// "What the lowering did not know." Whoever made a change that does not
    /// count has been lowered, and may be an Admin again.
    fn unheard(&self, files: &[FileSaid]) -> Vec<Unheard> {
        let without_effect = |change: &&&Said| !self.counting.iter().any(|c| c.hash == change.hash);
        let unheard: Vec<_> = (self.here.iter().filter(without_effect).copied()).collect();
        let signers: BTreeSet<Id> = unheard.iter().map(|change| change.signer).collect();
        let mut out = Vec::new();
        for by in &signers {
            let of_them: Vec<_> = (unheard.iter().filter(|c| c.signer == *by).copied()).collect();
            let about: BTreeSet<Id> = of_them
                .iter()
                .flat_map(|c| c.people.keys())
                .copied()
                .collect();
            // "What B gave to B is left out."
            let others = |who: &&Id| !self.probe.ask(Question::IsAboutThemselves, *who == by);
            for who in about.iter().filter(others) {
                out.extend(self.last_word(by, who, &of_them, files));
            }
        }
        out
    }

    /// "B's changes about them that do not count, and that neither another one
    /// by B nor one that counts answers, the lowest role."
    fn last_word(
        &self,
        by: &Id,
        who: &Id,
        unheard: &[&'a Said],
        files: &[FileSaid],
    ) -> Option<Unheard> {
        use Question::*;
        let is_left = |word: &&&Said| {
            let mut by_them = self.here.iter().filter(|c| c.signer == *by);
            let by_them = by_them.any(|c| c.answers(word, who));
            let by_one_that_counts = self.counting.iter().any(|c| c.answers(word, who));
            !self.probe.ask(AnsweredByTheSamePerson, by_them)
                && !self.probe.ask(AnsweredByOneThatCounts, by_one_that_counts)
        };
        let words = unheard.iter().filter(|c| c.gives(who).is_some());
        let words: Vec<_> = words.filter(is_left).collect();
        // "Nothing is asked if no such change is left, if the person is an Admin
        // now, or if they would have the same role if everything by B counted."
        let role = words.iter().filter_map(|word| word.gives(who)).min()?;
        let now = self.role(who);
        let with_theirs = [&self.counting, unheard].concat();
        if self.probe.ask(IsAnAdminNow, now >= ADMIN)
            || (self.probe).ask(
                RoleWouldBeTheSame,
                self.lowest_role(&with_theirs, who) == now,
            )
        {
            return None;
        }
        // "Those hashes that go into `files` for W now and that the lists in B's
        // last words about W have in common."
        let lists: Vec<_> = (words.iter())
            .filter_map(|word| word.people[who].files.as_ref())
            .collect();
        let stays = |file: &Id| {
            let in_theirs = lists.iter().all(|list| list.contains(file));
            self.probe.ask(InEveryListOfTheirs, in_theirs)
        };
        let files = || self.files_to_list(files, who).into_iter().filter(stays);
        Some(Unheard {
            by: *by,
            who: *who,
            role,
            now,
            changes: words.iter().map(|word| word.hash).collect(),
            files: (self.probe.ask(IsARemoval, role < now)).then(|| files().collect()),
        })
    }

    fn view(&self, files: &[FileSaid]) -> View {
        use Question::*;
        let people: BTreeSet<Id> = (self.here.iter())
            .flat_map(|change| {
                change
                    .people
                    .keys()
                    .chain(&change.to)
                    .chain([&change.signer])
            })
            .chain(files.iter().map(|file| &file.signer))
            .copied()
            .collect();
        let roles: BTreeMap<_, _> = people.iter().map(|who| (*who, self.role(who))).collect();
        let marked = |who: &&Id| {
            let words = self.in_force(&self.by_owner, who);
            let always = words.iter().all(|word| word.people[*who].mark == 1);
            !words.is_empty() && self.probe.ask(OwnerAlwaysMarksThem, always)
        };

        let counts: BTreeSet<_> = self.counting.iter().map(|change| change.hash).collect();
        let counting_files: Vec<_> = files.iter().filter(|f| self.file_counts(f)).collect();

        let named_by_change = |change: &Said| {
            let named = self.counting.iter().any(|c| c.knows(&change.hash));
            self.probe.ask(NamedByAChangeThatCounts, named)
        };
        let named_by_file = |change: &Said| {
            let named = counting_files.iter().any(|file| file.root == change.hash);
            self.probe.ask(NamedByAFileThatCounts, named)
        };
        let kept = self.here.iter().filter(|change| {
            counts.contains(&change.hash) || named_by_change(change) || named_by_file(change)
        });
        let kept: BTreeSet<_> = kept.map(|change| change.hash).collect();

        let mut missing: BTreeMap<Id, NamedBy> = BTreeMap::new();
        for change in &self.counting {
            for named in change.names() {
                if self.probe.ask(NamesWhatIsNotHere, !self.is_here(named))
                    && !(self.probe).ask(ByAFormerAdmin, self.is_former_admin(&change.signer))
                {
                    let named_by = missing.entry(*named).or_default();
                    named_by.changes.insert(change.hash);
                }
            }
        }
        for file in &counting_files {
            if (self.probe).ask(FileNamesWhatIsNotHere, !self.is_here(&file.root)) {
                let named_by = missing.entry(file.root).or_default();
                named_by.files.insert(file.hash);
            }
        }

        // "Whoever made a change that names one that is not here knew more than
        // this device", also if nobody misses that one.
        let knew_more = |change: &&&Said| {
            let not_here = change.names().any(|named| !self.is_here(named));
            self.probe.ask(KnowsWhatIsNotHere, not_here)
        };
        let knew_more: BTreeSet<_> = (self.here.iter().filter(knew_more))
            .map(|change| change.hash)
            .collect();
        let gives_role_0 = |change: &&&Said| {
            let gives = change.people.values().any(|about| about.role == NOBODY);
            self.probe.ask(GivesRole0, gives)
        };

        let holders = self.holders(&people, None);
        let opens = (people.iter())
            .map(|who| (*who, self.opens(who, &kept)))
            .collect();
        let roots = Roots {
            rules: self,
            lowerings: people.iter().flat_map(|p| self.lowerings_of(p)).collect(),
            removals: (self.counting.iter().filter(gives_role_0).copied()).collect(),
            members: (roles.iter())
                .filter(|(_, role)| **role >= VIEWER)
                .map(|(who, _)| *who)
                .collect(),
            counts: &counts,
            kept: &kept,
            holders: &holders,
            holders_by_equals: self.holders(&people, Some(&knew_more)),
            knew_more: &knew_more,
            opens: &opens,
        };
        let root_to_write: BTreeMap<_, _> = (roots.members.iter())
            .filter_map(|who| Some((*who, roots.to_write(who)?)))
            .collect();
        let makes_a_root = (people.iter())
            .filter(|who| roots.has_to_make_one(who, roles[*who], root_to_write.get(*who)))
            .copied()
            .collect();
        View {
            marked: people.iter().filter(marked).copied().collect(),
            here: self.here.iter().map(|change| change.hash).collect(),
            files: counting_files.iter().map(|file| file.hash).collect(),
            roles,
            missing,
            root_to_write,
            makes_a_root,
            unheard: self.unheard(files),
            counts,
            kept,
            holders,
            knew_more,
            opens,
        }
    }
}

/// R1 and R4.
struct Roots<'a> {
    rules: &'a Rules<'a>,
    /// Every lowering that is here, of whomever.
    lowerings: Vec<&'a Said>,
    /// Every change that counts and gives somebody role 0.
    removals: Vec<&'a Said>,
    members: BTreeSet<Id>,
    counts: &'a BTreeSet<Id>,
    kept: &'a BTreeSet<Id>,
    holders: &'a BTreeMap<Id, BTreeSet<Id>>,
    /// The same without the `older` of changes by those who knew more.
    holders_by_equals: BTreeMap<Id, BTreeSet<Id>>,
    knew_more: &'a BTreeSet<Id>,
    opens: &'a BTreeMap<Id, BTreeSet<Id>>,
}

impl Roots<'_> {
    /// R1: that of a change that counts, which this device can open, which
    /// exactly the members have, and which is, or knows, every lowering that is
    /// here and every change that counts and gives somebody role 0. Of several
    /// it is the one whose change knows most changes that are here, then the one
    /// with the smallest hash.
    fn to_write(&self, me: &Id) -> Option<Id> {
        use Question::*;
        let probe = self.rules.probe;
        let is_good = |change: &&&Said| {
            probe.ask(
                RootIsOfAChangeThatCounts,
                self.counts.contains(&change.hash),
            ) && self.right_people_have_it(&change.hash)
                && probe.ask(CanOpenIt, self.opens[me].contains(&change.hash))
                && self.lowerings.iter().all(|lowering| {
                    probe.ask(IsTheLowering, lowering.hash == change.hash)
                        || probe.ask(KnowsTheLowering, change.knows(&lowering.hash))
                })
                && self.removals.iter().all(|removal| {
                    probe.ask(IsTheRemoval, removal.hash == change.hash)
                        || probe.ask(KnowsTheRemoval, change.knows(&removal.hash))
                })
        };
        let knows = |change: &Said| (change.names().filter(|c| self.rules.is_here(c))).count();
        let best = self.rules.here.iter().filter(is_good).reduce(|best, next| {
            let (known, most) = (knows(next), knows(best));
            let is_better = probe.ask(KnowsMore, known > most)
                || (probe.ask(KnowsAsMany, known == most)
                    && probe.ask(HasTheSmallerHash, next.hash < best.hash));
            if is_better { next } else { best }
        });
        best.map(|change| change.hash)
    }

    /// The root of somebody who knew more "need not be one that exactly the
    /// members have". "Any other root is good if all members have it, and nobody
    /// else has it when `Who has the root of a change` is worked out without the
    /// `older` of such changes."
    fn right_people_have_it(&self, change: &Id) -> bool {
        use Question::*;
        let probe = self.rules.probe;
        let mut others = self.holders_by_equals[change].difference(&self.members);
        probe.ask(IsByWhoKnewMore, self.knew_more.contains(change))
            || probe.ask(
                AllMembersHaveIt,
                self.members.is_subset(&self.holders[change]),
            ) && !probe.ask(SomebodyElseHasIt, others.next().is_some())
    }

    /// R4: a device of an Admin, or one that has the Owner's keys, makes one
    /// when R1 finds no root, or when a member lacks the root of a kept change
    /// that this device can open. That of somebody who knew more is no reason.
    fn has_to_make_one(&self, me: &Id, role: u8, to_write: Option<&Id>) -> bool {
        use Question::*;
        let probe = self.rules.probe;
        let mut mine = (self.opens[me].iter())
            .filter(|change| probe.ask(RootIsOfAKeptChange, self.kept.contains(*change)));
        let is_lacking = mine.any(|change| {
            !self.members.is_subset(&self.holders[change])
                && !probe.ask(LackedOneIsByWhoKnewMore, self.knew_more.contains(change))
        });
        probe.ask(MayMakeARoot, role >= ADMIN)
            && (!probe.ask(ThereIsARootToWrite, to_write.is_some())
                || probe.ask(AMemberLacksARoot, is_lacking))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const O: u8 = 1;
    const A: u8 = 2;
    const B: u8 = 3;
    const E: u8 = 4;
    const V: u8 = 5;

    fn id(number: u8) -> Id {
        let mut id = [0; 32];
        id[31] = number;
        id
    }

    fn ids(numbers: &[u8]) -> BTreeSet<Id> {
        numbers.iter().map(|number| id(*number)).collect()
    }

    /// The change `hash` by `signer`, whose list of files is empty where it has
    /// to have one.
    fn change(hash: u8, signer: u8, people: &[(u8, u8)], older: &[u8], to: &[u8]) -> Said {
        let about = |role: u8| About {
            role,
            files: (role <= VIEWER).then(BTreeSet::new),
            mark: 0,
        };
        Said {
            hash: id(hash),
            signer: id(signer),
            people: (people.iter())
                .map(|(who, role)| (id(*who), about(*role)))
                .collect(),
            known: BTreeSet::new(),
            older: ids(older),
            to: ids(to),
            broken_for: BTreeSet::new(),
            sealed_opens: true,
        }
    }

    fn with_files(mut change: Said, who: u8, files: &[u8]) -> Said {
        change.people.get_mut(&id(who)).unwrap().files = Some(ids(files));
        change
    }

    fn file(hash: u8, signer: u8, root: u8) -> FileSaid {
        FileSaid {
            hash: id(hash),
            signer: id(signer),
            root: id(root),
        }
    }

    /// The Owner, the Admins A and B, the Editor E and the Viewer V.
    fn first() -> Said {
        let people = [(O, 4), (A, 3), (B, 3), (E, 2), (V, 1)];
        change(10, O, &people, &[], &[O, A, B, E, V])
    }

    fn view(changes: &[Said], files: &[FileSaid]) -> View {
        let mut arrived = Arrived {
            owner: id(O),
            changes: changes.to_vec(),
            files: files.to_vec(),
        };
        let view = View::of(&arrived);
        arrived.changes.reverse();
        arrived.changes.extend(changes.to_vec());
        arrived.files.reverse();
        assert_eq!(View::of(&arrived), view, "another order, and all twice");
        view
    }

    fn roles(view: &View, people: &[u8]) -> Vec<u8> {
        people.iter().map(|who| view.roles[&id(*who)]).collect()
    }

    #[test]
    fn the_first_change() {
        let view = view(&[first()], &[file(50, E, 10), file(51, V, 10)]);
        assert_eq!(roles(&view, &[O, A, B, E, V]), [4, 3, 3, 2, 1]);
        assert_eq!(view.files, ids(&[50]));
        assert_eq!(view.holders[&id(10)], ids(&[O, A, B, E, V]));
        assert_eq!(view.root_to_write.len(), 5);
        assert!(view.root_to_write.values().all(|root| *root == id(10)));
        assert!(view.makes_a_root.is_empty() && view.missing.is_empty());
    }

    #[test]
    fn without_a_first_change_nothing_is_here() {
        let adding = change(11, A, &[(6, 2)], &[10], &[]);
        let nothing = view(std::slice::from_ref(&adding), &[]);
        assert!(nothing.here.is_empty() && nothing.roles.is_empty());
        // By the Owner, but without the keys of the Owner.
        let by_owner = change(12, O, &[(A, 3)], &[], &[]);
        let nothing = view(&[by_owner, adding], &[file(50, O, 12)]);
        assert!(nothing.here.is_empty() && nothing.files.is_empty());
        assert_eq!(roles(&nothing, &[O]), [0]);
    }

    #[test]
    fn who_may_sign_a_change() {
        let by_editor = change(11, E, &[(V, 2)], &[10], &[]);
        let knows_nothing = change(12, A, &[(V, 2)], &[], &[]);
        // The change that made C an Admin is found only after a later one.
        let c_is_admin = change(14, O, &[(6, 3)], &[10], &[]);
        let by_c = change(13, 6, &[(V, 0)], &[14], &[]);
        let view = view(&[by_editor, knows_nothing, by_c, c_is_admin, first()], &[]);
        assert_eq!(view.here, ids(&[10, 13, 14]));
        assert_eq!(roles(&view, &[V]), [0]);
    }

    #[test]
    fn at_the_same_time_the_lower_role_holds() {
        let up = change(11, A, &[(V, 2)], &[10], &[]);
        let down = change(12, B, &[(V, 0)], &[10], &[]);
        let both = [first(), up.clone(), down.clone()];
        assert_eq!(roles(&view(&both, &[]), &[V]), [0]);
        // Whoever knows both and speaks again is heard.
        let again = change(13, A, &[(V, 2)], &[10, 11, 12], &[]);
        let [first, up, down] = both;
        assert_eq!(roles(&view(&[first, up, down, again], &[]), &[V]), [2]);
    }

    #[test]
    fn an_admin_says_nothing_about_an_admin() {
        let removing = change(11, A, &[(B, 0), (O, 0)], &[10], &[]);
        assert_eq!(roles(&view(&[first(), removing], &[]), &[O, B]), [4, 3]);
    }

    /// A removed E, then was lowered. What the lowering knew stays.
    #[test]
    fn a_lowering_ends_what_it_does_not_know() {
        let known = change(11, A, &[(E, 0)], &[10], &[]);
        let unknown = change(12, A, &[(V, 0)], &[10, 11], &[]);
        let lowering = change(13, O, &[(A, 2)], &[10, 11], &[]);
        let view = view(&[first(), known, unknown, lowering], &[]);
        assert_eq!(view.counts, ids(&[10, 11, 13]));
        assert_eq!(roles(&view, &[A, E, V]), [2, 0, 1]);
        assert_eq!(view.kept, view.counts);
    }

    #[test]
    fn an_office_after_the_lowering() {
        let lowering = change(11, O, &[(A, 0)], &[10], &[]);
        let again = change(12, O, &[(A, 3)], &[10, 11], &[]);
        // Knows only that A is an Admin again.
        let removing = change(13, A, &[(E, 0)], &[12], &[]);
        // Knows only the office before the lowering.
        let before = change(14, A, &[(V, 0)], &[10], &[]);
        let changes = [first(), lowering, again, removing, before];
        let view_of_all = view(&changes, &[]);
        assert_eq!(view_of_all.counts, ids(&[10, 11, 12, 13]));
        assert_eq!(roles(&view_of_all, &[A, E, V]), [3, 0, 1]);

        // By way of another change of the Owner about A.
        let [first, lowering, ..] = changes;
        let between = change(15, O, &[(A, 1)], &[11], &[]);
        let again = change(16, O, &[(A, 3)], &[15], &[]);
        let removing = change(17, A, &[(E, 0)], &[16], &[]);
        let view = view(&[first, lowering, between, again, removing], &[]);
        assert!(view.counts.contains(&id(17)));
    }

    /// Two changes of the Owner at the same time: the lower one wins, and it is
    /// a lowering though nothing came before it.
    #[test]
    fn a_lowering_at_the_same_time() {
        let up = change(11, O, &[(V, 3)], &[10], &[]);
        let down = change(12, O, &[(V, 0)], &[10], &[]);
        let by_v = change(13, V, &[(E, 0)], &[11], &[]);
        let view = view(&[first(), up, down, by_v], &[]);
        assert_eq!(roles(&view, &[V, E]), [0, 2]);
        assert_eq!(view.counts, ids(&[10, 11, 12]));
    }

    #[test]
    fn role_3_is_taken_as_2_for_whoever_is_no_admin() {
        let up = change(11, O, &[(6, 3)], &[10], &[]);
        let down = change(12, O, &[(6, 1)], &[10], &[]);
        // An Admin answers only the lower one. C is still no Admin.
        let answer = change(13, A, &[(6, 2)], &[10, 12], &[]);
        let view = view(&[first(), up, down, answer], &[]);
        assert_eq!(roles(&view, &[6]), [2]);
    }

    #[test]
    fn files_of_somebody_removed() {
        let files = [file(50, E, 10), file(51, E, 10), file(52, E, 10)];
        let one = with_files(change(11, A, &[(E, 0)], &[10], &[]), E, &[50, 51]);
        let two = with_files(change(12, B, &[(E, 1)], &[10], &[]), E, &[51, 52]);
        let only_one = view(&[first(), one.clone()], &files);
        assert_eq!(only_one.files, ids(&[50, 51]));
        // Each of those in force has to have it.
        let both = view(&[first(), one, two], &files);
        assert_eq!(both.files, ids(&[51]));
        // Nobody has ever said anything about this one.
        assert!(view(&[first()], &[file(53, 9, 10)]).files.is_empty());
    }

    #[test]
    fn kept_and_missing() {
        let ghost = 99;
        let lowering = change(11, O, &[(A, 0)], &[10], &[]);
        let late = change(12, A, &[(V, 0)], &[10, ghost], &[]);
        // B knew the late one, so it is kept though it does not count. What it
        // names itself does not matter.
        let by_b = change(13, B, &[], &[10, 12], &[]);
        let changes = [first(), lowering.clone(), late.clone(), by_b];
        let view_of_all = view(&changes, &[]);
        assert_eq!(view_of_all.kept, ids(&[10, 11, 12, 13]));
        assert_eq!(view_of_all.counts, ids(&[10, 11, 13]));
        assert!(view_of_all.missing.is_empty());
        // A file keeps it too, if it counts.
        for (signer, kept) in [(E, true), (V, false)] {
            let changes = [first(), lowering.clone(), late.clone()];
            let view = view(&changes, &[file(50, signer, 12), file(51, signer, ghost)]);
            assert_eq!(view.kept.contains(&id(12)), kept);
            assert_eq!(view.missing.contains_key(&id(ghost)), kept);
        }
        // Without the lowering the change counts, and what it names is missing.
        let view = view(&[first(), late], &[]);
        assert_eq!(view.missing[&id(ghost)].changes, ids(&[12]));
    }

    /// The lowering knew the change, so it counts. What it names is nobody's
    /// question any more.
    #[test]
    fn a_former_admin_misses_nothing() {
        let naming = change(11, A, &[], &[10, 99], &[]);
        let lowering = change(12, O, &[(A, 2)], &[10, 11], &[]);
        let view = view(&[first(), naming, lowering], &[]);
        assert!(view.counts.contains(&id(11)) && view.missing.is_empty());
    }

    #[test]
    fn roots_go_on_to_whoever_has_a_newer_one() {
        let adding = change(11, A, &[(6, 2)], &[10], &[O, A, B, E, V, 6]);
        let mut knowing = change(12, B, &[], &[11], &[O, A, E, V, 6]);
        knowing.known = ids(&[10]);
        let changes = [first(), adding, knowing];
        let with_all = view(&changes, &[]);
        for root in [10, 11, 12] {
            assert_eq!(with_all.holders[&id(root)], ids(&[O, A, B, E, V, 6]));
        }
        // The newest one knows two, the one before knows one.
        assert_eq!(with_all.root_to_write[&id(6)], id(12));

        // A root in a change that does not count goes nowhere.
        let lowering = change(13, O, &[(A, 2)], &[10], &[O, A, B, E, V]);
        let [first, adding, _] = changes;
        let lowered = view(&[first, adding, lowering], &[]);
        assert_eq!(lowered.holders[&id(10)], ids(&[O, A, B, E, V]));
        assert_eq!(lowered.roles.get(&id(6)), Some(&0));
        assert_eq!(lowered.root_to_write[&id(E)], id(13));
    }

    #[test]
    fn whose_device_makes_a_root() {
        // E is gone and still has the only root.
        let removing = change(11, A, &[(E, 0)], &[], &[O, A, B, E, V]);
        let removing = Said {
            known: ids(&[10]),
            ..removing
        };
        let none = view(&[first(), removing], &[]);
        assert!(none.root_to_write.is_empty());
        assert_eq!(none.makes_a_root, ids(&[O, A, B]));

        // There is one to write under, but V lacks another that the rest has.
        let other = change(12, A, &[], &[10], &[O, A, B, E]);
        let lacking = view(&[first(), other], &[]);
        assert_eq!(lacking.root_to_write[&id(V)], id(10));
        assert_eq!(lacking.makes_a_root, ids(&[O, A, B]));
    }

    /// Others see who should have a root, only a device sees what opens.
    #[test]
    fn what_a_device_can_open() {
        let all = [O, A, B, E, V];
        let mut newer = change(11, A, &[], &[10], &[O, B, E, V]);
        newer.broken_for = ids(&[E]);
        let mut newest = change(12, B, &[], &[11], &all);
        newest.known = ids(&[10]);
        newest.sealed_opens = false;
        let of_two = view(&[first(), newer.clone()], &[]);
        assert_eq!(of_two.holders[&id(11)], ids(&all));
        // A made it and has no wrapping, that for E is broken.
        for (who, root) in [(O, 11), (B, 11), (V, 11), (A, 10), (E, 10)] {
            assert_eq!(of_two.root_to_write[&id(who)], id(root));
        }
        assert_eq!(of_two.opens[&id(V)], ids(&[10, 11]));
        assert_eq!(of_two.opens[&id(E)], ids(&[10]));
        // Now both have the newest, but not what is sealed in it.
        let of_three = view(&[first(), newer, newest], &[]);
        assert_eq!(of_three.opens[&id(E)], ids(&[10, 12]));
        assert_eq!(of_three.opens[&id(V)], ids(&[10, 11, 12]));
    }

    /// The root of a change that is not kept can be in a kept one. A device
    /// has it then, but it is no reason to make a new one, and leads nowhere.
    #[test]
    fn a_root_that_came_by_a_kept_change() {
        let (all, some) = ([O, A, B, E, V], [O, B, E, V]);
        let lost = change(11, O, &[], &[10], &all);
        let lowering = change(12, O, &[(A, 0)], &[10, 11], &some);
        let late = change(13, A, &[], &[10], &some);
        let later = change(14, A, &[], &[10, 13], &some);
        let by_b = change(15, B, &[], &[10, 11, 12, 14], &some);
        let view = view(&[first(), lost, lowering, late, later, by_b], &[]);
        assert_eq!(view.kept, ids(&[10, 11, 12, 14, 15]));
        assert_eq!(view.opens[&id(E)], ids(&[10, 11, 12, 13, 14, 15]));
        assert_eq!(view.opens[&id(A)], ids(&[10, 11]));
    }

    #[test]
    fn a_change_by_the_rules() {
        let wanted = |hash, signer, people: &[(u8, u8)], taken_back: &[u8]| Wanted {
            hash: id(hash),
            signer: id(signer),
            people: (people.iter())
                .map(|(who, role)| (id(*who), (*role, 0)))
                .collect(),
            taken_back: ids(taken_back),
        };
        let one = with_files(change(11, A, &[(E, 1)], &[10], &[O, A, B, V]), E, &[50, 51]);
        // 51 has not arrived here, 52 is not in the list, 53 names what is not
        // here.
        let files = [file(50, E, 10), file(52, E, 10), file(53, B, 99)];
        let arrived = Arrived {
            owner: id(O),
            changes: vec![first(), one],
            files: files.to_vec(),
        };
        let made = make(&arrived, &wanted(12, E, &[(E, 0)], &[]));
        assert_eq!(made.people[&id(E)].files, Some(ids(&[50, 51])));
        assert_eq!((made.known, made.older), (ids(&[11]), ids(&[10])));
        let made = make(&arrived, &wanted(12, O, &[(B, 0), (6, 2)], &[]));
        assert_eq!(made.people[&id(B)].files, Some(ids(&[])));
        assert_eq!(made.older, ids(&[10, 11]));
        assert_eq!(made.to, ids(&[O, A, E, V, 6]));
        // E is an Editor again, because the lowering does not know the change.
        let made = make(&arrived, &wanted(12, O, &[(A, 2)], &[11]));
        assert_eq!(made.older, ids(&[10]));
        assert_eq!(made.to, ids(&[O, A, B, E, V]));
    }

    /// B had made the Admin A a Viewer, without effect, and had listed 99, which
    /// nobody has seen.
    #[test]
    fn an_admin_who_is_lowered_brings_nothing_out() {
        let all = [O, A, B, E, V];
        let lowered = |arrived: &Arrived, who: u8, role: u8| {
            let wanted = Wanted {
                hash: id(20),
                signer: id(O),
                people: BTreeMap::from([(id(who), (role, 0))]),
                taken_back: BTreeSet::new(),
            };
            make(arrived, &wanted).people[&id(who)].files.clone()
        };
        let listing = with_files(change(11, B, &[(A, 1)], &[10], &all), A, &[50, 99]);
        let mut arrived = Arrived {
            owner: id(O),
            changes: vec![first(), listing],
            files: vec![file(50, A, 10), file(51, A, 10)],
        };
        for role in [NOBODY, VIEWER] {
            assert_eq!(lowered(&arrived, A, role), Some(ids(&[50, 51])));
        }
        // As a Viewer A keeps what is listed, also what has not arrived.
        let again = with_files(change(12, O, &[(A, 1)], &[10, 11], &all), A, &[50, 98]);
        arrived.changes.push(again);
        assert_eq!(lowered(&arrived, A, NOBODY), Some(ids(&[50, 98])));
    }

    /// The second removal keeps what all lists in force have in common.
    #[test]
    fn a_second_removal_loses_no_file() {
        let all = [O, A, B, E, V];
        let one = with_files(change(11, A, &[(E, 1)], &[10], &all), E, &[50, 51, 99]);
        let other = with_files(change(12, B, &[(E, 0)], &[10], &all), E, &[50, 98, 99]);
        let wanted = Wanted {
            hash: id(13),
            signer: id(A),
            people: BTreeMap::from([(id(E), (NOBODY, 0))]),
            taken_back: BTreeSet::new(),
        };
        let listed = |changes: &[&Said]| {
            let arrived = Arrived {
                owner: id(O),
                changes: changes.iter().map(|change| (*change).clone()).collect(),
                files: vec![file(50, E, 10), file(51, E, 10), file(52, E, 10)],
            };
            make(&arrived, &wanted).people[&id(E)].files.clone()
        };
        assert_eq!(listed(&[&first()]), Some(ids(&[50, 51, 52])));
        assert_eq!(listed(&[&first(), &one]), Some(ids(&[50, 51, 99])));
        assert_eq!(listed(&[&first(), &one, &other]), Some(ids(&[50, 99])));
    }

    /// Only one of the changes by A is taken back.
    #[test]
    fn a_list_without_what_is_taken_back() {
        let all = [O, A, B, E, V];
        let viewer = with_files(change(11, A, &[(E, 1)], &[10], &all), E, &[50, 98]);
        let removed = with_files(change(12, A, &[(E, 0)], &[10, 11], &all), E, &[50]);
        let arrived = Arrived {
            owner: id(O),
            changes: vec![first(), viewer, removed],
            files: vec![file(50, E, 10), file(51, E, 12), file(52, E, 97)],
        };
        let listed = |taken_back: &[u8]| {
            let wanted = Wanted {
                hash: id(13),
                signer: id(O),
                people: BTreeMap::from([(id(A), (EDITOR, 0)), (id(E), (NOBODY, 0))]),
                taken_back: ids(taken_back),
            };
            let made = make(&arrived, &wanted);
            assert!(!made.to.contains(&id(E)));
            made.people[&id(E)].files.clone()
        };
        assert_eq!(listed(&[]), Some(ids(&[50])));
        assert_eq!(listed(&[12]), Some(ids(&[50, 98])));
        assert_eq!(listed(&[11, 12]), Some(ids(&[50, 51])));
    }

    /// Of two that know as many, that with the smaller hash. One that does not
    /// know a lowering is out, however much it knows.
    #[test]
    fn which_root_to_write_under() {
        let all = [O, A, B, E, V];
        let one = change(12, A, &[], &[10], &all);
        let two = change(11, B, &[], &[10], &all);
        let tie = view(&[first(), one.clone(), two.clone()], &[]);
        assert_eq!(tie.root_to_write[&id(E)], id(11));
        let more = change(13, B, &[], &[10, 11, 12], &all);
        let lowering = change(14, O, &[(A, 2)], &[10, 12], &all);
        let view = view(&[first(), one, two, more, lowering], &[]);
        assert_eq!(view.root_to_write[&id(E)], id(14));
    }

    #[test]
    fn who_is_marked() {
        let marks = |mut change: Said, who: u8| {
            change.people.get_mut(&id(who)).unwrap().mark = 1;
            change
        };
        let first = marks(first(), E);
        // An Admin takes no mark away, the Owner does.
        let by_admin = change(11, A, &[(E, 0)], &[10], &[]);
        let view_of_two = view(&[first.clone(), by_admin.clone()], &[]);
        assert_eq!(view_of_two.marked, ids(&[E]));
        let moving = marks(change(12, O, &[(E, 2), (A, 3)], &[10], &[]), A);
        let moved = view(&[first.clone(), by_admin, moving.clone()], &[]);
        assert_eq!(moved.marked, ids(&[A]));
        // Two changes at the same time have to agree.
        let staying = change(13, O, &[(E, 2)], &[10], &[]);
        let staying = marks(staying, E);
        assert_eq!(view(&[first, moving, staying], &[]).marked, ids(&[A]));
    }

    /// The Owner has removed E and nobody who made the first change here knows of
    /// it: `ghost` is that removal, which is not here.
    #[test]
    fn a_device_that_goes_on_without_a_removal() {
        let (all, others, ghost) = ([O, A, B, E, V], [O, A, B, V], 99);
        let knows_more = Said {
            known: ids(&[ghost]),
            ..change(11, B, &[], &[10], &others)
        };
        let gone_on = view(&[first(), knows_more.clone()], &[]);
        assert_eq!(gone_on.knew_more, ids(&[11]));
        // E does not have that root, and it is the one to write under. Nobody
        // corrects it.
        for who in [O, A, B, V] {
            assert_eq!(gone_on.root_to_write[&id(who)], id(11));
        }
        assert_eq!(gone_on.root_to_write[&id(E)], id(10));
        assert!(gone_on.makes_a_root.is_empty());

        // What A makes now goes to E too, but does not hand on that root.
        let arrived = Arrived {
            owner: id(O),
            changes: vec![first(), knows_more.clone()],
            files: Vec::new(),
        };
        let wanted = Wanted {
            hash: id(12),
            signer: id(A),
            people: BTreeMap::new(),
            taken_back: BTreeSet::new(),
        };
        let next = make(&arrived, &wanted);
        assert_eq!((&next.known, &next.older), (&ids(&[11]), &ids(&[10])));
        assert_eq!(next.to, ids(&all));
        let after = view(&[first(), knows_more.clone(), next.clone()], &[]);
        assert_eq!(after.root_to_write[&id(E)], id(12));
        assert_eq!(after.holders[&id(11)], ids(&others));

        // Once the removal is here, nobody knew more and E is out.
        let removal = change(ghost, O, &[(E, 0)], &[10], &others);
        let complete = view(&[first(), removal, knows_more, next], &[]);
        assert!(complete.knew_more.is_empty());
        assert_eq!(complete.root_to_write[&id(A)], id(11));
        assert!(!complete.root_to_write.contains_key(&id(E)));
    }

    /// It is enough that something named is not here. What only a former Admin
    /// names is not missing, but it can be a removal all the same.
    #[test]
    fn who_knew_more_whatever_counts_and_is_missing() {
        let ghost = 99;
        let naming = Said {
            known: ids(&[ghost]),
            ..change(11, A, &[], &[10], &[O, A, B, E, V])
        };
        let not_known = change(12, O, &[(A, 2)], &[10], &[O, A, B, E, V]);
        let known = change(12, O, &[(A, 2)], &[10, 11], &[O, A, B, E, V]);
        let without = view(&[first(), naming.clone(), not_known], &[]);
        assert!(without.missing.is_empty() && !without.counts.contains(&id(11)));
        assert_eq!(without.knew_more, ids(&[11]));
        let with = view(&[first(), naming.clone(), known.clone()], &[]);
        assert!(with.missing.is_empty() && with.counts.contains(&id(11)));
        assert_eq!(with.knew_more, ids(&[11]));
        let with = view(&[first(), naming, known], &[file(50, E, ghost)]);
        assert!(with.missing.contains_key(&id(ghost)));
        assert_eq!(with.knew_more, ids(&[11]));
    }

    /// Others may have what a change that knew more handed on, but not what
    /// anybody else did.
    #[test]
    fn who_else_may_have_a_root() {
        let (all, others, ghost) = ([O, A, B, E, V], [O, A, B, V], 99);
        let removal = change(11, O, &[(E, 0)], &[10], &others);
        // B does not know that E is gone.
        let handing = |known: &[u8]| Said {
            known: ids(known),
            ..change(12, B, &[], &[10, 11], &all)
        };
        let by_equal = view(&[first(), removal.clone(), handing(&[])], &[]);
        assert!(by_equal.root_to_write.is_empty());
        assert_eq!(by_equal.makes_a_root, ids(&[O, A, B]));
        let knew_more = view(&[first(), removal, handing(&[ghost])], &[]);
        assert!(knew_more.holders[&id(11)].contains(&id(E)));
        assert_eq!(knew_more.root_to_write[&id(V)], id(12));
        assert!(knew_more.makes_a_root.is_empty());
    }

    /// A removal by an Admin counts for the root like a lowering.
    #[test]
    fn a_root_that_does_not_know_a_removal() {
        let (all, others) = ([O, A, B, E, V], [O, A, B, V]);
        let removal = change(11, A, &[(E, 0)], &[10], &others);
        // It knows most, and by chance only members have it.
        let more = [
            change(12, B, &[], &[10], &others),
            change(13, B, &[], &[10, 12], &others),
        ];
        let [one, two] = more;
        let view = view(&[first(), removal, one, two], &[]);
        assert_eq!(view.root_to_write[&id(V)], id(11));
        assert_eq!(view.holders[&id(10)], ids(&all));
    }

    /// No hash can be in the file that it is made of, but a set by hand can
    /// have it.
    #[test]
    fn a_circle_ends() {
        let lowering = change(11, O, &[(A, 0)], &[12], &[]);
        let again = change(12, O, &[(A, 3)], &[13], &[]);
        let between = change(13, O, &[(A, 3)], &[12, 13], &[]);
        let by_a = change(14, A, &[(E, 0)], &[13, 14], &[]);
        let view = view(&[first(), lowering, again, between, by_a], &[]);
        assert!(!view.counts.contains(&id(14)));
    }
}
