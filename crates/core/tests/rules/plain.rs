//! The text of the format with nothing but sets and loops.

use std::collections::BTreeSet;

use clatra_core::people::{FileRef, HashList, Id, Knowledge, Role, View};

use super::{Given, PHANTOM, STORAGE, person, view};
use Role::{Admin, Editor, Nobody, Owner};

struct Plain<'a> {
    here: Vec<&'a Given>,
    counting: Vec<&'a Given>,
    files: &'a [FileRef],
    everybody: BTreeSet<Id>,
}

/// Somebody is asked about this.
#[derive(Debug, PartialEq)]
pub struct Asked {
    pub admin: Id,
    pub who: Id,
    pub wanted: Role,
    pub now: Role,
    pub changes: Vec<Id>,
    pub ended_by: Vec<Id>,
    /// Of the change that confirms a removal.
    pub files: Option<HashList>,
}

impl Asked {
    pub fn all_in(view: &View, files: &[FileRef]) -> Vec<Asked> {
        let unheard = view.unheard().iter().map(|one| Asked {
            admin: one.admin,
            who: one.who,
            wanted: one.wanted,
            now: one.now,
            changes: one.changes.clone(),
            ended_by: one.ended_by.clone(),
            files: view.files_that_stay_by(one, files),
        });
        unheard.collect()
    }
}

fn is_owner(who: &Id) -> bool {
    who.starts_with(&STORAGE)
}

/// "Within a set of changes, those about a person that no other one of the set
/// answers are in force."
fn in_force<'a>(set: &[&'a Given], who: &Id) -> Vec<&'a Given> {
    let about: Vec<_> = set.iter().filter(|one| one.about(who).is_some()).collect();
    let is_answered = |one: &Given| {
        let mut others = about.iter().filter(|other| other.hash != one.hash);
        others.any(|other| other.knows(one))
    };
    let in_force = about.iter().filter(|one| !is_answered(one));
    in_force.map(|one| **one).collect()
}

/// "The lowest role given by those changes about them that are in force among
/// all that count, where a role 3 is taken as 2; without such a change, 0."
fn lowest(in_force: &[&Given], who: &Id) -> Role {
    let roles = in_force.iter().filter_map(|one| one.role_of(who));
    let roles = roles.map(|role| if role == Admin { Editor } else { role });
    roles.min().unwrap_or(Nobody)
}

impl<'a> Plain<'a> {
    fn new(changes: &'a [Given], files: &'a [FileRef]) -> Option<Plain<'a>> {
        // Step 4 of "Checks when reading", "repeated until no further change
        // is here".
        let mut here: Vec<&Given> = Vec::new();
        loop {
            let next = changes.iter().find(|one| {
                let by_the_owner = is_owner(&one.signer);
                let made_admin = here.iter().any(|other| {
                    is_owner(&other.signer)
                        && other.role_of(&one.signer) == Some(Admin)
                        && one.knows(other)
                });
                let has_keys = one.about(&one.signer).is_some()
                    || here.iter().any(|other| other.about(&one.signer).is_some());
                let is_new = here.iter().all(|other| other.hash != one.hash);
                is_new && (by_the_owner || made_admin) && has_keys
            });
            let Some(next) = next else { break };
            here.push(next);
        }
        if here.is_empty() {
            return None;
        }
        let entries = here.iter().flat_map(|one| &one.people);
        let everybody = entries.map(|about| about.who).collect();
        let mut plain = Plain {
            here,
            counting: Vec::new(),
            files,
            everybody,
        };
        let here = plain.here.iter().copied();
        plain.counting = here.filter(|one| plain.is_counting(one)).collect();
        Some(plain)
    }

    fn by_owner(&self) -> Vec<&'a Given> {
        let here = self.here.iter().copied();
        here.filter(|one| is_owner(&one.signer)).collect()
    }

    /// "A change of the Owner that gives a role below 3 to somebody to whom
    /// another change of the Owner gives role 3, whichever came first."
    fn lowerings(&self, who: &Id) -> Vec<&'a Given> {
        let by_owner = self.by_owner();
        let raised = |one: &&Given| one.role_of(who) == Some(Admin);
        let lowered = |one: &&Given| one.role_of(who).is_some_and(|role| role < Admin);
        if by_owner.iter().any(raised) {
            by_owner.into_iter().filter(lowered).collect()
        } else {
            Vec::new()
        }
    }

    fn is_admin(&self, who: &Id) -> bool {
        let in_force = in_force(&self.by_owner(), who);
        !in_force.is_empty() && in_force.iter().all(|one| one.role_of(who) == Some(Admin))
    }

    fn is_former(&self, who: &Id) -> bool {
        !self.lowerings(who).is_empty() && !self.is_admin(who)
    }

    /// Whether `one` answers `other`, "directly or by way of other changes of
    /// the Owner about the same person".
    fn answers(&self, one: &Given, other: &Given, who: &Id) -> bool {
        let mut reached = vec![one];
        let mut next = 0;
        while let Some(at) = reached.get(next).copied() {
            if at.knows(other) {
                return true;
            }
            for by_way in self.by_owner() {
                let is_new = reached.iter().all(|one| one.hash != by_way.hash);
                if is_new && by_way.about(who).is_some() && at.knows(by_way) {
                    reached.push(by_way);
                }
            }
            next += 1;
        }
        false
    }

    fn is_counting(&self, one: &Given) -> bool {
        is_owner(&one.signer) || self.lowerings_before(one).is_empty()
    }

    /// The lowerings of its signer that it does not survive.
    fn lowerings_before(&self, one: &Given) -> Vec<&'a Given> {
        let signer = &one.signer;
        let mut lowerings = self.lowerings(signer);
        lowerings.retain(|lowering| {
            !lowering.knows(one)
                && !self.by_owner().iter().any(|raising| {
                    raising.role_of(signer) == Some(Admin)
                        && one.knows(raising)
                        && self.answers(raising, lowering, signer)
                })
        });
        lowerings
    }

    /// Of these the ones that answer no other.
    fn ended_by(&self, one: &Given) -> Vec<Id> {
        let (who, all) = (&one.signer, self.lowerings_before(one));
        let is_first = |one: &&&Given| !all.iter().any(|other| self.answers(one, other, who));
        all.iter().filter(is_first).map(|one| one.hash).collect()
    }

    fn role(&self, who: &Id) -> Role {
        if is_owner(who) && self.everybody.contains(who) {
            Owner
        } else if self.is_admin(who) {
            Admin
        } else {
            lowest(&in_force(&self.counting, who), who)
        }
    }

    fn members(&self) -> BTreeSet<Id> {
        let everybody = self.everybody.iter().copied();
        everybody.filter(|who| self.role(who) > Nobody).collect()
    }

    fn accepts(&self, signer: &Id, header: &Id) -> bool {
        let in_force = in_force(&self.counting, signer);
        let below = in_force.iter().filter_map(|one| one.about(signer));
        let mut lists = below.filter(|about| about.role < Editor).peekable();
        self.role(signer) >= Editor
            || lists.peek().is_some()
                && lists.all(|about| about.files.as_ref().unwrap().contains(header))
    }

    fn files(&self) -> Vec<&'a FileRef> {
        let files = self.files.iter();
        files
            .filter(|file| self.accepts(&file.signer, &file.hash))
            .collect()
    }

    fn is_here(&self, change: &Id) -> bool {
        self.here.iter().any(|one| one.hash == *change)
    }

    fn kept(&self) -> Vec<&'a Given> {
        let here = self.here.iter().copied();
        here.filter(|one| {
            let mut counting = self.counting.iter();
            counting.any(|other| other.hash == one.hash || other.knows(one))
                || self.files().iter().any(|file| file.root == one.hash)
        })
        .collect()
    }

    fn marked(&self) -> BTreeSet<Id> {
        let has_mark = |who: &&Id| {
            let in_force = in_force(&self.by_owner(), who);
            !in_force.is_empty() && in_force.iter().all(|one| one.about(who).unwrap().mark)
        };
        self.everybody.iter().filter(has_mark).copied().collect()
    }

    /// Each change that is missing by R2, and what names it.
    fn missing(&self) -> BTreeSet<(Id, Id)> {
        let changes = self
            .counting
            .iter()
            .filter(|one| !self.is_former(&one.signer));
        let changes = changes.flat_map(|one| one.names().map(|name| (*name, one.hash)));
        let files = self.files().into_iter().map(|file| (file.root, file.hash));
        let named = changes.chain(files);
        named.filter(|(change, _)| !self.is_here(change)).collect()
    }

    /// "Whoever made a change that names one that is not here."
    fn knew_more(&self, one: &Given) -> bool {
        one.names().any(|name| !self.is_here(name))
    }

    /// "Who made the change, who has a wrapping in it, and who has the root of
    /// a change that counts and has it in `older`", with `older` of only those
    /// changes that `hand_on`.
    fn holders(&self, one: &Given, hand_on: impl Fn(&Given) -> bool) -> BTreeSet<Id> {
        let mut bringing = vec![one];
        let mut next = 0;
        while let Some(at) = bringing.get(next).copied() {
            for newer in &self.counting {
                let is_new = bringing.iter().all(|one| one.hash != newer.hash);
                if is_new && newer.older.contains(&at.hash) && hand_on(newer) {
                    bringing.push(newer);
                }
            }
            next += 1;
        }
        let who = bringing
            .iter()
            .flat_map(|one| one.to.iter().chain([&one.signer]));
        who.copied().collect()
    }

    fn root_to_write(&self, open: &BTreeSet<Id>) -> Option<Id> {
        let members = self.members();
        let is_good = |one: &&&Given| {
            let all_have_it = members.is_subset(&self.holders(one, |_| true));
            let nobody_else = self
                .holders(one, |newer| !self.knew_more(newer))
                .is_subset(&members);
            let lowerings = self.everybody.iter().flat_map(|who| self.lowerings(who));
            let gives_role_0 = |one: &&Given| one.people.iter().any(|about| about.role == Nobody);
            let removals = self.counting.iter().copied().filter(gives_role_0);
            open.contains(&one.hash)
                && (self.knew_more(one) || all_have_it && nobody_else)
                && lowerings
                    .chain(removals)
                    .all(|other| other.hash == one.hash || one.knows(other))
        };
        let good = self.counting.iter().filter(is_good);
        let best = good.min_by_key(|one| {
            let known = self.here.iter().filter(|other| one.knows(other)).count();
            (std::cmp::Reverse(known), one.hash)
        });
        best.map(|one| one.hash)
    }

    fn needs_new_root(&self, open: &BTreeSet<Id>) -> bool {
        let members = self.members();
        self.root_to_write(open).is_none()
            || self.kept().iter().any(|one| {
                open.contains(&one.hash)
                    && !self.knew_more(one)
                    && !members.is_subset(&self.holders(one, |_| true))
            })
    }

    /// "What goes into `files`."
    fn files_that_stay(&self, who: &Id) -> BTreeSet<Id> {
        let by_them = self.files().into_iter();
        let by_them = by_them.filter(|file| file.signer == *who && self.is_here(&file.root));
        let mut stay: BTreeSet<Id> = by_them.map(|file| file.hash).collect();
        let in_force = in_force(&self.counting, who);
        let lists = in_force
            .iter()
            .filter_map(|one| one.about(who)?.files.as_ref());
        let lists = lists.map(|files| files.iter().copied().collect::<BTreeSet<Id>>());
        // Of an Admin until now only what is here.
        if self.role(who) < Role::Editor {
            stay.extend(lists.reduce(|a, b| &a & &b).unwrap_or_default());
        }
        stay
    }

    /// "What the lowering did not know."
    fn unheard(&self) -> Vec<Asked> {
        let is_counting = |one: &Given| self.counting.iter().any(|other| other.hash == one.hash);
        let signers: BTreeSet<Id> = self.here.iter().map(|one| one.signer).collect();
        let mut unheard = Vec::new();
        for admin in signers {
            for who in &self.everybody {
                // "Of B's changes about them that do not count, and that
                // neither another one by B nor one that counts answers, the
                // lowest role."
                let is_answered = |one: &Given| {
                    self.here.iter().any(|other| {
                        other.hash != one.hash
                            && other.about(who).is_some()
                            && (other.signer == admin || is_counting(other))
                            && other.knows(one)
                    })
                };
                let last = self.here.iter().copied().filter(|one| {
                    let is_about_them = one.signer == admin && one.about(who).is_some();
                    is_about_them && !is_counting(one) && !is_answered(one)
                });
                let last: Vec<&Given> = last.collect();
                let (wanted, now) = (lowest(&last, who), self.role(who));
                // "If they would have the same role if everything by B
                // counted."
                let heard = self.here.iter().copied();
                let heard = heard.filter(|one| is_counting(one) || one.signer == admin);
                let in_force = in_force(&heard.collect::<Vec<_>>(), who);
                if last.is_empty() || now >= Admin || lowest(&in_force, who) == now || admin == *who
                {
                    continue;
                }
                let lists = last.iter().filter_map(|one| one.about(who)?.files.as_ref());
                let lists: Vec<&HashList> = lists.collect();
                // "Those hashes that go into `files` for W now and that the
                // lists in B's last words about W have in common."
                let files = (wanted < now).then(|| {
                    let mut files = self.files_that_stay(who);
                    files.retain(|file| lists.iter().all(|list| list.contains(file)));
                    files.into_iter().collect()
                });
                let mut changes: Vec<Id> = last.iter().map(|one| one.hash).collect();
                changes.sort();
                let ended_by = last.iter().flat_map(|one| self.ended_by(one));
                let ended_by: BTreeSet<Id> = ended_by.collect();
                unheard.push(Asked {
                    admin,
                    who: *who,
                    wanted,
                    now,
                    changes,
                    ended_by: ended_by.into_iter().collect(),
                    files,
                });
            }
        }
        unheard
    }

    /// R3, with nothing that a person decided.
    fn knowledge(&self, open: &BTreeSet<Id>) -> Knowledge {
        let (older, known): (Vec<&Given>, Vec<&Given>) = self
            .kept()
            .into_iter()
            .partition(|one| open.contains(&one.hash) && !self.knew_more(one));
        let hashes = |changes: Vec<&Given>| changes.iter().map(|one| one.hash).collect();
        Knowledge {
            known: hashes(known),
            older: hashes(older),
        }
    }
}

/// Everything that can be asked, once for each.
pub fn compare(changes: &[Given], files: &[FileRef], open: &BTreeSet<Id>) {
    let view = view(changes, files);
    let plain = Plain::new(changes, files);
    let (Some(view), Some(plain)) = (&view, &plain) else {
        assert!(view.is_none() && plain.is_none());
        return;
    };
    let has = |changes: &[&Given], one: &Given| changes.iter().any(|other| other.hash == one.hash);
    let kept = plain.kept();
    for one in changes {
        assert_eq!(view.is_here(&one.hash), has(&plain.here, one));
        assert_eq!(view.counts(&one.hash), has(&plain.counting, one));
        assert_eq!(view.is_kept(&one.hash), has(&kept, one));
        let holders = if plain.is_here(&one.hash) {
            plain.holders(one, |_| true)
        } else {
            BTreeSet::new()
        };
        assert_eq!(view.holders(&one.hash), holders);
    }
    for who in (0..10).map(person).chain([PHANTOM]) {
        assert_eq!(view.role(&who), plain.role(&who));
        let about = changes.iter().filter_map(|one| one.about(&who));
        let mut lists = about.filter_map(|about| about.files.as_ref());
        let some = lists.any(|files| files.iter().any(|file| plain.accepts(&who, file)));
        let some = some || plain.role(&who) >= Editor;
        assert_eq!(view.accepts_some(&who), some);
    }
    let members: BTreeSet<Id> = view.members().map(|(who, _)| who).collect();
    assert_eq!(members, plain.members());
    assert_eq!(view.marked().collect::<BTreeSet<_>>(), plain.marked());
    for file in files {
        let accepted = plain.accepts(&file.signer, &file.hash);
        assert_eq!(view.accepts(&file.signer, &file.hash), accepted);
    }
    assert_eq!(missing(view), plain.missing());
    assert_eq!(Asked::all_in(view, files), plain.unheard());
    let everything = changes.iter().map(|one| one.hash).collect();
    for open in [open, &everything] {
        let can_open = |change: &Id| open.contains(change);
        assert_eq!(view.root_to_write(can_open), plain.root_to_write(open));
        assert_eq!(view.needs_new_root(can_open), plain.needs_new_root(open));
        let none = BTreeSet::new();
        let knowledge = view.knowledge(can_open, &none, &none);
        assert_eq!(knowledge, plain.knowledge(open));
    }
    for who in &plain.everybody {
        let stay = Vec::from_iter(plain.files_that_stay(who));
        assert_eq!(view.files_that_stay(who, files)[..], stay);
    }
}

pub fn missing(view: &View) -> BTreeSet<(Id, Id)> {
    // As long as one is listed nothing is written, so it has to name one.
    for (_, mut names) in view.changes_naming_missing() {
        assert!(names.next().is_some());
    }
    let changes = view.changes_naming_missing();
    let changes = changes.flat_map(|(by, names)| names.map(|name| (*name, *by)));
    let files = view
        .files_naming_missing()
        .map(|(file, name)| (*name, *file));
    changes.chain(files).collect()
}
