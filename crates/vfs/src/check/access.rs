//! What a check finds of who has access: files that are damaged or gone, and
//! changes that do not count, that are missing, or that give no key.
//!
//! Anybody who can write to the folder can leave any number of files, and each is
//! told, as everywhere in a check. Of what is not here only so many are told one by
//! one: a single file can name millions.

use clatra_core::{
    access::Access,
    people::{Id, Locked, Role},
};

use super::*;
use crate::{
    Missing, Trace,
    access::name_in,
    book::{Unused, change_file},
    notes::What,
};

/// So many changes that are missing are told one by one.
const MOST_MISSING: usize = 64;

/// So many people are named in one finding.
const MOST_NAMED: usize = 3;

const WAITS: &str =
    "this device does not write until it arrives, or you decide to go on without it";
const GOES_ON: &str = "you have decided to go on without it";
/// The same about one of a later version: to have only the change or only the program is
/// not enough.
const WAITS_FOR_BOTH: &str = "this device does not write until it is here again and a newer \
                              version of the program is installed, or you decide to go on \
                              without it";
/// The same about all that one change names.
const WAITS_FOR_ALL: &str =
    "this device does not write until they arrive, or you decide to go on without them";
const GOES_ON_WITHOUT_ALL: &str = "you have decided to go on without them";
const ASK_ANOTHER: &str = "Another Admin can give it to you, with any change to who has access";
const NO_SAY: &str = "they are no Admin as far as this device knows, so it changes nothing here";

impl<D: Disk, L: Disk> Storage<D, L> {
    pub(super) fn check_access(&mut self, scan: &mut Scan) {
        let compared = self.people.compare_whole(self.changes.store());
        let book = self.people.book();
        let missing = book.missing(&self.state.notes);
        let mut tell = |file: &AccessFile, kind, why: &str| {
            let what = match file.kind {
                AccessKind::Change => "a change to who has access",
                AccessKind::Ways => "a file with ways to sign in",
            };
            let finding = scan.add(kind, None, file.path(), format!("{what}, {why}"));
            finding.is_note = match kind {
                // No device deletes one.
                Kind::Missing => false,
                // By somebody who has a say it is no file without use.
                Kind::NewerChange => true,
                _ => finding.is_note,
            };
        };
        let unread = "which the disk did not give";
        let damaged = "damaged or not whole. This device has a copy and puts it back the next \
                       time that it writes something";
        for file in &compared.damaged {
            tell(file, Kind::Foreign, damaged);
        }
        for file in &compared.unread {
            tell(file, Kind::Unreadable, unread);
        }
        let gone = "not here: it is still on its way, or somebody has taken it away. This \
                    device has a copy and puts it back when the storage is opened for \
                    anything but a look";
        if self.changes.store().has_changes() {
            for file in book.gone() {
                tell(&file, Kind::Missing, gone);
            }
        }
        let is_ours = |start: &clatra_core::people::Start| start.storage_id == *self.id();
        for (file, why) in book.unused() {
            match why {
                Unused::Partial => {
                    tell(
                        file,
                        Kind::Foreign,
                        "damaged or not whole yet; it is not used",
                    );
                }
                Unused::Unread { .. } => {
                    let is_it = |one: &&Missing| one.what == What::Change(file.hash);
                    let waits = missing
                        .iter()
                        .find(is_it)
                        .filter(|_| file.kind == AccessKind::Change);
                    let waits = waits.map(|one| if one.is_answered { GOES_ON } else { WAITS });
                    let waits = waits.map_or(String::new(), |waits| format!("; {waits}"));
                    tell(file, Kind::Unreadable, &format!("{unread}{waits}"));
                }
                Unused::NotYet { by, .. } => {
                    let by = self.shown(by);
                    tell(
                        file,
                        Kind::ChangeVoid,
                        &no_admin(&format!("signed by {by}")),
                    );
                }
                Unused::NoSay(starts) => match starts.iter().find(|start| is_ours(start)) {
                    // Nobody has checked the signature.
                    Some(start) if start.is_newer() => {
                        let by = self.shown(&start.signer);
                        let why = format!(
                            "in a form of a later version, that names {by} as its maker; {NO_SAY}"
                        );
                        tell(file, Kind::NewerChange, &why);
                    }
                    Some(start) => {
                        let by = self.shown(&start.signer);
                        tell(
                            file,
                            Kind::ChangeVoid,
                            &no_admin(&format!("it names {by} as its maker")),
                        );
                    }
                    None => tell(file, Kind::Foreign, "of another storage; it is not used"),
                },
                Unused::NoKeys { .. } => {
                    let why = "of somebody whom no change that is here names; it is not used";
                    tell(file, Kind::Foreign, why);
                }
                Unused::TooMany => {
                    tell(
                        file,
                        Kind::Foreign,
                        "of a member who has too many; it is not used",
                    );
                }
                Unused::Never(_) => {
                    let why = "not signed by whom it names, or not in a form that means anything; \
                               it is not used";
                    tell(file, Kind::Foreign, why);
                }
                // Those of everybody who was removed stay here for good.
                Unused::NotAMember(_) => {}
            }
        }
        self.check_changes(scan, &missing);
        let locked = self.people.locked(self.changes.store());
        if let Some(change) = self.people.closed()
            // One of these can say that this person is no member any more.
            && missing.iter().all(|one| one.is_answered)
            && locked.iter().all(|one| one.change != change.hash)
        {
            let detail = format!(
                "a change to who has access by {}: everybody writes with its key now, and it has \
                 none for you. Their program is faulty, or they mean it, or they knew a change \
                 that is not here and that can be about you. What is written with that key does \
                 not open here. {ASK_ANOTHER}",
                self.shown(&change.signer)
            );
            let path = change_file(&change.hash).path();
            scan.add(Kind::RootLocked, None, path, detail);
        }
        for locked in locked {
            let (is_open, detail) = self.said_of_locked(&locked);
            let path = change_file(&locked.change).path();
            // No device ever deletes the change, so nothing would end it.
            scan.add(Kind::RootLocked, None, path, detail).is_note = is_open;
        }
    }

    /// Changes that are here and do not count or are of a later version, and those that
    /// are missing.
    fn check_changes(&self, scan: &mut Scan, missing: &[Missing]) {
        let book = self.people.book();
        let counts = |change: &Id| book.view().is_some_and(|view| view.counts(change));
        let unseen = match self.people.has_seen_removals(&self.state.notes) {
            Err(Wait::Unseen(unseen)) => unseen,
            _ => Vec::new(),
        };
        for (hash, change) in book.changes().iter().filter(|(hash, _)| !counts(hash)) {
            let said = change.people.iter().map(|about| {
                let who = self.shown(&about.who);
                match about.role {
                    Role::Owner | Role::Admin => format!("made {who} an Admin"),
                    Role::Editor => format!("made {who} an Editor"),
                    Role::Viewer => format!("made {who} a Viewer"),
                    Role::Nobody => format!("removed {who}"),
                }
            });
            let mut would = match few(said) {
                said if said.is_empty() => String::new(),
                said => format!(". It would have {said}"),
            };
            if unseen.iter().any(|one| one.changes.contains(hash)) {
                would += ". This device writes nothing until you have seen that with `clatra \
                          decide list`";
            }
            let detail = format!(
                "a change to who has access by {}, made outside their time as an Admin; it does \
                 not count{would}",
                self.shown(&change.signer)
            );
            scan.add(Kind::ChangeVoid, None, change_file(hash).path(), detail);
        }

        for newer in book.newer() {
            let is_it = |one: &&Missing| one.what == What::Change(newer.hash);
            let missing = missing.iter().find(is_it);
            let (is_note, what) = match missing {
                _ if book.announces(&newer.signer) => {
                    let what = "until a newer version of the program is installed here, this \
                                device only reads";
                    (false, what)
                }
                Some(one) if one.is_answered => (true, GOES_ON),
                Some(_) => {
                    let what = "it can be a removal: this device does not write until a newer \
                                version of the program is installed here, or you decide to go \
                                on without it";
                    (false, what)
                }
                None => (true, NO_SAY),
            };
            let detail = format!(
                "a change to who has access by {}, in a form of a later version; {what}",
                self.shown(&newer.signer)
            );
            let path = change_file(&newer.hash).path();
            scan.add(Kind::NewerChange, None, path, detail).is_note = is_note;
        }

        // The rest is told as what is there.
        let is_told = |trace: &Trace| {
            matches!(
                trace,
                Trace::Unread { .. } | Trace::Newer { is_there: true, .. }
            )
        };
        let missing = missing.iter().filter(|one| !one.traces.iter().any(is_told));
        let mut missing: Vec<&Missing> = missing.collect();
        missing.sort_by_key(|one| (one.is_answered, one.since_ms.unwrap_or(i64::MAX), one.what));
        let rest = missing.split_off(missing.len().min(MOST_MISSING));
        for one in missing {
            let (kind, detail) = self.said_of_missing(one);
            let (What::Change(change) | What::AllNamedBy(change)) = one.what;
            let path = change_file(&change).path();
            scan.add(kind, None, path, detail).is_note = one.is_answered;
        }
        if let Some(first) = rest.first() {
            let detail = format!(
                "and {} more changes to who has access that are not here and that something \
                 names",
                rest.len()
            );
            let finding = scan.add(Kind::ChangeMissing, None, layout::CONFIGS.into(), detail);
            finding.is_note = first.is_answered;
        }
    }

    fn said_of_missing(&self, missing: &Missing) -> (Kind, String) {
        let book = self.people.book();
        let decided = match (missing.what, missing.is_answered) {
            (What::Change(_), false) => WAITS,
            (What::Change(_), true) => GOES_ON,
            (What::AllNamedBy(_), false) => WAITS_FOR_ALL,
            (What::AllNamedBy(_), true) => GOES_ON_WITHOUT_ALL,
        };
        let mut knew = BTreeSet::new();
        for trace in &missing.traces {
            match trace {
                Trace::Newer { newer, .. } => {
                    let decided = match missing.is_answered {
                        true => GOES_ON,
                        false => WAITS_FOR_BOTH,
                    };
                    let detail = format!(
                        "a change to who has access by {}, in a form of a later version, was \
                         here and is gone; {decided}",
                        self.shown(&newer.signer)
                    );
                    return (Kind::NewerChange, detail);
                }
                Trace::Change(by) => {
                    knew.extend(book.changes().get(by).map(|by| self.shown(&by.signer)));
                }
                Trace::File { by, .. } | Trace::Files { by } => {
                    knew.insert(self.shown(by));
                }
                Trace::Unread { .. } | Trace::Lost => {}
            }
        }
        let what = match missing.what {
            What::Change(_) => "a change to who has access that is not here",
            What::AllNamedBy(_) => {
                "a change to who has access that is here and names more others that are not \
                 than can be told one by one"
            }
        };
        let how = match knew.is_empty() {
            true => "; this device had it, and its own copy is gone or damaged".into(),
            false => format!("; known to {}", few(knew)),
        };
        (Kind::ChangeMissing, format!("{what}{how}; {decided}"))
    }

    /// Whether this device has every key from elsewhere that the change should have
    /// given it, and the text.
    fn said_of_locked(&self, locked: &Locked) -> (bool, String) {
        let mut what = Vec::new();
        if !locked.closed_to.is_empty() {
            what.push("the key in it that is meant for you does not open".to_owned());
        }
        if locked.wrong_older > 0 {
            let count = locked.wrong_older;
            what.push(format!(
                "of the older keys that it hands on {count} are not the right ones"
            ));
        }
        let changes = self.people.book().changes();
        let older = changes.get(&locked.change).into_iter();
        let mut older = older.flat_map(|change| change.older.iter());
        let has = |change: &Id| self.people.root(change).is_some();
        // Which of the older ones are wrong is not known.
        let has_older = older.all(|older| has(older) || !changes.contains_key(older));
        let is_open = has(&locked.change) && has_older;
        let has_it = match is_open {
            true => "You have got what it does not give you from other changes".into(),
            false => format!(
                "What is written with a key that you have not got does not open here. {ASK_ANOTHER}"
            ),
        };
        let detail = format!(
            "a change to who has access by {}: {}. Their program is faulty, or they mean it. \
             {has_it}",
            self.shown(&locked.by),
            what.join(", and ")
        );
        (is_open, detail)
    }

    fn shown(&self, who: &Id) -> String {
        let name = name_in(self.people.book(), who);
        name.map_or("somebody unknown here".into(), |name| {
            fingerprint_groups(&name)
        })
    }
}

/// The first few of them, and how many more there are.
fn few(all: impl IntoIterator<Item = String>) -> String {
    let mut all = all.into_iter();
    let mut told: Vec<String> = all.by_ref().take(MOST_NAMED).collect();
    match all.count() {
        0 => {}
        more => told.push(format!("{more} more")),
    }
    told.join(", ")
}

fn no_admin(by: &str) -> String {
    format!(
        "{by}, who is no Admin as far as this device knows; it does not count, unless the change \
         that made them one is still on its way"
    )
}

#[cfg(test)]
mod tests {
    use clatra_core::{
        identity::Identity,
        people::{NewEntry, PublicKeys, Role, any_change, change_closed_to, next_version_change},
    };

    use super::*;
    use crate::{
        By, Report,
        testing::{Person, Test, World, owners_key},
    };

    /// A storage with an Editor and a second Admin.
    fn storage_of<'a>(world: &'a World, bob: &Person, carol: &Person) -> Test<'a> {
        let mut a = world.create();
        for who in [bob, carol] {
            who.add(&mut a).unwrap();
        }
        let owner = owners_key();
        a.set_role(By::Owner(owner.secret()), &[carol.id()], Role::Admin)
            .unwrap();
        a
    }

    fn known(s: &Test<'_>) -> Vec<Id> {
        s.people.book().changes().keys().copied().collect()
    }

    fn at(report: &Report, change: &Id) -> Option<Finding> {
        let path = change_file(change).path();
        let mut found = report.findings.iter().filter(|one| one.disk_path == path);
        let first = found.next().cloned();
        assert!(found.next().is_none(), "{report:#?}");
        first
    }

    /// Its kind, whether it is a note, and that all of these are in the text.
    fn is(report: &Report, change: &Id, kind: Kind, is_note: bool, said: &[&str]) {
        let found = at(report, change).unwrap_or_else(|| panic!("{report:#?}"));
        assert_eq!((found.kind, found.is_note), (kind, is_note), "{found:?}");
        for part in said {
            assert!(found.detail.contains(part), "{part}: {found:?}");
        }
    }

    fn shown(who: &Person) -> String {
        fingerprint_groups(&who.fingerprint())
    }

    fn change_by(world: &World, by: &Person, people: Vec<NewEntry>, known: &[Id]) -> Id {
        let to = [&world.identity(), &by.identity];
        let (bytes, _) = any_change(&by.identity, &world.id(), people, known, &to);
        world.leave(&bytes)
    }

    fn removal_of(who: &Person) -> NewEntry {
        NewEntry {
            keys: PublicKeys::of(&who.identity).into(),
            role: Role::Nobody,
            mark: false,
            files: Some([].into_iter().collect()),
        }
    }

    #[test]
    fn what_is_missing_is_told_and_is_a_note_once_it_was_decided() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = storage_of(&world, &bob, &carol);
        assert!(a.check(false).unwrap().findings.is_empty());
        let known = [&known(&a)[..], &[[7; 32]]].concat();
        let by = change_by(&world, &carol, vec![], &known);
        let report = a.check(false).unwrap();
        let carols = shown(&carol);
        is(
            &report,
            &[7; 32],
            Kind::ChangeMissing,
            false,
            &[&carols, "does not write"],
        );
        assert!(at(&report, &by).is_none() && report.is_complete);
        let id = a.open_questions()[0].id;
        a.answer(&id, true).unwrap();
        let report = a.check(false).unwrap();
        is(
            &report,
            &[7; 32],
            Kind::ChangeMissing,
            true,
            &["you have decided"],
        );
        assert_eq!(report.findings.len(), 1);
    }

    /// Of those that nobody has, one change can name any number.
    #[test]
    fn only_so_many_that_are_missing_are_told_one_by_one() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = storage_of(&world, &bob, &carol);
        let base = known(&a);
        let invented = |by: u8, count: u16| {
            let hash = move |n: u16| {
                let mut hash = [by; 32];
                hash[..2].copy_from_slice(&n.to_be_bytes());
                hash
            };
            (0..count).map(hash)
        };
        for (by, count, told) in [(1, 60, 60), (2, 4, 64), (3, 1, 65), (4, 30, 65)] {
            let names: Vec<Id> = base.iter().copied().chain(invented(by, count)).collect();
            change_by(&world, &carol, vec![], &names);
            let report = a.check(false).unwrap();
            assert!(
                report
                    .findings
                    .iter()
                    .all(|one| one.kind == Kind::ChangeMissing)
            );
            assert_eq!(report.findings.len(), told);
        }
        let report = a.check(false).unwrap();
        let rest = report.findings.last().unwrap();
        assert!(rest.detail.contains("31 more") && !rest.is_note, "{rest:?}");
        // More than are asked about one by one are one finding.
        let names: Vec<Id> = base.iter().copied().chain(invented(5, 2_000)).collect();
        change_by(&world, &carol, vec![], &names);
        assert_eq!(a.check(false).unwrap().findings.len(), 65);
        let id = a.open_questions()[0].id;
        a.answer(&id, true).unwrap();
        let report = a.check(false).unwrap();
        assert_eq!(report.findings.len(), 65);
        assert!(report.findings.iter().all(|one| one.is_note), "{report:#?}");
    }

    #[test]
    fn change_of_a_later_version_is_told_by_what_its_maker_may_do() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = storage_of(&world, &bob, &carol);
        let newer = |by: &Identity| next_version_change(by, &world.id(), b"later");
        let kind = Kind::NewerChange;
        // Nobody asks an Editor about versions.
        let by_bob = world.leave(&newer(&bob.identity));
        let report = a.check(false).unwrap();
        is(&report, &by_bob, kind, true, &[&shown(&bob), "no Admin"]);
        assert!(a.prepare_to_write().is_ok());
        // An Admin can have removed somebody with it.
        let by_carol = world.leave(&newer(&carol.identity));
        let report = a.check(false).unwrap();
        is(
            &report,
            &by_carol,
            kind,
            false,
            &[&shown(&carol), "removal"],
        );
        let id = a.open_questions()[0].id;
        a.answer(&id, true).unwrap();
        let report = a.check(false).unwrap();
        is(&report, &by_carol, kind, true, &["you have decided"]);
        // The person of the Owner says that a later version is needed.
        let by_first = world.leave(&newer(&world.identity()));
        let report = a.check(false).unwrap();
        is(&report, &by_first, kind, false, &["only reads"]);
        assert_eq!(report.findings.len(), 3);
        // All are taken away: what nobody waited for is not told any more.
        for change in [by_bob, by_carol, by_first] {
            world
                .disk
                .remove_file(&change_file(&change).path())
                .unwrap();
        }
        let report = a.check(false).unwrap();
        assert!(at(&report, &by_bob).is_none());
        is(
            &report,
            &by_carol,
            kind,
            true,
            &["is gone", "you have decided"],
        );
        is(
            &report,
            &by_first,
            kind,
            false,
            &[
                "is gone",
                "does not write until it is here again and a newer",
            ],
        );
        assert_eq!(report.findings.len(), 2);
    }

    #[test]
    fn change_that_does_not_count_is_told_with_the_reason() {
        let (world, bob, carol, dan) = (World::new(), Person::new(), Person::new(), Person::new());
        let mut a = storage_of(&world, &bob, &carol);
        let before = known(&a);
        let owner = owners_key();
        a.set_role(By::Owner(owner.secret()), &[carol.id()], Role::Editor)
            .unwrap();
        // She does not know that her office has ended.
        let late = change_by(&world, &carol, vec![removal_of(&bob)], &before);
        let erin = Person::new();
        let adds = NewEntry {
            role: Role::Editor,
            files: None,
            ..removal_of(&erin)
        };
        let gives = change_by(&world, &carol, vec![adds], &before);
        let nothing = change_by(&world, &carol, vec![], &before);
        // An Editor never had one, and a stranger is not known at all.
        let by_bob = change_by(&world, &bob, vec![], &known(&a));
        let by_dan = change_by(&world, &dan, vec![], &before);
        // Of another storage, and one with another signature.
        let everybody = [&dan.identity];
        let (other, _) = any_change(&dan.identity, &[9; 16], vec![], &before, &everybody);
        let other = world.leave(&other);
        let to = [&carol.identity];
        let (mut forged, _) = any_change(&carol.identity, &world.id(), vec![], &before, &to);
        *forged.last_mut().unwrap() ^= 1;
        let forged = world.leave(&forged);
        let report = a.check(false).unwrap();
        let [bobs, carols] = [&bob, &carol].map(shown);
        let kind = Kind::ChangeVoid;
        let removes = format!("would have removed {bobs}");
        is(
            &report,
            &late,
            kind,
            true,
            &[&carols, "outside their time", &removes, "decide list"],
        );
        is(&report, &by_bob, kind, true, &[&bobs, "no Admin as far as"]);
        is(
            &report,
            &by_dan,
            kind,
            true,
            &["somebody unknown", "no Admin as far as"],
        );
        is(&report, &other, Kind::Foreign, true, &["another storage"]);
        is(
            &report,
            &forged,
            Kind::Foreign,
            true,
            &["not signed by whom"],
        );
        assert_eq!(report.findings.len(), 7, "{report:#?}");
        assert!(report.is_complete);
        // What nobody is asked to look at says all of it here.
        let adds = format!("would have made {} an Editor", shown(&erin));
        is(&report, &gives, kind, true, &[&adds]);
        let Some(Wait::Unseen(unseen)) = a.unseen_removals().map(|waiting| waiting.why) else {
            panic!("the removal is one");
        };
        a.saw_removals(&unseen).unwrap();
        let report = a.check(false).unwrap();
        is(&report, &late, kind, true, &[&removes]);
        for change in [late, gives, nothing] {
            let found = at(&report, &change).unwrap();
            assert!(!found.detail.contains("decide list"), "{found:?}");
        }
        let found = at(&report, &nothing).unwrap();
        assert!(found.detail.ends_with("does not count"), "{found:?}");
    }

    /// An Admin can leave somebody out so that nobody else can see it.
    #[test]
    fn key_that_does_not_open_is_a_note_once_it_has_come_from_elsewhere() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        bob.add(&mut a).unwrap();
        let mut c = carol.join(&world, &mut a);
        let owner = owners_key();
        a.set_role(By::Owner(owner.secret()), &[carol.id()], Role::Admin)
            .unwrap();
        let (me, all) = (world.identity(), known(&a));
        let carols = shown(&carol);
        let first = a.root_in_use();
        let leaves = |closed_to, older: &[Id], to: &[&Identity]| {
            let (by, id) = (&carol.identity, world.id());
            let mut all = all.clone();
            all.retain(|one| !older.contains(one));
            let (bytes, _) = change_closed_to(closed_to, by, &id, vec![], &all, older, to);
            world.leave(&bytes)
        };
        let is_not_right = "older keys that it hands on 1 are not";
        let wrong = leaves(&bob.identity, &[first], &[&me, &carol.identity]);
        let report = a.check(false).unwrap();
        is(
            &report,
            &wrong,
            Kind::RootLocked,
            true,
            &[&carols, is_not_right, "from other changes"],
        );
        assert_eq!(report.findings.len(), 1);
        let closed = leaves(&me, &[], &[&bob.identity, &carol.identity]);
        let report = a.check(false).unwrap();
        is(
            &report,
            &closed,
            Kind::RootLocked,
            false,
            &[&carols, "does not open", "Another"],
        );
        // One that hands on another key than the one that this member has never got.
        let (by, id) = (&carol.identity, world.id());
        let without_me = any_change(by, &id, vec![], &known(&a), &[by]).0;
        let without_me = world.leave(&without_me);
        let to = [&me, by];
        let all = known(&a);
        let (bytes, _) = change_closed_to(&bob.identity, by, &id, vec![], &all, &[without_me], &to);
        let older = world.leave(&bytes);
        let report = a.check(false).unwrap();
        let said = [&*carols, is_not_right, "you have not got", "Another"];
        is(&report, &older, Kind::RootLocked, false, &said);
        assert_eq!(report.findings.len(), 3);
        // An Admin who has the keys makes a new one for all. The changes stay for good, and
        // there is nothing to do about them any more.
        c.revoke(&[]).unwrap();
        let report = a.check(false).unwrap();
        for change in [wrong, closed, older] {
            let said = [&*carols, "from other changes"];
            is(&report, &change, Kind::RootLocked, true, &said);
        }
        assert_eq!(report.findings.len(), 3);
        assert!(a.prepare_to_write().is_ok());
        // That a change is missing is told of that one.
        let unknown = leaves(&bob.identity, &[first, [9; 32]], &[&me, &carol.identity]);
        let report = a.check(false).unwrap();
        let said = [&*carols, "from other changes"];
        is(&report, &unknown, Kind::RootLocked, true, &said);
        is(&report, &[9; 32], Kind::ChangeMissing, false, &[&carols]);
    }

    /// What the disk does not give can be a removal, and not only for a check.
    #[test]
    fn change_that_cannot_be_read_says_that_nothing_is_written() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = storage_of(&world, &bob, &carol);
        let path = change_file(&[7; 32]).path().replace("config/", "config/.") + ".icloud";
        world.disk.create(&path, b"").unwrap();
        let report = a.check(false).unwrap();
        is(
            &report,
            &[7; 32],
            Kind::Unreadable,
            true,
            &["does not write"],
        );
        assert!(!report.is_complete);
        let id = a.open_questions()[0].id;
        a.answer(&id, true).unwrap();
        let report = a.check(false).unwrap();
        is(
            &report,
            &[7; 32],
            Kind::Unreadable,
            true,
            &["you have decided"],
        );
    }
}
