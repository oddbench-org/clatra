//! What a person is told before a change, how long their answer holds, and what
//! is said afterwards.

use super::*;

fn daily_session(device: &Device) -> Session<'_> {
    let key = Key::Identity(&BASE.daily);
    device.open(&BASE.storage_id, &key).unwrap()
}

/// `plan` ends that `n` can write. They leave a header under one of `roots`, the
/// person is told, and then they leave more under the same.
fn cannot_be_put_off_by(
    n: u8,
    session: &mut Session,
    by: By<'_>,
    plan: &Plan,
    roots: impl Fn(u8) -> Id,
) {
    session.write(20, who(n), roots(20));
    let told = session.told(by, plan);
    for at in 21..25 {
        session.write(at, who(n), roots(at));
    }
    only_one(session.try_change(by, plan, &told).unwrap());
    assert!(session.role(who(n)) < Role::Editor);
}

fn stays_with(n: u8, role: Role, files: &[u8]) -> Plan {
    let files = files.iter().map(|n| [*n; 32]).collect();
    let entry = NewEntry {
        files: Some(files),
        ..says(who(n), role)
    };
    Plan {
        people: vec![entry],
        ..Plan::default()
    }
}

/// Spec, R2: before a removal the answer holds however much arrives in the
/// meantime. Otherwise one more header each time would put it off for ever.
#[test]
fn nobody_can_put_off_their_own_removal() {
    let invented = |n| [n; 32];
    for role in [Role::Nobody, Role::Viewer] {
        let device = BASE.device();
        let session = &mut daily_session(&device);
        cannot_be_put_off_by(EDITOR, session, By::Me, &set(who(EDITOR), role), invented);
    }
    // The person has chosen which of their files stay.
    let device = BASE.device();
    let session = &mut daily_session(&device);
    let root = session.root().unwrap();
    let plan = stays_with(EDITOR, Role::Nobody, &[]);
    cannot_be_put_off_by(EDITOR, session, By::Me, &plan, |_| root);
}

/// Somebody whom a former Admin has brought in, whether the plan names them or
/// not.
#[test]
fn nobody_can_put_off_that_they_go_with_what_is_taken_back() {
    let owners = owners_key();
    for is_named in [false, true] {
        let device = BASE.device();
        let session = &mut daily_session(&device);
        let brings = by_admin(session, vec![says(who(OTHER), Role::Editor)], &[]);
        session.put_change(&brings);
        session.refresh().unwrap();
        let mut plan = set(who(ADMIN), Role::Nobody);
        plan.take_back.insert(brings.1.hash);
        if is_named {
            plan.people.push(says(who(OTHER), Role::Nobody));
        }
        cannot_be_put_off_by(OTHER, session, By::Owner(&owners), &plan, |_| brings.1.hash);
    }
}

/// Somebody whom a former Admin had removed goes on leaving files. They stay out,
/// and could stay if the person says so.
#[test]
fn nobody_can_put_off_what_is_taken_back_by_files_that_stay_out() {
    let owners = owners_key();
    let device = BASE.device();
    let session = &mut daily_session(&device);
    let first = BASE.first();
    let gone = NewEntry {
        files: Some(HashList::default()),
        ..says(who(EDITOR), Role::Nobody)
    };
    let removes = by_admin(session, vec![gone], &[]);
    session.put_change(&removes);
    session.refresh().unwrap();
    let mut plan = set(who(ADMIN), Role::Nobody);
    plan.take_back.insert(removes.1.hash);
    plan.people.push(says(who(EDITOR), Role::Viewer));
    cannot_be_put_off_by(EDITOR, session, By::Owner(&owners), &plan, |_| first);
}

/// What is new is told also after an answer: files of another kind, and each one
/// that begins to count.
#[test]
fn answer_does_not_hold_for_something_else() {
    let device = BASE.device();
    let session = &mut daily_session(&device);
    let root = session.root().unwrap();
    let effect = |told: &ToTell, n: u8| {
        let effect = &told.effects.people[&who(n).id()];
        [&effect.come_in, &effect.go, &effect.go_with_missing].map(|files| files.len())
    };
    let told_again = |made: Result<Stored, NotMade>| match made {
        Err(NotMade::NotTold(told)) => *told,
        other => panic!("{other:?}"),
    };

    let plan = stays_with(EDITOR, Role::Nobody, &[]);
    session.write(1, who(EDITOR), root);
    let told = session.told(By::Me, &plan);
    assert_eq!(effect(&told, EDITOR), [0, 1, 0]);
    session.write(2, who(EDITOR), UNKNOWN);
    let told = told_again(session.try_change(By::Me, &plan, &told));
    assert_eq!(effect(&told, EDITOR), [0, 1, 1]);
    assert_eq!(told.ends, [who(EDITOR).id()].into());
    only_one(session.try_change(By::Me, &plan, &told).unwrap());

    // Whoever may write now brings in every file that they ever left.
    let plan = set(who(VIEWER), Role::Editor);
    session.write(3, who(VIEWER), root);
    let told = session.told(By::Me, &plan);
    session.write(4, who(VIEWER), root);
    let told = told_again(session.try_change(By::Me, &plan, &told));
    assert_eq!(effect(&told, VIEWER), [2, 0, 0]);
    only_one(session.try_change(By::Me, &plan, &told).unwrap());
}

/// Spec, "Until somebody answers": every open removal is shown once for each
/// former Admin, each office of theirs and each person, and until then this
/// person writes nothing and changes nothing. A new root that is due does not
/// wait.
#[test]
fn every_removal_without_effect_is_shown_before_anything_else() {
    let id = &BASE.storage_id;
    let owners = owners_key();
    let device = BASE.device();
    let mut session = daily_session(&device);
    let elsewhere = Device::new_with(&device.folder);
    let mut admin = elsewhere.open(id, &Key::Identity(who(ADMIN))).unwrap();
    // The last one was removed before, in another office.
    for (n, role) in [
        (VIEWER, Role::Editor),
        (EDITOR, Role::Viewer),
        (VIEWER, Role::Viewer),
    ] {
        admin.see_removals();
        admin.change(By::Me, &set(who(n), Role::Nobody));
        session.change(By::Owner(&owners), &set(who(ADMIN), role));
        send(&elsewhere.folder, &device.folder);
        // This leaves a root that not every member has.
        session.act(|people, desk| people.look(desk)).unwrap();
        let known: Vec<Id> = session.people.book().changes().keys().copied().collect();
        let to = [&BASE.owner, &BASE.daily];
        session.put_change(&any_change(&BASE.daily, id, vec![], &known, &to));
        session.take_news();
        session.refresh().unwrap();
        assert_eq!(new_roots(&session.take_news()), 1, "one is due");
        assert_ne!(session.role(who(n)), Role::Nobody);

        let Err(Wait::Unseen(unseen)) = session.root() else {
            panic!("they were not shown");
        };
        let shown = |unseen: &[Unheard]| -> Vec<(Id, Id)> {
            unseen.iter().map(|one| (one.admin, one.who)).collect()
        };
        assert_eq!(shown(&unseen), [(who(ADMIN).id(), who(n).id())]);
        let before = device.folder.files();
        let removes = set(who(n), Role::Nobody);
        for plan in [&removes, &Plan::default()] {
            let made = session.try_change(By::Me, plan, &ToTell::default());
            let Err(NotMade::Waits(Wait::Unseen(again))) = made else {
                panic!("{made:?}");
            };
            assert_eq!(again, unseen);
        }
        assert!(device.folder.files() == before);
        let seen = session.act(|people, desk| people.saw_removals(desk, &unseen));
        seen.unwrap();
        session.root().unwrap();

        // Another office, and another removal in it that comes too late.
        session.change(By::Owner(&owners), &set(who(ADMIN), Role::Admin));
        send(&device.folder, &elsewhere.folder);
        admin.refresh().unwrap();
    }
}

/// A root that is due is made without asking anybody, so it cannot wait for
/// headers that nobody can read.
#[test]
fn new_root_that_is_due_does_not_wait_for_unread_headers() {
    let closes = |session: &Session| {
        let first = BASE.first();
        let mut known: Vec<Id> = session.people.book().changes().keys().copied().collect();
        known.retain(|change| *change != first);
        let gone = NewEntry {
            files: Some(HashList::default()),
            ..says(who(VIEWER), Role::Nobody)
        };
        let to = [&BASE.owner, who(ADMIN), who(EDITOR)];
        let id = &BASE.storage_id;
        change_closed_to(
            &BASE.daily,
            who(ADMIN),
            id,
            vec![gone],
            &known,
            &[first],
            &to,
        )
    };
    let device = BASE.device();
    let mut session = daily_session(&device);
    session.put_change(&closes(&session));
    session.act(|people, desk| people.look(desk)).unwrap();
    let all = AllHeaders {
        files: Vec::new(),
        unread: [place(1)].into(),
        ..AllHeaders::default()
    };
    session.act(|people, desk| people.saw_all(desk, all));
    session.take_news();
    session.settle();
    assert_eq!(new_roots(&session.take_news()), 1);
    session.root().unwrap();
}

/// The office of an Admin has ended on another device, and that arrives while
/// they make a change.
#[test]
fn change_without_effect_is_not_told_as_one() {
    let id = &BASE.storage_id;
    let owners = owners_key();
    for is_late in [true, false] {
        let device = BASE.device();
        let elsewhere = Device::new_with(&device.folder);
        let mut admin = device.open(id, &Key::Identity(who(ADMIN))).unwrap();
        let mut owner = elsewhere.open(id, &Key::Identity(&BASE.daily)).unwrap();
        owner.change(By::Owner(&owners), &set(who(ADMIN), Role::Editor));
        let plan = set(who(EDITOR), Role::Nobody);
        let made = admin.act(|people, desk| {
            people.change(desk, By::Me, &plan, &ToTell::default(), |_, _| {
                if is_late {
                    send(&elsewhere.folder, &device.folder);
                }
                Ok(AllHeaders::default())
            })
        });
        let stored = made.unwrap();
        assert_eq!(stored.has_no_effect, is_late);
        only_one(stored);
        assert_eq!(admin.role(who(EDITOR)) == Role::Nobody, !is_late);
    }
}

/// The state of somebody whose new copies another program deletes, at one of the
/// calls.
struct Meddling<'s, 'a> {
    state: &'s mut State<'a>,
    local: &'a TestDisk,
    before: BTreeSet<String>,
    at: usize,
}

impl Keeper for Meddling<'_, '_> {
    fn notes(&mut self) -> &mut Notes {
        if self.at == 0 {
            let new = self.local.files().into_iter().map(|(path, _)| path);
            let new = new.filter(|path| path.contains("/config/") && !self.before.contains(path));
            for path in new {
                self.local.remove_file(&path).unwrap();
            }
        }
        self.at = self.at.wrapping_sub(1);
        self.state.notes()
    }

    fn save(&mut self) -> io::Result<()> {
        Keeper::save(self.state)
    }
}

/// Nothing has failed, and there is no copy. Then it was not made, and that is
/// said.
#[test]
fn file_whose_copy_vanishes_is_not_called_made() {
    let paths = |disk: &TestDisk| -> BTreeSet<String> {
        disk.files().into_iter().map(|(path, _)| path).collect()
    };
    let mut said = BTreeSet::new();
    for (at, is_due) in (0..30).flat_map(|at| [false, true].map(|is_due| (at, is_due))) {
        let device = BASE.device();
        let mut session = daily_session(&device);
        if is_due {
            // This leaves a root that not every member has.
            let known: Vec<Id> = session.people.book().changes().keys().copied().collect();
            let to = [&BASE.owner, &BASE.daily];
            let id = &BASE.storage_id;
            session.put_change(&any_change(&BASE.daily, id, vec![], &known, &to));
            session.act(|people, desk| people.look(desk)).unwrap();
        }
        let before = paths(&device.local);
        let folder = paths(&device.folder);
        session.take_news();
        let mut state = Meddling {
            state: &mut session.state,
            local: &device.local,
            before,
            at,
        };
        let mut desk = Desk {
            store: &session.store,
            state: &mut state,
            now_ms: 9,
            tell: &mut |one| session.news.push(one),
        };
        let people = &mut session.people;
        let is_told = match is_due {
            true => {
                people.settle(&mut desk);
                let news = session.take_news();
                let failed = |one: &News| matches!(one, News::NoNewRoot(NotMade::Failed(_)));
                assert_eq!(new_roots(&news) + usize::from(news.iter().any(failed)), 1);
                new_roots(&news) == 1
            }
            false => {
                let all = |_: &People<_>, _: &Notes| Ok(AllHeaders::default());
                let (plan, told) = (Plan::default(), ToTell::default());
                let made = people.change(&mut desk, By::Me, &plan, &told, all);
                assert!(matches!(made, Ok(_) | Err(NotMade::Failed(Error::Io(_)))));
                made.map(only_one).is_ok()
            }
        };
        assert_eq!(is_told, paths(&device.folder) != folder, "{at}");
        said.insert(is_told);
    }
    assert_eq!(said.len(), 2);
}
