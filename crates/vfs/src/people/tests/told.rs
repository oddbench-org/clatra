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
