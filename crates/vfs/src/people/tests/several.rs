//! Several devices at the same time, and somebody who writes to the folder in
//! between.

use super::*;

/// The same numbers for the same seed.
pub(super) struct Random(pub u64);

impl Random {
    pub fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }
}

/// Of what is new in one folder, a part arrives in the other.
fn send_some(from: &TestDisk, to: &TestDisk, random: &mut Random) {
    let there: BTreeSet<String> = to.files().into_iter().map(|(path, _)| path).collect();
    let mut new: Files = from.files();
    new.retain(|(path, _)| !there.contains(path) && random.below(2) == 0);
    write_all(to, &new);
}

/// One thing that somebody does, if it is possible for them now. What makes it
/// impossible is waited for.
fn act(session: &mut Session, random: &mut Random) {
    let owners = owners_key();
    let is_daily = session.people.me() == BASE.daily.id();
    let (by, plan) = match random.below(7) {
        0 | 1 => (By::Me, Plan::default()),
        2 => (By::Me, set(who(EDITOR), Role::Nobody)),
        3 => (By::Me, set(who(EDITOR), Role::Viewer)),
        4 => (By::Me, adds(OTHER, Role::Editor, &BASE.storage_id)),
        5 if is_daily => (By::Owner(&owners), set(who(ADMIN), Role::Editor)),
        _ => return,
    };
    match session.agree(by, &plan) {
        Ok((stored, _)) => assert!(!hashes(stored).is_empty()),
        Err(NotMade::Waits(Wait::Missing(_))) => {}
        Err(NotMade::Waits(Wait::Unseen(_))) => session.see_removals(),
        Err(NotMade::Refused(Refusal::NotAllowed { .. })) => {}
        // Somebody else has added them before.
        Err(NotMade::NotNew(_)) => {}
        Err(other) => panic!("{other:?}"),
    }
}

/// Everybody acts without having the changes of the others. Then these arrive in
/// any order, and each program makes a new root as soon as it sees that one is
/// due.
fn come_to_rest(admins: &[&'static Identity], seeds: u64) {
    let id = &BASE.storage_id;
    let base = BASE.device();
    let owners = owners_key();
    let mut session = base.open(id, &Key::Identity(&BASE.daily)).unwrap();
    for admin in admins {
        if session.role(admin) < Role::Admin {
            session.change(By::Owner(&owners), &set(admin, Role::Admin));
        }
    }
    drop(session);

    let (mut most, mut made) = (0, 0);
    for seed in 1..=seeds {
        let mut random = Random(seed);
        let devices: Vec<Device> = admins
            .iter()
            .map(|_| Device::new_with(&base.folder))
            .collect();
        let sessions = admins.iter().zip(&devices);
        let sessions = sessions.map(|(me, device)| device.open(id, &Key::Identity(me)).unwrap());
        let mut sessions: Vec<Session> = sessions.collect();
        // Everybody writes under the root that they take for the right one.
        let mut headers: Vec<(Place, FileRef)> = Vec::new();
        let (mut rounds, mut is_quiet) = (0, false);
        while !is_quiet {
            rounds += 1;
            assert!(rounds < 30, "{seed} does not come to rest");
            let count = || -> usize { devices.iter().map(|one| one.folder.files().len()).sum() };
            let there_were = count();
            for session in &mut sessions {
                if rounds < 3 {
                    act(session, &mut random);
                }
                if let Ok(writer) = session.people.may_write(&session.state.notes) {
                    let n = headers.len() as u8;
                    let file = header(n, writer.signer(), writer.root().change);
                    headers.push((place(n), file));
                }
            }
            for (from, to) in devices
                .iter()
                .flat_map(|from| devices.iter().map(move |to| (from, to)))
            {
                match rounds < 6 {
                    true => send_some(&from.folder, &to.folder, &mut random),
                    false => send(&from.folder, &to.folder),
                }
            }
            for session in &mut sessions {
                for file in &headers {
                    let is_new = !session.headers.contains(file);
                    if is_new && (rounds >= 6 || random.below(2) == 0) {
                        session.headers.push(file.clone());
                    }
                }
                let seen = session.headers.clone().into_iter();
                let seen: Vec<_> = seen.map(|(at, file)| (at, Some(file))).collect();
                session.act(|people, desk| people.saw(desk, seen));
                session.refresh().unwrap();
            }
            is_quiet = rounds > 6 && count() == there_were;
        }
        most = most.max(rounds);

        let mut roots = BTreeSet::new();
        for session in &mut sessions {
            session.see_removals();
            roots.insert(session.root().unwrap());
        }
        let [root] = Vec::from_iter(roots)[..] else {
            panic!("{seed}: everybody writes under the same root");
        };
        for session in &sessions {
            only_members_open(session, &root);
        }
        for who in BASE.everybody() {
            let roles: BTreeSet<Role> = sessions.iter().map(|one| one.role(who)).collect();
            assert_eq!(roles.len(), 1, "{seed}");
        }
        made += sessions[0].people.book().changes().len();
    }
    println!("at most {most} rounds, {made} changes");
}

#[test]
fn two_admins_come_to_rest() {
    come_to_rest(&[&BASE.daily, who(ADMIN)], 20);
}

#[test]
fn three_admins_come_to_rest() {
    come_to_rest(&[&BASE.daily, who(ADMIN), who(VIEWER)], 20);
}

/// Everybody presses the same button at the same moment.
#[test]
fn new_roots_made_at_the_same_time_need_no_other() {
    let id = &BASE.storage_id;
    let devices = [(); 2].map(|()| Device::new_with(&BASE.device().folder));
    let [mut one, mut other] = [(&devices[0], &BASE.daily), (&devices[1], who(ADMIN))]
        .map(|(device, me)| device.open(id, &Key::Identity(me)).unwrap());
    for _ in 0..3 {
        let made = [&mut one, &mut other].map(|session| session.change(By::Me, &Plan::default()));
        send(&devices[0].folder, &devices[1].folder);
        send(&devices[1].folder, &devices[0].folder);
        for session in [&mut one, &mut other] {
            session.take_news();
            session.refresh().unwrap();
            assert_eq!(new_roots(&session.take_news()), 0);
        }
        let root = one.root().unwrap();
        assert!(made.contains(&root) && other.root() == Ok(root));
        only_members_open(&one, &root);
    }
}

/// A change that is missing can have removed somebody, who would get the root.
#[test]
fn no_new_root_is_made_while_something_is_missing() {
    let id = &BASE.storage_id;
    let device = BASE.device();
    let elsewhere = Device::new_with(&device.folder);
    let mut session = device.open(id, &Key::Identity(&BASE.daily)).unwrap();
    let mut admin = elsewhere.open(id, &Key::Identity(who(ADMIN))).unwrap();
    session.change(By::Me, &set(who(EDITOR), Role::Nobody));
    admin.change(By::Me, &set(who(VIEWER), Role::Nobody));
    send(&elsewhere.folder, &device.folder);
    let there = header(1, who(ADMIN), UNKNOWN);
    session.act(|people, desk| people.saw(desk, [(place(1), Some(there))]));
    session.take_news();
    session.refresh().unwrap();
    let news = session.take_news();
    assert!(
        news.iter().all(|news| matches!(news, News::Arrived(_))),
        "{news:?}"
    );
    session.answer();
    session.refresh().unwrap();
    assert_eq!(new_roots(&session.take_news()), 1);
    only_members_open(&session, &session.root().unwrap());
}

/// What happens between the last look and the signature.
fn change_while(
    session: &mut Session,
    plan: &Plan,
    meanwhile: impl Fn(&TestDisk),
) -> Result<Stored, NotMade> {
    let told = session.told(By::Me, plan);
    let headers = session.headers.clone();
    session.act(|people, desk| {
        let folder = *desk.store.disk();
        people.change(desk, By::Me, plan, &told, |_, _| {
            meanwhile(folder);
            Ok(AllHeaders {
                files: headers,
                ..AllHeaders::default()
            })
        })
    })
}

#[test]
fn others_can_write_to_the_folder_in_between() {
    let id = &BASE.storage_id;
    let key = Key::Identity(&BASE.daily);
    let remove = set(who(EDITOR), Role::Nobody);
    let elsewhere = Device::new_with(&BASE.device().folder);
    let mut admin = elsewhere.open(id, &Key::Identity(who(ADMIN))).unwrap();
    let theirs = admin.change(By::Me, &adds(OTHER, Role::Editor, id));
    // Something has to be told, or the headers are not asked for twice.
    let prepare = |device: &Device| {
        let mut session = device.open(id, &key).unwrap();
        let root = session.root().unwrap();
        session.write(1, who(EDITOR), UNKNOWN);
        session.write(2, who(EDITOR), root);
        session.take_news();
        (session.root().unwrap(), session.headers)
    };

    // Another Admin adds somebody. Nobody has a root yet that both do not know,
    // so the same operation makes one more.
    let device = BASE.device();
    let (_, headers) = prepare(&device);
    let mut session = device.open(id, &key).unwrap();
    session.headers = headers;
    let stored = change_while(&mut session, &remove, |folder| {
        send(&elsewhere.folder, folder)
    });
    let made = only_one(stored.unwrap());
    let news = session.take_news();
    let arrived: BTreeSet<Id> = news
        .iter()
        .filter_map(|news| match news {
            News::Arrived(changes) => Some(changes.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    let new_root = news.iter().find_map(|news| match news {
        News::NewRoot(change) => Some(*change),
        _ => None,
    });
    let root = session.root().unwrap();
    assert!(new_root == Some(root) && root != made);
    assert_eq!(arrived, [theirs].into());
    assert_eq!(
        [EDITOR, OTHER].map(|n| session.role(who(n))),
        [Role::Nobody, Role::Editor]
    );
    only_members_open(&session, &root);

    // Everything is taken away, or replaced by something else under the same
    // names.
    for content in [None, Some(&b"nothing"[..])] {
        let device = BASE.device();
        let (_, headers) = prepare(&device);
        let mut session = device.open(id, &key).unwrap();
        session.headers = headers;
        let before = device.folder.files();
        let stored = change_while(&mut session, &remove, |folder| {
            for (path, _) in &before {
                folder.remove_file(path).unwrap();
                if let Some(content) = content {
                    folder.create(path, content).unwrap();
                }
            }
        });
        let made = only_one(stored.unwrap());
        assert_eq!(session.root(), Ok(made));
        session.refresh().unwrap();
        // But the ways of whoever is no member any more.
        let count = before.len() - 1;
        let news = session.take_news();
        let is_put_back =
            |news: &News| matches!(news, News::Book(book::News::PutBack(n)) if *n == count);
        assert!(news.iter().any(is_put_back), "{news:?}");
        let there = device.folder.files();
        let is_there = before.iter().filter(|file| there.contains(file));
        assert_eq!(is_there.count(), count);
        only_members_open(&session, &made);
    }
}

/// A change by somebody whose office ends in the same moment has no effect, and
/// the program does not go on as if it had.
#[test]
fn change_after_the_end_of_an_office_has_no_effect() {
    let id = &BASE.storage_id;
    let device = BASE.device();
    let elsewhere = Device::new_with(&device.folder);
    let mut daily = device.open(id, &Key::Identity(&BASE.daily)).unwrap();
    let mut admin = elsewhere.open(id, &Key::Identity(who(ADMIN))).unwrap();
    let owners = owners_key();
    daily.change(By::Owner(&owners), &set(who(ADMIN), Role::Nobody));
    admin.write(1, who(EDITOR), UNKNOWN);
    let stored = change_while(&mut admin, &set(who(EDITOR), Role::Nobody), |folder| {
        send(&device.folder, folder);
    });
    only_one(stored.unwrap());
    assert_eq!(admin.role(who(EDITOR)), Role::Editor);
    assert!(admin.root().is_err());
    assert!(matches!(admin.refresh(), Err(Error::Revoked)));
}

/// What is new and cannot be noted can be lost again, so nothing may depend on
/// it.
#[test]
fn nothing_is_signed_while_the_notes_cannot_be_saved() {
    let id = &BASE.storage_id;
    let device = BASE.device();
    let elsewhere = Device::new_with(&device.folder);
    let mut admin = elsewhere.open(id, &Key::Identity(who(ADMIN))).unwrap();
    admin.change(By::Me, &Plan::default());
    let mut session = device.open(id, &Key::Identity(&BASE.daily)).unwrap();
    send(&elsewhere.folder, &device.folder);
    device.local.fail_after(0, Fault::ReadOnly);
    let before = device.folder.files();
    for plan in [Plan::default(), set(who(EDITOR), Role::Nobody)] {
        let refused = session.agree(By::Me, &plan);
        assert!(
            matches!(refused, Err(NotMade::Waits(Wait::NotSaved))),
            "{refused:?}"
        );
    }
    let ways = session.act(|people, desk| people.set_ways(desk, NewWays::NoRecovery));
    assert!(matches!(ways, Err(NotMade::Waits(Wait::NotSaved))));
    assert_eq!(session.root(), Err(Wait::NotSaved));
    assert!(device.folder.files() == before);
    device.local.resume();
    session.change(By::Me, &set(who(EDITOR), Role::Nobody));
}

/// Ways that another device has made since the last look are replaced too.
#[test]
fn new_ways_replace_those_that_have_just_arrived() {
    let id = &BASE.storage_id;
    let devices = [(); 2].map(|()| Device::new_with(&BASE.device().folder));
    let key = Key::Identity(who(EDITOR));
    let [mut one, mut other] = [&devices[0], &devices[1]].map(|one| one.open(id, &key).unwrap());
    let set = |session: &mut Session, n| {
        let key = recovery_key(n);
        let ways = NewWays::Recovery(&key);
        only_one(
            session
                .act(|people, desk| people.set_ways(desk, ways))
                .unwrap(),
        );
    };
    set(&mut one, 7);
    send(&devices[0].folder, &devices[1].folder);
    set(&mut other, 8);
    assert_eq!([7, 8].map(|n| opened_by(&other, n).len()), [0, 1]);
}

/// The everyday identity says that a later version is needed. The Owner takes
/// the mark from it, and goes on without what it has said.
#[test]
fn owner_ends_the_announcement_of_a_later_version() {
    let id = &BASE.storage_id;
    let device = BASE.device();
    let mut session = device.open(id, &Key::Identity(&BASE.daily)).unwrap();
    let newer = next_version_change(&BASE.daily, id, b"new");
    let hash: Id = Sha256::digest(&newer).into();
    session
        .store
        .put_access_file(&change_file(&hash), &newer)
        .unwrap();
    session.refresh().unwrap();
    assert!(matches!(session.root(), Err(Wait::Newer(_))));
    let plan = Plan {
        people: vec![
            says(&BASE.daily, Role::Admin),
            marked(who(ADMIN), Role::Admin),
        ],
        ..Plan::default()
    };
    let owners = owners_key();
    let (stored, told) = session.agree(By::Owner(&owners), &plan).unwrap();
    // It stays an Admin, and what it has signed can be a removal.
    assert_eq!(told.ends, [BASE.daily.id()].into());
    assert_eq!(told.missing, [What::Change(hash)].into());
    assert_eq!(session.root(), Ok(only_one(stored)));
}

/// Whoever ends or has ended an office is told what was done in it, for the rest
/// has no effect. Nobody but the Owner does that.
#[test]
fn owner_is_told_what_a_lowered_admin_has_done() {
    let id = &BASE.storage_id;
    let device = BASE.device();
    let elsewhere = Device::new_with(&device.folder);
    let mut admin = elsewhere.open(id, &Key::Identity(who(ADMIN))).unwrap();
    let theirs = admin.change(By::Me, &Plan::default());
    send(&elsewhere.folder, &device.folder);
    let mut session = device.open(id, &Key::Identity(&BASE.daily)).unwrap();
    let owners = owners_key();
    let by_owner = By::Owner(&owners);
    let lowers = |session: &mut Session, by, plan: &Plan| {
        let told = session.agree(by, plan).unwrap().1.lowers;
        let told = told
            .into_iter()
            .map(|(who, theirs)| (who, Vec::from_iter(theirs)));
        Vec::from_iter(told)
    };
    let admin = who(ADMIN).id();
    // To give the mark to another, or to make somebody an Admin, lowers nobody.
    let plan = Plan {
        people: vec![
            marked(&BASE.daily, Role::Admin),
            says(who(ADMIN), Role::Admin),
            says(who(VIEWER), Role::Admin),
            says(who(EDITOR), Role::Viewer),
        ],
        ..Plan::default()
    };
    assert_eq!(lowers(&mut session, by_owner, &plan), []);
    let again = || Device::of(&device.folder.files(), &device.local.files());
    let copy = again();
    let mut other = copy.open(id, &Key::Identity(&BASE.daily)).unwrap();
    let take_back = Plan {
        take_back: [theirs].into(),
        ..set(who(ADMIN), Role::Editor)
    };
    assert_eq!(lowers(&mut other, by_owner, &take_back), [(admin, vec![])]);
    for role in [Role::Editor, Role::Viewer] {
        let told = lowers(&mut session, by_owner, &set(who(ADMIN), role));
        assert_eq!(told, [(admin, vec![theirs])]);
    }
    assert_eq!(
        lowers(&mut session, By::Me, &set(who(ADMIN), Role::Nobody)),
        []
    );
}

/// Any header can name a change that is missing, so nothing that a person asks
/// for is done without them.
#[test]
fn without_the_headers_nothing_happens() {
    let owners = owners_key();
    let removes = (By::Me, set(who(EDITOR), Role::Nobody));
    let new_office = (By::Owner(&owners), set(who(EDITOR), Role::Admin));
    for (by, plan) in [removes, new_office, (By::Me, Plan::default())] {
        let device = BASE.device();
        let key = Key::Identity(&BASE.daily);
        let mut session = device.open(&BASE.storage_id, &key).unwrap();
        let before = device.folder.files();
        let nothing = |_: &People<_>, _: &Notes| Err(io::Error::other("no").into());
        let told = ToTell::default();
        let made = session.act(|people, desk| people.change(desk, by, &plan, &told, nothing));
        assert!(matches!(made, Err(NotMade::Failed(Error::Io(_)))));

        // One that cannot be read is told, and one that is says something.
        session.unread = [place(1)].into();
        assert_eq!(session.told(by, &plan).unread, [place(1)].into());
        session.write(2, who(ADMIN), UNKNOWN);
        let made = session.try_change(by, &plan, &told);
        assert!(
            matches!(made, Err(NotMade::Waits(Wait::Missing(_)))),
            "{made:?}"
        );
        assert!(device.folder.files() == before);
    }
}
