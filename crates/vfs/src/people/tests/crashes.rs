//! Whatever fails, and wherever the power goes: nothing has happened or
//! everything, and the program says which.

use super::*;

/// One operation by one of the members.
struct Step {
    name: &'static str,
    who: fn() -> &'static Identity,
    /// What was there before.
    before: fn(&mut Session),
    act: fn(&mut Session) -> Result<Stored, NotMade>,
    /// For each file that is made, whether its effect is there.
    is_done: fn(&Session) -> Vec<bool>,
}

fn daily() -> &'static Identity {
    &BASE.daily
}

/// The Admin has added somebody, who is made a Viewer again by the other steps.
fn admin_has_added(session: &mut Session) {
    let device = Device::new_with(session.store.disk());
    let key = Key::Identity(who(ADMIN));
    let mut admin = device.open(&BASE.storage_id, &key).unwrap();
    admin.change(By::Me, &adds(OTHER, Role::Viewer, &BASE.storage_id));
    send(&device.folder, session.store.disk());
}

fn by_the_owner(session: &mut Session, plan: &Plan) -> Result<Stored, NotMade> {
    let key = owners_key();
    session
        .agree(By::Owner(&key), plan)
        .map(|(stored, _)| stored)
}

fn by_me(session: &mut Session, plan: &Plan) -> Result<Stored, NotMade> {
    session.agree(By::Me, plan).map(|(stored, _)| stored)
}

fn sets(session: &mut Session, ways: NewWays) -> Result<Stored, NotMade> {
    session.act(|people, desk| people.set_ways(desk, ways))
}

/// Whether this recovery key opens each of the two.
fn new_key_opens(session: &Session, n: u8) -> [bool; 2] {
    let key = Secret::from_bytes([n; 32]);
    [&BASE.owner, &BASE.daily].map(|who| {
        let ways = ways_in_use(session.people.book().ways(), &who.id());
        let mut ways = ways.into_iter().flat_map(WaysFile::ways);
        ways.any(|way| way.open(&WayKey::Recovery(&key), 0).is_ok())
    })
}

const STEPS: [Step; 7] = [
    Step {
        name: "add",
        who: daily,
        before: |_| {},
        act: |session| by_me(session, &adds(OTHER, Role::Viewer, &BASE.storage_id)),
        is_done: |session| vec![session.role(who(OTHER)) == Role::Viewer],
    },
    Step {
        name: "remove",
        who: || who(ADMIN),
        before: |_| {},
        act: |session| by_me(session, &set(who(EDITOR), Role::Nobody)),
        is_done: |session| vec![session.role(who(EDITOR)) == Role::Nobody],
    },
    Step {
        name: "raise",
        who: daily,
        before: |_| {},
        act: |session| by_the_owner(session, &set(who(VIEWER), Role::Admin)),
        is_done: |session| vec![session.role(who(VIEWER)) == Role::Admin],
    },
    Step {
        name: "lower and take back",
        who: daily,
        before: admin_has_added,
        act: |session| {
            let changes = session.people.book().changes().values();
            let theirs = changes.filter(|change| change.signer == who(ADMIN).id());
            let plan = Plan {
                take_back: theirs.map(|change| change.hash).collect(),
                ..set(who(ADMIN), Role::Editor)
            };
            by_the_owner(session, &plan)
        },
        is_done: |session| {
            let is_done = session.role(who(ADMIN)) == Role::Editor;
            assert_eq!(session.role(who(OTHER)) == Role::Nobody, is_done);
            vec![is_done]
        },
    },
    Step {
        name: "new root",
        who: daily,
        before: |_| {},
        act: |session| by_me(session, &Plan::default()),
        // The first one, the three who were added, and this.
        is_done: |session| vec![session.people.book().changes().len() == 5],
    },
    Step {
        name: "ways",
        who: || who(EDITOR),
        before: |_| {},
        act: |session| sets(session, NewWays::Recovery(&recovery_key(7))),
        is_done: |session| {
            let ways = ways_in_use(session.people.book().ways(), &who(EDITOR).id());
            // The other way stays.
            let kinds: BTreeSet<bool> = ways
                .into_iter()
                .flat_map(WaysFile::ways)
                .map(|way| way.kind() == WayKind::Recovery)
                .collect();
            assert!(kinds.contains(&false));
            vec![kinds.contains(&true)]
        },
    },
    Step {
        name: "ways of the Owner",
        who: daily,
        before: |_| {},
        act: |session| {
            let (now, new) = (&owners_key(), &recovery_key(7));
            sets(session, NewWays::OfTheOwner { now, new })
        },
        is_done: |session| {
            let [old, new] = [1, 7].map(|n| new_key_opens(session, n));
            // One of the two opens each of them at any time.
            assert_eq!(old, new.map(|opens| !opens));
            new.to_vec()
        },
    },
];

/// The files on both disks when the step begins.
fn before(step: &Step) -> (Files, Files) {
    let device = BASE.device();
    let key = Key::Identity((step.who)());
    let mut session = device.open(&BASE.storage_id, &key).unwrap();
    (step.before)(&mut session);
    session.refresh().unwrap();
    session.root().unwrap();
    drop(session);
    (device.folder.files(), device.local.files())
}

/// The outcomes for which every key was tried. That takes the longest, and what
/// is in a change does not depend on where something failed.
type Tried = BTreeSet<(Vec<bool>, usize)>;

/// What the program has said about the files of an operation.
#[derive(Debug, Default)]
struct Said {
    made: usize,
    not_made: usize,
    unsure: usize,
}

fn said(result: &Result<Stored, NotMade>, files: usize) -> Said {
    match result {
        // Nothing has happened.
        Err(_) => Said {
            not_made: files,
            ..Said::default()
        },
        Ok(stored) => {
            let (made, not_made) = (stored.made.len(), stored.not_made.len());
            let unsure = stored.unclear.len();
            assert_eq!(made + not_made + unsure, files);
            assert!(made == files || stored.trouble.is_some());
            // Otherwise it is an error.
            assert!(not_made < files);
            Said {
                made,
                not_made,
                unsure,
            }
        }
    }
}

/// Compares it with what is there now, and with what was told since.
fn agrees(said: &Said, session: &mut Session, step: &Step, tried: &mut Tried, at: &str) {
    let is_done = step.is_done;
    let done = is_done(session);
    let made = done.iter().filter(|is_done| **is_done).count();
    let not_made = done.len() - made;
    assert!(
        said.made <= made && said.not_made <= not_made,
        "{at}: {said:?}, {done:?}"
    );
    let finished = finished(&session.take_news());
    let now_made = finished.iter().filter(|(_, is_made)| *is_made).count();
    let never = finished.len() - now_made;
    assert!(
        now_made <= made && never <= not_made,
        "{at}: {finished:?}, {done:?}"
    );
    // What was unsure is told.
    assert!(
        finished.len() >= said.unsure,
        "{at}: {said:?}, {finished:?}"
    );

    let root = session
        .root()
        .unwrap_or_else(|wait| panic!("{at}: {wait:?}"));
    let changes = session.people.book().changes().len();
    if tried.insert((done.clone(), changes)) {
        only_members_open(session, &root);
    }
    // Nobody is told twice, and nothing changes any more.
    session.refresh().unwrap();
    assert_eq!(is_done(session), done, "{at}");
    let news = session.take_news();
    assert!(news.is_empty(), "{at}: {news:?}");
    assert_eq!(session.root(), Ok(root), "{at}");
}

type Which = fn(&Device) -> &TestDisk;

const DISKS: [(&str, Which); 2] = [
    ("folder", |device| &device.folder),
    ("local", |device| &device.local),
];

/// The power goes at every operation of either disk.
#[test]
fn after_a_power_loss_nothing_was_done_or_everything() {
    let mut count = 0;
    for step in &STEPS {
        let (folder, local) = before(step);
        let key = Key::Identity((step.who)());
        let mut tried = Tried::new();
        for ((name, disk), seed) in DISKS.iter().flat_map(|disk| (0..3).map(move |n| (disk, n))) {
            let mut outcomes = BTreeSet::new();
            for n in 0.. {
                let at = format!("{}, {name} {n}, seed {seed}", step.name);
                let device = Device::of(&folder, &local);
                let mut session = device.open(&BASE.storage_id, &key).unwrap();
                session.take_news();
                disk(&device).fail_after(n, Fault::PowerLoss);
                let result = (step.act)(&mut session);
                drop(session);
                let is_over = disk(&device).resume();
                device.restart(seed + 3 * n as u64);
                let mut session = device.open_to_look(&BASE.storage_id, &key).unwrap();
                // Who writes now names nothing that the folder has not got.
                if let Ok(root) = session.root() {
                    let folder = Store::new(&device.folder);
                    folder.read_access_file(&change_file(&root), 0).unwrap();
                }
                session.settle();
                let done = (step.is_done)(&session);
                let said = said(&result, done.len());
                agrees(&said, &mut session, step, &mut tried, &at);
                outcomes.insert(done.clone());
                count += 1;
                if is_over {
                    let stored = result.unwrap();
                    assert!(stored.trouble.is_none(), "{at}");
                    assert!(done.iter().all(|is_done| *is_done), "{at}");
                    break;
                }
            }
            // The copy on this device decides, and it is made first.
            assert!(*name == "folder" || outcomes.len() > 1, "{}", step.name);
        }
    }
    println!("{count} power losses");
}

/// What fails at each operation. The program goes on after it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Fails {
    Changing(Fault),
    Reading,
}

fn after_failures(steps: &[Step], fails: &[Fails]) {
    let mut count = 0;
    for step in steps {
        let (folder, local) = before(step);
        let key = Key::Identity((step.who)());
        let mut tried = Tried::new();
        let ways_to_fail = DISKS
            .iter()
            .flat_map(|disk| fails.iter().map(move |one| (disk, *one)));
        for ((name, disk), fails) in ways_to_fail {
            for n in 0.. {
                let at = format!("{}, {name} {n}, {fails:?}", step.name);
                let device = Device::of(&folder, &local);
                let mut session = device.open(&BASE.storage_id, &key).unwrap();
                session.take_news();
                match fails {
                    Fails::Changing(fault) => disk(&device).fail_after(n, fault),
                    Fails::Reading => disk(&device).fail_read_after(n),
                }
                let result = (step.act)(&mut session);
                // Nothing is written as long as something is wrong with it. No file
                // needs ways to sign in that are not in the folder.
                if let Ok(stored) = &result
                    && stored.trouble.is_some()
                    && fails == ONLY_READ
                {
                    let refused = session.root();
                    let waits = matches!(refused, Err(Wait::NotStored | Wait::NotSaved));
                    let mut made = stored.made.iter();
                    let is_change = made.any(|file| file.kind == AccessKind::Change);
                    assert_eq!(waits, is_change || *name == "local", "{at}: {refused:?}");
                }
                // A disk that takes nothing stays so until then.
                let is_fine = matches!(&result, Ok(stored) if stored.trouble.is_none());
                let is_over = disk(&device).resume() && (fails != ONLY_READ || is_fine);
                let is_done = (step.is_done)(&session);
                let said = said(&result, is_done.len());
                // This view has it already.
                assert!(!is_fine || is_done.iter().all(|is_done| *is_done), "{at}");
                session.refresh().unwrap();
                // It was told with the error.
                assert!(result.is_ok() || finished(&session.news).is_empty());
                agrees(&said, &mut session, step, &mut tried, &at);
                let done = (step.is_done)(&session);
                drop(session);

                device.restart(n as u64);
                let mut session = device.open(&BASE.storage_id, &key).unwrap();
                assert_eq!((step.is_done)(&session), done, "{at}");
                agrees(&Said::default(), &mut session, step, &mut tried, &at);
                count += 1;
                if is_over {
                    let stored = result.unwrap();
                    assert!(stored.trouble.is_none(), "{at}");
                    assert!(done.iter().all(|is_done| *is_done), "{at}");
                    break;
                }
            }
        }
    }
    println!("{count} failed operations");
}

const ONLY_READ: Fails = Fails::Changing(Fault::ReadOnly);

#[test]
fn after_a_failed_operation_the_program_says_what_was_done() {
    let fails = [Fault::Once, Fault::Elsewhere].map(Fails::Changing);
    after_failures(&STEPS, &fails);
}

/// It is full, or may only be read. That goes for the notes too.
#[test]
fn where_nothing_can_be_written_the_program_says_what_was_done() {
    after_failures(&STEPS, &[ONLY_READ]);
}

#[test]
fn after_a_failed_read_the_program_says_what_was_done() {
    // One of each kind: a change with ways, one that depends on much, and two
    // files.
    for n in [0, 3, 6] {
        after_failures(&STEPS[n..=n], &[Fails::Reading]);
    }
}

/// The names of the storages of which there is a state on this device.
fn states(device: &Device) -> Vec<[u8; 16]> {
    let files = device.local.files().into_iter();
    let states = files.filter_map(|(path, _)| {
        let id = path.strip_suffix("/state.log")?;
        HEXLOWER.decode(id.as_bytes()).ok()?.try_into().ok()
    });
    states.collect()
}

/// Either there is a storage, and a state that leads to it, or it can be made
/// again in the same place. What `create` has said is true, and never are there
/// two that could both be finished.
#[test]
fn storage_is_made_whole_or_not_at_all() {
    let owners = owners_key();
    let key = Key::Recovery(&owners);
    let faults = [Fault::Once, Fault::Elsewhere, Fault::ReadOnly].map(|fault| (Some(fault), 0));
    let power = (0..3).map(|seed| (Some(Fault::PowerLoss), seed));
    let faults = faults.into_iter().chain(power).chain([(None, 0)]);
    let cases = faults.flat_map(|fault| DISKS.iter().map(move |disk| (disk, fault)));
    let mut said = BTreeSet::new();
    for ((name, disk), (fault, seed)) in cases {
        for n in 0.. {
            let at = format!("{name} {n}, {fault:?}, seed {seed}");
            let device = Device::new();
            match fault {
                Some(fault) => disk(&device).fail_after(n, fault),
                None => disk(&device).fail_read_after(n),
            }
            let found = |in_spite_of: &BTreeSet<AccessFile>| {
                let key = recovery_key(1);
                let founded = found_in_spite_of(&device, Some(&key), Role::Editor, in_spite_of);
                founded.map(|one| (one.storage_id, one.trouble))
            };
            let founded = found(&BTreeSet::new());
            let is_over = disk(&device).resume();
            let is_fine = matches!(founded, Ok((_, None)));
            // Half of them try again before the power goes, too.
            let left = || Traces::read(&Store::new(&device.folder)).map_or_default(|one| one.ways);
            let again = (n % 2 == 0).then(|| found(&left()));
            let again = again.map(|again| again.map(|(id, _)| id));
            if fault == Some(Fault::PowerLoss) || n % 3 == 0 {
                device.restart(seed + 3 * n as u64);
            }

            let there: Vec<[u8; 16]> = states(&device);
            let opens = |id: &[u8; 16]| match device.open(id, &key) {
                Ok(mut session) => {
                    let finished = finished(&session.take_news());
                    assert!(finished.iter().all(|(_, is_made)| *is_made), "{at}");
                    session.root().unwrap();
                    session.change(By::Owner(&owners), &set(who(OTHER), Role::Admin));
                    session.root().unwrap();
                    true
                }
                Err(Error::NoStorage | Error::NotComplete) => false,
                Err(other) => panic!("{at}: {other:?}"),
            };
            let open: Vec<[u8; 16]> = there.into_iter().filter(opens).collect();
            assert!(open.len() < 2, "{at}: two were finished");
            let mut only = open.first().copied();
            let what = match &founded {
                Ok((id, trouble)) => {
                    assert_eq!(only, Some(*id), "{at}");
                    if trouble.is_some() {
                        "made, trouble"
                    } else {
                        "made"
                    }
                }
                Err(Error::Unfinished(id)) => {
                    assert!(
                        only.is_none_or(|only| only == *id || again.is_some()),
                        "{at}"
                    );
                    if only.is_some() {
                        "unfinished, made"
                    } else {
                        "unfinished, not made"
                    }
                }
                Err(_) => {
                    assert!(only.is_none() || again.is_some(), "{at}");
                    "not made"
                }
            };
            said.insert(what);
            match again {
                Some(Ok(id)) => assert_eq!(only, Some(id), "{at}"),
                Some(Err(Error::Unfinished(id))) => {
                    let (Ok((one, Some(_))) | Err(Error::Unfinished(one))) = &founded else {
                        panic!("{at}: {founded:?}");
                    };
                    assert_eq!(*one, id, "{at}");
                }
                Some(Err(Error::StorageExists)) => assert!(founded.is_ok(), "{at}"),
                Some(Err(other)) => panic!("{at}: {other:?}"),
                None => {}
            }
            if only.is_none() {
                // Not even a part of a change, so nobody else can take it for a
                // storage.
                let traces = Traces::read(&Store::new(&device.folder));
                assert!(!traces.unwrap_or_default().has_changes, "{at}");
                let (id, trouble) = found(&left()).unwrap();
                assert!(trouble.is_none(), "{at}");
                only = Some(id);
            }
            let traces = Traces::read(&Store::new(&device.folder)).unwrap();
            assert_eq!(traces.storages, only.into_iter().collect(), "{at}");
            if is_over && is_fine || fault == Some(Fault::ReadOnly) && is_fine {
                break;
            }
            assert!(n < 80, "{at}");
        }
    }
    let all = ["made", "made, trouble", "not made", "unfinished, made"];
    assert!(all.iter().all(|what| said.contains(what)), "{said:?}");
}

/// The disk says that the copy of the first change could not be written. So it is
/// certain that there is no storage, and another one can be made. One that is
/// damaged says the same.
#[test]
fn storage_without_a_copy_of_its_first_change_was_not_made() {
    let device = Device::new();
    let founding = Founding {
        recovery_key: None,
        ways: &[NewWay::KeyFile(&DAILY_FILE)],
        role: Role::Editor,
        padding: true,
        in_spite_of: &BTreeSet::new(),
    };
    let store = Store::new(&device.folder);
    let made = create(&store, &device.local, &founding, |storage_id, notes| {
        let state = State::create(&device.local, storage_id, notes);
        device.local.fail_after(0, Fault::Once);
        Ok(state?)
    });
    assert!(!device.local.resume());
    let e = made.map(drop).unwrap_err();
    assert!(matches!(e, Error::Io(_)), "{e:?}");

    let id = HEXLOWER.encode(&states(&device)[0]);
    let copy = format!("{id}/{}", change_file(&[9; 32]).path());
    device.local.create_private(&copy, b"a change").unwrap();
    let left = Traces::read(&store).unwrap().ways;
    found_in_spite_of(&device, None, Role::Editor, &left).unwrap();
}

/// Goes through `settle` with a power loss at every operation. `check` gets the
/// session after that, and what was told in it.
fn power_goes_while_settling(folder: &Files, local: &Files, check: impl Fn(&mut Session, &[News])) {
    let key = Key::Identity(&BASE.daily);
    for ((_, disk), seed) in DISKS.iter().flat_map(|disk| (0..3).map(move |n| (disk, n))) {
        for n in 0.. {
            let device = Device::of(folder, local);
            let mut session = device.open_to_look(&BASE.storage_id, &key).unwrap();
            disk(&device).fail_after(n, Fault::PowerLoss);
            session.settle();
            let mut news = session.take_news();
            drop(session);
            let is_over = disk(&device).resume();
            device.restart(seed + 3 * n as u64);
            let mut session = device.open(&BASE.storage_id, &key).unwrap();
            if !is_over {
                // What was on the screen when the power went.
                news.clear();
            }
            news.extend(session.take_news());
            check(&mut session, &news);
            session.refresh().unwrap();
            let after = session.take_news();
            assert!(finished(&after).is_empty() && new_roots(&after) == 0);
            if is_over {
                break;
            }
        }
    }
}

/// What was interrupted is finished, however often.
#[test]
fn power_can_go_again_while_the_program_finishes() {
    let key = Key::Identity(&BASE.daily);
    let device = BASE.device();
    let mut session = device.open(&BASE.storage_id, &key).unwrap();
    device.folder.fail_after(1, Fault::ReadOnly);
    let stored = by_me(&mut session, &set(who(EDITOR), Role::Nobody)).unwrap();
    assert!(stored.made.len() == 1 && stored.trouble.is_some());
    device.folder.resume();
    // Another one was noted, and there is no copy of it.
    let lost = change_file(&[3; 32]);
    session.state.notes.makes(&lost);
    session.state.save().unwrap();
    drop(session);
    let made = change_file(&stored.made[0].hash);
    let (folder, local) = (device.folder.files(), device.local.files());
    assert!(folder.iter().all(|(path, _)| *path != made.path()));
    power_goes_while_settling(&folder, &local, |session, news| {
        assert_eq!(session.role(who(EDITOR)), Role::Nobody);
        assert_eq!(session.root(), Ok(made.hash));
        let finished = finished(news);
        // Nothing is told only if all of it was done before the power went.
        let all = [(lost, false), (made, true)];
        assert!(finished.iter().all(|one| all.contains(one)), "{finished:?}");
        assert!(finished.len() != 1, "{finished:?}");
    });
}

/// A change names the one before it. Without that one other devices would ask
/// their person about it.
#[test]
fn change_waits_until_the_one_before_it_is_in_the_folder() {
    let device = BASE.device();
    let key = Key::Identity(&BASE.daily);
    let mut session = device.open(&BASE.storage_id, &key).unwrap();
    let made = [(EDITOR, Fault::ReadOnly), (VIEWER, Fault::Once)].map(|(n, fault)| {
        device.folder.fail_after(0, fault);
        let stored = by_me(&mut session, &set(who(n), Role::Nobody)).unwrap();
        device.folder.resume();
        assert!(stored.trouble.is_some());
        stored.made[0]
    });
    let is_there = |file: &AccessFile| {
        let mut files = device.folder.files().into_iter();
        files.any(|(path, _)| path == file.path())
    };
    assert_eq!(made.each_ref().map(is_there), [false, false]);
    session.refresh().unwrap();
    assert_eq!(made.each_ref().map(is_there), [true, true]);
    assert_eq!(session.root(), Ok(made[1].hash));
}

/// Something has the name of a file with ways, so it never gets into the folder.
/// No change depends on it: a removal is there at once, and files are written.
#[test]
fn new_password_that_cannot_be_stored_holds_back_no_removal() {
    let device = BASE.device();
    let key = Key::Identity(&BASE.daily);
    let mut session = device.open(&BASE.storage_id, &key).unwrap();
    device.folder.fail_after(0, Fault::ReadOnly);
    let new = NewWays::Password {
        text: "new",
        key_file: None,
        cost: COST,
        old: NobodyElseKnowsIt,
        effort: EFFORT,
    };
    let password = sets(&mut session, new).unwrap().made[0];
    device.folder.resume();
    device.folder.create_dir(&password.path()).unwrap();
    session.refresh().unwrap();
    assert!(session.root().is_ok());

    let removal = by_me(&mut session, &set(who(EDITOR), Role::Nobody)).unwrap();
    assert!(removal.trouble.is_some());
    let files = device.folder.files();
    let is_there = |file: &AccessFile| files.iter().any(|(path, _)| *path == file.path());
    assert_eq!(
        [removal.made[0], password].map(|file| is_there(&file)),
        [true, false]
    );
    assert_eq!(session.root(), Ok(removal.made[0].hash));
}

/// When ways are replaced that are only on this device.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Replaces {
    /// While the folder works again.
    Now,
    /// While it still refuses everything.
    Before,
    /// The same, and it has failed after the first of two copies.
    OnlyFirst,
}

/// Whoever replaces ways to sign in that have never been in the folder can have a
/// reason: a password was mistyped, or others know it. So these are not put there
/// any more. All the same the ones that are there do not stay in use on another
/// device, and those of the Owner are the last to be replaced.
#[test]
fn ways_that_were_given_up_never_get_into_the_folder() {
    let id = &BASE.storage_id;
    let mut outcomes = BTreeSet::new();
    let whose = [vec![who(EDITOR)], vec![&BASE.daily, &BASE.owner]];
    let whens = [Replaces::Now, Replaces::Before, Replaces::OnlyFirst];
    let cases = whose
        .iter()
        .flat_map(|whose| whens.map(|when| (whose, when)));
    for (whose, when) in cases {
        if when == Replaces::OnlyFirst && whose.len() == 1 {
            continue;
        }
        let me = Key::Identity(whose[0]);
        let sets_key = |session: &mut Session, now: u8, new: u8| {
            let (now, new) = (&Secret::from_bytes([now; 32]), &recovery_key(new));
            let ways = match whose.len() {
                1 => NewWays::Recovery(new),
                _ => NewWays::OfTheOwner { now, new },
            };
            sets(session, ways)
        };
        // Which of the keys opens each of them on a device that has only the
        // folder.
        let opening = |device: &Device| -> Vec<u8> {
            let book = Book::look_only(&Store::new(&device.folder), id).unwrap();
            let key_of = |who: &&Identity| {
                let files = ways_in_use(book.ways(), &who.id());
                let opens = |n: &u8| {
                    let key = Secret::from_bytes([*n; 32]);
                    let mut ways = files.iter().flat_map(|file| file.ways());
                    ways.any(|way| way.open(&WayKey::Recovery(&key), 0).is_ok())
                };
                let keys: Vec<u8> = [1, 5, 7].into_iter().filter(opens).collect();
                let [key] = keys[..] else {
                    panic!("{keys:?} open the same person");
                };
                key
            };
            whose.iter().map(key_of).collect()
        };

        // Key 1 is in the folder, 5 is only on this device, and 7 replaces it.
        let base = BASE.device();
        let mut session = base.open(id, &me).unwrap();
        if whose.len() == 1 {
            hashes(sets_key(&mut session, 1, 1).unwrap());
        }
        base.folder.fail_after(0, Fault::ReadOnly);
        let given_up = sets_key(&mut session, 1, 5).unwrap().made;
        assert_eq!(given_up.len(), whose.len());
        session.take_news();
        drop(session);
        let (folder, mut local) = (base.folder.files(), base.local.files());
        let expected = match when {
            Replaces::Now => 0,
            Replaces::Before => whose.len(),
            Replaces::OnlyFirst => 1,
        };
        for n in 0.. {
            let device = Device::of(&folder, &local);
            let mut session = device.open_to_look(id, &me).unwrap();
            device.folder.fail_after(0, Fault::ReadOnly);
            match when {
                Replaces::Now => break,
                Replaces::Before => {}
                Replaces::OnlyFirst => device.local.fail_after(n, Fault::Once),
            }
            let made = sets_key(&mut session, 5, 7).map_or(0, |stored| stored.made.len());
            if made == expected {
                // In the order in which they were begun, and only now.
                let news = session.take_news();
                let replaced = news.iter().filter_map(|news| match news {
                    News::Replaced(file) => Some(*file),
                    _ => None,
                });
                assert_eq!(replaced.collect::<Vec<_>>(), given_up[..made]);
                local = device.local.files();
                break;
            }
        }
        assert!(opening(&base).iter().all(|key| *key == 1));

        for ((name, disk), seed) in DISKS.iter().flat_map(|disk| (0..3).map(move |n| (disk, n))) {
            for n in 0.. {
                let at = format!("{name} {n}, seed {seed}, {when:?}");
                let device = Device::of(&folder, &local);
                let mut session = device.open_to_look(id, &me).unwrap();
                disk(&device).fail_after(n, Fault::PowerLoss);
                match when {
                    Replaces::Now => drop(sets_key(&mut session, 5, 7)),
                    _ => session.settle(),
                }
                let mut news = session.take_news();
                drop(session);
                let is_over = disk(&device).resume();
                device.restart(seed + 3 * n as u64);

                let on_the_way = opening(&device);
                if let [daily, owner] = on_the_way[..] {
                    assert!(owner == 1 || daily > 1, "{at}: {on_the_way:?}");
                    assert!(owner < 7 || daily == 7, "{at}: {on_the_way:?}");
                }
                let mut session = device.open(id, &me).unwrap();
                news.extend(session.take_news());
                let done = opening(&device);
                for (file, key) in given_up.iter().zip(&done) {
                    let folder = device.folder.files().into_iter();
                    let is_there = folder.map(|(path, _)| path).any(|path| path == file.path());
                    let is_told = |news: &News| matches!(news, News::Replaced(one) if one == file);
                    assert_eq!(
                        (is_there, *key),
                        if is_there { (true, 5) } else { (false, 7) }
                    );
                    let is_due = !is_there && when == Replaces::Now;
                    assert_eq!(news.iter().any(is_told), is_due, "{at}");
                    assert!(!finished(&news).contains(&(*file, false)), "{at}");
                }
                // The same again with the key that opens the Owner puts everything
                // right.
                let now = *done.last().unwrap();
                drop(sets_key(&mut session, now, 7).unwrap());
                outcomes.insert(done);
                assert!(opening(&device).iter().all(|key| *key == 7), "{at}");
                if is_over {
                    break;
                }
            }
        }
    }
    // Between the two copies too.
    let all = [vec![5], vec![7], vec![5, 5], vec![7, 5], vec![7, 7]];
    assert_eq!(outcomes, all.into());
}

/// Otherwise there would be two in the same place. Not every sync client keeps an
/// empty directory, and the ways can come later.
#[test]
fn storage_that_was_begun_is_found_by_whatever_is_left_in_the_folder() {
    for has_ways in [true, false] {
        // The change is the first thing that the folder does not take.
        let begins = |n| {
            let device = Device::new();
            device.folder.fail_after(n, Fault::ReadOnly);
            let founded = found(&device, None, Role::Editor).ok()?;
            assert!(founded.trouble.is_some());
            let id = founded.storage_id;
            drop(founded);
            Some((device, id))
        };
        let (device, id) = (0..).find_map(begins).unwrap();
        device.folder.resume();
        match has_ways {
            true => {
                let folder = Store::new(&device.folder);
                folder.remove_directory(&id).unwrap();
            }
            false => {
                for (path, _) in device.folder.files() {
                    device.folder.remove_file(&path).unwrap();
                }
            }
        }
        let refused = found(&device, None, Role::Editor).map(drop).err();
        assert!(matches!(refused, Some(Error::Unfinished(begun)) if begun == id));
    }
}

/// The disk has damaged the copy of a change before the program could finish.
#[test]
fn interrupted_change_with_a_damaged_copy_is_taken_from_the_folder() {
    let key = Key::Identity(&BASE.daily);
    for is_in_folder in [true, false] {
        let device = BASE.device();
        let mut session = device.open(&BASE.storage_id, &key).unwrap();
        device.folder.fail_after(0, Fault::ReadOnly);
        let stored = by_me(&mut session, &set(who(EDITOR), Role::Nobody)).unwrap();
        device.folder.resume();
        drop(session);
        let file = stored.made[0];
        let copy = format!("{}/{}", HEXLOWER.encode(&BASE.storage_id), file.path());
        if is_in_folder {
            let bytes = device.local.read(&copy, u64::MAX).unwrap();
            let folder = Store::new(&device.folder);
            folder.put_access_file(&file, &bytes).unwrap();
        }
        device.local.write_at(&copy, 100, b"other").unwrap();
        let mut session = device.open(&BASE.storage_id, &key).unwrap();
        let news = finished(&session.take_news());
        assert_eq!(news, [(file, is_in_folder)]);
        let is_gone = session.role(who(EDITOR)) == Role::Nobody;
        assert_eq!(is_gone, is_in_folder);
        if !is_in_folder {
            // It was there once, and somebody can have it.
            let Err(Wait::Missing(missing)) = session.root() else {
                panic!("it is lost");
            };
            assert_eq!(missing[0].traces, [book::Trace::Lost]);
            // It is to be decided first, not told as something that is only
            // missing after the change.
            let refused = by_me(&mut session, &Plan::default());
            assert!(matches!(refused, Err(NotMade::Waits(Wait::Missing(_)))));
            session.answer();
        }
        session.root().unwrap();
    }
}

/// What the program calls made has a copy that a power loss leaves, also if it
/// was a flush that had failed and the folder takes nothing.
#[test]
fn change_that_was_made_is_never_lost() {
    let step = &STEPS[1];
    let (folder, local) = before(step);
    let key = Key::Identity((step.who)());
    let mut made = 0;
    for seed in 0..3 {
        for n in 0.. {
            let device = Device::of(&folder, &local);
            let mut session = device.open(&BASE.storage_id, &key).unwrap();
            device.folder.fail_after(0, Fault::ReadOnly);
            device.local.fail_after(n, Fault::Once);
            let result = (step.act)(&mut session);
            drop(session);
            let is_over = device.local.resume();
            device.restart(seed + 3 * n as u64);
            let session = device.open(&BASE.storage_id, &key).unwrap();
            let is_done = (step.is_done)(&session)[0];
            match result {
                Ok(stored) if !stored.made.is_empty() => {
                    assert!(is_done, "{n}, {seed}");
                    made += 1;
                }
                Ok(stored) => assert!(stored.trouble.is_some()),
                Err(_) => assert!(!is_done, "{n}, {seed}"),
            }
            if is_over {
                break;
            }
        }
    }
    assert!(made > 3);
}

/// A copy that was interrupted before its last flush can be read, and still be
/// gone after the next power loss.
#[test]
fn copy_that_was_never_flushed_is_made_again() {
    let bytes = b"any change";
    let file = change_file(&Sha256::digest(bytes).into());
    let dir = format!("{}/config", HEXLOWER.encode(&BASE.storage_id));
    for seed in 0..8 {
        let device = BASE.device();
        let mut state = open_state(&device.local, &BASE.storage_id)
            .unwrap()
            .unwrap();
        state.notes.makes(&file);
        let copy = format!("{dir}/{}", file.path().split_once('/').unwrap().1);
        device.local.create_private(&copy, bytes).unwrap();
        device.folder.fail_after(0, Fault::ReadOnly);
        let store = Store::new(&device.folder);
        let mut desk = Desk {
            store: &store,
            state: &mut state,
            now_ms: 1,
            tell: &mut |_| {},
        };
        let copies = Copies::new(&device.local, &BASE.storage_id);
        assert_eq!(finish(&mut desk, &copies, vec![file]).made, [file]);
        device.restart(seed);
        assert_eq!(copies.read(&file, 0).unwrap(), bytes);
    }
}

/// A root whose change could not be read is opened as soon as it can be.
#[test]
fn roots_that_could_not_be_read_are_opened_at_the_next_look() {
    let key = Key::Identity(&BASE.daily);
    let device = BASE.device();
    let mut session = device.open(&BASE.storage_id, &key).unwrap();
    let old = session.root().unwrap();
    let set_readable = |is_readable: bool| {
        for disk in [&device.folder, &device.local] {
            for (path, _) in disk.files() {
                disk.set_readable(&path, is_readable || !path.ends_with(".clc"));
            }
        }
    };
    set_readable(false);
    // Its root is there, and hands on no other.
    session.put_change(&by_admin(&session, Vec::new(), &[]));
    for is_readable in [false, true] {
        if is_readable {
            set_readable(true);
        }
        session.act(|people, desk| people.look(desk)).unwrap();
        let has_root = Access::root(&session.people, &old).is_some();
        assert_eq!(has_root, is_readable);
    }
}

/// The new recovery key is stored for three identities of the Owner's person: the
/// Owner, the everyday identity, and one that was it before. Wherever that was
/// interrupted, a person who tries again is not told that an old key is of no use
/// while it opens somebody.
#[test]
fn interrupted_recovery_key_is_never_taken_for_replaced() {
    let id = &BASE.storage_id;
    let device = BASE.device();
    gets_the_owners_key(&device, ADMIN);
    // Another person, whose key is nobody else's business.
    let theirs = [NewWay::Recovery(&recovery_key(8))];
    let theirs = replace_ways(who(EDITOR), id, &[], |_| false, &theirs).unwrap();
    let store = Store::new(&device.folder);
    store
        .put_access_file(&ways_file(&theirs.hash), &theirs.bytes)
        .unwrap();
    let key = Key::Identity(&BASE.daily);
    let mut session = device.open(id, &key).unwrap();
    let owners = owners_key();
    for [to, from] in [[who(ADMIN), &BASE.daily], [&BASE.daily, who(ADMIN)]] {
        let plan = Plan {
            people: vec![marked(to, Role::Admin), says(from, Role::Admin)],
            ..Plan::default()
        };
        session.change(By::Owner(&owners), &plan);
    }
    drop(session);
    let (folder, local) = (device.folder.files(), device.local.files());
    let set = |session: &mut Session, now: u8, new: u8| {
        let (now, new) = (&Secret::from_bytes([now; 32]), &recovery_key(new));
        sets(session, NewWays::OfTheOwner { now, new })
    };
    let owner = BASE.owner.id();
    let all: BTreeSet<Id> = [owner, BASE.daily.id(), who(ADMIN).id()].into();

    // Who has the new key when it is tried again, and what comes of it.
    let mut seen: BTreeMap<usize, BTreeSet<&str>> = BTreeMap::new();
    let mut tried = BTreeSet::new();
    for ((_, disk), seed) in DISKS.iter().flat_map(|disk| (0..3).map(move |n| (disk, n))) {
        for n in 0.. {
            let device = Device::of(&folder, &local);
            let mut session = device.open(id, &key).unwrap();
            disk(&device).fail_after(n, Fault::PowerLoss);
            let stored = set(&mut session, 1, 7);
            drop(session);
            let is_over = disk(&device).resume();
            device.restart(seed + 3 * n as u64);
            drop(device.open(id, &key).unwrap());
            let (folder, local) = (device.folder.files(), device.local.files());

            // What comes of a retry depends on nothing else.
            let session = device.open_to_look(id, &key).unwrap();
            let retries = match tried.insert([1, 7].map(|n| opened_by(&session, n))) {
                true => &[(1, 7), (7, 7), (1, 9), (7, 9)][..],
                false => &[],
            };
            drop(session);
            for &(now, new) in retries {
                for me in [&BASE.daily, &BASE.owner, who(ADMIN)] {
                    let device = Device::of(&folder, &local);
                    let mut session = device.open(id, &Key::Identity(me)).unwrap();
                    let before = [1, 7].map(|n| opened_by(&session, n));
                    // The Owner is the last one.
                    assert!(before[0].contains(&owner) || before[0].is_empty());
                    assert_eq!(&before[0] | &before[1], all);
                    let stored = set(&mut session, now, new);
                    let after = [1, 7].map(|n| opened_by(&session, n));
                    let outcome = match stored {
                        Ok(stored) => {
                            assert!(stored.trouble.is_none() && stored.not_made.is_empty());
                            let named = stored.older_key.into_iter().collect();
                            // Everybody else has the new one alone.
                            assert_eq!(opened_by(&session, new), &all - &named);
                            assert!(!named.contains(&owner) && !named.contains(&BASE.daily.id()));
                            for (_, opens) in
                                [1, 7].into_iter().zip(&after).filter(|(n, _)| *n != new)
                            {
                                assert!(opens.is_subset(&named), "{opens:?}");
                            }
                            assert!(after[0].is_empty());
                            if named.is_empty() { "done" } else { "named" }
                        }
                        Err(NotMade::ClosedTo(closed)) => {
                            assert_eq!(closed, [BASE.daily.id()]);
                            assert_eq!(after, before);
                            "closed"
                        }
                        Err(NotMade::Failed(Error::WrongKey)) => {
                            assert_eq!(after, before);
                            let opens = if now == 1 { &before[0] } else { &before[1] };
                            assert!(!opens.contains(&owner));
                            "wrong"
                        }
                        Err(other) => panic!("{other:?}"),
                    };
                    // With the old key as long as it opens the Owner.
                    let is_open = before[0].contains(&owner);
                    if (now, new) == (1, 7) {
                        assert_eq!(outcome, if is_open { "done" } else { "wrong" });
                    }
                    seen.entry(before[1].len()).or_default().insert(outcome);
                    let theirs = opened_by(&session, 8);
                    assert_eq!(theirs, [who(EDITOR).id()].into());
                }
            }
            if is_over {
                assert_eq!(stored.unwrap().made.len(), 3);
                break;
            }
        }
    }
    let half = [(0, vec!["done", "wrong"]), (3, vec!["done", "wrong"])];
    for (count, outcomes) in half {
        assert_eq!(seen[&count], outcomes.into_iter().collect());
    }
    assert!(seen.contains_key(&1) && seen.contains_key(&2), "{seen:?}");
}

/// Two Admins have removed somebody at the same time, so nobody has a root that
/// both do not know.
#[test]
fn new_root_that_is_due_is_made_once() {
    let key = Key::Identity(&BASE.daily);
    let device = BASE.device();
    let elsewhere = Device::new_with(&device.folder);
    let mut session = device.open(&BASE.storage_id, &key).unwrap();
    let mut admin = elsewhere
        .open(&BASE.storage_id, &Key::Identity(who(ADMIN)))
        .unwrap();
    session.change(By::Me, &set(who(EDITOR), Role::Nobody));
    admin.change(By::Me, &set(who(VIEWER), Role::Nobody));
    drop(session);
    send(&elsewhere.folder, &device.folder);
    let (folder, local) = (device.folder.files(), device.local.files());
    let there_were = changes_in(&folder).len();
    power_goes_while_settling(&folder, &local, |session, news| {
        assert_eq!(session.people.book().changes().len(), there_were + 1);
        let mut finished = finished(news);
        finished.retain(|(_, is_made)| *is_made);
        assert!(finished.len() + new_roots(news) <= 1, "{news:?}");
        only_members_open(session, &session.root().unwrap());
    });

    // Where it cannot be stored, it is told and tried again.
    let mut failed = 0;
    for n in 0..12 {
        let device = Device::of(&folder, &local);
        let mut session = device.open_to_look(&BASE.storage_id, &key).unwrap();
        device.local.fail_after(n, Fault::ReadOnly);
        session.settle();
        let news = session.take_news();
        let has_failed = |news: &&News| matches!(news, News::NoNewRoot(NotMade::Failed(_)));
        failed += news.iter().filter(has_failed).count();
        device.local.resume();
        session.refresh().unwrap();
        // Nothing is called made that is not there.
        let is_there = |news: &News| match news {
            News::NewRoot(change) => session.people.book().changes().contains_key(change),
            _ => true,
        };
        assert!(news.iter().all(is_there));
        let changes = session.people.book().changes().len();
        assert_eq!(changes, there_were + 1, "{news:?}");
        only_members_open(&session, &session.root().unwrap());
    }
    assert!(failed > 0);
}

/// The answer of a person is asked for again or it holds.
#[test]
fn answers_are_kept_once_the_program_says_so() {
    let key = Key::Identity(&BASE.daily);
    for (fault, seed) in [
        (Fault::Once, 0),
        (Fault::PowerLoss, 1),
        (Fault::PowerLoss, 2),
    ] {
        for n in 0.. {
            let device = BASE.device();
            let mut session = device.open(&BASE.storage_id, &key).unwrap();
            let there = header(1, who(EDITOR), UNKNOWN);
            session.act(|people, desk| people.saw(desk, [(place(1), Some(there))]));
            let Err(Wait::Missing(missing)) = session.root() else {
                panic!("nothing is missing");
            };
            device.local.fail_after(n, fault);
            let answered = session.act(|people, desk| people.go_on_without(desk, &missing));
            assert!(answered.is_ok() || session.root().is_err());
            drop(session);
            let is_over = device.local.resume();
            device.restart(seed);
            let session = device.open(&BASE.storage_id, &key).unwrap();
            assert!(answered.is_err() || session.root().is_ok());
            if is_over {
                break;
            }
        }
    }
}
