//! Whom a key opens, and what is said if it opens nobody, several, or a part of
//! the storage is not here. And whom an old one still opens after a new one was
//! made.

use super::*;

/// A new file with these ways, beside those that this person has.
fn gives_ways(device: &Device, n: u8, ways: &[NewWay<'_>]) {
    let ways = replace_ways(who(n), &BASE.storage_id, &[], |_| false, ways).unwrap();
    let folder = Store::new(&device.folder);
    let file = ways_file(&ways.hash);
    folder.put_access_file(&file, &ways.bytes).unwrap();
}

fn with_password(text: &str, cost: Argon2Cost) -> NewWay<'_> {
    NewWay::Password {
        text,
        key_file: None,
        cost,
    }
}

fn tries(text: &str, max_memory_kib: u32, max_attempts: u32) -> Key<'_> {
    Key::Password {
        password: text,
        keyfile: None,
        max_memory_kib,
        max_attempts,
    }
}

const DEAR: Argon2Cost = Argon2Cost {
    m_kib: COST.m_kib + 1,
    ..COST
};

fn fingerprint(n: u8) -> [u8; FINGERPRINT_LEN] {
    PublicKeys::of(who(n)).fingerprint()
}

/// By the numbers of the members, in the order of the offers.
fn offered(device: &Device, key: &Key<'_>) -> Vec<Id> {
    let store = Store::new(&device.folder);
    let offers = offers(&store, key, Some(&BASE.storage_id), None).unwrap();
    offers.open.iter().map(|offer| offer.me.id()).collect()
}

/// Who somebody is from now on if a new device gets this folder.
fn opens_as(
    device: &Device,
    key: &Key<'_>,
    member: Option<&[u8; FINGERPRINT_LEN]>,
) -> Result<Id, Error> {
    let id = &BASE.storage_id;
    let local = TestDisk::new();
    let mut state = State::create(&local, id, Notes::default())?;
    let mut desk = Desk {
        store: &Store::new(&device.folder),
        state: &mut state,
        now_ms: 1,
        tell: &mut |_| {},
    };
    let people = People::open(&mut desk, &local, id, key, member, false)?;
    Ok(people.me())
}

/// Spec, "The ways of a member": an Admin can have given their own identity a
/// password that others know. So nobody signs in as one of several unasked.
#[test]
fn shared_key_opens_everybody_who_has_it_and_a_person_chooses() {
    let device = BASE.device();
    let file = [0x77; 32];
    let ways = [with_password("shared", COST), NewWay::KeyFile(&file)];
    let keys = [tries("shared", COST.m_kib, 9), Key::Keyfile(&file)];
    let ids = |all: &[u8]| all.iter().map(|n| who(*n).id()).collect::<Vec<Id>>();
    let opens = |key: &Key, member: Option<&_>| opens_as(&device, key, member);
    gives_ways(&device, EDITOR, &ways);
    for key in &keys {
        assert_eq!(offered(&device, key), ids(&[EDITOR]));
        assert_eq!(opens(key, None).unwrap(), who(EDITOR).id());
    }
    gives_ways(&device, VIEWER, &ways);
    gives_ways(&device, ADMIN, &ways);
    for key in &keys {
        // Whoever can do most is the first to be shown, and nothing more.
        assert_eq!(offered(&device, key), ids(&[ADMIN, EDITOR, VIEWER]));
        let several = opens(key, None).unwrap_err();
        let Error::WhichMember {
            members,
            others: None,
        } = several
        else {
            panic!("{several:?}");
        };
        let roles = [Role::Admin, Role::Editor, Role::Viewer];
        assert!(members.iter().map(|(_, role)| *role).eq(roles));
        let members: Vec<_> = members.into_iter().map(|(member, _)| member).collect();
        assert_eq!(members, [ADMIN, EDITOR, VIEWER].map(fingerprint));
        for (n, member) in [ADMIN, EDITOR, VIEWER].into_iter().zip(&members) {
            assert_eq!(opens(key, Some(member)).unwrap(), who(n).id());
        }
    }
}

/// Spec, "The ways of a member". An Admin can have given their own identity the
/// password of others, and whoever holds back the file of the one who types it
/// would make them that Admin for good: the device remembers who they are.
#[test]
fn who_is_opened_alone_is_a_question_while_others_can_be_missing() {
    let id = &BASE.storage_id;
    let file = [0x77; 32];
    let shared = [with_password("shared", COST), NewWay::KeyFile(&file)];
    let whole = BASE.device();
    for n in [ADMIN, EDITOR] {
        gives_ways(&whole, n, &shared);
    }
    gives_ways(&whole, ADMIN, &[NewWay::Recovery(&recovery_key(7))]);
    let all = whole.folder.files();
    // Of the Editor there is nothing but the shared ones, as after an invitation.
    let of_editor = KeyRing::of([who(EDITOR)]);
    let read = |(path, bytes): &(String, Vec<u8>)| {
        let hash = Sha256::digest(bytes).into();
        let ways = path.ends_with(".clw").then_some(bytes)?;
        WaysFile::read(ways, &hash, id, &of_editor).ok()
    };
    let has_password = |ways: WaysFile| {
        let mut ways = ways.ways();
        ways.any(|way| matches!(way.kind(), WayKind::Password(_)))
    };
    let all: Files = all
        .into_iter()
        .filter(|file| read(file).is_none_or(has_password))
        .collect();
    let mut theirs = all.iter().filter(|file| read(file).is_some());
    let (theirs, None) = (theirs.next().unwrap().0.clone(), theirs.next()) else {
        panic!("one file is left");
    };
    let adds_them = changes_in(&all);
    let mut adds_them = adds_them.iter().filter(|(_, change)| {
        let mut people = change.people.iter();
        change.hash != BASE.first() && people.any(|about| about.who == who(EDITOR).id())
    });
    let adds_them = change_file(&adds_them.next().unwrap().1.hash).path();

    let new_device = || Device::of(&all, &Vec::new());
    let without = |path: &str| {
        let device = new_device();
        device.folder.remove_file(path).unwrap();
        device
    };
    let half = || {
        let device = without(&theirs);
        let bytes = &all.iter().find(|(path, _)| *path == theirs).unwrap().1;
        device.folder.create(&theirs, &bytes[..1000]).unwrap();
        device
    };
    let unread = |path: &str| {
        let device = new_device();
        device.folder.set_readable(path, false);
        device
    };
    // Anybody can leave this, and it stays for ever.
    let junk = || {
        let device = new_device();
        let path = change_file(&[9; 32]).path();
        device.folder.create(&path, b"half of something").unwrap();
        device
    };
    type Makes<'a> = &'a dyn Fn() -> Device;
    let parts: [(Makes, bool); 6] = [
        (&|| without(&theirs), true),
        (&half, true),
        (&|| unread(&theirs), true),
        (&|| without(&adds_them), true),
        (&|| unread(&adds_them), true),
        (&junk, false),
    ];
    let keys = [tries("shared", COST.m_kib, 9), Key::Keyfile(&file)];
    let admin = (fingerprint(ADMIN), Role::Admin);
    for (n, (make, is_alone)) in parts.into_iter().enumerate() {
        for key in &keys {
            let opened = make().open(id, key).err();
            let Some(Error::WhichMember { members, others }) = opened else {
                panic!("{n}: {opened:?}");
            };
            assert_eq!(members[0], admin, "{n}");
            assert_eq!(members.len() == 1, is_alone, "{n}");
            assert!(matches!(others.as_deref(), Some(Error::NotComplete)), "{n}");

            // Said beside those that open, and not to whoever has said who they
            // are: that opens whatever is missing.
            let device = make();
            let store = Store::new(&device.folder);
            let found = offers(&store, key, None, None).unwrap();
            assert_eq!(found.open.len(), members.len(), "{n}");
            assert!(matches!(found.closed[..], [(one, Error::NotComplete)] if one == *id));
            let found = offers(&store, key, None, Some(&admin.0)).unwrap();
            assert!(found.open.len() == 1 && found.closed.is_empty(), "{n}");
            assert_eq!(
                opens_as(&device, key, Some(&admin.0)).unwrap(),
                who(ADMIN).id()
            );
        }
        // These are of one person.
        let recovery = Secret::from_bytes([7; 32]);
        for key in [Key::Recovery(&recovery), Key::Identity(who(ADMIN))] {
            assert_eq!(opens_as(&make(), &key, None).unwrap(), who(ADMIN).id());
        }
    }
}

/// Otherwise the question would come back each time, and a wrong answer once in a
/// hundred is enough.
#[test]
fn device_that_knows_its_member_does_not_ask_until_the_key_opens_them_no_more() {
    let id = &BASE.storage_id;
    let device = BASE.device();
    let shared = [with_password("shared", COST)];
    for n in [ADMIN, EDITOR, VIEWER] {
        gives_ways(&device, n, &shared);
    }
    gives_ways(&device, VIEWER, &[with_password("other", COST)]);
    let junk = change_file(&[9; 32]).path();
    device.folder.create(&junk, b"half of something").unwrap();
    let key = |text| tries(text, COST.m_kib, 9);
    let opens = |key: &Key, member: Option<u8>| {
        let member = member.map(fingerprint);
        let session = device.open_as(id, key, member.as_ref())?;
        Ok::<_, Error>(session.people.me())
    };
    let asked = |key: &Key| {
        let Err(Error::WhichMember { members, others }) = opens(key, None) else {
            panic!("nobody was asked");
        };
        let members: Vec<_> = members.into_iter().map(|(member, _)| member).collect();
        (members, *others.expect("the reason is told"))
    };
    let (members, why) = asked(&key("shared"));
    assert_eq!(members, [ADMIN, EDITOR, VIEWER].map(fingerprint));
    assert!(matches!(why, Error::NotComplete));

    assert_eq!(
        opens(&key("shared"), Some(EDITOR)).unwrap(),
        who(EDITOR).id()
    );
    for _ in 0..2 {
        assert_eq!(opens(&key("shared"), None).unwrap(), who(EDITOR).id());
    }
    // The key of the Owner is for a few things only and changes nothing.
    assert_eq!(
        opens(&Key::Identity(&BASE.owner), None).unwrap(),
        BASE.owner.id()
    );
    assert_eq!(opens(&key("shared"), None).unwrap(), who(EDITOR).id());

    // It opens somebody else, and nobody here.
    let (members, why) = asked(&key("other"));
    assert_eq!(members, [fingerprint(VIEWER)]);
    assert!(matches!(why, Error::NotComplete));
    device.folder.remove_file(&junk).unwrap();
    let (members, why) = asked(&key("other"));
    assert_eq!(members, [fingerprint(VIEWER)]);
    assert!(matches!(why, Error::WrongKey));
    assert!(matches!(opens(&key("wrong"), None), Err(Error::WrongKey)));
    // Nothing of that has changed who is remembered.
    assert_eq!(opens(&key("shared"), None).unwrap(), who(EDITOR).id());

    // Whoever was removed is told so, and not made somebody else.
    let removes = |n| {
        let elsewhere = Device::new_with(&device.folder);
        let daily = Key::Identity(&BASE.daily);
        let mut session = elsewhere.open(id, &daily).unwrap();
        session.change(By::Me, &set(who(n), Role::Nobody));
        drop(session);
        send(&elsewhere.folder, &device.folder);
    };
    removes(EDITOR);
    let (members, why) = asked(&key("shared"));
    assert_eq!(members, [ADMIN, VIEWER].map(fingerprint));
    assert!(matches!(why, Error::Revoked));
    assert!(matches!(opens(&key("wrong"), None), Err(Error::Revoked)));

    // Whoever signs in as the last one is remembered, with any key.
    assert_eq!(
        opens(&key("shared"), Some(VIEWER)).unwrap(),
        who(VIEWER).id()
    );
    assert_eq!(opens(&key("shared"), None).unwrap(), who(VIEWER).id());
    assert_eq!(
        opens(&Key::Identity(who(ADMIN)), None).unwrap(),
        who(ADMIN).id()
    );
    assert_eq!(opens(&key("shared"), None).unwrap(), who(ADMIN).id());
    // Their ways are not tried twice: each takes about a second.
    let (members, why) = asked(&tries("other", COST.m_kib, 2));
    assert_eq!(members, [fingerprint(VIEWER)]);
    assert!(matches!(why, Error::WrongKey), "{why:?}");
}

/// Two devices can have made the same new password at the same time, or for
/// different costs. The cheap one is tried first, and says nothing about who
/// comes first.
#[test]
fn who_has_the_same_password_twice_is_offered_once() {
    let device = BASE.device();
    // This takes longer than the other one, but less memory.
    let slow = Argon2Cost {
        t: COST.t + 1,
        ..COST
    };
    let ways = [
        (EDITOR, slow),
        (EDITOR, DEAR),
        (VIEWER, COST),
        (ADMIN, DEAR),
    ];
    for (n, cost) in ways {
        gives_ways(&device, n, &[with_password("shared", cost)]);
    }
    let all = offered(&device, &tries("shared", DEAR.m_kib, 9));
    assert_eq!(all, [ADMIN, EDITOR, VIEWER].map(|n| who(n).id()));
    // The other one is not tried before, and can open nobody else.
    let (store, key) = (Store::new(&device.folder), tries("shared", COST.m_kib, 9));
    let found = offers(&store, &key, None, Some(&fingerprint(EDITOR))).unwrap();
    assert!(found.open.len() == 1 && found.closed.is_empty());
}

/// Then nobody can tell whether it opens somebody else too.
#[test]
fn ways_that_were_not_tried_are_told() {
    let id = &BASE.storage_id;
    let device = BASE.device();
    gives_ways(&device, VIEWER, &[with_password("shared", COST)]);
    gives_ways(&device, ADMIN, &[with_password("other", COST)]);
    gives_ways(&device, EDITOR, &[with_password("shared", DEAR)]);
    let store = Store::new(&device.folder);
    for (kib, attempts) in [(COST.m_kib, 9), (DEAR.m_kib, 2)] {
        let key = tries("shared", kib, attempts);
        let found = offers(&store, &key, None, None).unwrap();
        let open: Vec<Id> = found.open.iter().map(|one| one.me.id()).collect();
        assert_eq!(open, [who(VIEWER).id()]);
        let [(storage_id, why)] = &found.closed[..] else {
            panic!("they were not named");
        };
        assert_eq!(storage_id, id);
        match why {
            Error::TooMuchMemory { needed_kib } => {
                assert_eq!((*needed_kib, attempts), (DEAR.m_kib, 9));
            }
            Error::TooManyPasswords => assert_eq!(attempts, 2),
            other => panic!("{other:?}"),
        }
        let opened = device.open(id, &key).err();
        let Some(Error::WhichMember { members, others }) = opened else {
            panic!("{opened:?}");
        };
        assert_eq!(members, [(fingerprint(VIEWER), Role::Viewer)]);
        assert_eq!(format!("{others:?}"), format!("{:?}", Some(why)));
        // Who says who they are is not asked.
        let found = offers(&store, &key, None, Some(&fingerprint(VIEWER))).unwrap();
        assert!(found.open.len() == 1 && found.closed.is_empty());
    }
    let key = tries("shared", DEAR.m_kib, 9);
    assert_eq!(offers(&store, &key, None, None).unwrap().open.len(), 2);
}

/// A recovery key is of one person. The everyday identity signs in, then whoever
/// can do more, and the Owner as the last one.
#[test]
fn recovery_key_signs_in_as_the_one_for_every_day() {
    let id = &BASE.storage_id;
    let device = BASE.device();
    let owners = owners_key();
    let key = Key::Recovery(&owners);
    let all = [ADMIN, EDITOR, VIEWER];
    let [first, last] = {
        let mut all = all;
        all.sort_by_key(|n| who(*n).id());
        [all[0], all[2]]
    };
    for n in all {
        gives_ways(&device, n, &[NewWay::Recovery(&recovery_key(1))]);
    }
    let mut session = device.open(id, &Key::Identity(&BASE.daily)).unwrap();
    // The mark is worth more than a role.
    let daily = Plan {
        people: vec![marked(&BASE.daily, Role::Editor)],
        ..Plan::default()
    };
    session.change(By::Owner(&owners), &daily);
    assert_eq!(offered(&device, &key), [BASE.daily.id()]);

    // It can be nobody's after two changes at the same time.
    let known: Vec<Id> = session.people.book().changes().keys().copied().collect();
    let people = vec![says(&BASE.daily, Role::Editor)];
    let unmarks = any_change(&BASE.owner, id, people, &known, &BASE.everybody());
    session.put_change(&unmarks);
    session.refresh().unwrap();
    assert_eq!(session.view().marked().count(), 0);
    // Not by the order of the identifiers.
    for highest in [first, last] {
        for n in all {
            let role = match n == highest {
                true => Role::Admin,
                false => Role::Viewer,
            };
            if session.role(who(n)) != role {
                let known: Vec<Id> = session.people.book().changes().keys().copied().collect();
                let people = vec![NewEntry {
                    files: (role < Role::Editor).then(HashList::default),
                    ..says(who(n), role)
                }];
                let change = any_change(&BASE.owner, id, people, &known, &BASE.everybody());
                session.put_change(&change);
                session.refresh().unwrap();
            }
        }
        assert_eq!(offered(&device, &key), [who(highest).id()]);
    }
}

/// Changes are cheap to make, and each could keep the device busy.
#[test]
fn only_so_many_storages_and_passwords_are_tried() {
    let ours = &BASE.storage_id;
    let device = BASE.device();
    let folder = Store::new(&device.folder);
    let way = |n, text, cost| gives_ways(&device, n, &[with_password(text, cost)]);
    way(VIEWER, "mine", COST);
    // Tried last, though it is the way of an Admin and the other of a Viewer.
    way(ADMIN, "slow", DEAR);
    let with = |text, max_memory_kib, max_attempts| {
        let key = tries(text, max_memory_kib, max_attempts);
        first_offer(&device.folder, &key, Some(ours), None).map(|offer| offer.me.id())
    };
    assert_eq!(with("mine", DEAR.m_kib, 1).unwrap(), who(VIEWER).id());
    let slow = with("slow", DEAR.m_kib, 1);
    assert!(matches!(slow, Err(Error::TooManyPasswords)));
    assert_eq!(with("slow", DEAR.m_kib, 2).unwrap(), who(ADMIN).id());
    let slow = with("slow", COST.m_kib, 2);
    assert!(matches!(slow, Err(Error::TooMuchMemory { needed_kib }) if needed_kib == DEAR.m_kib));

    // Two strangers leave a storage in which a password takes long, and one of
    // them comes first. Each storage has its own part of the limit.
    let mut owners = (0u32..).map(|n| {
        let mut seed = [0x99; 96];
        seed[..4].copy_from_slice(&n.to_be_bytes());
        Identity::from_seed(&Secret::from_bytes(seed))
    });
    let is_first = |owner: &Identity| owner.id()[..16] < ours[..];
    let first = owners.by_ref().find(is_first).unwrap();
    let mine = tries("mine", DEAR.m_kib, 4);
    for (n, owner) in [first, owners.next().unwrap()].iter().enumerate() {
        let dear = Argon2Cost {
            t: 4 * COST.t,
            ..DEAR
        };
        stranger_makes_one(&device, owner, &[with_password("theirs", dear)]);
        let found = offers(&folder, &mine, None, None).unwrap();
        assert_eq!(found.open.len(), 1);
        assert_eq!(found.open[0].storage_id, *ours);
        assert_eq!(found.closed.len(), n + 1);
        let mut why = found.closed.iter().map(|(_, why)| why);
        assert!(why.all(|why| matches!(why, Error::TooManyPasswords)));
    }
    let file = [NewWay::KeyFile(&[0x77; 32])];
    for (n, owner) in (4..=MOST_STORAGES + 1).zip(owners) {
        stranger_makes_one(&device, &owner, &file);
        let found = offers(&folder, &Key::Keyfile(&DAILY_FILE), None, None);
        match found {
            Ok(found) => {
                assert_eq!(found.open.len() + found.closed.len(), n);
                assert!(n <= MOST_STORAGES);
            }
            Err(Error::TooManyStorages) => assert_eq!(n, MOST_STORAGES + 1),
            Err(other) => panic!("{other:?}"),
        }
    }
    assert_eq!(with("mine", COST.m_kib, 1).unwrap(), who(VIEWER).id());
}

/// A storage of somebody else in the same folder.
fn stranger_makes_one(device: &Device, owner: &Identity, ways: &[NewWay<'_>]) {
    let id: [u8; 16] = *owner.id().first_chunk().unwrap();
    let everyday = who(STRANGER);
    let people = vec![says(owner, Role::Owner), marked(everyday, Role::Editor)];
    let (bytes, change) = any_change(owner, &id, people, &[], &[owner, everyday]);
    let ways = replace_ways(everyday, &id, &[], |_| false, ways).unwrap();
    let folder = Store::new(&device.folder);
    let files = [
        (change_file(&change.hash), &bytes),
        (ways_file(&ways.hash), &ways.bytes),
    ];
    for (file, bytes) in files {
        folder.put_access_file(&file, bytes).unwrap();
    }
}

/// Whoever sees only a stranger's storage open could take it for their own.
#[test]
fn storages_that_do_not_open_are_named_beside_those_that_do() {
    let ours = BASE.storage_id;
    let key = Key::Keyfile(&DAILY_FILE);
    // Whoever knows a shared key can leave a storage of their own.
    let elsewhere = Device::new();
    let theirs = found(&elsewhere, None, Role::Editor).unwrap().storage_id;
    let first = change_file(&BASE.first()).path();
    let is_way = |path: &str| path.ends_with(".clw");
    let is_change = |path: &str| path.ends_with(".clc");
    // Everything, and then what has arrived so far: ways, some changes, or only
    // the encrypted files.
    let parts: [&dyn Fn(&str) -> bool; 5] = [
        &|_| true,
        &is_way,
        &|path| *path != first,
        &|path| is_change(path) && *path != first,
        &|_| false,
    ];
    for (n, is_there) in parts.into_iter().enumerate() {
        let part = BASE.folder.iter().filter(|(path, _)| is_there(path));
        let device = Device::of(&part.cloned().collect(), &Vec::new());
        let folder = Store::new(&device.folder);
        // Not every sync client brings an empty directory, and ways say for which
        // storage they are.
        if n != 1 {
            folder.create_directory(&ours).unwrap();
        }
        for has_theirs in [false, true] {
            if has_theirs {
                send(&elsewhere.folder, &device.folder);
            }
            let nothing = offers(&folder, &key, Some(&[0; 16]), None).err();
            assert!(matches!(nothing, Some(Error::NoStorage)));
            // The other one is not named to whoever has said which one is meant.
            let only = offers(&folder, &key, Some(&ours), None);
            match (n, only) {
                (4, Err(Error::NotComplete)) => {}
                (_, only) => {
                    let only = only.unwrap();
                    assert_eq!(only.open.len() + only.closed.len(), 1);
                }
            }
            let found = match offers(&folder, &key, None, None) {
                Err(Error::NotComplete) if n == 4 && !has_theirs => continue,
                found => found.unwrap(),
            };
            let open: BTreeSet<_> = found.open.iter().map(|one| one.storage_id).collect();
            let expected = [(ours, n == 0), (theirs, has_theirs)].into_iter();
            let expected = expected.filter(|(_, opens)| *opens).map(|(id, _)| id);
            assert_eq!(open, expected.collect(), "{n}");
            match &found.closed[..] {
                // Of encrypted files alone nobody can say whose they are.
                [] => assert!(n == 0 || n == 4),
                [(id, Error::NotComplete)] => assert!(*id == ours && n > 0),
                other => panic!("{n}: {other:?}"),
            }
            assert!(!found.can_be_more);
        }
        // Theirs does not open with a key that is only ours, and is named too.
        if n == 0 {
            let key = owners_key();
            let found = offers(&folder, &Key::Recovery(&key), None, None).unwrap();
            assert_eq!((found.open.len(), found.closed.len()), (1, 1));
            assert!(matches!(found.closed[0], (id, Error::WrongKey) if id == theirs));
        }
        // Nobody knows to which one these belong.
        let hidden = device.folder.files();
        let hidden = hidden
            .iter()
            .filter(|(path, _)| path.starts_with("config/"));
        for (path, _) in hidden {
            device.folder.set_readable(path, false);
        }
        let nothing = offers(&folder, &key, None, None).err();
        assert!(matches!(nothing, Some(Error::NotComplete)), "{n}");
    }
    let empty = TestDisk::new();
    let nothing = offers(&Store::new(&empty), &key, None, None).err();
    assert!(matches!(nothing, Some(Error::NoStorage)));
}

/// Every directory of a storage lies beside the first one, which has its id. They
/// are no storages of their own.
#[test]
fn directories_of_a_storage_are_not_named_as_others() {
    let device = BASE.device();
    let folder = Store::new(&device.folder);
    for n in 1..4 {
        folder.create_directory(&[n; 16]).unwrap();
    }
    let found = offers(&folder, &Key::Keyfile(&DAILY_FILE), None, None).unwrap();
    assert_eq!((found.open.len(), found.closed.len()), (1, 0));
    let found = offers(&folder, &Key::Keyfile(&[77; 32]), None, None).unwrap();
    assert!(found.open.is_empty() && found.closed.len() == 1);
    assert!(matches!(found.closed[0], (id, Error::WrongKey) if id == BASE.storage_id));
}

/// Neither is said to somebody whose change or ways have not arrived yet, and
/// whoever was removed is told so if they can say who they are.
#[test]
fn right_key_is_not_called_wrong_or_revoked_while_something_is_on_its_way() {
    let id = &BASE.storage_id;
    let first = change_file(&BASE.first()).path();
    let key_file = Key::Keyfile(&[EDITOR; 32]);
    let identity = Key::Identity(who(EDITOR));
    let why = |device: &Device, key: &Key, member| {
        let offered = first_offer(&device.folder, key, Some(id), member).err();
        if member.is_none() {
            let opened = device.open_to_look(id, key).err();
            assert_eq!(format!("{offered:?}"), format!("{opened:?}"));
        }
        offered
    };
    let is_part = |why| matches!(why, Some(Error::NotComplete));

    let without = |is_there: &dyn Fn(&str, &[u8]) -> bool| {
        let part = BASE.folder.iter();
        let part = part.filter(|(path, bytes)| is_there(path, bytes));
        Device::of(&part.cloned().collect(), &Vec::new())
    };
    let part = without(&|path, _| !path.ends_with(".clc") || *path == first);
    assert!(is_part(why(&part, &key_file, None)));
    assert!(is_part(why(&part, &identity, None)));

    let ring = KeyRing::of([who(EDITOR)]);
    let is_theirs = |path: &str, bytes: &[u8]| {
        let hash = Sha256::digest(bytes).into();
        path.ends_with(".clw") && WaysFile::read(bytes, &hash, id, &ring).is_ok()
    };
    let theirs = BASE.folder.iter();
    let mut theirs = theirs.filter(|(path, bytes)| is_theirs(path, bytes));
    let (path, bytes) = theirs.next().unwrap();
    let missing = without(&|one, _| one != path);
    assert!(is_part(why(&missing, &key_file, None)));
    missing.folder.create(path, &bytes[..1000]).unwrap();
    assert!(is_part(why(&missing, &key_file, None)));
    let unread = BASE.device();
    unread.folder.set_readable(path, false);
    let unread = Device::new_with(&unread.folder);
    unread.folder.set_readable(path, false);
    assert!(is_part(why(&unread, &key_file, None)));

    // The file of a new key is only half there, beside the old one, or cannot be
    // read.
    for is_readable in [true, false] {
        let half = BASE.device();
        let new = ways_file(&[9; 32]).path();
        half.folder.create(&new, &bytes[..1000]).unwrap();
        half.folder.set_readable(&new, is_readable);
        assert!(is_part(why(&half, &Key::Keyfile(&[OTHER; 32]), None)));
    }

    // Somebody was added, and that change is still missing, or the one that lets
    // its signer add anybody.
    let other = Key::Identity(who(OTHER));
    let whole = BASE.device();
    let mut session = whole.open(id, &Key::Identity(who(ADMIN))).unwrap();
    let added = session.change(By::Me, &set(who(OTHER), Role::Viewer));
    session.change(By::Me, &Plan::default());
    drop(session);
    assert!(why(&whole, &other, None).is_none());
    let all = whole.folder.files();
    let part = |is_there: &dyn Fn(&str, &[u8]) -> bool| {
        let part = all.iter().filter(|(path, bytes)| is_there(path, bytes));
        Device::of(&part.cloned().collect(), &Vec::new())
    };
    let added = change_file(&added).path();
    assert!(is_part(why(&part(&|path, _| *path != added), &other, None)));
    let founders = KeyRing::of([&BASE.owner, &BASE.daily]);
    let no_say = part(&|path, bytes| {
        let hash = Sha256::digest(bytes).into();
        *path == first || *path == added || WaysFile::read(bytes, &hash, id, &founders).is_ok()
    });
    assert!(is_part(why(&no_say, &other, None)));

    // The Owner has made somebody an Admin twice, without the one change knowing of
    // the other. The Admin knows only the one that is missing.
    let raises = || {
        let people = vec![says(who(OTHER), Role::Admin)];
        any_change(&BASE.owner, id, people, &[BASE.first()], &BASE.everybody())
    };
    let (missing, here) = (raises(), raises());
    let people = vec![says(who(STRANGER), Role::Editor)];
    let known = [BASE.first(), missing.1.hash];
    let adds_one = any_change(who(OTHER), id, people, &known, &BASE.everybody());
    let device = BASE.device();
    let folder = Store::new(&device.folder);
    for (bytes, change) in [&here, &adds_one] {
        let file = change_file(&change.hash);
        folder.put_access_file(&file, bytes).unwrap();
    }
    gives_ways(&device, OTHER, &[NewWay::KeyFile(&[OTHER; 32])]);
    let stranger = Key::Identity(who(STRANGER));
    assert!(is_part(why(&device, &stranger, None)));
    let missing_file = change_file(&missing.1.hash);
    folder.put_access_file(&missing_file, &missing.0).unwrap();
    assert!(first_offer(&device.folder, &stranger, Some(id), None).is_ok());

    // When everything is here, it is clear.
    let device = BASE.device();
    for key in [Key::Keyfile(&[OTHER; 32]), Key::Identity(who(STRANGER))] {
        assert!(matches!(why(&device, &key, None), Some(Error::WrongKey)));
    }
    let mut session = device.open(id, &Key::Identity(&BASE.daily)).unwrap();
    session.change(By::Me, &set(who(EDITOR), Role::Nobody));
    drop(session);
    let is_revoked = |why| matches!(why, Some(Error::Revoked));
    let editor = fingerprint(EDITOR);
    assert!(is_revoked(why(&device, &key_file, Some(&editor))));
    assert!(is_revoked(why(&device, &identity, None)));
}

/// Everybody can see the public keys of the members, and make a storage in which
/// they are one. An identity does not say to which storage it belongs, as the file
/// with ways does.
#[test]
fn identity_alone_does_not_find_a_storage() {
    let device = Device::new();
    let folder = Store::new(&device.folder);
    let stranger = who(STRANGER);
    let theirs: [u8; 16] = *stranger.id().first_chunk().unwrap();
    let to = [stranger, &BASE.daily];
    let people = vec![
        says(stranger, Role::Owner),
        marked(&BASE.daily, Role::Admin),
    ];
    let (bytes, change) = any_change(stranger, &theirs, people, &[], &to);
    let file = change_file(&change.hash);
    folder.put_access_file(&file, &bytes).unwrap();
    let key = Key::Identity(&BASE.daily);
    let found = offers(&folder, &key, None, None).err();
    assert!(matches!(found, Some(Error::WrongKey)));
}

/// The copies were lost too. Nobody has revoked anything.
#[test]
fn storage_that_has_lost_its_first_change_is_not_called_revoked() {
    let device = BASE.device();
    let key = Key::Identity(&BASE.daily);
    let mut session = device.open(&BASE.storage_id, &key).unwrap();
    let first = change_file(&BASE.first()).path();
    for disk in [&device.folder, &device.local] {
        let files = disk.files().into_iter();
        let mut first = files.filter(|(path, _)| path.ends_with(&first));
        disk.remove_file(&first.next().unwrap().0).unwrap();
    }
    let looked = session.act(|people, desk| people.look(desk));
    assert!(matches!(looked, Err(Error::NotComplete)));
}

fn sets(session: &mut Session, ways: NewWays) -> Result<Stored, NotMade> {
    session.act(|people, desk| people.set_ways(desk, ways))
}

fn to_password(text: &str) -> NewWays<'_> {
    NewWays::Password {
        text,
        key_file: None,
        cost: COST,
        old: NobodyElseKnowsIt,
        effort: EFFORT,
    }
}

/// Somebody else would open this person too, and nobody could tell who signs in. If that
/// is not certain the password is changed all the same, or one member could keep the
/// others from changing theirs.
#[test]
fn password_of_somebody_else_is_not_made_ones_own() {
    let id = &BASE.storage_id;
    let device = BASE.device();
    gives_ways(&device, ADMIN, &[with_password("mine", COST)]);
    let slow = Argon2Cost {
        t: 2 * DEAR.t,
        ..DEAR
    };
    gives_ways(&device, EDITOR, &[with_password("theirs", slow)]);
    let mut session = device.open(id, &Key::Identity(who(ADMIN))).unwrap();
    let mut change = |text, max_memory_kib, max_attempts| {
        let ways = NewWays::Password {
            text,
            key_file: None,
            cost: COST,
            old: NobodyElseKnowsIt,
            effort: Effort {
                max_memory_kib,
                max_attempts,
            },
        };
        let stored = sets(&mut session, ways)?;
        assert_eq!(stored.made.len(), 1);
        Ok::<_, NotMade>((stored.doubts, stored.was_own))
    };
    let before = device.folder.files();
    let refused = change("theirs", DEAR.m_kib, 2);
    assert!(
        matches!(refused, Err(NotMade::Failed(Error::OpensSomebody))),
        "{refused:?}"
    );
    assert!(device.folder.files() == before);
    // One's own is no other one, but whoever knew it then gets in with it.
    let nothing = Doubts::default();
    assert_eq!(
        change("mine", DEAR.m_kib, 2).unwrap(),
        (nothing.clone(), true)
    );
    assert_eq!(
        change("new", DEAR.m_kib, 2).unwrap(),
        (nothing.clone(), false)
    );
    assert_eq!(change("mine", DEAR.m_kib, 2).unwrap(), (nothing, true));
    let in_use = Doubts {
        passwords: Some(Effort {
            max_memory_kib: DEAR.m_kib,
            max_attempts: 2,
        }),
        ..Doubts::default()
    };
    // The second time they have it themselves.
    for (max_memory_kib, max_attempts, was_own) in [(COST.m_kib, 2, false), (DEAR.m_kib, 1, true)] {
        let made = change("theirs", max_memory_kib, max_attempts).unwrap();
        assert_eq!(made, (in_use.clone(), was_own));
    }
    let half = ways_file(&[9; 32]);
    let bytes = b"half of something";
    device.folder.create(&half.path(), bytes).unwrap();
    let doubts = Doubts {
        files: [half].into(),
        ..Doubts::default()
    };
    assert_eq!(change("newer", DEAR.m_kib, 2).unwrap(), (doubts, false));
}

/// Spec, "The ways of a member": the Owner's file is replaced last, in the folder
/// too. Another device has only that if this one is lost, and somebody whose new
/// key opens the Owner alone does not find out that the old one opens the other.
#[test]
fn new_recovery_key_opens_the_owner_last_in_the_folder_too() {
    let id = &BASE.storage_id;
    let base = BASE.device();
    let key = Key::Identity(&BASE.daily);
    drop(base.open(id, &key).unwrap());
    let (folder, local) = (base.folder.files(), base.local.files());
    let opened = |device: &Device| {
        let other = Device::new_with(&device.folder);
        let session = other.open_to_look(id, &key).unwrap();
        let opened = opened_by(&session, 7);
        [&BASE.daily, &BASE.owner].map(|one| opened.contains(&one.id()))
    };
    let power = (0..3).map(|seed| (Fault::PowerLoss, seed));
    let faults = [(Fault::Once, 0), (Fault::ReadOnly, 0)].into_iter();
    let mut seen = BTreeSet::new();
    for (fault, seed) in faults.chain(power) {
        for n in 0.. {
            let device = Device::of(&folder, &local);
            let mut session = device.open(id, &key).unwrap();
            device.folder.fail_after(n, fault);
            let (now, new) = (&owners_key(), &recovery_key(7));
            let stored = sets(&mut session, NewWays::OfTheOwner { now, new }).unwrap();
            let is_fine = stored.trouble.is_none();
            drop(session);
            device.folder.resume();
            if fault == Fault::PowerLoss {
                device.restart(seed + n as u64);
            }
            // What is left is put there later, and that can fail as well.
            for again in 0.. {
                let opened = opened(&device);
                seen.insert(opened);
                assert_ne!(opened, [false, true], "{fault:?} {n}, {again}");
                if opened == [true, true] {
                    break;
                }
                let mut session = device.open_to_look(id, &key).unwrap();
                device.folder.fail_after(again, Fault::Once);
                session.settle();
                device.folder.resume();
            }
            if is_fine {
                break;
            }
        }
    }
    assert_eq!(seen.len(), 3);
}

/// Somebody has deleted both from the folder, and one cannot be put back at once.
#[test]
fn ways_of_the_owner_are_put_back_last() {
    let id = &BASE.storage_id;
    let key = Key::Identity(&BASE.daily);
    let (base, made) = loop {
        let base = BASE.device();
        let mut session = base.open(id, &key).unwrap();
        let (now, new) = (&owners_key(), &recovery_key(7));
        let made = hashes(sets(&mut session, NewWays::OfTheOwner { now, new }).unwrap());
        drop(session);
        // The Owner's would come first by its name.
        if made[1] < made[0] {
            break (base, [0, 1].map(|n| ways_file(&made[n]).path()));
        }
    };
    for path in &made {
        base.folder.remove_file(path).unwrap();
    }
    let (folder, local) = (base.folder.files(), base.local.files());
    let are_there = |device: &Device| {
        let files = device.folder.files();
        let is_there = |path: &String| files.iter().any(|(one, _)| one == path);
        [&made[0], &made[1]].map(is_there)
    };
    for n in 0.. {
        let device = Device::of(&folder, &local);
        let mut session = device.open_to_look(id, &key).unwrap();
        device.folder.fail_after(n, Fault::Once);
        session.settle();
        let is_over = device.folder.resume();
        let left = are_there(&device).iter().filter(|there| !**there).count();
        assert_ne!(are_there(&device), [false, true]);
        let told = session.take_news().into_iter().find_map(|news| match news {
            News::Book(book::News::NotPutBack { files, .. }) => Some(files),
            _ => None,
        });
        // What was written can be there although the disk could not say so.
        assert!(told.unwrap_or(0) >= left && told.is_none() == is_over);
        session.refresh().unwrap();
        assert_eq!(are_there(&device), [true, true]);
        if is_over {
            break;
        }
    }
    // Only ways are waited for.
    let device = Device::of(&folder, &local);
    let first = change_file(&BASE.first()).path();
    device.folder.remove_file(&first).unwrap();
    device.folder.create_dir(&first).unwrap();
    device.open(id, &key).unwrap();
    assert_eq!(are_there(&device), [true, true]);
}

/// A file with ways that cannot be read is not replaced: what is in it goes on
/// opening the same person. So it is named.
#[test]
fn ways_that_could_not_be_replaced_are_named() {
    let id = &BASE.storage_id;
    let device = BASE.device();
    let mut session = device.open(id, &Key::Identity(&BASE.daily)).unwrap();
    only_one(sets(&mut session, to_password("first")).unwrap());
    drop(session);
    let is_way = |path: &str| path.ends_with(".clw");
    let whole: Files = device.folder.files();
    let whole: Files = whole.into_iter().filter(|(path, _)| is_way(path)).collect();
    let ring = KeyRing::of([&BASE.daily]);
    let of_daily = |bytes: &[u8]| {
        let hash = Sha256::digest(bytes).into();
        WaysFile::read(bytes, &hash, id, &ring).is_ok()
    };
    let theirs: BTreeSet<&String> = whole
        .iter()
        .filter(|(_, bytes)| of_daily(bytes))
        .map(|(path, _)| path)
        .collect();
    assert_eq!(theirs.len(), 2);
    let owners = owners_key();
    let new = &recovery_key(7);
    let of_the_owner = NewWays::OfTheOwner { now: &owners, new };
    for (ways, is_cut) in [to_password("second"), of_the_owner]
        .into_iter()
        .flat_map(|ways| [false, true].map(|is_cut| (ways, is_cut)))
    {
        // A device that has got the folder anew, and knows the keys.
        let device = Device::new_with(&device.folder);
        let set_readable = |is_whole: bool| {
            for path in &theirs {
                if !is_cut {
                    device.folder.set_readable(path, is_whole);
                    continue;
                }
                let (_, bytes) = whole.iter().find(|(one, _)| one == *path).unwrap();
                let len = if is_whole { bytes.len() } else { 100 };
                device.folder.remove_file(path).unwrap();
                device.folder.create(path, &bytes[..len]).unwrap();
            }
        };
        set_readable(false);
        // This is still arriving too, but has no ways.
        let change = change_file(&[9; 32]).path();
        device.folder.create(&change, b"a change").unwrap();
        let mut session = device.open(id, &Key::Identity(&BASE.daily)).unwrap();
        let stored = sets(&mut session, ways).unwrap();
        assert!(stored.trouble.is_none());
        let named = stored.unread_ways.iter().map(AccessFile::path);
        assert_eq!(
            named.collect::<BTreeSet<_>>(),
            theirs.iter().map(|path| path.to_string()).collect()
        );
        set_readable(true);
        session.refresh().unwrap();
        let still = || {
            let old = [tries("first", COST.m_kib, 9), Key::Recovery(&owners)];
            old.map(|key| first_offer(&device.folder, &key, None, None).is_ok())
        };
        assert_eq!(still(), [true, true]);
        // The same again helps, and then nothing is named. The Owner has the new
        // key by now.
        let seven = Secret::from_bytes([7; 32]);
        let again = match ways {
            NewWays::OfTheOwner { new, .. } => NewWays::OfTheOwner { now: &seven, new },
            ways => ways,
        };
        let stored = sets(&mut session, again).unwrap();
        assert!(stored.unread_ways.is_empty());
        assert_eq!(still().iter().filter(|opens| **opens).count(), 1);
    }
}

/// As long as nothing can be written into the folder, a new password holds on this
/// device alone, and the next one replaces it there. It was made all the same, and
/// nobody else ever sees it.
#[test]
fn password_that_was_replaced_before_it_was_in_the_folder_stays_out() {
    let device = BASE.device();
    let key = Key::Identity(&BASE.daily);
    let mut session = device.open(&BASE.storage_id, &key).unwrap();
    session.take_news();
    device.folder.fail_after(0, Fault::ReadOnly);
    let made = ["first", "second"].map(|text| {
        let stored = sets(&mut session, to_password(text)).unwrap();
        assert!(stored.trouble.is_some() && stored.not_made.is_empty());
        stored.made[0]
    });
    let news = session.take_news();
    let is_told = |news: &News| matches!(news, News::Replaced(file) if *file == made[0]);
    assert!(news.iter().any(is_told) && finished(&news).is_empty());
    device.folder.resume();
    session.refresh().unwrap();
    let news = session.take_news();
    assert!(!news.iter().any(is_told));
    assert_eq!(finished(&news), [(made[1], true)]);
    let folder = device.folder.files();
    let is_there = |file: &AccessFile| folder.iter().any(|(path, _)| *path == file.path());
    assert_eq!(made.each_ref().map(is_there), [false, true]);
    let opens = |text| first_offer(&device.folder, &tries(text, COST.m_kib, 9), None, None);
    assert!(opens("second").is_ok() && opens("first").is_err());
    // Nobody needs a copy of the first one any more.
    session.refresh().unwrap();
    let copies = device.local.files();
    let has_copy = |file: &AccessFile| copies.iter().any(|(at, _)| at.ends_with(&file.path()));
    assert_eq!(made.each_ref().map(has_copy), [false, true]);
}

/// It is told when it is finished.
#[test]
fn file_from_before_is_no_part_of_what_was_done() {
    let device = BASE.device();
    let key = Key::Identity(&BASE.daily);
    let mut session = device.open(&BASE.storage_id, &key).unwrap();
    session.take_news();
    device.folder.fail_after(0, Fault::ReadOnly);
    let before = sets(&mut session, to_password("first")).unwrap();
    device.folder.resume();
    assert!(before.trouble.is_some());
    let name = ways_file(&before.made[0].hash).path();
    let mut copies = device.local.files().into_iter().map(|(path, _)| path);
    let copy = copies.find(|path| path.ends_with(&name)).unwrap();
    device.local.set_readable(&copy, false);
    let stored = sets(&mut session, to_password("second")).unwrap();
    assert!(stored.unclear.is_empty() && stored.trouble.is_some());
    assert_eq!(stored.made.len(), 1);
    assert!(finished(&session.take_news()).is_empty());

    device.local.set_readable(&copy, true);
    session.refresh().unwrap();
    let news = session.take_news();
    assert_eq!(finished(&news), [(stored.made[0], true)]);
    let is_told = |news: &News| matches!(news, News::Replaced(file) if *file == before.made[0]);
    assert!(news.iter().any(is_told));
}

/// A file names all that the ones before it have named, until they are too many.
/// Then it takes both to tell another device what is not in use any more.
#[test]
fn password_that_was_replaced_is_stored_if_the_next_one_cannot_name_all() {
    let id = &BASE.storage_id;
    let device = BASE.device();
    let opens = |text| first_offer(&device.folder, &tries(text, COST.m_kib, 9), None, None);
    // More names than a file with one way more has room for.
    let names = (0..1930u16).map(|n| Sha256::digest(n.to_be_bytes()).into());
    let names: Vec<Id> = names.collect();
    let old = any_ways(&BASE.daily, id, &names, &with_password("old", COST));
    let folder = Store::new(&device.folder);
    let file = ways_file(&old.hash);
    folder.put_access_file(&file, &old.bytes).unwrap();
    assert!(opens("old").is_ok());

    let mut session = device.open(id, &Key::Identity(&BASE.daily)).unwrap();
    session.take_news();
    device.folder.fail_after(0, Fault::ReadOnly);
    let made = ["first", "second"].map(|text| {
        let stored = sets(&mut session, to_password(text)).unwrap();
        stored.made[0]
    });
    device.folder.resume();
    session.refresh().unwrap();
    let done = finished(&session.take_news());
    assert_eq!(done, made.map(|file| (file, true)));
    let opens = ["old", "first", "second"].map(|text| opens(text).is_ok());
    assert_eq!(opens, [false, false, true]);
}

/// Spec, "Changing the password": "Only a member can do that". They would be told
/// that the new password holds, and if they come back the old one opens them.
#[test]
fn who_was_removed_gets_no_new_password() {
    let id = &BASE.storage_id;
    let device = BASE.device();
    let mut session = device.open(id, &Key::Identity(who(EDITOR))).unwrap();
    only_one(sets(&mut session, to_password("first")).unwrap());
    let elsewhere = Device::new_with(&device.folder);
    let mut admin = elsewhere.open(id, &Key::Identity(&BASE.daily)).unwrap();
    admin.change(By::Me, &set(who(EDITOR), Role::Nobody));
    // The removal arrives while they type.
    send(&elsewhere.folder, &device.folder);
    let refused = sets(&mut session, to_password("second"));
    assert!(matches!(refused, Err(NotMade::Failed(Error::Revoked))));

    send(&device.folder, &elsewhere.folder);
    admin.change(By::Me, &set(who(EDITOR), Role::Editor));
    let opens = |text| first_offer(&elsewhere.folder, &password(text), Some(id), None).is_ok();
    assert_eq!(["first", "second"].map(opens), [true, false]);
}

/// Spec, "The ways of a member": "an identity that has mark 1 or had it once does
/// not open with the old one, the program names it: an older key may still open
/// it".
#[test]
fn identities_of_the_owner_that_can_have_an_older_key_are_named() {
    let id = &BASE.storage_id;
    let owners = owners_key();
    let device = BASE.device();
    let mut session = device.open(id, &Key::Identity(&BASE.daily)).unwrap();
    let as_editor = Plan {
        people: vec![marked(&BASE.daily, Role::Editor)],
        ..Plan::default()
    };
    session.change(By::Owner(&owners), &as_editor);
    drop(session);

    // An Admin removes the everyday identity: it keeps the mark.
    let mut session = device.open(id, &Key::Identity(&BASE.owner)).unwrap();
    let gone = NewEntry {
        files: Some(HashList::default()),
        ..says(&BASE.daily, Role::Nobody)
    };
    session.put_change(&by_admin(&session, vec![gone], &[]));
    session.refresh().unwrap();
    let (now, new) = (&owners, &recovery_key(7));
    let stored = sets(&mut session, NewWays::OfTheOwner { now, new }).unwrap();
    assert_eq!(stored.older_key, [BASE.daily.id()]);
    // The Owner gives them the role back, and the old key comes with it.
    let seven = Secret::from_bytes([7; 32]);
    session.change(By::Owner(&seven), &as_editor);
    assert_eq!(opened_by(&session, 1), [BASE.daily.id()].into());

    // Somebody who had the mark once, and whose ways have not arrived.
    let device = BASE.device();
    let mut session = device.open(id, &Key::Identity(&BASE.daily)).unwrap();
    for [to, from] in [[who(ADMIN), &BASE.daily], [&BASE.daily, who(ADMIN)]] {
        let plan = Plan {
            people: vec![marked(to, Role::Admin), says(from, Role::Admin)],
            ..Plan::default()
        };
        session.change(By::Owner(&owners), &plan);
    }
    drop(session);
    let ring = KeyRing::of([who(ADMIN)]);
    let is_theirs = |bytes: &[u8]| {
        let hash = Sha256::digest(bytes).into();
        WaysFile::read(bytes, &hash, id, &ring).is_ok()
    };
    for has_arrived in [true, false] {
        let files = device.folder.files().into_iter();
        let files = files.filter(|(_, bytes)| has_arrived || !is_theirs(bytes));
        let device = Device::of(&files.collect(), &Vec::new());
        let mut session = device.open(id, &Key::Identity(&BASE.daily)).unwrap();
        let stored = sets(&mut session, NewWays::OfTheOwner { now, new }).unwrap();
        // With a key file alone there is no older recovery key.
        let named = if has_arrived {
            vec![]
        } else {
            vec![who(ADMIN).id()]
        };
        assert_eq!(stored.older_key, named);
    }
}

/// A person who has the right key has to know that it cannot open anything here.
#[test]
fn wrong_recovery_key_and_none_for_the_owner_are_two_things() {
    let wrong = Secret::from_bytes([9; 32]);
    for has_key in [true, false] {
        let device = Device::new();
        let first = recovery_key(1);
        let founded = found(&device, has_key.then_some(&first), Role::Editor).unwrap();
        drop(founded.state);
        let mut session = device.open(&founded.storage_id, &founded.me.key()).unwrap();
        let by_owner = session.try_change(By::Owner(&wrong), &Plan::default(), &ToTell::default());
        let new = &recovery_key(7);
        let new_key = sets(&mut session, NewWays::OfTheOwner { now: &wrong, new });
        for refused in [by_owner, new_key] {
            match (has_key, refused.unwrap_err()) {
                (true, NotMade::Failed(Error::WrongKey)) => {}
                (false, NotMade::Failed(Error::OwnerHasNoWays)) => {}
                (_, other) => panic!("{has_key}: {other:?}"),
            }
        }
    }
}

/// A program that keeps to no rule has stored the Owner under a password. That is
/// no way in which the Owner can be opened.
#[test]
fn owner_with_a_password_alone_has_no_ways() {
    let id = &BASE.storage_id;
    let ring = KeyRing::of([&BASE.owner]);
    let is_owners = |path: &str, bytes: &[u8]| {
        let hash = Sha256::digest(bytes).into();
        path.ends_with(".clw") && WaysFile::read(bytes, &hash, id, &ring).is_ok()
    };
    let mut files = BASE.folder.clone();
    files.retain(|(path, bytes)| !is_owners(path, bytes));
    let device = Device::of(&files, &Vec::new());
    let ways = any_ways(&BASE.owner, id, &[], &with_password("theirs", COST));
    let folder = Store::new(&device.folder);
    let file = ways_file(&ways.hash);
    folder.put_access_file(&file, &ways.bytes).unwrap();
    let mut session = device.open(id, &Key::Identity(&BASE.daily)).unwrap();
    assert_eq!(session.people.book().ways().len(), 5);
    let by_owner = By::Owner(&owners_key());
    let refused = session.try_change(by_owner, &Plan::default(), &ToTell::default());
    let is_right = matches!(refused, Err(NotMade::Failed(Error::OwnerHasNoWays)));
    assert!(is_right, "{refused:?}");
}

/// Whoever has removed them can have put their password on their own identity.
#[test]
fn whoever_was_removed_is_not_made_somebody_else_on_a_new_device() {
    let device = BASE.device();
    for n in [ADMIN, EDITOR] {
        gives_ways(&device, n, &[with_password("shared", COST)]);
    }
    let mut admin = device
        .open(&BASE.storage_id, &Key::Identity(who(ADMIN)))
        .unwrap();
    admin.change(By::Me, &set(who(EDITOR), Role::Nobody));
    let new = Device::new_with(&device.folder);
    let key = tries("shared", COST.m_kib, 9);
    let opened = new.open_as(&BASE.storage_id, &key, None).map(|_| ());
    let Err(Error::WhichMember { members, others }) = opened else {
        panic!("{opened:?}");
    };
    assert_eq!(members, [(fingerprint(ADMIN), Role::Admin)]);
    assert!(matches!(others.as_deref(), Some(Error::Revoked)));
}
