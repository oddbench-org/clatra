use std::sync::{LazyLock, OnceLock};

use clatra_core::{
    identity::Argon2Params,
    people::{
        ChangeFile, HashList, KeyRing, NewRecoveryKey, OlderRoot, any_change, any_ways,
        change_closed_to, next_version_change,
    },
};
use clatra_storage::{
    BlockFile,
    testing::{Fault, TestDisk},
};
use data_encoding::HEXLOWER;

use super::*;
use crate::testing::EFFORT;

mod crashes;
mod histories;
mod keys;
mod several;
mod told;

// Who is who. The Owner and the everyday identity are made with the storage.
const ADMIN: u8 = 3;
const EDITOR: u8 = 4;
const VIEWER: u8 = 5;
/// Belongs to it only after they were added.
const OTHER: u8 = 6;
const STRANGER: u8 = 9;

fn who(n: u8) -> &'static Identity {
    static ALL: [OnceLock<Identity>; 10] = [const { OnceLock::new() }; 10];
    ALL[usize::from(n)].get_or_init(|| Identity::from_seed(&Secret::from_bytes([n; 96])))
}

fn recovery_key(n: u8) -> RecoveryKey {
    RecoveryKey::fixed([n; 32])
}

/// The one of the storage that all tests begin with.
fn owners_key() -> Secret<32> {
    Secret::from_bytes([1; 32])
}

const DAILY_FILE: [u8; 32] = [2; 32];

fn says(who: &Identity, role: Role) -> NewEntry {
    NewEntry {
        keys: Arc::new(PublicKeys::of(who)),
        role,
        files: None,
        mark: false,
    }
}

fn marked(who: &Identity, role: Role) -> NewEntry {
    NewEntry {
        mark: true,
        ..says(who, role)
    }
}

fn set(who: &Identity, role: Role) -> Plan {
    Plan {
        people: vec![says(who, role)],
        ..Plan::default()
    }
}

/// With ways that this person has made for themselves.
fn adds(n: u8, role: Role, storage_id: &[u8; 16]) -> Plan {
    let key_file = [n; 32];
    let ways = [NewWay::KeyFile(&key_file)];
    Plan {
        requests: vec![asks(who(n), storage_id, &ways)],
        ..set(who(n), role)
    }
}

/// The request of somebody who will sign in like this.
fn asks(who: &Identity, storage_id: &[u8; 16], ways: &[NewWay<'_>]) -> Request {
    let ways = replace_ways(who, storage_id, &[], |_| false, ways).unwrap();
    let request = Request::make(who, storage_id, 1, None, Some(&ways.bytes));
    request.unwrap().1
}

type State<'a> = crate::state::State<&'a TestDisk>;

/// `None` if there is none.
fn open_state<'a>(local: &'a TestDisk, storage_id: &[u8; 16]) -> Result<Option<State<'a>>, Error> {
    match State::open(local, storage_id) {
        Err(crate::state::Error::Missing) => Ok(None),
        state => Ok(Some(state?)),
    }
}

/// A device with its copy of the synced folder. The power goes for both.
struct Device {
    folder: TestDisk,
    local: TestDisk,
}

type Files = Vec<(String, Vec<u8>)>;

fn write_all(disk: &TestDisk, files: &Files) {
    for (path, bytes) in files {
        for (at, _) in path.match_indices('/') {
            let _ = disk.create_dir(&path[..at]);
        }
        disk.create(path, bytes).unwrap();
    }
    disk.settle();
}

impl Device {
    fn new() -> Device {
        let folder = TestDisk::new();
        let local = folder.beside();
        Device { folder, local }
    }

    fn of(folder: &Files, local: &Files) -> Device {
        let device = Device::new();
        write_all(&device.folder, folder);
        write_all(&device.local, local);
        device
    }

    /// Another device to which everything in the folder was synced.
    fn new_with(folder: &TestDisk) -> Device {
        Device::of(&folder.files(), &Vec::new())
    }

    fn restart(&self, seed: u64) {
        self.folder.restart(seed);
        self.local.restart(seed + 100);
    }

    /// Opens the storage as a program does that writes. A device without a state
    /// gets one.
    fn open(&self, storage_id: &[u8; 16], key: &Key<'_>) -> Result<Session<'_>, Error> {
        let mut session = self.open_to_look(storage_id, key)?;
        session.settle();
        Ok(session)
    }

    fn open_to_look(&self, storage_id: &[u8; 16], key: &Key<'_>) -> Result<Session<'_>, Error> {
        self.open_as(storage_id, key, None)
    }

    fn open_as(
        &self,
        storage_id: &[u8; 16],
        key: &Key<'_>,
        member: Option<&[u8; FINGERPRINT_LEN]>,
    ) -> Result<Session<'_>, Error> {
        let mut state = match open_state(&self.local, storage_id)? {
            Some(state) => state,
            None => State::create(&self.local, storage_id, Notes::default())?,
        };
        let store = Store::new(&self.folder);
        let mut news = Vec::new();
        let mut desk = Desk {
            store: &store,
            state: &mut state,
            now_ms: 1,
            tell: &mut |one| news.push(one),
        };
        let people = People::open(&mut desk, &self.local, storage_id, key, member, false)?;
        Ok(Session {
            store,
            state,
            people,
            news,
            now_ms: 1,
            headers: Vec::new(),
            unread: BTreeSet::new(),
        })
    }
}

/// An open storage.
struct Session<'a> {
    store: Store<&'a TestDisk>,
    state: State<'a>,
    people: People<&'a TestDisk>,
    news: Vec<News>,
    now_ms: i64,
    /// All that there are, and those that cannot be read.
    headers: Vec<(Place, FileRef)>,
    unread: BTreeSet<Place>,
}

impl<'a> Session<'a> {
    fn act<T>(
        &mut self,
        act: impl FnOnce(&mut People<&'a TestDisk>, &mut Desk<'_, &'a TestDisk>) -> T,
    ) -> T {
        self.now_ms += 1;
        let mut desk = Desk {
            store: &self.store,
            state: &mut self.state,
            now_ms: self.now_ms,
            tell: &mut |one| self.news.push(one),
        };
        act(&mut self.people, &mut desk)
    }

    fn settle(&mut self) {
        self.act(|people, desk| people.settle(desk));
    }

    /// What a program does before it writes.
    fn refresh(&mut self) -> Result<(), Error> {
        self.act(|people, desk| people.look(desk))?;
        self.settle();
        Ok(())
    }

    fn try_change(&mut self, by: By<'_>, plan: &Plan, told: &ToTell) -> Result<Stored, NotMade> {
        let all = AllHeaders {
            files: self.headers.clone(),
            unread: self.unread.clone(),
            ..AllHeaders::default()
        };
        self.act(|people, desk| people.change(desk, by, plan, told, |_, _| Ok(all)))
    }

    /// By a person who agrees to whatever they are told. Gives that back too.
    fn agree(&mut self, by: By<'_>, plan: &Plan) -> Result<(Stored, ToTell), NotMade> {
        match self.try_change(by, plan, &ToTell::default()) {
            Err(NotMade::NotTold(told)) => {
                let stored = self.try_change(by, plan, &told)?;
                Ok((stored, *told))
            }
            stored => Ok((stored?, ToTell::default())),
        }
    }

    /// The hash of the change that was made, with nothing that went wrong.
    fn change(&mut self, by: By<'_>, plan: &Plan) -> Id {
        only_one(self.agree(by, plan).unwrap().0)
    }

    fn told(&mut self, by: By<'_>, plan: &Plan) -> ToTell {
        match self.try_change(by, plan, &ToTell::default()) {
            Err(NotMade::NotTold(told)) => *told,
            other => panic!("{other:?}"),
        }
    }

    /// The person goes on without everything that is missing.
    fn answer(&mut self) {
        let Err(Wait::Missing(missing)) = self.root() else {
            panic!("nothing is missing");
        };
        let answered = self.act(|people, desk| people.go_on_without(desk, &missing));
        answered.unwrap();
    }

    /// What was told since the last call.
    fn take_news(&mut self) -> Vec<News> {
        std::mem::take(&mut self.news)
    }

    /// The person looks at every removal that has no effect.
    fn see_removals(&mut self) {
        if let Err(Wait::Unseen(unseen)) = self.people.has_seen_removals(&self.state.notes) {
            let seen = self.act(|people, desk| people.saw_removals(desk, &unseen));
            seen.unwrap();
        }
    }

    fn write(&mut self, n: u8, by: &Identity, root: Id) {
        self.headers.push((place(n), header(n, by, root)));
    }

    fn view(&self) -> &View {
        self.people.book().view().unwrap()
    }

    fn role(&self, who: &Identity) -> Role {
        self.view().role(&who.id())
    }

    /// The root under which this person writes now.
    fn root(&self) -> Result<Id, Wait> {
        let writer = self.people.may_write(&self.state.notes)?;
        assert_eq!(writer.signer().id(), self.people.me());
        Ok(writer.root().change)
    }

    fn put_change(&self, change: &(Vec<u8>, Change)) {
        let file = change_file(&change.1.hash);
        self.store.put_access_file(&file, &change.0).unwrap();
    }
}

fn place(n: u8) -> Place {
    Place {
        dir_id: [0; 16],
        name: format!("{n}.clh"),
    }
}

fn header(n: u8, by: &Identity, root: Id) -> FileRef {
    FileRef {
        hash: [n; 32],
        signer: by.id(),
        root,
    }
}

fn hashes(stored: Stored) -> Vec<Id> {
    assert!(stored.trouble.is_none(), "{stored:?}");
    assert!(stored.not_made.is_empty());
    stored.made.iter().map(|file| file.hash).collect()
}

fn only_one(stored: Stored) -> Id {
    let [hash] = hashes(stored)[..] else {
        panic!("one was made");
    };
    hash
}

/// A storage with four members and their ways, as it is on two disks.
struct Base {
    storage_id: [u8; 16],
    owner: Identity,
    daily: Identity,
    folder: Files,
    local: Files,
}

/// The everyday identity is an Admin here, as after the first invitation.
static BASE: LazyLock<Base> = LazyLock::new(|| {
    let device = Device::new();
    let founded = found(&device, Some(&recovery_key(1)), Role::Admin).unwrap();
    let storage_id = founded.storage_id;
    drop(founded.state);
    let mut session = device.open(&storage_id, &founded.me.key()).unwrap();
    let key = owners_key();
    for (n, role) in [
        (ADMIN, Role::Admin),
        (EDITOR, Role::Editor),
        (VIEWER, Role::Viewer),
    ] {
        session.change(By::Owner(&key), &adds(n, role, &storage_id));
    }
    let owner = session.people.identity(By::Owner(&key)).unwrap();
    let owner = Identity::from_seed(&owner.seed());
    drop(session);
    Base {
        storage_id,
        owner,
        daily: founded.me.0,
        folder: device.folder.files(),
        local: device.local.files(),
    }
});

impl Base {
    /// The device that has made the storage.
    fn device(&self) -> Device {
        Device::of(&self.folder, &self.local)
    }

    /// Everybody whose keys the tests have.
    fn everybody(&self) -> Vec<&Identity> {
        let others = [ADMIN, EDITOR, VIEWER, OTHER, STRANGER].map(who);
        [&self.owner, &self.daily]
            .into_iter()
            .chain(others)
            .collect()
    }

    fn first(&self) -> Id {
        let first = changes_in(&self.folder);
        let mut first = first
            .into_iter()
            .filter(|(_, change)| change.padding.is_some());
        first.next().unwrap().1.hash
    }
}

/// Whom a key offers first, or why it opens nobody in the last storage.
fn first_offer(
    folder: &TestDisk,
    key: &Key<'_>,
    storage: Option<&[u8; 16]>,
    member: Option<&[u8; FINGERPRINT_LEN]>,
) -> Result<Offer, Error> {
    let mut found = offers(&Store::new(folder), key, storage, member)?;
    match found.open.is_empty() {
        true => Err(found.closed.pop().unwrap().1),
        false => Ok(found.open.swap_remove(0)),
    }
}

fn found<'a>(
    device: &'a Device,
    recovery_key: Option<&RecoveryKey>,
    role: Role,
) -> Result<Founded<State<'a>>, Error> {
    found_in_spite_of(device, recovery_key, role, &BTreeSet::new())
}

fn found_in_spite_of<'a>(
    device: &'a Device,
    recovery_key: Option<&RecoveryKey>,
    role: Role,
    in_spite_of: &BTreeSet<AccessFile>,
) -> Result<Founded<State<'a>>, Error> {
    let founding = Founding {
        recovery_key,
        ways: &[NewWay::KeyFile(&DAILY_FILE)],
        role,
        padding: true,
        in_spite_of,
    };
    let store = Store::new(&device.folder);
    create(&store, &device.local, &founding, |storage_id, notes| {
        Ok(State::create(&device.local, storage_id, notes)?)
    })
}

fn changes_in(files: &Files) -> Vec<(ChangeFile, Change)> {
    let changes = files.iter().filter(|(path, _)| path.ends_with(".clc"));
    let changes = changes.map(|(path, bytes)| {
        let name = path
            .rsplit('/')
            .next()
            .unwrap()
            .strip_suffix(".clc")
            .unwrap();
        let hash = HEXLOWER
            .decode(name.as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let start = clatra_core::people::Start::read(bytes).unwrap();
        let buffer = [&[0; ChangeFile::ROOM_IN_FRONT], &bytes[..]].concat();
        let file = ChangeFile::read(buffer, &hash, &start.storage_id).unwrap();
        let change = file.trust_own_copy(&KeyRing::default());
        change.map(|change| (file, change))
    });
    // Without those of a later version.
    changes.filter_map(Result::ok).collect()
}

/// The roots that somebody can open who has every file and keeps to no rule.
fn opens(changes: &[(ChangeFile, Change)], me: &Identity) -> BTreeSet<Id> {
    let find = |hash: &Id| changes.iter().find(|(_, change)| change.hash == *hash);
    let mut open: BTreeMap<Id, Secret<32>> = BTreeMap::new();
    let own = changes.iter().filter_map(|(file, change)| {
        let root = change.open_root(file, me).ok()??;
        Some((change.hash, root))
    });
    let mut todo: Vec<(Id, Secret<32>)> = own.collect();
    while let Some((hash, root)) = todo.pop() {
        if open.contains_key(&hash) {
            continue;
        }
        let (file, change) = find(&hash).unwrap();
        let check = |older: &Id| find(older).map(|(_, change)| change.check);
        let older = change.open_older_roots(file, &root, check);
        for (older, root) in older.unwrap_or_default() {
            if let OlderRoot::Right(root) = root {
                todo.push((older, root));
            }
        }
        open.insert(hash, root);
    }
    open.into_keys().collect()
}

/// Every member can open the root in use, and nobody else, with all that lies in
/// the folder.
fn only_members_open(session: &Session, root: &Id) {
    let changes = changes_in(&session.store.disk().files());
    for one in BASE.everybody() {
        let is_open = opens(&changes, one).contains(root);
        assert_eq!(
            is_open,
            session.role(one) > Role::Nobody,
            "{:?}",
            session.role(one)
        );
    }
}

fn finished(news: &[News]) -> Vec<(AccessFile, bool)> {
    let finished = news.iter().filter_map(|news| match news {
        News::Finished { file, is_made } => Some((*file, *is_made)),
        _ => None,
    });
    finished.collect()
}

fn new_roots(news: &[News]) -> usize {
    let new_root = |news: &&News| matches!(news, News::NewRoot(_));
    news.iter().filter(new_root).count()
}

#[test]
fn new_storage_opens_with_every_way_of_its_owner() {
    for (role, padding) in [(Role::Editor, true), (Role::Admin, false)] {
        let device = Device::new();
        let key = NewRecoveryKey::random();
        let shown = Secret::from_bytes(*key.show().expose());
        let key = key.given_out();
        let ways = [NewWay::KeyFile(&DAILY_FILE)];
        let founding = Founding {
            recovery_key: Some(&key),
            ways: &ways,
            role,
            padding,
            in_spite_of: &BTreeSet::new(),
        };
        let store = Store::new(&device.folder);
        let founded = create(&store, &device.local, &founding, |storage_id, notes| {
            Ok(State::create(&device.local, storage_id, notes)?)
        });
        let Founded {
            storage_id,
            me,
            state,
            trouble,
        } = founded.unwrap();
        assert!(trouble.is_none() && state.notes.changes().is_none());
        drop(state);
        // The folder of the root directory is there too.
        assert_eq!(store.directories().unwrap().items, [storage_id]);

        for key in [Key::Recovery(&shown), Key::Keyfile(&DAILY_FILE)] {
            let mut session = device.open(&storage_id, &key).unwrap();
            assert_eq!(session.people.me(), me.id());
            assert_eq!(
                (session.role(&me.0), session.people.padding()),
                (role, padding)
            );
            let news = session.take_news();
            assert!(finished(&news).is_empty(), "{news:?}");
            session.root().unwrap();
            // They have one recovery key for both.
            let owner = session.people.identity(By::Owner(&shown)).unwrap();
            assert!(is_owner(&owner.id(), &storage_id));
            let seed = session.people.seed_to_remember().unwrap();
            assert_eq!(seed.expose(), me.0.seed().expose());

            let offers = offers(&store, &key, None, None).unwrap();
            assert!(offers.closed.is_empty() && !offers.can_be_more);
            let [offer] = &offers.open[..] else {
                panic!("one is offered");
            };
            assert_eq!((offer.storage_id, offer.role), (storage_id, role));
            assert_eq!(offer.me.id(), me.id());
            assert_eq!(offer.me.fingerprint(), PublicKeys::of(&me.0).fingerprint());
            assert_eq!(offer.owner, PublicKeys::of(&owner).fingerprint());
        }
    }
}

/// Spec, "The first change": "In one that holds headers but no first change it
/// makes none." Whoever made them has only not synced the rest yet.
#[test]
fn storage_is_not_made_beside_files_of_another() {
    let id = &BASE.storage_id;
    let blocks = BlockFile {
        file_id: [7; 16],
        sealed_len: 100,
    };
    type Leaves<'a> = &'a dyn Fn(&Store<&TestDisk>);
    let leaves: [Leaves; 3] = [
        &|store| {
            let name = "A".repeat(40);
            store.create_directory(id).unwrap();
            store.put_entry(id, &name, b"a header").unwrap();
        },
        &|store| store.create_blocks(&blocks).unwrap(),
        // Left where making one was interrupted.
        &|store| store.create_directory(id).unwrap(),
    ];
    for (n, leave) in leaves.into_iter().enumerate() {
        let device = Device::new();
        leave(&Store::new(&device.folder));
        let before = device.folder.files();
        let made = found(&device, None, Role::Editor).map(drop);
        match n {
            2 => made.unwrap(),
            _ => {
                assert!(matches!(made, Err(Error::StorageExists)), "{n}");
                assert!(device.folder.files() == before && device.local.files().is_empty());
            }
        }
    }
}

/// The program that keeps the state can save it and fail all the same. Then there
/// is no storage, also not later.
#[test]
fn state_that_was_saved_and_has_failed_makes_no_storage() {
    let device = Device::new();
    let store = Store::new(&device.folder);
    let owners = owners_key();
    let recovery_key = recovery_key(1);
    let nothing = BTreeSet::new();
    let mut founding = Founding {
        recovery_key: Some(&recovery_key),
        ways: &[],
        role: Role::Editor,
        padding: true,
        in_spite_of: &nothing,
    };
    let mut saved = None;
    let made = create(&store, &device.local, &founding, |storage_id, notes| {
        saved = Some(*storage_id);
        State::create(&device.local, storage_id, notes)?;
        Err::<State, _>(Error::Io(io::Error::other("no")))
    });
    assert!(matches!(made.err(), Some(Error::Io(_))));
    let saved = saved.unwrap();
    let key = Key::Recovery(&owners);
    assert!(matches!(
        device.open(&saved, &key).err(),
        Some(Error::NotComplete)
    ));

    let Some(Error::OnlyWays(left)) = found(&device, None, Role::Editor).err() else {
        panic!("what is left was not named");
    };
    founding.in_spite_of = &left;
    let made = create(&store, &device.local, &founding, |storage_id, notes| {
        Ok(State::create(&device.local, storage_id, notes)?)
    });
    let id = made.unwrap().storage_id;
    assert!(matches!(
        device.open(&saved, &key).err(),
        Some(Error::NotComplete)
    ));
    device.open(&id, &key).unwrap().root().unwrap();
    // To a new device both are named, and what is left does not hide a wrong key.
    let offers = |key| offers(&store, key, None, None).unwrap();
    let found = offers(&key);
    assert_eq!((found.open.len(), found.open[0].storage_id), (1, id));
    assert!(matches!(found.closed[..], [(one, Error::NotComplete)] if one == saved));
    let wrong = offers(&Key::Keyfile(&[0x55; 32])).closed;
    let is_wrong = |(one, why): &([u8; 16], Error)| match why {
        Error::WrongKey => *one == id,
        Error::NotComplete => *one == saved,
        _ => false,
    };
    assert!(wrong.len() == 2 && wrong.iter().all(is_wrong), "{wrong:?}");
}

/// Files of a person, of another program and what is left of other storages.
#[test]
fn making_a_storage_changes_no_file_that_was_there() {
    let hex = "ab".repeat(32);
    let id = HEXLOWER.encode(&BASE.storage_id);
    let theirs = [
        "notes.txt".to_string(),
        "config/settings.yml".into(),
        "config/0123456789abcdef.tmp".into(),
        format!("config/{hex}.clw"),
        "config/1.cl".into(),
        "d/readme.md".into(),
        format!("d/{id}/letter.pdf"),
        "data/photo.jpg".into(),
        "b/ab/x.bin".into(),
        "requests/x.txt".into(),
    ];
    let theirs = theirs.map(|path| (path.clone(), path.into_bytes()));
    let mut made = 0;
    for seed in 0..60 {
        let mut random = several::Random(seed + 1);
        let there = theirs.iter().filter(|_| random.below(3) == 0);
        let there: Files = there.cloned().collect();
        let device = Device::of(&there, &Vec::new());
        let fault = [Fault::PowerLoss, Fault::Once, Fault::ReadOnly][random.below(3)];
        let disk = [&device.folder, &device.local][random.below(2)];
        disk.fail_after(random.below(45), fault);
        let ways = Traces::read(&Store::new(&device.folder)).map_or_default(|one| one.ways);
        let founded = found_in_spite_of(&device, None, Role::Admin, &ways);
        made += usize::from(founded.is_ok());
        for restarts in [false, true] {
            if restarts {
                device.restart(seed);
            }
            let now: BTreeMap<String, Vec<u8>> = device.folder.files().into_iter().collect();
            for (path, bytes) in &there {
                assert_eq!(now.get(path), Some(bytes), "seed {seed}: {path}");
            }
        }
    }
    assert!((10..60).contains(&made), "{made}");
}

/// Nobody has the keys of the Owner then, and this storage can never have an
/// Admin.
#[test]
fn storage_can_be_made_without_a_recovery_key() {
    let device = Device::new();
    let founded = found(&device, None, Role::Editor).unwrap();
    drop(founded.state);
    let ways = Traces::read(&Store::new(&device.folder)).unwrap().ways;
    assert_eq!(ways.len(), 1);
    let key = Key::Keyfile(&DAILY_FILE);
    let mut session = device.open(&founded.storage_id, &key).unwrap();
    session.root().unwrap();
    let key = owners_key();
    let refused = session.try_change(
        By::Owner(&key),
        &set(who(OTHER), Role::Viewer),
        &ToTell::default(),
    );
    assert!(matches!(
        refused,
        Err(NotMade::Failed(Error::OwnerHasNoWays))
    ));
    let refused = session.try_change(By::Me, &set(who(OTHER), Role::Viewer), &ToTell::default());
    let needs = Role::Admin;
    assert!(matches!(refused, Err(NotMade::Refused(e)) if e == Refusal::NotAllowed { needs }));
}

#[test]
fn storage_is_not_made_where_there_is_a_part_of_one() {
    let refused = |folder: &Files, in_spite_of: &BTreeSet<AccessFile>| {
        let device = Device::of(folder, &Vec::new());
        let made = found_in_spite_of(&device, None, Role::Editor, in_spite_of);
        let made = made.map(drop);
        let left = device.local.files();
        assert!(made.is_ok() || (device.folder.files() == *folder && left.is_empty()));
        made.err()
    };
    let ends_with = |end: &str| {
        let files = BASE.folder.iter().filter(|(path, _)| path.ends_with(end));
        files.cloned().collect::<Files>()
    };
    let nothing = BTreeSet::new();
    let exists = |e| matches!(e, Some(Error::StorageExists));
    assert!(exists(refused(&BASE.folder, &nothing)));
    // One change that says nothing about the Owner is enough.
    let changes = ends_with(".clc");
    for change in changes {
        assert!(exists(refused(&vec![change], &nothing)));
    }
    // It can also be of an older version of the program, or damaged.
    let old = (format!("config/1-{}.clc", "0".repeat(32)), vec![0; 40]);
    let is_old = |e| matches!(e, Some(Error::OldStorage));
    assert!(is_old(refused(&vec![old.clone()], &nothing)));

    // Nobody can tell what this one belongs to.
    let unknown = (ways_file(&[1; 32]).path(), vec![0; 40]);
    let refused_as = refused(&vec![unknown], &nothing);
    assert!(matches!(refused_as, Some(Error::OnlyWays(ways)) if ways.len() == 1));

    let mut ways = ends_with(".clw");
    let last = ways.pop().unwrap();
    let Some(Error::OnlyWays(named)) = refused(&ways, &nothing) else {
        panic!("they can belong to a storage that is still arriving");
    };
    assert_eq!(named.len(), ways.len());
    assert!(refused(&ways, &named).is_none());
    // Beside something else there is no such question.
    let mut both: Files = ways.iter().cloned().chain([old]).collect();
    both.sort();
    assert!(exists(refused(&both, &named)));
    // Nobody was asked about the one that has arrived since.
    ways.push(last);
    let refused = refused(&ways, &named);
    assert!(matches!(refused, Some(Error::OnlyWays(all)) if all.len() == named.len() + 1));
}

/// After each operation every member opens the root in use, and nobody else.
#[test]
fn every_change_gives_its_root_to_the_members_alone() {
    let device = BASE.device();
    let key = Key::Identity(&BASE.daily);
    let owners = owners_key();
    let by_owner = By::Owner(&owners);
    let mut session = device.open(&BASE.storage_id, &key).unwrap();
    only_members_open(&session, &session.root().unwrap());
    let before = session.root().unwrap();

    let steps = [
        (By::Me, adds(OTHER, Role::Viewer, &BASE.storage_id)),
        (By::Me, set(who(OTHER), Role::Editor)),
        (By::Me, set(who(EDITOR), Role::Nobody)),
        (by_owner, set(who(OTHER), Role::Admin)),
        (By::Me, Plan::default()),
        (by_owner, set(who(ADMIN), Role::Viewer)),
        (by_owner, set(who(EDITOR), Role::Admin)),
        (by_owner, set(who(EDITOR), Role::Nobody)),
        (By::Me, set(who(VIEWER), Role::Nobody)),
        (by_owner, Plan::default()),
    ];
    for (by, plan) in steps {
        let made = session.change(by, &plan);
        for one in &plan.people {
            assert_eq!(session.view().role(one.keys.id()), one.role);
        }
        let root = session.root().unwrap();
        assert_eq!(root, made);
        only_members_open(&session, &root);
        // Whoever writes has got every older root.
        let changes = changes_in(&device.folder.files());
        assert!(opens(&changes, &BASE.daily).is_superset(&[before, BASE.first()].into()));
        assert!(
            session
                .take_news()
                .iter()
                .all(|news| { matches!(news, News::Arrived(_)) })
        );
    }
    // Another device of a member that has only the folder sees the same.
    let mut others = Device::new_with(&device.folder);
    others.local = TestDisk::new();
    let theirs = others
        .open(&BASE.storage_id, &Key::Identity(who(OTHER)))
        .unwrap();
    assert_eq!(theirs.root(), session.root());
    assert_eq!(
        theirs.people.name_key().expose(),
        session.people.name_key().expose()
    );
    drop(theirs);
    let gone = others.open(&BASE.storage_id, &Key::Identity(who(VIEWER)));
    assert!(matches!(gone.err(), Some(Error::Revoked)));
}

/// Whoever was added signs in with the ways that came with the change.
#[test]
fn everybody_signs_in_with_their_own_ways() {
    let device = Device::new_with(&BASE.device().folder);
    let other = device
        .open(&BASE.storage_id, &Key::Keyfile(&[EDITOR; 32]))
        .unwrap();
    assert_eq!(other.people.me(), who(EDITOR).id());
    let wrong = |key: &Key, member| first_offer(&device.folder, key, None, member).err();
    assert!(matches!(
        wrong(&Key::Keyfile(&[OTHER; 32]), None),
        Some(Error::WrongKey)
    ));
    // The same bytes in place of another key open nothing.
    assert!(matches!(
        wrong(&Key::Recovery(&Secret::from_bytes([EDITOR; 32])), None),
        Some(Error::WrongKey)
    ));
    let editor = Key::Keyfile(&[EDITOR; 32]);
    let [editors, viewers] = [EDITOR, VIEWER].map(|n| PublicKeys::of(who(n)).fingerprint());
    assert!(wrong(&editor, Some(&editors)).is_none());
    assert!(matches!(
        wrong(&editor, Some(&viewers)),
        Some(Error::WrongKey)
    ));
}

/// Otherwise a request could bring in ways for somebody whom nobody has asked
/// about, or for a member, whose own they would replace.
#[test]
fn ways_of_nobody_who_is_added_are_not_stored() {
    let id = &BASE.storage_id;
    let device = BASE.device();
    let mut session = device.open(id, &Key::Identity(&BASE.daily)).unwrap();
    let plan = |entry: NewEntry, ways_of: &Identity| {
        let key = recovery_key(7);
        Plan {
            people: vec![entry],
            requests: vec![asks(ways_of, id, &[NewWay::Recovery(&key)])],
            ..Plan::default()
        }
    };
    let [admin, viewer, other, stranger] = [ADMIN, VIEWER, OTHER, STRANGER].map(who);
    let before = (device.folder.files(), device.local.files());
    for (plan, role) in [
        (plan(says(other, Role::Viewer), stranger), Role::Nobody),
        (plan(says(other, Role::Viewer), admin), Role::Admin),
        (plan(says(other, Role::Viewer), &BASE.owner), Role::Owner),
        (plan(says(viewer, Role::Editor), viewer), Role::Viewer),
        (plan(says(viewer, Role::Nobody), viewer), Role::Viewer),
        (plan(says(other, Role::Nobody), other), Role::Nobody),
    ] {
        let refused = session.agree(By::Me, &plan);
        assert!(
            matches!(refused, Err(NotMade::NotNew(has)) if has == role),
            "{refused:?}"
        );
        assert_eq!((device.folder.files(), device.local.files()), before);
    }

    // Another Admin was quicker, and has not got their ways.
    let elsewhere = BASE.device();
    let mut theirs = elsewhere.open(id, &Key::Identity(admin)).unwrap();
    theirs.change(By::Me, &set(other, Role::Viewer));
    send(&elsewhere.folder, &device.folder);
    let mut plan = adds(OTHER, Role::Editor, id);
    let refused = session.agree(By::Me, &plan);
    assert!(matches!(refused, Err(NotMade::NotNew(_))), "{refused:?}");
    plan.requests.clear();
    session.change(By::Me, &plan);
    assert_eq!(session.role(other), Role::Editor);
    // Whoever has gone and comes back brings new ones.
    session.change(By::Me, &set(other, Role::Nobody));
    session.change(By::Me, &adds(OTHER, Role::Viewer, id));
    let theirs = Device::new_with(&device.folder);
    theirs.open(id, &Key::Keyfile(&[OTHER; 32])).unwrap();
}

/// Brings what is new in one folder into the other.
fn send(from: &TestDisk, to: &TestDisk) {
    let there: BTreeSet<String> = to.files().into_iter().map(|(path, _)| path).collect();
    let new = from.files().into_iter();
    write_all(to, &new.filter(|(path, _)| !there.contains(path)).collect());
}

/// What a program leaves that keeps to no rule, but has read everything.
fn by_admin(session: &Session, people: Vec<NewEntry>, unknown: &[Id]) -> (Vec<u8>, Change) {
    let changes = session.people.book().changes().keys();
    let known: Vec<Id> = changes.chain(unknown).copied().collect();
    let to = BASE.everybody();
    let to = to
        .into_iter()
        .filter(|one| session.role(one) > Role::Nobody);
    let to: Vec<&Identity> = to.collect();
    any_change(who(ADMIN), &BASE.storage_id, people, &known, &to)
}

const UNKNOWN: Id = [0xee; 32];

/// For each thing that a person has to see: without it the same is asked again,
/// and nothing has happened.
#[test]
fn nothing_is_signed_before_all_of_it_was_shown() {
    let owners = owners_key();
    let by_owner = By::Owner(&owners);
    let key = Key::Identity(&BASE.daily);

    /// Changes the plan too if it depends on what was made.
    type Before = fn(&mut Session, &mut Plan);
    type Hide = fn(&mut ToTell);
    let remove = |n| set(who(n), Role::Nobody);
    let admin_adds: Before = |session, _| {
        let device = Device::new_with(session.store.disk());
        let key = Key::Identity(who(ADMIN));
        let mut admin = device.open(&BASE.storage_id, &key).unwrap();
        admin.change(By::Me, &adds(OTHER, Role::Viewer, &BASE.storage_id));
        send(&device.folder, session.store.disk());
        session.refresh().unwrap();
    };
    let no_people: Hide = |told| told.effects.people.clear();
    let cases: [(&str, By, Plan, Before, Hide); 9] = [
        (
            "lowers an Admin",
            by_owner,
            remove(ADMIN),
            |_, _| {},
            |told| told.lowers.clear(),
        ),
        (
            "what the Admin did",
            by_owner,
            set(who(ADMIN), Role::Editor),
            admin_adds,
            |told| told.lowers.values_mut().for_each(BTreeSet::clear),
        ),
        (
            "goes by a taking back",
            by_owner,
            set(who(ADMIN), Role::Editor),
            |session, plan| {
                let device = Device::new_with(session.store.disk());
                let key = Key::Identity(who(ADMIN));
                let mut admin = device.open(&BASE.storage_id, &key).unwrap();
                let made = admin.change(By::Me, &adds(OTHER, Role::Viewer, &BASE.storage_id));
                plan.take_back.insert(made);
                send(&device.folder, session.store.disk());
                session.refresh().unwrap();
            },
            no_people,
        ),
        (
            "files that come in",
            By::Me,
            set(who(VIEWER), Role::Editor),
            |session, _| session.write(1, who(VIEWER), session.root().unwrap()),
            no_people,
        ),
        (
            "what somebody names",
            By::Me,
            remove(EDITOR),
            |session, _| session.write(1, who(EDITOR), UNKNOWN),
            |told| told.ends.clear(),
        ),
        (
            "missing after it",
            By::Me,
            set(who(VIEWER), Role::Editor),
            |session, _| session.write(1, who(VIEWER), UNKNOWN),
            |told| told.missing.clear(),
        ),
        (
            "unread",
            By::Me,
            remove(EDITOR),
            |session, _| session.unread = [place(1)].into(),
            |told| told.unread.clear(),
        ),
        (
            "announces",
            by_owner,
            Plan {
                people: vec![
                    says(&BASE.daily, Role::Admin),
                    marked(who(ADMIN), Role::Admin),
                ],
                ..Plan::default()
            },
            |session, plan| {
                let newer = next_version_change(who(ADMIN), &BASE.storage_id, b"new");
                let hash: Id = Sha256::digest(&newer).into();
                session
                    .store
                    .put_access_file(&change_file(&hash), &newer)
                    .unwrap();
                session.refresh().unwrap();
                // As long as this is open nothing can be said about the rest.
                let owners = owners_key();
                let told = ToTell::default();
                let refused = session.try_change(By::Owner(&owners), plan, &told);
                assert!(matches!(refused, Err(NotMade::Waits(Wait::Missing(_)))));
                session.answer();
            },
            |told| told.effects.announce.clear(),
        ),
        (
            "handed on",
            By::Me,
            Plan::default(),
            |session, plan| {
                let change = by_admin(session, Vec::new(), &[UNKNOWN]);
                session.put_change(&change);
                session.refresh().unwrap();
                session.answer();
                plan.hand_on.insert(change.1.hash);
            },
            |told| told.effects.get_roots.clear(),
        ),
    ];
    for (name, by, mut plan, before, hide) in cases {
        let device = BASE.device();
        let mut session = device.open(&BASE.storage_id, &key).unwrap();
        before(&mut session, &mut plan);
        let folder = device.folder.files();
        let told = session.told(by, &plan);
        let mut less = told.clone();
        hide(&mut less);
        assert_ne!(less, told, "{name}");
        match session.try_change(by, &plan, &less) {
            Err(NotMade::NotTold(again)) => assert_eq!(*again, told, "{name}"),
            other => panic!("{name}: {other:?}"),
        }
        assert!(device.folder.files() == folder, "{name}");
        // To have seen more does no harm.
        let mut more = told.clone();
        more.missing.insert(What::Change([0xaa; 32]));
        more.unread.insert(place(100));
        only_one(session.try_change(by, &plan, &more).unwrap());
        for one in &plan.people {
            assert_eq!(session.view().role(one.keys.id()), one.role, "{name}");
        }
    }
}

/// Each reason not to write, and what ends it. Afterwards the device does not ask
/// again, also after a restart.
#[test]
fn who_signs_files_is_given_out_only_when_nothing_speaks_against_it() {
    let owners = owners_key();
    let by_owner = By::Owner(&owners);
    let daily = Key::Identity(&BASE.daily);
    let id = &BASE.storage_id;

    let device = BASE.device();
    let viewer = device.open(id, &Key::Identity(who(VIEWER))).unwrap();
    assert_eq!(viewer.root(), Err(Wait::NotAWriter(Role::Viewer)));
    drop(viewer);

    // The Admin removes one and adds another while the Owner makes an Editor of
    // the Admin. Only the removal is to be seen before anything is written.
    let mut session = device.open(id, &daily).unwrap();
    let elsewhere = Device::new_with(&device.folder);
    let mut admin = elsewhere.open(id, &Key::Identity(who(ADMIN))).unwrap();
    admin.change(By::Me, &set(who(VIEWER), Role::Nobody));
    admin.change(By::Me, &adds(OTHER, Role::Viewer, id));
    session.change(by_owner, &set(who(ADMIN), Role::Editor));
    send(&elsewhere.folder, &device.folder);
    session.refresh().unwrap();
    let Err(Wait::Unseen(unseen)) = session.root() else {
        panic!("nobody has seen that the removal has no effect");
    };
    let [one] = &unseen[..] else {
        panic!("it was one");
    };
    assert_eq!((one.admin, one.who), (who(ADMIN).id(), who(VIEWER).id()));
    session
        .act(|people, desk| people.saw_removals(desk, &unseen))
        .unwrap();
    session.root().unwrap();

    // Something is missing.
    let root = session.root().unwrap();
    let there = FileRef {
        root: UNKNOWN,
        ..header(1, who(EDITOR), root)
    };
    session.act(|people, desk| people.saw(desk, [(place(1), Some(there))]));
    session.answer();
    session.root().unwrap();
    drop(session);
    let session = device.open(id, &daily).unwrap();
    session.root().unwrap();
    drop(session);

    // A later version is announced.
    let device = BASE.device();
    let mut session = device.open(id, &daily).unwrap();
    let newer = next_version_change(&BASE.owner, id, b"new");
    let hash: Id = Sha256::digest(&newer).into();
    session
        .store
        .put_access_file(&change_file(&hash), &newer)
        .unwrap();
    session.refresh().unwrap();
    assert!(matches!(session.root(), Err(Wait::Newer(_))));
    // No answer helps, and the Owner cannot take the mark from the Owner.
    for by in [By::Me, by_owner] {
        let refused = session.agree(by, &Plan::default());
        assert!(matches!(refused, Err(NotMade::Waits(Wait::Newer(_)))));
    }
}

/// An Admin that keeps to no rule closes the new root to one member.
#[test]
fn who_was_locked_out_is_told_and_an_admin_makes_a_new_root() {
    let id = &BASE.storage_id;
    let device = BASE.device();
    let mut session = device.open(id, &Key::Identity(&BASE.daily)).unwrap();
    let old = session.root().unwrap();
    let first = BASE.first();
    let mut known: Vec<Id> = session.people.book().changes().keys().copied().collect();
    // Whoever hands on its root says so in place of this.
    known.retain(|change| *change != first);
    // Somebody goes, so that the old root is of no use any more.
    let gone = NewEntry {
        files: Some(HashList::default()),
        ..says(who(VIEWER), Role::Nobody)
    };
    let close_to = |closed_to: &Identity, others: [&Identity; 3]| {
        let people = vec![gone.clone()];
        change_closed_to(closed_to, who(ADMIN), id, people, &known, &[first], &others)
    };
    let [owner, daily, admin, editor] = [&BASE.owner, &BASE.daily, who(ADMIN), who(EDITOR)];
    // Whether the own root is closed, and how many older ones are wrong.
    let locked = |news: &[News]| -> Vec<(bool, usize)> {
        let locked = news.iter().filter_map(|news| match news {
            News::Locked(locked) => Some(locked),
            _ => None,
        });
        let locked = locked.filter(|locked| locked.by == admin.id());
        locked
            .map(|one| (!one.closed_to.is_empty(), one.wrong_older))
            .collect()
    };

    // An Editor cannot help itself, and says who can.
    let to_editor = close_to(editor, [owner, daily, admin]);
    session.put_change(&to_editor);
    let other = Device::new_with(&device.folder);
    let mut theirs = other.open(id, &Key::Identity(editor)).unwrap();
    let news = theirs.take_news();
    assert_eq!(locked(&news), [(true, 0)]);
    assert!(!news.iter().any(|news| matches!(news, News::NoNewRoot(_))));
    let Err(Wait::NoRoot { admins, closed_by }) = theirs.root() else {
        panic!("{:?}", theirs.root());
    };
    assert_eq!(BTreeSet::from_iter(admins), [daily.id(), admin.id()].into());
    // No other device sees a reason to make a new one.
    assert_eq!(closed_by, Some(admin.id()));
    // Told once.
    theirs.refresh().unwrap();
    assert!(locked(&theirs.take_news()).is_empty());
    // Somebody else sees only that an older root in it is wrong, and makes a new
    // one if asked.
    session.refresh().unwrap();
    assert_eq!(locked(&session.take_news()), [(false, 1)]);
    assert_eq!(session.root(), Ok(to_editor.1.hash));
    assert_ne!(to_editor.1.hash, old);
    let made = session.change(By::Me, &Plan::default());
    send(&device.folder, &other.folder);
    theirs.refresh().unwrap();
    assert_eq!(theirs.root(), Ok(made));

    // An Admin helps itself.
    let device = BASE.device();
    let mut session = device.open(id, &Key::Identity(daily)).unwrap();
    session.put_change(&close_to(daily, [owner, admin, editor]));
    session.refresh().unwrap();
    let news = session.take_news();
    assert_eq!((locked(&news), new_roots(&news)), (vec![(true, 0)], 1));
    only_members_open(&session, &session.root().unwrap());
}

/// Whoever is brought in without the older roots cannot read a name. Another
/// Admin helps with a new root.
#[test]
fn who_gets_no_older_roots_is_told_so() {
    let id = &BASE.storage_id;
    let device = BASE.device();
    let mut session = device.open(id, &Key::Identity(&BASE.daily)).unwrap();
    let known: Vec<Id> = session.people.book().changes().keys().copied().collect();
    let editor = says(who(OTHER), Role::Editor);
    let to = [
        &BASE.owner,
        &BASE.daily,
        who(ADMIN),
        who(EDITOR),
        who(VIEWER),
        who(OTHER),
    ];
    session.put_change(&any_change(who(ADMIN), id, vec![editor], &known, &to));
    let key = Key::Identity(who(OTHER));
    let theirs = Device::new_with(&device.folder);
    let opened = theirs.open_to_look(id, &key).err();
    assert!(matches!(opened, Some(Error::NamesClosed)), "{opened:?}");
    session.refresh().unwrap();
    session.change(By::Me, &Plan::default());
    let theirs = Device::new_with(&device.folder);
    theirs.open(id, &key).unwrap().root().unwrap();
}

/// A header never names a change that is not in the folder.
#[test]
fn nothing_is_written_under_a_root_that_the_folder_has_not_got() {
    let device = BASE.device();
    let key = Key::Identity(&BASE.daily);
    let mut session = device.open(&BASE.storage_id, &key).unwrap();
    let root = session.root().unwrap();
    let path = change_file(&root).path();
    for is_there in [false, true] {
        match is_there {
            true => device.folder.write_at(&path, 100, b"damaged").unwrap(),
            false => device.folder.remove_file(&path).unwrap(),
        }
        device.folder.fail_after(0, Fault::ReadOnly);
        session.refresh().unwrap();
        assert_eq!(session.root(), Err(Wait::NotStored));
        device.folder.resume();
        session.refresh().unwrap();
        assert_eq!(session.root(), Ok(root));
    }
    // The same for one that was just made, whichever root it is about.
    device.folder.fail_after(0, Fault::ReadOnly);
    let stored = session
        .agree(By::Me, &set(who(VIEWER), Role::Editor))
        .unwrap()
        .0;
    assert!(stored.made.len() == 1 && stored.trouble.is_some());
    session.refresh().unwrap();
    assert_eq!(session.root(), Err(Wait::NotStored));
    assert!(finished(&session.take_news()).is_empty());
    device.folder.resume();
    session.refresh().unwrap();
    assert_eq!(session.root(), Ok(stored.made[0].hash));
    let news = finished(&session.take_news());
    assert_eq!(news, [(stored.made[0], true)]);
}

/// It says why, and leaves nothing behind.
#[test]
fn storage_that_nobody_could_write_to_is_not_made() {
    for role in [Role::Nobody, Role::Viewer, Role::Owner] {
        let device = Device::new();
        let refused = found(&device, None, role).map(drop).err();
        assert!(
            matches!(refused, Some(Error::Refused(_))),
            "{role:?}: {refused:?}"
        );
        assert!(device.folder.files().is_empty() && device.local.files().is_empty());
    }
}

/// If nobody is an Admin, only the Owner can make a new root.
#[test]
fn owner_makes_the_new_root_where_nobody_is_an_admin() {
    let device = Device::new();
    let founded = found(&device, Some(&recovery_key(1)), Role::Editor).unwrap();
    let id = founded.storage_id;
    let key = founded.me.key();
    let owners = owners_key();
    drop(founded.state);
    let mut session = device.open(&id, &key).unwrap();
    let mut owner = {
        let owner = session.people.identity(By::Owner(&owners)).unwrap();
        Identity::from_seed(&owner.seed())
    };
    session.change(By::Owner(&owners), &set(who(OTHER), Role::Viewer));
    let gone = NewEntry {
        files: Some(HashList::default()),
        ..says(who(OTHER), Role::Nobody)
    };
    let known: Vec<Id> = session.people.book().changes().keys().copied().collect();
    let closed = change_closed_to(
        &founded.me.0,
        &owner,
        &id,
        vec![gone],
        &known,
        &[],
        &[&owner],
    );
    session.put_change(&closed);
    session.refresh().unwrap();
    let (admins, closed_by) = (Vec::new(), Some(owner.id()));
    assert_eq!(session.root(), Err(Wait::NoRoot { admins, closed_by }));
    let made = session.change(By::Owner(&owners), &Plan::default());
    assert_eq!(session.root(), Ok(made));

    // The Owner's own keys are for few things, and never remembered.
    drop(session);
    owner = Identity::from_seed(&owner.seed());
    let session = device.open(&id, &Key::Identity(&owner)).unwrap();
    assert!(session.people.seed_to_remember().is_none());
}

const COST: Argon2Cost = Argon2Cost {
    m_kib: Argon2Params::MIN_M_KIB,
    t: Argon2Params::MIN_T,
    p: 1,
};

fn password(password: &str) -> Key<'_> {
    Key::Password {
        password,
        keyfile: None,
        max_memory_kib: COST.m_kib,
        max_attempts: 1,
    }
}

#[test]
fn new_ways_replace_those_of_their_kind_alone() {
    let id = &BASE.storage_id;
    let device = BASE.device();
    let opens = |key: &Key| {
        let offer = first_offer(&device.folder, key, Some(id), None);
        offer.map(|offer| offer.me.id())
    };
    let is_wrong = |key: &Key| matches!(opens(key), Err(Error::WrongKey));
    let set = |session: &mut Session, ways| {
        let stored = session.act(|people, desk| people.set_ways(desk, ways))?;
        Ok::<_, NotMade>(hashes(stored).len())
    };
    let to_password = |text| NewWays::Password {
        text,
        key_file: None,
        cost: COST,
        old: NobodyElseKnowsIt,
        effort: EFFORT,
    };

    // The Owner's person.
    let mut session = device.open(id, &Key::Keyfile(&DAILY_FILE)).unwrap();
    let me = BASE.daily.id();
    for text in ["first", "second"] {
        assert_eq!(set(&mut session, to_password(text)).unwrap(), 1);
        assert_eq!(opens(&password(text)).unwrap(), me);
    }
    assert!(is_wrong(&password("first")));
    // The other ways stay.
    assert_eq!(opens(&Key::Recovery(&owners_key())).unwrap(), me);
    let [old, new] = [1, 7].map(|n| Secret::from_bytes([n; 32]));
    let new_key = recovery_key(7);
    for one in [NewWays::Recovery(&new_key), NewWays::NoRecovery] {
        assert!(matches!(
            set(&mut session, one),
            Err(NotMade::OneKeyForBoth)
        ));
    }
    let of_the_owner = |now| NewWays::OfTheOwner { now, new: &new_key };
    let wrong = set(&mut session, of_the_owner(&new));
    assert!(matches!(wrong, Err(NotMade::Failed(Error::WrongKey))));
    assert_eq!(set(&mut session, of_the_owner(&old)).unwrap(), 2);
    assert!(is_wrong(&Key::Recovery(&old)));
    assert!(session.people.identity(By::Owner(&old)).is_err());
    let owner = session.people.identity(By::Owner(&new)).unwrap();
    assert_eq!(owner.id(), BASE.owner.id());
    for key in [
        Key::Recovery(&new),
        password("second"),
        Key::Keyfile(&DAILY_FILE),
    ] {
        assert_eq!(opens(&key).unwrap(), me);
    }

    // Somebody else.
    drop(session);
    let editor = PublicKeys::of(who(EDITOR)).fingerprint();
    let key = Key::Keyfile(&[EDITOR; 32]);
    let mut session = device.open_as(id, &key, Some(&editor)).unwrap();
    let theirs = Secret::from_bytes([8; 32]);
    let one = recovery_key(8);
    assert_eq!(set(&mut session, NewWays::Recovery(&one)).unwrap(), 1);
    assert_eq!(opens(&Key::Recovery(&theirs)).unwrap(), who(EDITOR).id());
    assert_eq!(set(&mut session, NewWays::NoRecovery).unwrap(), 1);
    assert!(is_wrong(&Key::Recovery(&theirs)));
    assert_eq!(
        opens(&Key::Keyfile(&[EDITOR; 32])).unwrap(),
        who(EDITOR).id()
    );

    // Not while something is open that can end their access.
    session.write(1, who(EDITOR), UNKNOWN);
    let headers = AllHeaders {
        files: session.headers.clone(),
        ..AllHeaders::default()
    };
    session.act(|people, desk| people.saw_all(desk, headers));
    let refused = set(&mut session, NewWays::NoRecovery);
    assert!(matches!(refused, Err(NotMade::Waits(Wait::Missing(_)))));
}

/// The members who have a way in use that this recovery key opens.
fn opened_by(session: &Session, n: u8) -> BTreeSet<Id> {
    let key = Secret::from_bytes([n; 32]);
    let members = session.view().members().map(|(who, _)| who);
    members
        .filter(|who| session.people.opened(who, &key).is_some())
        .collect()
}

/// Whoever has opened the storage: afterwards the old key opens nobody, and the
/// new one everybody it did.
#[test]
fn new_recovery_key_takes_the_place_of_the_old_one_everywhere() {
    let id = &BASE.storage_id;
    let (now, new) = (&owners_key(), &recovery_key(7));
    let ways = NewWays::OfTheOwner { now, new };
    let replace = |device: &Device, me: &Identity| {
        let mut session = device.open(id, &Key::Identity(me)).unwrap();
        let before = opened_by(&session, 1);
        let marked: BTreeSet<Id> = session.view().marked().collect();
        let stored = session.act(|people, desk| people.set_ways(desk, ways));
        let files = match stored {
            Ok(stored) => {
                // Nobody has another recovery key.
                assert!(stored.older_key.is_empty());
                hashes(stored)
            }
            Err(e) => {
                assert_eq!(opened_by(&session, 1), before);
                assert!(opened_by(&session, 7).is_empty());
                return Err(e);
            }
        };
        assert!(opened_by(&session, 1).is_empty());
        let after = opened_by(&session, 7);
        assert!(after.is_superset(&before) && after.is_superset(&marked));
        assert!(after.contains(&BASE.owner.id()) && after.len() == files.len());
        // The same on a device that has only the folder.
        let other = Device::new_with(&device.folder);
        let other = other.open_to_look(id, &Key::Identity(me)).unwrap();
        assert!(opened_by(&other, 1).is_empty() && opened_by(&other, 7) == after);
        Ok(files.len())
    };

    // Their person, the Owner, and somebody else who has the key at hand.
    for me in [&BASE.daily, &BASE.owner, who(EDITOR)] {
        assert_eq!(replace(&BASE.device(), me).unwrap(), 2);
    }
    // Nothing but a recovery key opens the Owner, and it is the same for both.
    let device = BASE.device();
    let mut session = device.open(id, &Key::Identity(&BASE.owner)).unwrap();
    let password = NewWays::Password {
        text: "password",
        key_file: None,
        cost: COST,
        old: NobodyElseKnowsIt,
        effort: EFFORT,
    };
    let mut refused = |ways| {
        session
            .act(|people, desk| people.set_ways(desk, ways))
            .err()
    };
    assert!(matches!(refused(password), Some(NotMade::NotForTheOwner)));
    for ways in [NewWays::Recovery(new), NewWays::NoRecovery] {
        assert!(matches!(refused(ways), Some(NotMade::OneKeyForBoth)));
    }

    // The Owner gives the mark away on two devices at the same time.
    let owners = owners_key();
    let marks = |first: Vec<NewEntry>, second: Vec<NewEntry>| {
        let device = BASE.device();
        gets_the_owners_key(&device, ADMIN);
        let elsewhere = Device::new_with(&device.folder);
        for (device, mut people) in [(&device, first), (&elsewhere, second)] {
            people.push(says(&BASE.daily, Role::Admin));
            let plan = Plan {
                people,
                ..Plan::default()
            };
            let mut session = device.open(id, &Key::Identity(&BASE.daily)).unwrap();
            session.change(By::Owner(&owners), &plan);
        }
        send(&elsewhere.folder, &device.folder);
        device
    };
    // Two have it, and the key opens only one of them.
    let two = || {
        marks(
            vec![marked(who(ADMIN), Role::Admin)],
            vec![marked(who(EDITOR), Role::Editor)],
        )
    };
    for me in [&BASE.daily, &BASE.owner, who(ADMIN)] {
        let refused = replace(&two(), me);
        let closed = vec![who(EDITOR).id()];
        assert!(matches!(refused, Err(NotMade::ClosedTo(who)) if who == closed));
    }
    // With the Owner and the one who had it before.
    assert_eq!(replace(&two(), who(EDITOR)).unwrap(), 4);
    let device = two();
    gets_the_owners_key(&device, EDITOR);
    for me in [&BASE.daily, &BASE.owner, who(ADMIN), who(EDITOR)] {
        let device = Device::of(&device.folder.files(), &Vec::new());
        assert_eq!(replace(&device, me).unwrap(), 4);
    }

    // Nobody has it.
    let device = marks(
        vec![
            marked(who(ADMIN), Role::Admin),
            says(who(EDITOR), Role::Editor),
        ],
        vec![
            says(who(ADMIN), Role::Admin),
            marked(who(EDITOR), Role::Editor),
        ],
    );
    let session = device.open(id, &Key::Identity(&BASE.daily)).unwrap();
    assert_eq!(session.view().marked().count(), 0);
    drop(session);
    for me in [&BASE.daily, &BASE.owner] {
        let device = Device::of(&device.folder.files(), &Vec::new());
        assert_eq!(replace(&device, me).unwrap(), 3);
    }
}

/// They sign in with the recovery key of the Owner too, as every everyday
/// identity does.
fn gets_the_owners_key(device: &Device, n: u8) {
    let ways = [NewWay::Recovery(&recovery_key(1))];
    let ways = replace_ways(who(n), &BASE.storage_id, &[], |_| false, &ways).unwrap();
    let folder = Store::new(&device.folder);
    folder
        .put_access_file(&ways_file(&ways.hash), &ways.bytes)
        .unwrap();
}

/// The file of the Owner can arrive on another device before that of the everyday
/// identity, or without it. Nobody is told then that the old key is of no use.
#[test]
fn half_replaced_recovery_key_is_finished_or_the_identity_replaced() {
    let id = &BASE.storage_id;
    let device = BASE.device();
    let folder = Store::new(&device.folder);
    let new = Secret::from_bytes([7; 32]);
    let ways = {
        let session = device.open(id, &Key::Identity(&BASE.daily)).unwrap();
        let ways = session.people.book().ways();
        let is_recovery = |way: &WayOf| way.kind() == WayKind::Recovery;
        let new = [NewWay::Recovery(&recovery_key(7))];
        replace_ways(&BASE.owner, id, ways, is_recovery, &new).unwrap()
    };
    folder
        .put_access_file(&ways_file(&ways.hash), &ways.bytes)
        .unwrap();
    let again = |key: &Key| {
        let device = Device::new_with(&device.folder);
        let mut session = device.open(id, key).unwrap();
        // The person enters it again.
        let entered = Secret::from_bytes([7; 32]);
        let new = RecoveryKey::in_use(entered, session.people.book().ways());
        let ways = NewWays::OfTheOwner {
            now: &Secret::from_bytes([7; 32]),
            new: &new.unwrap(),
        };
        let stored = session.act(|people, desk| people.set_ways(desk, ways));
        stored.map(|stored| (hashes(stored).len(), opened_by(&session, 1).len()))
    };
    // Whoever still has the old key, or another way, does the same again.
    let old = owners_key();
    for key in [Key::Recovery(&old), Key::Keyfile(&DAILY_FILE)] {
        assert_eq!(again(&key).unwrap(), (1, 0));
    }
    // An identity that had the mark once and has the old key is named, for the
    // new one does not open it. With the old one it is replaced as well.
    let other = Device::new_with(&device.folder);
    gets_the_owners_key(&other, ADMIN);
    let mut session = other.open(id, &Key::Recovery(&old)).unwrap();
    for [to, from] in [[who(ADMIN), &BASE.daily], [&BASE.daily, who(ADMIN)]] {
        let plan = Plan {
            people: vec![marked(to, Role::Admin), says(from, Role::Admin)],
            ..Plan::default()
        };
        session.change(By::Owner(&new), &plan);
    }
    drop(session);
    for (me, left) in [
        (BASE.daily.id(), vec![who(ADMIN).id()]),
        (who(ADMIN).id(), vec![]),
    ] {
        let mut session = other.open(id, &Key::Recovery(&old)).unwrap();
        assert_eq!(session.people.me(), me);
        let ways = NewWays::OfTheOwner {
            now: &new,
            new: &recovery_key(7),
        };
        let stored = session.act(|people, desk| people.set_ways(desk, ways));
        let stored = stored.unwrap();
        assert_eq!((stored.made.len(), &stored.older_key), (1, &left));
        assert_eq!(opened_by(&session, 1), left.into_iter().collect());
    }

    // Whoever has only the new one is not told that it was done, and is not
    // locked out: the Owner gives the mark to a new identity.
    let closed = vec![BASE.daily.id()];
    let refused = again(&Key::Recovery(&new));
    assert!(matches!(refused, Err(NotMade::ClosedTo(who)) if who == closed));
    let mut session = device.open(id, &Key::Recovery(&new)).unwrap();
    assert_eq!(session.people.me(), BASE.owner.id());
    let plan = Plan {
        people: vec![
            says(&BASE.daily, Role::Nobody),
            marked(who(OTHER), Role::Admin),
        ],
        ..adds(OTHER, Role::Admin, id)
    };
    session.change(By::Owner(&new), &plan);
    let theirs = Device::new_with(&device.folder);
    let key = Key::Keyfile(&[OTHER; 32]);
    // Somebody was removed, so a new device asks.
    let asks = theirs.open(id, &key).map(|_| ());
    assert!(matches!(asks, Err(Error::WhichMember { .. })), "{asks:?}");
    let session = theirs.open_as(id, &key, Some(&PublicKeys::of(who(OTHER)).fingerprint()));
    let session = session.unwrap();
    session.root().unwrap();
    assert!(opened_by(&session, 1).is_empty());
}

/// What the rest of the program asks about a file.
#[test]
fn files_count_as_the_changes_say() {
    let device = BASE.device();
    let key = Key::Identity(&BASE.daily);
    let mut session = device.open(&BASE.storage_id, &key).unwrap();
    let editor = who(EDITOR).id();
    let root = session.root().unwrap();
    session.write(1, who(EDITOR), root);
    let counts = |session: &Session, who: &Id| {
        [1, 2].map(|n| {
            session
                .people
                .counts(who, &header(n, &BASE.daily, root).hash)
        })
    };
    assert_eq!(counts(&session, &editor), [true, true]);
    assert_eq!(counts(&session, &who(STRANGER).id()), [false, false]);
    session.change(By::Me, &set(who(EDITOR), Role::Nobody));
    assert_eq!(counts(&session, &editor), [true, false]);
    assert!(session.people.keys_of(&editor).is_some());
    assert!(session.people.keys_of(&who(STRANGER).id()).is_none());
    // Older files stay readable.
    let roots = [root, BASE.first(), UNKNOWN].map(|root| Access::root(&session.people, &root));
    assert_eq!(roots.map(|root| root.is_some()), [true, true, false]);
}

/// Keys made on two devices at the same time are both in use. Whoever has the
/// one that they want to keep can end the other.
#[test]
fn two_new_recovery_keys_can_be_made_one_again() {
    let id = &BASE.storage_id;
    let device = BASE.device();
    let other = Device::new_with(&device.folder);
    let replace = |device: &Device, now: &Secret<32>, n: u8| {
        let mut session = device.open(id, &Key::Identity(&BASE.daily)).unwrap();
        let new = &recovery_key(n);
        let ways = NewWays::OfTheOwner { now, new };
        let stored = session.act(|people, desk| people.set_ways(desk, ways));
        assert_eq!(hashes(stored.unwrap()).len(), 2);
        [1, 7, 8].map(|n| opened_by(&session, n).len())
    };
    assert_eq!(replace(&device, &owners_key(), 7), [0, 2, 0]);
    assert_eq!(replace(&other, &owners_key(), 8), [0, 0, 2]);
    send(&other.folder, &device.folder);
    let session = device.open(id, &Key::Identity(&BASE.daily)).unwrap();
    assert_eq!([7, 8].map(|n| opened_by(&session, n).len()), [2, 2]);
    drop(session);
    // It is the new one already, but not the only one.
    let seven = Secret::from_bytes([7; 32]);
    assert_eq!(replace(&device, &seven, 7), [0, 2, 0]);
}

/// Before the program forgets the Owner's keys, they make the root that is due.
/// Without an Admin nobody else can.
#[test]
fn new_recovery_key_brings_the_root_that_is_due() {
    let device = Device::new();
    let founded = found(&device, Some(&recovery_key(1)), Role::Editor).unwrap();
    let (id, me) = (&founded.storage_id, &founded.me.0);
    let owners = owners_key();
    drop(founded.state);
    let mut session = device.open(id, &Key::Identity(me)).unwrap();
    for n in [EDITOR, VIEWER] {
        session.change(By::Owner(&owners), &adds(n, Role::Viewer, id));
    }
    let other = Device::new_with(&device.folder);
    let mut elsewhere = other.open(id, &Key::Identity(me)).unwrap();
    session.change(By::Owner(&owners), &set(who(EDITOR), Role::Nobody));
    elsewhere.change(By::Owner(&owners), &set(who(VIEWER), Role::Nobody));
    send(&other.folder, &device.folder);
    session.refresh().unwrap();
    let (admins, closed_by) = (Vec::new(), None);
    assert_eq!(session.root(), Err(Wait::NoRoot { admins, closed_by }));

    let new = &recovery_key(7);
    let ways = NewWays::OfTheOwner { now: &owners, new };
    let stored = session.act(|people, desk| people.set_ways(desk, ways));
    assert_eq!(hashes(stored.unwrap()).len(), 2);
    let news = session.take_news();
    assert_eq!(new_roots(&news), 1, "{news:?}");
    session.root().unwrap();
}

/// Also what is only read has to be noted: here that a file names a change that is
/// missing. That it could not be is said each time.
#[test]
fn who_only_reads_is_told_that_nothing_can_be_noted() {
    let device = BASE.device();
    let key = Key::Identity(&BASE.daily);
    let mut session = device.open(&BASE.storage_id, &key).unwrap();
    session.take_news();
    device.local.fail_after(0, Fault::ReadOnly);
    let seen = [(place(1), Some(header(1, who(EDITOR), UNKNOWN)))];
    session.act(|people, desk| people.saw(desk, seen));
    for _ in 0..2 {
        let news = session.take_news();
        let [News::Book(book::News::NotSaved(_))] = &news[..] else {
            panic!("{news:?}");
        };
        assert_eq!(session.root(), Err(Wait::NotSaved));
        session.act(|people, desk| people.look(desk)).unwrap();
    }
    device.local.resume();
    session.act(|people, desk| people.look(desk)).unwrap();
    session.take_news();
    assert!(matches!(session.root(), Err(Wait::Missing(_))));
    assert!(session.state.notes.changes().is_none());
}

/// Its copy was made before anybody has signed in, so with the right key it is not
/// new any more.
#[test]
fn what_has_arrived_is_told_although_the_key_opens_nobody() {
    let (device, elsewhere) = (BASE.device(), BASE.device());
    let mut session = elsewhere
        .open(&BASE.storage_id, &Key::Identity(&BASE.daily))
        .unwrap();
    let made = session.change(By::Me, &set(who(EDITOR), Role::Viewer));
    send(&elsewhere.folder, &device.folder);

    let mut state = State::open(&device.local, &BASE.storage_id).unwrap();
    let mut news = Vec::new();
    let mut desk = Desk {
        store: &Store::new(&device.folder),
        state: &mut state,
        now_ms: 1,
        tell: &mut |one| news.push(one),
    };
    let key = Key::Keyfile(&[0; 32]);
    let opened = People::open(
        &mut desk,
        &device.local,
        &BASE.storage_id,
        &key,
        None,
        false,
    );
    assert!(matches!(opened, Err(Error::WrongKey)));
    let [News::Arrived(arrived)] = &news[..] else {
        panic!("{news:?}");
    };
    assert_eq!(arrived[..], [made]);
}

/// If the file of the everyday identity cannot be made, that of the Owner is not
/// made either: whoever does the same again has the old key, and it has to open
/// the Owner.
#[test]
fn new_recovery_key_never_opens_the_owner_alone() {
    let owners = owners_key();
    let mut outcomes = BTreeSet::new();
    for n in 0.. {
        let device = BASE.device();
        let key = Key::Identity(&BASE.daily);
        let mut session = device.open(&BASE.storage_id, &key).unwrap();
        device.local.fail_after(n, Fault::Once);
        let new = &recovery_key(7);
        let ways = NewWays::OfTheOwner { now: &owners, new };
        let stored = session.act(|people, desk| people.set_ways(desk, ways));
        let is_over = device.local.resume();
        session.refresh().unwrap();
        let opened = opened_by(&session, 7);
        let opened = [&BASE.daily, &BASE.owner].map(|one| opened.contains(&one.id()));
        assert!(opened != [false, true], "{n}: {stored:?}");
        outcomes.insert(opened);
        if is_over {
            break;
        }
    }
    let all = [[false, false], [true, false], [true, true]];
    assert_eq!(outcomes, all.into());
}

/// A root that an Admin has kept from the everyday identity. As soon as the
/// Owner's keys are there, they hand it on.
#[test]
fn owner_hands_on_what_only_they_can_open() {
    let id = &BASE.storage_id;
    let device = BASE.device();
    let mut session = device.open(id, &Key::Identity(&BASE.daily)).unwrap();
    let known: Vec<Id> = session.people.book().changes().keys().copied().collect();
    let to = [&BASE.owner, who(ADMIN), who(EDITOR), who(VIEWER)];
    let kept_back = any_change(who(ADMIN), id, vec![], &known, &to);
    session.put_change(&kept_back);
    session.refresh().unwrap();
    let is_open = |session: &Session| session.people.root(&kept_back.1.hash).is_some();
    // This device has nothing that it could hand on.
    assert_eq!(new_roots(&session.take_news()), 0);
    assert!(!is_open(&session));

    let (now, new) = (&owners_key(), &recovery_key(7));
    let ways = NewWays::OfTheOwner { now, new };
    let stored = session.act(|people, desk| people.set_ways(desk, ways));
    assert_eq!(hashes(stored.unwrap()).len(), 2);
    assert_eq!(new_roots(&session.take_news()), 1);
    assert!(is_open(&session));
}
