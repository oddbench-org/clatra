//! Who has which role, changed through the library: the command line cannot do that
//! yet. Also for the unit tests of the program.
#![allow(dead_code, reason = "no test needs all of it")]

use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, ErrorKind, Write},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    thread,
    time::Duration,
};

use clatra_core::{
    identity::{Argon2Cost, Argon2Params, Identity},
    people::{NewEntry, NewRecoveryKey, NewWay, PublicKeys, Request, Role, replace_ways},
    types::Secret,
};
use clatra_storage::disk::{Disk, Lock, NodeKind, RealDisk};
use clatra_vfs::{By, Error, Founding, Key, NotMade, Plan, Storage, ToTell, USUAL_ATTEMPTS, state};
use data_encoding::{BASE32_NOPAD, HEXLOWER};

pub type Open = Storage<RealDisk, RealDisk>;

/// For the unit tests: a storage that was made in the folder `storage`, with the
/// state `state` and the password "correct horse".
pub struct Place {
    root: PathBuf,
    recovery_key: Secret<32>,
}

impl Place {
    pub fn new() -> Place {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("clatra-unit-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for dir in ["storage", "state"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        let key = NewRecoveryKey::random();
        let place = Place {
            root,
            recovery_key: Secret::from_bytes(*key.show().expose()),
        };
        let founding = Founding {
            recovery_key: Some(&key.given_out()),
            ways: &[cheap("correct horse")],
            role: Role::Editor,
            padding: false,
            in_spite_of: &BTreeSet::new(),
        };
        let disk = |dir: &str| RealDisk::new(place.path(dir));
        Storage::create(disk("storage"), disk("state"), &founding).unwrap();
        place
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    pub fn owner(&self) -> Owner {
        Owner {
            folder: self.path("storage"),
            state: self.path("state"),
            password: "correct horse".into(),
            recovery_key: Secret::from_bytes(*self.recovery_key.expose()),
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// A password that is quick to try.
fn cheap(password: &str) -> NewWay<'_> {
    NewWay::Password {
        text: password,
        key_file: None,
        cost: Argon2Cost {
            m_kib: Argon2Params::MIN_M_KIB,
            t: Argon2Params::MIN_T,
            p: 1,
        },
    }
}

/// The person who has made a storage, at their device.
pub struct Owner {
    pub folder: PathBuf,
    pub state: PathBuf,
    pub password: String,
    pub recovery_key: Secret<32>,
}

impl Owner {
    /// `recovery_key` as the program has printed or saved it.
    pub fn new(folder: PathBuf, state: PathBuf, password: &str, recovery_key: &str) -> Owner {
        let key: String = recovery_key.split_whitespace().collect();
        let key = BASE32_NOPAD.decode(&key.as_bytes()[..52]).unwrap();
        Owner {
            folder,
            state,
            password: password.into(),
            recovery_key: Secret::from_bytes(key.try_into().unwrap()),
        }
    }

    pub fn open(&self) -> Open {
        open(
            &self.folder,
            &self.state,
            &storage_in(&self.state),
            &self.password,
        )
    }

    pub fn set_role(&self, who: &Identity, role: Role) {
        let mut storage = self.open();
        change(
            &mut storage,
            By::Owner(&self.recovery_key),
            vec![entry(who, role)],
        );
    }

    pub fn remove(&self, who: &Identity) {
        self.set_role(who, Role::Nobody);
    }

    /// Lets somebody in who signs in with this password, and has opened the storage
    /// at a device with this state.
    pub fn add(&self, state: &Path, password: &str, role: Role) -> Identity {
        let new = Identity::generate();
        let mut storage = self.open();
        let ways = replace_ways(&new, storage.id(), &[], |_| false, &[cheap(password)]);
        let request = Request::make(&new, storage.id(), 1, None, Some(&ways.unwrap().bytes));
        let plan = Plan {
            people: vec![entry(&new, role)],
            requests: vec![request.unwrap().1],
            ..Plan::default()
        };
        agree(&mut storage, By::Owner(&self.recovery_key), &plan);
        let id = *storage.id();
        drop(storage);
        first_opening(&self.folder, state, &Key::Identity(&new), Some(&id));
        new
    }

    /// On a device that does not know the storage yet.
    pub fn first_opening(&self) {
        let key = password_key(&self.password);
        first_opening(&self.folder, &self.state, &key, None);
    }
}

fn first_opening(folder: &Path, state: &Path, key: &Key<'_>, id: Option<&[u8; 16]>) {
    fs::create_dir_all(state).unwrap();
    let disk = || RealDisk::new(folder);
    let offers = Open::offers(disk(), key, id, None).unwrap();
    patiently(|| Open::accept_offer(disk(), RealDisk::new(state), &offers.open[0]));
}

pub fn password_key(password: &str) -> Key<'_> {
    Key::Password {
        password,
        keyfile: None,
        max_memory_kib: 1 << 20,
        max_attempts: USUAL_ATTEMPTS,
    }
}

/// None of their files stays valid if they may write no more.
pub fn entry(who: &Identity, role: Role) -> NewEntry {
    NewEntry {
        keys: Arc::new(PublicKeys::of(who)),
        role,
        files: (role < Role::Editor).then(|| [].into_iter().collect()),
        mark: false,
    }
}

/// By somebody who agrees to whatever they are told.
pub fn change(storage: &mut Open, by: By<'_>, people: Vec<NewEntry>) {
    let plan = Plan {
        people,
        ..Plan::default()
    };
    agree(storage, by, &plan);
}

fn agree(storage: &mut Open, by: By<'_>, plan: &Plan) {
    let mut told = ToTell::default();
    let stored = loop {
        match storage.change(by, plan, &told) {
            Err(NotMade::NotTold(more)) if *more != told => told = *more,
            stored => break stored.unwrap(),
        }
    };
    assert!(
        stored.trouble.is_none() && !stored.has_no_effect,
        "{stored:?}"
    );
}

/// The storage as the program itself opens it.
pub fn open(folder: &Path, state: &Path, id: &[u8; 16], password: &str) -> Open {
    open_on(RealDisk::new(folder), RealDisk::new(state), id, password)
}

pub fn open_on<D: Disk + Clone>(disk: D, local: D, id: &[u8; 16], password: &str) -> Storage<D, D> {
    let key = password_key(password);
    patiently(|| {
        let (disk, local) = (disk.clone(), local.clone());
        Storage::open(disk, local, id, &key, None, &mut Vec::new())
    })
}

/// How often something is tried while the storage is in use. A lock that this process
/// has given back is held for a moment longer by the program that another test is
/// starting just then: it has every open file until it runs.
const PATIENCE: u32 = 200;

fn patiently<T>(mut open: impl FnMut() -> Result<T, Error>) -> T {
    for _ in 0..PATIENCE {
        match open() {
            Err(Error::State(state::Error::InUse)) => thread::sleep(Duration::from_millis(20)),
            opened => return opened.unwrap(),
        }
    }
    panic!("the storage stays in use");
}

/// Runs the program with this input, see [`PATIENCE`].
pub fn output(command: &mut Command, input: &[u8]) -> Output {
    let in_use = state::Error::InUse.to_string();
    for _ in 0..PATIENCE {
        let command = command.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut child = command.stderr(Stdio::piped()).spawn().unwrap();
        // It can end without reading it.
        let _ = child.stdin.take().unwrap().write_all(input);
        let output = child.wait_with_output().unwrap();
        if !String::from_utf8_lossy(&output.stderr).contains(&in_use) {
            return output;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("the storage stays in use");
}

/// The only one that a state directory knows.
pub fn storage_in(state: &Path) -> [u8; 16] {
    let names = fs::read_dir(state).unwrap();
    let names = names.map(|e| e.unwrap().file_name().into_string().unwrap());
    let ids: Vec<Vec<u8>> = names
        .filter(|name| name.len() == 32)
        .map(|name| HEXLOWER.decode(name.as_bytes()).unwrap())
        .collect();
    let [id] = ids.as_slice() else {
        panic!("{ids:?}")
    };
    id.as_slice().try_into().unwrap()
}

pub fn fingerprint(who: &Identity) -> [u8; 20] {
    PublicKeys::of(who).fingerprint()
}

/// Both disks of a device, on which nothing works any more after so many changes.
#[derive(Clone)]
pub struct Dying {
    disk: RealDisk,
    changes_left: Rc<Cell<usize>>,
}

impl Dying {
    pub fn new(root: &Path, changes_left: &Rc<Cell<usize>>) -> Dying {
        Dying {
            disk: RealDisk::new(root),
            changes_left: Rc::clone(changes_left),
        }
    }

    fn is_alive(&self) -> io::Result<()> {
        match self.changes_left.get() {
            0 => Err(ErrorKind::Other.into()),
            _ => Ok(()),
        }
    }

    fn change(&self) -> io::Result<()> {
        self.is_alive()?;
        self.changes_left.set(self.changes_left.get() - 1);
        self.is_alive()
    }
}

impl Disk for Dying {
    fn read(&self, path: &str, limit: u64) -> io::Result<Vec<u8>> {
        self.is_alive()?;
        self.disk.read(path, limit)
    }
    fn read_at(&self, path: &str, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        self.is_alive()?;
        self.disk.read_at(path, offset, len)
    }
    fn len(&self, path: &str) -> io::Result<u64> {
        self.is_alive()?;
        self.disk.len(path)
    }
    fn list(&self, dir: &str) -> io::Result<Vec<(String, NodeKind)>> {
        self.is_alive()?;
        self.disk.list(dir)
    }
    fn create_dir(&self, path: &str) -> io::Result<()> {
        self.change()?;
        self.disk.create_dir(path)
    }
    fn create(&self, path: &str, content: &[u8]) -> io::Result<()> {
        self.change()?;
        self.disk.create(path, content)
    }
    fn write_at(&self, path: &str, offset: u64, bytes: &[u8]) -> io::Result<()> {
        self.change()?;
        self.disk.write_at(path, offset, bytes)
    }
    fn set_len(&self, path: &str, len: u64) -> io::Result<()> {
        self.change()?;
        self.disk.set_len(path, len)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.change()?;
        self.disk.rename(from, to)
    }
    fn rename_new(&self, from: &str, to: &str) -> io::Result<()> {
        self.change()?;
        self.disk.rename_new(from, to)
    }
    fn remove_file(&self, path: &str) -> io::Result<()> {
        self.change()?;
        self.disk.remove_file(path)
    }
    fn remove_dir(&self, path: &str) -> io::Result<()> {
        self.change()?;
        self.disk.remove_dir(path)
    }
    fn sync(&self, path: &str) -> io::Result<()> {
        self.is_alive()?;
        self.disk.sync(path)
    }
    fn sync_dir(&self, path: &str) -> io::Result<()> {
        self.is_alive()?;
        self.disk.sync_dir(path)
    }
    fn failed_reads(&self) -> usize {
        self.disk.failed_reads()
    }
    fn lock(&self, path: &str) -> io::Result<Lock> {
        self.is_alive()?;
        self.disk.lock(path)
    }
}

/// Every file in a directory and below, with its content.
pub fn files_in(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        match path.is_dir() {
            true => found.extend(files_in(&path)),
            false => {
                let bytes = fs::read(&path).unwrap();
                found.insert(path, bytes);
            }
        }
    }
    found
}
