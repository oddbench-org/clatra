//! A storage for tests, and entries written past the checks of a client.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use clatra_core::{
    access::Access,
    entry::{EntryFile, EntryMeta, seal_meta},
    file::{File, Target},
    header::{FileHeader, merkle_root, sign_header, wrap_file_key},
    identity::{Argon2Cost, Argon2Params, Identity},
    names::{encrypt_existing_name, shorten},
    people::{
        Id, NewEntry, NewWay, PublicKeys, RecoveryKey, Request, Role, WayKey, replace_ways,
        ways_in_use,
    },
    types::Secret,
};
use clatra_storage::{Store, disk::Disk, testing::TestDisk};
use sha2::{Digest, Sha256};

use crate::{
    Asker, By, Dir, Effort, Error, Fingerprint, Founding, Key, NotMade, Notice, Plan, Problem,
    Storage, Stored, ToTell, USUAL_ATTEMPTS, Why, book::change_file, read::on_disk,
    requests::make_request,
};

pub type Test<'a> = Storage<&'a TestDisk, &'a TestDisk>;

/// One storage, one person and one device.
pub struct World {
    pub disk: TestDisk,
    pub local: TestDisk,
    seed: RefCell<Option<Secret<96>>>,
    id: RefCell<[u8; 16]>,
}

impl World {
    pub fn new() -> World {
        World {
            disk: TestDisk::new(),
            local: TestDisk::new(),
            seed: RefCell::new(None),
            id: RefCell::new([0; 16]),
        }
    }

    /// On two disks where groups can be used.
    pub fn with_push() -> World {
        World::on_one_drive(TestDisk::with_push())
    }

    /// The storage and the local data lie beside each other.
    pub fn on_one_drive(disk: TestDisk) -> World {
        let local = disk.beside();
        World {
            disk,
            local,
            ..World::new()
        }
    }

    /// On a disk that takes names in another case for the same name.
    pub fn ignoring_case() -> World {
        World {
            disk: TestDisk::ignoring_case(),
            ..World::new()
        }
    }

    /// Whoever opens it is an Admin, as after the first invitation, and signs in
    /// with their keys or with [`owners_key`].
    pub fn create(&self) -> Test<'_> {
        self.create_as(Role::Admin, &[])
    }

    /// As a person makes it: whoever has [`SHARED`] opens it as the same Editor, and
    /// nobody is an Admin.
    pub fn create_shared(&self) -> Test<'_> {
        self.create_as(Role::Editor, &[NewWay::KeyFile(&SHARED)])
    }

    /// The same with a password.
    pub fn create_with_password(&self, text: &str, cost: Argon2Cost) -> Test<'_> {
        self.create_as(Role::Editor, &[password(text, cost)])
    }

    fn create_as(&self, role: Role, ways: &[NewWay<'_>]) -> Test<'_> {
        let founding = Founding {
            recovery_key: Some(&owners_key()),
            ways,
            role,
            padding: false,
            in_spite_of: &BTreeSet::new(),
        };
        let storage = Storage::create(&self.disk, &self.local, &founding).unwrap();
        *self.seed.borrow_mut() = Some(storage.own_identity().unwrap().seed());
        *self.id.borrow_mut() = *storage.id();
        storage
    }

    pub fn identity(&self) -> Identity {
        Identity::from_seed(self.seed.borrow().as_ref().expect("created before"))
    }

    pub fn id(&self) -> [u8; 16] {
        *self.id.borrow()
    }

    /// Of [`World::identity`].
    pub fn fingerprint(&self) -> Fingerprint {
        PublicKeys::of(&self.identity()).fingerprint()
    }

    /// What whoever invites somebody gives them.
    pub fn owners_fingerprint(&self) -> Fingerprint {
        crate::owners(&self.disk).unwrap()[&self.id()]
    }

    pub fn open(&self) -> Test<'_> {
        self.try_open().unwrap()
    }

    pub fn try_open(&self) -> Result<Test<'_>, Error> {
        self.try_open_with(&Key::Identity(&self.identity()))
    }

    pub fn try_open_with(&self, key: &Key<'_>) -> Result<Test<'_>, Error> {
        open_on(self, &self.local, key)
    }

    /// What is in the folder about who has access, by the paths.
    pub fn access_files(&self) -> BTreeMap<String, Vec<u8>> {
        let files = self.disk.files().into_iter();
        files
            .filter(|(path, _)| path.starts_with("config/"))
            .collect()
    }

    /// Takes everything about who has access out of the folder that is not in
    /// `before`, as if it had not arrived yet, and gives it back.
    pub fn hold_back(&self, before: &BTreeMap<String, Vec<u8>>) -> BTreeMap<String, Vec<u8>> {
        let mut new = self.access_files();
        new.retain(|path, _| !before.contains_key(path));
        for path in new.keys() {
            self.disk.remove_file(path).unwrap();
        }
        new
    }

    /// Somebody who keeps to no rule leaves this change. Gives its hash.
    pub fn leave(&self, change: &[u8]) -> [u8; 32] {
        let hash = Sha256::digest(change).into();
        let path = change_file(&hash).path();
        self.disk.create(&path, change).unwrap();
        hash
    }

    /// Now it has arrived.
    pub fn bring(&self, files: &BTreeMap<String, Vec<u8>>) {
        for (path, bytes) in files {
            self.disk.create(path, bytes).unwrap();
        }
    }

    /// Another device of the same person, for the first time.
    pub fn second<'a>(&'a self, local: &'a TestDisk) -> Test<'a> {
        first_look(self, local, &self.identity())
    }
}

/// In place of a password that several people know.
pub const SHARED: [u8; 32] = [4; 32];

pub fn password(text: &str, cost: Argon2Cost) -> NewWay<'_> {
    NewWay::Password {
        text,
        key_file: None,
        cost,
    }
}

/// The least that a password can take.
pub const COST: Argon2Cost = Argon2Cost {
    m_kib: Argon2Params::MIN_M_KIB,
    t: Argon2Params::MIN_T,
    p: 1,
};

/// It takes more memory.
pub const DEAR: Argon2Cost = Argon2Cost {
    m_kib: COST.m_kib + 1024,
    ..COST
};

/// As much as a password of a test takes.
pub const EFFORT: Effort = Effort {
    max_memory_kib: COST.m_kib,
    max_attempts: USUAL_ATTEMPTS,
};

/// Does this as a person who agrees to whatever they are told. Gives that back too.
pub fn agreeing(
    mut act: impl FnMut(&ToTell) -> Result<Stored, NotMade>,
) -> Result<(Stored, ToTell), NotMade> {
    let mut told = ToTell::default();
    loop {
        match act(&told) {
            Err(NotMade::NotTold(more)) if *more != told => told = *more,
            stored => return stored.map(|stored| (stored, told)),
        }
    }
}

/// Nothing has gone wrong. Gives what the person was told.
pub fn all_made((stored, told): (Stored, ToTell)) -> ToTell {
    let is_made = stored.not_made.is_empty() && stored.unclear.is_empty();
    let is_fine = is_made && stored.trouble.is_none() && !stored.has_no_effect;
    assert!(is_fine && !stored.made.is_empty(), "{stored:?}");
    told
}

/// Opens the storage on a device that knows it.
pub fn open_on<'a>(
    world: &'a World,
    local: &'a TestDisk,
    key: &Key<'_>,
) -> Result<Test<'a>, Error> {
    Storage::open(&world.disk, local, &world.id(), key, None, &mut Vec::new())
}

fn first_look<'a>(world: &'a World, local: &'a TestDisk, who: &Identity) -> Test<'a> {
    first_opening(world, local, &Key::Identity(who)).unwrap()
}

/// Opens the storage on a device that does not know it yet.
pub fn first_opening<'a>(
    world: &'a World,
    local: &'a TestDisk,
    key: &Key<'_>,
) -> Result<Test<'a>, Error> {
    let offers = Storage::<_, &TestDisk>::offers(&world.disk, key, Some(&world.id()), None)?;
    let mut closed = offers.closed.into_iter().map(|(_, why)| why);
    match offers.open.first() {
        Some(offer) => Storage::accept_offer(&world.disk, local, offer),
        None => Err(closed.next().unwrap_or(Error::WrongKey)),
    }
}

/// Whom each notice of a change is about, in the order of the notices.
pub fn members_told(notices: &[Notice]) -> Vec<Vec<(Fingerprint, Role)>> {
    let people = notices.iter().filter_map(|notice| match notice {
        Notice::Members { people, .. } => Some(people.clone()),
        _ => None,
    });
    people.collect()
}

/// The Owner, who is a member as well: a key that they do not get is not for all.
pub fn owner_of(s: &Test<'_>) -> Identity {
    let (key, book) = (owners_key(), s.people.book());
    let mut members = book.view().unwrap().members();
    let (owner, _) = members.find(|(_, role)| *role == Role::Owner).unwrap();
    let ways = ways_in_use(book.ways(), &owner);
    let mut ways = ways.iter().flat_map(|file| file.ways());
    let opened = ways.find_map(|way| way.open(&WayKey::Recovery(key.secret()), 0).ok());
    opened.unwrap()
}

/// What opens the Owner of every storage that is made here.
pub fn owners_key() -> RecoveryKey {
    RecoveryKey::fixed([1; 32])
}

/// What [`Storage::sign_known_again`] has done.
#[derive(Debug, Default)]
pub struct SignedAgain {
    pub count: u64,
    /// Entries of former members that this device has not seen before the
    /// revocation.
    pub left: Vec<(Dir, Problem)>,
}

impl<D: Disk, L: Disk> Storage<D, L> {
    /// Makes a change by a person who agrees to whatever they are told.
    pub fn agree(&mut self, by: By<'_>, plan: &Plan) -> Result<Stored, NotMade> {
        agreeing(|told| self.change(by, plan, told)).map(|(stored, _)| stored)
    }

    /// Gives these people a role, or takes theirs away.
    pub fn set_role(&mut self, by: By<'_>, who: &[Id], role: Role) -> Result<(), NotMade> {
        let changes = self.people.book().changes().values();
        let known: Vec<_> = changes.flat_map(|change| change.keys.clone()).collect();
        let entry = |id| NewEntry {
            keys: Arc::clone(
                known
                    .iter()
                    .find(|keys| keys.id() == id)
                    .expect("known here"),
            ),
            role,
            // None of their files stays valid.
            files: (role < Role::Editor).then(|| [].into_iter().collect()),
            mark: false,
        };
        let plan = Plan {
            people: who.iter().map(entry).collect(),
            ..Plan::default()
        };
        let stored = self.agree(by, &plan)?;
        assert!(
            stored.trouble.is_none() && !stored.has_no_effect,
            "{stored:?}"
        );
        Ok(())
    }

    /// Takes the access of these people away, with everything they have written.
    /// With nobody it is a new root for all.
    pub fn revoke(&mut self, who: &[Id]) -> Result<(), NotMade> {
        self.set_role(By::Me, who, Role::Nobody)
    }

    /// The change whose root is used for writing now.
    pub fn root_in_use(&self) -> Id {
        self.may_write().unwrap().root().change
    }

    /// The full encrypted name and the one on the disk. A character that is not
    /// known is no hindrance here.
    pub fn disk_name(&self, dir: &Dir, name: &str) -> Result<(String, String), Error> {
        let full = encrypt_existing_name(self.people.name_key(), dir.id(), name)?;
        let disk_name = on_disk(&full);
        Ok((full, disk_name))
    }

    /// Signs what this device knew before a revocation again, in all
    /// directories.
    pub fn sign_known_again(&mut self) -> Result<SignedAgain, Error> {
        self.finish_changes()?;
        let mut result = SignedAgain::default();
        let mut open = vec![self.root()];
        while let Some(dir) = open.pop() {
            let mut listing = self.list(&dir)?;
            let known = |p: &Problem| matches!(p.why, Why::FormerMember { is_known: true });
            let (signed, others): (Vec<_>, Vec<_>) = listing.problems.into_iter().partition(known);
            for problem in &signed {
                self.sign_again(&dir, problem)?;
                result.count += 1;
            }
            if !signed.is_empty() {
                listing = self.list(&dir)?;
                listing.problems.clear();
            }
            let is_former = |p: &Problem| matches!(p.why, Why::FormerMember { .. });
            let left = others.into_iter().filter(is_former);
            result.left.extend(left.map(|p| (dir.clone(), p)));
            for item in &listing.items {
                match self.enter(&dir, item) {
                    Ok(inner) => open.push(inner),
                    Err(Error::NotADirectory) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(result)
    }
}

/// Stores a new file whose version is one above `version`.
pub fn put_file(s: &Test<'_>, dir: &Dir, name: &str, content: &[u8], version: u64) -> EntryFile {
    let (enc_name, disk_name) = s.disk_name(dir, name).unwrap();
    let writer = s.people.writer_anyway();
    let mut file = File::create(&s.people, &writer).unwrap();
    let none = |_| -> Result<Vec<u8>, Error> { panic!("nothing is stored yet") };
    file.write(0, content, none).unwrap();
    let target = Target {
        access: &s.people,
        writer,
        dir_id: *dir.id(),
        enc_name: &enc_name,
        mtime_ms: 1,
        version_at_place: version,
    };
    let store = s.changes.store();
    let blocks = clatra_storage::BlockFile {
        file_id: *file.file_id(),
        sealed_len: crate::write::sealed_len(),
    };
    store.create_blocks(&blocks).unwrap();
    let mode = file.write_mode(&target);
    let sink = |index, block: &[u8]| Ok(store.write_block(&blocks, index, block)?);
    let entry = file.commit(&target, mode, none, sink).unwrap().confirm();
    store
        .put_entry(dir.id(), &disk_name, &entry.encode())
        .unwrap();
    entry
}

/// A new directory of the given version, with its folder.
pub fn put_dir(s: &Test<'_>, parent: &Dir, name: &str, version: u64) -> Dir {
    let mut dir_id = [0; 16];
    dir_id.copy_from_slice(&Secret::<32>::random().expose()[..16]);
    s.changes.store().create_directory(&dir_id).unwrap();
    put_dir_entry(s, parent, name, dir_id, dir_id, version);
    let item = s.find_item(parent, name);
    s.enter(parent, &item).unwrap()
}

/// A header for a directory that may exist already.
pub fn put_dir_with_id(s: &Test<'_>, parent: &Dir, name: &str, dir_id: [u8; 16]) {
    put_dir_entry(s, parent, name, [0xee; 16], dir_id, 1);
}

/// A directory whose entry and content have the same id.
pub fn put_dir_at(s: &Test<'_>, parent: &Dir, name: &str, id: [u8; 16], version: u64) {
    put_dir_entry(s, parent, name, id, id, version);
}

/// An entry of a directory, whatever its ids say.
pub fn put_dir_entry(
    s: &Test<'_>,
    dir: &Dir,
    name: &str,
    file_id: [u8; 16],
    dir_id: [u8; 16],
    version: u64,
) {
    let (enc_name, disk_name) = s.disk_name(dir, name).unwrap();
    let writer = s.people.writer_anyway();
    let key = Secret::random();
    let meta = EntryMeta::Directory {
        dir_id,
        mtime_ms: 1,
    };
    let header = FileHeader {
        kind: meta.kind(),
        root: writer.root().change,
        file_id,
        parent_dir_id: *dir.id(),
        enc_name_hash: Sha256::digest(&enc_name).into(),
        version,
        plain_len: 0,
        meta_enc: seal_meta(&key, &file_id, &meta).unwrap(),
        wrapped_file_key: wrap_file_key(&writer, &file_id, &key),
        merkle_root: merkle_root(&[]),
        signer: writer.signer().id(),
    };
    let entry = EntryFile {
        signature: sign_header(&header, s.id(), &writer),
        header,
        long_name: shorten(&enc_name).map(|_| enc_name),
        leaves: Vec::new(),
    };
    let store = s.changes.store();
    store
        .put_entry(dir.id(), &disk_name, &entry.encode())
        .unwrap();
}

/// Another person with a device of their own.
pub struct Person {
    pub identity: Identity,
    pub local: TestDisk,
}

impl Person {
    pub fn new() -> Person {
        Person {
            identity: Identity::generate(),
            local: TestDisk::new(),
        }
    }

    pub fn id(&self) -> [u8; 32] {
        self.identity.id()
    }

    pub fn fingerprint(&self) -> Fingerprint {
        PublicKeys::of(&self.identity).fingerprint()
    }

    /// Leaves a request with a key file of their own, which has their id in it. As no
    /// program does it, by an identity that is there already.
    pub fn ask(&self, world: &World) -> Request {
        self.try_ask(world, &world.owners_fingerprint(), None)
            .unwrap()
    }

    pub fn try_ask(
        &self,
        world: &World,
        owner: &Fingerprint,
        name: Option<&str>,
    ) -> Result<Request, Error> {
        let asker = Asker {
            name,
            ways: &[NewWay::KeyFile(&self.id())],
            effort: EFFORT,
        };
        let store = Store::new(&world.disk);
        let asked = make_request(&store, &self.identity, &asker, owner)?;
        store.put_request(&asked.request.stem(), &asked.bytes)?;
        Ok(asked.request)
    }

    /// Opens the storage on their device for the first time, after [`Person::ask`].
    pub fn open<'a>(&'a self, world: &'a World) -> Result<Test<'a>, Error> {
        first_opening(world, &self.local, &Key::Keyfile(&self.id()))
    }

    pub fn join<'a>(&'a self, world: &'a World, by: &mut Test<'_>) -> Test<'a> {
        self.join_as(Role::Editor, world, by)
    }

    pub fn join_as<'a>(&'a self, role: Role, world: &'a World, by: &mut Test<'_>) -> Test<'a> {
        self.add_as(role, by).unwrap();
        first_look(world, &self.local, &self.identity)
    }

    /// Makes an Editor of this person.
    pub fn add(&self, by: &mut Test<'_>) -> Result<(), NotMade> {
        self.add_as(Role::Editor, by)
    }

    /// Gives this person a role, and a key file to sign in with.
    pub fn add_as(&self, role: Role, by: &mut Test<'_>) -> Result<(), NotMade> {
        let ways = [NewWay::KeyFile(&[7; 32])];
        let ways = replace_ways(&self.identity, by.id(), &[], |_| false, &ways).unwrap();
        let request = Request::make(&self.identity, by.id(), 1, None, Some(&ways.bytes));
        let plan = Plan {
            people: vec![NewEntry {
                keys: Arc::new(PublicKeys::of(&self.identity)),
                role,
                files: None,
                mark: false,
            }],
            requests: vec![request.unwrap().1],
            ..Plan::default()
        };
        let stored = by.agree(By::Me, &plan)?;
        assert!(stored.trouble.is_none(), "{stored:?}");
        Ok(())
    }
}
