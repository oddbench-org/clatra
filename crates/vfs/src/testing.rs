//! A storage for tests, and entries written past the checks of a client.

use std::cell::RefCell;

use clatra_core::{
    access::{Access, Writer},
    config::{Config, EpochAccess},
    entry::{EntryFile, EntryMeta, seal_meta},
    file::{File, Target},
    header::{FileHeader, merkle_root, sign_header, wrap_file_key},
    names::{encrypt_existing_name, shorten},
    slots::{Identity, seal_recipient_slot},
    types::Secret,
};
use clatra_storage::{disk::Disk, testing::TestDisk};
use sha2::{Digest, Sha256};

use crate::{Dir, Error, Key, Problem, Storage, Why, read::on_disk};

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

    pub fn create(&self) -> Test<'_> {
        let storage = Storage::create(&self.disk, &self.local, false, |me| {
            *self.seed.borrow_mut() = Some(me.identity.seed());
            let slot = seal_recipient_slot(&me.identity.kem.public_key(), &me.root);
            Ok(vec![slot])
        });
        let storage = storage.unwrap();
        *self.id.borrow_mut() = storage.config().vault_id;
        storage
    }

    pub fn identity(&self) -> Identity {
        Identity::from_seed(self.seed.borrow().as_ref().expect("created before"))
    }

    pub fn id(&self) -> [u8; 16] {
        *self.id.borrow()
    }

    pub fn open(&self) -> Test<'_> {
        self.try_open().unwrap()
    }

    pub fn try_open(&self) -> Result<Test<'_>, Error> {
        let key = self.identity();
        Storage::open(&self.disk, &self.local, &self.id(), &Key::Identity(&key))
    }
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
    /// Goes over to another configuration and its root, which are not in the
    /// storage. Returns those before.
    pub fn use_config(&mut self, config: Config, root: Secret<32>) -> (Config, Secret<32>) {
        self.access = EpochAccess::new(&config, &root).unwrap();
        let config = std::mem::replace(&mut self.config, config);
        (config, std::mem::replace(&mut self.me.root, root))
    }

    /// The full encrypted name and the one on the disk. A character that is not
    /// known is no hindrance here.
    pub fn disk_name(&self, dir: &Dir, name: &str) -> Result<(String, String), Error> {
        let full = encrypt_existing_name(self.access.name_key(), dir.id(), name)?;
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

/// Also while a client may not write.
#[expect(clippy::disallowed_methods)]
fn writer<'a>(s: &'a Test<'_>) -> Writer<'a> {
    Writer::new(&s.me.identity, s.access.current_root())
}

/// Stores a new file whose version is one above `version`.
pub fn put_file(s: &Test<'_>, dir: &Dir, name: &str, content: &[u8], version: u64) -> EntryFile {
    let (enc_name, disk_name) = s.disk_name(dir, name).unwrap();
    let mut file = File::create(&s.access, &writer(s)).unwrap();
    let none = |_| -> Result<Vec<u8>, Error> { panic!("nothing is stored yet") };
    file.write(0, content, none).unwrap();
    let target = Target {
        access: &s.access,
        writer: writer(s),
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
    let cfg = &s.config;
    let writer = writer(s);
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
        signer: s.me.identity.id(),
    };
    let entry = EntryFile {
        signature: sign_header(&header, &cfg.vault_id, &writer),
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

    pub fn join<'a>(&'a self, world: &'a World, by: &mut Test<'_>) -> Test<'a> {
        self.add(by).unwrap();
        let key = Key::Identity(&self.identity);
        let mut offers = Storage::<_, &TestDisk>::offers(&world.disk, &key, None).unwrap();
        Storage::accept_offer(&world.disk, &self.local, offers.remove(0)).unwrap()
    }

    pub fn add(&self, by: &mut Test<'_>) -> Result<(), Error> {
        let key = self.identity.signing.verifying_key();
        by.add_member(key, self.identity.kem.public_key())
    }
}

/// Stores a version of the configuration as another device would.
pub fn put_config(world: &World, config: &clatra_core::config::Config) {
    let name = clatra_storage::layout::ConfigName::new(config.seq, &config.hash());
    let store = clatra_storage::Store::new(&world.disk);
    store.put_config(&name, &config.encode()).unwrap();
}
