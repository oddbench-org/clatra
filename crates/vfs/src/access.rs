//! Creating and opening a storage, and following its configuration.

use std::io::ErrorKind;

use clatra_core::{
    config::{Config, DeviceState, Member, Trust, advance, create_vault},
    history::{Fork, Update, choose_branch, find_update},
    slots::{
        Identity, Slot, SlotPayload, open_keyfile_slot, open_password_slot, open_recipient_slot,
        open_recovery_slot,
    },
    types::{FormatError, Secret, Suite},
};
use clatra_storage::{Changes, Outcome, Store, disk::Disk, layout::ConfigName};

use crate::{Error, state::State};

/// What a person has to open a storage.
pub enum Key<'a> {
    Password {
        password: &'a str,
        keyfile: Option<&'a [u8]>,
        /// More than this is refused before anything is computed: the
        /// configuration is not verified yet at that moment.
        max_memory_kib: u32,
    },
    Recovery(&'a Secret<32>),
    Keyfile(&'a [u8]),
    Identity(&'a Identity),
}

/// Something to show to the user after opening.
#[derive(Debug)]
pub enum Notice {
    /// See [`State::was_cut`].
    StateWasCut,
    /// A newer configuration exists, but not all versions before it are here.
    MissingHistory,
    /// A newer configuration cannot be used: it is damaged or forged.
    BadConfig { seq: u64 },
    /// What became of a change that was interrupted.
    Recovered { file_id: [u8; 16], outcome: Outcome },
    /// Data of an interrupted change that waits for a decision.
    Kept(Outcome),
    /// Interrupted changes could not be finished now; they are not lost.
    NotRecovered(clatra_storage::Error),
}

/// A storage that this device does not know yet.
pub struct Offer {
    config: Config,
    me: SlotPayload,
    trust: Trust,
}

impl Offer {
    /// `Trust::CompareFingerprint` needs a human: anybody can make a storage
    /// that opens with a public key.
    pub fn trust(&self) -> &Trust {
        &self.trust
    }

    pub fn storage_id(&self) -> &[u8; 16] {
        &self.config.vault_id
    }
}

/// An open storage.
pub struct Storage<D, L> {
    pub(crate) changes: Changes<D, L>,
    pub(crate) config: Config,
    pub(crate) me: SlotPayload,
    pub(crate) name_key: Secret<64>,
    fork: Option<Box<Fork>>,
    notices: Vec<Notice>,
    /// Dropped last: it holds the lock.
    pub(crate) state: State<L>,
}

impl<D: Disk, L: Disk + Clone> Storage<D, L> {
    /// Makes a storage in an empty place. `slots` returns the ways to open it.
    pub fn create(
        disk: D,
        local: L,
        suite: Suite,
        padding: bool,
        slots: impl FnOnce(&SlotPayload) -> Result<Vec<Slot>, FormatError>,
    ) -> Result<Storage<D, L>, Error> {
        let store = Store::new(disk);
        match store.configs() {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
            Ok(found) if found.items.is_empty() => {}
            Ok(_) => return Err(Error::StorageExists),
        }
        let me = SlotPayload {
            root: Secret::random(),
            identity: Identity::generate(),
        };
        let first = Member {
            verifying_key: me.identity.signing.verifying_key(),
            kem_public: me.identity.kem.public_key(),
            slots: slots(&me)?,
        };
        if first.slots.is_empty() {
            return Err(FormatError::InvalidSuccessor.into());
        }
        let config = create_vault(suite, padding, first, &me);
        // The configuration is last: without it there is no storage.
        store.create_directory(&config.vault_id)?;
        let name = ConfigName::new(config.seq, &config.hash());
        store.put_config(&name, &config.encode())?;
        let state = State::create(local.clone(), DeviceState::of(&config))?;
        Storage::start(store, local, state, config, me)
    }

    /// Opens a storage this device knows. If the state is missing, go on with
    /// [`Storage::offers`].
    pub fn open(disk: D, local: L, id: &[u8; 16], key: &Key) -> Result<Storage<D, L>, Error> {
        let store = Store::new(disk);
        let state = State::open(local.clone(), id)?;
        let is_current = |c: &Config| c.hash() == state.device().config_hash;
        let current = configs(&store)?.into_iter().find(is_current);
        let config = current.ok_or(Error::ConfigMissing)?;
        let identity = unlock([&config], key)?;
        let root = root_of(&config, &identity)?;
        let me = SlotPayload { root, identity };
        // The state vouches for the signer, but the MAC is not a part of the
        // hash it remembers.
        config.open(&me)?;
        Storage::start(store, local, state, config, me)
    }

    /// What can be opened here on a device without a state. Usually one offer;
    /// more if somebody has put another configuration there or a part of the
    /// history is missing.
    pub fn offers(disk: D, key: &Key) -> Result<Vec<Offer>, Error> {
        let mut found = configs(&Store::new(disk))?;
        // With a new password the newest one is right.
        found.sort_by_key(|c| std::cmp::Reverse(c.seq));
        let identity = unlock(&found, key)?;
        let mut usable = Vec::new();
        for config in found {
            let Ok(root) = root_of(&config, &identity) else {
                continue;
            };
            let me = SlotPayload {
                root,
                identity: Identity::from_seed(&identity.seed()),
            };
            if let Ok(trust) = config.open(&me) {
                usable.push(Offer { config, me, trust });
            }
        }
        // From the first version the history is checked like on other devices,
        // so a later fork or a planted successor is noticed.
        let hashes: Vec<_> = usable.iter().map(|o| o.config.hash()).collect();
        usable.retain(|o| {
            o.config
                .prev_hash
                .is_none_or(|prev| !hashes.contains(&prev))
        });
        usable.sort_by_key(|o| o.trust != Trust::SignedBySelf);
        if usable.is_empty() {
            return Err(Error::WrongKey);
        }
        Ok(usable)
    }

    /// Opens an offered storage and remembers it. Compare the fingerprint
    /// first, see [`Offer::trust`].
    pub fn accept_offer(disk: D, local: L, offer: Offer) -> Result<Storage<D, L>, Error> {
        let state = State::create(local.clone(), DeviceState::of(&offer.config))?;
        Storage::start(Store::new(disk), local, state, offer.config, offer.me)
    }

    fn start(
        store: Store<D>,
        local: L,
        state: State<L>,
        config: Config,
        me: SlotPayload,
    ) -> Result<Storage<D, L>, Error> {
        let dir = State::<L>::dir(&config.vault_id);
        let journal = format!("{dir}/journal");
        match local.create_dir(&journal) {
            Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e.into()),
            _ => local.sync_dir(&dir)?,
        }
        let mut storage = Storage {
            changes: Changes::new(store, local, journal),
            name_key: config.name_key(&me.root)?,
            config,
            me,
            fork: None,
            notices: Vec::new(),
            state,
        };
        if storage.state.was_cut() {
            storage.notices.push(Notice::StateWasCut);
        }
        storage.recover()?;
        storage.refresh()?;
        Ok(storage)
    }
}

impl<D: Disk, L: Disk> Storage<D, L> {
    /// The notices since the last call.
    pub fn take_notices(&mut self) -> Vec<Notice> {
        std::mem::take(&mut self.notices)
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The configuration was changed in two ways at once and somebody's access
    /// depends on the choice. Until a human has decided, the storage is used
    /// as it was before, or in the branch accepted earlier.
    pub fn fork(&self) -> Option<&Fork> {
        self.fork.as_deref()
    }

    fn recover(&mut self) -> Result<(), Error> {
        // Earlier ones first: what is set aside now is in both lists.
        let kept = self.changes.kept()?;
        self.notices.extend(kept.into_iter().map(Notice::Kept));
        match self.changes.recover() {
            Ok(outcomes) => {
                let notice = |(file_id, outcome)| Notice::Recovered { file_id, outcome };
                self.notices.extend(outcomes.into_iter().map(notice));
            }
            // Reading is still possible.
            Err(e) => self.notices.push(Notice::NotRecovered(e)),
        }
        Ok(())
    }

    /// Accepts newer versions of the configuration that have arrived.
    pub fn refresh(&mut self) -> Result<(), Error> {
        let available = configs(self.changes.store())?;
        self.fork = None;
        loop {
            let update = find_update(self.state.device(), &self.config, &available);
            let update = match update {
                Err(FormatError::MissingHistory) => {
                    self.notices.push(Notice::MissingHistory);
                    break;
                }
                update => update?,
            };
            match update {
                Update::UpToDate => break,
                Update::Advance(versions) => {
                    for next in versions {
                        let device = advance(self.state.device(), &self.config, &next)?;
                        if !self.move_to(next, device)? {
                            self.state.save()?;
                            return Ok(());
                        }
                    }
                }
                Update::Fork(fork) => {
                    let Some(chosen) = fork.automatic else {
                        self.fork = Some(fork);
                        break;
                    };
                    let device = self.state.device();
                    let (device, config) = choose_branch(device, &self.config, &fork, chosen)?;
                    if !self.move_to(config, device)? {
                        break;
                    }
                }
            }
        }
        Ok(self.state.save()?)
    }

    /// Returns `false` if the configuration cannot be used.
    fn move_to(&mut self, config: Config, device: DeviceState) -> Result<bool, Error> {
        let root = match root_of(&config, &self.me.identity) {
            Err(FormatError::NotAMember) => {
                // What was accepted before stays.
                self.state.save()?;
                return Err(Error::Revoked);
            }
            root => root,
        };
        let opened = root.and_then(|root| {
            let identity = Identity::from_seed(&self.me.identity.seed());
            let me = SlotPayload { root, identity };
            config.open(&me)?;
            Ok((config.name_key(&me.root)?, me))
        });
        let Ok((name_key, me)) = opened else {
            let seq = config.seq;
            self.notices.push(Notice::BadConfig { seq });
            return Ok(false);
        };
        self.state.set_device(device);
        (self.config, self.me, self.name_key) = (config, me, name_key);
        Ok(true)
    }
}

/// All configurations whose content fits their names; others are not ours.
fn configs<D: Disk>(store: &Store<D>) -> Result<Vec<Config>, Error> {
    let found = store.configs().map_err(|e| match e.kind() {
        ErrorKind::NotFound => Error::NoStorage,
        _ => Error::Io(e),
    })?;
    let mut configs = Vec::new();
    for name in found.items {
        let bytes = match store.read_config(&name) {
            // Deleted meanwhile, or a planted giant.
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::FileTooLarge) => continue,
            bytes => bytes?,
        };
        if let Ok(config) = Config::decode(&bytes)
            && ConfigName::new(config.seq, &config.hash()) == name
        {
            configs.push(config);
        }
    }
    if configs.is_empty() {
        return Err(Error::NoStorage);
    }
    Ok(configs)
}

/// Finds whose key it is. Versions share slots, so each is tried only once: a
/// password takes about a second.
fn unlock<'a>(configs: impl IntoIterator<Item = &'a Config>, key: &Key) -> Result<Identity, Error> {
    if let Key::Identity(identity) = key {
        return Ok(Identity::from_seed(&identity.seed()));
    }
    let mut tried: Vec<&[u8]> = Vec::new();
    let mut needed_kib = None;
    for config in configs {
        let suite = Suite::from_id(config.suite_id)?;
        for slot in config.members.iter().flat_map(|m| &m.slots) {
            let secret = match slot {
                Slot::Password { wrapped, .. }
                | Slot::Recovery { wrapped, .. }
                | Slot::Keyfile { wrapped, .. } => wrapped,
                Slot::Recipient { .. } => continue,
            };
            if tried.contains(&&secret[..]) {
                continue;
            }
            let opened = match (key, slot) {
                (
                    Key::Password {
                        password,
                        keyfile,
                        max_memory_kib,
                    },
                    Slot::Password { params, .. },
                ) => {
                    if params.m_kib > *max_memory_kib {
                        needed_kib = needed_kib.max(Some(params.m_kib));
                        continue;
                    }
                    open_password_slot(suite, password, *keyfile, slot)
                }
                (Key::Recovery(key), Slot::Recovery { .. }) => open_recovery_slot(suite, key, slot),
                (Key::Keyfile(file), Slot::Keyfile { .. }) => open_keyfile_slot(suite, file, slot),
                _ => continue,
            };
            tried.push(secret);
            if let Ok(payload) = opened {
                return Ok(payload.identity);
            }
        }
    }
    Err(
        needed_kib.map_or(Error::WrongKey, |needed_kib| Error::TooMuchMemory {
            needed_kib,
        }),
    )
}

/// The root in any slot of a member is sealed to their identity.
fn root_of(config: &Config, identity: &Identity) -> Result<Secret<32>, FormatError> {
    let id = identity.id();
    let member = config.members.iter().find(|m| m.id() == id);
    let slots = &member.ok_or(FormatError::NotAMember)?.slots;
    let (Slot::Password { root, .. }
    | Slot::Recovery { root, .. }
    | Slot::Keyfile { root, .. }
    | Slot::Recipient { root }) = slots.first().ok_or(FormatError::Malformed)?;
    let slot = Slot::Recipient { root: root.clone() };
    let suite = Suite::from_id(config.suite_id)?;
    Ok(open_recipient_slot(suite, identity, &slot)?.root)
}

#[cfg(test)]
mod tests {
    use clatra_core::{
        config::{add_member, rotate},
        slots::{Argon2Params, fingerprint, seal_password_slot, seal_recipient_slot},
    };
    use clatra_storage::testing::{Fault, TestDisk};

    use super::*;
    use crate::{
        state,
        testing::{Test, World, put_file},
    };

    const SUITE: Suite = Suite::Aes256Gcm;

    fn publish(disk: &TestDisk, config: &Config) {
        let name = ConfigName::new(config.seq, &config.hash());
        Store::new(disk)
            .put_config(&name, &config.encode())
            .unwrap();
    }

    fn member(identity: &Identity, root: &Secret<32>) -> Member {
        let vk = identity.signing.verifying_key();
        Member::recipient(SUITE, vk, identity.kem.public_key(), root)
    }

    fn device<'a>(
        world: &'a World,
        local: &'a TestDisk,
        identity: &Identity,
    ) -> Result<Test<'a>, Error> {
        let mut offers = Storage::<_, &TestDisk>::offers(&world.disk, &Key::Identity(identity))?;
        assert_eq!(offers.len(), 1);
        Storage::accept_offer(&world.disk, local, offers.remove(0))
    }

    #[test]
    fn password_opens_a_storage() {
        let (disk, local) = (TestDisk::new(), TestDisk::new());
        let params = Argon2Params {
            m_kib: Argon2Params::MIN_M_KIB,
            t: Argon2Params::MIN_T,
            p: 4,
            salt: [1; 16],
        };
        let slots = |me: &SlotPayload| {
            seal_password_slot(SUITE, "secret", None, params, me).map(|slot| vec![slot])
        };
        let s = Storage::create(&disk, &local, SUITE, false, slots).unwrap();
        let id = s.config().vault_id;
        drop(s);
        let open = |password, max_memory_kib| {
            let key = Key::Password {
                password,
                keyfile: None,
                max_memory_kib,
            };
            Storage::open(&disk, &local, &id, &key).map(drop)
        };
        open("secret", Argon2Params::MIN_M_KIB).unwrap();
        assert!(matches!(open("other", u32::MAX), Err(Error::WrongKey)));
        let refused = open("secret", Argon2Params::MIN_M_KIB - 1);
        assert!(matches!(
            refused,
            Err(Error::TooMuchMemory { needed_kib: 65_536 })
        ));
    }

    #[test]
    fn nothing_is_made_up_when_something_is_missing() {
        let world = World::new();
        let key = Identity::generate();
        let offers = Storage::<_, &TestDisk>::offers(&world.disk, &Key::Identity(&key));
        assert!(matches!(offers.err(), Some(Error::NoStorage)));
        let s = world.create();
        let config = s.config().clone();
        assert!(matches!(
            world.try_open().err(),
            Some(Error::State(state::Error::InUse))
        ));
        drop(s);
        let again = Storage::create(&world.disk, &world.local, SUITE, false, |_| Ok(vec![]));
        assert!(matches!(again.err(), Some(Error::StorageExists)));
        let offers = Storage::<_, &TestDisk>::offers(&world.disk, &Key::Identity(&key));
        assert!(matches!(offers.err(), Some(Error::WrongKey)));

        let name = ConfigName::new(0, &config.hash());
        let store = Store::new(&world.disk);
        // A file under a wrong name is not used.
        store
            .put_config(&ConfigName::new(1, &config.hash()), &config.encode())
            .unwrap();
        store.put_config(&name, b"damage").unwrap();
        assert!(matches!(world.try_open().err(), Some(Error::NoStorage)));
        publish(&world.disk, &config);
        world.open();
        // The hash in the state does not cover the MAC.
        let mut forged = config.clone();
        forged.mac[0] ^= 1;
        publish(&world.disk, &forged);
        let result = world.try_open().err();
        assert!(matches!(
            result,
            Some(Error::Format(FormatError::AuthFailed))
        ));
        let unknown = Storage::open(
            &world.disk,
            &TestDisk::new(),
            &world.id(),
            &Key::Identity(&key),
        )
        .map(drop);
        assert!(matches!(unknown, Err(Error::State(state::Error::Missing))));
    }

    #[test]
    fn new_device_compares_the_fingerprint_of_another_signer() {
        let world = World::new();
        let s = world.create();
        let (alice, bob) = (world.identity(), Identity::generate());
        let offers = Storage::<_, &TestDisk>::offers(&world.disk, &Key::Identity(&alice)).unwrap();
        assert_eq!(*offers[0].trust(), Trust::SignedBySelf);

        publish(
            &world.disk,
            &add_member(&s.config, &s.me, member(&bob, &s.me.root)).unwrap(),
        );
        // Somebody else makes a storage that opens with the same public key.
        let mallory = World::new();
        let fake = mallory.create();
        publish(
            &world.disk,
            &add_member(&fake.config, &fake.me, member(&bob, &fake.me.root)).unwrap(),
        );
        let offers = Storage::<_, &TestDisk>::offers(&world.disk, &Key::Identity(&bob)).unwrap();
        assert_eq!(offers.len(), 2);
        for offer in &offers {
            let signer = if *offer.storage_id() == world.id() {
                &alice
            } else {
                &fake.me.identity
            };
            let print = fingerprint(&signer.kem.public_key(), &signer.signing.verifying_key());
            assert_eq!(*offer.trust(), Trust::CompareFingerprint(print));
        }
    }

    #[test]
    fn new_epoch_is_followed_and_old_files_stay_readable() {
        let world = World::new();
        let (carol_disk, bob_disk) = (TestDisk::new(), TestDisk::new());
        let (bob, carol) = (Identity::generate(), Identity::generate());
        let mut s = world.create();
        let root = s.root();
        put_file(&s, &root, "a", b"text", 0);
        let with_bob = add_member(&s.config, &s.me, member(&bob, &s.me.root)).unwrap();
        let both = add_member(&with_bob, &s.me, member(&carol, &s.me.root)).unwrap();
        publish(&world.disk, &with_bob);
        publish(&world.disk, &both);
        let (bobs, mut carols) = (
            device(&world, &bob_disk, &bob).unwrap(),
            device(&world, &carol_disk, &carol).unwrap(),
        );
        assert_eq!((bobs.config.seq, carols.config.seq), (2, 2));

        let (next, _) = rotate(&both, &s.me, &[bob.id()]).unwrap();
        publish(&world.disk, &next);
        for storage in [&mut s, &mut carols] {
            storage.refresh().unwrap();
            assert!(storage.take_notices().is_empty());
            assert_eq!((storage.config.seq, storage.config.epoch), (3, 1));
            let item = storage.get(&root, "a").unwrap();
            let file = storage.open_file(&item).unwrap();
            assert_eq!(storage.read(&file, 0, 9).unwrap(), b"text");
        }
        // After a restart too.
        drop(carols);
        let key = Key::Identity(&carol);
        let carols = Storage::open(&world.disk, &carol_disk, &world.id(), &key).unwrap();
        assert_eq!(carols.config.epoch, 1);
        drop(bobs);
        let key = Key::Identity(&bob);
        let bobs = Storage::open(&world.disk, &bob_disk, &world.id(), &key);
        assert!(matches!(bobs.err(), Some(Error::Revoked)));
    }

    #[test]
    fn damaged_newer_configuration_changes_nothing() {
        let world = World::new();
        let mut s = world.create();
        let bob = Identity::generate();
        let next = add_member(&s.config, &s.me, member(&bob, &s.me.root)).unwrap();
        let mut bad = next.clone();
        // Not covered by the hash and so by the name of the file.
        bad.mac[0] ^= 1;
        publish(&world.disk, &bad);
        s.refresh().unwrap();
        let notices = s.take_notices();
        assert!(
            matches!(notices[..], [Notice::BadConfig { seq: 1 }]),
            "{notices:?}"
        );
        assert_eq!(s.config.seq, 0);
        publish(&world.disk, &next);
        s.refresh().unwrap();
        assert_eq!(s.config.seq, 1);

        // Two steps ahead, with a hole.
        let third = add_member(&next, &s.me, member(&Identity::generate(), &s.me.root)).unwrap();
        let fourth = add_member(&third, &s.me, member(&Identity::generate(), &s.me.root)).unwrap();
        publish(&world.disk, &fourth);
        s.refresh().unwrap();
        assert!(matches!(s.take_notices()[..], [Notice::MissingHistory]));
        drop(s);
        publish(&world.disk, &third);
        assert_eq!(world.open().config.seq, 3);
    }

    #[test]
    fn accepted_configuration_must_be_there() {
        let world = World::new();
        let mut s = world.create();
        let next = add_member(&s.config, &s.me, member(&Identity::generate(), &s.me.root)).unwrap();
        publish(&world.disk, &next);
        s.refresh().unwrap();
        drop(s);
        let store = Store::new(&world.disk);
        store
            .remove_config(&ConfigName::new(1, &next.hash()))
            .unwrap();
        assert!(matches!(world.try_open().err(), Some(Error::ConfigMissing)));
    }

    #[test]
    fn fork_is_settled_alone_only_if_no_access_is_lost() {
        let world = World::new();
        let mut s = world.create();
        let (bob, carol) = (Identity::generate(), Identity::generate());
        let base = s.config.clone();
        let with = |who| add_member(&base, &s.me, member(who, &s.me.root)).unwrap();
        let (a, b) = (with(&bob), with(&carol));
        publish(&world.disk, &a);
        publish(&world.disk, &b);
        s.refresh().unwrap();
        assert!(s.fork().is_none());
        let first = a.hash().min(b.hash());
        assert_eq!(s.config.hash(), first);

        // Two new epochs at once.
        let current = s.config.clone();
        for _ in 0..2 {
            publish(&world.disk, &rotate(&current, &s.me, &[]).unwrap().0);
        }
        s.refresh().unwrap();
        assert_eq!(s.fork().unwrap().branches.len(), 2);
        assert_eq!(s.config.hash(), first);
        drop(s);
        let mut s = world.open();
        assert!(s.fork().is_some());
        // One of them goes away.
        let store = Store::new(&world.disk);
        let newest = store.configs().unwrap().items.pop().unwrap();
        store.remove_config(&newest).unwrap();
        s.refresh().unwrap();
        assert!(s.fork().is_none() && s.config.epoch == 1);
        let root = s.root();
        assert!(s.list(&root).unwrap().items.is_empty());
    }

    #[test]
    fn interrupted_change_is_finished_at_opening() {
        use clatra_storage::{Place, Signed, Via};
        let world = World::new();
        let s = world.create();
        let root = s.root();
        let entry = put_file(&s, &root, "a", b"text", 0);
        let item = s.find_item(&root, "a");
        let bytes = entry.encode();
        let place = Place {
            dir_id: *root.id(),
            name: item.disk_name(),
            current: Some(
                sha2::Digest::finalize(sha2::Digest::chain_update(
                    <sha2::Sha256 as sha2::Digest>::new(),
                    &bytes,
                ))
                .into(),
            ),
            file_id: entry.header.file_id,
        };
        let signed = Signed {
            sealed_len: 12 + 65_536 + 16,
            len: 12 + 4 + 16,
        };
        let update = s.changes.update(place, signed, Via::Journal).unwrap();
        world.disk.fail_after(0, Fault::PowerLoss);
        let pending = update.finish(&bytes, signed.len);
        assert!(matches!(pending, Err(clatra_storage::Error::Pending(_))));
        world.disk.resume();
        drop(s);
        let mut s = world.open();
        let notices = s.take_notices();
        assert!(
            matches!(
                notices[..],
                [Notice::Recovered {
                    outcome: Outcome::Applied { .. },
                    ..
                }]
            ),
            "{notices:?}"
        );
        assert!(s.take_notices().is_empty());
    }

    #[test]
    fn creation_can_be_interrupted_anywhere() {
        for step in 0.. {
            for seed in 0..3 {
                let world = World::new();
                world.disk.fail_after(step, Fault::PowerLoss);
                let slots = |me: &SlotPayload| {
                    let pk = me.identity.kem.public_key();
                    Ok(vec![seal_recipient_slot(SUITE, &pk, &me.root)])
                };
                let made = Storage::create(&world.disk, &world.local, SUITE, false, slots).is_ok();
                let is_over = world.disk.resume();
                world.disk.restart(seed);
                let is_there = Store::new(&world.disk)
                    .configs()
                    .is_ok_and(|c| !c.items.is_empty());
                assert!(is_there || !made);
                if !is_there {
                    world.create();
                }
                if is_over {
                    assert!(made && step > 5);
                    return;
                }
            }
        }
    }
}
