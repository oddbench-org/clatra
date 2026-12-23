//! Creating and opening a storage, and following its configuration.

use std::{collections::BTreeMap, io::ErrorKind};

use clatra_core::{
    config::{Config, DeviceState, Member, Trust, advance, create_vault},
    entry::open_entry,
    fingerprint::{FINGERPRINT_LEN, fingerprint_bytes},
    header::VerifyingKey,
    history::{Fork, Update, choose_branch, find_update},
    slots::{
        Argon2Params, Identity, Slot, SlotPayload, keyfile_slot_identity, password_slot_identity,
        recovery_slot_identity, with_root,
    },
    types::{FormatError, Secret},
};
use clatra_storage::{Changes, Outcome, Store, disk::Disk, layout::ConfigName};

use crate::{Dir, Error, state::State};

/// A sensible limit for [`Key::Password`].
pub const USUAL_ATTEMPTS: u32 = 64;

/// What a person has to open a storage.
pub enum Key<'a> {
    Password {
        password: &'a str,
        keyfile: Option<&'a [u8]>,
        /// More than this is refused before anything is computed: the
        /// configuration is not verified yet at that moment.
        max_memory_kib: u32,
        /// Limits the work to so many computations with all that memory. Slots
        /// are tried before the configuration is verified, or may come from a
        /// member who was revoked since, so somebody can put many there to keep
        /// the device busy. After [`Error::TooManySlots`] a human can decide to
        /// spend more time.
        max_attempts: u32,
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
    /// Somebody else has changed who has access. Show it: a stranger with a
    /// stolen password can also add members.
    Members {
        added: Vec<[u8; 32]>,
        removed: Vec<[u8; 32]>,
        by: [u8; 32],
    },
    /// What became of a change that was interrupted.
    Recovered { file_id: [u8; 16], outcome: Outcome },
    /// So many of the new entries that were being stored together were still
    /// stored, see [`crate::Group`]. There can be more that were not.
    Finished(usize),
    /// A change of this device that was interrupted and could not be finished.
    /// Its sealed data is kept, and nothing reads it.
    Kept(Outcome),
    /// The entry `name` in `dir` is older than one seen under this name before,
    /// which is gone. Usually another device did not know about that one; it
    /// can also be an old entry put back, and this is the only trace of it.
    Reused { dir: Dir, name: String },
    /// Interrupted changes could not be finished now; they are not lost.
    NotRecovered(Error),
}

/// Somebody who was a member.
pub(crate) struct Former {
    pub key: VerifyingKey,
    /// Last epoch as a member. A later entry is a forgery, even if it has a
    /// valid wrapped key: that can be copied from another entry.
    pub last_epoch: u32,
    /// Hash of the first configuration without them.
    pub removed_by: [u8; 32],
}

/// Why a newer configuration cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Behind {
    MissingHistory,
    BadConfig { seq: u64 },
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
    pub(crate) fork: Option<Box<Fork>>,
    behind: Option<Behind>,
    /// Everybody who was a member before, some still are.
    pub(crate) former: BTreeMap<[u8; 32], Former>,
    /// Whether every version of the configuration back to the first is here.
    /// If not, the folder does not say who else was a member.
    pub(crate) is_history_whole: bool,
    /// Versions of the branches this device has left that it can open, see
    /// [`crate::Why::OtherBranch`].
    pub(crate) branches: Vec<(Config, SlotPayload)>,
    pub(crate) notices: Vec<Notice>,
    /// What the checks have found out about names in another case, so that
    /// the next one does not look for them again.
    pub(crate) searched: crate::check::Searched,
    /// There can be changes that only [`Changes::recover`] can finish.
    pub(crate) is_unfinished: bool,
    /// Dropped last: it holds the lock.
    pub(crate) state: State<L>,
}

impl<D: Disk, L: Disk + Clone> Storage<D, L> {
    /// Makes a storage in an empty place. `slots` returns the ways to open it.
    pub fn create(
        disk: D,
        local: L,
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
        let config = create_vault(padding, first, &me);
        // The configuration is last: without it there is no storage.
        store.create_directory(&config.vault_id)?;
        let name = ConfigName::new(config.seq, &config.hash());
        store.put_config(&name, &config.encode())?;
        let state = State::create(local.clone(), DeviceState::of(&config))?;
        Storage::start(store, local, state, config, me, true)
    }

    /// Opens a storage this device knows. If the state is missing, go on with
    /// [`Storage::offers`].
    pub fn open(disk: D, local: L, id: &[u8; 16], key: &Key) -> Result<Storage<D, L>, Error> {
        Storage::open_with(disk, local, id, key, true)
    }

    /// As [`Storage::open`], for somebody who only wants to look: changes that
    /// were interrupted wait. To finish one can overwrite what another device
    /// has stored since and has arrived only in part. A method that changes
    /// entries still finishes them first.
    pub fn open_to_look(
        disk: D,
        local: L,
        id: &[u8; 16],
        key: &Key,
    ) -> Result<Storage<D, L>, Error> {
        Storage::open_with(disk, local, id, key, false)
    }

    /// For a member whom nothing but their keys opens the storage for, and
    /// whose keys are held nowhere: opens it with the password of a branch
    /// this device has left, for nothing but setting new ways in, see
    /// [`AfterLeft`]. That is where [`Storage::choose_branch`] leaves
    /// somebody who set their only password in the branch that was left, if
    /// the run stops before a new one is stored: the versions of that branch
    /// are still in the folder, and the password leads to the keys there.
    ///
    /// Only for a password, never for a recovery key, and only if this
    /// member has no other way in. That is asked of the configuration in
    /// effect once everything in the folder is followed, not of the one this
    /// device remembers: a new password may have been set on another device.
    /// `WrongKey` then, and `Unsettled` if what is newer cannot be followed,
    /// behind a fork or a gap. Nothing is saved in either case.
    pub fn open_after_left(
        disk: D,
        local: L,
        id: &[u8; 16],
        key: &Key,
    ) -> Result<AfterLeft<D, L>, Error> {
        if !matches!(key, Key::Password { .. }) {
            return Err(Error::WrongKey);
        }
        let store = Store::new(disk);
        let state = State::open(local.clone(), id)?;
        let mut available = configs(&store)?;
        available.retain(|config| config.vault_id == *id);
        let is_current = |c: &Config| c.hash() == state.device().config_hash;
        let config = available.iter().find(|c| is_current(c)).cloned();
        let config = config.ok_or(Error::ConfigMissing)?;
        // Every version up to the one in effect, each verified against the
        // one before, as following them would do.
        let newer = match find_update(state.device(), &config, &available) {
            Ok(Update::UpToDate) => Vec::new(),
            Ok(Update::Advance(versions)) => versions,
            Ok(Update::Fork(_)) | Err(_) => return Err(Error::Unsettled),
        };
        let rejected = &state.device().rejected;
        let left = crate::branches::left_versions(rejected, &available);
        let identity = unlock(left, key)?;
        let me = identity.id();
        let only_keys = |config: &Config| {
            let mine = config.members.iter().find(|m| m.id() == me);
            mine.is_some_and(|mine| mine.slots.iter().all(is_recipient))
        };
        if !std::iter::once(&config).chain(&newer).all(only_keys) {
            return Err(Error::WrongKey);
        }
        let payload = payload(&config, identity).map_err(|e| match e {
            FormatError::NotAMember => Error::WrongKey,
            _ => Error::ConfigDamaged,
        })?;
        config.open(&payload).map_err(|_| Error::ConfigDamaged)?;
        let storage = Storage::start(store, local, state, config, payload, true)?;
        // Something may have arrived in between.
        if storage.fork.is_some() || storage.behind.is_some() {
            return Err(Error::Unsettled);
        }
        if !storage.own_slots().iter().all(is_recipient) {
            return Err(Error::WrongKey);
        }
        Ok(AfterLeft {
            storage,
            is_set: false,
        })
    }

    fn open_with(
        disk: D,
        local: L,
        id: &[u8; 16],
        key: &Key,
        finishing: bool,
    ) -> Result<Storage<D, L>, Error> {
        let store = Store::new(disk);
        let mut state = State::open(local.clone(), id)?;
        let is_current = |c: &Config| c.hash() == state.device().config_hash;
        let mut available = configs(&store)?;
        // The key is for this storage, whatever else is in the folder.
        available.retain(|config| config.vault_id == *id);
        let current = available.iter().find(|c| is_current(c)).cloned();
        let config = current.ok_or(Error::ConfigMissing)?;
        let identity = match unlock([&config], key) {
            // The password may have been changed on another device.
            Err(error @ (Error::WrongKey | Error::TooMuchMemory { .. })) => {
                let newer = successors(state.device(), &config, &available);
                unlock(&newer, key).map_err(|e| match e {
                    Error::TooManySlots => e,
                    _ => error,
                })?
            }
            identity => identity?,
        };
        let (config, notices) = catch_up(&mut state, config, &available, &identity)?;
        let me = payload(&config, identity).map_err(|e| match e {
            FormatError::NotAMember => Error::WrongKey,
            _ => Error::ConfigDamaged,
        })?;
        // The state vouches for the signer, but the MAC is not a part of the
        // hash it remembers.
        config.open(&me).map_err(|_| Error::ConfigDamaged)?;
        let mut storage = Storage::start(store, local, state, config, me, finishing)?;
        storage.notices.splice(0..0, notices);
        Ok(storage)
    }

    /// What can be opened here on a device without a state. Usually one offer;
    /// more if somebody has put another configuration there or a part of the
    /// history is missing.
    ///
    /// With `storage`, only that storage is looked at: the key is not tried
    /// on what somebody else has put into the folder.
    pub fn offers(disk: D, key: &Key, storage: Option<&[u8; 16]>) -> Result<Vec<Offer>, Error> {
        let mut found = configs(&Store::new(disk))?;
        found.retain(|config| storage.is_none_or(|id| config.vault_id == *id));
        if found.is_empty() {
            return Err(Error::NoStorage);
        }
        // With a new password the newest one is right.
        found.sort_by_key(|c| std::cmp::Reverse(c.seq));
        let identity = unlock(&found, key)?;
        let mut usable = Vec::new();
        for config in found {
            let Ok(me) = payload(&config, Identity::from_seed(&identity.seed())) else {
                continue;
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
        // What an earlier state has left is not finished by a first look.
        Storage::start(
            Store::new(disk),
            local,
            state,
            offer.config,
            offer.me,
            false,
        )
    }

    fn start(
        store: Store<D>,
        local: L,
        state: State<L>,
        config: Config,
        me: SlotPayload,
        finishing: bool,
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
            behind: None,
            former: BTreeMap::new(),
            is_history_whole: false,
            branches: Vec::new(),
            notices: Vec::new(),
            searched: Default::default(),
            is_unfinished: true,
            state,
        };
        if storage.state.was_cut() {
            storage.notices.push(Notice::StateWasCut);
        }
        storage.recover(finishing)?;
        storage.refresh()?;
        Ok(storage)
    }
}

fn is_recipient(slot: &Slot) -> bool {
    matches!(slot, Slot::Recipient { .. })
}

/// A storage opened by [`Storage::open_after_left`], with a password that is
/// void in the branch this device follows. It is good for one thing: setting
/// the ways in of its owner. Only after that it gives the storage itself.
pub struct AfterLeft<D, L> {
    storage: Storage<D, L>,
    is_set: bool,
}

impl<D: Disk, L: Disk> AfterLeft<D, L> {
    /// To describe the notices.
    pub fn config(&self) -> &Config {
        &self.storage.config
    }

    /// As [`Storage::take_notices`].
    pub fn take_notices(&mut self) -> Vec<Notice> {
        self.storage.take_notices()
    }

    /// As [`Storage::set_first_ways`]: `WrongKey` if the owner has got
    /// another way in since this was opened.
    pub fn set_ways(
        &mut self,
        slots: impl FnOnce(&SlotPayload) -> Result<Vec<Slot>, FormatError>,
    ) -> Result<(), Error> {
        self.storage.set_first_ways(slots)?;
        self.is_set = true;
        Ok(())
    }

    /// `WrongKey` unless the ways in were set.
    pub fn into_storage(self) -> Result<Storage<D, L>, Error> {
        match self.is_set {
            true => Ok(self.storage),
            false => Err(Error::WrongKey),
        }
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

    /// A newer configuration exists that cannot be used yet, see
    /// [`Notice::MissingHistory`] and [`Notice::BadConfig`].
    pub fn is_behind(&self) -> bool {
        self.behind.is_some()
    }

    fn recover(&mut self, finishing: bool) -> Result<(), Error> {
        // Earlier ones first: what is set aside now is in both lists.
        let kept = self.changes.kept()?;
        self.notices.extend(kept.into_iter().map(Notice::Kept));
        if !finishing {
            self.is_unfinished = self.changes.is_unfinished()?;
        } else if let Err(e) = self.finish_changes() {
            // Reading is still possible.
            self.notices.push(Notice::NotRecovered(e));
        }
        Ok(())
    }

    /// Remembers what was finished, so that the entry before it cannot come
    /// back unnoticed. If anything is wrong with the
    /// entry, reading it will tell.
    fn observe_applied(&mut self, dir_id: &[u8; 16], name: &str) {
        let Ok(bytes) = self.changes.store().read_entry(dir_id, name) else {
            return;
        };
        if let Ok((entry, _, meta)) = open_entry(&self.config, &self.me.root, dir_id, name, &bytes)
        {
            let _ = self.state.observe(&entry, &meta);
        }
    }

    /// Finishes interrupted changes, if there can be any.
    pub(crate) fn finish_changes(&mut self) -> Result<(), Error> {
        if self.is_unfinished {
            let outcomes = self.changes.recover()?;
            for (_, outcome) in &outcomes {
                if let Outcome::Applied { dir_id, name } = outcome {
                    self.observe_applied(dir_id, name);
                }
            }
            let outcomes = outcomes.into_iter();
            let notice = |(file_id, outcome)| Notice::Recovered { file_id, outcome };
            self.notices.extend(outcomes.map(notice));
            // Nobody was told that these are stored, so an error stops no
            // other change. Their versions are used up, so they are known
            // when they are seen: nothing has to be remembered here.
            match self.changes.recover_groups() {
                Ok(0) => {}
                Ok(count) => self.notices.push(Notice::Finished(count)),
                Err(e) => self.notices.push(Notice::NotRecovered(e.into())),
            }
            self.is_unfinished = false;
            self.state.save()?;
        }
        Ok(())
    }

    /// Accepts newer versions of the configuration that have arrived. Call it
    /// when syncing has brought something.
    pub fn refresh(&mut self) -> Result<(), Error> {
        let available = configs(self.changes.store())?;
        let behind = self.follow(&available);
        // Also what was accepted before an error, which matters more.
        let saved = self.state.save();
        let behind = behind?;
        saved?;
        if behind != self.behind {
            self.notices.extend(behind.map(|behind| match behind {
                Behind::MissingHistory => Notice::MissingHistory,
                Behind::BadConfig { seq } => Notice::BadConfig { seq },
            }));
        }
        self.behind = behind;
        (self.former, self.is_history_whole) = former_members(&self.config, &available);
        // Whoever can write to the folder can take old versions away, and
        // with them the trace of somebody whose access was taken away.
        let current = self.config.members.iter().map(|m| m.id());
        for id in current.chain(self.former.keys().copied()) {
            self.state.add_member(&id);
        }
        self.state.save()?;
        self.branches = self.open_branches(&available);
        Ok(())
    }

    fn follow(&mut self, available: &[Config]) -> Result<Option<Behind>, Error> {
        self.fork = None;
        loop {
            let update = find_update(self.state.device(), &self.config, available);
            let versions = match update {
                Err(FormatError::MissingHistory) => return Ok(Some(Behind::MissingHistory)),
                update => match update? {
                    Update::UpToDate => return Ok(None),
                    Update::Advance(versions) => versions,
                    Update::Fork(fork) => {
                        let Some(chosen) = fork.automatic else {
                            self.fork = Some(fork);
                            return Ok(None);
                        };
                        let device = self.state.device();
                        let (device, config) = choose_branch(device, &self.config, &fork, chosen)?;
                        let seq = config.seq;
                        if !self.move_to(config, device)? {
                            return Ok(Some(Behind::BadConfig { seq }));
                        }
                        continue;
                    }
                },
            };
            for next in versions {
                let device = advance(self.state.device(), &self.config, &next)?;
                let seq = next.seq;
                if !self.move_to(next, device)? {
                    return Ok(Some(Behind::BadConfig { seq }));
                }
            }
        }
    }

    /// Returns `false` if the configuration cannot be used.
    pub(crate) fn move_to(&mut self, config: Config, device: DeviceState) -> Result<bool, Error> {
        let identity = Identity::from_seed(&self.me.identity.seed());
        let opened = payload(&config, identity).and_then(|me| {
            config.open(&me)?;
            Ok((config.name_key(&me.root)?, me))
        });
        let (name_key, me) = match opened {
            Err(FormatError::NotAMember) => return Err(Error::Revoked),
            Err(_) => return Ok(false),
            Ok(opened) => opened,
        };
        if !self.state.has_published(&config.hash()) {
            self.notices.extend(members_notice(&self.config, &config));
        }
        self.state.set_device(device);
        (self.config, self.me, self.name_key) = (config, me, name_key);
        Ok(true)
    }
}

/// The fingerprint of the member who signed a configuration.
pub(crate) fn signer_fingerprint(config: &Config) -> Result<[u8; FINGERPRINT_LEN], Error> {
    let signer = config.members.iter().find(|m| m.id() == config.signer);
    let signer = signer.ok_or(FormatError::NotAMember)?;
    Ok(fingerprint_bytes(&signer.kem_public, &signer.verifying_key))
}

/// All configurations whose content fits their names; others are not ours.
/// If there are none, says whether one is of another version of the program.
pub(crate) fn configs<D: Disk>(store: &Store<D>) -> Result<Vec<Config>, Error> {
    let found = store.configs().map_err(|e| match e.kind() {
        ErrorKind::NotFound => Error::NoStorage,
        _ => Error::Io(e),
    })?;
    let (mut configs, mut other) = (Vec::new(), None);
    for name in found.items {
        let bytes = match store.read_config(&name) {
            // Deleted meanwhile, or a planted giant.
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::FileTooLarge) => continue,
            bytes => bytes?,
        };
        match Config::decode(&bytes) {
            Ok(config) if ConfigName::new(config.seq, &config.hash()) == name => {
                configs.push(config);
            }
            Err(e @ (FormatError::UnknownSuite(_) | FormatError::UnknownVersion(_))) => {
                other = Some(e);
            }
            _ => {}
        }
    }
    if configs.is_empty() {
        return Err(other.map_or(Error::NoStorage, Error::OtherVersion));
    }
    Ok(configs)
}

/// Goes back through the history. Each version names the hash of the one
/// before, so nobody can add anything to it.
///
/// Also says whether it got back to the first version.
fn former_members(current: &Config, available: &[Config]) -> (BTreeMap<[u8; 32], Former>, bool) {
    let by_hash: BTreeMap<_, _> = available.iter().map(|c| (c.hash(), c)).collect();
    let mut former = BTreeMap::new();
    let mut config = current;
    while let Some(previous) = config.prev_hash.and_then(|h| by_hash.get(&h)) {
        let removed_by = config.hash();
        for member in &previous.members {
            // The latest membership counts, if there were several.
            former.entry(member.id()).or_insert_with(|| Former {
                key: member.verifying_key.clone(),
                last_epoch: previous.epoch,
                removed_by,
            });
        }
        config = previous;
    }
    (former, config.prev_hash.is_none())
}

fn members_notice(before: &Config, after: &Config) -> Option<Notice> {
    let missing_in = |a: &Config, b: &Config| -> Vec<_> {
        let ids = b.members.iter().map(Member::id);
        ids.filter(|id| a.members.iter().all(|m| m.id() != *id))
            .collect()
    };
    let (added, removed) = (missing_in(before, after), missing_in(after, before));
    let by = after.signer;
    let is_same = added.is_empty() && removed.is_empty();
    (!is_same).then_some(Notice::Members { added, removed, by })
}

/// If this person has new keys, the configuration this device remembers does
/// not know them. Goes on to the first version that does; every step is signed
/// by a member of the version before.
fn catch_up<L: Disk>(
    state: &mut State<L>,
    mut config: Config,
    available: &[Config],
    identity: &Identity,
) -> Result<(Config, Vec<Notice>), Error> {
    let id = identity.id();
    let has_me = |config: &Config| config.members.iter().any(|m| m.id() == id);
    let mut notices = Vec::new();
    if has_me(&config) {
        return Ok((config, notices));
    }
    let Ok(Update::Advance(versions)) = find_update(state.device(), &config, available) else {
        return Err(Error::WrongKey);
    };
    let mut device = state.device().clone();
    for next in versions {
        device = advance(&device, &config, &next)?;
        notices.extend(members_notice(&config, &next));
        config = next;
        if has_me(&config) {
            state.set_device(device);
            return Ok((config, notices));
        }
    }
    Err(Error::WrongKey)
}

/// Verified versions after `current`, in all branches.
fn successors(device: &DeviceState, current: &Config, available: &[Config]) -> Vec<Config> {
    match find_update(device, current, available) {
        Ok(Update::Advance(versions)) => versions,
        Ok(Update::Fork(fork)) => {
            let branches = fork.branches.into_iter();
            branches.flat_map(|branch| branch.configs).collect()
        }
        Ok(Update::UpToDate) | Err(_) => Vec::new(),
    }
}

/// Everything that decides whether a key opens the identity in a slot. The root
/// does not belong here: it changes with every epoch.
///
/// Cheap ones come first, so that a few expensive slots do not use up the limit.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Attempt<'a> {
    cost: u64,
    /// Memory, passes, lanes and salt of a password.
    params: Option<(u32, u32, u32, [u8; 16])>,
    wrapped: &'a [u8],
}

/// Finds whose key it is. Versions share slots, so each is tried only once: a
/// password takes about a second.
fn unlock<'a>(configs: impl IntoIterator<Item = &'a Config>, key: &Key) -> Result<Identity, Error> {
    if let Key::Identity(identity) = key {
        return Ok(Identity::from_seed(&identity.seed()));
    }
    let mut attempts: BTreeMap<Attempt, &Slot> = BTreeMap::new();
    for config in configs {
        for slot in config.members.iter().flat_map(|m| &m.slots) {
            let (params, wrapped) = match (key, slot) {
                (
                    Key::Password { .. },
                    Slot::Password {
                        params, wrapped, ..
                    },
                ) => (Some(params), wrapped),
                (Key::Recovery(_), Slot::Recovery { wrapped, .. })
                | (Key::Keyfile(_), Slot::Keyfile { wrapped, .. }) => (None, wrapped),
                _ => continue,
            };
            let attempt = Attempt {
                cost: params.map_or(0, |p| u64::from(p.m_kib) * u64::from(p.t)),
                params: params.map(|p| (p.m_kib, p.t, p.p, p.salt)),
                wrapped,
            };
            attempts.insert(attempt, slot);
        }
    }
    let (mut needed_kib, mut spent) = (None, 0);
    for (attempt, slot) in attempts {
        let identity = match key {
            Key::Password {
                password,
                keyfile,
                max_memory_kib,
                max_attempts,
            } => {
                let m_kib = attempt.params.map_or(0, |p| p.0);
                if m_kib > *max_memory_kib {
                    needed_kib = needed_kib.max(Some(m_kib));
                    continue;
                }
                spent += attempt.cost;
                let one = u64::from(Argon2Params::MIN_T) * u64::from(*max_memory_kib);
                if spent > one.saturating_mul((*max_attempts).into()) {
                    return Err(Error::TooManySlots);
                }
                password_slot_identity(password, *keyfile, slot)
            }
            Key::Recovery(key) => recovery_slot_identity(key, slot),
            Key::Keyfile(file) => keyfile_slot_identity(file, slot),
            Key::Identity(_) => unreachable!("returned above"),
        };
        if let Ok(identity) = identity {
            return Ok(identity);
        }
    }
    Err(match needed_kib {
        Some(needed_kib) => Error::TooMuchMemory { needed_kib },
        None => Error::WrongKey,
    })
}

/// The root in any slot of a member is sealed to their identity.
pub(crate) fn payload(config: &Config, identity: Identity) -> Result<SlotPayload, FormatError> {
    let id = identity.id();
    let member = config.members.iter().find(|m| m.id() == id);
    let slots = &member.ok_or(FormatError::NotAMember)?.slots;
    let slot = slots.first().ok_or(FormatError::Malformed)?;
    with_root(identity, slot)
}

#[cfg(test)]
mod tests {
    use clatra_core::{
        config::{add_member, replace_slots, rotate},
        slots::{fingerprint, seal_password_slot, seal_recipient_slot},
    };
    use clatra_storage::testing::{Fault, TestDisk};

    use super::*;
    use crate::{
        state,
        testing::{Test, World, put_file},
    };

    fn publish(disk: &TestDisk, config: &Config) {
        let name = ConfigName::new(config.seq, &config.hash());
        Store::new(disk)
            .put_config(&name, &config.encode())
            .unwrap();
    }

    fn member(identity: &Identity, root: &Secret<32>) -> Member {
        let vk = identity.signing.verifying_key();
        Member::recipient(vk, identity.kem.public_key(), root)
    }

    fn device<'a>(
        world: &'a World,
        local: &'a TestDisk,
        identity: &Identity,
    ) -> Result<Test<'a>, Error> {
        let mut offers =
            Storage::<_, &TestDisk>::offers(&world.disk, &Key::Identity(identity), None)?;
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
            seal_password_slot("secret", None, params, me).map(|slot| vec![slot])
        };
        let s = Storage::create(&disk, &local, false, slots).unwrap();
        let id = s.config().vault_id;
        drop(s);
        let open = |password, max_memory_kib| {
            let key = Key::Password {
                password,
                keyfile: None,
                max_memory_kib,
                max_attempts: USUAL_ATTEMPTS,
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
        let offers = Storage::<_, &TestDisk>::offers(&world.disk, &Key::Identity(&key), None);
        assert!(matches!(offers.err(), Some(Error::NoStorage)));
        let s = world.create();
        let config = s.config().clone();
        assert!(matches!(
            world.try_open().err(),
            Some(Error::State(state::Error::InUse))
        ));
        drop(s);
        let again = Storage::create(&world.disk, &world.local, false, |_| Ok(vec![]));
        assert!(matches!(again.err(), Some(Error::StorageExists)));
        let offers = Storage::<_, &TestDisk>::offers(&world.disk, &Key::Identity(&key), None);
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
        assert!(matches!(result, Some(Error::ConfigDamaged)));
        publish(&world.disk, &config);
        let other = Storage::open(&world.disk, &world.local, &world.id(), &Key::Identity(&key));
        assert!(matches!(other.err(), Some(Error::WrongKey)));
        let unknown = Storage::open(
            &world.disk,
            &TestDisk::new(),
            &world.id(),
            &Key::Identity(&key),
        )
        .map(drop);
        assert!(matches!(unknown, Err(Error::State(state::Error::Missing))));
    }

    /// Suite 1 is what storages got by default before.
    #[test]
    fn a_storage_of_another_version_is_said_to_be_one() {
        let world = World::new();
        drop(world.create());
        let store = Store::new(&world.disk);
        let name = store.configs().unwrap().items.remove(0);
        let good = store.read_config(&name).unwrap();
        let key = world.identity();
        let offers = || Storage::<_, &TestDisk>::offers(&world.disk, &Key::Identity(&key), None);
        // The version is after the start of the array, the suite after the
        // id that follows it.
        assert_eq!((good[1], good[19]), (1, 2));
        let changed = |at: usize, value| {
            let mut bytes = good.clone();
            bytes[at] = value;
            bytes
        };
        for (bytes, what) in [
            (changed(19, 1), "unknown algorithm suite 1"),
            (changed(1, 2), "unknown format version 2"),
        ] {
            store.put_config(&name, &bytes).unwrap();
            let said = format!("this storage was made by another version of Clatra ({what})");
            assert_eq!(world.try_open().err().unwrap().to_string(), said);
            assert_eq!(offers().err().unwrap().to_string(), said);
        }
        // One that can be read wins over one beside it.
        store.put_config(&name, &good).unwrap();
        let beside = ConfigName::new(1, &[7; 32]);
        store.put_config(&beside, &changed(19, 1)).unwrap();
        world.open();
        assert_eq!(offers().unwrap().len(), 1);
    }

    #[test]
    fn new_device_compares_the_fingerprint_of_another_signer() {
        let world = World::new();
        let s = world.create();
        let (alice, bob) = (world.identity(), Identity::generate());
        let offers =
            Storage::<_, &TestDisk>::offers(&world.disk, &Key::Identity(&alice), None).unwrap();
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
        let offers =
            Storage::<_, &TestDisk>::offers(&world.disk, &Key::Identity(&bob), None).unwrap();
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
            storage.take_notices();
            storage.refresh().unwrap();
            let notices = storage.take_notices();
            assert!(
                // The first device also missed the additions.
                matches!(
                    notices.last(),
                    Some(Notice::Members { added, removed, .. })
                        if added.is_empty() && removed[..] == [bob.id()]
                ),
                "{notices:?}"
            );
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
        // Reported once, but remembered.
        s.refresh().unwrap();
        assert!(s.take_notices().is_empty() && s.is_behind());
        publish(&world.disk, &next);
        s.refresh().unwrap();
        assert_eq!(s.config.seq, 1);
        assert!(!s.is_behind());

        // Two steps ahead, with a hole.
        let third = add_member(&next, &s.me, member(&Identity::generate(), &s.me.root)).unwrap();
        let fourth = add_member(&third, &s.me, member(&Identity::generate(), &s.me.root)).unwrap();
        publish(&world.disk, &fourth);
        s.refresh().unwrap();
        assert!(matches!(
            s.take_notices()[..],
            [Notice::Members { .. }, Notice::MissingHistory]
        ));
        // The gap is filled, but the next one is damaged.
        let mut bad = fourth.clone();
        bad.mac[0] ^= 1;
        publish(&world.disk, &bad);
        publish(&world.disk, &third);
        s.refresh().unwrap();
        assert!(matches!(
            s.take_notices()[..],
            [Notice::Members { .. }, Notice::BadConfig { seq: 3 }]
        ));
        assert_eq!((s.config.seq, s.is_behind()), (2, true));
        publish(&world.disk, &fourth);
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
            sealed_len: crate::write::sealed_len(),
            len: 24 + 4 + 16,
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
                    Ok(vec![seal_recipient_slot(&pk, &me.root)])
                };
                let made = Storage::create(&world.disk, &world.local, false, slots).is_ok();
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

    fn params(salt: u8) -> Argon2Params {
        Argon2Params {
            m_kib: Argon2Params::MIN_M_KIB,
            t: Argon2Params::MIN_T,
            p: 4,
            salt: [salt; 16],
        }
    }

    fn password(password: &str) -> Key<'_> {
        Key::Password {
            password,
            keyfile: None,
            max_memory_kib: Argon2Params::MIN_M_KIB,
            max_attempts: USUAL_ATTEMPTS,
        }
    }

    fn with_password<'a>(disk: &'a TestDisk, local: &'a TestDisk) -> Test<'a> {
        let slots = |me: &SlotPayload| {
            seal_password_slot("secret", None, params(1), me).map(|slot| vec![slot])
        };
        Storage::create(disk, local, false, slots).unwrap()
    }

    #[test]
    fn copied_slots_do_not_hide_the_real_one() {
        let (disk, local) = (TestDisk::new(), TestDisk::new());
        let s = with_password(&disk, &local);
        let mallory = World::new();
        let fake = mallory.create();
        let real = s.config.members[0].slots[0].clone();
        let mut other_salt = real.clone();
        let mut other_root = real.clone();
        if let Slot::Password { params, .. } = &mut other_salt {
            params.salt[0] ^= 1;
        }
        if let (Slot::Password { root, .. }, Slot::Recipient { root: fake }) =
            (&mut other_root, &fake.config.members[0].slots[0])
        {
            *root = fake.clone();
        }
        let next = replace_slots(&fake.config, &fake.me, vec![other_salt, other_root]).unwrap();
        publish(&disk, &next);
        let offers = Storage::<_, &TestDisk>::offers(&disk, &password("secret"), None).unwrap();
        assert_eq!(offers.len(), 1);
        assert_eq!(*offers[0].storage_id(), s.config.vault_id);
    }

    #[test]
    fn work_before_anything_is_verified_is_limited() {
        let (disk, local) = (TestDisk::new(), TestDisk::new());
        let s = with_password(&disk, &local);
        let Slot::Password { wrapped, root, .. } = s.config.members[0].slots[0].clone() else {
            panic!("a password slot was asked for")
        };
        let copy = |salt, t| Slot::Password {
            params: Argon2Params {
                t,
                // Tried before the real one if they cost the same.
                p: 1,
                ..params(salt)
            },
            wrapped: wrapped.clone(),
            root: root.clone(),
        };
        let limited = |password, max_attempts| Key::Password {
            password,
            keyfile: None,
            max_memory_kib: Argon2Params::MIN_M_KIB,
            max_attempts,
        };
        let offers =
            |max| Storage::<_, &TestDisk>::offers(&disk, &limited("secret", max), None).map(drop);
        // Expensive ones come last, though the configuration is newer.
        let slots = (2..9).map(|salt| copy(salt, Argon2Params::MAX_T)).collect();
        let next = replace_slots(&s.config, &s.me, slots).unwrap();
        publish(&disk, &next);
        offers(2).unwrap();
        let wrong = Storage::<_, &TestDisk>::offers(&disk, &limited("other", 2), None);
        assert!(matches!(wrong.err(), Some(Error::TooManySlots)));
        // As cheap as the real one; with more time it is found.
        let slots = (2..6).map(|salt| copy(salt, Argon2Params::MIN_T)).collect();
        publish(&disk, &replace_slots(&next, &s.me, slots).unwrap());
        assert!(matches!(offers(2).err(), Some(Error::TooManySlots)));
        offers(5).unwrap();

        // Also on a device that knows the storage.
        let id = s.config.vault_id;
        drop(s);
        let open = |key| Storage::open(&disk, &local, &id, &key).map(drop);
        assert!(matches!(
            open(limited("other", 2)),
            Err(Error::TooManySlots)
        ));
        open(limited("secret", 2)).unwrap();
    }

    #[test]
    fn new_password_opens_a_device_that_is_behind() {
        let (disk, local, second) = (TestDisk::new(), TestDisk::new(), TestDisk::new());
        let mut s = with_password(&disk, &local);
        let id = s.config.vault_id;
        let offer = Storage::<_, &TestDisk>::offers(&disk, &password("secret"), None)
            .unwrap()
            .remove(0);
        drop(Storage::accept_offer(&disk, &second, offer).unwrap());
        let slot = seal_password_slot("changed", None, params(2), &s.me).unwrap();
        publish(&disk, &replace_slots(&s.config, &s.me, vec![slot]).unwrap());
        s.refresh().unwrap();

        let wrong = Storage::open(&disk, &second, &id, &password("other"));
        assert!(matches!(wrong.err(), Some(Error::WrongKey)));
        let opened = Storage::open(&disk, &second, &id, &password("changed")).unwrap();
        assert_eq!(opened.config.seq, 1);
        // Also if somebody else's slot needs too much memory.
        drop(opened);
        let mut state = State::open(&second, &id).unwrap();
        let mut large = params(3);
        large.m_kib *= 2;
        let slot = seal_password_slot("large", None, large, &s.me).unwrap();
        let third = replace_slots(&s.config, &s.me, vec![slot]).unwrap();
        publish(&disk, &third);
        state.set_device(DeviceState::of(&third));
        state.save().unwrap();
        drop(state);
        let known = Storage::open(&disk, &second, &id, &password("again"));
        assert!(matches!(known.err(), Some(Error::TooMuchMemory { .. })));
        let me = payload(&third, Identity::from_seed(&s.me.identity.seed())).unwrap();
        let slot = seal_password_slot("again", None, params(4), &me).unwrap();
        publish(&disk, &replace_slots(&third, &me, vec![slot]).unwrap());
        let opened = Storage::open(&disk, &second, &id, &password("again")).unwrap();
        assert_eq!(opened.config.seq, 3);

        // Once it has caught up, the old one is of no use.
        drop(opened);
        let old = Storage::open(&disk, &second, &id, &password("secret"));
        assert!(matches!(old.err(), Some(Error::WrongKey)));
    }
}
