//! What a device remembers about a storage, outside the synced folder.
//!
//! Without it an old version cannot be told from a current one. So a state that
//! is lost or damaged is an error, and only a human may decide to start anew.

use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fmt,
    io::{self, ErrorKind},
};

use clatra_core::{
    config::DeviceState,
    entry::{EntryFile, EntryMeta},
    memory::{Alarm, EntryMemory, Known},
};
use clatra_storage::{
    Log,
    disk::{Disk, Lock},
};
use data_encoding::{BASE64URL_NOPAD, HEXLOWER};

const LOG: &str = "state.log";
const LOCK: &str = "lock";

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// This device has no state for the storage: it was never opened here, or
    /// the state was lost. Then old files can no longer be noticed. Ask a human
    /// before [`State::create`].
    Missing,
    /// There is a state already; it must not be replaced by an empty one.
    Exists,
    /// Another program on this device uses the storage.
    InUse,
    /// As [`Error::Missing`], but what is left of the state is still there.
    Damaged,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => e.fmt(f),
            Error::Missing => f.write_str("this device does not know the storage"),
            Error::Exists => f.write_str("this device already knows the storage"),
            Error::InUse => f.write_str("another program is using the storage"),
            Error::Damaged => f.write_str("the local data about the storage is damaged"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Error {
        Error::Io(e)
    }
}

/// The state of one storage, locked against other programs.
///
/// Changes are only in memory until [`State::save`]. Save before showing the
/// result of an operation to the user: what is lost in a crash before that
/// cannot be noticed when it is rolled back.
#[derive(Debug)]
pub struct State<L> {
    log: Log<L>,
    device: DeviceState,
    is_device_changed: bool,
    /// Hashes of the configurations this device has made, and marks, see
    /// [`mark`]; and those of them that are not saved yet.
    published: BTreeSet<[u8; 32]>,
    new_published: BTreeSet<[u8; 32]>,
    memory: EntryMemory,
    /// The memory to go back to, see [`State::begin_trial`].
    before_trial: Option<EntryMemory>,
    was_cut: bool,
    /// See [`State::hold`].
    is_held: bool,
    _lock: Lock,
}

impl<L: Disk> State<L> {
    /// The directory of a storage on the local disk, also for its journals.
    pub fn dir(storage_id: &[u8; 16]) -> String {
        HEXLOWER.encode(storage_id)
    }

    /// Starts the state of a storage that is new on this device.
    pub fn create(disk: L, device: DeviceState) -> Result<State<L>, Error> {
        let dir = State::<L>::dir(&device.vault_id);
        match disk.create_dir(&dir) {
            Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e.into()),
            _ => disk.sync_dir("")?,
        }
        let lock = lock(&disk, &dir)?;
        match disk.len(&format!("{dir}/{LOG}")) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
            Ok(_) => return Err(Error::Exists),
        }
        let memory = EntryMemory::default();
        let whole = encode(Some(&device), &BTreeSet::new(), &memory.encode());
        Ok(State {
            log: Log::create(disk, &dir, LOG, &whole)?,
            device,
            is_device_changed: false,
            published: BTreeSet::new(),
            new_published: BTreeSet::new(),
            memory,
            before_trial: None,
            is_held: false,
            was_cut: false,
            _lock: lock,
        })
    }

    pub fn open(disk: L, storage_id: &[u8; 16]) -> Result<State<L>, Error> {
        let missing = |e: Error| match e {
            Error::Io(e) if e.kind() == ErrorKind::NotFound => Error::Missing,
            e => e,
        };
        let dir = State::<L>::dir(storage_id);
        let lock = lock(&disk, &dir).map_err(missing)?;
        let (log, records) = Log::open(disk, &dir, LOG).map_err(|e| match e {
            clatra_storage::Error::Io(e) => missing(Error::Io(e)),
            _ => Error::Damaged,
        })?;
        let mut device = None;
        let mut published = BTreeSet::new();
        let mut changes = Vec::new();
        for record in records.iter() {
            let (new, hashes, change) = decode(record).ok_or(Error::Damaged)?;
            published.extend(hashes.iter().copied());
            device = new.or(device);
            if !change.is_empty() {
                changes.push(change);
            }
        }
        let device = device.filter(|d| d.vault_id == *storage_id);
        Ok(State {
            log,
            device: device.ok_or(Error::Damaged)?,
            is_device_changed: false,
            published,
            new_published: BTreeSet::new(),
            memory: EntryMemory::restore(changes).map_err(|_| Error::Damaged)?,
            before_trial: None,
            is_held: false,
            was_cut: records.is_cut,
            _lock: lock,
        })
    }

    /// Puts a damaged state aside, so that this device can start anew as if it
    /// did not know the storage. Returns the path of the old one. Only after a
    /// human has agreed: rollbacks to anything older will not be noticed.
    ///
    /// Journals stay and are finished as usual.
    pub fn set_aside(disk: L, storage_id: &[u8; 16]) -> Result<String, Error>
    where
        L: Clone,
    {
        match State::open(disk.clone(), storage_id) {
            Err(Error::Damaged) => {}
            Err(e) => return Err(e),
            Ok(_) => return Err(Error::Exists),
        }
        let dir = State::<L>::dir(storage_id);
        let _lock = lock(&disk, &dir)?;
        let names = disk.list(&dir)?;
        let is_free = |path: &String| names.iter().all(|(name, _)| name != path);
        let name = (1..).map(|n| format!("{LOG}.damaged-{n}")).find(is_free);
        let path = format!("{dir}/{}", name.expect("the list is finite"));
        disk.rename(&format!("{dir}/{LOG}"), &path)?;
        disk.sync_dir(&dir)?;
        Ok(path)
    }

    /// The last change was not written completely. That is usual after a crash;
    /// otherwise it means damage, and the newest sightings may be forgotten.
    pub fn was_cut(&self) -> bool {
        self.was_cut
    }

    pub fn device(&self) -> &DeviceState {
        &self.device
    }

    /// The state has to be of the same storage.
    pub fn set_device(&mut self, device: DeviceState) {
        assert_eq!(device.vault_id, self.device.vault_id, "another storage");
        self.is_device_changed |= device != self.device;
        self.device = device;
    }

    pub fn memory(&self) -> &EntryMemory {
        &self.memory
    }

    /// See [`EntryMemory::observe`].
    pub fn observe(&mut self, entry: &EntryFile, meta: &EntryMeta) -> Result<(), Alarm> {
        self.memory.observe(entry, meta)?;
        self.end_ignoring(entry);
        Ok(())
    }

    /// See [`EntryMemory::accept`].
    pub fn accept(&mut self, entry: &EntryFile, meta: &EntryMeta) {
        self.memory.accept(entry, meta);
        self.end_ignoring(entry);
    }

    /// See [`EntryMemory::removed`].
    pub fn removed(&mut self, file_id: &[u8; 16]) {
        self.memory.removed(file_id);
    }

    /// From now until [`State::end_trial`] nothing is saved, and what is
    /// remembered meanwhile is forgotten then. For looking at entries the way
    /// a listing does, with one entry judged by those seen before it, when
    /// only looking was asked for.
    pub(crate) fn begin_trial(&mut self) {
        self.before_trial.get_or_insert_with(|| self.memory.clone());
    }

    pub(crate) fn end_trial(&mut self) {
        if let Some(memory) = self.before_trial.take() {
            self.memory = memory;
        }
    }

    /// Writes down what has changed; nothing if nothing has. After an error the
    /// changes are kept for the next attempt.
    pub fn save(&mut self) -> Result<(), Error> {
        if self.before_trial.is_some() {
            return Ok(());
        }
        let changes = self.memory.changes();
        if changes.is_none() && !self.is_device_changed && self.new_published.is_empty() {
            return Ok(());
        }
        let device = self.is_device_changed.then_some(&self.device);
        let change = encode(device, &self.new_published, &changes.unwrap_or_default());
        let whole = || encode(Some(&self.device), &self.published, &self.memory.encode());
        self.log.add(&change, whole)?;
        self.memory.mark_saved();
        self.is_device_changed = false;
        self.new_published.clear();
        Ok(())
    }

    /// From now on [`State::save_soon`] waits for the next [`State::save`].
    /// For many changes in a row whose result is shown only at the end.
    pub fn hold(&mut self) {
        self.is_held = true;
    }

    /// Saves unless saving is held. Only for what may be lost in a crash
    /// without an alarm afterwards: entries whose versions were reserved.
    pub fn save_soon(&mut self) -> Result<(), Error> {
        match self.is_held {
            true => Ok(()),
            false => self.save(),
        }
    }

    /// Remembers that this device has made this configuration.
    pub fn add_published(&mut self, config_hash: [u8; 32]) {
        if self.published.insert(config_hash) {
            self.new_published.insert(config_hash);
        }
    }

    pub fn has_published(&self, config_hash: &[u8; 32]) -> bool {
        self.published.contains(config_hash)
    }

    /// Remembers that somebody was a member. The folder can stop showing
    /// the version of the configuration that says so.
    pub fn add_member(&mut self, member_id: &[u8; 32]) {
        self.add_published(mark(MEMBER, member_id));
    }

    pub fn has_member(&self, member_id: &[u8; 32]) -> bool {
        self.published.contains(&mark(MEMBER, member_id))
    }

    /// Remembers that a human has decided to ignore this. That is only for
    /// telling it: whether an entry is used never depends on it.
    pub(crate) fn ignore(&mut self, what: &Ignorable) {
        for subject in &what.subjects {
            let round = self.round(subject);
            self.add_published(ignoring(subject, round));
            self.add_published(ignored(subject, round, what));
        }
    }

    /// The human wants to be told again. That goes for every version ignored
    /// at the same place.
    pub(crate) fn stop_ignoring(&mut self, what: &Ignorable) {
        for subject in &what.subjects {
            self.add_published(over(subject, self.round(subject)));
        }
    }

    pub(crate) fn is_ignored(&self, what: &Ignorable) -> bool {
        what.subjects.iter().all(|subject| {
            let mark = ignored(subject, self.round(subject), what);
            self.published.contains(&mark)
        })
    }

    /// Call when this entry is in order: whatever was ignored at its place or
    /// of its file would be news again.
    fn end_ignoring(&mut self, entry: &EntryFile) {
        for subject in [
            Subject::place_of(entry),
            Subject::file(&entry.header.file_id),
        ] {
            // Most often nothing was ever ignored.
            if self.published.contains(&ignoring(&subject, 0)) {
                let round = self.round(&subject);
                if self.published.contains(&ignoring(&subject, round)) {
                    self.add_published(over(&subject, round));
                }
            }
        }
    }

    /// Marks are never taken away, so each time that something is ignored has
    /// marks of its own, and one for its end: this is the first that has not
    /// ended.
    fn round(&self, subject: &Subject) -> u64 {
        let mut rounds = 0..;
        let is_open = |round: &u64| !self.published.contains(&over(subject, *round));
        rounds.find(is_open).expect("the marks are finite")
    }

    /// Call for every signed entry before its header is stored: after a crash
    /// its version will not be used for something else.
    pub fn reserve(&mut self, entry: &EntryFile) -> Result<(), Error> {
        self.reserve_soon(entry);
        self.save()
    }

    /// The same for many entries: call [`State::save`] after the last one and
    /// before any header is stored.
    pub fn reserve_soon(&mut self, entry: &EntryFile) {
        self.memory.reserve(entry);
    }
}

/// Something that a human can decide to ignore: one version of an entry.
#[derive(Clone, Debug)]
pub(crate) struct Ignorable {
    /// What has to be seen in order for it to end; one of them is enough.
    subjects: Vec<Subject>,
    /// Of the header file.
    pub hash: [u8; 32],
    /// What the human was told about it. With another reason it is something
    /// else to decide.
    reason: &'static str,
}

impl Ignorable {
    /// An entry under this name on the disk that is refused. With `file_id`
    /// because the newer entry of this file is gone from another place.
    pub fn refused(
        dir_id: &[u8; 16],
        disk_name: &str,
        file_id: Option<&[u8; 16]>,
        hash: [u8; 32],
        reason: &'static str,
    ) -> Ignorable {
        let place = Subject::place(dir_id, &Sha256::digest(disk_name).into());
        let file = file_id.map(Subject::file);
        Ignorable {
            subjects: [Some(place), file].into_iter().flatten().collect(),
            hash,
            reason,
        }
    }

    /// The entry of a file that is not there any more.
    pub fn gone(known: &Known) -> Ignorable {
        Ignorable {
            subjects: vec![Subject::file(&known.file_id)],
            hash: known.hash,
            reason: "gone",
        }
    }
}

/// A place in the storage, or a file wherever it is.
#[derive(Clone, Debug)]
struct Subject([u8; 32]);

impl Subject {
    /// By the hash of the name on the disk, which is there also if the entry
    /// cannot be read.
    fn place(dir_id: &[u8; 16], name_hash: &[u8; 32]) -> Subject {
        Subject(mark("a place", &[&dir_id[..], name_hash].concat()))
    }

    fn place_of(entry: &EntryFile) -> Subject {
        let h = &entry.header;
        // See `shorten`.
        let short = |_: &String| Sha256::digest(BASE64URL_NOPAD.encode(&h.enc_name_hash)).into();
        let name_hash = entry.long_name.as_ref().map_or(h.enc_name_hash, short);
        Subject::place(&h.parent_dir_id, &name_hash)
    }

    fn file(file_id: &[u8; 16]) -> Subject {
        Subject(mark("a file", file_id))
    }
}

fn ignoring(subject: &Subject, round: u64) -> [u8; 32] {
    mark(
        "something ignored",
        &[&subject.0[..], &round.to_be_bytes()].concat(),
    )
}

fn ignored(subject: &Subject, round: u64, what: &Ignorable) -> [u8; 32] {
    let reason = what.reason.as_bytes();
    mark(
        "a version ignored",
        &[&subject.0[..], &round.to_be_bytes(), &what.hash, reason].concat(),
    )
}

fn over(subject: &Subject, round: u64) -> [u8; 32] {
    mark(
        "ignoring over",
        &[&subject.0[..], &round.to_be_bytes()].concat(),
    )
}

const MEMBER: &str = "a member seen";

/// What this device remembers about a member or an entry, as a hash that is
/// kept among those of the configurations made here: a hash of something else
/// than a configuration never equals one of those, and the records stay as
/// they were.
fn mark(what: &str, of: &[u8]) -> [u8; 32] {
    let hash = Sha256::new()
        .chain_update("clatra local state: ")
        .chain_update(what)
        .chain_update(of);
    hash.finalize().into()
}

fn lock(disk: &impl Disk, dir: &str) -> Result<Lock, Error> {
    disk.lock(&format!("{dir}/{LOCK}"))
        .map_err(|e| match e.kind() {
            ErrorKind::WouldBlock => Error::InUse,
            _ => Error::Io(e),
        })
}

/// One record: the length of the device state, the state, the number of
/// configurations made here, their hashes, changes of the memory. Every part
/// can be empty.
fn encode(device: Option<&DeviceState>, published: &BTreeSet<[u8; 32]>, memory: &[u8]) -> Vec<u8> {
    let device = device.map(DeviceState::encode).unwrap_or_default();
    let len = u32::try_from(device.len()).expect("a few hashes");
    let count = u32::try_from(published.len()).expect("each takes a signature");
    let mut record = [&len.to_be_bytes(), &device[..], &count.to_be_bytes()].concat();
    record.extend(published.iter().flatten());
    record.extend(memory);
    record
}

type Parts<'a> = (Option<DeviceState>, &'a [[u8; 32]], &'a [u8]);

fn decode(record: &[u8]) -> Option<Parts<'_>> {
    let (len, rest) = record.split_first_chunk()?;
    let (device, rest) = rest.split_at_checked(u32::from_be_bytes(*len) as usize)?;
    let (count, rest) = rest.split_first_chunk()?;
    let len = (u32::from_be_bytes(*count) as usize).checked_mul(32)?;
    let (hashes, memory) = rest.split_at_checked(len)?;
    let device = match device {
        [] => None,
        bytes => Some(DeviceState::decode(bytes).ok()?),
    };
    Some((device, hashes.as_chunks().0, memory))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clatra_core::{
        entry::EntryKind,
        header::{FileHeader, SIGNATURE_LEN, merkle_root},
        types::Suite,
    };
    use clatra_storage::{
        disk::RealDisk,
        testing::{Fault, TempDir, TestDisk},
    };

    const ID: [u8; 16] = [5; 16];
    const FILE: EntryMeta = EntryMeta::File {
        size: 0,
        mtime_ms: 0,
    };

    fn device(seq: u64) -> DeviceState {
        DeviceState {
            vault_id: ID,
            epoch: 0,
            seq,
            config_hash: [seq as u8; 32],
            rejected: Default::default(),
        }
    }

    fn entry(file_id: u8, version: u64) -> EntryFile {
        EntryFile {
            header: FileHeader {
                suite: Suite::Aes256Gcm,
                kind: EntryKind::File,
                epoch: 0,
                file_id: [file_id; 16],
                parent_dir_id: [1; 16],
                enc_name_hash: [file_id; 32],
                version,
                plain_len: 0,
                key_writes: 1,
                meta_enc: vec![0; 44],
                wrapped_file_key: vec![0; 60],
                merkle_root: merkle_root(&[]),
                signer: [0; 32],
            },
            signature: vec![0; SIGNATURE_LEN],
            long_name: None,
            leaves: vec![],
        }
    }

    fn version(state: &State<&TestDisk>, file_id: u8) -> u64 {
        let memory = state.memory();
        memory.used_version(&[file_id; 16], &[1; 16], &[file_id; 32])
    }

    #[test]
    fn state_survives_reopening() {
        let disk = TestDisk::new();
        let mut state = State::create(&disk, device(0)).unwrap();
        state.observe(&entry(1, 3), &FILE).unwrap();
        state.save().unwrap();
        state.set_device(device(1));
        state.save().unwrap();
        state.reserve(&entry(1, 7)).unwrap();
        // Not saved.
        state.observe(&entry(2, 1), &FILE).unwrap();
        drop(state);
        disk.restart(0);

        let mut state = State::open(&disk, &ID).unwrap();
        assert!(!state.was_cut());
        assert_eq!(*state.device(), device(1));
        assert_eq!((version(&state, 1), version(&state, 2)), (7, 0));
        let old = state.observe(&entry(1, 2), &FILE);
        assert_eq!(old, Err(Alarm::Rollback));
    }

    #[test]
    fn saving_nothing_writes_nothing() {
        let disk = TestDisk::new();
        let mut state = State::create(&disk, device(0)).unwrap();
        state.observe(&entry(1, 3), &FILE).unwrap();
        state.set_device(device(1));
        state.save().unwrap();
        disk.fail_after(0, Fault::PowerLoss);
        state.set_device(device(1));
        state.observe(&entry(1, 3), &FILE).unwrap();
        state.save().unwrap();
    }

    #[test]
    fn lost_state_is_not_a_new_one() {
        let disk = TestDisk::new();
        assert!(matches!(State::open(&disk, &ID), Err(Error::Missing)));
        drop(State::create(&disk, device(0)).unwrap());
        assert!(matches!(
            State::create(&disk, device(0)),
            Err(Error::Exists)
        ));
        assert!(matches!(State::open(&disk, &[6; 16]), Err(Error::Missing)));

        let path = format!("{}/{LOG}", State::<&TestDisk>::dir(&ID));
        let good = disk.read(&path, 1 << 20).unwrap();
        disk.write_at(&path, good.len() as u64 / 2, b"damage")
            .unwrap();
        assert!(matches!(State::open(&disk, &ID), Err(Error::Damaged)));
        assert!(matches!(
            State::create(&disk, device(0)),
            Err(Error::Exists)
        ));
        disk.set_len(&path, 0).unwrap();
        assert!(matches!(State::open(&disk, &ID), Err(Error::Damaged)));
        disk.remove_file(&path).unwrap();
        assert!(matches!(State::open(&disk, &ID), Err(Error::Missing)));
        State::create(&disk, device(0)).unwrap();

        // The state of another storage, put here by mistake.
        let mut other = device(0);
        other.vault_id = [6; 16];
        drop(State::create(&disk, other).unwrap());
        let from = format!("{}/{LOG}", State::<&TestDisk>::dir(&[6; 16]));
        disk.rename(&from, &path).unwrap();
        assert!(matches!(State::open(&disk, &ID), Err(Error::Damaged)));
    }

    #[test]
    fn read_error_is_not_a_missing_state() {
        let disk = TestDisk::new();
        drop(State::create(&disk, device(0)).unwrap());
        let mut failed = 0;
        for step in 0.. {
            disk.fail_read_after(step);
            let result = State::open(&disk, &ID);
            if disk.resume() {
                result.unwrap();
                break;
            }
            assert!(matches!(result, Err(Error::Io(_))));
            failed += 1;
        }
        assert!(failed > 0);
    }

    #[test]
    fn second_program_is_refused() {
        let dir = TempDir::new();
        let disk = RealDisk::new(dir.path());
        let state = State::create(&disk, device(0)).unwrap();
        assert!(matches!(State::open(&disk, &ID), Err(Error::InUse)));
        assert!(matches!(State::create(&disk, device(0)), Err(Error::InUse)));
        drop(state);
        let state = State::open(&disk, &ID).unwrap();
        assert!(matches!(State::open(&disk, &ID), Err(Error::InUse)));
        drop(state);
        State::open(&disk, &ID).unwrap();
    }

    #[test]
    fn power_loss_at_any_step_keeps_what_was_saved() {
        for step in 0.. {
            let mut is_reached = false;
            for seed in 0..20 {
                let disk = TestDisk::new();
                disk.fail_after(step, Fault::PowerLoss);
                let mut saved = None;
                let _ = (|| -> Result<(), Error> {
                    let mut state = State::create(&disk, device(0))?;
                    saved = Some((0, 0));
                    state.reserve(&entry(1, 1))?;
                    saved = Some((0, 1));
                    state.set_device(device(1));
                    state.observe(&entry(1, 1), &FILE).unwrap();
                    state.reserve(&entry(1, 2))?;
                    saved = Some((1, 2));
                    Ok(())
                })();
                is_reached |= !disk.resume();
                disk.restart(seed);
                let found = match State::open(&disk, &ID) {
                    Ok(state) => Some((state.device().seq, version(&state, 1))),
                    Err(Error::Missing) => None,
                    Err(e) => panic!("{step} {seed}: {e:?}"),
                };
                // Both parts of one change are there, or none.
                let steps = [None, Some((0, 0)), Some((0, 1)), Some((1, 2))];
                assert!(steps.contains(&found), "{found:?}");
                assert!(found >= saved, "{step} {seed}: {found:?} < {saved:?}");
                if found.is_none() {
                    State::create(&disk, device(0)).unwrap();
                }
            }
            if !is_reached {
                assert!(step > 8);
                break;
            }
        }
    }

    #[test]
    fn failed_save_is_repeated() {
        for step in 0..8 {
            let disk = TestDisk::new();
            let mut state = State::create(&disk, device(0)).unwrap();
            disk.fail_after(step, Fault::PowerLoss);
            state.set_device(device(1));
            let result = state.reserve(&entry(1, 4));
            disk.resume();
            if result.is_err() {
                state.save().unwrap();
            }
            drop(state);
            disk.restart(step as u64);
            let state = State::open(&disk, &ID).unwrap();
            assert_eq!((state.device().seq, version(&state, 1)), (1, 4));
        }
    }
}
