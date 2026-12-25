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

use crate::{notes::Notes, people::Keeper};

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
    storage_id: [u8; 16],
    /// Until the switch: a storage of the new form has none, and its notes
    /// instead.
    device: Option<DeviceState>,
    is_device_changed: bool,
    /// About who has access.
    pub(crate) notes: Notes,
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
        State::start(disk, device.vault_id, Some(device), Notes::default())
    }

    /// The same for a storage of the new form. Copies of its files can be in the
    /// directory already.
    #[cfg_attr(not(test), expect(dead_code))]
    pub(crate) fn create_with(
        disk: L,
        storage_id: &[u8; 16],
        notes: Notes,
    ) -> Result<State<L>, Error> {
        State::start(disk, *storage_id, None, notes)
    }

    fn start(
        disk: L,
        storage_id: [u8; 16],
        device: Option<DeviceState>,
        mut notes: Notes,
    ) -> Result<State<L>, Error> {
        let dir = State::<L>::dir(&storage_id);
        match disk.create_private_dir(&dir) {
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
        let whole = Parts {
            device: device.clone(),
            notes: &notes.encode(),
            published: &[],
            memory: &memory.encode(),
        };
        let log = Log::create(disk, &dir, LOG, &whole.encode(&storage_id))?;
        notes.mark_saved();
        Ok(State {
            log,
            storage_id,
            device,
            is_device_changed: false,
            notes,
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
        let (mut notes, mut changes) = (Vec::new(), Vec::new());
        for record in records.iter() {
            let new = Parts::decode(record, storage_id).ok_or(Error::Damaged)?;
            published.extend(new.published.iter().copied());
            device = new.device.or(device);
            notes.push(new.notes);
            if !new.memory.is_empty() {
                changes.push(new.memory);
            }
        }
        Ok(State {
            log,
            storage_id: *storage_id,
            device,
            is_device_changed: false,
            notes: Notes::restore(notes).map_err(|_| Error::Damaged)?,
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

    /// Until the switch, see [`State::has_device`].
    pub fn device(&self) -> &DeviceState {
        self.device.as_ref().expect("asked when it was opened")
    }

    /// Whether it is of a storage of the present form.
    pub(crate) fn has_device(&self) -> bool {
        self.device.is_some()
    }

    /// The state has to be of the same storage.
    pub fn set_device(&mut self, device: DeviceState) {
        assert_eq!(device.vault_id, self.storage_id, "another storage");
        self.is_device_changed |= self.device.as_ref() != Some(&device);
        self.device = Some(device);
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

    /// From now until [`State::end_trial`] only the notes are saved, and what is
    /// remembered of entries meanwhile is forgotten then. For looking at entries the way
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
        Ok(self.write()?)
    }

    fn write(&mut self) -> io::Result<()> {
        let before_trial = self.before_trial.as_ref();
        let is_trial = before_trial.is_some();
        let hashes = |set: &BTreeSet<[u8; 32]>| set.iter().copied().collect::<Vec<_>>();
        let device = self.device.clone().filter(|_| self.is_device_changed);
        let notes = self.notes.changes().unwrap_or_default();
        // Whoever relies on the notes is told if they are not saved, so they
        // cannot wait for the end of the trial.
        let change = match is_trial {
            true => Parts {
                device: None,
                notes,
                published: &[],
                memory: &[],
            },
            false => Parts {
                device,
                notes,
                published: &hashes(&self.new_published),
                memory: &self.memory.changes().unwrap_or_default(),
            },
        };
        if change.is_empty() {
            return Ok(());
        }
        let whole = || {
            let whole = Parts {
                device: self.device.clone(),
                notes: &self.notes.encode(),
                published: &hashes(&self.published),
                memory: &before_trial.unwrap_or(&self.memory).encode(),
            };
            whole.encode(&self.storage_id)
        };
        self.log.add(&change.encode(&self.storage_id), whole)?;
        self.notes.mark_saved();
        if is_trial {
            return Ok(());
        }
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

impl<L: Disk> Keeper for State<L> {
    fn notes(&mut self) -> &mut Notes {
        &mut self.notes
    }

    fn save(&mut self) -> io::Result<()> {
        self.write()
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

/// What one record adds to those before it. Every part can be empty.
struct Parts<'a> {
    device: Option<DeviceState>,
    notes: &'a [u8],
    /// See [`State::published`].
    published: &'a [[u8; 32]],
    memory: &'a [u8],
}

impl<'a> Parts<'a> {
    fn is_empty(&self) -> bool {
        self.device.is_none()
            && self.notes.is_empty()
            && self.published.is_empty()
            && self.memory.is_empty()
    }

    /// The storage, the device state, the notes, the hashes, all three with
    /// their length or number, and the changes of the memory.
    fn encode(&self, storage_id: &[u8; 16]) -> Vec<u8> {
        let device = self.device.as_ref().map(DeviceState::encode);
        let device = device.unwrap_or_default();
        let number = |len: usize| u32::try_from(len).expect("less than fits in a log");
        let mut record = storage_id.to_vec();
        record.extend(number(device.len()).to_be_bytes());
        record.extend(device);
        record.extend(number(self.notes.len()).to_be_bytes());
        record.extend(self.notes);
        record.extend(number(self.published.len()).to_be_bytes());
        record.extend(self.published.as_flattened());
        record.extend(self.memory);
        record
    }

    /// `None` also if it is of another storage.
    fn decode(record: &'a [u8], storage_id: &[u8; 16]) -> Option<Parts<'a>> {
        let number = |bytes: &'a [u8]| {
            let (number, rest) = bytes.split_first_chunk()?;
            Some((u32::from_be_bytes(*number) as usize, rest))
        };
        let (len, rest) = number(record.strip_prefix(storage_id)?)?;
        let (device, rest) = rest.split_at_checked(len)?;
        let (len, rest) = number(rest)?;
        let (notes, rest) = rest.split_at_checked(len)?;
        let (count, rest) = number(rest)?;
        let (hashes, memory) = rest.split_at_checked(count.checked_mul(32)?)?;
        let device = match device {
            [] => None,
            bytes => Some(DeviceState::decode(bytes).ok()?),
        };
        if device.as_ref().is_some_and(|d| d.vault_id != *storage_id) {
            return None;
        }
        Some(Parts {
            device,
            notes,
            published: hashes.as_chunks().0,
            memory,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notes::What;
    use clatra_core::{
        entry::EntryKind,
        header::{FileHeader, SIGNATURE_LEN, merkle_root},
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
        }
    }

    fn entry(file_id: u8, version: u64) -> EntryFile {
        EntryFile {
            header: FileHeader {
                kind: EntryKind::File,
                root: [0; 32],
                file_id: [file_id; 16],
                parent_dir_id: [1; 16],
                enc_name_hash: [file_id; 32],
                version,
                plain_len: 0,
                meta_enc: vec![0; 56],
                wrapped_file_key: vec![0; 72],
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

    /// What a person has decided is in one record with what was seen: neither is
    /// there without the other. After a single fault all is written anew.
    #[test]
    fn notes_are_saved_with_the_memory() {
        let missing = What::Change([7; 32]);
        let mut notes = Notes::default();
        notes.arrive(&[1; 32], 100);
        for fault in [Fault::PowerLoss, Fault::Once] {
            for step in 0.. {
                let disk = TestDisk::new();
                let mut state = State::create_with(&disk, &ID, notes.clone()).unwrap();
                assert_eq!(state.notes.changes(), None);
                state.notes.go_on_without(missing);
                state.observe(&entry(1, 3), &FILE).unwrap();
                state.add_member(&[2; 32]);
                disk.fail_after(step, fault);
                let saved = Keeper::save(&mut state).is_ok();
                assert_eq!(state.notes.changes().is_none(), saved);
                let is_over = disk.resume();
                drop(state);
                disk.restart(step as u64);

                let mut state = State::open(&disk, &ID).unwrap();
                assert!(state.notes.arrived().eq([(&[1; 32], 100)]));
                let has_answer = state.notes.goes_on_without(&missing);
                assert_eq!(version(&state, 1), if has_answer { 3 } else { 0 });
                assert_eq!(state.has_member(&[2; 32]), has_answer);
                assert!(has_answer || !saved);
                assert!(fault == Fault::PowerLoss || saved);
                if is_over {
                    // They can be all that is new, and then nothing is.
                    state.notes.arrive(&[7; 32], 200);
                    Keeper::save(&mut state).unwrap();
                    assert_eq!(state.notes.changes(), None);
                    disk.fail_after(0, Fault::PowerLoss);
                    Keeper::save(&mut state).unwrap();
                    break;
                }
            }
        }
    }

    /// Whatever is skipped would be overlooked: an answer, or a change that is
    /// missing.
    #[test]
    fn notes_of_a_later_program_or_of_another_storage_are_damage() {
        let disk = TestDisk::new();
        let mut state = State::create_with(&disk, &ID, Notes::default()).unwrap();
        let later = Parts {
            device: None,
            notes: &[0xff],
            published: &[],
            memory: &[],
        };
        let later = later.encode(&ID);
        state.log.add(&later, || unreachable!("it fits")).unwrap();
        drop(state);
        assert!(matches!(State::open(&disk, &ID), Err(Error::Damaged)));

        // And the state of another storage, put here by mistake.
        drop(State::create_with(&disk, &[6; 16], Notes::default()).unwrap());
        let path = |id| format!("{}/{LOG}", State::<&TestDisk>::dir(id));
        disk.rename(&path(&[6; 16]), &path(&ID)).unwrap();
        assert!(matches!(State::open(&disk, &ID), Err(Error::Damaged)));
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

    #[test]
    fn notes_are_saved_during_a_trial_and_the_memory_is_not() {
        let disk = TestDisk::new();
        let mut state = State::create_with(&disk, &ID, Notes::default()).unwrap();
        state.begin_trial();
        state.memory.reserve(&entry(1, 4));
        state.notes.go_on_without(What::Change([7; 32]));
        Keeper::save(&mut state).unwrap();
        drop(state);
        let state = State::open(&disk, &ID).unwrap();
        assert!(state.notes.goes_on_without(&What::Change([7; 32])));
        assert_eq!(version(&state, 1), 0);
    }
}
