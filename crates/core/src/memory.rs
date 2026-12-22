//! What the device remembers about entries, to notice a rollback.

//!
//! The memory is not secret, but it must be kept outside the synced folder and
//! whole: without it the device cannot tell an old file from a current one.

use std::collections::{BTreeMap, BTreeSet};

use ciborium::Value;
use sha2::{Digest, Sha256};

use crate::{
    cbor::{self, Fields},
    entry::{EntryFile, EntryMeta},
    types::FormatError,
};

const MEMORY_VERSION: u8 = 1;

/// Largest plausible growth of a version between two sightings. Without a limit
/// a member could use up all versions of a file with a single entry.
const MAX_STEP: u64 = 1 << 32;

/// Why an entry found in the storage must not be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alarm {
    /// Older than what the device has seen, or deleted before.
    Rollback,
    /// Contradicts another entry that is just as new; a human has to choose.
    Conflict,
    /// Older entry of a file whose newer entry is at another place, as after
    /// an interrupted move. Hide it; warn only if the newer one is gone.
    Leftover,
    /// The name is free now, but a newer entry was seen there before. Usually
    /// another device made the file without having seen the earlier one, as
    /// with lock files; it can also be an old file put back. There is nothing
    /// to choose from: use the entry after [`EntryMemory::accept`] and leave
    /// the user a notice.
    Reused,
}

/// The rule an entry broke, and what the device remembers about it. Several
/// of them are one [`Alarm`] to a program and differ much to a human: what
/// looks like two devices writing at once must not be said of an old file
/// put back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// The file was deleted or replaced here at version `seen`, and this
    /// entry is no newer.
    Gone { seen: u64 },
    /// An older entry of the file at its place; `seen` is the version known.
    Older { seen: u64 },
    /// See [`Alarm::Leftover`].
    Leftover,
    /// The version this device saw of this file, with another content of the
    /// header: two writers started from the same version.
    SameVersion,
    /// More than the largest plausible step above `latest`, the highest
    /// version known of the file or at its place.
    FarAhead { latest: u64 },
    /// A directory whose content belongs to another entry this device knows.
    DirectoryTaken,
    /// Another file than the one this device knows under the name, with a
    /// version that is not above `at_place`, the highest seen there. A file
    /// from before the current one, put back, looks like this.
    OtherFile { at_place: u64 },
    /// See [`Alarm::Reused`].
    Reused,
}

/// What it takes for a human to have an entry used that the check refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Acceptance {
    /// Two writers at once is the likely reason: the usual consent.
    Ordinary,
    /// It can be an old state put back. A consent of its own, apart from
    /// one that a script gives to everything.
    PossibleRollback,
    /// Not at all, see [`EntryMemory::can_accept`].
    Never,
}

impl Cause {
    /// Every cause is named here, so that a new one has to be judged.
    pub fn acceptance(self) -> Acceptance {
        match self {
            Cause::SameVersion => Acceptance::Ordinary,
            Cause::Gone { .. } | Cause::Older { .. } | Cause::OtherFile { .. } => {
                Acceptance::PossibleRollback
            }
            // An older entry of a file that moved, whose newer entry is
            // gone: the old place and the old content are back.
            Cause::Leftover => Acceptance::PossibleRollback,
            // Not refused by the check, only told to the user, so nothing
            // asks to accept it. If that changes, it is an old name back.
            Cause::Reused => Acceptance::PossibleRollback,
            Cause::FarAhead { .. } | Cause::DirectoryTaken => Acceptance::Never,
        }
    }

    pub fn alarm(self) -> Alarm {
        match self {
            Cause::Gone { .. } | Cause::Older { .. } => Alarm::Rollback,
            Cause::Leftover => Alarm::Leftover,
            Cause::SameVersion
            | Cause::FarAhead { .. }
            | Cause::DirectoryTaken
            | Cause::OtherFile { .. } => Alarm::Conflict,
            Cause::Reused => Alarm::Reused,
        }
    }
}

/// Directory id and hash of the encrypted name.
type Place = ([u8; 16], [u8; 32]);

#[derive(Clone, Debug, PartialEq, Eq)]
struct Record {
    version: u64,
    /// SHA-256 of the header file.
    hash: [u8; 32],
    place: Place,
    /// For a directory, the id of its content.
    dir_id: Option<[u8; 16]>,
    /// `None` while the entry is in effect.
    end: Option<End>,
}

/// Why an entry is not in effect any more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// This device has deleted it.
    Deleted,
    /// Another file was seen at its place. The file itself can be anywhere.
    Replaced,
}

/// An entry this device has not deleted, see [`EntryMemory::known`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Known {
    pub file_id: [u8; 16],
    pub version: u64,
    /// SHA-256 of the header file.
    pub hash: [u8; 32],
    /// The directory in which it was seen last.
    pub parent_dir_id: [u8; 16],
    pub enc_name_hash: [u8; 32],
    /// For a directory, the id of its content.
    pub dir_id: Option<[u8; 16]>,
    /// Another file was seen at its place since: it was deleted there, or it
    /// has another place that this device has not seen.
    pub is_replaced: bool,
}

/// Latest entries seen, by file id.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EntryMemory {
    records: BTreeMap<[u8; 16], Record>,
    /// Current entry of each place, derived from `records`.
    places: BTreeMap<Place, [u8; 16]>,
    /// Highest version ever seen at each place, also of entries that were
    /// deleted or moved away.
    versions: BTreeMap<Place, u64>,
    /// Current entry of each directory, derived from `records`.
    directories: BTreeMap<[u8; 16], [u8; 16]>,
    /// Versions this device has signed but not yet seen in the storage. They
    /// must not be used again, but say nothing about entries found there.
    reserved_files: BTreeMap<[u8; 16], u64>,
    reserved_places: BTreeMap<Place, u64>,
    /// What [`EntryMemory::changes`] returns.
    changed: Changed,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Changed {
    files: BTreeSet<[u8; 16]>,
    places: BTreeSet<Place>,
}

impl EntryMemory {
    /// Compares an entry with what was seen before and remembers it. Call only
    /// for entries returned by [`crate::entry::open_entry`], and after every
    /// own write.
    pub fn observe(&mut self, entry: &EntryFile, meta: &EntryMeta) -> Result<(), Alarm> {
        self.check(entry, meta)?;
        self.remember(entry.header.file_id, Record::of(entry, meta));
        Ok(())
    }

    /// What [`EntryMemory::observe`] would return, without remembering.
    pub fn check(&self, entry: &EntryFile, meta: &EntryMeta) -> Result<(), Alarm> {
        self.explain(entry, meta).map_err(|cause| cause.alarm())
    }

    /// As [`EntryMemory::check`], with the rule that was broken and what the
    /// device remembers, to tell a human. It is the first of
    /// [`EntryMemory::causes`]; what accepting takes is decided by all of
    /// them, see [`EntryMemory::acceptance`].
    pub fn explain(&self, entry: &EntryFile, meta: &EntryMeta) -> Result<(), Cause> {
        match self.causes(entry, meta).first() {
            Some(cause) => Err(*cause),
            None => Ok(()),
        }
    }

    /// Every rule the entry breaks, in the order of the check: the first one
    /// is why it is refused, and any of them can decide what accepting it
    /// would mean. An entry at a version this device saw can also stand at
    /// the name of another file, or name a directory of another entry.
    pub fn causes(&self, entry: &EntryFile, meta: &EntryMeta) -> Vec<Cause> {
        let id = entry.header.file_id;
        let record = Record::of(entry, meta);
        let at_place = self.version_at(&record.place.0, &record.place.1);
        let known = self.records.get(&id);
        let mut causes = Vec::new();
        if let Some(known) = known {
            let seen = known.version;
            if known.end.is_some() && record.version <= seen {
                causes.push(Cause::Gone { seen });
            }
            if record.version < seen {
                causes.push(match record.place == known.place {
                    true => Cause::Older { seen },
                    false => Cause::Leftover,
                });
            }
            if record.version == seen && record.hash != known.hash {
                causes.push(Cause::SameVersion);
            }
        }
        let latest = known.map_or(at_place, |k| k.version.max(at_place));
        if record.version.saturating_sub(latest) > MAX_STEP {
            causes.push(Cause::FarAhead { latest });
        }
        let owner = record.dir_id.and_then(|dir| self.directories.get(&dir));
        if owner.is_some_and(|owner| *owner != id) {
            causes.push(Cause::DirectoryTaken);
        }
        // Otherwise somebody could put back a file from before the current one
        // was saved under this name, if this device has never seen it.
        let occupant = self.places.get(&record.place);
        if occupant != Some(&id) && record.version <= at_place {
            causes.push(match occupant {
                Some(_) => Cause::OtherFile { at_place },
                None => Cause::Reused,
            });
        }
        causes
    }

    /// What it takes to have the entry used: the strictest of what its
    /// causes need. The one place that decides it. What no program of the
    /// storage writes is never taken: a version far ahead would use up the
    /// versions of the file, and a second entry of a directory would give
    /// it two places in the tree.
    pub fn acceptance(&self, entry: &EntryFile, meta: &EntryMeta) -> Acceptance {
        let causes = self.causes(entry, meta);
        let needed = causes.into_iter().map(Cause::acceptance);
        needed.max().unwrap_or(Acceptance::Ordinary)
    }

    /// Whether a human may take the entry at all, see
    /// [`EntryMemory::acceptance`]; otherwise the rule that bars it.
    pub fn can_accept(&self, entry: &EntryFile, meta: &EntryMeta) -> Result<(), Cause> {
        let causes = self.causes(entry, meta);
        let mut bars = causes
            .into_iter()
            .filter(|c| c.acceptance() == Acceptance::Never);
        bars.next().map_or(Ok(()), Err)
    }

    /// Latest version seen at a place, 0 if none. For a new entry see
    /// [`EntryMemory::used_version`].
    pub fn version_at(&self, dir_id: &[u8; 16], enc_name_hash: &[u8; 32]) -> u64 {
        let version = self.versions.get(&(*dir_id, *enc_name_hash));
        version.copied().unwrap_or(0)
    }

    /// A new entry of this file at this place needs a higher version, whatever
    /// file was there before and even if an earlier write was interrupted.
    pub fn used_version(
        &self,
        file_id: &[u8; 16],
        dir_id: &[u8; 16],
        enc_name_hash: &[u8; 32],
    ) -> u64 {
        let of_file = self.reserved_files.get(file_id);
        let at_place = self.reserved_places.get(&(*dir_id, *enc_name_hash));
        let reserved = of_file.max(at_place).copied().unwrap_or(0);
        reserved.max(self.version_at(dir_id, enc_name_hash))
    }

    /// Remembers that the version of a signed entry is used up. Save the memory
    /// before anything of that entry can be seen outside this device.
    pub fn reserve(&mut self, entry: &EntryFile) {
        let header = &entry.header;
        self.reserve_for_file(header.file_id, header.version);
        let place = (header.parent_dir_id, header.enc_name_hash);
        if header.version > self.version_at(&place.0, &place.1) {
            let reserved = self.reserved_places.entry(place).or_default();
            *reserved = header.version.max(*reserved);
            self.changed.places.insert(place);
        }
    }

    fn reserve_for_file(&mut self, id: [u8; 16], version: u64) {
        if self.records.get(&id).is_none_or(|r| r.version < version) {
            let reserved = self.reserved_files.entry(id).or_default();
            *reserved = version.max(*reserved);
            self.changed.files.insert(id);
        }
    }

    /// Where the current entry of a file was seen: directory id and hash of
    /// the encrypted name. After [`Alarm::Leftover`] look there; if it is gone,
    /// warn about a rollback.
    pub fn place_of(&self, file_id: &[u8; 16]) -> Option<([u8; 16], [u8; 32])> {
        let record = self.records.get(file_id).filter(|r| r.end.is_none());
        record.map(|r| r.place)
    }

    /// Every entry that this device has seen and not deleted itself. That one
    /// is not in the storage any more says nothing about why: nothing is left
    /// of an entry that another device has deleted, and one that was withheld
    /// or has not arrived looks the same. So does one whose place another file
    /// has taken: a file can be moved away before that.
    pub fn known(&self) -> impl Iterator<Item = Known> {
        self.records.keys().filter_map(|id| self.known_file(id))
    }

    /// The one of them that is in effect at this place.
    pub fn known_at(&self, dir_id: &[u8; 16], enc_name_hash: &[u8; 32]) -> Option<Known> {
        let file_id = self.places.get(&(*dir_id, *enc_name_hash))?;
        self.known_file(file_id)
    }

    /// The same for one file.
    pub fn known_file(&self, file_id: &[u8; 16]) -> Option<Known> {
        let record = self.records.get(file_id);
        let record = record.filter(|r| r.end != Some(End::Deleted));
        record.map(|r| Known {
            file_id: *file_id,
            version: r.version,
            hash: r.hash,
            parent_dir_id: r.place.0,
            enc_name_hash: r.place.1,
            dir_id: r.dir_id,
            is_replaced: r.end.is_some(),
        })
    }

    /// Whether the header file with this hash is the entry in effect, as far as
    /// this device knows. Check it before changing an entry: an old one may
    /// have been put back, or the file was moved and this is only a trace.
    pub fn is_current(&self, file_id: &[u8; 16], hash: &[u8; 32]) -> bool {
        let record = self.records.get(file_id);
        record.is_some_and(|r| r.end.is_none() && r.hash == *hash)
    }

    /// The directory in which the entry of the directory `dir_id` was last
    /// seen. `None` for the root and for what is not known.
    pub fn parent_of(&self, dir_id: &[u8; 16]) -> Option<[u8; 16]> {
        let record = self.records.get(self.directories.get(dir_id)?)?;
        Some(record.place.0)
    }

    /// Remembers an entry that [`EntryMemory::observe`] refused, after a human
    /// has decided to use it.
    pub fn accept(&mut self, entry: &EntryFile, meta: &EntryMeta) {
        let record = Record::of(entry, meta);
        if let Some(owner) = record
            .dir_id
            .and_then(|d| self.directories.get(&d).copied())
        {
            self.removed(&owner);
        }
        self.remember(entry.header.file_id, record);
    }

    /// Call when this device deletes an entry, also to put another one in its
    /// place, and before [`EntryMemory::accept`] of that one.
    pub fn removed(&mut self, file_id: &[u8; 16]) {
        self.end(file_id, End::Deleted);
    }

    fn end(&mut self, file_id: &[u8; 16], end: End) {
        if let Some(record) = self.records.get_mut(file_id).filter(|r| r.end.is_none()) {
            record.end = Some(end);
            self.changed.files.insert(*file_id);
            let (place, dir_id) = (record.place, record.dir_id);
            self.forget_position(file_id, &place, dir_id);
        }
    }

    fn remember(&mut self, id: [u8; 16], record: Record) {
        if self.records.get(&id) == Some(&record) {
            return;
        }
        self.changed.files.insert(id);
        self.changed.places.insert(record.place);
        if let Some(old) = self.records.get(&id) {
            let (place, dir_id) = (old.place, old.dir_id);
            self.forget_position(&id, &place, dir_id);
        }
        if let Some(occupant) = self.places.get(&record.place).copied() {
            self.end(&occupant, End::Replaced);
        }
        self.places.insert(record.place, id);
        let version = self.versions.entry(record.place).or_default();
        *version = record.version.max(*version);
        let version = *version;
        if self
            .reserved_places
            .get(&record.place)
            .is_some_and(|v| *v <= version)
        {
            self.reserved_places.remove(&record.place);
        }
        if self
            .reserved_files
            .get(&id)
            .is_some_and(|v| *v <= record.version)
        {
            self.reserved_files.remove(&id);
        }
        if let Some(dir_id) = record.dir_id {
            self.directories.insert(dir_id, id);
        }
        let used = self.records.insert(id, record).map(|old| old.version);
        // A human can go back to an older entry; the versions up to the newer
        // one stay used.
        self.reserve_for_file(id, used.unwrap_or(0));
    }

    fn forget_position(&mut self, id: &[u8; 16], place: &Place, dir_id: Option<[u8; 16]>) {
        if self.places.get(place) == Some(id) {
            self.places.remove(place);
        }
        if let Some(dir_id) = dir_id.filter(|d| self.directories.get(d) == Some(id)) {
            self.directories.remove(&dir_id);
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        self.encode_parts(|_| true, |_| true)
    }

    /// Everything that changed since [`EntryMemory::mark_saved`], to be added to
    /// what was saved before; `None` if nothing did.
    pub fn changes(&self) -> Option<Vec<u8>> {
        let Changed { files, places } = &self.changed;
        if files.is_empty() && places.is_empty() {
            return None;
        }
        Some(self.encode_parts(|id| files.contains(id), |place| places.contains(place)))
    }

    pub fn mark_saved(&mut self) {
        self.changed = Changed::default();
    }

    fn encode_parts(
        &self,
        has_file: impl Fn(&[u8; 16]) -> bool,
        has_place: impl Fn(&Place) -> bool,
    ) -> Vec<u8> {
        let records = self.records.iter().filter(|(id, _)| has_file(id));
        let records = records.map(|(id, r)| {
            let mut fields = vec![
                cbor::bytes(id),
                r.version.into(),
                cbor::bytes(&r.hash),
                cbor::bytes(&r.place.0),
                cbor::bytes(&r.place.1),
                r.dir_id.map_or(Value::Null, |d| cbor::bytes(&d)),
                r.end.is_some().into(),
            ];
            // Without this it can be either, in a memory that was saved before
            // the two were told apart.
            if r.end == Some(End::Replaced) {
                fields.push(true.into());
            }
            Value::Array(fields)
        });
        let of_places = |versions: &BTreeMap<Place, u64>| {
            let versions = versions.iter().filter(|(place, _)| has_place(place));
            let versions = versions.map(|((dir_id, name), version)| {
                Value::Array(vec![
                    cbor::bytes(dir_id),
                    cbor::bytes(name),
                    (*version).into(),
                ])
            });
            Value::Array(versions.collect())
        };
        let reserved = self.reserved_files.iter().filter(|(id, _)| has_file(id));
        let reserved = reserved.map(|(id, v)| Value::Array(vec![cbor::bytes(id), (*v).into()]));
        cbor::encode(vec![
            MEMORY_VERSION.into(),
            Value::Array(records.collect()),
            of_places(&self.versions),
            Value::Array(reserved.collect()),
            of_places(&self.reserved_places),
        ])
    }

    pub fn decode(bytes: &[u8]) -> Result<EntryMemory, FormatError> {
        EntryMemory::restore([bytes])
    }

    /// Puts together what [`EntryMemory::encode`] returned and all the
    /// [`EntryMemory::changes`] after it, in the same order.
    pub fn restore<'a>(
        parts: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<EntryMemory, FormatError> {
        let mut memory = EntryMemory::default();
        for part in parts {
            memory.add(part)?;
        }
        for (id, record) in &memory.records {
            let taken = record.end.is_none()
                && (memory.places.insert(record.place, *id).is_some()
                    || record
                        .dir_id
                        .is_some_and(|d| memory.directories.insert(d, *id).is_some()));
            let known = memory.versions.get(&record.place);
            if taken || known.is_none_or(|v| *v < record.version) {
                return Err(FormatError::Malformed);
            }
        }
        // A part does not tell that a reserved version was seen since.
        let records = &memory.records;
        memory
            .reserved_files
            .retain(|id, v| records.get(id).is_none_or(|seen| seen.version < *v));
        let versions = &memory.versions;
        memory
            .reserved_places
            .retain(|place, v| versions.get(place).is_none_or(|seen| seen < v));
        Ok(memory)
    }

    fn add(&mut self, part: &[u8]) -> Result<(), FormatError> {
        let mut f = cbor::decode(part)?;
        if f.int::<u8>()? != MEMORY_VERSION {
            return Err(FormatError::Malformed);
        }
        let records = decode_map(f.nested()?, |f| {
            let id = f.array()?;
            let mut record = Record {
                version: f.int()?,
                hash: f.array()?,
                place: (f.array()?, f.array()?),
                dir_id: f.optional_array()?,
                end: f.bool()?.then_some(End::Deleted),
            };
            if !f.is_empty() {
                if !f.bool()? || record.end.is_none() {
                    return Err(FormatError::Malformed);
                }
                record.end = Some(End::Replaced);
            }
            Ok((id, record))
        })?;
        let version_at = |f: &mut Fields| Ok(((f.array()?, f.array()?), f.int()?));
        let versions = decode_map(f.nested()?, version_at)?;
        let reserved_files = decode_map(f.nested()?, |f| Ok((f.array()?, f.int()?)))?;
        let reserved_places = decode_map(f.nested()?, version_at)?;
        f.finish()?;
        self.records.extend(records);
        self.versions.extend(versions);
        self.reserved_files.extend(reserved_files);
        self.reserved_places.extend(reserved_places);
        Ok(())
    }
}

/// Reads a list of items in strictly ascending order of their keys.
fn decode_map<K: Ord, V>(
    mut list: Fields,
    read: impl Fn(&mut Fields) -> Result<(K, V), FormatError>,
) -> Result<BTreeMap<K, V>, FormatError> {
    let mut map = BTreeMap::new();
    while !list.is_empty() {
        let mut item = list.nested()?;
        let (key, value) = read(&mut item)?;
        item.finish()?;
        if map.last_key_value().is_some_and(|(last, _)| *last >= key) {
            return Err(FormatError::Malformed);
        }
        map.insert(key, value);
    }
    Ok(map)
}

impl Record {
    fn of(entry: &EntryFile, meta: &EntryMeta) -> Record {
        Record {
            version: entry.header.version,
            hash: Sha256::digest(entry.encode()).into(),
            place: (entry.header.parent_dir_id, entry.header.enc_name_hash),
            dir_id: match meta {
                EntryMeta::Directory { dir_id, .. } => Some(*dir_id),
                _ => None,
            },
            end: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        entry::EntryKind,
        header::{FileHeader, SIGNATURE_LEN, merkle_root},
        types::Suite,
    };

    const FILE: EntryMeta = EntryMeta::File {
        size: 0,
        mtime_ms: 0,
    };

    fn entry(file_id: u8, version: u64, place: u8) -> EntryFile {
        EntryFile {
            header: FileHeader {
                suite: Suite::Aes256Gcm,
                kind: EntryKind::File,
                epoch: 0,
                file_id: [file_id; 16],
                parent_dir_id: [1; 16],
                enc_name_hash: [place; 32],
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

    /// Feeds entries in order; the last one gives the result.
    fn observe(entries: &[EntryFile]) -> Result<(), Alarm> {
        let mut memory = EntryMemory::default();
        let (last, before) = entries.split_last().unwrap();
        for e in before {
            assert_eq!(memory.observe(e, &FILE), Ok(()));
        }
        let snapshot = memory.clone();
        let result = memory.observe(last, &FILE);
        if result.is_err() {
            assert!(memory == snapshot, "a refused entry must not be remembered");
        }
        result
    }

    /// What the last entry breaks after the others were seen.
    fn broken(
        seen: &[(EntryFile, EntryMeta)],
        last: (EntryFile, EntryMeta),
    ) -> (Vec<Cause>, Acceptance) {
        let mut memory = EntryMemory::default();
        for (entry, meta) in seen {
            assert_eq!(memory.observe(entry, meta), Ok(()));
        }
        let causes = memory.causes(&last.0, &last.1);
        // What is refused, and why, stays what the first rule says.
        assert_eq!(
            memory.explain(&last.0, &last.1).err(),
            causes.first().copied()
        );
        (causes, memory.acceptance(&last.0, &last.1))
    }

    /// The version this device saw of a file, with another content, is
    /// most often two devices writing at once. Not at a name that another,
    /// newer file holds: there it is also an old file put back.
    #[test]
    fn same_version_at_a_name_of_a_newer_file_is_a_possible_rollback() {
        let file = |id, version, place| (entry(id, version, place), FILE);
        let seen = [file(1, 5, 1), file(2, 9, 2)];
        let (causes, needed) = broken(&seen, file(1, 5, 2));
        assert_eq!(
            causes,
            [Cause::SameVersion, Cause::OtherFile { at_place: 9 }]
        );
        assert_eq!(needed, Acceptance::PossibleRollback);
        // Alone it is the ordinary conflict.
        let mut other = entry(1, 5, 1);
        other.header.plain_len = 1;
        let (causes, needed) = broken(&seen, (other, FILE));
        assert_eq!(causes, [Cause::SameVersion]);
        assert_eq!(needed, Acceptance::Ordinary);
    }

    /// The pairs of causes that can come together: the strictest decides,
    /// whichever rule is broken first.
    #[test]
    fn strictest_of_all_causes_decides_what_accepting_takes() {
        use Acceptance::{Never, PossibleRollback};
        let file = |id, version, place| (entry(id, version, place), FILE);
        let dir = |id, version, place, dir_id: u8| {
            let meta = EntryMeta::Directory {
                dir_id: [dir_id; 16],
                mtime_ms: 0,
            };
            (entry(id, version, place), meta)
        };
        let same = Cause::SameVersion;
        let other = |at_place| Cause::OtherFile { at_place };
        let cases: Vec<(Vec<_>, _, Vec<Cause>, Acceptance)> = vec![
            (
                vec![file(1, 5, 1), file(2, 9, 2)],
                file(1, 5, 2),
                vec![same, other(9)],
                PossibleRollback,
            ),
            (
                vec![file(1, 5, 1), file(2, 9, 2), file(2, 10, 3)],
                file(1, 5, 2),
                vec![same, Cause::Reused],
                PossibleRollback,
            ),
            (
                vec![dir(1, 5, 1, 7), dir(2, 5, 2, 8)],
                dir(1, 5, 3, 8),
                vec![same, Cause::DirectoryTaken],
                Never,
            ),
            (
                vec![file(1, 5, 1), file(1, 6, 2), file(2, 9, 3)],
                file(1, 4, 3),
                vec![Cause::Leftover, other(9)],
                PossibleRollback,
            ),
            (
                vec![dir(1, 5, 1, 7), dir(1, 6, 1, 7), dir(2, 5, 2, 8)],
                dir(1, 4, 1, 8),
                vec![Cause::Older { seen: 6 }, Cause::DirectoryTaken],
                Never,
            ),
            (
                vec![dir(1, 5, 1, 7), dir(2, 9, 2, 8)],
                dir(3, 4, 2, 7),
                vec![Cause::DirectoryTaken, other(9)],
                Never,
            ),
            (
                vec![dir(1, 5, 1, 7)],
                dir(2, 5 + MAX_STEP + 1, 2, 7),
                vec![Cause::FarAhead { latest: 0 }, Cause::DirectoryTaken],
                Never,
            ),
        ];
        for (seen, last, causes, needed) in cases {
            let (found, takes) = broken(&seen, last);
            assert_eq!(found, causes);
            assert_eq!(takes, needed, "{causes:?}");
        }
    }

    #[test]
    fn unknown_same_and_newer_are_accepted() {
        assert_eq!(observe(&[entry(1, 5, 1)]), Ok(()));
        assert_eq!(observe(&[entry(1, 5, 1), entry(1, 5, 1)]), Ok(()));
        assert_eq!(observe(&[entry(1, 5, 1), entry(1, 9, 1)]), Ok(()));
        assert_eq!(observe(&[entry(1, 5, 1), entry(1, 6, 2)]), Ok(()));
    }

    #[test]
    fn older_version_is_a_rollback() {
        let seen = [entry(1, 5, 1), entry(1, 4, 1)];
        assert_eq!(observe(&seen), Err(Alarm::Rollback));
    }

    #[test]
    fn same_version_with_other_content_is_a_conflict() {
        let mut other = entry(1, 5, 1);
        other.signature[0] ^= 1;
        assert_eq!(observe(&[entry(1, 5, 1), other]), Err(Alarm::Conflict));
        let elsewhere = [entry(1, 5, 1), entry(1, 5, 2)];
        assert_eq!(observe(&elsewhere), Err(Alarm::Conflict));
    }

    #[test]
    fn previous_occupant_of_a_place_cannot_return() {
        let (a, b) = (entry(1, 3, 1), entry(2, 4, 1));
        let returned = [a.clone(), b.clone(), a.clone()];
        assert_eq!(observe(&returned), Err(Alarm::Rollback));
        // Rewritten by a member, it may.
        assert_eq!(observe(&[a, b, entry(1, 4, 2)]), Ok(()));
    }

    #[test]
    fn place_left_by_a_move_does_not_supersede() {
        // 1 moves away, 2 takes the place: 1 is still current.
        let seen = [
            entry(1, 1, 1),
            entry(1, 2, 2),
            entry(2, 2, 1),
            entry(1, 2, 2),
        ];
        assert_eq!(observe(&seen), Ok(()));
    }

    #[test]
    fn old_header_at_another_place_is_a_leftover() {
        let seen = [entry(1, 2, 2), entry(1, 1, 1)];
        assert_eq!(observe(&seen), Err(Alarm::Leftover));
    }

    #[test]
    fn deleted_entry_cannot_return() {
        let mut memory = EntryMemory::default();
        memory.observe(&entry(1, 3, 1), &FILE).unwrap();
        memory.removed(&[1; 16]);
        memory.removed(&[9; 16]);
        assert_eq!(memory.observe(&entry(1, 3, 1), &FILE), Err(Alarm::Rollback));
        assert_eq!(memory.observe(&entry(1, 2, 2), &FILE), Err(Alarm::Rollback));
        assert_eq!(memory.observe(&entry(1, 4, 1), &FILE), Ok(()));
    }

    #[test]
    fn two_directories_cannot_share_an_id() {
        let dir = EntryMeta::Directory {
            dir_id: [7; 16],
            mtime_ms: 0,
        };
        let mut memory = EntryMemory::default();
        assert_eq!(memory.observe(&entry(1, 1, 1), &dir), Ok(()));
        assert_eq!(memory.observe(&entry(1, 2, 2), &dir), Ok(()));
        assert_eq!(memory.observe(&entry(2, 2, 1), &dir), Err(Alarm::Conflict));
        let other = EntryMeta::Directory {
            dir_id: [8; 16],
            mtime_ms: 0,
        };
        assert_eq!(memory.observe(&entry(2, 2, 1), &other), Ok(()));
    }

    #[test]
    fn human_can_accept_a_refused_entry() {
        let mut memory = EntryMemory::default();
        memory.observe(&entry(1, 5, 1), &FILE).unwrap();
        memory.accept(&entry(1, 4, 1), &FILE);
        assert_eq!(memory.observe(&entry(1, 4, 1), &FILE), Ok(()));
        assert_eq!(memory.observe(&entry(1, 3, 1), &FILE), Err(Alarm::Rollback));
    }

    #[test]
    fn encoding_roundtrip() {
        let dir = EntryMeta::Directory {
            dir_id: [7; 16],
            mtime_ms: 0,
        };
        let mut memory = EntryMemory::default();
        memory.observe(&entry(1, 3, 1), &FILE).unwrap();
        memory.observe(&entry(2, 4, 1), &FILE).unwrap();
        memory.observe(&entry(3, 1, 3), &dir).unwrap();
        let mut decoded = EntryMemory::decode(&memory.encode()).unwrap();
        memory.mark_saved();
        assert!(decoded == memory);
        assert_eq!(
            decoded.observe(&entry(1, 3, 1), &FILE),
            Err(Alarm::Rollback)
        );
        assert_eq!(decoded.observe(&entry(4, 1, 4), &dir), Err(Alarm::Conflict));
        assert!(EntryMemory::decode(b"").is_err());
    }

    #[test]
    fn contradictory_memory_is_rejected() {
        let dir = EntryMeta::Directory {
            dir_id: [7; 16],
            mtime_ms: 0,
        };
        let mut memory = EntryMemory::default();
        memory.observe(&entry(1, 1, 1), &dir).unwrap();
        memory.observe(&entry(2, 1, 2), &FILE).unwrap();
        let place = Record::of(&entry(1, 1, 1), &FILE).place;
        let changed = |change: &dyn Fn(&mut Record)| {
            let mut bad = memory.clone();
            change(bad.records.get_mut(&[2; 16]).unwrap());
            EntryMemory::decode(&bad.encode()).is_err()
        };
        assert!(!changed(&|_| {}));
        assert!(changed(&|r| r.place = place));
        // Newer than anything seen at its place.
        assert!(changed(&|r| r.version = 2));
        assert!(changed(&|r| r.dir_id = Some([7; 16])));
        assert!(!changed(&|r| {
            r.place = place;
            r.end = Some(End::Replaced);
        }));
        // The same records in the other order.
        let one = |e: &EntryFile| {
            let mut memory = EntryMemory::default();
            memory.observe(e, &FILE).unwrap();
            let bytes = memory.encode();
            // After the two lists of 53 bytes in all there are two empty ones.
            let bytes = &bytes[3..bytes.len() - 2];
            let (record, version) = bytes.split_at(bytes.len() - 53);
            (record[..record.len() - 1].to_vec(), version.to_vec())
        };
        let ((r1, v1), (r2, v2)) = (one(&entry(1, 1, 1)), one(&entry(2, 1, 2)));
        let join = |records: [&[u8]; 2], versions: [&[u8]; 2]| {
            let head = [0x85, MEMORY_VERSION, 0x82];
            let parts = [&head[..], &records.concat(), &[0x82], &versions.concat()];
            let bytes = [&parts.concat()[..], &[0x80, 0x80]].concat();
            EntryMemory::decode(&bytes).is_ok()
        };
        assert!(join([&r1, &r2], [&v1, &v2]));
        assert!(!join([&r2, &r1], [&v1, &v2]));
        assert!(!join([&r1, &r2], [&v2, &v1]));
    }

    /// A file whose place another one has is known until this device deletes
    /// it, also after the memory was saved.
    #[test]
    fn replaced_file_is_still_known() {
        let mut memory = EntryMemory::default();
        memory.observe(&entry(1, 1, 1), &FILE).unwrap();
        memory.observe(&entry(2, 1, 2), &FILE).unwrap();
        memory.mark_saved();
        let before = memory.encode();
        memory.observe(&entry(3, 2, 1), &FILE).unwrap();
        memory.removed(&[2; 16]);
        // It is not in effect any more, so there is nothing to delete.
        memory.removed(&[1; 16]);
        let changes = memory.changes().unwrap();
        let restored = EntryMemory::restore([&before[..], &changes]).unwrap();
        assert!(restored == EntryMemory::decode(&memory.encode()).unwrap());
        let known = |memory: &EntryMemory| {
            let known = memory.known().map(|k| (k.file_id[0], k.is_replaced));
            known.collect::<Vec<_>>()
        };
        assert_eq!(known(&restored), [(1, true), (3, false)]);
        assert_eq!(restored.place_of(&[1; 16]), None);
        // It turns up at another place.
        memory.observe(&entry(1, 2, 3), &FILE).unwrap();
        assert_eq!(known(&memory), [(1, false), (3, false)]);

        // A memory that was saved without the difference says less.
        let end = |fields: &[bool]| {
            let mut one = EntryMemory::default();
            one.observe(&entry(1, 1, 1), &FILE).unwrap();
            let bytes = one.encode();
            let list = bytes.iter().position(|b| *b == 0x87).unwrap();
            let last = bytes[list..].iter().position(|b| *b == 0xf6).unwrap() + list + 1;
            let mut changed = bytes.clone();
            changed[list] = 0x86 + fields.len() as u8;
            let fields = fields.iter().map(|is_set| 0xf4 + u8::from(*is_set));
            changed.splice(last..=last, fields);
            EntryMemory::decode(&changed).map(|memory| known(&memory))
        };
        assert_eq!(end(&[false]), Ok(vec![(1, false)]));
        assert_eq!(end(&[true]), Ok(vec![]));
        assert_eq!(end(&[true, true]), Ok(vec![(1, true)]));
        for bad in [&[true, false][..], &[false, true], &[true, true, true]] {
            assert_eq!(end(bad), Err(FormatError::Malformed));
        }
    }

    #[test]
    fn unseen_older_file_cannot_take_a_place() {
        // Every save by an editor may make a new file under the same name.
        let saves = [entry(1, 1, 1), entry(2, 2, 1), entry(3, 3, 1)];
        let mut memory = EntryMemory::default();
        memory.observe(&saves[2], &FILE).unwrap();
        for old in &saves[..2] {
            assert_eq!(memory.observe(old, &FILE), Err(Alarm::Conflict));
        }
        assert_eq!(memory.observe(&saves[2], &FILE), Ok(()));
        // Also after this device has deleted the file.
        memory.removed(&[3; 16]);
        assert_eq!(memory.observe(&saves[0], &FILE), Err(Alarm::Reused));
        assert_eq!(memory.version_at(&[1; 16], &[1; 32]), 3);
        assert_eq!(memory.observe(&entry(4, 4, 1), &FILE), Ok(()));
        let decoded = EntryMemory::decode(&memory.encode()).unwrap();
        assert_eq!(decoded.version_at(&[1; 16], &[1; 32]), 4);
    }

    #[test]
    fn current_place_is_known() {
        let mut memory = EntryMemory::default();
        memory.observe(&entry(1, 2, 2), &FILE).unwrap();
        let leftover = memory.observe(&entry(1, 1, 1), &FILE);
        assert_eq!(leftover, Err(Alarm::Leftover));
        assert_eq!(memory.place_of(&[1; 16]), Some(([1; 16], [2; 32])));
        memory.removed(&[1; 16]);
        assert_eq!(memory.place_of(&[1; 16]), None);
    }

    #[test]
    fn displaced_file_needs_a_version_above_the_current_one() {
        let seen = |last| observe(&[entry(1, 3, 1), entry(2, 5, 1), last]);
        assert_eq!(seen(entry(1, 4, 1)), Err(Alarm::Conflict));
        assert_eq!(seen(entry(1, 5, 1)), Err(Alarm::Conflict));
        assert_eq!(seen(entry(1, 6, 1)), Ok(()));
    }

    #[test]
    fn implausible_version_is_refused() {
        // Otherwise one entry could use up the versions of a file or a name.
        let step = 1 << 32;
        assert_eq!(observe(&[entry(1, step, 1)]), Ok(()));
        assert_eq!(observe(&[entry(1, step + 1, 1)]), Err(Alarm::Conflict));
        let after = |last| observe(&[entry(1, 10, 1), last]);
        assert_eq!(after(entry(1, 10 + step, 1)), Ok(()));
        assert_eq!(after(entry(1, 11 + step, 1)), Err(Alarm::Conflict));
        assert_eq!(after(entry(1, 10 + step, 2)), Ok(()));
        assert_eq!(after(entry(2, u64::MAX, 1)), Err(Alarm::Conflict));
    }

    #[test]
    fn free_name_is_told_apart_from_a_conflict() {
        // A lock file of a device that has not seen the earlier ones.
        let mut memory = EntryMemory::default();
        memory.observe(&entry(1, 3, 1), &FILE).unwrap();
        memory.removed(&[1; 16]);
        let lock = entry(2, 1, 1);
        assert_eq!(memory.observe(&lock, &FILE), Err(Alarm::Reused));
        memory.accept(&lock, &FILE);
        assert_eq!(memory.observe(&lock, &FILE), Ok(()));
        assert_eq!(memory.observe(&entry(2, 2, 1), &FILE), Ok(()));
        assert_eq!(memory.version_at(&[1; 16], &[1; 32]), 3);

        // A known file moved onto a name that another file has left.
        let mut memory = EntryMemory::default();
        memory.observe(&entry(1, 5, 1), &FILE).unwrap();
        memory.observe(&entry(1, 6, 2), &FILE).unwrap();
        memory.observe(&entry(2, 1, 3), &FILE).unwrap();
        assert_eq!(memory.observe(&entry(2, 2, 1), &FILE), Err(Alarm::Reused));
        // The deleted file itself is still a rollback.
        memory.removed(&[1; 16]);
        let back = memory.observe(&entry(1, 6, 2), &FILE);
        assert_eq!(back, Err(Alarm::Rollback));
    }

    #[test]
    fn free_name_does_not_hide_a_conflict() {
        let dir = |n| EntryMeta::Directory {
            dir_id: [n; 16],
            mtime_ms: 0,
        };
        let mut memory = EntryMemory::default();
        memory.observe(&entry(1, 3, 1), &FILE).unwrap();
        memory.removed(&[1; 16]);
        memory.observe(&entry(2, 1, 2), &dir(7)).unwrap();
        let copy = memory.observe(&entry(3, 1, 1), &dir(7));
        assert_eq!(copy, Err(Alarm::Conflict));
    }

    const PLACE: ([u8; 16], [u8; 32]) = ([1; 16], [1; 32]);

    fn used(memory: &EntryMemory, file_id: u8, place: u8) -> u64 {
        memory.used_version(&[file_id; 16], &PLACE.0, &[place; 32])
    }

    #[test]
    fn signed_version_is_not_used_again() {
        let mut memory = EntryMemory::default();
        memory.observe(&entry(1, 3, 1), &FILE).unwrap();
        assert_eq!((used(&memory, 1, 1), used(&memory, 2, 1)), (3, 3));
        memory.reserve(&entry(1, 5, 1));
        // A file at this place, and this file elsewhere.
        assert_eq!((used(&memory, 2, 1), used(&memory, 1, 2)), (5, 5));
        assert_eq!(used(&memory, 2, 2), 0);
        // Never goes back.
        memory.reserve(&entry(1, 4, 1));
        assert_eq!(used(&memory, 1, 1), 5);
        memory.observe(&entry(1, 4, 1), &FILE).unwrap();
        assert_eq!((used(&memory, 1, 1), used(&memory, 1, 2)), (5, 5));
        // Seen: nothing is left to keep.
        memory.observe(&entry(1, 5, 1), &FILE).unwrap();
        assert!(memory.reserved_files.is_empty() && memory.reserved_places.is_empty());
        assert_eq!(used(&memory, 1, 1), 5);
    }

    #[test]
    fn reserved_version_raises_no_alarm() {
        // The write was interrupted after the header was stored.
        let mut memory = EntryMemory::default();
        memory.reserve(&entry(1, 1, 1));
        assert_eq!(memory.version_at(&PLACE.0, &PLACE.1), 0);
        assert_eq!(memory.observe(&entry(1, 1, 1), &FILE), Ok(()));
        memory.reserve(&entry(2, 2, 1));
        assert_eq!(memory.observe(&entry(2, 2, 1), &FILE), Ok(()));
        // Or before it, and another device was faster.
        memory.reserve(&entry(2, 3, 1));
        assert_eq!(memory.observe(&entry(3, 3, 1), &FILE), Ok(()));
    }

    #[test]
    fn saved_changes_add_up_to_the_whole() {
        let dir = |n| EntryMeta::Directory {
            dir_id: [n; 16],
            mtime_ms: 0,
        };
        let steps: [&dyn Fn(&mut EntryMemory); 11] = [
            &|m| m.observe(&entry(1, 1, 1), &FILE).unwrap(),
            &|m| m.observe(&entry(2, 2, 1), &FILE).unwrap(),
            &|m| m.observe(&entry(3, 1, 3), &dir(7)).unwrap(),
            &|m| m.observe(&entry(3, 2, 4), &dir(7)).unwrap(),
            &|m| m.accept(&entry(4, 1, 5), &dir(7)),
            &|m| m.removed(&[2; 16]),
            &|m| m.reserve(&entry(5, 1, 6)),
            &|m| m.reserve(&entry(2, 9, 1)),
            &|m| m.observe(&entry(5, 1, 6), &FILE).unwrap(),
            &|m| m.accept(&entry(1, 1, 1), &FILE),
            &|m| m.observe(&entry(2, 9, 1), &FILE).unwrap(),
        ];
        // Saved after every step, and only at some of them.
        for period in 1..=4 {
            let mut memory = EntryMemory::default();
            let mut parts = vec![memory.encode()];
            assert_eq!(memory.changes(), None);
            for (i, step) in steps.iter().enumerate() {
                step(&mut memory);
                let change = memory.changes().expect("every step changes something");
                if i % period == 0 {
                    parts.push(change);
                    memory.mark_saved();
                    assert_eq!(memory.changes(), None);
                    let restored = EntryMemory::restore(parts.iter().map(|p| &p[..]));
                    assert!(restored.unwrap() == memory, "step {i}, period {period}");
                }
            }
        }
    }

    #[test]
    fn nothing_new_is_not_a_change() {
        let mut memory = EntryMemory::default();
        for e in [entry(1, 1, 1), entry(2, 1, 2)] {
            memory.observe(&e, &FILE).unwrap();
        }
        memory.removed(&[2; 16]);
        memory.mark_saved();
        memory.observe(&entry(1, 1, 1), &FILE).unwrap();
        memory.removed(&[2; 16]);
        memory.removed(&[9; 16]);
        assert!(memory.observe(&entry(2, 1, 2), &FILE).is_err());
        assert_eq!(memory.changes(), None);
        // Only what has changed is written again.
        let whole = memory.encode().len();
        memory.observe(&entry(1, 2, 1), &FILE).unwrap();
        assert!(memory.changes().unwrap().len() < whole * 2 / 3);
    }

    #[test]
    fn version_is_not_used_again_after_a_human_took_an_older_entry() {
        let mut memory = EntryMemory::default();
        let mut parts = vec![memory.encode()];
        memory.observe(&entry(1, 3, 1), &FILE).unwrap();
        memory.reserve(&entry(1, 6, 2));
        parts.extend(memory.changes());
        memory.mark_saved();
        memory.observe(&entry(1, 7, 2), &FILE).unwrap();
        parts.extend(memory.changes());
        memory.mark_saved();
        memory.accept(&entry(1, 3, 1), &FILE);
        parts.extend(memory.changes());
        memory.mark_saved();
        // Other devices have seen version 7.
        assert_eq!((used(&memory, 1, 1), used(&memory, 1, 3)), (7, 7));
        assert!(EntryMemory::restore(parts.iter().map(|p| &p[..])).unwrap() == memory);
        assert!(EntryMemory::decode(&memory.encode()).unwrap() == memory);
        // It does not keep the accepted entry from being used.
        assert_eq!(memory.observe(&entry(1, 3, 1), &FILE), Ok(()));
        memory.observe(&entry(1, 8, 1), &FILE).unwrap();
        assert_eq!(used(&memory, 1, 3), 0);
    }

    #[test]
    fn version_seen_already_needs_no_reservation() {
        let mut memory = EntryMemory::default();
        memory.observe(&entry(1, 3, 1), &FILE).unwrap();
        memory.mark_saved();
        memory.reserve(&entry(1, 3, 1));
        assert_eq!(memory.changes(), None);
    }

    proptest::proptest! {
        #[test]
        fn saved_parts_restore_the_same_memory(
            steps in proptest::collection::vec((0..5, 1..4u8, 1..4u8, 1..9u64), 1..40),
        ) {
            let mut memory = EntryMemory::default();
            let mut parts = vec![memory.encode()];
            for (step, file_id, place, version) in steps {
                let entry = entry(file_id, version, place);
                let meta = match file_id {
                    1 => FILE,
                    _ => EntryMeta::Directory { dir_id: [7; 16], mtime_ms: 0 },
                };
                match step {
                    0 => drop(memory.observe(&entry, &meta)),
                    1 => memory.accept(&entry, &meta),
                    2 => memory.removed(&[file_id; 16]),
                    3 => memory.reserve(&entry),
                    _ => {
                        parts.extend(memory.changes());
                        memory.mark_saved();
                        let restored = EntryMemory::restore(parts.iter().map(|p| &p[..]));
                        assert!(restored.unwrap() == memory);
                        assert!(EntryMemory::decode(&memory.encode()).unwrap() == memory);
                    }
                }
            }
        }
    }
}
