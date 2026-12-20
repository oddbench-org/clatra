//! What the device remembers about entries, to notice a rollback.

//!
//! The memory is not secret, but it must be kept outside the synced folder and
//! whole: without it the device cannot tell an old file from a current one.

use std::collections::BTreeMap;

use ciborium::Value;
use sha2::{Digest, Sha256};

use crate::{
    cbor,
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
    /// Deleted by this device, or another file was seen at its place.
    superseded: bool,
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
}

impl EntryMemory {
    /// Compares an entry with what was seen before and remembers it. Call only
    /// for entries returned by [`crate::entry::open_entry`], and after every
    /// own write.
    pub fn observe(&mut self, entry: &EntryFile, meta: &EntryMeta) -> Result<(), Alarm> {
        let id = entry.header.file_id;
        let record = Record::of(entry, meta);
        if let Some(known) = self.records.get(&id) {
            if known.superseded && record.version <= known.version {
                return Err(Alarm::Rollback);
            }
            if record.version < known.version {
                return Err(if record.place == known.place {
                    Alarm::Rollback
                } else {
                    Alarm::Leftover
                });
            }
            if record.version == known.version && record.hash != known.hash {
                return Err(Alarm::Conflict);
            }
        }
        let known = self.records.get(&id);
        let at_place = self.version_at(&record.place.0, &record.place.1);
        let latest = known.map_or(at_place, |k| k.version.max(at_place));
        if record.version.saturating_sub(latest) > MAX_STEP {
            return Err(Alarm::Conflict);
        }
        let owner = record.dir_id.and_then(|dir| self.directories.get(&dir));
        if owner.is_some_and(|owner| *owner != id) {
            return Err(Alarm::Conflict);
        }
        // Otherwise somebody could put back a file from before the current one
        // was saved under this name, if this device has never seen it.
        let occupant = self.places.get(&record.place);
        if occupant != Some(&id) && record.version <= at_place {
            return Err(match occupant {
                Some(_) => Alarm::Conflict,
                None => Alarm::Reused,
            });
        }
        self.remember(id, record);
        Ok(())
    }

    /// Latest version seen at a place, 0 if none. A new entry there needs a
    /// higher one, whatever file was there before.
    pub fn version_at(&self, dir_id: &[u8; 16], enc_name_hash: &[u8; 32]) -> u64 {
        let version = self.versions.get(&(*dir_id, *enc_name_hash));
        version.copied().unwrap_or(0)
    }

    /// Where the current entry of a file was seen: directory id and hash of
    /// the encrypted name. After [`Alarm::Leftover`] look there; if it is gone,
    /// warn about a rollback.
    pub fn place_of(&self, file_id: &[u8; 16]) -> Option<([u8; 16], [u8; 32])> {
        let record = self.records.get(file_id).filter(|r| !r.superseded);
        record.map(|r| r.place)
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

    /// Call when this device deletes an entry.
    pub fn removed(&mut self, file_id: &[u8; 16]) {
        if let Some(record) = self.records.get_mut(file_id) {
            record.superseded = true;
            let (place, dir_id) = (record.place, record.dir_id);
            self.forget_position(file_id, &place, dir_id);
        }
    }

    fn remember(&mut self, id: [u8; 16], record: Record) {
        if let Some(old) = self.records.get(&id) {
            let (place, dir_id) = (old.place, old.dir_id);
            self.forget_position(&id, &place, dir_id);
        }
        if let Some(occupant) = self.places.get(&record.place).copied() {
            self.removed(&occupant);
        }
        self.places.insert(record.place, id);
        let version = self.versions.entry(record.place).or_default();
        *version = record.version.max(*version);
        if let Some(dir_id) = record.dir_id {
            self.directories.insert(dir_id, id);
        }
        self.records.insert(id, record);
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
        let records = self.records.iter().map(|(id, r)| {
            Value::Array(vec![
                cbor::bytes(id),
                r.version.into(),
                cbor::bytes(&r.hash),
                cbor::bytes(&r.place.0),
                cbor::bytes(&r.place.1),
                r.dir_id.map_or(Value::Null, |d| cbor::bytes(&d)),
                r.superseded.into(),
            ])
        });
        let versions = self.versions.iter().map(|((dir_id, name), version)| {
            Value::Array(vec![
                cbor::bytes(dir_id),
                cbor::bytes(name),
                (*version).into(),
            ])
        });
        cbor::encode(vec![
            MEMORY_VERSION.into(),
            Value::Array(records.collect()),
            Value::Array(versions.collect()),
        ])
    }

    pub fn decode(bytes: &[u8]) -> Result<EntryMemory, FormatError> {
        let mut f = cbor::decode(bytes)?;
        if f.int::<u8>()? != MEMORY_VERSION {
            return Err(FormatError::Malformed);
        }
        let mut list = f.nested()?;
        let mut versions = f.nested()?;
        f.finish()?;
        let mut memory = EntryMemory::default();
        while !versions.is_empty() {
            let mut f = versions.nested()?;
            let (place, version) = ((f.array()?, f.array()?), f.int()?);
            f.finish()?;
            let last = memory.versions.last_key_value();
            if last.is_some_and(|(last, _)| *last >= place) {
                return Err(FormatError::Malformed);
            }
            memory.versions.insert(place, version);
        }
        while !list.is_empty() {
            let mut f = list.nested()?;
            let id = f.array()?;
            let record = Record {
                version: f.int()?,
                hash: f.array()?,
                place: (f.array()?, f.array()?),
                dir_id: f.optional_array()?,
                superseded: f.bool()?,
            };
            f.finish()?;
            let in_order = memory.records.last_key_value().is_none_or(|(k, _)| *k < id);
            let taken = !record.superseded
                && (memory.places.insert(record.place, id).is_some()
                    || record
                        .dir_id
                        .is_some_and(|d| memory.directories.insert(d, id).is_some()));
            let known = memory.versions.get(&record.place);
            if !in_order || taken || known.is_none_or(|v| *v < record.version) {
                return Err(FormatError::Malformed);
            }
            memory.records.insert(id, record);
        }
        Ok(memory)
    }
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
            superseded: false,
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
            r.superseded = true;
        }));
        // The same records in the other order.
        let one = |e: &EntryFile| {
            let mut memory = EntryMemory::default();
            memory.observe(e, &FILE).unwrap();
            let bytes = memory.encode();
            // The last 53 bytes are the only item of the second list.
            let (record, version) = bytes[3..].split_at(bytes.len() - 3 - 53);
            (record[..record.len() - 1].to_vec(), version.to_vec())
        };
        let ((r1, v1), (r2, v2)) = (one(&entry(1, 1, 1)), one(&entry(2, 1, 2)));
        let join = |records: [&[u8]; 2], versions: [&[u8]; 2]| {
            let head = [0x83, MEMORY_VERSION, 0x82];
            let bytes = [&head[..], &records.concat(), &[0x82], &versions.concat()].concat();
            EntryMemory::decode(&bytes).is_ok()
        };
        assert!(join([&r1, &r2], [&v1, &v2]));
        assert!(!join([&r2, &r1], [&v1, &v2]));
        assert!(!join([&r1, &r2], [&v2, &v1]));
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
}
