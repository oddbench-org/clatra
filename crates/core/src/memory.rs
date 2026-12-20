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
        let owner = record.dir_id.and_then(|dir| self.directories.get(&dir));
        if owner.is_some_and(|owner| *owner != id) {
            return Err(Alarm::Conflict);
        }
        self.remember(id, record);
        Ok(())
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
        cbor::encode(vec![MEMORY_VERSION.into(), Value::Array(records.collect())])
    }

    pub fn decode(bytes: &[u8]) -> Result<EntryMemory, FormatError> {
        let mut f = cbor::decode(bytes)?;
        if f.int::<u8>()? != MEMORY_VERSION {
            return Err(FormatError::Malformed);
        }
        let mut list = f.nested()?;
        f.finish()?;
        let mut memory = EntryMemory::default();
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
            if !in_order || taken {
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
        let (a, b) = (entry(1, 3, 1), entry(2, 1, 1));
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
            entry(2, 1, 1),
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
        assert_eq!(memory.observe(&entry(2, 1, 1), &dir), Err(Alarm::Conflict));
        let other = EntryMeta::Directory {
            dir_id: [8; 16],
            mtime_ms: 0,
        };
        assert_eq!(memory.observe(&entry(2, 1, 1), &other), Ok(()));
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
        memory.observe(&entry(2, 1, 1), &FILE).unwrap();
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
        assert!(changed(&|r| r.dir_id = Some([7; 16])));
        assert!(!changed(&|r| {
            r.place = place;
            r.superseded = true;
        }));
        // The same records in the other order.
        let one = |e: &EntryFile| {
            let mut memory = EntryMemory::default();
            memory.observe(e, &FILE).unwrap();
            memory.encode().split_off(3)
        };
        let (first, second) = (one(&entry(1, 1, 1)), one(&entry(2, 1, 2)));
        let head = [0x82, MEMORY_VERSION, 0x82];
        let in_order = [&head[..], &first, &second].concat();
        let swapped = [&head[..], &second, &first].concat();
        assert!(EntryMemory::decode(&in_order).is_ok());
        assert!(EntryMemory::decode(&swapped).is_err());
    }
}
