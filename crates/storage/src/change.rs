//! Changes of entries in the order that survives a crash.

use std::io::{self, ErrorKind};

use sha2::{Digest, Sha256};

use crate::{
    disk::Disk,
    journal::{Draft, Error, Journal, Record},
    store::{BlockFile, Store},
};

/// Where the header of an entry lies, and which one is expected there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place<'a> {
    pub dir_id: [u8; 16],
    /// Encrypted name or its replacement.
    pub name: &'a str,
    /// SHA-256 of the header file that is there now, `None` if there is none.
    pub current: Option<[u8; 32]>,
}

/// How blocks reach the storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    /// At once. Allowed if signed blocks stay as they are: new blocks are
    /// added or the last ones are cut off.
    Storage {
        /// Number of blocks under the current signature.
        signed_blocks: u64,
    },
    /// Through the journal: signed blocks change.
    Journal,
}

/// What became of a change found in the journal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Finished. The entry is the new one.
    Applied { dir_id: [u8; 16], name: String },
    /// Another device has changed or removed the entry meanwhile. Its version
    /// stays; the data is kept in `path`, and a human has to decide.
    Lost {
        dir_id: [u8; 16],
        name: String,
        path: String,
    },
    /// The journal is damaged and was not used; it is kept in `path`.
    Damaged { path: String },
}

/// Changes a storage. Only one may exist for a storage on a device.
#[derive(Clone, Debug)]
pub struct Changes<D, L> {
    store: Store<D>,
    journal: Journal<L>,
}

impl<D: Disk, L: Disk> Changes<D, L> {
    /// The journal goes to the existing directory `dir` of `local`, which has
    /// to lie outside the synced folder. Call [`Changes::recover`] first.
    pub fn new(store: Store<D>, local: L, dir: impl Into<String>) -> Changes<D, L> {
        Changes {
            store,
            journal: Journal::new(local, dir.into()),
        }
    }

    pub fn store(&self) -> &Store<D> {
        &self.store
    }

    /// Finishes the changes that were interrupted. If this fails, nothing is
    /// lost: call it again, for example when the storage is connected.
    pub fn recover(&self) -> Result<Vec<([u8; 16], Outcome)>, Error> {
        let mut outcomes = Vec::new();
        let sealed = self.journal.sealed()?;
        if !sealed.is_empty() {
            self.journal.flush_names()?;
        }
        for file_id in sealed {
            outcomes.push((file_id, self.finish(&file_id)?));
        }
        Ok(outcomes)
    }

    /// Starts a new version of a file: pass the blocks, then the header.
    pub fn update<'a>(
        &'a self,
        place: Place<'a>,
        blocks: BlockFile,
        via: Via,
    ) -> Result<Update<'a, D, L>, Error> {
        self.check_finished(&blocks.file_id)?;
        self.check(&place)?;
        let draft = match via {
            Via::Journal => Some(self.journal.begin(blocks.file_id)?),
            Via::Storage { .. } => None,
        };
        Ok(Update {
            changes: self,
            place,
            blocks,
            via,
            draft,
            has_written: false,
        })
    }

    /// Stores a header without blocks: for directories, links and signatures.
    pub fn put(&self, place: &Place<'_>, entry: &[u8]) -> Result<(), Error> {
        self.check(place)?;
        let Place { dir_id, name, .. } = place;
        let Err(e) = self.store.put_entry(dir_id, name, entry) else {
            return Ok(());
        };
        match self.current(dir_id, name) {
            Ok(current) if current == place.current => Err(Error::Io(e)),
            _ => Err(Error::Unclear(e)),
        }
    }

    /// Moves an entry: `entry` is its new header for the place `to`. If there
    /// was another file at `to`, pass its blocks as `replaced`.
    ///
    /// After a failure both headers can be there; the one with the higher
    /// version counts, and the other can be deleted.
    pub fn relocate(
        &self,
        from: &Place<'_>,
        to: &Place<'_>,
        entry: &[u8],
        replaced: Option<&BlockFile>,
    ) -> Result<(), Error> {
        if (from.dir_id, from.name) == (to.dir_id, to.name) {
            return Err(Error::Io(ErrorKind::InvalidInput.into()));
        }
        if let Some(blocks) = replaced {
            self.check_finished(&blocks.file_id)?;
        }
        self.check(from)?;
        self.put(to, entry)?;
        self.delete(from, None)?;
        if let Some(blocks) = replaced {
            self.store.remove_blocks(blocks)?;
        }
        Ok(())
    }

    /// Deletes an entry and its blocks. The folder of a directory is removed
    /// separately, see [`Store::remove_directory`].
    pub fn delete(&self, place: &Place<'_>, blocks: Option<&BlockFile>) -> Result<(), Error> {
        if let Some(blocks) = blocks {
            self.check_finished(&blocks.file_id)?;
        }
        self.check(place)?;
        self.store.remove_entry(&place.dir_id, place.name)?;
        if let Some(blocks) = blocks {
            self.store.remove_blocks(blocks)?;
        }
        Ok(())
    }

    fn check_finished(&self, file_id: &[u8; 16]) -> Result<(), Error> {
        if self.journal.has_sealed(file_id)? {
            return Err(Error::Unfinished);
        }
        Ok(())
    }

    /// Between this and the change another program can still replace the
    /// header: file systems have no way to do both at once.
    fn check(&self, place: &Place<'_>) -> Result<(), Error> {
        if self.current(&place.dir_id, place.name)? != place.current {
            return Err(Error::Changed);
        }
        Ok(())
    }

    fn current(&self, dir_id: &[u8; 16], name: &str) -> io::Result<Option<[u8; 32]>> {
        match self.store.read_entry(dir_id, name) {
            Ok(bytes) => Ok(Some(Sha256::digest(bytes).into())),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                // An error if the whole storage is gone, for example because
                // the drive is not connected.
                self.store.configs()?;
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// Makes the change from a sealed journal. Everything is done again, even
    /// if it seems done: it may not have been flushed.
    fn finish(&self, file_id: &[u8; 16]) -> Result<Outcome, Error> {
        let loaded = match self.journal.load(file_id) {
            Err(Error::Damaged) => {
                let path = self.journal.set_aside(file_id)?;
                return Ok(Outcome::Damaged { path });
            }
            result => result?,
        };
        let Record { dir_id, name, .. } = loaded.record;
        let current = self.current(&dir_id, &name)?;
        let is_new = current == Some(Sha256::digest(&loaded.record.entry).into());
        let has_directory = match self.store.entries(&dir_id) {
            Err(e) if e.kind() == ErrorKind::NotFound => false,
            result => result.map(|_| true)?,
        };
        if !has_directory || !(is_new || current == loaded.record.replaces) {
            let path = self.journal.set_aside(file_id)?;
            return Ok(Outcome::Lost { dir_id, name, path });
        }
        let blocks = BlockFile {
            file_id: *file_id,
            sealed_len: loaded.record.sealed_len,
        };
        self.store.create_blocks(&blocks)?;
        for block in &loaded.blocks {
            let sealed = self.journal.read_block(file_id, block)?;
            self.store.write_block(&blocks, block.index, &sealed)?;
        }
        // Also flushes the blocks.
        self.store.cut_blocks(&blocks, loaded.record.blocks_len)?;
        self.store.put_entry(&dir_id, &name, &loaded.record.entry)?;
        self.journal.remove(file_id)?;
        Ok(Outcome::Applied { dir_id, name })
    }
}

/// A new version of a file that is being written. Dropping it leaves the
/// current version in force.
#[must_use]
#[derive(Debug)]
pub struct Update<'a, D: Disk, L: Disk> {
    changes: &'a Changes<D, L>,
    place: Place<'a>,
    blocks: BlockFile,
    via: Via,
    draft: Option<Draft>,
    has_written: bool,
}

impl<D: Disk, L: Disk> Update<'_, D, L> {
    pub fn write_block(&mut self, index: u64, sealed: &[u8]) -> Result<(), Error> {
        let Changes { store, journal } = self.changes;
        match (&mut self.draft, self.via) {
            (Some(draft), _) if sealed.len() <= self.blocks.sealed_len as usize => {
                journal.add_block(draft, index, sealed)?;
            }
            (None, Via::Storage { signed_blocks }) if index >= signed_blocks => {
                if !self.has_written {
                    store.create_blocks(&self.blocks)?;
                }
                store.write_block(&self.blocks, index, sealed)?;
            }
            _ => return Err(Error::Io(ErrorKind::InvalidInput.into())),
        }
        self.has_written = true;
        Ok(())
    }

    /// Puts the new version in force. `blocks_len` is the length of all its
    /// sealed blocks.
    ///
    /// After [`Error::Changed`] data from the journal is kept aside.
    pub fn finish(mut self, entry: &[u8], blocks_len: u64) -> Result<(), Error> {
        let Changes { store, journal } = self.changes;
        let Some(draft) = self.draft.take() else {
            if self.has_written {
                store.sync_blocks(&self.blocks)?;
            }
            self.changes.put(&self.place, entry)?;
            // The new version is in force, so a tail that could not be cut off
            // does no harm.
            let _ = store.cut_blocks(&self.blocks, blocks_len);
            return Ok(());
        };
        let record = Record {
            file_id: self.blocks.file_id,
            sealed_len: self.blocks.sealed_len,
            blocks_len,
            dir_id: self.place.dir_id,
            name: self.place.name.to_string(),
            replaces: self.place.current,
            entry: entry.to_vec(),
        };
        if let Err(e) = journal.seal(draft, &record) {
            // If it was sealed, there is no draft any more.
            let _ = journal.discard(&self.blocks.file_id);
            return Err(e);
        }
        match self.changes.finish(&self.blocks.file_id) {
            Ok(Outcome::Applied { .. }) => Ok(()),
            Ok(Outcome::Lost { .. }) => Err(Error::Changed),
            Ok(Outcome::Damaged { .. }) => Err(Error::Damaged),
            Err(Error::Io(e)) => Err(Error::Pending(e)),
            Err(e) => Err(e),
        }
    }
}

impl<D: Disk, L: Disk> Drop for Update<'_, D, L> {
    fn drop(&mut self) {
        if self.draft.is_some() {
            // Only tidying: `recover` does it too.
            let _ = self.changes.journal.discard(&self.blocks.file_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        layout::ConfigName,
        testing::{Fault, TestDisk},
    };
    use data_encoding::BASE64URL_NOPAD;

    const DIR: [u8; 16] = [1; 16];
    const FILE: BlockFile = BlockFile {
        file_id: [2; 16],
        sealed_len: 4,
    };
    const OTHER: BlockFile = BlockFile {
        file_id: [3; 16],
        sealed_len: 4,
    };
    const JOURNAL: &str = "journal";
    /// More operations than any action here takes, so that no test runs on.
    const LIMIT: usize = 200;
    const OLD: &[u8] = b"old header";
    const NEW: &[u8] = b"new header, longer";
    const FOREIGN: &[u8] = b"header of another device";

    type Test<'a> = Changes<&'a TestDisk, &'a TestDisk>;

    fn name(n: u8) -> String {
        BASE64URL_NOPAD.encode(&[n; 20])
    }

    fn hash(entry: &[u8]) -> [u8; 32] {
        Sha256::digest(entry).into()
    }

    fn at<'a>(name: &'a str, current: Option<&[u8]>) -> Place<'a> {
        Place {
            dir_id: DIR,
            name,
            current: current.map(hash),
        }
    }

    fn changes(disk: &TestDisk) -> Test<'_> {
        Changes::new(Store::new(disk), disk, JOURNAL)
    }

    /// A storage with one file `aaaabbbbcc`.
    fn prepared() -> TestDisk {
        let disk = TestDisk::new();
        disk.create_dir(JOURNAL).unwrap();
        let c = changes(&disk);
        let config = ConfigName::new(0, &[0; 32]);
        c.store().put_config(&config, b"config").unwrap();
        c.store().create_directory(&DIR).unwrap();
        let via = Via::Storage { signed_blocks: 0 };
        write(&c, (None, OLD), via, &[b"aaaa", b"bbbb", b"cc"], 0, 10).unwrap();
        disk.settle();
        disk
    }

    fn write(
        c: &Test<'_>,
        (current, entry): (Option<&[u8]>, &[u8]),
        via: Via,
        blocks: &[&[u8]],
        first: u64,
        len: u64,
    ) -> Result<(), Error> {
        let name = name(1);
        let mut update = c.update(at(&name, current), FILE, via)?;
        for (i, block) in blocks.iter().enumerate() {
            update.write_block(first + i as u64, block)?;
        }
        update.finish(entry, len)
    }

    fn content(c: &Test<'_>) -> Vec<u8> {
        c.store()
            .disk()
            .read(&crate::layout::blocks_path(&FILE.file_id), 99)
            .unwrap()
    }

    fn entry(c: &Test<'_>, n: u8) -> Option<Vec<u8>> {
        c.store().read_entry(&DIR, &name(n)).ok()
    }

    /// Breaks `act` at every operation, then `recover` at every operation, and
    /// calls `check` after a complete `recover`. Covers both a power loss and
    /// a stop of the program alone.
    fn break_everywhere(
        act: impl Fn(&Test<'_>) -> Result<(), Error>,
        check: impl Fn(&Test<'_>, bool),
    ) {
        for step in 0..LIMIT {
            let mut done = false;
            for seed in 0..60 {
                let disk = prepared();
                let c = changes(&disk);
                disk.fail_after(step, Fault::PowerLoss);
                done = act(&c).is_ok();
                if seed % 2 == 0 {
                    disk.restart(seed);
                } else {
                    disk.resume();
                }
                disk.fail_after(seed as usize % 20, Fault::PowerLoss);
                let _ = c.recover();
                disk.restart(seed + 100);
                c.recover().unwrap();
                disk.restart(seed + 200);
                check(&c, done);
                assert_eq!(c.recover().unwrap(), []);
            }
            if done {
                assert!(step > 3);
                return;
            }
        }
        panic!("the action never succeeds");
    }

    #[test]
    fn overwriting_gives_the_old_or_the_new_version() {
        let act = |c: &Test<'_>| write(c, (Some(OLD), NEW), Via::Journal, &[b"AAAA", b"B"], 0, 5);
        break_everywhere(act, |c, done| {
            let is_new = entry(c, 1).unwrap() == NEW;
            assert!(is_new || (!done && entry(c, 1).unwrap() == OLD));
            let expected: &[u8] = if is_new { b"AAAAB" } else { b"aaaabbbbcc" };
            assert_eq!(content(c), expected);
        });
    }

    #[test]
    fn adding_and_cutting_keep_signed_blocks() {
        // The last block is cut off, then two are added after the second.
        let cut = |c: &Test<'_>| {
            let via = Via::Storage { signed_blocks: 3 };
            write(c, (Some(OLD), NEW), via, &[], 0, 8)
        };
        break_everywhere(cut, |c, done| {
            let is_new = entry(c, 1).unwrap() == NEW;
            assert!(is_new || (!done && entry(c, 1).unwrap() == OLD));
            let signed = if is_new { 8 } else { 10 };
            assert_eq!(content(c)[..signed], b"aaaabbbbcc"[..signed]);
        });
        let disk = prepared();
        cut(&changes(&disk)).unwrap();
        assert_eq!(content(&changes(&disk)), b"aaaabbbb");
        let add = |c: &Test<'_>| {
            cut(c)?;
            let via = Via::Storage { signed_blocks: 2 };
            write(c, (Some(NEW), b"third"), via, &[b"dddd", b"e"], 2, 13)
        };
        break_everywhere(add, |c, done| {
            let entry = entry(c, 1).unwrap();
            let expected: &[u8] = match &*entry {
                b"third" => b"aaaabbbbdddde",
                NEW => b"aaaabbbb",
                _ => b"aaaabbbbcc",
            };
            assert!(!done || entry == b"third");
            assert_eq!(&content(c)[..expected.len()], expected);
        });
    }

    #[test]
    fn signed_blocks_are_changed_only_through_the_journal() {
        let disk = prepared();
        let c = changes(&disk);
        let via = Via::Storage { signed_blocks: 3 };
        let result = write(&c, (Some(OLD), NEW), via, &[b"xx"], 2, 10);
        assert!(matches!(result, Err(Error::Io(e)) if e.kind() == ErrorKind::InvalidInput));
        let result = write(&c, (Some(OLD), NEW), Via::Journal, &[b"12345"], 0, 10);
        assert!(matches!(result, Err(Error::Io(e)) if e.kind() == ErrorKind::InvalidInput));
        assert_eq!(
            (content(&c), entry(&c, 1).unwrap()),
            (b"aaaabbbbcc".to_vec(), OLD.to_vec())
        );
        // An abandoned draft leaves nothing.
        assert_eq!(disk.list(JOURNAL).unwrap(), []);
    }

    /// Stops right after the journal has been sealed.
    fn sealed() -> TestDisk {
        for step in 0..LIMIT {
            let disk = prepared();
            disk.fail_after(step, Fault::PowerLoss);
            let c = changes(&disk);
            let result = write(&c, (Some(OLD), NEW), Via::Journal, &[b"AAAA"], 0, 10);
            disk.restart(0);
            if matches!(result, Err(Error::Pending(_)))
                && c.journal.has_sealed(&FILE.file_id).unwrap()
            {
                assert_eq!(content(&c), b"aaaabbbbcc");
                return disk;
            }
        }
        panic!("the journal is never left sealed")
    }

    #[test]
    fn version_of_another_device_is_not_overwritten() {
        let disk = sealed();
        let c = changes(&disk);
        c.store().put_entry(&DIR, &name(1), FOREIGN).unwrap();
        let outcomes = c.recover().unwrap();
        let [(FILE_ID, Outcome::Lost { path, .. })] = &outcomes[..] else {
            panic!("{outcomes:?}")
        };
        const FILE_ID: [u8; 16] = FILE.file_id;
        assert_eq!(entry(&c, 1).unwrap(), FOREIGN);
        assert_eq!(content(&c), b"aaaabbbbcc");
        // The data is kept.
        let kept = disk.read(path, 999).unwrap();
        assert!(kept.windows(4).any(|w| w == b"AAAA"));
        assert_eq!(c.recover().unwrap(), []);
    }

    #[test]
    fn entry_or_directory_removed_by_another_device_stays_removed() {
        for with_directory in [false, true] {
            let disk = sealed();
            let c = changes(&disk);
            c.store().remove_entry(&DIR, &name(1)).unwrap();
            if with_directory {
                c.store().remove_directory(&DIR).unwrap();
            }
            let outcomes = c.recover().unwrap();
            assert!(matches!(outcomes[..], [(_, Outcome::Lost { .. })]));
            assert_eq!(entry(&c, 1), None);
        }
    }

    #[test]
    fn journal_waits_for_a_missing_storage() {
        let disk = sealed();
        let c = changes(&disk);
        let empty = TestDisk::new();
        let disconnected = Changes::new(Store::new(&empty), &disk, JOURNAL);
        assert!(matches!(disconnected.recover(), Err(Error::Io(_))));
        assert_eq!(c.recover().unwrap().len(), 1);
        assert_eq!(content(&c), b"AAAAbbbbcc");
    }

    #[test]
    fn unfinished_change_blocks_the_next_one() {
        let disk = sealed();
        let c = changes(&disk);
        let via = Via::Storage { signed_blocks: 3 };
        for via in [via, Via::Journal] {
            let result = write(&c, (Some(OLD), NEW), via, &[], 0, 10);
            assert!(matches!(result, Err(Error::Unfinished)));
        }
        let (one, two) = (name(1), name(2));
        let place = at(&one, Some(OLD));
        let result = c.delete(&place, Some(&FILE));
        assert!(matches!(result, Err(Error::Unfinished)));
        let result = c.relocate(&at(&two, None), &place, NEW, Some(&FILE));
        assert!(matches!(result, Err(Error::Unfinished)));
    }

    #[test]
    fn damaged_journal_is_not_used() {
        let disk = sealed();
        let names = disk.list(JOURNAL).unwrap();
        let path = format!("{JOURNAL}/{}", names[0].0);
        let good = disk.read(&path, 999).unwrap();
        let damage = |bytes: &[u8]| {
            let disk = prepared();
            disk.create(&path, bytes).unwrap();
            let c = changes(&disk);
            let outcomes = c.recover().unwrap();
            assert!(matches!(outcomes[..], [(_, Outcome::Damaged { .. })]));
            assert_eq!(
                (content(&c), entry(&c, 1).unwrap()),
                (b"aaaabbbbcc".to_vec(), OLD.to_vec())
            );
        };
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 1;
            damage(&bad);
            damage(&good[..i]);
            // Cut, but with a matching checksum.
            let cut = &good[..i];
            if i < good.len() - 32 - NEW.len() {
                damage(&[cut, &Sha256::digest(cut)].concat());
            }
        }
        damage(&[&good[..], b"x"].concat());
        // Another format or an unknown part, also with a matching checksum.
        for i in [0, 16] {
            let mut bad = good[..good.len() - 32].to_vec();
            bad[i] = 9;
            damage(&[&bad[..], &Sha256::digest(&bad)].concat());
        }
        // The journal of one file under the name of another.
        let disk = prepared();
        let path = path.replace("02", "03");
        disk.create(&path, &good).unwrap();
        let outcomes = changes(&disk).recover().unwrap();
        assert!(matches!(outcomes[..], [(_, Outcome::Damaged { .. })]));
    }

    #[test]
    fn interrupted_draft_is_removed() {
        let disk = prepared();
        let c = changes(&disk);
        disk.fail_after(2, Fault::PowerLoss);
        assert!(write(&c, (Some(OLD), NEW), Via::Journal, &[b"AAAA"], 0, 10).is_err());
        disk.resume();
        assert_eq!(disk.list(JOURNAL).unwrap().len(), 1);
        assert_eq!(c.recover().unwrap(), []);
        assert_eq!(disk.list(JOURNAL).unwrap(), []);
    }

    #[test]
    fn new_file_in_a_removed_directory_is_kept_aside() {
        let disk = prepared();
        let c = changes(&disk);
        let name = name(2);
        let mut update = c.update(at(&name, None), OTHER, Via::Journal).unwrap();
        update.write_block(0, b"data").unwrap();
        c.store().remove_entry(&DIR, &self::name(1)).unwrap();
        c.store().remove_directory(&DIR).unwrap();
        assert!(matches!(update.finish(NEW, 4), Err(Error::Changed)));
        let kept = disk.list(JOURNAL).unwrap();
        assert!(kept.len() == 1 && kept[0].0.ends_with(".lost"));
        assert!(c.store().blocks_len(&OTHER).is_err());
    }

    #[test]
    fn foreign_version_is_noticed_before_any_change() {
        let disk = prepared();
        let c = changes(&disk);
        c.store().put_entry(&DIR, &name(1), FOREIGN).unwrap();
        let via = Via::Storage { signed_blocks: 3 };
        let result = write(&c, (Some(OLD), NEW), via, &[b"dd"], 3, 14);
        assert!(matches!(result, Err(Error::Changed)));
        let (one, two) = (name(1), name(2));
        let (place, free) = (at(&one, Some(OLD)), at(&two, None));
        assert!(matches!(c.put(&place, NEW), Err(Error::Changed)));
        assert!(matches!(c.delete(&place, Some(&FILE)), Err(Error::Changed)));
        let moved = c.relocate(&place, &free, NEW, None);
        assert!(matches!(moved, Err(Error::Changed)));
        let onto = c.relocate(&at(&one, Some(FOREIGN)), &at(&two, Some(OLD)), NEW, None);
        assert!(matches!(onto, Err(Error::Changed)));
        assert_eq!(
            (entry(&c, 1).unwrap(), entry(&c, 2)),
            (FOREIGN.to_vec(), None)
        );
        assert_eq!(content(&c), b"aaaabbbbcc");
    }

    #[test]
    fn foreign_version_during_writing_is_noticed() {
        for via in [Via::Journal, Via::Storage { signed_blocks: 3 }] {
            let disk = prepared();
            let c = changes(&disk);
            let name = name(1);
            let mut update = c.update(at(&name, Some(OLD)), FILE, via).unwrap();
            update.write_block(3, b"d").unwrap();
            c.store().put_entry(&DIR, &name, FOREIGN).unwrap();
            assert!(matches!(update.finish(NEW, 13), Err(Error::Changed)));
            assert_eq!(entry(&c, 1).unwrap(), FOREIGN);
        }
    }

    #[test]
    fn moving_never_loses_the_entry() {
        let (one, two) = (name(1), name(2));
        let act = |c: &Test<'_>| {
            c.store().create_blocks(&OTHER)?;
            c.put(&at(&two, None), FOREIGN)?;
            let (from, to) = (at(&one, Some(OLD)), at(&two, Some(FOREIGN)));
            c.relocate(&from, &to, NEW, Some(&OTHER))
        };
        break_everywhere(act, |c, done| {
            let (old, new) = (entry(c, 1), entry(c, 2));
            assert!(old.as_deref() == Some(OLD) || new.as_deref() == Some(NEW));
            assert!(!done || (old.is_none() && new.as_deref() == Some(NEW)));
            // Blocks of the replaced file go after its header.
            let has_other = c.store().blocks_len(&OTHER).is_ok();
            assert!(has_other || new.as_deref() != Some(FOREIGN));
            assert!(!done || !has_other);
            assert_eq!(content(c), b"aaaabbbbcc");
        });
        let disk = prepared();
        let place = at(&one, Some(OLD));
        assert!(changes(&disk).relocate(&place, &place, NEW, None).is_err());
        assert_eq!(entry(&changes(&disk), 1).unwrap(), OLD);
    }

    #[test]
    fn deleting_removes_the_header_first() {
        let one = name(1);
        let act = |c: &Test<'_>| {
            c.put(&at(&one, Some(OLD)), NEW)?;
            c.delete(&at(&one, Some(NEW)), Some(&FILE))
        };
        break_everywhere(act, |c, done| {
            let has_blocks = c.store().blocks_len(&FILE).is_ok();
            assert!(has_blocks || entry(c, 1).is_none());
            assert!(!done || (!has_blocks && entry(c, 1).is_none()));
        });
    }

    #[test]
    fn failed_operation_is_reported_and_can_be_repeated() {
        let act = |c: &Test<'_>, via| match via {
            Via::Journal => write(c, (Some(OLD), NEW), via, &[b"AAAA"], 0, 10),
            _ => write(c, (Some(OLD), NEW), via, &[b"bb"], 3, 14),
        };
        for via in [Via::Journal, Via::Storage { signed_blocks: 3 }] {
            for is_read in [false, true] {
                for step in 0..LIMIT {
                    let disk = prepared();
                    let c = changes(&disk);
                    if is_read {
                        disk.fail_read_after(step);
                    } else {
                        disk.fail_after(step, Fault::Once);
                    }
                    let result = act(&c, via);
                    let is_complete = disk.resume();
                    match result {
                        Ok(()) => {}
                        Err(Error::Pending(_)) => {
                            let outcomes = c.recover().unwrap();
                            assert!(matches!(outcomes[..], [(_, Outcome::Applied { .. })]));
                        }
                        Err(Error::Unclear(_)) => {
                            let current = entry(&c, 1).unwrap();
                            c.put(&at(&name(1), Some(&current)), NEW).unwrap();
                        }
                        Err(Error::Io(_)) => {
                            assert_eq!(disk.list(JOURNAL).unwrap(), []);
                            assert_eq!(entry(&c, 1).unwrap(), OLD);
                            act(&c, via).unwrap();
                        }
                        Err(e) => panic!("{e:?}"),
                    }
                    disk.restart(step as u64);
                    // A journal whose removal was not flushed is repeated.
                    for (_, outcome) in c.recover().unwrap() {
                        assert!(matches!(outcome, Outcome::Applied { .. }));
                    }
                    assert_eq!(entry(&c, 1).unwrap(), NEW);
                    let first = if via == Via::Journal {
                        b"AAAA"
                    } else {
                        b"aaaa"
                    };
                    assert_eq!(&content(&c)[..4], first);
                    assert!(step < LIMIT - 1);
                    if is_complete {
                        assert!(step > 2);
                        break;
                    }
                }
            }
        }
    }
}
