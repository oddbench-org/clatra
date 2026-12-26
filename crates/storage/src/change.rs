//! Changes of entries in the order that survives a crash.

use std::{
    collections::BTreeSet,
    io::{self, ErrorKind},
    sync::{Arc, Mutex, PoisonError},
};

use sha2::{Digest, Sha256};

use crate::{
    disk::{Disk, none_failed_since},
    journal::{Draft, Error, Journal, Loaded, Record},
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
    /// File of the entry. No other change of it may be unfinished.
    pub file_id: [u8; 16],
}

/// Blocks of the current version of a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signed {
    /// Length of a full sealed block.
    pub sealed_len: u32,
    /// Length of all sealed blocks under the current signature, 0 for a new
    /// file.
    pub len: u64,
}

/// How blocks reach the storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    /// At once. Allowed if signed blocks stay as they are and new ones are
    /// added after a full block.
    Storage,
    /// Through the journal: signed blocks change or are cut off.
    Journal,
}

/// What became of a change found in the journal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Finished. The entry is the new one.
    Applied { dir_id: [u8; 16], name: String },
    /// Another device has changed or removed the entry meanwhile, or whoever
    /// signed the new version may not write any more. What is in the storage
    /// stays; the sealed data is kept in `path`, and nothing reads it.
    Lost {
        dir_id: [u8; 16],
        name: String,
        path: String,
    },
    /// The journal is damaged and was not used; it is kept in `path`.
    Damaged { path: String },
}

/// Changes a storage. There may be only one for a storage on a device, with
/// its clones.
#[derive(Clone, Debug)]
pub struct Changes<D, L> {
    pub(crate) store: Store<D>,
    pub(crate) journal: Journal<L>,
    busy: Arc<Mutex<Busy>>,
}

/// What is being changed right now.
#[derive(Debug, Default)]
struct Busy {
    files: BTreeSet<[u8; 16]>,
    places: BTreeSet<([u8; 16], String)>,
    is_recovering: bool,
}

/// Exclusive right to change files and places, until dropped.
#[derive(Debug)]
pub(crate) struct Claim {
    busy: Arc<Mutex<Busy>>,
    /// Only what this claim has added.
    own: Busy,
}

impl Claim {
    fn take(busy: &Arc<Mutex<Busy>>, own: Busy) -> Result<Claim, Error> {
        // The sets stay usable whatever happened to another thread.
        let mut all = busy.lock().unwrap_or_else(PoisonError::into_inner);
        let is_idle = all.files.is_empty() && all.places.is_empty();
        let is_free = all.files.is_disjoint(&own.files) && all.places.is_disjoint(&own.places);
        if all.is_recovering || !is_free || (own.is_recovering && !is_idle) {
            return Err(Error::Busy);
        }
        all.files.extend(&own.files);
        all.places.extend(own.places.iter().cloned());
        all.is_recovering = own.is_recovering;
        drop(all);
        Ok(Claim {
            busy: Arc::clone(busy),
            own,
        })
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let mut all = self.busy.lock().unwrap_or_else(PoisonError::into_inner);
        all.files.retain(|file| !self.own.files.contains(file));
        all.places.retain(|place| !self.own.places.contains(place));
        if self.own.is_recovering {
            all.is_recovering = false;
        }
    }
}

/// See [`Changes::unfinished`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unfinished {
    pub dir_id: [u8; 16],
    pub name: String,
    /// The content of the header.
    pub entry: Vec<u8>,
}

impl<D: Disk, L: Disk> Changes<D, L> {
    /// The journal goes to the existing directory `dir` of `local`, which has
    /// to lie outside the synced folder. Call [`Changes::recover`] first.
    pub fn new(store: Store<D>, local: L, dir: impl Into<String>) -> Changes<D, L> {
        Changes {
            store,
            journal: Journal::new(local, dir.into()),
            busy: Arc::default(),
        }
    }

    pub fn store(&self) -> &Store<D> {
        &self.store
    }

    /// Finishes the changes that were interrupted. Each one is passed to `done`
    /// as soon as it is made, and only then its journal is cleared. If anything
    /// fails, nothing is lost: call it again, for example when the storage is
    /// connected. One that `done` has refused is then made and passed again.
    ///
    /// `counts` is asked about each header that is not in the storage yet: whoever
    /// signed it may have lost the right to write files since. Then the version
    /// in the storage stays, and this one is [`Outcome::Lost`].
    ///
    /// The program can stop before it has shown the outcomes, so show also
    /// what [`Changes::kept`] returns. `Busy` while anything is being changed.
    pub fn recover<E: From<Error>>(
        &self,
        counts: impl Fn(&[u8]) -> bool,
        mut done: impl FnMut([u8; 16], Outcome) -> Result<(), E>,
    ) -> Result<(), E> {
        let _claim = self.claim_all()?;
        let sealed = self.journal.sealed().map_err(Error::Io)?;
        if !sealed.is_empty() {
            self.journal.flush_names().map_err(Error::Io)?;
        }
        for file_id in sealed {
            let outcome = self.apply(&file_id, &counts)?;
            let is_applied = matches!(outcome, Outcome::Applied { .. });
            done(file_id, outcome)?;
            if is_applied {
                self.journal.remove(&file_id);
            }
        }
        Ok(())
    }

    /// Whether [`Changes::recover`] or [`Changes::recover_groups`] has something
    /// to do. Only looks.
    pub fn is_unfinished(&self) -> Result<bool, Error> {
        Ok(self.journal.has_work()?)
    }

    /// The headers of the single changes that [`Changes::recover`] would finish, each with
    /// its directory and its name there. Only looks, and leaves out what it cannot read.
    pub fn unfinished(&self) -> Result<Vec<Unfinished>, Error> {
        let sealed = self.journal.sealed()?.into_iter();
        let loaded = sealed.map(|file_id| self.journal.load(&self.journal.sealed_path(&file_id)));
        let records = loaded.flatten().map(|loaded| loaded.record);
        let unfinished = records.map(|one| Unfinished {
            dir_id: one.dir_id,
            name: one.name,
            entry: one.entry,
        });
        Ok(unfinished.collect())
    }

    /// Keeps every change away, until dropped.
    pub(crate) fn claim_all(&self) -> Result<Claim, Error> {
        let own = Busy {
            is_recovering: true,
            ..Busy::default()
        };
        Claim::take(&self.busy, own)
    }

    /// Journals that were not used and wait for a human, from this and earlier
    /// runs: see [`Outcome::Lost`] and [`Outcome::Damaged`].
    pub fn kept(&self) -> Result<Vec<Outcome>, Error> {
        let mut kept = Vec::new();
        for path in self.journal.kept()? {
            kept.push(match self.journal.load(&path) {
                Ok(Loaded { record, .. }) => Outcome::Lost {
                    dir_id: record.dir_id,
                    name: record.name,
                    path,
                },
                Err(Error::Damaged) => Outcome::Damaged { path },
                Err(e) => return Err(e),
            });
        }
        Ok(kept)
    }

    /// Starts a new version of a file: pass the blocks, then the header.
    pub fn update<'a>(
        &'a self,
        place: Place<'a>,
        signed: Signed,
        via: Via,
    ) -> Result<Update<'a, D, L>, Error> {
        let claim = self.claim(&[&place], None)?;
        self.check(&place)?;
        let blocks = BlockFile {
            file_id: place.file_id,
            sealed_len: signed.sealed_len,
        };
        let stored = self.stored_len(&blocks)?;
        if stored < signed.len {
            return Err(Error::BlocksMissing);
        }
        if stored > signed.len {
            return Err(Error::ExtraBlocks);
        }
        let failed_before = self.store.disk().failed_flushes();
        let draft = match via {
            Via::Journal => Some(self.journal.begin()?),
            Via::Storage => None,
        };
        Ok(Update {
            changes: self,
            _claim: claim,
            place,
            blocks,
            signed_len: signed.len,
            draft,
            next: 0,
            end: signed.len,
            written: signed.len,
            has_added: false,
            failed_before,
        })
    }

    /// Reserves places with their files, and the file of `replaced`.
    pub(crate) fn claim(
        &self,
        places: &[&Place<'_>],
        replaced: Option<&BlockFile>,
    ) -> Result<Claim, Error> {
        let files = places.iter().map(|p| p.file_id);
        let own = Busy {
            files: files.chain(replaced.map(|b| b.file_id)).collect(),
            places: places
                .iter()
                .map(|p| (p.dir_id, p.name.to_string()))
                .collect(),
            is_recovering: false,
        };
        let claim = Claim::take(&self.busy, own)?;
        for file_id in &claim.own.files {
            if self.journal.has_sealed(file_id)? {
                return Err(Error::Unfinished);
            }
        }
        Ok(claim)
    }

    pub(crate) fn stored_len(&self, blocks: &BlockFile) -> io::Result<u64> {
        match self.store.blocks_len(blocks) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(0),
            result => result,
        }
    }

    /// Stores a header without blocks: for directories, links and signatures.
    pub fn put(&self, place: &Place<'_>, entry: &[u8]) -> Result<(), Error> {
        let _claim = self.claim(&[place], None)?;
        self.replace(place, entry)
    }

    pub(crate) fn replace(&self, place: &Place<'_>, entry: &[u8]) -> Result<(), Error> {
        self.check(place)?;
        let Place { dir_id, name, .. } = place;
        let failed_before = self.store.disk().failed_flushes();
        let stored = self.store.put_entry(dir_id, name, entry);
        let stored = stored.and_then(|()| none_failed_since(self.store.disk(), failed_before));
        let Err(e) = stored else {
            return Ok(());
        };
        match self.current(dir_id, name) {
            Ok(current) if current == place.current => Err(Error::Io(e)),
            _ => Err(Error::Unclear(e)),
        }
    }

    /// Whether the header file at this place is the one of `place`.
    pub fn has(&self, place: &Place<'_>) -> bool {
        self.check(place).is_ok()
    }

    /// Moves an entry: `entry` is its new header for the place `to`. If there
    /// was another file at `to`, pass its blocks as `replaced`.
    ///
    /// After [`Error::Partial`] the new header is in place; the old one, which
    /// has a lower version, or the replaced blocks can be left.
    pub fn relocate(
        &self,
        from: &Place<'_>,
        to: &Place<'_>,
        entry: &[u8],
        replaced: Option<&BlockFile>,
    ) -> Result<(), Error> {
        let is_same_place = (from.dir_id, from.name) == (to.dir_id, to.name);
        if is_same_place || from.file_id != to.file_id {
            return Err(Error::Io(ErrorKind::InvalidInput.into()));
        }
        let _claim = self.claim(&[from, to], replaced)?;
        self.check(from)?;
        self.replace(to, entry)?;
        let tidy = || {
            self.delete_claimed(from, None)?;
            replaced.map_or(Ok(()), |blocks| Ok(self.store.remove_blocks(blocks)?))
        };
        tidy().map_err(|e| match e {
            Error::Partial(e) => Error::Partial(e),
            e => Error::Partial(Box::new(e)),
        })
    }

    /// Deletes an entry and its blocks. The folder of a directory is removed
    /// separately, see [`Store::remove_directory`].
    ///
    /// After [`Error::Partial`] the header is gone, but blocks can be left.
    pub fn delete(&self, place: &Place<'_>, blocks: Option<&BlockFile>) -> Result<(), Error> {
        let _claim = self.claim(&[place], blocks)?;
        self.delete_claimed(place, blocks)
    }

    fn delete_claimed(&self, place: &Place<'_>, blocks: Option<&BlockFile>) -> Result<(), Error> {
        self.check(place)?;
        if let Err(e) = self.store.remove_entry(&place.dir_id, place.name) {
            return Err(match self.current(&place.dir_id, place.name) {
                Ok(current) if current == place.current => Error::Io(e),
                _ => Error::Partial(Box::new(Error::Io(e))),
            });
        }
        if let Some(blocks) = blocks {
            let removed = self.store.remove_blocks(blocks);
            removed.map_err(|e| Error::Partial(Box::new(Error::Io(e))))?;
        }
        Ok(())
    }

    /// Between this and the change another program can still replace the
    /// header: file systems have no way to do both at once.
    pub(crate) fn check(&self, place: &Place<'_>) -> Result<(), Error> {
        if self.current(&place.dir_id, place.name)? != place.current {
            return Err(Error::Changed);
        }
        Ok(())
    }

    pub(crate) fn current(&self, dir_id: &[u8; 16], name: &str) -> io::Result<Option<[u8; 32]>> {
        match self.store.read_entry(dir_id, name) {
            Ok(bytes) => Ok(Some(Sha256::digest(bytes).into())),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                // An error if the whole storage is gone, for example because
                // the drive is not connected.
                self.store.access_files()?;
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// Makes the change from a sealed journal and clears it.
    fn finish(&self, file_id: &[u8; 16]) -> Result<Outcome, Error> {
        // Signed a moment ago.
        let outcome = self.apply(file_id, &|_: &[u8]| true)?;
        if let Outcome::Applied { .. } = outcome {
            self.journal.remove(file_id);
        }
        Ok(outcome)
    }

    /// Makes the change from a sealed journal, which stays. Everything is done
    /// again, even if it seems done: it may not have been flushed.
    fn apply(&self, file_id: &[u8; 16], counts: &impl Fn(&[u8]) -> bool) -> Result<Outcome, Error> {
        let journal = self.journal.sealed_path(file_id);
        let loaded = match self.journal.load(&journal) {
            Ok(loaded) if loaded.record.file_id == *file_id => loaded,
            Ok(_) | Err(Error::Damaged) => {
                let path = self.journal.set_aside(file_id)?;
                return Ok(Outcome::Damaged { path });
            }
            Err(e) => return Err(e),
        };
        let Record {
            dir_id, ref name, ..
        } = loaded.record;
        let current = self.current(&dir_id, name)?;
        let is_new = current == Some(Sha256::digest(&loaded.record.entry).into());
        let has_directory = match self.store.entries(&dir_id) {
            Err(e) if e.kind() == ErrorKind::NotFound => false,
            result => result.map(|_| true)?,
        };
        let blocks = BlockFile {
            file_id: *file_id,
            sealed_len: loaded.record.sealed_len,
        };
        // Without these blocks writing the others would leave a hole. If this
        // is a repetition, the file may have been cut already.
        let needed = loaded.record.signed_len.min(loaded.record.blocks_len);
        let is_whole = self.stored_len(&blocks)? >= needed;
        let may_replace = current == loaded.record.replaces && counts(&loaded.record.entry);
        if !has_directory || !is_whole || !(is_new || may_replace) {
            let path = self.journal.set_aside(file_id)?;
            let name = name.clone();
            return Ok(Outcome::Lost { dir_id, name, path });
        }
        let failed_before = self.store.disk().failed_flushes();
        self.store.create_blocks(&blocks)?;
        for block in &loaded.blocks {
            let sealed = self.journal.read_block(&journal, block)?;
            self.store.write_block(&blocks, block.index, &sealed)?;
        }
        // Also flushes the blocks.
        self.store.cut_blocks(&blocks, loaded.record.blocks_len)?;
        self.store.put_entry(&dir_id, name, &loaded.record.entry)?;
        none_failed_since(self.store.disk(), failed_before)?;
        let name = name.clone();
        Ok(Outcome::Applied { dir_id, name })
    }
}

/// A new version of a file that is being written. Dropping it leaves the
/// current version in force.
#[must_use]
#[derive(Debug)]
pub struct Update<'a, D: Disk, L: Disk> {
    changes: &'a Changes<D, L>,
    /// Released after the `drop` below.
    _claim: Claim,
    place: Place<'a>,
    blocks: BlockFile,
    signed_len: u64,
    draft: Option<Draft>,
    /// Lowest index the next block may have.
    next: u64,
    /// Where the blocks end, the signed ones and those passed here.
    end: u64,
    /// The same without a block that was not written completely.
    written: u64,
    /// Blocks were added to the storage and are not signed yet.
    has_added: bool,
    /// [`Disk::failed_flushes`] before that.
    failed_before: usize,
}

impl<D: Disk, L: Disk> Update<'_, D, L> {
    /// Takes the changed and the new blocks in ascending order.
    pub fn write_block(&mut self, index: u64, sealed: &[u8]) -> Result<(), Error> {
        let Changes { store, journal, .. } = self.changes;
        let invalid = || Error::Io(ErrorKind::InvalidInput.into());
        let start = index.checked_mul(self.blocks.sealed_len.into());
        let start = start.ok_or_else(invalid)?;
        let end = start.checked_add(sealed.len() as u64).ok_or_else(invalid)?;
        if index < self.next || sealed.len() > self.blocks.sealed_len as usize {
            return Err(invalid());
        }
        if let Some(draft) = &mut self.draft {
            journal.add_block(draft, index, sealed)?;
            self.end = end;
        } else {
            // Right after the signed or the previous block, without a hole.
            if start != self.end {
                return Err(invalid());
            }
            if !self.has_added {
                store.create_blocks(&self.blocks)?;
            }
            self.has_added = true;
            // A failed write can leave a part of the block.
            self.end = end;
            store.write_block(&self.blocks, index, sealed)?;
            self.written = end;
        }
        self.next = index + 1;
        Ok(())
    }

    /// Puts the new version in force. `blocks_len` is the length of all its
    /// sealed blocks.
    ///
    /// After [`Error::Changed`] data from the journal is kept, see
    /// [`Changes::kept`].
    pub fn finish(mut self, entry: &[u8], blocks_len: u64) -> Result<(), Error> {
        let Changes { store, journal, .. } = self.changes;
        let is_valid = match self.draft {
            Some(_) => self.next == 0 || self.end <= blocks_len,
            // Cutting after the header could be interrupted.
            None => self.end == blocks_len,
        };
        if !is_valid {
            return Err(Error::Io(ErrorKind::InvalidInput.into()));
        }
        let Some(draft) = self.draft.take() else {
            if self.has_added {
                store.sync_blocks(&self.blocks)?;
                none_failed_since(store.disk(), self.failed_before)?;
            }
            self.changes.replace(&self.place, entry)?;
            self.has_added = false;
            return Ok(());
        };
        let record = Record {
            file_id: self.blocks.file_id,
            sealed_len: self.blocks.sealed_len,
            signed_len: self.signed_len,
            blocks_len,
            dir_id: self.place.dir_id,
            name: self.place.name.to_string(),
            replaces: self.place.current,
            entry: entry.to_vec(),
        };
        journal.seal(draft, &record)?;
        match self.changes.finish(&record.file_id) {
            Ok(Outcome::Applied { .. }) => Ok(()),
            Ok(Outcome::Lost { .. }) => Err(Error::Changed),
            Ok(Outcome::Damaged { .. }) => Err(Error::Damaged),
            Err(Error::Io(e)) => Err(Error::Pending(e)),
            Err(e) => Err(e),
        }
    }
}

impl<D: Disk, L: Disk> Update<'_, D, L> {
    /// Removes the blocks added in vain, if it is sure that they are ours: the
    /// header and the length are as we left them. Otherwise a new version from
    /// another device may have arrived.
    fn take_back(&self) -> Result<(), Error> {
        self.changes.check(&self.place)?;
        let len = self.changes.stored_len(&self.blocks)?;
        if (self.written..=self.end).contains(&len) {
            self.changes
                .store
                .cut_blocks(&self.blocks, self.signed_len)?;
        }
        Ok(())
    }
}

/// Tidying only: what is left after a crash is dealt with elsewhere.
impl<D: Disk, L: Disk> Drop for Update<'_, D, L> {
    fn drop(&mut self) {
        if let Some(draft) = &self.draft {
            self.changes.journal.discard(draft);
        }
        if self.has_added {
            let _ = self.take_back();
        }
    }
}

#[cfg(test)]
impl<D: Disk, L: Disk> Changes<D, L> {
    /// [`Changes::recover`] with all outcomes at the end.
    pub(crate) fn recover_all(&self) -> Result<Vec<([u8; 16], Outcome)>, Error> {
        let mut outcomes = Vec::new();
        let counts = |_: &[u8]| true;
        self.recover(counts, |file_id, outcome| {
            outcomes.push((file_id, outcome));
            Ok::<_, Error>(())
        })?;
        Ok(outcomes)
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
    const CUT: &[u8] = b"cut header";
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
            file_id: FILE.file_id,
        }
    }

    /// The same for another file.
    fn other_at<'a>(name: &'a str, current: Option<&[u8]>) -> Place<'a> {
        Place {
            file_id: OTHER.file_id,
            ..at(name, current)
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
        let via = Via::Storage;
        write(&c, (None, OLD), via, &[b"aaaa", b"bbbb", b"cc"], 0, 10).unwrap();
        disk.settle();
        disk
    }

    /// Length of the blocks under each header used here.
    fn lens(entry: &[u8]) -> u64 {
        match entry {
            OLD => 10,
            _ => 8,
        }
    }

    fn signed_up_to(len: u64) -> Signed {
        Signed { sealed_len: 4, len }
    }

    /// The same storage with the file cut to `aaaabbbb` under the header `CUT`.
    fn prepared_full() -> TestDisk {
        let disk = prepared();
        write(&changes(&disk), (Some(OLD), CUT), Via::Journal, &[], 0, 8).unwrap();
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
        let signed = match current {
            None => 0,
            Some(current) => lens(current),
        };
        let mut update = c.update(at(&name, current), signed_up_to(signed), via)?;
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
            for seed in 0..80 {
                let disk = prepared();
                let c = changes(&disk);
                disk.fail_after(step, Fault::PowerLoss);
                done = act(&c).is_ok();
                if seed % 2 == 0 {
                    disk.restart(seed);
                } else {
                    disk.resume();
                }
                disk.fail_after(seed as usize / 2 % 20, Fault::PowerLoss);
                let _ = c.recover_all();
                disk.restart(seed + 100);
                c.recover_all().unwrap();
                disk.restart(seed + 200);
                check(&c, done);
                assert_eq!(c.recover_all().unwrap(), []);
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
    fn shortening_through_the_journal_can_be_repeated() {
        // Blocks that do not change are not in the journal.
        let act = |c: &Test<'_>| write(c, (Some(OLD), NEW), Via::Journal, &[b"B"], 1, 5);
        break_everywhere(act, |c, done| {
            let is_new = entry(c, 1).unwrap() == NEW;
            assert!(is_new || (!done && entry(c, 1).unwrap() == OLD));
            let expected: &[u8] = if is_new { b"aaaaB" } else { b"aaaabbbbcc" };
            assert_eq!(content(c), expected);
        });
    }

    #[test]
    fn adding_and_cutting_keep_signed_blocks() {
        // The last block is cut off, then two are added after the second.
        let cut = |c: &Test<'_>| write(c, (Some(OLD), NEW), Via::Journal, &[], 0, 8);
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
            let via = Via::Storage;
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

    /// Something else on the drive is flushed at any moment, that fails, and
    /// nobody tells whoever writes a file. After an error and a power loss
    /// there has to be one whole version too.
    #[test]
    fn failed_flush_elsewhere_makes_no_false_report() {
        type Act = fn(&Test<'_>) -> Result<(), Error>;
        let acts: [(Act, &[u8]); 3] = [
            (
                |c| write(c, (Some(CUT), NEW), Via::Storage, &[b"dddd", b"e"], 2, 13),
                b"aaaabbbbdddde",
            ),
            (
                |c| write(c, (Some(CUT), NEW), Via::Journal, &[b"AAAA", b"B"], 0, 5),
                b"AAAAB",
            ),
            (|c| c.put(&at(&name(1), Some(CUT)), NEW), b"aaaabbbb"),
        ];
        for (n, (act, new)) in acts.into_iter().enumerate() {
            for step in 0..=LIMIT {
                assert!(step < LIMIT, "the action never ends");
                let mut is_over = false;
                for seed in 0..40 {
                    let disk = prepared_full();
                    disk.fail_after(step, Fault::Elsewhere);
                    let done = act(&changes(&disk)).is_ok();
                    is_over = disk.resume();
                    disk.restart(seed);
                    let c = changes(&disk);
                    c.recover_all().unwrap();
                    let (header, content) = (entry(&c, 1).unwrap(), content(&c));
                    let at = format!("act {n}, step {step}, seed {seed}, done {done}");
                    let is_old = header == CUT && content.starts_with(b"aaaabbbb");
                    let is_new = header == NEW && content == new;
                    assert!(is_new || (is_old && !done), "{at}: {header:?} {content:?}");
                    assert!(done || !is_over, "{at}");
                }
                if is_over {
                    break;
                }
            }
        }
    }

    #[test]
    fn signed_blocks_are_changed_only_through_the_journal() {
        let disk = prepared();
        let c = changes(&disk);
        let via = Via::Storage;
        let result = write(&c, (Some(OLD), NEW), via, &[b"xx"], 2, 10);
        assert!(matches!(result, Err(Error::Io(e)) if e.kind() == ErrorKind::InvalidInput));
        // Adding after a block that is not full, also without touching it.
        let result = write(&c, (Some(OLD), NEW), via, &[b"dd"], 3, 14);
        assert!(matches!(result, Err(Error::Io(e)) if e.kind() == ErrorKind::InvalidInput));
        let result = write(&c, (Some(OLD), NEW), Via::Journal, &[b"12345"], 0, 10);
        assert!(matches!(result, Err(Error::Io(e)) if e.kind() == ErrorKind::InvalidInput));
        assert_eq!(
            (content(&c), entry(&c, 1).unwrap()),
            (b"aaaabbbbcc".to_vec(), OLD.to_vec())
        );
        // A full signed block, blocks out of order and past the end.
        let is_invalid = |result: Result<(), Error>| matches!(result, Err(Error::Io(e)) if e.kind() == ErrorKind::InvalidInput);
        let full = prepared_full();
        let result = write(&changes(&full), (Some(CUT), NEW), via, &[b"xxxx"], 1, 8);
        assert!(is_invalid(result));
        assert_eq!(content(&changes(&full)), b"aaaabbbb");
        for (blocks, len) in [([1, 1], 10), ([1, 0], 10), ([0, 1], 7)] {
            let name = name(1);
            let place = at(&name, Some(OLD));
            let mut update = c.update(place, signed_up_to(10), Via::Journal).unwrap();
            update.write_block(blocks[0], b"xxxx").unwrap();
            let second = update.write_block(blocks[1], b"xxxx");
            assert!(is_invalid(second.and_then(|()| update.finish(NEW, len))));
        }
        // A hole between the blocks.
        let result = write(&changes(&full), (Some(CUT), NEW), via, &[b"xxxx"], 3, 16);
        assert!(is_invalid(result));
        assert_eq!(content(&changes(&full)), b"aaaabbbb");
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
        let outcomes = c.recover_all().unwrap();
        let [(FILE_ID, Outcome::Lost { path, .. })] = &outcomes[..] else {
            panic!("{outcomes:?}")
        };
        const FILE_ID: [u8; 16] = FILE.file_id;
        assert_eq!(entry(&c, 1).unwrap(), FOREIGN);
        assert_eq!(content(&c), b"aaaabbbbcc");
        // The data is kept.
        let kept = disk.read(path, 999).unwrap();
        assert!(kept.windows(4).any(|w| w == b"AAAA"));
        assert_eq!(c.recover_all().unwrap(), []);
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
            let outcomes = c.recover_all().unwrap();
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
        assert!(matches!(disconnected.recover_all(), Err(Error::Io(_))));
        assert_eq!(c.recover_all().unwrap().len(), 1);
        assert_eq!(content(&c), b"AAAAbbbbcc");
    }

    #[test]
    fn unfinished_change_blocks_the_next_one() {
        let disk = sealed();
        let c = changes(&disk);
        let via = Via::Storage;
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
            let outcomes = c.recover_all().unwrap();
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
            // An empty one means that the change was made.
            if i > 0 {
                damage(&good[..i]);
            }
            // Cut, but with a matching checksum.
            let cut = &good[..i];
            if i < good.len() - 32 - NEW.len() {
                damage(&[cut, &Sha256::digest(cut)].concat());
            }
        }
        damage(&[&good[..], b"x"].concat());
        // Another format or an unknown part, also with a matching checksum.
        let has_old = good.len() - 32 - NEW.len() - 32 - 1;
        assert_eq!(good[has_old], 1);
        for i in [0, 16, has_old] {
            let mut bad = good[..good.len() - 32].to_vec();
            bad[i] = 9;
            damage(&[&bad[..], &Sha256::digest(&bad)].concat());
        }
        // The journal of one file under the name of another.
        let disk = prepared();
        let path = path.replace("02", "03");
        disk.create(&path, &good).unwrap();
        let outcomes = changes(&disk).recover_all().unwrap();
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
        assert_eq!(c.recover_all().unwrap(), []);
        assert_eq!(disk.list(JOURNAL).unwrap(), []);
    }

    #[test]
    fn new_file_in_a_removed_directory_is_kept_aside() {
        let disk = prepared();
        let c = changes(&disk);
        let name = name(2);
        let mut update = c
            .update(other_at(&name, None), signed_up_to(0), Via::Journal)
            .unwrap();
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
        let via = Via::Storage;
        let result = write(&c, (Some(OLD), NEW), via, &[], 0, 8);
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
        for via in [Via::Journal, Via::Storage] {
            let disk = prepared_full();
            let c = changes(&disk);
            let name = name(1);
            let place = at(&name, Some(CUT));
            let mut update = c.update(place, signed_up_to(8), via).unwrap();
            update.write_block(2, b"d").unwrap();
            c.store().put_entry(&DIR, &name, FOREIGN).unwrap();
            assert!(matches!(update.finish(NEW, 9), Err(Error::Changed)));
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
        let elsewhere = other_at(&two, None);
        assert!(
            changes(&disk)
                .relocate(&place, &elsewhere, NEW, None)
                .is_err()
        );
        assert_eq!(entry(&changes(&disk), 2), None);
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
            Via::Journal => write(c, (Some(CUT), NEW), via, &[b"AAAA"], 0, 8),
            Via::Storage => write(c, (Some(CUT), NEW), via, &[b"dd"], 2, 10),
        };
        for via in [Via::Journal, Via::Storage] {
            for is_read in [false, true] {
                for step in 0..LIMIT {
                    let disk = prepared_full();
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
                            let outcomes = c.recover_all().unwrap();
                            assert!(matches!(outcomes[..], [(_, Outcome::Applied { .. })]));
                        }
                        Err(Error::Unclear(_)) => {
                            let current = entry(&c, 1).unwrap();
                            c.put(&at(&name(1), Some(&current)), NEW).unwrap();
                        }
                        Err(Error::Io(_)) => {
                            assert_eq!(disk.list(JOURNAL).unwrap(), []);
                            assert_eq!(entry(&c, 1).unwrap(), CUT);
                            act(&c, via).unwrap();
                        }
                        Err(e) => panic!("{e:?}"),
                    }
                    disk.restart(step as u64);
                    // A journal whose removal was not flushed is repeated.
                    for (_, outcome) in c.recover_all().unwrap() {
                        assert!(matches!(outcome, Outcome::Applied { .. }));
                    }
                    assert_eq!(entry(&c, 1).unwrap(), NEW);
                    let expected: &[u8] = match via {
                        Via::Journal => b"AAAAbbbb",
                        Via::Storage => b"aaaabbbbdd",
                    };
                    assert_eq!(content(&c), expected);
                    assert!(step < LIMIT - 1);
                    if is_complete {
                        assert!(step > 2);
                        break;
                    }
                }
            }
        }
    }

    #[test]
    fn blocks_of_another_device_are_not_overwritten() {
        let disk = prepared_full();
        let c = changes(&disk);
        // They have arrived before their header.
        c.store()
            .write_block(&FILE, 2, b"theirs"[..4].as_ref())
            .unwrap();
        for via in [Via::Storage, Via::Journal] {
            let result = write(&c, (Some(CUT), NEW), via, &[b"mine"], 2, 12);
            assert!(matches!(result, Err(Error::ExtraBlocks)));
        }
        assert_eq!(content(&c), b"aaaabbbbthei");
        c.store().cut_blocks(&FILE, 8).unwrap();
        write(&c, (Some(CUT), NEW), Via::Storage, &[b"mine"], 2, 12).unwrap();
        assert_eq!(content(&c), b"aaaabbbbmine");
    }

    #[test]
    fn missing_blocks_are_not_replaced_by_zeros() {
        for len in [None, Some(0), Some(7)] {
            let lose = |c: &Test<'_>| match len {
                None => c.store().remove_blocks(&FILE).unwrap(),
                Some(len) => c.store().cut_blocks(&FILE, len).unwrap(),
            };
            let disk = prepared_full();
            let c = changes(&disk);
            lose(&c);
            for via in [Via::Storage, Via::Journal] {
                let result = write(&c, (Some(CUT), NEW), via, &[b"dddd"], 2, 12);
                assert!(matches!(result, Err(Error::BlocksMissing)));
            }
            assert_eq!(c.store().blocks_len(&FILE).ok(), len);

            // The same when the journal is already sealed.
            let disk = sealed();
            let c = changes(&disk);
            lose(&c);
            let outcomes = c.recover_all().unwrap();
            assert!(matches!(outcomes[..], [(_, Outcome::Lost { .. })]));
            assert_eq!(c.store().blocks_len(&FILE).ok(), len);
            assert_eq!(entry(&c, 1).unwrap(), OLD);
        }
    }

    #[test]
    fn deleted_file_does_not_come_back_from_the_journal() {
        // New files are sometimes written through the journal.
        let two = name(2);
        for step in 0..LIMIT {
            for seed in 0..20 {
                let disk = prepared();
                let c = changes(&disk);
                let place = other_at(&two, None);
                let mut update = c.update(place, signed_up_to(0), Via::Journal).unwrap();
                update.write_block(0, b"data").unwrap();
                // Any one flush may fail without being noticed.
                disk.fail_after(step, Fault::Once);
                let written = update.finish(NEW, 4);
                let is_last = disk.resume();
                if written.is_err() {
                    continue;
                }
                if c.delete(&other_at(&two, Some(NEW)), Some(&OTHER)).is_err() {
                    c.recover_all().unwrap();
                    c.delete(&other_at(&two, Some(NEW)), Some(&OTHER)).unwrap();
                }
                disk.restart(seed);
                assert_eq!(c.recover_all().unwrap(), []);
                assert_eq!(entry(&c, 2), None);
                if is_last && seed == 19 {
                    return;
                }
            }
        }
        panic!("the write never succeeds");
    }

    #[test]
    fn kept_data_is_reported_until_a_human_decides() {
        for step in 0..LIMIT {
            let disk = sealed();
            let c = changes(&disk);
            c.store().put_entry(&DIR, &name(1), FOREIGN).unwrap();
            disk.settle();
            disk.fail_after(step, Fault::PowerLoss);
            let done = c.recover_all().is_ok();
            disk.resume();
            c.recover_all().unwrap();
            for _ in 0..2 {
                let kept = c.kept().unwrap();
                assert!(
                    matches!(&kept[..], [Outcome::Lost { dir_id: DIR, name: n, .. }] if *n == name(1))
                );
            }
            if done {
                return;
            }
        }
        panic!("recovery never succeeds");
    }

    #[test]
    fn partial_change_is_not_blamed_on_another_device() {
        let (one, two) = (name(1), name(2));
        type Act<'a> = &'a dyn Fn(&Test<'_>) -> Result<(), Error>;
        let delete: Act<'_> = &|c| c.delete(&at(&one, Some(OLD)), Some(&FILE));
        let relocate: Act<'_> = &|c| {
            let (from, to) = (at(&one, Some(OLD)), at(&two, None));
            c.relocate(&from, &to, NEW, Some(&OTHER))
        };
        for act in [delete, relocate] {
            for is_read in [false, true] {
                let mut partial = 0;
                for step in 0..LIMIT {
                    let disk = prepared();
                    let c = changes(&disk);
                    if is_read {
                        disk.fail_read_after(step);
                    } else {
                        disk.fail_after(step, Fault::Once);
                    }
                    let result = act(&c);
                    let is_complete = disk.resume();
                    let is_untouched =
                        entry(&c, 1).as_deref() == Some(OLD) && entry(&c, 2).is_none();
                    match result {
                        Ok(()) => assert!(!is_untouched),
                        Err(Error::Io(_)) => assert!(is_untouched),
                        Err(Error::Partial(_)) => {
                            assert!(!is_untouched);
                            partial += 1;
                        }
                        Err(Error::Unclear(_)) => assert_eq!(entry(&c, 1).unwrap(), OLD),
                        Err(e) => panic!("{e:?}"),
                    }
                    if is_complete {
                        break;
                    }
                }
                assert!(partial > 0 || is_read);
            }
        }
    }

    #[test]
    fn header_waits_for_an_unfinished_change() {
        let disk = sealed();
        let c = changes(&disk);
        let (one, two) = (name(1), name(2));
        let result = c.put(&at(&one, Some(OLD)), NEW);
        assert!(matches!(result, Err(Error::Unfinished)));
        let result = c.relocate(&at(&one, Some(OLD)), &at(&two, None), NEW, None);
        assert!(matches!(result, Err(Error::Unfinished)));
        assert!(matches!(
            c.recover_all().unwrap()[..],
            [(_, Outcome::Applied { .. })]
        ));
    }

    #[test]
    fn file_is_changed_by_one_update_at_a_time() {
        let disk = prepared_full();
        let c = changes(&disk);
        let name = name(1);
        let place = at(&name, Some(CUT));
        for via in [Via::Storage, Via::Journal] {
            let mut first = c.update(place, signed_up_to(8), via).unwrap();
            first.write_block(2, b"1111").unwrap();
            for other in [Via::Storage, Via::Journal] {
                // Also through a copy.
                let result = c.clone().update(place, signed_up_to(8), other).map(drop);
                assert!(matches!(result, Err(Error::Busy)));
            }
            assert!(matches!(c.put(&place, NEW), Err(Error::Busy)));
            assert!(matches!(c.delete(&place, Some(&FILE)), Err(Error::Busy)));
            // Another file at the same place, and moving something there.
            let onto = other_at(&name, Some(CUT));
            assert!(matches!(c.put(&onto, NEW), Err(Error::Busy)));
            let two = self::name(2);
            let moved = c.relocate(&other_at(&two, None), &onto, NEW, Some(&FILE));
            assert!(matches!(moved, Err(Error::Busy)));
            // The same file at another place, and its blocks.
            assert!(matches!(c.put(&at(&two, None), NEW), Err(Error::Busy)));
            let (from, to) = (other_at(&two, None), other_at("elsewhere", None));
            let moved = c.relocate(&from, &to, NEW, Some(&FILE));
            assert!(matches!(moved, Err(Error::Busy)));
            // Other files are free, and a refusal releases what it took.
            c.put(&other_at(&two, None), NEW).unwrap();
            c.delete(&other_at(&two, Some(NEW)), None).unwrap();
            drop(first);
        }
        // A refused update does not free the file, a finished one does.
        let mut update = c.update(place, signed_up_to(8), Via::Storage).unwrap();
        update.write_block(2, b"1111").unwrap();
        update.finish(NEW, 12).unwrap();
        assert_eq!(content(&c), b"aaaabbbb1111");
        c.put(&at(&name, Some(NEW)), OLD).unwrap();
    }

    #[test]
    fn abandoned_addition_does_not_cut_a_foreign_version() {
        let name = name(1);
        fn start<'a, 'd>(c: &'a Test<'d>, name: &'a str) -> Update<'a, &'d TestDisk, &'d TestDisk> {
            let place = at(name, Some(CUT));
            let mut update = c.update(place, signed_up_to(8), Via::Storage).unwrap();
            update.write_block(2, b"mine").unwrap();
            for (i, block) in [b"1111", b"2222", b"3333"].iter().enumerate() {
                c.store().write_block(&FILE, 2 + i as u64, *block).unwrap();
            }
            update
        }
        let check = |c: &Test<'_>| assert_eq!(content(c), b"aaaabbbb111122223333");

        // Its header has arrived.
        let disk = prepared_full();
        let c = changes(&disk);
        let update = start(&c, &name);
        c.store().put_entry(&DIR, &name, FOREIGN).unwrap();
        drop(update);
        check(&c);

        // The header has not arrived, but there are more blocks than ours.
        let disk = prepared_full();
        let c = changes(&disk);
        drop(start(&c, &name));
        check(&c);

        // The header cannot be read when it is checked.
        for step in 0..9 {
            let disk = prepared_full();
            let c = changes(&disk);
            let update = start(&c, &name);
            c.store().put_entry(&DIR, &name, FOREIGN).unwrap();
            disk.fail_read_after(step);
            assert!(update.finish(NEW, 12).is_err());
            disk.resume();
            check(&c);
        }
    }

    #[test]
    fn shortening_needs_the_journal() {
        let disk = prepared();
        let c = changes(&disk);
        let result = write(&c, (Some(OLD), NEW), Via::Storage, &[], 0, 8);
        assert!(matches!(result, Err(Error::Io(e)) if e.kind() == ErrorKind::InvalidInput));
        assert_eq!(entry(&c, 1).unwrap(), OLD);
    }

    #[test]
    fn blocks_without_a_header_are_not_removed_unasked() {
        // The header may have been moved by another device.
        let disk = prepared();
        let c = changes(&disk);
        c.store().create_blocks(&OTHER).unwrap();
        c.store().write_block(&OTHER, 0, b"rest").unwrap();
        let name = name(2);
        for via in [Via::Storage, Via::Journal] {
            let result = c
                .update(other_at(&name, None), signed_up_to(0), via)
                .map(drop);
            assert!(matches!(result, Err(Error::ExtraBlocks)));
        }
        assert_eq!(c.store().read_block(&OTHER, 0, 4).unwrap(), b"rest");
    }

    #[test]
    fn threads_do_not_change_one_file_together() {
        use std::sync::Barrier;
        let name = name(1);
        for round in 0..200 {
            let disk = prepared_full();
            let c = changes(&disk);
            let start = Barrier::new(2);
            let place = at(&name, Some(CUT));
            let update = |block: &[u8; 4]| {
                let c = c.clone();
                start.wait();
                let mut update = c.update(place, signed_up_to(8), Via::Storage)?;
                update.write_block(2, block)?;
                update.finish(block, 12)
            };
            let other = || {
                start.wait();
                match round % 4 {
                    0 => c.put(&place, b"put"),
                    1 => c.delete(&place, Some(&FILE)),
                    2 => c.recover_all().map(|_| ()),
                    _ => Err(Error::Busy),
                }
            };
            let results = std::thread::scope(|s| {
                let first = s.spawn(|| update(b"AAAA"));
                let second = s.spawn(|| {
                    if round % 4 == 3 {
                        update(b"BBBB")
                    } else {
                        other()
                    }
                });
                [first.join().unwrap(), second.join().unwrap()]
            });
            let is_recovery = round % 4 == 2;
            let done = results.iter().filter(|r| r.is_ok()).count();
            assert!(done == 1 || (is_recovery && done == 2), "{results:?}");
            match entry(&c, 1).as_deref() {
                Some(header @ (b"AAAA" | b"BBBB")) => assert_eq!(&content(&c)[8..], header),
                Some(CUT | b"put") => assert_eq!(content(&c), b"aaaabbbb"),
                None => assert!(c.store().blocks_len(&FILE).is_err()),
                header => panic!("{header:?}"),
            }
        }
    }

    #[test]
    fn recovery_waits_for_running_updates() {
        let disk = prepared();
        let c = changes(&disk);
        let name = name(1);
        let mut update = c
            .update(at(&name, Some(OLD)), signed_up_to(10), Via::Journal)
            .unwrap();
        update.write_block(0, b"AAAA").unwrap();
        assert!(matches!(c.recover_all(), Err(Error::Busy)));
        update.finish(NEW, 10).unwrap();
        assert_eq!(content(&c), b"AAAAbbbbcc");
        assert_eq!(c.recover_all().unwrap(), []);
        // And changes wait for a recovery.
        let own = Busy {
            is_recovering: true,
            ..Busy::default()
        };
        let recovery = Claim::take(&c.busy, own).unwrap();
        assert!(matches!(
            c.put(&at(&name, Some(NEW)), OLD),
            Err(Error::Busy)
        ));
        drop(recovery);
        c.put(&at(&name, Some(NEW)), OLD).unwrap();
    }

    #[test]
    fn abandoned_addition_is_cut_off() {
        let disk = prepared_full();
        let c = changes(&disk);
        let name = name(1);
        let mut update = c
            .update(at(&name, Some(CUT)), signed_up_to(8), Via::Storage)
            .unwrap();
        update.write_block(2, b"dddd").unwrap();
        drop(update);
        assert_eq!(content(&c), b"aaaabbbb");
    }

    #[test]
    fn odd_journal_does_not_stop_the_others() {
        let blocks = [(0, &b"AAAA"[..]), (1, b"BBBB")];
        let seal = |disk: &TestDisk, blocks: &[(u64, &[u8])], change: fn(&mut Record)| {
            let c = changes(disk);
            let mut draft = c.journal.begin().unwrap();
            for (index, block) in blocks {
                c.journal.add_block(&mut draft, *index, block).unwrap();
            }
            let mut record = Record {
                file_id: FILE.file_id,
                sealed_len: 4,
                signed_len: 10,
                blocks_len: 10,
                dir_id: DIR,
                name: name(1),
                replaces: Some(hash(OLD)),
                entry: NEW.to_vec(),
            };
            change(&mut record);
            c.journal.seal(draft, &record).unwrap();
            c.recover_all().unwrap()
        };
        let good = seal(&prepared(), &blocks, |_| {});
        assert!(matches!(good[..], [(_, Outcome::Applied { .. })]));
        let check = |blocks: &[(u64, &[u8])], change: fn(&mut Record)| {
            let disk = prepared();
            let outcomes = seal(&disk, blocks, change);
            assert!(matches!(outcomes[..], [(_, Outcome::Damaged { .. })]));
            assert_eq!(content(&changes(&disk)), b"aaaabbbbcc");
        };
        check(&blocks, |r| r.name = "../x".to_string());
        check(&blocks, |r| r.sealed_len = 3);
        check(&blocks, |r| r.blocks_len = 7);
        check(&[(1 << 40, b"AAAA")], |r| r.blocks_len = 1 << 50);
        check(&[(0, b"AAAA")], |r| r.sealed_len = u32::MAX);
        check(&[(u64::MAX, b"AAAA")], |_| {});
        check(&[(1 << 40, b"AAAA")], |_| {});
        check(&[(1, b"BBBB"), (0, b"AAAA")], |_| {});
        check(&[(0, b"AAAA"), (0, b"BBBB")], |_| {});
    }
}
