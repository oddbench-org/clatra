//! Changes of files and directories.
//!
//! The order of every change: sign, write down that the version is used, store,
//! remember, save what is remembered.

use std::io::ErrorKind;

use clatra_core::{
    access::Access,
    blocks::{BLOCK_SIZE, sealed_block_len},
    change::{create_directory, create_symlink, relocate},
    entry::{EntryFile, EntryKind, EntryMeta, check_directory},
    file::{File, Target, WriteMode},
    header::FileHeader,
    memory::Alarm,
    names::encrypt_name,
    people::Id,
};
use clatra_storage::{BlockFile, Outcome, Place, Signed, Via, disk::Disk};
use sha2::{Digest, Sha256};

use crate::{
    Content, Dir, Error, Item, Storage,
    read::{fetch, mismatch, on_disk, unusable},
};

/// A file being changed. The changes are in memory until
/// [`Storage::commit`]; dropping it gives them up.
pub struct Edit {
    pub(crate) content: Content,
    pub(crate) dir: Dir,
    pub(crate) name: String,
    /// Full encrypted name and the one on the disk.
    pub(crate) enc_name: String,
    pub(crate) disk_name: String,
    /// Hash and version of the header file to be replaced.
    pub(crate) current: Option<[u8; 32]>,
    pub(crate) version: u64,
    /// The header in it, unless the file is a new one.
    pub(crate) header: Option<FileHeader>,
}

impl Edit {
    /// Reads include the changes.
    pub fn content(&self) -> &Content {
        &self.content
    }

    /// Memory held by the changes; a commit frees it.
    pub fn changed_bytes(&self) -> usize {
        self.content.file.dirty_bytes()
    }
}

/// What is at a place where an entry is to be stored.
pub(crate) struct Spot {
    enc_name: String,
    pub(crate) disk_name: String,
    pub(crate) hash: Option<[u8; 32]>,
    version: u64,
    /// `None` also if there is only a trace of a move.
    item: Option<Item>,
}

impl<D: Disk, L: Disk> Storage<D, L> {
    /// A new file, which does not exist until the first commit.
    pub fn create_file(&mut self, dir: &Dir, name: &str) -> Result<Edit, Error> {
        let spot = self.free_spot(dir, name)?;
        let file = File::create(&self.people, &self.may_write()?)?;
        let blocks = BlockFile {
            file_id: *file.file_id(),
            sealed_len: sealed_len(),
        };
        Ok(Edit {
            content: Content {
                file,
                blocks,
                plain_len: 0,
            },
            dir: dir.clone(),
            name: name.into(),
            enc_name: spot.enc_name,
            disk_name: spot.disk_name,
            current: spot.hash,
            version: spot.version,
            header: None,
        })
    }

    pub fn edit_file(&self, dir: &Dir, item: &Item) -> Result<Edit, Error> {
        check_parent(dir, item)?;
        Ok(Edit {
            content: self.open_file(item)?,
            dir: dir.clone(),
            name: item.name.clone(),
            enc_name: item.enc_name().into(),
            disk_name: item.disk_name.clone(),
            current: Some(item.hash),
            version: item.version(),
            header: Some(item.entry.header.clone()),
        })
    }

    /// Changes only the memory.
    pub fn write(&self, edit: &mut Edit, offset: u64, data: &[u8]) -> Result<(), Error> {
        let Content {
            file,
            blocks,
            plain_len,
        } = &mut edit.content;
        let fetch = fetch(self.changes.store(), *blocks, *plain_len);
        file.write(offset, data, fetch).map_err(mismatch)
    }

    /// Changes only the memory. New bytes are zeros.
    pub fn resize(&self, edit: &mut Edit, size: u64) -> Result<(), Error> {
        Ok(edit.content.file.resize(size)?)
    }

    /// Puts the changes in force, also if only the time is new.
    ///
    /// `max_bytes` is how much may be stored: the free space, both here and
    /// where the local data lies. A file can grow a lot without being written.
    ///
    /// After an error the changes are still in `edit` and can be committed
    /// again. But after `Pending` they
    /// are also in the journal: they come into force with the next change or
    /// opening, so do not commit them again. After `Changed` nothing can be
    /// committed with this `edit`, and [`Storage::kept`] may have the data.
    pub fn commit(
        &mut self,
        edit: &mut Edit,
        mtime_ms: i64,
        max_bytes: u64,
    ) -> Result<Item, Error> {
        self.finish_changes()?;
        if let Some(header) = &edit.header {
            self.keep_root(header, &edit.dir, &edit.disk_name);
        }
        self.check_way(&edit.dir)?;
        let file_id = edit.content.blocks.file_id;
        if edit.content.file.version() == 0 {
            // A trace that was there may be an alarm now, or a human has put
            // it in force again.
            if self.spot(&edit.dir, &edit.name)?.item.is_some() {
                return Err(clatra_storage::Error::Changed.into());
            }
        } else if let (Some(hash), Some(header)) = (&edit.current, &edit.header) {
            self.check_current(header, hash)?;
        }
        let target = Target {
            access: &self.people,
            writer: self.may_write()?,
            dir_id: *edit.dir.id(),
            enc_name: &edit.enc_name,
            mtime_ms,
            version_at_place: self
                .used_version(&file_id, &edit.dir, &edit.enc_name)
                .max(edit.version),
        };
        let Content {
            file,
            blocks,
            plain_len,
        } = &mut edit.content;
        let mode = file.write_mode(&target);
        let needed = file.pending_bytes(mode);
        if needed > max_bytes {
            return Err(Error::TooLarge { needed });
        }
        let place = Place {
            dir_id: *edit.dir.id(),
            name: &edit.disk_name,
            current: edit.current,
            file_id,
        };
        let signed = Signed {
            sealed_len: blocks.sealed_len,
            len: stored_len(blocks, *plain_len),
        };
        let via = match mode {
            WriteMode::Append => Via::Storage,
            WriteMode::Cut | WriteMode::Overwrite | WriteMode::Replace => Via::Journal,
        };
        let mut update = self.changes.update(place, signed, via)?;
        let fetch = fetch(self.changes.store(), *blocks, *plain_len);
        let sink = |index, block: &[u8]| Ok(update.write_block(index, block)?);
        let prepared = file.commit(&target, mode, fetch, sink).map_err(mismatch)?;
        self.state.reserve(prepared.entry())?;
        let bytes = prepared.entry().encode();
        let new_len = prepared.entry().header.plain_len;
        let hash = Sha256::digest(&bytes).into();
        let mut unflushed = None;
        match update.finish(&bytes, stored_len(blocks, new_len)) {
            Err(e @ clatra_storage::Error::Unclear(_)) => {
                let stored = Place {
                    dir_id: *edit.dir.id(),
                    name: &edit.disk_name,
                    current: Some(hash),
                    file_id,
                };
                // If our header is there, it only may not be flushed.
                match self.changes.put(&stored, &bytes) {
                    Ok(()) => {}
                    Err(clatra_storage::Error::Io(_)) if self.changes.has(&stored) => {
                        unflushed = Some(e);
                    }
                    Err(_) => return Err(e.into()),
                }
            }
            Err(e) => {
                self.is_unfinished |= matches!(e, clatra_storage::Error::Pending(_));
                return Err(e.into());
            }
            Ok(()) => {}
        }
        let entry = prepared.confirm();
        *plain_len = new_len;
        let size = file.size();
        edit.current = Some(hash);
        edit.version = entry.header.version;
        edit.header = Some(entry.header.clone());
        let meta = EntryMeta::File { size, mtime_ms };
        self.remember(&entry, &meta)?;
        if let Some(e) = unflushed {
            return Err(e.into());
        }
        Ok(Item {
            name: edit.name.clone(),
            meta,
            is_reused: false,
            disk_name: edit.disk_name.clone(),
            entry,
            hash,
        })
    }

    pub fn create_dir(&mut self, dir: &Dir, name: &str, mtime_ms: i64) -> Result<Item, Error> {
        let spot = self.free_spot(dir, name)?;
        // It has no id yet that could have used a version.
        let target = self.target(&[0; 16], dir, &spot, mtime_ms)?;
        let (entry, meta) = create_directory(&target)?;
        let EntryMeta::Directory { dir_id, .. } = meta else {
            unreachable!("a directory was made");
        };
        self.changes.store().create_directory(&dir_id)?;
        let stored = self.put_new(dir, name, spot, entry, meta);
        if let Err(Error::Storage(clatra_storage::Error::Io(_) | clatra_storage::Error::Changed)) =
            stored
        {
            // The header is surely not there. An empty folder does no harm.
            let _ = self.changes.store().remove_directory(&dir_id);
        }
        stored
    }

    /// `link` is stored as is and never followed here.
    pub fn create_link(
        &mut self,
        dir: &Dir,
        name: &str,
        link: &str,
        mtime_ms: i64,
    ) -> Result<Item, Error> {
        let spot = self.free_spot(dir, name)?;
        let target = self.target(&[0; 16], dir, &spot, mtime_ms)?;
        let (entry, meta) = create_symlink(&target, link)?;
        self.put_new(dir, name, spot, entry, meta)
    }

    /// Renames or moves an entry. A file or a link at the new place is
    /// replaced; a directory is neither replaced nor replaces anything. The
    /// time is for directories; others keep theirs.
    ///
    /// After `Partial` the entry is at the new place, but something old is
    /// left. After any other error the call can be repeated.
    pub fn rename(
        &mut self,
        from: &Dir,
        item: &Item,
        to: &Dir,
        name: &str,
        mtime_ms: i64,
    ) -> Result<Item, Error> {
        check_parent(from, item)?;
        self.finish_changes()?;
        self.keep_root(&item.entry.header, from, &item.disk_name);
        self.check_way(from)?;
        self.check_way(to)?;
        let mut spot = self.spot(to, name)?;
        if from.id() == to.id() && item.disk_name == spot.disk_name {
            return Ok(item.clone());
        }
        let file_id = item.entry.header.file_id;
        if let Some(moved) = spot.item.take_if(|i| i.entry.header.file_id == file_id) {
            // It was moved there already, by an earlier attempt or by another
            // device. Only the old header is left, the blocks are in use.
            // The new one may not be flushed yet, so it is stored again first.
            let place = place_of(to, &moved);
            self.changes.put(&place, &moved.entry.encode())?;
            self.changes.delete(&place_of(from, item), None)?;
            self.state.save()?;
            return Ok(moved);
        }
        self.check_current(&item.entry.header, &item.hash)?;
        if let EntryMeta::Directory { dir_id, .. } = &item.meta {
            check_directory(dir_id, &self.ancestors(to))?;
        }
        let is_dir = |item: &Item| item.meta.kind() == EntryKind::Directory;
        let mut replaced = None;
        if let Some(old) = &spot.item {
            if is_dir(old) || is_dir(item) {
                return Err(Error::Exists);
            }
            replaced = self.blocks_of(old)?;
        }
        let target = self.target(&file_id, to, &spot, mtime_ms)?;
        let (entry, meta) = relocate(&target, &item.entry)?;
        self.state.reserve(&entry)?;
        let old_place = place_of(from, item);
        let new_place = Place {
            dir_id: *to.id(),
            name: &spot.disk_name,
            current: spot.hash,
            file_id,
        };
        let bytes = entry.encode();
        let moved = self
            .changes
            .relocate(&old_place, &new_place, &bytes, replaced.as_ref());
        let mut saved = Ok(());
        if matches!(moved, Ok(()) | Err(clatra_storage::Error::Partial(_))) {
            if let Some(old) = &spot.item {
                self.state.removed(&old.entry.header.file_id);
            }
            saved = self.remember(&entry, &meta);
        }
        moved?;
        saved?;
        Ok(new_item(name, spot.disk_name, entry, meta, &bytes))
    }

    /// Deletes a file, a link or an empty directory.
    ///
    /// After `Partial` the entry is gone, but its blocks can be left.
    pub fn remove(&mut self, dir: &Dir, item: &Item) -> Result<(), Error> {
        check_parent(dir, item)?;
        self.finish_changes()?;
        self.check_way(dir)?;
        self.check_current(&item.entry.header, &item.hash)?;
        let folder = match &item.meta {
            EntryMeta::Directory { dir_id, .. } => Some(*dir_id),
            _ => None,
        };
        if folder.is_some() {
            let inner = self.enter(dir, item)?;
            self.clear_traces(&inner)?;
        }
        let blocks = self.blocks_of(item)?;
        let removed = self.changes.delete(&place_of(dir, item), blocks.as_ref());
        let mut saved = Ok(());
        if matches!(removed, Ok(()) | Err(clatra_storage::Error::Partial(_))) {
            self.state.removed(&item.entry.header.file_id);
            saved = self.state.save();
        }
        removed?;
        saved?;
        if let Some(dir_id) = folder {
            // Files of other programs can be there, or something has just
            // arrived. Then the folder stays, and a check of the storage finds
            // it.
            let _ = self.changes.store().remove_directory(&dir_id);
        }
        Ok(())
    }

    /// Data of changes that could not be made and wait for a human.
    pub fn kept(&self) -> Result<Vec<Outcome>, Error> {
        Ok(self.changes.kept()?)
    }

    /// Stores the header of a new directory or link.
    fn put_new(
        &mut self,
        dir: &Dir,
        name: &str,
        spot: Spot,
        entry: EntryFile,
        meta: EntryMeta,
    ) -> Result<Item, Error> {
        self.state.reserve(&entry)?;
        let place = Place {
            dir_id: *dir.id(),
            name: &spot.disk_name,
            current: spot.hash,
            file_id: entry.header.file_id,
        };
        let bytes = entry.encode();
        self.changes.put(&place, &bytes)?;
        self.remember(&entry, &meta)?;
        Ok(new_item(name, spot.disk_name, entry, meta, &bytes))
    }

    /// Remembers an entry this device has stored. It is accepted without
    /// questions: it was made from what is remembered.
    pub(crate) fn remember(&mut self, entry: &EntryFile, meta: &EntryMeta) -> Result<(), Error> {
        self.state.accept(entry, meta);
        Ok(self.state.save_soon()?)
    }

    /// Saves what this device remembers about the entries it writes only at
    /// [`Storage::save`], not after each of them. Their versions are still
    /// saved before anything of them is stored, so after a crash they are
    /// known when they are seen; only a rollback of them in between goes
    /// unnoticed. Save before showing that they were written.
    pub fn hold_saves(&mut self) {
        self.state.hold();
    }

    /// Saves what this device remembers, see [`Storage::hold_saves`]. Saving
    /// stays held.
    pub fn save(&mut self) -> Result<(), Error> {
        Ok(self.state.save()?)
    }

    /// The storage compares only the header on the disk with the one that was
    /// read. That does not help if an old one was put back, or if the file is
    /// now somewhere else and shares its blocks with this trace.
    ///
    /// Call it after the look at who has access: that can have brought the removal
    /// of whoever signed the entry. Nobody was asked then whether to take it over.
    pub(crate) fn check_current(&self, h: &FileHeader, hash: &[u8; 32]) -> Result<(), Error> {
        if !self.state.memory().is_current(&h.file_id, hash) {
            return Err(clatra_storage::Error::Changed.into());
        }
        if !self.people.counts(&h.signer, &h.hash()) {
            return Err(Error::FormerMember);
        }
        Ok(())
    }

    /// The look at who has access can have ended the change that brought the root
    /// of an entry read before it. The entry itself keeps that change, once its
    /// header has been noted.
    fn keep_root(&mut self, header: &FileHeader, dir: &Dir, disk_name: &str) {
        if self.people.root(&header.root).is_none() {
            self.see(dir.id(), disk_name);
        }
    }

    /// Whether the entries that lead to this directory still count. The look before a
    /// write can bring the removal of whoever has signed one of them, by somebody who
    /// had not seen it. Then nobody would find what is put into the directory.
    pub(crate) fn check_way(&self, dir: &Dir) -> Result<(), Error> {
        let counts = |(signer, hash): &(Id, [u8; 32])| self.people.counts(signer, hash);
        // Somebody can have signed it anew since it was entered.
        if dir.signed.iter().all(counts) || self.path_to(dir.id()).is_some() {
            return Ok(());
        }
        Err(Error::FormerMember)
    }

    /// The directory and those around it as last seen; the path in `dir` can
    /// be older.
    pub(crate) fn ancestors(&self, dir: &Dir) -> Vec<[u8; 16]> {
        let mut ids = vec![*dir.id()];
        while let Some(parent) = self.state.memory().parent_of(&ids[ids.len() - 1]) {
            if ids.contains(&parent) {
                break;
            }
            ids.push(parent);
        }
        ids
    }

    fn free_spot(&mut self, dir: &Dir, name: &str) -> Result<Spot, Error> {
        self.finish_changes()?;
        self.check_way(dir)?;
        let spot = self.spot(dir, name)?;
        match spot.item {
            Some(_) => Err(Error::Exists),
            None => Ok(spot),
        }
    }

    /// For an entry that gets this name now. One there that cannot be trusted
    /// is an error: it is not overwritten.
    pub(crate) fn spot(&mut self, dir: &Dir, name: &str) -> Result<Spot, Error> {
        let enc_name = match encrypt_name(self.people.name_key(), dir.id(), name) {
            Ok(enc_name) => enc_name,
            // It is not a new name if an entry has it already.
            Err(e) => match self.get(dir, name) {
                Ok(item) => item.enc_name().into(),
                Err(Error::NotFound) => return Err(e.into()),
                Err(e) => return Err(e),
            },
        };
        let mut spot = Spot {
            disk_name: on_disk(&enc_name),
            enc_name,
            hash: None,
            version: 0,
            item: None,
        };
        self.see(dir.id(), &spot.disk_name);
        let found = self.find(dir, &spot.disk_name).map_err(unusable)?;
        let Some(found) = found else {
            return Ok(spot);
        };
        spot.hash = Some(found.3);
        spot.version = found.0.header.version;
        spot.item = match self.admit(dir, &spot.disk_name, found) {
            Err(Error::Alarm(Alarm::Leftover)) => {
                match self.judge_leftover(dir, &spot.disk_name)? {
                    Some(alarm) => return Err(Error::Alarm(alarm)),
                    None => None,
                }
            }
            item => Some(item?),
        };
        Ok(spot)
    }

    /// Makes sure that a directory is empty, and deletes what is left there of
    /// entries that were moved away.
    fn clear_traces(&mut self, dir: &Dir) -> Result<(), Error> {
        let names = match self.changes.store().entries(dir.id()) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Err(Error::DirectoryMissing),
            names => names?,
        };
        self.see_all_in(dir.id(), &names);
        let mut traces = Vec::new();
        for disk_name in names.items {
            let found = match self.find(dir, &disk_name) {
                Ok(Some(found)) => found,
                Ok(None) => continue,
                Err(Error::Io(e)) => return Err(Error::Io(e)),
                Err(_) => return Err(Error::NotEmpty),
            };
            let (file_id, hash) = (found.0.header.file_id, found.3);
            let is_trace = match self.admit(dir, &disk_name, found) {
                Err(Error::Alarm(Alarm::Leftover)) => {
                    self.judge_leftover(dir, &disk_name)?.is_none()
                }
                _ => false,
            };
            if !is_trace {
                return Err(Error::NotEmpty);
            }
            traces.push((disk_name, file_id, hash));
        }
        for (name, file_id, hash) in traces {
            let place = Place {
                dir_id: *dir.id(),
                name: &name,
                current: Some(hash),
                file_id,
            };
            // The blocks belong to the entry at its new place.
            self.changes.delete(&place, None)?;
        }
        Ok(())
    }

    fn used_version(&self, file_id: &[u8; 16], dir: &Dir, enc_name: &str) -> u64 {
        let hash = Sha256::digest(enc_name).into();
        self.state.memory().used_version(file_id, dir.id(), &hash)
    }

    pub(crate) fn target<'a>(
        &'a self,
        file_id: &[u8; 16],
        dir: &Dir,
        spot: &'a Spot,
        mtime_ms: i64,
    ) -> Result<Target<'a>, Error> {
        let used = self.used_version(file_id, dir, &spot.enc_name);
        Ok(Target {
            access: &self.people,
            writer: self.may_write()?,
            dir_id: *dir.id(),
            enc_name: &spot.enc_name,
            mtime_ms,
            version_at_place: used.max(spot.version),
        })
    }

    /// The place of an entry that stays where it is.
    pub(crate) fn target_at<'a>(
        &'a self,
        file_id: &[u8; 16],
        dir: &Dir,
        enc_name: &'a str,
        mtime_ms: i64,
    ) -> Result<Target<'a>, Error> {
        Ok(Target {
            access: &self.people,
            writer: self.may_write()?,
            dir_id: *dir.id(),
            enc_name,
            mtime_ms,
            version_at_place: self.used_version(file_id, dir, enc_name),
        })
    }

    pub(crate) fn blocks_of(&self, item: &Item) -> Result<Option<BlockFile>, Error> {
        let h = &item.entry.header;
        Ok((h.kind == EntryKind::File).then_some(BlockFile {
            file_id: h.file_id,
            sealed_len: sealed_len(),
        }))
    }
}

/// Stored length of a whole block.
pub(crate) fn sealed_len() -> u32 {
    u32::try_from(sealed_block_len(BLOCK_SIZE)).expect("a little over 64 KiB")
}

fn place_of<'a>(dir: &Dir, item: &'a Item) -> Place<'a> {
    Place {
        dir_id: *dir.id(),
        name: &item.disk_name,
        current: Some(item.hash),
        file_id: item.entry.header.file_id,
    }
}

pub(crate) fn check_parent(dir: &Dir, item: &Item) -> Result<(), Error> {
    if item.entry.header.parent_dir_id != *dir.id() {
        return Err(Error::NotFound);
    }
    Ok(())
}

pub(crate) fn new_item(
    name: &str,
    disk_name: String,
    entry: EntryFile,
    meta: EntryMeta,
    bytes: &[u8],
) -> Item {
    Item {
        name: name.into(),
        meta,
        is_reused: false,
        disk_name,
        entry,
        hash: Sha256::digest(bytes).into(),
    }
}

/// Length of all sealed blocks of a content stream.
pub(crate) fn stored_len(blocks: &BlockFile, plain_len: u64) -> u64 {
    let overhead = u64::from(blocks.sealed_len) - BLOCK_SIZE as u64;
    plain_len + plain_len.div_ceil(BLOCK_SIZE as u64) * overhead
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use clatra_core::{identity::Identity, types::FormatError};
    use clatra_storage::testing::{Fault, TestDisk};

    use super::*;
    use crate::{
        Key, Notice, Why, state,
        testing::{Person, Test, World, open_on, put_dir, put_file},
    };

    const MAX: u64 = u64::MAX;
    const BLOCK: usize = BLOCK_SIZE;

    /// The look at the beginning of a write brings the removal of whoever signed the
    /// entry, by somebody who had not seen this version.
    #[test]
    fn what_has_just_stopped_to_count_is_not_taken_over() {
        for way in 0..6 {
            let (world, local) = (World::new(), TestDisk::new());
            let (bob, dave) = (Person::new(), Person::new());
            let mut a = world.create();
            let root = a.root();
            let mut b = bob.join(&world, &mut a);
            drop(dave.join(&world, &mut a));
            let before = world.access_files();
            world.second(&local).revoke(&[bob.id()]).unwrap();
            let removal = world.hold_back(&before);
            // Bob has not heard of it, and nor has this device.
            save(&mut b, &root, "file", b"by bob").unwrap();
            b.create_dir(&root, "dir", 1).unwrap();
            b.create_link(&root, "link", "file", 1).unwrap();
            // So that there is something to encrypt again.
            a.revoke(&[dave.id()]).unwrap();
            let name = ["file", "file", "file", "file", "dir", "link"][way];
            let item = a.get(&root, name).unwrap();
            let mut edit = a
                .get(&root, "file")
                .and_then(|item| a.edit_file(&root, &item));
            let edit = edit.as_mut().unwrap();
            a.write(edit, 0, b"BY").unwrap();
            world.bring(&removal);
            let files = world.disk.files();
            let result = match way {
                0 => a.commit(edit, 1, MAX).map(|_| ()),
                1 => a.remove(&root, &item),
                2 => a.rename(&root, &item, &root, "new", 1).map(|_| ()),
                _ => a.reencrypt(&root, &item, MAX).map(|_| ()),
            };
            assert!(
                matches!(result, Err(Error::FormerMember)),
                "{way}: {result:?}"
            );
            // But for the new root, now that two were removed at the same time.
            let is_entry = |(path, _): &(String, Vec<u8>)| !path.starts_with("config/");
            let entries = |files: Vec<_>| files.into_iter().filter(is_entry).collect::<Vec<_>>();
            assert!(entries(world.disk.files()) == entries(files), "{way}");
        }
    }
    /// More operations than any action here takes.
    const LIMIT: usize = 200;

    fn save(s: &mut Test<'_>, dir: &Dir, name: &str, content: &[u8]) -> Result<Item, Error> {
        let mut edit = match s.get(dir, name) {
            Ok(item) => s.edit_file(dir, &item)?,
            Err(Error::NotFound) => s.create_file(dir, name)?,
            Err(e) => return Err(e),
        };
        s.resize(&mut edit, content.len() as u64)?;
        s.write(&mut edit, 0, content)?;
        s.commit(&mut edit, 5, MAX)
    }

    fn load(s: &mut Test<'_>, dir: &Dir, name: &str) -> Result<Vec<u8>, Error> {
        let item = s.get(dir, name)?;
        let content = s.open_file(&item)?;
        s.read(&content, 0, content.size() as usize)
    }

    fn names(s: &mut Test<'_>, dir: &Dir) -> Vec<String> {
        let mut listing = s.list(dir).unwrap();
        // Left by a power loss; a check of the storage finds them.
        listing.problems.retain(|p| !p.disk_name.ends_with(".tmp"));
        assert!(listing.problems.is_empty(), "{:?}", listing.problems);
        listing.items.into_iter().map(|item| item.name).collect()
    }

    fn mkdir(s: &mut Test<'_>, dir: &Dir, name: &str) -> Dir {
        let item = s.create_dir(dir, name, 3).unwrap();
        s.enter(dir, &item).unwrap()
    }

    fn second<'a>(world: &'a World, local: &'a TestDisk) -> Test<'a> {
        world.second(local)
    }

    #[test]
    fn held_saves_flush_the_local_state_less_and_lose_nothing() {
        let local_syncs = |hold: bool| {
            let world = World::new();
            let mut s = world.create();
            let root = s.root();
            if hold {
                s.hold_saves();
            }
            let before = world.local.syncs();
            for i in 0..5 {
                save(&mut s, &root, &format!("f{i}"), b"x").unwrap();
            }
            s.save().unwrap();
            world.local.syncs() - before
        };
        let (held, each) = (local_syncs(true), local_syncs(false));
        assert!(held + 4 <= each, "held {held}, each {each}");

        // A crash before the last save: what was written is known after it.
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        s.hold_saves();
        for i in 0..3 {
            save(&mut s, &root, &format!("f{i}"), b"x").unwrap();
        }
        drop(s);
        world.local.restart(1);
        world.disk.restart(2);
        let mut s = world.open();
        let root = s.root();
        let mut listed = names(&mut s, &root);
        listed.sort();
        assert_eq!(listed, ["f0", "f1", "f2"]);
    }

    #[test]
    fn files_are_created_changed_and_read_again() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        // Long names are shortened on the disk.
        let long = "n".repeat(200);
        for name in ["a", &long] {
            // Each length needs another way of writing.
            let lens = [
                0,
                10,
                BLOCK,
                2 * BLOCK,
                2 * BLOCK + 7,
                3 * BLOCK,
                BLOCK,
                5,
                0,
            ];
            for (i, len) in lens.into_iter().enumerate() {
                let content = vec![i as u8; len];
                let item = save(&mut s, &root, name, &content).unwrap();
                assert_eq!(item.version(), i as u64 + 1);
                assert_eq!(load(&mut s, &root, name).unwrap(), content);
            }
        }
        // Several commits of one edit.
        let mut edit = s.create_file(&root, "b").unwrap();
        s.write(&mut edit, 0, b"one").unwrap();
        s.commit(&mut edit, 1, MAX).unwrap();
        s.write(&mut edit, 3, b" two").unwrap();
        assert_eq!(s.read(edit.content(), 0, 99).unwrap(), b"one two");
        assert_eq!(edit.changed_bytes(), BLOCK);
        let item = s.commit(&mut edit, 2, MAX).unwrap();
        assert_eq!(
            item.meta,
            EntryMeta::File {
                size: 7,
                mtime_ms: 2
            }
        );
        drop(s);
        let mut s = world.open();
        assert_eq!(names(&mut s, &root), ["a", "b", &long]);
        assert_eq!(load(&mut s, &root, "b").unwrap(), b"one two");
        assert!(s.take_notices().is_empty());
    }

    #[test]
    fn nothing_is_overwritten_unseen() {
        let world = World::new();
        let local = TestDisk::new();
        let mut a = world.create();
        let mut b = second(&world, &local);
        let root = a.root();
        let is_changed =
            |e: Option<Error>| matches!(e, Some(Error::Storage(clatra_storage::Error::Changed)));
        let mut first = a.create_file(&root, "x").unwrap();
        let mut other = b.create_file(&root, "x").unwrap();
        a.write(&mut first, 0, b"from a").unwrap();
        let old = a.commit(&mut first, 1, MAX).unwrap();
        assert!(is_changed(b.commit(&mut other, 1, MAX).err()));
        assert!(matches!(
            b.create_file(&root, "x").err(),
            Some(Error::Exists)
        ));
        assert!(matches!(
            b.create_dir(&root, "x", 1).err(),
            Some(Error::Exists)
        ));
        a.write(&mut first, 0, b"lost").unwrap();
        save(&mut b, &root, "x", b"from b").unwrap();
        assert!(is_changed(a.commit(&mut first, 1, MAX).err()));
        assert!(is_changed(a.remove(&root, &old).err()));
        assert!(is_changed(a.rename(&root, &old, &root, "y", 1).err()));
        assert_eq!(load(&mut a, &root, "x").unwrap(), b"from b");
        assert_eq!(names(&mut a, &root), ["x"]);
    }

    #[test]
    fn size_is_limited_before_anything_is_written() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let mut edit = s.create_file(&root, "a").unwrap();
        s.resize(&mut edit, 1 << 40).unwrap();
        let result = s.commit(&mut edit, 1, 1 << 30);
        assert!(matches!(result, Err(Error::TooLarge { needed }) if needed == 1 << 40));
        s.resize(&mut edit, BLOCK as u64).unwrap();
        s.commit(&mut edit, 1, BLOCK as u64).unwrap();
        // Everything is written again with a new key.
        s.revoke(&[]).unwrap();
        let item = s.get(&root, "a").unwrap();
        let mut edit = s.edit_file(&root, &item).unwrap();
        let result = s.commit(&mut edit, 1, BLOCK as u64 - 1);
        assert!(matches!(result, Err(Error::TooLarge { .. })));
        s.commit(&mut edit, 1, BLOCK as u64).unwrap();
    }

    #[test]
    fn renamed_file_under_an_older_root_gets_a_new_key_with_new_content() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let first = s.root_in_use();
        let old = save(&mut s, &root, "a", b"old").unwrap();
        let dir = s.create_dir(&root, "d", 3).unwrap();
        s.revoke(&[]).unwrap();
        let moved = s.rename(&root, &old, &root, "b", 9).unwrap();
        let (before, after) = (&old.entry.header, &moved.entry.header);
        assert_eq!(after.root, first);
        assert_ne!(s.root_in_use(), first);
        assert_eq!(after.meta_enc, before.meta_enc);
        assert_eq!(moved.meta, old.meta);
        assert_eq!(after.wrapped_file_key, before.wrapped_file_key);
        assert_eq!(load(&mut s, &root, "b").unwrap(), b"old");
        let changed = save(&mut s, &root, "b", b"old and new").unwrap();
        assert_eq!(changed.entry.header.root, s.root_in_use());
        assert_ne!(
            changed.entry.header.wrapped_file_key,
            before.wrapped_file_key
        );
        assert_eq!(load(&mut s, &root, "b").unwrap(), b"old and new");
        let dir = s.rename(&root, &dir, &root, "e", 9).unwrap();
        assert_eq!(dir.entry.header.root, s.root_in_use());
        assert!(matches!(dir.meta, EntryMeta::Directory { mtime_ms: 9, .. }));
    }

    /// Whoever was removed has every root but the current one.
    #[test]
    fn everything_new_is_written_under_the_current_root() {
        let (world, bob) = (World::new(), Person::new());
        let mut s = world.create();
        let root = s.root();
        let first = s.root_in_use();
        for round in 0..2 {
            if round == 1 {
                drop(bob.join(&world, &mut s));
                s.revoke(&[bob.id()]).unwrap();
                let holders = s.people.book().view().unwrap().holders(&s.root_in_use());
                assert!(!holders.contains(&bob.id()));
            }
            let current = s.root_in_use();
            let name = |what: &str| format!("{what} {round}");
            let file = save(&mut s, &root, &name("file"), b"1").unwrap();
            // One from before the removal, with new content.
            let again = save(&mut s, &root, "file 0", b"more").unwrap();
            let dir = s.create_dir(&root, &name("dir"), 1).unwrap();
            let link = s.create_link(&root, &name("link"), "x", 1).unwrap();
            let moved = s.rename(&root, &link, &root, &name("moved"), 1);
            for item in [file, again, dir, link, moved.unwrap()] {
                assert_eq!(item.entry.header.root, current, "{}", item.name);
            }
        }
        // What was there keeps its root until it is written again.
        let old = s.get(&root, "dir 0").unwrap();
        assert_eq!(old.entry.header.root, first);
        let moved = s.rename(&root, &old, &root, "dir", 1).unwrap();
        assert_eq!(moved.entry.header.root, s.root_in_use());
    }

    #[test]
    fn name_with_an_unknown_character_is_not_made() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let name = "new \u{378}";
        let is_refused = |result: Result<Item, Error>| {
            matches!(result, Err(Error::Format(FormatError::InvalidName)))
        };
        assert!(is_refused(save(&mut s, &root, name, b"1")));
        assert!(is_refused(s.create_dir(&root, name, 1)));
        assert!(is_refused(s.create_link(&root, name, "x", 1)));
        let other = save(&mut s, &root, "other", b"1").unwrap();
        assert!(is_refused(s.rename(&root, &other, &root, name, 1)));
        assert_eq!(names(&mut s, &root), ["other"]);
    }

    /// A newer program, which knows the last character, may have made these.
    #[test]
    fn entry_with_an_unknown_character_in_its_name_is_worked_on_where_it_is() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let b = bob.join(&world, &mut a);
        let long = "\u{e9}".repeat(100) + "\u{ffff}";
        let files = ["\u{e9}\u{ffff}", "n\u{ffff}", &long];
        let folders = ["\u{e9}d\u{ffff}", "d\u{ffff}"].map(String::from);
        for name in files {
            put_file(&b, &root, name, name.as_bytes(), 0);
        }
        for name in &folders {
            put_dir(&b, &root, name, 1);
        }
        /// Every entry is at its place and nowhere else, and is found there.
        fn look(s: &mut Test<'_>, folders: &[String], files: &[(&str, &[u8])]) {
            let root = s.root();
            let all = files.iter().map(|(name, _)| *name);
            let mut all: Vec<_> = all.chain(folders.iter().map(|name| &name[..])).collect();
            let places = all.iter().map(|name| s.disk_name(&root, name).unwrap().1);
            let mut places: Vec<_> = places.collect();
            places.sort();
            let mut there = store_names(s, &root);
            there.sort();
            assert_eq!(there, places);
            all.sort();
            assert_eq!(names(s, &root), all);
            for (name, content) in files {
                assert_eq!(s.get(&root, name).unwrap().name, *name);
                assert_eq!(load(s, &root, name).unwrap(), *content, "{name:?}");
            }
            for name in folders {
                assert_eq!(s.get(&root, name).unwrap().name, *name);
            }
            let report = s.check(true).unwrap();
            assert!(report.findings.is_empty(), "{report:?}");
        }
        let before = files.map(|name| (name, name.as_bytes()));
        look(&mut a, &folders, &before);
        // As a human may type it.
        assert_eq!(a.get(&root, "e\u{301}\u{ffff}").unwrap().name, files[0]);

        a.revoke(&[bob.id()]).unwrap();
        assert_eq!(a.sign_known_again().unwrap().count, 5);
        look(&mut a, &folders, &before);

        let old = a.old_entries().unwrap().past;
        assert_eq!(old.len(), 5);
        for (dir, item) in &old {
            a.reencrypt(dir, item, MAX).unwrap();
        }
        assert!(a.old_entries().unwrap().past.is_empty());
        look(&mut a, &folders, &before);

        let contents = [&b"1"[..], b"2", b"3"];
        for (name, content) in files.into_iter().zip(contents) {
            save(&mut a, &root, name, content).unwrap();
        }
        look(
            &mut a,
            &folders,
            &[0, 1, 2].map(|i| (files[i], contents[i])),
        );

        // As a large file is replaced. The name is there, so it is not new.
        let contents = [&b"4"[..], b"5", b"6"];
        for (name, content) in files.into_iter().zip(contents) {
            assert!(matches!(a.create_file(&root, name), Err(Error::Exists)));
            let part = save(&mut a, &root, "part", content).unwrap();
            a.rename(&root, &part, &root, name, 1).unwrap();
        }
        look(
            &mut a,
            &folders,
            &[0, 1, 2].map(|i| (files[i], contents[i])),
        );

        for (from, to) in [(files[0], "a"), (&folders[0], "b")] {
            let item = a.get(&root, from).unwrap();
            a.rename(&root, &item, &root, to, 1).unwrap();
        }
        let left = [("a", contents[0]), (files[1], contents[1])];
        for name in [files[2], &folders[1]] {
            let item = a.get(&root, name).unwrap();
            a.remove(&root, &item).unwrap();
        }
        look(&mut a, &["b".into()], &left);
    }

    #[test]
    fn entries_are_moved_and_replaced() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let d = mkdir(&mut s, &root, "d");
        let e = mkdir(&mut s, &d, "e");
        save(&mut s, &root, "new", b"new").unwrap();
        let old = save(&mut s, &e, "old", b"old").unwrap();
        let new = s.get(&root, "new").unwrap();
        let same = s.rename(&root, &new, &root, "new", 1).unwrap();
        assert_eq!(same.version(), new.version());
        let moved = s.rename(&root, &new, &e, "old", 1).unwrap();
        assert!(moved.version() > old.version());
        assert_eq!(load(&mut s, &e, "old").unwrap(), b"new");
        assert!(names(&mut s, &e) == ["old"] && names(&mut s, &root) == ["d"]);
        let blocks = s.changes.store().block_files().unwrap().items;
        assert_eq!(blocks, [moved.entry.header.file_id]);

        let link = s.create_link(&root, "link", "../x", 4).unwrap();
        let target = "../x".to_string();
        let meta = EntryMeta::Symlink {
            target,
            mtime_ms: 4,
        };
        assert_eq!(s.rename(&root, &link, &d, "l", 1).unwrap().meta, meta);
        assert_eq!(s.get(&d, "l").unwrap().meta, meta);

        // Directories.
        let item = s.get(&root, "d").unwrap();
        let itself = s.rename(&root, &item, &e, "x", 1);
        assert!(matches!(itself, Err(Error::Format(FormatError::Malformed))));
        let file = save(&mut s, &root, "f", b"").unwrap();
        assert!(matches!(
            s.rename(&root, &item, &root, "f", 1),
            Err(Error::Exists)
        ));
        assert!(matches!(
            s.rename(&root, &file, &root, "d", 1),
            Err(Error::Exists)
        ));
        assert!(matches!(
            s.rename(&d, &file, &root, "g", 1),
            Err(Error::NotFound)
        ));
        s.rename(&root, &item, &root, "z", 1).unwrap();
        let found = s.find_dir("z/e").unwrap();
        assert_eq!(load(&mut s, &found, "old").unwrap(), b"new");
        assert!(s.take_notices().is_empty());
    }

    #[test]
    fn trace_of_a_move_is_replaced_and_does_not_keep_a_directory() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let d = mkdir(&mut s, &root, "d");
        for name in ["a", "b"] {
            let item = save(&mut s, &d, name, name.as_bytes()).unwrap();
            let bytes = item.entry.encode();
            s.rename(&d, &item, &root, name, 1).unwrap();
            // As after a crash.
            let store = s.changes.store();
            store.put_entry(d.id(), item.disk_name(), &bytes).unwrap();
        }
        assert!(names(&mut s, &d).is_empty());
        let new = save(&mut s, &d, "a", b"another").unwrap();
        let item = s.get(&root, "d").unwrap();
        assert!(matches!(s.remove(&root, &item), Err(Error::NotEmpty)));
        s.remove(&d, &new).unwrap();
        s.remove(&root, &item).unwrap();
        assert_eq!(names(&mut s, &root), ["a", "b"]);
        assert_eq!(load(&mut s, &root, "a").unwrap(), b"a");
        assert_eq!(load(&mut s, &root, "b").unwrap(), b"b");
        assert_eq!(s.changes.store().directories().unwrap().items, [*root.id()]);
    }

    #[test]
    fn only_an_empty_directory_is_deleted() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let d = mkdir(&mut s, &root, "d");
        let item = s.get(&root, "d").unwrap();
        let folder = clatra_storage::layout::directory_path(d.id());
        // It may be damaged, or not be readable yet.
        let damaged = format!("{folder}/{}.clh", s.disk_name(&d, "x").unwrap().1);
        world.disk.create(&damaged, b"junk").unwrap();
        assert!(matches!(s.remove(&root, &item), Err(Error::NotEmpty)));
        world.disk.remove_file(&damaged).unwrap();
        let foreign = format!("{folder}/.DS_Store");
        world.disk.create(&foreign, b"").unwrap();
        s.remove(&root, &item).unwrap();
        assert!(names(&mut s, &root).is_empty());
        world.disk.len(&foreign).unwrap();

        let e = mkdir(&mut s, &root, "e");
        let item = s.get(&root, "e").unwrap();
        assert!(s.is_here(&e).unwrap());
        s.changes.store().remove_directory(e.id()).unwrap();
        assert!(!s.is_here(&e).unwrap());
        let result = s.remove(&root, &item);
        assert!(matches!(result, Err(Error::DirectoryMissing)));
    }

    /// What is in a directory can be the only thing that names a removal, and to delete
    /// the directory can be the first time that this device looks into it.
    #[test]
    fn deleting_a_directory_looks_at_the_headers_in_it() {
        let (world, local, bob) = (World::new(), TestDisk::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        drop(bob.join(&world, &mut a));
        let mut b = second(&world, &local);
        let dir = mkdir(&mut a, &root, "dir");
        let before = world.access_files();
        a.revoke(&[bob.id()]).unwrap();
        save(&mut a, &dir, "file", b"after the removal").unwrap();
        world.hold_back(&before);

        let item = b.get(&root, "dir").unwrap();
        assert!(matches!(b.remove(&root, &item), Err(Error::NotEmpty)));
        // Bob has the root under which it would write.
        let result = b.prepare_to_write();
        assert!(matches!(result, Err(Error::Waits(_))), "{result:?}");
    }

    #[test]
    fn deleted_entry_put_back_is_noticed() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let item = save(&mut s, &root, "a", b"a").unwrap();
        s.remove(&root, &item).unwrap();
        assert!(s.changes.store().block_files().unwrap().items.is_empty());
        drop(s);
        let mut s = world.open();
        let store = s.changes.store();
        let bytes = item.entry.encode();
        store
            .put_entry(root.id(), item.disk_name(), &bytes)
            .unwrap();
        let listing = s.list(&root).unwrap();
        assert!(matches!(
            listing.problems[0].why,
            Why::Alarm(Alarm::Rollback)
        ));
        // Nor is it overwritten silently.
        let result = s.create_file(&root, "a");
        assert!(matches!(result.err(), Some(Error::Alarm(Alarm::Rollback))));
    }

    #[test]
    fn missing_and_extra_blocks_stop_a_change() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let item = save(&mut s, &root, "a", b"signed").unwrap();
        let path = clatra_storage::layout::blocks_path(&item.entry.header.file_id);
        let len = world.disk.len(&path).unwrap();
        world.disk.write_at(&path, len, b"extra").unwrap();
        let result = save(&mut s, &root, "a", b"more");
        assert!(matches!(
            result,
            Err(Error::Storage(clatra_storage::Error::ExtraBlocks))
        ));
        world.disk.set_len(&path, len).unwrap();
        let item = save(&mut s, &root, "a", b"more").unwrap();
        world.disk.set_len(&path, 3).unwrap();
        let mut edit = s.edit_file(&root, &item).unwrap();
        let result = s.commit(&mut edit, 1, MAX);
        assert!(matches!(result, Err(Error::BlocksMissing)));
    }

    /// Whatever fails, the next change finishes what was begun.
    #[test]
    fn pending_change_is_finished_by_the_next_one() {
        let mut was_pending = false;
        for count in 0..LIMIT {
            let world = World::new();
            let mut s = world.create();
            let root = s.root();
            save(&mut s, &root, "a", b"old").unwrap();
            world.disk.fail_after(count, Fault::Once);
            let result = save(&mut s, &root, "a", b"new");
            let is_done = world.disk.resume();
            save(&mut s, &root, "b", b"b").unwrap();
            let content = load(&mut s, &root, "a").unwrap();
            if let Err(Error::Storage(clatra_storage::Error::Pending(_))) = result {
                was_pending = true;
                assert_eq!(content, b"new");
                assert!(matches!(
                    s.take_notices()[..],
                    [Notice::Recovered {
                        outcome: Outcome::Applied { .. },
                        ..
                    }]
                ));
            }
            save(&mut s, &root, "a", b"newer").unwrap();
            if is_done {
                break;
            }
        }
        assert!(was_pending);
    }

    /// The header of a failed change may have reached another device.
    #[test]
    fn version_of_a_failed_change_is_not_used_again() {
        let mut was_unclear = false;
        for count in 0..LIMIT {
            let world = World::new();
            let mut s = world.create();
            let root = s.root();
            world.disk.settle();
            world.disk.fail_after(count, Fault::PowerLoss);
            let result = save(&mut s, &root, "a", b"1");
            drop(s);
            world.disk.restart(0);
            if result.is_ok() {
                break;
            }
            if let Err(Error::Storage(clatra_storage::Error::Unclear(_))) = result {
                was_unclear = true;
                let mut s = world.open();
                let disk_name = s.disk_name(&root, "a").unwrap().1;
                // Missing or not, after the power loss.
                let _ = s.changes.store().remove_entry(root.id(), &disk_name);
                assert_eq!(save(&mut s, &root, "a", b"2").unwrap().version(), 2);
            }
        }
        assert!(was_unclear);
    }

    #[test]
    fn version_is_higher_than_that_of_a_trace() {
        let world = World::new();
        let mut a = world.create();
        let root = a.root();
        let d = mkdir(&mut a, &root, "d");
        for name in ["x", "y"] {
            for content in [b"1", b"2", b"3"] {
                save(&mut a, &d, name, content).unwrap();
            }
            let item = a.get(&d, name).unwrap();
            a.rename(&d, &item, &root, name, 1).unwrap();
            let store = a.changes.store();
            let bytes = item.entry.encode();
            store.put_entry(d.id(), item.disk_name(), &bytes).unwrap();
        }
        // Another device has never seen the traces where they are.
        let local = TestDisk::new();
        let mut b = second(&world, &local);
        assert_eq!(names(&mut b, &root), ["d", "x", "y"]);
        assert_eq!(save(&mut b, &d, "x", b"new").unwrap().version(), 4);
        assert_eq!(b.create_link(&d, "y", "z", 1).unwrap().version(), 4);
    }

    #[test]
    fn old_header_of_a_vanished_file_is_not_overwritten() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let item = save(&mut s, &root, "a", b"a").unwrap();
        let moved = s.rename(&root, &item, &root, "b", 1).unwrap();
        let store = s.changes.store();
        store.remove_entry(root.id(), moved.disk_name()).unwrap();
        let bytes = item.entry.encode();
        store
            .put_entry(root.id(), item.disk_name(), &bytes)
            .unwrap();
        let result = s.create_file(&root, "a");
        assert!(matches!(result.err(), Some(Error::Alarm(Alarm::Leftover))));
    }

    type Action = fn(&mut Test<'_>, &Dir) -> Result<(), Error>;

    /// Cuts the power at every step; afterwards `a` and `b` have to be as
    /// before or as after the action.
    fn cut_power(is_local: bool, action: Action) {
        type Seen = Vec<(String, Vec<u8>)>;
        let seen = |s: &mut Test<'_>| -> Seen {
            let root = s.root();
            let all = names(s, &root).into_iter();
            all.map(|n| (n.clone(), load(s, &root, &n).unwrap()))
                .collect()
        };
        let long = vec![7; BLOCK];
        for count in 0..LIMIT {
            let world = World::new();
            let mut s = world.create();
            let root = s.root();
            save(&mut s, &root, "a", &long).unwrap();
            save(&mut s, &root, "b", b"b").unwrap();
            let before = seen(&mut s);
            let disk = if is_local { &world.local } else { &world.disk };
            disk.fail_after(count, Fault::PowerLoss);
            let result = action(&mut s, &root);
            drop(s);
            let is_done = result.is_ok();
            world.disk.restart(count as u64);
            world.local.restart(count as u64 + 1);
            let mut s = world.open();
            let now = seen(&mut s);
            if is_done {
                assert_ne!(now, before);
                return;
            }
            if now != before {
                // Doing the same without a fault gives the same.
                let clean = World::new();
                let mut c = clean.create();
                let r = c.root();
                save(&mut c, &r, "a", &long).unwrap();
                save(&mut c, &r, "b", b"b").unwrap();
                action(&mut c, &r).unwrap();
                assert_eq!(now, seen(&mut c), "step {count}");
            }
            // The storage can still be used, with numbers not used before.
            save(&mut s, &root, "c", b"c").unwrap();
            assert_eq!(load(&mut s, &root, "c").unwrap(), b"c");
        }
        panic!("the action never succeeds");
    }

    #[test]
    fn power_loss_while_overwriting() {
        let action: Action = |s, root| save(s, root, "b", b"changed").map(drop);
        cut_power(false, action);
        cut_power(true, action);
    }

    #[test]
    fn power_loss_while_appending() {
        let action: Action = |s, root| {
            let item = s.get(root, "a")?;
            let mut edit = s.edit_file(root, &item)?;
            s.write(&mut edit, BLOCK as u64, b"appended")?;
            s.commit(&mut edit, 1, MAX).map(drop)
        };
        cut_power(false, action);
        cut_power(true, action);
    }

    #[test]
    fn power_loss_while_creating() {
        let action: Action = |s, root| save(s, root, "d", b"new").map(drop);
        cut_power(false, action);
        cut_power(true, action);
    }

    #[test]
    fn power_loss_while_replacing() {
        let action: Action = |s, root| {
            let item = s.get(root, "a")?;
            s.rename(root, &item, root, "b", 1).map(drop)
        };
        cut_power(false, action);
        cut_power(true, action);
    }

    #[test]
    fn power_loss_while_deleting() {
        let action: Action = |s, root| {
            let item = s.get(root, "a")?;
            s.remove(root, &item)
        };
        cut_power(false, action);
        cut_power(true, action);
    }

    /// The storage and the state lie on one drive. A flush of the state that
    /// fails is made good for the state, but not for the content of the file,
    /// which was written before.
    #[test]
    fn one_failed_step_makes_no_false_report() {
        // The last block of a file is changed through the journal.
        let long = [vec![7; BLOCK], b"b".to_vec()].concat();
        let changed = [vec![7; BLOCK], b"changed".to_vec()].concat();
        let actions: [(&str, &[u8]); 3] = [("new", &long), ("a", &changed), ("full", &long)];
        for (name, content) in actions {
            for is_local in [false, true] {
                for step in 0..=LIMIT {
                    assert!(step < LIMIT, "the action never ends");
                    let world = World::on_one_drive(TestDisk::new());
                    let mut s = world.create();
                    let root = s.root();
                    save(&mut s, &root, "a", &long).unwrap();
                    save(&mut s, &root, "full", &long[..BLOCK]).unwrap();
                    world.disk.settle();
                    world.local.settle();
                    let disk = if is_local { &world.local } else { &world.disk };
                    disk.fail_after(step, Fault::Once);
                    let saved = save(&mut s, &root, name, content);
                    let is_over = disk.resume();
                    let is_done = match saved {
                        Ok(_) => true,
                        // The next change or opening makes it.
                        Err(Error::Storage(clatra_storage::Error::Pending(_))) => true,
                        // Doing it again helps.
                        Err(_) if step % 2 == 0 => {
                            save(&mut s, &root, name, content).unwrap();
                            true
                        }
                        Err(_) => false,
                    };
                    drop(s);
                    for seed in 0..4 {
                        world.disk.restart(seed);
                        world.local.restart(seed);
                        let now = load(&mut world.open(), &root, name).ok();
                        let at = format!("{name}, local {is_local}, step {step}, seed {seed}");
                        assert!(!is_done || now.as_deref() == Some(content), "{at}");
                    }
                    if is_over {
                        assert!(is_done);
                        break;
                    }
                }
            }
        }
    }

    /// The journal lies beside the state. If it is lost with a failed flush of
    /// the state, signed blocks must not be overwritten because of it: after
    /// a power loss there would be neither the old version nor the new one.
    #[test]
    fn nothing_is_overwritten_after_a_failed_flush() {
        let (mut last_step, mut cuts) = (false, 0);
        for step in 0..LIMIT {
            for cut in 0..LIMIT {
                let world = World::on_one_drive(TestDisk::new());
                let mut s = world.create();
                let root = s.root();
                save(&mut s, &root, "a", b"old").unwrap();
                world.disk.settle();
                world.local.settle();
                world.local.fail_after(step, Fault::Once);
                world.disk.fail_after(cut, Fault::PowerLoss);
                let _ = save(&mut s, &root, "a", b"changed");
                drop(s);
                last_step = world.local.resume();
                let is_over = world.disk.resume();
                for seed in 0..4 {
                    world.disk.restart(seed);
                    world.local.restart(seed);
                    let now = load(&mut world.open(), &root, "a").unwrap();
                    let at = format!("step {step}, cut {cut}, seed {seed}");
                    assert!(now == b"old" || now == b"changed", "{at}: {now:?}");
                }
                if is_over {
                    break;
                }
                cuts += 1;
            }
            if last_step {
                assert!(cuts > step);
                return;
            }
        }
        panic!("the action never ends");
    }

    #[test]
    fn damaged_state_is_set_aside() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        save(&mut s, &root, "a", b"a").unwrap();
        drop(s);
        let id = world.id();
        let aside = || state::State::set_aside(&world.local, &id);
        assert!(matches!(aside(), Err(state::Error::Exists)));
        let dir = state::State::<&TestDisk>::dir(&id);
        for n in 1..3 {
            world
                .local
                .write_at(&format!("{dir}/state.log"), 0, &[0xff; 60])
                .unwrap();
            let result = world.try_open().err();
            assert!(matches!(result, Some(Error::State(state::Error::Damaged))));
            let path = aside().unwrap();
            assert_eq!(path, format!("{dir}/state.log.damaged-{n}"));
            world.local.len(&path).unwrap();
            let result = world.try_open().err();
            assert!(matches!(result, Some(Error::State(state::Error::Missing))));
            let mut s = second(&world, &world.local);
            assert_eq!(load(&mut s, &root, "a").unwrap(), b"a");
        }
    }

    /// Two devices take turns on one folder; both have to see what a simple
    /// model has.
    #[test]
    fn two_devices_agree_with_a_model() {
        (1..=6).for_each(run_model);
    }

    #[test]
    fn two_devices_agree_with_a_model_again() {
        (7..=12).for_each(run_model);
    }

    #[derive(Clone, Debug, PartialEq)]
    enum Node {
        File(Vec<u8>),
        Link(String),
        Dir,
    }

    fn run_model(seed: u64) {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut random = move |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 20) as usize % n
        };
        let world = World::new();
        let local = TestDisk::new();
        let mut devices = [world.create(), second(&world, &local)];
        // Two levels are enough: "name" and "dir/name".
        let mut model: BTreeMap<String, Node> = BTreeMap::new();
        for step in 0..120 {
            let device = random(2);
            if random(12) == 0 {
                let key: Identity = world.identity();
                let disk = if device == 0 { &world.local } else { &local };
                let [a, b] = devices;
                let (old, other) = if device == 0 { (a, b) } else { (b, a) };
                drop(old);
                let new = open_on(&world, disk, &Key::Identity(&key)).unwrap();
                devices = if device == 0 {
                    [new, other]
                } else {
                    [other, new]
                };
            }
            let s = &mut devices[device];
            let dirs: Vec<String> = model
                .iter()
                .filter(|(_, node)| **node == Node::Dir)
                .map(|(path, _)| format!("{path}/"))
                .chain([String::new()])
                .collect();
            let mut path = |top: bool| {
                let parent = if top { "" } else { &dirs[random(dirs.len())] };
                (parent.to_string(), ["a", "b", "c"][random(3)].to_string())
            };
            let is_top = step % 3 == 0;
            let ((from, name), (to, new_name)) = (path(is_top), path(is_top));
            let (full, new_full) = (format!("{from}{name}"), format!("{to}{new_name}"));
            let dir = s.find_dir(&from).unwrap();
            let there = model.get(&full).cloned();
            let has_inner = model.keys().any(|k| k.starts_with(&format!("{full}/")));
            match random(6) {
                0 | 1 if there != Some(Node::Dir) && !matches!(there, Some(Node::Link(_))) => {
                    let len = [0, 3, BLOCK, BLOCK + 1, 2 * BLOCK][random(5)];
                    let content = vec![step as u8; len];
                    save(s, &dir, &name, &content).unwrap();
                    model.insert(full, Node::File(content));
                }
                2 if from.is_empty() && there.is_none() => {
                    s.create_dir(&dir, &name, 1).unwrap();
                    model.insert(full, Node::Dir);
                }
                3 if there.is_none() => {
                    s.create_link(&dir, &name, &full, 1).unwrap();
                    model.insert(full.clone(), Node::Link(full));
                }
                4 if there.is_some() => {
                    let item = s.get(&dir, &name).unwrap();
                    let result = s.remove(&dir, &item);
                    if has_inner {
                        assert!(matches!(result, Err(Error::NotEmpty)));
                    } else {
                        result.unwrap();
                        model.remove(&full);
                    }
                }
                5 if there.is_some() && (there != Some(Node::Dir) || to.is_empty()) => {
                    let target = s.find_dir(&to).unwrap();
                    let item = s.get(&dir, &name).unwrap();
                    let result = s.rename(&dir, &item, &target, &new_name, 1);
                    let occupant = model.get(&new_full);
                    let has_dir = there == Some(Node::Dir) || occupant == Some(&Node::Dir);
                    if full == new_full {
                        result.unwrap();
                    } else if occupant.is_some() && has_dir {
                        assert!(matches!(result, Err(Error::Exists)), "{result:?}");
                    } else {
                        result.unwrap();
                        let inner = format!("{full}/");
                        let moved: Vec<_> = model
                            .keys()
                            .filter(|k| **k == full || k.starts_with(&inner))
                            .cloned()
                            .collect();
                        for old in moved {
                            let node = model.remove(&old).unwrap();
                            model.insert(format!("{new_full}{}", &old[full.len()..]), node);
                        }
                    }
                }
                _ => {}
            }
            if random(4) == 0 {
                let s = &mut devices[random(2)];
                assert_eq!(snapshot(s), model, "seed {seed}, step {step}");
            }
        }
        for s in &mut devices {
            assert_eq!(snapshot(s), model, "seed {seed}");
            let files = model
                .values()
                .filter(|n| matches!(n, Node::File(c) if !c.is_empty()));
            assert!(s.changes.store().block_files().unwrap().items.len() >= files.count());
            let folders = s.changes.store().directories().unwrap().items.len();
            let dirs = model.values().filter(|n| **n == Node::Dir).count();
            assert_eq!(folders, dirs + 1);
        }
    }

    fn snapshot(s: &mut Test<'_>) -> BTreeMap<String, Node> {
        let mut found = BTreeMap::new();
        let mut open = vec![(String::new(), s.root())];
        while let Some((prefix, dir)) = open.pop() {
            for name in names(s, &dir) {
                let item = s.get(&dir, &name).unwrap();
                let path = format!("{prefix}{name}");
                let node = match &item.meta {
                    EntryMeta::File { .. } => Node::File(load(s, &dir, &name).unwrap()),
                    EntryMeta::Symlink { target, .. } => Node::Link(target.clone()),
                    EntryMeta::Directory { .. } => {
                        open.push((format!("{path}/"), s.enter(&dir, &item).unwrap()));
                        Node::Dir
                    }
                };
                found.insert(path, node);
            }
        }
        found
    }

    #[test]
    fn repeated_rename_after_an_error_keeps_the_content() {
        let mut has_failed = false;
        for count in 0..LIMIT {
            let world = World::new();
            let mut s = world.create();
            let root = s.root();
            let item = save(&mut s, &root, "a", b"precious").unwrap();
            world.disk.fail_after(count, Fault::Once);
            let result = s.rename(&root, &item, &root, "b", 1);
            let is_done = world.disk.resume();
            if let Err(first) = result {
                has_failed = true;
                // The caller repeats the call with what it has.
                let second = s.rename(&root, &item, &root, "b", 1).map(|_| ());
                let a = load(&mut s, &root, "a");
                let b = load(&mut s, &root, "b");
                let is_kept = [&a, &b]
                    .iter()
                    .any(|c| matches!(c, Ok(c) if c == b"precious"));
                assert!(
                    is_kept,
                    "step {count}: first {first:?}, second {second:?}, a {a:?}, b {b:?}"
                );
            }
            if is_done {
                break;
            }
        }
        assert!(has_failed);
    }

    #[test]
    fn rename_repeated_after_power_loss_keeps_the_content() {
        for count in 0..LIMIT {
            for seed in 0..16 {
                let world = World::new();
                let mut s = world.create();
                let root = s.root();
                let item = save(&mut s, &root, "a", b"precious").unwrap();
                world.disk.settle();
                world.local.settle();
                world.disk.fail_after(count, Fault::PowerLoss);
                let result = s.rename(&root, &item, &root, "b", 1);
                drop(s);
                if result.is_ok() {
                    return;
                }
                world.disk.restart(seed);
                world.local.restart(seed + 1);
                let mut s = world.open();
                // The user still sees "a" and renames it again.
                let mut second = None;
                if let Ok(item) = s.get(&root, "a") {
                    second = Some(s.rename(&root, &item, &root, "b", 1).map(|_| ()));
                }
                let a = load(&mut s, &root, "a");
                let b = load(&mut s, &root, "b");
                let is_kept = [&a, &b]
                    .iter()
                    .any(|c| matches!(c, Ok(c) if c == b"precious"));
                assert!(
                    is_kept,
                    "step {count}, seed {seed}: first {result:?}, second {second:?}, a {a:?}, b {b:?}"
                );
            }
        }
        panic!("never succeeds");
    }

    /// Syncing brings the new header of a move before it removes the old one.
    #[test]
    fn rename_of_a_trace_keeps_the_content() {
        let world = World::new();
        let local = TestDisk::new();
        let mut a = world.create();
        let mut b = second(&world, &local);
        let root = a.root();
        let item = save(&mut a, &root, "a", b"precious").unwrap();
        let seen = b.get(&root, "a").unwrap();
        b.rename(&root, &seen, &root, "b", 1).unwrap();
        let bytes = item.entry.encode();
        let store = a.changes.store();
        store
            .put_entry(root.id(), item.disk_name(), &bytes)
            .unwrap();
        // The user of `a` does the same with the entry it has.
        let result = a.rename(&root, &item, &root, "b", 1).map(|_| ());
        let content = load(&mut a, &root, "b");
        assert!(
            matches!(&content, Ok(c) if c == b"precious"),
            "rename {result:?}, b reads {content:?}"
        );
    }

    /// Puts back the header and the blocks of an earlier version.
    fn roll_back(world: &World, s: &Test<'_>, root: &Dir, item: &Item, blocks: &[u8]) {
        let path = clatra_storage::layout::blocks_path(&item.entry.header.file_id);
        world.disk.set_len(&path, blocks.len() as u64).unwrap();
        world.disk.write_at(&path, 0, blocks).unwrap();
        let bytes = item.entry.encode();
        let store = s.changes.store();
        store
            .put_entry(root.id(), item.disk_name(), &bytes)
            .unwrap();
    }

    #[test]
    fn commit_does_not_hide_a_rollback() {
        let world = World::new();
        let local = TestDisk::new();
        let mut a = world.create();
        let mut b = second(&world, &local);
        let root = a.root();
        let item = save(&mut a, &root, "x", b"first").unwrap();
        let path = clatra_storage::layout::blocks_path(&item.entry.header.file_id);
        let blocks = world.disk.read(&path, 1 << 20).unwrap();
        let mut edit = a.edit_file(&root, &item).unwrap();
        save(&mut b, &root, "x", b"second, from b").unwrap();
        // This device has seen the newer version.
        assert_eq!(load(&mut a, &root, "x").unwrap(), b"second, from b");
        roll_back(&world, &a, &root, &item, &blocks);
        assert!(matches!(
            a.get(&root, "x"),
            Err(Error::Alarm(Alarm::Rollback))
        ));
        a.write(&mut edit, 0, b"F").unwrap();
        let result = a.commit(&mut edit, 1, MAX);
        let after = a.get(&root, "x").map(|i| i.version());
        let content = load(&mut a, &root, "x");
        assert!(
            result.is_err(),
            "committed over the rollback; now get gives {after:?}, content {content:?}"
        );
    }

    #[test]
    fn rename_does_not_hide_a_rollback_or_reuse_a_version() {
        let world = World::new();
        let local = TestDisk::new();
        let mut a = world.create();
        let mut b = second(&world, &local);
        let root = a.root();
        let item = save(&mut a, &root, "x", b"first").unwrap();
        let path = clatra_storage::layout::blocks_path(&item.entry.header.file_id);
        let blocks = world.disk.read(&path, 1 << 20).unwrap();
        let newer = save(&mut b, &root, "x", b"second, from b").unwrap();
        assert_eq!(load(&mut a, &root, "x").unwrap(), b"second, from b");
        roll_back(&world, &a, &root, &item, &blocks);
        let result = a.rename(&root, &item, &root, "y", 1);
        if let Ok(moved) = &result {
            let content = load(&mut a, &root, "y");
            panic!(
                "moved a rolled back entry: version {} with hash {:?}, the newer one had version {} with hash {:?}; y reads {content:?}",
                moved.version(),
                &moved.hash[..4],
                newer.version(),
                &newer.hash[..4],
            );
        }
    }

    #[test]
    fn commit_at_a_trace_of_a_move_is_refused() {
        let world = World::new();
        let local = TestDisk::new();
        let mut a = world.create();
        let mut b = second(&world, &local);
        let root = a.root();
        let item = save(&mut a, &root, "x", b"one").unwrap();
        let mut edit = a.edit_file(&root, &item).unwrap();
        let seen = b.get(&root, "x").unwrap();
        let moved = b.rename(&root, &seen, &root, "y", 1).unwrap();
        // Syncing has brought the new header, but not yet removed the old one.
        let bytes = item.entry.encode();
        let store = a.changes.store();
        store
            .put_entry(root.id(), item.disk_name(), &bytes)
            .unwrap();
        assert_eq!(names(&mut a, &root), ["y"]);
        a.write(&mut edit, 0, b"two").unwrap();
        let result = a.commit(&mut edit, 1, MAX);
        if let Ok(new) = &result {
            let y_on_b = load(&mut b, &root, "y");
            let y_on_a = load(&mut a, &root, "y");
            panic!(
                "committed version {} at the old place, the moved entry has version {}; y on b: {y_on_b:?}, y on a: {y_on_a:?}",
                new.version(),
                moved.version(),
            );
        }
    }

    #[test]
    fn stale_dir_does_not_make_a_cycle() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let a_dir = mkdir(&mut s, &root, "a");
        let b_dir = mkdir(&mut s, &root, "b");
        save(&mut s, &a_dir, "f", b"data").unwrap();
        let a_item = s.get(&root, "a").unwrap();
        let b_item = s.get(&root, "b").unwrap();
        s.rename(&root, &b_item, &a_dir, "b", 1).unwrap();
        // `b_dir` is from before the move.
        let result = s.rename(&root, &a_item, &b_dir, "a", 1);
        let left = names(&mut s, &root);
        let found = s.find_dir("a").map(|_| ());
        assert!(
            result.is_err(),
            "a is in b and b is in a; the root lists {left:?}, a: {found:?}"
        );
    }

    /// Until the next listing nothing else would show that it was done.
    #[test]
    fn finished_change_is_remembered() {
        for count in 0..LIMIT {
            let world = World::new();
            let mut s = world.create();
            let root = s.root();
            let old = save(&mut s, &root, "a", b"old").unwrap();
            world.disk.fail_after(count, Fault::Once);
            let result = save(&mut s, &root, "a", b"new");
            assert!(!world.disk.resume(), "never pending");
            if matches!(
                result,
                Err(Error::Storage(clatra_storage::Error::Pending(_)))
            ) {
                drop(s);
                let mut s = world.open();
                let bytes = old.entry.encode();
                let store = s.changes.store();
                store.put_entry(root.id(), old.disk_name(), &bytes).unwrap();
                let result = s.get(&root, "a");
                assert!(matches!(result, Err(Error::Alarm(Alarm::Rollback))));
                return;
            }
        }
    }

    /// The header was stored, although there was an error.
    #[test]
    fn unclear_commit_is_made_certain() {
        for count in 0..LIMIT {
            let mut is_done = false;
            for seed in 0..8 {
                let world = World::new();
                let mut s = world.create();
                let root = s.root();
                let mut edit = s.create_file(&root, "a").unwrap();
                s.write(&mut edit, 0, b"1").unwrap();
                world.disk.settle();
                world.disk.fail_after(count, Fault::Once);
                let result = s.commit(&mut edit, 1, MAX);
                is_done = world.disk.resume();
                if result.is_err() {
                    s.commit(&mut edit, 1, MAX).unwrap();
                }
                world.disk.restart(seed);
                assert_eq!(load(&mut s, &root, "a").unwrap(), b"1");
                s.write(&mut edit, 1, b"2").unwrap();
                s.commit(&mut edit, 1, MAX).unwrap();
            }
            if is_done {
                return;
            }
        }
        panic!("the action never succeeds");
    }

    #[test]
    fn rename_that_was_made_already_only_removes_the_old_header() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let item = save(&mut s, &root, "a", b"precious").unwrap();
        let moved = s.rename(&root, &item, &root, "b", 1).unwrap();
        let store = s.changes.store();
        let bytes = item.entry.encode();
        store
            .put_entry(root.id(), item.disk_name(), &bytes)
            .unwrap();
        let again = s.rename(&root, &item, &root, "b", 1).unwrap();
        assert_eq!(again.version(), moved.version());
        assert_eq!(store_names(&s, &root), [moved.disk_name()]);
        assert_eq!(load(&mut s, &root, "b").unwrap(), b"precious");
    }

    fn store_names(s: &Test<'_>, dir: &Dir) -> Vec<String> {
        s.changes.store().entries(dir.id()).unwrap().items
    }

    /// An old header that was put back, with the entry from before in hand.
    #[test]
    fn entry_no_longer_in_effect_is_not_changed() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        for is_deleted in [false, true] {
            let old = save(&mut s, &root, "a", b"old").unwrap();
            let new = save(&mut s, &root, "a", b"new and longer").unwrap();
            let shown = if is_deleted { &new } else { &old };
            if is_deleted {
                s.remove(&root, &new).unwrap();
            }
            let store = s.changes.store();
            let bytes = shown.entry.encode();
            store
                .put_entry(root.id(), shown.disk_name(), &bytes)
                .unwrap();
            let path = clatra_storage::layout::blocks_path(&new.entry.header.file_id);
            let len = world.disk.len(&path).ok();
            let results = [
                s.remove(&root, shown),
                s.rename(&root, shown, &root, "b", 1).map(drop),
            ];
            for result in results {
                assert!(matches!(
                    result,
                    Err(Error::Storage(clatra_storage::Error::Changed))
                ));
            }
            assert_eq!(world.disk.len(&path).ok(), len);
            assert_eq!(store_names(&s, &root), [shown.disk_name()]);
            let store = s.changes.store();
            let bytes = new.entry.encode();
            store.put_entry(root.id(), new.disk_name(), &bytes).unwrap();
        }
    }

    /// The new header has to be on the disk before the old one goes, also if
    /// they are in different folders.
    #[test]
    fn repeated_move_survives_a_power_loss() {
        for count in 0..LIMIT {
            let mut is_done = false;
            for seed in 0..12 {
                let world = World::new();
                let mut s = world.create();
                let root = s.root();
                let d = mkdir(&mut s, &root, "d");
                let item = save(&mut s, &root, "a", b"precious").unwrap();
                world.disk.settle();
                world.local.settle();
                world.disk.fail_after(count, Fault::Once);
                let result = s.rename(&root, &item, &d, "b", 1);
                is_done = world.disk.resume();
                if result.is_err() {
                    let _ = s.rename(&root, &item, &d, "b", 1);
                }
                drop(s);
                world.disk.restart(seed);
                world.local.restart(seed + 1);
                let mut s = world.open();
                let found = [load(&mut s, &d, "b"), load(&mut s, &root, "a")];
                let is_kept = found.iter().any(|c| matches!(c, Ok(c) if c == b"precious"));
                assert!(is_kept, "step {count}, seed {seed}: {result:?}, {found:?}");
            }
            if is_done {
                return;
            }
        }
        panic!("the action never succeeds");
    }

    #[test]
    fn finished_change_is_remembered_even_if_the_next_one_fails() {
        for count in 0..LIMIT {
            let world = World::new();
            let mut s = world.create();
            let root = s.root();
            let old = save(&mut s, &root, "a", b"old").unwrap();
            world.disk.fail_after(count, Fault::Once);
            let result = save(&mut s, &root, "a", b"new");
            assert!(!world.disk.resume(), "never pending");
            if !matches!(
                result,
                Err(Error::Storage(clatra_storage::Error::Pending(_)))
            ) {
                continue;
            }
            assert!(s.remove(&root, &old).is_err());
            drop(s);
            let bytes = old.entry.encode();
            let store = clatra_storage::Store::new(&world.disk);
            store.put_entry(root.id(), old.disk_name(), &bytes).unwrap();
            let result = world.open().get(&root, "a");
            assert!(matches!(result, Err(Error::Alarm(Alarm::Rollback))));
            return;
        }
    }

    #[test]
    fn trace_that_became_an_alarm_is_not_overwritten() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let item = save(&mut s, &root, "a", b"a").unwrap();
        let moved = s.rename(&root, &item, &root, "b", 1).unwrap();
        let store = s.changes.store();
        let bytes = item.entry.encode();
        store
            .put_entry(root.id(), item.disk_name(), &bytes)
            .unwrap();
        let mut edit = s.create_file(&root, "a").unwrap();
        let store = s.changes.store();
        store.remove_entry(root.id(), moved.disk_name()).unwrap();
        let result = s.commit(&mut edit, 1, MAX);
        assert!(matches!(result, Err(Error::Alarm(Alarm::Leftover))));
        let listing = s.list(&root).unwrap();
        s.accept(
            &root,
            &listing.problems[0],
            clatra_core::memory::Acceptance::PossibleRollback,
        )
        .unwrap();
        let result = s.commit(&mut edit, 1, MAX);
        assert!(matches!(
            result,
            Err(Error::Storage(clatra_storage::Error::Changed))
        ));
        assert_eq!(load(&mut s, &root, "a").unwrap(), b"a");
    }

    #[test]
    fn directory_moves_into_one_that_was_in_it_before() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let a = mkdir(&mut s, &root, "a");
        let b = mkdir(&mut s, &a, "b");
        let item = s.get(&a, "b").unwrap();
        s.rename(&a, &item, &root, "b", 1).unwrap();
        let item = s.get(&root, "a").unwrap();
        s.rename(&root, &item, &b, "a", 1).unwrap();
        assert_eq!(s.find_dir("b/a").unwrap().id(), a.id());
    }

    /// Our header is there, but storing it again fails too.
    #[test]
    fn edit_stays_usable_if_flushing_fails_twice() {
        let mut was_stored = false;
        for count in 0..LIMIT {
            let world = World::new();
            let mut s = world.create();
            let root = s.root();
            let mut edit = s.create_file(&root, "a").unwrap();
            s.write(&mut edit, 0, b"1").unwrap();
            world.disk.fail_after(count, Fault::ReadOnly);
            let result = s.commit(&mut edit, 1, MAX);
            world.disk.resume();
            if result.is_ok() {
                break;
            }
            if store_names(&s, &root).is_empty() {
                continue;
            }
            was_stored = true;
            s.write(&mut edit, 1, b"2").unwrap();
            assert_eq!(s.commit(&mut edit, 1, MAX).unwrap().version(), 2);
            assert_eq!(load(&mut s, &root, "a").unwrap(), b"12");
        }
        assert!(was_stored);
    }

    /// A file is opened under a root that is taken back before it is changed.
    #[test]
    fn open_file_can_be_changed_though_its_root_does_not_count_any_more() {
        for how in 0..3 {
            let (world, bob, local) = (World::new(), Person::new(), TestDisk::new());
            let owner = crate::testing::owners_key();
            let by_owner = || crate::By::Owner(owner.secret());
            let mut a = world.create();
            let root = a.root();
            let mut b = bob.join(&world, &mut a);
            let role = clatra_core::people::Role::Admin;
            a.set_role(by_owner(), &[bob.id()], role).unwrap();
            b.refresh().unwrap();
            let mut other = world.second(&local);
            let before = world.access_files();
            b.revoke(&[]).unwrap();
            let his = b.root_in_use();
            // The Owner ends his office without having seen this.
            let of_b = world.hold_back(&before);
            let role = clatra_core::people::Role::Editor;
            other.set_role(by_owner(), &[bob.id()], role).unwrap();
            let of_owner = world.hold_back(&before);
            world.bring(&of_b);
            a.refresh().unwrap();
            let item = save(&mut a, &root, "file", b"old").unwrap();
            assert_eq!(item.entry.header.root, his);
            let mut edit = a.edit_file(&root, &item).unwrap();
            a.write(&mut edit, 0, b"new").unwrap();
            world.bring(&of_owner);
            let result = match how {
                0 => a.commit(&mut edit, 1, MAX).map(drop),
                1 => a.rename(&root, &item, &root, "new", 1).map(drop),
                _ => a.remove(&root, &item),
            };
            assert!(result.is_ok(), "{how}: {result:?}");
        }
    }

    /// A file is begun under a root that is taken back before the first commit.
    #[test]
    fn new_file_is_stored_though_its_first_root_is_not_kept() {
        let (world, bob, local) = (World::new(), Person::new(), TestDisk::new());
        let owner = crate::testing::owners_key();
        let by_owner = || crate::By::Owner(owner.secret());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        let role = clatra_core::people::Role::Admin;
        a.set_role(by_owner(), &[bob.id()], role).unwrap();
        b.refresh().unwrap();
        let mut other = world.second(&local);
        let before = world.access_files();
        b.revoke(&[]).unwrap();
        let his = b.root_in_use();
        a.refresh().unwrap();
        assert_eq!(a.root_in_use(), his);
        let mut new = a.create_file(&root, "new").unwrap();
        a.write(&mut new, 0, b"new").unwrap();
        // The Owner ends his office without having seen this.
        let of_b = world.hold_back(&before);
        let role = clatra_core::people::Role::Editor;
        other.set_role(by_owner(), &[bob.id()], role).unwrap();
        world.bring(&of_b);
        a.refresh().unwrap();
        assert_ne!(a.root_in_use(), his);
        assert!(a.people.root(&his).is_none(), "nothing keeps it");
        a.commit(&mut new, 1, MAX).unwrap();
        assert_eq!(load(&mut a, &root, "new").unwrap(), b"new");
    }

    /// Two devices founded the storage with different answers about padding, or
    /// the Owner's key has signed a second first change.
    #[test]
    fn files_stay_as_they_are_when_another_first_change_arrives() {
        use clatra_core::people::{NewEntry, PublicKeys, Role, WayKey, first_change};
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        carol.add(&mut a).unwrap();
        let b = bob.join(&world, &mut a);
        let sizes = [0, 1, 1025, BLOCK - 1, BLOCK, BLOCK + 1, 5 * BLOCK + 7];
        let content = |size: usize, by: u8| vec![by; size];
        for size in sizes {
            save(&mut a, &root, &format!("a {size}"), &content(size, 1)).unwrap();
            put_file(&b, &root, &format!("b {size}"), &content(size, 2), 0);
        }
        let mut open = Vec::new();
        for size in sizes {
            let item = a.get(&root, &format!("a {size}")).unwrap();
            assert_eq!(item.entry.header.plain_len, size as u64);
            open.push(a.edit_file(&root, &item).unwrap());
        }
        let owner = crate::testing::owners_key();
        let key = WayKey::Recovery(owner.secret());
        let book = a.people.book();
        let ways = book.ways().iter().flat_map(|file| file.ways());
        let owner = ways
            .filter_map(|way| way.open(&key, 0).ok())
            .find(|who| who.id().starts_with(&world.id()))
            .unwrap();
        let me = NewEntry {
            keys: PublicKeys::of(&world.identity()).into(),
            role: Role::Admin,
            files: None,
            mark: true,
        };
        // Names have their key from the one with the smallest hash.
        let mut changes = book.changes().values();
        let first = changes
            .find(|change| change.padding.is_some())
            .unwrap()
            .hash;
        let made = std::iter::repeat_with(|| first_change(&owner, vec![me.clone()], true).unwrap())
            .find(|made| made.change.hash > first)
            .unwrap();
        let file = clatra_storage::layout::AccessFile {
            kind: clatra_storage::layout::AccessKind::Change,
            hash: made.change.hash,
        };
        world.disk.create(&file.path(), made.file.bytes()).unwrap();
        a.refresh().unwrap();
        assert!(a.people.padding(), "one of them says so");
        let is_whole = |s: &mut Test<'_>| {
            let report = s.check(true).unwrap();
            assert!(report.findings.is_empty(), "{report:?}");
        };
        is_whole(&mut a);
        for size in sizes {
            assert!(load(&mut a, &root, &format!("a {size}")).unwrap() == content(size, 1));
            assert!(load(&mut a, &root, &format!("b {size}")).unwrap() == content(size, 2));
        }
        // An edit that was open meanwhile is still good.
        for (edit, size) in open.iter_mut().zip(sizes) {
            a.write(edit, size as u64, b"!").unwrap();
            a.commit(edit, 1, MAX).unwrap();
            let mut all = content(size, 1);
            all.push(b'!');
            assert!(load(&mut a, &root, &format!("a {size}")).unwrap() == all);
        }
        is_whole(&mut a);
        // Cut, made longer and written anew, each from the other length.
        for size in sizes {
            for new in [0, 1, size / 2, size, size + 1, size + BLOCK, 3] {
                let name = format!("b {size}");
                let item = a.get(&root, &name).unwrap();
                let mut now = load(&mut a, &root, &name).unwrap();
                let mut edit = a.edit_file(&root, &item).unwrap();
                a.resize(&mut edit, new as u64).unwrap();
                let item = a.commit(&mut edit, 1, MAX).unwrap();
                now.resize(new, 0);
                assert!(load(&mut a, &root, &name).unwrap() == now, "{size} {new}");
                let h = &item.entry.header;
                let padded = clatra_core::entry::padded_len(new as u64).unwrap();
                assert_eq!(h.plain_len, padded, "{size} {new}");
            }
        }
        is_whole(&mut a);
        // Everything again under a new root.
        for size in sizes {
            put_file(&b, &root, &format!("c {size}"), &content(size, 3), 0);
        }
        a.revoke(&[carol.id()]).unwrap();
        for item in a.list(&root).unwrap().items {
            let was = load(&mut a, &root, &item.name).unwrap();
            let new = a.reencrypt(&root, &item, MAX).unwrap();
            assert_eq!(new.entry.header.root, a.root_in_use());
            assert!(load(&mut a, &root, &item.name).unwrap() == was);
        }
        is_whole(&mut a);
    }
}
