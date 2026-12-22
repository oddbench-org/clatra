//! What a repair has taken out of the folder of the storage.
//!
//! What is certainly not needed cannot always be told: a sync client brings
//! things in any order. So nothing with content is deleted there before it
//! lies on this device, byte for byte and with its path, flushed and
//! compared. A human can put it back, and only a human empties the place.
//!
//! It is still encrypted. Putting it back writes the bytes to where they
//! were and nothing else: this device remembers nothing by it, so they are
//! judged like any others that a sync client brings.

use std::io::{self, ErrorKind};

use clatra_core::entry::EntryFile;
use clatra_storage::{
    disk::{Disk, NodeKind},
    layout,
};
use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};

use crate::{
    Error, Storage,
    copies::{Budget, NotRead, files_in_name},
    waiting::now_ms,
};

/// In the folder of this storage on the device.
const FOLDER: &str = "kept";
const EXT: &str = ".clk";
const DRAFT: &str = "draft.new";
const MAGIC: &[u8; 16] = b"clatra-kept-0001";
/// The magic, the time, the offset, the length of the content and that of
/// the path.
const HEAD_LEN: usize = 16 + 8 + 8 + 8 + 4;
const HASH_LEN: u64 = 32;
const MAX_PATH_LEN: usize = 1 << 12;
/// How much is copied at once.
const PART: u64 = 1 << 20;

/// A file, or the end of one, that was in the folder of the storage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeptFile {
    pub id: String,
    /// Where it was. `None` if the record is damaged.
    pub path: Option<String>,
    /// What was before this byte stayed there: only the end was cut off.
    pub offset: u64,
    pub len: u64,
    pub kept_ms: u64,
}

impl KeptFile {
    fn content_at(&self) -> u64 {
        (HEAD_LEN + self.path.as_ref().map_or(0, String::len)) as u64
    }
}

struct Shelf<'a, L> {
    disk: &'a L,
    /// The folder of the storage on this device.
    of: &'a str,
}

impl<L: Disk> Shelf<'_, L> {
    fn folder(&self) -> String {
        format!("{}/{FOLDER}", self.of)
    }

    fn path(&self, id: &str) -> String {
        format!("{}/{id}{EXT}", self.folder())
    }

    /// The oldest first.
    fn list(&self) -> io::Result<Vec<KeptFile>> {
        let names = match self.disk.list(&self.folder()) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            names => names?,
        };
        let files = names.iter().filter(|(_, kind)| *kind == NodeKind::File);
        let ids = files.filter_map(|(name, _)| name.strip_suffix(EXT));
        let mut kept: Vec<_> = ids.map(|id| self.describe(id)).collect();
        kept.sort_by(|a, b| (a.kept_ms, &a.id).cmp(&(b.kept_ms, &b.id)));
        Ok(kept)
    }

    fn describe(&self, id: &str) -> KeptFile {
        let whole = self.disk.len(&self.path(id)).unwrap_or(0);
        self.head(id, whole).unwrap_or(KeptFile {
            id: id.into(),
            path: None,
            offset: 0,
            len: whole,
            kept_ms: 0,
        })
    }

    fn head(&self, id: &str, whole: u64) -> Option<KeptFile> {
        let file = self.path(id);
        let head = self.disk.read_at(&file, 0, HEAD_LEN).ok()?;
        let rest = head.strip_prefix(MAGIC)?;
        let number = |at: usize| Some(u64::from_be_bytes(rest[at..at + 8].try_into().ok()?));
        let path_len = u32::from_be_bytes(rest[24..].try_into().ok()?) as usize;
        if path_len > MAX_PATH_LEN {
            return None;
        }
        let path = self.disk.read_at(&file, HEAD_LEN as u64, path_len).ok()?;
        let kept = KeptFile {
            id: id.into(),
            path: Some(String::from_utf8(path).ok()?),
            kept_ms: number(0)?,
            offset: number(8)?,
            len: number(16)?,
        };
        let rest = whole.checked_sub(kept.content_at())?;
        (rest.checked_sub(HASH_LEN)? == kept.len).then_some(kept)
    }

    /// Copies what is at `path` from `offset` on. It is flushed when this
    /// returns; after an error nothing is left of it.
    fn keep(&self, from: &impl Disk, path: &str, offset: u64, now: u64) -> io::Result<KeptFile> {
        let len = from.len(path)?.checked_sub(offset);
        let mut kept = KeptFile {
            id: String::new(),
            path: Some(path.into()),
            offset,
            len: len.ok_or(ErrorKind::UnexpectedEof)?,
            kept_ms: now,
        };
        match self.disk.create_dir(&self.folder()) {
            Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e),
            _ => self.disk.sync_dir(self.of)?,
        }
        let draft = format!("{}/{DRAFT}", self.folder());
        // Left by a crash: what it was made of is still in the storage.
        match self.disk.remove_file(&draft) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let stored = self.write(from, &draft, &kept).and_then(|hash| {
            let mut ids = hash.chunks(4).map(|part| HEXLOWER.encode(part));
            let is_free = |id: &String| self.disk.len(&self.path(id)).is_err();
            let id = ids.find(is_free).ok_or(ErrorKind::AlreadyExists)?;
            self.disk.rename(&draft, &self.path(&id))?;
            kept.id = id;
            self.disk.sync_dir(&self.folder())
        });
        if let Err(e) = stored {
            // The first error matters.
            let _ = self.disk.remove_file(&draft);
            if !kept.id.is_empty() {
                let _ = self.disk.remove_file(&self.path(&kept.id));
            }
            return Err(e);
        }
        Ok(kept)
    }

    fn write(&self, from: &impl Disk, draft: &str, kept: &KeptFile) -> io::Result<[u8; 32]> {
        let path = kept.path.as_deref().unwrap_or_default();
        let path_len = u32::try_from(path.len()).unwrap_or(u32::MAX);
        if path.len() > MAX_PATH_LEN {
            return Err(ErrorKind::InvalidFilename.into());
        }
        let mut head = MAGIC.to_vec();
        for number in [kept.kept_ms, kept.offset, kept.len] {
            head.extend(number.to_be_bytes());
        }
        head.extend(path_len.to_be_bytes());
        head.extend(path.as_bytes());
        let mut hash = Sha256::new_with_prefix(&head);
        self.disk.create(draft, &head)?;
        for (at, len) in parts(kept.len) {
            let part = from.read_at(path, kept.offset + at, len)?;
            hash.update(&part);
            self.disk.write_at(draft, kept.content_at() + at, &part)?;
        }
        let hash: [u8; 32] = hash.finalize().into();
        self.disk
            .write_at(draft, kept.content_at() + kept.len, &hash)?;
        self.disk.sync(draft)?;
        Ok(hash)
    }

    fn read_at(&self, kept: &KeptFile, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        let end = offset.checked_add(len as u64);
        if end.is_none_or(|end| end > kept.len) {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        self.disk
            .read_at(&self.path(&kept.id), kept.content_at() + offset, len)
    }

    /// Whether exactly this is at its path.
    fn is_there(&self, kept: &KeptFile, at: &impl Disk) -> io::Result<bool> {
        let path = kept.path.as_deref().unwrap_or_default();
        let is_as_long = at.len(path)? == kept.offset + kept.len;
        Ok(is_as_long && self.compare(kept, at, kept.len, |there, kept| there == kept)?)
    }

    /// Whether `is_right` for each of the first `len` bytes of this and what
    /// is there where it belongs.
    fn compare(
        &self,
        kept: &KeptFile,
        at: &impl Disk,
        len: u64,
        is_right: impl Fn(u8, u8) -> bool,
    ) -> io::Result<bool> {
        let path = kept.path.as_deref().unwrap_or_default();
        for (offset, len) in parts(len) {
            let there = at.read_at(path, kept.offset + offset, len)?;
            let ours = self.read_at(kept, offset, len)?;
            if !there.iter().zip(&ours).all(|(a, b)| is_right(*a, *b)) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn is_whole(&self, kept: &KeptFile) -> io::Result<bool> {
        let file = self.path(&kept.id);
        let hashed = kept.content_at() + kept.len;
        let mut hash = Sha256::new();
        for (at, len) in parts(hashed) {
            hash.update(self.disk.read_at(&file, at, len)?);
        }
        let expected = self.disk.read_at(&file, hashed, HASH_LEN as usize)?;
        Ok(*hash.finalize() == *expected)
    }

    /// Writes only where nothing is: at a free path, after the part from
    /// which this was cut off, or into what an interrupted call has left. That
    /// is a part of this, with zeros where a power loss has taken something.
    fn put_back(&self, kept: &KeptFile, to: &impl Disk) -> io::Result<()> {
        let error = |kind, text: &str| Err(io::Error::new(kind, text));
        let path = match &kept.path {
            Some(path) if self.is_whole(kept)? => path,
            _ => return error(ErrorKind::InvalidData, "what was kept is damaged"),
        };
        let there = match to.len(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            len => Some(len?),
        };
        if there.unwrap_or(0) < kept.offset {
            let text = "it is the end of a file, and what was before it is not there any more";
            return error(ErrorKind::NotFound, text);
        }
        let had = there.unwrap_or(0) - kept.offset;
        let is_ours = |there: u8, kept: u8| there == kept || there == 0;
        if had > kept.len || !self.compare(kept, to, had, is_ours)? {
            let text = "something else is there by now, and nothing is ever overwritten";
            return error(ErrorKind::AlreadyExists, text);
        }
        let folder = path.rsplit_once('/').map_or("", |(folder, _)| folder);
        if there.is_none() {
            make_folders(to, folder)?;
            to.create(path, b"")?;
        }
        let write = || {
            for (at, len) in parts(kept.len) {
                let part = self.read_at(kept, at, len)?;
                to.write_at(path, kept.offset + at, &part)?;
            }
            to.sync(path)
        };
        if let Err(e) = write() {
            // As it was, if that still works; if not, the next call goes on.
            let _ = match there {
                Some(len) => to.set_len(path, len),
                None => to.remove_file(path),
            };
            return Err(e);
        }
        to.sync_dir(folder)
    }

    fn remove(&self, id: &str) -> io::Result<()> {
        self.disk.remove_file(&self.path(id))?;
        self.disk.sync_dir(&self.folder())
    }
}

/// Offsets and lengths of the parts in which `len` bytes are copied.
fn parts(len: u64) -> impl Iterator<Item = (u64, usize)> {
    let starts = (0..len.div_ceil(PART)).map(|part| part * PART);
    starts.map(move |at| (at, (len - at).min(PART) as usize))
}

fn make_folders(disk: &impl Disk, folder: &str) -> io::Result<()> {
    let ends = folder.match_indices('/').map(|(at, _)| at);
    let ends = ends.chain((!folder.is_empty()).then_some(folder.len()));
    for end in ends {
        let made = &folder[..end];
        match disk.create_dir(made) {
            Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e),
            _ => disk.sync_dir(made.rsplit_once('/').map_or("", |(above, _)| above))?,
        }
    }
    Ok(())
}

impl<D: Disk, L: Disk> Storage<D, L> {
    fn shelf(&self) -> Shelf<'_, L> {
        let (disk, of) = self.state.place();
        Shelf { disk, of }
    }

    /// What [`Storage::repair`] has taken out of the folder of the storage,
    /// the oldest first. See [`Storage::put_back`].
    pub fn kept_files(&self) -> Result<Vec<KeptFile>, Error> {
        Ok(self.shelf().list()?)
    }

    /// Where these are, in the folder of the local data of this device.
    pub fn kept_folder(&self) -> String {
        self.shelf().folder()
    }

    /// Writes a kept file to where it was. Nothing is overwritten:
    /// `AlreadyExists` if something else is there. It is not trusted for
    /// having been here: the next look judges it like any other file. It
    /// also stays kept, see [`Storage::forget_kept`].
    pub fn put_back(&mut self, id: &str) -> Result<KeptFile, Error> {
        self.finish_changes()?;
        let kept = self.kept_file(id)?;
        self.shelf().put_back(&kept, self.changes.store().disk())?;
        Ok(kept)
    }

    /// Deletes a kept file for good, after a human has agreed.
    pub fn forget_kept(&self, id: &str) -> Result<(), Error> {
        let kept = self.kept_file(id)?;
        Ok(self.shelf().remove(&kept.id)?)
    }

    fn kept_file(&self, id: &str) -> Result<KeptFile, Error> {
        let mut kept = self.shelf().list()?.into_iter();
        kept.find(|kept| kept.id == id).ok_or(Error::NotFound)
    }

    /// Calls `remove`, which deletes `what` in the folder of the storage:
    /// paths, and where in the file it begins. All of it is kept before, or
    /// nothing is deleted.
    pub(crate) fn keeping(
        &mut self,
        what: &[(String, u64)],
        remove: impl FnOnce(&mut Self) -> Result<(), Error>,
    ) -> Result<Vec<KeptFile>, Error> {
        let mut kept = Vec::new();
        let is_kept = self.keep_all(what, &mut kept);
        let removed = is_kept.and_then(|()| remove(self));
        let Err(e) = removed else {
            return Ok(kept);
        };
        // What is still there needs no copy.
        let disk = self.changes.store().disk();
        for kept in &kept {
            if self.shelf().is_there(kept, disk).unwrap_or(false) {
                let _ = self.shelf().remove(&kept.id);
            }
        }
        Err(e)
    }

    fn keep_all(&self, what: &[(String, u64)], kept: &mut Vec<KeptFile>) -> Result<(), Error> {
        let (disk, shelf) = (self.changes.store().disk(), self.shelf());
        let not_kept = |e: io::Error| {
            let text = format!(
                "nothing was deleted, because it could not be kept on this device before: {e}"
            );
            Error::Io(io::Error::new(e.kind(), text))
        };
        for (path, offset) in what {
            kept.push(
                shelf
                    .keep(disk, path, *offset, now_ms())
                    .map_err(not_kept)?,
            );
        }
        // A sync client may have written to one while it was copied. Between
        // this look and the deletion it still can: file systems do not let
        // the two be one action.
        for kept in kept {
            if !shelf.is_there(kept, disk).map_err(not_kept)? {
                return Err(clatra_storage::Error::Changed.into());
            }
        }
        Ok(())
    }

    /// The kept file that has the content which the header signs, whole or
    /// together with what is in the storage.
    pub(crate) fn kept_for<'a>(
        &self,
        entry: &EntryFile,
        kept: &'a [KeptFile],
        budget: &Budget,
    ) -> Option<&'a KeptFile> {
        let (disk, shelf) = (self.changes.store().disk(), self.shelf());
        let file_id = entry.header.file_id;
        let own = layout::blocks_path(&file_id);
        kept.iter().find(|kept| {
            let path = kept.path.as_deref().unwrap_or_default();
            if !files_in_name(path).contains(&file_id) {
                return false;
            }
            let read = |offset: u64, len: usize| {
                let end = offset + len as u64;
                let cut = kept.offset.clamp(offset, end);
                let mut bytes = Vec::new();
                if cut > offset {
                    bytes = disk.read_at(&own, offset, (cut - offset) as usize)?;
                }
                if end > cut {
                    let rest = (end - cut) as usize;
                    bytes.extend(shelf.read_at(kept, cut - kept.offset, rest)?);
                }
                Ok(bytes)
            };
            // Too much to read now: the length says enough to look at it.
            matches!(
                self.signs(entry, kept.offset + kept.len, read, budget),
                Ok(true) | Err(NotRead)
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use clatra_storage::testing::{Fault, TestDisk};

    use super::*;

    const PATH: &str = "b/ab/file.clb";

    fn disks() -> (TestDisk, TestDisk) {
        let (storage, local) = (TestDisk::new(), TestDisk::new());
        local.create_dir("id").unwrap();
        storage.create_dir("b").unwrap();
        storage.create_dir("b/ab").unwrap();
        storage.settle();
        local.settle();
        (storage, local)
    }

    fn shelf(disk: &TestDisk) -> Shelf<'_, TestDisk> {
        Shelf { disk, of: "id" }
    }

    fn content() -> Vec<u8> {
        let parts = (0..PART + 5).map(|i| (i % 251) as u8);
        parts.collect()
    }

    #[test]
    fn file_comes_back_as_it_was() {
        let (storage, local) = disks();
        let shelf = shelf(&local);
        assert_eq!(shelf.list().unwrap(), []);
        for content in [content(), b"small".to_vec(), Vec::new()] {
            storage.create(PATH, &content).unwrap();
            let kept = shelf.keep(&storage, PATH, 0, 7).unwrap();
            assert!(shelf.is_there(&kept, &storage).unwrap());
            assert_eq!(shelf.list().unwrap(), std::slice::from_ref(&kept));
            assert_eq!((kept.len, kept.kept_ms), (content.len() as u64, 7));
            storage.remove_file(PATH).unwrap();
            // Its folder can be gone too.
            storage.remove_dir("b/ab").unwrap();
            shelf.put_back(&kept, &storage).unwrap();
            assert!(storage.read(PATH, 1 << 30).unwrap() == content);
            // Once more changes nothing.
            shelf.put_back(&kept, &storage).unwrap();
            assert!(storage.read(PATH, 1 << 30).unwrap() == content);
            storage.remove_file(PATH).unwrap();
            shelf.remove(&kept.id).unwrap();
        }
        assert_eq!(shelf.list().unwrap(), []);
    }

    #[test]
    fn end_of_a_file_comes_back_only_where_it_was() {
        let (storage, local) = disks();
        let shelf = shelf(&local);
        storage.create(PATH, b"signed and more").unwrap();
        let kept = shelf.keep(&storage, PATH, 6, 7).unwrap();
        let at = |content: &[u8]| {
            storage.remove_file(PATH).unwrap();
            storage.create(PATH, content).unwrap();
            let result = shelf.put_back(&kept, &storage);
            let there = storage.read(PATH, 99).unwrap();
            result.map(|()| there.clone()).map_err(|e| {
                assert_eq!(there, content, "changed after an error");
                e.kind()
            })
        };
        assert_eq!(at(b"signed"), Ok(b"signed and more".to_vec()));
        assert_eq!(at(b"signed and"), Ok(b"signed and more".to_vec()));
        assert_eq!(at(b"signed and more"), Ok(b"signed and more".to_vec()));
        assert_eq!(at(b"signed anew"), Err(ErrorKind::AlreadyExists));
        assert_eq!(at(b"signed and more."), Err(ErrorKind::AlreadyExists));
        assert_eq!(at(b"sign"), Err(ErrorKind::NotFound));
        storage.remove_file(PATH).unwrap();
        let refused = shelf.put_back(&kept, &storage).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::NotFound);
        assert!(storage.len(PATH).is_err());
    }

    #[test]
    fn nothing_is_overwritten() {
        let (storage, local) = disks();
        let shelf = shelf(&local);
        storage.create(PATH, b"old").unwrap();
        let kept = shelf.keep(&storage, PATH, 0, 7).unwrap();
        storage.remove_file(PATH).unwrap();
        storage.create(PATH, b"new one").unwrap();
        let refused = shelf.put_back(&kept, &storage).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::AlreadyExists);
        assert_eq!(storage.read(PATH, 99).unwrap(), b"new one");
        assert!(!shelf.is_there(&kept, &storage).unwrap());
    }

    #[test]
    fn damaged_copy_is_told_and_not_put_back() {
        let (storage, local) = disks();
        let shelf = shelf(&local);
        storage.create(PATH, b"content").unwrap();
        let kept = shelf.keep(&storage, PATH, 0, 7).unwrap();
        storage.remove_file(PATH).unwrap();
        let file = shelf.path(&kept.id);
        let at = kept.content_at();
        local.write_at(&file, at, b"C").unwrap();
        let refused = shelf.put_back(&kept, &storage).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::InvalidData);
        for len in [at + 3, 20, 0] {
            local.set_len(&file, len).unwrap();
            let listed = shelf.list().unwrap();
            assert_eq!((&listed[0].path, &listed[0].id), (&None, &kept.id));
            let refused = shelf.put_back(&listed[0], &storage).unwrap_err();
            assert_eq!(refused.kind(), ErrorKind::InvalidData);
        }
        assert!(storage.len(PATH).is_err());
        shelf.remove(&kept.id).unwrap();
    }

    /// The disk fails, or the power, at every step: the copy is whole when
    /// `keep` says so, and nothing half is ever listed.
    #[test]
    fn copy_is_whole_or_not_there() {
        for fault in [Fault::Once, Fault::PowerLoss] {
            for step in 0..40 {
                let mut is_unbroken = false;
                for seed in 0..20 {
                    let (storage, local) = disks();
                    let shelf = shelf(&local);
                    storage.create(PATH, b"content").unwrap();
                    local.fail_after(step, fault);
                    let result = shelf.keep(&storage, PATH, 0, 7);
                    is_unbroken = local.resume();
                    if fault == Fault::PowerLoss {
                        local.restart(seed);
                    }
                    let listed = shelf.list().unwrap();
                    match result {
                        Ok(kept) => assert_eq!(listed, [kept], "{fault:?} {step} {seed}"),
                        Err(_) if fault == Fault::Once => assert_eq!(listed, []),
                        Err(_) => {}
                    }
                    for kept in &listed {
                        assert!(shelf.is_whole(kept).unwrap(), "{fault:?} {step} {seed}");
                        assert!(shelf.is_there(kept, &storage).unwrap());
                    }
                    // What a crash has left is not in the way.
                    shelf.keep(&storage, PATH, 0, 8).unwrap();
                }
                if is_unbroken {
                    assert!(step > 3);
                    break;
                }
                assert!(step < 39, "never kept");
            }
        }
    }

    #[test]
    fn putting_back_can_be_repeated_after_a_crash() {
        for step in 0..40 {
            let mut is_done = false;
            for seed in 0..20 {
                let (storage, local) = disks();
                let shelf = shelf(&local);
                storage.create(PATH, b"content").unwrap();
                let kept = shelf.keep(&storage, PATH, 0, 7).unwrap();
                storage.remove_file(PATH).unwrap();
                storage.settle();
                storage.fail_after(step, Fault::PowerLoss);
                let result = shelf.put_back(&kept, &storage);
                is_done = storage.resume();
                storage.restart(seed);
                if result.is_ok() {
                    assert_eq!(storage.read(PATH, 99).unwrap(), b"content");
                }
                shelf.put_back(&kept, &storage).unwrap();
                assert_eq!(storage.read(PATH, 99).unwrap(), b"content");
            }
            if is_done {
                return;
            }
        }
        panic!("never put back");
    }
}
