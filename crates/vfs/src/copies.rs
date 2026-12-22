//! Files that a sync client has put beside those of the storage.
//!
//! When a file was changed on two devices at once, a sync client keeps one
//! version under the name and puts the other beside it. It does that for the
//! header and for the blocks apart, so the last halves of both versions can
//! be under names that are not of the format. They are recognised by what is
//! in them.

use std::{
    cell::{Cell, RefCell},
    io::{self, ErrorKind},
};

use clatra_core::{
    blocks::sealed_block_len,
    config::Config,
    entry::{EntryFile, EntryMeta, open_entry},
    header::{leaf_hash, verify_header},
    names::shorten,
};
use clatra_storage::{
    MAX_CONFIG_LEN, MAX_ENTRY_LEN,
    disk::Disk,
    layout::{self, ConfigName},
};
use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};

use crate::{
    Dir, Storage,
    check::is_aside,
    waiting::{Sight, sight},
};

/// How much may be read to compare contents. A check that was not asked to
/// read the files must not take hours over one large copy, or over many that
/// somebody has put there.
pub(crate) struct Budget {
    left: Cell<u64>,
    /// The first time that something could not be read.
    error: RefCell<Option<io::Error>>,
}

/// More would have to be read than the [`Budget`] allows.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct NotRead;

impl Budget {
    pub fn new(read_data: bool) -> Budget {
        let left = match read_data {
            true => u64::MAX,
            false => 1 << 30,
        };
        Budget {
            left: Cell::new(left),
            error: RefCell::new(None),
        }
    }

    /// What cannot be read is taken for something that does not fit. Ask here
    /// before acting on that.
    pub fn error(&self) -> io::Result<()> {
        self.error.take().map_or(Ok(()), Err)
    }

    fn note<T>(&self, result: io::Result<T>) -> Option<T> {
        match result {
            Ok(value) => return Some(value),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => drop(self.error.borrow_mut().get_or_insert(e)),
        }
        None
    }

    fn take(&self, len: u64) -> Result<(), NotRead> {
        let left = self.left.get().checked_sub(len).ok_or(NotRead)?;
        self.left.set(left);
        Ok(())
    }
}

/// A file beside the entries of a directory.
pub(crate) enum Beside {
    /// It cannot be parsed as a header. It can be one of which only a part
    /// has arrived.
    Unparsed,
    /// A header that nobody known here has signed. It can be by a member
    /// whose configuration has not arrived.
    Unsigned,
    /// Byte for byte the entry at this path.
    Same(String),
    /// Left by an interrupted write of this program, and older than the entry
    /// of the same file that is at this path. No blocks are here that only it
    /// signs.
    Older(String),
    Version(Box<Version>),
}

/// A header under a name that is not of the format, signed by somebody who is
/// or was a member.
pub(crate) struct Version {
    pub entry: EntryFile,
    pub signer: Signer,
    /// The name of its own that it would have on the disk, if it can be told.
    pub stem: Option<String>,
    /// Its name and its metadata, if a key of this device opens them.
    pub opened: Option<(String, EntryMeta)>,
    /// The entry that has this name now.
    pub in_place: Option<EntryFile>,
}

/// Who has signed a header.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Signer {
    Member,
    /// Their signature says nothing about when: it can be from before they
    /// lost their access, or from after it.
    Former,
}

/// A copy of a version of the configuration.
pub(crate) enum ConfigCopy {
    Unparsed,
    /// The same version is there under its own name, which is this path.
    Same(String),
    /// It is not, and this is where it would be.
    Only(String),
}

/// The files that a name in a folder of blocks can be derived from: it begins
/// or ends with theirs, or has it inside.
pub(crate) fn files_in_name(path: &str) -> Vec<[u8; 16]> {
    let ["b", first, name] = path.split('/').collect::<Vec<_>>()[..] else {
        return Vec::new();
    };
    let ids = name.as_bytes().windows(30).filter_map(|rest| {
        let hex = [first.as_bytes(), rest].concat();
        HEXLOWER.decode(&hex).ok()?.try_into().ok()
    });
    ids.collect()
}

impl<D: Disk, L: Disk> Storage<D, L> {
    /// What the file at `path`, in the folder of a directory but not under a
    /// name of an entry, is.
    pub(crate) fn beside(&self, path: &str, budget: &Budget) -> Beside {
        let store = self.changes.store();
        let bytes = store.disk().read(path, MAX_ENTRY_LEN).unwrap_or_default();
        let Ok(entry) = EntryFile::decode(&bytes) else {
            return Beside::Unparsed;
        };
        let h = &entry.header;
        let Some(signer) = self.signer_of(&entry) else {
            return Beside::Unsigned;
        };
        let file = path.rsplit_once('/').map_or(path, |(_, name)| name);
        let stem = self.stem_in(file, &entry);
        let right = stem.as_ref();
        let right = right.map(|stem| layout::entry_path(&h.parent_dir_id, stem));
        let there = stem.as_ref();
        let there = there.and_then(|stem| store.read_entry(&h.parent_dir_id, stem).ok());
        if let (Some(right), true) = (&right, there.as_ref() == Some(&bytes)) {
            return Beside::Same(right.clone());
        }
        let in_place = there.and_then(|there| EntryFile::decode(&there).ok());
        // Not a copy made by a sync client: its blocks may still be coming.
        if let (true, Some(right), Some(current)) = (is_aside(path), &right, &in_place) {
            let is_older = current.header.file_id == h.file_id
                && current.header.version > h.version
                && self.signer_of(current).is_some();
            let own = layout::blocks_path(&h.file_id);
            let is_needed = || -> Result<bool, NotRead> {
                let Some(fitting) = self.blocks_that_fit(&entry, budget)? else {
                    return Ok(false);
                };
                Ok(fitting != own || !self.fits(current, &own, budget)?)
            };
            if is_older && is_needed() == Ok(false) {
                return Beside::Older(right.clone());
            }
        }
        let opened = stem.as_ref();
        let opened = opened.and_then(|stem| self.open_copy(&entry, stem, &bytes));
        Beside::Version(Box::new(Version {
            entry,
            signer,
            stem,
            opened,
            in_place,
        }))
    }

    /// Whoever is or was a member and has signed this header.
    fn signer_of(&self, entry: &EntryFile) -> Option<Signer> {
        let h = &entry.header;
        let member = self.config.members.iter().find(|m| m.id() == h.signer);
        let member = member.map(|m| (&m.verifying_key, Signer::Member));
        let former = self.former.get(&h.signer);
        let former = former.map(|f| (&f.key, Signer::Former));
        let (key, signer) = member.or(former)?;
        let is_signed = verify_header(h, &self.config.vault_id, &entry.signature, key).is_ok();
        is_signed.then_some(signer)
    }

    /// Whether this header shows that its file is not missing: somebody known
    /// here has signed it, and it is not older than what this device has
    /// seen. Anybody can put a header there that names the file.
    pub(crate) fn vouches(&self, entry: &EntryFile) -> bool {
        let known = self.state.memory().known_file(&entry.header.file_id);
        known.is_none_or(|known| entry.header.version >= known.version)
            && self.signer_of(entry).is_some()
    }

    /// The name of the entry on the disk: from the header, or from the name of
    /// the copy, since sync clients add to a name and keep what it was, or
    /// that of the entry which is there.
    fn stem_in(&self, file: &str, entry: &EntryFile) -> Option<String> {
        if let Some(full) = &entry.long_name {
            return shorten(full, self.config.shorten_threshold);
        }
        let ends = (1..=file.len()).filter(|end| file.is_char_boundary(*end));
        let mut starts = ends.map(|end| &file[..end]);
        let is_it = |name: &str| *Sha256::digest(name) == entry.header.enc_name_hash;
        if let Some(start) = starts.find(|start| is_it(start)) {
            return Some(start.to_string());
        }
        let entries = self.changes.store().entries(&entry.header.parent_dir_id);
        let names = entries.map(|found| found.items).unwrap_or_default();
        names.into_iter().find(|name| is_it(name))
    }

    fn open_copy(
        &self,
        entry: &EntryFile,
        stem: &str,
        bytes: &[u8],
    ) -> Option<(String, EntryMeta)> {
        let dir_id = entry.header.parent_dir_id;
        let dir = Dir { ids: vec![dir_id] };
        if let Ok((_, name, meta)) = open_entry(&self.config, &self.me.root, &dir_id, stem, bytes) {
            return Some((name, meta));
        }
        let other = self.open_other(&dir, stem, bytes).map(|(found, _)| found);
        let found = other.or_else(|_| self.open_former(&dir, stem, bytes).map(|(found, _)| found));
        found.ok().map(|(_, name, meta, _)| (name, meta))
    }

    /// Whether the file at `path` holds exactly the blocks that a header
    /// signs.
    pub(crate) fn fits(
        &self,
        entry: &EntryFile,
        path: &str,
        budget: &Budget,
    ) -> Result<bool, NotRead> {
        let disk = self.changes.store().disk();
        // An empty file needs no blocks.
        let len = budget.note(disk.len(path)).unwrap_or(0);
        self.signs(entry, len, |at, len| disk.read_at(path, at, len), budget)
    }

    /// The same for `len` bytes that `read` gives.
    pub(crate) fn signs(
        &self,
        entry: &EntryFile,
        len: u64,
        read: impl Fn(u64, usize) -> io::Result<Vec<u8>>,
        budget: &Budget,
    ) -> Result<bool, NotRead> {
        let h = &entry.header;
        let overhead = sealed_block_len(h.suite, 0) as u64;
        let signed = h.plain_len + entry.leaves.len() as u64 * overhead;
        if len != signed {
            return Ok(false);
        }
        let mut offset = 0;
        for (index, leaf) in (0..).zip(&entry.leaves) {
            let Some(len) = h.block_len(index) else {
                return Ok(false);
            };
            let len = len + overhead;
            budget.take(len)?;
            match budget.note(read(offset, len as usize)) {
                Some(block) if leaf_hash(&block) == *leaf => offset += len,
                _ => return Ok(false),
            }
        }
        Ok(true)
    }

    /// The file with the blocks that a header signs, under their own name or
    /// under one that a sync client has made of it.
    pub(crate) fn blocks_that_fit(
        &self,
        entry: &EntryFile,
        budget: &Budget,
    ) -> Result<Option<String>, NotRead> {
        let file_id = entry.header.file_id;
        let own = layout::blocks_path(&file_id);
        if self.fits(entry, &own, budget)? {
            return Ok(Some(own));
        }
        let folder = own.rsplit_once('/').map_or("", |(folder, _)| folder);
        let names = budget.note(self.changes.store().disk().list(folder));
        for (name, _) in names.unwrap_or_default() {
            let path = format!("{folder}/{name}");
            if files_in_name(&path).contains(&file_id) && self.fits(entry, &path, budget)? {
                return Ok(Some(path));
            }
        }
        Ok(None)
    }

    pub(crate) fn have_same_content(
        &self,
        a: &str,
        b: &str,
        budget: &Budget,
    ) -> Result<bool, NotRead> {
        const PART: u64 = 1 << 20;
        let disk = self.changes.store().disk();
        let (Ok(len), Ok(other)) = (disk.len(a), disk.len(b)) else {
            return Ok(false);
        };
        if len != other {
            return Ok(false);
        }
        for offset in (0..len.div_ceil(PART)).map(|part| part * PART) {
            let part = (len - offset).min(PART);
            budget.take(2 * part)?;
            let read = |path| disk.read_at(path, offset, part as usize).ok();
            if read(a).is_none_or(|bytes| read(b) != Some(bytes)) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// What a file in the folder of the configuration is that has not the
    /// name of a version.
    pub(crate) fn config_copy(&self, path: &str) -> ConfigCopy {
        let read = |path: &str| {
            let bytes = self.changes.store().disk().read(path, MAX_CONFIG_LEN);
            Config::decode(&bytes.ok()?).ok()
        };
        let Some(config) = read(path) else {
            return ConfigCopy::Unparsed;
        };
        let right = ConfigName::new(config.seq, &config.hash()).path();
        // The MAC and the signature are not in the hash.
        match read(&right).is_some_and(|there| there == config) {
            true => ConfigCopy::Same(right),
            false => ConfigCopy::Only(right),
        }
    }

    /// The file at `path` as it is now, to wait for it or to see that it is
    /// still the one that was looked at. Of blocks only the length: they can
    /// be large, and more of them makes them longer.
    pub(crate) fn sight_of(&self, path: &str) -> Sight {
        let disk = self.changes.store().disk();
        let len = disk.len(path).map_or([0xff; 8], u64::to_be_bytes);
        let limit = match path.split_once('/') {
            Some(("d", _)) => MAX_ENTRY_LEN,
            Some(("config", _)) => MAX_CONFIG_LEN,
            Some(("request", _)) => clatra_core::request::MAX_REQUEST_LEN as u64,
            _ => 0,
        };
        let content = match limit {
            0 => Vec::new(),
            limit => disk.read(path, limit).unwrap_or_default(),
        };
        let hash = Sha256::digest(content);
        sight("file", &[path.as_bytes(), &len, &hash])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_made_of_that_of_blocks_says_which() {
        let rest = "cd".repeat(15);
        let mut id = [0xcd; 16];
        id[0] = 0xab;
        for name in [
            format!("{rest} (conflicted copy 2026-12-22).clb"),
            format!("{rest}.sync-conflict-20261222-101112-ABCDEFG.clb"),
            format!("{rest} 2.clb"),
            format!("{rest}-DESKTOP.clb"),
            format!("Conflict of {rest}.clb"),
        ] {
            let found = files_in_name(&format!("b/ab/{name}"));
            assert!(found.contains(&id), "{name}");
        }
        assert!(files_in_name("b/ab/notes.txt").is_empty());
        assert!(files_in_name(&format!("d/ab/{rest}.clb")).is_empty());
        // Letters of more than one byte.
        assert!(files_in_name(&format!("b/ab/{}", "ä".repeat(40))).is_empty());
    }
}
