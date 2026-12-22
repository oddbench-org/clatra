//! Files that a sync client has put beside those of the storage.
//!
//! When a file was changed on two devices at once, a sync client keeps one
//! version under the name and puts the other beside it. It does that for the
//! header and for the blocks apart, so the last halves of both versions can
//! be under names that are not of the format. A header is recognised by what
//! is in it, blocks only by their name.

use clatra_core::{
    entry::{EntryFile, EntryMeta, open_entry},
    header::verify_header,
    names::shorten,
};
use clatra_storage::{MAX_ENTRY_LEN, disk::Disk, layout};
use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};

use crate::{Dir, Storage};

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
    pub(crate) fn beside(&self, path: &str) -> Beside {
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
