//! Entries that are not encrypted under the current root.

use std::collections::BTreeMap;

use clatra_core::{
    change::reseal,
    entry::{EntryKind, EntryMeta},
};
use clatra_storage::{Place, disk::Disk};

use crate::{
    Dir, Error, Item, Storage, Why,
    write::{check_parent, new_item},
};

/// What is not encrypted under the current root, see [`Storage::old_entries`].
#[derive(Debug, Default)]
pub struct OldEntries {
    /// Readable, but under keys that a former member can know. See
    /// [`Storage::reencrypt`].
    pub past: Vec<(Dir, Item)>,
    /// Directories that could not be entered and entries waiting for a
    /// decision or not readable now: what is in them is not known.
    pub unread: usize,
    /// Content of the files in `past`, to estimate the time.
    pub bytes: u64,
    /// The directories that were read, by [`Dir::id`], with their paths from
    /// the root: names joined by `/`, and one at the end unless it is the
    /// root.
    pub paths: BTreeMap<[u8; 16], String>,
}

impl<D: Disk, L: Disk> Storage<D, L> {
    /// Walks the whole tree for entries that are not encrypted under the
    /// current root, and counts what it cannot look into. It reads every
    /// directory, so it takes a while.
    pub fn old_entries(&mut self) -> Result<OldEntries, Error> {
        let mut found = OldEntries::default();
        let mut dirs = vec![(self.root(), String::new())];
        while let Some((dir, path)) = dirs.pop() {
            if found.paths.contains_key(dir.id()) {
                continue;
            }
            let listing = self.list(&dir)?;
            for item in listing.items {
                if item.meta.kind() == EntryKind::Directory {
                    match self.enter(&dir, &item) {
                        Ok(inner) => dirs.push((inner, format!("{path}{}/", item.name))),
                        Err(_) => found.unread += 1,
                    }
                }
                if !self.is_under_current_root(&item) {
                    if item.meta.kind() == EntryKind::File {
                        found.bytes += item.entry.header.plain_len;
                    }
                    found.past.push((dir.clone(), item));
                }
            }
            for problem in listing.problems {
                match problem.why {
                    Why::Alarm(_)
                    | Why::FormerMember { .. }
                    | Why::NewerConfig
                    | Why::Unsettled
                    | Why::Io(_)
                    | Why::NotHere => found.unread += 1,
                    Why::Invalid(_) | Why::Foreign => {}
                }
            }
            found.paths.insert(*dir.id(), path);
        }
        Ok(found)
    }

    /// Encrypts an entry under an older root again, with a new key under the
    /// current one. A file is written anew, see [`Storage::commit`] for `max_bytes`;
    /// it keeps its time.
    pub fn reencrypt(&mut self, dir: &Dir, item: &Item, max_bytes: u64) -> Result<Item, Error> {
        if self.is_under_current_root(item) {
            return Ok(item.clone());
        }
        if let EntryMeta::File { mtime_ms, .. } = item.meta {
            let mut edit = self.edit_file(dir, item)?;
            return self.commit(&mut edit, mtime_ms, max_bytes);
        }
        check_parent(dir, item)?;
        self.finish_changes()?;
        let file_id = item.entry.header.file_id;
        self.check_current(&file_id, &item.hash)?;
        let (enc_name, _) = self.disk_name(dir, &item.name)?;
        let target = self.target_at(&file_id, dir, &enc_name, 0);
        let entry = reseal(&target, &item.entry, &item.meta)?;
        self.state.reserve(&entry)?;
        let place = Place {
            dir_id: *dir.id(),
            name: &item.disk_name,
            current: Some(item.hash),
            file_id,
        };
        let bytes = entry.encode();
        self.changes.put(&place, &bytes)?;
        self.remember(&entry, &item.meta)?;
        let meta = item.meta.clone();
        Ok(new_item(
            &item.name,
            item.disk_name.clone(),
            entry,
            meta,
            &bytes,
        ))
    }

    fn is_under_current_root(&self, item: &Item) -> bool {
        item.entry.header.root == self.access.current_root().change
    }
}

#[cfg(test)]
mod tests {
    use clatra_core::access::change_of_epoch;

    use super::*;
    use crate::testing::{Person, Test, World};

    fn write(s: &mut Test<'_>, dir: &Dir, name: &str, content: &[u8]) {
        let mut edit = match s.get(dir, name) {
            Ok(item) => s.edit_file(dir, &item).unwrap(),
            Err(_) => s.create_file(dir, name).unwrap(),
        };
        s.write(&mut edit, 0, content).unwrap();
        s.commit(&mut edit, 7, u64::MAX).unwrap();
    }

    fn read(s: &mut Test<'_>, dir: &Dir, name: &str) -> Vec<u8> {
        let item = s.get(dir, name).unwrap();
        let content = s.open_file(&item).unwrap();
        s.read(&content, 0, 100).unwrap()
    }

    #[test]
    fn entries_of_a_past_epoch_are_encrypted_again() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        write(&mut a, &root, "file", b"content");
        let dir = a.create_dir(&root, "dir", 3).unwrap();
        a.create_link(&root, "link", "file", 4).unwrap();
        let inner = a.enter(&root, &dir).unwrap();
        write(&mut a, &inner, "inner", b"x");
        drop(bob.join(&world, &mut a));
        a.revoke(&[bob.id()]).unwrap();

        let old = a.old_entries().unwrap();
        assert_eq!(old.past.len(), 4);
        assert_eq!(old.bytes, 8);
        for (dir, item) in &old.past {
            let new = a.reencrypt(dir, item, u64::MAX).unwrap();
            assert_eq!(new.entry.header.root, change_of_epoch(1));
            assert_eq!(new.entry.header.file_id, item.entry.header.file_id);
            assert_eq!(new.meta, item.meta);
            // Nothing to do any more.
            assert_eq!(a.reencrypt(dir, &new, 0).unwrap().hash, new.hash);
        }
        assert!(a.old_entries().unwrap().past.is_empty());
        assert_eq!(read(&mut a, &root, "file"), b"content");
        assert_eq!(read(&mut a, &inner, "inner"), b"x");
        // What was shown before is no longer in effect.
        for (dir, item) in &old.past {
            let result = a.reencrypt(dir, item, u64::MAX);
            let is_changed = matches!(result, Err(Error::Storage(clatra_storage::Error::Changed)));
            assert!(is_changed, "{:?}: {result:?}", item.meta);
            // Also if the old header is put back: this device knows better.
            let store = clatra_storage::Store::new(&world.disk);
            let bytes = item.entry.encode();
            store.put_entry(dir.id(), &item.disk_name, &bytes).unwrap();
            let result = a.reencrypt(dir, item, u64::MAX);
            let is_changed = matches!(result, Err(Error::Storage(clatra_storage::Error::Changed)));
            assert!(is_changed, "{:?}: {result:?}", item.meta);
        }
    }
}
