//! Entries that somebody can read who is no member any more.

use std::collections::BTreeMap;

use clatra_core::{
    change::reseal,
    entry::{EntryKind, EntryMeta},
    people::{Id, Role},
};
use clatra_storage::{Place, disk::Disk};

use crate::{
    Dir, Error, Item, Storage, Why,
    access::{Fingerprint, name_in},
    write::{check_parent, new_item},
};

/// What a former member can read, see [`Storage::old_entries`].
#[derive(Debug, Default)]
pub struct OldEntries {
    /// Readable, but under a root that a former member has. See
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
    /// Walks the whole tree for entries under a root that somebody has who is no
    /// member now, and counts what it cannot look into. It reads every
    /// directory, so it takes a while.
    ///
    /// An older root is no sign of that: everybody who is added brings a new one.
    pub fn old_entries(&mut self) -> Result<OldEntries, Error> {
        let mut found = OldEntries::default();
        let mut roots = BTreeMap::new();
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
                let root = item.entry.header.root;
                let is_open = roots
                    .entry(root)
                    .or_insert_with(|| self.is_open_to_former(&root));
                if *is_open {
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
                    | Why::NoKey { .. }
                    | Why::Io(_)
                    | Why::NotHere => found.unread += 1,
                    Why::Invalid(_) | Why::Foreign => {}
                }
            }
            found.paths.insert(*dir.id(), path);
        }
        Ok(found)
    }

    /// Encrypts an entry again that a former member can read, with a new key under
    /// the root in use. A file is written anew, see [`Storage::commit`] for
    /// `max_bytes`; it keeps its time.
    pub fn reencrypt(&mut self, dir: &Dir, item: &Item, max_bytes: u64) -> Result<Item, Error> {
        if !self.is_open_to_former(&item.entry.header.root) {
            return Ok(item.clone());
        }
        if let EntryMeta::File { mtime_ms, .. } = item.meta {
            let mut edit = self.edit_file(dir, item)?;
            return self.commit(&mut edit, mtime_ms, max_bytes);
        }
        check_parent(dir, item)?;
        self.finish_changes()?;
        let file_id = item.entry.header.file_id;
        self.check_current(&item.entry.header, &item.hash)?;
        let target = self.target_at(&file_id, dir, item.enc_name(), 0)?;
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

    /// Whether somebody has this root who is nobody, or nobody any more. An Admin
    /// can also have given it to somebody whom no change names.
    pub(crate) fn is_open_to_former(&self, root: &Id) -> bool {
        !self.outsiders_with(root).is_empty()
    }

    /// Who has this root and is nobody any more. Of whom no change names there is
    /// nothing to show, see [`Storage::is_open_to_former`].
    pub(crate) fn former_holders(&self, root: &Id) -> Vec<Fingerprint> {
        let outsiders = self.outsiders_with(root).into_iter();
        let names = outsiders.filter_map(|who| name_in(self.people.book(), &who));
        names.collect()
    }

    fn outsiders_with(&self, root: &Id) -> Vec<Id> {
        let Some(view) = self.people.book().view() else {
            return Vec::new();
        };
        let holders = view.holders(root).into_iter();
        let outsiders = holders.filter(|who| view.role(who) == Role::Nobody);
        outsiders.collect()
    }
}

#[cfg(test)]
mod tests {
    use clatra_core::{identity::Identity, people::change_closed_to};

    use super::*;
    use crate::{
        book::change_file,
        testing::{Person, Test, World},
    };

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

    /// The program of an Admin can give a root to somebody whom no change names.
    #[test]
    fn entries_that_a_stranger_can_read_are_encrypted_again() {
        let world = World::new();
        let mut a = world.create();
        let root = a.root();
        write(&mut a, &root, "file", b"content");
        let first = [a.root_in_use()];
        a.revoke(&[]).unwrap();
        let known = [a.root_in_use()];
        let (stranger, me) = (Identity::generate(), world.identity());
        // What is in the wrappings only those who get them can see.
        let (bytes, change) =
            change_closed_to(&stranger, &me, a.id(), vec![], &known, &first, &[&me]);
        let store = clatra_storage::Store::new(&world.disk);
        store
            .put_access_file(&change_file(&change.hash), &bytes)
            .unwrap();
        a.refresh().unwrap();

        let old = a.old_entries().unwrap();
        assert_eq!(old.past.len(), 1);
        let (dir, item) = &old.past[0];
        a.reencrypt(dir, item, u64::MAX).unwrap();
        assert!(a.old_entries().unwrap().past.is_empty());
        assert_eq!(read(&mut a, &root, "file"), b"content");
    }

    #[test]
    fn entries_that_a_former_member_can_read_are_encrypted_again() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        write(&mut a, &root, "file", b"content");
        let dir = a.create_dir(&root, "dir", 3).unwrap();
        a.create_link(&root, "link", "file", 4).unwrap();
        let inner = a.enter(&root, &dir).unwrap();
        write(&mut a, &inner, "inner", b"x");
        drop(bob.join(&world, &mut a));
        // He has brought a new root. That alone is no reason.
        assert!(a.old_entries().unwrap().past.is_empty());
        a.revoke(&[bob.id()]).unwrap();

        let old = a.old_entries().unwrap();
        assert_eq!(old.past.len(), 4);
        assert_eq!(old.bytes, 8);
        for (dir, item) in &old.past {
            let new = a.reencrypt(dir, item, u64::MAX).unwrap();
            assert_eq!(new.entry.header.root, a.root_in_use());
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
