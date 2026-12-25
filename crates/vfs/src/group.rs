//! Many new files and directories stored with a few flushes, for an import.
//! See [`clatra_storage::Group`] for the order and for what a crash leaves.

use clatra_core::{
    change::create_directory,
    entry::{EntryFile, EntryMeta},
    file::File,
};
use clatra_storage::{Place, disk::Disk};

use crate::{Dir, Error, Storage, write::sealed_len};

/// What a crash can undo at once, and how many headers are in memory, some
/// 5 KB each. With 64 the flushes take less than a tenth of the time already.
const MOST_ENTRIES: usize = 64;
/// Of content. It is written at once and not kept in memory; this bounds the
/// work a crash can undo.
const MOST_BYTES: u64 = 32 << 20;
/// A larger file is not taken: writing it takes longer than its flushes.
pub const MOST_GROUPED: u64 = 4 << 20;

/// New files and directories on their way into the storage together. None of
/// them is there before [`Storage::store_group`]; do not say so earlier.
///
/// `T` is what the caller knows an entry by, for the errors.
#[must_use]
pub struct Group<T> {
    stored: clatra_storage::Group,
    members: Vec<(T, EntryFile, EntryMeta)>,
    bytes: u64,
}

impl<T> Default for Group<T> {
    fn default() -> Group<T> {
        Group {
            stored: clatra_storage::Group::default(),
            members: Vec::new(),
            bytes: 0,
        }
    }
}

impl<T> Group<T> {
    /// Then it should be stored.
    pub fn is_full(&self) -> bool {
        self.members.len() >= MOST_ENTRIES || self.bytes >= MOST_BYTES
    }
}

/// Entries of a group that are not stored, or perhaps not, and why.
#[derive(Debug)]
pub struct NotStored<T> {
    pub entries: Vec<T>,
    pub error: Error,
}

impl<D: Disk, L: Disk> Storage<D, L> {
    /// Whether groups can be used here. If not, store every entry by itself:
    /// on this system or for one of the two disks nothing is known to make a
    /// group safe, or it would save nothing.
    pub fn can_group(&self) -> Result<bool, Error> {
        Ok(self.changes.can_group()?)
    }

    /// Adds a new file to a group. `false` if it cannot be one of it, because
    /// there is something at its place already or on the way there: store the
    /// group, and then the file by itself.
    pub fn add_file<T>(
        &mut self,
        group: &mut Group<T>,
        dir: &Dir,
        name: &str,
        content: &[u8],
        mtime_ms: i64,
        entry: T,
    ) -> Result<bool, Error> {
        self.before_adding()?;
        self.check_known(group, dir)?;
        let spot = self.spot(dir, name)?;
        if spot.hash.is_some() {
            return Ok(false);
        }
        let mut file = File::create(&self.people, &self.may_write()?)?;
        let nothing = |_| -> Result<Vec<u8>, Error> { Err(Error::BlocksMissing) };
        file.write(0, content, nothing)?;
        let file_id = *file.file_id();
        let target = self.target(&file_id, dir, &spot, mtime_ms)?;
        let place = Place {
            dir_id: *dir.id(),
            name: &spot.disk_name,
            current: None,
            file_id,
        };
        let mode = file.write_mode(&target);
        let mut signed = None;
        let added = self
            .changes
            .add_file(&mut group.stored, &place, sealed_len(), |write| {
                let sink = |index, block: &[u8]| Ok(write(index, block)?);
                let prepared = file.commit(&target, mode, nothing, sink)?;
                let header = prepared.entry().encode();
                signed = Some(prepared.confirm());
                Ok(header)
            });
        if is_taken(&added) {
            return Ok(false);
        }
        added?;
        let signed = signed.expect("the header was made");
        self.state.reserve_soon(&signed);
        let size = content.len() as u64;
        group.bytes += size;
        let meta = EntryMeta::File { size, mtime_ms };
        group.members.push((entry, signed, meta));
        Ok(true)
    }

    /// Adds a new directory to a group. Entries in it can be added next, to
    /// this group or to a later one. `None` as for [`Storage::add_file`].
    pub fn add_dir<T>(
        &mut self,
        group: &mut Group<T>,
        dir: &Dir,
        name: &str,
        mtime_ms: i64,
        entry: T,
    ) -> Result<Option<Dir>, Error> {
        self.before_adding()?;
        self.check_known(group, dir)?;
        let spot = self.spot(dir, name)?;
        if spot.hash.is_some() {
            return Ok(None);
        }
        // It has no id yet that could have used a version.
        let target = self.target(&[0; 16], dir, &spot, mtime_ms)?;
        let (signed, meta) = create_directory(&target)?;
        let EntryMeta::Directory { dir_id, .. } = meta else {
            unreachable!("a directory was made");
        };
        let place = Place {
            dir_id: *dir.id(),
            name: &spot.disk_name,
            current: None,
            file_id: signed.header.file_id,
        };
        let header = signed.encode();
        let added = self
            .changes
            .add_directory(&mut group.stored, &place, &dir_id, header)
            .map_err(Error::from);
        if is_taken(&added) {
            return Ok(None);
        }
        added?;
        self.state.reserve_soon(&signed);
        let mut inner = dir.clone();
        inner.ids.push(dir_id);
        let h = &signed.header;
        inner.signed.push((h.signer, h.hash()));
        group.members.push((entry, signed, meta));
        Ok(Some(inner))
    }

    /// Stores the entries of a group. Returns those that are not stored; all
    /// others are, and survive a power loss.
    ///
    /// `AccessChanged` for all if there is another root by now. Then nothing of
    /// them is left. If this device may not write any more, nothing is changed in
    /// the storage, and what was written of them stays without a name.
    ///
    /// Saves what this device remembers unless that is held, see
    /// [`Storage::hold_saves`].
    pub fn store_group<T>(&mut self, group: Group<T>) -> Vec<NotStored<T>> {
        // Somebody may have been removed since the entries were added.
        let looked = self.finish_changes();
        let root = looked.and_then(|()| Ok(self.may_write()?.root().change));
        let root = match root {
            Ok(root) => root,
            Err(error) => {
                let entries = group.members.into_iter().map(|(entry, ..)| entry);
                return not_stored(entries.collect(), error).into_iter().collect();
            }
        };
        let mut signed = group.members.iter().map(|(_, signed, _)| signed);
        let is_right = signed.all(|signed| signed.header.root == root);
        let state = &mut self.state;
        let reserve = || match is_right {
            true => Ok(state.save()?),
            false => Err(Error::AccessChanged),
        };
        let results = match self.changes.store_group(group.stored, reserve) {
            Ok(results) => results,
            Err(error) => {
                let entries = group.members.into_iter().map(|(entry, ..)| entry);
                return not_stored(entries.collect(), error).into_iter().collect();
            }
        };
        let mut failed = Vec::new();
        let mut stored = Vec::new();
        for ((entry, signed, meta), result) in group.members.into_iter().zip(results) {
            match result {
                Ok(()) => {
                    // Not before it has its name: what is remembered and not
                    // there would look like a deleted entry.
                    self.state.accept(&signed, &meta);
                    stored.push(entry);
                }
                Err(e) => failed.extend(not_stored(vec![entry], e.into())),
            }
        }
        if let Err(e) = self.state.save_soon() {
            failed.extend(not_stored(stored, e.into()));
        }
        failed
    }

    /// Who has access is not looked at for every entry: [`Storage::store_group`]
    /// does that once for all of them.
    fn before_adding(&mut self) -> Result<(), Error> {
        match self.is_unfinished {
            true => self.finish_changes(),
            false => Ok(()),
        }
    }

    /// Whether the directory is there, or is to be in this group. If it was
    /// in an earlier one and is not stored, nothing would lead to what is put
    /// in it.
    fn check_known<T>(&self, group: &Group<T>, dir: &Dir) -> Result<(), Error> {
        let id = dir.id();
        let is_known = id == self.id()
            || group.stored.has_directory(id)
            || self.state.memory().parent_of(id).is_some();
        is_known.then_some(()).ok_or(Error::DirectoryMissing)?;
        self.check_way(dir)
    }
}

/// Two names can become one in the storage. A group cannot have both.
fn is_taken(added: &Result<(), Error>) -> bool {
    matches!(added, Err(Error::Storage(clatra_storage::Error::Busy)))
}

fn not_stored<T>(entries: Vec<T>, error: Error) -> Option<NotStored<T>> {
    (!entries.is_empty()).then_some(NotStored { entries, error })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use clatra_core::header::verify_header;
    use clatra_storage::testing::{Fault, TestDisk};
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::{
        Key, Kind, Notice, Problem,
        testing::{Person, Test, World},
    };

    const LIMIT: usize = 400;
    const SEEDS: u64 = 2;
    /// Path and first content of what is imported here. A directory ends
    /// with a slash.
    const TREE: [(&str, &str); 6] = [
        ("a", "first"),
        ("dir/", ""),
        ("dir/b", "second"),
        ("dir/inner/", ""),
        ("dir/inner/c", ""),
        ("z", "last"),
    ];

    /// As `import` does it: in groups, and what cannot be in one by itself.
    /// Returns what is reported as stored.
    fn import(s: &mut Test<'_>, tree: &[(&str, String)]) -> Vec<String> {
        s.hold_saves();
        let mut dirs = HashMap::from([(String::new(), s.root())]);
        let mut group = Group::default();
        let mut stored: Vec<String> = Vec::new();
        let mut failed = Vec::new();
        for (path, content) in tree {
            let (parent, name) = split(path);
            let Some(dir) = dirs.get(parent).cloned() else {
                continue;
            };
            let entry = path.to_string();
            let is_added = match path.ends_with('/') {
                true => (s.add_dir(&mut group, &dir, name, 1, entry)).map(|inner| {
                    let is_added = inner.is_some();
                    dirs.extend(inner.map(|inner| (path.to_string(), inner)));
                    is_added
                }),
                false => s.add_file(&mut group, &dir, name, content.as_bytes(), 1, entry),
            };
            let result = is_added.and_then(|is_added| {
                if is_added {
                    return Ok(());
                }
                failed.extend(s.store_group(std::mem::take(&mut group)));
                let item = s.get(&dir, name)?;
                if path.ends_with('/') {
                    dirs.insert(path.to_string(), s.enter(&dir, &item)?);
                    return Ok(());
                }
                let mut edit = s.edit_file(&dir, &item)?;
                s.resize(&mut edit, content.len() as u64)?;
                s.write(&mut edit, 0, content.as_bytes())?;
                s.commit(&mut edit, 2, u64::MAX).map(drop)
            });
            if result.is_ok() {
                stored.push(path.to_string());
            }
        }
        failed.extend(s.store_group(group));
        if s.save().is_err() {
            return Vec::new();
        }
        let failed: Vec<_> = failed.into_iter().flat_map(|f| f.entries).collect();
        stored.retain(|path| !failed.contains(path));
        stored
    }

    fn split(path: &str) -> (&str, &str) {
        let path = path.trim_end_matches('/');
        let name = path.rfind('/').map_or(0, |i| i + 1);
        path.split_at(name)
    }

    fn tree(suffix: &str) -> Vec<(&'static str, String)> {
        let with = |(path, content)| (path, format!("{content}{suffix}"));
        TREE.map(with).to_vec()
    }

    /// Everything in the storage, as `path` and content. No entry may be
    /// refused or raise an alarm.
    fn all(s: &mut Test<'_>) -> HashMap<String, String> {
        let mut found = HashMap::new();
        let mut dirs = vec![(String::new(), s.root())];
        while let Some((path, dir)) = dirs.pop() {
            let listing = s.list(&dir).unwrap();
            // A header that an interrupted import has not given its name.
            let is_left = |p: &Problem| p.disk_name.ends_with(".tmp");
            assert!(
                listing.problems.iter().all(is_left),
                "{:?}",
                listing.problems
            );
            for item in listing.items {
                assert!(!item.is_reused, "{path}{}", item.name);
                let mut path = format!("{path}{}", item.name);
                if matches!(item.meta, EntryMeta::Directory { .. }) {
                    path.push('/');
                    dirs.push((path.clone(), s.enter(&dir, &item).unwrap()));
                    found.insert(path, String::new());
                    continue;
                }
                let content = s.open_file(&item).unwrap();
                let content = s.read(&content, 0, content.size() as usize).unwrap();
                found.insert(path, String::from_utf8(content).unwrap());
            }
        }
        found
    }

    /// Headers that a sync client could have taken away, by what must be
    /// different for each of them.
    #[derive(Default)]
    struct Shown(HashMap<([u8; 16], [u8; 32], u64), [u8; 32]>);

    impl Shown {
        fn look(&mut self, world: &World, at: &str) {
            for (path, content) in world.disk.files() {
                let Ok(entry) = EntryFile::decode(&content) else {
                    continue;
                };
                let header = &entry.header;
                // A temporary file can be torn after a power loss.
                let key = world.identity().signing.verifying_key();
                if verify_header(header, &world.id(), &entry.signature, &key).is_err() {
                    assert!(path.ends_with(".tmp"), "{at}: {path} is torn");
                    continue;
                }
                let place = (header.parent_dir_id, header.enc_name_hash, header.version);
                let hash = Sha256::digest(&content).into();
                let before = *self.0.entry(place).or_insert(hash);
                assert_eq!(before, hash, "{at}: a version was used twice");
            }
        }
    }

    #[test]
    fn group_is_stored_and_remembered() {
        let world = World::with_push();
        let mut s = world.create();
        assert!(s.can_group().unwrap());
        assert_eq!(import(&mut s, &tree("")).len(), TREE.len());
        // Before anything is read: if one is deleted now, it is missed.
        let files = world.disk.files().into_iter();
        let headers = files.filter_map(|(_, bytes)| Some((EntryFile::decode(&bytes).ok()?, bytes)));
        let is_known = |(entry, bytes): (EntryFile, Vec<u8>)| {
            let hash = Sha256::digest(bytes).into();
            s.state.memory().is_current(&entry.header.file_id, &hash)
        };
        assert_eq!(
            headers.map(is_known).collect::<Vec<_>>(),
            [true; TREE.len()]
        );
        let expected: HashMap<_, _> = tree("").into_iter().map(|(p, c)| (p.into(), c)).collect();
        assert_eq!(all(&mut s), expected);
        assert!(s.check(true).unwrap().findings.is_empty());
        drop(s);
        let mut s = world.open();
        assert!(s.take_notices().is_empty());
        assert_eq!(all(&mut s), expected);
        let root = s.root();
        // The second time every file is replaced, none of them in a group.
        assert_eq!(import(&mut s, &tree(" again")).len(), TREE.len());
        assert_eq!(all(&mut s)["dir/b"], "second again");
        assert_eq!(s.get(&root, "a").unwrap().version(), 2);
        assert!(!World::new().create().can_group().unwrap());
    }

    /// Interrupts an import at every step, opens the storage again and
    /// imports other content.
    fn interrupt(is_local: bool, is_power_loss: bool) {
        for seed in 0..if is_power_loss { SEEDS } else { 1 } {
            let mut finished = 0;
            for step in 0..LIMIT {
                let at = format!("local {is_local}, seed {seed}, step {step}");
                let world = World::with_push();
                let mut s = world.create();
                world.disk.settle();
                world.local.settle();
                let broken = if is_local { &world.local } else { &world.disk };
                broken.fail_after(step, Fault::PowerLoss);
                let reported = import(&mut s, &tree(""));
                drop(s);
                let is_over = reported.len() == TREE.len();
                let mut shown = Shown::default();
                shown.look(&world, &at);
                if is_power_loss {
                    world.disk.restart(seed + step as u64);
                    world.local.restart(seed + step as u64 + 1000);
                } else {
                    world.disk.resume();
                    world.local.resume();
                }
                let mut s = world.open();
                for notice in s.take_notices() {
                    match notice {
                        Notice::Finished(count) => finished += count,
                        // The state itself was being written, as with any
                        // other change.
                        Notice::StateWasCut if is_local => {}
                        notice => panic!("{at}: {notice:?}"),
                    }
                }
                let found = all(&mut s);
                for (path, content) in tree("") {
                    let now = found.get(path);
                    assert!(now.is_none_or(|now| *now == content), "{at}: {path}");
                    assert!(now.is_some() || !reported.contains(&path.to_string()));
                }
                for finding in s.check(true).unwrap().findings {
                    // At most what the last group had not given a name.
                    let is_known = matches!(
                        finding.kind,
                        Kind::OrphanBlocks | Kind::LeftoverFolder | Kind::Tmp
                    );
                    assert!(is_known && found.len() < TREE.len(), "{at}: {finding:?}");
                }
                let again = import(&mut s, &tree(" again"));
                assert_eq!(again.len(), TREE.len(), "{at}");
                shown.look(&world, &at);
                assert_eq!(all(&mut s)["dir/b"], "second again", "{at}");
                drop(s);
                assert!(world.open().take_notices().is_empty(), "{at}");
                if is_over {
                    assert!(step > 6, "{at}");
                    break;
                }
                assert!(step + 1 < LIMIT, "it never ends");
            }
            assert!(finished > 0 || is_local, "never anything to finish");
        }
    }

    /// Nobody was told that the rest of an import is stored, so what cannot
    /// be finished is told once and stops nothing else.
    #[test]
    fn failed_recovery_does_not_stop_other_changes() {
        let mut failed = 0;
        for step in 0..LIMIT {
            let world = World::with_push();
            let mut s = world.create();
            // Somewhere among the names.
            world.disk.fail_after(step, Fault::PowerLoss);
            let is_over = import(&mut s, &tree("")).len() == TREE.len();
            drop(s);
            world.disk.resume();
            if is_over {
                assert!(failed > 0);
                return;
            }
            let lists = |world: &World| {
                let files = world.local.files().into_iter();
                files.filter(|(path, _)| path.ends_with(".clg")).count()
            };
            if lists(&world) == 0 {
                continue;
            }
            for inner in 0..LIMIT {
                world.local.fail_after(inner, Fault::Once);
                let opened = world.try_open();
                let was_all = world.local.resume();
                let Ok(mut s) = opened else { continue };
                let notices = s.take_notices();
                let is_told = |n: &Notice| matches!(n, Notice::NotRecovered(_));
                if notices.iter().any(is_told) && lists(&world) > 0 {
                    failed += 1;
                    let root = s.root();
                    s.create_dir(&root, &format!("new {inner}"), 1).unwrap();
                    assert!(s.take_notices().is_empty());
                }
                if was_all || lists(&world) == 0 {
                    break;
                }
            }
        }
        panic!("it never ends");
    }

    #[test]
    fn power_loss_at_every_step() {
        interrupt(false, true);
        interrupt(true, true);
    }

    #[test]
    fn stopped_program_at_every_step() {
        interrupt(false, false);
        interrupt(true, false);
    }

    /// The storage and the state lie on one drive. A flush of the state that
    /// fails is made good for the state, but not for what the group has
    /// written before.
    #[test]
    fn one_failed_step_makes_no_false_report() {
        for is_local in [false, true] {
            let mut failed = 0;
            for step in 0..LIMIT {
                let world = World::with_push();
                let mut s = world.create();
                let root = s.root();
                s.create_dir(&root, "there", 1).unwrap();
                world.disk.settle();
                world.local.settle();
                let broken = if is_local { &world.local } else { &world.disk };
                s.hold_saves();
                broken.fail_after(step, Fault::Once);
                let mut group = Group::default();
                let mut reported = Vec::new();
                for name in ["a", "b", "there", "c"] {
                    // As an import looks at a directory that is there.
                    if name == "there" {
                        let _ = s.get(&root, name);
                        continue;
                    }
                    if let Ok(true) = s.add_file(&mut group, &root, name, b"1", 1, name) {
                        reported.push(name);
                    }
                }
                for not_stored in s.store_group(group) {
                    failed += 1;
                    reported.retain(|name| !not_stored.entries.contains(name));
                }
                drop(s);
                let is_over = broken.resume();
                for seed in 0..12 {
                    world.disk.restart(seed);
                    world.local.restart(seed);
                    let found = all(&mut world.open());
                    for name in &reported {
                        let at = format!("local {is_local}, step {step}, seed {seed}");
                        assert_eq!(found.get(*name).map(String::as_str), Some("1"), "{at}");
                    }
                }
                if is_over {
                    assert!(failed > 0 && reported.len() == 3);
                    break;
                }
                assert!(step + 1 < LIMIT, "it never ends");
            }
        }
    }

    #[test]
    fn what_is_there_is_not_put_in_a_group() {
        let world = World::with_push();
        let mut s = world.create();
        let root = s.root();
        import(&mut s, &tree(""));
        let mut group = Group::default();
        assert!(!s.add_file(&mut group, &root, "a", b"new", 1, ()).unwrap());
        assert!(
            s.add_dir(&mut group, &root, "dir", 1, ())
                .unwrap()
                .is_none()
        );
        // A trace of a move takes the place too.
        let item = s.get(&root, "a").unwrap();
        s.rename(&root, &item, &root, "moved", 1).unwrap();
        // Twice the same name.
        assert!(s.add_file(&mut group, &root, "new", b"1", 1, ()).unwrap());
        assert!(!s.add_file(&mut group, &root, "new", b"2", 1, ()).unwrap());
        assert!(
            s.add_dir(&mut group, &root, "new", 1, ())
                .unwrap()
                .is_none()
        );
        assert!(s.store_group(group).is_empty());
        assert_eq!(all(&mut s)["new"], "1");
        assert!(s.check(true).unwrap().findings.is_empty());
    }

    #[test]
    fn taken_place_is_told_with_the_name_of_the_caller() {
        let world = World::with_push();
        let mut s = world.create();
        let root = s.root();
        let mut group = Group::default();
        let dir = s.add_dir(&mut group, &root, "dir", 1, "dir").unwrap();
        let dir = dir.unwrap();
        assert!(s.add_file(&mut group, &dir, "in", b"1", 1, "in").unwrap());
        assert!(s.add_file(&mut group, &root, "f", b"2", 1, "f").unwrap());
        // Another device has made something there.
        let (_, disk_name) = s.disk_name(&root, "dir").unwrap();
        let store = s.changes.store();
        store.put_entry(root.id(), &disk_name, b"foreign").unwrap();
        let failed = s.store_group(group);
        let names: Vec<_> = failed.iter().flat_map(|f| &f.entries).copied().collect();
        assert_eq!(names, ["dir", "in"]);
        let store = s.changes.store();
        assert_eq!(store.read_entry(root.id(), &disk_name).unwrap(), b"foreign");
        assert!(s.get(&root, "f").is_ok());
        // It was never stored, so nothing can be put in it.
        let mut group = Group::default();
        let refused = s.add_file(&mut group, &dir, "more", b"3", 1, "more");
        assert!(matches!(refused, Err(Error::DirectoryMissing)));
        let refused = s.add_dir(&mut group, &dir, "more", 1, "more");
        assert!(matches!(refused, Err(Error::DirectoryMissing)));
    }

    /// Whoever was removed in between has the old root. The group was encrypted
    /// for them, and storing it now would show it to them.
    #[test]
    fn group_filled_before_a_removal_is_not_stored_after_it() {
        let (world, bob, carol) = (World::with_push(), Person::new(), Person::new());
        let mut s = world.create();
        let root = s.root();
        let is_access = |path: &str| path.starts_with("config/");
        let content = |world: &World| -> Vec<_> {
            let files = world.disk.files().into_iter();
            files.filter(|(path, _)| !is_access(path)).collect()
        };
        let fill = |s: &mut Test<'_>, group: &mut Group<&'static str>, names: [&'static str; 3]| {
            let [dir, inner, file] = names;
            let new = s.add_dir(group, &root, dir, 1, dir).unwrap().unwrap();
            assert!(s.add_file(group, &new, inner, b"1", 1, inner).unwrap());
            assert!(s.add_file(group, &root, file, b"2", 1, file).unwrap());
        };
        drop(bob.join(&world, &mut s));
        let before = content(&world);
        for is_filled_after in [false, true] {
            let mut group = Group::default();
            fill(&mut s, &mut group, ["dir", "in", "f"]);
            assert_ne!(content(&world), before);
            s.revoke(&[bob.id()]).unwrap();
            let mut names = vec!["dir", "in", "f"];
            if is_filled_after {
                fill(&mut s, &mut group, ["dir 2", "in 2", "f 2"]);
                names.extend(["dir 2", "in 2", "f 2"]);
            }
            let failed = s.store_group(group);
            let [NotStored { entries, error }] = &failed[..] else {
                panic!("{failed:?}");
            };
            assert!(matches!(error, Error::AccessChanged), "{error:?}");
            assert_eq!(entries, &names);
            // Nothing of it is left, also no blocks without a name.
            assert_eq!(content(&world), before);
            assert!(s.check(true).unwrap().findings.is_empty());
            bob.add(&mut s).unwrap();
        }

        // Again it goes, once somebody new has brought another root.
        for is_new in [true, false] {
            let mut group = Group::default();
            fill(&mut s, &mut group, ["dir", "in", "f"]);
            if is_new {
                carol.add(&mut s).unwrap();
            }
            assert_eq!(s.store_group(group).is_empty(), !is_new);
        }
        assert_eq!(all(&mut s).len(), 3);
        let current = s.root_in_use();
        for item in s.list(&root).unwrap().items {
            assert_eq!(item.entry.header.root, current);
        }
    }

    /// The device that fills the group hears of a removal by another one only when it
    /// looks again.
    #[test]
    fn group_is_not_stored_after_a_removal_on_another_device() {
        let (world, bob, local) = (World::with_push(), Person::new(), TestDisk::new());
        let mut s = world.create();
        bob.add(&mut s).unwrap();
        let mut other = world.second(&local);
        let root = s.root();
        let mut group = Group::default();
        assert!(s.add_file(&mut group, &root, "f", b"1", 1, "f").unwrap());
        other.revoke(&[bob.id()]).unwrap();
        let failed = s.store_group(group);
        assert!(
            matches!(failed[0].error, Error::AccessChanged),
            "{failed:?}"
        );
        assert!(s.list(&root).unwrap().items.is_empty());
    }

    /// What it changes can be in the place of what is added.
    #[test]
    fn interrupted_change_is_finished_before_anything_is_added() {
        let mut count = 0;
        for step in 0..LIMIT {
            let world = World::with_push();
            let mut s = world.create();
            let root = s.root();
            let mut edit = s.create_file(&root, "a").unwrap();
            s.write(&mut edit, 0, b"at first").unwrap();
            s.commit(&mut edit, 1, u64::MAX).unwrap();
            s.write(&mut edit, 0, b"changed").unwrap();
            world.disk.fail_after(step, Fault::PowerLoss);
            let is_over = s.commit(&mut edit, 2, u64::MAX).is_ok();
            drop(s);
            world.disk.resume();
            if is_over {
                assert!(count > 0);
                return;
            }
            let (id, identity) = (world.id(), world.identity());
            let (key, told) = (Key::Identity(&identity), &mut Vec::new());
            let s = Storage::open_to_look(&world.disk, &world.local, &id, &key, None, told);
            let mut s = s.unwrap();
            count += usize::from(s.is_unfinished);
            let mut group = Group::default();
            assert!(s.add_file(&mut group, &root, "b", b"", 1, ()).unwrap());
            assert!(!s.is_unfinished, "step {step}");
        }
        panic!("it never ends");
    }

    #[test]
    fn group_is_full_by_entries_and_by_bytes() {
        let world = World::with_push();
        let mut s = world.create();
        let root = s.root();
        let mut count = |content: &[u8]| {
            let mut group = Group::default();
            let mut n = 0;
            while !group.is_full() {
                let name = format!("{} {n}", content.len());
                s.add_file(&mut group, &root, &name, content, 1, ())
                    .unwrap();
                n += 1;
            }
            assert!(s.store_group(group).is_empty());
            n
        };
        assert_eq!(count(b"small"), MOST_ENTRIES);
        assert_eq!(count(&vec![1; MOST_GROUPED as usize]), 8);
    }
}
