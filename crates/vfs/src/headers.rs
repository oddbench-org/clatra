//! What the headers in the storage say about who has access. Each is signed, and
//! names the change whose root it is under. So one can keep a change that does not
//! count any more, and one can name a change that has not arrived.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::ErrorKind,
};

use clatra_core::{
    access::Access,
    entry::{EntryFile, EntryMeta},
    header::verify_header,
    people::{FileRef, Id},
};
use clatra_storage::{Listing, MAX_ENTRY_LEN, Store, disk::Disk, layout};
use sha2::{Digest, Sha256};

use crate::{
    Dir, Error, Storage,
    notes::Place,
    people::{AllHeaders, Desk, People, ToTell},
};

/// A header begins with this: an array of four.
const FIRST_BYTE: u8 = 0x84;

/// See [`Storage::read_all_headers`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Headers {
    /// Each header that somebody known here has signed, by its hash. Whether it
    /// counts is another matter.
    pub by: BTreeMap<Id, Vec<Id>>,
    /// So many cannot be read, or lie where nobody looks for them. Whose they are
    /// nobody can tell.
    pub unreadable: usize,
}

/// A file, a directory or a link by somebody who may not write files, or not any
/// more. It is not one of those that stayed valid. Nobody can tell whether it was
/// made before its signer lost the right.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Late {
    /// The way to it by names, with a `/` at the end if it is not in the root. `None`
    /// if this device has not seen the directory.
    pub dir: Option<String>,
    /// `None` if it does not open: this device has not got its root.
    pub name: Option<String>,
    /// By the clock of whoever has made it.
    pub mtime_ms: Option<i64>,
    /// Of its header, as in [`Headers::by`].
    pub hash: Id,
    pub signer: Id,
    /// This device had accepted exactly this one before.
    pub is_known: bool,
}

/// What is at a path where a header can be.
enum Read {
    Header(Box<EntryFile>),
    Nothing,
    /// Not a header, or not one that can be read now.
    Unread,
}

impl<D: Disk, L: Disk> Storage<D, L> {
    /// Has a look at the header of an entry before it is opened: it can keep the
    /// change that has its root.
    pub(crate) fn see(&mut self, dir_id: &[u8; 16], disk_name: &str) {
        let path = layout::entry_path(dir_id, disk_name);
        self.see_files(dir_id, BTreeSet::from([file_name(&path).into()]));
    }

    /// The same for a whole directory, with what a sync client has put aside there
    /// and with what is gone.
    pub(crate) fn see_all_in(&mut self, dir_id: &[u8; 16], found: &Listing<String>) {
        let mut names: BTreeSet<String> = names_in(dir_id, found).collect();
        names.extend(self.people.book().seen_in(dir_id).map(String::from));
        self.see_files(dir_id, names);
    }

    /// Reads the header of every file in the storage, which can take a while. Each of
    /// them can name a change that is missing, and [`Storage::change`] does the same
    /// before it adds or removes somebody: this is for lists of files.
    pub fn read_all_headers(&mut self) -> Result<Headers, Error> {
        self.with_people(|people, desk| {
            people.look(desk)?;
            let all = all_headers(desk.store, people)?;
            let mut headers = Headers {
                by: BTreeMap::new(),
                unreadable: all.unread.len(),
            };
            // A sync client can have made a copy of one.
            let files = all.files.iter().map(|(_, file)| (file.signer, file.hash));
            for (signer, hash) in files.collect::<BTreeSet<_>>() {
                headers.by.entry(signer).or_default().push(hash);
            }
            people.saw_all(desk, all);
            Ok(headers)
        })
    }

    /// The files that begin to count if the person agrees to this, to be shown
    /// before: whoever has signed them gets the right to write (again). Each of them
    /// is in [`clatra_core::people::Effect::come_in`], and those that were deleted
    /// since are left out.
    pub fn files_that_return(&self, told: &ToTell) -> Result<Vec<Late>, Error> {
        let effects = told.effects.people.values();
        let wanted: BTreeSet<Id> = effects
            .flat_map(|one| one.come_in.iter().copied())
            .collect();
        if wanted.is_empty() {
            return Ok(Vec::new());
        }
        let all = all_headers(self.changes.store(), &self.people)?;
        let mut dirs: BTreeMap<[u8; 16], Option<String>> = BTreeMap::new();
        let mut late: BTreeMap<Id, Late> = BTreeMap::new();
        for (at, file) in all.files {
            // A sync client can have made a copy of it.
            let has_name = |late: &Late| late.name.is_some();
            if !wanted.contains(&file.hash) || late.get(&file.hash).is_some_and(has_name) {
                continue;
            }
            let dir = dirs.entry(at.dir_id);
            let dir = dir
                .or_insert_with(|| self.path_with_former(&at.dir_id))
                .clone();
            late.insert(file.hash, self.late(dir, &at, &file));
        }
        let mut late: Vec<Late> = late.into_values().collect();
        late.sort_by(|a, b| (&a.dir, &a.name, a.hash).cmp(&(&b.dir, &b.name, b.hash)));
        Ok(late)
    }

    fn late(&self, dir: Option<String>, at: &Place, file: &FileRef) -> Late {
        let mut late = Late {
            dir,
            name: None,
            mtime_ms: None,
            hash: file.hash,
            signer: file.signer,
            is_known: false,
        };
        let disk_name = at.name.strip_suffix(".clh").unwrap_or_default();
        let Ok(bytes) = self.changes.store().read_entry(&at.dir_id, disk_name) else {
            return late;
        };
        let entry = EntryFile::decode(&bytes).ok();
        let Some(entry) = entry.filter(|entry| entry.header.hash() == file.hash) else {
            return late;
        };
        let (file_id, hash) = (entry.header.file_id, Sha256::digest(&bytes).into());
        late.is_known = self.state.memory().is_current(&file_id, &hash);
        let dir = Dir::of(vec![at.dir_id]);
        if let Ok((_, name, meta, _)) = self.open_former(&dir, disk_name, &bytes) {
            late.name = Some(name);
            late.mtime_ms = Some(match meta {
                EntryMeta::File { mtime_ms, .. }
                | EntryMeta::Directory { mtime_ms, .. }
                | EntryMeta::Symlink { mtime_ms, .. } => mtime_ms,
            });
        }
        late
    }

    fn see_files(&mut self, dir_id: &[u8; 16], mut names: BTreeSet<String>) {
        loop {
            let mut seen = Vec::new();
            // They say nothing new: their root is open, whoever has signed them.
            let mut open = Vec::new();
            for name in names {
                let at = Place {
                    dir_id: *dir_id,
                    name,
                };
                let before = self.people.book().seen_at(&at);
                let now = match read(self.changes.store(), &at) {
                    Read::Unread => continue,
                    Read::Nothing => None,
                    Read::Header(entry) => {
                        let file = file_ref(&entry);
                        if before == Some(&file) {
                            continue;
                        }
                        if before.is_none() && self.people.root(&file.root).is_some() {
                            open.push((at.name, file.root));
                            continue;
                        }
                        is_signed(&self.people, &entry).then_some(file)
                    }
                };
                if before != now.as_ref() {
                    seen.push((at, now));
                }
            }
            if seen.is_empty() {
                return;
            }
            self.with_people(|people, desk| people.saw(desk, seen));
            // A change can have been kept by what is gone, and be needed by others.
            let closed = open.into_iter();
            let closed = closed.filter(|(_, root)| self.people.root(root).is_none());
            names = closed.map(|(name, _)| name).collect();
        }
    }
}

/// [`Storage::see`] for an entry that was stored a moment ago, with its content.
pub(crate) fn see_finished<D: Disk, L: Disk>(
    people: &mut People<L>,
    desk: &mut Desk<'_, D>,
    dir_id: &[u8; 16],
    disk_name: &str,
    bytes: &[u8],
) {
    let Ok(entry) = EntryFile::decode(bytes) else {
        return;
    };
    if people.root(&entry.header.root).is_none() && is_signed(people, &entry) {
        let at = Place {
            dir_id: *dir_id,
            name: file_name(&layout::entry_path(dir_id, disk_name)).into(),
        };
        people.saw(desk, [(at, Some(file_ref(&entry)))]);
    }
}

/// Every header in the storage, for [`People::change`].
pub(crate) fn all_headers<D: Disk, L: Disk>(
    store: &Store<D>,
    people: &People<L>,
) -> Result<AllHeaders, Error> {
    let mut all = AllHeaders::default();
    let folders = store.directories()?;
    // Nobody looks into these, and a part of the headers can lie there.
    for path in folders.other.into_iter().chain(store.top()?) {
        if can_hide_headers(store, &path) {
            all.unread.insert(Place {
                dir_id: *people.storage_id(),
                name: format!("{path}/"),
            });
        }
    }
    for dir_id in folders.items {
        let place = |name| Place { dir_id, name };
        let found = match store.entries(&dir_id) {
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(_) => {
                all.unread.insert(place(String::new()));
                continue;
            }
            Ok(found) => found,
        };
        for at in names_in(&dir_id, &found).map(place) {
            match read(store, &at) {
                Read::Header(entry) => {
                    let file = file_ref(&entry);
                    if people.book().seen_at(&at) == Some(&file) || is_signed(people, &entry) {
                        all.files.push((at, file));
                    }
                }
                // What is not named like a header is only one if it can be read, or
                // if it stands for one that is on its way.
                Read::Unread if is_entry(&at.name) || layout::is_in_transit(&at.name) => {
                    all.unread.insert(at);
                }
                Read::Unread | Read::Nothing => {}
            }
        }
    }
    Ok(all)
}

/// Whether this is a folder with something in it that a sync client can have made of
/// one with headers, or stands for one that is not downloaded.
fn can_hide_headers<D: Disk>(store: &Store<D>, path: &str) -> bool {
    let is_at_the_top = !path.contains('/');
    let is_like_ours = layout::is_doubled(path) || layout::is_ours_in_another_case(path);
    if is_at_the_top && !(is_like_ours && path.starts_with(['d', 'D'])) {
        return false;
    }
    if layout::is_in_transit(file_name(path)) {
        return true;
    }
    match store.disk().list(path) {
        Ok(inside) => inside
            .iter()
            .any(|(name, _)| !layout::is_of_a_sync_client(name)),
        // Not a folder, or gone meanwhile.
        Err(e) => !matches!(e.kind(), ErrorKind::NotADirectory | ErrorKind::NotFound),
    }
}

/// The names of all files in the folder of a directory.
fn names_in(dir_id: &[u8; 16], found: &Listing<String>) -> impl Iterator<Item = String> {
    let entries = found.items.iter();
    let entries = entries.map(|name| layout::entry_path(dir_id, name));
    let paths = entries.chain(found.other.iter().cloned());
    paths.map(|path| file_name(&path).into())
}

fn file_name(path: &str) -> &str {
    path.rsplit_once('/').map_or(path, |(_, name)| name)
}

/// Whether it has the name of a header, perhaps in another case or with something
/// in front of it.
fn is_entry(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(".clh")
}

fn read<D: Disk>(store: &Store<D>, at: &Place) -> Read {
    let path = format!("{}/{}", layout::directory_path(&at.dir_id), at.name);
    // Anything can lie beside the headers, and be long.
    let is_other = !is_entry(&at.name);
    if is_other
        && store
            .start_at(&path, 1)
            .is_ok_and(|start| start != [FIRST_BYTE])
    {
        return Read::Unread;
    }
    match store.disk().read(&path, MAX_ENTRY_LEN) {
        Err(e) if e.kind() == ErrorKind::NotFound => Read::Nothing,
        Err(_) => Read::Unread,
        Ok(bytes) => match EntryFile::decode(&bytes) {
            Ok(entry) => Read::Header(Box::new(entry)),
            Err(_) => Read::Unread,
        },
    }
}

fn file_ref(entry: &EntryFile) -> FileRef {
    let h = &entry.header;
    FileRef {
        hash: h.hash(),
        signer: h.signer,
        root: h.root,
    }
}

/// Whether somebody known here has signed it, whether their files count or not.
pub(crate) fn is_signed<L>(people: &People<L>, entry: &EntryFile) -> bool {
    let h = &entry.header;
    let key = people.keys_of(&h.signer);
    key.is_some_and(|key| verify_header(h, people.storage_id(), &entry.signature, key).is_ok())
}

#[cfg(test)]
mod tests {
    use clatra_core::{header::sign_header, people::Role};
    use clatra_storage::testing::TestDisk;

    use super::*;
    use crate::{
        By, NotMade, Notice, Plan, Wait,
        testing::{Person, Test, World, owners_key, put_file},
    };

    /// Puts the header of the entry `a` there a second time, as if it named a change
    /// that is not here. With `signs` it is signed as such, otherwise it is only a
    /// copy that somebody has changed.
    fn put_other_root(s: &Test<'_>, world: &World, signs: bool) {
        let root = s.root();
        let mut entry = put_file(s, &root, "a", b"text", 0);
        entry.header.root = [9; 32];
        if signs {
            let writer = s.people.writer_anyway();
            entry.signature = sign_header(&entry.header, s.id(), &writer);
        }
        let path = layout::entry_path(root.id(), "other");
        world.disk.create(&path, &entry.encode()).unwrap();
    }

    /// Whoever can write to the folder could stop everybody otherwise.
    #[test]
    fn header_that_nobody_here_has_signed_says_nothing() {
        for signs in [false, true] {
            let (world, local) = (World::new(), TestDisk::new());
            let mut a = world.create();
            let mut other = world.second(&local);
            let locals = [(); 2].map(|()| TestDisk::new());
            let [mut third, mut fourth] = locals.each_ref().map(|local| world.second(local));
            let root = a.root();
            put_other_root(&a, &world, signs);
            other.list(&root).unwrap();
            let is_waiting = matches!(other.prepare_to_write(), Err(Error::Waits(waiting))
                if matches!(waiting.why, Wait::Missing(_)));
            assert_eq!(is_waiting, signs);
            // The same if it is what this device finds under the name of an entry that
            // it has just finished.
            let path = layout::entry_path(root.id(), "other");
            let bytes = world.disk.read(&path, u64::MAX).unwrap();
            third.with_people(|people, desk| {
                see_finished(people, desk, root.id(), "other", &bytes);
            });
            assert_eq!(third.prepare_to_write().is_err(), signs);
            // And where every header is read.
            fourth.read_all_headers().unwrap();
            assert_eq!(fourth.prepare_to_write().is_err(), signs);
            let made = a.change(By::Me, &Plan::default(), &Default::default());
            let is_waiting = matches!(made, Err(NotMade::Waits(Wait::Missing(_))));
            assert_eq!(is_waiting, signs, "{made:?}");
            assert!(signs || made.is_ok());
        }
    }

    /// What is in them is refused after the removal of whoever has signed it.
    #[test]
    fn headers_in_a_folder_that_nobody_looks_into_are_told_before_a_change() {
        type Rename = fn(&str) -> (String, String);
        let ways: [Rename; 4] = [
            |folder| (folder.into(), format!("{folder} 2")),
            |folder| {
                (
                    folder.into(),
                    folder[..5].to_owned() + &folder[5..].to_uppercase(),
                )
            },
            |folder| (folder[..4].into(), format!("{} 2", &folder[..4])),
            |_| ("d".into(), "d (conflicted copy)".into()),
        ];
        for (n, way) in ways.into_iter().enumerate() {
            let (world, bob) = (World::new(), Person::new());
            let mut a = world.create();
            let root = a.root();
            let mut b = bob.join(&world, &mut a);
            let item = b.create_dir(&root, "dir", 1).unwrap();
            let dir = b.enter(&root, &item).unwrap();
            put_file(&b, &dir, "file", b"by bob", 0);
            let (from, to) = way(&layout::directory_path(dir.id()));
            assert_ne!(from, to);
            for (path, bytes) in world.disk.files() {
                let Some(rest) = path.strip_prefix(&format!("{from}/")) else {
                    continue;
                };
                let new = format!("{to}/{rest}");
                for (end, _) in new.match_indices('/') {
                    let _ = world.disk.create_dir(&new[..end]);
                }
                world.disk.create(&new, &bytes).unwrap();
                world.disk.remove_file(&path).unwrap();
            }
            let made = a.change(By::Me, &Plan::default(), &Default::default());
            let Err(NotMade::NotTold(told)) = made else {
                panic!("{n}: {made:?}");
            };
            let unread: Vec<_> = told.unread.iter().map(|at| &at.name[..]).collect();
            assert_eq!(unread, [format!("{to}/")]);
            // The person can go on all the same.
            let made = a.change(By::Me, &Plan::default(), &told).unwrap();
            assert!(made.trouble.is_none(), "{n}: {made:?}");
        }
    }

    /// Nobody is asked about a folder that is not one of headers, and somebody is
    /// about one that is still on its way.
    #[test]
    fn only_folders_that_can_have_headers_are_told_before_a_change() {
        let world = World::new();
        let mut a = world.create();
        for folder in ["photos", "b 2", "requests (conflicted copy)", ".stfolder"] {
            world.disk.create_dir(folder).unwrap();
            world.disk.create(&format!("{folder}/x"), b"").unwrap();
        }
        world.disk.create("d 2", b"a file").unwrap();
        world.disk.create("d/x", b"a file").unwrap();
        let made = a.change(By::Me, &Plan::default(), &Default::default());
        assert!(made.unwrap().trouble.is_none());
        world.disk.create("d/x.part", b"").unwrap();
        let made = a.change(By::Me, &Plan::default(), &Default::default());
        let Err(NotMade::NotTold(told)) = made else {
            panic!("{made:?}");
        };
        let unread: Vec<_> = told.unread.iter().map(|at| &at.name[..]).collect();
        assert_eq!(unread, ["d/x.part/"]);
    }

    /// After the removal of whoever has signed it, it is refused.
    #[test]
    fn what_cannot_be_read_is_told_before_a_change() {
        for is_folder in [true, false] {
            let world = World::new();
            let mut a = world.create();
            let root = a.root();
            let item = a.create_dir(&root, "dir", 1).unwrap();
            let dir = a.enter(&root, &item).unwrap();
            let header = layout::entry_path(root.id(), item.disk_name());
            let (path, dir_id, name) = match is_folder {
                true => (layout::directory_path(dir.id()), *dir.id(), ""),
                false => (header.clone(), *root.id(), file_name(&header)),
            };
            world.disk.set_readable(&path, false);
            let made = a.change(By::Me, &Plan::default(), &Default::default());
            let Err(NotMade::NotTold(told)) = made else {
                panic!("{path}: {made:?}");
            };
            let name = name.into();
            assert_eq!(told.unread, BTreeSet::from([Place { dir_id, name }]));
            // The person can go on all the same.
            let made = a.change(By::Me, &Plan::default(), &told).unwrap();
            assert!(made.trouble.is_none(), "{path}: {made:?}");
        }
    }

    /// Bob has made a new root for all without Carol, and has written two files
    /// under it, at the moment when the Owner has ended his office. So his change
    /// does not count, and is only kept for these files.
    fn without_effect<'a>(
        world: &'a World,
        bob: &'a Person,
        carol: &Person,
        local: &'a TestDisk,
    ) -> (Test<'a>, crate::Dir, [u8; 32]) {
        let mut a = world.create();
        let root = a.root();
        let owner = owners_key();
        let by_owner = By::Owner(owner.secret());
        carol.add(&mut a).unwrap();
        let mut b = bob.join(world, &mut a);
        a.set_role(by_owner, &[bob.id()], Role::Admin).unwrap();
        b.refresh().unwrap();
        let mut other = world.second(local);
        other.take_notices();
        let before = world.access_files();
        b.revoke(&[carol.id()]).unwrap();
        let his = b.root_in_use();
        let of_b = world.hold_back(&before);
        a.set_role(by_owner, &[bob.id()], Role::Editor).unwrap();
        world.bring(&of_b);
        for name in ["a", "b"] {
            put_file(&b, &root, name, b"", 0);
        }
        other.refresh().unwrap();
        assert!(other.people.root(&his).is_none(), "nothing keeps it yet");
        (other, root, his)
    }

    #[test]
    fn change_without_effect_is_not_told_as_one() {
        let (world, bob, carol, local) =
            (World::new(), Person::new(), Person::new(), TestDisk::new());
        let (mut other, root, his) = without_effect(&world, &bob, &carol, &local);
        assert_eq!(other.list(&root).unwrap().items.len(), 2);
        assert!(other.people.root(&his).is_some(), "it is kept");
        let notices = other.take_notices();
        let told = notices.iter().filter_map(|notice| match notice {
            Notice::Members { people, .. } => Some(&people[..]),
            _ => None,
        });
        let told: Vec<_> = told.collect();
        assert_eq!(told, [[(bob.fingerprint(), Role::Editor)]], "{notices:?}");
    }

    /// The first file that was read keeps the change for all others under its root.
    #[test]
    fn root_stays_open_when_the_file_that_kept_it_is_gone() {
        let (world, bob, carol, local) =
            (World::new(), Person::new(), Person::new(), TestDisk::new());
        let (mut other, root, his) = without_effect(&world, &bob, &carol, &local);
        let first = other.get(&root, "a").unwrap();
        assert!(other.people.root(&his).is_some());
        let path = layout::entry_path(root.id(), first.disk_name());
        world.disk.remove_file(&path).unwrap();
        let listing = other.list(&root).unwrap();
        let names: Vec<_> = listing.items.iter().map(|item| &*item.name).collect();
        assert_eq!(names, ["b"], "{:?}", listing.problems);
        assert!(other.people.root(&his).is_some());
    }
}
