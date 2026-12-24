//! The files of `config/` that a device keeps outside the synced folder, to
//! put back what somebody has taken away from there.

use std::io::{self, ErrorKind};

use data_encoding::HEXLOWER;

use crate::{
    disk::{Disk, NodeKind},
    layout::{AccessFile, AccessKind, CONFIGS},
    store::{Listing, TEMP_EXT, check_access, listing, read_access, replace},
};

/// The copies of one storage, in `<state>/<storage id>/config/`, readable for
/// the user only. A change stays for good: only ways can be removed.
#[derive(Clone, Debug)]
pub struct Copies<L> {
    disk: L,
    /// The folder of the storage in the state, and the one of the copies in it.
    storage: String,
    dir: String,
}

impl<L: Disk> Copies<L> {
    /// `disk` is the directory of the state. Nothing is made before the first
    /// [`Copies::put`].
    pub fn new(disk: L, storage_id: &[u8; 16]) -> Copies<L> {
        let storage = HEXLOWER.encode(storage_id);
        let dir = format!("{storage}/{CONFIGS}");
        Copies { disk, storage, dir }
    }

    /// The copies by their names; none if none was made yet. Nothing says
    /// that the content still fits: whoever reads one compares.
    pub fn files(&self) -> io::Result<Listing<AccessFile>> {
        match listing(&self.disk, &self.dir, NodeKind::File, AccessFile::parse) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Listing {
                items: Vec::new(),
                other: Vec::new(),
            }),
            found => found,
        }
    }

    /// The whole copy behind `room_in_front` zero bytes, within the same
    /// limits as [`crate::Store::read_access_file`].
    ///
    /// The content is not compared with the name: the caller must hash what
    /// is behind the room.
    pub fn read(&self, file: &AccessFile, room_in_front: usize) -> io::Result<Vec<u8>> {
        read_access(&self.disk, &self.path(file), file.kind, room_in_front)
    }

    /// Stores a copy: afterwards it is there, whole and flushed. Refuses what
    /// [`crate::Store::put_access_file`] refuses, and replaces like that.
    pub fn put(&self, file: &AccessFile, bytes: &[u8]) -> io::Result<()> {
        check_access(file, bytes)?;
        // Also the folders that exist are flushed: whoever made them may have
        // been interrupted before that.
        for (dir, parent) in [(&self.storage, ""), (&self.dir, &self.storage)] {
            match self.disk.create_private_dir(dir) {
                Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e),
                _ => self.disk.sync_dir(parent)?,
            }
        }
        replace(
            &self.disk,
            L::create_private,
            &self.dir,
            &self.path(file),
            bytes,
        )
    }

    /// Removes what a [`Copies::put`] that was interrupted has left: up to
    /// 64 MiB each time. Only while no other program can be in one, which the
    /// lock of the state makes sure of.
    ///
    /// Nothing depends on it, so one that cannot be removed stays.
    pub fn remove_leftovers(&self) -> io::Result<()> {
        for path in self.files()?.other {
            if path.ends_with(TEMP_EXT) {
                let _ = self.disk.remove_file(&path);
            }
        }
        Ok(())
    }

    /// Removes the copy of a file with ways that another one of the same
    /// member replaces. Succeeds if it is gone already.
    ///
    /// Only after the new file is stored, so that a crash cannot leave
    /// neither.
    pub fn remove_ways(&self, hash: &[u8; 32]) -> io::Result<()> {
        let file = AccessFile {
            kind: AccessKind::Ways,
            hash: *hash,
        };
        match self.disk.remove_file(&self.path(&file)) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        // Also if it is gone: an earlier removal may not be flushed.
        match self.disk.sync_dir(&self.dir) {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    fn path(&self, file: &AccessFile) -> String {
        // The same names as in the storage, below its own folder.
        format!("{}/{}", self.storage, file.path())
    }
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::{
        Store,
        store::{MAX_WAYS_LEN, tests::crash_everywhere},
        testing::{Fault, TestDisk},
    };

    const ID: [u8; 16] = [0xab; 16];
    const BOTH: [AccessKind; 2] = [AccessKind::Change, AccessKind::Ways];

    fn access(kind: AccessKind, bytes: &[u8]) -> AccessFile {
        AccessFile {
            kind,
            hash: Sha256::digest(bytes).into(),
        }
    }

    fn folder() -> String {
        format!("{}/config", "ab".repeat(16))
    }

    fn path(file: &AccessFile) -> String {
        format!("{}/{}", "ab".repeat(16), file.path())
    }

    #[test]
    fn copies_are_kept_listed_read_and_replaced_ways_removed() {
        let disk = TestDisk::new();
        let copies = Copies::new(&disk, &ID);
        assert_eq!(copies.files().unwrap().items, []);
        assert_eq!(copies.files().unwrap().other, [""; 0]);
        let change = access(AccessKind::Change, b"change");
        let ways = access(AccessKind::Ways, b"ways");
        copies.put(&ways, b"ways").unwrap();
        copies.put(&change, b"change").unwrap();
        assert_eq!(copies.files().unwrap().items, [change, ways]);
        assert_eq!(copies.read(&change, 0).unwrap(), b"change");
        assert_eq!(copies.read(&ways, 2).unwrap(), b"\0\0ways");
        assert_eq!(disk.read(&path(&change), 100).unwrap(), b"change");
        // Another storage has its own.
        let other = Copies::new(&disk, &[1; 16]);
        assert_eq!(other.files().unwrap().items, []);
        // Outside the synced folder nothing is made at the top.
        assert_eq!(
            Store::new(&disk).access_files().unwrap_err().kind(),
            ErrorKind::NotFound
        );

        // A change with the same hex stays, whatever is asked.
        let same = access(AccessKind::Change, b"ways");
        copies.put(&same, b"ways").unwrap();
        copies.remove_ways(&ways.hash).unwrap();
        copies.remove_ways(&ways.hash).unwrap();
        copies.remove_ways(&change.hash).unwrap();
        other.remove_ways(&ways.hash).unwrap();
        let mut left = [change, same];
        left.sort();
        assert_eq!(copies.files().unwrap().items, left);
    }

    #[test]
    fn what_is_no_copy_is_listed_apart() {
        let disk = TestDisk::new();
        let copies = Copies::new(&disk, &ID);
        let file = access(AccessKind::Change, b"change");
        copies.put(&file, b"change").unwrap();
        let left = format!("{}/0123456789abcdef.tmp", folder());
        disk.create(&left, b"a part").unwrap();
        let listed = copies.files().unwrap();
        assert_eq!((listed.items, listed.other), (vec![file], vec![left]));
    }

    #[test]
    fn leftovers_of_a_crash_are_removed_and_nothing_else() {
        let file = access(AccessKind::Change, b"change");
        let act = |s: &Store<TestDisk>| Copies::new(s.disk(), &ID).put(&file, b"change");
        let other = format!("{}/notes.txt", folder());
        let mut had_some = false;
        crash_everywhere(
            |s| {
                let ways = access(AccessKind::Ways, b"ways");
                Copies::new(s.disk(), &ID).put(&ways, b"ways").unwrap();
                s.disk().create(&other, b"").unwrap();
            },
            act,
            |s, _| {
                let copies = Copies::new(s.disk(), &ID);
                let before = copies.files().unwrap();
                copies.remove_leftovers().unwrap();
                let after = copies.files().unwrap();
                assert_eq!(after.items, before.items);
                assert_eq!(after.other, [&*other]);
            },
        );
        for step in 0..9 {
            let disk = TestDisk::new();
            disk.fail_after(step, Fault::PowerLoss);
            let copies = Copies::new(&disk, &ID);
            let _ = copies.put(&file, b"change");
            disk.resume();
            had_some |= !copies.files().unwrap().other.is_empty();
            copies.remove_leftovers().unwrap();
            assert_eq!(copies.files().unwrap().other, [""; 0]);
        }
        assert!(had_some);
        // As long as there are no copies there is nothing to remove.
        let copies = Copies::new(TestDisk::new(), &ID);
        copies.remove_leftovers().unwrap();
    }

    #[test]
    fn copy_over_the_limit_or_under_a_wrong_name_is_not_written_or_read() {
        let disk = TestDisk::new();
        let copies = Copies::new(&disk, &ID);
        let file = access(AccessKind::Ways, b"good");
        copies.put(&file, b"good").unwrap();
        // A folder under the name is left alone.
        let folder = access(AccessKind::Ways, b"folder");
        disk.create_dir(&path(&folder)).unwrap();
        copies.put(&folder, b"folder").unwrap_err();
        let refused = copies.put(&file, b"goo").unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::InvalidInput);
        assert_eq!(copies.read(&file, 0).unwrap(), b"good");

        let long = vec![7; MAX_WAYS_LEN as usize + 1];
        let file = access(AccessKind::Ways, &long);
        let refused = copies.put(&file, &long).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::FileTooLarge);
        disk.create(&path(&file), &long).unwrap();
        let refused = copies.read(&file, 0).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::FileTooLarge);
    }

    /// A listing that fails must not read as "no copies".
    #[test]
    fn copy_that_cannot_be_read_is_an_error() {
        let disk = TestDisk::new();
        let copies = Copies::new(&disk, &ID);
        let file = access(AccessKind::Change, b"change");
        copies.put(&file, b"change").unwrap();
        disk.fail_read_after(0);
        copies.files().unwrap_err();
        disk.fail_read_after(0);
        copies.read(&file, 0).unwrap_err();
        assert_eq!(copies.read(&file, 0).unwrap(), b"change");
    }

    #[test]
    fn crash_leaves_no_copy_or_the_whole_one_and_never_loses_a_good_one() {
        let new: &[u8] = b"the whole content of the file";
        for kind in BOTH {
            let file = access(kind, new);
            for before in [None, Some(&new[..5]), Some(new)] {
                let prepare = |s: &Store<TestDisk>| {
                    // As `state` and the lock are made: without the folder of
                    // the copies.
                    let copies = Copies::new(s.disk(), &ID);
                    if let Some(bytes) = before {
                        copies.put(&access(kind, b"other"), b"other").unwrap();
                        s.disk().create(&path(&file), bytes).unwrap();
                    }
                };
                let act = |s: &Store<TestDisk>| Copies::new(s.disk(), &ID).put(&file, new);
                crash_everywhere(prepare, act, |s, done| {
                    let copies = Copies::new(s.disk(), &ID);
                    match copies.read(&file, 0) {
                        Ok(read) if read == new => {}
                        Ok(read) => assert!(!done && Some(&*read) == before, "{read:?}"),
                        Err(e) => {
                            assert_eq!(e.kind(), ErrorKind::NotFound);
                            assert!(!done && before.is_none());
                        }
                    }
                    if before.is_some() {
                        let other = access(kind, b"other");
                        assert_eq!(copies.read(&other, 0).unwrap(), b"other");
                    }
                });
            }
        }
    }

    #[test]
    fn removal_of_replaced_ways_survives_a_crash() {
        let change = access(AccessKind::Change, b"same");
        let ways = access(AccessKind::Ways, b"same");
        let prepare = |s: &Store<TestDisk>| {
            let copies = Copies::new(s.disk(), &ID);
            copies.put(&change, b"same").unwrap();
            copies.put(&ways, b"same").unwrap();
        };
        let act = |s: &Store<TestDisk>| Copies::new(s.disk(), &ID).remove_ways(&ways.hash);
        crash_everywhere(prepare, act, |s, done| {
            let copies = Copies::new(s.disk(), &ID);
            assert_eq!(copies.read(&change, 0).unwrap(), b"same");
            let listed = copies.files().unwrap().items;
            assert!(listed == [change] || (!done && listed == [change, ways]));
        });
    }

    #[test]
    fn full_disk_keeps_a_good_copy_and_leaves_no_garbage() {
        let file = access(AccessKind::Change, b"good");
        let mut done = false;
        for step in 0..20 {
            let disk = TestDisk::new();
            let copies = Copies::new(&disk, &ID);
            copies.put(&file, b"good").unwrap();
            disk.fail_after(step, Fault::Once);
            done = copies.put(&file, b"good").is_ok();
            assert_eq!(copies.read(&file, 0).unwrap(), b"good");
            assert_eq!(copies.files().unwrap().other, [""; 0]);
            if done {
                break;
            }
        }
        assert!(done);
    }

    #[cfg(unix)]
    #[test]
    fn copies_are_readable_for_the_user_only() {
        use std::{fs, os::unix::fs::PermissionsExt};

        use crate::{disk::RealDisk, testing::TempDir};

        let dir = TempDir::new();
        // Through a reference, which has to pass the rights on.
        let disk = RealDisk::new(dir.path());
        let copies = Copies::new(&disk, &ID);
        for kind in BOTH {
            copies.put(&access(kind, b"content"), b"content").unwrap();
        }
        let mode = |path: &str| {
            let meta = fs::metadata(dir.path().join(path)).unwrap();
            meta.permissions().mode() & 0o077
        };
        for folder in [folder(), "ab".repeat(16)] {
            assert_eq!(mode(&folder), 0, "{folder}");
        }
        for kind in BOTH {
            let file = path(&access(kind, b"content"));
            assert_eq!(mode(&file), 0, "{file}");
        }
    }
}
