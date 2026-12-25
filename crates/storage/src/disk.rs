//! The few file operations the storage needs.

use std::{
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, ErrorKind, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, PoisonError, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeKind {
    File,
    Directory,
    /// Symbolic links and everything else the storage never uses.
    Other,
}

/// Exclusive use of a part of the disk, until dropped.
pub struct Lock {
    _held: Box<dyn Send + Sync>,
}

impl Lock {
    pub(crate) fn new(held: impl Send + Sync + 'static) -> Lock {
        Lock {
            _held: Box::new(held),
        }
    }
}

impl std::fmt::Debug for Lock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Lock")
    }
}

/// A directory tree. Paths are relative to its root and separated by `/`; the
/// empty path is the root.
///
/// Nothing is sure to survive a power loss before [`Disk::sync`] for the
/// content of a file and [`Disk::sync_dir`] for the names in a directory.
pub trait Disk {
    /// Whole file; `FileTooLarge` if it is longer than `limit`.
    fn read(&self, path: &str, limit: u64) -> io::Result<Vec<u8>>;
    /// Exactly `len` bytes, otherwise `UnexpectedEof`.
    fn read_at(&self, path: &str, offset: u64, len: usize) -> io::Result<Vec<u8>>;
    fn len(&self, path: &str) -> io::Result<u64>;
    /// Whole file behind `room` zero bytes, so that the caller can put
    /// something in front without a copy; `FileTooLarge` if the file is
    /// longer than `limit`.
    fn read_with_room(&self, path: &str, room: usize, limit: u64) -> io::Result<Vec<u8>> {
        let mut bytes = self.read(path, limit)?;
        bytes.splice(0..0, std::iter::repeat_n(0, room));
        Ok(bytes)
    }
    /// Names in a directory. One that is not Unicode is given approximately
    /// and as [`NodeKind::Other`].
    fn list(&self, dir: &str) -> io::Result<Vec<(String, NodeKind)>>;

    /// `AlreadyExists` if there is anything under this name.
    fn create_dir(&self, path: &str) -> io::Result<()>;
    /// Makes a file; `AlreadyExists` if there is anything under this name.
    fn create(&self, path: &str, content: &[u8]) -> io::Result<()>;
    /// [`Disk::create_dir`] for what only this user may read, where the system
    /// has such rights.
    fn create_private_dir(&self, path: &str) -> io::Result<()> {
        self.create_dir(path)
    }
    /// [`Disk::create`] for the same.
    fn create_private(&self, path: &str, content: &[u8]) -> io::Result<()> {
        self.create(path, content)
    }
    /// Writes into an existing file.
    fn write_at(&self, path: &str, offset: u64, bytes: &[u8]) -> io::Result<()>;
    fn set_len(&self, path: &str, len: u64) -> io::Result<()>;
    /// Replaces the target atomically.
    fn rename(&self, from: &str, to: &str) -> io::Result<()>;
    /// The same, but `AlreadyExists` if there is anything under the new name.
    /// Where the system or the file system has no such rename, what appears
    /// after a look at the name and before the rename is replaced.
    fn rename_new(&self, from: &str, to: &str) -> io::Result<()>;
    fn remove_file(&self, path: &str) -> io::Result<()>;
    /// Only an empty directory.
    fn remove_dir(&self, path: &str) -> io::Result<()>;
    fn sync(&self, path: &str) -> io::Result<()>;
    fn sync_dir(&self, path: &str) -> io::Result<()>;

    /// Hands the content of a file over to the drive without waiting until it
    /// is safe there. The next [`Disk::sync`] or [`Disk::sync_dir`] of
    /// anything on this disk makes sure of it; until then a power loss leaves
    /// any part of it. Where [`Disk::can_push`] is false, the same as
    /// [`Disk::sync`].
    fn push(&self, path: &str) -> io::Result<()> {
        self.sync(path)
    }
    /// The same for the names in a directory.
    fn push_dir(&self, path: &str) -> io::Result<()> {
        self.sync_dir(path)
    }
    /// Whether pushing many files and flushing once saves anything here, and
    /// is known to be safe.
    fn can_push(&self) -> io::Result<bool> {
        Ok(false)
    }

    /// How many full flushes have failed so far, through this or any other
    /// disk of the same drive. Such a failure can take with it what was only
    /// written or pushed, and the next flush does not tell. So whoever writes
    /// asks before that and after the flush: the one that failed may have been
    /// told to somebody else, or to nobody.
    fn failed_flushes(&self) -> usize {
        0
    }

    /// How many reads have failed so far through this disk or a clone of it, see
    /// [`is_failed_read`]. Whoever has to know whether nothing was overlooked asks
    /// before and after: an error can have been taken for something that is not there.
    fn failed_reads(&self) -> usize;

    /// Locks a file made for this, against other programs and this one;
    /// `WouldBlock` if it is locked already. The end of the program frees it,
    /// the file itself stays.
    fn lock(&self, path: &str) -> io::Result<Lock>;
}

impl<D: Disk + ?Sized> Disk for &D {
    fn read(&self, path: &str, limit: u64) -> io::Result<Vec<u8>> {
        (**self).read(path, limit)
    }
    fn read_at(&self, path: &str, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        (**self).read_at(path, offset, len)
    }
    fn len(&self, path: &str) -> io::Result<u64> {
        (**self).len(path)
    }
    fn read_with_room(&self, path: &str, room: usize, limit: u64) -> io::Result<Vec<u8>> {
        (**self).read_with_room(path, room, limit)
    }
    fn list(&self, dir: &str) -> io::Result<Vec<(String, NodeKind)>> {
        (**self).list(dir)
    }
    fn create_dir(&self, path: &str) -> io::Result<()> {
        (**self).create_dir(path)
    }
    fn create(&self, path: &str, content: &[u8]) -> io::Result<()> {
        (**self).create(path, content)
    }
    fn create_private_dir(&self, path: &str) -> io::Result<()> {
        (**self).create_private_dir(path)
    }
    fn create_private(&self, path: &str, content: &[u8]) -> io::Result<()> {
        (**self).create_private(path, content)
    }
    fn write_at(&self, path: &str, offset: u64, bytes: &[u8]) -> io::Result<()> {
        (**self).write_at(path, offset, bytes)
    }
    fn set_len(&self, path: &str, len: u64) -> io::Result<()> {
        (**self).set_len(path, len)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        (**self).rename(from, to)
    }
    fn rename_new(&self, from: &str, to: &str) -> io::Result<()> {
        (**self).rename_new(from, to)
    }
    fn remove_file(&self, path: &str) -> io::Result<()> {
        (**self).remove_file(path)
    }
    fn remove_dir(&self, path: &str) -> io::Result<()> {
        (**self).remove_dir(path)
    }
    fn sync(&self, path: &str) -> io::Result<()> {
        (**self).sync(path)
    }
    fn sync_dir(&self, path: &str) -> io::Result<()> {
        (**self).sync_dir(path)
    }
    fn push(&self, path: &str) -> io::Result<()> {
        (**self).push(path)
    }
    fn push_dir(&self, path: &str) -> io::Result<()> {
        (**self).push_dir(path)
    }
    fn can_push(&self) -> io::Result<bool> {
        (**self).can_push()
    }
    fn failed_flushes(&self) -> usize {
        (**self).failed_flushes()
    }
    fn failed_reads(&self) -> usize {
        (**self).failed_reads()
    }
    fn lock(&self, path: &str) -> io::Result<Lock> {
        (**self).lock(path)
    }
}

/// Splits a path, refusing one that could leave the tree.
pub(crate) fn components(path: &str) -> io::Result<Vec<&str>> {
    if path.is_empty() {
        return Ok(Vec::new());
    }
    let parts: Vec<_> = path.split('/').collect();
    let is_bad = |p: &&str| matches!(*p, "" | "." | "..") || p.contains(['\\', ':', '\0']);
    if parts.iter().any(is_bad) {
        return Err(io::Error::new(ErrorKind::InvalidInput, "invalid path"));
    }
    Ok(parts)
}

pub(crate) fn too_large() -> io::Error {
    io::Error::new(ErrorKind::FileTooLarge, "file is larger than allowed")
}

/// Whether something is there and the system did not give it. What anybody can leave
/// in a folder is not that: a file that is too long or too short, or one in the place
/// of a folder.
pub fn is_failed_read(e: &io::Error) -> bool {
    use ErrorKind::{
        AlreadyExists, FileTooLarge, InvalidData, InvalidInput, IsADirectory, NotADirectory,
        NotFound, UnexpectedEof,
    };
    !matches!(
        e.kind(),
        AlreadyExists
            | FileTooLarge
            | InvalidData
            | InvalidInput
            | IsADirectory
            | NotADirectory
            | NotFound
            | UnexpectedEof
    )
}

/// A directory of the operating system.
///
/// Whoever can write to the synced folder may put a symbolic link there, so
/// links below the root are not followed. This does not protect against a
/// program on this device that swaps them at the same moment.
#[derive(Clone, Debug)]
pub struct RealDisk {
    root: PathBuf,
    failed_reads: Arc<AtomicUsize>,
}

impl RealDisk {
    pub fn new(root: impl Into<PathBuf>) -> RealDisk {
        RealDisk {
            root: root.into(),
            failed_reads: Arc::default(),
        }
    }

    fn counted<T>(&self, read: io::Result<T>) -> io::Result<T> {
        if read.as_ref().is_err_and(is_failed_read) {
            self.failed_reads.fetch_add(1, Ordering::Relaxed);
        }
        read
    }

    fn resolve(&self, path: &str) -> io::Result<PathBuf> {
        let mut full = self.root.clone();
        for part in components(path)? {
            full.push(part);
            match fs::symlink_metadata(&full) {
                Ok(meta) if meta.is_symlink() => {
                    let text = "symbolic link inside the storage";
                    return Err(io::Error::new(ErrorKind::InvalidInput, text));
                }
                Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        Ok(full)
    }

    /// Opens an existing regular file: opening a pipe could block for ever.
    fn open(&self, path: &str, options: &OpenOptions) -> io::Result<File> {
        let full = self.resolve(path)?;
        if !fs::symlink_metadata(&full)?.is_file() {
            return Err(io::Error::new(ErrorKind::InvalidInput, "not a file"));
        }
        options.open(full)
    }

    fn whole(&self, path: &str, room: usize, limit: u64) -> io::Result<Vec<u8>> {
        let file = self.reader(path)?;
        // Reserved once, so that a large file is not copied while it is read.
        let len = file.metadata()?.len().min(limit);
        let len = usize::try_from(len).map_err(|_| too_large())?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(room.saturating_add(len).saturating_add(1))
            .map_err(|e| io::Error::new(ErrorKind::OutOfMemory, e))?;
        bytes.resize(room, 0);
        // It can have grown meanwhile.
        file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
        if (bytes.len() - room) as u64 > limit {
            return Err(too_large());
        }
        Ok(bytes)
    }

    fn part(&self, path: &str, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        let mut file = self.reader(path)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut bytes = vec![0; len];
        file.read_exact(&mut bytes)?;
        Ok(bytes)
    }

    fn names(&self, dir: &str) -> io::Result<Vec<(String, NodeKind)>> {
        let mut found = Vec::new();
        for entry in fs::read_dir(self.resolve(dir)?)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            found.push(match entry.file_name().into_string() {
                Ok(name) if kind.is_file() => (name, NodeKind::File),
                Ok(name) if kind.is_dir() => (name, NodeKind::Directory),
                Ok(name) => (name, NodeKind::Other),
                Err(name) => (name.to_string_lossy().into_owned(), NodeKind::Other),
            });
        }
        Ok(found)
    }

    fn reader(&self, path: &str) -> io::Result<File> {
        self.open(path, OpenOptions::new().read(true))
    }

    fn writer(&self, path: &str) -> io::Result<File> {
        self.open(path, OpenOptions::new().write(true))
    }

    fn create_file(&self, path: &str, content: &[u8], options: &OpenOptions) -> io::Result<()> {
        let full = self.resolve(path)?;
        let mut file = options.open(full)?;
        file.write_all(content)
    }

    /// `fsync`, which on these systems leaves the data in the cache of the
    /// drive. `F_FULLFSYNC`, which is what `sync_all` does, empties that
    /// cache, and so makes sure of everything on the device that was given
    /// to `fsync` before: see `man 2 fcntl`.
    #[cfg(target_vendor = "apple")]
    fn hand_over(&self, file: &File) -> io::Result<()> {
        match self.is_flushed_with_root(file)? {
            true => Ok(rustix::io::retry_on_intr(|| rustix::fs::fsync(file))?),
            false => FLUSHES.flush(file),
        }
    }

    /// Whether a full flush of the root makes sure of this file too. That is
    /// documented for few file systems and only for one device.
    #[cfg(target_vendor = "apple")]
    fn is_flushed_with_root(&self, file: &File) -> io::Result<bool> {
        use std::os::unix::fs::MetadataExt;
        let is_here = file.metadata()?.dev() == fs::metadata(&self.root)?.dev();
        Ok(is_here && is_apfs(file)?)
    }

    /// `renamed` is what an exclusive rename has said.
    fn or_look_first(&self, renamed: io::Result<()>, from: &str, to: &str) -> io::Result<()> {
        match renamed {
            Err(e) if e.kind() == ErrorKind::Unsupported => {}
            renamed => return renamed,
        }
        match fs::symlink_metadata(self.resolve(to)?) {
            Err(e) if e.kind() == ErrorKind::NotFound => self.rename(from, to),
            Err(e) => Err(e),
            Ok(_) => Err(ErrorKind::AlreadyExists.into()),
        }
    }
}

/// An error if a full flush has failed since [`Disk::failed_flushes`] was
/// `before`. Ask after flushing what was written since then: it can be lost
/// although that flush has succeeded.
pub(crate) fn none_failed_since(disk: &impl Disk, before: usize) -> io::Result<()> {
    if disk.failed_flushes() != before {
        return Err(io::Error::other(
            "the drive failed to store something meanwhile, so this may be lost too",
        ));
    }
    Ok(())
}

/// Every full flush of this program goes through here. Which drive has failed
/// is not worth knowing: then nothing that waits for a flush is trusted.
static FLUSHES: Flushes = Flushes::new();

/// Counts the flushes that fail.
///
/// Every flush holds the count for reading until its failure is in it. So who
/// asks for it waits for those that are running in other threads: the drive
/// may have lost the data already.
struct Flushes(RwLock<AtomicUsize>);

impl Flushes {
    const fn new() -> Flushes {
        Flushes(RwLock::new(AtomicUsize::new(0)))
    }

    fn flush(&self, file: &File) -> io::Result<()> {
        let failed = self.0.read().unwrap_or_else(PoisonError::into_inner);
        file.sync_all().inspect_err(|_| {
            failed.fetch_add(1, Ordering::Relaxed);
        })
    }

    fn failed(&self) -> usize {
        let mut failed = self.0.write().unwrap_or_else(PoisonError::into_inner);
        *failed.get_mut()
    }
}

/// `Unsupported` on exFAT and FAT32, among others.
#[cfg(target_vendor = "apple")]
fn rename_exclusively(from: &Path, to: &Path) -> io::Result<()> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    Ok(renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE)?)
}

/// The standard library has none.
#[cfg(not(target_vendor = "apple"))]
fn rename_exclusively(_: &Path, _: &Path) -> io::Result<()> {
    Err(ErrorKind::Unsupported.into())
}

#[cfg(target_vendor = "apple")]
fn is_apfs(file: &File) -> io::Result<bool> {
    let name = rustix::fs::fstatfs(file)?.f_fstypename;
    let name = name.iter().map(|c| c.cast_unsigned());
    Ok(name.take_while(|c| *c != 0).eq(*b"apfs"))
}

impl Disk for RealDisk {
    fn read(&self, path: &str, limit: u64) -> io::Result<Vec<u8>> {
        self.read_with_room(path, 0, limit)
    }

    fn read_with_room(&self, path: &str, room: usize, limit: u64) -> io::Result<Vec<u8>> {
        self.counted(self.whole(path, room, limit))
    }

    fn read_at(&self, path: &str, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        self.counted(self.part(path, offset, len))
    }

    fn len(&self, path: &str) -> io::Result<u64> {
        let len = |file: File| Ok(file.metadata()?.len());
        self.counted(self.reader(path).and_then(len))
    }

    fn list(&self, dir: &str) -> io::Result<Vec<(String, NodeKind)>> {
        self.counted(self.names(dir))
    }

    fn failed_reads(&self) -> usize {
        self.failed_reads.load(Ordering::Relaxed)
    }

    fn create_dir(&self, path: &str) -> io::Result<()> {
        fs::create_dir(self.resolve(path)?)
    }

    fn create(&self, path: &str, content: &[u8]) -> io::Result<()> {
        let mut options = OpenOptions::new();
        self.create_file(path, content, options.write(true).create_new(true))
    }

    // Windows keeps the folder of the state for one user by itself.
    #[cfg(unix)]
    fn create_private_dir(&self, path: &str) -> io::Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(self.resolve(path)?)
    }

    #[cfg(unix)]
    fn create_private(&self, path: &str, content: &[u8]) -> io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = OpenOptions::new();
        let options = options.write(true).create_new(true).mode(0o600);
        self.create_file(path, content, options)
    }

    fn write_at(&self, path: &str, offset: u64, bytes: &[u8]) -> io::Result<()> {
        let mut file = self.writer(path)?;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(bytes)
    }

    fn set_len(&self, path: &str, len: u64) -> io::Result<()> {
        self.writer(path)?.set_len(len)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let to = self.resolve(to)?;
        fs::rename(self.resolve(from)?, &to)?;
        if cfg!(windows) && to.is_file() {
            // `sync_dir` can do nothing there. Flushing the file also flushes
            // the journal of the file system with the new name. A folder
            // cannot be opened for that.
            FLUSHES.flush(&OpenOptions::new().write(true).open(to)?)?;
        }
        Ok(())
    }

    fn rename_new(&self, from: &str, to: &str) -> io::Result<()> {
        let renamed = rename_exclusively(&self.resolve(from)?, &self.resolve(to)?);
        self.or_look_first(renamed, from, to)
    }

    fn remove_file(&self, path: &str) -> io::Result<()> {
        fs::remove_file(self.resolve(path)?)
    }

    fn remove_dir(&self, path: &str) -> io::Result<()> {
        fs::remove_dir(self.resolve(path)?)
    }

    fn sync(&self, path: &str) -> io::Result<()> {
        // Windows flushes only a file opened for writing.
        FLUSHES.flush(&self.writer(path)?)
    }

    fn sync_dir(&self, path: &str) -> io::Result<()> {
        let full = self.resolve(path)?;
        // Windows cannot flush a directory, see `rename`. A new or removed name
        // may be lost there, but not out of order.
        if cfg!(unix) {
            FLUSHES.flush(&File::open(full)?)?;
        }
        Ok(())
    }

    #[cfg(target_vendor = "apple")]
    fn push(&self, path: &str) -> io::Result<()> {
        self.hand_over(&self.reader(path)?)
    }

    #[cfg(target_vendor = "apple")]
    fn push_dir(&self, path: &str) -> io::Result<()> {
        self.hand_over(&File::open(self.resolve(path)?)?)
    }

    #[cfg(target_vendor = "apple")]
    fn can_push(&self) -> io::Result<bool> {
        is_apfs(&File::open(&self.root)?)
    }

    fn failed_flushes(&self) -> usize {
        FLUSHES.failed()
    }

    fn lock(&self, path: &str) -> io::Result<Lock> {
        match self.create(path, b"") {
            Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        let file = self.writer(path)?;
        match file.try_lock() {
            Ok(()) => Ok(Lock::new(file)),
            Err(TryLockError::WouldBlock) => Err(ErrorKind::WouldBlock.into()),
            Err(TryLockError::Error(e)) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{TempDir, TestDisk};

    fn kind<T: std::fmt::Debug>(result: io::Result<T>) -> ErrorKind {
        result.unwrap_err().kind()
    }

    /// What fails is counted, and not what is not there or is no such thing.
    #[cfg(unix)]
    #[test]
    fn failed_reads_are_counted() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new();
        let disk = RealDisk::new(dir.path());
        disk.create_dir("a").unwrap();
        disk.create("a/f", b"12345").unwrap();
        let other = disk.clone();
        assert!(disk.read("a/g", 9).is_err() && disk.list("b").is_err());
        assert!(disk.read("a", 9).is_err() && disk.list("a/f").is_err());
        assert!(disk.read("a/f", 4).is_err() && disk.read_at("a/f", 3, 9).is_err());
        assert_eq!(disk.failed_reads(), 0);
        let forbid = |path: &str, mode| {
            let path = dir.path().join(path);
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        };
        forbid("a/f", 0);
        if disk.read("a/f", 9).is_ok() {
            // Nothing is forbidden to the superuser.
            return;
        }
        assert!(disk.read_at("a/f", 0, 1).is_err() && disk.len("a/f").is_err());
        assert_eq!((disk.failed_reads(), other.failed_reads()), (3, 3));
        forbid("a", 0);
        assert!(disk.list("a").is_err());
        assert_eq!(disk.failed_reads(), 4);
        forbid("a", 0o700);
    }

    /// The same expectations for the real disk and for the one in tests.
    fn check(disk: &dyn Disk) {
        disk.create_dir("a").unwrap();
        assert_eq!(kind(disk.create_dir("a")), ErrorKind::AlreadyExists);
        assert_eq!(kind(disk.create_dir("x/y")), ErrorKind::NotFound);
        assert_eq!(kind(disk.read("a", 9)), ErrorKind::InvalidInput);
        disk.create("a/f", b"12345").unwrap();
        assert_eq!(kind(disk.create("a/f", b"")), ErrorKind::AlreadyExists);
        assert_eq!(kind(disk.create("x/f", b"")), ErrorKind::NotFound);
        assert_eq!(disk.read("a/f", 5).unwrap(), b"12345");
        assert_eq!(kind(disk.read("a/f", 4)), ErrorKind::FileTooLarge);
        assert_eq!(kind(disk.read("a/g", 4)), ErrorKind::NotFound);
        assert_eq!(disk.read_with_room("a/f", 2, 5).unwrap(), b"\0\x0012345");
        assert_eq!(disk.read_with_room("a/f", 0, 9).unwrap(), b"12345");
        let long = disk.read_with_room("a/f", 2, 4);
        assert_eq!(kind(long), ErrorKind::FileTooLarge);
        assert_eq!(kind(disk.read_with_room("a/g", 2, 4)), ErrorKind::NotFound);
        assert_eq!(
            kind(disk.read_with_room("a", 2, 9)),
            ErrorKind::InvalidInput
        );
        assert_eq!(disk.read_at("a/f", 3, 2).unwrap(), b"45");
        assert_eq!(kind(disk.read_at("a/f", 3, 3)), ErrorKind::UnexpectedEof);
        disk.write_at("a/f", 4, b"67").unwrap();
        assert_eq!(kind(disk.write_at("a/g", 0, b"1")), ErrorKind::NotFound);
        disk.set_len("a/f", 5).unwrap();
        assert_eq!(disk.read("a/f", 9).unwrap(), b"12346");
        assert_eq!(disk.len("a/f").unwrap(), 5);
        disk.create("g", b"old").unwrap();
        disk.sync("a/f").unwrap();
        disk.rename("a/f", "g").unwrap();
        disk.sync_dir("").unwrap();
        assert_eq!(disk.read("g", 9).unwrap(), b"12346");
        let mut root = disk.list("").unwrap();
        root.sort_by(|a, b| a.0.cmp(&b.0));
        let expected = [("a", NodeKind::Directory), ("g", NodeKind::File)];
        assert_eq!(root, expected.map(|(n, k)| (n.to_string(), k)));
        assert_eq!(kind(disk.list("x")), ErrorKind::NotFound);
        assert_eq!(kind(disk.rename("g", "a")), ErrorKind::IsADirectory);
        disk.create("a/h", b"12").unwrap();
        assert_eq!(
            kind(disk.rename_new("a/h", "g")),
            ErrorKind::AlreadyExists,
            "nothing is replaced"
        );
        assert_eq!(kind(disk.rename_new("a/h", "a")), ErrorKind::AlreadyExists);
        assert_eq!(kind(disk.rename_new("a/i", "h")), ErrorKind::NotFound);
        disk.rename_new("a/h", "h").unwrap();
        assert_eq!(disk.read("h", 9).unwrap(), b"12");
        disk.push("h").unwrap();
        disk.push_dir("").unwrap();
        assert_eq!(kind(disk.push("a/h")), ErrorKind::NotFound);
        assert_eq!(kind(disk.push_dir("x")), ErrorKind::NotFound);
        disk.rename("h", "a/h").unwrap();
        assert_eq!(kind(disk.remove_dir("a")), ErrorKind::DirectoryNotEmpty);
        disk.remove_file("a/h").unwrap();
        assert_eq!(kind(disk.lock("x/l")), ErrorKind::NotFound);
        let lock = disk.lock("a/l").unwrap();
        let other = disk.lock("a/m").unwrap();
        assert_eq!(kind(disk.lock("a/l")), ErrorKind::WouldBlock);
        drop(lock);
        let lock = disk.lock("a/l").unwrap();
        assert_eq!(kind(disk.lock("a/l")), ErrorKind::WouldBlock);
        drop((lock, other));
        disk.remove_file("a/l").unwrap();
        disk.remove_file("a/m").unwrap();
        disk.remove_dir("a").unwrap();
        disk.create_private_dir("p").unwrap();
        assert_eq!(kind(disk.create_private_dir("p")), ErrorKind::AlreadyExists);
        disk.create_private("p/f", b"1").unwrap();
        let again = disk.create_private("p/f", b"");
        assert_eq!(kind(again), ErrorKind::AlreadyExists);
        assert_eq!(disk.read("p/f", 9).unwrap(), b"1");
        disk.remove_file("p/f").unwrap();
        disk.remove_dir("p").unwrap();
        for path in ["..", "../g", "/g", "./g", "a//g", "c:g", "..\\g"] {
            assert_eq!(kind(disk.read(path, 9)), ErrorKind::InvalidInput, "{path}");
        }
    }

    #[test]
    fn real_and_test_disks_behave_alike() {
        let dir = TempDir::new();
        check(&RealDisk::new(dir.path()));
        check(&TestDisk::new());
        check(&TestDisk::with_push());
    }

    #[test]
    fn without_an_exclusive_rename_nothing_that_is_there_is_replaced() {
        let dir = TempDir::new();
        let disk = RealDisk::new(dir.path());
        disk.create_dir("folder").unwrap();
        for name in ["new", "taken"] {
            disk.create(name, name.as_bytes()).unwrap();
        }
        let unsupported = || Err(ErrorKind::Unsupported.into());
        for to in ["taken", "folder"] {
            let renamed = disk.or_look_first(unsupported(), "new", to);
            assert_eq!(kind(renamed), ErrorKind::AlreadyExists);
        }
        assert_eq!(disk.read("taken", 9).unwrap(), b"taken");
        // Any other answer is the answer.
        let denied = Err(ErrorKind::PermissionDenied.into());
        let renamed = disk.or_look_first(denied, "new", "free");
        assert_eq!(kind(renamed), ErrorKind::PermissionDenied);
        disk.or_look_first(Ok(()), "new", "free").unwrap();
        assert_eq!(disk.read("new", 9).unwrap(), b"new");
        disk.or_look_first(unsupported(), "new", "free").unwrap();
        assert_eq!(disk.read("free", 9).unwrap(), b"new");
        assert_eq!(kind(disk.read("new", 9)), ErrorKind::NotFound);
        // What exFAT and FAT32 answer.
        #[cfg(target_vendor = "apple")]
        assert_eq!(
            io::Error::from(rustix::io::Errno::NOTSUP).kind(),
            ErrorKind::Unsupported
        );
    }

    /// Not the count of the program: what other tests store would be refused.
    /// That one has a test in a program of its own, `tests/failed_flushes.rs`.
    #[test]
    fn count_waits_for_flushes_that_can_still_fail() {
        let flushes = Flushes::new();
        std::thread::scope(|threads| {
            let running = flushes.0.read().unwrap();
            let asked = threads.spawn(|| flushes.failed());
            std::thread::sleep(std::time::Duration::from_millis(50));
            running.fetch_add(1, Ordering::Relaxed);
            drop(running);
            assert_eq!(asked.join().unwrap(), 1);
        });
    }

    /// Every Mac has this second volume of APFS, and `/dev` is a file system
    /// of its own.
    #[cfg(target_os = "macos")]
    #[test]
    fn only_a_file_on_apfs_and_on_the_volume_of_the_root_is_pushed() {
        let dir = TempDir::new();
        fs::write(dir.path().join("f"), b"1").unwrap();
        let file = File::open(dir.path().join("f")).unwrap();
        let is_flushed = |root: &Path, file: &File| {
            let disk = RealDisk::new(root);
            disk.is_flushed_with_root(file).unwrap()
        };
        assert!(is_flushed(dir.path(), &file));
        let volume = Path::new("/System/Volumes/Preboot");
        assert!(is_flushed(volume, &File::open(volume).unwrap()));
        assert!(!is_flushed(volume, &file), "another volume");
        let devices = Path::new("/dev");
        assert!(!is_flushed(devices, &File::open(devices).unwrap()));
        assert!(RealDisk::new(dir.path()).can_push().unwrap());
        assert!(!RealDisk::new(devices).can_push().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn links_are_not_followed() {
        use std::os::unix::fs::symlink;
        let (outside, dir) = (TempDir::new(), TempDir::new());
        fs::write(outside.path().join("f"), b"secret").unwrap();
        symlink(outside.path(), dir.path().join("d")).unwrap();
        symlink(outside.path().join("f"), dir.path().join("f")).unwrap();
        let disk = RealDisk::new(dir.path());
        for path in ["d/f", "f"] {
            assert_eq!(kind(disk.read(path, 9)), ErrorKind::InvalidInput);
            assert_eq!(kind(disk.write_at(path, 0, b"x")), ErrorKind::InvalidInput);
            assert_eq!(kind(disk.remove_file(path)), ErrorKind::InvalidInput);
        }
        assert_eq!(kind(disk.create("d/new", b"")), ErrorKind::InvalidInput);
        assert_eq!(kind(disk.list("d")), ErrorKind::InvalidInput);
        assert_eq!(fs::read(outside.path().join("f")).unwrap(), b"secret");
        let kinds = disk.list("").unwrap();
        assert!(kinds.iter().all(|(_, k)| *k == NodeKind::Other));
    }
}
