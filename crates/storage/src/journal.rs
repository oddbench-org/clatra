//! Changes of signed blocks, written down before they are made.
//!
//! Such a change touches blocks and the header, which cannot be replaced at
//! once. The journal lies on this device outside the synced folder and holds
//! only sealed data, so it can be repeated without keys.

use std::{
    fmt,
    io::{self, ErrorKind},
};

use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};

use crate::{
    disk::{Disk, NodeKind, none_failed_since},
    group::LIST_EXT,
    layout::is_name,
};

const MAGIC: &[u8; 16] = b"clatra-journal-1";
const BLOCK: u8 = 1;
const END: u8 = 2;
const DRAFT_EXT: &str = ".new";
const SEALED_EXT: &str = ".clj";
const LOST_EXT: &str = ".lost";
/// Blocks of the largest file, 1 TiB.
const MAX_BLOCKS: u64 = 1 << 24;
/// More than any sealed block takes.
const MAX_SEALED_LEN: u64 = 1 << 17;
/// Portion for computing the checksum.
const CHUNK: u64 = 1 << 20;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// The header in the storage is not the one to be replaced: a change from
    /// another device has arrived. It was not overwritten.
    Changed,
    /// The change is in the journal, but making it has failed. Do not make it
    /// again: call [`crate::Changes::recover`], which will finish it. If the
    /// power is lost before that, the old version can also stay.
    Pending(io::Error),
    /// Only the first steps were made; the cause is inside. Read the entries
    /// again before going on.
    Partial(Box<Error>),
    /// The new header may or may not be in the storage. Read it before going
    /// on; if it is there, store it again.
    Unclear(io::Error),
    /// The file or its place is being changed by somebody else right now.
    Busy,
    /// An earlier change of this file waits for [`crate::Changes::recover`].
    Unfinished,
    /// A file of this program outside the storage is damaged.
    Damaged,
    /// Signed blocks are not in the storage, probably not synced yet. Writing
    /// now would put zeros in their place on all devices.
    BlocksMissing,
    /// There are blocks after the signed ones, or blocks of a file that should
    /// be new: a version from another device whose header has not arrived, or
    /// the rest of an interrupted write. Nothing was overwritten. When syncing is over and the header is
    /// the same, remove them with [`crate::Store::cut_blocks`].
    ExtraBlocks,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => e.fmt(f),
            Error::Changed => f.write_str("the entry was changed by another device"),
            Error::Pending(e) => write!(f, "the change is only in the journal: {e}"),
            Error::Unclear(e) => write!(f, "the header may not be stored: {e}"),
            Error::Busy => f.write_str("the file is being changed"),
            Error::Unfinished => f.write_str("an earlier change is not finished"),
            Error::Partial(e) => write!(f, "the change was made only in part: {e}"),
            Error::Damaged => f.write_str("a file with local data is damaged"),
            Error::BlocksMissing => f.write_str("a part of the file is not here yet"),
            Error::ExtraBlocks => f.write_str("the file has a part that is not signed"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Error {
        Error::Io(e)
    }
}

/// What to do after the blocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Record {
    pub file_id: [u8; 16],
    pub sealed_len: u32,
    /// Length of all blocks before the change.
    pub signed_len: u64,
    /// Length of all blocks after the change.
    pub blocks_len: u64,
    pub dir_id: [u8; 16],
    pub name: String,
    /// Hash of the header file to be replaced.
    pub replaces: Option<[u8; 32]>,
    pub entry: Vec<u8>,
}

/// A verified journal. Blocks stay on the disk: there can be many.
#[derive(Debug)]
pub(crate) struct Loaded {
    pub record: Record,
    pub blocks: Vec<BlockRef>,
}

#[derive(Debug)]
pub(crate) struct BlockRef {
    pub index: u64,
    offset: u64,
    len: usize,
}

/// A journal being written. It means nothing until it is sealed.
#[derive(Debug)]
pub(crate) struct Draft {
    path: String,
    offset: u64,
    hash: Sha256,
    /// [`Disk::failed_flushes`] before anything was written.
    failed_before: usize,
}

#[derive(Clone, Debug)]
pub(crate) struct Journal<L> {
    pub disk: L,
    pub dir: String,
}

impl<L: Disk> Journal<L> {
    pub fn new(disk: L, dir: String) -> Journal<L> {
        Journal { disk, dir }
    }

    pub fn sealed_path(&self, file_id: &[u8; 16]) -> String {
        format!("{}/{}{SEALED_EXT}", self.dir, HEXLOWER.encode(file_id))
    }

    pub fn random_path(&self, ext: &str) -> io::Result<String> {
        let mut random = [0; 16];
        getrandom::fill(&mut random).map_err(io::Error::other)?;
        Ok(format!("{}/{}{ext}", self.dir, HEXLOWER.encode(&random)))
    }

    pub fn has_sealed(&self, file_id: &[u8; 16]) -> io::Result<bool> {
        match self.disk.len(&self.sealed_path(file_id)) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            result => result.map(|_| true),
        }
    }

    pub fn begin(&self) -> io::Result<Draft> {
        let draft = Draft {
            path: self.random_path(DRAFT_EXT)?,
            offset: MAGIC.len() as u64,
            hash: Sha256::new_with_prefix(MAGIC),
            failed_before: self.disk.failed_flushes(),
        };
        if let Err(e) = self.disk.create(&draft.path, MAGIC) {
            self.discard(&draft);
            return Err(e);
        }
        Ok(draft)
    }

    pub fn add_block(&self, draft: &mut Draft, index: u64, sealed: &[u8]) -> io::Result<()> {
        let len = u32::try_from(sealed.len()).map_err(|_| ErrorKind::InvalidInput)?;
        let mut bytes = vec![BLOCK];
        bytes.extend(index.to_be_bytes());
        bytes.extend(len.to_be_bytes());
        bytes.extend(sealed);
        self.append(draft, &bytes)
    }

    fn append(&self, draft: &mut Draft, bytes: &[u8]) -> io::Result<()> {
        self.disk.write_at(&draft.path, draft.offset, bytes)?;
        draft.offset += bytes.len() as u64;
        draft.hash.update(bytes);
        Ok(())
    }

    /// Makes the journal valid. From now on the change will be made.
    pub fn seal(&self, mut draft: Draft, record: &Record) -> Result<(), Error> {
        if let Err(e) = self.complete(&mut draft, record) {
            self.discard(&draft);
            return Err(Error::Io(e));
        }
        self.flush_names().map_err(Error::Pending)
    }

    fn complete(&self, draft: &mut Draft, record: &Record) -> io::Result<()> {
        let mut bytes = vec![END];
        record.write(&mut bytes);
        self.append(draft, &bytes)?;
        let hash = draft.hash.clone().finalize();
        self.append(draft, &hash)?;
        self.disk.sync(&draft.path)?;
        // Signed blocks will be overwritten because it is there.
        none_failed_since(&self.disk, draft.failed_before)?;
        let sealed = self.sealed_path(&record.file_id);
        self.disk.rename(&draft.path, &sealed)
    }

    /// A journal that was renamed just before the program stopped may not be
    /// on the disk yet. Do this before changing anything because of it.
    pub fn flush_names(&self) -> io::Result<()> {
        self.disk.sync_dir(&self.dir)
    }

    /// Removes an unfinished draft. Failing does no harm, see
    /// [`Journal::sealed`].
    pub fn discard(&self, draft: &Draft) {
        let _ = self.disk.remove_file(&draft.path);
    }

    /// Removes what needs no work and returns the files with sealed journals.
    pub fn sealed(&self) -> io::Result<Vec<[u8; 16]>> {
        let mut found = Vec::new();
        for (name, kind) in self.disk.list(&self.dir)? {
            if kind != NodeKind::File {
                continue;
            }
            if name.ends_with(DRAFT_EXT) {
                self.remove_file(&format!("{}/{name}", self.dir))?;
            } else if let Some(id) = name.strip_suffix(SEALED_EXT) {
                let id = HEXLOWER.decode(id.as_bytes()).ok();
                let Some(id) = id.and_then(|id| id.try_into().ok()) else {
                    continue;
                };
                // Emptied after the change was made.
                if self.disk.len(&self.sealed_path(&id))? == 0 {
                    self.remove(&id);
                } else {
                    found.push(id);
                }
            }
        }
        found.sort();
        Ok(found)
    }

    /// Whether something waits to be finished: a sealed journal, or the list
    /// of a group. One that is empty was done.
    pub fn has_work(&self) -> io::Result<bool> {
        for (name, kind) in self.disk.list(&self.dir)? {
            let is_work = name.ends_with(SEALED_EXT) || name.ends_with(LIST_EXT);
            let path = format!("{}/{name}", self.dir);
            if kind == NodeKind::File && is_work && self.disk.len(&path)? > 0 {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Paths of the journals set aside.
    pub fn kept(&self) -> io::Result<Vec<String>> {
        let names = self.disk.list(&self.dir)?.into_iter();
        let kept = names.filter(|(n, k)| *k == NodeKind::File && n.ends_with(LOST_EXT));
        let mut paths: Vec<_> = kept.map(|(n, _)| format!("{}/{n}", self.dir)).collect();
        paths.sort();
        Ok(paths)
    }

    pub fn load(&self, path: &str) -> Result<Loaded, Error> {
        let len = self.disk.len(path)?;
        let hashed = len.checked_sub(32).ok_or(Error::Damaged)?;
        let mut hash = Sha256::new();
        let mut offset = 0;
        while offset < hashed {
            let part = CHUNK.min(hashed - offset);
            hash.update(self.disk.read_at(path, offset, part as usize)?);
            offset += part;
        }
        if self.disk.read_at(path, hashed, 32)? != *hash.finalize() {
            return Err(Error::Damaged);
        }

        let damaged = |e: io::Error| match e.kind() {
            ErrorKind::UnexpectedEof => Error::Damaged,
            _ => Error::Io(e),
        };
        let read = |offset, len| self.disk.read_at(path, offset, len).map_err(damaged);
        if read(0, MAGIC.len())? != MAGIC {
            return Err(Error::Damaged);
        }
        let mut offset = MAGIC.len() as u64;
        let mut blocks = Vec::new();
        loop {
            let tag = read(offset, 1)?[0];
            offset += 1;
            if tag == END {
                break;
            }
            let head = read(offset, 12)?;
            let mut head = Reader(&head);
            let (index, len) = (u64::from_be_bytes(head.array()?), head.u32()?);
            offset += 12;
            if tag != BLOCK || offset + u64::from(len) > hashed {
                return Err(Error::Damaged);
            }
            blocks.push(BlockRef {
                index,
                offset,
                len: len as usize,
            });
            offset += u64::from(len);
        }
        let len = hashed.checked_sub(offset).ok_or(Error::Damaged)?;
        let record = Record::read(&read(offset, len as usize)?)?;
        check_blocks(&record, &blocks)?;
        Ok(Loaded { record, blocks })
    }

    pub fn read_block(&self, path: &str, block: &BlockRef) -> io::Result<Vec<u8>> {
        self.disk.read_at(path, block.offset, block.len)
    }

    /// Call after the change was made. The journal is emptied first: if only
    /// its name came back after a power loss, the change would be made again,
    /// even if the file was deleted meanwhile.
    ///
    /// The change is made, so a failure is not an error. What is left stops
    /// further changes of the file until `recover`.
    pub fn remove(&self, file_id: &[u8; 16]) {
        let path = self.sealed_path(file_id);
        let _ = self.disk.set_len(&path, 0).and_then(|()| {
            self.disk.sync(&path)?;
            self.disk.remove_file(&path)?;
            self.flush_names()
        });
    }

    /// Keeps a journal that must not be used, and returns its new path.
    pub fn set_aside(&self, file_id: &[u8; 16]) -> io::Result<String> {
        let path = self.random_path(LOST_EXT)?;
        self.disk.rename(&self.sealed_path(file_id), &path)?;
        // If the old name comes back, it is set aside again.
        let _ = self.flush_names();
        Ok(path)
    }

    fn remove_file(&self, path: &str) -> io::Result<()> {
        match self.disk.remove_file(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
}

/// A journal is also parsed after a fault of this program, so it must not lead
/// to a write outside the new version.
fn check_blocks(record: &Record, blocks: &[BlockRef]) -> Result<(), Error> {
    let is_ascending = blocks.windows(2).all(|w| w[0].index < w[1].index);
    let sealed_len = u64::from(record.sealed_len);
    let fits = |b: &BlockRef| {
        let end = b
            .index
            .checked_mul(sealed_len)
            .and_then(|s| s.checked_add(b.len as u64));
        b.len as u64 <= sealed_len && end.is_some_and(|end| end <= record.blocks_len)
    };
    let is_too_long =
        sealed_len > MAX_SEALED_LEN || record.blocks_len.div_ceil(sealed_len.max(1)) > MAX_BLOCKS;
    if is_too_long || !is_ascending || !blocks.iter().all(fits) || !is_name(&record.name) {
        return Err(Error::Damaged);
    }
    Ok(())
}

impl Record {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend(self.file_id);
        out.extend(self.sealed_len.to_be_bytes());
        out.extend(self.signed_len.to_be_bytes());
        out.extend(self.blocks_len.to_be_bytes());
        out.extend(self.dir_id);
        out.extend((self.name.len() as u32).to_be_bytes());
        out.extend(self.name.as_bytes());
        out.push(self.replaces.is_some().into());
        out.extend(self.replaces.unwrap_or_default());
        out.extend(&self.entry);
    }

    fn read(bytes: &[u8]) -> Result<Record, Error> {
        let mut r = Reader(bytes);
        let file_id = r.array()?;
        let sealed_len = r.u32()?;
        let signed_len = u64::from_be_bytes(r.array()?);
        let blocks_len = u64::from_be_bytes(r.array()?);
        let dir_id = r.array()?;
        let len = r.u32()?;
        let name = String::from_utf8(r.take(len as usize)?.to_vec());
        let [has_old] = r.array()?;
        let old = r.array()?;
        if has_old > 1 {
            return Err(Error::Damaged);
        }
        Ok(Record {
            file_id,
            sealed_len,
            signed_len,
            blocks_len,
            dir_id,
            name: name.map_err(|_| Error::Damaged)?,
            replaces: (has_old == 1).then_some(old),
            entry: r.0.to_vec(),
        })
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let (taken, rest) = self.0.split_at_checked(len).ok_or(Error::Damaged)?;
        self.0 = rest;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let taken = self.take(N)?;
        Ok(taken.try_into().expect("the length was asked for"))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.array()?))
    }
}
