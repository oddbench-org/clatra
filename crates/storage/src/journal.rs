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

use crate::disk::{Disk, NodeKind};

const MAGIC: &[u8; 16] = b"clatra-journal-1";
const BLOCK: u8 = 1;
const END: u8 = 2;
const DRAFT_EXT: &str = ".new";
const SEALED_EXT: &str = ".clj";
const LOST_EXT: &str = ".lost";
/// Portion for computing the checksum.
const CHUNK: u64 = 1 << 20;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// The header in the storage is not the one to be replaced: a change from
    /// another device has arrived. It was not overwritten.
    Changed,
    /// The change is in the journal, but making it has failed. It will be made
    /// by [`crate::Changes::recover`], so do not make it again.
    Pending(io::Error),
    /// The new header may or may not be in the storage. Read it before going
    /// on; if it is there, store it again.
    Unclear(io::Error),
    /// An earlier change of this file waits for [`crate::Changes::recover`].
    Unfinished,
    /// The journal of a change is damaged.
    Damaged,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => e.fmt(f),
            Error::Changed => f.write_str("the entry was changed by another device"),
            Error::Pending(e) => write!(f, "the change is only in the journal: {e}"),
            Error::Unclear(e) => write!(f, "the header may not be stored: {e}"),
            Error::Unfinished => f.write_str("an earlier change is not finished"),
            Error::Damaged => f.write_str("the journal is damaged"),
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
    file_id: [u8; 16],
    offset: u64,
    hash: Sha256,
}

#[derive(Clone, Debug)]
pub(crate) struct Journal<L> {
    disk: L,
    dir: String,
}

impl<L: Disk> Journal<L> {
    pub fn new(disk: L, dir: String) -> Journal<L> {
        Journal { disk, dir }
    }

    fn path(&self, file_id: &[u8; 16], ext: &str) -> String {
        format!("{}/{}{ext}", self.dir, HEXLOWER.encode(file_id))
    }

    pub fn has_sealed(&self, file_id: &[u8; 16]) -> io::Result<bool> {
        match self.disk.len(&self.path(file_id, SEALED_EXT)) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            result => result.map(|_| true),
        }
    }

    pub fn begin(&self, file_id: [u8; 16]) -> io::Result<Draft> {
        let path = self.path(&file_id, DRAFT_EXT);
        self.remove_file(&path)?;
        if let Err(e) = self.disk.create(&path, MAGIC) {
            let _ = self.remove_file(&path);
            return Err(e);
        }
        Ok(Draft {
            file_id,
            offset: MAGIC.len() as u64,
            hash: Sha256::new_with_prefix(MAGIC),
        })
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
        let path = self.path(&draft.file_id, DRAFT_EXT);
        self.disk.write_at(&path, draft.offset, bytes)?;
        draft.offset += bytes.len() as u64;
        draft.hash.update(bytes);
        Ok(())
    }

    /// Makes the journal valid. From now on the change will be made.
    pub fn seal(&self, mut draft: Draft, record: &Record) -> Result<(), Error> {
        let mut bytes = vec![END];
        record.write(&mut bytes);
        self.append(&mut draft, &bytes)?;
        let hash = draft.hash.clone().finalize();
        self.append(&mut draft, &hash)?;
        let path = self.path(&draft.file_id, DRAFT_EXT);
        self.disk.sync(&path)?;
        let sealed = self.path(&draft.file_id, SEALED_EXT);
        self.disk.rename(&path, &sealed)?;
        self.flush_names().map_err(Error::Pending)
    }

    /// A journal that was renamed just before the program stopped may not be
    /// on the disk yet. Do this before changing anything because of it.
    pub fn flush_names(&self) -> io::Result<()> {
        self.disk.sync_dir(&self.dir)
    }

    /// Removes an unfinished draft.
    pub fn discard(&self, file_id: &[u8; 16]) -> io::Result<()> {
        self.remove_file(&self.path(file_id, DRAFT_EXT))
    }

    /// Removes drafts and returns the files with sealed journals.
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
                found.extend(id.and_then(|id| <[u8; 16]>::try_from(id).ok()));
            }
        }
        found.sort();
        Ok(found)
    }

    pub fn load(&self, file_id: &[u8; 16]) -> Result<Loaded, Error> {
        let path = self.path(file_id, SEALED_EXT);
        let len = self.disk.len(&path)?;
        let hashed = len.checked_sub(32).ok_or(Error::Damaged)?;
        let mut hash = Sha256::new();
        let mut offset = 0;
        while offset < hashed {
            let part = CHUNK.min(hashed - offset);
            hash.update(self.disk.read_at(&path, offset, part as usize)?);
            offset += part;
        }
        if self.disk.read_at(&path, hashed, 32)? != *hash.finalize() {
            return Err(Error::Damaged);
        }

        let damaged = |e: io::Error| match e.kind() {
            ErrorKind::UnexpectedEof => Error::Damaged,
            _ => Error::Io(e),
        };
        let read = |offset, len| self.disk.read_at(&path, offset, len).map_err(damaged);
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
        if record.file_id != *file_id {
            return Err(Error::Damaged);
        }
        Ok(Loaded { record, blocks })
    }

    pub fn read_block(&self, file_id: &[u8; 16], block: &BlockRef) -> io::Result<Vec<u8>> {
        let path = self.path(file_id, SEALED_EXT);
        self.disk.read_at(&path, block.offset, block.len)
    }

    pub fn remove(&self, file_id: &[u8; 16]) -> io::Result<()> {
        self.remove_file(&self.path(file_id, SEALED_EXT))?;
        // The change is made. If the name comes back after a power loss, the
        // change is either repeated or, after a later one, set aside.
        let _ = self.flush_names();
        Ok(())
    }

    /// Keeps a journal that must not be used, and returns its new path.
    pub fn set_aside(&self, file_id: &[u8; 16]) -> io::Result<String> {
        let mut random = [0; 8];
        getrandom::fill(&mut random).map_err(io::Error::other)?;
        let ext = format!("-{}{LOST_EXT}", HEXLOWER.encode(&random));
        let path = self.path(file_id, &ext);
        self.disk.rename(&self.path(file_id, SEALED_EXT), &path)?;
        self.flush_names()?;
        Ok(path)
    }

    fn remove_file(&self, path: &str) -> io::Result<()> {
        match self.disk.remove_file(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
}

impl Record {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend(self.file_id);
        out.extend(self.sealed_len.to_be_bytes());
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
        let blocks_len = u64::from_be_bytes(r.array()?);
        let dir_id = r.array()?;
        let len = r.u32()?;
        let name = String::from_utf8(r.take(len as usize)?.to_vec());
        let [has_old] = r.array()?;
        let old = r.array()?;
        Ok(Record {
            file_id,
            sealed_len,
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
