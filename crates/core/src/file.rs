//! Content of an open file, without I/O.
//!
//! Sealed blocks come from a `fetch` function and leave through a `sink`
//! function, so the caller decides where they are stored.

use std::{collections::BTreeMap, ops::Range};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    access::{Access, Writer, check_root, root_of, verify_file},
    aead::sealed_len,
    blocks::{BLOCK_SIZE, open_block, seal_block},
    change::{place_of, sign},
    entry::{EntryFile, EntryKind, EntryMeta, check_size, open_meta, padded_len, seal_meta},
    header::{FileHeader, leaf_hash, unwrap_file_key, wrap_file_key},
    tree::Tree,
    types::{FormatError, Secret, fill_random},
};

/// Longest file. The header holds 32 bytes for every block, which makes half a
/// gigabyte at this size.
pub const MAX_FILE_SIZE: u64 = 1 << 40;

const BLOCK: u64 = BLOCK_SIZE as u64;

/// An open file: the last signed version and the changes since.
pub struct File {
    file_id: [u8; 16],
    padding: bool,
    key: Secret<32>,
    /// The root that wraps the file key: its name, and the key it gives, which
    /// is `None` before the first commit. The name alone is not taken for the
    /// key.
    root: [u8; 32],
    root_key: Option<Secret<32>>,
    /// Where the last signed version lies; only a rename puts a file elsewhere.
    place: Option<([u8; 16], [u8; 32])>,
    version: u64,
    /// Highest version ever given out. A prepared version that was not stored
    /// may still have reached another device, so its number is not used again.
    used_version: u64,
    signed: Signed,
    size: u64,
    /// Bytes of the signed content still in place. What was beyond, if the
    /// file grew again, reads as zeros.
    kept: u64,
    /// Changed blocks, each of full size.
    dirty: BTreeMap<u64, Zeroizing<Vec<u8>>>,
}

/// The version the last signature covers.
struct Signed {
    tree: Tree,
    size: u64,
    plain_len: u64,
}

/// How a commit changes the stored blocks, and in which order to store things
/// so that a crash loses nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteMode {
    /// Blocks are only added at the end, or only metadata changes. Store the
    /// blocks, then the header.
    Append,
    /// Blocks are only cut off at the end. Store the header, then cut.
    Cut,
    /// Blocks covered by the last signature change. The new blocks and the
    /// header have to go through a journal.
    Overwrite,
    /// The file gets a new key and every block is written again. Also through
    /// a journal.
    Replace,
}

/// Where and by whom a file is written.
pub struct Target<'a> {
    pub access: &'a dyn Access,
    pub writer: Writer<'a>,
    pub dir_id: [u8; 16],
    /// Full encrypted name.
    pub enc_name: &'a str,
    pub mtime_ms: i64,
    /// Latest version used at this place or for this file, see
    /// [`crate::memory::EntryMemory::used_version`]. The new one will be
    /// higher; reserve it before storing the header.
    pub version_at_place: u64,
}

impl Target<'_> {
    pub(crate) fn place(&self) -> ([u8; 16], [u8; 32]) {
        (self.dir_id, Sha256::digest(self.enc_name).into())
    }
}

/// A signed new version that is not in force yet. After storing the header
/// file call [`Prepared::confirm`]. Dropping it instead leaves the changes in
/// the file, to be committed again.
#[must_use]
pub struct Prepared<'a> {
    file: &'a mut File,
    entry: EntryFile,
    new_key: Option<Secret<32>>,
    root_key: Secret<32>,
    signed: Signed,
}

impl Prepared<'_> {
    pub fn entry(&self) -> &EntryFile {
        &self.entry
    }

    /// The header file is stored: the new version is in force.
    pub fn confirm(self) -> EntryFile {
        let file = self.file;
        if let Some(key) = self.new_key {
            file.key = key;
        }
        file.root = self.entry.header.root;
        file.root_key = Some(self.root_key);
        file.place = Some(place_of(&self.entry.header));
        file.version = self.entry.header.version;
        file.kept = self.signed.size;
        file.signed = self.signed;
        file.dirty.clear();
        self.entry
    }
}

impl File {
    /// A new empty file, which does not exist until the first commit. If that
    /// is under another root than the one of `writer`, it also gets another key.
    pub fn create(access: &dyn Access, writer: &Writer<'_>) -> Result<File, FormatError> {
        let mut file_id = [0; 16];
        fill_random(&mut file_id);
        Ok(File {
            file_id,
            padding: access.padding(),
            key: Secret::random(),
            root: writer.root().change,
            root_key: None,
            place: None,
            version: 0,
            used_version: 0,
            signed: Signed {
                tree: Tree::new(Vec::new()),
                size: 0,
                plain_len: 0,
            },
            size: 0,
            kept: 0,
            dirty: BTreeMap::new(),
        })
    }

    /// Checks the signature again, but not the place of the entry: use
    /// [`crate::entry::open_entry`] for that.
    pub fn open(access: &dyn Access, entry: &EntryFile) -> Result<File, FormatError> {
        let h = &entry.header;
        verify_file(access, h, &entry.signature)?;
        let root = root_of(access, h)?;
        let key = unwrap_file_key(root, &h.file_id, &h.wrapped_file_key)?;
        let meta = open_meta(&key, &h.file_id, h.kind, &h.meta_enc)?;
        let EntryMeta::File { size, .. } = meta else {
            return Err(FormatError::Malformed);
        };
        check_size(size, h.plain_len)?;
        let tree = Tree::new(entry.leaves.clone());
        if size > MAX_FILE_SIZE {
            return Err(FormatError::TooLarge);
        }
        if tree.root() != h.merkle_root {
            return Err(FormatError::AuthFailed);
        }
        if tree.leaves().len() as u64 != h.plain_len.div_ceil(BLOCK) {
            return Err(FormatError::Truncated);
        }
        Ok(File {
            file_id: h.file_id,
            padding: access.padding(),
            key,
            root: root.change,
            root_key: Some(copy(&root.file_wrap)),
            place: Some(place_of(h)),
            version: h.version,
            used_version: h.version,
            signed: Signed {
                tree,
                size,
                plain_len: h.plain_len,
            },
            size,
            kept: size,
            dirty: BTreeMap::new(),
        })
    }

    pub fn file_id(&self) -> &[u8; 16] {
        &self.file_id
    }

    /// Version of the last commit, 0 before the first.
    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    /// Memory held by changes; a commit frees it.
    pub fn dirty_bytes(&self) -> usize {
        self.dirty.len() * BLOCK_SIZE
    }

    /// Reads up to `len` bytes, fewer at the end of the file. `fetch` returns
    /// the stored block with the given index.
    pub fn read<E: From<FormatError>>(
        &self,
        offset: u64,
        len: usize,
        mut fetch: impl FnMut(u64) -> Result<Vec<u8>, E>,
    ) -> Result<Vec<u8>, E> {
        let end = offset.saturating_add(len as u64).min(self.size);
        let mut out = Vec::new();
        for (index, range) in block_ranges(offset, end) {
            match self.dirty.get(&index) {
                Some(block) => out.extend_from_slice(&block[range]),
                None => out.extend_from_slice(&self.load(index, &mut fetch)?[range]),
            }
        }
        Ok(out)
    }

    /// Writes at `offset`, filling a gap after the end with zeros. Changes
    /// nothing on error.
    pub fn write<E: From<FormatError>>(
        &mut self,
        offset: u64,
        data: &[u8],
        mut fetch: impl FnMut(u64) -> Result<Vec<u8>, E>,
    ) -> Result<(), E> {
        if data.is_empty() {
            return Ok(());
        }
        let end = offset.checked_add(data.len() as u64);
        let end = end
            .filter(|end| *end <= MAX_FILE_SIZE)
            .ok_or(FormatError::TooLarge)?;
        // Only the first and the last block can be written in part.
        let mut partial = BTreeMap::new();
        for index in [offset / BLOCK, (end - 1) / BLOCK] {
            let whole = offset <= index * BLOCK && (index + 1) * BLOCK <= end;
            if !whole && !self.dirty.contains_key(&index) && !partial.contains_key(&index) {
                partial.insert(index, self.load(index, &mut fetch)?);
            }
        }
        self.dirty.append(&mut partial);
        let mut rest = data;
        for (index, range) in block_ranges(offset, end) {
            let (part, after) = rest.split_at(range.len());
            let block = self.dirty.entry(index);
            block.or_insert_with(|| Zeroizing::new(vec![0; BLOCK_SIZE]))[range]
                .copy_from_slice(part);
            rest = after;
        }
        self.size = self.size.max(end);
        Ok(())
    }

    /// Cuts the file or extends it with zeros.
    pub fn resize(&mut self, size: u64) -> Result<(), FormatError> {
        if size > MAX_FILE_SIZE {
            return Err(FormatError::TooLarge);
        }
        if size < self.size {
            self.kept = self.kept.min(size);
            self.dirty.split_off(&size.div_ceil(BLOCK));
            if let Some(block) = self.dirty.get_mut(&(size / BLOCK)) {
                block[(size % BLOCK) as usize..].fill(0);
            }
        }
        self.size = size;
        Ok(())
    }

    /// What the next commit will do to the stored blocks.
    pub fn write_mode(&self, target: &Target<'_>) -> WriteMode {
        let current = self.root_key.as_ref();
        let root = target.writer.root();
        let other_key = current.is_some_and(|key| !root.wraps_with(key));
        let plain_len = self.next_plain_len().unwrap_or(0);
        // A former member may know the key under another root.
        if root.change != self.root || other_key {
            WriteMode::Replace
        } else if self.changed_blocks() > 0 {
            WriteMode::Overwrite
        } else if plain_len < self.signed.plain_len {
            WriteMode::Cut
        } else {
            WriteMode::Append
        }
    }

    /// Bytes of content the next commit has to store in this mode.
    /// A file can grow a lot without writing, so check this against the free
    /// space and a sensible limit first.
    pub fn pending_bytes(&self, mode: WriteMode) -> u64 {
        if mode == WriteMode::Replace {
            return self.next_plain_len().unwrap_or(u64::MAX);
        }
        let blocks = self.next_plain_len().unwrap_or(0).div_ceil(BLOCK);
        let added = blocks.saturating_sub(self.signed.tree.leaves().len() as u64);
        self.changed_blocks()
            .saturating_add(added)
            .saturating_mul(BLOCK)
    }

    /// Number of signed blocks to change.
    fn changed_blocks(&self) -> u64 {
        let plain_len = self.next_plain_len().unwrap_or(0);
        let signed_blocks = self.signed.tree.leaves().len() as u64;
        (0..plain_len.div_ceil(BLOCK).min(signed_blocks))
            .filter(|i| self.is_changed(*i, plain_len))
            .count() as u64
    }

    /// Signs the current content. `sink` receives every block to be stored, in
    /// order.
    ///
    /// `mode` is what [`File::write_mode`] returned and the caller prepared
    /// for; if it is no longer right, the result is `WriteModeChanged` and
    /// nothing was sent to `sink`. After any error the changes are still here
    /// and can be committed again.
    pub fn commit<E: From<FormatError>>(
        &mut self,
        target: &Target<'_>,
        mode: WriteMode,
        mut fetch: impl FnMut(u64) -> Result<Vec<u8>, E>,
        mut sink: impl FnMut(u64, &[u8]) -> Result<(), E>,
    ) -> Result<Prepared<'_>, E> {
        let Target { access, writer, .. } = target;
        // Whoever gives no answer about the root this file has by now is older
        // than the file. One that was never signed has none yet.
        if self.root_key.is_some() && access.root(&self.root).is_none() {
            return Err(FormatError::OlderConfig.into());
        }
        check_root(*access, writer)?;
        let root = writer.root();
        if self.place.is_some_and(|place| place != target.place()) {
            return Err(FormatError::Malformed.into());
        }
        if self.write_mode(target) != mode {
            return Err(FormatError::WriteModeChanged.into());
        }
        let plain_len = self.next_plain_len().ok_or(FormatError::TooLarge)?;
        let version = self.used_version.max(target.version_at_place);
        let version = version.checked_add(1).ok_or(FormatError::Malformed)?;
        let new_key = (mode == WriteMode::Replace).then(Secret::random);
        let mut tree = self.signed.tree.clone();
        for index in 0..plain_len.div_ceil(BLOCK) {
            if new_key.is_none() && !self.is_changed(index, plain_len) {
                continue;
            }
            let loaded;
            let block = match self.dirty.get(&index) {
                Some(block) => block,
                None => {
                    loaded = self.load(index, &mut fetch)?;
                    &loaded
                }
            };
            let len = (plain_len - index * BLOCK).min(BLOCK) as usize;
            let key = new_key.as_ref().unwrap_or(&self.key);
            let sealed = seal_block(key, &self.file_id, index, &block[..len]);
            tree.set(index, leaf_hash(&sealed));
            sink(index, &sealed)?;
        }
        tree.truncate(plain_len.div_ceil(BLOCK));

        let key = new_key.as_ref().unwrap_or(&self.key);
        let meta = EntryMeta::File {
            size: self.size,
            mtime_ms: target.mtime_ms,
        };
        let header = FileHeader {
            kind: EntryKind::File,
            root: root.change,
            file_id: self.file_id,
            parent_dir_id: target.dir_id,
            enc_name_hash: Sha256::digest(target.enc_name).into(),
            version,
            plain_len,
            meta_enc: seal_meta(key, &self.file_id, &meta)?,
            wrapped_file_key: wrap_file_key(writer, &self.file_id, key),
            merkle_root: tree.root(),
            signer: writer.signer().id(),
        };
        let entry = sign(target, header, tree.leaves().to_vec());
        self.used_version = version;
        let signed = Signed {
            tree,
            size: self.size,
            plain_len,
        };
        Ok(Prepared {
            file: self,
            entry,
            new_key,
            root_key: copy(&root.file_wrap),
            signed,
        })
    }

    fn next_plain_len(&self) -> Option<u64> {
        if self.padding {
            padded_len(self.size)
        } else {
            Some(self.size)
        }
    }

    /// Whether the stored block cannot stay as it is in a content stream of
    /// `plain_len` bytes.
    fn is_changed(&self, index: u64, plain_len: u64) -> bool {
        let start = index * BLOCK;
        let len_in = |total: u64| total.saturating_sub(start).min(BLOCK);
        // Signed bytes that were cut off, also if the file grew again since.
        let stale = self.kept..self.size.max(self.signed.size);
        self.dirty.contains_key(&index)
            || len_in(plain_len) != len_in(self.signed.plain_len)
            || (stale.start < stale.end && stale.start < start + BLOCK && start < stale.end)
    }

    /// Current content of a block without changes, always of full size.
    fn load<E: From<FormatError>>(
        &self,
        index: u64,
        fetch: &mut impl FnMut(u64) -> Result<Vec<u8>, E>,
    ) -> Result<Zeroizing<Vec<u8>>, E> {
        let start = index * BLOCK;
        if start >= self.kept {
            return Ok(Zeroizing::new(vec![0; BLOCK_SIZE]));
        }
        let sealed = fetch(index)?;
        let leaf = self.signed.tree.leaves()[index as usize];
        let len = (self.signed.plain_len - start).min(BLOCK) as usize;
        if sealed.len() != sealed_len(len) || leaf_hash(&sealed) != leaf {
            return Err(FormatError::AuthFailed.into());
        }
        let mut block = Zeroizing::new(open_block(&self.key, &self.file_id, index, &sealed)?);
        block.truncate((self.kept - start).min(BLOCK) as usize);
        block.resize(BLOCK_SIZE, 0);
        Ok(block)
    }
}

fn copy(key: &Secret<32>) -> Secret<32> {
    Secret::from_bytes(*key.expose())
}

/// Blocks covering `start..end`, each with the covered part of it.
fn block_ranges(start: u64, end: u64) -> impl Iterator<Item = (u64, Range<usize>)> {
    (start / BLOCK..end.div_ceil(BLOCK))
        .take_while(move |_| start < end)
        .map(move |index| {
            let base = index * BLOCK;
            let from = start.max(base) - base;
            let to = end.min(base + BLOCK) - base;
            (index, from as usize..to as usize)
        })
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, collections::BTreeMap};

    use proptest::prelude::*;

    use super::*;
    use crate::{
        access::{
            RootKeys,
            testing::{TestAccess, root_name},
        },
        entry::open_entry,
        identity::Identity,
        names::encrypt_name,
    };

    const BLOCK: u64 = BLOCK_SIZE as u64;

    /// Storage with one file: what would be on disk.
    struct Disk {
        me: Identity,
        access: TestAccess,
        blocks: BTreeMap<u64, Vec<u8>>,
        entry: Option<EntryFile>,
        fetched: Cell<u32>,
    }

    impl Disk {
        fn new(padding: bool) -> Disk {
            let me = Identity::generate();
            Disk {
                access: TestAccess::new(&me, padding),
                me,
                blocks: BTreeMap::new(),
                entry: None,
                fetched: Cell::new(0),
            }
        }

        fn create(&self) -> File {
            File::create(&self.access, &self.writer()).unwrap()
        }

        fn writer(&self) -> Writer<'_> {
            Writer::new(&self.me, self.access.current_root())
        }

        fn fetch(&self) -> impl FnMut(u64) -> Result<Vec<u8>, FormatError> {
            |i| {
                self.fetched.set(self.fetched.get() + 1);
                self.blocks.get(&i).cloned().ok_or(FormatError::Truncated)
            }
        }

        fn enc(&self) -> String {
            encrypt_name(self.access.name_key(), self.access.storage_id(), "name").unwrap()
        }

        fn mode(&self, file: &File) -> WriteMode {
            file.write_mode(&self.target(&self.enc()))
        }

        fn target<'a>(&'a self, enc_name: &'a str) -> Target<'a> {
            Target {
                access: &self.access,
                writer: self.writer(),
                dir_id: *self.access.storage_id(),
                enc_name,
                mtime_ms: 5,
                version_at_place: 0,
            }
        }

        fn commit(&mut self, file: &mut File) -> Vec<u64> {
            self.commit_or_lose(file, false)
        }

        /// With `lose`, new blocks were stored but the header was not.
        fn commit_or_lose(&mut self, file: &mut File, lose: bool) -> Vec<u64> {
            let enc = self.enc();
            let mode = self.mode(file);
            let mut written = Vec::new();
            let target = self.target(&enc);
            let prepared = file
                .commit(&target, mode, self.fetch(), |i, sealed| {
                    written.push((i, sealed.to_vec()));
                    Ok::<_, FormatError>(())
                })
                .unwrap();
            let indexes = written.iter().map(|(i, _)| *i).collect();
            if lose {
                drop(prepared);
                // A journal would not have been applied.
                if mode == WriteMode::Append {
                    self.blocks.extend(written);
                }
                return indexes;
            }
            let entry = prepared.confirm();
            self.blocks.extend(written);
            self.blocks.retain(|i, _| *i < entry.leaves.len() as u64);
            self.entry = Some(entry);
            indexes
        }

        /// Opens the way a reader with nothing but the stored bytes would.
        fn open(&self) -> File {
            let bytes = self.entry.as_ref().unwrap().encode();
            let dir = *self.access.storage_id();
            let (entry, _, meta) = open_entry(&self.access, &dir, &self.enc(), &bytes).unwrap();
            for (i, leaf) in entry.leaves.iter().enumerate() {
                let sealed = &self.blocks[&(i as u64)];
                assert_eq!(leaf_hash(sealed), *leaf);
                let len = entry.header.block_len(i as u64).unwrap() as usize;
                assert_eq!(sealed.len(), sealed_len(len));
            }
            let file = File::open(&self.access, &entry).unwrap();
            assert!(matches!(meta, EntryMeta::File { size, .. } if size == file.size()));
            file
        }

        fn read_all(&self, file: &File) -> Vec<u8> {
            file.read(0, usize::MAX, self.fetch()).unwrap()
        }
    }

    fn disk_with(data: &[u8], padding: bool) -> (Disk, File) {
        let mut disk = Disk::new(padding);
        let mut file = disk.create();
        file.write(0, data, disk.fetch()).unwrap();
        disk.commit(&mut file);
        (disk, file)
    }

    /// Else the header at the old place would stay beside the new one.
    #[test]
    fn stored_file_is_committed_only_where_it_is() {
        let (disk, mut file) = disk_with(b"content", false);
        let enc = disk.enc();
        for file in [&mut file, &mut disk.open()] {
            file.write(0, b"C", disk.fetch()).unwrap();
            let elsewhere = Target {
                dir_id: [9; 16],
                ..disk.target(&enc)
            };
            for target in [elsewhere, disk.target("other")] {
                let mode = file.write_mode(&target);
                let nothing = |_, _: &[u8]| -> Result<(), FormatError> { panic!("written") };
                let result = file.commit(&target, mode, disk.fetch(), nothing);
                assert_eq!(result.err(), Some(FormatError::Malformed));
            }
            let mode = disk.mode(file);
            let target = disk.target(&enc);
            assert!(
                file.commit(&target, mode, disk.fetch(), |_, _| Ok(()))
                    .is_ok()
            );
        }
    }

    #[derive(Clone, Debug)]
    enum Step {
        Write(u64, usize, u8),
        Resize(u64),
        Commit,
        LoseHeader,
        Reopen,
    }

    fn step() -> impl Strategy<Value = Step> {
        let near = prop_oneof![
            0..4 * BLOCK,
            (0u64..5, 0u64..3).prop_map(|(b, d)| (b * BLOCK + d).saturating_sub(1)),
        ];
        prop_oneof![
            3 => (near.clone(), 0usize..2 * BLOCK_SIZE, 1u8..).prop_map(|(o, l, b)| Step::Write(o, l, b)),
            2 => near.prop_map(Step::Resize),
            1 => Just(Step::Commit),
            1 => Just(Step::LoseHeader),
            1 => Just(Step::Reopen),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]
        #[test]
        fn behaves_like_a_byte_vector(
            padding in any::<bool>(),
            steps in prop::collection::vec(step(), 1..14),
        ) {
            let mut disk = Disk::new(padding);
            let mut file = disk.create();
            let mut model = Vec::new();
            for step in steps {
                match step {
                    Step::Write(offset, len, byte) => {
                        file.write(offset, &vec![byte; len], disk.fetch()).unwrap();
                        let end = offset as usize + len;
                        if len > 0 {
                            model.resize(model.len().max(end), 0);
                            model[offset as usize..end].fill(byte);
                        }
                    }
                    Step::Resize(size) => {
                        file.resize(size).unwrap();
                        model.resize(size as usize, 0);
                    }
                    Step::Commit => {
                        let mode = disk.mode(&file);
                        let signed = disk.entry.as_ref().map_or(0, |e| e.leaves.len() as u64);
                        let written = disk.commit(&mut file);
                        let only_new = written.iter().all(|i| *i >= signed);
                        let keeps = matches!(mode, WriteMode::Append | WriteMode::Cut);
                        prop_assert_eq!(keeps, only_new);
                        prop_assert!(mode != WriteMode::Cut || written.is_empty());
                    }
                    Step::LoseHeader => drop(disk.commit_or_lose(&mut file, true)),
                    Step::Reopen => {
                        disk.commit(&mut file);
                        file = disk.open();
                    }
                }
                prop_assert_eq!(file.size(), model.len() as u64);
                prop_assert!(disk.read_all(&file) == model);
            }
            disk.commit(&mut file);
            prop_assert!(disk.read_all(&disk.open()) == model);
        }
    }

    #[test]
    fn shrinking_wipes_data_also_from_padding() {
        for padding in [false, true] {
            let data = vec![9; 10 * BLOCK_SIZE];
            let (mut disk, mut file) = disk_with(&data, padding);
            // Stays within the same padded length: 655 360 → Padmé of 650 000.
            file.resize(650_000).unwrap();
            disk.commit(&mut file);
            let mut file = disk.open();
            file.resize(655_360).unwrap();
            let tail = file.read(650_000, usize::MAX, disk.fetch()).unwrap();
            assert!(tail.iter().all(|b| *b == 0));
            // Nothing of the old data remains in the padding itself.
            let key = &file.key;
            let h = &disk.entry.as_ref().unwrap().header;
            let last = h.plain_len.div_ceil(BLOCK) - 1;
            let block = open_block(key, &h.file_id, last, &disk.blocks[&last]).unwrap();
            let used = (650_000 - last * BLOCK) as usize;
            assert!(block[used.min(block.len())..].iter().all(|b| *b == 0));
        }
    }

    /// A file that was written while the storage said otherwise about padding
    /// is read as it is, and its next version has the length that the storage
    /// asks for now.
    #[test]
    fn file_of_the_other_length_is_read_and_gets_the_right_one_when_changed() {
        // In one block; with padding that is a block of its own, after full
        // blocks and after a part of one.
        for size in [100, 65 * BLOCK_SIZE, 64 * BLOCK_SIZE + 1] {
            for padding in [false, true] {
                for change in ["nothing but the time", "a byte", "longer", "shorter"] {
                    let case = format!("{size} bytes, padding now {padding}, {change}");
                    let mut model = vec![1; size];
                    let (mut disk, _) = disk_with(&model, !padding);
                    disk.access.set_padding(padding);
                    let mut file = disk.open();
                    assert!(disk.read_all(&file) == model, "{case}");
                    match change {
                        "a byte" => model[0] = 2,
                        "longer" => model.push(2),
                        "shorter" => model.truncate(size - 1),
                        _ => {}
                    }
                    file.resize(model.len() as u64).unwrap();
                    match change {
                        "a byte" => file.write(0, &[2], disk.fetch()).unwrap(),
                        "longer" => file.write(size as u64, &[2], disk.fetch()).unwrap(),
                        _ => {}
                    }
                    disk.commit(&mut file);

                    let len = model.len() as u64;
                    let plain_len = if padding { padded_len(len) } else { Some(len) };
                    let entry = disk.entry.as_ref().unwrap();
                    assert_eq!(Some(entry.header.plain_len), plain_len, "{case}");
                    let blocks = entry.header.plain_len.div_ceil(BLOCK);
                    assert_eq!(entry.leaves.len() as u64, blocks, "{case}");
                    assert_eq!(disk.blocks.len() as u64, blocks, "{case}");
                    // Every block has its leaf and the length that the header
                    // gives it, and after the content come only zeros.
                    let reopened = disk.open();
                    assert!(disk.read_all(&reopened) == model, "{case}");
                    let id = entry.header.file_id;
                    let stored = disk.blocks.iter().flat_map(|(i, sealed)| {
                        open_block(&reopened.key, &id, *i, sealed).unwrap()
                    });
                    let mut content = model.clone();
                    content.resize(entry.header.plain_len as usize, 0);
                    assert!(stored.eq(content), "{case}");
                }
            }
        }
    }

    #[test]
    fn sparse_growth_takes_no_memory() {
        let (disk, mut file) = disk_with(b"x", false);
        file.resize(1 << 40).unwrap();
        assert_eq!(file.dirty_bytes(), 0);
        assert_eq!(file.pending_bytes(WriteMode::Append), 1 << 40);
        assert_eq!(file.pending_bytes(WriteMode::Replace), 1 << 40);
        file.write(1 << 39, b"y", disk.fetch()).unwrap();
        assert_eq!(file.dirty_bytes(), BLOCK_SIZE);
        assert_eq!(file.read((1 << 39) - 1, 3, disk.fetch()).unwrap(), b"\0y\0");
        let limit = file.resize((1 << 40) + 1);
        assert_eq!(limit, Err(FormatError::TooLarge));
        let far = file.write(u64::MAX, b"z", disk.fetch());
        assert_eq!(far, Err(FormatError::TooLarge));
        assert_eq!(file.size(), 1 << 40);
    }

    #[test]
    fn substituted_block_is_neither_read_nor_signed() {
        let (mut disk, mut file) = disk_with(&vec![1; 3 * BLOCK_SIZE], false);
        let other = disk.blocks[&0].clone();
        disk.blocks.insert(1, other);
        let bad = Err(FormatError::AuthFailed);
        assert_eq!(file.read(BLOCK, 1, disk.fetch()), bad.clone());
        assert_eq!(file.read(0, 1, disk.fetch()), Ok(vec![1]));
        assert_eq!(
            file.write(BLOCK + 1, b"new", disk.fetch()),
            Err(FormatError::AuthFailed)
        );
        // A write that fails at its last block changes nothing.
        let long = vec![2; BLOCK_SIZE];
        assert!(file.write(1, &long, disk.fetch()).is_err());
        assert_eq!(file.read(0, 2, disk.fetch()), Ok(vec![1, 1]));
        assert_eq!(file.dirty_bytes(), 0);
    }

    #[test]
    fn older_version_of_a_block_is_rejected() {
        let (mut disk, mut file) = disk_with(b"old", false);
        let old = disk.blocks[&0].clone();
        file.write(0, b"new", disk.fetch()).unwrap();
        disk.commit(&mut file);
        disk.blocks.insert(0, old);
        assert_eq!(file.read(0, 3, disk.fetch()), Err(FormatError::AuthFailed));
    }

    #[test]
    fn blocks_of_padding_only_are_written() {
        let (mut disk, mut file) = disk_with(&vec![1; 64 * BLOCK_SIZE], true);
        file.write(64 * BLOCK, b"x", disk.fetch()).unwrap();
        assert_eq!(disk.commit(&mut file), [64, 65]);
        assert_eq!(disk.open().size(), 64 * BLOCK + 1);
    }

    #[test]
    fn only_changed_blocks_are_written() {
        let (mut disk, mut file) = disk_with(&vec![1; 4 * BLOCK_SIZE], false);
        disk.fetched.set(0);
        file.write(2 * BLOCK, &vec![2; BLOCK_SIZE], disk.fetch())
            .unwrap();
        assert_eq!(disk.commit(&mut file), [2]);
        assert_eq!(disk.fetched.get(), 0);
        assert_eq!(disk.entry.as_ref().unwrap().header.version, 2);
        // Only metadata.
        assert_eq!(disk.commit(&mut file), [0; 0]);
        assert_eq!(disk.entry.as_ref().unwrap().header.version, 3);
    }

    #[test]
    fn write_modes() {
        let (disk, mut file) = disk_with(&vec![1; BLOCK_SIZE], false);
        assert_eq!(disk.mode(&file), WriteMode::Append);
        file.write(BLOCK, b"more", disk.fetch()).unwrap();
        assert_eq!(disk.mode(&file), WriteMode::Append);
        file.write(0, b"x", disk.fetch()).unwrap();
        assert_eq!(disk.mode(&file), WriteMode::Overwrite);

        // Appending to a partial block, and shrinking inside a block.
        let (disk, mut file) = disk_with(b"partial", false);
        file.write(7, b"!", disk.fetch()).unwrap();
        assert_eq!(disk.mode(&file), WriteMode::Overwrite);
        let (disk, mut file) = disk_with(b"partial", false);
        file.resize(3).unwrap();
        assert_eq!(disk.mode(&file), WriteMode::Overwrite);
        // Growth without writing also changes the last block.
        let (disk, mut file) = disk_with(b"partial", false);
        file.resize(8).unwrap();
        assert_eq!(disk.mode(&file), WriteMode::Overwrite);
        // Cutting at a block boundary changes none.
        let (disk, mut file) = disk_with(&vec![1; 2 * BLOCK_SIZE], false);
        file.resize(BLOCK).unwrap();
        assert_eq!(disk.mode(&file), WriteMode::Cut);
    }

    #[test]
    fn a_block_overwritten_many_times_keeps_its_file_key() {
        let (mut disk, mut file) = disk_with(&vec![1; 3 * BLOCK_SIZE], false);
        let key = *file.key.expose();
        for byte in 2..6 {
            file.write(0, &[byte], disk.fetch()).unwrap();
            assert_eq!(disk.mode(&file), WriteMode::Overwrite);
            assert_eq!(disk.commit(&mut file), [0]);
            assert_eq!(file.key.expose(), &key);
        }
        assert_eq!(disk.open().read(0, 2, disk.fetch()), Ok(vec![5, 1]));
    }

    #[test]
    fn new_root_replaces_the_key() {
        let (mut disk, mut file) = disk_with(&vec![1; 2 * BLOCK_SIZE], false);
        let (id, old) = (file.file_id, *file.key.expose());
        disk.access.new_root();
        assert_eq!(disk.mode(&file), WriteMode::Replace);
        assert_eq!(disk.commit(&mut file), [0, 1]);
        assert_ne!(file.key.expose(), &old);
        assert_eq!(file.file_id, id);
        assert!(disk.read_all(&disk.open()) == vec![1; 2 * BLOCK_SIZE]);
    }

    #[test]
    fn failed_commit_can_be_repeated() {
        let (mut disk, mut file) = disk_with(&vec![1; 2 * BLOCK_SIZE], false);
        file.write(0, &vec![2; 2 * BLOCK_SIZE], disk.fetch())
            .unwrap();
        let enc = disk.enc();
        let failed = file.commit(
            &disk.target(&enc),
            WriteMode::Overwrite,
            disk.fetch(),
            |i, _| {
                if i == 1 {
                    Err(FormatError::Truncated)
                } else {
                    Ok(())
                }
            },
        );
        assert_eq!(failed.map(Prepared::confirm), Err(FormatError::Truncated));
        assert_eq!(disk.commit(&mut file), [0, 1]);
        assert_eq!(disk.entry.as_ref().unwrap().header.version, 2);
        assert!(disk.read_all(&disk.open()) == vec![2; 2 * BLOCK_SIZE]);
    }

    #[test]
    fn older_configuration_cannot_be_used_for_writing() {
        let (mut disk, mut file) = disk_with(b"data", false);
        disk.access.new_root();
        let old = disk.access.without_newest_root();
        disk.commit(&mut file);
        let target = Target {
            access: &old,
            writer: Writer::new(&disk.me, old.current_root()),
            ..disk.target("name")
        };
        let result = file.commit(&target, WriteMode::Append, disk.fetch(), |_, _| Ok(()));
        let result = result.map(Prepared::confirm);
        assert_eq!(result, Err(FormatError::OlderConfig));
    }

    #[test]
    fn only_verified_files_open() {
        let (disk, _) = disk_with(b"data", false);
        let mut entry = disk.entry.clone().unwrap();
        entry.signature[0] ^= 1;
        let opened = File::open(&disk.access, &entry);
        assert_eq!(opened.err(), Some(FormatError::BadSignature));
    }

    #[test]
    fn version_that_was_not_stored_is_not_in_force() {
        let (mut disk, mut file) = disk_with(&vec![1; BLOCK_SIZE + 1], false);
        file.write(100_663, &vec![2; 96_000], disk.fetch()).unwrap();
        disk.commit_or_lose(&mut file, true);
        assert_eq!(file.version(), 1);
        file.write(0, b"x", disk.fetch()).unwrap();
        disk.commit(&mut file);
        // Another device may have seen version 2.
        assert_eq!(file.version(), 3);
        let content = disk.read_all(&disk.open());
        assert_eq!((content[0], content[1], content[100_663]), (b'x', 1, 2));
    }

    #[test]
    fn lost_new_key_is_not_used() {
        let (mut disk, mut file) = disk_with(b"data", false);
        disk.access.new_root();
        disk.commit_or_lose(&mut file, true);
        assert_eq!(disk.read_all(&file), b"data");
        disk.commit(&mut file);
        assert_eq!(disk.read_all(&disk.open()), b"data");
    }

    /// The blocks may have reached others with the first key.
    #[test]
    fn new_file_that_was_not_stored_gets_another_key_after_a_removal() {
        let mut disk = Disk::new(false);
        let mut file = disk.create();
        file.write(0, b"data", disk.fetch()).unwrap();
        disk.commit_or_lose(&mut file, true);
        let old = *file.key.expose();
        disk.access.new_root();
        disk.commit(&mut file);
        assert_ne!(file.key.expose(), &old);
        assert_eq!(disk.read_all(&disk.open()), b"data");
    }

    #[test]
    fn unexpected_write_mode_stops_before_the_first_block() {
        let (mut disk, mut file) = disk_with(&vec![1; BLOCK_SIZE], false);
        file.write(BLOCK, b"new", disk.fetch()).unwrap();
        let mode = disk.mode(&file);
        assert_eq!(mode, WriteMode::Append);
        disk.access.new_root();
        let enc = disk.enc();
        let result = file.commit(&disk.target(&enc), mode, disk.fetch(), |_, _| {
            panic!("nothing may be stored")
        });
        let result = result.map(Prepared::confirm);
        assert_eq!(result, Err(FormatError::WriteModeChanged));
    }

    #[test]
    fn another_key_under_the_same_name_replaces_the_key() {
        let (mut disk, mut file) = disk_with(b"data", false);
        disk.access.new_root();
        disk.commit(&mut file);
        assert_eq!(disk.mode(&file), WriteMode::Append);
        // The same storage with another root of the same name.
        disk.access = disk.access.without_newest_root();
        disk.access.new_root();
        assert_eq!(disk.mode(&file), WriteMode::Replace);
        disk.commit(&mut file);
        assert_eq!(disk.read_all(&disk.open()), b"data");
    }

    #[test]
    fn root_must_belong_to_the_configuration() {
        let (mut disk, mut file) = disk_with(b"data", false);
        disk.access.new_root();
        let storage_id = disk.access.storage_id();
        let root = RootKeys::of(&Secret::random(), storage_id, root_name(1));
        let target = Target {
            writer: Writer::new(&disk.me, &root),
            ..disk.target("name")
        };
        let mode = file.write_mode(&target);
        let result = file.commit(&target, mode, disk.fetch(), |_, _| Ok(()));
        assert_eq!(result.map(Prepared::confirm), Err(FormatError::AuthFailed));
    }

    #[test]
    fn version_exceeds_the_one_at_the_place() {
        let (disk, mut file) = disk_with(b"data", false);
        let enc = disk.enc();
        let target = Target {
            version_at_place: 7,
            ..disk.target(&enc)
        };
        let prepared = file.commit(&target, WriteMode::Append, disk.fetch(), |_, _| {
            Ok::<_, FormatError>(())
        });
        assert_eq!(prepared.unwrap().entry().header.version, 8);
    }
}
