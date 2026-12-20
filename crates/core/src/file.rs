//! Content of an open file, without I/O.
//!
//! Sealed blocks come from a `fetch` function and leave through a `sink`
//! function, so the caller decides where they are stored.

use std::{collections::BTreeMap, ops::Range};

use sha2::{Digest, Sha256};

use crate::{
    aead::sealed_len,
    blocks::{BLOCK_SIZE, WriteCounter, open_block, seal_block},
    config::{Config, verify_file},
    entry::{EntryFile, EntryKind, EntryMeta, check_size, open_meta, padded_len, seal_meta},
    header::{FileHeader, leaf_hash, sign_header, unwrap_file_key, wrap_file_key},
    keys::derive_epoch_keys,
    names::shorten,
    slots::SlotPayload,
    tree::Tree,
    types::{FormatError, Secret, Suite, fill_random},
};

/// Longest file, as in common operating systems.
pub const MAX_FILE_SIZE: u64 = i64::MAX as u64;

const BLOCK: u64 = BLOCK_SIZE as u64;

/// An open file: the last signed version and the changes since.
pub struct File {
    suite: Suite,
    file_id: [u8; 16],
    padding: bool,
    key: Secret<32>,
    epoch: u32,
    version: u64,
    writes: WriteCounter,
    signed: Signed,
    size: u64,
    /// Bytes of the signed content still in place. What was beyond, if the
    /// file grew again, reads as zeros.
    kept: u64,
    /// Changed blocks, each of full size.
    dirty: BTreeMap<u64, Vec<u8>>,
}

/// The version the last signature covers.
struct Signed {
    tree: Tree,
    size: u64,
    plain_len: u64,
}

/// How [`File::commit`] will change the stored blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteMode {
    /// No block covered by the last signature changes; blocks may be added or
    /// cut off at the end.
    Append,
    /// Some signed blocks change. A crash in between would lose data, so the
    /// new blocks have to go through a journal.
    Overwrite,
    /// The file gets a new key and every block is written again.
    Replace,
}

/// Where and by whom a file is written.
pub struct Target<'a> {
    pub cfg: &'a Config,
    /// With the root of the current epoch of `cfg`, see [`Config::open`].
    pub me: &'a SlotPayload,
    pub dir_id: [u8; 16],
    /// Full encrypted name.
    pub enc_name: &'a str,
    pub mtime_ms: i64,
}

impl File {
    /// A new empty file, which does not exist until the first commit.
    pub fn create(cfg: &Config) -> Result<File, FormatError> {
        let mut file_id = [0; 16];
        fill_random(&mut file_id);
        Ok(File {
            suite: Suite::from_id(cfg.suite_id)?,
            file_id,
            padding: cfg.padding,
            key: Secret::random(),
            epoch: cfg.epoch,
            version: 0,
            writes: WriteCounter::default(),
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
    pub fn open(cfg: &Config, root: &Secret<32>, entry: &EntryFile) -> Result<File, FormatError> {
        let h = &entry.header;
        verify_file(cfg, h, &entry.signature)?;
        let keys = derive_epoch_keys(&cfg.epoch_root(root, h.epoch)?, &cfg.vault_id, h.epoch);
        let key = unwrap_file_key(&keys, h.suite, &h.file_id, &h.wrapped_file_key)?;
        let meta = open_meta(h.suite, &key, &h.file_id, h.kind, &h.meta_enc)?;
        let EntryMeta::File { size, .. } = meta else {
            return Err(FormatError::Malformed);
        };
        check_size(size, h.plain_len, cfg.padding)?;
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
            suite: h.suite,
            file_id: h.file_id,
            padding: cfg.padding,
            key,
            epoch: h.epoch,
            version: h.version,
            writes: WriteCounter::new(h.key_writes),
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
            block.or_insert_with(|| vec![0; BLOCK_SIZE])[range].copy_from_slice(part);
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
    pub fn write_mode(&self, cfg: &Config) -> WriteMode {
        let Some(plain_len) = self.next_plain_len() else {
            return WriteMode::Replace;
        };
        let blocks = plain_len.div_ceil(BLOCK);
        let signed_blocks = self.signed.tree.leaves().len() as u64;
        let changed = (0..blocks.min(signed_blocks))
            .filter(|i| self.is_changed(*i, plain_len))
            .count() as u64;
        let added = blocks.saturating_sub(signed_blocks);
        // One more for the metadata.
        let needed = changed.saturating_add(added).saturating_add(1);
        // A revoked member may know the key of a past epoch.
        if cfg.epoch != self.epoch || !self.writes.allows(self.suite, needed) {
            WriteMode::Replace
        } else if changed > 0 {
            WriteMode::Overwrite
        } else {
            WriteMode::Append
        }
    }

    /// Signs the current content. `sink` receives every block to be stored, in
    /// order; stored blocks after the last one are to be cut off.
    ///
    /// Until the returned entry is stored, the previous version is in force.
    /// After an error the changes are still here and the commit can be repeated.
    pub fn commit<E: From<FormatError>>(
        &mut self,
        target: &Target<'_>,
        mut fetch: impl FnMut(u64) -> Result<Vec<u8>, E>,
        mut sink: impl FnMut(u64, &[u8]) -> Result<(), E>,
    ) -> Result<EntryFile, E> {
        let Target { cfg, me, .. } = target;
        if cfg.epoch < self.epoch {
            return Err(FormatError::EpochRollback.into());
        }
        let plain_len = self.next_plain_len().ok_or(FormatError::TooLarge)?;
        let version = self.version.checked_add(1).ok_or(FormatError::Malformed)?;
        let new_key = (self.write_mode(cfg) == WriteMode::Replace).then(Secret::random);
        let mut writes = match new_key {
            Some(_) => WriteCounter::default(),
            None => self.writes,
        };
        let mut tree = self.signed.tree.clone();
        for index in 0..plain_len.div_ceil(BLOCK) {
            if new_key.is_none() && !self.is_changed(index, plain_len) {
                continue;
            }
            writes.bump(self.suite)?;
            if new_key.is_none() {
                self.writes = writes;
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
            let sealed = seal_block(self.suite, key, &self.file_id, index, &block[..len]);
            tree.set(index, leaf_hash(&sealed));
            sink(index, &sealed)?;
        }
        tree.truncate(plain_len.div_ceil(BLOCK));

        writes.bump(self.suite)?;
        if new_key.is_none() {
            self.writes = writes;
        }
        let key = new_key.as_ref().unwrap_or(&self.key);
        let meta = EntryMeta::File {
            size: self.size,
            mtime_ms: target.mtime_ms,
        };
        let keys = derive_epoch_keys(&me.root, &cfg.vault_id, cfg.epoch);
        let header = FileHeader {
            suite: self.suite,
            kind: EntryKind::File,
            epoch: cfg.epoch,
            file_id: self.file_id,
            parent_dir_id: target.dir_id,
            enc_name_hash: Sha256::digest(target.enc_name).into(),
            version,
            plain_len,
            key_writes: writes.get(),
            meta_enc: seal_meta(self.suite, key, &self.file_id, &meta)?,
            wrapped_file_key: wrap_file_key(&keys, self.suite, &self.file_id, key),
            merkle_root: tree.root(),
            signer: me.identity.id(),
        };
        let is_long = shorten(target.enc_name, cfg.shorten_threshold).is_some();
        let entry = EntryFile {
            signature: sign_header(&header, &cfg.vault_id, &me.identity.signing),
            header,
            long_name: is_long.then(|| target.enc_name.into()),
            leaves: tree.leaves().to_vec(),
        };

        if let Some(key) = new_key {
            self.key = key;
        }
        self.writes = writes;
        self.epoch = cfg.epoch;
        self.version = version;
        self.signed = Signed {
            tree,
            size: self.size,
            plain_len,
        };
        self.kept = self.size;
        self.dirty.clear();
        Ok(entry)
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
    ) -> Result<Vec<u8>, E> {
        let start = index * BLOCK;
        if start >= self.kept {
            return Ok(vec![0; BLOCK_SIZE]);
        }
        let sealed = fetch(index)?;
        let leaf = self.signed.tree.leaves()[index as usize];
        let len = (self.signed.plain_len - start).min(BLOCK) as usize;
        if sealed.len() != sealed_len(self.suite, len) || leaf_hash(&sealed) != leaf {
            return Err(FormatError::AuthFailed.into());
        }
        let mut block = open_block(self.suite, &self.key, &self.file_id, index, &sealed)?;
        block.truncate((self.kept - start).min(BLOCK) as usize);
        block.resize(BLOCK_SIZE, 0);
        Ok(block)
    }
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
        config::{Member, create_vault, rotate},
        entry::open_entry,
        names::encrypt_name,
        slots::{Identity, seal_recipient_slot},
    };

    const BLOCK: u64 = BLOCK_SIZE as u64;

    /// Storage with one file: what would be on disk.
    struct Disk {
        cfg: Config,
        me: SlotPayload,
        blocks: BTreeMap<u64, Vec<u8>>,
        entry: Option<EntryFile>,
        fetched: Cell<u32>,
    }

    impl Disk {
        fn new(suite: Suite, padding: bool) -> Disk {
            let identity = Identity::generate();
            let me = SlotPayload {
                root: Secret::random(),
                identity,
            };
            let kem = me.identity.kem.public_key();
            let member = Member {
                verifying_key: me.identity.signing.verifying_key(),
                slots: vec![seal_recipient_slot(suite, &kem, &me.root)],
                kem_public: kem,
            };
            let mut cfg = create_vault(suite, member, &me);
            cfg.padding = padding;
            Disk {
                cfg,
                me,
                blocks: BTreeMap::new(),
                entry: None,
                fetched: Cell::new(0),
            }
        }

        fn fetch(&self) -> impl FnMut(u64) -> Result<Vec<u8>, FormatError> {
            |i| {
                self.fetched.set(self.fetched.get() + 1);
                self.blocks.get(&i).cloned().ok_or(FormatError::Truncated)
            }
        }

        fn enc(&self) -> String {
            let key = self.cfg.name_key(&self.me.root).unwrap();
            encrypt_name(&key, &self.cfg.vault_id, "name").unwrap()
        }

        fn commit(&mut self, file: &mut File) -> Vec<u64> {
            let enc = self.enc();
            let target = Target {
                cfg: &self.cfg,
                me: &self.me,
                dir_id: self.cfg.vault_id,
                enc_name: &enc,
                mtime_ms: 5,
            };
            let mut written = Vec::new();
            let entry = file
                .commit(&target, self.fetch(), |i, sealed| {
                    written.push((i, sealed.to_vec()));
                    Ok::<_, FormatError>(())
                })
                .unwrap();
            let indexes = written.iter().map(|(i, _)| *i).collect();
            self.blocks.extend(written);
            self.blocks.retain(|i, _| *i < entry.leaves.len() as u64);
            self.entry = Some(entry);
            indexes
        }

        /// Opens the way a reader with nothing but the stored bytes would.
        fn open(&self) -> File {
            let bytes = self.entry.as_ref().unwrap().encode();
            let dir = self.cfg.vault_id;
            let (entry, _, meta) =
                open_entry(&self.cfg, &self.me.root, &dir, &self.enc(), &bytes).unwrap();
            for (i, leaf) in entry.leaves.iter().enumerate() {
                let sealed = &self.blocks[&(i as u64)];
                assert_eq!(leaf_hash(sealed), *leaf);
                let len = entry.header.block_len(i as u64).unwrap() as usize;
                assert_eq!(sealed.len(), sealed_len(entry.header.suite, len));
            }
            let file = File::open(&self.cfg, &self.me.root, &entry).unwrap();
            assert!(matches!(meta, EntryMeta::File { size, .. } if size == file.size()));
            file
        }

        fn read_all(&self, file: &File) -> Vec<u8> {
            file.read(0, usize::MAX, self.fetch()).unwrap()
        }
    }

    fn disk_with(data: &[u8], padding: bool) -> (Disk, File) {
        let mut disk = Disk::new(Suite::Aes256Gcm, padding);
        let mut file = File::create(&disk.cfg).unwrap();
        file.write(0, data, disk.fetch()).unwrap();
        disk.commit(&mut file);
        (disk, file)
    }

    #[derive(Clone, Debug)]
    enum Step {
        Write(u64, usize, u8),
        Resize(u64),
        Commit,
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
            1 => Just(Step::Reopen),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]
        #[test]
        fn behaves_like_a_byte_vector(
            chacha in any::<bool>(),
            padding in any::<bool>(),
            steps in prop::collection::vec(step(), 1..14),
        ) {
            let suite = if chacha { Suite::XChaCha20Poly1305 } else { Suite::Aes256Gcm };
            let mut disk = Disk::new(suite, padding);
            let mut file = File::create(&disk.cfg).unwrap();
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
                        let mode = file.write_mode(&disk.cfg);
                        let signed = disk.entry.as_ref().map_or(0, |e| e.leaves.len() as u64);
                        let written = disk.commit(&mut file);
                        prop_assert_eq!(
                            mode == WriteMode::Append,
                            written.iter().all(|i| *i >= signed)
                        );
                    }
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
            let block = open_block(h.suite, key, &h.file_id, last, &disk.blocks[&last]).unwrap();
            let used = (650_000 - last * BLOCK) as usize;
            assert!(block[used.min(block.len())..].iter().all(|b| *b == 0));
        }
    }

    #[test]
    fn sparse_growth_takes_no_memory() {
        let (disk, mut file) = disk_with(b"x", false);
        file.resize(1 << 40).unwrap();
        assert_eq!(file.dirty_bytes(), 0);
        file.write(1 << 39, b"y", disk.fetch()).unwrap();
        assert_eq!(file.dirty_bytes(), BLOCK_SIZE);
        assert_eq!(file.read((1 << 39) - 1, 3, disk.fetch()).unwrap(), b"\0y\0");
        let limit = file.resize(u64::MAX);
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
        assert_eq!(
            disk.entry.as_ref().unwrap().header.key_writes,
            4 + 1 + 1 + 1 + 1
        );
    }

    #[test]
    fn write_modes() {
        let (disk, mut file) = disk_with(&vec![1; BLOCK_SIZE], false);
        assert_eq!(file.write_mode(&disk.cfg), WriteMode::Append);
        file.write(BLOCK, b"more", disk.fetch()).unwrap();
        assert_eq!(file.write_mode(&disk.cfg), WriteMode::Append);
        file.write(0, b"x", disk.fetch()).unwrap();
        assert_eq!(file.write_mode(&disk.cfg), WriteMode::Overwrite);

        // Appending to a partial block, and shrinking inside a block.
        let (disk, mut file) = disk_with(b"partial", false);
        file.write(7, b"!", disk.fetch()).unwrap();
        assert_eq!(file.write_mode(&disk.cfg), WriteMode::Overwrite);
        let (disk, mut file) = disk_with(b"partial", false);
        file.resize(3).unwrap();
        assert_eq!(file.write_mode(&disk.cfg), WriteMode::Overwrite);
        // Growth without writing also changes the last block.
        let (disk, mut file) = disk_with(b"partial", false);
        file.resize(8).unwrap();
        assert_eq!(file.write_mode(&disk.cfg), WriteMode::Overwrite);
        // Cutting at a block boundary changes none.
        let (disk, mut file) = disk_with(&vec![1; 2 * BLOCK_SIZE], false);
        file.resize(BLOCK).unwrap();
        assert_eq!(file.write_mode(&disk.cfg), WriteMode::Append);
    }

    #[test]
    fn key_limit_replaces_the_key_and_all_blocks() {
        let (mut disk, mut file) = disk_with(&vec![1; 3 * BLOCK_SIZE], false);
        let old = *file.key.expose();
        file.writes = WriteCounter::new((1 << 32) - 1);
        file.write(0, b"x", disk.fetch()).unwrap();
        assert_eq!(file.write_mode(&disk.cfg), WriteMode::Replace);
        assert_eq!(disk.commit(&mut file), [0, 1, 2]);
        assert_ne!(file.key.expose(), &old);
        assert_eq!(disk.entry.as_ref().unwrap().header.key_writes, 4);
        let mut expected = vec![1; 3 * BLOCK_SIZE];
        expected[0] = b'x';
        assert!(disk.read_all(&disk.open()) == expected);
    }

    #[test]
    fn new_epoch_replaces_the_key() {
        let (mut disk, mut file) = disk_with(&vec![1; 2 * BLOCK_SIZE], false);
        let (id, old) = (file.file_id, *file.key.expose());
        let (cfg, root) = rotate(&disk.cfg, &disk.me, &[]).unwrap();
        (disk.cfg, disk.me.root) = (cfg, root);
        assert_eq!(file.write_mode(&disk.cfg), WriteMode::Replace);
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
        let writes = file.writes.get();
        let enc = disk.enc();
        let target = Target {
            cfg: &disk.cfg,
            me: &disk.me,
            dir_id: disk.cfg.vault_id,
            enc_name: &enc,
            mtime_ms: 5,
        };
        let failed = file.commit(&target, disk.fetch(), |i, _| {
            if i == 1 {
                Err(FormatError::Truncated)
            } else {
                Ok(())
            }
        });
        assert_eq!(failed, Err(FormatError::Truncated));
        // The key was used, so the count must not go back.
        assert_eq!(file.writes.get(), writes + 2);
        assert_eq!(disk.commit(&mut file), [0, 1]);
        assert_eq!(disk.entry.as_ref().unwrap().header.version, 2);
        assert!(disk.read_all(&disk.open()) == vec![2; 2 * BLOCK_SIZE]);
    }

    #[test]
    fn older_configuration_cannot_be_used_for_writing() {
        let (mut disk, mut file) = disk_with(b"data", false);
        let old = disk.cfg.clone();
        let (cfg, root) = rotate(&disk.cfg, &disk.me, &[]).unwrap();
        (disk.cfg, disk.me.root) = (cfg, root);
        disk.commit(&mut file);
        let target = Target {
            cfg: &old,
            me: &disk.me,
            dir_id: old.vault_id,
            enc_name: "name",
            mtime_ms: 5,
        };
        let result = file.commit(&target, disk.fetch(), |_, _| Ok(()));
        assert_eq!(result, Err(FormatError::EpochRollback));
    }

    #[test]
    fn only_verified_files_open() {
        let (disk, _) = disk_with(b"data", false);
        let mut entry = disk.entry.clone().unwrap();
        entry.signature[0] ^= 1;
        let opened = File::open(&disk.cfg, &disk.me.root, &entry);
        assert_eq!(opened.err(), Some(FormatError::BadSignature));
    }
}
