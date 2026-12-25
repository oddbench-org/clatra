//! Entries of a directory: files, directories and symbolic links.
//!
//! Every entry has a header file. Only files also have a file with blocks.

use std::ops::RangeInclusive;

use ciborium::Value;
use sha2::{Digest, Sha256};

use crate::{
    aead, cbor,
    device::Device,
    header::{
        FileHeader, SIGNATURE_LEN, check_length, merkle_root, unwrap_file_key, verify_header,
    },
    keys::RootKeys,
    names::{decrypt_name, shorten},
    types::{Entropy, FormatError, Secret, fill_random},
};

pub(crate) const LABEL_FILE_META: &str = "clatra/v1/file-meta";

/// Longest symbolic link target in bytes.
pub const MAX_TARGET_LEN: usize = 4095;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    File = 1,
    Directory = 2,
    Symlink = 3,
}

impl EntryKind {
    pub fn from_id(id: u8) -> Result<EntryKind, FormatError> {
        match id {
            1 => Ok(EntryKind::File),
            2 => Ok(EntryKind::Directory),
            3 => Ok(EntryKind::Symlink),
            _ => Err(FormatError::Malformed),
        }
    }

    /// Possible lengths of the metadata before encryption.
    pub(crate) fn meta_len(self) -> RangeInclusive<usize> {
        match self {
            EntryKind::File => 16..=16,
            EntryKind::Directory => 24..=24,
            EntryKind::Symlink => 9..=8 + MAX_TARGET_LEN,
        }
    }
}

/// Metadata hidden from the storage provider. Times are milliseconds since the
/// Unix epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryMeta {
    /// `size` is the true content size, without padding.
    File { size: u64, mtime_ms: i64 },
    /// `dir_id` is secret: in clear it would reveal the directory tree.
    Directory { dir_id: [u8; 16], mtime_ms: i64 },
    /// The target is stored as is and never resolved by this layer.
    Symlink { target: String, mtime_ms: i64 },
}

impl EntryMeta {
    pub fn kind(&self) -> EntryKind {
        match self {
            EntryMeta::File { .. } => EntryKind::File,
            EntryMeta::Directory { .. } => EntryKind::Directory,
            EntryMeta::Symlink { .. } => EntryKind::Symlink,
        }
    }

    fn encode(&self) -> Result<Vec<u8>, FormatError> {
        Ok(match self {
            EntryMeta::File { size, mtime_ms } => {
                [size.to_be_bytes(), mtime_ms.to_be_bytes()].concat()
            }
            EntryMeta::Directory { dir_id, mtime_ms } => {
                [&dir_id[..], &mtime_ms.to_be_bytes()].concat()
            }
            EntryMeta::Symlink { target, mtime_ms } => {
                validate_target(target)?;
                [&mtime_ms.to_be_bytes()[..], target.as_bytes()].concat()
            }
        })
    }

    fn decode(kind: EntryKind, plain: &[u8]) -> Result<EntryMeta, FormatError> {
        const BAD: FormatError = FormatError::Malformed;
        match kind {
            EntryKind::File => {
                let (size, mtime) = plain.split_at_checked(8).ok_or(BAD)?;
                Ok(EntryMeta::File {
                    size: u64::from_be_bytes(size.try_into().map_err(|_| BAD)?),
                    mtime_ms: decode_time(mtime)?,
                })
            }
            EntryKind::Directory => {
                let (dir_id, mtime) = plain.split_at_checked(16).ok_or(BAD)?;
                Ok(EntryMeta::Directory {
                    dir_id: dir_id.try_into().map_err(|_| BAD)?,
                    mtime_ms: decode_time(mtime)?,
                })
            }
            EntryKind::Symlink => {
                let (mtime, target) = plain.split_at_checked(8).ok_or(BAD)?;
                let target = std::str::from_utf8(target).map_err(|_| FormatError::InvalidName)?;
                validate_target(target)?;
                Ok(EntryMeta::Symlink {
                    target: target.into(),
                    mtime_ms: decode_time(mtime)?,
                })
            }
        }
    }
}

fn decode_time(bytes: &[u8]) -> Result<i64, FormatError> {
    let bytes = bytes.try_into().map_err(|_| FormatError::Malformed)?;
    Ok(i64::from_be_bytes(bytes))
}

fn validate_target(target: &str) -> Result<(), FormatError> {
    if target.is_empty() || target.len() > MAX_TARGET_LEN || target.contains('\0') {
        return Err(FormatError::InvalidName);
    }
    Ok(())
}

pub(crate) fn meta_aad(file_id: &[u8; 16], kind: EntryKind) -> Vec<u8> {
    [LABEL_FILE_META.as_bytes(), file_id, &[kind as u8]].concat()
}

/// Encrypts under the file key.
pub fn seal_meta(
    file_key: &Secret<32>,
    file_id: &[u8; 16],
    meta: &EntryMeta,
) -> Result<Vec<u8>, FormatError> {
    seal_meta_with(file_key, file_id, meta, &mut fill_random)
}

pub(crate) fn seal_meta_with(
    file_key: &Secret<32>,
    file_id: &[u8; 16],
    meta: &EntryMeta,
    rng: Entropy<'_>,
) -> Result<Vec<u8>, FormatError> {
    let aad = meta_aad(file_id, meta.kind());
    Ok(aead::seal_with(file_key, &aad, &meta.encode()?, rng))
}

pub fn open_meta(
    file_key: &Secret<32>,
    file_id: &[u8; 16],
    kind: EntryKind,
    sealed: &[u8],
) -> Result<EntryMeta, FormatError> {
    let plain = aead::open(file_key, &meta_aad(file_id, kind), sealed)?;
    EntryMeta::decode(kind, &plain)
}

/// Contents of a header file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryFile {
    pub header: FileHeader,
    pub signature: Vec<u8>,
    /// Full encrypted name, only if the name on disk is shortened.
    pub long_name: Option<String>,
    /// Hash of every sealed block. Not signed itself: it must yield the signed
    /// root. Lets a reader check one block without reading the others.
    pub leaves: Vec<[u8; 32]>,
}

impl EntryFile {
    pub fn encode(&self) -> Vec<u8> {
        let long_name = self.long_name.as_ref();
        cbor::encode(vec![
            cbor::bytes(&self.header.encode()),
            cbor::bytes(&self.signature),
            long_name.map_or(Value::Null, |n| cbor::bytes(n.as_bytes())),
            cbor::bytes(&self.leaves.concat()),
        ])
    }

    /// Checks everything that needs no key. The signature still has to be
    /// verified, see [`open_entry`].
    pub fn decode(bytes: &[u8]) -> Result<EntryFile, FormatError> {
        let mut f = cbor::decode(bytes)?;
        let header = FileHeader::decode(&f.bytes()?)?;
        let signature = f.bytes()?;
        let long_name = f.optional_bytes()?.map(String::from_utf8).transpose();
        let long_name = long_name.map_err(|_| FormatError::Malformed)?;
        let leaves = f.bytes()?;
        f.finish()?;
        let name_matches = |n: &String| header.enc_name_hash == *Sha256::digest(n);
        if signature.len() != SIGNATURE_LEN
            || leaves.len() % 32 != 0
            || !long_name.as_ref().is_none_or(name_matches)
        {
            return Err(FormatError::Malformed);
        }
        let leaves = leaves.as_chunks::<32>().0.to_vec();
        check_length(&header, leaves.len() as u64)?;
        if merkle_root(&leaves) != header.merkle_root {
            return Err(FormatError::AuthFailed);
        }
        Ok(EntryFile {
            header,
            signature,
            long_name,
            leaves,
        })
    }

    /// Checks that the entry lies where its header says: in the directory
    /// `dir_id` under the name `disk_name` (without extension). Returns the
    /// full encrypted name.
    pub fn check_place<'a>(
        &'a self,
        dir_id: &[u8; 16],
        disk_name: &'a str,
    ) -> Result<&'a str, FormatError> {
        let full = self.long_name.as_deref().unwrap_or(disk_name);
        let on_disk = shorten(full);
        let is_shortened = on_disk.is_some();
        if self.header.parent_dir_id != *dir_id
            || self.header.enc_name_hash != *Sha256::digest(full)
            || on_disk.as_deref().unwrap_or(full) != disk_name
            || is_shortened != self.long_name.is_some()
        {
            return Err(FormatError::AuthFailed);
        }
        Ok(full)
    }
}

/// Reads the header file found in the directory `dir_id` under `disk_name`, on
/// the device of one member. Returns it with the decrypted name and metadata.
///
/// The caller still has to compare the entry with what the device remembers,
/// check that a directory is not its own ancestor, and check every block.
pub fn open_entry(
    device: &Device,
    dir_id: &[u8; 16],
    disk_name: &str,
    bytes: &[u8],
) -> Result<(EntryFile, String, EntryMeta), FormatError> {
    let vault_id = &device.vault_id;
    let entry = EntryFile::decode(bytes)?;
    let h = &entry.header;
    let view = device.view(h)?;
    let keys = device.keys_of(&view, &h.signer)?;
    verify_header(h, vault_id, &entry.signature, &keys.signing)?;
    if !view.files.contains(&h.hash()) {
        return Err(FormatError::NotAMember);
    }
    // Before the place: an entry whose root has not arrived is only newer than
    // what is here, wherever it is.
    let roots = device.roots(&view);
    let root = roots.get(&h.root).ok_or(FormatError::UnknownRoot)?;
    let enc = entry.check_place(dir_id, disk_name)?;
    // For now the names are encrypted under the root of the first change,
    // whatever root the header names.
    let first = (device.first_change(&view)).and_then(|first| roots.get(&first));
    let first = first.ok_or(FormatError::UnknownRoot)?;
    let name = decrypt_name(&RootKeys::of(first, vault_id).name_key, dir_id, enc)?;
    let keys = RootKeys::of(root, vault_id);
    let file_key = unwrap_file_key(&keys, &h.file_id, &h.wrapped_file_key)?;
    let meta = open_meta(&file_key, &h.file_id, h.kind, &h.meta_enc)?;
    match &meta {
        EntryMeta::File { size, .. } => check_size(*size, h.plain_len)?,
        EntryMeta::Directory { dir_id, .. } if dir_id == vault_id => {
            return Err(FormatError::Malformed);
        }
        _ => {}
    }
    Ok((entry, name, meta))
}

/// Padmé: hides the exact size at a cost of at most 12 %. `None` on overflow.
pub fn padded_len(len: u64) -> Option<u64> {
    if len < 2 {
        return Some(len);
    }
    let exponent = len.ilog2();
    let kept_bits = exponent.checked_ilog2().unwrap_or(0) + 1;
    let mask = (1u64 << (exponent - kept_bits.min(exponent))) - 1;
    Some(len.checked_add(mask)? & !mask)
}

/// The signed length of the content stream is the true size or its Padmé
/// length, whatever the storage says about padding.
pub fn check_size(size: u64, plain_len: u64) -> Result<(), FormatError> {
    if plain_len == size || Some(plain_len) == padded_len(size) {
        Ok(())
    } else {
        Err(FormatError::Malformed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        blocks::seal_block,
        change_set::{
            ADMIN, Draft, EDITOR, Entry, NOBODY, OWNER, PublicKeys, VIEWER, file_hash, make_change,
            read_change,
        },
        header::{leaf_hash, sign_header, wrap_file_key},
        identity::Identity,
        names::encrypt_name,
    };

    const DIR: [u8; 16] = [2; 16];

    fn key() -> Secret<32> {
        Secret::from_bytes([6; 32])
    }

    fn metas() -> [EntryMeta; 3] {
        [
            EntryMeta::File {
                size: 10,
                mtime_ms: -5,
            },
            EntryMeta::Directory {
                dir_id: [7; 16],
                mtime_ms: 5,
            },
            EntryMeta::Symlink {
                target: "../цель".into(),
                mtime_ms: 0,
            },
        ]
    }

    /// A file entry with `blocks` full blocks, named `enc`.
    fn entry(enc: &str, blocks: u64) -> EntryFile {
        let leaves: Vec<_> = (0..blocks)
            .map(|i| leaf_hash(&seal_block(&key(), &[1; 16], i, b"data")))
            .collect();
        EntryFile {
            header: FileHeader {
                kind: EntryKind::File,
                root: [7; 32],
                file_id: [1; 16],
                parent_dir_id: DIR,
                enc_name_hash: Sha256::digest(enc).into(),
                version: 1,
                plain_len: blocks * 65_536,
                meta_enc: vec![0; 56],
                wrapped_file_key: vec![0; 72],
                merkle_root: merkle_root(&leaves),
                signer: [0; 32],
            },
            signature: vec![0; SIGNATURE_LEN],
            long_name: shorten(enc).map(|_| enc.into()),
            leaves,
        }
    }

    fn name(len: usize) -> String {
        encrypt_name(&Secret::from_bytes([5; 64]), &DIR, &"n".repeat(len)).unwrap()
    }

    #[test]
    fn meta_roundtrip_is_bound_to_file_and_kind() {
        for meta in metas() {
            let sealed = seal_meta(&key(), &[1; 16], &meta).unwrap();
            let open = |id: &[u8; 16], kind| open_meta(&key(), id, kind, &sealed);
            assert_eq!(open(&[1; 16], meta.kind()), Ok(meta.clone()));
            assert_eq!(open(&[2; 16], meta.kind()), Err(FormatError::AuthFailed));
            for other in metas().map(|m| m.kind()) {
                if other != meta.kind() {
                    assert_eq!(open(&[1; 16], other), Err(FormatError::AuthFailed));
                }
            }
        }
    }

    #[test]
    fn symlink_target_is_validated() {
        let seal = |target: String| {
            let meta = EntryMeta::Symlink {
                target,
                mtime_ms: 0,
            };
            seal_meta(&key(), &[1; 16], &meta).map(drop)
        };
        assert_eq!(seal("a".repeat(4095)), Ok(()));
        for bad in [String::new(), "a\0b".into(), "a".repeat(4096)] {
            assert_eq!(seal(bad), Err(FormatError::InvalidName));
        }
        // Another member may have written a target this code would refuse.
        let plain = [&0i64.to_be_bytes()[..], b"a\0b"].concat();
        let aad = meta_aad(&[1; 16], EntryKind::Symlink);
        let sealed = aead::seal_with(&key(), &aad, &plain, &mut fill_random);
        assert_eq!(
            open_meta(&key(), &[1; 16], EntryKind::Symlink, &sealed),
            Err(FormatError::InvalidName)
        );
    }

    #[test]
    fn entry_file_roundtrip() {
        for (len, blocks) in [(5, 0), (5, 3), (200, 1)] {
            let e = entry(&name(len), blocks);
            assert_eq!(EntryFile::decode(&e.encode()), Ok(e));
        }
    }

    #[test]
    fn entry_file_checks_leaves() {
        let good = entry(&name(5), 3);
        let decode = |e: &EntryFile| EntryFile::decode(&e.encode()).err();
        let mut bad = good.clone();
        bad.leaves[1][0] ^= 1;
        assert_eq!(decode(&bad), Some(FormatError::AuthFailed));
        let mut bad = good.clone();
        bad.leaves.pop();
        assert_eq!(decode(&bad), Some(FormatError::Truncated));
        let mut bad = good.clone();
        bad.signature.pop();
        assert_eq!(decode(&bad), Some(FormatError::Malformed));
        let mut bad = good;
        bad.long_name = Some(name(200));
        assert_eq!(decode(&bad), Some(FormatError::Malformed));
    }

    #[test]
    fn directories_and_links_have_no_content() {
        for kind in [EntryKind::Directory, EntryKind::Symlink] {
            let mut h = entry(&name(5), 0).header;
            h.kind = kind;
            h.meta_enc = vec![0; 64];
            assert_eq!(FileHeader::decode(&h.encode()), Ok(h.clone()));
            let mut bad = h.clone();
            bad.plain_len = 1;
            assert_eq!(
                FileHeader::decode(&bad.encode()),
                Err(FormatError::Malformed)
            );
            let mut bad = h;
            bad.merkle_root = [0; 32];
            assert_eq!(
                FileHeader::decode(&bad.encode()),
                Err(FormatError::Malformed)
            );
        }
        assert_eq!(EntryKind::from_id(0), Err(FormatError::Malformed));
        assert_eq!(EntryKind::from_id(4), Err(FormatError::Malformed));
    }

    #[test]
    fn place_is_checked() {
        let (short, long) = (name(5), name(200));
        let hashed = shorten(&long).unwrap();
        let check =
            |e: &EntryFile, dir: &[u8; 16], disk: &str| e.check_place(dir, disk).map(String::from);
        assert_eq!(check(&entry(&short, 0), &DIR, &short), Ok(short.clone()));
        assert_eq!(check(&entry(&long, 0), &DIR, &hashed), Ok(long.clone()));
        let wrong = Err(FormatError::AuthFailed);
        assert_eq!(check(&entry(&short, 0), &[9; 16], &short), wrong);
        assert_eq!(check(&entry(&short, 0), &DIR, &name(6)), wrong);
        assert_eq!(check(&entry(&long, 0), &DIR, &name(5)), wrong);
        // Each name has exactly one representation on disk.
        assert_eq!(check(&entry(&long, 0), &DIR, &long), wrong);
        let mut unneeded = entry(&short, 0);
        unneeded.long_name = Some(short.clone());
        assert_eq!(check(&unneeded, &DIR, &short), wrong);
        let mut missing = entry(&long, 0);
        missing.long_name = None;
        assert_eq!(check(&missing, &DIR, &hashed), wrong);
    }

    #[test]
    fn padme_lengths() {
        for (len, padded) in [
            (0, 0),
            (1, 1),
            (2, 2),
            (9, 10),
            (100, 104),
            (65_537, 67_584),
        ] {
            assert_eq!(padded_len(len), Some(padded), "{len}");
        }
        assert_eq!(padded_len(u64::MAX), None);
        for len in (1..5_000).chain([1 << 20, (1 << 40) + 1]) {
            let padded = padded_len(len).unwrap();
            assert!(padded >= len && (padded - len) * 100 <= len * 12);
            assert_eq!(padded_len(padded), Some(padded));
        }
    }

    #[test]
    fn size_must_match_content_length() {
        for (size, plain_len) in [(0, 0), (100, 100), (100, 104)] {
            assert_eq!(check_size(size, plain_len), Ok(()));
        }
        for (size, plain_len) in [(101, 100), (100, 101), (100, 0), (u64::MAX, 0)] {
            assert_eq!(check_size(size, plain_len), Err(FormatError::Malformed));
        }
    }

    #[test]
    fn block_lengths_follow_content_length() {
        let mut h = entry(&name(5), 0).header;
        h.plain_len = 65_537;
        assert_eq!(h.block_len(0), Some(65_536));
        assert_eq!(h.block_len(1), Some(1));
        assert_eq!(h.block_len(2), None);
        h.plain_len = 65_536;
        assert_eq!(h.block_len(0), Some(65_536));
        assert_eq!(h.block_len(1), None);
    }

    #[test]
    fn header_checks_lengths_of_sealed_fields() {
        let malformed = |kind, meta_len: usize, key_len: usize| {
            let mut h = entry(&name(5), 0).header;
            h.kind = kind;
            h.meta_enc = vec![0; 40 + meta_len];
            h.wrapped_file_key = vec![0; 40 + key_len];
            FileHeader::decode(&h.encode()) == Err(FormatError::Malformed)
        };
        for (kind, min, max) in [
            (EntryKind::File, 16, 16),
            (EntryKind::Directory, 24, 24),
            (EntryKind::Symlink, 9, 8 + 4095),
        ] {
            assert!(!malformed(kind, min, 32) && !malformed(kind, max, 32));
            assert!(malformed(kind, min - 1, 32) && malformed(kind, max + 1, 32));
            assert!(malformed(kind, min, 31) && malformed(kind, min, 33));
        }
    }

    /// A storage in the making, seen from the device of the Owner's identity for
    /// every day.
    struct Storage {
        owner: Identity,
        guest: Identity,
        device: Device,
        /// Of each change, in the order in which they were made.
        roots: Vec<Secret<32>>,
    }

    impl Storage {
        fn new() -> Storage {
            let (owner, daily) = (Identity::generate(), Identity::generate());
            let mut storage = Storage {
                device: Device {
                    vault_id: owner.id()[..16].try_into().unwrap(),
                    changes: vec![],
                    me: daily,
                },
                owner,
                guest: Identity::generate(),
                roots: vec![],
            };
            let of = |who: &Identity, role, mark| Entry {
                keys: PublicKeys::of(who),
                role,
                files: None,
                mark,
            };
            let people = vec![
                of(&storage.owner, OWNER, 0),
                of(&storage.device.me, ADMIN, 1),
                of(&storage.guest, EDITOR, 0),
            ];
            storage.change(people, Some(false), true);
            storage
        }

        /// Hands on all roots. `to_me`: whether this device gets the new one.
        fn change(&mut self, people: Vec<Entry>, padding: Option<bool>, to_me: bool) {
            let mut to = vec![&self.owner];
            to.extend(to_me.then_some(&self.device.me));
            let changes = &self.device.changes;
            let older = changes.iter().zip(&self.roots);
            let draft = Draft {
                vault_id: self.device.vault_id,
                people,
                known: vec![],
                older: older
                    .map(|(c, root)| (c.hash, Secret::from_bytes(*root.expose())))
                    .collect(),
                to: (to.iter())
                    .map(|who| (who.id(), who.kem.public_key()))
                    .collect(),
                padding,
            };
            let (file, root) = make_change(draft, &self.owner).unwrap();
            let stem = data_encoding::HEXLOWER.encode(&file_hash(&file));
            let keys = [PublicKeys::of(&self.owner)];
            let change = read_change(&file, &stem, &self.device.vault_id, &keys).unwrap();
            self.device.changes.push(change);
            self.roots.push(root);
        }

        fn guest_becomes(&mut self, role: u8, files: Vec<[u8; 32]>) {
            let entry = Entry {
                keys: PublicKeys::of(&self.guest),
                role,
                files: (role <= VIEWER).then_some(files),
                mark: 0,
            };
            self.change(vec![entry], None, true);
        }

        /// An entry in the root directory by the guest under the root of the
        /// change with this number. Returns its name on disk too.
        fn entry(&self, meta: &EntryMeta, plain_len: u64, change: usize) -> (String, EntryFile) {
            let vault_id = &self.device.vault_id;
            let first = RootKeys::of(&self.roots[0], vault_id);
            let enc = encrypt_name(&first.name_key, vault_id, "name").unwrap();
            let keys = RootKeys::of(&self.roots[change], vault_id);
            let mut e = entry(&enc, 0);
            let h = &mut e.header;
            h.kind = meta.kind();
            h.root = self.device.changes[change].hash;
            h.parent_dir_id = *vault_id;
            h.plain_len = plain_len;
            e.leaves = vec![[0; 32]; plain_len.div_ceil(65_536) as usize];
            h.merkle_root = merkle_root(&e.leaves);
            h.meta_enc = seal_meta(&key(), &h.file_id, meta).unwrap();
            h.wrapped_file_key = wrap_file_key(&keys, &h.file_id, &key());
            h.signer = self.guest.id();
            self.sign(&mut e);
            (enc, e)
        }

        fn sign(&self, e: &mut EntryFile) {
            e.signature = sign_header(&e.header, &self.device.vault_id, &self.guest.signing);
        }

        fn open(&self, enc: &str, e: &EntryFile) -> Result<EntryMeta, FormatError> {
            let opened = open_entry(&self.device, &self.device.vault_id, enc, &e.encode());
            opened.map(|(entry, name, meta)| {
                assert_eq!((&entry, &*name), (e, "name"));
                meta
            })
        }
    }

    #[test]
    fn stored_entry_opens() {
        let storage = Storage::new();
        for meta in metas() {
            let plain_len = if meta.kind() == EntryKind::File {
                10
            } else {
                0
            };
            let (enc, e) = storage.entry(&meta, plain_len, 0);
            assert_eq!(storage.open(&enc, &e), Ok(meta));
        }
    }

    /// The entry stays as it is when a change brings a new root, so its root is
    /// the one that the field names. The key for names is always that of the
    /// first one.
    #[test]
    fn stored_entry_opens_under_the_root_that_it_names() {
        let mut storage = Storage::new();
        storage.change(vec![], None, true);
        let meta = &metas()[1];
        for change in [0, 1] {
            let (enc, mut e) = storage.entry(meta, 0, change);
            assert_eq!(storage.open(&enc, &e), Ok(meta.clone()));
            e.header.root = storage.device.changes[1 - change].hash;
            storage.sign(&mut e);
            assert_eq!(storage.open(&enc, &e), Err(FormatError::AuthFailed));
        }
        // An older root alone does not open what is newer.
        let (enc, e) = storage.entry(meta, 0, 1);
        storage.device.changes.pop();
        assert_eq!(storage.open(&enc, &e), Err(FormatError::UnknownRoot));
    }

    #[test]
    fn root_that_this_device_does_not_get_is_unknown() {
        let mut storage = Storage::new();
        storage.change(vec![], None, false);
        let (enc, e) = storage.entry(&metas()[1], 0, 1);
        let elsewhere =
            |storage: &Storage| open_entry(&storage.device, &DIR, &enc, &e.encode()).map(drop);
        assert_eq!(storage.open(&enc, &e), Err(FormatError::UnknownRoot));
        // That comes before the place, which is wrong too.
        assert_eq!(elsewhere(&storage), Err(FormatError::UnknownRoot));
        // It is in the next change, which hands it on.
        storage.change(vec![], None, true);
        assert_eq!(storage.open(&enc, &e), Ok(metas()[1].clone()));
        assert_eq!(elsewhere(&storage), Err(FormatError::AuthFailed));
    }

    #[test]
    fn stored_entry_counts_or_not() {
        let mut storage = Storage::new();
        let (enc, listed) = storage.entry(&metas()[1], 0, 0);
        let (_, other) = storage.entry(&metas()[2], 0, 0);
        for role in [VIEWER, NOBODY] {
            storage.guest_becomes(role, vec![listed.header.hash()]);
            assert_eq!(storage.open(&enc, &listed), Ok(metas()[1].clone()));
            assert_eq!(storage.open(&enc, &other), Err(FormatError::NotAMember));
        }
        storage.device.changes.remove(0);
        assert_eq!(storage.open(&enc, &listed), Err(FormatError::UnknownSigner));
    }

    #[test]
    fn stored_entry_with_wrong_size_is_rejected() {
        let storage = Storage::new();
        let (enc, e) = storage.entry(&metas()[0], 11, 0);
        assert_eq!(storage.open(&enc, &e), Err(FormatError::Malformed));
    }
}
