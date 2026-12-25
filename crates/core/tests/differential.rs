//! The core and the reference implementation must understand each other. Here
//! for entries, blocks, names and fingerprints; what says who has access is
//! compared by the vectors.

use clatra_core as core;
use clatra_format_ref as reference;

/// A file in the root directory of a storage, in plain bytes.
#[derive(Debug, PartialEq)]
struct Written {
    entry: Vec<u8>,
    block: Vec<u8>,
}

const STORAGE: [u8; 16] = [1; 16];
const ROOT: [u8; 32] = [2; 32];
const CHANGE: [u8; 32] = [3; 32];
const NAME_KEY: [u8; 64] = [4; 64];
const FILE_KEY: [u8; 32] = [5; 32];
const FILE_ID: [u8; 16] = [6; 16];
/// Of the one who signs.
const SEED: [u8; 64] = [7; 64];

/// Long enough to be shortened on disk.
fn name() -> String {
    "имя ".repeat(20)
}

/// Writes a file with one crate.
///
/// The crates differ in what wraps the key of a file and signs its header.
macro_rules! write_file {
    ($lib:ident, $wrap:expr, $sign:expr) => {{
        use sha2::Digest;
        use $lib::{
            Secret,
            entry::{EntryFile, EntryKind, EntryMeta, seal_meta},
            header::{FileHeader, leaf_hash, merkle_root},
            names::{encrypt_name, shorten},
        };
        let name_key = Secret::from_bytes(NAME_KEY);
        let enc = encrypt_name(&name_key, &STORAGE, &name()).unwrap();
        let file_key = Secret::from_bytes(FILE_KEY);
        let block = $lib::blocks::seal_block(&file_key, &FILE_ID, 0, b"content");
        let leaves = vec![leaf_hash(&block)];
        let meta = EntryMeta::File {
            size: 7,
            mtime_ms: -1,
        };
        let header = FileHeader {
            kind: EntryKind::File,
            root: CHANGE,
            file_id: FILE_ID,
            parent_dir_id: STORAGE,
            enc_name_hash: sha2::Sha256::digest(&enc).into(),
            version: 1,
            plain_len: 7,
            meta_enc: seal_meta(&file_key, &FILE_ID, &meta).unwrap(),
            wrapped_file_key: $wrap(&file_key),
            merkle_root: merkle_root(&leaves),
            signer: [8; 32],
        };
        assert!(shorten(&enc).is_some());
        let entry = EntryFile {
            signature: $sign(&header),
            header,
            long_name: Some(enc),
            leaves,
        };
        Written {
            entry: entry.encode(),
            block,
        }
    }};
}

fn core_keys() -> core::access::RootKeys {
    core::access::RootKeys::of(&core::Secret::from_bytes(ROOT), &STORAGE, CHANGE)
}

fn reference_keys() -> reference::keys::RootKeys {
    reference::keys::RootKeys::of(&reference::Secret::from_bytes(ROOT), &STORAGE)
}

/// The identity whose signing key is made of [`SEED`].
fn core_signer() -> core::identity::Identity {
    let mut seed = [0; 96];
    seed[..64].copy_from_slice(&SEED);
    core::identity::Identity::from_seed(&core::Secret::from_bytes(seed))
}

fn write_with_core() -> Written {
    let (me, keys) = (core_signer(), core_keys());
    let writer = core::access::Writer::new(&me, &keys);
    write_file!(
        core,
        |file_key| core::header::wrap_file_key(&writer, &FILE_ID, file_key),
        |header| core::header::sign_header(header, &STORAGE, &writer)
    )
}

fn write_with_reference() -> Written {
    let secret = reference::Secret::from_bytes(SEED);
    let me = reference::header::SigningKey::from_seed(&secret);
    write_file!(
        reference,
        |file_key| reference::header::wrap_file_key(&reference_keys(), &FILE_ID, file_key),
        |header| reference::header::sign_header(header, &STORAGE, &me)
    )
}

#[test]
fn reference_reads_core() {
    use reference::{
        Secret,
        entry::{EntryFile, EntryMeta, open_meta},
        header::{SigningKey, unwrap_file_key, verify_header},
        names::{decrypt_name, shorten},
    };
    let written = write_with_core();
    let entry = EntryFile::decode(&written.entry).unwrap();
    let h = &entry.header;
    let key = SigningKey::from_seed(&Secret::from_bytes(SEED)).verifying_key();
    assert_eq!(verify_header(h, &STORAGE, &entry.signature, &key), Ok(()));
    let enc = entry.long_name.as_deref().unwrap();
    let on_disk = shorten(enc).unwrap();
    assert_eq!(entry.check_place(&STORAGE, &on_disk), Ok(enc));
    let name_key = Secret::from_bytes(NAME_KEY);
    assert_eq!(decrypt_name(&name_key, &STORAGE, enc).unwrap(), name());
    let file_key = unwrap_file_key(&reference_keys(), &h.file_id, &h.wrapped_file_key).unwrap();
    let meta = open_meta(&file_key, &h.file_id, h.kind, &h.meta_enc);
    let size = 7;
    assert_eq!(meta, Ok(EntryMeta::File { size, mtime_ms: -1 }));
    let block = reference::blocks::open_block(&file_key, &h.file_id, 0, &written.block);
    assert_eq!(block.unwrap(), b"content");
}

/// What the core asks for to open an entry that [`core_signer`] has signed.
struct OneSigner {
    name_key: core::Secret<64>,
    key: core::header::VerifyingKey,
    root: core::access::RootKeys,
}

impl core::access::Access for OneSigner {
    fn storage_id(&self) -> &[u8; 16] {
        &STORAGE
    }

    fn padding(&self) -> bool {
        false
    }

    fn name_key(&self) -> &core::Secret<64> {
        &self.name_key
    }

    fn keys_of(&self, _: &[u8; 32]) -> Option<&core::header::VerifyingKey> {
        Some(&self.key)
    }

    fn counts(&self, _: &[u8; 32], _: &[u8; 32]) -> bool {
        true
    }

    fn root(&self, change: &[u8; 32]) -> Option<&core::access::RootKeys> {
        (*change == CHANGE).then_some(&self.root)
    }
}

#[test]
fn core_reads_reference() {
    let written = write_with_reference();
    let access = OneSigner {
        name_key: core::Secret::from_bytes(NAME_KEY),
        key: core_signer().signing.verifying_key(),
        root: core_keys(),
    };
    let entry = core::entry::EntryFile::decode(&written.entry).unwrap();
    let on_disk = core::names::shorten(entry.long_name.as_deref().unwrap()).unwrap();
    let (entry, found, meta) =
        core::entry::open_entry(&access, &STORAGE, &on_disk, &written.entry).unwrap();
    assert_eq!(found, name());
    let size = 7;
    assert_eq!(meta, core::entry::EntryMeta::File { size, mtime_ms: -1 });
    let h = &entry.header;
    let file_key =
        core::header::unwrap_file_key(&access.root, &h.file_id, &h.wrapped_file_key).unwrap();
    let block = core::blocks::open_block(&file_key, &h.file_id, 0, &written.block);
    assert_eq!(block.unwrap(), b"content");
}

/// Every bit of a fingerprint, in each of its forms.
#[test]
fn fingerprints_agree() {
    use core::fingerprint as ours;
    use reference::fingerprint as theirs;

    for i in 0..=255u8 {
        let print: [u8; 20] =
            std::array::from_fn(|at| i.wrapping_mul(at as u8 + 1) ^ (at as u8) << 3);
        let groups = ours::fingerprint_groups(&print);
        assert_eq!(groups, theirs::fingerprint_groups(&print));
        let link = ours::fingerprint_link(&print);
        assert_eq!(link, theirs::fingerprint_link(&print));
        let words = ours::fingerprint_words(&print);
        assert_eq!(words, theirs::fingerprint_words(&print));
        for form in [&groups, &link, &words] {
            assert_eq!(theirs::parse_fingerprint(form), Ok(print), "{form}");
            assert_eq!(ours::parse_fingerprint(form), Ok(print), "{form}");
        }
        // A wrong word is the same to both.
        let wrong = words.replacen(' ', " zoo ", 1);
        let wrong = wrong.rsplit_once(' ').unwrap().0;
        let read = ours::parse_fingerprint(wrong);
        assert_eq!(
            read,
            theirs::parse_fingerprint(wrong).map_err(|_| core::FormatError::Malformed)
        );
    }
}
