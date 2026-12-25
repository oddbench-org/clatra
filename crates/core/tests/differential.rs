//! The core and the reference implementation must understand each other.

use clatra_core as core;
use clatra_format_ref as reference;

/// Writes a storage with one entry using one crate and returns plain bytes.
///
/// The crates differ in how they take the name of a root, the `$change`, and in
/// what wraps the key of a file and signs its header.
macro_rules! write_storage {
    ($lib:ident, $wrap:expr, $sign:expr, $change:expr $(, $padding:expr)?) => {{
        use $lib::{
            Secret,
            config::{Member, create_vault, rotate},
            entry::{EntryFile, EntryKind, EntryMeta, seal_meta},
            header::{FileHeader, leaf_hash, merkle_root},
            names::{encrypt_name, shorten},
            slots::{Identity, SlotPayload, seal_recovery_slot},
        };
        let recovery = Secret::random();
        let me = SlotPayload {
            root: Secret::random(),
            identity: Identity::generate(),
        };
        let first = Member {
            verifying_key: me.identity.signing.verifying_key(),
            kem_public: me.identity.kem.public_key(),
            slots: vec![seal_recovery_slot(&recovery, &me)],
        };
        let created = create_vault($($padding,)? first, &me);
        let (rotated, root) = rotate(&created, &me, &[]).unwrap();

        let dir = rotated.vault_id;
        let enc =
            encrypt_name(&rotated.name_key(&root).unwrap(), &dir, &"имя ".repeat(20)).unwrap();
        let (file_id, file_key) = ([3; 16], Secret::random());
        let block = $lib::blocks::seal_block(&file_key, &file_id, 0, b"content");
        let leaves = vec![leaf_hash(&block)];
        let header = FileHeader {
            kind: EntryKind::File,
            root: $change,
            file_id,
            parent_dir_id: dir,
            enc_name_hash: {
                use sha2::Digest;
                sha2::Sha256::digest(&enc).into()
            },
            version: 1,
            plain_len: 7,
            meta_enc: seal_meta(
                &file_key,
                &file_id,
                &EntryMeta::File {
                    size: 7,
                    mtime_ms: -1,
                },
            )
            .unwrap(),
            wrapped_file_key: $wrap(&me.identity, &root, &dir, &file_id, &file_key),
            merkle_root: merkle_root(&leaves),
            signer: me.identity.id(),
        };
        let disk_name = shorten(&enc).unwrap();
        let entry = EntryFile {
            signature: $sign(&me.identity, &root, &dir, &header),
            header,
            long_name: Some(enc),
            leaves,
        };
        Storage {
            recovery: *recovery.expose(),
            created: created.encode(),
            rotated: rotated.encode(),
            disk_name,
            entry: entry.encode(),
            block,
        }
    }};
}

/// Reads it with the other crate, starting from the recovery key only.
macro_rules! read_storage {
    ($lib:ident, $open:expr, $root_keys:expr, $storage:expr) => {{
        use $lib::{
            Secret,
            config::{Config, Trust, verify_successor},
            entry::EntryMeta,
            header::unwrap_file_key,
            slots::open_recovery_slot,
        };
        let s: Storage = $storage;
        let created = Config::decode(&s.created).unwrap();
        let cfg = Config::decode(&s.rotated).unwrap();
        assert_eq!(verify_successor(&created, &cfg), Ok(()));
        let recovery = Secret::from_bytes(s.recovery);
        let me = open_recovery_slot(&recovery, &cfg.members[0].slots[0]).unwrap();
        assert_eq!(cfg.open(&me), Ok(Trust::SignedBySelf));

        let (entry, name, meta) =
            $open(&cfg, &me.root, &cfg.vault_id, &s.disk_name, &s.entry).unwrap();
        assert_eq!(name, "имя ".repeat(20));
        assert_eq!(
            meta,
            EntryMeta::File {
                size: 7,
                mtime_ms: -1
            }
        );
        let h = &entry.header;
        let keys = $root_keys(&me.root, &cfg.vault_id);
        let key = unwrap_file_key(&keys, &h.file_id, &h.wrapped_file_key).unwrap();
        let block = $lib::blocks::open_block(&key, &h.file_id, 0, &s.block);
        assert_eq!(block.unwrap(), b"content");
    }};
}

struct Storage {
    recovery: [u8; 32],
    created: Vec<u8>,
    rotated: Vec<u8>,
    disk_name: String,
    entry: Vec<u8>,
    block: Vec<u8>,
}

/// Of the second epoch.
fn core_root_keys(root: &core::Secret<32>, storage_id: &[u8; 16]) -> core::access::RootKeys {
    core::access::RootKeys::of(root, storage_id, core::access::change_of_epoch(1))
}

fn reference_root_keys(
    root: &reference::Secret<32>,
    vault_id: &[u8; 16],
) -> reference::keys::RootKeys {
    reference::keys::RootKeys::of(root, vault_id)
}

fn core_wrap(
    me: &core::slots::Identity,
    root: &core::Secret<32>,
    storage_id: &[u8; 16],
    file_id: &[u8; 16],
    file_key: &core::Secret<32>,
) -> Vec<u8> {
    let keys = core_root_keys(root, storage_id);
    let writer = core::access::Writer::new(me, &keys);
    core::header::wrap_file_key(&writer, file_id, file_key)
}

fn core_sign(
    me: &core::slots::Identity,
    root: &core::Secret<32>,
    storage_id: &[u8; 16],
    header: &core::header::FileHeader,
) -> Vec<u8> {
    let keys = core_root_keys(root, storage_id);
    let writer = core::access::Writer::new(me, &keys);
    core::header::sign_header(header, storage_id, &writer)
}

fn reference_wrap(
    _: &reference::slots::Identity,
    root: &reference::Secret<32>,
    vault_id: &[u8; 16],
    file_id: &[u8; 16],
    file_key: &reference::Secret<32>,
) -> Vec<u8> {
    let keys = reference_root_keys(root, vault_id);
    reference::header::wrap_file_key(&keys, file_id, file_key)
}

fn reference_sign(
    me: &reference::slots::Identity,
    _: &reference::Secret<32>,
    vault_id: &[u8; 16],
    header: &reference::header::FileHeader,
) -> Vec<u8> {
    reference::header::sign_header(header, vault_id, &me.signing)
}

#[test]
fn reference_reads_core() {
    read_storage!(
        reference,
        reference::entry::open_entry,
        reference_root_keys,
        write_storage!(
            core,
            core_wrap,
            core_sign,
            core::access::change_of_epoch(1),
            false
        )
    );
}

#[test]
fn core_reads_reference() {
    // It asks an interface for what the reference is given.
    let open = |cfg: &_, root: &_, dir_id: &_, name: &str, bytes: &[u8]| {
        let access = core::config::EpochAccess::new(cfg, root)?;
        core::entry::open_entry(&access, dir_id, name, bytes)
    };
    read_storage!(
        core,
        open,
        core_root_keys,
        write_storage!(
            reference,
            reference_wrap,
            reference_sign,
            reference::config::root_of_epoch(1)
        )
    );
}

/// A request written by one crate, and the fingerprint in each of its forms.
macro_rules! write_request {
    ($lib:ident, $name:expr) => {{
        use $lib::{
            Secret,
            fingerprint::{fingerprint_groups, fingerprint_link, fingerprint_words},
            request::Request,
            slots::Identity,
        };
        let seed: [u8; 96] =
            std::array::from_fn(|i| i as u8 ^ $name.map_or(0, |n: &str| n.len() as u8));
        let identity = Identity::from_seed(&Secret::from_bytes(seed));
        let request = Request::new([5; 16], &identity, 77, $name).unwrap();
        let print = request.fingerprint();
        let forms = [
            fingerprint_groups(&print),
            fingerprint_link(&print),
            fingerprint_words(&print),
        ];
        (request.encode(), request.stem(), print, forms)
    }};
}

macro_rules! read_request {
    ($lib:ident, $written:expr) => {{
        use $lib::{fingerprint::parse_fingerprint, request::open_request};
        let (bytes, stem, print, forms) = $written;
        let request = open_request(&bytes, &[5; 16], &stem).unwrap();
        assert_eq!(request.encode(), bytes);
        assert_eq!(request.fingerprint(), print);
        for form in forms {
            assert_eq!(parse_fingerprint(&form), Ok(print), "{form}");
        }
        assert!(open_request(&bytes, &[6; 16], &stem).is_err());
    }};
}

#[test]
fn requests_and_fingerprints_agree() {
    for name in [None, Some("Anna"), Some("имя без проверки")] {
        let (by_core, by_reference) = (write_request!(core, name), write_request!(reference, name));
        assert_eq!(by_core, by_reference);
        read_request!(reference, by_core);
        read_request!(core, by_reference);
    }
    // Every bit of a fingerprint, in words.
    for i in 0..=255u8 {
        let print: [u8; 20] =
            std::array::from_fn(|at| i.wrapping_mul(at as u8 + 1) ^ (at as u8) << 3);
        let words = core::fingerprint::fingerprint_words(&print);
        assert_eq!(words, reference::fingerprint::fingerprint_words(&print));
        assert_eq!(reference::fingerprint::parse_fingerprint(&words), Ok(print));
        assert_eq!(core::fingerprint::parse_fingerprint(&words), Ok(print));
        // A wrong word is the same to both.
        let wrong = words.replacen(' ', " zoo ", 1);
        let wrong = wrong.rsplit_once(' ').unwrap().0;
        let read = core::fingerprint::parse_fingerprint(wrong);
        assert_eq!(
            read,
            reference::fingerprint::parse_fingerprint(wrong)
                .map_err(|_| core::FormatError::Malformed)
        );
    }
}
