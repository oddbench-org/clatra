//! Damaged data must never cause a panic, and whatever is accepted must have
//! exactly one encoding. The reference implementation must accept the same.

use std::{fs, path::Path, sync::Arc, sync::LazyLock};

use ciborium::Value as Cbor;
use clatra_core::{
    FormatError,
    config::{Config, DeviceState},
    entry::{EntryFile, EntryKind, EntryMeta},
    header::FileHeader,
    identity::Identity,
    memory::EntryMemory,
    people::{self, ChangeFile, KeyRing, PublicKeys, Start, WaysFile},
    request::Request,
    types::Secret,
};
use clatra_format_ref as reference;
use data_encoding::HEXLOWER;
use proptest::{prelude::*, sample::Index};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn check(bytes: &[u8]) {
    // The reference reads with a library, the core by itself.
    assert_eq!(
        Config::decode(bytes).is_ok(),
        reference::config::Config::decode(bytes).is_ok()
    );
    assert_eq!(
        EntryFile::decode(bytes).is_ok(),
        reference::entry::EntryFile::decode(bytes).is_ok()
    );
    assert_eq!(
        Request::decode(bytes).is_ok(),
        reference::request::Request::decode(bytes).is_ok()
    );
    if let Ok(v) = Config::decode(bytes) {
        assert_eq!(v.encode(), bytes);
    }
    if let Ok(v) = EntryFile::decode(bytes) {
        assert_eq!(v.encode(), bytes);
    }
    // It leaves out what is no longer needed, so the bytes can differ.
    if let Ok(v) = EntryMemory::decode(bytes) {
        assert_eq!(EntryMemory::decode(&v.encode()), Ok(v));
    }
    if let Ok(v) = DeviceState::decode(bytes) {
        assert_eq!(v.encode(), bytes);
    }
    if let Ok(v) = Request::decode(bytes) {
        assert_eq!(v.encode(), bytes);
    }
}

/// A memory with something in every list, and a file that another one replaced.
fn full_memory(entry: &[u8]) -> Vec<u8> {
    let mut entry = EntryFile::decode(entry).unwrap();
    let meta = EntryMeta::File {
        size: 0,
        mtime_ms: 0,
    };
    let mut memory = EntryMemory::default();
    memory.observe(&entry, &meta).unwrap();
    entry.header.file_id = [1; 16];
    entry.header.version += 1;
    memory.observe(&entry, &meta).unwrap();
    entry.header.version += 1;
    memory.reserve(&entry);
    memory.encode()
}

/// Valid encodings of every kind.
static VALID: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/v1");
    let load = |module: &str, field: &str| -> Vec<Vec<u8>> {
        let text = fs::read(dir.join(format!("{module}.json"))).unwrap();
        let vectors: Vec<Value> = serde_json::from_slice(&text).unwrap();
        vectors
            .iter()
            .filter_map(|v| v["expected"][field].as_str())
            .map(|h| HEXLOWER.decode(h.as_bytes()).unwrap())
            .collect()
    };
    let (configs, entries) = (load("config", "config"), load("header", "file"));
    let mut memory = EntryMemory::default();
    let meta = EntryMeta::Directory {
        dir_id: [1; 16],
        mtime_ms: 0,
    };
    memory
        .observe(&EntryFile::decode(&entries[0]).unwrap(), &meta)
        .unwrap();
    let state = DeviceState::of(&Config::decode(&configs[0]).unwrap());
    let requests = load("request", "request");
    let others = vec![memory.encode(), full_memory(&entries[0]), state.encode()];
    [configs, entries, requests, others].concat()
});

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4000))]

    #[test]
    fn random_bytes(bytes in prop::collection::vec(any::<u8>(), 0..200)) {
        check(&bytes);
    }

    #[test]
    fn damaged_valid_data(
        which in any::<Index>(),
        changes in prop::collection::vec((any::<Index>(), 0u8..4, any::<u8>()), 1..4),
        near_start in any::<bool>(),
    ) {
        let mut bytes = VALID[which.index(VALID.len())].clone();
        for (at, kind, byte) in changes {
            // Structure is mostly at the beginning; the rest is keys.
            let range = if near_start { bytes.len().min(150) } else { bytes.len() };
            if range == 0 {
                break;
            }
            let at = at.index(range);
            match kind {
                0 => bytes[at] = byte,
                1 => bytes.truncate(at),
                2 => bytes.insert(at, byte),
                _ => drop(bytes.remove(at)),
            }
        }
        check(&bytes);
    }
}

fn is_accepted(bytes: &[u8]) -> bool {
    check(bytes);
    Config::decode(bytes).is_ok()
        || EntryFile::decode(bytes).is_ok()
        || EntryMemory::decode(bytes).is_ok()
        || DeviceState::decode(bytes).is_ok()
        || Request::decode(bytes).is_ok()
}

#[test]
fn valid_data_is_accepted() {
    assert!(VALID.iter().all(|bytes| is_accepted(bytes)));
}

#[test]
fn missing_and_extra_fields_are_refused() {
    for bytes in VALID.iter() {
        let fields: Cbor = ciborium::from_reader(&bytes[..]).unwrap();
        let fields = fields.into_array().unwrap();
        let (mut short, mut long) = (fields.clone(), fields);
        short.pop();
        long.push(Cbor::Null);
        for fields in [short, long] {
            let mut bytes = Vec::new();
            ciborium::into_writer(&Cbor::Array(fields), &mut bytes).unwrap();
            assert!(!is_accepted(&bytes));
        }
    }
}

/// Where arrays begin in valid `bytes`, not looking into strings.
fn array_heads(bytes: &[u8]) -> Vec<usize> {
    let (mut heads, mut at) = (Vec::new(), 0);
    while at < bytes.len() {
        let (major, code) = (bytes[at] >> 5, bytes[at] & 0x1f);
        let extra = match code {
            24..28 => 1 << (code - 24),
            _ => 0,
        };
        let number = match extra {
            0 => usize::from(code),
            _ => bytes[at + 1..][..extra]
                .iter()
                .fold(0, |n, b| n << 8 | usize::from(*b)),
        };
        if major == 4 {
            heads.push(at);
        }
        at += 1 + extra;
        if major == 2 || major == 3 {
            at += number;
        }
    }
    heads
}

/// Only the count changes and not what follows, so nothing but the check of
/// the count can refuse it.
#[test]
fn every_wrong_count_is_refused() {
    for bytes in VALID.iter() {
        let mut heads = array_heads(bytes);
        if let Ok(entry) = EntryFile::decode(bytes) {
            let header = entry.header.encode();
            let start = bytes.windows(header.len()).position(|w| w == header);
            heads.extend(array_heads(&header).iter().map(|at| start.unwrap() + at));
        }
        for at in heads {
            for head in [bytes[at] - 1, bytes[at] + 1] {
                let mut bytes = bytes.clone();
                bytes[at] = head;
                assert!(!is_accepted(&bytes), "{head:x} at {at}");
            }
        }
    }
}

#[test]
fn a_byte_too_many_is_refused() {
    for bytes in VALID.iter() {
        assert!(!is_accepted(&[&bytes[..], &[0]].concat()));
        // Also after the header, which is a structure of its own.
        if EntryFile::decode(bytes).is_ok() {
            let mut entry: Cbor = ciborium::from_reader(&bytes[..]).unwrap();
            let header = entry.as_array_mut().unwrap()[0].as_bytes_mut().unwrap();
            header.push(0);
            let mut bytes = Vec::new();
            ciborium::into_writer(&entry, &mut bytes).unwrap();
            assert!(!is_accepted(&bytes));
        }
    }
}

/// Another version or suite is named as such, whatever follows it: its form is
/// not known. Without fields there is none.
#[test]
fn version_and_suite_are_told_before_other_faults() {
    let config = |bytes: &[u8]| Config::decode(bytes).err().unwrap();
    let request = |bytes: &[u8]| Request::decode(bytes).err().unwrap();
    let header = |bytes: &[u8]| FileHeader::decode(bytes).err().unwrap();
    let with_id = |fields: u8, suite: u8| [&[fields, 1, 0x50][..], &[0; 16], &[suite; 20]].concat();
    let damaged = |fields: u8, number: u8| [&[fields, number][..], &[0xff; 20]].concat();

    for decode in [&config as &dyn Fn(&[u8]) -> FormatError, &request] {
        assert_eq!(decode(&[0x82, 2, 0]), FormatError::UnknownVersion(2));
        assert_eq!(decode(&[0x80, 2]), FormatError::Malformed);
    }
    assert_eq!(config(&damaged(0x8e, 2)), FormatError::UnknownVersion(2));
    assert_eq!(request(&damaged(0x87, 2)), FormatError::UnknownVersion(2));

    // Another number of fields, and then the right one.
    assert_eq!(config(&with_id(0x8f, 7)), FormatError::UnknownSuite(7));
    assert_eq!(config(&with_id(0x8e, 7)), FormatError::UnknownSuite(7));
    assert_eq!(header(&[0x82, 7, 0]), FormatError::UnknownSuite(7));
    assert_eq!(header(&damaged(0x8d, 7)), FormatError::UnknownSuite(7));
    assert_eq!(header(&damaged(0x8c, 7)), FormatError::UnknownSuite(7));
    assert_eq!(header(&[0x80, 7]), FormatError::Malformed);
}

/// Each field of a header, one after the other, in a form that it must not
/// have. The rest is in order each time.
#[test]
fn header_with_one_wrong_field_is_refused() {
    let good = FileHeader {
        kind: EntryKind::File,
        root: [1; 32],
        file_id: [2; 16],
        parent_dir_id: [3; 16],
        enc_name_hash: [4; 32],
        version: 5,
        plain_len: 6,
        meta_enc: vec![7; 24 + 16 + 16],
        wrapped_file_key: vec![8; 24 + 32 + 16],
        merkle_root: [9; 32],
        signer: [10; 32],
    };
    let bytes = good.encode();
    assert_eq!(FileHeader::decode(&bytes), Ok(good));
    let fields: Cbor = ciborium::from_reader(&bytes[..]).unwrap();
    let fields = fields.into_array().unwrap();
    assert_eq!(fields.len(), 12);
    let refused = |fields: Vec<Cbor>, what: &str| {
        let mut bytes = Vec::new();
        ciborium::into_writer(&Cbor::Array(fields), &mut bytes).unwrap();
        let result = FileHeader::decode(&bytes);
        assert_eq!(result, Err(FormatError::Malformed), "{what}");
    };
    for (at, field) in fields.iter().enumerate() {
        let mut wrong = vec![Cbor::Null, Cbor::Text("x".into()), Cbor::Array(Vec::new())];
        match field {
            Cbor::Bytes(bytes) => {
                wrong.push(1.into());
                wrong.push(Cbor::Bytes(Vec::new()));
                wrong.push(Cbor::Bytes(bytes[1..].to_vec()));
                wrong.push(Cbor::Bytes([&bytes[..], &[0]].concat()));
            }
            _ => wrong.extend([(-1).into(), Cbor::Bytes(vec![1])]),
        }
        for wrong in wrong {
            let mut fields = fields.clone();
            fields[at] = wrong;
            refused(fields, &format!("field {at}"));
        }
        // Without the first one the kind stands for a suite.
        if at == 0 {
            continue;
        }
        let mut fields = fields.clone();
        let removed = fields.remove(at);
        refused(fields.clone(), &format!("without field {at}"));
        fields.insert(at, removed.clone());
        fields.insert(at, removed);
        refused(fields, &format!("field {at} twice"));
    }
    for kind in [0, 4] {
        let mut fields = fields.clone();
        fields[1] = kind.into();
        refused(fields, "kind");
    }
    // The form before: the number of an epoch, and a counter after the length.
    let mut earlier = fields.clone();
    earlier[2] = 1.into();
    refused(earlier.clone(), "epoch");
    earlier.insert(8, 0.into());
    refused(earlier, "form of an earlier version");
}

/// A file of the next form with everything that is needed to read it.
struct OfAccess {
    kind: &'static str,
    storage_id: [u8; 16],
    ring: KeyRing,
    stem: String,
    bytes: Vec<u8>,
}

impl OfAccess {
    /// Reads `bytes` as if they lay under their right name.
    fn read(&self, bytes: &[u8]) -> Result<(), FormatError> {
        let hash = Sha256::digest(bytes).into();
        match self.kind {
            "config" => {
                let _ = Start::read(bytes);
                let buffer = [&[0; ChangeFile::ROOM_IN_FRONT][..], bytes].concat();
                let mut file = ChangeFile::read(buffer, &hash, &self.storage_id)?;
                let result = file.check(&self.ring).map(drop);
                assert!(file.bytes() == bytes);
                result
            }
            "ways" => WaysFile::read(bytes, &hash, &self.storage_id, &self.ring).map(drop),
            _ => people::Request::read(bytes, &self.storage_id, &self.stem).map(drop),
        }
    }
}

static OF_ACCESS: LazyLock<Vec<OfAccess>> = LazyLock::new(|| {
    let hex = |v: &Value| HEXLOWER.decode(v.as_str()?.as_bytes()).ok();
    let mut all = Vec::new();
    for (kind, signer, file) in [
        ("config", "signer_identity", "change"),
        ("ways", "identity", "ways_file"),
        ("request", "identity", "request"),
    ] {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/next");
        let text = fs::read(dir.join(format!("{kind}.json"))).unwrap();
        let vectors: Vec<Value> = serde_json::from_slice(&text).unwrap();
        for v in &vectors {
            let Some(bytes) = hex(&v["expected"][file]) else {
                continue;
            };
            let seed = hex(&v["inputs"][signer]).unwrap().try_into().unwrap();
            let signer = Identity::from_seed(&Secret::from_bytes(seed));
            let mut ring = KeyRing::default();
            ring.insert(Arc::new(PublicKeys::of(&signer)));
            let name = v["expected"]["file_name"].as_str().unwrap();
            all.push(OfAccess {
                kind,
                storage_id: hex(&v["inputs"]["vault_id"]).unwrap().try_into().unwrap(),
                ring,
                stem: name.split('.').next().unwrap().into(),
                bytes,
            });
        }
    }
    all
});

#[test]
fn files_of_access_are_accepted_whole_only() {
    for file in &*OF_ACCESS {
        assert_eq!(file.read(&file.bytes), Ok(()));
        // Two of them are as long as they may be.
        let one_more = file.read(&[&file.bytes[..], &[0]].concat());
        let refused = [FormatError::Malformed, FormatError::TooLarge];
        assert!(refused.contains(&one_more.unwrap_err()));
        let len = file.bytes.len();
        // Structure is at both ends, and in between are keys.
        for cut in (0..len.min(120)).chain(len - 3400..len) {
            let result = file.read(&file.bytes[..cut]);
            assert_eq!(result, Err(FormatError::Malformed), "{} {cut}", file.kind);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(3000))]

    #[test]
    fn damaged_files_of_access_are_refused(
        which in any::<Index>(),
        changes in prop::collection::vec((any::<Index>(), 0u8..4, any::<u8>()), 1..4),
        near_start in any::<bool>(),
    ) {
        let file = &OF_ACCESS[which.index(OF_ACCESS.len())];
        let mut bytes = file.bytes.clone();
        for (at, kind, byte) in changes {
            let range = if near_start { bytes.len().min(150) } else { bytes.len() };
            if range == 0 {
                break;
            }
            let at = at.index(range);
            match kind {
                0 => bytes[at] = byte,
                1 => bytes.truncate(at),
                2 => bytes.insert(at, byte),
                _ => drop(bytes.remove(at)),
            }
        }
        // The signature covers all of it.
        prop_assert_eq!(file.read(&bytes).is_ok(), bytes == file.bytes);
    }

    #[test]
    fn random_bytes_are_no_file_of_access(
        which in any::<Index>(),
        bytes in prop::collection::vec(any::<u8>(), 0..200),
    ) {
        prop_assert!(OF_ACCESS[which.index(OF_ACCESS.len())].read(&bytes).is_err());
    }
}

#[test]
fn deep_nesting_and_huge_lengths() {
    assert!(!is_accepted(&vec![0x81; 100_000]));
    for major in 0..8u8 {
        check(&[&[major << 5 | 27][..], &[0xff; 8]].concat());
        check(&[&[0x81, major << 5 | 27][..], &[0x7f; 8]].concat());
    }
}
