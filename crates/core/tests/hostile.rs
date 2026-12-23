//! Damaged data must never cause a panic, and whatever is accepted must have
//! exactly one encoding. The reference implementation must accept the same.

use std::{fs, path::Path, sync::LazyLock};

use clatra_core::{
    FormatError,
    config::{Config, DeviceState},
    entry::{EntryFile, EntryMeta},
    header::FileHeader,
    memory::EntryMemory,
    request::Request,
};
use clatra_format_ref as reference;
use data_encoding::HEXLOWER;
use proptest::{prelude::*, sample::Index};
use serde_json::Value;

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
    if let Ok(v) = EntryMemory::decode(bytes) {
        assert_eq!(v.encode(), bytes);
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
        let fields: ciborium::Value = ciborium::from_reader(&bytes[..]).unwrap();
        let fields = fields.into_array().unwrap();
        let (mut short, mut long) = (fields.clone(), fields);
        short.pop();
        long.push(ciborium::Value::Null);
        for fields in [short, long] {
            let mut bytes = Vec::new();
            ciborium::into_writer(&ciborium::Value::Array(fields), &mut bytes).unwrap();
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
            let mut entry: ciborium::Value = ciborium::from_reader(&bytes[..]).unwrap();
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

    // Fifteen fields and not fourteen, and then the right number.
    assert_eq!(config(&with_id(0x8f, 7)), FormatError::UnknownSuite(7));
    assert_eq!(config(&with_id(0x8e, 7)), FormatError::UnknownSuite(7));
    assert_eq!(header(&[0x82, 7, 0]), FormatError::UnknownSuite(7));
    assert_eq!(header(&damaged(0x8d, 7)), FormatError::UnknownSuite(7));
    assert_eq!(header(&[0x80, 7]), FormatError::Malformed);
}

#[test]
fn deep_nesting_and_huge_lengths() {
    assert!(!is_accepted(&vec![0x81; 100_000]));
    for major in 0..8u8 {
        check(&[&[major << 5 | 27][..], &[0xff; 8]].concat());
        check(&[&[0x81, major << 5 | 27][..], &[0x7f; 8]].concat());
    }
}
