//! Damaged data must never cause a panic, and whatever is accepted must have
//! exactly one encoding. The reference implementation must accept the same.

use std::{fs, path::Path, sync::LazyLock};

use clatra_core::{
    config::{Config, DeviceState},
    entry::{EntryFile, EntryMeta},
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
    let others = vec![memory.encode(), state.encode()];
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

#[test]
fn deep_nesting_and_huge_lengths() {
    assert!(!is_accepted(&vec![0x81; 100_000]));
    for major in 0..8u8 {
        check(&[&[major << 5 | 27][..], &[0xff; 8]].concat());
        check(&[&[0x81, major << 5 | 27][..], &[0x7f; 8]].concat());
    }
}
