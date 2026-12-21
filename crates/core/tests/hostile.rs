//! Damaged data must never cause a panic, and whatever is accepted must have
//! exactly one encoding.

use std::{fs, path::Path, sync::LazyLock};

use clatra_core::{
    config::{Config, DeviceState},
    entry::{EntryFile, EntryMeta},
    memory::EntryMemory,
    request::Request,
};
use data_encoding::HEXLOWER;
use proptest::{prelude::*, sample::Index};
use serde_json::Value;

fn check(bytes: &[u8]) {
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
    let mut state = DeviceState::of(&Config::decode(&configs[0]).unwrap());
    state.rejected.insert([1; 32], [[2; 32], [3; 32]].into());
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

#[test]
fn valid_data_is_accepted() {
    for bytes in VALID.iter() {
        let accepted = Config::decode(bytes).is_ok()
            || EntryFile::decode(bytes).is_ok()
            || EntryMemory::decode(bytes).is_ok()
            || DeviceState::decode(bytes).is_ok()
            || Request::decode(bytes).is_ok();
        assert!(accepted);
        check(bytes);
    }
}

#[test]
fn deep_nesting_and_huge_lengths() {
    check(&vec![0x81; 100_000]);
    for major in 0..8u8 {
        check(&[&[major << 5 | 27][..], &[0xff; 8]].concat());
        check(&[&[0x81, major << 5 | 27][..], &[0x7f; 8]].concat());
    }
}
