//! What a stranger puts into the folder must not cost much memory before it is
//! refused, however many items it claims or has.
//!
//! Not tested, because it does not hold: a configuration full of valid members
//! costs about ten times its length, since their keys are kept unpacked.
//!
//! One test only: the allocator counts for the whole process.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    fs,
    path::Path,
    sync::Arc,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

use ciborium::Value;
use clatra_core::{
    FormatError,
    config::{Config, DeviceState},
    entry::EntryFile,
    header::FileHeader,
    identity::Identity,
    memory::EntryMemory,
    people::{ChangeFile, KeyRing, NewChange, NewEntry, PublicKeys, Request, Role, WaysFile},
};
use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};

struct Counting;

static NOW: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: everything is passed on to the allocator of the system.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let now = NOW.fetch_add(layout.size(), Relaxed) + layout.size();
        PEAK.fetch_max(now, Relaxed);
        // SAFETY: the caller keeps the rules of `alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        NOW.fetch_sub(layout.size(), Relaxed);
        // SAFETY: the pointer came from `alloc` above.
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The most bytes reserved at one time while `read` refuses its input.
fn cost<T>(read: impl FnOnce() -> Result<T, FormatError>) -> usize {
    cost_of(FormatError::Malformed, read)
}

fn cost_of<T>(error: FormatError, read: impl FnOnce() -> Result<T, FormatError>) -> usize {
    let before = NOW.load(Relaxed);
    PEAK.store(before, Relaxed);
    assert_eq!(read().err(), Some(error));
    PEAK.load(Relaxed) - before
}

const STORAGE: [u8; 16] = [7; 16];

fn read_change(file: &[u8]) -> ChangeFile {
    let buffer = [&[0; ChangeFile::ROOM_IN_FRONT], file].concat();
    ChangeFile::read(buffer, &Sha256::digest(file).into(), &STORAGE).unwrap()
}

/// A change with this body in the right outer form, not signed.
fn change_with(body: &Value) -> ChangeFile {
    let mut inner = Vec::new();
    ciborium::into_writer(body, &mut inner).unwrap();
    let fields = [
        1.into(),
        Value::Bytes(STORAGE.to_vec()),
        Value::Bytes(vec![1; 32]),
        Value::Bytes(inner),
        Value::Bytes(vec![0; 3373]),
    ];
    let mut bytes = Vec::new();
    ciborium::into_writer(&Value::Array(fields.into()), &mut bytes).unwrap();
    read_change(&bytes)
}

const MIB: usize = 1 << 20;

/// An array of `count` times the same small number.
fn small_items(item: u8, count: usize) -> Vec<u8> {
    let mut bytes = vec![item; 5 + count];
    bytes[0] = 0x9a;
    bytes[1..5].copy_from_slice(&(count as u32).to_be_bytes());
    bytes
}

/// A genuine configuration with another list of slots or of earlier roots.
fn config_with(slots: Option<Vec<Value>>, roots: Option<Vec<Value>>) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/v1/config.json");
    let vectors: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    let config = vectors[0]["expected"]["config"].as_str().unwrap();
    let config = HEXLOWER.decode(config.as_bytes()).unwrap();
    let mut config: Value = ciborium::from_reader(&config[..]).unwrap();
    let fields = config.as_array_mut().unwrap();
    if let Some(slots) = slots {
        let member = &mut fields[8].as_array_mut().unwrap()[0];
        member.as_array_mut().unwrap()[2] = Value::Array(slots);
    }
    if let Some(roots) = roots {
        fields[9] = Value::Array(roots);
    }
    let mut bytes = Vec::new();
    ciborium::into_writer(&config, &mut bytes).unwrap();
    bytes
}

#[test]
fn refusing_costs_little_memory() {
    // Each begins with the number of its version or suite.
    let items = small_items(1, 32 * MIB);
    let header = small_items(2, 32 * MIB);
    let mut costs = vec![
        ("header", cost(|| FileHeader::decode(&header))),
        ("entry", cost(|| EntryFile::decode(&items))),
        ("configuration", cost(|| Config::decode(&items))),
        ("memory", cost(|| EntryMemory::decode(&items))),
        ("state", cost(|| DeviceState::decode(&items))),
    ];
    drop(items);

    let mut entry = vec![0x84, 0x5a];
    entry.extend((header.len() as u32).to_be_bytes());
    entry.extend(header);
    entry.extend([0x40, 0xf6, 0x40]);
    costs.push(("header in an entry", cost(|| EntryFile::decode(&entry))));
    drop(entry);

    // Lists of short items where long ones are expected.
    let nothing = || Value::Bytes(Vec::new());
    let slot = Value::Array(vec![4.into(), nothing(), nothing()]);
    let config = config_with(Some(vec![slot; MIB / 4]), None);
    costs.push(("short slots", cost(|| Config::decode(&config))));
    let config = config_with(None, Some(vec![nothing(); MIB]));
    costs.push(("short roots", cost(|| Config::decode(&config))));

    // Changes: the same in each list of the body.
    let ring = KeyRing::default();
    let list = |item: Value| Value::Array(vec![item; MIB / 4]);
    let short = |fields| Value::Array(vec![nothing(); fields]);
    let root = |wraps| {
        Value::Array(vec![
            Value::Bytes(vec![0; 32]),
            nothing(),
            Value::Null,
            wraps,
        ])
    };
    let none = || Value::Array(Vec::new());
    for (what, people, wraps) in [
        ("short people", list(short(5)), none()),
        ("short wrappings", none(), list(short(3))),
        ("no people but numbers", list(1.into()), none()),
    ] {
        let body = Value::Array(vec![people, nothing(), root(wraps), Value::Null]);
        let mut change = change_with(&body);
        costs.push((what, cost(|| change.check(&ring))));
    }
    let long = vec![1; 33 * MIB];
    let name = Sha256::digest(&long[..]).into();
    let ways = cost_of(FormatError::TooLarge, || {
        WaysFile::read(&long, &name, &STORAGE, &ring)
    });
    costs.push(("ways", ways));
    let request = cost_of(FormatError::TooLarge, || Request::read(&long, &STORAGE, ""));
    costs.push(("request", request));
    drop(long);

    println!("{costs:?}");
    for (what, cost) in costs {
        assert!(cost < MIB, "{what}: {cost} bytes");
    }

    // What somebody has written down who did not sign it is not even copied.
    // Unpacked, the keys would take ten times as much as the file.
    let people = (0..100).map(|_| NewEntry {
        keys: Arc::new(PublicKeys::of(&Identity::generate())),
        role: Role::Editor,
        files: None,
        mark: false,
    });
    let me = Identity::generate();
    let known = (0..MIB / 32).map(|n| *Sha256::digest(n.to_be_bytes()).as_ref());
    let new = NewChange {
        storage_id: STORAGE,
        people: people.collect(),
        known: known.collect(),
        older: [].into(),
        to: vec![Arc::new(PublicKeys::of(&me))],
        padding: None,
    };
    let mut bytes = new.sign(&me).unwrap().0.bytes().to_vec();
    *bytes.last_mut().unwrap() ^= 1;
    let mut ring = KeyRing::default();
    ring.insert(Arc::new(PublicKeys::of(&me)));
    let mut change = read_change(&bytes);
    let cost = cost_of(FormatError::BadSignature, || change.check(&ring));
    println!("{cost} bytes for a change of {}", bytes.len());
    // Most of it is the unpacked key of the signer.
    assert!(cost < bytes.len() / 8);
}
