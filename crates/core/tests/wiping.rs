//! What the program gives back to the system holds no root any more. Another
//! program could find it there, or a file into which memory is moved out.
//!
//! One test only: the allocator looks at the whole process.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    collections::BTreeMap,
    slice,
    sync::Arc,
    sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
};

use clatra_core::{
    identity::Identity,
    people::{
        Change, ChangeFile, Draft, Id, Known, NewEntry, PublicKeys, Role, View, Wish, first_change,
        open_roots,
    },
};

struct Looking;

/// How each of the secrets begins. Zero for none. A map with so many begins to
/// move them from one block of memory to another.
static SECRETS: [AtomicU64; 14] = [const { AtomicU64::new(0) }; 14];
static FOUND: AtomicUsize = AtomicUsize::new(0);

// SAFETY: everything is passed on to the allocator of the system.
unsafe impl GlobalAlloc for Looking {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Zeroed, so that all of it can be read in the end.
        // SAFETY: the caller keeps the rules of `alloc`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        let secrets = SECRETS.each_ref().map(|secret| secret.load(Relaxed));
        if secrets != [0; SECRETS.len()] {
            // SAFETY: the block is still there, and nobody else uses it.
            let block = unsafe { slice::from_raw_parts(pointer, layout.size()) };
            let starts = block.windows(8);
            let starts = starts.map(|start| u64::from_ne_bytes(start.try_into().unwrap()));
            let found = starts.filter(|start| *start != 0 && secrets.contains(start));
            FOUND.fetch_add(found.count(), Relaxed);
        }
        // SAFETY: the pointer came from `alloc` above.
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Looking = Looking;

fn entry(who: &Identity, role: Role, mark: bool) -> NewEntry {
    NewEntry {
        keys: Arc::new(PublicKeys::of(who)),
        role,
        files: None,
        mark,
    }
}

#[test]
fn no_root_is_left_in_memory() {
    let (owner, me) = (Identity::generate(), Identity::generate());
    let made = first_change(&owner, vec![entry(&me, Role::Admin, true)], false).unwrap();
    let mut view = made.view;
    let mut changes: BTreeMap<Id, Change> = BTreeMap::new();
    let mut files: BTreeMap<Id, Vec<u8>> = BTreeMap::new();
    let mut take = |file: ChangeFile, change: Change, changes: &mut BTreeMap<Id, Change>| {
        let bytes = [&[0; ChangeFile::ROOM_IN_FRONT], file.bytes()].concat();
        files.insert(change.hash, bytes);
        changes.insert(change.hash, change);
        files.clone()
    };
    let mut files = take(made.file, made.change, &mut changes);
    let open = |view: &View, changes: &BTreeMap<Id, Change>, files: &BTreeMap<Id, Vec<u8>>| {
        open_roots(view, changes, &[&me], |change| files.get(change).cloned())
    };
    // The newest change hands on all others. It is made and opened while its
    // older roots are looked for.
    for number in 0..SECRETS.len() {
        let roots = open(&view, &changes, &files);
        assert_eq!(roots.changes().count(), number + 1);
        for (secret, change) in SECRETS.iter().zip(roots.changes()) {
            let start = roots.root(change).unwrap().expose().first_chunk().unwrap();
            secret.store(u64::from_ne_bytes(*start), Relaxed);
        }
        let known = Known {
            changes: &changes,
            files: &[],
            roots: &roots,
        };
        let made = Draft::new(known, &me, Wish::default()).and_then(Draft::sign);
        let made = made.unwrap();
        drop(roots);
        view = made.view;
        files = take(made.file, made.change, &mut changes);
    }
    drop(open(&view, &changes, &files));
    assert_eq!(FOUND.load(Relaxed), 0);

    // It would have been noticed.
    let roots = open(&view, &changes, &files);
    let not_wiped = SECRETS.iter().filter_map(|secret| {
        let is_it = |change: &&Id| {
            let start = roots.root(change).unwrap().expose().first_chunk().unwrap();
            u64::from_ne_bytes(*start) == secret.load(Relaxed)
        };
        let change = roots.changes().find(is_it)?;
        Some(roots.root(change).unwrap().expose().to_vec())
    });
    drop(not_wiped.collect::<Vec<_>>());
    assert_eq!(FOUND.load(Relaxed), SECRETS.len());
}
