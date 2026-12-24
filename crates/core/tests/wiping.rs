//! What the program gives back to the system holds no root any more. Another
//! program could find it there, or a file into which memory is moved out.
//!
//! One test only: the allocator looks at the whole process.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    collections::BTreeMap,
    ptr, slice,
    sync::Arc,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

use clatra_core::{
    identity::Identity,
    people::{
        Change, ChangeFile, Draft, Effects, Headers, Id, Known, NewEntry, Newer, PublicKeys, Role,
        View, Wish, first_change, open_roots,
    },
    types::Secret,
};

struct Keeping;

/// Blocks that were given back, with their lengths, and still as they were: a
/// root that is new is known only when its change is there.
static KEPT: [(AtomicUsize, AtomicUsize); 1 << 14] =
    [const { (AtomicUsize::new(0), AtomicUsize::new(0)) }; 1 << 14];
static COUNT: AtomicUsize = AtomicUsize::new(0);

// SAFETY: everything is passed on to the allocator of the system, in the end.
unsafe impl GlobalAlloc for Keeping {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Zeroed, so that all of it can be read in the end.
        // SAFETY: the caller keeps the rules of `alloc`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // Never given back to the system: the test is short.
        if let Some((place, len)) = KEPT.get(COUNT.fetch_add(1, Relaxed)) {
            place.store(pointer.expose_provenance(), Relaxed);
            len.store(layout.size(), Relaxed);
        }
    }
}

#[global_allocator]
static ALLOCATOR: Keeping = Keeping;

/// How often the start of one of these is in what was given back.
fn left(secrets: &[u64]) -> usize {
    let count = COUNT.load(Relaxed);
    assert!(count < KEPT.len(), "{count}");
    let blocks = KEPT[..count].iter().map(|(place, len)| {
        let place = ptr::with_exposed_provenance(place.load(Relaxed));
        // SAFETY: the block is still there, and nobody else uses it.
        unsafe { slice::from_raw_parts::<u8>(place, len.load(Relaxed)) }
    });
    let starts = blocks.flat_map(|block| block.windows(8));
    let starts = starts.map(|start| u64::from_ne_bytes(start.try_into().unwrap()));
    starts.filter(|start| secrets.contains(start)).count()
}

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
    let start_of = |root: &Secret<32>| u64::from_ne_bytes(*root.expose().first_chunk().unwrap());
    // The newest change hands on all others. A map with so many begins to move
    // them from one block of memory to another.
    for _ in 0..14 {
        let read = |change: &Id| files.get(change).cloned();
        let headers = Headers::All(&[]);
        let known = Known::new(&changes, headers, Newer::default(), &[&me], read).unwrap();
        let draft = Draft::new(&known, &me, Wish::default()).unwrap();
        let made = draft.sign(&Effects::default()).unwrap();
        view = made.view;
        files = take(made.file, made.change, &mut changes);
    }
    let roots = open(&view, &changes, &files);
    let all = roots.changes().map(|change| roots.root(change).unwrap());
    let secrets: Vec<u64> = all.map(start_of).collect();
    assert_eq!(secrets.len(), 15);
    drop(roots);
    assert_eq!(left(&secrets), 0);

    // It would have been noticed, of the newest one too.
    let roots = open(&view, &changes, &files);
    let newest = view.kept().next().unwrap();
    drop(roots.root(newest).unwrap().expose().to_vec());
    assert_eq!(left(&secrets), 1);
}
