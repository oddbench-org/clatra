//! Changes can have 64 MiB, and there can be a thousand of them. What opening
//! their roots and making the next one costs, in memory and in time.
//!
//! How long the largest take is measured only when asked for, in release code:
//!
//! ```text
//! cargo test --release --features unfinished-format -p clatra-core \
//!     --test large_changes -- --ignored --nocapture
//! ```
//!
//! The allocator counts for the whole process, so only one test runs at a time.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    collections::BTreeMap,
    sync::Arc,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    time::Instant,
};

use clatra_core::{
    identity::Identity,
    people::{
        Change, ChangeFile, Draft, Facts, FileRef, Headers, Id, Known, MAX_CHANGE_LEN, Made,
        NewEntry, Newer, PublicKeys, Role, View, Wish, first_change, open_roots,
    },
};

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

const MIB: usize = 1 << 20;

/// What it gives, and the most bytes reserved at one time.
fn cost<T>(what: &str, work: impl FnOnce() -> T) -> (T, usize) {
    let before = NOW.load(Relaxed);
    PEAK.store(before, Relaxed);
    let start = Instant::now();
    let done = work();
    let cost = PEAK.load(Relaxed) - before;
    println!(
        "{what}: {:?}, {:.1} MiB",
        start.elapsed(),
        cost as f64 / MIB as f64
    );
    (done, cost)
}

fn entry(keys: &Arc<PublicKeys>, role: Role) -> NewEntry {
    NewEntry {
        keys: keys.clone(),
        role,
        files: None,
        mark: false,
    }
}

fn header(number: usize) -> Id {
    let mut id = [3; 32];
    let spread = (number as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    id[..8].copy_from_slice(&spread.to_be_bytes());
    id
}

struct Storage {
    owner: Identity,
    daily: Identity,
    writer: Arc<PublicKeys>,
    writer_id: Id,
    changes: BTreeMap<Id, Change>,
    bytes: BTreeMap<Id, Vec<u8>>,
    files: Vec<FileRef>,
}

impl Storage {
    /// With one Editor and `viewers`.
    fn new(viewers: usize) -> Storage {
        let [owner, daily, writer] = [(); 3].map(|()| Identity::generate());
        let keys = |of: &Identity| Arc::new(PublicKeys::of(of));
        let mut others = vec![entry(&keys(&daily), Role::Admin)];
        others[0].mark = true;
        let writer_id = writer.id();
        let writer = keys(&writer);
        others.push(entry(&writer, Role::Editor));
        others.extend((0..viewers).map(|_| entry(&keys(&Identity::generate()), Role::Viewer)));
        let made = first_change(&owner, others, false).unwrap();
        let mut storage = Storage {
            owner,
            daily,
            writer,
            writer_id,
            changes: BTreeMap::new(),
            bytes: BTreeMap::new(),
            files: Vec::new(),
        };
        storage.take(made);
        storage
    }

    fn take(&mut self, made: Made) {
        let hash = made.change.hash;
        let bytes = [&[0; ChangeFile::ROOM_IN_FRONT], made.file.bytes()].concat();
        self.bytes.insert(hash, bytes);
        self.changes.insert(hash, made.change);
    }

    fn write(&mut self, count: usize) {
        let root = *self.changes.keys().next().unwrap();
        self.files = (0..count)
            .map(|number| FileRef {
                hash: header(number),
                signer: self.writer_id,
                root,
            })
            .collect();
    }

    fn view(&self) -> View {
        let facts = self.changes.values().map(Facts::from);
        let storage_id = self.changes.values().next().unwrap().storage_id;
        View::new(&storage_id, facts, &self.files).unwrap()
    }

    fn make(&self, by: &Identity, wish: Wish) -> Made {
        let read = |change: &Id| self.bytes.get(change).cloned();
        let files = Headers::All(&self.files);
        let known = Known::new(&self.changes, files, Newer::default(), &[by], read).unwrap();
        let draft = Draft::new(&known, by, wish).unwrap();
        let told = draft.effects().clone();
        draft.sign(&told).unwrap()
    }
}

fn removal(storage: &Storage) -> Wish {
    Wish {
        people: vec![entry(&storage.writer, Role::Nobody)],
        ..Wish::default()
    }
}

#[test]
fn one_large_file_at_a_time() {
    let mut storage = Storage::new(1);
    storage.write(3 * MIB / 32);
    // Two people remove the same Editor at the same time, and neither hands on
    // the root of the other.
    let mut len = 0;
    for (made, making) in [&storage.owner, &storage.daily].map(|by| {
        cost("making one of 3 MiB", || {
            storage.make(by, removal(&storage))
        })
    }) {
        len = made.file.bytes().len();
        assert!(len > 3 * MIB && making < 5 * len, "{making}");
        storage.take(made);
    }
    let view = storage.view();
    let mut reads = 0;
    let (roots, opening) = cost("opening two of 3 MiB", || {
        open_roots(&view, &storage.changes, &[&storage.daily], |change| {
            reads += 1;
            storage.bytes.get(change).cloned()
        })
    });
    assert_eq!((reads, roots.changes().count()), (2, 3));
    assert!(opening < len + len / 4, "{opening}");
}

#[test]
#[ignore = "for release code only"]
fn time_for_the_largest() {
    let mut storage = Storage::new(253);
    for _ in 1..1000 {
        let made = storage.make(&storage.daily, Wish::default());
        storage.take(made);
    }
    let len: usize = storage.bytes.values().map(Vec::len).sum();
    println!(
        "1000 changes, 256 members: {:.1} MiB",
        len as f64 / MIB as f64
    );
    let mut read = 0;
    let (view, _) = cost("rules", || storage.view());
    let (roots, _) = cost("opening", || {
        open_roots(&view, &storage.changes, &[&storage.daily], |change| {
            read += 1;
            storage.bytes.get(change).cloned()
        })
    });
    assert_eq!((read, roots.changes().count()), (1, 1000));
    drop(roots);
    cost("opening and making the next one", || {
        storage.make(&storage.daily, Wish::default())
    });

    let mut storage = Storage::new(0);
    storage.write((MAX_CHANGE_LEN - MIB) / 32);
    let (made, _) = cost("removal of 63 MiB", || {
        storage.make(&storage.daily, removal(&storage))
    });
    storage.take(made);
    let (view, _) = cost("rules", || storage.view());
    cost("opening", || {
        open_roots(&view, &storage.changes, &[&storage.daily], |change| {
            storage.bytes.get(change).cloned()
        })
    });
    cost("the next one", || {
        storage.make(&storage.daily, Wish::default())
    });
}
