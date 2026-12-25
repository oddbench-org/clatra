//! What the program gives back to the system holds no recovery key and no password.
//! Another program could find it there, or a file into which memory is moved out.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    ptr, slice,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

use clatra_core::types::Secret;

#[allow(dead_code, reason = "the program needs more of it")]
#[path = "../src/secret.rs"]
mod secret;

/// In place of the one of the program, which needs all the rest.
mod failure {
    #[derive(Debug)]
    pub struct Failure;

    impl Failure {
        pub fn new(_: impl Into<String>) -> Failure {
            Failure
        }
    }

    impl From<std::io::Error> for Failure {
        fn from(_: std::io::Error) -> Failure {
            Failure
        }
    }
}

struct Keeping;

/// Blocks that were given back, with their lengths, and still as they were.
static KEPT: [(AtomicUsize, AtomicUsize); 1 << 14] =
    [const { (AtomicUsize::new(0), AtomicUsize::new(0)) }; 1 << 14];
static COUNT: AtomicUsize = AtomicUsize::new(0);

// SAFETY: everything is passed on to the allocator of the system.
unsafe impl GlobalAlloc for Keeping {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Zeroed, so that all of it can be read in the end.
        // SAFETY: the caller keeps the rules of `alloc`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // Never given back to the system: the tests here are short.
        if let Some((place, len)) = KEPT.get(COUNT.fetch_add(1, Relaxed)) {
            len.store(layout.size(), Relaxed);
            place.store(pointer.expose_provenance(), Relaxed);
        }
    }
}

#[global_allocator]
static ALLOCATOR: Keeping = Keeping;

/// How often six bytes of the secret in a row are in one of the first `count` blocks.
fn left(secret: &[u8], count: usize) -> usize {
    assert!(count < KEPT.len(), "{count}");
    let blocks = KEPT[..count].iter().filter_map(|(place, len)| {
        // Another test can be giving it back right now.
        let place = ptr::with_exposed_provenance(match place.load(Relaxed) {
            0 => return None,
            place => place,
        });
        // SAFETY: the block is still there, and nobody else uses it.
        Some(unsafe { slice::from_raw_parts::<u8>(place, len.load(Relaxed)) })
    });
    let parts = blocks.flat_map(|block| block.windows(6));
    let is_of_it = |part: &&[u8]| secret.windows(6).any(|of_it| of_it == *part);
    parts.filter(is_of_it).count()
}

#[test]
fn recovery_key_leaves_no_copy() {
    let key = Secret::<32>::random();
    let text = secret::format_recovery(&key);
    let line = [text.as_str(), "\n"].concat();
    let typed = secret::typed_line(&mut line.as_bytes()).unwrap().unwrap();
    let read = secret::first_line(line.as_bytes()).unwrap();
    for text in [typed, read] {
        let again = secret::parse_recovery(&text).unwrap();
        assert_eq!(again.expose(), key.expose());
    }
    let count = COUNT.load(Relaxed);
    assert!(count > 0);
    // What comes now is not looked at.
    let digits = text.replace(' ', "");
    for form in [key.expose(), text.as_bytes(), digits.as_bytes()] {
        assert_eq!(left(form, count), 0);
    }
    // It is found where it is.
    drop(line);
    assert!(left(text.as_bytes(), COUNT.load(Relaxed)) > 0);
}
