//! Where the files of a storage lie and how to change them so that a crash
//! loses nothing. The crate knows no keys: it moves sealed bytes.
#![forbid(unsafe_code)]

pub mod disk;
pub mod layout;
mod store;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

pub use store::{BlockFile, Listing, MAX_CONFIG_LEN, MAX_ENTRY_LEN, Store};
