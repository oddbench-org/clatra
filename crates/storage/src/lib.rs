//! Where the files of a storage lie and how to change them so that a crash
//! loses nothing. The crate knows no keys: it moves sealed bytes.
#![forbid(unsafe_code)]

mod change;
mod copies;
pub mod disk;
mod group;
mod journal;
pub mod layout;
mod log;
mod store;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

pub use change::{Changes, Outcome, Place, Signed, Update, Via};
pub use copies::Copies;
pub use group::Group;
pub use journal::Error;
pub use log::{Log, Records};
pub use store::{
    BlockFile, Listing, MAX_CHANGE_LEN, MAX_CONFIG_LEN, MAX_ENTRY_LEN, MAX_INVITATION_REQUEST_LEN,
    MAX_REQUEST_LEN, MAX_WAYS_LEN, Store,
};
