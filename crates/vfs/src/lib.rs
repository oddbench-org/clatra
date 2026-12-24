//! Connects the format, the storage on disk and the local state of a device.
#![forbid(unsafe_code)]

mod access;
// Until the switch nothing uses it but its tests.
#[cfg_attr(not(test), expect(dead_code))]
mod book;
mod check;
mod copies;
mod error;
mod group;
#[cfg(test)]
mod late;
mod members;
#[cfg_attr(not(test), expect(dead_code))]
mod notes;
#[cfg_attr(not(test), expect(dead_code))]
mod people;
mod read;
mod reencrypt;
mod requests;
pub mod state;
#[cfg(test)]
mod testing;
#[cfg(test)]
mod unsettled;
mod write;

pub use access::{Competing, Key, Notice, Offer, Storage, USUAL_ATTEMPTS};
pub use check::{Finding, Fix, Kind, Report, UNFINISHED};
pub use error::Error;
pub use group::{Group, MOST_GROUPED, NotStored};
pub use read::{Content, Dir, Item, Listing, Problem, Refused, Why};
pub use reencrypt::OldEntries;
pub use write::Edit;
