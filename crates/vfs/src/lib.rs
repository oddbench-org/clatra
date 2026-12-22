//! Connects the format, the storage on disk and the local state of a device.
#![forbid(unsafe_code)]

mod access;
mod branches;
mod check;
mod copies;
mod error;
mod group;
#[cfg(test)]
mod late;
mod members;
mod read;
mod requests;
pub mod state;
#[cfg(test)]
mod testing;
mod write;

pub use access::{AfterLeft, Key, Notice, Offer, Storage, USUAL_ATTEMPTS};
pub use branches::{LeftVersions, OldEntries, OwnChange};
pub use check::{Finding, Fix, Kind, Report, UNFINISHED};
pub use error::Error;
pub use group::{Group, MOST_GROUPED, NotStored};
pub use members::SignedAgain;
pub use read::{Content, Dir, Item, Listing, Problem, Refused, Why};
pub use requests::{
    Asking, Asks, MOST_READ, Requests, leave_request, own_request, withdraw_request,
};
pub use write::Edit;
