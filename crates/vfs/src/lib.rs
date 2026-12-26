//! Connects the format, the storage on disk and the local state of a device.
#![forbid(unsafe_code)]

mod access;
mod book;
mod check;
mod copies;
mod error;
mod group;
mod headers;
#[cfg(test)]
mod late;
#[cfg(test)]
mod left_out;
mod members;
mod notes;
mod owner;
mod people;
mod questions;
mod read;
mod reencrypt;
#[cfg(test)]
mod refused;
mod requests;
pub mod state;
#[cfg(test)]
mod testing;
mod ways;
mod write;

pub use access::{
    Effort, Fingerprint, Key, Notice, Storage, USUAL_ATTEMPTS, Waiting, can_be_made, owners, traces,
};
pub use book::{Missing, News as BookNews, Trace, Traces, Wait};
pub use check::{Finding, Fix, Kind, Report, UNFINISHED};
pub use error::Error;
pub use group::{Group, MOST_GROUPED, NotStored};
pub use headers::{Headers, Late};
pub use members::Member;
pub use notes::{Place, What};
pub use owner::{NewDaily, Owner, SharedPassword};
pub use people::{
    By, Founding, NewWays, News, NobodyElseKnowsIt, NotMade, Offer, Offers, Opened, Plan, Stored,
    ToTell,
};
pub use questions::Question;
pub use read::{Content, Dir, Item, Listing, Problem, Refused, Why};
pub use reencrypt::OldEntries;
pub use requests::{
    Asked, Asker, Asking, Asks, MOST_READ, MOST_SHOWN, NotBrought, Requests, leave_again,
    leave_request, own_request, request_to_bytes, withdraw_request,
};
pub use ways::Doubts;
pub use write::Edit;
