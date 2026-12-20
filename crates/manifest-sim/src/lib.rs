//! Prototype: does a per-directory manifest survive a sync client that knows
//! nothing about it?
//!
//! Honest use survives. Against a hostile provider the merge rule still has
//! holes, kept as ignored `limit_*` tests in `tests/scenarios.rs`. Do not copy
//! this merge into production code.
#![forbid(unsafe_code)]

mod device;
mod sync;

pub use device::{Alarm, Device};
pub use sync::{Conflict, Folder, SyncClient};
