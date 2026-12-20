//! Prototype: does a per-directory manifest survive a sync client that knows
//! nothing about it?
#![forbid(unsafe_code)]

mod device;
mod sync;

pub use device::{Alarm, Device};
pub use sync::{Conflict, Folder, SyncClient};
