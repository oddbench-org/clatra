//! Executable specification of the Clatra storage format, version 1.
//!
//! The crate performs no I/O: every function maps bytes to bytes.
#![forbid(unsafe_code)]

mod aead;
pub mod blocks;
mod cbor;
pub mod change_set;
pub mod config;
pub mod entry;
pub mod fingerprint;
pub mod header;
pub mod invitation_request;
pub mod keys;
pub mod names;
pub mod request;
pub mod rules;
pub mod slots;
pub mod types;
pub mod vectors;
pub mod ways;
pub mod xwing;

pub use types::{FormatError, Secret};
