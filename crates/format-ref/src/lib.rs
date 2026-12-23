//! Executable specification of the Clatra storage format, version 1.
//!
//! The crate performs no I/O: every function maps bytes to bytes.
#![forbid(unsafe_code)]

mod aead;
pub mod blocks;
mod cbor;
pub mod config;
pub mod entry;
pub mod fingerprint;
pub mod header;
pub mod keys;
pub mod names;
pub mod request;
pub mod slots;
pub mod types;
pub mod vectors;

pub use aead::{open, seal};
pub use types::{FormatError, Secret};
