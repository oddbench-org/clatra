//! Clatra storage format, version 1: cryptography, access and files.
//!
//! The crate performs no I/O: every function maps bytes to bytes.
#![forbid(unsafe_code)]

mod aead;
pub mod blocks;
mod cbor;
pub mod change;
pub mod config;
pub mod entry;
pub mod file;
pub mod fingerprint;
pub mod header;
pub mod history;
pub mod keys;
pub mod memory;
pub mod names;
pub mod request;
pub mod slots;
mod tree;
pub mod types;

pub use types::{FormatError, Secret, Suite};
