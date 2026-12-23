//! Clatra storage format, version 1: cryptography, access and files.
//!
//! The crate performs no I/O: every function maps bytes to bytes.
#![forbid(unsafe_code)]

// A removed member can read the names given after their removal: names use the
// key of the first root. Until the format is changed nothing is released. The
// feature is for measuring release code, and nothing else turns it on.
#[cfg(all(not(debug_assertions), not(feature = "unfinished-format")))]
compile_error!("not for release: names use the key of the first root");

pub mod access;
mod aead;
pub mod blocks;
mod cbor;
pub mod change;
pub mod config;
pub mod entry;
pub mod file;
pub mod fingerprint;
pub mod header;
pub mod identity;
pub mod keys;
pub mod memory;
pub mod names;
pub mod people;
pub mod request;
pub mod slots;
mod tree;
pub mod types;
pub mod update;

pub use aead::open;
pub use types::{FormatError, Secret};
