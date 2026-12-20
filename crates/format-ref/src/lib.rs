//! Executable specification of the Clatra storage format, version 1.
//!
//! The crate performs no I/O: every function maps bytes to bytes.
#![forbid(unsafe_code)]

mod aead;
pub mod blocks;
pub mod keys;
pub mod names;
pub mod types;

pub use types::{FormatError, Secret, Suite};
