//! The algorithm suite, secret containers and errors.

use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

/// The only algorithm suite. Headers and configurations name it; any other
/// number is refused before a key is used. Number 1 is never to be given to
/// anything else.
pub(crate) const SUITE: u16 = 2;

pub(crate) fn check_suite(id: u16) -> Result<(), FormatError> {
    if id != SUITE {
        return Err(FormatError::UnknownSuite(id));
    }
    Ok(())
}

/// Fixed-size secret, wiped on drop. Deliberately neither `Debug` nor `Clone`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Secret<const N: usize>([u8; N]);

impl<const N: usize> Secret<N> {
    pub fn random() -> Self {
        let mut secret = Secret([0; N]);
        fill_random(&mut secret.0);
        secret
    }

    pub fn from_bytes(b: [u8; N]) -> Self {
        Secret(b)
    }

    pub fn expose(&self) -> &[u8; N] {
        &self.0
    }
}

/// Source of random bytes. Production code always passes [`fill_random`]; the
/// test vector generator substitutes recorded bytes.
pub(crate) type Entropy<'a> = &'a mut dyn FnMut(&mut [u8]);

/// Fills `buf` from the operating system generator.
///
/// # Panics
/// If the system generator is unavailable: continuing without randomness
/// would be unsafe.
pub(crate) fn fill_random(buf: &mut [u8]) {
    getrandom::fill(buf).expect("system random number generator is unavailable");
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormatError {
    UnknownSuite(u16),
    WeakKdfParams,
    InvalidName,
    AuthFailed,
    Truncated,
    BadSignature,
    NotAMember,
    EpochRollback,
    Fork,
    /// Not a canonical encoding of the expected structure.
    Malformed,
    UnknownVersion(u16),
    /// KDF parameters would exhaust the memory or time of the device.
    ExcessiveKdfParams,
    /// The configuration changes something a successor must preserve.
    InvalidSuccessor,
    /// Intermediate configurations are needed to verify this one.
    MissingHistory,
    /// A file cannot be this long.
    TooLarge,
    /// Nothing here gives the public keys of whoever signed it.
    UnknownSigner,
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FormatError::UnknownSuite(id) => write!(f, "unknown algorithm suite {id}"),
            FormatError::WeakKdfParams => f.write_str("password KDF parameters below the minimum"),
            FormatError::InvalidName => f.write_str("invalid file name"),
            FormatError::AuthFailed => f.write_str("authentication failed"),
            FormatError::Truncated => f.write_str("data is truncated"),
            FormatError::BadSignature => f.write_str("invalid signature"),
            FormatError::NotAMember => f.write_str("signer is not a current member"),
            FormatError::EpochRollback => f.write_str("configuration is older than the last seen"),
            FormatError::Fork => f.write_str("configuration history has forked"),
            FormatError::Malformed => f.write_str("malformed data"),
            FormatError::UnknownVersion(v) => write!(f, "unknown format version {v}"),
            FormatError::ExcessiveKdfParams => {
                f.write_str("password KDF parameters above the maximum")
            }
            FormatError::InvalidSuccessor => f.write_str("invalid configuration change"),
            FormatError::MissingHistory => f.write_str("intermediate configurations are missing"),
            FormatError::TooLarge => f.write_str("file is too large"),
            FormatError::UnknownSigner => f.write_str("signer is not known here"),
        }
    }
}

impl std::error::Error for FormatError {}
