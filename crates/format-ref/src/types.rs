//! Algorithm suites, secret containers and errors.

use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

/// Fixed algorithm suite. Algorithms are never selected individually.
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    Aes256Gcm = 1,
    XChaCha20Poly1305 = 2,
}

impl Suite {
    pub fn from_id(id: u16) -> Result<Suite, FormatError> {
        match id {
            1 => Ok(Suite::Aes256Gcm),
            2 => Ok(Suite::XChaCha20Poly1305),
            other => Err(FormatError::UnknownSuite(other)),
        }
    }

    pub fn id(self) -> u16 {
        self as u16
    }

    pub fn nonce_len(self) -> usize {
        match self {
            Suite::Aes256Gcm => 12,
            Suite::XChaCha20Poly1305 => 24,
        }
    }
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
    KeyLimitReached,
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
            FormatError::KeyLimitReached => f.write_str("file key usage limit reached"),
            FormatError::Malformed => f.write_str("malformed data"),
            FormatError::UnknownVersion(v) => write!(f, "unknown format version {v}"),
            FormatError::ExcessiveKdfParams => {
                f.write_str("password KDF parameters above the maximum")
            }
            FormatError::InvalidSuccessor => f.write_str("invalid configuration change"),
            FormatError::MissingHistory => f.write_str("intermediate configurations are missing"),
            FormatError::TooLarge => f.write_str("file is too large"),
        }
    }
}

impl std::error::Error for FormatError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suite_ids() {
        assert_eq!(Suite::from_id(1), Ok(Suite::Aes256Gcm));
        assert_eq!(Suite::from_id(2), Ok(Suite::XChaCha20Poly1305));
        assert_eq!(Suite::from_id(3), Err(FormatError::UnknownSuite(3)));
        assert_eq!(Suite::Aes256Gcm.nonce_len(), 12);
        assert_eq!(Suite::XChaCha20Poly1305.nonce_len(), 24);
    }
}
