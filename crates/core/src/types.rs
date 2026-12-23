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

/// Fills `buf` from the operating system generator.
///
/// # Panics
/// If the system generator is unavailable: continuing without randomness
/// would be unsafe.
pub(crate) fn fill_random(buf: &mut [u8]) {
    #[cfg(test)]
    if fixed::fill(buf) {
        return;
    }
    getrandom::fill(buf).expect("system random number generator is unavailable");
}

/// Given bytes in place of random ones, to make what the test vectors show.
/// Only for tests inside this crate: nobody else can choose a nonce.
#[cfg(test)]
pub(crate) mod fixed {
    use std::cell::RefCell;

    thread_local! {
        static LEFT: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
    }

    /// Runs `make`, which has to use up all of `bytes`.
    pub(crate) fn with<T>(bytes: &[u8], make: impl FnOnce() -> T) -> T {
        LEFT.set(Some(bytes.to_vec()));
        let made = make();
        assert_eq!(LEFT.take(), Some(Vec::new()), "not all of it was used");
        made
    }

    pub(super) fn fill(buf: &mut [u8]) -> bool {
        LEFT.with_borrow_mut(|left| {
            let Some(left) = left else { return false };
            assert!(buf.len() <= left.len(), "more is used than there is");
            buf.copy_from_slice(&left[..buf.len()]);
            left.drain(..buf.len());
            true
        })
    }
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
    /// What the data says of itself. No signature was looked at, so it proves
    /// nothing about a newer program.
    UnknownVersion(u16),
    /// KDF parameters would exhaust the memory or time of the device.
    ExcessiveKdfParams,
    /// The configuration changes something a successor must preserve.
    InvalidSuccessor,
    /// Intermediate configurations are needed to verify this one.
    MissingHistory,
    /// A file cannot be this long.
    TooLarge,
    /// The commit would not write in the way the caller prepared for.
    WriteModeChanged,
    /// No configuration here gives the keys of whoever signed the entry.
    UnknownSigner,
    /// This device does not have the root the entry was written under.
    UnknownRoot,
    /// Signed by somebody whose entries are not used.
    DoesNotCount,
    /// A new password with a character that this program does not know:
    /// another one could normalize it differently, and it would not open the
    /// storage there. To open with such a password is only tried.
    InvalidPassword,
    /// A new key file that is to open the storage alone. It is not stretched
    /// as a password is, so a short one could be guessed.
    ShortKeyFile,
    /// The Owner's identity is kept under nothing else.
    OnlyRecoveryKey,
    /// A new file with ways to sign in would have none.
    NoWayLeft,
    /// A new file with ways to sign in would have more than fit.
    TooManyWays,
    /// A file or a root was given that belongs to another change.
    NotOfThisChange,
}

impl FormatError {
    /// Until the switch: these three in the words of the present format, which
    /// are what the user reads and what the test vectors expect.
    pub fn in_present_words(self) -> FormatError {
        match self {
            FormatError::UnknownSigner | FormatError::DoesNotCount => FormatError::NotAMember,
            FormatError::UnknownRoot => FormatError::EpochRollback,
            other => other,
        }
    }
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
            FormatError::WriteModeChanged => f.write_str("the way of writing has changed"),
            FormatError::UnknownSigner => f.write_str("signer is not known here"),
            FormatError::UnknownRoot => f.write_str("the key of the storage it needs is not here"),
            FormatError::DoesNotCount => f.write_str("signed by somebody whose files do not count"),
            FormatError::InvalidPassword => {
                f.write_str("the password has a character that is not known here")
            }
            FormatError::ShortKeyFile => f.write_str(
                "a key file that opens the storage without a password needs at least 32 bytes",
            ),
            FormatError::OnlyRecoveryKey => {
                f.write_str("only a recovery key can open the keys of the Owner")
            }
            FormatError::NoWayLeft => f.write_str("no way to sign in would be left"),
            FormatError::TooManyWays => f.write_str("too many ways to sign in"),
            FormatError::NotOfThisChange => f.write_str("it belongs to another change"),
        }
    }
}

impl std::error::Error for FormatError {}
