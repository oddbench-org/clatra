use std::{fmt, io};

use clatra_core::{memory::Alarm, types::FormatError};

use crate::state;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// The local data about the storage.
    State(state::Error),
    /// A change of files in the storage.
    Storage(clatra_storage::Error),
    Format(FormatError),
    /// There is no storage here, or it is not synced yet.
    NoStorage,
    /// There is a storage here already.
    StorageExists,
    /// The password, key or identity opens nothing.
    WrongKey,
    /// The password needs more memory than allowed.
    TooMuchMemory {
        needed_kib: u32,
    },
    /// The configuration this device has accepted is not here: not synced yet,
    /// or removed.
    ConfigMissing,
    /// A member has revoked the access of this person.
    Revoked,
    NotFound,
    NotADirectory,
    NotAFile,
    /// The entry contradicts what this device has seen.
    Alarm(Alarm),
    /// A part of the file is not here yet.
    BlocksMissing,
    /// A block does not belong to this version of the file. Either syncing is
    /// not over, or the block was replaced.
    BlockMismatch,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::Io(e) => return e.fmt(f),
            Error::State(e) => return e.fmt(f),
            Error::Storage(e) => return e.fmt(f),
            Error::Format(e) => return e.fmt(f),
            Error::TooMuchMemory { needed_kib } => {
                return write!(f, "the password needs {} MiB of memory", needed_kib / 1024);
            }
            Error::NoStorage => "there is no storage here",
            Error::StorageExists => "there is a storage here already",
            Error::WrongKey => "wrong password or key",
            Error::ConfigMissing => "the configuration is not here yet",
            Error::Revoked => "your access to the storage was revoked",
            Error::NotFound => "not found",
            Error::NotADirectory => "not a directory",
            Error::NotAFile => "not a file",
            Error::Alarm(Alarm::Rollback) => "an older version was put back",
            Error::Alarm(Alarm::Conflict) => "two versions contradict each other",
            Error::Alarm(Alarm::Leftover) => "the file was moved",
            Error::Alarm(Alarm::Reused) => "a file with this name was seen before",
            Error::BlocksMissing => "a part of the file is not here yet",
            Error::BlockMismatch => "a part of the file belongs to another version",
        })
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Error {
        Error::Io(e)
    }
}

impl From<state::Error> for Error {
    fn from(e: state::Error) -> Error {
        Error::State(e)
    }
}

impl From<clatra_storage::Error> for Error {
    fn from(e: clatra_storage::Error) -> Error {
        Error::Storage(e)
    }
}

impl From<FormatError> for Error {
    fn from(e: FormatError) -> Error {
        Error::Format(e)
    }
}
