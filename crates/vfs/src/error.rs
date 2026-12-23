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
    /// No configuration here can be read, and one is in a form of another
    /// version of the program.
    OtherVersion(FormatError),
    /// There is a storage here already.
    StorageExists,
    /// The password, key or identity opens nothing.
    WrongKey,
    /// Nothing fits, but a password slot that needs this much memory was not
    /// tried. On a new device it can also be somebody else's attempt to make
    /// the limit higher.
    TooMuchMemory {
        needed_kib: u32,
    },
    /// There are too many password slots to try them all. Somebody may have
    /// added them to keep a new device busy; a higher limit helps if they are
    /// real.
    TooManySlots,
    /// The configuration this device has accepted is damaged.
    ConfigDamaged,
    /// The configuration this device has accepted is not here: not synced yet,
    /// or removed.
    ConfigMissing,
    /// A member has revoked the access of this person.
    Revoked,
    /// The entry was written with a newer configuration, which has not arrived
    /// yet. Its signature is valid.
    NewerConfig,
    /// Signed by a former member. It can be from before the revocation or a
    /// forgery made since; a current member has to sign it again.
    FormerMember,
    /// The configuration cannot be changed now: a fork waits for a decision, or
    /// not all newer versions are here. Somebody may also have changed it at the
    /// same moment; then both changes are in the storage.
    Unsettled,
    /// Members were added or removed since the configuration was looked at, see
    /// [`crate::Notice::Members`]. Decide again with the new list.
    MembersChanged,
    /// The keys of this request belonged to a member whose access was taken
    /// away, or may have. See [`crate::Storage::approve_with_care`].
    WasMember,
    /// Configurations of more than one storage are in the folder, with
    /// these ids. A human has to say which one is meant.
    MixedStorages(Vec<[u8; 16]>),
    /// The fingerprint is not that of the member who added these keys, or
    /// the folder does not show who that was.
    SignerNotCompared,
    /// Written in a branch of the configuration that this device has left,
    /// see [`crate::Storage::adopt`].
    OtherBranch,
    /// The branch has a version signed by somebody whose revocation this device
    /// has accepted: they could have made it afterwards.
    SignedByRevoked,
    NotFound,
    NotADirectory,
    NotAFile,
    /// What is under this name is damaged, forged or not by a member. It is
    /// neither used nor overwritten.
    Unusable(FormatError),
    /// There is an entry with this name already.
    Exists,
    /// There are entries in the directory, perhaps some that cannot be shown.
    NotEmpty,
    /// Accepting this entry takes a consent that was not given, see
    /// [`crate::Storage::accept`].
    ConsentNeeded,
    /// These members get in only through a version that was to be deleted,
    /// see [`crate::LeftVersions::waiting`].
    OnlyWayIn(Vec<[u8; 32]>),
    /// The folder of the directory is not here yet, so nobody knows what is in
    /// it.
    DirectoryMissing,
    /// The change needs to store this many bytes, more than allowed.
    TooLarge {
        needed: u64,
    },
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
            Error::Format(e) | Error::Unusable(e) => return e.fmt(f),
            Error::OtherVersion(e) => {
                return write!(
                    f,
                    "this storage was made by another version of Clatra ({e})"
                );
            }
            Error::TooMuchMemory { needed_kib } => {
                let mib = needed_kib / 1024;
                return write!(f, "wrong password, or it needs {mib} MiB of memory");
            }
            Error::TooLarge { needed } => {
                return write!(f, "the change needs {needed} bytes of free space");
            }
            Error::NoStorage => "there is no storage here",
            Error::StorageExists => "there is a storage here already",
            Error::WrongKey => "wrong password or key",
            Error::TooManySlots => "too many password slots",
            Error::ConfigDamaged => "the configuration is damaged",
            Error::ConfigMissing => "the configuration is not here yet",
            Error::Revoked => "your access to the storage was revoked",
            Error::NewerConfig => "a newer configuration is not here yet",
            Error::FormerMember => "signed by a former member",
            Error::Unsettled => "another change of the access has to be settled first",
            Error::MembersChanged => "the members have changed meanwhile",
            Error::WasMember => "these keys belonged to a member whose access was taken away",
            Error::MixedStorages(_) => "configurations of more than one storage are here",
            Error::SignerNotCompared => {
                "the fingerprint is not that of the member who added these keys"
            }
            Error::SignedByRevoked => "signed by somebody whose access was revoked",
            Error::OtherBranch => "written in a branch of the configuration that was left",
            Error::NotFound => "not found",
            Error::NotADirectory => "not a directory",
            Error::NotAFile => "not a file",
            Error::Exists => "there is something with this name already",
            Error::NotEmpty => "the directory is not empty",
            Error::ConsentNeeded => "this can be a rollback, and that was not agreed to",
            Error::OnlyWayIn(_) => "a member gets in only through a version that was left",
            Error::DirectoryMissing => "the directory is not here yet",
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
        match e {
            clatra_storage::Error::BlocksMissing => Error::BlocksMissing,
            e => Error::Storage(e),
        }
    }
}

impl From<FormatError> for Error {
    fn from(e: FormatError) -> Error {
        Error::Format(e)
    }
}
