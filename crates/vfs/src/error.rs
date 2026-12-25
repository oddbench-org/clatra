use std::{collections::BTreeSet, fmt, io};

use clatra_core::{
    fingerprint::FINGERPRINT_LEN,
    memory::Alarm,
    people::{Refusal, Role},
    types::FormatError,
};
use clatra_storage::layout::AccessFile;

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
    /// There are ways to sign in to a storage, and nothing else of it: making it
    /// was interrupted, or the rest is still arriving. These files say so.
    OnlyWays(BTreeSet<AccessFile>),
    /// This device has begun to make this storage, and it is there or can be there
    /// once the disk works again. Whoever opens it with one of the keys finishes
    /// it, so nobody may throw away the recovery key. If nothing opens, it was not
    /// made.
    Unfinished([u8; 16]),
    /// Nothing opens, and a part of a storage is not here yet, or what is left of
    /// an interrupted creation looks like that. The password can be wrong all the
    /// same.
    NotComplete,
    /// The first storage cannot be made like this.
    Refused(Refusal),
    /// The names of files cannot be read: the root of the first change does not
    /// open. Whoever has added this person can have caused that.
    NamesClosed,
    /// The password, key or identity opens nothing.
    WrongKey,
    /// Nothing opens the Owner here. The recovery key was refused when the storage
    /// was made, or the file with it has not arrived or cannot be read.
    OwnerHasNoWays,
    /// The password or key file opens these members, and perhaps others. A person
    /// has to say which one is meant: somebody who knows a shared password can
    /// have put it on their own identity.
    WhichMember {
        /// By their fingerprints. Whoever can do most comes first.
        members: Vec<([u8; FINGERPRINT_LEN], Role)>,
        /// Why it can open others too: their ways were not tried, or something is
        /// not here yet (`NotComplete`). Anybody can leave something that looks
        /// like that, so it can be so for ever. Or why it does not open the member
        /// whom this device knows: they are none any more (`Revoked`), or it is not
        /// theirs (`WrongKey`). A device that knows nobody says `Revoked` if anybody
        /// was removed: it can have been their key.
        others: Option<Box<Error>>,
    },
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
    /// There are changes of too many storages in this folder to try them all.
    /// Anybody can leave some, so somebody has to say which one is meant.
    TooManyStorages,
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
    /// A newer version of the configuration is here and is damaged or forged,
    /// see [`crate::Notice::BadConfig`]. Who has access is not changed then.
    BadConfig {
        seq: u64,
    },
    /// Signed by a former member. It can be from before the revocation or a
    /// forgery made since; a current member has to sign it again.
    FormerMember,
    /// Access was changed on two devices at the same time, see
    /// [`crate::Storage::is_split`]: nothing is written, and an entry written
    /// under a version that this device does not use is not read. Also if
    /// somebody has changed it at the same moment as this device; then both
    /// changes are in the storage.
    Unsettled,
    /// Members were added or removed since the configuration was looked at, see
    /// [`crate::Notice::Members`]. Decide again with the new list.
    MembersChanged,
    /// Who has access has changed since this was encrypted, and there is another
    /// root: somebody who was removed could read it. Nothing of it was stored,
    /// so do the same again.
    AccessChanged,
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
            Error::BadConfig { seq } => {
                return write!(
                    f,
                    "version {seq} of the configuration is damaged or forged, so who has access \
                     is not changed"
                );
            }
            Error::TooLarge { needed } => {
                return write!(f, "the change needs {needed} bytes of free space");
            }
            Error::NoStorage => "there is no storage here",
            Error::Refused(e) => return e.fmt(f),
            Error::StorageExists => "there is a storage here already",
            Error::OnlyWays(_) => {
                "There are ways to sign in to a storage here, but not the storage itself. Either \
                 making it was interrupted, or it is still arriving."
            }
            Error::Unfinished(_) => {
                "This device has begun to make a storage here, and perhaps it is there. Keep the \
                 recovery key and open it: then it is finished, or it turns out that it was not \
                 made."
            }
            Error::NotComplete => {
                "nothing opens: the password or key is wrong, or a part of the storage has not \
                 arrived yet"
            }
            Error::NamesClosed => "the names of the files cannot be read with your keys",
            Error::WrongKey => "wrong password or key",
            Error::OwnerHasNoWays => {
                "nothing here opens the Owner: either there never was a recovery key, or it has \
                 not arrived yet"
            }
            Error::WhichMember { .. } => {
                "this can be the password or key of more than one member, so say who you are"
            }
            Error::TooManySlots => "too many password slots",
            Error::TooManyStorages => "there are too many storages here, so say which one is meant",
            Error::ConfigDamaged => "the configuration is damaged",
            Error::ConfigMissing => "the configuration is not here yet",
            Error::Revoked => "your access to the storage was revoked",
            Error::NewerConfig => "a newer configuration is not here yet",
            Error::FormerMember => "signed by a former member",
            Error::Unsettled => {
                "Access was changed on two devices at the same time. This version of the \
                 program cannot sort that out."
            }
            Error::MembersChanged => "the members have changed meanwhile",
            Error::AccessChanged => {
                "who has access has changed meanwhile, so this was not stored; do the same again"
            }
            Error::NotFound => "not found",
            Error::NotADirectory => "not a directory",
            Error::NotAFile => "not a file",
            Error::Exists => "there is something with this name already",
            Error::NotEmpty => "the directory is not empty",
            Error::ConsentNeeded => "this can be a rollback, and that was not agreed to",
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

impl From<Refusal> for Error {
    fn from(e: Refusal) -> Error {
        Error::Refused(e)
    }
}
