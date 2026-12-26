use std::{collections::BTreeSet, fmt, io};

use clatra_core::{
    fingerprint::{FINGERPRINT_LEN, fingerprint_groups},
    memory::Alarm,
    people::{Refusal, Role},
    types::FormatError,
};
use clatra_storage::layout::AccessFile;

use crate::{
    Doubts,
    access::{Fingerprint, Waiting},
    book::Wait,
    state,
};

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
    /// The storage here was made by an earlier test version, in a form that this
    /// program cannot open any more.
    OldStorage,
    /// The storage of the Owner who was named is not here, only those of these. Whoever
    /// asks to be added has to have the fingerprint from the one who invites them.
    AnotherOwner {
        owners: Vec<Fingerprint>,
    },
    /// This password or key file opens somebody in this storage already. If it opened
    /// a second one, nobody could tell who signs in with it.
    OpensSomebody,
    /// This password or key file opened somebody in this storage before: they have another
    /// one now, or are no member any more. Others can know it, and that can be why.
    OpenedSomebody,
    /// It could not be found out whether this password or key file opens somebody
    /// already, or did before, and here that has to be certain, unless the person agrees
    /// to go on: see [`crate::Owner::new_daily`]. If nothing but passwords were not
    /// tried, more effort helps.
    CanOpenSomebody(Box<Doubts>),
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
    /// Nothing fits, but a password that needs this much memory was not
    /// tried. On a new device it can also be somebody else's attempt to make
    /// the limit higher.
    TooMuchMemory {
        needed_kib: u32,
    },
    /// There are too many passwords to try them all. Somebody may have
    /// added them to keep a new device busy; a higher limit helps if they are
    /// real.
    TooManyPasswords,
    /// There are changes of too many storages in this folder to try them all.
    /// Anybody can leave some, so somebody has to say which one is meant.
    TooManyStorages,
    /// This person has no access any more.
    Revoked,
    /// Nothing was written: something has to arrive before, or somebody has to
    /// decide, or this person may only read.
    Waits(Box<Waiting>),
    /// The entry is by somebody, or under a root, that no change here gives. That
    /// change has not arrived yet, or the entry is a forgery.
    NewerConfig,
    /// The entry is under the root of a change that is here, by this person, and
    /// this device has not got that root. So waiting does not help: an Admin who has
    /// it can hand it on.
    NoKey {
        by: Option<Fingerprint>,
    },
    /// Signed by somebody who may not write files, or not any more, and not among
    /// what stays valid. It can be from before they lost that right, or a forgery
    /// made since; somebody who may write has to sign it again.
    FormerMember,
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
    /// There is nothing in `config/`, so perhaps nothing of the storage is here yet. What
    /// was interrupted waits, and nothing is written before that. If nothing arrives any
    /// more, [`crate::Storage::repair`] puts it back.
    WasAway,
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
            Error::TooMuchMemory { needed_kib } => {
                let mib = needed_kib / 1024;
                return write!(f, "wrong password, or it needs {mib} MiB of memory");
            }
            Error::TooLarge { needed } => {
                return write!(f, "the change needs {needed} bytes of free space");
            }
            Error::Waits(waiting) => return waiting.fmt(f),
            Error::NoKey { by } => {
                let by = by.as_ref().map(fingerprint_groups);
                let by = by.unwrap_or_else(|| "somebody".into());
                return write!(
                    f,
                    "written with a key that you have not got: the change to who has access by \
                     {by} does not give it to you. Another Admin can, with any change to who has \
                     access"
                );
            }
            Error::NoStorage => "there is no storage here",
            Error::OldStorage => {
                "This folder holds a storage made by an earlier test version. It cannot be opened \
                 any more."
            }
            Error::Refused(e) => return e.fmt(f),
            Error::AnotherOwner { .. } => {
                "the storage here belongs to somebody else than the owner whose fingerprint was \
                 given"
            }
            Error::OpensSomebody => {
                "this password or key file opens somebody in this storage already, so take \
                 another one"
            }
            Error::OpenedSomebody => {
                "this password or key file opened somebody in this storage before, so others can \
                 know it: take another one"
            }
            Error::CanOpenSomebody(doubts) => {
                return write!(
                    f,
                    "it could not be found out whether this password or key file opens somebody \
                     in this storage already, or did before: {doubts}"
                );
            }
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
            Error::TooManyPasswords => "too many passwords to try them all",
            Error::TooManyStorages => "there are too many storages here, so say which one is meant",
            Error::Revoked => "You are no longer a member of this storage.",
            Error::NewerConfig => {
                "written by somebody, or with a key, that is not known here yet: a change to who \
                 has access has not arrived"
            }
            Error::FormerMember => "signed by somebody who may not write here, or not any more",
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
            Error::WasAway => {
                "nothing is in the folder `config/`, so the storage may still be arriving"
            }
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
        match e {
            FormatError::UnknownSigner | FormatError::UnknownRoot => Error::NewerConfig,
            FormatError::DoesNotCount => Error::FormerMember,
            e => Error::Format(e),
        }
    }
}

impl From<Refusal> for Error {
    fn from(e: Refusal) -> Error {
        Error::Refused(e)
    }
}

/// In general words: how to go on, and by whom, is for the program to say.
impl fmt::Display for Waiting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.why {
            Wait::NotAWriter(_) => {
                return f.write_str("you may read this storage, but not change it");
            }
            Wait::NotComplete => "the storage is not complete yet",
            Wait::NotSaved => {
                "what this device has just seen of who has access could not be saved on it"
            }
            Wait::Newer(_) => "the owner of this storage uses a newer version of Clatra",
            Wait::Missing(_) => "a change to who has access has not arrived",
            Wait::Unseen(_) => "somebody was removed without effect",
            Wait::NotRead => "a file about who has access could not be read just now",
            Wait::NotStored => "a change to who has access is not in the folder yet",
            Wait::NoRoot { .. } => "a new key for all members is needed first",
        })?;
        f.write_str("; nothing was written")
    }
}
