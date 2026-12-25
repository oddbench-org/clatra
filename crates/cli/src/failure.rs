//! Errors as the human sees them, and exit codes for scripts.

use std::{fmt, io};

use clatra_core::{
    fingerprint::{FINGERPRINT_LEN, fingerprint_groups},
    people::Role,
    types::FormatError,
};
use clatra_vfs::{Error, Wait, Waiting};

use crate::access_text::{first, role_word, waiting_text};

/// Exit codes.
pub const GENERAL: u8 = 1;
/// A mistake in the command line, as `clap` reports it.
pub const USAGE: u8 = 2;
pub const WRONG_KEY: u8 = 3;
pub const ALARM: u8 = 4;
pub const NOT_FOUND: u8 = 5;
/// Nothing was written, because something has to arrive or somebody has to decide
/// first. The same command can succeed later.
pub const WAITS: u8 = 6;

#[derive(Debug)]
pub struct Failure {
    message: String,
    code: u8,
    /// Set if this device may not write at all for now, or not any more.
    no_more_writing: Option<NoMore>,
}

#[derive(Debug)]
struct NoMore {
    why: String,
    /// Whether that can be over without somebody giving this person another role.
    can_end: bool,
}

impl Failure {
    pub fn new(message: impl Into<String>) -> Failure {
        Failure {
            message: message.into(),
            code: GENERAL,
            no_more_writing: None,
        }
    }

    /// Something has to arrive first.
    pub fn waits(message: impl Into<String>) -> Failure {
        Failure {
            code: WAITS,
            ..Failure::new(message)
        }
    }

    /// Something contradicts what this device has seen.
    pub fn alarm(message: impl Into<String>) -> Failure {
        Failure {
            code: ALARM,
            ..Failure::new(message)
        }
    }

    pub fn code(&self) -> u8 {
        self.code
    }

    pub fn set_code(&mut self, code: u8) {
        self.code = code;
    }

    /// Whether everything else that is to be written will fail as well, so that a
    /// command with much to write stops.
    pub fn ends_writing(&self) -> bool {
        self.no_more_writing.is_some()
    }

    /// The same for a command that had written something before. `what` says what
    /// has stopped.
    pub fn after_a_part(mut self, what: &str) -> Failure {
        if let Some(NoMore { why, can_end }) = &self.no_more_writing {
            let again = match can_end {
                true => " Run the same command again later: it goes on with the rest.",
                false => "",
            };
            self.message =
                format!("{what} stopped, and what was written before stays.{again} {why}");
        }
        self
    }

    /// The same failure, with what it is about in front.
    pub fn about(mut self, what: &str) -> Failure {
        self.message = format!("{}: {}", crate::names::escape(what), self.message);
        self
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

/// A role that somebody has not does not arrive, and a disk that is full is a
/// failure like any other.
fn code_of(waiting: &Waiting) -> u8 {
    match waiting.why {
        Wait::NotAWriter(_) | Wait::NotSaved | Wait::NotRead => GENERAL,
        Wait::NotComplete
        | Wait::Newer(_)
        | Wait::Missing(_)
        | Wait::Unseen(_)
        | Wait::NotStored
        | Wait::NoRoot { .. } => WAITS,
    }
}

/// Of [`Error::WasAway`].
pub const WAS_AWAY: &str = "Nothing is in the folder `config/`, so the storage may still be arriving, and \
                        a change of this device that was interrupted waits for that. When syncing is \
                        over, run the command again. If it still says this, `clatra repair` puts \
                        back what belongs there";

/// The way out for somebody with a storage of an earlier test version.
const ANOTHER_ONE: &str = "Only the program it was made with can read it. `clatra create` makes a \
                           new storage in another folder";

/// Whom a password or a key file opens, when it can open others too.
pub fn opened_text(members: &[([u8; FINGERPRINT_LEN], Role)], others: Option<&Error>) -> String {
    let one = |(who, role): &([u8; FINGERPRINT_LEN], Role)| {
        format!("{} ({})", fingerprint_groups(who), role_word(*role))
    };
    // Each is an answer that can be given.
    let names = first(10, members.iter().map(one), " and ");
    let why = match others {
        None => String::new(),
        Some(Error::NotComplete) => {
            " Files of other members have not arrived yet, and it may open yours too.".into()
        }
        Some(Error::WrongKey) => " It does not open the member whom this device knows.".into(),
        Some(Error::Revoked) => {
            " Somebody was removed here, and it can have been their key. If that is you, you are \
             no longer a member."
                .into()
        }
        Some(Error::TooMuchMemory { needed_kib }) => format!(
            " Another password, which may be yours, needs {} MiB of memory, more than \
             --max-memory allows.",
            needed_kib.div_ceil(1024)
        ),
        Some(Error::TooManyPasswords) => " There are too many passwords to try them all.".into(),
        Some(other) => format!(" It may open others too: {other}."),
    };
    format!("This opens {names}.{why}")
}

impl From<Error> for Failure {
    fn from(error: Error) -> Failure {
        let code = match &error {
            Error::WrongKey => WRONG_KEY,
            Error::Alarm(_) => ALARM,
            Error::NotFound => NOT_FOUND,
            Error::Waits(waiting) => code_of(waiting),
            Error::DirectoryMissing | Error::WasAway => WAITS,
            _ => GENERAL,
        };
        let message = match &error {
            Error::TooMuchMemory { needed_kib } => format!(
                "{error}: a password here needs {} MiB; allow it with --max-memory if you expect that",
                needed_kib.div_ceil(1024)
            ),
            Error::OldStorage => format!("{error} {ANOTHER_ONE}"),
            Error::State(clatra_vfs::state::Error::Earlier) => format!("{error}. {ANOTHER_ONE}"),
            Error::State(clatra_vfs::state::Error::Damaged) => format!(
                "{error}, so this device cannot tell what it has seen of the storage. If a \
                 backup of the state directory exists, put it back. Otherwise `clatra state \
                 reset` puts the damaged data aside and starts anew"
            ),
            Error::State(clatra_vfs::state::Error::Missing) => format!(
                "{error}: this device knew the storage, and what it remembered of it is gone. \
                 Without that an old state of the storage would not be noticed, so nothing is \
                 opened. If a backup of the state directory exists, put it back. Otherwise \
                 `clatra state reset` lets this device start anew, after asking"
            ),
            Error::Alarm(_) => format!(
                "{error}: what is there contradicts what this device has seen, and is not \
                 used. `clatra alarm show PATH` says what is known and how to go on"
            ),
            Error::Unusable(_) => format!(
                "what is under this name is damaged, forged or not by a member known here \
                 ({error}). It is neither used nor replaced, so the name stays taken: use \
                 another name for something new. `clatra check` says more"
            ),
            Error::Format(FormatError::InvalidName) => format!(
                "{error}. A name is not empty, `.` or `..`, has at most 1024 bytes, and no \
                 character that this version of the program does not know yet"
            ),
            Error::TooManyPasswords => format!(
                "{error}: somebody may have added them to keep this device busy. Say who you are \
                 with --member FINGERPRINT, and only yours are tried"
            ),
            Error::TooManyStorages => format!(
                "{error}: give the fingerprint of its owner with --owner. Whoever shares it with \
                 you knows it"
            ),
            Error::WhichMember { members, others } => format!(
                "{} Say who you are with --member FINGERPRINT. Nothing was opened",
                opened_text(members, others.as_deref())
            ),
            Error::Waits(waiting) => format!("{} Nothing was written.", waiting_text(waiting)),
            Error::DirectoryMissing => "the folder of this directory has not arrived yet, so \
                                        nobody knows what is in it. Nothing was written. Wait \
                                        until syncing is over. If it does not come then, the \
                                        directory is empty, and `clatra repair --folders` makes \
                                        its folder"
                .into(),
            Error::WasAway => format!("{WAS_AWAY}. Nothing was written"),
            _ => error.to_string(),
        };
        let no_more_writing = match &error {
            Error::Waits(waiting) => Some(NoMore {
                why: waiting_text(waiting),
                can_end: !matches!(waiting.why, Wait::NotAWriter(_)),
            }),
            Error::WasAway => Some(NoMore {
                why: WAS_AWAY.into(),
                can_end: true,
            }),
            Error::Revoked => Some(NoMore {
                why: error.to_string(),
                can_end: false,
            }),
            _ => None,
        };
        Failure {
            message,
            code,
            no_more_writing,
        }
    }
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Failure {
        Failure::new(error.to_string())
    }
}

impl From<FormatError> for Failure {
    fn from(error: FormatError) -> Failure {
        Failure::from(Error::Format(error))
    }
}
