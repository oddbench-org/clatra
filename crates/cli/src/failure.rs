//! Errors as the human sees them, and exit codes for scripts.

use std::{fmt, io};

use clatra_core::types::FormatError;
use clatra_vfs::Error;
use data_encoding::HEXLOWER;

/// Exit codes.
pub const GENERAL: u8 = 1;
/// A mistake in the command line, as `clap` reports it.
pub const USAGE: u8 = 2;
pub const WRONG_KEY: u8 = 3;
pub const ALARM: u8 = 4;
pub const NOT_FOUND: u8 = 5;

#[derive(Debug)]
pub struct Failure {
    message: String,
    code: u8,
}

impl Failure {
    pub fn new(message: impl Into<String>) -> Failure {
        Failure {
            message: message.into(),
            code: GENERAL,
        }
    }

    /// Something contradicts what this device has seen.
    pub fn alarm(message: impl Into<String>) -> Failure {
        Failure {
            message: message.into(),
            code: ALARM,
        }
    }

    pub fn code(&self) -> u8 {
        self.code
    }

    pub fn set_code(&mut self, code: u8) {
        self.code = code;
    }

    /// The same failure, with something to know after it.
    pub fn with(mut self, more: &str) -> Failure {
        self.message = format!("{}. {more}", self.message);
        self
    }

    /// As [`Failure::with`], if `is_so`.
    pub fn with_if(self, is_so: bool, more: &str) -> Failure {
        match is_so {
            true => self.with(more),
            false => self,
        }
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

impl From<Error> for Failure {
    fn from(error: Error) -> Failure {
        let code = match error {
            Error::WrongKey => WRONG_KEY,
            Error::Alarm(_) => ALARM,
            Error::NotFound => NOT_FOUND,
            _ => GENERAL,
        };
        let message = match &error {
            Error::TooMuchMemory { needed_kib } => format!(
                "{error}: a password slot needs {} MiB; allow it with --max-memory if you expect that",
                needed_kib.div_ceil(1024)
            ),
            Error::MixedStorages(ids) => {
                let ids: Vec<_> = ids.iter().map(|id| HEXLOWER.encode(id)).collect();
                format!(
                    "{error}: {}. Somebody who can write to the folder may have put one there. \
                     Say which one is meant with --storage-id; whoever shares it with you knows",
                    ids.join(", ")
                )
            }
            Error::MembersChanged => format!(
                "{error}; nothing was done. Look at `members list` and repeat if it is as you \
                 expect"
            ),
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
            Error::TooManySlots => {
                format!("{error}: somebody may have added them to keep this device busy")
            }
            _ => error.to_string(),
        };
        Failure { message, code }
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
