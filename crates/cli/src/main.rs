//! The command line client of Clatra. It only parses commands, asks the human
//! and prints; everything else is in `clatra-vfs`.
#![forbid(unsafe_code)]

mod access;
mod check;
mod commands;
mod failure;
mod names;
mod place;
mod secret;
mod session;
mod tree;

use std::{path::PathBuf, process::ExitCode};

use clap::{Parser, Subcommand};

use crate::{failure::Failure, session::Opening};

#[derive(Parser)]
#[command(
    name = "clatra",
    version,
    about = "Encrypted storage in any synced folder"
)]
struct Cli {
    /// Where this device keeps what it knows about storages.
    #[arg(long, env = "CLATRA_STATE_DIR", global = true)]
    state_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Makes a new storage in an empty folder.
    Create(commands::Create),
    /// Shows the notices of what this program contains of others.
    Licenses,
    /// Shows the storage: its id, members, and what waits for a decision.
    Status {
        #[command(flatten)]
        open: Opening,
    },
    /// Lists a directory of the storage.
    Ls {
        #[command(flatten)]
        open: Opening,
        /// Path inside the storage; the root if left out.
        #[arg(default_value = "")]
        path: String,
        /// Only names, each followed by a zero byte, for scripts.
        #[arg(short = '0', long)]
        null: bool,
    },
    /// Writes a file of the storage to the standard output.
    Cat {
        #[command(flatten)]
        open: Opening,
        path: String,
    },
    /// Stores a file, from a local file or the standard input.
    Put {
        #[command(flatten)]
        open: Opening,
        /// Path inside the storage.
        path: String,
        /// Local file; the standard input if left out.
        file: Option<PathBuf>,
    },
    /// Makes a directory in the storage.
    Mkdir {
        #[command(flatten)]
        open: Opening,
        path: String,
    },
    /// Deletes a file, a link or an empty directory of the storage.
    Rm {
        #[command(flatten)]
        open: Opening,
        path: String,
    },
    /// Moves or renames an entry of the storage.
    Mv {
        #[command(flatten)]
        open: Opening,
        from: String,
        /// New path; into it if it is a directory.
        to: String,
    },
    /// Looks over the whole storage for what is damaged, unreachable or left
    /// behind. Changes nothing, neither in the storage nor in what this device
    /// remembers of it.
    Check {
        #[command(flatten)]
        open: Opening,
        /// One object for scripts instead of lines for humans.
        #[arg(long)]
        json: bool,
        /// Also read every file, which finds parts that belong to another
        /// version. It takes as long as reading everything.
        #[arg(long)]
        data: bool,
    },
    /// Tidies up what `check` finds. Names in another case get their own
    /// back. Whatever would be deleted is asked about first, each file on
    /// its own.
    Repair {
        #[command(flatten)]
        open: Opening,
        /// Kinds of findings, as `check` names them, to delete without asking.
        /// Without a terminal nothing else is deleted.
        #[arg(long, value_name = "KIND", value_delimiter = ',')]
        yes: Vec<String>,
    },
    /// Who can open the storage.
    Members {
        #[command(subcommand)]
        command: access::Members,
    },
    /// Changes your password. A recovery key stays as it is.
    Password(access::Password),
    /// Makes or removes your recovery key.
    RecoveryKey {
        #[command(subcommand)]
        command: access::RecoveryKey,
    },
    /// Your own keys.
    Identity {
        #[command(subcommand)]
        command: access::Identity,
    },
    /// After a revocation: signs the entries of former members again that
    /// this device knew before, and lists the others, which a human has to
    /// look at.
    SignAgain {
        #[command(flatten)]
        open: Opening,
        /// Entries you have looked at and accept, by their paths inside the
        /// storage.
        #[arg(long, value_name = "PATH", num_args = 1..)]
        confirm: Vec<String>,
    },
    /// Copies a local directory tree into the storage.
    Import(tree::Import),
    /// Copies a directory tree of the storage to a new local directory.
    Export(tree::Export),
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("clatra: {failure}");
            ExitCode::from(failure.code())
        }
    }
}

fn run(cli: Cli) -> Result<(), Failure> {
    if matches!(cli.command, Command::Licenses) {
        // The licence of the word list asks for its notice in every copy.
        print!("{}", clatra_core::fingerprint::WORD_LIST_NOTICE);
        return Ok(());
    }
    let state = place::state_dir(cli.state_dir)?;
    secret::trust_owner_of(&state);
    match cli.command {
        Command::Licenses => unreachable!("handled above"),
        Command::Create(args) => commands::create(&state, &args),
        Command::Status { open } => commands::status(&mut open.storage(&state)?),
        Command::Ls { open, path, null } => commands::ls(&mut open.storage(&state)?, &path, null),
        Command::Cat { open, path } => commands::cat(&mut open.storage(&state)?, &path),
        Command::Put { open, path, file } => {
            commands::put(&mut open.storage(&state)?, &path, file.as_deref())
        }
        Command::Mkdir { open, path } => commands::mkdir(&mut open.storage(&state)?, &path),
        Command::Rm { open, path } => commands::rm(&mut open.storage(&state)?, &path),
        Command::Mv { open, from, to } => commands::mv(&mut open.storage(&state)?, &from, &to),
        Command::Check { open, json, data } => check::check(&mut open.storage(&state)?, json, data),
        Command::Repair { open, yes } => check::repair(&mut open.storage(&state)?, &yes),
        Command::Members { command } => match command {
            access::Members::List { open, json, words } => {
                access::list(&open.storage(&state)?, json, words)
            }
            access::Members::Revoke {
                open,
                fingerprints,
                yes,
            } => access::revoke(&mut open.storage(&state)?, &fingerprints, yes),
        },
        Command::Password(args) => access::password(&mut args.open.storage(&state)?, &args),
        Command::RecoveryKey { command } => match command {
            access::RecoveryKey::New { open } => {
                access::recovery_new(&mut open.storage(&state)?, &open)
            }
            access::RecoveryKey::Remove { open } => {
                access::recovery_remove(&mut open.storage(&state)?)
            }
        },
        Command::Identity { command } => match command {
            access::Identity::Replace(args) => {
                access::replace(&mut args.open.storage(&state)?, &args)
            }
        },
        Command::SignAgain { open, confirm } => {
            access::sign_again(&mut open.storage(&state)?, &confirm)
        }
        Command::Import(args) => tree::import(&mut args.open.storage(&state)?, &args),
        Command::Export(args) => tree::export(&mut args.open.storage(&state)?, &args),
    }
}
