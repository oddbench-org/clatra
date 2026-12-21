//! The command line client of Clatra. It only parses commands, asks the human
//! and prints; everything else is in `clatra-vfs`.
#![forbid(unsafe_code)]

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
    let state = place::state_dir(cli.state_dir)?;
    match cli.command {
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
        Command::Import(args) => tree::import(&mut args.open.storage(&state)?, &args),
        Command::Export(args) => tree::export(&mut args.open.storage(&state)?, &args),
    }
}
