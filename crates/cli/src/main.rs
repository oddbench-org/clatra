//! The command line client of Clatra. It only parses commands, asks the human
//! and prints; everything else is in `clatra-vfs`.
#![forbid(unsafe_code)]

mod access;
mod check;
mod commands;
mod failure;
mod keys;
mod names;
mod place;
mod secret;
mod session;
mod tree;

use std::{path::PathBuf, process::ExitCode};

use clap::{Parser, Subcommand};

use crate::{failure::Failure, keys::KeyStore, session::Opening};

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
    /// Keeps your keys for this storage in the key store of this device,
    /// so that it opens without the password here. They are guarded by
    /// your login session only, not by a fingerprint or a face.
    Remember {
        #[command(flatten)]
        open: Opening,
    },
    /// Removes what `remember` has kept for the storage in this folder. It
    /// needs no password.
    Forget(access::Forget),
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
    match run(cli, &keys::Platform) {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("clatra: {failure}");
            ExitCode::from(failure.code())
        }
    }
}

fn run(cli: Cli, keys: &dyn KeyStore) -> Result<(), Failure> {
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
        Command::Status { open } => commands::status(&mut open.storage(&state, keys)?),
        Command::Ls { open, path, null } => {
            commands::ls(&mut open.storage(&state, keys)?, &path, null)
        }
        Command::Cat { open, path } => commands::cat(&mut open.storage(&state, keys)?, &path),
        Command::Put { open, path, file } => {
            commands::put(&mut open.storage(&state, keys)?, &path, file.as_deref())
        }
        Command::Mkdir { open, path } => commands::mkdir(&mut open.storage(&state, keys)?, &path),
        Command::Rm { open, path } => commands::rm(&mut open.storage(&state, keys)?, &path),
        Command::Mv { open, from, to } => {
            commands::mv(&mut open.storage(&state, keys)?, &from, &to)
        }
        Command::Check { open, json, data } => {
            check::check(&mut open.storage(&state, keys)?, json, data)
        }
        Command::Repair { open, yes } => check::repair(&mut open.storage(&state, keys)?, &yes),
        Command::Members { command } => match command {
            access::Members::List { open, json, words } => {
                access::list(&open.storage(&state, keys)?, json, words)
            }
            access::Members::Revoke {
                open,
                fingerprints,
                yes,
            } => access::revoke(&mut open.storage(&state, keys)?, &fingerprints, yes),
        },
        Command::Remember { open } => access::remember(&open.storage(&state, keys)?, &state, keys),
        Command::Forget(args) => access::forget(&state, &args, keys),
        Command::Password(args) => access::password(&mut args.open.storage(&state, keys)?, &args),
        Command::RecoveryKey { command } => match command {
            access::RecoveryKey::New { open } => {
                access::recovery_new(&mut open.storage(&state, keys)?, &open)
            }
            access::RecoveryKey::Remove { open } => {
                access::recovery_remove(&mut open.storage(&state, keys)?)
            }
        },
        Command::Identity { command } => match command {
            access::Identity::Replace(args) => {
                let storage = &mut args.open.storage(&state, keys)?;
                access::replace(storage, &args, &state, keys)
            }
        },
        Command::SignAgain { open, confirm } => {
            access::sign_again(&mut open.storage(&state, keys)?, &confirm)
        }
        Command::Import(args) => tree::import(&mut args.open.storage(&state, keys)?, &args),
        Command::Export(args) => tree::export(&mut args.open.storage(&state, keys)?, &args),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::{Path, PathBuf},
        sync::atomic::{AtomicU32, Ordering},
    };

    use clatra_core::slots::Identity;

    use super::*;
    use crate::{failure::WRONG_KEY, keys::testing::Memory};

    /// A folder for a storage, a state and password files, and a key store
    /// in memory.
    struct Device {
        root: PathBuf,
        keys: Memory,
    }

    impl Device {
        fn new() -> Device {
            static COUNT: AtomicU32 = AtomicU32::new(0);
            let n = COUNT.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!("clatra-keys-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            let device = Device {
                root,
                keys: Memory::default(),
            };
            device.secret("password", "correct horse");
            device.secret("wrong", "battery staple");
            let made = ["create", "--argon-memory", "64", "--no-recovery-key"];
            device.run("password", &made).unwrap();
            device
        }

        fn secret(&self, name: &str, text: &str) {
            let path = self.root.join(name);
            fs::write(&path, format!("{text}\n")).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            }
        }

        fn path(&self, name: &str) -> String {
            self.root.join(name).to_str().unwrap().to_owned()
        }

        /// The program with this storage, state and key store.
        fn run(&self, password: &str, args: &[&str]) -> Result<(), Failure> {
            let words = match args[0] {
                "members" | "recovery-key" | "identity" => 2,
                _ => 1,
            };
            let (storage, state, password) = (
                self.path("storage"),
                self.path("state"),
                self.path(password),
            );
            let mut all = vec!["clatra"];
            all.extend(&args[..words]);
            all.extend(["--storage", &storage, "--state-dir", &state]);
            if args[0] != "forget" {
                all.extend(["--password-file", &password]);
            }
            all.extend(&args[words..]);
            run(Cli::try_parse_from(all).unwrap(), &self.keys)
        }

        fn code(&self, password: &str, args: &[&str]) -> Option<u8> {
            self.run(password, args).err().map(|failure| failure.code())
        }

        fn item(&self) -> (String, Vec<u8>) {
            let items = self.keys.items.borrow();
            assert_eq!(items.len(), 1, "one storage is remembered");
            let (name, secret) = items.iter().next().unwrap();
            (name.clone(), secret.clone())
        }

        fn is_marked(&self) -> bool {
            let marks = Path::new(&self.path("state")).join("remembered");
            fs::read_dir(marks).is_ok_and(|marks| marks.count() > 0)
        }
    }

    impl Drop for Device {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn nothing_is_remembered_unless_asked() {
        let device = Device::new();
        device.run("password", &["ls"]).unwrap();
        assert_eq!(device.code("wrong", &["ls"]), Some(WRONG_KEY));
        // The key store is not even asked.
        assert_eq!(*device.keys.asked.borrow(), 0);
        assert!(device.keys.items.borrow().is_empty() && !device.is_marked());
    }

    #[test]
    fn remembered_identity_opens_until_it_is_forgotten() {
        let device = Device::new();
        device.run("password", &["remember"]).unwrap();
        let (name, secret) = device.item();
        let id = name.strip_prefix("storage:").unwrap();
        assert!(id.len() == 32 && Path::new(&device.path("state")).join(id).is_dir());
        assert_eq!((secret.len(), secret[0]), (97, 1));

        // No password is read: the file does not even have to be there.
        device.run("no such file", &["ls"]).unwrap();
        device.run("wrong", &["mkdir", "made"]).unwrap();
        // Unless the human says otherwise.
        assert_eq!(
            device.code("wrong", &["ls", "--no-remembered"]),
            Some(WRONG_KEY)
        );
        device.run("password", &["ls", "--no-remembered"]).unwrap();
        assert_eq!(device.code("wrong", &["ls", "--recovery"]), Some(1));

        // Forgetting needs no password, and can be repeated.
        device.run("", &["forget"]).unwrap();
        assert!(device.keys.items.borrow().is_empty() && !device.is_marked());
        device.run("", &["forget"]).unwrap();
        assert_eq!(device.code("wrong", &["ls"]), Some(WRONG_KEY));
        device.run("password", &["ls"]).unwrap();
    }

    #[test]
    fn keys_that_no_longer_open_give_way_to_the_password() {
        let device = Device::new();
        device.run("password", &["remember"]).unwrap();
        let (name, _) = device.item();
        // As after `identity replace` on another device: other keys.
        let mut other = vec![1];
        other.extend_from_slice(Identity::generate().seed().expose());
        let broken: [Vec<u8>; 4] = [other, vec![1; 96], vec![2; 97], Vec::new()];
        for secret in broken {
            device.keys.items.borrow_mut().insert(name.clone(), secret);
            device.run("password", &["ls"]).unwrap();
            assert_eq!(device.code("wrong", &["ls"]), Some(WRONG_KEY));
        }
        // Gone from the key store, by the tools of the system perhaps.
        device.keys.items.borrow_mut().clear();
        device.run("password", &["ls"]).unwrap();
        // The new ones are kept in place of the old.
        device.run("password", &["remember"]).unwrap();
        device.run("wrong", &["ls"]).unwrap();
    }

    #[test]
    fn without_a_key_store_nothing_is_remembered_and_opening_works() {
        let device = Device::new();
        *device.keys.is_broken.borrow_mut() = true;
        let refused = device.run("password", &["remember"]).unwrap_err();
        assert!(
            refused.to_string().contains("Nothing was remembered"),
            "{refused}"
        );
        assert!(!device.is_marked());
        let asked = *device.keys.asked.borrow();
        device.run("password", &["ls"]).unwrap();
        assert_eq!(
            *device.keys.asked.borrow(),
            asked,
            "opening does not ask it"
        );
        device.run("", &["forget"]).unwrap();

        // It goes away later, in a session without a desktop for example.
        *device.keys.is_broken.borrow_mut() = false;
        device.run("password", &["remember"]).unwrap();
        *device.keys.is_broken.borrow_mut() = true;
        device.run("password", &["ls"]).unwrap();
        assert_eq!(device.code("wrong", &["ls"]), Some(WRONG_KEY));
        // The item cannot be removed, and the human is told; but the
        // program does not look for it again.
        let refused = device.run("", &["forget"]).unwrap_err();
        assert!(
            refused.to_string().contains("may still be there"),
            "{refused}"
        );
        let asked = *device.keys.asked.borrow();
        device.run("password", &["ls"]).unwrap();
        assert_eq!(*device.keys.asked.borrow(), asked);
    }

    #[test]
    fn new_keys_take_the_place_of_remembered_ones() {
        let device = Device::new();
        device.run("password", &["remember"]).unwrap();
        let (_, old) = device.item();
        device.secret("new", "another password");
        let new = device.path("new");
        let args = ["identity", "replace", "--new-password-file", &new];
        device.run("password", &args).unwrap();
        let (_, kept) = device.item();
        assert_ne!(old, kept);
        device.run("wrong", &["ls"]).unwrap();
        device.run("new", &["ls", "--no-remembered"]).unwrap();
        // A new password changes nothing about what is remembered.
        device.secret("third", "a third password");
        let third = device.path("third");
        device
            .run("new", &["password", "--new-password-file", &third])
            .unwrap();
        assert_eq!(device.item().1, kept);
        device.run("wrong", &["ls"]).unwrap();
    }

    /// Touches the login keychain of whoever runs it, so only on request:
    /// `cargo test -p clatra-cli -- --ignored login_keychain`.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "writes to the login keychain of the user"]
    fn login_keychain_keeps_and_gives_back_an_item() {
        let keys = keys::Platform;
        let name = format!("test:{}", std::process::id());
        assert_eq!(keys.get(&name).unwrap(), None);
        keys.set(&name, &[1, 2, 3]).unwrap();
        keys.set(&name, &[4, 5, 6, 0, 255]).unwrap();
        assert_eq!(*keys.get(&name).unwrap().unwrap(), [4, 5, 6, 0, 255]);
        keys.remove(&name).unwrap();
        keys.remove(&name).unwrap();
        assert_eq!(keys.get(&name).unwrap(), None);
    }
}
