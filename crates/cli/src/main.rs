//! The command line client of Clatra. It only parses commands, asks the human
//! and prints; everything else is in `clatra-vfs`.
#![forbid(unsafe_code)]

mod access;
mod alarm;
mod check;
mod commands;
mod failure;
#[cfg(test)]
mod flow;
mod fork;
mod join;
mod keys;
mod names;
mod place;
mod qr;
mod secret;
mod session;
mod tree;

use std::{io::IsTerminal, path::PathBuf, process::ExitCode};

use clap::{Parser, Subcommand};

use crate::{failure::Failure, keys::KeyStore, secret::Consent, session::Opening};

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
enum StateCommand {
    /// Puts damaged local data about a storage aside, so that this device
    /// starts anew as one that never knew it. An old state of the storage
    /// that was put back before will then not be noticed. Only if the
    /// program says that the local data is damaged.
    Reset {
        /// The folder of the storage.
        #[arg(short = 's', long, value_name = "DIR")]
        storage: PathBuf,
        /// The id of the storage that is meant, if the folder holds more
        /// than one.
        #[arg(long, value_name = "ID")]
        storage_id: Option<String>,
        /// Do not ask.
        #[arg(long)]
        yes: bool,
    },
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
        /// Also count what is under keys of an earlier epoch and what was
        /// written in a branch that was left. Every directory is read for
        /// that, which takes a while on a large storage.
        #[arg(long)]
        full: bool,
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
        /// Replace a file that is at the new path without asking.
        #[arg(long)]
        yes: bool,
    },
    /// Looks over the whole storage for what is damaged, unreachable, missing
    /// or left behind. Changes nothing in the storage: also a change of this
    /// device that was interrupted waits for the next other command.
    ///
    /// The exit code is 0 if there is nothing to do, also with notes such as
    /// what is left over; 1 if there is something to look at, or if not
    /// everything could be read; 4 if something contradicts what this device
    /// has seen.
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
    /// Gives files and folders their names back that `check` found in another
    /// case, and lists the rest. Deletes nothing: what is only left over
    /// cannot be told for certain from what is still arriving.
    Repair {
        #[command(flatten)]
        open: Opening,
        /// Not taken any more.
        #[arg(long, value_name = "KIND", hide = true)]
        yes: Vec<String>,
    },
    /// Has this device leave something alone that you have looked at: a
    /// version behind an alarm, a file of a former member, one that is
    /// damaged or forged, or content whose header is gone. `check` then
    /// tells it as `ignored`, which is no error. Nothing is deleted, what was
    /// refused is still not used, and any other version is an alarm as before.
    /// If the version that this device knows is not there, `check` goes on
    /// telling that by itself, and it can be ignored too.
    Ignore {
        #[command(flatten)]
        open: Opening,
        /// As `check` and `alarm show` print them.
        #[arg(value_name = "ID", required = true)]
        ids: Vec<String>,
        /// Take it back: `check` tells this again, and any other version that
        /// was ignored at the same place.
        #[arg(long)]
        undo: bool,
        /// Do not ask.
        #[arg(long)]
        yes: bool,
    },
    /// What this device remembers about a storage.
    State {
        #[command(subcommand)]
        command: StateCommand,
    },
    /// An entry that contradicts what this device has seen, as after a
    /// file was changed on two devices at once: look at the version that is
    /// there, and take it if it is the right one.
    Alarm {
        #[command(subcommand)]
        command: alarm::Command,
    },
    /// Keeps your keys for this storage in the key store of this device,
    /// so that it opens without the password here. They are guarded by
    /// your login session only, not by a fingerprint or a face. Changing
    /// who has access still asks for the password. Deleting the state
    /// directory does not remove the keys from the key store: run `forget`
    /// first.
    Remember {
        #[command(flatten)]
        open: Opening,
    },
    /// Removes what `remember` has kept for the storage in this folder. It
    /// needs no password.
    Forget(access::Forget),
    /// Getting into a storage of somebody else: ask, and finish once a
    /// member has added you.
    Join {
        #[command(subcommand)]
        command: join::Join,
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
    /// When two members changed the access at the same time: look at the
    /// branches, choose one, and take over what was done in the other.
    Fork {
        #[command(subcommand)]
        command: fork::Fork,
    },
    /// Encrypts again what is still under the keys of an earlier epoch,
    /// which a former member knows: everything, or only a path and what is
    /// below it. It can be interrupted and repeated.
    Reencrypt {
        #[command(flatten)]
        open: Opening,
        /// Path inside the storage.
        path: Option<String>,
    },
    /// Copies a local directory tree into the storage. If it is interrupted,
    /// run it again: it replaces what is there already. New small files are
    /// stored in groups, so an interruption can lose the last group and leave
    /// parts of it, which `check` finds.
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
        Command::Status { open, full } => commands::status(&mut open.storage(&state, keys)?, full),
        Command::Ls { open, path, null } => {
            commands::ls(&mut open.storage(&state, keys)?, &path, null)
        }
        Command::Cat { open, path } => commands::cat(&mut open.storage(&state, keys)?, &path),
        Command::Put { open, path, file } => {
            commands::put(&mut open.storage(&state, keys)?, &path, file.as_deref())
        }
        Command::Mkdir { open, path } => commands::mkdir(&mut open.storage(&state, keys)?, &path),
        Command::Rm { open, path } => commands::rm(&mut open.storage(&state, keys)?, &path),
        Command::Mv {
            open,
            from,
            to,
            yes,
        } => {
            let consent = Consent::of(&open.source, yes);
            commands::mv(&mut open.storage(&state, keys)?, &from, &to, consent)
        }
        Command::Check { open, json, data } => {
            check::check(&mut open.only_looking().storage(&state, keys)?, json, data)
        }
        Command::Repair { open, yes } => {
            check::repair(&mut open.only_looking().storage(&state, keys)?, &yes)
        }
        // An alarm is not silenced by whoever sits down at this device.
        Command::Ignore {
            open,
            ids,
            undo,
            yes,
        } => {
            let consent = Consent::of(&open.source, yes);
            let mut storage = open.only_looking().storage_by_secret(&state)?;
            match undo {
                true => check::stop_ignoring(&mut storage, &ids),
                false => check::ignore(&mut storage, &ids, consent),
            }
        }
        Command::State {
            command:
                StateCommand::Reset {
                    storage,
                    storage_id,
                    yes,
                },
        } => {
            // No password is read, so only somebody at the keyboard is
            // asked.
            let consent = Consent {
                yes,
                interactive: std::io::stdin().is_terminal(),
            };
            session::reset_state(&state, &storage, storage_id.as_deref(), consent)
        }
        Command::Alarm { command } => match command {
            alarm::Command::Show { open, path } => {
                alarm::show(&mut open.storage(&state, keys)?, &path)
            }
            alarm::Command::Cat { open, path } => {
                alarm::cat(&mut open.storage(&state, keys)?, &path)
            }
            // What this device takes for true is not changed by whoever
            // sits down at it.
            alarm::Command::Accept {
                open,
                path,
                id,
                yes,
                rollback,
            } => {
                let consent = Consent::of(&open.source, yes);
                let storage = &mut open.storage_by_secret(&state)?;
                alarm::accept(storage, &path, id.as_deref(), consent, rollback)
            }
        },
        Command::Members { command } => match command {
            access::Members::List { open, json, words } => {
                access::list(&open.storage(&state, keys)?, json, words)
            }
            access::Members::Requests { open, json } => {
                join::requests(&open.storage(&state, keys)?, json)
            }
            // What lets somebody in is never done with remembered keys.
            access::Members::Add(args) => {
                join::add(&mut args.open.storage_by_secret(&state)?, &args)
            }
            access::Members::Reject { open, fingerprint } => {
                join::reject(&mut open.storage_by_secret(&state)?, &fingerprint)
            }
            access::Members::Fingerprint { open, qr } => {
                join::fingerprint(&open.storage(&state, keys)?, qr)
            }
            access::Members::Revoke {
                open,
                fingerprints,
                yes,
            } => {
                let consent = Consent::of(&open.source, yes);
                access::revoke(&mut open.storage_by_secret(&state)?, &fingerprints, consent)
            }
        },
        Command::Join { command } => match command {
            join::Join::Request {
                folder,
                name,
                storage_id,
                again,
                qr,
            } => join::request(
                &state,
                &folder,
                name.as_deref(),
                storage_id.as_deref(),
                again,
                qr,
                keys,
            ),
            join::Join::Show { folder } => join::show(&state, &folder, keys),
            join::Join::Cancel { folder } => join::cancel(&state, &folder, keys),
            join::Join::Finish(args) => join::finish(&state, &args, keys),
        },
        Command::Remember { open } => access::remember(&open.storage(&state, keys)?, &state, keys),
        Command::Forget(args) => access::forget(&state, &args, keys),
        Command::Password(args) => {
            access::password(&mut args.open.storage_by_secret(&state)?, &args)
        }
        Command::RecoveryKey { command } => match command {
            access::RecoveryKey::New { open } => {
                access::recovery_new(&mut open.storage_by_secret(&state)?, &open)
            }
            access::RecoveryKey::Remove { open, yes } => {
                let consent = Consent::of(&open.source, yes);
                access::recovery_remove(&mut open.storage_by_secret(&state)?, consent)
            }
        },
        Command::Identity { command } => match command {
            access::Identity::Replace(args) => {
                let storage = &mut args.open.storage_by_secret(&state)?;
                access::replace(storage, &args, &state, keys)
            }
        },
        Command::SignAgain { open, confirm } => {
            // Vouching for what a former member wrote is a decision of the
            // member, not of whoever sits at a device that remembers.
            let mut storage = match confirm.is_empty() {
                true => open.storage(&state, keys)?,
                false => open.storage_by_secret(&state)?,
            };
            access::sign_again(&mut storage, &confirm)
        }
        Command::Fork { command } => match command {
            fork::Fork::Show { open, json } => fork::show(&open.storage(&state, keys)?, json),
            fork::Fork::Changes { open, branch, json } => {
                fork::changes(&mut open.storage(&state, keys)?, branch.as_deref(), json)
            }
            // What decides about the access of others is never done with
            // remembered keys, and neither is what rewrites the storage.
            fork::Fork::Choose {
                open,
                branch,
                yes,
                own,
            } => {
                let consent = Consent::of(&open.source, yes);
                match open.storage_by_secret_or_left(&state)? {
                    session::Opened::Usual(mut storage) => {
                        fork::choose(&mut storage, branch.as_deref(), consent, &open, &own)
                    }
                    session::Opened::AfterLeft(storage) => fork::finish(storage, &open, &own),
                }
            }
            fork::Fork::Merge {
                open,
                remove,
                admit,
                admit_disputed,
                yes,
            } => {
                let consent = Consent::of(&open.source, yes);
                let storage = &mut open.storage_by_secret(&state)?;
                fork::merge(storage, &remove, &admit, admit_disputed, consent)
            }
            fork::Fork::Adopt {
                open,
                paths,
                although_removed,
            } => fork::adopt(
                &mut open.storage_by_secret(&state)?,
                &paths,
                although_removed,
            ),
            fork::Fork::Clean {
                open,
                yes,
                lock_out,
            } => {
                let consent = Consent::of(&open.source, yes);
                fork::clean(&mut open.storage_by_secret(&state)?, consent, &lock_out)
            }
        },
        Command::Reencrypt { open, path } => {
            fork::reencrypt(&mut open.storage_by_secret(&state)?, path.as_deref())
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
        // By the storage and by the person.
        let (id, member) = name
            .strip_prefix("storage:")
            .unwrap()
            .split_once(":member:")
            .unwrap();
        assert!(id.len() == 32 && Path::new(&device.path("state")).join(id).is_dir());
        let mark = Path::new(&device.path("state")).join("remembered").join(id);
        assert_eq!(fs::read_to_string(mark).unwrap(), member);
        assert_eq!(member.len(), 64);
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
        let args = ["identity", "replace", "--new-password-file", &new, "--yes"];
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

    /// As the second person at the same login: Bob, with a state directory
    /// and a password of his own.
    fn as_bob(device: &Device, args: &[&str]) -> Result<(), Failure> {
        let (storage, state) = (device.path("storage"), device.path("bob"));
        let password = device.path("bob password");
        let mut all = vec![
            "clatra",
            args[0],
            "--storage",
            &storage,
            "--state-dir",
            &state,
        ];
        if args[0] != "forget" {
            all.extend(["--password-file", &password]);
        }
        all.extend(&args[1..]);
        run(Cli::try_parse_from(all).unwrap(), &device.keys)
    }

    /// Makes Bob a member, through the library: the command line cannot
    /// invite yet. Returns the member ids of the first person and of Bob.
    fn add_bob(device: &Device) -> ([u8; 32], [u8; 32]) {
        use clatra_core::{
            fingerprint::fingerprint_bytes,
            slots::{Argon2Params, seal_password_slot},
            types::Suite,
        };
        use clatra_storage::disk::RealDisk;
        use clatra_vfs::{Key, Storage, USUAL_ATTEMPTS, leave_request};

        let disk = || RealDisk::new(device.path("storage"));
        let bob = Identity::generate();
        let print = fingerprint_bytes(&bob.kem.public_key(), &bob.signing.verifying_key());
        leave_request(disk(), &bob, Some("Bob"), 1, None).unwrap();
        let state = device.path("state");
        let id = fs::read_dir(&state).unwrap().find_map(|entry| {
            let name = entry.unwrap().file_name().into_string().unwrap();
            let id = data_encoding::HEXLOWER.decode(name.as_bytes()).ok();
            id.and_then(|id| <[u8; 16]>::try_from(id).ok())
        });
        let key = Key::Password {
            password: "correct horse",
            keyfile: None,
            max_memory_kib: 1 << 20,
            max_attempts: USUAL_ATTEMPTS,
        };
        let mut alice = Storage::open(disk(), RealDisk::new(&state), &id.unwrap(), &key).unwrap();
        alice.approve(&bob.id(), &print).unwrap();
        let alice_id = alice.own_id();
        let me = alice.config().members.iter().find(|m| m.id() == alice_id);
        let me = me.unwrap();
        let inviter = fingerprint_bytes(&me.kem_public, &me.verifying_key);
        drop(alice);
        fs::create_dir_all(device.path("bob")).unwrap();
        let key = Key::Identity(&bob);
        let mut offers = Storage::<_, RealDisk>::offers(disk(), &key, None).unwrap();
        let local = RealDisk::new(device.path("bob"));
        let mut joined = Storage::accept_offer(disk(), local, offers.remove(0)).unwrap();
        let suite = Suite::from_id(joined.config().suite_id).unwrap();
        let params = Argon2Params {
            m_kib: Argon2Params::MIN_M_KIB,
            t: Argon2Params::MIN_T,
            p: 1,
            salt: [7; 16],
        };
        let slots = |me: &_| {
            Ok(vec![seal_password_slot(
                suite,
                "bob's own",
                None,
                params,
                me,
            )?])
        };
        joined.finish_joining(&inviter, slots).unwrap();
        device.secret("bob password", "bob's own");
        (alice_id, bob.id())
    }

    /// Two people share one login and one storage, each with a state
    /// directory of their own.
    #[test]
    fn two_members_on_one_login_do_not_take_each_other_s_keys() {
        let device = Device::new();
        let (alice, bob) = add_bob(&device);
        device.run("password", &["remember"]).unwrap();
        as_bob(&device, &["remember"]).unwrap();
        // Each has an item, with the keys of that person.
        let kept: Vec<(String, [u8; 32])> = {
            let items = device.keys.items.borrow();
            let whose = |secret: &Vec<u8>| {
                let seed: [u8; 96] = secret[1..].try_into().unwrap();
                Identity::from_seed(&clatra_core::types::Secret::from_bytes(seed)).id()
            };
            items
                .iter()
                .map(|(name, secret)| (name.clone(), whose(secret)))
                .collect()
        };
        assert_eq!(kept.len(), 2);
        for (name, id) in &kept {
            assert!(
                name.ends_with(&data_encoding::HEXLOWER.encode(id)),
                "{name}"
            );
        }
        assert!(
            [alice, bob]
                .iter()
                .all(|id| kept.iter().any(|(_, kept)| kept == id))
        );
        // Both open without a password, each as themselves.
        device
            .run("no such file", &["mkdir", "from alice"])
            .unwrap();
        as_bob(&device, &["ls"]).unwrap();

        // Keys of the other one under one's own name are not taken: another
        // program of the login can write there.
        let name_of = |id: &[u8; 32]| kept.iter().find(|(_, kept)| kept == id).unwrap().0.clone();
        let bobs = device.keys.items.borrow()[&name_of(&bob)].clone();
        let alices = device
            .keys
            .items
            .borrow_mut()
            .insert(name_of(&alice), bobs)
            .unwrap();
        assert_eq!(device.code("wrong", &["ls"]), Some(WRONG_KEY));
        device.run("password", &["ls"]).unwrap();
        device
            .keys
            .items
            .borrow_mut()
            .insert(name_of(&alice), alices);

        // Forgetting in one state directory leaves the other's keys.
        as_bob(&device, &["forget"]).unwrap();
        assert_eq!(device.keys.items.borrow().len(), 1);
        device.run("wrong", &["ls"]).unwrap();
        assert!(as_bob(&device, &["ls"]).is_ok(), "his password still opens");
    }

    #[test]
    fn changing_the_password_asks_for_the_present_one() {
        let device = Device::new();
        let (_, bob) = add_bob(&device);
        device.run("password", &["remember"]).unwrap();
        device.run("wrong", &["ls"]).unwrap();
        device.secret("new", "another password");
        let new = device.path("new");
        let bob = clatra_core::fingerprint::fingerprint_link(&bob_print(&device, &bob));
        // Whoever sits down at the device does not have the password.
        let changes: [&[&str]; 5] = [
            &["password", "--new-password-file", &new],
            &["recovery-key", "new"],
            &["recovery-key", "remove", "--yes"],
            &[
                "identity",
                "replace",
                "--new-password-file",
                &new,
                "--no-recovery-key",
                "--yes",
            ],
            &["members", "revoke", &bob, "--yes"],
        ];
        for change in changes {
            assert_eq!(device.code("wrong", change), Some(WRONG_KEY), "{change:?}");
        }
        device
            .run("password", &["members", "revoke", &bob, "--yes"])
            .unwrap();
        device
            .run("password", &["password", "--new-password-file", &new])
            .unwrap();
        device.run("new", &["ls", "--no-remembered"]).unwrap();
    }

    /// The fingerprint of a member, read from the folder.
    fn bob_print(device: &Device, id: &[u8; 32]) -> [u8; 20] {
        use clatra_core::{config::Config, fingerprint::fingerprint_bytes};
        let configs = Path::new(&device.path("storage")).join("config");
        let found = fs::read_dir(configs).unwrap().find_map(|file| {
            let config = Config::decode(&fs::read(file.unwrap().path()).unwrap()).unwrap();
            let member = config.members.iter().find(|m| m.id() == *id)?;
            Some(fingerprint_bytes(&member.kem_public, &member.verifying_key))
        });
        found.unwrap()
    }

    #[test]
    fn everything_of_a_state_directory_is_forgotten_at_once() {
        let device = Device::new();
        add_bob(&device);
        device.run("password", &["remember"]).unwrap();
        as_bob(&device, &["remember"]).unwrap();
        let state = device.path("state");
        let all = ["clatra", "forget", "--all", "--state-dir", &state];
        run(Cli::try_parse_from(all).unwrap(), &device.keys).unwrap();
        // Of this state directory: Bob's is his.
        assert_eq!(device.keys.items.borrow().len(), 1);
        assert!(!device.is_marked());
        assert_eq!(device.code("wrong", &["ls"]), Some(WRONG_KEY));
        as_bob(&device, &["ls"]).unwrap();
        run(Cli::try_parse_from(all).unwrap(), &device.keys).unwrap();
        // Not together with a storage.
        let both = ["clatra", "forget", "--all", "--storage", &state];
        assert!(Cli::try_parse_from(both).is_err());
    }

    #[test]
    fn mark_is_there_before_the_item() {
        let device = Device::new();
        device.run("password", &["remember"]).unwrap();
        // As after a crash between the two: the mark alone.
        device.keys.items.borrow_mut().clear();
        assert!(device.is_marked());
        device.run("password", &["ls"]).unwrap();
        assert_eq!(device.code("wrong", &["ls"]), Some(WRONG_KEY));
        // A key store that fails leaves the mark as it was: none.
        device.run("", &["forget"]).unwrap();
        *device.keys.is_broken.borrow_mut() = true;
        assert!(device.run("password", &["remember"]).is_err());
        assert!(!device.is_marked());
    }

    /// After `state reset` a device that remembers its keys opens the
    /// storage too: the consent was given, and the password is asked.
    #[test]
    fn state_reset_is_honoured_on_a_device_that_remembers() {
        let device = Device::new();
        device.run("password", &["remember"]).unwrap();
        let state = PathBuf::from(device.path("state"));
        let id = fs::read_dir(&state).unwrap().find_map(|e| {
            let name = e.unwrap().file_name().into_string().unwrap();
            (name.len() == 32).then_some(name)
        });
        let log = state.join(id.unwrap()).join("state.log");
        fs::remove_file(&log).unwrap();
        // Without the consent it stays an error, remembered keys or not.
        assert!(device.run("password", &["ls"]).is_err());
        let (storage, dir) = (device.path("storage"), device.path("state"));
        let reset = [
            "clatra",
            "state",
            "reset",
            "--storage",
            &storage,
            "--state-dir",
            &dir,
            "--yes",
        ];
        run(Cli::try_parse_from(reset).unwrap(), &device.keys).unwrap();
        device.run("password", &["ls"]).unwrap();
        assert!(log.exists());
        device.run("password", &["ls"]).unwrap();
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
