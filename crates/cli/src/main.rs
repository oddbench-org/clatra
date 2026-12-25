//! The command line client of Clatra. It only parses commands, asks the human
//! and prints; everything else is in `clatra-vfs`.
#![forbid(unsafe_code)]

mod access;
mod access_text;
mod alarm;
mod check;
mod commands;
mod create;
mod decide;
mod failure;
mod keys;
mod names;
mod place;
mod qr;
mod reencrypt;
mod secret;
mod session;
mod tree;

#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod common;

use std::{io::IsTerminal, path::PathBuf, process::ExitCode};

use clap::{Parser, Subcommand};

use crate::{
    failure::Failure,
    keys::KeyStore,
    secret::Consent,
    session::{AtTerminal, Opening},
};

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
    Create(create::Create),
    /// Shows the notices of what this program contains of others.
    Licenses,
    /// Shows the storage: its id, whose it is, what you may do in it, and
    /// whether something has to arrive before it can be written to.
    Status {
        #[command(flatten)]
        open: Opening,
        /// Also count what former members can still read. Every directory is
        /// read for that, which takes a while on a large storage.
        #[arg(long)]
        full: bool,
        /// One object for scripts instead of lines for humans.
        #[arg(long)]
        json: bool,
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
        /// Also make the folder of each directory that has none, so that it can be
        /// written to. Do that when syncing is over: nobody can tell an empty
        /// directory from one that is still arriving, and some services do not carry
        /// empty folders.
        #[arg(long)]
        folders: bool,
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
    /// What waits for you: whether to go on without a change to who has access that
    /// does not arrive, and what former Admins have removed without effect.
    Decide {
        #[command(subcommand)]
        command: decide::Command,
    },
    /// Keeps your keys for this storage in the key store of this device,
    /// so that it opens without the password here. They are guarded by
    /// your login session only, not by a fingerprint or a face. Changing
    /// your password still asks for the present one. Deleting the state
    /// directory does not remove the keys from the key store: run `forget`
    /// first.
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
    /// Changes your password. A recovery key stays as it is. The old
    /// password still opens the storage for whoever has the folder and takes
    /// the newer file out of it.
    Password(access::Password),
    /// Encrypts again what former members can still read: everything, or
    /// only a path and what is below it. It can be interrupted and repeated.
    Reencrypt {
        #[command(flatten)]
        open: Opening,
        /// Path inside the storage.
        path: Option<String>,
    },
    /// Copies a local directory tree into the storage. If it is interrupted,
    /// run it again: what is there already and the same is left as it is, and
    /// other files are replaced. New small files are stored in groups, so an
    /// interruption can lose the last group and leave parts of it, which
    /// `check` finds.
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
    let open = |open: &Opening| open.storage(&state, keys);
    // Whoever reads what is said at the terminal, if somebody does.
    let is_terminal = std::io::stderr().is_terminal();
    let person = |how: &Opening| {
        let is_read = how.source.is_read_by_a_person(is_terminal);
        is_read.then_some(AtTerminal)
    };
    match cli.command {
        Command::Licenses => unreachable!("handled above"),
        Command::Create(args) => create::create(&state, &args),
        Command::Status {
            open: how,
            full,
            json,
        } => open(&how)?.run(|storage| commands::status(storage, full, json)),
        Command::Ls {
            open: how,
            path,
            null,
        } => open(&how)?.run_to_show(|storage| commands::ls(storage, &path, null)),
        Command::Cat { open: how, path } => {
            open(&how)?.run_to_show(|storage| commands::cat(storage, &path))
        }
        Command::Put {
            open: how,
            path,
            file,
        } => open(&how)?.run_to_write(person(&how), |storage| {
            commands::put(storage, &path, file.as_deref())
        }),
        Command::Mkdir { open: how, path } => {
            open(&how)?.run_to_write(person(&how), |storage| commands::mkdir(storage, &path))
        }
        Command::Rm { open: how, path } => {
            open(&how)?.run_to_write(person(&how), |storage| commands::rm(storage, &path))
        }
        Command::Mv {
            open: how,
            from,
            to,
            yes,
        } => {
            let consent = Consent::of(&how.source, yes);
            open(&how)?.run_to_write(person(&how), |storage| {
                commands::mv(storage, &from, &to, consent)
            })
        }
        Command::Check {
            open: how,
            json,
            data,
        } => open(&how.only_looking())?.run(|storage| check::check(storage, json, data)),
        Command::Repair {
            open: how,
            folders,
            yes,
        } => {
            // Whoever sits down at this device can do that too: a name that is given
            // back and an empty folder change nothing of what it takes for true.
            open(&how.only_looking())?.run(|storage| check::repair(storage, folders, &yes))
        }
        // An alarm is not silenced by whoever sits down at this device.
        Command::Ignore {
            open: how,
            ids,
            undo,
            yes,
        } => {
            let consent = Consent::of(&how.source, yes);
            let session = how.only_looking().storage_by_secret(&state)?;
            session.run(|storage| match undo {
                true => check::stop_ignoring(storage, &ids),
                false => check::ignore(storage, &ids, consent),
            })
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
            alarm::Command::Show { open: how, path } => {
                open(&how)?.run_to_show(|storage| alarm::show(storage, &path))
            }
            alarm::Command::Cat { open: how, path } => {
                open(&how)?.run_to_show(|storage| alarm::cat(storage, &path))
            }
            // What this device takes for true is not changed by whoever
            // sits down at it.
            alarm::Command::Accept {
                open: how,
                path,
                id,
                yes,
                rollback,
            } => {
                let consent = Consent::of(&how.source, yes);
                let session = how.storage_by_secret(&state)?;
                session
                    .run(|storage| alarm::accept(storage, &path, id.as_deref(), consent, rollback))
            }
        },
        Command::Members { command } => match command {
            access::Members::List {
                open: how,
                json,
                words,
            } => open(&how)?.run_to_show(|storage| access::list(storage, json, words)),
            access::Members::Fingerprint {
                open: how,
                of_owner,
                qr,
            } => open(&how)?.run_to_show(|storage| access::fingerprint(storage, of_owner, qr)),
        },
        Command::Decide { command } => match command {
            decide::Command::List { open: how, json } => {
                open(&how.only_looking())?.run(|storage| decide::list(storage, json))
            }
            // Going on without a removal is to write for whoever was removed, and
            // nobody is told again of what is hidden. Both are for the person, not for
            // whoever sits down at this device.
            decide::Command::Yes { open: how, ids } => {
                let session = how.storage_by_secret(&state)?;
                session.run(|storage| decide::answer(storage, &ids, true))
            }
            decide::Command::No { open: how, ids } => {
                open(&how)?.run(|storage| decide::answer(storage, &ids, false))
            }
            decide::Command::Hide {
                open: how,
                admin,
                undo,
            } => {
                let session = how.storage_by_secret(&state)?;
                session.run(|storage| decide::hide(storage, &admin, undo, person(&how)))
            }
        },
        Command::Remember { open: how } => {
            open(&how)?.run(|storage| access::remember(storage, &state, keys))
        }
        Command::Forget(args) => access::forget(&state, &args, keys),
        Command::Password(args) => {
            let session = args.open.storage_by_secret(&state)?;
            session.run(|storage| access::password(storage, &args))
        }
        Command::Reencrypt { open: how, path } => how
            .storage_by_secret(&state)?
            .run_to_write(person(&how), |storage| {
                reencrypt::reencrypt(storage, path.as_deref())
            }),
        Command::Import(args) => open(&args.open)?
            .run_to_write(person(&args.open), |storage| tree::import(storage, &args)),
        Command::Export(args) => {
            open(&args.open)?.run_to_show(|storage| tree::export(storage, &args))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::{Path, PathBuf},
        sync::atomic::{AtomicU32, Ordering},
    };

    use clatra_core::{
        fingerprint::fingerprint_groups,
        identity::Identity,
        people::{Role, any_change},
    };
    use data_encoding::HEXLOWER;

    use super::*;
    use crate::{
        failure::{WAITS, WRONG_KEY},
        keys::testing::Memory,
        session::Person,
    };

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
            let key = device.path("owner key");
            let made = [
                "create",
                "--argon-memory",
                "64",
                "--save-recovery-key",
                &key,
            ];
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
                "members" | "decide" => 2,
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

    /// In a folder that this device has forgotten, a storage that somebody has put
    /// beside the known one is a question for the remembered keys as well.
    #[test]
    fn remembered_keys_do_not_choose_between_two_storages() {
        let device = Device::new();
        device.run("password", &["remember"]).unwrap();
        fs::remove_dir_all(Path::new(&device.path("state")).join("folders")).unwrap();
        let other = Device::new();
        let config = PathBuf::from(device.path("storage")).join("config");
        for (file, bytes) in common::files_in(other.path("storage/config").as_ref()) {
            fs::write(config.join(file.file_name().unwrap()), bytes).unwrap();
        }
        let refused = device.run("password", &["ls"]).unwrap_err().to_string();
        assert!(refused.contains("whose storage is meant"), "{refused}");
        let (name, _) = device.item();
        let id = name.split(':').nth(1).unwrap();
        device.run("wrong", &["ls", "--storage-id", id]).unwrap();
        device.run("wrong", &["ls"]).unwrap();
    }

    #[test]
    fn keys_that_no_longer_open_give_way_to_the_password() {
        let device = Device::new();
        device.run("password", &["remember"]).unwrap();
        let (name, _) = device.item();
        // Keys that the storage does not know.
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

    fn owner_of(device: &Device) -> common::Owner {
        let key = fs::read_to_string(device.path("owner key")).unwrap();
        let (folder, state) = (device.path("storage").into(), device.path("state").into());
        common::Owner::new(folder, state, "correct horse", &key)
    }

    /// Makes Bob an Editor. Returns the id of the first person, and Bob.
    fn add_bob(device: &Device) -> ([u8; 32], Identity) {
        let owner = owner_of(device);
        let bob = owner.add(device.path("bob").as_ref(), "bob's own", Role::Editor);
        device.secret("bob password", "bob's own");
        (owner.open().own_id(), bob)
    }

    /// One item for each state directory and storage: who opens there with
    /// another password and is remembered takes the place of the one before.
    #[test]
    fn keys_remembered_later_take_the_place_of_those_before() {
        let device = Device::new();
        let (_, bob) = add_bob(&device);
        device.run("password", &["remember"]).unwrap();
        let (_, alices) = device.item();
        // The device knows whose it is, so that is said.
        let refused = device.run("bob password", &["remember", "--no-remembered"]);
        let refused = refused.unwrap_err().to_string();
        assert!(refused.contains("--member"), "{refused}");
        let print = fingerprint_groups(&common::fingerprint(&bob));
        let args = ["remember", "--no-remembered", "--member", &print];
        device.run("bob password", &args).unwrap();
        let (name, bobs) = device.item();
        assert_ne!(alices, bobs);
        assert!(name.ends_with(&data_encoding::HEXLOWER.encode(&bob.id())));
        device.run("wrong", &["ls"]).unwrap();
    }

    /// Two people share one login and one storage, each with a state
    /// directory of their own.
    #[test]
    fn two_members_on_one_login_do_not_take_each_other_s_keys() {
        let device = Device::new();
        let (alice, bob) = add_bob(&device);
        let bob = bob.id();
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

    /// Goes on without whatever is missing.
    struct Goes<'a> {
        asked: &'a mut usize,
    }

    impl Person for Goes<'_> {
        fn reads(&mut self, _: String) {}

        fn answers(&mut self, _: &str) -> Result<Option<String>, Failure> {
            *self.asked += 1;
            Ok(Some("go".into()))
        }
    }

    /// Whoever sits down at the device could have it write for somebody who was
    /// removed, and nobody would be told.
    #[test]
    fn remembered_keys_decide_nothing() {
        let device = Device::new();
        let (_, bob) = add_bob(&device);
        let owner = owner_of(&device);
        let carol = owner.add(device.path("carol").as_ref(), "carol's own", Role::Editor);
        owner.set_role(&bob, Role::Admin);
        let id = *owner.open().id();
        let config = PathBuf::from(device.path("storage")).join("config");
        let known = || {
            let files = common::files_in(&config).into_keys();
            let changes = files.filter(|file| file.extension().is_some_and(|e| e == "clc"));
            let hash = |file: PathBuf| HEXLOWER.decode(file.file_stem()?.to_str()?.as_bytes()).ok();
            let hashes = changes.map(|file| hash(file).unwrap().try_into().unwrap());
            hashes.collect::<Vec<[u8; 32]>>()
        };
        let leave = |people, known: &[[u8; 32]]| {
            let (bytes, change) = any_change(&bob, &id, people, known, &[&bob]);
            let name = HEXLOWER.encode(&change.hash);
            fs::write(config.join(format!("{name}.clc")), bytes).unwrap();
        };
        device.run("password", &["remember"]).unwrap();
        let names = |missing: u8| leave(vec![], &[&known()[..], &[[missing; 32]]].concat());
        let question = || {
            let questions = owner.open().open_questions();
            questions.first().map(|one| HEXLOWER.encode(&one.id))
        };

        // It opens with the remembered keys, but not with this password.
        let needs_password = |args: &[&str]| {
            let why = device.run("wrong", args).unwrap_err().to_string();
            assert!(why.contains("password or key"), "{why}");
        };

        names(7);
        let asked = question().unwrap();
        let yes = ["decide", "yes", &asked];
        needs_password(&yes);
        // These change nothing.
        device.run("wrong", &["decide", "no", &asked]).unwrap();
        device.run("wrong", &["decide", "list"]).unwrap();
        assert_eq!(device.code("wrong", &["mkdir", "a"]), Some(WAITS));
        assert_eq!(question().as_ref(), Some(&asked));
        device.run("password", &yes).unwrap();
        assert_eq!(question(), None);
        device.run("wrong", &["mkdir", "a"]).unwrap();

        // The same at a terminal.
        names(8);
        let (storage, state) = (device.path("storage"), device.path("state"));
        let password = device.path("password");
        let mut times = 0;
        let mut write = |more: &[&str]| {
            let line = [
                "clatra",
                "ls",
                "--storage",
                &storage,
                "--password-file",
                &password,
            ];
            let line = line.iter().chain(more);
            let Command::Ls { open, .. } = Cli::try_parse_from(line).unwrap().command else {
                unreachable!("it says so");
            };
            let session = open.storage(state.as_ref(), &device.keys).unwrap();
            let person = Goes { asked: &mut times };
            let done = session.run_to_write(Some(person), |_| Ok(()));
            (done, times)
        };
        let (done, times) = write(&[]);
        let why = done.unwrap_err();
        let command = format!("`clatra decide yes {}`", question().unwrap());
        assert!(
            why.code() == WAITS && why.to_string().contains(&command),
            "{why}"
        );
        assert_eq!(times, 0);
        let (done, times) = write(&["--no-remembered"]);
        done.unwrap();
        assert_eq!((times, question()), (1, None));

        // What was removed without effect can be shown to anybody, and that is all.
        let before = known();
        owner.set_role(&bob, Role::Editor);
        leave(vec![common::entry(&carol, Role::Nobody)], &before);
        assert_eq!(device.code("wrong", &["mkdir", "b"]), Some(WAITS));
        device.run("wrong", &["decide", "list"]).unwrap();
        device.run("wrong", &["mkdir", "b"]).unwrap();
        let print = common::fingerprint(&bob);
        let groups = fingerprint_groups(&print);
        let hide = ["decide", "hide", &groups];
        let undo = ["decide", "hide", &groups, "--undo"];
        for (args, hidden) in [(&hide[..], vec![print]), (&undo, vec![])] {
            let before = owner.open().hidden();
            needs_password(args);
            assert_eq!(owner.open().hidden(), before);
            device.run("password", args).unwrap();
            assert_eq!(owner.open().hidden(), hidden);
        }
    }

    /// Bob is a member as far as this device knows. What is missing can have removed him,
    /// and he can sit down here with his own password.
    #[test]
    fn password_of_another_member_decides_nothing_for_remembered_keys() {
        let device = Device::new();
        let (_, bob) = add_bob(&device);
        let owner = owner_of(&device);
        let carol = owner.add(device.path("carol").as_ref(), "carol's own", Role::Editor);
        owner.set_role(&carol, Role::Admin);
        let id = *owner.open().id();
        let alice = owner.open().own_identity().unwrap();
        let config = PathBuf::from(device.path("storage")).join("config");
        let known = || -> Vec<[u8; 32]> {
            let files = common::files_in(&config).into_keys();
            let changes = files.filter(|file| file.extension().is_some_and(|e| e == "clc"));
            let hash = |file: PathBuf| HEXLOWER.decode(file.file_stem()?.to_str()?.as_bytes()).ok();
            let known = changes.map(|file| hash(file).unwrap().try_into().unwrap());
            known.collect()
        };
        let leave = |people, known: &[[u8; 32]]| {
            let (bytes, change) = any_change(&carol, &id, people, known, &[&carol, &alice]);
            let name = HEXLOWER.encode(&change.hash);
            fs::write(config.join(format!("{name}.clc")), bytes).unwrap();
        };
        device.run("password", &["remember"]).unwrap();
        leave(vec![], &[&known()[..], &[[7; 32]]].concat());

        let writes = || device.code("wrong", &["mkdir", "a"]);
        assert_eq!(writes(), Some(WAITS));
        let asked = HEXLOWER.encode(&owner.open().open_questions()[0].id);
        let print = fingerprint_groups(&common::fingerprint(&bob));
        let yes = ["decide", "yes", &asked, "--member", &print];
        device.run("bob password", &yes).unwrap();
        assert_eq!(writes(), Some(WAITS));
        device.run("password", &["decide", "yes", &asked]).unwrap();
        assert_eq!(writes(), None);

        // Nor has she seen what he has seen, or hidden what he wants to hide.
        let before = known();
        owner.set_role(&carol, Role::Editor);
        leave(vec![common::entry(&bob, Role::Nobody)], &before);
        let writes = || device.code("wrong", &["mkdir", "b"]);
        assert_eq!(writes(), Some(WAITS));
        let of_carol = fingerprint_groups(&common::fingerprint(&carol));
        for args in [&["decide", "list"][..], &["decide", "hide", &of_carol]] {
            let args = [args, &["--member", &print]].concat();
            device.run("bob password", &args).unwrap();
            assert_eq!(writes(), Some(WAITS));
        }
        device.run("wrong", &["decide", "list"]).unwrap();
        assert_eq!(writes(), None);
        assert_eq!(owner.open().hidden(), [[0; 20]; 0]);
    }

    /// An empty folder says nothing about what is true.
    #[test]
    fn remembered_keys_give_a_directory_its_folder() {
        let device = Device::new();
        device.run("password", &["remember"]).unwrap();
        device.run("wrong", &["mkdir", "a"]).unwrap();
        let folders = || {
            let first = fs::read_dir(device.path("storage/d")).unwrap();
            let inner = first.flat_map(|dir| fs::read_dir(dir.unwrap().path()).unwrap());
            inner.map(|dir| dir.unwrap().path()).collect::<Vec<_>>()
        };
        let all = folders().len();
        let is_empty = |dir: &PathBuf| fs::read_dir(dir).unwrap().next().is_none();
        fs::remove_dir(folders().into_iter().find(is_empty).unwrap()).unwrap();
        device.run("wrong", &["repair", "--folders"]).unwrap();
        assert_eq!(folders().len(), all);
    }

    #[test]
    fn changing_the_password_asks_for_the_present_one() {
        let device = Device::new();
        device.run("password", &["remember"]).unwrap();
        let (_, kept) = device.item();
        device.run("wrong", &["ls"]).unwrap();
        device.secret("new", "another password");
        let new = device.path("new");
        // Whoever sits down at the device does not have the password.
        let change = ["password", "--new-password-file", &new];
        assert_eq!(device.code("wrong", &change), Some(WRONG_KEY));
        device.run("password", &change).unwrap();
        device.run("new", &["ls", "--no-remembered"]).unwrap();
        // A new password changes nothing about what is remembered.
        assert_eq!(device.item().1, kept);
        device.run("wrong", &["ls"]).unwrap();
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
