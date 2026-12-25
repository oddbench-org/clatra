//! Making a storage, and handing over its recovery key before.

use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use clap::Args;
use clatra_core::{
    identity::Argon2Cost,
    people::{NewRecoveryKey, NewWay, RecoveryKey, Role},
};
use clatra_storage::{
    disk::{Disk, RealDisk},
    layout::AccessFile,
};
use clatra_vfs::{Error, Founding, Storage, can_be_made, traces};
use data_encoding::HEXLOWER;
use zeroize::Zeroizing;

use crate::{
    access::check_cost,
    access_text::few,
    failure::Failure,
    names::escape,
    place,
    secret::{self, Consent, Source, Terminal},
    session::Session,
};

#[derive(Args)]
pub struct Create {
    /// The folder for the storage; made if it is missing.
    #[arg(short = 's', long, value_name = "DIR")]
    storage: PathBuf,
    #[command(flatten)]
    source: Source,
    /// Pads files, so that their sizes tell less.
    #[arg(long)]
    padding: bool,
    /// Memory for each try of the password, in MiB: more slows down guessing.
    #[arg(long, value_name = "MIB", default_value_t = 256)]
    argon_memory: u32,
    /// Passes over that memory.
    #[arg(long, value_name = "N", default_value_t = 3)]
    argon_passes: u32,
    /// Print the recovery key on the standard output, for a script or to send
    /// it into a file. If the output and the questions go to the terminal, the
    /// key is shown there and typed back, as without this option.
    #[arg(long, conflicts_with_all = ["save_recovery_key", "no_recovery_key"])]
    recovery_key: bool,
    /// Write the recovery key to this file, which must not exist yet. It is
    /// not encrypted there. On Unix other users cannot read it; on Windows
    /// whoever can open the folder can.
    #[arg(long, value_name = "FILE", conflicts_with = "no_recovery_key")]
    save_recovery_key: Option<PathBuf>,
    /// Make no recovery key. The keys of the owner are lost then from the
    /// start: nobody can ever be invited, and nobody who learns the password
    /// can be shut out. A forgotten password loses everything.
    #[arg(long)]
    no_recovery_key: bool,
    /// Do not ask if there are ways to sign in to a storage here that is not
    /// here itself.
    #[arg(long)]
    yes: bool,
}

/// How the recovery key gets to the person.
enum HandOver<'a> {
    Show,
    Print,
    Save(&'a Path),
    None,
}

const WHAT_THE_KEY_IS: &str = "This is your recovery key. It makes you the owner: only with it \
    can you invite people, name Admins, or shut out somebody who knows the password. Whoever \
    has it owns this storage for good. Write it down, or keep it in a password manager.";
const WITHOUT_A_KEY: &str = "Without a recovery key the keys of the owner are lost from the \
    start. You will never be able to invite anybody to this storage, or to shut out somebody who \
    learns the password; that would take a new storage.";
/// Then nothing is made: a person who cannot type it has not kept it.
const TRIES: usize = 3;

pub fn create(state: &Path, args: &Create) -> Result<(), Failure> {
    create_with(state, args, args.source.is_interactive(), &mut secret::Real)
}

/// The order matters: what can fail without writing comes before the key is
/// handed over, and that before the first file. So nobody has a storage without
/// the key that owns it. A key can be left without a storage, and then the exit
/// code says so.
pub fn create_with(
    state: &Path,
    args: &Create,
    is_interactive: bool,
    human: &mut dyn Terminal,
) -> Result<(), Failure> {
    place::prepare(state, &args.storage)?;
    let how = match (&args.save_recovery_key, args.recovery_key) {
        (Some(file), _) => HandOver::Save(file),
        _ if args.no_recovery_key => HandOver::None,
        // Into a file, by a person who has asked for that.
        (None, true) if !human.shows_output() => HandOver::Print,
        _ if is_interactive => HandOver::Show,
        (None, true) => HandOver::Print,
        (None, false) => {
            return Err(Failure::new(
                "the password does not come from the terminal, so nobody is asked about the \
                 recovery key: choose --recovery-key, --save-recovery-key FILE or \
                 --no-recovery-key",
            ));
        }
    };
    let cost = Argon2Cost {
        m_kib: args.argon_memory.saturating_mul(1024),
        t: args.argon_passes,
        p: 1,
    };
    check_cost(cost)?;
    match how {
        HandOver::Save(file) => can_be_saved(file, &args.storage)?,
        HandOver::Print if human.prints_into(&args.storage) => {
            return Err(Failure::new(
                "the standard output goes into a file inside the storage folder, where everybody \
                 would find the key. Nothing was made",
            ));
        }
        _ => {}
    }
    let consent = Consent {
        yes: args.yes,
        interactive: is_interactive,
    };
    let in_spite_of = left_here(state, args, consent)?;
    let password = args.source.password("New password", true)?;
    fs::create_dir_all(&args.storage)?;
    // On Windows this is a mark for the Explorer, and forbids nothing in a folder.
    if cfg!(unix) && fs::metadata(&args.storage)?.permissions().readonly() {
        return Err(Failure::new(format!(
            "{} may only be read, so no storage can be made there",
            args.storage.display()
        )));
    }

    let recovery_key = match how {
        HandOver::Show => Some(show(human)?),
        HandOver::Print => {
            let key = print(human)?;
            if is_interactive {
                eprintln!(
                    "The recovery key went to the standard output. It is not encrypted there. It \
                     makes whoever has it the owner of this storage for good."
                );
            }
            Some(key)
        }
        HandOver::Save(file) => Some(save(file)?),
        HandOver::None if is_interactive => {
            let question = format!("{WITHOUT_A_KEY} Type \"no key\" to go on without one:");
            match human.ask(&question)? {
                Some(typed) if typed.eq_ignore_ascii_case("no key") => None,
                _ => return Err(Failure::new("nothing was made")),
            }
        }
        HandOver::None => None,
    };
    let way = NewWay::Password {
        text: &password,
        key_file: None,
        cost,
    };
    let founding = Founding {
        recovery_key: recovery_key.as_ref(),
        ways: &[way],
        role: Role::Editor,
        padding: args.padding,
        in_spite_of: &in_spite_of,
    };
    let (disk, local) = (RealDisk::new(&args.storage), RealDisk::new(state));
    let storage = Storage::create(disk, local, &founding).map_err(|e| match e {
        Error::Unfinished(_) => unfinished(recovery_key.is_some()),
        e => Failure::new(match recovery_key {
            None => format!("nothing was made: {e}"),
            Some(_) => {
                format!("nothing was made, and the recovery key that you have is of no use: {e}")
            }
        }),
    })?;
    let bound = place::bind(state, &args.storage, storage.id());
    Session::new(storage, false, true).run(|storage| {
        // The first change can be on this device only so far. Then there is nothing in
        // the folder that anybody could open.
        if storage.prepare_to_write().is_err() {
            return Err(unfinished(recovery_key.is_some()));
        }
        let id = HEXLOWER.encode(storage.id());
        eprintln!("Made storage {id} in {}.", args.storage.display());
        bound.map_err(|e| {
            Failure::new(format!(
                "the storage is made, and its keys are in force. But this device could not \
                 remember that it is in this folder: {e}"
            ))
        })
    })
}

/// Nobody may take it for certain that nothing was made.
fn unfinished(has_key: bool) -> Failure {
    let what = match has_key {
        true => "Keep the recovery key and open it",
        false => "Open it with your password",
    };
    Failure::new(format!(
        "This device has begun to make a storage here, and perhaps it is there. {what}: then it is \
         finished, or it turns out that it was not made."
    ))
}

/// Whether a storage can be made here. Gives the files of a storage that is not here
/// itself, once the person has said that it does not matter.
fn left_here(
    state: &Path,
    args: &Create,
    consent: Consent,
) -> Result<BTreeSet<AccessFile>, Failure> {
    let disk = || RealDisk::new(&args.storage);
    match can_be_made(disk(), &RealDisk::new(state), &BTreeSet::new()) {
        Ok(()) => Ok(BTreeSet::new()),
        Err(Error::OnlyWays(ways)) => {
            let ids = traces(disk())?.parts.into_iter();
            let ids = few(ids.map(|id| HEXLOWER.encode(&id)), ", ");
            let of = match ids.is_empty() {
                true => "a storage".into(),
                false => format!("storage {ids}"),
            };
            eprintln!(
                "There are ways to sign in to {of} here, but the storage itself is not. Either \
                 making it was interrupted, or it is still arriving. If it is still arriving, \
                 wait."
            );
            consent.ask("Type yes to make a new storage here:", "nothing was made")?;
            Ok(ways)
        }
        Err(Error::Unfinished(id)) => Err(Failure::new(format!(
            "this device has made storage {} here already, and was interrupted just before the \
             end. Your password opens it, and so does the recovery key if you have one: `clatra \
             status` finishes it",
            HEXLOWER.encode(&id)
        ))),
        Err(e @ Error::OldStorage) => Err(Failure::new(format!(
            "{e} Make the new one in another folder."
        ))),
        Err(e) => Err(e.into()),
    }
}

/// At a terminal the key goes only there, and the human types it back.
fn show(human: &mut dyn Terminal) -> Result<RecoveryKey, Failure> {
    let mut key = NewRecoveryKey::random();
    let text = secret::format_recovery(key.show());
    for _ in 0..TRIES {
        // In one piece: a text that grows leaves a copy of the key behind.
        let question = Zeroizing::new(
            [
                "\n",
                WHAT_THE_KEY_IS,
                "\n\n  ",
                &text,
                "\n\nType it again, all of it. You can paste it:",
            ]
            .concat(),
        );
        let Some(typed) = human.ask(&question)? else {
            break;
        };
        if let Some(typed) = secret::parse_recovery(&typed) {
            key = match key.typed_back(&typed) {
                Ok(key) => {
                    // The person has it, so nothing fails any more.
                    eprintln!("{}", after_clearing(human.clear().unwrap_or(false)));
                    return Ok(key);
                }
                Err(key) => key,
            };
        }
        eprintln!("That is not the key.");
    }
    Err(Failure::new(
        "the recovery key was not typed back, so nothing was made",
    ))
}

/// No program can tell what a terminal still shows.
fn after_clearing(was_asked_to: bool) -> &'static str {
    match was_asked_to {
        true => "If you can still see the key when you scroll back, close this window.",
        false => {
            "The key is still on the screen. Clear it, also what you can scroll back to, or close \
             this window."
        }
    }
}

/// For a script, which nobody can ask to type it, or into a file.
fn print(human: &mut dyn Terminal) -> Result<RecoveryKey, Failure> {
    let key = NewRecoveryKey::random();
    let text = secret::format_recovery(key.show());
    human.print(&text).map_err(|e| {
        Failure::new(format!(
            "the recovery key could not be printed ({e}), so nothing was made"
        ))
    })?;
    Ok(key.given_out())
}

/// Not over anything, and not into the storage: whoever has the key and the folder
/// owns it.
fn can_be_saved(file: &Path, storage: &Path) -> Result<(), Failure> {
    let refused = |why: &str| {
        let file = escape(&file.to_string_lossy());
        Err(Failure::new(format!("{file} {why}. Nothing was made")))
    };
    if fs::symlink_metadata(file).is_ok() {
        return refused("exists: give the name of a new file for the recovery key");
    }
    if place::is_inside(file, storage)? {
        return refused("is inside the storage folder, where everybody would find the key");
    }
    match file.parent() {
        Some(dir) if !dir.as_os_str().is_empty() && !dir.is_dir() => {
            refused("is in a folder that does not exist")
        }
        _ => Ok(()),
    }
}

fn save(file: &Path) -> Result<RecoveryKey, Failure> {
    let key = NewRecoveryKey::random();
    let text = secret::format_recovery(key.show());
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let folder = file.parent().filter(|dir| !dir.as_os_str().is_empty());
    let folder = RealDisk::new(folder.unwrap_or(Path::new(".")));
    let saved = options.open(file).and_then(|mut to| {
        let saved = writeln!(to, "{}", *text)
            .and_then(|()| to.sync_all())
            // The name too, before there is a storage that needs the key.
            .and_then(|()| folder.sync_dir(""));
        if saved.is_err() {
            // Of no use, and in the way of the next try.
            let _ = fs::remove_file(file);
        }
        saved
    });
    let shown = escape(&file.to_string_lossy());
    saved.map_err(|e| {
        Failure::new(format!(
            "the recovery key could not be saved to {shown} ({e}), so nothing was made"
        ))
    })?;
    eprintln!(
        "Saved to {shown}. It is not encrypted. Move it to a password manager or a USB stick, or \
         print it, and then delete it."
    );
    if let Some(service) = place::synced_by(file)? {
        eprintln!("This folder seems to be synced by {service}, so the key will be there too.");
    }
    Ok(key.given_out())
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, io};

    use clap::Parser;

    use super::*;
    use crate::common::{files_in, storage_in};

    #[derive(Parser)]
    struct Line {
        #[command(flatten)]
        create: Create,
    }

    /// A person who answers each question in turn, and at each looks into the
    /// folder: nothing may be there yet. After the last answer the terminal is gone.
    struct Fake<'a> {
        folder: &'a Path,
        answers: Vec<&'a dyn Fn(&str) -> String>,
        questions: RefCell<Vec<String>>,
        is_cleared: bool,
        /// `None` if the output of the program is seen here.
        printed: Option<String>,
    }

    impl Terminal for Fake<'_> {
        fn ask(&mut self, question: &str) -> Result<Option<Zeroizing<String>>, Failure> {
            assert_eq!(fs::read_dir(self.folder).unwrap().count(), 0);
            self.questions.borrow_mut().push(question.into());
            if self.answers.is_empty() {
                return Ok(None);
            }
            Ok(Some(Zeroizing::new(self.answers.remove(0)(question))))
        }

        fn clear(&mut self) -> io::Result<bool> {
            self.is_cleared = true;
            Err(io::ErrorKind::Other.into())
        }

        fn shows_output(&self) -> bool {
            self.printed.is_none()
        }

        fn prints_into(&self, _: &Path) -> bool {
            false
        }

        fn print(&mut self, line: &str) -> io::Result<()> {
            assert_eq!(fs::read_dir(self.folder).unwrap().count(), 0);
            let printed = self.printed.as_mut().expect("it is sent elsewhere");
            printed.push_str(line);
            Ok(())
        }
    }

    /// The key as it is shown.
    fn shown(question: &str) -> String {
        let key = question.lines().find(|line| line.starts_with("  "));
        key.unwrap().trim().to_owned()
    }

    fn all_but_the_last(question: &str) -> String {
        let key = shown(question);
        key[..key.len() - 5].to_owned()
    }

    struct Run {
        root: PathBuf,
        result: Result<(), Failure>,
        questions: Vec<String>,
        is_cleared: bool,
        printed: Option<String>,
    }

    impl Run {
        fn new(name: &str, args: &[&str], answers: &[&dyn Fn(&str) -> String]) -> Run {
            Run::with_output(name, args, answers, None)
        }

        /// `printed` as in [`Fake`].
        fn with_output(
            name: &str,
            args: &[&str],
            answers: &[&dyn Fn(&str) -> String],
            printed: Option<String>,
        ) -> Run {
            let name = format!("clatra-key-{}-{name}", std::process::id());
            let root = std::env::temp_dir().join(name);
            let _ = fs::remove_dir_all(&root);
            let folder = root.join("storage");
            fs::create_dir_all(&folder).unwrap();
            let password = root.join("password");
            fs::write(&password, "correct horse\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&password, fs::Permissions::from_mode(0o600)).unwrap();
            }
            let line = ["create", "--argon-memory", "64", "--storage"].into_iter();
            let line = line.chain([folder.to_str().unwrap(), "--password-file"]);
            let line = line.chain([password.to_str().unwrap()]);
            let args = Line::try_parse_from(line.chain(args.iter().copied())).unwrap();
            let mut human = Fake {
                folder: &folder,
                answers: answers.to_vec(),
                questions: RefCell::default(),
                is_cleared: false,
                printed,
            };
            let result = create_with(&root.join("state"), &args.create, true, &mut human);
            Run {
                result,
                questions: human.questions.take(),
                is_cleared: human.is_cleared,
                printed: human.printed,
                root,
            }
        }

        fn is_opened_by(&self, key: &str) {
            let key = secret::parse_recovery(key).unwrap();
            let disk = |dir: &str| RealDisk::new(self.root.join(dir));
            let id = storage_in(&self.root.join("state"));
            let key = clatra_vfs::Key::Recovery(&key);
            let (folder, state) = (disk("storage"), disk("state"));
            Storage::open(folder, state, &id, &key, None, &mut Vec::new()).unwrap();
        }

        fn is_refused(&self, why: &str) {
            let told = self.result.as_ref().unwrap_err().to_string();
            assert!(told.contains(why), "{told}");
            assert_eq!(fs::read_dir(self.root.join("storage")).unwrap().count(), 0);
            assert!(files_in(&self.root.join("state")).is_empty());
        }
    }

    impl Drop for Run {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    /// Whoever cannot type it has not kept it.
    #[test]
    fn nothing_is_made_until_the_whole_key_is_typed_back() {
        let nothing = |_: &str| String::new();
        let lower = |question: &str| shown(question).to_lowercase().replace(' ', "-");
        let run = Run::new(
            "wrong",
            &[],
            &[&all_but_the_last, &all_but_the_last, &all_but_the_last],
        );
        run.is_refused("was not typed back, so nothing was made");
        assert_eq!((run.questions.len(), run.is_cleared), (3, false));
        Run::new("nothing", &[], &[&nothing, &nothing, &nothing]).is_refused("was not typed back");
        // Of another key.
        let other = |_: &str| secret::format_recovery(NewRecoveryKey::random().show()).to_string();
        Run::new("other", &[], &[&other, &other, &other]).is_refused("was not typed back");
        // Whoever ends the input stops at once.
        let run = Run::new("gone", &[], &[&nothing]);
        run.is_refused("was not typed back, so nothing was made");
        assert_eq!(run.questions.len(), 2);

        // The same key is asked for again, and opens the storage.
        let run = Run::new("right", &[], &[&all_but_the_last, &nothing, &lower]);
        run.result.as_ref().unwrap();
        assert!(run.is_cleared, "it stays on the screen");
        let keys: Vec<String> = run.questions.iter().map(|asked| shown(asked)).collect();
        assert!(keys.len() == 3 && keys.iter().all(|key| *key == keys[0]));
        assert!(run.questions[0].contains("It makes you the owner"));
        run.is_opened_by(&keys[0]);
    }

    /// `create --recovery-key > file`, by a person. It goes where they have sent it, and
    /// is shown only if that is the terminal.
    #[test]
    fn key_goes_where_the_output_goes() {
        let args = ["--recovery-key"];
        let run = Run::with_output("file", &args, &[], Some(String::new()));
        run.result.as_ref().unwrap();
        assert_eq!(run.questions.len(), 0);
        run.is_opened_by(run.printed.as_ref().unwrap());
        // It is not asked for where nothing was said of the output.
        let run = Run::with_output("no option", &[], &[&shown], Some(String::new()));
        run.result.as_ref().unwrap();
        assert_eq!(run.printed.as_deref(), Some(""));
        let run = Run::new("seen", &args, &[&shown]);
        run.result.as_ref().unwrap();
        assert_eq!(run.questions.len(), 1);
    }

    #[test]
    fn going_without_a_key_is_typed_out() {
        let without = ["--no-recovery-key"];
        for answer in ["yes", "", "no"] {
            let answer = |_: &str| answer.to_owned();
            let run = Run::new("yes", &without, &[&answer]);
            run.is_refused("nothing was made");
            assert!(run.questions[0].contains("keys of the owner are lost"));
        }
        Run::new("nobody", &without, &[]).is_refused("nothing was made");
        let answer = |_: &str| "No key".to_owned();
        let run = Run::new("no key", &without, &[&answer]);
        run.result.as_ref().unwrap();
        assert_eq!(run.questions.len(), 1);
    }

    /// Whoever has no key is not told to keep one.
    #[test]
    fn storage_that_can_be_there_is_opened_with_what_there_is() {
        let [with, without] = [true, false].map(|has_key| unfinished(has_key).to_string());
        assert_eq!(with, Error::Unfinished([0; 16]).to_string());
        assert!(!without.contains("recovery key") && without.contains("with your password"));
    }

    /// What is wrong before that costs nobody a key.
    #[test]
    fn nobody_is_shown_a_key_for_a_storage_that_cannot_be_made() {
        let run = Run::new("memory", &["--argon-passes", "0"], &[&shown]);
        run.is_refused("passes");
        assert!(run.questions.is_empty());
    }
}
