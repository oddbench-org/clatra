//! Making a storage: what is there when it is interrupted, when the recovery key is
//! handed over, and what is in the way.

use std::{
    cell::Cell,
    collections::BTreeSet,
    fs,
    io::Read,
    path::PathBuf,
    process::{Command, Output, Stdio},
    rc::Rc,
    sync::atomic::{AtomicU32, Ordering},
};

use clatra_core::{
    identity::{Argon2Cost, Argon2Params},
    people::{NewRecoveryKey, NewWay, Role},
};
use clatra_vfs::{Error, Founding, Storage};
use data_encoding::BASE32_NOPAD;
use sha2::{Digest, Sha256};

use crate::common::{Dying, files_in};

mod common;

const PASSWORD: &str = "correct horse";

struct Place {
    root: PathBuf,
}

impl Place {
    fn new() -> Place {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("clatra-create-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("storage")).unwrap();
        let place = Place { root };
        place.secret("password", PASSWORD);
        place
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn secret(&self, name: &str, text: &str) {
        let path = self.path(name);
        fs::write(&path, format!("{}\n", text.trim())).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    fn command(&self, secret: &str, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_clatra"));
        command.arg(args[0]);
        command.arg("--storage").arg(self.path("storage"));
        command.arg("--password-file").arg(self.path(secret));
        command.args(&args[1..]);
        command.arg("--state-dir").arg(self.path("state"));
        command.env_remove("CLATRA_STATE_DIR").stdin(Stdio::null());
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        common::output(&mut self.command("password", args), b"")
    }

    fn create(&self, args: &[&str]) -> Output {
        self.run(&[&["create", "--argon-memory", "64"], args].concat())
    }

    /// Whether there is any file of a storage.
    fn is_empty(&self) -> bool {
        files_in(&self.path("storage")).is_empty()
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn ok(out: Output) -> String {
    assert!(out.status.success(), "{}", text(&out.stderr));
    text(&out.stdout)
}

fn refused(out: Output) -> (i32, String) {
    assert!(!out.status.success(), "{}", text(&out.stdout));
    (out.status.code().unwrap(), text(&out.stderr))
}

/// As the program prints it.
fn key_text(key: &[u8; 32]) -> String {
    let check = Sha256::new()
        .chain_update(b"clatra/v1/recovery-check")
        .chain_update(key)
        .finalize();
    let check = &BASE32_NOPAD.encode(&check[..3])[..4];
    format!("{}{check}", BASE32_NOPAD.encode(key))
}

/// Stops after each change on the disk in turn. The next command either has the
/// storage, with the password and with the recovery key, or says that nothing was
/// made, and then one can be made.
#[test]
fn interrupted_creation_has_made_a_storage_or_leaves_room_for_one() {
    let (mut before, mut is_whole) = (None, false);
    let (mut without, mut finished, mut asked, mut shown) = (0, 0, 0, 0);
    for step in 1.. {
        let place = Place::new();
        fs::create_dir_all(place.path("state")).unwrap();
        let key = NewRecoveryKey::random();
        place.secret("key", &key_text(key.show().expose()));
        let changes_left = Rc::new(Cell::new(step));
        let on = |dir: &str| Dying::new(&place.path(dir), &changes_left);
        let way = NewWay::Password {
            text: PASSWORD,
            key_file: None,
            cost: Argon2Cost {
                m_kib: Argon2Params::MIN_M_KIB,
                t: Argon2Params::MIN_T,
                p: 1,
            },
        };
        let founding = Founding {
            recovery_key: Some(&key.given_out()),
            ways: &[way],
            role: Role::Editor,
            padding: false,
            in_spite_of: &BTreeSet::new(),
        };
        let made = Storage::create(on("storage"), on("state"), &founding);
        let made = made.map(drop);
        if made.is_ok() {
            break;
        }
        // The names are others each time, so they cannot be compared.
        let count = [
            files_in(&place.path("storage")),
            files_in(&place.path("state")),
        ];
        let count = count.map(|files| files.into_values().map(|b| b.len()).collect::<Vec<_>>());
        if before.as_ref() == Some(&count) {
            continue;
        }
        before = Some(count);

        // Whoever mistypes the password first is told nothing else than later.
        place.secret("wrong", "not the password");
        let ls = &mut place.command("wrong", &["ls"]);
        let wrong = text(&common::output(ls, b"").stderr);
        let out = place.run(&["ls"]);
        let told = text(&out.stderr);
        // Nobody has changed anything that this person knew.
        for told in [&wrong, &told] {
            assert!(!told.contains("ACCESS CHANGED"), "{step}: {told}");
        }
        // Whoever throws the key away after any other error does not need it.
        let is_there = out.status.success();
        let can_be_there = matches!(made, Err(Error::Unfinished(_)));
        assert!(can_be_there || !is_there, "{step}: {made:?}, {told}");
        assert!(
            is_there || !is_whole,
            "{step}: a storage that was made is gone"
        );
        is_whole = is_there;
        // As long as the device does not remember who has signed in.
        shown += usize::from(told.contains("You are "));
        if is_there {
            let after_all = "made after all. Your recovery key and password are in force";
            match told.contains(after_all) {
                true => finished += 1,
                // Only the end of the program is missing. Perhaps the device does not
                // remember yet who has signed in.
                false => {
                    let is_plain = told.is_empty() || told.starts_with("You are ");
                    let is_right = is_plain && told.lines().count() < 2 && finished > 0;
                    assert!(is_right, "{step}: {told}");
                }
            }
            assert!(!text(&place.run(&["ls"]).stderr).contains(after_all));
            let mut recovery = place.command("key", &["ls", "--recovery"]);
            ok(common::output(&mut recovery, b""));
            let (_, why) = refused(place.create(&["--no-recovery-key", "--yes"]));
            assert!(why.contains("a storage here already"), "{step}: {why}");
            continue;
        }
        without += 1;
        let nothing = told.contains("there is no storage in");
        assert!(
            nothing || told.contains("not complete yet"),
            "{step}: {told}"
        );
        let mut out = place.create(&["--no-recovery-key"]);
        if !out.status.success() {
            let (_, why) = refused(out);
            assert!(why.contains("the storage itself is not"), "{step}: {why}");
            assert!(why.contains("nothing was made"), "{step}: {why}");
            asked += 1;
            out = place.create(&["--no-recovery-key", "--yes"]);
        }
        ok(out);
        let out = place.run(&["ls"]);
        assert!(!text(&out.stderr).contains("after all"), "{step}");
        ok(out);
    }
    let counts = [without, finished, asked, shown];
    assert!(
        without > 3 && counts.iter().all(|count| *count > 0),
        "{counts:?}"
    );
}

/// Nobody would have the key then, and it makes the owner for good.
#[cfg(unix)]
#[test]
fn recovery_key_is_not_sent_to_nowhere() {
    let args = ["create", "--argon-memory", "64", "--recovery-key"];
    let place = Place::new();
    let mut to_null = place.command("password", &args);
    to_null.stdout(Stdio::null());
    let mut without_output = Command::new("sh");
    without_output.args(["-c", "\"$@\" >&-", "sh"]);
    let command = place.command("password", &args);
    without_output
        .arg(command.get_program())
        .args(command.get_args());
    without_output
        .env_remove("CLATRA_STATE_DIR")
        .stdin(Stdio::null());
    for mut command in [to_null, without_output] {
        let (code, why) = refused(command.output().unwrap());
        assert_eq!(code, 1, "{why}");
        assert!(why.contains("leads nowhere), so nothing was made"), "{why}");
        assert!(place.is_empty());
    }
}

/// `clatra create -s . --recovery-key > key.txt`: the shell makes the file first.
#[cfg(unix)]
#[test]
fn recovery_key_is_not_sent_into_the_storage() {
    let args = ["create", "--argon-memory", "64", "--recovery-key"];
    let place = Place::new();
    let file = place.path("storage/key.txt");
    let mut command = place.command("password", &args);
    command.stdout(fs::File::create(&file).unwrap());
    let (code, why) = refused(command.output().unwrap());
    assert_eq!(code, 1, "{why}");
    assert!(why.contains("everybody would find the key"), "{why}");
    assert_eq!(fs::read(&file).unwrap(), b"");
    assert_eq!(files_in(&place.path("storage")).len(), 1);

    // Beside the folder it is what was asked for.
    let file = place.path("key.txt");
    let mut command = place.command("password", &args);
    command.stdout(fs::File::create(&file).unwrap());
    ok(command.output().unwrap());
    let key = fs::read_to_string(&file).unwrap();
    place.secret("key", &key);
    let mut status = place.command("key", &["status", "--recovery"]);
    ok(common::output(&mut status, b""));
}

/// Nobody reads it, so it can reach nobody.
#[test]
fn recovery_key_is_printed_before_the_first_file() {
    let place = Place::new();
    let args = ["create", "--argon-memory", "64", "--recovery-key"];
    let mut child = place
        .command("password", &args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let mut why = String::new();
    let mut from = child.stderr.take().unwrap();
    from.read_to_string(&mut why).unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(1), "{why}");
    assert!(why.contains("could not be printed"), "{why}");
    assert!(place.is_empty());
    // Nothing is in the way now.
    ok(place.create(&["--recovery-key"]));
}

#[test]
fn recovery_key_is_saved_to_a_new_file_outside_the_storage() {
    let place = Place::new();
    let to = |name: &str| place.path(name).to_str().unwrap().to_owned();
    fs::write(place.path("there"), "mine").unwrap();
    for (name, why) in [
        ("there", "exists"),
        ("storage/key", "inside the storage folder"),
        ("nowhere/key", "does not exist"),
    ] {
        let (code, told) = refused(place.create(&["--save-recovery-key", &to(name)]));
        assert_eq!(code, 1);
        assert!(
            told.contains(why) && told.contains("Nothing was made"),
            "{told}"
        );
        assert!(place.is_empty(), "{name}");
    }
    assert_eq!(fs::read(place.path("there")).unwrap(), b"mine");

    fs::create_dir(place.path("Dropbox")).unwrap();
    let out = place.create(&["--save-recovery-key", &to("Dropbox/key")]);
    let told = text(&out.stderr);
    assert_eq!(ok(out), "", "it is only in the file");
    assert!(told.contains("It is not encrypted"), "{told}");
    assert!(told.contains("synced by Dropbox"), "{told}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(place.path("Dropbox/key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    ok(place
        .command("Dropbox/key", &["ls", "--recovery"])
        .output()
        .unwrap());

    let place = Place::new();
    let to = place.path("key").to_str().unwrap().to_owned();
    let out = place.create(&["--save-recovery-key", &to]);
    assert!(
        !text(&out.stderr).contains("synced by"),
        "{}",
        text(&out.stderr)
    );
    ok(out);
}

/// The folder has a second name there, and that is no link.
#[cfg(target_os = "macos")]
#[test]
fn storage_folder_is_known_by_its_other_name() {
    let place = Place::new();
    let real = fs::canonicalize(place.path("storage")).unwrap();
    let other = std::path::Path::new("/System/Volumes/Data");
    let other = other.join(real.strip_prefix("/").unwrap());
    let key = other.join("key").to_str().unwrap().to_owned();
    let (code, told) = refused(place.create(&["--save-recovery-key", &key]));
    assert!(code == 1 && told.contains("inside the storage"), "{told}");
    let mut create = place.command("password", &["create", "--no-recovery-key"]);
    let words: Vec<_> = create.get_args().map(ToOwned::to_owned).collect();
    let state = words.iter().position(|word| word == "--state-dir").unwrap();
    create = Command::new(create.get_program());
    create.args(&words[..=state]).arg(other.join("state"));
    let (code, told) = refused(create.output().unwrap());
    assert!(code == 1 && told.contains("inside the storage"), "{told}");
    assert!(place.is_empty());
}

/// A limit on the size of files stands in for a full disk.
#[cfg(unix)]
#[test]
fn key_that_could_not_be_saved_leaves_nothing() {
    let place = Place::new();
    let key = place.path("key").to_str().unwrap().to_owned();
    let args = [
        "create",
        "--argon-memory",
        "64",
        "--save-recovery-key",
        &key,
    ];
    let create = place.command("password", &args);
    let mut limited = Command::new("sh");
    limited.args(["-c", "trap '' XFSZ; ulimit -f 0; exec \"$@\"", "sh"]);
    limited.arg(create.get_program()).args(create.get_args());
    let (code, why) = refused(limited.output().unwrap());
    assert!(code == 1 && why.contains("could not be saved"), "{why}");
    assert!(place.is_empty() && !place.path("key").exists());
    ok(place.create(&args[3..]));
}

/// Without one there is no owner to invite anybody, but the storage works.
#[test]
fn storage_without_a_recovery_key_has_no_way_to_its_owner() {
    let place = Place::new();
    assert_eq!(ok(place.create(&["--no-recovery-key"])), "");
    ok(place.run(&["mkdir", "dir"]));
    // Nobody has the keys of the owner, so nobody is shown as the owner.
    let mut list = Command::new(env!("CARGO_BIN_EXE_clatra"));
    list.args(["members", "list", "--storage"]);
    list.arg(place.path("storage")).arg("--password-file");
    list.arg(place.path("password")).arg("--state-dir");
    let listed = ok(common::output(list.arg(place.path("state")), b""));
    let lines: Vec<&str> = listed.lines().collect();
    assert!(lines[0].ends_with("  owner"), "{listed}");
    assert!(
        lines[2].contains("nothing: there never was a recovery key"),
        "{listed}"
    );
    assert!(lines[3].ends_with("  editor  (you)"), "{listed}");
    assert_eq!(
        (lines[5], lines.len()),
        ("  opens with  password", 6),
        "{listed}"
    );
    let status = ok(place.run(&["status"]));
    assert!(status.contains("members  1\n"), "{status}");
    assert!(ok(place.run(&["status", "--json"])).contains("\"members\":1,"));
    place.secret("key", &key_text(&[7; 32]));
    let recovery = ["ls", "--recovery"];
    let (code, why) = refused(place.command("key", &recovery).output().unwrap());
    assert_eq!(code, 3, "{why}");
}

/// Somebody has emptied `config/` and left a file in it that looks like one of an
/// earlier test version. This device has copies of what was there.
#[test]
fn file_of_an_earlier_version_locks_nobody_out() {
    let place = Place::new();
    ok(place.create(&["--no-recovery-key"]));
    fs::write(place.path("content"), "text").unwrap();
    let content = place.path("content");
    ok(place.run(&["put", "x", content.to_str().unwrap()]));
    let config = place.path("storage/config");
    let empty = || {
        fs::remove_dir_all(&config).unwrap();
        fs::create_dir(&config).unwrap();
        fs::write(config.join(format!("0-{}.clc", "ab".repeat(16))), "left").unwrap();
    };
    empty();
    let make = ["create", "--argon-memory", "64", "--no-recovery-key"];
    let (_, why) = refused(place.run(&make));
    assert!(why.contains("there is a storage here already"), "{why}");
    ok(place.run(&["cat", "x"]));
    assert!(fs::read_dir(&config).unwrap().count() > 1);
    // One that has never seen it can do nothing.
    empty();
    let state = |name: &str| place.path(name);
    fs::rename(state("state"), state("other")).unwrap();
    let (_, why) = refused(place.run(&["cat", "x"]));
    assert!(why.contains("made by an earlier test version"), "{why}");
    let _ = fs::remove_dir_all(state("state"));
    fs::rename(state("other"), state("state")).unwrap();
    // The storage is known by the place of its folder, also if nothing else is here,
    let entries = place.path("storage/d");
    fs::rename(&entries, place.path("d")).unwrap();
    let (_, why) = refused(place.run(&["cat", "x"]));
    assert!(why.contains("not synced yet"), "{why}");
    fs::rename(place.path("d"), &entries).unwrap();
    // and in another place by what is in it.
    fs::rename(place.path("storage"), place.path("moved")).unwrap();
    let mut elsewhere = Command::new(env!("CARGO_BIN_EXE_clatra"));
    elsewhere
        .args(["cat", "x", "--storage"])
        .arg(place.path("moved"));
    elsewhere.arg("--password-file").arg(place.path("password"));
    elsewhere.arg("--state-dir").arg(place.path("state"));
    ok(common::output(&mut elsewhere, b""));
    fs::rename(place.path("moved"), place.path("storage")).unwrap();

    // Its way out of a damaged state is not taken away either.
    empty();
    let state = files_in(&place.path("state")).into_keys();
    let log = state.into_iter().find(|path| path.ends_with("state.log"));
    fs::write(log.unwrap(), b"damaged").unwrap();
    let mut reset = Command::new(env!("CARGO_BIN_EXE_clatra"));
    reset.args(["state", "reset", "--yes", "--storage"]);
    reset.arg(place.path("storage"));
    reset.arg("--state-dir").arg(place.path("state"));
    let out = reset.stdin(Stdio::null()).output().unwrap();
    assert!(
        text(&out.stderr).contains("starts anew, once"),
        "{}",
        text(&out.stderr)
    );
}

/// The files of an earlier test version, on a device that knew that storage. Nothing
/// can bring it back, so nothing is said of a reset or of damage.
#[test]
fn storage_of_an_earlier_version_is_said_to_be_one() {
    let place = Place::new();
    ok(place.create(&["--no-recovery-key"]));
    let state = fs::read_dir(place.path("state")).unwrap();
    let mut state = state.map(|e| e.unwrap().file_name().into_string().unwrap());
    let id = state.find(|name| name.len() == 32).unwrap();
    fs::remove_dir_all(place.path("storage/config")).unwrap();
    fs::create_dir(place.path("storage/config")).unwrap();
    let old = place.path(&format!("storage/config/1-{}.clc", "ab".repeat(16)));
    fs::write(old, b"CLATRACF of before").unwrap();
    // That version kept no copies of changes.
    fs::remove_dir_all(place.path(&format!("state/{id}/config"))).unwrap();
    let log = place.path(&format!("state/{id}/state.log"));
    for state in [&b"not a record of this version"[..], b""] {
        fs::write(&log, state).unwrap();
        let commands: [&[&str]; 5] = [
            &["ls"],
            &["status"],
            &["check"],
            &["create", "--argon-memory", "64", "--no-recovery-key"],
            &[
                "create",
                "--argon-memory",
                "64",
                "--no-recovery-key",
                "--yes",
            ],
        ];
        let mut outs: Vec<Output> = commands.iter().map(|args| place.run(args)).collect();
        let mut reset = Command::new(env!("CARGO_BIN_EXE_clatra"));
        reset.args(["state", "reset", "--yes", "--storage"]);
        reset.arg(place.path("storage"));
        reset.arg("--state-dir").arg(place.path("state"));
        outs.push(reset.stdin(Stdio::null()).output().unwrap());
        for out in outs {
            let (code, why) = refused(out);
            assert_eq!(code, 1, "{why}");
            assert!(why.contains("made by an earlier test version"), "{why}");
            assert!(why.contains("cannot be opened any more"), "{why}");
            assert!(why.contains("in another folder"), "{why}");
            for wrong in ["reset", "damaged", "backup"] {
                assert!(!why.contains(wrong), "{wrong}: {why}");
            }
        }
        assert_eq!(fs::read(&log).unwrap(), state);
    }
    // In another folder a new one is made.
    let mut other = Command::new(env!("CARGO_BIN_EXE_clatra"));
    other.args(["create", "--argon-memory", "64", "--no-recovery-key"]);
    other.arg("--storage").arg(place.path("another"));
    other.arg("--password-file").arg(place.path("password"));
    other.arg("--state-dir").arg(place.path("state"));
    ok(other.output().unwrap());
}

#[test]
fn storage_is_not_made_beside_what_is_there() {
    let place = Place::new();
    ok(place.create(&["--no-recovery-key"]));
    let before = files_in(&place.path("storage"));
    let (_, why) = refused(place.create(&["--recovery-key", "--yes"]));
    assert!(why.contains("a storage here already"), "{why}");
    assert_eq!(files_in(&place.path("storage")), before);
}

#[cfg(unix)]
#[test]
fn nobody_gets_a_key_for_a_folder_that_may_only_be_read() {
    use std::os::unix::fs::PermissionsExt;
    let place = Place::new();
    let mode = |mode| fs::Permissions::from_mode(mode);
    fs::set_permissions(place.path("storage"), mode(0o555)).unwrap();
    let out = place.create(&["--recovery-key"]);
    assert_eq!(text(&out.stdout), "");
    let (_, why) = refused(out);
    assert!(why.contains("may only be read"), "{why}");
    fs::set_permissions(place.path("storage"), mode(0o755)).unwrap();
    ok(place.create(&["--recovery-key"]));
}

/// The Explorer sets this on folders that it shows in a way of its own, and it does not
/// keep anybody from writing.
#[cfg(windows)]
#[test]
fn mark_of_the_explorer_is_not_in_the_way() {
    let place = Place::new();
    let folder = place.path("storage");
    let mut marked = fs::metadata(&folder).unwrap().permissions();
    marked.set_readonly(true);
    fs::set_permissions(&folder, marked).unwrap();
    ok(place.create(&["--recovery-key"]));
}

/// The storage is made, and only what comes after it fails. Whoever reads that must not
/// throw the key away.
#[test]
fn storage_that_was_made_is_said_to_be_when_something_else_fails() {
    let place = Place::new();
    fs::create_dir_all(place.path("state")).unwrap();
    // In the place where the device remembers what is in which folder.
    fs::write(place.path("state/folders"), "").unwrap();
    let out = place.create(&["--recovery-key"]);
    let key = text(&out.stdout);
    let (code, why) = refused(out);
    assert_eq!(code, 1, "{why}");
    assert!(why.contains("Made storage"), "{why}");
    assert!(
        why.contains("the storage is made, and its keys are in force"),
        "{why}"
    );
    fs::remove_file(place.path("state/folders")).unwrap();
    place.secret("key", &key);
    ok(place
        .command("key", &["ls", "--recovery"])
        .output()
        .unwrap());
}

/// The folder takes the ways to sign in and then nothing more, as when a disk is full.
/// So nobody else has the storage, and it is not said to be made.
#[cfg(unix)]
#[test]
fn storage_that_did_not_reach_the_folder_is_not_said_to_be_made() {
    use std::{os::unix::fs::PermissionsExt, thread};
    let mode = |mode| fs::Permissions::from_mode(mode);
    let count = |config: &PathBuf, ending: &str| {
        let found = fs::read_dir(config).into_iter().flatten();
        let is_one = |name: &std::ffi::OsString| name.to_string_lossy().ends_with(ending);
        found
            .filter(|e| is_one(&e.as_ref().unwrap().file_name()))
            .count()
    };
    // The moment can be missed.
    for _ in 0..20 {
        let place = Place::new();
        let config = place.path("storage/config");
        let mut child = place
            .command(
                "password",
                &["create", "--argon-memory", "64", "--recovery-key"],
            )
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        while count(&config, ".clw") < 2 && child.try_wait().unwrap().is_none() {
            thread::yield_now();
        }
        fs::set_permissions(&config, mode(0o555)).unwrap();
        let out = child.wait_with_output().unwrap();
        let is_missed = count(&config, ".clc") > 0 || fs::write(config.join("probe"), "").is_ok();
        fs::set_permissions(&config, mode(0o755)).unwrap();
        if is_missed {
            continue;
        }
        let key = text(&out.stdout);
        let (_, why) = refused(out);
        assert!(!why.contains("Made storage"), "{why}");
        assert!(why.contains("Keep the recovery key"), "{why}");
        // The next command puts it there.
        ok(place.run(&["ls"]));
        assert_eq!(count(&config, ".clc"), 1);
        place.secret("key", &key);
        ok(place
            .command("key", &["ls", "--recovery"])
            .output()
            .unwrap());
        return;
    }
}
