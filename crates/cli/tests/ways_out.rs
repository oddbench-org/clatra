//! Where a human was left without a way out, and now has one: an alarm on
//! a file changed on two devices, an entry of a former member, a damaged
//! local state. And where there is none yet: access changed on two devices.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU32, Ordering},
};

use clatra_core::{
    fingerprint::{fingerprint_bytes, fingerprint_groups, fingerprint_link},
    slots::{Argon2Params, Identity, seal_password_slot},
};
use clatra_storage::disk::RealDisk;
use clatra_vfs::{Error, Key, Storage, USUAL_ATTEMPTS, leave_request};

const PASSWORD: &str = "correct horse";

/// A storage folder, and a state directory and a password file for each
/// person. The first one, Alice, has the state `alice`.
struct Place {
    root: PathBuf,
}

impl Place {
    fn new() -> Place {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("clatra-ways-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let place = Place { root };
        place.secret("alice password", PASSWORD);
        let made = ["create", "--argon-memory", "64", "--no-recovery-key"];
        ok(place.run("alice", &made));
        place
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn secret(&self, name: &str, text: &str) {
        let path = self.path(name);
        fs::write(&path, format!("{text}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    /// `clatra` as this person, on the storage.
    fn run(&self, who: &str, args: &[&str]) -> Output {
        self.run_in("storage", who, who, args)
    }

    /// On a folder, with a state directory, as the person whose password it
    /// is.
    fn run_in(&self, folder: &str, state: &str, who: &str, args: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_clatra"));
        // A subcommand of two words comes before the flags.
        let words = match args[0] {
            "members" | "recovery-key" | "alarm" | "state" | "identity" => 2,
            _ => 1,
        };
        let (name, rest) = args.split_at(words);
        command.args(name);
        command.arg("--storage").arg(self.path(folder));
        let password = self.path(&format!("{who} password"));
        command.arg("--password-file").arg(password);
        command.args(rest);
        command.arg("--state-dir").arg(self.path(state));
        command.env_remove("CLATRA_STATE_DIR");
        command.stdin(Stdio::null());
        command.output().unwrap()
    }

    fn put(&self, who: &str, name: &str, content: &[u8]) {
        let from = self.path("content");
        fs::write(&from, content).unwrap();
        ok(self.run(who, &["put", name, from.to_str().unwrap()]));
    }

    fn cat(&self, who: &str, name: &str) -> Vec<u8> {
        let out = self.run(who, &["cat", name]);
        assert!(out.status.success(), "{}", text(&out.stderr));
        out.stdout
    }

    /// Alice lets somebody in, who then has a state and a password of their
    /// own. Returns their fingerprint.
    fn add(&self, who: &str) -> [u8; 20] {
        let inviter = self.alice();
        let new = Identity::generate();
        let print = fingerprint_bytes(&new.kem.public_key(), &new.signing.verifying_key());
        let disk = || RealDisk::new(self.path("storage"));
        leave_request(disk(), &new, Some(who), 1, None).unwrap();
        let id = fs::read_dir(self.path("alice")).unwrap();
        let id = id.map(|e| e.unwrap().file_name().into_string().unwrap());
        let id: Vec<String> = id.filter(|name| name.len() == 32).collect();
        let id = data_encoding::HEXLOWER.decode(id[0].as_bytes()).unwrap();
        let key = Key::Password {
            password: PASSWORD,
            keyfile: None,
            max_memory_kib: 1 << 20,
            max_attempts: USUAL_ATTEMPTS,
        };
        let local = RealDisk::new(self.path("alice"));
        let mut alice = Storage::open(disk(), local, &id.try_into().unwrap(), &key).unwrap();
        alice.approve(&new.id(), &print).unwrap();
        drop(alice);

        fs::create_dir_all(self.path(who)).unwrap();
        let mut offers =
            Storage::<_, RealDisk>::offers(disk(), &Key::Identity(&new), None).unwrap();
        let local = RealDisk::new(self.path(who));
        let mut joined = Storage::accept_offer(disk(), local, offers.remove(0)).unwrap();
        let params = Argon2Params {
            m_kib: Argon2Params::MIN_M_KIB,
            t: Argon2Params::MIN_T,
            p: 1,
            salt: [7; 16],
        };
        let password = format!("the own one of {who}");
        let slots = |me: &_| Ok(vec![seal_password_slot(&password, None, params, me)?]);
        assert!(joined.finish_joining(&inviter, slots).unwrap());
        self.secret(&format!("{who} password"), &password);
        print
    }

    /// The fingerprint of Alice.
    fn alice(&self) -> [u8; 20] {
        let listed = ok(self.run("alice", &["members", "list"]));
        let own = listed.lines().find(|line| line.ends_with("(you)")).unwrap();
        let groups = own.trim_end_matches("(you)").trim();
        clatra_core::fingerprint::parse_fingerprint(groups).unwrap()
    }

    /// Names of the versions of the configuration in a folder.
    fn versions(&self, folder: &str) -> BTreeSet<String> {
        let files = fs::read_dir(self.path(folder).join("config")).unwrap();
        files
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    /// Runs `change` as if what it does to the configuration did not reach
    /// the others yet: its new versions are taken out of the folder and
    /// returned.
    fn unsynced(&self, change: impl FnOnce()) -> Vec<(String, Vec<u8>)> {
        let before = self.versions("storage");
        change();
        let new = self.versions("storage");
        let new = new.difference(&before);
        let config = self.path("storage").join("config");
        let taken = new.map(|name| {
            let bytes = fs::read(config.join(name)).unwrap();
            fs::remove_file(config.join(name)).unwrap();
            (name.clone(), bytes)
        });
        taken.collect()
    }

    fn sync(&self, versions: Vec<(String, Vec<u8>)>) {
        for (name, bytes) in versions {
            fs::write(self.path("storage").join("config").join(name), bytes).unwrap();
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        match entry.file_type().unwrap().is_dir() {
            true => copy_dir(&entry.path(), &target),
            false => drop(fs::copy(entry.path(), target).unwrap()),
        }
    }
}

fn files_in(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        match entry.file_type().unwrap().is_dir() {
            true => found.extend(files_in(&entry.path())),
            false => found.push(entry.path()),
        }
    }
    found.sort();
    found
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// What a command that has to succeed prints, on both outputs.
fn said(out: Output) -> String {
    let both = format!("{}{}", text(&out.stdout), text(&out.stderr));
    assert!(out.status.success(), "{both}");
    format!("{}{}", text(&out.stdout), text(&out.stderr))
}

fn ok(out: Output) -> String {
    assert!(out.status.success(), "{}", text(&out.stderr));
    text(&out.stdout)
}

/// What a command that has to fail says, and its exit code.
fn refused(out: Output) -> (i32, String) {
    assert!(!out.status.success(), "{}", text(&out.stdout));
    (out.status.code().unwrap(), text(&out.stderr))
}

fn code(out: &Output) -> i32 {
    out.status.code().unwrap()
}

/// One person, two devices, the same file changed on both before syncing,
/// and the folder keeps the version of the laptop.
fn changed_on_two_devices(place: &Place) {
    place.put("alice", "notes.txt", b"first");
    place.put("alice", "other.txt", b"untouched");
    copy_dir(&place.path("storage"), &place.path("laptop"));
    ok(place.run_in("laptop", "alice laptop", "alice", &["ls"]));
    place.put("alice", "notes.txt", b"from the desktop");
    let from = place.path("content");
    fs::write(&from, b"from the laptop, longer").unwrap();
    let from = from.to_str().unwrap();
    let put = ["put", "notes.txt", from];
    ok(place.run_in("laptop", "alice laptop", "alice", &put));
    fs::remove_dir_all(place.path("storage")).unwrap();
    copy_dir(&place.path("laptop"), &place.path("storage"));
}

#[test]
fn file_changed_on_two_devices_is_looked_at_and_accepted() {
    let place = Place::new();
    changed_on_two_devices(&place);

    // It is not used, and every command says where to look. The other file
    // is not held up by it.
    let (rc, why) = refused(place.run("alice", &["cat", "notes.txt"]));
    assert_eq!(rc, 4);
    assert!(why.contains("clatra alarm show"), "{why}");
    let out = place.run("alice", &["ls"]);
    assert_eq!(code(&out), 4);
    assert!(
        text(&out.stdout).contains("other.txt"),
        "{}",
        text(&out.stdout)
    );
    assert!(
        text(&out.stderr).contains("clatra alarm show"),
        "{}",
        text(&out.stderr)
    );
    let out = place.run("alice", &["check"]);
    assert_eq!(code(&out), 4);
    assert_eq!(
        text(&out.stdout).lines().count(),
        1,
        "{}",
        text(&out.stdout)
    );
    let to = place.path("out");
    let out = place.run("alice", &["export", "", to.to_str().unwrap()]);
    assert_eq!(code(&out), 4, "{}", text(&out.stderr));
    assert_eq!(fs::read(to.join("other.txt")).unwrap(), b"untouched");
    assert!(!to.join("notes.txt").exists());
    assert_eq!(place.cat("alice", "other.txt"), b"untouched");
    // `repair` leaves it, and says where to go on.
    let out = place.run("alice", &["repair"]);
    assert_eq!(code(&out), 4);
    let left = text(&out.stdout);
    assert!(left.starts_with("left      alarm "), "{left}");
    let on = text(&out.stderr);
    assert!(on.contains("clatra alarm show"), "{on}");

    let shown = said(place.run("alice", &["alarm", "show", "notes.txt"]));
    let me = fingerprint_groups(&place.alice());
    assert!(
        shown.contains(&format!("signed by  {me} (your own keys")),
        "{shown}"
    );
    let version = "version    2 is there; the highest this device has seen under this name is 2";
    assert!(shown.contains(version), "{shown}");
    assert!(shown.contains("size       23 bytes"), "{shown}");
    assert!(
        shown.contains("an ordinary conflict") && shown.contains("can also be"),
        "{shown}"
    );
    assert!(!shown.contains("ROLLBACK"), "{shown}");
    let there = ok(place.run("alice", &["alarm", "cat", "notes.txt"]));
    assert_eq!(there, "from the laptop, longer");
    let (rc, _) = refused(place.run("alice", &["alarm", "show", "other.txt"]));
    assert_eq!(rc, 5);

    // Not without being asked, and not without saying which version was
    // looked at.
    let id = shown_id(&shown);
    let accept = ["alarm", "accept", "notes.txt", "--id", &id];
    let (_, why) = refused(place.run("alice", &accept));
    assert!(why.contains("nothing was accepted"), "{why}");
    let (_, why) = refused(place.run("alice", &["alarm", "accept", "notes.txt", "--yes"]));
    assert!(why.contains("--id"), "{why}");
    assert_eq!(code(&place.run("alice", &["cat", "notes.txt"])), 4);
    said(place.run("alice", &[&accept[..], &["--yes"]].concat()));
    assert_eq!(place.cat("alice", "notes.txt"), b"from the laptop, longer");
    ok(place.run("alice", &["ls"]));
    ok(place.run("alice", &["check"]));
    // Nothing was deleted, and it can be changed again.
    assert_eq!(files_in(&place.path("storage").join("d")).len(), 2);
    place.put("alice", "notes.txt", b"and on");
    let laptop = ["cat", "notes.txt"];
    assert_eq!(
        ok(place.run_in("storage", "alice laptop", "alice", &laptop)),
        "and on"
    );
}

#[test]
fn old_version_put_back_is_told_apart_and_can_be_ignored() {
    let place = Place::new();
    place.put("alice", "notes.txt", b"old");
    copy_dir(&place.path("storage"), &place.path("before"));
    place.put("alice", "notes.txt", b"newer");
    copy_dir(&place.path("storage"), &place.path("between"));
    place.put("alice", "notes.txt", b"new");
    copy_dir(&place.path("storage"), &place.path("after"));
    let put_back = |from: &str| {
        fs::remove_dir_all(place.path("storage")).unwrap();
        copy_dir(&place.path(from), &place.path("storage"));
    };
    put_back("before");

    let shown = said(place.run("alice", &["alarm", "show", "notes.txt"]));
    assert!(
        shown.contains("version    1 is there; the highest"),
        "{shown}"
    );
    assert!(
        shown.contains("ROLLBACK. It is version 3 that this device saw"),
        "{shown}"
    );
    assert!(!shown.contains("ordinary conflict"), "{shown}");
    assert_eq!(
        ok(place.run("alice", &["alarm", "cat", "notes.txt"])),
        "old"
    );
    // The other way out: this device leaves exactly this version alone.
    let id = shown_id(&shown);
    assert!(shown.contains(&format!("clatra ignore {id}")), "{shown}");
    let (rc, why) = refused(place.run("alice", &["ignore", &id]));
    assert_eq!(rc, 1);
    assert!(why.contains("nothing was ignored"), "{why}");
    let (rc, _) = refused(place.run("alice", &["ignore", "00112233445566778899aabbccddeeff"]));
    assert_eq!(rc, 5);
    assert_eq!(code(&place.run("alice", &["check"])), 4);
    let before = files_in(&place.path("storage"));
    said(place.run("alice", &["ignore", &id, "--yes"]));
    // That the version this device saw is not there is another matter.
    let out = place.run("alice", &["check"]);
    let told = text(&out.stdout);
    assert_eq!(code(&out), 1, "{told}");
    assert!(told.starts_with("ignored         notes.txt: "), "{told}");
    let gone = told.split("\nheader-missing ").nth(1).unwrap();
    let gone = gone.split("; id ").nth(1).unwrap().trim();
    said(place.run("alice", &["ignore", gone, "--yes"]));
    ok(place.run("alice", &["check"]));
    ok(place.run("alice", &["repair"]));
    let listed = place.run("alice", &["ls"]);
    assert_eq!(code(&listed), 0);
    assert!(text(&listed.stderr).contains("ignored"));
    assert_eq!(files_in(&place.path("storage")), before);
    // It is not trusted for that.
    assert_eq!(code(&place.run("alice", &["cat", "notes.txt"])), 4);
    let to = place.path("out");
    let out = place.run("alice", &["export", "", to.to_str().unwrap()]);
    assert_eq!(code(&out), 1, "{}", text(&out.stderr));
    assert!(!to.join("notes.txt").exists());

    // Another false version is an alarm as before.
    put_back("between");
    assert_eq!(code(&place.run("alice", &["check"])), 4);
    assert_eq!(code(&place.run("alice", &["ls"])), 4);
    put_back("before");
    ok(place.run("alice", &["check"]));
    // And so is the same one, once the right one was there again.
    put_back("after");
    assert_eq!(ok(place.run("alice", &["check"])), "");
    put_back("before");
    assert_eq!(code(&place.run("alice", &["check"])), 4);
    put_back("after");
    assert_eq!(place.cat("alice", "notes.txt"), b"new");
}

/// A device that never saw the file makes one under its name, and the
/// folder keeps that. From the files alone this is what the file from
/// before, put back, looks like: it is not called an ordinary conflict.
#[test]
fn another_file_under_the_name_is_shown_as_a_possible_rollback() {
    let place = Place::new();
    copy_dir(&place.path("storage"), &place.path("laptop"));
    ok(place.run_in("laptop", "alice laptop", "alice", &["ls"]));
    place.put("alice", "notes.txt", b"first");
    place.put("alice", "notes.txt", b"second");
    let from = place.path("content");
    fs::write(&from, b"made elsewhere").unwrap();
    let put = ["put", "notes.txt", from.to_str().unwrap()];
    ok(place.run_in("laptop", "alice laptop", "alice", &put));
    fs::remove_dir_all(place.path("storage")).unwrap();
    copy_dir(&place.path("laptop"), &place.path("storage"));

    let shown = said(place.run("alice", &["alarm", "show", "notes.txt"]));
    assert!(shown.contains("POSSIBLE ROLLBACK"), "{shown}");
    assert!(
        shown.contains("is not above 2, the highest seen here"),
        "{shown}"
    );
    assert!(!shown.contains("Most often"), "{shown}");
    let version = "version    1 is there; the highest this device has seen under this name is 2";
    assert!(shown.contains(version), "{shown}");
    // The human may still know better.
    let id = shown_id(&shown);
    let accept = ["alarm", "accept", "notes.txt", "--yes", "--id", &id];
    let (_, why) = refused(place.run("alice", &accept));
    assert!(
        why.contains("possible rollback") && why.contains("--rollback"),
        "{why}"
    );
    said(place.run("alice", &[&accept[..], &["--rollback"]].concat()));
    assert_eq!(place.cat("alice", "notes.txt"), b"made elsewhere");
}

/// The id of the version that `alarm show` and `alarm cat` print.
fn shown_id(shown: &str) -> String {
    let line = shown.lines().find(|l| l.trim_start().starts_with("id "));
    line.unwrap().split_whitespace().nth(1).unwrap().to_owned()
}

/// What is accepted is the version that was looked at. If the folder holds
/// another one by then, nothing is taken. An older version can be the lost
/// update of a device that saved twice, so a human may take it; a script
/// has to say that it means a rollback.
#[test]
fn accepting_is_bound_to_what_was_shown_and_a_rollback_is_said_apart() {
    let place = Place::new();
    place.put("alice", "notes.txt", b"old");
    copy_dir(&place.path("storage"), &place.path("first"));
    place.put("alice", "notes.txt", b"mid");
    copy_dir(&place.path("storage"), &place.path("second"));
    place.put("alice", "notes.txt", b"new");
    let put_back = |which: &str| {
        fs::remove_dir_all(place.path("storage")).unwrap();
        copy_dir(&place.path(which), &place.path("storage"));
    };
    put_back("first");
    let shown = said(place.run("alice", &["alarm", "show", "notes.txt"]));
    assert!(shown.contains("saved twice"), "{shown}");
    let first = shown_id(&shown);
    let cat = place.run("alice", &["alarm", "cat", "notes.txt"]);
    assert_eq!(shown_id(&text(&cat.stderr)), first);

    // Somebody who can write to the folder puts another version there.
    put_back("second");
    let accept = ["alarm", "accept", "notes.txt", "--yes", "--rollback"];
    let (rc, why) = refused(place.run("alice", &[&accept[..], &["--id", &first]].concat()));
    assert_eq!(rc, 4, "{why}");
    assert!(why.contains("another version"), "{why}");
    let second = shown_id(&said(place.run("alice", &["alarm", "show", "notes.txt"])));
    assert_ne!(first, second);
    // In a script --yes alone does not take a rollback.
    let plain = ["alarm", "accept", "notes.txt", "--yes", "--id", &second];
    let (_, why) = refused(place.run("alice", &plain));
    assert!(
        why.contains("--rollback") && why.contains("nothing was accepted"),
        "{why}"
    );
    assert!(why.contains("possible rollback"), "{why}");
    assert_eq!(code(&place.run("alice", &["cat", "notes.txt"])), 4);
    said(place.run("alice", &[&accept[..], &["--id", &second]].concat()));
    assert_eq!(place.cat("alice", "notes.txt"), b"mid");
}

/// A file was moved, and the folder is put back to before: the entry at the
/// old place is there and the newer one is gone. A script does not take
/// that on --yes alone either.
#[test]
fn moved_file_back_at_its_old_place_is_a_possible_rollback() {
    let place = Place::new();
    place.put("alice", "notes.txt", b"old");
    copy_dir(&place.path("storage"), &place.path("before"));
    ok(place.run("alice", &["mv", "notes.txt", "moved.txt"]));
    fs::remove_dir_all(place.path("storage")).unwrap();
    copy_dir(&place.path("before"), &place.path("storage"));

    let shown = said(place.run("alice", &["alarm", "show", "notes.txt"]));
    assert!(
        shown.contains("POSSIBLE ROLLBACK") && shown.contains("old place"),
        "{shown}"
    );
    let id = shown_id(&shown);
    let accept = ["alarm", "accept", "notes.txt", "--yes", "--id", &id];
    let (_, why) = refused(place.run("alice", &accept));
    assert!(
        why.contains("possible rollback") && why.contains("--rollback"),
        "{why}"
    );
    said(place.run("alice", &[&accept[..], &["--rollback"]].concat()));
    assert_eq!(place.cat("alice", "notes.txt"), b"old");
}

/// What a former member wrote and this device has not seen before the
/// revocation is either vouched for or left alone. It stays refused then, and
/// is no finding for ever.
#[test]
fn unseen_entry_of_a_former_member_can_be_ignored() {
    let place = Place::new();
    let bob = fingerprint_link(&place.add("bob"));
    place.put("alice", "seen.txt", b"written by alice");
    place.put("bob", "unseen.txt", b"written by bob");
    let revoked = said(place.run("alice", &["members", "revoke", &bob, "--yes"]));
    assert!(!revoked.contains("with `rm`"), "{revoked}");
    assert!(revoked.contains("clatra ignore"), "{revoked}");
    let (rc, why) = refused(place.run("alice", &["rm", "unseen.txt"]));
    assert_eq!(rc, 1, "{why}");

    let out = place.run("alice", &["repair"]);
    assert_eq!(code(&out), 1);
    let left = text(&out.stdout);
    assert!(left.starts_with("left      former-member"), "{left}");
    let on = text(&out.stderr);
    assert!(on.contains("sign-again --confirm"), "{on}");

    let id = left.split("; id ").nth(1).unwrap().trim();
    said(place.run("alice", &["ignore", id, "--yes"]));
    let told = ok(place.run("alice", &["check"]));
    assert!(told.starts_with("ignored         unseen.txt: "), "{told}");
    let again = said(place.run("alice", &["sign-again"]));
    assert!(!again.contains("unseen.txt"), "{again}");
    assert_eq!(ok(place.run("alice", &["ls"])).trim(), "16  seen.txt");
    refused(place.run("alice", &["cat", "unseen.txt"]));
    // The human can still change their mind.
    said(place.run("alice", &["sign-again", "--confirm", "unseen.txt"]));
    assert_eq!(place.cat("alice", "unseen.txt"), b"written by bob");
    assert_eq!(ok(place.run("alice", &["check"])), "");
}

/// The memory of this device about the storage is damaged: nothing opens,
/// and the error names the command that puts it aside. That is asked,
/// since rollbacks from before are not noticed afterwards.
#[test]
fn damaged_local_state_is_put_aside_with_consent() {
    let place = Place::new();
    place.put("alice", "a.txt", b"content");
    let reset = |more: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_clatra"));
        command.args(["state", "reset", "--storage"]);
        command.arg(place.path("storage"));
        command.args(more);
        command.arg("--state-dir").arg(place.path("alice"));
        command.env_remove("CLATRA_STATE_DIR");
        command.stdin(Stdio::null());
        command.output().unwrap()
    };
    // Nothing to do while it is whole.
    let (_, why) = refused(reset(&["--yes"]));
    assert!(why.contains("not damaged: nothing to reset"), "{why}");

    let logs: Vec<_> = files_in(&place.path("alice"))
        .into_iter()
        .filter(|path| path.ends_with("state.log"))
        .collect();
    assert_eq!(logs.len(), 1);
    fs::write(&logs[0], b"not a state at all").unwrap();
    let (rc, why) = refused(place.run("alice", &["ls"]));
    assert_eq!(rc, 1);
    assert!(why.contains("clatra state reset"), "{why}");

    let (_, why) = refused(reset(&[]));
    assert!(why.contains("will NOT be noticed"), "{why}");
    assert!(why.contains("nothing was reset"), "{why}");
    assert_eq!(code(&place.run("alice", &["ls"])), 1);

    let done = said(reset(&["--yes"]));
    assert!(done.contains("state.log.damaged-1"), "{done}");
    let out = place.run("alice", &["ls"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("no memory of storage"));
    assert!(text(&out.stdout).contains("a.txt"));
    // From here on it is a device like any other.
    let out = place.run("alice", &["ls"]);
    assert!(
        !text(&out.stderr).contains("no memory"),
        "{}",
        text(&out.stderr)
    );
    place.put("alice", "a.txt", b"more");
    assert_eq!(place.cat("alice", "a.txt"), b"more");
}

/// The memory of a storage this device knows is gone: a cleaner, a backup
/// put back by half. Nobody has agreed to go without it, so nothing opens
/// and nothing new is made, until `state reset` was run; and that holds
/// for one opening only.
#[test]
fn lost_local_state_is_not_made_anew_without_consent() {
    let place = Place::new();
    place.put("alice", "a.txt", b"content");
    let reset = |more: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_clatra"));
        command.args(["state", "reset", "--storage"]);
        command.arg(place.path("storage"));
        command.args(more);
        command.arg("--state-dir").arg(place.path("alice"));
        command.env_remove("CLATRA_STATE_DIR");
        command.stdin(Stdio::null());
        command.output().unwrap()
    };
    let log = || {
        let all = files_in(&place.path("alice"));
        all.into_iter().find(|path| path.ends_with("state.log"))
    };
    let path = log().unwrap();
    for round in 0..2 {
        fs::remove_file(&path).unwrap();
        for args in [vec!["ls"], vec!["cat", "a.txt"], vec!["check"]] {
            let (rc, why) = refused(place.run("alice", &args));
            assert_eq!(rc, 1, "round {round}, {args:?}: {why}");
            assert!(why.contains("clatra state reset"), "{why}");
            assert!(why.contains("would not be noticed"), "{why}");
        }
        assert_eq!(log(), None, "no state is made without consent");
        let (_, why) = refused(reset(&[]));
        assert!(why.contains("nothing was reset"), "{why}");
        assert_eq!(code(&place.run("alice", &["ls"])), 1);

        said(reset(&["--yes"]));
        let out = place.run("alice", &["ls"]);
        assert!(out.status.success(), "{}", text(&out.stderr));
        assert!(text(&out.stderr).contains("no memory of storage"));
        assert_eq!(log(), Some(path.clone()));
        // The consent is used up: the next loss is refused again.
        let out = place.run("alice", &["ls"]);
        assert!(out.status.success(), "{}", text(&out.stderr));
    }
    // Agreed, but not yet opened, and then run again: nothing is lost by it.
    fs::remove_file(&path).unwrap();
    said(reset(&["--yes"]));
    said(reset(&["--yes"]));
    ok(place.run("alice", &["ls"]));
    fs::remove_file(&path).unwrap();
    assert_eq!(code(&place.run("alice", &["ls"])), 1);
}

/// One rule for whatever cannot be undone: with the password from a file
/// nobody is asked, and nothing is done without `--yes`.
#[test]
fn nothing_that_cannot_be_undone_is_done_without_consent() {
    let place = Place::new();
    place.put("alice", "a.txt", b"one");
    place.put("alice", "b.txt", b"two");
    let key = ok(place.run("alice", &["recovery-key", "new"]));
    place.secret("key password", key.trim());

    let (_, why) = refused(place.run("alice", &["mv", "a.txt", "b.txt"]));
    assert!(why.contains("would be replaced"), "{why}");
    assert!(why.contains("nothing was moved"), "{why}");
    assert_eq!(place.cat("alice", "b.txt"), b"two");
    ok(place.run("alice", &["mv", "a.txt", "b.txt", "--yes"]));
    assert_eq!(place.cat("alice", "b.txt"), b"one");
    // Nothing is in the way here.
    ok(place.run("alice", &["mv", "b.txt", "c.txt"]));

    let (_, why) = refused(place.run("alice", &["recovery-key", "remove"]));
    assert!(why.contains("nothing was removed"), "{why}");
    ok(place.run_in("storage", "alice", "key", &["ls", "--recovery"]));

    place.secret("new password", "another one altogether");
    let new = place.path("new password");
    let replace = [
        "identity",
        "replace",
        "--new-password-file",
        new.to_str().unwrap(),
    ];
    let (_, why) = refused(place.run("alice", &replace));
    assert!(why.contains("nothing was replaced"), "{why}");
    ok(place.run("alice", &["ls"]));
}

/// Names that begin like the hidden ones of uploads in parts are not given
/// to anything else: `export` would leave it out.
#[test]
fn names_kept_for_uploads_are_refused() {
    let place = Place::new();
    place.put("alice", "a.txt", b"one");
    let from = place.path("content");
    let from = from.to_str().unwrap();
    let hidden = ".clatra-part-mine";
    for args in [
        vec!["put", hidden, from],
        vec!["mkdir", hidden],
        vec!["mv", "a.txt", hidden],
    ] {
        let (rc, why) = refused(place.run("alice", &args));
        assert_eq!(rc, 1, "{args:?}");
        assert!(why.contains("kept for uploads"), "{args:?}: {why}");
    }
    let tree = place.path("tree");
    fs::create_dir_all(tree.join(hidden)).unwrap();
    fs::write(tree.join("plain.txt"), b"x").unwrap();
    let (_, why) = refused(place.run("alice", &["import", tree.to_str().unwrap(), ""]));
    assert!(why.contains("kept for uploads"), "{why}");
    let listed = ok(place.run("alice", &["ls"]));
    assert!(
        listed.contains("plain.txt") && !listed.contains("clatra-part"),
        "{listed}"
    );
}

/// A name with a character that is printed as an escape can be given as it
/// was printed.
#[test]
fn path_can_be_given_as_it_was_printed() {
    let place = Place::new();
    let bob = fingerprint_link(&place.add("bob"));
    let name = "evil\u{202e}txt.exe";
    place.put("bob", name, b"by bob");
    let revoked = said(place.run("alice", &["members", "revoke", &bob, "--yes"]));
    let shown = "evil\\u{202e}txt.exe";
    assert!(revoked.contains(shown), "{revoked}");
    // Vouching for it is not done on the word of a device that remembers:
    // a wrong password is refused.
    place.secret("wrong password", "not this one");
    let confirm = ["sign-again", "--confirm", shown];
    let out = place.run_in("storage", "alice", "wrong", &confirm);
    assert_eq!(code(&out), 3, "{}", text(&out.stderr));
    said(place.run("alice", &confirm));
    assert_eq!(ok(place.run("alice", &["cat", shown])), "by bob");
    assert_eq!(ok(place.run("alice", &["cat", name])), "by bob");
}

/// A member can give one entry the very name another one is printed as.
/// Then the printed path means neither.
#[test]
fn path_as_printed_is_refused_when_two_entries_are_printed_so() {
    let place = Place::new();
    place.put("alice", "x\u{202e}y", b"one");
    place.put("alice", "x\\u{202e}y", b"two");
    let out = place.run("alice", &["cat", "x\\u{202e}y"]);
    assert_eq!(code(&out), 1);
    let told = text(&out.stderr);
    assert!(told.contains("2 entries are printed as"), "{told}");
    assert_eq!(ok(place.run("alice", &["cat", "x\u{202e}y"])), "one");
}

/// Alice removes Carol while Bob changes his password, and neither device
/// has what the other wrote. There is no way out of this one yet: both keep
/// reading, and nothing is written.
#[test]
fn access_changed_on_two_devices_at_once_leaves_the_storage_readable() {
    let place = Place::new();
    let bob = fingerprint_link(&place.add("bob"));
    let carol = fingerprint_link(&place.add("carol"));
    place.put("alice", "plan", b"the plan");
    ok(place.run("bob", &["ls"]));
    let removal = place.unsynced(|| {
        ok(place.run("alice", &["members", "revoke", &carol, "--yes"]));
    });
    place.secret("bob new password", "another one of bob");
    let new = place.path("bob new password");
    let new = new.to_str().unwrap();
    ok(place.run("bob", &["password", "--new-password-file", new]));
    place.secret("bob password", "another one of bob");
    place.sync(removal);

    let stored = || {
        let files = files_in(&place.path("storage"));
        let read = files.into_iter().map(|f| (fs::read(&f).unwrap(), f));
        read.collect::<Vec<_>>()
    };
    let tree = place.path("tree");
    fs::create_dir_all(tree.join("inner")).unwrap();
    fs::write(tree.join("one"), b"1").unwrap();
    fs::write(tree.join("inner").join("two"), b"2").unwrap();
    let tree = tree.to_str().unwrap();
    let before = stored();
    let told = Error::Unsettled.to_string();
    let from = place.path("content");
    let from = from.to_str().unwrap();
    for (who, other) in [("alice", &bob), ("bob", &carol)] {
        let out = place.run(who, &["cat", "plan"]);
        assert!(text(&out.stderr).contains(&told), "{}", text(&out.stderr));
        assert_eq!(ok(out), "the plan");
        assert!(said(place.run(who, &["status"])).contains(&told));
        let refusals: [&[&str]; 7] = [
            &["put", "new", from],
            &["rm", "plan"],
            &["mv", "plan", "other"],
            &["mkdir", "dir"],
            &["members", "revoke", other, "--yes"],
            &["password", "--new-password-file", new],
            &["reencrypt"],
        ];
        for args in refusals {
            let (code, why) = refused(place.run(who, args));
            assert_eq!(code, 1, "{who} {args:?}: {why}");
            assert!(why.contains(&told), "{who} {args:?}: {why}");
        }
        let (code, why) = refused(place.run(who, &["import", tree]));
        assert_eq!(code, 1, "{who}: {why}");
        assert!(!why.lines().any(|line| line.starts_with("! ")), "{why}");
        assert_eq!(why.matches(&told).count(), 2, "{why}");
    }
    assert!(stored() == before);
}

/// What a device in front of two versions must not say: nothing it waits for
/// will change them.
fn assert_not_late(said: &str) {
    for wrong in [
        "not here yet",
        "syncing is over",
        "has not arrived",
        "only be late",
    ] {
        assert!(!said.contains(wrong), "{wrong}: {said}");
    }
}

/// Carol is removed and signs a version of her own from a copy of the folder
/// she had before. A device that has the removal leaves it alone and names it;
/// a new one cannot tell the two apart until that file is taken away.
#[test]
fn version_planted_by_a_removed_member_is_told_and_can_be_taken_away() {
    let place = Place::new();
    let carol = place.add("carol");
    place.put("alice", "plan", b"the plan");
    ok(place.run("carol", &["ls"]));
    copy_dir(&place.path("storage"), &place.path("kept by carol"));
    let known = place.versions("storage");
    ok(place.run(
        "alice",
        &["members", "revoke", &fingerprint_link(&carol), "--yes"],
    ));
    let removal = place.versions("storage");
    let removal: Vec<_> = removal.difference(&known).collect();
    let [removal] = removal[..] else {
        panic!("{removal:?}")
    };
    place.put("alice", "after", b"not for Carol");

    place.secret("carol new password", "another one of carol");
    let new = place.path("carol new password");
    let change = ["password", "--new-password-file", new.to_str().unwrap()];
    ok(place.run_in("kept by carol", "carol", "carol", &change));
    let planted = place.versions("kept by carol");
    let planted: Vec<_> = planted.difference(&known).collect();
    let [planted] = planted[..] else {
        panic!("{planted:?}")
    };
    let from = place.path("kept by carol").join("config").join(planted);
    fs::copy(from, place.path("storage").join("config").join(planted)).unwrap();

    // A new device of Alice.
    let run = |args: &[&str]| place.run_in("storage", "alice new", "alice", args);
    let stored = || {
        let files = files_in(&place.path("storage"));
        let read = files.into_iter().map(|f| (fs::read(&f).unwrap(), f));
        read.collect::<Vec<_>>()
    };
    let before = stored();
    let told = Error::Unsettled.to_string();
    let status = run(&["status"]);
    let warned = text(&status.stderr);
    assert!(warned.contains("clatra status"), "{warned}");
    assert!(warned.contains("somebody who was removed"), "{warned}");
    let status = ok(status);
    let line = |name: &str| {
        let mut lines = status.lines();
        let found = lines.find(|line| line.contains(&format!("config/{name}")));
        found.unwrap_or_else(|| panic!("no line for {name}: {status}"))
    };
    let (alice, carol) = (
        fingerprint_groups(&place.alice()),
        fingerprint_groups(&carol),
    );
    let honest = line(removal);
    assert!(honest.contains(&format!("signed by {alice}")), "{status}");
    assert!(honest.contains(&format!("removes {carol}")), "{status}");
    let hers = line(planted);
    assert!(hers.contains(&format!("signed by {carol}")), "{status}");
    assert!(hers.contains("adds nobody, removes nobody"), "{status}");

    let cat = run(&["cat", "plan"]);
    assert_eq!(ok(cat), "the plan");
    let (code, why) = refused(run(&["cat", "after"]));
    assert_eq!(code, 1, "{why}");
    assert!(why.contains(&told), "{why}");
    assert_not_late(&why);
    let listed = run(&["ls"]);
    assert_not_late(&text(&listed.stderr));
    assert!(
        text(&listed.stderr).contains("! "),
        "{}",
        text(&listed.stderr)
    );
    let checked = run(&["check"]);
    let checked = format!("{}{}", text(&checked.stdout), text(&checked.stderr));
    assert_not_late(&checked);
    assert!(checked.contains("clatra status"), "{checked}");
    let content = place.path("content");
    let (_, why) = refused(run(&["put", "new", content.to_str().unwrap()]));
    assert!(why.contains(&told), "{why}");
    assert!(stored() == before);

    // The device that has the removal is not stopped, and names the file.
    let out = place.run("alice", &["check"]);
    let noted = ok(out);
    assert!(noted.contains(&format!("config/{planted}")), "{noted}");
    assert!(!ok(place.run("alice", &["status"])).contains(&told));

    fs::remove_file(place.path("storage").join("config").join(planted)).unwrap();
    assert_eq!(ok(run(&["cat", "after"])), "not for Carol");
    assert_eq!(ok(run(&["cat", "plan"])), "the plan");
    assert!(!ok(run(&["status"])).contains(&told));
    ok(run(&["put", "new", content.to_str().unwrap()]));
    ok(run(&["check"]));
}

#[test]
fn damaged_version_is_not_said_to_be_missing() {
    let place = Place::new();
    let bob = fingerprint_link(&place.add("bob"));
    ok(place.run("bob", &["ls"]));
    place.secret("bob new password", "another one of bob");
    let new = place.path("bob new password");
    let change = ["password", "--new-password-file", new.to_str().unwrap()];
    let mut versions = place.unsynced(|| {
        ok(place.run("bob", &change));
    });
    // The last bytes of the file are not a part of its name.
    *versions[0].1.last_mut().unwrap() ^= 1;
    place.sync(versions);
    let (_, why) = refused(place.run("alice", &["members", "revoke", &bob, "--yes"]));
    assert!(why.contains("damaged or forged"), "{why}");
    assert_not_late(&why);
}
