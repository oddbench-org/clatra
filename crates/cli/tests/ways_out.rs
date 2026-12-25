//! Where a human was left without a way out, and now has one: an alarm on
//! a file changed on two devices, an entry of a former member, a damaged
//! local state, access changed on two devices.

use std::{
    cell::Cell,
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    rc::Rc,
    sync::atomic::{AtomicU32, Ordering},
};

use clatra_core::{
    fingerprint::fingerprint_groups,
    identity::Identity,
    people::{Role, any_change, change_closed_to, next_version_change},
};
use clatra_vfs::By;
use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};

mod common;

use crate::common::{Dying, change, entry, fingerprint, storage_in};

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
        let key = place.path("owner key");
        let made = [
            "create",
            "--argon-memory",
            "64",
            "--save-recovery-key",
            key.to_str().unwrap(),
        ];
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
            "members" | "alarm" | "state" | "decide" => 2,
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
        common::output(&mut command, b"")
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

    /// Alice, for what the command line cannot do.
    fn owner(&self) -> common::Owner {
        let key = fs::read_to_string(self.path("owner key")).unwrap();
        common::Owner::new(self.path("storage"), self.path("alice"), PASSWORD, &key)
    }

    /// Alice lets somebody in, who then has a state and a password of their own.
    fn add(&self, who: &str) -> Identity {
        let password = format!("the own one of {who}");
        self.secret(&format!("{who} password"), &password);
        self.owner().add(&self.path(who), &password, Role::Editor)
    }

    /// The fingerprint of somebody, by a line of `members fingerprint`.
    fn print(&self, who: &str, more: &[&str]) -> [u8; 20] {
        let told = ok(self.run(who, &[&["members", "fingerprint"], more].concat()));
        let link = told.lines().next().unwrap().split_whitespace().nth(1);
        clatra_core::fingerprint::parse_fingerprint(link.unwrap()).unwrap()
    }

    /// The files about who has access.
    fn access_files(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        let files = files_in(&self.path("storage").join("config")).into_iter();
        let read = |file: PathBuf| (file.clone(), fs::read(file).unwrap());
        files.map(read).collect()
    }

    /// Runs `change` as if what it says about who has access did not reach the
    /// others yet: it is taken out of the folder and returned.
    fn unsynced(&self, change: impl FnOnce()) -> BTreeMap<PathBuf, Vec<u8>> {
        let before = self.access_files();
        change();
        let mut new = self.access_files();
        new.retain(|file, _| !before.contains_key(file));
        new.keys().for_each(|file| fs::remove_file(file).unwrap());
        new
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

fn sync(files: &BTreeMap<PathBuf, Vec<u8>>) {
    for (file, bytes) in files {
        fs::write(file, bytes).unwrap();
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
    let me = fingerprint_groups(&place.print("alice", &[]));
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
/// revocation can be left alone. It stays refused then, and is no finding for
/// ever.
#[test]
fn unseen_entry_of_a_former_member_can_be_ignored() {
    let place = Place::new();
    let bob = place.add("bob");
    place.put("alice", "seen.txt", b"written by alice");
    place.put("bob", "unseen.txt", b"written by bob");
    place.owner().remove(&bob);
    let (rc, why) = refused(place.run("alice", &["rm", "unseen.txt"]));
    assert_eq!(rc, 1, "{why}");

    let out = place.run("alice", &["repair"]);
    assert_eq!(code(&out), 1);
    let left = text(&out.stdout);
    assert!(left.starts_with("left      former-member"), "{left}");
    let on = text(&out.stderr);
    assert!(on.contains("clatra ignore"), "{on}");

    let id = left.split("; id ").nth(1).unwrap().trim();
    said(place.run("alice", &["ignore", id, "--yes"]));
    let told = ok(place.run("alice", &["check"]));
    assert!(told.starts_with("ignored         unseen.txt: "), "{told}");
    assert_eq!(ok(place.run("alice", &["ls"])).trim(), "16  seen.txt");
    refused(place.run("alice", &["cat", "unseen.txt"]));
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
        common::output(&mut command, b"")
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
        common::output(&mut command, b"")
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

/// Bob did not know that there had been an `x`, and made a new one. That is found
/// only when the directory is listed, and told after it.
#[test]
fn name_that_is_used_again_with_an_older_number_is_told() {
    let place = Place::new();
    place.add("bob");
    copy_dir(&place.path("storage"), &place.path("copy of bob"));
    for content in [b"1", b"2", b"3"] {
        place.put("alice", "x", content);
    }
    ok(place.run("alice", &["rm", "x"]));
    let from = place.path("content");
    fs::write(&from, b"by bob").unwrap();
    let args = ["put", "x", from.to_str().unwrap()];
    ok(place.run_in("copy of bob", "bob", "bob", &args));
    for file in files_in(&place.path("copy of bob")) {
        let to = file.strip_prefix(place.path("copy of bob")).unwrap();
        let to = place.path("storage").join(to);
        if !to.exists() {
            fs::create_dir_all(to.parent().unwrap()).unwrap();
            fs::copy(file, to).unwrap();
        }
    }
    let out = place.run("alice", &["ls"]);
    let told = text(&out.stderr);
    assert!(ok(out).contains("x"));
    let older = "'x' is older than an entry seen under this name before";
    assert_eq!(told.matches(older).count(), 1, "{told}");
}

/// Bob's device cannot keep a copy of what has arrived. It says so once for each
/// command, though it tries again each time it looks, and it only reads.
#[cfg(unix)]
#[test]
fn what_fails_at_every_look_is_told_once() {
    use std::os::unix::fs::PermissionsExt;
    let place = Place::new();
    place.add("bob");
    ok(place.run("bob", &["ls"]));
    place.put("alice", "x", b"1");
    place.add("carol");
    let id = data_encoding::HEXLOWER.encode(&storage_in(&place.path("bob")));
    let copies = place.path("bob").join(id).join("config");
    let mode = |mode| fs::set_permissions(&copies, fs::Permissions::from_mode(mode)).unwrap();
    mode(0o555);
    // Whoever may do anything finds nothing to test here.
    if fs::write(copies.join("probe"), "").is_ok() {
        return;
    }
    assert_eq!(place.cat("bob", "x"), b"1");
    let (code, why) = refused(place.run("bob", &["mkdir", "new"]));
    assert_eq!(code, 1, "{why}");
    let copy = "warning: what this device has seen of who has access could not be saved";
    assert_eq!(why.matches(copy).count(), 1, "{why}");
    mode(0o755);
    ok(place.run("bob", &["mkdir", "new"]));
}

/// Bob's device cannot write down which folder holds the storage. Where it knows that
/// already, it reads; where not, whoever was removed is named all the same: that is
/// told only once.
#[cfg(unix)]
#[test]
fn who_was_removed_is_told_also_if_the_folder_cannot_be_remembered() {
    use std::os::unix::fs::PermissionsExt;
    let place = Place::new();
    place.put("alice", "x", b"1");
    place.add("bob");
    let gone = ["carol", "dan"].map(|who| place.add(who));
    ok(place.run("bob", &["ls"]));
    let folders = place.path("bob/folders");
    let mode = |mode| fs::set_permissions(&folders, fs::Permissions::from_mode(mode)).unwrap();
    mode(0o555);
    // Whoever may do anything finds nothing to test here.
    if fs::write(folders.join("probe"), "").is_ok() {
        return;
    }
    place.owner().remove(&gone[0]);
    let out = place.run("bob", &["cat", "x"]);
    let told = text(&out.stderr);
    assert!(told.contains(&groups(&gone[0])), "{told}");
    assert_eq!(ok(out), "1");

    place.owner().remove(&gone[1]);
    copy_dir(&place.path("storage"), &place.path("moved"));
    let (code, why) = refused(place.run_in("moved", "bob", "bob", &["cat", "x"]));
    assert!(code == 1 && why.contains(&groups(&gone[1])), "{why}");
    mode(0o755);
    assert_eq!(ok(place.run_in("moved", "bob", "bob", &["cat", "x"])), "1");
}

/// What is left of the state says that the storage was open here, also where the
/// program looks for the first time.
#[test]
fn lost_local_state_is_noticed_in_another_folder_too() {
    let place = Place::new();
    place.put("alice", "a.txt", b"content");
    copy_dir(&place.path("storage"), &place.path("moved"));
    let dir = data_encoding::HEXLOWER.encode(&storage_in(&place.path("alice")));
    let dir = place.path("alice").join(dir);
    let is_refused = |folder: &str| {
        let (rc, why) = refused(place.run_in(folder, "alice", "alice", &["ls"]));
        assert!(rc == 1 && why.contains("clatra state reset"), "{why}");
        assert!(!dir.join("state.log").exists());
    };
    fs::remove_file(dir.join("state.log")).unwrap();
    is_refused("moved");
    // By the copies alone, and by the other folder alone.
    let folders = place.path("alice").join("folders");
    fs::rename(&folders, place.path("folders")).unwrap();
    is_refused("moved");
    is_refused("storage");
    fs::rename(place.path("folders"), &folders).unwrap();
    fs::remove_dir_all(&dir).unwrap();
    fs::create_dir(&dir).unwrap();
    is_refused("moved");
}

/// One rule for whatever cannot be undone: with the password from a file
/// nobody is asked, and nothing is done without `--yes`.
#[test]
fn nothing_that_cannot_be_undone_is_done_without_consent() {
    let place = Place::new();
    place.put("alice", "a.txt", b"one");
    place.put("alice", "b.txt", b"two");
    let (_, why) = refused(place.run("alice", &["mv", "a.txt", "b.txt"]));
    assert!(why.contains("would be replaced"), "{why}");
    assert!(why.contains("nothing was moved"), "{why}");
    assert_eq!(place.cat("alice", "b.txt"), b"two");
    ok(place.run("alice", &["mv", "a.txt", "b.txt", "--yes"]));
    assert_eq!(place.cat("alice", "b.txt"), b"one");
    // Nothing is in the way here.
    ok(place.run("alice", &["mv", "b.txt", "c.txt"]));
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
/// was printed, also that of an entry that is not used.
#[test]
fn path_can_be_given_as_it_was_printed() {
    let place = Place::new();
    let bob = place.add("bob");
    let name = "evil\u{202e}txt.exe";
    place.put("bob", name, b"by bob");
    let shown = "evil\\u{202e}txt.exe";
    assert_eq!(ok(place.run("alice", &["cat", shown])), "by bob");
    assert_eq!(ok(place.run("alice", &["cat", name])), "by bob");
    place.put("bob", "new\u{202e}", b"by bob too");
    place.owner().remove(&bob);
    let (_, why) = refused(place.run("alice", &["cat", "new\\u{202e}"]));
    assert!(why.contains("may not write here, or not any more"), "{why}");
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

/// Alice removes Carol while Bob changes his password, and neither device has what
/// the other wrote. Both hold, and everybody goes on.
#[test]
fn access_changed_on_two_devices_at_once_holds_on_both() {
    let place = Place::new();
    let bob = groups(&place.add("bob"));
    let carol = place.add("carol");
    place.put("alice", "plan", b"the plan");
    ok(place.run("bob", &["ls"]));
    let removal = place.unsynced(|| place.owner().remove(&carol));
    place.secret("bob new password", "another one of bob");
    let new = place.path("bob new password");
    let new = new.to_str().unwrap();
    ok(place.run("bob", &["password", "--new-password-file", new]));
    place.secret("bob password", "another one of bob");
    sync(&removal);

    place.put("bob", "by bob", b"after both");
    place.put("alice", "by alice", b"after both");
    for (who, other) in [("alice", "by bob"), ("bob", "by alice")] {
        assert_eq!(place.cat(who, "plan"), b"the plan");
        assert_eq!(place.cat(who, other), b"after both");
        assert_eq!(ok(place.run(who, &["check"])), "");
    }
    let args = ["ls", "--member", &bob];
    ok(place.run_in("storage", "bob anew", "bob", &args));
    let (_, why) = refused(place.run("carol", &["ls"]));
    assert!(why.contains("no longer a member"), "{why}");
}

/// Carol is removed. She still has a copy of the folder from before, and writes a
/// new password and a file there with a device that does not know. Whatever of it
/// she puts into the folder does nothing, and everybody goes on.
#[test]
fn what_a_removed_member_plants_does_nothing() {
    let place = Place::new();
    let alice = fingerprint_groups(&place.print("alice", &[]));
    let carol = place.add("carol");
    place.put("alice", "plan", b"the plan");
    ok(place.run("carol", &["ls"]));
    copy_dir(&place.path("storage"), &place.path("kept by carol"));
    place.owner().remove(&carol);
    place.put("alice", "after", b"not for carol");

    let hers = |args: &[&str]| ok(place.run_in("kept by carol", "carol", "carol", args));
    fs::write(place.path("content"), b"planted").unwrap();
    let from = place.path("content");
    hers(&["put", "hers", from.to_str().unwrap()]);
    place.secret("carol new password", "another one of carol");
    let new = place.path("carol new password");
    hers(&["password", "--new-password-file", new.to_str().unwrap()]);
    let mut planted = 0;
    for file in files_in(&place.path("kept by carol")) {
        let to = file.strip_prefix(place.path("kept by carol")).unwrap();
        let to = place.path("storage").join(to);
        if !to.exists() {
            fs::create_dir_all(to.parent().unwrap()).unwrap();
            fs::copy(file, to).unwrap();
            planted += 1;
        }
    }
    assert_eq!(planted, 3, "ways, a header and the content");

    let args = ["ls", "--member", &alice];
    ok(place.run_in("storage", "alice new", "alice", &args));
    for state in ["alice", "alice new"] {
        let run = |args: &[&str]| place.run_in("storage", state, "alice", args);
        assert_eq!(ok(run(&["cat", "after"])), "not for carol");
        assert!(
            refused(run(&["cat", "hers"]))
                .1
                .contains("may not write here")
        );
        let found = run(&["check"]);
        assert_eq!(code(&found), 1);
        let found = text(&found.stdout);
        assert!(found.starts_with("former-member   hers: "), "{found}");
        assert_eq!(found.lines().count(), 1, "{found}");
        ok(run(&["put", "new", from.to_str().unwrap()]));
        ok(run(&["rm", "new"]));
        assert_eq!(ok(run(&["members", "list"])).matches("  link  ").count(), 2);
    }
    for password in ["the own one of carol", "another one of carol"] {
        place.secret("carol password", password);
        refused(place.run("carol", &["cat", "after"]));
        refused(place.run_in("storage", "carol new", "carol", &["cat", "after"]));
    }
}

/// A file about who has access that arrives damaged is named, and stops nobody.
#[test]
fn damaged_file_about_access_is_told_and_stops_nobody() {
    let place = Place::new();
    place.add("bob");
    ok(place.run("bob", &["ls"]));
    place.secret("bob new password", "another one of bob");
    let new = place.path("bob new password");
    let mut ways = place.unsynced(|| {
        let change = ["password", "--new-password-file", new.to_str().unwrap()];
        ok(place.run("bob", &change));
    });
    *ways.values_mut().next().unwrap().last_mut().unwrap() ^= 1;
    sync(&ways);

    let file = ways.keys().next().unwrap().file_name().unwrap();
    let found = ok(place.run("alice", &["check"]));
    assert!(found.contains(file.to_str().unwrap()), "{found}");
    place.put("alice", "x", b"1");
    // Bob's own device has the file, and puts it back.
    let out = place.run_in("storage", "bob", "bob new", &["ls"]);
    let told = text(&out.stderr);
    ok(out);
    assert!(told.contains("has put it back"), "{told}");
    assert_eq!(ok(place.run("alice", &["check"])), "");
    ok(place.run_in("storage", "bob anew", "bob new", &["ls"]));
}

/// Of a member whom the program cannot name in any other way.
fn groups(who: &Identity) -> String {
    fingerprint_groups(&fingerprint(who))
}

/// An Admin removes Carol while the owner ends their office. The owner did not know
/// of it, so it does not count, and somebody has to see that first: Carol reads what
/// is written from now on.
#[test]
fn removal_without_effect_is_shown_before_anything_is_written() {
    let place = Place::new();
    place.put("alice", "x", b"1");
    let (dan, carol) = (place.add("dan"), place.add("carol"));
    place.owner().set_role(&dan, Role::Admin);
    ok(place.run("dan", &["ls"]));
    let lowered = place.unsynced(|| place.owner().set_role(&dan, Role::Editor));
    let id = storage_in(&place.path("dan"));
    let mut dans = common::open(
        &place.path("storage"),
        &place.path("dan"),
        &id,
        "the own one of dan",
    );
    change(&mut dans, By::Me, vec![entry(&carol, Role::Nobody)]);
    drop(dans);
    sync(&lowered);

    let told = format!(
        "{} had removed {}, but the owner had ended their time as an Admin and did not know of \
         it. So it does not count: {} is an Editor as before.",
        groups(&dan),
        groups(&carol),
        groups(&carol)
    );
    let from = place.path("content");
    for who in ["alice", "dan", "carol"] {
        for _ in 0..2 {
            let (code, why) = refused(place.run(who, &["put", "x", from.to_str().unwrap()]));
            assert_eq!(code, 6, "{why}");
            assert!(
                why.contains(&told) && why.contains("Nothing was written"),
                "{why}"
            );
            assert_eq!(place.cat(who, "x"), b"1");
        }
        let status = ok(place.run(who, &["status"]));
        assert!(status.contains(&format!("writing  {told}")), "{status}");
    }
}

/// The owner removes Carol and an Admin removes Erin at the same time. Each of the
/// two new keys is known to one of them, so an Admin's device makes another.
#[test]
fn two_removals_at_once_need_a_new_key_that_an_admin_makes() {
    let place = Place::new();
    let [dan, carol, erin] = ["dan", "carol", "erin"].map(|who| place.add(who));
    place.owner().set_role(&dan, Role::Admin);
    place.put("alice", "x", b"1");
    ok(place.run("dan", &["ls"]));
    let one = place.unsynced(|| place.owner().remove(&carol));
    let id = storage_in(&place.path("dan"));
    let mut dans = common::open(
        &place.path("storage"),
        &place.path("dan"),
        &id,
        "the own one of dan",
    );
    change(&mut dans, By::Me, vec![entry(&erin, Role::Nobody)]);
    drop(dans);
    sync(&one);

    let from = place.path("content");
    let put = ["put", "x", from.to_str().unwrap()];
    let (code, why) = refused(place.run("alice", &put));
    assert_eq!(code, 6, "{why}");
    assert!(
        why.contains("was changed on two devices at the same time"),
        "{why}"
    );
    let by = format!("makes it by itself as soon as it runs: {}.", groups(&dan));
    assert!(why.contains(&by), "{why}");
    let out = place.run("dan", &["ls"]);
    let made = "Made a new key for all members";
    assert!(text(&out.stderr).contains(made), "{}", text(&out.stderr));
    ok(out);
    ok(place.run("alice", &put));
    assert!(!text(&place.run("dan", &["ls"]).stderr).contains(made));
    for who in ["carol", "erin"] {
        refused(place.run(who, &["cat", "x"]));
    }
}

/// The same comes of letting two in, and then nobody is said to be removed.
#[test]
fn two_let_in_at_once_get_a_new_key_too() {
    let place = Place::new();
    let dan = place.add("dan");
    place.owner().set_role(&dan, Role::Admin);
    ok(place.run("dan", &["ls"]));
    let one = place.unsynced(|| drop(place.add("carol")));
    let id = storage_in(&place.path("dan"));
    let (storage, state) = (place.path("storage"), place.path("dan"));
    let mut dans = common::open(&storage, &state, &id, "the own one of dan");
    let erin = Identity::generate();
    change(&mut dans, By::Me, vec![entry(&erin, Role::Editor)]);
    drop(dans);
    sync(&one);

    let told = text(&place.run("dan", &["ls"]).stderr);
    let made = "Made a new key for all members";
    assert!(told.contains(made) && !told.contains("removed"), "{told}");
}

/// Puts a change of a later version by this person into the folder. Returns the file.
fn announce(place: &Place, by: &Identity) -> PathBuf {
    let bytes = next_version_change(by, &storage_in(&place.path("alice")), b"new");
    let name = HEXLOWER.encode(&Sha256::digest(&bytes));
    let file = place.path(&format!("storage/config/{name}.clc"));
    fs::write(&file, bytes).unwrap();
    file
}

/// Commands that write, and `status` in both forms, for somebody who may not write now.
fn told_to_update(place: &Place, who: &str, word: &str) -> String {
    let new = place.path("bob password");
    let password = ["password", "--new-password-file", new.to_str().unwrap()];
    let content = place.path("content");
    let put = ["put", "y", content.to_str().unwrap()];
    let mut told = Vec::new();
    for args in [&put[..], &["mkdir", "d"], &["reencrypt"], &password] {
        let (code, why) = refused(place.run(who, args));
        assert!(
            code == 6 && why.contains("Update Clatra."),
            "{args:?}: {why}"
        );
        assert!(why.contains("Nothing was written."), "{args:?}: {why}");
        told.push(why);
    }
    let status = ok(place.run(who, &["status"]));
    assert!(status.contains("Update Clatra."), "{status}");
    let json = ok(place.run(who, &["status", "--json"]));
    assert!(json.contains(&format!("\"waits\":\"{word}\"")), "{json}");
    assert_eq!(ok(place.run(who, &["cat", "x"])), "1");
    told.swap_remove(0)
}

/// The owner decides which version everybody uses. This one reads on, and does not
/// write what it cannot know the rules of.
#[test]
fn storage_of_an_owner_with_a_newer_version_is_only_read() {
    let place = Place::new();
    place.put("alice", "x", b"1");
    place.add("bob");
    let daily = place.owner().open().own_identity().unwrap();
    announce(&place, &daily);
    for who in ["alice", "bob"] {
        let told = told_to_update(&place, who, "newer-version");
        assert!(
            told.contains("The owner of this storage uses a newer version"),
            "{told}"
        );
    }
    // Also where the storage is opened for the first time.
    let member = fingerprint_groups(&place.print("alice", &[]));
    let run = |args: &[&str]| place.run_in("storage", "new", "alice", args);
    assert_eq!(ok(run(&["cat", "x", "--member", &member])), "1");
    let (code, why) = refused(run(&["mkdir", "d"]));
    assert!(code == 6 && why.contains("Update Clatra."), "{why}");
}

/// Nothing is on its way then, so nobody is told to wait for it.
#[test]
fn change_of_an_admin_with_a_newer_version_says_to_update() {
    let place = Place::new();
    place.put("alice", "x", b"1");
    let dan = place.add("dan");
    place.add("bob");
    place.owner().set_role(&dan, Role::Admin);
    for who in ["bob", "dan"] {
        ok(place.run(who, &["ls"]));
    }
    // Whom Alice removes meanwhile, Bob does not know yet, only that something is missing.
    let missing = place.unsynced(|| {
        let carol = place.add("carol");
        place.owner().remove(&carol);
        place.put("alice", "after", b"2");
    });
    let of_dan = format!(
        "{} has made one with a newer version of Clatra",
        groups(&dan)
    );
    let is_away = "A change to who has access has not arrived.";
    drop(place.run("bob", &["ls"]));
    let (code, why) = refused(place.run("bob", &["mkdir", "d"]));
    assert!(code == 6 && why.contains(is_away), "{why}");
    assert!(!why.contains("pdate Clatra"), "{why}");
    let of_later = announce(&place, &dan);
    let (code, why) = refused(place.run("bob", &["mkdir", "d"]));
    assert!(
        code == 6 && why.contains(is_away) && why.contains("syncing brings it"),
        "{why}"
    );
    assert!(
        why.contains(&of_dan) && why.contains("Update Clatra."),
        "{why}"
    );

    sync(&missing);
    for who in ["alice", "bob", "dan"] {
        let told = told_to_update(&place, who, "change-missing");
        assert!(told.contains(&of_dan), "{told}");
        assert!(
            told.contains("Not every change to who has access can be read."),
            "{told}"
        );
        assert!(
            !told.contains("not arrived") && !told.contains("syncing"),
            "{told}"
        );
        assert!(!told.contains("here again"), "{told}");
    }

    // Once it is gone, to update is not enough: somebody can keep a genuine one back.
    fs::remove_file(of_later).unwrap();
    for who in ["alice", "bob", "dan"] {
        let (code, told) = refused(place.run(who, &["mkdir", "d"]));
        assert!(code == 6 && told.contains(is_away), "{told}");
        assert!(
            told.contains("Once it is here again, update Clatra."),
            "{told}"
        );
        assert!(!told.contains("Update Clatra."), "{told}");
    }
}

/// Bob's program ends while it changes a file, after the content was encrypted. Then
/// Carol is removed. The next start brings the change to its end as it was, and says
/// that she can read this version.
#[test]
fn change_finished_after_a_removal_says_who_can_read_it() {
    let place = Place::new();
    place.add("bob");
    let carol = place.add("carol");
    place.put("bob", "plan", b"the old plan");
    let id = storage_in(&place.path("bob"));
    let all = ["storage", "alice", "bob"];
    for dir in all {
        copy_dir(&place.path(dir), &place.path("before").join(dir));
    }
    let mut told = 0;
    for step in 1.. {
        for dir in all {
            fs::remove_dir_all(place.path(dir)).unwrap();
            copy_dir(&place.path("before").join(dir), &place.path(dir));
        }
        let changes_left = Rc::new(Cell::new(usize::MAX));
        let on = |dir: &str| Dying::new(&place.path(dir), &changes_left);
        let password = "the own one of bob";
        let mut storage = common::open_on(on("storage"), on("bob"), &id, password);
        let root = storage.root();
        let item = storage.get(&root, "plan").unwrap();
        let mut edit = storage.edit_file(&root, &item).unwrap();
        storage.write(&mut edit, 0, b"the new plan").unwrap();
        changes_left.set(step);
        let stored = storage.commit(&mut edit, 1, u64::MAX);
        drop(storage);
        if stored.is_ok() {
            break;
        }
        place.owner().remove(&carol);
        let entries = || {
            let files = files_in(&place.path("storage").join("d")).into_iter();
            files
                .map(|file| fs::read(file).unwrap())
                .collect::<Vec<_>>()
        };
        let before = entries();

        let out = place.run("bob", &["cat", "plan"]);
        let why = text(&out.stderr);
        let content = ok(out);
        // One that was stored before the removal is like any other.
        let finished = why.contains("an interrupted change: finished (plan). ");
        assert!(entries() == before || finished, "{step}: {why}");
        if !finished {
            continue;
        }
        told += 1;
        assert_eq!(content, "the new plan");
        let known = format!(
            "It was encrypted before {} was removed, so they can read this version.",
            groups(&carol)
        );
        assert!(why.contains(&known), "{step}: {why}");
        assert!(why.contains("clatra reencrypt"), "{step}: {why}");
        let status = || ok(place.run("alice", &["status", "--full"]));
        assert!(status().contains("1 entry is"), "{}", status());
        said(place.run("bob", &["reencrypt"]));
        assert!(!status().contains("1 entry is"), "{}", status());
        assert_eq!(place.cat("alice", "plan"), b"the new plan");
    }
    assert!(told > 0);
}

/// Bob's program ends while it changes a file. Then Carol uses his device, who may only
/// read.
#[test]
fn change_that_is_finished_for_somebody_else_says_whose_it_was() {
    let place = Place::new();
    let [bob, carol] = ["bob", "carol"].map(|who| place.add(who));
    place.owner().set_role(&carol, Role::Viewer);
    let member = clatra_core::fingerprint::fingerprint_link(&place.print("carol", &[]));
    place.put("bob", "plan", b"the old plan");
    let id = storage_in(&place.path("bob"));
    let all = ["storage", "bob"];
    for dir in all {
        copy_dir(&place.path(dir), &place.path("before").join(dir));
    }
    let mut is_told = false;
    for step in 1.. {
        for dir in all {
            fs::remove_dir_all(place.path(dir)).unwrap();
            copy_dir(&place.path("before").join(dir), &place.path(dir));
        }
        let changes_left = Rc::new(Cell::new(usize::MAX));
        let on = |dir: &str| Dying::new(&place.path(dir), &changes_left);
        let password = "the own one of bob";
        let mut storage = common::open_on(on("storage"), on("bob"), &id, password);
        let root = storage.root();
        let item = storage.get(&root, "plan").unwrap();
        let mut edit = storage.edit_file(&root, &item).unwrap();
        storage.write(&mut edit, 0, b"the new plan").unwrap();
        changes_left.set(step);
        let stored = storage.commit(&mut edit, 1, u64::MAX);
        drop(storage);
        if stored.is_ok() {
            break;
        }
        let out = place.run_in("storage", "bob", "carol", &["ls", "--member", &member]);
        let why = text(&out.stderr);
        let by_bob = format!("an interrupted change by {}: finished (plan)", groups(&bob));
        assert!(
            !why.contains("finished (") || why.contains(&by_bob),
            "{why}"
        );
        is_told |= why.contains(&by_bob);
    }
    assert!(is_told);
}

/// Bob's program ends while it changes a file, and he is removed. Then Carol uses his
/// device. His version would replace the good one and count for nobody.
#[test]
fn change_of_whoever_was_removed_is_kept_and_not_finished() {
    let place = Place::new();
    let bob = place.add("bob");
    place.add("carol");
    let carol = clatra_core::fingerprint::fingerprint_link(&place.print("carol", &[]));
    place.put("alice", "plan", b"the old plan");
    let id = storage_in(&place.path("bob"));
    let all = ["storage", "alice", "bob"];
    for dir in all {
        copy_dir(&place.path(dir), &place.path("before").join(dir));
    }
    let mut intact = 0;
    for step in 1.. {
        for dir in all {
            fs::remove_dir_all(place.path(dir)).unwrap();
            copy_dir(&place.path("before").join(dir), &place.path(dir));
        }
        let changes_left = Rc::new(Cell::new(usize::MAX));
        let on = |dir: &str| Dying::new(&place.path(dir), &changes_left);
        let password = "the own one of bob";
        let mut storage = common::open_on(on("storage"), on("bob"), &id, password);
        let root = storage.root();
        let item = storage.get(&root, "plan").unwrap();
        let mut edit = storage.edit_file(&root, &item).unwrap();
        storage.write(&mut edit, 0, b"the new plan").unwrap();
        changes_left.set(step);
        let stored = storage.commit(&mut edit, 1, u64::MAX);
        drop(storage);
        if stored.is_ok() {
            break;
        }
        place.owner().remove(&bob);

        let look = || place.run_in("storage", "bob", "carol", &["ls", "--member", &carol]);
        let why = text(&look().stderr);
        // Before he had begun, or when his version was in its place already.
        if !why.contains("an interrupted change: ") || why.contains(": finished (") {
            continue;
        }
        for said in [
            "or whoever made this change may not write any more. The version in the storage stays",
            "the data of the change is kept in ",
        ] {
            assert!(why.contains(said), "{step}: {why}");
        }
        // It is told as long as it is there.
        let again = text(&look().stderr);
        assert!(again.contains("a change of this device was not stored: "));
        // The program can have ended when a part of the file was overwritten already.
        let out = place.run("alice", &["cat", "plan"]);
        if out.status.success() {
            assert_eq!(out.stdout, b"the old plan");
            intact += 1;
        }
    }
    assert!(intact > 0);
}

/// Bob's program ends while it changes a file, and then he may only read. The command
/// that `check` names has to be one that helps.
#[test]
fn advice_about_what_a_viewer_had_begun_can_be_followed() {
    let place = Place::new();
    let bob = place.add("bob");
    place.put("bob", "plan", b"the old plan");
    let id = storage_in(&place.path("bob"));
    let all = ["storage", "alice", "bob"];
    for dir in all {
        copy_dir(&place.path(dir), &place.path("before").join(dir));
    }
    for step in 1.. {
        for dir in all {
            fs::remove_dir_all(place.path(dir)).unwrap();
            copy_dir(&place.path("before").join(dir), &place.path(dir));
        }
        let changes_left = Rc::new(Cell::new(usize::MAX));
        let on = |dir: &str| Dying::new(&place.path(dir), &changes_left);
        let password = "the own one of bob";
        let mut storage = common::open_on(on("storage"), on("bob"), &id, password);
        let root = storage.root();
        let item = storage.get(&root, "plan").unwrap();
        let mut edit = storage.edit_file(&root, &item).unwrap();
        storage.write(&mut edit, 0, b"the new plan").unwrap();
        changes_left.set(step);
        let stored = storage.commit(&mut edit, 1, u64::MAX);
        drop(storage);
        assert!(stored.is_err(), "no step has left anything unfinished");
        place.owner().set_role(&bob, Role::Viewer);
        let check = || text(&place.run("bob", &["check"]).stdout);
        let found = check();
        let Some((_, told)) = found.split_once("unfinished ") else {
            continue;
        };
        let (_, told) = told.split_once("for example by `clatra ").expect(told);
        let (command, _) = told.split_once('`').unwrap();
        ok(place.run("bob", &command.split(' ').collect::<Vec<_>>()));
        let found = check();
        assert!(!found.contains("unfinished "), "{command}: {found}");
        assert!(found.contains("kept "), "{command}: {found}");
        break;
    }
}

/// The program ends while it changes a file. When it runs again the storage is still
/// arriving, and `config/` has not.
#[test]
fn interrupted_change_waits_for_the_storage() {
    let place = Place::new();
    place.put("alice", "plan", b"the old plan");
    let id = storage_in(&place.path("alice"));
    let all = ["storage", "alice"];
    let copy = |from: &Path, to: &Path| {
        for dir in all {
            let _ = fs::remove_dir_all(to.join(dir));
            copy_dir(&from.join(dir), &to.join(dir));
        }
    };
    let (here, before) = (place.path(""), place.path("before"));
    copy(&here, &before);
    let mut told = 0;
    for step in 1.. {
        copy(&before, &here);
        let changes_left = Rc::new(Cell::new(usize::MAX));
        let on = |dir: &str| Dying::new(&place.path(dir), &changes_left);
        let mut storage = common::open_on(on("storage"), on("alice"), &id, PASSWORD);
        let root = storage.root();
        let item = storage.get(&root, "plan").unwrap();
        let mut edit = storage.edit_file(&root, &item).unwrap();
        storage.write(&mut edit, 0, b"the new plan").unwrap();
        changes_left.set(step);
        let stored = storage.commit(&mut edit, 1, u64::MAX);
        drop(storage);
        if stored.is_ok() {
            break;
        }
        fs::remove_dir_all(place.path("storage/config")).unwrap();
        fs::write(place.path("content"), "x").unwrap();
        let content = place.path("content");
        let put = || place.run("alice", &["put", "x", content.to_str().unwrap()]);
        let first = put();
        // Before anything was begun, or after all was done.
        if first.status.success() {
            continue;
        }
        let why = text(&first.stderr);
        assert_eq!(code(&first), 6, "{step}: {why}");
        assert!(why.contains("they are not lost"), "{step}: {why}");
        assert!(
            why.contains("Nothing is in the folder `config/`"),
            "{step}: {why}"
        );
        // However often, until a person says that nothing is on its way any more.
        assert_eq!(code(&put()), 6);
        assert!(!place.path("storage/config").exists());
        let repaired = text(&place.run("alice", &["repair"]).stdout);
        assert!(
            repaired.starts_with("repaired  missing         config: "),
            "{step}: {repaired}"
        );
        // Nothing was stored, and the next command brings the change to its end.
        let (code, why) = refused(place.run("alice", &["cat", "x"]));
        assert_eq!(code, 5, "{step}: {why}");
        assert!(
            why.contains("an interrupted change: finished (plan)"),
            "{step}: {why}"
        );
        said(put());
        assert_eq!(place.cat("alice", "plan"), b"the new plan");
        told += 1;
    }
    assert!(told > 0);
}

/// `status` is asked why nothing can be written. So it says that, and does not end with
/// it as an error.
#[test]
fn status_says_that_an_interrupted_change_waits() {
    let place = Place::new();
    place.put("alice", "plan", b"the old plan");
    let id = storage_in(&place.path("alice"));
    let mut told = 0;
    for step in 1..100 {
        let changes_left = Rc::new(Cell::new(usize::MAX));
        let on = |dir: &str| Dying::new(&place.path(dir), &changes_left);
        let mut storage = common::open_on(on("storage"), on("alice"), &id, PASSWORD);
        let root = storage.root();
        let item = storage.get(&root, "plan").unwrap();
        let mut edit = storage.edit_file(&root, &item).unwrap();
        storage.write(&mut edit, 0, b"the new plan").unwrap();
        changes_left.set(step);
        let stored = storage.commit(&mut edit, 1, u64::MAX);
        drop(storage);
        if stored.is_ok() {
            break;
        }
        let (here, away) = (place.path("storage/config"), place.path("config"));
        fs::rename(&here, &away).unwrap();
        for (args, why) in [
            (
                &["status"][..],
                "writing  Nothing is in the folder `config/`",
            ),
            (&["status", "--json"], "\"waits\":\"config-missing\""),
        ] {
            let out = place.run("alice", args);
            let is_waiting = text(&out.stderr).contains("they are not lost");
            let shown = ok(out);
            assert!(shown.contains(&HEXLOWER.encode(&id)), "{step}: {shown}");
            assert_eq!(shown.contains(why), is_waiting, "{step}: {shown}");
            told += u32::from(is_waiting);
        }
        // If nothing waits, the device has put it back by itself.
        match here.exists() {
            true => fs::remove_dir_all(&away).unwrap(),
            false => fs::rename(&away, &here).unwrap(),
        }
        // Finishes it, for the next round.
        ok(place.run("alice", &["ls"]));
    }
    assert!(told > 0 && told % 2 == 0, "{told}");
}

/// `check` changes nothing, so it cannot put the folder back that is gone. It goes on
/// with the rest, and says so.
#[test]
fn check_goes_on_where_config_is_gone() {
    let place = Place::new();
    place.put("alice", "plan", b"the plan");
    fs::remove_dir_all(place.path("storage/config")).unwrap();
    for _ in 0..2 {
        let checked = place.run("alice", &["check", "--data"]);
        let (told, why) = (text(&checked.stdout), text(&checked.stderr));
        assert_eq!(code(&checked), 1, "{told}{why}");
        assert!(told.starts_with("missing         config: "), "{told}");
        assert_eq!(told.lines().count(), 1, "{told}");
        assert!(why.contains("not everything could be read"), "{why}");
        assert!(!place.path("storage/config").exists());
    }
    assert_eq!(place.cat("alice", "plan"), b"the plan");
    said(place.run("alice", &["check", "--data"]));
}

/// Alice's device knows that Carol was removed. Its memory is damaged, and Carol
/// turns the folder back to before. After `state reset` the removal comes back from
/// the copies on the device; an older version of a file does not stand out any more,
/// as was said before.
#[test]
fn state_reset_does_not_bring_a_removed_member_back() {
    let place = Place::new();
    let alice = fingerprint_groups(&place.print("alice", &[]));
    place.put("alice", "x", b"old");
    let carol = place.add("carol");
    copy_dir(&place.path("storage"), &place.path("before"));
    place.put("alice", "x", b"new");
    place.owner().remove(&carol);
    fs::remove_dir_all(place.path("storage")).unwrap();
    copy_dir(&place.path("before"), &place.path("storage"));
    assert_eq!(code(&place.run("alice", &["cat", "x"])), 4);

    let logs = files_in(&place.path("alice")).into_iter();
    let logs: Vec<_> = logs.filter(|file| file.ends_with("state.log")).collect();
    fs::write(&logs[0], b"damaged").unwrap();
    let reset = ["state", "reset", "--yes"];
    let mut command = Command::new(env!("CARGO_BIN_EXE_clatra"));
    command
        .args(reset)
        .arg("--storage")
        .arg(place.path("storage"));
    command.arg("--state-dir").arg(place.path("alice"));
    let told = said(common::output(&mut command, b""));
    assert!(told.contains("will NOT be noticed"), "{told}");
    assert!(told.contains("nobody who was removed comes back"), "{told}");

    // As on a new device: whoever types the password can be somebody who was removed.
    let (_, why) = refused(place.run("alice", &["cat", "x"]));
    assert!(why.contains(&alice) && why.contains("--member"), "{why}");
    let out = place.run("alice", &["cat", "x", "--member", &alice]);
    let told = text(&out.stderr);
    assert_eq!(ok(out), "old");
    assert!(told.contains("no memory of storage"), "{told}");
    let listed = ok(place.run("alice", &["members", "list"]));
    assert!(!listed.contains(&groups(&carol)), "{listed}");
    let (_, why) = refused(place.run("carol", &["cat", "x"]));
    assert!(why.contains("no longer a member"), "{why}");
}

/// Puts a change into the folder that a program has made which keeps to no rule. It
/// knows all that are there and one that nobody has, and only `to` get its key.
fn leave_naming(place: &Place, by: &Identity, missing: u8, to: &[&Identity]) {
    let id = storage_in(&place.path("alice"));
    let known = known(place).into_iter().chain([[missing; 32]]);
    let known: Vec<[u8; 32]> = known.collect();
    let (bytes, _) = any_change(by, &id, vec![], &known, to);
    leave(place, &bytes);
}

fn leave(place: &Place, bytes: &[u8]) {
    let name = HEXLOWER.encode(&Sha256::digest(bytes));
    fs::write(place.path(&format!("storage/config/{name}.clc")), bytes).unwrap();
}

/// The changes that are in the folder.
fn known(place: &Place) -> Vec<[u8; 32]> {
    let files = place.access_files().into_keys();
    let changes = files.filter(|file| file.extension().is_some_and(|ext| ext == "clc"));
    let hash = |file: PathBuf| {
        let name = file.file_stem().unwrap().to_str().unwrap();
        HEXLOWER.decode(name.as_bytes()).unwrap().try_into()
    };
    changes.map(|file| hash(file).unwrap()).collect()
}

/// The id in `clatra decide yes ID`.
fn id_in(told: &str) -> String {
    let (_, id) = told.split_once("clatra decide yes ").expect(told);
    id.chars().take_while(char::is_ascii_hexdigit).collect()
}

const NOT_CONFIRMED: &str = "Not confirmed: a change to who has access is missing.";

/// A script is told what to run, and the answer holds for good.
#[test]
fn change_that_never_arrives_is_decided_about_once() {
    let place = Place::new();
    place.put("alice", "x", b"1");
    place.add("bob");
    ok(place.run("bob", &["ls"]));
    let alices = fingerprint_groups(&place.print("alice", &[]));
    // Her device would put it back.
    let missing = place.unsynced(|| {
        drop(place.add("carol"));
        place.put("alice", "after", b"2");
    });
    let content = place.path("content");
    let put = ["put", "y", content.to_str().unwrap()];
    drop(place.run("bob", &["ls"]));
    let (code, why) = refused(place.run("bob", &put));
    let id = id_in(&why);
    assert_eq!((code, id.len()), (6, 32), "{why}");
    assert!(why.contains("Nothing was written."), "{why}");

    // Whatever only shows something says that it can be out of date.
    let to = place.path("copy");
    for args in [
        &["ls"][..],
        &["cat", "x"],
        &["members", "list"],
        &["members", "fingerprint"],
        &["export", "/", to.to_str().unwrap()],
    ] {
        let out = place.run("bob", args);
        let told = text(&out.stderr);
        assert_eq!(told.matches(NOT_CONFIRMED).count(), 1, "{args:?}: {told}");
        assert!(!text(&out.stdout).contains(NOT_CONFIRMED));
    }
    let json = ok(place.run("bob", &["status", "--json"]));
    assert!(json.contains(&format!("\"question\":\"{id}\"")), "{json}");
    let out = place.run("bob", &["check"]);
    let (found, told) = (text(&out.stdout), text(&out.stderr));
    assert_eq!(out.status.code(), Some(1), "{found}{told}");
    assert!(found.contains("change-missing  config/"), "{found}");
    assert!(told.contains("`clatra decide yes ID`"), "{told}");

    let list = ["decide", "list"];
    let shown = ok(place.run("bob", &list));
    assert!(
        shown.starts_with(&id) && shown.contains("has not arrived"),
        "{shown}"
    );
    let json = ok(place.run("bob", &["decide", "list", "--json"]));
    let start =
        format!("{{\"questions\":[{{\"id\":\"{id}\",\"kind\":\"change-missing\",\"missing\":[");
    let end = "\"without_key\":[]}],\"removals_without_effect\":[],\"hidden\":[]}\n";
    assert!(json.starts_with(&start) && json.ends_with(end), "{json}");
    assert!(
        json.contains(&format!("\"known_to\":[\"{alices}\"]")),
        "{json}"
    );

    // Only this one, and all that are given or none.
    let other = "0".repeat(32);
    for ids in [
        &[&*other][..],
        &["no id"],
        &[&id[..31]],
        &["yes"],
        &[&id, &other],
        &[&id, "x"],
    ] {
        for word in ["yes", "no"] {
            let (code, why) = refused(place.run("bob", &[&["decide", word], ids].concat()));
            assert_eq!(code, 5, "{ids:?}: {why}");
            assert!(why.contains("nothing was decided"), "{why}");
        }
        assert_eq!(ok(place.run("bob", &list)), shown, "{ids:?}");
    }
    ok(place.run("bob", &["decide", "no", &id]));
    assert_eq!(refused(place.run("bob", &put)).0, 6);
    ok(place.run("bob", &["decide", "yes", &id.to_uppercase()]));
    ok(place.run("bob", &put));
    let (code, _) = refused(place.run("bob", &["decide", "yes", &id]));
    assert_eq!(code, 5);
    assert_eq!(ok(place.run("bob", &list)), "Nothing waits for you.\n");
    let out = place.run("bob", &["ls"]);
    assert!(
        !text(&out.stderr).contains("Not confirmed"),
        "{}",
        text(&out.stderr)
    );
    // What is under its key still cannot be read, but nothing waits any more.
    let found = text(&place.run("bob", &["check"]).stdout);
    assert!(found.starts_with("newer-config "), "{found}");
    assert_eq!(found.lines().count(), 1, "{found}");

    // It arrives after all, and nothing is left of it.
    sync(&missing);
    ok(place.run("bob", &put));
    assert_eq!(ok(place.run("bob", &["cat", "after"])), "2");
    let out = place.run("bob", &["check"]);
    assert_eq!(text(&out.stdout), "", "{}", text(&out.stderr));
    ok(out);
}

/// The id from before something else was missing stays good, so somebody can have both.
#[test]
fn ids_that_are_given_together_are_answered_together() {
    let place = Place::new();
    let [_bob, dan] = ["bob", "dan"].map(|who| place.add(who));
    place.owner().set_role(&dan, Role::Admin);
    let alice = place.owner().open().own_identity().unwrap();
    let asked = |missing| {
        leave_naming(&place, &dan, missing, &[&dan, &alice]);
        id_in(&ok(place.run("bob", &["decide", "list"])))
    };
    let first = asked(7);
    let second = asked(8);
    assert_ne!(first, second);
    let third = asked(9);
    ok(place.run("bob", &["decide", "no", &third, &first]));
    ok(place.run("bob", &["decide", "yes", &first, &second, &first]));
    // The third one was not among them, and nothing else is left.
    let rest = ok(place.run("bob", &["decide", "list"]));
    assert!(
        rest.contains("  A change to who has access has not arrived."),
        "{rest}"
    );
    let rest = id_in(&rest);
    ok(place.run("bob", &["decide", "yes", &rest, &rest]));
    let shown = ok(place.run("bob", &["decide", "list"]));
    assert_eq!(shown, "Nothing waits for you.\n");
}

/// Then the question says where all of them are.
#[test]
fn question_about_more_people_than_it_can_name_says_so() {
    let place = Place::new();
    let dan = place.add("dan");
    place.owner().set_role(&dan, Role::Admin);
    let new: Vec<Identity> = (0..19).map(|_| Identity::generate()).collect();
    let id = storage_in(&place.path("alice"));
    let shown = |count: usize| {
        let people = new[..count].iter();
        let people = people.map(|who| common::entry(who, Role::Editor)).collect();
        let names = known(&place).into_iter().chain([[7; 32]]);
        let (bytes, _) = any_change(&dan, &id, people, &names.collect::<Vec<_>>(), &[&dan]);
        leave(&place, &bytes);
        ok(place.run("dan", &["decide", "list"]))
    };
    let all_of_them = "`clatra decide list --json` names all of them.";
    // Alice and the owner are the first two.
    let told = shown(18);
    assert!(
        !told.contains(all_of_them) && !told.contains(" more"),
        "{told}"
    );
    let told = shown(19);
    assert!(
        told.contains(all_of_them) && told.contains(" 1 more:"),
        "{told}"
    );
}

/// The same if so many knew what is missing, and everybody has got a key.
#[test]
fn question_about_what_more_people_knew_than_it_can_name_says_so() {
    let place = Place::new();
    let new: Vec<Identity> = (0..21).map(|_| Identity::generate()).collect();
    let owner = place.owner();
    let by = By::Owner(&owner.recovery_key);
    let admins = new.iter().map(|who| entry(who, Role::Admin)).collect();
    change(&mut owner.open(), by, admins);
    let id = storage_in(&place.path("alice"));
    let alice = owner.open().own_identity().unwrap();
    let names: Vec<_> = known(&place).into_iter().chain([[7; 32]]).collect();
    let everybody: Vec<&Identity> = new.iter().chain([&alice]).collect();
    let knows = |who: &Identity| {
        let (bytes, _) = any_change(who, &id, vec![], &names, &everybody);
        leave(&place, &bytes);
    };
    let all_of_them = "`clatra decide list --json` names all of them.";
    let (last, others) = new.split_last().unwrap();
    others.iter().for_each(knows);
    let told = ok(place.run("alice", &["decide", "list"]));
    assert!(
        !told.contains(all_of_them) && !told.contains(" more"),
        "{told}"
    );
    knows(last);
    let told = ok(place.run("alice", &["decide", "list"]));
    assert!(
        told.contains(all_of_them) && told.contains(" 1 more."),
        "{told}"
    );
}

/// Whoever goes on without what an Admin knew can write something that a member cannot
/// read, and is told so as long as it lasts.
#[test]
fn members_without_the_key_are_named_before_something_is_written() {
    let place = Place::new();
    place.put("alice", "x", b"1");
    let [bob, dan, carol] = ["bob", "dan", "carol"].map(|who| place.add(who));
    place.owner().set_role(&dan, Role::Admin);
    let alice = place.owner().open().own_identity().unwrap();
    leave_naming(&place, &dan, 7, &[&dan, &bob, &alice]);
    let content = place.path("content");
    let put = ["put", "y", content.to_str().unwrap()];
    let (code, why) = refused(place.run("bob", &put));
    assert_eq!(code, 6);
    assert!(
        why.contains("gave no new key to") && why.contains(&groups(&carol)),
        "{why}"
    );
    ok(place.run("bob", &["decide", "yes", &id_in(&why)]));
    for _ in 0..2 {
        let out = place.run("bob", &put);
        let told = text(&out.stderr);
        assert_eq!(
            told.matches("cannot read what you write now").count(),
            1,
            "{told}"
        );
        assert!(
            told.contains(&groups(&carol)) && !told.contains(&groups(&bob)),
            "{told}"
        );
        ok(out);
    }
    let status = ok(place.run("bob", &["status"]));
    assert!(
        status.contains("cannot read what you write now"),
        "{status}"
    );
    let json = ok(place.run("bob", &["status", "--json"]));
    let without = json.split_once("\"without_key\":[").unwrap().1;
    assert!(
        without.contains(&format!("\"{}\"", groups(&carol))),
        "{json}"
    );
}

/// A yes is about all of it, so nothing of it may stand behind "and more".
#[test]
fn question_names_everybody_and_says_that_it_is_about_many() {
    let place = Place::new();
    let [_bob, dan, ..] = ["bob", "dan", "erin", "frank", "grace"].map(|who| place.add(who));
    place.owner().set_role(&dan, Role::Admin);
    let left_out = ["alice", "bob", "erin", "frank", "grace"];
    let left_out = left_out.map(|who| fingerprint_groups(&place.print(who, &[])));
    leave_naming(&place, &dan, 7, &[&dan]);
    // Anybody can leave these.
    for name in ["aa", "bb", "cc", "dd"] {
        let placeholder = format!("storage/config/.{}.clc.icloud", name.repeat(32));
        fs::write(place.path(&placeholder), "").unwrap();
    }
    let is_told = |told: &str, start: &str| {
        assert!(told.contains(start), "{told}");
        for who in &left_out {
            assert!(told.contains(who), "{told}");
        }
        assert!(
            told.contains(&format!("The device of {} knew it.", groups(&dan))),
            "{told}"
        );
        // They say nothing that matters, so they do not come first.
        let (first, rest) = told.split_once(" The system does not give ").expect(told);
        assert!(left_out.iter().all(|who| first.contains(who)), "{told}");
        assert!(rest.contains(" 1 more. "), "{told}");
    };
    let list = ["decide", "list"];
    is_told(
        &ok(place.run("bob", &list)),
        "5 changes to who has access have not arrived.",
    );
    is_told(&refused(place.run("bob", &["mkdir", "a"])).1, "5 changes");

    // More than are told one by one.
    let names = (0..100).map(|n| [n; 32]);
    let names: Vec<[u8; 32]> = known(&place).into_iter().chain(names).collect();
    let id = storage_in(&place.path("alice"));
    leave(&place, &any_change(&dan, &id, vec![], &names, &[&dan]).0);
    let shown = ok(place.run("bob", &list));
    is_told(&shown, "Many changes to who has access have not arrived");
    let found = text(&place.run("bob", &["check"]).stdout);
    assert!(found.contains("until they arrive"), "{found}");
    ok(place.run("bob", &["decide", "yes", &id_in(&shown)]));
    assert_eq!(ok(place.run("bob", &list)), "Nothing waits for you.\n");
    let found = text(&place.run("bob", &["check"]).stdout);
    assert!(found.contains("go on without them"), "{found}");
}

/// They keep a copy of the time when they were an Admin, and sign with it whenever they
/// like.
#[test]
fn what_former_admins_leave_is_seen_once_and_can_be_hidden() {
    let place = Place::new();
    let [bob, dan, erin] = ["bob", "dan", "erin"].map(|who| place.add(who));
    place.owner().set_role(&dan, Role::Admin);
    let before = known(&place);
    let removes = |who: &Identity| {
        let id = storage_in(&place.path("alice"));
        let gone = entry(who, Role::Nobody);
        leave(
            &place,
            &any_change(&dan, &id, vec![gone], &before, &[&dan]).0,
        );
    };
    place.owner().set_role(&dan, Role::Editor);
    ok(place.run("bob", &["ls"]));
    removes(&erin);
    let content = place.path("content");
    fs::write(&content, "1").unwrap();
    let put = ["put", "y", content.to_str().unwrap()];
    let dans = groups(&dan);
    let hide = ["decide", "hide", &dans];
    let undo = ["decide", "hide", &dans, "--undo"];
    // Not before it was seen, and a script says where.
    for args in [&put[..], &hide] {
        let (code, why) = refused(place.run("bob", args));
        assert!(code == 6 && why.contains("`clatra decide list`"), "{why}");
    }
    let json = ["decide", "list", "--json"];
    let shown = ok(place.run("alice", &json));
    let one = format!(
        "{{\"questions\":[],\"removals_without_effect\":[{{\"admin\":\"{dans}\",\"member\":\"{}\",\
         \"wanted\":\"nobody\",\"now\":\"editor\",\"names_missing\":false}}],\"hidden\":[]}}\n",
        groups(&erin)
    );
    assert_eq!(shown, one);
    let shown = ok(place.run("bob", &["decide", "list"]));
    assert!(
        shown.contains(&format!("{dans} had removed {}", groups(&erin))),
        "{shown}"
    );
    assert_eq!(
        ok(place.run("bob", &["decide", "list"])),
        "Nothing waits for you.\n"
    );
    ok(place.run("bob", &put));

    ok(place.run("bob", &hide));
    removes(&bob);
    ok(place.run("bob", &put));
    let shown = ok(place.run("bob", &["decide", "list"]));
    assert!(
        shown.starts_with(&format!("Nothing is shown of what {dans}")),
        "{shown}"
    );
    let shown = ok(place.run("bob", &json));
    assert!(
        shown.ends_with(&format!("\"hidden\":[\"{dans}\"]}}\n")),
        "{shown}"
    );
    ok(place.run("bob", &undo));
    assert_eq!(refused(place.run("bob", &put)).0, 6);
    assert_eq!(refused(place.run("bob", &undo)).0, 5);
    // Nobody else has ever been one, and a fingerprint has to be whole.
    let (code, why) = refused(place.run("bob", &["decide", "hide", &groups(&erin)]));
    assert!(code == 5 && why.contains("nothing was changed"), "{why}");
    let (code, _) = refused(place.run("bob", &["decide", "hide", "K7QF"]));
    assert_eq!(code, 1);
}

/// What stands under its name in `check`, and how it ends.
#[test]
fn check_tells_what_is_wrong_with_who_has_access() {
    let place = Place::new();
    place.put("alice", "x", b"1");
    let [bob, dan] = ["bob", "dan"].map(|who| place.add(who));
    place.owner().set_role(&dan, Role::Admin);
    let alice = place.owner().open().own_identity().unwrap();
    let id = storage_in(&place.path("alice"));
    ok(place.run("bob", &["ls"]));
    ok(place.run("bob", &["check"]));
    let before = place.access_files();
    let all = known(&place);
    // What is there, the kind, whether it is a note, and what the text says.
    let everybody = [&alice, &dan];
    let void = any_change(&bob, &id, vec![], &all, &[&bob]).0;
    let locked = change_closed_to(&bob, &dan, &id, vec![], &all, &[], &everybody).0;
    let missing = any_change(&dan, &id, vec![], &[&all[..], &[[7; 32]]].concat(), &[&dan]).0;
    let newer = |by| next_version_change(by, &id, b"new");
    let of_dan = groups(&dan);
    for (bytes, kind, is_note, said) in [
        (
            void,
            "change-void",
            true,
            "no Admin as far as this device knows",
        ),
        (locked, "root-locked", false, &*of_dan),
        (missing, "change-missing", false, &*of_dan),
        (newer(&bob), "newer-change", true, "changes nothing here"),
        (newer(&dan), "newer-change", false, "it can be a removal"),
        (
            newer(&alice),
            "newer-change",
            false,
            "this device only reads",
        ),
    ] {
        leave(&place, &bytes);
        let out = place.run("bob", &["check"]);
        let found = text(&out.stdout);
        assert_eq!(out.status.code(), Some(i32::from(!is_note)), "{found}");
        assert_eq!(found.lines().count(), 1, "{found}");
        assert!(found.starts_with(kind) && found.contains(said), "{found}");
        // Only an update helps against what the owner announces.
        let is_question = kind == "change-missing" || said == "it can be a removal";
        let hint = text(&out.stderr);
        assert_eq!(hint.contains("clatra decide yes"), is_question, "{hint}");
        let json = text(&place.run("bob", &["check", "--json"]).stdout);
        assert!(json.contains(&format!("\"kind\":\"{kind}\"")), "{json}");
        assert!(json.contains(&format!("\"note\":{is_note}")), "{json}");
        // As if it had never been there, also for this device.
        let now = place.access_files().into_keys();
        now.filter(|file| !before.contains_key(file))
            .for_each(|file| fs::remove_file(file).unwrap());
        fs::remove_dir_all(place.path("bob")).unwrap();
        let bobs = groups(&bob);
        ok(place.run("bob", &["ls", "--member", &bobs]));
    }
}

/// Some services do not carry empty folders, and then the directory could never be used.
#[test]
fn directory_without_a_folder_can_be_used_after_a_person_agrees() {
    let place = Place::new();
    ok(place.run("alice", &["mkdir", "docs"]));
    let folders = || {
        let first = fs::read_dir(place.path("storage/d")).unwrap();
        let inner = first.flat_map(|dir| fs::read_dir(dir.unwrap().path()).unwrap());
        inner.map(|dir| dir.unwrap().path()).collect::<Vec<_>>()
    };
    let is_empty = |dir: &PathBuf| fs::read_dir(dir).unwrap().next().is_none();
    let docs = folders().into_iter().find(is_empty).unwrap();
    fs::remove_dir(&docs).unwrap();
    let content = place.path("content");
    fs::write(&content, "1").unwrap();
    let put = ["put", "docs/a", content.to_str().unwrap()];
    let hint = "`clatra repair --folders`";
    let (code, why) = refused(place.run("alice", &put));
    assert!(code == 6 && why.contains(hint), "{why}");
    for args in [&["check"][..], &["repair"]] {
        let out = place.run("alice", args);
        assert!(
            text(&out.stdout).contains("not-here"),
            "{}",
            text(&out.stdout)
        );
        let (code, why) = refused(out);
        assert!(code == 1 && why.contains(hint), "{why}");
        assert!(!docs.exists());
    }
    let json = text(&place.run("alice", &["check", "--json"]).stdout);
    assert!(json.contains("\"repair\":\"folders\""), "{json}");
    // Whoever may not make it is told all that is left, as without the option.
    let bob = place.add("bob");
    place.owner().set_role(&bob, Role::Viewer);
    ok(place.run("bob", &["ls"]));
    let left = place.run("bob", &["repair", "--folders"]);
    assert_eq!(left.stdout, place.run("bob", &["repair"]).stdout);
    assert!(text(&left.stdout).starts_with("left      not-here"));
    let (code, why) = refused(left);
    assert!(code == 1 && why.contains("not change it"), "{why}");
    // Nor does that hide an alarm.
    let becomes = |from: &str, to: &str| {
        let _ = fs::remove_dir_all(place.path(to));
        copy_dir(&place.path(from), &place.path(to));
    };
    place.put("alice", "b", b"old");
    becomes("storage", "old");
    place.put("alice", "b", b"new");
    assert_eq!(place.cat("bob", "b"), b"new");
    becomes("storage", "new");
    becomes("old", "storage");
    let left = place.run("bob", &["repair", "--folders"]);
    let told = text(&left.stdout);
    assert!(told.contains("left      not-here"), "{told}");
    assert!(told.contains("left      alarm"), "{told}");
    let (code, why) = refused(left);
    assert!(code == 4 && why.contains("not change it"), "{why}");
    becomes("new", "storage");
    assert!(!docs.exists());
    let made = ok(place.run("alice", &["repair", "--folders"]));
    assert!(made.starts_with("made      not-here"), "{made}");
    assert_eq!(made.lines().count(), 1, "{made}");
    ok(place.run("alice", &put));
    ok(place.run("alice", &["check"]));

    // What can end by itself keeps its own exit code.
    ok(place.run("alice", &["mkdir", "more"]));
    fs::remove_dir(folders().into_iter().find(is_empty).unwrap()).unwrap();
    let dan = place.add("dan");
    place.owner().set_role(&dan, Role::Admin);
    leave_naming(&place, &dan, 7, &[&dan]);
    let left = place.run("alice", &["repair", "--folders"]);
    assert!(text(&left.stdout).contains("left      not-here"));
    let (code, why) = refused(left);
    assert!(code == 6 && why.contains("has not arrived"), "{why}");
}
