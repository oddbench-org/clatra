//! The program as a human or a script runs it.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU32, Ordering},
};

use clatra_storage::layout::ConfigName;

/// A storage folder, a state directory and a password file of their own.
struct Place {
    root: PathBuf,
}

impl Place {
    fn new() -> Place {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("clatra-cli-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        private(&root.join("password"), "correct horse\n");
        Place { root }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    /// `clatra` with this storage, state and password.
    fn run(&self, args: &[&str]) -> Output {
        self.run_with(args, "state", "password", b"")
    }

    fn run_with(&self, args: &[&str], state: &str, password: &str, input: &[u8]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_clatra"));
        let (name, rest) = args.split_first().unwrap();
        command.arg(name);
        command.arg("--storage").arg(self.path("storage"));
        command.arg("--password-file").arg(self.path(password));
        command.args(rest);
        command.arg("--state-dir").arg(self.path(state));
        command.env_remove("CLATRA_STATE_DIR");
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap()
    }

    fn create(&self) -> Output {
        let out = self.run(&["create", "--argon-memory", "64", "--recovery-key"]);
        assert!(out.status.success(), "{}", text(&out.stderr));
        out
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// A file with a password, closed to other users as the program asks.
fn private(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn ok(out: Output) -> String {
    assert!(out.status.success(), "{}", text(&out.stderr));
    text(&out.stdout)
}

#[test]
fn files_go_in_and_come_out_as_they_were() {
    let place = Place::new();
    place.create();
    ok(place.run_with(&["put", "notes.txt"], "state", "password", b"first words"));
    ok(place.run(&["mkdir", "docs"]));
    ok(place.run(&["mv", "notes.txt", "docs"]));
    assert_eq!(ok(place.run(&["cat", "docs/notes.txt"])), "first words");
    let listing = ok(place.run(&["ls", "docs"]));
    assert!(listing.contains("11  notes.txt"), "{listing}");
    ok(place.run_with(&["put", "docs/notes.txt"], "state", "password", b"less"));
    assert_eq!(ok(place.run(&["cat", "docs/notes.txt"])), "less");
    ok(place.run(&["rm", "docs/notes.txt"]));
    ok(place.run(&["rm", "docs"]));
    assert_eq!(ok(place.run(&["ls"])), "");
}

#[test]
fn wrong_password_is_told_apart() {
    let place = Place::new();
    place.create();
    private(&place.path("wrong"), "battery staple\n");
    let out = place.run_with(&["ls"], "state", "wrong", b"");
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
    let missing = place.run(&["cat", "nothing"]);
    assert_eq!(missing.status.code(), Some(5));
}

#[test]
fn a_storage_of_another_version_is_said_to_be_one() {
    let place = Place::new();
    place.create();
    let mut files = fs::read_dir(place.path("storage").join("config")).unwrap();
    let config = files.next().unwrap().unwrap().path();
    let good = fs::read(&config).unwrap();
    // Suite 1, which storages got by default before.
    let mut old = good.clone();
    assert_eq!(old[19], 2);
    old[19] = 1;
    fs::write(&config, &old).unwrap();
    // On the device that made it and on a new one.
    for state in ["state", "other state"] {
        let out = place.run_with(&["ls"], state, "password", b"");
        assert!(!out.status.success());
        let said = text(&out.stderr);
        let right = "made by another version of Clatra (unknown algorithm suite 1)";
        assert!(said.contains(right), "{said}");
    }
    // One that can be read wins over one beside it.
    fs::write(&config, &good).unwrap();
    let beside = ConfigName::new(1, &[7; 32]).path();
    fs::write(place.path("storage").join(beside), &old).unwrap();
    ok(place.run(&["ls"]));
}

#[test]
fn recovery_key_opens_on_a_new_device() {
    let place = Place::new();
    let key = ok(place.create());
    assert_eq!(key.trim().split(' ').count(), 14);
    ok(place.run_with(&["put", "x"], "state", "password", b"1"));
    private(&place.path("key"), &key);
    let out = place.run_with(&["cat", "x", "--recovery"], "other state", "key", b"");
    assert_eq!(ok(out), "1");
    // The state of that device now knows it.
    let known = fs::read_dir(place.path("other state")).unwrap();
    let known = known.filter(|e| e.as_ref().unwrap().file_name() != "folders");
    assert_eq!(known.count(), 1);
}

#[test]
fn a_script_has_to_choose_about_the_recovery_key() {
    let place = Place::new();
    let out = place.run(&["create", "--argon-memory", "64"]);
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("--recovery-key"));
    let out = place.run(&["create", "--argon-memory", "64", "--no-recovery-key"]);
    assert_eq!(ok(out), "");
}

#[test]
fn state_inside_the_storage_is_refused() {
    let place = Place::new();
    let out = place.run_with(
        &["create", "--argon-memory", "64", "--no-recovery-key"],
        "storage/state",
        "password",
        b"",
    );
    assert!(!out.status.success());
    assert!(
        text(&out.stderr).contains("inside the storage"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn tree_is_exported_as_it_was_imported() {
    let place = Place::new();
    place.create();
    let from = place.path("from");
    fs::create_dir_all(from.join("inner/deeper")).unwrap();
    fs::write(from.join("a.txt"), "a").unwrap();
    fs::write(from.join("inner/deeper/b.bin"), [0u8, 1, 2, 255]).unwrap();
    ok(place.run(&["import", from.to_str().unwrap(), ""]));
    let to = place.path("to");
    ok(place.run(&["export", "", to.to_str().unwrap()]));
    assert_eq!(fs::read(to.join("a.txt")).unwrap(), b"a");
    assert_eq!(
        fs::read(to.join("inner/deeper/b.bin")).unwrap(),
        [0, 1, 2, 255]
    );
    let time = |p: &Path| fs::metadata(p).unwrap().modified().unwrap();
    let before = time(&from.join("a.txt"))
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let after = time(&to.join("a.txt"))
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    assert_eq!(before.as_millis(), after.as_millis());
    // Not into something that is there.
    let again = place.run(&["export", "", to.to_str().unwrap()]);
    assert!(!again.status.success());
}

/// More than one group of files is stored at once, where that is possible,
/// with something between them that is stored by itself.
#[test]
fn many_files_are_imported_and_some_replaced() {
    let place = Place::new();
    place.create();
    let from = place.path("from");
    let write = |path: &str, content: &[u8]| {
        let path = from.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    };
    let mut paths: Vec<_> = (0..70)
        .map(|n| format!("{}/{}/{n}", n % 2, n % 3))
        .collect();
    paths.extend(["0/1/large".into(), "1/empty".into()]);
    for path in &paths {
        write(path, path.as_bytes());
    }
    write("0/1/large", &vec![7; (4 << 20) + 1]);
    write("1/empty", b"");
    let import = |from: &Path| ok(place.run(&["import", from.to_str().unwrap(), ""]));
    let is_exported = |to: &str, paths: &[String]| {
        let to = place.path(to);
        ok(place.run(&["export", "", to.to_str().unwrap()]));
        let read = |dir: &Path, path: &String| fs::read(dir.join(path)).unwrap();
        paths
            .iter()
            .all(|path| read(&to, path) == read(&from, path))
    };
    import(&from);
    assert!(is_exported("to", &paths));
    // Then a part of them again, and new ones among them.
    fs::remove_dir_all(from.join("0")).unwrap();
    fs::remove_dir_all(from.join("1/0")).unwrap();
    paths.retain(|path| from.join(path).exists());
    paths.truncate(6);
    fs::remove_dir_all(from.join("1")).unwrap();
    paths.extend(["1/1/new".into(), "1/new/new".into()]);
    for path in &paths {
        write(path, b"changed");
    }
    import(&from);
    assert!(is_exported("to again", &paths));
    ok(place.run(&["check", "--data"]));
}

#[cfg(unix)]
#[test]
fn what_cannot_be_imported_does_not_stop_the_rest() {
    let place = Place::new();
    place.create();
    let from = place.path("from");
    fs::create_dir_all(from.join("dir")).unwrap();
    fs::write(from.join("a"), "a").unwrap();
    std::os::unix::fs::symlink("a", from.join("b link")).unwrap();
    fs::write(from.join("dir/c"), "c").unwrap();
    let out = place.run(&["import", from.to_str().unwrap(), ""]);
    let told = text(&out.stderr);
    assert!(!out.status.success());
    assert!(
        told.contains("b link: not a file or a directory") && told.contains("1 entries were not"),
        "{told}"
    );
    assert_eq!(ok(place.run(&["cat", "a"])), "a");
    assert_eq!(ok(place.run(&["cat", "dir/c"])), "c");
    // A file is where the directory should go.
    fs::remove_file(from.join("b link")).unwrap();
    ok(place.run(&["rm", "dir/c"]));
    ok(place.run(&["rm", "dir"]));
    ok(place.run_with(&["put", "dir"], "state", "password", b"file"));
    let out = place.run(&["import", from.to_str().unwrap(), ""]);
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("1 entries were not"));
    assert_eq!(ok(place.run(&["cat", "dir"])), "file");
}

#[test]
fn names_this_disk_cannot_take_stop_the_export() {
    let place = Place::new();
    place.create();
    for name in ["Report", "report", "CON", "back\\slash"] {
        ok(place.run_with(&["put", name], "state", "password", name.as_bytes()));
    }
    let to = place.path("to");
    let out = place.run(&["export", "", to.to_str().unwrap(), "--portable"]);
    assert!(!out.status.success());
    let told = text(&out.stderr);
    for name in ["report", "CON", "back\\slash"] {
        assert!(told.contains(name), "{told}");
    }
    assert!(!to.exists(), "nothing is exported");

    ok(place.run(&["export", "", to.to_str().unwrap(), "--portable", "--rename"]));
    let mut names: Vec<_> = fs::read_dir(&to)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["Report", "_CON", "back_slash", "report (2)"]);
    assert_eq!(fs::read(to.join("report (2)")).unwrap(), b"report");
}

#[test]
fn names_with_control_characters_are_printed_escaped() {
    let place = Place::new();
    place.create();
    ok(place.run_with(&["put", "clear\u{1b}[2J"], "state", "password", b""));
    let listing = ok(place.run(&["ls"]));
    assert!(listing.contains("clear\\u{1b}[2J"), "{listing:?}");
    assert!(!listing.contains('\u{1b}'));
    let raw = ok(place.run(&["ls", "-0"]));
    assert_eq!(raw, "clear\u{1b}[2J\0");
}

#[test]
fn without_a_terminal_the_password_has_to_come_from_somewhere() {
    let place = Place::new();
    let out = Command::new(env!("CARGO_BIN_EXE_clatra"))
        .args(["ls", "--storage"])
        .arg(place.path("storage"))
        .arg("--state-dir")
        .arg(place.path("state"))
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(!out.status.success());
    // There is no storage yet: that is found before any password is asked.
    assert!(
        text(&out.stderr).contains("no storage"),
        "{}",
        text(&out.stderr)
    );
    place.create();
    let out = Command::new(env!("CARGO_BIN_EXE_clatra"))
        .args(["ls", "--storage"])
        .arg(place.path("storage"))
        .arg("--state-dir")
        .arg(place.path("state"))
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(
        text(&out.stderr).contains("--password-file"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn large_file_is_stored_in_parts_and_replaces_the_old_one_whole() {
    let place = Place::new();
    place.create();
    ok(place.run_with(&["put", "big"], "state", "password", b"old"));
    let big: Vec<u8> = (0..(64 << 20) + 4097u32).map(|i| (i % 251) as u8).collect();
    fs::write(place.path("big.bin"), &big).unwrap();
    let from = place.path("big.bin");
    ok(place.run(&["put", "big", from.to_str().unwrap()]));
    let out = place.run(&["cat", "big"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(out.stdout == big, "{} bytes came back", out.stdout.len());
    // Nothing of the way there is left.
    assert_eq!(ok(place.run(&["ls", "-0"])), "big\0");
    ok(place.run_with(&["put", "big"], "state", "password", b"small again"));
    assert_eq!(ok(place.run(&["cat", "big"])), "small again");
}

#[test]
fn notices_of_others_come_with_the_program() {
    let out = Command::new(env!("CARGO_BIN_EXE_clatra"))
        .arg("licenses")
        .output()
        .unwrap();
    assert!(out.status.success());
    let said = String::from_utf8(out.stdout).unwrap();
    assert!(said.contains("The MIT License (MIT)") && said.contains("Pavol Rusnak"));
    assert!(said.contains("The above copyright notice and this permission notice"));
}
