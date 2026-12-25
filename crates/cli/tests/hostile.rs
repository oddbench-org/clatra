//! What somebody with write access to the folder, or a careless script, can do.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU32, Ordering},
};

mod common;

struct Place {
    root: PathBuf,
}

impl Place {
    fn new() -> Place {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("clatra-hostile-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        private(&root.join("password"), "correct horse\n");
        Place { root }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_in("storage", args, b"")
    }

    fn run_in(&self, storage: &str, args: &[&str], input: &[u8]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_clatra"));
        let (name, rest) = args.split_first().unwrap();
        command.arg(name);
        command.arg("--storage").arg(self.path(storage));
        if !rest.contains(&"--password-fd") {
            command.arg("--password-file").arg(self.path("password"));
        }
        command.args(rest);
        command.arg("--state-dir").arg(self.path("state"));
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

    fn create(&self, storage: &str) {
        let args = ["create", "--argon-memory", "64", "--no-recovery-key"];
        ok(self.run_in(storage, &args, b""));
    }

    fn put(&self, name: &str, content: &[u8]) {
        ok(self.run_in("storage", &["put", name], content));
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

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// Somebody who can write to the folder of storage A, and reads storage B,
/// puts B there. The device knows both, so nothing is asked or said, and what
/// the human stores "in A" is readable by the members of B.
#[test]
fn folder_swapped_for_another_known_storage_is_noticed() {
    let place = Place::new();
    place.create("storage");
    place.create("other");
    place.put("mine.txt", b"1");
    fs::remove_dir_all(place.path("storage")).unwrap();
    copy_tree(&place.path("other"), &place.path("storage"));
    let out = place.run_in("storage", &["put", "secret.txt"], b"for A only");
    let said = text(&out.stderr);
    assert!(
        !out.status.success() || said.contains("warning"),
        "stored into another storage without a word; stderr: {said:?}"
    );
}

/// The same with a storage this device has no state for: the device is taken
/// for a new one although it has state for this very folder.
#[test]
fn folder_swapped_for_an_unknown_storage_is_not_a_first_opening() {
    let place = Place::new();
    place.create("storage");
    place.put("mine.txt", b"1");
    place.create("other");
    // The device forgets the other one: it was made on another device.
    let id = ok(place.run_in("other", &["status"], b""));
    let id = id
        .lines()
        .next()
        .unwrap()
        .trim_start_matches("storage")
        .trim()
        .to_owned();
    fs::remove_dir_all(place.path("state").join(&id)).unwrap();
    fs::remove_dir_all(place.path("storage")).unwrap();
    copy_tree(&place.path("other"), &place.path("storage"));
    let out = place.run_in("storage", &["put", "secret.txt"], b"for A only");
    assert!(
        !out.status.success(),
        "a script gets exit 0; stderr: {:?}",
        text(&out.stderr)
    );
}

#[test]
fn direction_override_in_a_name_is_escaped() {
    let place = Place::new();
    place.create("storage");
    place.put("evil\u{202e}txt.exe", b"1");
    let listing = ok(place.run(&["ls"]));
    assert!(!listing.contains('\u{202e}'), "{listing:?}");
}

/// With an unknown character a human sees nothing wrong with it.
#[test]
fn name_that_cannot_be_made_is_refused_with_the_reason() {
    let place = Place::new();
    place.create("storage");
    for name in ["a\u{378}", ".."] {
        let out = place.run(&["put", name]);
        assert_eq!(out.status.code(), Some(1));
        let why = text(&out.stderr);
        assert!(why.contains("`.` or `..`"), "{why}");
        assert!(why.contains("does not know yet"), "{why}");
    }
    assert_eq!(ok(place.run(&["ls"])), "");
}

/// The decision: export refuses and lists every name the target cannot take.
#[test]
fn name_too_long_for_the_disk_is_refused_before_anything_is_exported() {
    let place = Place::new();
    place.create("storage");
    place.put("a.txt", b"1");
    place.put(&"n".repeat(300), b"2");
    let out = place.run(&["export", "", place.path("out").to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(
        !place.path("out").exists(),
        "half a tree was left; stderr: {:?}",
        text(&out.stderr)
    );
}

/// `--rename` is there for names the disk cannot take.
#[test]
fn rename_shortens_a_name_too_long_for_the_disk() {
    let place = Place::new();
    place.create("storage");
    place.put(&"n".repeat(300), b"2");
    let out = place.run(&[
        "export",
        "--rename",
        "",
        place.path("out").to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}", text(&out.stderr));
}

/// APFS and NTFS take the long s for an s; `to_lowercase` does not.
#[test]
fn names_equal_after_case_folding_are_found_before_the_export() {
    let place = Place::new();
    place.create("storage");
    place.put("s", b"1");
    place.put("\u{17f}", b"2");
    let out = place.run(&["export", "", place.path("out").to_str().unwrap()]);
    let said = text(&out.stderr);
    assert!(
        out.status.success() || said.contains("is the same as"),
        "stopped half way: {said:?}"
    );
}

/// An old header put back is an alarm (exit code 4) for `cat`, but `ls` and
/// `export` end with 0 and 1.
#[test]
fn alarm_in_a_listing_gives_the_exit_code_of_an_alarm() {
    let place = Place::new();
    place.create("storage");
    place.put("x", b"old");
    copy_tree(&place.path("storage"), &place.path("kept"));
    place.put("x", b"new");
    fs::remove_dir_all(place.path("storage")).unwrap();
    copy_tree(&place.path("kept"), &place.path("storage"));
    assert_eq!(place.run(&["cat", "x"]).status.code(), Some(4));
    let ls = place.run(&["ls"]);
    assert!(text(&ls.stderr).contains("ALARM"));
    assert_eq!(ls.status.code(), Some(4), "ls");
    let export = place.run(&["export", "", place.path("out").to_str().unwrap()]);
    assert_eq!(export.status.code(), Some(4), "export");
}

fn largest_file(dir: &Path) -> (u64, PathBuf) {
    let mut best = (0, PathBuf::new());
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let found = if entry.file_type().unwrap().is_dir() {
            largest_file(&entry.path())
        } else {
            (entry.metadata().unwrap().len(), entry.path())
        };
        if found.0 > best.0 {
            best = found;
        }
    }
    best
}

/// One damaged block: the export stops, does not say at which file, leaves the
/// first part of it as if it were the file, and the files after it are missing.
#[test]
fn damaged_file_does_not_end_the_export_nameless_and_half_written() {
    let place = Place::new();
    place.create("storage");
    place.put("a-big", &vec![7; 300_000]);
    place.put("b-small", b"fine");
    let (len, blocks) = largest_file(&place.path("storage").join("b"));
    let mut bytes = fs::read(&blocks).unwrap();
    bytes[len as usize - 100] ^= 1;
    fs::write(&blocks, bytes).unwrap();
    let out = place.run(&["export", "", place.path("out").to_str().unwrap()]);
    let said = text(&out.stderr);
    assert!(!out.status.success());
    assert!(said.contains("a-big"), "which file? {said:?}");
    let left = fs::metadata(place.path("out/a-big")).map(|m| m.len()).ok();
    assert!(left.is_none(), "a cut copy of {left:?} bytes was left");
    assert!(
        place.path("out/b-small").exists(),
        "the readable file is missing"
    );
}

/// The password line is read through a buffer, which takes the data after it.
#[cfg(unix)]
#[test]
fn password_from_the_standard_input_does_not_eat_the_data() {
    let place = Place::new();
    place.create("storage");
    let out = place.run_in(
        "storage",
        &["put", "x", "--password-fd", "0"],
        b"correct horse\nthe data",
    );
    if out.status.success() {
        assert_eq!(ok(place.run(&["cat", "x"])), "the data");
    }
}

/// The key of a storage that was not made is of no use to the script.
#[test]
fn recovery_key_is_not_printed_when_nothing_was_made() {
    let place = Place::new();
    place.create("storage");
    let args = ["create", "--argon-memory", "64", "--recovery-key"];
    let out = place.run(&args);
    assert!(!out.status.success());
    assert_eq!(text(&out.stdout), "");
}

/// The check comes after the directory was made.
#[test]
fn refused_state_directory_is_not_left_in_the_storage() {
    let place = Place::new();
    place.create("storage");
    let inside = place.path("storage/state-here");
    let mut command = Command::new(env!("CARGO_BIN_EXE_clatra"));
    command
        .arg("ls")
        .arg("--storage")
        .arg(place.path("storage"));
    command.arg("--password-file").arg(place.path("password"));
    command.arg("--state-dir").arg(&inside);
    assert!(!command.output().unwrap().status.success());
    assert!(!inside.exists());
}

/// What an interrupted upload leaves is not taken for a file of the human.
#[test]
fn interrupted_upload_is_told_apart_and_not_exported() {
    let place = Place::new();
    place.create("storage");
    // What a `put` leaves that was stopped: the program itself gives nobody
    // such a name.
    let name = ".clatra-part-0011223344556677";
    let (folder, state) = (place.path("storage"), place.path("state"));
    let id = common::storage_in(&state);
    let mut storage = common::open(&folder, &state, &id, "correct horse");
    let root = storage.root();
    let mut edit = storage.create_file(&root, name).unwrap();
    storage.write(&mut edit, 0, b"half").unwrap();
    storage.commit(&mut edit, 1, u64::MAX).unwrap();
    drop(storage);
    let refused = place.run_in("storage", &["put", name], b"half");
    assert_eq!(refused.status.code(), Some(1));
    place.put("whole", b"1");
    let out = place.run(&["ls"]);
    assert_eq!(ok(out), "           1  whole\n");
    let said = text(&place.run(&["ls"]).stderr);
    assert!(said.contains("interrupted upload"), "{said}");
    ok(place.run(&["export", "", place.path("out").to_str().unwrap()]));
    let names: Vec<_> = fs::read_dir(place.path("out")).unwrap().collect();
    assert_eq!(names.len(), 1);
    ok(place.run(&["rm", ".clatra-part-0011223344556677"]));
}

#[cfg(unix)]
#[test]
fn put_follows_a_link_given_by_the_human() {
    let place = Place::new();
    place.create("storage");
    fs::write(place.path("real"), "through a link").unwrap();
    std::os::unix::fs::symlink(place.path("real"), place.path("link")).unwrap();
    let link = place.path("link");
    ok(place.run_in("storage", &["put", "x", link.to_str().unwrap()], b""));
    assert_eq!(ok(place.run(&["cat", "x"])), "through a link");
}

#[test]
fn state_directory_reached_with_dots_is_still_inside() {
    let place = Place::new();
    place.create("storage");
    let sneaky = place.path("missing/../storage/state");
    let mut command = Command::new(env!("CARGO_BIN_EXE_clatra"));
    command
        .arg("ls")
        .arg("--storage")
        .arg(place.path("storage"));
    command.arg("--password-file").arg(place.path("password"));
    command.arg("--state-dir").arg(&sneaky);
    let out = command.output().unwrap();
    assert!(!out.status.success());
    assert!(
        text(&out.stderr).contains("inside the storage"),
        "{}",
        text(&out.stderr)
    );
}

/// A file a sync client left, and blocks that no file has.
fn litter(place: &Place) -> (PathBuf, PathBuf) {
    let copy = place.path("storage/notes (conflicted copy).txt");
    let blocks = place.path(&format!("storage/b/ab/{}.clb", "cd".repeat(15)));
    fs::write(&copy, "x").unwrap();
    fs::create_dir_all(blocks.parent().unwrap()).unwrap();
    fs::write(&blocks, "lost").unwrap();
    (copy, blocks)
}

#[test]
fn check_tells_by_its_exit_code_how_bad_it_is() {
    let place = Place::new();
    place.create("storage");
    place.put("x", b"old");
    let clean = place.run(&["check", "--data"]);
    assert_eq!(clean.status.code(), Some(0), "{}", text(&clean.stderr));
    assert_eq!(text(&clean.stdout), "");

    copy_tree(&place.path("storage"), &place.path("kept"));
    let (copy, _) = litter(&place);
    // What is only left over, and what nobody can remove, is no error: it
    // would be one for ever.
    let found = place.run(&["check"]);
    assert_eq!(found.status.code(), Some(0), "{}", text(&found.stderr));
    let lines = text(&found.stdout);
    assert!(
        lines.contains("foreign         notes (conflicted copy).txt"),
        "{lines}"
    );
    assert!(lines.contains("orphan-blocks   b/ab/"), "{lines}");
    // Looking deletes nothing.
    assert!(copy.exists());

    // Something to look at: the content of a file this device knows is there,
    // and its header is not.
    let header = file_of(&place, "clh");
    let aside = place.path("header");
    fs::rename(&header, &aside).unwrap();
    let found = place.run(&["check"]);
    assert_eq!(found.status.code(), Some(1), "{}", text(&found.stderr));
    let lines = text(&found.stdout);
    assert!(lines.contains("header-missing  b/"), "{lines}");
    fs::rename(&aside, &header).unwrap();

    place.put("x", b"new");
    fs::remove_dir_all(place.path("storage")).unwrap();
    copy_tree(&place.path("kept"), &place.path("storage"));
    let alarm = place.run(&["check"]);
    assert_eq!(alarm.status.code(), Some(4), "{}", text(&alarm.stderr));
    assert!(text(&alarm.stdout).contains("alarm           x:"));
}

#[test]
fn check_gives_one_object_to_scripts() {
    let place = Place::new();
    place.create("storage");
    let clean = ok(place.run(&["check", "--json"]));
    assert_eq!(clean, "{\"complete\":true,\"findings\":[]}\n");
    fs::write(place.path("storage/a \"b\".txt"), "x").unwrap();
    litter(&place);
    let found = place.run(&["check", "--json"]);
    assert_eq!(found.status.code(), Some(0));
    let json = text(&found.stdout);
    assert_eq!(json.lines().count(), 1, "{json}");
    assert!(
        json.starts_with("{\"complete\":true,\"findings\":[{\"kind\":\""),
        "{json}"
    );
    assert_eq!(
        json.matches("\"kind\":\"foreign\",\"path\":null,").count(),
        2,
        "{json}"
    );
    assert!(json.contains("\"disk_path\":\"a \\\"b\\\".txt\""), "{json}");
    assert!(json.contains("\"kind\":\"orphan-blocks\""), "{json}");
    let left = "\"certain\":true,\"note\":true,\"repair\":\"none\",\"id\":null}";
    assert_eq!(json.matches(left).count(), 3, "{json}");
}

/// The one file of the storage with this extension.
fn file_of(place: &Place, extension: &str) -> PathBuf {
    let mut files = Vec::new();
    files_in(&place.path("storage"), &mut files);
    files.retain(|file| file.extension().is_some_and(|ext| ext == extension));
    let is_ours = |file: &PathBuf| fs::metadata(file).unwrap().len() > 4;
    files.retain(is_ours);
    assert_eq!(files.len(), 1, "{files:?}");
    files.remove(0)
}

/// `repair` has deleted healthy files before, each time that it was taught to
/// tell them from what is left over. Now it does not try to.
#[test]
fn repair_deletes_nothing_whatever_is_agreed_to() {
    let place = Place::new();
    place.create("storage");
    place.put("x", b"1");
    litter(&place);
    fs::write(place.path("storage/d/0011223344556677.tmp"), "x").unwrap();
    let empty = place.path(&format!("storage/d/ab/{}", "cd".repeat(15)));
    fs::create_dir_all(&empty).unwrap();
    let mut before = Vec::new();
    files_in(&place.path("storage"), &mut before);

    let out = place.run(&["repair"]);
    let said = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{said}{}", text(&out.stderr));
    assert_eq!(said.matches("left      ").count(), 4, "{said}");
    for kinds in ["foreign", "orphan-blocks,tmp", "leftover-folder", "all"] {
        let out = place.run(&["repair", "--yes", kinds]);
        assert_eq!(out.status.code(), Some(2), "{}", text(&out.stdout));
        let why = text(&out.stderr);
        assert!(why.contains("deletes nothing any more"), "{why}");
        assert!(why.contains("clatra ignore"), "{why}");
    }
    let mut after = Vec::new();
    files_in(&place.path("storage"), &mut after);
    assert_eq!(before, after);
    assert!(empty.exists());
    assert_eq!(ok(place.run(&["cat", "x"])), "1");
}

fn files_in(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files_in(&path, found);
        } else {
            found.push(path);
        }
    }
}

#[test]
fn blocks_named_in_another_case_are_not_foreign() {
    let place = Place::new();
    place.create("storage");
    place.put("x", b"1");
    let mut files = Vec::new();
    files_in(&place.path("storage/b"), &mut files);
    assert_eq!(files.len(), 1);
    let name = files[0]
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .to_uppercase();
    let upper = files[0].with_file_name(name);
    fs::rename(&files[0], &upper).unwrap();
    // Only where the file system does not tell the two apart.
    if !files[0].exists() {
        return;
    }
    assert_eq!(ok(place.run(&["cat", "x"])), "1");
    let out = place.run(&["check"]);
    let said = text(&out.stdout);
    let (before, cased) = said
        .split_once("Names that differ from the right ones only in case:\n")
        .unwrap_or_else(|| panic!("{said}"));
    assert_eq!(before, "");
    assert!(
        cased.starts_with("wrong-case") && cased.lines().count() == 1,
        "{said}"
    );
    assert_eq!(out.status.code(), Some(1));
    let json = text(&place.run(&["check", "--json"]).stdout);
    assert!(json.contains(r#""repair":"auto""#), "{json}");
    // An entry names these blocks, so nobody is asked.
    let out = place.run(&["repair"]);
    let said = text(&out.stdout);
    assert!(said.starts_with("repaired  wrong-case"), "{said}");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let mut now = Vec::new();
    files_in(&place.path("storage/b"), &mut now);
    assert_eq!(now, files);
    assert_eq!(ok(place.run(&["check"])), "");
    assert_eq!(ok(place.run(&["cat", "x"])), "1");
}

#[test]
fn folder_in_another_case_gets_its_name_back_with_what_is_in_it() {
    let place = Place::new();
    place.create("storage");
    place.put("x", b"1");
    let mut files = Vec::new();
    files_in(&place.path("storage/d"), &mut files);
    assert_eq!(files.len(), 1);
    // The folder of the directory, and the extension of the entry in it.
    let folder = files[0].parent().unwrap();
    let entry = files[0].with_extension("CLH");
    fs::rename(&files[0], &entry).unwrap();
    let name = folder.file_name().unwrap().to_str().unwrap().to_uppercase();
    fs::rename(folder, folder.with_file_name(name)).unwrap();
    // A step of an earlier repair that was interrupted.
    let mut blocks = Vec::new();
    files_in(&place.path("storage/b"), &mut blocks);
    fs::rename(&blocks[0], blocks[0].with_extension("clr")).unwrap();

    let out = place.run(&["repair"]);
    let said = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{said}{}", text(&out.stderr));
    assert_eq!(said.matches("repaired  ").count(), 3, "{said}");
    assert!(said.contains("repaired  half-renamed"), "{said}");
    let mut now = Vec::new();
    files_in(&place.path("storage/d"), &mut now);
    assert_eq!(now, files);
    assert_eq!(ok(place.run(&["check"])), "");
    assert_eq!(ok(place.run(&["cat", "x"])), "1");
}

#[test]
fn sync_client_files_are_not_litter() {
    let place = Place::new();
    place.create("storage");
    fs::create_dir(place.path("storage/.stfolder")).unwrap();
    fs::write(place.path("storage/.DS_Store"), "x").unwrap();
    assert_eq!(ok(place.run(&["check"])), "");
    assert_eq!(ok(place.run(&["repair"])), "");
}

/// The blocks of a new file come to another device before its header.
#[test]
fn file_whose_content_comes_first_is_no_error_and_is_kept() {
    let place = Place::new();
    place.create("storage");
    place.put("thesis", b"years of work");
    let header = file_of(&place, "clh");
    let kept = place.path("header");
    fs::rename(&header, &kept).unwrap();

    // A device that has never seen the file.
    fs::remove_dir_all(place.path("state")).unwrap();
    ok(place.run(&["ls"]));
    let said = ok(place.run(&["check"]));
    assert!(said.starts_with("orphan-blocks "), "{said}");
    assert!(said.contains("still on its way"), "{said}");
    ok(place.run(&["repair"]));
    fs::rename(&kept, &header).unwrap();
    assert_eq!(ok(place.run(&["cat", "thesis"])), "years of work");
    assert_eq!(ok(place.run(&["check"])), "");

    // This one knows the file now, and says so.
    fs::rename(&header, &kept).unwrap();
    let out = place.run(&["repair"]);
    let said = text(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.starts_with("left      header-missing "), "{said}");

    // Another device was interrupted while it deleted the file: that would
    // stay so for ever.
    let json = text(&place.run(&["check", "--json"]).stdout);
    let id = json.split("\"id\":\"").nth(1).unwrap();
    let id = id.split('"').next().unwrap();
    let ignored = place.run(&["ignore", id, "--yes"]);
    ok(ignored);
    let said = ok(place.run(&["check"]));
    assert!(said.starts_with("ignored         b/"), "{said}");

    // The human can change their mind.
    assert!(said.contains(&format!("; id {id}")), "{said}");
    let again = place.run(&["ignore", id, "--yes"]);
    assert_eq!(again.status.code(), Some(5));
    assert!(text(&again.stderr).contains("--undo"));
    ok(place.run(&["ignore", "--undo", id]));
    let out = place.run(&["check"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stdout).starts_with("header-missing "));
    let again = place.run(&["ignore", "--undo", id]);
    assert_eq!(again.status.code(), Some(5));
    ok(place.run(&["ignore", id, "--yes"]));
    ok(place.run(&["check"]));

    // Until the header is seen again.
    fs::rename(&kept, &header).unwrap();
    assert_eq!(ok(place.run(&["check"])), "");
    fs::rename(&header, &kept).unwrap();
    let again = place.run(&["check"]);
    assert_eq!(again.status.code(), Some(1), "{}", text(&again.stdout));
    fs::rename(&kept, &header).unwrap();
    assert_eq!(ok(place.run(&["cat", "thesis"])), "years of work");
}

/// Nothing can be read of it, so it can be neither accepted nor removed. The
/// name is taken, and that is what the human has to know.
#[test]
fn damaged_entry_is_refused_with_a_way_out() {
    let place = Place::new();
    place.create("storage");
    place.put("report", b"1");
    let header = file_of(&place, "clh");
    fs::write(&header, b"junk").unwrap();
    let commands: [&[&str]; 5] = [
        &["put", "report"],
        &["rm", "report"],
        &["cat", "report"],
        &["mkdir", "report"],
        &["mv", "report", "other"],
    ];
    for command in commands {
        let out = place.run(command);
        assert_eq!(out.status.code(), Some(1), "{command:?}");
        let why = text(&out.stderr);
        for part in ["damaged, forged", "another name", "clatra check"] {
            assert!(why.contains(part), "{command:?}: {why}");
        }
    }
    assert_eq!(fs::read(&header).unwrap(), b"junk");
    place.put("report 2", b"2");
    assert_eq!(ok(place.run(&["cat", "report 2"])), "2");
}

/// A change that was interrupted waits while somebody only looks: the rest of
/// it could cut off what another device has added since.
#[test]
fn looking_leaves_an_interrupted_change_alone() {
    let place = Place::new();
    place.create("storage");
    place.put("x", b"1");
    fs::write(file_of(&place, "clh"), b"junk").unwrap();
    let mut files = Vec::new();
    files_in(&place.path("state"), &mut files);
    let state = files.iter().find(|file| file.ends_with("state.log"));
    let journal = state.unwrap().with_file_name("journal");
    let journal = journal.join("00112233445566778899aabbccddeeff.clj");
    fs::write(&journal, b"of an interrupted change").unwrap();

    let json = place.run(&["check", "--json"]);
    assert_eq!(json.status.code(), Some(1));
    let json = text(&json.stdout);
    assert!(json.contains("\"kind\":\"unfinished\""), "{json}");
    let id = json.split("\"id\":\"").nth(1).unwrap();
    let id = id.split('"').next().unwrap();
    assert_eq!(place.run(&["repair"]).status.code(), Some(1));
    ok(place.run(&["ignore", id, "--yes"]));
    assert!(journal.exists());

    // It is damaged, so it is only put aside.
    let out = place.run(&["ls"]);
    assert!(!journal.exists());
    let why = text(&out.stderr);
    assert!(!why.contains("decision"), "{why}");
    let out = place.run(&["check"]);
    let said = text(&out.stdout);
    assert!(said.contains("\nkept "), "{said}");
    // To ignore the junk was not to agree that the file is gone.
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.contains("header-missing "), "{said}");
}

/// What a sync client leaves after a file was changed on two devices: the
/// other version is there in two halves.
#[test]
fn both_halves_of_a_conflict_are_told_and_kept() {
    let place = Place::new();
    place.create("storage");
    place.put("report", b"first version");
    copy_tree(&place.path("storage"), &place.path("base"));
    place.put("report", b"version of B.");
    copy_tree(&place.path("storage"), &place.path("other"));
    fs::remove_dir_all(place.path("storage")).unwrap();
    copy_tree(&place.path("base"), &place.path("storage"));
    fs::remove_dir_all(place.path("state")).unwrap();
    place.put("report", b"version of A.");

    let mut files = Vec::new();
    files_in(&place.path("other"), &mut files);
    let mut copies = Vec::new();
    for file in files {
        let inner = file.strip_prefix(place.path("other")).unwrap();
        let ours = place.path("storage").join(inner);
        let theirs = fs::read(&file).unwrap();
        if fs::read(&ours).unwrap() != theirs {
            let ext = inner.extension().unwrap().to_str().unwrap();
            let copy = ours.with_extension(format!("sync-conflict-20261222-1.{ext}"));
            fs::write(&copy, theirs).unwrap();
            copies.push(copy);
        }
    }
    assert_eq!(copies.len(), 2, "{copies:?}");
    let out = place.run(&["repair"]);
    let said = text(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert_eq!(
        said.matches("left      conflict-copy ").count(),
        2,
        "{said}"
    );
    assert!(
        said.contains("conflict-copy   report: another version"),
        "{said}"
    );
    assert!(!said.contains("not a file of the storage"), "{said}");
    assert!(copies.iter().all(|copy| copy.exists()));
}

/// Deleted on another device: no error.
#[test]
fn file_deleted_elsewhere_is_told_without_an_error() {
    let place = Place::new();
    place.create("storage");
    place.put("draft", b"1");
    place.put("kept", b"2");
    copy_tree(&place.path("state"), &place.path("state-here"));
    ok(place.run(&["rm", "draft"]));
    fs::remove_dir_all(place.path("state")).unwrap();
    fs::rename(place.path("state-here"), place.path("state")).unwrap();
    let out = place.run(&["check"]);
    let said = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{said}{}", text(&out.stderr));
    assert!(said.starts_with("missing         /: "), "{said}");
    assert!(
        said.contains(": 1 file or link. It looks like this after"),
        "{said}"
    );
}

#[test]
fn directory_that_is_not_here_yet_is_named() {
    let place = Place::new();
    place.create("storage");
    ok(place.run(&["mkdir", "docs"]));
    place.put("docs/a", b"a");
    let folder = |hold: bool| {
        let (from, to) = match hold {
            true => ("storage/d", "held"),
            false => ("held", "storage/d"),
        };
        fs::rename(place.path(from), place.path(to)).unwrap();
    };
    folder(true);
    let output = place.run(&["ls"]);
    let told = text(&output.stderr);
    assert!(
        told.contains("! /: the directory itself is not here yet"),
        "{told}"
    );
    folder(false);
    ok(place.run(&["ls", "docs"]));
}
