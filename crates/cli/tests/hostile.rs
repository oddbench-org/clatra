//! What somebody with write access to the folder, or a careless script, can do.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU32, Ordering},
};

use waiting::let_a_month_pass;

mod waiting;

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
        // These have commands of their own.
        let names = if ["kept", "alarm"].contains(&args[0]) {
            2
        } else {
            1
        };
        let (names, rest) = args.split_at(names);
        command.args(names);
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
    let (name, key) = (
        ".clatra-part-0011223344556677",
        clatra_vfs::Key::Password {
            password: "correct horse",
            keyfile: None,
            max_memory_kib: 1 << 20,
            max_attempts: clatra_vfs::USUAL_ATTEMPTS,
        },
    );
    let states = fs::read_dir(place.path("state")).unwrap();
    let ids = states.map(|e| e.unwrap().file_name().into_string().unwrap());
    let id: Vec<String> = ids.filter(|name| name.len() == 32).collect();
    let id = data_encoding::HEXLOWER.decode(id[0].as_bytes()).unwrap();
    let disk = clatra_storage::disk::RealDisk::new(place.path("storage"));
    let local = clatra_storage::disk::RealDisk::new(place.path("state"));
    let mut storage =
        clatra_vfs::Storage::open(disk, local, &id.try_into().unwrap(), &key).unwrap();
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
    let found = place.run(&["check"]);
    assert_eq!(found.status.code(), Some(1));
    let lines = text(&found.stdout);
    assert!(
        lines.contains("foreign         notes (conflicted copy).txt"),
        "{lines}"
    );
    assert!(lines.contains("orphan-blocks   b/ab/"), "{lines}");
    // Looking deletes nothing.
    assert!(copy.exists());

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
    assert_eq!(found.status.code(), Some(1));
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
    let offered = "\"certain\":true,\"note\":false,\"days_left\":null,\"repair\":\"consent\"}";
    assert_eq!(json.matches(offered).count(), 2, "{json}");
    // The blocks may only have come before their header.
    let waiting = "\"certain\":true,\"note\":false,\"days_left\":30,\"repair\":\"none\"}";
    assert_eq!(json.matches(waiting).count(), 1, "{json}");
}

#[test]
fn repair_without_consent_deletes_nothing() {
    let place = Place::new();
    place.create("storage");
    place.put("x", b"1");
    let (copy, blocks) = litter(&place);
    let said = text(&place.run(&["repair"]).stdout);
    assert!(said.contains("left      orphan-blocks"), "{said}");
    let_a_month_pass(&place.path("state"));
    let out = place.run(&["repair"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    let said = text(&out.stdout);
    assert_eq!(said.matches("skipped ").count(), 2, "{said}");
    assert!(said.contains("The file may still be arriving"), "{said}");
    assert!(
        said.contains("--yes foreign") && said.contains("--yes orphan-blocks"),
        "{said}"
    );
    assert!(copy.exists() && blocks.exists());
    // No word agrees to everything.
    let out = place.run(&["repair", "--yes", "all"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("no kind of finding"));
    assert!(copy.exists() && blocks.exists());
}

#[test]
fn repair_deletes_only_the_kinds_agreed_to() {
    let place = Place::new();
    place.create("storage");
    place.put("x", b"1");
    let (copy, blocks) = litter(&place);
    // What is waited for is left, and the exit code says that it is there.
    let out = place.run(&["repair", "--yes", "foreign"]);
    assert_eq!(out.status.code(), Some(1));
    let said = text(&out.stdout);
    assert!(said.contains("repaired  foreign"), "{said}");
    assert!(!copy.exists() && blocks.exists());
    litter(&place);
    place.run(&["repair", "--yes", "orphan-blocks,foreign"]);
    assert!(!copy.exists() && blocks.exists());
    let_a_month_pass(&place.path("state"));
    ok(place.run(&["repair", "--yes", "orphan-blocks"]));
    assert!(!copy.exists() && !blocks.exists());
    assert_eq!(ok(place.run(&["check"])), "");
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
fn foreign_in_a_leftover_folder_needs_its_own_consent() {
    let place = Place::new();
    place.create("storage");
    let folder = place.path(&format!("storage/d/ab/{}", "cd".repeat(15)));
    fs::create_dir_all(&folder).unwrap();
    let copy = folder.join("thesis (conflicted copy).clh");
    fs::write(&copy, "x").unwrap();
    place.run(&["check"]);
    let_a_month_pass(&place.path("state"));
    let out = place.run(&["repair", "--yes", "leftover-folder"]);
    assert!(copy.exists());
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("agreed to"),
        "{}",
        text(&out.stderr)
    );
    place.run(&["repair", "--yes", "leftover-folder,foreign"]);
    assert!(!folder.exists());
}

#[test]
fn sync_client_files_are_not_litter() {
    let place = Place::new();
    place.create("storage");
    fs::create_dir(place.path("storage/.stfolder")).unwrap();
    fs::write(place.path("storage/.DS_Store"), "x").unwrap();
    let out = place.run(&["check"]);
    place.run(&["repair", "--yes", "foreign"]);
    assert!(place.path("storage/.stfolder").exists());
    assert_eq!(out.status.code(), Some(0));
}

/// The blocks of a new file come to another device before its header. Nothing
/// is deleted there whatever is agreed to, or it would be gone everywhere.
#[test]
fn file_whose_content_comes_first_is_kept() {
    let place = Place::new();
    place.create("storage");
    place.put("known", b"1");
    let mut before = Vec::new();
    files_in(&place.path("storage"), &mut before);
    place.put("thesis", b"years of work");
    let mut after = Vec::new();
    files_in(&place.path("storage"), &mut after);
    let is_header = |path: &PathBuf| path.extension().is_some_and(|ext| ext == "clh");
    let mut new = after.into_iter().filter(|path| !before.contains(path));
    let header = new.find(is_header).unwrap();
    let kept = place.path("header");
    fs::rename(&header, &kept).unwrap();

    // A device that has never seen the file.
    fs::remove_dir_all(place.path("state")).unwrap();
    ok(place.run(&["ls"]));
    let out = place.run(&["check"]);
    let said = text(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{said}{}", text(&out.stderr));
    assert!(said.starts_with("orphan-blocks "), "{said}");
    assert!(said.contains("offered for deletion in 30 days"), "{said}");
    place.run(&["repair", "--yes", "orphan-blocks"]);
    fs::rename(&kept, &header).unwrap();
    assert_eq!(ok(place.run(&["cat", "thesis"])), "years of work");
    assert_eq!(ok(place.run(&["check"])), "");

    // This one knows the file now. It says so, and never asks.
    fs::rename(&header, &kept).unwrap();
    let out = place.run(&["repair", "--yes", "orphan-blocks,header-missing"]);
    let said = text(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.starts_with("left      header-missing "), "{said}");
    fs::rename(&kept, &header).unwrap();
    assert_eq!(ok(place.run(&["cat", "thesis"])), "years of work");
}

/// What a sync client leaves after a file was changed on two devices: the
/// other version is there in two halves, and `foreign` does not take them.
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
    let out = place.run(&["repair", "--yes", "foreign,conflict-copy,tmp"]);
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

/// Deleted on another device: no error, and no question.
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

/// The header was on its way for longer than a month: what was agreed to
/// meanwhile is not lost.
#[test]
fn what_was_deleted_can_be_put_back() {
    let place = Place::new();
    place.create("storage");
    copy_tree(&place.path("state"), &place.path("state-other"));
    place.put("thesis", b"years of work");
    fs::remove_dir_all(place.path("state")).unwrap();
    fs::rename(place.path("state-other"), place.path("state")).unwrap();
    let mut files = Vec::new();
    files_in(&place.path("storage"), &mut files);
    let is = |ext: &str| {
        let mut found = files.iter().filter(|f| f.extension().unwrap() == ext);
        found.next().unwrap().clone()
    };
    let (header, blocks) = (is("clh"), is("clb"));
    let late = place.path("header");
    fs::rename(&header, &late).unwrap();
    place.run(&["check"]);
    let_a_month_pass(&place.path("state"));
    let said = ok(place.run(&["repair", "--yes", "orphan-blocks"]));
    assert!(!blocks.exists());
    let (_, id) = said
        .lines()
        .next()
        .unwrap()
        .rsplit_once("; kept as ")
        .unwrap();
    assert!(
        said.contains("Kept on this device: 1 file, 1 KiB, in "),
        "{said}"
    );
    assert_eq!(ok(place.run(&["check"])), "");

    fs::rename(&late, &header).unwrap();
    let out = place.run(&["check"]);
    assert_eq!(out.status.code(), Some(1));
    let told = text(&out.stdout);
    assert!(told.starts_with("blocks-missing "), "{told}");
    assert!(told.contains(&format!("kept here as {id}")), "{told}");

    let list = ok(place.run(&["kept", "list"]));
    assert!(list.starts_with(id), "{list}");
    let name = blocks.file_name().unwrap().to_str().unwrap();
    assert!(list.trim_end().ends_with(name), "{list}");
    // Nothing is overwritten.
    fs::write(&blocks, "something else").unwrap();
    let refused = place.run(&["kept", "restore", id]);
    assert_eq!(refused.status.code(), Some(1));
    assert_eq!(fs::read(&blocks).unwrap(), b"something else");
    fs::remove_file(&blocks).unwrap();
    ok(place.run(&["kept", "restore", id]));
    assert_eq!(ok(place.run(&["cat", "thesis"])), "years of work");
    assert_eq!(ok(place.run(&["check", "--data"])), "");

    // Emptied only by a human, or with their word.
    let refused = place.run(&["kept", "empty"]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(text(&refused.stderr).contains("1 file, 1 KiB"));
    assert!(ok(place.run(&["kept", "list"])).starts_with(id));
    let unknown = place.run(&["kept", "empty", "00000000", "--yes"]);
    assert_eq!(unknown.status.code(), Some(5));
    ok(place.run(&["kept", "empty", "--yes"]));
    assert_eq!(ok(place.run(&["kept", "list"])), "");
    assert_eq!(place.run(&["kept", "restore", id]).status.code(), Some(5));
}

/// The version of another device was deleted because of an alarm, and then
/// that of this device came back: the content of both goes by one name. What
/// was deleted can still be read, and half of it is not called whole.
#[test]
fn rejected_version_can_be_put_back_with_its_content() {
    let place = Place::new();
    place.create("storage");
    place.put("report", b"draft");
    copy_tree(&place.path("storage"), &place.path("base"));
    copy_tree(&place.path("state"), &place.path("state-other"));
    place.put("report", b"version of B");
    let swap = |a: &str, b: &str| {
        fs::rename(place.path(a), place.path("swap")).unwrap();
        fs::rename(place.path(b), place.path(a)).unwrap();
        fs::rename(place.path("swap"), place.path(b)).unwrap();
    };
    swap("storage", "base");
    swap("state", "state-other");
    place.put("report", b"version of A");
    // B wins; A does not want that.
    let ours = "base";
    swap("storage", ours);
    let out = place.run(&["repair", "--yes", "alarm"]);
    let said = ok(out);
    let line = said.lines().find(|line| line.contains("kept as ")).unwrap();
    let ids = line.rsplit_once("; kept as ").unwrap().1;
    let (blocks, header) = ids.split_once(" and ").unwrap();
    // A device that was off brings the version of A.
    swap("storage", ours);
    assert_eq!(ok(place.run(&["cat", "report"])), "version of A");
    assert_eq!(ok(place.run(&["check", "--data"])), "");

    ok(place.run(&["mv", "report", "report of A"]));
    let half = place.run(&["kept", "restore", header]);
    assert_eq!(half.status.code(), Some(1), "{}", text(&half.stdout));
    let why = text(&half.stderr);
    assert!(why.contains("its content is not here"), "{why}");
    assert!(why.contains(&format!("kept here as {blocks}")), "{why}");
    let refused = place.run(&["kept", "restore", blocks]);
    assert_eq!(refused.status.code(), Some(1));
    let refused = text(&refused.stderr);
    assert!(refused.contains("something else is there"), "{refused}");

    ok(place.run(&["rm", "report of A"]));
    ok(place.run(&["kept", "restore", blocks, header]));
    let shown = place.run(&["alarm", "cat", "report"]);
    assert_eq!(
        text(&shown.stdout),
        "version of B",
        "{}",
        text(&shown.stderr)
    );
}

/// Also what never reached the storage is not deleted for good.
#[test]
fn change_that_could_not_be_made_can_be_put_back() {
    let place = Place::new();
    place.create("storage");
    let state = fs::read_dir(place.path("state")).unwrap();
    let state = state.map(|entry| entry.unwrap().path());
    let journal = state.map(|path| path.join("journal")).find(|j| j.exists());
    let change = journal.unwrap().join("0011223344556677.lost");
    fs::write(&change, "a change").unwrap();
    let said = ok(place.run(&["repair", "--yes", "kept"]));
    assert!(!change.exists());
    let first = said.lines().next().unwrap();
    let id = first.rsplit_once("; kept as ").unwrap().1;
    assert_eq!(ok(place.run(&["check"])), "");
    let list = ok(place.run(&["kept", "list"]));
    assert!(list.contains(".lost (on this device"), "{list}");
    ok(place.run(&["kept", "restore", id]));
    assert_eq!(fs::read(&change).unwrap(), b"a change");
    assert!(text(&place.run(&["check"]).stdout).starts_with("kept "));
}
