//! The commands about members and one's own access, as a human or a script
//! runs them.

use std::{
    cell::Cell,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    rc::Rc,
    sync::atomic::{AtomicU32, Ordering},
};

use clatra_core::{
    fingerprint::{fingerprint_groups, fingerprint_link, fingerprint_words, parse_fingerprint},
    identity::Identity,
    people::Role,
};
use clatra_vfs::Storage;

mod common;

use crate::common::{Dying, files_in};

const PASSWORD: &str = "correct horse";

/// A storage folder, a state directory and a password file of their own.
struct Place {
    root: PathBuf,
}

impl Place {
    fn new() -> Place {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("clatra-access-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let place = Place { root };
        place.secret("password", PASSWORD);
        place
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    /// A file with a password or a key, closed to other users.
    fn secret(&self, name: &str, text: &str) {
        let path = self.path(name);
        fs::write(&path, format!("{}\n", text.trim())).unwrap();
        set_mode(&path, 0o600);
    }

    /// `clatra` with this storage, the first state and the first password.
    fn run(&self, args: &[&str]) -> Output {
        self.run_as("state", "password", args)
    }

    fn run_as(&self, state: &str, password: &str, args: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_clatra"));
        // A subcommand of two words comes before the flags.
        let words = match args[0] {
            "members" => 2,
            _ => 1,
        };
        let (name, rest) = args.split_at(words);
        command.args(name);
        command.arg("--storage").arg(self.path("storage"));
        command.arg("--password-file").arg(self.path(password));
        command.args(rest);
        command.arg("--state-dir").arg(self.path(state));
        command.env_remove("CLATRA_STATE_DIR");
        common::output(&mut command, b"")
    }

    /// Makes the storage and returns its recovery key, which is in the file `key`
    /// afterwards.
    fn create(&self) -> String {
        let key = ok(self.run(&["create", "--argon-memory", "64", "--recovery-key"]));
        self.secret("key", &key);
        key
    }

    fn put(&self, state: &str, password: &str, name: &str, content: &str) {
        let from = self.path("content");
        fs::write(&from, content).unwrap();
        ok(self.run_as(state, password, &["put", name, from.to_str().unwrap()]));
    }

    /// Whoever has made the storage, for what the command line cannot do yet.
    fn owner(&self) -> common::Owner {
        let key = fs::read_to_string(self.path("key")).unwrap();
        common::Owner::new(self.path("storage"), self.path("state"), PASSWORD, &key)
    }

    /// A second member, Bob, with the state `bob` and the password in the
    /// file `bob password`.
    fn add_bob(&self, role: Role) -> Identity {
        self.secret("bob password", "bob's own");
        self.owner().add(&self.path("bob"), "bob's own", role)
    }

    /// Of the person at the first device: as the owner, and that of the keys that
    /// they use every day.
    fn prints(&self) -> ([u8; 20], [u8; 20]) {
        let print = |args: &[&str]| {
            let told = ok(self.run(&[&["members", "fingerprint"], args].concat()));
            let link = told.lines().next().unwrap().split_whitespace().nth(1);
            parse_fingerprint(link.unwrap()).unwrap()
        };
        (print(&["--of-owner"]), print(&[]))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn set_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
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

#[test]
fn password_is_changed_and_the_recovery_key_still_works() {
    let place = Place::new();
    place.create();
    place.put("state", "password", "x", "kept");
    place.secret("new", "battery staple");
    let new = place.path("new");
    let out = place.run(&["password", "--new-password-file", new.to_str().unwrap()]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let said = text(&out.stderr);
    assert!(said.contains("old password is not shut out"), "{said}");

    assert_eq!(refused(place.run(&["cat", "x"])).0, 3);
    assert_eq!(ok(place.run_as("state", "new", &["cat", "x"])), "kept");
    // The recovery key, on this device and on one that is new.
    for state in ["state", "another"] {
        let out = place.run_as(state, "key", &["cat", "x", "--recovery"]);
        assert_eq!(ok(out), "kept", "{state}");
    }
    let listed = ok(place.run_as("state", "new", &["members", "list"]));
    assert!(
        listed.contains("opens with  recovery key, password\n"),
        "{listed}"
    );

    // With the recovery key alone a forgotten password is replaced.
    place.secret("third", "third password");
    let third = place.path("third");
    let args = [
        "password",
        "--recovery",
        "--new-password-file",
        third.to_str().unwrap(),
    ];
    ok(place.run_as("state", "key", &args));
    assert_eq!(refused(place.run_as("state", "new", &["ls"])).0, 3);
    assert_eq!(ok(place.run_as("state", "third", &["cat", "x"])), "kept");
}

/// If nobody can say whether somebody else has it, the password is changed and that is
/// told: one member could keep the others from changing theirs otherwise.
#[test]
fn password_of_somebody_else_is_refused() {
    let place = Place::new();
    place.create();
    place.add_bob(Role::Editor);
    let change = |to: &str| {
        let to = place.path(to);
        place.run(&["password", "--new-password-file", to.to_str().unwrap()])
    };
    let config = place.path("storage/config");
    let before = files_in(&config);
    let (code, why) = refused(change("bob password"));
    assert_eq!(code, 1, "{why}");
    assert!(
        why.contains("opens somebody in this storage already"),
        "{why}"
    );
    assert!(files_in(&config) == before);

    let warning = "could not be found out whether another member has this password too";
    place.secret("new", "battery staple");
    // One's own is nobody else's.
    let out = change("password");
    let said = text(&out.stderr);
    assert!(!said.contains(warning) && said.contains("that you have or had here already"));
    ok(out);
    let half = config.join(format!("{}.clw", "9".repeat(64)));
    fs::write(half, "half of something").unwrap();
    let out = change("new");
    let said = text(&out.stderr);
    ok(out);
    assert!(said.contains(warning), "{said}");
    assert!(!said.contains("that you have or had"), "{said}");
    assert!(
        said.contains(&format!("config/{}.clw", "9".repeat(64))),
        "{said}"
    );
    ok(place.run_as("state", "new", &["ls"]));
}

/// The folder takes nothing while the password is changed. Only this device has the new
/// one then, and nobody may take it for done.
#[cfg(unix)]
#[test]
fn password_that_did_not_reach_the_folder_is_an_error() {
    let place = Place::new();
    place.create();
    place.secret("new", "battery staple");
    let config = place.path("storage/config");
    let before = files_in(&config);
    set_mode(&config, 0o555);
    // Whoever may do anything finds nothing to test here.
    if fs::write(config.join("probe"), "").is_ok() {
        return;
    }
    let new = place.path("new");
    let (code, why) =
        refused(place.run(&["password", "--new-password-file", new.to_str().unwrap()]));
    set_mode(&config, 0o755);
    assert_eq!(code, 1, "{why}");
    let last = why.lines().last().unwrap();
    for said in [
        "the new password is not in the folder yet",
        "your other devices still want the old one",
        "The next command here stores it",
    ] {
        assert!(last.contains(said), "{why}");
    }
    assert!(!why.contains("The password is changed."), "{why}");
    assert!(files_in(&config) == before);
    // It is as the program says.
    ok(place.run_as("another", "password", &["ls"]));
    assert_eq!(refused(place.run(&["ls"])).0, 3);
    let out = place.run_as("state", "new", &["ls"]);
    assert!(text(&out.stderr).contains("The new password is in force."));
    ok(out);
    ok(place.run_as("third", "new", &["ls"]));
    assert_eq!(refused(place.run_as("third", "password", &["ls"])).0, 3);
}

/// A sync client can bring who has access before the files. Nothing is put into a
/// directory whose folder is still on its way, and the program says what is missing.
#[test]
fn nothing_is_put_into_a_directory_that_has_not_arrived() {
    let place = Place::new();
    place.create();
    ok(place.run(&["mkdir", "dir"]));
    place.put("state", "password", "x", "1");
    let tree = place.path("tree");
    fs::create_dir_all(tree.join("dir")).unwrap();
    fs::write(tree.join("dir/new"), "2").unwrap();
    let content = place.path("content");
    let (content, tree) = (content.to_str().unwrap(), tree.to_str().unwrap());
    let stored = |dir: &Path| files_in(dir).len();
    let id = data_encoding::HEXLOWER.encode(&common::storage_in(&place.path("state")));
    let (first, late) = (format!("d/{}/{}", &id[..2], &id[2..]), place.path("late"));
    let root = place.path("storage").join(&first);
    let folders = place.path("storage/d");
    // The other folder is that of `dir`.
    let is_other = |path: &PathBuf| *path != root;
    let below = |dir: &Path| fs::read_dir(dir).unwrap().map(|e| e.unwrap().path());
    let inner = below(&folders).flat_map(|dir| below(&dir).collect::<Vec<_>>());
    let inner = inner.filter(is_other).collect::<Vec<_>>();
    assert_eq!(inner.len(), 1);

    let is_said = |args: &[&str], folder: &str| {
        let before = stored(&place.path("storage"));
        let (code, why) = refused(place.run(args));
        assert!(!why.contains("os error"), "{args:?}: {why}");
        assert!(
            why.contains("not arrived yet") && why.contains(folder),
            "{args:?}: {why}"
        );
        assert_eq!(stored(&place.path("storage")), before, "{args:?}");
        code
    };
    let name = |path: &Path| {
        let path = path.strip_prefix(place.path("storage")).unwrap();
        path.to_str().unwrap().replace('\\', "/")
    };
    fs::rename(&inner[0], &late).unwrap();
    let missing = name(&inner[0]);
    for args in [
        &["put", "dir/new", content][..],
        &["mkdir", "dir/new"],
        &["mv", "x", "dir"],
        &["mv", "x", "dir/new"],
        &["import", tree, "dir"],
    ] {
        assert_eq!(is_said(args, &missing), 6, "{args:?}");
    }
    // The rest is imported.
    assert_eq!(is_said(&["import", tree], &missing), 1);
    // Nobody knows what is in it.
    assert_eq!(is_said(&["rm", "dir"], ""), 6);
    fs::rename(&late, &inner[0]).unwrap();
    fs::rename(&folders, &late).unwrap();
    for args in [
        &["put", "new", content][..],
        &["put", "dir/new", content],
        &["mkdir", "new"],
        &["import", tree],
        &["import", tree, "dir"],
    ] {
        assert_eq!(is_said(args, &first), 6, "{args:?}");
    }
    fs::rename(&late, &folders).unwrap();
    ok(place.run(&["put", "dir/new", content]));
}

/// A flaw, held here so that what the program and the README say of an old
/// password stays true: this program does not use it any more, but it opens the
/// storage in a folder in which the new one is missing.
#[test]
fn flaw_old_password_opens_the_storage_once_the_newer_file_is_taken_away() {
    let place = Place::new();
    place.create();
    let config = place.path("storage").join("config");
    let ways_of_before = files_in(&config);
    place.secret("new", "battery staple");
    let new = place.path("new");
    ok(place.run(&["password", "--new-password-file", new.to_str().unwrap()]));
    place.put("state", "new", "after", "written after the change");
    let cat = ["cat", "after"];
    let ways_of_now = files_in(&config);
    // What the old one opens stays in the folder, and this program does not use it.
    let mut before = ways_of_before.iter();
    assert!(before.all(|(file, bytes)| ways_of_now.get(file) == Some(bytes)));
    assert_eq!(refused(place.run_as("new device", "password", &cat)).0, 3);
    ok(place.run_as("new device", "new", &cat));
    for new in ways_of_now.keys() {
        if !ways_of_before.contains_key(new) {
            fs::remove_file(new).unwrap();
        }
    }
    let out = place.run_as("another", "password", &cat);
    assert_eq!(ok(out), "written after the change");
}

#[cfg(unix)]
#[test]
fn password_file_open_to_others_is_refused() {
    let place = Place::new();
    place.create();
    place.secret("new", "battery staple");
    let new = place.path("new");
    for mode in [0o644, 0o620, 0o604] {
        set_mode(&place.path("password"), mode);
        let (code, said) = refused(place.run(&["ls"]));
        assert_eq!(code, 1, "{said}");
        assert!(
            said.contains("chmod 600") && said.contains("password"),
            "{said}"
        );
    }
    set_mode(&place.path("password"), 0o600);
    ok(place.run(&["ls"]));
    // The same for the file of a new password, before anything is changed.
    set_mode(&new, 0o644);
    let (_, said) = refused(place.run(&["password", "--new-password-file", new.to_str().unwrap()]));
    assert!(said.contains("chmod 600"), "{said}");
    ok(place.run(&["ls"]));
    // Readable by nobody else, but only to read: that is closed enough.
    set_mode(&place.path("password"), 0o400);
    ok(place.run(&["ls"]));
}

#[test]
fn members_are_listed_with_their_roles_and_fingerprints() {
    let place = Place::new();
    place.create();
    let bob = common::fingerprint(&place.add_bob(Role::Viewer));
    let (owner, alice) = place.prints();
    assert_ne!(owner, alice);
    let listed = ok(place.run(&["members", "list"]));
    let shown = format!(
        "{}  owner  (you)\n  link        {}\n  every day   {}  editor\n  link        {}\n  \
         opens with  recovery key, password\n{}  viewer\n  link        {}\n  opens with  \
         password\n",
        fingerprint_groups(&owner),
        fingerprint_link(&owner),
        fingerprint_groups(&alice),
        fingerprint_link(&alice),
        fingerprint_groups(&bob),
        fingerprint_link(&bob),
    );
    assert_eq!(listed, shown);

    let own = ok(place.run(&["members", "fingerprint"]));
    for form in [
        fingerprint_link(&alice),
        fingerprint_words(&alice),
        fingerprint_groups(&alice),
    ] {
        assert!(own.contains(&form), "{own}");
    }
    let with_code = ok(place.run(&["members", "fingerprint", "--qr"]));
    assert!(
        with_code.starts_with(&own) && with_code.len() > own.len(),
        "{with_code}"
    );

    let listed = ok(place.run(&["members", "list", "--words"]));
    for print in [&owner, &alice, &bob] {
        assert!(listed.contains(&fingerprint_words(print)), "{listed}");
    }

    // Bob is shown his own fingerprint, and can have that of the owner.
    let bobs = |args: &[&str]| ok(place.run_as("bob", "bob password", args));
    let his_own = bobs(&["members", "fingerprint"]);
    assert!(his_own.contains(&fingerprint_link(&bob)), "{his_own}");
    assert!(!his_own.contains(&fingerprint_link(&alice)), "{his_own}");
    let owners = bobs(&["members", "fingerprint", "--of-owner"]);
    assert!(owners.contains(&fingerprint_link(&owner)), "{owners}");

    // Bob sees himself as "you".
    let print = |print, role| {
        format!(
            "\"fingerprint\":\"{}\",\"link\":\"{}\",\"words\":\"{}\",\"role\":\"{role}\"",
            fingerprint_groups(print),
            fingerprint_link(print),
            fingerprint_words(print)
        )
    };
    let members = format!(
        "\"members\":[{{{},\"you\":false,\"every_day\":[{{{}}}],\"opens_with\":[\"recovery \
         key\",\"password\"]}},{{{},\"you\":true,\"every_day\":[],\"opens_with\":\
         [\"password\"]}}]}}\n",
        print(&owner, "owner"),
        print(&alice, "editor"),
        print(&bob, "viewer"),
    );
    let listed = bobs(&["members", "list", "--json"]);
    assert!(listed.starts_with("{\"storage\":\""), "{listed}");
    assert!(listed.ends_with(&members), "{listed}");
}

#[test]
fn status_says_who_somebody_is_and_what_they_may_do() {
    let place = Place::new();
    place.create();
    let bob = common::fingerprint(&place.add_bob(Role::Viewer));
    let (owner, alice) = place.prints();
    let id = data_encoding::HEXLOWER.encode(&common::storage_in(&place.path("state")));
    let (owner, alice) = (fingerprint_groups(&owner), fingerprint_groups(&alice));
    let bob = fingerprint_groups(&bob);
    let status = ok(place.run(&["status"]));
    assert_eq!(
        status,
        format!("storage  {id}\nowner    {owner}\nyou      {alice}  (editor)\nmembers  2\n")
    );
    let status = ok(place.run_as("bob", "bob password", &["status"]));
    assert_eq!(
        status,
        format!(
            "storage  {id}\nowner    {owner}\nyou      {bob}  (viewer)\nmembers  2\nwriting  \
             You may read this storage, but not change it.\n"
        )
    );
    let object = |you: &str, role: &str, waits: &str, old: &str| {
        format!(
            "{{\"storage\":\"{id}\",\"owner\":\"{owner}\",\"you\":\"{you}\",\"role\":\"{role}\",\
             \"members\":2,\"waits\":{waits},\"question\":null,\"without_key\":[],\
             \"open_to_former_members\":{old}}}\n"
        )
    };
    let status = ok(place.run(&["status", "--json", "--full"]));
    let none = "{\"entries\":0,\"bytes\":0,\"unread\":0}";
    assert_eq!(status, object(&alice, "editor", "null", none));
    let status = ok(place.run_as("bob", "bob password", &["status", "--json"]));
    assert_eq!(status, object(&bob, "viewer", "\"may-not-write\"", "null"));
}

/// Commands that write, each on something that is there. The file `content` is.
fn writing(place: &Place) -> Vec<Vec<String>> {
    let tree = place.path("tree");
    fs::create_dir_all(tree.join("inner")).unwrap();
    fs::write(tree.join("inner/file"), "1").unwrap();
    let (from, tree) = (place.path("content"), tree.to_str().unwrap().to_owned());
    let commands: [&[&str]; 7] = [
        &["put", "x", from.to_str().unwrap()],
        &["mkdir", "new"],
        &["rm", "x"],
        &["mv", "x", "y"],
        &["import", &tree, ""],
        &["reencrypt"],
        &["reencrypt", "x"],
    ];
    let owned = |args: &&[&str]| args.iter().map(|arg| (*arg).to_owned()).collect();
    commands.iter().map(owned).collect()
}

/// Runs all of them, which has to change nothing. Gives what they say.
fn nothing_is_written(place: &Place, state: &str, password: &str) -> Vec<(i32, String)> {
    let before = files_in(&place.path("storage"));
    let commands = writing(place);
    let told = commands.iter().map(|args| {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let told = refused(place.run_as(state, password, &args));
        assert!(files_in(&place.path("storage")) == before, "{args:?}");
        told
    });
    told.collect()
}

#[test]
fn viewer_reads_and_changes_nothing() {
    let place = Place::new();
    place.create();
    place.put("state", "password", "x", "to be read");
    place.add_bob(Role::Viewer);
    let run = |args: &[&str]| place.run_as("bob", "bob password", args);
    assert_eq!(ok(run(&["cat", "x"])), "to be read");
    ok(run(&["ls"]));
    ok(run(&["check"]));
    for (code, why) in nothing_is_written(&place, "bob", "bob password") {
        assert_eq!(code, 1, "{why}");
        let told = "You may read this storage, but not change it.";
        assert_eq!(why.matches(told).count(), 1, "{why}");
    }
    // That is said before anything else is looked at.
    let (_, why) = refused(run(&["import", "/there/is/no/such/directory"]));
    assert!(why.contains("not change it"), "{why}");
    // The password is theirs.
    place.secret("new", "another one of bob");
    let new = place.path("new");
    ok(run(&[
        "password",
        "--new-password-file",
        new.to_str().unwrap(),
    ]));
    ok(place.run_as("bob", "new", &["ls"]));
}

#[test]
fn removed_member_is_refused() {
    let place = Place::new();
    place.create();
    place.put("state", "password", "x", "to be read");
    let bob = place.add_bob(Role::Editor);
    ok(place.run_as("bob", "bob password", &["cat", "x"]));
    let (owner, _) = place.prints();
    place.owner().remove(&bob);
    let bob = fingerprint_groups(&common::fingerprint(&bob));
    assert!(!ok(place.run(&["members", "list"])).contains(&bob));

    let told = "You are no longer a member of this storage. Nothing was opened.";
    for (n, (code, why)) in (0..).zip(nothing_is_written(&place, "bob", "bob password")) {
        assert_eq!((code, why.contains(told)), (1, true), "{why}");
        // Once, though the storage does not open.
        let is_shown = why.contains(&format!("ACCESS CHANGED by {}", fingerprint_groups(&owner)));
        assert_eq!(is_shown, n == 0, "{why}");
    }
    let (code, why) = refused(place.run_as("bob", "bob password", &["cat", "x"]));
    assert_eq!((code, why.contains(told)), (1, true), "{why}");
    // Neither on a device that is new, which can tell why only if it is told who he is.
    let args = ["ls", "--owner", &fingerprint_link(&owner), "--member", &bob];
    let (code, why) = refused(place.run_as("bob anew", "bob password", &args));
    assert_eq!((code, why.contains(told)), (1, true), "{why}");
    let (code, why) = refused(place.run_as("bob anew", "bob password", &args[..3]));
    let either = "wrong password or key, or you are no longer a member";
    assert_eq!((code, why.contains(either)), (3, true), "{why}");
}

/// The removal of somebody has not arrived, but what was written after it has.
#[test]
fn nothing_is_written_while_a_change_is_missing() {
    let place = Place::new();
    place.create();
    place.put("state", "password", "x", "before");
    place.add_bob(Role::Editor);
    let carol = place
        .owner()
        .add(&place.path("carol"), "carol's", Role::Editor);
    ok(place.run_as("bob", "bob password", &["cat", "x"]));

    let config = place.path("storage").join("config");
    let before = files_in(&config);
    place.owner().remove(&carol);
    place.put("state", "password", "after", "not for carol");
    let mut removal = files_in(&config);
    removal.retain(|file, _| !before.contains_key(file));
    assert_eq!(removal.len(), 1);
    removal
        .keys()
        .for_each(|file| fs::remove_file(file).unwrap());

    let run = |args: &[&str]| place.run_as("bob", "bob password", args);
    let listed = run(&["ls"]);
    let told = text(&listed.stderr);
    assert!(
        told.contains("written by somebody, or with a key, that is not known"),
        "{told}"
    );
    assert_eq!(ok(run(&["cat", "x"])), "before");
    let (_, alice) = place.prints();
    // Of the device that has made it the removal is there again.
    removal
        .keys()
        .for_each(|file| fs::remove_file(file).unwrap());
    let alice = format!("The device of {} knew it.", fingerprint_groups(&alice));
    for (code, why) in nothing_is_written(&place, "bob", "bob password") {
        assert_eq!(code, 6, "{why}");
        assert_eq!(why.matches("has not arrived. ").count(), 1, "{why}");
        assert!(why.contains(&alice), "{why}");
        assert!(why.contains("Missing here since 20"), "{why}");
    }
    let status = ok(run(&["status", "--json"]));
    assert!(status.contains("\"waits\":\"change-missing\""), "{status}");
    assert!(ok(run(&["status"])).contains("writing  A change to who"));

    for (file, bytes) in &removal {
        fs::write(file, bytes).unwrap();
    }
    for args in writing(&place).iter().take(2) {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        ok(run(&args));
    }
    assert_eq!(ok(run(&["cat", "after"])), "not for carol");
}

/// Somebody empties the folder with who has access. A device that has opened the
/// storage before has copies, and another one waits.
#[test]
fn known_device_puts_back_who_has_access() {
    let place = Place::new();
    place.create();
    place.put("state", "password", "x", "still here");
    let config = place.path("storage").join("config");
    let files = files_in(&config);
    let (owner, stranger) = (place.prints().0, Identity::generate());
    for is_folder_gone in [false, true] {
        let empty = || {
            fs::remove_dir_all(&config).unwrap();
            if !is_folder_gone {
                fs::create_dir(&config).unwrap();
            }
        };
        empty();
        let (code, why) = refused(place.run_as("new", "password", &["ls"]));
        assert_eq!(code, 1);
        assert!(why.contains("not complete yet"), "{why}");
        // Whose it is only the copies say, and whoever names somebody else gets nothing.
        let me = fingerprint_words(&common::fingerprint(&stranger));
        let (_, why) = refused(place.run(&["cat", "x", "--owner", &me]));
        assert!(why.contains("not to the owner given"), "{why}");
        empty();
        let out = place.run(&["cat", "x", "--owner", &fingerprint_link(&owner)]);
        let told = text(&out.stderr);
        assert_eq!(ok(out), "still here");
        assert!(
            told.contains("3 files about who has access were missing"),
            "{told}"
        );
        assert!(told.contains("has put them back"), "{told}");
        assert!(files_in(&config) == files);
        assert_eq!(text(&place.run(&["cat", "x"]).stderr), "");
        ok(place.run_as("new", "password", &["cat", "x"]));
        fs::remove_dir_all(place.path("new")).unwrap();
    }
}

/// Where this device may not write, it says so and goes on reading.
#[cfg(unix)]
#[test]
fn folder_that_may_only_be_read_is_read() {
    let place = Place::new();
    place.create();
    place.put("state", "password", "x", "still here");
    let config = place.path("storage").join("config");
    let files = files_in(&config);
    let change = files
        .keys()
        .find(|file| file.extension().is_some_and(|ext| ext == "clc"));
    let change = change.unwrap();
    fs::remove_file(change).unwrap();
    set_mode(&config, 0o555);
    // Whoever may do anything finds nothing to test here.
    if fs::write(config.join("probe"), "").is_ok() {
        return;
    }
    let out = place.run(&["cat", "x"]);
    let told = text(&out.stderr);
    assert!(told.contains("may not put them back"), "{told}");
    assert_eq!(told.lines().count(), 1, "{told}");
    assert_eq!(ok(out), "still here");
    let before = files_in(&place.path("storage"));
    for (code, why) in nothing_is_written(&place, "state", "password") {
        assert_eq!(code, 6, "{why}");
        assert!(why.contains("is not in the folder yet"), "{why}");
        // Found again when the command looks once more, and told once.
        assert_eq!(why.matches("may not put them back").count(), 1, "{why}");
    }
    assert!(files_in(&place.path("storage")) == before);
    set_mode(&config, 0o755);
    ok(place.run(&["mkdir", "new"]));
    assert!(files_in(&config) == files);
}

#[test]
fn owner_is_taken_as_link_words_or_groups() {
    let place = Place::new();
    place.create();
    let bob = common::fingerprint(&place.add_bob(Role::Editor));
    let (owner, alice) = place.prints();
    let forms = [
        fingerprint_link(&owner),
        fingerprint_words(&owner).to_uppercase(),
        fingerprint_groups(&owner),
        fingerprint_groups(&owner).replace(' ', "").to_lowercase(),
    ];
    for (n, form) in forms.iter().enumerate() {
        let state = format!("bob {n}");
        let out = place.run_as(&state, "bob password", &["ls", "--owner", form]);
        assert!(out.status.success(), "{form}: {}", text(&out.stderr));
        // Afterwards the device knows the storage.
        ok(place.run_as(&state, "bob password", &["ls"]));
    }
    // Not his own, not that of somebody else, and not what is no fingerprint.
    for (wrong, why) in [
        (fingerprint_words(&bob), "no storage here belongs to"),
        (fingerprint_words(&alice), "no storage here belongs to"),
        ("clatra:fp1:ABC".to_owned(), "not a fingerprint"),
        (
            fingerprint_words(&owner).replacen(' ', " zoo ", 1),
            "not a fingerprint",
        ),
    ] {
        for state in ["bob wrong", "bob"] {
            let out = place.run_as(state, "bob password", &["ls", "--owner", &wrong]);
            let (_, said) = refused(out);
            assert!(said.contains(why), "{wrong}: {said}");
        }
    }
    assert!(!place.path("bob wrong").join("folders").exists());
}

/// Who invited somebody has told them whose storage it is.
#[test]
fn first_opening_says_whose_storage_it_is_and_who_opens_it() {
    let place = Place::new();
    place.create();
    let bob = common::fingerprint(&place.add_bob(Role::Viewer));
    let (owner, _) = place.prints();
    let out = place.run_as("bob anew", "bob password", &["ls"]);
    let told = text(&out.stderr);
    ok(out);
    let owner = fingerprint_groups(&owner);
    assert!(
        told.contains(&format!("This storage belongs to {owner}.")),
        "{told}"
    );
    let bob = fingerprint_groups(&bob);
    assert!(told.contains(&format!("You are {bob} (viewer).")), "{told}");
    let out = place.run_as("bob anew", "bob password", &["ls"]);
    assert_eq!(text(&out.stderr), "");
}

/// Somebody can give their own identity a password that others share, and hold back
/// the files of these. So a device that is new does not take the only one it finds.
#[test]
fn only_one_whom_a_password_opens_is_not_taken_while_others_are_missing() {
    let place = Place::new();
    place.create();
    let config = place.path("storage").join("config");
    let bob = common::fingerprint(&place.add_bob(Role::Editor));
    let before = files_in(&config);
    // The same password.
    let carol = place
        .owner()
        .add(&place.path("carol"), "bob's own", Role::Viewer);
    let carol = common::fingerprint(&carol);
    let (bob, carol) = (fingerprint_groups(&bob), fingerprint_groups(&carol));
    let run = |state: &str, args: &[&str]| place.run_as(state, "bob password", args);

    let (code, why) = refused(run("new", &["ls"]));
    assert_eq!(code, 1, "{why}");
    let both = format!("This opens {bob} (editor) and {carol} (viewer).");
    assert!(why.contains(&both) && why.contains("--member"), "{why}");
    for (state, member) in [("new bob", &bob), ("new carol", &carol)] {
        ok(run(state, &["ls", "--member", member]));
        // The device remembers it.
        let told = ok(run(state, &["status"]));
        assert!(told.contains(&format!("you      {member}")), "{told}");
    }

    let mut ways = files_in(&config);
    ways.retain(|file, _| {
        !before.contains_key(file) && file.extension().is_some_and(|ext| ext == "clw")
    });
    assert_eq!(ways.len(), 1);
    let one = format!("This opens {bob} (editor). Files of other members have not arrived");
    #[cfg(unix)]
    for file in ways.keys() {
        set_mode(file, 0);
        let (code, why) = refused(run("later", &["ls"]));
        assert_eq!((code, why.contains(&one)), (1, true), "{why}");
        set_mode(file, 0o600);
    }
    ways.keys().for_each(|file| fs::remove_file(file).unwrap());
    let (code, why) = refused(run("later", &["ls"]));
    assert_eq!(code, 1, "{why}");
    assert!(why.contains(&one) && why.contains("--member"), "{why}");
    ok(run("later", &["ls", "--member", &bob]));
    ok(run("later", &["ls"]));
    // The recovery key opens only one person.
    ok(place.run_as("owner anew", "key", &["ls", "--recovery"]));
}

/// An Admin who shares a password with somebody removes them. Whoever types it on a
/// new device is not made the Admin unasked.
#[test]
fn password_of_somebody_who_was_removed_opens_nobody_else_unasked() {
    let place = Place::new();
    place.create();
    let bob = place.add_bob(Role::Editor);
    let owner = place.owner();
    let state = place.path("dan");
    let dan = owner.add(&state, "bob's own", Role::Admin);
    let mut storage = common::open(
        &place.path("storage"),
        &state,
        &common::storage_in(&state),
        "bob's own",
    );
    let bobs = vec![common::entry(&bob, Role::Nobody)];
    common::change(&mut storage, clatra_vfs::By::Me, bobs);
    drop(storage);

    let run = |args: &[&str]| place.run_as("new", "bob password", args);
    let dan = fingerprint_groups(&common::fingerprint(&dan));
    let (code, why) = refused(run(&["ls"]));
    assert_eq!(code, 1, "{why}");
    let told = format!(
        "This opens {dan} (admin). Somebody was removed here, and it can have been their key. If \
         that is you, you are no longer a member. Say who you are with --member FINGERPRINT. \
         Nothing was opened"
    );
    assert!(why.contains(&told), "{why}");
    let bob = fingerprint_groups(&common::fingerprint(&bob));
    let (code, why) = refused(run(&["ls", "--member", &bob]));
    assert!(code == 1 && why.contains("no longer a member"), "{why}");
    ok(run(&["ls", "--member", &dan]));
    // The device remembers it, and asks no more.
    ok(run(&["ls"]));
}

#[test]
fn storage_that_is_meant_can_be_named() {
    let (place, other) = (Place::new(), Place::new());
    place.create();
    other.secret("password", "of the other one");
    other.create();
    let id_of = |place: &Place| {
        let status = ok(place.run(&["status"]));
        status
            .lines()
            .next()
            .unwrap()
            .rsplit(' ')
            .next()
            .unwrap()
            .to_owned()
    };
    let (id, strange) = (id_of(&place), id_of(&other));
    // Somebody who can write to the folder puts another storage there.
    for file in fs::read_dir(other.path("storage").join("config")).unwrap() {
        let file = file.unwrap();
        let to = place.path("storage").join("config").join(file.file_name());
        fs::copy(file.path(), to).unwrap();
    }
    ok(place.run(&["ls", "--storage-id", &id]));
    // The other one does not open with this password, and that is no question.
    let out = place.run_as("without options", "password", &["ls"]);
    let told = text(&out.stderr);
    ok(out);
    let closed = format!("There is more here that does not open:\n  storage {strange}: wrong");
    assert!(told.contains(&closed), "{told}");
    ok(place.run_as("new device", "password", &["ls", "--storage-id", &id]));
    let (_, said) = refused(place.run(&["ls", "--storage-id", &"ab".repeat(16)]));
    assert!(said.contains(&id) && said.contains(&strange), "{said}");
    let (_, said) = refused(place.run(&["ls", "--storage-id", "abc"]));
    assert!(said.contains("32 hexadecimal digits"), "{said}");
    // The other one does not open with this password in any case.
    let out = place.run_as(
        "third device",
        "password",
        &["ls", "--storage-id", &strange],
    );
    assert_eq!(refused(out).0, 3);
}

#[cfg(unix)]
#[test]
fn password_pipe_open_to_others_is_refused() {
    let place = Place::new();
    place.create();
    let fifo = place.path("fifo");
    let made = Command::new("mkfifo")
        .args(["-m", "666"])
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(made.success());
    // Nobody writes to it: the program must not wait for somebody to.
    let (_, said) = refused(place.run_as("state", "fifo", &["status"]));
    assert!(
        said.contains("not a regular file") && said.contains("--password-fd"),
        "{said}"
    );
}

/// Whoever can write to the folder and knows the password can put a storage of
/// their own there, and read what is stored in it by mistake.
#[test]
fn second_storage_with_the_same_password_is_asked_about() {
    let (place, other) = (Place::new(), Place::new());
    place.create();
    other.create();
    let (owner, stranger) = (place.prints().0, other.prints().0);
    let id =
        |place: &Place| data_encoding::HEXLOWER.encode(&common::storage_in(&place.path("state")));
    let (id, strange) = (id(&place), id(&other));
    place.put("state", "password", "x", "mine");
    for file in fs::read_dir(other.path("storage").join("config")).unwrap() {
        let file = file.unwrap();
        let to = place.path("storage").join("config").join(file.file_name());
        fs::copy(file.path(), to).unwrap();
    }
    let run = |state: &str, args: &[&str]| place.run_as(state, "password", args);
    let (code, why) = refused(run("new device", &["cat", "x"]));
    assert_eq!(code, 1);
    for print in [&owner, &stranger] {
        assert!(why.contains(&fingerprint_groups(print)), "{why}");
    }
    assert!(
        why.contains("--owner") && why.contains("Nothing was opened"),
        "{why}"
    );
    assert!(!place.path("new device").join("folders").exists());

    let given = fingerprint_words(&owner);
    assert_eq!(
        ok(run("new device", &["cat", "x", "--owner", &given])),
        "mine"
    );
    assert_eq!(ok(run("new device", &["cat", "x"])), "mine");
    let args = ["cat", "x", "--storage-id", &id];
    assert_eq!(ok(run("another device", &args)), "mine");
    // The device that knows the storage needs neither.
    assert_eq!(ok(place.run(&["cat", "x"])), "mine");
    let args = ["status", "--owner", &fingerprint_link(&stranger)];
    let status = ok(run("third device", &args));
    assert!(status.contains(&strange), "{status}");
    // It does not become the storage of this folder on a device that knows it.
    let (_, why) = refused(place.run(&args));
    assert!(why.contains("is not the one you mean"), "{why}");
}

/// This device knows the storage of somebody else from a folder of its own. Beside one
/// that it does not know yet, that is no more the one that is meant than on a device
/// that knows neither.
#[test]
fn storage_known_from_another_folder_is_asked_about_beside_another_one() {
    let (place, other) = (Place::new(), Place::new());
    place.create();
    other.create();
    place.put("state", "password", "x", "mine");
    let (owner, stranger) = (place.prints().0, other.prints().0);
    other.put("state", "password", "y", "theirs");
    let device = place.path("device");
    ok(other.run_as(device.to_str().unwrap(), "password", &["ls"]));
    for (file, bytes) in files_in(&other.path("storage")) {
        let to = file.strip_prefix(other.path("storage")).unwrap();
        let to = place.path("storage").join(to);
        fs::create_dir_all(to.parent().unwrap()).unwrap();
        fs::write(to, bytes).unwrap();
    }

    let before = files_in(&place.path("storage"));
    let run = |args: &[&str]| place.run_as("device", "password", args);
    let secret = place.path("content");
    let put = ["put", "secret", secret.to_str().unwrap()];
    for _ in 0..2 {
        let (code, why) = refused(run(&put));
        assert_eq!(code, 1, "{why}");
        for print in [&owner, &stranger] {
            assert!(why.contains(&fingerprint_groups(print)), "{why}");
        }
        assert!(
            why.contains("--owner") && why.contains("Nothing was opened"),
            "{why}"
        );
    }
    assert!(files_in(&place.path("storage")) == before);
    let mine = ["cat", "x", "--owner", &fingerprint_link(&owner)];
    assert_eq!(ok(run(&mine)), "mine");
    // The device remembers it.
    assert_eq!(ok(run(&["cat", "x"])), "mine");
}

/// Of the storage that is meant only the ways to sign in have arrived, and somebody has
/// put a whole one of their own beside it. That one is not taken unasked, and if it does
/// not open either, the person is told that something is still on its way.
#[test]
fn storage_that_is_still_arriving_is_told_beside_one_that_is_here() {
    for (password, is_shared) in [(PASSWORD, true), ("of the other one", false)] {
        let (place, other) = (Place::new(), Place::new());
        place.create();
        other.secret("password", password);
        other.create();
        let stranger = other.prints().0;
        let id = data_encoding::HEXLOWER.encode(&common::storage_in(&place.path("state")));
        let config = place.path("storage/config");
        let mut mine = files_in(&config);
        mine.retain(|file, _| file.extension().is_some_and(|ext| ext == "clc"));
        assert_eq!(mine.len(), 1);
        mine.keys().for_each(|file| fs::remove_file(file).unwrap());
        for (file, bytes) in files_in(&other.path("storage/config")) {
            fs::write(config.join(file.file_name().unwrap()), bytes).unwrap();
        }

        let run = |state: &str, args: &[&str]| place.run_as(state, "password", args);
        let (code, why) = refused(run("new", &["ls"]));
        assert_eq!(code, if is_shared { 1 } else { 3 }, "{why}");
        let told = format!("storage {id}: nothing opens: the password or key is wrong, or a part");
        assert!(why.contains(&told), "{why}");
        assert_eq!(why.contains("--member"), is_shared, "{why}");
        assert!(!place.path("new").join("folders").exists());
        let (_, why) = refused(run("new", &["ls", "--storage-id", &id]));
        assert!(why.contains("not complete yet"), "{why}");
        // Whoever says whose storage is meant is not asked about another one.
        let named = run("new", &["ls", "--owner", &fingerprint_link(&stranger)]);
        assert_eq!(named.status.success(), is_shared);
    }
}

/// Whoever can write to the folder can leave the beginnings of changes of as many other
/// storages as they like.
fn plant_beginnings(place: &Place, which: std::ops::RangeInclusive<u8>) {
    let config = place.path("storage/config");
    let is_whole = |(file, bytes): &(PathBuf, Vec<u8>)| {
        file.extension().is_some_and(|ext| ext == "clc") && bytes.len() > 200
    };
    let change = files_in(&config).into_iter().find(is_whole);
    let start = &change.unwrap().1[..200];
    let id = common::storage_in(&place.path("state"));
    let at = start.windows(16).position(|bytes| bytes == id).unwrap();
    for planted in which {
        let mut start = start.to_vec();
        start[at..at + 16].fill(planted);
        fs::write(config.join(format!("{planted:064x}.clc")), start).unwrap();
    }
}

/// None of them belongs to the owner given.
#[test]
fn owner_given_is_enough_whatever_else_is_in_the_folder() {
    let place = Place::new();
    place.create();
    place.put("state", "password", "x", "mine");
    let owner = fingerprint_link(&place.prints().0);
    for (state, planted) in [("one", 1..=1), ("many", 2..=17)] {
        plant_beginnings(&place, planted);
        let out = place.run_as(state, "password", &["cat", "x", "--owner", &owner]);
        assert_eq!(ok(out), "mine", "{state}");
    }
}

/// What this device knows comes first, and the others are not listed without end.
#[test]
fn storages_to_choose_from_are_listed_as_far_as_that_helps() {
    let place = Place::new();
    place.create();
    let owner = place.prints().0;
    // One comes before it by its id, and the others after it.
    plant_beginnings(&place, 0..=0);
    plant_beginnings(&place, 240..=254);
    // As if the folder had another name now.
    fs::remove_dir_all(place.path("state/folders")).unwrap();
    let id = data_encoding::HEXLOWER.encode(&common::storage_in(&place.path("state")));
    let (_, why) = refused(place.run(&["ls"]));
    let listed: Vec<&str> = why
        .lines()
        .filter(|line| line.starts_with("  storage "))
        .collect();
    let mine = format!("  storage {id} of {}", fingerprint_groups(&owner));
    assert_eq!((listed[0], listed.len()), (mine.as_str(), 10), "{why}");
    assert!(why.contains("There are 7 more; --storage-id"), "{why}");
    let (_, why) = refused(place.run(&["ls", "--storage-id", &"77".repeat(16)]));
    assert!(why.contains("is not in this folder; here are "), "{why}");
    assert!(why.trim_end().ends_with(", 14 more"), "{why}");
    ok(place.run(&["ls", "--storage-id", &id]));
}

/// A shared password opens two members, and it can have been that of a third one, who
/// was removed or whose files have not arrived. Whoever is asked who they are has to
/// know that they can be neither of the two.
#[test]
fn whoever_chooses_between_two_is_told_that_they_can_be_somebody_else() {
    let place = Place::new();
    place.create();
    place.add_bob(Role::Editor);
    let owner = place.owner();
    let add = |state: &str| owner.add(&place.path(state), "bob's own", Role::Editor);
    add("dan");
    let config = place.path("storage/config");
    let before = files_in(&config);
    let carol = add("carol");
    let hers = files_in(&config).into_iter().filter(|(file, _)| {
        !before.contains_key(file) && file.extension().is_some_and(|ext| ext == "clw")
    });
    let hers: Vec<_> = hers.collect();
    assert_eq!(hers.len(), 1);
    let ls = || refused(place.run_as("new", "bob password", &["ls"])).1;
    let late = "Files of other members have not arrived yet, and it may open yours too.";
    let removed = "Somebody was removed here, and it can have been their key.";
    let why = ls();
    assert!(!why.contains(late) && !why.contains(removed), "{why}");
    fs::remove_file(&hers[0].0).unwrap();
    let why = ls();
    assert!(why.contains(late) && why.contains("--member"), "{why}");
    fs::write(&hers[0].0, &hers[0].1).unwrap();
    owner.remove(&carol);
    let why = ls();
    assert!(why.contains(removed) && why.contains("--member"), "{why}");
}

/// A device that is stopped while it opens a storage for the first time has not seen
/// anything before. So what was changed until then is no news, and the folder is no
/// other one than before.
#[test]
fn interrupted_first_opening_makes_no_news_of_what_is_old() {
    let place = Place::new();
    place.create();
    place.add_bob(Role::Viewer);
    let mut stopped = 0;
    for step in (1..).step_by(3) {
        let state = format!("new {step}");
        fs::create_dir_all(place.path(&state)).unwrap();
        let left = Rc::new(Cell::new(usize::MAX));
        let on = |dir: &str| Dying::new(&place.path(dir), &left);
        let key = common::password_key(PASSWORD);
        let offers = Storage::<Dying, Dying>::offers(on("storage"), &key, None, None).unwrap();
        left.set(step);
        let opened = Storage::accept_offer(on("storage"), on(&state), &offers.open[0]);
        let is_done = opened.map(drop).is_ok();
        // And also after that, when it remembers which storage is in the folder.
        let id = data_encoding::HEXLOWER.encode(&common::storage_in(&place.path("state")));
        fs::create_dir_all(place.path(&state).join("folders")).unwrap();
        fs::write(place.path(&state).join("folders/ab.tmp"), format!("{id}\n")).unwrap();
        let out = place.run_as(&state, "password", &["ls"]);
        let told = text(&out.stderr);
        ok(out);
        assert!(!told.contains("ACCESS CHANGED"), "{step}: {told}");
        assert!(!told.contains("another folder"), "{step}: {told}");
        if is_done {
            break;
        }
        assert!(told.contains("You are "), "{step}: {told}");
        stopped += 1;
    }
    assert!(stopped > 2);
    // From then on it is, also in a folder that the device does not remember.
    fs::remove_dir_all(place.path("new 1/folders")).unwrap();
    place
        .owner()
        .add(&place.path("carol"), "carol's", Role::Editor);
    let out = place.run_as("new 1", "password", &["ls"]);
    assert!(text(&out.stderr).contains("ACCESS CHANGED"));
}
