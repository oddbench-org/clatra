//! The commands about members and one's own access, as a human or a script
//! runs them.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU32, Ordering},
};

use clatra_core::{
    fingerprint::{fingerprint_bytes, fingerprint_groups, fingerprint_link, fingerprint_words},
    slots::{Argon2Params, Identity, seal_password_slot},
};
use clatra_storage::disk::RealDisk;
use clatra_vfs::{Key, Storage, USUAL_ATTEMPTS};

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
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(b"").unwrap();
        child.wait_with_output().unwrap()
    }

    /// Makes the storage and returns its recovery key.
    fn create(&self) -> String {
        ok(self.run(&["create", "--argon-memory", "64", "--recovery-key"]))
    }

    fn put(&self, state: &str, password: &str, name: &str, content: &str) {
        let from = self.path("content");
        fs::write(&from, content).unwrap();
        ok(self.run_as(state, password, &["put", name, from.to_str().unwrap()]));
    }

    /// The storage as the program itself opens it, for what the command
    /// line cannot do yet.
    fn open(&self, state: &str, password: &str) -> Storage<RealDisk, RealDisk> {
        let storage = RealDisk::new(self.path("storage"));
        let id = fs::read_dir(self.path(state)).unwrap();
        let id = id.map(|e| e.unwrap().file_name().into_string().unwrap());
        let id: Vec<String> = id.filter(|name| name.len() == 32).collect();
        let id = data_encoding::HEXLOWER.decode(id[0].as_bytes()).unwrap();
        let key = Key::Password {
            password,
            keyfile: None,
            max_memory_kib: 1 << 20,
            max_attempts: USUAL_ATTEMPTS,
        };
        let local = RealDisk::new(self.path(state));
        Storage::open(storage, local, &id.try_into().unwrap(), &key).unwrap()
    }

    /// A second member, Bob, with the state `bob` and the password in the
    /// file `bob password`. Returns the fingerprints of the first member
    /// and of Bob.
    fn add_bob(&self) -> ([u8; 20], [u8; 20]) {
        let bob = Identity::generate();
        let print = fingerprint_bytes(&bob.kem.public_key(), &bob.signing.verifying_key());
        let disk = || RealDisk::new(self.path("storage"));
        let mut alice = self.open("state", PASSWORD);
        alice
            .add_member(bob.signing.verifying_key(), bob.kem.public_key())
            .unwrap();
        let me = alice.own_id();
        let me = alice
            .config()
            .members
            .iter()
            .find(|m| m.id() == me)
            .unwrap();
        let first = fingerprint_bytes(&me.kem_public, &me.verifying_key);
        drop(alice);

        fs::create_dir_all(self.path("bob")).unwrap();
        let mut offers =
            Storage::<_, RealDisk>::offers(disk(), &Key::Identity(&bob), None).unwrap();
        let local = RealDisk::new(self.path("bob"));
        let mut joined = Storage::accept_offer(disk(), local, offers.remove(0)).unwrap();
        let params = Argon2Params {
            m_kib: Argon2Params::MIN_M_KIB,
            t: Argon2Params::MIN_T,
            p: 1,
            salt: [7; 16],
        };
        let slots = |me: &_| Ok(vec![seal_password_slot("bob's own", None, params, me)?]);
        joined.replace_slots(slots).unwrap();
        self.secret("bob password", "bob's own");
        (first, print)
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
    let key = place.create();
    place.put("state", "password", "x", "kept");
    place.secret("new", "battery staple");
    place.secret("key", &key);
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
        listed.contains("opens with  recovery key, password"),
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

/// A flaw, held here so that what the program and the README say of an old
/// password stays true: the earlier versions of the configuration stay in the
/// folder, and the old password gives the identity from them.
#[test]
fn flaw_old_password_still_opens_the_storage_on_a_new_device() {
    let place = Place::new();
    place.create();
    place.secret("new", "battery staple");
    let new = place.path("new");
    ok(place.run(&["password", "--new-password-file", new.to_str().unwrap()]));
    place.put("state", "new", "after", "written after the change");
    let out = place.run_as("never opened it", "password", &["cat", "after"]);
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
fn members_are_listed_with_their_fingerprints() {
    let place = Place::new();
    place.create();
    let (alice, bob) = place.add_bob();
    let listed = ok(place.run(&["members", "list"]));
    let lines: Vec<&str> = listed.lines().collect();
    assert!(
        lines.contains(&&*format!("{}  (you)", fingerprint_groups(&alice))),
        "{listed}"
    );
    assert!(lines.contains(&&*fingerprint_groups(&bob)), "{listed}");
    assert!(listed.contains(&fingerprint_link(&bob)), "{listed}");
    assert!(!listed.contains(&fingerprint_words(&bob)));
    assert!(
        listed.contains("opens with  password, recovery key"),
        "{listed}"
    );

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
    assert!(listed.contains(&fingerprint_words(&alice)), "{listed}");
    assert!(listed.contains(&fingerprint_words(&bob)), "{listed}");

    // Bob is shown his own fingerprint.
    let his_own = ok(place.run_as("bob", "bob password", &["members", "fingerprint"]));
    assert!(his_own.contains(&fingerprint_link(&bob)), "{his_own}");
    assert!(!his_own.contains(&fingerprint_link(&alice)), "{his_own}");

    // Bob sees himself as "you".
    let listed = ok(place.run_as("bob", "bob password", &["members", "list", "--json"]));
    let his = format!(
        "{{\"fingerprint\":\"{}\",\"link\":\"{}\",\"words\":\"{}\",\"you\":true,\
         \"opens_with\":[\"password\"]}}",
        fingerprint_groups(&bob),
        fingerprint_link(&bob),
        fingerprint_words(&bob)
    );
    assert!(listed.contains(&his), "{listed}");
    assert_eq!(listed.matches("\"you\":false").count(), 1, "{listed}");
    assert!(listed.starts_with("{\"storage\":\"") && listed.ends_with("]}\n"));
    let status = ok(place.run(&["status"]));
    assert!(
        status.contains(&format!("{}  (you)", fingerprint_groups(&alice))),
        "{status}"
    );
}

#[test]
fn revoked_member_is_refused() {
    let place = Place::new();
    place.create();
    let (alice, bob) = place.add_bob();
    let mut storage = place.open("state", PASSWORD);
    let me = storage.own_id();
    let other = storage.config().members.iter().find(|m| m.id() != me);
    let other = other.unwrap().id();
    storage.revoke(&[other]).unwrap();
    drop(storage);
    assert!(!ok(place.run(&["members", "list"])).contains(&fingerprint_groups(&bob)));

    let (code, said) = refused(place.run_as("bob", "bob password", &["ls"]));
    assert!(said.contains("revoked"), "{code}: {said}");
    // Neither on a device that is new.
    let signer = fingerprint_link(&alice);
    let args = ["ls", "--signer", &signer];
    let (_, said) = refused(place.run_as("bob anew", "bob password", &args));
    assert!(said.contains("revoked"), "{said}");
}

#[test]
fn signer_is_taken_as_link_words_or_groups() {
    let place = Place::new();
    place.create();
    let (alice, bob) = place.add_bob();
    // A change by the first member, so that the newest version is hers.
    let new = place.path("password");
    ok(place.run(&["password", "--new-password-file", new.to_str().unwrap()]));
    let forms = [
        fingerprint_link(&alice),
        fingerprint_words(&alice).to_uppercase(),
        fingerprint_groups(&alice),
        fingerprint_groups(&alice).replace(' ', "").to_lowercase(),
    ];
    for (n, form) in forms.iter().enumerate() {
        let state = format!("bob {n}");
        let out = place.run_as(&state, "bob password", &["ls", "--signer", form]);
        assert!(out.status.success(), "{form}: {}", text(&out.stderr));
        // Afterwards the device knows the storage.
        ok(place.run_as(&state, "bob password", &["ls"]));
    }
    // Not his own, and not what is no fingerprint.
    for (wrong, why) in [
        (fingerprint_words(&bob), "not by the member given"),
        ("clatra:fp1:ABC".to_owned(), "not a fingerprint"),
        (
            fingerprint_words(&alice).replacen(' ', " zoo ", 1),
            "not a fingerprint",
        ),
    ] {
        let out = place.run_as("bob wrong", "bob password", &["ls", "--signer", &wrong]);
        let (_, said) = refused(out);
        assert!(said.contains(why), "{wrong}: {said}");
    }
    assert!(!place.path("bob wrong").join("folders").exists());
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

#[test]
fn key_is_tried_only_on_the_storage_that_is_meant() {
    let (place, other) = (Place::new(), Place::new());
    place.create();
    other.create();
    let id_of = |place: &Place| {
        let status = ok(place.run(&["status"]));
        let line = status.lines().next().unwrap();
        line.rsplit(' ').next().unwrap().to_owned()
    };
    let (id, strange) = (id_of(&place), id_of(&other));
    place.put("state", "password", "x", "mine");
    // Another storage that opens with the same password is put there.
    for file in fs::read_dir(other.path("storage").join("config")).unwrap() {
        let file = file.unwrap();
        let to = place.path("storage").join("config").join(file.file_name());
        fs::copy(file.path(), to).unwrap();
    }
    let args = ["cat", "x", "--storage-id", &id];
    assert_eq!(ok(place.run_as("new device", "password", &args)), "mine");
    // The device that knows the storage needs no id.
    assert_eq!(ok(place.run(&["cat", "x"])), "mine");
    let args = ["status", "--storage-id", &strange];
    let status = ok(place.run_as("third device", "password", &args));
    assert!(status.contains(&strange), "{status}");
}
