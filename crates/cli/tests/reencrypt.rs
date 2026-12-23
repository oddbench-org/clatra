//! What is left to do after a member was revoked: encrypting again what is
//! under keys they know, as a human or a script runs it.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU32, Ordering},
};

use clatra_core::{
    config::Member,
    fingerprint::{fingerprint_bytes, fingerprint_link},
    slots::{Argon2Params, Identity, seal_password_slot},
};
use clatra_storage::disk::RealDisk;
use clatra_vfs::{Key, Storage, USUAL_ATTEMPTS};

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
        let root =
            std::env::temp_dir().join(format!("clatra-reencrypt-{}-{n}", std::process::id()));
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
            "members" => 2,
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

    /// The storage as the program itself opens it for Alice, for what the
    /// command line cannot do.
    fn open_alice(&self) -> Storage<RealDisk, RealDisk> {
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
        let disk = RealDisk::new(self.path("storage"));
        let local = RealDisk::new(self.path("alice"));
        Storage::open(disk, local, &id.try_into().unwrap(), &key).unwrap()
    }

    /// Alice lets somebody in, who then has a state and a password of their
    /// own. Returns their fingerprint.
    fn add(&self, who: &str) -> [u8; 20] {
        let new = Identity::generate();
        let print = fingerprint_bytes(&new.kem.public_key(), &new.signing.verifying_key());
        let disk = || RealDisk::new(self.path("storage"));
        self.open_alice()
            .add_member(new.signing.verifying_key(), new.kem.public_key())
            .unwrap();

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
        joined.replace_slots(slots).unwrap();
        self.secret(&format!("{who} password"), &password);
        print
    }

    /// Alice takes away the access of who has this fingerprint.
    fn revoke(&self, print: &[u8; 20]) {
        let mut alice = self.open_alice();
        let is_it = |m: &&Member| fingerprint_bytes(&m.kem_public, &m.verifying_key) == *print;
        let id = alice.config().members.iter().find(is_it).unwrap().id();
        alice.revoke(&[id]).unwrap();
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

    /// A copy of the folder as somebody has it who never received the
    /// versions of the configuration after `known`.
    fn stale_copy(&self, to: &str, known: &BTreeSet<String>) {
        copy_dir(&self.path("storage"), &self.path(to));
        for name in self.versions(to).difference(known) {
            fs::remove_file(self.path(to).join("config").join(name)).unwrap();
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

#[test]
fn after_a_revocation_the_files_are_encrypted_again_out_of_reach() {
    let place = Place::new();
    let alice = fingerprint_link(&place.alice());
    let bob = place.add("bob");
    place.put("alice", "plan", b"not for Bob any more");
    ok(place.run("alice", &["mkdir", "dir"]));
    place.put("alice", "dir/inner", b"neither");
    // One that does not fit into one step.
    let big: Vec<u8> = (0..(64 << 20) + 4097u32).map(|i| (i % 251) as u8).collect();
    place.put("alice", "big", &big);
    let known = place.versions("storage");

    place.revoke(&bob);
    let told = ok(place.run("alice", &["status", "--full"]));
    assert!(
        told.contains("4 entries are") && told.contains("clatra reencrypt"),
        "{told}"
    );
    // With a copy of the folder as it is now, the keys Bob has still open
    // what was written before.
    place.stale_copy("kept", &known);
    let signer = ["--signer", alice.as_str()];
    let read = place.run_in(
        "kept",
        "bob elsewhere",
        "bob",
        &[&["cat", "plan"], &signer[..]].concat(),
    );
    assert_eq!(ok(read), "not for Bob any more");

    let (code, _) = refused(place.run("alice", &["reencrypt", "dir/nothing"]));
    assert_eq!(code, 5);
    let done = said(place.run("alice", &["reencrypt", "dir"]));
    assert!(done.contains("Encrypted 2 entries again"), "{done}");
    let done = said(place.run("alice", &["reencrypt"]));
    assert!(
        done.contains("[2/2]") && done.contains("Encrypted 2 entries again"),
        "{done}"
    );
    let done = said(place.run("alice", &["reencrypt"]));
    assert!(
        done.contains("Nothing here is under keys of an earlier epoch"),
        "{done}"
    );
    assert!(!ok(place.run("alice", &["status", "--full"])).contains("reencrypt"));
    assert_eq!(place.cat("alice", "plan"), b"not for Bob any more");
    assert_eq!(place.cat("alice", "dir/inner"), b"neither");
    assert!(place.cat("alice", "big") == big);
    assert_eq!(ok(place.run("alice", &["ls", "-0"])), "big\0dir\0plan\0");

    // The same keys on a copy made now open none of it.
    place.stale_copy("later", &known);
    for name in ["plan", "dir/inner", "big"] {
        let args = [&["cat", name], &signer[..]].concat();
        let out = place.run_in("later", "bob later", "bob", &args);
        assert!(!out.status.success() && out.stdout.is_empty(), "{name}");
    }
    let (code, _) = refused(place.run("bob", &["cat", "plan"]));
    assert_eq!(code, 1);
}

#[test]
fn encrypting_again_goes_on_after_an_interruption() {
    let place = Place::new();
    let bob = place.add("bob");
    for name in ["one", "two", "three"] {
        place.put("alice", name, format!("content of {name}").as_bytes());
    }
    place.revoke(&bob);

    // The content of one file is not all there, as in the middle of a sync.
    let blocks = files_in(&place.path("storage").join("b"));
    let whole = fs::read(&blocks[0]).unwrap();
    fs::write(&blocks[0], &whole[..whole.len() / 2]).unwrap();
    let (code, why) = refused(place.run("alice", &["reencrypt"]));
    assert_eq!(code, 1);
    assert!(why.contains("Encrypted 2 entries again"), "{why}");
    assert!(why.contains("1 entry was not encrypted again"), "{why}");
    assert!(ok(place.run("alice", &["status", "--full"])).contains("1 entry is"));

    fs::write(&blocks[0], &whole).unwrap();
    let done = said(place.run("alice", &["reencrypt"]));
    assert!(
        done.contains("[1/1]") && done.contains("Encrypted 1 entry again"),
        "{done}"
    );
    assert!(!ok(place.run("alice", &["status", "--full"])).contains("reencrypt"));
    for name in ["one", "two", "three"] {
        assert_eq!(
            place.cat("alice", name),
            format!("content of {name}").as_bytes()
        );
    }
}

#[test]
fn another_device_reads_a_large_file_encrypted_again() {
    let place = Place::new();
    place.add("bob");
    let carol = place.add("carol");
    let big: Vec<u8> = (0..(64 << 20) + 4097u32).map(|i| (i % 251) as u8).collect();
    place.put("alice", "big", &big);
    place.put("alice", "small", b"small");
    ok(place.run("bob", &["ls"]));
    assert!(place.cat("bob", "big") == big);
    place.revoke(&carol);
    said(place.run("alice", &["reencrypt"]));
    ok(place.run("bob", &["ls"]));
    assert!(place.cat("bob", "big") == big);
    ok(place.run("bob", &["check"]));
}

#[test]
fn killed_while_copying_a_large_file() {
    let place = Place::new();
    let bob = place.add("bob");
    let big: Vec<u8> = (0..(64 << 20) + 4097u32).map(|i| (i % 251) as u8).collect();
    place.put("alice", "big", &big);
    place.revoke(&bob);
    let size = |p: &Place| -> u64 {
        files_in(&p.path("storage").join("b"))
            .iter()
            .map(|f| fs::metadata(f).unwrap().len())
            .sum()
    };
    let before = size(&place);
    let mut command = Command::new(env!("CARGO_BIN_EXE_clatra"));
    command
        .arg("reencrypt")
        .arg("--storage")
        .arg(place.path("storage"));
    command
        .arg("--password-file")
        .arg(place.path("alice password"));
    command.arg("--state-dir").arg(place.path("alice"));
    command.env_remove("CLATRA_STATE_DIR").stdin(Stdio::null());
    command.stderr(Stdio::null());
    let mut child = command.spawn().unwrap();
    while size(&place) < before + (40 << 20) {
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert!(child.try_wait().unwrap().is_none(), "finished too early");
    }
    child.kill().unwrap();
    child.wait().unwrap();
    // The file is as it was, and what the copy left has a name.
    assert!(place.cat("alice", "big") == big);
    assert!(ok(place.run("alice", &["status", "--full"])).contains("1 entry is"));
    let left = place.run("alice", &["ls"]);
    assert!(
        text(&left.stderr).contains("an interrupted upload"),
        "{}",
        text(&left.stderr)
    );
    said(place.run("alice", &["reencrypt"]));
    assert!(place.cat("alice", "big") == big);
    assert_eq!(ok(place.run("alice", &["ls", "-0"])), "big\0");
    said(place.run("alice", &["check"]));
    let after = size(&place);
    assert!(
        after < before + (8 << 20),
        "the half copy stays: {before} -> {after}"
    );
}
