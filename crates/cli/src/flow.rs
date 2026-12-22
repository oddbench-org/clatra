//! The whole way of an invitation, as two people run the program: each
//! with a state directory of their own, and a key store in memory.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
};

use clap::Parser;
use clatra_core::{
    config::Config,
    fingerprint::{fingerprint_bytes, fingerprint_groups, fingerprint_link, fingerprint_words},
    request::Request,
    slots::Identity,
    types::Secret,
};
use clatra_storage::disk::RealDisk;
use clatra_vfs::{Key, Storage};

use crate::{
    Cli,
    failure::{ALARM, Failure, NOT_FOUND, WRONG_KEY},
    keys::testing::Memory,
    run,
};

/// A folder with a storage that Alice has made, and the key store of the
/// login that she and Bob use here.
struct World {
    root: PathBuf,
    keys: Memory,
}

impl World {
    fn new() -> World {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("clatra-flow-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let world = World {
            root,
            keys: Memory::default(),
        };
        world.secret("alice password", "correct horse");
        world.secret("bob password", "bob's own words");
        world.secret("wrong", "battery staple");
        let made = ["create", "--argon-memory", "64", "--no-recovery-key"];
        world.alice(&made).unwrap();
        world
    }

    fn secret(&self, name: &str, text: &str) {
        let path = self.root.join(name);
        fs::write(&path, format!("{text}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    fn path(&self, name: &str) -> String {
        self.root.join(name).to_str().unwrap().to_owned()
    }

    /// The program for somebody: with their state directory, and their
    /// password file if the command opens the storage.
    fn run(&self, state: &str, password: Option<&str>, args: &[&str]) -> Result<(), Failure> {
        let words = match args[0] {
            "members" | "join" | "recovery-key" | "identity" | "fork" => 2,
            _ => 1,
        };
        let (storage, state) = (self.path("storage"), self.path(state));
        let password = password.map(|name| self.path(name));
        let mut all = vec!["clatra"];
        all.extend(&args[..words]);
        all.extend(["--storage", &storage, "--state-dir", &state]);
        if let Some(password) = &password {
            all.extend(["--password-file", password]);
        }
        all.extend(&args[words..]);
        run(Cli::try_parse_from(all).unwrap(), &self.keys)
    }

    fn alice(&self, args: &[&str]) -> Result<(), Failure> {
        self.run("alice", Some("alice password"), args)
    }

    /// Bob before he is a member: nothing opens the storage for him.
    fn bob_joining(&self, args: &[&str]) -> Result<(), Failure> {
        self.run("bob", None, args)
    }

    fn bob(&self, args: &[&str]) -> Result<(), Failure> {
        self.run("bob", Some("bob password"), args)
    }

    /// Bob finishes, with this fingerprint of the one who added him.
    fn finish(&self, signer: &str, more: &[&str]) -> Result<(), Failure> {
        let password = self.path("bob password");
        let mut args = vec!["join", "finish", "--signer", signer];
        args.extend(["--new-password-file", &password, "--argon-memory", "64"]);
        args.extend(more);
        self.bob_joining(&args)
    }

    /// The newest configuration in the folder.
    fn config(&self) -> Config {
        let files = fs::read_dir(self.root.join("storage/config")).unwrap();
        let configs = files.map(|file| Config::decode(&fs::read(file.unwrap().path()).unwrap()));
        configs.map(Result::unwrap).max_by_key(|c| c.seq).unwrap()
    }

    fn members(&self) -> usize {
        self.config().members.len()
    }

    /// The fingerprint of the only member who is not `other`.
    fn alice_print(&self, other: Option<&[u8; 20]>) -> [u8; 20] {
        let config = self.config();
        let prints = config
            .members
            .iter()
            .map(|m| fingerprint_bytes(&m.kem_public, &m.verifying_key));
        let mut others = prints.filter(|print| Some(print) != other);
        let found = others.next().unwrap();
        assert!(others.next().is_none());
        found
    }

    /// The keys of the request that waits in the key store.
    fn pending(&self) -> Identity {
        let items = self.keys.items.borrow();
        let mut pending = items
            .iter()
            .filter(|(name, _)| name.starts_with("pending:"));
        let (_, secret) = pending.next().expect("a request waits");
        assert!(pending.next().is_none());
        let seed: [u8; 96] = secret[1..].try_into().unwrap();
        Identity::from_seed(&Secret::from_bytes(seed))
    }

    fn is_pending(&self) -> bool {
        let items = self.keys.items.borrow();
        let marks = fs::read_dir(self.root.join("bob/pending"));
        let is_marked = marks.is_ok_and(|marks| marks.count() > 0);
        let is_kept = items.keys().any(|name| name.starts_with("pending:"));
        assert_eq!(is_marked, is_kept, "the note and the item go together");
        is_kept
    }

    fn request_files(&self) -> Vec<PathBuf> {
        let files = fs::read_dir(self.root.join("storage/request"));
        let files = files.map(|files| files.map(|file| file.unwrap().path()).collect());
        files.unwrap_or_default()
    }

    /// Bob asks; his fingerprint, as he would send it.
    fn bob_asks(&self) -> [u8; 20] {
        // The code is only shown; it changes nothing else.
        self.bob_joining(&["join", "request", "--name", "Bob", "--qr=invert"])
            .unwrap();
        print_of(&self.pending())
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn print_of(identity: &Identity) -> [u8; 20] {
    fingerprint_bytes(
        &identity.kem.public_key(),
        &identity.signing.verifying_key(),
    )
}

fn code(result: Result<(), Failure>) -> Option<u8> {
    result.err().map(|failure| failure.code())
}

#[test]
fn somebody_asks_is_added_and_sets_their_own_password() {
    let world = World::new();
    world.alice(&["members", "requests"]).unwrap();
    assert_eq!(code(world.bob_joining(&["join", "show"])), Some(NOT_FOUND));
    assert_eq!(
        code(world.bob_joining(&["join", "finish"])),
        Some(NOT_FOUND)
    );

    let bob = world.bob_asks();
    assert!(world.is_pending());
    assert_eq!(world.request_files().len(), 1);
    world.bob_joining(&["join", "show"]).unwrap();
    // Not twice, and not before a member has answered.
    assert!(world.bob_joining(&["join", "request"]).is_err());
    let alice = world.alice_print(None);
    let refused = world.finish(&fingerprint_link(&alice), &["--no-recovery-key"]);
    assert!(
        refused
            .unwrap_err()
            .to_string()
            .contains("no member has added you")
    );

    world.alice(&["members", "requests"]).unwrap();
    world.alice(&["members", "requests", "--json"]).unwrap();
    world.alice(&["members", "fingerprint"]).unwrap();
    // By the words, as they are read on the phone; with the password,
    // also on a device that remembers.
    let words = fingerprint_words(&bob);
    world.alice(&["remember"]).unwrap();
    let no_password = world.run("alice", Some("wrong"), &["members", "add", &words]);
    assert_eq!(code(no_password), Some(WRONG_KEY));
    assert_eq!(world.members(), 1);
    world.alice(&["members", "add", &words]).unwrap();
    assert_eq!(world.members(), 2);
    // Once more changes nothing.
    world
        .alice(&["members", "add", &fingerprint_link(&bob)])
        .unwrap();
    assert_eq!(world.members(), 2);
    world.bob_joining(&["join", "show"]).unwrap();

    // Bob has to know who added him: not himself, not anybody, not "yes".
    for wrong in [fingerprint_link(&bob), fingerprint_link(&[9; 20])] {
        let refused = world.finish(&wrong, &["--no-recovery-key"]);
        assert_eq!(code(refused), Some(ALARM), "{wrong}");
    }
    assert!(world.finish("yes", &["--no-recovery-key"]).is_err());
    assert!(world.is_pending() && !world.root.join("bob/folders").exists());
    // And has to choose about the recovery key, as there is no terminal.
    let refused = world.finish(&fingerprint_groups(&alice), &[]);
    assert!(refused.unwrap_err().to_string().contains("--recovery-key"));

    world
        .finish(&fingerprint_groups(&alice), &["--no-recovery-key"])
        .unwrap();
    assert!(!world.is_pending());
    assert!(world.request_files().is_empty());
    // Nothing is remembered that he did not ask for.
    let kept: Vec<String> = world.keys.items.borrow().keys().cloned().collect();
    assert!(
        kept.iter()
            .all(|name| !name.contains(&hex(&world.pending_id(&bob)))),
        "{kept:?}"
    );

    // His own password, which the one who added him never had.
    world.bob(&["mkdir", "from bob"]).unwrap();
    assert_eq!(
        code(world.run("bob", Some("wrong"), &["ls"])),
        Some(WRONG_KEY)
    );
    let me = world.config();
    let me = me.members.iter().find(|m| {
        m.slots.len() == 1 && { fingerprint_bytes(&m.kem_public, &m.verifying_key) == bob }
    });
    assert!(matches!(
        me.unwrap().slots[0],
        clatra_core::slots::Slot::Password { .. }
    ));
    // On a second device the same password, and the same check of who
    // signed.
    let signer = fingerprint_link(&alice);
    let second = |args: &[&str]| world.run("bob second", Some("bob password"), args);
    assert!(second(&["ls", "--signer", &fingerprint_link(&bob)]).is_err());
    second(&["ls", "--signer", &signer]).unwrap();
    second(&["ls"]).unwrap();
    world.alice(&["ls"]).unwrap();
    assert_eq!(code(world.bob_joining(&["join", "show"])), Some(NOT_FOUND));
}

fn hex(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(bytes)
}

impl World {
    /// The member id that has this fingerprint.
    fn pending_id(&self, print: &[u8; 20]) -> [u8; 32] {
        let config = self.config();
        let is_it = |m: &&clatra_core::config::Member| {
            fingerprint_bytes(&m.kem_public, &m.verifying_key) == *print
        };
        config.members.iter().find(is_it).unwrap().id()
    }
}

#[test]
fn joining_goes_on_after_an_interruption() {
    // Interrupted after the storage was opened for the first time.
    let world = World::new();
    let bob = world.bob_asks();
    world
        .alice(&["members", "add", &fingerprint_link(&bob)])
        .unwrap();
    let alice = fingerprint_link(&world.alice_print(Some(&bob)));
    {
        let disk = || RealDisk::new(world.path("storage"));
        let identity = world.pending();
        let key = Key::Identity(&identity);
        let mut offers = Storage::<_, RealDisk>::offers(disk(), &key, None).unwrap();
        let local = RealDisk::new(world.path("bob"));
        drop(Storage::accept_offer(disk(), local, offers.remove(0)).unwrap());
    }
    // The fingerprint is still asked for, and still has to be right.
    let refused = world.finish(&fingerprint_link(&bob), &["--no-recovery-key"]);
    assert_eq!(code(refused), Some(ALARM));
    assert!(world.is_pending());
    world.finish(&alice, &["--no-recovery-key"]).unwrap();
    assert!(!world.is_pending());
    world.bob(&["ls"]).unwrap();

    // Interrupted after the password was set, before the keys were taken
    // off the device.
    let world = World::new();
    let bob = world.bob_asks();
    world
        .alice(&["members", "add", &fingerprint_link(&bob)])
        .unwrap();
    let alice = fingerprint_link(&world.alice_print(Some(&bob)));
    let items = world.keys.items.borrow().clone();
    let note = fs::read_dir(world.root.join("bob/pending")).unwrap();
    let note = note.map(|file| file.unwrap().path()).next().unwrap();
    let text = fs::read(&note).unwrap();
    world
        .finish(&alice, &["--recovery-key", "--remember"])
        .unwrap();
    *world.keys.items.borrow_mut() = items;
    fs::write(&note, text).unwrap();
    assert!(world.is_pending());
    // No password is set for the second time: another one changes nothing.
    world.secret("bob password", "something else");
    world
        .finish(&alice, &["--recovery-key", "--remember"])
        .unwrap();
    assert!(!world.is_pending());
    world.secret("bob password", "bob's own words");
    world.bob(&["ls", "--no-remembered"]).unwrap();
    // He asked to be remembered here.
    world.run("bob", Some("wrong"), &["ls"]).unwrap();
}

#[test]
fn request_swapped_after_it_was_listed_is_not_added() {
    let world = World::new();
    let bob = world.bob_asks();
    world.alice(&["members", "requests"]).unwrap();
    // Whoever runs the folder puts keys of their own into Bob's file.
    let eve = Identity::generate();
    let storage_id = world.config().vault_id;
    let hers = Request::new(storage_id, &eve, 1, Some("Bob")).unwrap();
    let file = world.request_files().remove(0);
    fs::write(&file, hers.encode()).unwrap();
    let added = world.alice(&["members", "add", &fingerprint_link(&bob)]);
    assert_eq!(code(added), Some(NOT_FOUND));
    // Or a request of their own next to it, under the same name.
    fs::write(
        file.with_file_name(format!("{}.clq", hers.stem())),
        hers.encode(),
    )
    .unwrap();
    let added = world.alice(&["members", "add", &fingerprint_words(&bob)]);
    assert_eq!(code(added), Some(NOT_FOUND));
    assert_eq!(world.members(), 1);
    // Alice adds whom she names, nobody else.
    world.alice(&["members", "requests"]).unwrap();
    world
        .alice(&["members", "reject", &fingerprint_link(&print_of(&eve))])
        .unwrap();
    let again = world.alice(&["members", "reject", &fingerprint_link(&print_of(&eve))]);
    assert_eq!(code(again), Some(NOT_FOUND));
    assert_eq!(world.request_files().len(), 1);
}

#[test]
fn old_request_of_a_revoked_member_needs_more_than_the_fingerprint() {
    let world = World::new();
    let bob = world.bob_asks();
    let file = world.request_files().remove(0);
    let old = fs::read(&file).unwrap();
    let link = fingerprint_link(&bob);
    world.alice(&["members", "add", &link]).unwrap();
    let alice = fingerprint_link(&world.alice_print(Some(&bob)));
    world.finish(&alice, &["--no-recovery-key"]).unwrap();
    world.alice(&["members", "revoke", &link, "--yes"]).unwrap();
    assert_eq!(world.members(), 1);
    assert!(world.bob(&["ls"]).is_err());

    // The provider puts his request back.
    fs::write(&file, old).unwrap();
    world.alice(&["members", "requests"]).unwrap();
    let added = world.alice(&["members", "add", &link]);
    assert!(added.unwrap_err().to_string().contains("--former"));
    assert_eq!(world.members(), 1);
    // With --yes alone the command line does not even parse.
    assert!(Cli::try_parse_from(["clatra", "members", "add", "-s", "x", &link, "--yes"]).is_err());
    world
        .alice(&["members", "add", &link, "--former", "--yes"])
        .unwrap();
    assert_eq!(world.members(), 2);
}

#[test]
fn request_is_taken_back_or_rejected() {
    let world = World::new();
    world.bob_joining(&["join", "cancel"]).unwrap();
    world.bob_asks();
    world.bob_joining(&["join", "cancel"]).unwrap();
    assert!(!world.is_pending() && world.request_files().is_empty());
    assert!(world.keys.items.borrow().is_empty());
    // And asked again, with other keys.
    let bob = world.bob_asks();
    world
        .alice(&["members", "reject", &fingerprint_groups(&bob)])
        .unwrap();
    assert!(world.request_files().is_empty());
    world.bob_joining(&["join", "show"]).unwrap();
    assert_eq!(
        code(world.alice(&["members", "add", &fingerprint_link(&bob)])),
        Some(NOT_FOUND)
    );
    assert_eq!(world.members(), 1);
    // A name that is too long is no request, and leaves nothing behind.
    world.bob_joining(&["join", "cancel"]).unwrap();
    let long = "x".repeat(65);
    assert!(
        world
            .bob_joining(&["join", "request", "--name", &long])
            .is_err()
    );
    assert!(!world.is_pending() && world.request_files().is_empty());
}

#[test]
fn asking_needs_a_key_store() {
    let world = World::new();
    *world.keys.is_broken.borrow_mut() = true;
    let refused = world.bob_joining(&["join", "request"]).unwrap_err();
    assert!(refused.to_string().contains("needs one"), "{refused}");
    assert!(world.request_files().is_empty());
    assert!(
        !Path::new(&world.path("bob"))
            .join("pending")
            .read_dir()
            .is_ok_and(|d| d.count() > 0)
    );
    // Who is a member already does not ask.
    assert!(world.run("alice", None, &["join", "request"]).is_err());
}

#[test]
fn storage_that_is_asked_can_be_named() {
    let (world, other) = (World::new(), World::new());
    let strange = other.config();
    // Before the other one is there: afterwards the folder does not say
    // which is which.
    let id = world.config().vault_id;
    let name = fs::read_dir(other.root.join("storage/config")).unwrap();
    let name = name.map(|file| file.unwrap().path()).next().unwrap();
    let planted = world
        .root
        .join("storage/config")
        .join(name.file_name().unwrap());
    fs::copy(name, planted).unwrap();
    assert_ne!(id, strange.vault_id);
    let id = hex(&id);
    assert!(
        world
            .bob_joining(&["join", "request", "--storage-id", &"ab".repeat(16)])
            .is_err()
    );
    world
        .bob_joining(&["join", "request", "--storage-id", &id])
        .unwrap();
    let left = Request::decode(&fs::read(&world.request_files()[0]).unwrap()).unwrap();
    assert_eq!(hex(&left.vault_id), id);
    world
        .alice(&[
            "members",
            "add",
            &fingerprint_link(&print_of(&world.pending())),
        ])
        .unwrap();
    assert_eq!(world.members(), 2);
}

#[test]
fn revoked_member_can_ask_again_from_their_device() {
    let world = World::new();
    let bob = world.bob_asks();
    let link = fingerprint_link(&bob);
    world.alice(&["members", "add", &link]).unwrap();
    let alice = fingerprint_link(&world.alice_print(Some(&bob)));
    world.finish(&alice, &["--no-recovery-key"]).unwrap();
    world.bob(&["mkdir", "seen before"]).unwrap();
    // Alice sees it, so that it is signed again when he is revoked.
    world.alice(&["ls"]).unwrap();
    world.alice(&["members", "revoke", &link, "--yes"]).unwrap();
    assert!(world.bob(&["ls"]).is_err());

    // Bob and Alice make up, and he asks again: with new keys, and saying
    // that he knows this device has been here before.
    let refused = world.bob_joining(&["join", "request", "--name", "Bob"]);
    assert!(refused.unwrap_err().to_string().contains("--again"));
    assert!(!world.is_pending());
    world
        .bob_joining(&["join", "request", "--name", "Bob", "--again"])
        .unwrap();
    let again = print_of(&world.pending());
    assert_ne!(again, bob);
    // Not added yet.
    let early = world.finish(&alice, &["--no-recovery-key"]);
    assert!(
        early
            .unwrap_err()
            .to_string()
            .contains("no member has added you")
    );
    // New keys are a new request, not that of a former member.
    world
        .alice(&["members", "add", &fingerprint_link(&again)])
        .unwrap();
    assert_eq!(world.members(), 2);
    // Who added him is asked anew, and it is not himself, then or now.
    for wrong in [&bob, &again] {
        let refused = world.finish(&fingerprint_link(wrong), &["--no-recovery-key"]);
        assert_eq!(code(refused), Some(ALARM));
    }
    world.secret("bob password", "a new one for Bob");
    world.finish(&alice, &["--no-recovery-key"]).unwrap();
    assert!(!world.is_pending());
    // What the device knew about the storage is still there.
    world.bob(&["rm", "seen before"]).unwrap();
    assert_eq!(
        fs::read_dir(world.root.join("bob/folders"))
            .unwrap()
            .count(),
        1
    );
}

#[test]
fn member_who_lost_the_password_can_ask_again() {
    let world = World::new();
    let bob = world.bob_asks();
    world
        .alice(&["members", "add", &fingerprint_link(&bob)])
        .unwrap();
    let alice = fingerprint_link(&world.alice_print(Some(&bob)));
    world.finish(&alice, &["--no-recovery-key"]).unwrap();
    // The password is gone, and there was no recovery key.
    world
        .bob_joining(&["join", "request", "--name", "Bob", "--again"])
        .unwrap();
    let again = print_of(&world.pending());
    world
        .alice(&["members", "add", &fingerprint_link(&again)])
        .unwrap();
    world.secret("bob password", "remembered this time");
    world.finish(&alice, &["--no-recovery-key"]).unwrap();
    world.bob(&["ls"]).unwrap();
    // The lost keys are still a member until somebody revokes them.
    assert_eq!(world.members(), 3);
    world
        .alice(&["members", "revoke", &fingerprint_link(&bob), "--yes"])
        .unwrap();
    world.bob(&["ls"]).unwrap();
    assert_eq!(world.members(), 2);
}

#[test]
fn keys_are_remembered_when_joining_if_asked() {
    let world = World::new();
    let bob = world.bob_asks();
    world
        .alice(&["members", "add", &fingerprint_link(&bob)])
        .unwrap();
    let alice = fingerprint_link(&world.alice_print(Some(&bob)));
    world
        .finish(&alice, &["--no-recovery-key", "--remember"])
        .unwrap();
    world.bob(&["ls"]).unwrap();
    world.run("bob", Some("wrong"), &["ls"]).unwrap();
    assert!(!world.is_pending());
}

/// Bob sets his password while Alice changes the access on another device.
/// Returns the id of her branch, as Bob's device shows the fork, and the
/// fingerprint she had when she added him.
fn bob_finishes_in_a_branch_of_his_own(world: &World) -> (String, [u8; 20]) {
    let bob = world.bob_asks();
    world
        .alice(&["members", "add", &fingerprint_link(&bob)])
        .unwrap();
    let alice = world.alice_print(Some(&bob));
    let config = world.root.join("storage/config");
    let names = || -> std::collections::BTreeSet<_> {
        let files = fs::read_dir(&config).unwrap();
        files.map(|file| file.unwrap().file_name()).collect()
    };
    let before = names();
    world
        .finish(&fingerprint_link(&alice), &["--no-recovery-key"])
        .unwrap();
    assert!(!world.is_pending());
    // His version has not reached Alice when she replaces her keys.
    let held: Vec<_> = names().difference(&before).cloned().collect();
    assert_eq!(held.len(), 1);
    let kept = fs::read(config.join(&held[0])).unwrap();
    fs::remove_file(config.join(&held[0])).unwrap();
    let new = world.path("alice password");
    let replace = ["identity", "replace", "--new-password-file", &new, "--yes"];
    world
        .alice(&[&replace[..], &["--argon-memory", "64"]].concat())
        .unwrap();
    fs::write(config.join(&held[0]), kept).unwrap();
    // The branch of Alice starts with the other version of that number:
    // its id is the start of the name of the file.
    let own = held[0].to_str().unwrap();
    let (seq, _) = own.split_once('-').unwrap();
    let all = names();
    let mut first = all.iter().map(|name| name.to_str().unwrap());
    let first = first.find(|name| name.starts_with(&format!("{seq}-")) && *name != own);
    let other = first.unwrap().split_once('-').unwrap().1[..8].to_owned();
    (other, alice)
}

/// His password is only in his branch, and the keys of the request are gone
/// from the key store. When the branch of Alice is taken he sets a new one,
/// and nothing of the branch that is left is used for it.
#[test]
fn new_member_sets_a_password_again_when_their_branch_is_left() {
    let world = World::new();
    let (other, alice) = bob_finishes_in_a_branch_of_his_own(&world);
    world.secret("bob again", "the second one of bob");
    let again = world.path("bob again");
    world.bob(&["fork", "show"]).unwrap();

    // Everything about the new password is settled before anything is
    // chosen: without it, or without a word on the recovery key, nothing is.
    let no_password = world.bob(&["fork", "choose", &other, "--yes"]);
    let said = no_password.unwrap_err().to_string();
    assert!(said.contains("--new-password-file"), "{said}");
    assert!(said.contains("Nothing was chosen"), "{said}");
    let new = ["--new-password-file", &again, "--argon-memory", "64"];
    let choose = ["fork", "choose", &other, "--yes"];
    let no_word = world.bob(&[&choose[..], &new[..]].concat());
    let said = no_word.unwrap_err().to_string();
    assert!(said.contains("--no-recovery-key"), "{said}");
    world.bob(&["fork", "show"]).unwrap();
    world.bob(&["ls"]).unwrap();

    let all = [&choose[..], &new[..], &["--no-recovery-key"]].concat();
    world.bob(&all).unwrap();
    // The password of the branch that was left is void, also for the
    // command that took it.
    assert_eq!(code(world.bob(&["ls"])), Some(WRONG_KEY));
    assert_eq!(code(world.bob(&all)), Some(WRONG_KEY));
    world.run("bob", Some("bob again"), &["ls"]).unwrap();
    world
        .run("bob", Some("bob again"), &["fork", "changes"])
        .unwrap();
    // On a device that never knew the storage, with nothing but the
    // password.
    // By the member whose fingerprint he compared when he joined.
    let ls = ["ls", "--signer", &fingerprint_link(&alice)];
    world.run("bob laptop", Some("bob again"), &ls).unwrap();
    // That device has not chosen yet, and until it has, both branches are
    // equally good to it. Afterwards the old password is void there too.
    let laptop = |password, args: &[&str]| world.run("bob laptop", Some(password), args);
    laptop("bob again", &["fork", "choose", &other, "--yes"]).unwrap();
    laptop("bob again", &["ls"]).unwrap();
    assert_eq!(
        code(world.run("bob laptop", Some("bob password"), &["ls"])),
        Some(WRONG_KEY)
    );
}

/// The branch is taken and the run is stopped before the new password is
/// stored. Nothing but his keys opens the storage for him then, and they
/// are nowhere. The same command gets in once more with the password of
/// the branch that was left, and only to set the new one.
#[test]
fn stopped_between_taking_a_branch_and_the_new_password() {
    let world = World::new();
    let (other, _) = bob_finishes_in_a_branch_of_his_own(&world);
    world.secret("bob again", "the second one of bob");
    let again = world.path("bob again");
    {
        let (disk, local) = (
            RealDisk::new(world.root.join("storage")),
            RealDisk::new(world.root.join("bob")),
        );
        let key = Key::Password {
            password: "bob's own words",
            keyfile: None,
            max_memory_kib: 1 << 20,
            max_attempts: clatra_vfs::USUAL_ATTEMPTS,
        };
        let id = world.config().vault_id;
        let mut storage = Storage::open(disk, local, &id, &key).unwrap();
        let fork = storage.fork().unwrap();
        let is_other = |b: &clatra_core::history::Branch| hex(&b.configs[0].hash()[..4]) == other;
        let index = fork.branches.iter().position(is_other).unwrap();
        storage.choose_branch(index).unwrap();
    }
    assert_eq!(code(world.bob(&["ls"])), Some(WRONG_KEY));
    // A recovery key of the branch that was left would not do, nor a
    // password that is not his.
    let new = ["--new-password-file", &again, "--argon-memory", "64"];
    let choose = ["fork", "choose", &other, "--yes", "--no-recovery-key"];
    let all = [&choose[..], &new[..]].concat();
    assert_eq!(code(world.run("bob", Some("wrong"), &all)), Some(WRONG_KEY));
    world.bob(&all).unwrap();
    assert_eq!(code(world.bob(&["ls"])), Some(WRONG_KEY));
    assert_eq!(code(world.bob(&all)), Some(WRONG_KEY));
    world.run("bob", Some("bob again"), &["ls"]).unwrap();
}
