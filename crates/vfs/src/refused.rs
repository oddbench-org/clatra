//! While this device may not write, reading goes on, nothing that writes files
//! goes through, and nothing in the storage changes.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use clatra_core::{
    entry::EntryFile,
    identity::{Argon2Cost, Argon2Params, Identity},
    memory::Acceptance,
    people::{NewEntry, PublicKeys, Role},
};
use clatra_storage::{disk::Disk, layout, testing::TestDisk};

use crate::{
    By, Dir, Error, Group, Item, Key, Kind, NewWays, NobodyElseKnowsIt, NotBrought, NotMade, Plan,
    Problem, Storage, ToTell, Wait, Why,
    testing::{EFFORT, Person, Test, World, open_on, owners_key},
};

fn write(s: &mut Test<'_>, dir: &Dir, name: &str, content: &[u8]) -> Item {
    let mut edit = match s.get(dir, name) {
        Ok(item) => s.edit_file(dir, &item).unwrap(),
        Err(_) => s.create_file(dir, name).unwrap(),
    };
    s.write(&mut edit, 0, content).unwrap();
    s.commit(&mut edit, 5, u64::MAX).unwrap()
}

fn read(s: &mut Test<'_>, dir: &Dir, name: &str) -> Vec<u8> {
    let item = s.get(dir, name).unwrap();
    let content = s.open_file(&item).unwrap();
    s.read(&content, 0, 100).unwrap()
}

/// The names of all public methods of [`Storage`], from the source. No other
/// public function may take a `&mut Storage<`: it would be missing here.
///
/// Not seen are methods of traits, functions that are `async` or `const`,
/// those that get at a storage in another way, and files in folders below
/// `src`.
fn public_methods() -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for file in fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("src")).unwrap() {
        let path = file.unwrap().path();
        // It has methods for tests only.
        if path.is_dir() || path.ends_with("testing.rs") {
            continue;
        }
        let text = fs::read_to_string(path).unwrap();
        for block in text.split("\nimpl").skip(1) {
            let (header, rest) = block.split_once('{').unwrap();
            if !header.contains("Storage<") {
                continue;
            }
            let body = rest.split("\n}").next().unwrap();
            for method in body.split("\n    pub fn ").skip(1) {
                let end = method.find(['(', '<']).unwrap();
                found.insert(method[..end].to_string());
            }
        }
        for function in text.split("pub fn ").skip(1) {
            let signature = function.split('{').next().unwrap();
            assert!(!signature.contains("&mut Storage<"), "{signature}");
        }
    }
    found
}

/// Why the device may not write.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Case {
    Viewer,
    Missing,
    Removed,
}

impl Case {
    /// Has `b` bring it about for the person of `a`, whose files stay valid.
    fn begin(self, world: &World, a: &Test<'_>, b: &mut Test<'_>) {
        let role = match self {
            Case::Viewer => Role::Viewer,
            Case::Removed => Role::Nobody,
            // Only the second one arrives.
            Case::Missing => {
                let before = world.access_files();
                b.revoke(&[]).unwrap();
                world.hold_back(&before);
                return b.revoke(&[]).unwrap();
            }
        };
        let entries = world.disk.files().into_iter();
        let headers = entries.filter_map(|(_, bytes)| EntryFile::decode(&bytes).ok());
        let headers = headers.filter(|entry| entry.header.signer == a.own_id());
        let lowered = NewEntry {
            keys: PublicKeys::of(&world.identity()).into(),
            role,
            files: Some(headers.map(|entry| entry.header.hash()).collect()),
            mark: false,
        };
        // The Owner's person signs in as somebody else from now on.
        let other = NewEntry {
            keys: PublicKeys::of(&Identity::generate()).into(),
            role: Role::Editor,
            files: None,
            mark: true,
        };
        let plan = Plan {
            people: vec![lowered, other],
            ..Plan::default()
        };
        let stored = b.agree(By::Owner(owners_key().secret()), &plan).unwrap();
        assert!(stored.trouble.is_none(), "{stored:?}");
    }

    fn is_told_by(self, error: &Error) -> bool {
        match (self, error) {
            (Case::Viewer, Error::Waits(waiting)) => waiting.why == Wait::NotAWriter(Role::Viewer),
            (Case::Missing, Error::Waits(waiting)) => matches!(waiting.why, Wait::Missing(_)),
            (Case::Removed, Error::Revoked) => true,
            _ => false,
        }
    }
}

/// The one test for all that writes. Every public method is called here, also
/// those that only read or change what this device remembers: a new one has to
/// be added. Only `create` is not, which makes a storage where there is none.
///
/// Each is called in one state, or in a few: a write that needs another one
/// is not noticed.
#[test]
fn every_writing_method_is_refused_and_nothing_in_the_storage_changes() {
    for case in [Case::Viewer, Case::Missing, Case::Removed] {
        let (world, bob, carol) = (World::with_push(), Person::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        let owner = owners_key();
        let by_the_owner = By::Owner(owner.secret());
        a.set_role(by_the_owner, &[bob.id()], Role::Admin).unwrap();
        let mut c = carol.join(&world, &mut a);
        for name in ["f", "misnamed"] {
            write(&mut a, &root, name, b"first");
        }
        a.create_dir(&root, "d", 1).unwrap();
        a.create_link(&root, "l", "f", 2).unwrap();
        write(&mut c, &root, "by carol", b"!");
        a.list(&root).unwrap();
        a.revoke(&[carol.id()]).unwrap();
        // Under the new root: nothing is left to encrypt again for these.
        write(&mut a, &root, "new", b"new");
        a.create_dir(&root, "empty", 1).unwrap();
        // An entry from before is put back, for a human to decide about.
        let store = clatra_storage::Store::new(&world.disk);
        let old = write(&mut a, &root, "back", b"old");
        let bytes = store.read_entry(root.id(), old.disk_name()).unwrap();
        write(&mut a, &root, "back", b"later");
        store.put_entry(root.id(), old.disk_name(), &bytes).unwrap();

        // Everything that is prepared before.
        let header = layout::entry_path(root.id(), a.get(&root, "misnamed").unwrap().disk_name());
        let elsewhere = header.replace(".clh", ".CLH");
        world.disk.rename(&header, &elsewhere).unwrap();
        let report = a.check(false).unwrap();
        let misnamed = report.findings.iter().find(|f| f.kind == Kind::WrongCase);
        let misnamed = misnamed.expect("a name in another case").clone();
        let listing = a.list(&root).unwrap();
        let by_carol = listing
            .problems
            .iter()
            .find(|p| matches!(p.why, Why::FormerMember { .. }))
            .expect("signed by a former member");
        let [f, d, l, new, empty] =
            ["f", "d", "l", "new", "empty"].map(|name| a.get(&root, name).unwrap());
        let mut edit = a.edit_file(&root, &new).unwrap();
        a.write(&mut edit, 0, b"changed").unwrap();
        let mut group = Group::default();
        let grouped = a.add_file(&mut group, &root, "grouped", b"g", 1, ());
        assert!(grouped.unwrap());

        let dave = Person::new();
        let asks = dave.ask(&world);

        case.begin(&world, &a, &mut b);
        drop(b);
        let before = world.disk.files();
        let folders = || store.directories().unwrap().items.len();
        let folders_before = folders();
        let mut tried = BTreeSet::from(["create".to_string()]);
        let mut unchanged = |name: &str| {
            let is_same = world.disk.files() == before && folders() == folders_before;
            assert!(is_same, "{name}, {case:?}");
            tried.insert(name.into());
        };

        // Whoever was removed cannot do these any more.
        let is_removed = case == Case::Removed;
        let ends = |error: Option<Error>| match error {
            None => assert!(!is_removed),
            Some(e) => assert!(is_removed && case.is_told_by(&e), "{case:?}: {e:?}"),
        };
        ends(a.refresh().err());
        unchanged("refresh");
        let checked = a.check(true);
        unchanged("check");
        ends(checked.as_ref().err().map(|_| Error::Revoked));
        if let Ok(report) = &checked {
            let ignored = report.findings.iter().find(|f| a.ignore(f).is_ok());
            assert!(ignored.is_some(), "{report:#?}");
            let report = a.check(false).unwrap();
            let ignored = report.findings.iter().find(|f| f.kind == Kind::Ignored);
            a.stop_ignoring(ignored.unwrap()).unwrap();
        } else {
            assert!(a.ignore(&misnamed).is_err());
            assert!(a.stop_ignoring(&misnamed).is_err());
        }
        unchanged("ignore");
        unchanged("stop_ignoring");
        let (local, key) = (TestDisk::new(), world.identity());
        let key = Key::Identity(&key);
        let id = world.id();
        let offers = Storage::<_, &TestDisk>::offers(&world.disk, &key, Some(&id), None);
        unchanged("offers");
        let offers = offers.map(|offers| offers.open);
        assert_eq!(
            offers.as_ref().map_or(0, Vec::len),
            usize::from(!is_removed)
        );
        if let Ok([offer]) = offers.as_deref() {
            // On another device of the same person.
            drop(Storage::accept_offer(&world.disk, &local, offer).unwrap());
            drop(open_on(&world, &local, &key).unwrap());
            let mut told = Vec::new();
            let looks = Storage::open_to_look(&world.disk, &local, &id, &key, None, &mut told);
            drop(looks.unwrap());
        }
        unchanged("accept_offer");
        unchanged("open");
        unchanged("open_to_look");

        a.take_notices();
        unchanged("take_notices");
        let members = a.members();
        assert_eq!(
            members.iter().filter(|m| m.is_me).count(),
            usize::from(!is_removed)
        );
        unchanged("members");
        let me = a.own_id();
        unchanged("own_id");
        a.own_identity();
        unchanged("own_identity");
        a.fingerprint_of(&me);
        unchanged("fingerprint_of");
        a.role_of(&me);
        unchanged("role_of");
        a.waits(Wait::NotStored);
        unchanged("waits");
        let headers = a.read_all_headers();
        ends(headers.err());
        unchanged("read_all_headers");
        assert_eq!(a.files_that_return(&ToTell::default()).unwrap(), []);
        unchanged("files_that_return");
        assert_eq!(a.requests().unwrap().shown.len(), 1);
        unchanged("requests");
        assert!(a.request_with(&dave.fingerprint()).unwrap().is_some());
        unchanged("request_with");
        let path = layout::request_path(&asks.stem());
        let bytes = world.disk.read(&path, 1 << 20).unwrap();
        assert_eq!(a.request_from_bytes(&bytes).unwrap().request, asks);
        unchanged("request_from_bytes");
        // Nothing is due that only the Owner can do.
        a.as_owner(owner.secret(), |_| ()).unwrap();
        unchanged("as_owner");
        assert_eq!(*a.id(), world.id());
        unchanged("id");
        a.root();
        unchanged("root");
        assert!(a.is_here(&root).unwrap());
        unchanged("is_here");
        let listing = a.list(&root).unwrap();
        unchanged("list");
        a.get(&root, "f").unwrap();
        unchanged("get");
        a.enter(&root, &d).unwrap();
        unchanged("enter");
        a.find_dir("d").unwrap();
        unchanged("find_dir");
        let content = a.open_file(&f).unwrap();
        unchanged("open_file");
        a.read(&content, 0, 100).unwrap();
        unchanged("read");
        let is_alarm = |p: &&Problem| matches!(p.why, Why::Alarm(_));
        let back = listing.problems.iter().find(is_alarm).expect("put back");
        a.refused(&root, back).unwrap();
        unchanged("refused");
        a.accept(&root, back, Acceptance::PossibleRollback).unwrap();
        unchanged("accept");
        a.old_entries().unwrap();
        unchanged("old_entries");
        a.can_group().unwrap();
        unchanged("can_group");
        a.kept().unwrap();
        unchanged("kept");
        a.hold_saves();
        unchanged("hold_saves");
        a.save().unwrap();
        unchanged("save");
        // The changes are only in memory.
        let mut other_edit = a.edit_file(&root, &new).unwrap();
        unchanged("edit_file");
        a.write(&mut other_edit, 0, &[1; 100_000]).unwrap();
        unchanged("write");
        a.resize(&mut other_edit, 70_000).unwrap();
        unchanged("resize");
        a.saw_removals(&[]).unwrap();
        unchanged("saw_removals");
        assert!(a.unseen_removals().is_none());
        unchanged("unseen_removals");
        assert!(a.who_cannot_read_new_files().is_empty());
        unchanged("who_cannot_read_new_files");
        let is_missing = matches!(a.waits_for_changes(), Some(Wait::Missing(_)));
        assert_eq!(is_missing, case == Case::Missing);
        unchanged("waits_for_changes");
        // Without an answer that would end the case.
        let questions = a.open_questions();
        assert_eq!(questions.len(), usize::from(case == Case::Missing));
        unchanged("open_questions");
        let answered = match questions.first() {
            Some(question) => a.answer(&question.id, false),
            None => a.answer(&[0; 16], true),
        };
        assert_eq!(answered.is_ok(), case == Case::Missing, "{answered:?}");
        unchanged("answer");
        // The Owner has made them less in the other cases.
        let is_hidden = a.hide(&world.fingerprint(), true).is_ok();
        assert_eq!(is_hidden, case != Case::Missing);
        unchanged("hide");
        assert_eq!(a.hidden().len(), usize::from(is_hidden));
        unchanged("hidden");

        let mut refused = |name: &str, error: Option<Error>| {
            let is_refused = error.as_ref().is_some_and(|e| case.is_told_by(e));
            assert!(is_refused, "{name}, {case:?}: {error:?}");
            unchanged(name);
        };
        refused("prepare_to_write", a.prepare_to_write().err());
        refused("create_file", a.create_file(&root, "x").err());
        refused("commit", a.commit(&mut edit, 9, u64::MAX).err());
        refused("create_dir", a.create_dir(&root, "x", 9).err());
        refused("make_folder", a.make_folder(&misnamed).err());
        refused("create_link", a.create_link(&root, "x", "f", 9).err());
        refused("rename", a.rename(&root, &f, &root, "x", 9).err());
        for item in [&new, &empty] {
            refused("remove", a.remove(&root, item).err());
        }
        for item in [&f, &d, &l] {
            refused("reencrypt", a.reencrypt(&root, item, u64::MAX).err());
        }
        refused("sign_again", a.sign_again(&root, by_carol).err());
        let mut more = Group::default();
        let added = a.add_file(&mut more, &root, "y", b"", 1, ());
        refused("add_file", added.err());
        refused("add_dir", a.add_dir(&mut more, &root, "y", 1, ()).err());
        let mut not_stored = a.store_group(group);
        assert_eq!(not_stored.len(), 1);
        refused("store_group", not_stored.pop().map(|n| n.error));

        let brought = match a.bring_ways(&asks) {
            Err(NotBrought::Failed(e)) => Some(e),
            _ => None,
        };
        refused("bring_ways", brought);
        refused("discard_request", a.discard_request(&dave.id()).err());

        // An Admin's word is worth nothing any more either, or it waits.
        let changed = a.change(By::Me, &Plan::default(), &ToTell::default());
        let added = a.add(&asks, Role::Editor, None, &ToTell::default());
        for (name, changed) in [("change", changed), ("add", added)] {
            let is_refused = match case {
                Case::Missing => matches!(changed, Err(NotMade::Waits(Wait::Missing(_)))),
                Case::Viewer | Case::Removed => matches!(changed, Err(NotMade::Refused(_))),
            };
            assert!(is_refused, "{name}, {case:?}: {changed:?}");
            unchanged(name);
        }
        let ways = || NewWays::Password {
            text: "new",
            key_file: None,
            cost: Argon2Cost {
                m_kib: Argon2Params::MIN_M_KIB,
                t: Argon2Params::MIN_T,
                p: 1,
            },
            old: NobodyElseKnowsIt,
            effort: EFFORT,
        };
        // A Viewer has ways of their own, see below.
        if case != Case::Viewer {
            let set = a.set_ways(ways());
            assert!(set.is_err(), "{case:?}: {set:?}");
        }
        unchanged("set_ways");
        // It writes no content, so others may do it, see below.
        if is_removed {
            let repaired = a.repair(&misnamed);
            assert!(matches!(repaired, Err(Error::Revoked)), "{repaired:?}");
        }
        unchanged("repair");
        assert_eq!(tried, public_methods());

        // Reading goes on, on this run and, for a member, on the next.
        assert_eq!(read(&mut a, &root, "f"), b"first");
        assert_eq!(read(&mut a, &root, "new"), b"new");
        drop(a);
        let again = world.try_open();
        assert_eq!(again.is_ok(), !is_removed, "{:?}", again.err());
        let Ok(mut a) = again else {
            assert!(world.disk.files() == before);
            continue;
        };
        assert_eq!(read(&mut a, &root, "f"), b"first");
        let refused = a.create_file(&root, "x").err();
        assert!(refused.is_some_and(|e| case.is_told_by(&e)));
        assert!(world.disk.files() == before, "{case:?}");

        a.repair(&misnamed).unwrap();
        let map = |files: Vec<_>| files.into_iter().collect::<BTreeMap<String, Vec<u8>>>();
        let mut renamed = map(before);
        let bytes = renamed.remove(&elsewhere).unwrap();
        renamed.insert(header, bytes);
        assert!(map(world.disk.files()) == renamed, "{case:?}");
        if case == Case::Viewer {
            let stored = a.set_ways(ways()).unwrap();
            assert!(stored.trouble.is_none(), "{stored:?}");
            let mut files = map(world.disk.files());
            files.retain(|path, _| !renamed.contains_key(path));
            assert!(files.keys().all(|path| path.ends_with(".clw")));
        }
    }
}
