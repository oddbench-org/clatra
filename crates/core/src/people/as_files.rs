//! The sets of the vectors as files, with all that is wrong in them. There they
//! are given without keys, so what opens can only be calculated.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::{testing::*, *};
use crate::{
    identity::{SealedRoot, seal_root},
    types::Secret,
};

pub(super) const SETS: &str = include_str!("../../../../vectors/next/sets.json");

/// A person, or a change that has not arrived, has the number of the vectors.
pub(super) struct SetAsFiles {
    pub storage_id: [u8; 16],
    pub people: BTreeMap<u64, Identity>,
    keys: BTreeMap<u64, Arc<PublicKeys>>,
    /// With the room in front.
    pub bytes: BTreeMap<Id, Vec<u8>>,
    pub changes: BTreeMap<Id, Change>,
    pub roots: BTreeMap<Id, Secret<32>>,
    pub files: Vec<FileRef>,
    numbers: BTreeMap<Id, u64>,
    /// For whom the wrapping in a change does not open, and in which the older
    /// roots do not.
    pub broken_for: BTreeSet<(Id, Id)>,
    pub sealed_broken: BTreeSet<Id>,
}

pub(super) fn number(v: &Value) -> u64 {
    v.as_u64().unwrap()
}

pub(super) fn numbers(v: &Value) -> impl Iterator<Item = u64> {
    v.as_array().unwrap().iter().map(number)
}

/// Of a change or a header that is only named.
fn hash_of(number: u64) -> Id {
    let mut hash = [0; 32];
    hash[24..].copy_from_slice(&number.to_be_bytes());
    hash
}

fn person(number: u64) -> Identity {
    let mut seed = [3; 96];
    seed[..8].copy_from_slice(&number.to_be_bytes());
    Identity::from_seed(&Secret::from_bytes(seed))
}

impl SetAsFiles {
    pub fn of(inputs: &Value) -> SetAsFiles {
        let list = |v: &Value, field: &str| v[field].as_array().unwrap().clone();
        let given = list(inputs, "changes");
        let mut people = BTreeSet::from([number(&inputs["owner"])]);
        for change in &given {
            people.insert(number(&change["signer"]));
            people.extend(numbers(&change["to"]));
            people.extend(list(change, "people").iter().map(|one| number(&one["who"])));
        }
        people.extend(
            list(inputs, "files")
                .iter()
                .map(|file| number(&file["signer"])),
        );
        let people: BTreeMap<u64, Identity> =
            people.into_iter().map(|one| (one, person(one))).collect();
        let mut set = SetAsFiles {
            storage_id: storage_of(&people[&number(&inputs["owner"])]),
            keys: people
                .iter()
                .map(|(number, one)| (*number, keys(one)))
                .collect(),
            people,
            bytes: BTreeMap::new(),
            changes: BTreeMap::new(),
            roots: BTreeMap::new(),
            files: Vec::new(),
            numbers: BTreeMap::new(),
            broken_for: BTreeSet::new(),
            sealed_broken: BTreeSet::new(),
        };
        // A change can only name one that exists already.
        let mut hashes: BTreeMap<u64, Id> = BTreeMap::new();
        let mut waiting = given;
        while !waiting.is_empty() {
            let still: BTreeSet<u64> = waiting.iter().map(|one| number(&one["hash"])).collect();
            let (ready, others): (Vec<Value>, Vec<Value>) = waiting.into_iter().partition(|one| {
                let mut names = numbers(&one["known"]).chain(numbers(&one["older"]));
                names.all(|name| !still.contains(&name))
            });
            assert!(!ready.is_empty(), "changes that name each other");
            for one in ready {
                let hash = set
                    .make(&one, &hashes)
                    .unwrap_or(hash_of(number(&one["hash"])));
                hashes.insert(number(&one["hash"]), hash);
            }
            waiting = others;
        }
        set.numbers = hashes
            .iter()
            .map(|(number, hash)| (*hash, *number))
            .collect();
        set.files = (list(inputs, "files").iter())
            .map(|file| FileRef {
                hash: hash_of(number(&file["hash"])),
                signer: set.people[&number(&file["signer"])].id(),
                root: named(&hashes, number(&file["root"])),
            })
            .collect();
        set
    }

    /// `None` if nobody can make it: it knows nothing, and is not by the Owner.
    fn make(&mut self, given: &Value, hashes: &BTreeMap<u64, Id>) -> Option<Id> {
        let by = &self.people[&number(&given["signer"])];
        let knows = numbers(&given["known"]).chain(numbers(&given["older"]));
        if knows.count() == 0 && !is_owner(&by.id(), &self.storage_id) {
            return None;
        }
        let people = given["people"].as_array().unwrap().iter().map(|one| {
            let files = one.get("files");
            NewEntry {
                keys: self.keys[&number(&one["who"])].clone(),
                role: number(&one["role"]).try_into().unwrap(),
                files: files.map(|files| numbers(files).map(hash_of).collect()),
                mark: one.get("mark").is_some(),
            }
        });
        let people: Vec<NewEntry> = people.collect();
        let older: Vec<Id> = numbers(&given["older"])
            .map(|one| named(hashes, one))
            .collect();
        // Nobody can tell what the root of a change is that is not here.
        let unknown = Secret::random();
        let new = NewChange {
            storage_id: self.storage_id,
            padding: people
                .iter()
                .any(|one| one.role == Role::Owner)
                .then_some(true),
            people,
            known: numbers(&given["known"])
                .map(|one| named(hashes, one))
                .collect(),
            older: (older.iter())
                .map(|one| (*one, self.roots.get(one).unwrap_or(&unknown)))
                .collect(),
            to: numbers(&given["to"])
                .map(|one| self.keys[&one].clone())
                .collect(),
        };
        let (mut file, root) = new.leave_unsigned(by);

        // Every other one opens, but to another root.
        let broken = given
            .get("broken_for")
            .map(|who| numbers(who).collect::<Vec<_>>());
        let broken: BTreeMap<Id, SealedRoot> = (broken.unwrap_or_default().into_iter())
            .map(|who| {
                let mut wrap = seal_root(&self.keys[&who].kem(), &Secret::random());
                wrap.wrapped[30] ^= (who % 2) as u8;
                (*self.keys[&who].id(), wrap)
            })
            .collect();
        let sealed_opens = given.get("sealed_opens").is_none();
        if !broken.is_empty() || !sealed_opens {
            file = file.with_faults(by, &broken, sealed_opens);
        }
        let change = file.trust_own_copy(&KeyRing::default()).unwrap();
        let hash = change.hash;
        self.broken_for
            .extend(broken.into_keys().map(|who| (hash, who)));
        if !sealed_opens {
            self.sealed_broken.insert(hash);
        }
        self.bytes.insert(hash, with_room(&file));
        self.changes.insert(hash, change);
        self.roots.insert(hash, root);
        Some(hash)
    }

    /// The numbers of these changes in ascending order.
    pub fn numbers_of<'a>(&self, hashes: impl IntoIterator<Item = &'a Id>) -> Vec<u64> {
        let mut numbers: Vec<u64> = hashes.into_iter().map(|hash| self.numbers[hash]).collect();
        numbers.sort_unstable();
        numbers
    }

    pub fn view(&self) -> Option<View> {
        let changes = self.changes.values().map(Facts::from);
        View::new(&self.storage_id, changes, &self.files)
    }
}

fn named(hashes: &BTreeMap<u64, Id>, number: u64) -> Id {
    hashes.get(&number).copied().unwrap_or(hash_of(number))
}
