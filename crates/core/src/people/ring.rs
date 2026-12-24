//! Whose signatures can be checked.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use super::{Change, Id, NewEntry, PublicKeys, Role, Start, form::VERSION, is_owner};
use crate::identity::Identity;

/// The keys that the changes of one storage give, each decoded once.
///
/// Whoever is in it counts as known: their ways to sign in are read, and so
/// is what they sign in a newer version. Anybody who can write to the folder
/// can leave a change that passes its check, so keys from files come in by
/// [`KeyRing::add`] only.
#[derive(Clone, Debug, Default)]
pub struct KeyRing {
    keys: BTreeMap<Id, Arc<PublicKeys>>,
    /// Whom the Owner has ever made an Admin, and by which changes.
    admins: BTreeMap<Id, BTreeSet<Id>>,
    /// Whom the Owner has ever given mark 1.
    marked: BTreeSet<Id>,
}

impl KeyRing {
    /// The keys of people whose private keys are at hand.
    pub fn of<'a>(identities: impl IntoIterator<Item = &'a Identity>) -> KeyRing {
        let mut ring = KeyRing::default();
        for identity in identities {
            ring.insert(Arc::new(PublicKeys::of(identity)));
        }
        ring
    }

    /// The keys of those who get a role by these entries, to read the ways that
    /// they have made for themselves.
    pub fn of_new<'a>(people: impl IntoIterator<Item = &'a NewEntry>) -> KeyRing {
        let mut ring = KeyRing::default();
        for new in people.into_iter().filter(|new| new.role > Role::Nobody) {
            ring.insert(Arc::clone(&new.keys));
        }
        ring
    }

    /// Whether `change` is *here* in the sense of the format: it is signed by
    /// the Owner, or it knows a change of the Owner in this ring that makes
    /// its signer an Admin. Only then its keys are taken, also if it does not
    /// count because the signer is no Admin any more.
    ///
    /// Changes arrive in any order, and one that is not here yet can be so
    /// after another one. So the caller tries again all that were not taken,
    /// and all whose check gave `UnknownSigner`, until a round takes nothing
    /// more.
    #[must_use = "a change that is not here yet has to be tried again"]
    pub fn add(&mut self, change: &Change) -> bool {
        let by_the_owner = is_owner(&change.signer, &change.storage_id);
        let made_admin = self.admins.get(&change.signer);
        let is_here = by_the_owner
            || made_admin.is_some_and(|changes| changes.iter().any(|hash| change.knows(hash)));
        if !is_here {
            return false;
        }
        for keys in &change.keys {
            self.insert(keys.clone());
        }
        // Neither stands in a change that is not by the Owner.
        for about in &change.people {
            if about.role == Role::Admin {
                let changes = self.admins.entry(about.who).or_default();
                changes.insert(change.hash);
            }
            if about.mark {
                self.marked.insert(about.who);
            }
        }
        true
    }

    /// Whether a file of this storage that begins with `start` can be of any
    /// use, so that a large one is not read for nothing: anybody can leave a
    /// file of 64 MiB that they have signed with keys of their own.
    ///
    /// It can be if it says that it is by the Owner, by somebody whom the
    /// Owner has ever made an Admin or, in a newer version, by somebody to
    /// whom the Owner has ever given mark 1. Nothing of `start` is proven, so
    /// yes means only that the file is worth a [`ChangeFile::check`].
    ///
    /// No can become yes when more changes are here. So the caller asks again
    /// after each one that was added.
    ///
    /// [`ChangeFile::check`]: super::ChangeFile::check
    pub fn can_use(&self, start: &Start, storage_id: &[u8; 16]) -> bool {
        let signer = &start.signer;
        start.storage_id == *storage_id
            && (is_owner(signer, storage_id)
                || self.admins.contains_key(signer)
                // Also an Editor can have the mark. It is of no help for a
                // change of the known version.
                || start.version != VERSION && self.marked.contains(signer))
    }

    /// For keys that nothing has to be shown for.
    pub(super) fn insert(&mut self, keys: Arc<PublicKeys>) {
        self.keys.entry(*keys.id()).or_insert(keys);
    }

    pub fn get(&self, id: &Id) -> Option<&Arc<PublicKeys>> {
        self.keys.get(id)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use proptest::prelude::*;
    use sha2::{Digest, Sha256};

    use super::{
        super::{
            ChangeFile, Checked, NewChange,
            testing::{entry, first, identity, nothing_new, storage_of},
        },
        *,
    };
    use crate::types::Secret;

    const OWNER: u8 = 1;
    const DAILY: u8 = 2;
    const ADMIN: u8 = 3;
    const EDITOR: u8 = 4;
    const VIEWER: u8 = 5;
    const LATE: u8 = 6;
    const STRANGER: u8 = 7;

    /// Changes of one storage, and whether each is here once all have arrived.
    static SET: LazyLock<Vec<(Vec<u8>, bool)>> = LazyLock::new(|| {
        let owner = identity(OWNER);
        let (file, ..) = first(&owner, &identity(DAILY)).sign(&owner).unwrap();
        let mut hashes = vec![*file.hash()];
        let mut set = vec![(file.bytes().to_vec(), true)];
        // Who says it, about whom, what the change knows.
        for (by, who, role, known, is_here) in [
            (OWNER, ADMIN, Role::Admin, &[0][..], true),
            (ADMIN, EDITOR, Role::Editor, &[0, 1], true),
            (DAILY, VIEWER, Role::Viewer, &[1, 0], true),
            // What a former Admin says does not count, but it is here.
            (OWNER, ADMIN, Role::Editor, &[0, 1, 2], true),
            (ADMIN, LATE, Role::Viewer, &[0, 1, 2, 4], true),
            // It does not know what made its signer an Admin.
            (ADMIN, STRANGER, Role::Editor, &[0, 2, 4], false),
            (EDITOR, STRANGER, Role::Editor, &[0, 1, 2, 4], false),
            (STRANGER, STRANGER, Role::Editor, &[0, 1, 2, 4], false),
            // Made an Admin twice. One of the two is enough, whichever it is.
            (OWNER, ADMIN, Role::Admin, &[0], true),
            (ADMIN, VIEWER, Role::Viewer, &[0, 9], true),
        ] {
            // The last one is known by its root.
            let root = Secret::random();
            let (older, known) = known.split_last().unwrap();
            let new = NewChange {
                people: vec![entry(&identity(who), role)],
                known: known.iter().map(|at| hashes[*at]).collect(),
                older: [(hashes[*older], &root)].into(),
                ..nothing_new(storage_of(&owner), &owner)
            };
            let (file, ..) = new.sign(&identity(by)).unwrap();
            hashes.push(*file.hash());
            set.push((file.bytes().to_vec(), is_here));
        }
        set
    });

    /// As [`KeyRing::add`] asks for it, after each arrival.
    fn read_in(order: &[usize]) -> (KeyRing, BTreeSet<usize>) {
        let storage_id = storage_of(&identity(OWNER));
        let mut ring = KeyRing::default();
        let (mut waiting, mut here) = (Vec::new(), BTreeSet::new());
        for arrived in order {
            waiting.push(*arrived);
            let mut before = 0;
            while waiting.len() != before {
                before = waiting.len();
                waiting.retain(|at| {
                    let bytes = &SET[*at].0;
                    let buffer = [&[0; ChangeFile::ROOM_IN_FRONT], &bytes[..]].concat();
                    let name = Sha256::digest(bytes).into();
                    let mut file = ChangeFile::read(buffer, &name, &storage_id).unwrap();
                    let is_here = match file.check(&ring) {
                        Ok(Checked::Change(change)) => ring.add(&change),
                        _ => false,
                    };
                    !is_here || !here.insert(*at)
                });
            }
        }
        (ring, here)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(50))]

        #[test]
        fn order_of_arrival_does_not_matter(
            order in Just((0..SET.len()).collect::<Vec<_>>()).prop_shuffle(),
        ) {
            let (ring, here) = read_in(&order);
            let expected = (0..SET.len()).filter(|at| SET[*at].1).collect();
            prop_assert_eq!(here, expected);
            for who in [OWNER, DAILY, ADMIN, EDITOR, VIEWER, LATE] {
                prop_assert!(ring.get(&identity(who).id()).is_some(), "{}", who);
            }
            prop_assert_eq!(ring.keys.len(), 6);
        }
    }

    #[test]
    fn nothing_is_here_without_the_owner() {
        let without: Vec<usize> = (0..SET.len()).filter(|at| ![0, 1].contains(at)).collect();
        // The lowering is by the Owner too, and all wait for the keys.
        let (ring, here) = read_in(&without);
        assert!(here.is_empty() && ring.keys.is_empty());
    }

    #[test]
    fn large_file_is_read_only_if_its_signer_can_have_a_say() {
        let owner = identity(OWNER);
        let storage_id = storage_of(&owner);
        let can_use = |ring: &KeyRing, who| {
            [VERSION, VERSION + 1].map(|version| {
                let signer = identity(who).id();
                let of = |storage_id| Start {
                    version,
                    storage_id,
                    signer,
                };
                assert!(!ring.can_use(&of([9; 16]), &storage_id));
                ring.can_use(&of(storage_id), &storage_id)
            })
        };

        // The identity for every day is an Editor here.
        let mut start = first(&owner, &identity(DAILY));
        for about in start.people.iter_mut().filter(|about| about.mark) {
            about.role = Role::Editor;
        }
        let (_, start, _) = start.sign(&owner).unwrap();
        let change = |by, who, role| {
            let new = NewChange {
                people: vec![entry(&identity(who), role)],
                known: [start.hash].into_iter().collect(),
                ..nothing_new(storage_id, &owner)
            };
            new.sign(&identity(by)).unwrap().1
        };
        let mut ring = KeyRing::default();
        assert_eq!(can_use(&ring, OWNER), [true, true]);
        assert_eq!(can_use(&ring, DAILY), [false, false]);
        assert!(ring.add(&start));
        assert_eq!(can_use(&ring, DAILY), [false, true]);

        assert_eq!(can_use(&ring, ADMIN), [false, false]);
        assert!(ring.add(&change(OWNER, ADMIN, Role::Admin)));
        assert_eq!(can_use(&ring, ADMIN), [true, true]);
        // What was made in office can still arrive.
        assert!(ring.add(&change(OWNER, ADMIN, Role::Viewer)));
        assert_eq!(can_use(&ring, ADMIN), [true, true]);

        assert!(ring.add(&change(OWNER, EDITOR, Role::Editor)));
        assert!(!ring.add(&change(STRANGER, STRANGER, Role::Editor)));
        for who in [EDITOR, STRANGER] {
            assert_eq!(can_use(&ring, who), [false, false]);
        }
    }

    #[test]
    fn change_that_is_here_can_be_added_again() {
        let owner = identity(OWNER);
        let (mut file, change, _) = first(&owner, &identity(DAILY)).sign(&owner).unwrap();
        let mut ring = KeyRing::default();
        assert!(ring.add(&change));
        let keys = ring.get(&owner.id()).unwrap().clone();
        // Read once more, it brings its own copy of them. The first one stays.
        let Ok(Checked::Change(again)) = file.check(&KeyRing::default()) else {
            panic!("it is right");
        };
        assert!(ring.add(&again));
        assert!(Arc::ptr_eq(&keys, ring.get(&owner.id()).unwrap()));
    }
}
