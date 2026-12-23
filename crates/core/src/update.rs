//! What the files of a storage hold after the configuration a device uses.
//!
//! Everybody with access to the folder can put files there, and members can
//! change the configuration at the same time. Nothing is chosen between two
//! versions that follow the same one.

use std::collections::{BTreeMap, BTreeSet};

use crate::config::{Config, Member, verify_successor};

type Hash = [u8; 32];

#[derive(Debug, PartialEq)]
pub struct Update {
    /// Verified versions to accept one by one with [`crate::config::advance`].
    /// Make sure that [`Config::open`] succeeds before storing the new state.
    pub versions: Vec<Config>,
    /// What is after the last of them.
    pub end: End,
    /// Second successors of versions before the current one that are not
    /// counted, see [`find_update`].
    pub ignored: Vec<Config>,
}

#[derive(Debug, PartialEq)]
pub enum End {
    UpToDate,
    /// A newer version exists, but not what is between.
    MissingHistory,
    /// Two versions follow the same one: the last one, or one before it. These
    /// are all the verified versions that follow that one.
    Split(Vec<Config>),
}

/// Looks for versions after `current`, which the device has accepted, among
/// all configurations of the storage in any order.
///
/// If a version before `current` has a second successor, nothing is taken: not
/// the other one, and nothing further on this side either. Not counted are
/// versions signed by members whom the way from there to `current` removes:
/// they can still sign successors of old versions.
pub fn find_update(current: &Config, available: &[Config]) -> Update {
    let by_hash: BTreeMap<Hash, &Config> = available
        .iter()
        .filter(|c| c.vault_id == current.vault_id)
        .chain([current])
        .map(|c| (c.hash(), c))
        .collect();
    let mut by_parent: BTreeMap<Hash, Vec<&Config>> = BTreeMap::new();
    for config in by_hash.values() {
        if let Some(parent) = config.prev_hash {
            by_parent.entry(parent).or_default().push(config);
        }
    }
    let successors = |parent: &Config| -> Vec<&Config> {
        let children = by_parent.get(&parent.hash()).into_iter().flatten();
        let is_valid = |c: &&&Config| verify_successor(parent, c).is_ok();
        children.filter(is_valid).copied().collect()
    };
    let all_after = |first: &Config| {
        let (mut found, mut todo) = (Vec::new(), vec![first]);
        while let Some(parent) = todo.pop() {
            let next = successors(parent);
            found.extend(next.iter().map(|c| (*c).clone()));
            todo.extend(next);
        }
        found
    };

    // The earliest version on the way here with a second successor.
    let (mut split, mut removed, mut child) = (None, BTreeSet::new(), current);
    let mut ignored = Vec::new();
    while let Some(parent) = child.prev_hash.and_then(|h| by_hash.get(&h).copied()) {
        removed.extend(removed_between(parent, child));
        let own = child.hash();
        for other in successors(parent).into_iter().filter(|c| c.hash() != own) {
            match removed.contains(&other.signer) {
                true => ignored.push(other.clone()),
                false => split = Some(parent),
            }
        }
        child = parent;
    }
    if let Some(parent) = split {
        return Update {
            versions: Vec::new(),
            end: End::Split(all_after(parent)),
            ignored,
        };
    }

    let mut versions: Vec<Config> = Vec::new();
    let end = loop {
        let last = versions.last().unwrap_or(current);
        match successors(last)[..] {
            [next] => versions.push(next.clone()),
            [] => {
                // A version by a current member whose predecessor is not here.
                // Files by anybody else are ignored, or they could block
                // updates.
                let is_unconnected = by_hash.values().any(|c| {
                    c.seq > last.seq
                        && c.prev_hash.is_none_or(|h| !by_hash.contains_key(&h))
                        && last.is_signer_of(c)
                });
                break match is_unconnected {
                    true => End::MissingHistory,
                    false => End::UpToDate,
                };
            }
            _ => break End::Split(all_after(last)),
        }
    };
    Update {
        versions,
        end,
        ignored,
    }
}

fn removed_between(parent: &Config, child: &Config) -> Vec<Hash> {
    let left: BTreeSet<_> = child.members.iter().map(Member::id).collect();
    let ids = parent.members.iter().map(Member::id);
    ids.filter(|id| !left.contains(id)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::{add_member, create_vault, replace_slots, rotate},
        slots::{Identity, SlotPayload},
        types::Secret,
    };

    struct Person(SlotPayload);

    impl Person {
        fn new(root: &Secret<32>) -> Person {
            Person(SlotPayload {
                root: Secret::from_bytes(*root.expose()),
                identity: Identity::generate(),
            })
        }
        fn id(&self) -> [u8; 32] {
            self.0.identity.id()
        }
        fn member(&self) -> Member {
            let id = &self.0.identity;
            Member::recipient(
                id.signing.verifying_key(),
                id.kem.public_key(),
                &self.0.root,
            )
        }
    }

    /// Owner, Bob and Mallory share a storage.
    fn shared() -> (Person, Person, Person, Vec<Config>) {
        let owner = Person::new(&Secret::random());
        let (bob, mallory) = (Person::new(&owner.0.root), Person::new(&owner.0.root));
        let first = create_vault(false, owner.member(), &owner.0);
        let second = add_member(&first, &owner.0, bob.member()).unwrap();
        let third = add_member(&second, &owner.0, mallory.member()).unwrap();
        (owner, bob, mallory, vec![first, second, third])
    }

    fn touch(cur: &Config, by: &Person) -> Config {
        let slots = by.member().slots;
        replace_slots(cur, &by.0, slots).unwrap()
    }

    fn with(base: &[Config], more: &[&Config]) -> Vec<Config> {
        base.iter().chain(more.iter().copied()).cloned().collect()
    }

    fn up_to_date(versions: &[&Config]) -> Update {
        Update {
            versions: versions.iter().map(|c| (*c).clone()).collect(),
            end: End::UpToDate,
            ignored: Vec::new(),
        }
    }

    /// The versions taken, and the hashes of those that compete.
    fn split(update: Update) -> (Vec<Config>, BTreeSet<Hash>) {
        match update.end {
            End::Split(found) => (update.versions, found.iter().map(Config::hash).collect()),
            end => panic!("expected two successors, got {end:?}"),
        }
    }

    fn hashes(configs: &[&Config]) -> BTreeSet<Hash> {
        configs.iter().map(|c| c.hash()).collect()
    }

    #[test]
    fn nothing_new() {
        let (.., files) = shared();
        assert_eq!(find_update(&files[2], &files), up_to_date(&[]));
        // Other files may be missing.
        assert_eq!(find_update(&files[2], &[]), up_to_date(&[]));
    }

    #[test]
    fn single_chain_is_followed_in_any_order() {
        let (.., mut files) = shared();
        let (first, expected) = (files[0].clone(), files[1..].to_vec());
        files.reverse();
        let update = find_update(&first, &files);
        assert_eq!((update.versions, update.end), (expected, End::UpToDate));
    }

    #[test]
    fn gap_is_reported() {
        let (.., files) = shared();
        let update = find_update(&files[0], &[files[2].clone()]);
        assert_eq!(update.end, End::MissingHistory);
    }

    #[test]
    fn gap_after_what_is_there_is_reported() {
        let (owner, _, _, files) = shared();
        let fourth = touch(&files[2], &owner);
        let fifth = touch(&fourth, &owner);
        let update = find_update(&files[0], &with(&files[..2], &[&fifth]));
        assert_eq!(update.versions, files[1..2]);
        assert_eq!(update.end, End::MissingHistory);
    }

    #[test]
    fn garbage_is_not_a_second_successor() {
        let (owner, _, _, files) = shared();
        let current = &files[2];
        let honest = touch(current, &owner);
        let stranger = Person::new(&owner.0.root);
        let first = create_vault(false, stranger.member(), &stranger.0);
        let mut forged = honest.clone();
        forged.members.pop();
        let mut other_vault = honest.clone();
        other_vault.vault_id = first.vault_id;
        let files = with(&files, &[&honest, &first, &forged, &other_vault]);
        assert_eq!(find_update(current, &files), up_to_date(&[&honest]));
    }

    #[test]
    fn only_members_of_this_storage_can_report_a_gap() {
        let (owner, _, _, files) = shared();
        let stranger = Person::new(&owner.0.root);
        let forged = add_member(&files[2], &stranger.0, stranger.member()).unwrap();
        assert_eq!(find_update(&files[0], &[forged]), up_to_date(&[]));
        // The same person has another storage, and its file got here.
        let first = create_vault(false, owner.member(), &owner.0);
        let second = touch(&touch(&first, &owner), &owner);
        assert_eq!(find_update(&files[0], &[second]), up_to_date(&[]));
    }

    #[test]
    fn forged_sibling_of_an_accepted_version_is_ignored() {
        let (owner, _, _, files) = shared();
        let stranger = Person::new(&owner.0.root);
        let forged = add_member(&files[2], &stranger.0, stranger.member()).unwrap();
        let next = touch(&files[2], &owner);
        let all = with(&files, &[&forged, &next]);
        assert_eq!(find_update(&next, &all), up_to_date(&[]));
    }

    #[test]
    fn two_successors_of_the_one_in_use_are_both_left() {
        let (owner, bob, _, files) = shared();
        let current = &files[2];
        let (a, b) = (touch(current, &owner), touch(current, &bob));
        let (versions, found) = split(find_update(current, &with(&files, &[&a, &b])));
        assert!(versions.is_empty());
        assert_eq!(found, hashes(&[&a, &b]));
    }

    #[test]
    fn common_part_is_accepted_before_two_successors() {
        let (owner, bob, _, files) = shared();
        let a = touch(&files[2], &owner);
        let b = touch(&files[2], &bob);
        let after = touch(&b, &bob);
        let all = with(&files, &[&a, &b, &after]);
        let (versions, found) = split(find_update(&files[0], &all));
        assert_eq!(versions, files[1..]);
        assert_eq!(found, hashes(&[&a, &b, &after]));
    }

    #[test]
    fn second_successor_of_an_earlier_version_stops_where_the_device_is() {
        let (owner, bob, _, files) = shared();
        let mine = touch(&files[2], &owner);
        let next = touch(&mine, &owner);
        let other = touch(&files[2], &bob);
        let all = with(&files, &[&mine, &next, &other]);
        let (versions, found) = split(find_update(&mine, &all));
        assert!(versions.is_empty(), "nothing further on this side either");
        assert_eq!(found, hashes(&[&mine, &next, &other]));
    }

    #[test]
    fn earliest_of_two_places_is_told() {
        let (owner, bob, _, files) = shared();
        let early = touch(&files[0], &owner);
        let mine = touch(&files[2], &owner);
        let late = touch(&files[2], &bob);
        let all = with(&files, &[&early, &mine, &late]);
        let (_, found) = split(find_update(&mine, &all));
        assert!(found.contains(&early.hash()) && found.contains(&late.hash()));
    }

    #[test]
    fn removed_member_cannot_disturb_those_who_know() {
        let (owner, bob, mallory, files) = shared();
        let (removed, _) = rotate(&files[2], &owner.0, &[mallory.id()]).unwrap();
        // Mallory signs successors of the version before her removal, and of
        // one before that in which she is a member.
        let (rogue, _) = rotate(&files[2], &mallory.0, &[owner.id()]).unwrap();
        let rogue2 = touch(&files[2], &mallory);
        let all = with(&files, &[&removed, &rogue, &rogue2]);
        let update = find_update(&removed, &all);
        assert_eq!((update.versions, update.end), (Vec::new(), End::UpToDate));
        let ignored: BTreeSet<_> = update.ignored.iter().map(Config::hash).collect();
        assert_eq!(ignored, hashes(&[&rogue, &rogue2]));
        // Those who do not have the removal cannot tell which one counts.
        let (versions, found) = split(find_update(&files[2], &all));
        assert!(versions.is_empty());
        assert_eq!(found, hashes(&[&removed, &rogue, &rogue2]));
        // Another one by a current member is still told.
        let (deeper, _) = rotate(&files[1], &bob.0, &[]).unwrap();
        let all = with(&all, &[&deeper]);
        let (_, found) = split(find_update(&removed, &all));
        assert!(found.contains(&deeper.hash()));
    }

    #[test]
    fn removed_member_cannot_hide_behind_an_honest_member() {
        let (owner, bob, mallory, files) = shared();
        let (removed, _) = rotate(&files[2], &owner.0, &[mallory.id()]).unwrap();
        let (rogue, root) = rotate(&files[2], &mallory.0, &[owner.id()]).unwrap();
        let bob_there = Person(SlotPayload {
            root,
            identity: Identity::from_seed(&bob.0.identity.seed()),
        });
        let on_top = touch(&rogue, &bob_there);
        let all = with(&files, &[&removed, &rogue, &on_top]);
        let update = find_update(&removed, &all);
        assert_eq!((update.versions, update.end), (Vec::new(), End::UpToDate));
        assert_eq!(update.ignored, [rogue]);
    }
}
