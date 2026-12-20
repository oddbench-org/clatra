//! Choosing the next configuration among all files found in the storage.

//!
//! Everybody with access to the folder can put files there, and members can
//! change the configuration at the same time. A fork is therefore never
//! settled silently if somebody's access depends on the choice.

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    config::{Config, DeviceState, Member, Rejected, add_member, rotate, verify_successor},
    slots::{Identity, SlotPayload, seal_root},
    types::{FormatError, Secret, Suite},
};

type Hash = [u8; 32];

#[derive(Clone, Debug, PartialEq)]
pub enum Update {
    UpToDate,
    /// Verified versions to accept one by one with [`crate::config::advance`].
    /// Make sure that [`Config::open`] succeeds before storing the new state.
    Advance(Vec<Config>),
    Fork(Box<Fork>),
}

/// Several valid successors of one configuration.
#[derive(Clone, Debug, PartialEq)]
pub struct Fork {
    pub ancestor: Config,
    pub branches: Vec<Branch>,
    /// The branch this device is on, if it is past the ancestor.
    pub own: Option<usize>,
    /// The branch to take without asking. `None` if a human has to choose.
    pub automatic: Option<usize>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Branch {
    /// The successor of the ancestor, then everything that follows it. It is
    /// not always a chain: there may be further forks.
    pub configs: Vec<Config>,
    /// Members removed anywhere in the branch.
    pub removed: Vec<[u8; 32]>,
    /// Hashes of the versions a human has to judge: they removed somebody,
    /// started an epoch, or changed how another member opens the storage.
    pub sensitive: Vec<[u8; 32]>,
}

/// Looks for versions after `current`, which the device has accepted, among
/// all configurations of the storage in any order.
///
/// `MissingHistory` means that a newer version exists, but not what is between.
pub fn find_update(
    state: &DeviceState,
    current: &Config,
    available: &[Config],
) -> Result<Update, FormatError> {
    if current.hash() != state.config_hash {
        return Err(FormatError::InvalidSuccessor);
    }
    let files = Files::new(state, current, available);
    if let Some(fork) = files.earlier_fork(current) {
        return Ok(Update::Fork(Box::new(fork)));
    }

    let mut chain: Vec<Config> = Vec::new();
    loop {
        let last = chain.last().unwrap_or(current);
        let mut next = files.successors(last);
        if next.len() == 1 {
            chain.push(next.remove(0).clone());
        } else if !chain.is_empty() {
            return Ok(Update::Advance(chain));
        } else if next.is_empty() {
            break;
        } else {
            let none = BTreeSet::new();
            let branches = next.iter().filter_map(|c| files.branch(last, c, &none));
            let fork = Fork::new(last, branches.collect(), None);
            return Ok(Update::Fork(Box::new(fork)));
        }
    }
    if files.has_unconnected_successor(current) {
        return Err(FormatError::MissingHistory);
    }
    Ok(Update::UpToDate)
}

/// The fork at `ancestor` as the files show it now, for what is left to decide
/// after a branch was chosen: see [`open_changes`] and [`merge_fork`].
/// `current` is the version the device is on, in one branch. Unlike a fork
/// shown to choose, nothing valid is left out: what members revoked in the
/// meantime did is shown and marked disputed. `None` if nothing else follows
/// the ancestor; `Fork` if `current` does not.
pub fn fork_at(
    ancestor: &Config,
    current: &Config,
    available: &[Config],
) -> Result<Option<Fork>, FormatError> {
    let state = DeviceState::of(ancestor);
    let files = Files::new(&state, current, available);
    let none = BTreeSet::new();
    let branches: Vec<_> = files
        .children(ancestor)
        .filter_map(|c| files.branch(ancestor, c, &none))
        .collect();
    let hash = current.hash();
    let own = branches
        .iter()
        .position(|b| b.configs.iter().any(|c| c.hash() == hash));
    let own = own.ok_or(FormatError::Fork)?;
    if branches.len() < 2 {
        return Ok(None);
    }
    Ok(Some(Fork::new(ancestor, branches, Some(own))))
}

/// Takes one branch of a fork and remembers to ignore the others. Returns the
/// configuration the device is on now. The fork has to be the latest result of
/// [`find_update`] for `current`.
///
/// If the epoch changes to another root, files written in the branch left have
/// to be encrypted again by somebody with access to both.
pub fn choose_branch(
    state: &DeviceState,
    current: &Config,
    fork: &Fork,
    chosen: usize,
) -> Result<(DeviceState, Config), FormatError> {
    if current.hash() != state.config_hash {
        return Err(FormatError::InvalidSuccessor);
    }
    let hash = current.hash();
    let is_current = match fork.own {
        Some(own) => {
            let own = fork.branches.get(own).ok_or(FormatError::Fork)?;
            own.configs.iter().any(|c| c.hash() == hash)
        }
        None => fork.ancestor.hash() == hash,
    };
    if !is_current {
        return Err(FormatError::Fork);
    }
    let first = |b: &Branch| b.configs.first().cloned().ok_or(FormatError::Fork);
    let target = first(fork.branches.get(chosen).ok_or(FormatError::Fork)?)?;
    let target = if fork.own == Some(chosen) {
        current.clone()
    } else {
        target
    };
    let mut next = DeviceState::of(&target);
    next.rejected = state.rejected.clone();
    for (i, branch) in fork.branches.iter().enumerate() {
        let hash = first(branch)?.hash();
        if i == chosen {
            next.rejected.remove(&hash);
        } else {
            next.rejected
                .insert(hash, branch.sensitive.iter().copied().collect());
        }
    }
    Ok((next, target))
}

/// A change of access made somewhere in a fork that the version `tip` does not
/// contain.
#[derive(Clone, Debug, PartialEq)]
pub struct Change {
    /// The member added or removed.
    pub member: Member,
    /// Who signed the versions that did it.
    pub signers: Vec<[u8; 32]>,
    /// Some version in the fork removed one of these signers or, for an
    /// addition, the member; or a signer was added by somebody like that. Such an addition may be an attempt to keep access
    /// after a revocation.
    pub disputed: bool,
}

/// What is left to decide after a branch was chosen.
#[derive(Clone, Debug, PartialEq)]
pub struct OpenChanges {
    pub additions: Vec<Change>,
    pub removals: Vec<Change>,
}

/// Lists the changes of access in all branches that are missing in `tip`.
///
/// The core does not judge them: a revoked member can still sign successors
/// of old versions, and from the files alone it cannot be told who revoked
/// whom first. Show the list to a human and pass the decision to
/// [`merge_fork`].
///
/// `tip` is the last version of the chosen branch and must be part of `fork`;
/// otherwise call [`find_update`] again, or a later revocation would be missed.
pub fn open_changes(fork: &Fork, tip: &Config) -> Result<OpenChanges, FormatError> {
    let tip_hash = tip.hash();
    let mut versions = fork.branches.iter().flat_map(|b| &b.configs);
    if !versions.any(|c| c.hash() == tip_hash) {
        return Err(FormatError::Fork);
    }
    let mut additions = BTreeMap::new();
    let mut removals = BTreeMap::new();
    let mut removed = BTreeSet::new();
    for branch in &fork.branches {
        // Predecessors come before successors.
        let mut seen = BTreeMap::from([(fork.ancestor.hash(), &fork.ancestor)]);
        for config in &branch.configs {
            let Some(parent) = config.prev_hash.and_then(|h| seen.get(&h).copied()) else {
                continue;
            };
            for (from, to, changes) in [
                (parent, config, &mut removals),
                (config, parent, &mut additions),
            ] {
                let gone = removed_between(from, to);
                for member in from.members.iter().filter(|m| gone.contains(&m.id())) {
                    let change = changes.entry(member.id()).or_insert_with(|| Change {
                        member: member.clone(),
                        signers: Vec::new(),
                        disputed: false,
                    });
                    if !change.signers.contains(&config.signer) {
                        change.signers.push(config.signer);
                    }
                }
            }
            removed.extend(removed_between(parent, config));
            seen.insert(config.hash(), config);
        }
    }
    // Whoever a disputed signer added is disputed too, and so on.
    let mut doubtful = removed;
    loop {
        let before = doubtful.len();
        for (id, change) in &mut additions {
            let by_doubtful = change.signers.iter().any(|s| doubtful.contains(s));
            if by_doubtful || doubtful.contains(id) {
                change.disputed = true;
                doubtful.insert(*id);
            }
        }
        if doubtful.len() == before {
            break;
        }
    }
    for change in removals.values_mut() {
        change.disputed = change.signers.iter().any(|s| doubtful.contains(s));
    }
    let present: BTreeSet<_> = tip.members.iter().map(Member::id).collect();
    additions.retain(|id, _| !present.contains(id));
    removals.retain(|id, _| present.contains(id));
    Ok(OpenChanges {
        additions: additions.into_values().collect(),
        removals: removals.into_values().collect(),
    })
}

/// Continues `tip` with the changes a human has approved out of
/// [`open_changes`]: starts a new epoch without the members in `remove`, then
/// adds those in `admit`. Returns the new versions in order and the new root.
pub fn merge_fork(
    fork: &Fork,
    tip: &Config,
    me: &SlotPayload,
    remove: &[[u8; 32]],
    admit: &[[u8; 32]],
) -> Result<(Vec<Config>, Secret<32>), FormatError> {
    let suite = Suite::from_id(tip.suite_id)?;
    let additions = open_changes(fork, tip)?.additions;
    let admitted = admit.iter().map(|id| {
        let found = additions.iter().find(|a| a.member.id() == *id);
        found
            .map(|a| a.member.clone())
            .ok_or(FormatError::NotAMember)
    });
    let admitted = admitted.collect::<Result<Vec<_>, _>>()?;

    let (next, root) = rotate(tip, me, remove)?;
    let me = SlotPayload {
        root: Secret::from_bytes(*root.expose()),
        identity: Identity::from_seed(&me.identity.seed()),
    };
    let mut last = next.clone();
    let mut versions = vec![next];
    for mut member in admitted {
        for slot in &mut member.slots {
            slot.set_root(seal_root(suite, &member.kem_public, &root));
        }
        last = add_member(&last, &me, member)?;
        versions.push(last.clone());
    }
    Ok((versions, root))
}

impl Fork {
    fn new(ancestor: &Config, branches: Vec<Branch>, own: Option<usize>) -> Fork {
        let harmless = branches.iter().all(|b| b.sensitive.is_empty());
        let winner = (0..branches.len()).min_by_key(|i| branches[*i].configs[0].hash());
        let automatic = winner.filter(|w| harmless && own.is_none_or(|own| own == *w));
        Fork {
            ancestor: ancestor.clone(),
            branches,
            own,
            automatic,
        }
    }
}

struct Files<'a> {
    by_hash: BTreeMap<Hash, &'a Config>,
    by_parent: BTreeMap<Hash, Vec<&'a Config>>,
    rejected: &'a Rejected,
}

impl<'a> Files<'a> {
    fn new(state: &'a DeviceState, current: &'a Config, available: &'a [Config]) -> Files<'a> {
        let by_hash: BTreeMap<_, _> = available
            .iter()
            .filter(|c| c.vault_id == state.vault_id)
            .chain([current])
            .map(|c| (c.hash(), c))
            .collect();
        let mut by_parent: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for config in by_hash.values().copied() {
            if let Some(parent) = config.prev_hash {
                by_parent.entry(parent).or_default().push(config);
            }
        }
        Files {
            by_hash,
            by_parent,
            rejected: &state.rejected,
        }
    }

    fn children(&self, parent: &Config) -> impl Iterator<Item = &'a Config> {
        let children = self.by_parent.get(&parent.hash());
        children.into_iter().flatten().copied()
    }

    /// Valid successors that nobody has decided against.
    fn successors(&self, parent: &Config) -> Vec<&'a Config> {
        self.children(parent)
            .filter(|c| !self.rejected.contains_key(&c.hash()))
            .filter(|c| verify_successor(parent, c).is_ok())
            .collect()
    }

    /// The earliest fork this device has passed without a decision.
    fn earlier_fork(&self, current: &Config) -> Option<Fork> {
        let mut found = None;
        let mut revoked = BTreeSet::new();
        let mut child = current;
        while let Some(parent) = child.prev_hash.and_then(|h| self.by_hash.get(&h)) {
            revoked.extend(removed_between(parent, child));
            let own_hash = child.hash();
            let others: Vec<_> = self
                .children(parent)
                .filter(|c| c.hash() != own_hash)
                .filter_map(|c| self.branch(parent, c, &revoked))
                .filter(|b| !self.is_settled(b))
                .collect();
            if !others.is_empty() {
                found = Some((*parent, child, others));
            }
            child = parent;
        }
        let (parent, child, others) = found?;
        let mut branches = vec![self.branch(parent, child, &BTreeSet::new())?];
        branches.extend(others);
        Some(Fork::new(parent, branches, Some(0)))
    }

    /// Whether the decision against the branch covers what is in it now. It
    /// does not cover a later sensitive version: somebody may be using the
    /// storage whom a member has revoked.
    fn is_settled(&self, branch: &Branch) -> bool {
        let known = self.rejected.get(&branch.configs[0].hash());
        known.is_some_and(|known| branch.sensitive.iter().all(|v| known.contains(v)))
    }

    /// `first` and everything valid after it, leaving out what was signed by
    /// members this device knows to be revoked: they can still sign successors
    /// of old versions.
    fn branch(
        &self,
        ancestor: &Config,
        first: &Config,
        revoked: &BTreeSet<Hash>,
    ) -> Option<Branch> {
        let mut configs = Vec::new();
        let mut removed = BTreeSet::new();
        let mut sensitive = Vec::new();
        let mut queue = vec![(ancestor, first)];
        while let Some((parent, config)) = queue.pop() {
            if revoked.contains(&config.signer) || verify_successor(parent, config).is_err() {
                continue;
            }
            removed.extend(removed_between(parent, config));
            if is_sensitive(parent, config) {
                sensitive.push(config.hash());
            }
            configs.push(config.clone());
            queue.extend(self.children(config).map(|c| (config, c)));
        }
        (!configs.is_empty()).then(|| Branch {
            configs,
            removed: removed.into_iter().collect(),
            sensitive,
        })
    }

    /// A version by a current member whose predecessor is not here. Files by
    /// anybody else are ignored, or they could block updates.
    fn has_unconnected_successor(&self, current: &Config) -> bool {
        self.by_hash.values().any(|c| {
            c.seq > current.seq
                && c.prev_hash.is_none_or(|h| !self.by_hash.contains_key(&h))
                && current.is_signer_of(c)
        })
    }
}

/// Two rotations make epochs with the same number and different roots, so even
/// without a removal files of one branch are unreadable in the other.
fn is_sensitive(parent: &Config, child: &Config) -> bool {
    let others_slots = |c: &Config| -> Vec<_> {
        let others = c.members.iter().filter(|m| m.id() != child.signer);
        others.map(|m| (m.id(), m.slots.clone())).collect()
    };
    let after = others_slots(child);
    child.epoch != parent.epoch || others_slots(parent).iter().any(|old| !after.contains(old))
}

fn removed_between(parent: &Config, child: &Config) -> Vec<[u8; 32]> {
    let left: BTreeSet<_> = child.members.iter().map(Member::id).collect();
    let ids = parent.members.iter().map(Member::id);
    ids.filter(|id| !left.contains(id)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::{add_member, advance, create_vault, replace_slots, rotate},
        slots::{Identity, open_recipient_slot},
        types::Suite,
    };

    const SUITE: Suite = Suite::Aes256Gcm;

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
                SUITE,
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
        let first = create_vault(SUITE, false, owner.member(), &owner.0);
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

    fn look(current: &Config, files: &[Config]) -> Update {
        find_update(&DeviceState::of(current), current, files).unwrap()
    }

    fn fork(update: Update) -> Fork {
        match update {
            Update::Fork(fork) => *fork,
            other => panic!("expected a fork, got {other:?}"),
        }
    }

    #[test]
    fn nothing_new() {
        let (.., files) = shared();
        assert_eq!(look(&files[2], &files), Update::UpToDate);
        // Other files may be missing.
        assert_eq!(look(&files[2], &[]), Update::UpToDate);
    }

    #[test]
    fn single_chain_is_followed_in_any_order() {
        let (.., mut files) = shared();
        let (first, expected) = (files[0].clone(), files[1..].to_vec());
        files.reverse();
        assert_eq!(look(&first, &files), Update::Advance(expected));
    }

    #[test]
    fn gap_is_reported() {
        let (.., files) = shared();
        let state = DeviceState::of(&files[0]);
        let result = find_update(&state, &files[0], &files[2..]);
        assert_eq!(result, Err(FormatError::MissingHistory));
    }

    #[test]
    fn garbage_is_not_a_fork() {
        let (owner, _, _, files) = shared();
        let stranger = Person::new(&owner.0.root);
        let mut forged = add_member(&files[2], &stranger.0, stranger.member()).unwrap();
        let next = touch(&files[2], &owner);
        assert_eq!(
            look(&files[2], &with(&files, &[&forged, &next])),
            Update::Advance(vec![next])
        );
        forged.vault_id = [0; 16];
        assert_eq!(look(&files[2], &[forged]), Update::UpToDate);
    }

    #[test]
    fn harmless_fork_has_the_same_winner_for_everyone() {
        let (owner, bob, _, files) = shared();
        let (a, b) = (touch(&files[2], &owner), touch(&files[2], &bob));
        let smaller = if a.hash() < b.hash() { &a } else { &b };
        let larger = if a.hash() < b.hash() { &b } else { &a };
        for order in [[&a, &b], [&b, &a]] {
            let all = with(&files, &order);
            let f = fork(look(&files[2], &all));
            let winner = f.automatic.unwrap();
            assert_eq!(f.branches[winner].configs[0], *smaller);

            let state = DeviceState::of(&files[2]);
            let (state, current) = choose_branch(&state, &files[2], &f, winner).unwrap();
            assert_eq!(current, *smaller);
            let again = find_update(&state, &current, &all);
            assert_eq!(again, Ok(Update::UpToDate), "a decision is remembered");
        }
        // Leaving an accepted branch takes a human.
        let all = with(&files, &[&a, &b]);
        assert_eq!(fork(look(larger, &all)).automatic, None);
        let f = fork(look(smaller, &all));
        assert_eq!(f.branches[f.automatic.unwrap()].configs[0], *smaller);
    }

    #[test]
    fn fork_with_a_removal_is_never_automatic() {
        let (owner, bob, mallory, files) = shared();
        let (revoked, _) = rotate(&files[2], &owner.0, &[mallory.id()]).unwrap();
        let harmless = touch(&files[2], &bob);
        // The removal may also happen later in a branch.
        let later = rotate(&harmless, &bob.0, &[mallory.id()]).unwrap().0;
        let other = touch(&files[2], &owner);
        for set in [vec![&revoked, &harmless], vec![&harmless, &later, &other]] {
            let f = fork(look(&files[2], &with(&files, &set)));
            assert_eq!(f.automatic, None);
            let removing = f.branches.iter().filter(|b| b.removed == [mallory.id()]);
            assert_eq!(removing.count(), 1);
        }
    }

    #[test]
    fn revoked_member_cannot_disturb_those_who_know() {
        let (owner, bob, mallory, files) = shared();
        let (revoked, _) = rotate(&files[2], &owner.0, &[mallory.id()]).unwrap();
        let sock = Person::new(&mallory.0.root);
        let rogue = add_member(&files[2], &mallory.0, sock.member()).unwrap();
        let rogue_next = touch(&rogue, &sock);
        let deeper = rotate(&files[1], &bob.0, &[]).unwrap().0;
        let all = with(&files, &[&revoked, &rogue, &rogue_next]);
        assert_eq!(look(&revoked, &all), Update::UpToDate);
        // A device that has not seen the revocation has to ask.
        let f = fork(look(&files[2], &all));
        assert_eq!((f.branches.len(), f.automatic), (2, None));
        // An honest member's branch is still reported.
        let f = fork(look(&revoked, &with(&all, &[&deeper])));
        assert_eq!(f.branches.len(), 2);
        assert_eq!(f.ancestor, files[1]);
    }

    #[test]
    fn revoked_member_cannot_hide_behind_an_honest_branch() {
        let (owner, bob, mallory, files) = shared();
        let (revoked, _) = rotate(&files[2], &owner.0, &[mallory.id()]).unwrap();
        let honest = touch(&files[2], &bob);
        let appended = touch(&honest, &mallory);
        let f = fork(look(
            &revoked,
            &with(&files, &[&revoked, &honest, &appended]),
        ));
        let other = f.branches.iter().find(|b| b.configs[0] == honest).unwrap();
        assert_eq!(other.configs, [honest]);
    }

    #[test]
    fn common_part_is_accepted_before_a_later_fork() {
        let (owner, bob, _, files) = shared();
        let (a, b) = (touch(&files[2], &owner), touch(&files[2], &bob));
        let all = with(&files, &[&a, &b]);
        assert_eq!(look(&files[0], &all), Update::Advance(files[1..].to_vec()));
    }

    #[test]
    fn human_can_return_to_the_other_branch() {
        let (owner, bob, mallory, files) = shared();
        let (revoked, _) = rotate(&files[2], &owner.0, &[mallory.id()]).unwrap();
        let (b1, b2) = {
            let b1 = touch(&files[2], &bob);
            let b2 = touch(&b1, &bob);
            (b1, b2)
        };
        let all = with(&files, &[&revoked, &b1, &b2]);
        let state = DeviceState::of(&b2);
        let f = fork(find_update(&state, &b2, &all).unwrap());
        let i = f
            .branches
            .iter()
            .position(|b| b.configs[0] == revoked)
            .unwrap();
        let (state, current) = choose_branch(&state, &b2, &f, i).unwrap();
        assert_eq!(current, revoked);
        assert_eq!(find_update(&state, &current, &all), Ok(Update::UpToDate));
        // Keeping one's own branch keeps the position in it.
        let state = DeviceState::of(&b2);
        let (state, current) = choose_branch(&state, &b2, &f, 1 - i).unwrap();
        assert_eq!(current, b2);
        assert_eq!(find_update(&state, &current, &all), Ok(Update::UpToDate));
        assert_eq!(
            choose_branch(&state, &b2, &f, 2).err(),
            Some(FormatError::Fork)
        );
    }

    #[test]
    fn forged_sibling_of_an_accepted_version_is_ignored() {
        let (owner, _, _, files) = shared();
        let stranger = Person::new(&owner.0.root);
        let forged = add_member(&files[2], &stranger.0, stranger.member()).unwrap();
        let next = touch(&files[2], &owner);
        let all = with(&files, &[&forged, &next]);
        assert_eq!(look(&next, &all), Update::UpToDate);
    }

    #[test]
    fn only_members_of_this_storage_can_report_a_gap() {
        let (owner, _, _, files) = shared();
        let stranger = Person::new(&owner.0.root);
        let forged = add_member(&files[2], &stranger.0, stranger.member()).unwrap();
        assert_eq!(look(&files[0], &[forged]), Update::UpToDate);
        // The same person has another storage, and its file got here.
        let first = create_vault(SUITE, false, owner.member(), &owner.0);
        let second = touch(&touch(&first, &owner), &owner);
        assert_eq!(look(&files[0], &[second]), Update::UpToDate);
    }

    #[test]
    fn earlier_decisions_survive_updates_and_later_forks() {
        let (owner, bob, _, files) = shared();
        let mut all = files.clone();
        let (mut state, mut current) = (DeviceState::of(&files[2]), files[2].clone());
        for _ in 0..2 {
            let (a, b) = (touch(&current, &owner), touch(&current, &bob));
            all.extend([a, b]);
            let f = fork(find_update(&state, &current, &all).unwrap());
            (state, current) = choose_branch(&state, &current, &f, 0).unwrap();
            let next = touch(&current, &owner);
            state = advance(&state, &current, &next).unwrap();
            all.push(next.clone());
            current = next;
        }
        assert_eq!(state.rejected.len(), 2);
        assert_eq!(find_update(&state, &current, &all), Ok(Update::UpToDate));
    }

    #[test]
    fn later_removal_in_a_rejected_branch_is_reported() {
        let (owner, bob, mallory, files) = shared();
        let (a, b) = (touch(&files[2], &owner), touch(&files[2], &bob));
        let mut all = with(&files, &[&a, &b]);
        let f = fork(look(&files[2], &all));
        let mine = f.branches.iter().position(|x| x.configs[0] == a).unwrap();
        let state = DeviceState::of(&files[2]);
        let (state, current) = choose_branch(&state, &files[2], &f, mine).unwrap();

        // More of the same is covered by the decision, a removal is not.
        let b2 = touch(&b, &bob);
        all.push(b2.clone());
        let look_again = |state: &DeviceState, all: &[Config]| find_update(state, &current, all);
        assert_eq!(look_again(&state, &all), Ok(Update::UpToDate));
        all.push(rotate(&b2, &bob.0, &[mallory.id()]).unwrap().0);
        let f = fork(look_again(&state, &all).unwrap());
        assert_eq!((f.own, f.automatic), (Some(0), None));
        assert_eq!(f.branches[1].removed, [mallory.id()]);

        // Rejected again, knowing about the removal.
        let (state, _) = choose_branch(&state, &current, &f, 0).unwrap();
        assert_eq!(look_again(&state, &all), Ok(Update::UpToDate));
    }

    #[test]
    fn rogue_removal_does_not_hide_an_honest_one() {
        let (owner, bob, mallory, files) = shared();
        let a = touch(&files[2], &owner);
        let b = touch(&files[2], &bob);
        let (rogue, _) = rotate(&b, &mallory.0, &[bob.id()]).unwrap();
        let mut all = with(&files, &[&a, &b, &rogue]);
        let state = DeviceState::of(&a);
        let f = fork(find_update(&state, &a, &all).unwrap());
        let (state, _) = choose_branch(&state, &a, &f, 0).unwrap();
        assert_eq!(find_update(&state, &a, &all), Ok(Update::UpToDate));
        // Later the owner's other device removes Bob there as well.
        all.push(rotate(&b, &owner.0, &[bob.id()]).unwrap().0);
        assert!(matches!(find_update(&state, &a, &all), Ok(Update::Fork(_))));
    }

    fn as_member(p: &Person, root: &Secret<32>) -> SlotPayload {
        SlotPayload {
            root: Secret::from_bytes(*root.expose()),
            identity: Identity::from_seed(&p.0.identity.seed()),
        }
    }

    fn ids(changes: &[Change]) -> BTreeSet<[u8; 32]> {
        changes.iter().map(|c| c.member.id()).collect()
    }

    #[test]
    fn approved_changes_of_both_branches_are_merged() {
        let (owner, bob, mallory, files) = shared();
        let carol = Person::new(&owner.0.root);
        let main = touch(&files[2], &owner);
        let b1 = add_member(&files[2], &bob.0, carol.member()).unwrap();
        let (b2, _) = rotate(&b1, &bob.0, &[mallory.id()]).unwrap();
        let f = fork(look(&files[2], &with(&files, &[&main, &b1, &b2])));
        let open = open_changes(&f, &main).unwrap();
        let change = |p: &Person, change: &Change| {
            assert_eq!(change.member.id(), p.id());
            assert_eq!(
                (change.signers.as_slice(), change.disputed),
                (&[bob.id()][..], false)
            );
        };
        change(&carol, &open.additions[0]);
        change(&mallory, &open.removals[0]);

        let (merged, root) =
            merge_fork(&f, &main, &owner.0, &[mallory.id()], &[carol.id()]).unwrap();
        let mut last = &main;
        for next in &merged {
            verify_successor(last, next).unwrap();
            last = next;
        }
        let members: BTreeSet<_> = last.members.iter().map(Member::id).collect();
        assert_eq!(members, BTreeSet::from([owner.id(), bob.id(), carol.id()]));
        for person in [&owner, &bob, &carol] {
            let member = last.members.iter().find(|m| m.id() == person.id()).unwrap();
            let opened = open_recipient_slot(SUITE, &person.0.identity, &member.slots[0]).unwrap();
            assert_eq!(opened.root.expose(), root.expose());
            assert!(last.open(&opened).is_ok());
        }
        let all = with(&files, &[&main, &b1, &b2]);
        let all = with(&all, &merged.iter().collect::<Vec<_>>());
        let open = open_changes(&fork(look(last, &all)), last).unwrap();
        assert!(open.additions.is_empty() && open.removals.is_empty());
    }

    #[test]
    fn nobody_is_admitted_or_removed_unasked() {
        let (owner, bob, mallory, files) = shared();
        let (carol, sock) = (Person::new(&owner.0.root), Person::new(&owner.0.root));
        let (main, root) = rotate(&files[2], &owner.0, &[mallory.id()]).unwrap();
        let honest = add_member(&files[2], &bob.0, carol.member()).unwrap();
        let rogue = add_member(&honest, &mallory.0, sock.member()).unwrap();
        let (worse, _) = rotate(&rogue, &sock.0, &[bob.id()]).unwrap();
        let f = fork(look(
            &files[2],
            &with(&files, &[&main, &honest, &rogue, &worse]),
        ));
        let open = open_changes(&f, &main).unwrap();
        assert_eq!(
            ids(&open.additions),
            BTreeSet::from([carol.id(), sock.id()])
        );
        let disputed = |p: &Person| {
            let mut all = open.additions.iter().chain(&open.removals);
            all.find(|c| c.member.id() == p.id()).unwrap().disputed
        };
        // Bob was removed in the fork, if only by an accomplice, so even his
        // addition is for a human to judge.
        assert!(disputed(&sock) && disputed(&carol));
        assert_eq!(ids(&open.removals), BTreeSet::from([bob.id()]));

        let me = as_member(&owner, &root);
        let (merged, _) = merge_fork(&f, &main, &me, &[], &[]).unwrap();
        assert_eq!(merged.len(), 1);
        let left: BTreeSet<_> = merged[0].members.iter().map(Member::id).collect();
        assert_eq!(left, BTreeSet::from([owner.id(), bob.id()]));
        // Only what the fork proposes can be approved.
        let stranger = Person::new(&owner.0.root).id();
        for (remove, admit) in [(vec![], vec![stranger]), (vec![stranger], vec![])] {
            let result = merge_fork(&f, &main, &me, &remove, &admit);
            assert_eq!(result.err(), Some(FormatError::NotAMember));
        }
    }

    #[test]
    fn additions_around_a_revocation_are_disputed() {
        let (owner, bob, mallory, files) = shared();
        let (dave, sock) = (Person::new(&owner.0.root), Person::new(&owner.0.root));
        let main = touch(&files[2], &owner);
        // Bob's branch forks again: he revokes Mallory, she adds an accomplice.
        // Bob also adds Dave and removes him.
        let start = add_member(&files[2], &bob.0, dave.member()).unwrap();
        let (revoked, _) = rotate(&start, &bob.0, &[mallory.id(), dave.id()]).unwrap();
        let rogue = add_member(&start, &mallory.0, sock.member()).unwrap();
        let all = with(&files, &[&main, &start, &revoked, &rogue]);
        let f = fork(look(&files[2], &all));
        let open = open_changes(&f, &main).unwrap();
        assert_eq!(ids(&open.additions), BTreeSet::from([dave.id(), sock.id()]));
        assert!(open.additions.iter().all(|a| a.disputed));
        assert_eq!(ids(&open.removals), BTreeSet::from([mallory.id()]));
        assert!(!open.removals[0].disputed);
    }

    #[test]
    fn outdated_fork_is_not_used() {
        let (owner, bob, mallory, files) = shared();
        let sock = Person::new(&owner.0.root);
        let main = touch(&files[2], &bob);
        let rogue = add_member(&files[2], &mallory.0, sock.member()).unwrap();
        let all = with(&files, &[&main, &rogue]);
        let f = fork(look(&files[2], &all));
        assert!(!open_changes(&f, &main).unwrap().additions[0].disputed);
        // A revocation the fork does not know about.
        let (tip, root) = rotate(&main, &owner.0, &[mallory.id()]).unwrap();
        assert_eq!(open_changes(&f, &tip), Err(FormatError::Fork));
        let me = as_member(&owner, &root);
        let merged = merge_fork(&f, &tip, &me, &[], &[sock.id()]);
        assert_eq!(merged.err(), Some(FormatError::Fork));
        assert_eq!(open_changes(&f, &files[2]), Err(FormatError::Fork));
    }

    #[test]
    fn dispute_extends_to_accomplices_of_accomplices() {
        let (owner, bob, mallory, files) = shared();
        let new = || Person::new(&owner.0.root);
        let (first, second, third) = (new(), new(), new());
        let (main, _) = rotate(&files[2], &owner.0, &[mallory.id()]).unwrap();
        let r1 = add_member(&files[2], &mallory.0, first.member()).unwrap();
        let r2 = add_member(&r1, &first.0, second.member()).unwrap();
        let r3 = add_member(&r2, &second.0, third.member()).unwrap();
        let (r4, _) = rotate(&r3, &third.0, &[bob.id()]).unwrap();
        let all = with(&files, &[&main, &r1, &r2, &r3, &r4]);
        let open = open_changes(&fork(look(&files[2], &all)), &main).unwrap();
        assert_eq!((open.additions.len(), open.removals.len()), (3, 1));
        let mut changes = open.additions.iter().chain(&open.removals);
        assert!(changes.all(|c| c.disputed));
    }

    #[test]
    fn rotations_and_changed_slots_of_others_need_a_human() {
        let (owner, bob, _, files) = shared();
        let (one, _) = rotate(&files[2], &owner.0, &[]).unwrap();
        let (two, _) = rotate(&files[2], &bob.0, &[]).unwrap();
        let f = fork(look(&files[2], &with(&files, &[&one, &two])));
        assert_eq!(f.automatic, None);

        // Bob breaks the slots of the owner.
        let mut broken = files[2].clone();
        let of_bob = bob.member().slots;
        let owners = broken.members.iter_mut().find(|m| m.id() == owner.id());
        owners.unwrap().slots = of_bob.clone();
        broken.seq += 1;
        broken.prev_hash = Some(files[2].hash());
        let broken = broken.seal(&bob.0.identity, &bob.0.root);
        let honest = touch(&files[2], &owner);
        let f = fork(look(&files[2], &with(&files, &[&broken, &honest])));
        assert_eq!(f.automatic, None);
    }

    #[test]
    fn outdated_fork_cannot_be_chosen_from() {
        let (owner, bob, _, files) = shared();
        let (a, b) = (touch(&files[2], &owner), touch(&files[2], &bob));
        let f = fork(look(&files[2], &with(&files, &[&a, &b])));
        for current in [&a, &files[1], &touch(&a, &owner)] {
            let result = choose_branch(&DeviceState::of(current), current, &f, 0);
            assert_eq!(result.err(), Some(FormatError::Fork));
        }
    }

    #[test]
    fn rotations_by_two_devices_of_one_person_need_a_human() {
        let owner = Person::new(&Secret::random());
        let first = create_vault(SUITE, false, owner.member(), &owner.0);
        let one = rotate(&first, &owner.0, &[]).unwrap().0;
        let two = rotate(&first, &owner.0, &[]).unwrap().0;
        assert_eq!(fork(look(&first, &[one, two])).automatic, None);
    }
}
