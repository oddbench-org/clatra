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
    /// Hashes of the versions that removed them.
    pub removing: Vec<[u8; 32]>,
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

/// Takes one branch of a fork and remembers to ignore the others. Returns the
/// configuration the device is on now.
pub fn choose_branch(
    state: &DeviceState,
    current: &Config,
    fork: &Fork,
    chosen: usize,
) -> Result<(DeviceState, Config), FormatError> {
    if current.hash() != state.config_hash {
        return Err(FormatError::InvalidSuccessor);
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
                .insert(hash, branch.removing.iter().copied().collect());
        }
    }
    Ok((next, target))
}

/// Result of [`merge_fork`].
pub struct Merged {
    /// New versions in order; the first starts a new epoch.
    pub versions: Vec<Config>,
    /// Root of the new epoch.
    pub root: Secret<32>,
    /// How many versions of the other branch counted.
    pub counted: usize,
    /// Members who still have access although some version anywhere in the fork
    /// removed them. A human has to look at each.
    pub ignored_removals: Vec<[u8; 32]>,
}

/// Continues `tip`, the last version of the branch `chosen`, with what
/// happened in one other branch: whoever was removed there loses access,
/// whoever was added and not removed gets it.
///
/// `lost` is the other branch and the last of its versions to consider. It may
/// fork again, so a human decides which end is meant. To merge several, store
/// the result and call [`find_update`] again before [`choose_branch`]: what
/// the first merge removed then applies to the second.
///
/// The first version signed by a member whom the chosen branch removed does
/// not count, nor does anything after it.
pub fn merge_fork(
    fork: &Fork,
    chosen: usize,
    lost: (usize, usize),
    tip: &Config,
    me: &SlotPayload,
) -> Result<Merged, FormatError> {
    let suite = Suite::from_id(tip.suite_id)?;
    let tip_hash = tip.hash();
    let main = &fork.branches.get(chosen).ok_or(FormatError::Fork)?.configs;
    let end = main.iter().position(|c| c.hash() == tip_hash);
    let main = path_to(fork, chosen, end.ok_or(FormatError::Fork)?)?;
    if lost.0 == chosen {
        return Err(FormatError::Fork);
    }
    let path = path_to(fork, lost.0, lost.1)?;

    let removals = |path: &[&Config]| -> BTreeSet<[u8; 32]> {
        let steps = path.windows(2);
        steps.flat_map(|p| removed_between(p[0], p[1])).collect()
    };
    let revoked = removals(&main);
    let counts = |c: &&&Config| !revoked.contains(&c.signer);
    let counted = path[1..].iter().take_while(counts).count();
    let removed = removals(&path[..=counted]);

    let ids = |c: &Config| -> BTreeSet<_> { c.members.iter().map(Member::id).collect() };
    let (before, present) = (ids(&fork.ancestor), ids(tip));
    let members = path[1..=counted].iter().flat_map(|c| &c.members);
    let mut added: BTreeMap<_, _> = members.map(|m| (m.id(), m)).collect();
    for known in [&before, &present, &removed, &revoked] {
        added.retain(|id, _| !known.contains(id));
    }
    let remove: Vec<_> = removed.intersection(&present).copied().collect();

    let (next, root) = rotate(tip, me, &remove)?;
    let me = SlotPayload {
        root: Secret::from_bytes(*root.expose()),
        identity: Identity::from_seed(&me.identity.seed()),
    };
    let mut last = next.clone();
    let mut versions = vec![next];
    for member in added.into_values() {
        let mut member = member.clone();
        for slot in &mut member.slots {
            slot.set_root(seal_root(suite, &member.kem_public, &root));
        }
        last = add_member(&last, &me, member)?;
        versions.push(last.clone());
    }
    let all_removed = fork.branches.iter().flat_map(|b| b.removed.iter().copied());
    let all_removed: BTreeSet<_> = all_removed.collect();
    Ok(Merged {
        ignored_removals: all_removed.intersection(&ids(&last)).copied().collect(),
        versions,
        root,
        counted,
    })
}

/// The versions from the ancestor to the given one, both included.
fn path_to(fork: &Fork, branch: usize, last: usize) -> Result<Vec<&Config>, FormatError> {
    let configs = &fork.branches.get(branch).ok_or(FormatError::Fork)?.configs;
    let mut path = vec![configs.get(last).ok_or(FormatError::Fork)?];
    // Predecessors come before successors.
    for config in configs[..last].iter().rev() {
        if path.last().and_then(|c| c.prev_hash) == Some(config.hash()) {
            path.push(config);
        }
    }
    if path.last().and_then(|c| c.prev_hash) != Some(fork.ancestor.hash()) {
        return Err(FormatError::Fork);
    }
    path.push(&fork.ancestor);
    path.reverse();
    Ok(path)
}

impl Fork {
    fn new(ancestor: &Config, branches: Vec<Branch>, own: Option<usize>) -> Fork {
        let harmless = branches.iter().all(|b| b.removed.is_empty());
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
    /// does not cover a removal that came later: somebody may be using the
    /// storage whom a member has revoked.
    fn is_settled(&self, branch: &Branch) -> bool {
        let known = self.rejected.get(&branch.configs[0].hash());
        known.is_some_and(|known| branch.removing.iter().all(|v| known.contains(v)))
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
        let mut removing = Vec::new();
        let mut queue = vec![(ancestor, first)];
        while let Some((parent, config)) = queue.pop() {
            if revoked.contains(&config.signer) || verify_successor(parent, config).is_err() {
                continue;
            }
            let members = removed_between(parent, config);
            if !members.is_empty() {
                removing.push(config.hash());
                removed.extend(members);
            }
            configs.push(config.clone());
            queue.extend(self.children(config).map(|c| (config, c)));
        }
        (!configs.is_empty()).then(|| Branch {
            configs,
            removed: removed.into_iter().collect(),
            removing,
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
        let first = create_vault(SUITE, owner.member(), &owner.0);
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

    /// The whole of a branch that does not fork again.
    fn end(f: &Fork, branch: usize) -> (usize, usize) {
        (branch, f.branches[branch].configs.len() - 1)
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
    fn merge_keeps_additions_and_removals_of_both() {
        let (owner, bob, mallory, files) = shared();
        let carol = Person::new(&owner.0.root);
        let dave = Person::new(&owner.0.root);
        // Owner revokes Mallory; Bob adds Carol and Dave, then removes Dave.
        let (main, root) = rotate(&files[2], &owner.0, &[mallory.id()]).unwrap();
        let b1 = add_member(&files[2], &bob.0, carol.member()).unwrap();
        let b2 = add_member(&b1, &bob.0, dave.member()).unwrap();
        let (b3, _) = rotate(&b2, &bob.0, &[dave.id()]).unwrap();
        let f = fork(look(&files[2], &with(&files, &[&main, &b1, &b2, &b3])));
        let chosen = f
            .branches
            .iter()
            .position(|b| b.configs[0] == main)
            .unwrap();
        let me = SlotPayload {
            root,
            identity: Identity::from_seed(&owner.0.identity.seed()),
        };
        let Merged {
            versions: merged,
            root,
            ..
        } = merge_fork(&f, chosen, end(&f, 1 - chosen), &main, &me).unwrap();

        let mut previous = &main;
        for next in &merged {
            verify_successor(previous, next).unwrap();
            previous = next;
        }
        let mut ids: Vec<_> = previous.members.iter().map(Member::id).collect();
        let mut expected = vec![owner.id(), bob.id(), carol.id()];
        ids.sort();
        expected.sort();
        assert_eq!(ids, expected);
        for person in [&owner, &bob, &carol] {
            let member = previous
                .members
                .iter()
                .find(|m| m.id() == person.id())
                .unwrap();
            let opened = open_recipient_slot(SUITE, &person.0.identity, &member.slots[0]).unwrap();
            assert_eq!(opened.root.expose(), root.expose());
            assert!(previous.open(&opened).is_ok());
        }
    }

    #[test]
    fn merge_removes_whoever_the_other_branch_revoked() {
        let (owner, bob, mallory, files) = shared();
        let main = touch(&files[2], &owner);
        let (other, _) = rotate(&files[2], &bob.0, &[mallory.id()]).unwrap();
        let f = fork(look(&files[2], &with(&files, &[&main, &other])));
        let chosen = f
            .branches
            .iter()
            .position(|b| b.configs[0] == main)
            .unwrap();
        let merged = merge_fork(&f, chosen, end(&f, 1 - chosen), &main, &owner.0)
            .unwrap()
            .versions;
        assert_eq!(merged.len(), 1);
        assert!(merged[0].members.iter().all(|m| m.id() != mallory.id()));
        // Whoever was revoked there cannot do the merge.
        let result = merge_fork(&f, chosen, end(&f, 1 - chosen), &main, &mallory.0);
        assert_eq!(result.err(), Some(FormatError::InvalidSuccessor));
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
        let first = create_vault(SUITE, owner.member(), &owner.0);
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
    fn merge_ignores_what_a_revoked_member_did() {
        let (owner, bob, mallory, files) = shared();
        let (main, root) = rotate(&files[2], &owner.0, &[mallory.id()]).unwrap();
        // Bob adds Carol. Mallory appends an accomplice, who then removes Bob.
        let (carol, sock) = (Person::new(&owner.0.root), Person::new(&owner.0.root));
        let honest = add_member(&files[2], &bob.0, carol.member()).unwrap();
        let rogue = add_member(&honest, &mallory.0, sock.member()).unwrap();
        let (worse, _) = rotate(&rogue, &sock.0, &[bob.id()]).unwrap();
        let all = with(&files, &[&main, &honest, &rogue, &worse]);
        let f = fork(look(&files[2], &all));
        let chosen = f
            .branches
            .iter()
            .position(|b| b.configs[0] == main)
            .unwrap();
        let me = SlotPayload {
            root,
            identity: Identity::from_seed(&owner.0.identity.seed()),
        };
        let merged = merge_fork(&f, chosen, end(&f, 1 - chosen), &main, &me)
            .unwrap()
            .versions;
        let members = &merged.last().unwrap().members;
        let has = |p: &Person| members.iter().any(|m| m.id() == p.id());
        assert!(has(&owner) && has(&bob) && has(&carol));
        assert!(!has(&mallory) && !has(&sock));
    }

    #[test]
    fn merge_does_not_return_whom_the_chosen_branch_removed() {
        let (owner, bob, _, files) = shared();
        let dave = Person::new(&owner.0.root);
        let m1 = add_member(&files[2], &owner.0, dave.member()).unwrap();
        let (m2, root) = rotate(&m1, &owner.0, &[dave.id()]).unwrap();
        let other = add_member(&files[2], &bob.0, dave.member()).unwrap();
        let f = fork(look(&files[2], &with(&files, &[&m1, &m2, &other])));
        let chosen = f.branches.iter().position(|b| b.configs[0] == m1).unwrap();
        let me = SlotPayload {
            root,
            identity: Identity::from_seed(&owner.0.identity.seed()),
        };
        let merged = merge_fork(&f, chosen, end(&f, 1 - chosen), &m2, &me)
            .unwrap()
            .versions;
        let members = &merged.last().unwrap().members;
        assert!(members.iter().all(|m| m.id() != dave.id()));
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
    fn merge_follows_one_way_through_a_branch() {
        let (owner, bob, mallory, files) = shared();
        let main = touch(&files[2], &owner);
        // In the other branch Mallory is revoked, and at the same time adds
        // an accomplice.
        let sock = Person::new(&owner.0.root);
        let start = touch(&files[2], &bob);
        let (revoked, _) = rotate(&start, &bob.0, &[mallory.id()]).unwrap();
        let rogue = add_member(&start, &mallory.0, sock.member()).unwrap();
        let all = with(&files, &[&main, &start, &revoked, &rogue]);
        let f = fork(look(&files[2], &all));
        let chosen = f
            .branches
            .iter()
            .position(|b| b.configs[0] == main)
            .unwrap();
        let at = |c: &Config| {
            let configs = &f.branches[1 - chosen].configs;
            (1 - chosen, configs.iter().position(|x| x == c).unwrap())
        };
        let merge = |lost| merge_fork(&f, chosen, lost, &main, &owner.0);
        let has = |m: &Merged, p: &Person| {
            let last = m.versions.last().unwrap();
            last.members.iter().any(|m| m.id() == p.id())
        };
        let m = merge(at(&revoked)).unwrap();
        assert_eq!(m.counted, 2);
        assert!(!has(&m, &mallory) && !has(&m, &sock));
        for wrong in [(1 - chosen, 9), (9, 0), (chosen, 0)] {
            assert!(merge(wrong).is_err());
        }

        // The other end afterwards: the accomplice still does not get in.
        let tip = m.versions.last().unwrap();
        let all = with(&all, &m.versions.iter().collect::<Vec<_>>());
        let f = fork(look(tip, &all));
        let me = SlotPayload {
            root: m.root,
            identity: Identity::from_seed(&owner.0.identity.seed()),
        };
        // Versions of a revoked member are not even shown.
        assert_eq!(f.own, Some(0));
        assert!(!f.branches[1].configs.contains(&rogue));
        let m = merge_fork(&f, 0, end(&f, 1), tip, &me).unwrap();
        assert!(!has(&m, &mallory) && !has(&m, &sock) && has(&m, &bob));
    }

    #[test]
    fn merge_reports_removals_it_does_not_apply() {
        let (owner, bob, mallory, files) = shared();
        let (main, root) = rotate(&files[2], &owner.0, &[mallory.id()]).unwrap();
        let eve = Person::new(&owner.0.root);
        // Mallory changes something, after that Bob removes the owner.
        let rogue = add_member(&files[2], &mallory.0, eve.member()).unwrap();
        let (after, _) = rotate(&rogue, &bob.0, &[owner.id()]).unwrap();
        let f = fork(look(&files[2], &with(&files, &[&main, &rogue, &after])));
        let chosen = f
            .branches
            .iter()
            .position(|b| b.configs[0] == main)
            .unwrap();
        let me = SlotPayload {
            root,
            identity: Identity::from_seed(&owner.0.identity.seed()),
        };
        let m = merge_fork(&f, chosen, end(&f, 1 - chosen), &main, &me).unwrap();
        assert_eq!(m.versions.len(), 1);
        assert_eq!(m.ignored_removals, [owner.id()]);
    }

    #[test]
    fn side_branch_of_the_chosen_one_bars_nobody() {
        let (owner, bob, mallory, files) = shared();
        let carol = Person::new(&owner.0.root);
        let start = touch(&files[2], &owner);
        let main = touch(&start, &owner);
        // Beside the chosen way, Mallory claims to remove Bob.
        let (rogue, _) = rotate(&start, &mallory.0, &[bob.id()]).unwrap();
        let honest = add_member(&files[2], &bob.0, carol.member()).unwrap();
        let all = with(&files, &[&start, &main, &rogue, &honest]);
        let f = fork(look(&files[2], &all));
        let chosen = f
            .branches
            .iter()
            .position(|b| b.configs[0] == start)
            .unwrap();
        let lost = end(&f, 1 - chosen);
        let m = merge_fork(&f, chosen, lost, &main, &owner.0).unwrap();
        let last = m.versions.last().unwrap();
        assert!(last.members.iter().any(|m| m.id() == carol.id()));
        // The end of the chosen way has to be in that branch.
        // What was not applied is never silent.
        assert_eq!(m.ignored_removals, [bob.id()]);
        let wrong = merge_fork(&f, chosen, lost, &honest, &owner.0);
        assert_eq!(wrong.err(), Some(FormatError::Fork));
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
}
