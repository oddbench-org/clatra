//! Forks of the configuration, and entries that are not encrypted for the
//! current epoch: of a past epoch, or of a branch that was left.

use std::collections::{BTreeMap, BTreeSet};

use clatra_core::{
    change::reseal,
    config::{Config, Rejected, verify_successor},
    entry::{EntryKind, EntryMeta},
    file::File,
    history::{Fork, OpenChanges, choose_branch, fork_at, merge_fork, open_changes},
    memory::Alarm,
    slots::{Identity, Slot, SlotPayload, SlotWay},
};
use clatra_storage::{BlockFile, Place, disk::Disk, layout::ConfigName};

use crate::{
    Content, Dir, Edit, Error, Item, Notice, Problem, Storage, Why,
    access::{configs, payload},
    write::{check_parent, new_item},
};

/// What is not encrypted for the current epoch, see [`Storage::old_entries`].
#[derive(Debug, Default)]
pub struct OldEntries {
    /// Readable, but under keys that a former member can know. See
    /// [`Storage::reencrypt`].
    pub past: Vec<(Dir, Item)>,
    /// See [`Why::OtherBranch`] and [`Storage::adopt`].
    pub other_branch: Vec<(Dir, Problem)>,
    /// Written in a branch that was left by somebody who is not a member here.
    /// Admit them with [`Storage::merge_fork`] and take it over, or discard it.
    pub outsiders: Vec<(Dir, Problem)>,
    /// Directories that could not be entered and entries waiting for a
    /// decision or not readable now: what is in them is not known.
    pub unread: usize,
    /// Content of the files in `past`, to estimate the time.
    pub bytes: u64,
    /// The directories that were read, by [`Dir::id`], with their paths from
    /// the root: names joined by `/`, and one at the end unless it is the
    /// root.
    pub paths: BTreeMap<[u8; 16], String>,
}

/// Something this member changed about their own ways in, in a branch that
/// is not followed: it is not in effect, and nothing else says so.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum OwnChange {
    /// A password was set or changed. The one from before is in effect, or
    /// none.
    Password,
    /// A recovery key was made: it opens nothing.
    RecoveryKey,
    /// A recovery key was removed: it opens the storage again.
    RecoveryKeyRemoved,
    /// A password or recovery key of this member was changed in a version
    /// that somebody else signed. Nothing of the member's own was lost, and
    /// nothing is to be done again: it is a thing to ask `signer` about.
    ByOther { signer: [u8; 32] },
    /// The keys of this device became a member there: added by another
    /// member, or by this person with the keys from before.
    Added { by: [u8; 32] },
    /// The keys of this device are removed there.
    Removed { by: [u8; 32] },
}

/// Versions of the configuration in the branches this device has left.
#[derive(Debug, Default)]
pub struct LeftVersions {
    /// How many there are.
    pub all: usize,
    /// Number and signer of those that the keys of this person do not open.
    /// What was written under them is not shown by [`Storage::old_entries`]:
    /// only somebody who was a member there can take it over.
    pub closed: Vec<(u64, [u8; 32])>,
    /// Members whom nothing but their keys opens the storage for, while
    /// one of these versions holds another way in of theirs: a password set
    /// in a branch that was left. Until they have set a new one, see
    /// [`Storage::open_after_left`], deleting the versions locks them out.
    pub waiting: Vec<[u8; 32]>,
}

/// See [`LeftVersions::waiting`].
fn waiting(current: &Config, left: &[&Config]) -> Vec<[u8; 32]> {
    let is_recipient = |slot: &Slot| matches!(slot, Slot::Recipient { .. });
    let has_way = |id: &[u8; 32]| {
        let members = left.iter().flat_map(|config| &config.members);
        let mut theirs = members.filter(|m| m.id() == *id);
        theirs.any(|m| !m.slots.iter().all(is_recipient))
    };
    let only_keys = current
        .members
        .iter()
        .filter(|m| m.slots.iter().all(is_recipient));
    only_keys.map(|m| m.id()).filter(has_way).collect()
}

impl<D: Disk, L: Disk + Clone> Storage<D, L> {
    /// Whether some member of the storage is where
    /// [`Storage::open_after_left`] is for, as far as this device can tell
    /// without a key: for a hint to somebody whose password was refused.
    /// `false` also when that cannot be read.
    pub fn is_somebody_waiting(disk: D, local: L, id: &[u8; 16]) -> bool {
        let Ok(state) = crate::state::State::open(local, id) else {
            return false;
        };
        let Ok(available) = configs(&clatra_storage::Store::new(disk)) else {
            return false;
        };
        let is_current = |c: &&Config| c.hash() == state.device().config_hash;
        let Some(current) = available.iter().find(is_current) else {
            return false;
        };
        let left = left_versions(&state.device().rejected, &available);
        !waiting(current, &left).is_empty()
    }
}

impl<D: Disk, L: Disk> Storage<D, L> {
    /// Takes branch `index` of [`Storage::fork`] and leaves the others. Only a
    /// human may decide that. If this device is on another branch, it goes
    /// back to the version before the fork and follows the chosen one: the
    /// call is the human's consent to that too.
    ///
    /// `SignedByRevoked` if anything in that branch is signed by somebody whose
    /// revocation this device has accepted, even if it is not shown: they can
    /// still sign successors of old versions. Afterwards see [`Storage::open_changes`] and [`Storage::old_entries`].
    pub fn choose_branch(&mut self, index: usize) -> Result<(), Error> {
        self.finish_changes()?;
        let fork = self.fork.clone().ok_or(Error::NotFound)?;
        let branch = fork.branches.get(index).ok_or(Error::NotFound)?;
        if fork.own != Some(index) {
            let available = configs(self.changes.store())?;
            let first = BTreeSet::from([branch.configs[0].hash()]);
            let revoked = self.revoked();
            let signers = subtree(&first, &available).into_iter().map(|c| c.signer);
            if signers.into_iter().any(|s| revoked.contains(&s)) {
                return Err(Error::SignedByRevoked);
            }
        }
        let (device, config) = choose_branch(self.state.device(), &self.config, &fork, index)?;
        if !self.move_to(config, device)? {
            return Err(Error::ConfigDamaged);
        }
        self.refresh()
    }

    /// Changes of access made in the branches this device has left that the
    /// configuration now does not have: who was added or removed there, and by
    /// whom. Show them to a human, who decides with [`Storage::merge_fork`].
    /// Every branch left counts, not only the latest, as long as its versions
    /// are in the storage: nothing once they are removed.
    ///
    /// Somebody who was removed on the way to the current version is not
    /// listed as added: that was decided here.
    pub fn open_changes(&self) -> Result<OpenChanges, Error> {
        match self.left_fork()? {
            Some(fork) => {
                let mut open = open_changes(&fork, &self.config)?;
                let gone = self.removed_since(&fork.ancestor)?;
                open.additions.retain(|a| !gone.contains(&a.member.id()));
                Ok(open)
            }
            None => Ok(OpenChanges {
                additions: Vec::new(),
                removals: Vec::new(),
            }),
        }
    }

    /// Starts a new epoch without the members in `remove`, then adds those in
    /// `admit`, both out of [`Storage::open_changes`]. Do it after a branch
    /// with another root was left, even with nothing to carry over: what was
    /// written there is then taken over into an epoch that branch never knew.
    ///
    /// `MembersChanged` as for [`Storage::revoke`]. If this fails half way,
    /// call [`Storage::open_changes`] again and go on with what is left.
    pub fn merge_fork(&mut self, remove: &[[u8; 32]], admit: &[[u8; 32]]) -> Result<(), Error> {
        self.settle_with_same_members()?;
        let fork = self.left_fork()?.ok_or(Error::NotFound)?;
        let (versions, _) = merge_fork(&fork, &self.config, &self.me, remove, admit)?;
        for next in &versions {
            self.publish(next)?;
        }
        Ok(())
    }

    /// Walks the whole tree for entries that are not encrypted for the
    /// current epoch, and counts what it cannot look into. It reads every
    /// directory, so it takes a while. Of the
    /// entries of one file in a branch left only the newest is listed: the
    /// others are traces of a move and hide once it is taken over.
    pub fn old_entries(&mut self) -> Result<OldEntries, Error> {
        let root = self.root();
        self.old_entries_in(&root, "")
    }

    /// As [`Storage::old_entries`], for one directory and what is below it:
    /// after [`Storage::adopt`] has taken over a directory, its content
    /// shows up there. `path` is that of `dir` as in [`OldEntries::paths`].
    pub fn old_entries_in(&mut self, dir: &Dir, path: &str) -> Result<OldEntries, Error> {
        let mut found = OldEntries::default();
        let mut dirs = vec![(dir.clone(), path.to_owned())];
        let mut other = Vec::new();
        while let Some((dir, path)) = dirs.pop() {
            if found.paths.contains_key(dir.id()) {
                continue;
            }
            let listing = self.list(&dir)?;
            for item in listing.items {
                if item.meta.kind() == EntryKind::Directory {
                    match self.enter(&dir, &item) {
                        Ok(inner) => dirs.push((inner, format!("{path}{}/", item.name))),
                        Err(_) => found.unread += 1,
                    }
                }
                if item.entry.header.epoch < self.config.epoch {
                    if item.meta.kind() == EntryKind::File {
                        found.bytes += item.entry.header.plain_len;
                    }
                    found.past.push((dir.clone(), item));
                }
            }
            for problem in listing.problems {
                match problem.why {
                    Why::OtherBranch => {
                        let key = self.version_of(&dir, &problem);
                        other.push((key, dir.clone(), problem));
                    }
                    Why::Alarm(_)
                    | Why::FormerMember { .. }
                    | Why::NewerConfig
                    | Why::Io(_)
                    | Why::NotHere => found.unread += 1,
                    Why::Invalid(_) if self.is_in_branch(&dir, &problem) => {
                        found.outsiders.push((dir.clone(), problem));
                    }
                    Why::Invalid(_) | Why::Foreign => {}
                }
            }
            found.paths.insert(*dir.id(), path);
        }
        // The newest first, then one per file.
        other.sort_by_key(|(key, ..)| key.map(|(id, version)| (id, std::cmp::Reverse(version))));
        let mut files = BTreeSet::new();
        for (key, dir, problem) in other {
            if key.is_none_or(|(id, _)| files.insert(id)) {
                found.other_branch.push((dir, problem));
            }
        }
        Ok(found)
    }

    /// Encrypts an entry of a past epoch again under a new key of the current
    /// one. A file is written anew, see [`Storage::commit`] for `max_bytes`;
    /// it keeps its time.
    pub fn reencrypt(&mut self, dir: &Dir, item: &Item, max_bytes: u64) -> Result<Item, Error> {
        if item.entry.header.epoch == self.config.epoch {
            return Ok(item.clone());
        }
        if let EntryMeta::File { mtime_ms, .. } = item.meta {
            let mut edit = self.edit_file(dir, item)?;
            return self.commit(&mut edit, mtime_ms, max_bytes);
        }
        check_parent(dir, item)?;
        self.finish_changes()?;
        let file_id = item.entry.header.file_id;
        self.check_current(&file_id, &item.hash)?;
        let (enc_name, _) = self.disk_name(dir, &item.name)?;
        let target = self.target_at(&file_id, dir, &enc_name, 0);
        let entry = reseal(&target, &item.entry, &item.meta)?;
        let meta = item.meta.clone();
        self.put_in_place(dir, &item.disk_name, &item.name, item.hash, entry, meta)
    }

    /// Takes over an entry written in a branch that was left, see
    /// [`Why::OtherBranch`]: encrypts it for the current epoch. A file is
    /// written anew, see [`Storage::commit`] for `max_bytes`. The content of a
    /// directory shows up as further such entries.
    ///
    /// `Changed` if the entry is not the one shown any more, `Alarm` if this
    /// device knows a newer state of it, and `Unsettled` if its epoch is newer
    /// than the current one: start a new epoch with [`Storage::merge_fork`].
    pub fn adopt(&mut self, dir: &Dir, problem: &Problem, max_bytes: u64) -> Result<Item, Error> {
        self.finish_changes()?;
        let bytes = self
            .changes
            .store()
            .read_entry(dir.id(), &problem.disk_name)?;
        let ((entry, name, meta, hash), index) =
            self.open_other(dir, &problem.disk_name, &bytes)?;
        if problem.hash != Some(hash) {
            return Err(clatra_storage::Error::Changed.into());
        }
        if entry.header.epoch > self.config.epoch {
            return Err(Error::Unsettled);
        }
        // As for any entry: a name used before is shown, nothing more.
        match self.state.memory().check(&entry, &meta) {
            Ok(()) => {}
            Err(Alarm::Reused) => self.notices.push(Notice::Reused {
                dir: dir.clone(),
                name: name.clone(),
            }),
            Err(alarm) => return Err(Error::Alarm(alarm)),
        }
        let file_id = entry.header.file_id;
        let (enc_name, _) = self.disk_name(dir, &name)?;
        let EntryMeta::File { mtime_ms, .. } = meta else {
            let target = self.target_at(&file_id, dir, &enc_name, 0);
            let new = reseal(&target, &entry, &meta)?;
            return self.put_in_place(dir, &problem.disk_name, &name, hash, new, meta);
        };
        let (config, me) = &self.branches[index];
        let file = File::open(config, &me.root, &entry)?;
        let content = Content {
            file,
            blocks: BlockFile {
                file_id,
                sealed_len: self.sealed_len()?,
            },
            plain_len: entry.header.plain_len,
        };
        let mut edit = Edit {
            content,
            dir: dir.clone(),
            name,
            enc_name,
            disk_name: problem.disk_name.clone(),
            current: Some(hash),
            version: entry.header.version,
        };
        // So that the commit finds it in effect, as it is.
        self.state.accept(&entry, &meta);
        self.commit(&mut edit, mtime_ms, max_bytes)
    }

    /// Deletes the versions of the branches this device has left, the last
    /// ones first, so that what is left never looks like a gap. Only when no
    /// fork waits and nothing written there is left to take over, see
    /// [`Storage::old_entries`]: `NotEmpty` otherwise, also while anything
    /// there could not be looked into. A device still on such
    /// a branch can no longer open the storage, so ask first whether all of
    /// them have moved. Returns how many versions were deleted.
    ///
    /// `OnlyWayIn` with the members of [`LeftVersions::waiting`] that are not
    /// in `given_up`, if there are any: nobody is locked out by the way.
    pub fn remove_left_branches(&mut self, given_up: &[[u8; 32]]) -> Result<usize, Error> {
        self.settle()?;
        let old = self.old_entries()?;
        if !old.other_branch.is_empty() || !old.outsiders.is_empty() || old.unread > 0 {
            return Err(Error::NotEmpty);
        }
        let available = configs(self.changes.store())?;
        let mut left = left_versions(&self.state.device().rejected, &available);
        let mut needed = waiting(&self.config, &left);
        needed.retain(|id| !given_up.contains(id));
        if !needed.is_empty() {
            return Err(Error::OnlyWayIn(needed));
        }
        left.sort_by_key(|c| std::cmp::Reverse(c.seq));
        let store = self.changes.store();
        for config in &left {
            store.remove_config(&ConfigName::new(config.seq, &config.hash()))?;
        }
        self.refresh()?;
        Ok(left.len())
    }

    /// What this member changed about their own ways in, in branch `index` of
    /// [`Storage::fork`]. It is lost if another branch is taken.
    pub fn own_changes_in(&self, index: usize) -> Result<Vec<OwnChange>, Error> {
        let fork = self.fork.as_ref().ok_or(Error::NotFound)?;
        let branch = fork.branches.get(index).ok_or(Error::NotFound)?;
        let available = configs(self.changes.store())?;
        let me = self.me.identity.id();
        Ok(own_changes(&me, branch.configs.iter(), &available))
    }

    /// As [`Storage::own_changes_in`], for all the branches this device has
    /// left, as long as their versions are in the storage. A change that was
    /// made again since is still listed: from the files it cannot be told.
    pub fn own_changes_left(&self) -> Result<Vec<OwnChange>, Error> {
        let available = configs(self.changes.store())?;
        let left = left_versions(&self.state.device().rejected, &available);
        let me = self.me.identity.id();
        Ok(own_changes(&me, left.into_iter(), &available))
    }

    /// Everybody removed in a version between `ancestor` and the current one.
    fn removed_since(&self, ancestor: &Config) -> Result<BTreeSet<[u8; 32]>, Error> {
        let available = configs(self.changes.store())?;
        let by_hash: BTreeMap<_, _> = available.iter().map(|c| (c.hash(), c)).collect();
        let first = ancestor.hash();
        let mut gone = BTreeSet::new();
        let mut config = &self.config;
        while config.hash() != first {
            let Some(before) = config.prev_hash.and_then(|h| by_hash.get(&h).copied()) else {
                break;
            };
            let stay: BTreeSet<_> = config.members.iter().map(|m| m.id()).collect();
            let ids = before.members.iter().map(|m| m.id());
            gone.extend(ids.filter(|id| !stay.contains(id)));
            config = before;
        }
        Ok(gone)
    }

    /// What [`Storage::remove_left_branches`] would delete. Look at
    /// [`LeftVersions::closed`] first.
    pub fn left_versions(&self) -> Result<LeftVersions, Error> {
        let available = configs(self.changes.store())?;
        let left = left_versions(&self.state.device().rejected, &available);
        let open = self.open_branches(&available);
        let open: BTreeSet<_> = open.iter().map(|(config, _)| config.hash()).collect();
        let closed = left.iter().filter(|c| !open.contains(&c.hash()));
        Ok(LeftVersions {
            all: left.len(),
            closed: closed.map(|c| (c.seq, c.signer)).collect(),
            waiting: waiting(&self.config, &left),
        })
    }

    /// The file and version of an entry of a branch left.
    fn version_of(&self, dir: &Dir, problem: &Problem) -> Option<([u8; 16], u64)> {
        let store = self.changes.store();
        let bytes = store.read_entry(dir.id(), &problem.disk_name).ok()?;
        let ((entry, ..), _) = self.open_other(dir, &problem.disk_name, &bytes).ok()?;
        Some((entry.header.file_id, entry.header.version))
    }

    /// Whether an entry opens with a version of a branch left.
    fn is_in_branch(&self, dir: &Dir, problem: &Problem) -> bool {
        let store = self.changes.store();
        let Ok(bytes) = store.read_entry(dir.id(), &problem.disk_name) else {
            return false;
        };
        self.open_in_branch(dir, &problem.disk_name, &bytes).is_ok()
    }

    /// Members this device has accepted the revocation of.
    fn revoked(&self) -> BTreeSet<[u8; 32]> {
        let members: BTreeSet<_> = self.config.members.iter().map(|m| m.id()).collect();
        let former = self.former.keys().copied();
        former.filter(|id| !members.contains(id)).collect()
    }

    /// The versions of the branches left that this person can open.
    pub(crate) fn open_branches(&self, available: &[Config]) -> Vec<(Config, SlotPayload)> {
        let left = left_versions(&self.state.device().rejected, available);
        let open = |config: &Config| {
            let identity = Identity::from_seed(&self.me.identity.seed());
            let me = payload(config, identity).ok()?;
            config.open(&me).ok()?;
            Some((config.clone(), me))
        };
        left.into_iter().filter_map(open).collect()
    }

    /// The fork at the earliest branch this device has left and whose versions
    /// are still in the storage, made again from them. Branches left later
    /// hang off the own one, so every one of them is in it: a later fork
    /// about something else must not hide what an earlier one left open. `ConfigDamaged` if that branch is there, but
    /// the fork cannot be made again: nothing must look decided then.
    fn left_fork(&self) -> Result<Option<Fork>, Error> {
        let available = configs(self.changes.store())?;
        let by_hash: BTreeMap<_, _> = available.iter().map(|c| (c.hash(), c)).collect();
        let rejected = &self.state.device().rejected;
        // Only a branch off the way to the current version: one rejected
        // inside a branch that was left later is no longer a choice here.
        let mut path = BTreeSet::new();
        let mut config = Some(&self.config);
        while let Some(c) = config {
            path.insert(c.hash());
            config = c.prev_hash.and_then(|h| by_hash.get(&h).copied());
        }
        let left = rejected.keys().filter_map(|hash| by_hash.get(hash));
        let left = left.filter(|c| c.prev_hash.is_some_and(|h| path.contains(&h)));
        let Some(first) = left.min_by_key(|c| c.seq) else {
            return Ok(None);
        };
        let ancestor = first.prev_hash.and_then(|h| by_hash.get(&h));
        let ancestor = ancestor.ok_or(Error::ConfigDamaged)?;
        fork_at(ancestor, &self.config, &available).map_err(|_| Error::ConfigDamaged)
    }

    fn put_in_place(
        &mut self,
        dir: &Dir,
        disk_name: &str,
        name: &str,
        hash: [u8; 32],
        entry: clatra_core::entry::EntryFile,
        meta: EntryMeta,
    ) -> Result<Item, Error> {
        self.state.reserve(&entry)?;
        let place = Place {
            dir_id: *dir.id(),
            name: disk_name,
            current: Some(hash),
            file_id: entry.header.file_id,
        };
        let bytes = entry.encode();
        self.changes.put(&place, &bytes)?;
        self.remember(&entry, &meta)?;
        Ok(new_item(name, disk_name.into(), entry, meta, &bytes))
    }
}

/// The ways in among the slots that are more than the keys themselves, see
/// [`Slot::way`]: all of them, or the recovery keys, or the others.
fn ways(slots: &[Slot], is_recovery: Option<bool>) -> BTreeSet<SlotWay> {
    let ways = slots.iter().map(Slot::way);
    let ways = ways.filter(|way| *way != SlotWay::Recipient);
    ways.filter(|way| is_recovery.is_none_or(|r| way.is_recovery() == r))
        .collect()
}

/// What the versions change about how the member `me` opens the storage:
/// each compared with the one before it, by everything of a slot but its
/// root, and put down to the signer of that version. It is told to a human
/// and decides nothing, so it needs no memory from version to version.
fn own_changes<'a>(
    me: &[u8; 32],
    versions: impl Iterator<Item = &'a Config>,
    available: &[Config],
) -> Vec<OwnChange> {
    let by_hash: BTreeMap<_, _> = available.iter().map(|c| (c.hash(), c)).collect();
    let mine = |c: &Config| c.members.iter().find(|m| m.id() == *me).cloned();
    let mut found = BTreeSet::new();
    for config in versions {
        let Some(before) = config.prev_hash.and_then(|h| by_hash.get(&h).copied()) else {
            continue;
        };
        let (old, new) = match (mine(before), mine(config)) {
            (None, None) => continue,
            (Some(old), Some(new)) => (old, new),
            (None, Some(_)) => {
                found.insert(OwnChange::Added { by: config.signer });
                continue;
            }
            (Some(_), None) => {
                found.insert(OwnChange::Removed { by: config.signer });
                continue;
            }
        };
        // A rotation by somebody else changes only the sealed roots, and is
        // no change of a way in. Another salt or kind is one.
        let sort = |is_recovery| {
            let side = |slots: &[Slot]| ways(slots, Some(is_recovery));
            (side(&old.slots), side(&new.slots))
        };
        let ((old_usual, new_usual), (old_keys, new_keys)) = (sort(false), sort(true));
        // Only what this person signed is theirs to do again.
        if config.signer != *me {
            if old_usual != new_usual || old_keys != new_keys {
                found.insert(OwnChange::ByOther {
                    signer: config.signer,
                });
            }
            continue;
        }
        if old_usual != new_usual {
            found.insert(OwnChange::Password);
        }
        if !new_keys.is_subset(&old_keys) {
            found.insert(OwnChange::RecoveryKey);
        } else if new_keys != old_keys {
            found.insert(OwnChange::RecoveryKeyRemoved);
        }
    }
    found.into_iter().collect()
}

/// The versions that follow a branch this device has left, each a valid
/// successor of the one before it.
pub(crate) fn left_versions<'a>(rejected: &Rejected, available: &'a [Config]) -> Vec<&'a Config> {
    subtree(&rejected.keys().copied().collect(), available)
}

/// The versions with these hashes and what follows them, each a valid
/// successor of the one before it, in order.
fn subtree<'a>(first: &BTreeSet<[u8; 32]>, available: &'a [Config]) -> Vec<&'a Config> {
    let by_hash: BTreeMap<_, _> = available.iter().map(|c| (c.hash(), c)).collect();
    let mut sorted: Vec<_> = by_hash.values().copied().collect();
    sorted.sort_by_key(|c| c.seq);
    let mut left = BTreeSet::new();
    let mut found = Vec::new();
    for config in sorted {
        let Some(prev) = config.prev_hash else {
            continue;
        };
        let hash = config.hash();
        let is_left = first.contains(&hash) || left.contains(&prev);
        let parent = by_hash.get(&prev);
        if is_left && parent.is_some_and(|p| verify_successor(p, config).is_ok()) {
            left.insert(hash);
            found.push(config);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use clatra_core::{
        config::rotate,
        types::{FormatError, Suite},
    };

    use super::*;
    use clatra_storage::testing::TestDisk;

    use crate::{
        Key, Notice,
        state::State,
        testing::{Person, Test, World, put_config},
    };

    fn write(s: &mut Test<'_>, dir: &Dir, name: &str, content: &[u8]) {
        let mut edit = match s.get(dir, name) {
            Ok(item) => s.edit_file(dir, &item).unwrap(),
            Err(_) => s.create_file(dir, name).unwrap(),
        };
        s.write(&mut edit, 0, content).unwrap();
        s.commit(&mut edit, 7, u64::MAX).unwrap();
    }

    fn read(s: &mut Test<'_>, dir: &Dir, name: &str) -> Vec<u8> {
        let item = s.get(dir, name).unwrap();
        let content = s.open_file(&item).unwrap();
        s.read(&content, 0, 100).unwrap()
    }

    fn branch_of(s: &Test<'_>, config: &Config) -> usize {
        let fork = s.fork().expect("a fork");
        let hash = config.hash();
        let first = |b: &clatra_core::history::Branch| b.configs[0].hash();
        fork.branches.iter().position(|b| first(b) == hash).unwrap()
    }

    fn whys(s: &mut Test<'_>, dir: &Dir) -> Vec<String> {
        let problems = s.list(dir).unwrap().problems;
        problems.iter().map(|p| format!("{:?}", p.why)).collect()
    }

    /// A member can sign a version that changes how another one opens the
    /// storage. That is not the other one's doing, and nothing to do again.
    /// A member can sign a version that changes how another one opens the
    /// storage: with another slot, or with the same one under another salt
    /// or kind, which the password no longer opens. That is not the other
    /// one's doing, and nothing to do again.
    #[test]
    fn change_of_own_slots_is_attributed_to_whoever_signed_it() {
        use clatra_core::{
            config::replace_slots,
            slots::{Argon2Params, seal_password_slot, seal_recovery_slot},
        };
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let _b = bob.join(&world, &mut a);
        let suite = Suite::from_id(a.config().suite_id).unwrap();
        let params = Argon2Params {
            m_kib: Argon2Params::MIN_M_KIB,
            t: Argon2Params::MIN_T,
            p: 1,
            salt: [9; 16],
        };
        let first = params.clone();
        a.replace_slots(|me| Ok(vec![seal_password_slot(suite, "first", None, first, me)?]))
            .unwrap();
        let base = a.config().clone();
        let me = a.me.identity.id();
        let history = configs(a.changes.store()).unwrap();
        let with = |more: &[&Config]| -> Vec<Config> {
            let more = more.iter().map(|c| (*c).clone());
            history.iter().cloned().chain(more).collect()
        };
        let alice = |c: &Config| -> Vec<Slot> {
            let mine = c.members.iter().find(|m| m.id() == me);
            mine.unwrap().slots.clone()
        };
        let by_bob = OwnChange::ByOther { signer: bob.id() };

        let slot = seal_password_slot(suite, "another", None, params, &a.me).unwrap();
        let own = replace_slots(&base, &a.me, vec![slot]).unwrap();
        let found = own_changes(&me, [&own].into_iter(), &with(&[&own]));
        assert_eq!(found, [OwnChange::Password]);
        // The same change with the name of Bob under it. The signature is
        // not what is looked at here.
        let mut planted = own.clone();
        planted.signer = bob.id();
        let found = own_changes(&me, [&planted].into_iter(), &with(&[&planted]));
        assert_eq!(found, [by_bob]);
        // Alice signs something else after it, a rotation here: her version
        // says nothing new about her ways in, though the roots differ.
        let (after, _) = rotate(&planted, &a.me, &[]).unwrap();
        let available = with(&[&planted, &after]);
        let found = own_changes(&me, [&planted, &after].into_iter(), &available);
        assert_eq!(found, [by_bob]);

        let real = alice(&base);
        let other_salt = match real[0].clone() {
            Slot::Password {
                mut params,
                wrapped,
                root,
            } => {
                params.salt = [8; 16];
                Slot::Password {
                    params,
                    wrapped,
                    root,
                }
            }
            slot => panic!("{slot:?}"),
        };
        let other_kind = match real[0].clone() {
            Slot::Password { wrapped, root, .. } => Slot::Keyfile { wrapped, root },
            slot => panic!("{slot:?}"),
        };
        for changed in [other_salt, other_kind] {
            let mut planted = replace_slots(&base, &a.me, vec![changed.clone()]).unwrap();
            planted.signer = bob.id();
            // Alice then makes a recovery key, and keeps what else is there.
            let key = clatra_core::Secret::random();
            let recovery = seal_recovery_slot(suite, &key, &a.me);
            let hers = replace_slots(&planted, &a.me, vec![changed, recovery]).unwrap();
            let available = with(&[&planted, &hers]);
            let found = own_changes(&me, [&planted, &hers].into_iter(), &available);
            assert_eq!(found, [OwnChange::RecoveryKey, by_bob]);
        }

        // Bob himself was added by Alice, which is the ordinary way.
        let his = own_changes(&bob.id(), history.iter(), &history);
        assert!(his.contains(&OwnChange::Added { by: me }), "{his:?}");
        let by_other = |change: &OwnChange| matches!(change, OwnChange::ByOther { .. });
        assert!(!his.iter().any(by_other), "{his:?}");
    }

    /// Bob set his only password in a branch that is then left. Until he
    /// has set one in the branch that was taken, that password still leads
    /// to his keys, and to nothing else; afterwards nothing of the branch
    /// that was left opens anything.
    #[test]
    fn password_of_a_left_branch_opens_only_for_who_has_nothing_else() {
        use clatra_core::{
            config::replace_slots,
            slots::{Argon2Params, seal_password_slot, seal_recovery_slot},
        };
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let mut b = bob.join(&world, &mut a);
        let base = a.config().clone();
        let suite = Suite::from_id(base.suite_id).unwrap();
        let params = |salt| Argon2Params {
            m_kib: Argon2Params::MIN_M_KIB,
            t: Argon2Params::MIN_T,
            p: 1,
            salt: [salt; 16],
        };
        let recovery = clatra_core::Secret::random();
        let slots = vec![
            seal_password_slot(suite, "of the left one", None, params(1), &b.me).unwrap(),
            seal_recovery_slot(suite, &recovery, &b.me),
        ];
        let by_b = replace_slots(&base, &b.me, slots).unwrap();
        let (by_a, _) = rotate(&base, &a.me, &[]).unwrap();
        put_config(&world, &by_b);
        b.refresh().unwrap();
        put_config(&world, &by_a);
        b.refresh().unwrap();
        b.choose_branch(branch_of(&b, &by_a)).unwrap();
        drop(b);

        let password = |password| Key::Password {
            password,
            keyfile: None,
            max_memory_kib: 1 << 20,
            max_attempts: crate::USUAL_ATTEMPTS,
        };
        let id = base.vault_id;
        let open = |key: &Key| Storage::open(&world.disk, &bob.local, &id, key);
        let after_left = |key: &Key| Storage::open_after_left(&world.disk, &bob.local, &id, key);
        let wrong = |opened: Result<Test<'_>, Error>| matches!(opened, Err(Error::WrongKey));
        let refused = |opened: Result<_, Error>| {
            matches!(
                opened.map(|_: crate::AfterLeft<_, _>| ()),
                Err(Error::WrongKey)
            )
        };
        assert!(wrong(open(&password("of the left one"))));
        assert!(wrong(open(&Key::Recovery(&recovery))));
        // Not with a recovery key, which may have been removed since, and
        // not with another password.
        assert!(refused(after_left(&Key::Recovery(&recovery))));
        assert!(refused(after_left(&password("another"))));
        let mut b = after_left(&password("of the left one")).unwrap();
        b.set_ways(|me| Ok(vec![seal_password_slot(suite, "new", None, params(2), me)?]))
            .unwrap();
        let b = b.into_storage().unwrap();
        assert_eq!(b.own_id(), bob.id());
        drop(b);
        // He has a way in now, so the branch that was left gives none.
        assert!(refused(after_left(&password("of the left one"))));
        assert!(wrong(open(&password("of the left one"))));
        assert!(wrong(open(&Key::Recovery(&recovery))));
        open(&password("new")).unwrap();
    }

    /// A human types a new password for minutes. A password set on another
    /// device meanwhile is not replaced, neither on the way in with the void
    /// one nor right after choosing; and what happened meanwhile is told.
    #[test]
    fn new_ways_do_not_replace_what_another_device_has_set_meanwhile() {
        use clatra_core::{
            config::{add_member, replace_slots},
            slots::{Argon2Params, seal_password_slot},
        };
        for after_left in [true, false] {
            let (world, bob, carol) = (World::new(), Person::new(), Person::new());
            let mut a = world.create();
            let mut b = bob.join(&world, &mut a);
            let base = a.config().clone();
            let suite = Suite::from_id(base.suite_id).unwrap();
            let params = |salt| Argon2Params {
                m_kib: Argon2Params::MIN_M_KIB,
                t: Argon2Params::MIN_T,
                p: 1,
                salt: [salt; 16],
            };
            let slot = seal_password_slot(suite, "of the left one", None, params(1), &b.me);
            let by_b = replace_slots(&base, &b.me, vec![slot.unwrap()]).unwrap();
            let (by_a, root) = rotate(&base, &a.me, &[]).unwrap();
            put_config(&world, &by_b);
            b.refresh().unwrap();
            put_config(&world, &by_a);
            b.refresh().unwrap();
            b.choose_branch(branch_of(&b, &by_a)).unwrap();
            let me = |identity: &Identity| SlotPayload {
                root: clatra_core::Secret::from_bytes(*root.expose()),
                identity: Identity::from_seed(&identity.seed()),
            };
            // Alice adds somebody before he comes back.
            let member = clatra_core::config::Member {
                slots: vec![clatra_core::slots::seal_recipient_slot(
                    suite,
                    &carol.identity.kem.public_key(),
                    &root,
                )],
                ..by_a.members[0].clone()
            };
            let member = clatra_core::config::Member {
                verifying_key: carol.identity.signing.verifying_key(),
                kem_public: carol.identity.kem.public_key(),
                ..member
            };
            let with_carol = add_member(&by_a, &me(&world.identity()), member).unwrap();
            put_config(&world, &with_carol);
            let key = Key::Password {
                password: "of the left one",
                keyfile: None,
                max_memory_kib: 1 << 20,
                max_attempts: crate::USUAL_ATTEMPTS,
            };
            let id = base.vault_id;
            let mut limbo = match after_left {
                true => {
                    drop(b);
                    let mut opened =
                        Storage::open_after_left(&world.disk, &bob.local, &id, &key).unwrap();
                    let notices = opened.take_notices();
                    assert!(
                        matches!(notices[..], [Notice::Members { .. }]),
                        "{notices:?}"
                    );
                    Err(opened)
                }
                false => Ok(b),
            };
            // Meanwhile, on his other device.
            let slot =
                seal_password_slot(suite, "other device", None, params(2), &me(&bob.identity));
            let set = replace_slots(&with_carol, &me(&bob.identity), vec![slot.unwrap()]).unwrap();
            put_config(&world, &set);

            let late = |me: &SlotPayload| {
                Ok(vec![seal_password_slot(
                    suite,
                    "late",
                    None,
                    params(3),
                    me,
                )?])
            };
            let refused = match &mut limbo {
                Ok(storage) => storage.set_first_ways(late),
                Err(opened) => opened.set_ways(late),
            };
            assert!(matches!(refused, Err(Error::WrongKey)), "{after_left}");
            match limbo {
                Err(opened) => {
                    let given = opened.into_storage().map(|_| ());
                    assert!(matches!(given, Err(Error::WrongKey)));
                }
                Ok(storage) => drop(storage),
            }
            let other = Key::Password {
                password: "other device",
                keyfile: None,
                max_memory_kib: 1 << 20,
                max_attempts: crate::USUAL_ATTEMPTS,
            };
            let opened = Storage::open(&world.disk, &bob.local, &id, &other).unwrap();
            assert_eq!(opened.config().hash(), set.hash());
        }
    }

    /// The password of the branch that was left is good for nothing once
    /// its owner has another way in, also if this device has not seen that
    /// yet; nor while a newer fork waits. Then nothing is changed here.
    #[test]
    fn void_password_does_not_open_once_a_new_one_is_in_the_folder() {
        use clatra_core::{
            config::replace_slots,
            slots::{Argon2Params, seal_password_slot},
        };
        use clatra_storage::disk::Disk;
        for with_fork in [false, true] {
            let (world, bob) = (World::new(), Person::new());
            let mut a = world.create();
            let mut b = bob.join(&world, &mut a);
            let base = a.config().clone();
            let suite = Suite::from_id(base.suite_id).unwrap();
            let params = |salt| Argon2Params {
                m_kib: Argon2Params::MIN_M_KIB,
                t: Argon2Params::MIN_T,
                p: 1,
                salt: [salt; 16],
            };
            let slot = seal_password_slot(suite, "of the left one", None, params(1), &b.me);
            let by_b = replace_slots(&base, &b.me, vec![slot.unwrap()]).unwrap();
            let (by_a, root) = rotate(&base, &a.me, &[]).unwrap();
            put_config(&world, &by_b);
            b.refresh().unwrap();
            put_config(&world, &by_a);
            b.refresh().unwrap();
            b.choose_branch(branch_of(&b, &by_a)).unwrap();
            drop(b);
            // What another device does meanwhile, in the branch that was
            // taken.
            let me = |root: &clatra_core::Secret<32>, identity: &Identity| SlotPayload {
                root: clatra_core::Secret::from_bytes(*root.expose()),
                identity: Identity::from_seed(&identity.seed()),
            };
            if with_fork {
                let alice = me(&root, &world.identity());
                for _ in 0..2 {
                    put_config(&world, &rotate(&by_a, &alice, &[]).unwrap().0);
                }
            } else {
                let bob = me(&root, &bob.identity);
                let slot = seal_password_slot(suite, "new", None, params(2), &bob).unwrap();
                put_config(&world, &replace_slots(&by_a, &bob, vec![slot]).unwrap());
            }

            let log = format!("{}/state.log", State::<&TestDisk>::dir(&base.vault_id));
            let before = bob.local.read(&log, u64::MAX).unwrap();
            let key = Key::Password {
                password: "of the left one",
                keyfile: None,
                max_memory_kib: 1 << 20,
                max_attempts: crate::USUAL_ATTEMPTS,
            };
            let opened =
                Storage::open_after_left(&world.disk, &bob.local, &base.vault_id, &key).map(|_| ());
            match with_fork {
                true => assert!(matches!(opened, Err(Error::Unsettled)), "fork"),
                false => assert!(matches!(opened, Err(Error::WrongKey)), "new password"),
            }
            assert_eq!(bob.local.read(&log, u64::MAX).unwrap(), before);
        }
    }

    /// Bob's only password is in a branch that was left. Deleting its
    /// versions would lock him out, so that is refused until he has set a
    /// new one, or until it is said that he is given up.
    #[test]
    fn left_versions_stay_while_they_are_the_only_way_in_of_a_member() {
        use clatra_core::{
            config::replace_slots,
            slots::{Argon2Params, seal_password_slot},
        };
        for returns in [true, false] {
            let (world, bob) = (World::new(), Person::new());
            let mut a = world.create();
            let mut b = bob.join(&world, &mut a);
            let base = a.config().clone();
            let suite = Suite::from_id(base.suite_id).unwrap();
            let params = |salt| Argon2Params {
                m_kib: Argon2Params::MIN_M_KIB,
                t: Argon2Params::MIN_T,
                p: 1,
                salt: [salt; 16],
            };
            let slot = seal_password_slot(suite, "of the left one", None, params(1), &b.me);
            let by_b = replace_slots(&base, &b.me, vec![slot.unwrap()]).unwrap();
            let (by_a, _) = rotate(&base, &a.me, &[]).unwrap();
            put_config(&world, &by_b);
            put_config(&world, &by_a);
            b.refresh().unwrap();
            b.choose_branch(branch_of(&b, &by_a)).unwrap();
            a.refresh().unwrap();
            a.choose_branch(branch_of(&a, &by_a)).unwrap();

            assert_eq!(a.left_versions().unwrap().waiting, [bob.id()]);
            let refused = a.remove_left_branches(&[]);
            assert!(matches!(refused, Err(Error::OnlyWayIn(who)) if who == [bob.id()]));
            if returns {
                b.set_first_ways(|me| {
                    Ok(vec![seal_password_slot(suite, "new", None, params(2), me)?])
                })
                .unwrap();
                a.refresh().unwrap();
                assert!(a.left_versions().unwrap().waiting.is_empty());
                assert_eq!(a.remove_left_branches(&[]).unwrap(), 1);
            } else {
                assert_eq!(a.remove_left_branches(&[bob.id()]).unwrap(), 1);
            }
        }
    }

    #[test]
    fn left_branch_is_merged_and_its_entries_taken_over() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        drop(carol.join(&world, &mut a));
        b.refresh().unwrap();

        // At the same moment Alice removes Carol and Bob starts a new epoch.
        let base = a.config().clone();
        let (by_a, _) = rotate(&base, &a.me, &[carol.id()]).unwrap();
        let (by_b, _) = rotate(&base, &b.me, &[]).unwrap();
        put_config(&world, &by_b);
        b.refresh().unwrap();
        assert_eq!(b.config().hash(), by_b.hash());
        write(&mut b, &root, "by bob", b"1");
        let dir = b.create_dir(&root, "dir", 5).unwrap();
        let dir = b.enter(&root, &dir).unwrap();
        write(&mut b, &dir, "inner", b"2");
        put_config(&world, &by_a);

        a.refresh().unwrap();
        assert!(a.fork().unwrap().automatic.is_none());
        a.choose_branch(branch_of(&a, &by_a)).unwrap();
        assert!(a.fork().is_none());
        assert_eq!(a.config().hash(), by_a.hash());
        assert_eq!(whys(&mut a, &root), ["OtherBranch", "OtherBranch"]);
        assert!(matches!(a.get(&root, "by bob"), Err(Error::OtherBranch)));

        // Bob goes back to the version before the fork.
        b.refresh().unwrap();
        let own = b.fork().unwrap().own;
        assert_eq!(own, Some(branch_of(&b, &by_b)));
        b.choose_branch(branch_of(&b, &by_a)).unwrap();
        assert_eq!(b.config().hash(), by_a.hash());

        // Carol's removal is in the chosen branch already.
        let open = a.open_changes().unwrap();
        assert!(open.additions.is_empty() && open.removals.is_empty());
        assert!(matches!(a.remove_left_branches(&[]), Err(Error::NotEmpty)));
        a.merge_fork(&[], &[]).unwrap();
        assert_eq!(a.config().epoch, 2);

        let old = a.old_entries().unwrap();
        assert_eq!(old.other_branch.len(), 2);
        for (dir, problem) in &old.other_branch {
            a.adopt(dir, problem, u64::MAX).unwrap();
        }
        let old = a.old_entries().unwrap();
        assert_eq!(old.other_branch.len(), 1);
        let (inner_dir, problem) = &old.other_branch[0];
        a.adopt(inner_dir, problem, u64::MAX).unwrap();
        assert_eq!(read(&mut a, &root, "by bob"), b"1");
        assert_eq!(read(&mut a, &dir, "inner"), b"2");
        let item = a.get(&root, "by bob").unwrap();
        assert_eq!(item.entry.header.epoch, 2);
        assert!(matches!(item.meta, EntryMeta::File { mtime_ms: 7, .. }));
        let old = a.old_entries().unwrap();
        assert!(old.other_branch.is_empty() && old.past.is_empty());

        assert_eq!(a.remove_left_branches(&[]).unwrap(), 1);
        assert_eq!(a.remove_left_branches(&[]).unwrap(), 0);
        b.refresh().unwrap();
        assert_eq!(read(&mut b, &dir, "inner"), b"2");
        assert!(b.list(&root).unwrap().problems.is_empty());
    }

    #[test]
    fn branch_signed_by_a_revoked_member_is_not_offered() {
        let (world, carol) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut c = carol.join(&world, &mut a);
        let base = a.config().clone();
        let (by_c, _) = rotate(&base, &c.me, &[]).unwrap();
        a.revoke(&[carol.id()]).unwrap();
        put_config(&world, &by_c);
        c.refresh().unwrap();
        write(&mut c, &root, "by carol", b"!");
        a.refresh().unwrap();
        assert!(a.fork().is_none());
        assert_eq!(a.config().members.len(), 1);
        assert!(a.branches.is_empty());
        assert!(a.old_entries().unwrap().other_branch.is_empty());
        assert!(a.open_changes().unwrap().removals.is_empty());
    }

    #[test]
    fn entries_of_a_past_epoch_are_encrypted_again() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        write(&mut a, &root, "file", b"content");
        let dir = a.create_dir(&root, "dir", 3).unwrap();
        a.create_link(&root, "link", "file", 4).unwrap();
        let inner = a.enter(&root, &dir).unwrap();
        write(&mut a, &inner, "inner", b"x");
        drop(bob.join(&world, &mut a));
        a.revoke(&[bob.id()]).unwrap();

        let old = a.old_entries().unwrap();
        assert_eq!(old.past.len(), 4);
        assert_eq!(old.bytes, 8);
        for (dir, item) in &old.past {
            let new = a.reencrypt(dir, item, u64::MAX).unwrap();
            assert_eq!(new.entry.header.epoch, 1);
            assert_eq!(new.entry.header.file_id, item.entry.header.file_id);
            assert_eq!(new.meta, item.meta);
            // Nothing to do any more.
            assert_eq!(a.reencrypt(dir, &new, 0).unwrap().hash, new.hash);
        }
        assert!(a.old_entries().unwrap().past.is_empty());
        assert_eq!(read(&mut a, &root, "file"), b"content");
        assert_eq!(read(&mut a, &inner, "inner"), b"x");
        // What was shown before is no longer in effect.
        for (dir, item) in &old.past {
            let result = a.reencrypt(dir, item, u64::MAX);
            let is_changed = matches!(result, Err(Error::Storage(clatra_storage::Error::Changed)));
            assert!(is_changed, "{:?}: {result:?}", item.meta);
            // Also if the old header is put back: this device knows better.
            let store = clatra_storage::Store::new(&world.disk);
            let bytes = item.entry.encode();
            store.put_entry(dir.id(), &item.disk_name, &bytes).unwrap();
            let result = a.reencrypt(dir, item, u64::MAX);
            let is_changed = matches!(result, Err(Error::Storage(clatra_storage::Error::Changed)));
            assert!(is_changed, "{:?}: {result:?}", item.meta);
        }
    }

    #[test]
    fn entry_changed_since_it_was_shown_is_not_taken_over() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        let base = a.config().clone();
        let (by_a, _) = rotate(&base, &a.me, &[]).unwrap();
        let (by_b, _) = rotate(&base, &b.me, &[]).unwrap();
        put_config(&world, &by_b);
        b.refresh().unwrap();
        write(&mut b, &root, "x", b"1");
        put_config(&world, &by_a);
        a.refresh().unwrap();
        a.choose_branch(branch_of(&a, &by_a)).unwrap();
        let old = a.old_entries().unwrap();
        write(&mut b, &root, "x", b"2");
        let (dir, problem) = &old.other_branch[0];
        let result = a.adopt(dir, problem, u64::MAX);
        assert!(matches!(
            result,
            Err(Error::Storage(clatra_storage::Error::Changed))
        ));
        let result = a.adopt(dir, problem, 0);
        assert!(result.is_err());
        let (dir, problem) = &a.old_entries().unwrap().other_branch[0];
        assert!(matches!(
            a.adopt(dir, problem, 0),
            Err(Error::TooLarge { .. })
        ));
        a.adopt(dir, problem, u64::MAX).unwrap();
        assert_eq!(read(&mut a, &root, "x"), b"2");
    }

    #[test]
    fn member_added_in_the_left_branch_is_carried_over_by_a_human() {
        let (world, bob, dave) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        let base = a.config().clone();
        let (by_a, _) = rotate(&base, &a.me, &[]).unwrap();
        let (by_b, _) = rotate(&base, &b.me, &[]).unwrap();
        put_config(&world, &by_b);
        b.refresh().unwrap();
        let mut d = dave.join(&world, &mut b);
        let last_of_b = b.config().clone();
        write(&mut d, &root, "by dave", b"d");
        write(&mut b, &root, "by bob", b"b");
        put_config(&world, &by_a);
        a.refresh().unwrap();
        a.choose_branch(branch_of(&a, &by_a)).unwrap();

        // Dave is no member here, so his entry is not taken over.
        let mut whys = whys(&mut a, &root);
        whys.sort();
        assert_eq!(whys, ["Invalid(NotAMember)", "OtherBranch"]);
        assert_eq!(a.old_entries().unwrap().other_branch.len(), 1);
        let problems = a.list(&root).unwrap().problems;
        let by_dave = problems.iter().find(|p| matches!(p.why, Why::Invalid(_)));
        let result = a.adopt(&root, by_dave.unwrap(), u64::MAX);
        assert!(
            matches!(result, Err(Error::Format(FormatError::NotAMember))),
            "{result:?}"
        );
        let open = a.open_changes().unwrap();
        assert!(open.removals.is_empty());
        let added: Vec<_> = open.additions.iter().map(|c| c.member.id()).collect();
        assert_eq!(added, [dave.id()]);
        assert_eq!(open.additions[0].signers, [bob.id()]);
        assert!(!open.additions[0].disputed);

        a.merge_fork(&[], &[dave.id()]).unwrap();
        assert!(a.config().members.iter().any(|m| m.id() == dave.id()));
        assert!(a.open_changes().unwrap().additions.is_empty());
        let old = a.old_entries().unwrap();
        assert_eq!(old.other_branch.len(), 2);
        for (dir, problem) in &old.other_branch {
            a.adopt(dir, problem, u64::MAX).unwrap();
        }
        assert_eq!(read(&mut a, &root, "by dave"), b"d");
        assert_eq!(read(&mut a, &root, "by bob"), b"b");

        // The last version goes first, so that an interruption leaves no gap.
        let store = clatra_storage::Store::new(&world.disk);
        let has = |c: &Config| {
            let names = store.configs().unwrap().items;
            names.contains(&ConfigName::new(c.seq, &c.hash()))
        };
        for step in 0.. {
            world
                .disk
                .fail_after(step, clatra_storage::testing::Fault::Once);
            let result = a.remove_left_branches(&[]);
            assert!(has(&by_b) || !has(&last_of_b), "step {step}");
            if let Ok(count) = result {
                assert!(count > 0 && !has(&by_b) && !has(&last_of_b));
                break;
            }
        }
        world.disk.resume();
    }

    #[test]
    fn newer_epoch_of_the_left_branch_waits_for_one_here() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        let base = a.config().clone();
        let (by_a, _) = rotate(&base, &a.me, &[]).unwrap();
        let (by_b, _) = rotate(&base, &b.me, &[]).unwrap();
        put_config(&world, &by_b);
        b.refresh().unwrap();
        let (again, _) = rotate(b.config(), &b.me, &[]).unwrap();
        put_config(&world, &again);
        b.refresh().unwrap();
        assert_eq!(b.config().epoch, 2);
        write(&mut b, &root, "x", b"2");
        put_config(&world, &by_a);
        a.refresh().unwrap();
        a.choose_branch(branch_of(&a, &by_a)).unwrap();
        assert_eq!(a.config().epoch, 1);

        let old = a.old_entries().unwrap();
        let (dir, problem) = &old.other_branch[0];
        assert!(matches!(
            a.adopt(dir, problem, u64::MAX),
            Err(Error::Unsettled)
        ));
        a.merge_fork(&[], &[]).unwrap();
        a.adopt(dir, problem, u64::MAX).unwrap();
        assert_eq!(read(&mut a, &root, "x"), b"2");
    }

    #[test]
    fn old_entry_of_the_left_branch_is_an_alarm_or_a_trace() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        let base = a.config().clone();
        let (by_a, _) = rotate(&base, &a.me, &[]).unwrap();
        let (by_b, _) = rotate(&base, &b.me, &[]).unwrap();
        put_config(&world, &by_b);
        b.refresh().unwrap();
        write(&mut b, &root, "x", b"1");
        let first = b.get(&root, "x").unwrap();
        let moved = b.rename(&root, &first, &root, "y", 1).unwrap();
        // An interrupted move left the old header behind.
        let store = clatra_storage::Store::new(&world.disk);
        let put_back = |item: &Item| {
            let bytes = item.entry.encode();
            store.put_entry(root.id(), &item.disk_name, &bytes).unwrap();
        };
        put_back(&first);
        write(&mut b, &root, "y", b"2");
        put_config(&world, &by_a);
        a.refresh().unwrap();
        a.choose_branch(branch_of(&a, &by_a)).unwrap();

        // Only the newest entry of the file is offered, the trace then hides.
        let found = a.old_entries().unwrap().other_branch;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].1.name.as_deref(), Some("y"));
        a.adopt(&found[0].0, &found[0].1, u64::MAX).unwrap();
        assert!(a.list(&root).unwrap().problems.is_empty());
        assert_eq!(read(&mut a, &root, "y"), b"2");

        // An older one put back is a rollback, and is not taken over.
        put_back(&moved);
        // The trace of the move is no longer hidden either: its newer entry is
        // not what it was.
        let mut whys = whys(&mut a, &root);
        whys.sort();
        assert_eq!(whys, ["Alarm(Leftover)", "Alarm(Rollback)"]);
        let problems = a.list(&root).unwrap().problems;
        let rollback = problems.iter().find(|p| p.name.as_deref() == Some("y"));
        let result = a.adopt(&root, rollback.unwrap(), u64::MAX);
        assert!(matches!(result, Err(Error::Alarm(_))), "{result:?}");
        assert!(a.old_entries().unwrap().other_branch.is_empty());
    }

    #[test]
    fn versions_after_a_left_branch_have_to_be_valid_successors() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let b = bob.join(&world, &mut a);
        let base = a.config().clone();
        let (by_b, root) = rotate(&base, &b.me, &[]).unwrap();
        let me = SlotPayload {
            root,
            identity: Identity::from_seed(&b.me.identity.seed()),
        };
        let (mut garbage, _) = rotate(&by_b, &me, &[]).unwrap();
        garbage.signer = [9; 32];
        let (fine, _) = rotate(&by_b, &me, &[]).unwrap();
        let rejected = Rejected::from([(by_b.hash(), BTreeSet::new())]);
        let available = [base.clone(), by_b.clone(), garbage, fine.clone()];
        let left = left_versions(&rejected, &available);
        let hashes: Vec<_> = left.iter().map(|c| c.hash()).collect();
        assert_eq!(hashes, [by_b.hash(), fine.hash()]);
    }

    fn removals(s: &Test<'_>) -> Vec<[u8; 32]> {
        let open = s.open_changes().unwrap();
        open.removals.iter().map(|c| c.member.id()).collect()
    }

    #[test]
    fn open_changes_stay_when_a_revoked_member_signs_an_older_version() {
        let (world, bob, carol, dave) = (World::new(), Person::new(), Person::new(), Person::new());
        let mut a = world.create();
        let mut b = bob.join(&world, &mut a);
        let c = carol.join(&world, &mut a);
        let before = a.config().clone();
        drop(dave.join(&world, &mut a));
        b.refresh().unwrap();
        let base = a.config().clone();
        let (by_a, _) = rotate(&base, &a.me, &[carol.id()]).unwrap();
        let (by_b, _) = rotate(&base, &b.me, &[dave.id()]).unwrap();
        put_config(&world, &by_b);
        put_config(&world, &by_a);
        a.refresh().unwrap();
        a.choose_branch(branch_of(&a, &by_a)).unwrap();
        assert_eq!(removals(&a), [dave.id()]);

        // Carol, revoked by now, signs a successor of a version from before.
        let (by_c, _) = rotate(&before, &c.me, &[]).unwrap();
        put_config(&world, &by_c);
        // And one of the ancestor: shown, but disputed.
        let (at_base, _) = rotate(&base, &c.me, &[bob.id()]).unwrap();
        put_config(&world, &at_base);
        a.refresh().unwrap();
        assert!(a.fork().is_none());
        assert_eq!(a.config().hash(), by_a.hash());
        let open = a.open_changes().unwrap();
        let removal = |id| open.removals.iter().find(|c| c.member.id() == id).unwrap();
        // Whom a version in the fork removed, their changes are in doubt too.
        assert!(removal(dave.id()).disputed);
        assert!(removal(bob.id()).disputed);
        assert_eq!(open.removals.len(), 2);
        a.merge_fork(&[dave.id()], &[]).unwrap();
        assert!(a.config().members.iter().all(|m| m.id() != dave.id()));
        assert_eq!(removals(&a), [bob.id()]);
    }

    #[test]
    fn entry_at_a_name_used_before_is_taken_over() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        write(&mut a, &root, "x", b"old");
        write(&mut a, &root, "x", b"old2");
        let item = a.get(&root, "x").unwrap();
        a.remove(&root, &item).unwrap();
        let base = a.config().clone();
        let (by_a, _) = rotate(&base, &a.me, &[]).unwrap();
        let (by_b, _) = rotate(&base, &b.me, &[]).unwrap();
        put_config(&world, &by_b);
        b.refresh().unwrap();
        write(&mut b, &root, "x", b"new");
        put_config(&world, &by_a);
        a.refresh().unwrap();
        a.choose_branch(branch_of(&a, &by_a)).unwrap();
        a.merge_fork(&[], &[]).unwrap();
        let old = a.old_entries().unwrap();
        assert_eq!(old.other_branch.len(), 1);
        let (dir, problem) = &old.other_branch[0];
        a.adopt(dir, problem, u64::MAX).unwrap();
        let notices = a.take_notices();
        assert!(
            notices.iter().any(|n| matches!(n, Notice::Reused { .. })),
            "{notices:?}"
        );
        assert_eq!(read(&mut a, &root, "x"), b"new");
        assert!(a.remove_left_branches(&[]).unwrap() > 0);
    }

    #[test]
    fn left_branch_stays_while_anything_there_is_not_taken_over() {
        let (world, bob, dave) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        let base = a.config().clone();
        let (by_a, _) = rotate(&base, &a.me, &[]).unwrap();
        let (by_b, _) = rotate(&base, &b.me, &[]).unwrap();
        put_config(&world, &by_b);
        b.refresh().unwrap();
        let mut d = dave.join(&world, &mut b);
        let dir = d.create_dir(&root, "dir", 5).unwrap();
        let dir = d.enter(&root, &dir).unwrap();
        b.list(&root).unwrap();
        write(&mut b, &dir, "by bob", b"2");
        put_config(&world, &by_a);
        a.refresh().unwrap();
        a.choose_branch(branch_of(&a, &by_a)).unwrap();

        // Bob's file is in a directory made by Dave, who is no member here.
        let old = a.old_entries().unwrap();
        assert!(old.other_branch.is_empty());
        assert_eq!(old.outsiders.len(), 1);
        assert!(matches!(a.remove_left_branches(&[]), Err(Error::NotEmpty)));
        a.merge_fork(&[], &[dave.id()]).unwrap();
        let old = a.old_entries().unwrap();
        let (dir, problem) = &old.other_branch[0];
        let taken = a.adopt(dir, problem, u64::MAX).unwrap();
        let inner = a.enter(&root, &taken).unwrap();
        let old = a.old_entries().unwrap();
        let (dir, problem) = &old.other_branch[0];
        a.adopt(dir, problem, u64::MAX).unwrap();
        assert_eq!(read(&mut a, &inner, "by bob"), b"2");
        assert!(a.remove_left_branches(&[]).unwrap() > 0);
    }

    #[test]
    fn branch_with_a_hidden_version_by_a_revoked_member_is_refused() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        let b = bob.join(&world, &mut a);
        let c = carol.join(&world, &mut a);
        let base = a.config().clone();
        let (by_b, root) = rotate(&base, &b.me, &[]).unwrap();
        a.revoke(&[carol.id()]).unwrap();
        put_config(&world, &by_b);
        let carol_there = SlotPayload {
            root,
            identity: Identity::from_seed(&c.me.identity.seed()),
        };
        let (by_c, _) = rotate(&by_b, &carol_there, &[a.me.identity.id()]).unwrap();
        put_config(&world, &by_c);
        a.refresh().unwrap();
        let fork = a.fork().unwrap().clone();
        let index = branch_of(&a, &by_b);
        // Shown: one version by Bob that removes nobody.
        assert_eq!(fork.branches[index].configs.len(), 1);
        let own = a.config().hash();
        assert!(matches!(
            a.choose_branch(index),
            Err(Error::SignedByRevoked)
        ));
        assert_eq!(a.config().hash(), own);
        a.choose_branch(fork.own.unwrap()).unwrap();
        assert_eq!(a.config().hash(), own);
    }

    #[test]
    fn own_branch_signed_by_a_member_revoked_later_keeps_the_open_changes() {
        let (world, bob, carol, dave) = (World::new(), Person::new(), Person::new(), Person::new());
        let mut a = world.create();
        let b = bob.join(&world, &mut a);
        let mut c = carol.join(&world, &mut a);
        drop(dave.join(&world, &mut a));
        c.refresh().unwrap();
        let base = a.config().clone();
        let (by_a, root) = rotate(&base, &a.me, &[]).unwrap();
        let (by_b, _) = rotate(&base, &b.me, &[dave.id()]).unwrap();
        put_config(&world, &by_a);
        c.refresh().unwrap();
        // Carol goes on in Alice's branch, then Alice revokes her.
        let carol_there = SlotPayload {
            root,
            identity: Identity::from_seed(&c.me.identity.seed()),
        };
        let (by_c, _) = rotate(&by_a, &carol_there, &[]).unwrap();
        put_config(&world, &by_c);
        a.refresh().unwrap();
        assert_eq!(a.config().hash(), by_c.hash());
        a.revoke(&[carol.id()]).unwrap();
        put_config(&world, &by_b);
        a.refresh().unwrap();
        a.choose_branch(branch_of(&a, &by_a)).unwrap();
        assert_eq!(removals(&a), [dave.id()]);
    }

    #[test]
    fn open_changes_stay_when_the_signer_of_the_chosen_branch_is_revoked() {
        let (world, bob, carol, dave) = (World::new(), Person::new(), Person::new(), Person::new());
        let mut a = world.create();
        let b = bob.join(&world, &mut a);
        let c = carol.join(&world, &mut a);
        drop(dave.join(&world, &mut a));
        let base = a.config().clone();
        let (by_c, _) = rotate(&base, &c.me, &[]).unwrap();
        let (by_b, _) = rotate(&base, &b.me, &[dave.id()]).unwrap();
        put_config(&world, &by_c);
        put_config(&world, &by_b);
        a.refresh().unwrap();
        a.choose_branch(branch_of(&a, &by_c)).unwrap();
        assert_eq!(removals(&a), [dave.id()]);
        a.revoke(&[carol.id()]).unwrap();
        assert_eq!(removals(&a), [dave.id()]);
        a.merge_fork(&[dave.id()], &[]).unwrap();
        assert!(removals(&a).is_empty());
    }

    #[test]
    fn open_changes_after_going_back_over_a_second_fork() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        let mut b = bob.join(&world, &mut a);
        let c = carol.join(&world, &mut a);
        let base = a.config().clone();
        let (a0, root) = rotate(&base, &a.me, &[]).unwrap();
        let (b0, _) = rotate(&base, &b.me, &[]).unwrap();
        put_config(&world, &a0);
        put_config(&world, &b0);
        a.refresh().unwrap();
        a.choose_branch(branch_of(&a, &a0)).unwrap();

        // A second fork, in the branch chosen.
        let carol_there = SlotPayload {
            root,
            identity: Identity::from_seed(&c.me.identity.seed()),
        };
        let (a1, _) = rotate(&a0, &a.me, &[]).unwrap();
        let (c1, _) = rotate(&a0, &carol_there, &[]).unwrap();
        put_config(&world, &a1);
        put_config(&world, &c1);
        a.refresh().unwrap();
        a.choose_branch(branch_of(&a, &a1)).unwrap();

        // Bob's branch gets a new epoch, so the first fork is shown again, and
        // this time the human takes Bob's branch.
        b.refresh().unwrap();
        b.choose_branch(branch_of(&b, &b0)).unwrap();
        let (b1, _) = rotate(b.config(), &b.me, &[]).unwrap();
        put_config(&world, &b1);
        a.refresh().unwrap();
        a.choose_branch(branch_of(&a, &b0)).unwrap();
        assert_eq!(a.config().hash(), b1.hash());
        a.open_changes().unwrap();
        a.merge_fork(&[], &[]).unwrap();
    }

    #[test]
    fn later_fork_does_not_hide_what_an_earlier_one_left_open() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let (dave, erin) = (Person::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        drop(carol.join(&world, &mut a));
        drop(dave.join(&world, &mut a));
        b.refresh().unwrap();

        // Alice removes Dave; Bob removes Carol and writes something.
        let base = a.config().clone();
        let (a0, _) = rotate(&base, &a.me, &[dave.id()]).unwrap();
        let (b0, _) = rotate(&base, &b.me, &[carol.id()]).unwrap();
        put_config(&world, &b0);
        b.refresh().unwrap();
        write(&mut b, &root, "not for carol", b"1");
        put_config(&world, &a0);
        a.refresh().unwrap();
        a.choose_branch(branch_of(&a, &a0)).unwrap();
        let removed = |s: &Test<'_>| -> Vec<[u8; 32]> {
            let open = s.open_changes().unwrap();
            open.removals.iter().map(|c| c.member.id()).collect()
        };
        assert_eq!(removed(&a), [carol.id()]);

        // On her branch Alice lets Erin in and puts her out again, and then
        // there is a second fork, about nothing.
        erin.add(&mut a).unwrap();
        a.revoke(&[erin.id()]).unwrap();
        b.refresh().unwrap();
        b.choose_branch(branch_of(&b, &a0)).unwrap();
        b.refresh().unwrap();
        let base = a.config().clone();
        let (a1, _) = rotate(&base, &a.me, &[]).unwrap();
        let (b1, _) = rotate(&base, &b.me, &[]).unwrap();
        put_config(&world, &a1);
        put_config(&world, &b1);
        a.refresh().unwrap();
        a.choose_branch(branch_of(&a, &a1)).unwrap();

        // Carol's removal is still to decide, and Erin is no open addition.
        let open = a.open_changes().unwrap();
        assert!(open.additions.is_empty(), "{:?}", open.additions);
        assert_eq!(removed(&a), [carol.id()]);
        assert_eq!(a.old_entries().unwrap().other_branch.len(), 1);
        let left = a.left_versions().unwrap();
        assert_eq!((left.all, left.closed.len()), (2, 0));
        a.merge_fork(&[carol.id()], &[]).unwrap();
        assert!(removed(&a).is_empty());
        assert!(a.config().members.iter().all(|m| m.id() != carol.id()));
    }
}
