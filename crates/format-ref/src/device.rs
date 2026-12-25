//! What the device of one member knows of a storage: the changes that are here,
//! and the roots that it can open.

use std::collections::BTreeMap;

use crate::{
    change_set::{Change, OlderRoot, PublicKeys, find_keys, is_owner},
    header::FileHeader,
    identity::Identity,
    rules::{Arrived, FileSaid, Id, Said, View},
    types::{FormatError, Secret},
};

pub struct Device {
    pub vault_id: [u8; 16],
    /// In any order. Each has passed [`crate::change_set::read_change`].
    pub changes: Vec<Change>,
    /// Whose device it is.
    pub me: Identity,
}

impl Device {
    /// What holds once this header has arrived too.
    pub(crate) fn view(&self, header: &FileHeader) -> Result<View, FormatError> {
        let mut entries = self.changes.iter().flat_map(|c| &c.body.people);
        let owner = entries.find(|entry| is_owner(&entry.keys.id(), &self.vault_id));
        // Without the first change nothing gives keys that anybody can trust.
        let owner = owner.ok_or(FormatError::UnknownSigner)?;
        Ok(View::of(&Arrived {
            owner: owner.keys.id(),
            changes: self.changes.iter().map(Said::by).collect(),
            files: vec![FileSaid {
                hash: header.hash(),
                signer: header.signer,
                root: header.root,
            }],
        }))
    }

    /// The public keys that a change which is here gives for this person.
    pub(crate) fn keys_of(&self, view: &View, who: &Id) -> Result<&PublicKeys, FormatError> {
        let here = (self.changes.iter()).filter(|change| view.here.contains(&change.hash));
        find_keys(who, here.flat_map(|c| &c.body.people).map(|e| &e.keys))
    }

    /// Every root that this device gets from a kept change and that fits the
    /// `check` of the change that brought it.
    pub(crate) fn roots(&self, view: &View) -> BTreeMap<Id, Secret<32>> {
        let kept = || (self.changes.iter()).filter(|change| view.kept.contains(&change.hash));
        let check_of = |hash: &Id| {
            let mut here = (self.changes.iter()).filter(|c| view.here.contains(&c.hash));
            here.find(|change| change.hash == *hash)
                .map(|change| change.body.root.check)
        };
        let mut roots: BTreeMap<_, _> = kept()
            .filter_map(|change| Some((change.hash, change.open_root(&self.me).ok()?)))
            .collect();
        // An older root can open still older ones.
        loop {
            let before = roots.len();
            for change in kept() {
                let Some(root) = roots.get(&change.hash) else {
                    continue;
                };
                let older = change.open_older_roots(root, check_of).unwrap_or_default();
                for (hash, older) in change.body.root.older.iter().zip(older) {
                    if let OlderRoot::Fits(root) = older {
                        roots.entry(*hash).or_insert(root);
                    }
                }
            }
            if roots.len() == before {
                return roots;
            }
        }
    }

    /// The change with an entry for the Owner; of several the one with the
    /// smallest hash.
    pub(crate) fn first_change(&self, view: &View) -> Option<Id> {
        let has_owner = |change: &&Change| {
            let mut people = change.body.people.iter();
            people.any(|entry| is_owner(&entry.keys.id(), &self.vault_id))
        };
        let here = (self.changes.iter()).filter(|change| view.here.contains(&change.hash));
        here.filter(has_owner).map(|change| change.hash).min()
    }
}
