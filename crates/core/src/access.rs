//! What entries and files ask of the configuration.
//!
//! They see roots, signers and whose entries count, and not how a storage
//! writes down who has access.

use hkdf::hmac::digest::CtOutput;
use sha2::{Digest, Sha256};

use crate::{
    header::{FileHeader, VerifyingKey, verify_header},
    identity::Identity,
    keys::hkdf_sha512,
    types::{FormatError, Secret},
};

const LABEL_FILE_WRAP: &str = "clatra/v1/file-wrap";

/// The answers of one configuration, for the person who has opened it.
pub trait Access {
    fn storage_id(&self) -> &[u8; 16];

    fn padding(&self) -> bool;

    /// The one place that chooses the root for a name.
    fn name_key(&self) -> &Secret<64>;

    /// Of everybody who is or was a member, as far as this device knows. That
    /// somebody has signed an entry does not make it count.
    fn keys_of(&self, signer: &[u8; 32]) -> Option<&VerifyingKey>;

    /// Whether an entry signed by `signer` is used. `header` is its
    /// [`FileHeader::hash`].
    fn counts(&self, signer: &[u8; 32], header: &[u8; 32]) -> bool;

    /// The keys of the root that `change` brought, see `root` in [`FileHeader`].
    /// To read what is there: to write under one takes a [`Writer`].
    fn root(&self, change: &[u8; 32]) -> Option<&RootKeys>;
}

/// What entries need of one root. Not `Debug`: it is secret.
pub struct RootKeys {
    /// The change of access that brought the root, which is its name.
    pub change: [u8; 32],
    pub(crate) file_wrap: Secret<32>,
}

impl RootKeys {
    /// `change` only names the root: the keys do not depend on it.
    pub fn of(root: &Secret<32>, storage_id: &[u8; 16], change: [u8; 32]) -> RootKeys {
        RootKeys {
            change,
            file_wrap: hkdf_sha512(storage_id, root.expose(), LABEL_FILE_WRAP, &[]),
        }
    }

    pub(crate) fn wraps_with(&self, key: &Secret<32>) -> bool {
        let hash = |key: &Secret<32>| CtOutput::<Sha256>::new(Sha256::digest(key.expose()));
        hash(&self.file_wrap) == hash(key)
    }
}

/// Who signs an entry, and the root it is written under. Whoever has this root
/// can read it.
///
/// Everything that makes a header demands one, so that nothing is written around
/// the question whether this person may write now, and under which root. A client
/// makes them in one place, which has the answer.
#[derive(Clone, Copy)]
pub struct Writer<'a> {
    signer: &'a Identity,
    root: &'a RootKeys,
}

impl<'a> Writer<'a> {
    pub fn new(signer: &'a Identity, root: &'a RootKeys) -> Writer<'a> {
        Writer { signer, root }
    }

    pub fn signer(&self) -> &'a Identity {
        self.signer
    }

    pub fn root(&self) -> &'a RootKeys {
        self.root
    }
}

/// Of the earlier form: the number of an epoch in the form of the name of a
/// change, 32 bytes, big-endian. So a later one is also the greater one.
pub fn change_of_epoch(epoch: u32) -> [u8; 32] {
    let mut change = [0; 32];
    change[28..].copy_from_slice(&epoch.to_be_bytes());
    change
}

/// Checks that somebody whose entries count has signed the file header.
pub fn verify_file(
    access: &dyn Access,
    h: &FileHeader,
    signature: &[u8],
) -> Result<(), FormatError> {
    let key = access.keys_of(&h.signer);
    let key = key.ok_or(FormatError::UnknownSigner)?;
    verify_header(h, access.storage_id(), signature, key)?;
    if !access.counts(&h.signer, &h.hash()) {
        return Err(FormatError::DoesNotCount);
    }
    Ok(())
}

/// The root that wraps the key of this entry.
pub(crate) fn root_of<'a>(
    access: &'a dyn Access,
    h: &FileHeader,
) -> Result<&'a RootKeys, FormatError> {
    access.root(&h.root).ok_or(FormatError::UnknownRoot)
}

/// Refuses keys to write under that are not those `access` has for this root.
pub(crate) fn check_root(access: &dyn Access, writer: &Writer<'_>) -> Result<(), FormatError> {
    let root = writer.root;
    match access.root(&root.change) {
        Some(known) if known.wraps_with(&root.file_wrap) => Ok(()),
        _ => Err(FormatError::AuthFailed),
    }
}

/// What entries and files are tested with.
#[cfg(test)]
pub(crate) mod testing {
    use std::collections::BTreeMap;

    use super::*;
    use crate::{keys::name_key_of, types::fill_random};

    /// The name of the root number `n`, from 0.
    pub fn root_name(n: usize) -> [u8; 32] {
        [u8::try_from(n).expect("few roots"); 32]
    }

    /// A storage as entries and files see it. Its roots have numbers for names,
    /// so that a test can say which one it expects.
    pub struct TestAccess {
        storage_id: [u8; 16],
        padding: bool,
        name_key: Secret<64>,
        members: BTreeMap<[u8; 32], VerifyingKey>,
        former: BTreeMap<[u8; 32], VerifyingKey>,
        /// Item `n` is the root named [`root_name`]`(n)`.
        secrets: Vec<Secret<32>>,
        roots: Vec<RootKeys>,
    }

    impl TestAccess {
        /// With one member and one root.
        pub fn new(member: &Identity, padding: bool) -> TestAccess {
            let mut storage_id = [0; 16];
            fill_random(&mut storage_id);
            let first = Secret::random();
            let mut access = TestAccess {
                storage_id,
                padding,
                name_key: name_key_of(&first, &storage_id),
                members: BTreeMap::new(),
                former: BTreeMap::new(),
                secrets: Vec::new(),
                roots: Vec::new(),
            };
            access.add(member);
            access.push(first);
            access
        }

        pub fn add(&mut self, member: &Identity) {
            let key = member.signing.verifying_key();
            self.members.insert(member.id(), key);
        }

        /// Makes a member a former one.
        pub fn end(&mut self, member: &Identity) {
            let key = self.members.remove(&member.id()).expect("a member");
            self.former.insert(member.id(), key);
        }

        /// Another root to write under. The name key stays.
        pub fn new_root(&mut self) {
            self.push(Secret::random());
        }

        /// The same as it was before the newest root.
        pub fn without_newest_root(&self) -> TestAccess {
            let copy = |key: &Secret<32>| Secret::from_bytes(*key.expose());
            let mut old = TestAccess {
                storage_id: self.storage_id,
                padding: self.padding,
                name_key: Secret::from_bytes(*self.name_key.expose()),
                members: self.members.clone(),
                former: self.former.clone(),
                secrets: Vec::new(),
                roots: Vec::new(),
            };
            let (_, before) = self.secrets.split_last().expect("there is a root");
            before.iter().for_each(|root| old.push(copy(root)));
            old
        }

        pub fn current_root(&self) -> &RootKeys {
            self.roots.last().expect("there is a root")
        }

        fn push(&mut self, root: Secret<32>) {
            let name = root_name(self.roots.len());
            self.roots.push(RootKeys::of(&root, &self.storage_id, name));
            self.secrets.push(root);
        }
    }

    impl Access for TestAccess {
        fn storage_id(&self) -> &[u8; 16] {
            &self.storage_id
        }

        fn padding(&self) -> bool {
            self.padding
        }

        fn name_key(&self) -> &Secret<64> {
            &self.name_key
        }

        fn keys_of(&self, signer: &[u8; 32]) -> Option<&VerifyingKey> {
            let member = self.members.get(signer);
            member.or_else(|| self.former.get(signer))
        }

        fn counts(&self, signer: &[u8; 32], _header: &[u8; 32]) -> bool {
            self.members.contains_key(signer)
        }

        fn root(&self, change: &[u8; 32]) -> Option<&RootKeys> {
            self.roots.iter().find(|root| root.change == *change)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{testing::*, *};
    use crate::{
        entry::EntryKind,
        header::{merkle_root, sign_with},
    };

    fn signed_header(
        access: &TestAccess,
        by: &Identity,
        signed_with: &Identity,
        root: usize,
    ) -> (FileHeader, Vec<u8>) {
        let h = FileHeader {
            kind: EntryKind::File,
            root: root_name(root),
            file_id: [1; 16],
            parent_dir_id: [2; 16],
            enc_name_hash: [3; 32],
            version: 1,
            plain_len: 0,
            meta_enc: vec![],
            wrapped_file_key: vec![],
            merkle_root: merkle_root(&[]),
            signer: by.id(),
        };
        let signature = sign_with(&h, access.storage_id(), &signed_with.signing);
        (h, signature)
    }

    #[test]
    fn access_tells_former_members_and_unknown_roots_apart() {
        let (owner, other) = (Identity::generate(), Identity::generate());
        let mut access = TestAccess::new(&owner, false);
        let check = |access: &TestAccess, by: &Identity, signed_with: &Identity, root| {
            let (h, signature) = signed_header(access, by, signed_with, root);
            verify_file(access, &h, &signature).and_then(|()| root_of(access, &h).map(drop))
        };
        assert_eq!(check(&access, &owner, &owner, 0), Ok(()));
        let unknown = Err(FormatError::UnknownSigner);
        assert_eq!(check(&access, &other, &other, 0), unknown);
        access.add(&other);
        assert_eq!(check(&access, &other, &other, 0), Ok(()));
        let forged = check(&access, &owner, &other, 0);
        assert_eq!(forged, Err(FormatError::BadSignature));
        access.end(&other);
        let former = Err(FormatError::DoesNotCount);
        assert_eq!(check(&access, &other, &other, 0), former);
        let later = check(&access, &owner, &owner, 1);
        assert_eq!(later, Err(FormatError::UnknownRoot));
    }
}
