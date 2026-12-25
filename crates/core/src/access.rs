//! What entries and files ask of the configuration.
//!
//! They see roots, signers and whose entries count, and not how a storage
//! writes down who has access. That form is going to be replaced. What is
//! here only for the present one says "until the switch".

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

/// Until the switch: the number of an epoch in the form of the name of a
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
