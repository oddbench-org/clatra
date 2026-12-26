//! Who has access, in the form that will replace [`crate::config`]: signed
//! changes, the ways in which each member signs in, and requests to be
//! invited. Each is a file of its own. No storage has them yet.
//!
//! Anybody who can write to the folder can leave such a file. So nothing of
//! one is given out before everything is checked that one file and the keys
//! of its signer can show. Whether a change is there with what makes its
//! signer an Admin, [`KeyRing::add`] tells. What takes all changes together,
//! which of them count and who has which role, is in [`View`].

use std::{
    fmt,
    ops::Deref,
    sync::{Arc, OnceLock},
};

use data_encoding::HEXLOWER;

use crate::{
    cbor::{Reader, Writer},
    fingerprint::{FINGERPRINT_LEN, fingerprint_bytes},
    header::VerifyingKey,
    identity::{Identity, KemPublicKey, id_of_encoded},
    types::FormatError,
};

#[cfg(test)]
mod as_files;
mod form;
mod make;
mod request;
mod ring;
mod roots;
mod rules;
mod sets;
pub(crate) mod ways;

use form::NewChange;
pub use form::{
    About, Change, ChangeFile, Checked, MAX_CHANGE_LEN, NewEntry, NewerChange, OlderRoot, Start,
};
#[cfg(any(test, feature = "testing"))]
pub use form::{any_change, change_closed_to, next_version_change};
pub use make::{
    Draft, Effect, Effects, Headers, Known, MAX_MEMBERS, Made, Newer, Reason, Refusal, Wish,
    first_change,
};
pub use request::{MAX_REQUEST_LEN, MAX_REQUEST_NAME_LEN, Request};
pub use ring::KeyRing;
pub use roots::{Locked, Roots, open_roots, open_roots_of_all};
pub use rules::{Facts, FileRef, Knowledge, Unheard, View};
pub use ways::{
    MAX_WAYS, MAX_WAYS_LEN, MIN_KEY_FILE_LEN, NewFile, NewRecoveryKey, NewWay, RecoveryKey, WayKey,
    WayKind, WayOf, WaysFile, replace_ways, ways_in_use,
};
#[cfg(any(test, feature = "testing"))]
pub use ways::{any_ways, unknown_ways};

/// Of a member, see [`crate::identity::member_id`], or the SHA-256 of a file.
pub type Id = [u8; 32];

/// Whether this is the Owner of the storage: there is one for good, and the
/// storage is named by the beginning of their id.
pub fn is_owner(id: &Id, storage_id: &[u8; 16]) -> bool {
    id.starts_with(storage_id)
}

/// What a member may do. A greater one may do everything a lesser one may.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    /// Has been removed.
    Nobody = 0,
    Viewer = 1,
    Editor = 2,
    Admin = 3,
    Owner = 4,
}

impl TryFrom<u64> for Role {
    type Error = FormatError;

    fn try_from(number: u64) -> Result<Role, FormatError> {
        use Role::{Admin, Editor, Nobody, Owner, Viewer};
        let role = [Nobody, Viewer, Editor, Admin, Owner]
            .into_iter()
            .find(|role| *role as u64 == number);
        role.ok_or(FormatError::Malformed)
    }
}

/// Hashes or ids in ascending order, none twice. There can be two million of
/// them, so a clone shares them.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct HashList(Arc<[Id]>);

impl HashList {
    pub fn contains(&self, hash: &Id) -> bool {
        self.0.binary_search(hash).is_ok()
    }
}

impl Deref for HashList {
    type Target = [Id];

    fn deref(&self) -> &[Id] {
        &self.0
    }
}

/// In any order, and one can come twice.
impl FromIterator<Id> for HashList {
    fn from_iter<T: IntoIterator<Item = Id>>(hashes: T) -> HashList {
        let mut hashes: Vec<Id> = hashes.into_iter().collect();
        hashes.sort_unstable();
        hashes.dedup();
        HashList(hashes.into())
    }
}

/// Without them: there can be too many.
impl fmt::Debug for HashList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HashList({} hashes)", self.0.len())
    }
}

/// The public keys of one person. They are good in the sense of the format.
///
/// Unpacked, a signing key takes more than ten times its length. A change can
/// bring thousands of people, so only keys that are used are kept unpacked.
pub struct PublicKeys {
    id: Id,
    signing: Box<[u8]>,
    kem: Box<[u8]>,
    unpacked: OnceLock<VerifyingKey>,
}

impl PublicKeys {
    pub fn of(identity: &Identity) -> PublicKeys {
        let signing = identity.signing.verifying_key().encode();
        let kem = identity.kem.public_key().encode();
        PublicKeys::decode(&signing, &kem).expect("keys made here are good")
    }

    pub fn decode(signing: &[u8], kem: &[u8]) -> Result<PublicKeys, FormatError> {
        VerifyingKey::check(signing)?;
        KemPublicKey::decode(kem)?;
        Ok(PublicKeys {
            id: id_of_encoded(signing, kem),
            signing: signing.into(),
            kem: kem.into(),
            unpacked: OnceLock::new(),
        })
    }

    pub fn id(&self) -> &Id {
        &self.id
    }

    pub fn signing(&self) -> &VerifyingKey {
        self.unpacked
            .get_or_init(|| VerifyingKey::decode(&self.signing).expect("it was checked before"))
    }

    pub fn kem(&self) -> KemPublicKey {
        KemPublicKey::decode(&self.kem).expect("it was checked before")
    }

    /// What people compare, see [`crate::fingerprint`].
    pub fn fingerprint(&self) -> [u8; FINGERPRINT_LEN] {
        fingerprint_bytes(&self.kem(), self.signing())
    }
}

/// An id fits only one pair of keys.
impl PartialEq for PublicKeys {
    fn eq(&self, other: &PublicKeys) -> bool {
        self.id == other.id
    }
}

impl fmt::Debug for PublicKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKeys({})", HEXLOWER.encode(&self.id))
    }
}

/// The start of an array of `fields`, and its version. A higher one is told
/// before anything else that is wrong, for the rest can have any form then.
fn read_version(r: &mut Reader, known: u16, fields: usize) -> Result<(), FormatError> {
    let count = r.array()?;
    let version = r.uint()?;
    // Without fields it has no version, and what was read is behind its end.
    if count == 0 || version == 0 {
        return Err(FormatError::Malformed);
    }
    if version > known {
        return Err(FormatError::UnknownVersion(version));
    }
    if count != fields {
        return Err(FormatError::Malformed);
    }
    Ok(())
}

/// A list as [`HashList`] has it: one string.
fn read_hashes<'a>(r: &mut Reader<'a>) -> Result<&'a [Id], FormatError> {
    let (hashes, rest) = r.bytes()?.as_chunks();
    if !rest.is_empty() || !hashes.is_sorted_by(|a, b| a < b) {
        return Err(FormatError::Malformed);
    }
    Ok(hashes)
}

/// The items of an array in ascending order of their ids, none twice.
fn read_in_order<'a, T>(
    r: &mut Reader<'a>,
    read: impl Fn(&mut Reader<'a>) -> Result<T, FormatError>,
    id: impl Fn(&T) -> &Id,
) -> Result<Vec<T>, FormatError> {
    let mut items: Vec<T> = Vec::new();
    for _ in 0..r.array()? {
        let item = read(r)?;
        if items.last().is_some_and(|last| id(last) >= id(&item)) {
            return Err(FormatError::Malformed);
        }
        items.push(item);
    }
    Ok(items)
}

/// Signs `buffer`, which is the label and then an array, and adds the
/// signature to the array as its last field.
fn sign_array(by: &Identity, label: &str, mut buffer: Vec<u8>) -> Vec<u8> {
    let signature = by.signing.sign_labelled(&buffer);
    // The number of fields: below 24 it is a part of the first byte.
    buffer[label.len()] += 1;
    buffer.extend(Writer::default().bytes(&signature).finish());
    buffer
}

/// Checks what [`sign_array`] has made. `signed` is the file up to its last
/// field, which is the signature.
fn verify_array(
    keys: &PublicKeys,
    label: &str,
    signed: &[u8],
    signature: &[u8],
) -> Result<(), FormatError> {
    let mut message = [label.as_bytes(), signed].concat();
    message[label.len()] -= 1;
    keys.signing().verify_labelled(&message, signature)
}

#[cfg(test)]
mod testing {
    use std::collections::BTreeMap;

    use data_encoding::HEXLOWER;
    use serde_json::Value;

    use super::*;
    use crate::types::Secret;

    pub(super) const STORAGE: [u8; 16] = [7; 16];

    pub(super) fn vectors(json: &str) -> Vec<Value> {
        serde_json::from_str(json).unwrap()
    }

    pub(super) fn hex(v: &Value) -> Vec<u8> {
        HEXLOWER.decode(v.as_str().unwrap().as_bytes()).unwrap()
    }

    pub(super) fn array<const N: usize>(v: &Value) -> [u8; N] {
        hex(v).try_into().unwrap()
    }

    pub(super) fn identity(n: u8) -> Identity {
        Identity::from_seed(&Secret::from_bytes([n; 96]))
    }

    /// As a caller reads it.
    pub(super) fn with_room(file: &ChangeFile) -> Vec<u8> {
        [&[0; ChangeFile::ROOM_IN_FRONT], file.bytes()].concat()
    }

    pub(super) fn keys(identity: &Identity) -> Arc<PublicKeys> {
        Arc::new(PublicKeys::of(identity))
    }

    /// A storage that belongs to this person.
    pub(super) fn storage_of(owner: &Identity) -> [u8; 16] {
        owner.id()[..16].try_into().unwrap()
    }

    pub(super) fn entry(who: &Identity, role: Role) -> NewEntry {
        NewEntry {
            keys: keys(who),
            role,
            files: (role < Role::Editor).then(HashList::default),
            mark: false,
        }
    }

    pub(super) fn nothing_new(storage_id: [u8; 16], to: &Identity) -> NewChange<'static> {
        NewChange {
            storage_id,
            people: Vec::new(),
            known: [[1; 32]].into_iter().collect(),
            older: BTreeMap::new(),
            to: vec![keys(to)],
            padding: None,
        }
    }

    /// The first change of a storage with an Owner and an everyday identity.
    pub(super) fn first(owner: &Identity, daily: &Identity) -> NewChange<'static> {
        let mut daily = entry(daily, Role::Admin);
        daily.mark = true;
        NewChange {
            people: vec![daily, entry(owner, Role::Owner)],
            known: HashList::default(),
            padding: Some(true),
            ..nothing_new(storage_of(owner), owner)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{testing::*, *};

    const MALFORMED: FormatError = FormatError::Malformed;

    #[test]
    fn list_is_sorted_and_has_nothing_twice() {
        let list: HashList = [[3; 32], [1; 32], [2; 32], [1; 32]].into_iter().collect();
        assert_eq!(list[..], [[1; 32], [2; 32], [3; 32]]);
        assert!(list.contains(&[2; 32]) && !list.contains(&[4; 32]));

        let read = |hashes: &[u8]| {
            let bytes = Writer::default().bytes(hashes).finish();
            read_hashes(&mut Reader::new(&bytes)).map(<[Id]>::to_vec)
        };
        assert_eq!(read(list.as_flattened()), Ok(list.to_vec()));
        assert_eq!(read(&[]), Ok(Vec::new()));
        assert_eq!(read(&[[2; 32], [1; 32]].concat()), Err(MALFORMED));
        assert_eq!(read(&[[1; 32], [1; 32]].concat()), Err(MALFORMED));
        assert_eq!(read(&[1; 33]), Err(MALFORMED));
        assert_eq!(read(&[1; 31]), Err(MALFORMED));
    }

    /// With fewer bytes compared, somebody could search for an identity that
    /// is taken for the Owner.
    #[test]
    fn owner_is_told_by_all_bytes_of_the_storage_id() {
        let owner = identity(1).id();
        let storage_id: [u8; 16] = storage_of(&identity(1));
        assert!(is_owner(&owner, &storage_id));
        for at in 0..32 {
            let mut other = owner;
            other[at] ^= 1;
            assert_eq!(is_owner(&other, &storage_id), at >= 16, "{at}");
        }
    }

    #[test]
    fn roles_have_their_numbers() {
        let roles: Vec<_> = (0..5).map(|n| Role::try_from(n).unwrap()).collect();
        assert_eq!(
            roles.iter().map(|r| *r as u64).collect::<Vec<_>>(),
            [0, 1, 2, 3, 4]
        );
        assert!(roles.is_sorted());
        assert_eq!(Role::try_from(5), Err(MALFORMED));
    }

    /// The number of fields has to be right even if everything else is: with
    /// the right signature a file would have two forms.
    #[test]
    fn newer_version_is_told_before_what_is_wrong() {
        let start = |bytes: &[u8]| {
            let bytes = [bytes, &[0; 9]].concat();
            read_version(&mut Reader::new(&bytes), 1, 6)
        };
        assert_eq!(start(&[0x86, 1]), Ok(()));
        for wrong in [&[0x85, 1][..], &[0x87, 1], &[0x86, 0], &[0x86, 0xf6]] {
            assert_eq!(start(wrong), Err(MALFORMED));
        }
        for fields in [0x81, 0x86, 0x87] {
            assert_eq!(start(&[fields, 2]), Err(FormatError::UnknownVersion(2)));
        }
        let highest = start(&[0x86, 0x19, 0xff, 0xff]);
        assert_eq!(highest, Err(FormatError::UnknownVersion(u16::MAX)));
        // The number behind an array without fields is not its version.
        assert_eq!(start(&[0x80, 2]), Err(MALFORMED));
        assert_eq!(start(&[0x80, 1]), Err(MALFORMED));
    }

    #[test]
    fn public_keys_are_those_of_the_identity() {
        let me = identity(1);
        let keys = PublicKeys::of(&me);
        assert_eq!(*keys.id(), me.id());
        assert_eq!(*keys.signing(), me.signing.verifying_key());
        assert_eq!(keys.kem(), me.kem.public_key());
        // Those of two people do not go together.
        let other = PublicKeys::of(&identity(2));
        let mixed = PublicKeys::decode(&keys.signing, &other.kem).unwrap();
        assert!(mixed != keys && mixed != other);
        assert_eq!(
            PublicKeys::decode(&keys.signing[1..], &keys.kem),
            Err(MALFORMED)
        );
        assert_eq!(
            PublicKeys::decode(&keys.signing, &keys.kem[1..]),
            Err(MALFORMED)
        );
    }
}
