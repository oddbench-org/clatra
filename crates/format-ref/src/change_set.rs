//! Changes: who belongs to a storage, what each of them may do, and the root
//! key that comes with every change.
//!
//! Written from the specification, sentence by sentence, to check the core
//! against. This is about one file: whether it is in order, how it is made, and
//! what is in its `root`. What several changes together mean is not here.

use ciborium::Value;
use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    aead::{open, seal_with, sealed_len},
    cbor::{self, Fields},
    header::{SIGNATURE_LEN, VerifyingKey},
    identity::{Identity, KemPublicKey, SealedRoot, member_id, open_root, seal_root},
    keys::RootKeys,
    types::{Entropy, FormatError, Secret, fill_random},
    xwing::KEM_CT_LEN,
};

/// 64 MiB.
pub const MAX_CHANGE_LEN: usize = 67_108_864;
/// The version of the format that is described here.
pub const VERSION: u16 = 1;

pub const NOBODY: u8 = 0;
pub const VIEWER: u8 = 1;
pub const EDITOR: u8 = 2;
pub const ADMIN: u8 = 3;
pub const OWNER: u8 = 4;

pub(crate) const LABEL_SIGN_CONFIG: &str = "clatra/v1/sign-config";
pub(crate) const LABEL_OLDER_ROOTS_AAD: &str = "clatra/v1/older-roots";

/// `H` of the whole file: what a change, or a file with ways to sign in, is
/// called.
pub fn file_hash(file: &[u8]) -> [u8; 32] {
    Sha256::digest(file).into()
}

/// The name without its extension has to be the 64 hex characters of the hash.
/// If it is not, the file is damaged or still arriving, like one of another
/// form.
pub(crate) fn check_name(file: &[u8], stem: &str) -> Result<(), FormatError> {
    if stem != HEXLOWER.encode(&file_hash(file)) {
        return Err(FormatError::Malformed);
    }
    Ok(())
}

/// `vault_id` is the first 16 bytes of the Owner's identifier.
pub fn is_owner(id: &[u8; 32], vault_id: &[u8; 16]) -> bool {
    id.starts_with(vault_id)
}

/// Both public keys of one person.
#[derive(Clone, Debug, PartialEq)]
pub struct PublicKeys {
    pub signing: VerifyingKey,
    pub kem: KemPublicKey,
}

impl PublicKeys {
    pub fn of(identity: &Identity) -> PublicKeys {
        PublicKeys {
            signing: identity.signing.verifying_key(),
            kem: identity.kem.public_key(),
        }
    }

    pub fn id(&self) -> [u8; 32] {
        member_id(&self.signing, &self.kem)
    }
}

/// An identifier fits only one pair of keys, so it does not matter who gives
/// them.
pub(crate) fn find_keys<'a>(
    id: &[u8; 32],
    mut keys: impl Iterator<Item = &'a PublicKeys>,
) -> Result<&'a PublicKeys, FormatError> {
    keys.find(|keys| keys.id() == *id)
        .ok_or(FormatError::UnknownSigner)
}

/// What holds for one person from now on.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub keys: PublicKeys,
    pub role: u8,
    /// Hashes of the headers by this person that stay valid.
    pub files: Option<Vec<[u8; 32]>>,
    /// 1: the Owner's identity for every day.
    pub mark: u8,
}

impl Entry {
    fn value(&self) -> Value {
        Value::Array(vec![
            cbor::bytes(&self.keys.signing.encode()),
            cbor::bytes(&self.keys.kem.encode()),
            self.role.into(),
            self.files.as_deref().map_or(Value::Null, cbor::hashes),
            self.mark.into(),
        ])
    }

    /// Condition 6 for a body is here: decoding a key that is not good fails.
    fn read(mut f: Fields) -> Result<Entry, FormatError> {
        let entry = Entry {
            keys: PublicKeys {
                signing: VerifyingKey::decode(&f.bytes()?)?,
                kem: KemPublicKey::decode(&f.bytes()?)?,
            },
            role: f.int()?,
            files: f.optional_hashes()?,
            mark: f.int()?,
        };
        f.finish()?;
        if entry.role > OWNER || entry.mark > 1 {
            return Err(FormatError::Malformed);
        }
        Ok(entry)
    }
}

/// The root of a change, encrypted to one person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wrapping {
    pub id: [u8; 32],
    pub kem_ct: Vec<u8>,
    pub wrapped_root: Vec<u8>,
}

/// The root key that a change brings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Root {
    pub check: [u8; 32],
    /// The changes whose roots are in this one.
    pub older: Vec<[u8; 32]>,
    pub sealed: Option<Vec<u8>>,
    pub wraps: Vec<Wrapping>,
}

impl Root {
    fn value(&self) -> Value {
        let wrap = |w: &Wrapping| {
            Value::Array(vec![
                cbor::bytes(&w.id),
                cbor::bytes(&w.kem_ct),
                cbor::bytes(&w.wrapped_root),
            ])
        };
        Value::Array(vec![
            cbor::bytes(&self.check),
            cbor::hashes(&self.older),
            self.sealed.as_deref().map_or(Value::Null, cbor::bytes),
            Value::Array(self.wraps.iter().map(wrap).collect()),
        ])
    }

    fn read(mut f: Fields) -> Result<Root, FormatError> {
        let check = f.array()?;
        let older = f.hashes()?;
        let sealed = f.optional_bytes()?;
        let mut list = f.nested()?;
        f.finish()?;
        let mut wraps = Vec::new();
        while !list.is_empty() {
            let mut f = list.nested()?;
            wraps.push(Wrapping {
                id: f.array()?,
                kem_ct: f.array::<KEM_CT_LEN>()?.to_vec(),
                wrapped_root: f.array::<72>()?.to_vec(),
            });
            f.finish()?;
        }
        // In the order of the identifiers, nobody twice, at least one.
        if wraps.is_empty() || !wraps.is_sorted_by(|a, b| a.id < b.id) {
            return Err(FormatError::Malformed);
        }
        // `null` if `older` is empty, otherwise one root of 32 bytes for each.
        let sealed_as_it_must_be = (!older.is_empty()).then(|| sealed_len(32 * older.len()));
        if sealed.as_ref().map(Vec::len) != sealed_as_it_must_be {
            return Err(FormatError::Malformed);
        }
        Ok(Root {
            check,
            older,
            sealed,
            wraps,
        })
    }
}

/// The body of version 1.
#[derive(Clone, Debug, PartialEq)]
pub struct Body {
    pub people: Vec<Entry>,
    /// The changes that the maker knew and whose roots are not in this one.
    pub known: Vec<[u8; 32]>,
    pub root: Root,
    pub padding: Option<bool>,
}

impl Body {
    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(vec![
            Value::Array(self.people.iter().map(Entry::value).collect()),
            cbor::hashes(&self.known),
            self.root.value(),
            self.padding.map_or(Value::Null, Value::Bool),
        ])
    }

    /// The two identifiers are those of the change around it.
    pub fn decode(
        bytes: &[u8],
        vault_id: &[u8; 16],
        signer: &[u8; 32],
    ) -> Result<Body, FormatError> {
        let mut f = cbor::decode(bytes)?;
        let mut list = f.nested()?;
        let mut people = Vec::new();
        while !list.is_empty() {
            people.push(Entry::read(list.nested()?)?);
        }
        let body = Body {
            people,
            known: f.hashes()?,
            root: Root::read(f.nested()?)?,
            padding: f.optional_bool()?,
        };
        f.finish()?;
        if !body.is_in_order(vault_id, signer) {
            return Err(FormatError::Malformed);
        }
        Ok(body)
    }

    /// The conditions for a body, numbered as in the specification.
    fn is_in_order(&self, vault_id: &[u8; 16], signer: &[u8; 32]) -> bool {
        let ids: Vec<_> = self.people.iter().map(|e| e.keys.id()).collect();
        let everybody = || self.people.iter().zip(&ids);
        let marked = self.people.iter().filter(|e| e.mark == 1).count();
        let has_owner = ids.iter().any(|id| is_owner(id, vault_id));

        let nobody_twice = ids.is_sorted_by(|a, b| a < b);
        // 1. Role 4 stands exactly in an entry whose identifier begins with
        // `vault_id`; `padding` and exactly one mark 1 go with such an entry.
        let first = everybody().all(|(e, id)| (e.role == OWNER) == is_owner(id, vault_id))
            && self.padding.is_some() == has_owner
            && (!has_owner || marked == 1);
        // 2. Only the Owner gives a role 3 or 4, or a mark.
        let by_owner =
            is_owner(signer, vault_id) || self.people.iter().all(|e| e.role < ADMIN && e.mark == 0);
        // 3. Mark 1 stands only with role 2 or 3.
        let marks =
            (self.people.iter()).all(|e| e.mark == 0 || e.role == EDITOR || e.role == ADMIN);
        // 4. `files` is a list with roles 0 and 1, and `null` with the others.
        let files = (self.people.iter()).all(|e| e.files.is_some() == (e.role <= VIEWER));
        // 5. No hash is both in `known` and in `older`.
        let known_once =
            (self.known.iter()).all(|hash| self.root.older.binary_search(hash).is_err());
        // 6. The keys are good, or they would not have been decoded.
        nobody_twice && first && by_owner && marks && files && known_once
    }
}

/// The outer form of a change, the same in every version of the format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangeFile {
    pub version: u16,
    pub vault_id: [u8; 16],
    pub signer: [u8; 32],
    pub body: Vec<u8>,
    pub signature: Vec<u8>,
}

impl ChangeFile {
    fn fields(&self) -> Vec<Value> {
        vec![
            self.version.into(),
            cbor::bytes(&self.vault_id),
            cbor::bytes(&self.signer),
            cbor::bytes(&self.body),
        ]
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut fields = self.fields();
        fields.push(cbor::bytes(&self.signature));
        cbor::encode(fields)
    }

    pub fn decode(file: &[u8]) -> Result<ChangeFile, FormatError> {
        if file.len() > MAX_CHANGE_LEN {
            return Err(FormatError::TooLarge);
        }
        let mut f = cbor::decode(file)?;
        let change = ChangeFile {
            version: f.int()?,
            vault_id: f.array()?,
            signer: f.array()?,
            body: f.bytes()?,
            signature: f.bytes()?,
        };
        f.finish()?;
        if change.version == 0
            || (change.version == VERSION && change.signature.len() != SIGNATURE_LEN)
        {
            return Err(FormatError::Malformed);
        }
        Ok(change)
    }

    pub fn verify(&self, keys: &VerifyingKey) -> Result<(), FormatError> {
        let message = cbor::encode(self.fields());
        keys.verify(LABEL_SIGN_CONFIG, &message, &self.signature)
    }
}

/// A change of version 1 that is in order as far as its file can tell.
#[derive(Clone, Debug, PartialEq)]
pub struct Change {
    pub hash: [u8; 32],
    pub vault_id: [u8; 16],
    pub signer: [u8; 32],
    pub body: Body,
}

/// "Checks when reading", steps 1 to 4, for the file `<stem>.clc` in the
/// storage `vault_id`. `here` are the public keys that other changes give.
///
/// One part of step 4 needs the other changes and is not checked: that one of
/// those the change knows gives its signer role 3.
///
/// For a change of another version, `UnknownVersion` says that its signature is
/// right, so that it may announce this version (step 6).
pub fn read_change(
    file: &[u8],
    stem: &str,
    vault_id: &[u8; 16],
    here: &[PublicKeys],
) -> Result<Change, FormatError> {
    // Step 1. The length comes first, before the whole file is hashed.
    if file.len() > MAX_CHANGE_LEN {
        return Err(FormatError::TooLarge);
    }
    check_name(file, stem)?;
    let outer = ChangeFile::decode(file)?;
    // Step 2.
    if &outer.vault_id != vault_id {
        return Err(FormatError::AuthFailed);
    }
    // Step 3. What is left of a change of another version is the signature.
    if outer.version != VERSION {
        outer.verify(&find_keys(&outer.signer, here.iter())?.signing)?;
        return Err(FormatError::UnknownVersion(outer.version));
    }
    let body = Body::decode(&outer.body, vault_id, &outer.signer)?;
    // Step 4. Whoever is not the Owner has to know the change of the Owner
    // that made them an Admin, so they know at least one.
    let knows_none = body.known.is_empty() && body.root.older.is_empty();
    if !is_owner(&outer.signer, vault_id) && knows_none {
        return Err(FormatError::NotAMember);
    }
    let in_this_change = body.people.iter().map(|entry| &entry.keys);
    let keys = find_keys(&outer.signer, in_this_change.chain(here))?;
    outer.verify(&keys.signing)?;
    Ok(Change {
        hash: file_hash(file),
        vault_id: outer.vault_id,
        signer: outer.signer,
        body,
    })
}

/// What goes into a new change. Its maker puts nothing in order.
pub struct Draft {
    pub vault_id: [u8; 16],
    pub people: Vec<Entry>,
    pub known: Vec<[u8; 32]>,
    /// The hash of each older change with its root.
    pub older: Vec<([u8; 32], Secret<32>)>,
    /// Who gets the root.
    pub to: Vec<([u8; 32], KemPublicKey)>,
    pub padding: Option<bool>,
}

/// The file of a new change and the root that it brings.
pub fn make_change(draft: Draft, signer: &Identity) -> Result<(Vec<u8>, Secret<32>), FormatError> {
    make_change_with(draft, signer, &mut fill_random)
}

/// The random bytes in their order: the root, the nonce of `sealed` if there
/// are older roots, then for every wrapping the encryption of the root.
pub(crate) fn make_change_with(
    mut draft: Draft,
    signer: &Identity,
    rng: Entropy<'_>,
) -> Result<(Vec<u8>, Secret<32>), FormatError> {
    draft.people.sort_by_key(|entry| entry.keys.id());
    for files in draft.people.iter_mut().filter_map(|e| e.files.as_mut()) {
        files.sort();
    }
    draft.known.sort();
    draft.older.sort_by_key(|(hash, _)| *hash);
    draft.to.sort_by_key(|(id, _)| *id);

    let mut root = Zeroizing::new([0; 32]);
    rng(&mut *root);
    let root = Secret::from_bytes(*root);
    let keys = RootKeys::of(&root, &draft.vault_id);
    let older: Vec<_> = draft.older.iter().map(|(hash, _)| *hash).collect();
    let sealed = (!older.is_empty()).then(|| {
        let roots = draft.older.iter().flat_map(|(_, root)| *root.expose());
        let roots = Zeroizing::new(roots.collect::<Vec<u8>>());
        let aad = older_roots_aad(&draft.vault_id, &older);
        seal_with(&keys.older_roots, &aad, &roots, rng)
    });
    let mut wraps = Vec::new();
    for (id, kem) in &draft.to {
        let SealedRoot { kem_ct, wrapped } = seal_root(kem, &root, rng);
        wraps.push(Wrapping {
            id: *id,
            kem_ct,
            wrapped_root: wrapped,
        });
    }
    let body = Body {
        people: draft.people,
        known: draft.known,
        root: Root {
            check: keys.check,
            older,
            sealed,
            wraps,
        },
        padding: draft.padding,
    };
    let mut change = ChangeFile {
        version: VERSION,
        vault_id: draft.vault_id,
        signer: signer.id(),
        body: body.encode(),
        signature: Vec::new(),
    };
    // Whatever is wrong with the draft is found by reading.
    Body::decode(&change.body, &change.vault_id, &change.signer)?;
    let message = cbor::encode(change.fields());
    change.signature = signer.signing.sign(LABEL_SIGN_CONFIG, &message);
    let file = change.encode();
    if file.len() > MAX_CHANGE_LEN {
        return Err(FormatError::TooLarge);
    }
    Ok((file, root))
}

pub(crate) fn older_roots_aad(vault_id: &[u8; 16], older: &[[u8; 32]]) -> Vec<u8> {
    [LABEL_OLDER_ROOTS_AAD.as_bytes(), vault_id, &older.concat()].concat()
}

impl Change {
    /// The root of this change by the wrapping for `me`. One that does not open
    /// and one that gives something else are both `AuthFailed`.
    pub fn open_root(&self, me: &Identity) -> Result<Secret<32>, FormatError> {
        let id = me.id();
        let wrapping = self.body.root.wraps.iter().find(|w| w.id == id);
        let wrapping = wrapping.ok_or(FormatError::NotAMember)?;
        let root = open_root(
            &me.kem,
            &SealedRoot {
                kem_ct: wrapping.kem_ct.clone(),
                wrapped: wrapping.wrapped_root.clone(),
            },
        )?;
        if RootKeys::of(&root, &self.vault_id).check != self.body.root.check {
            return Err(FormatError::AuthFailed);
        }
        Ok(root)
    }

    /// What `sealed` holds for each change in `older`, in their order. If it
    /// does not open at all, there is nothing for any of them.
    ///
    /// `check_of` gives the `check` of the change that brought a root, if that
    /// change is here.
    pub fn open_older_roots(
        &self,
        root: &Secret<32>,
        check_of: impl Fn(&[u8; 32]) -> Option<[u8; 32]>,
    ) -> Result<Vec<OlderRoot>, FormatError> {
        let Some(sealed) = &self.body.root.sealed else {
            return Ok(Vec::new());
        };
        let older = &self.body.root.older;
        let keys = RootKeys::of(root, &self.vault_id);
        let aad = older_roots_aad(&self.vault_id, older);
        let plain = Zeroizing::new(open(&keys.older_roots, &aad, sealed)?);
        let (roots, _) = plain.as_chunks::<32>();
        let compare = |(change, root): (&[u8; 32], &[u8; 32])| {
            let root = Secret::from_bytes(*root);
            match check_of(change) {
                None => OlderRoot::Unchecked,
                Some(check) if RootKeys::of(&root, &self.vault_id).check == check => {
                    OlderRoot::Fits(root)
                }
                Some(_) => OlderRoot::DoesNotFit,
            }
        };
        Ok(older.iter().zip(roots).map(compare).collect())
    }
}

/// One of the older roots in a change. One that does not fit does not spoil the
/// others.
pub enum OlderRoot {
    Fits(Secret<32>),
    /// The change that brought it has another `check`.
    DoesNotFit,
    /// The change that brought it is not here, so nobody can tell yet.
    Unchecked,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(identity: &Identity, role: u8, mark: u8) -> Entry {
        Entry {
            keys: PublicKeys::of(identity),
            role,
            files: (role <= VIEWER).then(Vec::new),
            mark,
        }
    }

    fn vault_id(owner: &Identity) -> [u8; 16] {
        owner.id()[..16].try_into().unwrap()
    }

    fn stem(file: &[u8]) -> String {
        HEXLOWER.encode(&file_hash(file))
    }

    fn first(owner: &Identity, daily: &Identity) -> Draft {
        Draft {
            vault_id: vault_id(owner),
            people: vec![entry(owner, OWNER, 0), entry(daily, ADMIN, 1)],
            known: vec![],
            older: vec![],
            to: [owner, daily]
                .map(|i| (i.id(), i.kem.public_key()))
                .to_vec(),
            padding: Some(true),
        }
    }

    #[test]
    fn roots_go_from_change_to_change() {
        let (owner, daily, guest) = (
            Identity::generate(),
            Identity::generate(),
            Identity::generate(),
        );
        let vault_id = vault_id(&owner);
        let (file, root) = make_change(first(&owner, &daily), &owner).unwrap();
        let made = read_change(&file, &stem(&file), &vault_id, &[]).unwrap();
        for identity in [&owner, &daily] {
            assert_eq!(made.open_root(identity).unwrap().expose(), root.expose());
        }
        assert_eq!(made.open_root(&guest).err(), Some(FormatError::NotAMember));

        let adding = Draft {
            vault_id,
            people: vec![entry(&guest, EDITOR, 0)],
            known: vec![[9; 32]],
            older: vec![(made.hash, Secret::from_bytes(*root.expose()))],
            to: [&owner, &daily, &guest]
                .map(|i| (i.id(), i.kem.public_key()))
                .to_vec(),
            padding: None,
        };
        let (file, new_root) = make_change(adding, &daily).unwrap();
        let here = [PublicKeys::of(&daily)];
        let read = |here| read_change(&file, &stem(&file), &vault_id, here);
        assert_eq!(read(&[]), Err(FormatError::UnknownSigner));
        let added = read(&here).unwrap();
        let opened = added.open_root(&guest).unwrap();
        assert_eq!(opened.expose(), new_root.expose());
        let older = |check| added.open_older_roots(&opened, |_| check).unwrap();
        let [OlderRoot::Fits(fits)] = &older(Some(made.body.root.check))[..] else {
            panic!("the root of the first change fits");
        };
        assert_eq!(fits.expose(), root.expose());
        assert!(matches!(older(Some([0; 32]))[..], [OlderRoot::DoesNotFit]));
        assert!(matches!(older(None)[..], [OlderRoot::Unchecked]));
    }

    #[test]
    fn what_a_reader_refuses_is_not_made() {
        let (owner, daily) = (Identity::generate(), Identity::generate());
        let mut unmarked = first(&owner, &daily);
        unmarked.people[1].mark = 0;
        let mut to_nobody = first(&owner, &daily);
        to_nobody.to.clear();
        for draft in [unmarked, to_nobody] {
            assert_eq!(
                make_change(draft, &owner).err(),
                Some(FormatError::Malformed)
            );
        }
        // Nobody but the Owner makes the first one.
        assert_eq!(
            make_change(first(&owner, &daily), &daily).err(),
            Some(FormatError::Malformed)
        );
    }

    /// A file of exactly 64 MiB is read, and one byte more is not.
    #[test]
    fn the_longest_change() {
        let mut change = ChangeFile {
            version: 2,
            vault_id: [1; 16],
            signer: [2; 32],
            body: vec![0; MAX_CHANGE_LEN - 100],
            signature: vec![0; 64],
        };
        change
            .body
            .resize(2 * MAX_CHANGE_LEN - 100 - change.encode().len(), 0);
        let mut file = change.encode();
        assert_eq!(file.len(), MAX_CHANGE_LEN);
        assert!(ChangeFile::decode(&file) == Ok(change));
        file.push(0);
        assert!(ChangeFile::decode(&file) == Err(FormatError::TooLarge));
    }
}
