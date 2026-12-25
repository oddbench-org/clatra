//! A change: a file `config/<hash>.clc`.

use std::{collections::BTreeMap, ops::Range, sync::Arc};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{
    HashList, Id, KeyRing, PublicKeys, Role, is_owner, read_hashes, read_in_order, sign_array,
};
#[cfg(test)]
use crate::identity::SealedRoot;
use crate::{
    aead::{open, seal, sealed_len},
    cbor::{Reader, Writer, head_len},
    header::{SIGNATURE_LEN, VERIFYING_KEY_LEN},
    identity::{Identity, KEM_CT_LEN, KEM_PUBLIC_LEN, id_of_encoded, open_root, seal_root},
    keys::{check_of, fits, older_roots_key},
    labels::{LABEL_OLDER_ROOTS, LABEL_SIGN_CONFIG},
    types::{FormatError, Secret},
};

pub(super) const VERSION: u16 = 1;

pub const MAX_CHANGE_LEN: usize = 64 << 20;

/// What the first bytes of a change say. Nothing of it is proven.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Start {
    pub version: u16,
    pub storage_id: [u8; 16],
    pub signer: Id,
}

impl Start {
    /// It says that only a later version of this program can read the rest.
    pub fn is_newer(&self) -> bool {
        self.version > VERSION
    }

    /// The most bytes it takes: the array, the version, two strings.
    pub const LEN: usize = 1 + 3 + (1 + 16) + (2 + 32);

    /// From the first [`Start::LEN`] bytes of a file or more of them, to tell
    /// whether the rest is worth reading.
    pub fn read(first_bytes: &[u8]) -> Result<Start, FormatError> {
        Start::take(&mut Reader::new(first_bytes))
    }

    fn take(r: &mut Reader) -> Result<Start, FormatError> {
        r.array_of(5)?;
        let start = Start {
            version: r.uint()?,
            storage_id: *r.fixed()?,
            signer: *r.fixed()?,
        };
        if start.version == 0 {
            return Err(FormatError::Malformed);
        }
        Ok(start)
    }
}

/// The file of a change, whole and under its own name. What it says is known
/// after [`ChangeFile::check`].
pub struct ChangeFile {
    /// The label of the signature, and then the file. What is signed is the
    /// label and the file without its last field, one behind the other. With
    /// this order 64 MiB need no second copy.
    buffer: Vec<u8>,
    start: Start,
    hash: Id,
    /// Where they lie in `buffer`.
    body: Range<usize>,
    signature: Range<usize>,
}

impl ChangeFile {
    /// The bytes to leave free in front of the file, see [`ChangeFile::read`].
    pub const ROOM_IN_FRONT: usize = LABEL_SIGN_CONFIG.len();

    /// Reads a file found under the name `<name>.clc` in the folder of the
    /// storage. `buffer` holds [`ChangeFile::ROOM_IN_FRONT`] bytes of any
    /// content, then the file.
    ///
    /// - `TooLarge`: every program ignores it.
    /// - `Malformed`: it is damaged or still arriving, or `buffer` is shorter
    ///   than the room in front.
    /// - `AuthFailed`: it belongs to another storage.
    pub fn read(
        mut buffer: Vec<u8>,
        name: &Id,
        storage_id: &[u8; 16],
    ) -> Result<ChangeFile, FormatError> {
        let (room, file) = buffer
            .split_at_mut_checked(Self::ROOM_IN_FRONT)
            .ok_or(FormatError::Malformed)?;
        if file.len() > MAX_CHANGE_LEN {
            return Err(FormatError::TooLarge);
        }
        let hash: Id = Sha256::digest(&*file).into();
        if hash != *name {
            return Err(FormatError::Malformed);
        }
        room.copy_from_slice(LABEL_SIGN_CONFIG.as_bytes());

        let mut r = Reader::new(file);
        let start = Start::take(&mut r)?;
        let mut string = || {
            let len = r.bytes()?.len();
            let end = Self::ROOM_IN_FRONT + file.len() - r.left();
            Ok(end - len..end)
        };
        let (body, signature) = (string()?, string()?);
        r.end()?;
        // A later version can have signatures of another length.
        if start.version == VERSION && signature.len() != SIGNATURE_LEN {
            return Err(FormatError::Malformed);
        }
        if start.storage_id != *storage_id {
            return Err(FormatError::AuthFailed);
        }
        Ok(ChangeFile {
            buffer,
            start,
            hash,
            body,
            signature,
        })
    }

    pub fn start(&self) -> &Start {
        &self.start
    }

    pub fn hash(&self) -> &Id {
        &self.hash
    }

    /// The file as it was read, for a copy of it.
    pub fn bytes(&self) -> &[u8] {
        &self.buffer[Self::ROOM_IN_FRONT..]
    }

    /// What the file is, if everything holds that can be told from it and from
    /// the public keys in `ring`. That the signer, if not the Owner, was made
    /// an Admin by a change of the Owner that this one knows, takes the other
    /// changes: see [`KeyRing::add`].
    ///
    /// - `Malformed`: every program ignores it.
    /// - `NotAMember`: nobody but the Owner can sign a change that knows none.
    /// - `UnknownSigner`: neither `ring` nor, if the version is known, this
    ///   change gives the keys of the signer. Another change can bring them.
    /// - `BadSignature`: it is not by the one whom it names.
    pub fn check(&mut self, ring: &KeyRing) -> Result<Checked, FormatError> {
        if self.start.version == VERSION {
            return self.check_known_version(ring).map(Checked::Change);
        }
        // Its body can have another form, so keys in it do not help.
        let keys = ring.get(&self.start.signer);
        self.verify(keys.ok_or(FormatError::UnknownSigner)?)?;
        Ok(Checked::Newer(NewerChange {
            hash: self.hash,
            version: self.start.version,
            signer: self.start.signer,
        }))
    }

    fn check_known_version(&mut self, ring: &KeyRing) -> Result<Change, FormatError> {
        // Anybody can write down thousands of people. So before the signature
        // is right nothing is copied, and only one of all keys is looked at.
        let keys = self.keys_of_signer(ring)?;
        self.verify(&keys)?;
        self.change(ring)
    }

    /// What the file says, without a look at the signature. Only for a file
    /// that this device has put among its own copies after
    /// [`ChangeFile::check`], where nobody else can write.
    ///
    /// - `Malformed`, `NotAMember`: it is not what was put there.
    /// - `UnknownVersion`: a later program has been used on this device. That
    ///   anybody has signed the file, only `check` can tell.
    pub fn trust_own_copy(&self, ring: &KeyRing) -> Result<Change, FormatError> {
        if self.start.version != VERSION {
            return Err(FormatError::UnknownVersion(self.start.version));
        }
        self.change(ring)
    }

    fn verify(&mut self, keys: &PublicKeys) -> Result<(), FormatError> {
        // The number of fields: the signed array lacks the last one.
        self.buffer[Self::ROOM_IN_FRONT] -= 1;
        let signed = &self.buffer[..self.body.end];
        let signature = &self.buffer[self.signature.clone()];
        let result = keys.signing().verify_labelled(signed, signature);
        self.buffer[Self::ROOM_IN_FRONT] += 1;
        result
    }

    fn read_body(&self) -> Result<Body<'_>, FormatError> {
        Body::read(&self.buffer[self.body.clone()])
    }

    /// The body, if all holds that can be told without a look at the keys.
    fn body_that_holds(&self) -> Result<Body<'_>, FormatError> {
        let body = self.read_body()?;
        body.check(&self.start)?;
        // Whoever is not the Owner was made an Admin by a change they knew.
        let knows_none = body.known.is_empty() && body.older.is_empty();
        if knows_none && !is_owner(&self.start.signer, &self.start.storage_id) {
            return Err(FormatError::NotAMember);
        }
        Ok(body)
    }

    fn keys_of_signer(&self, ring: &KeyRing) -> Result<Arc<PublicKeys>, FormatError> {
        let body = self.body_that_holds()?;
        let signer = &self.start.signer;
        if let Some(keys) = ring.get(signer) {
            return Ok(keys.clone());
        }
        let entry = body.people.iter().find(|entry| entry.id == *signer);
        entry.ok_or(FormatError::UnknownSigner)?.keys(ring)
    }

    fn change(&self, ring: &KeyRing) -> Result<Change, FormatError> {
        let body = self.body_that_holds()?;
        let keys = body.people.iter().map(|entry| entry.keys(ring));
        Ok(Change {
            hash: self.hash,
            storage_id: self.start.storage_id,
            signer: self.start.signer,
            keys: keys.collect::<Result<_, _>>()?,
            people: body.people.iter().map(Entry::about).collect(),
            known: HashList(body.known.into()),
            older: HashList(body.older.into()),
            to: body.wraps.iter().map(|wrap| *wrap.id).collect(),
            check: *body.check,
            padding: body.padding,
        })
    }
}

/// What a file is that has passed [`ChangeFile::check`].
#[derive(Clone, Debug, PartialEq)]
pub enum Checked {
    Change(Change),
    Newer(NewerChange),
}

/// A change of a version that this program does not know, with the right
/// signature of `signer`. What it says is not known, and it is not *here* in
/// the sense of the format.
///
/// Whoever has an entry in any change can make one, also somebody who was
/// removed long ago. So what it means depends on what the signer is, which
/// takes all changes together: by most people it means nothing.
///
/// A device remembers those that it has seen, for one that is gone can be
/// missing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewerChange {
    pub hash: Id,
    pub version: u16,
    pub signer: Id,
}

/// The body of a change as it lies in the file, in the right form.
struct Body<'a> {
    people: Vec<Entry<'a>>,
    known: &'a [Id],
    check: &'a [u8; 32],
    older: &'a [Id],
    sealed: Option<&'a [u8]>,
    wraps: Vec<Wrap<'a>>,
    padding: Option<bool>,
}

struct Entry<'a> {
    /// Not in the file: it follows from the keys.
    id: Id,
    verifying_key: &'a [u8],
    kem_public: &'a [u8],
    role: Role,
    files: Option<&'a [Id]>,
    mark: bool,
}

struct Wrap<'a> {
    id: &'a Id,
    kem_ct: &'a [u8],
    wrapped_root: &'a [u8],
}

impl<'a> Body<'a> {
    fn read(bytes: &'a [u8]) -> Result<Body<'a>, FormatError> {
        let mut r = Reader::new(bytes);
        r.array_of(4)?;
        let people = read_in_order(&mut r, Entry::read, |entry| &entry.id)?;
        let known = read_hashes(&mut r)?;
        r.array_of(4)?;
        let check = r.fixed()?;
        let older = read_hashes(&mut r)?;
        let sealed = r.optional(Reader::bytes)?;
        let wraps = read_in_order(&mut r, Wrap::read, |wrap| wrap.id)?;
        let padding = r.optional(Reader::boolean)?;
        r.end()?;
        let len = (!older.is_empty()).then(|| sealed_len(32 * older.len()));
        if sealed.map(<[u8]>::len) != len || wraps.is_empty() {
            return Err(FormatError::Malformed);
        }
        Ok(Body {
            people,
            known,
            check,
            older,
            sealed,
            wraps,
            padding,
        })
    }

    fn write(&self) -> Vec<u8> {
        Writer::default()
            .array(4)
            .list(self.people.iter(), Entry::write)
            .bytes(self.known.as_flattened())
            .array(4)
            .bytes(self.check)
            .bytes(self.older.as_flattened())
            .optional(self.sealed, Writer::bytes)
            .list(self.wraps.iter(), Wrap::write)
            .optional(self.padding, Writer::boolean)
            .finish()
    }

    /// What has to hold for a body besides its form, as the format numbers it.
    /// The last one, that every public key is good, is checked where the keys
    /// are decoded.
    fn check(&self, start: &Start) -> Result<(), FormatError> {
        let is_owner = |id| is_owner(id, &start.storage_id);
        let by_the_owner = is_owner(&start.signer);
        let has_owner = self.people.iter().any(|entry| is_owner(&entry.id));
        let marks = self.people.iter().filter(|entry| entry.mark).count();
        let entries_hold = self.people.iter().all(|entry| {
            // 1. The Owner has the role 4, and nobody else.
            is_owner(&entry.id) == (entry.role == Role::Owner)
                // 2. Only the Owner makes Admins and gives mark 1.
                && (by_the_owner || entry.role < Role::Admin && !entry.mark)
                // 3. Mark 1 is for somebody who can write.
                && (!entry.mark || matches!(entry.role, Role::Editor | Role::Admin))
                // 4. Whoever may not write has a list of what stays valid.
                && entry.files.is_some() == (entry.role < Role::Editor)
        });
        let holds = entries_hold
            // 1.
            && self.padding.is_some() == has_owner
            && (!has_owner || marks == 1)
            // 5.
            && !have_one_in_common(self.known, self.older);
        if holds {
            Ok(())
        } else {
            Err(FormatError::Malformed)
        }
    }
}

/// Both in ascending order. Each can have two million, so they are walked
/// through together.
fn have_one_in_common(a: &[Id], b: &[Id]) -> bool {
    let mut b = b.iter().peekable();
    a.iter().any(|a| {
        while b.next_if(|b| *b < a).is_some() {}
        b.peek() == Some(&a)
    })
}

impl<'a> Entry<'a> {
    fn read(r: &mut Reader<'a>) -> Result<Entry<'a>, FormatError> {
        r.array_of(5)?;
        let verifying_key = r.fixed::<VERIFYING_KEY_LEN>()?;
        let kem_public = r.fixed::<KEM_PUBLIC_LEN>()?;
        Ok(Entry {
            id: id_of_encoded(verifying_key, kem_public),
            verifying_key,
            kem_public,
            role: r.uint()?,
            files: r.optional(read_hashes)?,
            mark: match r.uint()? {
                0u8 => false,
                1 => true,
                _ => return Err(FormatError::Malformed),
            },
        })
    }

    fn write<'w>(w: &'w mut Writer, entry: &Entry) -> &'w mut Writer {
        w.array(5)
            .bytes(entry.verifying_key)
            .bytes(entry.kem_public)
            .uint(entry.role as u8)
            .optional(entry.files, |w, files| w.bytes(files.as_flattened()))
            .uint(entry.mark)
    }

    /// Those in `ring` are known to be good.
    fn keys(&self, ring: &KeyRing) -> Result<Arc<PublicKeys>, FormatError> {
        if let Some(keys) = ring.get(&self.id) {
            return Ok(keys.clone());
        }
        PublicKeys::decode(self.verifying_key, self.kem_public).map(Arc::new)
    }

    fn about(&self) -> About {
        About {
            who: self.id,
            role: self.role,
            files: self.files.map(|files| HashList(files.into())),
            mark: self.mark,
        }
    }
}

impl<'a> Wrap<'a> {
    fn read(r: &mut Reader<'a>) -> Result<Wrap<'a>, FormatError> {
        r.array_of(3)?;
        Ok(Wrap {
            id: r.fixed()?,
            kem_ct: r.fixed::<KEM_CT_LEN>()?,
            wrapped_root: r.fixed::<{ sealed_len(32) }>()?,
        })
    }

    fn write<'w>(w: &'w mut Writer, wrap: &Wrap) -> &'w mut Writer {
        w.array(3)
            .bytes(wrap.id)
            .bytes(wrap.kem_ct)
            .bytes(wrap.wrapped_root)
    }
}

/// What a change says about one person from now on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct About {
    pub who: Id,
    pub role: Role,
    /// The headers by this person that stay valid. `None` for somebody who
    /// may write.
    pub files: Option<HashList>,
    /// This is the identity that the Owner uses every day.
    pub mark: bool,
}

/// What the file of a change says. There is none but of a file that has
/// passed [`ChangeFile::check`]. The encrypted roots stay in the file: they
/// are seldom needed.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct Change {
    pub hash: Id,
    pub storage_id: [u8; 16],
    pub signer: Id,
    /// In ascending order of the ids.
    pub people: Vec<About>,
    /// Their keys, in the same order.
    pub keys: Vec<Arc<PublicKeys>>,
    /// The changes that its maker knew, but for those in `older`.
    pub known: HashList,
    /// The changes whose roots are in this one.
    pub older: HashList,
    /// Who has a wrapping of the root.
    pub to: HashList,
    /// See [`crate::keys::check_of`].
    pub check: [u8; 32],
    /// Whether sizes are padded. `Some` if there is an entry of the Owner.
    pub padding: Option<bool>,
}

/// The root of an older change, as a newer one passes it on.
pub enum OlderRoot {
    Right(Secret<32>),
    /// Whoever made the newer change has put something else there.
    Wrong,
    /// The older change is not here. Until it is, nothing shows that the root
    /// is the right one.
    NotHere,
}

impl Change {
    /// Whether its maker knew the change with this hash.
    pub fn knows(&self, hash: &Id) -> bool {
        self.known.contains(hash) || self.older.contains(hash)
    }

    /// The root that this change brings, from the wrapping for `me`. `None` if
    /// there is none for them.
    ///
    /// - `AuthFailed`: it does not open or gives another root. That is the
    ///   fault of the maker of the change, who is to be named then.
    /// - `NotOfThisChange`: `file` is another one, by mistake of the caller.
    pub fn open_root(
        &self,
        file: &ChangeFile,
        me: &Identity,
    ) -> Result<Option<Secret<32>>, FormatError> {
        let body = self.body_in(file)?;
        let Ok(at) = body.wraps.binary_search_by_key(&&me.id(), |wrap| wrap.id) else {
            return Ok(None);
        };
        let wrap = &body.wraps[at];
        let root = open_root(&me.kem, wrap.kem_ct, wrap.wrapped_root)?;
        if !fits(&root, &self.storage_id, &self.check) {
            return Err(FormatError::AuthFailed);
        }
        Ok(Some(root))
    }

    /// The roots of the changes in `older`, in their order. `root` is that of
    /// this change, and `check` gives [`Change::check`] of another one that is
    /// here.
    ///
    /// - `AuthFailed`: they do not open at all. That is the fault of the maker
    ///   of the change, who is to be named then.
    /// - `NotOfThisChange`: `file` or `root` is another one, by mistake of the
    ///   caller.
    pub fn open_older_roots(
        &self,
        file: &ChangeFile,
        root: &Secret<32>,
        check: impl Fn(&Id) -> Option<[u8; 32]>,
    ) -> Result<Vec<(Id, OlderRoot)>, FormatError> {
        let body = self.body_in(file)?;
        let storage_id = &self.storage_id;
        if !fits(root, storage_id, &self.check) {
            return Err(FormatError::NotOfThisChange);
        }
        let Some(sealed) = body.sealed else {
            return Ok(Vec::new());
        };
        let key = older_roots_key(root, storage_id);
        let roots = Zeroizing::new(open(
            &key,
            &older_roots_aad(storage_id, body.older),
            sealed,
        )?);
        let judged = body
            .older
            .iter()
            .zip(roots.as_chunks().0)
            .map(|(id, root)| {
                let root = Secret::from_bytes(*root);
                let judged = match check(id) {
                    None => OlderRoot::NotHere,
                    Some(check) if fits(&root, storage_id, &check) => OlderRoot::Right(root),
                    Some(_) => OlderRoot::Wrong,
                };
                (*id, judged)
            });
        Ok(judged.collect())
    }

    /// The hash has shown that `file` is what was checked before.
    fn body_in<'a>(&self, file: &'a ChangeFile) -> Result<Body<'a>, FormatError> {
        if file.hash != self.hash {
            return Err(FormatError::NotOfThisChange);
        }
        file.read_body()
    }
}

/// Binds the older roots to the storage and to the changes they belong to.
fn older_roots_aad(storage_id: &[u8; 16], older: &[Id]) -> Vec<u8> {
    [
        LABEL_OLDER_ROOTS.as_bytes(),
        storage_id,
        older.as_flattened(),
    ]
    .concat()
}

/// What a new change is to say about one person.
#[derive(Clone, Debug)]
pub struct NewEntry {
    pub keys: Arc<PublicKeys>,
    pub role: Role,
    pub files: Option<HashList>,
    pub mark: bool,
}

/// A change to be made. Lists can be in any order.
pub(super) struct NewChange<'a> {
    pub storage_id: [u8; 16],
    pub people: Vec<NewEntry>,
    pub known: HashList,
    /// The changes whose roots are passed on, with these roots.
    pub older: BTreeMap<Id, &'a Secret<32>>,
    /// Who gets the new root.
    pub to: Vec<Arc<PublicKeys>>,
    pub padding: Option<bool>,
}

impl NewChange<'_> {
    /// The signed file, what it says, and its new root. Whether the change is
    /// wise is not looked at.
    ///
    /// - `Malformed`: it breaks one of the rules for a body.
    /// - `NotAMember`: it knows no change, and `by` is not the Owner.
    /// - `TooLarge`: over [`MAX_CHANGE_LEN`].
    pub fn sign(mut self, by: &Identity) -> Result<(ChangeFile, Change, Secret<32>), FormatError> {
        let (body, root) = self.body();
        let storage_id = &self.storage_id;
        let unsigned = labelled(by, storage_id, VERSION, &body);
        // It can have 64 MiB.
        drop(body);
        let buffer = sign_array(by, LABEL_SIGN_CONFIG, unsigned);
        let hash = Sha256::digest(&buffer[ChangeFile::ROOM_IN_FRONT..]).into();
        let mut file = ChangeFile::read(buffer, &hash, storage_id)?;
        let change = file.check_known_version(&KeyRing::of([by]))?;
        Ok((file, change, root))
    }

    /// The length that the file will have.
    pub(super) fn file_len(&self) -> usize {
        let list = |hashes: usize| string_len(size_of::<Id>() * hashes);
        let entries = self.people.iter().map(|entry| {
            let files = entry.files.as_ref().map_or(1, |files| list(files.len()));
            // The head, the role and the mark take a byte each.
            3 + string_len(VERIFYING_KEY_LEN) + string_len(KEM_PUBLIC_LEN) + files
        });
        let sealed = match self.older.len() {
            0 => 1,
            older => string_len(sealed_len(32 * older)),
        };
        let wrap = 1 + string_len(32) + string_len(KEM_CT_LEN) + string_len(sealed_len(32));
        let body = (1 + head_len(self.people.len()) + entries.sum::<usize>())
            + list(self.known.len())
            + (1 + string_len(32) + list(self.older.len()) + sealed)
            + (head_len(self.to.len()) + wrap * self.to.len())
            + 1;
        2 + string_len(16) + string_len(32) + string_len(body) + string_len(SIGNATURE_LEN)
    }

    /// The body, and the new root in it.
    fn body(&mut self) -> (Vec<u8>, Secret<32>) {
        self.people.sort_by_key(|entry| *entry.keys.id());
        self.to.sort_by_key(|keys| *keys.id());
        let storage_id = &self.storage_id;
        let root = Secret::random();
        let older: Vec<Id> = self.older.keys().copied().collect();
        let sealed = (!older.is_empty()).then(|| {
            // Reserved, so that no part of it is left behind when it grows.
            let mut roots = Zeroizing::new(Vec::with_capacity(32 * older.len()));
            for root in self.older.values() {
                roots.extend_from_slice(root.expose());
            }
            let key = older_roots_key(&root, storage_id);
            seal(&key, &older_roots_aad(storage_id, &older), &roots)
        });
        let wraps = self.to.iter().map(|keys| seal_root(&keys.kem(), &root));
        let wraps: Vec<_> = wraps.collect();
        let body = Body {
            people: self.people.iter().map(NewEntry::entry).collect(),
            known: &self.known,
            check: &check_of(&root, storage_id),
            older: &older,
            sealed: sealed.as_deref(),
            wraps: (self.to.iter().zip(&wraps))
                .map(|(keys, wrap)| Wrap {
                    id: keys.id(),
                    kem_ct: &wrap.kem_ct,
                    wrapped_root: &wrap.wrapped,
                })
                .collect(),
            padding: self.padding,
        };
        (body.write(), root)
    }
}

/// Of a string with its head.
fn string_len(len: usize) -> usize {
    head_len(len) + len
}

/// What is signed: the label and all fields but the signature.
fn labelled(by: &Identity, storage_id: &[u8; 16], version: u16, body: &[u8]) -> Vec<u8> {
    Writer::after(LABEL_SIGN_CONFIG)
        .array(4)
        .uint(version)
        .bytes(storage_id)
        .bytes(&by.id())
        .bytes(body)
        .finish()
}

/// The file of a change as a program of the next version may sign it. This one
/// knows only its outer form, so `body` can be anything.
#[cfg(any(test, feature = "testing"))]
pub fn next_version_change(by: &Identity, storage_id: &[u8; 16], body: &[u8]) -> Vec<u8> {
    let unsigned = labelled(by, storage_id, VERSION + 1, body);
    sign_array(by, LABEL_SIGN_CONFIG, unsigned).split_off(ChangeFile::ROOM_IN_FRONT)
}

/// A change that says just this, wise or not, for tests of other crates: what
/// a program that keeps to no rule can leave in the folder. `to` get its root.
/// Gives the bytes of the file and what it says.
///
/// # Panics
///
/// If no reader would take it.
#[cfg(any(test, feature = "testing"))]
pub fn any_change(
    by: &Identity,
    storage_id: &[u8; 16],
    people: Vec<NewEntry>,
    known: &[Id],
    to: &[&Identity],
) -> (Vec<u8>, Change) {
    let to = to.iter().map(|one| PublicKeys::of(one)).collect();
    any_change_to(by, storage_id, people, known, &[], to)
}

/// As [`any_change`], but what `closed_to` gets does not open, which nobody else
/// can see. The others get a wrong root for each change in `older`.
#[cfg(any(test, feature = "testing"))]
pub fn change_closed_to(
    closed_to: &Identity,
    by: &Identity,
    storage_id: &[u8; 16],
    people: Vec<NewEntry>,
    known: &[Id],
    older: &[Id],
    to: &[&Identity],
) -> (Vec<u8>, Change) {
    let mut to: Vec<PublicKeys> = to.iter().map(|one| PublicKeys::of(one)).collect();
    to.push(PublicKeys {
        id: closed_to.id(),
        ..PublicKeys::of(by)
    });
    any_change_to(by, storage_id, people, known, older, to)
}

#[cfg(any(test, feature = "testing"))]
fn any_change_to(
    by: &Identity,
    storage_id: &[u8; 16],
    people: Vec<NewEntry>,
    known: &[Id],
    older: &[Id],
    to: Vec<PublicKeys>,
) -> (Vec<u8>, Change) {
    let wrong = Secret::from_bytes([0xbb; 32]);
    let new = NewChange {
        storage_id: *storage_id,
        people,
        known: known.iter().copied().collect(),
        older: older.iter().map(|change| (*change, &wrong)).collect(),
        to: to.into_iter().map(Arc::new).collect(),
        padding: known.is_empty().then_some(true),
    };
    let (file, change, _) = new.sign(by).expect("a change that can be read");
    (file.bytes().to_vec(), change)
}

impl NewEntry {
    fn entry(&self) -> Entry<'_> {
        Entry {
            id: *self.keys.id(),
            verifying_key: &self.keys.signing,
            kem_public: &self.keys.kem,
            role: self.role,
            files: self.files.as_deref(),
            mark: self.mark,
        }
    }

    pub(super) fn about(&self) -> About {
        About {
            who: *self.keys.id(),
            role: self.role,
            files: self.files.clone(),
            mark: self.mark,
        }
    }
}

/// To sign takes much longer than everything else, and whoever only opens roots
/// does not look at it. These files are read with
/// [`ChangeFile::trust_own_copy`].
#[cfg(test)]
mod unsigned {
    use super::*;

    fn file(by: &Identity, storage_id: &[u8; 16], body: &[u8]) -> ChangeFile {
        let mut buffer = labelled(by, storage_id, VERSION, body);
        buffer[ChangeFile::ROOM_IN_FRONT] += 1;
        buffer.extend(Writer::default().bytes(&[0; SIGNATURE_LEN]).finish());
        let hash = Sha256::digest(&buffer[ChangeFile::ROOM_IN_FRONT..]).into();
        ChangeFile::read(buffer, &hash, storage_id).unwrap()
    }

    impl NewChange<'_> {
        /// As [`NewChange::sign`].
        pub fn leave_unsigned(mut self, by: &Identity) -> (ChangeFile, Secret<32>) {
            let (body, root) = self.body();
            (file(by, &self.storage_id, &body), root)
        }
    }

    impl ChangeFile {
        /// With other wrappings, or with older roots that do not open. Only
        /// those who open it can see that.
        pub fn with_faults(
            &self,
            by: &Identity,
            wraps: &BTreeMap<Id, SealedRoot>,
            older_roots_open: bool,
        ) -> ChangeFile {
            let mut body = self.read_body().unwrap();
            for wrap in &mut body.wraps {
                if let Some(other) = wraps.get(wrap.id) {
                    wrap.kem_ct = &other.kem_ct;
                    wrap.wrapped_root = &other.wrapped;
                }
            }
            let mut sealed = body.sealed.map(<[u8]>::to_vec);
            if let Some(last) = sealed.as_mut().and_then(|sealed| sealed.last_mut()) {
                *last ^= u8::from(!older_roots_open);
            }
            body.sealed = sealed.as_deref();
            file(by, &self.start.storage_id, &body.write())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use proptest::{prelude::*, sample::Index};
    use serde_json::Value;

    use super::{
        super::testing::{
            STORAGE, array, entry, first, hex, identity, nothing_new, storage_of, vectors,
        },
        *,
    };
    use crate::types::fixed;

    const CONFIG: &str = include_str!("../../../../vectors/v1/config.json");

    fn read(file: &[u8], storage_id: &[u8; 16]) -> Result<ChangeFile, FormatError> {
        let buffer = [&[0; ChangeFile::ROOM_IN_FRONT], file].concat();
        ChangeFile::read(buffer, &Sha256::digest(file).into(), storage_id)
    }

    /// A file with this body, signed by `by`, whatever the body is.
    fn with_body(by: &Identity, storage_id: &[u8; 16], version: u16, body: &[u8]) -> ChangeFile {
        let buffer = labelled(by, storage_id, version, body);
        let buffer = sign_array(by, LABEL_SIGN_CONFIG, buffer);
        read(&buffer[ChangeFile::ROOM_IN_FRONT..], storage_id).unwrap()
    }

    /// The error of a change that nobody can sign.
    fn refused(new: NewChange, by: &Identity) -> FormatError {
        new.sign(by).err().expect("it must be refused")
    }

    #[test]
    fn changes_are_made_as_the_vectors_have_them() {
        for v in vectors(CONFIG) {
            let (i, e, name) = (&v["inputs"], &v["expected"], &v["name"]);
            let list = |field: &str| i[field].as_array().unwrap().iter();
            let people = list("people").map(|p| {
                let public = PublicKeys::decode(&hex(&p["verifying_key"]), &hex(&p["kem_public"]));
                let files = p["files"].as_array();
                NewEntry {
                    keys: Arc::new(public.unwrap()),
                    role: p["role"].as_u64().unwrap().try_into().unwrap(),
                    files: files.map(|files| files.iter().map(array).collect()),
                    mark: p["mark"] == 1,
                }
            });
            let older: Vec<(Id, Secret<32>)> = list("older")
                .map(|o| (array(&o["change"]), Secret::from_bytes(array(&o["root"]))))
                .collect();
            // Of those who get the root only one key is given. The other is
            // not in the file, only the id of both, so it is taken from there.
            let to = list("to").map(|to| {
                let mut keys = PublicKeys::of(&identity(1));
                keys.id = array(&to["id"]);
                keys.kem = hex(&to["kem_public"]).into();
                Arc::new(keys)
            });
            let new = NewChange {
                storage_id: array(&i["vault_id"]),
                people: people.collect(),
                known: list("known").map(array).collect(),
                older: older.iter().map(|(id, root)| (*id, root)).collect(),
                to: to.collect(),
                padding: i["padding"].as_bool(),
            };
            let signer = Identity::from_seed(&Secret::from_bytes(array(&i["signer_identity"])));
            let made = fixed::with(&hex(&i["randomness"]), || new.sign(&signer));
            let (file, change, root) = made.unwrap();
            assert!(file.bytes() == hex(&e["change"]), "{name}");
            assert_eq!(change.hash, array(&e["hash"]), "{name}");
            assert_eq!(root.expose(), &array(&e["root"]), "{name}");
            if let Some(key) = e["older_roots"].as_str().map(|_| array(&e["older_roots"])) {
                let own = older_roots_key(&root, &array(&i["vault_id"]));
                assert_eq!(own.expose(), &key, "{name}");
            }
            // Written again it is the same.
            let body = file.read_body().unwrap();
            assert!(body.write() == file.buffer[file.body.clone()], "{name}");
        }
    }

    #[test]
    fn file_is_as_it_was_after_the_signature_was_checked() {
        let (owner, daily) = (identity(1), identity(2));
        let (made, ..) = first(&owner, &daily).sign(&owner).unwrap();
        let bytes = made.bytes().to_vec();
        assert_eq!(bytes[0], 0x85);
        assert_eq!(Sha256::digest(&bytes)[..], made.hash()[..]);
        let mut broken = bytes.clone();
        *broken.last_mut().unwrap() ^= 1;
        for (bytes, is_right) in [(bytes, true), (broken, false)] {
            let mut file = read(&bytes, &storage_of(&owner)).unwrap();
            for _ in 0..2 {
                let result = file.check(&KeyRing::default());
                assert_eq!(result.is_ok(), is_right);
                assert!(file.bytes() == bytes);
            }
        }
    }

    /// Anybody can write down thousands of people, and to look at their keys
    /// takes much longer than to find that the signature is wrong.
    #[test]
    fn keys_of_others_are_looked_at_after_the_signature() {
        let (owner, other) = (identity(1), identity(2));
        let storage_id = storage_of(&owner);
        let mut signing = other.signing.verifying_key().encode();
        // Not the encoding of a good point.
        signing[VERIFYING_KEY_LEN - 32..].fill(0);
        let kem = other.kem.public_key().encode();
        let (good, ..) = nothing_new(storage_id, &owner).sign(&owner).unwrap();
        let mut body = good.read_body().unwrap();
        body.people.push(Entry {
            id: id_of_encoded(&signing, &kem),
            verifying_key: &signing,
            kem_public: &kem,
            role: Role::Editor,
            files: None,
            mark: false,
        });
        let file = with_body(&owner, &storage_id, 1, &body.write());
        let mut forged = file.bytes().to_vec();
        *forged.last_mut().unwrap() ^= 1;
        let check = |bytes: &[u8], ring| read(bytes, &storage_id).unwrap().check(ring).err();
        let (known, nobody) = (KeyRing::of([&owner]), KeyRing::default());
        assert_eq!(check(&forged, &known), Some(FormatError::BadSignature));
        assert_eq!(check(&forged, &nobody), Some(FormatError::UnknownSigner));
        assert_eq!(check(file.bytes(), &known), Some(FormatError::Malformed));
    }

    /// What a caller can ask for by mistake. The rest is in the vectors.
    #[test]
    fn what_no_change_may_say_is_not_signed() {
        let (owner, daily, other) = (identity(1), identity(2), identity(3));
        let storage_id = storage_of(&owner);
        let new = || nothing_new(storage_id, &owner);
        assert!(first(&owner, &daily).sign(&owner).is_ok());
        assert!(new().sign(&other).is_ok());

        let twice = NewChange {
            people: vec![entry(&other, Role::Editor), entry(&other, Role::Viewer)],
            ..new()
        };
        assert_eq!(refused(twice, &owner), FormatError::Malformed);
        let to_nobody = NewChange {
            to: Vec::new(),
            ..new()
        };
        assert_eq!(refused(to_nobody, &owner), FormatError::Malformed);
        let admin = || NewChange {
            people: vec![entry(&daily, Role::Admin)],
            ..new()
        };
        assert!(admin().sign(&owner).is_ok());
        assert_eq!(refused(admin(), &other), FormatError::Malformed);
        let root = Secret::random();
        let known_and_older = NewChange {
            older: [([1; 32], &root)].into(),
            ..new()
        };
        assert_eq!(refused(known_and_older, &owner), FormatError::Malformed);
        let knows_nothing = || NewChange {
            known: HashList::default(),
            ..new()
        };
        assert!(knows_nothing().sign(&owner).is_ok());
        assert_eq!(refused(knows_nothing(), &other), FormatError::NotAMember);
    }

    #[test]
    fn hashes_in_both_lists_are_found() {
        let list = |hashes: &[u8]| -> Vec<Id> { hashes.iter().map(|n| [*n; 32]).collect() };
        for (a, b, expected) in [
            (&[][..], &[][..], false),
            (&[1], &[], false),
            (&[1, 3, 5], &[0, 2, 4, 6], false),
            (&[1, 3, 5], &[5], true),
            (&[1], &[1, 2, 3], true),
            (&[2, 3], &[0, 1, 3, 9], true),
        ] {
            assert_eq!(have_one_in_common(&list(a), &list(b)), expected);
            assert_eq!(have_one_in_common(&list(b), &list(a)), expected);
        }
    }

    #[test]
    fn start_is_enough_to_know_storage_and_signer() {
        let owner = identity(1);
        for version in [1, 300] {
            let file = with_body(&owner, &STORAGE, version, &[0; 100]);
            let start = Start::read(&file.bytes()[..Start::LEN]).unwrap();
            assert_eq!(&start, file.start());
            let expected = Start {
                version,
                storage_id: STORAGE,
                signer: owner.id(),
            };
            assert_eq!(start, expected);
            // The shorter version takes two bytes less.
            let needed = Start::LEN - if version == 1 { 2 } else { 0 };
            for len in 0..needed {
                assert!(Start::read(&file.bytes()[..len]).is_err(), "{len}");
            }
        }
    }

    #[test]
    fn buffer_without_the_room_is_refused() {
        let (owner, daily) = (identity(1), identity(2));
        let (file, ..) = first(&owner, &daily).sign(&owner).unwrap();
        let storage_id = storage_of(&owner);
        for bytes in [file.bytes(), &file.bytes()[..5], &[]] {
            let result = ChangeFile::read(bytes.to_vec(), file.hash(), &storage_id);
            assert_eq!(result.err(), Some(FormatError::Malformed));
        }
    }

    /// Only with the signature of somebody known, and its body does not matter.
    #[test]
    fn newer_version_comes_with_its_signer() {
        let (owner, daily) = (identity(1), identity(2));
        let storage_id = storage_of(&owner);
        let (known, nobody) = (KeyRing::of([&owner]), KeyRing::default());
        // A body that gives the keys of the signer in the present form.
        let (first, ..) = first(&owner, &daily).sign(&owner).unwrap();
        let body = &first.buffer[first.body.clone()];
        for body in [body, b"anything", &[]] {
            let bytes = next_version_change(&owner, &storage_id, body);
            let mut file = read(&bytes, &storage_id).unwrap();
            let newer = NewerChange {
                hash: *file.hash(),
                version: 2,
                signer: owner.id(),
            };
            assert_eq!(file.check(&known), Ok(Checked::Newer(newer)));
            assert_eq!(file.check(&nobody), Err(FormatError::UnknownSigner));
            assert_eq!(
                file.trust_own_copy(&known),
                Err(FormatError::UnknownVersion(2))
            );
            let mut forged = file.bytes().to_vec();
            *forged.last_mut().unwrap() ^= 1;
            let forged = read(&forged, &storage_id).unwrap().check(&known);
            assert_eq!(forged, Err(FormatError::BadSignature));
        }
    }

    #[test]
    fn copy_of_this_device_is_read_without_its_signature() {
        let (owner, daily) = (identity(1), identity(2));
        let (file, change, _) = first(&owner, &daily).sign(&owner).unwrap();
        let mut bytes = file.bytes().to_vec();
        *bytes.last_mut().unwrap() ^= 1;
        let mut file = read(&bytes, &storage_of(&owner)).unwrap();
        let nobody = KeyRing::default();
        assert_eq!(file.check(&nobody), Err(FormatError::BadSignature));
        let copy = file.trust_own_copy(&nobody).unwrap();
        let hash = copy.hash;
        assert_eq!(Change { hash, ..change }, copy);
    }

    /// Nothing but the signature is taken on trust.
    #[test]
    fn copy_of_this_device_has_to_keep_the_rules() {
        let (owner, daily, other) = (identity(1), identity(2), identity(3));
        let storage_id = storage_of(&owner);
        let trust = |by: &Identity, body: &Body| {
            let file = with_body(by, &storage_id, 1, &body.write());
            file.trust_own_copy(&KeyRing::default()).err()
        };
        let (file, ..) = first(&owner, &daily).sign(&owner).unwrap();
        let mut body = file.read_body().unwrap();
        assert_eq!(trust(&owner, &body), None);
        body.padding = None;
        assert_eq!(trust(&owner, &body), Some(FormatError::Malformed));

        let (file, ..) = nothing_new(storage_id, &owner).sign(&owner).unwrap();
        let mut body = file.read_body().unwrap();
        assert_eq!(trust(&other, &body), None);
        body.known = &[];
        assert_eq!(trust(&other, &body), Some(FormatError::NotAMember));
    }

    #[test]
    fn known_keys_are_not_kept_twice() {
        let (owner, daily) = (identity(1), identity(2));
        let (mut file, ..) = first(&owner, &daily).sign(&owner).unwrap();
        let mut ring = KeyRing::default();
        let change = file.check_known_version(&ring).unwrap();
        assert!(ring.add(&change));
        let again = file.check_known_version(&ring).unwrap();
        let same = change.keys.iter().zip(&again.keys);
        assert!(same.into_iter().all(|(a, b)| Arc::ptr_eq(a, b)));
        assert!(Arc::ptr_eq(ring.get(&owner.id()).unwrap(), {
            let at = change.people.iter().position(|p| p.who == owner.id());
            &change.keys[at.unwrap()]
        }));
    }

    #[test]
    fn roots_are_opened_in_their_own_file_only() {
        let (owner, daily) = (identity(1), identity(2));
        let (file, change, root) = first(&owner, &daily).sign(&owner).unwrap();
        let (other, ..) = first(&owner, &daily).sign(&owner).unwrap();
        let wrong = change.open_root(&other, &owner);
        assert_eq!(wrong.err(), Some(FormatError::NotOfThisChange));
        for (file, root) in [(&other, &root), (&file, &Secret::random())] {
            let wrong = change.open_older_roots(file, root, |_| None);
            assert_eq!(wrong.err(), Some(FormatError::NotOfThisChange));
        }
        assert!(change.open_root(&file, &owner).unwrap().is_some());
        // The everyday identity was given none.
        assert!(change.open_root(&file, &daily).unwrap().is_none());
        assert!(
            change
                .open_older_roots(&file, &root, |_| None)
                .unwrap()
                .is_empty()
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(400))]

        /// Signed anew, so that the damage is not only found by the signature:
        /// whoever makes a change can write anything into it.
        #[test]
        fn damaged_bodies_never_panic_and_have_one_form(
            which in any::<Index>(),
            changes in prop::collection::vec((any::<Index>(), 0u8..4, any::<u8>()), 1..4),
            near_end in any::<bool>(),
        ) {
            static ALL: LazyLock<Vec<Value>> = LazyLock::new(|| vectors(CONFIG));
            let v = &ALL[which.index(ALL.len())];
            let i = &v["inputs"];
            let storage_id = array(&i["vault_id"]);
            let signer = Identity::from_seed(&Secret::from_bytes(array(&i["signer_identity"])));
            let good = read(&hex(&v["expected"]["change"]), &storage_id).unwrap();
            let mut body = good.buffer[good.body.clone()].to_vec();
            for (at, kind, byte) in changes {
                // Behind the people there is more structure and fewer keys.
                let range = if near_end { body.len().min(1500) } else { body.len() };
                if range == 0 {
                    break;
                }
                let at = body.len() - 1 - at.index(range);
                match kind {
                    0 => body[at] = byte,
                    1 => body.truncate(at),
                    2 => body.insert(at, byte),
                    _ => drop(body.remove(at)),
                }
            }
            if let Ok(read) = Body::read(&body) {
                prop_assert!(read.write() == body);
            }
            let mut file = with_body(&signer, &storage_id, 1, &body);
            if let Ok(change) = file.check_known_version(&KeyRing::of([&signer])) {
                let root = Secret::from_bytes(array(&v["expected"]["root"]));
                let _ = change.open_root(&file, &signer);
                let _ = change.open_older_roots(&file, &root, |_| Some([0; 32]));
            }
        }
    }
}
