//! The ways in which a member signs in: a file `config/<hash>.clw`.
//!
//! A way keeps the identity of its member encrypted, under a password, a
//! recovery key or a key file. Whose way it is decides whether it may be tried
//! and whether what it opens counts, so a way is only opened as a part of its
//! file, see [`WayOf`].

use std::collections::BTreeSet;

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::hmac::digest::CtOutput;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use super::{HashList, Id, KeyRing, is_owner, read_hashes, read_version, sign_array, verify_array};
use crate::{
    aead::{seal, sealed_len},
    cbor::{Reader, Writer},
    header::SIGNATURE_LEN,
    identity::{Argon2Cost, Argon2Params, Identity},
    keys::{hkdf_sha512, unwrap_secret},
    labels::{LABEL_KEY_FILE, LABEL_PASSWORD, LABEL_RECOVERY, LABEL_SIGN_WAYS},
    names::is_known,
    types::{FormatError, Secret},
};

const VERSION: u16 = 1;
const PASSWORD: u16 = 1;
const RECOVERY: u16 = 2;
const KEY_FILE: u16 = 3;

pub const MAX_WAYS_LEN: usize = 64 << 10;
/// In one file.
pub const MAX_WAYS: usize = 16;
/// Of a new key file that opens a way alone.
pub const MIN_KEY_FILE_LEN: usize = 32;
const MAX_FIELDS_LEN: usize = 1024;
const WRAPPED_LEN: usize = sealed_len(96);
/// With the head of its string.
const SIGNATURE_FIELD_LEN: usize = 3 + SIGNATURE_LEN;

/// Opens a way, or has to open one that is to be made. Not `Debug`: it is
/// secret.
#[derive(Clone, Copy)]
pub enum WayKey<'a> {
    Password {
        text: &'a str,
        /// If the way needs this file besides the password.
        key_file: Option<&'a [u8]>,
    },
    /// 256 random bits, shown once.
    Recovery(&'a Secret<32>),
    /// Alone it opens the way.
    KeyFile(&'a [u8]),
}

/// A way to be made, with what is to open it.
#[derive(Clone, Copy)]
pub enum NewWay<'a> {
    Password {
        text: &'a str,
        key_file: Option<&'a [u8]>,
        cost: Argon2Cost,
    },
    Recovery(&'a RecoveryKey),
    /// Alone it is not stretched, so it must contain at least 256 random bits.
    /// Whether they are random, nobody can check, only that there are
    /// [`MIN_KEY_FILE_LEN`] bytes. Any other file belongs to a password.
    KeyFile(&'a [u8]),
}

/// A recovery key that a person has. A way is made with no other one: the key
/// is shown once, and nothing but the Owner's opens the keys of the Owner.
pub struct RecoveryKey(Secret<32>);

impl RecoveryKey {
    /// One that a person has entered and that opens somebody by these files
    /// already, for example to go on after an interruption. Any other can only be
    /// a [`NewRecoveryKey`], or nobody might have written it down. Also one that
    /// was replaced: that can have been done because others know it.
    pub fn in_use(entered: Secret<32>, files: &[WaysFile]) -> Option<RecoveryKey> {
        let members: BTreeSet<&Id> = files.iter().map(|file| &file.member).collect();
        let in_use = members.into_iter().flat_map(|who| ways_in_use(files, who));
        let mut ways = in_use.flat_map(WaysFile::ways);
        let is_in_use = ways.any(|way| way.open(&WayKey::Recovery(&entered), 0).is_ok());
        is_in_use.then_some(RecoveryKey(entered))
    }

    /// One that is always the same, for tests of other crates.
    #[cfg(any(test, feature = "testing"))]
    pub fn fixed(key: [u8; 32]) -> RecoveryKey {
        RecoveryKey(Secret::from_bytes(key))
    }

    pub fn secret(&self) -> &Secret<32> {
        &self.0
    }
}

/// A recovery key that was just made, and that has to be handed over before it
/// can be used.
pub struct NewRecoveryKey(Secret<32>);

impl NewRecoveryKey {
    pub fn random() -> NewRecoveryKey {
        NewRecoveryKey(Secret::random())
    }

    pub fn show(&self) -> &Secret<32> {
        &self.0
    }

    /// The person has typed what they wrote down. If it is something else, the
    /// key comes back, to be shown once more.
    pub fn typed_back(self, typed: &Secret<32>) -> Result<RecoveryKey, NewRecoveryKey> {
        let hash = |key: &Secret<32>| CtOutput::<Sha256>::new(Sha256::digest(key.expose()));
        match hash(&self.0) == hash(typed) {
            true => Ok(RecoveryKey(self.0)),
            false => Err(self),
        }
    }

    /// Only for a script, which nobody can ask to type it: it was given out,
    /// and that has succeeded.
    pub fn given_out(self) -> RecoveryKey {
        RecoveryKey(self.0)
    }
}

impl<'a> NewWay<'a> {
    /// What is to open it.
    pub fn key(&self) -> WayKey<'a> {
        match *self {
            NewWay::Password { text, key_file, .. } => WayKey::Password { text, key_file },
            NewWay::Recovery(key) => WayKey::Recovery(&key.0),
            NewWay::KeyFile(file) => WayKey::KeyFile(file),
        }
    }
}

/// A way as the file has it, also one that this program does not understand.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Way {
    kind: u16,
    fields: Vec<u8>,
}

/// The parts of a way that can be tried.
enum Parts<'a> {
    Password(&'a [u8; WRAPPED_LEN], Argon2Params),
    Recovery(&'a [u8; WRAPPED_LEN]),
    KeyFile(&'a [u8; WRAPPED_LEN]),
}

impl Way {
    fn read(r: &mut Reader) -> Result<Way, FormatError> {
        r.array_of(2)?;
        let kind = r.uint()?;
        let fields = r.bytes()?;
        if kind == 0 || fields.len() > MAX_FIELDS_LEN {
            return Err(FormatError::Malformed);
        }
        Ok(Way {
            kind,
            fields: fields.to_vec(),
        })
    }

    fn write<'w>(w: &'w mut Writer, way: &Way) -> &'w mut Writer {
        w.array(2).uint(way.kind).bytes(&way.fields)
    }

    fn parts(&self) -> Result<Parts<'_>, FormatError> {
        let mut r = Reader::new(&self.fields);
        r.array_of(if self.kind == PASSWORD { 5 } else { 1 })?;
        let wrapped = r.fixed()?;
        let parts = match self.kind {
            PASSWORD => {
                let params = Argon2Params {
                    m_kib: r.uint()?,
                    t: r.uint()?,
                    p: r.uint()?,
                    salt: *r.fixed()?,
                };
                params.validate()?;
                Parts::Password(wrapped, params)
            }
            RECOVERY => Parts::Recovery(wrapped),
            KEY_FILE => Parts::KeyFile(wrapped),
            _ => return Err(FormatError::Malformed),
        };
        r.end()?;
        Ok(parts)
    }

    /// Takes one with a password for the Owner too: [`replace_ways`] refuses
    /// that.
    fn seal(identity: &Identity, new: &NewWay<'_>) -> Result<Way, FormatError> {
        let mut w = Writer::default();
        let kind = match new {
            NewWay::Password {
                text,
                key_file,
                cost,
            } => {
                // Another program with newer tables could normalize it in
                // another way, and it would not open the storage there.
                if !text.chars().all(is_known) {
                    return Err(FormatError::InvalidPassword);
                }
                let params = cost.with_new_salt();
                let kek = password_kek(text, *key_file, &params)?;
                w.array(5)
                    .bytes(&seal_identity(&kek, LABEL_PASSWORD, identity))
                    .uint(params.m_kib)
                    .uint(params.t)
                    .uint(params.p)
                    .bytes(&params.salt);
                PASSWORD
            }
            NewWay::Recovery(key) => {
                let wrapped = seal_identity(&recovery_kek(&key.0), LABEL_RECOVERY, identity);
                w.array(1).bytes(&wrapped);
                RECOVERY
            }
            NewWay::KeyFile(file) => {
                if file.len() < MIN_KEY_FILE_LEN {
                    return Err(FormatError::ShortKeyFile);
                }
                let wrapped = seal_identity(&key_file_kek(file), LABEL_KEY_FILE, identity);
                w.array(1).bytes(&wrapped);
                KEY_FILE
            }
        };
        Ok(Way {
            kind,
            fields: w.finish(),
        })
    }
}

/// A file with ways to sign in. There is none but of a file whose signature is
/// that of the member.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct WaysFile {
    pub hash: Id,
    pub storage_id: [u8; 16],
    pub member: Id,
    /// The files of this member that this one stands in for.
    pub replaces: HashList,
    ways: Vec<Way>,
}

impl WaysFile {
    /// Enough for [`WaysFile::storage_in`].
    pub const START_LEN: usize = 32;

    /// Reads a file found under the name `<name>.clw` in the folder of the
    /// storage. `ring` has the keys that changes give.
    ///
    /// - `TooLarge`: no program makes one like this.
    /// - `Malformed`: it is damaged or still arriving.
    /// - `UnknownVersion`: it says that it is of a newer program. Nothing else
    ///   of it was looked at, and anybody can have written that. A new file
    ///   does not replace it.
    /// - `AuthFailed`: it belongs to another storage.
    /// - `UnknownSigner`: `ring` does not have the keys of the member.
    /// - `BadSignature`: it is not by the member whom it names.
    pub fn read(
        bytes: &[u8],
        name: &Id,
        storage_id: &[u8; 16],
        ring: &KeyRing,
    ) -> Result<WaysFile, FormatError> {
        if bytes.len() > MAX_WAYS_LEN {
            return Err(FormatError::TooLarge);
        }
        let hash: Id = Sha256::digest(bytes).into();
        if hash != *name {
            return Err(FormatError::Malformed);
        }
        let mut r = Reader::new(bytes);
        read_version(&mut r, VERSION, 6)?;
        let mut file = WaysFile {
            hash,
            storage_id: *r.fixed()?,
            member: *r.fixed()?,
            replaces: HashList(read_hashes(&mut r)?.into()),
            ways: Vec::new(),
        };
        let count = r.array()?;
        if !(1..=MAX_WAYS).contains(&count) {
            return Err(FormatError::Malformed);
        }
        for _ in 0..count {
            file.ways.push(Way::read(&mut r)?);
        }
        let signed = &bytes[..bytes.len() - r.left()];
        let signature = r.fixed::<SIGNATURE_LEN>()?;
        r.end()?;
        if file.storage_id != *storage_id {
            return Err(FormatError::AuthFailed);
        }
        let keys = ring.get(&file.member).ok_or(FormatError::UnknownSigner)?;
        verify_array(keys, LABEL_SIGN_WAYS, signed, signature)?;
        Ok(file)
    }

    /// The storage that a file says it is for, from its first
    /// [`WaysFile::START_LEN`] bytes. Nothing of it is proven. `None` if it is
    /// no file with ways, or of a later version.
    pub fn storage_in(start: &[u8]) -> Option<[u8; 16]> {
        let mut r = Reader::new(start);
        read_version(&mut r, VERSION, 6).ok()?;
        r.fixed().ok().copied()
    }

    /// In the order of the file.
    pub fn ways(&self) -> impl ExactSizeIterator<Item = WayOf<'_>> {
        self.ways.iter().map(|way| WayOf { file: self, way })
    }
}

/// What a way is, to be shown and to choose the ones to try.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WayKind {
    /// With this cost, which is inside the limits of the format. Whether a key
    /// file is needed besides, the file does not say.
    Password(Argon2Cost),
    Recovery,
    KeyFile,
    /// It is not tried, and a new file keeps it. Of a kind that this program
    /// does not know, or in a form or at a cost that no program makes.
    Unknown,
    /// It is not tried, and a new file does not keep it: a password or a key
    /// file of the Owner, whose identity is kept under a recovery key only.
    NotForTheOwner,
}

/// A way in the file of its member.
#[derive(Clone, Copy)]
pub struct WayOf<'a> {
    file: &'a WaysFile,
    way: &'a Way,
}

impl<'a> WayOf<'a> {
    pub fn file(&self) -> &'a WaysFile {
        self.file
    }

    /// Whose it is and all that is in it. It is the same for a way that a later file has
    /// kept.
    pub fn content(&self) -> (&'a Id, u16, &'a [u8]) {
        (&self.file.member, self.way.kind, &self.way.fields)
    }

    pub fn kind(&self) -> WayKind {
        let is_owners = is_owner(&self.file.member, &self.file.storage_id);
        if is_owners && matches!(self.way.kind, PASSWORD | KEY_FILE) {
            return WayKind::NotForTheOwner;
        }
        match self.way.parts() {
            Ok(Parts::Password(_, params)) => WayKind::Password(params.cost()),
            Ok(Parts::Recovery(_)) => WayKind::Recovery,
            Ok(Parts::KeyFile(_)) => WayKind::KeyFile,
            Err(_) => WayKind::Unknown,
        }
    }

    /// The identity of the member of this file. `AuthFailed` if the way does
    /// not open with this key: that includes ways of another kind than the
    /// key, all that are not to be tried, and one that holds the identity of
    /// somebody else. Go on to the next one then.
    ///
    /// `ExcessiveKdfParams` if it needs more than `max_memory_kib`. A way with
    /// a password is made by whoever wrote the file, before anything shows
    /// that it is the right storage, and must not exhaust the device.
    pub fn open(&self, key: &WayKey<'_>, max_memory_kib: u32) -> Result<Identity, FormatError> {
        if self.kind() == WayKind::NotForTheOwner {
            return Err(FormatError::AuthFailed);
        }
        let parts = self.way.parts().map_err(|_| FormatError::AuthFailed)?;
        let identity = match (key, parts) {
            (WayKey::Password { text, key_file }, Parts::Password(wrapped, params)) => {
                if params.m_kib > max_memory_kib {
                    return Err(FormatError::ExcessiveKdfParams);
                }
                let kek = password_kek(text, *key_file, &params)?;
                open_identity(&kek, LABEL_PASSWORD, wrapped)?
            }
            (WayKey::Recovery(key), Parts::Recovery(wrapped)) => {
                open_identity(&recovery_kek(key), LABEL_RECOVERY, wrapped)?
            }
            (WayKey::KeyFile(file), Parts::KeyFile(wrapped)) => {
                open_identity(&key_file_kek(file), LABEL_KEY_FILE, wrapped)?
            }
            _ => return Err(FormatError::AuthFailed),
        };
        if identity.id() != self.file.member {
            return Err(FormatError::AuthFailed);
        }
        Ok(identity)
    }
}

/// The files of `member` whose ways are in use: those that no other file of
/// theirs replaces, also none that is replaced itself.
pub fn ways_in_use<'a>(files: &'a [WaysFile], member: &Id) -> Vec<&'a WaysFile> {
    let theirs = || files.iter().filter(|file| file.member == *member);
    let replaced: BTreeSet<&Id> = theirs().flat_map(|file| file.replaces.iter()).collect();
    theirs()
        .filter(|file| !replaced.contains(&file.hash))
        .collect()
}

/// A file to be stored, under the name of its hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewFile {
    pub hash: Id,
    pub bytes: Vec<u8>,
}

/// Makes the next file with the ways of `member`, in place of all of theirs
/// that are here. `files` are all that are here, of anybody.
///
/// Every way in use is kept byte for byte, also one that this program does not
/// understand, unless `is_replaced` says that a new one takes its place. Two
/// that are the same are kept once.
///
/// The new file is read back, and each new way in it has been opened, so a
/// password is stretched twice.
///
/// What the caller asks for by mistake:
/// - `OnlyRecoveryKey`: a new way for the Owner is of another kind.
/// - `NoWayLeft`, `TooManyWays`: with the ways that are kept there would be
///   none, or more than [`MAX_WAYS`].
/// - `InvalidPassword`: it has a character that is not known here.
/// - `WeakKdfParams`, `ExcessiveKdfParams`: the cost is outside the limits, or
///   this device does not have the memory.
/// - `ShortKeyFile`: a file that is to open a way alone has less than
///   [`MIN_KEY_FILE_LEN`] bytes.
///
/// What should not happen:
/// - `TooLarge`: more than a thousand files are in use side by side, too many
///   to name.
/// - `AuthFailed`: a new way does not open. This program or the memory is at
///   fault, and there is nothing to be stored.
pub fn replace_ways(
    member: &Identity,
    storage_id: &[u8; 16],
    files: &[WaysFile],
    is_replaced: impl Fn(&WayOf<'_>) -> bool,
    new: &[NewWay<'_>],
) -> Result<NewFile, FormatError> {
    let id = member.id();
    let is_recovery = |new: &NewWay| matches!(new, NewWay::Recovery(_));
    if is_owner(&id, storage_id) && !new.iter().all(is_recovery) {
        return Err(FormatError::OnlyRecoveryKey);
    }
    let mut ways: Vec<Way> = Vec::new();
    for way in ways_in_use(files, &id).into_iter().flat_map(WaysFile::ways) {
        let is_kept = way.kind() != WayKind::NotForTheOwner && !is_replaced(&way);
        if is_kept && !ways.contains(way.way) {
            ways.push(way.way.clone());
        }
    }
    match ways.len() + new.len() {
        0 => return Err(FormatError::NoWayLeft),
        1..=MAX_WAYS => {}
        _ => return Err(FormatError::TooManyWays),
    }
    for new in new {
        ways.push(Way::seal(member, new)?);
    }

    let replaces = replaced_by_next(member, storage_id, files, &ways);
    sign(member, storage_id, &replaces, &ways).read_back(member, storage_id, new)
}

/// A file with just this way that names just these, wise or not, for tests of other
/// crates.
#[cfg(any(test, feature = "testing"))]
pub fn any_ways(
    member: &Identity,
    storage_id: &[u8; 16],
    replaces: &[Id],
    way: &NewWay<'_>,
) -> NewFile {
    let way = Way::seal(member, way).expect("a way that can be made");
    let replaces = replaces.iter().copied().collect();
    let Unread(file) = sign(member, storage_id, &replaces, &[way]);
    file
}

/// A file with a way of a kind that only a later program knows, for tests of other crates.
#[cfg(any(test, feature = "testing"))]
pub fn unknown_ways(member: &Identity, storage_id: &[u8; 16]) -> NewFile {
    let way = Way {
        kind: KEY_FILE + 1,
        fields: vec![7; 8],
    };
    let Unread(file) = sign(member, storage_id, &HashList::default(), &[way]);
    file
}

/// The files that the next one with these ways names: all of `member` that are
/// here, and what they name, since one between can be missing on another
/// device.
///
/// That list only grows, and one day not all of it fits. Then those in use
/// come first. They name the others, so these stay replaced.
fn replaced_by_next(
    member: &Identity,
    storage_id: &[u8; 16],
    files: &[WaysFile],
    ways: &[Way],
) -> HashList {
    let without_any = labelled(member, storage_id, &HashList::default(), ways).len();
    let len = without_any - LABEL_SIGN_WAYS.len() + SIGNATURE_FIELD_LEN;
    // The head of a long string takes two bytes more than that of an empty one.
    let fit = MAX_WAYS_LEN.saturating_sub(len + 2) / size_of::<Id>();

    let id = member.id();
    let in_use = ways_in_use(files, &id);
    let theirs = || files.iter().filter(|file| file.member == id);
    let hashes = (in_use.iter().map(|file| &file.hash))
        .chain(theirs().map(|file| &file.hash))
        .chain(theirs().flat_map(|file| file.replaces.iter()));
    let mut replaces = BTreeSet::new();
    for hash in hashes {
        if replaces.len() >= fit.max(in_use.len()) {
            break;
        }
        replaces.insert(*hash);
    }
    replaces.into_iter().collect()
}

/// What is signed: the label and all fields but the signature.
fn labelled(
    member: &Identity,
    storage_id: &[u8; 16],
    replaces: &HashList,
    ways: &[Way],
) -> Vec<u8> {
    Writer::after(LABEL_SIGN_WAYS)
        .array(5)
        .uint(VERSION)
        .bytes(storage_id)
        .bytes(&member.id())
        .bytes(replaces.as_flattened())
        .list(ways.iter(), Way::write)
        .finish()
}

fn sign(member: &Identity, storage_id: &[u8; 16], replaces: &HashList, ways: &[Way]) -> Unread {
    let buffer = labelled(member, storage_id, replaces, ways);
    let mut bytes = sign_array(member, LABEL_SIGN_WAYS, buffer);
    bytes.drain(..LABEL_SIGN_WAYS.len());
    Unread(NewFile {
        hash: Sha256::digest(&bytes).into(),
        bytes,
    })
}

/// A file that has just been made. It must not be stored before it was read
/// back: a mistake in it would show when nothing opens the storage any more.
struct Unread(NewFile);

impl Unread {
    /// The file, if a reader takes it and each of `new` opens its way. Those
    /// are the last ones in it.
    fn read_back(
        self,
        member: &Identity,
        storage_id: &[u8; 16],
        new: &[NewWay<'_>],
    ) -> Result<NewFile, FormatError> {
        let Unread(made) = self;
        let ring = KeyRing::of([member]);
        let file = WaysFile::read(&made.bytes, &made.hash, storage_id, &ring)?;
        let ways = file.ways().skip(file.ways.len() - new.len());
        for (way, new) in ways.zip(new) {
            way.open(&new.key(), u32::MAX)?;
        }
        Ok(made)
    }
}

fn seal_identity(kek: &Secret<32>, label: &str, identity: &Identity) -> Vec<u8> {
    seal(kek, label.as_bytes(), identity.seed().expose())
}

fn open_identity(kek: &Secret<32>, label: &str, wrapped: &[u8]) -> Result<Identity, FormatError> {
    let seed = unwrap_secret(kek, label.as_bytes(), wrapped)?;
    Ok(Identity::from_seed(&seed))
}

fn recovery_kek(key: &Secret<32>) -> Secret<32> {
    hkdf_sha512(&[], key.expose(), LABEL_RECOVERY, &[])
}

fn key_file_kek(key_file: &[u8]) -> Secret<32> {
    hkdf_sha512(&[], &hash_of_key_file(key_file)[..], LABEL_KEY_FILE, &[])
}

/// From the output of Argon2id, then the hash of the key file if there is one.
fn password_kek(
    password: &str,
    key_file: Option<&[u8]>,
    params: &Argon2Params,
) -> Result<Secret<32>, FormatError> {
    params.validate()?;
    let password = normalized(password);
    let mut ikm = Zeroizing::new([0; 64]);
    let cost = Params::new(params.m_kib, params.t, params.p, Some(32)).expect("validated");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, cost)
        .hash_password_into(password.as_bytes(), &params.salt, &mut ikm[..32])
        .map_err(|_| FormatError::ExcessiveKdfParams)?;
    let mut len = 32;
    if let Some(key_file) = key_file {
        ikm[32..].copy_from_slice(&hash_of_key_file(key_file)[..]);
        len = 64;
    }
    Ok(hkdf_sha512(&[], &ikm[..len], LABEL_PASSWORD, &[]))
}

fn hash_of_key_file(key_file: &[u8]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(Sha256::digest(key_file).into())
}

/// The password in NFC.
fn normalized(password: &str) -> Zeroizing<String> {
    // NFC makes a text at most three times as long. A buffer that grows would
    // leave the beginning of the password in the memory it had before.
    let mut text = Zeroizing::new(String::with_capacity(3 * password.len()));
    text.extend(password.nfc());
    text
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use proptest::{prelude::*, sample::Index};
    use serde_json::Value;

    use super::{
        super::testing::{STORAGE, array, hex, identity, storage_of, vectors},
        *,
    };
    use crate::types::fixed;

    static CASES: LazyLock<Vec<Value>> =
        LazyLock::new(|| vectors(include_str!("../../../../vectors/v1/ways.json")));

    /// The highest that these tests allow.
    const MEMORY: u32 = Argon2Params::MIN_M_KIB;

    const FILE: &[u8] = &[7; MIN_KEY_FILE_LEN];

    const COST: Argon2Cost = Argon2Cost {
        m_kib: MEMORY,
        t: 3,
        p: 1,
    };

    fn password(text: &str) -> WayKey<'_> {
        WayKey::Password {
            text,
            key_file: None,
        }
    }

    fn new_password(text: &str) -> NewWay<'_> {
        NewWay::Password {
            text,
            key_file: None,
            cost: COST,
        }
    }

    fn read(
        bytes: &[u8],
        storage_id: &[u8; 16],
        member: &Identity,
    ) -> Result<WaysFile, FormatError> {
        let hash = Sha256::digest(bytes).into();
        WaysFile::read(bytes, &hash, storage_id, &KeyRing::of([member]))
    }

    fn file_with(member: &Identity, storage_id: &[u8; 16], ways: &[Way]) -> WaysFile {
        let Unread(made) = sign(member, storage_id, &HashList::default(), ways);
        read(&made.bytes, storage_id, member).unwrap()
    }

    /// The next file of `member`, with a new recovery key.
    fn next(member: &Identity, files: &[WaysFile]) -> WaysFile {
        let key = RecoveryKey(Secret::random());
        let new = [NewWay::Recovery(&key)];
        let made = replace_ways(member, &STORAGE, files, |_| true, &new).unwrap();
        read(&made.bytes, &STORAGE, member).unwrap()
    }

    #[test]
    fn ways_are_made_as_the_vectors_have_them() {
        let (mut made_cases, mut only_read) = (0, 0);
        for v in &*CASES {
            let (i, e, name) = (&v["inputs"], &v["expected"], &v["name"]);
            if i.get("files").is_some() || name == "fingerprint" {
                continue;
            }
            let (storage_id, me) = (
                array(&i["vault_id"]),
                Identity::from_seed(&Secret::from_bytes(array(&i["identity"]))),
            );
            let expected = e["ways"].as_array().unwrap();
            if i["only_read"] == true {
                let file = read(&hex(&e["ways_file"]), &storage_id, &me).unwrap();
                for (way, e) in file.ways.iter().zip(expected) {
                    assert_eq!(e["kind"], way.kind, "{name}");
                    assert_eq!(way.fields, hex(&e["fields"]), "{name}");
                }
                only_read += 1;
                continue;
            }
            let ways = i["ways"].as_array().unwrap();
            // The vectors have the salts apart from the nonces of 24 bytes.
            let nonces = hex(&i["randomness"]);
            let mut nonces = nonces.chunks(24);
            let mut random = Vec::new();
            for way in ways {
                if let Some(argon2) = way.get("argon2") {
                    random.extend(hex(&argon2["salt"]));
                }
                if way.get("fields").is_none() {
                    random.extend(nonces.next().unwrap());
                }
            }
            assert_eq!(nonces.next(), None, "{name}");
            let ways: Vec<Way> = fixed::with(&random, || {
                ways.iter().map(|way| seal_as_given(&me, way)).collect()
            });
            for (way, e) in ways.iter().zip(expected) {
                assert_eq!(way.fields, hex(&e["fields"]), "{name}");
            }
            let replaces = i["replaces"].as_array().unwrap().iter().map(array);
            let Unread(made) = sign(&me, &storage_id, &replaces.collect(), &ways);
            assert!(made.bytes == hex(&e["ways_file"]), "{name}");
            assert_eq!(made.hash, array(&e["hash"]), "{name}");
            made_cases += 1;
        }
        assert_eq!((made_cases, only_read), (12, 21));
    }

    /// A way with what the inputs of a vector say, also one of an unknown kind.
    fn seal_as_given(me: &Identity, way: &Value) -> Way {
        let key_file = way.get("key_file").map(hex);
        let key_file = key_file.as_deref();
        match way["kind"].as_u64().unwrap() as u16 {
            PASSWORD => {
                let number = |field: &str| way["argon2"][field].as_u64().unwrap() as u32;
                let cost = Argon2Cost {
                    m_kib: number("m_kib"),
                    t: number("t"),
                    p: number("p"),
                };
                let text = String::from_utf8(hex(&way["password_utf8"])).unwrap();
                let new = NewWay::Password {
                    text: &text,
                    key_file,
                    cost,
                };
                Way::seal(me, &new).unwrap()
            }
            RECOVERY => {
                let key = RecoveryKey(Secret::from_bytes(array(&way["recovery_key"])));
                Way::seal(me, &NewWay::Recovery(&key)).unwrap()
            }
            KEY_FILE => Way::seal(me, &NewWay::KeyFile(key_file.unwrap())).unwrap(),
            kind => Way {
                kind,
                fields: hex(&way["fields"]),
            },
        }
    }

    #[test]
    fn new_password_keeps_what_this_program_does_not_understand() {
        let me = identity(1);
        let recovery = RecoveryKey(Secret::random());
        let unknown = Way {
            kind: 9,
            fields: vec![0xff; MAX_FIELDS_LEN],
        };
        let malformed = Way {
            kind: PASSWORD,
            fields: vec![0x80],
        };
        let old = [
            Way::seal(&me, &new_password("old")).unwrap(),
            unknown.clone(),
            Way::seal(&me, &NewWay::Recovery(&recovery)).unwrap(),
            malformed.clone(),
        ];
        let file = file_with(&me, &STORAGE, &old);
        let kinds: Vec<_> = file.ways().map(|way| way.kind()).collect();
        let expected = [
            WayKind::Password(COST),
            WayKind::Unknown,
            WayKind::Recovery,
            WayKind::Unknown,
        ];
        assert_eq!(kinds, expected);

        let is_password = |way: &WayOf| matches!(way.kind(), WayKind::Password(_));
        let new = [new_password("new")];
        let made = replace_ways(&me, &STORAGE, &[file], is_password, &new).unwrap();
        let file = read(&made.bytes, &STORAGE, &me).unwrap();
        assert_eq!(file.ways[..3], [unknown, old[2].clone(), malformed]);
        assert_eq!(file.ways.len(), 4);
        let opens = |key: &WayKey| -> Vec<bool> {
            file.ways()
                .map(|way| way.open(key, MEMORY).is_ok())
                .collect()
        };
        assert_eq!(opens(&password("new")), [false, false, false, true]);
        assert_eq!(opens(&password("old")), [false; 4]);
        assert_eq!(
            opens(&WayKey::Recovery(&recovery.0)),
            [false, true, false, false]
        );
        assert_eq!(opens(&WayKey::KeyFile(b"new")), [false; 4]);
    }

    /// Otherwise a person finds out that they have written down something else
    /// when it is too late.
    #[test]
    fn new_recovery_key_is_used_only_as_it_was_shown() {
        let mut key = NewRecoveryKey::random();
        let shown = *key.show().expose();
        for at in 0..32 {
            let mut other = shown;
            other[at] ^= 1;
            let refused = key.typed_back(&Secret::from_bytes(other));
            key = refused.err().expect("it is another one");
            assert_eq!(*key.show().expose(), shown);
        }
        let typed = key.typed_back(&Secret::from_bytes(shown));
        assert_eq!(*typed.ok().unwrap().secret().expose(), shown);
    }

    /// Any other has to be handed over first, also if somebody has made it up.
    #[test]
    fn recovery_key_that_is_entered_has_to_open_somebody() {
        let me = identity(1);
        let key = RecoveryKey(Secret::random());
        let new = [new_password("pw"), NewWay::Recovery(&key)];
        let made = replace_ways(&me, &STORAGE, &[], |_| false, &new).unwrap();
        let files = [read(&made.bytes, &STORAGE, &me).unwrap()];
        let shown = *key.secret().expose();
        let enter = |bytes, files| RecoveryKey::in_use(Secret::from_bytes(bytes), files);
        assert_eq!(*enter(shown, &files).unwrap().secret().expose(), shown);
        let mut other = shown;
        other[31] ^= 1;
        assert!(enter(other, &files).is_none());
        assert!(enter(shown, &[]).is_none());

        let next = [NewWay::Recovery(&RecoveryKey(Secret::random()))];
        let is_replaced = |way: &WayOf| way.kind() == WayKind::Recovery;
        let next = replace_ways(&me, &STORAGE, &files, is_replaced, &next).unwrap();
        let both = [made, next].map(|file| read(&file.bytes, &STORAGE, &me).unwrap());
        assert!(enter(shown, &both).is_none());
    }

    #[test]
    fn beginning_of_a_file_says_for_which_storage_it_is() {
        let me = identity(1);
        let key = NewRecoveryKey::random().given_out();
        let new = [NewWay::Recovery(&key)];
        let mut bytes = replace_ways(&me, &STORAGE, &[], |_| false, &new)
            .unwrap()
            .bytes;
        let start = |bytes: &[u8]| WaysFile::storage_in(&bytes[..WaysFile::START_LEN]);
        assert_eq!(start(&bytes), Some(STORAGE));
        assert_eq!(WaysFile::storage_in(&bytes[..18]), None);
        assert_eq!(WaysFile::storage_in(&[]), None);
        // The version. Then nobody knows what the rest says.
        bytes[1] = 2;
        assert_eq!(start(&bytes), None);
    }

    /// With the same one the same password would give the same key.
    #[test]
    fn every_way_has_a_salt_of_its_own() {
        let me = identity(1);
        let ways = [(); 2].map(|()| Way::seal(&me, &new_password("pw")).unwrap());
        let salts = ways.each_ref().map(|way| match way.parts() {
            Ok(Parts::Password(_, params)) => params.salt,
            _ => panic!("it is a password"),
        });
        assert_ne!(salts[0], salts[1]);
    }

    #[test]
    fn owner_is_kept_under_a_recovery_key_only() {
        let (owner, key) = (identity(1), RecoveryKey(Secret::random()));
        let storage_id = storage_of(&owner);
        let make = |files: &[WaysFile], new: &[NewWay]| {
            replace_ways(&owner, &storage_id, files, |_| false, new)
        };
        for new in [new_password("pw"), NewWay::KeyFile(FILE)] {
            let refused = make(&[], &[NewWay::Recovery(&key), new]);
            assert_eq!(refused, Err(FormatError::OnlyRecoveryKey));
            // Another member may have them.
            assert!(replace_ways(&owner, &STORAGE, &[], |_| false, &[new]).is_ok());
        }
        assert!(make(&[], &[NewWay::Recovery(&key)]).is_ok());

        // Another program has done it all the same, and once in a wrong form.
        let recovery = Way::seal(&owner, &NewWay::Recovery(&key)).unwrap();
        let malformed = Way {
            kind: KEY_FILE,
            fields: Vec::new(),
        };
        let ways = [
            Way::seal(&owner, &new_password("pw")).unwrap(),
            Way::seal(&owner, &NewWay::KeyFile(FILE)).unwrap(),
            malformed,
            recovery.clone(),
        ];
        let file = file_with(&owner, &storage_id, &ways);
        let kinds: Vec<_> = file.ways().map(|way| way.kind()).collect();
        assert_eq!(kinds[..3], [const { WayKind::NotForTheOwner }; 3]);
        assert_eq!(kinds[3], WayKind::Recovery);
        for (way, key) in file.ways().zip([password("pw"), WayKey::KeyFile(FILE)]) {
            assert_eq!(way.open(&key, MEMORY).err(), Some(FormatError::AuthFailed));
        }
        // They are not taken over, and the rest is.
        let made = make(&[file], &[]).unwrap();
        let file = read(&made.bytes, &storage_id, &owner).unwrap();
        assert_eq!(file.ways, [recovery]);
    }

    /// Alone it is not stretched, so a short one could be guessed.
    #[test]
    fn short_key_file_is_tried_but_not_set_alone() {
        let me = identity(1);
        let make = |new| replace_ways(&me, &STORAGE, &[], |_| false, &[new]);
        assert!(make(NewWay::KeyFile(FILE)).is_ok());
        for short in [&FILE[1..], &[]] {
            let refused = make(NewWay::KeyFile(short));
            assert_eq!(refused, Err(FormatError::ShortKeyFile));
            // Another program has taken it all the same.
            let way = file_with(&me, &STORAGE, &[under_key_file(&me, short)]);
            let opened = way.ways().next().unwrap();
            assert!(opened.open(&WayKey::KeyFile(short), 0).is_ok());
            // The password beside it is stretched.
            let new = NewWay::Password {
                text: "pw",
                key_file: Some(short),
                cost: COST,
            };
            assert!(make(new).is_ok());
        }
    }

    /// As [`Way::seal`] makes it, of any length.
    fn under_key_file(me: &Identity, file: &[u8]) -> Way {
        let wrapped = seal_identity(&key_file_kek(file), LABEL_KEY_FILE, me);
        let mut w = Writer::default();
        w.array(1).bytes(&wrapped);
        Way {
            kind: KEY_FILE,
            fields: w.finish(),
        }
    }

    #[test]
    fn password_with_an_unknown_character_is_tried_but_not_set() {
        let me = identity(1);
        // Not assigned in any version of Unicode, and for private use.
        let (unknown, private) = ("pw\u{ffff}", "pw\u{e000}");
        let set = |text| replace_ways(&me, &STORAGE, &[], |_| false, &[new_password(text)]);
        assert_eq!(set(unknown), Err(FormatError::InvalidPassword));
        assert!(set(private).is_ok());

        // As a program that knows the character would make it.
        let params = COST.with_new_salt();
        let kek = password_kek(unknown, None, &params).unwrap();
        let mut w = Writer::default();
        w.array(5)
            .bytes(&seal_identity(&kek, LABEL_PASSWORD, &me))
            .uint(params.m_kib)
            .uint(params.t)
            .uint(params.p)
            .bytes(&params.salt);
        let way = Way {
            kind: PASSWORD,
            fields: w.finish(),
        };
        let file = file_with(&me, &STORAGE, &[way]);
        let opened = file.ways().next().unwrap().open(&password(unknown), MEMORY);
        assert_eq!(opened.unwrap().id(), me.id());
    }

    #[test]
    fn way_that_holds_somebody_else_does_not_open() {
        let (me, other, key) = (identity(1), identity(2), RecoveryKey(Secret::random()));
        let way = |of| Way::seal(of, &NewWay::Recovery(&key)).unwrap();
        let file = file_with(&me, &STORAGE, &[way(&other), way(&me)]);
        let opened = file
            .ways()
            .map(|way| way.open(&WayKey::Recovery(&key.0), 0));
        let ids: Vec<_> = opened.map(|result| result.map(|me| me.id())).collect();
        assert_eq!(ids, [Err(FormatError::AuthFailed), Ok(me.id())]);
    }

    #[test]
    fn password_at_a_cost_outside_the_limits_is_not_set() {
        let low = Argon2Cost { t: 2, ..COST };
        let high = Argon2Cost { t: 65, ..COST };
        for (cost, error) in [
            (low, FormatError::WeakKdfParams),
            (high, FormatError::ExcessiveKdfParams),
        ] {
            let new = [NewWay::Password {
                text: "pw",
                key_file: None,
                cost,
            }];
            let made = replace_ways(&identity(1), &STORAGE, &[], |_| false, &new);
            assert_eq!(made, Err(error));
        }
    }

    /// A later kind can have the same fields and mean something else.
    #[test]
    fn unknown_kind_is_not_tried_whatever_its_fields_are() {
        let me = identity(1);
        let mut way = Way::seal(&me, &NewWay::KeyFile(FILE)).unwrap();
        way.kind = 4;
        let file = file_with(&me, &STORAGE, &[way]);
        let way = file.ways().next().unwrap();
        assert_eq!(way.kind(), WayKind::Unknown);
        let opened = way.open(&WayKey::KeyFile(FILE), MEMORY);
        assert_eq!(opened.err(), Some(FormatError::AuthFailed));
    }

    #[test]
    fn memory_is_limited_before_a_password_is_tried() {
        let me = identity(1);
        let way = Way::seal(&me, &new_password("pw")).unwrap();
        let file = file_with(&me, &STORAGE, &[way]);
        let way = file.ways().next().unwrap();
        let open = |max| way.open(&password("pw"), max).err();
        assert_eq!(open(MEMORY - 1), Some(FormatError::ExcessiveKdfParams));
        assert_eq!(open(MEMORY), None);
    }

    #[test]
    fn new_file_replaces_also_what_the_replaced_ones_named() {
        let (me, other) = (identity(1), identity(2));
        let first = next(&me, &[]);
        assert!(first.replaces.is_empty());
        let second = next(&me, std::slice::from_ref(&first));
        assert_eq!(second.replaces[..], [first.hash]);
        // The first one is gone, or has not arrived.
        let theirs = next(&other, &[]);
        let third = next(&me, &[second.clone(), theirs.clone()]);
        let expected: HashList = [first.hash, second.hash].into_iter().collect();
        assert_eq!(third.replaces, expected);

        let files = [first, theirs.clone(), third.clone(), second];
        assert_eq!(ways_in_use(&files, &me.id()), [&third]);
        assert_eq!(ways_in_use(&files, &other.id()), [&theirs]);
        assert!(ways_in_use(&files, &identity(3).id()).is_empty());
    }

    /// A file that says it is by `me`, for what does not look at signatures.
    fn unsigned(me: &Identity, hash: Id, replaces: &[Id], ways: &[Way]) -> WaysFile {
        WaysFile {
            hash,
            storage_id: STORAGE,
            member: me.id(),
            replaces: replaces.iter().copied().collect(),
            ways: ways.to_vec(),
        }
    }

    /// Each new file names one more. When the limit is reached, a member has
    /// to be able to change the password all the same.
    #[test]
    fn new_file_names_as_many_as_fit() {
        let (me, key) = (identity(1), RecoveryKey(Secret::random()));
        let hashes = |kind: u8| -> Vec<Id> {
            let numbers = (0..2000u16).map(u16::to_be_bytes);
            let hashes = numbers.map(|[a, b]| Sha256::digest([kind, a, b]).into());
            hashes.collect()
        };
        let (of_one, of_other) = (hashes(1), hashes(2));
        let (one, other, between) = ([1; 32], [2; 32], [3; 32]);
        // Every length modulo that of a hash.
        for len in 0..32 {
            let unknown = Way {
                kind: 9,
                fields: vec![0; len],
            };
            let next = |files: &[WaysFile]| {
                let new = [NewWay::Recovery(&key)];
                let made = replace_ways(&me, &STORAGE, files, |_| false, &new).unwrap();
                let len = made.bytes.len();
                (read(&made.bytes, &STORAGE, &me).unwrap(), len)
            };
            // Few enough: all are named.
            let few = unsigned(&me, one, &of_one[..1000], std::slice::from_ref(&unknown));
            let (file, made_len) = next(&[few]);
            assert_eq!(file.replaces.len(), 1001);
            let most = 1001 + (MAX_WAYS_LEN - made_len) / 32;

            let fit = unsigned(
                &me,
                one,
                &of_one[..most - 1],
                std::slice::from_ref(&unknown),
            );
            let (file, made_len) = next(&[fit]);
            assert_eq!(file.replaces.len(), most);
            assert!(made_len > MAX_WAYS_LEN - 32);

            let files = [
                unsigned(&me, one, &of_one, std::slice::from_ref(&unknown)),
                unsigned(&me, other, &[&of_other[..], &[between]].concat(), &[]),
                unsigned(&me, between, &[], &[]),
            ];
            let (file, _) = next(&files);
            assert_eq!(file.replaces.len(), most);
            // Those that are here come before those that are only named.
            for hash in [one, other, between] {
                assert!(file.replaces.contains(&hash));
            }
            let all: Vec<_> = files.into_iter().chain([file.clone()]).collect();
            assert_eq!(ways_in_use(&all, &me.id()), [&file]);
        }

        // All in use have to be named, or an old password would stay in use.
        let mut files: Vec<_> = (of_one.iter())
            .map(|hash| unsigned(&me, *hash, &[], &[]))
            .collect();
        let new = [NewWay::Recovery(&key)];
        let make = |files: &[WaysFile]| replace_ways(&me, &STORAGE, files, |_| false, &new);
        assert_eq!(make(&files), Err(FormatError::TooLarge));

        // More are here than can be named, and the last one stands in for them.
        files.push(unsigned(&me, one, &of_one, &[]));
        let made = make(&files).unwrap();
        let file = read(&made.bytes, &STORAGE, &me).unwrap();
        assert!(file.replaces.len() < of_one.len() && file.replaces.contains(&one));
        files.push(file.clone());
        assert_eq!(ways_in_use(&files, &me.id()), [&file]);
    }

    #[test]
    fn file_is_not_given_out_if_a_new_way_does_not_open() {
        let (me, other) = (identity(1), identity(2));
        let [key, wrong] = [(); 2].map(|()| RecoveryKey(Secret::random()));
        let new = [NewWay::Recovery(&key), NewWay::KeyFile(FILE)];
        let good = new.map(|new| Way::seal(&me, &new).unwrap());
        let make = |ways: &[&Way]| {
            let ways: Vec<Way> = ways.iter().map(|way| (*way).clone()).collect();
            sign(&me, &STORAGE, &HashList::default(), &ways).read_back(&me, &STORAGE, &new)
        };
        let kept = Way {
            kind: 9,
            fields: Vec::new(),
        };
        assert!(make(&[&kept, &good[0], &good[1]]).is_ok());
        let under_wrong_key = Way::seal(&me, &NewWay::Recovery(&wrong)).unwrap();
        let of_other = Way::seal(&other, &new[1]).unwrap();
        for ways in [
            [&good[0], &good[1], &kept],
            [&kept, &under_wrong_key, &good[1]],
            [&kept, &good[0], &of_other],
        ] {
            assert_eq!(make(&ways), Err(FormatError::AuthFailed));
        }
    }

    /// Two devices have each made a file without the other's.
    #[test]
    fn ways_of_files_side_by_side_are_kept_once() {
        let me = identity(1);
        let ways: Vec<Way> = (1..=9u8)
            .map(|n| Way {
                kind: 9,
                fields: vec![n],
            })
            .collect();
        let files = [
            file_with(&me, &STORAGE, &ways[..5]),
            file_with(&me, &STORAGE, &ways[3..]),
        ];
        let keep =
            |files: &[WaysFile], new: &[NewWay]| replace_ways(&me, &STORAGE, files, |_| false, new);
        let file = read(&keep(&files, &[]).unwrap().bytes, &STORAGE, &me).unwrap();
        assert_eq!(file.ways, ways);
        assert_eq!(file.replaces.len(), 2);

        // Of more than fit somebody has to choose, and one has to stay.
        let key = RecoveryKey(Secret::random());
        let new = [NewWay::Recovery(&key); MAX_WAYS];
        assert!(keep(&files, &new[..7]).is_ok());
        assert_eq!(keep(&files, &new[..8]), Err(FormatError::TooManyWays));
        assert_eq!(keep(&[], &[]), Err(FormatError::NoWayLeft));
    }

    /// A buffer that grows leaves a part of the password behind.
    #[test]
    fn buffer_for_a_password_never_grows() {
        for c in ('\0'..=char::MAX).filter(|c| !c.is_ascii()) {
            let text = c.to_string();
            assert!(
                text.nfd().map(char::len_utf8).sum::<usize>() <= 3 * text.len(),
                "{c:?}"
            );
        }
        for text in ["", "caf\u{e9}", "cafe\u{301}", &"\u{1d160}".repeat(50)] {
            let normal = normalized(text);
            assert_eq!(*normal, text.nfc().collect::<String>());
            assert_eq!(normal.capacity(), 3 * text.len());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1000))]

        /// Signed anew, as a hostile member can do it.
        #[test]
        fn damaged_files_never_panic(
            which in any::<Index>(),
            changes in prop::collection::vec((any::<Index>(), 0u8..4, any::<u8>()), 1..4),
            is_signed in any::<bool>(),
        ) {
            // Those with one file.
            let cases: Vec<_> = (CASES.iter())
                .filter(|v| v["expected"].get("ways_file").is_some())
                .collect();
            let v = cases[which.index(cases.len())];
            let me = Identity::from_seed(&Secret::from_bytes(array(&v["inputs"]["identity"])));
            let storage_id = array(&v["inputs"]["vault_id"]);
            let mut bytes = hex(&v["expected"]["ways_file"]);
            let signed = bytes.len() - SIGNATURE_FIELD_LEN;
            if is_signed {
                bytes.truncate(signed);
            }
            for (at, kind, byte) in changes {
                if bytes.is_empty() {
                    break;
                }
                let at = at.index(bytes.len().min(400));
                match kind {
                    0 => bytes[at] = byte,
                    1 => bytes.truncate(at),
                    2 => bytes.insert(at, byte),
                    _ => drop(bytes.remove(at)),
                }
            }
            if is_signed && let Some(first) = bytes.first_mut() {
                *first = first.wrapping_sub(1);
                let buffer = [LABEL_SIGN_WAYS.as_bytes(), &bytes].concat();
                if buffer[LABEL_SIGN_WAYS.len()] < u8::MAX {
                    bytes = sign_array(&me, LABEL_SIGN_WAYS, buffer).split_off(LABEL_SIGN_WAYS.len());
                }
            }
            if let Ok(file) = read(&bytes, &storage_id, &me) {
                let Unread(again) = sign(&me, &storage_id, &file.replaces, &file.ways);
                prop_assert_eq!(&again.bytes, &bytes);
                for way in file.ways() {
                    let _ = way.open(&WayKey::Recovery(&Secret::from_bytes([1; 32])), 0);
                    let _ = way.open(&password("pw"), 0);
                }
            }
        }
    }
}
