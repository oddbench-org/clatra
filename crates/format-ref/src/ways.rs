//! Ways to sign in: the file in which a member keeps their own identity,
//! encrypted under a password, a recovery key or a key file.
//!
//! Written from the specification, sentence by sentence, to check the core
//! against.

use std::collections::BTreeSet;

use argon2::{Algorithm, Argon2, Params, Version};
use ciborium::Value;
use data_encoding::BASE32_NOPAD;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::{
    aead::seal_with,
    cbor,
    change_set::{PublicKeys, check_name, file_hash, find_keys, is_owner},
    header::{SIGNATURE_LEN, VerifyingKey},
    identity::Identity,
    keys::{hkdf_sha512, unwrap_secret},
    types::{Entropy, FormatError, Secret, fill_random},
};

pub const MAX_WAYS_LEN: usize = 65_536;
/// A file has at least one way and at most so many.
pub const MAX_WAYS: usize = 16;
/// Longest `fields` of one way.
pub const MAX_FIELDS_LEN: usize = 1024;

/// Nonce, three seeds of 32 bytes, tag.
const WRAPPED_IDENTITY_LEN: usize = 136;

pub const PASSWORD: u16 = 1;
pub const RECOVERY_KEY: u16 = 2;
pub const KEY_FILE: u16 = 3;

pub(crate) const LABEL_SIGN_WAYS: &str = "clatra/v1/sign-ways";
pub(crate) const LABEL_PASSWORD: &str = "clatra/v1/slot-password";
pub(crate) const LABEL_RECOVERY: &str = "clatra/v1/slot-recovery";
pub(crate) const LABEL_KEYFILE: &str = "clatra/v1/slot-keyfile";
pub(crate) const LABEL_RECOVERY_CHECK: &str = "clatra/v1/recovery-check";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
    pub salt: [u8; 16],
}

impl Argon2Params {
    pub const MIN_M_KIB: u32 = 65_536;
    pub const MIN_T: u32 = 3;
    /// Upper bounds keep a forged file, whose password is tried before anybody
    /// knows the storage, from exhausting the device.
    pub const MAX_M_KIB: u32 = 4_194_304;
    pub const MAX_T: u32 = 64;
    pub const MAX_P: u32 = 16;

    pub fn validate(&self) -> Result<(), FormatError> {
        if self.m_kib < Self::MIN_M_KIB || self.t < Self::MIN_T || self.p == 0 {
            return Err(FormatError::WeakKdfParams);
        }
        if self.m_kib > Self::MAX_M_KIB || self.t > Self::MAX_T || self.p > Self::MAX_P {
            return Err(FormatError::ExcessiveKdfParams);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Way {
    pub kind: u16,
    pub fields: Vec<u8>,
}

/// What is in `fields`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WayFields {
    Password {
        wrapped_identity: Vec<u8>,
        params: Argon2Params,
    },
    RecoveryKey {
        wrapped_identity: Vec<u8>,
    },
    KeyFile {
        wrapped_identity: Vec<u8>,
    },
    /// A kind that version 1 does not know, with any bytes.
    Unknown,
}

impl Way {
    /// An error means that this way is not tried. The file around it holds.
    pub fn read_fields(&self) -> Result<WayFields, FormatError> {
        if !(PASSWORD..=KEY_FILE).contains(&self.kind) {
            return Ok(WayFields::Unknown);
        }
        let mut f = cbor::decode(&self.fields)?;
        let wrapped_identity = f.array::<WRAPPED_IDENTITY_LEN>()?.to_vec();
        let fields = match self.kind {
            PASSWORD => WayFields::Password {
                wrapped_identity,
                params: Argon2Params {
                    m_kib: f.int()?,
                    t: f.int()?,
                    p: f.int()?,
                    salt: f.array()?,
                },
            },
            RECOVERY_KEY => WayFields::RecoveryKey { wrapped_identity },
            _ => WayFields::KeyFile { wrapped_identity },
        };
        f.finish()?;
        if let WayFields::Password { params, .. } = &fields {
            params.validate()?;
        }
        Ok(fields)
    }

    fn password(wrapped_identity: &[u8], params: &Argon2Params) -> Way {
        Way {
            kind: PASSWORD,
            fields: cbor::encode(vec![
                cbor::bytes(wrapped_identity),
                params.m_kib.into(),
                params.t.into(),
                params.p.into(),
                cbor::bytes(&params.salt),
            ]),
        }
    }
}

/// `H(file)`
pub(crate) fn key_file_hash(key_file: &[u8]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(Sha256::digest(key_file).into())
}

/// `Argon2id(NFC(password), salt)`, 32 bytes.
pub(crate) fn argon2id(
    password: &str,
    params: &Argon2Params,
) -> Result<Zeroizing<[u8; 32]>, FormatError> {
    params.validate()?;
    let password = Zeroizing::new(password.nfc().collect::<String>());
    let argon = Params::new(params.m_kib, params.t, params.p, Some(32)).expect("validated");
    let mut out = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, argon)
        .hash_password_into(password.as_bytes(), &params.salt, &mut *out)
        .map_err(|_| FormatError::ExcessiveKdfParams)?;
    Ok(out)
}

/// The output of Argon2id; if a key file is required, followed by its hash.
fn password_ikm(
    password: &str,
    key_file: Option<&[u8]>,
    params: &Argon2Params,
) -> Result<Zeroizing<Vec<u8>>, FormatError> {
    // Room for both, so that no copy is left behind.
    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend(&argon2id(password, params)?[..]);
    if let Some(key_file) = key_file {
        ikm.extend(&key_file_hash(key_file)[..]);
    }
    Ok(ikm)
}

/// `Seal(kek, label, identity)` with `kek = KDF("", ikm, label, "")`
fn seal_identity(ikm: &[u8], label: &str, identity: &Identity, rng: Entropy<'_>) -> Vec<u8> {
    let kek = hkdf_sha512(&[], ikm, label, &[]);
    seal_with(&kek, label.as_bytes(), identity.seed().expose(), rng)
}

/// The identity has to be that of `member`, whom the file names. If it is another
/// one, the way counts as not opened.
fn open_identity(
    member: &[u8; 32],
    ikm: &[u8],
    label: &str,
    wrapped: &[u8],
) -> Result<Identity, FormatError> {
    let kek = hkdf_sha512(&[], ikm, label, &[]);
    let seed = unwrap_secret(&kek, label.as_bytes(), wrapped)?;
    let identity = Identity::from_seed(&seed);
    if &identity.id() != member {
        return Err(FormatError::AuthFailed);
    }
    Ok(identity)
}

pub fn seal_password_way(
    identity: &Identity,
    password: &str,
    key_file: Option<&[u8]>,
    params: &Argon2Params,
) -> Result<Way, FormatError> {
    seal_password_way_with(identity, password, key_file, params, &mut fill_random)
}

pub(crate) fn seal_password_way_with(
    identity: &Identity,
    password: &str,
    key_file: Option<&[u8]>,
    params: &Argon2Params,
    rng: Entropy<'_>,
) -> Result<Way, FormatError> {
    let ikm = password_ikm(password, key_file, params)?;
    let wrapped = seal_identity(&ikm, LABEL_PASSWORD, identity, rng);
    Ok(Way::password(&wrapped, params))
}

/// `key` is 32 random bytes, shown once.
pub fn seal_recovery_way(identity: &Identity, key: &Secret<32>) -> Way {
    seal_recovery_way_with(identity, key, &mut fill_random)
}

pub(crate) fn seal_recovery_way_with(
    identity: &Identity,
    key: &Secret<32>,
    rng: Entropy<'_>,
) -> Way {
    let wrapped = seal_identity(key.expose(), LABEL_RECOVERY, identity, rng);
    Way {
        kind: RECOVERY_KEY,
        fields: cbor::encode(vec![cbor::bytes(&wrapped)]),
    }
}

/// The file is not stretched, so it has to contain at least 256 random bits.
pub fn seal_key_file_way(identity: &Identity, key_file: &[u8]) -> Way {
    seal_key_file_way_with(identity, key_file, &mut fill_random)
}

pub(crate) fn seal_key_file_way_with(
    identity: &Identity,
    key_file: &[u8],
    rng: Entropy<'_>,
) -> Way {
    let ikm = key_file_hash(key_file);
    let wrapped = seal_identity(&ikm[..], LABEL_KEYFILE, identity, rng);
    Way {
        kind: KEY_FILE,
        fields: cbor::encode(vec![cbor::bytes(&wrapped)]),
    }
}

/// `member` is the one whom the file around this way names.
pub fn open_password_way(
    way: &Way,
    member: &[u8; 32],
    password: &str,
    key_file: Option<&[u8]>,
) -> Result<Identity, FormatError> {
    let WayFields::Password {
        wrapped_identity,
        params,
    } = way.read_fields()?
    else {
        return Err(FormatError::Malformed);
    };
    let ikm = password_ikm(password, key_file, &params)?;
    open_identity(member, &ikm, LABEL_PASSWORD, &wrapped_identity)
}

/// `member` is the one whom the file around this way names.
pub fn open_recovery_way(
    way: &Way,
    member: &[u8; 32],
    key: &Secret<32>,
) -> Result<Identity, FormatError> {
    let WayFields::RecoveryKey { wrapped_identity } = way.read_fields()? else {
        return Err(FormatError::Malformed);
    };
    open_identity(member, key.expose(), LABEL_RECOVERY, &wrapped_identity)
}

/// `member` is the one whom the file around this way names.
pub fn open_key_file_way(
    way: &Way,
    member: &[u8; 32],
    key_file: &[u8],
) -> Result<Identity, FormatError> {
    let WayFields::KeyFile { wrapped_identity } = way.read_fields()? else {
        return Err(FormatError::Malformed);
    };
    open_identity(
        member,
        &key_file_hash(key_file)[..],
        LABEL_KEYFILE,
        &wrapped_identity,
    )
}

/// The file with the ways of one member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaysFile {
    pub vault_id: [u8; 16],
    pub member: [u8; 32],
    /// The hashes of all such files of this member that were here, and all that
    /// these name.
    pub replaces: Vec<[u8; 32]>,
    pub ways: Vec<Way>,
    pub signature: Vec<u8>,
}

/// Fields 0–4: what is signed.
pub(crate) fn signed_fields(
    vault_id: &[u8; 16],
    member: &[u8; 32],
    replaces: &[[u8; 32]],
    ways: &[Way],
) -> Vec<Value> {
    let way = |way: &Way| Value::Array(vec![way.kind.into(), cbor::bytes(&way.fields)]);
    vec![
        1.into(),
        cbor::bytes(vault_id),
        cbor::bytes(member),
        cbor::hashes(replaces),
        Value::Array(ways.iter().map(way).collect()),
    ]
}

impl WaysFile {
    /// Signed with the identity that the ways hold. `replaces` is put in order.
    /// Ways from an older file can be among them, also some that are not tried.
    pub fn new(
        identity: &Identity,
        vault_id: &[u8; 16],
        mut replaces: Vec<[u8; 32]>,
        ways: Vec<Way>,
    ) -> Result<WaysFile, FormatError> {
        replaces.sort();
        let member = identity.id();
        let message = cbor::encode(signed_fields(vault_id, &member, &replaces, &ways));
        let file = WaysFile {
            vault_id: *vault_id,
            member,
            replaces,
            ways,
            signature: identity.signing.sign(LABEL_SIGN_WAYS, &message),
        };
        // Whatever is wrong with it is found by reading.
        WaysFile::decode(&file.encode())
    }

    fn fields(&self) -> Vec<Value> {
        signed_fields(&self.vault_id, &self.member, &self.replaces, &self.ways)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut fields = self.fields();
        fields.push(cbor::bytes(&self.signature));
        cbor::encode(fields)
    }

    /// Everything but the signature.
    pub fn decode(file: &[u8]) -> Result<WaysFile, FormatError> {
        if file.len() > MAX_WAYS_LEN {
            return Err(FormatError::TooLarge);
        }
        let mut f = cbor::decode(file)?;
        let version: u16 = f.int()?;
        match version {
            0 => return Err(FormatError::Malformed),
            1 => {}
            _ => return Err(FormatError::UnknownVersion(version)),
        }
        let vault_id = f.array()?;
        let member = f.array()?;
        let replaces = f.hashes()?;
        let mut list = f.nested()?;
        let mut ways = Vec::new();
        while !list.is_empty() {
            let mut f = list.nested()?;
            ways.push(Way {
                kind: f.int()?,
                fields: f.bytes()?,
            });
            f.finish()?;
        }
        let signature = f.array::<SIGNATURE_LEN>()?.to_vec();
        f.finish()?;

        if ways.is_empty() || ways.len() > MAX_WAYS {
            return Err(FormatError::Malformed);
        }
        // What is in `fields` does not matter here, see `is_tried`.
        if (ways.iter()).any(|way| way.kind == 0 || way.fields.len() > MAX_FIELDS_LEN) {
            return Err(FormatError::Malformed);
        }
        Ok(WaysFile {
            vault_id,
            member,
            replaces,
            ways,
            signature,
        })
    }

    pub fn verify(&self, keys: &VerifyingKey) -> Result<(), FormatError> {
        keys.verify(
            LABEL_SIGN_WAYS,
            &cbor::encode(self.fields()),
            &self.signature,
        )
    }

    pub fn hash(&self) -> [u8; 32] {
        file_hash(&self.encode())
    }

    /// Whether a program tries this way of the file with what a person gives.
    /// It does not if the kind is unknown, if `fields` is not of the form for
    /// its kind or the cost is outside the limits, and if the identity of the
    /// Owner stands under anything but a recovery key.
    pub fn is_tried(&self, way: &Way) -> bool {
        let of_owner = is_owner(&self.member, &self.vault_id);
        match way.read_fields() {
            Err(_) | Ok(WayFields::Unknown) => false,
            Ok(WayFields::RecoveryKey { .. }) => true,
            Ok(WayFields::Password { .. } | WayFields::KeyFile { .. }) => !of_owner,
        }
    }
}

/// Reads the file `<stem>.clw` in the storage `vault_id`. `here` are the public
/// keys that changes give.
pub fn read_ways(
    file: &[u8],
    stem: &str,
    vault_id: &[u8; 16],
    here: &[PublicKeys],
) -> Result<WaysFile, FormatError> {
    if file.len() > MAX_WAYS_LEN {
        return Err(FormatError::TooLarge);
    }
    check_name(file, stem)?;
    let ways = WaysFile::decode(file)?;
    if &ways.vault_id != vault_id {
        return Err(FormatError::AuthFailed);
    }
    ways.verify(&find_keys(&ways.member, here.iter())?.signing)?;
    Ok(ways)
}

/// The files of a member that no other valid file of theirs replaces; their
/// ways are those of the member. `files` are all valid ones, of anybody. One
/// that is replaced itself still replaces others.
pub fn files_in_use<'a>(files: &'a [WaysFile], member: &[u8; 32]) -> Vec<&'a WaysFile> {
    let theirs: Vec<_> = files.iter().filter(|f| &f.member == member).collect();
    let is_replaced = |file: &WaysFile| theirs.iter().any(|f| f.replaces.contains(&file.hash()));
    let in_use = theirs.iter().filter(|file| !is_replaced(file));
    in_use.copied().collect()
}

/// What a new file of this member names in `replaces`, if these are here.
pub fn to_replace(files: &[WaysFile], member: &[u8; 32]) -> Vec<[u8; 32]> {
    let theirs = files.iter().filter(|file| &file.member == member);
    let named = theirs.flat_map(|file| file.replaces.iter().copied().chain([file.hash()]));
    named.collect::<BTreeSet<_>>().into_iter().collect()
}

/// The first 4 base32 characters of the first 3 bytes of the hash.
fn check_group(key: &Secret<32>) -> String {
    let hash = Sha256::new()
        .chain_update(LABEL_RECOVERY_CHECK)
        .chain_update(key.expose())
        .finalize();
    BASE32_NOPAD.encode(&hash[..3])[..4].into()
}

/// 52 characters and the check group, in groups of four.
pub fn recovery_key_text(key: &Secret<32>) -> Zeroizing<String> {
    let mut text = Zeroizing::new(BASE32_NOPAD.encode(key.expose()));
    text.push_str(&check_group(key));
    let groups: Vec<&str> = (0..14).map(|i| &text[i * 4..i * 4 + 4]).collect();
    Zeroizing::new(groups.join(" "))
}

/// Spaces, dashes and case are ignored.
pub fn parse_recovery_key(text: &str) -> Result<Secret<32>, FormatError> {
    let text = text.replace([' ', '-'], "").to_ascii_uppercase();
    let text = Zeroizing::new(text);
    if text.len() != 56 || !text.is_ascii() {
        return Err(FormatError::Malformed);
    }
    let (key, group) = text.split_at(52);
    let key = BASE32_NOPAD
        .decode(key.as_bytes())
        .map_err(|_| FormatError::Malformed)?;
    let key = Zeroizing::new(key);
    let key = <[u8; 32]>::try_from(&key[..]).map_err(|_| FormatError::Malformed)?;
    let key = Secret::from_bytes(key);
    if check_group(&key) != group {
        return Err(FormatError::Malformed);
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    const STORAGE: [u8; 16] = [7; 16];

    fn params() -> Argon2Params {
        Argon2Params {
            m_kib: Argon2Params::MIN_M_KIB,
            t: Argon2Params::MIN_T,
            p: 1,
            salt: [1; 16],
        }
    }

    #[test]
    fn every_way_gives_the_identity_back() {
        let identity = Identity::generate();
        let same = |opened: Result<Identity, FormatError>| {
            assert_eq!(opened.unwrap().seed().expose(), identity.seed().expose());
        };
        let member = identity.id();
        let wrong = Some(FormatError::AuthFailed);

        // The same password typed in composed and decomposed form.
        let way = seal_password_way(&identity, "caf\u{e9}", None, &params()).unwrap();
        same(open_password_way(&way, &member, "cafe\u{301}", None));
        assert_eq!(open_password_way(&way, &member, "cafe", None).err(), wrong);
        let way = seal_password_way(&identity, "pw", Some(b"file"), &params()).unwrap();
        same(open_password_way(&way, &member, "pw", Some(b"file")));
        assert_eq!(open_password_way(&way, &member, "pw", None).err(), wrong);

        let key = Secret::random();
        let way = seal_recovery_way(&identity, &key);
        same(open_recovery_way(&way, &member, &key));
        // The file names somebody else than the way holds.
        let other = Identity::from_seed(&Secret::random()).id();
        assert_eq!(open_recovery_way(&way, &other, &key).err(), wrong);
        assert_eq!(
            open_recovery_way(&way, &member, &Secret::random()).err(),
            wrong
        );
        let way = seal_key_file_way(&identity, b"file");
        same(open_key_file_way(&way, &member, b"file"));
        assert_eq!(open_key_file_way(&way, &member, b"other").err(), wrong);
        assert_eq!(
            open_recovery_way(&way, &member, &key).err(),
            Some(FormatError::Malformed)
        );
    }

    #[test]
    fn a_file_needs_ways() {
        let identity = Identity::generate();
        let way = Way {
            kind: 9,
            fields: vec![],
        };
        for (count, error) in [
            (0, Some(FormatError::Malformed)),
            (1, None),
            (16, None),
            (17, Some(FormatError::Malformed)),
        ] {
            let made = WaysFile::new(&identity, &STORAGE, vec![], vec![way.clone(); count]);
            assert_eq!(made.err(), error, "{count}");
        }
    }

    #[test]
    fn a_bad_way_leaves_the_others() {
        let identity = Identity::generate();
        let good = seal_recovery_way(&identity, &Secret::random());
        let key_file = seal_key_file_way(&identity, b"file");
        let bad = Way {
            kind: RECOVERY_KEY,
            fields: vec![],
        };
        let ways = vec![bad, key_file, good];
        let tried = |vault_id: &[u8; 16]| -> Vec<bool> {
            let file = WaysFile::new(&identity, vault_id, vec![], ways.clone()).unwrap();
            file.ways.iter().map(|way| file.is_tried(way)).collect()
        };
        assert_eq!(tried(&STORAGE), [false, true, true]);
        // In the storage of which this identity is the Owner.
        let own = identity.id()[..16].try_into().unwrap();
        assert_eq!(tried(&own), [false, false, true]);
    }

    #[test]
    fn a_new_file_names_all_before() {
        let identity = Identity::generate();
        let way = seal_recovery_way(&identity, &Secret::random());
        let file = |replaces| WaysFile::new(&identity, &STORAGE, replaces, vec![way.clone()]);
        let mut files = vec![file(vec![]).unwrap()];
        for count in 1..4 {
            let replaces = to_replace(&files, &identity.id());
            assert_eq!(replaces.len(), count);
            // Only the last one is left; it names what is gone.
            files = vec![file(replaces).unwrap()];
        }
        assert!(to_replace(&files, &[0; 32]).is_empty());
    }

    #[test]
    fn recovery_key_as_text() {
        let key = Secret::from_bytes([0x5a; 32]);
        let text = recovery_key_text(&key);
        assert_eq!(text.len(), 14 * 5 - 1);
        for typed in [
            text.to_string(),
            text.to_lowercase(),
            text.replace(' ', "-"),
            text.replace(' ', ""),
        ] {
            assert_eq!(parse_recovery_key(&typed).unwrap().expose(), key.expose());
        }
        let first = if text.starts_with('A') { "B" } else { "A" };
        for bad in [
            format!("{first}{}", &text[1..]),
            text[1..].to_string(),
            format!("{}A", *text),
            String::new(),
        ] {
            assert_eq!(
                parse_recovery_key(&bad).err(),
                Some(FormatError::Malformed),
                "{bad}"
            );
        }
    }
}
