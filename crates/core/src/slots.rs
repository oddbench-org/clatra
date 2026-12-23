//! Key slots: the ways a member opens the storage.
//!
//! A member's identity (signature and X-Wing keys) never changes hands. The
//! password, recovery and key file slots keep it encrypted; a recipient keeps
//! it on their own device. In every slot the epoch root is encapsulated to the
//! identity's X-Wing public key, so any member can rotate the epoch without
//! knowing the passwords of the others.

use argon2::{Algorithm, Argon2, Params, Version};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use x_wing::{Decapsulate, Decapsulator, KeyExport};
use zeroize::Zeroizing;

use crate::{
    aead::{seal, sealed_len},
    fingerprint::{fingerprint_bytes, fingerprint_groups},
    header::{SigningKey, VerifyingKey},
    keys::{hkdf_sha512, unwrap_secret},
    types::{FormatError, Secret, fill_random},
};

const LABEL_PASSWORD: &str = "clatra/v1/slot-password";
const LABEL_RECOVERY: &str = "clatra/v1/slot-recovery";
const LABEL_KEYFILE: &str = "clatra/v1/slot-keyfile";
const LABEL_ROOT: &str = "clatra/v1/slot-root";
const LABEL_MEMBER: &str = "clatra/v1/member";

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
    /// Upper bounds keep a forged configuration, which is read before it can be
    /// authenticated, from exhausting the device.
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

/// X-Wing secret key.
pub struct KemSecretKey(x_wing::DecapsulationKey);

impl KemSecretKey {
    pub fn public_key(&self) -> KemPublicKey {
        KemPublicKey(self.0.encapsulation_key().clone())
    }
}

/// X-Wing public key.
#[derive(Clone, Debug, PartialEq)]
pub struct KemPublicKey(x_wing::EncapsulationKey);

impl KemPublicKey {
    pub fn encode(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }

    pub fn decode(bytes: &[u8]) -> Result<KemPublicKey, FormatError> {
        x_wing::EncapsulationKey::try_from(bytes)
            .map(KemPublicKey)
            .map_err(|_| FormatError::Malformed)
    }
}

pub fn kem_generate() -> (KemSecretKey, KemPublicKey) {
    let secret = KemSecretKey((*Secret::<32>::random().expose()).into());
    let public = secret.public_key();
    (secret, public)
}

/// Long-term secret keys of one member.
pub struct Identity {
    pub signing: SigningKey,
    pub kem: KemSecretKey,
}

impl Identity {
    pub fn generate() -> Identity {
        Identity::from_seed(&Secret::random())
    }

    /// ML-DSA seed, Ed25519 seed and X-Wing seed, 32 bytes each.
    pub fn from_seed(seed: &Secret<96>) -> Identity {
        let (signing, kem) = seed.expose().split_at(64);
        let signing = Zeroizing::new(<[u8; 64]>::try_from(signing).expect("64 of 96 bytes"));
        let kem = Zeroizing::new(<[u8; 32]>::try_from(kem).expect("32 of 96 bytes"));
        Identity {
            signing: SigningKey::from_seed(&Secret::from_bytes(*signing)),
            kem: KemSecretKey((*kem).into()),
        }
    }

    pub fn id(&self) -> [u8; 32] {
        member_id(&self.signing.verifying_key(), &self.kem.public_key())
    }

    pub fn seed(&self) -> Secret<96> {
        let mut seed = Zeroizing::new([0; 96]);
        seed[..64].copy_from_slice(self.signing.seed().expose());
        seed[64..].copy_from_slice(self.kem.0.as_bytes());
        Secret::from_bytes(*seed)
    }
}

/// What opening a slot yields.
pub struct SlotPayload {
    pub root: Secret<32>,
    pub identity: Identity,
}

/// Epoch root encapsulated to a member's X-Wing key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedRoot {
    pub kem_ct: Vec<u8>,
    pub wrapped: Vec<u8>,
}

/// `wrapped` holds the encrypted [`Identity`] and survives rotation unchanged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Slot {
    Password {
        params: Argon2Params,
        wrapped: Vec<u8>,
        root: SealedRoot,
    },
    Recovery {
        wrapped: Vec<u8>,
        root: SealedRoot,
    },
    Keyfile {
        wrapped: Vec<u8>,
        root: SealedRoot,
    },
    Recipient {
        root: SealedRoot,
    },
}

impl Slot {
    pub(crate) fn has_valid_shape(&self) -> bool {
        let (identity, root) = match self {
            Slot::Password { wrapped, root, .. }
            | Slot::Recovery { wrapped, root }
            | Slot::Keyfile { wrapped, root } => (Some(wrapped), root),
            Slot::Recipient { root } => (None, root),
        };
        identity.is_none_or(|w| w.len() == sealed_len(96))
            && root.kem_ct.len() == x_wing::CIPHERTEXT_SIZE
            && root.wrapped.len() == sealed_len(32)
    }

    pub(crate) fn set_root(&mut self, new: SealedRoot) {
        match self {
            Slot::Password { root, .. }
            | Slot::Recovery { root, .. }
            | Slot::Keyfile { root, .. }
            | Slot::Recipient { root } => *root = new,
        }
    }
}

pub fn seal_password_slot(
    password: &str,
    keyfile: Option<&[u8]>,
    params: Argon2Params,
    payload: &SlotPayload,
) -> Result<Slot, FormatError> {
    let kek = password_kek(password, keyfile, &params)?;
    Ok(Slot::Password {
        params,
        wrapped: seal_identity(&kek, LABEL_PASSWORD, payload),
        root: seal_root(&payload.identity.kem.public_key(), &payload.root),
    })
}

pub fn open_password_slot(
    password: &str,
    keyfile: Option<&[u8]>,
    slot: &Slot,
) -> Result<SlotPayload, FormatError> {
    with_root(password_slot_identity(password, keyfile, slot)?, slot)
}

/// Whose slot it is. Unlike opening it, this does not depend on the epoch and
/// so works for all versions of a configuration with the same slot.
pub fn password_slot_identity(
    password: &str,
    keyfile: Option<&[u8]>,
    slot: &Slot,
) -> Result<Identity, FormatError> {
    let Slot::Password {
        params, wrapped, ..
    } = slot
    else {
        return Err(FormatError::Malformed);
    };
    let kek = password_kek(password, keyfile, params)?;
    open_identity(&kek, LABEL_PASSWORD, wrapped)
}

/// `key` is a random 256-bit recovery key shown to the user once.
pub fn seal_recovery_slot(key: &Secret<32>, payload: &SlotPayload) -> Slot {
    let kek = hkdf_sha512(&[], key.expose(), LABEL_RECOVERY, &[]);
    Slot::Recovery {
        wrapped: seal_identity(&kek, LABEL_RECOVERY, payload),
        root: seal_root(&payload.identity.kem.public_key(), &payload.root),
    }
}

pub fn open_recovery_slot(key: &Secret<32>, slot: &Slot) -> Result<SlotPayload, FormatError> {
    with_root(recovery_slot_identity(key, slot)?, slot)
}

/// See [`password_slot_identity`].
pub fn recovery_slot_identity(key: &Secret<32>, slot: &Slot) -> Result<Identity, FormatError> {
    let Slot::Recovery { wrapped, .. } = slot else {
        return Err(FormatError::Malformed);
    };
    let kek = hkdf_sha512(&[], key.expose(), LABEL_RECOVERY, &[]);
    open_identity(&kek, LABEL_RECOVERY, wrapped)
}

/// The key file alone opens the slot and is not stretched, so it must contain
/// at least 256 random bits. A guessable file belongs in a password slot.
pub fn seal_keyfile_slot(keyfile: &[u8], payload: &SlotPayload) -> Slot {
    let kek = hkdf_sha512(&[], &keyfile_hash(keyfile)[..], LABEL_KEYFILE, &[]);
    Slot::Keyfile {
        wrapped: seal_identity(&kek, LABEL_KEYFILE, payload),
        root: seal_root(&payload.identity.kem.public_key(), &payload.root),
    }
}

pub fn open_keyfile_slot(keyfile: &[u8], slot: &Slot) -> Result<SlotPayload, FormatError> {
    with_root(keyfile_slot_identity(keyfile, slot)?, slot)
}

/// See [`password_slot_identity`].
pub fn keyfile_slot_identity(keyfile: &[u8], slot: &Slot) -> Result<Identity, FormatError> {
    let Slot::Keyfile { wrapped, .. } = slot else {
        return Err(FormatError::Malformed);
    };
    let kek = hkdf_sha512(&[], &keyfile_hash(keyfile)[..], LABEL_KEYFILE, &[]);
    open_identity(&kek, LABEL_KEYFILE, wrapped)
}

/// Needs only the recipient's public key: nobody else learns their secrets.
pub fn seal_recipient_slot(pk: &KemPublicKey, root: &Secret<32>) -> Slot {
    Slot::Recipient {
        root: seal_root(pk, root),
    }
}

pub fn open_recipient_slot(identity: &Identity, slot: &Slot) -> Result<SlotPayload, FormatError> {
    if !matches!(slot, Slot::Recipient { .. }) {
        return Err(FormatError::Malformed);
    }
    with_root(Identity::from_seed(&identity.seed()), slot)
}

/// Opens the epoch root in a slot of any kind that belongs to `identity`.
pub fn with_root(identity: Identity, slot: &Slot) -> Result<SlotPayload, FormatError> {
    let (Slot::Password { root, .. }
    | Slot::Recovery { root, .. }
    | Slot::Keyfile { root, .. }
    | Slot::Recipient { root }) = slot;
    Ok(SlotPayload {
        root: open_root(&identity.kem, root)?,
        identity,
    })
}

/// Identifies a member by both public keys, so that nobody can keep an id while
/// replacing one of the keys behind it.
pub fn member_id(vk: &VerifyingKey, kem: &KemPublicKey) -> [u8; 32] {
    Sha256::new()
        .chain_update(LABEL_MEMBER)
        .chain_update(vk.encode())
        .chain_update(kem.encode())
        .finalize()
        .into()
}

/// Eight groups of four base32 characters (160 bits) for comparison by people.
/// The other forms are in [`crate::fingerprint`].
pub fn fingerprint(kem: &KemPublicKey, vk: &VerifyingKey) -> String {
    fingerprint_groups(&fingerprint_bytes(kem, vk))
}

pub(crate) fn seal_root(pk: &KemPublicKey, root: &Secret<32>) -> SealedRoot {
    let mut randomness = Zeroizing::new([0; x_wing::ENCAPSULATION_RANDOMNESS_SIZE]);
    fill_random(&mut *randomness);
    let (ct, shared) = pk.0.encapsulate_deterministic((&*randomness).into());
    let shared = Zeroizing::new(shared);
    let kem_ct = ct.to_vec();
    let kek = root_kek(&shared[..], &kem_ct, pk);
    SealedRoot {
        wrapped: seal(&kek, LABEL_ROOT.as_bytes(), root.expose()),
        kem_ct,
    }
}

fn open_root(sk: &KemSecretKey, sealed: &SealedRoot) -> Result<Secret<32>, FormatError> {
    let ct = sealed.kem_ct[..]
        .try_into()
        .map_err(|_| FormatError::Malformed)?;
    let shared = Zeroizing::new(sk.0.decapsulate(&ct));
    let kek = root_kek(&shared[..], &sealed.kem_ct, &sk.public_key());
    unwrap_secret(&kek, LABEL_ROOT.as_bytes(), &sealed.wrapped)
}

fn root_kek(shared: &[u8], kem_ct: &[u8], pk: &KemPublicKey) -> Secret<32> {
    let context = [Sha256::digest(kem_ct), Sha256::digest(pk.encode())].concat();
    hkdf_sha512(&[], shared, LABEL_ROOT, &context)
}

fn seal_identity(kek: &Secret<32>, label: &str, payload: &SlotPayload) -> Vec<u8> {
    seal(kek, label.as_bytes(), payload.identity.seed().expose())
}

fn open_identity(kek: &Secret<32>, label: &str, wrapped: &[u8]) -> Result<Identity, FormatError> {
    let seed = unwrap_secret(kek, label.as_bytes(), wrapped)?;
    Ok(Identity::from_seed(&seed))
}

fn keyfile_hash(keyfile: &[u8]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(Sha256::digest(keyfile).into())
}

/// HKDF input: Argon2id output, then the key file hash if there is one.
fn password_kek(
    password: &str,
    keyfile: Option<&[u8]>,
    params: &Argon2Params,
) -> Result<Secret<32>, FormatError> {
    params.validate()?;
    let password = Zeroizing::new(password.nfc().collect::<String>());
    let mut ikm = Zeroizing::new([0; 64]);
    let argon = Params::new(params.m_kib, params.t, params.p, Some(32)).expect("validated");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, argon)
        .hash_password_into(password.as_bytes(), &params.salt, &mut ikm[..32])
        .map_err(|_| FormatError::ExcessiveKdfParams)?;
    let mut len = 32;
    if let Some(keyfile) = keyfile {
        ikm[32..].copy_from_slice(&keyfile_hash(keyfile)[..]);
        len = 64;
    }
    Ok(hkdf_sha512(&[], &ikm[..len], LABEL_PASSWORD, &[]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    use data_encoding::HEXLOWER;
    use serde_json::Value;

    fn params() -> Argon2Params {
        Argon2Params {
            m_kib: 65_536,
            t: 3,
            p: 1,
            salt: [1; 16],
        }
    }

    fn payload() -> SlotPayload {
        SlotPayload {
            root: Secret::random(),
            identity: Identity::generate(),
        }
    }

    fn assert_same(a: &SlotPayload, b: &SlotPayload) {
        assert_eq!(a.root.expose(), b.root.expose());
        assert_eq!(a.identity.seed().expose(), b.identity.seed().expose());
    }

    #[test]
    fn password_roundtrip() {
        let p = payload();
        // The same password typed in composed and decomposed form.
        let slot = seal_password_slot("caf\u{e9}", None, params(), &p).unwrap();
        let opened = open_password_slot("cafe\u{301}", None, &slot).unwrap();
        assert_same(&opened, &p);
    }

    #[test]
    fn wrong_password_fails() {
        let slot = seal_password_slot("right", None, params(), &payload()).unwrap();
        assert_eq!(
            open_password_slot("wrong", None, &slot).err(),
            Some(FormatError::AuthFailed)
        );
    }

    #[test]
    fn keyfile_required_when_set() {
        let p = payload();
        let slot = seal_password_slot("pw", Some(b"file"), params(), &p).unwrap();
        for keyfile in [None, Some(&b"other"[..])] {
            assert_eq!(
                open_password_slot("pw", keyfile, &slot).err(),
                Some(FormatError::AuthFailed)
            );
        }
        assert_same(&open_password_slot("pw", Some(b"file"), &slot).unwrap(), &p);
    }

    #[test]
    fn out_of_range_params_rejected() {
        let p = payload();
        let good = seal_password_slot("pw", None, params(), &p).unwrap();
        let cases = [
            (
                Argon2Params {
                    m_kib: 65_535,
                    ..params()
                },
                FormatError::WeakKdfParams,
            ),
            (
                Argon2Params { t: 2, ..params() },
                FormatError::WeakKdfParams,
            ),
            (
                Argon2Params { p: 0, ..params() },
                FormatError::WeakKdfParams,
            ),
            (
                Argon2Params {
                    m_kib: u32::MAX,
                    ..params()
                },
                FormatError::ExcessiveKdfParams,
            ),
            (
                Argon2Params {
                    t: u32::MAX,
                    ..params()
                },
                FormatError::ExcessiveKdfParams,
            ),
            (
                Argon2Params {
                    p: u32::MAX,
                    ..params()
                },
                FormatError::ExcessiveKdfParams,
            ),
        ];
        for (bad, error) in cases {
            assert_eq!(
                seal_password_slot("pw", None, bad.clone(), &p).err(),
                Some(error)
            );
            let mut slot = good.clone();
            let Slot::Password { params, .. } = &mut slot else {
                unreachable!()
            };
            *params = bad;
            let start = Instant::now();
            assert_eq!(open_password_slot("pw", None, &slot).err(), Some(error));
            assert!(start.elapsed() < Duration::from_millis(50));
        }
    }

    #[test]
    fn recovery_and_keyfile_roundtrip() {
        let p = payload();
        let key = Secret::random();
        let slot = seal_recovery_slot(&key, &p);
        assert_same(&open_recovery_slot(&key, &slot).unwrap(), &p);
        assert_eq!(
            open_recovery_slot(&Secret::random(), &slot).err(),
            Some(FormatError::AuthFailed)
        );
        let slot = seal_keyfile_slot(b"file", &p);
        assert_same(&open_keyfile_slot(b"file", &slot).unwrap(), &p);
        assert_eq!(
            open_keyfile_slot(b"other", &slot).err(),
            Some(FormatError::AuthFailed)
        );
    }

    #[test]
    fn recipient_roundtrip() {
        let p = payload();
        let slot = seal_recipient_slot(&p.identity.kem.public_key(), &p.root);
        assert_same(&open_recipient_slot(&p.identity, &slot).unwrap(), &p);
    }

    #[test]
    fn recipient_wrong_key_fails() {
        let p = payload();
        let slot = seal_recipient_slot(&p.identity.kem.public_key(), &p.root);
        assert_eq!(
            open_recipient_slot(&Identity::generate(), &slot).err(),
            Some(FormatError::AuthFailed)
        );
    }

    #[test]
    fn fingerprint_is_stable() {
        let id = Identity::from_seed(&Secret::from_bytes([1; 96]));
        let print = |i: &Identity| fingerprint(&i.kem.public_key(), &i.signing.verifying_key());
        let groups: Vec<String> = print(&id).split(' ').map(String::from).collect();
        assert_eq!(groups.len(), 8);
        assert!(groups.iter().all(|g| g.len() == 4));
        assert_eq!(print(&id), print(&Identity::from_seed(&id.seed())));
        assert_ne!(print(&id), print(&Identity::generate()));
    }

    /// Coefficients of 12 bits, which must be below 3329.
    #[test]
    fn kem_key_with_a_coefficient_out_of_range_is_refused() {
        let good = kem_generate().1.encode();
        let largest = [0x00, 0x0d];
        for (first, is_good) in [
            (largest, true),
            ([0x01, 0x0d], false),
            ([0xff, 0x0f], false),
        ] {
            // The first one, and the last one before the seed of the matrix.
            let mut start = good.clone();
            start[0] = first[0];
            start[1] = start[1] & 0xf0 | first[1];
            let mut end = good.clone();
            let number = u16::from_le_bytes(first);
            end[1150] = end[1150] & 0x0f | (number << 4) as u8;
            end[1151] = (number >> 4) as u8;
            for key in [start, end] {
                let result = KemPublicKey::decode(&key);
                assert_eq!(result.is_ok(), is_good, "{number}");
                if let Ok(key_again) = result {
                    assert_eq!(key_again.encode(), key);
                }
            }
        }
        for len in [1215, 1217] {
            let result = KemPublicKey::decode(&vec![0; len]);
            assert_eq!(result.err(), Some(FormatError::Malformed));
        }
    }

    /// Also with a half of zeros on either side, whose shared secret is used
    /// like any other: whoever makes such a key harms only themselves.
    #[test]
    fn x_wing_does_what_the_vectors_say() {
        let vectors: Vec<Value> =
            serde_json::from_str(include_str!("../../../vectors/next/xwing.json")).unwrap();
        assert_eq!(vectors.len(), 7);
        for v in vectors {
            let (i, e, name) = (&v["inputs"], &v["expected"], &v["name"]);
            // What is not given is a result.
            let bytes = |field: &str| {
                let value = i.get(field).or(e.get(field)).unwrap();
                HEXLOWER.decode(value.as_str().unwrap().as_bytes()).unwrap()
            };
            let public_key = bytes("public_key");
            let decoded = KemPublicKey::decode(&public_key);
            if let Some(error) = e.get("error") {
                assert_eq!(*error, format!("{:?}", decoded.err().unwrap()), "{name}");
                continue;
            }
            let decoded = decoded.unwrap();
            assert_eq!(decoded.encode(), public_key, "{name}");
            let (kem_ct, shared) = (bytes("kem_ct"), bytes("shared"));
            if i.get("randomness").is_some() {
                let randomness: [u8; 64] = bytes("randomness").try_into().unwrap();
                let made = decoded.0.encapsulate_deterministic(&randomness.into());
                assert_eq!(made.0[..], kem_ct, "{name}");
                assert_eq!(made.1[..], shared, "{name}");
            }
            if i.get("seed").is_some() {
                let seed: [u8; 32] = bytes("seed").try_into().unwrap();
                let secret = KemSecretKey(seed.into());
                assert_eq!(secret.public_key().encode(), public_key, "{name}");
                // Only with the right shared secret this opens.
                let kek = root_kek(&shared, &kem_ct, &decoded);
                let root = Secret::random();
                let wrapped = seal(&kek, LABEL_ROOT.as_bytes(), root.expose());
                let opened = open_root(&secret, &SealedRoot { kem_ct, wrapped });
                assert_eq!(opened.unwrap().expose(), root.expose(), "{name}");
            }
        }
    }
}
