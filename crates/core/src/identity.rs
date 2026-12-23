//! The keys of a person, and roots encrypted to them.

use sha2::{Digest, Sha256};
use x_wing::{Decapsulate, Decapsulator, KeyExport};
use zeroize::Zeroizing;

use crate::{
    aead::seal,
    fingerprint::{fingerprint_bytes, fingerprint_groups},
    header::{SigningKey, VerifyingKey},
    keys::{hkdf_sha512, unwrap_secret},
    types::{FormatError, Secret, fill_random},
};

const LABEL_ROOT: &str = "clatra/v1/slot-root";
const LABEL_MEMBER: &str = "clatra/v1/member";

pub(crate) const KEM_PUBLIC_LEN: usize = x_wing::ENCAPSULATION_KEY_SIZE;
pub(crate) const KEM_CT_LEN: usize = x_wing::CIPHERTEXT_SIZE;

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
    /// Upper bounds: on a new device a password is tried before anything shows
    /// that the storage is the right one, and must not exhaust the device.
    pub const MAX_M_KIB: u32 = 4_194_304;
    pub const MAX_T: u32 = 64;
    pub const MAX_P: u32 = 16;

    pub fn validate(&self) -> Result<(), FormatError> {
        self.cost().validate()
    }

    pub(crate) fn cost(&self) -> Argon2Cost {
        let Argon2Params { m_kib, t, p, .. } = *self;
        Argon2Cost { m_kib, t, p }
    }
}

/// What each try of a password takes. The salt is no part of it, so that none
/// is ever used again: whoever makes a way gets a new one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Cost {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Argon2Cost {
    /// Whether it is inside the limits, see [`Argon2Params`].
    pub fn validate(&self) -> Result<(), FormatError> {
        type Limits = Argon2Params;
        if self.m_kib < Limits::MIN_M_KIB || self.t < Limits::MIN_T || self.p == 0 {
            return Err(FormatError::WeakKdfParams);
        }
        if self.m_kib > Limits::MAX_M_KIB || self.t > Limits::MAX_T || self.p > Limits::MAX_P {
            return Err(FormatError::ExcessiveKdfParams);
        }
        Ok(())
    }

    pub(crate) fn with_new_salt(self) -> Argon2Params {
        let mut salt = [0; 16];
        fill_random(&mut salt);
        let Argon2Cost { m_kib, t, p } = self;
        Argon2Params { m_kib, t, p, salt }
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

/// Identifies a member by both public keys, so that nobody can keep an id while
/// replacing one of the keys behind it.
pub fn member_id(vk: &VerifyingKey, kem: &KemPublicKey) -> [u8; 32] {
    id_of_encoded(&vk.encode(), &kem.encode())
}

/// [`member_id`] of keys that are not decoded yet.
pub(crate) fn id_of_encoded(verifying_key: &[u8], kem_public: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(LABEL_MEMBER)
        .chain_update(verifying_key)
        .chain_update(kem_public)
        .finalize()
        .into()
}

/// Eight groups of four base32 characters (160 bits) for comparison by people.
/// The other forms are in [`crate::fingerprint`].
pub fn fingerprint(kem: &KemPublicKey, vk: &VerifyingKey) -> String {
    fingerprint_groups(&fingerprint_bytes(kem, vk))
}

/// A root encrypted to the X-Wing key of one person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedRoot {
    pub kem_ct: Vec<u8>,
    pub wrapped: Vec<u8>,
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

pub(crate) fn open_root(
    sk: &KemSecretKey,
    kem_ct: &[u8],
    wrapped: &[u8],
) -> Result<Secret<32>, FormatError> {
    let ct = kem_ct.try_into().map_err(|_| FormatError::Malformed)?;
    let shared = Zeroizing::new(sk.0.decapsulate(&ct));
    let kek = root_kek(&shared[..], kem_ct, &sk.public_key());
    unwrap_secret(&kek, LABEL_ROOT.as_bytes(), wrapped)
}

fn root_kek(shared: &[u8], kem_ct: &[u8], pk: &KemPublicKey) -> Secret<32> {
    let context = [Sha256::digest(kem_ct), Sha256::digest(pk.encode())].concat();
    hkdf_sha512(&[], shared, LABEL_ROOT, &context)
}

#[cfg(test)]
mod tests {
    use data_encoding::HEXLOWER;
    use serde_json::Value;

    use super::*;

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
                let opened = open_root(&secret, &kem_ct, &wrapped);
                assert_eq!(opened.unwrap().expose(), root.expose(), "{name}");
            }
        }
    }
}
