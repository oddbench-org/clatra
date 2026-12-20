//! Key slots: the ways a member opens the storage.
//!
//! A member's identity (signature and X-Wing keys) never changes hands. The
//! password, recovery and key file slots keep it encrypted; a recipient keeps
//! it on their own device. In every slot the epoch root is encapsulated to the
//! identity's X-Wing public key, so any member can rotate the epoch without
//! knowing the passwords of the others.

use argon2::{Algorithm, Argon2, Params, Version};
use data_encoding::BASE32_NOPAD;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use x_wing::{Decapsulate, Decapsulator, KeyExport};
use zeroize::Zeroizing;

use crate::{
    aead::sealed_len,
    header::{SigningKey, VerifyingKey},
    keys::{hkdf_sha512, unwrap_secret, wrap_key_with},
    types::{Entropy, FormatError, Secret, Suite, fill_random},
};

const LABEL_PASSWORD: &str = "clatra/v1/slot-password";
const LABEL_RECOVERY: &str = "clatra/v1/slot-recovery";
const LABEL_KEYFILE: &str = "clatra/v1/slot-keyfile";
const LABEL_ROOT: &str = "clatra/v1/slot-root";
const LABEL_MEMBER: &str = "clatra/v1/member";
const LABEL_FINGERPRINT: &str = "clatra/v1/fingerprint";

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
    pub(crate) fn has_valid_shape(&self, suite: Suite) -> bool {
        let (identity, root) = match self {
            Slot::Password { wrapped, root, .. }
            | Slot::Recovery { wrapped, root }
            | Slot::Keyfile { wrapped, root } => (Some(wrapped), root),
            Slot::Recipient { root } => (None, root),
        };
        identity.is_none_or(|w| w.len() == sealed_len(suite, 96))
            && root.kem_ct.len() == x_wing::CIPHERTEXT_SIZE
            && root.wrapped.len() == sealed_len(suite, 32)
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
    suite: Suite,
    password: &str,
    keyfile: Option<&[u8]>,
    params: Argon2Params,
    payload: &SlotPayload,
) -> Result<Slot, FormatError> {
    seal_password_slot_with(suite, password, keyfile, params, payload, &mut fill_random)
}

pub(crate) fn seal_password_slot_with(
    suite: Suite,
    password: &str,
    keyfile: Option<&[u8]>,
    params: Argon2Params,
    payload: &SlotPayload,
    rng: Entropy<'_>,
) -> Result<Slot, FormatError> {
    let kek = password_kek(password, keyfile, &params)?;
    Ok(Slot::Password {
        params,
        wrapped: seal_identity(suite, &kek, LABEL_PASSWORD, payload, rng),
        root: seal_root(
            suite,
            &payload.identity.kem.public_key(),
            &payload.root,
            rng,
        ),
    })
}

pub fn open_password_slot(
    suite: Suite,
    password: &str,
    keyfile: Option<&[u8]>,
    slot: &Slot,
) -> Result<SlotPayload, FormatError> {
    let Slot::Password {
        params,
        wrapped,
        root,
    } = slot
    else {
        return Err(FormatError::Malformed);
    };
    let kek = password_kek(password, keyfile, params)?;
    open_with_kek(suite, &kek, LABEL_PASSWORD, wrapped, root)
}

/// `key` is a random 256-bit recovery key shown to the user once.
pub fn seal_recovery_slot(suite: Suite, key: &Secret<32>, payload: &SlotPayload) -> Slot {
    seal_recovery_slot_with(suite, key, payload, &mut fill_random)
}

pub(crate) fn seal_recovery_slot_with(
    suite: Suite,
    key: &Secret<32>,
    payload: &SlotPayload,
    rng: Entropy<'_>,
) -> Slot {
    let kek = hkdf_sha512(&[], key.expose(), LABEL_RECOVERY, &[]);
    Slot::Recovery {
        wrapped: seal_identity(suite, &kek, LABEL_RECOVERY, payload, rng),
        root: seal_root(
            suite,
            &payload.identity.kem.public_key(),
            &payload.root,
            rng,
        ),
    }
}

pub fn open_recovery_slot(
    suite: Suite,
    key: &Secret<32>,
    slot: &Slot,
) -> Result<SlotPayload, FormatError> {
    let Slot::Recovery { wrapped, root } = slot else {
        return Err(FormatError::Malformed);
    };
    let kek = hkdf_sha512(&[], key.expose(), LABEL_RECOVERY, &[]);
    open_with_kek(suite, &kek, LABEL_RECOVERY, wrapped, root)
}

/// The key file alone opens the slot and is not stretched, so it must contain
/// at least 256 random bits. A guessable file belongs in a password slot.
pub fn seal_keyfile_slot(suite: Suite, keyfile: &[u8], payload: &SlotPayload) -> Slot {
    seal_keyfile_slot_with(suite, keyfile, payload, &mut fill_random)
}

pub(crate) fn seal_keyfile_slot_with(
    suite: Suite,
    keyfile: &[u8],
    payload: &SlotPayload,
    rng: Entropy<'_>,
) -> Slot {
    let kek = hkdf_sha512(&[], &keyfile_hash(keyfile)[..], LABEL_KEYFILE, &[]);
    Slot::Keyfile {
        wrapped: seal_identity(suite, &kek, LABEL_KEYFILE, payload, rng),
        root: seal_root(
            suite,
            &payload.identity.kem.public_key(),
            &payload.root,
            rng,
        ),
    }
}

pub fn open_keyfile_slot(
    suite: Suite,
    keyfile: &[u8],
    slot: &Slot,
) -> Result<SlotPayload, FormatError> {
    let Slot::Keyfile { wrapped, root } = slot else {
        return Err(FormatError::Malformed);
    };
    let kek = hkdf_sha512(&[], &keyfile_hash(keyfile)[..], LABEL_KEYFILE, &[]);
    open_with_kek(suite, &kek, LABEL_KEYFILE, wrapped, root)
}

/// Needs only the recipient's public key: nobody else learns their secrets.
pub fn seal_recipient_slot(suite: Suite, pk: &KemPublicKey, root: &Secret<32>) -> Slot {
    seal_recipient_slot_with(suite, pk, root, &mut fill_random)
}

pub(crate) fn seal_recipient_slot_with(
    suite: Suite,
    pk: &KemPublicKey,
    root: &Secret<32>,
    rng: Entropy<'_>,
) -> Slot {
    Slot::Recipient {
        root: seal_root(suite, pk, root, rng),
    }
}

pub fn open_recipient_slot(
    suite: Suite,
    identity: &Identity,
    slot: &Slot,
) -> Result<SlotPayload, FormatError> {
    let Slot::Recipient { root } = slot else {
        return Err(FormatError::Malformed);
    };
    Ok(SlotPayload {
        root: open_root(suite, &identity.kem, root)?,
        identity: Identity::from_seed(&identity.seed()),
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
pub fn fingerprint(kem: &KemPublicKey, vk: &VerifyingKey) -> String {
    let hash = Sha256::new()
        .chain_update(LABEL_FINGERPRINT)
        .chain_update(kem.encode())
        .chain_update(vk.encode())
        .finalize();
    let text = BASE32_NOPAD.encode(&hash[..20]);
    let groups: Vec<&str> = (0..8).map(|i| &text[i * 4..i * 4 + 4]).collect();
    groups.join(" ")
}

pub(crate) fn seal_root(
    suite: Suite,
    pk: &KemPublicKey,
    root: &Secret<32>,
    rng: Entropy<'_>,
) -> SealedRoot {
    let mut randomness = Zeroizing::new([0; x_wing::ENCAPSULATION_RANDOMNESS_SIZE]);
    rng(&mut *randomness);
    let (ct, shared) = pk.0.encapsulate_deterministic((&*randomness).into());
    let shared = Zeroizing::new(shared);
    let kem_ct = ct.to_vec();
    let kek = root_kek(&shared[..], &kem_ct, pk);
    SealedRoot {
        wrapped: wrap_key_with(&kek, suite, LABEL_ROOT.as_bytes(), root.expose(), rng),
        kem_ct,
    }
}

fn open_root(
    suite: Suite,
    sk: &KemSecretKey,
    sealed: &SealedRoot,
) -> Result<Secret<32>, FormatError> {
    let ct = sealed.kem_ct[..]
        .try_into()
        .map_err(|_| FormatError::Malformed)?;
    let shared = Zeroizing::new(sk.0.decapsulate(&ct));
    let kek = root_kek(&shared[..], &sealed.kem_ct, &sk.public_key());
    unwrap_secret(&kek, suite, LABEL_ROOT.as_bytes(), &sealed.wrapped)
}

fn root_kek(shared: &[u8], kem_ct: &[u8], pk: &KemPublicKey) -> Secret<32> {
    let context = [Sha256::digest(kem_ct), Sha256::digest(pk.encode())].concat();
    hkdf_sha512(&[], shared, LABEL_ROOT, &context)
}

fn seal_identity(
    suite: Suite,
    kek: &Secret<32>,
    label: &str,
    payload: &SlotPayload,
    rng: Entropy<'_>,
) -> Vec<u8> {
    wrap_key_with(
        kek,
        suite,
        label.as_bytes(),
        payload.identity.seed().expose(),
        rng,
    )
}

fn open_with_kek(
    suite: Suite,
    kek: &Secret<32>,
    label: &str,
    wrapped: &[u8],
    root: &SealedRoot,
) -> Result<SlotPayload, FormatError> {
    let identity = Identity::from_seed(&unwrap_secret(kek, suite, label.as_bytes(), wrapped)?);
    Ok(SlotPayload {
        root: open_root(suite, &identity.kem, root)?,
        identity,
    })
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

    const SUITE: Suite = Suite::XChaCha20Poly1305;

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
        for suite in [Suite::Aes256Gcm, Suite::XChaCha20Poly1305] {
            let p = payload();
            // The same password typed in composed and decomposed form.
            let slot = seal_password_slot(suite, "caf\u{e9}", None, params(), &p).unwrap();
            let opened = open_password_slot(suite, "cafe\u{301}", None, &slot).unwrap();
            assert_same(&opened, &p);
        }
    }

    #[test]
    fn wrong_password_fails() {
        let slot = seal_password_slot(SUITE, "right", None, params(), &payload()).unwrap();
        assert_eq!(
            open_password_slot(SUITE, "wrong", None, &slot).err(),
            Some(FormatError::AuthFailed)
        );
    }

    #[test]
    fn keyfile_required_when_set() {
        let p = payload();
        let slot = seal_password_slot(SUITE, "pw", Some(b"file"), params(), &p).unwrap();
        for keyfile in [None, Some(&b"other"[..])] {
            assert_eq!(
                open_password_slot(SUITE, "pw", keyfile, &slot).err(),
                Some(FormatError::AuthFailed)
            );
        }
        assert_same(
            &open_password_slot(SUITE, "pw", Some(b"file"), &slot).unwrap(),
            &p,
        );
    }

    #[test]
    fn out_of_range_params_rejected() {
        let p = payload();
        let good = seal_password_slot(SUITE, "pw", None, params(), &p).unwrap();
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
                seal_password_slot(SUITE, "pw", None, bad.clone(), &p).err(),
                Some(error)
            );
            let mut slot = good.clone();
            let Slot::Password { params, .. } = &mut slot else {
                unreachable!()
            };
            *params = bad;
            let start = Instant::now();
            assert_eq!(
                open_password_slot(SUITE, "pw", None, &slot).err(),
                Some(error)
            );
            assert!(start.elapsed() < Duration::from_millis(50));
        }
    }

    #[test]
    fn recovery_and_keyfile_roundtrip() {
        let p = payload();
        let key = Secret::random();
        let slot = seal_recovery_slot(SUITE, &key, &p);
        assert_same(&open_recovery_slot(SUITE, &key, &slot).unwrap(), &p);
        assert_eq!(
            open_recovery_slot(SUITE, &Secret::random(), &slot).err(),
            Some(FormatError::AuthFailed)
        );
        let slot = seal_keyfile_slot(SUITE, b"file", &p);
        assert_same(&open_keyfile_slot(SUITE, b"file", &slot).unwrap(), &p);
        assert_eq!(
            open_keyfile_slot(SUITE, b"other", &slot).err(),
            Some(FormatError::AuthFailed)
        );
    }

    #[test]
    fn recipient_roundtrip() {
        let p = payload();
        let slot = seal_recipient_slot(SUITE, &p.identity.kem.public_key(), &p.root);
        assert_same(&open_recipient_slot(SUITE, &p.identity, &slot).unwrap(), &p);
    }

    #[test]
    fn recipient_wrong_key_fails() {
        let p = payload();
        let slot = seal_recipient_slot(SUITE, &p.identity.kem.public_key(), &p.root);
        assert_eq!(
            open_recipient_slot(SUITE, &Identity::generate(), &slot).err(),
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
}
