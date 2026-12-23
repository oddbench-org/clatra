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
use zeroize::Zeroizing;

use crate::{
    aead::{seal, sealed_len},
    identity::{KEM_CT_LEN, open_root, seal_root},
    keys::{hkdf_sha512, unwrap_secret},
    types::{FormatError, Secret},
};

pub use crate::identity::{
    Argon2Params, Identity, KemPublicKey, KemSecretKey, SealedRoot, fingerprint, kem_generate,
    member_id,
};

const LABEL_PASSWORD: &str = "clatra/v1/slot-password";
const LABEL_RECOVERY: &str = "clatra/v1/slot-recovery";
const LABEL_KEYFILE: &str = "clatra/v1/slot-keyfile";

/// What opening a slot yields.
pub struct SlotPayload {
    pub root: Secret<32>,
    pub identity: Identity,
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
            && root.kem_ct.len() == KEM_CT_LEN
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
        root: open_root(&identity.kem, &root.kem_ct, &root.wrapped)?,
        identity,
    })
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
}
