//! Keys derived from a root, and keys wrapped under others. What entries need
//! of a root is in [`crate::access::RootKeys`].

use hkdf::{Hkdf, hmac::digest::CtOutput};
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

use crate::{
    aead,
    types::{FormatError, Secret},
};

const LABEL_NAME_KEY: &str = "clatra/v1/entry-name";
const LABEL_ROOT_CHECK: &str = "clatra/v1/root-check";
/// Also what the older roots are bound to, see [`crate::people`].
pub(crate) const LABEL_OLDER_ROOTS: &str = "clatra/v1/older-roots";
const LABEL_CONFIG_MAC: &str = "clatra/v1/config-mac";
const LABEL_EPOCH_CHAIN: &str = "clatra/v1/epoch-chain";

/// Encrypts the names of entries. Until the switch a storage has a name key of
/// its own instead, see [`crate::config::Config::name_key`].
pub fn name_key_of(root: &Secret<32>, storage_id: &[u8; 16]) -> Secret<64> {
    hkdf_sha512(storage_id, root.expose(), LABEL_NAME_KEY, &[])
}

/// Public: shows whoever has a root that it is the right one.
pub fn check_of(root: &Secret<32>, storage_id: &[u8; 16]) -> [u8; 32] {
    *hkdf_sha512(storage_id, root.expose(), LABEL_ROOT_CHECK, &[]).expose()
}

/// Whether `check` belongs to this root.
pub(crate) fn fits(root: &Secret<32>, storage_id: &[u8; 16], check: &[u8; 32]) -> bool {
    let own = CtOutput::<Sha256>::new(check_of(root, storage_id).into());
    own == CtOutput::new((*check).into())
}

/// Encrypts the older roots that a change passes on.
pub(crate) fn older_roots_key(root: &Secret<32>, storage_id: &[u8; 16]) -> Secret<32> {
    hkdf_sha512(storage_id, root.expose(), LABEL_OLDER_ROOTS, &[])
}

/// Until the switch: what only the present configuration derives from a root.
pub struct EpochKeys {
    /// Authenticates the configuration.
    pub config_mac: Secret<32>,
    /// Wraps the previous epoch root and the name key.
    pub epoch_chain: Secret<32>,
}

pub fn derive_epoch_keys(root: &Secret<32>, vault_id: &[u8; 16], epoch: u32) -> EpochKeys {
    let derive = |label: &str| hkdf_sha512(vault_id, root.expose(), label, &epoch.to_be_bytes());
    EpochKeys {
        config_mac: derive(LABEL_CONFIG_MAC),
        epoch_chain: derive(LABEL_EPOCH_CHAIN),
    }
}

/// HKDF-SHA-512 with `info = label || context`, for a key of 32 or 64 bytes.
pub(crate) fn hkdf_sha512<const N: usize>(
    salt: &[u8],
    ikm: &[u8],
    label: &str,
    context: &[u8],
) -> Secret<N> {
    let mut okm = Zeroizing::new([0; N]);
    Hkdf::<Sha512>::new(Some(salt), ikm)
        .expand_multi_info(&[label.as_bytes(), context], &mut *okm)
        .expect("a key is a valid HKDF-SHA-512 output length");
    Secret::from_bytes(*okm)
}

/// Unwraps a key of known length into a container that wipes itself.
pub(crate) fn unwrap_secret<const N: usize>(
    kek: &Secret<32>,
    aad: &[u8],
    wrapped: &[u8],
) -> Result<Secret<N>, FormatError> {
    let plain = Zeroizing::new(aead::open(kek, aad, wrapped)?);
    let bytes =
        Zeroizing::new(<[u8; N]>::try_from(&plain[..]).map_err(|_| FormatError::Malformed)?);
    Ok(Secret::from_bytes(*bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::RootKeys;

    const STORAGE: [u8; 16] = [7; 16];

    fn root() -> Secret<32> {
        Secret::from_bytes([1; 32])
    }

    /// The first 32 bytes of everything that is derived from a root.
    fn all(root: &Secret<32>, storage_id: &[u8; 16], epoch: u32) -> [[u8; 32]; 5] {
        let old = derive_epoch_keys(root, storage_id, epoch);
        let names = name_key_of(root, storage_id);
        [
            *RootKeys::of(root, storage_id, [0; 32]).file_wrap.expose(),
            names.expose()[..32].try_into().unwrap(),
            check_of(root, storage_id),
            *old.config_mac.expose(),
            *old.epoch_chain.expose(),
        ]
    }

    #[test]
    fn keys_of_a_root_are_distinct() {
        let keys = all(&root(), &STORAGE, 0);
        for (i, key) in keys.iter().enumerate() {
            assert!(!keys[..i].contains(key), "{i}");
        }
        let names = name_key_of(&root(), &STORAGE);
        assert_ne!(names.expose()[..32], names.expose()[32..]);
    }

    #[test]
    fn root_and_storage_change_every_key() {
        let keys = all(&root(), &STORAGE, 0);
        let other_root = all(&Secret::from_bytes([2; 32]), &STORAGE, 0);
        let other_storage = all(&root(), &[8; 16], 0);
        for i in 0..keys.len() {
            assert_ne!(keys[i], other_root[i], "{i}");
            assert_ne!(keys[i], other_storage[i], "{i}");
        }
    }

    #[test]
    fn root_fits_only_with_every_byte_of_its_check() {
        let check = check_of(&root(), &STORAGE);
        assert!(fits(&root(), &STORAGE, &check));
        for at in 0..32 {
            let mut other = check;
            other[at] ^= 1;
            assert!(!fits(&root(), &STORAGE, &other), "{at}");
        }
    }

    /// Calculated from RFC 5869 with another program.
    #[test]
    fn keys_of_a_root_are_those_of_the_format() {
        let hex = |bytes: &[u8]| data_encoding::HEXLOWER.encode(bytes);
        let keys = RootKeys::of(&root(), &STORAGE, [9; 32]);
        assert_eq!(
            hex(keys.file_wrap.expose()),
            "e54d8493dea1a434dfd1b6c6607f7fa024c654a1fe392e3c0154df4d8e8d217d"
        );
        assert_eq!(
            hex(name_key_of(&root(), &STORAGE).expose()),
            "6a55f06ffefcbe37ffce0bebcf2518a1e0e080cf524314662825a4107f56adc0\
             5a03f536150bf7c129186fa223c9465f5b4d2693a9362cd12af295641f9c81f2"
        );
        assert_eq!(
            hex(&check_of(&root(), &STORAGE)),
            "6a4c97c120362281c4ee4b0a18ddb4b2266dea4064a27bb0001a88dcedb216fc"
        );
    }

    #[test]
    fn epoch_changes_the_keys_of_the_configuration_only() {
        let (a, b) = (all(&root(), &STORAGE, 0), all(&root(), &STORAGE, 1));
        assert_eq!(a[..3], b[..3]);
        assert_ne!(a[3], b[3]);
        assert_ne!(a[4], b[4]);
    }
}
