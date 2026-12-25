//! Key hierarchy: root key → purpose keys → wrapped keys.

use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::{
    aead,
    types::{FormatError, Secret},
};

pub(crate) const LABEL_FILE_WRAP: &str = "clatra/v1/file-wrap";
pub(crate) const LABEL_OLDER_ROOTS: &str = "clatra/v1/older-roots";
pub(crate) const LABEL_ENTRY_NAME: &str = "clatra/v1/entry-name";
pub(crate) const LABEL_ROOT_CHECK: &str = "clatra/v1/root-check";
// Of the earlier form.
const LABEL_CONFIG_MAC: &str = "clatra/v1/config-mac";
const LABEL_EPOCH_CHAIN: &str = "clatra/v1/epoch-chain";

/// Everything that is derived from one root. The context is empty: neither an
/// epoch nor a change goes into it.
pub struct RootKeys {
    /// Wraps the keys of files.
    pub file_wrap: Secret<32>,
    /// Wraps the older roots that a change passes on.
    pub older_roots: Secret<32>,
    /// Encrypts names. The configuration of the earlier form has a name key of
    /// its own, see [`crate::config::Config::name_key`].
    pub name_key: Secret<64>,
    /// Public. Shows that a root is the right one.
    pub check: [u8; 32],
}

impl RootKeys {
    pub fn of(root: &Secret<32>, vault_id: &[u8; 16]) -> RootKeys {
        let root = root.expose();
        RootKeys {
            file_wrap: hkdf_sha512(vault_id, root, LABEL_FILE_WRAP, &[]),
            older_roots: hkdf_sha512(vault_id, root, LABEL_OLDER_ROOTS, &[]),
            name_key: hkdf_sha512(vault_id, root, LABEL_ENTRY_NAME, &[]),
            check: *hkdf_sha512(vault_id, root, LABEL_ROOT_CHECK, &[]).expose(),
        }
    }
}

/// What the configuration with epochs, the earlier form, needs besides.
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

/// HKDF-SHA-512 with `info = label || context`: `KDF` with a result of 32
/// bytes, `KDF64` with one of 64.
pub(crate) fn hkdf_sha512<const N: usize>(
    salt: &[u8],
    ikm: &[u8],
    label: &str,
    context: &[u8],
) -> Secret<N> {
    const { assert!(N == 32 || N == 64) };
    let mut okm = Zeroizing::new([0; N]);
    Hkdf::<Sha512>::new(Some(salt), ikm)
        .expand_multi_info(&[label.as_bytes(), context], &mut *okm)
        .expect("a valid HKDF-SHA-512 output length");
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
    use crate::slots::{LABEL_KEYFILE, LABEL_PASSWORD, LABEL_RECOVERY, LABEL_ROOT};

    const VAULT: [u8; 16] = [7; 16];

    fn root() -> Secret<32> {
        Secret::from_bytes([1; 32])
    }

    #[test]
    fn keys_of_a_root_are_distinct() {
        let k = RootKeys::of(&root(), &VAULT);
        let short = [k.file_wrap.expose(), k.older_roots.expose(), &k.check];
        for (i, a) in short.iter().enumerate() {
            assert!(short[..i].iter().all(|b| a != b));
            assert_ne!(a[..], k.name_key.expose()[..32]);
        }
    }

    #[test]
    fn root_and_storage_change_every_key() {
        let all = |root: [u8; 32], vault_id| {
            let k = RootKeys::of(&Secret::from_bytes(root), vault_id);
            [
                k.file_wrap.expose().to_vec(),
                k.older_roots.expose().to_vec(),
                k.name_key.expose().to_vec(),
                k.check.to_vec(),
            ]
        };
        let keys = all([1; 32], &VAULT);
        for other in [all([2; 32], &VAULT), all([1; 32], &[8; 16])] {
            assert!(keys.iter().zip(&other).all(|(a, b)| a != b));
        }
    }

    /// Otherwise two labels with their contexts could give the same `info`.
    #[test]
    fn no_label_begins_another() {
        let labels = [
            LABEL_FILE_WRAP,
            LABEL_OLDER_ROOTS,
            LABEL_ENTRY_NAME,
            LABEL_ROOT_CHECK,
            LABEL_CONFIG_MAC,
            LABEL_EPOCH_CHAIN,
            LABEL_ROOT,
            LABEL_PASSWORD,
            LABEL_RECOVERY,
            LABEL_KEYFILE,
        ];
        for (i, a) in labels.iter().enumerate() {
            for (j, b) in labels.iter().enumerate() {
                assert!(i == j || !a.starts_with(b), "{a} {b}");
            }
        }
    }

    #[test]
    fn epoch_and_storage_change_keys_of_epochs() {
        let a = derive_epoch_keys(&root(), &VAULT, 0);
        assert_ne!(a.config_mac.expose(), a.epoch_chain.expose());
        for b in [
            derive_epoch_keys(&root(), &VAULT, 1),
            derive_epoch_keys(&root(), &[8; 16], 0),
        ] {
            assert_ne!(a.config_mac.expose(), b.config_mac.expose());
            assert_ne!(a.epoch_chain.expose(), b.epoch_chain.expose());
        }
    }
}
