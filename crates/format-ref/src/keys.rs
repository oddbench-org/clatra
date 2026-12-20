//! Key hierarchy: epoch root key → purpose keys → wrapped keys.

use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::{
    aead,
    types::{Entropy, FormatError, Secret, Suite, fill_random},
};

const LABEL_FILE_WRAP: &str = "clatra/v1/file-wrap";
const LABEL_CONFIG_MAC: &str = "clatra/v1/config-mac";
const LABEL_EPOCH_CHAIN: &str = "clatra/v1/epoch-chain";

pub struct EpochKeys {
    /// Wraps per-file keys.
    pub file_wrap: Secret<32>,
    /// Authenticates the configuration.
    pub config_mac: Secret<32>,
    /// Wraps the previous epoch root and the name key.
    pub epoch_chain: Secret<32>,
}

pub fn derive_epoch_keys(root: &Secret<32>, vault_id: &[u8; 16], epoch: u32) -> EpochKeys {
    let derive = |label: &str| hkdf_sha512(vault_id, root.expose(), label, &epoch.to_be_bytes());
    EpochKeys {
        file_wrap: derive(LABEL_FILE_WRAP),
        config_mac: derive(LABEL_CONFIG_MAC),
        epoch_chain: derive(LABEL_EPOCH_CHAIN),
    }
}

/// HKDF-SHA-512 with `info = label || context`.
pub(crate) fn hkdf_sha512(salt: &[u8], ikm: &[u8], label: &str, context: &[u8]) -> Secret<32> {
    let mut okm = Zeroizing::new([0; 32]);
    Hkdf::<Sha512>::new(Some(salt), ikm)
        .expand_multi_info(&[label.as_bytes(), context], &mut *okm)
        .expect("32 bytes is a valid HKDF-SHA-512 output length");
    Secret::from_bytes(*okm)
}

/// Returns `nonce || ciphertext || tag`.
pub fn wrap_key(kek: &Secret<32>, suite: Suite, aad: &[u8], key: &[u8]) -> Vec<u8> {
    wrap_key_with(kek, suite, aad, key, &mut fill_random)
}

pub(crate) fn wrap_key_with(
    kek: &Secret<32>,
    suite: Suite,
    aad: &[u8],
    key: &[u8],
    rng: Entropy<'_>,
) -> Vec<u8> {
    aead::seal(suite, kek, aad, key, rng)
}

/// Unwraps a key of known length into a container that wipes itself.
pub(crate) fn unwrap_secret<const N: usize>(
    kek: &Secret<32>,
    suite: Suite,
    aad: &[u8],
    wrapped: &[u8],
) -> Result<Secret<N>, FormatError> {
    let plain = Zeroizing::new(unwrap_key(kek, suite, aad, wrapped)?);
    let bytes =
        Zeroizing::new(<[u8; N]>::try_from(&plain[..]).map_err(|_| FormatError::Malformed)?);
    Ok(Secret::from_bytes(*bytes))
}

/// The caller owns the returned key bytes and must wipe them.
pub fn unwrap_key(
    kek: &Secret<32>,
    suite: Suite,
    aad: &[u8],
    wrapped: &[u8],
) -> Result<Vec<u8>, FormatError> {
    aead::open(suite, kek, aad, wrapped)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VAULT: [u8; 16] = [7; 16];

    fn root() -> Secret<32> {
        Secret::from_bytes([1; 32])
    }

    #[test]
    fn epoch_keys_are_distinct() {
        let k = derive_epoch_keys(&root(), &VAULT, 0);
        assert_ne!(k.file_wrap.expose(), k.config_mac.expose());
        assert_ne!(k.file_wrap.expose(), k.epoch_chain.expose());
        assert_ne!(k.config_mac.expose(), k.epoch_chain.expose());
    }

    #[test]
    fn epoch_changes_keys() {
        let a = derive_epoch_keys(&root(), &VAULT, 0);
        let b = derive_epoch_keys(&root(), &VAULT, 1);
        assert_ne!(a.file_wrap.expose(), b.file_wrap.expose());
    }

    #[test]
    fn vault_id_changes_keys() {
        let a = derive_epoch_keys(&root(), &VAULT, 0);
        let b = derive_epoch_keys(&root(), &[8; 16], 0);
        assert_ne!(a.file_wrap.expose(), b.file_wrap.expose());
    }

    #[test]
    fn wrap_roundtrip() {
        for suite in [Suite::Aes256Gcm, Suite::XChaCha20Poly1305] {
            let wrapped = wrap_key(&root(), suite, b"aad", &[9; 32]);
            assert_eq!(wrapped.len(), suite.nonce_len() + 32 + 16);
            assert_eq!(
                unwrap_key(&root(), suite, b"aad", &wrapped),
                Ok(vec![9; 32])
            );
        }
    }

    #[test]
    fn unwrap_rejects_wrong_aad() {
        for suite in [Suite::Aes256Gcm, Suite::XChaCha20Poly1305] {
            let wrapped = wrap_key(&root(), suite, b"aad", &[9; 32]);
            assert_eq!(
                unwrap_key(&root(), suite, b"other", &wrapped),
                Err(FormatError::AuthFailed)
            );
        }
    }

    #[test]
    fn unwrap_rejects_short_input() {
        for suite in [Suite::Aes256Gcm, Suite::XChaCha20Poly1305] {
            let short = vec![0; suite.nonce_len() + 15];
            assert_eq!(
                unwrap_key(&root(), suite, b"", &short),
                Err(FormatError::Truncated)
            );
        }
    }
}
