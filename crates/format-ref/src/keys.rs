//! Key hierarchy: epoch root key → purpose keys → wrapped keys.

use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::{
    aead,
    types::{FormatError, Secret},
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
}
