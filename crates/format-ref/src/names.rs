//! Deterministic name encryption and shortening.

use aes_siv::{KeyInit, siv::Aes256Siv};
use data_encoding::BASE64URL_NOPAD;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

use crate::types::{FormatError, Secret};

/// Default for new storages: longer encrypted names are replaced by a hash.
/// Provisional until cloud client limits are measured.
pub const SHORTEN_THRESHOLD: u16 = 140;

pub fn encrypt_name(
    name_key: &Secret<64>,
    parent_dir_id: &[u8; 16],
    name: &str,
) -> Result<String, FormatError> {
    let name: String = name.nfc().collect();
    validate(&name)?;
    Ok(seal_name(name_key, parent_dir_id, &name))
}

pub fn decrypt_name(
    name_key: &Secret<64>,
    parent_dir_id: &[u8; 16],
    enc: &str,
) -> Result<String, FormatError> {
    let sealed = BASE64URL_NOPAD
        .decode(enc.as_bytes())
        .map_err(|_| FormatError::AuthFailed)?;
    let plain = Aes256Siv::new(name_key.expose().into())
        .decrypt([parent_dir_id], &sealed)
        .map_err(|_| FormatError::AuthFailed)?;
    let name = String::from_utf8(plain).map_err(|_| FormatError::InvalidName)?;
    // Another member may have written a name this implementation would refuse.
    validate(&name)?;
    if !name.nfc().eq(name.chars()) {
        return Err(FormatError::InvalidName);
    }
    Ok(name)
}

/// Returns the replacement for an encrypted name above the threshold, which
/// comes from the configuration of the storage.
pub fn shorten(enc: &str, threshold: u16) -> Option<String> {
    (enc.len() > usize::from(threshold)).then(|| BASE64URL_NOPAD.encode(&Sha256::digest(enc)))
}

fn seal_name(name_key: &Secret<64>, parent_dir_id: &[u8; 16], name: &str) -> String {
    let sealed = Aes256Siv::new(name_key.expose().into())
        .encrypt([parent_dir_id], name.as_bytes())
        .expect("one header is within the AES-SIV limit");
    BASE64URL_NOPAD.encode(&sealed)
}

fn validate(name: &str) -> Result<(), FormatError> {
    if matches!(name, "" | "." | "..") || name.contains(['/', '\0']) {
        return Err(FormatError::InvalidName);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const DIR: [u8; 16] = [3; 16];

    fn key() -> Secret<64> {
        Secret::from_bytes([5; 64])
    }

    fn enc(name: &str) -> String {
        encrypt_name(&key(), &DIR, name).unwrap()
    }

    #[test]
    fn deterministic() {
        assert_eq!(enc("report.txt"), enc("report.txt"));
    }

    #[test]
    fn nfc_equivalence() {
        assert_eq!(enc("e\u{301}.txt"), enc("\u{e9}.txt"));
    }

    #[test]
    fn parent_binds_name() {
        let other = [4; 16];
        assert_ne!(enc("a"), encrypt_name(&key(), &other, "a").unwrap());
        assert_eq!(
            decrypt_name(&key(), &other, &enc("a")),
            Err(FormatError::AuthFailed)
        );
    }

    #[test]
    fn case_sensitive() {
        assert_ne!(enc("A"), enc("a"));
    }

    #[test]
    fn rejects_invalid() {
        for name in ["", ".", "..", "a/b", "a\0b"] {
            assert_eq!(
                encrypt_name(&key(), &DIR, name),
                Err(FormatError::InvalidName),
                "{name:?}"
            );
        }
    }

    #[test]
    fn rejects_malformed_ciphertext() {
        assert_eq!(
            decrypt_name(&key(), &DIR, "not base64!"),
            Err(FormatError::AuthFailed)
        );
        assert_eq!(
            decrypt_name(&key(), &DIR, "AAAA"),
            Err(FormatError::AuthFailed)
        );
    }

    #[test]
    fn decryption_rejects_hostile_names() {
        for name in ["..", "a/b", "e\u{301}"] {
            let sealed = seal_name(&key(), &DIR, name);
            assert_eq!(
                decrypt_name(&key(), &DIR, &sealed),
                Err(FormatError::InvalidName),
                "{name:?}"
            );
        }
    }

    #[test]
    fn shorten_threshold() {
        assert_eq!(shorten(&"x".repeat(140), 140), None);
        assert!(shorten(&"x".repeat(140), 139).is_some());
        assert_eq!(shorten(&"x".repeat(141), 140).unwrap().len(), 43);
    }

    proptest! {
        #[test]
        fn roundtrip_is_nfc(name in "[^/\0]{1,60}") {
            prop_assume!(name != "." && name != "..");
            let nfc: String = name.nfc().collect();
            prop_assert_eq!(decrypt_name(&key(), &DIR, &enc(&name)), Ok(nfc));
        }
    }
}
