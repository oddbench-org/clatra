//! Deterministic name encryption and shortening.

use aes_siv::{KeyInit, siv::Aes256Siv};
use data_encoding::BASE64URL_NOPAD;
use sha2::{Digest, Sha256};
use unicode_normalization::{UnicodeNormalization, char::is_public_assigned};

use crate::types::{FormatError, Secret};

/// Encrypted names of more characters are replaced by a hash.
pub const SHORTEN_THRESHOLD: u16 = 140;

/// Longest name in bytes of UTF-8, after normalization.
pub const MAX_NAME_LEN: usize = 1024;

pub fn encrypt_name(
    name_key: &Secret<64>,
    parent_dir_id: &[u8; 16],
    name: &str,
) -> Result<String, FormatError> {
    let name: String = name.nfc().collect();
    validate(&name)?;
    // Another version of Unicode could normalize such a name differently.
    if !name.chars().all(is_known) {
        return Err(FormatError::InvalidName);
    }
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
    // Code points that are unknown here combine with nothing, so what a newer
    // program has normalized passes too.
    if !name.nfc().eq(name.chars()) {
        return Err(FormatError::InvalidName);
    }
    Ok(name)
}

/// Returns the replacement for an encrypted name above the threshold. The
/// configuration still names a threshold, until the switch, which is not used.
pub fn shorten(enc: &str) -> Option<String> {
    (enc.len() > usize::from(SHORTEN_THRESHOLD))
        .then(|| BASE64URL_NOPAD.encode(&Sha256::digest(enc)))
}

pub(crate) fn seal_name(name_key: &Secret<64>, parent_dir_id: &[u8; 16], name: &str) -> String {
    let sealed = Aes256Siv::new(name_key.expose().into())
        .encrypt([parent_dir_id], name.as_bytes())
        .expect("one header is within the AES-SIV limit");
    BASE64URL_NOPAD.encode(&sealed)
}

fn validate(name: &str) -> Result<(), FormatError> {
    if matches!(name, "" | "." | "..") || name.contains(['/', '\0']) || name.len() > MAX_NAME_LEN {
        return Err(FormatError::InvalidName);
    }
    Ok(())
}

/// Whether the tables of Unicode here have `c` as assigned or for private use.
fn is_known(c: char) -> bool {
    let private = matches!(
        c,
        '\u{e000}'..='\u{f8ff}' | '\u{f0000}'..='\u{ffffd}' | '\u{100000}'..='\u{10fffd}'
    );
    private || is_public_assigned(c)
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
        assert_eq!(shorten(&"x".repeat(140)), None);
        assert_eq!(shorten(&"x".repeat(141)).unwrap().len(), 43);
    }

    #[test]
    fn length_counts_after_normalization() {
        let refused = Err(FormatError::InvalidName);
        assert!(encrypt_name(&key(), &DIR, &"n".repeat(1024)).is_ok());
        assert_eq!(encrypt_name(&key(), &DIR, &"n".repeat(1025)), refused);
        // Three bytes become two.
        assert!(encrypt_name(&key(), &DIR, &"e\u{301}".repeat(512)).is_ok());
        // Three bytes become six.
        assert_eq!(encrypt_name(&key(), &DIR, &"\u{958}".repeat(171)), refused);
        let sealed = seal_name(&key(), &DIR, &"n".repeat(1025));
        let refused = Err(FormatError::InvalidName);
        assert_eq!(decrypt_name(&key(), &DIR, &sealed), refused);
    }

    /// U+FFFF is never going to be assigned, U+0378 is not yet.
    #[test]
    fn unknown_code_points_are_read_but_not_written() {
        for name in ["a\u{ffff}", "\u{378}", "\u{e9}\u{ffff}"] {
            assert_eq!(
                encrypt_name(&key(), &DIR, name),
                Err(FormatError::InvalidName),
                "{name:?}"
            );
            let sealed = seal_name(&key(), &DIR, name);
            assert_eq!(decrypt_name(&key(), &DIR, &sealed), Ok(name.into()));
        }
        // The other rules hold for them too.
        for name in ["\u{ffff}/", "e\u{301}\u{ffff}"] {
            let sealed = seal_name(&key(), &DIR, name);
            assert_eq!(
                decrypt_name(&key(), &DIR, &sealed),
                Err(FormatError::InvalidName),
                "{name:?}"
            );
        }
        for private in ["\u{e000}", "\u{f8ff}", "\u{f0000}", "\u{10fffd}"] {
            assert_eq!(
                decrypt_name(&key(), &DIR, &enc(private)),
                Ok(private.into())
            );
        }
    }

    proptest! {
        #[test]
        fn roundtrip_is_nfc(name in "[^/\0]{1,60}") {
            let name: String = name.chars().filter(|c| is_known(*c)).collect();
            prop_assume!(!matches!(&*name, "" | "." | ".."));
            let nfc: String = name.nfc().collect();
            prop_assert_eq!(decrypt_name(&key(), &DIR, &enc(&name)), Ok(nfc));
        }
    }
}
