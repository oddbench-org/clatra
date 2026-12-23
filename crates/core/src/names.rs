//! Deterministic name encryption and shortening.

use aes_siv::{KeyInit, siv::Aes256Siv};
use data_encoding::BASE64URL_NOPAD;
use sha2::{Digest, Sha256};
use unicode_normalization::{UnicodeNormalization, char::is_public_assigned};

use crate::types::{FormatError, Secret};

/// Longer encrypted names are replaced by a hash on the disk.
pub const SHORTEN_THRESHOLD: usize = 140;

/// Longest name in bytes, after normalization.
pub const MAX_NAME_LEN: usize = 1024;

/// For a name that is to be made. Refuses one with a character that this
/// program does not know: another one with newer tables could normalize it
/// differently, and the file would have two names.
pub fn encrypt_name(
    name_key: &Secret<64>,
    parent_dir_id: &[u8; 16],
    name: &str,
) -> Result<String, FormatError> {
    if !name.chars().all(is_known) {
        return Err(FormatError::InvalidName);
    }
    let name: String = name.nfc().collect();
    validate(&name)?;
    Ok(seal_name(name_key, parent_dir_id, &name))
}

/// For a name that is looked for: the encrypted names it can have, the
/// likelier one first. A newer program may have made one with a character that
/// this one does not know, so it is taken as it is before it is normalized.
///
/// An entry that was found keeps the encrypted name it has, see
/// [`crate::entry::EntryFile::full_name`]: these can be another.
pub fn encrypt_name_to_find(
    name_key: &Secret<64>,
    parent_dir_id: &[u8; 16],
    name: &str,
) -> Result<Vec<String>, FormatError> {
    let normal: String = name.nfc().collect();
    let is_other = normal != name && !name.chars().all(is_known);
    let names = is_other.then_some(name).into_iter().chain([&normal[..]]);
    let good = names.filter(|name| validate(name).is_ok());
    let found: Vec<_> = good
        .map(|name| seal_name(name_key, parent_dir_id, name))
        .collect();
    match found.is_empty() {
        true => Err(FormatError::InvalidName),
        false => Ok(found),
    }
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
    // What a character is that these tables do not know, only a newer program
    // can tell. The normal form of all others is the same for every program.
    if name.chars().all(is_known) && !name.nfc().eq(name.chars()) {
        return Err(FormatError::InvalidName);
    }
    Ok(name)
}

/// Returns the replacement for an encrypted name above the threshold.
pub fn shorten(enc: &str) -> Option<String> {
    (enc.len() > SHORTEN_THRESHOLD).then(|| BASE64URL_NOPAD.encode(&Sha256::digest(enc)))
}

fn seal_name(name_key: &Secret<64>, parent_dir_id: &[u8; 16], name: &str) -> String {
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

/// Whether the character is assigned or for private use.
fn is_known(c: char) -> bool {
    let is_private = matches!(
        c,
        '\u{e000}'..='\u{f8ff}' | '\u{f0000}'..='\u{ffffd}' | '\u{100000}'..='\u{10fffd}'
    );
    is_private || is_public_assigned(c)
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
    fn long_names_are_shortened() {
        assert_eq!(shorten(&"x".repeat(140)), None);
        assert_eq!(shorten(&"x".repeat(141)).unwrap().len(), 43);
    }

    #[test]
    fn length_counts_after_normalization() {
        // Two bytes composed, three decomposed.
        for (name, is_good) in [
            ("n".repeat(1024), true),
            ("n".repeat(1025), false),
            ("e\u{301}".repeat(512), true),
            ("e\u{301}".repeat(512) + "n", false),
        ] {
            assert_eq!(encrypt_name(&key(), &DIR, &name).is_ok(), is_good);
            let nfc: String = name.nfc().collect();
            let opened = decrypt_name(&key(), &DIR, &seal_name(&key(), &DIR, &nfc));
            let expected = if is_good {
                Ok(nfc)
            } else {
                Err(FormatError::InvalidName)
            };
            assert_eq!(opened, expected);
        }
    }

    /// U+0378 and U+FFFE are not assigned, the second for good.
    #[test]
    fn name_with_an_unknown_character_is_read_but_not_made() {
        for unknown in ['\u{378}', '\u{fffe}'] {
            // Also where the rest is not in the normal form.
            for name in [format!("a{unknown}"), format!("e\u{301}{unknown}")] {
                let made = encrypt_name(&key(), &DIR, &name);
                assert_eq!(made, Err(FormatError::InvalidName), "{name:?}");
                let sealed = seal_name(&key(), &DIR, &name);
                assert_eq!(decrypt_name(&key(), &DIR, &sealed), Ok(name));
            }
            // The other rules hold for it all the same.
            for name in [
                format!("a/{unknown}"),
                format!("{}{unknown}", "n".repeat(1024)),
            ] {
                let sealed = seal_name(&key(), &DIR, &name);
                let opened = decrypt_name(&key(), &DIR, &sealed);
                assert_eq!(opened, Err(FormatError::InvalidName), "{name:?}");
            }
        }
        for private in ['\u{e000}', '\u{f8ff}', '\u{f0000}', '\u{10fffd}'] {
            assert_eq!(
                decrypt_name(&key(), &DIR, &enc(&private.to_string())),
                Ok(private.into())
            );
        }
    }

    #[test]
    fn name_with_an_unknown_character_is_looked_for_as_it_is_first() {
        let looked_for = |name: &str| encrypt_name_to_find(&key(), &DIR, name);
        let sealed =
            |names: &[&str]| Ok(names.iter().map(|n| seal_name(&key(), &DIR, n)).collect());
        let (composed, decomposed) = ("\u{e9}\u{ffff}", "e\u{301}\u{ffff}");
        assert_eq!(looked_for(composed), sealed(&[composed]));
        assert_eq!(looked_for(decomposed), sealed(&[decomposed, composed]));
        // All of it is known, so no program makes it in another form.
        assert_eq!(looked_for("e\u{301}"), sealed(&["\u{e9}"]));
        // U+0958 is longer in the normal form, and only one is short enough.
        let long = "\u{958}".repeat(340) + "\u{ffff}";
        assert_eq!(looked_for(&long), sealed(&[&long]));
        for name in ["", "..", "a/\u{ffff}"] {
            assert_eq!(looked_for(name), Err(FormatError::InvalidName));
        }
    }

    proptest! {
        #[test]
        fn roundtrip_is_nfc(name in "[^/\0]{1,60}") {
            let name: String = name.chars().filter(|c| is_known(*c)).collect();
            prop_assume!(!matches!(&name[..], "" | "." | ".."));
            let nfc: String = name.nfc().collect();
            prop_assert_eq!(decrypt_name(&key(), &DIR, &enc(&name)), Ok(nfc));
        }
    }
}
