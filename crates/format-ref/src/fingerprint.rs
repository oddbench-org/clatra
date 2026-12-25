//! The fingerprint of a member as groups, as words and as a link.
//!
//! Written from the specification, bit by bit, to check the faster code of
//! the core against.

use data_encoding::BASE32_NOPAD;
use sha2::{Digest, Sha256};

use crate::{header::VerifyingKey, identity::KemPublicKey, types::FormatError};

pub(crate) const LABEL_FINGERPRINT: &str = "clatra/v1/fingerprint";
pub(crate) const LABEL_WORDS: &str = "clatra/v1/fingerprint-words";

pub const FINGERPRINT_LEN: usize = 20;

/// The English word list of BIP-39, see `words/LICENSE`.
const LIST: &str = include_str!("words/english.txt");

fn list() -> Vec<&'static str> {
    LIST.lines().collect()
}

pub fn fingerprint_bytes(kem: &KemPublicKey, vk: &VerifyingKey) -> [u8; FINGERPRINT_LEN] {
    let mut input = LABEL_FINGERPRINT.as_bytes().to_vec();
    input.extend(kem.encode());
    input.extend(vk.encode());
    let mut out = [0; FINGERPRINT_LEN];
    out.copy_from_slice(&Sha256::digest(input)[..FINGERPRINT_LEN]);
    out
}

pub fn fingerprint_groups(fingerprint: &[u8; FINGERPRINT_LEN]) -> String {
    let text = BASE32_NOPAD.encode(fingerprint);
    let groups: Vec<&str> = (0..8).map(|i| &text[i * 4..i * 4 + 4]).collect();
    groups.join(" ")
}

pub fn fingerprint_link(fingerprint: &[u8; FINGERPRINT_LEN]) -> String {
    format!("clatra:fp1:{}", BASE32_NOPAD.encode(fingerprint))
}

/// The 160 bits of the fingerprint, then the first 5 bits of the hash.
fn bits(fingerprint: &[u8; FINGERPRINT_LEN]) -> Vec<bool> {
    let mut input = LABEL_WORDS.as_bytes().to_vec();
    input.extend(fingerprint);
    let hash = Sha256::digest(input);
    let of = |byte: &u8| (0..8).rev().map(|i| byte >> i & 1 == 1).collect::<Vec<_>>();
    let mut bits: Vec<bool> = fingerprint.iter().flat_map(of).collect();
    bits.extend(&of(&hash[0])[..5]);
    bits
}

pub fn fingerprint_words(fingerprint: &[u8; FINGERPRINT_LEN]) -> String {
    let list = list();
    let number = |bits: &[bool]| bits.iter().fold(0, |n, bit| n * 2 + usize::from(*bit));
    let words: Vec<&str> = bits(fingerprint)
        .chunks(11)
        .map(|chunk| list[number(chunk)])
        .collect();
    words.join(" ")
}

pub fn parse_fingerprint(text: &str) -> Result<[u8; FINGERPRINT_LEN], FormatError> {
    let text = text.to_ascii_lowercase();
    let list = list();
    let parts: Vec<&str> = text.split_whitespace().collect();
    if parts.len() == 15 && parts.iter().all(|part| list.contains(part)) {
        let mut read = Vec::new();
        for part in parts {
            let index = list.iter().position(|word| *word == part).expect("checked");
            read.extend((0..11).rev().map(|i| index >> i & 1 == 1));
        }
        let mut fingerprint = [0; FINGERPRINT_LEN];
        for (byte, chunk) in fingerprint.iter_mut().zip(read.chunks(8)) {
            *byte = chunk.iter().fold(0, |n, bit| n * 2 + u8::from(*bit));
        }
        return match bits(&fingerprint) == read {
            true => Ok(fingerprint),
            false => Err(FormatError::Malformed),
        };
    }
    let joined = parts.concat();
    let characters = joined.strip_prefix("clatra:fp1:").unwrap_or(&joined);
    let decoded = BASE32_NOPAD.decode(characters.to_ascii_uppercase().as_bytes());
    match decoded.map(<[u8; FINGERPRINT_LEN]>::try_from) {
        Ok(Ok(fingerprint)) => Ok(fingerprint),
        _ => Err(FormatError::Malformed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forms_are_read_back() {
        assert_eq!(list().len(), 2048);
        for fingerprint in [[0; 20], [0xff; 20], [0x5a; 20]] {
            let forms = [
                fingerprint_words(&fingerprint),
                fingerprint_link(&fingerprint).to_uppercase(),
                fingerprint_groups(&fingerprint).to_lowercase(),
            ];
            for form in forms {
                assert_eq!(parse_fingerprint(&form), Ok(fingerprint), "{form}");
            }
        }
        let words = fingerprint_words(&[0x5a; 20]);
        let changed = words.replacen(' ', " zoo ", 1);
        let changed = changed.rsplit_once(' ').expect("fifteen words").0;
        assert_eq!(parse_fingerprint(changed), Err(FormatError::Malformed));
        // Only the case of ASCII letters is ignored.
        let groups = "SKSK ".repeat(8);
        assert!(parse_fingerprint(&groups.to_lowercase()).is_ok());
        for (letter, other) in [("s", "\u{17f}"), ("k", "\u{212a}")] {
            let text = groups.to_lowercase().replace(letter, other);
            assert_ne!(text, groups.to_lowercase());
            assert_eq!(parse_fingerprint(&text), Err(FormatError::Malformed));
        }
    }
}
