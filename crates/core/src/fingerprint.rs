//! The fingerprint of a member in the forms people compare it in: groups of
//! characters, words to read aloud, and a link to send.

use data_encoding::BASE32_NOPAD;
use sha2::{Digest, Sha256};

use crate::{header::VerifyingKey, identity::KemPublicKey, types::FormatError};

const LABEL_FINGERPRINT: &str = "clatra/v1/fingerprint";
const LABEL_WORDS: &str = "clatra/v1/fingerprint-words";
const LINK: &str = "clatra:fp1:";

pub const FINGERPRINT_LEN: usize = 20;
/// Eleven bits each: the fingerprint and five bits that catch a wrong word.
const WORDS: usize = 15;

/// The notice that has to go with every copy of the word list, also with a
/// program built from this crate.
pub const WORD_LIST_NOTICE: &str = include_str!("words/LICENSE");

/// The English word list of BIP-39, see `words/LICENSE`. It is sorted, and
/// no word begins another's first four letters.
const LIST: &str = include_str!("words/english.txt");

fn word(index: usize) -> &'static str {
    LIST.lines().nth(index).expect("the list has 2048 words")
}

pub fn fingerprint_bytes(kem: &KemPublicKey, vk: &VerifyingKey) -> [u8; FINGERPRINT_LEN] {
    let hash = Sha256::new()
        .chain_update(LABEL_FINGERPRINT)
        .chain_update(kem.encode())
        .chain_update(vk.encode())
        .finalize();
    hash[..FINGERPRINT_LEN].try_into().expect("a part of 32")
}

/// Eight groups of four base32 characters.
pub fn fingerprint_groups(fingerprint: &[u8; FINGERPRINT_LEN]) -> String {
    let text = BASE32_NOPAD.encode(fingerprint);
    let groups: Vec<&str> = (0..8).map(|i| &text[i * 4..i * 4 + 4]).collect();
    groups.join(" ")
}

/// To send through a messenger, so that the application compares instead of
/// a person.
pub fn fingerprint_link(fingerprint: &[u8; FINGERPRINT_LEN]) -> String {
    format!("{LINK}{}", BASE32_NOPAD.encode(fingerprint))
}

/// The first five bits of a hash of the fingerprint. Without them a word
/// misheard as another word of the list would be another fingerprint, and
/// the listener would only learn that the two differ.
fn check_bits(fingerprint: &[u8; FINGERPRINT_LEN]) -> u8 {
    let hash = Sha256::new()
        .chain_update(LABEL_WORDS)
        .chain_update(fingerprint)
        .finalize();
    hash[0] >> 3
}

/// Fifteen words to read aloud, separated by a space.
pub fn fingerprint_words(fingerprint: &[u8; FINGERPRINT_LEN]) -> String {
    let check = check_bits(fingerprint) << 3;
    let mut words = Vec::with_capacity(WORDS);
    let (mut bits, mut have) = (0u32, 0);
    for byte in fingerprint.iter().chain([&check]) {
        bits = bits << 8 | u32::from(*byte);
        have += 8;
        if have >= 11 && words.len() < WORDS {
            have -= 11;
            words.push(word((bits >> have) as usize & 0x7ff));
        }
    }
    words.join(" ")
}

/// Reads a fingerprint in any of its forms: the link, the words or the
/// groups. Case and spaces do not matter.
pub fn parse_fingerprint(text: &str) -> Result<[u8; FINGERPRINT_LEN], FormatError> {
    // Only the case of ASCII: some other letters become ASCII ones when
    // their case is changed, and text with them is not a fingerprint.
    let lower = text.to_ascii_lowercase();
    let tokens: Vec<&str> = lower.split_whitespace().collect();
    let indexes: Vec<usize> = tokens
        .iter()
        .filter_map(|token| LIST.lines().position(|word| word == *token))
        .collect();
    if tokens.len() == WORDS && indexes.len() == WORDS {
        return from_words(&indexes);
    }
    let joined = tokens.concat().to_ascii_uppercase();
    let prefix = LINK.to_ascii_uppercase();
    let characters = joined.strip_prefix(&prefix).unwrap_or(&joined);
    let bytes = BASE32_NOPAD.decode(characters.as_bytes());
    let bytes = bytes.map_err(|_| FormatError::Malformed)?;
    bytes.try_into().map_err(|_| FormatError::Malformed)
}

fn from_words(indexes: &[usize]) -> Result<[u8; FINGERPRINT_LEN], FormatError> {
    let mut all = [0u8; 21];
    let (mut bits, mut have, mut at) = (0u32, 0, 0);
    for index in indexes {
        bits = bits << 11 | *index as u32;
        have += 11;
        while have >= 8 {
            have -= 8;
            all[at] = (bits >> have) as u8;
            at += 1;
        }
    }
    // Five bits are left over: 165 make 20 bytes and these.
    let check = bits as u8 & 0x1f;
    let fingerprint = all[..FINGERPRINT_LEN].try_into().expect("a part of 21");
    match check == check_bits(&fingerprint) {
        true => Ok(fingerprint),
        false => Err(FormatError::Malformed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_is_the_one_of_bip_39() {
        assert_eq!(LIST.lines().count(), 2048);
        assert!(LIST.lines().is_sorted());
        let hash = Sha256::digest(LIST);
        let expected = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda";
        assert_eq!(data_encoding::HEXLOWER.encode(&hash), expected);
        assert_eq!((word(0), word(2047)), ("abandon", "zoo"));
    }

    #[test]
    fn every_form_is_read_back() {
        for fingerprint in [[0; 20], [0xff; 20], *b"twenty bytes of text"] {
            let words = fingerprint_words(&fingerprint);
            assert_eq!(words.split(' ').count(), WORDS);
            let link = fingerprint_link(&fingerprint);
            let groups = fingerprint_groups(&fingerprint);
            let spaced = format!("  {} \n", words.to_uppercase().replace(' ', "\t "));
            let forms = [
                words,
                spaced,
                link.clone(),
                link.to_uppercase(),
                link.replace(':', ": "),
                groups.clone(),
                groups.to_lowercase().replace(' ', ""),
            ];
            for form in forms {
                assert_eq!(parse_fingerprint(&form), Ok(fingerprint), "{form}");
            }
        }
        assert_eq!(fingerprint_link(&[0; 20]).len(), LINK.len() + 32);
        let zeros = fingerprint_words(&[0; 20]);
        assert!(zeros.starts_with("abandon abandon") && !zeros.ends_with("abandon"));
    }

    #[test]
    fn wrong_word_is_caught() {
        let fingerprint = *b"twenty bytes of text";
        let words = fingerprint_words(&fingerprint);
        let words: Vec<&str> = words.split(' ').collect();
        let mut caught = 0;
        for at in 0..WORDS {
            for other in ["abandon", "zoo", "legal", "winner"] {
                let mut changed = words.clone();
                changed[at] = other;
                let read = parse_fingerprint(&changed.join(" "));
                assert_ne!(read, Ok(fingerprint));
                caught += usize::from(read.is_err());
            }
        }
        // One in 32 passes the check, as another fingerprint.
        assert!(caught >= 50, "{caught}");
        let malformed = [
            "",
            "clatra:fp1:",
            "clatra:fp2:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "AAAA AAAA AAAA AAAA AAAA AAAA AAAA AAA",
            "AAAA AAAA AAAA AAAA AAAA AAAA AAAA AAA1",
            "AAAA AAAA AAAA AAAA AAAA AAAA AAAA AAAA A",
            &words[..14].join(" "),
            &words.join(" ").replace(words[3], "clatra"),
        ];
        // The long s and the Kelvin sign become ASCII letters when their case
        // is changed; they are not those letters.
        let groups = "SKSK ".repeat(8);
        assert!(
            parse_fingerprint(&groups).is_ok() && parse_fingerprint(&groups.to_lowercase()).is_ok()
        );
        let link = fingerprint_link(&fingerprint).to_lowercase();
        let mut spoken = (0..=255).map(|b| fingerprint_words(&[b; 20]));
        let spoken = spoken.find(|w| w.contains('s') && w.contains('k'));
        let spoken = spoken.expect("some words have both letters");
        let unicode = [
            groups.to_lowercase().replace('s', "\u{17f}"),
            groups.replace('K', "\u{212a}"),
            spoken.replace('s', "\u{17f}"),
            spoken.replace('k', "\u{212a}"),
            link.replace("clatra", "\u{212a}latra"),
        ];
        for text in &unicode {
            assert_eq!(
                parse_fingerprint(text),
                Err(FormatError::Malformed),
                "{text}"
            );
        }
        for text in malformed {
            assert_eq!(
                parse_fingerprint(text),
                Err(FormatError::Malformed),
                "{text}"
            );
        }
    }
}
