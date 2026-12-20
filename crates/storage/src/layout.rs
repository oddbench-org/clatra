//! Names of the files in a storage.

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};

pub(crate) const CONFIGS: &str = "config";
pub(crate) const DIRECTORIES: &str = "d";
pub(crate) const BLOCKS: &str = "b";
const CONFIG_EXT: &str = ".clc";
const ENTRY_EXT: &str = ".clh";
const BLOCKS_EXT: &str = ".clb";

/// An authentication tag and one character, or a hash for a long name.
const MIN_NAME_BYTES: usize = 17;
/// Highest threshold a configuration may set for shortening names.
const MAX_NAME_LEN: usize = 250;

/// What the name of a configuration file claims. The content decides: skip the
/// file if its number or hash differs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConfigName {
    pub seq: u64,
    /// First half of the hash.
    pub hash: [u8; 16],
}

impl ConfigName {
    pub fn new(seq: u64, hash: &[u8; 32]) -> ConfigName {
        let (hash, _) = hash.split_first_chunk().expect("32 bytes hold 16");
        ConfigName { seq, hash: *hash }
    }

    pub fn path(&self) -> String {
        let hash = HEXLOWER.encode(&self.hash);
        format!("{CONFIGS}/{}-{hash}{CONFIG_EXT}", self.seq)
    }

    pub(crate) fn parse(file: &str) -> Option<ConfigName> {
        let (seq, hash) = file.strip_suffix(CONFIG_EXT)?.split_once('-')?;
        let name = ConfigName {
            seq: seq.parse().ok()?,
            hash: decode_hex(hash)?,
        };
        // Refuses leading zeros and a plus sign.
        (seq == name.seq.to_string()).then_some(name)
    }
}

/// Directory with the entries of `dir_id`.
pub fn directory_path(dir_id: &[u8; 16]) -> String {
    id_path(DIRECTORIES, dir_id)
}

/// Header file. `name` is the encrypted name or its replacement.
pub fn entry_path(dir_id: &[u8; 16], name: &str) -> String {
    format!("{}/{name}{ENTRY_EXT}", directory_path(dir_id))
}

pub fn blocks_path(file_id: &[u8; 16]) -> String {
    id_path(BLOCKS, file_id) + BLOCKS_EXT
}

/// Name of an entry, or `None` if the file cannot be one: for example a copy
/// made by a sync client.
pub(crate) fn parse_entry(file: &str) -> Option<&str> {
    file.strip_suffix(ENTRY_EXT).filter(|name| is_name(name))
}

pub(crate) fn is_name(name: &str) -> bool {
    let decoded = BASE64URL_NOPAD.decode(name.as_bytes());
    name.len() <= MAX_NAME_LEN && decoded.is_ok_and(|b| b.len() >= MIN_NAME_BYTES)
}

pub(crate) fn parse_id(first: &str, rest: &str) -> Option<[u8; 16]> {
    (first.len() == 2).then(|| decode_hex(&format!("{first}{rest}")))?
}

pub(crate) fn parse_blocks(first: &str, file: &str) -> Option<[u8; 16]> {
    parse_id(first, file.strip_suffix(BLOCKS_EXT)?)
}

fn id_path(base: &str, id: &[u8; 16]) -> String {
    let hex = HEXLOWER.encode(id);
    let (first, rest) = hex.split_at(2);
    format!("{base}/{first}/{rest}")
}

fn decode_hex(text: &str) -> Option<[u8; 16]> {
    HEXLOWER.decode(text.as_bytes()).ok()?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: [u8; 16] = [0xab; 16];

    #[test]
    fn paths_match_the_specification() {
        let config = ConfigName::new(12, &[0xcd; 32]);
        let hash = "cd".repeat(16);
        assert_eq!(config.path(), format!("config/12-{hash}.clc"));
        let rest = "ab".repeat(15);
        assert_eq!(directory_path(&ID), format!("d/ab/{rest}"));
        assert_eq!(entry_path(&ID, "x"), format!("d/ab/{rest}/x.clh"));
        assert_eq!(blocks_path(&ID), format!("b/ab/{rest}.clb"));
    }

    #[test]
    fn only_exact_names_are_recognised() {
        let hash = "cd".repeat(16);
        let parse = |seq: &str, hash: &str| ConfigName::parse(&format!("{seq}-{hash}.clc"));
        assert_eq!(parse("12", &hash), Some(ConfigName::new(12, &[0xcd; 32])));
        for seq in ["012", "+12", "", "-1", "18446744073709551616"] {
            assert_eq!(parse(seq, &hash), None, "{seq}");
        }
        assert_eq!(parse("1", &hash.to_uppercase()), None);
        assert_eq!(parse("1", &hash[2..]), None);
        assert_eq!(parse("1", &format!("{hash} (1)")), None);

        let rest = "ab".repeat(15);
        assert_eq!(parse_blocks("ab", &format!("{rest}.clb")), Some(ID));
        assert_eq!(parse_blocks("ab", &rest), None);
        assert_eq!(parse_id("a", &format!("b{rest}")), None);
        assert_eq!(parse_id("AB", &rest), None);
    }

    #[test]
    fn copies_of_sync_clients_are_not_entries() {
        let name = BASE64URL_NOPAD.encode(&[7; 17]);
        assert_eq!(parse_entry(&format!("{name}.clh")), Some(&*name));
        for file in [
            format!("{name} (conflicted copy).clh"),
            format!("{name}.sync-conflict-20261220-101010-ABCDEFG.clh"),
            format!("{name}.clh.tmp"),
            format!("{}.clh", BASE64URL_NOPAD.encode(&[7; 16])),
            format!("{}.clh", "A".repeat(252)),
            ".clh".to_string(),
        ] {
            assert_eq!(parse_entry(&file), None, "{file}");
        }
    }
}
