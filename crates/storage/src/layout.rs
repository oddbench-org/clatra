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

/// Whether a path that the listings call `other` would be a path of the
/// format if upper and lower case were the same. Where the file system
/// ignores case such a file still serves under its true name, so it must
/// never be taken for a foreign one. Windows also ignores dots and spaces at
/// the end of a name, and some file systems fold more letters than ASCII has.
///
/// The name of an entry is base64url, where case carries data: there only
/// the extension is compared without case.
///
/// `false` for a path that is exactly one of the format: it is in `other`
/// only because a file is where a folder belongs, or the reverse.
pub fn is_ours_in_another_case(path: &str) -> bool {
    !fits(path) && fits(&folded(path))
}

/// Whether the path has the form of one of the format, as it is written.
/// Says nothing about what is there.
pub fn fits(path: &str) -> bool {
    let parts: Vec<_> = path.split('/').collect();
    match parts[..] {
        [CONFIGS | DIRECTORIES | BLOCKS] => true,
        [CONFIGS, file] => ConfigName::parse(file).is_some(),
        [DIRECTORIES | BLOCKS, first] => parse_id(first, &"0".repeat(30)).is_some(),
        [DIRECTORIES, first, rest] => parse_id(first, rest).is_some(),
        [BLOCKS, first, file] => parse_blocks(first, file).is_some(),
        [DIRECTORIES, first, rest, file] => {
            parse_id(first, rest).is_some() && parse_entry(file).is_some()
        }
        _ => false,
    }
}

/// The path as a file system that ignores case could have kept it, but for
/// the name of an entry.
fn folded(path: &str) -> String {
    // Upper case first: a letter such as the dotless i becomes one of ours
    // only on that way.
    let fold = |part: &str| {
        part.trim_end_matches(['.', ' '])
            .to_uppercase()
            .to_lowercase()
    };
    let mut parts: Vec<_> = path.split('/').map(fold).collect();
    let name = path.rsplit_once('/').map_or(path, |(_, name)| name);
    let name = name.trim_end_matches(['.', ' ']);
    if parts.len() == 4
        && let Some(at) = name.len().checked_sub(ENTRY_EXT.len())
        && let Some((stem, ext)) = name.split_at_checked(at)
    {
        parts[3] = format!("{stem}{}", fold(ext));
    }
    parts.join("/")
}

/// Files and folders that sync clients and operating systems keep in a folder
/// they look after. They are expected anywhere in the storage, and deleting
/// one can stop the syncing.
pub fn is_of_a_sync_client(name: &str) -> bool {
    const NAMES: [&str; 23] = [
        ".stfolder",
        ".stignore",
        ".stversions",
        ".ds_store",
        ".localized",
        ".fseventsd",
        ".spotlight-v100",
        ".trashes",
        ".temporaryitems",
        "desktop.ini",
        "thumbs.db",
        "icon\r",
        "$recycle.bin",
        "system volume information",
        ".dropbox",
        ".dropbox.attr",
        ".dropbox.cache",
        ".sync",
        ".nextcloudsync.log",
        ".owncloudsync.log",
        ".tmp.drivedownload",
        ".tmp.driveupload",
        "@eadir",
    ];
    let lower = name.to_ascii_lowercase();
    NAMES.contains(&&*lower)
        || ["._", ".sync_"]
            .iter()
            .any(|start| lower.starts_with(start))
}

/// Whether a sync client or a browser names a file like this while it is
/// still arriving. It can be a file of the storage on its way, so it is
/// neither used nor deleted.
pub fn is_in_transit(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let starts = [".syncthing.", "~syncthing~", ".~", "~$", ".goutputstream-"];
    let ends = [
        ".partial",
        ".part",
        ".!sync",
        ".crdownload",
        ".filepart",
        ".download",
    ];
    starts.iter().any(|start| lower.starts_with(start))
        || ends.iter().any(|end| lower.ends_with(end))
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
    fn paths_in_another_case_are_told_from_foreign_ones() {
        let rest = "AB".repeat(15);
        let name = BASE64URL_NOPAD.encode(&[7; 17]);
        let ours = [
            "D".to_string(),
            "Config".to_string(),
            "b/AB".to_string(),
            format!("d/ab/{rest}"),
            format!("B/ab/{rest}.CLB"),
            format!("b/ab/{rest}.clb"),
            format!("config/3-{}.CLC", "EF".repeat(16)),
            format!("d/ab/{}/{name}.CLH", rest.to_lowercase()),
            format!("d/AB/{rest}/{name}.clh"),
            // What Windows and some file systems take for the same name.
            format!("b/ab/{}.clb.", rest.to_lowercase()),
            format!("b/ab/{}.clb ", rest.to_lowercase()),
            format!("d/ab/{}/{name}.clh. ", rest.to_lowercase()),
            "conf\u{131}g".to_string(),
        ];
        for path in ours {
            assert!(is_ours_in_another_case(&path), "{path}");
        }
        // Exactly ours: in the wrong case they are not.
        let lower = rest.to_lowercase();
        for path in [
            "d",
            "b/ab",
            &format!("d/ab/{lower}"),
            &format!("b/ab/{lower}.clb"),
        ] {
            assert!(fits(path) && !is_ours_in_another_case(path), "{path}");
        }
        let foreign = [
            "notes.txt".to_string(),
            "d/xy".to_string(),
            "d/ab/junk".to_string(),
            format!("b/ab/{rest}.clb.tmp"),
            format!("b/ab/{rest}/x"),
            "config/03-ab.clc".to_string(),
            format!("d/ab/{rest}/{name} (1).clh"),
            format!("d/ab/{rest}/0123456789abcdef.tmp"),
            format!("d/ab/{rest}/.clh"),
            String::new(),
        ];
        for path in foreign {
            assert!(!is_ours_in_another_case(&path), "{path}");
        }
    }

    #[test]
    fn files_of_sync_clients_are_known() {
        for name in [
            ".stfolder",
            ".DS_Store",
            "Desktop.ini",
            "Icon\r",
            "._notes",
            ".sync_a1.db",
        ] {
            assert!(is_of_a_sync_client(name), "{name:?}");
        }
        for name in ["notes.txt", "d", ".hidden", "sync", ".syncthing.x.tmp"] {
            assert!(!is_of_a_sync_client(name), "{name:?}");
        }
        for name in [
            ".syncthing.x.clh.tmp",
            "~syncthing~x.tmp",
            "x.clb.part",
            ".~x",
        ] {
            assert!(is_in_transit(name), "{name:?}");
        }
        for name in ["notes.txt", "0123456789abcdef.tmp", "x (1).clh"] {
            assert!(!is_in_transit(name), "{name:?}");
        }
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
