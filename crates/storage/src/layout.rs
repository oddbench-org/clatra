//! Names of the files in a storage.

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};

pub const CONFIGS: &str = "config";
pub(crate) const DIRECTORIES: &str = "d";
pub(crate) const BLOCKS: &str = "b";
pub(crate) const REQUESTS: &str = "request";
/// Of a change, and of a file of a storage of an earlier version.
const CONFIG_EXT: &str = ".clc";
const WAYS_EXT: &str = ".clw";
const ENTRY_EXT: &str = ".clh";
const BLOCKS_EXT: &str = ".clb";
const REQUEST_EXT: &str = ".clq";
/// Of a file or folder on its way from a name in another case to its own.
const RENAMING_EXT: &str = ".clr";

/// An authentication tag and one character, or a hash for a long name.
const MIN_NAME_BYTES: usize = 17;
/// A longer encrypted name is replaced by a hash.
const MAX_NAME_LEN: usize = 140;

/// The name of a file of a storage made by an earlier test version:
/// `config/<number>-<32 hex>.clc`. The program only recognises it, to say that
/// it cannot open such a storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConfigName {
    pub number: u64,
    /// First half of the hash.
    pub hash: [u8; 16],
}

impl ConfigName {
    pub fn new(number: u64, hash: &[u8; 32]) -> ConfigName {
        let (hash, _) = hash.split_first_chunk().expect("32 bytes hold 16");
        ConfigName {
            number,
            hash: *hash,
        }
    }

    pub fn path(&self) -> String {
        let hash = HEXLOWER.encode(&self.hash);
        format!("{CONFIGS}/{}-{hash}{CONFIG_EXT}", self.number)
    }

    pub(crate) fn parse(file: &str) -> Option<ConfigName> {
        let (number, hash) = file.strip_suffix(CONFIG_EXT)?.split_once('-')?;
        let name = ConfigName {
            number: number.parse().ok()?,
            hash: decode_hex(hash)?,
        };
        // Refuses leading zeros and a plus sign.
        (number == name.number.to_string()).then_some(name)
    }
}

/// What a file in `config/` named by its hash holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AccessKind {
    /// A change of who belongs to the storage.
    Change,
    /// The ways in which a member signs in.
    Ways,
}

impl AccessKind {
    fn ext(self) -> &'static str {
        match self {
            AccessKind::Change => CONFIG_EXT,
            AccessKind::Ways => WAYS_EXT,
        }
    }
}

/// A file in `config/`, named by the hash of all of it. The name is only what
/// the file claims: whoever reads it compares.
///
/// Such a name has no `-`, which every [`ConfigName`] has.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AccessFile {
    pub kind: AccessKind,
    pub hash: [u8; 32],
}

impl AccessFile {
    pub fn path(&self) -> String {
        let hash = HEXLOWER.encode(&self.hash);
        format!("{CONFIGS}/{hash}{}", self.kind.ext())
    }

    pub(crate) fn parse(file: &str) -> Option<AccessFile> {
        [AccessKind::Change, AccessKind::Ways]
            .into_iter()
            .find_map(|kind| {
                let hash = decode_hex(file.strip_suffix(kind.ext())?)?;
                Some(AccessFile { kind, hash })
            })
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

/// Where somebody who asks to be invited leaves their request. `stem` is the
/// first half of their member id in hex.
pub fn request_path(stem: &str) -> String {
    format!("{REQUESTS}/{stem}{REQUEST_EXT}")
}

/// The stem of the name of a request, or `None` if the file cannot be one.
pub(crate) fn parse_request(file: &str) -> Option<String> {
    let stem = file.strip_suffix(REQUEST_EXT)?;
    decode_hex::<16>(stem).map(|_| stem.to_string())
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
    in_right_case(path).is_some()
}

/// Whether the path has the form of one of the format, as it is written.
/// Says nothing about what is there.
pub fn fits(path: &str) -> bool {
    let parts: Vec<_> = path.split('/').collect();
    match parts[..] {
        [CONFIGS | DIRECTORIES | BLOCKS | REQUESTS] => true,
        [CONFIGS, file] => ConfigName::parse(file).is_some() || AccessFile::parse(file).is_some(),
        [REQUESTS, file] => parse_request(file).is_some(),
        [DIRECTORIES | BLOCKS, first] => parse_id(first, &"0".repeat(30)).is_some(),
        [DIRECTORIES, first, rest] => parse_id(first, rest).is_some(),
        [BLOCKS, first, file] => parse_blocks(first, file).is_some(),
        [DIRECTORIES, first, rest, file] => {
            parse_id(first, rest).is_some() && parse_entry(file).is_some()
        }
        _ => false,
    }
}

/// The name a path takes on its way to `right`, when only the case of its
/// name was wrong: a rename that changes nothing but case is not sure to
/// reach the disk or the other devices. It is as long as the name of a file
/// of the format, so it fits wherever that does, and it says where to go on
/// after a crash.
///
/// A file with ways keeps its extension and so takes 4 bytes more, of a name
/// that is far from too long: without it, it could not be told from a change
/// with the same hex.
pub fn renaming_path(right: &str) -> String {
    let exts = [CONFIG_EXT, ENTRY_EXT, BLOCKS_EXT, REQUEST_EXT];
    let stem = exts.iter().find_map(|ext| right.strip_suffix(ext));
    format!("{}{RENAMING_EXT}", stem.unwrap_or(right))
}

/// The path of the format that a path left by an interrupted renaming was on
/// its way to, see [`renaming_path`]. `None` for any other path.
pub fn renamed_path(path: &str) -> Option<String> {
    let stem = path.strip_suffix(RENAMING_EXT)?;
    let ext = match path.split('/').collect::<Vec<_>>()[..] {
        [CONFIGS, _] if stem.ends_with(WAYS_EXT) => "",
        [CONFIGS, _] => CONFIG_EXT,
        [REQUESTS, _] => REQUEST_EXT,
        [BLOCKS, _, _] => BLOCKS_EXT,
        [DIRECTORIES, _, _, _] => ENTRY_EXT,
        _ => "",
    };
    Some(format!("{stem}{ext}")).filter(|right| fits(right))
}

/// The change or the file with ways that `path` would be if its name were
/// right: it is in another case, or was left on its way to its own by
/// [`renaming_path`]. `None` for a path that is right as it is, and for any
/// other.
///
/// Such a file has to be looked at. It can be the only one that says that
/// somebody was removed, and everybody who can write to the folder can change
/// its name.
pub fn misnamed_access_file(path: &str) -> Option<AccessFile> {
    let right = folded(path);
    let right = renamed_path(&right).unwrap_or(right);
    let file = AccessFile::parse(right.strip_prefix(CONFIGS)?.strip_prefix('/')?)?;
    (file.path() != path).then_some(file)
}

/// The change or the file with ways for which a sync client has put a file
/// under the name `path`, because it has not downloaded it, see
/// [`is_not_downloaded`].
pub fn not_downloaded_access_file(path: &str) -> Option<AccessFile> {
    let name = path.strip_prefix(CONFIGS)?.strip_prefix('/')?;
    if !is_not_downloaded(name) {
        return None;
    }
    let (name, _) = name.rsplit_once('.')?;
    // iCloud puts a dot in front as well.
    AccessFile::parse(name.strip_prefix('.').unwrap_or(name))
}

/// Whether a name ends as one that is on its way to its own, in any case.
pub fn is_renaming(name: &str) -> bool {
    fold(name).ends_with(RENAMING_EXT)
}

/// Whether a file system that ignores case takes the two paths for one.
/// Whether a file system that ignores case takes the two names for one.
pub fn are_one_name(a: &str, b: &str) -> bool {
    fold(a) == fold(b)
}

pub fn differ_only_in_case(a: &str, b: &str) -> bool {
    let all = |path: &str| path.split('/').map(fold).collect::<Vec<_>>();
    a != b && all(a) == all(b)
}

/// A name as a file system that ignores case, and dots and spaces at the
/// end, could have kept it.
fn fold(name: &str) -> String {
    // Upper case first: a letter such as the dotless i becomes one of ours
    // only on that way.
    let name = name.trim_end_matches(['.', ' ']);
    name.to_uppercase().to_lowercase()
}

/// The path of the format that a path in another case stands for, see
/// [`is_ours_in_another_case`]. In the name of an entry only the extension is
/// put right: which letters of the name itself are in the wrong case, only
/// its header can tell.
pub fn in_right_case(path: &str) -> Option<String> {
    let right = folded(path);
    let is_ours = !fits(path) && (fits(&right) || is_entry_but_for_case(&right));
    is_ours.then_some(right)
}

/// Whether the path is that of an entry, if not as it is written, then with
/// some letters of its name in the other case. Base64url ends in a character
/// that leaves no bits over, and in another case it may not: such a name is
/// not one of the format, but was one.
fn is_entry_but_for_case(path: &str) -> bool {
    let parts: Vec<_> = path.split('/').collect();
    let [DIRECTORIES, first, rest, file] = parts[..] else {
        return false;
    };
    let is_letter = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    // As many characters as encode the shortest name, and no count that
    // encodes no whole bytes.
    let shortest = (MIN_NAME_BYTES * 4).div_ceil(3);
    let has_form = |name: &str| {
        (shortest..=MAX_NAME_LEN).contains(&name.len())
            && name.len() % 4 != 1
            && name.bytes().all(is_letter)
    };
    parse_id(first, rest).is_some() && file.strip_suffix(ENTRY_EXT).is_some_and(has_form)
}

/// The id of the directory or the file that a path of the format is for:
/// the folder of a directory, an entry in it, or a file with blocks.
pub fn id_of(path: &str) -> Option<[u8; 16]> {
    match path.split('/').collect::<Vec<_>>()[..] {
        [DIRECTORIES, first, rest] | [DIRECTORIES, first, rest, _] => parse_id(first, rest),
        [BLOCKS, first, file] => parse_blocks(first, file),
        _ => None,
    }
}

/// The path as a file system that ignores case could have kept it, but for
/// the name of an entry.
fn folded(path: &str) -> String {
    let mut parts: Vec<_> = path.split('/').map(fold).collect();
    let name = path.rsplit_once('/').map_or(path, |(_, name)| name);
    let name = name.trim_end_matches(['.', ' ']);
    if parts.len() == 4
        && let Some(at) = name.len().checked_sub(ENTRY_EXT.len())
        && let Some((stem, ext)) = name.split_at_checked(at)
    {
        parts[3] = format!("{stem}{}", fold(ext));
    } else if parts.len() == 4 {
        parts[3] = name.to_string();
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
    // iCloud puts a dot in front of a name, which can begin with `_` itself.
    // No name of the format begins with a dot.
    let is_placeholder = lower.ends_with(".icloud") && !lower.starts_with("._.");
    NAMES.contains(&&*lower)
        || !is_placeholder
            && ["._", ".sync_"]
                .iter()
                .any(|start| lower.starts_with(start))
}

/// Whether a folder in the folder of the storage has the name of one of the
/// format with something added, as `d 2` or `b (conflicted copy)`: a sync
/// client that has doubled a folder has put a part of its files there.
pub fn is_doubled(name: &str) -> bool {
    let ends = name.find(|c: char| !c.is_ascii_alphanumeric());
    let first = ends.map(|end| name[..end].to_ascii_lowercase());
    first.is_some_and(|first| [CONFIGS, DIRECTORIES, BLOCKS, REQUESTS].contains(&&*first))
}

/// Whether a sync client puts a file or a folder of this name where one is
/// that it has not downloaded: iCloud Drive before macOS 14, Nextcloud and
/// ownCloud on Linux and macOS, odrive, and Resilio Sync, which has a letter
/// more for some types of files. It can stay so for good. Other clients, and
/// iCloud Drive today, leave the name as it is and bring the content when it
/// is read.
pub fn is_not_downloaded(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let ends = [
        ".nextcloud",
        ".owncloud",
        ".cloud",
        ".cloudf",
        ".rsls",
        ".rslsa",
        ".rslsc",
        ".rslsi",
        ".rslsv",
        ".rlsc",
    ];
    (lower.starts_with('.') && lower.ends_with(".icloud"))
        || ends.iter().any(|end| lower.ends_with(end))
}

/// Whether a sync client or a browser names a file like this while it is
/// still arriving, or has not downloaded it, see [`is_not_downloaded`]. It
/// can be a file of the storage on its way, so it is neither used nor
/// deleted.
pub fn is_in_transit(name: &str) -> bool {
    if is_not_downloaded(name) {
        return true;
    }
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

fn decode_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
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
        let parse = |number: &str, hash: &str| ConfigName::parse(&format!("{number}-{hash}.clc"));
        assert_eq!(parse("12", &hash), Some(ConfigName::new(12, &[0xcd; 32])));
        for number in ["012", "+12", "", "-1", "18446744073709551616"] {
            assert_eq!(parse(number, &hash), None, "{number}");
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

    fn access(kind: AccessKind) -> AccessFile {
        AccessFile {
            kind,
            hash: [0xcd; 32],
        }
    }

    #[test]
    fn access_files_are_named_by_their_whole_hash() {
        let hex = "cd".repeat(32);
        for (kind, ext) in [(AccessKind::Change, "clc"), (AccessKind::Ways, "clw")] {
            let file = access(kind);
            assert_eq!(file.path(), format!("config/{hex}.{ext}"));
            let name = format!("{hex}.{ext}");
            assert_eq!(AccessFile::parse(&name), Some(file));
            assert!(fits(&file.path()) && !is_ours_in_another_case(&file.path()));
            assert_eq!(id_of(&file.path()), None);
            // What sync clients make of a name when two devices wrote at once,
            // and what is not the whole hash.
            for name in [
                format!("{hex} (1).{ext}"),
                format!("{hex} 2.{ext}"),
                format!("{hex} (conflicted copy).{ext}"),
                format!("{hex}.sync-conflict-20261220-101010-ABCDEFG.{ext}"),
                format!("{hex}-2.{ext}"),
                format!("{hex}-PC.{ext}"),
                format!("{hex}.{ext}.tmp"),
                format!("{}.{ext}", &hex[2..]),
                format!("{hex}cd.{ext}"),
                format!("{}.{ext}", &hex[..32]),
                format!("{}.{ext}", hex.to_uppercase()),
                format!("12-{hex}.{ext}"),
                format!(".{ext}"),
                hex.clone(),
            ] {
                assert_eq!(AccessFile::parse(&name), None, "{name}");
                assert!(!fits(&format!("config/{name}")), "{name}");
            }
        }
        // Outside `config/` it is not a name of the format.
        assert!(!fits(&format!("request/{hex}.clc")) && !fits(&format!("{hex}.clw")));
    }

    #[test]
    fn old_and_new_names_are_not_taken_for_each_other() {
        // Also hex of digits only, which reads as the number of an old name
        // would.
        for hash in [[0xcd; 32], [0x11; 32], [0; 32]] {
            let old = ConfigName::new(u64::MAX, &hash);
            let old_file = old.path().replace("config/", "");
            assert_eq!(AccessFile::parse(&old_file), None, "{old_file}");
            let new = AccessFile {
                kind: AccessKind::Change,
                hash,
            };
            let new_file = new.path().replace("config/", "");
            assert_eq!(ConfigName::parse(&new_file), None, "{new_file}");
        }
    }

    #[test]
    fn access_files_in_another_case_are_told_from_foreign_ones() {
        let hex = "cd".repeat(32);
        let upper = hex.to_uppercase();
        for (kind, ext) in [(AccessKind::Change, "clc"), (AccessKind::Ways, "clw")] {
            let right = access(kind).path();
            for path in [
                format!("config/{upper}.{ext}"),
                format!("config/{hex}.{}", ext.to_uppercase()),
                format!("Config/{hex}.{ext}"),
                format!("config/{hex}.{ext}."),
                format!("config/{hex}.{ext} "),
            ] {
                assert!(!fits(&path), "{path}");
                assert_eq!(in_right_case(&path).as_deref(), Some(&*right), "{path}");
                assert!(differ_only_in_case(&path, &right), "{path}");
            }
            for path in [
                format!("config/{upper} (1).{ext}"),
                format!("config/{upper}-2.{ext}"),
                format!("config 2/{upper}.{ext}"),
            ] {
                assert!(!is_ours_in_another_case(&path), "{path}");
            }
        }
    }

    #[test]
    fn paths_in_another_case_are_told_from_foreign_ones() {
        let rest = "AB".repeat(15);
        let name = BASE64URL_NOPAD.encode(&[7; 17]);
        let ours = [
            "D".to_string(),
            "Config".to_string(),
            "Request".to_string(),
            format!("request/{rest}AB.clq"),
            format!("REQUEST/{}ab.CLQ", rest.to_lowercase()),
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
        // The last character of a name can make it none in another case.
        let odd = BASE64URL_NOPAD.encode(&[0xf0; 17]).to_ascii_lowercase();
        assert!(parse_entry(&format!("{odd}.clh")).is_none());
        let path = format!("d/ab/{lower}/{odd}.clh");
        assert_eq!(in_right_case(&path), Some(path.clone()));
        let foreign = [
            "notes.txt".to_string(),
            format!("d/ab/{lower}/short.clh"),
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
    fn placeholders_and_doubled_folders_are_known_by_their_names() {
        let name = BASE64URL_NOPAD.encode(&[7; 17]);
        for name in [
            format!(".{name}.clh.icloud"),
            format!("{name}.clh.nextcloud"),
            format!("{name}.clh.owncloud"),
            format!("{name}.clb.cloud"),
            "ab.cloudf".to_string(),
            format!("{name}.clb.rsls"),
            format!("{name}.CLB.RSLSI"),
            "ab.rlsc".to_string(),
        ] {
            assert!(is_not_downloaded(&name) && is_in_transit(&name), "{name}");
        }
        for name in ["notes.icloud", "x.clh", "icloud", ".icloud.txt"] {
            assert!(!is_not_downloaded(name), "{name}");
        }
        for name in ["d 2", "b (1)", "config.sync-conflict-1", "Request-old"] {
            assert!(is_doubled(name), "{name}");
        }
        for name in ["d", "photos 2", "data", "b2", " d"] {
            assert!(!is_doubled(name), "{name}");
        }
    }

    #[test]
    fn renaming_path_leads_back_to_the_right_one() {
        let rest = "ab".repeat(15);
        let name = BASE64URL_NOPAD.encode(&[7; 105]);
        let paths = [
            "d".to_string(),
            "config".to_string(),
            "request".to_string(),
            format!("request/{rest}ab.clq"),
            "b/ab".to_string(),
            format!("d/ab/{rest}"),
            format!("b/ab/{rest}.clb"),
            format!("config/3-{}.clc", "ef".repeat(16)),
            format!("d/ab/{rest}/{name}.clh"),
            access(AccessKind::Change).path(),
            access(AccessKind::Ways).path(),
        ];
        for right in paths {
            let aside = renaming_path(&right);
            assert!(aside.ends_with(".clr") && !fits(&aside), "{aside}");
            assert!(!is_ours_in_another_case(&aside), "{aside}");
            assert!(aside.len() <= right.len() + 4, "{aside}");
            assert_eq!(renamed_path(&aside), Some(right));
        }
        // A change and a file with ways can have the same hex, so on the way
        // they keep apart.
        let [change, ways] = [AccessKind::Change, AccessKind::Ways].map(|k| access(k).path());
        let [on_change, on_ways] = [&change, &ways].map(|path| renaming_path(path));
        assert_ne!(on_change, on_ways);
        assert_eq!(on_ways, format!("{ways}.clr"));
        assert_eq!(renamed_path(&format!("{change}.clr")), None);
        // The longest name of an entry stays as long as it was.
        let longest = format!("{name}.clh");
        assert_eq!(renaming_path(&longest).len(), 144);
        for path in ["notes.clr", "d/xy.clr", "d/ab/junk.clr", "x/y.clr", "d"] {
            assert_eq!(renamed_path(path), None, "{path}");
        }
        assert!(is_renaming("x.clr") && is_renaming("X.CLR.") && !is_renaming("x.clh"));
        assert!(differ_only_in_case("d/AB/x.clh", "d/ab/X.clh"));
        assert!(differ_only_in_case("b/ab/x.clb.", "b/ab/x.clb"));
        assert!(!differ_only_in_case("d/ab", "d/ab") && !differ_only_in_case("d/ab", "d/ac"));
    }

    #[test]
    fn misnamed_access_files_are_known_by_the_names_they_had() {
        for kind in [AccessKind::Change, AccessKind::Ways] {
            let file = AccessFile {
                kind,
                hash: [0xcd; 32],
            };
            let right = file.path();
            assert_eq!(misnamed_access_file(&right), None);
            let aside = renaming_path(&right);
            let upper = |path: &str| path.to_uppercase().replace("CONFIG/", "config/");
            for path in [
                upper(&right),
                aside.clone(),
                upper(&aside),
                format!("{right}."),
            ] {
                assert_eq!(misnamed_access_file(&path), Some(file), "{path}");
                assert_eq!(not_downloaded_access_file(&path), None);
            }
            for path in [
                format!("{right} 2"),
                format!("{right}.tmp"),
                right.replace("config/", ""),
                right.replace("config/", "b/"),
                right.replace("config/", "config/x/"),
                right.replace("cd", "xy"),
            ] {
                assert_eq!(misnamed_access_file(&path), None, "{path}");
                assert_eq!(not_downloaded_access_file(&path), None);
            }

            let name = right.strip_prefix("config/").unwrap();
            for name in [
                format!(".{name}.icloud"),
                format!("{name}.nextcloud"),
                format!("{name}.rsls"),
            ] {
                let path = format!("config/{name}");
                assert_eq!(not_downloaded_access_file(&path), Some(file), "{path}");
                assert_eq!(misnamed_access_file(&path), None);
            }
        }
        for path in ["config/.icloud", "config/x.cloud", "config", "x.cloud", ""] {
            assert_eq!(not_downloaded_access_file(path), None, "{path}");
            assert_eq!(misnamed_access_file(path), None, "{path}");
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
        // A name of the format can begin with `_`, and then its placeholder
        // looks like a file that macOS leaves beside another one.
        for (name, is_other) in [
            ("._x.clh.icloud", false),
            (".sync_x.clh.icloud", false),
            ("._.x.clh.icloud", true),
            ("._x.clh", true),
        ] {
            assert_eq!(is_of_a_sync_client(name), is_other, "{name:?}");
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
