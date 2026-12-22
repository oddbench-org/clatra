//! A look at the whole storage for what the daily work passes over: folders
//! that nothing leads to, blocks without a file, and what crashes and sync
//! clients leave behind.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, ErrorKind},
};

use clatra_core::{
    blocks::BLOCK_SIZE,
    config::Config,
    entry::{EntryFile, EntryKind, EntryMeta, open_entry},
    fingerprint::fingerprint_groups,
    header::verify_header,
    names::shorten,
    request::open_request,
};
use clatra_storage::{
    BlockFile, MAX_CONFIG_LEN, MAX_ENTRY_LEN, MAX_REQUEST_LEN, Outcome,
    disk::{Disk, NodeKind},
    layout::{self, ConfigName},
};
use data_encoding::BASE64URL_NOPAD;
use sha2::{Digest, Sha256};

use crate::{
    Asks, Dir, Error, Item, KeptFile, Problem, Storage, Why,
    copies::{Beside, Budget, ConfigCopy, NotRead, Signer, Version, files_in_name},
    kept::Taken,
    state::State,
    waiting::{Sight, Waiting, now_ms, sight},
    write::stored_len,
};

/// The start of the hidden name under which a client stores a large file in
/// parts. One is left only if that was interrupted.
pub const UNFINISHED: &str = ".clatra-part-";

/// The true name of an entry is looked for among the ways to write the name
/// it was found under in another case, if these are at most two to this
/// power. Each letter doubles them, and each takes a hash: all of them take
/// a few hundredths of a second, and a storage can hold many such entries.
const MOST_LETTERS: u32 = 20;

/// How many ways to write names one check tries at most, over all entries.
/// Anybody who can write to the folder can put copies of signed headers
/// under many names, and each would cost a search.
const MOST_TRIED: u64 = 1 << 24;

/// Names in another case that were looked for. What was found depends only
/// on the name and on the hash in the header, so it holds for later checks
/// too, and a repair that checks again after each step pays once.
#[derive(Default)]
pub(crate) struct Searched {
    /// By the hash of the name in the header and the name in lower case.
    found: BTreeMap<([u8; 32], String), Option<String>>,
    /// Hashes that a search has not found. A header has one name, so its
    /// copies under other names are not worth another search.
    missed: BTreeSet<[u8; 32]>,
    /// How many ways the check under way may still try.
    left: u64,
    /// Entries that the check under way has found under their right names,
    /// by directory and by the hash of the name in the header. A copy of
    /// such a header under another name has nothing to be looked for.
    present: BTreeMap<([u8; 16], [u8; 32]), String>,
}

/// More than this is not kept: the storage decides how many there are.
const MOST_KEPT: usize = 1 << 12;

const NOT_SEARCHED: &str = "a signed entry of this directory under a name that is not its own; \
                            its right name was not looked for, because this check has looked \
                            for too many already or for this header under another name";

const MISNAMED: &str = "a signed entry of this directory under a name that is not its own; \
                        there are too many ways to write it in another case to find the right one";

const TOO_MUCH_TO_READ: &str = "it is too large to be compared without being asked to: check \
                                again with all data";

/// What a finding is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// A temporary file of an interrupted replacement.
    Tmp,
    /// Not a file of the format, and nothing in it says that it was one.
    Foreign,
    /// A copy that a sync client has put beside a file of the storage: a
    /// header that a member has signed, blocks, or a version of the
    /// configuration. When two devices change a file at once, it is what is
    /// left of one of the two versions. Only a copy of what is there under
    /// the right name too can be deleted.
    ConflictCopy,
    /// A file or folder of the format but for the case of its name. Where
    /// the file system ignores case it still serves.
    WrongCase,
    /// A file or folder that an interrupted repair has left on the way to
    /// its own name.
    HalfRenamed,
    /// A name in another case beside the right one, which only a file system
    /// that tells the cases apart can hold.
    CaseClash,
    /// A signed entry under a name that is not its own, with too many ways
    /// to write that name in another case to find the right one.
    Misnamed,
    /// A file that a sync client is still bringing. It can become one of the
    /// storage.
    InTransit,
    /// An entry that contradicts what this device has seen.
    Alarm,
    /// An entry that is damaged, forged or not signed by a member.
    Invalid,
    /// An entry signed by a former member.
    FormerMember,
    /// An entry written in a branch of the configuration that was left.
    OtherBranch,
    /// An entry written with a configuration that has not arrived yet.
    NewerConfig,
    /// A directory whose folder is not here yet.
    NotHere,
    /// Something the disk did not give.
    Unreadable,
    /// Changes of this device that were interrupted and are not finished.
    Unfinished,
    /// Directories that contain each other, so that the root leads to none.
    Cycle,
    /// A folder with entries that no directory leads to.
    Detached,
    /// The same, but not everything could be read: its directory may be
    /// behind what could not.
    Unreached,
    /// A folder that no directory leads to, with no entry in it: left when
    /// its directory was deleted, or made for one that has not arrived.
    LeftoverFolder,
    /// Blocks that no entry names.
    OrphanBlocks,
    /// What this device has seen and not deleted is not here any more, with
    /// all its content. Usually another device has deleted it; nothing tells
    /// that from a folder that is not given whole.
    Missing,
    /// The content of something that this device has seen and not deleted is
    /// here, and its entry is not. Deleting on another device takes both, so
    /// it is at least not over.
    HeaderMissing,
    /// Fewer blocks than the file has.
    BlocksMissing,
    /// Something stored after the signed blocks of a file.
    ExtraBlocks,
    /// A block that does not belong to this version of its file.
    BlockMismatch,
    /// A file that a client was storing in parts, see [`UNFINISHED`].
    UploadPart,
    /// Data of a change that could not be made, see [`Storage::kept`].
    Kept,
    /// Somebody asks to be invited, see [`Storage::requests`]. It waits for
    /// a member, and nothing is wrong with it.
    PendingRequest,
    /// A request whose keys belong to a member by now. It is not needed any
    /// more.
    AnsweredRequest,
    /// A request in a form that a newer program writes. This one cannot
    /// read it.
    NewerRequest,
}

impl Kind {
    pub const ALL: [Kind; 31] = [
        Kind::Tmp,
        Kind::Foreign,
        Kind::ConflictCopy,
        Kind::WrongCase,
        Kind::HalfRenamed,
        Kind::CaseClash,
        Kind::Misnamed,
        Kind::InTransit,
        Kind::Alarm,
        Kind::Invalid,
        Kind::FormerMember,
        Kind::OtherBranch,
        Kind::NewerConfig,
        Kind::NotHere,
        Kind::Unreadable,
        Kind::Unfinished,
        Kind::Cycle,
        Kind::Detached,
        Kind::Unreached,
        Kind::LeftoverFolder,
        Kind::OrphanBlocks,
        Kind::Missing,
        Kind::HeaderMissing,
        Kind::BlocksMissing,
        Kind::ExtraBlocks,
        Kind::BlockMismatch,
        Kind::UploadPart,
        Kind::Kept,
        Kind::PendingRequest,
        Kind::AnsweredRequest,
        Kind::NewerRequest,
    ];

    /// For scripts and for the command line.
    pub fn name(self) -> &'static str {
        match self {
            Kind::Tmp => "tmp",
            Kind::Foreign => "foreign",
            Kind::ConflictCopy => "conflict-copy",
            Kind::WrongCase => "wrong-case",
            Kind::HalfRenamed => "half-renamed",
            Kind::CaseClash => "case-clash",
            Kind::Misnamed => "misnamed",
            Kind::InTransit => "in-transit",
            Kind::Alarm => "alarm",
            Kind::Invalid => "invalid",
            Kind::FormerMember => "former-member",
            Kind::OtherBranch => "other-branch",
            Kind::NewerConfig => "newer-config",
            Kind::NotHere => "not-here",
            Kind::Unreadable => "unreadable",
            Kind::Unfinished => "unfinished",
            Kind::Cycle => "cycle",
            Kind::Detached => "detached",
            Kind::Unreached => "unreached",
            Kind::LeftoverFolder => "leftover-folder",
            Kind::OrphanBlocks => "orphan-blocks",
            Kind::Missing => "missing",
            Kind::HeaderMissing => "header-missing",
            Kind::BlocksMissing => "blocks-missing",
            Kind::ExtraBlocks => "extra-blocks",
            Kind::BlockMismatch => "block-mismatch",
            Kind::UploadPart => "upload-part",
            Kind::Kept => "kept",
            Kind::PendingRequest => "pending-request",
            Kind::AnsweredRequest => "answered-request",
            Kind::NewerRequest => "newer-request",
        }
    }

    /// Whether it is about a name that differs from the right one only in
    /// case. These are shown apart from the others.
    pub fn is_about_case(self) -> bool {
        let kinds = [
            Kind::WrongCase,
            Kind::HalfRenamed,
            Kind::CaseClash,
            Kind::Misnamed,
        ];
        kinds.contains(&self)
    }

    /// Whether it only says that the check saw less than everything, that
    /// syncing is not over, or what a human may want to know. Nothing is
    /// wrong by that alone, and nobody has to look at it.
    pub fn is_note(self) -> bool {
        let notes = [
            Kind::InTransit,
            Kind::NewerConfig,
            Kind::NotHere,
            Kind::Unreadable,
            Kind::Unfinished,
            Kind::Missing,
            Kind::PendingRequest,
            Kind::NewerRequest,
        ];
        notes.contains(&self)
    }
}

/// What [`Storage::repair`] can do about a finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fix {
    /// Nothing: a human has to look at it, or time will tell.
    None,
    /// It gives a name back that is proven to be the right one. Nothing is
    /// deleted or replaced, so nobody has to be asked.
    Safe,
    /// It deletes something, so only after a human has agreed.
    Consent,
}

#[derive(Debug)]
pub struct Finding {
    pub kind: Kind,
    /// The path by names inside the storage, if they are known.
    pub path: Option<String>,
    /// The path in the folder of the storage. For [`Kind::Kept`] and
    /// [`Kind::Unfinished`] it is in the local data of this device.
    pub disk_path: String,
    pub detail: String,
    /// `false` if something that could not be read may explain it.
    pub is_certain: bool,
    /// It can be a part of something healthy whose rest is still on its way.
    /// So [`Storage::repair`] takes it only after it has looked so for a
    /// month, and this many days are left at least. It takes several looks:
    /// see the module `waiting`.
    pub days_left: Option<u64>,
    /// What is waited for, if anything.
    awaits: Option<Sight>,
    target: Target,
}

impl Finding {
    fn new(kind: Kind, disk_path: String, detail: String, target: Target) -> Finding {
        Finding {
            kind,
            path: None,
            disk_path,
            detail,
            is_certain: true,
            days_left: None,
            awaits: None,
            target,
        }
    }

    pub fn fix(&self) -> Fix {
        match self.target {
            Target::None => Fix::None,
            Target::Rename { .. } => Fix::Safe,
            // What explains it may only be late.
            _ if !self.is_certain || self.days_left.is_some() => Fix::None,
            _ => Fix::Consent,
        }
    }

    /// Whether it can be a part of something healthy that is still arriving.
    /// That stays so when it is offered: tell the human before asking.
    pub fn may_be_late(&self) -> bool {
        self.awaits.is_some()
    }
}

/// What to do for a finding, with what shows that nothing has changed since.
#[derive(Debug)]
enum Target {
    None,
    /// `disk_path` is no part of the storage, and is deleted.
    Litter,
    /// `disk_path` is deleted while the storage has the same without it. Also
    /// only after waiting: what is there now may be about to be replaced, and
    /// then this is the only one.
    Copy,
    /// `disk_path` is deleted if it is still what was waited for.
    Late(Sight),
    /// `disk_path` gets the name `right`. With `hash`, only if the header
    /// there is still the one that proved it.
    Rename {
        right: String,
        hash: Option<[u8; 32]>,
    },
    Refused {
        dir: Dir,
        problem: Problem,
    },
    /// With the length of all blocks that are there.
    Tail {
        dir: Dir,
        item: Item,
        stored: u64,
    },
    Upload {
        dir: Dir,
        item: Item,
        stored: u64,
    },
    Blocks {
        file_id: [u8; 16],
        len: u64,
    },
    Folder {
        dir_id: [u8; 16],
    },
    Kept,
    /// The file of a request is deleted, if it is still the one that was
    /// looked at; without a hash, if it is still too long to be read.
    Request {
        stem: String,
        hash: Option<[u8; 32]>,
    },
}

#[derive(Debug)]
pub struct Report {
    pub findings: Vec<Finding>,
    /// `false` if something could not be read. Then what looks unreachable or
    /// unused may belong to that.
    pub is_complete: bool,
}

/// What an entry that is not shown leads to.
enum Behind {
    /// Its metadata was opened: a file or a link.
    Plain,
    /// A member signed that it is no directory, but it could not be opened.
    Signed,
    Folder([u8; 16]),
    /// It could be any directory.
    Unknown,
}

/// What the header of an entry says about the name it was found under.
enum Named {
    /// It opens under this name, which differs from the one it was found
    /// under at most in case.
    Right {
        name: String,
        /// Of the directory, if it is the entry of one.
        dir_id: Option<[u8; 16]>,
    },
    /// A member has signed it for this directory, but its name was not
    /// looked for, and this is why.
    Hidden(EntryKind, &'static str),
    Unrelated,
}

impl Searched {
    /// The way to write `name` in another case whose hash is `hash`, if there
    /// is one; or why it was not looked for.
    fn name(&mut self, name: &str, hash: &[u8; 32]) -> Result<Option<String>, &'static str> {
        let key = (*hash, name.to_ascii_lowercase());
        if let Some(found) = self.found.get(&key) {
            return Ok(found.clone());
        }
        let letters = name.bytes().filter(u8::is_ascii_alphabetic).count() as u32;
        if letters > MOST_LETTERS {
            return Err(MISNAMED);
        }
        if self.missed.contains(hash) || self.left < 1 << letters {
            return Err(NOT_SEARCHED);
        }
        self.left -= 1 << letters;
        let found = in_another_case(name, hash);
        if found.is_none() {
            self.missed.insert(*hash);
        }
        self.found.insert(key, found.clone());
        Ok(found)
    }
}

#[cfg(test)]
thread_local! {
    /// How many ways to write a name this thread has tried.
    static TRIED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The way to write `name` in another case whose hash is `hash`, if there is
/// one. The name of an entry is base64url, so its case is data, and only the
/// hash in the header says what it was.
fn in_another_case(name: &str, hash: &[u8; 32]) -> Option<String> {
    let lower = name.to_ascii_lowercase().into_bytes();
    let letters = lower.iter().enumerate();
    let letters: Vec<_> = letters.filter(|(_, b)| b.is_ascii_lowercase()).collect();
    assert!(letters.len() <= MOST_LETTERS as usize);
    #[cfg(test)]
    TRIED.set(TRIED.get() + (1 << letters.len()));
    let mut written = lower.clone();
    for upper in 0..1u32 << letters.len() {
        for (bit, (at, letter)) in letters.iter().enumerate() {
            written[*at] = match upper >> bit & 1 {
                1 => letter.to_ascii_uppercase(),
                _ => **letter,
            };
        }
        if *Sha256::digest(&written) == *hash {
            return Some(String::from_utf8(written).expect("ASCII letters were changed"));
        }
    }
    None
}

struct Scan {
    /// For comparing copies.
    budget: Budget,
    findings: Vec<Finding>,
    /// Directories the root leads to.
    seen: BTreeSet<[u8; 16]>,
    /// Files that the header of some entry names, also one that is not shown,
    /// with the paths of these headers.
    claimed: BTreeMap<[u8; 16], Vec<String>>,
    /// Files that are not missing, see [`Storage::vouches`].
    vouched: BTreeSet<[u8; 16]>,
    /// Directories that were read, with their paths by names.
    listed: BTreeMap<[u8; 16], String>,
    /// Places of files under which something is that is not shown: directory
    /// and hash of the encrypted name.
    refused: BTreeSet<([u8; 16], [u8; 32])>,
    /// Headers that are no entries, such as a copy made by a sync client or
    /// a temporary file, with the file each names. One can be all that is
    /// left of an entry, or be on its way to becoming it.
    aside: BTreeMap<String, [u8; 16]>,
    /// Files beside the entries that cannot be parsed as a header. One can be
    /// a header that has arrived only in part, so no blocks are surely unused
    /// while it is there.
    unparsed: u64,
    /// Paths in another case, to be judged when every entry has been seen.
    cased: Vec<String>,
    searched: Searched,
    /// Directories whose entry is there but refused.
    held: BTreeSet<[u8; 16]>,
    /// Folders that no directory leads to, and those of them without entries.
    apart: BTreeSet<[u8; 16]>,
    empty: BTreeSet<[u8; 16]>,
    /// What this device has taken out of the storage before.
    kept: Vec<KeptFile>,
    /// Places where a directory or a file can be without the check seeing it.
    blind: u64,
}

impl Scan {
    fn new(budget: Budget, searched: Searched) -> Scan {
        Scan {
            budget,
            searched,
            findings: Vec::new(),
            seen: BTreeSet::new(),
            claimed: BTreeMap::new(),
            vouched: BTreeSet::new(),
            listed: BTreeMap::new(),
            refused: BTreeSet::new(),
            aside: BTreeMap::new(),
            unparsed: 0,
            cased: Vec::new(),
            held: BTreeSet::new(),
            apart: BTreeSet::new(),
            empty: BTreeSet::new(),
            kept: Vec::new(),
            blind: 0,
        }
    }

    fn add(&mut self, kind: Kind, path: Option<String>, disk_path: String, detail: String) {
        self.push(kind, path, disk_path, detail, Target::None);
    }

    fn push(
        &mut self,
        kind: Kind,
        path: Option<String>,
        disk_path: String,
        detail: String,
        target: Target,
    ) {
        self.findings.push(Finding {
            path,
            ..Finding::new(kind, disk_path, detail, target)
        });
    }

    /// Adds what may be a part of something healthy that is still arriving:
    /// it is not offered before `sight` has been seen for long enough.
    fn wait(
        &mut self,
        kind: Kind,
        path: Option<String>,
        disk_path: String,
        detail: String,
        (sight, target): (Sight, Target),
    ) {
        self.findings.push(Finding {
            path,
            awaits: Some(sight),
            ..Finding::new(kind, disk_path, detail, target)
        });
    }

    /// The header at `path` names this file, whoever wrote it.
    fn claim(&mut self, file_id: [u8; 16], path: &str) {
        self.claimed.entry(file_id).or_default().push(path.into());
    }

    /// The headers that name this file: those of entries, then others.
    fn headers_of(&self, file_id: &[u8; 16]) -> impl Iterator<Item = &String> {
        let entries = self.claimed.get(file_id).into_iter().flatten();
        let aside = self.aside.iter().filter(move |(_, id)| *id == file_id);
        entries.chain(aside.map(|(path, _)| path))
    }
}

/// Whether [`clatra_storage::Store`] could have written this file on the way
/// to replacing another.
pub(crate) fn is_aside(path: &str) -> bool {
    let name = last_name(path);
    let is_hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    name.strip_suffix(".tmp")
        .is_some_and(|random| random.len() == 16 && random.bytes().all(is_hex))
}

/// Whether the path is in the folder of some directory, where headers are.
fn is_among_entries(path: &str) -> bool {
    path.split('/').count() == 4 && path.starts_with("d/")
}

fn last_name(path: &str) -> &str {
    path.rsplit_once('/').map_or(path, |(_, name)| name)
}

fn join(dir: &str, name: &str) -> String {
    match dir {
        "" => name.to_string(),
        dir => format!("{dir}/{name}"),
    }
}

fn changed() -> Error {
    clatra_storage::Error::Changed.into()
}

fn refused(text: &'static str) -> Error {
    io::Error::new(ErrorKind::InvalidInput, text).into()
}

impl<D: Disk, L: Disk> Storage<D, L> {
    /// Reads every directory, so it takes a while; with `read_data` also every
    /// file. Nothing is changed, in the storage or in what this device
    /// remembers of entries: one seen only here is as new to the next listing
    /// as it was before.
    ///
    /// While syncing goes on, much of what is found is only late. This device
    /// writes down since when it has seen what may be late, see
    /// [`Finding::days_left`], and that a version it knows is in place again
    /// after another one was deleted by a repair; that is all that a check
    /// leaves behind.
    pub fn check(&mut self, read_data: bool) -> Result<Report, Error> {
        self.check_at(read_data, now_ms())
    }

    pub(crate) fn check_at(&mut self, read_data: bool, now: u64) -> Result<Report, Error> {
        // Entries are judged as in a listing, by those seen before them, but
        // only for the time of the check.
        let mut report = Trial::begin(self).storage.look_over(read_data, now)?;
        // Nothing, unless a rejection has ended.
        if let Err(e) = self.state.save() {
            let detail = format!("what was seen could not be written down: {e}");
            let folder = self.state.place().1.to_string();
            let finding = Finding::new(Kind::Unreadable, folder, detail, Target::None);
            report.findings.push(finding);
            report.is_complete = false;
        }
        Ok(report)
    }

    fn look_over(&mut self, read_data: bool, now: u64) -> Result<Report, Error> {
        let searched = std::mem::take(&mut self.searched);
        let mut scan = Scan::new(Budget::new(read_data), searched);
        scan.searched.left = MOST_TRIED;
        scan.searched.present.clear();
        if self.is_unfinished {
            // Blocks and headers can be halfway between two versions.
            scan.blind += 1;
            let journal = format!("{}/journal", State::<L>::dir(&self.config.vault_id));
            let detail = "changes of this device were interrupted and are not finished yet";
            scan.add(Kind::Unfinished, None, journal, detail.into());
        }
        match self.kept_files() {
            Ok(kept) => scan.kept = kept,
            Err(e) => {
                let detail = format!("what was kept on this device cannot be listed: {e}");
                scan.add(Kind::Unreadable, None, self.kept_folder(), detail);
            }
        }
        let top = self.changes.store().top()?;
        self.others(&mut scan, top);
        let configs = self.changes.store().configs()?;
        self.others(&mut scan, configs.other);
        let requests = self.changes.store().requests()?;
        self.others(&mut scan, requests.other);
        for stem in requests.items {
            self.check_request(&mut scan, stem)?;
        }
        // Before the entries, so that a header that comes meanwhile is seen.
        let blocks = self.changes.store().block_files()?;

        let mut dirs = vec![(self.root(), String::new())];
        while let Some((dir, path)) = dirs.pop() {
            if scan.seen.insert(*dir.id()) {
                self.check_dir(&mut scan, &dir, &path, read_data, &mut dirs)?;
            }
        }

        let store = self.changes.store();
        let folders = store.directories()?;
        self.others(&mut scan, folders.other);
        let mut apart = BTreeSet::from_iter(folders.items);
        apart.retain(|id| !scan.seen.contains(id));
        self.check_apart(&mut scan, apart)?;
        self.others(&mut scan, blocks.other);
        // Now every entry has been seen.
        for path in std::mem::take(&mut scan.cased) {
            self.judge_case(&mut scan, path);
        }
        for finding in &mut scan.findings {
            let named = scan.aside.get(&finding.disk_path);
            let is_deleted = matches!(
                finding.target,
                Target::Litter | Target::Copy | Target::Late(_)
            );
            if is_deleted && named.is_some_and(|file_id| !scan.claimed.contains_key(file_id)) {
                (finding.target, finding.awaits) = (Target::None, None);
                finding.detail = "no entry under this name, but the only header of a file: \
                                  deleting it would leave the content without a key"
                    .into();
            }
        }
        self.leave_what_another_names(&mut scan);
        for file_id in blocks.items {
            if scan.claimed.contains_key(&file_id) {
                continue;
            }
            // Those of a file this device knows are told with it.
            let is_known = self.state.memory().place_of(&file_id).is_some()
                && !self.state.is_rejected(&file_id);
            if is_known && !scan.vouched.contains(&file_id) {
                continue;
            }
            let blocks = BlockFile {
                file_id,
                sealed_len: self.sealed_len()?,
            };
            let len = store.blocks_len(&blocks)?;
            let disk_path = layout::blocks_path(&file_id);
            let aside = scan.aside.iter().find(|(_, named)| **named == file_id);
            if let Some((path, _)) = aside {
                let detail = format!("{len} bytes that only {path} names, which is no entry");
                scan.findings.push(Finding {
                    is_certain: false,
                    ..Finding::new(Kind::OrphanBlocks, disk_path, detail, Target::None)
                });
            } else {
                let detail = format!("{len} bytes that no entry names");
                let sight = sight("blocks", &[&file_id, &len.to_be_bytes()]);
                let target = Target::Blocks { file_id, len };
                scan.wait(Kind::OrphanBlocks, None, disk_path, detail, (sight, target));
            }
        }
        self.check_missing(&mut scan)?;

        for outcome in self.kept()? {
            let (path, detail) = match outcome {
                Outcome::Lost { name, path, .. } => {
                    let detail = format!(
                        "a change of this device to {name}.clh that another device overtook; \
                         this is its only copy"
                    );
                    (path, detail)
                }
                Outcome::Damaged { path } => (path, "a damaged journal of changes".into()),
                Outcome::Applied { .. } => continue,
            };
            scan.push(Kind::Kept, None, path, detail, Target::Kept);
        }
        if scan.searched.found.len() > MOST_KEPT {
            scan.searched = Searched::default();
        }
        self.searched = std::mem::take(&mut scan.searched);
        self.count_waiting(&mut scan, now);
        Ok(Report {
            findings: scan.findings,
            is_complete: scan.blind == 0,
        })
    }

    /// The end of a file, and an upload in parts, can be a part of another
    /// version or have got a name of their own: a header says so, wherever it
    /// is and whoever wrote it.
    fn leave_what_another_names(&self, scan: &mut Scan) {
        let mut findings = std::mem::take(&mut scan.findings);
        for finding in &mut findings {
            let (Target::Tail { dir, item, .. } | Target::Upload { dir, item, .. }) =
                &finding.target
            else {
                continue;
            };
            let own = layout::entry_path(dir.id(), item.disk_name());
            let file_id = item.entry.header.file_id;
            let other = scan.headers_of(&file_id).find(|path| **path != own);
            if let Some(other) = other {
                let text = format!("; {other} names the file too, so it is left");
                finding.detail.push_str(&text);
                (finding.target, finding.awaits) = (Target::None, None);
            }
        }
        scan.findings = findings;
    }

    /// Takes down what was seen that may only be half of what is coming, and
    /// says how long each is still to be left alone.
    fn count_waiting(&self, scan: &mut Scan, now: u64) {
        for finding in scan.findings.iter_mut().filter(|f| f.awaits.is_some()) {
            finding.is_certain = scan.blind == 0;
            // One of them can be a header that names the file.
            let kinds = [Kind::OrphanBlocks, Kind::ExtraBlocks, Kind::UploadPart];
            if kinds.contains(&finding.kind) {
                finding.is_certain &= scan.unparsed == 0;
            }
        }
        let (local, dir) = self.state.place();
        let before = Waiting::load(&local, dir);
        let mut waiting = before.as_ref().cloned().unwrap_or_default();
        let look = |is_certain| {
            let found = scan.findings.iter().filter(|f| f.is_certain == is_certain);
            found.filter_map(|f| f.awaits).collect::<Vec<_>>()
        };
        let (sure, unsure) = (look(true), look(false));
        waiting.look(&sure, &unsure, now);
        let noted = match before {
            Ok(before) if before == waiting => Ok(()),
            Ok(_) => waiting.save(&local, dir),
            Err(e) => Err(e),
        };
        for finding in &mut scan.findings {
            let Some(sight) = &finding.awaits else {
                continue;
            };
            finding.days_left = waiting.days_left(sight);
            // The check is still worth having. Without the note the waiting
            // only takes longer.
            if let Err(e) = &noted {
                let text = format!("; since when could not be written down here: {e}");
                finding.detail.push_str(&text);
            }
        }
    }

    /// Entries that this device knows and has not deleted, and that are not
    /// in the folder. Nothing in the format is left of a deleted entry, so
    /// whether another device has deleted it cannot be told; only that
    /// deleting takes the content too, if it was not interrupted.
    fn check_missing(&self, scan: &mut Scan) -> Result<(), Error> {
        let store = self.changes.store();
        let is_certain = scan.blind == 0 && scan.unparsed == 0;
        let mut gone = BTreeMap::<_, (u64, u64)>::new();
        let mut found = Vec::new();
        for known in self.state.memory().known() {
            let place = (known.parent_dir_id, known.enc_name_hash);
            if scan.vouched.contains(&known.file_id) || self.state.is_rejected(&known.file_id) {
                continue;
            }
            // What stands at its place now is told as what it is.
            if scan.refused.contains(&place) {
                continue;
            }
            let dir = scan.listed.get(&known.parent_dir_id);
            let of = match dir.map(String::as_str) {
                None => String::new(),
                Some("") => " in the top directory".into(),
                Some(dir) => format!(" in {dir}"),
            };
            let blocks = BlockFile {
                file_id: known.file_id,
                sealed_len: self.sealed_len()?,
            };
            if let Ok(len) = store.blocks_len(&blocks) {
                let mut detail = format!(
                    "{len} bytes of a file{of} that this device knows and has not deleted; its \
                     header is not here. Either is still on its way, the header or its deletion \
                     on another device, or somebody has taken the header away"
                );
                if let Some(path) = scan.headers_of(&known.file_id).next() {
                    let text = format!(
                        "; {path} names the file, but is older than what this device has seen or \
                         signed by nobody known here"
                    );
                    detail.push_str(&text);
                }
                found.push((layout::blocks_path(&known.file_id), detail));
                continue;
            }
            let folder = known.dir_id.map(|id| layout::directory_path(&id));
            if let (Some(id), Some(folder)) = (known.dir_id, folder)
                && scan.apart.contains(&id)
            {
                // With entries in it, it is told as a detached one.
                if scan.empty.contains(&id) {
                    let detail = format!(
                        "the empty folder of a directory{of} that this device knows and has not \
                         deleted; its entry is not here. Either is still on its way, the entry \
                         or its deletion on another device, or somebody has taken the entry away"
                    );
                    found.push((folder, detail));
                }
                continue;
            }
            // Below a directory that is gone itself, that one says it all.
            if dir.is_some() {
                let (files, dirs) = gone.entry(known.parent_dir_id).or_default();
                match known.dir_id {
                    Some(_) => *dirs += 1,
                    None => *files += 1,
                }
            }
        }
        for (dir_id, (files, dirs)) in gone {
            let count = |n: u64, one: &str, many: &str| match n {
                0 => None,
                1 => Some(format!("1 {one}")),
                n => Some(format!("{n} {many}")),
            };
            let what = [
                count(files, "file or link", "files or links"),
                count(dirs, "directory", "directories"),
            ];
            let what: Vec<_> = what.into_iter().flatten().collect();
            let detail = format!(
                "not here any more, though this device knows it and has not deleted it: {}. It \
                 looks like this after another device has deleted something, and also if the \
                 folder is not given whole. If nobody has deleted anything, look into the history \
                 of the sync service",
                what.join(" and ")
            );
            let path = match &*scan.listed[&dir_id] {
                "" => "/".to_string(),
                path => path.to_string(),
            };
            let folder = layout::directory_path(&dir_id);
            scan.findings.push(Finding {
                path: Some(path),
                is_certain,
                ..Finding::new(Kind::Missing, folder, detail, Target::None)
            });
        }
        for (path, detail) in found {
            scan.findings.push(Finding {
                is_certain,
                ..Finding::new(Kind::HeaderMissing, path, detail, Target::None)
            });
        }
        Ok(())
    }

    /// Paths that the listings of the storage could not place.
    fn others(&self, scan: &mut Scan, paths: Vec<String>) {
        for path in paths {
            let name = last_name(&path);
            if layout::is_in_transit(name) {
                // What it becomes is not known yet: a header, blocks, or
                // nothing of the storage.
                scan.blind += 1;
                let detail = match layout::is_not_downloaded(name) {
                    true => {
                        "stands for something that the sync client has not downloaded; have \
                             it keep the whole folder on this device"
                    }
                    false => "a sync client is still bringing this file",
                };
                scan.add(Kind::InTransit, None, path, detail.into());
                continue;
            }
            if let Some(count) = self.unread_folder(&path) {
                scan.blind += 1;
                let detail = format!(
                    "a folder that is none of the storage, with {count} files or folders in it; a \
                     sync client may have doubled one of the storage. Nothing in it is looked at"
                );
                scan.add(Kind::ConflictCopy, None, path, detail);
                continue;
            }
            // A header under another name still names its blocks.
            let named = self.entry_at(&path);
            if named.as_ref().is_some_and(|entry| self.vouches(entry)) {
                scan.vouched.extend(named.iter().map(|e| e.header.file_id));
            }
            let named = named.map(|entry| entry.header.file_id);
            if layout::is_renaming(name) && layout::renamed_path(&path).is_none() {
                // Not deleted either: it ends like one, and the place it would
                // belong to may be in another case itself.
                let detail = "ends like a file on its way to its name, but there is no such name";
                scan.add(Kind::Foreign, None, path, detail.into());
                continue;
            }
            if layout::is_renaming(name) || layout::is_ours_in_another_case(&path) {
                // Entries in such a folder are not listed, and such a header
                // is not opened. Blocks hide nothing.
                let right = layout::renamed_path(&path).unwrap_or(path.to_ascii_lowercase());
                let hides = ![".clb", ".clq"].iter().any(|ext| right.contains(ext));
                if named.is_none() && hides {
                    scan.blind += 1;
                }
                if let Some(file_id) = named {
                    scan.aside.insert(path.clone(), file_id);
                }
                // An entry says by itself whose it is; for the others every
                // entry has to be seen first.
                match is_among_entries(&path) {
                    true => self.judge_case(scan, path),
                    false => scan.cased.push(path),
                }
                continue;
            }
            match named {
                Some(file_id) => drop(scan.aside.insert(path.clone(), file_id)),
                None if is_among_entries(&path) => scan.unparsed += 1,
                None => {}
            }
            if layout::fits(&path) {
                let detail = "has a name of the storage, but is a file where a folder belongs or a \
                              folder where a file does";
                scan.push(Kind::Foreign, None, path, detail.into(), Target::Litter);
                continue;
            }
            self.judge_beside(scan, path);
        }
    }

    /// A file that has no name of the format. In the folders where headers,
    /// blocks and versions of the configuration are it can be one of them
    /// that a sync client has put aside, so its content is looked at.
    fn judge_beside(&self, scan: &mut Scan, path: String) {
        let (kind, what) = match is_aside(&path) {
            true => (Kind::Tmp, "left by an interrupted write"),
            false => (Kind::Foreign, "not a file of the storage"),
        };
        let copied = match kind {
            Kind::Tmp => Kind::Tmp,
            _ => Kind::ConflictCopy,
        };
        let same = |right: &str| format!("the same as {right}, which is there");
        let sight = self.sight_of(&path);
        let late = Target::Late(sight);
        let (kind, detail, target) = match path.split('/').collect::<Vec<_>>()[..] {
            ["d", _, _, _] => match self.beside(&path, &scan.budget) {
                Beside::Same(right) => (copied, same(&right), Target::Copy),
                Beside::Older(right) => {
                    let detail = format!("{what}, older than {right}, which is there");
                    (kind, detail, Target::Copy)
                }
                Beside::Version(version) => return self.tell_version(scan, path, &version),
                Beside::Unsigned => {
                    let detail =
                        format!("{what}: a header that nobody has signed who is known here");
                    (kind, detail, late)
                }
                Beside::Unparsed => {
                    let detail =
                        format!("{what}, or a copy of a header of which only a part has arrived");
                    (kind, detail, late)
                }
            },
            ["config", _] => match self.config_copy(&path) {
                ConfigCopy::Same(right) => (copied, same(&right), Target::Copy),
                ConfigCopy::Only(right) => {
                    let detail = format!(
                        "a version of the configuration under a name that is not its own; what \
                         belongs at {right} is not there"
                    );
                    return scan.add(copied, None, path, detail);
                }
                ConfigCopy::Unparsed => {
                    let detail = format!(
                        "{what}, or a copy of a version of the configuration of which only a part \
                         has arrived"
                    );
                    (kind, detail, late)
                }
            },
            ["request", _] => (kind, format!("{what}, or a copy of a request"), late),
            ["b", first, _] if first.len() == 2 => {
                let files = files_in_name(&path);
                if files.is_empty() {
                    let detail = format!("{what}, or blocks under another name");
                    (kind, detail, late)
                } else {
                    match self.compare_blocks(scan, &path, &files) {
                        Ok((detail, Target::Copy)) => (Kind::ConflictCopy, detail, Target::Copy),
                        Ok((detail, _)) => {
                            return scan.add(Kind::ConflictCopy, None, path, detail);
                        }
                        Err(NotRead) => {
                            let detail =
                                format!("a copy of the content of a file; {TOO_MUCH_TO_READ}");
                            return scan.add(Kind::ConflictCopy, None, path, detail);
                        }
                    }
                }
            }
            _ => {
                return scan.push(kind, None, path, what.into(), Target::Litter);
            }
        };
        scan.wait(kind, None, path, detail, (sight, target));
    }

    /// A header that a member has signed, beside the entries.
    fn tell_version(&self, scan: &mut Scan, path: String, version: &Version) {
        let h = &version.entry.header;
        let named = version.opened.as_ref().map(|(name, _)| name);
        let named = named.and_then(|name| {
            let dir = scan.listed.get(&h.parent_dir_id)?;
            Some(join(dir, name))
        });
        let (kind, why) = match is_aside(&path) {
            true => (Kind::Tmp, "left by an interrupted write"),
            false => (
                Kind::ConflictCopy,
                "a sync client puts one of two aside when two devices write at once",
            ),
        };
        let signed = match version.signer {
            Signer::Member => "a member has signed",
            Signer::Former => {
                "a former member has signed, before their access was taken away or after it,"
            }
        };
        let known = self.state.memory().known_file(&h.file_id);
        let mut detail = match (&version.in_place, known) {
            (Some(current), _) if current.header.file_id == h.file_id => format!(
                "another version of this entry, which {signed} ({why}): version {}, and {} is \
                 under the right name",
                h.version, current.header.version
            ),
            (Some(_), _) => format!("another entry of the same name, which {signed} ({why})"),
            (None, Some(known)) if known.version > h.version => format!(
                "an old version of an entry, which {signed}: version {}, and this device has seen \
                 version {}, which is not here. The sync client is behind, or somebody has put \
                 the old one back",
                h.version, known.version
            ),
            (None, _) => format!(
                "an entry that {signed} under a name that is not its own; there is none under \
                 the right one"
            ),
        };
        match (h.kind, &version.opened) {
            (EntryKind::File, _) if version.entry.leaves.is_empty() => {
                detail.push_str("; it is empty");
            }
            (EntryKind::File, _) => {
                let blocks = self.blocks_that_fit(&version.entry, &scan.budget);
                detail.push_str(&match blocks {
                    Ok(Some(blocks)) => format!("; its content is in {blocks}"),
                    Ok(None) => format!(
                        "; its content is not here, or not all of it{}",
                        self.tell_kept(&version.entry, &scan.kept, &scan.budget)
                    ),
                    Err(NotRead) => format!("; {TOO_MUCH_TO_READ}"),
                });
            }
            (_, Some((_, EntryMeta::Directory { dir_id, .. }))) => {
                scan.held.insert(*dir_id);
                let folder = layout::directory_path(dir_id);
                detail.push_str(&format!("; a directory is behind it, with {folder}"));
            }
            (EntryKind::Directory, _) => {
                scan.blind += 1;
                detail.push_str("; a directory is behind it");
            }
            (EntryKind::Symlink, _) => {}
        }
        scan.add(kind, named, path, detail);
    }

    /// Whether the path is the one that the header there says.
    fn is_entry(&self, path: &str) -> bool {
        let stem = last_name(path).strip_suffix(".clh");
        let bytes = self.changes.store().disk().read(path, MAX_ENTRY_LEN);
        let entry = bytes.ok().and_then(|bytes| EntryFile::decode(&bytes).ok());
        let place = entry.as_ref().zip(stem).zip(layout::id_of(path));
        place.is_some_and(|((entry, stem), dir_id)| {
            let threshold = self.config.shorten_threshold;
            entry.check_place(&dir_id, stem, threshold).is_ok()
        })
    }

    /// A file whose name is made of that of the blocks of one of `files`.
    fn compare_blocks(
        &self,
        scan: &Scan,
        path: &str,
        files: &[[u8; 16]],
    ) -> Result<(String, Target), NotRead> {
        for file_id in files {
            let own = layout::blocks_path(file_id);
            if self.have_same_content(&own, path, &scan.budget)? {
                let detail = format!("the same as {own}, which is there");
                return Ok((detail, Target::Copy));
            }
        }
        let headers = files.iter().flat_map(|file_id| scan.headers_of(file_id));
        let headers: Vec<_> = headers.collect();
        let mut fitting = None;
        for header in &headers {
            let bytes = self.changes.store().disk().read(header, MAX_ENTRY_LEN);
            let entry = bytes.ok().and_then(|bytes| EntryFile::decode(&bytes).ok());
            if let Some(entry) = entry
                && self.fits(&entry, path, &scan.budget)?
            {
                fitting = Some(header);
                break;
            }
        }
        let detail = match (fitting, headers.first()) {
            (Some(header), _) if self.is_entry(header) => format!(
                "the content that the entry {header} signs; what is under the right name is of \
                 another version"
            ),
            (Some(header), _) => format!("the content of the version in {header}"),
            (None, Some(header)) => format!(
                "a copy of the content of the file of {header}, of a version whose header is not \
                 here; or not all of it has arrived"
            ),
            (None, None) => "a copy of the content of a file that no header here names".into(),
        };
        Ok((detail, Target::None))
    }

    /// A path that would be of the format in another case, or that an
    /// interrupted repair has left on the way to its name: whether it is
    /// proven to belong to this storage, and so can get its name back. On the
    /// way is no proof: anybody can give a file such a name.
    fn judge_case(&self, scan: &mut Scan, path: String) {
        let disk = self.changes.store().disk();
        let on_the_way = layout::renamed_path(&path);
        let kind = match on_the_way {
            Some(_) => Kind::HalfRenamed,
            None => Kind::WrongCase,
        };
        let Some(mut right) = on_the_way.or_else(|| layout::in_right_case(&path)) else {
            return;
        };
        let mut hash = None;
        let is_proven = match right.split('/').collect::<Vec<_>>()[..] {
            ["config", _] => {
                let config = disk.read(&path, MAX_CONFIG_LEN).ok();
                let config = config.and_then(|bytes| Config::decode(&bytes).ok());
                config.is_some_and(|c| ConfigName::new(c.seq, &c.hash()).path() == right)
            }
            ["request", file] => {
                let stem = file.strip_suffix(".clq").expect("it fits the format");
                let bytes = disk.read(&path, MAX_REQUEST_LEN).unwrap_or_default();
                open_request(&bytes, &self.config.vault_id, stem).is_ok()
            }
            // By what is in it, itself perhaps in another case.
            ["d" | "b", _] => {
                let inside = disk.list(&path).unwrap_or_default();
                inside.iter().any(|(name, _)| {
                    let inner = format!("{path}/{name}");
                    let inner_right = format!("{right}/{name}");
                    let inner_right = layout::in_right_case(&inner_right).unwrap_or(inner_right);
                    match layout::id_of(&inner_right) {
                        Some(id) if right.starts_with("d/") => self.proves_folder(&inner, &id),
                        Some(id) => scan.claimed.contains_key(&id),
                        None => false,
                    }
                })
            }
            ["d", _, _] => layout::id_of(&right).is_some_and(|id| self.proves_folder(&path, &id)),
            ["b", _, _] => layout::id_of(&right).is_some_and(|id| scan.claimed.contains_key(&id)),
            ["d", _, _, file] => {
                let dir_id = layout::id_of(&right).expect("it fits the format");
                let stem = file.strip_suffix(".clh").expect("it fits the format");
                let bytes = disk.read(&path, MAX_ENTRY_LEN).unwrap_or_default();
                match self.true_name(&mut scan.searched, &dir_id, stem, &bytes) {
                    // What is on the way has its right name but for the end.
                    Named::Right { name, .. } if kind == Kind::HalfRenamed && name != stem => false,
                    Named::Right { name, dir_id: held } => {
                        self.claim_header(scan, &bytes, &path);
                        scan.held.extend(held);
                        right = layout::entry_path(&dir_id, &name);
                        hash = Some(Sha256::digest(&bytes).into());
                        true
                    }
                    Named::Hidden(entry_kind, detail) => {
                        self.claim_header(scan, &bytes, &path);
                        if entry_kind == EntryKind::Directory {
                            scan.blind += 1;
                        }
                        scan.add(Kind::Misnamed, None, path, detail.into());
                        return;
                    }
                    Named::Unrelated => false,
                }
            }
            // The folders of the storage itself: nothing in them says whose
            // they are.
            _ => false,
        };
        if right == path {
            // Only the form of its name says that it was an entry once, and
            // its header does not say which.
            let detail = "its name is that of an entry but for the case of some letters; \
                          nothing in it proves which entry, so it is left";
            scan.add(kind, None, path, detail.into());
            return;
        }
        // Where case is ignored, a rename replaces what has the name in
        // another case, so that is in the way too.
        match self.changes.store().in_the_way(&path, &right) {
            Ok(None) => {}
            Ok(Some(other)) => {
                let detail = format!(
                    "would be {right}, but {other} is there too; which of the two is of the \
                     storage is for a human to say"
                );
                scan.add(Kind::CaseClash, None, path, detail);
                return;
            }
            Err(_) => {
                let detail = format!("would be {right}, but its folder cannot be listed");
                scan.add(kind, None, path, detail);
                return;
            }
        }
        let (detail, target) = match (is_proven, kind) {
            (true, Kind::HalfRenamed) => (
                format!("a repair was interrupted on the way to {right}"),
                Target::Rename { right, hash },
            ),
            (true, _) => (
                format!("its name is {right}"),
                Target::Rename { right, hash },
            ),
            (false, Kind::HalfRenamed) => {
                let detail = format!(
                    "named as if on the way to {right}; nothing proves that it belongs to this \
                     storage, so it is left"
                );
                (detail, Target::None)
            }
            (false, _) => {
                let detail = format!(
                    "would be {right} but for the case of its name; nothing proves that it \
                     belongs to this storage, so it is left"
                );
                (detail, Target::None)
            }
        };
        scan.push(kind, None, path, detail, target);
    }

    /// A file with the name of a request.
    fn check_request(&self, scan: &mut Scan, stem: String) -> Result<(), Error> {
        let path = layout::request_path(&stem);
        let bytes = match self.changes.store().read_request(&stem) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) if e.kind() == ErrorKind::FileTooLarge => {
                let detail = "has the name of a request, but is longer than one can be";
                let target = Target::Request { stem, hash: None };
                scan.push(Kind::Foreign, None, path, detail.into(), target);
                return Ok(());
            }
            bytes => bytes?,
        };
        let hash = Some(Sha256::digest(&bytes).into());
        let request = match open_request(&bytes, &self.config.vault_id, &stem) {
            Ok(request) => request,
            Err(clatra_core::FormatError::UnknownVersion(version)) => {
                let detail = format!("a request of version {version}, which a newer program reads");
                scan.add(Kind::NewerRequest, None, path, detail);
                return Ok(());
            }
            // It can be a request of which only a part has arrived.
            Err(clatra_core::FormatError::Malformed) => {
                let detail = "has the name of a request, but not the form of one; it may still \
                              be arriving";
                scan.add(Kind::Foreign, None, path, detail.into());
                return Ok(());
            }
            Err(e) => {
                let detail =
                    format!("has the name of a request, but is none for this storage: {e}");
                let target = Target::Request { stem, hash };
                scan.push(Kind::Foreign, None, path, detail, target);
                return Ok(());
            }
        };
        let fingerprint = fingerprint_groups(&request.fingerprint());
        match self.asks(&request.member_id()) {
            Asks::Answered => {
                let detail = format!("its keys, {fingerprint}, belong to a member by now");
                let target = Target::Request { stem, hash };
                scan.push(Kind::AnsweredRequest, None, path, detail, target);
            }
            Asks::Pending => {
                let detail = format!("somebody asks to be invited, with the keys {fingerprint}");
                scan.add(Kind::PendingRequest, None, path, detail);
            }
            Asks::FormerMember => {
                let detail = format!(
                    "a former member asks again, with the keys {fingerprint}; the request \
                     may be an old one that was put back"
                );
                scan.add(Kind::PendingRequest, None, path, detail);
            }
            Asks::Unknown => {
                let detail = format!(
                    "somebody asks to be invited, with the keys {fingerprint}; it may be a \
                     former member, since not every version of the configuration is here"
                );
                scan.add(Kind::PendingRequest, None, path, detail);
            }
        }
        Ok(())
    }

    /// Whether a folder holds an entry that a member has signed for the
    /// directory `dir_id`. An empty folder proves nothing.
    fn proves_folder(&self, folder: &str, dir_id: &[u8; 16]) -> bool {
        let disk = self.changes.store().disk();
        let files = disk.list(folder).unwrap_or_default();
        // Under whatever name: it too can be in another case.
        files.iter().any(|(file, kind)| {
            // Or on its way to its name.
            let lower = file.to_ascii_lowercase();
            let is_header =
                *kind == NodeKind::File && (lower.ends_with(".clh") || lower.ends_with(".clr"));
            let bytes = is_header.then(|| disk.read(&format!("{folder}/{file}"), MAX_ENTRY_LEN));
            let bytes = bytes.and_then(Result::ok);
            bytes.is_some_and(|bytes| self.signed_for(dir_id, &bytes).is_some())
        })
    }

    /// The entry in these bytes, if a member has signed it for the directory
    /// `dir_id`. Its name is not looked at.
    fn signed_for(&self, dir_id: &[u8; 16], bytes: &[u8]) -> Option<EntryFile> {
        let entry = EntryFile::decode(bytes).ok()?;
        let h = &entry.header;
        let signer = self.config.members.iter().find(|m| m.id() == h.signer)?;
        let key = &signer.verifying_key;
        let is_signed = verify_header(h, &self.config.vault_id, &entry.signature, key).is_ok();
        (is_signed && h.parent_dir_id == *dir_id).then_some(entry)
    }

    /// The name that an entry found under `stem` in the folder of `dir_id`
    /// has by its own header, if the two differ at most in case.
    fn true_name(
        &self,
        searched: &mut Searched,
        dir_id: &[u8; 16],
        stem: &str,
        bytes: &[u8],
    ) -> Named {
        // Before any searching: a member has put it into this directory.
        let Some(entry) = self.signed_for(dir_id, bytes) else {
            return Named::Unrelated;
        };
        let h = &entry.header;
        let name = match &entry.long_name {
            // The header says it.
            Some(full) => shorten(full, self.config.shorten_threshold),
            // Only its extension or its folder is in another case.
            None if *Sha256::digest(stem) == h.enc_name_hash => Some(stem.to_string()),
            None if searched.present.contains_key(&(*dir_id, h.enc_name_hash)) => {
                searched.present.get(&(*dir_id, h.enc_name_hash)).cloned()
            }
            None => match searched.name(stem, &h.enc_name_hash) {
                Err(why) => return Named::Hidden(h.kind, why),
                Ok(name) => name,
            },
        };
        let Some(name) = name.filter(|name| name.eq_ignore_ascii_case(stem)) else {
            return Named::Unrelated;
        };
        let root = &self.me.root;
        match open_entry(&self.config, root, dir_id, &name, bytes) {
            Ok((_, _, meta)) => Named::Right {
                name,
                dir_id: match meta {
                    EntryMeta::Directory { dir_id, .. } => Some(dir_id),
                    _ => None,
                },
            },
            Err(_) => Named::Unrelated,
        }
    }

    /// The header at `path`, if one can be there.
    pub(crate) fn entry_at(&self, path: &str) -> Option<EntryFile> {
        is_among_entries(path).then(|| self.header_at(path))?
    }

    fn header_at(&self, path: &str) -> Option<EntryFile> {
        let bytes = self.changes.store().disk().read(path, MAX_ENTRY_LEN).ok()?;
        EntryFile::decode(&bytes).ok()
    }

    /// How much is in a folder where none of the storage belongs, if
    /// something is and it could be of the storage. The listings do not look
    /// into it.
    fn unread_folder(&self, path: &str) -> Option<usize> {
        if !path.contains('/') && !layout::is_doubled(path) {
            return None;
        }
        if layout::is_ours_in_another_case(path) || layout::is_renaming(last_name(path)) {
            return None;
        }
        let inside = self.changes.store().disk().list(path).ok()?;
        let names = inside.iter().map(|(name, _)| name);
        let count = names
            .filter(|name| !layout::is_of_a_sync_client(name))
            .count();
        (count > 0).then_some(count)
    }

    /// One directory that the root leads to.
    fn check_dir(
        &mut self,
        scan: &mut Scan,
        dir: &Dir,
        path: &str,
        read_data: bool,
        dirs: &mut Vec<(Dir, String)>,
    ) -> Result<(), Error> {
        let folder = layout::directory_path(dir.id());
        let listing = match self.list(dir) {
            Err(Error::Io(e)) => {
                scan.blind += 1;
                scan.add(Kind::Unreadable, Some(path.into()), folder, e.to_string());
                return Ok(());
            }
            listing => listing?,
        };
        for item in &listing.items {
            let key = (*dir.id(), item.entry.header.enc_name_hash);
            scan.searched.present.insert(key, item.disk_name.clone());
            let disk_path = layout::entry_path(dir.id(), &item.disk_name);
            let file_id = item.entry.header.file_id;
            scan.claim(file_id, &disk_path);
            // The listing has asked for more than [`Storage::vouches`] does:
            // a member has signed it, and it is what this device knows of the
            // file or newer. Anything else is among the problems.
            scan.vouched.insert(file_id);
        }
        let is_here = |problem: &Problem| !matches!(problem.why, Why::NotHere);
        if listing.problems.iter().all(is_here) {
            scan.listed.insert(*dir.id(), path.into());
        }
        for problem in &listing.problems {
            // A short name is the hash of the whole one.
            let whole = BASE64URL_NOPAD.decode(problem.disk_name.as_bytes());
            let whole = whole.ok().and_then(|hash| hash.try_into().ok());
            let hashes = [Some(Sha256::digest(&problem.disk_name).into()), whole];
            let places = hashes.into_iter().flatten().map(|hash| (*dir.id(), hash));
            scan.refused.extend(places);
        }
        for problem in listing.problems {
            let named = problem.name.as_deref().map(|name| join(path, name));
            let disk_path = layout::entry_path(dir.id(), &problem.disk_name);
            let (kind, detail) = match &problem.why {
                Why::Foreign => {
                    self.others(scan, vec![problem.disk_name]);
                    continue;
                }
                Why::NotHere => {
                    // Whatever is in it is late too, with all its blocks.
                    scan.blind += 1;
                    let detail = "the folder of this directory is not here yet";
                    let path = Some(path.into());
                    scan.add(Kind::NotHere, path, folder.clone(), detail.into());
                    continue;
                }
                Why::Alarm(alarm) => (Kind::Alarm, Error::Alarm(*alarm).to_string()),
                Why::Invalid(e) => (
                    Kind::Invalid,
                    format!("damaged, forged or not by a member ({e:?})"),
                ),
                Why::NewerConfig => (Kind::NewerConfig, Error::NewerConfig.to_string()),
                Why::FormerMember { is_known: true } => (
                    Kind::FormerMember,
                    "signed by a former member before the revocation; sign it again".into(),
                ),
                Why::FormerMember { is_known: false } => (
                    Kind::FormerMember,
                    "signed by a former member, and not seen here before the revocation; a human \
                     has to look at it, then sign it again or delete it"
                        .into(),
                ),
                Why::OtherBranch => (Kind::OtherBranch, Error::OtherBranch.to_string()),
                Why::Io(e) => (Kind::Unreadable, e.to_string()),
            };
            if matches!(problem.why, Why::Invalid(_))
                && (self.put_aside(scan, &disk_path, &problem.disk_name)
                    || self.misnamed(scan, dir, path, &problem)?)
            {
                continue;
            }
            let is_signed = !matches!(problem.why, Why::Invalid(_) | Why::Io(_));
            let mut detail = detail;
            let behind = self.look_behind(scan, dir, &problem.disk_name, is_signed);
            match behind {
                Behind::Plain | Behind::Signed => {}
                Behind::Folder(dir_id) => {
                    scan.held.insert(dir_id);
                    detail.push_str("; a directory is behind it");
                }
                Behind::Unknown => {
                    scan.blind += 1;
                    detail.push_str("; it may be a directory");
                }
            }
            // Deleting the entry of a directory would cut off all that is in
            // it, so only what is known to be none is offered. Of a former
            // member only what this device cannot vouch for: the rest is
            // signed again, not deleted.
            let is_offered = matches!(
                problem.why,
                Why::Alarm(_) | Why::Invalid(_) | Why::FormerMember { is_known: false }
            );
            let target = match behind {
                Behind::Plain if is_offered && problem.hash.is_some() => Target::Refused {
                    dir: dir.clone(),
                    problem,
                },
                _ => Target::None,
            };
            scan.push(kind, named, disk_path, detail, target);
        }
        for item in listing.items {
            let item_path = join(path, &item.name);
            let disk_path = layout::entry_path(dir.id(), item.disk_name());
            match item.meta.kind() {
                EntryKind::Directory => match self.enter(dir, &item) {
                    Ok(inner) => dirs.push((inner, item_path)),
                    Err(e) => {
                        scan.blind += 1;
                        scan.add(Kind::Unreadable, Some(item_path), disk_path, e.to_string());
                    }
                },
                EntryKind::File => {
                    let stored = self.check_blocks(scan, dir, &item, &item_path, read_data)?;
                    if item.name.starts_with(UNFINISHED) {
                        // Another device may be at it right now, and the file
                        // keeps its id when it gets its name.
                        let detail = "a part of a large file: it is still being stored, or that \
                                      was interrupted";
                        let sight = sight("upload", &[&item.hash, &stored.to_be_bytes()]);
                        let dir = dir.clone();
                        let target = Target::Upload { dir, item, stored };
                        let kind = Kind::UploadPart;
                        let detail = detail.to_string();
                        scan.wait(kind, Some(item_path), disk_path, detail, (sight, target));
                    }
                }
                EntryKind::Symlink => {}
            }
        }
        Ok(())
    }

    /// An entry that does not open under the name it was found: whether it is
    /// a copy that a sync client has put aside. What some of them add to a
    /// name, such as that of the device, leaves it a name of the format. A
    /// header under the name of another entry is no such copy: somebody has
    /// put it there.
    fn put_aside(&self, scan: &mut Scan, disk_path: &str, disk_name: &str) -> bool {
        let is_made_of = |stem: &str| disk_name.len() > stem.len() && disk_name.starts_with(stem);
        match self.beside(disk_path, &scan.budget) {
            Beside::Same(right) if is_made_of(last_name(&right).trim_end_matches(".clh")) => {
                let detail = format!("the same as {right}, which is there");
                scan.add(Kind::ConflictCopy, None, disk_path.into(), detail);
            }
            Beside::Version(version) if version.stem.as_deref().is_some_and(is_made_of) => {
                self.claim_entry(scan, &version.entry, disk_path);
                self.tell_version(scan, disk_path.into(), &version);
            }
            _ => return false,
        }
        true
    }

    /// Takes down that there is a header at `path` which names its file, and
    /// whether that shows that the file is not missing.
    fn claim_entry(&self, scan: &mut Scan, entry: &EntryFile, path: &str) {
        scan.claim(entry.header.file_id, path);
        if self.vouches(entry) {
            scan.vouched.insert(entry.header.file_id);
        }
    }

    /// The same for the bytes of a header.
    fn claim_header(&self, scan: &mut Scan, bytes: &[u8], path: &str) {
        if let Ok(entry) = EntryFile::decode(bytes) {
            self.claim_entry(scan, &entry, path);
        }
    }

    /// An entry that does not open under the name it was found: whether it is
    /// one of this directory whose name was changed in case. Then it is
    /// reported as that, and `true` is returned.
    fn misnamed(
        &self,
        scan: &mut Scan,
        dir: &Dir,
        path: &str,
        problem: &Problem,
    ) -> Result<bool, Error> {
        let store = self.changes.store();
        let Ok(bytes) = store.read_entry(dir.id(), &problem.disk_name) else {
            return Ok(false);
        };
        let disk_path = layout::entry_path(dir.id(), &problem.disk_name);
        match self.true_name(&mut scan.searched, dir.id(), &problem.disk_name, &bytes) {
            // Its name is right; something else is wrong with it.
            Named::Right { name, .. } if name == problem.disk_name => Ok(false),
            Named::Right { name, dir_id } => {
                self.claim_header(scan, &bytes, &disk_path);
                // Nothing leads into it until it has its name back.
                scan.held.extend(dir_id);
                let right = layout::entry_path(dir.id(), &name);
                let plain = open_entry(&self.config, &self.me.root, dir.id(), &name, &bytes);
                let named = plain.ok().map(|(_, plain, _)| join(path, &plain));
                if let Some(other) = store.in_the_way(&disk_path, &right)? {
                    let detail = format!(
                        "would be {right}, but {other} is there too; one of the two was put \
                         there"
                    );
                    scan.add(Kind::CaseClash, named, disk_path, detail);
                    return Ok(true);
                }
                let detail = format!("its name is {right}");
                let hash = Some(Sha256::digest(&bytes).into());
                let target = Target::Rename { right, hash };
                scan.push(Kind::WrongCase, named, disk_path, detail, target);
                Ok(true)
            }
            Named::Hidden(kind, detail) => {
                self.claim_header(scan, &bytes, &disk_path);
                // Signed, so what it says of itself can be believed.
                if kind == EntryKind::Directory {
                    scan.blind += 1;
                }
                scan.add(Kind::Misnamed, None, disk_path, detail.into());
                Ok(true)
            }
            Named::Unrelated => Ok(false),
        }
    }

    /// The name and the metadata of an entry, also of one that is refused, as
    /// far as any key this device has opens it. That a directory is among its
    /// own ancestors does not matter here.
    fn open_any(&self, dir: &Dir, disk_name: &str, bytes: &[u8]) -> Option<(String, EntryMeta)> {
        let found = match self.find(dir, disk_name) {
            Ok(Some(found)) => found,
            Err(Error::FormerMember) => self.open_former(dir, disk_name, bytes).ok()?.0,
            Err(Error::OtherBranch) => self.open_other(dir, disk_name, bytes).ok()?.0,
            _ => {
                let root = &self.me.root;
                let opened = open_entry(&self.config, root, dir.id(), disk_name, bytes);
                let (_, name, meta) = opened.ok()?;
                return Some((name, meta));
            }
        };
        Some((found.1, found.2))
    }

    /// Looks into an entry that is not shown: which file it claims, and which
    /// folder is behind it. `is_signed` if a member is known to have written
    /// its header.
    fn look_behind(&self, scan: &mut Scan, dir: &Dir, disk_name: &str, is_signed: bool) -> Behind {
        let store = self.changes.store();
        let Ok(bytes) = store.read_entry(dir.id(), disk_name) else {
            return Behind::Unknown;
        };
        let Ok(entry) = EntryFile::decode(&bytes) else {
            return Behind::Unknown;
        };
        // Also if it is forged: blocks are deleted only if nothing names them.
        let path = layout::entry_path(dir.id(), disk_name);
        self.claim_entry(scan, &entry, &path);
        match self.open_any(dir, disk_name, &bytes) {
            Some((_, EntryMeta::Directory { dir_id, .. })) => Behind::Folder(dir_id),
            Some(_) => Behind::Plain,
            None if is_signed && entry.header.kind != EntryKind::Directory => Behind::Signed,
            None => Behind::Unknown,
        }
    }

    fn check_blocks(
        &mut self,
        scan: &mut Scan,
        dir: &Dir,
        item: &Item,
        path: &str,
        read_data: bool,
    ) -> Result<u64, Error> {
        let Some(blocks) = self.blocks_of(item)? else {
            return Ok(0);
        };
        let disk_path = layout::blocks_path(&blocks.file_id);
        let signed = stored_len(&blocks, item.entry.header.plain_len);
        let stored = match self.changes.store().blocks_len(&blocks) {
            // An empty file needs none.
            Err(e) if e.kind() == ErrorKind::NotFound => 0,
            Err(e) => {
                scan.add(
                    Kind::Unreadable,
                    Some(path.into()),
                    disk_path,
                    e.to_string(),
                );
                return Ok(0);
            }
            Ok(len) => len,
        };
        if stored < signed {
            let kept = self.tell_kept(&item.entry, &scan.kept, &scan.budget);
            let detail = format!("{stored} of {signed} bytes are here{kept}");
            scan.add(Kind::BlocksMissing, Some(path.into()), disk_path, detail);
            return Ok(stored);
        }
        let mut is_ours = true;
        if read_data {
            match self.bad_blocks(item) {
                Ok(bad) => {
                    is_ours = bad.is_empty();
                    if let Some(first) = bad.first() {
                        let detail = format!(
                            "{} blocks, the first is block {first}; an alarm if syncing is over",
                            bad.len()
                        );
                        let disk_path = disk_path.clone();
                        scan.add(Kind::BlockMismatch, Some(path.into()), disk_path, detail);
                    }
                }
                // The other files are still worth reading.
                Err(e) => {
                    let disk_path = disk_path.clone();
                    scan.add(
                        Kind::Unreadable,
                        Some(path.into()),
                        disk_path,
                        e.to_string(),
                    );
                }
            }
        }
        if stored > signed && is_ours {
            let detail = format!(
                "{} bytes after the end of the file: left by an interrupted write, or of a newer \
                 version whose header is not here yet",
                stored - signed
            );
            let sight = sight("tail", &[&item.hash, &stored.to_be_bytes()]);
            let target = Target::Tail {
                dir: dir.clone(),
                item: item.clone(),
                stored,
            };
            let path = Some(path.into());
            scan.wait(Kind::ExtraBlocks, path, disk_path, detail, (sight, target));
        } else if stored > signed {
            let detail = format!(
                "{} bytes after the end of the file, and what is before them is not of this \
                 version either",
                stored - signed
            );
            scan.add(Kind::ExtraBlocks, Some(path.into()), disk_path, detail);
        }
        Ok(stored)
    }

    /// Reads a whole file; returns the blocks that do not belong to it.
    fn bad_blocks(&self, item: &Item) -> Result<Vec<u64>, Error> {
        let content = self.open_file(item)?;
        let mut bad = Vec::new();
        for index in 0..content.size().div_ceil(BLOCK_SIZE as u64) {
            match self.read(&content, index * BLOCK_SIZE as u64, BLOCK_SIZE) {
                // It is the content of somebody's file.
                Ok(mut plain) => plain.fill(0),
                Err(Error::BlockMismatch | Error::BlocksMissing) => bad.push(index),
                Err(e) => return Err(e),
            }
        }
        Ok(bad)
    }

    /// Folders that the root does not lead to. Their entries are read but
    /// never judged by the memory: nothing says that they are in effect.
    fn check_apart(&self, scan: &mut Scan, apart: BTreeSet<[u8; 16]>) -> Result<(), Error> {
        let store = self.changes.store();
        scan.apart.clone_from(&apart);
        // The folder in which the entry of a directory is, and its name.
        let mut parents = BTreeMap::new();
        let mut entries = BTreeMap::new();
        for id in &apart {
            let dir = Dir { ids: vec![*id] };
            let found = match store.entries(id) {
                Err(e) => {
                    scan.blind += 1;
                    let folder = layout::directory_path(id);
                    scan.add(Kind::Unreadable, None, folder, e.to_string());
                    continue;
                }
                Ok(found) => found,
            };
            let mut count = 0u64;
            for disk_name in &found.items {
                let bytes = match store.read_entry(id, disk_name) {
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    bytes => bytes,
                };
                count += 1;
                let entry = bytes.as_ref().ok().map(|bytes| EntryFile::decode(bytes));
                let (Ok(bytes), Some(Ok(entry))) = (bytes, entry) else {
                    scan.blind += 1;
                    continue;
                };
                // Blocks it names must not look unused, whatever it is.
                let path = layout::entry_path(id, disk_name);
                self.claim_entry(scan, &entry, &path);
                match self.open_any(&dir, disk_name, &bytes) {
                    Some((name, EntryMeta::Directory { dir_id, .. })) => {
                        if apart.contains(&dir_id) {
                            parents.entry(dir_id).or_insert((*id, name));
                        }
                    }
                    Some(_) => {}
                    None => scan.blind += 1,
                }
            }
            // Each is a finding of its own: agreeing to remove the folder
            // says nothing about the files in it. Before any folder is
            // judged: an entry among them can hold one.
            let files = found.other.len();
            self.others(scan, found.other);
            entries.insert(*id, (count, files));
        }

        let mut placed = BTreeSet::new();
        for start in &apart {
            let mut way = Vec::new();
            let mut id = *start;
            // Up to the folder that no other one leads to, or round a cycle.
            let cycle = loop {
                if let Some(at) = way.iter().position(|on_way| *on_way == id) {
                    break Some(way.split_off(at));
                }
                if !placed.insert(id) {
                    break None;
                }
                way.push(id);
                match parents.get(&id) {
                    Some((parent, _)) => id = *parent,
                    None => break None,
                }
            };
            let Some(cycle) = cycle else { continue };
            // From the outside in, as a path reads.
            let names = cycle.iter().rev().map(|id| &*parents[id].1);
            let names: Vec<_> = names.collect();
            let detail = match names[..] {
                [name] => format!("a directory contains itself: {name}"),
                _ => format!(
                    "{} directories contain each other: {} is in {}",
                    cycle.len(),
                    names.join(" is in "),
                    names[0]
                ),
            };
            let folder = layout::directory_path(&cycle[0]);
            scan.add(Kind::Cycle, None, folder, detail);
        }

        for (id, (count, files)) in entries {
            if parents.contains_key(&id) || scan.held.contains(&id) {
                continue;
            }
            let is_known = self.state.memory().parent_of(&id).is_some();
            let disk_path = layout::directory_path(&id);
            if count == 0 {
                scan.empty.insert(id);
                // Of a directory this device knows it is told with that.
                if !is_known {
                    let inside = match files {
                        0 => "an empty folder".to_string(),
                        n => format!("a folder with {n} files that are not of the storage"),
                    };
                    let detail = format!(
                        "{inside} that no directory leads to; a new directory that is still \
                         syncing looks the same"
                    );
                    let sight = sight("folder", &[&id]);
                    let target = Target::Folder { dir_id: id };
                    let kind = Kind::LeftoverFolder;
                    scan.wait(kind, None, disk_path, detail, (sight, target));
                }
                continue;
            }
            let (kind, mut detail) = match scan.blind {
                0 => (
                    Kind::Detached,
                    format!("{count} entries that no directory leads to"),
                ),
                _ => (
                    Kind::Unreached,
                    format!(
                        "{count} entries that no directory was seen to lead to; its directory \
                         may be behind what could not be read"
                    ),
                ),
            };
            if is_known {
                detail.push_str("; this device knows its directory and has not deleted it");
            }
            scan.findings.push(Finding {
                is_certain: scan.blind == 0,
                ..Finding::new(kind, disk_path, detail, Target::None)
            });
        }
        Ok(())
    }

    /// Does what [`Finding::fix`] says, after a human has agreed.
    /// `InvalidInput` if there is nothing to do or something else has to be
    /// done first, `Changed` if the finding is no longer as it was shown.
    ///
    /// Whatever has content is kept on this device before it is deleted, and
    /// returned: see [`Storage::kept_files`]. If it cannot be kept, nothing is
    /// deleted. With a version that is refused its content is kept too, but
    /// not deleted.
    pub fn repair(&mut self, finding: &Finding) -> Result<Vec<KeptFile>, Error> {
        if finding.fix() == Fix::None {
            return Err(refused("nothing can be repaired here"));
        }
        let path = finding.disk_path.clone();
        let done = |()| Vec::new();
        match &finding.target {
            Target::None => Ok(Vec::new()),
            Target::Rename { right, hash } => {
                let store = self.changes.store();
                let found = &finding.disk_path;
                if let Some(hash) = hash {
                    let bytes = store.disk().read(found, MAX_ENTRY_LEN)?;
                    if *hash != *Sha256::digest(bytes) {
                        return Err(changed());
                    }
                }
                Ok(store.restore_name(found, right).map(done)?)
            }
            target @ (Target::Litter | Target::Copy | Target::Late(_)) => {
                let path = &finding.disk_path;
                let is_as_it_was = match target {
                    Target::Late(sight) => *sight == self.sight_of(path),
                    Target::Copy => self.is_still_a_copy(path),
                    _ => true,
                };
                if !is_as_it_was {
                    return Err(changed());
                }
                // It may have become the only header of a file since.
                if let Some(entry) = self.entry_at(path)
                    && self.claim_on(&entry.header.file_id, false, None)? != Some(true)
                {
                    return Err(changed());
                }
                let disk = self.changes.store().disk();
                // A folder goes only if it is empty.
                let (what, len) = match disk.list(path) {
                    Ok(_) => (Vec::new(), None),
                    Err(_) => (vec![Taken::whole(path)], Some(disk.len(path)?)),
                };
                self.keeping(&what, |s| {
                    match s.changes.store().remove_other_as_long(path, len)? {
                        true => Ok(()),
                        false => Err(changed()),
                    }
                })
            }
            Target::Refused { dir, problem } => {
                // Its content stays in the storage, but only until a sync
                // client brings that of the version this device knows.
                let mut what: Vec<_> = self.content_of(&path)?.into_iter().collect();
                what.push(Taken::whole(path));
                self.keeping(&what, |s| s.discard(dir, problem))
            }
            Target::Tail { dir, item, stored } => {
                let current = self.current_as_long(dir, item, *stored)?;
                if !self.bad_blocks(&current)?.is_empty() {
                    let text = "the blocks before the end are of another version of the file, so \
                                the end may be a part of that one";
                    return Err(refused(text));
                }
                let blocks = self.blocks_of(&current)?.ok_or(Error::NotAFile)?;
                let signed = stored_len(&blocks, current.entry.header.plain_len);
                self.keeping(&[Taken::end(path, signed)], |s| {
                    s.cut_extra(dir, &current, *stored)
                })
            }
            Target::Upload { dir, item, stored } => {
                let current = self.current_as_long(dir, item, *stored)?;
                let blocks = layout::blocks_path(&item.entry.header.file_id);
                let what = match self.changes.store().disk().len(&blocks) {
                    Ok(_) => vec![Taken::whole(blocks), Taken::whole(path)],
                    // An empty file needs none.
                    Err(e) if e.kind() == ErrorKind::NotFound => vec![Taken::whole(path)],
                    Err(e) => return Err(e.into()),
                };
                self.keeping(&what, |s| s.remove_as_long(dir, &current, Some(*stored)))
            }
            Target::Blocks { file_id, len } => {
                self.keeping(&[Taken::whole(path)], |s| s.remove_unclaimed(file_id, *len))
            }
            Target::Folder { dir_id } => {
                let found = self.changes.store().entries(dir_id)?;
                if !found.items.is_empty() {
                    return Err(changed());
                }
                if !found.other.is_empty() {
                    let text = "files that are not of the storage are in the folder; each of \
                                them has to be agreed to and deleted first";
                    return Err(refused(text));
                }
                // Its directory may have arrived since: the folder is made
                // before the header.
                let known = self
                    .state
                    .memory()
                    .known()
                    .find(|k| k.dir_id == Some(*dir_id));
                if self.is_named(dir_id)? || self.is_in_effect(known.map(|k| k.file_id))? {
                    return Err(changed());
                }
                Ok(self.changes.store().remove_directory(dir_id).map(done)?)
            }
            Target::Kept => {
                self.keeping(&[Taken::local(path)], |s| s.remove_kept(&finding.disk_path))
            }
            Target::Request { stem, hash } => {
                let store = self.changes.store();
                let is_same = match (store.read_request(stem), hash) {
                    (Ok(bytes), Some(hash)) => *hash == *Sha256::digest(bytes),
                    (Err(e), None) => e.kind() == ErrorKind::FileTooLarge,
                    (Err(e), Some(_)) if e.kind() != ErrorKind::FileTooLarge => {
                        return Err(e.into());
                    }
                    _ => false,
                };
                match is_same {
                    true => self.keeping(&[Taken::whole(path)], |s| {
                        Ok(s.changes.store().remove_request(stem)?)
                    }),
                    false => Err(changed()),
                }
            }
        }
    }

    /// The entry as it is now, remembered as by any use of it. The check
    /// itself remembered nothing, and only an entry in effect is changed.
    fn current(&mut self, dir: &Dir, item: &Item) -> Result<Item, Error> {
        let current = self.get(dir, &item.name)?;
        match current.hash == item.hash {
            true => Ok(current),
            false => Err(changed()),
        }
    }

    /// The same, if as much of its blocks is stored as before, since more of
    /// them come before the header that names them, and if no other header
    /// names the file: one can have come since.
    fn current_as_long(&mut self, dir: &Dir, item: &Item, stored: u64) -> Result<Item, Error> {
        let current = self.current(dir, item)?;
        let blocks = self.blocks_of(&current)?.ok_or(Error::NotAFile)?;
        let len = self.stored(&blocks)?;
        let own = layout::entry_path(dir.id(), current.disk_name());
        let other = self.claim_on(&blocks.file_id, true, Some(&own))?;
        match len == stored && other == Some(false) {
            true => Ok(current),
            false => Err(changed()),
        }
    }

    /// Whether a file beside those of the storage is still the same as one of
    /// them, or older than it.
    fn is_still_a_copy(&self, path: &str) -> bool {
        let all = Budget::new(true);
        let is_same =
            |file_id| self.have_same_content(&layout::blocks_path(file_id), path, &all) == Ok(true);
        match path.split('/').next() {
            Some("d") => matches!(self.beside(path, &all), Beside::Same(_) | Beside::Older(_)),
            Some("config") => matches!(self.config_copy(path), ConfigCopy::Same(_)),
            _ => files_in_name(path).iter().any(is_same),
        }
    }

    /// Whether folders are there that the listings do not look into, or
    /// placeholders of any.
    fn has_hidden_folders(&self) -> Result<bool, Error> {
        let store = self.changes.store();
        let mut paths = store.top()?;
        paths.extend(store.directories()?.other);
        Ok(paths.iter().any(|path| {
            layout::is_ours_in_another_case(path)
                || layout::is_in_transit(last_name(path))
                || self.unread_folder(path).is_some()
        }))
    }

    /// Whether the entry of some directory names this folder, or one may that
    /// cannot be opened. Every folder is asked, read before or not.
    fn is_named(&self, dir_id: &[u8; 16]) -> Result<bool, Error> {
        let store = self.changes.store();
        if self.has_hidden_folders()? {
            return Ok(true);
        }
        for folder in store.directories()?.items {
            let dir = Dir { ids: vec![folder] };
            for name in store.entries(&folder)?.items {
                let bytes = match store.read_entry(&folder, &name) {
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    bytes => bytes?,
                };
                match self.open_any(&dir, &name, &bytes) {
                    Some((_, EntryMeta::Directory { dir_id: named, .. })) if named == *dir_id => {
                        return Ok(true);
                    }
                    Some(_) => {}
                    None => return Ok(true),
                }
            }
        }
        Ok(false)
    }

    /// Whether a header names the file: that of an entry, or with `aside`
    /// also one beside the entries, but not the one at `except`. `None` if it
    /// cannot be known, because something is not parsed or not listed. Keys
    /// are not needed for this, so every folder is asked, read before or not.
    fn claim_on(
        &self,
        file_id: &[u8; 16],
        aside: bool,
        except: Option<&str>,
    ) -> Result<Option<bool>, Error> {
        let (headers, is_known) = self.headers_naming(file_id, aside, except)?;
        Ok(match headers.is_empty() {
            true => is_known.then_some(false),
            false => Some(true),
        })
    }

    /// These headers, and whether there are no others for certain.
    pub(crate) fn headers_naming(
        &self,
        file_id: &[u8; 16],
        aside: bool,
        except: Option<&str>,
    ) -> Result<(Vec<EntryFile>, bool), Error> {
        let store = self.changes.store();
        let mut headers = Vec::new();
        let mut is_known = !self.has_hidden_folders()?;
        for dir_id in store.directories()?.items {
            let found = store.entries(&dir_id)?;
            for name in found.items {
                if except == Some(&layout::entry_path(&dir_id, &name)) {
                    continue;
                }
                let bytes = match store.read_entry(&dir_id, &name) {
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    bytes => bytes?,
                };
                match EntryFile::decode(&bytes) {
                    Ok(entry) if entry.header.file_id == *file_id => headers.push(entry),
                    Ok(_) => {}
                    Err(_) => is_known = false,
                }
            }
            for path in found.other {
                match self.header_at(&path) {
                    Some(entry) if entry.header.file_id == *file_id && aside => {
                        headers.push(entry);
                    }
                    Some(_) => {}
                    // It can be a header that has arrived only in part.
                    None => is_known = false,
                }
            }
        }
        Ok((headers, is_known))
    }

    /// Whether this device knows the entry, and nothing it would accept has
    /// taken its place. The check has judged by what it saw on its way; none
    /// of that is remembered.
    fn is_in_effect(&self, file_id: Option<[u8; 16]>) -> Result<bool, Error> {
        let memory = self.state.memory();
        let known = file_id.filter(|id| !self.state.is_rejected(id));
        let known = known.and_then(|id| Some((id, memory.place_of(&id)?)));
        let Some((file_id, (dir_id, name_hash))) = known else {
            return Ok(false);
        };
        let dir = Dir { ids: vec![dir_id] };
        let names = match self.changes.store().entries(&dir_id) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(true),
            names => names?.items,
        };
        for name in names {
            let Ok(Some((entry, _, meta, _))) = self.find(&dir, &name) else {
                continue;
            };
            let h = &entry.header;
            if h.enc_name_hash == name_hash && h.file_id != file_id {
                return Ok(memory.check(&entry, &meta).is_err());
            }
        }
        Ok(true)
    }

    /// Deletes blocks if still no header names them, and none could.
    fn remove_unclaimed(&self, file_id: &[u8; 16], len: u64) -> Result<(), Error> {
        let store = self.changes.store();
        // Seen since, and gone again.
        if self.is_in_effect(Some(*file_id))? {
            return Err(changed());
        }
        let blocks = BlockFile {
            file_id: *file_id,
            sealed_len: self.sealed_len()?,
        };
        if self.claim_on(file_id, true, None)? != Some(false) {
            return Err(changed());
        }
        self.check_stored(&blocks, len)?;
        Ok(store.remove_blocks(&blocks)?)
    }
}

/// A check in progress. However it ends, also in a panic, the device state
/// leaves the trial: otherwise nothing would be saved from then on, and
/// nobody would be told.
struct Trial<'a, D: Disk, L: Disk> {
    storage: &'a mut Storage<D, L>,
    notices: usize,
}

impl<'a, D: Disk, L: Disk> Trial<'a, D, L> {
    fn begin(storage: &'a mut Storage<D, L>) -> Trial<'a, D, L> {
        let notices = storage.notices.len();
        storage.state.begin_trial();
        Trial { storage, notices }
    }
}

impl<D: Disk, L: Disk> Drop for Trial<'_, D, L> {
    fn drop(&mut self) {
        self.storage.state.end_trial();
        // They belong to what was remembered only for the trial.
        self.storage.notices.truncate(self.notices);
    }
}

#[cfg(test)]
mod tests {
    use clatra_core::memory::Alarm;
    use clatra_storage::testing::TestDisk;

    use super::*;
    use crate::{
        Key,
        testing::{Person, Test, World, put_dir_at, put_dir_with_id},
        waiting::{MOST_AT_ONCE_MS, PERIOD_MS},
    };

    fn save(s: &mut Test<'_>, dir: &Dir, name: &str, content: &[u8]) -> Item {
        let mut edit = s.create_file(dir, name).unwrap();
        s.write(&mut edit, 0, content).unwrap();
        s.commit(&mut edit, 5, u64::MAX).unwrap()
    }

    fn mkdir(s: &mut Test<'_>, dir: &Dir, name: &str) -> Dir {
        let item = s.create_dir(dir, name, 3).unwrap();
        s.enter(dir, &item).unwrap()
    }

    fn second<'a>(world: &'a World, local: &'a TestDisk) -> Test<'a> {
        let key = world.identity();
        let offers = Storage::<_, &TestDisk>::offers(&world.disk, &Key::Identity(&key), None);
        Storage::accept_offer(&world.disk, local, offers.unwrap().remove(0)).unwrap()
    }

    /// What is found when it has looked the same for as long as it takes.
    fn check_after_waiting(s: &mut Test<'_>) -> Report {
        let start = now_ms();
        s.check_at(false, start).unwrap();
        s.check_at(false, start + MOST_AT_ONCE_MS).unwrap();
        s.check_at(false, start + PERIOD_MS).unwrap()
    }

    fn kinds(report: &Report) -> Vec<Kind> {
        let mut kinds: Vec<_> = report.findings.iter().map(|f| f.kind).collect();
        kinds.sort();
        kinds
    }

    fn only(report: &Report, kind: Kind) -> &Finding {
        let mut found = report.findings.iter().filter(|f| f.kind == kind);
        let finding = found.next().unwrap_or_else(|| panic!("{report:?}"));
        assert!(found.next().is_none(), "{report:?}");
        finding
    }

    fn blocks_of(s: &Test<'_>, item: &Item) -> BlockFile {
        s.blocks_of(item).unwrap().unwrap()
    }

    fn is_changed<T>(result: Result<T, Error>) -> bool {
        matches!(result, Err(Error::Storage(clatra_storage::Error::Changed)))
    }

    #[test]
    fn clean_storage_has_no_findings() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let dir = mkdir(&mut s, &root, "docs");
        let inner = mkdir(&mut s, &dir, "old");
        save(&mut s, &root, "a", b"1");
        save(&mut s, &dir, &"n".repeat(200), &[7; 70_000]);
        save(&mut s, &inner, "empty", b"");
        s.create_link(&inner, "link", "../a", 4).unwrap();
        let moved = s.get(&root, "a").unwrap();
        s.rename(&root, &moved, &inner, "b", 6).unwrap();
        for read_data in [false, true] {
            let report = s.check(read_data).unwrap();
            assert!(report.findings.is_empty(), "{report:?}");
            assert!(report.is_complete);
        }
    }

    #[test]
    fn cycle_of_two_devices_is_reported_once() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let a_dir = mkdir(&mut s, &root, "a");
        let b_dir = mkdir(&mut s, &root, "b");
        save(&mut s, &a_dir, "f", b"data");
        let local = TestDisk::new();
        let mut t = second(&world, &local);
        let a_item = s.get(&root, "a").unwrap();
        let b_item = t.get(&root, "b").unwrap();
        let a_seen = t.find_dir("a").unwrap();
        s.rename(&root, &a_item, &b_dir, "a", 1).unwrap();
        t.rename(&root, &b_item, &a_seen, "b", 1).unwrap();

        let report = s.check(true).unwrap();
        // The file in it is not counted as lost blocks.
        assert_eq!(kinds(&report), [Kind::Cycle]);
        let cycle = &report.findings[0];
        let detail = &cycle.detail;
        assert!(detail.starts_with("2 directories"), "{detail}");
        let is_named = detail.contains("a is in b is in a") || detail.contains("b is in a is in b");
        assert!(is_named, "{detail}");
        assert_eq!(cycle.fix(), Fix::None);
        assert!(s.repair(cycle).is_err());
    }

    #[test]
    fn detached_directory_is_certain_only_if_all_was_read() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let dir = mkdir(&mut s, &root, "a");
        mkdir(&mut s, &dir, "inner");
        save(&mut s, &dir, "f", b"data");
        let other = save(&mut s, &root, "other", b"1");
        let entry = s.get(&root, "a").unwrap();
        let store = s.changes.store();
        store.remove_entry(root.id(), entry.disk_name()).unwrap();

        let report = s.check(false).unwrap();
        assert_eq!(kinds(&report), [Kind::Detached]);
        let found = only(&report, Kind::Detached);
        assert_eq!(found.disk_path, layout::directory_path(dir.id()));
        assert!(found.detail.starts_with("2 entries"), "{}", found.detail);
        assert!(found.is_certain && report.is_complete);

        // Now the entry of the directory could be the one that is damaged.
        let store = s.changes.store();
        store
            .put_entry(root.id(), other.disk_name(), b"junk")
            .unwrap();
        let report = s.check(false).unwrap();
        // The blocks of the damaged entry may still be its own: not known.
        // They are not told beside it.
        assert_eq!(kinds(&report), [Kind::Invalid, Kind::Unreached]);
        assert!(!only(&report, Kind::Unreached).is_certain);
        assert!(!report.is_complete);
    }

    #[test]
    fn directory_behind_a_refused_entry_is_not_unreachable() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        let theirs = mkdir(&mut b, &root, "theirs");
        save(&mut b, &theirs, "f", b"data");
        mkdir(&mut b, &theirs, "deeper");
        a.revoke(&[bob.id()]).unwrap();

        let report = a.check(false).unwrap();
        assert_eq!(kinds(&report), [Kind::FormerMember]);
        let found = only(&report, Kind::FormerMember);
        assert_eq!(found.path.as_deref(), Some("theirs"));
        assert!(found.detail.contains("a directory is behind it"));
        assert_eq!(found.fix(), Fix::None);

        // An entry that claims a directory another one has is refused too.
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let dir = mkdir(&mut s, &root, "a");
        save(&mut s, &dir, "f", b"data");
        let entry = s.get(&root, "a").unwrap();
        let store = s.changes.store();
        store.remove_entry(root.id(), entry.disk_name()).unwrap();
        put_dir_with_id(&s, &root, "z", *dir.id());
        let report = s.check(false).unwrap();
        assert_eq!(kinds(&report), [Kind::Alarm]);
        let expected = format!(
            "{}; a directory is behind it",
            Error::Alarm(Alarm::Conflict)
        );
        assert_eq!(only(&report, Kind::Alarm).detail, expected);
    }

    #[test]
    fn checking_does_not_remember_what_is_apart() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let local = TestDisk::new();
        let mut t = second(&world, &local);
        let dir = mkdir(&mut t, &root, "a");
        let file = save(&mut t, &dir, "f", b"data");
        let entry = t.get(&root, "a").unwrap();
        let store = t.changes.store();
        store.remove_entry(root.id(), entry.disk_name()).unwrap();

        s.list(&root).unwrap();
        let before = s.state.memory().encode();
        let report = s.check(true).unwrap();
        assert_eq!(kinds(&report), [Kind::Detached]);
        assert_eq!(s.state.memory().encode(), before);
        let file_id = &file.entry.header.file_id;
        assert_eq!(s.state.memory().place_of(file_id), None);
    }

    #[test]
    fn orphan_missing_and_extra_blocks() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let short = save(&mut s, &root, "short", &[1; 70_000]);
        let long = save(&mut s, &root, "long", b"data");
        let gone = save(&mut s, &root, "gone", b"data");
        let (short_blocks, long_blocks) = (blocks_of(&s, &short), blocks_of(&s, &long));
        let signed = stored_len(&long_blocks, 4);
        let orphan = BlockFile {
            file_id: [9; 16],
            ..short_blocks
        };
        let store = s.changes.store();
        store.cut_blocks(&short_blocks, 65_536).unwrap();
        store.write_block(&long_blocks, 1, b"more").unwrap();
        store.remove_blocks(&blocks_of(&s, &gone)).unwrap();
        store.create_blocks(&orphan).unwrap();
        store.write_block(&orphan, 0, b"lost").unwrap();

        let report = s.check(true).unwrap();
        let expected = [
            Kind::OrphanBlocks,
            Kind::BlocksMissing,
            Kind::BlocksMissing,
            Kind::ExtraBlocks,
        ];
        assert_eq!(kinds(&report), expected);
        let missing = report.findings.iter();
        let missing = missing.filter(|f| f.kind == Kind::BlocksMissing);
        let mut paths: Vec<_> = missing.map(|f| f.path.as_deref().unwrap()).collect();
        paths.sort();
        assert_eq!(paths, ["gone", "short"]);
        let report = check_after_waiting(&mut s);
        let extra = only(&report, Kind::ExtraBlocks);
        let lost = only(&report, Kind::OrphanBlocks);
        assert_eq!(extra.path.as_deref(), Some("long"));
        assert_eq!((extra.fix(), lost.fix()), (Fix::Consent, Fix::Consent));
        // Nothing was cut by looking.
        assert!(s.changes.store().blocks_len(&long_blocks).unwrap() > signed);

        s.repair(extra).unwrap();
        s.repair(lost).unwrap();
        assert_eq!(s.changes.store().blocks_len(&long_blocks).unwrap(), signed);
        let report = s.check(false).unwrap();
        assert_eq!(kinds(&report), [Kind::BlocksMissing, Kind::BlocksMissing]);
    }

    #[test]
    fn blocks_that_got_a_header_are_not_deleted() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let file = save(&mut s, &root, "f", b"data");
        let local = TestDisk::new();
        let mut t = second(&world, &local);
        let bytes = file.entry.encode();
        let store = s.changes.store();
        store.remove_entry(root.id(), file.disk_name()).unwrap();
        let report = check_after_waiting(&mut t);
        let orphan = only(&report, Kind::OrphanBlocks);
        // The header arrives after its blocks.
        let store = s.changes.store();
        store
            .put_entry(root.id(), file.disk_name(), &bytes)
            .unwrap();
        assert_eq!(orphan.fix(), Fix::Consent);
        assert!(is_changed(t.repair(orphan)));
        assert_eq!(s.changes.store().block_files().unwrap().items.len(), 1);
    }

    #[test]
    fn leftover_folder_with_a_foreign_file() {
        let world = World::new();
        let mut s = world.create();
        let (empty, used) = ([7; 16], [8; 16]);
        let store = s.changes.store();
        store.create_directory(&empty).unwrap();
        store.create_directory(&used).unwrap();
        let copy = format!("{}/notes (1).txt", layout::directory_path(&used));
        world.disk.create(&copy, b"x").unwrap();

        let report = check_after_waiting(&mut s);
        let expected = [Kind::Foreign, Kind::LeftoverFolder, Kind::LeftoverFolder];
        assert_eq!(kinds(&report), expected);
        assert_eq!(s.changes.store().directories().unwrap().items.len(), 3);
        // Consent to the folder is none to the file in it.
        let full = report
            .findings
            .iter()
            .find(|f| f.disk_path.ends_with("0808"));
        let refused = s.repair(full.unwrap()).unwrap_err();
        assert!(matches!(refused, Error::Io(e) if e.kind() == ErrorKind::InvalidInput));
        assert!(world.disk.len(&copy).is_ok());
        for finding in &report.findings {
            assert_eq!(finding.fix(), Fix::Consent);
            s.repair(finding).unwrap();
        }
        let root = s.root();
        let folders = s.changes.store().directories().unwrap();
        assert_eq!(folders.items, [*root.id()]);
        assert!(s.check(false).unwrap().findings.is_empty());
    }

    #[test]
    fn leftover_folder_that_got_an_entry_stays() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        s.changes.store().create_directory(&[7; 16]).unwrap();
        let report = check_after_waiting(&mut s);
        let file = save(&mut s, &root, "f", b"");
        let bytes = file.entry.encode();
        let store = s.changes.store();
        store.put_entry(&[7; 16], file.disk_name(), &bytes).unwrap();
        assert!(is_changed(s.repair(only(&report, Kind::LeftoverFolder))));
    }

    #[test]
    fn tmp_foreign_upload_and_kept_are_found() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let folder = layout::directory_path(root.id());
        let part = format!("{UNFINISHED}0011223344556677");
        save(&mut s, &root, &part, b"half");
        let aside = format!("{folder}/0123456789abcdef.tmp");
        let copy = format!("{folder}/notes (conflicted copy).clh");
        let state = crate::state::State::<&TestDisk>::dir(root.id());
        let journal = format!("{state}/journal/00.lost");
        let mut foreign = [
            &copy,
            "b/notes.txt",
            "config/1-copy.clc",
            "d/XY.txt",
            "stray.txt",
        ];
        for path in foreign.into_iter().chain([&*aside]) {
            world.disk.create(path, b"x").unwrap();
        }
        world.local.create(&journal, b"x").unwrap();

        let report = s.check(false).unwrap();
        let mut expected = vec![Kind::Tmp, Kind::UploadPart, Kind::Kept];
        expected.extend([Kind::Foreign; 5]);
        expected.sort();
        assert_eq!(kinds(&report), expected);
        // Whole paths from the folder of the storage: they are what is deleted.
        let found = report.findings.iter();
        let found = found.filter(|f| f.kind == Kind::Foreign);
        let mut paths: Vec<_> = found.map(|f| &*f.disk_path).collect();
        paths.sort();
        foreign.sort();
        assert_eq!(paths, foreign);
        assert_eq!(only(&report, Kind::Tmp).disk_path, aside);
        let upload = only(&report, Kind::UploadPart);
        assert_eq!(upload.path.as_deref(), Some(&*part));
        assert_eq!(only(&report, Kind::Kept).disk_path, journal);
        assert!(report.is_complete);
        let report = check_after_waiting(&mut s);
        assert_eq!(kinds(&report), expected);
        for finding in &report.findings {
            // What only looks like a header may be one that names the upload.
            let fix = match finding.kind {
                Kind::UploadPart => Fix::None,
                _ => Fix::Consent,
            };
            assert_eq!(finding.fix(), fix, "{finding:?}");
            if fix == Fix::Consent {
                s.repair(finding).unwrap();
            }
        }
        let report = check_after_waiting(&mut s);
        s.repair(only(&report, Kind::UploadPart)).unwrap();
        let report = s.check(false).unwrap();
        assert!(report.findings.is_empty(), "{report:?}");
        assert!(s.changes.store().block_files().unwrap().items.is_empty());
        assert_eq!(s.changes.store().configs().unwrap().items.len(), 1);
    }

    /// Gives back every name that is proven, from the outside in.
    fn restore_names(s: &mut Test<'_>) -> Report {
        for _ in 0..6 {
            let report = s.check(false).unwrap();
            let safe = report.findings.iter().filter(|f| f.fix() == Fix::Safe);
            let safe: Vec<_> = safe.collect();
            if safe.is_empty() {
                return report;
            }
            for finding in safe {
                s.repair(finding).unwrap();
            }
        }
        panic!("names are still not right");
    }

    fn letters(name: &str) -> usize {
        name.bytes().filter(u8::is_ascii_alphabetic).count()
    }

    /// A file whose name on the disk is short enough to be looked for.
    fn save_searchable(s: &mut Test<'_>, dir: &Dir) -> Item {
        for name in ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l"] {
            let (_, disk_name) = s.disk_name(dir, name).unwrap();
            let is_mixed = disk_name != disk_name.to_ascii_lowercase();
            if letters(&disk_name) <= MOST_LETTERS as usize && is_mixed {
                return save(s, dir, name, b"data");
            }
        }
        panic!("no short name is fit");
    }

    fn rename_last(world: &World, path: &str, change: impl Fn(&str) -> String) -> String {
        let (folder, name) = path.rsplit_once('/').unwrap();
        let changed = format!("{folder}/{}", change(name));
        if changed != path {
            world.disk.rename(path, &changed).unwrap();
        }
        changed
    }

    #[test]
    fn name_in_another_case_is_never_foreign() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let file = save(&mut s, &root, "f", b"data");
        let path = layout::blocks_path(&file.entry.header.file_id);
        let upper = path.replace(".clb", ".CLB");
        world.disk.rename(&path, &upper).unwrap();
        let report = s.check(false).unwrap();
        // This disk tells the cases apart, so the file misses its blocks.
        assert_eq!(kinds(&report), [Kind::WrongCase, Kind::BlocksMissing]);
        let found = only(&report, Kind::WrongCase);
        // An entry names these blocks, so the name is given back unasked.
        assert_eq!((&*found.disk_path, found.fix()), (&*upper, Fix::Safe));
        assert_eq!(found.detail, format!("its name is {path}"));
        s.repair(found).unwrap();
        assert!(s.check(true).unwrap().findings.is_empty());
    }

    #[test]
    fn case_of_each_kind_is_found_and_restored() {
        for world in [World::new(), World::ignoring_case()] {
            let mut s = world.create();
            let root = s.root();
            let docs = mkdir(&mut s, &root, "docs");
            let short = save_searchable(&mut s, &root);
            let long = save(&mut s, &docs, &"n".repeat(200), &[7; 70_000]);
            // It stays as it is, and shows whose the folder is.
            save(&mut s, &docs, "kept", b"1");
            let before = s.check(true).unwrap();
            assert!(before.findings.is_empty(), "{before:?}");

            let lower = |name: &str| name.to_ascii_lowercase();
            let upper = |name: &str| name.to_uppercase();
            let mut changed = vec![
                rename_last(
                    &world,
                    &layout::entry_path(root.id(), short.disk_name()),
                    lower,
                ),
                rename_last(
                    &world,
                    &layout::entry_path(docs.id(), long.disk_name()),
                    lower,
                ),
                rename_last(
                    &world,
                    &layout::blocks_path(&short.entry.header.file_id),
                    upper,
                ),
            ];
            let config = s.changes.store().configs().unwrap().items[0].path();
            changed.push(rename_last(&world, &config, upper));
            let folder = layout::directory_path(docs.id());
            let first = folder.rsplit_once('/').unwrap().0.to_string();
            let own = layout::directory_path(root.id());
            rename_last(&world, &folder, upper);
            if !own.starts_with(&first) {
                rename_last(&world, &first, upper);
            }

            let report = s.check(false).unwrap();
            let cased = report.findings.iter().filter(|f| f.kind.is_about_case());
            let cased: Vec<_> = cased.collect();
            assert!(cased.len() >= 4, "{report:?}");
            for finding in cased {
                assert_eq!((finding.kind, finding.fix()), (Kind::WrongCase, Fix::Safe));
            }
            // The name is told where the file still has the form of an
            // entry, which depends on the last character of its name.
            let found = report.findings.iter().find(|f| f.disk_path == changed[0]);
            let told = found.unwrap().path.as_deref();
            assert!(told.is_none_or(|name| name == short.name), "{told:?}");
            // Nothing is deleted on the way.
            let deletable = report.findings.iter().filter(|f| f.fix() == Fix::Consent);
            assert_eq!(deletable.count(), 0, "{report:?}");

            let after = restore_names(&mut s);
            assert!(after.findings.is_empty() && after.is_complete, "{after:?}");
            assert!(s.check(true).unwrap().findings.is_empty());
            let listing = s.list(&docs).unwrap();
            let names: Vec<_> = listing.items.iter().map(|item| &*item.name).collect();
            assert_eq!(names, ["kept", &"n".repeat(200)]);
            s.get(&root, &short.name).unwrap();
        }
    }

    #[test]
    fn name_too_long_to_look_for_is_only_misnamed() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let file = save(&mut s, &root, "a name with many letters.txt", b"data");
        assert!(letters(file.disk_name()) > MOST_LETTERS as usize);
        let path = layout::entry_path(root.id(), file.disk_name());
        let changed = rename_last(&world, &path, |name| name.to_ascii_lowercase());
        let report = s.check(false).unwrap();
        assert_eq!(kinds(&report), [Kind::Misnamed]);
        let found = only(&report, Kind::Misnamed);
        assert_eq!((&*found.disk_path, found.fix()), (&*changed, Fix::None));
        assert!(s.repair(found).is_err());
        // Its blocks are named, and it is no file to delete.
        assert!(world.disk.len(&changed).is_ok());
    }

    /// An older version that somebody has put back under a name in another
    /// case is no sign that the current one is there.
    #[test]
    fn old_version_under_a_wrong_name_does_not_hide_what_is_missing() {
        let flip = |name: &str| {
            let at = name.find(|c: char| c.is_ascii_alphabetic()).unwrap();
            let letter = name[at..=at].chars().next().unwrap();
            let other = match letter.is_ascii_lowercase() {
                true => letter.to_ascii_uppercase(),
                false => letter.to_ascii_lowercase(),
            };
            format!("{}{other}{}", &name[..at], &name[at + 1..])
        };
        for is_searchable in [true, false] {
            for form in ["another letter", "another end", "half renamed"] {
                let world = World::new();
                let mut s = world.create();
                let root = s.root();
                let file = match is_searchable {
                    true => save_searchable(&mut s, &root),
                    false => save(&mut s, &root, "a name with many letters.txt", b"data"),
                };
                let path = layout::entry_path(root.id(), file.disk_name());
                let old = world.disk.read(&path, 1 << 20).unwrap();
                let mut edit = s.edit_file(&root, &file).unwrap();
                s.write(&mut edit, 0, b"new").unwrap();
                s.commit(&mut edit, 6, u64::MAX).unwrap();
                world.disk.remove_file(&path).unwrap();
                let wrong = match form {
                    "another letter" => {
                        let (folder, name) = path.rsplit_once('/').unwrap();
                        format!("{folder}/{}", flip(name))
                    }
                    "another end" => path.replace(".clh", ".CLH"),
                    _ => layout::renaming_path(&path),
                };
                world.disk.create(&wrong, &old).unwrap();
                let report = s.check(false).unwrap();
                let told = report.findings.iter();
                let told = told.filter(|f| f.kind == Kind::HeaderMissing);
                assert_eq!(told.count(), 1, "{is_searchable}, {form}: {report:#?}");
            }
        }
    }

    #[test]
    fn junk_under_a_name_in_another_case_stays_invalid() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let file = save_searchable(&mut s, &root);
        let other = save(&mut s, &root, "other", b"1");
        let path = layout::entry_path(root.id(), file.disk_name());
        let changed = rename_last(&world, &path, |name| name.to_ascii_lowercase());
        // The header of another entry is no proof for this name.
        let bytes = other.entry.encode();
        world.disk.remove_file(&changed).unwrap();
        world.disk.create(&changed, &bytes).unwrap();
        let report = s.check(false).unwrap();
        // Whether the name still has the form of one depends on its last
        // character.
        let kind = report.findings[0].kind;
        assert!(
            [Kind::Invalid, Kind::WrongCase].contains(&kind),
            "{report:?}"
        );
        assert_eq!(report.findings.len(), 2, "{report:?}");
        assert_eq!(report.findings[0].fix(), Fix::None);
        // The header of the file is gone indeed.
        assert_eq!(report.findings[1].kind, Kind::HeaderMissing);
    }

    #[test]
    fn case_clash_is_not_repaired() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let file = save_searchable(&mut s, &root);
        let path = layout::entry_path(root.id(), file.disk_name());
        let blocks = layout::blocks_path(&file.entry.header.file_id);
        // Only a disk that tells the cases apart holds both.
        let copies = [
            path.replace(file.disk_name(), &file.disk_name().to_ascii_lowercase()),
            blocks.replace(".clb", ".CLB"),
        ];
        for (from, to) in [&path, &blocks].into_iter().zip(&copies) {
            let bytes = world.disk.read(from, 1 << 20).unwrap();
            world.disk.create(to, &bytes).unwrap();
        }
        let report = s.check(false).unwrap();
        assert_eq!(kinds(&report), [Kind::CaseClash, Kind::CaseClash]);
        for finding in &report.findings {
            assert_eq!(finding.fix(), Fix::None);
            assert!(s.repair(finding).is_err());
        }
        for path in copies.iter().chain([&path, &blocks]) {
            assert!(world.disk.len(path).is_ok(), "{path}");
        }
    }

    #[test]
    fn interrupted_renaming_is_finished() {
        for world in [World::new(), World::ignoring_case()] {
            let mut s = world.create();
            let root = s.root();
            let docs = mkdir(&mut s, &root, "docs");
            let file = save(&mut s, &docs, "f", b"data");
            let entry = layout::entry_path(docs.id(), file.disk_name());
            let blocks = layout::blocks_path(&file.entry.header.file_id);
            let folder = layout::directory_path(docs.id());
            let mut asides = Vec::new();
            for right in [&entry, &blocks, &folder] {
                let aside = layout::renaming_path(right);
                world.disk.rename(right, &aside).unwrap();
                asides.push(aside);
            }
            let report = s.check(false).unwrap();
            let found = report.findings.iter();
            let found: Vec<_> = found.filter(|f| f.kind == Kind::HalfRenamed).collect();
            let found: Vec<_> = found.iter().map(|f| (&f.disk_path, f.fix())).collect();
            // The folder hides the entry in it, and with it whose the blocks
            // are.
            let expected = [(&asides[2], Fix::Safe), (&asides[1], Fix::None)];
            assert_eq!(found, expected);
            assert!(!report.is_complete);
            let deletable = report.findings.iter().filter(|f| f.fix() == Fix::Consent);
            assert_eq!(deletable.count(), 0, "{report:?}");

            let after = restore_names(&mut s);
            assert!(after.findings.is_empty() && after.is_complete, "{after:?}");
            assert!(s.check(true).unwrap().findings.is_empty());

            // Beside the right name it is left, and never deleted.
            world.disk.create(&asides[1], b"other").unwrap();
            let report = s.check(false).unwrap();
            let found = only(&report, Kind::CaseClash);
            assert_eq!((&found.disk_path, found.fix()), (&asides[1], Fix::None));
            assert!(s.repair(found).is_err());
            assert_eq!(world.disk.read(&asides[1], 10).unwrap(), b"other");
        }
    }

    #[test]
    fn empty_folder_in_another_case_is_only_reported() {
        let world = World::ignoring_case();
        let mut s = world.create();
        let root = s.root();
        let docs = mkdir(&mut s, &root, "docs");
        let folder = layout::directory_path(docs.id());
        let changed = rename_last(&world, &folder, |name| name.to_uppercase());
        let report = s.check(false).unwrap();
        let found = report.findings.iter().find(|f| f.disk_path == changed);
        let found = found.unwrap_or_else(|| panic!("{report:?}"));
        // Nothing in it says whose it is.
        assert_eq!((found.kind, found.fix()), (Kind::WrongCase, Fix::None));
        assert!(found.detail.contains(&folder), "{}", found.detail);
        assert!(report.findings.iter().all(|f| f.fix() == Fix::None));
    }

    #[test]
    fn renaming_refuses_a_changed_header() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let file = save_searchable(&mut s, &root);
        let other = save(&mut s, &root, "other", b"1");
        let path = layout::entry_path(root.id(), file.disk_name());
        let changed = rename_last(&world, &path, |name| name.to_ascii_lowercase());
        let report = s.check(false).unwrap();
        let found = only(&report, Kind::WrongCase);
        world.disk.remove_file(&changed).unwrap();
        world.disk.create(&changed, &other.entry.encode()).unwrap();
        assert!(is_changed(s.repair(found)));
        assert!(world.disk.len(&path).is_err());
    }

    #[test]
    fn directory_under_a_name_in_another_case_is_not_detached() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let mut made = None;
        for name in ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l"] {
            let (_, disk_name) = s.disk_name(&root, name).unwrap();
            let is_mixed = disk_name != disk_name.to_ascii_lowercase();
            if letters(&disk_name) <= MOST_LETTERS as usize && is_mixed {
                made = Some((mkdir(&mut s, &root, name), disk_name));
                break;
            }
        }
        let (dir, disk_name) = made.expect("a short name that is fit");
        save(&mut s, &dir, "f", b"data");
        let path = layout::entry_path(root.id(), &disk_name);
        rename_last(&world, &path, |name| name.to_ascii_lowercase());
        let report = s.check(false).unwrap();
        assert_eq!(kinds(&report), [Kind::WrongCase]);
        let after = restore_names(&mut s);
        assert!(after.findings.is_empty(), "{after:?}");
    }

    #[test]
    fn true_name_is_found_among_the_ways_to_write_it() {
        let name = "aB3-_dEfGhIjKlMnOpQrStU";
        assert_eq!(letters(name), MOST_LETTERS as usize);
        let hash: [u8; 32] = Sha256::digest(name).into();
        for written in [name.to_ascii_lowercase(), name.to_ascii_uppercase()] {
            assert_eq!(in_another_case(&written, &hash).as_deref(), Some(name));
        }
        let mut searched = Searched {
            left: MOST_TRIED,
            ..Searched::default()
        };
        assert_eq!(searched.name(name, &[0; 32]), Ok(None));
        assert_eq!(
            searched.name("aB3-_dEfGhIjKlMnOpQrStUv", &hash),
            Err(MISNAMED)
        );
        // The same question again costs nothing, and a header that has no
        // name here is not looked for under another.
        let tried = TRIED.get();
        assert_eq!(searched.name(name, &[0; 32]), Ok(None));
        assert_eq!(searched.name("abc", &[0; 32]), Err(NOT_SEARCHED));
        searched.left = 7;
        assert_eq!(searched.name("abc", &[1; 32]), Err(NOT_SEARCHED));
        assert_eq!(TRIED.get(), tried);
        assert_eq!(searched.name("ab", &[1; 32]), Ok(None));
        assert_eq!((TRIED.get(), searched.left), (tried + 4, 3));
    }

    #[test]
    fn repair_refuses_a_changed_finding() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let file = save(&mut s, &root, "f", b"old");
        let old = file.entry.encode();
        let mut edit = s.edit_file(&root, &file).unwrap();
        s.write(&mut edit, 0, b"new").unwrap();
        let new = s.commit(&mut edit, 6, u64::MAX).unwrap().entry.encode();
        let put = |s: &Test<'_>, bytes: &[u8]| {
            let store = s.changes.store();
            store.put_entry(root.id(), file.disk_name(), bytes).unwrap();
        };
        put(&s, &old);
        let report = s.check(false).unwrap();
        let alarm = only(&report, Kind::Alarm);
        // It is known to be a file, so nothing else goes with it.
        assert_eq!(alarm.fix(), Fix::Consent);
        // Syncing brings the real one.
        put(&s, &new);
        assert!(is_changed(s.repair(alarm)));
        assert!(s.check(true).unwrap().findings.is_empty());

        put(&s, &old);
        let report = s.check(false).unwrap();
        s.repair(only(&report, Kind::Alarm)).unwrap();
        // The blocks stay for a month: the version this device saw may still
        // come back.
        let report = s.check(false).unwrap();
        assert_eq!(kinds(&report), [Kind::OrphanBlocks]);
        assert_eq!(report.findings[0].fix(), Fix::None);
        let report = check_after_waiting(&mut s);
        assert_eq!(report.findings[0].fix(), Fix::Consent);
    }

    #[test]
    fn found_entries_are_repaired_though_the_check_forgot_them() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let local = TestDisk::new();
        let mut t = second(&world, &local);
        let part = format!("{UNFINISHED}00");
        save(&mut t, &root, &part, b"half");
        let long = save(&mut t, &root, "long", b"data");
        let blocks = blocks_of(&t, &long);
        t.changes.store().write_block(&blocks, 1, b"more").unwrap();
        // The first device has never listed them.
        let report = check_after_waiting(&mut s);
        assert_eq!(kinds(&report), [Kind::ExtraBlocks, Kind::UploadPart]);
        for finding in &report.findings {
            s.repair(finding).unwrap();
        }
        assert!(s.check(true).unwrap().findings.is_empty());
    }

    #[test]
    fn unreadable_file_does_not_stop_the_check() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let bad = save(&mut s, &root, "bad", b"data");
        save(&mut s, &root, "good", &[3; 70_000]);
        let path = layout::blocks_path(&bad.entry.header.file_id);
        world.disk.remove_file(&path).unwrap();
        world.disk.create_dir(&path).unwrap();
        let report = s.check(true).unwrap();
        let found = report.findings.iter();
        let found: Vec<_> = found.filter(|f| f.kind == Kind::Unreadable).collect();
        assert!(!found.is_empty(), "{report:?}");
        assert!(found.iter().all(|f| f.path.as_deref() == Some("bad")));
    }

    #[test]
    fn unfinished_changes_are_a_note_and_stay() {
        let world = World::new();
        let mut s = world.create();
        s.is_unfinished = true;
        let report = s.check(false).unwrap();
        assert_eq!(kinds(&report), [Kind::Unfinished]);
        assert!(!report.is_complete && s.is_unfinished);
    }

    #[test]
    fn mismatched_block_is_found_only_with_data() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let file = save(&mut s, &root, "f", &[3; 140_000]);
        let blocks = blocks_of(&s, &file);
        let store = s.changes.store();
        let len = blocks.sealed_len as usize;
        let other = store.read_block(&blocks, 0, len).unwrap();
        store.write_block(&blocks, 1, &other).unwrap();

        assert!(s.check(false).unwrap().findings.is_empty());
        let report = s.check(true).unwrap();
        assert_eq!(kinds(&report), [Kind::BlockMismatch]);
        let found = only(&report, Kind::BlockMismatch);
        assert_eq!(found.path.as_deref(), Some("f"));
        let detail = &found.detail;
        assert!(
            detail.starts_with("1 blocks, the first is block 1"),
            "{detail}"
        );
        assert_eq!(found.fix(), Fix::None);
    }

    #[test]
    fn check_does_not_change_local_state() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let local = TestDisk::new();
        let mut t = second(&world, &local);
        save(&mut t, &root, "f", b"data");
        let before = s.state.memory().encode();
        s.check(false).unwrap();
        assert_eq!(s.state.memory().encode(), before);
    }

    #[test]
    fn check_leaves_the_reuse_notice_to_a_listing() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let local = TestDisk::new();
        let mut t = second(&world, &local);
        let lock = save(&mut s, &root, "lock", b"1");
        s.remove(&root, &lock).unwrap();
        save(&mut t, &root, "lock", b"2");
        s.take_notices();
        let report = s.check(false).unwrap();
        let listing = s.list(&root).unwrap();
        let told = s.take_notices().len() + listing.items.iter().filter(|i| i.is_reused).count();
        // The human of `check` is never told, and no later listing tells.
        assert!(report.findings.len() + told > 0);
    }

    #[test]
    fn blocks_named_by_a_conflicted_copy_are_not_orphans() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let file = save(&mut s, &root, "f", b"data");
        let blocks = blocks_of(&s, &file);
        let folder = layout::directory_path(root.id());
        let from = layout::entry_path(root.id(), file.disk_name());
        let to = format!("{folder}/{} (conflicted copy).clh", file.disk_name());
        world.disk.rename(&from, &to).unwrap();
        let report = s.check(false).unwrap();
        let orphan = only(&report, Kind::OrphanBlocks);
        let fix = orphan.fix();
        let _ = s.repair(orphan);
        assert!(
            s.changes.store().blocks_len(&blocks).is_ok(),
            "blocks deleted"
        );
        assert_eq!(fix, Fix::None);
    }

    #[test]
    fn blocks_named_by_an_aside_header_are_not_orphans() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let file = save(&mut s, &root, "f", b"data");
        let blocks = blocks_of(&s, &file);
        let folder = layout::directory_path(root.id());
        let from = layout::entry_path(root.id(), file.disk_name());
        let to = format!("{folder}/0123456789abcdef.tmp");
        world.disk.rename(&from, &to).unwrap();
        let report = s.check(false).unwrap();
        let orphan = only(&report, Kind::OrphanBlocks);
        // The sync client finishes its rename.
        world.disk.rename(&to, &from).unwrap();
        world.disk.rename(&from, &to).unwrap();
        let _ = s.repair(orphan);
        assert!(
            s.changes.store().blocks_len(&blocks).is_ok(),
            "blocks deleted"
        );
    }

    #[test]
    fn leftover_folder_whose_directory_arrived_stays() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        s.changes.store().create_directory(&[7; 16]).unwrap();
        let report = check_after_waiting(&mut s);
        let leftover = only(&report, Kind::LeftoverFolder);
        assert_eq!(leftover.fix(), Fix::Consent);
        put_dir_at(&s, &root, "z", [7; 16], 1);
        let result = s.repair(leftover);
        assert!(is_changed(result));
        // The directory can be used.
        let item = s.get(&root, "z").unwrap();
        let z = s.enter(&root, &item).unwrap();
        save(&mut s, &z, "f", b"data");
    }

    #[test]
    fn invalid_directory_entry_is_not_deleted_blindly() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let dir = mkdir(&mut s, &root, "docs");
        save(&mut s, &dir, "f", b"data");
        let entry = s.get(&root, "docs").unwrap();
        let path = layout::entry_path(root.id(), entry.disk_name());
        let mut bytes = world.disk.read(&path, 1 << 20).unwrap();
        let at = bytes.len() / 2;
        bytes[at] ^= 1;
        world.disk.remove_file(&path).unwrap();
        world.disk.create(&path, &bytes).unwrap();
        let report = s.check(false).unwrap();
        let invalid = only(&report, Kind::Invalid);
        let fix = invalid.fix();
        let _ = s.repair(invalid);
        assert_eq!(fix, Fix::None);
    }

    #[test]
    fn directory_in_itself_is_a_cycle() {
        let world = World::new();
        let mut s = world.create();
        s.changes.store().create_directory(&[7; 16]).unwrap();
        let me = Dir { ids: vec![[7; 16]] };
        put_dir_at(&s, &me, "me", [7; 16], 1);
        let report = s.check(false).unwrap();
        assert!(kinds(&report).contains(&Kind::Cycle));
    }

    #[test]
    fn cycle_with_tails_is_reported_once() {
        let world = World::new();
        let mut s = world.create();
        let ids: [[u8; 16]; 5] = [[1; 16], [2; 16], [3; 16], [4; 16], [5; 16]];
        for id in &ids {
            s.changes.store().create_directory(id).unwrap();
        }
        let dir = |i: usize| Dir { ids: vec![ids[i]] };
        // 0 in 1 in 2 in 0; 3 in 0; 4 in 3.
        put_dir_at(&s, &dir(1), "a", ids[0], 1);
        put_dir_at(&s, &dir(2), "b", ids[1], 1);
        put_dir_at(&s, &dir(0), "c", ids[2], 1);
        put_dir_at(&s, &dir(0), "d", ids[3], 1);
        put_dir_at(&s, &dir(3), "e", ids[4], 1);
        let report = s.check(false).unwrap();
        assert_eq!(kinds(&report), [Kind::Cycle]);
    }

    #[test]
    fn blocks_of_a_half_arrived_header_are_not_certain_orphans() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let file = save(&mut s, &root, "f", b"data");
        let blocks = blocks_of(&s, &file);
        let local = TestDisk::new();
        let mut t = second(&world, &local);
        let folder = layout::directory_path(root.id());
        let from = layout::entry_path(root.id(), file.disk_name());
        let bytes = world.disk.read(&from, 1 << 20).unwrap();
        world.disk.remove_file(&from).unwrap();
        // A sync client has brought half of the header so far.
        let part = format!("{folder}/.syncthing.{}.clh.tmp", file.disk_name());
        world.disk.create(&part, &bytes[..bytes.len() / 2]).unwrap();
        let report = check_after_waiting(&mut t);
        let orphan = only(&report, Kind::OrphanBlocks);
        let fix = orphan.fix();
        let _ = t.repair(orphan);
        assert!(
            s.changes.store().blocks_len(&blocks).is_ok(),
            "blocks deleted"
        );
        assert_eq!(fix, Fix::None);
    }

    #[test]
    fn only_header_of_live_blocks_is_not_plain_foreign() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let file = save(&mut s, &root, "f", b"data");
        let folder = layout::directory_path(root.id());
        let from = layout::entry_path(root.id(), file.disk_name());
        let to = format!("{folder}/{} (conflicted copy).clh", file.disk_name());
        world.disk.rename(&from, &to).unwrap();
        let report = s.check(false).unwrap();
        let copy = only(&report, Kind::ConflictCopy);
        assert_eq!((copy.path.as_deref(), copy.fix()), (Some("f"), Fix::None));
    }

    #[test]
    fn junk_with_a_name_of_the_format_does_not_blind_the_check() {
        let world = World::new();
        let mut s = world.create();
        // Not where the folder of the root is.
        let own = layout::directory_path(s.root().id());
        let junk = ["d/ab", "d/cd"]
            .into_iter()
            .find(|path| !own.starts_with(path));
        let junk = junk.expect("one of the two is free");
        world.disk.create(junk, b"junk").unwrap();
        world.disk.create("d/.DS_Store", b"x").unwrap();
        let report = s.check(false).unwrap();
        assert!(report.is_complete);
        assert!(
            report
                .findings
                .iter()
                .all(|f| f.fix() == Fix::None || f.disk_path == junk)
        );
    }

    #[test]
    fn panic_in_a_check_does_not_stop_the_saving() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let trial = Trial::begin(&mut s);
            trial.storage.notices.push(crate::Notice::StateWasCut);
            panic!("in the middle of a check");
        }));
        assert!(caught.is_err());
        assert!(s.take_notices().is_empty());
        let file = save(&mut s, &root, "f", b"data");
        drop(s);
        // Another run of the program still knows the file.
        let s = world.open();
        let file_id = &file.entry.header.file_id;
        assert!(s.state.memory().place_of(file_id).is_some());
    }

    #[test]
    fn file_in_transit_is_a_note_and_is_kept() {
        let world = World::new();
        let mut s = world.create();
        let orphan = BlockFile {
            file_id: [9; 16],
            sealed_len: s.sealed_len().unwrap(),
        };
        s.changes.store().create_blocks(&orphan).unwrap();
        world.disk.create("b/.syncthing.x.clb.tmp", b"x").unwrap();
        let report = s.check(false).unwrap();
        assert_eq!(kinds(&report), [Kind::InTransit, Kind::OrphanBlocks]);
        assert!(!report.is_complete);
        assert!(report.findings.iter().all(|f| f.fix() == Fix::None));
    }
    #[test]
    fn half_renamed_never_replaces_a_name_in_another_case() {
        let world = World::ignoring_case();
        let mut s = world.create();
        let root = s.root();
        let file = save(&mut s, &root, "f", b"data");
        let right = layout::blocks_path(&file.entry.header.file_id);
        let aside = layout::renaming_path(&right);
        let (folder, name) = right.rsplit_once('/').unwrap();
        // A repair was interrupted after its first step.
        world.disk.rename(&right, &aside).unwrap();
        // Then the sync client brought the file again, as another device has
        // it now.
        let again = format!("{folder}/{}", name.to_uppercase());
        world
            .disk
            .create(&again, b"newer blocks of another device")
            .unwrap();
        assert_eq!(world.disk.list(folder).unwrap().len(), 2);
        let report = restore_names(&mut s);
        let clash = report.findings.iter().filter(|f| f.kind == Kind::CaseClash);
        let clash: Vec<_> = clash.map(|f| (&f.disk_path, f.fix())).collect();
        assert_eq!(clash, [(&again, Fix::None), (&aside, Fix::None)]);
        for finding in &report.findings {
            assert!(finding.fix() != Fix::Safe && s.repair(finding).is_err());
        }
        let left = world.disk.list(folder).unwrap();
        assert_eq!(left.len(), 2, "{left:?}");
        let newer = world.disk.read(&again, 100).unwrap();
        assert_eq!(newer, b"newer blocks of another device");
    }

    #[test]
    fn file_ending_in_clr_is_not_renamed_without_proof() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let _ = world.disk.create_dir("b");
        world.disk.create_dir("b/ab").unwrap();
        let folder = layout::directory_path(root.id());
        let junk = [
            format!("b/ab/{}.clr", "cd".repeat(15)),
            format!("config/7-{}.clr", "ab".repeat(16)),
            format!("{folder}/{}.clr", "A".repeat(30)),
            format!("d/0f/{}.clr", "cd".repeat(15)),
        ];
        let _ = world.disk.create_dir("d/0f");
        for path in &junk[..3] {
            world.disk.create(path, b"not ours").unwrap();
        }
        world.disk.create_dir(&junk[3]).unwrap();
        let report = s.check(false).unwrap();
        let found = report.findings.iter();
        let found: Vec<_> = found.filter(|f| f.kind == Kind::HalfRenamed).collect();
        assert_eq!(found.len(), 4, "{report:?}");
        for finding in &report.findings {
            assert_eq!(finding.fix(), Fix::None, "{finding:?}");
            assert!(s.repair(finding).is_err());
        }
        for path in &junk[..3] {
            assert_eq!(world.disk.read(path, 100).unwrap(), b"not ours");
        }
    }

    /// Copies of the header of a file under names that could each be its own
    /// in another case. Anybody who can write to the folder can do this; no
    /// key is needed.
    fn copy_header(world: &World, s: &mut Test<'_>, copies: usize) -> String {
        let root = s.root();
        let file = save(s, &root, "f", b"data");
        let path = layout::entry_path(root.id(), file.disk_name());
        let bytes = world.disk.read(&path, 1 << 20).unwrap();
        for i in 0..copies {
            let name = format!("{}{i:03}", "abcdefghijklmnopqrst");
            let path = layout::entry_path(root.id(), &name);
            world.disk.create(&path, &bytes).unwrap();
        }
        path
    }

    #[test]
    fn copies_of_one_header_cost_one_search() {
        let world = World::new();
        let mut s = world.create();
        let right = copy_header(&world, &mut s, 8);
        let tried = TRIED.get();
        // Beside the entry itself they are plainly not it.
        let report = s.check(false).unwrap();
        assert_eq!(TRIED.get(), tried);
        // Not all of these names have the form of one of an entry.
        let plain = [Kind::Invalid, Kind::WrongCase];
        assert!(kinds(&report).iter().all(|kind| plain.contains(kind)));
        assert!(report.findings.iter().all(|f| f.fix() == Fix::None));
        assert_eq!(report.findings.len(), 8);
        // Without it, any of them could be it in another case.
        world.disk.remove_file(&right).unwrap();
        let report = s.check(false).unwrap();
        assert_eq!(TRIED.get() - tried, 1 << MOST_LETTERS);
        // One was looked for and is not of the format here; the others say
        // why they were not.
        let misnamed = report.findings.iter().filter(|f| f.kind == Kind::Misnamed);
        let misnamed: Vec<_> = misnamed.collect();
        assert_eq!(misnamed.len(), 7, "{report:?}");
        assert!(misnamed.iter().all(|f| f.detail == NOT_SEARCHED));
        assert!(report.findings.iter().all(|f| f.fix() == Fix::None));
        // The next check, as each round of a repair, looks for nothing.
        let again = s.check(false).unwrap();
        assert_eq!(TRIED.get() - tried, 1 << MOST_LETTERS);
        assert_eq!(kinds(&again), kinds(&report));
    }

    #[test]
    fn headers_of_many_files_use_up_the_budget_of_a_check() {
        let mut searched = Searched {
            left: MOST_TRIED,
            ..Searched::default()
        };
        // Names without letters cost one try each, so only the count is
        // checked here, not the time.
        searched.left = 3;
        for i in 0..3u8 {
            assert_eq!(searched.name("123", &[i; 32]), Ok(None));
        }
        let tried = TRIED.get();
        assert_eq!(searched.name("123", &[9; 32]), Err(NOT_SEARCHED));
        assert_eq!(TRIED.get(), tried);
    }

    #[test]
    #[ignore = "measures time, which means something only with --release"]
    fn copies_of_one_header_do_not_make_the_check_slow() {
        let world = World::new();
        let mut s = world.create();
        let start = std::time::Instant::now();
        s.check(false).unwrap();
        let before = start.elapsed();
        copy_header(&world, &mut s, 8);
        let start = std::time::Instant::now();
        s.check(false).unwrap();
        let after = start.elapsed();
        let most = before * 50 + std::time::Duration::from_millis(50);
        assert!(after < most, "{before:?} -> {after:?}");
    }
}
