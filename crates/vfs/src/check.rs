//! A look at the whole storage for what the daily work passes over: folders
//! that nothing leads to, blocks without a file, and what crashes and sync
//! clients leave behind.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, ErrorKind},
};

use clatra_core::{
    FormatError,
    access::verify_file,
    blocks::BLOCK_SIZE,
    entry::{EntryFile, EntryKind, EntryMeta, open_entry},
    fingerprint::fingerprint_groups,
    names::shorten,
    people::Request,
};
use clatra_storage::{
    BlockFile, MAX_ENTRY_LEN, MAX_REQUEST_LEN, Outcome,
    disk::{Disk, NodeKind, is_failed_read},
    layout::{self, AccessFile, AccessKind},
};
use data_encoding::BASE64URL_NOPAD;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::{
    Dir, Error, Item, Notice, Problem, Storage, Wait, Why,
    book::is_in_the_way,
    copies::{Beside, Signer, Version, files_in_name},
    headers::is_signed,
    requests::Asks,
    state::{Ignorable, State},
    write::{sealed_len, stored_len},
};

mod access;

/// The start of the hidden name under which a client stores a large file in
/// parts. One is left only if that was interrupted.
pub const UNFINISHED: &str = ".clatra-part-";

/// The true name of an entry is looked for among the ways to write the name
/// it was found under in another case, if these are at most two to this
/// power. Each letter doubles them, and each takes a hash: all of them take
/// a few hundredths of a second, and a storage can hold many such entries.
pub(crate) const MOST_LETTERS: u32 = 20;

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

/// Said of what a human can decide to ignore, before they do: what is gone is
/// a finding of its own, but they may only look at this one.
pub(crate) const NOT_IN_PLACE: &str = "the version that this device knows of what belongs here, \
                                       or of what this header names, is not in its place";

const NOT_SEARCHED: &str = "a signed entry of this directory under a name that is not its own; \
                            its right name was not looked for, because this check has looked \
                            for too many already or for this header under another name";

const MISNAMED: &str = "a signed entry of this directory under a name that is not its own; \
                        there are too many ways to write it in another case to find the right one";

/// What a finding is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// A temporary file of an interrupted replacement.
    Tmp,
    /// Not a file of the format, and nothing in it says that it was one.
    Foreign,
    /// A copy that a sync client has put beside a file of the storage: a
    /// header that a member has signed, blocks, or a file of `config/`. When two
    /// devices change a file at once, it is what is left of one of the two
    /// versions.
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
    /// What a human has looked at and decided to leave, see
    /// [`Storage::ignore`]. It is used no more than before.
    Ignored,
    /// An entry that is damaged or forged.
    Invalid,
    /// An entry signed by somebody who may not write files, or not any more.
    FormerMember,
    /// An entry by somebody, or under a root, that no change here gives.
    NewerConfig,
    /// A change to who has access that does not count: it was not made in office,
    /// or its maker is no Admin as far as this device knows.
    ChangeVoid,
    /// A change of a later version, there or gone. This device only reads, or asks
    /// before it writes; by whoever has no say about that it is a note.
    NewerChange,
    /// A change that is not here and that something names which counts. Until it
    /// arrives or the person decides, this device does not write.
    ChangeMissing,
    /// A key in a change that is there for this member and does not open, or is
    /// another one than it says.
    RootLocked,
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
    /// that from a folder that is not given whole. The same is said of `config/`.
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
    /// Somebody asks to be invited. Nothing is wrong with that.
    PendingRequest,
    /// A request whose keys belong to a member by now. It is not needed any
    /// more.
    AnsweredRequest,
    /// A request in a form that a newer program writes. This one cannot
    /// read it.
    NewerRequest,
}

impl Kind {
    pub const ALL: [Kind; 35] = [
        Kind::Tmp,
        Kind::Foreign,
        Kind::ConflictCopy,
        Kind::WrongCase,
        Kind::HalfRenamed,
        Kind::CaseClash,
        Kind::Misnamed,
        Kind::InTransit,
        Kind::Alarm,
        Kind::Ignored,
        Kind::Invalid,
        Kind::FormerMember,
        Kind::NewerConfig,
        Kind::ChangeVoid,
        Kind::NewerChange,
        Kind::ChangeMissing,
        Kind::RootLocked,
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
            Kind::Ignored => "ignored",
            Kind::Invalid => "invalid",
            Kind::FormerMember => "former-member",
            Kind::NewerConfig => "newer-config",
            Kind::ChangeVoid => "change-void",
            Kind::NewerChange => "newer-change",
            Kind::ChangeMissing => "change-missing",
            Kind::RootLocked => "root-locked",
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

    /// Whether it says that something was not seen: in the folder, or in the file
    /// itself that it would be.
    fn is_by_absence(self) -> bool {
        let kinds = [
            Kind::Foreign,
            Kind::ConflictCopy,
            Kind::ChangeVoid,
            Kind::Detached,
            Kind::Unreached,
            Kind::LeftoverFolder,
            Kind::OrphanBlocks,
            Kind::Missing,
            Kind::HeaderMissing,
        ];
        kinds.contains(&self)
    }

    /// See [`Finding::is_note`].
    fn is_note(self) -> bool {
        let notes = [
            // The check saw less than everything, or syncing is not over.
            Kind::InTransit,
            Kind::NewerConfig,
            Kind::NotHere,
            Kind::Unreadable,
            Kind::Unfinished,
            // What a human may want to know.
            Kind::ChangeVoid,
            Kind::Missing,
            Kind::Ignored,
            Kind::Kept,
            Kind::PendingRequest,
            Kind::NewerRequest,
            // Left over, or not whole yet. Nothing deletes it, so an error
            // would be one for ever.
            Kind::Tmp,
            Kind::Foreign,
            Kind::LeftoverFolder,
            Kind::OrphanBlocks,
            Kind::ExtraBlocks,
            Kind::UploadPart,
            Kind::AnsweredRequest,
        ];
        notes.contains(&self)
    }
}

/// What [`Storage::repair`] can do about a finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fix {
    /// Nothing: a human has to look at it, or time will tell. Whether
    /// something is only left over cannot be told from what is in the folder,
    /// so nothing is ever deleted.
    None,
    /// It gives a name back that is proven to be the right one. Nothing is
    /// deleted or replaced, so nobody has to be asked.
    Safe,
    /// [`Storage::make_folder`], for a directory that is not here. A person has to
    /// agree: nobody can tell whether it is empty or its content is on its way. Some
    /// services do not carry empty folders, and then it never comes.
    Folder,
}

#[derive(Clone, Debug)]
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
    /// Nobody has to do anything about it: it says that the check saw less
    /// than everything, that syncing is not over, what is left over, or what
    /// a human may want to know.
    pub is_note: bool,
    right_name: Option<RightName>,
    /// The directory that has no folder.
    without_folder: Option<[u8; 16]>,
    ignorable: Option<Ignorable>,
}

impl Finding {
    pub fn fix(&self) -> Fix {
        match (&self.right_name, self.without_folder) {
            (Some(_), _) => Fix::Safe,
            (None, Some(_)) => Fix::Folder,
            (None, None) => Fix::None,
        }
    }

    /// Names what [`Storage::ignore`] would have this device leave alone: the
    /// first half of the hash of a header file, as of [`Item::hash`]. `None`
    /// if the finding is not of that sort.
    pub fn id(&self) -> Option<[u8; 16]> {
        let (id, _) = self.ignorable.as_ref()?.hash.split_first_chunk()?;
        Some(*id)
    }
}

/// The path that the finding should have. With `hash`, only if the header
/// there is still the one that proved it.
#[derive(Clone, Debug)]
struct RightName {
    path: String,
    hash: Option<[u8; 32]>,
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
    /// It belongs under this name, which differs from the one it was found
    /// under at most in case.
    Right {
        name: String,
        behind: Behind,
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
    findings: Vec<Finding>,
    /// Directories the root leads to.
    seen: BTreeSet<[u8; 16]>,
    /// Files that the header of some entry names, also one that is not shown,
    /// with the paths of these headers.
    claimed: BTreeMap<[u8; 16], Vec<String>>,
    /// Files whose entry a listing has accepted. Nothing else shows that a file
    /// is there: no copy of its header, nor one that is refused, and no finding
    /// about them. A human can decide to ignore those, or they are only notes.
    accepted: BTreeSet<[u8; 16]>,
    /// Files in whose own place an entry of theirs is behind an alarm. That
    /// speaks of the file, until a human decides to ignore it.
    alarmed: BTreeSet<[u8; 16]>,
    /// Where there is a header of a file that somebody known here has signed
    /// and that is not older than what this device has seen: nobody has
    /// deleted the file, since that begins with the header.
    signed: BTreeMap<[u8; 16], String>,
    /// Directories that were read, with their paths by names.
    listed: BTreeMap<[u8; 16], String>,
    /// What a human can decide to ignore, as an index of the findings, with the
    /// files that belong in its place or that its header names.
    instead: Vec<(usize, [u8; 16])>,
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
    /// Folders that no directory leads to.
    apart: BTreeSet<[u8; 16]>,
    /// Places where a directory or a file can be without the check seeing it.
    blind: u64,
    /// Those of them that a human has decided to ignore.
    ignored: u64,
}

impl Scan {
    /// Something is behind an entry that has to get its name back first. Until then
    /// nothing leads there.
    fn hold(&mut self, behind: &Behind) {
        match behind {
            Behind::Plain | Behind::Signed => {}
            Behind::Folder(dir_id) => drop(self.held.insert(*dir_id)),
            Behind::Unknown => self.blind += 1,
        }
    }

    fn new(searched: Searched) -> Scan {
        Scan {
            searched,
            findings: Vec::new(),
            seen: BTreeSet::new(),
            claimed: BTreeMap::new(),
            accepted: BTreeSet::new(),
            alarmed: BTreeSet::new(),
            signed: BTreeMap::new(),
            listed: BTreeMap::new(),
            instead: Vec::new(),
            aside: BTreeMap::new(),
            unparsed: 0,
            cased: Vec::new(),
            held: BTreeSet::new(),
            apart: BTreeSet::new(),
            blind: 0,
            ignored: 0,
        }
    }

    fn add(
        &mut self,
        kind: Kind,
        path: Option<String>,
        disk_path: String,
        detail: String,
    ) -> &mut Finding {
        if kind == Kind::Unreadable {
            self.blind += 1;
        }
        self.findings.push(Finding {
            kind,
            path,
            disk_path,
            detail,
            is_certain: true,
            is_note: kind.is_note(),
            right_name: None,
            without_folder: None,
            ignorable: None,
        });
        self.findings.last_mut().expect("one was added")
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
fn is_aside(path: &str) -> bool {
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

impl<D: Disk, L: Disk> Storage<D, L> {
    /// Reads every directory, so it takes a while; with `read_data` also every
    /// file. Nothing is changed, in the storage or in what this device
    /// remembers of entries: one seen only here is as new to the next listing
    /// as it was before. It only writes down that something that was ignored
    /// is in order again, see [`Storage::ignore`], and what is new about who has
    /// access.
    ///
    /// While syncing goes on, much of what is found is only late.
    pub fn check(&mut self, read_data: bool) -> Result<Report, Error> {
        let failed_before = self.changes.store().disk().failed_reads();
        // And puts nothing back that is missing.
        self.look()?;
        // Entries are judged as in a listing, by those seen before them, but
        // only for the time of the check.
        let trial = Trial::begin(self);
        let report = trial.storage.look_over(read_data, failed_before)?;
        drop(trial);
        self.state.save()?;
        Ok(report)
    }

    fn look_over(&mut self, read_data: bool, failed_before: usize) -> Result<Report, Error> {
        let searched = std::mem::take(&mut self.searched);
        let mut scan = Scan::new(searched);
        scan.searched.left = MOST_TRIED;
        scan.searched.present.clear();
        if self.is_unfinished {
            // Blocks and headers can be halfway between two versions.
            scan.blind += 1;
            let journal = format!("{}/journal", State::<L>::dir(self.id()));
            let detail = match self.may_write() {
                Ok(_) => {
                    "changes of this device were interrupted and are not finished yet. To look \
                     does not finish them, the next opening for anything else does; that is best \
                     done when syncing is over"
                }
                Err(Error::Waits(waiting)) if matches!(waiting.why, Wait::NotAWriter(_)) => {
                    "changes of this device were interrupted, and you may not write any more. The \
                     next opening for anything but a check or a repair, for example by `clatra \
                     status`, sets them aside on this device"
                }
                Err(_) => {
                    "changes of this device were interrupted and are not finished. They wait \
                     until it may write again, see `clatra status`"
                }
            };
            scan.add(Kind::Unfinished, None, journal, detail.into());
        }
        let top = self.changes.store().top()?;
        self.others(&mut scan, top);
        let access = self.changes.store().access_files();
        let is_in_the_way = access.as_ref().is_err_and(is_in_the_way);
        if is_in_the_way || !self.changes.store().has_changes() {
            // This device has opened the storage from its copies.
            scan.blind += 1;
            let is_waiting = !is_in_the_way && self.changes.is_unfinished()?;
            let puts_back = match is_waiting {
                true => {
                    "and a change that was interrupted waits: if syncing is over, `repair` puts \
                         them back"
                }
                false => "and puts them back when the storage is opened for anything but a look",
            };
            let detail = format!(
                "who has access is not here: it is still on its way, or somebody has taken it \
                 away. This device has copies, {puts_back}"
            );
            let path = layout::CONFIGS;
            let finding = scan.add(Kind::Missing, None, path.into(), detail);
            // No device deletes it.
            finding.is_note = false;
            finding.right_name = is_waiting.then(|| RightName {
                path: path.into(),
                hash: None,
            });
        }
        match access {
            Err(e) if is_in_the_way || e.kind() == ErrorKind::NotFound => {}
            found => {
                let mut others = found?.other;
                for old in self.changes.store().configs()?.items {
                    let path = old.path();
                    others.retain(|other| *other != path);
                    let detail = "a file of a storage made by an earlier test version, which \
                                  cannot be opened any more";
                    scan.add(Kind::Foreign, None, path, detail.into());
                }
                self.others(&mut scan, others);
            }
        }
        self.check_access(&mut scan);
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

        let folders = self.changes.store().directories()?;
        self.others(&mut scan, folders.other);
        let mut apart = BTreeSet::from_iter(folders.items);
        apart.retain(|id| !scan.seen.contains(id));
        self.check_apart(&mut scan, apart)?;
        let store = self.changes.store();
        self.others(&mut scan, blocks.other);
        // Now every entry has been seen.
        for path in std::mem::take(&mut scan.cased) {
            self.judge_case(&mut scan, path);
        }
        for file_id in blocks.items {
            if scan.claimed.contains_key(&file_id) {
                continue;
            }
            // Those of a file this device knows are told with it.
            if self.state.memory().known_file(&file_id).is_some() {
                continue;
            }
            let blocks = BlockFile {
                file_id,
                sealed_len: sealed_len(),
            };
            let len = store.blocks_len(&blocks)?;
            let aside = scan.aside.iter().find(|(_, named)| **named == file_id);
            let detail = match aside {
                Some((path, _)) => {
                    format!("{len} bytes that only {path} names, which is no entry")
                }
                None => format!(
                    "{len} bytes that no entry names: of a file whose header is still on its way \
                     or was taken away, or left over"
                ),
            };
            let is_certain = scan.blind == 0 && scan.unparsed == 0 && aside.is_none();
            let disk_path = layout::blocks_path(&file_id);
            scan.add(Kind::OrphanBlocks, None, disk_path, detail)
                .is_certain = is_certain;
        }
        self.check_missing(&mut scan)?;

        for outcome in self.kept()? {
            let (path, detail) = match outcome {
                Outcome::Lost { dir_id, name, path } => {
                    let detail = format!(
                        "a change of this device to {} that was interrupted. The file was \
                         changed elsewhere before it could be finished, or whoever made the \
                         change may not write any more. So it was not stored, and no command \
                         reads it: if you still have what you wrote, store it again. After that \
                         nothing needs this file",
                        layout::entry_path(&dir_id, &name)
                    );
                    (path, detail)
                }
                Outcome::Damaged { path } => {
                    let detail = "a change of this device that was interrupted. Its journal is \
                                  damaged, so it was not stored, and no command reads it. \
                                  Nothing needs this file";
                    (path, detail.into())
                }
                Outcome::Applied { .. } => continue,
            };
            scan.add(Kind::Kept, None, path, detail);
        }
        if scan.searched.found.len() > MOST_KEPT {
            scan.searched = Searched::default();
        }
        self.searched = std::mem::take(&mut scan.searched);
        // Whatever was made of a read that has failed, it can have hidden anything.
        let has_failed = self.changes.store().disk().failed_reads() != failed_before;
        if has_failed {
            for finding in &mut scan.findings {
                finding.is_certain &= !finding.kind.is_by_absence();
            }
        }
        Ok(Report {
            is_complete: !has_failed && scan.blind == scan.ignored,
            findings: scan.findings,
        })
    }

    /// Entries that this device knows and has not deleted, and that no listing
    /// has accepted. Nothing in the format is left of a deleted entry, so
    /// whether another device has deleted it cannot be told; only that
    /// deleting takes the content too, if it was not interrupted.
    ///
    /// Each is told by itself, or with the directory it was in: by a directory
    /// that is told here and not ignored, or is there and cannot be listed. Only
    /// one that nothing is left of is not told if another file has its place:
    /// that is how every file looks that somebody has deleted and made anew.
    fn check_missing(&self, scan: &mut Scan) -> Result<(), Error> {
        for (index, file_id) in std::mem::take(&mut scan.instead) {
            if !scan.accepted.contains(&file_id) {
                scan.findings[index].detail += &format!("; {NOT_IN_PLACE}");
            }
        }
        let store = self.changes.store();
        let is_certain = scan.blind == 0 && scan.unparsed == 0;
        let mut found = Vec::new();
        // Directories that are there or told by themselves.
        let mut told = BTreeSet::new();
        // What nothing is left of, by the directory it was in: the number of
        // files, and the directories.
        let mut lost = BTreeMap::<_, (u64, Vec<[u8; 16]>)>::new();
        for known in self.state.memory().known() {
            let id = &known.file_id;
            if scan.accepted.contains(id) || scan.alarmed.contains(id) {
                told.extend(known.dir_id);
                continue;
            }
            let signed = scan.signed.get(id);
            let lies = match signed.or(scan.headers_of(id).next()) {
                Some(path) => format!("; a header that names it lies at {path}"),
                None => String::new(),
            };
            let dir = scan.listed.get(&known.parent_dir_id);
            let of = match dir.map(String::as_str) {
                None => String::new(),
                Some("") => " in the top directory".into(),
                Some(dir) => format!(" in {dir}"),
            };
            let blocks = BlockFile {
                file_id: known.file_id,
                sealed_len: sealed_len(),
            };
            let why = match known.is_replaced {
                false => {
                    "there is no header in its place that is accepted. One is still on its way, \
                     or the deletion on another device, or somebody has taken it away"
                }
                true => {
                    "another one has its place by now, and no header of this one is accepted. If \
                     another device has moved it, the header is still on its way or somebody has \
                     taken it away; if it was deleted, the rest of that is still on its way"
                }
            };
            // What cannot be read is there.
            let len = match store.blocks_len(&blocks) {
                Ok(len) => Some(format!("{len} bytes")),
                Err(e) if is_failed_read(&e) => Some(format!("the content ({e})")),
                Err(_) => None,
            };
            if let Some(len) = len {
                let detail = format!(
                    "{len} of a file{of} that this device knows and has not deleted; {why}{lies}"
                );
                found.push((known, layout::blocks_path(&known.file_id), detail));
                continue;
            }
            let folder = known.dir_id.map(|id| layout::directory_path(&id));
            if let (Some(id), Some(folder)) = (known.dir_id, folder)
                && scan.apart.contains(&id)
            {
                let detail = format!(
                    "the folder of a directory{of} that this device knows and has not deleted; \
                     {why}{lies}"
                );
                found.push((known, folder, detail));
                continue;
            }
            if let Some(path) = signed {
                let detail = format!(
                    "a header of something{of} that this device knows and has not deleted; \
                     {why}"
                );
                found.push((known, path.clone(), detail));
                continue;
            }
            if !known.is_replaced {
                let (files, dirs) = lost.entry(known.parent_dir_id).or_default();
                match known.dir_id {
                    Some(id) => dirs.push(id),
                    None => *files += 1,
                }
            }
        }
        let found = found.into_iter().map(|(known, path, detail)| {
            // For somebody who knows that it was deleted: if that was
            // interrupted on another device, the rest stays for ever.
            let ignorable = Ignorable::gone(&known);
            if !self.state.is_ignored(&ignorable) {
                told.extend(known.dir_id);
            }
            (ignorable, path, detail)
        });
        let found: Vec<_> = found.collect();

        let mut gone = Vec::new();
        let inner: BTreeSet<_> = lost.values().flat_map(|(_, dirs)| dirs).copied().collect();
        let outer: Vec<_> = lost
            .keys()
            .filter(|id| !inner.contains(*id))
            .copied()
            .collect();
        for dir_id in outer {
            let (files, dirs) = lost.remove(&dir_id).expect("it is one of them");
            if scan.listed.contains_key(&dir_id) || !told.contains(&dir_id) {
                gone.push((dir_id, files, dirs.len() as u64));
            }
            // Either way that says it for all that was in these.
            let mut below = dirs;
            while let Some(dir_id) = below.pop() {
                below.extend(lost.remove(&dir_id).into_iter().flat_map(|(_, dirs)| dirs));
            }
        }
        // Left are directories that were in each other, and what was in them.
        let left = lost.into_iter();
        gone.extend(left.map(|(dir_id, (files, dirs))| (dir_id, files, dirs.len() as u64)));

        for (dir_id, files, dirs) in gone {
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
            let path = scan.listed.get(&dir_id).map(|path| match &**path {
                "" => "/".to_string(),
                path => path.to_string(),
            });
            let of = match path {
                Some(_) => "",
                None => ", in a directory that is not here either",
            };
            let detail = format!(
                "not here any more, though this device knows it and has not deleted it: {}{of}. \
                 It looks like this after another device has deleted something, and just so if \
                 somebody keeps it from this device. If nobody has deleted anything, look into \
                 the history of the sync service",
                what.join(" and ")
            );
            let folder = layout::directory_path(&dir_id);
            scan.add(Kind::Missing, path, folder, detail).is_certain = is_certain;
        }
        for (ignorable, path, detail) in found {
            self.tell_refused(
                scan,
                Kind::HeaderMissing,
                None,
                path,
                detail,
                Some(ignorable),
            )
            .is_certain = is_certain;
        }
        Ok(())
    }

    /// Adds what a human can decide to ignore, or has.
    fn tell_refused<'a>(
        &self,
        scan: &'a mut Scan,
        kind: Kind,
        path: Option<String>,
        disk_path: String,
        detail: String,
        ignorable: Option<Ignorable>,
    ) -> &'a mut Finding {
        let (kind, detail) = match &ignorable {
            Some(what) if self.state.is_ignored(what) => {
                let text = "you have chosen to ignore this, and it is not used";
                (Kind::Ignored, format!("{detail}; {text}"))
            }
            _ => (kind, detail),
        };
        let finding = scan.add(kind, path, disk_path, detail);
        finding.ignorable = ignorable;
        finding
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
            let is_nameless = layout::is_renaming(name) && layout::renamed_path(&path).is_none();
            if let Some(entry) = &named {
                self.note_signed(scan, entry, &path);
            }
            let named = named.map(|entry| entry.header.file_id);
            if is_nameless {
                // The place it would belong to may be in another case itself.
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
                scan.add(Kind::Foreign, None, path, detail.into());
                continue;
            }
            self.judge_beside(scan, path);
        }
    }

    /// A file that has no name of the format. In the folders where headers,
    /// blocks and files of who has access are it can be one of them that a
    /// sync client has put aside, so its content is looked at.
    fn judge_beside(&self, scan: &mut Scan, path: String) {
        let (kind, what) = match is_aside(&path) {
            true => (Kind::Tmp, "left by an interrupted write"),
            false => (Kind::Foreign, "not a file of the storage"),
        };
        let (kind, detail) = match path.split('/').collect::<Vec<_>>()[..] {
            ["d", _, _, _] => match self.beside(&path) {
                Beside::Same(right) => {
                    let is_tmp = kind == Kind::Tmp;
                    let kind = if is_tmp { kind } else { Kind::ConflictCopy };
                    (kind, format!("the same as {right}, which is there"))
                }
                Beside::Version(version) => return self.tell_version(scan, path, &version),
                Beside::Unsigned => (
                    kind,
                    format!("{what}: a header that nobody has signed who is known here"),
                ),
                Beside::Unparsed => (
                    kind,
                    format!("{what}, or a copy of a header of which only a part has arrived"),
                ),
            },
            ["config", name] if name.contains(".clc") || name.contains(".clw") => {
                let detail = "named like a file that says who has access or how somebody signs \
                              in, with something added; it can be the only copy of that file";
                scan.add(Kind::ConflictCopy, None, path, detail.into());
                return;
            }
            ["request", _] => (kind, format!("{what}, or a copy of a request")),
            ["b", _, _] if !files_in_name(&path).is_empty() => {
                let detail = "named like the content of a file, with something added; it can be \
                              the only copy of that version";
                scan.add(Kind::ConflictCopy, None, path, detail.into());
                return;
            }
            _ => (kind, what.into()),
        };
        // It holds nothing that is not there under the right name too.
        scan.add(kind, None, path, detail).is_note = true;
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
            (EntryKind::File, _) => {
                let blocks = layout::blocks_path(&h.file_id);
                detail.push_str(&format!(
                    "; its content is in {blocks} or in a file named like that with something added"
                ));
            }
            (_, Some((_, EntryMeta::Directory { dir_id, .. }))) => {
                scan.held.insert(*dir_id);
                let folder = layout::directory_path(dir_id);
                detail.push_str(&format!("; a directory is behind it, with {folder}"));
            }
            (EntryKind::Directory, _) => {
                scan.blind += 1;
                detail.push_str("; a directory is behind it");
                if kind == Kind::Tmp {
                    // Then the name it was to get is there, and opens it.
                    let hint = "; if it is of an import that was stopped, run the same import \
                                again: that finishes it";
                    detail.push_str(hint);
                }
            }
            (EntryKind::Symlink, _) => {}
        }
        scan.add(kind, named, path, detail);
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
            // By its content alone: the name is the hash of that.
            ["config", _] => {
                let file = layout::misnamed_access_file(&path);
                file.is_some_and(|file| {
                    let store = self.changes.store();
                    let bytes = store.read_access_at(&path, file.kind, 0);
                    bytes.is_ok_and(|bytes| Sha256::digest(bytes)[..] == file.hash)
                })
            }
            ["request", file] => {
                let stem = file.strip_suffix(".clq").expect("it fits the format");
                let bytes = disk.read(&path, MAX_REQUEST_LEN).unwrap_or_default();
                Request::read(&bytes, self.id(), stem).is_ok()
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
                    Named::Right { name, behind } => {
                        self.claim_header(scan, &bytes, &path);
                        scan.hold(&behind);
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
        let detail = match (is_proven, kind) {
            (true, Kind::HalfRenamed) => {
                format!("a repair was interrupted on the way to {right}")
            }
            (true, _) => format!("its name is {right}"),
            (false, Kind::HalfRenamed) => format!(
                "named as if on the way to {right}; nothing proves that it belongs to this \
                 storage, so it is left"
            ),
            (false, _) => format!(
                "would be {right} but for the case of its name; nothing proves that it \
                 belongs to this storage, so it is left"
            ),
        };
        let right_name = is_proven.then_some(RightName { path: right, hash });
        scan.add(kind, None, path, detail).right_name = right_name;
    }

    /// A file with the name of a request.
    fn check_request(&self, scan: &mut Scan, stem: String) -> Result<(), Error> {
        let path = layout::request_path(&stem);
        let too_long = "has the name of a request, but is longer than one can be";
        let bytes = match self.changes.store().read_request(&stem) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) if e.kind() == ErrorKind::FileTooLarge => {
                scan.add(Kind::Foreign, None, path, too_long.into());
                return Ok(());
            }
            bytes => bytes?,
        };
        let request = match Request::read(&bytes, self.id(), &stem) {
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
                scan.add(Kind::Foreign, None, path, detail);
                return Ok(());
            }
        };
        let fingerprint = fingerprint_groups(&request.fingerprint());
        match self.asks(request.keys.id()) {
            Asks::Answered => {
                let detail = format!("its keys, {fingerprint}, belong to a member by now");
                scan.add(Kind::AnsweredRequest, None, path, detail);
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
                     former member, since a change to who has access is missing"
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
        let is_signed = verify_file(&self.people, h, &entry.signature).is_ok();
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
            Some(full) => shorten(full),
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
        let behind = match open_entry(&self.people, dir_id, &name, bytes) {
            Ok((_, _, EntryMeta::Directory { dir_id, .. })) => Behind::Folder(dir_id),
            Ok(_) => Behind::Plain,
            // Its root is on its way, but the name and the place are signed.
            Err(FormatError::UnknownRoot) if entry.check_place(dir_id, &name).is_ok() => {
                Behind::Unknown
            }
            Err(_) => return Named::Unrelated,
        };
        Named::Right { name, behind }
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
            scan.accepted.insert(file_id);
        }
        let is_here = |problem: &Problem| !matches!(problem.why, Why::NotHere);
        if listing.problems.iter().all(is_here) {
            scan.listed.insert(*dir.id(), path.into());
        }
        for problem in listing.problems {
            let problem = self.judge_place(dir, problem);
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
                    let detail = "the folder of this directory is not here: it is still on its \
                                  way, or the directory is empty and your service does not \
                                  carry empty folders";
                    let path = Some(path.into());
                    let found = scan.add(Kind::NotHere, path, folder.clone(), detail.into());
                    found.without_folder = Some(*dir.id());
                    continue;
                }
                Why::Alarm(alarm) => (Kind::Alarm, Error::Alarm(*alarm).to_string()),
                Why::Invalid(e) => (Kind::Invalid, format!("damaged or forged ({e:?})")),
                Why::NewerConfig => (Kind::NewerConfig, Error::NewerConfig.to_string()),
                Why::NoKey { by } => (Kind::NewerConfig, Error::NoKey { by: *by }.to_string()),
                Why::FormerMember { is_known: true } => (
                    Kind::FormerMember,
                    "signed by somebody who may not write here, or not any more. This device had \
                     accepted it before; it is not used now, and this version of the program \
                     cannot take it over"
                        .into(),
                ),
                Why::FormerMember { is_known: false } => (
                    Kind::FormerMember,
                    "signed by somebody who may not write here, or not any more; it is not used"
                        .into(),
                ),
                Why::Io(e) => (Kind::Unreadable, e.to_string()),
            };
            if matches!(problem.why, Why::Invalid(_))
                && (self.put_aside(scan, &disk_path, &problem.disk_name)
                    || self.misnamed(scan, dir, path, &problem)?)
            {
                continue;
            }
            let is_signed = !matches!(problem.why, Why::Invalid(_) | Why::Io(_));
            if kind == Kind::NewerConfig {
                scan.blind += 1;
            }
            let ignorable = self.ignorable(dir, &problem);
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
                    scan.ignored += u64::from(problem.is_ignored);
                    detail.push_str("; it may be a directory");
                }
            }
            let belongs = self.known_at(dir, &problem.disk_name);
            let entry = self.entry_at(&disk_path);
            let names = entry.map(|entry| entry.header.file_id);
            if kind == Kind::Alarm && !problem.is_ignored && names == belongs {
                scan.alarmed.extend(belongs);
            }
            if ignorable.is_some() {
                let memory = self.state.memory();
                let names = names.filter(|id| memory.known_file(id).is_some());
                let files = BTreeSet::from_iter([belongs, names].into_iter().flatten());
                let index = scan.findings.len();
                scan.instead.extend(files.into_iter().map(|id| (index, id)));
            }
            self.tell_refused(scan, kind, named, disk_path, detail, ignorable);
        }
        for item in listing.items {
            let item_path = join(path, &item.name);
            let disk_path = layout::entry_path(dir.id(), item.disk_name());
            match item.meta.kind() {
                EntryKind::Directory => match self.enter(dir, &item) {
                    Ok(inner) => dirs.push((inner, item_path)),
                    Err(e) => {
                        scan.add(Kind::Unreadable, Some(item_path), disk_path, e.to_string());
                    }
                },
                EntryKind::File => {
                    self.check_blocks(scan, &item, &item_path, read_data)?;
                    if item.name.starts_with(UNFINISHED) {
                        // Another device may be at it right now, and the file
                        // keeps its id when it gets its name.
                        let detail = "a part of a large file: it is still being stored, or that \
                                      was interrupted";
                        scan.add(Kind::UploadPart, Some(item_path), disk_path, detail.into());
                    }
                }
                EntryKind::Symlink => {}
            }
        }
        Ok(())
    }

    /// An entry that waits for a root says already where it belongs. If that is
    /// somewhere else, somebody has put it here, and waiting does not help. If only
    /// the case of its name has changed, [`Storage::misnamed`] says so.
    fn judge_place(&self, dir: &Dir, mut problem: Problem) -> Problem {
        let store = self.changes.store();
        if matches!(problem.why, Why::NewerConfig | Why::NoKey { .. })
            && let Ok(bytes) = store.read_entry(dir.id(), &problem.disk_name)
            && let Ok(entry) = EntryFile::decode(&bytes)
            && let Err(e) = entry.check_place(dir.id(), &problem.disk_name)
            && is_signed(&self.people, &entry)
        {
            problem.why = Why::Invalid(e);
            let ignorable = self.ignorable(dir, &problem);
            problem.is_ignored = ignorable.is_some_and(|what| self.state.is_ignored(&what));
        }
        problem
    }

    /// An entry that does not open under the name it was found: whether it is
    /// a copy that a sync client has put aside. What some of them add to a
    /// name, such as that of the device, leaves it a name of the format. A
    /// header under the name of another entry is no such copy: somebody has
    /// put it there.
    fn put_aside(&self, scan: &mut Scan, disk_path: &str, disk_name: &str) -> bool {
        let is_made_of = |stem: &str| disk_name.len() > stem.len() && disk_name.starts_with(stem);
        match self.beside(disk_path) {
            Beside::Same(right) if is_made_of(last_name(&right).trim_end_matches(".clh")) => {
                let detail = format!("the same as {right}, which is there");
                scan.add(Kind::ConflictCopy, None, disk_path.into(), detail)
                    .is_note = true;
            }
            Beside::Version(version) if version.stem.as_deref().is_some_and(is_made_of) => {
                self.claim_entry(scan, &version.entry, disk_path);
                self.tell_version(scan, disk_path.into(), &version);
            }
            _ => return false,
        }
        true
    }

    /// Takes down that there is a header at `path` which names its file.
    fn claim_entry(&self, scan: &mut Scan, entry: &EntryFile, path: &str) {
        scan.claim(entry.header.file_id, path);
        self.note_signed(scan, entry, path);
    }

    /// The same for the bytes of a header.
    fn claim_header(&self, scan: &mut Scan, bytes: &[u8], path: &str) {
        if let Ok(entry) = EntryFile::decode(bytes) {
            self.claim_entry(scan, &entry, path);
        }
    }

    fn note_signed(&self, scan: &mut Scan, entry: &EntryFile, path: &str) {
        if self.is_current(entry) {
            scan.signed.insert(entry.header.file_id, path.into());
        }
    }

    /// The file that belongs at this place, as far as this device knows.
    fn known_at(&self, dir: &Dir, disk_name: &str) -> Option<[u8; 16]> {
        // A short name is the hash of the whole one.
        let whole = BASE64URL_NOPAD.decode(disk_name.as_bytes()).ok();
        let whole = whole.and_then(|hash| hash.try_into().ok());
        let mut hashes = [Some(Sha256::digest(disk_name).into()), whole].into_iter();
        let known = |hash: &[u8; 32]| self.state.memory().known_at(dir.id(), hash);
        hashes.find_map(|hash| Some(known(&hash?)?.file_id))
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
            Named::Right { name, behind } => {
                self.claim_header(scan, &bytes, &disk_path);
                scan.hold(&behind);
                let right = layout::entry_path(dir.id(), &name);
                let plain = open_entry(&self.people, dir.id(), &name, &bytes);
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
                scan.add(Kind::WrongCase, named, disk_path, detail)
                    .right_name = Some(RightName { path: right, hash });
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
            Err(Error::FormerMember) => self.open_former(dir, disk_name, bytes).ok()?,
            _ => {
                let opened = open_entry(&self.people, dir.id(), disk_name, bytes);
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
        // Also if it is forged: blocks that something names are not left over.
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
        item: &Item,
        path: &str,
        read_data: bool,
    ) -> Result<(), Error> {
        let Some(blocks) = self.blocks_of(item)? else {
            return Ok(());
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
                return Ok(());
            }
            Ok(len) => len,
        };
        if stored < signed {
            let detail = format!("{stored} of {signed} bytes are here");
            scan.add(Kind::BlocksMissing, Some(path.into()), disk_path, detail);
            return Ok(());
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
        if stored > signed {
            let what = match is_ours {
                true => {
                    "left by an interrupted write, or of a newer version whose header is not here \
                     yet. The file can be read, and not changed; a copy under another name can"
                }
                false => "what is before them is not of this version either",
            };
            let detail = format!(
                "{} bytes after the end of the file: {what}",
                stored - signed
            );
            scan.add(Kind::ExtraBlocks, Some(path.into()), disk_path, detail);
        }
        Ok(())
    }

    /// Reads a whole file; returns the blocks that do not belong to it.
    fn bad_blocks(&self, item: &Item) -> Result<Vec<u64>, Error> {
        let content = self.open_file(item)?;
        let mut bad = Vec::new();
        for index in 0..content.size().div_ceil(BLOCK_SIZE as u64) {
            match self.read(&content, index * BLOCK_SIZE as u64, BLOCK_SIZE) {
                // It is the content of somebody's file.
                Ok(mut plain) => plain.zeroize(),
                Err(Error::BlockMismatch | Error::BlocksMissing) => bad.push(index),
                Err(e) => return Err(e),
            }
        }
        Ok(bad)
    }

    /// Folders that the root does not lead to. Their entries are read but
    /// never judged by the memory: nothing says that they are in effect. What they
    /// say about who has access counts as that of any other.
    fn check_apart(&mut self, scan: &mut Scan, apart: BTreeSet<[u8; 16]>) -> Result<(), Error> {
        scan.apart.clone_from(&apart);
        // The folder in which the entry of a directory is, and its name.
        let mut parents = BTreeMap::new();
        let mut entries = BTreeMap::new();
        for id in &apart {
            let dir = Dir::of(vec![*id]);
            let found = match self.changes.store().entries(id) {
                Err(e) => {
                    let folder = layout::directory_path(id);
                    scan.add(Kind::Unreadable, None, folder, e.to_string());
                    continue;
                }
                Ok(found) => found,
            };
            self.see_all_in(id, &found);
            let store = self.changes.store();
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
            // Before any folder is judged: an entry among them can hold one.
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

        let known = self.state.memory().known();
        let known: BTreeSet<_> = known.filter_map(|known| known.dir_id).collect();
        for (id, (count, files)) in entries {
            if parents.contains_key(&id) || scan.held.contains(&id) {
                continue;
            }
            let is_known = known.contains(&id);
            let disk_path = layout::directory_path(&id);
            if count == 0 {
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
                    scan.add(Kind::LeftoverFolder, None, disk_path, detail)
                        .is_certain = scan.blind == 0;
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
            scan.add(kind, None, disk_path, detail).is_certain = scan.blind == 0;
        }
        Ok(())
    }

    /// Gives a file or a folder the name back that [`Finding::fix`] found for
    /// it, and does nothing else. `InvalidInput` if there is none, `Changed` if
    /// the finding is no longer as it was shown.
    ///
    /// If nothing is in `config/` and an interrupted change waits for it, it puts the
    /// copies of this device back: only a person can know that nothing is on its way any
    /// more.
    pub fn repair(&mut self, finding: &Finding) -> Result<(), Error> {
        // This writes no content and only gives a name back, perhaps to the very
        // file that something waits for. So nobody waits but whoever was removed.
        if let Err(e @ Error::Revoked) = self.may_write() {
            return Err(e);
        }
        let Some(RightName { path, hash }) = &finding.right_name else {
            return Err(invalid_input("nothing can be repaired here"));
        };
        if finding.kind == Kind::Missing {
            self.with_people(|people, desk| people.settle(desk));
            let is_back = self.changes.store().has_changes();
            return is_back.then_some(()).ok_or(Error::WasAway);
        }
        let store = self.changes.store();
        let found = &finding.disk_path;
        if let Some(hash) = hash {
            let bytes = store.disk().read(found, MAX_ENTRY_LEN)?;
            if *hash != *Sha256::digest(bytes) {
                return Err(clatra_storage::Error::Changed.into());
            }
        }
        Ok(store.restore_name(found, path)?)
    }

    /// Makes the folder of a directory that has none, so that it is empty and can be
    /// written to, after a person has said that nothing is on its way any more. What
    /// arrives later is in it all the same. `InvalidInput` if the finding is about
    /// something else, see [`Fix::Folder`].
    pub fn make_folder(&mut self, finding: &Finding) -> Result<(), Error> {
        self.finish_changes()?;
        let dir_id = finding.without_folder;
        let dir_id = dir_id.ok_or_else(|| invalid_input("this is no directory without a folder"));
        Ok(self.changes.store().create_directory(&dir_id?)?)
    }

    /// Has this device tell a refused entry, or one that is gone, as
    /// [`Kind::Ignored`] from now on, after a human has looked at it. Nothing
    /// else changes: what was refused stays refused, and stays in the folder.
    ///
    /// It holds for whoever has signed in, for exactly this version at this
    /// place, and until something that is in order has been seen there.
    /// `InvalidInput` if the finding has no [`Finding::id`] or is ignored
    /// already.
    pub fn ignore(&mut self, finding: &Finding) -> Result<(), Error> {
        match &finding.ignorable {
            Some(what) if finding.kind != Kind::Ignored => self.state.ignore(what),
            _ => return Err(invalid_input("this is nothing to ignore")),
        }
        Ok(self.state.save()?)
    }

    /// Takes [`Storage::ignore`] back, also for whatever else was ignored at
    /// the same place. `InvalidInput` if the finding is not
    /// [`Kind::Ignored`].
    pub fn stop_ignoring(&mut self, finding: &Finding) -> Result<(), Error> {
        match &finding.ignorable {
            Some(what) if finding.kind == Kind::Ignored => self.state.stop_ignoring(what),
            _ => return Err(invalid_input("this is not ignored")),
        }
        Ok(self.state.save()?)
    }
}

fn invalid_input(why: &str) -> Error {
    io::Error::new(ErrorKind::InvalidInput, why).into()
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
        // They belong to what was remembered only for the trial. What was found out
        // about who has access stays, and is told only once.
        let mut index = 0;
        self.storage.notices.retain(|notice| {
            index += 1;
            index <= self.notices || !matches!(notice, Notice::Reused { .. })
        });
    }
}

#[cfg(test)]
mod tests {
    use clatra_core::memory::Alarm;
    use clatra_storage::testing::TestDisk;

    use super::*;
    use crate::testing::{Person, Test, World, put_dir_at, put_dir_with_id};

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
        world.second(local)
    }

    fn kinds(report: &Report) -> Vec<Kind> {
        let mut kinds: Vec<_> = report.findings.iter().map(|f| f.kind).collect();
        kinds.sort();
        kinds
    }

    fn count(report: &Report, kind: Kind) -> usize {
        report.findings.iter().filter(|f| f.kind == kind).count()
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

    fn is_changed(result: Result<(), Error>) -> bool {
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
        // This device knows the two and the file in one of them, and can reach
        // none of the three.
        assert_eq!(count(&report, Kind::Cycle), 1);
        assert_eq!(count(&report, Kind::HeaderMissing), 3);
        assert_eq!(report.findings.len(), 4);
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
        // With what this device knows in it, which is as far away.
        assert_eq!(count(&report, Kind::HeaderMissing), 3);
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
        assert_eq!(count(&report, Kind::Invalid), 1);
        assert_eq!(count(&report, Kind::HeaderMissing), 4);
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
        // The one it had is gone, and nothing leads to the file.
        let expected = [Kind::Alarm, Kind::HeaderMissing, Kind::HeaderMissing];
        assert_eq!(kinds(&report), expected);
        let expected = format!(
            "{}; a directory is behind it",
            Error::Alarm(Alarm::Conflict)
        );
        assert_eq!(only(&report, Kind::Alarm).detail, expected);
    }

    /// The entry of a directory has not arrived, and nor has the removal that a
    /// file in it names.
    #[test]
    fn missing_change_that_a_header_apart_names_is_remembered() {
        let (world, local, bob) = (World::new(), TestDisk::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        drop(bob.join(&world, &mut a));
        let mut b = second(&world, &local);
        let before = world.access_files();
        a.revoke(&[bob.id()]).unwrap();
        let dir = mkdir(&mut a, &root, "dir");
        save(&mut a, &dir, "file", b"after the removal");
        world.hold_back(&before);
        let entry = a.get(&root, "dir").unwrap();
        let path = layout::entry_path(root.id(), entry.disk_name());
        world.disk.remove_file(&path).unwrap();

        b.prepare_to_write().unwrap();
        assert_eq!(count(&b.check(false).unwrap(), Kind::Unreached), 1);
        // Bob has the root under which it would write.
        let result = b.prepare_to_write();
        assert!(matches!(result, Err(Error::Waits(_))), "{result:?}");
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
        let extra = only(&report, Kind::ExtraBlocks);
        let lost = only(&report, Kind::OrphanBlocks);
        assert_eq!(extra.path.as_deref(), Some("long"));
        assert!(extra.is_note && lost.is_note);
        // Nothing is cut, by looking or by repairing.
        assert!(s.repair(extra).is_err() && s.repair(lost).is_err());
        assert!(s.changes.store().blocks_len(&long_blocks).unwrap() > signed);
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

        let report = s.check(false).unwrap();
        let expected = [Kind::Foreign, Kind::LeftoverFolder, Kind::LeftoverFolder];
        assert_eq!(kinds(&report), expected);
        assert_eq!(s.changes.store().directories().unwrap().items.len(), 3);
        assert!(report.findings.iter().all(|f| f.is_note));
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
            "config/copy.txt",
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
        // Whole paths from the folder of the storage.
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
        for finding in &report.findings {
            assert!(finding.is_note && finding.fix() == Fix::None, "{finding:?}");
            assert!(s.repair(finding).is_err() && s.ignore(finding).is_err());
        }
        assert_eq!(kinds(&s.check(false).unwrap()), expected);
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

    /// That the change with its root is on its way does not make it damaged.
    #[test]
    fn name_in_another_case_under_a_root_to_come_can_be_told() {
        let (world, local) = (World::new(), TestDisk::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = world.second(&local);
        let before = world.access_files();
        a.revoke(&[]).unwrap();
        // Written in lower case one could be a name of the format, the other not.
        let mut wanted = BTreeSet::from([true, false]);
        let mut paths = Vec::new();
        for n in 0..10_000 {
            let name = n.to_string();
            let (_, disk_name) = a.disk_name(&root, &name).unwrap();
            let lower = disk_name.to_ascii_lowercase();
            let is_fit = lower != disk_name && letters(&lower) <= MOST_LETTERS as usize;
            let is_name = BASE64URL_NOPAD.decode(lower.as_bytes()).is_ok();
            if is_fit && wanted.remove(&is_name) {
                // Nobody can say what is in the second before its root is here.
                match is_name {
                    true => drop(save(&mut a, &root, &name, b"data")),
                    false => drop(mkdir(&mut a, &root, &name)),
                }
                paths.push(layout::entry_path(root.id(), &disk_name));
            }
        }
        assert!(wanted.is_empty());
        let late = world.hold_back(&before);
        let changed = paths.iter();
        let changed = changed.map(|path| rename_last(&world, path, str::to_ascii_lowercase));
        let changed: Vec<String> = changed.collect();

        let report = b.check(true).unwrap();
        assert!(!report.is_complete);
        for (path, changed) in paths.iter().zip(&changed) {
            let mut found = report.findings.iter().filter(|f| f.disk_path == *changed);
            let (found, more) = (found.next().unwrap(), found.next());
            assert_eq!((found.kind, found.fix()), (Kind::WrongCase, Fix::Safe));
            assert_eq!(found.detail, format!("its name is {path}"));
            assert!(more.is_none());
            b.repair(found).unwrap();
        }
        // Now they wait like any other, and what they wait for is told by itself.
        let mut report = b.check(true).unwrap();
        report.findings.retain(|f| f.kind != Kind::ChangeMissing);
        assert!(report.findings.iter().all(|f| f.is_note), "{report:?}");
        world.bring(&late);
        b.refresh().unwrap();
        assert!(b.check(true).unwrap().findings.is_empty());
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
            let config = world.access_files().into_keys().next().unwrap();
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
        assert_eq!(kinds(&report), [Kind::Misnamed, Kind::HeaderMissing]);
        let gone = &only(&report, Kind::HeaderMissing).detail;
        assert!(
            gone.contains(&format!("names it lies at {changed}")),
            "{gone}"
        );
        let found = only(&report, Kind::Misnamed);
        assert_eq!((&*found.disk_path, found.fix()), (&*changed, Fix::None));
        assert!(s.repair(found).is_err());
        // Its blocks are named.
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

            let after = restore_names(&mut s);
            assert!(after.findings.is_empty() && after.is_complete, "{after:?}");
            assert!(s.check(true).unwrap().findings.is_empty());

            // Beside the right name it is left.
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
        // Until it has its name back, nothing leads to it or to the file.
        let expected = [Kind::WrongCase, Kind::HeaderMissing, Kind::HeaderMissing];
        assert_eq!(kinds(&report), expected);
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
        assert!(!report.is_complete);
    }

    /// Whatever it is that cannot be read, the check is not a clean one.
    #[test]
    fn failing_read_is_never_a_clean_check() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let dir = mkdir(&mut s, &root, "dir");
        save(&mut s, &dir, "file", &[3; 70_000]);
        let is_clean = |report: Result<Report, Error>| {
            report.is_ok_and(|r| r.is_complete && r.findings.iter().all(|f| f.is_note))
        };
        assert!(is_clean(s.check(true)));
        let files = world.disk.files().into_iter().map(|(path, _)| path);
        let mut paths = BTreeSet::from([String::new()]);
        for path in files {
            let folders = path
                .match_indices('/')
                .map(|(at, _)| path[..at].to_string());
            paths.extend(folders);
            paths.insert(path);
        }
        assert!(paths.len() > 12, "{paths:?}");
        for path in paths {
            world.disk.set_readable(&path, false);
            assert!(!is_clean(s.check(true)), "{path}");
            // Which bytes are in the blocks is not asked in the other case.
            let is_content = path.ends_with(".clb");
            assert_eq!(is_clean(s.check(false)), is_content, "{path}");
            world.disk.set_readable(&path, true);
        }
        // Much is read twice, and the second time it succeeds.
        let mut count = 0;
        loop {
            world.disk.fail_read_after(count);
            let report = s.check(true);
            if world.disk.resume() {
                break;
            }
            assert!(!is_clean(report), "read {count}");
            count += 1;
        }
        assert!(count > 30, "{count}");
        assert!(is_clean(s.check(true)));
    }

    /// One read that fails can hide a finding, or make another of it. So the check is
    /// not complete, and nobody is told to delete something for sure.
    #[test]
    fn one_failed_read_hides_nothing_in_silence() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        let bob = Person::new();
        let mut b = bob.join(&world, &mut s);
        let names = ["one", "two", "three"];
        let [one, two, three] = names.map(|name| save(&mut s, &root, name, &[7; 70_000]));
        save(&mut b, &root, "of bob", b"x");
        mkdir(&mut s, &root, "dir");
        s.list(&root).unwrap();
        s.revoke(&[bob.id()]).unwrap();
        drop(b);
        let path = |item: &Item| layout::entry_path(root.id(), item.disk_name());
        world.disk.remove_file(&path(&one)).unwrap();
        let copy = |item: &Item| format!("{} (conflicted copy).clh", path(item));
        world.disk.rename(&path(&two), &copy(&two)).unwrap();
        let bytes = world.disk.read(&path(&three), u64::MAX).unwrap();
        world.disk.create(&copy(&three), &bytes).unwrap();
        let store = s.changes.store();
        let (file_id, sealed_len) = ([7; 16], sealed_len());
        let orphan = BlockFile {
            file_id,
            sealed_len,
        };
        store.create_blocks(&orphan).unwrap();
        store.create_directory(&[8; 16]).unwrap();
        let all = s.check(true).unwrap();
        assert!(all.is_complete && all.findings.iter().all(|f| f.is_certain));
        let kinds = kinds(&all);
        for kind in [
            Kind::OrphanBlocks,
            Kind::LeftoverFolder,
            Kind::HeaderMissing,
        ] {
            assert!(kinds.contains(&kind), "{all:?}");
        }
        let content = layout::blocks_path(&one.entry.header.file_id);
        let mut count = 0;
        loop {
            world.disk.fail_read_after(count);
            let report = s.check(true);
            if world.disk.resume() {
                break;
            }
            if let Ok(report) = report {
                assert!(!report.is_complete, "read {count}");
                let found = &report.findings;
                let is_known = |f: &Finding| {
                    let mut all = all.findings.iter();
                    // Of a copy it says whether there is one under the right name.
                    let is_same =
                        |g: &Finding| f.kind != Kind::ConflictCopy || f.detail == g.detail;
                    all.any(|g| (g.kind, &g.disk_path) == (f.kind, &f.disk_path) && is_same(g))
                };
                let is_sure = |f: &Finding| match f.kind {
                    Kind::Unreadable => false,
                    kind => f.is_certain && (kind.is_by_absence() || !is_known(f)),
                };
                assert!(!found.iter().any(is_sure), "read {count}: {report:?}");
                // It is not said to be gone.
                let is_told = found.iter().any(|f| f.disk_path == content);
                assert!(is_told, "read {count}: {report:?}");
            }
            count += 1;
        }
        assert!(count > 30, "{count}");
        assert!(s.check(true).unwrap().is_complete);
    }

    /// A device that knows the storage opens it from its copies, and a look puts
    /// nothing back.
    #[test]
    fn folder_with_who_has_access_can_be_gone() {
        let world = World::new();
        let mut s = world.create();
        let root = s.root();
        save(&mut s, &root, "file", b"x");
        drop(s);
        for path in world.access_files().keys() {
            world.disk.remove_file(path).unwrap();
        }
        world.disk.remove_dir("config").unwrap();
        let (id, key) = (world.id(), world.identity());
        let key = crate::Key::Identity(&key);
        let look = || {
            Storage::open_to_look(&world.disk, &world.local, &id, &key, None, &mut Vec::new())
                .unwrap()
        };
        let report = look().check(true).unwrap();
        assert_eq!(kinds(&report), [Kind::Missing]);
        assert_eq!(report.findings[0].disk_path, "config");
        assert!(!report.findings[0].is_note && !report.is_complete);
        assert!(world.access_files().is_empty());
        // Something else in its place is no folder either.
        world.disk.create("config", b"").unwrap();
        let report = look().check(true).unwrap();
        assert!(kinds(&report).contains(&Kind::Missing) && !report.is_complete);
        world.disk.remove_file("config").unwrap();
        // A sync client can make the folder first.
        world.disk.create_dir("config").unwrap();
        let report = look().check(true).unwrap();
        assert_eq!(kinds(&report), [Kind::Missing]);
        assert!(!report.findings[0].is_note && !report.is_complete);

        let report = world.open().check(true).unwrap();
        assert!(
            report.is_complete && report.findings.is_empty(),
            "{report:?}"
        );
    }

    /// A new device needs each of them, and this one could be the only one that has it.
    #[test]
    fn file_with_who_has_access_that_is_gone_is_told() {
        let world = World::new();
        let mut s = world.create();
        drop(Person::new().join(&world, &mut s));
        drop(s);
        let (id, key) = (world.id(), world.identity());
        let key = crate::Key::Identity(&key);
        let look = || {
            Storage::open_to_look(&world.disk, &world.local, &id, &key, None, &mut Vec::new())
                .unwrap()
        };
        let all = world.access_files();
        assert_eq!(all.len(), 5);
        for (path, bytes) in &all {
            world.disk.remove_file(path).unwrap();
            let report = look().check(false).unwrap();
            assert_eq!(kinds(&report), [Kind::Missing], "{report:?}");
            assert_eq!(report.findings[0].disk_path, *path);
            assert!(!report.findings[0].is_note && report.is_complete);
            // In another case it is not gone.
            let (dir, name) = path.split_once('/').unwrap();
            let other = format!("{dir}/{}", name.to_uppercase());
            world.disk.create(&other, bytes).unwrap();
            let report = look().check(false).unwrap();
            assert_eq!(kinds(&report), [Kind::WrongCase], "{report:?}");
            world.disk.remove_file(&other).unwrap();
            assert!(world.open().check(false).unwrap().findings.is_empty());
        }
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
    fn directory_in_itself_is_a_cycle() {
        let world = World::new();
        let mut s = world.create();
        s.changes.store().create_directory(&[7; 16]).unwrap();
        let me = Dir::of(vec![[7; 16]]);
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
        let dir = |i: usize| Dir::of(vec![ids[i]]);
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
        let local = TestDisk::new();
        let mut t = second(&world, &local);
        let folder = layout::directory_path(root.id());
        let from = layout::entry_path(root.id(), file.disk_name());
        let bytes = world.disk.read(&from, 1 << 20).unwrap();
        world.disk.remove_file(&from).unwrap();
        // A sync client has brought half of the header so far.
        let part = format!("{folder}/.syncthing.{}.clh.tmp", file.disk_name());
        world.disk.create(&part, &bytes[..bytes.len() / 2]).unwrap();
        let report = t.check(false).unwrap();
        assert!(!only(&report, Kind::OrphanBlocks).is_certain);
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
        assert_eq!((copy.path.as_deref(), copy.is_note), (Some("f"), false));
        assert_eq!(kinds(&report), [Kind::ConflictCopy, Kind::HeaderMissing]);
        assert!(only(&report, Kind::HeaderMissing).detail.contains(&to));
        // To a device that has not seen the file it is only that.
        let local = TestDisk::new();
        let report = second(&world, &local).check(false).unwrap();
        assert_eq!(kinds(&report), [Kind::ConflictCopy, Kind::OrphanBlocks]);
        let blocks = only(&report, Kind::OrphanBlocks);
        assert!(blocks.detail.contains(&to) && !blocks.is_certain);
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
            let name = "f".to_string();
            let reused = crate::Notice::Reused {
                dir: root.clone(),
                name,
            };
            trial.storage.notices.push(reused);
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
            sealed_len: sealed_len(),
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
    #[ignore = "measures time: run with --release --features clatra-core/unfinished-format"]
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
