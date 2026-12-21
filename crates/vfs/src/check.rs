//! A look at the whole storage for what the daily work passes over: folders
//! that nothing leads to, blocks without a file, and what crashes and sync
//! clients leave behind.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, ErrorKind},
};

use clatra_core::{
    blocks::BLOCK_SIZE,
    entry::{EntryFile, EntryKind, EntryMeta, open_entry},
};
use clatra_storage::{BlockFile, MAX_ENTRY_LEN, Outcome, disk::Disk, layout};

use crate::{Dir, Error, Item, Problem, Storage, Why, state::State, write::stored_len};

/// The start of the hidden name under which a client stores a large file in
/// parts. One is left only if that was interrupted.
pub const UNFINISHED: &str = ".clatra-part-";

/// What a finding is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// A temporary file of an interrupted replacement.
    Tmp,
    /// Not a file of the format, for example a copy made by a sync client.
    Foreign,
    /// A file or folder of the format but for the case of its name. Where
    /// the file system ignores case it still serves.
    WrongCase,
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
}

impl Kind {
    pub const ALL: [Kind; 22] = [
        Kind::Tmp,
        Kind::Foreign,
        Kind::WrongCase,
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
        Kind::BlocksMissing,
        Kind::ExtraBlocks,
        Kind::BlockMismatch,
        Kind::UploadPart,
        Kind::Kept,
    ];

    /// For scripts and for the command line.
    pub fn name(self) -> &'static str {
        match self {
            Kind::Tmp => "tmp",
            Kind::Foreign => "foreign",
            Kind::WrongCase => "wrong-case",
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
            Kind::BlocksMissing => "blocks-missing",
            Kind::ExtraBlocks => "extra-blocks",
            Kind::BlockMismatch => "block-mismatch",
            Kind::UploadPart => "upload-part",
            Kind::Kept => "kept",
        }
    }

    /// Whether it only says that the check saw less than everything, or that
    /// syncing is not over. Nothing is wrong by that alone, but a report with
    /// one is not complete.
    pub fn is_note(self) -> bool {
        let notes = [
            Kind::InTransit,
            Kind::NewerConfig,
            Kind::NotHere,
            Kind::Unreadable,
            Kind::Unfinished,
        ];
        notes.contains(&self)
    }
}

/// What [`Storage::repair`] can do about a finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fix {
    /// Nothing: a human has to look at it, or time will tell.
    None,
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
    target: Target,
}

impl Finding {
    pub fn fix(&self) -> Fix {
        match self.target {
            Target::None => Fix::None,
            // What explains it may only be late.
            _ if !self.is_certain => Fix::None,
            _ => Fix::Consent,
        }
    }
}

/// What to do for a finding, with what shows that nothing has changed since.
#[derive(Debug)]
enum Target {
    None,
    /// `disk_path` is deleted.
    Other,
    Refused {
        dir: Dir,
        problem: Problem,
    },
    Tail {
        dir: Dir,
        item: Item,
    },
    Upload {
        dir: Dir,
        item: Item,
    },
    Blocks {
        file_id: [u8; 16],
        len: u64,
    },
    Folder {
        dir_id: [u8; 16],
    },
    Kept,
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

#[derive(Default)]
struct Scan {
    findings: Vec<Finding>,
    /// Directories the root leads to.
    seen: BTreeSet<[u8; 16]>,
    /// Files that the header of some entry names, also one that is not shown.
    claimed: BTreeSet<[u8; 16]>,
    /// Headers that are no entries, such as a copy made by a sync client or
    /// a temporary file, with the file each names. One can be all that is
    /// left of an entry, or be on its way to becoming it.
    aside: BTreeMap<String, [u8; 16]>,
    /// Files beside the entries that cannot be parsed as a header. One can be
    /// a header that has arrived only in part, so no blocks are surely unused
    /// while it is there.
    unparsed: u64,
    /// Directories whose entry is there but refused.
    held: BTreeSet<[u8; 16]>,
    /// Places where a directory or a file can be without the check seeing it.
    blind: u64,
}

impl Scan {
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
            kind,
            path,
            disk_path,
            detail,
            is_certain: true,
            target,
        });
    }
}

/// Whether [`clatra_storage::Store`] could have written this file on the way
/// to replacing another.
fn is_aside(path: &str) -> bool {
    let name = path.rsplit_once('/').map_or(path, |(_, name)| name);
    let is_hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    name.strip_suffix(".tmp")
        .is_some_and(|random| random.len() == 16 && random.bytes().all(is_hex))
}

/// Whether the path is in the folder of some directory, where headers are.
fn is_among_entries(path: &str) -> bool {
    path.split('/').count() == 4 && path.starts_with("d/")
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
    /// remembers: an entry seen only here is as new to the next listing as it
    /// was before.
    ///
    /// While syncing goes on, much of what is found is only late.
    pub fn check(&mut self, read_data: bool) -> Result<Report, Error> {
        // Entries are judged as in a listing, by those seen before them, but
        // only for the time of the check.
        Trial::begin(self).storage.look_over(read_data)
    }

    fn look_over(&mut self, read_data: bool) -> Result<Report, Error> {
        let mut scan = Scan::default();
        if self.is_unfinished {
            // Blocks and headers can be halfway between two versions.
            scan.blind += 1;
            let journal = format!("{}/journal", State::<L>::dir(&self.config.vault_id));
            let detail = "changes of this device were interrupted and are not finished yet";
            scan.add(Kind::Unfinished, None, journal, detail.into());
        }
        let top = self.changes.store().top()?;
        self.others(&mut scan, top);
        let configs = self.changes.store().configs()?;
        self.others(&mut scan, configs.other);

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

        let blocks = store.block_files()?;
        self.others(&mut scan, blocks.other);
        // Now every entry has been seen.
        for finding in &mut scan.findings {
            let named = scan.aside.get(&finding.disk_path);
            if named.is_some_and(|file_id| !scan.claimed.contains(file_id)) {
                finding.target = Target::None;
                finding.detail = "no entry under this name, but the only header of a file: \
                                  deleting it would leave the content without a key"
                    .into();
            }
        }
        for file_id in blocks.items {
            if scan.claimed.contains(&file_id) {
                continue;
            }
            let blocks = BlockFile {
                file_id,
                sealed_len: self.sealed_len()?,
            };
            let len = store.blocks_len(&blocks)?;
            let aside = scan.aside.iter().find(|(_, named)| **named == file_id);
            let (detail, target) = match aside {
                Some((path, _)) => {
                    let detail = format!("{len} bytes that only {path} names, which is no entry");
                    (detail, Target::None)
                }
                None => {
                    let detail = format!("{len} bytes that no entry names");
                    (detail, Target::Blocks { file_id, len })
                }
            };
            scan.findings.push(Finding {
                kind: Kind::OrphanBlocks,
                path: None,
                disk_path: layout::blocks_path(&file_id),
                detail,
                is_certain: scan.blind == 0 && scan.unparsed == 0 && aside.is_none(),
                target,
            });
        }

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
        Ok(Report {
            findings: scan.findings,
            is_complete: scan.blind == 0,
        })
    }

    /// Paths that the listings of the storage could not place.
    fn others(&self, scan: &mut Scan, paths: Vec<String>) {
        for path in paths {
            let name = path.rsplit_once('/').map_or(&*path, |(_, name)| name);
            if layout::is_in_transit(name) {
                // What it becomes is not known yet: a header, blocks, or
                // nothing of the storage.
                scan.blind += 1;
                let detail = "a sync client is still bringing this file";
                scan.add(Kind::InTransit, None, path, detail.into());
                continue;
            }
            // A header under another name still names its blocks.
            let named = match is_among_entries(&path) {
                true => self.named_by(&path),
                false => None,
            };
            if layout::is_ours_in_another_case(&path) {
                // Entries in such a folder are not listed, and such a header
                // is not opened.
                if named.is_none() && !path.to_ascii_lowercase().contains(".clb") {
                    scan.blind += 1;
                }
                if let Some(file_id) = named {
                    scan.aside.insert(path.clone(), file_id);
                }
                let detail = "of the storage but for the case of its name; where the disk \
                              tells the cases apart it is not found";
                scan.add(Kind::WrongCase, None, path, detail.into());
                continue;
            }
            match named {
                Some(file_id) => {
                    scan.aside.insert(path.clone(), file_id);
                }
                None if is_among_entries(&path) => scan.unparsed += 1,
                None => {}
            }
            let (kind, detail) = match (is_aside(&path), layout::fits(&path)) {
                (true, _) => (Kind::Tmp, "left by an interrupted write"),
                (_, true) => (
                    Kind::Foreign,
                    "has a name of the storage, but is a file where a folder belongs or a \
                     folder where a file does",
                ),
                _ => (Kind::Foreign, "not a file of the storage"),
            };
            scan.push(kind, None, path, detail.into(), Target::Other);
        }
    }

    /// The file that a header names, wherever the header is and whoever wrote
    /// it. Keys are not needed for that.
    fn named_by(&self, path: &str) -> Option<[u8; 16]> {
        let bytes = self.changes.store().disk().read(path, MAX_ENTRY_LEN).ok()?;
        Some(EntryFile::decode(&bytes).ok()?.header.file_id)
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
                    "signed by a former member; a human has to look at it".into(),
                ),
                Why::OtherBranch => (Kind::OtherBranch, Error::OtherBranch.to_string()),
                Why::Io(e) => (Kind::Unreadable, e.to_string()),
            };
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
            // it, so only what is known to be none is offered.
            let target = match (kind, behind) {
                (Kind::Alarm | Kind::Invalid, Behind::Plain) if problem.hash.is_some() => {
                    Target::Refused {
                        dir: dir.clone(),
                        problem,
                    }
                }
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
                    scan.claimed.insert(item.entry.header.file_id);
                    self.check_blocks(scan, dir, &item, &item_path, read_data)?;
                    if item.name.starts_with(UNFINISHED) {
                        let detail = "an interrupted upload of a large file".to_string();
                        let dir = dir.clone();
                        let target = Target::Upload { dir, item };
                        scan.push(Kind::UploadPart, Some(item_path), disk_path, detail, target);
                    }
                }
                EntryKind::Symlink => {}
            }
        }
        Ok(())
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
        scan.claimed.insert(entry.header.file_id);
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
        if read_data {
            match self.bad_blocks(item) {
                Ok(bad) => {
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
            let detail = format!("{} bytes after the end of the file", stored - signed);
            let target = Target::Tail {
                dir: dir.clone(),
                item: item.clone(),
            };
            scan.push(
                Kind::ExtraBlocks,
                Some(path.into()),
                disk_path,
                detail,
                target,
            );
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
                scan.claimed.insert(entry.header.file_id);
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
            entries.insert(*id, (count, found.other));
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

        for (id, (count, foreign)) in entries {
            // Each is a finding of its own: agreeing to remove the folder
            // says nothing about the files in it.
            let files = foreign.len();
            self.others(scan, foreign);
            if parents.contains_key(&id) || scan.held.contains(&id) {
                continue;
            }
            let (kind, detail, target) = match count {
                0 => {
                    let inside = match files {
                        0 => "an empty folder".to_string(),
                        n => format!("a folder with {n} files that are not of the storage"),
                    };
                    let detail = format!(
                        "{inside} that no directory leads to; a new directory that is still \
                         syncing looks the same"
                    );
                    (Kind::LeftoverFolder, detail, Target::Folder { dir_id: id })
                }
                _ if scan.blind == 0 => {
                    let detail = format!("{count} entries that no directory leads to");
                    (Kind::Detached, detail, Target::None)
                }
                _ => {
                    let detail = format!(
                        "{count} entries that no directory was seen to lead to; its directory \
                         may be behind what could not be read"
                    );
                    (Kind::Unreached, detail, Target::None)
                }
            };
            scan.findings.push(Finding {
                kind,
                path: None,
                disk_path: layout::directory_path(&id),
                detail,
                is_certain: scan.blind == 0,
                target,
            });
        }
        Ok(())
    }

    /// Does what [`Finding::fix`] says, after a human has agreed.
    /// `InvalidInput` if there is nothing to do or something else has to be
    /// done first, `Changed` if the finding is no longer as it was shown.
    pub fn repair(&mut self, finding: &Finding) -> Result<(), Error> {
        if finding.fix() == Fix::None {
            return Err(refused("nothing can be repaired here"));
        }
        match &finding.target {
            Target::None => Ok(()),
            Target::Other => {
                let path = &finding.disk_path;
                // It may have become the only header of a file since.
                let named = match is_among_entries(path) {
                    true => self.named_by(path),
                    false => None,
                };
                if let Some(file_id) = named
                    && self.claim_on(&file_id, false)? != Some(true)
                {
                    return Err(changed());
                }
                Ok(self.changes.store().remove_other(path)?)
            }
            Target::Refused { dir, problem } => self.discard(dir, problem),
            Target::Tail { dir, item } => {
                let current = self.current(dir, item)?;
                self.cut_extra(dir, &current)
            }
            Target::Upload { dir, item } => {
                let current = self.current(dir, item)?;
                self.remove(dir, &current)
            }
            Target::Blocks { file_id, len } => self.remove_unclaimed(file_id, *len),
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
                if self.is_named(dir_id)? {
                    return Err(changed());
                }
                Ok(self.changes.store().remove_directory(dir_id)?)
            }
            Target::Kept => self.remove_kept(&finding.disk_path),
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

    /// Whether folders are there that the listings do not look into.
    fn has_hidden_folders(&self) -> Result<bool, Error> {
        let store = self.changes.store();
        let mut paths = store.top()?;
        paths.extend(store.directories()?.other);
        Ok(paths.iter().any(|p| layout::is_ours_in_another_case(p)))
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
    /// also one beside the entries. `None` if it cannot be known, because
    /// something is not parsed or not listed. Keys are not needed for this,
    /// so every folder is asked, read before or not.
    fn claim_on(&self, file_id: &[u8; 16], aside: bool) -> Result<Option<bool>, Error> {
        let store = self.changes.store();
        let mut is_known = !self.has_hidden_folders()?;
        for dir_id in store.directories()?.items {
            let found = store.entries(&dir_id)?;
            for name in found.items {
                let bytes = match store.read_entry(&dir_id, &name) {
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    bytes => bytes?,
                };
                match EntryFile::decode(&bytes) {
                    Ok(entry) if entry.header.file_id == *file_id => return Ok(Some(true)),
                    Ok(_) => {}
                    Err(_) => is_known = false,
                }
            }
            for path in found.other {
                match self.named_by(&path) {
                    Some(named) if named == *file_id && aside => return Ok(Some(true)),
                    Some(_) => {}
                    // It can be a header that has arrived only in part.
                    None => is_known = false,
                }
            }
        }
        Ok(is_known.then_some(false))
    }

    /// Deletes blocks if still no header names them, and none could.
    fn remove_unclaimed(&self, file_id: &[u8; 16], len: u64) -> Result<(), Error> {
        let store = self.changes.store();
        let blocks = BlockFile {
            file_id: *file_id,
            sealed_len: self.sealed_len()?,
        };
        if store.blocks_len(&blocks)? != len || self.claim_on(file_id, true)? != Some(false) {
            return Err(changed());
        }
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
        let offers = Storage::<_, &TestDisk>::offers(&world.disk, &Key::Identity(&key));
        Storage::accept_offer(&world.disk, local, offers.unwrap().remove(0)).unwrap()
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
        assert_eq!(
            kinds(&report),
            [Kind::Invalid, Kind::Unreached, Kind::OrphanBlocks]
        );
        assert!(!only(&report, Kind::Unreached).is_certain);
        assert_eq!(only(&report, Kind::OrphanBlocks).fix(), Fix::None);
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
        let bytes = file.entry.encode();
        let store = s.changes.store();
        store.remove_entry(root.id(), file.disk_name()).unwrap();
        let report = s.check(false).unwrap();
        let orphan = only(&report, Kind::OrphanBlocks);
        // The header arrives after its blocks.
        let store = s.changes.store();
        store
            .put_entry(root.id(), file.disk_name(), &bytes)
            .unwrap();
        assert!(is_changed(s.repair(orphan)));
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

        let report = s.check(false).unwrap();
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
        let report = s.check(false).unwrap();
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
        for finding in &report.findings {
            assert_eq!(finding.fix(), Fix::Consent, "{finding:?}");
            s.repair(finding).unwrap();
        }
        let report = s.check(false).unwrap();
        assert!(report.findings.is_empty(), "{report:?}");
        assert!(s.changes.store().block_files().unwrap().items.is_empty());
        assert_eq!(s.changes.store().configs().unwrap().items.len(), 1);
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
        assert_eq!((&*found.disk_path, found.fix()), (&*upper, Fix::None));
        assert!(s.repair(found).is_err());
        assert!(world.disk.len(&upper).is_ok());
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
        // The blocks stay until a human has seen that nothing names them.
        assert_eq!(kinds(&s.check(false).unwrap()), [Kind::OrphanBlocks]);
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
        let report = s.check(false).unwrap();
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
        let report = s.check(false).unwrap();
        let leftover = only(&report, Kind::LeftoverFolder);
        assert!(leftover.is_certain);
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
        let folder = layout::directory_path(root.id());
        let from = layout::entry_path(root.id(), file.disk_name());
        let bytes = world.disk.read(&from, 1 << 20).unwrap();
        world.disk.remove_file(&from).unwrap();
        // A sync client has brought half of the header so far.
        let part = format!("{folder}/.syncthing.{}.clh.tmp", file.disk_name());
        world.disk.create(&part, &bytes[..bytes.len() / 2]).unwrap();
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
        let copy = only(&report, Kind::Foreign);
        assert!(!copy.detail.contains("not a file of the storage") || copy.fix() == Fix::None);
    }

    #[test]
    fn junk_with_a_name_of_the_format_does_not_blind_the_check() {
        let world = World::new();
        let mut s = world.create();
        world.disk.create("d/ab", b"junk").unwrap();
        world.disk.create("d/.DS_Store", b"x").unwrap();
        let report = s.check(false).unwrap();
        assert!(report.is_complete);
        assert!(
            report
                .findings
                .iter()
                .all(|f| f.fix() == Fix::None || f.disk_path == "d/ab")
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
}
