//! Opening a storage, also on a device that does not know it yet, and what to
//! tell the human afterwards.

use std::{
    collections::BTreeSet,
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

use clap::Args;
use clatra_core::{
    config::{Config, Trust},
    fingerprint::{FINGERPRINT_LEN, parse_fingerprint},
    slots::fingerprint,
    types::FormatError,
};
use clatra_storage::{Outcome, Store, disk::RealDisk};
use clatra_vfs::{Key, Notice, Offer, Storage, USUAL_ATTEMPTS, state::State};
use data_encoding::HEXLOWER;

use crate::{
    failure::Failure,
    keys::{self, KeyStore, Remembered},
    names::escape,
    place,
    secret::{self, Consent, Source},
};

pub type Open = Storage<RealDisk, RealDisk>;
pub type OpenAfterLeft = clatra_vfs::AfterLeft<RealDisk, RealDisk>;

/// What [`Opening::storage_by_secret_or_left`] gives.
pub enum Opened {
    Usual(Open),
    /// With a password that is void here: only new ways in can be set.
    AfterLeft(OpenAfterLeft),
}

impl Opened {
    fn usual(self) -> Open {
        match self {
            Opened::Usual(storage) => storage,
            Opened::AfterLeft(_) => unreachable!("only where it was asked for"),
        }
    }
}

/// How to open a storage.
#[derive(Args)]
pub struct Opening {
    /// The folder of the storage.
    #[arg(short = 's', long, value_name = "DIR")]
    pub storage: PathBuf,
    #[command(flatten)]
    pub source: Source,
    /// Open with the recovery key instead of the password.
    #[arg(long)]
    pub recovery: bool,
    /// Most memory, in MiB, that a password may need. More is refused before
    /// anything is computed: a forged configuration could ask for any amount.
    #[arg(long, value_name = "MIB", default_value_t = 1024)]
    pub max_memory: u32,
    /// On a device that does not know the storage yet: the fingerprint of the
    /// member who signed it, compared with them over another channel. As
    /// the link, the fifteen words or the eight groups, in quotes.
    #[arg(long, value_name = "FINGERPRINT")]
    pub signer: Option<String>,
    /// The id of the storage that is meant, if the folder holds more than
    /// one: somebody who can write there may have added another.
    #[arg(long, value_name = "ID")]
    pub storage_id: Option<String>,
    /// Do not use what `remember` has kept on this device: open with the
    /// password.
    #[arg(long)]
    pub no_remembered: bool,
    /// See [`Opening::only_looking`].
    #[arg(skip)]
    is_only_looking: bool,
}

impl Opening {
    /// For a command that says what is there: what was interrupted is not
    /// finished first, see [`Storage::open_to_look`].
    pub fn only_looking(self) -> Opening {
        Opening {
            is_only_looking: true,
            ..self
        }
    }

    fn open_known(
        &self,
        state: &Path,
        id: &[u8; 16],
        key: &Key,
    ) -> Result<Open, clatra_vfs::Error> {
        let (disk, local) = (RealDisk::new(&self.storage), RealDisk::new(state));
        match self.is_only_looking {
            true => Storage::open_to_look(disk, local, id, key),
            false => Storage::open(disk, local, id, key),
        }
    }

    /// With a remembered identity if there is one, see [`keys`].
    pub fn storage(&self, state: &Path, keys: &dyn KeyStore) -> Result<Open, Failure> {
        self.open(state, Some(keys), false).map(Opened::usual)
    }

    /// For what changes who has access: always with the password or the
    /// recovery key. Otherwise whoever sits down at a device that remembers
    /// could set a password of their own, or put out the other members.
    pub fn storage_by_secret(&self, state: &Path) -> Result<Open, Failure> {
        self.open(state, None, false).map(Opened::usual)
    }

    /// As [`Opening::storage_by_secret`], and for somebody whom
    /// `fork choose` left with nothing but their keys, with the password of
    /// the branch that was left: see [`Storage::open_after_left`]. Only for
    /// the command that then sets a password.
    pub fn storage_by_secret_or_left(&self, state: &Path) -> Result<Opened, Failure> {
        self.open(state, None, true)
    }

    fn open(
        &self,
        state: &Path,
        keys: Option<&dyn KeyStore>,
        after_left: bool,
    ) -> Result<Opened, Failure> {
        place::prepare(state, &self.storage)?;
        let signer = self.signer.as_deref().map(parse_signer).transpose()?;
        let mut ids = storage_ids(&self.storage)?;
        if let Some(given) = &self.storage_id {
            let id = parse_id(given)?;
            if !ids.contains(&id) {
                return Err(Failure::new(format!(
                    "storage {} is not in this folder; here {}",
                    HEXLOWER.encode(&id),
                    list_ids(&ids)
                )));
            }
            ids = BTreeSet::from([id]);
        }
        let ids_here = ids.clone();
        let (bound, binding) = place::bound(state, &self.storage)?;
        let known: Vec<_> = match bound {
            Some(id) if ids.contains(&id) => vec![id],
            Some(id) => {
                return Err(Failure::new(format!(
                    "this folder held storage {}, but now holds another one. Somebody who can \
                     write here may have put it in its place. If you replaced it yourself, \
                     delete {}",
                    HEXLOWER.encode(&id),
                    binding.display()
                )));
            }
            None => ids
                .into_iter()
                .filter(|id| state.join(State::<RealDisk>::dir(id)).exists())
                .collect(),
        };
        let mut moved = false;
        if bound.is_none()
            && let [id] = known.as_slice()
            && place::is_bound_elsewhere(state, &self.storage, id)?
        {
            moved = true;
            eprintln!(
                "warning: storage {} was in another folder before. If you did not move or copy \
                 it, somebody may have put it here",
                HEXLOWER.encode(id)
            );
        }
        // What the device has kept comes first; who gives a recovery key
        // means that one. Not in a folder the storage was not in before: there
        // the human decides, by giving the password.
        if let [id] = known.as_slice()
            && let Some(keys) = keys
            && !moved
            && !self.no_remembered
            && !self.recovery
            && let Some(mut storage) = self.open_remembered(state, keys, id)?
        {
            place::bind(state, &self.storage, id)?;
            clear_reset_mark(state, id)?;
            report(&mut storage);
            return Ok(Opened::Usual(storage));
        }
        let password;
        let recovery;
        let key = if self.recovery {
            recovery = self.source.recovery_key()?;
            Key::Recovery(&recovery)
        } else {
            password = self.source.password("Password", false)?;
            Key::Password {
                password: &password,
                keyfile: None,
                max_memory_kib: self.max_memory.saturating_mul(1024),
                max_attempts: USUAL_ATTEMPTS,
            }
        };
        let disk = RealDisk::new(&self.storage);
        let local = RealDisk::new(state);
        let mut storage = match known.as_slice() {
            [id] => match self.open_known(state, id, &key) {
                // Only after `state reset`, where a human agreed to go on
                // without what this device had seen. A state that is gone
                // for any other reason stays an error.
                Err(clatra_vfs::Error::State(clatra_vfs::state::Error::Missing))
                    if reset_mark(state, id).exists() =>
                {
                    eprintln!(
                        "warning: this device has no memory of storage {} any more, and you \
                         agreed to start anew. It is opened as on a new device: an old state \
                         of the storage would not be noticed now.",
                        HEXLOWER.encode(id)
                    );
                    let (disk, local) = (RealDisk::new(&self.storage), RealDisk::new(state));
                    let opened =
                        self.first_opening(disk, local, &key, signer, &BTreeSet::from([*id]))?;
                    // The new state is saved by now. Before that the mark
                    // stays, so that an interrupted run can be repeated.
                    clear_reset_mark(state, id)?;
                    opened
                }
                // Read once: a password on a descriptor is gone after that.
                Err(clatra_vfs::Error::WrongKey) if after_left => {
                    let (disk, local) = (RealDisk::new(&self.storage), RealDisk::new(state));
                    let opened = Storage::open_after_left(disk, local, id, &key);
                    let mut opened = opened.map_err(|e| self.wrong_key(state, id, e))?;
                    place::bind(state, &self.storage, id)?;
                    let notices = opened.take_notices();
                    report_notices(opened.config(), notices);
                    return Ok(Opened::AfterLeft(opened));
                }
                opened => {
                    let opened = opened.map_err(|e| self.wrong_key(state, id, e))?;
                    // Left by a run that was interrupted after the state was
                    // made: the consent was for that one loss.
                    clear_reset_mark(state, id)?;
                    opened
                }
            },
            // Without a known one, only what --storage-id allows is offered.
            [] => self.first_opening(disk, local, &key, signer, &ids_here)?,
            _ => {
                eprintln!(
                    "This device knows several storages in this folder; somebody may have put \
                     another one here."
                );
                let id = choose(&known.iter().copied().collect())?;
                self.open_known(state, &id, &key)?
            }
        };
        place::bind(state, &self.storage, &storage.config().vault_id)?;
        report(&mut storage);
        Ok(Opened::Usual(storage))
    }

    /// A refused password or key, with how to go on if this device may be
    /// where a `fork choose` was stopped before the new password was stored.
    /// Whether the password was the one of the branch that was left is not
    /// said: that would be an answer to somebody who guesses.
    fn wrong_key(&self, state: &Path, id: &[u8; 16], error: clatra_vfs::Error) -> Failure {
        let is_wrong = matches!(error, clatra_vfs::Error::WrongKey);
        let (disk, local) = (RealDisk::new(&self.storage), RealDisk::new(state));
        let is_waiting = is_wrong && Storage::is_somebody_waiting(disk, local, id);
        Failure::from(error).with_if(
            is_waiting,
            "If a `clatra fork choose` on this device was stopped before your new password \
             was stored: run `clatra fork choose` again, with the password you had in the \
             branch that was left, and set the new one. No branch has to be named. A \
             recovery key does not do for this, only the password",
        )
    }

    /// `None` if nothing is remembered, or if it does not open the storage
    /// any more: then the password is asked as usual.
    fn open_remembered(
        &self,
        state: &Path,
        keys: &dyn KeyStore,
        id: &[u8; 16],
    ) -> Result<Option<Open>, Failure> {
        let identity = match keys::remembered(keys, state, id) {
            Remembered::Nothing => return Ok(None),
            Remembered::Identity(identity) => identity,
            Remembered::Unusable(why) => {
                eprintln!(
                    "What this device remembered for the storage cannot be used ({why}). \
                     Opening with the password instead."
                );
                return Ok(None);
            }
        };
        match self.open_known(state, id, &Key::Identity(&identity)) {
            Ok(storage) => Ok(Some(storage)),
            Err(clatra_vfs::Error::WrongKey | clatra_vfs::Error::Revoked) => {
                eprintln!(
                    "The keys this device remembered do not open the storage any more, for \
                     example after `identity replace` on another device. Opening with the \
                     password instead. Afterwards `clatra forget` removes the old keys, and \
                     `clatra remember` keeps the new ones."
                );
                Ok(None)
            }
            // After `state reset` the storage is opened as on a new device,
            // and that is done with the password.
            Err(clatra_vfs::Error::State(clatra_vfs::state::Error::Missing))
                if reset_mark(state, id).exists() =>
            {
                Ok(None)
            }
            Err(e) => Err(e.into()),
        }
    }

    fn first_opening(
        &self,
        disk: RealDisk,
        local: RealDisk,
        key: &Key,
        signer: Option<Fingerprint>,
        allowed: &BTreeSet<[u8; 16]>,
    ) -> Result<Open, Failure> {
        // The key is tried only on the storage that is meant, if that is
        // known: another one in the folder could be made to keep it busy.
        let only = match allowed.len() {
            1 => allowed.first(),
            _ => None,
        };
        let mut offers = Open::offers(RealDisk::new(&self.storage), key, only)?;
        if offers.len() > 1 {
            eprintln!(
                "warning: {} storages here open with this key; somebody may have put one here",
                offers.len()
            );
        }
        // One made by this very key first, then the one whose signer was given.
        let is_given = |offer: &Offer| match (offer.trust(), signer) {
            (Trust::CompareFingerprint(by), Some(given)) => parse_fingerprint(by) == Ok(given),
            _ => false,
        };
        let chosen = offers
            .iter()
            .position(|o| matches!(o.trust(), Trust::SignedBySelf))
            .or_else(|| offers.iter().position(is_given));
        let chosen = match chosen {
            Some(chosen) => chosen,
            None if offers.len() == 1 => 0,
            // Which one is meant is for the human to say.
            None => {
                let ids = offers.iter().map(|offer| *offer.storage_id()).collect();
                let id = choose(&ids)?;
                let of_id = |offer: &Offer| *offer.storage_id() == id;
                offers.iter().position(of_id).expect("one of them")
            }
        };
        let offer = offers.swap_remove(chosen);
        let id = HEXLOWER.encode(offer.storage_id());
        eprintln!(
            "This device opens storage {id} in {} for the first time.",
            self.storage.display()
        );
        if let Trust::CompareFingerprint(by) = offer.trust() {
            confirm_signer(by, signer)?;
        }
        Ok(Open::accept_offer(disk, local, offer)?)
    }
}

type Fingerprint = [u8; FINGERPRINT_LEN];

/// Anybody can make a storage that opens with a public key, so whoever
/// signed it has to be known. `signer` is their fingerprint in groups.
fn confirm_signer(signer: &str, given: Option<Fingerprint>) -> Result<(), Failure> {
    let same = |given: Fingerprint| parse_fingerprint(signer) == Ok(given);
    if let Some(given) = given {
        return match same(given) {
            true => Ok(()),
            false => Err(Failure::new(format!(
                "the storage is signed by {signer}, not by the member given"
            ))),
        };
    }
    eprintln!("It was signed by somebody else, with the fingerprint\n  {signer}");
    eprintln!("Compare it with theirs over another channel, by phone or in person.");
    let typed = secret::ask("Type their fingerprint to go on:")?;
    match typed.as_deref().map(parse_fingerprint) {
        Some(Ok(typed)) if same(typed) => Ok(()),
        Some(_) => Err(Failure::new("the fingerprints differ; nothing was opened")),
        None => Err(Failure::new(format!(
            "the storage is signed by {signer}: compare it, then give it with --signer"
        ))),
    }
}

/// A fingerprint as a human gives it: the link, the words or the groups.
pub fn parse_signer(text: &str) -> Result<Fingerprint, Failure> {
    parse_fingerprint(text).map_err(|_| {
        Failure::new(format!(
            "'{}' is not a fingerprint: give the link, the fifteen words or the eight groups, \
             in quotes if there are spaces",
            escape(text)
        ))
    })
}

/// Puts the damaged memory of a storage aside, see [`State::set_aside`].
pub fn reset_state(
    state: &Path,
    folder: &Path,
    given: Option<&str>,
    consent: Consent,
) -> Result<(), Failure> {
    place::prepare(state, folder)?;
    let (bound, _) = place::bound(state, folder)?;
    let id = match (given, bound) {
        (Some(given), _) => parse_id(given)?,
        (None, Some(id)) => id,
        (None, None) => {
            let ids = storage_ids(folder)?;
            let mut known = ids
                .iter()
                .filter(|id| state.join(State::<RealDisk>::dir(id)).exists());
            match (known.next(), known.next()) {
                (Some(id), None) => *id,
                (None, _) => {
                    return Err(Failure::new(
                        "this device has no data about a storage in this folder",
                    ));
                }
                _ => {
                    return Err(Failure::new(
                        "this device knows several storages in this folder: say which one is \
                         meant with --storage-id",
                    ));
                }
            }
        }
    };
    let hex = HEXLOWER.encode(&id);
    let is_damaged = match State::open(RealDisk::new(state), &id) {
        Err(clatra_vfs::state::Error::Damaged) => true,
        Err(clatra_vfs::state::Error::Missing) => false,
        Err(e) => return Err(clatra_vfs::Error::from(e).into()),
        Ok(_) => {
            return Err(Failure::new(format!(
                "the local data about storage {hex} is there and not damaged: nothing to reset"
            )));
        }
    };
    let found = match is_damaged {
        true => "is damaged",
        false => "is gone",
    };
    eprintln!(
        "The local data about storage {hex} {found}. It is what this device remembers of \
         the storage: the version of the configuration it has accepted, and the newest version \
         of every file it has seen.\n\
         Going on without it makes this device start anew, as one that never knew the \
         storage:\n\
         - An old state of the storage, put back before now, will NOT be noticed: neither old \
         files, nor an old list of members. From now on it is watched again.\n\
         - If a member other than you signed the configuration, you compare their fingerprint \
         again (--signer).\n\
         - Nothing in the storage is changed, and damaged data is kept beside the new.\n\
         If you have a backup of the state directory, putting that back is better."
    );
    consent.ask("Type yes to start anew:", "nothing was reset")?;
    // The mark first: with it and a damaged state the command is simply run
    // again, without it a state put aside would look like one that was lost.
    let mark = reset_mark(state, &id);
    let written = fs::create_dir_all(mark.parent().expect("in the directory of the storage"))
        .and_then(|()| fs::File::create(&mark))
        .and_then(|file| file.sync_all());
    written.map_err(|e| Failure::new(format!("{}: {e}", mark.display())))?;
    if is_damaged {
        let path = State::set_aside(RealDisk::new(state), &id).map_err(clatra_vfs::Error::from)?;
        eprintln!(
            "The damaged data is put aside as {}.",
            state.join(path).display()
        );
    }
    eprintln!("The next command that opens the storage starts anew, once.");
    Ok(())
}

/// Says that a human agreed, with `state reset`, to open this storage once
/// without what the device had seen. Not the damaged state put aside: that
/// stays for good, and every later loss would pass.
fn reset_mark(state: &Path, id: &[u8; 16]) -> PathBuf {
    state.join(State::<RealDisk>::dir(id)).join("reset-agreed")
}

fn clear_reset_mark(state: &Path, id: &[u8; 16]) -> Result<(), Failure> {
    let mark = reset_mark(state, id);
    match fs::remove_file(&mark) {
        Err(e) if e.kind() != ErrorKind::NotFound => {
            Err(Failure::new(format!("{}: {e}", mark.display())))
        }
        _ => Ok(()),
    }
}

pub fn parse_id(text: &str) -> Result<[u8; 16], Failure> {
    let bytes = HEXLOWER
        .decode(text.trim().to_ascii_lowercase().as_bytes())
        .ok();
    let id = bytes.and_then(|bytes| <[u8; 16]>::try_from(bytes).ok());
    id.ok_or_else(|| Failure::new("the id of a storage is 32 hexadecimal digits"))
}

pub fn list_ids(ids: &BTreeSet<[u8; 16]>) -> String {
    let ids: Vec<_> = ids.iter().map(|id| HEXLOWER.encode(id)).collect();
    match ids.as_slice() {
        [id] => format!("is {id}"),
        ids => format!("are {}", ids.join(", ")),
    }
}

/// Lets the human say which of several storages is meant. Nothing in the
/// folder can tell: whoever can write to it can put another one there.
pub fn choose(ids: &BTreeSet<[u8; 16]>) -> Result<[u8; 16], Failure> {
    eprintln!("The storages here {}.", list_ids(ids));
    let hint = "say which one is meant with --storage-id; whoever shares it with you knows";
    match secret::ask("Type the id of the one you mean:")? {
        None => Err(Failure::new(hint)),
        Some(typed) => match parse_id(&typed) {
            Ok(id) if ids.contains(&id) => Ok(id),
            _ => Err(Failure::new("that is none of them; nothing was opened")),
        },
    }
}

/// Ids of the storages whose configurations are in the folder. Nothing is
/// verified yet: it only says which local state to use.
pub fn storage_ids(path: &Path) -> Result<BTreeSet<[u8; 16]>, Failure> {
    let store = Store::new(RealDisk::new(path));
    let names = match store.configs() {
        Ok(listing) => listing.items,
        Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e.into()),
    };
    let (mut ids, mut other) = (BTreeSet::new(), None);
    for name in &names {
        let Ok(bytes) = store.read_config(name) else {
            continue;
        };
        match Config::decode(&bytes) {
            Ok(config) => {
                ids.insert(config.vault_id);
            }
            Err(e @ (FormatError::UnknownSuite(_) | FormatError::UnknownVersion(_))) => {
                other = Some(e);
            }
            Err(_) => {}
        }
    }
    if ids.is_empty() {
        if let Some(e) = other {
            return Err(clatra_vfs::Error::OtherVersion(e).into());
        }
        return Err(Failure::new(format!(
            "there is no storage in {}, or it is not synced yet",
            path.display()
        )));
    }
    Ok(ids)
}

/// Tells the human what happened since the last time and what waits.
pub fn report_notices(config: &Config, notices: Vec<Notice>) {
    for notice in notices {
        eprintln!("{}", describe(config, &notice));
    }
}

pub fn report(storage: &mut Open) {
    let notices = storage.take_notices();
    report_notices(storage.config(), notices);
    if storage.fork().is_some() {
        eprintln!(
            "warning: two members changed the access at the same time; a human has to choose \
             which change to keep: see `clatra fork show`"
        );
    }
    if storage.is_behind() {
        eprintln!("warning: a newer configuration of the storage cannot be used yet");
    }
}

fn describe(config: &Config, notice: &Notice) -> String {
    match notice {
        Notice::StateWasCut => "warning: the local data about this storage was cut short; \
             an old file put back may go unnoticed this time"
            .into(),
        Notice::MissingHistory => {
            "a newer configuration is here, but not all versions before it: wait for syncing".into()
        }
        Notice::BadConfig { seq } => {
            format!(
                "warning: version {seq} of the configuration is damaged or forged and is not used"
            )
        }
        Notice::Members { added, removed, by } => {
            let list = |ids: &[[u8; 32]]| {
                let names: Vec<_> = ids.iter().map(|id| member(config, id)).collect();
                if names.is_empty() {
                    "nobody".into()
                } else {
                    names.join(", ")
                }
            };
            format!(
                "ACCESS CHANGED by {}: added {}; removed {}. \
                 If you do not know why, somebody may know a password.",
                member(config, by),
                list(added),
                list(removed)
            )
        }
        Notice::Recovered { outcome, .. } => {
            format!("an interrupted change: {}", outcome_text(outcome))
        }
        Notice::Finished(count) => format!(
            "an import was interrupted; {count} of its last files and directories were stored \
             now. Run the same import again to have the rest"
        ),
        Notice::Kept(outcome) => {
            let text = outcome_text(outcome);
            format!("a change of this device was not stored: {text}; `clatra check` says more")
        }
        Notice::Reused { name, .. } => format!(
            "warning: '{}' is older than an entry seen under this name before. \
             Usually another device did not know about that one; it can also be an old file put back.",
            escape(name)
        ),
        Notice::NotRecovered(error) => {
            format!("interrupted changes could not be finished now ({error}); they are not lost")
        }
    }
}

fn outcome_text(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Applied { name, .. } => format!("finished ({})", escape(name)),
        Outcome::Lost { name, path, .. } => format!(
            "'{}' was changed elsewhere meanwhile; the data of this device is kept in {path}",
            escape(name)
        ),
        Outcome::Damaged { path } => format!("a damaged journal is kept in {path}"),
    }
}

/// The fingerprint of a member, or the start of the id of somebody who is no
/// member any more.
pub fn member(config: &Config, id: &[u8; 32]) -> String {
    match config.members.iter().find(|m| m.id() == *id) {
        Some(m) => fingerprint(&m.kem_public, &m.verifying_key),
        None => format!("former member {}", &HEXLOWER.encode(id)[..16]),
    }
}
