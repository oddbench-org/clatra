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
    fingerprint::{fingerprint_groups, parse_fingerprint},
    people::{PublicKeys, Role},
};
use clatra_storage::{Copies, disk::RealDisk, layout::AccessKind};
use clatra_vfs::{
    Effort, Error, Fingerprint, Key, Notice, Offers, Storage, Traces, USUAL_ATTEMPTS, Wait, owners,
    state::{self, State},
    traces,
};
use data_encoding::HEXLOWER;

use crate::{
    access_text::{
        few, missing_text, not_confirmed_text, notice_text, question_id, role_word, signed_in_text,
        unheard_text, waiting_text_here, without_key_text,
    },
    failure::{Failure, WRONG_KEY, opened_text},
    keys::{self, KeyStore, Remembered},
    names::escape,
    place,
    secret::{self, Consent, Source, Terminal},
};

pub type Open = Storage<RealDisk, RealDisk>;

/// So many storages are offered as an answer at most.
const MOST_TO_CHOOSE: usize = 10;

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
    /// anything is computed: a forged file could ask for any amount.
    #[arg(long, value_name = "MIB", default_value_t = 1024)]
    pub max_memory: u32,
    /// The storage has to belong to the owner with this fingerprint, which
    /// they have sent you: whoever can write to the folder can put another
    /// storage there. As the link, the fifteen words or the eight groups, in
    /// quotes.
    #[arg(long, value_name = "FINGERPRINT")]
    pub owner: Option<String>,
    /// Who you are, if a password opens more than one member. Only the
    /// password of this member is tried then, which is quicker too.
    #[arg(long, value_name = "FINGERPRINT")]
    pub member: Option<String>,
    /// The id of the storage that is meant, if the folder holds more than
    /// one.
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

/// An open storage, and what the person was told about it already.
pub struct Session {
    storage: Open,
    /// This folder was in no use on this device before.
    is_new: bool,
    /// The person has given the password or the recovery key just now. The keys that
    /// the device remembers open for whoever sits down at it.
    is_by_secret: bool,
    told: BTreeSet<String>,
}

impl Session {
    pub fn new(storage: Open, is_new: bool, is_by_secret: bool) -> Session {
        let mut session = Session {
            storage,
            is_new,
            is_by_secret,
            told: BTreeSet::new(),
        };
        session.report();
        session
    }

    /// Runs a command, and says afterwards what has happened besides.
    pub fn run<T>(
        mut self,
        command: impl FnOnce(&mut Open) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let result = command(&mut self.storage);
        self.report();
        result
    }

    /// The same for a command that shows what is in the storage: who has access, and
    /// so what counts, can have changed by something that is not here.
    pub fn run_to_show<T>(
        self,
        command: impl FnOnce(&mut Open) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        self.run(|storage| {
            let result = command(storage);
            if let Some(text) = not_confirmed_text(storage) {
                eprintln!("{text}");
            }
            result
        })
    }

    /// The same for a command that writes. `person` reads what is said, if somebody
    /// does. Whatever keeps this device from writing is told first.
    pub fn run_to_write<T>(
        self,
        mut person: Option<impl Person>,
        command: impl FnOnce(&mut Open) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let may_decide = self.is_by_secret;
        self.run(|storage| {
            let person = person.as_mut().map(|one| one as &mut dyn Person);
            prepare_to_write(storage, person, may_decide)?;
            if let Some(text) = without_key_text(storage) {
                eprintln!("{text}");
            }
            command(storage)
        })
    }

    /// Each thing once: some are found again at every look.
    fn report(&mut self) {
        for notice in self.storage.take_notices() {
            let text = notice_text(Some(&self.storage), notice, self.is_new);
            if let Some(text) = text
                && self.told.insert(text.clone())
            {
                eprintln!("{text}");
            }
        }
    }
}

/// Of a storage that did not open.
fn report_without(told: Vec<Notice>) {
    let texts = told
        .into_iter()
        .filter_map(|notice| notice_text(None, notice, false));
    for text in texts.collect::<BTreeSet<_>>() {
        eprintln!("{text}");
    }
}

/// Somebody at a terminal, who reads what is said and can answer.
pub trait Person {
    fn reads(&mut self, text: String);
    /// What they type. `None` if they cannot be asked after all.
    fn answers(&mut self, question: &str) -> Result<Option<String>, Failure>;
}

pub struct AtTerminal;

impl Person for AtTerminal {
    fn reads(&mut self, text: String) {
        eprintln!("{text}");
    }

    fn answers(&mut self, question: &str) -> Result<Option<String>, Failure> {
        Ok(secret::ask(question)?.map(|typed| typed.to_string()))
    }
}

/// Before a command that writes, once: whoever may not write is told so before they
/// are asked anything, and nothing is read for it.
///
/// If a person is there, they are asked whether to go on without what is missing: once
/// for all of it, and never again. That changes what this device takes for true, so it
/// takes somebody who `may_decide`, see [`Opening::storage_by_secret`]; anybody else is
/// told how to. Removals that have no effect stop everybody until they were shown: all
/// of them, for they are not told again. That decides nothing.
fn prepare_to_write(
    storage: &mut Open,
    mut person: Option<&mut dyn Person>,
    may_decide: bool,
) -> Result<(), Failure> {
    loop {
        let waiting = match storage.prepare_to_write() {
            Err(Error::Waits(waiting)) => waiting,
            ready => return Ok(ready?),
        };
        match (&waiting.why, waiting.question, &mut person) {
            (Wait::Unseen(unseen), _, Some(person)) => {
                let texts = unseen.iter().map(|one| unheard_text(&waiting, one));
                texts.for_each(|text| person.reads(text));
                storage.saw_removals(unseen)?;
            }
            // It is of no use to somebody who may not write anyway.
            (Wait::Missing(_), _, _) if storage.role_of(&storage.own_id()) < Role::Editor => {
                let text = waiting_text_here(storage, &waiting);
                return Err(Failure::waits(format!("{text} Nothing was written.")));
            }
            (Wait::Missing(missing), Some(id), Some(person)) if may_decide => {
                person.reads(missing_text(&waiting, missing));
                let typed = person.answers(GO_ON)?.unwrap_or_default();
                if !["go", "go on"].contains(&typed.trim().to_lowercase().as_str()) {
                    let id = question_id(&id);
                    return Err(Failure::waits(format!(
                        "Nothing was written: this device waits. To go on without it later: \
                         `clatra decide yes {id}`."
                    )));
                }
                match storage.answer(&id, true) {
                    Ok(_) => {}
                    // Then the next round asks about what there is now.
                    Err(Error::NotFound) => person.reads(OTHERWISE.into()),
                    Err(e) => return Err(e.into()),
                }
            }
            _ => return Err(Error::Waits(waiting).into()),
        }
    }
}

const GO_ON: &str = "Wait, or go on without it? Type \"go\" to go on. [wait]";
const OTHERWISE: &str = "That has changed meanwhile, so nothing was decided.";

/// Who is meant, as the options say.
struct Meant {
    owner: Option<Fingerprint>,
    member: Option<Fingerprint>,
}

/// What this device knows about a folder.
struct Folder {
    traces: Traces,
    /// The storages that can be tried.
    ids: BTreeSet<[u8; 16]>,
    /// This one was in this folder the last time.
    bound: Option<[u8; 16]>,
}

impl Folder {
    /// Whether the first change is here. Without it nobody can open the storage who
    /// has no copy.
    fn is_whole(&self, id: &[u8; 16]) -> bool {
        self.traces.storages.contains(id)
    }
}

impl Opening {
    /// How much a new password may take to be compared with those of others here.
    pub fn effort(&self) -> Effort {
        Effort {
            max_memory_kib: self.max_memory.saturating_mul(1024),
            max_attempts: USUAL_ATTEMPTS,
        }
    }

    /// For a command that says what is there: what was interrupted is not
    /// finished first, see [`Storage::open_to_look`].
    pub fn only_looking(self) -> Opening {
        Opening {
            is_only_looking: true,
            ..self
        }
    }

    /// If a password opens more than one member here, the person is asked.
    fn open_known(
        &self,
        state: &Path,
        id: &[u8; 16],
        key: &Key,
        member: Option<&Fingerprint>,
        human: &mut dyn Terminal,
    ) -> Result<Open, Error> {
        let mut told = Vec::new();
        let mut open = |member| {
            let (disk, local) = (RealDisk::new(&self.storage), RealDisk::new(state));
            match self.is_only_looking {
                true => Storage::open_to_look(disk, local, id, key, member, &mut told),
                false => Storage::open(disk, local, id, key, member, &mut told),
            }
        };
        let opened = match open(member) {
            Err(Error::WhichMember { members, others }) => {
                match self.which_member(&members, others.as_deref(), human) {
                    Some(member) => open(Some(&member)),
                    None => Err(Error::WhichMember { members, others }),
                }
            }
            opened => opened,
        };
        if opened.is_err() {
            report_without(told);
        }
        opened
    }

    /// With a remembered identity if there is one, see [`keys`].
    pub fn storage(&self, state: &Path, keys: &dyn KeyStore) -> Result<Session, Failure> {
        self.open(state, Some(keys))
    }

    /// For what changes how the storage opens or what this device takes for
    /// true: always with the password or the recovery key. Otherwise whoever
    /// sits down at a device that remembers could set a password of their
    /// own.
    pub fn storage_by_secret(&self, state: &Path) -> Result<Session, Failure> {
        self.open(state, None)
    }

    fn open(&self, state: &Path, keys: Option<&dyn KeyStore>) -> Result<Session, Failure> {
        place::prepare(state, &self.storage)?;
        let human = &mut secret::Real;
        let print = |text: &Option<String>| text.as_deref().map(parse_print).transpose();
        let meant = Meant {
            owner: print(&self.owner)?,
            member: print(&self.member)?,
        };
        let folder = self.look_into(state, &meant)?;
        let (known, moved) = self.known(state, &folder)?;
        let is_new = folder.bound.is_none() && !moved;
        let done = |storage: Open, is_by_secret| {
            // First: what is new about who has access is told only once.
            let session = Session::new(storage, is_new, is_by_secret);
            let storage = &session.storage;
            check_owner(storage, &meant)?;
            place::bind(state, &self.storage, storage.id())?;
            // Left by a run that was interrupted after the state was made: the
            // consent was for that one loss.
            clear_reset_mark(state, storage.id())?;
            Ok(session)
        };
        // In a folder that is new here each of them can have been put beside the one
        // that is meant, also the only one that this device knows.
        let is_clear = folder.bound.is_some() || folder.ids.len() == 1;
        // What the device has kept comes first; who gives a recovery key
        // means that one. Not in a folder the storage was not in before: there
        // the human decides, by giving the password.
        if let [id] = known.as_slice()
            && is_clear
            && let Some(keys) = keys
            && !moved
            && !self.no_remembered
            && !self.recovery
            && let Some(storage) = self.open_remembered(state, keys, id, &meant, human)?
        {
            return done(storage, false);
        }
        let password;
        let recovery;
        let key = if self.recovery {
            recovery = self.source.recovery_key()?;
            Key::Recovery(&recovery)
        } else {
            password = self.source.password("Password", false)?;
            let effort = self.effort();
            Key::Password {
                password: &password,
                keyfile: None,
                max_memory_kib: effort.max_memory_kib,
                max_attempts: effort.max_attempts,
            }
        };
        let id = match known.as_slice() {
            [] => {
                let storage = self.first_opening(state, &key, &meant, &folder.ids, human)?;
                return done(storage, true);
            }
            [id] if is_clear => *id,
            _ => {
                eprintln!(
                    "There are several storages in this folder, and this device has not used it \
                     before; somebody may have put one of them here."
                );
                self.choose_storage(&folder.ids, &known, human)?
            }
        };
        if !known.contains(&id) {
            let ids = BTreeSet::from([id]);
            let storage = self.first_opening(state, &key, &meant, &ids, human)?;
            return done(storage, true);
        }
        match self.open_known(state, &id, &key, meant.member.as_ref(), human) {
            Ok(storage) => done(storage, true),
            // Only after `state reset`, where a human agreed to go on
            // without what this device had seen. A state that is gone
            // for any other reason stays an error.
            Err(Error::State(state::Error::Missing)) if reset_mark(state, &id).exists() => {
                eprintln!(
                    "warning: this device has no memory of storage {} any more, and you \
                     agreed to start anew. It is opened as on a new device: an old state \
                     of the storage would not be noticed now.",
                    HEXLOWER.encode(&id)
                );
                // The new state is saved after it. Before that the mark stays, so
                // that an interrupted run can be repeated.
                let ids = BTreeSet::from([id]);
                done(self.first_opening(state, &key, &meant, &ids, human)?, true)
            }
            Err(Error::Revoked) => Err(Failure::new(format!(
                "{} Nothing was opened.",
                Error::Revoked
            ))),
            Err(Error::NotComplete) if !folder.is_whole(&id) => Err(not_complete()),
            Err(e) => Err(e.into()),
        }
    }

    /// The storages in the folder that can be meant. One of which only a part is
    /// here is among them if this device can have the rest.
    fn look_into(&self, state: &Path, meant: &Meant) -> Result<Folder, Failure> {
        let disk = || RealDisk::new(&self.storage);
        let none = || {
            Failure::new(format!(
                "there is no storage in {}, or it is not synced yet",
                self.storage.display()
            ))
        };
        let traces = match traces(disk()) {
            Err(Error::NoStorage) => return Err(none()),
            traces => traces?,
        };
        let (bound, _) = place::bound(state, &self.storage)?;
        if is_old(state, &traces, bound.as_ref()) {
            return Err(Error::OldStorage.into());
        }
        let parts = traces.parts.union(&traces.directories);
        let parts = parts.filter(|id| bound.as_ref() == Some(*id) || has_state(state, id));
        let mut ids: BTreeSet<_> = traces.storages.iter().chain(parts).copied().collect();
        if ids.is_empty() {
            let is_part = !traces.parts.is_empty()
                || !traces.directories.is_empty()
                || traces.has_changes
                || traces.has_unread;
            return Err(if is_part { not_complete() } else { none() });
        }
        if let Some(given) = &self.storage_id {
            let id = parse_id(given)?;
            if !ids.contains(&id) {
                if traces.parts.contains(&id) {
                    return Err(not_complete());
                }
                return Err(Failure::new(format!(
                    "storage {} is not in this folder; here {}",
                    HEXLOWER.encode(&id),
                    list_ids(&ids)
                )));
            }
            ids = BTreeSet::from([id]);
        } else if meant.owner.is_none() {
            // None of them opens yet, but one can be the storage that is meant.
            ids.extend(&traces.parts);
        }
        if let Some(owner) = &meant.owner {
            let owners = owners(disk())?;
            let is_theirs = |id: &[u8; 16]| owners.get(id) == Some(owner);
            match ids.iter().any(is_theirs) {
                true => ids.retain(is_theirs),
                // Of one whose first change is not here this is asked when it is open.
                false => ids.retain(|id| !owners.contains_key(id)),
            }
            if ids.is_empty() {
                return Err(none_of(owner));
            }
        }
        Ok(Folder { traces, ids, bound })
    }

    /// The storages here that this device has opened before, and whether the only one
    /// was in another folder then.
    fn known(&self, state: &Path, folder: &Folder) -> Result<(Vec<[u8; 16]>, bool), Failure> {
        if let Some(id) = folder.bound {
            if folder.ids.contains(&id) {
                return Ok((vec![id], false));
            }
            if self.owner.is_none() && self.storage_id.is_none() {
                let (_, binding) = place::bound(state, &self.storage)?;
                return Err(Failure::new(format!(
                    "this folder held storage {}, but now holds another one. Somebody who can \
                     write here may have put it in its place. If you replaced it yourself, \
                     delete {}",
                    HEXLOWER.encode(&id),
                    binding.display()
                )));
            }
            return Err(Failure::new(format!(
                "on this device this folder holds storage {}, and that is not the one you mean",
                HEXLOWER.encode(&id)
            )));
        }
        let mut known = Vec::new();
        let mut moved = false;
        for id in &folder.ids {
            // Without its log it was lost if the storage was open here once.
            // Otherwise making it or opening it for the first time was interrupted.
            let is_elsewhere = place::is_bound_elsewhere(state, &self.storage, id)?;
            let was_open =
                (is_elsewhere && state_dir(state, id).exists()) || has_copy_of_a_change(state, id);
            if has_state(state, id) || was_open {
                known.push(*id);
                moved = is_elsewhere;
            }
        }
        moved &= known.len() == 1;
        if moved {
            eprintln!(
                "warning: storage {} was in another folder before. If you did not move or copy \
                 it, somebody may have put it here",
                HEXLOWER.encode(&known[0])
            );
        }
        Ok((known, moved))
    }

    /// `None` if nothing is remembered, or if it does not open the storage
    /// any more: then the password is asked as usual.
    fn open_remembered(
        &self,
        state: &Path,
        keys: &dyn KeyStore,
        id: &[u8; 16],
        meant: &Meant,
        human: &mut dyn Terminal,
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
        let theirs = PublicKeys::of(&identity).fingerprint();
        if meant.member.is_some_and(|member| member != theirs) {
            return Ok(None);
        }
        match self.open_known(state, id, &Key::Identity(&identity), None, human) {
            Ok(storage) => Ok(Some(storage)),
            Err(Error::WrongKey | Error::Revoked) => {
                eprintln!(
                    "The keys this device remembered do not open the storage any more. \
                     Opening with the password instead. Afterwards `clatra forget` removes \
                     the old keys, and `clatra remember` keeps the new ones."
                );
                Ok(None)
            }
            // After `state reset` the storage is opened as on a new device,
            // and that is done with the password.
            Err(Error::State(state::Error::Missing)) if reset_mark(state, id).exists() => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn first_opening(
        &self,
        state: &Path,
        key: &Key,
        meant: &Meant,
        allowed: &BTreeSet<[u8; 16]>,
        human: &mut dyn Terminal,
    ) -> Result<Open, Failure> {
        // The key is tried only on the storage that is meant, if that is
        // known: another one in the folder could be made to keep it busy.
        let only = match allowed.len() {
            1 => allowed.first(),
            _ => None,
        };
        let (disk, member) = (RealDisk::new(&self.storage), meant.member.as_ref());
        let mut offers = Open::offers(disk, key, only, member)?;
        offers
            .open
            .retain(|offer| allowed.contains(&offer.storage_id));
        // That was asked before, but the folder can have changed since.
        if let Some(owner) = &meant.owner
            && offers.open.iter().any(|offer| offer.owner != *owner)
        {
            return Err(none_of(owner));
        }
        offers.closed.retain(|(id, _)| allowed.contains(id));
        if offers.open.is_empty() {
            tell_closed(&offers);
            return Err(why_nothing_opens(offers));
        }
        let is_elsewhere =
            |(id, _): &&([u8; 16], Error)| offers.open.iter().all(|offer| offer.storage_id != *id);
        if offers.closed.iter().any(|closed| is_elsewhere(&closed)) {
            tell_closed(&offers);
        }
        let chosen = match offers.open.len() {
            // Only one person has a recovery key, and `member` says who it is.
            1 if self.recovery || meant.member.is_some() => 0,
            1 => self.is_the_one(&offers, human)?,
            _ => self.choose_offer(&offers, human)?,
        };
        let offer = &offers.open[chosen];
        eprintln!(
            "This device opens storage {} in {} for the first time.\n\
             This storage belongs to {}. If somebody invited you, compare it with what they \
             sent.",
            HEXLOWER.encode(&offer.storage_id),
            self.storage.display(),
            fingerprint_groups(&offer.owner)
        );
        eprintln!("{}", signed_in_text(&offer.me.fingerprint(), offer.role));
        let (disk, local) = (RealDisk::new(&self.storage), RealDisk::new(state));
        match Open::accept_offer(disk, local, offer) {
            // Of what was told as open the rest is on this device: it was removed.
            Err(Error::Revoked) => Err(Failure::new(format!(
                "{} Nothing was opened.",
                Error::Revoked
            ))),
            opened => Ok(opened?),
        }
    }

    /// Asks whether the only one whom a key opens is who the person is, if something
    /// is not here or was not tried that it could open too. Whoever knows a shared
    /// password can put it on an identity or a storage of their own, and hold the
    /// files of others back.
    fn is_the_one(&self, offers: &Offers, human: &mut dyn Terminal) -> Result<usize, Failure> {
        let offer = &offers.open[0];
        // That a key does not open another storage says nothing about this one. But in
        // the same it can have been the key of somebody who was removed.
        let is_unclear = |(id, why): &&([u8; 16], Error)| {
            let is_plain = matches!(
                why,
                Error::WrongKey | Error::Revoked | Error::OwnerHasNoWays
            );
            *id == offer.storage_id || !is_plain
        };
        let Some((_, why)) = offers.closed.iter().find(is_unclear) else {
            return Ok(0);
        };
        let members = vec![(offer.me.fingerprint(), offer.role)];
        eprintln!(
            "The storage {} belongs to {}.",
            HEXLOWER.encode(&offer.storage_id),
            fingerprint_groups(&offer.owner)
        );
        match self.which_member(&members, Some(why), human) {
            Some(_) => Ok(0),
            None => {
                let what = match can_end(why) {
                    true => "Wait until everything has arrived, or say",
                    false => "Say",
                };
                Err(Failure::new(format!(
                    "{} {what} who you are with --member FINGERPRINT. Nothing was opened",
                    opened_text(&members, Some(why))
                )))
            }
        }
    }

    /// Lets the human say who they are. `None` without an answer: then nothing is
    /// opened. This program never chooses by itself.
    fn which_member(
        &self,
        members: &[(Fingerprint, Role)],
        others: Option<&Error>,
        human: &mut dyn Terminal,
    ) -> Option<Fingerprint> {
        if !self.source.is_interactive() {
            return None;
        }
        let text = opened_text(members, others);
        if let [(member, _)] = members {
            let or = match others.is_some_and(can_end) {
                true => "wait",
                false => "stop",
            };
            let question = format!(
                "{text}\nGo on as {}? Type yes, or press Enter to {or}:",
                fingerprint_groups(member)
            );
            let typed = human.ask(&question).ok()??;
            return typed.eq_ignore_ascii_case("yes").then_some(*member);
        }
        eprintln!("{text}");
        let lines = members
            .iter()
            .map(|(who, role)| format!("{} ({})", fingerprint_groups(who), role_word(*role)));
        let chosen = choose(lines, "Type the number of yours:", human)?;
        Some(members[chosen].0)
    }

    /// Which of several people is meant.
    fn choose_offer(&self, offers: &Offers, human: &mut dyn Terminal) -> Result<usize, Failure> {
        let mut storages = offers.open.iter().map(|offer| offer.storage_id);
        let first = storages.next();
        if storages.all(|id| Some(id) == first) {
            let members = offers.open.iter();
            let members: Vec<_> = members
                .map(|offer| (offer.me.fingerprint(), offer.role))
                .collect();
            let others = offers.closed.iter().find(|(id, _)| Some(*id) == first);
            let others = others.map(|(_, why)| why);
            let chosen = self.which_member(&members, others, human);
            let chosen = members.iter().position(|(who, _)| Some(*who) == chosen);
            return chosen.ok_or_else(|| {
                Failure::new(format!(
                    "{} Say who you are with --member FINGERPRINT. Nothing was opened",
                    opened_text(&members, others)
                ))
            });
        }
        eprintln!(
            "This opens more than one member here. Somebody who knows your password can have \
             made one of them. Compare the owner with what they sent you."
        );
        let lines = offers.open.iter().map(|offer| {
            format!(
                "storage {} of {}: {} ({})",
                HEXLOWER.encode(&offer.storage_id),
                fingerprint_groups(&offer.owner),
                fingerprint_groups(&offer.me.fingerprint()),
                role_word(offer.role)
            )
        });
        let lines: Vec<String> = lines.collect();
        let asked = self.source.is_interactive();
        let chosen = match asked {
            true => choose(
                lines.iter().cloned(),
                "Type the number of the one you mean:",
                human,
            ),
            false => None,
        };
        chosen.ok_or_else(|| {
            if !asked {
                lines.iter().for_each(|line| eprintln!("  {line}"));
            }
            Failure::new(
                "say whose storage is meant with --owner FINGERPRINT, and who you are with \
                 --member FINGERPRINT. Nothing was opened",
            )
        })
    }

    /// Lets the human say which of several storages is meant. Nothing in the
    /// folder can tell: whoever can write to it can put another one there, or the
    /// beginnings of thousands. So those come first that can be told by something.
    fn choose_storage(
        &self,
        ids: &BTreeSet<[u8; 16]>,
        known: &[[u8; 16]],
        human: &mut dyn Terminal,
    ) -> Result<[u8; 16], Failure> {
        let owners = owners(RealDisk::new(&self.storage))?;
        let mut ids: Vec<_> = ids.iter().copied().collect();
        ids.sort_by_key(|id| (!known.contains(id), !owners.contains_key(id)));
        let more = ids.len().saturating_sub(MOST_TO_CHOOSE);
        ids.truncate(MOST_TO_CHOOSE);
        let lines = ids.iter().map(|id| {
            let of = owners.get(id).map(fingerprint_groups);
            let of = of.unwrap_or_else(|| "somebody unknown here".into());
            format!("storage {} of {of}", HEXLOWER.encode(id))
        });
        let lines: Vec<String> = lines.collect();
        let asked = self.source.is_interactive();
        if !asked {
            lines.iter().for_each(|line| eprintln!("  {line}"));
        }
        if more > 0 {
            eprintln!("  There are {more} more; --storage-id can name one of them.");
        }
        let chosen = match asked {
            true => choose(lines, "Type the number of the one you mean:", human),
            false => None,
        };
        if let Some(chosen) = chosen {
            return Ok(ids[chosen]);
        }
        Err(Failure::new(
            "say whose storage is meant with --owner FINGERPRINT; whoever shares it with you \
             knows. Nothing was opened",
        ))
    }
}

/// Whether it is over once everything has arrived that others can open too.
fn can_end(why: &Error) -> bool {
    matches!(why, Error::NotComplete)
}

/// The number that a human has typed, from 0. `None` for anything else.
fn choose(
    lines: impl IntoIterator<Item = String>,
    question: &str,
    human: &mut dyn Terminal,
) -> Option<usize> {
    let mut count = 0;
    for line in lines {
        count += 1;
        eprintln!("  {count}  {line}");
    }
    let typed = human.ask(question).ok()??;
    let number: usize = typed.parse().ok()?;
    (1..=count).contains(&number).then(|| number - 1)
}

fn none_of(owner: &Fingerprint) -> Failure {
    Failure::new(format!(
        "no storage here belongs to {}, or it has not arrived yet. Nothing was opened",
        fingerprint_groups(owner)
    ))
}

fn not_complete() -> Failure {
    Failure::new(
        "The storage is not complete yet. Either it is still arriving, or making it was \
         interrupted; then `clatra create` makes a new one",
    )
}

/// The storages in which a key opens nobody. Anybody can leave thousands.
fn tell_closed(offers: &Offers) {
    let is_open = |id| offers.open.iter().any(|offer| offer.storage_id == id);
    let closed = offers.closed.iter().filter(|(id, _)| !is_open(*id));
    let lines = closed.map(|(id, why)| format!("  storage {}: {why}", HEXLOWER.encode(id)));
    let lines: Vec<String> = lines.collect();
    match offers.open.is_empty() {
        true if lines.len() < 2 => {}
        true => eprintln!("{}", few(lines, "\n")),
        false => eprintln!(
            "There is more here that does not open:\n{}",
            few(lines, "\n")
        ),
    }
}

/// Of several reasons the one with which a person can do most.
fn why_nothing_opens(offers: Offers) -> Failure {
    let rank = |why: &Error| match why {
        Error::TooMuchMemory { .. } => 0,
        Error::TooManyPasswords => 1,
        Error::Revoked => 2,
        Error::OwnerHasNoWays => 3,
        Error::WrongKey => 4,
        _ => 5,
    };
    let why = offers.closed.into_iter().map(|(_, why)| why);
    match why.min_by_key(rank) {
        Some(Error::Revoked) => Failure::new(format!("{} Nothing was opened.", Error::Revoked)),
        // The passwords of former members are not tried, and this device does not
        // know who it is.
        Some(why @ Error::WrongKey) => {
            let mut failure = Failure::new(format!("{why}, or you are no longer a member"));
            failure.set_code(WRONG_KEY);
            failure
        }
        Some(why) => why.into(),
        None => not_complete(),
    }
}

/// Of a storage whose first change was not in the folder this is known only now.
fn check_owner(storage: &Open, meant: &Meant) -> Result<(), Failure> {
    let owner = owner_of(storage);
    match meant.owner {
        Some(given) if Some(given) != owner => Err(Failure::new(format!(
            "the storage belongs to {}, not to the owner given",
            owner.map_or("somebody unknown here".into(), |owner| fingerprint_groups(
                &owner
            ))
        ))),
        _ => Ok(()),
    }
}

pub fn owner_of(storage: &Open) -> Option<Fingerprint> {
    let mut members = storage.members().into_iter();
    let owner = members.find(|one| one.role == Role::Owner);
    owner.map(|owner| owner.fingerprint)
}

/// A fingerprint as a human gives it: the link, the words or the groups.
pub fn parse_print(text: &str) -> Result<Fingerprint, Failure> {
    parse_fingerprint(text).map_err(|_| {
        Failure::new(format!(
            "'{}' is not a fingerprint: give the link, the fifteen words or the eight groups, \
             in quotes if there are spaces",
            escape(text)
        ))
    })
}

/// Where the state of a storage is.
fn state_dir(state: &Path, id: &[u8; 16]) -> PathBuf {
    state.join(State::<RealDisk>::dir(id))
}

fn has_state(state: &Path, id: &[u8; 16]) -> bool {
    state.join(State::<RealDisk>::log(id)).exists()
}

/// It is made after the state, so without a state that one was lost.
fn has_copy_of_a_change(state: &Path, id: &[u8; 16]) -> bool {
    let copies = Copies::new(RealDisk::new(state), id).files();
    copies.is_ok_and(|found| {
        let mut files = found.items.iter();
        files.any(|file| file.kind == AccessKind::Change)
    })
}

/// Whether there is only a storage of an earlier test version, see
/// [`Traces::is_only_old`]. `bound` is the one that was in the folder the last time.
fn is_old(state: &Path, traces: &Traces, bound: Option<&[u8; 16]>) -> bool {
    let mut ids = traces.directories.iter().chain(bound);
    traces.is_only_old() && !ids.any(|id| has_copy_of_a_change(state, id))
}

/// Puts the damaged memory of a storage aside, see [`State::set_aside`].
pub fn reset_state(
    state: &Path,
    folder: &Path,
    given: Option<&str>,
    consent: Consent,
) -> Result<(), Failure> {
    place::prepare(state, folder)?;
    let traces = traces(RealDisk::new(folder));
    let (bound, _) = place::bound(state, folder)?;
    let meant = given.map(parse_id).transpose()?.or(bound);
    // No reset helps such a storage.
    if let Ok(traces) = &traces
        && is_old(state, traces, meant.as_ref())
    {
        return Err(Error::OldStorage.into());
    }
    let id = match meant {
        Some(id) => id,
        None => {
            let traces = traces?;
            let ids = traces.storages.union(&traces.parts);
            let mut known = ids.filter(|id| state_dir(state, id).exists());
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
        Err(state::Error::Damaged) => true,
        Err(state::Error::Missing) => false,
        Err(e) => return Err(Error::from(e).into()),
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
         the storage: which changes to who has access are missing, and the newest version of \
         every file it has seen.\n\
         Going on without it makes this device start anew, as one that never knew the \
         storage:\n\
         - An old state of the storage, put back before now, will NOT be noticed. From now on \
         it is watched again.\n\
         - What this device has copied of who has access stays: nobody who was removed comes \
         back by that.\n\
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
        let path = State::set_aside(RealDisk::new(state), &id).map_err(Error::from)?;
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
    state_dir(state, id).join("reset-agreed")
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

fn list_ids(ids: &BTreeSet<[u8; 16]>) -> String {
    let verb = if ids.len() == 1 { "is" } else { "are" };
    let ids = ids.iter().map(|id| HEXLOWER.encode(id));
    format!("{verb} {}", few(ids, ", "))
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use zeroize::Zeroizing;

    use super::*;
    use crate::common::{Place, change, entry, fingerprint, open, password_key, storage_in};

    #[derive(Parser)]
    struct Line {
        #[command(flatten)]
        open: Opening,
    }

    /// A person with one answer, and what they were asked.
    struct Fake {
        answer: String,
        questions: Vec<String>,
    }

    impl Terminal for Fake {
        fn ask(&mut self, question: &str) -> Result<Option<Zeroizing<String>>, Failure> {
            self.questions.push(question.into());
            Ok(Some(Zeroizing::new(self.answer.clone())))
        }

        fn clear(&mut self) -> std::io::Result<bool> {
            unreachable!("nothing here is secret")
        }

        fn shows_output(&self) -> bool {
            unreachable!("nothing is printed")
        }

        fn prints_into(&self, _: &Path) -> bool {
            unreachable!("nothing is printed")
        }

        fn print(&mut self, _: &str) -> std::io::Result<()> {
            unreachable!("nothing is printed")
        }
    }

    /// Opens the storage of `place` with "shared" on a device that is new. Gives who
    /// has signed in, and the only question if there was one.
    fn first_time(place: &Place, state: &str, answer: &str) -> (Option<Fingerprint>, String) {
        let (opened, asked) = first_time_of(place, state, answer, None);
        let who = opened
            .ok()
            .and_then(|storage| storage.fingerprint_of(&storage.own_id()));
        (who, asked)
    }

    fn first_time_of(
        place: &Place,
        state: &str,
        answer: &str,
        owner: Option<Fingerprint>,
    ) -> (Result<Open, Failure>, String) {
        let line = ["open", "--storage", place.path("storage").to_str().unwrap()].map(String::from);
        let opening = Line::try_parse_from(line).unwrap().open;
        let state = place.path(state);
        fs::create_dir_all(&state).unwrap();
        let mut human = Fake {
            answer: answer.into(),
            questions: Vec::new(),
        };
        let meant = Meant {
            owner,
            member: None,
        };
        // The second one has not arrived.
        let ids = BTreeSet::from([storage_in(&place.path("state")), [7; 16]]);
        let key = password_key("shared");
        let opened = opening.first_opening(&state, &key, &meant, &ids, &mut human);
        if opened.is_err() {
            assert_eq!(
                fs::read_dir(&state).unwrap().count(),
                0,
                "it remembers something"
            );
        }
        assert!(human.questions.len() < 2, "{:?}", human.questions);
        (opened, human.questions.pop().unwrap_or_default())
    }

    /// An Admin can have put the password of somebody on their own identity, and
    /// then have removed them.
    #[test]
    fn password_of_somebody_who_was_removed_makes_nobody_an_admin_unasked() {
        let place = Place::new();
        let owner = place.owner();
        let add = |state: &str| owner.add(&place.path(state), "shared", Role::Editor);
        let admin = add("admin");
        owner.set_role(&admin, Role::Admin);
        let (who, asked) = first_time(&place, "before", "");
        assert_eq!((who, asked.as_str()), (Some(fingerprint(&admin)), ""));
        let bob = add("bob");
        let state = place.path("admin");
        let mut storage = open(
            &place.path("storage"),
            &state,
            &storage_in(&state),
            "shared",
        );
        change(
            &mut storage,
            clatra_vfs::By::Me,
            vec![entry(&bob, Role::Nobody)],
        );
        drop(storage);

        let groups = fingerprint_groups(&fingerprint(&admin));
        let question = format!(
            "This opens {groups} (admin). Somebody was removed here, and it can have been their \
             key. If that is you, you are no longer a member.\n\
             Go on as {groups}? Type yes, or press Enter to stop:"
        );
        for answer in ["", "no", "1"] {
            let (who, asked) = first_time(&place, "after", answer);
            assert_eq!((who, asked.as_str()), (None, question.as_str()));
        }
        let (who, asked) = first_time(&place, "after", "yes");
        assert_eq!((who, asked), (Some(fingerprint(&admin)), question));
    }

    /// Another storage can take the place of the one that was looked at.
    #[test]
    fn storage_of_somebody_else_than_the_owner_given_is_not_remembered() {
        let place = Place::new();
        let owner = place.owner();
        owner.add(&place.path("bob"), "shared", Role::Editor);
        let theirs = owner_of(&owner.open()).unwrap();
        let (refused, _) = first_time_of(&place, "new", "", Some([1; 20]));
        let why = refused.err().unwrap().to_string();
        assert!(why.starts_with("no storage here belongs to"), "{why}");
        first_time_of(&place, "new", "", Some(theirs)).0.unwrap();

        // One that is not meant is not offered, though it opens as well.
        let other = Place::new();
        let not_meant = other.owner();
        not_meant.add(&other.path("eve"), "shared", Role::Editor);
        for (file, bytes) in crate::common::files_in(&other.path("storage/config")) {
            let name = file.file_name().unwrap();
            fs::write(place.path("storage/config").join(name), bytes).unwrap();
        }
        let (opened, asked) = first_time_of(&place, "newer", "", Some(theirs));
        assert_eq!(owner_of(&opened.unwrap()), Some(theirs));
        assert_eq!(asked, "");
    }

    #[test]
    fn whoever_has_a_password_that_opens_two_says_which_one_they_are() {
        let place = Place::new();
        let owner = place.owner();
        let add = |state: &str| owner.add(&place.path(state), "shared", Role::Editor);
        let both = [add("bob"), add("carol")].map(|who| fingerprint(&who));
        for answer in ["", "yes", "0", "3"] {
            assert_eq!(first_time(&place, "new", answer).0, None, "{answer}");
        }
        let chosen = ["1", "2"].map(|answer| first_time(&place, answer, answer).0.unwrap());
        assert_ne!(chosen[0], chosen[1]);
        assert!(chosen.iter().all(|who| both.contains(who)));
    }

    /// Reads everything, and gives these answers.
    #[derive(Default)]
    struct Typing {
        answers: Vec<&'static str>,
        shown: Vec<String>,
        asked: Vec<String>,
    }

    impl Typing {
        fn of(answers: &[&'static str]) -> Typing {
            Typing {
                answers: answers.to_vec(),
                ..Typing::default()
            }
        }
    }

    impl Person for Typing {
        fn reads(&mut self, text: String) {
            self.shown.push(text);
        }

        fn answers(&mut self, question: &str) -> Result<Option<String>, Failure> {
            self.asked.push(question.into());
            let has_one = !self.answers.is_empty();
            Ok(has_one.then(|| self.answers.remove(0).to_owned()))
        }
    }

    /// At a terminal the person is asked once for all that is missing, and nothing goes on
    /// by itself.
    #[test]
    fn whoever_is_at_a_terminal_decides_about_what_is_missing() {
        let place = Place::new();
        let owner = place.owner();
        let [dan, eve] = ["dan", "eve"].map(|who| owner.add(&place.path(who), who, Role::Editor));
        owner.set_role(&dan, Role::Admin);
        let id = *owner.open().id();
        let leaves = |hashes: &[[u8; 32]]| {
            let config = place.path("storage").join("config");
            let files = crate::common::files_in(&config);
            let names = files
                .keys()
                .filter(|file| file.extension().is_some_and(|e| e == "clc"));
            let known = names.map(|file| {
                let name = file.file_stem().unwrap().to_str().unwrap();
                HEXLOWER
                    .decode(name.as_bytes())
                    .unwrap()
                    .try_into()
                    .unwrap()
            });
            let known: Vec<[u8; 32]> = known.chain(hashes.iter().copied()).collect();
            let (bytes, change) =
                clatra_core::people::any_change(&dan, &id, vec![], &known, &[&dan]);
            let name = HEXLOWER.encode(&change.hash);
            fs::write(config.join(format!("{name}.clc")), bytes).unwrap();
        };
        leaves(&[[7; 32], [8; 32]]);
        let mut storage = owner.open();
        let text = |why: Failure| {
            assert_eq!(why.code(), crate::failure::WAITS, "{why}");
            why.to_string()
        };
        let in_a_script = text(prepare_to_write(&mut storage, None, true).unwrap_err());
        assert!(in_a_script.contains("clatra decide yes "), "{in_a_script}");
        // Whatever is no yes waits, also if nobody answers.
        for answer in ["", "wait", "no", "yes", "g"] {
            let mut person = Typing::of(&[answer]);
            let said = text(prepare_to_write(&mut storage, Some(&mut person), true).unwrap_err());
            assert!(said.contains("this device waits"), "{said}");
            let [shown] = &person.shown[..] else {
                panic!("{:?}", person.shown);
            };
            let [dan, eve] = [&dan, &eve].map(|who| fingerprint_groups(&fingerprint(who)));
            assert!(
                shown.contains(&format!("The device of {dan} knew it.")),
                "{shown}"
            );
            assert!(
                shown.contains("gave no new key to") && shown.contains(&eve),
                "{shown}"
            );
            assert!(shown.starts_with("2 changes"), "{shown}");
            assert_eq!(person.asked.len(), 1);
        }
        let mut person = Typing::default();
        prepare_to_write(&mut storage, Some(&mut person), true).unwrap_err();
        // Somebody else can sit at a device that remembers the keys.
        let mut person = Typing::of(&["go"]);
        let said = text(prepare_to_write(&mut storage, Some(&mut person), false).unwrap_err());
        assert!(person.asked.is_empty(), "{:?}", person.asked);
        assert_eq!(said, in_a_script);
        let mut person = Typing::of(&[" Go "]);
        prepare_to_write(&mut storage, Some(&mut person), true).unwrap();
        assert_eq!((person.shown.len(), person.asked.len()), (1, 1));
        // Never again, but for something else.
        let mut person = Typing::default();
        prepare_to_write(&mut storage, Some(&mut person), true).unwrap();
        prepare_to_write(&mut storage, None, true).unwrap();
        leaves(&[[7; 32], [9; 32]]);
        prepare_to_write(&mut storage, Some(&mut person), true).unwrap_err();
        assert_eq!(person.asked.len(), 1);
        assert!(
            person.shown[0].starts_with("A change"),
            "{:?}",
            person.shown
        );

        // To a Viewer an answer is of no use, so nobody asks.
        let id = storage.open_questions()[0].id;
        storage.answer(&id, true).unwrap();
        drop(storage);
        owner.set_role(&eve, Role::Viewer);
        leaves(&[[10; 32]]);
        let state = place.path("eve");
        let mut storage = open(&place.path("storage"), &state, &storage_in(&state), "eve");
        let mut person = Typing::of(&["go"]);
        let said = text(prepare_to_write(&mut storage, Some(&mut person), true).unwrap_err());
        assert!(said.contains("You may read this storage"), "{said}");
        assert!(
            !said.contains("decide") && person.asked.is_empty(),
            "{said}"
        );
    }

    /// An Admin removes somebody while the owner ends their office. That does not
    /// count, and somebody has to know it before anything is written.
    #[test]
    fn removal_without_effect_is_shown_at_a_terminal_and_the_command_goes_on() {
        let place = Place::new();
        let owner = place.owner();
        let [dan, others @ ..] = ["dan", "a", "b", "c", "d", "e"]
            .map(|who| owner.add(&place.path(who), who, Role::Editor));
        owner.set_role(&dan, Role::Admin);
        let dans = || {
            let state = place.path("dan");
            open(&place.path("storage"), &state, &storage_in(&state), "dan")
        };
        drop(dans());
        let config = place.path("storage").join("config");
        let before = crate::common::files_in(&config);
        owner.set_role(&dan, Role::Editor);
        let mut lowered = crate::common::files_in(&config);
        lowered.retain(|file, _| !before.contains_key(file));
        for file in lowered.keys() {
            fs::remove_file(file).unwrap();
        }
        change(
            &mut dans(),
            clatra_vfs::By::Me,
            others.iter().map(|who| entry(who, Role::Nobody)).collect(),
        );
        for (file, bytes) in &lowered {
            fs::write(file, bytes).unwrap();
        }

        let mut storage = owner.open();
        for _ in 0..2 {
            let why = prepare_to_write(&mut storage, None, true).unwrap_err();
            assert_eq!(why.code(), crate::failure::WAITS, "{why}");
        }
        // It is shown to whoever is there, for it decides nothing.
        let mut person = Typing::default();
        prepare_to_write(&mut storage, Some(&mut person), false).unwrap();
        assert!(person.asked.is_empty());
        let shown = person.shown;
        // Each of them: nobody can ask for it afterwards.
        let is_named = |who| {
            let name = fingerprint_groups(&fingerprint(who));
            shown.iter().any(|text| text.contains(&name))
        };
        assert_eq!(others.iter().filter(|who| is_named(who)).count(), 5);
        // Once, also for scripts.
        prepare_to_write(&mut storage, None, true).unwrap();
        drop(storage);
        prepare_to_write(&mut owner.open(), None, true).unwrap();
        // Each device has to show it.
        assert!(prepare_to_write(&mut dans(), None, true).is_err());
    }
}
