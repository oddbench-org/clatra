//! Making and opening a storage, and keeping up with who has access to it.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    io::{self, ErrorKind},
    time::{SystemTime, UNIX_EPOCH},
};

use clatra_core::{
    access::{Access, Writer},
    entry::{EntryFile, EntryMeta, open_entry, open_entry_of_former_member},
    fingerprint::FINGERPRINT_LEN,
    identity::Identity,
    people::{Id, PublicKeys, Role},
    types::{FormatError, Secret},
};
use clatra_storage::{Changes, Copies, Outcome, Store, disk::Disk, layout::AccessFile};

use crate::{
    Dir, Error,
    book::{self, Book, Trace, Traces, Wait},
    headers::see_finished,
    notes::Accepted,
    people::{self, Desk, Founding, News, Offer, Offers, People},
    questions::question_about,
    state::State,
};

/// A sensible limit for [`Key::Password`].
pub const USUAL_ATTEMPTS: u32 = 64;

/// What people compare to know each other, see [`clatra_core::fingerprint`].
pub type Fingerprint = [u8; FINGERPRINT_LEN];

/// What a person has to open a storage.
pub enum Key<'a> {
    Password {
        password: &'a str,
        keyfile: Option<&'a [u8]>,
        /// More than this is refused before anything is computed: at that moment
        /// nothing shows yet that it is the right storage.
        max_memory_kib: u32,
        /// Limits the work to so many computations with all that memory. Anybody
        /// who can write to the folder can leave a storage of their own there, and
        /// every member can have many passwords, to keep the device busy. After
        /// [`Error::TooManyPasswords`] a human can decide to spend more time.
        max_attempts: u32,
    },
    Recovery(&'a Secret<32>),
    Keyfile(&'a [u8]),
    Identity(&'a Identity),
}

/// How much may be spent on finding out whom a new password opens already, as in
/// [`Key::Password`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Effort {
    pub max_memory_kib: u32,
    pub max_attempts: u32,
}

/// Something to show to the user.
#[derive(Debug)]
pub enum Notice {
    /// See [`State::was_cut`].
    StateWasCut,
    /// Whom the key has opened. This device did not remember who signs in here: a
    /// shared password can open somebody who has put it on their own identity.
    SignedIn { who: Fingerprint, role: Role },
    /// Another device has changed who has access. Show it: a stranger with a
    /// stolen password can do that too.
    Members {
        by: Fingerprint,
        /// What they are from now on. `Nobody` was removed.
        people: Vec<(Fingerprint, Role)>,
    },
    /// Something else about who has access.
    Access(News),
    /// What became of a change that was interrupted.
    Recovered {
        file_id: [u8; 16],
        outcome: Outcome,
        /// Who had made it, if it was finished and somebody else uses the device now.
        by: Option<Fingerprint>,
        /// The path of the entry by names, if it was finished and the way to it can
        /// be read.
        path: Option<String>,
        /// These are no members any more and can read this version. It had been
        /// encrypted before this device knew that, and was finished all the same:
        /// parts of the file could have been overwritten already.
        open_to: Vec<Fingerprint>,
    },
    /// So many of the new entries that were being stored together were still
    /// stored, see [`crate::Group`]. There can be more that were not.
    Finished(usize),
    /// So many entries of such groups can be read by somebody who is no member any
    /// more: they had been encrypted before this device knew that.
    /// [`Storage::old_entries`] finds them.
    UnderOlderRoot(usize),
    /// A change of this device that was interrupted and could not be finished.
    /// Its sealed data is kept, and nothing reads it.
    Kept(Outcome),
    /// The entry `name` in `dir` is older than one seen under this name before,
    /// which is gone. Usually another device did not know about that one; it
    /// can also be an old entry put back, and this is the only trace of it.
    Reused { dir: Dir, name: String },
    /// Somebody else has had an entry used at this device that can be an old one put back,
    /// see [`Storage::accept`]. That holds for whoever is told this too, and nothing
    /// else shows it any more.
    Accepted {
        /// `None` if no change that is here has their keys.
        by: Option<Fingerprint>,
        /// By names. `None` if the entry or the way to it cannot be read now.
        path: Option<String>,
    },
    /// Interrupted changes could not be finished now; they are not lost.
    NotRecovered(Error),
}

/// Why nothing is written now, with the names of everybody whom that is about.
#[derive(Debug, PartialEq)]
pub struct Waiting {
    pub why: Wait,
    /// Of [`Wait::Missing`]: these members have not got the key of a change whose
    /// maker knew what is missing. So it can be their removal.
    pub left_out: Vec<Fingerprint>,
    /// The id of the question whose answer ends this, see [`Storage::answer`].
    /// `None` if none does.
    pub question: Option<[u8; 16]>,
    names: BTreeMap<Id, Fingerprint>,
}

impl Waiting {
    /// Of a person in `why`; for a change, of whoever has signed it. `None` if
    /// this device does not know them.
    pub fn name(&self, id: &Id) -> Option<&Fingerprint> {
        self.names.get(id)
    }
}

/// An open storage.
pub struct Storage<D, L> {
    pub(crate) changes: Changes<D, L>,
    /// Who has access, and the keys of whoever has opened it.
    pub(crate) people: People<L>,
    pub(crate) notices: Vec<Notice>,
    /// What the checks have found out about names in another case, so that
    /// the next one does not look for them again.
    pub(crate) searched: crate::check::Searched,
    /// There can be changes that only [`Changes::recover`] can finish.
    pub(crate) is_unfinished: bool,
    /// Dropped last: it holds the lock.
    pub(crate) state: State<L>,
}

/// What was finished of the changes that had been interrupted.
#[derive(Default)]
struct Finished {
    /// Those in the journal, by the id of the file.
    changes: Vec<([u8; 16], Outcome, Option<Opens>)>,
    /// So many entries of groups have got their names now.
    named: usize,
    /// The root of each entry of these groups that has its name.
    grouped: Vec<Id>,
    /// What their headers have shown about who has access.
    news: Vec<News>,
}

/// A finished entry that opens.
struct Opens {
    name: String,
    root: Id,
    signer: Id,
}

/// How a storage is opened of which this device has a state.
struct Start<'a> {
    id: &'a [u8; 16],
    key: &'a Key<'a>,
    member: Option<&'a Fingerprint>,
    /// This device had no state before. So all is new to it, and nothing has to be
    /// told as a change.
    is_first: bool,
    /// Finish what was interrupted, and put back what is missing.
    finishing: bool,
}

/// What there is of any storage in a folder. Nothing of it is proven: it only says
/// which state of this device to use.
///
/// `NoStorage` if there is nothing of one. See also [`Traces::is_only_old`].
pub fn traces<D: Disk>(disk: D) -> Result<Traces, Error> {
    Traces::read(&Store::new(disk))
}

/// The Owner of each storage in a folder whose first change is here. That is what
/// people know a storage by: anybody can put another one beside it.
pub fn owners<D: Disk>(disk: D) -> Result<BTreeMap<[u8; 16], Fingerprint>, Error> {
    let owners = book::owners(&Store::new(disk))?.into_iter();
    Ok(owners.map(|(id, keys)| (id, keys.fingerprint())).collect())
}

/// Whether [`Storage::create`] can make a storage in this folder. Nothing is
/// written, so this comes before the person gets a recovery key.
pub fn can_be_made<D: Disk, L: Disk>(
    disk: D,
    local: &L,
    in_spite_of: &BTreeSet<AccessFile>,
) -> Result<(), Error> {
    people::is_free(&Store::new(disk), local, in_spite_of)
}

/// `OldStorage` if [`Traces::is_only_old`], unless this device `knows` the storage by
/// a copy of a change: then it can put back what was here.
fn refuse_old<D: Disk>(
    store: &Store<D>,
    knows: impl FnOnce() -> io::Result<bool>,
) -> Result<(), Error> {
    let has_old = store.configs().is_ok_and(|found| !found.items.is_empty());
    match has_old && !knows()? && Traces::read(store)?.is_only_old() {
        true => Err(Error::OldStorage),
        false => Ok(()),
    }
}

impl<D: Disk, L: Disk + Clone> Storage<D, L> {
    /// Makes a storage in an empty place. For the errors see [`people::create`].
    ///
    /// The person has to have the recovery key before this is called, and to keep
    /// it after `Unfinished`.
    pub fn create(disk: D, local: L, founding: &Founding<'_>) -> Result<Storage<D, L>, Error> {
        let store = Store::new(disk);
        let state = |id: &_, notes| Ok(State::create(local.clone(), id, notes)?);
        let founded = people::create(&store, local.clone(), founding, state)?;
        let start = Start {
            id: &founded.storage_id,
            key: &founded.me.key(),
            member: None,
            is_first: true,
            finishing: true,
        };
        // If the first change could not be put into the folder, that is tried again
        // here, and told if it fails again.
        let started = Storage::start(store, local, founded.state, &start, &mut Vec::new());
        started.map_err(|_| Error::Unfinished(founded.storage_id))
    }

    /// Opens a storage this device knows. If the state is missing, go on with
    /// [`Storage::offers`].
    ///
    /// With `member` only the ways of this person are tried. Without, `WhichMember`
    /// can come out, see [`People::open`].
    ///
    /// If it does not open, `told` gets what there is to show all the same: it is
    /// not told again.
    pub fn open(
        disk: D,
        local: L,
        id: &[u8; 16],
        key: &Key<'_>,
        member: Option<&Fingerprint>,
        told: &mut Vec<Notice>,
    ) -> Result<Storage<D, L>, Error> {
        let start = Start {
            id,
            key,
            member,
            is_first: false,
            finishing: true,
        };
        Storage::open_known(disk, local, &start, told)
    }

    /// As [`Storage::open`], for somebody who only wants to look: changes that
    /// were interrupted wait, and nothing is put back into the folder. To finish one
    /// can overwrite what another device has stored since and has arrived only in
    /// part. A method that changes entries still finishes them first.
    pub fn open_to_look(
        disk: D,
        local: L,
        id: &[u8; 16],
        key: &Key<'_>,
        member: Option<&Fingerprint>,
        told: &mut Vec<Notice>,
    ) -> Result<Storage<D, L>, Error> {
        let start = Start {
            id,
            key,
            member,
            is_first: false,
            finishing: false,
        };
        Storage::open_known(disk, local, &start, told)
    }

    fn open_known(
        disk: D,
        local: L,
        start: &Start<'_>,
        told: &mut Vec<Notice>,
    ) -> Result<Storage<D, L>, Error> {
        let store = Store::new(disk);
        // First: a state of such a storage is of an earlier version as well, and
        // nothing that could be said about it would help.
        let copies = Copies::new(local.clone(), start.id);
        refuse_old(&store, || people::has_a_change(&copies))?;
        let state = State::open(local.clone(), start.id)?;
        Storage::start(store, local, state, start, told)
    }

    /// What can be opened here on a device without a state, see
    /// [`people::offers`]. Show whose storage it is, see [`Offer::owner`]: anybody
    /// can make one that opens with a password they know.
    pub fn offers(
        disk: D,
        key: &Key<'_>,
        storage: Option<&[u8; 16]>,
        member: Option<&Fingerprint>,
    ) -> Result<Offers, Error> {
        let store = Store::new(disk);
        refuse_old(&store, || Ok(false))?;
        people::offers(&store, key, storage, member)
    }

    /// Opens an offered storage and remembers it.
    pub fn accept_offer(disk: D, local: L, offer: &Offer) -> Result<Storage<D, L>, Error> {
        let id = &offer.storage_id;
        let state = State::create(local.clone(), id, Default::default())?;
        let start = Start {
            id,
            key: &offer.me.key(),
            member: None,
            is_first: true,
            // What an earlier state has left is not finished by a first look.
            finishing: false,
        };
        Storage::start(Store::new(disk), local, state, &start, &mut Vec::new())
    }

    fn start(
        store: Store<D>,
        local: L,
        mut state: State<L>,
        start: &Start<'_>,
        told: &mut Vec<Notice>,
    ) -> Result<Storage<D, L>, Error> {
        let dir = State::<L>::dir(start.id);
        let journal = format!("{dir}/journal");
        match local.create_dir(&journal) {
            Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e.into()),
            _ => local.sync_dir(&dir)?,
        }
        if state.was_cut() {
            told.push(Notice::StateWasCut);
        }
        let is_remembered = state.notes.member().is_some();
        // No change of this storage was here before: an earlier first opening was
        // interrupted. That nobody is remembered does not say it, for the Owner never is,
        // and after a cut nobody knows what was told.
        let had_nothing = !is_remembered && state.notes.arrived().next().is_none();
        let is_new = start.is_first || (had_nothing && !state.was_cut());
        let (id, key, member) = (start.id, start.key, start.member);
        let mut news = Vec::new();
        let mut desk = Desk {
            store: &store,
            state: &mut state,
            now_ms: now_ms(),
            tell: &mut |one| news.push(one),
        };
        let opened = People::open(&mut desk, local.clone(), id, key, member, is_new);
        let people = match opened {
            Ok(people) => people,
            Err(e) => {
                let book = Book::look_only(&store, start.id).ok();
                told.extend(notices(news, book.as_ref()));
                return Err(e);
            }
        };
        told.extend(notices(news, Some(people.book())));
        let mut storage = Storage {
            changes: Changes::new(store, local, journal),
            people,
            notices: Vec::new(),
            searched: Default::default(),
            is_unfinished: true,
            state,
        };
        if !start.is_first && !is_remembered {
            let me = storage.own_id();
            let role = storage.role_of(&me);
            let who = storage.fingerprint_of(&me);
            told.extend(who.map(|who| Notice::SignedIn { who, role }));
        }
        // Earlier ones first: what is set aside now is in both lists.
        let kept = storage.changes.kept()?;
        told.extend(kept.into_iter().map(Notice::Kept));
        if start.finishing {
            storage.settle();
        }
        if !start.finishing || !storage.may_finish() {
            storage.is_unfinished = storage.changes.is_unfinished()?;
        } else if let Err(e) = storage.finish_interrupted() {
            // Reading is still possible.
            storage.notices.push(Notice::NotRecovered(e));
        }
        storage.notices.splice(0..0, told.drain(..));
        storage.tell_accepted();
        Ok(storage)
    }
}

impl<D: Disk, L: Disk> Storage<D, L> {
    /// The notices since the last call.
    pub fn take_notices(&mut self) -> Vec<Notice> {
        std::mem::take(&mut self.notices)
    }

    pub fn id(&self) -> &[u8; 16] {
        self.people.storage_id()
    }

    /// Reads what is new about who has access. Then it finishes what was
    /// interrupted of that, puts back what is missing in the folder, and makes a new
    /// key for all if one is due. Call it when syncing has brought something;
    /// everything that writes begins with it.
    ///
    /// `Revoked` if this person has no access any more.
    pub fn refresh(&mut self) -> Result<(), Error> {
        self.look()?;
        self.settle();
        Ok(())
    }

    /// The same, and an error if this device may not write now. Everything that
    /// writes asks by itself; this is for a program that has much to write and wants
    /// to say it once.
    pub fn prepare_to_write(&mut self) -> Result<(), Error> {
        self.finish_changes()
    }

    /// The first half of [`Storage::refresh`], which writes nothing into the folder.
    pub(crate) fn look(&mut self) -> Result<(), Error> {
        self.with_people(|people, desk| people.look(desk))
    }

    /// See [`People::is_away`]. To be called before anything about who has access is
    /// written.
    pub(crate) fn see_if_away(&mut self) {
        let has_changes = self.changes.store().has_changes();
        self.people.is_away = !has_changes && self.changes.is_unfinished().unwrap_or(true);
    }

    fn settle(&mut self) {
        self.see_if_away();
        if !self.people.is_away {
            self.with_people(|people, desk| people.settle(desk));
            self.put_ways_from_requests();
        }
    }

    /// Has `act` do something with who has access, and keeps what there is to tell.
    pub(crate) fn with_people<T>(
        &mut self,
        act: impl FnOnce(&mut People<L>, &mut Desk<'_, D>) -> T,
    ) -> T {
        let mut news = Vec::new();
        let mut desk = Desk {
            store: self.changes.store(),
            state: &mut self.state,
            now_ms: now_ms(),
            tell: &mut |one| news.push(one),
        };
        let result = act(&mut self.people, &mut desk);
        let book = self.people.book();
        self.notices.extend(notices(news, Some(book)));
        result
    }

    /// Who signs what this device writes now, and under which root; an error if
    /// it may not write. Everything that writes, deletes or renames in the
    /// storage comes here first, usually by way of [`Storage::finish_changes`];
    /// only [`Storage::repair`] decides for itself.
    pub(crate) fn may_write(&self) -> Result<Writer<'_>, Error> {
        let writer = self.people.may_write(&self.state.notes);
        writer.map_err(|why| self.waits(why))
    }

    /// The members who cannot open what this device writes now: whoever has made its
    /// key did not give it to them. After any change to who has access by an Admin
    /// there is a new one for all. None if this device may not write.
    pub fn who_cannot_read_new_files(&self) -> Vec<Fingerprint> {
        let without = self.people.without_root_in_use(&self.state.notes);
        let book = self.people.book();
        without
            .iter()
            .filter_map(|who| name_in(book, who))
            .collect()
    }

    /// [`crate::NotMade::Waits`] as an error, with the names of all whom it is about.
    pub fn waits(&self, why: Wait) -> Error {
        match why {
            // The same as a look says.
            Wait::NotAWriter(Role::Nobody) => Error::Revoked,
            why => Error::Waits(Box::new(self.waiting(why))),
        }
    }

    pub(crate) fn waiting(&self, why: Wait) -> Waiting {
        let ids: Vec<Id> = match &why {
            Wait::Missing(missing) => {
                let traces = missing.iter().flat_map(|one| &one.traces);
                let id = |trace: &Trace| match trace {
                    Trace::Change(id)
                    | Trace::File { by: id, .. }
                    | Trace::Files { by: id }
                    | Trace::Newer {
                        newer: clatra_core::people::NewerChange { signer: id, .. },
                        ..
                    } => Some(*id),
                    Trace::Unread { .. } | Trace::Lost => None,
                };
                traces.filter_map(id).collect()
            }
            Wait::Newer(newer) => newer.iter().map(|one| one.signer).collect(),
            Wait::Unseen(unseen) => unseen.iter().flat_map(|one| [one.admin, one.who]).collect(),
            Wait::NoRoot { admins, closed_by } => admins.iter().chain(closed_by).copied().collect(),
            Wait::NotComplete
            | Wait::NotSaved
            | Wait::NotRead
            | Wait::NotAWriter(_)
            | Wait::NotStored => Vec::new(),
        };
        let book = self.people.book();
        let who = |id: &Id| book.changes().get(id).map_or(*id, |change| change.signer);
        let names = ids
            .iter()
            .filter_map(|id| Some((*id, name_in(book, &who(id))?)));
        let (left_out, question) = match &why {
            Wait::Missing(missing) => {
                let traces = missing.iter().flat_map(|one| &one.traces);
                let by: BTreeSet<&Id> = traces
                    .filter_map(|trace| match trace {
                        Trace::Change(by) => Some(by),
                        _ => None,
                    })
                    .collect();
                let question = question_about(missing, book, &self.state.notes);
                (book.left_out(by), question)
            }
            _ => (BTreeSet::new(), None),
        };
        let left_out = left_out.iter().filter_map(|who| name_in(book, who));
        Waiting {
            left_out: left_out.collect(),
            question,
            names: names.collect(),
            why,
        }
    }

    /// Looks who has access now, and finishes interrupted changes, if there can be
    /// any and if this device may write. Every method that changes entries begins
    /// with it.
    pub(crate) fn finish_changes(&mut self) -> Result<(), Error> {
        self.refresh()?;
        self.finish_files()
    }

    /// See [`People::is_away`]. Who may not write anyway waits for something else.
    fn waits_for_the_rest(&self) -> bool {
        self.people.is_away
            && match self.may_write() {
                Ok(_) => true,
                Err(Error::Waits(waiting)) => waiting.why == Wait::NotStored,
                Err(_) => false,
            }
    }

    /// Whether it is certain what becomes of the changes that were interrupted. For
    /// somebody who may not write it is too. What they have made themselves is set
    /// aside, since nothing by them counts. But that depends on who has signed a change
    /// and not on who uses the device now: what somebody else had begun here who may
    /// write is finished.
    fn may_finish(&self) -> bool {
        let is_over = match self.may_write() {
            Ok(_) => return true,
            Err(Error::Waits(waiting)) => matches!(waiting.why, Wait::NotAWriter(_)),
            Err(_) => false,
        };
        (is_over && !self.people.is_away) || self.waits_for_the_rest()
    }

    fn finish_files(&mut self) -> Result<(), Error> {
        let finished = match self.may_finish() {
            true => self.finish_interrupted(),
            false => Ok(()),
        };
        if !matches!(finished, Err(Error::WasAway)) {
            self.may_write()?;
        }
        finished
    }

    fn finish_interrupted(&mut self) -> Result<(), Error> {
        if self.waits_for_the_rest() {
            self.is_unfinished = true;
            return Err(Error::WasAway);
        }
        if !self.is_unfinished {
            return Ok(());
        }
        let mut finished = Finished::default();
        let result = self.finish_and_note(&mut finished);
        // Also after an error it is told what was finished before.
        self.tell(finished);
        // Nobody was told that the entries of a group are stored, so an error
        // there stops no other change.
        if let Err(e) = result? {
            self.notices.push(Notice::NotRecovered(e));
        }
        self.is_unfinished = false;
        self.state.save()?;
        Ok(())
    }

    /// To be called before a change to who has access. Whoever has begun to write
    /// something here can be the one who is removed by it, and nothing of theirs is
    /// finished after that: a file that was written over in part would be lost. What
    /// cannot be finished now does not keep anybody from being removed, but whoever does
    /// that is told before, see [`crate::ToTell::unfinished`].
    pub(crate) fn finish_before_change(&mut self) {
        self.see_if_away();
        if !self.is_unfinished || self.people.is_away {
            return;
        }
        if self.look().is_ok()
            && self.may_finish()
            && let Err(e) = self.finish_interrupted()
        {
            self.notices.push(Notice::NotRecovered(e));
        }
    }

    /// The inner error is of the groups.
    fn finish_and_note(&mut self, finished: &mut Finished) -> Result<Result<(), Error>, Error> {
        let Storage {
            changes,
            people,
            state,
            ..
        } = self;
        let store = changes.store();
        let news = &mut finished.news;
        let people = RefCell::new(people);
        // Remembers what was finished, so that the entry before it cannot come
        // back unnoticed. If anything is wrong with the entry, reading it will
        // tell.
        let mut look = |state: &mut State<L>, dir_id: &[u8; 16], disk_name: &str, is_flushed| {
            let bytes = match store.read_entry(dir_id, disk_name) {
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
                bytes => bytes?,
            };
            let mut people = people.borrow_mut();
            let mut desk = Desk {
                store,
                state,
                now_ms: now_ms(),
                tell: &mut |one| news.push(one),
            };
            see_finished(&mut people, &mut desk, dir_id, disk_name, &bytes);
            let opened = open_entry(&**people, dir_id, disk_name, &bytes);
            let Ok((entry, name, meta)) = opened else {
                return Ok(None);
            };
            // What is remembered and gone would look like a deleted entry.
            if is_flushed {
                let _ = state.observe(&entry, &meta);
            }
            let (root, signer) = (entry.header.root, entry.header.signer);
            Ok::<_, Error>(Some(Opens { name, root, signer }))
        };
        // It can be the change of somebody else who used this device before.
        let counts = |header: &[u8]| {
            let entry = EntryFile::decode(header);
            entry.is_ok_and(|entry| {
                let h = &entry.header;
                people.borrow().counts(&h.signer, &h.hash())
            })
        };
        // Each is saved before its journal is gone.
        changes.recover(counts, |file_id, outcome| {
            let mut found = None;
            if let Outcome::Applied { dir_id, name } = &outcome {
                found = look(state, dir_id, name, true)?;
                state.save()?;
            }
            finished.changes.push((file_id, outcome, found));
            Ok::<_, Error>(())
        })?;
        Ok(changes.recover_groups(counts, |entries| {
            finished.named += entries.iter().filter(|entry| entry.is_new).count();
            for entry in entries {
                let found = look(state, &entry.dir_id, &entry.name, entry.is_flushed)?;
                finished.grouped.extend(found.map(|entry| entry.root));
            }
            state.save()?;
            Ok(())
        }))
    }

    fn tell(&mut self, finished: Finished) {
        let news = notices(finished.news, Some(self.people.book()));
        self.notices.extend(news);
        for (file_id, outcome, found) in finished.changes {
            let mut open_to = Vec::new();
            let (mut path, mut by) = (None, None);
            if let (Outcome::Applied { dir_id, .. }, Some(entry)) = (&outcome, found) {
                path = self
                    .path_to(dir_id)
                    .map(|dir| format!("{dir}{}", entry.name));
                open_to = self.former_holders(&entry.root);
                if entry.signer != self.people.me() {
                    by = name_in(self.people.book(), &entry.signer);
                }
            }
            self.notices.push(Notice::Recovered {
                file_id,
                outcome,
                by,
                path,
                open_to,
            });
        }
        let is_open = |root: &&Id| self.is_open_to_former(root);
        let open = finished.grouped.iter().filter(is_open).count();
        let told = [
            (finished.named, Notice::Finished(finished.named)),
            (open, Notice::UnderOlderRoot(open)),
        ];
        let told = told.into_iter().filter(|(count, _)| *count > 0);
        self.notices.extend(told.map(|(_, notice)| notice));
    }

    fn tell_accepted(&mut self) {
        let accepted = self.with_people(|_, desk| people::hear_of_accepted(desk));
        for Accepted { by, at } in accepted {
            let book = self.people.book();
            let owner = || name_in(book, &people::owner_in(book.view()?)?);
            let by = by.or_else(owner);
            let entry = self.find(&Dir::of(vec![at.dir_id]), &at.name);
            let name = entry.ok().flatten().map(|(_, name, ..)| name);
            let path = name.and_then(|name| Some(self.path_to(&at.dir_id)? + &name));
            self.notices.push(Notice::Accepted { by, path });
        }
    }

    /// The names from the root to this directory, each with a `/` after it. `None`
    /// if this device does not know the way, or an entry on it does not open.
    pub(crate) fn path_to(&self, dir_id: &[u8; 16]) -> Option<String> {
        self.path_by(dir_id, open_entry)
    }

    /// The same, also by directories of somebody who may not write any more.
    pub(crate) fn path_with_former(&self, dir_id: &[u8; 16]) -> Option<String> {
        self.path_by(dir_id, open_entry_of_former_member)
    }

    fn path_by(&self, dir_id: &[u8; 16], open: OpenEntry) -> Option<String> {
        let ids = self.ancestors(&Dir::of(vec![*dir_id]));
        if ids.last() != Some(self.id()) {
            return None;
        }
        let mut path = String::new();
        for pair in ids.windows(2) {
            let (inner, dir) = (pair[0], pair[1]);
            let store = self.changes.store();
            let names = store.entries(&dir).ok()?.items;
            let name = names.iter().find_map(|disk_name| {
                let bytes = store.read_entry(&dir, disk_name).ok()?;
                let (_, name, meta) = open(&self.people, &dir, disk_name, &bytes).ok()?;
                let is_it = matches!(meta, EntryMeta::Directory { dir_id, .. } if dir_id == inner);
                is_it.then_some(name)
            });
            path = format!("{}/{path}", name?);
        }
        Some(path)
    }
}

/// [`open_entry`] or one like it.
type OpenEntry =
    fn(&dyn Access, &[u8; 16], &str, &[u8]) -> Result<(EntryFile, String, EntryMeta), FormatError>;

/// How this person is shown. `None` if no change that is here has their keys.
pub(crate) fn name_in(book: &Book, who: &Id) -> Option<Fingerprint> {
    book.keys_of(who).map(PublicKeys::fingerprint)
}

/// What is to be shown of the news. What a change says that has arrived is taken
/// from `book`.
fn notices(news: Vec<News>, book: Option<&Book>) -> Vec<Notice> {
    let mut notices = Vec::new();
    for one in news {
        let News::Arrived(changes) = one else {
            notices.push(Notice::Access(one));
            continue;
        };
        let Some(book) = book else {
            continue;
        };
        for change in changes.iter().filter_map(|one| book.changes().get(one)) {
            let people = change.people.iter();
            let people: Vec<_> = people
                .filter_map(|about| Some((name_in(book, &about.who)?, about.role)))
                .collect();
            if let Some(by) = name_in(book, &change.signer).filter(|_| !people.is_empty()) {
                notices.push(Notice::Members { by, people });
            }
        }
    }
    notices
}

/// Only to be shown: nothing depends on the clock of the device.
pub(crate) fn now_ms() -> i64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |since| {
        i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
    })
}

#[cfg(test)]
mod tests {
    use clatra_core::{
        identity::{Argon2Cost, Argon2Params},
        people::{NewWay, Request},
    };
    use clatra_storage::{
        layout::{AccessFile, AccessKind, ConfigName},
        testing::{Fault, TestDisk},
    };

    use super::*;
    use crate::{
        BookNews, By, Item,
        members::entry,
        state,
        testing::{
            Person, Test, World, agreeing, first_opening, members_told, open_on, owners_key,
        },
    };

    const COST: Argon2Cost = Argon2Cost {
        m_kib: Argon2Params::MIN_M_KIB,
        t: Argon2Params::MIN_T,
        p: 4,
    };

    fn password(password: &str, max_memory_kib: u32) -> Key<'_> {
        Key::Password {
            password,
            keyfile: None,
            max_memory_kib,
            max_attempts: USUAL_ATTEMPTS,
        }
    }

    fn found<'a>(world: &'a World, ways: &[NewWay<'_>]) -> Result<Test<'a>, Error> {
        let founding = Founding {
            recovery_key: Some(&owners_key()),
            ways,
            role: Role::Editor,
            padding: false,
            in_spite_of: &BTreeSet::new(),
        };
        Storage::create(&world.disk, &world.local, &founding)
    }

    fn offers(world: &World, key: &Key<'_>) -> Result<Offers, Error> {
        Storage::<_, &TestDisk>::offers(&world.disk, key, Some(&world.id()), None)
    }

    fn save(s: &mut Test<'_>, dir: &Dir, name: &str, content: &[u8]) -> Result<Item, Error> {
        let mut edit = match s.get(dir, name) {
            Ok(item) => s.edit_file(dir, &item)?,
            Err(_) => s.create_file(dir, name)?,
        };
        s.write(&mut edit, 0, content)?;
        s.commit(&mut edit, 5, u64::MAX)
    }

    fn load(s: &mut Test<'_>, dir: &Dir, name: &str) -> Vec<u8> {
        let item = s.get(dir, name).unwrap();
        let content = s.open_file(&item).unwrap();
        s.read(&content, 0, 1 << 20).unwrap()
    }

    #[test]
    fn password_opens_a_storage() {
        let world = World::new();
        let way = NewWay::Password {
            text: "secret",
            key_file: None,
            cost: COST,
        };
        let s = found(&world, &[way]).unwrap();
        let id = *s.id();
        drop(s);
        let open = |text, max_memory_kib| {
            let key = password(text, max_memory_kib);
            Storage::open(&world.disk, &world.local, &id, &key, None, &mut Vec::new()).map(drop)
        };
        open("secret", COST.m_kib).unwrap();
        assert!(matches!(open("other", u32::MAX), Err(Error::WrongKey)));
        let refused = open("secret", COST.m_kib - 1);
        assert!(matches!(
            refused,
            Err(Error::TooMuchMemory { needed_kib: 65_536 })
        ));
    }

    #[test]
    fn nothing_is_made_up_when_something_is_missing() {
        let world = World::new();
        let stranger = Identity::generate();
        let stranger = Key::Identity(&stranger);
        assert!(matches!(
            offers(&world, &stranger).err(),
            Some(Error::NoStorage)
        ));
        assert!(matches!(traces(&world.disk).err(), Some(Error::NoStorage)));
        let s = world.create();
        assert!(matches!(
            world.try_open().err(),
            Some(Error::State(state::Error::InUse))
        ));
        drop(s);
        let again = found(&world, &[]);
        assert!(matches!(again.err(), Some(Error::StorageExists)));
        let place = can_be_made(&world.disk, &&world.local, &BTreeSet::new());
        assert!(matches!(place, Err(Error::StorageExists)));
        let offered = offers(&world, &stranger).unwrap();
        assert!(offered.open.is_empty() && !offered.can_be_more);
        let closed = &offered.closed[..];
        assert!(matches!(closed, [(id, Error::WrongKey)] if *id == world.id()));
        let other = world.try_open_with(&stranger);
        assert!(matches!(other.err(), Some(Error::WrongKey)));
        let empty = TestDisk::new();
        let unknown = open_on(&world, &empty, &stranger);
        assert!(matches!(
            unknown.err(),
            Some(Error::State(state::Error::Missing))
        ));
    }

    /// Whatever else is there would not help, unless this device can put it back.
    #[test]
    fn storage_of_an_earlier_version_is_said_to_be_one() {
        let world = World::new();
        let store = Store::new(&world.disk);
        let old = ConfigName::new(0, &[7; 32]);
        store.put_config(&old, b"whatever it says").unwrap();
        let key = Identity::generate();
        let key = Key::Identity(&key);
        let is_old = |error: Option<Error>| matches!(error, Some(Error::OldStorage));
        assert!(traces(&world.disk).unwrap().is_only_old());
        assert!(is_old(offers(&world, &key).err()));
        assert!(is_old(world.try_open_with(&key).err()));
        let place = can_be_made(&world.disk, &&world.local, &BTreeSet::new());
        assert!(is_old(place.err()));

        // Beside one that can be opened it is a stray file.
        let world = World::new();
        drop(world.create());
        Store::new(&world.disk).put_config(&old, b"left").unwrap();
        world.open();
        let found = traces(&world.disk).unwrap();
        assert_eq!(found.storages, [world.id()].into());
        assert!(found.has_old && !found.is_only_old());
        let new = offers(&world, &Key::Identity(&world.identity())).unwrap();
        assert_eq!(new.open.len(), 1);
        // One is on its way as long as there is any part of it.
        let (changes, ways): (Vec<_>, Vec<_>) = world
            .access_files()
            .into_iter()
            .filter(|(path, _)| *path != old.path())
            .partition(|(path, _)| path.ends_with(".clc"));
        assert!(!changes.is_empty() && !ways.is_empty());
        for part in [&ways, &changes] {
            for (path, _) in part {
                world.disk.remove_file(path).unwrap();
            }
            assert!(!traces(&world.disk).unwrap().is_only_old());
            for (path, bytes) in part {
                world.disk.create(path, bytes).unwrap();
            }
        }
        for (path, _) in &changes {
            world.disk.remove_file(path).unwrap();
        }
        let error = world.try_open_with(&key).err();
        assert!(error.is_some() && !is_old(error));
    }

    /// Whoever can write to the folder can empty `config/` and leave such a file.
    #[test]
    fn file_of_an_earlier_version_stops_no_device_with_copies() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        drop(bob.join(&world, &mut a));
        save(&mut a, &root, "file", b"content").unwrap();
        drop(a);
        let config = world.access_files();
        for path in config.keys() {
            world.disk.remove_file(path).unwrap();
        }
        let old = ConfigName::new(0, &[7; 32]);
        Store::new(&world.disk).put_config(&old, b"left").unwrap();
        assert!(traces(&world.disk).unwrap().is_only_old());
        let is_old = |error: Option<Error>| matches!(error, Some(Error::OldStorage));
        // Not for one that never had the storage.
        let new = Key::Identity(&bob.identity);
        assert!(is_old(offers(&world, &new).err()));

        // Whoever only looks puts nothing back.
        let (id, key) = (world.id(), world.identity());
        let key = Key::Identity(&key);
        let local = &world.local;
        let look = Storage::open_to_look(&world.disk, local, &id, &key, None, &mut Vec::new());
        assert_eq!(load(&mut look.unwrap(), &root, "file"), b"content");
        assert!(is_old(offers(&world, &new).err()));
        let place = can_be_made(&world.disk, &local, &BTreeSet::new());
        assert!(matches!(place.err(), Some(Error::StorageExists)));

        assert_eq!(load(&mut world.open(), &root, "file"), b"content");
        let there = world.access_files();
        assert!(
            config
                .iter()
                .all(|(path, bytes)| there.get(path) == Some(bytes))
        );
        assert_eq!(offers(&world, &new).unwrap().open.len(), 1);
    }

    /// One that this device has begun to make is told apart, whatever lies beside it.
    #[test]
    fn unfinished_storage_is_found_beside_a_file_of_an_earlier_version() {
        let world = World::new();
        drop(world.create());
        for (path, _) in world.disk.files() {
            if !path.ends_with(".clw") {
                world.disk.remove_file(&path).unwrap();
            }
        }
        let place = || can_be_made(&world.disk, &&world.local, &BTreeSet::new()).err();
        let is_begun = |e| matches!(e, Some(Error::Unfinished(id)) if id == world.id());
        assert!(is_begun(place()));
        let old = ConfigName::new(0, &[7; 32]);
        Store::new(&world.disk).put_config(&old, b"left").unwrap();
        assert!(is_begun(place()));
    }

    /// Whoever can write to the folder can put more storages there.
    #[test]
    fn owners_tell_the_storages_in_a_folder_apart() {
        let (world, other) = (World::new(), World::new());
        assert!(matches!(owners(&world.disk).err(), Some(Error::NoStorage)));
        let mut a = world.create();
        // Other changes of the Owner are there too.
        let renewed = a.agree(By::Owner(owners_key().secret()), &crate::Plan::default());
        assert!(renewed.unwrap().trouble.is_none());
        drop(other.create());
        let of = |world: &World| {
            let owners = owners(&world.disk).unwrap();
            assert_eq!(owners.len(), 1);
            owners[&world.id()]
        };
        let (mine, theirs) = (of(&world), of(&other));
        assert_ne!(mine, theirs);
        let listed = a.members();
        let owner = listed.iter().find(|one| one.role == Role::Owner);
        assert_eq!(owner.unwrap().fingerprint, mine);

        world.bring(&other.access_files());
        let both = [(world.id(), mine), (other.id(), theirs)].into();
        assert_eq!(owners(&world.disk).unwrap(), both);
        // One that is damaged says nothing.
        for (path, bytes) in other.access_files() {
            world.disk.remove_file(&path).unwrap();
            let half = &bytes[..bytes.len() / 2];
            world.disk.create(&path, half).unwrap();
        }
        assert_eq!(owners(&world.disk).unwrap(), [(world.id(), mine)].into());
    }

    #[test]
    fn new_root_is_followed_and_old_files_stay_readable() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut c = carol.join(&world, &mut a);
        let mut b = bob.join(&world, &mut a);
        assert!(b.take_notices().is_empty(), "all of it is new here");
        save(&mut a, &root, "a", b"text").unwrap();
        let old = a.root_in_use();
        c.refresh().unwrap();
        c.take_notices();

        a.revoke(&[bob.id()]).unwrap();
        assert!(a.take_notices().is_empty(), "it was made here");
        c.refresh().unwrap();
        let is_told = |notices: &[Notice]| {
            matches!(notices, [Notice::Members { by, people }]
                if *by == world.fingerprint()
                    && people[..] == [(bob.fingerprint(), Role::Nobody)])
        };
        let notices = c.take_notices();
        assert!(is_told(&notices), "{notices:?}");
        assert_eq!(c.root_in_use(), a.root_in_use());
        assert_ne!(c.root_in_use(), old);
        for s in [&mut a, &mut c] {
            assert_eq!(load(s, &root, "a"), b"text");
        }
        // After a restart too, and nothing is told twice.
        drop(c);
        let mut c = open_on(&world, &carol.local, &Key::Identity(&carol.identity)).unwrap();
        assert!(c.take_notices().is_empty());
        assert_eq!(load(&mut c, &root, "a"), b"text");

        // Whoever does not get in any more is told what has happened.
        b.take_notices();
        drop(b);
        let mut told = Vec::new();
        let (id, key) = (world.id(), Key::Identity(&bob.identity));
        let opened = Storage::open(&world.disk, &bob.local, &id, &key, None, &mut told);
        assert!(matches!(opened.err(), Some(Error::Revoked)));
        assert!(is_told(&told), "{told:?}");
    }

    #[test]
    fn change_that_is_not_whole_changes_nothing() {
        let world = World::new();
        let mut a = world.create();
        let local = TestDisk::new();
        let mut other = world.second(&local);
        let before = world.access_files();
        Person::new().add_as(Role::Viewer, &mut a).unwrap();
        let new = world.hold_back(&before);
        let mut parts = new.clone();
        for bytes in parts.values_mut() {
            bytes.truncate(bytes.len() / 2);
        }
        world.bring(&parts);
        other.refresh().unwrap();
        assert!(other.take_notices().is_empty());
        assert_eq!(other.members().len(), 2);
        for path in new.keys() {
            world.disk.remove_file(path).unwrap();
        }
        world.bring(&new);
        other.refresh().unwrap();
        let notices = other.take_notices();
        assert!(
            matches!(notices[..], [Notice::Members { .. }]),
            "{notices:?}"
        );
        assert_eq!(other.members().len(), 3);
    }

    #[test]
    fn what_is_missing_is_put_back() {
        let world = World::new();
        let mut a = world.create();
        Person::new().add(&mut a).unwrap();
        drop(a);
        let all = world.access_files();
        world.hold_back(&BTreeMap::new());
        assert!(world.access_files().is_empty());
        // Not by somebody who only looks.
        let (id, key) = (world.id(), world.identity());
        let key = Key::Identity(&key);
        let look =
            Storage::open_to_look(&world.disk, &world.local, &id, &key, None, &mut Vec::new());
        drop(look.unwrap());
        assert!(world.access_files().is_empty());
        let notices = world.open().take_notices();
        assert_eq!(world.access_files(), all);
        assert!(
            matches!(notices[..], [Notice::Access(News::Book(BookNews::PutBack(count)))]
                if count == all.len()),
            "{notices:?}"
        );
    }

    /// Their change would replace a good version by one that nobody accepts.
    #[test]
    fn whoever_was_removed_meanwhile_finishes_nothing() {
        let world = World::new();
        let bob = Person::new();
        let mut a = world.create();
        let root = a.root();
        save(&mut a, &root, "a", b"old").unwrap();
        let mut b = bob.join(&world, &mut a);
        world.disk.fail_after(0, Fault::ReadOnly);
        let result = save(&mut b, &root, "a", b"new");
        assert!(matches!(
            result,
            Err(Error::Storage(clatra_storage::Error::Pending(_)))
        ));
        world.disk.resume();
        drop(b);
        a.revoke(&[bob.id()]).unwrap();
        let before = world.disk.files();
        let key = Key::Identity(&bob.identity);
        let opened = open_on(&world, &bob.local, &key);
        assert!(matches!(opened.err(), Some(Error::Revoked)));
        assert!(world.disk.files() == before);
        assert_eq!(load(&mut a, &root, "a"), b"old");
    }

    #[test]
    fn change_of_somebody_who_was_removed_is_not_finished_for_another() {
        let world = World::new();
        let (bob, carol) = (Person::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        save(&mut a, &root, "a", b"old").unwrap();
        drop(carol.join(&world, &mut a));
        let mut b = bob.join(&world, &mut a);
        world.disk.fail_after(0, Fault::ReadOnly);
        let result = save(&mut b, &root, "a", b"new");
        assert!(matches!(
            result,
            Err(Error::Storage(clatra_storage::Error::Pending(_)))
        ));
        world.disk.resume();
        drop(b);
        a.revoke(&[bob.id()]).unwrap();
        // She uses the device now.
        let mut c = open_on(&world, &bob.local, &Key::Identity(&carol.identity)).unwrap();
        let lost = |notice: &Notice| match notice {
            Notice::Recovered { outcome, .. } => matches!(outcome, Outcome::Lost { .. }),
            _ => false,
        };
        assert!(c.take_notices().iter().any(lost));
        assert_eq!(c.kept().unwrap().len(), 1);
        assert_eq!(load(&mut a, &root, "a"), b"old");
        assert_eq!(load(&mut c, &root, "a"), b"old");
    }

    /// Bob has made a new root and written under it, at the moment when the Owner has
    /// ended his office. What was interrupted is then all that keeps his change.
    #[test]
    fn finished_entry_that_alone_keeps_its_root_is_remembered() {
        for is_group in [false, true] {
            let (world, mut bob) = (World::with_push(), Person::new());
            bob.local = world.disk.beside();
            let mut a = world.create();
            let owner = owners_key();
            let by_owner = By::Owner(owner.secret());
            let root = a.root();
            let mut b = bob.join(&world, &mut a);
            a.set_role(by_owner, &[bob.id()], Role::Admin).unwrap();
            b.refresh().unwrap();
            save(&mut b, &root, "f", b"first").unwrap();
            let old = b.get(&root, "f").unwrap();
            let before: BTreeMap<_, _> = world.disk.files().into_iter().collect();
            b.revoke(&[]).unwrap();
            let his = b.root_in_use();
            if is_group {
                let group = group_of(&mut b, &["g".into(), "h".into()]);
                world.disk.fail_after(steps_of_a_group(), Fault::PowerLoss);
                assert_eq!(b.store_group(group).len(), 2);
            } else {
                world.disk.fail_after(0, Fault::ReadOnly);
                let result = save(&mut b, &root, "f", b"SECOND");
                assert!(matches!(
                    result,
                    Err(Error::Storage(clatra_storage::Error::Pending(_)))
                ));
            }
            drop(b);
            for disk in [&world.disk, &bob.local] {
                disk.restart(0);
                disk.settle();
            }
            // Of all that the Owner sees nothing.
            let mut new = world.disk.files();
            new.retain(|(path, _)| !before.contains_key(path));
            for (path, _) in &new {
                world.disk.remove_file(path).unwrap();
            }
            a.set_role(by_owner, &[bob.id()], Role::Editor).unwrap();
            for (path, bytes) in &new {
                world.disk.create(path, bytes).unwrap();
            }

            let mut b = open_on(&world, &bob.local, &Key::Identity(&bob.identity)).unwrap();
            assert!(b.people.root(&his).is_some(), "{is_group}");
            let store = b.changes.store();
            let mut count = 0;
            for disk_name in &store.entries(root.id()).unwrap().items {
                let bytes = store.read_entry(root.id(), disk_name).unwrap();
                let h = EntryFile::decode(&bytes).unwrap().header;
                if h.root == his {
                    let known = b.state.memory().known_file(&h.file_id);
                    assert_eq!(known.map(|known| known.version), Some(h.version));
                    count += 1;
                }
            }
            assert_eq!(count, if is_group { 2 } else { 1 });
            if is_group {
                continue;
            }
            // Somebody puts the old header back, before anything was listed.
            let store = b.changes.store();
            let bytes = old.entry.encode();
            store.put_entry(root.id(), old.disk_name(), &bytes).unwrap();
            let problems = b.list(&root).unwrap().problems;
            assert!(matches!(problems[..], [_]), "{problems:?}");
            assert!(
                matches!(problems[0].why, crate::Why::Alarm(_)),
                "{problems:?}"
            );
        }
    }

    /// If this device put its copies back into `config/`, nothing would say any more that
    /// the rest is not here. A sync client can make the folder before it brings the files.
    #[test]
    fn what_was_interrupted_waits_while_nothing_is_in_config() {
        for (is_group, has_folder) in [(false, false), (false, true), (true, false)] {
            let world = World::with_push();
            let mut a = world.create();
            let root = a.root();
            save(&mut a, &root, "a", b"the good old one").unwrap();
            if is_group {
                let group = group_of(&mut a, &["f".into(), "g".into()]);
                world.disk.fail_after(steps_of_a_group(), Fault::PowerLoss);
                assert_eq!(a.store_group(group).len(), 2);
            } else {
                world.disk.fail_after(0, Fault::ReadOnly);
                let result = save(&mut a, &root, "a", b"THE");
                assert!(matches!(
                    result,
                    Err(Error::Storage(clatra_storage::Error::Pending(_)))
                ));
            }
            world.disk.restart(0);
            world.disk.settle();
            assert!(a.changes.is_unfinished().unwrap());
            drop(a);

            // Everything is on its way again. So far the folder of the root is here.
            let all = world.disk.files();
            for (path, _) in &all {
                world.disk.remove_file(path).unwrap();
            }
            if !has_folder {
                world.disk.remove_dir("config").unwrap();
            }
            // However often somebody looks.
            for _ in 0..3 {
                let mut a = world.open();
                assert!(world.disk.files().is_empty());
                let told = a.take_notices();
                let waits = |one: &Notice| matches!(one, Notice::NotRecovered(Error::WasAway));
                assert_eq!(told.iter().filter(|one| waits(one)).count(), 1, "{told:?}");
                // It would be the same to write something else now.
                for _ in 0..2 {
                    let result = save(&mut a, &root, "new", b"new");
                    assert!(matches!(result, Err(Error::WasAway)), "{result:?}");
                }
                let (plan, told) = (crate::Plan::default(), crate::ToTell::default());
                let refused = a.change(By::Me, &plan, &told);
                let is_waiting = matches!(refused, Err(crate::NotMade::Failed(Error::WasAway)));
                assert!(is_waiting, "{refused:?}");
                // That says it already.
                assert!(!a.take_notices().iter().any(waits));
                assert!(a.kept().unwrap().is_empty() && a.changes.is_unfinished().unwrap());
            }

            // A program that goes on running sees that all has arrived.
            let mut running = world.open();
            let _ = world.disk.create_dir("config");
            for (path, bytes) in &all {
                world.disk.create(path, bytes).unwrap();
            }
            if !is_group {
                save(&mut running, &root, "more", b"more").unwrap();
                assert_eq!(load(&mut running, &root, "a"), b"THE good old one");
            }
            drop(running);
            let mut a = world.open();
            assert!(a.kept().unwrap().is_empty());
            let is_finished = |one: &Notice| match one {
                Notice::Recovered { outcome, .. } => matches!(outcome, Outcome::Applied { .. }),
                Notice::Finished(count) => *count > 0,
                _ => false,
            };
            let told = a.take_notices();
            assert_eq!(told.iter().any(is_finished), is_group, "{told:?}");
            let old: &[u8] = if is_group {
                b"the good old one"
            } else {
                b"THE good old one"
            };
            assert_eq!(load(&mut a, &root, "a"), old);
            save(&mut a, &root, "new", b"new").unwrap();
        }
    }

    /// A change that this device puts into `config/` would look as if the storage had
    /// arrived, and what was interrupted would be finished on what is not there yet.
    #[test]
    fn who_has_access_is_not_changed_while_nothing_is_in_config() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let local = TestDisk::new();
        let mut a = world.create();
        for person in [&bob, &carol] {
            person.add(&mut a).unwrap();
        }
        let mut other = world.second(&local);
        let root = a.root();
        save(&mut a, &root, "a", b"the good old one").unwrap();
        world.disk.fail_after(0, Fault::ReadOnly);
        assert!(save(&mut a, &root, "a", b"THE").is_err());
        world.disk.resume();
        // Two are removed at the same time, so a new root is due, and this device has a
        // change besides that it could not store.
        let before = world.access_files();
        other.revoke(&[bob.id()]).unwrap();
        let removal = world.hold_back(&before);
        world.disk.fail_after(0, Fault::ReadOnly);
        let gone = entry(PublicKeys::of(&carol.identity).into(), Role::Nobody);
        let removes = crate::Plan {
            people: vec![gone],
            ..Default::default()
        };
        assert!(a.agree(By::Me, &removes).unwrap().trouble.is_some());
        world.disk.resume();
        drop(a);
        world.bring(&removal);
        let (id, key) = (world.id(), world.identity());
        let look = || {
            let (key, told) = (Key::Identity(&key), &mut Vec::new());
            Storage::open_to_look(&world.disk, &world.local, &id, &key, None, told).unwrap()
        };
        drop(look());
        let all = world.access_files();
        for path in all.keys() {
            world.disk.remove_file(path).unwrap();
        }

        let dave = Person::new();
        let ways = NewWay::KeyFile(&[5; 32]);
        let ways = clatra_core::people::replace_ways(&dave.identity, &id, &[], |_| false, &[ways]);
        let ways = ways.unwrap().bytes;
        let request = Request::make(&dave.identity, &id, 1, None, Some(&ways));
        let request = request.unwrap().1;
        let (owner, told) = (owners_key(), crate::ToTell::default());
        type Act<'a> = &'a dyn Fn(&mut Test<'_>) -> Result<crate::Stored, crate::NotMade>;
        let acts: [Act<'_>; 3] = [
            &|a| a.change(By::Me, &crate::Plan::default(), &told),
            &|a| a.add(&request, Role::Editor, None, &told),
            &|a| {
                let add =
                    |owner: &mut crate::Owner<_, _>| owner.add(&request, Role::Editor, None, &told);
                a.as_owner(owner.secret(), add).unwrap()
            },
        ];
        // Also for somebody who has only looked so far.
        for (act, only_looks) in acts.iter().flat_map(|act| [(act, false), (act, true)]) {
            let mut a = if only_looks { look() } else { world.open() };
            let refused = act(&mut a);
            let is_waiting = matches!(refused, Err(crate::NotMade::Failed(Error::WasAway)));
            assert!(is_waiting, "{refused:?}");
            assert!(world.access_files().is_empty());
        }
        // Nor is there a new root at the end.
        look().as_owner(owner.secret(), |_| ()).unwrap();
        assert!(world.access_files().is_empty());
        // A new password looks like nothing of the kind, and brings nothing else along.
        let mut a = look();
        let new = crate::NewWays::OfTheOwner {
            now: owner.secret(),
            new: &clatra_core::people::RecoveryKey::fixed([6; 32]),
        };
        let stored = a.set_ways(new).unwrap();
        assert!(stored.trouble.is_none(), "{stored:?}");
        let files = world.access_files();
        assert!(files.len() == 2 && files.keys().all(|path| path.ends_with(".clw")));
        assert!(save(&mut a, &root, "b", b"").is_err());
        assert!(a.changes.is_unfinished().unwrap() && world.access_files() == files);

        // Everything goes on once the storage is here.
        world.bring(&all);
        save(&mut a, &root, "b", b"").unwrap();
        assert_eq!(load(&mut a, &root, "a"), b"THE good old one");
        let is_new_root = |one: &Notice| matches!(one, Notice::Access(News::NewRoot(_)));
        assert!(a.take_notices().iter().any(is_new_root));
        act_is_made(acts[1](&mut a), &request);
    }

    fn act_is_made(result: Result<crate::Stored, crate::NotMade>, request: &Request) {
        let stored = result.unwrap();
        assert!(stored.trouble.is_none(), "{stored:?} {request:?}");
    }

    /// The blocks are overwritten in their place, so after an interruption the journal can
    /// have the only whole version.
    #[test]
    fn half_overwritten_file_is_whole_again_when_all_has_arrived() {
        let old: Vec<u8> = (0..200_000u32).map(|n| (n % 251) as u8).collect();
        let new: Vec<u8> = (0..200_000u32).map(|n| (n % 241) as u8).collect();
        let mut count = 0;
        for step in 0.. {
            let world = World::new();
            let mut a = world.create();
            let root = a.root();
            save(&mut a, &root, "a", &old).unwrap();
            world.disk.fail_after(step, Fault::ReadOnly);
            let result = save(&mut a, &root, "a", &new);
            world.disk.resume();
            drop(a);
            if result.is_ok() {
                break;
            }
            let all = world.disk.files();
            for (path, _) in &all {
                world.disk.remove_file(path).unwrap();
            }
            drop(world.open());
            drop(world.open());
            for (path, bytes) in &all {
                world.disk.create(path, bytes).unwrap();
            }
            assert_eq!(load(&mut world.open(), &root, "a"), new, "{step}");
            count += 1;
        }
        assert!(count > 5, "{count}");
    }

    /// The folder was taken away, and nothing arrives any more: a person says so.
    #[test]
    fn repair_puts_config_back_while_something_waits_for_it() {
        let world = World::new();
        let mut a = world.create();
        let root = a.root();
        save(&mut a, &root, "a", b"the good old one").unwrap();
        world.disk.fail_after(0, Fault::ReadOnly);
        assert!(save(&mut a, &root, "a", b"THE").is_err());
        world.disk.resume();
        drop(a);
        let config = world.access_files();
        for path in config.keys() {
            world.disk.remove_file(path).unwrap();
        }
        let (id, key) = (world.id(), world.identity());
        let key = Key::Identity(&key);
        let look =
            Storage::open_to_look(&world.disk, &world.local, &id, &key, None, &mut Vec::new());
        let mut look = look.unwrap();
        let report = look.check(false).unwrap();
        let mut safe = report
            .findings
            .iter()
            .filter(|f| f.fix() == crate::Fix::Safe);
        let gone = safe.next().unwrap();
        assert!(safe.next().is_none());
        world.disk.fail_after(0, Fault::ReadOnly);
        let result = look.repair(gone);
        assert!(matches!(result, Err(Error::WasAway)), "{result:?}");
        world.disk.resume();
        look.repair(gone).unwrap();
        assert_eq!(world.access_files(), config);
        // To look finishes nothing.
        assert!(look.changes.is_unfinished().unwrap());
        drop(look);
        assert_eq!(load(&mut world.open(), &root, "a"), b"THE good old one");
    }

    /// Without anything interrupted nothing waits.
    #[test]
    fn storage_without_config_is_written_to_again() {
        let world = World::new();
        let root = world.create().root();
        for path in world.access_files().into_keys() {
            world.disk.remove_file(&path).unwrap();
        }
        world.disk.remove_dir("config").unwrap();
        let mut a = world.open();
        let waits = |one: &Notice| matches!(one, Notice::NotRecovered(_));
        assert!(!a.take_notices().iter().any(waits));
        save(&mut a, &root, "a", b"content").unwrap();
        // What is interrupted from now on waits for nothing.
        world.disk.fail_after(0, Fault::ReadOnly);
        assert!(save(&mut a, &root, "a", b"CONTENT").is_err());
        world.disk.resume();
        assert!(a.changes.is_unfinished().unwrap());
        save(&mut a, &root, "b", b"more").unwrap();
        assert_eq!(load(&mut a, &root, "a"), b"CONTENT");
    }

    /// If this device cannot see whether anything was interrupted, there can be something.
    #[test]
    fn nothing_is_put_back_while_the_journal_cannot_be_read() {
        let world = World::new();
        let mut a = world.create();
        let journal = format!("{}/journal", data_encoding::HEXLOWER.encode(&world.id()));
        for path in world.access_files().into_keys() {
            world.disk.remove_file(&path).unwrap();
        }
        world.local.set_readable(&journal, false);
        a.refresh().unwrap();
        assert!(world.access_files().is_empty());
        world.local.set_readable(&journal, true);
        a.refresh().unwrap();
        assert!(!world.access_files().is_empty());
    }

    /// Who may only read has nothing to wait for, whatever was interrupted before.
    #[test]
    fn viewer_does_not_wait_for_config() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        save(&mut b, &root, "a", b"content").unwrap();
        world.disk.fail_after(0, Fault::ReadOnly);
        assert!(save(&mut b, &root, "a", b"CONTENT").is_err());
        world.disk.resume();
        assert!(b.changes.is_unfinished().unwrap());
        a.set_role(By::Me, &[bob.id()], Role::Viewer).unwrap();
        b.refresh().unwrap();
        for path in world.access_files().into_keys() {
            world.disk.remove_file(&path).unwrap();
        }
        let result = save(&mut b, &root, "b", b"more");
        let may_only_read = Wait::NotAWriter(Role::Viewer);
        assert!(
            matches!(&result, Err(Error::Waits(waiting)) if waiting.why == may_only_read),
            "{result:?}"
        );
    }

    /// Only whoever has made it matters, not who uses the device now.
    #[test]
    fn what_an_editor_had_begun_is_finished_also_if_a_viewer_opens_the_storage() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        save(&mut a, &root, "a", b"old").unwrap();
        drop(carol.join_as(Role::Viewer, &world, &mut a));
        drop(bob.join(&world, &mut a));
        for who in [&carol, &bob] {
            let open = |who: &Person| {
                let key = Key::Identity(&who.identity);
                open_on(&world, &bob.local, &key).unwrap()
            };
            let mut b = open(&bob);
            world.disk.fail_after(0, Fault::ReadOnly);
            save(&mut b, &root, "a", b"new").unwrap_err();
            world.disk.resume();
            drop(b);
            let mut s = open(who);
            let told = s.take_notices();
            let mut finished = told.iter().filter_map(|one| match one {
                Notice::Recovered { outcome, by, .. } => {
                    assert!(matches!(outcome, Outcome::Applied { .. }), "{told:?}");
                    Some(*by)
                }
                _ => None,
            });
            let somebody_else = (who.id() == carol.id()).then(|| bob.fingerprint());
            assert_eq!(finished.next(), Some(somebody_else), "{told:?}");
            assert!(finished.next().is_none());
            assert_eq!(s.prepare_to_write().is_ok(), who.id() == bob.id());
            assert_eq!(load(&mut a, &root, "a"), b"new");
            save(&mut a, &root, "a", b"old").unwrap();
        }
    }

    /// What somebody has signed who may not write any more counts nowhere, so it
    /// must not take the place of what does.
    #[test]
    fn viewer_finishes_nothing_and_keeps_what_was_interrupted() {
        // A program that goes on running has told that a group is not stored.
        for (is_group, is_running) in [(false, false), (false, true), (true, false)] {
            let (world, mut bob) = (World::with_push(), Person::new());
            bob.local = world.disk.beside();
            let mut a = world.create();
            let root = a.root();
            save(&mut a, &root, "a", b"content").unwrap();
            let mut b = bob.join(&world, &mut a);
            if is_group {
                let group = group_of(&mut b, &["f".into(), "g".into()]);
                world.disk.fail_after(steps_of_a_group(), Fault::PowerLoss);
                assert_eq!(b.store_group(group).len(), 2);
            } else {
                world.disk.fail_after(0, Fault::ReadOnly);
                save(&mut b, &root, "a", b"CONTENT").unwrap_err();
            }
            for disk in [&world.disk, &bob.local] {
                disk.restart(0);
                disk.settle();
            }
            assert!(b.changes.is_unfinished().unwrap());
            a.set_role(By::Me, &[bob.id()], Role::Viewer).unwrap();
            let before = world.disk.files();
            if is_running {
                // While nothing is in the folder, nothing is certain.
                b.refresh().unwrap();
                let held = world.hold_back(&BTreeMap::new());
                save(&mut b, &root, "b", b"more").unwrap_err();
                assert!(b.changes.is_unfinished().unwrap());
                world.bring(&held);
            } else {
                drop(b);
                b = open_on(&world, &bob.local, &Key::Identity(&bob.identity)).unwrap();
            }
            for _ in 0..2 {
                let result = save(&mut b, &root, "b", b"more");
                let is_refused = matches!(&result, Err(Error::Waits(waiting))
                        if waiting.why == Wait::NotAWriter(Role::Viewer));
                assert!(is_refused, "{result:?}");
            }
            assert!(world.disk.files() == before);
            assert!(!b.changes.is_unfinished().unwrap());
            // Nobody was told that the entries of a group are stored.
            let kept = b.kept().unwrap();
            assert!(matches!(kept[..], [Outcome::Lost { .. }]) != is_group);
            assert_eq!(kept.len(), usize::from(!is_group));
            let told = b.take_notices();
            let is_told = |one: &Notice| match one {
                Notice::Recovered { outcome, .. } => matches!(outcome, Outcome::Lost { .. }),
                _ => false,
            };
            assert_eq!(told.iter().filter(|one| is_told(one)).count(), kept.len());
            assert!(
                !told
                    .iter()
                    .any(|one| matches!(one, Notice::NotRecovered(_)))
            );
            assert_eq!(load(&mut b, &root, "a"), b"content");
        }
    }

    /// Whoever changes who has access can have been removed since the last look.
    #[test]
    fn nothing_of_somebody_who_was_removed_is_finished_before_a_change() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        save(&mut a, &root, "a", b"content").unwrap();
        let mut b = bob.join(&world, &mut a);
        let change = |s: &mut Test<'_>| {
            let (plan, told) = (crate::Plan::default(), crate::ToTell::default());
            drop(s.take_notices());
            s.change(By::Me, &plan, &told).unwrap_err();
            let told = s.take_notices();
            let is_told = |one: &Notice| matches!(one, Notice::NotRecovered(_));
            told.iter().any(is_told)
        };
        world.disk.fail_after(0, Fault::ReadOnly);
        save(&mut b, &root, "a", b"CONTENT").unwrap_err();
        // That it cannot be finished is told.
        assert!(change(&mut b));
        world.disk.resume();
        a.revoke(&[bob.id()]).unwrap();
        let files = world.disk.files();
        assert!(!change(&mut b));
        assert!(world.disk.files() == files && b.changes.is_unfinished().unwrap());
        assert_eq!(load(&mut a, &root, "a"), b"content");
    }

    /// What is missing can have removed whoever has written it, or have given a key
    /// that somebody else must not get. Once the person goes on without it, or it is
    /// here and says nothing of the kind, the change is finished as if nothing had been.
    #[test]
    fn what_was_interrupted_waits_as_long_as_a_change_is_missing() {
        for (is_group, arrives) in [(false, false), (false, true), (true, false), (true, true)] {
            let (world, mut bob) = (World::with_push(), Person::new());
            bob.local = world.disk.beside();
            let mut a = world.create();
            let root = a.root();
            save(&mut a, &root, "a", b"content").unwrap();
            let mut b = bob.join(&world, &mut a);
            let before = world.access_files();
            a.revoke(&[]).unwrap();
            let first = world.access_files();
            a.revoke(&[]).unwrap();
            let (late, second): (BTreeMap<_, _>, BTreeMap<_, _>) = world
                .hold_back(&before)
                .into_iter()
                .partition(|(path, _)| first.contains_key(path));
            world.disk.settle();
            if is_group {
                let group = group_of(&mut b, &["f".into(), "g".into()]);
                world.disk.fail_after(steps_of_a_group(), Fault::PowerLoss);
                assert_eq!(b.store_group(group).len(), 2);
            } else {
                world.disk.fail_after(0, Fault::ReadOnly);
                save(&mut b, &root, "a", b"CONTENT").unwrap_err();
            }
            drop(b);
            for disk in [&world.disk, &bob.local] {
                disk.restart(0);
                disk.settle();
            }
            let start = || open_on(&world, &bob.local, &Key::Identity(&bob.identity)).unwrap();
            // One change is here and names the other.
            world.bring(&second);
            let files = world.disk.files();
            let mut b = start();
            for _ in 0..2 {
                let result = save(&mut b, &root, "b", b"more");
                let is_missing = matches!(&result, Err(Error::Waits(waiting))
                        if matches!(waiting.why, Wait::Missing(_)));
                assert!(is_missing, "{result:?}");
                let (plan, told) = (crate::Plan::default(), crate::ToTell::default());
                b.change(By::Me, &plan, &told).unwrap_err();
            }
            assert!(world.disk.files() == files);
            assert!(b.changes.is_unfinished().unwrap() && b.kept().unwrap().is_empty());
            match arrives {
                true => world.bring(&late),
                false => {
                    let question = b.open_questions().remove(0);
                    b.answer(&question.id, true).unwrap();
                }
            }
            b.prepare_to_write().unwrap();
            assert!(!b.changes.is_unfinished().unwrap() && b.kept().unwrap().is_empty());
            match is_group {
                true => assert!(b.get(&root, "f").is_ok() && b.get(&root, "g").is_ok()),
                false => assert_eq!(load(&mut b, &root, "a"), b"CONTENT"),
            }
        }
    }

    /// How many steps a group of two files takes up to the point where it gives the
    /// names.
    fn steps_of_a_group() -> usize {
        let (world, mut last) = (World::with_push(), 0);
        let mut s = world.create();
        for step in 0..100 {
            let group = group_of(&mut s, &[format!("f{step}"), format!("g{step}")]);
            world.disk.fail_after(step, Fault::PowerLoss);
            let is_stored = s.store_group(group).is_empty();
            world.disk.resume();
            if is_stored {
                break;
            }
            last = step;
        }
        last - 3
    }

    /// The blocks of each file are in a folder of their own: with one for two it would
    /// take fewer steps to store them.
    fn group_of(s: &mut Test<'_>, names: &[String]) -> crate::Group<()> {
        let blocks = |s: &Test<'_>| -> BTreeSet<_> {
            let found = s.changes.store().block_files().unwrap();
            found.items.into_iter().collect()
        };
        loop {
            let before = blocks(s);
            let (root, mut group) = (s.root(), crate::Group::default());
            for name in names {
                assert!(s.add_file(&mut group, &root, name, b"f", 1, ()).unwrap());
            }
            let new = &blocks(s) - &before;
            let folders: BTreeSet<u8> = new.iter().map(|id| id[0]).collect();
            if folders.len() == names.len() {
                return group;
            }
        }
    }

    /// The names of a group are given, and flushing them fails. If a power loss takes
    /// them away then, they do not look like deleted entries.
    #[test]
    fn name_that_can_still_be_lost_is_not_remembered() {
        let steps_of_a_group = steps_of_a_group();
        let mut lost = 0;
        for (step, seed) in (0..).flat_map(|step| (0..4).map(move |seed| (step, seed))) {
            let world = World::with_push();
            let mut s = world.create();
            let group = group_of(&mut s, &["f".into(), "g".into()]);
            world.disk.fail_after(steps_of_a_group, Fault::PowerLoss);
            assert_eq!(s.store_group(group).len(), 2);
            drop(s);
            world.disk.restart(seed);
            world.disk.settle();
            world.disk.fail_after(step, Fault::Once);
            let is_failed = match world.try_open() {
                Ok(mut s) => {
                    let mut told = s.take_notices().into_iter();
                    told.any(|notice| matches!(notice, Notice::NotRecovered(_)))
                }
                Err(_) => true,
            };
            let is_over = world.disk.resume();
            world.disk.restart(seed);
            let key = world.identity();
            let s = Storage::open_to_look(
                &world.disk,
                &world.local,
                &world.id(),
                &Key::Identity(&key),
                None,
                &mut Vec::new(),
            );
            let mut s = s.unwrap();
            let root = s.root();
            let count = s.list(&root).unwrap().items.len();
            lost += usize::from(is_failed && count < 2);
            let known = s.state.memory().known().count();
            assert_eq!(known, count, "step {step}, seed {seed}");
            if is_over {
                break;
            }
        }
        assert!(lost > 0, "no name was taken away");
    }

    /// Three changes in the journal and a group in its list. Finishing them
    /// fails at some step; then the program starts again. Whatever was finished
    /// is told, and is known: the version before it cannot come back.
    ///
    /// `None` is a read that fails.
    fn told_and_known_whatever_fails(fault: Option<Fault>, is_local: bool) {
        const NAMES: [&str; 3] = ["a", "b", "c"];
        let steps_of_a_group = steps_of_a_group();
        let mut steps = 0;
        for step in 0.. {
            let at = format!("{fault:?}, local {is_local}, step {step}");
            let world = World::with_push();
            let (bob, local) = (Person::new(), TestDisk::new());
            let mut s = world.create();
            let root = s.root();
            drop(bob.join(&world, &mut s));
            let mut other = world.second(&local);
            for name in NAMES {
                save(&mut s, &root, name, b"old").unwrap();
            }
            let group = group_of(&mut s, &["f".into(), "g".into()]);
            world.disk.fail_after(steps_of_a_group, Fault::PowerLoss);
            assert_eq!(s.store_group(group).len(), 2);
            world.disk.restart(step as u64);
            let old = world.disk.files();
            for name in NAMES {
                world.disk.fail_after(0, Fault::ReadOnly);
                let result = save(&mut s, &root, name, b"new");
                let is_pending = matches!(
                    result,
                    Err(Error::Storage(clatra_storage::Error::Pending(_)))
                );
                assert!(is_pending, "{at}: {name} {result:?}");
                world.disk.resume();
                // As if clearing the journal had failed.
                s.is_unfinished = false;
            }
            drop(s);
            other.revoke(&[bob.id()]).unwrap();
            // The power loss has left some of the names.
            let named_before = other.list(&root).unwrap().items.len() - NAMES.len();
            world.disk.settle();
            world.local.settle();

            let mut told = Vec::new();
            let disk = if is_local { &world.local } else { &world.disk };
            match fault {
                Some(fault) => disk.fail_after(step, fault),
                None => disk.fail_read_after(step),
            }
            if let Ok(mut s) = world.try_open() {
                told = s.take_notices();
            }
            let is_over = disk.resume();
            if fault == Some(Fault::PowerLoss) {
                world.disk.restart(step as u64);
                world.local.restart(step as u64 + 1000);
            }
            let mut s = world.open();
            told.extend(s.take_notices());

            let (mut files, mut grouped, mut older) = (Vec::new(), 0, 0);
            for notice in &told {
                match notice {
                    Notice::Recovered {
                        file_id,
                        outcome,
                        open_to,
                        ..
                    } => {
                        assert!(matches!(outcome, Outcome::Applied { .. }), "{at}: {told:?}");
                        assert_eq!(open_to[..], [bob.fingerprint()], "{at}");
                        files.push(*file_id);
                        older += 1;
                    }
                    Notice::Finished(count) => grouped += count,
                    Notice::UnderOlderRoot(count) => older += count,
                    _ => {}
                }
            }
            // Not with `s`, which would remember what it lists.
            drop(s);
            other.refresh().unwrap();
            let items = other.list(&root).unwrap().items;
            // An entry of a group gets one try: if that fails, it is not there,
            // or if it cannot be read, nobody looks whether it was before.
            let now = items.len() - NAMES.len();
            let can_fail = matches!(fault, Some(Fault::Once) | None);
            assert!(now == 2 || can_fail, "{at}");
            let s = world.open();
            for item in &items {
                let file_id = item.entry.header.file_id;
                let is_of_group = ["f", "g"].contains(&item.name.as_str());
                assert!(is_of_group || files.contains(&file_id), "{at}: {told:?}");
                let is_known = s.state.memory().is_current(&file_id, &item.hash);
                let is_unread = is_of_group && fault.is_none();
                assert!(is_known || is_unread, "{at}: {} is not known", item.name);
            }
            let all = if fault.is_none() {
                NAMES.len()
            } else {
                items.len()
            };
            // One that was told can be told again if a power loss took it away, or if it
            // was unclear whether it was given.
            let is_once = fault.is_none() || is_local && fault == Some(Fault::Once);
            let is_right = match is_once {
                true => grouped == now - named_before,
                false => grouped >= now - named_before,
            };
            let is_told = is_right && older >= all;
            assert!(
                is_told,
                "{at}: {named_before} then {now} of a group, {told:?}"
            );
            drop(s);
            // An old state of the folder is put back.
            for (path, bytes) in &old {
                if !path.starts_with("config") {
                    let _ = world.disk.remove_file(path);
                    world.disk.create(path, bytes).unwrap();
                }
            }
            let mut s = world.open();
            for name in NAMES {
                let found = s.get(&root, name).map(|item| item.entry.header.version);
                assert!(matches!(found, Err(Error::Alarm(_))), "{at}: {found:?}");
            }
            if is_over {
                break;
            }
            steps = step;
        }
        assert!(steps > 3, "{fault:?} {is_local}");
    }

    #[test]
    fn what_was_finished_is_told_and_known_if_a_write_to_the_folder_fails() {
        told_and_known_whatever_fails(Some(Fault::Once), false);
    }

    #[test]
    fn what_was_finished_is_told_and_known_if_a_write_to_this_device_fails() {
        told_and_known_whatever_fails(Some(Fault::Once), true);
    }

    #[test]
    fn what_was_finished_is_told_and_known_if_the_folder_loses_power() {
        told_and_known_whatever_fails(Some(Fault::PowerLoss), false);
    }

    #[test]
    fn what_was_finished_is_told_and_known_if_this_device_loses_power() {
        told_and_known_whatever_fails(Some(Fault::PowerLoss), true);
    }

    #[test]
    fn what_was_finished_is_told_and_known_if_a_read_of_the_folder_fails() {
        told_and_known_whatever_fails(None, false);
    }

    /// Without it a cut state would be taken for a whole one, also if nothing opens.
    #[test]
    fn state_that_was_cut_is_told_whether_the_storage_opens_or_not() {
        let world = World::new();
        let mut s = world.create();
        s.create_dir(&s.root(), "d", 1).unwrap();
        drop(s);
        let log = State::<&TestDisk>::log(&world.id());
        let bytes = world.local.read(&log, u64::MAX).unwrap();
        world.local.remove_file(&log).unwrap();
        world.local.create(&log, &bytes[..bytes.len() - 1]).unwrap();
        let (me, stranger) = (world.identity(), Identity::generate());
        for (who, opens) in [(&stranger, false), (&me, true)] {
            let mut told = Vec::new();
            let key = Key::Identity(who);
            let (disk, local) = (&world.disk, &world.local);
            let s = Storage::open_to_look(disk, local, &world.id(), &key, None, &mut told);
            assert_eq!(s.is_ok(), opens);
            told.extend(s.into_iter().flat_map(|mut s| s.take_notices()));
            assert!(matches!(told[..], [Notice::StateWasCut]), "{told:?}");
        }
    }

    #[test]
    fn whoever_signs_in_is_shown_if_the_device_does_not_remember_them() {
        let world = World::new();
        let made = world.create().take_notices();
        assert!(made.is_empty(), "{made:?}");
        let local = TestDisk::new();
        drop(State::create(&local, &world.id(), Default::default()).unwrap());
        let key = world.identity();
        let open = || {
            let opened = open_on(&world, &local, &Key::Identity(&key));
            opened.unwrap().take_notices()
        };
        let me = (world.fingerprint(), Role::Admin);
        let signed_in = || {
            let told = open().into_iter().filter_map(|notice| match notice {
                Notice::SignedIn { who, role } => Some((who, role)),
                _ => None,
            });
            told.collect::<Vec<_>>()
        };
        assert_eq!(signed_in(), [me]);
        assert_eq!(signed_in(), []);
    }

    /// The state can be there before anybody has signed in: the program was stopped, or
    /// the password was wrong.
    #[test]
    fn nothing_is_news_on_a_device_where_nobody_has_signed_in() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        bob.add(&mut a).unwrap();
        let local = TestDisk::new();
        drop(State::create(&local, &world.id(), Default::default()).unwrap());
        let news = |notices: Vec<Notice>| {
            let is_news = |notice: &Notice| matches!(notice, Notice::Members { .. });
            notices.into_iter().filter(is_news).count()
        };
        let mut told = Vec::new();
        let (disk, id) = (&world.disk, world.id());
        let nobody = Identity::generate();
        let key = Key::Identity(&nobody);
        let refused = Storage::open(disk, &local, &id, &key, None, &mut told).map(drop);
        assert!(refused.is_err());
        assert_eq!(news(told), 0);
        let key = world.identity();
        let open = || open_on(&world, &local, &Key::Identity(&key)).unwrap();
        assert_eq!(news(open().take_notices()), 0);
        a.revoke(&[bob.id()]).unwrap();
        assert_eq!(news(open().take_notices()), 1);
    }

    fn has_news(notices: &[Notice]) -> bool {
        let is_news = |notice: &Notice| matches!(notice, Notice::Members { .. });
        notices.iter().any(is_news)
    }

    /// Who signs in as the Owner alone is not remembered.
    #[test]
    fn what_has_changed_is_told_to_the_owner_too() {
        let (world, bob, local) = (World::new(), Person::new(), TestDisk::new());
        let mut a = world.create();
        let me = a.own_id();
        let mine = a.people.book().ways().iter().find(|file| file.member == me);
        let (kind, hash) = (AccessKind::Ways, mine.unwrap().hash);
        let path = AccessFile { kind, hash }.path();
        // Without this file the key does not open their person for every day.
        world.disk.remove_file(&path).unwrap();
        let owner = owners_key();
        let key = Key::Recovery(owner.secret());
        let offers = offers(&world, &key).unwrap();
        let s = Storage::accept_offer(&world.disk, &local, &offers.open[0]).unwrap();
        assert_eq!(s.role_of(&s.own_id()), Role::Owner);
        drop(s);
        bob.add(&mut a).unwrap();
        let news = || has_news(&open_on(&world, &local, &key).unwrap().take_notices());
        assert_eq!([news(), news()], [true, false]);
    }

    /// Opens the storage on this device, and gives what is told of other changes.
    fn told_on(world: &World, local: &TestDisk, key: &Key<'_>) -> Vec<Vec<(Fingerprint, Role)>> {
        members_told(&open_on(world, local, key).unwrap().take_notices())
    }

    /// Three use the same device, the third as the Owner. Whoever comes first may keep
    /// nothing from the others, and nobody hears it twice.
    #[test]
    fn each_who_signs_in_at_a_device_is_told_once() {
        for turn in 0..3 {
            let (world, bob, carol) = (World::new(), Person::new(), Person::new());
            let mut a = world.create();
            bob.add(&mut a).unwrap();
            let (me, local) = (world.identity(), TestDisk::new());
            // Without this file the recovery key opens the Owner alone.
            let mut files = a.people.book().ways().iter();
            let hash = files.find(|file| file.member == me.id()).unwrap().hash;
            let kind = AccessKind::Ways;
            let my_ways = AccessFile { kind, hash }.path();
            world.disk.remove_file(&my_ways).unwrap();
            let owner = owners_key();
            let mut keys = [
                Key::Identity(&me),
                Key::Identity(&bob.identity),
                Key::Recovery(owner.secret()),
            ];
            drop(first_opening(&world, &local, &keys[1]).unwrap());
            for key in &keys {
                assert!(told_on(&world, &local, key).is_empty());
            }
            carol.add(&mut a).unwrap();
            a.revoke(&[carol.id()]).unwrap();
            drop(a);
            keys.rotate_left(turn);
            // In the order in which it has happened.
            let both = [Role::Editor, Role::Nobody].map(|role| vec![(carol.fingerprint(), role)]);
            for key in &keys {
                assert_eq!(told_on(&world, &local, key), both);
            }
            for key in &keys {
                assert!(told_on(&world, &local, key).is_empty());
            }
        }
    }

    /// Whoever has made a change knows of it. The others at the same device do not.
    #[test]
    fn what_was_done_at_a_device_is_told_to_the_others_there() {
        let (world, bob, carol) = (World::new(), Person::new(), Person::new());
        let mut a = world.create();
        bob.add(&mut a).unwrap();
        drop(a);
        let me = world.identity();
        let [mine, bobs] = [&me, &bob.identity].map(Key::Identity);
        drop(open_on(&world, &world.local, &bobs).unwrap());
        let mut a = open_on(&world, &world.local, &mine).unwrap();
        a.take_notices();
        carol.add(&mut a).unwrap();
        a.refresh().unwrap();
        assert!(members_told(&a.take_notices()).is_empty());
        drop(a);
        assert!(told_on(&world, &world.local, &mine).is_empty());
        let added = [vec![(carol.fingerprint(), Role::Editor)]];
        assert_eq!(told_on(&world, &world.local, &bobs), added);
        assert!(told_on(&world, &world.local, &bobs).is_empty());
    }

    /// Also if this device only notes with the next opening that it has arrived.
    #[test]
    fn nobody_is_told_of_what_they_did_themselves() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let request = bob.ask(&world);
        let mut finished = 0;
        for writes in 0..30 {
            world.local.fail_after(writes, Fault::ReadOnly);
            let made = agreeing(|told| a.add(&request, Role::Editor, None, told));
            world.local.resume();
            let is_whole = made.is_ok_and(|(stored, _)| stored.trouble.is_none());
            drop(a);
            let key = Key::Identity(&world.identity());
            a = open_on(&world, &world.local, &key).unwrap();
            assert!(members_told(&a.take_notices()).is_empty(), "{writes}");
            finished += u32::from(!is_whole && a.role_of(&bob.id()) == Role::Editor);
            if a.role_of(&bob.id()) == Role::Editor {
                break;
            }
        }
        assert!(finished > 0);
    }

    /// Somebody who does not get in, for example with a wrong password, uses nothing up.
    #[test]
    fn who_does_not_get_in_takes_no_notice_from_the_others() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let (me, local) = (world.identity(), TestDisk::new());
        let key = Key::Identity(&me);
        drop(first_opening(&world, &local, &key).unwrap());
        bob.add(&mut a).unwrap();
        let wrong = Key::Keyfile(&[99; 32]);
        assert!(open_on(&world, &local, &wrong).is_err());
        let added = [vec![(bob.fingerprint(), Role::Editor)]];
        assert_eq!(told_on(&world, &local, &key), added);
    }

    #[test]
    fn what_has_changed_is_told_after_a_cut() {
        let (world, bob) = (World::new(), Person::new());
        let key = world.create().own_identity().unwrap();
        let log = State::<&TestDisk>::log(&world.id());
        let bytes = world.local.read(&log, u64::MAX).unwrap();
        let other = TestDisk::new();
        bob.add(&mut world.second(&other)).unwrap();
        let mut count = 0;
        for cut in 1..bytes.len() {
            world.local.remove_file(&log).unwrap();
            world.local.create(&log, &bytes[..cut]).unwrap();
            let Ok(mut s) = open_on(&world, &world.local, &Key::Identity(&key)) else {
                continue;
            };
            let told = s.take_notices();
            // At the end of a record nobody can see it.
            if matches!(told[0], Notice::StateWasCut) {
                assert!(has_news(&told), "{cut}: {told:?}");
                count += 1;
            }
        }
        assert!(count > 200, "{count}");
    }

    /// Who is named in the message.
    #[test]
    fn whom_a_missing_change_is_about_is_named() {
        let (world, bob) = (World::new(), Person::new());
        let mut a = world.create();
        let root = a.root();
        let mut b = bob.join(&world, &mut a);
        let before = world.access_files();
        a.revoke(&[]).unwrap();
        save(&mut a, &root, "a", b"text").unwrap();
        world.hold_back(&before);
        b.list(&root).unwrap();
        let Err(Error::Waits(waiting)) = b.prepare_to_write() else {
            panic!("it knows of a change that is not here")
        };
        assert!(matches!(waiting.why, Wait::Missing(_)));
        assert_eq!(waiting.name(&a.own_id()), Some(&world.fingerprint()));
        assert_eq!(waiting.name(&bob.id()), None);
    }

    /// What has become of who has access between an interruption and the next start.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Meanwhile {
        Nothing,
        Added,
        Removed,
        /// Bob was removed, and of that only a later change has arrived.
        Missing,
    }

    /// Interrupts a change of `docs/plan.txt` after so many steps. Gives what the
    /// next start says about it, and `None` if nothing was interrupted.
    fn interrupted(step: usize, meanwhile: Meanwhile) -> Option<Vec<(Option<String>, usize)>> {
        let (world, bob, local) = (World::new(), Person::new(), TestDisk::new());
        let mut a = world.create();
        bob.add(&mut a).unwrap();
        let mut other = world.second(&local);
        let docs = a.create_dir(&a.root(), "docs", 1).unwrap();
        let docs = a.enter(&a.root(), &docs).unwrap();
        save(&mut a, &docs, "plan.txt", &[1; 100_000]).unwrap();
        world.disk.settle();
        world.disk.fail_after(step, Fault::PowerLoss);
        let result = save(&mut a, &docs, "plan.txt", &[2; 100_000]);
        drop(a);
        let was_enough = world.disk.resume();
        world.disk.restart(step as u64);
        world.local.restart(step as u64);
        if was_enough {
            assert!(result.is_ok());
            return None;
        }

        let before = world.access_files();
        let mut held = BTreeMap::new();
        match meanwhile {
            Meanwhile::Nothing => {}
            Meanwhile::Added => Person::new().add(&mut other).unwrap(),
            Meanwhile::Removed => other.revoke(&[bob.id()]).unwrap(),
            Meanwhile::Missing => {
                other.revoke(&[bob.id()]).unwrap();
                held = world.hold_back(&before);
                other.revoke(&[]).unwrap();
                // Settling has put it back.
                for path in held.keys() {
                    let _ = world.disk.remove_file(path);
                }
            }
        }
        let folder = world.disk.files();
        let mut a = world.open();
        if meanwhile == Meanwhile::Missing {
            // Nothing is finished before it is known under which conditions.
            assert!(world.disk.files() == folder, "step {step}");
            let notices = a.take_notices();
            let is_about_it =
                |n: &Notice| matches!(n, Notice::Recovered { .. } | Notice::NotRecovered(_));
            assert!(!notices.iter().any(is_about_it), "{notices:?}");
            world.bring(&held);
            a.prepare_to_write().unwrap();
        }
        let mut told = Vec::new();
        for notice in a.take_notices() {
            let Notice::Recovered {
                outcome,
                path,
                open_to,
                ..
            } = notice
            else {
                continue;
            };
            if !matches!(outcome, Outcome::Applied { .. }) {
                assert!(path.is_none() && open_to.is_empty());
                continue;
            }
            assert_eq!(load(&mut a, &docs, "plan.txt"), [2; 100_000]);
            assert!(open_to.is_empty() || open_to == [bob.fingerprint()]);
            told.push((path, open_to.len()));
            // The next version is not for him.
            save(&mut a, &docs, "plan.txt", b"3").unwrap();
            let item = a.get(&docs, "plan.txt").unwrap();
            assert_eq!(item.entry.header.root, a.root_in_use());
        }
        Some(told)
    }

    #[test]
    fn change_finished_after_a_removal_says_who_can_read_it() {
        for (meanwhile, can_read) in [
            (Meanwhile::Nothing, 0),
            // Bob is a member, and nobody else can read it.
            (Meanwhile::Added, 0),
            (Meanwhile::Removed, 1),
            (Meanwhile::Missing, 1),
        ] {
            let mut count = 0;
            for step in 0.. {
                let Some(told) = interrupted(step, meanwhile) else {
                    break;
                };
                for (path, open_to) in told {
                    let at = format!("{meanwhile:?}, step {step}");
                    assert_eq!(path.as_deref(), Some("docs/plan.txt"), "{at}");
                    assert_eq!(open_to, can_read, "{at}");
                    count += 1;
                }
            }
            assert!(count > 2, "{meanwhile:?}: {count}");
        }
    }

    /// Either it opens with the key that was handed over before, or a new one can
    /// be made in its place.
    #[test]
    fn creation_can_be_interrupted_anywhere() {
        let owner = owners_key();
        let mut were = BTreeSet::new();
        for (step, seed) in (0..).flat_map(|step| (0..3).map(move |seed| (step, seed))) {
            let world = World::new();
            world.disk.fail_after(step, Fault::PowerLoss);
            let made = found(&world, &[]).map(|s| *s.id());
            let is_over = world.disk.resume();
            world.disk.restart(seed);
            world.local.restart(seed);
            // Its ways can be there and do no harm.
            let left = traces(&world.disk).map_or_default(|traces| traces.ways);
            let id = match &made {
                Ok(id) | Err(Error::Unfinished(id)) => Some(*id),
                Err(_) => None,
            };
            let key = Key::Recovery(owner.secret());
            let open = |id: [u8; 16]| {
                Storage::open(&world.disk, &world.local, &id, &key, None, &mut Vec::new())
            };
            match id.map(open) {
                Some(Ok(mut s)) => {
                    s.create_dir(&s.root(), "d", 1).unwrap();
                    were.insert(("opens", made.is_ok()));
                }
                opened => {
                    assert!(made.is_err(), "step {step}");
                    let founding = Founding {
                        recovery_key: Some(&owner),
                        ways: &[],
                        role: Role::Editor,
                        padding: false,
                        in_spite_of: &left,
                    };
                    drop(opened);
                    Storage::create(&world.disk, &world.local, &founding).unwrap();
                    were.insert(("new", false));
                }
            }
            if is_over {
                assert!(made.is_ok() && step > 5);
                break;
            }
        }
        assert!(were.contains(&("opens", true)) && were.contains(&("new", false)));
    }

    /// The Owner's key alone does what the Owner has to do.
    #[test]
    fn recovery_key_opens_both_identities() {
        let world = World::new();
        let s = found(&world, &[]).unwrap();
        let (id, me) = (*s.id(), s.own_id());
        drop(s);
        let (owner, bob) = (owners_key(), Person::new());
        let key = Key::Recovery(owner.secret());
        let mut told = Vec::new();
        let mut s = Storage::open(&world.disk, &world.local, &id, &key, None, &mut told).unwrap();
        // The one for every day signs files, and may not add an Admin.
        assert_eq!((s.own_id(), s.role_of(&me)), (me, Role::Editor));
        s.create_dir(&s.root(), "d", 1).unwrap();
        assert!(bob.add_as(Role::Admin, &mut s).is_err());
        let admin = clatra_core::people::NewEntry {
            keys: PublicKeys::of(&bob.identity).into(),
            role: Role::Admin,
            files: None,
            mark: false,
        };
        let plan = crate::Plan {
            people: vec![admin],
            ..Default::default()
        };
        let stored = s.agree(By::Owner(owner.secret()), &plan).unwrap();
        assert!(stored.trouble.is_none());
        assert_eq!(s.role_of(&bob.id()), Role::Admin);
    }
}
