//! Invitations: somebody asks to be let in, a member checks who it is over
//! another channel and adds them, and the new member checks who has added
//! them.
//!
//! Neither side is ever asked "is this fingerprint right?": a yes costs
//! nothing and proves nothing. Each side pastes what the other has sent.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use clap::{Args, Subcommand};
use clatra_core::{
    config::Trust,
    fingerprint::{
        FINGERPRINT_LEN, fingerprint_bytes, fingerprint_groups, fingerprint_link,
        fingerprint_words, parse_fingerprint,
    },
    slots::{Identity, Slot, SlotPayload, seal_password_slot, seal_recovery_slot},
    types::{FormatError, Suite},
};
use clatra_storage::disk::RealDisk;
use clatra_vfs::{
    Asking, Asks, Error, Key, Storage, USUAL_ATTEMPTS, leave_request, own_request, state::State,
    withdraw_request,
};
use data_encoding::HEXLOWER;

use crate::{
    access::{Cost, KEY_LOST, new_recovery, prints, void},
    check::quote,
    commands::{now, print_recovery},
    failure::{Failure, NOT_FOUND},
    keys::{self, KeyStore, Pending},
    names::escape,
    place,
    qr::{self, Qr},
    secret::{self, NewSource},
    session::{Open, choose, list_ids, parse_id, parse_signer, report, storage_ids},
};

type Fingerprint = [u8; FINGERPRINT_LEN];

/// The folder of a storage that this device cannot open yet.
#[derive(Args)]
pub struct Folder {
    /// The folder of the storage.
    #[arg(short = 's', long, value_name = "DIR")]
    storage: PathBuf,
}

#[derive(Subcommand)]
pub enum Join {
    /// Asks to be invited to the storage in a folder you were given access
    /// to. Makes keys for you, keeps them in the key store of this device,
    /// and leaves a request for the members.
    Request {
        #[command(flatten)]
        folder: Folder,
        /// What you call yourself, for the member who reads the request.
        /// Anybody can write any name: it is shown as not verified.
        #[arg(long, value_name = "TEXT")]
        name: Option<String>,
        /// The id of the storage that is meant, if the folder holds more
        /// than one. Whoever invites you knows it.
        #[arg(long, value_name = "ID")]
        storage_id: Option<String>,
        /// Ask although this device has opened the storage before: for
        /// somebody whose access was taken away, or who has lost the
        /// password and the recovery key. You get new keys; what the
        /// device knows about the storage is kept.
        #[arg(long)]
        again: bool,
        /// Also shows the link as a QR code, for a phone to read off the
        /// screen. Blocks are drawn for a terminal with light text on a
        /// dark background; `--qr=invert` is for a light one.
        #[arg(long, value_name = "HOW", num_args = 0..=1, require_equals = true,
              default_missing_value = "plain", value_enum)]
        qr: Option<Qr>,
    },
    /// Shows your request and whether a member has answered it.
    Show {
        #[command(flatten)]
        folder: Folder,
    },
    /// Takes your request back and removes its keys from this device.
    Cancel {
        #[command(flatten)]
        folder: Folder,
    },
    /// After a member has added you: checks who it was, and sets your own
    /// password. It can be run again if it was interrupted.
    Finish(Finish),
}

#[derive(Args)]
pub struct Finish {
    #[command(flatten)]
    folder: Folder,
    /// The fingerprint of the member who added you, as they have sent it
    /// to you: the link, the fifteen words or the eight groups, in quotes.
    /// Asked at the terminal if left out.
    #[arg(long, value_name = "FINGERPRINT")]
    signer: Option<String>,
    #[command(flatten)]
    new: NewSource,
    #[command(flatten)]
    cost: Cost,
    /// Make a recovery key too. At a terminal this is the default.
    #[arg(long, conflicts_with = "no_recovery_key")]
    recovery_key: bool,
    /// Make no recovery key: a forgotten password then loses your access.
    #[arg(long)]
    no_recovery_key: bool,
    /// Keep your keys on this device afterwards, as `remember` does, so
    /// that the storage opens here without the password.
    #[arg(long)]
    remember: bool,
}

fn print_of(identity: &Identity) -> Fingerprint {
    fingerprint_bytes(
        &identity.kem.public_key(),
        &identity.signing.verifying_key(),
    )
}

/// A fingerprint in the forms that people send.
fn tell_print(print: &Fingerprint) {
    println!("  link    {}", fingerprint_link(print));
    println!("  words   {}", fingerprint_words(print));
    println!("  groups  {}", fingerprint_groups(print));
}

fn disk(folder: &Folder) -> RealDisk {
    RealDisk::new(&folder.storage)
}

pub fn request(
    state: &Path,
    folder: &Folder,
    name: Option<&str>,
    storage_id: Option<&str>,
    again: bool,
    qr: Option<Qr>,
    keys: &dyn KeyStore,
) -> Result<(), Failure> {
    place::prepare(state, &folder.storage)?;
    let key = place::folder_key(&folder.storage)?;
    if keys::is_pending(state, &key) {
        return Err(Failure::new(
            "you have asked already: `join show` shows the request, `join cancel` takes it back",
        ));
    }
    let mut ids = storage_ids(&folder.storage)?;
    // A device that knows the storage keeps what it knows: what it has
    // seen there is how it notices old files that are put back.
    let bound = place::bound(state, &folder.storage)?.0;
    if let Some(id) = bound {
        if !again {
            return Err(Failure::new(
                "this device has opened the storage in this folder before. If it cannot any \
                 more, because your access was taken away or the password and the recovery \
                 key are lost, ask again with --again: you get new keys",
            ));
        }
        if !ids.contains(&id) {
            return Err(Failure::new(format!(
                "this folder held storage {}, but now holds another one; nothing was asked",
                HEXLOWER.encode(&id)
            )));
        }
        ids = BTreeSet::from([id]);
    }
    if let Some(given) = storage_id {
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
    // Nothing in the folder can say which one is meant.
    let storage_id = match ids.len() {
        1 => *ids.first().expect("there is one"),
        _ => {
            eprintln!("Somebody who can write to this folder may have put another storage here.");
            choose(&ids)?
        }
    };
    let pending = Pending {
        storage_id,
        identity: Identity::generate(),
    };
    keys::keep_pending(keys, state, &key, &pending)?;
    let created = u64::try_from(now()).unwrap_or(0);
    let left = leave_request(
        disk(folder),
        &pending.identity,
        name,
        created,
        Some(&storage_id),
    );
    if let Err(e) = left {
        // Keys of a request that nobody can see are of no use.
        let _ = keys::drop_pending(keys, state, &key);
        return Err(match e {
            Error::Format(FormatError::Malformed) => {
                Failure::new("the name has to be 1 to 64 bytes long")
            }
            e => e.into(),
        });
    }
    eprintln!(
        "Your request is in storage {}. Now send your fingerprint to a member, through a \
         messenger or in person, not through the folder itself: whoever runs the folder can \
         put a request of their own there, and the fingerprint is how the member tells yours \
         from theirs. Any of these forms will do:",
        HEXLOWER.encode(&storage_id)
    );
    let print = print_of(&pending.identity);
    tell_print(&print);
    if let Some(qr) = qr {
        qr::print(&print, qr)?;
    }
    eprintln!(
        "The member adds you with `clatra members add` and sends you their own fingerprint. \
         Then run `clatra join finish`. Until then your keys are in the key store of this \
         device only: ask from the device you will use."
    );
    Ok(())
}

fn pending(
    state: &Path,
    folder: &Folder,
    keys: &dyn KeyStore,
) -> Result<(Pending, String), Failure> {
    place::prepare(state, &folder.storage)?;
    let key = place::folder_key(&folder.storage)?;
    match keys::pending(keys, state, &key)? {
        Some(pending) => Ok((pending, key)),
        None => {
            let mut failure = Failure::new(
                "this device has not asked to be invited to the storage in this folder: \
                 `join request`",
            );
            failure.set_code(NOT_FOUND);
            Err(failure)
        }
    }
}

/// Whether a member has added these keys.
fn is_approved(folder: &Folder, pending: &Pending) -> Result<bool, Failure> {
    let key = Key::Identity(&pending.identity);
    match Storage::<_, RealDisk>::offers(disk(folder), &key, Some(&pending.storage_id)) {
        Ok(_) => Ok(true),
        Err(Error::WrongKey | Error::Revoked) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

pub fn show(state: &Path, folder: &Folder, keys: &dyn KeyStore) -> Result<(), Failure> {
    let (pending, _) = pending(state, folder, keys)?;
    println!("storage  {}", HEXLOWER.encode(&pending.storage_id));
    println!("your fingerprint");
    tell_print(&print_of(&pending.identity));
    let own = own_request(disk(folder), &pending.identity, Some(&pending.storage_id))?;
    if is_approved(folder, &pending)? {
        println!("state    a member has added you: `clatra join finish`");
    } else if let Some(own) = own {
        println!(
            "state    waits for a member, since {}",
            time(own.created_ms)
        );
    } else {
        println!(
            "state    the request is not in the folder: not synced yet, or somebody has \
             removed it. `join cancel` and ask again if it does not come back"
        );
    }
    Ok(())
}

pub fn cancel(state: &Path, folder: &Folder, keys: &dyn KeyStore) -> Result<(), Failure> {
    place::prepare(state, &folder.storage)?;
    let key = place::folder_key(&folder.storage)?;
    if !keys::is_pending(state, &key) {
        eprintln!("There is no request of this device for the storage in this folder.");
        return Ok(());
    }
    // Also if the keys are gone: then only the note is left to remove.
    if let Ok(Some(pending)) = keys::pending(keys, state, &key) {
        if is_approved(folder, &pending).unwrap_or(false) {
            eprintln!(
                "warning: a member has added these keys already. They are removed from this \
                 device now, so nobody opens the storage with them; ask the member to revoke \
                 {}",
                fingerprint_groups(&print_of(&pending.identity))
            );
        }
        withdraw_request(disk(folder), &pending.identity)?;
    }
    keys::drop_pending(keys, state, &key)?;
    eprintln!("The request is taken back, and its keys are removed from this device.");
    Ok(())
}

/// The fingerprint of the one who invited, as the human has it from them.
/// Never shown first and confirmed: then it would not be compared.
fn inviter(given: Option<&str>) -> Result<Fingerprint, Failure> {
    if let Some(given) = given {
        return parse_signer(given);
    }
    eprintln!(
        "Who added you? Paste the fingerprint they have sent you, through a messenger or in \
         person: the link, the fifteen words or the eight groups."
    );
    match secret::ask("Their fingerprint:")? {
        Some(typed) => parse_signer(&typed),
        None => Err(Failure::new(
            "give the fingerprint of the member who added you with --signer",
        )),
    }
}

pub fn finish(state: &Path, args: &Finish, keys: &dyn KeyStore) -> Result<(), Failure> {
    let (pending, folder_key) = pending(state, &args.folder, keys)?;
    let id = pending.storage_id;
    let key = Key::Identity(&pending.identity);
    let interactive = args.new.is_interactive();
    let with_recovery = match (args.recovery_key, args.no_recovery_key) {
        (true, _) => true,
        (_, true) => false,
        _ if interactive => true,
        _ => {
            return Err(Failure::new(
                "without a terminal, choose --recovery-key or --no-recovery-key",
            ));
        }
    };
    let signer = inviter(args.signer.as_deref())?;
    let local = || RealDisk::new(state);
    // After an interruption the device may know the storage already.
    let is_known = state.join(State::<RealDisk>::dir(&id)).exists();
    let mut storage: Open = if is_known {
        match Storage::open(disk(&args.folder), local(), &id, &key) {
            Err(Error::WrongKey | Error::Revoked) => return Err(not_added()),
            opened => opened?,
        }
    } else {
        let offers = Storage::<_, RealDisk>::offers(disk(&args.folder), &key, Some(&id));
        let mut offers = match offers {
            Err(Error::WrongKey) => return Err(not_added()),
            offers => offers?,
        };
        let by = |offer: &clatra_vfs::Offer| match offer.trust() {
            Trust::CompareFingerprint(by) => parse_fingerprint(by).ok(),
            Trust::SignedBySelf => None,
        };
        // Anybody can make a storage that opens with public keys, and put
        // it into the folder: only what the inviter has signed counts.
        let Some(chosen) = offers.iter().position(|offer| by(offer) == Some(signer)) else {
            return Err(Failure::alarm(
                "the storage that opens with your keys is not signed by the member whose \
                 fingerprint you gave. Either the fingerprint is not theirs, or somebody else \
                 has added you to a storage of their own. Nothing was opened; ask them again",
            ));
        };
        Storage::accept_offer(disk(&args.folder), local(), offers.swap_remove(chosen))?
    };
    place::bind(state, &args.folder.storage, &id)?;
    report(&mut storage);

    // Who added these keys, this time: not whoever let the person in
    // before, if they were a member once. Before anything is asked or
    // shown, so that a key that is shown is a key that will work.
    let is_joining = storage.is_joining();
    if is_joining {
        match storage.who_added(&storage.own_id())? {
            Some(by) if by == signer => {}
            Some(_) => return Err(not_the_inviter()),
            None => {
                return Err(Failure::new(
                    "the folder does not show yet who added you: a version of the \
                     configuration is missing. Wait until it is synced and run `join finish` \
                     again",
                ));
            }
        }
    }
    let mut recovery = None;
    let mut password = None;
    if is_joining {
        let params = args.cost.params(&[])?;
        let suite = Suite::from_id(storage.config().suite_id)?;
        let new = args.new.password_alone()?;
        if with_recovery {
            recovery = Some(new_recovery(interactive)?);
        }
        let was_shown = recovery.is_some() && interactive;
        let slots = |me: &SlotPayload| -> Result<Vec<Slot>, FormatError> {
            let mut slots = vec![seal_password_slot(suite, &new, None, params, me)?];
            if let Some(key) = &recovery {
                slots.push(seal_recovery_slot(suite, key, me));
            }
            Ok(slots)
        };
        match storage.finish_joining(&signer, slots) {
            Err(Error::SignerNotCompared) => {
                return Err(not_the_inviter().with_if(was_shown, VOID));
            }
            Err(e) => return Err(void(e, was_shown, false)),
            Ok(_) => {}
        };
        // At once, as when a storage is made: whatever fails from here
        // on, the key is in use.
        if let Some(key) = &recovery
            && !interactive
        {
            print_recovery(key, KEY_LOST)?;
        }
        password = Some(new);
    } else {
        // The password was set before an interruption, after the
        // fingerprint was compared: only the request is left to remove.
        storage.finish_joining(&signer, |_| Err(FormatError::InvalidSuccessor))?;
        eprintln!(
            "Joining was finished before, with the password you set then. If you did not get \
             a recovery key then, make one with `clatra recovery-key new`."
        );
    }
    drop(storage);

    // The keys leave the device only when the password is known to work.
    if let Some(password) = &password {
        let key = Key::Password {
            password,
            keyfile: None,
            max_memory_kib: u32::MAX,
            max_attempts: USUAL_ATTEMPTS,
        };
        if let Err(e) = Storage::open(disk(&args.folder), local(), &id, &key) {
            return Err(Failure::from(e).with(
                "Your new password does not open the storage. Your keys stay on this device: \
                 run `join finish` again",
            ));
        }
    }
    if args.remember {
        keys::remember(keys, state, &id, &pending.identity)?;
        eprintln!(
            "This device keeps your keys, guarded by your login session only: see `clatra \
             help remember`."
        );
    }
    keys::drop_pending(keys, state, &folder_key)?;
    eprintln!(
        "You are a member of storage {}. It opens with your own password now; nobody else \
         knows it, and the member who added you cannot reset it. If you were a member before \
         with keys you have lost, ask a member to revoke your old fingerprint.",
        HEXLOWER.encode(&id)
    );
    Ok(())
}

fn not_added() -> Failure {
    Failure::new("no member has added you yet, or their change is not synced: see `join show`")
}

const VOID: &str = "THE RECOVERY KEY JUST SHOWN IS VOID: it was not put in place, so do not \
     keep it";

fn not_the_inviter() -> Failure {
    Failure::alarm(
        "the fingerprint is not that of the member who added you. Nothing was changed; ask \
         them for it again, over another channel than the folder",
    )
}

#[derive(Args)]
pub struct Add {
    #[command(flatten)]
    pub open: crate::session::Opening,
    /// The fingerprint the one who asks has sent you, through a messenger
    /// or in person: the link, the fifteen words or the eight groups, in
    /// quotes. Asked at the terminal if left out.
    #[arg(value_name = "FINGERPRINT")]
    fingerprint: Option<String>,
    /// Also somebody whose access was taken away before, or of whom this
    /// device cannot tell. The request can be an old one that was put
    /// back: be sure that they are asking now.
    #[arg(long)]
    former: bool,
    /// With --former: do not ask once more.
    #[arg(long, requires = "former")]
    yes: bool,
}

fn state_name(asks: Asks) -> &'static str {
    match asks {
        Asks::Pending => "pending",
        Asks::Answered => "answered",
        Asks::FormerMember => "former",
        Asks::Unknown => "unknown",
    }
}

fn state_text(asks: Asks) -> &'static str {
    match asks {
        Asks::Pending => "asks to be invited",
        Asks::Answered => "is a member already; `members reject` removes the request",
        Asks::FormerMember => {
            "A FORMER MEMBER asks again, or somebody has put their old request back"
        }
        Asks::Unknown => {
            "may be a former member: not every version of the configuration is here to tell"
        }
    }
}

pub fn requests(storage: &Open, json: bool) -> Result<(), Failure> {
    let found = storage.requests()?;
    if json {
        let items: Vec<String> = found
            .shown
            .iter()
            .map(|asking| {
                let print = asking.request.fingerprint();
                let name = asking.request.name.as_deref();
                format!(
                    "{{\"fingerprint\":\"{}\",\"link\":\"{}\",\"state\":\"{}\",\
                     \"unverified_name\":{},\"created_ms\":{}}}",
                    fingerprint_groups(&print),
                    fingerprint_link(&print),
                    state_name(asking.asks),
                    name.map_or("null".into(), quote),
                    asking.request.created_ms
                )
            })
            .collect();
        println!(
            "{{\"requests\":[{}],\"hidden\":{}}}",
            items.join(","),
            found.hidden
        );
        return Ok(());
    }
    for asking in &found.shown {
        let request = &asking.request;
        println!("{}", fingerprint_groups(&request.fingerprint()));
        println!(
            "  state  {}: {}",
            state_name(asking.asks),
            state_text(asking.asks)
        );
        if let Some(name) = &request.name {
            println!(
                "  name   \"{}\" (not verified: anybody can write any name)",
                escape(name)
            );
        }
        println!("  time   {} (by their clock)", time(request.created_ms));
    }
    if found.shown.is_empty() && found.hidden == 0 {
        eprintln!("Nobody asks to be invited.");
    }
    if found.hidden > 0 {
        println!(
            "{} more are not shown. Somebody may have left many to hide one: `members add \
             FINGERPRINT` finds the request of the person you expect among all of them.",
            found.hidden
        );
    }
    if !found.shown.is_empty() {
        eprintln!(
            "Anybody who can write to the folder can leave a request. Add only the one whose \
             fingerprint the person has sent you over another channel: `members add`."
        );
    }
    Ok(())
}

/// The request with the fingerprint that the human has from the person.
fn asked(storage: &Open, print: &Fingerprint) -> Result<Asking, Failure> {
    storage.request_with(print)?.ok_or_else(|| {
        let mut failure = Failure::new(format!(
            "no request has the fingerprint {}. It is not synced yet, or what they sent is \
             not what is in the folder; nothing was done",
            fingerprint_groups(print)
        ));
        failure.set_code(NOT_FOUND);
        failure
    })
}

pub fn add(storage: &mut Open, args: &Add) -> Result<(), Failure> {
    let print = match &args.fingerprint {
        Some(given) => parse_signer(given)?,
        None => {
            eprintln!(
                "Whom do you add? Paste the fingerprint they have sent you, through a \
                 messenger or in person: the link, the fifteen words or the eight groups."
            );
            match secret::ask("Their fingerprint:")? {
                Some(typed) => parse_signer(&typed)?,
                None => return Err(Failure::new("give the fingerprint of the one to add")),
            }
        }
    };
    let asking = asked(storage, &print)?;
    let member = asking.request.member_id();
    if asking.asks == Asks::Answered {
        return answered(storage, &print, &member);
    }
    let with_care = matches!(asking.asks, Asks::FormerMember | Asks::Unknown);
    if with_care {
        eprintln!(
            "{}: {}.\nWhoever can write to the folder can put an old request back, so this \
             may not be them asking now. Their keys may also be the reason their access was \
             taken away.",
            fingerprint_groups(&print),
            state_text(asking.asks)
        );
        if !args.former {
            return Err(Failure::new(
                "nothing was done. If you have just heard from them that they ask, and the \
                 fingerprint is the one they sent now, repeat with --former",
            ));
        }
        if !args.yes {
            match secret::ask("Type yes to let them in again:")? {
                Some(typed) if typed.eq_ignore_ascii_case("yes") => {}
                Some(_) => return Err(Failure::new("nobody was added")),
                None => {
                    return Err(Failure::new(
                        "no terminal to ask once more: repeat with --former --yes",
                    ));
                }
            }
        }
    }
    let approved = match with_care {
        true => storage.approve_with_care(&member, &print),
        false => storage.approve(&member, &print),
    };
    match approved {
        Ok(()) => {}
        Err(Error::Storage(clatra_storage::Error::Changed)) => {
            return Err(Failure::alarm(
                "the request was changed while it was looked at: somebody has put other keys \
                 in its place. Nobody was added",
            ));
        }
        Err(Error::WasMember) => {
            return Err(Failure::new(
                "these keys belonged to a member before, or may have: nothing was done. See \
                 `members requests`, and --former",
            ));
        }
        Err(e) => return Err(e.into()),
    }
    eprintln!(
        "Added {}. They read everything, also what was written before.",
        fingerprint_groups(&print)
    );
    eprintln!(
        "Now send them your fingerprint, over the same channel: they need it to finish, and \
         it is how they know that it was you who added them."
    );
    fingerprint(storage, None)
}

/// Somebody is a member already. To finish they need the fingerprint of
/// whoever added them, which is not always the one who looks now.
fn answered(storage: &Open, print: &Fingerprint, member: &[u8; 32]) -> Result<(), Failure> {
    eprintln!(
        "{} is a member already; nothing was changed.",
        fingerprint_groups(print)
    );
    let me = storage.own_id();
    let own = storage.config().members.iter().find(|m| m.id() == me);
    match storage.who_added(member)? {
        Some(by) if own.is_some_and(|own| prints(own) == by) => {
            eprintln!("It was you who added them. To finish they need your fingerprint:");
            fingerprint(storage, None)
        }
        Some(by) => {
            eprintln!(
                "Another member added them, with the fingerprint\n  {}\nTo finish they need \
                 the fingerprint of that member, from that member: not yours.",
                fingerprint_groups(&by)
            );
            Ok(())
        }
        None => {
            eprintln!(
                "Who added them cannot be told from the folder now. To finish they need the \
                 fingerprint of the member who did, from that member: not yours, unless it \
                 was you."
            );
            Ok(())
        }
    }
}

pub fn reject(storage: &mut Open, given: &str) -> Result<(), Failure> {
    let print = parse_signer(given)?;
    let asking = asked(storage, &print)?;
    storage.discard_request(&asking.request.member_id())?;
    eprintln!("The request of {} is removed.", fingerprint_groups(&print));
    Ok(())
}

/// One's own fingerprint, to send to somebody who is joining.
pub fn fingerprint(storage: &Open, qr: Option<Qr>) -> Result<(), Failure> {
    let me = storage.own_id();
    let me = storage.config().members.iter().find(|m| m.id() == me);
    let me = me.ok_or_else(|| Failure::new("you are not a member"))?;
    let print = prints(me);
    tell_print(&print);
    match qr {
        Some(qr) => qr::print(&print, qr),
        None => Ok(()),
    }
}

/// A time of a request, in UTC to the minute.
pub fn time(ms: u64) -> String {
    let minutes = ms / 60_000;
    let (days, minute_of_day) = (minutes / 1440, minutes % 1440);
    // Days since 1970 to a date of the calendar, by the era of 400 years
    // that begins on a first of March.
    let shifted = days + 719_468;
    let (era, day_of_era) = (shifted / 146_097, shifted % 146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        minute_of_day / 60,
        minute_of_day % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_is_a_date_of_the_calendar() {
        assert_eq!(time(0), "1970-01-01 00:00 UTC");
        assert_eq!(time(951_782_399_000), "2000-02-28 23:59 UTC");
        assert_eq!(time(951_782_400_000), "2000-02-29 00:00 UTC");
        assert_eq!(time(1_798_023_845_000), "2026-12-23 11:04 UTC");
        // Whatever somebody writes into a request.
        assert!(time(u64::MAX).ends_with("UTC"));
    }
}
