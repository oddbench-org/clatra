//! Who opens the storage and how: the members, and the password, recovery
//! key and keys of the person at this device.

use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use clatra_core::{
    config::Member,
    fingerprint::{fingerprint_bytes, fingerprint_groups, fingerprint_link, fingerprint_words},
    slots::{Argon2Params, Slot, SlotPayload, seal_password_slot, seal_recovery_slot},
    types::{FormatError, Secret, Suite},
};
use clatra_vfs::{Dir, Error, Problem, Why};
use data_encoding::HEXLOWER;

use crate::{
    commands::{parent, print_recovery, show_recovery, why_text},
    failure::{Failure, NOT_FOUND},
    fork,
    keys::{self, KeyStore},
    names::escape,
    place,
    qr::Qr,
    secret::{Consent, NewSource},
    session::{Open, Opening, parse_id, parse_signer},
};

#[derive(Subcommand)]
pub enum Members {
    /// Lists who can open the storage, by the fingerprints of their keys.
    List {
        #[command(flatten)]
        open: Opening,
        /// One object for scripts instead of lines for humans.
        #[arg(long)]
        json: bool,
        /// Also each fingerprint as fifteen words, to read aloud.
        #[arg(long)]
        words: bool,
    },
    /// Lists who asks to be invited. Anybody who can write to the folder
    /// can leave a request, under any name.
    Requests {
        #[command(flatten)]
        open: Opening,
        /// One object for scripts instead of lines for humans.
        #[arg(long)]
        json: bool,
    },
    /// Lets somebody in who has asked, by the fingerprint they have sent
    /// you over another channel. They read everything, also the past.
    Add(crate::join::Add),
    /// Removes a request without answering it.
    Reject {
        #[command(flatten)]
        open: Opening,
        /// The fingerprint of the request, as `members requests` shows it.
        #[arg(value_name = "FINGERPRINT")]
        fingerprint: String,
    },
    /// Shows your own fingerprint, to send to somebody you have added.
    Fingerprint {
        #[command(flatten)]
        open: Opening,
        /// Also shows the link as a QR code, for a phone to read off the
        /// screen. Blocks are drawn for a terminal with light text on a
        /// dark background; `--qr=invert` is for a light one.
        #[arg(long, value_name = "HOW", num_args = 0..=1, require_equals = true,
              default_missing_value = "plain", value_enum)]
        qr: Option<Qr>,
    },
    /// Takes access away from members. What they could read before they may
    /// have kept.
    Revoke {
        #[command(flatten)]
        open: Opening,
        /// Fingerprints as `members list` shows them: the link, the words
        /// or the groups, each in quotes.
        #[arg(required = true, value_name = "FINGERPRINT")]
        fingerprints: Vec<String>,
        /// Do not ask before it is done.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
pub enum RecoveryKey {
    /// Makes a recovery key, in place of the one there is. It is shown
    /// once, at the terminal; without one it is the output.
    New {
        #[command(flatten)]
        open: Opening,
    },
    /// Removes the recovery key: a forgotten password then loses
    /// everything.
    Remove {
        #[command(flatten)]
        open: Opening,
        /// Do not ask.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
pub enum Identity {
    /// Makes new keys for you and revokes your old ones, if somebody may
    /// know your password or recovery key. It takes a new password; your
    /// other devices have to be opened with it afterwards.
    Replace(Replace),
}

#[derive(Args)]
pub struct Password {
    #[command(flatten)]
    pub open: Opening,
    #[command(flatten)]
    new: NewSource,
    #[command(flatten)]
    cost: Cost,
}

#[derive(Args)]
pub struct Replace {
    #[command(flatten)]
    pub open: Opening,
    #[command(flatten)]
    new: NewSource,
    #[command(flatten)]
    cost: Cost,
    /// Make a recovery key too. The default if there is one now.
    #[arg(long, conflicts_with = "no_recovery_key")]
    recovery_key: bool,
    /// Make no recovery key. The one there is stops working in any case.
    #[arg(long)]
    no_recovery_key: bool,
    /// Do not ask.
    #[arg(long)]
    yes: bool,
}

/// What a try of the new password costs. As it is now, if left out.
#[derive(Args)]
pub struct Cost {
    /// Memory for each try of the new password, in MiB.
    #[arg(long, value_name = "MIB")]
    argon_memory: Option<u32>,
    /// Passes over that memory.
    #[arg(long, value_name = "N")]
    argon_passes: Option<u32>,
}

impl Cost {
    /// With a salt of its own: the same password must not give the same key.
    pub fn params(&self, slots: &[Slot]) -> Result<Argon2Params, Failure> {
        let now = slots.iter().find_map(|slot| match slot {
            Slot::Password { params, .. } => Some((params.m_kib, params.t)),
            _ => None,
        });
        let (m_kib, t) = now.unwrap_or((256 * 1024, 3));
        let params = Argon2Params {
            m_kib: self
                .argon_memory
                .map_or(m_kib, |mib| mib.saturating_mul(1024)),
            t: self.argon_passes.unwrap_or(t),
            p: 1,
            salt: *Secret::<16>::random().expose(),
        };
        params.validate().map_err(|e| {
            Failure::new(format!(
                "{e:?}: memory is {} to {} MiB, passes {} to {}",
                Argon2Params::MIN_M_KIB / 1024,
                Argon2Params::MAX_M_KIB / 1024,
                Argon2Params::MIN_T,
                Argon2Params::MAX_T
            ))
        })?;
        Ok(params)
    }
}

pub fn prints(member: &Member) -> [u8; 20] {
    fingerprint_bytes(&member.kem_public, &member.verifying_key)
}

fn slot_kind(slot: &Slot) -> &'static str {
    match slot {
        Slot::Password { .. } => "password",
        Slot::Recovery { .. } => "recovery key",
        Slot::Keyfile { .. } => "key file",
        Slot::Recipient { .. } => "keys on a device",
    }
}

fn suite(storage: &Open) -> Result<Suite, Failure> {
    Ok(Suite::from_id(storage.config().suite_id)?)
}

pub fn list(storage: &Open, json: bool, words: bool) -> Result<(), Failure> {
    let config = storage.config();
    let me = storage.own_id();
    if json {
        // Nothing here needs escaping: digits, letters and spaces of ASCII.
        let members: Vec<String> = config
            .members
            .iter()
            .map(|member| {
                let print = prints(member);
                let kinds: Vec<_> = member.slots.iter().map(slot_kind).collect();
                format!(
                    "{{\"fingerprint\":\"{}\",\"link\":\"{}\",\"words\":\"{}\",\"you\":{},\
                     \"opens_with\":[{}]}}",
                    fingerprint_groups(&print),
                    fingerprint_link(&print),
                    fingerprint_words(&print),
                    member.id() == me,
                    kinds
                        .iter()
                        .map(|k| format!("\"{k}\""))
                        .collect::<Vec<_>>()
                        .join(",")
                )
            })
            .collect();
        println!(
            "{{\"storage\":\"{}\",\"members\":[{}]}}",
            HEXLOWER.encode(&config.vault_id),
            members.join(",")
        );
        return Ok(());
    }
    for member in &config.members {
        let print = prints(member);
        let you = if member.id() == me { "  (you)" } else { "" };
        println!("{}{you}", fingerprint_groups(&print));
        if words {
            println!("  words       {}", fingerprint_words(&print));
        }
        println!("  link        {}", fingerprint_link(&print));
        let kinds: Vec<_> = member.slots.iter().map(slot_kind).collect();
        println!("  opens with  {}", kinds.join(", "));
    }
    Ok(())
}

pub fn revoke(
    storage: &mut Open,
    fingerprints: &[String],
    consent: Consent,
) -> Result<(), Failure> {
    let me = storage.own_id();
    let mut ids = Vec::new();
    for text in fingerprints {
        let print = parse_signer(text)?;
        let member = storage.config().members.iter().find(|m| prints(m) == print);
        let Some(member) = member else {
            let mut failure = Failure::new(format!(
                "{} is no member; see `members list`",
                fingerprint_groups(&print)
            ));
            failure.set_code(NOT_FOUND);
            return Err(failure);
        };
        if member.id() == me {
            return Err(Failure::new(
                "that is you. To shut out somebody who knows your password, use `identity replace`",
            ));
        }
        // Named twice, in two forms perhaps.
        if !ids.contains(&member.id()) {
            ids.push(member.id());
        }
    }
    eprintln!(
        "Revoking takes away the access to what is written from now on.\n\
         - Whatever they could read until now they may have kept, and a copy of the folder \
         from before still opens for them.\n\
         - They still see the names and sizes the provider sees, not the names of files.\n\
         - Every other member has to receive this change: until a device has it, it goes on \
         writing for them too.\n\
         - Files they made are signed again by you now, as far as this device knew them."
    );
    consent.ask("Type yes to revoke:", "nothing was revoked")?;
    storage.revoke(&ids)?;
    eprintln!("Revoked {}.", count(ids.len(), "member"));
    sign_known(storage)?;
    fork::tell_past(storage)
}

fn count(n: usize, what: &str) -> String {
    match n {
        1 => format!("1 {what}"),
        n => format!("{n} {what}s"),
    }
}

/// Signs again what this device knew before a revocation, and lists what a
/// human has to look at. It can be repeated: what is signed is not found
/// again.
pub fn sign_known(storage: &mut Open) -> Result<(), Failure> {
    let mut signed = 0;
    let mut left = Vec::new();
    let mut open = vec![(storage.root(), String::new())];
    while let Some((dir, path)) = open.pop() {
        let mut listing = storage.list(&dir)?;
        let before = signed;
        for problem in &listing.problems {
            match problem.why {
                Why::FormerMember { is_known: true } => {
                    storage.sign_again(&dir, problem)?;
                    signed += 1;
                }
                Why::FormerMember { is_known: false } => {
                    left.push(format!("{path}{}", escape(shown_name(problem))));
                }
                _ => {}
            }
        }
        if signed != before {
            listing = storage.list(&dir)?;
        }
        for item in &listing.items {
            match storage.enter(&dir, item) {
                Ok(inner) => open.push((inner, format!("{path}{}/", escape(&item.name)))),
                Err(Error::NotADirectory) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
    match signed {
        0 => {}
        1 => eprintln!("Signed 1 entry again."),
        n => eprintln!("Signed {n} entries again."),
    }
    if !left.is_empty() {
        left.sort();
        eprintln!(
            "These are signed by a former member, and this device has not seen them before the \
             revocation. A former member can still make such files, so look at each: is it what \
             you expect there? Then accept it with `sign-again --confirm PATH`. To reject a \
             file instead, `clatra repair` asks about each and deletes it for every device \
             (`--yes former-member` for all of them); a directory is not deleted that way. \
             What is inside such a directory is not listed yet."
        );
        for path in &left {
            println!("{path}");
        }
    }
    Ok(())
}

fn shown_name(problem: &Problem) -> &str {
    problem.name.as_deref().unwrap_or(&problem.disk_name)
}

pub fn sign_again(storage: &mut Open, confirm: &[String]) -> Result<(), Failure> {
    for path in confirm {
        let (dir, name) = parent(storage, path)?;
        confirm_one(storage, &dir, &name).map_err(|failure| failure.about(path))?;
    }
    sign_known(storage)
}

fn confirm_one(storage: &mut Open, dir: &Dir, name: &str) -> Result<(), Failure> {
    let listing = storage.list(dir)?;
    let is_it = |p: &&Problem| p.name.as_deref() == Some(name) || p.disk_name == name;
    let Some(problem) = listing.problems.iter().find(is_it) else {
        let mut failure = Failure::new(match listing.items.iter().any(|i| i.name == name) {
            true => "nothing to sign again: it opens as it is",
            false => "there is no such entry",
        });
        failure.set_code(NOT_FOUND);
        return Err(failure);
    };
    match problem.why {
        Why::FormerMember { .. } => Ok(storage.sign_again(dir, problem)?),
        _ => Err(Failure::new(format!(
            "not signed by a former member: {}",
            why_text(&problem.why)
        ))),
    }
}

#[derive(Args)]
pub struct Forget {
    /// The folder of the storage.
    #[arg(
        short = 's',
        long,
        value_name = "DIR",
        required_unless_present_any = ["storage_id", "all"]
    )]
    storage: Option<PathBuf>,
    /// Everything this state directory remembers, for every storage. What
    /// was remembered with a state directory that is deleted since is not
    /// found: remove the items of the service `clatra` with the tools of
    /// the system.
    #[arg(long, conflicts_with_all = ["storage", "storage_id"])]
    all: bool,
    /// The id of the storage instead, if the folder is gone or this device
    /// has not opened it.
    #[arg(long, value_name = "ID")]
    storage_id: Option<String>,
}

pub fn remember(storage: &Open, state: &Path, keys: &dyn KeyStore) -> Result<(), Failure> {
    let id = storage.config().vault_id;
    keys::remember(keys, state, &id, &storage.own_identity())?;
    eprintln!(
        "This device now opens storage {} without the password.\n\
         - The keys are in the key store of this device, guarded by your login session only. \
         This program cannot ask for Touch ID, Face ID or Windows Hello; the signed \
         applications will.\n\
         - On Linux and Windows every program that runs as you can read them without \
         asking. On macOS the keychain usually asks before another program reads them.\n\
         - Whoever gets them opens the storage until you run `identity replace`; a new \
         password does not shut them out.\n\
         - They are not copied to your other devices.\n\
         - Changing who has access still asks for the password or the recovery key: \
         `password`, `recovery-key`, `identity replace`, `members revoke`.\n\
         - Deleting the state directory does not remove them: run `forget` first.\n\
         `clatra forget` removes them; --no-remembered opens with the password once.",
        HEXLOWER.encode(&id)
    );
    Ok(())
}

/// All of them are tried, also after one has failed.
fn forget_all(state: &Path, keys: &dyn KeyStore) -> Result<(), Failure> {
    let ids = keys::all_remembered(state)?;
    let mut failed = None;
    for id in &ids {
        match keys::forget(keys, state, id) {
            Ok(_) => eprintln!("Forgotten: storage {}.", HEXLOWER.encode(id)),
            Err(e) => {
                eprintln!("storage {}: {e}", HEXLOWER.encode(id));
                failed = Some(e);
            }
        }
    }
    if ids.is_empty() {
        eprintln!("Nothing is remembered with this state directory.");
    }
    // The key stores cannot all list their items, so this is not looked
    // for.
    eprintln!(
        "What was remembered with another state directory, or one that was deleted, is not \
         found this way: look for items of the service 'clatra' with the tools of the system."
    );
    match failed {
        Some(_) => Err(Failure::new(
            "not everything could be removed from the key store",
        )),
        None => Ok(()),
    }
}

/// Without opening: who has lost the password should still be able to
/// take the keys off the device.
pub fn forget(state: &Path, args: &Forget, keys: &dyn KeyStore) -> Result<(), Failure> {
    if args.all {
        return forget_all(state, keys);
    }
    let id = match (&args.storage_id, &args.storage) {
        (Some(id), _) => parse_id(id)?,
        (None, None) => return Err(Failure::new("give --storage or --storage-id")),
        (None, Some(storage)) => place::bound(state, storage)?.0.ok_or_else(|| {
            Failure::new(
                "this device has not opened a storage in this folder: give its id with \
                 --storage-id",
            )
        })?,
    };
    match keys::forget(keys, state, &id)? {
        true => eprintln!(
            "Forgotten: storage {} asks for the password again.",
            HEXLOWER.encode(&id)
        ),
        false => eprintln!(
            "Nothing was remembered for storage {}.",
            HEXLOWER.encode(&id)
        ),
    }
    Ok(())
}

/// The slots of this person without those of one kind, to give back with a
/// new one: replacing takes all of them.
fn kept(now: &[Slot], is_replaced: fn(&Slot) -> bool) -> Vec<Slot> {
    let slots = now.iter();
    slots.filter(|slot| !is_replaced(slot)).cloned().collect()
}

/// A failure after a new recovery key was shown at the terminal: the human
/// has written down a key that opens nothing.
pub fn void(error: Error, was_shown: bool, had_one: bool) -> Failure {
    let failure = Failure::from(error);
    if !was_shown {
        return failure;
    }
    let old = match had_one {
        true => "The old recovery key still works",
        false => "There is no recovery key, as before",
    };
    failure.with(&format!(
        "THE RECOVERY KEY JUST SHOWN IS VOID: it was not put in place, so do not keep it. {old}"
    ))
}

fn is_password(slot: &Slot) -> bool {
    matches!(slot, Slot::Password { .. })
}

fn is_recovery(slot: &Slot) -> bool {
    matches!(slot, Slot::Recovery { .. })
}

const OLD_VERSIONS: &str = "still opens the versions of the storage from before. Whoever has it \
     and a copy of the folder from then, or can put old files back, reads what was there then. \
     If somebody may know it, use `identity replace`.";

pub fn password(storage: &mut Open, args: &Password) -> Result<(), Failure> {
    let params = args.cost.params(storage.own_slots())?;
    let new = args.new.password(&args.open.source)?;
    let suite = suite(storage)?;
    storage.change_slots(|me, now| {
        let mut slots = kept(now, is_password);
        slots.push(seal_password_slot(suite, &new, None, params, me)?);
        Ok(slots)
    })?;
    eprintln!("The password is changed. A recovery key works as before.");
    eprintln!(
        "Devices on which you ran `remember` open the storage as before, without any \
         password: what they keep does not depend on it. That stays so until `identity \
         replace`."
    );
    eprintln!("The old password {OLD_VERSIONS}");
    Ok(())
}

/// A new recovery key, shown before it is in use if there is a terminal:
/// then the human has it whatever happens afterwards.
pub fn new_recovery(interactive: bool) -> Result<Secret<32>, Failure> {
    let key = Secret::<32>::random();
    if interactive {
        show_recovery(&key)?;
    }
    Ok(key)
}

pub const KEY_LOST: &str = "the recovery key is in place, but could not be written anywhere. Make \
     another one with `recovery-key new`";

pub fn recovery_new(storage: &mut Open, open: &Opening) -> Result<(), Failure> {
    let interactive = open.source.is_interactive();
    let key = new_recovery(interactive)?;
    let suite = suite(storage)?;
    let mut had_one = false;
    let changed = storage.change_slots(|me, now| {
        had_one = now.iter().any(is_recovery);
        let mut slots = kept(now, is_recovery);
        slots.push(seal_recovery_slot(suite, &key, me));
        Ok(slots)
    });
    changed.map_err(|e| void(e, interactive, had_one))?;
    eprintln!("The recovery key is in place.");
    if had_one {
        eprintln!("The old recovery key {OLD_VERSIONS}");
    }
    // Only now: a key that opens nothing would be kept for nothing.
    if !interactive {
        print_recovery(&key, KEY_LOST)?;
    }
    Ok(())
}

pub fn recovery_remove(storage: &mut Open, consent: Consent) -> Result<(), Failure> {
    if !storage.own_slots().iter().any(is_recovery) {
        return Err(Failure::new("there is no recovery key"));
    }
    eprintln!(
        "Without a recovery key a forgotten password loses your access for good: nobody can \
         reset it, and if you are the only member, everything in the storage is lost with it."
    );
    consent.ask(
        "Type yes to remove the recovery key:",
        "nothing was removed",
    )?;
    // Decided on what is there once the storage is up to date; the reason
    // for stopping cannot go through the error of the format.
    let mut refusal = None;
    let removed = storage.change_slots(|_, now| {
        let slots = kept(now, is_recovery);
        if slots.len() == now.len() {
            refusal = Some("there is no recovery key");
        } else if slots.is_empty() {
            refusal = Some(
                "nothing else opens the storage for you: set a password first, with `password`",
            );
        }
        match refusal {
            Some(_) => Err(FormatError::InvalidSuccessor),
            None => Ok(slots),
        }
    });
    if let Some(refusal) = refusal {
        return Err(Failure::new(refusal));
    }
    removed?;
    eprintln!("The recovery key is removed. A forgotten password now loses everything.");
    eprintln!("The old recovery key {OLD_VERSIONS}");
    Ok(())
}

pub fn replace(
    storage: &mut Open,
    args: &Replace,
    state: &Path,
    keys: &dyn KeyStore,
) -> Result<(), Failure> {
    let interactive = args.open.source.is_interactive();
    eprintln!(
        "Replacing your keys revokes the ones you have now:\n\
         - Your password and your recovery key stop working, on every device. Each of your \
         other devices has to be opened with the new password, and what it remembers has to \
         be forgotten.\n\
         - To the other members you are somebody new: your fingerprint changes, and they \
         have to compare it again.\n\
         - What was readable with the old keys before stays readable to whoever has them."
    );
    Consent::of(&args.open.source, args.yes)
        .ask("Type yes to replace your keys:", "nothing was replaced")?;
    let had_recovery = storage.own_slots().iter().any(is_recovery);
    let with_recovery = match (args.recovery_key, args.no_recovery_key) {
        (true, _) => true,
        (_, true) => false,
        _ => had_recovery,
    };
    let params = args.cost.params(storage.own_slots())?;
    let new = args.new.password(&args.open.source)?;
    let recovery = match with_recovery {
        true => Some(new_recovery(interactive)?),
        false => None,
    };
    let suite = suite(storage)?;
    let old = storage.own_id();
    let print_of = |storage: &Open, id: [u8; 32]| {
        let member = storage.config().members.iter().find(|m| m.id() == id);
        member.map(|m| fingerprint_groups(&prints(m)))
    };
    let old_print = print_of(storage, old).unwrap_or_default();
    let slots = |me: &SlotPayload| -> Result<Vec<Slot>, FormatError> {
        let mut slots = vec![seal_password_slot(suite, &new, None, params, me)?];
        if let Some(key) = &recovery {
            slots.push(seal_recovery_slot(suite, key, me));
        }
        Ok(slots)
    };
    let replaced = storage.replace_identity(slots);
    let is_new = storage.own_id() != old;
    if is_new {
        let new_print = print_of(storage, storage.own_id()).unwrap_or_default();
        eprintln!("Your keys are new. Your fingerprint is now\n  {new_print}");
        // The first version with the new keys is signed with the old ones,
        // and that is where a device without a state begins.
        eprintln!(
            "Only the new password opens the storage from now on; open it with that on your \
             other devices too. A device that is new asks who signed the storage: that was \
             you, with your old fingerprint\n  {old_print}\nTell the other members your new \
             fingerprint: they see that somebody was added and somebody removed."
        );
        eprintln!(
            "Devices on which you ran `remember` kept the old keys, which stop opening the \
             storage once they are revoked: there it asks for the new password, and \
             `remember` keeps the new keys."
        );
        // On this device the new keys take the place of the old ones.
        let id = storage.config().vault_id;
        if keys::is_remembered(state, &id) {
            match keys::remember(keys, state, &id, &storage.own_identity()) {
                Ok(()) => eprintln!("This device remembers the new keys now."),
                Err(e) => eprintln!("warning: this device still remembers the old keys: {e}"),
            }
        }
        // Also if the rest has failed: the new password is in use already.
        if let Some(key) = &recovery
            && !interactive
        {
            print_recovery(key, KEY_LOST)?;
        }
    }
    match replaced {
        Ok(()) => {}
        Err(e) if is_new => {
            let failure = Failure::from(e);
            return Err(Failure::new(format!(
                "{failure}. Your new keys are in place, but the old ones are not revoked yet: \
                 open with the new password, look at `members list` and revoke the old \
                 fingerprint with `members revoke`"
            )));
        }
        Err(e) => return Err(void(e, interactive && recovery.is_some(), had_recovery)),
    }
    eprintln!(
        "Whoever knew the old password could also have added members: look at `members list` \
         and revoke whom you do not know. What they could read before they may have kept."
    );
    sign_known(storage)?;
    fork::tell_past(storage)
}
