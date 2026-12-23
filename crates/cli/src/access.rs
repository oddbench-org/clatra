//! Who opens the storage and how: the members, and the password and keys of
//! the person at this device.

use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use clatra_core::{
    config::Member,
    fingerprint::{
        FINGERPRINT_LEN, fingerprint_bytes, fingerprint_groups, fingerprint_link, fingerprint_words,
    },
    slots::{Argon2Params, Slot, seal_password_slot},
    types::Secret,
};
use data_encoding::HEXLOWER;

use crate::{
    failure::Failure,
    keys::{self, KeyStore},
    place,
    qr::{self, Qr},
    secret::NewSource,
    session::{Open, Opening, parse_id},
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
    /// Shows your own fingerprint, for a device that opens the storage for
    /// the first time and asks who has signed it.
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

/// What a try of the new password costs. As it is now, if left out.
#[derive(Args)]
struct Cost {
    /// Memory for each try of the new password, in MiB.
    #[arg(long, value_name = "MIB")]
    argon_memory: Option<u32>,
    /// Passes over that memory.
    #[arg(long, value_name = "N")]
    argon_passes: Option<u32>,
}

impl Cost {
    /// With a salt of its own: the same password must not give the same key.
    fn params(&self, slots: &[Slot]) -> Result<Argon2Params, Failure> {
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

fn prints(member: &Member) -> [u8; FINGERPRINT_LEN] {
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

/// One's own fingerprint, in the forms that people send.
pub fn fingerprint(storage: &Open, qr: Option<Qr>) -> Result<(), Failure> {
    let me = storage.own_id();
    let me = storage.config().members.iter().find(|m| m.id() == me);
    let me = me.ok_or_else(|| Failure::new("you are not a member"))?;
    let print = prints(me);
    println!("  link    {}", fingerprint_link(&print));
    println!("  words   {}", fingerprint_words(&print));
    println!("  groups  {}", fingerprint_groups(&print));
    match qr {
        Some(qr) => qr::print(&print, qr),
        None => Ok(()),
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
         - Whoever gets them can open the storage, also after you change your password. \
         To shut them out, export your files, import them into a new storage, and stop using \
         this one.\n\
         - They are not copied to your other devices.\n\
         - Changing your password still asks for the present one or the recovery key.\n\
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

pub fn password(storage: &mut Open, args: &Password) -> Result<(), Failure> {
    let params = args.cost.params(storage.own_slots())?;
    let new = args.new.password(&args.open.source)?;
    storage.change_slots(|me, now| {
        // Beside the other ways: replacing takes all of them.
        let others = now.iter().filter(|s| !matches!(s, Slot::Password { .. }));
        let mut slots: Vec<_> = others.cloned().collect();
        slots.push(seal_password_slot(&new, None, params, me)?);
        Ok(slots)
    })?;
    eprintln!("The password is changed. A recovery key works as before.");
    eprintln!(
        "Devices on which you ran `remember` open the storage as before, without any \
         password: what they keep does not depend on it. `forget`, run on such a device, \
         ends that."
    );
    eprintln!(
        "The old password is not shut out: it still opens the storage on a device that has \
         not opened it before. Whoever knows it and can get at the folder reads everything, \
         also what is written from now on, and can change files as you if they can write to \
         the folder. If somebody may know it, export your files, import them into a new \
         storage, and stop using this one."
    );
    Ok(())
}
