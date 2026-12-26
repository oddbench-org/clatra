//! Who opens the storage and how: the members, and the password and keys of
//! the person at this device.

use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use clatra_core::{
    fingerprint::{fingerprint_groups, fingerprint_link, fingerprint_words},
    identity::{Argon2Cost, Argon2Params},
    people::{Role, WayKind},
};
use clatra_storage::layout::AccessFile;
use clatra_vfs::{Error, Fingerprint, Member, NewWays, NobodyElseKnowsIt};
use data_encoding::HEXLOWER;

use crate::{
    access_text::{doubts_text, not_made, role_word},
    failure::Failure,
    keys::{self, KeyStore},
    place,
    qr::{self, Qr},
    secret::NewSource,
    session::{Open, Opening, owner_of, parse_id},
};

#[derive(Subcommand)]
pub enum Members {
    /// Lists who can open the storage and what they may do, by the
    /// fingerprints of their keys. The owner has a second one, for the keys
    /// that they sign files with every day.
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
    /// Shows your own fingerprint.
    Fingerprint {
        #[command(flatten)]
        open: Opening,
        /// Shows that of the owner instead, to send to somebody who opens the
        /// storage for the first time: they compare it with what is shown
        /// there, or give it with --owner.
        #[arg(long)]
        of_owner: bool,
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
    fn of(&self, ways: &[WayKind]) -> Result<Argon2Cost, Failure> {
        let now = ways.iter().find_map(|way| match way {
            WayKind::Password(cost) => Some((cost.m_kib, cost.t)),
            _ => None,
        });
        let (m_kib, t) = now.unwrap_or((256 * 1024, 3));
        let cost = Argon2Cost {
            m_kib: self
                .argon_memory
                .map_or(m_kib, |mib| mib.saturating_mul(1024)),
            t: self.argon_passes.unwrap_or(t),
            p: 1,
        };
        check_cost(cost)?;
        Ok(cost)
    }
}

/// Whether a password can be made at this cost, as far as that shows before.
pub fn check_cost(cost: Argon2Cost) -> Result<(), Failure> {
    cost.validate().map_err(|e| {
        Failure::new(format!(
            "{e:?}: memory is {} to {} MiB, passes {} to {}",
            Argon2Params::MIN_M_KIB / 1024,
            Argon2Params::MAX_M_KIB / 1024,
            Argon2Params::MIN_T,
            Argon2Params::MAX_T
        ))
    })?;
    // The program would end in the middle otherwise.
    let len = usize::try_from(cost.m_kib).unwrap_or(usize::MAX);
    let room = Vec::<u8>::new().try_reserve_exact(len.saturating_mul(1024));
    room.map_err(|_| {
        Failure::new(format!(
            "there are no {} MiB of memory for a try of the password: give less with \
             --argon-memory",
            cost.m_kib / 1024
        ))
    })
}

/// Somebody who can open the storage. The owner has two identities, or more after
/// changes on two devices at once, and is one person. But if nothing opens the keys of
/// the Owner, nobody has them, and that identity is there by itself.
pub struct Person {
    /// By which others know them comes first. It is never the only one of the
    /// owner's person.
    identities: Vec<Member>,
}

impl Person {
    pub fn role(&self) -> Role {
        self.identities[0].role
    }

    pub fn fingerprint(&self) -> Fingerprint {
        self.identities[0].fingerprint
    }

    fn is_me(&self) -> bool {
        self.identities.iter().any(|one| one.is_me)
    }

    /// Whether these are the keys of the Owner and nobody can have them, as far as this
    /// device knows.
    pub fn is_lost(&self) -> bool {
        self.role() == Role::Owner && !self.identities.iter().any(can_open)
    }

    fn opens_with(&self) -> Vec<&'static str> {
        let mut words = Vec::new();
        for way in self.identities.iter().flat_map(|one| &one.ways) {
            let word = match way {
                WayKind::Password(_) => "password",
                WayKind::Recovery => "recovery key",
                WayKind::KeyFile => "key file",
                WayKind::Unknown => "something that this version does not know",
                // It opens nothing, and no program makes it.
                WayKind::NotForTheOwner => {
                    "a password or key file that is not tried, since the owner may not have one"
                }
            };
            if !words.contains(&word) {
                words.push(word);
            }
        }
        words
    }
}

/// Whether there is a way to the keys of a member that can be tried, at least by another
/// version of the program.
pub fn can_open(member: &Member) -> bool {
    let mut ways = member.ways.iter();
    ways.any(|way| !matches!(way, WayKind::NotForTheOwner))
}

/// Everybody who can open the storage, the owner first.
pub fn people(storage: &Open) -> Vec<Person> {
    persons(storage.members())
}

fn persons(members: Vec<Member>) -> Vec<Person> {
    let mut people: Vec<Person> = Vec::new();
    for member in members {
        let mut owner = people.iter_mut();
        let owner = owner.find(|one| one.role() == Role::Owner && !one.is_lost());
        match owner {
            Some(owner) if member.is_owners => owner.identities.push(member),
            _ => people.push(Person {
                identities: vec![member],
            }),
        }
    }
    people
}

pub fn list(storage: &Open, json: bool, words: bool) -> Result<(), Failure> {
    let people = people(storage);
    if json {
        // Nothing here needs escaping: digits, letters and spaces of ASCII.
        let list = |items: Vec<String>| format!("[{}]", items.join(","));
        let prints = |one: &Member| {
            format!(
                "\"fingerprint\":\"{}\",\"link\":\"{}\",\"words\":\"{}\",\"role\":\"{}\"",
                fingerprint_groups(&one.fingerprint),
                fingerprint_link(&one.fingerprint),
                fingerprint_words(&one.fingerprint),
                role_word(one.role)
            )
        };
        let members = people.iter().map(|person| {
            let (first, others) = person.identities.split_first().expect("at least one");
            let others = others.iter().map(|one| format!("{{{}}}", prints(one)));
            let ways = person.opens_with().into_iter();
            format!(
                "{{{},\"you\":{},\"every_day\":{},\"opens_with\":{}}}",
                prints(first),
                person.is_me(),
                list(others.collect()),
                list(ways.map(|way| format!("\"{way}\"")).collect())
            )
        });
        println!(
            "{{\"storage\":\"{}\",\"members\":{}}}",
            HEXLOWER.encode(storage.id()),
            list(members.collect())
        );
        return Ok(());
    }
    for person in &people {
        let you = if person.is_me() { "  (you)" } else { "" };
        for (number, one) in person.identities.iter().enumerate() {
            let print = &one.fingerprint;
            let (groups, role) = (fingerprint_groups(print), role_word(one.role));
            match number {
                0 => println!("{groups}  {role}{you}"),
                _ => println!("  every day   {groups}  {role}"),
            }
            if words {
                println!("  words       {}", fingerprint_words(print));
            }
            println!("  link        {}", fingerprint_link(print));
        }
        let ways = person.opens_with();
        match (ways.as_slice(), person.is_lost()) {
            ([], true) => println!(
                "  opens with  nothing: there never was a recovery key, or it has not arrived yet"
            ),
            ([], false) => println!("  opens with  nothing that is here"),
            _ => println!("  opens with  {}", ways.join(", ")),
        }
    }
    Ok(())
}

/// A fingerprint in the forms that people send.
pub fn fingerprint(storage: &Open, of_owner: bool, qr: Option<Qr>) -> Result<(), Failure> {
    let print = match of_owner {
        true => owner_of(storage),
        false => storage.fingerprint_of(&storage.own_id()),
    };
    let print = print.ok_or_else(|| Failure::new("the keys are not known here"))?;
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
    let id = *storage.id();
    let identity = storage.own_identity().ok_or_else(|| {
        Failure::new(
            "the keys of the owner are never kept on a device, and the recovery key opened \
             nothing else here. Open the storage with your password for this",
        )
    })?;
    keys::remember(keys, state, &id, &identity)?;
    eprintln!(
        "This device now opens storage {} without the password.\n\
         - The keys are in the key store of this device, guarded by your login session only. \
         This program cannot ask for Touch ID, Face ID or Windows Hello; the signed \
         applications will.\n\
         - On Linux and Windows every program that runs as you can read them without \
         asking. On macOS the keychain usually asks before another program reads them.\n\
         - Whoever gets them can open the storage, also after you change your password. \
         This version of the program cannot shut them out: export your files, import them \
         into a new storage, and stop using this one.\n\
         - The recovery key, which makes you the owner, is never kept on a device.\n\
         - They are not copied to your other devices.\n\
         - Changing your password still asks for the present one or the recovery key. So \
         does whatever changes what this device takes for true, such as accepting what was \
         refused, or going on without a change to who has access.\n\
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
    let me = storage.members().into_iter().find(|one| one.is_me);
    let cost = args.cost.of(&me.map(|me| me.ways).unwrap_or_default())?;
    let new = args.new.password(&args.open.source)?;
    let ways = NewWays::Password {
        text: &new,
        key_file: None,
        cost,
        // That it is of no use otherwise is said below.
        old: NobodyElseKnowsIt,
        effort: args.open.effort(),
    };
    let stored = storage.set_ways(ways);
    let stored = stored.map_err(|why| not_made(Some(storage), why))?;
    let error = stored.trouble.as_ref().map(Error::to_string);
    let error = error.unwrap_or_else(|| "no reason was given".into());
    if stored.made.is_empty() {
        return Err(Failure::new(match stored.unclear.is_empty() {
            true => format!("the password is not changed: {error}"),
            false => format!(
                "the disk does not say whether the password was changed ({error}). The next \
                 command on this device says it"
            ),
        }));
    }
    let where_ = match stored.trouble {
        None => "The password is changed.",
        Some(_) => "The password is changed on this device.",
    };
    eprintln!("{where_} A recovery key works as before.");
    if !stored.unread_ways.is_empty() {
        let path = stored.unread_ways.first().map(AccessFile::path);
        eprintln!(
            "warning: {} files about how members sign in could not be read, for example {}. If \
             one of them is yours, the old password still opens the storage. Change it once \
             more when syncing is over",
            stored.unread_ways.len(),
            path.unwrap_or_default()
        );
    }
    if stored.was_own {
        eprintln!(
            "warning: this is a password that you have or had here already. Whoever knows it from \
             then opens the storage as you"
        );
    }
    if let Some(needed) = stored.own_not_tried {
        eprintln!(
            "warning: it was not tried whether you had this password here before, since that takes \\
             {} MiB of memory. Whoever knows it from then opens the storage as you",
            needed.max_memory_kib.div_ceil(1024)
        );
    }
    if !stored.doubts.is_empty() {
        eprintln!("{}", doubts_text(&stored.doubts, args.open.effort()));
    }
    eprintln!(
        "Devices on which you ran `remember` open the storage as before, without any \
         password: what they keep does not depend on it. `forget`, run on such a device, \
         ends that."
    );
    eprintln!(
        "The old password is not shut out for good. From now on this program does not use it, \
         but what it opens stays in the folder. So whoever knows it and has the folder can still \
         open the storage by taking the newer file away: they read everything, also what is \
         written from now on, and can change files as you if they can write to the folder. If \
         somebody else may know it, a new password is no help. Export your files, import them \
         into a new storage, and stop using this one."
    );
    match stored.trouble {
        None => Ok(()),
        Some(_) => Err(Failure::new(format!(
            "the new password is not in the folder yet, because it could not be put there \
             ({error}). Until then your other devices still want the old one, and this device \
             wants the new one. The next command here stores it"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner(ways: &[WayKind]) -> Member {
        Member {
            id: Default::default(),
            fingerprint: Default::default(),
            role: Role::Owner,
            is_owners: false,
            is_me: false,
            ways: ways.to_vec(),
        }
    }

    #[test]
    fn password_that_the_owner_may_not_have_is_told() {
        let people = persons(vec![owner(&[WayKind::Recovery, WayKind::NotForTheOwner])]);
        let ways = people[0].opens_with();
        assert_eq!((ways[0], ways.len()), ("recovery key", 2));
        assert!(ways[1].contains("is not tried"));
    }

    /// Anybody who had the keys of the owner once can have left the other one.
    #[test]
    fn whoever_uses_the_storage_is_the_owner_only_with_a_key_for_that() {
        let every_day = |is_owners| Member {
            role: Role::Editor,
            is_owners,
            is_me: true,
            ..owner(&[WayKind::Recovery])
        };
        for (ways, is_lost) in [
            (&[][..], true),
            (&[WayKind::NotForTheOwner], true),
            (&[WayKind::Recovery], false),
            (&[WayKind::Unknown], false),
        ] {
            let people = persons(vec![owner(ways), every_day(true), every_day(false)]);
            assert_eq!(people.len(), if is_lost { 3 } else { 2 }, "{ways:?}");
            assert_eq!(people[0].is_me(), !is_lost, "{ways:?}");
            assert_eq!(people[0].is_lost(), is_lost, "{ways:?}");
            assert!(people[1..].iter().all(|one| one.is_me() && !one.is_lost()));
        }
    }
}
