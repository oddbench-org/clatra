//! Keys that the device remembers, in the key store of the platform: the
//! login keychain of macOS, the Credential Manager of Windows, the Secret
//! Service elsewhere. Nothing is kept there unless the human asks for it
//! with `remember`.
//!
//! What is kept is the identity of the person in one storage. It opens the
//! storage as the password does, so whoever reads the item needs no
//! password any more. This program cannot ask for a fingerprint or a face:
//! that takes an application signed for the platform. The item is guarded
//! by the login session only.

use std::{fs, io::ErrorKind, path::Path, path::PathBuf};

use clatra_core::{slots::Identity, types::Secret};
use data_encoding::HEXLOWER;
use zeroize::Zeroizing;

use crate::failure::Failure;

/// The service under which the items are kept.
const SERVICE: &str = "clatra";
/// The first byte of an item: the form of what follows.
const SEED: u8 = 1;

/// A place for small secrets, by name.
pub trait KeyStore {
    /// `None` if there is no such item.
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, String>;
    /// In place of what is there.
    fn set(&self, name: &str, secret: &[u8]) -> Result<(), String>;
    /// Nothing happens if there is no such item.
    fn remove(&self, name: &str) -> Result<(), String>;
}

/// One item for each person in each storage: two members can share a login,
/// each with a state directory of their own, and neither must get or
/// remove the keys of the other.
fn item(storage_id: &[u8; 16], member_id: &[u8; 32]) -> String {
    let (storage, member) = (HEXLOWER.encode(storage_id), HEXLOWER.encode(member_id));
    format!("storage:{storage}:member:{member}")
}

/// Says that an identity is remembered for a storage, and whose: the file
/// holds the member id. Without it the key store is not asked at all: most
/// people never use it, and on a machine without one asking takes time.
fn mark(state: &Path, storage_id: &[u8; 16]) -> PathBuf {
    state.join(MARKS).join(HEXLOWER.encode(storage_id))
}

const MARKS: &str = "remembered";

/// Whose keys are remembered for a storage. `None` also for a mark that is
/// not one.
fn marked(state: &Path, storage_id: &[u8; 16]) -> Option<[u8; 32]> {
    let text = fs::read(mark(state, storage_id)).ok()?;
    HEXLOWER.decode(text.trim_ascii()).ok()?.try_into().ok()
}

pub fn is_remembered(state: &Path, storage_id: &[u8; 16]) -> bool {
    mark(state, storage_id).exists()
}

/// Keeps the identity for this storage on the device, in place of another
/// one of this state directory.
pub fn remember(
    keys: &dyn KeyStore,
    state: &Path,
    storage_id: &[u8; 16],
    identity: &Identity,
) -> Result<(), Failure> {
    let seed = identity.seed();
    let mut secret = Zeroizing::new(vec![SEED]);
    secret.extend_from_slice(seed.expose());
    let member = identity.id();
    let mark = mark(state, storage_id);
    let before = fs::read(&mark).ok();
    // The mark first: after a crash a mark without an item only means
    // that the password is asked, but an item without a mark would stay in
    // the key store with nothing that knows about it.
    fs::create_dir_all(mark.parent().expect("inside the state directory"))?;
    fs::write(&mark, HEXLOWER.encode(&member))?;
    if let Err(e) = keys.set(&item(storage_id, &member), &secret) {
        // As it was.
        match before {
            Some(before) => fs::write(&mark, before)?,
            None => fs::remove_file(&mark)?,
        }
        return Err(Failure::new(format!(
            "the key store of this device cannot be used ({e}). Nothing was remembered; the \
             storage opens with the password as before"
        )));
    }
    // Keys that were replaced are of no use to anybody but a thief.
    let old = before.and_then(|text| HEXLOWER.decode(text.trim_ascii()).ok());
    if let Some(old) = old.and_then(|old| <[u8; 32]>::try_from(old).ok())
        && old != member
    {
        let name = item(storage_id, &old);
        if let Err(e) = keys.remove(&name) {
            eprintln!(
                "warning: the replaced keys could not be removed from the key store ({e}): \
                 remove the item '{name}' of the service '{SERVICE}' with the tools of the system"
            );
        }
    }
    Ok(())
}

/// What is remembered for a storage.
pub enum Remembered {
    Nothing,
    Identity(Box<Identity>),
    /// It was remembered, but cannot be had now; why.
    Unusable(String),
}

pub fn remembered(keys: &dyn KeyStore, state: &Path, storage_id: &[u8; 16]) -> Remembered {
    if !is_remembered(state, storage_id) {
        return Remembered::Nothing;
    }
    let Some(member) = marked(state, storage_id) else {
        return Remembered::Unusable("the note about it in the state directory is damaged".into());
    };
    let secret = match keys.get(&item(storage_id, &member)) {
        Ok(Some(secret)) => secret,
        Ok(None) => return Remembered::Unusable("it is gone from the key store".into()),
        Err(e) => return Remembered::Unusable(format!("the key store cannot be used: {e}")),
    };
    let seed = match secret.split_first() {
        Some((&SEED, seed)) => <[u8; 96]>::try_from(seed).ok(),
        _ => None,
    };
    let identity = seed.map(|seed| {
        let seed = Zeroizing::new(seed);
        Identity::from_seed(&Secret::from_bytes(*seed))
    });
    match identity {
        // Other programs of this user can write to the key store.
        Some(identity) if identity.id() != member => {
            Remembered::Unusable("the keys in the key store are those of somebody else".into())
        }
        Some(identity) => Remembered::Identity(Box::new(identity)),
        None => Remembered::Unusable("the item in the key store is not what was put there".into()),
    }
}

/// Removes what is remembered for a storage. The mark goes also if the key
/// store cannot be reached, so that opening does not ask it again; the
/// error says that the item may still be there.
pub fn forget(keys: &dyn KeyStore, state: &Path, storage_id: &[u8; 16]) -> Result<bool, Failure> {
    let was = is_remembered(state, storage_id);
    // Without the mark there is no telling whose item it would be.
    let name = marked(state, storage_id).map(|member| item(storage_id, &member));
    if was && name.is_none() {
        // A mark that cannot be read names no item: never report that as
        // forgotten.
        let _ = fs::remove_file(mark(state, storage_id));
        return Err(Failure::new(format!(
            "it is not known which item of the key store this device used. Remove the items of \
             the service '{SERVICE}' named 'storage:{}:member:…' with the tools of the system",
            HEXLOWER.encode(storage_id)
        )));
    }
    let removed = name.as_ref().map_or(Ok(()), |name| keys.remove(name));
    match fs::remove_file(mark(state, storage_id)) {
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    match removed {
        Ok(()) => Ok(was),
        Err(e) => Err(Failure::new(format!(
            "the key store of this device cannot be used ({e}). This program will not use the \
             item any more, but it may still be there: remove the item '{}' of the service \
             '{SERVICE}' with the tools of the system",
            name.unwrap_or_default()
        ))),
    }
}

/// The storages for which this state directory remembers something.
pub fn all_remembered(state: &Path) -> Result<Vec<[u8; 16]>, Failure> {
    let marks = match fs::read_dir(state.join(MARKS)) {
        Ok(marks) => marks,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let mut ids = Vec::new();
    for mark in marks {
        let name = mark?.file_name();
        let id = HEXLOWER.decode(name.as_encoded_bytes()).ok();
        ids.extend(id.and_then(|id| <[u8; 16]>::try_from(id).ok()));
    }
    ids.sort();
    Ok(ids)
}

/// Keys of somebody who has asked to be invited and is not a member yet,
/// or has not finished joining. They are all that opens the storage for
/// that person until a password is set, so they are kept in the key store
/// whatever the person thinks of remembering.
pub struct Pending {
    pub storage_id: [u8; 16],
    pub identity: Identity,
}

const PENDING: &str = "pending";

fn pending_item(member_id: &[u8; 32]) -> String {
    format!("pending:{}", HEXLOWER.encode(member_id))
}

/// The note about a request made from this device for the storage in a
/// folder: the id of the storage and the member id, in hex. `folder` is
/// the name of the folder, see [`crate::place::folder_key`].
fn pending_mark(state: &Path, folder: &str) -> PathBuf {
    state.join(PENDING).join(folder)
}

/// The id of a storage and of a member.
type Ids = ([u8; 16], [u8; 32]);

fn pending_ids(state: &Path, folder: &str) -> Result<Option<Ids>, Failure> {
    let text = match fs::read_to_string(pending_mark(state, folder)) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let ids = text.trim().split_once(' ').and_then(|(storage, member)| {
        let storage = HEXLOWER.decode(storage.as_bytes()).ok()?.try_into().ok()?;
        let member = HEXLOWER.decode(member.as_bytes()).ok()?.try_into().ok()?;
        Some((storage, member))
    });
    let damaged = || Failure::new("the note about your request in the state directory is damaged");
    ids.map(Some).ok_or_else(damaged)
}

/// Keeps the keys of a new request. The note first, as in [`remember`].
pub fn keep_pending(
    keys: &dyn KeyStore,
    state: &Path,
    folder: &str,
    pending: &Pending,
) -> Result<(), Failure> {
    let member = pending.identity.id();
    let mark = pending_mark(state, folder);
    fs::create_dir_all(mark.parent().expect("inside the state directory"))?;
    let (storage, hex) = (
        HEXLOWER.encode(&pending.storage_id),
        HEXLOWER.encode(&member),
    );
    fs::write(&mark, format!("{storage} {hex}"))?;
    let seed = pending.identity.seed();
    let mut secret = Zeroizing::new(vec![SEED]);
    secret.extend_from_slice(seed.expose());
    if let Err(e) = keys.set(&pending_item(&member), &secret) {
        fs::remove_file(&mark)?;
        return Err(Failure::new(format!(
            "the key store of this device cannot be used ({e}). Asking to be invited needs \
             one: until you have set a password, your new keys are all that opens the storage \
             for you, and this program keeps them nowhere else. Nothing was asked"
        )));
    }
    Ok(())
}

/// The request made from this device for the storage in a folder, if
/// there is one. An error if there is one but its keys cannot be had.
pub fn pending(
    keys: &dyn KeyStore,
    state: &Path,
    folder: &str,
) -> Result<Option<Pending>, Failure> {
    let Some((storage_id, member)) = pending_ids(state, folder)? else {
        return Ok(None);
    };
    let lost = |why: String| {
        Failure::new(format!(
            "the keys of your request cannot be had from the key store ({why}). If they are \
             gone, `join cancel` and ask again"
        ))
    };
    let secret = match keys.get(&pending_item(&member)) {
        Ok(Some(secret)) => secret,
        Ok(None) => return Err(lost("they are not there".into())),
        Err(e) => return Err(lost(e)),
    };
    let seed = match secret.split_first() {
        Some((&SEED, seed)) => <[u8; 96]>::try_from(seed).ok(),
        _ => None,
    };
    let identity = seed.map(|seed| {
        let seed = Zeroizing::new(seed);
        Identity::from_seed(&Secret::from_bytes(*seed))
    });
    match identity {
        Some(identity) if identity.id() == member => Ok(Some(Pending {
            storage_id,
            identity,
        })),
        _ => Err(lost("the item is not what was put there".into())),
    }
}

/// Whether a request was made from this device for the storage in a
/// folder, whatever has become of its keys.
pub fn is_pending(state: &Path, folder: &str) -> bool {
    pending_mark(state, folder).exists()
}

/// Removes the keys of a request and the note. The item first here: the
/// note is what finds it.
pub fn drop_pending(keys: &dyn KeyStore, state: &Path, folder: &str) -> Result<(), Failure> {
    if let Ok(Some((_, member))) = pending_ids(state, folder) {
        let name = pending_item(&member);
        keys.remove(&name).map_err(|e| {
            Failure::new(format!(
                "the key store of this device cannot be used ({e}): the item '{name}' of the \
                 service '{SERVICE}' is still there"
            ))
        })?;
    }
    match fs::remove_file(pending_mark(state, folder)) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// The key store of the platform. It is looked for at each use, so that a
/// machine without one is only told when it matters.
pub struct Platform;

#[cfg(any(
    target_os = "macos",
    windows,
    all(unix, not(any(target_os = "ios", target_os = "android")))
))]
mod platform {
    #[cfg(not(target_os = "macos"))]
    use std::collections::HashMap;
    use std::sync::Arc;

    use keyring_core::{CredentialStore, Entry, Error};
    use zeroize::Zeroizing;

    use super::{KeyStore, Platform, SERVICE};

    /// The login keychain, which is a file on this machine. Not the
    /// data protection keychain, which iCloud can synchronise.
    #[cfg(target_os = "macos")]
    fn entry(name: &str) -> Result<Entry, Error> {
        let store: Arc<CredentialStore> = apple_native_keyring_store::keychain::Store::new()?;
        Entry::new_in_store(&store, SERVICE, name)
    }

    /// Kept on this machine only: the default of the store would let a
    /// domain carry the item to other machines of the user.
    #[cfg(windows)]
    fn entry(name: &str) -> Result<Entry, Error> {
        let store: Arc<CredentialStore> = windows_native_keyring_store::Store::new()?;
        let local = HashMap::from([("persistence", "Local")]);
        Entry::new_in_store_with_modifiers(&store, SERVICE, name, &local)
    }

    /// The Secret Service, which GNOME Keyring and KWallet provide. Not
    /// for ever: a session without one may accept the connection and
    /// never answer.
    #[cfg(all(unix, not(target_os = "macos")))]
    fn entry(name: &str) -> Result<Entry, Error> {
        let limit = HashMap::from([("connect-timeout", "5")]);
        let store: Arc<CredentialStore> =
            dbus_secret_service_keyring_store::Store::new_with_configuration(&limit)?;
        Entry::new_in_store(&store, SERVICE, name)
    }

    impl KeyStore for Platform {
        fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
            match entry(name).and_then(|entry| entry.get_secret()) {
                Ok(secret) => Ok(Some(Zeroizing::new(secret))),
                Err(Error::NoEntry) => Ok(None),
                Err(e) => Err(e.to_string()),
            }
        }

        fn set(&self, name: &str, secret: &[u8]) -> Result<(), String> {
            let set = entry(name).and_then(|entry| entry.set_secret(secret));
            set.map_err(|e| e.to_string())
        }

        fn remove(&self, name: &str) -> Result<(), String> {
            match entry(name).and_then(|entry| entry.delete_credential()) {
                Ok(()) | Err(Error::NoEntry) => Ok(()),
                Err(e) => Err(e.to_string()),
            }
        }
    }
}

#[cfg(not(any(
    target_os = "macos",
    windows,
    all(unix, not(any(target_os = "ios", target_os = "android")))
)))]
impl KeyStore for Platform {
    fn get(&self, _: &str) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        Err("this platform has none that the program knows".into())
    }

    fn set(&self, _: &str, _: &[u8]) -> Result<(), String> {
        Err("this platform has none that the program knows".into())
    }

    fn remove(&self, _: &str) -> Result<(), String> {
        Err("this platform has none that the program knows".into())
    }
}

#[cfg(test)]
pub mod testing {
    use std::{cell::RefCell, collections::BTreeMap};

    use super::*;

    /// A key store in memory; one that fails if `is_broken`.
    #[derive(Default)]
    pub struct Memory {
        pub items: RefCell<BTreeMap<String, Vec<u8>>>,
        pub is_broken: RefCell<bool>,
        /// How often it was asked for anything.
        pub asked: RefCell<u32>,
    }

    impl Memory {
        fn ask(&self) -> Result<(), String> {
            *self.asked.borrow_mut() += 1;
            match *self.is_broken.borrow() {
                true => Err("no Secret Service in this session".into()),
                false => Ok(()),
            }
        }
    }

    impl KeyStore for Memory {
        fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
            self.ask()?;
            Ok(self.items.borrow().get(name).cloned().map(Zeroizing::new))
        }

        fn set(&self, name: &str, secret: &[u8]) -> Result<(), String> {
            self.ask()?;
            self.items
                .borrow_mut()
                .insert(name.to_owned(), secret.to_vec());
            Ok(())
        }

        fn remove(&self, name: &str) -> Result<(), String> {
            self.ask()?;
            self.items.borrow_mut().remove(name);
            Ok(())
        }
    }
}
