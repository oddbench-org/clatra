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

fn item(storage_id: &[u8; 16]) -> String {
    format!("storage:{}", HEXLOWER.encode(storage_id))
}

/// Says that an identity is remembered for a storage, in the state
/// directory. Without it the key store is not asked at all: most people
/// never use it, and on a machine without one asking takes time.
fn mark(state: &Path, storage_id: &[u8; 16]) -> PathBuf {
    state.join("remembered").join(HEXLOWER.encode(storage_id))
}

pub fn is_remembered(state: &Path, storage_id: &[u8; 16]) -> bool {
    mark(state, storage_id).exists()
}

/// Keeps the identity for this storage on the device.
pub fn remember(
    keys: &dyn KeyStore,
    state: &Path,
    storage_id: &[u8; 16],
    identity: &Identity,
) -> Result<(), Failure> {
    let seed = identity.seed();
    let mut secret = Zeroizing::new(vec![SEED]);
    secret.extend_from_slice(seed.expose());
    keys.set(&item(storage_id), &secret).map_err(|e| {
        Failure::new(format!(
            "the key store of this device cannot be used ({e}). Nothing was remembered; the \
             storage opens with the password as before"
        ))
    })?;
    let mark = mark(state, storage_id);
    fs::create_dir_all(mark.parent().expect("inside the state directory"))?;
    fs::write(mark, [])?;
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
    let secret = match keys.get(&item(storage_id)) {
        Ok(Some(secret)) => secret,
        Ok(None) => return Remembered::Unusable("it is gone from the key store".into()),
        Err(e) => return Remembered::Unusable(format!("the key store cannot be used: {e}")),
    };
    let seed = match secret.split_first() {
        Some((&SEED, seed)) => <[u8; 96]>::try_from(seed).ok(),
        _ => None,
    };
    match seed {
        Some(seed) => {
            let seed = Zeroizing::new(seed);
            Remembered::Identity(Box::new(Identity::from_seed(&Secret::from_bytes(*seed))))
        }
        None => Remembered::Unusable("the item in the key store is not what was put there".into()),
    }
}

/// Removes what is remembered for a storage. The mark goes also if the key
/// store cannot be reached, so that opening does not ask it again; the
/// error says that the item may still be there.
pub fn forget(keys: &dyn KeyStore, state: &Path, storage_id: &[u8; 16]) -> Result<bool, Failure> {
    let was = is_remembered(state, storage_id);
    let removed = keys.remove(&item(storage_id));
    match fs::remove_file(mark(state, storage_id)) {
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    match removed {
        Ok(()) => Ok(was),
        // Never used here, and no key store either: there is nothing.
        Err(_) if !was => Ok(false),
        Err(e) => Err(Failure::new(format!(
            "the key store of this device cannot be used ({e}). This program will not use the \
             item any more, but it may still be there: remove the item '{}' of the service \
             '{SERVICE}' with the tools of the system",
            item(storage_id)
        ))),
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
