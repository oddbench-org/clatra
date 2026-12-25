//! Where this device keeps its state about storages, and which storage each
//! folder holds.

use std::{
    env,
    fs::{self, DirBuilder, OpenOptions},
    io::{ErrorKind, Write},
    path::{Component, Path, PathBuf},
};

use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};

use crate::failure::Failure;

/// The directory given, or the usual one of the platform. It must not be synced
/// between devices: on Windows it is the local application data, not the
/// roaming one. Nothing is made yet, see [`prepare`].
pub fn state_dir(given: Option<PathBuf>) -> Result<PathBuf, Failure> {
    match given {
        Some(dir) => Ok(dir),
        None => usual()
            .ok_or_else(|| Failure::new("no place for the state of this device: give --state-dir")),
    }
}

fn usual() -> Option<PathBuf> {
    let from = |name: &str| {
        env::var_os(name)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if cfg!(windows) {
        return from("LOCALAPPDATA").map(|d| d.join("Clatra"));
    }
    if cfg!(target_os = "macos") {
        return from("HOME").map(|h| h.join("Library/Application Support/Clatra"));
    }
    let data = from("XDG_DATA_HOME").or_else(|| from("HOME").map(|h| h.join(".local/share")));
    data.map(|d| d.join("clatra"))
}

/// Makes the state directory, readable only by this user, after checking that
/// it is not inside the storage folder: a sync client would copy it to other
/// devices, and taking an old state back is what it protects against.
pub fn prepare(state: &Path, storage: &Path) -> Result<(), Failure> {
    if is_inside(state, storage)? {
        return Err(Failure::new(
            "the state of this device must not be inside the storage folder",
        ));
    }
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(state)?;
    Ok(())
}

/// Whether something is in a folder or is that folder, wherever links lead.
pub fn is_inside(path: &Path, folder: &Path) -> Result<bool, Failure> {
    let (path, folder) = (resolve(path)?, resolve(folder)?);
    Ok(path.starts_with(&folder) || path.ancestors().any(|dir| is_same(dir, &folder)))
}

/// A folder can have another name that is no link: where it is mounted once more, and
/// on a Mac under `/System/Volumes/Data`.
#[cfg(unix)]
fn is_same(one: &Path, other: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let which = |path| fs::metadata(path).ok().map(|m| (m.dev(), m.ino()));
    which(one).is_some_and(|one| Some(one) == which(other))
}

#[cfg(not(unix))]
fn is_same(_: &Path, _: &Path) -> bool {
    false
}

/// The service that seems to copy what is at this path to other places, by the names
/// that their folders usually have. Many cannot be told that way.
pub fn synced_by(path: &Path) -> Result<Option<&'static str>, Failure> {
    const SERVICES: [(&str, &str); 11] = [
        ("dropbox", "Dropbox"),
        ("onedrive", "OneDrive"),
        ("google drive", "Google Drive"),
        ("googledrive", "Google Drive"),
        ("mobile documents", "iCloud Drive"),
        ("icloud", "iCloud Drive"),
        ("nextcloud", "Nextcloud"),
        ("owncloud", "ownCloud"),
        ("pcloud", "pCloud"),
        ("mega", "MEGA"),
        ("syncthing", "Syncthing"),
    ];
    let real = resolve(path)?;
    let folders = real.parent().into_iter().flat_map(Path::components);
    let names: Vec<String> = folders
        .map(|part| part.as_os_str().to_string_lossy().to_lowercase())
        .collect();
    // A folder can have the name of an account after that of the service.
    let is_of = |name: &String, start: &str| {
        let rest = name.strip_prefix(start);
        rest.is_some_and(|rest| !rest.starts_with(char::is_alphanumeric))
    };
    let found = SERVICES
        .iter()
        .find(|(start, _)| names.iter().any(|name| is_of(name, start)));
    Ok(found.map(|(_, service)| *service))
}

/// The real path, also of a part that does not exist yet: links are followed
/// as far as there is something, `..` and `.` are taken as written after that.
fn resolve(path: &Path) -> Result<PathBuf, Failure> {
    let mut real = PathBuf::new();
    for part in std::path::absolute(path)?.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                real.pop();
            }
            other => {
                real.push(other);
                match fs::canonicalize(&real) {
                    Ok(resolved) => real = resolved,
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
    }
    Ok(real)
}

/// Where the id of the storage in a folder is remembered. Somebody who can
/// write there could put another storage in its place, one they can read.
fn binding(state: &Path, storage: &Path) -> Result<PathBuf, Failure> {
    let real = resolve(storage)?;
    let hash = Sha256::digest(real.as_os_str().as_encoded_bytes());
    Ok(state.join("folders").join(HEXLOWER.encode(&hash[..16])))
}

/// The storage id remembered for this folder, and the file it is in.
pub fn bound(state: &Path, storage: &Path) -> Result<(Option<[u8; 16]>, PathBuf), Failure> {
    let path = binding(state, storage)?;
    let id = match fs::read_to_string(&path) {
        Ok(text) => {
            let bytes = HEXLOWER.decode(text.trim().as_bytes()).ok();
            let id = bytes.and_then(|b| <[u8; 16]>::try_from(b).ok());
            Some(id.ok_or_else(|| {
                Failure::new(format!(
                    "{} is damaged. It says which storage was in this folder the last time. \
                     Delete it and run the command again: then the folder is new to this device",
                    path.display()
                ))
            })?)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    Ok((id, path))
}

/// Remembers that this folder holds storage `id`. Nothing is written if that is known,
/// so that a full disk does not stop who only reads.
pub fn bind(state: &Path, storage: &Path, id: &[u8; 16]) -> Result<(), Failure> {
    if bound(state, storage).is_ok_and(|(known, _)| known.as_ref() == Some(id)) {
        return Ok(());
    }
    let path = binding(state, storage)?;
    fs::create_dir_all(path.parent().expect("in folders"))?;
    let temporary = path.with_extension("tmp");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&temporary)?;
    writeln!(file, "{}", HEXLOWER.encode(id))?;
    file.sync_all()?;
    fs::rename(&temporary, &path)?;
    Ok(())
}

/// Whether storage `id` was seen in another folder than `storage`.
pub fn is_bound_elsewhere(state: &Path, storage: &Path, id: &[u8; 16]) -> Result<bool, Failure> {
    let here = binding(state, storage)?;
    let entries = match fs::read_dir(state.join("folders")) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let text = HEXLOWER.encode(id);
    for entry in entries {
        let path = entry?.path();
        // One that is left of an interrupted [`bind`] says nothing.
        if path.extension().is_some() {
            continue;
        }
        if path != here && fs::read_to_string(&path).is_ok_and(|t| t.trim() == text) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_remembered_of_a_folder_is_written_if_it_is_not_there() {
        let name = format!("clatra-place-{}", std::process::id());
        let root = env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&root);
        let (state, storage) = (root.join("state"), root.join("storage"));
        let read = || bound(&state, &storage).map(|(id, _)| id).ok();
        let file = bound(&state, &storage).unwrap().1;
        for before in [
            None,
            Some("damaged"),
            Some("00000000000000000000000000000000"),
        ] {
            if let Some(before) = before {
                fs::write(&file, before).unwrap();
            }
            if before == Some("damaged") {
                let why = bound(&state, &storage).unwrap_err().to_string();
                assert!(why.contains("Delete it"), "{why}");
            }
            bind(&state, &storage, &[7; 16]).unwrap();
            assert_eq!(read(), Some(Some([7; 16])), "{before:?}");
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn synced_folders_are_known_by_their_names() {
        let by = |path: &str| synced_by(Path::new(path)).unwrap();
        assert_eq!(by("/nowhere/Dropbox/key.txt"), Some("Dropbox"));
        assert_eq!(by("/nowhere/Dropbox (Work)/a/key.txt"), Some("Dropbox"));
        assert_eq!(by("/nowhere/OneDrive - Firm/key.txt"), Some("OneDrive"));
        let drive = "/nowhere/CloudStorage/GoogleDrive-somebody/My Drive/key.txt";
        assert_eq!(by(drive), Some("Google Drive"));
        let icloud = "/nowhere/Mobile Documents/com~apple~CloudDocs/key.txt";
        assert_eq!(by(icloud), Some("iCloud Drive"));
        assert_eq!(by("/nowhere/omega/megabytes/dropboxes/key.txt"), None);
        // The name of the file itself says nothing.
        assert_eq!(by("/nowhere/safe/Dropbox"), None);
    }
}
