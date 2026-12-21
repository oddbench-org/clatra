//! Where this device keeps its state about storages.

use std::{
    env,
    fs::{self, DirBuilder},
    path::{Path, PathBuf},
};

use crate::failure::Failure;

/// The directory given, or the usual one of the platform. It must not be synced
/// between devices: on Windows it is the local application data, not the
/// roaming one. Made if it is missing, readable only by this user.
pub fn state_dir(given: Option<PathBuf>) -> Result<PathBuf, Failure> {
    let dir = match given {
        Some(dir) => dir,
        None => usual().ok_or_else(|| {
            Failure::new("no place for the state of this device: give --state-dir")
        })?,
    };
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(&dir)?;
    Ok(dir)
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

/// Whether the state lies inside the storage folder: then a sync client would
/// copy it to other devices, and a rollback could take it back too.
pub fn is_inside(state: &Path, storage: &Path) -> bool {
    match (fs::canonicalize(state), fs::canonicalize(storage)) {
        (Ok(state), Ok(storage)) => state.starts_with(storage),
        _ => false,
    }
}
