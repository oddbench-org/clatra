//! Model of a generic file sync client (last writer wins).

use std::collections::{BTreeMap, BTreeSet};

/// Path → bytes. `base` is what the sync client remembers from its last run;
/// the encryption layer never looks at it.
#[derive(Clone, Debug, Default)]
pub struct Folder {
    files: BTreeMap<String, Vec<u8>>,
    base: BTreeMap<String, Vec<u8>>,
}

impl Folder {
    pub fn get(&self, path: &str) -> Option<&[u8]> {
        self.files.get(path).map(Vec::as_slice)
    }

    pub fn put(&mut self, path: &str, data: Vec<u8>) {
        self.files.insert(path.into(), data);
    }

    pub fn remove(&mut self, path: &str) {
        self.files.remove(path);
    }

    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.files.keys().map(String::as_str)
    }

    pub fn same_files(&self, other: &Folder) -> bool {
        self.files == other.files
    }

    /// Copies one file between folders; attack scenarios use it.
    ///
    /// # Panics
    /// If `from` has no file `source`.
    pub fn copy_from(&mut self, from: &Folder, source: &str, target: &str) {
        self.put(target, from.files[source].clone());
    }
}

/// Both sides changed `path`; the remote version was kept as `copy`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    pub path: String,
    pub copy: String,
}

pub struct SyncClient;

impl SyncClient {
    pub fn sync(local: &mut Folder, remote: &mut Folder) -> Vec<Conflict> {
        let paths: BTreeSet<String> = [&local.files, &remote.files, &local.base]
            .into_iter()
            .flat_map(|m| m.keys().cloned())
            .collect();
        let mut conflicts = Vec::new();
        for path in paths {
            let mine = local.files.get(&path).cloned();
            let theirs = remote.files.get(&path).cloned();
            let base = local.base.get(&path).cloned();
            let winner = if mine == theirs || theirs == base {
                mine
            } else if mine == base {
                theirs
            } else if let (Some(_), Some(loser)) = (&mine, &theirs) {
                let copy = free_copy_name(&path, local, remote);
                for folder in [&mut *local, &mut *remote] {
                    folder.put(&copy, loser.clone());
                }
                local.base.insert(copy.clone(), loser.clone());
                conflicts.push(Conflict {
                    path: path.clone(),
                    copy,
                });
                mine
            } else {
                // Changed on one side, deleted on the other: keep the data.
                mine.or(theirs)
            };
            for files in [&mut local.files, &mut remote.files, &mut local.base] {
                match &winner {
                    Some(data) => files.insert(path.clone(), data.clone()),
                    None => files.remove(&path),
                };
            }
        }
        conflicts
    }
}

fn free_copy_name(path: &str, local: &Folder, remote: &Folder) -> String {
    (1..)
        .map(|n| format!("{path} (conflict {n})"))
        .find(|p| {
            [&local.files, &remote.files, &local.base]
                .iter()
                .all(|m| !m.contains_key(p))
        })
        .expect("unbounded range")
}
