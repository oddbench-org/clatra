//! Device that keeps a manifest of every directory.
//!
//! In the real format file headers and manifests are signed, so the provider
//! can only replay or withhold them; the model does the same and has no keys.

use std::collections::{BTreeMap, BTreeSet};

use crate::sync::Folder;

const MANIFEST: &str = ".manifest";

/// File version and the device that wrote it. Ordered by version first.
type Stamp = (u64, u8);

#[derive(Clone, Copy, Debug, PartialEq)]
struct Entry {
    stamp: Stamp,
    /// Tombstone: without it a merge would bring the deleted entry back.
    deleted: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
struct Manifest {
    version: u64,
    /// Device → number of its changes included here (a version vector). Tells
    /// a concurrent manifest from an outdated one replayed by the provider.
    clock: BTreeMap<u8, u64>,
    entries: BTreeMap<String, Entry>,
}

impl Manifest {
    fn encode(&self) -> Vec<u8> {
        let mut out = format!("{}", self.version);
        for (device, changes) in &self.clock {
            out += &format!(" {device}:{changes}");
        }
        out.push('\n');
        for (name, e) in &self.entries {
            let (version, author) = e.stamp;
            out += &format!("{version} {author} {} {name}\n", u8::from(e.deleted));
        }
        out.into_bytes()
    }

    fn decode(bytes: &[u8]) -> Option<Manifest> {
        let mut lines = std::str::from_utf8(bytes).ok()?.lines();
        let mut head = lines.next()?.split(' ');
        let version = head.next()?.parse().ok()?;
        let clock = head.map(|item| {
            let (device, changes) = item.split_once(':')?;
            Some((device.parse().ok()?, changes.parse().ok()?))
        });
        let entries = lines.map(|line| {
            let mut parts = line.splitn(4, ' ');
            let stamp = (parts.next()?.parse().ok()?, parts.next()?.parse().ok()?);
            let deleted = parts.next()? == "1";
            Some((parts.next()?.to_string(), Entry { stamp, deleted }))
        });
        Some(Manifest {
            version,
            clock: clock.collect::<Option<_>>()?,
            entries: entries.collect::<Option<_>>()?,
        })
    }

    /// `newer` includes every change of this manifest and at least one more.
    fn is_superseded_by(&self, newer: &Manifest) -> bool {
        let included = |(device, n): (&u8, &u64)| newer.clock.get(device) >= Some(n);
        self.clock != newer.clock && self.clock.iter().all(included)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Alarm {
    /// Older than the manifest or than what this device has seen.
    Rollback { path: String },
    /// Listed in the manifest but absent.
    Missing { path: String },
    /// Present but not in the manifest.
    Unlisted { path: String },
}

pub struct Device {
    id: u8,
    pub local: Folder,
    /// Directory → highest manifest version seen.
    pub seen: BTreeMap<String, u64>,
}

impl Device {
    pub fn new(id: u8) -> Device {
        Device {
            id,
            local: Folder::default(),
            seen: BTreeMap::new(),
        }
    }

    pub fn write_file(&mut self, dir: &str, name: &str, data: &[u8]) {
        let stamp = self.record(dir, name, false);
        let bytes = [&stamp.0.to_be_bytes()[..], &[stamp.1], data].concat();
        self.local.put(&join(dir, name), bytes);
    }

    pub fn delete_file(&mut self, dir: &str, name: &str) {
        if self.local.get(&join(dir, name)).is_some() {
            self.record(dir, name, true);
            self.local.remove(&join(dir, name));
        }
    }

    /// Names and contents of a directory, without the manifest.
    pub fn files(&self, dir: &str) -> Vec<(String, Vec<u8>)> {
        self.names(dir)
            .into_iter()
            .map(|name| {
                let data = self.local.get(&join(dir, &name)).expect("listed")[9..].to_vec();
                (name, data)
            })
            .collect()
    }

    /// Differences between the manifests and the directories.
    pub fn check(&self) -> Vec<Alarm> {
        let mut alarms = Vec::new();
        for dir in self.dirs() {
            let manifest_path = join(&dir, MANIFEST);
            let manifest = self.manifest(&manifest_path);
            match (&manifest, self.seen.get(&dir)) {
                (None, Some(_)) => alarms.push(Alarm::Missing {
                    path: manifest_path,
                }),
                (Some(m), Some(seen)) if m.version < *seen => {
                    alarms.push(Alarm::Rollback {
                        path: manifest_path,
                    });
                }
                _ => {}
            }
            let entries = manifest.unwrap_or_default().entries;
            let names: BTreeSet<String> = entries.keys().cloned().chain(self.names(&dir)).collect();
            for name in names {
                let path = join(&dir, &name);
                let listed = entries.get(&name).filter(|e| !e.deleted).map(|e| e.stamp);
                match (listed, self.stamp(&path)) {
                    (Some(_), None) => alarms.push(Alarm::Missing { path }),
                    (Some(l), Some(f)) if f < l => alarms.push(Alarm::Rollback { path }),
                    (Some(l), Some(f)) if f > l => alarms.push(Alarm::Unlisted { path }),
                    (None, Some(_)) => alarms.push(Alarm::Unlisted { path }),
                    _ => {}
                }
            }
        }
        alarms
    }

    /// Merges manifest copies left by the sync client. The result depends only
    /// on the folder contents, so devices merging the same state agree.
    pub fn merge_conflicts(&mut self) {
        for dir in self.dirs() {
            self.merge_dir(&dir);
            if let Some(m) = self.manifest(&join(&dir, MANIFEST)) {
                let seen = self.seen.entry(dir).or_default();
                *seen = m.version.max(*seen);
            }
        }
    }

    fn merge_dir(&mut self, dir: &str) {
        let paths = self.manifest_paths(dir);
        let manifests: Vec<Manifest> = paths.iter().filter_map(|p| self.manifest(p)).collect();
        if manifests.len() < 2 {
            return;
        }
        let superseded = |m: &Manifest| manifests.iter().any(|n| m.is_superseded_by(n));
        let manifests: Vec<&Manifest> = manifests.iter().filter(|m| !superseded(m)).collect();
        if let [current] = manifests[..] {
            let bytes = current.encode();
            for path in paths {
                self.local.remove(&path);
            }
            self.local.put(&join(dir, MANIFEST), bytes);
            return;
        }
        let listed = |name: &str, deleted: bool| {
            let entries = manifests.iter().filter_map(|m| m.entries.get(name));
            let stamps = entries.filter(|e| e.deleted == deleted).map(|e| e.stamp);
            stamps.collect::<BTreeSet<Stamp>>()
        };
        let mut names: BTreeSet<String> = manifests
            .iter()
            .flat_map(|m| m.entries.keys().cloned())
            .collect();

        // A conflict copy belongs to the directory only if some manifest lists
        // that very version under the original name.
        let mut copies: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for name in self.names(dir) {
            let stamp = self.stamp(&join(dir, &name)).expect("listed");
            if listed(&name, false).contains(&stamp) {
                continue;
            }
            if let Some(original) = original_name(&name) {
                if listed(original, false).contains(&stamp) {
                    copies.entry(original.into()).or_default().push(name);
                }
            }
        }

        // The newest version takes the original name.
        for (original, copies) in &copies {
            for copy in copies {
                let (a, b) = (join(dir, original), join(dir, copy));
                if self.stamp(&a) < self.stamp(&b) {
                    self.swap(&a, &b);
                }
            }
            names.extend(copies.iter().cloned());
        }

        let mut merged = Manifest {
            version: manifests.iter().map(|m| m.version).max().unwrap_or(0) + 1,
            clock: BTreeMap::new(),
            entries: BTreeMap::new(),
        };
        for (device, changes) in manifests.iter().flat_map(|m| &m.clock) {
            let known = merged.clock.entry(*device).or_default();
            *known = (*known).max(*changes);
        }
        for name in names {
            let (live, dead) = (listed(&name, false), listed(&name, true));
            let present = self.stamp(&join(dir, &name));
            let is_copy = copies.values().flatten().any(|c| *c == name);
            let entry = match (present, live.last(), dead.last()) {
                (Some(stamp), _, _) if is_copy => Entry {
                    stamp,
                    deleted: false,
                },
                // A write concurrent with a deletion wins: data is kept.
                (Some(_), Some(&stamp), _) => Entry {
                    stamp,
                    deleted: false,
                },
                (None, Some(&l), Some(&d)) => Entry {
                    stamp: l.max(d),
                    deleted: d > l,
                },
                (_, Some(&stamp), None) => Entry {
                    stamp,
                    deleted: false,
                },
                (_, None, Some(&stamp)) => Entry {
                    stamp,
                    deleted: true,
                },
                (_, None, None) => continue,
            };
            merged.entries.insert(name, entry);
        }
        for path in paths {
            self.local.remove(&path);
        }
        self.local.put(&join(dir, MANIFEST), merged.encode());
    }

    /// Updates the manifest for one change and returns the new stamp.
    fn record(&mut self, dir: &str, name: &str, deleted: bool) -> Stamp {
        let path = join(dir, MANIFEST);
        let mut m = self.manifest(&path).unwrap_or_default();
        let listed = m.entries.get(name).map(|e| e.stamp);
        let last = listed.max(self.stamp(&join(dir, name)));
        let stamp = (last.map_or(0, |s| s.0) + 1, self.id);
        m.version += 1;
        *m.clock.entry(self.id).or_default() += 1;
        m.entries.insert(name.into(), Entry { stamp, deleted });
        self.seen.insert(dir.into(), m.version);
        self.local.put(&path, m.encode());
        stamp
    }

    fn swap(&mut self, a: &str, b: &str) {
        let (old_a, old_b) = (self.local.get(a), self.local.get(b));
        let (old_a, old_b) = (old_a.map(<[u8]>::to_vec), old_b.map(<[u8]>::to_vec));
        for (path, data) in [(a, old_b), (b, old_a)] {
            match data {
                Some(data) => self.local.put(path, data),
                None => self.local.remove(path),
            }
        }
    }

    fn manifest(&self, path: &str) -> Option<Manifest> {
        Manifest::decode(self.local.get(path)?)
    }

    fn stamp(&self, path: &str) -> Option<Stamp> {
        let bytes = self.local.get(path)?;
        let version = bytes.get(..8)?.try_into().ok()?;
        Some((u64::from_be_bytes(version), *bytes.get(8)?))
    }

    fn dirs(&self) -> BTreeSet<String> {
        let present = self.local.paths().filter_map(|p| p.rsplit_once('/'));
        let present = present.map(|(dir, _)| dir.to_string());
        present.chain(self.seen.keys().cloned()).collect()
    }

    fn manifest_paths(&self, dir: &str) -> Vec<String> {
        let prefix = join(dir, MANIFEST);
        let paths = self.local.paths().filter(|p| p.starts_with(&prefix));
        paths.map(String::from).collect()
    }

    fn names(&self, dir: &str) -> Vec<String> {
        let prefix = join(dir, "");
        let names = self.local.paths().filter_map(|p| p.strip_prefix(&prefix));
        names
            .filter(|n| !n.starts_with(MANIFEST))
            .map(String::from)
            .collect()
    }
}

fn join(dir: &str, name: &str) -> String {
    format!("{dir}/{name}")
}

/// `x (conflict 2)` → `x`
fn original_name(name: &str) -> Option<&str> {
    let (original, n) = name.strip_suffix(')')?.rsplit_once(" (conflict ")?;
    n.parse::<u32>().ok()?;
    Some(original)
}
