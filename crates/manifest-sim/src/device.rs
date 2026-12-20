//! Device that keeps a manifest of every directory.
//!
//! In the real format file headers and manifests are signed, so the provider
//! can only replay or withhold them; the model does the same and has no keys.

use std::collections::{BTreeMap, BTreeSet};

use crate::sync::Folder;

const MANIFEST: &str = ".manifest";

/// File version and the device that wrote it. Ordered by version first.
type Stamp = (u64, u8);

/// Device → number of its changes (a version vector).
type Clock = BTreeMap<u8, u64>;

fn includes(newer: &Clock, older: &Clock) -> bool {
    older.iter().all(|(device, n)| newer.get(device) >= Some(n))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Entry {
    stamp: Stamp,
    /// Number of this change in the clock of the device that made it.
    change: u64,
    /// Tombstone: without it a merge would bring the deleted entry back.
    deleted: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
struct Manifest {
    /// Changes included here. Tells a concurrent manifest from an outdated one
    /// replayed by the provider.
    clock: Clock,
    entries: BTreeMap<String, Entry>,
}

impl Manifest {
    fn encode(&self) -> Vec<u8> {
        let clock = self.clock.iter().map(|(d, n)| format!("{d}:{n}"));
        let mut out = clock.collect::<Vec<_>>().join(" ") + "\n";
        for (name, e) in &self.entries {
            let (version, author) = e.stamp;
            out += &format!(
                "{version} {author} {} {} {name}\n",
                e.change,
                u8::from(e.deleted)
            );
        }
        out.into_bytes()
    }

    fn decode(bytes: &[u8]) -> Option<Manifest> {
        let mut lines = std::str::from_utf8(bytes).ok()?.lines();
        let clock = lines.next()?.split_terminator(' ').map(|item| {
            let (device, changes) = item.split_once(':')?;
            Some((device.parse().ok()?, changes.parse().ok()?))
        });
        let entries = lines.map(|line| {
            let mut parts = line.splitn(5, ' ');
            let stamp = (parts.next()?.parse().ok()?, parts.next()?.parse().ok()?);
            let change = parts.next()?.parse().ok()?;
            let deleted = parts.next()? == "1";
            let entry = Entry {
                stamp,
                change,
                deleted,
            };
            Some((parts.next()?.to_string(), entry))
        });
        Some(Manifest {
            clock: clock.collect::<Option<_>>()?,
            entries: entries.collect::<Option<_>>()?,
        })
    }

    /// `newer` includes every change of this manifest and at least one more.
    fn is_superseded_by(&self, newer: &Manifest) -> bool {
        self.clock != newer.clock && includes(&newer.clock, &self.clock)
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
    /// Directory → every change seen so far. Never shrinks.
    pub seen: BTreeMap<String, Clock>,
}

impl Device {
    pub fn new(id: u8) -> Device {
        Device {
            id,
            local: Folder::default(),
            seen: BTreeMap::new(),
        }
    }

    /// Refuses to write into a rolled back directory: a new manifest made from
    /// the old one would hide the rollback.
    pub fn write_file(&mut self, dir: &str, name: &str, data: &[u8]) -> Result<(), Alarm> {
        let stamp = self.record(dir, name, false)?;
        let bytes = [&stamp.0.to_be_bytes()[..], &[stamp.1], data].concat();
        self.local.put(&join(dir, name), bytes);
        Ok(())
    }

    pub fn delete_file(&mut self, dir: &str, name: &str) -> Result<(), Alarm> {
        if self.local.get(&join(dir, name)).is_some() {
            self.record(dir, name, true)?;
            self.local.remove(&join(dir, name));
        }
        Ok(())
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
            let manifest = self.manifest(&join(&dir, MANIFEST));
            alarms.extend(self.manifest_alarm(&dir));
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

    /// Compares the manifest with what this device has already seen.
    fn manifest_alarm(&self, dir: &str) -> Option<Alarm> {
        let path = join(dir, MANIFEST);
        let seen = self.seen.get(dir)?;
        match self.manifest(&path) {
            None => Some(Alarm::Missing { path }),
            Some(m) if !includes(&m.clock, seen) => Some(Alarm::Rollback { path }),
            Some(_) => None,
        }
    }

    /// Merges manifest copies left by the sync client. The result depends only
    /// on the folder contents, so devices merging the same state agree.
    pub fn merge_conflicts(&mut self) {
        for dir in self.dirs() {
            self.merge_dir(&dir);
            if let Some(m) = self.manifest(&join(&dir, MANIFEST)) {
                let seen = self.seen.entry(dir).or_default();
                absorb(seen, &m.clock);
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
            let entries = entries.filter(|e| e.deleted == deleted).copied();
            entries.collect::<BTreeSet<Entry>>()
        };
        let find = |name: &str, stamp: Stamp| {
            let mut entries = listed(name, false).into_iter();
            entries.find(|e| e.stamp == stamp)
        };
        // Whoever deleted the entry had already seen this version of it.
        let deleted_knowingly = |name: &str, e: &Entry| {
            manifests.iter().any(|m| {
                m.entries.get(name).is_some_and(|d| d.deleted)
                    && m.clock.get(&e.stamp.1) >= Some(&e.change)
            })
        };
        let mut names: BTreeSet<String> = manifests
            .iter()
            .flat_map(|m| m.entries.keys().cloned())
            .collect();

        // A conflict copy belongs to the directory only if some manifest lists
        // that very version under the original name.
        let mut copies: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut adopted: BTreeMap<Stamp, Entry> = BTreeMap::new();
        for name in self.names(dir) {
            let stamp = self.stamp(&join(dir, &name)).expect("listed");
            if find(&name, stamp).is_some() {
                continue;
            }
            if let Some(original) = original_name(&name) {
                if let Some(entry) = find(original, stamp) {
                    adopted.insert(stamp, entry);
                    adopted.extend(listed(original, false).iter().map(|e| (e.stamp, *e)));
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

        let mut merged = Manifest::default();
        for m in &manifests {
            absorb(&mut merged.clock, &m.clock);
        }
        for name in names {
            let present = self.stamp(&join(dir, &name));
            let is_copy = copies.values().flatten().any(|c| *c == name);
            if let (true, Some(stamp)) = (is_copy, present) {
                if let Some(entry) = adopted.get(&stamp) {
                    merged.entries.insert(name, *entry);
                }
                continue;
            }
            let mut live = listed(&name, false);
            live.retain(|e| !deleted_knowingly(&name, e));
            let dead = listed(&name, true);
            let entry = match (live.last(), dead.last()) {
                // A write concurrent with a deletion wins: data is kept.
                (Some(l), _) if present.is_some() => *l,
                (Some(l), Some(d)) => *l.max(d),
                (Some(e), None) | (None, Some(e)) => *e,
                (None, None) => continue,
            };
            merged.entries.insert(name, entry);
        }
        for path in paths {
            self.local.remove(&path);
        }
        self.local.put(&join(dir, MANIFEST), merged.encode());
    }

    /// Updates the manifest for one change and returns the new stamp.
    fn record(&mut self, dir: &str, name: &str, deleted: bool) -> Result<Stamp, Alarm> {
        if let Some(alarm) = self.manifest_alarm(dir) {
            return Err(alarm);
        }
        let path = join(dir, MANIFEST);
        let mut m = self.manifest(&path).unwrap_or_default();
        let listed = m.entries.get(name).map(|e| e.stamp);
        let last = listed.max(self.stamp(&join(dir, name)));
        let stamp = (last.map_or(0, |s| s.0) + 1, self.id);
        let counter = m.clock.entry(self.id).or_default();
        *counter += 1;
        let change = *counter;
        let entry = Entry {
            stamp,
            change,
            deleted,
        };
        m.entries.insert(name.into(), entry);
        self.seen.insert(dir.into(), m.clock.clone());
        self.local.put(&path, m.encode());
        Ok(stamp)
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

fn absorb(clock: &mut Clock, other: &Clock) {
    for (device, changes) in other {
        let known = clock.entry(*device).or_default();
        *known = (*known).max(*changes);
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
