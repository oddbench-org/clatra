//! How long this device has seen something that may be half of a file still
//! on its way: blocks without a header, a folder without its directory.
//!
//! Nothing in the storage says whether the other half will come, only time
//! does. So what looks unused is offered for deletion only after it has
//! looked so for [`PERIOD_MS`].
//!
//! The clock of a device can be wrong and can be set, so the time is not the
//! difference to a first sighting. Each look adds the time since the look
//! before it, at most [`MOST_AT_ONCE_MS`], and a clock that went back starts
//! the waiting anew. One wrong clock, in whatever direction, leaves at least
//! half of the period; the price is that at least three looks are needed.
//!
//! The record is apart from the state of the device: that one must never be
//! lost, while this one may be. Then the waiting only starts anew.

use std::{
    collections::BTreeMap,
    io::{self, ErrorKind},
    time::{SystemTime, UNIX_EPOCH},
};

use clatra_storage::{Log, disk::Disk};
use sha2::{Digest, Sha256};

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// The other half can be on a device that was switched off right after it had
/// sent the first, and stays off for a holiday. Sync services keep deleted
/// files for about as long, which is the last way back after a mistake.
/// Waiting costs only space.
pub(crate) const PERIOD_MS: u64 = 30 * DAY_MS;

/// The most that the time between two looks counts.
pub(crate) const MOST_AT_ONCE_MS: u64 = PERIOD_MS / 2;

/// A clock that is put right by less is not taken for one that was wrong.
const SMALL_STEP_MS: u64 = DAY_MS;

/// In the folder of the state of the storage.
const NAME: &str = "waiting.log";
const VERSION: u8 = 1;
const RECORD_LEN: usize = 32 + 8 + 8;

/// What was seen, with everything that shows that it is still the same.
pub(crate) type Sight = [u8; 32];

pub(crate) fn sight(what: &str, parts: &[&[u8]]) -> Sight {
    let mut hash = Sha256::new();
    for part in [what.as_bytes()].iter().chain(parts) {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    hash.finalize().into()
}

pub(crate) fn now_ms() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |time| {
        u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Waited {
    waited: u64,
    /// When it was looked at last, by the clock of then.
    last: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Waiting(BTreeMap<Sight, Waited>);

impl Waiting {
    /// What was written down in the local folder `dir`; nothing if that is
    /// lost or damaged.
    pub fn load(disk: &impl Disk, dir: &str) -> io::Result<Waiting> {
        match Log::open(disk, dir, NAME) {
            Ok((_, records)) => Ok(records.iter().next().and_then(decode).unwrap_or_default()),
            Err(clatra_storage::Error::Io(e)) if e.kind() != ErrorKind::NotFound => Err(e),
            Err(_) => Ok(Waiting::default()),
        }
    }

    pub fn save(&self, disk: &impl Disk, dir: &str) -> io::Result<()> {
        Log::create(disk, dir, NAME, &self.encode()).map(drop)
    }

    /// Takes down one look at the storage. What was not seen in it is
    /// forgotten: it is gone, or its other half has come. For what is
    /// `unsure` the other half may have been behind something that could not
    /// be read, so this look does not count.
    pub fn look(&mut self, seen: &[Sight], unsure: &[Sight], now: u64) {
        let before = std::mem::take(&mut self.0);
        let new = Waited {
            waited: 0,
            last: now,
        };
        for sight in seen {
            let waited = before.get(sight).map_or(new, |known| known.at(now));
            self.0.insert(*sight, waited);
        }
        for sight in unsure {
            let known = before.get(sight).copied();
            self.0.extend(known.map(|known| (*sight, known)));
        }
    }

    /// Whole days that are still to be waited; `None` when it is over.
    pub fn days_left(&self, sight: &Sight) -> Option<u64> {
        let waited = self.0.get(sight).map_or(0, |known| known.waited);
        let left = PERIOD_MS.saturating_sub(waited).div_ceil(DAY_MS);
        (left > 0).then_some(left)
    }

    fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![VERSION];
        for (sight, known) in &self.0 {
            bytes.extend(sight);
            bytes.extend(known.waited.to_be_bytes());
            bytes.extend(known.last.to_be_bytes());
        }
        bytes
    }
}

impl Waited {
    fn at(self, now: u64) -> Waited {
        match now.checked_sub(self.last) {
            Some(passed) => Waited {
                waited: self.waited.saturating_add(passed.min(MOST_AT_ONCE_MS)),
                last: now,
            },
            None if self.last - now <= SMALL_STEP_MS => self,
            // One of the two times was wrong, and what was counted up to it
            // may be too.
            None => Waited {
                waited: 0,
                last: now,
            },
        }
    }
}

fn decode(bytes: &[u8]) -> Option<Waiting> {
    let rest = bytes.strip_prefix(&[VERSION])?;
    let (records, []) = rest.as_chunks::<RECORD_LEN>() else {
        return None;
    };
    let number = |bytes: &[u8]| Some(u64::from_be_bytes(bytes.try_into().ok()?));
    let records = records.iter().map(|record| {
        let (sight, times) = record.split_first_chunk::<32>()?;
        let (waited, last) = times.split_at(8);
        let waited = Waited {
            waited: number(waited)?,
            last: number(last)?,
        };
        Some((*sight, waited))
    });
    Some(Waiting(records.collect::<Option<_>>()?))
}

#[cfg(test)]
mod tests {
    use clatra_storage::testing::TestDisk;

    use super::*;

    const START: u64 = 20_000 * DAY_MS;
    const IT: Sight = [1; 32];

    /// The days left after looks at these days.
    fn left(days: &[i64]) -> Option<u64> {
        let mut waiting = Waiting::default();
        for day in days {
            let now = START.saturating_add_signed(day * DAY_MS as i64);
            waiting.look(&[IT], &[], now);
        }
        waiting.days_left(&IT)
    }

    #[test]
    fn period_passes_only_with_looks() {
        assert_eq!(left(&[0]), Some(30));
        assert_eq!(left(&[0, 0, 0, 0]), Some(30));
        assert_eq!(left(&[0, 10, 20, 29]), Some(1));
        assert_eq!(left(&[0, 10, 20, 30]), None);
        // A long time without a look says less.
        assert_eq!(left(&[0, 100]), Some(15));
        assert_eq!(left(&[0, 100, 200]), None);
    }

    #[test]
    fn wrong_clock_does_not_shorten_it_to_nothing() {
        // Set forward, and left so.
        assert_eq!(left(&[0, 4000]), Some(15));
        assert_eq!(left(&[0, 4000, 4001]), Some(14));
        // Set forward and put right again.
        assert_eq!(left(&[0, 4000, 1]), Some(30));
        // The first look with a clock that was behind.
        assert_eq!(left(&[-19_999, 0]), Some(15));
        // A clock without a battery, wrong after each start.
        assert_eq!(left(&[0, -19_999, 0, -19_999, 1, -19_999, 1]), Some(15));
        // Put right by a little.
        assert_eq!(left(&[0, 10, 9, 20]), Some(10));
        assert_eq!(left(&[0, 10, 9, 9, 9]), Some(20));
    }

    #[test]
    fn look_that_missed_something_does_not_count() {
        let mut waiting = Waiting::default();
        waiting.look(&[], &[IT], START);
        assert_eq!(waiting, Waiting::default());
        waiting.look(&[IT], &[], START);
        waiting.look(&[IT], &[], START + 10 * DAY_MS);
        waiting.look(&[], &[IT], START + 14 * DAY_MS);
        assert_eq!(waiting.days_left(&IT), Some(20));
        // Its other half came and went.
        waiting.look(&[], &[], START + 14 * DAY_MS);
        waiting.look(&[IT], &[], START + 15 * DAY_MS);
        assert_eq!(waiting.days_left(&IT), Some(30));
    }

    #[test]
    fn record_is_read_again_and_may_be_lost() {
        let disk = TestDisk::new();
        disk.create_dir("s").unwrap();
        assert_eq!(Waiting::load(&disk, "s").unwrap(), Waiting::default());
        let mut waiting = Waiting::default();
        waiting.look(&[IT, [2; 32]], &[], START);
        waiting.look(&[IT, [2; 32]], &[], START + DAY_MS);
        waiting.save(&disk, "s").unwrap();
        assert_eq!(Waiting::load(&disk, "s").unwrap(), waiting);
        waiting.look(&[IT], &[], START + 2 * DAY_MS);
        waiting.save(&disk, "s").unwrap();
        assert_eq!(Waiting::load(&disk, "s").unwrap(), waiting);
        disk.set_len("s/waiting.log", 30).unwrap();
        assert_eq!(Waiting::load(&disk, "s").unwrap(), Waiting::default());
        for bytes in [&[][..], &[2], &[VERSION, 1]] {
            assert_eq!(decode(bytes), None);
        }
    }

    #[test]
    fn sights_of_different_things_differ() {
        assert_ne!(sight("a", &[b"bc"]), sight("ab", &[b"c"]));
        assert_ne!(sight("a", &[b"b", b"c"]), sight("a", &[b"bc"]));
    }
}
